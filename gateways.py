"""Ubuntu Gateways (Devices > Ubuntu Gateways).

An onsite Linux box TikManager manages over WireGuard, so an MSP can build the "good" WireGuard tunnels from the gateway
to remote routers (and to Windows clients) instead of attaching IPsec to a client's existing firewall.

Enrol tokens work exactly like the network collectors (collectors.py) and outbound API keys (apikeys.py):
- created by an administrator, shown **once** in full, then only by prefix (tkg_ab12cd…),
- stored as a SHA-256 hash, bound to one client (org_id),
- the gateway's own WireGuard private keys are generated on the box and never leave it; TikManager keeps only the public
  keys (and vault-sealed Windows-client configs).

Two overlays: the gateway is a peer on TikManager's management WireGuard (wg0) for management, and the hub of its own
overlay subnet (`overlay_net`) for the remote routers and Windows clients it serves. Kept generic for the public build.
"""
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import threading
import time
import traceback

from remoteaccess import keypair   # X25519 keypair generator (python3-cryptography, with a pure-Python dev fallback)

KEY_RE = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=")   # a WireGuard public key (32 bytes, base64)
HOST_RE = re.compile(r"[A-Za-z0-9.:\[\]_-]{1,120}")           # host, IPv4/IPv6 (in [..] with a port) and :port - no spaces or newlines


def _only(v, pattern):
    """The value if it is exactly what the pattern allows, else None."""
    v = str(v or "").strip()
    return v if pattern.fullmatch(v) else None

GW_POOL = "10.10.0.0/16"   # per-gateway overlays are /24s carved from here (clear of the management net, default 10.77.0.0/16)
GW_PORT = 51821            # default UDP port a gateway's overlay listens on
CLIENT_KEEP = 7 * 86400    # a Windows/laptop client's config can be downloaded once, within this long
GWT_TAG = "TikManager GW"  # a gateway-router tunnel's objects on the MikroTik carry "TikManager GW #<id>" so they remove exactly
ROUTER_WG_PORT = 13232     # the WireGuard listen-port used on the router end of a gateway tunnel (the router dials out to the gateway)


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _gwt_tag(tid):
    return f"{GWT_TAG} #{tid}"


UPDATE_WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]   # systemd OnCalendar day tokens, weekday 0=Mon


def clean_update_policy(raw):
    """Normalize the automatic-updates policy the agent applies via unattended-upgrades.
    {enabled, mode: security|all, weekday: 0-6 or None (daily), hour 0-23, auto_reboot, reboot_hour 0-23}."""
    p = raw if isinstance(raw, dict) else {}

    def ci(v, lo, hi, dv):
        try:
            return min(hi, max(lo, int(v)))
        except (TypeError, ValueError):
            return dv
    wd = p.get("weekday")
    weekday = ci(wd, 0, 6, None) if wd not in (None, "", "daily") else None
    return {"enabled": bool(p.get("enabled")), "mode": "all" if p.get("mode") == "all" else "security",
            "weekday": weekday, "hour": ci(p.get("hour"), 0, 23, 3),
            "auto_reboot": bool(p.get("auto_reboot")), "reboot_hour": ci(p.get("reboot_hour"), 0, 23, 4)}


def clean_firewall_policy(raw):
    """Normalize the host-firewall policy the agent applies with nftables (its own table `inet tikmanager`).
    {enabled, ssh: anywhere|lan|wg, ping: bool, tcp: [ports], udp: [ports]}. Inbound is default-deny; the agent always
    keeps loopback, established/related and the WireGuard interfaces (tmgw0 management + tmov0 overlay) open, so turning
    this on can never cut off TikManager's own management tunnel or lock a tech out of the box."""
    p = raw if isinstance(raw, dict) else {}

    def ports(v):
        out = []
        for x in (v if isinstance(v, list) else str(v or "").replace(",", " ").split()):
            try:
                n = int(x)
            except (TypeError, ValueError):
                continue
            if 1 <= n <= 65535 and n not in out:
                out.append(n)
        return out[:40]
    ssh = p.get("ssh")
    return {"enabled": bool(p.get("enabled")), "ssh": ssh if ssh in ("anywhere", "lan", "wg") else "anywhere",
            "ping": p.get("ping", True) is not False, "tcp": ports(p.get("tcp")), "udp": ports(p.get("udp"))}


def _split_endpoint(endpoint, default_port):
    """A gateway endpoint written as host:port (or just host) -> (host, port). IPv6 in [..]:port is handled."""
    e = str(endpoint or "").strip()
    if e.startswith("["):   # [2001:db8::1]:51821
        host, _, rest = e[1:].partition("]")
        port = rest.lstrip(":")
        return host, (int(port) if port.isdigit() else int(default_port))
    if e.count(":") == 1:
        host, _, port = e.partition(":")
        return host, (int(port) if port.isdigit() else int(default_port))
    return e, int(default_port)


def _jl(v, default=None):
    try:
        return json.loads(v) if v else default
    except (ValueError, TypeError):
        return default


_AGENT_VER = {"v": None, "mtime": 0}


def agent_latest_version():
    """The VERSION the served Ubuntu-gateway agent declares - the single source of truth is the agent file itself, so it
    can't drift from a hand-kept constant. config_for hands this to each agent, which self-updates when it's behind.
    Cached by file mtime, so a redeploy of a newer agent is picked up without a server restart."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent", "gateway", "gateway-agent.py")
    try:
        mt = os.path.getmtime(p)
    except OSError:
        return ""
    if _AGENT_VER["v"] is None or mt != _AGENT_VER["mtime"]:
        try:
            with open(p, encoding="utf-8") as f:
                m = re.search(r'VERSION\s*=\s*["\']([\d.]+)["\']', f.read())
            _AGENT_VER["v"] = m.group(1) if m else ""
        except OSError:
            _AGENT_VER["v"] = ""
        _AGENT_VER["mtime"] = mt
    return _AGENT_VER["v"] or ""


class Gateways:
    def __init__(self, db, wg, vault, client_for=None, backups=None):
        self.db, self.wg, self.vault = db, wg, vault
        self.client_for, self.backups = client_for, backups   # RouterOS client factory + backups, for gateway-router tunnels
        self.lock = threading.Lock()
        self.busy = set()   # tunnel ids currently being applied / removed
        self._xfer_prev = {}   # last {pubkey: (rx, tx, ts)} snapshot, for per-connection live bandwidth on the Master page

    # --- management (administrators, through the normal session API) ----------------------------------------------
    def list(self):
        rows = self.db.q("SELECT g.*, o.name AS org FROM gateways g LEFT JOIN orgs o ON o.id=g.org_id ORDER BY o.name, g.name")
        return [self._public(r) for r in rows]

    @staticmethod
    def _public(r):
        r = dict(r)
        return {"id": r["id"], "org_id": r.get("org_id"), "org": r.get("org"), "name": r["name"], "site": r.get("site"),
                "notes": r.get("notes"), "tags": _jl(r.get("tags"), []), "prefix": r["prefix"], "enabled": bool(r["enabled"]),
                "state": r.get("state"), "tunnel_ip": r.get("tunnel_ip"), "overlay_net": r.get("overlay_net"),
                "endpoint": r.get("endpoint"), "lan_ip": r.get("lan_ip"), "wg_port": r.get("wg_port"),
                "agent_version": r.get("agent_version"), "agent_latest": agent_latest_version(),
                "last_seen": r.get("last_seen"), "last_ip": r.get("last_ip"),
                "os_info": _jl(r.get("os_info"), {}), "wg_status": _jl(r.get("wg_status"), {}),
                "update_policy": clean_update_policy(_jl(r.get("update_policy"), {})),
                "firewall_policy": clean_firewall_policy(_jl(r.get("firewall_policy"), {})),
                "created_by": r.get("created_by"), "created_at": r.get("created_at"), "registered": bool(r.get("wg_pubkey"))}

    def get(self, gid):
        row = self.db.one("SELECT g.*, o.name AS org FROM gateways g LEFT JOIN orgs o ON o.id=g.org_id WHERE g.id=?", (int(gid),))
        return self._public(row) if row else None

    def row(self, gid):
        return self.db.one("SELECT * FROM gateways WHERE id=?", (int(gid),))

    # --- the TikManager Master (this host): always present in the Ubuntu Gateways section, like a router page ---------
    def master_info(self):
        """Facts about the Ubuntu server TikManager itself runs on. Real data on Linux; best-effort on a dev box."""
        info = {"hostname": socket.gethostname(), "cores": os.cpu_count() or 1, "kernel": platform.release()}
        try:
            rel = dict(l.strip().split("=", 1) for l in open("/etc/os-release", encoding="utf-8") if "=" in l)
            info["distro"] = rel.get("PRETTY_NAME", "").strip('"') or platform.platform()
        except OSError:
            info["distro"] = platform.platform()
        try:
            with open("/proc/uptime", encoding="utf-8") as f:
                up = int(float(f.read().split()[0]))
            info["uptime"] = f"{up // 86400}d {up % 86400 // 3600}h"
        except OSError:
            info["uptime"] = ""
        try:
            mem = dict((p[0].rstrip(":"), int(p[1])) for p in (l.split() for l in open("/proc/meminfo", encoding="utf-8")) if len(p) >= 2)
            total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
            info["mem_pct"] = round((total - avail) / total * 100) if total else None
        except OSError:
            info["mem_pct"] = None
        try:
            st = os.statvfs("/")
            info["disk_pct"] = round((st.f_blocks - st.f_bfree) / st.f_blocks * 100) if st.f_blocks else None
        except (OSError, AttributeError):
            info["disk_pct"] = None
        try:
            r = subprocess.run(["wg", "--version"], capture_output=True, text=True, timeout=5)
            info["wireguard"] = r.stdout.split()[1] if r.returncode == 0 and len(r.stdout.split()) > 1 else ""
        except Exception:  # noqa: BLE001 - wg may be absent (dev)
            info["wireguard"] = ""
        try:
            info["load"] = [round(x, 2) for x in os.getloadavg()]   # 1/5/15-min load average (Linux/mac; not on Windows)
        except (OSError, AttributeError):
            info["load"] = None
        return info

    def master(self, version=""):
        """The TikManager Master card/page: this host's own data + the management WireGuard network it's the hub of, with
        per-connection traffic (each router/gateway's tunnel). rx/tx are cumulative bytes from `wg show`; rx_rate/tx_rate
        are bytes/sec computed against the previous call's snapshot (so a page that refreshes shows live bandwidth)."""
        s = self.wg.s
        try:
            xfers = self.wg.transfers()   # {pubkey: (rx, tx, handshake, endpoint)}; {} in dev
        except Exception:  # noqa: BLE001
            xfers = {}
        now, prev, cur = time.time(), self._xfer_prev, {}
        conns = []

        def add(kind, cid, name, org, tunnel_ip, online, pubkey):
            x = xfers.get(pubkey) if pubkey else None
            rx, tx = (x[0], x[1]) if x else (0, 0)
            c = {"kind": kind, "id": cid, "name": name, "org": org, "tunnel_ip": tunnel_ip, "online": bool(online),
                 "handshake": x[2] if x else None, "endpoint": (x[3] if x else "") or "", "rx": rx, "tx": tx, "rx_rate": None, "tx_rate": None}
            if pubkey:
                cur[pubkey] = (rx, tx, now)
                p = prev.get(pubkey)
                if p and now > p[2] and rx >= p[0] and tx >= p[1]:   # ignore counter resets (interface restarted)
                    dt = now - p[2]
                    c["rx_rate"], c["tx_rate"] = (rx - p[0]) / dt, (tx - p[1]) / dt
            conns.append(c)

        for d in self.db.q("""SELECT d.id, d.name, d.tunnel_ip, d.wg_pubkey, d.online, o.name AS org FROM devices d
                             LEFT JOIN orgs o ON o.id=d.org_id WHERE d.state='adopted' AND d.tunnel_ip IS NOT NULL"""):
            add("router", d["id"], d["name"], d["org"], d["tunnel_ip"], d["online"], d["wg_pubkey"])
        for g in self.db.q("""SELECT g.id, g.name, g.tunnel_ip, g.wg_pubkey, g.last_seen, o.name AS org FROM gateways g
                             LEFT JOIN orgs o ON o.id=g.org_id WHERE g.state='adopted' AND g.tunnel_ip IS NOT NULL"""):
            add("gateway", g["id"], g["name"], g["org"], g["tunnel_ip"], g["last_seen"] and now - g["last_seen"] < 600, g["wg_pubkey"])
        self._xfer_prev = cur
        conns.sort(key=lambda c: (c["tx_rate"] or 0) + (c["rx_rate"] or 0), reverse=True)
        routers = [c for c in conns if c["kind"] == "router"]
        return {"name": "TikManager Master", "master": True, "version": version, "os_info": self.master_info(),
                "mgmt_net": s.wg_network, "server_ip": s.wg_server_ip, "endpoint": s.wg_endpoint or "",
                "wg_port": getattr(s, "wg_port", None), "pubkey_set": bool(s.wg_server_pubkey),
                "routers": len(routers), "routers_online": sum(1 for c in routers if c["online"]),
                "gateways": sum(1 for c in conns if c["kind"] == "gateway"), "connections": conns,
                "total_rx": sum(c["rx"] for c in conns), "total_tx": sum(c["tx"] for c in conns)}

    def create(self, org_id, name, user):
        """Make a new gateway for a client. Returns (public row, full token) - the token is shown only this once."""
        if not org_id or not self.db.one("SELECT id FROM orgs WHERE id=?", (int(org_id),)):
            raise ValueError("Pick a client for this gateway.")
        name = (name or "").strip()[:100] or "Ubuntu Gateway"
        token = "tkg_" + secrets.token_urlsafe(30)
        gid = self.db.run("""INSERT INTO gateways (org_id, name, prefix, token_hash, enabled, state, created_by, created_at)
                             VALUES (?,?,?,?,1,'pending',?,?)""", (int(org_id), name, token[:12] + "…", _hash(token), user, time.time()))
        return self.get(gid), token

    def update(self, gid, **f):
        row = self.row(gid)
        if not row:
            return None
        out = {}
        if f.get("name") is not None:
            out["name"] = f["name"].strip()[:100] or row["name"]
        if f.get("site") is not None:
            out["site"] = f["site"].strip()[:120] or None
        if f.get("notes") is not None:
            out["notes"] = f["notes"][:2000] or None
        if f.get("enabled") is not None:
            out["enabled"] = int(bool(f["enabled"]))
        if f.get("overlay_net") is not None:
            out["overlay_net"] = str(self._valid_overlay(f["overlay_net"], row=row, exclude=int(gid)))
        if f.get("endpoint") is not None:
            if str(f["endpoint"]).strip() and not _only(f["endpoint"], HOST_RE):
                raise ValueError("The endpoint is a host name or IP address, with :port if it isn't the usual one.")
            out["endpoint"] = _only(f["endpoint"], HOST_RE)
        if f.get("lan_ip") is not None:
            if str(f["lan_ip"]).strip() and not _only(f["lan_ip"], HOST_RE):
                raise ValueError("The LAN address is an IP address.")
            out["lan_ip"] = _only(f["lan_ip"], HOST_RE)
        if f.get("wg_port") is not None and str(f["wg_port"]).strip():
            try:
                out["wg_port"] = max(1, min(65535, int(f["wg_port"])))
            except (ValueError, TypeError):
                pass
        if f.get("update_policy") is not None:
            out["update_policy"] = json.dumps(clean_update_policy(f["update_policy"]))
        if f.get("firewall_policy") is not None:
            out["firewall_policy"] = json.dumps(clean_firewall_policy(f["firewall_policy"]))
        if out:
            self.db.run(f"UPDATE gateways SET {', '.join(k + '=?' for k in out)} WHERE id=?", (*out.values(), int(gid)))
        return self.get(gid)

    def delete(self, gid):
        row = self.row(gid)
        if row and row["wg_pubkey"]:
            try:
                self.wg.remove_peer(row["wg_pubkey"])
            except Exception:  # noqa: BLE001 - deleting a gateway must not fail on a wg hiccup
                pass
        self.db.run("DELETE FROM gateways WHERE id=?", (int(gid),))

    # --- WireGuard overlay allocation + approval ------------------------------------------------------------------
    def _avoid_nets(self, row, exclude_gid):
        """(network, label) ranges an overlay must steer clear of: TikManager's management net, every other gateway's
        overlay, this gateway's own LAN, and every subnet TikManager already knows for this client (from IPAM). The last
        one covers conflicts a couple of hops into the client's network too - as long as a managed router advertises the
        subnet, IPAM has it, so we can catch it even though the gateway itself can't see it."""
        out = [(ipaddress.ip_network(self.wg.s.wg_network), f"TikManager's management network ({self.wg.s.wg_network})")]
        for r in self.db.q("SELECT overlay_net FROM gateways WHERE overlay_net IS NOT NULL AND id!=?", (exclude_gid or -1,)):
            try:
                out.append((ipaddress.ip_network(r["overlay_net"]), f"another gateway's overlay ({r['overlay_net']})"))
            except ValueError:
                pass
        if row:
            lan = str(row["lan_ip"] or "").strip()
            if lan:
                try:
                    out.append((ipaddress.ip_network(lan + "/24", strict=False), f"the gateway's own LAN (around {lan})"))
                except ValueError:
                    pass
            if row["org_id"]:
                for sb in self.db.q("SELECT cidr FROM ipam_subnets WHERE org_id=? AND family=4", (row["org_id"],)):
                    try:
                        out.append((ipaddress.ip_network(sb["cidr"]), f"a client network ({sb['cidr']})"))
                    except (ValueError, TypeError):
                        pass
        return out

    def _valid_overlay(self, cidr, row=None, exclude=None):
        try:
            net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            raise ValueError("The overlay subnet must look like 10.10.10.0/24.") from None
        if net.version != 4 or not (16 <= net.prefixlen <= 29):
            raise ValueError("Use an IPv4 /16 to /29 overlay subnet.")
        for avoid, label in self._avoid_nets(row, exclude):
            if net.overlaps(avoid):
                raise ValueError(f"That overlay ({net}) overlaps {label} - pick a range the client isn't using.")
        return net

    def _next_overlay(self, row=None):
        avoid = [a for a, _ in self._avoid_nets(row, row["id"] if row else None)]
        for net in ipaddress.ip_network(GW_POOL).subnets(new_prefix=24):
            if any(net.overlaps(a) for a in avoid):
                continue
            return str(net)
        raise ValueError("No free gateway overlay subnet in the pool clear of the client's networks - set one by hand on the gateway's Settings.")

    def approve(self, gid):
        """Create the management WireGuard peer for an onsite gateway that has registered, and allocate its overlay."""
        row = self.row(gid)
        if not row:
            raise ValueError("No such gateway.")
        if not row["wg_pubkey"]:
            raise ValueError("This gateway hasn't registered yet - install the agent on the Ubuntu box first.")
        tunnel_ip = row["tunnel_ip"]
        if not tunnel_ip:
            used = {r["tunnel_ip"] for r in self.db.q("SELECT tunnel_ip FROM devices WHERE tunnel_ip IS NOT NULL")} | \
                   {r["tunnel_ip"] for r in self.db.q("SELECT tunnel_ip FROM gateways WHERE tunnel_ip IS NOT NULL")}
            tunnel_ip = self.wg.next_ip(used)
        overlay = row["overlay_net"] or self._next_overlay(row)
        self.wg.add_peer(row["wg_pubkey"], tunnel_ip)   # no-op in dev
        self.db.run("UPDATE gateways SET state='adopted', tunnel_ip=?, overlay_net=?, wg_port=COALESCE(wg_port,?) WHERE id=?",
                    (tunnel_ip, overlay, GW_PORT, int(gid)))
        return self.get(gid)

    # --- the agent side (the /api/gateway routes) -----------------------------------------------------------------
    def verify(self, authorization, ip="", agent_version=None):
        """Return the gateway row for a valid `Authorization: Bearer <token>`, or None. Records the check-in."""
        if not authorization:
            return None
        parts = authorization.split(None, 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else authorization.strip()
        if not token:
            return None
        row = self.db.one("SELECT * FROM gateways WHERE token_hash=? AND enabled=1", (_hash(token),))
        if not row:
            return None
        self.db.run("UPDATE gateways SET last_seen=?, last_ip=?, agent_version=COALESCE(?, agent_version) WHERE id=?",
                    (time.time(), ip[:64], (agent_version or None), row["id"]))
        return row

    def register(self, row, body):
        """The agent's first call after install: record its two WireGuard public keys, published endpoint and os_info."""
        # these end up in WireGuard configs (a laptop's too): a key or address that isn't exactly one could add lines to them
        mgmt = _only(body.get("mgmt_pubkey"), KEY_RE)
        overlay = _only(body.get("overlay_pubkey"), KEY_RE)
        endpoint = _only(body.get("endpoint"), HOST_RE) or row["endpoint"]
        lan = _only(body.get("lan_ip"), HOST_RE) or row["lan_ip"]
        os_info = json.dumps(body.get("os_info") or {})[:20000]
        self.db.run("""UPDATE gateways SET wg_pubkey=COALESCE(?, wg_pubkey), overlay_pubkey=COALESCE(?, overlay_pubkey),
                       endpoint=?, lan_ip=?, os_info=? WHERE id=?""", (mgmt, overlay, endpoint, lan, os_info, row["id"]))
        return {"ok": True, "state": row["state"]}

    def ingest(self, row, body):
        """The agent's periodic report: system facts + its overlay WireGuard status (peer handshakes) + firewall state
        (stored alongside the system facts so the Overview can confirm the firewall is installed and active)."""
        oi = body.get("os_info") if isinstance(body.get("os_info"), dict) else {}
        if isinstance(body.get("firewall"), dict):
            oi["firewall"] = body["firewall"]
        self.db.run("UPDATE gateways SET os_info=?, wg_status=? WHERE id=?",
                    (json.dumps(oi)[:20000], json.dumps(body.get("wg_status") or {})[:40000], row["id"]))
        return {"ok": True}

    def config_for(self, row):
        """What the agent applies, over its bearer-authed pull: the management peer (dial back to TikManager's wg0), its
        overlay interface, and every overlay peer (remote routers from gateway_tunnels + Windows clients)."""
        gid, s = row["id"], self.wg.s
        mgmt = {"address": f"{row['tunnel_ip']}/32" if row["tunnel_ip"] else "", "peer_pubkey": s.wg_server_pubkey or "",
                "endpoint": s.wg_endpoint or "", "allowed": [f"{s.wg_server_ip}/32"], "keepalive": 25}
        overlay = {}
        if row["overlay_net"]:
            try:
                net = ipaddress.ip_network(row["overlay_net"])
                gw_ip = str(next(net.hosts()))
            except (ValueError, StopIteration):
                net, gw_ip = None, ""
            peers = []
            for t in self.db.q("SELECT * FROM gateway_tunnels WHERE gateway_id=? AND status IN ('applying','active')", (gid,)):
                if t["router_pubkey"] and t["overlay_ip_router"]:
                    peers.append({"pubkey": t["router_pubkey"], "allowed": [f"{t['overlay_ip_router']}/32"] + (_jl(t["subnets_router"], []) or [])})
            for c in self.db.q("SELECT * FROM gateway_clients WHERE gateway_id=?", (gid,)):
                if c["pubkey"] and c["overlay_ip"]:
                    peers.append({"pubkey": c["pubkey"], "allowed": [f"{c['overlay_ip']}/32"]})
            overlay = {"address": f"{gw_ip}/{net.prefixlen}" if net else "", "port": row["wg_port"] or GW_PORT, "peers": peers}
        return {"name": row["name"], "mgmt": mgmt, "overlay": overlay, "overlay_net": row["overlay_net"] or "",
                "updates": clean_update_policy(_jl(row["update_policy"], {})),
                "firewall": clean_firewall_policy(_jl(row["firewall_policy"], {})),
                "agent_version": agent_latest_version()}

    # --- gateway <-> remote-router tunnels ------------------------------------------------------------------------
    # The gateway is the hub; each tunnel adds the router as a peer on the gateway's overlay (pushed to the agent via
    # config_for) and configures the router end live over RouterOS (reusing the WireGuard Builder's wgb_apply/wgb_clear).
    def router_candidates(self):
        """Adopted RouterOS-7 routers a gateway tunnel can terminate on (any client - a gateway may serve remote sites)."""
        out = []
        for d in self.db.q("""SELECT d.id, d.name, d.site, d.online, d.version, o.name AS org FROM devices d
                              LEFT JOIN orgs o ON o.id=d.org_id WHERE d.state='adopted' ORDER BY o.name, d.name"""):
            major = str(d["version"] or "7").split(".")[0]
            if major.isdigit() and int(major) < 7:
                continue
            out.append({"id": d["id"], "name": d["name"], "site": d["site"], "online": bool(d["online"]), "org": d["org"]})
        return out

    def tunnels(self, gid):
        rows = self.db.q("""SELECT t.*, d.name AS router, d.org_id AS router_org_id FROM gateway_tunnels t
                            LEFT JOIN devices d ON d.id=t.router_device_id WHERE t.gateway_id=? ORDER BY t.created_at DESC""", (int(gid),))
        return [dict(r) | {"subnets_router": _jl(r["subnets_router"], []), "busy": r["id"] in self.busy} for r in rows]

    def _tun_subnets(self, raw):
        out = []
        for x in (raw or []):
            x = str(x).strip()
            if not x:
                continue
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise ValueError(f"{x!r} isn't a valid subnet (example: 192.168.20.0/24).") from None
            if n.overlaps(ipaddress.ip_network(self.wg.s.wg_network)):
                raise ValueError(f"{n} overlaps TikManager's management network ({self.wg.s.wg_network}).")
            out.append(str(n))
        return out

    def _next_overlay_ip(self, row, exclude_tid=None):
        net = ipaddress.ip_network(row["overlay_net"])
        hosts = list(net.hosts())
        used = {str(hosts[0])}   # the first host is the gateway (hub) itself
        for t in self.db.q("SELECT id, overlay_ip_router FROM gateway_tunnels WHERE gateway_id=? AND overlay_ip_router IS NOT NULL", (row["id"],)):
            if t["id"] != exclude_tid:
                used.add(t["overlay_ip_router"])
        for c in self.db.q("SELECT overlay_ip FROM gateway_clients WHERE gateway_id=? AND overlay_ip IS NOT NULL", (row["id"],)):
            used.add(c["overlay_ip"])
        for h in hosts[1:]:
            if str(h) not in used:
                return str(h)
        raise ValueError("The gateway's overlay subnet is full - give it a larger subnet first.")

    def create_tunnel(self, gid, router_device_id, subnets_router, user):
        row = self.row(gid)
        if not row or row["state"] != "adopted":
            raise ValueError("Approve the gateway before building tunnels from it.")
        if not row["overlay_net"] or not row["overlay_pubkey"]:
            raise ValueError("The gateway hasn't finished setting up its overlay yet - wait for its agent to report in.")
        if not row["endpoint"]:
            raise ValueError("Set the gateway's public endpoint (its Settings tab) first - the router needs a host:port to reach it.")
        d = self.db.one("SELECT * FROM devices WHERE id=?", (int(router_device_id or 0),))
        if not d or d["state"] != "adopted":
            raise ValueError("Pick an approved router for the far end.")
        major = str(d["version"] or "7").split(".")[0]
        if major.isdigit() and int(major) < 7:
            raise ValueError(f"{d['name']} runs RouterOS {d['version']} - WireGuard needs RouterOS 7 (upgrade it first).")
        subs = self._tun_subnets(subnets_router)
        ip = self._next_overlay_ip(row)
        iface = f"tmgw{int(gid)}"   # the WireGuard interface this tunnel creates on the router
        now = time.time()
        return self.db.run("""INSERT INTO gateway_tunnels (gateway_id, router_device_id, router_iface, overlay_ip_router,
                              subnets_router, status, created_by, created_at, updated_at) VALUES (?,?,?,?,?,'draft',?,?,?)""",
                           (int(gid), d["id"], iface, ip, json.dumps(subs), user, now, now))

    def apply_tunnel(self, tid, user):
        with self.lock:
            if tid in self.busy:
                return False
            self.busy.add(tid)
        self.db.run("UPDATE gateway_tunnels SET status='applying', last_error=NULL WHERE id=?", (int(tid),))
        threading.Thread(target=self._apply_tunnel, args=(int(tid), user), daemon=True, name=f"gwt-{tid}").start()
        return True

    def _apply_tunnel(self, tid, user):
        t = self.db.one("SELECT * FROM gateway_tunnels WHERE id=?", (tid,))
        tag = _gwt_tag(tid)
        try:
            if not t:
                raise ValueError("That tunnel no longer exists.")
            row = self.row(t["gateway_id"])
            if not row or row["state"] != "adopted" or not row["overlay_net"] or not row["overlay_pubkey"]:
                raise ValueError("The gateway isn't ready.")
            d = self.db.one("SELECT * FROM devices WHERE id=?", (t["router_device_id"],)) if t["router_device_id"] else None
            if not d:
                raise ValueError("The router for this tunnel no longer exists.")
            if not d["online"]:
                raise ValueError(f"{d['name']} is offline, so nothing was changed.")
            if self.backups:   # a restore point on the router before touching it
                r = self.backups.run(d["id"], "pre-gw", user or "gateway")
                if not r.get("ok"):
                    raise ValueError(f"Stopped before changing anything: backup of {d['name']} failed ({r.get('detail')}).")
            net = ipaddress.ip_network(row["overlay_net"])
            ep_host, ep_port = _split_endpoint(row["endpoint"], row["wg_port"] or GW_PORT)
            subs = _jl(t["subnets_router"], []) or []
            cl = self.client_for(d)
            router_pub = cl.wg_ensure(t["router_iface"], ROUTER_WG_PORT, tag=tag)
            # once the router's public key is known, the gateway side (config_for -> agent) can add this peer immediately
            self.db.run("UPDATE gateway_tunnels SET router_pubkey=? WHERE id=?", (router_pub, tid))
            cl.wgb_apply(t["router_iface"], {
                "address": f"{t['overlay_ip_router']}/{net.prefixlen}", "port": ROUTER_WG_PORT,
                "peer": {"public-key": row["overlay_pubkey"], "name": row["name"][:40],
                         "allowed": [row["overlay_net"]], "endpoint": ep_host, "port": ep_port},
                "routes": [row["overlay_net"]], "open_port": False, "bgp": None}, tag, create_iface=True)
            self.db.run("UPDATE gateway_tunnels SET status='active', gateway_peer_pubkey=?, last_error=NULL, last_applied=?, updated_at=? WHERE id=?",
                        (row["overlay_pubkey"], time.time(), time.time(), tid))
            self.db.audit(user, "gateway tunnel applied", f"{row['name']} <-> {d['name']}", org_id=row["org_id"])
        except Exception as e:  # noqa: BLE001 - any failure leaves the tunnel 'failed' with the reason, never crashes the thread
            traceback.print_exc()
            self.db.run("UPDATE gateway_tunnels SET status='failed', last_error=? WHERE id=?", (str(e)[:500], tid))
        finally:
            with self.lock:
                self.busy.discard(tid)

    def remove_tunnel(self, tid, user, delete=False):
        with self.lock:
            if tid in self.busy:
                return False
            self.busy.add(tid)
        self.db.run("UPDATE gateway_tunnels SET status='applying' WHERE id=?", (int(tid),))
        threading.Thread(target=self._remove_tunnel, args=(int(tid), user, delete), daemon=True, name=f"gwt-off-{tid}").start()
        return True

    def _remove_tunnel(self, tid, user, delete):
        t = self.db.one("SELECT * FROM gateway_tunnels WHERE id=?", (tid,))
        tag = _gwt_tag(tid)
        err = None
        try:
            if t and t["router_device_id"]:
                d = self.db.one("SELECT * FROM devices WHERE id=?", (t["router_device_id"],))
                if d:
                    try:
                        self.client_for(d).wgb_clear(tag, t["router_iface"], remove_interface=True)
                    except Exception as e:  # noqa: BLE001
                        err = f"{d['name']}: {e}"
            if delete and not err:
                self.db.run("DELETE FROM gateway_tunnels WHERE id=?", (tid,))
            else:
                self.db.run("UPDATE gateway_tunnels SET status=?, last_error=?, router_hs=NULL, gateway_hs=NULL WHERE id=?",
                            ("failed" if err else "disabled", err, tid))
            if t:
                self.db.audit(user, "gateway tunnel deleted" if delete and not err else "gateway tunnel removed",
                              f"gateway #{t['gateway_id']} / router #{t['router_device_id']}", detail=err)
        finally:
            with self.lock:
                self.busy.discard(tid)

    def check_tunnels(self):
        """Read each active tunnel's handshake from the router end (the gateway end comes from the agent's wg_status)."""
        if not self.client_for:
            return
        for t in self.db.q("SELECT * FROM gateway_tunnels WHERE status IN ('active','failed')"):
            if t["id"] in self.busy or not t["router_device_id"] or not t["gateway_peer_pubkey"]:
                continue
            d = self.db.one("SELECT * FROM devices WHERE id=?", (t["router_device_id"],))
            if not d or not d["online"]:
                continue
            try:
                p = next((x for x in self.client_for(d).wg_peers(t["router_iface"]) if x["public_key"] == t["gateway_peer_pubkey"]), None)
                self.db.run("UPDATE gateway_tunnels SET router_hs=?, checked_at=? WHERE id=?",
                            (p["handshake_age"] if p else None, time.time(), t["id"]))
            except Exception:  # noqa: BLE001
                pass

    def loop(self):
        n = 0
        while True:
            time.sleep(60)
            n += 1
            try:
                self.check_tunnels()
                if n % 10 == 0:   # every ~10 minutes
                    self.prune_clients()
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self):
        # tunnels caught mid-apply by a restart: flag them so the tech re-applies (re-applying is safe - it replaces everything)
        self.db.run("UPDATE gateway_tunnels SET status='failed', last_error='TikManager restarted while applying - apply again.' WHERE status='applying'")
        threading.Thread(target=self.loop, daemon=True, name="gateway-tunnels").start()

    # --- Windows / laptop clients on the gateway overlay ----------------------------------------------------------
    # A key pair is generated here; only the public key + a vault-sealed config are stored. The config downloads ONCE
    # (or within 7 days), then its private key is destroyed. The gateway's agent adds the peer on its next config pull.
    def clients(self, gid):
        out = []
        for c in self.db.q("SELECT * FROM gateway_clients WHERE gateway_id=? ORDER BY name COLLATE NOCASE", (int(gid),)):
            out.append({"id": c["id"], "name": c["name"], "overlay_ip": c["overlay_ip"], "created_by": c["created_by"],
                        "created_at": c["created_at"], "download": bool(c["cfg_blob"] and (c["dl_expires"] or 0) > time.time())})
        return out

    def _client_config(self, row, priv, ip, routes, full):
        """The WireGuard config the laptop uses. AllowedIPs = the gateway overlay (+ any LAN subnets it fronts), or
        everything for a full tunnel. The gateway decides what actually gets forwarded."""
        ep_host, ep_port = _split_endpoint(row["endpoint"], row["wg_port"] or GW_PORT)
        allowed = "0.0.0.0/0" if full else ", ".join(dict.fromkeys([row["overlay_net"]] + list(routes or [])))
        lines = ["[Interface]", f"PrivateKey = {priv}", f"Address = {ip}/32", "",
                 "[Peer]", f"PublicKey = {row['overlay_pubkey']}", f"AllowedIPs = {allowed}",
                 f"Endpoint = {ep_host}:{ep_port}", "PersistentKeepalive = 25", ""]
        return "\n".join(lines)

    def add_client(self, gid, name, routes, full, user):
        row = self.row(gid)
        if not row or row["state"] != "adopted":
            raise ValueError("Approve the gateway before adding clients.")
        if not row["overlay_net"] or not row["overlay_pubkey"]:
            raise ValueError("The gateway hasn't finished setting up its overlay yet.")
        if not row["endpoint"]:
            raise ValueError("Set the gateway's public endpoint (its Settings tab) first - clients need a host:port to reach it.")
        name = " ".join(str(name or "").split())[:60]
        if not name:
            raise ValueError("Give the person / device a name (e.g. Jane Smith - Laptop).")
        if self.db.one("SELECT 1 FROM gateway_clients WHERE gateway_id=? AND name=? COLLATE NOCASE", (int(gid), name)):
            raise ValueError("There's already a client with that name on this gateway.")
        subs = self._tun_subnets(routes)
        ip = self._next_overlay_ip(row)
        priv, pub = keypair()
        conf = self._client_config(row, priv, ip, subs, bool(full))
        token = secrets.token_urlsafe(24)
        now = time.time()
        cid = self.db.run("""INSERT INTO gateway_clients (gateway_id, name, overlay_ip, pubkey, dl_token_hash, dl_expires, created_by, created_at)
                             VALUES (?,?,?,?,?,?,?,?)""", (int(gid), name, ip, pub, _hash(token), now + CLIENT_KEEP, user, now))
        blob, alg = self.vault.seal(conf.encode(), f"gwclient:{cid}")
        self.db.run("UPDATE gateway_clients SET cfg_blob=?, cfg_alg=? WHERE id=?", (blob, alg, cid))
        self.db.audit(user, "gateway client added", f"{row['name']} / {name} ({ip})", org_id=row["org_id"])
        return {"id": cid, "token": token}

    def client_link(self, gid, cid):
        c = self.db.one("SELECT * FROM gateway_clients WHERE id=? AND gateway_id=?", (int(cid), int(gid)))
        if not c or not c["cfg_blob"] or (c["dl_expires"] or 0) < time.time():
            raise ValueError("That config isn't available any more - it downloads once, within 7 days. Remove the client and add them again.")
        token = secrets.token_urlsafe(24)
        self.db.run("UPDATE gateway_clients SET dl_token_hash=? WHERE id=?", (_hash(token), int(cid)))
        return {"id": int(cid), "token": token}

    def client_download(self, gid, cid, token, user):
        c = self.db.one("SELECT * FROM gateway_clients WHERE id=? AND gateway_id=?", (int(cid), int(gid)))
        if not c or not c["cfg_blob"] or (c["dl_expires"] or 0) < time.time():
            raise ValueError("That config isn't available any more - it downloads once, within 7 days. Remove the client and add them again.")
        if not token or not secrets.compare_digest(_hash(token), c["dl_token_hash"] or ""):
            raise ValueError("That download link isn't valid.")
        conf = self.vault.open(c["cfg_blob"], c["cfg_alg"], f"gwclient:{int(cid)}").decode()
        self.db.run("UPDATE gateway_clients SET cfg_blob=NULL, dl_token_hash=NULL WHERE id=?", (int(cid),))
        row = self.row(gid)
        self.db.audit(user, "gateway client config downloaded", f"{row['name'] if row else gid} / {c['name']}", org_id=row["org_id"] if row else None)
        return c["name"], conf

    def remove_client(self, gid, cid, user):
        c = self.db.one("SELECT * FROM gateway_clients WHERE id=? AND gateway_id=?", (int(cid), int(gid)))
        if not c:
            raise ValueError("No such client.")
        self.db.run("DELETE FROM gateway_clients WHERE id=?", (int(cid),))   # the gateway's agent drops the peer on its next pull
        row = self.row(gid)
        self.db.audit(user, "gateway client removed", f"{row['name'] if row else gid} / {c['name']}", org_id=row["org_id"] if row else None)

    def prune_clients(self):
        """Configs nobody downloaded within the window: destroy the sealed private key."""
        self.db.run("UPDATE gateway_clients SET cfg_blob=NULL, dl_token_hash=NULL WHERE cfg_blob IS NOT NULL AND dl_expires < ?", (time.time(),))
