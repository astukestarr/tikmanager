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
import secrets
import threading
import time

GW_POOL = "10.10.0.0/16"   # per-gateway overlays are /24s carved from here (clear of the management net, default 10.77.0.0/16)
GW_PORT = 51821            # default UDP port a gateway's overlay listens on


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _jl(v, default=None):
    try:
        return json.loads(v) if v else default
    except (ValueError, TypeError):
        return default


class Gateways:
    def __init__(self, db, wg, vault):
        self.db, self.wg, self.vault = db, wg, vault
        self.lock = threading.Lock()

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
                "agent_version": r.get("agent_version"), "last_seen": r.get("last_seen"), "last_ip": r.get("last_ip"),
                "os_info": _jl(r.get("os_info"), {}), "wg_status": _jl(r.get("wg_status"), {}),
                "created_by": r.get("created_by"), "created_at": r.get("created_at"), "registered": bool(r.get("wg_pubkey"))}

    def get(self, gid):
        row = self.db.one("SELECT g.*, o.name AS org FROM gateways g LEFT JOIN orgs o ON o.id=g.org_id WHERE g.id=?", (int(gid),))
        return self._public(row) if row else None

    def row(self, gid):
        return self.db.one("SELECT * FROM gateways WHERE id=?", (int(gid),))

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
            out["overlay_net"] = str(self._valid_overlay(f["overlay_net"], exclude=int(gid)))
        if f.get("endpoint") is not None:
            out["endpoint"] = f["endpoint"].strip()[:120] or None
        if f.get("lan_ip") is not None:
            out["lan_ip"] = f["lan_ip"].strip()[:64] or None
        if f.get("wg_port") is not None and str(f["wg_port"]).strip():
            try:
                out["wg_port"] = max(1, min(65535, int(f["wg_port"])))
            except (ValueError, TypeError):
                pass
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
    def _valid_overlay(self, cidr, exclude=None):
        try:
            net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            raise ValueError("The overlay subnet must look like 10.10.10.0/24.") from None
        if net.version != 4 or not (16 <= net.prefixlen <= 29):
            raise ValueError("Use an IPv4 /16 to /29 overlay subnet.")
        if net.overlaps(ipaddress.ip_network(self.wg.s.wg_network)):
            raise ValueError(f"The overlay can't overlap TikManager's management network ({self.wg.s.wg_network}).")
        for r in self.db.q("SELECT id, overlay_net FROM gateways WHERE overlay_net IS NOT NULL AND id!=?", (exclude or -1,)):
            try:
                if net.overlaps(ipaddress.ip_network(r["overlay_net"])):
                    raise ValueError(f"That overlay overlaps another gateway's ({r['overlay_net']}).")
            except ValueError as e:
                if "overlaps another" in str(e):
                    raise
        return net

    def _next_overlay(self):
        used = [r["overlay_net"] for r in self.db.q("SELECT overlay_net FROM gateways WHERE overlay_net IS NOT NULL")]
        usednets = []
        for c in used:
            try:
                usednets.append(ipaddress.ip_network(c))
            except ValueError:
                pass
        mgmt = ipaddress.ip_network(self.wg.s.wg_network)
        for net in ipaddress.ip_network(GW_POOL).subnets(new_prefix=24):
            if net.overlaps(mgmt) or any(net.overlaps(u) for u in usednets):
                continue
            return str(net)
        raise ValueError("No free gateway overlay subnet in the pool.")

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
        overlay = row["overlay_net"] or self._next_overlay()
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
        mgmt = str(body.get("mgmt_pubkey") or "")[:64] or None
        overlay = str(body.get("overlay_pubkey") or "")[:64] or None
        endpoint = str(body.get("endpoint") or "")[:120] or row["endpoint"]
        lan = str(body.get("lan_ip") or "")[:64] or row["lan_ip"]
        os_info = json.dumps(body.get("os_info") or {})[:20000]
        self.db.run("""UPDATE gateways SET wg_pubkey=COALESCE(?, wg_pubkey), overlay_pubkey=COALESCE(?, overlay_pubkey),
                       endpoint=?, lan_ip=?, os_info=? WHERE id=?""", (mgmt, overlay, endpoint, lan, os_info, row["id"]))
        return {"ok": True, "state": row["state"]}

    def ingest(self, row, body):
        """The agent's periodic report: system facts + its overlay WireGuard status (peer handshakes)."""
        self.db.run("UPDATE gateways SET os_info=?, wg_status=? WHERE id=?",
                    (json.dumps(body.get("os_info") or {})[:20000], json.dumps(body.get("wg_status") or {})[:40000], row["id"]))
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
        return {"name": row["name"], "mgmt": mgmt, "overlay": overlay, "overlay_net": row["overlay_net"] or ""}
