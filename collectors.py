"""Network collectors (Admin > Collectors).

An Auvik-style model: a lightweight agent is installed as a scheduled task on a Windows (or Linux) box at a client site,
tied to that client by an enroll token. The agent scans the local network (ping / ARP / reverse-DNS in v1) and reports
back; TikManager folds the result into IPAM under the collector's client. SNMP (device + VLAN discovery) comes in v2.

Enroll tokens work exactly like the outbound API keys (apikeys.py):
- created by an administrator, shown **once** in full, then only ever by their prefix (e.g. `tkc_ab12cd…`),
- stored as a SHA-256 hash (never the token itself), so a leaked database can't be used to report data,
- bound to one client (org_id) - everything the agent reports lands under that client, never one it names itself.

Kept generic for the public build (astukestarr/tikmanager): no company-specific anything.

SNMP read-only community strings are the one secret a collector holds. They're encrypted at rest with the shared
Vault (AES-256-GCM, same as router configs and webhooks) under a `collector:<id>` context, stored as a sealed blob,
and only ever decrypted to hand to the authenticated agent over HTTPS - never returned to the admin page (count only).

Optional reads (agent 1.3.0+), turned on per collector: Microsoft DHCP (scopes, usage, reservations, leases, failover)
and Active Directory (domain, domain controllers, sites and subnets, computer accounts - never users). The latest of
each is kept on the collector (dhcp_data / ad_data, whitelisted fields only) for the Directory & DHCP view; DHCP and AD
subnets also go into IPAM (Ipam.ingest_dhcp / ingest_ad).
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time

DEFAULT_INTERVAL_MIN = 30   # how often the agent sweeps, unless overridden per collector
STALE_DAYS = 90             # a computer account that hasn't signed in for this long is stale
_AGENT = {"v": None, "mtime": 0}


def agent_latest_version():
    """The $AgentVersion the served collector agent declares (read from agent/agent.ps1, cached by mtime). Agents 1.3.0+
    update themselves when this is newer."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent", "agent.ps1")
    try:
        mt = os.path.getmtime(p)
    except OSError:
        return ""
    if _AGENT["v"] is None or mt != _AGENT["mtime"]:
        try:
            with open(p, encoding="utf-8") as f:
                m = re.search(r'\$AgentVersion\s*=\s*"([\d.]+)"', f.read())
            _AGENT["v"] = m.group(1) if m else ""
        except OSError:
            _AGENT["v"] = ""
        _AGENT["mtime"] = mt
    return _AGENT["v"]


def _s(v, n=200):
    return str(v)[:n] if v not in (None, "") else None


def _n(v):
    try:
        return int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def clean_dhcp(d):
    """Only the fields TikManager shows, with sane sizes - the agent's report is never stored as sent."""
    out = {"servers": [], "errors": [_s(e, 400) for e in (d.get("errors") or [])][:10]}
    for s in (d.get("servers") or [])[:10]:
        scopes = []
        for sc in (s.get("scopes") or [])[:500]:
            scopes.append({"scope_id": _s(sc.get("scope_id"), 45), "mask": _s(sc.get("mask"), 45), "name": _s(sc.get("name"), 120),
                           "start": _s(sc.get("start"), 45), "end": _s(sc.get("end"), 45), "state": _s(sc.get("state"), 20),
                           "lease_hours": sc.get("lease_hours") if isinstance(sc.get("lease_hours"), (int, float)) else None,
                           "gateway": _s(sc.get("gateway"), 45), "in_use": _n(sc.get("in_use")), "free": _n(sc.get("free")),
                           "reserved": _n(sc.get("reserved")), "reservations": len(sc.get("reservations") or []), "leases": len(sc.get("leases") or [])})
        out["servers"].append({"name": _s(s.get("name"), 120), "error": _s(s.get("error"), 400), "scopes": scopes,
                               "failover": [{"name": _s(f.get("name"), 120), "partner": _s(f.get("partner"), 120), "mode": _s(f.get("mode"), 40),
                                             "state": _s(f.get("state"), 40), "scopes": [_s(x, 45) for x in (f.get("scopes") or [])][:500]}
                                            for f in (s.get("failover") or [])[:20]]})
    return out


def clean_ad(d):
    out = {"errors": [_s(e, 400) for e in (d.get("errors") or [])][:10], "domain": _s(d.get("domain"), 255), "forest": _s(d.get("forest"), 255),
           "functional_level": _s(d.get("functional_level"), 60),
           "dcs": [{"name": _s(x.get("name"), 255), "ip": _s(x.get("ip"), 45), "os": _s(x.get("os"), 120), "site": _s(x.get("site"), 120),
                    "roles": [_s(r, 60) for r in (x.get("roles") or [])][:10]} for x in (d.get("dcs") or [])[:100]],
           "sites": [{"name": _s(x.get("name"), 120), "subnets": [{"cidr": _s(y.get("cidr"), 50), "location": _s(y.get("location"), 200)}
                                                                  for y in (x.get("subnets") or [])[:500]]} for x in (d.get("sites") or [])[:200]],
           "computers": [{"name": _s(c.get("name"), 64), "dns": _s(c.get("dns"), 255), "os": _s(c.get("os"), 120), "os_version": _s(c.get("os_version"), 60),
                          "last_logon": _n(c.get("last_logon")), "created": _n(c.get("created")), "disabled": bool(c.get("disabled")),
                          "description": _s(c.get("description"), 200), "ou": _s(c.get("ou"), 300)} for c in (d.get("computers") or [])[:20000]]}
    return out


# Windows versions past the end of Microsoft's support (checked against the name AD stores in operatingSystem)
OS_ENDED = [(re.compile(r"Windows (XP|Vista|7|8)\b|Windows 8\.1|Server 200[038]|Server 2012|Windows 2000", re.I), "bad", "no longer supported by Microsoft"),
            (re.compile(r"Windows 10", re.I), "warn", "support ended October 2025 (security updates only with paid ESU)"),
            (re.compile(r"Server 2016", re.I), "warn", "support ends 12 January 2027")]


def os_finding(os_name):
    for rx, level, why in OS_ENDED:
        if os_name and rx.search(os_name):
            return level, why
    return None, None


def ad_findings(ad, now=None):
    now = now or time.time()
    comps = ad.get("computers") or []
    stale = [c for c in comps if not c["disabled"] and ((c.get("last_logon") or 0) < now - STALE_DAYS * 86400) and (c.get("created") or 0) < now - 30 * 86400]
    old = [c for c in comps if not c["disabled"] and os_finding(c.get("os"))[0]]
    out = []
    for level, what in (("bad", "Windows that Microsoft no longer supports"), ("warn", "Windows whose support has ended or ends soon")):
        hit = [c for c in old if os_finding(c.get("os"))[0] == level]
        if hit:
            out.append({"level": level, "text": f"{len(hit)} computer(s) run {what} ({', '.join(sorted({c['os'] for c in hit})[:4])})."})
    if stale:
        out.append({"level": "warn", "text": f"{len(stale)} enabled computer account(s) haven't signed in for {STALE_DAYS}+ days - "
                                             "disable or remove the ones that are gone (stale accounts are a way in)."})
    for dc in ad.get("dcs") or []:
        lvl, why = os_finding(dc.get("os"))
        if lvl:
            out.append({"level": lvl, "text": f"Domain controller {dc['name']} runs {dc['os']} - {why}."})
    if len(ad.get("dcs") or []) == 1:
        out.append({"level": "warn", "text": "Only one domain controller - if it fails, nobody can sign in. Add a second."})
    fl = (ad.get("functional_level") or "")
    if re.search(r"200[038]|2012", fl):
        out.append({"level": "warn", "text": f"Domain functional level is {fl} - raise it once every DC runs a supported Windows Server."})
    no_sub = [s["name"] for s in ad.get("sites") or [] if not s.get("subnets")]
    if no_sub:
        out.append({"level": "info", "text": f"Site(s) without subnets in AD Sites and Services: {', '.join(no_sub[:5])} - "
                                             "computers there may sign in to a far-away DC."})
    return out


def dhcp_findings(dhcp):
    out = []
    servers = [s for s in dhcp.get("servers") or [] if not s.get("error")]
    covered = {sc for s in servers for f in s.get("failover") or [] for sc in f.get("scopes") or []}
    for s in dhcp.get("servers") or []:
        if s.get("error"):
            out.append({"level": "bad", "text": f"Couldn't read DHCP server {s['name']}: {s['error']}"})
        for f in s.get("failover") or []:
            if f.get("state") and f["state"].lower() != "normal":
                out.append({"level": "bad", "text": f"DHCP failover {f['name']} on {s['name']} is {f['state']} (partner {f.get('partner')})."})
        for sc in s.get("scopes") or []:
            used, free = sc.get("in_use") or 0, sc.get("free") or 0
            pct = round(100 * used / (used + free)) if used + free else 0
            if (sc.get("state") or "").lower() == "active" and pct >= 80:
                out.append({"level": "bad" if pct >= 95 else "warn", "text": f"Scope {sc['scope_id']} ({sc.get('name') or ''}) on {s['name']} is {pct}% used "
                                                                             f"({free} free) - new devices may get no address."})
    active = [sc for s in servers for sc in s.get("scopes") or [] if (sc.get("state") or "").lower() == "active"]
    if active and not covered:
        out.append({"level": "info", "text": "No DHCP failover - if the DHCP server is down, devices can't renew their addresses."})
    for e in dhcp.get("errors") or []:
        out.append({"level": "warn", "text": e})
    return out


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Collectors:
    def __init__(self, db, vault=None):
        self.db = db
        self.vault = vault
        self.lock = threading.Lock()
        if vault is not None:
            try:
                self._migrate_plaintext()
            except Exception:  # noqa: BLE001 - never block startup on a migration pass
                pass

    # --- SNMP community encryption (mirrors webhooks.py) ----------------------------------------------------------
    def _seal_comms(self, cid, comms) -> dict:
        blob, enc = self.vault.seal(json.dumps(comms).encode(), f"collector:{int(cid)}")
        return {"data": base64.b64encode(blob).decode(), "enc": enc}

    def _open_comms(self, cid, snmp) -> list:
        enc = snmp.get("communities_enc")
        if enc:
            try:
                return json.loads(self.vault.open(base64.b64decode(enc["data"]), enc["enc"], f"collector:{int(cid)}"))
            except Exception:  # noqa: BLE001 - unreadable: treat as none, the admin re-enters them
                return []
        return [str(x) for x in (snmp.get("communities") or [])]   # legacy plaintext, pre-encryption rows

    def _normalize_snmp(self, cid, snmp: dict) -> dict:
        """Turn any legacy plaintext `communities` into a sealed blob + clear count; drop the plaintext."""
        if self.vault is not None and snmp.get("communities") is not None and "communities_enc" not in snmp:
            comms = [str(x).strip() for x in (snmp.get("communities") or []) if str(x).strip()][:10]
            snmp["communities_enc"] = self._seal_comms(cid, comms)
            snmp["community_count"] = len(comms)
        snmp.pop("communities", None)
        return snmp

    def _migrate_plaintext(self):
        """One-time: reseal any collector still holding plaintext SNMP community strings."""
        for row in self.db.q("SELECT id, config FROM collectors"):
            try:
                cfg = json.loads(row["config"] or "{}")
            except (ValueError, TypeError):
                continue
            snmp = cfg.get("snmp") or {}
            if snmp.get("communities") is not None and "communities_enc" not in snmp:
                cfg["snmp"] = self._normalize_snmp(row["id"], snmp)
                self.db.run("UPDATE collectors SET config=? WHERE id=?", (json.dumps(cfg), row["id"]))

    # --- management (administrators, through the normal session API) ---------------------------------------------
    def list(self):
        """Every collector, without any secret - safe to show on the admin page."""
        rows = self.db.q("""SELECT c.*, o.name AS org FROM collectors c LEFT JOIN orgs o ON o.id=c.org_id
                            ORDER BY o.name, c.name""")
        return [self._public(r) for r in rows]

    @staticmethod
    def _public(r):
        r = dict(r)
        cfg = {}
        try:
            cfg = json.loads(r.get("config") or "{}")
        except (ValueError, TypeError):
            cfg = {}
        snmp = cfg.get("snmp") or {}
        comm_count = snmp.get("community_count")
        if comm_count is None:   # legacy rows not yet resealed
            comm_count = len(snmp.get("communities") or [])
        return {"id": r["id"], "org_id": r.get("org_id"), "org": r.get("org"), "name": r["name"], "prefix": r["prefix"],
                "enabled": bool(r["enabled"]), "ranges": cfg.get("ranges") or [], "interval_min": cfg.get("interval_min") or DEFAULT_INTERVAL_MIN,
                "snmp_enabled": bool(snmp.get("enabled")), "snmp_communities": comm_count,   # count only - never the strings
                "dhcp_enabled": bool((cfg.get("dhcp") or {}).get("enabled")), "dhcp_servers": (cfg.get("dhcp") or {}).get("servers") or [],
                "ad_enabled": bool((cfg.get("ad") or {}).get("enabled")),
                "dhcp_at": r.get("dhcp_at"), "ad_at": r.get("ad_at"), "dhcp_summary": Collectors._summary(r, "dhcp"), "ad_summary": Collectors._summary(r, "ad"),
                "agent_version": r.get("agent_version"), "last_seen": r.get("last_seen"), "last_ip": r.get("last_ip"),
                "created_by": r.get("created_by"), "created_at": r.get("created_at")}

    def get(self, cid):
        row = self.db.one("""SELECT c.*, o.name AS org FROM collectors c LEFT JOIN orgs o ON o.id=c.org_id WHERE c.id=?""", (int(cid),))
        return self._public(row) if row else None

    def create(self, org_id, name, user):
        """Make a new collector for a client. Returns (public row, full token) - the token is shown only this once."""
        if not org_id or not self.db.one("SELECT id FROM orgs WHERE id=?", (int(org_id),)):
            raise ValueError("Pick a client for this collector.")
        name = (name or "").strip()[:100] or "Collector"
        token = "tkc_" + secrets.token_urlsafe(30)   # ~40 url-safe chars of entropy
        h, prefix = _hash(token), token[:12] + "…"
        cfg = json.dumps({"ranges": [], "interval_min": DEFAULT_INTERVAL_MIN, "snmp": {"enabled": False, "community_count": 0}})
        cid = self.db.run("""INSERT INTO collectors (org_id, name, prefix, token_hash, config, enabled, created_by, created_at)
                             VALUES (?,?,?,?,?,1,?,?)""", (int(org_id), name, prefix, h, cfg, user, time.time()))
        return self.get(cid), token

    @staticmethod
    def _summary(r, kind):
        """One line for the collectors list: what the last DHCP / AD read found."""
        try:
            d = json.loads(r.get(kind + "_data") or "null")
        except (ValueError, TypeError):
            d = None
        if not d:
            return None
        if kind == "dhcp":
            n = sum(len(s.get("scopes") or []) for s in d.get("servers") or [])
            f = dhcp_findings(d)
            return {"text": f"{len(d.get('servers') or [])} server(s), {n} scope(s)", "issues": sum(1 for x in f if x["level"] in ("bad", "warn"))}
        f = ad_findings(d)
        return {"text": f"{d.get('domain') or 'no domain'}: {len(d.get('computers') or [])} computers", "issues": sum(1 for x in f if x["level"] in ("bad", "warn"))}

    def directory(self, cid):
        """The Directory & DHCP view of one collector: last reads with findings."""
        r = self.db.one("SELECT c.*, o.name AS org FROM collectors c LEFT JOIN orgs o ON o.id=c.org_id WHERE c.id=?", (int(cid),))
        if not r:
            return None
        out = {"collector": self._public(r)}
        for kind in ("dhcp", "ad"):
            try:
                d = json.loads(r.get(kind + "_data") or "null")
            except (ValueError, TypeError):
                d = None
            out[kind] = d
            out[kind + "_findings"] = (dhcp_findings(d) if kind == "dhcp" else ad_findings(d)) if d else []
        if out["ad"]:
            now = time.time()
            for c in out["ad"].get("computers") or []:
                lvl, why = os_finding(c.get("os"))
                c["os_level"], c["os_why"] = (lvl, why) if not c["disabled"] else (None, None)
                c["stale"] = bool(not c["disabled"] and (c.get("last_logon") or 0) < now - STALE_DAYS * 86400 and (c.get("created") or 0) < now - 30 * 86400)
            names = {}
            for a in self.db.q("SELECT a.ip, a.hostname FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id WHERE s.org_id=? AND a.hostname IS NOT NULL",
                               (r["org_id"],)):
                names.setdefault(a["hostname"].split(".")[0].lower(), a["ip"])
            for c in out["ad"].get("computers") or []:
                c["ip"] = names.get((c.get("name") or "").lower())
        return out

    def store(self, row, kind, data):
        """Keep the latest DHCP / AD read on the collector (cleaned)."""
        clean = clean_dhcp(data) if kind == "dhcp" else clean_ad(data)
        self.db.run(f"UPDATE collectors SET {kind}_data=?, {kind}_at=? WHERE id=?", (json.dumps(clean), time.time(), row["id"]))
        return clean

    def update(self, cid, name=None, enabled=None, ranges=None, interval_min=None, snmp_enabled=None, communities=None,
               dhcp_enabled=None, dhcp_servers=None, ad_enabled=None):
        row = self.db.one("SELECT * FROM collectors WHERE id=?", (int(cid),))
        if not row:
            return None
        name = (name or row["name"]).strip()[:100] or row["name"]
        en = int(bool(enabled)) if enabled is not None else row["enabled"]
        try:
            cfg = json.loads(row["config"] or "{}")
        except (ValueError, TypeError):
            cfg = {}
        if ranges is not None:
            cfg["ranges"] = [str(x).strip() for x in ranges if str(x).strip()][:200]
        if interval_min is not None:
            try:
                cfg["interval_min"] = max(5, min(1440, int(interval_min)))
            except (ValueError, TypeError):
                pass
        if snmp_enabled is not None or communities is not None:
            snmp = cfg.get("snmp") or {}
            if snmp_enabled is not None:
                snmp["enabled"] = bool(snmp_enabled)
            if communities is not None:
                comms = [str(x).strip() for x in communities if str(x).strip()][:10]
                if self.vault is not None:
                    snmp["communities_enc"] = self._seal_comms(cid, comms)
                    snmp["community_count"] = len(comms)
                    snmp.pop("communities", None)
                else:   # no vault (shouldn't happen in practice): keep working, plaintext
                    snmp["communities"] = comms
            cfg["snmp"] = self._normalize_snmp(cid, snmp)
        if dhcp_enabled is not None or dhcp_servers is not None:
            dh = cfg.get("dhcp") or {}
            if dhcp_enabled is not None:
                dh["enabled"] = bool(dhcp_enabled)
            if dhcp_servers is not None:
                names = [str(x).strip() for x in dhcp_servers if str(x).strip()][:10]
                bad = [x for x in names if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}", x)]
                if bad:
                    raise ValueError(f"Not a server name or address: {bad[0]}")
                dh["servers"] = names
            cfg["dhcp"] = dh
        if ad_enabled is not None:
            cfg["ad"] = {"enabled": bool(ad_enabled)}
        self.db.run("UPDATE collectors SET name=?, enabled=?, config=? WHERE id=?", (name, en, json.dumps(cfg), int(cid)))
        return self.get(cid)

    def delete(self, cid):
        self.db.run("DELETE FROM collectors WHERE id=?", (int(cid),))

    # --- the agent side (the /api/collector routes) --------------------------------------------------------------
    def verify(self, authorization, ip="", agent_version=None):
        """Return the collector row for a valid `Authorization: Bearer <token>`, or None. Records the check-in."""
        if not authorization:
            return None
        parts = authorization.split(None, 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else authorization.strip()
        if not token:
            return None
        row = self.db.one("SELECT * FROM collectors WHERE token_hash=? AND enabled=1", (_hash(token),))
        if not row:
            return None
        self.db.run("UPDATE collectors SET last_seen=?, last_ip=?, agent_version=COALESCE(?, agent_version) WHERE id=?",
                    (time.time(), ip[:64], (agent_version or None), row["id"]))
        return row

    def config_for(self, row):
        """What the agent pulls (over HTTPS, bearer-authed): scan ranges, interval, and SNMP settings incl. the
        community strings (sent only to the agent, never shown on the admin page)."""
        try:
            cfg = json.loads(row["config"] or "{}")
        except (ValueError, TypeError):
            cfg = {}
        snmp = cfg.get("snmp") or {}
        comms = self._open_comms(row["id"], snmp) if self.vault is not None else (snmp.get("communities") or [])
        return {"ranges": cfg.get("ranges") or [], "interval_min": cfg.get("interval_min") or DEFAULT_INTERVAL_MIN,
                "snmp": {"enabled": bool(snmp.get("enabled")), "communities": comms},
                "dhcp": {"enabled": bool((cfg.get("dhcp") or {}).get("enabled")), "servers": (cfg.get("dhcp") or {}).get("servers") or []},
                "ad": {"enabled": bool((cfg.get("ad") or {}).get("enabled"))}, "agent_version": agent_latest_version()}
