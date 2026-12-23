"""Outbound read API tokens (Admin > API access).

Other systems pull data from TikManager over `/api/v1/...` using a bearer token instead of a user session. Keys are:
- created by an administrator, shown **once** in full, then only ever shown by their prefix (e.g. `tk_ab12cd…`),
- stored as a SHA-256 hash (the token itself is never kept), so a leaked database can't be used to call the API,
- scoped to a set of read areas (see SCOPES) - a key only reads what it was granted,
- read-only: every `/api/v1` route is a GET; nothing here can change a router, a ticket or a setting.

Kept generic for the public build (astukestarr/tikmanager): no company-specific anything, same as the rest of TikManager.
"""
import hashlib
import ipaddress
import json
import secrets
import threading
import time

# Each scope unlocks one read area of the API. Keep these generic and stable - they're part of the public contract.
SCOPES = {
    "devices": "Routers and their status, inventory and health",
    "clients": "Clients (organisations) and their router counts",
    "alerts": "Open alerts",
    "health": "Fleet summary counts",
    "ipam": "IPAM locations, racks and their device layout",
    "metrics": "Prometheus metrics at /api/v1/metrics (for Prometheus, Grafana Agent or Zabbix)",
    "mcp": "AI assistants over MCP at /api/v1/mcp (read-only tools; each tool also needs the scope it reads)",
}


MAX_DAYS = 3650
EXPIRING_DAYS = 7    # alert this long before a key stops working


class KeyRefused(Exception):
    """A real key, used where or when it may not be: the message says why (the caller holds the token already)."""


def parse_ips(text):
    """'10.0.0.5, 203.0.113.0/24 ...' (commas, spaces or lines) -> the canonical list. Raises ValueError on a bad entry."""
    out = []
    for part in str(text or "").replace(",", " ").split():
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"'{part[:60]}' isn't an IP address or network (like 203.0.113.10 or 203.0.113.0/24).") from None
        s = str(net.network_address) if net.num_addresses == 1 else str(net)
        if s not in out:
            out.append(s)
    if len(out) > 20:
        raise ValueError("At most 20 addresses or networks per key.")
    return out


def ip_allowed(ip, allowed):
    try:
        a = ipaddress.ip_address(str(ip or "").split("%")[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    for n in allowed:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            pass
    return False


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class ApiKeys:
    def __init__(self, db):
        self.db = db
        self.lock = threading.Lock()

    # --- management (administrators, through the normal session API) ---------------------------------------------
    def list(self):
        """Every key, without any secret - safe to show on the admin page."""
        return [self._public(r) for r in self.db.q("SELECT * FROM api_keys ORDER BY name")]

    @staticmethod
    def _public(r):
        r = dict(r)
        exp = r.get("expires")
        return {"id": r["id"], "name": r["name"], "prefix": r["prefix"], "scopes": json.loads(r.get("scopes") or "[]"),
                "enabled": bool(r["enabled"]), "created_by": r.get("created_by"), "created_at": r.get("created_at"),
                "last_used": r.get("last_used"), "last_ip": r.get("last_ip"), "calls": r.get("calls") or 0,
                "expires": exp, "expired": bool(exp and exp < time.time()),
                "allow_ips": [x for x in (r.get("allow_ips") or "").split("\n") if x],
                "denied_ip": r.get("denied_ip"), "denied_at": r.get("denied_at"), "denied_why": r.get("denied_why")}

    @staticmethod
    def _expiry(days):
        """Days from now -> a timestamp; 0 / '' / 'never' -> None."""
        if days in (None, "", 0, "0", "never"):
            return None
        try:
            d = int(days)
        except (TypeError, ValueError):
            raise ValueError("Pick when the key expires.") from None
        if not 1 <= d <= MAX_DAYS:
            raise ValueError(f"A key can last between 1 and {MAX_DAYS} days.")
        return time.time() + d * 86400

    def create(self, name, scopes, user, expires_days=365, allow_ips=""):
        """Make a new key. Returns (public row, full token) - the token is the only time the caller ever sees it."""
        name = (name or "").strip()[:100] or "API key"
        scopes = self._clean_scopes(scopes)
        exp, allow = self._expiry(expires_days), parse_ips(allow_ips)
        token = "tk_" + secrets.token_urlsafe(30)   # ~40 url-safe chars of entropy
        h, prefix = _hash(token), token[:11] + "…"
        kid = self.db.run("""INSERT INTO api_keys (name, prefix, token_hash, scopes, enabled, created_by, created_at, expires, allow_ips)
                             VALUES (?,?,?,?,1,?,?,?,?)""", (name, prefix, h, json.dumps(scopes), user, time.time(), exp, "\n".join(allow)))
        return self._public(self.db.one("SELECT * FROM api_keys WHERE id=?", (kid,))), token

    def update(self, kid, name=None, scopes=None, enabled=None, expires_days=None, allow_ips=None):
        """expires_days: None = leave it, 0 / 'never' = no expiry, N = N days from now (renewing a key)."""
        row = self.db.one("SELECT * FROM api_keys WHERE id=?", (int(kid),))
        if not row:
            return None
        name = (name or row["name"]).strip()[:100] or row["name"]
        sc = json.dumps(self._clean_scopes(scopes)) if scopes is not None else row["scopes"]
        en = int(bool(enabled)) if enabled is not None else row["enabled"]
        exp = self._expiry(expires_days) if expires_days is not None else row["expires"]
        allow = "\n".join(parse_ips(allow_ips)) if allow_ips is not None else row["allow_ips"]
        self.db.run("UPDATE api_keys SET name=?, scopes=?, enabled=?, expires=?, allow_ips=? WHERE id=?", (name, sc, en, exp, allow, int(kid)))
        return self._public(self.db.one("SELECT * FROM api_keys WHERE id=?", (int(kid),)))

    def delete(self, kid):
        self.db.run("DELETE FROM api_keys WHERE id=?", (int(kid),))

    @staticmethod
    def _clean_scopes(scopes):
        out = [s for s in (scopes or []) if s in SCOPES]
        if not out:   # never "nothing ticked = everything": a key with no scope would quietly read it all
            raise ValueError("Pick at least one thing this key may read.")
        return out

    # --- authentication (the /api/v1 routes) ---------------------------------------------------------------------
    def verify(self, authorization, ip=""):
        """Return the key row for a valid `Authorization: Bearer <token>` header, or None. Records the use."""
        if not authorization:
            return None
        parts = authorization.split(None, 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else authorization.strip()
        if not token:
            return None
        row = self.db.one("SELECT * FROM api_keys WHERE token_hash=? AND enabled=1", (_hash(token),))
        if not row:
            return None
        now, ip = time.time(), str(ip or "")[:64]
        allowed = [x for x in (row["allow_ips"] or "").split("\n") if x]
        why = None
        if row["expires"] and row["expires"] < now:
            why = "expired"
        elif allowed and not ip_allowed(ip, allowed):
            why = "address not allowed"
        if why:   # a stolen key used from somewhere else, or a forgotten one: recorded for the admin page and an alert
            if row["denied_ip"] != ip or now - (row["denied_at"] or 0) > 60:
                self.db.run("UPDATE api_keys SET denied_ip=?, denied_at=?, denied_why=? WHERE id=?", (ip, now, why, row["id"]))
            if why == "expired":
                raise KeyRefused(f"This API key expired on {time.strftime('%Y-%m-%d', time.localtime(row['expires']))} - renew it on Admin > API access.")
            raise KeyRefused(f"This API key can't be used from {ip} - it's limited to certain addresses (Admin > API access).")
        try:
            seen = json.loads(row["ips_seen"] or "[]")
        except ValueError:
            seen = []
        if ip and ip not in seen:
            # a first-time address is worth a look (a copied key) - unless the key is pinned to addresses anyway
            new = bool(seen) and not allowed
            seen = (seen + [ip])[-20:]
            self.db.run("UPDATE api_keys SET ips_seen=?" + (", new_ip=?, new_ip_at=?" if new else "") + " WHERE id=?",
                        (json.dumps(seen), *((ip, now) if new else ()), row["id"]))
        self.db.run("UPDATE api_keys SET last_used=?, last_ip=?, calls=calls+1 WHERE id=?", (now, ip, row["id"]))
        return row

    def flagged(self, now=None):
        """For alerts: (key id, what, title, detail) - used from a new address or refused in the last hour, or
        expiring within EXPIRING_DAYS / expired in the last week."""
        now = now or time.time()
        out = []
        for r in self.db.q("SELECT * FROM api_keys WHERE enabled=1"):
            n = r["name"]
            if r["new_ip_at"] and r["new_ip_at"] > now - 3600:
                out.append((r["id"], "new", f"API key '{n}' used from a new address ({r['new_ip']})",
                            f"The API key '{n}' ({r['prefix']}) was used from {r['new_ip']}, an address it hasn't been used from before. "
                            "Fine if the system using it moved; otherwise someone may have a copy - revoke it on Admin > API access "
                            "and give the system a new key, limited to its address."))
            if r["denied_at"] and r["denied_at"] > now - 3600:
                why = "after it expired" if r["denied_why"] == "expired" else "from an address it isn't allowed"
                out.append((r["id"], "refused", f"API key '{n}' refused {why} ({r['denied_ip']})",
                            f"Someone used the API key '{n}' ({r['prefix']}) from {r['denied_ip']} {why}; TikManager refused it. "
                            + ("If the system still needs it, renew the key on Admin > API access." if r["denied_why"] == "expired" else
                               "If that address is yours, add it to the key's allowed addresses; if not, the key has leaked - revoke it.")))
            exp = r["expires"]
            if exp and now - 7 * 86400 < exp < now + EXPIRING_DAYS * 86400:
                when = f"expired on {time.strftime('%Y-%m-%d', time.localtime(exp))}" if exp < now else \
                       f"expires on {time.strftime('%Y-%m-%d', time.localtime(exp))}"
                out.append((r["id"], "expiry", f"API key '{n}' {when}",
                            f"The API key '{n}' ({r['prefix']}) {when}. Renew it on Admin > API access (Edit > Expires) to keep the "
                            "system that uses it working, or revoke it if nothing does."))
        return out
