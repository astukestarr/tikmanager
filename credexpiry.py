"""Expiry tracker for the keys, tokens and secrets TikManager uses to reach other services (Admin > Keys & expiry).

Most services don't tell you when an API credential runs out - things just stop working one morning. This keeps one
list of every credential TikManager holds, with when it was made and when it expires:

- read from the service itself where it can say:
  - GitHub tokens: the `github-authentication-token-expiration` header on any call (classic tokens may never expire).
  - Cloudflare API tokens: `/user/tokens/verify` -> `expires_on`.
  - Microsoft Entra app secrets (sign-in, email through Microsoft 365): Graph `applications(appId=...)` ->
    `passwordCredentials` (matched by the secret's first characters, its "hint"). Needs the app to have the
    Application.Read.All application permission; without it, the date is entered by hand.
  - Azure SAS tokens: the `se=` (signed expiry) inside the token.
- otherwise entered by the person who made it (created / expires / never), which is all TikManager can know.

A credential is recognised by a short fingerprint of its value, never the value: replace a key and its dates are
cleared, because they belonged to the old one. Nothing here stores or returns a secret.

Where it was used from: for the Microsoft apps (sign-in, email), Entra's sign-in log records every time the app signed
in with its secret and from which address. Each hour TikManager reads that log (needs AuditLog.Read.All and an Entra ID
P1 / P2 licence) and flags any sign-in that didn't come from TikManager's own internet address - a copied secret. The
other services TikManager uses (ConnectWise, IT Glue, GitHub, UniFi ...) don't offer this through their APIs.
"""
import hashlib
import json
import re
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from ubnt import KINDS as NET_KINDS
from version import __version__

UA = f"TikManager/{__version__}"
CHECK_EVERY = 86400   # read dates from the services once a day
USE_EVERY = 3600      # read Microsoft's sign-in log every hour
GRAPH_SIGNINS = "https://graph.microsoft.com/beta/auditLogs/signIns"

# integration kind -> [(secret field, what it is, how its expiry can be read)]
INTEGRATION_SECRETS = {
    "cw": [("private_key", "ConnectWise Manage API key", None)],
    "itg": [("api_key", "IT Glue API key", None)],
    "teams": [("webhook", "Teams workflow URL", None)],
    "github": [("token", "GitHub token", "github")],
    "ipinfo": [("token", "IPinfo token", None)],
    "cloudflare": [("token", "Cloudflare API token", "cloudflare")],
    "mail": [("client_secret", "Microsoft 365 email: app client secret", "graph_mail"), ("password", "Email (SMTP) password", None)],
    "offsite": [("password", "Off-site backup: server password", None), ("s3_secret_key", "Off-site backup: S3 secret key", None),
                ("az_sas", "Off-site backup: Azure SAS token", "sas"), ("az_key", "Off-site backup: Azure storage key", None),
                ("g_sa_json", "Off-site backup: Google service account key", None)],
    "archive": [("password", "Log archive: server password", None), ("s3_secret_key", "Log archive: S3 secret key", None),
                ("az_sas", "Log archive: Azure SAS token", "sas"), ("az_key", "Log archive: Azure storage key", None),
                ("g_sa_json", "Log archive: Google service account key", None)],
}
WHERE = {"cw": "Admin > Integrations > ConnectWise", "itg": "Admin > Integrations > IT Glue", "teams": "Admin > Integrations > Teams",
         "github": "Admin > Integrations > GitHub", "ipinfo": "Admin > Integrations > IPinfo", "cloudflare": "Admin > Integrations > Cloudflare",
         "mail": "Admin > Integrations > Email", "offsite": "Admin > Settings > Off-site backup", "archive": "Admin > Settings > Log archive"}


def _fp(value):
    return hashlib.sha256(str(value).encode()).hexdigest()[:16]


def _ts(text):
    """An ISO / GitHub-style date -> epoch seconds, or None."""
    t = str(text or "").strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
    if not t:
        return None
    for f in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d"):
        try:
            d = datetime.strptime(re.sub(r"\.(\d{6})\d+", r".\1", t), f)
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
    return None


class CheckError(Exception):
    pass


class CredExpiry:
    def __init__(self, db, integ, unifi, settings):
        self.db, self.integ, self.unifi, self.s = db, integ, unifi, settings
        self.lock = threading.Lock()
        self._own, self._own_at = set(), 0

    # --- what TikManager holds ------------------------------------------------------------------------------------
    def _present(self):
        """[{id, service, what, where, method, value, ctx}] - every credential that is set now. value never leaves here."""
        out = []
        for kind, fields in INTEGRATION_SECRETS.items():
            c = self.integ.config(kind)
            if kind == "mail" and c.get("provider", "graph") != "graph":
                fields = [f for f in fields if f[0] == "password"]
            elif kind == "mail":
                fields = [f for f in fields if f[0] == "client_secret"]
            for field, what, method in fields:
                if c.get(field):
                    out.append({"id": f"{kind}:{field}", "service": what.split(":")[0].split(" API")[0], "what": what,
                                "where": WHERE[kind], "method": method, "value": c[field], "ctx": c})
        if self.s.entra_client_secret:
            out.append({"id": "signin:entra", "service": "Microsoft sign-in", "what": "Microsoft sign-in: app client secret",
                        "where": "the settings file (ENTRA_CLIENT_SECRET)", "method": "graph_signin", "value": self.s.entra_client_secret, "ctx": {}})
        if self.s.oidc_client_secret:
            out.append({"id": "signin:oidc", "service": "OIDC sign-in", "what": "OIDC sign-in: client secret",
                        "where": "the settings file (OIDC_CLIENT_SECRET)", "method": None, "value": self.s.oidc_client_secret, "ctx": {}})
        for a in self.db.q("SELECT * FROM net_accounts ORDER BY name"):
            key = (self.unifi._secret(a) or {}).get("key") if self.unifi else None
            if key:
                label = {"unifi": "UniFi Site Manager API key", "uisp": "UISP API token", "engenius": "EnGenius Cloud API key"}[a["kind"]]
                out.append({"id": f"netacct:{a['id']}", "service": NET_KINDS[a["kind"]],
                            "what": f"{label} - {a['name']}", "where": "Admin > Integrations > UniFi, UISP & EnGenius", "method": None, "value": key, "ctx": {}})
        return out

    def _row(self, cid):
        return self.db.one("SELECT * FROM cred_dates WHERE id=?", (cid,))

    def list(self):
        """For the admin page: every credential with its dates, never its value."""
        now, out = time.time(), []
        for c in self._present():
            r = self._row(c["id"])
            if r and r["fp"] != _fp(c["value"]):
                r = None   # replaced since: the dates were the old one's
            exp = r["expires"] if r else None
            out.append({"id": c["id"], "service": c["service"], "what": c["what"], "where": c["where"],
                        "auto": bool(c["method"]), "created": r["created"] if r else None, "expires": exp,
                        "never": bool(r and r["never"]), "source": r["source"] if r else None,
                        "checked_at": r["checked_at"] if r else None, "error": r["error"] if r else None, "note": (r["note"] if r else "") or "",
                        "watch": c["method"] in ("graph_mail", "graph_signin"),
                        "last_ip": r["last_ip"] if r else None, "last_use": r["last_use"] if r else None,
                        "odd_ip": r["odd_ip"] if r else None, "odd_at": r["odd_at"] if r else None, "odd_ok": bool(r and r["odd_ok"]),
                        "use_error": r["use_error"] if r else None, "use_checked": r["use_checked"] if r else None,
                        "days_left": None if not exp else int((exp - now) // 86400)})
        out.sort(key=lambda x: (x["expires"] is None and not x["never"], x["never"], x["expires"] or 0))
        return out

    # --- dates entered by a person ----------------------------------------------------------------------------------
    def set_manual(self, cid, created=None, expires=None, never=False, note=""):
        c = next((x for x in self._present() if x["id"] == cid), None)
        if not c:
            raise ValueError("That key isn't set up in TikManager any more.")
        noon = lambda d: _ts(f"{d}T12:00:00Z") if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(d)) else _ts(d)   # a day, the same day everywhere
        cr, ex = noon(created) if created else None, None if never else (noon(expires) if expires else None)
        if created and cr is None or (expires and not never and ex is None):
            raise ValueError("Dates are like 2026-12-31.")
        if cr and ex and ex < cr:
            raise ValueError("It can't expire before it was made.")
        self.db.run("""INSERT INTO cred_dates (id, fp, created, expires, never, source, note) VALUES (?,?,?,?,?,'manual',?)
                       ON CONFLICT(id) DO UPDATE SET fp=excluded.fp, created=excluded.created, expires=excluded.expires,
                       never=excluded.never, source='manual', note=excluded.note, error=NULL""",
                    (cid, _fp(c["value"]), cr, ex, int(bool(never)), str(note or "")[:200]))
        return c["what"]

    # --- dates read from the services ----------------------------------------------------------------------------
    def check_all(self, force=False):
        """Read expiry dates from every service that can say. A date someone entered is only replaced by one read."""
        done = 0
        for c in self._present():
            if not c["method"]:
                continue
            r = self._row(c["id"])
            fp = _fp(c["value"])
            if not force and r and r["fp"] == fp and (r["checked_at"] or 0) > time.time() - CHECK_EVERY + 600:
                continue
            try:
                created, expires, never = self._read(c)
                self.db.run("""INSERT INTO cred_dates (id, fp, created, expires, never, source, checked_at, error)
                               VALUES (?,?,?,?,?,'auto',?,NULL) ON CONFLICT(id) DO UPDATE SET fp=excluded.fp,
                               created=COALESCE(excluded.created, cred_dates.created), expires=excluded.expires,
                               never=excluded.never, source='auto', checked_at=excluded.checked_at, error=NULL""",
                            (c["id"], fp, created, expires, int(never), time.time()))
                done += 1
            except CheckError as e:
                keep = r and r["fp"] == fp   # keep dates someone entered for this same key
                self.db.run("""INSERT INTO cred_dates (id, fp, checked_at, error) VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                               fp=excluded.fp, checked_at=excluded.checked_at, error=excluded.error""" +
                            ("" if keep else ", created=NULL, expires=NULL, never=0, source=NULL"),
                            (c["id"], fp, time.time(), str(e)[:300]))
            except Exception:  # noqa: BLE001 - one service failing never stops the others
                traceback.print_exc()
        return done

    def _read(self, c):
        """(created, expires, never) for one credential, from its service."""
        if self.s.dev and str(c["value"]) == "demo":
            raise CheckError("Demo value - nothing to read.")
        m = c["method"]
        if m == "github":
            h = self._http("https://api.github.com/rate_limit", {"Authorization": f"Bearer {c['value']}",
                                                                  "Accept": "application/vnd.github+json"})[1]
            exp = h.get("github-authentication-token-expiration")
            return None, _ts(exp), not exp
        if m == "cloudflare":
            body = self._http("https://api.cloudflare.com/client/v4/user/tokens/verify", {"Authorization": f"Bearer {c['value']}"})[0]
            res = (json.loads(body or b"{}").get("result") or {})
            return _ts(res.get("not_before")), _ts(res.get("expires_on")), not res.get("expires_on")
        if m == "sas":
            q = urllib.parse.parse_qs(str(c["value"]).lstrip("?"))
            se, st = (q.get("se") or [None])[0], (q.get("st") or [None])[0]
            if not se:
                raise CheckError("This SAS token has no expiry (se=) in it - check it's the whole token.")
            return _ts(st), _ts(se), False
        if m in ("graph_mail", "graph_signin"):
            return self._graph_secret(*self._graph_app(c), c["value"])
        raise CheckError("TikManager can't read this one's expiry.")

    def _graph_app(self, c):
        """(tenant, app id) of a Microsoft credential."""
        if c["method"] == "graph_mail":
            return c["ctx"].get("tenant_id"), c["ctx"].get("client_id")
        return self.s.entra_tenant_id, self.s.entra_client_id

    def _graph_token(self, tenant, client_id, secret):
        if not tenant or not client_id:
            raise CheckError("The tenant or app (client) id isn't set.")
        body = urllib.parse.urlencode({"client_id": client_id, "client_secret": secret, "grant_type": "client_credentials",
                                       "scope": "https://graph.microsoft.com/.default"}).encode()
        try:
            return json.loads(self._http(f"https://login.microsoftonline.com/{urllib.parse.quote(tenant)}/oauth2/v2.0/token",
                                         {"Content-Type": "application/x-www-form-urlencoded"}, body)[0])["access_token"]
        except CheckError as e:
            raise CheckError(f"Microsoft didn't accept the secret ({e}) - it may have expired already.") from None

    def _graph_secret(self, tenant, client_id, secret):
        tok = self._graph_token(tenant, client_id, secret)
        try:
            app = json.loads(self._http(f"https://graph.microsoft.com/v1.0/applications(appId='{urllib.parse.quote(client_id)}')"
                                        "?$select=passwordCredentials", {"Authorization": f"Bearer {tok}"})[0])
        except CheckError as e:
            if "403" in str(e):
                raise CheckError("To read this date by itself, give the app the Microsoft Graph application permission "
                                 "Application.Read.All (with admin consent) - or enter the date from the app's Certificates & secrets page.") from None
            raise
        for p in app.get("passwordCredentials") or []:
            if p.get("hint") and str(secret).startswith(p["hint"]):
                return _ts(p.get("startDateTime")), _ts(p.get("endDateTime")), not p.get("endDateTime")
        raise CheckError("The app has no secret matching this one - was it replaced in Entra?")

    @staticmethod
    def _http(url, headers, data=None):
        req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **headers})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.read(1_000_000), {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            raise CheckError(f"the service answered {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise CheckError(f"couldn't reach the service: {getattr(e, 'reason', e)}") from None

    # --- where Microsoft app secrets were used from ----------------------------------------------------------------
    def own_ips(self):
        """TikManager's own internet addresses (IPv4 and, if it has one, IPv6), as Microsoft sees them."""
        if time.time() - self._own_at < 3600 and self._own:
            return self._own
        got = set()
        for url in ("https://1.1.1.1/cdn-cgi/trace", "https://[2606:4700:4700::1111]/cdn-cgi/trace"):
            try:
                body = self._http(url, {})[0].decode("utf-8", "replace")
                got |= {ln[3:].strip() for ln in body.splitlines() if ln.startswith("ip=")}
            except CheckError:
                pass
        if got:
            self._own, self._own_at = got, time.time()
        return self._own

    def check_use(self, force=False):
        """Read each Microsoft app's sign-ins (made with a secret, not a person) since the last look, and remember the
        newest one, and the newest one that didn't come from TikManager."""
        own = None
        for c in self._present():
            if c["method"] not in ("graph_mail", "graph_signin") or (self.s.dev and str(c["value"]) == "demo"):
                continue
            r, fp = self._row(c["id"]), _fp(c["value"])
            if not force and r and (r["use_checked"] or 0) > time.time() - USE_EVERY + 120:
                continue
            own = own if own is not None else self.own_ips()
            since = max((r["use_checked"] or 0) - 600 if r else 0, time.time() - 7 * 86400)
            try:
                tenant, app = self._graph_app(c)
                tok = self._graph_token(tenant, app, c["value"])
                when = datetime.fromtimestamp(since, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                q = urllib.parse.urlencode({"$filter": f"appId eq '{app}' and signInEventTypes/any(t: t eq 'servicePrincipal') "
                                                      f"and createdDateTime ge {when}", "$top": "500"})
                try:
                    rows = json.loads(self._http(f"{GRAPH_SIGNINS}?{q}", {"Authorization": f"Bearer {tok}"})[0]).get("value") or []
                except CheckError as e:
                    if "403" in str(e):
                        raise CheckError("Microsoft's sign-in log can't be read: the app needs the Microsoft Graph application permission "
                                         "AuditLog.Read.All (with admin consent), and the tenant an Entra ID P1 or P2 licence.") from None
                    raise
                rows.sort(key=lambda x: x.get("createdDateTime") or "")
                last = rows[-1] if rows else None
                odd = [x for x in rows if x.get("ipAddress") and own and x["ipAddress"] not in own]
                o = odd[-1] if odd else None
                self.db.run("INSERT OR IGNORE INTO cred_dates (id, fp) VALUES (?,?)", (c["id"], fp))
                self.db.run("UPDATE cred_dates SET use_checked=?, use_error=NULL" +
                            (", last_ip=?, last_use=?" if last else "") + (", odd_ip=?, odd_at=?, odd_ok=?" if o else "") + " WHERE id=?",
                            (time.time(), *((last.get("ipAddress"), _ts(last.get("createdDateTime"))) if last else ()),
                             *((o["ipAddress"], _ts(o.get("createdDateTime")), int(not (o.get("status") or {}).get("errorCode"))) if o else ()),
                             c["id"]))
            except CheckError as e:
                self.db.run("INSERT OR IGNORE INTO cred_dates (id, fp) VALUES (?,?)", (c["id"], fp))
                self.db.run("UPDATE cred_dates SET use_checked=?, use_error=? WHERE id=?", (time.time(), str(e)[:300], c["id"]))
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def used_elsewhere(self, hours=24):
        """[(id, title, detail)] - a Microsoft app secret used (or tried) from an address that isn't TikManager's."""
        out, since = [], time.time() - hours * 3600
        for c in self.list():
            if not c["odd_at"] or c["odd_at"] < since:
                continue
            at = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["odd_at"]))
            did = "signed in" if c["odd_ok"] else "tried to sign in"
            out.append((c["id"], f"{c['what']}: {did} from {c['odd_ip']}, not TikManager",
                        f"Microsoft's sign-in log shows the app behind TikManager's {c['what']} {did} with its secret from {c['odd_ip']} at "
                        f"{at} - TikManager's own address is {', '.join(sorted(self.own_ips())) or 'unknown'}. If nothing else of yours "
                        "uses this app, its secret has been copied: in Microsoft Entra (App registrations > Certificates & secrets) "
                        f"delete that secret, make a new one, and save it in {c['where']}."))
        return out

    # --- alerts + background --------------------------------------------------------------------------------------
    def expiring(self, days):
        """[(id, title, detail)] for credentials expiring within `days`, or expired."""
        out = []
        for c in self.list():
            if c["never"] or c["expires"] is None or c["days_left"] > days:
                continue
            when = time.strftime("%Y-%m-%d", time.localtime(c["expires"]))
            gone = c["days_left"] < 0
            out.append((c["id"], f"{c['what']} {'expired on' if gone else 'expires on'} {when}",
                        f"TikManager's {c['what']} {'expired on ' + when + ' - what uses it has stopped working' if gone else 'expires on ' + when}. "
                        f"Make a new one with the service, save it in {c['where']}, and its new date is "
                        + ("read by itself." if c["auto"] else "entered on Admin > Keys & expiry.")))
        return out

    def start(self):
        def loop():
            time.sleep(120)
            while True:
                for job in (self.check_all, self.check_use):
                    try:
                        job()
                    except Exception:  # noqa: BLE001
                        traceback.print_exc()
                time.sleep(3600)   # check_all itself only re-reads each credential once a day
        threading.Thread(target=loop, daemon=True, name="credexpiry").start()
