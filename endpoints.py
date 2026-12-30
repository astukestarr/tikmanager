"""Connections (Admin > Connections): every system TikManager talks to, and every way in, with what could go wrong.

Built on demand from the saved settings - nothing is contacted. Each connection says where it goes, how (HTTPS, plain
HTTP, WireGuard, UDP syslog ...), what key it carries and when that key expires (from credexpiry), and a list of
findings:

  bad   - a key or password can be read or stolen on the way (plain HTTP / FTP / SMTP, a certificate that isn't checked,
          a router password sent unencrypted), or a key has expired
  warn  - worth fixing: a key in the address, a key with no recorded expiry, an API key usable from anywhere, logs sent
          unencrypted across the internet
  ok    - nothing found

It never returns a secret, a full URL that could hold one, or a key prefix - only host names, ports and yes/no facts.
"""
import ipaddress
import json
import time
import urllib.parse

from engenius import API as ENGENIUS_API
from ubnt import KINDS as NET_KINDS, UNIFI_API

GROUPS = [
    ("services", "Services TikManager signs in to"),
    ("alerts", "Where alerts are sent"),
    ("storage", "Backups and log archives"),
    ("network", "Routers, gateways and log destinations"),
    ("public", "Public data TikManager downloads"),
    ("inbound", "Ways into TikManager"),
]

# Public sources with no key of yours: (what, host, why). All HTTPS, certificate checked.
PUBLIC = [
    ("TikManager updates", "api.github.com / github.com", "new versions, release notes and the community script library"),
    ("RouterOS versions and changelogs", "upgrade.mikrotik.com / mikrotik.com", "which RouterOS versions exist and what changed"),
    ("Vulnerability database", "services.nvd.nist.gov", "CVEs for RouterOS"),
    ("Known bad networks", "www.spamhaus.org / iplists.firehol.org", "Spamhaus DROP and FireHOL Level 1 for blocking"),
    ("Internet outages", "ioda.inetintel.cc.gatech.edu", "outage signals per ISP"),
    ("Maps and addresses", "tile.openstreetmap.org / nominatim / overpass-api.de", "street maps, address lookup and building shapes"),
    ("Connectivity and DNS tests", "1.1.1.1 / cloudflare-dns.com / check-host.net / speed.cloudflare.com", "this server's own address and outside-in port tests"),
    ("Website security grade", "observatory-api.mdn.mozilla.net", "Mozilla Observatory grade of this server's site"),
]


def _private(host):
    try:
        ip = ipaddress.ip_address(str(host).split("%")[0])
        return not ip.is_global
    except ValueError:
        return str(host).endswith((".local", ".lan", ".internal")) or host in ("localhost",)


def _entry(group, what, where, how, auth="", key_id="", findings=(), link=""):
    return {"group": group, "what": what, "where": where, "how": how, "auth": auth, "key_id": key_id,
            "findings": [{"level": lvl, "text": txt} for lvl, txt in findings], "link": link}


def _key_findings(c):
    """Findings for a key from the Keys & expiry list (credexpiry.list())."""
    if not c:
        return []
    if c.get("never"):
        return [("warn", "Its key never expires - a copied key works for ever. Prefer one with an expiry where the service allows it.")]
    if c.get("expires") is None:
        return [("warn", "Its key's expiry isn't recorded - enter it on Keys & expiry so you're warned before it stops working.")]
    if c["days_left"] < 0:
        return [("bad", "Its key has expired.")]
    if c["days_left"] <= 30:
        return [("warn", f"Its key expires in {c['days_left']} day{'s' if c['days_left'] != 1 else ''}.")]
    return []


def build(db, settings, integ, unifi, creds, apikeys, webhooks, logfwd_products=None):
    now = time.time()
    keys = {c["id"]: c for c in creds.list()}
    keyf = lambda cid: _key_findings(keys.get(cid))
    out = []

    # --- services TikManager signs in to ---------------------------------------------------------------------------
    cw = integ.config("cw")
    if integ.configured("cw"):
        out.append(_entry("services", "ConnectWise Manage", cw.get("site", ""), "HTTPS", "API member key (public + private)", "cw:private_key",
                          keyf("cw:private_key"), "admin/integrations"))
    itg = integ.config("itg")
    if itg.get("api_key"):
        region = itg.get("region") or "us"
        out.append(_entry("services", "IT Glue", {"eu": "api.eu.itglue.com", "au": "api.au.itglue.com"}.get(region, "api.itglue.com"), "HTTPS",
                          "API key", "itg:api_key", keyf("itg:api_key"), "admin/integrations"))
    if integ.config("github").get("token"):
        out.append(_entry("services", "GitHub (sharing scripts)", "api.github.com", "HTTPS", "personal access token", "github:token",
                          keyf("github:token"), "admin/integrations"))
    if integ.config("cloudflare").get("token"):
        out.append(_entry("services", "Cloudflare Radar", "api.cloudflare.com", "HTTPS", "API token", "cloudflare:token",
                          keyf("cloudflare:token"), "admin/integrations"))
    if integ.config("ipinfo").get("token"):
        out.append(_entry("services", "IPinfo (country data)", "ipinfo.io", "HTTPS", "token", "ipinfo:token",
                          [("warn", "IPinfo's download takes the token in the address, so it can show up in the logs of any web proxy in "
                                    "between. Prefer a token used only for this.")] + keyf("ipinfo:token"), "admin/integrations"))
    mail = integ.config("mail")
    if integ.configured("mail"):
        if mail.get("provider", "graph") == "graph":
            out.append(_entry("services", "Email through Microsoft 365", "graph.microsoft.com", "HTTPS", "app secret", "mail:client_secret",
                              keyf("mail:client_secret"), "admin/integrations"))
        else:
            sec, host = mail.get("security") or "starttls", mail.get("host") or ""
            f = [("bad", "Email goes to the mail server unencrypted - the password and messages can be read on the way. Use STARTTLS or TLS.")] \
                if sec == "none" and not _private(host) else []
            out.append(_entry("services", "Email (SMTP)", f"{host}:{mail.get('port') or (465 if sec == 'tls' else 587)}",
                              {"tls": "SMTP over TLS", "starttls": "SMTP + STARTTLS", "none": "SMTP, unencrypted"}.get(sec, sec),
                              "password" if mail.get("password") else "none", "mail:password", f + keyf("mail:password"), "admin/integrations"))
    if settings.entra_client_secret:
        out.append(_entry("services", "Microsoft sign-in (Entra ID)", "login.microsoftonline.com", "HTTPS", "app secret", "signin:entra",
                          keyf("signin:entra")))
    if settings.oidc_client_secret:
        iss = urllib.parse.urlsplit(settings.oidc_issuer or "")
        f = [("bad", "The sign-in provider's address is plain HTTP.")] if iss.scheme == "http" else []
        out.append(_entry("services", "Single sign-on (OIDC)", iss.hostname or "", "HTTPS" if iss.scheme != "http" else "HTTP", "client secret",
                          "signin:oidc", f + keyf("signin:oidc")))
    for a in unifi.accounts():
        u = urllib.parse.urlsplit(a["url"] or {"unifi": UNIFI_API, "engenius": ENGENIUS_API}.get(a["kind"], ""))
        f = []
        if u.scheme == "http":
            f.append(("bad", "Plain HTTP - the API key is sent unencrypted."))
        if a.get("pinned"):
            f.append(("ok", "Self-signed certificate, pinned: only that exact certificate is accepted."))
        out.append(_entry("services", f"{NET_KINDS.get(a['kind'], a['kind'])} - {a['name']}", u.hostname or "", "HTTPS" if u.scheme != "http" else "HTTP",
                          "API key" if a.get("key_set") else "no key", f"netacct:{a['id']}", f + keyf(f"netacct:{a['id']}"), "unifi"))

    # --- alert destinations -----------------------------------------------------------------------------------------
    if integ.config("teams").get("webhook"):
        out.append(_entry("alerts", "Microsoft Teams", "Power Automate workflow", "HTTPS", "secret address", "teams:webhook",
                          [("warn", "Anyone with the workflow address can post into the channel - keep it private, and make a new "
                                    "one if it may have been shared.")], "admin/alerts"))
    for h in webhooks._all():
        s = webhooks._secrets(h)
        u = urllib.parse.urlsplit(s.get("url", ""))
        f = []
        if u.scheme == "http":
            f.append(("bad" if (s.get("secret") or s.get("headers")) else "warn",
                      "Plain HTTP - alerts" + (" and the webhook's secret" if (s.get("secret") or s.get("headers")) else "") + " travel unencrypted."))
        if u.query and any(k in u.query.lower() for k in ("key", "token", "secret", "sig", "auth")):
            f.append(("warn", "The address carries a key in it, so it can end up in proxy and server logs."))
        out.append(_entry("alerts", f"Webhook - {h.get('name') or u.hostname}", u.hostname or "", "HTTPS" if u.scheme == "https" else "HTTP",
                          "signing secret" if s.get("secret") else ("header" if s.get("headers") else "none"), "", f + ([] if h.get("on") else [("ok", "turned off")]),
                          "admin/alerts"))

    # --- backups and log archives -------------------------------------------------------------------------------------
    for kind, label, key in (("offsite", "Off-site backup", "kind"), ("archive", "Log archive", "dest")):
        c = integ.config(kind)
        dest = c.get(key) or ""
        if not dest or (kind == "archive" and str(c.get("enabled") or "") not in ("1", "true", "on")):
            continue
        f, where, how = [], "", ""
        if dest in ("ftp", "ftps", "webdav"):
            where = urllib.parse.urlsplit(c.get("url") or "").hostname if dest == "webdav" else c.get("host") or ""
            how = {"ftp": "FTP (unencrypted)", "ftps": "FTPS", "webdav": "WebDAV"}[dest]
            if dest == "ftp":
                f.append(("bad", "Plain FTP - the password and files travel unencrypted (the files themselves are encrypted). Use FTPS or SFTP-capable storage."))
            if dest == "webdav" and (c.get("url") or "").startswith("http://"):
                f.append(("bad", "WebDAV over plain HTTP - the password travels unencrypted."))
            if c.get("verify") == "0" and dest != "ftp":
                f.append(("bad", "The server's certificate isn't checked, so anyone in between can pose as it and take the password."))
        elif dest == "s3":
            ep = c.get("s3_endpoint") or f"s3.{c.get('s3_region') or 'us-east-1'}.amazonaws.com"
            where, how = ep.replace("https://", "").replace("http://", "").strip("/"), "HTTPS (S3)"
            if ep.startswith("http://"):
                f.append(("bad", "The S3 endpoint is plain HTTP."))
        elif dest == "azure":
            where, how = (c.get("az_endpoint") or f"{c.get('az_account')}.blob.core.windows.net").replace("https://", ""), "HTTPS (Azure Blob)"
            if c.get("az_key"):
                f.append(("warn", "Uses the storage account key, which opens the whole account. A SAS token for just this container, with an expiry, is safer."))
        elif dest == "gdrive":
            where, how = "www.googleapis.com", "HTTPS (Google Drive)"
        elif dest == "local":
            where, how = c.get("path") or "", "local folder"
        cid = next((k for k in (f"{kind}:password", f"{kind}:s3_secret_key", f"{kind}:az_sas", f"{kind}:az_key", f"{kind}:g_sa_json") if k in keys), "")
        out.append(_entry("storage", label, where, how, "" if dest == "local" else "password / key", cid, f + keyf(cid), "admin/settings"))

    # --- routers, gateways, log destinations --------------------------------------------------------------------------
    devs = db.q("SELECT id, name, conn_mode, api_tls_port, api_tls_fp, tunnel_ip FROM devices WHERE state='adopted'")
    wg = [d for d in devs if (d["conn_mode"] or "wireguard") != "direct"]
    direct = [d for d in devs if d["conn_mode"] == "direct"]
    if wg:
        out.append(_entry("network", f"Routers through TikManager's tunnel ({len(wg)})", "WireGuard to each router", "REST API inside WireGuard",
                          "a password per router, derived from TikManager's key", "", [("ok", "Encrypted end to end by the WireGuard tunnel.")], "routers"))
    plain = [d for d in direct if not d["api_tls_port"]]
    if direct:
        f = []
        if plain:
            names = ", ".join(d["name"] for d in plain[:6]) + (" ..." if len(plain) > 6 else "")
            f.append(("bad", f"{len(plain)} reached over plain HTTP ({names}) - the router password crosses your network unencrypted unless that "
                             "network is itself encrypted (Netbird, Tailscale, IPsec). Switch them to HTTPS on each router's Settings."))
        unpinned = [d for d in direct if d["api_tls_port"] and not d["api_tls_fp"]]
        if unpinned:
            f.append(("warn", f"{len(unpinned)} on HTTPS without a pinned certificate yet - it's pinned at the next successful connection."))
        out.append(_entry("network", f"Routers reached directly ({len(direct)})", "each router's own address", "REST API over HTTPS / HTTP",
                          "a password per router, derived from TikManager's key", "", f, "routers"))
    gw = (db.one("SELECT COUNT(*) n FROM gateways WHERE state='adopted'") or {}).get("n", 0)
    if gw:
        out.append(_entry("network", f"Ubuntu gateways ({gw})", "WireGuard to each gateway", "inside WireGuard", "per-gateway key", "",
                          [("ok", "Encrypted by the WireGuard tunnel.")], "gateways"))
    names = logfwd_products or {}
    for r in db.q("SELECT * FROM log_forwards WHERE status != 'disabled'"):
        f = []
        tls = r["format"] == "cef-tls"
        how = {"syslog-udp": "syslog over UDP", "cef-udp": "CEF over UDP", "cef-tcp": "CEF over TCP", "cef-tls": "CEF over TLS"}.get(r["format"], r["format"])
        if tls and not r["check_cert"]:
            f.append(("warn", "Encrypted, but the routers don't check the collector's certificate - someone in between could pose as it. "
                              "Import the collector's CA on the routers and turn on Check the collector's certificate."))
        elif tls:
            f.append(("ok", "Encrypted, and the routers check the collector's certificate."))
        elif not _private(r["host"]):
            f.append(("warn", "Router logs go across the internet unencrypted - anyone in between can read them. Send them to a collector on "
                              "the client's network, over a VPN, or use CEF over TLS."))
        out.append(_entry("network", f"Router logs - {r['name']}", f"{r['host']}:{r['port']}", how + ("" if tls else " (unencrypted)"), "none", "", f,
                          f"logfwd/{r['id']}"))

    # --- public data ---------------------------------------------------------------------------------------------
    for what, host, why in PUBLIC:
        out.append(_entry("public", what, host, "HTTPS", "none", "", [("ok", why)]))
    mt = (db.setting("map_tiles", "") or "").strip()
    if mt and mt != "off":
        u = urllib.parse.urlsplit(mt.replace("{", "").replace("}", ""))
        out.append(_entry("public", "Street map tiles (your own server)", u.hostname or "", "HTTPS" if u.scheme == "https" else "HTTP", "none", "",
                          [("warn", "The map tile server is plain HTTP.")] if u.scheme == "http" else []))

    # --- ways in ------------------------------------------------------------------------------------------------
    for k in apikeys.list():
        if not k["enabled"]:
            continue
        f = []
        if k["expired"]:
            f.append(("ok", "expired - refused"))
        elif not k["expires"]:
            f.append(("warn", "Never expires - give it an expiry (Edit > Expires) so a forgotten copy stops working."))
        elif k["expires"] - now < 7 * 86400:
            f.append(("warn", "Expires within a week."))
        if not k["allow_ips"]:
            f.append(("warn", "Usable from any address - limit it to the systems that use it (Edit > Allowed from)."))
        if k["last_used"] and now - k["last_used"] > 90 * 86400:
            f.append(("warn", "Not used for 90 days - delete it if nothing needs it."))
        elif not k["last_used"] and now - (k["created_at"] or now) > 30 * 86400:
            f.append(("warn", "Never used since it was made a month ago - delete it if nothing needs it."))
        if "mcp" in k["scopes"]:
            f.append(("ok", "AI assistants (MCP): what it reads goes to the assistant's AI provider - keep its scopes to what's needed."))
        out.append(_entry("inbound", f"API key - {k['name']}", ", ".join(k["allow_ips"]) or "any address", "HTTPS /api/v1",
                          "read-only: " + ", ".join(k["scopes"]), "", f, "admin/api"))
    n = db.one("SELECT COUNT(*) AS n FROM guest_networks WHERE portal='click' AND status != 'removing'")["n"]
    if n:
        out.append(_entry("inbound", "Guest splash pages (routers download them)", "/guest-pages/...", "HTTP(S), no sign-in",
                          "a signed address per guest network", "",
                          [("ok", f"{n} guest network(s) with a splash page. Only the page a guest sees anyway is served, and only at its signed address.")], "guestnet"))
    for r in db.q("SELECT s.*, o.name AS org FROM scan_access s LEFT JOIN orgs o ON o.id=s.org_id WHERE s.status != 'removing'"):
        out.append(_entry("inbound", f"Scanner access - {r['org']}", ", ".join(json.loads(r["sources"] or "[]")), "HTTPS (router REST API)",
                          f"read-only router user '{r['username']}'", "",
                          [("ok", "Read-only (no passwords or keys), and only from the scanner's addresses.")], "scanaccess"))
    for c in db.q("SELECT name, enabled, last_seen FROM collectors WHERE enabled=1"):
        f = [("warn", "Hasn't reported for 30 days - remove it if the box is gone (its key still works).")] \
            if not c["last_seen"] or now - c["last_seen"] > 30 * 86400 else []
        out.append(_entry("inbound", f"Collector - {c['name']}", "the client's network", "HTTPS", "collector key", "", f))

    rank = {"bad": 2, "warn": 1, "ok": 0}
    for e in out:
        e["level"] = max((rank[f["level"]] for f in e["findings"]), default=0)
        e["level"] = {2: "bad", 1: "warn", 0: "ok"}[e["level"]]
    summary = {lvl: sum(1 for e in out if e["level"] == lvl) for lvl in ("bad", "warn", "ok")}
    return {"groups": [{"id": g, "label": lbl} for g, lbl in GROUPS], "connections": out, "summary": summary}
