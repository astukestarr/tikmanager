"""Ubiquiti networks: UniFi (unifi.ui.com, Site Manager API) and UISP (a UISP server's NMS API) connections, their sites and
devices, each site assigned to a TikManager client.

Connections (net_accounts) - added on Admin > Integrations > UniFi & UISP by an administrator:
- kind "unifi": an API key from unifi.ui.com > Settings > API (Site Manager API, read-only).
- kind "uisp": the UISP server's address + an API token (UISP > Settings > Users > API tokens - a read-only one is enough).
- owner: your MSP account (org_id NULL - assign each site to a client on the UniFi / UISP page), or one client's own account
  (org_id set - everything in it belongs to that client).
Secrets are sealed with the vault ("netacct:<id>") and never sent back to the browser. A UISP server with a self-signed
certificate can be trusted by pinning its certificate (SHA-256 of the certificate taken when the connection is saved) -
verification is never simply switched off.

Every 10 minutes (and on "Sync now") each connection's sites and devices are read into net_sites / net_devices.
- UniFi: devices come per console, not per site. One site on the console: they're that site's. Several sites (a
  self-hosted / Cloud Key network server): matched through the console's Network integration API via Ubiquiti's cloud
  connector where supported, and by the site's gateway MAC; the rest stay on the console (technicians only).
- UISP: every device names its site. Sites of type "endpoint" (subscriber locations) are kept, marked as such.
Health per site: devices online / offline (and since when), firmware updates, plus what the platform reports (UniFi:
clients, ISP, WAN uptime, internet issues). Alerts: one "site has offline devices" alert per site (alerts.py).
The one change TikManager makes on UniFi: guest SSIDs (guest_ssid / guest_ssid_remove, for Router Wizard > Guest network)
- a Wi-Fi broadcast on the MikroTik's guest VLAN, and a VLAN-only network for it if the site has none; nothing else.
A third kind, "engenius" (EnGenius Cloud, read-only), is read by engenius.py and handled the same from there on.
In dev mode the key "demo" returns sample data instead of calling Ubiquiti.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import random
import re
import socket
import ssl
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

UNIFI_API = "https://api.ui.com"
SYNC_SECONDS = 600
MAX_BODY = 20 * 1024 * 1024          # per response
MAX_SITES, MAX_DEVICES = 2000, 10000  # per connection - a client's own server can't fill TikManager's database


def txt(v, n=200):
    """Text from the platform (a client's own server may send anything): a string, no control characters, bounded."""
    if v is None or isinstance(v, (dict, list)):
        return None
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(v))[:n] or None


def plain(v, n=80):
    """A name safe for alert text (Teams cards render markdown, tickets and webhooks show it): no markup or line breaks."""
    s = re.sub(r"(?i)[a-z][a-z0-9+.-]*://", "", txt(v, n) or "")   # no clickable links either
    return re.sub(r"[\[\]()<>*_`#|~\\!]", " ", s).strip()


KINDS = {"unifi": "UniFi", "uisp": "UISP", "engenius": "EnGenius"}


def _host(url):
    """scheme://host:port of a URL, lower case - what decides where a request (and its token) goes."""
    u = urllib.parse.urlparse(str(url or ""))
    return f"{u.scheme}://{(u.hostname or '').lower()}:{u.port or ''}"

class NetError(Exception):
    pass


def macnorm(m):
    return re.sub(r"[^0-9a-f]", "", str(m or "").lower())


def num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def online(status):
    return str(status or "").lower() in ("online", "active", "connected")


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ALLOW_DOC = False   # dev mode: the simulated routers and demo data use the documentation ranges as "public" addresses


def public(ip):
    """The address if it's a public (internet) IP, else None."""
    try:
        a = ipaddress.ip_address(str(ip or "").split("/")[0].strip())
        return str(a) if a.is_global or (ALLOW_DOC and any(a in n for n in DOC_NETS)) else None
    except ValueError:
        return None


def public_in(obj, depth=0):
    """Public IPs found anywhere in a statistics block (UniFi's wans / gateway shapes vary by version) - only keys that
    name an address (externalIp, wanIp, ipAddress ...)."""
    out = []
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out += public_in(v, depth + 1)
            elif re.search(r"ip(addr(ess)?)?s?$|externalip|wanip|publicip", str(k), re.I) and public(v):
                out.append(public(v))
    elif isinstance(obj, list):
        for v in obj[:20]:
            out += public_in(v, depth + 1)
    return out


# --- platform clients: each returns (sites, devices) in one shape ------------------------------------------------------------
#   site:   {ext, name, internal, console, gateway_mac, type, stats}
#   device: {ext, site_ext | None, host, mac, name, model, ip, status, version, update, is_console, startup,
#            and where the platform says: kind (ap / switch / gateway / pdu / camera), license (expired / soon), license_until}

class UnifiClient:
    def __init__(self, key, demo=False):
        self.key, self.demo = key, demo

    def _call(self, path, params=None, timeout=30, key=None):
        url = UNIFI_API + path + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
        for attempt in range(3):
            req = urllib.request.Request(url, headers={"X-API-Key": key or self.key, "Accept": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return json.loads(r.read() or b"null")
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 2:   # rate limited: wait as told (capped) and try again
                    time.sleep(min(30, float(e.headers.get("Retry-After") or 5)))
                    continue
                detail = e.read()[:300].decode("utf-8", "replace")
                try:
                    detail = json.loads(detail).get("message") or detail
                except (ValueError, AttributeError):
                    pass
                hint = {401: " (check the API key)", 403: " (the key's account can't see this)"}.get(e.code, "")
                raise NetError(f"HTTP {e.code}{hint}: {str(detail)[:200]}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                raise NetError(f"Couldn't reach Ubiquiti: {getattr(e, 'reason', e)}") from None
        raise NetError("Ubiquiti kept rate-limiting the requests - try again in a minute.")

    def send(self, method, path, body=None, key=None, timeout=30):
        """A change through the Network integration API (guest SSIDs - guestnet.py). Errors say what UniFi answered."""
        req = urllib.request.Request(UNIFI_API + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                     headers={"X-API-Key": key or self.key, "Accept": "application/json", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            try:
                detail = json.loads(detail).get("message") or detail
            except (ValueError, AttributeError):
                pass
            hint = {401: " (check the API key)", 403: " (the key can't change this console - save a local API key for it on Admin > Integrations)",
                    404: " (this console's UniFi Network may be older than 10.0, which has no API for Wi-Fi networks)"}.get(e.code, "")
            raise NetError(f"UniFi answered HTTP {e.code}{hint}: {str(detail)[:200]}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise NetError(f"Couldn't reach Ubiquiti: {getattr(e, 'reason', e)}") from None

    def _all(self, path):
        out, token = [], None
        for _ in range(50):
            r = self._call(path, {"pageSize": "200", **({"nextToken": token} if token else {})}) or {}
            out += r.get("data") or []
            token = r.get("nextToken")
            if not token:
                break
        return out

    def _connector_map(self, host_id, sites):
        """{mac: site ext} for a console with several sites, from its Network integration API (via the cloud connector)."""
        out, base = {}, f"/v1/connector/consoles/{urllib.parse.quote(host_id)}/proxy/network/integration/v1/sites"
        try:
            ns = (self._call(base, timeout=25) or {}).get("data") or []
        except NetError:
            return out
        for n in ns:
            site = next((s for s in sites if s["internal"] == n.get("internalReference")), None) or \
                next((s for s in sites if s["name"] == n.get("name")), None)
            if not site:
                continue
            try:
                devs = (self._call(f"{base}/{urllib.parse.quote(str(n.get('id')))}/devices", {"limit": "200"}, timeout=25) or {}).get("data") or []
            except NetError:
                continue
            for d in devs:
                out[macnorm(d.get("macAddress") or d.get("mac"))] = site["ext"]
        return out

    def hosts(self):
        """The console list (/v1/hosts), demo-aware so the Integrations UI and local-key probe work in dev too."""
        return _demo_unifi()[0] if self.demo else self._all("/v1/hosts")

    def fetch(self):
        if self.demo:
            hosts, raw_sites, groups = _demo_unifi()
        else:
            if not self.key:
                raise NetError("This connection has no API key.")
            hosts, raw_sites, groups = self._all("/v1/hosts"), self._all("/v1/sites"), self._all("/v1/devices")
        hname = {h.get("id"): ((h.get("reportedState") or {}).get("hostname") or (h.get("reportedState") or {}).get("name") or h.get("ipAddress") or h.get("id"))
                 for h in hosts}
        for g in groups:
            hname[g.get("hostId")] = g.get("hostName") or hname.get(g.get("hostId"))
        sites = []
        for s in raw_sites:
            meta, st = s.get("meta") or {}, s.get("statistics") or {}
            c, isp, pct = st.get("counts") or {}, st.get("ispInfo") or {}, st.get("percentages") or {}
            sites.append({"ext": f"{s.get('hostId')}:{s.get('siteId')}", "host": s.get("hostId"), "name": meta.get("desc") or meta.get("name") or s.get("siteId"),
                          "internal": meta.get("name"), "console": hname.get(s.get("hostId")), "gateway_mac": macnorm(meta.get("gatewayMac")), "type": "site",
                          "stats": {"total": num(c.get("totalDevice")), "offline": num(c.get("offlineDevice")), "updates": num(c.get("pendingUpdateDevice")),
                                    "wifi_clients": num(c.get("wifiClient")), "wired_clients": num(c.get("wiredClient")), "guest_clients": num(c.get("guestClient")),
                                    "critical": num(c.get("criticalNotification")), "isp": isp.get("name") or isp.get("organization"),
                                    "wan_uptime": pct.get("wanUptime"), "internet_issues": len(st.get("internetIssues") or [])},
                          "wan_ips": public_in({"wans": st.get("wans"), "gateway": st.get("gateway")})})
        per_host = {}
        for s in sites:
            per_host.setdefault(s["host"], []).append(s)
        host_ip = {h.get("id"): public(h.get("ipAddress")) for h in hosts}
        host_type = {h.get("id"): str(h.get("type") or "") for h in hosts}
        for s in sites:
            n = len(per_host.get(s["host"], []))
            if not s["wan_ips"] and n == 1 and host_ip.get(s["host"]):   # its console runs only this site: the console's address is the site's
                s["wan_ips"] = [host_ip[s["host"]]]
            # a console on the customer's LAN running several of their sites (e.g. a Cloud Key with no UniFi gateway): its
            # public address is still theirs - but not a hosted / self-hosted network server's (that's the MSP's address)
            elif n > 1 and n <= 10 and host_ip.get(s["host"]) and not re.search(r"server|host", host_type.get(s["host"], ""), re.I):
                s["console_ip"] = host_ip[s["host"]]
        devices = []
        for g in groups:
            hs = per_host.get(g.get("hostId"), [])
            cmap = self._connector_map(g.get("hostId"), hs) if len(hs) > 1 and not self.demo else {}
            gw = {s["gateway_mac"]: s["ext"] for s in hs if s["gateway_mac"]}
            # by elimination: when only one of the console's sites reports any devices, the ones left over are that site's
            with_devs = [s for s in hs if (s["stats"].get("total") or 0) > 0]
            only = with_devs[0]["ext"] if len(hs) > 1 and len(with_devs) == 1 else None
            for d in g.get("devices") or []:
                m = macnorm(d.get("mac"))
                devices.append({"ext": str(d.get("id") or m), "site_ext": hs[0]["ext"] if len(hs) == 1 else cmap.get(m) or gw.get(m) or only,
                                "host": hname.get(g.get("hostId")) or g.get("hostId"), "mac": m, "name": d.get("name") or d.get("model") or m,
                                "model": d.get("model") or d.get("shortname"), "ip": d.get("ip"), "status": d.get("status"), "version": d.get("version"),
                                "update": d.get("updateAvailable") or None, "is_console": bool(d.get("isConsole")), "startup": d.get("startupTime")})
        return sites, devices


class UispClient:
    """A UISP server's NMS API (v2.1). Certificates are verified; a self-signed one only if its SHA-256 matches the pin."""

    def __init__(self, url, key, pin=None, demo=False):
        self.url, self.key, self.pin, self.demo = url.rstrip("/"), key, pin, demo
        u = urllib.parse.urlparse(self.url)
        self.host, self.port = u.hostname, u.port or 443

    @staticmethod
    def check_url(url):
        u = urllib.parse.urlparse(str(url or "").strip())
        if u.scheme != "https" or not u.hostname or u.username or u.password or (u.path not in ("", "/")) or u.query:
            raise ValueError("The UISP address is https://your-uisp-server (no path).")
        return f"https://{u.hostname}{f':{u.port}' if u.port else ''}"

    def public_ip(self):
        """The address to connect to - only if every address of the host is public (no localhost, LAN, link-local or
        cloud metadata), so a connection can't be pointed at TikManager's own server or network."""
        try:
            infos = socket.getaddrinfo(self.host, self.port, proto=socket.IPPROTO_TCP)
        except OSError:
            raise NetError(f"{self.host} can't be found (DNS).") from None
        ips = []
        for info in infos:
            ip = info[4][0].split("%")[0]
            if not ipaddress.ip_address(ip).is_global:
                raise NetError(f"{self.host} points to a private / local address - the UISP server must be reachable on the internet.")
            if ip not in ips:
                ips.append(ip)
        return sorted(ips, key=lambda ip: ":" in ip)   # IPv4 first: many servers have no working IPv6 route

    def _sock(self, ips, timeout):
        """Connect to the first of the checked addresses that answers; say which ones didn't."""
        tried = []
        for ip in ips:
            try:
                return socket.create_connection((ip, self.port), timeout=min(timeout, 12))
            except OSError as e:
                tried.append(f"{ip}:{self.port} ({'timed out' if isinstance(e, TimeoutError) or 'timed out' in str(e) else e})")
        raise NetError(f"Couldn't reach the UISP server {self.host}: {'; '.join(tried)}. If {self.host} works in a browser, TikManager's server can't "
                       "reach that address - check its outbound firewall, any allowlist in front of UISP, or (if UISP is on the same network as "
                       "TikManager) hairpin NAT.")

    def fingerprint(self):
        """SHA-256 of the server's certificate (to pin a self-signed one), read without trusting it."""
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with self._sock(self.public_ip(), 15) as raw, ctx.wrap_socket(raw, server_hostname=self.host) as s:
                return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
        except OSError as e:
            raise NetError(f"Couldn't reach the UISP server: {e}") from None

    def _call(self, path, timeout=30):
        if self.pin:   # pinned: accept exactly this certificate, nothing else
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=ctx)
        try:
            ip = self.public_ip()   # checked once, then connected to directly (a second DNS answer can't redirect it)
            conn.sock = ctx.wrap_socket(self._sock(ip, timeout), server_hostname=self.host)
            if self.pin and hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != self.pin:
                raise NetError("The UISP server's certificate has changed since it was trusted - check it, then save the connection again to trust the new one.")
            conn.request("GET", f"/nms/api/v2.1{path}", headers={"x-auth-token": self.key, "Accept": "application/json"})
            r = conn.getresponse()
            body = r.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise NetError("The UISP server sent more data than TikManager accepts.")
            if r.status >= 400:
                hint = {401: " (check the API token)", 403: " (the token can't read this)"}.get(r.status, "")
                raise NetError(f"HTTP {r.status}{hint}")   # not the body: it could be anything
            return json.loads(body or b"null")
        except ssl.SSLCertVerificationError:
            raise NetError("The UISP server's certificate isn't trusted - if it's self-signed, tick \"Trust this server's certificate\".") from None
        except (OSError, http.client.HTTPException) as e:
            raise NetError(f"Couldn't reach the UISP server: {e}") from None
        finally:
            conn.close()

    def fetch(self):
        raw_sites, raw_devs = _demo_uisp() if self.demo else (self._call("/sites") or [], self._call("/devices") or [])
        sites = []
        for s in raw_sites:
            ident = s.get("identification") or {}
            sid = s.get("id") or ident.get("id")
            if not sid:
                continue
            desc = s.get("description") or {}
            sites.append({"ext": str(sid), "name": ident.get("name") or str(sid), "internal": ident.get("name"), "console": None, "gateway_mac": "",
                          "type": "endpoint" if ident.get("type") == "endpoint" else "site", "stats": {"address": desc.get("address")}, "wan_ips": []})
        devices = []
        for d in raw_devs:
            ident, ov, fw = d.get("identification") or {}, d.get("overview") or {}, d.get("firmware") or {}
            cur = ident.get("firmwareVersion") or fw.get("current")
            latest = fw.get("latest") if fw.get("latest") and fw.get("latest") != cur and fw.get("compatible", True) else None
            up = num(ov.get("uptime"))
            site_id = str((ident.get("site") or {}).get("id") or "")
            pubs = [p for p in (public(d.get("ipAddress")), *[public(x) for x in (d.get("ipAddressList") or [])[:10] if isinstance(x, str)]) if p]
            for s in sites:
                if s["ext"] == site_id:
                    s["wan_ips"] += [p for p in pubs if p not in s["wan_ips"]]
            devices.append({"ext": str(ident.get("id") or ident.get("mac")), "site_ext": str((ident.get("site") or {}).get("id") or "") or None,
                            "host": None, "mac": macnorm(ident.get("mac")), "name": ident.get("displayName") or ident.get("name") or ident.get("hostname") or ident.get("mac"),
                            "model": ident.get("modelName") or ident.get("model"), "ip": str(d.get("ipAddress") or "").split("/")[0] or None,
                            "status": "online" if online(ov.get("status")) else (ov.get("status") or "offline"), "version": cur, "update": latest,
                            "is_console": False, "startup": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - up)) if up else None})
        return sites, devices


# --- connections + sync -------------------------------------------------------------------------------------------------------
class Ubnt:
    def __init__(self, db, vault, settings):
        self.db, self.vault, self.s = db, vault, settings
        global ALLOW_DOC
        ALLOW_DOC = bool(settings.dev)
        self.state = {"running": False}
        self.lock = threading.Lock()

    # connections
    def _secret(self, a):
        try:
            blob = json.loads(a.get("secret") or "null")
            return json.loads(self.vault.open(base64.b64decode(blob["data"]), blob["enc"], f"netacct:{a['id']}")) if blob else {}
        except Exception:  # noqa: BLE001 - unreadable (master key replaced): treat as no key
            return {}

    def accounts(self):
        rows = self.db.q("SELECT a.*, o.name AS org FROM net_accounts a LEFT JOIN orgs o ON o.id = a.org_id ORDER BY a.name")
        out = []
        for a in rows:
            sec = self._secret(a)
            out.append({"id": a["id"], "kind": a["kind"], "name": a["name"], "url": a["url"], "org_id": a["org_id"], "org": a["org"],
                        "key_set": bool(sec.get("key")), "pinned": bool(sec.get("pin")), "last": json.loads(a["last"] or "null"),
                        "sites": (self.db.one("SELECT COUNT(*) n FROM net_sites WHERE account_id=?", (a["id"],)) or {}).get("n", 0)})
        return out

    def save(self, aid, kind, name, url, key, org_id, trust_cert=False):
        if kind not in KINDS:
            raise ValueError("Pick UniFi, UISP or EnGenius.")
        name = str(name or "").strip()[:80] or KINDS[kind]
        old = self.db.one("SELECT * FROM net_accounts WHERE id=?", (aid,)) if aid else None
        if aid and not old:
            raise ValueError("Connection not found.")
        sec = self._secret(old) if old else {}
        if old and old["kind"] != kind and not key:   # a saved key only ever goes to the service it was saved for
            raise ValueError(f"This connection was saved for {KINDS.get(old['kind'], old['kind'])} - paste the {KINDS[kind]} key to change its type.")
        if key:
            sec["key"] = str(key).strip()[:500]
        if not sec.get("key"):
            raise ValueError("Paste the UISP API token." if kind == "uisp" else "Paste the API key.")
        url = UispClient.check_url(url) if kind == "uisp" else None
        if old and not key and old["kind"] == "uisp" and _host(old["url"]) != _host(url):
            # the saved token only ever goes where it was saved for - not to a new address someone typed
            raise ValueError("You changed the UISP address - paste the API token again. A saved token is never sent to a new address.")
        if kind == "uisp" and not (self.s.dev and sec["key"] == "demo"):
            uc = UispClient(url, sec["key"])
            uc.public_ip()   # refuse localhost / LAN / link-local addresses before saving anything
            sec["pin"] = uc.fingerprint() if trust_cert else None
        if old:
            self.db.run("UPDATE net_accounts SET kind=?, name=?, url=?, org_id=? WHERE id=?", (kind, name, url, org_id, aid))
        else:
            aid = self.db.run("INSERT INTO net_accounts (kind, name, url, org_id, created_at) VALUES (?,?,?,?,?)", (kind, name, url, org_id, time.time()))
        blob, enc = self.vault.seal(json.dumps(sec).encode(), f"netacct:{aid}")
        self.db.run("UPDATE net_accounts SET secret=? WHERE id=?", (json.dumps({"data": base64.b64encode(blob).decode(), "enc": enc}), aid))
        if org_id:   # a client's own account: everything in it is theirs
            self.db.run("UPDATE net_sites SET org_id=? WHERE account_id=?", (org_id, aid))
        return aid

    def delete(self, aid):
        self.db.run("DELETE FROM net_devices WHERE account_id=?", (aid,))
        self.db.run("DELETE FROM net_sites WHERE account_id=?", (aid,))
        self.db.run("DELETE FROM net_accounts WHERE id=?", (aid,))

    def client(self, a):
        sec = self._secret(a)
        demo = self.s.dev and sec.get("key") == "demo"
        if a["kind"] == "unifi":
            return UnifiClient(sec.get("key") or "", demo)
        if a["kind"] == "engenius":
            from engenius import EngeniusClient   # (it uses this module's helpers)
            return EngeniusClient(sec.get("key") or "", demo)
        return UispClient(a["url"] or "https://uisp.invalid", sec.get("key") or "", sec.get("pin"), demo)

    def test(self, aid):
        a = self.db.one("SELECT * FROM net_accounts WHERE id=?", (aid,))
        if not a:
            raise NetError("Connection not found.")
        cl = self.client(a)
        sites, devs = cl.fetch()
        return f"Connected: {len(sites)} sites, {len(devs)} devices{self._skipped(cl)}."

    @staticmethod
    def _skipped(client):
        """Organizations an EnGenius key couldn't read - said, so a missing client isn't a mystery."""
        s = getattr(client, "skipped", None) or []
        return f" - no access to {len(s)} organization{'s' if len(s) != 1 else ''}: {', '.join(s[:5])}{' ...' if len(s) > 5 else ''}" if s else ""

    # sync
    def sync_account(self, a, who="schedule"):
        now = time.time()
        try:
            cl = self.client(a)
            sites, devs = cl.fetch()
            from integrations import norm
            by_name = {norm(o["name"]): o["id"] for o in self.db.q("SELECT id, name FROM orgs WHERE active=1")}
            by_ip = {}   # routers' WAN / public addresses -> (client, router)
            for r in self.db.q("SELECT name, org_id, wan_ip, public_ip FROM devices WHERE state='adopted' AND org_id IS NOT NULL"):
                for ip in (public(r["wan_ip"]), public(r["public_ip"])):
                    if ip:
                        by_ip.setdefault(ip, (r["org_id"], r["name"]))
            if len(sites) > MAX_SITES or len(devs) > MAX_DEVICES:
                raise NetError(f"Too many sites / devices ({len(sites)} / {len(devs)}) - TikManager reads up to {MAX_SITES} / {MAX_DEVICES} per connection.")
            for s in sites:
                for k in ("ext", "name", "internal", "console", "type"):
                    s[k] = txt(s.get(k))
                s["gateway_mac"] = macnorm(s.get("gateway_mac"))[:12]
                s["stats"] = {k: (v if isinstance(v, (int, float)) and not isinstance(v, bool) else txt(v)) for k, v in (s.get("stats") or {}).items()}
                if not s["ext"]:
                    continue
                key = f"{a['id']}:{s['ext']}"
                ips = [ip for ip in (s.get("wan_ips") or []) if public(ip)][:5]
                wan = ips[0] if ips else None
                old = self.db.one("SELECT org_id, org_manual, matched FROM net_sites WHERE id=?", (key,))
                ipm = next(((by_ip[ip], ip, "Public IP") for ip in ips if ip in by_ip), None)
                cip = public(s.get("console_ip"))
                if not ipm and cip and cip in by_ip:   # weaker: the console's address (several sites on one console at the customer)
                    ipm = (by_ip[cip], cip, "Console's public IP")
                wan = wan or cip
                if a["org_id"]:
                    org, why, manual = a["org_id"], "the client's own connection", 0
                elif old and old["org_manual"]:
                    org, why, manual = old["org_id"], old["matched"], 1
                elif ipm:   # the strongest evidence: same public address as one of the client's routers
                    (org, router), ip, how = ipm
                    why, manual = f"{how} {ip} = router {router}", 0
                elif old and old["org_id"]:
                    org, why, manual = old["org_id"], old["matched"] or "name", 0
                else:
                    org = by_name.get(norm(s["name"])) or by_name.get(norm(s["console"]))
                    why, manual = ("name" if org else None), 0
                vals = (a["id"], s["name"], s["internal"], s["console"], s["gateway_mac"], s["type"], org, json.dumps(s["stats"]), now, wan, why, manual)
                if old:
                    self.db.run("""UPDATE net_sites SET account_id=?, name=?, internal=?, console=?, gateway_mac=?, type=?, org_id=?, stats=?, seen_at=?,
                                   wan_ip=?, matched=?, org_manual=? WHERE id=?""", (*vals, key))
                else:
                    self.db.run("""INSERT INTO net_sites (account_id, name, internal, console, gateway_mac, type, org_id, stats, seen_at, wan_ip, matched,
                                   org_manual, id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*vals, key))
            for d in devs:
                for k in ("ext", "site_ext", "host", "name", "model", "ip", "status", "version", "update", "startup", "kind", "license"):
                    d[k] = txt(d.get(k))
                d["mac"] = macnorm(d.get("mac"))[:12]
                if not d["ext"]:
                    continue
                did = f"{a['id']}:{d['ext']}"
                prev = self.db.one("SELECT offline_since FROM net_devices WHERE id=?", (did,))
                off = None if online(d["status"]) else ((prev or {}).get("offline_since") or now)
                vals = (a["id"], f"{a['id']}:{d['site_ext']}" if d["site_ext"] else None, d["host"], d["mac"], d["name"], d["model"], d["ip"], d["status"],
                        d["version"], d["update"], int(d["is_console"]), d["startup"], off, d["kind"], d["license"], d.get("license_until"), now)
                if prev is not None:
                    self.db.run("""UPDATE net_devices SET account_id=?, site_key=?, host=?, mac=?, name=?, model=?, ip=?, status=?, version=?, update_available=?,
                                   is_console=?, startup_time=?, offline_since=?, dev_kind=?, license=?, license_until=?, updated_at=? WHERE id=?""", (*vals, did))
                else:
                    self.db.run("""INSERT INTO net_devices (account_id, site_key, host, mac, name, model, ip, status, version, update_available, is_console,
                                   startup_time, offline_since, dev_kind, license, license_until, updated_at, id)
                                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*vals, did))
            # gone from the account for a day: drop them
            self.db.run("DELETE FROM net_devices WHERE account_id=? AND updated_at < ?", (a["id"], now - 86400))
            self.db.run("DELETE FROM net_sites WHERE account_id=? AND seen_at < ?", (a["id"], now - 86400))
            last = {"ok": True, "at": now, "detail": f"{len(sites)} sites, {len(devs)} devices{self._skipped(cl)}", "by": who}
        except NetError as e:
            last = {"ok": False, "at": now, "detail": str(e), "by": who}
        except Exception as e:  # noqa: BLE001 - one broken connection must not stop the others
            traceback.print_exc()
            last = {"ok": False, "at": now, "detail": f"{type(e).__name__}: {e}", "by": who}
        self.db.run("UPDATE net_accounts SET last=? WHERE id=?", (json.dumps(last), a["id"]))
        return last

    def sync(self, who="schedule", aid=None):
        if not self.lock.acquire(blocking=False):
            return None
        self.state["running"] = True
        try:
            rows = self.db.q("SELECT * FROM net_accounts" + (" WHERE id=?" if aid else ""), (aid,) if aid else ())
            return [self.sync_account(a, who) for a in rows]
        finally:
            self.state["running"] = False
            self.lock.release()

    def loop(self):
        time.sleep(20)
        while True:
            try:
                self.sync()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            time.sleep(SYNC_SECONDS)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="ubnt-sync").start()

    # reading (pages, alerts)
    def sites(self, where="1=1", args=()):
        rows = self.db.q(f"""SELECT s.*, o.name AS org, a.name AS account, a.kind, a.org_id AS account_org FROM net_sites s
                             JOIN net_accounts a ON a.id = s.account_id LEFT JOIN orgs o ON o.id = s.org_id WHERE {where}
                             ORDER BY o.name, s.name""", args)
        devs = self.db.q("SELECT site_key, status, update_available, offline_since, license FROM net_devices WHERE site_key IS NOT NULL")
        by = {}
        for d in devs:
            by.setdefault(d["site_key"], []).append(d)
        mk_orgs = {r["org_id"] for r in self.db.q("SELECT DISTINCT org_id FROM devices WHERE state='adopted' AND org_id IS NOT NULL")}
        out = []
        for r in rows:
            st, mine = json.loads(r["stats"] or "{}"), by.get(r["id"], [])
            off = [d for d in mine if not online(d["status"])]
            out.append({"id": r["id"], "name": r["name"], "internal": r["internal"], "console": r["console"], "type": r["type"], "kind": r["kind"],
                        "account": r["account"], "own_account": bool(r["account_org"]), "org_id": r["org_id"], "org": r["org"],
                        "devices": len(mine) if mine else st.get("total") or 0, "offline": len(off) if mine else st.get("offline") or 0,
                        "updates": sum(1 for d in mine if d["update_available"]) if mine else st.get("updates") or 0,
                        "licenses": {k: n for k in ("expired", "soon") if (n := sum(1 for d in mine if d["license"] == k))},
                        "offline_since": min([d["offline_since"] for d in off if d["offline_since"]], default=None),
                        "wifi_clients": st.get("wifi_clients"), "wired_clients": st.get("wired_clients"), "isp": st.get("isp"),
                        "wan_uptime": st.get("wan_uptime"), "internet_issues": st.get("internet_issues") or 0, "address": st.get("address"),
                        "seen_at": r["seen_at"], "wan_ip": r["wan_ip"], "matched": r["matched"], "manual": bool(r["org_manual"]),
                        "has_mikrotik": r["org_id"] in mk_orgs,   # does this site's client have a managed MikroTik?
                        "has_gateway": bool(r["gateway_mac"])})   # does this site have a UniFi gateway/router (vs switch/AP only)?
        return out

    def devices(self, site_key):
        return self.db.q("""SELECT id, name, model, mac, ip, status, version, update_available, is_console, startup_time, offline_since,
                            dev_kind, license, license_until FROM net_devices WHERE site_key=? ORDER BY is_console DESC, name""", (site_key,))

    def offline_devices(self, site_id):
        """[(name, ip)] of the devices that are offline at a site (alerts.py says where they stand)."""
        return [(d["name"], d["ip"]) for d in self.devices(site_id) if not online(d["status"])]

    def known_for_org(self, org_id):
        """{mac: device} for the UniFi / UISP devices of one client's sites - what the network map tags and adds."""
        if not org_id:
            return {}
        rows = self.db.q("""SELECT d.mac, d.name, d.model, d.ip, d.status, d.version, d.update_available, d.is_console, d.dev_kind, s.id AS site_id, s.name AS site,
                            a.kind FROM net_devices d JOIN net_sites s ON s.id = d.site_key JOIN net_accounts a ON a.id = d.account_id
                            WHERE s.org_id = ? AND d.mac IS NOT NULL AND d.mac != ''""", (org_id,))
        # devices a multi-site console couldn't place on a site: still this client's when every site of that console is theirs
        rows += self.db.q("""SELECT d.mac, d.name, d.model, d.ip, d.status, d.version, d.update_available, d.is_console, d.dev_kind, NULL AS site_id,
                             d.host AS site, a.kind FROM net_devices d JOIN net_accounts a ON a.id = d.account_id
                             WHERE d.site_key IS NULL AND d.mac IS NOT NULL AND d.mac != '' AND d.host IS NOT NULL
                               AND EXISTS (SELECT 1 FROM net_sites s WHERE s.account_id = d.account_id AND s.console = d.host AND s.org_id = ?)
                               AND NOT EXISTS (SELECT 1 FROM net_sites s WHERE s.account_id = d.account_id AND s.console = d.host
                                               AND (s.org_id IS NULL OR s.org_id != ?))""", (org_id, org_id))
        return {r["mac"]: {"source": KINDS.get(r["kind"], r["kind"]), "platform": KINDS.get(r["kind"], r["kind"]), "name": r["name"], "model": r["model"],
                           "ip": r["ip"], "status": "online" if online(r["status"]) else (r["status"] or "offline"), "version": r["version"],
                           "update": r["update_available"], "console": bool(r["is_console"]), "kind": r["dev_kind"], "site": r["site"], "site_id": r["site_id"]} for r in rows}

    @staticmethod
    def _first_cidr(obj):
        """Find a private IPv4 CIDR anywhere in a network object's string values (the subnet field name varies by
        controller version, so we scan rather than guess a key)."""
        if not isinstance(obj, dict):
            return None
        for v in obj.values():
            if isinstance(v, str):
                m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", v)
                if m:
                    try:
                        net = ipaddress.ip_network(m.group(1), strict=False)
                        if net.version == 4 and net.is_private:
                            return str(net)
                    except ValueError:
                        pass
        return None

    @staticmethod
    def _dhcp_range(n):
        """Best-effort DHCP pool start/stop from a UniFi network object (field names vary by controller / API version).
        Returns (start, stop) IPv4 strings, or (None, None) when DHCP is off or no range is exposed."""
        if not isinstance(n, dict):
            return None, None
        d = n.get("dhcpSettings") or n.get("dhcp") or {}
        if not isinstance(d, dict):
            d = {}
        def pick(*keys):
            for k in keys:
                for src in (d, n):
                    v = src.get(k)
                    if isinstance(v, str) and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v.strip()):
                        return v.strip()
            return None
        start = pick("dhcpRangeStart", "rangeStart", "start", "dhcpd_start", "dhcp_start", "startAddress")
        stop = pick("dhcpRangeStop", "rangeStop", "stop", "dhcpd_stop", "dhcp_stop", "stopAddress", "endAddress")
        mode = str(d.get("mode") or n.get("dhcpMode") or n.get("dhcpdMode") or "").lower()
        if start and stop and mode not in ("none", "disabled", "relay"):
            return start, stop
        return None, None

    def integration_data(self, org_id):
        """Configured networks and connected clients for a client's UniFi sites, from the Network integration API (via the
        cloud connector - the same proxy used for device-to-site mapping). Works for ANY site, gateway or not. Returns
        {"networks": [{site,name,vlan,cidr}], "clients": [{ip,mac,name}], "error": str|None}. UISP accounts are skipped."""
        out = {"networks": [], "clients": [], "error": None}
        consoles_tried = 0            # consoles we attempted the integration API on
        consoles_ok = 0              # consoles that answered (networks may still be empty)
        forbidden = 0                # 403: the API key's UniFi account doesn't own/admin that console
        unreachable = 0             # 404 / connection failures: console not found or offline
        other_err = None            # first error that is neither 403 nor 404

        def classify(msg):           # bucket a NetError message by what it tells the operator
            nonlocal forbidden, unreachable, other_err
            if "HTTP 403" in msg:
                forbidden += 1
            elif "HTTP 404" in msg or "reach" in msg.lower() or "DNS" in msg or "timed out" in msg.lower():
                unreachable += 1
            else:
                other_err = other_err or msg

        rows = self.db.q("SELECT s.id, s.name, s.internal, s.account_id FROM net_sites s "
                         "JOIN net_accounts a ON a.id=s.account_id WHERE s.org_id=? AND a.kind='unifi'", (org_id,))
        by_acct = {}
        for r in rows:
            by_acct.setdefault(r["account_id"], []).append(r)
        for account_id, acct_sites in by_acct.items():
            a = self.db.one("SELECT * FROM net_accounts WHERE id=?", (account_id,))
            if not a:
                continue
            cl = self.client(a)
            try:
                host_ids = [h.get("id") for h in cl._all("/v1/hosts") if h.get("id")]
            except NetError as e:
                other_err = other_err or str(e)
                continue
            # the real console id for the connector is the /v1/hosts id embedded in the stored site id
            # (site id = "1:<hostId>:<siteId>", while /v1/hosts gives just "<hostId>")
            by_host = {}
            for s in acct_sites:
                sid = s["id"] or ""
                real = next((hid for hid in host_ids if hid and hid in sid), None)
                if real:
                    by_host.setdefault(real, []).append(s)
            for host, sites in by_host.items():
                consoles_tried += 1
                base = f"/v1/connector/consoles/{urllib.parse.quote(host)}/proxy/network/integration/v1/sites"
                try:
                    isites = (cl._call(base, timeout=25) or {}).get("data") or []
                except NetError as e:
                    classify(str(e))
                    continue
                consoles_ok += 1
                for isite in isites:
                    match = next((s for s in sites if s["internal"] and s["internal"] == isite.get("internalReference")), None) \
                        or next((s for s in sites if s["name"] == isite.get("name")), None)
                    if not match:
                        continue
                    sid = urllib.parse.quote(str(isite.get("id")))
                    try:
                        nets = (cl._call(f"{base}/{sid}/networks", {"limit": "200"}, timeout=25) or {}).get("data") or []
                    except NetError as e:
                        other_err = other_err or str(e)
                        nets = []
                    for n in nets:
                        cidr = self._first_cidr(n)
                        if cidr:
                            ds, dp = self._dhcp_range(n)
                            out["networks"].append({"site": match["name"], "name": n.get("name") or "",
                                                    "vlan": n.get("vlanId") or n.get("vlan"), "cidr": cidr, "dhcp_start": ds, "dhcp_stop": dp})
                    try:
                        clients = (cl._call(f"{base}/{sid}/clients", {"limit": "500"}, timeout=25) or {}).get("data") or []
                    except NetError as e:
                        other_err = other_err or str(e)
                        clients = []
                    for c in clients:
                        ip = str(c.get("ipAddress") or c.get("ip") or "").strip()
                        if ip:
                            out["clients"].append({"ip": ip, "mac": macnorm(c.get("macAddress") or c.get("mac")),
                                                   "name": c.get("name") or c.get("hostname") or ""})
        # Compose one honest summary instead of whichever error happened to be first. A 403 means the API key's UniFi
        # account isn't the owner/admin of that console (the MSP manages it but doesn't own it); a 404/unreachable means
        # the console wasn't found or is offline. Consoles that answered are still synced - the rest are just missing.
        out["consoles_tried"] = consoles_tried
        out["consoles_ok"] = consoles_ok
        failed = forbidden + unreachable + (1 if other_err else 0)
        if consoles_tried and consoles_ok < consoles_tried:
            why = []
            if forbidden:
                why.append(f"{forbidden} not owned by the API key's UniFi account (403)")
            if unreachable:
                why.append(f"{unreachable} not found or offline (404)")
            if other_err and not (forbidden or unreachable):
                why.append(other_err)
            reason = "; ".join(why) if why else (other_err or "unknown error")
            if consoles_ok == 0:
                out["error"] = (f"None of the {consoles_tried} UniFi console(s) for this client could be read "
                                f"({reason}). No configured networks or VLANs were imported.")
            else:
                out["error"] = (f"{consoles_tried - consoles_ok} of {consoles_tried} UniFi console(s) couldn't be read "
                                f"({reason}); networks/VLANs from those are missing. The other {consoles_ok} synced.")
        elif other_err and not consoles_tried:
            out["error"] = other_err
        return out

    def integration_probe(self, org_id):
        """Diagnostic (tech-only, read-only): for a client's first few UniFi consoles, try the Network integration API via
        the connector and report the raw results/errors, the host record, and a raw network object - so we can see WHY
        integration_data gets a 403 'host not found' and what the subnet field is actually called."""
        out = {"org_id": org_id, "hosts_sample": [], "hosts_count": 0, "consoles": []}
        rows = self.db.q("SELECT s.id, s.name, s.internal, s.console, s.account_id FROM net_sites s "
                         "JOIN net_accounts a ON a.id=s.account_id WHERE s.org_id=? AND a.kind='unifi' ORDER BY s.id", (org_id,))
        by_acct = {}
        for r in rows:
            by_acct.setdefault(r["account_id"], []).append(r)

        def hname(h):
            rs = h.get("reportedState") or {}
            return rs.get("hostname") or rs.get("name") or h.get("name") or ""

        for account_id, sites in by_acct.items():
            a = self.db.one("SELECT * FROM net_accounts WHERE id=?", (account_id,))
            if not a:
                continue
            cl = self.client(a)
            try:
                hosts = cl._all("/v1/hosts")
            except NetError as e:
                out["consoles"].append({"account": a["name"], "hosts_error": str(e)})
                continue
            host_ids = [h.get("id") for h in hosts if h.get("id")]
            if not out["hosts_sample"]:
                out["hosts_count"] = len(hosts)
                out["hosts_sample"] = [{"id": h.get("id"), "name": hname(h)} for h in hosts[:3]]
            for s in sites[:3]:
                sid = s["id"] or ""
                real = next((hid for hid in host_ids if hid and hid in sid), None)   # the /v1/hosts id embedded in the site id
                entry = {"console": s["console"], "resolved_host": real or "NOT FOUND in /v1/hosts"}
                if real:
                    base = f"/v1/connector/consoles/{urllib.parse.quote(real)}/proxy/network/integration/v1/sites"
                    try:
                        isites = (cl._call(base, {"limit": "20"}, timeout=25) or {}).get("data") or []
                        entry["integration_sites"] = len(isites)
                        if isites:
                            isid = urllib.parse.quote(str(isites[0].get("id")))
                            try:
                                nets = (cl._call(f"{base}/{isid}/networks", {"limit": "20"}, timeout=25) or {}).get("data") or []
                                entry["networks_sample"] = nets[:2]
                            except NetError as e:
                                entry["networks_error"] = str(e)
                    except NetError as e:
                        entry["integration_error"] = str(e)
                out["consoles"].append(entry)
        return out

    # ---- guest SSIDs (guestnet.py): a guest Wi-Fi on a client's UniFi access points, on the MikroTik's guest VLAN ------
    DEMO_GUEST = {}   # dev mode: {site id: {"networks": {...}, "wifi": {...}}}

    def _integration_site(self, site_id):
        """(client, key, base path, integration site id) for one of our net_sites rows - through the cloud connector, with
        the console's local API key when one is saved (it can change consoles the Site Manager account doesn't own)."""
        s = self.db.one("SELECT s.*, a.kind FROM net_sites s JOIN net_accounts a ON a.id=s.account_id WHERE s.id=?", (site_id,))
        if not s or s["kind"] != "unifi":
            raise NetError("That UniFi site is gone - sync the UniFi connection.")
        a = self._unifi_account(s["account_id"])
        cl = self.client(a)
        if cl.demo:
            return cl, None, None, None
        host = next((h.get("id") for h in cl.hosts() if h.get("id") and h.get("id") in site_id), None)
        if not host:
            raise NetError("This site's console isn't in the UniFi connection any more.")
        key = (self._secret(a).get("local_keys") or {}).get(host)
        base = f"/v1/connector/consoles/{urllib.parse.quote(host)}/proxy/network/integration/v1/sites"
        isites = (cl._call(base, {"limit": "200"}, timeout=25, key=key) or {}).get("data") or []
        isite = next((x for x in isites if s["internal"] and x.get("internalReference") == s["internal"]), None) or \
            next((x for x in isites if x.get("name") == s["name"]), None)
        if not isite:
            raise NetError(f"Couldn't find the site {s['name']} on its console.")
        return cl, key, f"{base}/{urllib.parse.quote(str(isite['id']))}", isite["id"]

    @staticmethod
    def _gateway_net(want, zone):
        """The body for a guest network the site's UniFi gateway runs (UniFi-only guest networks): the VLAN, the gateway
        address, DHCP over the rest of the subnet, public DNS if chosen; isolated from the site's other networks, and in
        the Hotspot firewall zone when the site has one (zone-based firewall)."""
        g = want["gw"]
        dhcp = {"mode": "SERVER", "ipAddressRange": {"start": g["start"], "stop": g["stop"]}, "leaseTimeSeconds": 3600, "pingConflictDetectionEnabled": True}
        if g["dns"]:
            dhcp["dnsServerIpAddressesOverride"] = g["dns"][:4]
        body = {"management": "GATEWAY", "name": want["label"][:60], "enabled": True, "vlanId": want["vlan"], "isolationEnabled": True,
                "internetAccessEnabled": True, "cellularBackupEnabled": False, "mdnsForwardingEnabled": False,
                "ipv4Configuration": {"autoScaleEnabled": False, "hostIpAddress": g["host"], "prefixLength": g["prefix"], "dhcpConfiguration": dhcp}}
        if zone:
            body["zoneId"] = zone
        return body

    def guest_ssid(self, site_id, want, prev):
        """Make / update a guest SSID on a UniFi site: want = {label, ssid, security ('open'/'psk'), passphrase, vlan, gw?};
        prev = what an earlier run made ({network_id, wifi_id, made_network}). Without gw (a MikroTik runs the guest
        subnet) a VLAN-only network for the guest VLAN is reused when the site has one, else made (and only then removed
        later). With gw (UniFi-only) TikManager makes and owns a gateway-managed network for it. Returns the new prev."""
        cl, key, base, _ = self._integration_site(site_id)
        sec = {"type": "OPEN"} if want["security"] != "psk" else {"type": "WPA2_PERSONAL", "passphrase": want["passphrase"], "pmfMode": "OPTIONAL",
                                                                  "fastRoamingEnabled": False, "groupRekeyIntervalSeconds": 3600}
        if cl.demo:
            d = self.DEMO_GUEST.setdefault(site_id, {"networks": {}, "wifi": {}})
            nid = (prev or {}).get("network_id") or f"net-{want['vlan']}"
            d["networks"][nid] = {"vlan": want["vlan"], "gw": want.get("gw")}
            wid = (prev or {}).get("wifi_id") or f"wifi-{len(d['wifi']) + 1}"
            d["wifi"][wid] = {"ssid": want["ssid"], "security": sec["type"], "vlan": want["vlan"]}
            return {"network_id": nid, "wifi_id": wid, "made_network": True if want.get("gw") else (prev or {}).get("made_network", True)}
        prev = dict(prev or {})
        wifi = (cl._call(f"{base}/wifi/broadcasts", {"limit": "200"}, timeout=25, key=key) or {}).get("data") or []
        mine = next((w for w in wifi if w.get("id") == prev.get("wifi_id")), None)
        clash = next((w for w in wifi if w.get("name") == want["ssid"] and w is not mine), None)
        if clash:   # checked before anything is made, so a refused run leaves the site as it was
            raise NetError(f"This site already has a Wi-Fi named {want['ssid']} that TikManager didn't make - pick another guest SSID")
        nets = (cl._call(f"{base}/networks", {"limit": "200"}, timeout=25, key=key) or {}).get("data") or []
        ours = next((n for n in nets if prev.get("made_network") and n.get("id") == prev.get("network_id")), None)
        if want.get("gw"):
            other = next((n for n in nets if n.get("vlanId") == want["vlan"] and n is not ours), None)
            if other:
                raise NetError(f"This site already has a network on VLAN {want['vlan']} ({other.get('name') or 'unnamed'}) - pick another VLAN ID")
            try:
                zones = (cl._call(f"{base}/firewall/zones", {"limit": "200"}, timeout=25, key=key) or {}).get("data") or []
            except NetError:   # an older firewall without zones: isolation alone keeps guests off the other networks
                zones = []
            zone = next((z.get("id") for z in zones if str(z.get("name") or "").lower() == "hotspot"), None)
            body = self._gateway_net(want, zone)
            if ours:
                cl.send("PUT", f"{base}/networks/{urllib.parse.quote(ours['id'])}", body, key=key)
                net = ours
            else:
                net = cl.send("POST", f"{base}/networks", body, key=key)
            made = True
        else:
            net = next((n for n in nets if n.get("id") == prev.get("network_id") and n.get("vlanId") == want["vlan"]), None) or \
                next((n for n in nets if n.get("vlanId") == want["vlan"]), None)
            if prev.get("network_id") and prev.get("made_network") and (not net or net.get("id") != prev["network_id"]):   # VLAN changed: drop ours
                try:
                    cl.send("DELETE", f"{base}/networks/{urllib.parse.quote(prev['network_id'])}?force=false", key=key)
                except NetError:
                    pass
                prev["made_network"] = False
            if net:
                made = prev.get("made_network") and net.get("id") == prev.get("network_id")
                if made and net.get("management") == "GATEWAY":   # it was UniFi-only before: a MikroTik runs the subnet now
                    cl.send("PUT", f"{base}/networks/{urllib.parse.quote(net['id'])}",
                            {"management": "UNMANAGED", "name": want["label"][:60], "enabled": True, "vlanId": want["vlan"]}, key=key)
            else:
                net = cl.send("POST", f"{base}/networks", {"management": "UNMANAGED", "name": want["label"][:60], "enabled": True, "vlanId": want["vlan"]}, key=key)
                made = True
        body = {"type": "STANDARD", "name": want["ssid"], "enabled": True, "hideName": False, "clientIsolationEnabled": True,
                "multicastToUnicastConversionEnabled": True, "uapsdEnabled": False, "advertiseDeviceName": False, "arpProxyEnabled": True,
                "bssTransitionEnabled": True, "bandSteeringEnabled": True, "broadcastingFrequenciesGHz": [2.4, 5],
                "network": {"type": "SPECIFIC", "networkId": net["id"]}, "securityConfiguration": sec}
        if mine:
            cl.send("PUT", f"{base}/wifi/broadcasts/{urllib.parse.quote(mine['id'])}", body, key=key)
            wid = mine["id"]
        else:
            wid = (cl.send("POST", f"{base}/wifi/broadcasts", body, key=key) or {}).get("id")
        return {"network_id": net["id"], "wifi_id": wid, "made_network": bool(made)}

    def guest_clients(self, site_id, subnet):
        """Guests on a UniFi-only guest network now: the site's connected clients with an address in its subnet (UniFi's
        client list says nothing else about which network a client is on, and has no byte counters)."""
        cl, key, base, _ = self._integration_site(site_id)
        net = ipaddress.ip_network(subnet)
        if cl.demo:
            h = time.localtime().tm_hour
            return random.Random(int(time.time() // 300) + len(site_id)).randint(0, 2) + round(max(0, 14 - abs(h - 14)) / 14 * 9)
        n, off = 0, 0
        for _ in range(50):
            page = cl._call(f"{base}/clients", {"offset": str(off), "limit": "200"}, timeout=25, key=key) or {}
            rows = page.get("data") or []
            for c in rows:
                try:
                    n += ipaddress.ip_address(c.get("ipAddress") or "") in net
                except ValueError:
                    pass
            off += len(rows)
            if not rows or off >= int(page.get("totalCount") or 0):
                break
        return n

    def guest_ssid_remove(self, site_id, prev):
        """Remove the guest SSID (and the VLAN network, if TikManager made it) - nothing else on the site."""
        cl, key, base, _ = self._integration_site(site_id)
        if cl.demo:
            d = self.DEMO_GUEST.get(site_id) or {"networks": {}, "wifi": {}}
            d["wifi"].pop((prev or {}).get("wifi_id"), None)
            if (prev or {}).get("made_network"):
                d["networks"].pop(prev.get("network_id"), None)
            return
        for path, on in ((f"wifi/broadcasts/{prev.get('wifi_id')}", prev.get("wifi_id")), (f"networks/{prev.get('network_id')}", prev.get("made_network"))):
            if not on:
                continue
            try:
                cl.send("DELETE", f"{base}/{urllib.parse.quote(path)}?force=false", key=key)
            except NetError as e:
                if "HTTP 404" not in str(e):   # already gone is fine
                    raise

    # ---- local API keys: for consoles the Site Manager account doesn't own -----------------------------------------
    # The Site Manager cloud connector gates on console ownership (a 403 "not the owner of this host"), so a console
    # TikManager manages but doesn't own returns no networks/VLANs. UniFi lets a non-owner read that console with a
    # LOCAL API key created under the console's Network > Integrations. A local key can be stored per console (sealed
    # in the connection's secret), and local_probe() settles which transport actually reaches the console with it.

    def _unifi_account(self, account_id):
        a = self.db.one("SELECT * FROM net_accounts WHERE id=? AND kind='unifi'", (account_id,))
        if not a:
            raise NetError("UniFi connection not found.")
        return a

    def consoles(self, account_id):
        """The distinct consoles this UniFi connection has sites on: {host, name, key_set, public}. `host` is the
        /v1/hosts id; `key_set` is whether a local API key is stored for it; `public` is whether its address is
        reachable from the internet (needed for a direct-to-console read)."""
        a = self._unifi_account(account_id)
        keys = self._secret(a).get("local_keys") or {}
        hosts = self.client(a).hosts()
        site_ids = [r["id"] for r in self.db.q("SELECT id FROM net_sites WHERE account_id=?", (account_id,))]

        def hname(h):
            rs = h.get("reportedState") or {}
            return rs.get("hostname") or rs.get("name") or h.get("ipAddress") or h.get("id")

        out = []
        for h in hosts:
            hid = h.get("id")
            if hid and any(hid in sid for sid in site_ids):   # only consoles this connection actually uses
                out.append({"host": hid, "name": hname(h), "key_set": bool(keys.get(hid)), "public": bool(public(h.get("ipAddress")))})
        return sorted(out, key=lambda c: (c["name"] or "").lower())

    def set_local_key(self, account_id, host, key):
        """Store (or clear, if key is blank) the local API key for one console, sealed in the connection's secret."""
        a = self._unifi_account(account_id)
        host = str(host or "").strip()
        if not host:
            raise NetError("Which console?")
        sec = self._secret(a)
        keys = dict(sec.get("local_keys") or {})
        key = str(key or "").strip()[:500]
        if key:
            keys[host] = key
        else:
            keys.pop(host, None)
        sec["local_keys"] = keys
        blob, enc = self.vault.seal(json.dumps(sec).encode(), f"netacct:{account_id}")
        self.db.run("UPDATE net_accounts SET secret=? WHERE id=?",
                    (json.dumps({"data": base64.b64encode(blob).decode(), "enc": enc}), account_id))
        return {"host": host, "key_set": bool(key)}

    def local_probe(self, account_id, host):
        """Read-only: settle which transport reaches a console's Network Integration API. Tries, in order:
          1) the cloud connector proxy with the account's Site Manager key (the current path - expected 403 when the
             account doesn't own the console);
          2) the same connector proxy but carrying the stored LOCAL key (does the connector pass a local key through,
             or gate on ownership first?).
        A third transport - the console directly at its public address with the local key - needs the console's
        self-signed certificate to be accepted, so it is built separately once this probe shows it's needed."""
        a = self._unifi_account(account_id)
        host = str(host or "").strip()
        local_key = (self._secret(a).get("local_keys") or {}).get(host)
        cl = self.client(a)
        h = next((x for x in cl.hosts() if x.get("id") == host), None)
        if not h:
            raise NetError("That console isn't in this connection's host list.")
        rs = h.get("reportedState") or {}
        name = rs.get("hostname") or rs.get("name") or host
        ip = public(h.get("ipAddress"))
        base = f"/v1/connector/consoles/{urllib.parse.quote(host)}/proxy/network/integration/v1/sites"
        out = {"host": host, "console": name, "public_ip": bool(ip), "local_key_set": bool(local_key), "transports": []}

        if cl.demo:   # simulate a console the account doesn't own: the current path 403s, a stored local key gets through
            c1 = "Cloud connector proxy + Site Manager key (current path)"
            c2 = "Cloud connector proxy + local key"
            out["transports"].append({"name": c1, "ok": False, "error": "HTTP 403 (the key's account can't see this): not the owner of this host"})
            out["transports"].append({"name": c2, "ok": True, "sites": 2} if local_key
                                      else {"name": c2, "ok": False, "error": "No local API key stored for this console yet - add one above, then test."})
            return out

        def via_connector(key, label):
            try:
                data = (cl._call(base, {"limit": "5"}, timeout=25, key=key) or {}).get("data") or []
                return {"name": label, "ok": True, "sites": len(data)}
            except NetError as e:
                return {"name": label, "ok": False, "error": str(e)}

        out["transports"].append(via_connector(None, "Cloud connector proxy + Site Manager key (current path)"))
        if local_key:
            out["transports"].append(via_connector(local_key, "Cloud connector proxy + local key"))
        else:
            out["transports"].append({"name": "Cloud connector proxy + local key", "ok": False,
                                      "error": "No local API key stored for this console yet - add one above, then test."})
        return out

    def unplaced(self):
        return self.db.q("""SELECT d.id, d.name, d.model, d.mac, d.ip, d.status, d.version, d.update_available, d.host AS console, a.name AS account
                            FROM net_devices d JOIN net_accounts a ON a.id = d.account_id WHERE d.site_key IS NULL ORDER BY a.name, d.host, d.name""")

    def conditions(self, minutes):
        """One alert per site with devices offline for `minutes` (alerts.py)."""
        out, limit = {}, time.time() - minutes * 60
        for s in self.sites():
            if s["offline"] and s["offline_since"] and s["offline_since"] < limit:
                names = [plain(d["name"]) for d in self.devices(s["id"]) if not online(d["status"])]
                plat = KINDS.get(s["kind"], "")
                where = plain(s["account"]) + (f" / {'organization' if s['kind'] == 'engenius' else 'console'} {plain(s['console'])}" if s["console"] else "")
                more = " ..." if len(names) > 20 else ""
                out[f"net:{s['id']}"] = ("unifi", None, s["org_id"], f"{plat} {plain(s['name'])}: {s['offline']} device{'s' if s['offline'] != 1 else ''} offline",
                                         f"{where}. Offline: {', '.join(names[:20])}{more}")
        return out

    def license_conditions(self):
        """One alert per site with devices whose EnGenius license has ended or is about to (alerts.py)."""
        out = {}
        for s in self.sites():
            if not s["licenses"]:
                continue
            lines = []
            for d in sorted((d for d in self.devices(s["id"]) if d["license"]), key=lambda d: d["license_until"] or 0):
                on = f" on {time.strftime('%Y-%m-%d', time.localtime(d['license_until']))}" if d["license_until"] else ""
                lines.append(f"- {plain(d['name'])} ({plain(d['model'])}): {'license ended' if d['license'] == 'expired' else 'license ends'}{on}")
            what = " and ".join(f"{s['licenses'][k]} {t}" for k, t in (("expired", "expired"), ("soon", "ending soon")) if s["licenses"].get(k))
            out[f"netlic:{s['id']}"] = ("net_license", None, s["org_id"], f"{KINDS.get(s['kind'], '')} {plain(s['name'])}: device licenses - {what}",
                                        "\n".join(lines[:20]) + ("\n..." if len(lines) > 20 else ""))
        return out


# --- demo data (dev mode, key "demo") ------------------------------------------------------------------------------------------
def _demo_unifi():
    r = random.Random(7)
    hosts = [{"id": f"demo-host-{i}", "ipAddress": ip, "reportedState": {"hostname": n}}
             for i, (n, ip) in enumerate([("Northwind-UCG", "203.0.113.3"), ("AcmeDental-UDM", "198.51.100.11"), ("MSP-Hosted-Network", "198.51.100.12")])]

    def stats(total, off, upd, wifi, wired, isp):
        return {"counts": {"totalDevice": total, "offlineDevice": off, "pendingUpdateDevice": upd, "wifiClient": wifi, "wiredClient": wired,
                           "guestClient": r.randint(0, 6), "criticalNotification": 0},
                "ispInfo": {"name": isp}, "percentages": {"wanUptime": round(r.uniform(97.5, 100), 2)}, "internetIssues": []}
    sites = [{"siteId": "s-nw", "hostId": "demo-host-0", "meta": {"name": "default", "desc": "Northwind Clinics", "gatewayMac": "70:a7:41:00:00:01"}, "statistics": stats(6, 1, 2, 31, 12, "Cox Business")},
             {"siteId": "s-acme", "hostId": "demo-host-1", "meta": {"name": "default", "desc": "Acme Dental", "gatewayMac": "70:a7:41:00:01:01"}, "statistics": stats(4, 0, 0, 14, 6, "Spectrum")},
             {"siteId": "s-h1", "hostId": "demo-host-2", "meta": {"name": "a1b2c3", "desc": "Bluewater Library", "gatewayMac": "70:a7:41:00:02:01"},
              "statistics": {**stats(3, 0, 1, 22, 3, "AT&T"), "wans": {"WAN": {"externalIp": "203.0.113.5"}}}},
             {"siteId": "s-h2", "hostId": "demo-host-2", "meta": {"name": "d4e5f6", "desc": "Harbor Insurance", "gatewayMac": "70:a7:41:00:03:01"}, "statistics": stats(2, 0, 0, 8, 4, "Lumen")}]

    def dev(h, k, name, model, console=False, status="online", upd=None):
        return {"id": f"d-{h}-{k}", "mac": f"70:a7:41:00:{h:02x}:{k:02x}", "name": name, "model": model, "ip": f"192.168.{h}.{k}", "status": status,
                "version": "7.0.23", "updateAvailable": upd, "isConsole": console, "startupTime": "2026-09-30T11:02:00Z"}
    groups = [{"hostId": "demo-host-0", "hostName": "Northwind-UCG", "devices": [dev(0, 1, "Northwind-UCG", "UCG Ultra", True), dev(0, 2, "Front desk switch", "USW Lite 16 PoE", upd="7.1.26"),
                                                                               dev(0, 3, "Lobby AP", "U6 Pro"), dev(0, 4, "Exam rooms AP", "U6 Lite", upd="6.6.77"),
                                                                               dev(0, 5, "Back office AP", "U6 Lite", status="offline"), dev(0, 6, "Server room switch", "USW 24")]},
              {"hostId": "demo-host-1", "hostName": "AcmeDental-UDM", "devices": [dev(1, 1, "AcmeDental-UDM", "UDM Pro", True), dev(1, 2, "Main switch", "USW Pro 24 PoE"),
                                                                                dev(1, 3, "Operatory AP", "U7 Pro"), dev(1, 4, "Waiting room AP", "U6+")]},
              {"hostId": "demo-host-2", "hostName": "MSP-Hosted-Network", "devices": [dev(2, 1, "Library gateway", "UXG Lite"), dev(2, 2, "Library AP 1", "U6 LR", upd="6.6.77"),
                                                                                    dev(2, 3, "Library AP 2", "U6 LR"), dev(3, 1, "Harbor gateway", "UXG Pro"), dev(3, 2, "Harbor AP", "U6 Mesh")]}]
    return hosts, sites, groups


def _demo_uisp():
    sites = [{"id": "u-tower", "identification": {"id": "u-tower", "name": "Main tower", "type": "site"}, "description": {"address": "1200 Ridge Rd"}},
             {"id": "u-farm", "identification": {"id": "u-farm", "name": "Miller Farm", "type": "endpoint"}, "description": {"address": "18 County Rd 4"}}]

    def dev(i, name, model, site, status="active", cur="v8.7.11", latest=None, up=864000):
        return {"identification": {"id": f"ud-{i}", "mac": f"24:5a:4c:00:00:{i:02x}", "displayName": name, "modelName": model, "site": {"id": site},
                                   "firmwareVersion": cur}, "overview": {"status": status, "uptime": up}, "firmware": {"current": cur, "latest": latest or cur, "compatible": True},
                "ipAddress": f"10.20.0.{i}/24"}
    return sites, [dev(1, "Tower router", "EdgeRouter 6P", "u-tower", cur="v2.0.9", latest="v2.0.9-hotfix.7"), dev(2, "Sector north", "LiteAP AC", "u-tower"),
                   dev(3, "Sector south", "LiteAP AC", "u-tower", latest="v8.7.15"), dev(4, "Miller Farm CPE", "LiteBeam 5AC Gen2", "u-farm", status="disconnected", up=None)]
