"""Talks to a router over its WireGuard tunnel with the RouterOS v7 REST API (http://<tunnel ip>/rest/...).
Plain HTTP is fine here: the traffic never leaves the encrypted WireGuard tunnel, and the router only accepts it from the
controller's tunnel address.

SimRouter stands in for real routers in dev mode (TM_DEV=1) so the whole app can be built and tested without hardware.
"""
import base64
import copy
import ipaddress
import json
import math
import random
import time
import hashlib
import http.client
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

VPN_TAG = "TikManager VPN"   # comment on every object the site-to-site VPN adds, so it can be removed exactly
VPN_IFACE = "tikmanager-vpn"
RA_IFACE = "tikmanager-ra"   # remote access (remoteaccess.py): people connecting in with WireGuard for Windows etc.
SCAN_TAG = "TikManager scanner"   # scanner access (scanaccess.py): its user group, user, address list and firewall rule
SCAN_GROUP = "tm-scanner"
RA_TAG = "TikManager remote access"   # comment on everything remote access adds (peers: "TikManager remote access: <name>")
WGB_TAG = "TikManager WG"   # WireGuard Builder wizard; each build's objects carry "TikManager WG #<id>" so they remove exactly
IPSEC_TAG = "TikManager IPsec"   # IPsec Tunnel wizard; each build's objects carry "TikManager IPsec #<id>"
MPLS_TAG = "TikManager MPLS"   # MPLS/VPLS wizard (experimental); each build's objects carry "TikManager MPLS #<id>"
MPLS_CORE_TAG = "TikManager MPLS-Core"   # MPLS Core wizard (experimental); each core's objects carry "TikManager MPLS-Core #<id>"
BGP_TAG = "TikManager BGP"   # Routing wizards (experimental, routingbuild.py): "TikManager BGP #<id>" ...; the bare tag = the shared BGP instance
OSPF_TAG = "TikManager OSPF"
FILTER_TAG = "TikManager Filter"
GUEST_TAG = "TikManager Guest"   # Guest network wizard (guestnet.py): "TikManager Guest #<id>", objects named tm-guest<id>...
DUALWAN_TAG = "TikManager Dual-WAN"   # Dual-WAN wizard (experimental); each build's objects carry "TikManager Dual-WAN #<id>"


class RouterError(Exception):
    pass


class NoConnection(RouterError):
    """The connection couldn't be opened (refused, TLS handshake, connect timeout) - so the request never reached the
    router and is safe to send again another way."""


class CutOff(RouterError):
    """The router's answer stopped part-way (seen on large answers - a backup's export - over www-ssl)."""


# HTTPS to the router runs inside TikManager's WireGuard tunnel, where the router is already authenticated by its
# WireGuard key. Its certificate is usually self-signed, so it isn't checked against a CA - it's *pinned* instead: the
# SHA-256 of the certificate TikManager saw when it switched the router to HTTPS (devices.api_tls_fp; first use when
# that's missing). A different certificate is refused (CertChanged) - never silently accepted, and never a reason to drop
# to HTTP - until a technician trusts the new one on the router page.
TLS = ssl.create_default_context()
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE   # the pin below does the checking
HTTPS_CERT = "tikmanager-https"
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
TLS_PORTS = (8443, 9443, 10443, 18443)   # for www-ssl when 443 is taken (SSTP, another service)


class CertChanged(RouterError):
    """The router's HTTPS certificate isn't the pinned one."""
    def __init__(self, seen, pinned):
        self.seen, self.pinned = seen, pinned
        super().__init__(f"The router's HTTPS certificate changed (now SHA-256 {seen[:16]}..., trusted {pinned[:16]}...) - TikManager doesn't use it "
                         "until a technician trusts the new certificate (router page > Settings > Management connection).")


class _PinnedHTTPS(urllib.request.HTTPSHandler):
    """HTTPS that compares the server certificate's SHA-256 with the pinned one right after the handshake."""

    def __init__(self, pin, seen_cb=None):
        super().__init__(context=TLS)
        self.pin, self.seen_cb = pin, seen_cb

    def https_open(self, req):
        return self.do_open(self._connection, req, context=TLS)

    def _connection(self, host, **kw):
        conn = http.client.HTTPSConnection(host, **kw)
        connect = conn.connect

        def checked():
            connect()
            got = hashlib.sha256(conn.sock.getpeercert(binary_form=True) or b"").hexdigest()
            if self.pin and got != self.pin:
                conn.close()
                raise CertChanged(got, self.pin)
            if not self.pin and self.seen_cb:
                self.seen_cb(got)
        conn.connect = checked
        return conn


def _yes(v):
    return str(v).lower() in ("true", "yes")


def _covers(addr_list, ip):
    import ipaddress
    for a in str(addr_list or "").split(","):
        try:
            if a.strip() and ipaddress.ip_address(ip) in ipaddress.ip_network(a.strip(), strict=False):
                return True
        except ValueError:
            pass
    return False


def _script_str(v):
    """A value as a quoted RouterOS script string (same rules as ports.q: no control characters; quotes, backslashes, $ and ? escaped)."""
    v = re.sub(r"[\x00-\x1f\x7f]", " ", str(v))
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("?", "\\?") + '"'


def _rid(v):
    """A RouterOS .id (*1A) for a REST path - anything else could point the call at another menu."""
    if not re.fullmatch(r"\*[0-9A-Fa-f]{1,8}", str(v)):
        raise RouterError("That isn't a RouterOS item id.")
    return v


MAX_ANSWER = 200_000_000   # bytes in one REST answer (big exports and file reads stay well under this)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect from a router: its answer stays an answer (HTTP 30x), the login isn't sent elsewhere."""
    def redirect_request(self, *a, **k):
        return None


class RouterOS:
    def __init__(self, ip, user, password, timeout=8, port=80, tls_port=None, tls_fp=None, http_first=False):
        self.ip = ip
        self.base = f"http://{ip}/rest" if int(port) == 80 else f"http://{ip}:{int(port)}/rest"
        self.tls_base = f"https://{ip}:{int(tls_port)}/rest" if tls_port else None
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.timeout = timeout
        self.fell_back = False     # HTTPS didn't connect, this client carries on over HTTP
        self.on_fallback = None    # poller: record it (once in a while) and avoid HTTPS for a few minutes
        self.tls_only = False      # no HTTP fallback (proving HTTPS alone works before WebFig over HTTP goes off)
        self.tls_fp = tls_fp       # the pinned certificate SHA-256 (None: trust and report the first one seen - on_tls_seen)
        self.on_tls_seen = None    # poller: save a first-seen fingerprint
        self.on_cert_changed = None   # poller: record a changed certificate
        self.http_first = http_first  # HTTPS failed a few minutes ago: try HTTP first, and HTTPS when HTTP is refused
        self.on_https_back = None     # poller: HTTPS answered again (HTTP was refused) - leave the fallback

    def _send(self, base, method, path, body, timeout, ctx):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            opener = urllib.request.build_opener(_PinnedHTTPS(self.tls_fp, self.on_tls_seen), _NoRedirect) if ctx is not None else urllib.request.build_opener(_NoRedirect)
            with opener.open(req, timeout=timeout or self.timeout) as r:
                raw = r.read(MAX_ANSWER + 1)
                if len(raw) > MAX_ANSWER:   # a router (or something pretending to be one) can't fill the server's memory
                    raise RouterError(f"The router's answer was larger than {MAX_ANSWER // 1_000_000} MB - TikManager stopped reading it.")
                return json.loads(raw) if raw else None
        except CertChanged as e:
            if self.on_cert_changed:
                self.on_cert_changed(e.seen)
            raise
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:200]
            if e.code == 401:
                raise RouterError("The router refused TikManager's login (was the tikmanager user changed?)") from None
            raise RouterError(f"HTTP {e.code}: {detail}") from None
        except urllib.error.URLError as e:   # urllib wraps only failures while connecting / sending - never a request the router ran
            raise NoConnection(f"Unreachable over the tunnel: {getattr(e, 'reason', e)}") from None
        except http.client.IncompleteRead as e:
            raise CutOff(f"The router's answer was cut off ({len(e.partial)} bytes arrived, {e.expected} more expected)") from None
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            raise RouterError(f"Unreachable over the tunnel: {getattr(e, 'reason', e)}") from None

    def _req(self, method, path, body=None, timeout=None, safe=False):
        """safe: a read that changes nothing (GETs always), so an answer cut off over HTTPS may be asked for again."""
        safe = safe or method == "GET"
        if self.http_first and self.tls_base and not self.fell_back:
            try:
                return self._send(self.base, method, path, body, timeout, None)
            except NoConnection:   # HTTP refused (WebFig over HTTP is off on this router): HTTPS is the only way in
                self.http_first = False
                r = self._send(self.tls_base, method, path, body, max(timeout or self.timeout, 20), TLS)
                if self.on_https_back:
                    self.on_https_back()
                return r
        if self.tls_base and not self.fell_back:
            try:
                return self._send(self.tls_base, method, path, body, timeout, TLS)
            except NoConnection as e:   # HTTPS isn't answering (service off, port or certificate changed): HTTP, if it's still on
                if self.tls_only:
                    raise
                self.fell_back = True
                if self.on_fallback:
                    self.on_fallback(str(e))
            except CutOff as e:
                if not safe:
                    raise
                try:   # once more over HTTPS, then this one read over HTTP
                    return self._send(self.tls_base, method, path, body, timeout, TLS)
                except CutOff:
                    if self.tls_only:
                        raise
                    if self.on_fallback:
                        self.on_fallback(f"{e} - this read went over HTTP")
        return self._send(self.base, method, path, body, timeout, None)

    def get(self, path):
        return self._req("GET", path)

    BGP_SESSION = ("name", "remote.address", "remote.as", "established", "uptime", "prefix-count", "local.role")
    ROUTING = {   # router page > Routing, read live - menu: fields kept (whitelist)
        "ospf_instances": ("/routing/ospf/instance", ("name", "version", "router-id", "disabled")),
        "ospf_areas": ("/routing/ospf/area", ("name", "area-id", "instance", "type", "disabled")),
        "ospf_neighbors": ("/routing/ospf/neighbor", ("instance", "area", "address", "router-id", "state", "adjacency", "state-changes", "interface")),
        "rip_instances": ("/routing/rip/instance", ("name", "disabled")),
        "rip_neighbors": ("/routing/rip/neighbor", ("instance", "address", "routes", "packets-total", "bad-packets", "timeout")),
    }
    ROUTE_FLAGS = ("static", "connect", "bgp", "ospf", "rip", "dhcp", "vpn", "modem", "copy")
    ROUTE_LIMIT = 5000   # above this many BGP prefixes the route table isn't listed (a full table is far too big to read)

    def routing(self, bgp_prefixes=0):
        """Router page > Routing: OSPF and RIP instances / neighbors, and active routes counted by protocol (plus the
        default routes) - unless BGP brings in more than ROUTE_LIMIT prefixes."""
        out = {}
        for key, (menu, keep) in self.ROUTING.items():
            rows = self.optional(lambda menu=menu: self.get(menu), []) or []
            out[key] = [{k: r[k] for k in keep if k in r} for r in rows if isinstance(r, dict)]
        if bgp_prefixes > self.ROUTE_LIMIT:
            out["routes"] = {"skipped": f"BGP brings in {bgp_prefixes:,} prefixes - the route table isn't listed here."}
            return out
        rows = self.optional(lambda: self.get("/ip/route?active=true&.proplist=dst-address,gateway,distance,routing-table," + ",".join(self.ROUTE_FLAGS)), []) or []
        counts, defaults = {}, []
        for r in rows if isinstance(rows, list) else []:
            kind = next((f for f in self.ROUTE_FLAGS if str(r.get(f)).lower() == "true"), "other")
            counts[kind] = counts.get(kind, 0) + 1
            if r.get("dst-address") in ("0.0.0.0/0", "::/0"):
                defaults.append({"gateway": r.get("gateway", ""), "distance": r.get("distance", ""), "kind": kind, "table": r.get("routing-table", "")})
        out["routes"] = {"active": sum(counts.values()), "by_kind": counts, "defaults": defaults}
        return out

    def bgp_sessions(self):
        """Live BGP sessions (/routing/bgp/session) - whitelisted fields. Raises RouterError if the router can't be read."""
        rows = self.get("/routing/bgp/session") or []
        return [{k: r[k] for k in self.BGP_SESSION if k in r} for r in rows if isinstance(r, dict)]

    def ospf_neighbors(self):
        """(enabled OSPF instances' names, live neighbors) - whitelisted fields. Raises RouterError if either can't be read:
        a neighbor missing from this list counts as down, so a failed read must never look like an empty one."""
        inst = [r.get("name") for r in self.get("/routing/ospf/instance") or [] if not _yes(r.get("disabled"))]
        rows = (self.get("/routing/ospf/neighbor") or []) if inst else []
        return inst, [{k: r[k] for k in self.ROUTING["ospf_neighbors"][1] if k in r} for r in rows if isinstance(r, dict)]

    def reachable(self):
        """Raises RouterError unless the router answers over the tunnel now (strict - unlike optional() reads)."""
        self._req("GET", "/system/identity", timeout=10)
        return True

    # --- HTTPS for TikManager's own management connection ----------------------------------------------------------
    def https_setup(self, tm_ip):
        """Get www-ssl ready for TikManager without disturbing anyone using it: keep its certificate and port if it has
        them (a self-signed "tikmanager-https" certificate only when it has none; port 443 moves to 8443... only when
        SSTP or another service holds 443), and make sure it isn't open to the world - TikManager's tunnel address only if
        the service was off, the private ranges + TikManager if it was open to everyone, else the existing list + TikManager.
        Returns what to connect to and what to put back (https_revert)."""
        svcs = [x for x in self.get("/ip/service") or [] if not _yes(x.get("dynamic")) and not _yes(x.get("connection"))]   # 7.20+: no connection rows
        s = next((x for x in svcs if x.get("name") == "www-ssl"), None)
        if not s:
            raise RouterError("This router has no www-ssl service.")
        prop = "available-from" if "available-from" in s else "address"
        was_off = _yes(s.get("disabled"))
        port = int(s.get("port") or 443)
        prev = {"id": s[".id"], "prop": prop, "addr": s.get(prop) or "", "disabled": "yes" if was_off else "no",
                "certificate": s.get("certificate") or "none", "port": str(port)}
        body, created = {}, False
        cert = s.get("certificate") or "none"
        if cert == "none":
            signed = lambda c: bool(c.get("fingerprint")) or _yes(c.get("private-key"))
            tpl = (self.get(f"/certificate?name={HTTPS_CERT}") or [None])[0]
            if tpl and not signed(tpl):   # an unsigned template from an earlier try (made without key-cert-sign): start again
                self._req("DELETE", f"/certificate/{tpl['.id']}", timeout=15)
                tpl = None
            if not tpl:
                self._req("PUT", "/certificate", {"name": HTTPS_CERT, "common-name": self.ip, "key-size": "2048", "days-valid": "3650",
                                                  "key-usage": "digital-signature,key-encipherment,key-cert-sign,tls-server"}, timeout=30)   # key-cert-sign:
                # it signs itself - without it RouterOS looks for a separate CA ("failure: CA not found")
                created = True
            if not tpl or not signed(tpl):
                # sign with the terminal command (/execute, like the backups' export) - its output carries the router's message
                out = ""
                try:
                    r = self._req("POST", "/execute", {"script": f"/certificate sign {HTTPS_CERT}", "as-string": ""}, timeout=120)
                    out = str((r or {}).get("ret") or "") if isinstance(r, dict) else ""
                except RouterError as e:
                    if "HTTP" in str(e):
                        out = str(e)
                ok = False
                if "failure" not in out.lower() and "error" not in out.lower():
                    for _ in range(90):   # signing a 2048-bit key takes a while on small routers
                        c = (self.get(f"/certificate?name={HTTPS_CERT}") or [{}])[0]
                        if signed(c):
                            ok = True
                            break
                        time.sleep(1)
                if not ok:   # don't leave a half-made certificate behind
                    for c in self.get(f"/certificate?name={HTTPS_CERT}") or []:
                        if not signed(c):
                            self.optional(lambda c=c: self._req("DELETE", f"/certificate/{c['.id']}", timeout=15))
                    raise RouterError("The router couldn't make its HTTPS certificate" + (f": {out.strip()[:200]}" if out.strip() else
                                      " in time - try again in a minute") + ". Nothing was changed.")
            body["certificate"] = cert = HTTPS_CERT
        if was_off and port == 443:   # turning it on: don't collide with SSTP (or anything else) on 443
            used = {int(x.get("port") or 0) for x in svcs if x.get("name") != "www-ssl" and not _yes(x.get("disabled"))}
            sstp = self.optional(lambda: self.get("/interface/sstp-server/server"), {}) or {}
            sstp = sstp[0] if isinstance(sstp, list) and sstp else sstp if isinstance(sstp, dict) else {}
            if _yes(sstp.get("enabled")):
                used.add(int(sstp.get("port") or 443))
            if 443 in used:
                port = next(p for p in TLS_PORTS if p not in used)
                body["port"] = str(port)
        addr = s.get(prop) or ""
        want = f"{tm_ip}/32" if was_off else ",".join(list(PRIVATE) + [f"{tm_ip}/32"]) if not addr else \
            addr if _covers(addr, tm_ip) else f"{addr},{tm_ip}/32"
        if want != addr:
            body[prop] = want
        if was_off:
            body["disabled"] = "no"
        if body:
            self._req("PATCH", f"/ip/service/{s['.id']}", body, timeout=15)
        return {"port": port, "cert": cert, "created_cert": created, "prev": prev, "allowed": want, "changed": body}

    def https_test(self, port):
        """Fetch the identity over HTTPS only (no fallback). Returns the certificate's SHA-256 fingerprint."""
        self._send(f"https://{self.ip}:{int(port)}/rest", "GET", "/system/identity", None, 20, TLS)
        try:
            pem = ssl.get_server_certificate((self.ip, int(port)), timeout=10)
            return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        except (OSError, ValueError):
            return ""

    def https_revert(self, info):
        """Put www-ssl back exactly as https_setup found it (and remove a certificate it made)."""
        p = info["prev"]
        self._req("PATCH", f"/ip/service/{p['id']}", {p["prop"]: p["addr"], "disabled": p["disabled"], "certificate": p["certificate"],
                                                     "port": p["port"]}, timeout=15)
        if info.get("created_cert"):
            for c in self.get(f"/certificate?name={HTTPS_CERT}") or []:
                self._req("DELETE", f"/certificate/{c['.id']}", timeout=15)

    # --- scanner access (scanaccess.py): a read-only REST login for ConnectSecure & co, from their address only ---------
    def _www_ssl(self):
        s = next((x for x in self.get("/ip/service") or [] if x.get("name") == "www-ssl" and not _yes(x.get("dynamic"))
                  and not _yes(x.get("connection"))), None)
        if not s:
            raise RouterError("This router has no www-ssl service.")
        return s, ("available-from" if "available-from" in s else "address")

    def scan_apply(self, cfg):
        """cfg: {user, password, sources (IPs / small networks), old_user}. Read-only group + user (sign-in from the sources
        only), www-ssl on and reachable from them, a firewall accept rule. Never touches anything TikManager didn't make."""
        srcs = [s if "/" in s else f"{s}/32" for s in cfg["sources"]]
        g = next(iter(self.get(f"/user/group?name={SCAN_GROUP}") or []), None)
        if g and g.get("comment") != SCAN_TAG:
            raise RouterError(f"this router already has a user group named {SCAN_GROUP} that TikManager didn't make - nothing was changed")
        u = next(iter(self.get(f"/user?name={urllib.parse.quote(cfg['user'])}") or []), None)
        if u and u.get("comment") != SCAN_TAG:
            raise RouterError(f"this router already has a user named {cfg['user']} that TikManager didn't make - pick another user name")
        last = None
        for pol in ("read,api,rest-api", "read,api"):   # read without "sensitive": passwords and keys stay hidden
            try:
                if g:
                    self._req("PATCH", f"/user/group/{g['.id']}", {"policy": pol}, timeout=15)
                else:
                    self._req("PUT", "/user/group", {"name": SCAN_GROUP, "policy": pol, "comment": SCAN_TAG}, timeout=15)
                last = None
                break
            except RouterError as e:
                last = e
        if last:
            raise last
        if cfg.get("old_user") and cfg["old_user"] != cfg["user"]:
            for x in self.get(f"/user?name={urllib.parse.quote(cfg['old_user'])}") or []:
                if x.get("comment") == SCAN_TAG:
                    self._req("DELETE", f"/user/{x['.id']}", timeout=15)
        body = {"group": SCAN_GROUP, "password": cfg["password"], "address": ",".join(srcs), "comment": SCAN_TAG}
        if u:
            self._req("PATCH", f"/user/{u['.id']}", body, timeout=15)
        else:
            self._req("PUT", "/user", {"name": cfg["user"], **body}, timeout=15)
        info = self.https_setup(srcs[0].split("/")[0])   # certificate, port, never open to everyone
        s, prop = self._www_ssl()
        have = [a for a in (s.get(prop) or "").split(",") if a]
        add = [x for x in srcs if x not in have and not (x.endswith("/32") and _covers(",".join(have), x[:-3]))]
        if add and have:
            self._req("PATCH", f"/ip/service/{s['.id']}", {prop: ",".join(have + add)}, timeout=15)
        self._scan_clear_fw()
        for x in srcs:
            self._req("PUT", "/ip/firewall/address-list", {"list": SCAN_GROUP, "address": x, "comment": SCAN_TAG}, timeout=15)
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        self._req("PUT", "/ip/firewall/filter", {"chain": "input", "protocol": "tcp", "dst-port": str(info["port"]), "src-address-list": SCAN_GROUP,
                                                 "action": "accept", "comment": SCAN_TAG, **({"place-before": first} if first else {})}, timeout=15)
        return {"port": info["port"]}

    def _scan_clear_fw(self):
        for r in self.get("/ip/firewall/filter") or []:
            if r.get("comment") == SCAN_TAG:
                self._req("DELETE", f"/ip/firewall/filter/{r['.id']}", timeout=15)
        for r in self.optional(lambda: self.get(f"/ip/firewall/address-list?list={SCAN_GROUP}"), []) or []:
            if r.get("comment") == SCAN_TAG:
                self._req("DELETE", f"/ip/firewall/address-list/{r['.id']}", timeout=15)

    def scan_clear(self, sources):
        """Remove exactly what scan_apply made. www-ssl stays as it is apart from the scanner's addresses - and if they
        were all it allowed, it's turned off rather than left open to everyone."""
        for u in self.get("/user") or []:
            if u.get("comment") == SCAN_TAG:
                self._req("DELETE", f"/user/{u['.id']}", timeout=15)
        for g in self.get(f"/user/group?name={SCAN_GROUP}") or []:
            if g.get("comment") == SCAN_TAG:
                self._req("DELETE", f"/user/group/{g['.id']}", timeout=15)
        self._scan_clear_fw()
        try:
            s, prop = self._www_ssl()
        except RouterError:
            return
        gone = {x if "/" in x else f"{x}/32" for x in sources} | set(sources)
        have = [a for a in (s.get(prop) or "").split(",") if a]
        keep = [a for a in have if a not in gone]
        if keep != have:
            self._req("PATCH", f"/ip/service/{s['.id']}", {prop: ",".join(keep)} if keep else {"disabled": "yes"}, timeout=15)

    def post(self, path, body):
        return self._req("POST", path, body, timeout=15)

    def optional(self, fn, default=None):
        """Menus that may not exist on this router (no wireless, no LTE, CHR without routerboard ...)."""
        try:
            return fn()
        except RouterError:
            return default

    def status(self) -> dict:
        res = self.get("/system/resource") or {}
        ident = (self.get("/system/identity") or {}).get("name")
        rb = self.optional(lambda: self.get("/system/routerboard"), {}) or {}
        ifaces = self.get("/interface") or []
        names = [i.get("name") for i in ifaces if i.get("name") and i.get("disabled") != "true"]
        # live rates for every interface in one call (like Cloutik's monitor-traffic loop)
        live = {m.get("name"): m for m in (self.optional(lambda: self.post("/interface/monitor-traffic",
                {"interface": ",".join(names), "once": ""}), []) or [])} if names else {}
        eth = {e.get("name"): e for e in self.optional(lambda: self.get("/interface/ethernet"), []) or []}
        eth_mon = {m.get("name"): m for m in (self.optional(lambda: self.post("/interface/ethernet/monitor",
                   {"numbers": ",".join(eth), "once": ""}), []) or [])} if eth else {}
        vlans = {v.get("name"): v for v in self.optional(lambda: self.get("/interface/vlan"), []) or []}
        wifi = {w.get("name"): w for w in (self.optional(lambda: self.get("/interface/wifi"), []) or [])
                + (self.optional(lambda: self.get("/interface/wireless"), []) or [])}
        lte = {lt.get("name"): lt for lt in self.optional(lambda: self.get("/interface/lte"), []) or []}
        lte_mon = {}
        for n in lte:
            m = self.optional(lambda n=n: self.post("/interface/lte/monitor", {"numbers": n, "once": ""}), [])
            lte_mon[n] = (m[0] if isinstance(m, list) and m else m) or {}
        out = []
        for i in ifaces:
            n = i.get("name")
            row = {"name": n, "type": i.get("type"), "running": i.get("running") == "true", "disabled": i.get("disabled") == "true",
                   "rx": int(i.get("rx-byte") or 0), "tx": int(i.get("tx-byte") or 0), "comment": i.get("comment") or "",
                   "mac": i.get("mac-address") or "", "mtu": i.get("actual-mtu") or i.get("mtu") or "",
                   "rx_bps": _num(live.get(n, {}).get("rx-bits-per-second")), "tx_bps": _num(live.get(n, {}).get("tx-bits-per-second"))}
            if n in eth:
                row["speed"] = eth_mon.get(n, {}).get("rate") or eth[n].get("speed") or ""
                em = eth_mon.get(n, {})
                if em.get("sfp-rx-power") not in (None, ""):   # fibre module: optical levels (dBm), temperature, supply voltage
                    num = lambda k: _num(str(em.get(k) or "").rstrip("CVdBm% "))
                    row["sfp"] = {"rx": num("sfp-rx-power"), "tx": num("sfp-tx-power"), "temp": num("sfp-temperature"),
                                  "volt": num("sfp-supply-voltage")}
            if n in vlans:
                row.update(vlan_id=vlans[n].get("vlan-id"), parent=vlans[n].get("interface"))
            if n in wifi:
                w = wifi[n]
                row.update(ssid=w.get("ssid") or w.get("configuration.ssid") or "", band=w.get("band") or w.get("channel.band") or "",
                           freq=w.get("frequency") or w.get("channel.frequency") or "", mode=w.get("mode") or w.get("configuration.mode") or "")
            if n in lte:
                m = lte_mon.get(n, {})
                row.update(operator=m.get("current-operator") or m.get("operator") or "", rsrp=m.get("rsrp"), rsrq=m.get("rsrq"),
                           sinr=m.get("sinr"), rssi=m.get("rssi"), cell=m.get("current-cellid") or m.get("cell-id") or "",
                           band_lte=m.get("primary-band") or "", access=m.get("access-technology") or "")
            out.append(row)
        wan, nets = self.addressing(out)
        for row in out:   # for internet-link monitoring: each interface's address, and the one the default route uses now
            row["ip"] = getattr(self, "_if_addr", {}).get(row["name"], "")
            row["default_route"] = bool(row["name"]) and row["name"] == getattr(self, "_gw_if", "")
        return {"identity": ident, "version": res.get("version"), "board": res.get("board-name"), "uptime": res.get("uptime"),
                "cpu": int(res.get("cpu-load") or 0), "mem_total": int(res.get("total-memory") or 0),
                "mem_used": int(res.get("total-memory") or 0) - int(res.get("free-memory") or 0),
                "model": rb.get("model") or res.get("board-name"), "serial": rb.get("serial-number"),
                "hdd_free": int(res.get("free-hdd-space") or 0), "hdd_total": int(res.get("total-hdd-space") or 0),
                "bad_blocks": res.get("bad-blocks") or "0", "fw_current": rb.get("current-firmware") or "", "fw_upgrade": rb.get("upgrade-firmware") or "",
                "fw_factory": rb.get("factory-firmware") or "",
                "wan_ip": wan, "networks": nets, "interfaces": out}

    def ping_check(self, target, src=None, count=3):
        """Critical checks: ping target from the router (from src when given). {sent, received, avg ms, error} - or
        {router_down: True} when the router itself didn't answer."""
        body = {"address": target, "count": str(count), "interval": "0.3"}
        if src:
            body["src-address"] = src
        try:
            r = self._req("POST", "/ping", body, timeout=15)
        except (NoConnection, CutOff):
            return {"router_down": True}
        except RouterError as e:
            return {"sent": 0, "received": 0, "avg": None, "error": str(e)[:200]}
        sent = received = 0
        times = []
        for row in r if isinstance(r, list) else []:
            if "sent" in row:
                sent, received = int(row.get("sent") or 0), int(row.get("received") or 0)
            ms = _duration_ms(str(row.get("time") or ""))
            if ms is not None:
                times.append(ms)
        return {"sent": sent or count, "received": received, "avg": round(sum(times) / len(times), 1) if times else None}

    def ip_scan(self, cidr, seconds=10):
        """IPAM scan: /tool/ip-scan over a subnet from the router itself, for `seconds`. It finds hosts that answer
        (ping, ARP) and looks up their reverse DNS through the router's resolver - so a client's own internal DNS names
        show up. [{address, mac, dns}] (mac only for hosts on the router's own networks)."""
        rows = self._req("POST", "/tool/ip-scan", {"address-range": cidr, "duration": f"{int(seconds)}s"}, timeout=int(seconds) + 20)
        out = []
        for r in rows if isinstance(rows, list) else []:
            a = str(r.get("address") or "").strip()
            if a:
                out.append({"address": a, "mac": r.get("mac-address") or None, "dns": (r.get("dns") or "").strip() or None})
        return out

    def ping(self, target="1.1.1.1", count=3):
        """WAN health from the router's own point of view: (average latency ms, packet loss %), like UniFi's latency line."""
        r = self.optional(lambda: self._req("POST", "/ping", {"address": target, "count": str(count), "interval": "0.2"}, timeout=10), []) or []
        times, sent, received = [], 0, 0
        for row in r if isinstance(r, list) else []:
            if "sent" in row:
                sent, received = int(row.get("sent") or 0), int(row.get("received") or 0)
            t = str(row.get("time") or "")
            ms = _duration_ms(t)
            if ms is not None:
                times.append(ms)
        if not sent:
            return None, None
        return (round(sum(times) / len(times), 1) if times else None), round(100 * (sent - received) / sent, 1)

    # --- DNS Checker (dnscheck.py) ------------------------------------------------------------------------------
    def dns_config(self):
        """The router's DNS settings: {servers, dynamic (from the ISP / DHCP), doh, allow_remote} - IPv4 servers only."""
        x = self.optional(lambda: self.get("/ip/dns"), {}) or {}
        x = (x[0] if isinstance(x, list) and x else x) or {}
        v4 = lambda s: [a.strip() for a in str(s or "").split(",") if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a.strip())]
        return {"servers": v4(x.get("servers")), "dynamic": v4(x.get("dynamic-servers")), "doh": x.get("use-doh-server") or "",
                "allow_remote": str(x.get("allow-remote-requests")) in ("true", "yes")}

    _dns_clock = None   # whether this RouterOS has [:timestamp] (7.x): times measured on the router, not across the tunnel

    def dns_time(self, server, names):
        """Ask server for each name from the router: [ms or None (no answer)]. Measured on the router itself when it can
        ([:timestamp]); otherwise the REST call is timed and the time an empty call takes is taken off."""
        server = str(ipaddress.IPv4Address(server))
        names = [n for n in names if re.fullmatch(r"[a-z0-9.-]+", n)]
        if self._dns_clock is not False:
            # after one lookup gets no answer the rest aren't asked: each would wait out the router's DNS timeout
            body = (':local out ""; :local miss 0; :foreach n in={' + ";".join(f'"{n}"' for n in names) + '} do={ :local t0 [:timestamp]; '
                    f':if ($miss = 0) do={{ :do {{ :resolve domain-name=$n server={server}; :set out ($out . ([:timestamp] - $t0) . "|") }} '
                    'on-error={ :set miss 1; :set out ($out . "x|") } } else={ :set out ($out . "x|") } }; :put $out')
            try:
                out = self.run_script(body, timeout=60)
                self._dns_clock = True
                return [None if p.strip() == "x" else _interval_ms(p) for p in out.strip().split("|")[:len(names)]]
            except RouterError as e:
                if "timestamp" not in str(e) or self._dns_clock:
                    raise RouterError("This router can't ask a chosen DNS server (it needs a newer RouterOS 7)." if "server" in str(e) else str(e)) from None
                self._dns_clock = False
        base = min(self._timed(":put ok")[1] for _ in range(2))
        out = []
        for n in names:
            ret, ms = self._timed(f':do {{ :resolve domain-name={n} server={server}; :put ok }} on-error={{ :put x }}') if None not in out else ("x", 0)
            out.append(None if ret.strip() != "ok" else round(max(0.1, ms - base), 1))
        return out

    def _timed(self, body):
        t = time.perf_counter()
        ret = self.run_script(body, timeout=30)
        return ret, (time.perf_counter() - t) * 1000

    def run_script(self, body, timeout=120):
        """Run a RouterOS script (POST /execute, as-string) and return what it printed. Errors come back as RouterError."""
        r = self._req("POST", "/execute", {"script": body, "as-string": ""}, timeout=timeout)
        return (r or {}).get("ret", "") if isinstance(r, dict) else str(r or "")

    # --- Diagnostics (diagnostics.py) ------------------------------------------------------------------------
    def connections(self, src=None):
        """Live tracked connections from /ip/firewall/connection: [{src, dst, proto, port, orig_bytes, repl_bytes}].
        orig_* is traffic from the initiator (upload), repl_* is the reply (download). Traffic Watch samples this and
        takes byte deltas over the run. This needs only the 'read' permission - unlike torch, which needs 'sniff' that
        TikManager's least-privilege router user is deliberately not granted (torch returns 'not enough permissions')."""
        rows = self._req("GET", "/ip/firewall/connection?.proplist=src-address,dst-address,protocol,orig-bytes,repl-bytes", timeout=20)

        def split(a):
            a = str(a or "")
            if a.count(":") == 1 and "." in a:   # ipv4:port
                ip, _, p = a.rpartition(":")
                return ip, p
            return a, ""
        out = []
        for r in rows if isinstance(rows, list) else []:
            s_ip, s_port = split(r.get("src-address"))
            d_ip, d_port = split(r.get("dst-address"))
            out.append({"src": s_ip, "dst": d_ip, "proto": str(r.get("protocol") or "").lower(),
                        "port": d_port or s_port, "orig_bytes": _num(r.get("orig-bytes")) or 0, "repl_bytes": _num(r.get("repl-bytes")) or 0})
        return out

    def torch(self, interface, seconds=3, src=None):
        """Run torch on one interface for `seconds` (needs the 'sniff' permission, which TikManager's router user doesn't
        have - Traffic Watch uses connections() instead; kept for if sniff is ever granted). [{src, dst, proto, port,
        tx_bps, rx_bps}] - tx is traffic from src, rx is traffic to src, in bits/second."""
        body = {"interface": interface, "duration": str(max(1, int(seconds))), "src-address": src or "0.0.0.0/0",
                "dst-address": "0.0.0.0/0", "ip-protocol": "any", "port": "any"}
        rows = self._req("POST", "/tool/torch", body, timeout=int(seconds) + 12)

        def ip_only(a):   # with the port column on, torch can fold the address into "ip:port"
            a = str(a or "")
            return a.rsplit(":", 1)[0] if (a.count(":") == 1 and "." in a) else a
        out = []
        for r in rows if isinstance(rows, list) else []:
            out.append({"src": ip_only(r.get("src-address") or r.get("src-address6")),
                        "dst": ip_only(r.get("dst-address") or r.get("dst-address6")),
                        "proto": str(r.get("ip-protocol") or r.get("protocol") or "").lower(),
                        "port": str(r.get("port") or r.get("dst-port") or r.get("src-port") or ""),
                        "tx_bps": _num(r.get("tx")) or _num(r.get("tx-bits-per-second")) or 0,
                        "rx_bps": _num(r.get("rx")) or _num(r.get("rx-bits-per-second")) or 0})
        return out

    def latency(self, target="1.1.1.1", count=10):
        """Ping stats from the router itself: {avg, min, max, jitter, loss} (ms / %), or None if it didn't answer."""
        r = self.optional(lambda: self._req("POST", "/ping", {"address": target, "count": str(count), "interval": "0.2"},
                                             timeout=max(12, count)), []) or []
        times, sent, received = [], 0, 0
        for row in r if isinstance(r, list) else []:
            if "sent" in row:
                sent, received = int(row.get("sent") or 0), int(row.get("received") or 0)
            ms = _duration_ms(str(row.get("time") or ""))
            if ms is not None:
                times.append(ms)
        if not sent:
            return None
        jitter = round(sum(abs(times[i] - times[i - 1]) for i in range(1, len(times))) / (len(times) - 1), 1) if len(times) > 1 else 0.0
        return {"avg": round(sum(times) / len(times), 1) if times else None, "min": round(min(times), 1) if times else None,
                "max": round(max(times), 1) if times else None, "jitter": jitter,
                "loss": round(100 * (sent - received) / sent, 1) if sent else None}

    def speedtest(self, url, size_bytes, timeout=120):
        """Download speed test: have the router fetch `url` (a CDN endpoint sized to `size_bytes`) to a temp file, timed,
        then delete it. Returns {ok, bytes, secs, mbps, status}. Timed on this side; small transfers are less precise."""
        tmp = "tm-speedtest.bin"
        script = "\n".join([
            f':local u "{url}"; :local st "error";',
            ':onerror e in={',
            f'  :local r [/tool fetch url=$u mode=https http-method=get dst-path={tmp} as-value]; :set st ($r->"status");',
            '} do={ :set st ("error: " . $e); }',
            f':do {{ /file remove [find name="{tmp}"]; }} on-error={{}};',
            ':put $st;'])
        t0 = time.time()
        out = (self.run_script(script, timeout=timeout) or "").strip()
        secs = time.time() - t0
        status = out.splitlines()[-1].strip() if out else ""
        ok = status == "finished" and secs > 0
        return {"ok": bool(ok), "bytes": size_bytes if ok else 0, "secs": round(secs, 2),
                "mbps": round(size_bytes * 8 / secs / 1_000_000, 1) if ok else None, "status": status or "no result"}

    def sniff_summary(self, duration=10, iface=None, ip=None, port=None):
        """Run the packet sniffer to MEMORY (no capture file to flash, no payloads kept) for `duration` seconds, with
        optional interface / IP / port filters, then read its host and protocol aggregation tables. Returns
        {ok, status, packets, bytes, hosts:[{address,packets,bytes}], protocols:[{proto,port,packets,bytes}]}. Needs the
        'sniff' policy. Only metadata (who talked to whom, how much, which protocol/port) - not packet contents."""
        filters = []
        if iface:
            filters.append(f"filter-interface={_script_str(iface)}")   # quoted: a name is text, never more commands
        if ip:
            filters.append(f"filter-ip-address={ip}")
        if port:
            filters.append(f"filter-port={int(port)}")
        # Each setting in its own tolerant block: a property a given RouterOS build doesn't accept (e.g. the memory-limit
        # unit) must not sink the whole capture - the sniffer's defaults are fine. Only start/stop and the filters report.
        lines = [
            ':local st "ok";',
            ':onerror e in={ /tool sniffer stop } do={};',
            ':onerror e in={ /tool sniffer set file-name="" streaming-enabled=no } do={};',
            ':onerror e in={ /tool sniffer set only-headers=yes } do={};',
            ':onerror e in={ /tool sniffer set memory-limit=10M } do={};',   # cap RAM; default is used if the build rejects the unit
            ':onerror e in={']
        if filters:
            lines.append("  /tool sniffer set " + " ".join(filters) + ";")
        lines += [
            '  /tool sniffer start;',
            f'  :delay {int(duration)}s;',
            '  /tool sniffer stop;',
            '} do={ :set st ("error: " . $e); }',
            ':put $st;']
        script = "\n".join(lines)
        out = (self.run_script(script, timeout=int(duration) + 40) or "").strip()
        status = out.splitlines()[-1].strip() if out else ""
        if status != "ok":
            return {"ok": False, "status": status or "no result", "packets": 0, "bytes": 0, "hosts": [], "protocols": []}
        hosts = self.optional(lambda: self.get("/tool/sniffer/host"), []) or []
        protos = self.optional(lambda: self.get("/tool/sniffer/protocol"), []) or []
        H = [{"address": h.get("address") or "", "packets": _num(h.get("packets")) or 0, "bytes": _num(h.get("bytes")) or 0}
             for h in hosts if isinstance(h, dict) and (h.get("address") or "")]
        P = []
        for p in protos if isinstance(protos, list) else []:
            if not isinstance(p, dict):
                continue
            proto = str(p.get("ip-protocol") or p.get("protocol") or "").lower()
            if proto in ("", "ip", "ipv6"):   # the roll-up rows; keep the specific protocols
                continue
            P.append({"proto": proto, "port": str(p.get("port") or ""), "packets": _num(p.get("packets")) or 0, "bytes": _num(p.get("bytes")) or 0})
        return {"ok": True, "status": "done", "packets": sum(h["packets"] for h in H), "bytes": sum(h["bytes"] for h in H), "hosts": H, "protocols": P}

    # --- Link test (router-to-router bandwidth-test) ----------------------------------------------------------
    def btest_server_get(self):
        """Current /tool/bandwidth-server state, so the Link test can restore it after."""
        r = self.get("/tool/bandwidth-server")
        if isinstance(r, list):
            r = r[0] if r else {}
        r = r or {}
        return {"enabled": str(r.get("enabled")).lower() == "true", "authenticate": str(r.get("authenticate")).lower() == "true"}

    def btest_server_set(self, enabled, authenticate=True):
        """Turn the bandwidth-test server on/off on this (target) router."""
        self.run_script(f"/tool bandwidth-server set enabled={'yes' if enabled else 'no'} authenticate={'yes' if authenticate else 'no'}")

    def bandwidth_test(self, address, password, direction="receive", duration=10, streams=20, user="tikmanager"):
        """Run a TCP bandwidth-test from this (initiator) router to `address` (a target router whose btest server is on),
        RAM-to-RAM with `streams` parallel connections. Returns {ok, status, tx_bps, rx_bps} (average throughput)."""
        pw = str(password).replace("\\", "\\\\").replace('"', '\\"')
        script = "\n".join([
            ':local st "error"; :local tx 0; :local rx 0;',
            ':onerror e in={',
            f'  :local r [/tool bandwidth-test address={address} user={user} password="{pw}" direction={direction} '
            f'protocol=tcp connection-count={int(streams)} duration={int(duration)}s as-value];',
            '  :set st ($r->"status"); :set tx ($r->"tx-total-average"); :set rx ($r->"rx-total-average");',
            '} do={ :set st ("error: " . $e); }',
            ':put ($st . "|" . $tx . "|" . $rx);'])
        out = (self.run_script(script, timeout=int(duration) + 40) or "").strip()
        parts = (out.splitlines()[-1] if out else "").split("|")
        status = parts[0].strip() if parts else ""
        tx = _num(parts[1]) if len(parts) > 1 else 0
        rx = _num(parts[2]) if len(parts) > 2 else 0
        return {"ok": status == "done", "status": status or "no result", "tx_bps": tx or 0, "rx_bps": rx or 0}

    def dhcp_leases(self):
        """DHCP leases with the server (and its interface) each came from. Read live when someone opens the router page."""
        servers = {s.get("name"): s.get("interface", "") for s in self.optional(lambda: self.get("/ip/dhcp-server"), []) or []}
        out = []
        for l in self.optional(lambda: self.get("/ip/dhcp-server/lease"), []) or []:
            out.append({"id": l.get(".id"), "address": l.get("active-address") or l.get("address") or "", "mac": l.get("active-mac-address") or l.get("mac-address") or "",
                        "host": l.get("host-name") or l.get("active-host-name") or "", "server": l.get("server") or "",
                        "interface": servers.get(l.get("server"), ""), "status": l.get("status") or "", "dynamic": l.get("dynamic") == "true",
                        "disabled": l.get("disabled") == "true", "blocked": l.get("blocked") == "true", "last_seen": _dur_s(l.get("last-seen")),
                        "expires": _dur_s(l.get("expires-after")), "comment": l.get("comment") or ""})
        return out

    def make_static(self, lease_id):
        if not re.fullmatch(r"\*[0-9A-Fa-f]{1,8}", str(lease_id)):
            raise RouterError("That isn't a DHCP lease id.")
        """Turn a dynamic DHCP lease into a static reservation on the router (/ip/dhcp-server/lease make-static)."""
        self.post("/ip/dhcp-server/lease/make-static", {".id": str(lease_id)})

    def set_lease_comment(self, lease_id, comment):
        """Set or clear the comment on a DHCP lease."""
        self._req("PATCH", f"/ip/dhcp-server/lease/{lease_id}", {"comment": str(comment or "")}, timeout=15)

    def wireless(self):
        """Radios and who is connected to them, read live for the router page's Wireless tab. Covers the three MikroTik
        radio menus: legacy wireless (wlan, incl. NV2 / Nstreme point-to-point), the newer wifi package and 60 GHz (w60g)."""
        radios, peers = [], []
        one = lambda m: (m[0] if isinstance(m, list) and m else m) or {}
        # legacy wireless
        for w in self.optional(lambda: self.get("/interface/wireless"), []) or []:
            n, on = w.get("name"), w.get("disabled") != "true" and w.get("running") == "true"
            mon = one(self.optional(lambda n=n: self.post("/interface/wireless/monitor", {"numbers": n, "once": ""}), {})) if on else {}
            radios.append({"name": n, "kind": "wireless", "mode": w.get("mode") or "", "ssid": w.get("ssid") or "", "band": w.get("band") or "",
                           "frequency": mon.get("frequency") or w.get("frequency") or "", "channel": mon.get("channel") or "",
                           "width": w.get("channel-width") or "", "protocol": mon.get("wireless-protocol") or w.get("wireless-protocol") or "",
                           "radio_name": w.get("radio-name") or "", "mac": w.get("mac-address") or "", "running": w.get("running") == "true",
                           "disabled": w.get("disabled") == "true", "status": mon.get("status") or "", "noise": _int(mon.get("noise-floor")),
                           "ccq": _int(mon.get("overall-tx-ccq")), "tx_power": mon.get("current-tx-power") or w.get("tx-power") or "",
                           "count": _int(mon.get("registered-clients"))})
        for r in self.optional(lambda: self.get("/interface/wireless/registration-table"), []) or []:
            tx, rx = _pair(r.get("bytes"))
            peers.append({"interface": r.get("interface") or "", "mac": r.get("mac-address") or "", "name": r.get("radio-name") or "",
                          "ip": r.get("last-ip") or "", "is_ap": r.get("ap") == "true", "signal": _int(r.get("signal-strength")),
                          "remote_signal": _int(r.get("tx-signal-strength")), "snr": _int(r.get("signal-to-noise")),
                          "ccq": _int(r.get("tx-ccq")), "tx_rate": r.get("tx-rate") or "", "rx_rate": r.get("rx-rate") or "",
                          "uptime": r.get("uptime") or "", "idle": r.get("last-activity") or "", "distance": r.get("distance") or "",
                          "tx_bytes": tx, "rx_bytes": rx, "version": r.get("routeros-version") or "", "comment": r.get("comment") or ""})
        # wifi package (wifiwave2 on early RouterOS 7 versions)
        for base in ("/interface/wifi", "/interface/wifiwave2"):
            ws = self.optional(lambda b=base: self.get(b), None)
            if ws is None:
                continue
            for w in ws:
                n, on = w.get("name"), w.get("disabled") != "true" and w.get("running") == "true"
                mon = one(self.optional(lambda n=n, b=base: self.post(f"{b}/monitor", {"numbers": n, "once": ""}), {})) if on else {}
                radios.append({"name": n, "kind": "wifi", "mode": w.get("configuration.mode") or "ap", "ssid": w.get("configuration.ssid") or "",
                               "band": w.get("channel.band") or "", "frequency": w.get("channel.frequency") or "", "channel": mon.get("channel") or "",
                               "width": w.get("channel.width") or "", "protocol": "", "radio_name": "", "mac": w.get("mac-address") or "",
                               "running": w.get("running") == "true", "disabled": w.get("disabled") == "true", "status": mon.get("state") or "",
                               "noise": None, "ccq": None, "tx_power": mon.get("tx-power") or "", "count": _int(mon.get("registered-peers")),
                               "master": w.get("master-interface") or ""})
            for r in self.optional(lambda b=base: self.get(f"{b}/registration-table"), []) or []:
                tx, rx = _pair(r.get("bytes"))
                peers.append({"interface": r.get("interface") or "", "mac": r.get("mac-address") or "", "name": "", "ip": "",
                              "is_ap": False, "signal": _int(r.get("signal")), "remote_signal": None, "snr": None, "ccq": None,
                              "tx_rate": r.get("tx-rate") or "", "rx_rate": r.get("rx-rate") or "", "uptime": r.get("uptime") or "",
                              "idle": r.get("last-activity") or "", "distance": "", "tx_bytes": tx, "rx_bytes": rx, "version": "",
                              "comment": "", "band": r.get("band") or ""})
            break
        # 60 GHz (Cube, wAP 60G, LHG 60G ...)
        # The menu lists the radios; in multipoint (ap-bridge) each connected station is also listed - as a dynamic
        # "w60g-station" interface with a parent - and /interface/w60g/station has them too. Stations become peers.
        w60 = self.optional(lambda: self.get("/interface/w60g"), []) or []
        sta = {s.get("name") or s.get(".id"): s for s in (self.optional(lambda: self.get("/interface/w60g/station"), []) or [])}
        sta.update({w.get("name"): {**sta.get(w.get("name"), {}), **w} for w in w60 if w.get("parent")})
        mon60 = lambda n: one(self.optional(lambda: self.post("/interface/w60g/monitor", {"numbers": n, "once": ""}), {})) \
            or one(self.optional(lambda: self.post("/interface/w60g/station/monitor", {"numbers": n, "once": ""}), {}))
        for w in [x for x in w60 if not x.get("parent")]:
            n = w.get("name")
            mine = [s for s in sta.values() if (s.get("parent") or s.get("interface") or n) == n]
            # in multipoint the AP's own interface reports "not running" while its stations carry the links
            live = [s for s in mine if s.get("running") != "false" and s.get("disabled") != "true"]
            mon = mon60(n) if w.get("disabled") != "true" else {}
            radios.append({"name": n, "kind": "w60g", "mode": w.get("mode") or "", "ssid": w.get("ssid") or "", "band": "60 GHz",
                           "frequency": mon.get("frequency") or w.get("frequency") or "", "channel": "", "width": "", "protocol": "",
                           "radio_name": "", "mac": w.get("mac-address") or "", "running": w.get("running") == "true" or bool(live),
                           "disabled": w.get("disabled") == "true",
                           "status": "connected" if mon.get("connected") == "true" else f"{len(live)} station(s) connected" if live else "",
                           "noise": None, "ccq": None, "tx_power": str(mon.get("tx-power") or ""), "count": len(live) if mine else None})
            if not mine and mon.get("connected") == "true":   # point-to-point: the link itself is in the monitor
                mine = [mon]
            for st in mine:
                if st.get("rssi") is None and st.get("name") and st is not mon:   # each station's signal is in its own monitor
                    st = {**st, **{k: v for k, v in mon60(st["name"]).items() if v not in (None, "")}}
                peers.append({"interface": n, "mac": st.get("remote-address") or st.get("mac-address") or "", "name": "", "ip": "",
                              "is_ap": False, "signal": _int(st.get("rssi")), "quality": _int(st.get("signal")), "remote_signal": None,
                              "snr": None, "ccq": None, "tx_rate": st.get("tx-phy-rate") or "", "rx_rate": "", "mcs": st.get("tx-mcs") or "",
                              "uptime": st.get("connected-time") or st.get("uptime") or st.get("link-uptime") or "", "idle": "",
                              "distance": st.get("distance") or "", "tx_bytes": None, "rx_bytes": None, "version": "", "comment": ""})
        types = sorted({str(i.get("type") or "") for i in (self.optional(lambda: self.get("/interface"), []) or [])}) if not radios else []
        # names and addresses for peers the radio itself doesn't know (wifi / w60g): DHCP leases, then ARP
        if any(not p["ip"] for p in peers):
            leases = {str(l.get("active-mac-address") or l.get("mac-address") or "").upper(): l
                      for l in self.optional(lambda: self.get("/ip/dhcp-server/lease"), []) or []}
            arp = {str(a.get("mac-address") or "").upper(): a.get("address") for a in self.optional(lambda: self.get("/ip/arp"), []) or []}
            for p in peers:
                l = leases.get(p["mac"].upper(), {})
                p["ip"] = p["ip"] or l.get("active-address") or l.get("address") or arp.get(p["mac"].upper()) or ""
                p["name"] = p["name"] or l.get("host-name") or l.get("comment") or ""
        return {"radios": radios, "peers": peers, "types": types}   # types: only when no radio was found (to explain why)

    # --- ports and bridge VLANs (ports.py drives these, with an automatic undo) ------------------------------------
    def port_data(self) -> dict:
        """Everything the Ports tab needs, read live: physical ports with link / PoE, bridges, bridge ports, the bridge
        VLAN table, VLAN interfaces, who is connected where (bridge hosts, neighbours, DHCP, ARP) and the default route."""
        g = lambda p: self.optional(lambda: self.get(p), []) or []
        one = lambda m: m if isinstance(m, list) else [m] if m else []
        eth = g("/interface/ethernet")
        names = [e["name"] for e in eth if e.get("name")]
        mon = {m.get("name"): m for m in one(self.optional(lambda: self.post("/interface/ethernet/monitor", {"numbers": ",".join(names), "once": ""}), []))} if names else {}
        poe_names = [e["name"] for e in eth if e.get("poe-out") not in (None, "", "forced-on-unsupported")]
        poe = {m.get("name"): m for m in one(self.optional(lambda: self.post("/interface/ethernet/poe/monitor", {"numbers": ",".join(poe_names), "once": ""}), []))} if poe_names else {}
        return {"ethernet": eth, "monitor": mon, "poe": poe, "interfaces": g("/interface"), "bridges": g("/interface/bridge"),
                "ports": g("/interface/bridge/port"), "vlans": g("/interface/bridge/vlan"), "vlan_ifs": g("/interface/vlan"),
                "hosts": g("/interface/bridge/host"), "neighbors": g("/ip/neighbor"), "leases": g("/ip/dhcp-server/lease"), "arp": g("/ip/arp"),
                "addresses": g("/ip/address"), "routes": g("/ip/route?dst-address=0.0.0.0/0&active=true"),
                "switch_vlans": g("/interface/ethernet/switch/vlan")}

    def br_set(self, menu, rid, props):   # menu: "" (bridges), "/port" or "/vlan"
        return self._req("PATCH", f"/interface/bridge{menu}/{rid}", props, timeout=20)

    def br_add(self, menu, props):
        return self._req("PUT", f"/interface/bridge{menu}", props, timeout=20)

    def br_remove(self, menu, rid):
        return self._req("DELETE", f"/interface/bridge{menu}/{rid}", timeout=20)

    def eth_set(self, rid, props):
        return self._req("PATCH", f"/interface/ethernet/{rid}", props, timeout=20)

    UNITS = {"C": "°C", "V": "V", "A": "A", "W": "W", "RPM": "RPM", "%": "%"}

    def health(self) -> list:
        """Board sensors from /system/health: [{name, value, unit}] - temperatures, voltage, fans, power ... whatever the
        model has (RouterOS 7 lists one row per sensor; RouterOS 6 returned one record). Non-numbers (PSU 'ok') are left out."""
        h = self.get("/system/health") or []
        rows = h if isinstance(h, list) else [{"name": k, "value": v, "type": ""} for k, v in h.items() if not k.startswith(".")]
        out = []
        for r in rows:
            v = _num(str(r.get("value") or "").rstrip("CVAWRPM% "))
            if v is None or not r.get("name"):
                continue
            unit = self.UNITS.get(r.get("type") or "", r.get("type") or "")
            if not unit:
                n = r["name"]
                unit = "°C" if "temperature" in n else "V" if "voltage" in n else "RPM" if "fan" in n else "W" if "power" in n else "A" if "current" in n else ""
            out.append({"name": r["name"], "value": v, "unit": unit})
        return out

    def certs(self):
        """Certificates on the router (/certificate) with days-to-expiry - for the Certificates card and the expiry alert.
        Only certs that actually expire are returned; `key` marks ones with a private key (the router presents these)."""
        rows = self.optional(lambda: self.get("/certificate"), []) or []
        out = []
        for c in rows:
            ia = c.get("invalid-after")
            if not ia:
                continue
            days = _days_until(ia)
            out.append({"name": (c.get("name") or c.get("common-name") or "certificate")[:80],
                        "cn": (c.get("common-name") or "")[:120], "invalid_after": ia,
                        "days": days, "expired": c.get("expired") == "true" or (days is not None and days < 0),
                        "ca": c.get("ca") == "true", "key": c.get("private-key") == "true"})
        out.sort(key=lambda x: (x["days"] is None, x["days"] if x["days"] is not None else 1e9))
        return out

    def queues(self):
        """Simple queues (per-target bandwidth limits) for the router page Bandwidth card. Empty when none configured."""
        rows = self.optional(lambda: self.get("/queue/simple"), []) or []
        out = []
        for q in rows:
            ml = (q.get("max-limit") or "").split("/")
            rate = (q.get("rate") or "").split("/")
            out.append({"name": (q.get("name") or "")[:60], "target": (q.get("target") or "")[:80],
                        "up_limit": ml[0] if len(ml) > 0 else "", "down_limit": ml[1] if len(ml) > 1 else "",
                        "up_rate": rate[0] if len(rate) > 0 else "", "down_rate": rate[1] if len(rate) > 1 else "",
                        "disabled": q.get("disabled") == "true", "comment": (q.get("comment") or "")[:80]})
        return out

    def wifi_summary(self):
        return wifi_summary_of(self.wireless())

    def hotspot(self):
        """Hotspot servers + active guests and User Manager user count, for the router page Guest access card."""
        servers = self.optional(lambda: self.get("/ip/hotspot"), []) or []
        active = self.optional(lambda: self.get("/ip/hotspot/active"), []) or []
        um = self.optional(lambda: self.get("/user-manager/user"), None)
        out = {"servers": [{"name": s.get("name"), "interface": s.get("interface"), "disabled": s.get("disabled") == "true",
                            "profile": s.get("profile") or ""} for s in servers],
               "active": [{"user": a.get("user") or "", "address": a.get("address") or "", "mac": a.get("mac-address") or "",
                           "uptime": a.get("uptime") or "", "in": a.get("bytes-in"), "out": a.get("bytes-out")} for a in active[:50]],
               "active_count": len(active)}
        out["userman_users"] = len(um) if isinstance(um, list) else None
        return out

    def cloud_dns(self):
        """MikroTik Cloud (DDNS + Back To Home) and DNS settings for the router page card."""
        one = lambda m: (m[0] if isinstance(m, list) and m else m) or {}
        cloud = one(self.optional(lambda: self.get("/ip/cloud"), {}))
        dns = one(self.optional(lambda: self.get("/ip/dns"), {}))
        bth = self.optional(lambda: self.get("/ip/cloud/back-to-home-user"), []) or []
        return {"ddns_enabled": cloud.get("ddns-enabled") == "yes", "dns_name": cloud.get("dns-name") or "",
                "public_address": cloud.get("public-address") or cloud.get("public-address-ipv6") or "", "status": cloud.get("status") or "",
                "bth_users": [{"name": u.get("name") or "", "lan": u.get("allow-lan") == "yes"} for u in bth if isinstance(u, dict)],
                "dns_servers": dns.get("servers") or "", "dns_dynamic": dns.get("dynamic-servers") or "",
                "allow_remote": dns.get("allow-remote-requests") == "yes", "cache_used": dns.get("cache-used") or ""}

    def vrrp(self):
        """VRRP interfaces (gateway high availability) and their state (/interface/vrrp). Empty when none configured."""
        rows = self.optional(lambda: self.get("/interface/vrrp"), []) or []
        out = []
        for r in rows:
            out.append({"name": r.get("name"), "interface": r.get("interface") or r.get("on-interface") or "",
                        "vrid": r.get("vrid"), "priority": _int(r.get("priority")), "master": r.get("master") == "true",
                        "backup": r.get("backup") == "true", "invalid": r.get("invalid") == "true",
                        "running": r.get("running") == "true", "disabled": r.get("disabled") == "true", "version": r.get("version")})
        return out

    def fw_exposure(self):
        """Firewall / service exposure findings for this router (reads /ip service + /ip firewall filter)."""
        services = self.optional(lambda: self.get("/ip/service"), []) or []
        rules = self.optional(lambda: self.get("/ip/firewall/filter"), []) or []
        return fw_findings(services, rules)

    def containers(self):
        """RouterOS 7 containers on the router (/container) - name, image, status. Empty when none or unsupported.
        Useful as a fleet inventory: a container nobody expected is worth a look (containers run real software on the router)."""
        rows = self.optional(lambda: self.get("/container"), []) or []
        out = []
        for c in rows:
            out.append({"name": (c.get("name") or c.get("comment") or "container")[:60],
                        "image": (c.get("tag") or c.get("os") or "")[:120], "status": (c.get("status") or "")[:30],
                        "interface": (c.get("interface") or "")[:40], "root_dir": (c.get("root-dir") or "")[:120],
                        "logging": c.get("logging") == "true"})
        return out

    def lte(self):
        """LTE / cellular interfaces with signal, for the Cellular page and the weak-signal alert. Empty list when the
        router has no LTE interface - so it's cheap on routers that aren't cellular."""
        ifaces = self.optional(lambda: self.get("/interface/lte"), []) or []
        out = []
        for i in ifaces:
            name = i.get("name")
            mon = {}
            try:
                m = self.post("/interface/lte/monitor", {"numbers": name, "once": "true"})
                mon = (m[0] if isinstance(m, list) and m else m) if isinstance(m, (list, dict)) else {}
            except RouterError:
                mon = {}
            out.append({"name": name, "running": i.get("running") == "true", "disabled": i.get("disabled") == "true",
                        "operator": (mon.get("current-operator") or mon.get("operator") or "")[:40],
                        "tech": (mon.get("access-technology") or "")[:20], "band": (mon.get("primary-band") or mon.get("band") or "")[:40],
                        "rsrp": _num(mon.get("rsrp")), "rsrq": _num(mon.get("rsrq")), "sinr": _num(mon.get("sinr")),
                        "rssi": _num(mon.get("rssi")), "registration": (mon.get("registration-status") or "")[:30],
                        "session_uptime": mon.get("session-uptime") or "", "pin": (mon.get("pin-status") or "")[:20]})
        return out

    DM_FEATURES = ("scheduler", "socks", "fetch", "pptp", "l2tp", "bandwidth-test", "traffic-gen", "sniffer", "ipsec", "romon",
                   "proxy", "hotspot", "smb", "email", "zerotier", "container", "install-any-version", "partitions", "routerboard")

    def device_mode(self) -> dict:
        """RouterOS device-mode (7.13+): the mode, and whether RouterOS flagged itself as possibly compromised (it checks
        its configuration at startup; MikroTik says to treat a flagged router as compromised). Raises RouterError on
        RouterOS versions without it."""
        m = self.get("/system/device-mode") or {}
        m = (m[0] if isinstance(m, list) and m else m) or {}
        yes = lambda v: str(v).lower() in ("true", "yes")
        return {"mode": m.get("mode") or "", "flagged": yes(m.get("flagged")), "attempts": _int(m.get("attempt-count")),
                "off": [f for f in self.DM_FEATURES if f in m and not yes(m[f])]}

    def winbox_service(self):
        """The router's Winbox service: {disabled, port, address (who may connect; "" = anyone)}."""
        s = next((x for x in self.get("/ip/service?name=winbox") or [] if not _yes(x.get("dynamic")) and not _yes(x.get("connection"))), {})
        return {"id": s.get(".id"), "disabled": s.get("disabled") == "true", "port": int(s.get("port") or 8291), "address": s.get("address") or ""}

    def winbox_allow(self, ip, enable=False):
        """Let `ip` (TikManager's tunnel address) reach Winbox: add it to "Available From" if that list is in use; turning
        Winbox on (if asked) restricts it to `ip` alone when nothing was listed, so it never opens to everyone."""
        s = self.winbox_service()
        addrs = [a for a in s["address"].split(",") if a]
        body = {}
        if addrs and f"{ip}/32" not in addrs and ip not in addrs:
            body["address"] = ",".join(addrs + [f"{ip}/32"])
        if enable and s["disabled"]:
            body["disabled"] = "false"
            if not addrs:
                body["address"] = f"{ip}/32"
        if body:
            self._req("PATCH", f"/ip/service/{s['id']}", body, timeout=15)
        return self.winbox_service()

    def set_controller_port(self, port):
        """Point this router's tunnel at TikManager's new WireGuard port (the peer adoption created)."""
        peers = [p for p in self.get("/interface/wireguard/peers") or [] if p.get("comment") == "TikManager controller"]
        if not peers:
            raise RouterError("TikManager's WireGuard peer isn't on this router (re-run the adoption command)")
        for p in peers:
            self._req("PATCH", f"/interface/wireguard/peers/{p['.id']}", {"endpoint-port": str(int(port))}, timeout=15)

    SESSION_COMMENT = "TikManager Winbox session"

    def session_user_add(self, name, group, password, only_from, note):
        """A temporary router login for one Winbox session: may only sign in from TikManager's tunnel address."""
        self._req("PUT", "/user", {"name": name, "group": group, "password": password, "address": f"{only_from}/32",
                                   "comment": f"{self.SESSION_COMMENT}: {note}"[:250]}, timeout=15)

    def session_user_remove(self, name):
        for u in self.get(f"/user?name={urllib.parse.quote(name)}") or []:
            if str(u.get("comment") or "").startswith(self.SESSION_COMMENT):   # only ever TikManager's own session logins
                self._req("DELETE", f"/user/{u['.id']}", timeout=15)

    def session_users(self):
        return [u.get("name") for u in self.get("/user") or [] if str(u.get("comment") or "").startswith(self.SESSION_COMMENT)]

    def provision_direct(self, controller_ip, api_password):
        """Set this router up for direct (overlay) management over the current (admin) connection: a controller-only
        'tikmanager' API user and web service, locked to the controller's overlay IP. Mirrors adoption.stage2_direct,
        driven over REST instead of a script. Used by the manual-add flow (no WireGuard)."""
        tm = "tikmanager"
        policy = "read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff"
        g = next((x for x in self.get(f"/user/group?name={tm}") or []), None)
        if g:
            self._req("PATCH", f"/user/group/{g['.id']}", {"policy": policy}, timeout=15)
        else:
            self._req("PUT", "/user/group", {"name": tm, "policy": policy, "comment": "TikManager"}, timeout=15)
        for u in self.get(f"/user?name={tm}") or []:
            self.optional(lambda u=u: self._req("DELETE", f"/user/{u['.id']}", timeout=15))
        self._req("PUT", "/user", {"name": tm, "group": tm, "password": api_password, "address": f"{controller_ip}/32",
                                   "comment": "TikManager - do not remove"}, timeout=15)
        svcs = [x for x in self.get("/ip/service") or [] if not _yes(x.get("dynamic")) and not _yes(x.get("connection"))]
        w = next((x for x in svcs if x.get("name") == "www"), None)
        if w:   # the plain-HTTP REST service the controller polls over: on, reachable from the controller (keep any existing list)
            prop = "available-from" if "available-from" in w else "address"
            addr = w.get(prop) or ""
            want = f"{controller_ip}/32" if (_yes(w.get("disabled")) or not addr) else (addr if _covers(addr, controller_ip) else f"{addr},{controller_ip}/32")
            body = {"disabled": "no"}
            if want != addr:
                body[prop] = want
            self._req("PATCH", f"/ip/service/{w['.id']}", body, timeout=15)

    NEIGHBOR_KEYS = ("interface", "address", "address4", "mac-address", "identity", "platform", "board", "version",
                     "software-id", "uptime", "discovered-by", "interface-name")

    def mikrotik_neighbors(self):
        """MikroTik devices this router sees next to it (/ip neighbor print: MNDP / LLDP / CDP), for Discovered."""
        return [{k: str(n.get(k))[:200] for k in self.NEIGHBOR_KEYS if n.get(k) not in (None, "")}
                for n in self.get("/ip/neighbor") or [] if "mikrotik" in str(n.get("platform") or "").lower()][:500]

    def topology(self):
        """What the network map needs, read live (read-only): routing table, discovered neighbours (MNDP / LLDP / CDP:
        switches, access points, other routers), ARP and bridge host tables, DHCP leases and the router's addresses."""
        pick = lambda rows, keys: [{k: r.get(k) for k in keys if r.get(k) not in (None, "")} for r in rows or []]
        return {
            "routes": pick(self.optional(lambda: self.get("/ip/route"), []),
                           ("dst-address", "gateway", "immediate-gw", "distance", "active", "static", "dynamic", "connect", "disabled",
                            "routing-table", "comment", "vrf-interface", "bgp", "ospf")),
            "neighbors": pick(self.optional(lambda: self.get("/ip/neighbor"), []),
                              ("interface", "address", "address4", "mac-address", "identity", "platform", "board", "version",
                               "system-description", "interface-name", "discovered-by")),
            "arp": pick(self.optional(lambda: self.get("/ip/arp"), []), ("address", "mac-address", "interface", "complete", "dynamic", "status")),
            "hosts": pick(self.optional(lambda: self.get("/interface/bridge/host"), []), ("mac-address", "on-interface", "bridge", "interface", "local", "vid")),
            "leases": self.dhcp_leases(),
            # DHCP pools (with their next-pool chain) and servers, so IPAM can show how full each DHCP pool is
            "pools": pick(self.optional(lambda: self.get("/ip/pool"), []), ("name", "ranges", "next-pool")),
            "dhcp_servers": pick(self.optional(lambda: self.get("/ip/dhcp-server"), []), ("name", "interface", "address-pool", "disabled")),
            "addresses": pick(self.optional(lambda: self.get("/ip/address"), []), ("address", "network", "interface", "disabled", "comment")),
            "interfaces": pick(self.optional(lambda: self.get("/interface"), []), ("name", "type", "comment", "running", "disabled")),
            "vlans": pick(self.optional(lambda: self.get("/interface/vlan"), []), ("name", "vlan-id", "interface")),
            # L2 VLANs defined via bridge VLAN filtering (no L3 vlan interface) - vlan-ids can be a list/range "30,40"
            "bridge_vlans": pick(self.optional(lambda: self.get("/interface/bridge/vlan"), []),
                                 ("bridge", "vlan-ids", "tagged", "untagged", "comment", "dynamic")),
        }

    def api_topology(self):
        """A router's own addresses + interface MACs and its discovered neighbours (/ip/neighbor: MNDP / LLDP / CDP),
        for an external topology or monitoring tool to place this router on a map and draw its links. Read-only - read
        over the management tunnel, so it needs no change on the router (no LLDP toggle, no SNMP exposed on the WAN)."""
        pick = lambda rows, keys: [{k: r.get(k) for k in keys if r.get(k) not in (None, "")} for r in rows or []]
        ident = ""
        res = self.optional(lambda: self.get("/system/identity"), None)
        if isinstance(res, dict):
            ident = res.get("name") or ""
        elif isinstance(res, list) and res:
            ident = (res[0] or {}).get("name") or ""
        addrs = pick(self.optional(lambda: self.get("/ip/address"), []), ("address", "network", "interface", "disabled", "comment"))
        # the MAC a switch sees for this router is one of its ethernet or bridge interface MACs
        macs = pick(self.optional(lambda: self.get("/interface/ethernet"), []), ("name", "mac-address"))
        macs += pick(self.optional(lambda: self.get("/interface/bridge"), []), ("name", "mac-address"))
        neigh = pick(self.optional(lambda: self.get("/ip/neighbor"), []),
                     ("interface", "address", "address4", "mac-address", "identity", "platform", "board", "version",
                      "system-description", "interface-name", "discovered-by"))
        return {"identity": ident, "addresses": addrs, "macs": macs, "neighbors": neigh}

    def gps(self):
        """(latitude, longitude) from a GPS receiver (RouterOS gps package / LTE modems with GPS), or None."""
        res = self.optional(lambda: self._req("POST", "/system/gps/monitor", {"once": ""}), None)
        rows = res if isinstance(res, list) else [res] if isinstance(res, dict) else []
        for r in rows:
            if str(r.get("valid", "")).lower() not in ("true", "yes"):
                continue
            try:
                lat, lon = float(r.get("latitude")), float(r.get("longitude"))
            except (TypeError, ValueError):
                continue
            if -90 <= lat <= 90 and -180 <= lon <= 180 and (lat, lon) != (0.0, 0.0):
                return lat, lon
        return None

    def set_identity(self, name):
        """/system identity set name=... ; returns the identity the router reports afterwards."""
        self.post("/system/identity/set", {"name": name})
        return (self.get("/system/identity") or {}).get("name")

    # --- SNMP: the service and its communities, read live and edited through the audited write path -------------
    SNMP_SETTINGS = ("enabled", "contact", "location", "engine-id", "trap-version", "trap-community", "trap-generators")
    SNMP_COMMUNITY = ("name", "addresses", "security", "read-access", "write-access",
                      "authentication-protocol", "encryption-protocol", "disabled", "default", "dynamic")
    # fields a caller may change (passwords are write-only - we never read them back)
    SNMP_SETTINGS_WRITE = ("enabled", "contact", "location", "trap-version", "trap-community")
    SNMP_COMMUNITY_WRITE = ("name", "addresses", "security", "read-access", "write-access",
                            "authentication-protocol", "encryption-protocol",
                            "authentication-password", "encryption-password", "disabled")

    def snmp(self) -> dict:
        """SNMP service state + the community list. The community name IS the v1/v2c password, so it is
        read here only to show and edit on the router's own page - it is never kept in TikManager's config."""
        s = self.get("/snmp") or {}
        settings = {k: s.get(k) for k in self.SNMP_SETTINGS if k in s}
        comms = self.get("/snmp/community") or []
        comms = [comms] if isinstance(comms, dict) else comms
        communities = [{**{k: c[k] for k in self.SNMP_COMMUNITY if k in c}, ".id": c.get(".id")}
                       for c in comms if isinstance(c, dict)]
        return {"settings": settings, "communities": communities}

    def set_snmp(self, fields: dict):
        """/snmp set ... (enabled, contact, location, trap settings)."""
        allowed = {k: v for k, v in fields.items() if k in self.SNMP_SETTINGS_WRITE}
        if allowed:
            self.post("/snmp/set", allowed)

    def set_snmp_community(self, cid: str, fields: dict):
        """Change one /snmp/community entry (by .id)."""
        allowed = {k: v for k, v in fields.items() if k in self.SNMP_COMMUNITY_WRITE}
        if allowed:
            self._req("PATCH", f"/snmp/community/{_rid(cid)}", allowed, timeout=15)

    def add_snmp_community(self, fields: dict):
        """Add a /snmp/community entry; returns what the router stored (so the caller gets its .id)."""
        allowed = {k: v for k, v in fields.items() if k in self.SNMP_COMMUNITY_WRITE}
        return self._req("PUT", "/snmp/community", allowed, timeout=15)

    def remove_snmp_community(self, cid: str):
        self._req("DELETE", f"/snmp/community/{_rid(cid)}", timeout=15)

    # --- VPNs already configured on the router (read-only; vpninv.py normalizes) --------------------------------
    INVENTORY = {   # menu -> fields kept. A whitelist, so passwords, secrets and keys are never read into TikManager.
        "/interface/wireguard": ("name", "listen-port", "running", "disabled", "comment"),
        "/interface/wireguard/peers": ("interface", "endpoint-address", "endpoint-port", "current-endpoint-address", "allowed-address",
                                       "last-handshake", "rx", "tx", "comment", "disabled", "name"),
        "/ip/ipsec/peer": ("name", "address", "exchange-mode", "disabled", "comment", "passive"),
        "/ip/ipsec/active-peers": ("remote-address", "state", "uptime", "rx-bytes", "tx-bytes", "ph2-total", "peer"),
        "/ip/ipsec/policy": ("src-address", "dst-address", "peer", "ph2-state", "active", "disabled", "template", "dynamic", "tunnel", "comment"),
        "/interface/l2tp-client": ("name", "connect-to", "running", "disabled", "comment", "use-ipsec"),
        "/interface/sstp-client": ("name", "connect-to", "running", "disabled", "comment"),
        "/interface/ovpn-client": ("name", "connect-to", "port", "running", "disabled", "comment"),
        "/interface/pptp-client": ("name", "connect-to", "running", "disabled", "comment"),
        "/interface/l2tp-server/server": ("enabled", "use-ipsec"),
        "/interface/sstp-server/server": ("enabled", "port"),
        "/interface/ovpn-server/server": ("enabled", "port"),
        "/interface/pptp-server/server": ("enabled",),
        "/ppp/active": ("name", "service", "caller-id", "address", "uptime"),
        "/interface/eoip": ("name", "remote-address", "local-address", "tunnel-id", "running", "disabled", "comment"),
        "/interface/gre": ("name", "remote-address", "local-address", "running", "disabled", "comment"),
        "/interface/ipip": ("name", "remote-address", "local-address", "running", "disabled", "comment"),
        "/ip/route": ("dst-address", "gateway", "active", "disabled", "comment", "static"),
        # for the Performance & Security dashboard (healthdash.py) - settings only, never secrets
        "/ip/ipsec/proposal": ("name", "auth-algorithms", "enc-algorithms", "pfs-group", "disabled"),
        "/ip/ipsec/profile": ("name", "hash-algorithm", "enc-algorithm", "dh-group"),
        "/ip/service": ("name", "port", "disabled", "address", "available-from", "certificate", "dynamic", "connection"),   # 7.20+ renamed address
                                                                    # and lists open connections as dynamic entries
        "/ip/firewall/filter": ("chain", "action", "disabled", "protocol", "dst-port", "src-address", "src-address-list", "dst-address",
                                "dst-address-list", "in-interface", "in-interface-list", "connection-state", "connection-nat-state"),
        "/ip/dns": ("allow-remote-requests",),
        "/ip/upnp": ("enabled",),
        "/ip/socks": ("enabled",),
        "/ip/proxy": ("enabled",),
        "/tool/bandwidth-server": ("enabled",),
        "/tool/mac-server": ("allowed-interface-list",),
        "/ip/neighbor/discovery-settings": ("discover-interface-list", "protocol"),   # announcing itself (MNDP / LLDP / CDP) on the internet link?
        "/snmp": ("enabled",),
        "/ip/ssh": ("strong-crypto", "ciphers"),
        "/system/ntp/client": ("enabled", "servers"),
        "/user": ("name", "group", "disabled"),
        # for compliance checks (compliance.py)
        "/system/logging/action": ("name", "target", "remote", "remote-port"),
        "/system/logging": ("topics", "action", "disabled"),
        "/user/aaa": ("use-radius",),
        "/radius": ("service", "address", "disabled"),
        "/snmp/community": ("security", "authentication-protocol", "encryption-protocol", "addresses", "disabled"),   # never the name (on v1/v2c it is the password)
        "/system/note": ("show-at-login", "note"),
        # BGP: what's configured (the live session state is read every minute - bgp_sessions)
        "/routing/bgp/instance": ("name", "as", "router-id", "disabled"),   # RouterOS 7.20+
        "/routing/bgp/connection": ("name", "instance", "remote.address", "remote.as", "as", "local.role", "disabled", "comment"),
        "/routing/ospf/instance": ("name", "version", "router-id", "disabled"),   # OSPF (its neighbors are read every minute - ospf_neighbors)
    }

    def vpn_inventory(self) -> dict:
        out = {}
        for menu, keep in self.INVENTORY.items():
            rows = self.optional(lambda menu=menu: self.get(menu), []) or []
            rows = [rows] if isinstance(rows, dict) else rows
            out[menu] = [{k: r[k] for k in keep if k in r} for r in rows if isinstance(r, dict)]
        return out

    # --- site-to-site VPN (vpn.py drives these) - everything TikManager adds carries the comment VPN_TAG ------------
    def wg_ensure(self, name, port, tag=VPN_TAG):
        """Create (or keep) the WireGuard interface; the router makes and keeps the private key. Returns its public key."""
        rows = self.get(f"/interface/wireguard?name={urllib.parse.quote(name)}") or []
        if rows:
            if str(rows[0].get("listen-port")) != str(port):
                self._req("PATCH", f"/interface/wireguard/{rows[0]['.id']}", {"listen-port": str(port)})
        else:
            self._req("PUT", "/interface/wireguard", {"name": name, "listen-port": str(port), "mtu": "1420", "comment": tag})
            rows = self.get(f"/interface/wireguard?name={urllib.parse.quote(name)}") or []
        iface = rows[0] if rows else {}
        if str(iface.get("disabled")) == "true":   # RouterOS disables it when another interface already uses the port
            others = [r for r in self.get("/interface/wireguard") or [] if r.get("name") != name and str(r.get("listen-port")) == str(port)]
            if others:
                raise RouterError(f"UDP port {port} is already used by the router's WireGuard interface \"{others[0].get('name')}\" - "
                                  "pick a different VPN port.")
            self._req("PATCH", f"/interface/wireguard/{iface['.id']}", {"disabled": "false"})
        key = iface.get("public-key")
        if not key:
            raise RouterError("The router didn't report the VPN interface's public key.")
        return key

    def _toggle_on_router(self, menu, ids):
        """Switch entries off and back on in ONE script that the router runs by itself (POST /execute without as-string = a
        background job). Sending "off" and "on" as two requests could leave the entry off for good: when the tunnel being
        switched off carries TikManager's own connection (the WireGuard tunnels ride over it), the "on" never arrives."""
        ids = [i for i in ids if re.fullmatch(r"\*[0-9A-Fa-f]+", str(i))]   # internal IDs only - nothing else reaches the script
        if not ids:
            return 0
        path = menu.replace("/", " ").strip()
        refs = ",".join(ids)
        self._req("POST", "/execute", {"script": f"/{path} disable {refs}; :delay 2s; /{path} enable {refs}"}, timeout=15)
        time.sleep(4)   # let the router finish; if TikManager's own path went down with it, it comes back on its own
        return len(ids)

    def tunnel_reconnect(self, menu, match):
        """Reconnect one VPN: IPsec drops its active peer (it renegotiates straight away); WireGuard peers, dial-out clients and
        EoIP / GRE / IPIP are switched off and on - by the router itself, see _toggle_on_router. Only entries that are
        currently enabled are touched. Returns how many."""
        if menu == "/ip/ipsec/active-peers":
            n = 0
            for a in self.get(menu) or []:
                if str(a.get("remote-address") or "").split("/")[0].split(":")[0] == match.get("remote"):
                    self._req("DELETE", f"{menu}/{a['.id']}")
                    n += 1
            return n
        rows = [r for r in self.get(menu) or [] if all(str(r.get(k, "")) == str(v) for k, v in match.items())
                and str(r.get("disabled")) != "true" and r.get("comment") != VPN_TAG]
        if not rows:
            raise RouterError("That VPN isn't on the router any more (or it's switched off).")
        return self._toggle_on_router(menu, [r[".id"] for r in rows])

    def vpn_reconnect(self):
        """Reconnect TikManager's site-to-site VPN on this router: its peers (tagged VPN_TAG) off and on - a fresh handshake."""
        rows = [r for r in self.get(f"/interface/wireguard/peers?comment={urllib.parse.quote(VPN_TAG)}") or []
                if str(r.get("disabled")) != "true" and r.get("comment") == VPN_TAG]
        return self._toggle_on_router("/interface/wireguard/peers", [r[".id"] for r in rows])

    def vpn_clear(self, name, remove_interface=False):
        """Remove every peer, route, address and firewall rule TikManager added for the VPN (and optionally the interface)."""
        tag = urllib.parse.quote(VPN_TAG)
        for menu in ("/ip/firewall/filter", "/ip/route", "/interface/wireguard/peers", "/ip/address"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={tag}"), []) or []:
                self._req("DELETE", f"{menu}/{r['.id']}")
        if remove_interface:
            for r in self.get(f"/interface/wireguard?name={urllib.parse.quote(name)}") or []:
                if r.get("comment") == VPN_TAG:   # never delete an interface someone made by hand
                    self._req("DELETE", f"/interface/wireguard/{r['.id']}")

    def vpn_apply(self, name, cfg):
        """cfg: {address, peers: [{public-key, allowed: [...], endpoint?, port?}], routes: [...], hub_port: int|None}."""
        self.vpn_clear(name)
        self._req("PUT", "/ip/address", {"address": cfg["address"], "interface": name, "comment": VPN_TAG})
        for p in cfg["peers"]:
            body = {"interface": name, "public-key": p["public-key"], "allowed-address": ",".join(p["allowed"]), "comment": VPN_TAG}
            if p.get("endpoint"):
                body.update({"endpoint-address": p["endpoint"], "endpoint-port": str(p["port"]), "persistent-keepalive": "25s"})
            self._req("PUT", "/interface/wireguard/peers", body)
        for dst in cfg["routes"]:
            self._req("PUT", "/ip/route", {"dst-address": dst, "gateway": name, "comment": VPN_TAG})
        # firewall: accept rules at the top, before whatever drop rules the router already has
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        rules = ([{"chain": "input", "protocol": "udp", "dst-port": str(cfg["hub_port"])}] if cfg.get("hub_port") else []) + [
            {"chain": "input", "in-interface": name, "protocol": "icmp"},
            {"chain": "forward", "in-interface": name}, {"chain": "forward", "out-interface": name}]
        for r in rules:
            self._req("PUT", "/ip/firewall/filter", {**r, "action": "accept", "comment": VPN_TAG, **({"place-before": first} if first else {})})

    # --- WireGuard Builder wizard (wgbuild.py) - each build's objects carry "TikManager WG #<id>" -------------------------
    def wg_list(self):
        """Existing WireGuard interfaces (for the builder's "use existing" hub and for conflict detection):
        [{name, listen_port, public_key, running, disabled, comment, addresses: [cidr], peer_allowed: [cidr...]}].
        Reads only non-secret fields (never a private key)."""
        out = []
        addrs = self.optional(lambda: self.get("/ip/address"), []) or []
        peers = self.optional(lambda: self.get("/interface/wireguard/peers"), []) or []
        for w in self.optional(lambda: self.get("/interface/wireguard"), []) or []:
            name = w.get("name")
            mine = [a.get("address") for a in addrs if a.get("interface") == name and a.get("address")]
            allowed = []
            for p in peers:
                if p.get("interface") == name:
                    allowed += [x.strip() for x in str(p.get("allowed-address") or "").split(",") if x.strip()]
            out.append({"name": name, "listen_port": w.get("listen-port"), "public_key": w.get("public-key"),
                        "running": str(w.get("running")) == "true", "disabled": str(w.get("disabled")) == "true",
                        "comment": w.get("comment") or "", "addresses": mine, "peer_allowed": allowed})
        return out

    def wgb_apply(self, name, cfg, tag, create_iface):
        """One side of a build. cfg: {address?, port, peer: {public-key, allowed: [...], endpoint?, port?}, routes: [...],
        open_port: bool, bgp?: {local_as, remote_as, role, list_name, networks, local_addr, peer_addr}}. create_iface
        makes/keeps the interface (hub-new / client); when False (existing hub interface) the interface, its address and
        listen-port are left as they are. With `bgp` the routing layer is BGP (no static routes); otherwise static routes
        from `routes`. Everything added carries `tag`."""
        self.wgb_clear(tag, name, remove_interface=False)
        if create_iface:
            self.wg_ensure(name, cfg["port"], tag=tag)
        if cfg.get("address"):
            self._req("PUT", "/ip/address", {"address": cfg["address"], "interface": name, "comment": tag})
        p = cfg["peer"]
        body = {"interface": name, "public-key": p["public-key"], "allowed-address": ",".join(p["allowed"]), "comment": tag}
        if p.get("endpoint"):
            body.update({"endpoint-address": p["endpoint"], "endpoint-port": str(p["port"]), "persistent-keepalive": "25s"})
        if p.get("name"):   # name the peer after the router on the other end (comment stays the tag, for clean removal)
            try:
                self._req("PUT", "/interface/wireguard/peers", {**body, "name": p["name"][:40]})
            except RouterError:   # the peer "name" field is RouterOS 7.15+ - older routers still get the peer, just unnamed
                self._req("PUT", "/interface/wireguard/peers", body)
        else:
            self._req("PUT", "/interface/wireguard/peers", body)
        bgp = cfg.get("bgp")
        if not bgp:   # static routing: a route to each remote subnet via the tunnel
            for dst in cfg["routes"]:
                self._req("PUT", "/ip/route", {"dst-address": dst, "gateway": name, "comment": tag})
        # firewall: accept rules at the top, before whatever drop rules the router already has
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        rules = ([{"chain": "input", "protocol": "udp", "dst-port": str(cfg["port"])}] if cfg.get("open_port") else []) + [
            {"chain": "input", "in-interface": name, "protocol": "icmp"},
            {"chain": "forward", "in-interface": name}, {"chain": "forward", "out-interface": name}]
        if bgp:   # BGP rides the tunnel as TCP 179 to the router
            rules.append({"chain": "input", "in-interface": name, "protocol": "tcp", "dst-port": "179"})
        for r in rules:
            self._req("PUT", "/ip/firewall/filter", {**r, "action": "accept", "comment": tag, **({"place-before": first} if first else {})})
        if bgp:   # BGP routing (modeled on the client's real iBGP fabric: a shared instance, output.network -> address-list)
            for netw in bgp["networks"]:   # advertise our subnets via an address-list the connection originates (v7 has no 'network' statement)
                self._req("PUT", "/ip/firewall/address-list", {"list": bgp["list_name"], "address": netw, "comment": tag})
            if bgp.get("create_instance"):   # a router has one BGP AS; reuse an existing instance, else make one shared instance (never per-build)
                self._req("PUT", "/routing/bgp/instance", {"name": bgp["instance"], "as": str(bgp["local_as"]),
                                                           "router-id": bgp["local_addr"], "comment": WGB_TAG})
            conn = {"name": bgp["conn_name"], "instance": bgp["instance"], "as": str(bgp["local_as"]), "remote.as": str(bgp["remote_as"]),
                    "local.role": bgp["role"], "local.address": bgp["local_addr"], "remote.address": f"{bgp['peer_addr']}/32",
                    "output.network": bgp["list_name"], "routing-table": "main",   # address-families defaults to ip; RouterOS REST rejects it as an explicit parameter
                    "connect": "yes", "listen": "yes", "comment": tag}
            if bgp.get("filters"):   # per-build safety filters: advertise only our own subnets; accept only private ranges
                out_c, in_c = bgp["out_chain"], bgp["in_chain"]
                self._req("PUT", "/routing/filter/rule", {"chain": out_c, "rule": f"if (dst in {bgp['list_name']}) {{ accept }}", "comment": tag})
                self._req("PUT", "/routing/filter/rule", {"chain": out_c, "rule": "reject", "comment": tag})
                for pr in ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"):
                    self._req("PUT", "/routing/filter/rule", {"chain": in_c, "rule": f"if (dst in {pr} && dst-len <= 24) {{ accept }}", "comment": tag})
                self._req("PUT", "/routing/filter/rule", {"chain": in_c, "rule": "reject", "comment": tag})
                conn.update({"output.filter-chain": out_c, "input.filter": in_c})
            self._req("PUT", "/routing/bgp/connection", conn)

    def wgb_clear(self, tag, name, remove_interface=False):
        """Remove every object this build added (matched by its exact `tag` comment): BGP connection and filter rules,
        firewall rules and address-list, static routes, the peer and the address; optionally the interface too, but only
        if the builder created it. The shared BGP instance is left alone - other tunnels may use it and an empty one is harmless."""
        q = urllib.parse.quote(tag)
        for menu in ("/routing/bgp/connection", "/routing/filter/rule", "/ip/firewall/filter", "/ip/firewall/address-list",
                     "/ip/route", "/interface/wireguard/peers", "/ip/address"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag:
                    self._req("DELETE", f"{menu}/{r['.id']}")
        if remove_interface and name:
            for r in self.get(f"/interface/wireguard?name={urllib.parse.quote(name)}") or []:
                if r.get("comment") == tag:   # never delete an interface someone made by hand (or the hub's existing one)
                    self._req("DELETE", f"/interface/wireguard/{r['.id']}")

    # --- MPLS / VPLS wizard (experimental) --------------------------------------------------------------------
    def mpls_apply(self, cfg, tag):
        """One end of an experimental VPLS pseudowire. Everything is tagged with `tag` so mpls_clear removes exactly what
        it added. Self-contained (default): a loopback (a port-less bridge carrying a /32 - the LDP transport / LSR id), the
        transit-link address on the interface facing the peer (optional), a route to the peer's loopback, an MPLS LDP
        instance + LDP on the transit interface, then the VPLS. When `cfg['core']` is set, the loopback / transit / route /
        LDP are assumed to come from an MPLS core already on the router, so only the VPLS interface (to the peer's loopback)
        and its bridge port are added. Idempotent - clears its own tag first. RouterOS 7."""
        self.mpls_clear(tag)
        if not cfg.get("core"):   # self-contained: build the loopback, transit link, route and LDP ourselves
            self._req("PUT", "/interface/bridge", {"name": cfg["lo_name"], "comment": tag})
            self._req("PUT", "/ip/address", {"address": cfg["loopback"] + "/32", "interface": cfg["lo_name"], "comment": tag})
            if cfg.get("transit_addr"):
                self._req("PUT", "/ip/address", {"address": cfg["transit_addr"], "interface": cfg["transit_iface"], "comment": tag})
            self._req("PUT", "/ip/route", {"dst-address": cfg["peer_loopback"] + "/32", "gateway": cfg["peer_transit_ip"], "comment": tag})
            # LDP instance (transport = our loopback). RouterOS 7 spellings vary across versions, so try richer forms first.
            base = {"lsr-id": cfg["loopback"], "transport-addresses": cfg["loopback"], "comment": tag}
            for extra in ({"vrf": "main", "afi": "ip"}, {"vrf": "main"}, {}):
                try:
                    self._req("PUT", "/mpls/ldp", {**base, **extra})
                    break
                except RouterError:
                    if not extra:
                        raise
            inst = next((x for x in (self.optional(lambda: self.get(f"/mpls/ldp?comment={urllib.parse.quote(tag)}"), []) or [])
                         if x.get("comment") == tag), None)
            ifbody = {"interface": cfg["transit_iface"], "comment": tag}
            if inst and inst.get(".id"):
                ifbody["ldp"] = inst[".id"]
            self._req("PUT", "/mpls/ldp/interface", ifbody)
        self._req("PUT", "/interface/vpls", {"name": cfg["vpls_name"], "peer": cfg["peer_loopback"],
                                             "vpls-id": str(cfg["vpls_id"]), "disabled": "no", "comment": tag})
        self._req("PUT", "/interface/bridge/port", {"bridge": cfg["bridge"], "interface": cfg["vpls_name"], "comment": tag})

    def mpls_clear(self, tag):
        """Remove every object an MPLS/VPLS build added (matched by its exact `tag` comment), in reverse-dependency order."""
        q = urllib.parse.quote(tag)
        for menu in ("/interface/bridge/port", "/interface/vpls", "/mpls/ldp/interface", "/mpls/ldp",
                     "/ip/route", "/ip/address", "/interface/bridge"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag:
                    self._req("DELETE", f"{menu}/{r['.id']}")

    def vpls_status(self, vpls_name, peer_loopback):
        """(ldp_up, vpls_running): whether an LDP neighbour to the peer loopback is operational, and whether the VPLS
        interface is running. Best-effort - field names vary across RouterOS 7, and this feature is experimental."""
        ldp_up = False
        for nb in self.optional(lambda: self.get("/mpls/ldp/neighbor"), []) or []:
            addr = str(nb.get("transport") or nb.get("peer") or nb.get("address") or "").split("%")[0].split("/")[0]
            oper = str(nb.get("operational") or nb.get("state") or "").lower()
            if addr == peer_loopback and oper in ("yes", "true", "operational", "established"):
                ldp_up = True
        running = None
        for v in self.optional(lambda: self.get(f"/interface/vpls?name={urllib.parse.quote(vpls_name)}"), []) or []:
            if v.get("name") == vpls_name:
                running = str(v.get("running")) in ("true", "yes")
        return ldp_up, running

    def mpls_core_apply(self, cfg, tag):
        """One router's share of an experimental MPLS core: a loopback (/32 - OSPF router-id and LDP transport); OSPF (an
        instance, a backbone area, the loopback advertised passive and each core-facing interface active); and MPLS LDP on
        each core-facing interface. All tagged with `tag`. Idempotent. RouterOS 7. With `cfg['addr']` ({iface, cidr}) the
        wizard also addresses this router's backbone interface (auto-addressing); without it the core-facing links must
        already be IP-addressed and reach the other members - this always adds the OSPF+LDP control plane and the loopback."""
        self.mpls_core_clear(tag)
        self._req("PUT", "/interface/bridge", {"name": cfg["lo_name"], "comment": tag})
        self._req("PUT", "/ip/address", {"address": cfg["loopback"] + "/32", "interface": cfg["lo_name"], "comment": tag})
        if cfg.get("addr"):   # auto-addressing: give the backbone interface its address in the shared transit subnet
            self._req("PUT", "/ip/address", {"address": cfg["addr"]["cidr"], "interface": cfg["addr"]["iface"], "comment": tag})
        self._req("PUT", "/routing/ospf/instance", {"name": cfg["ospf_instance"], "router-id": cfg["loopback"], "comment": tag})
        self._req("PUT", "/routing/ospf/area", {"name": cfg["ospf_area"], "instance": cfg["ospf_instance"], "area-id": cfg["area_id"], "comment": tag})
        self._req("PUT", "/routing/ospf/interface-template", {"interfaces": cfg["lo_name"], "area": cfg["ospf_area"], "passive": "yes", "comment": tag})
        for ifc in cfg["ifaces"]:
            self._req("PUT", "/routing/ospf/interface-template", {"interfaces": ifc, "area": cfg["ospf_area"], "comment": tag})
        base = {"lsr-id": cfg["loopback"], "transport-addresses": cfg["loopback"], "comment": tag}
        for extra in ({"vrf": "main", "afi": "ip"}, {"vrf": "main"}, {}):
            try:
                self._req("PUT", "/mpls/ldp", {**base, **extra})
                break
            except RouterError:
                if not extra:
                    raise
        inst = next((x for x in (self.optional(lambda: self.get(f"/mpls/ldp?comment={urllib.parse.quote(tag)}"), []) or [])
                     if x.get("comment") == tag), None)
        for ifc in cfg["ifaces"]:
            body = {"interface": ifc, "comment": tag}
            if inst and inst.get(".id"):
                body["ldp"] = inst[".id"]
            self._req("PUT", "/mpls/ldp/interface", body)

    def mpls_core_clear(self, tag):
        """Remove every object an MPLS core added on this router (matched by its exact `tag`), in reverse-dependency order."""
        q = urllib.parse.quote(tag)
        for menu in ("/mpls/ldp/interface", "/mpls/ldp", "/routing/ospf/interface-template", "/routing/ospf/area",
                     "/routing/ospf/instance", "/ip/address", "/interface/bridge"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag:
                    self._req("DELETE", f"{menu}/{r['.id']}")

    def core_status(self, loopback):
        """(ospf_neighbours, ldp_neighbours): how many OSPF neighbours are Full/2-Way and how many LDP neighbours are
        operational on this router. Best-effort - field names vary across RouterOS 7, and this feature is experimental."""
        ospf = sum(1 for nb in (self.optional(lambda: self.get("/routing/ospf/neighbor"), []) or [])
                   if str(nb.get("state") or "").lower().replace(" ", "-") in ("full", "2-way", "two-way"))
        ldp = sum(1 for nb in (self.optional(lambda: self.get("/mpls/ldp/neighbor"), []) or [])
                  if str(nb.get("operational") or nb.get("state") or "").lower() in ("yes", "true", "operational", "established"))
        return ospf, ldp

    # --- Dual-WAN failover wizard (experimental) ----------------------------------------------------------------
    def dualwan_apply(self, cfg, tag):
        """Dual-WAN on one router (RouterOS 7). Everything carries `tag` for exact removal. A srcnat masquerade is added on
        each WAN, then either failover (default) or load balancing (PCC). cfg: {mode, id, pri:{iface,gateway,monitor},
        sec:{...}, lan (balance only)}."""
        self.dualwan_clear(tag)
        for w in (cfg["pri"], cfg["sec"]):
            self._req("PUT", "/ip/firewall/nat", {"chain": "srcnat", "out-interface": w["iface"], "action": "masquerade", "comment": tag})
        if cfg.get("mode") == "balance":
            self._dualwan_balance(cfg, tag)
        else:
            self._dualwan_failover(cfg, tag)

    def _dualwan_failover(self, cfg, tag):
        """Primary preferred, secondary backup, via recursive routing: a /32 route sends each WAN's monitor host out that
        WAN, and two recursive default routes (primary distance 1, secondary 2) each ping their monitor, so a WAN that
        can't reach the internet - even with its link up - drops out and traffic moves to the other."""
        pri, sec = cfg["pri"], cfg["sec"]
        self._req("PUT", "/ip/route", {"dst-address": pri["monitor"] + "/32", "gateway": pri["gateway"], "scope": "10", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": sec["monitor"] + "/32", "gateway": sec["gateway"], "scope": "10", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": pri["monitor"], "target-scope": "10", "distance": "1", "check-gateway": "ping", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": sec["monitor"], "target-scope": "10", "distance": "2", "check-gateway": "ping", "comment": tag})

    def _dualwan_balance(self, cfg, tag):
        """PCC load balancing: new connections from the LAN are split across both WANs by a per-connection classifier, with
        connection-marks keeping each flow on one WAN (and replies returning the same way). Two marked routing tables carry
        the split traffic (each with the other WAN as failover); the main table keeps primary-preferred defaults for the
        router's own traffic. check-gateway=ping drops a WAN whose gateway stops responding."""
        pri, sec, lan = cfg["pri"], cfg["sec"], cfg["lan"]
        base = f"tm-dw-{cfg['id']}"
        c1, c2, r1, r2, t1, t2 = f"{base}-c1", f"{base}-c2", f"{base}-r1", f"{base}-r2", f"{base}-t1", f"{base}-t2"
        for t in (t1, t2):
            self._req("PUT", "/routing/table", {"name": t, "fib": "yes", "comment": tag})
        M = "/ip/firewall/mangle"
        # mark inbound connections per WAN, so replies go back out the same WAN
        self._req("PUT", M, {"chain": "prerouting", "in-interface": pri["iface"], "connection-mark": "no-mark", "action": "mark-connection", "new-connection-mark": c1, "passthrough": "yes", "comment": tag})
        self._req("PUT", M, {"chain": "prerouting", "in-interface": sec["iface"], "connection-mark": "no-mark", "action": "mark-connection", "new-connection-mark": c2, "passthrough": "yes", "comment": tag})
        # split NEW LAN -> internet connections across the two WANs (two buckets, 0 and 1)
        self._req("PUT", M, {"chain": "prerouting", "in-interface": lan, "connection-mark": "no-mark", "dst-address-type": "!local", "per-connection-classifier": "both-addresses-and-ports:2/0", "action": "mark-connection", "new-connection-mark": c1, "passthrough": "yes", "comment": tag})
        self._req("PUT", M, {"chain": "prerouting", "in-interface": lan, "connection-mark": "no-mark", "dst-address-type": "!local", "per-connection-classifier": "both-addresses-and-ports:2/1", "action": "mark-connection", "new-connection-mark": c2, "passthrough": "yes", "comment": tag})
        # route marked connections via the matching table (LAN traffic, and the router's own replies)
        for chain, iface in (("prerouting", lan), ("output", None)):
            for cm, rm in ((c1, r1), (c2, r2)):
                body = {"chain": chain, "connection-mark": cm, "action": "mark-routing", "new-routing-mark": rm, "passthrough": "yes", "comment": tag}
                if iface:
                    body["in-interface"] = iface
                self._req("PUT", M, body)
        # marked tables: each prefers its WAN, falls back to the other
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": pri["gateway"], "routing-table": t1, "check-gateway": "ping", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": sec["gateway"], "routing-table": t1, "distance": "2", "check-gateway": "ping", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": sec["gateway"], "routing-table": t2, "check-gateway": "ping", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": pri["gateway"], "routing-table": t2, "distance": "2", "check-gateway": "ping", "comment": tag})
        # main table (router's own traffic, anything unmarked): primary preferred, secondary backup
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": pri["gateway"], "distance": "1", "check-gateway": "ping", "comment": tag})
        self._req("PUT", "/ip/route", {"dst-address": "0.0.0.0/0", "gateway": sec["gateway"], "distance": "2", "check-gateway": "ping", "comment": tag})

    # --- Guest network wizard (guestnet.py) ---------------------------------------------------------------------------
    PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")

    def guest_radios(self):
        """Physical radios a guest SSID can ride on: ('wifi' | 'wireless', name). Virtual / slave interfaces left out."""
        out = []
        for base in ("/interface/wifi", "/interface/wifiwave2"):
            for w in self.optional(lambda b=base: self.get(b), None) or []:
                if not w.get("master-interface") and w.get("name"):
                    out.append((base, w["name"]))
            if out:
                return out
        for w in self.optional(lambda: self.get("/interface/wireless"), []) or []:
            if w.get("interface-type", "") != "virtual" and not w.get("master-interface") and w.get("name"):
                out.append(("/interface/wireless", w["name"]))
        return out

    def guest_apply(self, cfg, tag):
        """Build a guest network on this router (RouterOS 7): its own bridge `tm-guest<id>` with a virtual SSID on each radio
        and/or a VLAN, its own subnet + DHCP, firewall rules so guests reach only the internet (not the LAN, not the
        router), a masquerade, per-guest / total speed limits, and optionally a click-through hotspot. Everything carries
        `tag` or the `tm-guest<id>` name, so guest_clear removes exactly this. Returns notes for the technician."""
        self.guest_clear(tag, cfg["base"])
        b, notes = cfg["base"], []
        import ipaddress
        want = ipaddress.ip_network(cfg["subnet"])
        for a in self.get("/ip/address") or []:   # the guest subnet must be new on this router
            try:
                n = ipaddress.ip_interface(a.get("address", "")).network
            except ValueError:
                continue
            if n.overlaps(want):
                raise RouterError(f"the guest subnet {cfg['subnet']} overlaps {a['address']} on {a.get('interface')} - pick another guest subnet")
        if cfg.get("vlan") and not self.get(f"/interface?name={urllib.parse.quote(cfg['vlan_parent'])}"):
            raise RouterError(f"this router has no interface named {cfg['vlan_parent']} for the guest VLAN")
        self._req("PUT", "/interface/bridge", {"name": b, "protocol-mode": "none", "comment": tag})
        if cfg.get("wifi"):
            radios = self.guest_radios()
            if not radios:
                raise RouterError("this router has no Wi-Fi radios of its own (or they're managed by CAPsMAN) - use a VLAN for external access points")
            for menu, m in radios:
                name = f"{b}-{m}"
                if menu == "/interface/wireless":
                    if cfg.get("password"):
                        self._req("PUT", "/interface/wireless/security-profiles", {"name": b, "mode": "dynamic-keys", "authentication-types": "wpa2-psk",
                                                                                     "wpa2-pre-shared-key": cfg["password"], "comment": tag})
                    self._req("PUT", menu, {"name": name, "master-interface": m, "mode": "ap-bridge", "ssid": cfg["ssid"], "default-forwarding": "no",
                                            "security-profile": b if cfg.get("password") else "default", "disabled": "no", "comment": tag})
                else:
                    body = {"name": name, "master-interface": m, "configuration.ssid": cfg["ssid"], "datapath.client-isolation": "yes",
                            "disabled": "no", "comment": tag}
                    if cfg.get("password"):
                        body.update({"security.authentication-types": "wpa2-psk,wpa3-psk", "security.passphrase": cfg["password"]})
                    self._req("PUT", menu, body)
                self._req("PUT", "/interface/bridge/port", {"bridge": b, "interface": name, "comment": tag})
            notes.append(f"guest SSID on {', '.join(m for _, m in radios)}")
        if cfg.get("vlan"):
            parent, vid = cfg["vlan_parent"], str(cfg["vlan"])
            vname = f"{b}-vlan{vid}"
            self._req("PUT", "/interface/vlan", {"name": vname, "interface": parent, "vlan-id": vid, "comment": tag})
            self._req("PUT", "/interface/bridge/port", {"bridge": b, "interface": vname, "comment": tag})
            br = next((x for x in self.optional(lambda: self.get("/interface/bridge"), []) or [] if x.get("name") == parent), None)
            if br and br.get("vlan-filtering") == "true":
                self._req("PUT", "/interface/bridge/vlan", {"bridge": parent, "tagged": parent, "vlan-ids": vid, "comment": tag})
                notes.append(f"VLAN {vid} added to {parent}'s VLAN table - tag it on the ports to the access points (Ports tab)")
        gw, net, pfx = cfg["gateway"], cfg["subnet"], cfg["subnet"].split("/")[1]
        self._req("PUT", "/ip/address", {"address": f"{gw}/{pfx}", "interface": b, "comment": tag})
        self._req("PUT", "/ip/pool", {"name": b, "ranges": cfg["pool"], "comment": tag})
        self._req("PUT", "/ip/dhcp-server", {"name": b, "interface": b, "address-pool": b, "lease-time": cfg.get("lease", "1h"), "disabled": "no", "comment": tag})
        dns = gw if cfg["dns"] == "router" else ",".join(cfg["dns_servers"])
        self._req("PUT", "/ip/dhcp-server/network", {"address": net, "gateway": gw, "dns-server": dns, "comment": tag})
        pl = f"{b}-private"
        for n in self.PRIVATE_NETS:
            self._req("PUT", "/ip/firewall/address-list", {"list": pl, "address": n, "comment": tag})
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        rules = [{"chain": "input", "in-interface": b, "protocol": "udp", "dst-port": "67", "action": "accept"}]
        if cfg["dns"] == "router":
            rules += [{"chain": "input", "in-interface": b, "protocol": p, "dst-port": "53", "action": "accept"} for p in ("udp", "tcp")]
        rules += [{"chain": "input", "in-interface": b, "action": "drop"},                                    # guests can't reach the router
                  {"chain": "forward", "in-interface": b, "dst-address-list": pl, "action": "drop"},         # ... or any private network
                  {"chain": "forward", "out-interface": b, "connection-state": "new", "action": "drop"}]     # ... and nothing opens connections to them
        for r in rules:
            self._req("PUT", "/ip/firewall/filter", {**r, "comment": tag, **({"place-before": first} if first else {})})
        first_nat = next((r.get(".id") for r in self.get("/ip/firewall/nat") or [] if r.get("dynamic") != "true"), None)
        self._req("PUT", "/ip/firewall/nat", {"chain": "srcnat", "src-address": net, "dst-address-list": f"!{pl}", "action": "masquerade", "comment": tag,
                                              **({"place-before": first_nat} if first_nat else {})})
        up, down = cfg.get("user_up") or "", cfg.get("user_down") or ""
        if cfg.get("portal") == "click":
            pages = self._guest_pages(b, cfg.get("pages") or {}, notes) if cfg.get("pages") else None
            self._req("PUT", "/ip/hotspot/user/profile", {"name": b, "shared-users": "1", **({"rate-limit": f"{up or 0}/{down or 0}"} if up or down else {})})
            self._req("PUT", "/ip/hotspot/profile", {"name": b, "hotspot-address": gw, "login-by": "trial", "trial-uptime-limit": cfg.get("session", "1d"),
                                                      "trial-uptime-reset": "1d", "trial-user-profile": b, "dns-name": "",
                                                      **({"html-directory": pages} if pages else {})})
            self._req("PUT", "/ip/hotspot", {"name": b, "interface": b, "address-pool": b, "profile": b, "idle-timeout": "15m", "disabled": "no"})
            if not pages:
                files = self.optional(lambda: self.get("/file?.proplist=name"), []) or []
                if not any(str(f.get("name", "")).endswith("hotspot/login.html") for f in files):
                    notes.append("the router has no hotspot pages yet - RouterOS shows its built-in page until a splash page is added")
            for x in cfg.get("bypass") or []:
                self.guest_bypass(b, x["mac"], x["label"], tag)
        elif up or down:
            self._req("PUT", "/queue/type", {"name": f"{b}-up", "kind": "pcq", "pcq-rate": up or "0", "pcq-classifier": "src-address"})
            self._req("PUT", "/queue/type", {"name": f"{b}-down", "kind": "pcq", "pcq-rate": down or "0", "pcq-classifier": "dst-address"})
        per_user_queue = cfg.get("portal") != "click" and (up or down)   # with the hotspot, its user profile limits each guest instead
        if per_user_queue or cfg.get("total_up") or cfg.get("total_down"):
            q = {"name": b, "target": net, "max-limit": f"{cfg.get('total_up') or 0}/{cfg.get('total_down') or 0}", "comment": tag}
            if per_user_queue:
                q["queue"] = f"{b}-up/{b}-down"
            self._req("PUT", "/queue/simple", q)
        return notes

    def _guest_pages(self, base, pages, notes):
        """Put the splash page files in folder `base`: {file name: URL on TikManager} - the router downloads each (so the
        logo can be in it), else, for a router that can't reach TikManager's address, they're written directly without
        the logo where RouterOS allows (`/file add contents=`, newer RouterOS 7). Returns the folder (under flash/ on
        models whose other files are lost on reboot), or None if neither worked."""
        top = self.optional(lambda: self.get("/file?name=flash"), []) or []
        folder = f"flash/{base}" if any(f.get("type") == "directory" for f in top) else base
        try:
            for name, (url, _) in pages.items():
                self._req("POST", "/tool/fetch", {"url": url, "dst-path": f"{folder}/{name}", "output": "file"}, timeout=40)
            return folder
        except RouterError as e:
            first = str(e)[:120]
        try:
            for name, (_, small) in pages.items():
                self._req("PUT", "/file", {"name": f"{folder}/{name}", "contents": small}, timeout=15)
            notes.append(f"the router couldn't download the splash page from TikManager ({first}) - wrote it without the logo")
            return folder
        except RouterError:
            notes.append(f"the router couldn't download the splash page from TikManager ({first}) - guests see RouterOS's built-in page")
            return None

    def guest_hosts(self, base):
        """Devices on the guest network now (for the front desk): MAC, address, name from DHCP, and whether each is through
        the splash page / let through by a pass."""
        names = {x.get("mac-address", "").upper(): x.get("host-name") or "" for x in self.optional(lambda: self.get("/ip/dhcp-server/lease"), []) or []
                 if x.get("server") == base}
        out = []
        for h in self.optional(lambda: self.get("/ip/hotspot/host"), []) or []:
            if h.get("server") != base:
                continue
            mac = h.get("mac-address", "").upper()
            out.append({"mac": mac, "ip": h.get("address") or "", "name": names.pop(mac, ""), "authorized": _yes(h.get("authorized")),
                        "bypassed": _yes(h.get("bypassed")), "idle": h.get("idle-time") or ""})
        for x in self.optional(lambda: self.get("/ip/dhcp-server/lease"), []) or []:   # on the network but not seen by the hotspot yet
            mac = x.get("mac-address", "").upper()
            if x.get("server") == base and x.get("status") == "bound" and mac in names:
                out.append({"mac": mac, "ip": x.get("address") or "", "name": names[mac], "authorized": False, "bypassed": False, "idle": ""})
        return out

    def guest_bypass(self, base, mac, label, tag):
        """Let one device through the splash page (a game console or TV can't click it), by its MAC."""
        comment = f"{tag} pass: {label}"[:200]
        old = [r for r in self.optional(lambda: self.get("/ip/hotspot/ip-binding"), []) or [] if r.get("mac-address", "").upper() == mac.upper()]
        mine = [r for r in old if str(r.get("comment") or "").startswith(f"{tag} pass:")]
        if old and not mine:
            raise RouterError(f"{mac} already has a hotspot IP binding on this router that TikManager didn't make")
        if mine:
            self._req("PATCH", f"/ip/hotspot/ip-binding/{mine[0]['.id']}", {"type": "bypassed", "server": base, "comment": comment}, timeout=15)
        else:
            self._req("PUT", "/ip/hotspot/ip-binding", {"mac-address": mac, "type": "bypassed", "server": base, "comment": comment}, timeout=15)

    def guest_unbypass(self, mac, tag):
        for r in self.optional(lambda: self.get("/ip/hotspot/ip-binding"), []) or []:
            if r.get("mac-address", "").upper() == mac.upper() and str(r.get("comment") or "").startswith(f"{tag} pass:"):
                self._req("DELETE", f"/ip/hotspot/ip-binding/{r['.id']}", timeout=15)

    def guest_clear(self, tag, base):
        """Remove everything a guest network put on this router: objects with its comment `tag` (passes: "`tag` pass: ..."),
        or named `base`(-...), and the splash page folder `base`."""
        mine = lambda r: r.get("comment") == tag or r.get("name") == base or str(r.get("name") or "").startswith(base + "-")
        for r in self.optional(lambda: self.get("/ip/hotspot/ip-binding"), []) or []:
            if str(r.get("comment") or "").startswith(f"{tag} pass:"):
                self.optional(lambda r=r: self._req("DELETE", f"/ip/hotspot/ip-binding/{r['.id']}"))
        for menu in ("/ip/hotspot", "/ip/hotspot/profile", "/ip/hotspot/user/profile", "/queue/simple", "/queue/type", "/ip/firewall/filter",
                     "/ip/firewall/nat", "/ip/dhcp-server/network", "/ip/dhcp-server", "/ip/pool", "/ip/address", "/interface/bridge/port",
                     "/interface/bridge/vlan", "/interface/wifi", "/interface/wifiwave2", "/interface/wireless", "/interface/wireless/security-profiles",
                     "/interface/vlan", "/interface/bridge"):
            for r in self.optional(lambda menu=menu: self.get(menu), []) or []:
                if mine(r) or (menu == "/interface/bridge/port" and r.get("bridge") == base):
                    self.optional(lambda menu=menu, r=r: self._req("DELETE", f"{menu}/{r['.id']}"))
        for r in self.optional(lambda: self.get(f"/ip/firewall/address-list?list={urllib.parse.quote(base + '-private')}"), []) or []:
            self.optional(lambda r=r: self._req("DELETE", f"/ip/firewall/address-list/{r['.id']}"))
        allf = self.optional(lambda: self.get("/file"), []) or []
        for folder in (base, f"flash/{base}"):
            files = sorted((f for f in allf if str(f.get("name") or "").startswith(folder + "/")), key=lambda f: -len(f.get("name", "")))
            for f in files + [f for f in allf if f.get("name") == folder and f.get("type") == "directory"]:
                self.optional(lambda f=f: self._req("DELETE", f"/file/{f['.id']}"))

    def guest_usage(self, base, portal):
        """Guests on now (hotspot logins for a click-through network, else bound DHCP leases) and the guest bridge's byte
        counters: what the bridge sends (tx) is what guests download, what it receives (rx) is their upload. The counters
        start again when the router restarts - the caller handles that."""
        if portal == "click":
            guests = len([a for a in self.optional(lambda: self.get("/ip/hotspot/active"), []) or [] if a.get("server") == base])
        else:
            guests = len([x for x in self.optional(lambda: self.get("/ip/dhcp-server/lease"), []) or [] if x.get("server") == base and x.get("status") == "bound"])
        br = (self.optional(lambda: self.get(f"/interface?name={urllib.parse.quote(base)}"), []) or [{}])[0] or {}
        num = lambda v: int(v) if str(v or "").isdigit() else None
        return {"guests": guests, "down": num(br.get("tx-byte")), "up": num(br.get("rx-byte"))}

    def dualwan_clear(self, tag):
        """Remove every object a Dual-WAN build added (matched by its exact `tag`): routes, mangle rules, NAT rules, and any
        routing tables (balance mode). Routes first, tables last (routes reference the tables)."""
        q = urllib.parse.quote(tag)
        for menu in ("/ip/route", "/ip/firewall/mangle", "/ip/firewall/nat", "/routing/table"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag:
                    self._req("DELETE", f"{menu}/{r['.id']}")

    def dualwan_status(self, tag, pri_ids, sec_ids):
        """Which uplink the main-table default is using now: 'primary', 'secondary', or 'down' - the active tagged default
        route in the main table with the lowest distance, matched to a side by its gateway (a monitor IP in failover mode,
        a WAN gateway in balance mode). pri_ids/sec_ids are the acceptable gateway values for each side."""
        best = None
        for r in self.optional(lambda: self.get("/ip/route"), []) or []:
            if r.get("comment") != tag or str(r.get("dst-address") or "") != "0.0.0.0/0":
                continue
            if str(r.get("routing-table") or "main") not in ("", "main"):
                continue   # skip the balance-mode marked tables; the main-table defaults reflect primary/secondary health
            if str(r.get("active")) in ("true", "yes") and str(r.get("disabled")) not in ("true", "yes"):
                try:
                    dist = int(r.get("distance") or 999)
                except (TypeError, ValueError):
                    dist = 999
                gw = str(r.get("gateway") or "").split("%")[0].split("/")[0]
                if best is None or dist < best[0]:
                    best = (dist, gw)
        if best:
            return "primary" if best[1] in pri_ids else "secondary" if best[1] in sec_ids else "down"
        return "down"

    # --- Routing wizards and BGP checker (experimental: routingbuild.py, bgpcheck.py) ----------------------------------
    # A small generic door to the routing menus, so the wizards' logic lives in one place and runs the same on a SimRouter.
    # Only these menus; keys are replaced by "set" / nothing before anything else sees the rows.
    RT_READ = ("/interface", "/ip/address", "/routing/bgp/session", "/routing/bgp/template", "/routing/ospf/neighbor", "/routing/id")
    RT_WRITE = ("/routing/bgp/connection", "/routing/bgp/instance", "/routing/filter/rule", "/routing/ospf/instance", "/routing/ospf/area",
                "/routing/ospf/interface-template", "/ip/firewall/filter", "/ip/firewall/address-list")
    RT_KEYS = ("tcp-md5-key", "auth-key")

    def _rt_path(self, menu, rid=None):
        if menu not in self.RT_WRITE or (rid is not None and not re.fullmatch(r"\*[0-9A-Fa-f]{1,16}", str(rid))):
            raise RouterError(f"Not a menu the routing wizards may change: {menu}")
        return menu if rid is None else f"{menu}/{rid}"

    def rt_list(self, menu):
        """The rows of one routing menu ([] when this RouterOS doesn't have it), without any key."""
        if menu not in self.RT_WRITE + self.RT_READ:
            raise RouterError(f"Not a menu the routing wizards may read: {menu}")
        try:
            rows = self.get(menu)
        except (NoConnection, CutOff, CertChanged):
            raise
        except RouterError as e:
            if str(e).startswith("HTTP 404") or "no such command" in str(e):   # a package or version without this menu
                return []
            raise
        return [{k: ("set" if v else "") if k in self.RT_KEYS else v for k, v in x.items()} for x in rows or [] if isinstance(x, dict)]

    def rt_add(self, menu, body):
        return self._req("PUT", self._rt_path(menu), body, timeout=20)

    def rt_set(self, menu, rid, body):
        self._req("PATCH", self._rt_path(menu, rid), body, timeout=20)

    def rt_unset(self, menu, rid, prop):
        self._rt_path(menu, rid)
        try:
            self._req("POST", f"{menu}/unset", {"numbers": rid, "value-name": prop}, timeout=20)
        except (NoConnection, CutOff):
            raise
        except RouterError:   # menus without "unset": an empty value does the same
            self.rt_set(menu, rid, {prop: ""})

    def rt_del(self, menu, rid):
        self._req("DELETE", self._rt_path(menu, rid), timeout=20)

    def rt_routes(self, prefixes):
        """Which of these exact prefixes have an active route (one small read each - never the whole table)."""
        have = set()
        for p in prefixes[:200]:
            if self.get(f"/ip/route?active=true&.proplist=dst-address&dst-address={urllib.parse.quote(p, safe='')}"):
                have.add(p)
        return have

    def traceroute(self, address, count=1, max_hops=30, proto="icmp", src="", table=""):
        """One pass of /tool/traceroute: [{n, address, loss, sent, last, avg, best, worst}] - address "" where nothing answered.
        src / table pick the way out on a router with more than one internet connection; proto udp gets past routers that
        drop ICMP (the probes go to ports 33434 and up, like a Linux traceroute)."""
        body = {"address": address, "count": str(count), "max-hops": str(max_hops), "use-dns": "no", "duration": "50s"}
        if proto == "udp":
            body["protocol"] = "udp"
        if src:
            body["src-address"] = src
        if table:
            body["routing-table"] = table
        rows = self._req("POST", "/tool/traceroute", body, timeout=58, safe=True)
        rows = [x for x in rows or [] if isinstance(x, dict)]
        last = rows[-1].get(".section") if rows else None   # every screen refresh comes back as a section: the last one is the result
        out = []
        for x in (x for x in rows if x.get(".section") == last):
            ms = lambda k: (lambda v: None if v is None else round(v, 2))(_trace_ms(x.get(k)))
            out.append({"n": len(out) + 1, "address": str(x.get("address") or "").split("%")[0], "loss": float(str(x.get("loss") or "0").rstrip("%") or 0),
                        "sent": int(float(x.get("sent") or 0)), "last": ms("last"), "avg": ms("avg"), "best": ms("best"), "worst": ms("worst")})
        return out

    def trace_options(self):
        """What a traceroute can go out through: the router's own IPv4 addresses (as source) and its routing tables."""
        addrs = [{"address": str(x.get("address") or "").split("/")[0], "interface": x.get("interface") or ""}
                 for x in self.optional(lambda: self.get("/ip/address"), []) or [] if str(x.get("disabled")) != "true" and x.get("address")]
        tables = [x.get("name") for x in self.optional(lambda: self.get("/routing/table"), []) or []
                  if x.get("name") and x.get("name") != "main" and str(x.get("disabled")) != "true" and str(x.get("fib")) in ("true", "")]
        return {"addresses": addrs, "tables": tables}

    def bgp_instance(self):
        """The router's existing BGP instance as {name, as}, or None. A router has one AS, so the builder reuses this
        instance (and its AS) rather than configuring a second one."""
        for r in self.optional(lambda: self.get("/routing/bgp/instance"), []) or []:
            if r.get("name"):
                return {"name": r["name"], "as": r.get("as")}
        return None

    def bgp_gc(self):
        """Remove a TikManager-created shared BGP instance (comment WGB_TAG) once no connection references it any more.
        The user's own instances are never touched. Called when a build is disabled/deleted."""
        conns = self.optional(lambda: self.get("/routing/bgp/connection"), []) or []
        for inst in self.optional(lambda: self.get(f"/routing/bgp/instance?comment={urllib.parse.quote(WGB_TAG)}"), []) or []:
            if inst.get("comment") == WGB_TAG and not any(c.get("instance") == inst.get("name") for c in conns):
                self._req("DELETE", f"/routing/bgp/instance/{inst['.id']}")

    def bgp_existing_as(self):
        """The first BGP AS already configured on this router (instance or connection), or None - for the wizard's prefill
        so it reuses an existing AS instead of configuring a conflicting one."""
        for menu in ("/routing/bgp/instance", "/routing/bgp/connection"):
            for r in self.optional(lambda menu=menu: self.get(menu), []) or []:
                if r.get("as"):
                    return r["as"]
        return None

    def tag_objects(self, items, tag):
        """Stamp comment=tag onto a list of existing objects so a hand-made tunnel becomes a tracked wizard build (adopt in
        place). items: [{menu, id}]. Only comment is changed - nothing about the running tunnel is touched. A route that
        won't take a comment (a dynamic/connected one that slipped through) is skipped rather than failing the whole import;
        a peer/identity/policy that can't be tagged is a real problem, so it's raised with the menu named."""
        for it in items:
            menu, oid = it.get("menu"), it.get("id")
            if not menu or not oid:
                continue
            try:
                self._req("PATCH", f"{menu}/{oid}", {"comment": tag})
            except RouterError as e:
                if menu == "/ip/route":
                    continue
                raise RouterError(f"couldn't tag {menu}: {e}") from None

    def untag(self, tag, menus):
        """Reverse an adopt: clear the wizard's comment from the objects that carry it, across `menus`. The objects stay
        exactly as they were (the running tunnel is left intact) - only the wizard's label is removed."""
        q = urllib.parse.quote(tag)
        for menu in menus:
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag and r.get(".id"):
                    self._req("PATCH", f"{menu}/{r['.id']}", {"comment": ""})

    # --- adopting an existing tunnel into the wizard (import) ------------------------------------------------------------
    def wg_adoptable(self):
        """Existing WireGuard interfaces that could be imported: not already a wizard/VPN/remote-access interface.
        [{name, addresses, listen_port, peers (count), comment}]."""
        skip_tags = (WGB_TAG, VPN_TAG, RA_TAG)
        out = []
        for w in self.wg_list():
            c = w.get("comment") or ""
            if w["name"] in (VPN_IFACE, RA_IFACE) or any(c.startswith(t) for t in skip_tags):
                continue
            out.append({"name": w["name"], "addresses": w["addresses"], "listen_port": w["listen_port"],
                        "peers": len(w["peer_allowed"]), "comment": c})
        return out

    def wg_adopt_read(self, iface):
        """Live read of one WireGuard interface for adoption: its address/port/public key, its peers (with .id and
        allowed-address/endpoint) and the static routes that point out of it. Never reads a private key."""
        info = next((w for w in self.wg_list() if w["name"] == iface), None)
        if not info:
            raise RouterError(f"The WireGuard interface \"{iface}\" isn't on this router any more.")
        peers = []
        for p in self.optional(lambda: self.get(f"/interface/wireguard/peers?interface={urllib.parse.quote(iface)}"), []) or []:
            peers.append({"public_key": p.get("public-key"), "id": p.get(".id"), "comment": p.get("comment") or "",
                          "allowed": [x.strip() for x in str(p.get("allowed-address") or "").split(",") if x.strip()],
                          "endpoint": p.get("endpoint-address") or "", "endpoint_port": p.get("endpoint-port") or ""})
        # only static routes out of the interface - the dynamic "connected" route RouterOS makes for the tunnel subnet
        # can't take a comment (PATCH 404s) and isn't ours to remove anyway
        routes = [{"id": r.get(".id"), "dst": r.get("dst-address")} for r in self.optional(lambda: self.get("/ip/route"), []) or []
                  if r.get("gateway") == iface and r.get("dst-address") not in ("0.0.0.0/0", None)
                  and str(r.get("dynamic")).lower() != "true" and r.get(".id")]
        return {"name": iface, "address": info["addresses"][0] if info["addresses"] else None,
                "listen_port": info["listen_port"], "public_key": info["public_key"], "peers": peers, "routes": routes}

    # --- IPsec Tunnel wizard (ipsecbuild.py) - policy-based site-to-site to any-brand far end; everything carries the per-build tag --
    def ipsec_apply(self, cfg, tag):
        """Configure the local MikroTik side of a policy-based IPsec tunnel. cfg: {name, remote_addr, remote_ip, exchange,
        p1:{enc,hash,dh}, p2:{enc,auth,pfs}, local_subnets:[...], remote_subnets:[...], psk}. The far end (any brand) is
        configured by hand from the wizard's parameter sheet. Everything added carries comment=tag."""
        n = cfg["name"]
        self.ipsec_clear(tag, n)
        # profile and proposal have no comment field in RouterOS - they're identified by their (TikManager-specific) name
        prof = {"name": n, "dh-group": cfg["p1"]["dh"], "enc-algorithm": cfg["p1"]["enc"], "hash-algorithm": cfg["p1"]["hash"], "nat-traversal": "yes"}
        if cfg["p1"].get("life"):
            prof["lifetime"] = cfg["p1"]["life"]
        self._req("PUT", "/ip/ipsec/profile", prof)
        prop = {"name": n, "auth-algorithms": cfg["p2"]["auth"], "enc-algorithms": cfg["p2"]["enc"], "pfs-group": cfg["p2"]["pfs"]}
        if cfg["p2"].get("life"):
            prop["lifetime"] = cfg["p2"]["life"]
        self._req("PUT", "/ip/ipsec/proposal", prop)
        self._req("PUT", "/ip/ipsec/peer", {"name": n, "address": cfg["remote_addr"], "profile": n,
                                            "exchange-mode": cfg["exchange"], "comment": tag})
        ident = {"peer": n, "auth-method": "pre-shared-key", "secret": cfg["psk"], "comment": tag}
        if cfg.get("my_id"):   # the local IKE identity (e.g. address:<public IP> when behind NAT); auto by default
            ident["my-id"] = cfg["my_id"]
        if cfg.get("remote_id"):
            ident["remote-id"] = cfg["remote_id"]
        self._req("PUT", "/ip/ipsec/identity", ident)
        remotes = cfg["remote_subnets"]
        first_nat = next((r.get(".id") for r in self.optional(lambda: self.get("/ip/firewall/nat"), []) or [] if r.get("dynamic") != "true"), None)
        place_nat = {"place-before": first_nat} if first_nat else {}
        policy = lambda s, d: self._req("PUT", "/ip/ipsec/policy", {"peer": n, "tunnel": "yes", "src-address": s, "dst-address": d,
                                                                    "proposal": n, "action": "encrypt", "level": "unique", "comment": tag})
        nat = lambda body: self._req("PUT", "/ip/firewall/nat", {**body, "comment": tag, **place_nat})
        # plain local subnets: one policy per pair + a NAT-bypass accept so the tunnel traffic isn't masqueraded
        for src in cfg["local_subnets"]:
            for dst in remotes:
                policy(src, dst)
                nat({"chain": "srcnat", "action": "accept", "src-address": src, "dst-address": dst})
        # 1:1 NAT (netmap): the far end sees a MAPPED range; translate it to the real LAN both ways, and the policy uses the mapped range
        for e in cfg.get("nat") or []:
            if e["mode"] == "netmap":
                real, mapped = e["real"], e["mapped"]
                nat({"chain": "dstnat", "action": "netmap", "dst-address": mapped, "to-addresses": real})
                for dst in remotes:
                    policy(mapped, dst)
                    nat({"chain": "srcnat", "action": "netmap", "src-address": real, "dst-address": dst, "to-addresses": mapped})
            elif e["mode"] == "hosts":   # specific 1:1 host mappings; only the mapped addresses are reachable
                for h in e["hosts"]:
                    m, r = h["mapped"], h["real"]
                    nat({"chain": "dstnat", "action": "netmap", "dst-address": m, "to-addresses": r})
                    for dst in remotes:
                        policy(f"{m}/32", dst)
                        nat({"chain": "srcnat", "action": "netmap", "src-address": r, "dst-address": dst, "to-addresses": m})
        # firewall: let the far end reach IKE (UDP 500/4500) and ESP, at the top before any drop
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        src = {"src-address": cfg["remote_ip"]} if cfg.get("remote_ip") else {}   # only when the far end is an IP, not a DNS name
        for r in ({"protocol": "udp", "dst-port": "500,4500"}, {"protocol": "ipsec-esp"}):
            self._req("PUT", "/ip/firewall/filter", {"chain": "input", "action": "accept", **r, **src, "comment": tag,
                                                     **({"place-before": first} if first else {})})

    def ipsec_clear(self, tag, name=None):
        """Remove every object this IPsec build added. Policy/identity/peer and the firewall rules carry the comment tag;
        the profile and proposal have no comment field, so they're matched by `name` (tm-ipsec-<id>). Order matters:
        policy and identity reference the peer; the peer references the profile; the policy references the proposal."""
        q = urllib.parse.quote(tag)
        for menu in ("/ip/ipsec/policy", "/ip/ipsec/identity", "/ip/ipsec/peer", "/ip/firewall/nat", "/ip/firewall/filter"):
            for r in self.optional(lambda menu=menu: self.get(f"{menu}?comment={q}"), []) or []:
                if r.get("comment") == tag:
                    self._req("DELETE", f"{menu}/{r['.id']}")
        if name:
            for menu in ("/ip/ipsec/proposal", "/ip/ipsec/profile"):
                for r in self.optional(lambda menu=menu: self.get(f"{menu}?name={urllib.parse.quote(name)}"), []) or []:
                    if r.get("name") == name:
                        self._req("DELETE", f"{menu}/{r['.id']}")

    def ipsec_status(self, remote_ip):
        """The live state of the IPsec tunnel to remote_ip (from /ip/ipsec/active-peers): 'established' etc., or None."""
        for p in self.optional(lambda: self.get("/ip/ipsec/active-peers"), []) or []:
            if remote_ip and str(p.get("remote-address") or "").split("/")[0] == remote_ip:
                return p.get("state") or ("established" if p.get("uptime") else None)
        return None

    def ipsec_adoptable(self):
        """Existing IPsec peers that could be imported (not already a wizard tunnel): [{name, remote, policies (count),
        profile, comment}]. Remote-access responders (address 0.0.0.0/::) are skipped - this wizard is for site-to-site."""
        policies = [p for p in self.optional(lambda: self.get("/ip/ipsec/policy"), []) or []
                    if str(p.get("template")) != "true"]
        out = []
        for peer in self.optional(lambda: self.get("/ip/ipsec/peer"), []) or []:
            if str(peer.get("comment") or "").startswith(IPSEC_TAG):
                continue
            remote = str(peer.get("address") or "").split("/")[0].split("[")[0]
            if remote in ("0.0.0.0", "::", ""):   # a responder for roaming clients, not a site tunnel
                continue
            pols = [p for p in policies if p.get("peer") == peer.get("name")]
            out.append({"name": peer.get("name"), "remote": remote, "policies": len(pols),
                        "profile": peer.get("profile") or "default", "comment": peer.get("comment") or ""})
        return out

    def ipsec_adopt_read(self, peer_name):
        """Live read of one IPsec peer for adoption: the crypto (from its profile and the proposal its policies use), the
        local/remote subnets (from the policies), the IKE identities, and the .ids of the peer/identity/policies to tag.
        The pre-shared key is never read. Returns the build params plus `ids` (what to stamp) - the profile and proposal
        are left untagged (they're often shared, e.g. 'default')."""
        peer = next((p for p in self.optional(lambda: self.get("/ip/ipsec/peer"), []) or [] if p.get("name") == peer_name), None)
        if not peer:
            raise RouterError(f"The IPsec peer \"{peer_name}\" isn't on this router any more.")
        prof_name = peer.get("profile") or "default"
        prof = next((x for x in self.optional(lambda: self.get("/ip/ipsec/profile"), []) or [] if x.get("name") == prof_name), {})
        policies = [p for p in self.optional(lambda: self.get("/ip/ipsec/policy"), []) or []
                    if p.get("peer") == peer_name and str(p.get("template")) != "true"]
        prop_name = next((p.get("proposal") for p in policies if p.get("proposal")), "default")
        prop = next((x for x in self.optional(lambda: self.get("/ip/ipsec/proposal"), []) or [] if x.get("name") == prop_name), {})
        identities = [i for i in self.optional(lambda: self.get("/ip/ipsec/identity"), []) or [] if i.get("peer") == peer_name]
        local = list(dict.fromkeys(p.get("src-address") for p in policies if p.get("src-address")))
        remote = list(dict.fromkeys(p.get("dst-address") for p in policies if p.get("dst-address")))
        mt, mv = _split_id(identities[0].get("my-id") if identities else "")
        rt, rv = _split_id(identities[0].get("remote-id") if identities else "")
        has_nat = any(str(r.get("action")) == "netmap" for r in self.optional(lambda: self.get("/ip/firewall/nat"), []) or [])
        ids = [{"menu": "/ip/ipsec/peer", "id": peer.get(".id")}]
        ids += [{"menu": "/ip/ipsec/identity", "id": i.get(".id")} for i in identities]
        ids += [{"menu": "/ip/ipsec/policy", "id": p.get(".id")} for p in policies]
        return {"name": peer.get("name"), "remote_addr": str(peer.get("address") or "").split("[")[0],
                "ike": "ike2" if str(peer.get("exchange-mode")) in ("ike2", "") else "ike",
                "p1": {"enc": prof.get("enc-algorithm") or "", "hash": prof.get("hash-algorithm") or "",
                       "dh": prof.get("dh-group") or "", "life": _lifetime(prof.get("lifetime"))},
                "p2": {"enc": prop.get("enc-algorithms") or "", "auth": prop.get("auth-algorithms") or "",
                       "pfs": prop.get("pfs-group") or "none", "life": _lifetime(prop.get("lifetime"))},
                "local_subnets": local, "remote_subnets": remote, "has_nat": has_nat,
                "my_id_type": mt, "my_id": mv, "remote_id_type": rt, "remote_id": rv,
                "profile": prof_name, "proposal": prop_name, "ids": ids}

    # --- remote access (remoteaccess.py) - everything carries RA_TAG, so it can be removed exactly -----------------------
    def ra_setup(self, name, cfg):
        """cfg: {port, address (gateway/prefix), dns_to_router}. Interface, gateway address and firewall rules - peers (the
        people) are left alone. Returns the interface's public key."""
        pub = self.wg_ensure(name, cfg["port"], tag=RA_TAG)
        self._ra_clear_rules()
        self._req("PUT", "/ip/address", {"address": cfg["address"], "interface": name, "comment": RA_TAG})
        # firewall: accept rules at the top, before whatever drop rules the router already has
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        rules = [{"chain": "input", "protocol": "udp", "dst-port": str(cfg["port"])},
                 {"chain": "input", "in-interface": name, "protocol": "icmp"}]   # (forward rules: ra_access, per person)
        if cfg.get("dns_to_router"):
            rules += [{"chain": "input", "in-interface": name, "protocol": "udp", "dst-port": "53"},
                      {"chain": "input", "in-interface": name, "protocol": "tcp", "dst-port": "53"}]
        for r in rules:
            self._req("PUT", "/ip/firewall/filter", {**r, "action": "accept", "comment": RA_TAG, **({"place-before": first} if first else {})})
        return pub

    def _ra_clear_rules(self, chain=None):
        """Remote access's firewall rules (all, or one chain) and gateway address. Per-person rules are commented
        "TikManager remote access: <name>", so they're matched by prefix."""
        for r in self.get("/ip/firewall/filter") or []:
            if str(r.get("comment") or "").startswith(RA_TAG) and (chain is None or r.get("chain") == chain):
                self._req("DELETE", f"/ip/firewall/filter/{r['.id']}")
        if chain is None:
            for r in self.optional(lambda: self.get(f"/ip/address?comment={urllib.parse.quote(RA_TAG)}"), []) or []:
                if r.get("comment") == RA_TAG:
                    self._req("DELETE", f"/ip/address/{r['.id']}")

    def ra_access(self, name, rules):
        """Who may reach what through the tunnel: replaces remote access's forward rules with
        [replies back to people] + rules (each {comment, src-address, dst-address?, protocol?, dst-port?}) + [drop the rest],
        all at the top of the forward chain, in that order."""
        self._ra_clear_rules(chain="forward")
        first = next((r.get(".id") for r in self.get("/ip/firewall/filter") or [] if r.get("dynamic") != "true"), None)
        place = {"place-before": first} if first else {}
        allr = [{"chain": "forward", "out-interface": name, "connection-state": "established,related", "action": "accept", "comment": RA_TAG}]
        allr += [{"chain": "forward", "in-interface": name, "action": "accept", **r} for r in rules]
        allr += [{"chain": "forward", "in-interface": name, "action": "drop", "comment": f"{RA_TAG}: everything else"}]
        for r in allr:
            self._req("PUT", "/ip/firewall/filter", {**r, **place})

    def cloud(self):
        """MikroTik IP Cloud: {ddns, name, address, status} - the router's permanent <serial>.sn.mynetname.net name."""
        c = self.optional(lambda: self.get("/ip/cloud"), {}) or {}
        c = c[0] if isinstance(c, list) and c else c if isinstance(c, dict) else {}
        return {"ddns": str(c.get("ddns-enabled")) in ("true", "yes", "auto"), "name": c.get("dns-name") or "",
                "address": c.get("public-address") or "", "status": c.get("status") or ""}

    def cloud_enable(self, wait=25):
        """Turn on IP Cloud DDNS and wait for the router to get its name. Returns cloud()."""
        self.post("/ip/cloud/set", {"ddns-enabled": "yes"})
        end = time.time() + wait
        while time.time() < end:
            c = self.cloud()
            if c["name"]:
                return c
            time.sleep(2)
        return self.cloud()

    def ra_peer_add(self, name, pubkey, ip, label):
        self._req("PUT", "/interface/wireguard/peers", {"interface": name, "public-key": pubkey, "allowed-address": f"{ip}/32",
                                                        "comment": f"{RA_TAG}: {label}"[:200]})

    def ra_peer_disable(self, name, pubkey, off):
        for p in self.optional(lambda: self.get(f"/interface/wireguard/peers?interface={urllib.parse.quote(name)}"), []) or []:
            if p.get("public-key") == pubkey and str(p.get("comment") or "").startswith(RA_TAG):
                self._req("PATCH", f"/interface/wireguard/peers/{p['.id']}", {"disabled": "true" if off else "false"})
                return
        raise RouterError("That person's peer isn't on the router any more.")

    def ra_peer_remove(self, name, pubkey):
        for p in self.optional(lambda: self.get(f"/interface/wireguard/peers?interface={urllib.parse.quote(name)}"), []) or []:
            if p.get("public-key") == pubkey and str(p.get("comment") or "").startswith(RA_TAG):
                self._req("DELETE", f"/interface/wireguard/peers/{p['.id']}")

    def ra_clear(self, name, remove_interface=False):
        """Remove every peer, address and firewall rule remote access added (and optionally its interface)."""
        self._ra_clear_rules()
        for p in self.optional(lambda: self.get(f"/interface/wireguard/peers?interface={urllib.parse.quote(name)}"), []) or []:
            if str(p.get("comment") or "").startswith(RA_TAG):
                self._req("DELETE", f"/interface/wireguard/peers/{p['.id']}")
        if remove_interface:
            for r in self.get(f"/interface/wireguard?name={urllib.parse.quote(name)}") or []:
                if r.get("comment") == RA_TAG:   # never delete an interface someone made by hand
                    self._req("DELETE", f"/interface/wireguard/{r['.id']}")

    def wg_peers(self, name):
        """[{public_key, handshake_age (seconds or None), rx, tx}] for the VPN interface's peers."""
        out = []
        for p in self.optional(lambda: self.get(f"/interface/wireguard/peers?interface={urllib.parse.quote(name)}"), []) or []:
            out.append({"public_key": p.get("public-key"), "handshake_age": _dur_s(p.get("last-handshake")),
                        "rx": int(p.get("rx") or 0), "tx": int(p.get("tx") or 0), "endpoint": p.get("current-endpoint-address") or ""})
        return out

    # --- firewall filter / NAT rules (firewall.py drives these, with an automatic undo) -------------------------------
    FW_MENUS = {"filter": "/ip/firewall/filter", "nat": "/ip/firewall/nat", "address-list": "/ip/firewall/address-list", "raw": "/ip/firewall/raw"}

    BIG_READ = 60   # seconds for reads that can be large on a core router (every firewall rule, every address-list entry)
    AL_READ = 180   # every address-list entry's list name: tens of thousands on a router with region blocking

    def fw_rules(self, section):
        return self._req("GET", self.FW_MENUS[section], timeout=self.BIG_READ) or []

    def fw_options(self):
        """What the rule editor offers in its pulldowns: interfaces and interface lists (address lists: al_counts)."""
        names = lambda path, key="name": sorted({x.get(key) for x in self.optional(lambda: self.get(path), []) or [] if x.get(key)})
        return {"interfaces": names("/interface?.proplist=name"), "interface_lists": names("/interface/list?.proplist=name")}

    def al_counts(self):
        """Every address list and its size. Only each entry's list name is read, but on a router with region blocking or
        big blocklists that is tens of thousands of entries - slow, so the firewall page loads it separately."""
        counts = {}
        for x in self._req("GET", "/ip/firewall/address-list?.proplist=list", timeout=self.AL_READ) or []:
            if x.get("list"):
                counts[x["list"]] = counts.get(x["list"], 0) + 1
        return counts

    def al_entries(self, name):
        """The entries of one address list (like /ip firewall address-list print where list=...)."""
        return self._req("GET", f"/ip/firewall/address-list?list={urllib.parse.quote(name)}", timeout=self.BIG_READ) or []

    def al_find(self, name, address):
        """The entries for one address on one list (without reading the whole list)."""
        return self.get(f"/ip/firewall/address-list?list={urllib.parse.quote(name)}&address={urllib.parse.quote(address)}") or []

    def fw_add(self, section, props, before=None):
        body = dict(props)
        if before:
            body["place-before"] = before
        return self._req("PUT", self.FW_MENUS[section], body, timeout=20)

    def fw_set(self, section, rid, props):
        return self._req("PATCH", f"{self.FW_MENUS[section]}/{rid}", props, timeout=20)

    def fw_unset(self, section, rid, names):
        for n in names:
            self._req("POST", f"{self.FW_MENUS[section]}/unset", {"numbers": rid, "value-name": n}, timeout=20)

    def fw_remove(self, section, rid):
        return self._req("DELETE", f"{self.FW_MENUS[section]}/{rid}", timeout=20)

    def fw_move(self, section, rid, before=None):
        body = {"numbers": rid}
        if before:
            body["destination"] = before
        return self._req("POST", f"{self.FW_MENUS[section]}/move", body, timeout=20)

    # Safe-mode for REST: RouterOS Safe Mode belongs to an interactive Winbox / terminal session, which the REST API
    # doesn't have, so TikManager does the same with a script that restores the rules and a scheduler that runs it
    # unless the change is kept in time.
    def undo_arm(self, name, script=None, delay="5m", what="firewall"):
        q = urllib.parse.quote(name)
        if script is not None:
            for s in self.get(f"/system/script?name={q}") or []:
                self._req("DELETE", f"/system/script/{s['.id']}", timeout=20)
            self._req("PUT", "/system/script", {"name": name, "source": script, "policy": "read,write",
                                                "comment": f"TikManager: puts the {what} back if a change isn't kept"}, timeout=30)
        for s in self.get(f"/system/scheduler?name={q}") or []:
            self._req("DELETE", f"/system/scheduler/{s['.id']}", timeout=20)
        self._req("PUT", "/system/scheduler", {"name": name, "interval": delay, "on-event": f"/system script run {name}",
                                               "policy": "read,write",
                                               "comment": f"TikManager: undoes a {what} change unless it is kept"}, timeout=20)

    def undo_run(self, name):
        self._req("POST", "/system/script/run", {"number": name}, timeout=60)

    def cpu_load(self):
        """The CPU load now (%) - read between batches when loading region-blocking lists."""
        return int((self._req("GET", "/system/resource?.proplist=cpu-load", timeout=10) or {}).get("cpu-load") or 0)

    # --- Flows pilot (flows.py): Traffic Flow (IPFIX) to TikManager over the tunnel -----------------------------------
    def traffic_flow(self):
        return self.get("/ip/traffic-flow") or {}

    # Traffic Flow targets have no comment, so TikManager's is the one pointing at its tunnel address and FLOW port
    def _tf_mine(self, dst, port):
        return [t for t in self.get("/ip/traffic-flow/target") or []
                if str(t.get("dst-address") or "").split("/")[0] == dst and str(t.get("port") or "") == str(port)]

    def traffic_flow_on(self, settings, dst, port, src):
        for t in self._tf_mine(dst, port):
            self._req("DELETE", f"/ip/traffic-flow/target/{t['.id']}", timeout=20)
        body = {"dst-address": dst, "port": str(port), "src-address": src}
        # the spelling of IPFIX differs between RouterOS versions (and its docs); NetFlow v9 is the fallback - TikManager reads both
        versions = ["ipfix", "IPFIX", "10", "9"]
        while True:
            try:
                self._req("PUT", "/ip/traffic-flow/target", {**body, "version": versions[0]}, timeout=20)
                break
            except RouterError as e:
                if "unknown parameter" in str(e) and "src-address" in body:
                    body.pop("src-address")   # older RouterOS: the route to the tunnel address picks the tunnel source anyway
                elif "value of version" in str(e) and len(versions) > 1:
                    versions.pop(0)
                else:
                    raise
        self._req("POST", "/ip/traffic-flow/set", settings, timeout=20)

    def traffic_flow_sample(self, n):
        """Packet sampling: Traffic Flow looks at 1 packet in n (RouterOS 7). n=1 turns sampling off."""
        body = {"packet-sampling": "no"} if n <= 1 else {"packet-sampling": "yes", "sampling-interval": "1", "sampling-space": str(n - 1)}
        try:
            self._req("POST", "/ip/traffic-flow/set", body, timeout=20)
        except RouterError as e:
            if n <= 1 and "unknown parameter" in str(e):
                return   # no sampling on this RouterOS - so it isn't sampling either
            raise

    def traffic_flow_off(self, restore, dst, port):
        for t in self._tf_mine(dst, port):
            self._req("DELETE", f"/ip/traffic-flow/target/{t['.id']}", timeout=20)
        others = self.get("/ip/traffic-flow/target") or []
        if not others and restore.get("enabled") == "no":
            restore = {"enabled": "no"}
        self._req("POST", "/ip/traffic-flow/set", restore, timeout=20)

    def log_forwarding(self):
        """The log topics this router currently forwards to TikManager (rules whose action is the 'tikmanager' remote
        action), as a sorted list - or None if they can't be read."""
        try:
            rules = self.get("/system/logging") or []
        except RouterError:
            return None
        out = []
        for rl in rules:
            if rl.get("action") == "tikmanager":
                out += [t for t in (rl.get("topics") or "").split(",") if t]
        return sorted(set(out))

    def set_log_forwarding(self, remote, port, src, topics):
        """Re-create the 'tikmanager' remote logging action and the topic rules that feed it - what adoption sets up once,
        changed live. Idempotent: the old tikmanager rules + action are removed first. `topics` is an iterable of RouterOS
        topic names (each sanitised, since forwarding 'info' is the firehose we let admins drop). Returns the applied list."""
        topics = [t for t in dict.fromkeys(re.sub(r"[^a-z0-9-]", "", str(t).lower()) for t in topics) if t]
        for rl in self.get("/system/logging") or []:          # drop existing rules feeding the tikmanager action
            if rl.get("action") == "tikmanager":
                self._req("DELETE", f"/system/logging/{rl['.id']}", timeout=20)
        for a in self.get("/system/logging/action") or []:    # re-create the action so remote/port/src stay current
            if a.get("name") == "tikmanager":
                self._req("DELETE", f"/system/logging/action/{a['.id']}", timeout=20)
        self._req("PUT", "/system/logging/action",
                  {"name": "tikmanager", "target": "remote", "remote": remote, "remote-port": str(port), "src-address": src}, timeout=20)
        for t in topics:
            self._req("PUT", "/system/logging", {"topics": t, "action": "tikmanager"}, timeout=20)
        return topics

    def logfwd_apply(self, name, cfg):
        """Logging wizard: (re)create remote action `name` and one logging rule per topic feeding it. Topics this router
        doesn't have are skipped (returned). Only things named `name` are touched."""
        self.logfwd_clear(name)
        act = {"name": name, "target": "remote", "remote": cfg["remote"], "remote-port": str(cfg["port"])}
        if cfg.get("src"):
            act["src-address"] = cfg["src"]
        fmt = cfg["format"]
        if fmt == "syslog-udp":
            try:   # RouterOS 7.18+ says it with remote-log-format; older versions with bsd-syslog
                self._req("PUT", "/system/logging/action", {**act, "remote-log-format": "syslog", "syslog-facility": "local0"}, timeout=20)
            except RouterError:
                self._req("PUT", "/system/logging/action", {**act, "bsd-syslog": "yes", "syslog-facility": "local0"}, timeout=20)
        else:
            act.update({"remote-log-format": "cef", "remote-protocol": {"cef-tcp": "tcp", "cef-tls": "tls"}.get(fmt, "udp")})
            if fmt in ("cef-tcp", "cef-tls"):
                act["cef-event-delimiter"] = "\n"   # a real newline: TCP needs one between messages
            if fmt == "cef-tls":   # the router checks the collector's certificate against the CAs in its /certificate
                act["check-certificate"] = "yes" if cfg.get("check_cert", True) else "no"
            try:
                self._req("PUT", "/system/logging/action", act, timeout=20)
            except RouterError as e:
                if fmt == "cef-tls" and re.search(r"remote-protocol|check-certificate|unknown parameter|does not match", str(e), re.I):
                    raise RouterError("this RouterOS can't send logs encrypted (TLS) - upgrade RouterOS, or pick CEF over TCP") from None
                raise
        skipped = []
        for t in cfg["topics"]:
            try:
                self._req("PUT", "/system/logging", {"topics": t, "action": name, **({"prefix": cfg["prefix"]} if cfg.get("prefix") else {})}, timeout=20)
            except RouterError:
                skipped.append(t)
        if len(skipped) == len(cfg["topics"]):
            self.logfwd_clear(name)
            raise RouterError("the router accepted none of the log topics")
        return skipped

    def logfwd_clear(self, name):
        for rl in self.get("/system/logging") or []:
            if rl.get("action") == name:
                self._req("DELETE", f"/system/logging/{rl['.id']}", timeout=20)
        for a in self.get("/system/logging/action") or []:
            if a.get("name") == name:
                self._req("DELETE", f"/system/logging/action/{a['.id']}", timeout=20)

    LOG_ACTION_FIELDS = ("name", "target", "remote", "remote-port", "src-address", "remote-log-format", "remote-protocol", "check-certificate", "bsd-syslog",
                         "syslog-facility", "memory-lines", "disk-file-name", "disk-lines-per-file", "disk-file-count", "default")

    def logging_overview(self):
        """The router's whole logging setup for its Logs tab: every action (where logs go), every rule (which topics feed
        which action) and how many firewall rules have log=yes. Read-only, whitelisted fields."""
        acts = [{k: a.get(k) for k in self.LOG_ACTION_FIELDS if a.get(k) is not None} for a in self.get("/system/logging/action") or []]
        rules = [{"topics": r.get("topics", ""), "action": r.get("action", ""), "prefix": r.get("prefix") or "", "disabled": r.get("disabled") == "true"}
                 for r in self.get("/system/logging") or []]
        fw = {}
        for sec, menu in (("filter", "/ip/firewall/filter"), ("nat", "/ip/firewall/nat"), ("raw", "/ip/firewall/raw"), ("mangle", "/ip/firewall/mangle")):
            rows = self.optional(lambda menu=menu: self.get(f"{menu}?.proplist=log,disabled"), []) or []
            fw[sec] = {"rules": len(rows), "logged": sum(1 for r in rows if r.get("log") == "true" and r.get("disabled") != "true")}
        return {"actions": acts, "rules": rules, "firewall": fw}

    def set_memory_lines(self, n):
        for a in self.get("/system/logging/action") or []:
            if a.get("name") == "memory":
                self._req("PATCH", f"/system/logging/action/{a['.id']}", {"memory-lines": str(int(n))}, timeout=20)
                return
        raise RouterError("this router has no 'memory' logging action")

    def logfwd_test(self, text):
        self._req("POST", "/execute", {"script": f':log warning "{text.replace(chr(34), "")}"'}, timeout=20)

    GEO_BOOT = "tikmanager-geo-boot"

    def geo_boot_guard(self, on, script=""):
        """Region blocking: a startup scheduler that runs `script` (disables the region rules) after a reboot, when the
        RAM-only list is gone, until TikManager has loaded it again. Kept as it is when already there."""
        have = self.get(f"/system/scheduler?name={self.GEO_BOOT}") or []
        if on and have and have[0].get("on-event") == script:
            return
        for s in have:
            self._req("DELETE", f"/system/scheduler/{s['.id']}", timeout=20)
        if on:
            self._req("PUT", "/system/scheduler", {"name": self.GEO_BOOT, "start-time": "startup", "on-event": script, "policy": "read,write",
                                                   "comment": "TikManager: region rules wait for their list after a restart"}, timeout=20)

    def undo_armed(self, name):
        return bool(self.get(f"/system/scheduler?name={urllib.parse.quote(name)}"))

    def undo_cancel(self, name):
        q = urllib.parse.quote(name)
        for menu in ("/system/scheduler", "/system/script"):
            for s in self.get(f"{menu}?name={q}") or []:
                self._req("DELETE", f"{menu}/{s['.id']}", timeout=20)

    def alive(self):
        """Can TikManager still talk to the router? (after a firewall change)"""
        return bool(self._req("GET", "/system/resource", timeout=8))

    # --- RouterOS / RouterBOARD upgrades (upgrades.py drives these) ---------------------------------------------
    def check_updates(self, channel=None) -> dict:
        """Ask MikroTik's server for the newest version on the router's channel (optionally switching channel first).
        Returns {channel, installed, latest, status}."""
        if channel:
            self.post("/system/package/update/set", {"channel": channel})
        self.optional(lambda: self._req("POST", "/system/package/update/check-for-updates", {}, timeout=60))
        u = self.get("/system/package/update") or {}
        if isinstance(u, list):
            u = u[0] if u else {}
        return {"channel": u.get("channel") or "", "installed": u.get("installed-version") or "",
                "latest": u.get("latest-version") or "", "status": u.get("status") or ""}

    def download_update(self, wait=900):
        """Download the new packages (the router installs them on its next reboot).
        RouterOS's REST API closes any request after about 60 seconds ("Session closed"), and a big download over a slow
        WAN takes longer - so the download runs as a background job on the router (/execute without as-string returns
        at once) and its progress is read every few seconds until it says Downloaded, for up to `wait` seconds."""
        def state():
            u = self.get("/system/package/update") or {}
            if isinstance(u, list):
                u = u[0] if u else {}
            return str(u.get("status") or "")

        done = lambda s: any(w in s.lower() for w in ("downloaded", "reboot"))
        if done(state()):   # already downloaded (e.g. a retry)
            return state()
        self._req("POST", "/execute", {"script": "/system package update download"}, timeout=30)
        start, seen, status = time.time(), False, ""
        while time.time() - start < wait:
            time.sleep(5)
            try:
                status = state()
            except RouterError:
                continue   # a slow moment over the tunnel - keep watching
            low = status.lower()
            if done(status):
                return status
            if "error" in low or "fail" in low or "could not" in low:
                raise RouterError(f"The router couldn't download the update: {status}")
            seen = seen or "download" in low or "%" in low
            if not seen and time.time() - start > 120:
                raise RouterError(f"The router didn't start downloading (status: {status or 'none'})")
        raise RouterError(f"The download didn't finish in {wait // 60} minutes (last status: {status or 'none'}) - the router "
                          "keeps what it has; try again, or check its internet connection")

    def install_update(self):
        """Upgrade the native way, exactly like Winbox's 'Download & Install': /system package update install makes the
        router fetch the new RouterOS from MikroTik and reboot itself to apply it - one atomic operation.

        This is the reliable path on low-flash boards (hEX, hAP ac²: 16 MB). RouterOS stages the packages in a reserved
        area, not the visible file system, so free-hdd-space is irrelevant (a 16 MB board with 3 MB free downloads and
        installs fine). We deliberately do NOT stage with 'download' and then issue our own reboot - that two-step dance
        could reboot before the stage was complete, or act on a stale 'Downloaded' status, leaving the router back on the
        old version. 'install' does the download, stage and reboot itself; the call ends in a reboot, so the request
        usually gets no reply - that's expected, and the caller waits for the router to come back on the new version.
        The newest version must already be known (call check_updates first), which the upgrade flow does."""
        try:
            self._req("POST", "/execute", {"script": "/system package update install"}, timeout=30)
        except RouterError:
            pass   # the install reboots the router; a dropped reply is expected

    def routerboard_upgrade(self):
        """Stage the RouterBOARD firmware that matches the installed RouterOS (applied on the next reboot)."""
        self._req("POST", "/system/routerboard/upgrade", {}, timeout=60)

    def reboot(self):
        """Reboot; the connection usually drops before a reply, which is expected."""
        try:
            self._req("POST", "/system/reboot", {}, timeout=10)
        except RouterError:
            pass

    def poe_cycle(self, port, duration="5s"):
        """Power-cycle a PoE-out port - briefly cuts power to reboot the powered device (ROS7 /interface/ethernet/poe/power-cycle)."""
        if not re.fullmatch(r"[\w./-]{1,32}", str(port or "")):
            raise RouterError("Unexpected port name.")
        self.post("/interface/ethernet/poe/power-cycle", {"numbers": port, "duration": duration})

    def section_export(self, menu) -> str:
        """One menu's entries as a terse export ('/ip firewall filter add ...' per line) - restore.py's "now" and undo."""
        if not re.fullmatch(r"(/[a-z0-9-]+)( [a-z0-9-]+)*", str(menu or "")):
            raise RouterError("Unexpected menu.")
        r = self._req("POST", "/execute", {"script": f"{menu} export terse", "as-string": ""}, timeout=90)
        return (r or {}).get("ret", "") if isinstance(r, dict) else str(r or "")

    def section_count(self, menu, mine="TikManager") -> int:
        """How many entries of a menu an export should hold (not dynamic, not TikManager's) - read over REST to check
        section_export() came back whole before restore.py relies on it."""
        if not re.fullmatch(r"(/[a-z0-9-]+)( [a-z0-9-]+)*", str(menu or "")):
            raise RouterError("Unexpected menu.")
        rows = self.get(menu.replace(" ", "/") + "?.proplist=.id,dynamic,comment") or []
        return sum(1 for x in rows if x.get("dynamic") != "true" and mine not in str(x.get("comment") or ""))

    def export(self, sensitive=False) -> str:
        """The router's configuration as text (/export). Secrets are left out unless sensitive=True.
        Tries the REST 'execute' call that returns the output directly; falls back to writing a file and reading it back."""
        cmd = "/export" + (" show-sensitive" if sensitive else "")
        try:
            r = self._req("POST", "/execute", {"script": cmd, "as-string": ""}, timeout=90, safe=True)
            text = (r or {}).get("ret") if isinstance(r, dict) else None
            if text and "/" in text:
                return text
        except RouterError:
            pass
        name = "tikmanager-export"
        self._req("POST", "/execute", {"script": f"{cmd} file={name}"}, timeout=90)
        for _ in range(10):
            files = self.optional(lambda: self.get(f"/file?name={name}.rsc"), []) or []
            if files and files[0].get("contents"):
                text = files[0]["contents"]
                self.optional(lambda: self._req("POST", "/execute", {"script": f"/file remove [find name={name}.rsc]"}))
                return text
            time.sleep(1)
        raise RouterError("The router didn't return its configuration.")

    def addressing(self, ifaces=()):
        """(WAN address, LAN networks). The WAN is the interface the active default route uses; every other IPv4 network
        (not the TikManager tunnel, not a /32) is a LAN, named after its interface comment, like UniFi's site map."""
        routes = self.optional(lambda: self.get("/ip/route?dst-address=0.0.0.0/0&active=true"), []) or []
        gw_if = next((r.get("immediate-gw", "").split("%")[-1] for r in routes if r.get("immediate-gw")), "")
        addrs = [a for a in self.optional(lambda: self.get("/ip/address"), []) or [] if a.get("disabled") != "true"]
        hit = next((a for a in addrs if gw_if and a.get("interface") == gw_if), None) or next(
            (a for a in addrs if a.get("dynamic") == "true" and not a.get("address", "").startswith(("10.", "192.168.", "172."))), None)
        wan = (hit or {}).get("address", "").split("/")[0]
        self._if_addr = {a.get("interface", ""): a.get("address", "").split("/")[0] for a in reversed(addrs)}   # (first address wins)
        self._gw_if = gw_if
        comments = {i["name"]: i.get("comment") or "" for i in ifaces}
        nets = []
        for a in addrs:
            addr, iface = a.get("address", ""), a.get("interface", "")
            if a is hit or iface in (gw_if, "tikmanager", VPN_IFACE) or addr.endswith("/32") or "/" not in addr:
                continue
            nets.append({"name": comments.get(iface) or iface, "interface": iface, "address": addr,
                         "network": f"{a.get('network') or addr.split('/')[0]}/{addr.split('/')[1]}"})
        return wan, nets

    def wan_ip(self):
        return self.addressing()[0]


MGMT_SVC = {"telnet": ("Telnet", "high"), "ftp": ("FTP", "high"), "ssh": ("SSH", "high"), "winbox": ("Winbox", "high"),
            "api": ("API", "high"), "api-ssl": ("API-SSL", "high"), "www": ("WebFig (HTTP)", "medium"), "www-ssl": ("WebFig (HTTPS)", "medium")}


def _is_catchall_drop(r):
    """A firewall rule that drops/rejects everything else (no narrowing matchers) - the proper end of an input chain."""
    return r.get("action") in ("drop", "reject") and not any(r.get(k) for k in
        ("src-address", "dst-address", "dst-port", "port", "connection-state", "src-address-list", "in-interface",
         "in-interface-list", "protocol", "src-port", "connection-nat-state"))


def fw_findings(services, rules):
    """Exposure findings from /ip/service + /ip/firewall/filter. Pure (testable). High = management reachable from anywhere."""
    out = []
    for s in services or []:
        name = s.get("name")
        if s.get("disabled") == "true" or name not in MGMT_SVC:
            continue
        if not (s.get("address") or "").strip():   # no source allow-list = reachable from any address (subject to the firewall)
            label, sev = MGMT_SVC[name]
            out.append({"severity": sev, "kind": "service", "item": name, "port": s.get("port") or "",
                        "text": f"{label} has no source restriction on /ip service (reachable from any address)"})
    inp = [r for r in (rules or []) if r.get("chain") == "input" and r.get("disabled") != "true"]
    if not inp:
        out.append({"severity": "medium", "kind": "input", "item": "input", "text": "No input firewall rules - the router accepts all traffic addressed to itself"})
    elif not any(_is_catchall_drop(r) for r in inp):
        out.append({"severity": "high", "kind": "input", "item": "input", "text": "The input chain has no catch-all drop - traffic to the router is accepted by default"})
    return out


_RADIO_RE = re.compile(r"^(wlan|wifi|w60g|wireless|wifiwave2)", re.I)


def is_radio_iface(i):
    t, n = (i.get("type") or ""), (i.get("name") or "")
    return bool(_RADIO_RE.match(t) or "60g" in t.lower() or _RADIO_RE.match(n))


def wifi_summary_of(w):
    """Compact per-router wireless summary (radios + client counts) for the fleet WiFi page, from a wireless() read."""
    peers = w.get("peers") or []
    out, total, weak = [], 0, 0
    for r in (w.get("radios") or []):
        n = r.get("name")
        clients = [p for p in peers if p.get("interface") == n and not p.get("is_ap")]
        wk = sum(1 for p in clients if isinstance(p.get("signal"), (int, float)) and p["signal"] <= -75)
        total += len(clients); weak += wk
        out.append({"name": n, "ssid": r.get("ssid") or "", "band": r.get("band") or "", "mode": r.get("mode") or "",
                    "channel": str(r.get("channel") or r.get("frequency") or ""), "clients": len(clients), "weak": wk,
                    "disabled": bool(r.get("disabled")), "running": bool(r.get("running"))})
    return {"radios": out, "clients": total, "weak": weak}


def _days_until(s):
    """Days from now until a RouterOS date string ("2027-01-15 12:00:00" or "jan/15/2027 12:00:00"); None if unparsable."""
    s = str(s or "").strip()
    if not s:
        return None
    import datetime
    for raw in (s, s.title()):   # .title() handles the lowercase CLI month form (jan -> Jan)
        for fmt in ("%Y-%m-%d %H:%M:%S", "%b/%d/%Y %H:%M:%S", "%Y-%m-%d", "%b/%d/%Y"):
            try:
                return int((datetime.datetime.strptime(raw, fmt) - datetime.datetime.now()).total_seconds() // 86400)
            except ValueError:
                continue
    return None


def _dur_s(t):
    """RouterOS duration ("1m3s", "2h5m", "00:01:03") -> seconds; None when empty (never)."""
    t = str(t or "").strip()
    if not t:
        return None
    if ":" in t:
        parts = [float(x) for x in t.split(":")]
        return int(sum(v * 60 ** i for i, v in enumerate(reversed(parts))))
    unit = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    total = sum(float(n) * unit[u] for n, u in re.findall(r"(\d+(?:\.\d+)?)(ms|[wdhms])", t) if u != "ms")
    return int(total)


def _split_id(raw):
    """A RouterOS IKE identity ('address:1.2.3.4', 'fqdn:vpn.example.com', '' for auto) -> (type, value) for the wizard.
    Bare values (no 'type:' prefix) are treated as auto, since the type can't be told apart reliably."""
    s = str(raw or "").strip()
    if not s:
        return "auto", ""
    kind, _, val = s.partition(":")
    kind = kind.strip().lower()
    if kind in ("address", "fqdn", "user-fqdn", "key-id") and val.strip():
        return kind, val.strip()
    return "auto", ""


def _lifetime(raw):
    """A RouterOS lifetime ('1d', '08:00:00', '1d00:00:00') -> a wizard-friendly time string (e.g. '1d', '8h'); '' if none."""
    secs = _dur_s(raw)
    if not secs:
        return ""
    for unit, n in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60)):
        if secs % n == 0:
            return f"{secs // n}{unit}"
    return f"{secs}s"


def _int(v):
    """'-62dBm@6Mbps' / '-62@HT20-7' / '85' / '85%' -> the leading whole number (None if there isn't one)."""
    m = re.match(r"\s*(-?\d+)", str(v or ""))
    return int(m.group(1)) if m else None


def _pair(v):
    """'1234,5678' -> (1234, 5678): the registration tables' bytes (sent to the peer, received from it)."""
    a = str(v or "").split(",")
    try:
        return int(a[0]), int(a[1])
    except (IndexError, ValueError):
        return None, None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _duration_ms(t: str):
    """RouterOS ping times: '12ms', '12ms345us', '1s23ms', '850us'."""
    if not t:
        return None
    ms = 0.0
    for n, u in __import__("re").findall(r"(\d+(?:\.\d+)?)(ms|us|s)", t):
        ms += float(n) * {"s": 1000, "ms": 1, "us": 0.001}[u]
    return ms if ms else None


_DEMO_STATIC: dict = {}    # demo only: device id -> set of lease ids a tech turned static (so the change sticks)
_DEMO_COMMENTS: dict = {}  # demo only: device id -> {lease id: comment} a tech typed


def _interval_ms(t):
    """A time difference from a RouterOS script: '00:00:00.012345678', '1d02:03:04.5' or '12ms345us'."""
    m = __import__("re").fullmatch(r"\s*(?:(\d+)w)?(?:(\d+)d)?(\d+):(\d+):(\d+(?:\.\d+)?)\s*", str(t or ""))
    if m:
        w, d, h, mi, s = (float(x or 0) for x in m.groups())
        return round((((w * 7 + d) * 24 + h) * 60 + mi) * 60000 + s * 1000, 2)
    return _duration_ms(str(t or ""))


def _trace_ms(v):
    """A traceroute time: "12.3" (ms), "12.3ms" or "timeout"."""
    s = str(v or "").strip()
    if not s or s == "timeout":
        return None
    try:
        return float(s)
    except ValueError:
        return _duration_ms(s)


class SimRouter:
    """A pretend router: stable identity per device, drifting CPU/traffic, and ~5% of devices offline at any time."""
    MODELS = [("RB5009UG+S+", "rb5009"), ("hAP ax3", "hap-ax3"), ("CCR2004-16G-2S+", "ccr2004"), ("hEX S", "hex-s"), ("CHR", "chr")]

    def reachable(self):
        return True

    def routing(self, bgp_prefixes=0):
        ospf = self.id % 3 == 1
        return {"ospf_instances": [{"name": "default-v2", "version": "2", "router-id": f"10.255.0.{self.id}", "disabled": "false"}] if ospf else [],
                "ospf_areas": [{"name": "backbone", "area-id": "0.0.0.0", "instance": "default-v2", "type": "default", "disabled": "false"}] if ospf else [],
                "ospf_neighbors": [{"instance": "default-v2", "area": "backbone", "address": "10.30.0.2", "router-id": "10.255.0.9", "state": "Full",
                                    "adjacency": "2d4h", "state-changes": "6", "interface": "ether3"}] if ospf else [],
                "rip_instances": [], "rip_neighbors": [],
                "routes": {"active": 14 + self.id, "by_kind": {"connect": 4, "static": 2, **({"bgp": 7} if self.id % 2 == 0 else {}), **({"ospf": 3} if ospf else {})},
                           "defaults": [{"gateway": "203.0.113.1", "distance": "1", "kind": "static", "table": "main"}]}}

    def ospf_neighbors(self):
        """Routers 1, 4, 7 ... have a fixed neighbor (on router 4 a second one comes and goes), plus whatever the OSPF wizard joined."""
        inst = [x["name"] for x in self._rt().get("/routing/ospf/instance", []) if x.get("disabled") != "true"]
        out = [{**n, "interface": n.get("interface") or "ether3"} for n in self._rt_neighbors()]
        if "default-v2" in inst:
            out += self.routing()["ospf_neighbors"]
            if self.id == 4 and not int(time.time() // 300) % 2:
                out.append({"instance": "default-v2", "area": "backbone", "address": "10.30.0.3", "router-id": "10.255.0.8", "state": "Full",
                            "adjacency": "4m", "state-changes": "31", "interface": "ether3"})
        return inst, out

    def bgp_sessions(self):
        out = []
        if self.id % 2 == 0:
            core_up = not (self.id == 4 and int(time.time() // 300) % 2)
            out = [{"name": "isp-a-1", "remote.address": "203.0.113.1", "remote.as": "64500", "established": "true", "uptime": "3d2h", "prefix-count": "1"}]
            if core_up:
                out.append({"name": "core-1", "remote.address": "10.10.7.100", "remote.as": "65001", "established": "true", "uptime": "41m", "prefix-count": "12"})
        out += self._rt_sessions()
        for tag, b in (self._sim().get("wgb") or {}).items():   # WireGuard Builder tunnels using BGP
            bg = (b.get("cfg") or {}).get("bgp")
            if bg:
                out.append({"name": b["iface"], "remote.address": bg["peer_addr"], "remote.as": str(bg["remote_as"]),
                            "established": "true", "uptime": "5m", "prefix-count": str(len(bg.get("networks") or []))})
        return out

    def https_setup(self, tm_ip):
        time.sleep(0.5)
        port = 8443 if self.id % 3 == 0 else 443   # some simulated routers have SSTP on 443
        self.post("/ip/service/set", {"numbers": "www-ssl", "disabled": "no", "port": str(port), "certificate": HTTPS_CERT,
                                      "address": ",".join(list(PRIVATE) + [f"{tm_ip}/32"])})
        return {"port": port, "cert": HTTPS_CERT, "created_cert": True, "prev": {"id": "*sim"}, "allowed": "", "changed": {}}

    def https_test(self, port):
        return hashlib.sha256(f"sim-cert-{self.id}".encode()).hexdigest()

    def https_revert(self, info):
        self.post("/ip/service/set", {"numbers": "www-ssl", "disabled": "yes", "port": "443", "certificate": "none", "address": ""})

    # DNS Checker: made-up answer times and sites for the public resolvers (example.net names with city codes), the ISP's
    # resolver on a documentation address, and one public server that doesn't answer
    SIM_DNS = {"1.1.1.1": (7, "anycast.mci1.example.net"), "8.8.8.8": (13, "edge.dfw2.example.net"), "9.9.9.9": (18, "res1.ord1.example.net"),
               "208.67.222.222": (21, "res.den1.example.net"), "94.140.14.14": (34, "dns.atl1.example.net"), "76.76.2.0": (16, "edge.dfw1.example.net"),
               "185.228.168.9": (45, "dns.ord2.example.net"), "74.82.42.42": (24, "ns.ord3.example.net"), "8.26.56.26": (29, "dns.atl2.example.net"),
               "203.0.113.53": (38, ""), "64.6.64.6": (None, "ns.ord4.example.net")}

    def dns_config(self):
        if self.id % 2:
            return {"servers": ["8.8.8.8"], "dynamic": [], "doh": "", "allow_remote": True}
        return {"servers": [], "dynamic": ["203.0.113.53"], "doh": "", "allow_remote": True}

    def dns_time(self, server, names):
        time.sleep(0.3)
        base = self.SIM_DNS.get(server, (20 + sum(map(ord, server)) % 50, ""))[0]
        r = random.Random()
        return [None if base is None else round(base * (1 + r.random() * 0.25) + (r.random() * 30 if r.random() < 0.1 else 0), 1) for _ in names]

    def ip_scan(self, cidr, seconds=10):
        """Simulated /tool/ip-scan: the hosts in the router's ARP table that fall in the range, plus two quiet ones a
        scan turns up (static devices that never took a DHCP lease), each with a reverse-DNS name."""
        time.sleep(min(2, seconds / 10))
        net = ipaddress.ip_network(cidr, strict=False)
        topo = self.topology()
        names = {l["address"]: l.get("host") for l in topo["leases"]}
        out = [{"address": a["address"], "mac": a["mac-address"],
                "dns": (names.get(a["address"]) or "host-" + a["address"].rsplit(".", 1)[1]).lower() + ".corp.lan"}
               for a in topo["arp"] if ipaddress.ip_address(a["address"]) in net]
        if out:   # only a network this router is on has the quiet extras
            base = out[0]["address"].rsplit(".", 1)[0]
            r = random.Random(self.id * 71)
            out += [{"address": f"{base}.{200 + k}", "mac": "00:1B:A9:%02X:%02X:%02X" % (r.randint(0, 255), r.randint(0, 255), k),
                     "dns": name} for k, name in enumerate(("printer-lobby.corp.lan", "badge-reader.corp.lan"))]
        return out

    def ping_check(self, target, src=None, count=3):
        time.sleep(0.2)
        if target in self.SIM_DNS:
            base = self.SIM_DNS[target][0]
            return {"sent": count, "received": count if base else 0, "avg": round(base * 0.85, 1) if base else None}
        if target.endswith(".99") or (target == "192.168.100.5" and self.id == 3):
            return {"sent": count, "received": 0, "avg": None}
        r = random.Random(int(time.time() // 60) * 11 + self.id + len(target))
        return {"sent": count, "received": count, "avg": round(4 + self.id + r.random() * 3, 1)}

    def ping(self, target="1.1.1.1", count=3):
        r = random.Random(int(time.time() // 60) * 7 + self.id)
        base = 8 + self.id % 30
        spike = 60 if r.random() < 0.04 else 0
        return round(base + r.gauss(0, 2) + spike, 1), (33.3 if r.random() < 0.03 else 0.0)

    def certs(self):
        import datetime
        now = datetime.datetime.now()
        mk = lambda name, cn, days, key=True, ca=False: {
            "name": name, "cn": cn, "invalid_after": (now + datetime.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"),
            "days": days, "expired": days < 0, "ca": ca, "key": key}
        out = [mk("webfig", f"router-{self.id}.lan", 160 + (self.id * 37) % 420)]
        if self.id % 4 == 1:
            out.append(mk("sstp-server", f"vpn-{self.id}.example.com", 9))    # expiring soon
        if self.id % 5 == 0:
            out.append(mk("hotspot", f"guest-{self.id}.example.com", -4))     # already expired
        out.append(mk("local-ca", "TikManager-Local-CA", 1200, ca=True))
        out.sort(key=lambda x: x["days"])
        return out

    def queues(self):
        if self.id % 2 == 1:   # about half the demo routers shape traffic
            return []
        r = random.Random(self.id * 29 + int(time.time() // 60))
        return [{"name": "guest-wifi", "target": "10.20.30.0/24", "up_limit": "10M", "down_limit": "20M",
                 "up_rate": f"{r.randint(1, 8)}M", "down_rate": f"{r.randint(2, 18)}M", "disabled": False, "comment": "Guest network cap"},
                {"name": f"client-{self.id}", "target": f"192.168.{self.id}.50", "up_limit": "5M", "down_limit": "50M",
                 "up_rate": f"{r.randint(0, 4)}M", "down_rate": f"{r.randint(5, 45)}M", "disabled": False, "comment": ""}]

    def wifi_summary(self):
        return wifi_summary_of(self.wireless())

    def hotspot(self):
        if self.id % 4 != 1:
            return {"servers": [], "active": [], "active_count": 0, "userman_users": None}
        rr = random.Random(self.id * 17 + int(time.time() // 120))
        n = rr.randint(4, 26)
        active = [{"user": f"guest{i + 1}", "address": f"10.5.50.{10 + i}", "mac": f"AA:BB:CC:00:{self.id:02X}:{i:02X}",
                   "uptime": f"{rr.randint(1, 120)}m", "in": rr.randint(1_000_000, 90_000_000), "out": rr.randint(100_000, 9_000_000)}
                  for i in range(min(n, 8))]
        return {"servers": [{"name": "hs-guest", "interface": "bridge-guest", "disabled": False, "profile": "default"}],
                "active": active, "active_count": n, "userman_users": 14 if self.id % 3 == 0 else None}

    def cloud_dns(self):
        bth = self.id % 3 == 0
        on = self._sim().get("cloud", self.id % 2 == 1)   # some simulated routers start with Cloud DNS off, so the "Turn on" flow is demoable
        return {"ddns_enabled": on, "dns_name": f"{self._sim().get('serial', 'ABCD')[:8].lower()}{self.id}.sn.mynetname.net" if on else "",
                "public_address": f"203.0.113.{(self.id % 20) + 2}" if on else "", "status": "updated" if on else "",
                "bth_users": [{"name": "field-tech", "lan": True}] if bth else [],
                "dns_servers": "1.1.1.1,8.8.8.8", "dns_dynamic": "9.9.9.9", "allow_remote": self.id % 4 == 2, "cache_used": f"{40 + self.id * 3} KiB"}

    def vrrp(self):
        if self.id % 3 == 2:   # only some demo routers are in a VRRP (HA) pair
            return []
        master = self.id % 3 == 0
        invalid = self.id % 7 == 3   # one demo router's VRRP is invalid (for the alert)
        return [{"name": "vrrp-gw", "interface": "bridge-lan", "vrid": "50", "priority": 200 if master else 100,
                 "master": master and not invalid, "backup": not master and not invalid, "invalid": invalid,
                 "running": not invalid, "disabled": False, "version": "3"}]

    def fw_exposure(self):
        out = []
        if self.id % 3 == 1:   # some demo routers left a management service open
            out.append({"severity": "high", "kind": "service", "item": "winbox", "port": "8291",
                        "text": "Winbox has no source restriction on /ip service (reachable from any address)"})
        if self.id % 4 == 2:
            out.append({"severity": "high", "kind": "input", "item": "input",
                        "text": "The input chain has no catch-all drop - traffic to the router is accepted by default"})
        if self.id % 5 == 0:
            out.append({"severity": "medium", "kind": "service", "item": "www", "port": "80",
                        "text": "WebFig (HTTP) has no source restriction on /ip service (reachable from any address)"})
        return out

    def containers(self):
        if self.id % 5 != 2 and self.id % 4 != 1:   # only a couple of demo routers run containers
            return []
        imgs = [("adguardhome", "adguard/adguardhome:latest", "running"), ("pihole", "pihole/pihole:latest", "running"),
                ("netshoot", "nicolaka/netshoot:latest", "stopped")]
        p = imgs[self.id % 3]
        return [{"name": p[0], "image": p[1], "status": p[2], "interface": "veth1", "root_dir": f"usb1/{p[0]}", "logging": True}]

    def lte(self):
        which = self.id % 4   # 0: not cellular, 1: strong, 2: fair, 3: weak - so a demo fleet has a mix (and a weak one to alert on)
        if which == 0:
            return []
        r = random.Random(self.id * 13 + int(time.time() // 300))
        rsrp = {1: -74, 2: -96, 3: -116}[which] + r.randint(-3, 3)
        reg = "registered" if rsrp > -114 else "searching"
        return [{"name": "lte1", "running": reg == "registered", "disabled": False,
                 "operator": ["Verizon", "AT&T", "T-Mobile"][self.id % 3], "tech": "LTE" if rsrp > -115 else "3G (fallback)",
                 "band": ["B13 (700)", "B2 (1900)", "B66 (AWS-3)"][self.id % 3],
                 "rsrp": rsrp, "rsrq": round(-8 - (rsrp + 90) / -9, 1), "sinr": round(max(-6, 20 + (rsrp + 90) / 3), 1),
                 "rssi": rsrp + 20, "registration": reg, "session_uptime": f"{2 + self.id}h{r.randint(0, 59)}m", "pin": "ok"}]

    def export(self, sensitive=False) -> str:
        """A plausible export that changes now and then (a new firewall rule or DHCP lease every few days)."""
        day = int(time.time() // 86400)
        changes = random.Random(self.id * 31 + day // 3).randint(0, 3)
        lines = [f"# {time.strftime('%Y-%m-%d %H:%M:%S')} by RouterOS 7.19.4", f"# software id = {self.id:04X}-SIM", "#",
                 f"/system identity set name={self.name}", "/interface bridge add name=bridge comment=LAN",
                 "/interface vlan add interface=bridge name=vlan20-guest vlan-id=20",
                 "/ip pool add name=dhcp ranges=192.168.88.10-192.168.88.254",
                 "/ip address add address=192.168.88.1/24 interface=bridge network=192.168.88.0",
                 "/ip dhcp-client add interface=ether1", "/ip firewall filter",
                 "add action=accept chain=input connection-state=established,related",
                 "add action=accept chain=input in-interface=tikmanager src-address=10.77.0.1 comment=TikManager",
                 "add action=drop chain=input in-interface-list=WAN"]
        for k in range(changes):
            lines.insert(-1, f"add action=accept chain=forward dst-port={8000 + k + day % 50} protocol=tcp comment=\"port forward {k + 1}\"")
        lines += ["/ip dns set servers=1.1.1.1,9.9.9.9", "/system clock set time-zone-name=America/Chicago",
                  "/system ntp client set enabled=yes", "/system ntp client servers add address=pool.ntp.org"]
        if sensitive:
            lines.append('/user add name=tikmanager group=tikmanager password="(hidden in dev)"')
        return "\n".join(lines) + "\n"

    def __init__(self, device_id, name="router"):
        self.id = device_id
        self.r = random.Random(device_id)
        self.name = name   # a simulated router reports its stored identity back
        self.model, self.board = self.r.choice(self.MODELS)

    # simulated upgrades: state shared by every SimRouter instance (the poller makes a new one per poll)
    SIM = {}
    LATEST = {"stable": "7.20.2", "long-term": "7.16.2"}

    # --- simulated firewall (a typical MikroTik default set + TikManager's rule), kept per device while the server runs ---
    def _fw(self):
        st = self._sim()
        if "fw" not in st:
            lan = self.networks()[0]["network"]
            filt = [
                {"chain": "input", "action": "accept", "connection-state": "established,related,untracked", "comment": "defconf: accept established,related,untracked"},
                {"chain": "input", "action": "accept", "in-interface": "tikmanager", "src-address": "10.77.0.1", "comment": "TikManager"},
                {"chain": "input", "action": "drop", "connection-state": "invalid", "comment": "defconf: drop invalid"},
                {"chain": "input", "action": "accept", "protocol": "icmp", "comment": "defconf: accept ICMP"},
                {"chain": "input", "action": "accept", "protocol": "tcp", "dst-port": "8291", "src-address-list": "trusted-admins", "comment": "Winbox from admins"},
                {"chain": "input", "action": "drop", "in-interface-list": "!LAN", "comment": "defconf: drop all not coming from LAN"},
                {"chain": "forward", "action": "fasttrack-connection", "connection-state": "established,related", "hw-offload": "true", "comment": "defconf: fasttrack"},
                {"chain": "forward", "action": "accept", "connection-state": "established,related,untracked", "comment": "defconf: accept established,related, untracked"},
                {"chain": "forward", "action": "drop", "connection-state": "invalid", "comment": "defconf: drop invalid"},
                {"chain": "forward", "action": "drop", "connection-state": "new", "connection-nat-state": "!dstnat", "in-interface-list": "WAN",
                 "comment": "defconf: drop all from WAN not DSTNATed"},
                {"chain": "forward", "action": "drop", "src-address": lan, "dst-address": "10.0.0.0/8", "disabled": "true", "comment": "Block LAN to 10/8 (off)"},
            ]
            nat = [
                {"chain": "srcnat", "action": "masquerade", "out-interface-list": "WAN", "ipsec-policy": "out,none", "comment": "defconf: masquerade"},
                {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "3389", "in-interface-list": "WAN",
                 "to-addresses": lan.rsplit(".", 1)[0] + ".20", "to-ports": "3389", "comment": "RDP to server"},
            ]
            alist = [
                {"list": "trusted-admins", "address": "198.51.100.10", "comment": "Office static IP", "creation-time": "2026-09-14 10:02:11"},
                {"list": "trusted-admins", "address": "203.0.113.0/28", "comment": "Datacenter", "creation-time": "2026-09-14 10:03:40"},
                {"list": "office-ips", "address": "203.0.113.0/28", "creation-time": "2026-08-01 08:00:00"},
                {"list": "blocklist", "address": "192.0.2.66", "dynamic": "true", "timeout": "1d03:12:44", "creation-time": "2026-10-08 06:47:16"},
                {"list": "blocklist", "address": "192.0.2.201", "dynamic": "true", "timeout": "13:40:02", "creation-time": "2026-10-09 01:19:58"},
                {"list": "blocklist", "address": "spam.example.net", "comment": "Known spammer", "creation-time": "2026-07-20 12:00:00"},
            ]
            r = random.Random(self.id)
            st["fw"] = {}
            st["fw_next"] = 1
            for sec, rules in (("filter", filt), ("nat", nat)):
                st["fw"][sec] = []
                for x in rules:
                    st["fw"][sec].append({".id": f"*{st['fw_next']:X}", "disabled": "false", "dynamic": "false", "invalid": "false",
                                          "bytes": str(r.randint(0, 9 * 10 ** 9)), "packets": str(r.randint(0, 9 * 10 ** 6)), **x})
                    st["fw_next"] += 1
            st["fw"]["address-list"] = []
            for x in alist:
                st["fw"]["address-list"].append({".id": f"*{st['fw_next']:X}", "disabled": "false", "dynamic": "false", **x})
                st["fw_next"] += 1
            st["sched"], st["undo"] = {}, {}
        st["fw"].setdefault("raw", [])
        return st

    def fw_rules(self, section):
        self._fw_expire()
        return [dict(x) for x in self._fw()["fw"][section]]

    def al_entries(self, name):
        return [dict(x) for x in self._fw()["fw"]["address-list"] if x.get("list") == name]

    def al_find(self, name, address):
        return [x for x in self.al_entries(name) if x.get("address") == address]

    def fw_options(self):
        return {"interfaces": ["bridge", "ether1", "ether2", "ether3", "ether4", "ether5", "tikmanager", "wlan1"], "interface_lists": ["LAN", "WAN"]}

    def al_counts(self):
        counts = {}
        for x in self._fw()["fw"]["address-list"]:
            counts[x["list"]] = counts.get(x["list"], 0) + 1
        return counts

    SIM_SECTIONS = {"/ip firewall filter": "filter", "/ip firewall nat": "nat", "/ip firewall raw": "raw", "/ip firewall address-list": "address-list"}
    _SIM_SKIP = {".id", "dynamic", "invalid", "bytes", "packets", "creation-time", "timeout"}

    def _sim_section(self, menu):
        """(entries as dicts, from the simulated firewall) or None for menus only in the fake export."""
        sec = self.SIM_SECTIONS.get(menu)
        return self._fw()["fw"].setdefault(sec, []) if sec else None

    def section_export(self, menu):
        from restore import parse
        rows = self._sim_section(menu)
        if rows is None:
            return "\n".join(f"{menu} add {a}" for a in parse(self.export()).get(menu, []))
        q = lambda v: v if re.fullmatch(r"[\w./:,!*-]+", v) else '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return "\n".join(f"{menu} add " + " ".join(f"{k}={q(str(v))}" for k, v in x.items() if k not in self._SIM_SKIP and v not in ("", None))
                         for x in rows if x.get("dynamic") != "true")

    def section_count(self, menu, mine="TikManager"):
        from restore import parse
        rows = self._sim_section(menu)
        if rows is None:
            return sum(1 for a in parse(self.export()).get(menu, []) if mine not in a)
        return sum(1 for x in rows if x.get("dynamic") != "true" and mine not in str(x.get("comment") or ""))

    def _sim_restore(self, body):
        """A restore.py script: swap the simulated sections the way the router would (dev mode shows the change)."""
        from restore import parse
        refused = 0
        for menu, adds in parse("\n".join(l.split("{ ", 1)[1].rsplit(" }", 2)[0] if l.startswith(":do { /") else l
                                          for l in body.splitlines())).items():
            rows = self._sim_section(menu)
            if rows is None:
                continue
            rows[:] = [x for x in rows if x.get("dynamic") == "true" or "TikManager" in str(x.get("comment") or "")]
            for a in adds:
                props = {k: (v[1:-1].replace('\\"', '"').replace("\\\\", "\\") if v.startswith('"') else v)
                         for k, v in re.findall(r'([\w-]+)=("(?:[^"\\]|\\.)*"|\S+)', a)}
                try:
                    self.fw_add(self.SIM_SECTIONS[menu], props)
                except RouterError:
                    refused += 1
        return f"refused={refused}"

    def _fw_find(self, section, rid):
        rules = self._fw()["fw"][section]
        i = next((k for k, x in enumerate(rules) if x[".id"] == rid), None)
        if i is None:
            raise RouterError(f"HTTP 404: no such item ({rid})")
        return rules, i

    def fw_add(self, section, props, before=None):
        st = self._fw()
        if section == "address-list":
            if any(x["list"] == props.get("list") and x["address"] == props.get("address") for x in st["fw"][section]):
                raise RouterError("HTTP 400: failure: already have such entry")
            rule = {".id": f"*{st['fw_next']:X}", "disabled": "false", "dynamic": "false", "creation-time": time.strftime("%Y-%m-%d %H:%M:%S"), **props}
        else:
            rule = {".id": f"*{st['fw_next']:X}", "disabled": "false", "dynamic": "false", "invalid": "false", "bytes": "0", "packets": "0", **props}
        st["fw_next"] += 1
        rules = st["fw"][section]
        if before:
            rules.insert(self._fw_find(section, before)[1], rule)
        else:
            rules.append(rule)
        return dict(rule)

    def fw_set(self, section, rid, props):
        rules, i = self._fw_find(section, rid)
        rules[i].update(props)

    def fw_unset(self, section, rid, names):
        rules, i = self._fw_find(section, rid)
        for n in names:
            rules[i].pop(n, None)

    def fw_remove(self, section, rid):
        rules, i = self._fw_find(section, rid)
        rules.pop(i)

    def fw_move(self, section, rid, before=None):
        rules, i = self._fw_find(section, rid)
        rule = rules.pop(i)
        if before:
            rules.insert(self._fw_find(section, before)[1], rule)
        else:
            rules.append(rule)

    def undo_arm(self, name, script=None, delay="5m", what="firewall"):
        st = self._fw()
        if script is not None and name not in st["undo"]:   # the state before the test's first change
            st["undo"][name] = copy.deepcopy({"fw": st["fw"], "sw": self._sim().get("sw"), "rt": self._sim().get("rt")})
        st["sched"][name] = time.time() + int(delay.rstrip("m")) * 60

    def undo_run(self, name):
        st = self._fw()
        if name in st["undo"]:
            saved = copy.deepcopy(st["undo"][name])
            st["fw"] = saved["fw"]
            if saved.get("sw") is not None:
                self._sim()["sw"] = saved["sw"]
            if saved.get("rt") is not None:
                self._sim()["rt"] = saved["rt"]
        self.undo_cancel(name)

    def undo_cancel(self, name):
        st = self._fw()
        st["sched"].pop(name, None)
        st["undo"].pop(name, None)

    def undo_armed(self, name):
        self._fw_expire()
        return name in self._fw()["sched"]

    def _fw_expire(self):
        st = self._fw()
        for name, at in list(st["sched"].items()):
            if at <= time.time():
                self.undo_run(name)

    def alive(self):
        # a rule that drops the controller's own traffic cuts the simulated router off too
        for x in self._fw()["fw"]["filter"]:
            if x.get("disabled") == "true" or x.get("chain") != "input" or x.get("action") not in ("drop", "reject"):
                continue
            if x.get("comment") == "TikManager":
                continue
            if x.get("in-interface") == "tikmanager" or x.get("src-address", "").startswith("10.77.") or not any(
                    k in x for k in ("src-address", "in-interface", "in-interface-list", "connection-state", "protocol", "dst-port", "src-address-list")):
                if not self._fw_accepts_first(x):
                    raise RouterError("Unreachable over the tunnel: timed out")
        return True

    def _fw_accepts_first(self, rule):
        """True if TikManager's accept rule comes before `rule` (so the controller is still let in)."""
        rules = self._fw()["fw"]["filter"]
        tm = next((k for k, x in enumerate(rules) if x.get("comment") == "TikManager" and x.get("disabled") != "true"), None)
        return tm is not None and tm < rules.index(rule)

    def post(self, path, body):
        time.sleep(0.3)
        if path == "/ip/ssh/set" and body.get("strong-crypto") == "yes" and "ciphers" not in body and self.id % 2:   # like real routers allowing null
            raise RouterError('HTTP 400: {"detail":"failure: strong-crypto and none cipher can\'t be used at the same time","error":400}')
        self._sim().setdefault("set", {})[path + (f"#{body['numbers']}" if body.get("numbers") else "")] = body
        return []

    def _sim(self):
        st = SimRouter.SIM.setdefault(self.id, {"channel": "stable"})
        st.setdefault("pub", base64.b64encode(hashlib.sha256(f"sim-wg-{self.id}".encode()).digest()).decode())
        return st

    def check_updates(self, channel=None):
        st = self._sim()
        if channel:
            st["channel"] = channel
        installed = self.status()["version"].split(" ")[0]
        latest = self.LATEST[st["channel"]]
        return {"channel": st["channel"], "installed": installed, "latest": latest,
                "status": "New version is available" if latest != installed else "System is already up to date"}

    def download_update(self):
        time.sleep(3)
        self._sim()["staged"] = self.LATEST[self._sim()["channel"]]
        return "Downloaded, please reboot router to upgrade it"

    def install_update(self):
        # native download & install: stage the new version and reboot to apply it, in one step
        self._sim()["staged"] = self.LATEST[self._sim()["channel"]]
        self.reboot()
        return "Downloaded, please reboot router to upgrade it"

    def routerboard_upgrade(self):
        self._sim()["fw_staged"] = self.status()["version"].split(" ")[0]

    def reboot(self):
        st = self._sim()
        st["down_until"] = time.time() + 40
        if st.pop("staged", None):
            st["version"] = f"{self.LATEST[st['channel']]} ({st['channel']})"
        if st.get("fw_staged"):
            st["rb_fw"] = st.pop("fw_staged")   # RouterBOARD firmware - not "fw", which is the simulated firewall

    def poe_cycle(self, port, duration="5s"):
        time.sleep(0.3)
        return True

    def vpn_inventory(self):
        """A plausible mix: IPsec to another simulated router, a WireGuard road-warrior server, an L2TP client, a PPTP server."""
        other = f"203.0.113.{(self.id % 5) + 3}"
        inv = {m: [] for m in RouterOS.INVENTORY}
        if self.id % 2:
            inv["/ip/ipsec/peer"] = [{"name": "to-branch", "address": f"{other}/32", "exchange-mode": "ike2", "disabled": "false"}]
            inv["/ip/ipsec/active-peers"] = [{"remote-address": other, "state": "established", "uptime": "3d4h", "rx-bytes": "81234567",
                                             "tx-bytes": "71234567", "ph2-total": "1"}] if self.id % 3 else []
            inv["/ip/ipsec/policy"] = [{"src-address": f"192.168.{self.id * 10}.0/24", "dst-address": "192.168.99.0/24", "peer": "to-branch",
                                        "ph2-state": "established" if self.id % 3 else "no-phase2", "active": "true", "tunnel": "true", "disabled": "false"}]
        if self.id % 3 == 1:
            inv["/interface/wireguard"] = [{"name": "wg-remote", "listen-port": "51821", "running": "true", "disabled": "false", "comment": "Staff laptops"}]
            inv["/interface/wireguard/peers"] = [{"interface": "wg-remote", "allowed-address": f"10.66.0.{k}/32", "last-handshake": f"{k * 40}s" if k < 3 else "",
                                                  "rx": str(k * 10 ** 7), "tx": str(k * 3 * 10 ** 7), "comment": n, "disabled": "false",
                                                  "current-endpoint-address": f"172.58.{k}.9" if k < 3 else ""}
                                                 for k, n in ((1, "Staff laptop"), (2, "Front desk"), (3, "Old phone"))]
        if self.id % 4 == 2:
            inv["/interface/l2tp-client"] = [{"name": "l2tp-hq", "connect-to": other, "running": "false", "disabled": "false", "use-ipsec": "yes"}]
        if self.id == 1:
            inv["/interface/pptp-server/server"] = [{"enabled": "true"}]
            inv["/ppp/active"] = [{"name": "vendor", "service": "pptp", "caller-id": "73.12.4.8", "address": "10.9.9.2", "uptime": "2h"}]
        # dashboard settings: mostly MikroTik defaults, with a few common mistakes on some routers
        inv["/ip/service"] = [{"name": n, "port": str(p), "disabled": "true" if n in ("telnet", "ftp", "api", "api-ssl") and self.id % 3 else "false", "address": ""}
                              for n, p in (("telnet", 23), ("ftp", 21), ("www", 80), ("ssh", 22), ("winbox", 8291), ("api", 8728), ("api-ssl", 8729))] + \
            [{"name": "www-ssl", "port": "443", "disabled": "true", "address": "", "certificate": "none"},
             {"name": "www-ssl", "port": "8443", "disabled": "false", "dynamic": "true", "connection": "true"}]
        inv["/ip/firewall/filter"] = [{"chain": "input", "action": "accept", "connection-state": "established,related,untracked"},
                                      {"chain": "input", "action": "accept", "protocol": "tcp", "dst-port": "8291"} if self.id % 4 == 3 else
                                      {"chain": "input", "action": "accept", "protocol": "icmp"}] + \
                                     ([] if self.id == 2 else [{"chain": "input", "action": "drop", "in-interface-list": "!LAN"}])
        inv["/ip/dns"] = [{"allow-remote-requests": "true"}]
        inv["/ip/upnp"] = [{"enabled": "true" if self.id % 5 == 0 else "false"}]
        inv["/ip/socks"] = [{"enabled": "false"}]
        inv["/ip/proxy"] = [{"enabled": "false"}]
        inv["/tool/bandwidth-server"] = [{"enabled": "true"}]
        inv["/tool/mac-server"] = [{"allowed-interface-list": "all" if self.id % 2 else "LAN"}]
        inv["/ip/neighbor/discovery-settings"] = [{"discover-interface-list": "!dynamic" if self.id % 3 else "LAN", "protocol": "cdp,lldp,mndp"}]
        inv["/ip/ssh"] = [{"strong-crypto": "no" if self.id % 3 == 2 else "yes"}]
        inv["/system/ntp/client"] = [{"enabled": "true" if self.id % 4 else "false"}]
        inv["/user"] = [{"name": "admin" if self.id % 2 else "netadmin", "group": "full", "disabled": "false"}]
        inv["/ip/firewall/filter"] += [{"chain": "forward", "action": "accept", "connection-state": "established,related"}] + \
            ([{"chain": "forward", "action": "drop", "connection-nat-state": "!dstnat", "in-interface-list": "WAN"}] if self.id % 3 else [])
        inv["/system/logging/action"] = [{"name": "memory", "target": "memory"}, {"name": "tikmanager", "target": "remote", "remote": "10.77.0.1"}]
        inv["/system/logging"] = [{"topics": "info", "action": "memory"}, {"topics": "info", "action": "tikmanager"}, {"topics": "warning", "action": "tikmanager"}]
        inv["/user/aaa"] = [{"use-radius": "true" if self.id % 4 == 0 else "false"}]
        inv["/radius"] = [{"service": "login", "address": "192.168.88.10", "disabled": "false"}] if self.id % 4 == 0 else []
        inv["/snmp"] = [{"enabled": "true" if self.id % 3 == 1 else "false"}]
        inv["/snmp/community"] = [{"security": "none", "disabled": "false"}]
        inv["/system/note"] = [{"show-at-login": "true" if self.id % 2 == 0 else "false", "note": "Authorized use only." if self.id % 2 == 0 else ""}]
        inv["/routing/ospf/instance"] = [dict(x) for x in self._rt().get("/routing/ospf/instance", [])]
        if self.id % 2 == 0:   # BGP on even-numbered simulated routers
            inv["/routing/bgp/instance"] = [{"name": "default", "as": "65010", "router-id": f"10.255.0.{self.id}", "disabled": "false"}]
            inv["/routing/bgp/connection"] = [
                {"name": "isp-a", "instance": "default", "remote.address": "203.0.113.1", "remote.as": "64500", "local.role": "ebgp", "disabled": "false"},
                {"name": "core", "instance": "default", "remote.address": "10.10.7.100/32", "remote.as": "65001", "local.role": "ibgp", "disabled": "false"}]
        for path, body in self._sim().get("set", {}).items():   # one-click fixes made here (post)
            menu, body = path.split("#")[0].rsplit("/set", 1)[0], dict(body)
            name = body.pop("numbers", None)
            for item in inv.get(menu) or [{}]:
                if name is None or item.get("name") == name:
                    item.update({k: {"yes": "true", "no": "false"}.get(v, v) for k, v in body.items()})
        if self.id % 2:
            inv["/ip/ipsec/proposal"] = [{"name": "default", "auth-algorithms": "sha1", "enc-algorithms": "aes-256-cbc,3des", "pfs-group": "modp1024", "disabled": "false"}]
            inv["/ip/ipsec/profile"] = [{"name": "default", "hash-algorithm": "sha1", "enc-algorithm": "aes-128", "dh-group": "modp2048,modp1024"}]
        return inv

    # simulated site-to-site VPN: a tunnel is "up" when both ends have each other as peers
    def wg_ensure(self, name, port, tag=VPN_TAG):
        st = self._sim()
        st.setdefault("vpn", {})
        return base64.b64encode(hashlib.sha256(f"sim-wg-{self.id}".encode()).digest()).decode()

    def vpn_clear(self, name, remove_interface=False):
        self._sim().pop("vpn_cfg", None)

    def tunnel_reconnect(self, menu, match):
        time.sleep(0.5)
        return 1

    def vpn_reconnect(self):
        time.sleep(0.5)
        return len((self._sim().get("vpn_cfg") or {}).get("peers", []))

    def vpn_apply(self, name, cfg):
        time.sleep(0.5)
        self._sim()["vpn_cfg"] = cfg

    def wg_list(self):
        # one hand-made interface so the builder's "use existing" path has something to pick, plus any the builder made
        st = self._sim()
        out = [{"name": "wg-existing", "listen_port": "13231", "public_key": st["pub"], "running": True,
                "disabled": False, "comment": "", "addresses": [f"10.60.{self.id % 250}.1/24"], "peer_allowed": []}]
        for tag, b in (st.get("wgb") or {}).items():
            out.append({"name": b["iface"], "listen_port": str(b.get("port") or 13232), "public_key": st["pub"],
                        "running": True, "disabled": False, "comment": tag,
                        "addresses": [b["address"]] if b.get("address") else [], "peer_allowed": list(b["cfg"]["peer"]["allowed"])})
        return out

    def wgb_apply(self, name, cfg, tag, create_iface):
        time.sleep(0.3)
        self._sim().setdefault("wgb", {})[tag] = {"iface": name, "address": cfg.get("address"), "port": cfg.get("port"),
                                                  "created": bool(create_iface), "peer_pub": cfg["peer"]["public-key"], "cfg": cfg}

    def wgb_clear(self, tag, name, remove_interface=False):
        (self._sim().get("wgb") or {}).pop(tag, None)

    def mpls_apply(self, cfg, tag):
        time.sleep(0.3)
        self._sim().setdefault("mpls", {})[tag] = cfg

    def mpls_clear(self, tag):
        (self._sim().get("mpls") or {}).pop(tag, None)

    def vpls_status(self, vpls_name, peer_loopback):
        on = any(c.get("vpls_name") == vpls_name for c in (self._sim().get("mpls") or {}).values())
        return (True, True) if on else (False, None)

    def mpls_core_apply(self, cfg, tag):
        time.sleep(0.3)
        self._sim().setdefault("mpls_core", {})[tag] = cfg

    def mpls_core_clear(self, tag):
        (self._sim().get("mpls_core") or {}).pop(tag, None)

    def core_status(self, loopback):
        return (2, 2) if (self._sim().get("mpls_core")) else (0, 0)

    def dualwan_apply(self, cfg, tag):
        time.sleep(0.3)
        self._sim().setdefault("dualwan", {})[tag] = cfg

    def dualwan_clear(self, tag):
        (self._sim().get("dualwan") or {}).pop(tag, None)

    def scan_apply(self, cfg):
        time.sleep(0.2)
        st = self._sim()
        if self.id % 7 == 3 and cfg["user"] == "admin2":   # a router where someone made that user by hand
            raise RouterError(f"this router already has a user named {cfg['user']} that TikManager didn't make - pick another user name")
        st["scan"] = {"user": cfg["user"], "sources": list(cfg["sources"]), "pw_len": len(cfg["password"])}
        return {"port": 443}

    def scan_clear(self, sources):
        self._sim().pop("scan", None)

    def guest_radios(self):
        return [("/interface/wifi", "wifi1"), ("/interface/wifi", "wifi2")] if self.board == "hap-ax3" else []

    def guest_apply(self, cfg, tag):
        time.sleep(0.3)
        if cfg.get("wifi") and not self.guest_radios():
            raise RouterError("this router has no Wi-Fi radios of its own (or they're managed by CAPsMAN) - use a VLAN for external access points")
        self._sim().setdefault("guest", {})[tag] = {k: v for k, v in cfg.items() if k not in ("password", "pages")}
        for x in cfg.get("bypass") or []:
            self.guest_bypass(cfg["base"], x["mac"], x["label"], tag)
        return [f"guest SSID on {', '.join(m for _, m in self.guest_radios())}"] if cfg.get("wifi") else []

    def guest_clear(self, tag, base):
        (self._sim().get("guest") or {}).pop(tag, None)
        (self._sim().get("guest_pass") or {}).pop(tag, None)

    def guest_hosts(self, base):
        rnd = random.Random(self.id * 7 + len(base))
        passes = {m for t in (self._sim().get("guest_pass") or {}).values() for m in t}
        kinds = [("Xbox", "XBOX"), ("", ""), ("Galaxy-S24", ""), ("iPhone", ""), ("Roku-Ultra", "ROKU"), ("LivingRoom-TV", "TV"), ("", ""), ("PS5-Console", "")]
        out = []
        for i, (name, _) in enumerate(kinds[: 3 + self.id % 5]):
            mac = "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}".format(*([0x7C, 0xED, 0x8D] if name == "Xbox" else [rnd.choice([0x02, 0x3C, 0xA4, 0x5E]),
                                                                       rnd.randrange(256), rnd.randrange(256)]), rnd.randrange(256), rnd.randrange(256), i)
            out.append({"mac": mac, "ip": f"10.254.{self.id % 200}.{20 + i}", "name": name, "authorized": not name or name.startswith(("Galaxy", "iPhone")),
                        "bypassed": mac in passes, "idle": f"{rnd.randrange(1, 300)}s"})
        return out

    def guest_bypass(self, base, mac, label, tag):
        self._sim().setdefault("guest_pass", {}).setdefault(tag, {})[mac.upper()] = label

    def guest_unbypass(self, mac, tag):
        (self._sim().get("guest_pass") or {}).get(tag, {}).pop(mac.upper(), None)

    def guest_usage(self, base, portal):
        """Made-up but steady: busier in the day, counters that only grow (until the simulated router 'restarts')."""
        h = time.localtime().tm_hour
        busy = max(0, 14 - abs(h - 14)) / 14   # 0 at 02:00, 1 at 14:00
        guests = random.Random(int(time.time() // 300) + self.id).randint(0, 3) + round(busy * (6 + self.id % 5))
        c = self._sim().setdefault("guest_bytes", {}).setdefault(base, [0, 0, time.time()])
        dt = max(0, time.time() - c[2])
        c[0] += int(guests * dt * random.uniform(40_000, 90_000))   # ~0.3-0.7 Mbit/s per guest, down
        c[1] += int(guests * dt * random.uniform(5_000, 15_000))    # up
        c[2] = time.time()
        return {"guests": guests, "down": c[0], "up": c[1]}

    def logfwd_apply(self, name, cfg):
        time.sleep(0.2)
        self._sim().setdefault("logfwd", {})[name] = cfg
        return [t for t in cfg["topics"] if t in ("wifi", "caps", "pptp")]   # as a router without those packages would

    def logfwd_clear(self, name):
        (self._sim().get("logfwd") or {}).pop(name, None)

    def logfwd_test(self, text):
        self._sim().setdefault("logfwd_tests", []).append(text)

    def logging_overview(self):
        st = self._sim()
        acts = [{"name": "memory", "target": "memory", "memory-lines": str(st.get("memory_lines", 1000)), "default": "true"},
                {"name": "disk", "target": "disk", "default": "true"}, {"name": "echo", "target": "echo", "default": "true"},
                {"name": "remote", "target": "remote", "remote": "0.0.0.0", "remote-port": "514", "default": "true"},
                {"name": "tikmanager", "target": "remote", "remote": "10.77.0.1", "remote-port": "5514"}]
        rules = [{"topics": t, "action": "memory", "prefix": "", "disabled": False} for t in ("info", "error", "warning", "critical")]
        rules += [{"topics": t, "action": "tikmanager", "prefix": "", "disabled": False} for t in self.log_forwarding()]
        for name, c in (st.get("logfwd") or {}).items():
            acts.append({"name": name, "target": "remote", "remote": c["remote"], "remote-port": str(c["port"]),
                         "remote-log-format": "cef" if c["format"].startswith("cef") else "syslog",
                         **({"remote-protocol": "tls", "check-certificate": "yes" if c.get("check_cert", True) else "no"} if c["format"] == "cef-tls" else {})})
            rules += [{"topics": t, "action": name, "prefix": c.get("prefix", ""), "disabled": False} for t in c["topics"] if t not in ("wifi", "caps", "pptp")]
        if self.id % 2:   # some routers carry a syslog setup someone made by hand
            acts.append({"name": "oldsyslog", "target": "remote", "remote": "192.168.88.250", "remote-port": "514", "bsd-syslog": "true"})
            rules.append({"topics": "warning", "action": "oldsyslog", "prefix": "", "disabled": False})
        secs = self._fw()["fw"]
        fw = {s: {"rules": len(secs[s]), "logged": sum(1 for r in secs[s] if r.get("log") == "true")} for s in ("filter", "nat", "raw", "mangle") if s in secs}
        return {"actions": acts, "rules": rules, "firewall": fw}

    def set_memory_lines(self, n):
        self._sim()["memory_lines"] = int(n)

    def dualwan_status(self, tag, pri_ids, sec_ids):
        return "primary" if (self._sim().get("dualwan") or {}).get(tag) else "down"

    # Routing wizards / BGP checker: the router's routing menus as plain rows. Even routers already run BGP (with some
    # typical mistakes for the checker to find); every router has ether3 in 10.30.0.0/24, so OSPF between them "works".
    RT_READ, RT_WRITE, RT_KEYS, _rt_path = RouterOS.RT_READ, RouterOS.RT_WRITE, RouterOS.RT_KEYS, RouterOS._rt_path

    def _rt(self):
        st = self._sim()
        if "rt" not in st:
            up = [(i, "true") for i in ("ether1", "ether2", "ether3", "ether4", "bridge", "vlan20-guest")] + [("ether5", "false"), ("tikmanager", "true")]
            rt = {"/interface": [{"name": n, "type": "bridge" if n == "bridge" else "vlan" if "vlan" in n else "wg" if n == "tikmanager" else "ether",
                                  "running": r, "disabled": "false"} for n, r in up],
                  "/ip/address": [{"address": f"203.0.113.{self.id % 200 + 20}/24", "interface": "ether1"}, {"address": f"10.30.0.{self.id % 250}/24", "interface": "ether3"},
                                  {"address": f"10.10.7.{self.id % 90 + 1}/24", "interface": "ether4"}, {"address": f"10.77.0.{self.id % 250 + 1}/16", "interface": "tikmanager"}]
                  + [{"address": n["address"], "interface": n["interface"]} for n in self.networks() if n["interface"] in ("bridge", "vlan20-guest")]}
            if self.id % 2 == 0:
                lan = self.networks()[0]["network"]
                rt["/routing/bgp/instance"] = [{"name": "bgp1", "as": "65010", "router-id": f"10.255.0.{self.id}"}]
                rt["/routing/bgp/connection"] = [
                    {"name": "isp-a", "instance": "bgp1", "remote.address": "203.0.113.1/32", "remote.as": "64500", "local.role": "ebgp", "output.network": "bgp-nets",
                     "output.redistribute": "connected,static"},
                    {"name": "core", "instance": "bgp1", "remote.address": "10.10.7.100/32", "remote.as": "65001", "local.role": "ebgp", "tcp-md5-key": "demo",
                     "input.filter": "core-in", "output.filter-chain": "core-out", "input.limit-process-routes-ipv4": "100", "output.network": "bgp-nets"},
                    {"name": "old-site", "instance": "bgp1", "remote.address": "10.99.0.1/32", "remote.as": "65020", "local.role": "ibgp", "input.filter": "site-in",
                     "output.filter-chain": "site-out"}]
                rt["/routing/filter/rule"] = [{"chain": "core-in", "rule": "if (dst in 10.0.0.0/8) { accept }"}, {"chain": "core-in", "rule": "reject"},
                                              {"chain": "core-out", "rule": "reject"}, {"chain": "core-out", "rule": f"if (dst == {lan}) {{ accept }}"},
                                              {"chain": "site-in", "rule": "accept"}]
                rt["/ip/firewall/address-list"] = [{"list": "bgp-nets", "address": lan}, {"list": "bgp-nets", "address": "198.51.100.0/24"}]
            if self.id % 3 == 1:
                rt["/routing/ospf/instance"] = [{"name": "default-v2", "version": "2", "router-id": f"10.255.0.{self.id}"}]
                rt["/routing/ospf/area"] = [{"name": "backbone", "instance": "default-v2", "area-id": "0.0.0.0"}]
                rt["/routing/ospf/interface-template"] = [{"interfaces": "ether4", "area": "backbone"}]
            n = 0
            for rows in rt.values():
                for x in rows:
                    n += 1
                    x[".id"] = f"*{n:X}"
            st["rt"], st["rt_next"] = rt, n + 1
        self._fw_expire()
        return st["rt"]

    def _rt_rows(self, menu):
        return self._fw()["fw"]["filter"] if menu == "/ip/firewall/filter" else self._rt().setdefault(menu, [])

    def rt_list(self, menu):
        if menu not in self.RT_WRITE + self.RT_READ:
            raise RouterError(f"Not a menu the routing wizards may read: {menu}")
        self._rt()
        if menu == "/routing/ospf/neighbor":
            return self._rt_neighbors()
        rows = self.bgp_sessions() if menu == "/routing/bgp/session" else self._rt_rows(menu)
        return [{k: ("set" if v else "") if k in self.RT_KEYS else v for k, v in x.items()} for x in rows]

    def _rt_links(self):
        """[(instance, /24 of the link, router id, address)] of this router's active OSPF links."""
        rt, out = self._rt(), []
        area = {a["name"]: a for a in rt.get("/routing/ospf/area", [])}
        inst = {i["name"]: i for i in rt.get("/routing/ospf/instance", [])}
        for t in rt.get("/routing/ospf/interface-template", []):
            a = area.get(t.get("area"))
            for x in rt["/ip/address"]:
                if a and x["interface"] == t.get("interfaces") and t.get("passive") != "yes":
                    out.append((a["instance"], x["address"].rsplit(".", 1)[0], inst[a["instance"]]["router-id"], x["address"].split("/")[0], a["area-id"], t.get("auth-key")))
        return out

    def _rt_neighbors(self):
        out, mine = [], self._rt_links()
        for did in [k for k in SimRouter.SIM if k != self.id and "rt" in SimRouter.SIM[k]]:
            for inst, net, rid, addr, area, key in SimRouter(did)._rt_links():
                out += [{"instance": m[0], "address": addr, "router-id": rid, "state": "Full"} for m in mine if m[1] == net and m[4] == area and m[5] == key]
        return out

    def _rt_sessions(self):
        """Sessions of the connections the BGP wizard made: up when the neighbor is the demo ISP or the other end is set up too."""
        out, own = [], {x["address"].split("/")[0] for x in self._rt()["/ip/address"]}
        for c in self._rt().get("/routing/bgp/connection", []):
            if not str(c.get("comment") or "").startswith(BGP_TAG):
                continue
            far = c["remote.address"].split("/")[0]
            up = far == "203.0.113.1" or any(
                o["remote.address"].split("/")[0] in own and o.get("tcp-md5-key") == c.get("tcp-md5-key")
                for k, st in list(SimRouter.SIM.items()) if k != self.id and "rt" in st and far in {x["address"].split("/")[0] for x in st["rt"]["/ip/address"]}
                for o in st["rt"].get("/routing/bgp/connection", []))
            if up:
                out.append({"name": f"{c['name']}-1", "remote.address": far, "remote.as": c["remote.as"], "established": "true", "uptime": "2m", "prefix-count": "3",
                            "local.role": c["local.role"]})
        return out

    def rt_add(self, menu, body):
        self._rt_path(menu)
        time.sleep(0.05)
        self._rt()
        rows, st = self._rt_rows(menu), self._sim()
        if menu != "/ip/firewall/address-list" and body.get("name") and any(x.get("name") == body["name"] for x in rows):
            raise RouterError("HTTP 400: failure: already have such name")
        st["rt_next"] += 1
        row = {**{k: v for k, v in body.items() if k != "place-before"}, ".id": f"*{0x10000 + st['rt_next']:X}", "disabled": "false", "dynamic": "false"}
        at = next((k for k, x in enumerate(rows) if x.get(".id") == body.get("place-before")), len(rows))
        rows.insert(at, row)
        return row

    def _rt_find(self, menu, rid):
        self._rt_path(menu, rid)
        self._rt()
        x = next((x for x in self._rt_rows(menu) if x.get(".id") == rid), None)
        if not x:
            raise RouterError("HTTP 404: no such item")
        return x

    def rt_set(self, menu, rid, body):
        self._rt_find(menu, rid).update(body)

    def rt_unset(self, menu, rid, prop):
        self._rt_find(menu, rid).pop(prop, None)

    def rt_del(self, menu, rid):
        self._rt_rows(menu).remove(self._rt_find(menu, rid))

    def rt_routes(self, prefixes):
        have = {str(ipaddress.ip_interface(x["address"]).network) for x in self._rt()["/ip/address"]}
        return {p for p in prefixes if p in have}

    def trace_options(self):
        return {"addresses": [{"address": x["address"].split("/")[0], "interface": x["interface"]} for x in self._rt()["/ip/address"]], "tables": ["isp2"]}

    def traceroute(self, address, count=1, max_hops=30, proto="icmp", src="", table=""):
        """Three made-up paths (example.net names, documentation addresses), picked by target: a healthy short one, one
        across the Atlantic with a slow stretch, and one to Tokyo with a hop that never answers and a lossy end."""
        time.sleep(0.6)
        near = [("192.168.88.1", "", 0.4, "", ""), ("203.0.113.1", "cpe-gw.example.net", 6, "Example Fiber", "US"), ("198.51.100.5", "ae1.cr1.chi2.example.net", 14, "Example Backbone", "US")]
        if table or (src and not src.startswith("203.0.113.")):   # the second connection: another provider for the first miles
            near = [("192.168.88.1", "", 0.4, "", ""), ("100.64.0.1", "", 18, "", ""), ("192.0.2.65", "lte-core1.den1.example.com", 29, "Example Wireless", "US")]
        dns = self.SIM_DNS.get(address)
        if dns and dns[1]:   # a public DNS server: a few hops to its nearest site
            ms = (dns[0] or 18) * 0.85   # one that doesn't answer DNS still answers a traceroute
            near = [("192.168.88.1", "", 0.4, "", ""), ("203.0.113.1", "cpe-gw.example.net", min(6, ms / 2), "Example Fiber", "US"), (address, dns[1], ms, "Example DNS", "US")]
            return [{"n": n, "address": ip, "loss": 0.0, "sent": count, "last": t, "avg": t, "best": t, "worst": t, "demo": {"host": host, "org": org, "cc": cc, "asn": 64500}}
                    for n, (ip, host, t, org, cc) in enumerate(near, 1)]
        paths = [near + [("198.51.100.9", "ae5.er2.dfw1.example.net", 31, "Example Backbone", "US"), (address, "one.example.org", 32, "Example CDN", "US")],
                 near + [("198.51.100.13", "ae2.cr3.nyc4.example.net", 33, "Example Backbone", "US"), ("198.51.100.17", "ae9.cr1.lon3.example.net", 168, "Example Backbone", "GB"),
                         ("198.51.100.21", "be4.cr2.ams1.example.net", 176, "Example Backbone", "NL"), ("192.0.2.9", "xe-0-1.edge1.fra2.example.net", 182, "Example Hosting", "DE"),
                         (address, "web1.example.org", 183, "Example Hosting", "DE")],
                 near + [("198.51.100.29", "ae3.cr2.sea1.example.net", 58, "Example Backbone", "US"), ("", "", None, "", ""), ("192.0.2.33", "ae1.cr1.nrt2.example.net", 148, "Example Asia", "JP"),
                         (address, "app.example.org", 151, "Example Asia", "JP")]]
        pick = {"8.8.8.8": 0, "1.1.1.1": 0}.get(address, 1 + sum(map(ord, address)) % 2)
        out, r = [], random.Random()
        for n, (ip, host, ms, org, cc) in enumerate(paths[pick][:max_hops], 1):
            ts = [] if ms is None else [round(ms + abs(r.gauss(0, ms * 0.03 + 0.2)) + (90 if n == 3 and pick == 1 else 0), 1) for _ in range(count)]
            lost = count if ms is None else sum(r.random() < 0.3 for _ in range(count)) if pick == 2 and n >= 6 else 0
            out.append({"n": n, "address": ip, "loss": 100.0 * lost / count, "sent": count, "last": ts[-1] if ts else None, "avg": round(sum(ts) / len(ts), 1) if ts else None,
                        "best": min(ts) if ts else None, "worst": max(ts) if ts else None, "demo": {"host": host, "org": org, "cc": cc, "asn": 64500 + len(org) if org else 0}})
        return out

    def bgp_existing_as(self):
        return None   # simulated routers have no pre-existing BGP, so the wizard exercises the create-new path

    def bgp_instance(self):
        return None

    def bgp_gc(self):
        pass

    def ipsec_apply(self, cfg, tag):
        time.sleep(0.3)
        self._sim().setdefault("ipsec", {})[tag] = cfg

    def ipsec_clear(self, tag, name=None):
        (self._sim().get("ipsec") or {}).pop(tag, None)

    def ipsec_status(self, remote_ip):
        for c in (self._sim().get("ipsec") or {}).values():
            if c.get("remote_ip") == remote_ip or c.get("remote_addr") == remote_ip:
                return "established"
        return "established" if (self._sim().get("ipsec") and remote_ip) else None

    def tag_objects(self, items, tag):
        self._sim().setdefault("adopted_tags", []).append({"tag": tag, "items": items})

    def untag(self, tag, menus):
        self._sim()["adopted_tags"] = [t for t in (self._sim().get("adopted_tags") or []) if t.get("tag") != tag]

    # one fake hand-made tunnel of each kind so the import/adopt flow runs in dev (real adoption needs hardware)
    def wg_adoptable(self):
        return [{"name": "wg-existing", "addresses": [f"10.90.0.{(self.id % 40) + 1}/24"], "listen_port": "13231", "peers": 1, "comment": ""}]

    def wg_adopt_read(self, iface):
        pub = "SIM-ADOPT-" + iface   # same on both ends (they both pick "wg-existing"), so the server's key match succeeds in dev
        return {"name": iface, "address": f"10.90.0.{(self.id % 40) + 1}/24", "listen_port": "13231", "public_key": pub,
                "peers": [{"public_key": pub, "id": "*AD1", "comment": "", "allowed": ["10.90.0.0/24", "192.168.90.0/24"],
                           "endpoint": f"198.51.100.{(self.id % 40) + 1}", "endpoint_port": "13231"}],
                "routes": [{"id": "*AD2", "dst": "192.168.90.0/24"}]}

    def ipsec_adoptable(self):
        return [{"name": "hq-existing", "remote": f"198.51.100.{(self.id % 40) + 50}", "policies": 1, "profile": "default", "comment": ""}]

    def ipsec_adopt_read(self, peer_name):
        return {"name": peer_name, "remote_addr": f"198.51.100.{(self.id % 40) + 50}", "ike": "ike2",
                "p1": {"enc": "aes-256", "hash": "sha256", "dh": "modp2048", "life": "1d"},
                "p2": {"enc": "aes-256-cbc", "auth": "sha256", "pfs": "modp2048", "life": "30m"},
                "local_subnets": ["192.168.70.0/24"], "remote_subnets": ["10.20.0.0/24"], "has_nat": False,
                "my_id_type": "auto", "my_id": "", "remote_id_type": "auto", "remote_id": "",
                "profile": "default", "proposal": "default",
                "ids": [{"menu": "/ip/ipsec/peer", "id": "*IP1"}, {"menu": "/ip/ipsec/identity", "id": "*IP2"},
                        {"menu": "/ip/ipsec/policy", "id": "*IP3"}]}

    def ra_setup(self, name, cfg):
        time.sleep(0.3)
        sim = self._sim()
        sim["ra"] = {**cfg, "peers": (sim.get("ra") or {}).get("peers", {})}
        sim.setdefault("ra_pub", __import__("remoteaccess").keypair()[1])
        return sim["ra_pub"]

    def ra_peer_add(self, name, pubkey, ip, label):
        self._sim().setdefault("ra", {"peers": {}})["peers"][pubkey] = ip

    def cloud(self):
        on = self._sim().get("cloud", self.id % 2 == 1)   # some simulated routers start with Cloud DNS on
        return {"ddns": on, "name": f"{hashlib.sha256(str(self.id).encode()).hexdigest()[:12]}.sn.mynetname.net" if on else "",
                "address": f"203.0.113.{self.id % 250 + 2}" if on else "", "status": "updated" if on else ""}

    def cloud_enable(self, wait=25):
        time.sleep(0.5)
        self._sim()["cloud"] = True
        return self.cloud()

    def ra_peer_remove(self, name, pubkey):
        (self._sim().get("ra") or {}).get("peers", {}).pop(pubkey, None)

    def ra_peer_disable(self, name, pubkey, off):
        time.sleep(0.2)

    def ra_access(self, name, rules):
        self._sim().setdefault("ra", {"peers": {}})["rules"] = rules

    def ra_clear(self, name, remove_interface=False):
        self._sim().pop("ra", None)

    def wg_peers(self, name):
        if name == RA_IFACE:   # remote access: a few people "connected"
            peers = (self._sim().get("ra") or {}).get("peers", {})
            r = random.Random(int(time.time() // 300))   # people come and go every few minutes
            return [{"public_key": k, "handshake_age": r.choice([None, 12, 40, 3600]), "rx": random.randint(0, 10 ** 8), "tx": random.randint(0, 10 ** 8),
                     "endpoint": f"172.58.{abs(hash(k)) % 200}.{r.randint(1, 3)}"} for k in peers]
        cfg = self._sim().get("vpn_cfg") or {}
        mine = self.wg_ensure(name, 0)
        out = []
        for p in cfg.get("peers", []):
            other = next((s for s in SimRouter.SIM.values() if s.get("vpn_cfg") and any(q["public-key"] == mine for q in s["vpn_cfg"]["peers"])
                          and s.get("pub") == p["public-key"]), None)
            out.append({"public_key": p["public-key"], "handshake_age": random.randint(5, 110) if other else None,
                        "rx": random.randint(10 ** 6, 10 ** 9) if other else 0, "tx": random.randint(10 ** 6, 10 ** 9) if other else 0})
        for tag, b in (self._sim().get("wgb") or {}).items():   # WireGuard Builder tunnels on this interface
            if b["iface"] != name:
                continue
            other = next((s for s in SimRouter.SIM.values() if any(bb.get("peer_pub") == mine for bb in (s.get("wgb") or {}).values())
                          and s.get("pub") == b["peer_pub"]), None)
            out.append({"public_key": b["peer_pub"], "handshake_age": random.randint(5, 110) if other else None,
                        "rx": random.randint(10 ** 6, 10 ** 9) if other else 0, "tx": random.randint(10 ** 6, 10 ** 9) if other else 0})
        return out

    def cpu_load(self):
        return random.Random(int(time.time() // 20) + self.id).randint(3, 45)

    def traffic_flow(self):
        return self._sim().get("tf", {"enabled": "false", "interfaces": "all", "cache-entries": "32k", "active-flow-timeout": "30m",
                                      "inactive-flow-timeout": "15s"})

    def traffic_flow_on(self, settings, dst, port, src):
        st = self._sim()
        st["tf"] = {**self.traffic_flow(), **{k: ("true" if v == "yes" else v) for k, v in settings.items()}}
        st["tf_target"] = {"dst-address": dst, "port": str(port), "src-address": src}

    def traffic_flow_sample(self, n):
        st = self._sim()
        st["tf"] = {**self.traffic_flow(), "packet-sampling": "true" if n > 1 else "false", "sampling-interval": "1", "sampling-space": str(max(0, n - 1))}

    def traffic_flow_off(self, restore, dst=None, port=None):
        st = self._sim()
        st.pop("tf_target", None)
        st["tf"] = {**self.traffic_flow(), **{k: ("true" if v == "yes" else "false" if v == "no" else v) for k, v in restore.items()}}

    def log_forwarding(self):
        return sorted(self._sim().get("log_topics", ["critical", "error", "info", "warning"]))

    def set_log_forwarding(self, remote, port, src, topics):
        topics = [t for t in dict.fromkeys(re.sub(r"[^a-z0-9-]", "", str(t).lower()) for t in topics) if t]
        self._sim()["log_topics"] = topics
        return topics

    def geo_boot_guard(self, on, script=""):
        if on:
            self._sim()["geo_boot"] = script
        else:
            self._sim().pop("geo_boot", None)

    def _sim_geo(self, body):
        """The address-list commands region blocking sends (add / remove / set timeout), applied to the simulated list."""
        st, done = self._fw(), False
        al = st["fw"]["address-list"]
        for m in re.finditer(r"address-list add list=(\S+) address=(\S+) timeout=(\S+)\}", body):
            lst, addr, to = m.groups()
            if not any(x["list"] == lst and x["address"] == addr for x in al):
                al.append({".id": f"*{st['fw_next']:X}", "list": lst, "address": addr, "timeout": to, "dynamic": "true", "disabled": "false"})
                st["fw_next"] += 1
            done = True
        for m in re.finditer(r"address-list remove \[find list=(\S+) address=(\S+)\]", body):
            st["fw"]["address-list"] = al = [x for x in al if not (x["list"] == m[1] and x["address"] == m[2])]
            done = True
        if m := re.search(r"address-list remove \[find list=(\S+)\]", body):
            st["fw"]["address-list"] = [x for x in al if x["list"] != m[1]]
            done = True
        if re.search(r"address-list set \[find list=\S+ dynamic\]", body):
            done = True
        return done

    def run_script(self, body, timeout=120):
        time.sleep(0.3)
        if self._sim_geo(body):
            return ""
        if '"refused=" . $tmfail' in body:   # restore.py's section swap
            return self._sim_restore(body)
        if ":error" in body:
            raise RouterError("HTTP 400: failure: " + body.split(":error", 1)[1].strip().strip('"')[:80])
        return "\n".join(f"(simulated) {line.strip()}" for line in body.splitlines() if line.strip() and not line.strip().startswith("#"))[:2000]

    # --- Diagnostics (fake traffic / speed so the whole flow works in dev) -----------------------------------
    def torch(self, interface="ether1", seconds=3, src=None):
        time.sleep(min(2, max(0.3, seconds * 0.3)))
        rr = random.Random(self.id * 101 + int(time.time() // 3))
        nets = self.networks()
        lan3 = (nets[0]["network"].rsplit(".", 1)[0] if nets else "192.168.88")
        dests = [("142.250.80.46", "tcp", "443"), ("1.1.1.1", "udp", "53"), ("13.107.42.14", "tcp", "443"),
                 ("104.16.85.20", "tcp", "443"), ("151.101.1.69", "tcp", "80"), ("9.9.9.9", "udp", "53"),
                 ("17.253.144.10", "tcp", "443"), ("140.82.113.4", "tcp", "22")]
        out = []
        for _ in range(rr.randint(4, 7)):
            d = rr.choice(dests)
            rx = rr.randint(60_000, 28_000_000)
            out.append({"src": f"{lan3}.{rr.randint(10, 60)}", "dst": d[0], "proto": d[1], "port": d[2],
                        "tx_bps": int(rx * (0.03 + rr.random() * 0.2)), "rx_bps": rx})
        return out

    def latency(self, target="1.1.1.1", count=10):
        rr = random.Random(self.id * 7 + int(time.time() // 30))
        base = 6 + self.id % 25
        times = [base + rr.gauss(0, 1.5) for _ in range(count)]
        return {"avg": round(sum(times) / len(times), 1), "min": round(min(times), 1), "max": round(max(times), 1),
                "jitter": round(sum(abs(times[i] - times[i - 1]) for i in range(1, count)) / (count - 1), 1),
                "loss": 0.0 if rr.random() > 0.05 else 10.0}

    def speedtest(self, url, size_bytes, timeout=120):
        time.sleep(1.0)
        rr = random.Random(self.id * 13 + int(time.time() // 60))
        mbps = round(40 + (self.id % 8) * 30 + rr.random() * 60, 1)
        return {"ok": True, "bytes": size_bytes, "secs": round(size_bytes * 8 / (mbps * 1_000_000), 2), "mbps": mbps, "status": "finished"}

    def connections(self, src=None):
        # A stable set of fake connections whose cumulative bytes grow with the clock, so Traffic Watch's byte deltas work.
        nets = self.networks()
        lan3 = (nets[0]["network"].rsplit(".", 1)[0] if nets else "192.168.88")
        dests = [("142.250.80.46", "tcp", "443", 900000), ("1.1.1.1", "udp", "53", 40000), ("13.107.42.14", "tcp", "443", 700000),
                 ("104.16.85.20", "tcp", "443", 1500000), ("151.101.1.69", "tcp", "80", 500000), ("140.82.113.4", "tcp", "22", 300000)]
        secs = int(time.time()) % 86400
        out = []
        for i, (d, proto, port, rate) in enumerate(dests):
            out.append({"src": f"{lan3}.{10 + i * 7}", "dst": d, "proto": proto, "port": port,
                        "orig_bytes": int(secs * rate * 0.12), "repl_bytes": int(secs * rate)})
        return out

    def sniff_summary(self, duration=10, iface=None, ip=None, port=None):
        time.sleep(min(3, max(0.5, duration * 0.2)))
        rr = random.Random(self.id * 59 + int(time.time() // 60))
        nets = self.networks()
        lan3 = (nets[0]["network"].rsplit(".", 1)[0] if nets else "192.168.88")
        dests = [("142.250.80.46", "tcp", "443"), ("1.1.1.1", "udp", "53"), ("13.107.42.14", "tcp", "443"),
                 ("104.16.85.20", "tcp", "443"), ("151.101.1.69", "tcp", "80"), ("140.82.113.4", "tcp", "22")]
        hosts, protos = [], {}
        for i in range(rr.randint(5, 9)):
            addr = f"{lan3}.{10 + i * 5}" if i % 2 == 0 else rr.choice(dests)[0]
            pk = rr.randint(200, 9000)
            by = pk * rr.randint(80, 1400)
            hosts.append({"address": addr, "packets": pk, "bytes": by})
        for d, proto, prt in dests:
            pk = rr.randint(100, 6000)
            protos[(proto, prt)] = {"proto": proto, "port": prt, "packets": pk, "bytes": pk * rr.randint(80, 1400)}
        P = list(protos.values())
        return {"ok": True, "status": "done", "packets": sum(h["packets"] for h in hosts),
                "bytes": sum(h["bytes"] for h in hosts), "hosts": hosts, "protocols": P}

    def btest_server_get(self):
        return dict(self._sim().get("btest_srv") or {"enabled": False, "authenticate": True})

    def btest_server_set(self, enabled, authenticate=True):
        self._sim()["btest_srv"] = {"enabled": bool(enabled), "authenticate": bool(authenticate)}

    def bandwidth_test(self, address, password, direction="receive", duration=10, streams=20, user="tikmanager"):
        time.sleep(min(3, duration * 0.3))
        rr = random.Random(self.id * 23 + int(time.time() // 60))
        line = round((850 + rr.random() * 120) * 1_000_000)   # ~0.85-0.97 Gbps, RAM-to-RAM
        return {"ok": True, "status": "done",
                "tx_bps": line if direction in ("send", "both") else 0,
                "rx_bps": line if direction in ("receive", "both") else 0}

    def topology(self):
        """Simulated network: a switch and an access point behind the router, phones, printers, PCs, a VM host."""
        r = random.Random(self.id * 313)
        nets = self.networks()
        lan = nets[0]["network"].rsplit(".", 1)[0]
        mac = lambda prefix: prefix + ":" + ":".join("%02X" % r.randint(0, 255) for _ in range(3))
        devices = [("80:5E:C0", "SIP-T54W"), ("80:5E:C0", "SIP-T46U"), ("00:04:F2", "Polycom-VVX"), ("00:80:77", "BRN-OFFICE"),
                   ("00:0C:29", "FILESRV01"), ("00:50:56", "DC01"), ("3C:52:82", "DESKTOP-4K2J9"), ("D4:BE:D9", "LAPTOP-SALES"),
                   ("D4:BE:D9", "Reception-PC"), ("BC:AD:28", "NVR-Lobby"), ("7A:11:22", "iPhone"), ("DA:33:44", "Galaxy-S24"),
                   ("B8:27:EB", "pi-sensors"), ("00:11:32", "NAS"), ("E0:D5:5E", ""), ("44:38:39", "")]
        devices = devices[: 9 + self.id % 7]
        arp, hosts, leases = [], [], []
        for k, (prefix, name) in enumerate(devices):
            m = mac(prefix)
            ip = f"{lan}.{30 + k}"
            port = "ether2" if k % 3 else "ether3"
            arp.append({"address": ip, "mac-address": m, "interface": "bridge", "complete": "true"})
            hosts.append({"mac-address": m, "on-interface": port, "bridge": "bridge"})
            if name:
                leases.append({"address": ip, "mac": m, "host": name, "server": "dhcp-lan", "interface": "bridge", "status": "bound",
                               "dynamic": True, "disabled": False, "blocked": False, "last_seen": r.randint(1, 900), "expires": 600, "comment": ""})
        neighbors = [{"interface": "ether2", "address": f"{lan}.2", "mac-address": mac("44:D9:E7"), "identity": f"SW-{self.name[:8]}",
                      "platform": "UniFi", "board": "USW-24-PoE", "discovered-by": "lldp"},
                     {"interface": "ether3", "address": f"{lan}.3", "mac-address": mac("4C:5E:0C"), "identity": f"AP-{self.name[:8]}",
                      "platform": "MikroTik", "board": "cAP ax", "version": "7.19.4", "discovered-by": "mndp"}]
        routes = [{"dst-address": "0.0.0.0/0", "gateway": f"203.0.113.{self.id % 250 + 1}", "immediate-gw": f"203.0.113.{self.id % 250 + 1}%ether1",
                   "distance": "1", "active": "true", "static": "true"},
                  {"dst-address": "10.77.0.0/16", "gateway": "tikmanager", "active": "true", "static": "true", "comment": "TikManager"}]
        routes += [{"dst-address": n["network"], "gateway": n["interface"], "active": "true", "connect": "true", "dynamic": "true"} for n in nets]
        if self.id % 2:
            routes.append({"dst-address": f"172.16.{self.id}.0/24", "gateway": "10.250.0.1", "active": "true", "static": "true",
                           "comment": "Branch office over site-to-site VPN"})
        # simulated DHCP: a server using pool-lan; some routers chain a next-pool (overflow); plus an orphan pool no
        # server uses (to show it's ignored). Pool starts at .30 where the leases above live, so usage is realistic.
        chained = self.id % 4 == 0
        psize = 10 + (self.id * 3) % 10   # 10..19 addresses -> some routers run their pool near full / full
        pools = [{"name": "pool-lan", "ranges": f"{lan}.30-{lan}.{30 + psize - 1}", "next-pool": "pool-overflow" if chained else "none"},
                 {"name": "pool-orphan", "ranges": "10.99.0.10-10.99.0.250", "next-pool": "none"}]
        if chained:
            pools.insert(1, {"name": "pool-overflow", "ranges": f"{lan}.{30 + psize}-{lan}.254", "next-pool": "none"})
        dhcp_servers = [{"name": "dhcp-lan", "interface": "bridge", "address-pool": "pool-lan", "disabled": "false"}]
        return {"routes": routes, "neighbors": neighbors, "arp": arp, "hosts": hosts, "leases": leases,
                "pools": pools, "dhcp_servers": dhcp_servers,
                "addresses": [{"address": n["address"], "network": n["network"].split("/")[0], "interface": n["interface"]} for n in nets],
                "interfaces": [{"name": "ether1", "type": "ether", "comment": "WAN"}, {"name": "bridge", "type": "bridge", "comment": "LAN"},
                               {"name": "vlan20-guest", "type": "vlan"}, {"name": "vlan30-voip", "type": "vlan"}],
                "vlans": [{"name": "vlan20-guest", "vlan-id": "20", "interface": "bridge"}, {"name": "vlan30-voip", "vlan-id": "30", "interface": "bridge"}],
                # L2-only VLANs (bridge VLAN filtering, no L3 vlan interface): 50/60/70 have no /interface/vlan entry
                "bridge_vlans": [{"bridge": "bridge", "vlan-ids": "20", "comment": "Guest", "tagged": "bridge,ether2"},
                                 {"bridge": "bridge", "vlan-ids": "50", "comment": "Cameras", "tagged": "ether2"},
                                 {"bridge": "bridge", "vlan-ids": "60,70", "comment": "IoT", "tagged": "ether3"}]}

    def api_topology(self):
        t = self.topology()
        r = random.Random(self.id * 991)
        mac = lambda p: p + ":" + ":".join("%02X" % r.randint(0, 255) for _ in range(3))
        macs = [{"name": "bridge", "mac-address": mac("48:A9:8A")}, {"name": "ether1", "mac-address": mac("48:A9:8A")}]
        return {"identity": self.name, "addresses": t["addresses"], "macs": macs, "neighbors": t["neighbors"]}

    def gps(self):
        return None

    def dhcp_leases(self):
        r = random.Random(self.id * 101)
        hosts = ["FrontDesk-PC", "Printer-HP-M404", "iPhone", "Galaxy-S24", "Office-AP", "POS-1", "POS-2", "Camera-NVR", "", "Thermostat", "Laptop-Jenn", "Phone-Yealink"]
        lan = "192.168.88" if self.id % 3 == 0 else f"192.168.{self.id * 10}"
        made = _DEMO_STATIC.get(self.id, set())
        comments = _DEMO_COMMENTS.get(self.id, {})
        out = []
        for k, h in enumerate(hosts[: 6 + self.id % 6]):
            lid = f"*{self.id}-{k}"
            reserved = h.startswith(("Printer", "POS", "Camera"))
            static = reserved or lid in made
            comment = comments.get(lid, "Reserved" if reserved else ("Made static" if static else ""))
            out.append({"id": lid, "address": f"{lan}.{20 + k * 3}", "mac": "%02X:%02X:%02X:%02X:%02X:%02X" % tuple(r.randint(0, 255) for _ in range(6)),
                        "host": h, "server": "dhcp-lan", "interface": "bridge", "status": "bound" if k % 5 else "waiting", "dynamic": not static,
                        "disabled": False, "blocked": False, "last_seen": r.randint(1, 3600) if k % 5 else r.randint(86400, 900000),
                        "expires": None if static else r.randint(60, 600), "comment": comment})
        return out

    def make_static(self, lease_id):
        _DEMO_STATIC.setdefault(self.id, set()).add(str(lease_id))

    def set_lease_comment(self, lease_id, comment):
        _DEMO_COMMENTS.setdefault(self.id, {})[str(lease_id)] = str(comment or "")

    def wireless(self):
        r = random.Random(int(time.time() // 10) + self.id)   # changes a little every 10 s, like a live radio
        rs = random.Random(self.id * 31)
        mac = lambda k: "DC:2C:6E:%02X:%02X:%02X" % (self.id % 256, k, rs.randint(0, 255))
        radios, peers = [], []
        if self.board == "hap-ax3":   # office access point (wifi package) with laptops and phones
            for n, band, freq, ch in (("wifi1", "5ghz-ax", "5180", "5180/ax/Ceee"), ("wifi2", "2ghz-ax", "2437", "2437/ax")):
                radios.append({"name": n, "kind": "wifi", "mode": "ap", "ssid": "Office", "band": band, "frequency": freq, "channel": ch,
                               "width": "20/40/80mhz" if n == "wifi1" else "20mhz", "protocol": "", "radio_name": "", "mac": mac(len(radios)),
                               "running": True, "disabled": False, "status": "running-ap", "noise": None, "ccq": None, "tx_power": "23",
                               "count": None, "master": ""})
            hosts = ["Laptop-Jenn", "iPhone", "Galaxy-S24", "FrontDesk-PC", "iPad", "Thermostat", "Laptop-Mark", "Pixel-8"]
            for k, h in enumerate(hosts[: 4 + self.id % 5]):
                sig = -48 - rs.randint(0, 30) + r.randint(-2, 2)
                peers.append({"interface": "wifi1" if k % 3 else "wifi2", "mac": mac(10 + k), "name": h, "ip": f"192.168.{self.id * 10}.{40 + k}",
                              "is_ap": False, "signal": sig, "remote_signal": None, "snr": None, "ccq": None,
                              "tx_rate": f"{max(6, 1200 + sig * 12)}Mbps", "rx_rate": f"{max(6, 860 + sig * 10)}Mbps",
                              "uptime": f"{rs.randint(0, 9)}h{rs.randint(0, 59)}m", "idle": f"{r.randint(0, 900)}ms", "distance": "",
                              "tx_bytes": rs.randint(10 ** 6, 10 ** 9), "rx_bytes": rs.randint(10 ** 6, 10 ** 8), "version": "", "comment": "",
                              "band": "5ghz-ax" if k % 3 else "2ghz-ax"})
        elif self.id % 5 == 0:   # point-to-point backhaul: this end is the station of an NV2 link
            radios.append({"name": "wlan1", "kind": "wireless", "mode": "station-bridge", "ssid": "PTP-Tower2", "band": "5ghz-a/n/ac",
                           "frequency": "5745", "channel": "5745/20-80/ac(17dBm)", "width": "20/40/80mhz-Ceee", "protocol": "nv2",
                           "radio_name": self.name, "mac": mac(0), "running": True, "disabled": False, "status": "connected-to-ess",
                           "noise": -104 + r.randint(-1, 1), "ccq": 92 + r.randint(-4, 4), "tx_power": "17", "count": 1})
            peers.append({"interface": "wlan1", "mac": mac(1), "name": "Tower2-AP", "ip": "10.20.0.1", "is_ap": True,
                          "signal": -58 + r.randint(-2, 2), "remote_signal": -60 + r.randint(-2, 2), "snr": 46 + r.randint(-2, 2),
                          "ccq": 92 + r.randint(-4, 4), "tx_rate": "866.7Mbps-80MHz/2S", "rx_rate": "780Mbps-80MHz/2S", "uptime": "18d4h12m",
                          "idle": "10ms", "distance": "3", "tx_bytes": rs.randint(10 ** 10, 10 ** 12), "rx_bytes": rs.randint(10 ** 11, 10 ** 12),
                          "version": "7.19.4", "comment": ""})
        elif self.id % 7 == 0:   # ISP sector: legacy wireless AP with customer CPEs on NV2
            radios.append({"name": "wlan1", "kind": "wireless", "mode": "ap-bridge", "ssid": "WISP-North", "band": "5ghz-a/n",
                           "frequency": "5260", "channel": "5260/20-Ce/an", "width": "20/40mhz-Ce", "protocol": "nv2", "radio_name": self.name,
                           "mac": mac(0), "running": True, "disabled": False, "status": "running-ap", "noise": -102 + r.randint(-1, 1),
                           "ccq": 78 + r.randint(-5, 5), "tx_power": "20", "count": 12})
            for k in range(12):
                sig = -55 - rs.randint(0, 32) + r.randint(-2, 2)
                peers.append({"interface": "wlan1", "mac": mac(20 + k), "name": f"CPE-{rs.choice(['Smith', 'Garcia', 'Lee', 'Patel', 'Brown', 'Nguyen'])}-{100 + k}",
                              "ip": f"100.64.{self.id}.{10 + k}", "is_ap": False, "signal": sig, "remote_signal": sig - rs.randint(-3, 5),
                              "snr": 100 + sig, "ccq": max(20, min(100, 160 + sig + r.randint(-5, 5))), "tx_rate": f"{max(6, 300 + sig * 3)}Mbps-40MHz/2S",
                              "rx_rate": f"{max(6, 270 + sig * 3)}Mbps-40MHz/2S", "uptime": f"{rs.randint(0, 40)}d{rs.randint(0, 23)}h",
                              "idle": f"{r.randint(0, 200)}ms", "distance": str(rs.randint(1, 12)), "tx_bytes": rs.randint(10 ** 8, 10 ** 11),
                              "rx_bytes": rs.randint(10 ** 7, 10 ** 10), "version": rs.choice(["6.49.15", "7.16.2", "7.19.4"]), "comment": ""})
        return {"radios": radios, "peers": peers}

    def device_mode(self):
        return {"mode": "advanced", "flagged": self.id % 6 == 3, "attempts": 0, "off": ["container"]}

    # --- simulated switch: a bridge with VLANs over the router's ports ---------------------------------------------
    def _sw(self):
        st = self._sim()
        if "sw" not in st:
            ifs = [i for i in self.status()["interfaces"] if i["type"] == "ether"]
            r = random.Random(self.id * 17)
            eth, ports, n = [], [], 1
            for i in ifs:
                poe = self.id % 2 == 0 and i["name"] in ("ether2", "ether3", "ether4", "ether5")
                eth.append({".id": f"*{n:X}", "name": i["name"], "default-name": i["name"], "comment": i.get("comment") or "", "disabled": "false",
                            **({"poe-out": "auto-on"} if poe else {}), **({"sfp-shutdown-temperature": "95"} if i["name"].startswith("sfp") else {})})
                n += 1
            members = [i["name"] for i in ifs if i["name"] != "ether1"]
            for k, name in enumerate(members):
                pvid = 1 if k == 0 else r.choice([1, 1, 10, 10, 20, 30])
                ports.append({".id": f"*{0x40 + k:X}", "interface": name, "bridge": "bridge", "pvid": str(pvid), "disabled": "false",
                              "frame-types": "admit-all" if k == 0 else "admit-only-untagged-and-priority-tagged", "ingress-filtering": "true",
                              "hw": "true", "hw-offload": "true"})
            trunk = members[0] if members else ""
            vlans = [{".id": "*80", "bridge": "bridge", "vlan-ids": "10", "tagged": f"bridge,{trunk}".strip(","), "untagged": "", "dynamic": "false", "comment": "Staff"},
                     {".id": "*81", "bridge": "bridge", "vlan-ids": "20", "tagged": f"bridge,{trunk}".strip(","), "untagged": "", "dynamic": "false", "comment": "Guest"},
                     {".id": "*82", "bridge": "bridge", "vlan-ids": "30,40", "tagged": trunk, "untagged": "", "dynamic": "false", "comment": "Cameras / IoT"}]
            st["sw"] = {"next": 0x100, "ethernet": eth, "ports": ports, "vlans": vlans,
                        "bridges": [{".id": "*B1", "name": "bridge", "vlan-filtering": "true" if self.id % 3 else "false", "pvid": "1", "comment": "LAN"}]}
        return st["sw"]

    def port_data(self):
        sw = copy.deepcopy(self._sw())
        status = self.status()
        ifs = status["interfaces"]
        r = random.Random(self.id * 23)
        mon = {i["name"]: {"name": i["name"], "status": "link-ok" if i["running"] else "no-link", "rate": (i.get("speed") or "1Gbps") if i["running"] else ""} for i in ifs if i["type"] == "ether"}
        poe = {e["name"]: {"name": e["name"], "poe-out-status": "powered-on" if mon.get(e["name"], {}).get("status") == "link-ok" else "waiting-for-load",
                           "poe-out-power": f"{r.uniform(3, 12):.1f}W" if mon.get(e["name"], {}).get("status") == "link-ok" else ""} for e in sw["ethernet"] if e.get("poe-out")}
        hosts, leases = [], []
        for k, p in enumerate(sw["ports"]):
            if mon.get(p["interface"], {}).get("status") == "link-ok":
                mac = "AC:1F:6B:%02X:%02X:%02X" % (self.id, k, r.randint(0, 255))
                hosts.append({"mac-address": mac, "on-interface": p["interface"], "bridge": "bridge", "vid": p["pvid"], "local": "false"})
                leases.append({"mac-address": mac, "active-mac-address": mac, "host-name": r.choice(["NVR-01", "Printer-HP", "AP-Lobby", "POS-1", "Desk-PC", "Camera-Door", ""]),
                               "active-address": f"192.168.{self.id * 10}.{50 + k}"})
        return {**sw, "monitor": mon, "poe": poe, "interfaces": [{"name": i["name"], "type": i["type"], "running": "true" if i["running"] else "false",
                                                                  "disabled": "false", "comment": i.get("comment") or ""} for i in ifs],
                "vlan_ifs": [{"name": "vlan10-staff", "vlan-id": "10", "interface": "bridge"}, {"name": "vlan20-guest", "vlan-id": "20", "interface": "bridge"}],
                "hosts": hosts, "neighbors": [], "leases": leases, "arp": [],
                "addresses": [{"address": f"192.168.{self.id * 10}.1/24", "interface": "bridge"}, {"address": "10.10.10.1/24", "interface": "vlan10-staff"},
                              {"address": "10.20.20.1/24", "interface": "vlan20-guest"}],
                "routes": [{"immediate-gw": "203.0.113.1%ether1"}], "switch_vlans": []}

    def _sw_find(self, menu, rid):
        sw = self._sw()
        rows = {"": sw["bridges"], "/port": sw["ports"], "/vlan": sw["vlans"], "eth": sw["ethernet"]}[menu]
        row = next((x for x in rows if x[".id"] == rid), None)
        if row is None:
            raise RouterError(f"HTTP 404: no such item ({rid})")
        return rows, row

    def br_set(self, menu, rid, props):
        rows, row = self._sw_find(menu, rid)
        row.update({k: str(v) for k, v in props.items()})
        return dict(row)

    def br_add(self, menu, props):
        sw = self._sw()
        row = {".id": f"*{sw['next']:X}", "dynamic": "false", **{k: str(v) for k, v in props.items()}}
        sw["next"] += 1
        {"": sw["bridges"], "/port": sw["ports"], "/vlan": sw["vlans"]}[menu].append(row)
        return dict(row)

    def br_remove(self, menu, rid):
        rows, row = self._sw_find(menu, rid)
        rows.remove(row)

    def eth_set(self, rid, props):
        rows, row = self._sw_find("eth", rid)
        row.update({k: str(v) for k, v in props.items()})


    def health(self):
        t = time.time()
        r = random.Random(int(t // 300) + self.id)
        day = math.sin((t % 86400) / 86400 * 2 * math.pi)   # warmer in the afternoon
        out = [{"name": "cpu-temperature", "value": round(48 + 6 * day + r.uniform(-1, 1) + self.id % 5, 1), "unit": "°C"},
               {"name": "board-temperature1", "value": round(38 + 5 * day + r.uniform(-1, 1), 1), "unit": "°C"},
               {"name": "voltage", "value": round(24.1 + r.uniform(-0.15, 0.15), 1), "unit": "V"}]
        if self.board == "ccr2004":
            out += [{"name": "fan1-speed", "value": 5100 + r.randint(-120, 120), "unit": "RPM"},
                    {"name": "power-consumption", "value": round(18 + r.uniform(-1, 1), 1), "unit": "W"}]
        return out

    def set_identity(self, name):
        self.name = name   # the poller builds SimRouter with the stored name, so the new identity "sticks" once saved
        return name

    # --- SNMP (demo): mutate an in-memory snapshot so edits survive within the session ------------------------
    def _snmp_state(self):
        st = self._sim()
        if "snmp" not in st:
            st["snmp"] = {
                "settings": {"enabled": "true" if self.id % 3 == 1 else "false",
                             "contact": "it@example.com" if self.id % 2 else "", "location": self.name or ""},
                "communities": [{".id": "*1", "name": "public", "addresses": "0.0.0.0/0", "security": "none",
                                 "read-access": "true", "write-access": "false", "disabled": "false", "default": "true"}],
                "next": 2,
            }
        return st["snmp"]

    def snmp(self):
        s = self._snmp_state()
        return {"settings": dict(s["settings"]), "communities": [dict(c) for c in s["communities"]]}

    def set_snmp(self, fields):
        time.sleep(0.2)
        s = self._snmp_state()
        for k in RouterOS.SNMP_SETTINGS_WRITE:
            if k in fields:
                v = fields[k]
                s["settings"][k] = {"yes": "true", "no": "false"}.get(v, v)

    def set_snmp_community(self, cid, fields):
        time.sleep(0.2)
        s = self._snmp_state()
        c = next((c for c in s["communities"] if c[".id"] == cid), None)
        if not c:
            raise RouterError("HTTP 404: no such item")
        for k in RouterOS.SNMP_COMMUNITY_WRITE:
            if k in fields and k not in ("authentication-password", "encryption-password"):
                c[k] = fields[k]

    def add_snmp_community(self, fields):
        time.sleep(0.2)
        s = self._snmp_state()
        cid = f"*{s['next']}"; s["next"] += 1
        c = {".id": cid, "security": "none", "read-access": "true", "write-access": "false", "disabled": "false"}
        for k in RouterOS.SNMP_COMMUNITY_WRITE:
            if k in fields and k not in ("authentication-password", "encryption-password"):
                c[k] = fields[k]
        s["communities"].append(c)
        return {"ret": cid}

    def remove_snmp_community(self, cid):
        time.sleep(0.2)
        s = self._snmp_state()
        s["communities"] = [c for c in s["communities"] if c[".id"] != cid]

    def set_controller_port(self, port):
        self._sim()["controller_port"] = int(port)

    def session_user_add(self, name, group, password, only_from, note):
        users = self._sim().setdefault("users", {})
        if name in users:
            raise RouterError("HTTP 400: failure: user with the same name already exists")
        users[name] = {"group": group, "address": f"{only_from}/32", "comment": f"TikManager Winbox session: {note}"}

    def session_user_remove(self, name):
        self._sim().setdefault("users", {}).pop(name, None)

    def session_users(self):
        return list(self._sim().setdefault("users", {}))

    def provision_direct(self, controller_ip, api_password):   # dev: record that direct provisioning ran
        self._sim().setdefault("users", {})["tikmanager"] = {"group": "tikmanager", "address": f"{controller_ip}/32",
                                                             "comment": "TikManager - do not remove"}
        self._sim()["direct_provisioned"] = {"controller_ip": controller_ip}

    def winbox_service(self):
        st = self._sim().setdefault("winbox", {"id": "*2", "disabled": self.id % 4 == 0, "port": 8291,
                                               "address": "192.168.88.0/24" if self.id % 3 == 0 else ""})
        return dict(st)

    def winbox_allow(self, ip, enable=False):
        st = self._sim().setdefault("winbox", self.winbox_service())
        addrs = [a for a in st["address"].split(",") if a]
        if addrs and f"{ip}/32" not in addrs:
            st["address"] = ",".join(addrs + [f"{ip}/32"])
        if enable and st["disabled"]:
            st["disabled"] = False
            if not addrs:
                st["address"] = f"{ip}/32"
        return dict(st)

    def mikrotik_neighbors(self):
        lan = self.networks()[0]["network"].rsplit(".", 1)[0]
        r = random.Random(self.id * 7)
        mac = lambda p: p + ":" + ":".join(f"{r.randint(0, 255):02X}" for _ in range(3))
        out = [{"interface": "ether3", "address": f"{lan}.3", "mac-address": mac("4C:5E:0C"), "identity": f"AP-{self.name[:8]}",
                "platform": "MikroTik", "board": "cAP ax", "version": "7.19.4 (stable)", "software-id": f"{r.randint(1000, 9999)}-ABCD",
                "uptime": "12d4h", "discovered-by": "mndp"}]
        if self.id % 2:
            out.append({"interface": "ether4", "address": f"{lan}.4", "mac-address": mac("D4:01:C3"), "identity": "MikroTik",
                        "platform": "MikroTik", "board": "hEX S", "version": "6.49.10 (long-term)", "uptime": "203d1h", "discovered-by": "mndp"})
        return out

    def networks(self):
        lan = "192.168.88" if self.id % 3 == 0 else f"192.168.{self.id * 10}"   # every third one keeps the MikroTik default (overlaps)
        nets = [{"name": "LAN", "interface": "bridge", "address": f"{lan}.1/24", "network": f"{lan}.0/24"},
                {"name": "Guest", "interface": "vlan20-guest", "address": f"10.{self.id}.20.1/24", "network": f"10.{self.id}.20.0/24"}]
        if self.id % 2:
            nets.append({"name": "Phones", "interface": "vlan30-voip", "address": f"10.{self.id}.30.1/24", "network": f"10.{self.id}.30.0/24"})
        return nets

    def status(self) -> dict:
        if self._sim().get("down_until", 0) > time.time():
            raise RouterError("Unreachable over the tunnel: timed out")
        if random.Random(self.id * 7919 + int(time.time() // 900)).random() < 0.05:
            raise RouterError("Unreachable over the tunnel: timed out")
        t = time.time()
        r = random.Random(int(t // 60) + self.id)
        boot = t - self.r.randint(3600, 90 * 86400)
        up = int(t - boot)
        n = self.r.randint(4, 10)
        mac = lambda k: "48:A9:8A:%02X:%02X:%02X" % (self.id % 256, k, self.r.randint(0, 255))
        main_down = self.id % 4 == 0 and random.Random(int(t // 600) * 13 + self.id).random() < 0.15   # LTE takes over
        ifaces = [{"name": "ether1", "type": "ether", "running": not main_down, "disabled": False, "comment": "WAN", "speed": "" if main_down else "1Gbps",
                   "ip": f"203.0.113.{self.id % 250 + 2}", "default_route": not main_down}]
        ifaces += [{"name": f"ether{i}", "type": "ether", "running": (up_ := self.r.random() > 0.3), "disabled": False, "comment": "",
                    "speed": self.r.choice(["1Gbps", "100Mbps"]) if up_ else ""} for i in range(2, n)]
        if self.board in ("rb5009", "ccr2004"):   # a fibre uplink with optical readings
            ifaces += [{"name": "sfp-sfpplus1", "type": "ether", "running": True, "disabled": False, "comment": "Fibre to core", "speed": "10Gbps",
                        "sfp": {"rx": round(-6.2 + r.uniform(-0.3, 0.3), 2), "tx": round(-2.1 + r.uniform(-0.1, 0.1), 2),
                                "temp": round(41 + r.uniform(-1, 1), 1), "volt": 3.29}}]
        ifaces += [{"name": "bridge", "type": "bridge", "running": True, "disabled": False, "comment": "LAN"},
                   {"name": "vlan20-guest", "type": "vlan", "running": True, "disabled": False, "comment": "Guest", "vlan_id": "20", "parent": "bridge"}]
        if self.board in ("hap-ax3",):
            ifaces += [{"name": "wifi1", "type": "wifi", "running": True, "disabled": False, "comment": "", "ssid": "Office", "band": "5ghz-ax",
                        "freq": "5180", "mode": "ap"},
                       {"name": "wifi2", "type": "wifi", "running": True, "disabled": False, "comment": "", "ssid": "Office", "band": "2ghz-ax",
                        "freq": "2437", "mode": "ap"}]
        if self.board != "hap-ax3" and (self.id % 5 == 0 or self.id % 7 == 0):
            ifaces += [{"name": "wlan1", "type": "wlan", "running": True, "disabled": False, "comment": "PtP to Tower2" if self.id % 5 == 0 else "Sector North",
                        "ssid": "PTP-Tower2" if self.id % 5 == 0 else "WISP-North", "band": "5ghz-a/n/ac", "freq": "5745" if self.id % 5 == 0 else "5260",
                        "mode": "station-bridge" if self.id % 5 == 0 else "ap-bridge"}]
        if self.id % 4 == 0:
            ifaces += [{"name": "lte1", "type": "lte", "running": True, "disabled": False, "comment": "Backup WAN", "operator": "T-Mobile",
                        "ip": f"100.72.{self.id}.{int(t // 86400) % 200 + 10}", "default_route": main_down,
                        "rsrp": str(-80 - self.r.randint(0, 35)), "rsrq": str(-8 - self.r.randint(0, 9)), "sinr": str(self.r.randint(-2, 22)),
                        "rssi": str(-55 - self.r.randint(0, 30)), "cell": str(self.r.randint(10 ** 6, 10 ** 7)), "band_lte": "B66", "access": "LTE"}]
        ifaces += [{"name": "tikmanager", "type": "wg", "running": True, "disabled": False, "comment": "TikManager"}]
        for k, i in enumerate(ifaces):
            rate = (self.r.randint(2, 80) * 1_000_000 if k == 0 else self.r.randint(0, 20) * 1_000_000) / 8
            i["rx"] = int(rate * up * (0.6 + 0.4 * r.random()))
            i["tx"] = int(rate * 0.35 * up)
            i["rx_bps"] = round(rate * 8 * (0.3 + r.random()), 0) if i["running"] else 0.0
            i["tx_bps"] = round(rate * 8 * 0.3 * (0.3 + r.random()), 0) if i["running"] else 0.0
            i["mac"] = mac(k) if i["type"] in ("ether", "bridge", "vlan", "wifi", "wlan") else ""
            i["mtu"] = "1420" if i["type"] == "wg" else "1500"
        total = {"rb5009": 1024, "hap-ax3": 1024, "ccr2004": 4096, "hex-s": 256, "chr": 2048}[self.board] * 1024 * 1024
        return self._apply_sim({"identity": self.name, "version": self.r.choice(["7.16.2 (stable)", "7.18.1 (stable)", "7.19.4 (stable)", "7.20 (stable)"]),
                "board": self.model, "uptime": f"{up // 86400}d{(up % 86400) // 3600}h{(up % 3600) // 60}m",
                "cpu": max(1, min(100, int(self.r.randint(2, 25) + r.gauss(0, 6)))), "mem_total": total,
                "mem_used": int(total * (0.25 + 0.3 * self.r.random())), "model": self.model,
                "serial": f"HG{self.r.randint(10000000, 99999999):X}" if self.board != "chr" else None,
                "wan_ip": f"203.0.113.{self.id % 250 + 2}", "networks": self.networks(), "hdd_total": 128 * 1024 * 1024, "hdd_free": self.r.randint(30, 100) * 1024 * 1024,
                "bad_blocks": "0", "fw_current": (fw := self.r.choice(["7.16.2", "7.18.1", "7.19.4"])) if self.board != "chr" else "",
                "fw_upgrade": (self.r.choice([fw, "7.19.4"]) if self.board != "chr" else ""),
                "fw_factory": {"rb5009": "7.1.5", "hap-ax3": "7.7", "ccr2004": "6.48.6", "hex-s": "3.41"}.get(self.board, ""), "interfaces": ifaces})

    def _apply_sim(self, st):
        sim = self._sim()
        if sim.get("version"):
            st["version"] = sim["version"]
        if st["fw_current"]:
            st["fw_upgrade"] = st["version"].split(" ")[0]   # RouterOS ships the matching RouterBOARD firmware
            if sim.get("rb_fw"):
                st["fw_current"] = sim["rb_fw"]
        return st
