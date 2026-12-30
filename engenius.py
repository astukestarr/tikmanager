"""EnGenius Cloud connections: organizations, networks and devices, read-only, through EnGenius's REST API (v2).

A third kind of connection next to UniFi and UISP (ubnt.py keeps the connections, syncs them and matches sites to clients):
- An EnGenius network is a "site"; its organization is shown with it (an MSP usually has one organization per client, so the
  organization's name helps to find the client).
- Devices: access points, switches, gateways, PDUs and cameras, with status, address, firmware and license.
TikManager only ever reads (GET) here - it changes nothing in EnGenius Cloud.

EnGenius's replies hold more than that (a gateway's PPPoE password, a network's Wi-Fi settings): only the fields named in
EngeniusClient._device are taken from them, the rest is dropped at once and never stored or logged.

The API reference (https://doc.engenius.ai/rest-apis) says nothing about request limits, so an organization's empty device
lists aren't asked for, and "too many requests" is waited out. It also contradicts itself in places (a gateway's status is
true / false in one spot and "online" in another), so values are read leniently.
In dev mode the key "demo" returns sample data instead of calling EnGenius.
"""
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from ubnt import MAX_BODY, MAX_DEVICES, MAX_SITES, NetError, macnorm, num, online, public, txt

API = "https://falcon.production.engenius.ai/v2"
PAGE = 100
SOON = 30 * 86400      # a license that ends within this is "ending soon"
LISTS = (("gateways", "gateway"), ("switches", "switch"), ("aps", "ap"), ("pdus", "pdu"), ("cameras", "camera"))   # API list -> our kind


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The API key only ever goes to EnGenius's API address - never on to wherever a redirect points."""
    def redirect_request(self, *a, **k):
        return None


_open = urllib.request.build_opener(_NoRedirect).open


class HttpStatus(NetError):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _ms(v):
    """EnGenius's times are milliseconds since 1970 -> seconds, or None."""
    n = num(v)
    return n / 1000 if n and n > 0 else None


def _ip(*candidates):
    """The first real address (EnGenius writes "", "N/A" or 0.0.0.0 when it has none)."""
    for c in candidates:
        s = str(c or "").split("/")[0].strip()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s) and s != "0.0.0.0":
            return s
    return None


def _latest(networks, model):
    """The newest firmware for a model on the release channel its network follows, if EnGenius lists it."""
    for n in networks:
        for k, up in n.items():
            if not k.endswith("firmware_upgrade"):
                continue
            channel = str(_dict(up).get("version") or "release")
            for f in _list(_dict(up).get("firmwares")):
                if f.get("model") == model:
                    for v in _list(f.get(channel)):
                        if v.get("is_latest") and v.get("version"):
                            return str(v["version"])
    return None


class EngeniusClient:
    def __init__(self, key, demo=False):
        self.key, self.demo = key, demo
        self.skipped = []   # organizations the key can't read: named in the sync result

    def _call(self, path, params=None, timeout=30):
        if self.demo:
            return _demo(path, params or {})
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        for attempt in range(3):
            req = urllib.request.Request(url, headers={"api-key": self.key, "Accept": "application/json"})
            try:
                with _open(req, timeout=timeout) as r:
                    body = r.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    raise NetError("EnGenius sent more data than TikManager accepts.")
                return json.loads(body or b"null")
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 2:
                    wait = num(e.headers.get("Retry-After"))   # (may also be a date)
                    time.sleep(min(30, max(1, wait if wait is not None else 5)))
                    continue
                if e.code == 429:
                    raise HttpStatus(429, "EnGenius is refusing requests for now (too many) - the next sync tries again.") from None
                try:
                    said = txt(json.loads(e.read(2000)).get("message"), 150)
                except (ValueError, AttributeError, OSError):
                    said = None
                hint = {401: " (check the API key)", 402: " (EnGenius wants a license for this)", 403: " (check the API key, and what its account may see)"}.get(e.code, "")
                raise HttpStatus(e.code, f"EnGenius answered HTTP {e.code}{hint}{f': {said}' if said else ''}") from None
            except ValueError:
                raise NetError("EnGenius sent something that isn't JSON.") from None
            except (OSError, http.client.HTTPException) as e:
                raise NetError(f"Couldn't reach EnGenius Cloud: {getattr(e, 'reason', e)}") from None

    def _pages(self, path, name):
        """Every device of one list, and the settings of the networks that came with it (firmware channels)."""
        rows, nets, seen, start = [], [], set(), 0
        while len(rows) < MAX_DEVICES:
            r = _dict(self._call(path, {"from": start, "count": PAGE}))
            page = _list(r.get(name))
            new = [d for d in page if str(d.get("id") or d.get("mac")) not in seen]
            seen.update(str(d.get("id") or d.get("mac")) for d in new)
            rows += new
            nets = nets or _list(r.get("networks"))
            start += len(page)
            total = num(r.get("size"))
            if not new or (start >= total if total is not None else len(page) < PAGE):
                break
        return rows, nets

    def _orgs(self):
        orgs = {o["id"]: o for o in _list(self._call("/user/orgs")) if o.get("id")}
        try:   # an MSP account's client organizations are a list of their own; an ordinary account may be refused it
            for o in _list(self._call("/user/orgs", {"is_msp": "true"})):
                if o.get("id"):
                    orgs.setdefault(o["id"], o)
        except HttpStatus as e:
            if e.code not in (400, 402, 403, 404):
                raise
        return list(orgs.values())

    @staticmethod
    def _device(d, kind, site, networks):
        """One device in ubnt.py's shape. The same facts sit in a different place for each kind of device."""
        info = _dict(d.get("information"))
        summary, sysinfo, lan = _dict(_dict(info.get("system")).get("summary_info")), _dict(info.get("system_info")), _dict(info.get("lan"))
        warn, st, now = _dict(d.get("warnings")), info.get("status"), time.time()
        status = "online" if st is True else "offline" if st in (False, None, "") else str(st)
        model = d.get("model") or summary.get("model")
        old = warn.get("is_firmware_out_of_date") is True or d.get("is_latest_firmware") is False
        up = num(info.get("uptime") or sysinfo.get("uptime") or summary.get("uptime_seconds"))
        until = _ms(d.get("expired_date"))
        lic = None   # what EnGenius says; the date alone only counts for a device that has a license
        if warn.get("is_license_expired") is True or status == "expired" or (d.get("license_type") and until and until < now):
            lic = "expired"
        elif warn.get("is_license_nearly_expired") is True or (d.get("license_type") and until and until < now + SOON):
            lic = "soon"
        return {"ext": str(d.get("id") or macnorm(d.get("mac")) or ""), "site_ext": site, "host": None, "mac": macnorm(d.get("mac")), "kind": kind,
                "name": d.get("name") or model or d.get("mac"), "model": model,
                "ip": _ip(d.get("lan_ip"), lan.get("ip"), summary.get("ip"), _dict(info.get("ip_setting")).get("ip")), "status": status,
                "version": info.get("firmware_version") or summary.get("firmware_version") or sysinfo.get("firmware_version") or sysinfo.get("firmware_ver"),
                "update": (d.get("latest_firmware_version") or _latest(networks, model) or "newer version") if old else None, "is_console": False,
                "startup": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - up)) if up and online(status) else None,
                "license": lic, "license_until": until}

    def fetch(self):
        if not self.key:
            raise NetError("This connection has no API key.")
        orgs = self._orgs()
        sites, devices, self.skipped = {}, {}, []
        for o in orgs:
            try:
                views = _list(self._call(f"/orgs/{urllib.parse.quote(str(o['id']), safe='')}/hvs"))
                got = [self._network(o, v, n) for v in views for n in _list(v.get("networks")) if n.get("id")]
            except HttpStatus as e:   # one organization the key may not read must not hide the others
                if e.code not in (402, 403, 404) or len(orgs) == 1:
                    raise
                self.skipped.append(txt(o.get("name") or o["id"], 60))
                continue
            for site, devs in got:
                sites[site["ext"]] = site
                devices.update({d["ext"]: d for d in devs if d["ext"]})
            if len(sites) > MAX_SITES or len(devices) > MAX_DEVICES:
                break   # sync_account refuses it, with the numbers
        if self.skipped and not sites:
            raise NetError(f"The API key can't read any of its {len(orgs)} organizations.")
        return list(sites.values()), list(devices.values())

    def _network(self, org, view, net):
        q = lambda v: urllib.parse.quote(str(v), safe="")
        base = f"/orgs/{q(org['id'])}/hvs/{q(view.get('id'))}/networks/{q(net['id'])}/devices/"
        site, devs, ips, wifi = str(net["id"]), [], [], None
        for name, kind in LISTS:
            if net.get(f"{kind}_counts") == 0:   # EnGenius says there are none
                continue
            rows, nets = self._pages(base + name, name)
            for row in rows:
                d = self._device(row, kind, site, nets)
                devs.append(d)
                if not online(d["status"]):
                    continue   # its public address may be somebody else's by now
                info = _dict(row.get("information"))
                ip = public(info.get("wan_ip"))
                if ip and ip not in ips:
                    ips.append(ip)   # gateways first (LISTS): theirs is the site's own
                if kind == "ap":
                    c = num(info.get("current_client_count"))
                    c = c if c is not None else num(info.get("client_count"))
                    wifi = (wifi or 0) + c if c is not None else wifi
        gw = next((d["mac"] for d in devs if d["kind"] == "gateway"), "")
        return {"ext": site, "name": net.get("name") or site, "internal": net.get("name"), "console": org.get("name"), "gateway_mac": gw, "type": "site",
                "stats": {"wifi_clients": wifi, "address": None}, "wan_ips": ips}, devs


# --- demo data (dev mode, key "demo"): answers shaped like the API's, so the code above runs as it would for real -----------------
def _demo(path, params):
    now, day = int(time.time() * 1000), 86400000

    def ap(i, name, model, ip, wan, status="online", clients=0, old=False, lic=("pro", 300)):
        return {"id": f"eg-ap-{i}", "name": name, "mac": f"88:dc:96:00:01:{i:02x}", "model": model, "license_type": lic[0], "expired_date": now + lic[1] * day,
                "information": {"status": status, "wan_ip": wan, "firmware_version": "1.7.70", "uptime": 257254, "current_client_count": clients, "lan": {"ip": ip}},
                "warnings": {"is_firmware_out_of_date": old, "is_license_expired": lic[1] < 0, "is_license_nearly_expired": 0 <= lic[1] < 30}}

    def sw(i, name, model, ip, wan, old=False):
        return {"id": f"eg-sw-{i}", "name": name, "mac": f"88:dc:96:00:02:{i:02x}", "model": model, "license_type": None, "expired_date": None,
                "information": {"status": "online", "wan_ip": wan, "system": {"summary_info": {"firmware_version": "v1.2.90", "uptime_seconds": 849075, "ip": ip}}},
                "warnings": {"is_firmware_out_of_date": old}}
    wan1, wan2 = "203.0.113.3", "198.51.100.77"
    fw = {"id": "eg-net-1", "ap_firmware_upgrade": {"version": "release", "firmwares": [{"model": "ECW230", "release": [{"version": "1.8.12", "is_latest": True}]}]}}
    data = {
        "eg-net-1": {"aps": [ap(1, "Reception AP", "ECW230", "192.168.88.31", wan1, clients=14, old=True), ap(2, "Hallway AP", "ECW336", "192.168.88.32", wan1, clients=9, lic=("pro", 12)),
                             ap(3, "Storage AP", "ECW220", "192.168.88.33", wan1, status="offline", lic=("pro", -20))],
                     "switches": [sw(1, "Closet switch", "ECS1528FP", "192.168.88.30", wan1)],
                     "cameras": [{"id": "eg-cam-1", "name": "Entrance camera", "mac": "88:dc:96:00:03:01", "model": "ECC100", "lan_ip": "192.168.88.40",
                                  "information": {"status": "online", "wan_ip": wan1, "firmware_version": "100.0.5", "uptime": 90000}, "warnings": {}}]},
        "eg-net-2": {"gateways": [{"id": "eg-gw-1", "name": "Branch gateway", "mac": "88:dc:96:00:04:01", "model": "ESG510", "lan_ip": "192.168.101.1", "is_latest_firmware": True,
                                   "information": {"status": True, "wan_ip": wan2, "system_info": {"firmware_ver": "1.1.28", "uptime": 98374}}}],
                     "aps": [ap(4, "Branch AP", "ECW536", "192.168.101.20", wan2, clients=5)],
                     "pdus": [{"id": "eg-pdu-1", "name": "Rack PDU", "mac": "88:dc:96:00:05:01", "model": "ECP106", "lan_ip": None,
                               "information": {"status": "online", "wan_ip": wan2, "ip_setting": {"ip": "192.168.101.30"}, "system_info": {"firmware_version": "v1.0.20", "uptime": 5000}}}]}}
    net = lambda i, name: {"id": i, "name": name, **{f"{k}_counts": len(data[i].get(n, [])) for n, k in LISTS}}
    if path == "/user/orgs":
        return [{"id": "eg-org-1", "name": "Northwind Clinics"}, {"id": "eg-org-2", "name": "Lakeside Dental"}] if not params else []
    if m := re.fullmatch(r"/orgs/([^/]+)/hvs", path):
        return [{"id": "eg-hv", "name": "Root", "networks": [net("eg-net-1", "Main clinic") if m[1] == "eg-org-1" else net("eg-net-2", "Lakeside branch")]}]
    m = re.fullmatch(r"/orgs/[^/]+/hvs/[^/]+/networks/([^/]+)/devices/(\w+)", path)
    rows = data[m[1]].get(m[2], [])
    return {"size": len(rows), m[2]: rows[params["from"]:params["from"] + params["count"]], "networks": [fw]}
