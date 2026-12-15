"""Diagnostics > DNS Checker: how fast the router's DNS servers answer, next to well-known public ones, and where they are.

Every new website, app or update starts with a name lookup, so a slow DNS server makes everything feel slow even on a fast
line. The router asks each server for a few popular names (which every resolver has cached, so the time is the network plus
the server, not the far-away name server) and the servers are ranked by their middle answer time.

*Which servers.* The ones the router uses (set by hand, or handed out by the ISP), the big public resolvers that answer
from nearby everywhere (anycast), and the reputable public resolvers run in the router's own country. Only known providers
are listed: random "open resolvers" found by scanning the internet are often misconfigured home routers, and sending a
client's lookups to one is a privacy and security risk.

*Where they are.* Anycast addresses are answered by whichever site is nearest, so a database can't say where 1.1.1.1 is.
A short traceroute to each server is placed on the map the same way the Traceroute is (traceroute.locate): the city in the
last routers' names, checked against the time it takes.
"""
import ipaddress
import json
import statistics
import time

from routeros import RouterError
from traceroute import is_public, locate

NAMES = ("www.google.com", "www.microsoft.com", "www.amazon.com")   # cached at every resolver
ROUNDS = 2
MAX_SERVERS = 30
ALWAYS_MAX = 10   # the saved "always tested" list
MAX_SECONDS = 200

# ip, provider, second address (to set both), what it does, country ("" = answers from nearby everywhere)
PUBLIC = [
    ("1.1.1.1", "Cloudflare", "1.0.0.1", "", ""),
    ("8.8.8.8", "Google Public DNS", "8.8.4.4", "", ""),
    ("9.9.9.9", "Quad9", "149.112.112.112", "Blocks known malware sites", ""),
    ("208.67.222.222", "Cisco OpenDNS", "208.67.220.220", "", ""),
    ("94.140.14.14", "AdGuard DNS", "94.140.15.15", "Blocks ads and trackers", ""),
    ("76.76.2.0", "Control D", "76.76.10.0", "", ""),
    ("185.228.168.9", "CleanBrowsing Security", "185.228.169.9", "Blocks known malware sites", ""),
    ("74.82.42.42", "Hurricane Electric", "", "", "US"),
    ("8.26.56.26", "Comodo Secure DNS", "8.20.247.20", "Blocks known malware sites", "US"),
    ("64.6.64.6", "UltraDNS Public", "64.6.65.6", "", "US"),
    ("149.112.121.10", "CIRA Canadian Shield", "149.112.122.10", "Blocks known malware sites", "CA"),
    ("84.200.69.80", "DNS.WATCH", "84.200.70.40", "", "DE"),
    ("91.239.100.100", "UncensoredDNS", "89.233.43.71", "", "DK"),
    ("77.88.8.8", "Yandex DNS", "77.88.8.1", "", "RU"),
    ("223.5.5.5", "AliDNS", "223.6.6.6", "", "CN"),
    ("119.29.29.29", "DNSPod", "", "", "CN"),
    ("114.114.114.114", "114DNS", "114.114.115.115", "", "CN"),
    ("168.126.63.1", "KT", "168.126.63.2", "", "KR"),
    ("101.101.101.101", "Quad101", "101.102.103.104", "", "TW"),
]
# DNS4EU (run for the European Union) answers in every EU country
EU = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO",
      "SK", "SI", "ES", "SE"}
DNS4EU = ("86.54.11.100", "DNS4EU", "86.54.11.200", "", "EU")


# The reference list on the DNS Checker page: well-known public resolvers and their filtering variants (name, first,
# second, what it does, where). Only for people to read - the test itself uses PUBLIC above.
POPULAR = [
    ("Cloudflare", "1.1.1.1", "1.0.0.1", "Fast, no filtering", ""),
    ("Cloudflare for Families", "1.1.1.2", "1.0.0.2", "Blocks malware", ""),
    ("Cloudflare for Families", "1.1.1.3", "1.0.0.3", "Blocks malware and adult sites", ""),
    ("Google Public DNS", "8.8.8.8", "8.8.4.4", "No filtering", ""),
    ("Quad9", "9.9.9.9", "149.112.112.112", "Blocks malware", ""),
    ("Quad9 (unfiltered)", "9.9.9.10", "149.112.112.10", "No filtering", ""),
    ("Cisco OpenDNS", "208.67.222.222", "208.67.220.220", "Blocks phishing", ""),
    ("OpenDNS FamilyShield", "208.67.222.123", "208.67.220.123", "Blocks adult sites", ""),
    ("AdGuard DNS", "94.140.14.14", "94.140.15.15", "Blocks ads and trackers", ""),
    ("AdGuard DNS Family", "94.140.14.15", "94.140.15.16", "Blocks ads, trackers and adult sites", ""),
    ("Control D", "76.76.2.0", "76.76.10.0", "No filtering", ""),
    ("Control D", "76.76.2.2", "76.76.10.2", "Blocks ads, trackers and malware", ""),
    ("CleanBrowsing Security", "185.228.168.9", "185.228.169.9", "Blocks malware and phishing", ""),
    ("CleanBrowsing Family", "185.228.168.168", "185.228.169.168", "Blocks adult sites, forces safe search", ""),
    ("DNS4EU Protective", "86.54.11.1", "86.54.11.201", "Blocks malware", "EU"),
    ("DNS4EU (unfiltered)", "86.54.11.100", "86.54.11.200", "No filtering", "EU"),
    ("Gcore", "95.85.95.85", "2.56.220.2", "No filtering", ""),
    ("DNS.SB", "185.222.222.222", "45.11.45.11", "No filtering, no logging", ""),
    ("Mullvad DNS", "194.242.2.2", "", "No filtering, no logging", ""),
    ("Hurricane Electric", "74.82.42.42", "", "No filtering", "US"),
    ("Comodo Secure DNS", "8.26.56.26", "8.20.247.20", "Blocks malware", "US"),
    ("CIRA Canadian Shield", "149.112.121.10", "149.112.122.10", "Blocks malware", "CA"),
    ("DNS.WATCH", "84.200.69.80", "84.200.70.40", "No filtering, no logging", "DE"),
    ("UncensoredDNS", "91.239.100.100", "89.233.43.71", "No filtering", "DK"),
]


class DnsError(ValueError):
    pass


def ipv4(x):
    try:
        return str(ipaddress.IPv4Address(str(x).strip()))
    except ValueError:
        return None


def candidates(conf, cc, extra, always=()):
    """The servers to test, in order: the router's own, the saved "always tested" list, the public ones for this country,
    then the ones added for this run. [{ip, provider, second, note, cc, mine: "set" / "isp" / "always" / "added" / ""}]"""
    out, seen = [], set()

    def add(ip, **kw):
        if ip and ip not in seen and len(out) < MAX_SERVERS:
            seen.add(ip)
            out.append({"ip": ip, "provider": "", "second": "", "note": "", "cc": "", "mine": "", **kw})
    for ip in conf.get("servers") or []:
        add(ip, mine="set")
    for ip in conf.get("dynamic") or []:
        add(ip, mine="isp")
    for a in always:
        if a["ip"] in seen:   # the router uses it already: keep that, with the saved name
            s = next(s for s in out if s["ip"] == a["ip"])
            s["provider"] = s["provider"] or a["name"]
        add(a["ip"], provider=a["name"], mine="always")
    for ip, name, second, note, where in PUBLIC + [DNS4EU]:
        if not where or where == cc or (where == "EU" and cc in EU):
            add(ip, provider=name, second=second, note=note, cc=where if where != "EU" else cc)
    for ip in extra:
        add(ip, mine="added")
    for s in out:   # one of the router's own is a public one: give it its name
        known = next((p for p in PUBLIC + [DNS4EU] if s["ip"] in (p[0], p[2])), None)
        if known and not s["provider"]:
            s.update(provider=known[1], note=known[3], second=known[2] if s["ip"] == known[0] else known[0])
    return out


def extra_servers(text):
    """The form's 'also test' box: up to 5 IPv4 addresses, separated by spaces or commas."""
    out = []
    for x in str(text or "").replace(",", " ").split():
        ip = ipv4(x)
        if not ip:
            raise DnsError(f"{x} isn't an IPv4 address.")
        if ip not in out:
            out.append(ip)
    if len(out) > 5:
        raise DnsError("Add at most 5 servers of your own.")
    return out


def always_servers(text):
    """The saved "always tested" list, one server a line: an IPv4 address, then an optional name
    ("10.20.0.53 Head office DNS"). [{ip, name}]"""
    out = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        first, _, name = line.replace(",", " ", 1).partition(" ")
        ip = ipv4(first)
        if not ip:
            raise DnsError(f"{first} isn't an IPv4 address.")
        if all(a["ip"] != ip for a in out):
            out.append({"ip": ip, "name": " ".join(name.split())[:60]})
    if len(out) > ALWAYS_MAX:
        raise DnsError(f"Keep the list to {ALWAYS_MAX} servers.")
    return out


def ms(x):
    """Whole milliseconds, rounded the way the page rounds them (half up)."""
    return int(x + 0.5)


def rank(servers):
    """Fastest first by middle answer time; servers that missed answers go after the ones that answered every time."""
    def key(s):
        return (s["answered"] < s["asked"], s["dns"] is None, s["dns"] if s["dns"] is not None else 0, s["ip"])
    out = sorted(servers, key=key)
    for i, s in enumerate(out, 1):
        s["rank"] = i if s["dns"] is not None else None
    return out


def findings(servers, conf):
    """What a technician should know, worst first: [{sev, text, cmd}]."""
    out, mine = [], [s for s in servers if s["mine"] in ("set", "isp")]
    good = [s for s in servers if s["dns"] is not None and s["answered"] == s["asked"]]
    best = good[0] if good else None
    if conf.get("doh"):
        out.append({"sev": "info", "text": f"This router sends its lookups over DNS over HTTPS to {conf['doh']}. This test asks servers the plain way, "
                                           "so the times here are for comparison only.", "cmd": ""})
    if not mine:
        out.append({"sev": "bad", "text": "This router has no DNS servers, so it can't look up names itself, and neither can devices that use it for DNS.",
                    "cmd": f"/ip dns set servers={best['ip']}{',' + best['second'] if best and best['second'] else ''}" if best else ""})
    for s in mine:
        if s["dns"] is None:
            out.append({"sev": "bad", "text": f"The router's DNS server {s['ip']} doesn't answer. Lookups wait for it to time out before the next server is "
                                               "tried, which makes everything slow to start.", "cmd": ""})
        elif s["answered"] < s["asked"]:
            out.append({"sev": "warn", "text": f"The router's DNS server {s['ip']} missed {s['asked'] - s['answered']} of {s['asked']} lookups.", "cmd": ""})
    used = [s for s in mine if s["dns"] is not None]
    if used and best and best not in mine:
        top = min(used, key=lambda s: s["dns"])
        gain = top["dns"] - best["dns"]
        if gain >= 10 and top["dns"] >= 1.5 * best["dns"]:
            out.append({"sev": "warn", "text": f"{best['provider'] or best['ip']} answers in {ms(best['dns'])} ms, the router's own best is {ms(top['dns'])} ms. "
                                                f"Switching would save about {ms(gain)} ms at the start of every new website or app connection.",
                        "cmd": f"/ip dns set servers={best['ip']}{',' + best['second'] if best['second'] else ''}"})
    switch = any(f["cmd"].startswith("/ip dns set") for f in out)   # that advice already sets two servers
    if not switch and len(conf.get("servers") or []) + len(conf.get("dynamic") or []) == 1 and mine and mine[0]["dns"] is not None:
        alt = next((s for s in good if s["ip"] != mine[0]["ip"] and s["provider"] and s["provider"] != mine[0]["provider"]), None)
        out.append({"sev": "warn", "text": "The router has only one DNS server: if it fails, nothing can be looked up. Add a second one from another provider.",
                    "cmd": f"/ip dns set servers={mine[0]['ip']},{alt['ip']}" if alt and conf.get("servers") else ""})
    if not any(f["sev"] in ("bad", "warn") for f in out) and mine:
        out.append({"sev": "ok", "text": "The router's DNS servers answer quickly and every time." + (" They're among the fastest here." if best in mine else ""), "cmd": ""})
    return out


def guess_origin(servers):
    """Where to draw a router that has no saved location and no country (no IPinfo, or its address isn't public): at the
    placed server with the shortest ping - anycast resolvers answer from a site close by, so that's near the router.
    None when nothing could be placed."""
    def t(s):
        return s["ping"] if s["ping"] is not None else s["fastest"]
    placed = [s for s in servers if s["loc"] and t(s) is not None]
    if not placed:
        return None
    near = min(placed, key=lambda s: (s["loc"]["how"] == "country", t(s)))
    return {**near["loc"], "name": f"near {near['loc']['name']}", "how": "guess", "approx": True}


class DnsCheck:
    def __init__(self, diag, tracer, db):
        self.diag, self.tracer, self.db = diag, tracer, db

    def always(self):
        """The servers every DNS check also tests (Diagnostics > DNS Checker > Always tested). [{ip, name}]"""
        try:
            return always_servers("\n".join(f"{a['ip']} {a.get('name') or ''}" for a in json.loads(self.db.setting("dns_always") or "[]")))
        except (ValueError, TypeError, KeyError):
            return []

    def save_always(self, text):
        servers = always_servers(text)
        self.db.set_setting("dns_always", json.dumps(servers))
        return servers

    def start(self, d, user, extra_text=""):
        extra = extra_servers(extra_text)
        return self.diag.start_job("dnscheck", d, {"extra": extra}, user, f"DNS check started by {user}", lambda job: self._run(job, d, extra))

    def _run(self, job, d, extra):
        client, t0 = job.client, time.time()
        conf = client.dns_config()
        origin = self.tracer.origin(d)
        cc = (origin or {}).get("cc") or self.tracer._geo(d.get("wan_ip"))[0]
        servers = candidates(conf, cc, extra, self.always())
        if not servers:
            raise DnsError("There's nothing to test.")
        done = []
        for i, s in enumerate(servers):
            if job.stopped() or time.time() - t0 > MAX_SECONDS:
                break
            done.append(self._measure(client, s, origin))
            job.save(self._report(done, conf, origin, cc, len(servers)), (i + 1) / len(servers))
        return self._report(done, conf, origin, cc, len(servers))

    def _measure(self, client, s, origin):
        times = []
        for _ in range(ROUNDS):
            got = client.dns_time(s["ip"], NAMES)
            times += got
            if not any(t is not None for t in got):   # no answer at all: asking again only waits out more timeouts
                break
        ok = [t for t in times if t is not None]
        p = client.ping_check(s["ip"], count=3)
        g = self.tracer._geo(s["ip"])
        s = {**s, "asked": len(times), "answered": len(ok), "dns": round(statistics.median(ok), 1) if ok else None, "fastest": round(min(ok), 1) if ok else None,
             "slowest": round(max(ok), 1) if ok else None, "ping": p.get("avg"), "org": g[1], "asn": g[2], "cc": s["cc"] or g[0], "loc": None}
        if is_public(s["ip"]):
            s["loc"] = self._place(client, s, origin)
        elif origin:   # the ISP's resolver on its own network, or a server on the client's LAN: here
            s["loc"] = {**origin, "how": "router"}
        return s

    def _place(self, client, s, origin):
        """Where the answers come from: the last placed stop of a short traceroute to the server."""
        try:
            rows = client.traceroute(s["ip"], 1, max_hops=20)
        except RouterError:
            rows = []
        hops, names = [], {}
        for x in rows:
            hops.append({"n": x["n"], "address": x["address"], "best": x["best"] if x["best"] is not None else x["avg"], "avg": x["avg"], "host": "",
                         "cc": "", "demo": x.get("demo")})
        self.tracer._names([h["address"] for h in hops if h["address"]], names)
        for h in hops:
            demo = h.pop("demo") or {}
            h["host"] = demo.get("host") or names.get(h["address"], "")
            h["cc"] = demo.get("cc") or (self.tracer._geo(h["address"])[0] if h["address"] else "")
        if not any(h["address"] == s["ip"] for h in hops):   # didn't get all the way: the server itself, by its time alone
            hops.append({"n": len(hops) + 1, "address": s["ip"], "best": s["fastest"], "avg": s["dns"], "host": "", "cc": s["cc"]})
        locate(hops, origin, self.tracer.places)
        sure = [h["loc"] for h in hops if h["loc"] and h["loc"]["how"] != "country"]
        return sure[-1] if sure else hops[-1]["loc"]

    def _report(self, done, conf, origin, cc, total):
        servers = rank([dict(s) for s in done])
        origin = origin or guess_origin(servers)
        for s in servers:   # the router's own servers on private addresses are wherever the router is
            if not s["loc"] and origin and not is_public(s["ip"]):
                s["loc"] = {**origin, "how": "router"}
        return {"origin": origin, "cc": cc, "servers": servers, "conf": conf, "tested": len(done), "total": total,
                "geo": bool(self.tracer.geo.meta().get("countries")), "findings": findings(servers, conf)}
