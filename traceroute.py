"""Diagnostics > Traceroute: follow the way from one router to an address, put every hop on the map, and say where the time goes.

Two things a plain traceroute doesn't tell:

*Where a hop is.* Nobody publishes that, so it's worked out: carriers put the city in their routers' names ("ae1.cr2.lax3"
= Los Angeles), and IPinfo Lite (Admin > Integrations) knows the country. Each guess is checked against the clock: light in
fiber covers about 100 km per millisecond of round trip, so a hop that answers in 5 ms can't be across an ocean. `how`
says what a place is based on: router (its saved location) / name / time (so quick it must be near) / country (only that).

*Where it's slow.* One slow or lossy line in a traceroute usually means nothing: routers answer these probes when they
have time. A delay is real only if every later hop has it too, so delays are measured on the lowest time from each hop on,
and compared with what the distance alone takes.
"""
import ipaddress
import json
import math
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait

from routeros import RouterError

ROUNDS, PER_ROUND = 4, 3      # probes per hop = ROUNDS x PER_ROUND
KM_PER_MS = 100.0             # round trip, light in fiber
SLOW_MS = 25                  # an added delay worth mentioning
# short words in router names that are also airport codes
NOT_PLACES = {"nat", "pat", "tcp", "cpe", "acc", "cor", "per", "gig", "mar", "nap", "ten", "bar", "lag", "int", "lan", "wan", "dsl", "pop", "eth", "vpn", "isp",
              "bgp", "dns", "www", "net", "com", "the", "and", "one", "web", "cdn", "gre", "hub", "fib", "cab", "res", "sta", "dyn", "ipv", "lns", "bng", "agg", "rtr"}


class TraceError(ValueError):
    pass


def km(a, b):
    """Great-circle distance between two (lat, lon)."""
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 12742 * math.asin(min(1, math.sqrt(h)))


def miles(x):
    return f"{round(x * 0.6214):,} miles"


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class Places:
    """static/map/codes.json (tools/build_world.py): airport and city names -> places."""
    def __init__(self, path):
        self.path, self.data = path, None

    def load(self):
        if self.data is None:
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.data = {"codes": {}, "cities": {}, "countries": {}}
        return self.data

    def from_name(self, host):
        """Places a router's name may stand for, best first: [(name, country, lat, lon)]."""
        d, labels = self.load(), [x for x in str(host or "").lower().strip(".").split(".") if x]
        own = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "net", "org", "ac", "ad", "ne", "or", "go") else 2
        out = []
        for i, label in enumerate(labels[:-own] if len(labels) > own else []):   # never the carrier's own domain name
            for tok in re.split(r"[-_]", label):
                m = re.match(r"([a-z]+)(\d*)", tok)
                if not m or m[1] in NOT_PLACES or len(m[1]) < 3:
                    continue
                w = m[1]
                # a whole city name is surest; a code followed by a number ("lax3") is how carriers number their sites
                p, score = (d["cities"].get(w), 3) if len(w) >= 5 and w in d["cities"] else (d["codes"].get(w), 2 if m[2] else 1)
                if p:
                    out.append((-score, -i, tuple(p)))
        return [p for _, _, p in sorted(out, key=lambda x: x[:2])]

    def country(self, cc):
        return self.load()["countries"].get(cc or "")


def floors(hops, key):
    """For each hop the lowest `key` from there to the end - the time the way really takes up to it."""
    out, low = [None] * len(hops), None
    for i in range(len(hops) - 1, -1, -1):
        v = hops[i].get(key)
        low = v if low is None else low if v is None else min(low, v)
        out[i] = low
    return out


def locate(hops, origin, places):
    """Give every hop a `loc` {name, cc, lat, lon, how, approx} where one can be worked out. origin: the same for the router, or None."""
    best = floors(hops, "best")
    start = (origin["lat"], origin["lon"]) if origin and not origin.get("approx") else None
    for i, h in enumerate(hops):
        h["loc"] = None
        if not h["address"]:
            continue
        t = best[i]
        can = lambda la, lo: start is None or t is None or km(start, (la, lo)) <= t * KM_PER_MS + 150   # 150 km: codes and saved places are rough
        if not is_public(h["address"]) and not h.get("host"):
            if origin and all(not is_public(x["address"]) or not x["address"] for x in hops[:i]):
                h["loc"] = {**origin, "how": "router"}
            continue
        for name, cc, la, lo in places.from_name(h.get("host")):
            if can(la, lo):
                h["loc"] = {"name": name, "cc": cc or h.get("cc") or "", "lat": la, "lon": lo, "how": "name", "approx": False}
                break
        if h["loc"]:
            continue
        if origin and start and t is not None and t <= 4:   # within 400 km whatever its country says
            h["loc"] = {**origin, "how": "time", "approx": True}
            continue
        near = next((k for k in range(i - 1, -1, -1) if hops[k]["loc"]), None)
        if near is not None and hops[near]["loc"]["how"] == "name" and t is not None and best[near] is not None and t - best[near] <= 2:
            h["loc"] = {**hops[near]["loc"], "how": "time", "approx": True}   # a couple of ms past a known city: in or near it
            continue
        c = places.country(h.get("cc"))
        if c and (can(c[1], c[2]) or h.get("cc") != (origin or {}).get("cc")):
            h["loc"] = {"name": c[0], "cc": h["cc"], "lat": c[1], "lon": c[2], "how": "country", "approx": True}
    return hops


def analyze(hops, origin, reached):
    """Adds to each hop: added (ms more than the way before it), km, note + level, and returns the report's summary."""
    avg, findings, prev, at, total_km = floors(hops, "avg"), [], 0.0, origin if origin and not origin.get("approx") else None, 0.0
    tail = [min((x["loss"] for x in hops[i:] if x["address"]), default=100.0) for i in range(len(hops))]
    lossy, gap = False, 0.0   # gap: km behind hops whose own time can't be trusted, counted with the next one that can
    for i, h in enumerate(hops):
        h.update(note="", level="", added=None, km=None)
        loc = h["loc"] if h["loc"] and h["loc"]["how"] in ("router", "name") else None
        if not h["address"]:
            h["note"] = "Doesn't answer. Many routers are set up that way - it isn't a problem when later hops answer." if i < len(hops) - 1 else "No answer."
            continue
        if loc and at:
            h["km"] = round(km((at["lat"], at["lon"]), (loc["lat"], loc["lon"])))
            total_km += h["km"]
        slow_self = h["avg"] is not None and avg[i] is not None and h["avg"] - avg[i] >= SLOW_MS and i < len(hops) - 1
        if slow_self:
            h["note"] = f"This router answers slowly ({h['avg']:.0f} ms), but passes traffic on at normal speed - later hops are faster. Harmless."
            gap += h["km"] or 0
        elif avg[i] is not None:
            h["added"] = round(max(0.0, avg[i] - prev), 1)
            prev = max(prev, avg[i])
        where = h["loc"]["name"] if loc else h.get("host") or h["address"]
        if h["added"] is not None and h["added"] >= SLOW_MS:
            way = None if h["km"] is None else round(h["km"] + gap)
            need = None if way is None else way / KM_PER_MS * 1.5   # cables don't run straight
            if need is None:
                h.update(level="warn", note=f"{h['added']:.0f} ms is added here. Without a place for this hop, distance may be part of it.")
                findings.append({"sev": "warn", "hop": h["n"], "text": f"{h['added']:.0f} ms is added on the way to hop {h['n']} ({where})."})
            elif h["added"] - need >= SLOW_MS and h["added"] > 1.5 * need:
                h.update(level="bad", note=f"Slow: {h['added']:.0f} ms is added over {miles(way)}, which should take about {max(1, need):.0f} ms.")
                findings.append({"sev": "bad", "hop": h["n"], "text": f"The delay starts on the way to hop {h['n']} ({where}): {h['added']:.0f} ms more, where about {max(1, need):.0f} ms is normal for the distance."})
            else:
                h["note"] = f"{h['added']:.0f} ms is added over {miles(way)} - about what that distance takes."
        if loc and h["added"] is not None:
            gap = 0.0
        if tail[i] >= 5 and not lossy and reached:
            lossy = True
            h.update(level="bad", note=(h["note"] + " " if h["note"] else "") + f"Packet loss starts here ({tail[i]:.0f}% or more on every hop from here on).")
            findings.append({"sev": "bad", "hop": h["n"], "text": f"Packets are lost from hop {h['n']} ({where}) on: at least {tail[i]:.0f}% on every later hop."})
        elif h["loss"] >= 5 and tail[i] < 5 and not h["note"]:
            h["note"] = "Some probes got no answer, but nothing is lost further on. Harmless."
        if loc:
            at = loc
    last = hops[-1] if hops else {}
    if not reached:
        n = next((h["n"] for h in reversed(hops) if h["address"]), 0)
        findings.insert(0, {"sev": "warn", "hop": n or None, "text": (f"The target didn't answer; the last answer came from hop {n}. " if n else "Nothing answered, not even the first hop. ")
                            + "It may be blocking these probes (common), or the way stops there."})
    elif not findings:
        findings.append({"sev": "ok", "hop": None, "text": "No trouble found: the time fits the distance, and nothing is lost on the way."})
    return {"findings": findings, "total_ms": last.get("avg") if reached else None, "loss": last.get("loss") if reached else None, "km": round(total_km) or None}


def options(b):
    """The form's extra choices, checked: {proto, max_hops, src, table} - only what differs from a plain traceroute."""
    out, proto = {}, str(b.get("proto") or "icmp").lower()
    if proto not in ("icmp", "udp"):
        raise TraceError("Pick ICMP or UDP probes.")
    if proto == "udp":
        out["proto"] = "udp"
    try:
        hops = int(b.get("max_hops") or 30)
    except (TypeError, ValueError):
        raise TraceError("Max hops must be a number from 5 to 64.") from None
    if not 5 <= hops <= 64:
        raise TraceError("Max hops must be a number from 5 to 64.")
    if hops != 30:
        out["max_hops"] = hops
    src, table = str(b.get("src") or "").strip(), str(b.get("table") or "").strip()
    if src and table:
        raise TraceError("Pick a source address or a routing table, not both.")
    if src:
        try:
            out["src"] = str(ipaddress.IPv4Address(src))
        except ValueError:
            raise TraceError(f"{src} isn't an IPv4 address of this router.") from None
    if table and table != "main":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", table):
            raise TraceError("That routing table name isn't valid.")
        out["table"] = table
    return out


def compare(then, now):
    """What changed since an earlier traceroute to the same place: time, reachability, the networks on the way, and the first
    hop that's different. Two runs a minute apart often differ in a hop or two (carriers spread traffic over equal paths), so
    a hop that was one of the alternatives last time doesn't count as a change."""
    def nets(r):
        out = []
        for h in r.get("hops") or []:
            if h.get("org") and (not out or out[-1] != h["org"]):
                out.append(h["org"])
        return out
    was = {h["n"]: {h["address"], *(h.get("also") or [])} - {""} for h in then.get("hops") or []}
    moved = None
    for h in now.get("hops") or []:
        old = was.get(h["n"])
        if h.get("address") and old and h["address"] not in old and not ({*(h.get("also") or [])} & old):
            moved = {"n": h["n"], "was": sorted(old)[0], "now": h["address"]}
            break
    ms_then, ms_now = then.get("total_ms") if then.get("reached") else None, now.get("total_ms") if now.get("reached") else None
    diff = None if ms_then is None or ms_now is None else round(ms_now - ms_then, 1)
    n_then, n_now = nets(then), nets(now)
    out = {"ms_then": ms_then, "ms_now": ms_now, "diff": diff, "reached_then": bool(then.get("reached")), "reached_now": bool(now.get("reached")),
           "hops_then": len(then.get("hops") or []), "moved": moved, "nets_then": n_then, "nets_now": n_now, "findings": []}
    if out["reached_then"] and not out["reached_now"]:
        out["findings"].append({"sev": "bad", "hop": None, "text": "The target answered the last traceroute to here, but not this one."})
    if diff is not None and diff >= 20 and ms_now >= 1.3 * ms_then:
        out["findings"].append({"sev": "warn", "hop": moved["n"] if moved else None,
                                "text": f"Slower than the last traceroute to here: {ms_now:.0f} ms now, {ms_then:.0f} ms then" + (f" - the way changed at hop {moved['n']}." if moved else ".")})
    if n_then and n_now and n_then != n_now:
        out["findings"].append({"sev": "info", "hop": moved["n"] if moved else None,
                                "text": f"The way goes through other networks than last time: {', '.join(n_now)} (was {', '.join(n_then)})."})
    return out


class Tracer:
    def __init__(self, diag, geo, codes_path):
        self.diag, self.geo, self.places = diag, geo, Places(codes_path)

    def options(self, d, client):
        """For the form: the ways out of this router, and the addresses traced from it before (newest first)."""
        recent, seen = [], set()
        for r in self.diag.db.q("SELECT params FROM diag_runs WHERE kind='trace' AND device_id=? ORDER BY id DESC LIMIT 60", (d["id"],)):
            t = (json.loads(r["params"] or "{}") or {}).get("target")
            if t and t not in seen and len(recent) < 12:
                seen.add(t)
                recent.append(t)
        try:
            ways = client.trace_options() if client else {"addresses": [], "tables": []}
        except RouterError:
            ways = {"addresses": [], "tables": []}
        ways["addresses"] = [a for a in ways["addresses"] if not str(a["interface"]).startswith("tikmanager")]   # TikManager's own tunnels aren't a way out
        return {**ways, "recent": recent}

    def earlier(self, d, target, opts, rid):
        """Finished traceroutes from this router to the same target the same way, newest first: [(id, at, report)]."""
        out = []
        for r in self.diag.db.q("SELECT id, created_at, params, result FROM diag_runs WHERE kind='trace' AND device_id=? AND status='done' AND id<? ORDER BY id DESC LIMIT 40",
                                (d["id"], rid)):
            p = json.loads(r["params"] or "{}") or {}
            if p.get("target") == target and (p.get("opts") or {}) == opts and r["result"]:
                out.append((r["id"], r["created_at"], json.loads(r["result"])))
                if len(out) == 5:
                    break
        return out

    def start(self, d, target, user, opts=None):
        target = str(target or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?", target):
            raise TraceError("Enter an address or name to trace to, such as 8.8.8.8 or www.example.com.")
        try:
            ip = str(ipaddress.IPv4Address(target))
        except ValueError:
            if re.fullmatch(r"[0-9.]+", target):
                raise TraceError(f"{target} isn't a valid IPv4 address.") from None
            try:
                ip = socket.getaddrinfo(target, None, socket.AF_INET)[0][4][0]
            except (OSError, UnicodeError):
                raise TraceError(f"{target} can't be found - check the name.") from None
        opts = opts or {}
        return self.diag.start_job("trace", d, {"target": target, "ip": ip, "opts": opts}, user, f"Traceroute to {target} started by {user}",
                                   lambda job: self._run(job, d, target, ip, opts))

    def origin(self, d):
        """Where the router is: its saved location, else the country of its internet address."""
        if d.get("lat") is not None and d.get("lon") is not None:
            return {"name": d.get("location") or d["name"], "cc": self._geo(d.get("wan_ip"))[0], "lat": d["lat"], "lon": d["lon"], "how": "router", "approx": False}
        cc = self._geo(d.get("wan_ip"))[0]
        c = self.places.country(cc)
        return {"name": c[0], "cc": cc, "lat": c[1], "lon": c[2], "how": "country", "approx": True} if c else None

    def _geo(self, ip):
        if not ip:
            return "", "", 0
        try:
            return self.geo.lookup3(ip)
        except Exception:  # noqa: BLE001 - no IPinfo data yet: names alone still place most carrier hops
            return "", "", 0

    def _names(self, ips, known):
        """Reverse names of the public hops, asked together and given up on after a few seconds."""
        todo = [ip for ip in ips if ip not in known and is_public(ip)]
        if not todo:
            return
        ex = ThreadPoolExecutor(max_workers=min(16, len(todo)), thread_name_prefix="trace-ptr")
        futs = {ex.submit(socket.gethostbyaddr, ip): ip for ip in todo}
        done, _ = wait(futs, timeout=5)
        ex.shutdown(wait=False, cancel_futures=True)
        for f in done:
            known[futs[f]] = "" if f.exception() else f.result()[0][:200]

    def _run(self, job, d, target, ip, opts):
        client, hops, names, origin, t0 = job.client, {}, {}, self.origin(d), time.time()
        how = {"max_hops": opts.get("max_hops") or 30, "proto": opts.get("proto") or "icmp", "src": opts.get("src") or "", "table": opts.get("table") or ""}
        for k in range(ROUNDS):
            try:
                rows = client.traceroute(ip, 1 if k == 0 else PER_ROUND, **how)   # a quick first pass draws the way, the rest measures it
            except RouterError as e:
                if not hops:
                    raise TraceError("This router isn't allowed to run a traceroute - its TikManager user needs the 'test' policy."
                                     if "not enough permissions" in str(e) else f"The router couldn't run the traceroute: {e}") from None
                break
            for x in rows:
                self._merge(hops, x)
            self._names([h["address"] for h in hops.values() if h["address"]], names)
            job.save(self._report(hops, names, origin, d, target, ip, opts), (k + 1) / ROUNDS)
            if job.stopped() or time.time() - t0 > 150:
                break
        if not any(h["address"] for h in hops.values()):
            raise TraceError("Nothing answered, not even the first hop. The router may have no internet, or block these probes.")
        rep = self._report(hops, names, origin, d, target, ip, opts)
        past = self.earlier(d, target, opts, job.rid)
        if past:
            pid, at, then = past[0]
            rep["compare"] = {"id": pid, "at": at, **compare(then, rep)}
            new = rep["compare"].pop("findings")
            if new:
                rep["findings"] = [f for f in rep["findings"] if f["sev"] != "ok"] + new
            rep["history"] = [{"id": i, "at": a, "ms": r.get("total_ms") if r.get("reached") else None, "reached": bool(r.get("reached"))} for i, a, r in past]
        return rep

    @staticmethod
    def _merge(hops, x):
        h = hops.setdefault(x["n"], {"n": x["n"], "address": "", "also": [], "sent": 0, "got": 0, "sum": 0.0, "best": None, "worst": None, "demo": None})
        if x["address"]:
            if not h["address"]:
                h["address"], h["demo"] = x["address"], x.get("demo")
            elif x["address"] != h["address"] and x["address"] not in h["also"] and len(h["also"]) < 4:
                h["also"].append(x["address"])   # the way changes between rounds (several equal paths)
        sent = x["sent"] or 1
        got = round(sent * (1 - x["loss"] / 100)) if x["avg"] is not None else 0
        h["sent"], h["got"] = h["sent"] + sent, h["got"] + got
        if got:
            h["sum"] += x["avg"] * got
            h["best"] = min(v for v in (h["best"], x["best"], x["avg"]) if v is not None)
            h["worst"] = max(v for v in (h["worst"], x["worst"], x["avg"]) if v is not None)

    def _report(self, hops, names, origin, d, target, ip, opts):
        rows = []
        for n in sorted(hops):
            h, demo = hops[n], hops[n]["demo"] or {}
            cc, org, asn = (demo["cc"], demo["org"], demo["asn"]) if demo else self._geo(h["address"]) if h["address"] else ("", "", 0)
            rows.append({"n": n, "address": h["address"], "also": h["also"], "host": demo.get("host") or names.get(h["address"], ""), "cc": cc, "org": org, "asn": asn, "sent": h["sent"],
                         "loss": round(100 * (1 - h["got"] / h["sent"])) if h["sent"] else 0, "avg": round(h["sum"] / h["got"], 1) if h["got"] else None,
                         "best": h["best"], "worst": h["worst"]})
        end = next((k for k, h in enumerate(rows) if h["address"] == ip), None)
        if end is not None:
            rows = rows[:end + 1]
        else:
            while len(rows) > 1 and not rows[-1]["address"] and not rows[-2]["address"]:   # one "no answer" at the end says it
                rows.pop()
        locate(rows, origin, self.places)
        return {"target": target, "ip": ip, "scope": f"to {target}" + (f" ({ip})" if ip != target else ""), "router": d["name"], "origin": origin, "hops": rows, "opts": opts,
                "reached": end is not None, "geo": bool(self.geo.meta().get("countries")), **analyze(rows, origin, end is not None)}
