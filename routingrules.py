"""Routing wizards, the part that never touches a router: checking what someone typed, and turning it into RouterOS objects
and routing-filter rules. routingbuild.py applies the result; bgpcheck.py reuses the reading helpers.

Kinds: "bgp" (one neighbor, optionally both ends when the neighbor is ours), "ospf" (one area across several routers) and
"filter" (a routing filter chain, attached to a BGP connection or OSPF instance). IPv4 only.
"""
import ipaddress
import re

from routeros import BGP_TAG, FILTER_TAG, OSPF_TAG

KINDS = {"bgp": ("BGP", BGP_TAG), "ospf": ("OSPF", OSPF_TAG), "filter": ("Route filter", FILTER_TAG)}
CONN, INST = "/routing/bgp/connection", "/routing/bgp/instance"
RULE, OINST = "/routing/filter/rule", "/routing/ospf/instance"
OAREA, OTPL = "/routing/ospf/area", "/routing/ospf/interface-template"
FW, ALIST = "/ip/firewall/filter", "/ip/firewall/address-list"
LIMITS = ("10", "100", "1000", "10000", "100000", "1000000", "10000000")
RECEIVE = ("default", "private", "list", "internet", "all", "none")
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
BOGONS = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24",
          "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")
PROTOCOLS = ("connected", "static", "bgp", "ospf", "rip", "dhcp", "vpn")
WELL_KNOWN = ("no-export", "no-advertise", "blackhole", "graceful-shutdown")
SECRET_KEYS = ("tcp-md5-key", "auth-key")


class RoutingError(ValueError):
    pass


# --- reading what people type ------------------------------------------------------------------------------------
def ip4(s, label):
    try:
        return str(ipaddress.IPv4Address(str(s or "").strip().split("/")[0]))
    except ValueError:
        raise RoutingError(f"{label}: {str(s or '')[:40]!r} isn't a valid IPv4 address.") from None


def net4(s, label):
    s = str(s or "").strip()[:40]
    try:
        return str(ipaddress.IPv4Network(s, strict=True))
    except ValueError:
        try:
            fixed = ipaddress.IPv4Network(s, strict=False)
        except ValueError:
            raise RoutingError(f"{label}: {s!r} isn't a network like 192.0.2.0/24.") from None
        raise RoutingError(f"{label}: {s} isn't the start of a network - did you mean {fixed}?") from None


def nets(v, label):
    """A list, or text separated by commas / spaces / lines -> unique networks in order."""
    parts = v if isinstance(v, list) else re.split(r"[\s,;]+", str(v or ""))
    out = [net4(p, label) for p in parts if str(p).strip()]
    if len(out) > 200:
        raise RoutingError(f"{label}: at most 200 networks.")
    return list(dict.fromkeys(out))


def asn(v, label):
    """An AS number, plain (65001) or dotted (1.10), as a plain number."""
    s = str(v or "").strip().upper().removeprefix("AS").strip()
    m = re.fullmatch(r"(\d{1,5})\.(\d{1,5})", s)
    if m:
        n = int(m[1]) * 65536 + int(m[2]) if int(m[1]) < 65536 and int(m[2]) < 65536 else 0
    else:
        n = int(s) if re.fullmatch(r"[0-9]{1,10}", s) else 0
    if not 1 <= n <= 4294967294 or n in (23456, 65535):
        raise RoutingError(f"{label}: {str(v or '')[:20]!r} isn't an AS number you can use (1 - 4294967294).")
    return n


def num(v, label, lo, hi, default=None):
    if v in (None, ""):
        return default
    if not re.fullmatch(r"[0-9]{1,10}", str(v).strip()) or not lo <= int(v) <= hi:
        raise RoutingError(f"{label} must be a number from {lo} to {hi}.")
    return int(v)


def iface(s, label="Interface"):
    s = str(s or "").strip()
    if not s or len(s) > 60 or re.search(r'["\\$\r\n;{}\[\],]', s):
        raise RoutingError(f"{label}: {s[:40]!r} isn't an interface name TikManager can use.")
    if s.startswith("tikmanager"):
        raise RoutingError(f"{s} is TikManager's own tunnel - leave it out.")
    return s


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:24].strip("-") or "setup"


def version_tuple(v):
    m = re.match(r"(\d+)\.(\d+)", str(v or ""))
    return (int(m[1]), int(m[2])) if m else ()


def quote(v):
    """A value as it's written on the RouterOS command line."""
    v = str(v)
    if re.fullmatch(r"[A-Za-z0-9._:/,-]+", v):
        return v
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def yes(v):
    return str(v).lower() in ("true", "yes")


def in_net(addr, cidr):
    try:
        return ipaddress.IPv4Address(addr) in ipaddress.IPv4Interface(cidr).network
    except ValueError:
        return False


def base_name(name, build_id):
    return f"tm-{slug(name)}-{build_id}"


# --- route filter rules: settings -> RouterOS syntax, and a way to try them without a router -------------------------
def clean_community(v, lab, bgp):
    v = str(v).strip()
    if not bgp:
        raise RoutingError(f"{lab}: communities only exist on BGP routes.")
    m = re.fullmatch(r"([0-9]{1,5}):([0-9]{1,5})", v)
    if v not in WELL_KNOWN and not (m and int(m[1]) < 65536 and int(m[2]) < 65536):
        raise RoutingError(f"{lab}: a community looks like 65001:100.")
    return v


def clean_rule(x, n, target, direction):
    lab, bgp = f"Rule {n}", target != "ospf"
    m, s = x.get("match") or {}, x.get("set") or {}
    out = {"match": {}, "set": {}, "action": x.get("action"), "note": str(x.get("note") or "").strip()[:80]}
    if out["action"] not in ("accept", "reject", "continue"):
        raise RoutingError(f"{lab}: pick accept, reject or change and keep going.")
    how, plen = m.get("how") or "within", 0
    if how not in ("exact", "within", "longer", "range"):
        raise RoutingError(f"{lab}: unknown way to match the network.")
    if str(m.get("prefix") or "").strip():
        out["match"].update(prefix=net4(m["prefix"], lab), how=how)
        plen = int(out["match"]["prefix"].split("/")[1])
    if how == "range":
        a, b = num(m.get("min"), f"{lab}: the shortest prefix", plen, 32, plen), num(m.get("max"), f"{lab}: the longest prefix", plen, 32, 32)
        if a > b:
            raise RoutingError(f"{lab}: the shortest prefix length is longer than the longest.")
        out["match"].update(how="range", min=a, max=b)
    if m.get("protocol"):
        if m["protocol"] not in PROTOCOLS:
            raise RoutingError(f"{lab}: unknown protocol.")
        out["match"]["protocol"] = m["protocol"]
    for k, label in (("as_from", "started in AS"), ("as_via", "passes through AS")):
        if str(m.get(k) or "").strip():
            if not bgp:
                raise RoutingError(f"{lab}: AS numbers only exist on BGP routes.")
            out["match"][k] = asn(m[k], f"{lab}: {label}")
    if str(m.get("community") or "").strip():
        out["match"]["community"] = clean_community(m["community"], lab, bgp)
    where = f"{'incoming' if direction == 'in' else 'outgoing'} {'BGP' if bgp else 'OSPF'} routes"
    for k, label, lo, hi, ok in (
            ("local_pref", "local preference", 0, 4294967295, bgp),
            ("med", "MED", 0, 4294967295, bgp),
            ("prepend", "the number of extra times our AS is added", 1, 10, bgp and direction == "out"),
            ("distance", "distance", 1, 254, direction == "in"),
            ("metric", "the OSPF metric", 1, 16777214, not bgp and direction == "out")):
        v = num(s.get(k), f"{lab}: {label}", lo, hi)
        if v is not None:
            if not ok:
                raise RoutingError(f"{lab}: {label} can't be changed on {where}.")
            out["set"][k] = v
    if str(s.get("community") or "").strip():
        out["set"]["community"] = clean_community(s["community"], lab, bgp)
    if out["action"] == "reject" and out["set"]:
        raise RoutingError(f"{lab}: a rejected route is dropped, so changing it has no effect - remove the changes, or accept it.")
    if out["action"] == "continue" and not out["set"]:
        raise RoutingError(f"{lab}: \"change and keep going\" needs something to change.")
    return out


def rule_text(r, direction):
    """One rule in RouterOS routing filter syntax."""
    m, s, c, a = r["match"], r["set"], [], []
    if m.get("prefix"):
        p = m["prefix"]
        c += {"exact": [f"dst == {p}"], "within": [f"dst in {p}"], "longer": [f"dst in {p}", f"dst-len > {p.split('/')[1]}"], "range": [f"dst in {p}"]}[m["how"]]
    if m.get("how") == "range":
        c.append(f"dst-len in {m['min']}-{m['max']}")
    if m.get("protocol"):
        c.append(f"protocol {m['protocol']}")
    if m.get("as_from"):
        c.append(f"bgp-as-path {m['as_from']}$")
    if m.get("as_via"):
        c.append(f"bgp-as-path {m['as_via']}+")
    if m.get("community"):
        c.append(f"bgp-communities includes {m['community']}")
    for k, t in (("local_pref", "set bgp-local-pref {}"), ("med", "set bgp-out-med {}" if direction == "out" else "set bgp-med {}"),
                 ("distance", "set distance {}"), ("metric", "set ospf-ext-metric {}"), ("community", "append bgp-communities {}")):
        if s.get(k) is not None:
            a.append(t.format(s[k]))
    if s.get("prepend"):
        a.append(f"set bgp-path-prepend {s['prepend'] + 1}")   # the property counts our AS in the path: 1 is normal
    if r["action"] != "continue":
        a.append(r["action"])
    body = "; ".join(a)
    return f"if ({' && '.join(c)}) {{ {body} }}" if c else body


def rule_matches(r, route):
    m, dst = r["match"], ipaddress.IPv4Network(route["prefix"])
    if m.get("prefix"):
        p = ipaddress.IPv4Network(m["prefix"])
        if not dst.subnet_of(p) or (m["how"] == "exact" and dst != p) or (m["how"] == "longer" and dst.prefixlen <= p.prefixlen):
            return False
    if m.get("how") == "range" and not m["min"] <= dst.prefixlen <= m["max"]:
        return False
    if m.get("protocol") and m["protocol"] != route.get("protocol"):
        return False
    path = route.get("as_path") or []
    if (m.get("as_from") and (not path or path[-1] != m["as_from"])) or (m.get("as_via") and m["as_via"] not in path):
        return False
    return not m.get("community") or m["community"] in (route.get("communities") or [])


def try_route(rules, final, route):
    """What the chain does with one route: {verdict, rule (number, or 0 = the last line), changes}."""
    changes = {}
    for n, r in enumerate(rules, 1):
        if rule_matches(r, route):
            changes.update(r["set"])
            if r["action"] != "continue":
                return {"verdict": r["action"], "rule": n, "changes": changes if r["action"] == "accept" else {}}
    return {"verdict": final, "rule": 0, "changes": changes if final == "accept" else {}}


def clean_route(b):
    """The made-up route typed into the filter wizard's "try a route" box."""
    path = [asn(x, "AS path") for x in re.split(r"[\s,]+", str(b.get("as_path") or "").strip()) if x]
    proto = b.get("protocol") or "bgp"
    if proto not in PROTOCOLS:
        raise RoutingError("Unknown protocol.")
    return {"prefix": net4(b.get("prefix"), "Network"), "protocol": proto, "as_path": path[:50],
            "communities": [x for x in re.split(r"[\s,]+", str(b.get("communities") or "").strip()) if x][:50]}


# --- checking a whole form -------------------------------------------------------------------------------------------
def clean_bgp(b):
    c = {"device_id": int(b.get("device_id") or 0), "peer_device_id": int(b.get("peer_device_id") or 0) or None,
         "local_as": asn(b.get("local_as"), "This router's AS"), "remote_as": asn(b.get("remote_as"), "The neighbor's AS"),
         "remote_addr": ip4(b.get("remote_addr"), "The neighbor's address"),
         "local_addr": ip4(b["local_addr"], "This router's address") if str(b.get("local_addr") or "").strip() else "",
         "router_id": ip4(b.get("router_id"), "Router ID"), "multihop": bool(b.get("multihop")), "firewall": bool(b.get("firewall", True))}
    if c["remote_addr"] == c["local_addr"]:
        raise RoutingError("The neighbor's address is the same as this router's.")
    if c["multihop"] and not c["local_addr"]:
        raise RoutingError("A neighbor more than one hop away needs this router's own address too, so both ends agree which addresses the session uses.")
    if c["peer_device_id"]:
        if c["peer_device_id"] == c["device_id"]:
            raise RoutingError("Pick two different routers.")
        if not c["local_addr"]:
            raise RoutingError("Give this router's address too: it's the neighbor address on the other router.")
        c["peer_router_id"] = ip4(b.get("peer_router_id"), "The other router's router ID")
        if c["peer_router_id"] == c["router_id"]:
            raise RoutingError("The two routers need different router IDs.")
    for side, lab in (("", "Networks to announce"), *((("peer_", "Networks the other router announces"),) if c["peer_device_id"] else ())):
        c[side + "networks"] = nets(b.get(side + "networks"), lab)
        if "0.0.0.0/0" in c[side + "networks"]:
            raise RoutingError("To give the neighbor a default route, use the default route setting instead of announcing 0.0.0.0/0.")
        rec = b.get(side + "receive") or "private"
        if rec not in RECEIVE:
            raise RoutingError("Pick which routes to accept.")
        c[side + "receive"] = rec
        c[side + "accept"] = nets(b.get(side + "accept"), "Networks to accept") if rec == "list" else []
        if rec == "list" and not c[side + "accept"]:
            raise RoutingError("List the networks to accept, or pick another option.")
        c[side + "originate"] = b.get(side + "originate") if b.get(side + "originate") in ("if-installed", "always") else "never"
        c[side + "pass_on"] = bool(b.get(side + "pass_on"))
    c["blackhole"] = bool(b.get("blackhole"))
    c["prefer"] = b.get("prefer") if b.get("prefer") in ("preferred", "backup") else "normal"
    c["limit"] = str(b.get("limit") or "")
    if c["limit"] and c["limit"] not in LIMITS:
        raise RoutingError("Pick a prefix limit from the list.")
    return c


def bgp_ends(c):
    """The settings seen from each router this build configures: one, or both ends when the neighbor is ours too."""
    a = {k: c[k] for k in ("device_id", "local_as", "remote_as", "local_addr", "remote_addr", "router_id", "multihop", "firewall", "networks",
                           "receive", "accept", "originate", "pass_on", "blackhole", "prefer", "limit")}
    if not c.get("peer_device_id"):
        return [a]
    return [a, {**a, "device_id": c["peer_device_id"], "local_as": c["remote_as"], "remote_as": c["local_as"], "local_addr": c["remote_addr"],
                "remote_addr": c["local_addr"], "router_id": c["peer_router_id"], "networks": c["peer_networks"], "receive": c["peer_receive"],
                "accept": c["peer_accept"], "originate": c["peer_originate"], "pass_on": c["peer_pass_on"]}]


def clean_ospf(b):
    area = str(b.get("area") if b.get("area") not in (None, "") else "0.0.0.0").strip()
    if re.fullmatch(r"[0-9]{1,10}", area) and int(area) < 2 ** 32:   # "0", "10": the usual way to write an area
        area = str(ipaddress.IPv4Address(int(area)))
    c = {"area": ip4(area, "Area"), "net_type": b.get("net_type") if b.get("net_type") in ("ptp", "broadcast") else "broadcast",
         "auth": bool(b.get("auth", True)), "firewall": bool(b.get("firewall", True)), "members": []}
    ids = {}
    for x in b.get("members") or []:
        did = int(x.get("device_id") or 0)
        if not did:
            continue
        if did in ids.values():
            raise RoutingError("A router is in the list twice.")
        rid = ip4(x.get("router_id"), "Router ID")
        if rid in ids:
            raise RoutingError(f"Two routers use the router ID {rid} - each needs its own.")
        ids[rid] = did
        links = list(dict.fromkeys(iface(i) for i in x.get("links") or []))
        lans = list(dict.fromkeys(iface(i) for i in x.get("lans") or []))
        if set(links) & set(lans):
            raise RoutingError(f"{', '.join(sorted(set(links) & set(lans)))} can't be both a link to another router and a network to share.")
        if not links:
            raise RoutingError("Each router needs at least one link to another OSPF router.")
        c["members"].append({"device_id": did, "router_id": rid, "links": links, "lans": lans, "cost": num(x.get("cost"), "Cost", 1, 65535),
                             "default": bool(x.get("default")), "static": bool(x.get("static"))})
    if not c["members"]:
        raise RoutingError("Add at least one router.")
    if len(c["members"]) > 12:
        raise RoutingError("At most 12 routers in one setup.")
    return c


def clean_filter(b):
    t = b.get("target") or {}
    kind = t.get("type") if t.get("type") in ("bgp", "ospf") else "none"
    direction = "out" if b.get("direction") == "out" else "in"
    c = {"device_id": int(b.get("device_id") or 0), "direction": direction, "final": "accept" if b.get("final") == "accept" else "reject",
         "target": {"type": kind, "name": str(t.get("name") or "").strip()[:100] if kind != "none" else ""}}
    if kind != "none" and not c["target"]["name"]:
        raise RoutingError("Pick the BGP connection or OSPF instance this filter is for.")
    rules = b.get("rules") or []
    if len(rules) > 100:
        raise RoutingError("At most 100 rules in one filter.")
    c["rules"] = [clean_rule(x, n, kind, direction) for n, x in enumerate(rules, 1)]
    for n, r in enumerate(c["rules"][:-1], 1):
        if not r["match"] and r["action"] != "continue":
            raise RoutingError(f"Rule {n} applies to every route, so the rules after it would never be used. Move it to the end.")
    if c["final"] == "reject" and not any(r["action"] == "accept" for r in c["rules"]):
        raise RoutingError("This filter would reject every route. Add a rule that accepts something, or accept everything else.")
    return c


CLEAN = {"bgp": clean_bgp, "ospf": clean_ospf, "filter": clean_filter}


def device_ids(kind, c):
    if kind == "ospf":
        return [m["device_id"] for m in c["members"]]
    return [x for x in (c["device_id"], c.get("peer_device_id")) if x]


# --- settings -> the objects to create on one router -----------------------------------------------------------------
# Each object: {"menu", "body", "first": put it above the other firewall rules, "optional": properties some versions lack,
#               "shared": made once per router and left for other builds}
def bgp_rules(e, protect=""):
    """(outgoing, incoming) filter rules for one end. Both are closed: only what's listed goes out or comes in."""
    ibgp = e["local_as"] == e["remote_as"]
    pre = "set bgp-path-prepend 4; " if e["prefer"] == "backup" and not ibgp else ""
    out = [f"if (dst == {n}) {{ {pre}accept }}" for n in e["networks"]]
    if e["originate"] != "never":
        out.append(f"if (dst == 0.0.0.0/0) {{ {pre}accept }}")
    if e["pass_on"]:
        out.append(f"if (protocol bgp) {{ {pre}accept }}")
    out.append("reject")
    lp = {"preferred": "set bgp-local-pref 200; ", "backup": "set bgp-local-pref 50; "}.get(e["prefer"], "")
    inn = []
    if protect:   # a neighbor must never be able to take over the way to TikManager
        inn.append(f"if (dst in {protect}) {{ reject }}")
    if not ibgp:   # our own networks coming back from outside are never right
        inn += [f"if (dst in {n}) {{ reject }}" for n in e["networks"]]
    rec = e["receive"]
    if rec == "default":
        inn.append(f"if (dst == 0.0.0.0/0) {{ {lp}accept }}")
    elif rec == "private":
        inn += [f"if (dst in {n}) {{ {lp}accept }}" for n in PRIVATE]
    elif rec == "list":
        inn += [f"if (dst == {n}) {{ {lp}accept }}" for n in e["accept"]]
    elif rec == "internet":
        inn += [f"if (dst in {n}) {{ reject }}" for n in BOGONS] + ["if (dst-len > 24) { reject }"]
    inn.append(f"{lp}accept" if rec in ("internet", "all") else "reject")
    return out, inn


def bgp_objects(e, build_id, name, key, instances, protect=""):
    """The objects for one end. `instances`: the router's BGP instances - the one with our AS is used, not duplicated."""
    base, ibgp = base_name(name, build_id), e["local_as"] == e["remote_as"]
    mine = next((i for i in instances if str(i.get("as")) == str(e["local_as"]) and not yes(i.get("disabled"))), None)
    out = []
    if not mine or mine.get("comment") == BGP_TAG:   # ours goes away with its last connection, so it's always listed (and skipped when there)
        out.append({"menu": INST, "shared": True, "body": {"name": "tikmanager-bgp", "as": str(e["local_as"]), "router-id": e["router_id"]}})
        mine = None
    out_rules, in_rules = bgp_rules(e, protect)
    out += [{"menu": ALIST, "body": {"list": f"{base}-nets", "address": n}} for n in e["networks"]]
    out += [{"menu": RULE, "body": {"chain": f"{base}-out", "rule": r}} for r in out_rules]
    out += [{"menu": RULE, "body": {"chain": f"{base}-in", "rule": r}} for r in in_rules]
    if e["firewall"]:
        out.append({"menu": FW, "first": True, "body": {"chain": "input", "protocol": "tcp", "dst-port": "179",
                                                        "src-address": e["remote_addr"], "action": "accept"}})
    conn = {"name": base, "instance": mine["name"] if mine else "tikmanager-bgp", "local.role": "ibgp" if ibgp else "ebgp",
            "remote.address": f"{e['remote_addr']}/32", "remote.as": str(e["remote_as"]),
            "output.filter-chain": f"{base}-out", "input.filter": f"{base}-in"}
    if e["local_addr"]:
        conn["local.address"] = e["local_addr"]
    if e["multihop"] and not ibgp:   # iBGP is multihop anyway
        conn["multihop"] = "yes"
    if ibgp:
        conn["nexthop-choice"] = "force-self"   # the other router then needs no route to our outside neighbors
    if e["networks"]:
        conn["output.network"] = f"{base}-nets"
        if e["blackhole"]:
            conn["output.network-blackhole"] = "yes"
    if e["originate"] != "never":
        conn["output.default-originate"] = e["originate"]
    if e["limit"]:
        conn["input.limit-process-routes-ipv4"] = e["limit"]
    if key:
        conn["tcp-md5-key"] = key
    out.append({"menu": CONN, "body": conn, "optional": ("output.network-blackhole",)})   # 7.20.0 always adds the blackhole and has no setting
    return out


def ospf_objects(c, m, build_id, name, key, protect=""):
    base = base_name(name, build_id)
    inst = {"name": base, "version": "2", "router-id": m["router_id"]}
    out = []
    if protect:
        out += [{"menu": RULE, "body": {"chain": f"{base}-in", "rule": r}} for r in (f"if (dst in {protect}) {{ reject }}", "accept")]
        inst["in-filter-chain"] = f"{base}-in"
    if m["static"]:
        inst["redistribute"] = "static"
    inst["originate-default"] = "if-installed" if m["default"] else "never"
    out.append({"menu": OINST, "body": inst})
    out.append({"menu": OAREA, "body": {"name": f"{base}-area", "instance": base, "area-id": c["area"]}})
    for i in m["links"]:
        t = {"interfaces": i, "area": f"{base}-area", "type": c["net_type"]}
        if m.get("cost"):
            t["cost"] = str(m["cost"])
        if c["auth"] and key:
            t.update({"auth": "sha256", "auth-id": "1", "auth-key": key})
        out.append({"menu": OTPL, "body": t})
        if c["firewall"]:
            out.append({"menu": FW, "first": True, "body": {"chain": "input", "protocol": "ospf", "in-interface": i, "action": "accept"}})
    out += [{"menu": OTPL, "body": {"interfaces": i, "area": f"{base}-area", "passive": "yes"}} for i in m["lans"]]
    return out


def filter_objects(c, chain):
    return [{"menu": RULE, "body": {"chain": chain, "rule": t}} for t in [rule_text(r, c["direction"]) for r in c["rules"]] + [c["final"]]]


def command(o, tag):
    """An object as the RouterOS command that would add it - for the preview. Keys are hidden."""
    b = {**o["body"], "comment": BGP_TAG if o.get("shared") else tag}
    args = " ".join(f"{k}={'(hidden)' if k in SECRET_KEYS else quote(v)}" for k, v in b.items())
    return f"{o['menu']} add {args}" + (" place-before=0" if o.get("first") else "")
