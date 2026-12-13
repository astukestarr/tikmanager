"""BGP Config Checker (Diagnostics) - EXPERIMENTAL. Reads one router's BGP setup and says what's wrong with it, or what could
go wrong later, in plain English with a fix for each. Read-only: the one thing it sends is a ping to neighbors that are down.

gather() reads the router (through RouterOS.rt_*, so no MD5 key ever arrives here); check() is plain logic on what was
read, so it can be tried without a router. Findings: fail (broken, or a real danger), warn (risky), info (worth knowing).
"""
import ipaddress
import re

from routeros import RouterError
from routingrules import ALIST, CONN, FW, INST, RULE, in_net, version_tuple, yes

ORDER = {"fail": 0, "warn": 1, "info": 2}
MAX_ROUTE_CHECKS = 40
# the NOTIFICATION messages worth explaining: (code, subcode) -> what it means (RFC 4271, 4486, 9234)
NOTES = {(1, None): "the two ends couldn't understand each other's messages (often an MTU or MD5 problem)", (2, 1): "the two ends use different BGP versions",
         (2, 2): "the AS numbers don't match what the other end expects", (2, 3): "the router ID isn't acceptable (often the same on both ends)",
         (2, 6): "the hold time isn't acceptable", (2, 7): "one end wants something the other doesn't support", (2, 11): "the BGP roles don't fit together",
         (3, None): "a route update was malformed", (4, None): "nothing was heard from the other end in time (hold timer ran out)",
         (6, 1): "too many prefixes were sent, so the limit closed the session", (6, 2): "the other end was shut down by its administrator",
         (6, 3): "the neighbor was removed from the other end's configuration", (6, 4): "the session was reset by an administrator",
         (6, 5): "the other end refused the connection", (6, 6): "the configuration was changed", (6, 7): "both ends connected at once (harmless)"}


def notification(hexs):
    """The last NOTIFICATION (hex) in words, or ""."""
    h = re.sub(r"[^0-9A-Fa-f]", "", str(hexs or ""))
    if len(h) < 42:
        return ""
    code, sub = int(h[38:40], 16), int(h[40:42], 16)
    return NOTES.get((code, sub)) or NOTES.get((code, None)) or f"BGP error {code}/{sub}"


def seconds(t):
    """RouterOS "1w2d3h4m5s" -> seconds."""
    mult = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(n) * mult[u] for n, u in re.findall(r"(\d+)([wdhms])(?!s)", str(t or "")))


def gather(r, version=""):
    data = {"version": version, "instances": r.rt_list(INST), "templates": r.rt_list("/routing/bgp/template"), "connections": r.rt_list(CONN),
            "sessions": r.rt_list("/routing/bgp/session"), "rules": r.rt_list(RULE), "addresses": r.rt_list("/ip/address"), "filter": r.rt_list(FW)}
    conns = [effective(c, data["templates"]) for c in data["connections"]]
    lists = {c["output.network"] for c in conns if c.get("output.network")}
    data["lists"] = {n: [] for n in lists}
    for x in data["rules"]:   # lists that filter rules look networks up in
        for n in re.findall(r"\bdst\s+in\s+\"?([A-Za-z_][^\s\"(){};&|]*)", str(x.get("rule") or "")):
            data["lists"].setdefault(n, [])
    lists = set(data["lists"])
    if lists:
        for x in r.rt_list(ALIST):
            if x.get("list") in lists and not yes(x.get("disabled")):
                data["lists"][x["list"]].append(str(x.get("address") or ""))
    want = list(dict.fromkeys(p for c in conns if not yes(c.get("output.network-blackhole")) for p in map(as_net, data["lists"].get(c.get("output.network"), [])) if p))
    data["checked_routes"] = want[:MAX_ROUTE_CHECKS]
    data["routes"] = r.rt_routes(data["checked_routes"])
    data["pings"] = {}
    for c in conns:
        ip = peer_ip(c)
        s = session_of(c, data["sessions"])
        if ip and not yes(c.get("disabled")) and not (s and yes(s.get("established"))) and len(data["pings"]) < 5:
            try:
                p = r.ping_check(ip)
                data["pings"][ip] = bool(p.get("received"))
            except RouterError:
                pass
    return data


def as_net(s):
    try:
        return str(ipaddress.IPv4Network(s, strict=False))
    except ValueError:
        return None


def peer_ip(c):
    a = str(c.get("remote.address") or "").split("%")[0]
    return a.split("/")[0] if a.endswith("/32") or (a and "/" not in a) else ""   # a range has no single neighbor


def effective(c, templates):
    """A connection with what it takes from its templates."""
    out = {}
    for n in str(c.get("templates") or "").split(","):
        out.update(next(({k: v for k, v in t.items() if k not in (".id", "name", "comment", "disabled", "inactive", "dynamic")} for t in templates if n and t.get("name") == n), {}))
    return {**out, **{k: v for k, v in c.items() if v not in ("", None)}}


def session_of(c, sessions):
    ip, name = peer_ip(c), str(c.get("name") or "")
    return next((s for s in sessions if re.fullmatch(re.escape(name) + r"-\d+", str(s.get("name") or ""))), None) or next(
        (s for s in sessions if ip and str(s.get("remote.address") or "").split("%")[0].split("/")[0] == ip), None)


def chain_kind(rules, chain, seen=()):
    """What a filter chain does: missing / empty / none (accepts nothing) / all (accepts everything) / some - and any rule
    numbers that can never run. `all` only when an unconditional accept comes before anything that rejects."""
    rows = [x for x in rules if x.get("chain") == chain and not yes(x.get("disabled"))]
    if not any(x.get("chain") == chain for x in rules):
        return "missing", []
    if not rows:
        return "empty", []
    accepts = rejects = False
    for n, x in enumerate(rows, 1):
        t = re.sub(r"\s+", " ", str(x.get("rule") or "")).strip().rstrip(";")
        cond = bool(re.match(r"if\b", t))
        words = set(re.findall(r"[a-z-]+", t.split("{", 1)[1] if cond and "{" in t else t))
        jumps = re.findall(r"\bjump ([^\s;}]+)", t)
        if jumps and len(seen) < 8:
            sub = [chain_kind(rules, j, (*seen, chain))[0] for j in jumps if j not in seen and j != chain]
            accepts |= any(k in ("some", "all") for k in sub)
            rejects |= "some" in sub
        if "accept" in words:
            accepts = True
        if cond and "reject" in words:
            rejects = True
        if not cond and words & {"accept", "reject", "return"}:   # ends the chain for every route
            dead = list(range(n + 1, len(rows) + 1))
            if "accept" in words:
                return ("some" if rejects else "all"), dead
            return ("some" if accepts else "none"), dead
    return ("some" if accepts else "none"), []


# --- following one route through a filter chain -----------------------------------------------------------------------
# Rules are "if (matchers) { commands } else { commands }" or just commands. A matcher that can't be known from here (RPKI,
# the comment of a route ...) is None, and both ways are followed: the answer is the set of what could happen.
TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|&&|\|\||[(){};]|[<>=!]=|[<>!]|[^\s(){};&|<>=!"]+|\S')
OPS = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, ">": lambda a, b: a > b, "<": lambda a, b: a < b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b}


def parse_rule(text):
    """Rule text -> [("if", condition, then, else) | ("jump", chain) | ("accept",) | ("reject",) | ("return",) | ("other",)].
    Raises ValueError when it isn't understood."""
    toks, pos = TOKEN.findall(str(text or "").replace("\\$", "$")), 0

    def peek():
        return toks[pos] if pos < len(toks) else ""

    def take(want=None):
        nonlocal pos
        t = peek()
        if not t or (want and t != want):
            raise ValueError(f"expected {want or 'more'}")
        pos += 1
        return t

    def either():
        out = ["or", both()]
        while peek() == "||":
            take()
            out.append(both())
        return out

    def both():
        out = ["and", one()]
        while peek() == "&&":
            take()
            out.append(one())
        return out

    def one():
        if peek() in ("not", "!"):
            take()
            return ["not", one()]
        if peek() == "(":
            take()
            x = either()
            take(")")
            return x
        words, depth = [], 0
        while peek() and (depth or peek() not in ("&&", "||", ")")):   # (a regexp may hold brackets of its own)
            t = take()
            depth += (t == "(") - (t == ")")
            words.append(t)
        if not words:
            raise ValueError("empty matcher")
        return ["is", words]

    def block():
        out = []
        while peek() and peek() != "}":
            t = take()
            if t == ";":
                continue
            if t == "if":
                take("(")
                cond = either()
                take(")")
                take("{")
                then, other = block(), []
                take("}")
                if peek() == "else":
                    take()
                    if peek() == "if":
                        other = block_one()
                    else:
                        take("{")
                        other = block()
                        take("}")
                out.append(("if", cond, then, other))
            elif t in ("accept", "reject", "return"):
                out.append((t,))
            elif t == "jump":
                out.append(("jump", take().strip('"')))
            elif re.fullmatch(r"[a-z][a-z-]*", t):
                while peek() and peek() not in (";", "}"):
                    take()
                out.append(("other",))
            else:
                raise ValueError(f"unexpected {t}")
        return out

    def block_one():   # "else if": just that one statement
        nonlocal toks
        rest = toks
        depth, end = 0, pos
        while end < len(rest):
            depth += (rest[end] == "{") - (rest[end] == "}")
            end += 1
            if rest[end - 1] == "}" and not depth and (end >= len(rest) or rest[end] != "else"):
                break
        toks = rest[:end]
        out = block()
        toks = rest
        return out

    out = block()
    if pos < len(toks):
        raise ValueError("unbalanced }")
    return out


class Follow:
    """Where a network from the announce list ends up in a filter chain. Such a route is ours: no AS path, and no communities
    unless a rule adds them."""
    def __init__(self, rules, lists, remote_as="", local_as=""):
        self.chains, self.lists = {}, lists
        self.nums = {"bgp-path-len": 0, **{k: int(v) for k, v in (("bgp-output-remote-as", remote_as), ("bgp-output-local-as", local_as)) if str(v).isdigit()}}
        rows = [x for x in rules if not yes(x.get("disabled"))]
        self.adds = any(re.search(r"\b(set|append)\s+bgp-[a-z-]*communities", str(x.get("rule") or "")) for x in rows)
        for x in rows:
            try:
                parsed = parse_rule(x.get("rule"))
            except ValueError:
                parsed = None
            self.chains.setdefault(x.get("chain"), []).append(parsed)

    def network(self, net, chain):
        """({"accept"} / {"reject"} / both when it depends, number of the rule that rejected it - 0: no rule accepted it)"""
        self.dst = ipaddress.IPv4Network(net)
        got, by = self.chain(chain, ())
        return {"reject" if x == "fall" else x for x in got}, by

    def chain(self, name, seen):
        out, by = set(), 0
        if name in seen or name not in self.chains:
            return {"accept", "reject", "fall"}, 0
        for n, rule in enumerate(self.chains[name], 1):
            got = {"accept", "reject", "fall"} if rule is None else self.block(rule, (*seen, name))
            if "reject" in got and not by:
                by = n
            out |= got - {"fall"}
            if "fall" not in got:
                break
        else:
            out.add("fall")
        if "return" in out:
            out = (out - {"return"}) | {"fall"}
        return out, by

    def block(self, steps, seen):
        out = set()
        for s in steps:
            if s[0] == "other":
                continue
            if s[0] == "if":
                c = self.test(s[1], seen)
                got = (self.block(s[2], seen) if c is not False else set()) | (self.block(s[3], seen) if c is not True else set())
            else:
                got = self.chain(s[1], seen)[0] if s[0] == "jump" else {s[0]}
            out |= got - {"fall"}
            if "fall" not in got:
                return out
        return out | {"fall"}

    def test(self, c, seen):
        if c[0] == "is":
            return self.match(c[1], seen)
        got = [self.test(x, seen) for x in c[1:]]
        if c[0] == "not":
            return None if got[0] is None else not got[0]
        stop = c[0] == "or"   # or: one True decides; and: one False decides
        return stop if stop in got else None if None in got else not stop

    def match(self, w, seen):
        k, rest = w[0], w[1:]
        if k == "dst" and len(rest) == 2:
            op, v = rest[0], rest[1].strip('"')
            if ":" in v and op in ("in", "==", "!="):
                return op == "!="   # an IPv6 network
            try:
                net = ipaddress.IPv4Network(v, strict=False) if re.match(r"\d", v) else None
            except ValueError:
                return None
            if net and op in ("in", "==", "!="):
                return self.dst.subnet_of(net) if op == "in" else (self.dst == net) == (op == "==")
            if op == "in" and not net:
                if v not in self.lists:
                    return None
                nets = [as_net(x) for x in self.lists[v]]
                hit = any(n and (ipaddress.IPv4Network(n) == self.dst or (self.dst.prefixlen == 32 and self.dst.subnet_of(ipaddress.IPv4Network(n)))) for n in nets)
                return True if hit else None if None in nets else False
            return None
        if k == "dst-len" or k in self.nums:
            mine, v = self.dst.prefixlen if k == "dst-len" else self.nums[k], rest[1] if len(rest) == 2 else ""
            if rest and rest[0] == "in" and (m := re.fullmatch(r"(\d+)(?:-|\.\.)(\d+)", v)):
                return int(m[1]) <= mine <= int(m[2])
            other = int(v) if v.isdigit() else self.dst.prefixlen if v == "dst-len" else self.nums.get(v)
            return OPS[rest[0]](mine, other) if rest and rest[0] in OPS and other is not None else None
        if k in ("bgp-network", "active") and not rest:
            return True
        if k == "afi" and len(rest) == 1:
            return "ipv4" in rest[0].split(",")
        if k in ("bgp-as-path", "bgp-as-path-slow-legacy"):
            return False   # a route without an AS path matches no regexp, not even ^$
        if re.fullmatch(r"bgp-(ext-|large-)?communities(-empty)?", k) and not self.adds:
            op = rest[0] if rest else ""
            return k.endswith("-empty") or op.startswith("subset") if k.endswith("-empty") or op.startswith(("any", "includes", "subset")) else None
        if k == "chain" and len(rest) == 1:
            got = self.chain(rest[0].strip('"'), seen)[0]
            return None if len(got) > 1 and "accept" in got else "accept" in got
        return None


def public_as(n):
    n = int(n) if str(n).isdigit() else 0
    return 0 < n < 64496 or 131072 <= n < 4200000000


def check(data):
    """{summary, connections: [...], findings: [{sev, conn, title, detail, fix, cmd}]}"""
    found = []

    def add(sev, conn, title, detail, fix="", cmd=""):
        found.append({"sev": sev, "conn": conn, "title": title, "detail": detail, "fix": fix, "cmd": cmd})

    inst = {i.get("name"): i for i in data["instances"]}
    conns = [effective(c, data["templates"]) for c in data["connections"]]
    if not conns:
        return {"configured": False, "connections": [], "findings": [], "counts": {"fail": 0, "warn": 0, "info": 0}}
    cidrs = [a.get("address") or "" for a in data["addresses"] if not yes(a.get("disabled"))]
    ases = sorted({str(i.get("as")) for i in data["instances"] if i.get("as") and not yes(i.get("disabled"))})
    if len(ases) > 1:
        add("warn", "", "More than one AS number on this router", f"The BGP instances use AS {', '.join(ases)}. Routes aren't compared between instances, and one isn't passed on to the other.",
            "Use one instance unless you know you need more.")
    for i in data["instances"]:
        if not i.get("router-id") and not yes(i.get("disabled")):
            add("warn", "", f"No fixed router ID ({i.get('name')})", "RouterOS picks one of its addresses. When that address changes, the ID changes and every session restarts.",
                "Set a router ID that stays, such as a loopback address.", f"/routing/bgp/instance set [find name=\"{i.get('name')}\"] router-id=<address>")
    rows, active = [], [c for c in conns if not yes(c.get("disabled"))]
    for c in conns:
        name = str(c.get("name") or "?")
        i = inst.get(c.get("instance")) or {}
        local_as, remote_as = str(c.get("as") or i.get("as") or ""), str(c.get("remote.as") or "")
        role, ip = str(c.get("local.role") or ""), peer_ip(c)
        s = session_of(c, data["sessions"]) or {}
        up = yes(s.get("established"))
        seen_as = str(s.get("remote.as") or "")
        ibgp = role.startswith("ibgp")
        row = {"name": name, "remote": str(c.get("remote.address") or ""), "local_as": local_as, "remote_as": remote_as or seen_as, "role": role, "up": up,
               "disabled": yes(c.get("disabled")), "uptime": s.get("uptime") if up else "", "prefixes": int(s.get("prefix-count") or 0) if up else 0}
        rows.append(row)
        if row["disabled"]:
            continue
        find = f"/routing/bgp/connection set [find name=\"{name}\"] "
        # --- is it up? ---
        near = any(in_net(ip, x) for x in cidrs) if ip else True
        if not up:
            why, fix, cmd = [], "Check the address, AS number and MD5 key on both ends, and that TCP port 179 is let in on both.", ""
            note = notification(s.get("input.last-notification")) or notification(s.get("output.last-notification"))
            if yes(s.get("limit-exceeded")):
                why.append("The neighbor sent more prefixes than the limit allows. The session stays down until that's cleared.")
                fix, cmd = "Raise the limit if the number is right, then clear the flag.", f"/routing/bgp/session clear [find name=\"{s.get('name')}\"] flag=limit-exceeded"
            elif yes(s.get("stopped")):
                why.append("It was stopped by hand and stays down until that's cleared.")
                fix, cmd = "Clear the flag to start it again.", f"/routing/bgp/session clear [find name=\"{s.get('name')}\"] flag=stopped"
            elif not ibgp and ip and not near and not yes(c.get("multihop")):
                why.append(f"{ip} isn't on a network this router is connected to, so without multihop the session never starts.")
                fix, cmd = "Correct the address, or turn on multihop (on both ends) and set the local address.", find + "multihop=yes local.address=<this router's address>"
            elif data["pings"].get(ip) is False:
                why.append(f"{ip} doesn't answer a ping either, so the problem is probably the link or the route to it, not BGP.")
                fix = "Get the link or route to the neighbor working first."
            elif data["pings"].get(ip):
                why.append(f"{ip} answers a ping, so the link is fine: look at the BGP settings and the firewall on both ends.")
            if note:
                why.append(f"The last message said: {note}.")
            if yes(c.get("inactive")):
                why.append("RouterOS marks the connection as inactive.")
            add("fail", name, "The session is down", " ".join(why) or "The neighbor hasn't answered.", fix, cmd)
        elif 0 < seconds(s.get("uptime")) < 600:
            add("warn", name, "The session restarted recently", f"It has only been up for {s.get('uptime')}. If nobody changed anything, the link or the neighbor may be unstable.",
                "Check it again in an hour, and look at the router's log for BGP messages.")
        # --- AS numbers and role ---
        ras = remote_as or seen_as
        if not role:
            add("fail", name, "No role set", "RouterOS needs to know whether this is iBGP (same AS) or eBGP (another AS).", "Set the role.", find + f"local.role={'ibgp' if ras and ras == local_as else 'ebgp'}")
        elif ras and local_as and ibgp != (ras == local_as):
            add("fail", name, "The role doesn't fit the AS numbers", f"The role is {role}, but this router is AS {local_as} and the neighbor is AS {ras}.",
                f"{'Different AS numbers need an eBGP role' if ibgp else 'The same AS number needs an iBGP role'}.", find + f"local.role={'ebgp' if ibgp else 'ibgp'}")
        if not remote_as:
            add("warn", name, "Any AS number is accepted", "The neighbor's AS isn't set, so whoever answers on that address is accepted as it is.", "Set the AS you expect.",
                find + f"remote.as={seen_as or '<AS number>'}")
        if s.get("remote.id") and s.get("remote.id") == s.get("local.id"):
            add("fail" if ibgp else "info", name, "Both ends have the same router ID", f"Both use {s['remote.id']}.", "Give each router its own router ID.")
        # --- what comes in ---
        e = not ibgp
        inf, outf = c.get("input.filter"), c.get("output.filter-chain")
        if not inf:
            add("warn" if e else "info", name, "Every route the neighbor sends is accepted",
                "There's no input filter. A mistake at the other end (or someone else's) can take over this client's traffic, or fill the router's memory.",
                "Add an input filter that only accepts what you expect. The Route Filter wizard can do it.")
        # --- what goes out ---
        others = [x for x in active if x.get("name") != c.get("name")]
        redist = [x for x in str(c.get("output.redistribute") or "").split(",") if x]
        if not outf:
            if e and redist:
                add("fail", name, "Routes are redistributed without a filter", f"Everything from {', '.join(redist)} is sent to the neighbor, including networks that should stay private.",
                    "Add an output filter that only lets your own networks out.")
            elif e and others:
                add("fail" if ras and public_as(ras) else "warn", name, "Routes from other neighbors are passed on",
                    "There's no output filter, so routes learned from the other BGP neighbors go out to this one. Between two ISPs, that sends their traffic through this router (a route leak).",
                    "Add an output filter that only lets your own networks out.")
            elif e:
                add("warn", name, "No output filter", "Today only the listed networks are announced. When a second neighbor is added, its routes would go out here too.",
                    "Add an output filter that only lets your own networks out.")
        for chain, word, prop in ((inf, "input", "input.filter"), (outf, "output", "output.filter-chain")):
            if not chain:
                continue
            kind, dead = chain_kind(data["rules"], chain)
            if kind in ("missing", "empty"):
                add("fail", name, f"The {word} filter {chain} {'does not exist' if kind == 'missing' else 'has no active rules'}", "A filter without rules lets no route through.",
                    "Create the filter's rules, or correct the name.", f"/routing/filter/rule print where chain=\"{chain}\"")
            elif kind == "none":
                add("fail", name, f"The {word} filter {chain} blocks everything", "No rule that accepts a route is ever reached, and RouterOS rejects what's left at the end of a filter.",
                    f"Put an accept rule for the routes you want {'in' if word == 'input' else 'out'} above the reject.", f"/routing/filter/rule print where chain=\"{chain}\"")
            elif kind == "all" and e:
                add("warn", name, f"The {word} filter {chain} lets everything through", "It accepts every route, so it protects nothing.", "Only accept the networks you expect, and end with reject.")
            if dead and kind != "none":
                add("warn", name, f"Rules in {chain} that are never used", f"Rule {', '.join(map(str, dead[:8]))} comes after a rule that applies to every route.", "Move that rule to the end.")
        lst = c.get("output.network")
        if lst:
            entries = data["lists"].get(lst) or []
            if not entries:
                add("fail", name, f"The list of networks to announce ({lst}) is empty", "Nothing from it is announced.", "Add the networks to the address list.",
                    f"/ip/firewall/address-list add list=\"{lst}\" address=<network>")
            elif not yes(c.get("output.network-blackhole")) and version_tuple(data.get("version")) >= (7, 0):
                miss = [p for p in map(as_net, entries) if p and p in data["checked_routes"] and p not in data["routes"]]
                if miss:
                    add("warn", name, f"{len(miss)} listed network{'s' if len(miss) != 1 else ''} not announced",
                        f"BGP only announces a network when the router has an active route that is exactly the same. There is none for {', '.join(miss[:5])}{' ...' if len(miss) > 5 else ''}.",
                        "Correct the network, or let RouterOS add a blackhole route for it.", find + "output.network-blackhole=yes")
            if outf and chain_kind(data["rules"], outf)[0] in ("some", "all"):   # (missing or blocking everything: said above)
                way, blocked, unsure = Follow(data["rules"], data["lists"], ras, local_as), [], []
                sent = list(dict.fromkeys(p for p in map(as_net, entries) if p))[:200]
                for p in sent:
                    got, by = way.network(p, outf)
                    if got == {"reject"}:
                        blocked.append((p, by))
                    elif len(got) > 1:
                        unsure.append(p)
                if blocked:
                    every = len(blocked) == len(sent)
                    add("fail" if every else "warn", name, f"The output filter blocks {'every network' if every else f'{len(blocked)} of the {len(sent)} networks'} you announce",
                        f"They're in the list {lst}, but {outf} doesn't let them out, so the neighbor never learns them: "
                        + ", ".join(f"{p} ({f'rejected by rule {by}' if by else 'no rule accepts it'})" for p, by in blocked[:6]) + (" ..." if len(blocked) > 6 else "") + ".",
                        "Accept these networks in the filter, above any rule that rejects them - or take them off the list if they shouldn't go to this neighbor.",
                        f"/routing/filter/rule print where chain=\"{outf}\"")
                if unsure:
                    add("info", name, f"Couldn't tell whether the output filter lets {len(unsure)} network{'s' if len(unsure) != 1 else ''} out",
                        f"It depends on something that can't be seen from here, such as a route's source or RPKI state: {', '.join(unsure[:6])}{' ...' if len(unsure) > 6 else ''}.",
                        "Check on the neighbor whether it learns them.")
        elif not redist and c.get("output.default-originate", "never") == "never" and not others:
            add("info", name, "Nothing is announced", "The neighbor doesn't learn any network from this router. That's fine if you only need to receive routes.")
        if c.get("output.default-originate") == "always" and e:
            add("warn", name, "A default route is always sent", "The neighbor sends its internet traffic here, even when this router's own internet is down.", "Use if-installed, so it's withdrawn when there is none.",
                find + "output.default-originate=if-installed")
        # --- safety ---
        limit = str(c.get("input.limit-process-routes-ipv4") or "")
        if e and not limit:
            add("warn", name, "No limit on the number of routes", "If the neighbor sends a full internet table by mistake (over a million routes), a small router runs out of memory.",
                "Set a limit well above what you normally get. When it's passed, the session closes.", find + "input.limit-process-routes-ipv4=1000")
        elif limit.isdigit() and up and row["prefixes"] >= 0.8 * int(limit):
            add("warn", name, "Close to the route limit", f"{row['prefixes']} of {limit} routes. When the limit is passed, the session closes and stays down.", "Raise the limit.")
        if e and not c.get("tcp-md5-key"):
            add("info", name, "No MD5 key", "The session isn't protected against someone on the same network forging or resetting it.", "Agree on a key with the other end and set it on both.")
        ht = str(c.get("hold-time") or "")
        if ht == "infinity" or 0 < seconds(ht) < 10:
            add("warn", name, "Unusual hold time", "With no hold time, a dead neighbor is never noticed." if ht == "infinity" else f"{ht} is very short: a busy moment can drop the session.", "Use the default of 3 minutes, or BFD for quick detection.")
        if up and not row["prefixes"]:
            add("info", name, "Connected, but no routes received", "The neighbor sends nothing yet, or RouterOS hasn't updated the counter.", "Check what the other end announces.")
        if ip and not ibgp and near and yes(c.get("multihop")):
            add("info", name, "Multihop isn't needed", "The neighbor is directly connected. Without multihop, only a directly connected router can be this neighbor.", "Turn multihop off on both ends.", find + "multihop=no")
        if e and c.get("input.allow-as") not in (None, "", "0"):
            add("info", name, "Routes with our own AS are accepted", "That switches off BGP's loop protection. Some MPLS VPN setups need it; others don't.", "Remove it unless your provider asked for it.")
    for x in data["filter"]:
        ports = str(x.get("dst-port") or "").split(",")
        if x.get("chain") == "input" and x.get("action") == "accept" and x.get("protocol") in ("tcp", "6") and "179" in ports and not yes(x.get("disabled")) \
                and not any(x.get(k) for k in ("src-address", "src-address-list", "in-interface", "in-interface-list")):
            add("warn", "", "BGP is open to the whole internet", "A firewall rule lets anyone connect to TCP port 179.", "Limit the rule to the neighbors' addresses.")
    found.sort(key=lambda f: ORDER[f["sev"]])
    return {"configured": True, "connections": rows, "findings": found, "counts": {k: sum(f["sev"] == k for f in found) for k in ORDER}}
