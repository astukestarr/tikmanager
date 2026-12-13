"""Routing wizards (Router Wizard > BGP / OSPF / Route Filter) - EXPERIMENTAL. The settings and their RouterOS form are in
routingrules.py; this applies them.

The three share one engine because they share one risk: a wrong route or filter can send a client's traffic the wrong
way, or cut TikManager off from the router it just changed. So every build, whatever its kind:

  1. is checked against the live router first (right AS, address really on it, interface not already in OSPF ...),
  2. backs the router up,
  3. arms an undo timer ON THE ROUTER (a script + scheduler, like the firewall editor's) that removes the change by itself,
  4. makes the change, then watches that TikManager still reaches every router for a while, and only then keeps it.

Everything written carries the comment "TikManager BGP #<id>" / "TikManager OSPF #<id>" / "TikManager Filter #<id>", so a
build removes exactly what it added. The one thing changed on something TikManager didn't make - which filter a hand-made
BGP connection or OSPF instance uses - is remembered (state.devices[id].attach) and put back.

The MD5 / OSPF key is sealed by the vault apart from the settings; it is never returned, shown in a preview or logged.
"""
import ipaddress
import json
import re
import secrets
import threading
import time
import traceback

from routeros import BGP_TAG, OSPF_TAG, RouterError
from routingrules import (ALIST, CLEAN, CONN, FW, INST, KINDS, OAREA, OINST, OTPL, RULE, RoutingError, base_name, bgp_ends, bgp_objects,
                          command, device_ids, filter_objects, in_net, ospf_objects, quote, version_tuple, yes)

WATCH = 45            # seconds TikManager must keep reaching the routers before a change is kept
CLEAR_ORDER = (CONN, OTPL, OAREA, OINST, RULE, ALIST, FW)   # users before what they use
ATTACH = {("bgp", "in"): (CONN, "input.filter"), ("bgp", "out"): (CONN, "output.filter-chain"),
          ("ospf", "in"): (OINST, "in-filter-chain"), ("ospf", "out"): (OINST, "out-filter-chain")}


def tag_for(kind, build_id):
    return f"{KINDS[kind][1]} #{build_id}"


def undo_name(build_id):
    return f"tikmanager-routing-undo-{build_id}"


def undo_minutes(routers):
    return 5 if routers <= 4 else 10


# --- changing a router -----------------------------------------------------------------------------------------------
def put_objects(r, objects, tag):
    first = None
    if any(o.get("first") for o in objects):
        first = next((x.get(".id") for x in r.rt_list(FW) if x.get("dynamic") != "true"), None)
    for o in objects:
        if o.get("shared") and any(x.get("name") == o["body"]["name"] for x in r.rt_list(o["menu"])):
            continue
        body = {**o["body"], "comment": BGP_TAG if o.get("shared") else tag}
        if o.get("first") and first:
            body["place-before"] = first
        try:
            r.rt_add(o["menu"], body)
        except RouterError as e:
            if not o.get("optional") or "unknown parameter" not in str(e):
                raise
            r.rt_add(o["menu"], {k: v for k, v in body.items() if k not in o["optional"]})


def clear(r, tag, keep_chain=None):
    """Remove everything tagged `tag` (except the rules of keep_chain), and TikManager's BGP instance once nothing uses it."""
    for menu in CLEAR_ORDER:
        for x in r.rt_list(menu):
            if x.get("comment") == tag and x.get("dynamic") != "true" and not (menu == RULE and keep_chain and x.get("chain") == keep_chain):
                r.rt_del(menu, x[".id"])
    if tag.startswith(BGP_TAG):
        mine = [x for x in r.rt_list(INST) if x.get("comment") == BGP_TAG]
        used = {x.get("instance") for x in r.rt_list(CONN)} if mine else set()
        for x in mine:
            if x.get("name") not in used:
                r.rt_del(INST, x[".id"])


def attach(r, at, value):
    """Point a connection / instance at a filter chain ("" = none)."""
    x = next((x for x in r.rt_list(at["menu"]) if x.get("name") == at["name"] and x.get("dynamic") != "true"), None)
    if x and value:
        r.rt_set(at["menu"], x[".id"], {at["prop"]: value})
    elif x and x.get(at["prop"]):
        r.rt_unset(at["menu"], x[".id"], at["prop"])


def undo_script(tag, name, at=None):
    """What the router runs by itself if the change isn't kept: put a changed filter setting back, then remove what's tagged.
    Each line is parsed on its own ([:parse]), so one that a RouterOS version doesn't know can't stop the others."""
    lines = []
    if at:
        path, find = at["menu"].strip("/").replace("/", " "), f"[find where name={quote(at['name'])}]"
        if at.get("prev"):
            lines.append(f"/{path} set {find} {at['prop']}={quote(at['prev'])}")
        else:   # both spellings of "not set"
            lines += [f"/{path} set {find} !{at['prop']}", f"/{path} unset {find} value-name={at['prop']}"]
    lines += [f"/{m.strip('/').replace('/', ' ')} remove [find where comment={quote(tag)}]" for m in CLEAR_ORDER]
    body = "\n".join(':do {{ :local f [:parse "{}"]; $f }} on-error={{}}'.format(x.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")) for x in lines)
    return f'{body}\n/system scheduler remove [find where name="{name}"]\n/system script remove [find where name="{name}"]\n'


# --- the live router against the settings ------------------------------------------------------------------------------
def addresses(r):
    """[(cidr, interface)] of the router's enabled IPv4 addresses."""
    return [(a["address"], a.get("actual-interface") or a.get("interface") or "") for a in r.rt_list("/ip/address")
            if a.get("address") and not yes(a.get("disabled"))]


def facts(r):
    """What the wizard forms need from a live router - names, addresses and what's already set up. No secrets."""
    addrs = addresses(r)
    return {
        "interfaces": [{"name": i["name"], "type": i.get("type", ""), "running": yes(i.get("running")), "disabled": yes(i.get("disabled")),
                        "addresses": [a for a, n in addrs if n == i["name"]]}
                       for i in r.rt_list("/interface") if i.get("name") and not i["name"].startswith("tikmanager")],
        "bgp": [{"name": i.get("name"), "as": i.get("as"), "router_id": i.get("router-id") or ""} for i in r.rt_list(INST)],
        "connections": [{"name": c["name"], "remote": (c.get("remote.address") or "").split("/")[0], "as": c.get("remote.as") or "",
                         "in": c.get("input.filter") or "", "out": c.get("output.filter-chain") or "",
                         "wizard": str(c.get("comment") or "").startswith(BGP_TAG)} for c in r.rt_list(CONN) if c.get("name") and c.get("dynamic") != "true"],
        "ospf": [{"name": i["name"], "router_id": i.get("router-id") or "", "in": i.get("in-filter-chain") or "", "out": i.get("out-filter-chain") or "",
                  "wizard": str(i.get("comment") or "").startswith(OSPF_TAG)} for i in r.rt_list(OINST) if i.get("name")],
        "ospf_interfaces": sorted({i for t in r.rt_list(OTPL) for i in str(t.get("interfaces") or "").split(",") if i}),
    }


def check_bgp(r, e, tag):
    """(errors, warnings) for one end against the live router."""
    err, warn = [], []
    cidrs = [a for a, _ in addresses(r)]
    own = [c.split("/")[0] for c in cidrs]
    conns = r.rt_list(CONN)
    used = {c.get("instance") for c in conns if c.get("comment") != tag}
    inst = [i for i in r.rt_list(INST) if not yes(i.get("disabled")) and not (i.get("comment") == BGP_TAG and i.get("name") not in used)]
    ibgp = e["local_as"] == e["remote_as"]
    other = next((i for i in inst if str(i.get("as") or "") != str(e["local_as"])), None)
    same = next((i for i in inst if str(i.get("as") or "") == str(e["local_as"])), None)
    if other and not same:
        err.append(f"This router already runs BGP as AS {other.get('as')}. Use that as its AS - one router is one AS.")
    if same and same.get("router-id") and same["router-id"] != e["router_id"]:
        warn.append(f"This router's BGP already has the router ID {same['router-id']} - that one stays.")
    if e["local_addr"] and e["local_addr"] not in own:
        err.append(f"{e['local_addr']} isn't an address on this router.")
    if e["remote_addr"] in own:
        err.append(f"{e['remote_addr']} is this router's own address, not the neighbor's.")
    elif not e["multihop"] and not ibgp and not any(in_net(e["remote_addr"], c) for c in cidrs):
        err.append(f"{e['remote_addr']} isn't on a network this router is connected to. Check the address, or turn on \"more than one hop away\".")
    for c in conns:
        if c.get("comment") != tag and (c.get("remote.address") or "").split("/")[0] == e["remote_addr"] and not yes(c.get("disabled")):
            err.append(f"There is already a BGP connection to {e['remote_addr']} on this router ({c.get('name')}).")
    if e["networks"] and not e["blackhole"]:
        have = r.rt_routes(e["networks"])
        missing = [n for n in e["networks"] if n not in have]
        if missing:
            warn.append(f"No active route on this router is exactly {', '.join(missing[:5])}{' ...' if len(missing) > 5 else ''}, so "
                        f"{'it' if len(missing) == 1 else 'they'} won't be announced. Correct the network, or turn on \"announce even without a route\".")
    if not e["networks"] and e["originate"] == "never" and not e["pass_on"]:
        warn.append("Nothing is announced to the neighbor, so it won't learn a way back to this router's networks.")
    if e["receive"] == "internet":
        warn.append("The full internet table is over a million routes. Only take it on a router with plenty of memory (4 GB or more).")
    if e["receive"] == "all":
        warn.append("Every route the neighbor sends is accepted, including a default route. Only do this with a router you run yourself.")
    if e["pass_on"] and not ibgp:
        warn.append("Routes learned from other BGP neighbors are passed on to this one. Never do that towards an ISP: with two ISPs you'd carry traffic between them.")
    return err, warn


def check_ospf(r, m, tag, others):
    """others: link addresses of the other routers in the setup, to see that each link leads to one of them."""
    err, warn = [], []
    names, addrs = {i.get("name") for i in r.rt_list("/interface")}, addresses(r)
    on = lambda i: [a for a, n in addrs if n == i]
    for i in m["links"] + m["lans"]:
        if i not in names:
            err.append(f"There is no interface {i} on this router.")
        elif not on(i):
            err.append(f"{i} has no IP address, so OSPF can't run on it.")
    for t in r.rt_list(OTPL):
        both = sorted(set(str(t.get("interfaces") or "").split(",")) & set(m["links"] + m["lans"]))
        if t.get("comment") != tag and both and not yes(t.get("disabled")):
            err.append(f"{', '.join(both)} {'is' if len(both) == 1 else 'are'} already in an OSPF setup on this router.")
    for i in r.rt_list(OINST):
        if i.get("comment") != tag and not yes(i.get("disabled")) and str(i.get("version") or "2") == "2":
            warn.append(f"This router already runs OSPF ({i.get('name')}). This setup is separate: routes don't cross between the two.")
    for i in m["links"]:
        mine = on(i)
        if mine and others and not any(in_net(o.split("/")[0], a) for a in mine for o in others):
            warn.append(f"None of the other routers here has an address in {ipaddress.IPv4Interface(mine[0]).network} ({i}). That's fine if another OSPF router is there.")
    if not (m["default"] or m["lans"] or m["static"]):
        warn.append("This router shares no networks of its own, only its links.")
    return err, warn


def check_filter(r, c, st):
    t = c["target"]
    if t["type"] == "none":
        return [], ["The filter is only stored on the router. Nothing uses it until it's attached to a BGP connection or OSPF instance."]
    err, warn = [], []
    menu, prop = ATTACH[(t["type"], c["direction"])]
    x = next((x for x in r.rt_list(menu) if x.get("name") == t["name"]), None)
    if not x:
        err.append(f"There is no {'BGP connection' if t['type'] == 'bgp' else 'OSPF instance'} called {t['name']} on this router.")
    elif str(x.get("comment") or "").startswith((BGP_TAG, OSPF_TAG)):
        err.append(f"{t['name']} was made by the {'BGP' if t['type'] == 'bgp' else 'OSPF'} wizard, which has its own filters - change them there.")
    elif x.get(prop) and x[prop] != st.get("chain"):
        warn.append(f"{t['name']} now uses the filter {x[prop]}. This one replaces it; disabling this setup puts {x[prop]} back.")
    if c["final"] == "accept" and not c["rules"]:
        warn.append("This filter lets every route through.")
    return err, warn


# --- builds ---------------------------------------------------------------------------------------------------------------
class RoutingBuilds:
    def __init__(self, db, client_for, backups, vault, protect="", watch=WATCH):
        self.db, self.client_for, self.backups, self.vault = db, client_for, backups, vault
        self.protect, self.watch = protect, watch   # protect: TikManager's tunnel network - never learned from a neighbor
        self.busy = set()
        self.lock = threading.Lock()

    def row(self, build_id):
        return self.db.one("SELECT * FROM routing_builds WHERE id=?", (build_id,))

    def device(self, did):
        return self.db.one("SELECT * FROM devices WHERE id=?", (int(did),))

    def devices(self, org_id, kind, c):
        out = []
        for did in device_ids(kind, c) or [0]:
            d = self.device(did)
            if not d or d["org_id"] != org_id or d["state"] != "adopted":
                raise RoutingError("Pick an approved router of this client.")
            v = version_tuple(d["version"])
            if v and v < ((7, 20) if kind == "bgp" else (7, 0)):
                raise RoutingError(f"{d['name']} runs RouterOS {d['version']} - this wizard needs RouterOS {'7.20' if kind == 'bgp' else '7'} or newer.")
            out.append(d)
        return out

    def clean(self, b):
        """(settings, devices) from what the form sent; raises RoutingError with what's wrong."""
        if b.get("kind") not in KINDS:
            raise RoutingError("Unknown wizard.")
        try:
            c = CLEAN[b["kind"]](b.get("config") or {})
        except RoutingError:
            raise
        except (TypeError, AttributeError, KeyError, ValueError) as e:
            raise RoutingError(f"These settings can't be read ({e}).") from None
        return c, self.devices(int(b.get("org_id") or 0), b["kind"], c)

    def key(self, row):
        if not row or not row["key_blob"]:
            return ""
        return self.vault.open(row["key_blob"], row["key_alg"], f"routing:{row['id']}").decode()

    @staticmethod
    def clean_key(b):
        key = str(b.get("key") or "").strip()
        if key and not re.fullmatch(r"[A-Za-z0-9._~!@#%^*+=:/-]{6,64}", key):
            raise RoutingError("The key must be 6-64 letters, digits or . _ ~ ! @ # % ^ * + = : / -")
        return key

    def save(self, build_id, b, user):
        kind, key = b.get("kind"), self.clean_key(b)
        c, _ = self.clean(b)
        name, now = str(b.get("name") or "").strip()[:80] or KINDS[kind][0], time.time()
        with self.lock:   # an apply can't start (or be running) while its settings change under it
            if build_id:
                row = self.row(build_id)
                if not row or row["org_id"] != b["org_id"] or row["kind"] != kind:
                    raise RoutingError("This setup no longer exists.")
                if build_id in self.busy:
                    raise RoutingError("This setup is being changed right now - try again in a minute.")
                self.db.run("UPDATE routing_builds SET name=?, config=?, updated_at=? WHERE id=?", (name, json.dumps(c), now, build_id))
            else:
                build_id = self.db.run("""INSERT INTO routing_builds (org_id, kind, name, config, created_by, created_at, updated_at)
                                          VALUES (?,?,?,?,?,?,?)""", (b["org_id"], kind, name, json.dumps(c), user, now, now))
            if kind == "ospf" and c["auth"] and not key and not self.row(build_id)["key_blob"]:
                key = secrets.token_hex(16)
            if key:
                blob, alg = self.vault.seal(key.encode(), f"routing:{build_id}")
                self.db.run("UPDATE routing_builds SET key_blob=?, key_alg=? WHERE id=?", (blob, alg, build_id))
            elif b.get("clear_key"):
                self.db.run("UPDATE routing_builds SET key_blob=NULL, key_alg=NULL WHERE id=?", (build_id,))
        return build_id

    # --- what would change ---
    def plan(self, kind, c, devs, build_id, name, key, state, clients):
        """[{device, objects, errors, warnings, attach, chain}] - reads every router, changes nothing."""
        tag, out = tag_for(kind, build_id), []
        if kind == "bgp":
            for d, e in zip(devs, bgp_ends(c)):
                r = clients[d["id"]]
                err, warn = check_bgp(r, e, tag)
                out.append({"device": d, "objects": bgp_objects(e, build_id, name, key, r.rt_list(INST), self.protect), "errors": err, "warnings": warn})
        elif kind == "ospf":
            links = {d["id"]: [a for a, n in addresses(clients[d["id"]]) if n in m["links"]] for d, m in zip(devs, c["members"])}
            for d, m in zip(devs, c["members"]):
                err, warn = check_ospf(clients[d["id"]], m, tag, [a for k, v in links.items() if k != d["id"] for a in v])
                out.append({"device": d, "objects": ospf_objects(c, m, build_id, name, key, self.protect), "errors": err, "warnings": warn})
        else:
            d, r, t = devs[0], clients[devs[0]["id"]], c["target"]
            st = (state.get("devices") or {}).get(str(d["id"])) or {}
            err, warn = check_filter(r, c, st)
            base = base_name(name, build_id)
            chain = f"{base}-b" if st.get("chain") == base else base   # a changed filter is built beside the one in use, then swapped in
            at = None
            if t["type"] != "none" and not err:
                menu, prop = ATTACH[(t["type"], c["direction"])]
                live = next(x for x in r.rt_list(menu) if x.get("name") == t["name"]).get(prop) or ""
                ours = st.get("attach") and live and live == st.get("chain")   # what to put back later is what was there before us
                at = {"menu": menu, "name": t["name"], "prop": prop, "prev": st["attach"].get("prev") or "" if ours else live}
            out.append({"device": d, "objects": filter_objects(c, chain), "errors": err, "warnings": warn, "attach": at, "chain": chain})
        return out

    def preview(self, b):
        """Exactly what Apply would do, per router, as RouterOS commands - without changing anything."""
        c, devs = self.clean(b)
        kind, key = b["kind"], self.clean_key(b)
        row = self.row(int(b["id"])) if b.get("id") else None
        if b.get("id") and (not row or row["org_id"] != int(b["org_id"])):
            raise RoutingError("This setup no longer exists.")
        for d in devs:
            if not d["online"]:
                raise RoutingError(f"{d['name']} is offline - the preview reads the live router.")
        name, bid = str(b.get("name") or "").strip()[:80] or KINDS[kind][0], row["id"] if row else "new"
        has_key = key or (row and row["key_blob"] and not b.get("clear_key")) or kind == "ospf"
        out = []
        for p in self.plan(kind, c, devs, bid, name, "x" if has_key else "", json.loads(row["state"] or "{}") if row else {},
                           {d["id"]: self.client_for(d) for d in devs}):
            lines = [command(o, tag_for(kind, bid)) for o in p["objects"]]
            if p.get("attach"):
                lines.append(f"{p['attach']['menu']} set [find name={quote(p['attach']['name'])}] {p['attach']['prop']}={quote(p['chain'])}")
            out.append({"device": p["device"]["name"], "lines": lines, "errors": p["errors"], "warnings": p["warnings"]})
        return out

    # --- applying ---
    def _claim(self, build_id):
        with self.lock:
            if build_id in self.busy:
                return False
            self.busy.add(build_id)
            return True

    def _release(self, build_id):
        with self.lock:
            self.busy.discard(build_id)

    def _step(self, build_id, text):
        self.db.run("UPDATE routing_builds SET step=? WHERE id=?", (text[:120], build_id))

    def _state(self, build_id, state):
        self.db.run("UPDATE routing_builds SET state=? WHERE id=?", (json.dumps(state), build_id))

    def apply(self, build_id, user):
        if not self._claim(build_id):
            return False
        self.db.run("UPDATE routing_builds SET status='applying', last_error=NULL, step='Checking' WHERE id=?", (build_id,))

        def run():
            try:
                ok = self._apply(build_id, user)
            finally:
                self._release(build_id)
            if ok:
                self.check(build_id)
        threading.Thread(target=run, daemon=True, name=f"routing-{build_id}").start()
        return True

    def _take_off(self, r, tag, st):
        """Remove this build from one router: the filter setting back first, then the tagged objects."""
        st = st or {}
        for x in (st, st.get("old") or {}):
            at = x.get("attach")
            if at:
                cur = next((y for y in r.rt_list(at["menu"]) if y.get("name") == at["name"]), None)
                if cur and cur.get(at["prop"]) and cur[at["prop"]] in (st.get("chain"), (st.get("old") or {}).get("chain")):   # someone's later choice stays
                    attach(r, at, at.get("prev"))
        clear(r, tag)

    def _apply(self, build_id, user):
        row = self.row(build_id)
        kind, tag, undo = row["kind"], tag_for(row["kind"], build_id), undo_name(build_id)
        label, touched, state = KINDS[kind][0], [], json.loads(row["state"] or "{}")
        old = state.get("devices") or {}
        wait = 5
        try:
            c = json.loads(row["config"])
            devs = self.devices(row["org_id"], kind, c)
            wait = undo_minutes(len(devs))
            if state.get("sweep"):
                raise RoutingError("The last change is still being taken off a router that can't be reached. Try again when it's back online.")
            for d in devs:
                if not d["online"]:
                    raise RoutingError(f"{d['name']} is offline, so nothing was changed.")
            clients = {d["id"]: self.client_for(d) for d in devs}
            plans = self.plan(kind, c, devs, build_id, row["name"], self.key(row), state, clients)
            bad = [f"{p['device']['name']}: {e}" for p in plans for e in p["errors"]]
            if bad:
                raise RoutingError("Nothing was changed. " + " ".join(bad))
            for d in devs:
                self._step(build_id, f"Backing up {d['name']}")
                res = self.backups.run(d["id"], f"pre-{kind}", user or "routing-wizard")
                if not res.get("ok"):
                    raise RoutingError(f"Stopped before changing anything: the backup of {d['name']} failed ({res.get('detail')}).")
            for did in [k for k in old if int(k) not in clients]:   # routers taken out of this setup since it was applied
                gone = self.device(did)
                if gone:
                    if not gone["online"]:
                        raise RoutingError(f"Nothing was changed: {gone['name']} was taken out of this setup but is offline, so it can't be cleaned up.")
                    self._take_off(self.client_for(gone), tag, old[did])
                old.pop(did)
                self._state(build_id, {**state, "devices": old})
            pending = {}
            for p in plans:
                d, r = p["device"], clients[p["device"]["id"]]
                before = old.get(str(d["id"])) or {}
                now = {"attach": p.get("attach"), "chain": p.get("chain"), "old": before}
                self._step(build_id, f"Changing {d['name']}")
                pending[str(d["id"])] = now
                self._state(build_id, {"devices": old, "pending": pending})   # so a TikManager restart in the middle can still clean up
                r.undo_arm(undo, undo_script(tag, undo, p.get("attach")), f"{wait}m", what="routing")
                touched.append((d, r, now))
                if kind == "filter":
                    put_objects(r, p["objects"], tag)
                    b4 = before.get("attach")
                    if b4 and (not p.get("attach") or any(b4[k] != p["attach"][k] for k in ("menu", "name", "prop"))):
                        attach(r, b4, b4.get("prev"))   # it moved to another connection / direction
                    if p.get("attach"):
                        attach(r, p["attach"], p["chain"])
                    clear(r, tag, keep_chain=p["chain"])
                else:
                    clear(r, tag)
                    put_objects(r, p["objects"], tag)
            self._step(build_id, "Making sure TikManager still reaches the router" + ("s" if len(plans) > 1 else ""))
            self._watch(touched)
            for d, r, _ in touched:
                self._keep(d, r, undo)
            self.db.run("UPDATE routing_builds SET status='active', last_error=NULL, step=NULL, last_applied=?, state=? WHERE id=?",
                        (time.time(), json.dumps({"devices": {k: {"attach": v["attach"], "chain": v["chain"]} for k, v in pending.items()}}), build_id))
            for d in devs:
                self.db.event(d["id"], d["org_id"], f"{label} wizard applied", row["name"])
            self.db.audit(user, f"{label} wizard applied", row["name"], org_id=row["org_id"])
            return True
        except Exception as e:  # noqa: BLE001 - whatever went wrong, the routers must not be left half-changed
            known = isinstance(e, (RoutingError, RouterError))
            if not known:
                traceback.print_exc()
            msg = str(e) if known else f"Error: {e}"
            left = self._roll_back(touched, tag, undo)
            if left:
                msg += f" {', '.join(d['name'] for d, _ in left)} can't be reached to take the change off - the router does that by itself within {wait} minutes."
            elif touched:
                msg += " The change was taken off again."
            done = {str(d["id"]) for d, _, _ in touched}
            # an earlier version of this setup stays on the routers that weren't reached yet - keep knowing about those
            # (nothing touched: the version applied before is still on its routers, and still the one that counts)
            self.db.run("UPDATE routing_builds SET status=?, last_error=?, step=NULL, state=?, live=NULL WHERE id=?",
                        ("active" if old and not touched else "failed", msg[:700], json.dumps({"devices": {k: v for k, v in old.items() if k not in done},
                                                "sweep": {str(d["id"]): st for d, st in left} or (state.get("sweep") or {})}), build_id))
            self.db.audit(user, f"{label} wizard failed", row["name"], org_id=row["org_id"], detail=msg[:300])
            return False

    def _watch(self, touched):
        end, misses = time.time() + self.watch, {}
        while True:
            for d, r, _ in touched:
                try:
                    r.alive()
                    misses[d["id"]] = 0
                except RouterError:
                    misses[d["id"]] = misses.get(d["id"], 0) + 1
                    if misses[d["id"]] >= 3:
                        raise RoutingError(f"TikManager lost contact with {d['name']} after the change.") from None
            if time.time() >= end and not any(misses.values()):
                return
            time.sleep(min(5, max(0.2, self.watch / 8)))

    def _keep(self, d, r, undo):
        for _ in range(3):
            try:
                r.undo_cancel(undo)
                return
            except RouterError:
                time.sleep(2)
        raise RoutingError(f"{d['name']} stopped answering before the change could be kept.")

    def _roll_back(self, touched, tag, undo):
        """Take the change off every router it was made on. Returns [(device, state)] of those that couldn't be reached."""
        left = []
        for d, r, st in touched:
            try:
                self._take_off(r, tag, st)
                r.undo_cancel(undo)
            except RouterError:
                left.append((d, st))
        return left

    def disable(self, build_id, user, delete=False):
        if not self._claim(build_id):
            return False
        self.db.run("UPDATE routing_builds SET status='applying', step='Removing' WHERE id=?", (build_id,))

        def run():
            try:
                self._disable(build_id, user, delete)
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                self.db.run("UPDATE routing_builds SET status='failed', step=NULL, last_error=? WHERE id=?", (f"Error: {e}"[:500], build_id))
            finally:
                self._release(build_id)
        threading.Thread(target=run, daemon=True, name=f"routing-off-{build_id}").start()
        return True

    def _disable(self, build_id, user, delete):
        row = self.row(build_id)
        tag, errs, label = tag_for(row["kind"], build_id), [], KINDS[row["kind"]][0]
        state = json.loads(row["state"] or "{}")
        was, sweep = state.get("devices") or {}, state.get("sweep") or {}
        for did in sorted({*was, *sweep}):
            d = self.device(did)
            if d:   # one that's no longer in TikManager can't be reached: nothing to do
                try:
                    r = self.client_for(d)
                    self._take_off(r, tag, sweep.get(did) or was.get(did))
                    r.undo_cancel(undo_name(build_id))
                    self.db.event(d["id"], d["org_id"], f"{label} wizard removed", row["name"])
                except RouterError as e:
                    errs.append(f"{d['name']}: {e}")
                    continue
            was.pop(did, None)
            sweep.pop(did, None)
        if delete and not errs:
            self.db.run("DELETE FROM routing_builds WHERE id=?", (build_id,))
        else:
            self.db.run("UPDATE routing_builds SET status=?, last_error=?, step=NULL, live=NULL, state=? WHERE id=?",
                        ("failed" if errs else "disabled", "Not removed everywhere. " + " ".join(errs)[:500] if errs else None,
                         json.dumps({"devices": was, "sweep": sweep}), build_id))
        self.db.audit(user, f"{label} wizard {'deleted' if delete and not errs else 'disabled'}", row["name"], org_id=row["org_id"], detail="; ".join(errs)[:300])

    # --- is it working? ---
    def check(self, build_id):
        row = self.row(build_id)
        if not row or build_id in self.busy:
            return
        state = json.loads(row["state"] or "{}")
        if row["status"] == "failed" and state.get("sweep"):
            return self._sweep(row)
        if row["status"] != "active":
            return
        kind, c, tag, live = row["kind"], json.loads(row["config"]), tag_for(row["kind"], build_id), []
        for did, st in (state.get("devices") or {}).items():
            d = self.device(did)
            if not d:
                continue
            x = {"device": d["name"], "device_id": d["id"], "ok": None, "text": "Offline"}
            if d["online"]:
                try:
                    x.update(self._look(kind, c, d, self.client_for(d), tag, st))
                except RouterError as e:
                    x["text"] = f"Couldn't read it: {e}"[:200]
            live.append(x)
        self.db.run("UPDATE routing_builds SET live=?, checked_at=? WHERE id=? AND status='active'", (json.dumps(live), time.time(), build_id))

    def _look(self, kind, c, d, r, tag, st):
        if kind == "bgp":
            if not any(x.get("comment") == tag for x in r.rt_list(CONN)):
                return {"ok": False, "text": "The connection is no longer on the router - apply again."}
            e = next((e for e in bgp_ends(c) if e["device_id"] == d["id"]), None)
            s = next((s for s in r.bgp_sessions() if e and (s.get("remote.address") or "").split("%")[0].split("/")[0] == e["remote_addr"]), None)
            if s and yes(s.get("established")):
                return {"ok": True, "text": f"Connected for {s.get('uptime') or '?'}, {s.get('prefix-count') or 0} routes received"}
            return {"ok": False, "text": "Not connected" + ("" if s else " - the neighbor hasn't answered")}
        if kind == "ospf":
            base = next((x["name"] for x in r.rt_list(OINST) if x.get("comment") == tag), None)
            if not base:
                return {"ok": False, "text": "The OSPF setup is no longer on the router - apply again."}
            nb = [n for n in r.rt_list("/routing/ospf/neighbor") if n.get("instance") == base]
            full = [n for n in nb if str(n.get("state") or "").lower() == "full"]
            return {"ok": bool(full), "text": f"{len(full)} of {len(nb)} neighbors fully connected" if nb else "No OSPF neighbors yet"}
        rules = [x for x in r.rt_list(RULE) if x.get("comment") == tag]
        if not rules:
            return {"ok": False, "text": "The filter is no longer on the router - apply again."}
        at = st.get("attach")
        if not at:
            return {"ok": True, "text": f"{len(rules)} rules stored as {st.get('chain')}, not attached to anything"}
        x = next((x for x in r.rt_list(at["menu"]) if x.get("name") == at["name"]), None)
        if not x or x.get(at["prop"]) != st.get("chain"):
            return {"ok": False, "text": f"{at['name']} no longer uses this filter - it was changed on the router."}
        return {"ok": True, "text": f"{len(rules)} rules, used by {at['name']}"}

    def _sweep(self, row):
        """A router that was cut off is back: its own timer should have undone the change - make sure nothing is left."""
        if not self._claim(row["id"]):
            return
        try:
            state = json.loads(self.row(row["id"])["state"] or "{}")
            left = {}
            for did, st in (state.get("sweep") or {}).items():
                d = self.device(did)
                if d:
                    try:
                        r = self.client_for(d)
                        self._take_off(r, tag_for(row["kind"], row["id"]), st)
                        r.undo_cancel(undo_name(row["id"]))
                    except RouterError:
                        left[did] = st
            state["sweep"] = left
            self._state(row["id"], state)
            if not left:
                self.db.run("UPDATE routing_builds SET last_error=substr(last_error, 1, 600) || ' It has been taken off.' WHERE id=?", (row["id"],))
        finally:
            self._release(row["id"])

    def loop(self):
        while True:
            time.sleep(60)
            for v in self.db.q("SELECT id FROM routing_builds WHERE status IN ('active','failed')"):
                try:
                    self.check(v["id"])
                except Exception:  # noqa: BLE001
                    traceback.print_exc()

    def start(self):
        # stopped in the middle of a change: the routers' own timers take it off, and the sweep makes sure
        for row in self.db.q("SELECT id, state FROM routing_builds WHERE status='applying'"):
            st = json.loads(row["state"] or "{}")
            pend = st.get("pending") or {}
            self.db.run("UPDATE routing_builds SET status='failed', step=NULL, state=?, last_error=? WHERE id=?",
                        (json.dumps({"devices": {k: v for k, v in (st.get("devices") or {}).items() if k not in pend},
                                     "sweep": {**(st.get("sweep") or {}), **pend}}),
                         "TikManager restarted during this change, so it is being taken off the router. Apply it again after that." if pend
                         else "TikManager restarted before anything was changed. Apply it again.", row["id"]))
        threading.Thread(target=self.loop, daemon=True, name="routing-builds").start()
