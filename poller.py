"""Polls every adopted router over its tunnel about once a minute: status, interfaces, traffic rate; records online/offline
changes as events and keeps a week of metrics for the charts."""
import json
import re
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

from routeros import RouterError, RouterOS, SimRouter, _dur_s, is_radio_iface
from security import derive

POLL_SECONDS = 60
OFFLINE_AFTER = 3   # consecutive failed polls before a router counts as offline (~3 min; a single slow poll isn't an outage)
CHART_TYPES = {"ether", "vlan", "bridge", "wlan", "wifi", "lte", "pppoe-out", "wg", "sstp-out", "ovpn-out", "l2tp-out", "bond"}
KEEP_METRICS = 7 * 86400
INVENTORY_SECONDS = 15 * 60
HEALTH_SECONDS = 300
ISP_RE = re.compile(r"\b(isp|wan|internet|starlink|dsl|lte|5g)\d*\b", re.I)
KEEP_HEALTH = 30 * 86400


class Poller:
    def __init__(self, db, s, key):
        self.db, self.s, self.key = db, s, key
        self._prev = {}   # device id -> (time, rx, tx) for rate calculation
        self.thumbs = None   # thumbs.Thumbs, set by the server
        self._prev_if = {}   # device id -> {interface: (time, rx bytes, tx bytes)}
        self._gps = {}   # device id -> when its GPS was last read (every 6 hours)
        self._tls_down, self._tls_said = {}, {}   # device id -> when HTTPS last failed / when that was last recorded
        self._fails = {}   # device id -> consecutive failed polls (flap damping: one slow/busy poll isn't an outage)
        self._last_prune = 0

    def api_password(self, d):
        """The router's TikManager API/user password (same one the client authenticates with) - e.g. for a btest login."""
        return derive(self.key, f"router-api:{d['id']}")

    def client(self, d):
        if self.s.dev:
            return SimRouter(d["id"], d["name"])
        tls = d.get("api_tls_port")
        # HTTPS failed just now: HTTP first for 10 minutes - and HTTPS again at once if HTTP is refused (WebFig over HTTP off)
        recent = time.time() - self._tls_down.get(d["id"], 0) <= 600
        cl = RouterOS(d["tunnel_ip"], "tikmanager", derive(self.key, f"router-api:{d['id']}"), port=d.get("api_port") or 80, tls_port=tls,
                      tls_fp=d.get("api_tls_fp") or None, http_first=bool(tls and recent))
        if tls:
            cl.on_https_back = lambda d=d: self._tls_down.pop(d["id"], None)
            cl.on_fallback = lambda why, d=d: self._tls_fallback(d, why)
            cl.on_tls_seen = lambda fp, d=d: self._tls_first(d, fp)
            cl.on_cert_changed = lambda fp, d=d: self._tls_changed(d, fp)
        return cl

    def _tls_first(self, d, fp):
        """No pinned certificate yet (switched before pinning): trust this one from now on."""
        if self.db.run("UPDATE devices SET api_tls_fp=? WHERE id=? AND (api_tls_fp IS NULL OR api_tls_fp='')", (fp, d["id"])) is not None:
            d["api_tls_fp"] = fp

    def _tls_changed(self, d, fp):
        """A different HTTPS certificate: keep it aside for a technician to trust, and say so once per new certificate."""
        cur = self.db.one("SELECT api_tls_new FROM devices WHERE id=?", (d["id"],)) or {}
        if cur.get("api_tls_new") != fp:
            self.db.run("UPDATE devices SET api_tls_new=? WHERE id=?", (fp, d["id"]))
            self.db.event(d["id"], d["org_id"], "https certificate changed",
                          f"The router's HTTPS certificate changed (now SHA-256 {fp}, trusted {d.get('api_tls_fp')}). TikManager won't use it - or fall "
                          "back to HTTP - until a technician trusts it on the router's Settings tab. Expected if the certificate was renewed or replaced; "
                          "if nobody changed it, find out why first.")

    def _tls_fallback(self, d, why):
        """HTTPS to a router that's set to use it didn't connect, and the client went on over HTTP: say so (every 6 hours at most)."""
        first = d["id"] not in self._tls_down
        last = self._tls_said.get(d["id"], 0)
        self._tls_down[d["id"]] = time.time()
        if first or time.time() - last > 6 * 3600:
            self._tls_said[d["id"]] = time.time()
            self.db.event(d["id"], d["org_id"], "https fallback",
                          f"HTTPS to the router didn't connect ({why[:150]}) - TikManager used HTTP instead. Check www-ssl on the router "
                          "(on, certificate, port), or switch the router back to HTTP on its Settings tab.")

    @staticmethod
    def isp_links(ifaces, chosen=None):
        """The router's internet (ISP) links: the interfaces picked on its page, else those whose comment says ISP / WAN /
        internet / Starlink / DSL / LTE / 5G, PPPoE clients and LTE modems; else the one the default route uses (or ether1)."""
        if chosen:
            return [i for i in ifaces if i.get("name") in chosen]
        auto = [i for i in ifaces if ISP_RE.search(i.get("comment") or "") or i.get("type") in ("pppoe-out", "lte")]
        return auto or [i for i in ifaces if i.get("default_route")] or [i for i in ifaces if i.get("name") == "ether1"]

    def track_isp(self, d, ifaces, now):
        """Each internet link's state; events when one goes down, comes back or changes its address."""
        try:
            chosen = json.loads(d.get("isp_ifaces") or "null")
            old = json.loads(d.get("isp_state") or "{}")
        except ValueError:
            chosen, old = None, {}
        new = {}
        for i in self.isp_links(ifaces, chosen):
            if i.get("disabled"):
                continue   # an admin-disabled interface is a decommissioned link, not a down internet link
            n, up, addr = i["name"], bool(i.get("running")), i.get("ip") or ""
            o = old.get(n)
            # Only treat it as a real internet link once we've seen it up at least once. A link that has never been
            # up (no prior "up" history and no address ever) is a not-ready PPPoE, an empty or bridged port, or a
            # mislabeled interface - not an outage - so don't track or alarm it until it actually comes up. A genuine
            # link that is down now but was up before this check shipped is kept, seeded from its last-known address.
            ever = up or bool((o or {}).get("ever_up")) or bool((o or {}).get("addr"))
            if not up and not ever:
                continue
            label = f"{n}" + (f" ({i['comment']})" if i.get("comment") else "")
            if o and o["up"] != up:
                self.db.event(d["id"], d["org_id"], "link up" if up else "link down",
                              f"Internet link {label} is {'back up' if up else 'down'}" + (f" - address {addr}" if up and addr else ""))
            elif o and up and o.get("addr") and addr and addr != o["addr"]:
                self.db.event(d["id"], d["org_id"], "link address", f"Internet link {label} changed address: {o['addr']} -> {addr}")
            new[n] = {"up": up, "addr": addr or (o or {}).get("addr", ""), "since": o["since"] if o and o["up"] == up else now,
                      "comment": i.get("comment") or "", "type": i.get("type") or "", "active": bool(i.get("default_route")),
                      "ever_up": bool(ever)}
        self.db.run("UPDATE devices SET isp_state=? WHERE id=?", (json.dumps(new), d["id"]))

    def track_bgp(self, d, cl, now):
        """Only on routers that run BGP: an enabled BGP instance (RouterOS 7.20+), or - on versions without instances -
        configured connections. For each enabled connection to one peer (not a listening range), is a session
        established? (A connection is the configured peer; its session is the live state, missing while the peer never
        answers.) Events when one goes down or comes back; NULL state when the router has no BGP."""
        try:
            inv = json.loads(d.get("vpn_inv") or "null") or {}
            old = json.loads(d.get("bgp_state") or "{}") or {}
        except ValueError:
            inv, old = {}, {}
        yes = lambda v: str(v).lower() in ("true", "yes")
        inst = inv.get("/routing/bgp/instance") or []

        def peer_ip(addr):   # "10.10.7.100/32" is one peer; "10.20.0.0/16" is a listening range (dynamic peers) - None
            ip, _, pfx = str(addr or "").partition("/")
            return ip if not pfx or pfx == ("128" if ":" in ip else "32") else None
        conns = [c for c in inv.get("/routing/bgp/connection") or [] if not yes(c.get("disabled")) and peer_ip(c.get("remote.address"))]
        live = {i.get("name") for i in inst if not yes(i.get("disabled"))}
        if inst:   # 7.20+: only connections of an enabled instance count
            conns = [c for c in conns if not c.get("instance") or c.get("instance") in live]
        if not conns or (inst and not live):
            if d.get("bgp_state"):
                self.db.run("UPDATE devices SET bgp_state=NULL, bgp_at=NULL WHERE id=?", (d["id"],))
            return
        try:
            sessions = cl.bgp_sessions()
        except RouterError:
            return   # keep the last known state
        new = {}
        for c in conns:
            ra = peer_ip(c.get("remote.address"))
            name = c.get("name") or ra
            s = next((x for x in sessions if x.get("name") == name or str(x.get("name") or "").startswith(name + "-")), None) \
                or next((x for x in sessions if ra and str(x.get("remote.address") or "").split(":")[0] == ra), None)
            up = bool(s) and yes(s.get("established"))
            o = old.get(name)
            secs = _dur_s((s or {}).get("uptime")) if up else None
            drops, bounced = self._drops(o, up, secs, now)
            peer = f"{name} ({ra}" + (f", AS {c.get('remote.as')}" if c.get("remote.as") else "") + ")"
            if o and o.get("up") != up:
                self.db.event(d["id"], d["org_id"], "bgp up" if up else "bgp down", f"BGP peer {peer} is {'established again' if up else 'down'}")
            elif bounced:
                self.db.event(d["id"], d["org_id"], "bgp restarted", f"BGP peer {peer} dropped and came back within a minute")
            new[name] = {"up": up, "remote": ra, "as": c.get("remote.as") or (s or {}).get("remote.as") or "", "role": c.get("local.role") or "",
                         "since": now - secs if bounced else o["since"] if o and o.get("up") == up and o.get("since") else now, "drops": drops, "uptime": (s or {}).get("uptime") or "",
                         "prefixes": (s or {}).get("prefix-count") or "", "comment": c.get("comment") or ""}
        self.db.run("UPDATE devices SET bgp_state=?, bgp_at=? WHERE id=?", (json.dumps(new), now, d["id"]))

    @staticmethod
    def _drops(o, up, secs, now):
        """A neighbor's drops in the last hour: ([times], did it drop and come back between two polls?). o: what we knew at
        the last poll; secs: how long the router says it has been up - going backwards means it restarted in between."""
        drops, bounced = [t for t in (o or {}).get("drops") or [] if t > now - 3600], False
        if o and o.get("up"):
            was = _dur_s(o.get("uptime"))
            bounced = bool(up and secs is not None and was is not None and secs < was)
            if bounced or not up:
                drops.append(now)
        return drops, bounced

    def track_ospf(self, d, cl, now, ifaces=()):
        """Only on routers that run OSPF. OSPF has no list of who should be there - routers find each other - so every
        neighbor that was once connected is remembered, and one that goes missing is down until it's back or someone
        says to stop watching it (forget_ospf). Connected: Full, or 2-Way (normal between two routers that are
        neither's designated router). One stuck on the way there counts as down too. Switched off here on purpose
        (instance or interface disabled): no longer watched."""
        try:
            inv = json.loads(d.get("vpn_inv") or "null") or {}
        except ValueError:
            inv = {}
        if not (d.get("ospf_state") or any(str(i.get("disabled")).lower() not in ("true", "yes") for i in inv.get("/routing/ospf/instance") or [])):
            return
        try:
            inst, rows = cl.ospf_neighbors()
        except RouterError:
            return   # keep the last known state
        if not inst:
            self.db.run("UPDATE devices SET ospf_state=NULL, ospf_at=NULL WHERE id=?", (d["id"],))
            return
        try:   # read now, not from d: someone may have pressed Stop watching since the poll began
            old = json.loads((self.db.one("SELECT ospf_state FROM devices WHERE id=?", (d["id"],)) or {}).get("ospf_state") or "{}") or {}
        except ValueError:
            old = {}
        off = {i.get("name") for i in ifaces if i.get("disabled")}
        new, spots = {}, set()
        for r in rows:
            addr, _, via = str(r.get("address") or "").partition("%")
            iface, rid = r.get("interface") or via, str(r.get("router-id") or "")
            if not rid or rid == "0.0.0.0":
                continue
            key = f"{r.get('instance') or ''}/{rid}/{iface}"
            state = str(r.get("state") or "")
            up = re.sub(r"[^a-z0-9]", "", state.lower()) in ("full", "2way", "twoway")
            o = old.get(key)
            secs = _dur_s(r.get("adjacency")) if up else None
            drops, bounced = self._drops(o, up, secs, now)
            name = (o or {}).get("router") or self._ospf_router(d, addr)
            who = f"{rid}{f' - {name}' if name else ''} on {iface or 'an unknown interface'}"
            if o and o.get("up") != up and (o.get("seen") or up):
                self.db.event(d["id"], d["org_id"], "ospf up" if up else "ospf down", f"OSPF neighbor {who} is {'connected again' if o.get('seen') else 'connected'}" if up else f"OSPF neighbor {who} is down (state {state or 'unknown'})")
            elif bounced:
                self.db.event(d["id"], d["org_id"], "ospf restarted", f"OSPF neighbor {who} dropped and came back within a minute")
            new[key] = {"id": rid, "router": name, "up": up, "state": state, "address": addr, "iface": iface, "area": r.get("area") or "", "instance": r.get("instance") or "",
                        "since": now - secs if bounced else o["since"] if o and o.get("up") == up and o.get("since") else now, "drops": drops,
                        "uptime": r.get("adjacency") or "", "seen": up or bool((o or {}).get("seen"))}
            spots.add((r.get("instance") or "", iface, addr))
        for key, o in old.items():
            if key in new or not o.get("seen") or o.get("instance") not in inst or o.get("iface") in off:
                continue   # still there / never connected / switched off here
            if (o.get("instance"), o.get("iface"), o.get("address")) in spots:
                continue   # the same neighbor with a new router ID
            if o.get("up"):
                self.db.event(d["id"], d["org_id"], "ospf down", f"OSPF neighbor {o['id']}{' - ' + o['router'] if o.get('router') else ''} on {o.get('iface')} is down (no longer answering)")
            new[key] = {**o, "up": False, "state": "", "uptime": "", "drops": self._drops(o, False, None, now)[0], "since": now if o.get("up") or not o.get("since") else o["since"]}
        self.db.run("UPDATE devices SET ospf_state=?, ospf_at=? WHERE id=?", (json.dumps(new), now, d["id"]))

    def _ospf_router(self, d, addr):
        """The name of this client's router that has this address, or "" - a router ID alone tells nobody much."""
        if not addr:
            return ""
        x = self.db.one("SELECT name FROM devices WHERE state='adopted' AND id<>? AND org_id IS ? AND instr(networks, ?) > 0", (d["id"], d["org_id"], f'"{addr}/'))
        return x["name"] if x else ""

    def forget_ospf(self, d, key):
        """Stop watching a neighbor that's gone for good. True if it was a down one; it's picked up again if it ever returns."""
        st = json.loads(d.get("ospf_state") or "{}") or {}
        if key not in st or st[key].get("up"):
            return False
        gone = st.pop(key)
        self.db.run("UPDATE devices SET ospf_state=? WHERE id=?", (json.dumps(st), d["id"]))
        return gone

    def check_bgp(self, d):
        """Check now (router page): read the BGP settings and the sessions straight away instead of waiting for the poll."""
        cl = self.client(d)
        self.collect_vpns(d, cl)
        d = self.db.one("SELECT * FROM devices WHERE id=?", (d["id"],)) or d
        self.track_bgp(d, cl, time.time())
        return self.db.one("SELECT bgp_state, bgp_at FROM devices WHERE id=?", (d["id"],))

    def check_reboot(self, d, st, now):
        """A restart between two polls shows as uptime going back (also when it was too quick to look offline)."""
        new, old = _dur_s(st.get("uptime")), _dur_s(d.get("uptime"))
        if new is None or old is None or not d.get("last_seen"):
            return
        if new + 90 < old + (now - d["last_seen"]):
            at = now - new
            upgrading = self.db.one("SELECT 1 FROM upgrades WHERE device_id=? AND (status='running' OR finished_at > ?)", (d["id"], now - 1800))
            requested = (d.get("reboot_req") or 0) > now - 1800   # someone pressed Reboot in TikManager in the last half hour
            why = "upgrade" if upgrading else "requested" if requested else "unexpected"
            self.db.run("UPDATE devices SET last_reboot=?, last_reboot_why=?, reboot_req=NULL WHERE id=?", (at, why, d["id"]))
            was = f"{old // 86400}d {old % 86400 // 3600}h" if old >= 86400 else f"{old // 3600}h {old % 3600 // 60}m"
            self.db.event(d["id"], d["org_id"], "rebooted", f"Restarted at {time.strftime('%Y-%m-%d %H:%M', time.localtime(at))}"
                          + (" (upgrade)" if upgrading else " (requested)" if requested else f" - it had been up {was}"))

    @staticmethod
    def wan_counters(ifaces):
        wan = [i for i in ifaces if "wan" in (i.get("comment") or "").lower()] or [i for i in ifaces if i.get("name") == "ether1"]
        return sum(i.get("rx", 0) for i in wan), sum(i.get("tx", 0) for i in wan)

    def poll_one(self, d):
        now = time.time()
        was_online = bool(d["online"])   # d is re-read further down (after online=1 is saved), so remember it now
        try:
            st = self.client(d).status()
        except RouterError as e:
            # Flap damping: a single slow or busy poll over the tunnel isn't an outage. Only mark the router offline (and
            # log the event the uptime bar is built from) after OFFLINE_AFTER consecutive misses, so a momentary hiccup
            # doesn't show as downtime. The error is still recorded each time for the router page.
            fails = self._fails.get(d["id"], 0) + 1
            self._fails[d["id"]] = fails
            self.db.run("UPDATE devices SET last_poll=?, last_error=? WHERE id=?", (now, str(e)[:300], d["id"]))
            if fails >= OFFLINE_AFTER and d["online"]:
                self.db.run("UPDATE devices SET online=0 WHERE id=?", (d["id"],))
                self.db.event(d["id"], d["org_id"], "offline", str(e)[:300])
            return
        self._fails.pop(d["id"], None)   # a good poll clears the miss streak
        rx, tx = self.wan_counters(st["interfaces"])
        rx_bps = tx_bps = None
        prev = self._prev.get(d["id"])
        if prev and now > prev[0] and rx >= prev[1] and tx >= prev[2]:   # average over the last minute from the byte counters
            rx_bps, tx_bps = (rx - prev[1]) * 8 / (now - prev[0]), (tx - prev[2]) * 8 / (now - prev[0])
        self._prev[d["id"]] = (now, rx, tx)
        wan = [i for i in st["interfaces"] if "wan" in (i.get("comment") or "").lower()] or [i for i in st["interfaces"] if i.get("name") == "ether1"]
        if wan and all(i.get("rx_bps") is not None and i.get("tx_bps") is not None for i in wan):   # prefer the router's own live rate
            rx_bps, tx_bps = sum(i["rx_bps"] for i in wan), sum(i["tx_bps"] for i in wan)
        self.db.run("UPDATE devices SET wan_ip=?, networks=?, hdd_free=?, hdd_total=?, bad_blocks=?, fw_current=?, fw_upgrade=?, fw_factory=? WHERE id=?",
                    (st.get("wan_ip"), json.dumps(st.get("networks") or []), st.get("hdd_free"), st.get("hdd_total"), st.get("bad_blocks"), st.get("fw_current"), st.get("fw_upgrade"),
                     st.get("fw_factory") or None, d["id"]))
        # the name follows the router's identity unless someone renamed it in TikManager
        self.db.run("""UPDATE devices SET online=1, last_poll=?, last_seen=?, last_error=NULL, identity=?, model=?, serial=COALESCE(?, serial),
                       version=?, board=?, uptime=?, cpu=?, mem_used=?, mem_total=?, interfaces=?,
                       name=CASE WHEN name_custom=0 AND COALESCE(?, '') <> '' THEN ? ELSE name END WHERE id=?""",
                    (now, now, st["identity"], st["model"], st["serial"], st["version"], st["board"], st["uptime"], st["cpu"],
                     st["mem_used"], st["mem_total"], json.dumps(st["interfaces"]), st["identity"], st["identity"], d["id"]))
        self.check_reboot(d, st, now)
        self.track_isp(d, st["interfaces"], now)
        cl = self.client(d)
        # location from the router's own GPS (if it has one) - never over a location someone entered by hand
        if d.get("loc_source") != "manual" and hasattr(cl, "gps") and now - self._gps.get(d["id"], 0) > 6 * 3600:
            self._gps[d["id"]] = now
            try:
                fix = cl.gps()
            except RouterError:
                fix = None
            if fix:
                self.db.run("UPDATE devices SET lat=?, lon=?, loc_source='gps', location=COALESCE(location, 'GPS') WHERE id=? AND "
                            "COALESCE(loc_source, '') <> 'manual'", (round(fix[0], 6), round(fix[1], 6), d["id"]))
        # Latency/loss is an internet-reachability ping. Skip it on devices with no default route (L2 switches, internal
        # routers) - they can't reach the ping target, which would otherwise read as a permanent false 100% packet loss.
        has_net = bool(st.get("wan_ip")) or any(i.get("default_route") for i in (st.get("interfaces") or []))
        if has_net and hasattr(cl, "ping"):
            try:
                latency, loss = cl.ping(d.get("ping_target") or getattr(self.s, "ping_target", "") or "1.1.1.1")
            except RouterError:
                latency, loss = None, None
        else:
            latency, loss = None, None
        self.db.run("INSERT INTO metrics (device_id, ts, cpu, mem_pct, rx_bps, tx_bps, latency, loss) VALUES (?,?,?,?,?,?,?,?)",
                    (d["id"], now, st["cpu"], round(100 * st["mem_used"] / st["mem_total"], 1) if st["mem_total"] else None, rx_bps, tx_bps,
                     latency, loss))
        # per-interface traffic for the interface picker on the router page
        prev_if = self._prev_if.setdefault(d["id"], {})
        for i in st["interfaces"]:
            if i.get("type") not in CHART_TYPES or not i.get("running"):
                continue
            n = i["name"]
            irx, itx = i.get("rx_bps"), i.get("tx_bps")
            p = prev_if.get(n)
            if (irx is None or itx is None) and p and now > p[0] and i["rx"] >= p[1] and i["tx"] >= p[2]:
                irx, itx = (i["rx"] - p[1]) * 8 / (now - p[0]), (i["tx"] - p[2]) * 8 / (now - p[0])
            prev_if[n] = (now, i["rx"], i["tx"])
            if irx is not None:
                self.db.run("INSERT INTO iface_metrics (device_id, ts, name, rx_bps, tx_bps) VALUES (?,?,?,?,?)", (d["id"], now, n, irx, itx))
        if now - (d.get("vpn_inv_at") or 0) > INVENTORY_SECONDS:   # VPNs configured on the router (read-only)
            self.collect_vpns(d, cl)
            d = self.db.one("SELECT * FROM devices WHERE id=?", (d["id"],)) or d   # the fresh inventory (BGP connections)
        self.track_bgp(d, cl, now)
        self.track_ospf(d, cl, now, st["interfaces"])
        if now - (d.get("neighbors_at") or 0) > INVENTORY_SECONDS and hasattr(cl, "mikrotik_neighbors"):   # for Discovered
            try:
                self.db.run("UPDATE devices SET neighbors=?, neighbors_at=? WHERE id=?", (json.dumps(cl.mikrotik_neighbors()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("health_at") or 0) > HEALTH_SECONDS - 5:   # board sensors + fibre modules, every 5 minutes
            try:
                sensors = cl.health() if hasattr(cl, "health") else []
            except RouterError:
                sensors = []
            for i in st["interfaces"]:
                for k, unit in (("rx", "dBm"), ("tx", "dBm"), ("temp", "°C")):
                    if (i.get("sfp") or {}).get(k) is not None:
                        sensors.append({"name": f"sfp:{i['name']}:{k}", "value": i["sfp"][k], "unit": unit})
            for x in sensors:
                self.db.run("INSERT INTO health_metrics (device_id, ts, name, value) VALUES (?,?,?,?)", (d["id"], now, x["name"], x["value"]))
            self.db.run("UPDATE devices SET health=?, health_at=? WHERE id=?",
                        (json.dumps({x["name"]: {"value": x["value"], "unit": x["unit"]} for x in sensors}), now, d["id"]))
        if now - (d.get("certs_at") or 0) > 3600 and hasattr(cl, "certs"):   # certificates on the router, hourly (expiry)
            try:
                self.db.run("UPDATE devices SET certs=?, certs_at=? WHERE id=?", (json.dumps(cl.certs()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("lte_at") or 0) > 600 and hasattr(cl, "lte"):   # LTE/cellular signal, every 10 minutes
            try:
                self.db.run("UPDATE devices SET lte=?, lte_at=? WHERE id=?", (json.dumps(cl.lte()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("containers_at") or 0) > 900 and hasattr(cl, "containers"):   # RouterOS containers, every 15 minutes
            try:
                self.db.run("UPDATE devices SET containers=?, containers_at=? WHERE id=?", (json.dumps(cl.containers()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("fw_audit_at") or 0) > 1800 and hasattr(cl, "fw_exposure"):   # firewall/service exposure, every 30 minutes
            try:
                self.db.run("UPDATE devices SET fw_audit=?, fw_audit_at=? WHERE id=?", (json.dumps(cl.fw_exposure()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("vrrp_at") or 0) > 600 and hasattr(cl, "vrrp"):   # VRRP (gateway HA) state, every 10 minutes
            try:
                self.db.run("UPDATE devices SET vrrp=?, vrrp_at=? WHERE id=?", (json.dumps(cl.vrrp()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("wifi_at") or 0) > 720 and hasattr(cl, "wifi_summary") and any(is_radio_iface(i) for i in st["interfaces"]):   # wireless summary, every 12 min (APs only)
            try:
                self.db.run("UPDATE devices SET wifi=?, wifi_at=? WHERE id=?", (json.dumps(cl.wifi_summary()), now, d["id"]))
            except RouterError:
                pass
        if now - (d.get("dm_checked") or 0) > 3600 and hasattr(cl, "device_mode"):   # hourly: has RouterOS flagged itself?
            try:
                dm = cl.device_mode()
            except RouterError:
                dm = None   # RouterOS before 7.13 has no device-mode
            if dm and dm["flagged"] and not d.get("dm_flagged"):
                self.db.event(d["id"], d["org_id"], "flagged", "RouterOS flagged this router as possibly compromised (device-mode)")
            self.db.run("UPDATE devices SET dm_mode=?, dm_flagged=?, dm_info=?, dm_checked=? WHERE id=?",
                        ((dm or {}).get("mode"), 1 if dm and dm["flagged"] else 0, json.dumps(dm) if dm else None, now, d["id"]))
        if not was_online:
            self.db.event(d["id"], d["org_id"], "online", f"RouterOS {st['version']}, up {st['uptime']}")
        # product picture: matched once (retried daily if MikroTik's catalog had no match)
        if self.thumbs and not d.get("thumb_slug") and now - (d.get("thumb_tried") or 0) > 86400:
            slug = self.thumbs.slug_for(st.get("board"), st.get("model"))
            path = self.thumbs.path_for(slug) if slug else None
            if path or not slug and self.thumbs.catalog():   # only "give up for a day" when the catalog really had no match
                self.db.run("UPDATE devices SET thumb_slug=?, thumb_tried=? WHERE id=?", (slug if path else None, now, d["id"]))

    def collect_vpns(self, d, cl=None):
        try:
            inv = (cl or self.client(d)).vpn_inventory()
            self.db.run("UPDATE devices SET vpn_inv=?, vpn_inv_at=? WHERE id=?", (json.dumps(inv), time.time(), d["id"]))
            return True
        except RouterError:
            return False

    def run_once(self):
        due = self.db.q("SELECT * FROM devices WHERE state='adopted' AND (last_poll IS NULL OR last_poll < ?)", (time.time() - POLL_SECONDS + 5,))
        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(self.poll_one, due))
        if time.time() - self._last_prune > 3600:
            self.rollup()
            self.db.run("DELETE FROM metrics WHERE ts < ?", (time.time() - KEEP_METRICS,))
            self.db.run("DELETE FROM iface_metrics WHERE ts < ?", (time.time() - KEEP_METRICS,))
            self.db.run("DELETE FROM health_metrics WHERE ts < ?", (time.time() - KEEP_HEALTH,))
            self.db.run("DELETE FROM metrics_hourly WHERE ts < ?", (time.time() - 90 * 86400,))
            self.db.run("DELETE FROM events WHERE ts < ?", (time.time() - 180 * 86400,))
            self._last_prune = time.time()

    def rollup(self):
        """Hourly averages of every complete hour not yet rolled up (kept 90 days, for the 1W/1M charts)."""
        hour = 3600
        end = int(time.time() // hour) * hour
        last = self.db.one("SELECT MAX(ts) AS t FROM metrics_hourly")["t"]
        start = int(last + hour) if last else end - 7 * 86400
        if start >= end:
            return
        self.db.run("""INSERT OR REPLACE INTO metrics_hourly (device_id, ts, iface, rx_bps, tx_bps, cpu, latency, loss)
                       SELECT device_id, CAST(ts / 3600 AS INTEGER) * 3600, '', AVG(rx_bps), AVG(tx_bps), AVG(cpu), AVG(latency), AVG(loss)
                       FROM metrics WHERE ts >= ? AND ts < ? GROUP BY device_id, CAST(ts / 3600 AS INTEGER)""", (start, end))
        self.db.run("""INSERT OR REPLACE INTO metrics_hourly (device_id, ts, iface, rx_bps, tx_bps)
                       SELECT device_id, CAST(ts / 3600 AS INTEGER) * 3600, name, AVG(rx_bps), AVG(tx_bps)
                       FROM iface_metrics WHERE ts >= ? AND ts < ? GROUP BY device_id, name, CAST(ts / 3600 AS INTEGER)""", (start, end))

    def loop(self):
        while True:
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - never let one bad poll stop monitoring
                traceback.print_exc()
            time.sleep(15)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="poller").start()
