"""Logging wizard (Router Wizard > Log forwarding): send router logs to a client's security service - Arctic Wolf,
Huntress, Fluency, CrowdStrike, Omniviz or any syslog collector.

Every line carries a log identifier (RouterOS's per-rule 'prefix', e.g. "TM-AcmeDental-Main-Office") so the SIEM can
tell which client and router it came from even when several sit behind one address.

A destination belongs to one client: the collector's address and port, the format, which kinds of log to send, and which
of the client's routers send them (or all of them, so routers adopted later are added by themselves). On each router it
becomes one remote logging action named "tmlog<id>" plus one logging rule per topic that feeds it - nothing else - so
removing it deletes exactly what was added. TikManager's own "tikmanager" action (its Logs page) is never touched.

Formats: plain syslog over UDP works on every RouterOS 7. CEF over TCP needs RouterOS 7.18 or later; RouterOS can only
send TCP in CEF, because its other formats have nothing between messages for the receiver to split them on.
"""
import ipaddress
import json
import re
import threading
import time
import traceback

from routeros import RouterError


class LogFwdError(ValueError):
    pass


# product -> (name, what to point it at). Ports are the usual default; the collector's own setting wins.
# key -> (name, where to point it, the vendor's setup guide or ""). Ports / formats checked against each vendor's own
# syslog guides (Dec 2026): all take plain syslog on 514, UDP or TCP - the form's defaults (514, syslog over UDP) fit.
PRODUCTS = {
    "arcticwolf": ("Arctic Wolf", "the Arctic Wolf sensor on the client's network (its LAN address), port 514 - UDP, or TCP if you pick a TCP "
                   "format. Ask Arctic Wolf (your Concierge Security Team) to add the router as a syslog log source.",
                   "https://docs.arcticwolf.com/en/active-response-log-forwarding-and-security-monitoring/syslog-forwarding/syslog-integrations/configure-generic-syslog-configuration"),
    "huntress": ("Huntress Managed SIEM", "the Huntress syslog collector at the client (turn it on in Huntress: SIEM > Source Management > "
                 "Enable Syslog Collector) - the LAN address of the machine it runs on, port 514 unless you set another. It must listen on "
                 "the same protocol you pick here (a TCP-only collector ignores UDP), be the only program on that port, and allow the port "
                 "through that machine's firewall. Huntress doesn't accept encrypted (TLS) syslog.",
                 "https://support.huntress.io/hc/en-us/articles/32270678960531-Collecting-Syslog-Sources-with-Huntress-SIEM"),
    "crowdstrike": ("CrowdStrike Falcon (LogScale / Next-Gen SIEM)", "the Falcon LogScale Collector on the client's network, with a syslog "
                    "source listening on the port and protocol you give here (UDP or TCP).", ""),
    "fluency": ("Fluency", "the Fluency Collector on the client's network (its LAN address) - it listens on UDP and TCP 514 by default; "
                "see or add ports in Fluency under Collectors > the collector's gear > Syslog Ports. Send to the local collector, not "
                "straight to Fluency's cloud (that wants encrypted TLS syslog).",
                "https://manual.fluencysecurity.com/collector/syslog/"),
    "omniviz": ("Omniviz", "the Omniviz collector for this client. Omniviz doesn't publish its syslog settings - ask them for the "
                "collector's address, port and format (plain syslog to port 514 over UDP is the usual).", ""),
    "other": ("Another syslog server / SIEM", "any syslog collector: Graylog, Wazuh, Splunk, Sentinel's syslog forwarder ...", ""),
}
FORMATS = {
    "syslog-udp": "Syslog over UDP (works everywhere)",
    "cef-udp": "CEF over UDP (RouterOS 7.18+)",
    "cef-tcp": "CEF over TCP (RouterOS 7.18+, nothing lost if a packet is)",
    "cef-tls": "CEF over TLS - encrypted (newer RouterOS)",
}
# topic group -> (label, RouterOS topics). A topic the router doesn't have (no wireless package ...) is skipped.
GROUPS = {
    "problems": ("Errors and warnings", ["critical", "error", "warning"]),
    "account": ("Sign-ins and who changed what", ["account", "system"]),
    "firewall": ("Firewall (rules with Log turned on)", ["firewall"]),
    "vpn": ("VPNs", ["ipsec", "l2tp", "ovpn", "sstp", "pptp", "wireguard"]),
    "dhcp": ("DHCP leases", ["dhcp"]),
    "interface": ("Links up / down", ["interface"]),
    "wireless": ("Wireless clients", ["wireless", "wifi", "caps"]),
    "all": ("Everything (all info messages - a lot)", ["info"]),
}
DEFAULT_GROUPS = ["problems", "account", "firewall", "vpn"]
DEFAULT_IDENT = "TM-{client}-{router}"


def _slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "", re.sub(r"\s+", "-", str(s or "").strip()))[:40]


def ident_for(template, client, router):
    """The identifier a router puts in front of each line it sends (RouterOS 'prefix'): no spaces or quotes, so a
    SIEM parser can take it as one word."""
    out = str(template or "").replace("{client}", _slug(client)).replace("{router}", _slug(router))
    return re.sub(r"[^A-Za-z0-9._{}-]", "", out)[:80]


def action_name(fid):
    return f"tmlog{int(fid)}"


def _ver(v):
    out = []
    for p in str(v or "").split(" ")[0].split(".")[:3]:
        n = "".join(ch for ch in p if ch.isdigit())
        out.append(int(n) if n else 0)
    return tuple(out + [0] * (3 - len(out)))


def topics_for(groups):
    return list(dict.fromkeys(t for g in groups for t in GROUPS[g][1]))


class LogForwards:
    def __init__(self, db, client_for):
        self.db, self.client_for = db, client_for
        self.busy = set()
        self.lock = threading.Lock()

    # --- settings ---------------------------------------------------------------------------------------------------
    def validate(self, b):
        org = int(b.get("org_id") or 0)
        if not self.db.one("SELECT 1 FROM orgs WHERE id=?", (org,)):
            raise LogFwdError("Pick a client.")
        product = b.get("product") or "other"
        if product not in PRODUCTS:
            raise LogFwdError("Pick the service the logs go to.")
        try:
            host = ipaddress.ip_address(str(b.get("host") or "").strip())
        except ValueError:
            raise LogFwdError("Give the collector's IP address (RouterOS sends logs to an address, not a name).") from None
        if host.is_unspecified or host.is_multicast or host.is_loopback:
            raise LogFwdError("That isn't an address a router can send logs to.")
        try:
            port = int(b.get("port") or 514)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            raise LogFwdError("The port must be 1-65535.")
        fmt = b.get("format") or "syslog-udp"
        if fmt not in FORMATS:
            raise LogFwdError("Pick a format.")
        if fmt == "cef-tls" and product == "huntress":
            raise LogFwdError("Huntress doesn't accept encrypted (TLS) syslog - pick a UDP or TCP format.")
        groups = [g for g in (b.get("groups") or []) if g in GROUPS]
        if not groups:
            raise LogFwdError("Pick at least one kind of log to send.")
        src = str(b.get("src") or "").strip()
        if src:
            try:
                src = str(ipaddress.ip_address(src))
            except ValueError:
                raise LogFwdError("'Send from' must be one of the router's IP addresses, or empty.") from None
        ident = str(b.get("ident") if b.get("ident") is not None else DEFAULT_IDENT).strip()
        if len(ident) > 60 or re.search(r"[^A-Za-z0-9._{}-]", ident.replace("{client}", "").replace("{router}", "")):
            raise LogFwdError("The log identifier may use letters, digits, . _ - and {client} / {router} (no spaces), up to 60 characters.")
        every = bool(b.get("all_routers"))
        ids = [] if every else sorted({int(x) for x in (b.get("device_ids") or [])})
        if ids:
            ok = {r["id"] for r in self.db.q(f"SELECT id FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))})", (org, *ids))}
            if ok != set(ids):
                raise LogFwdError("Every router must be an approved router of this client.")
        elif not every:
            raise LogFwdError("Pick the routers that send logs, or All of this client's routers.")
        name = str(b.get("name") or "").strip()[:80] or f"{PRODUCTS[product][0]} - {host}"
        return {"org_id": org, "name": name, "product": product, "host": str(host), "port": port, "format": fmt,
                "groups": groups, "src": src, "ident": ident, "all_routers": every, "device_ids": ids,
                "check_cert": fmt != "cef-tls" or b.get("check_cert") is not False}

    def save(self, fid, b, user):
        v = self.validate(b)
        now = time.time()
        vals = (v["org_id"], v["name"], v["product"], v["host"], v["port"], v["format"], json.dumps(v["groups"]), v["src"], v["ident"],
                int(v["all_routers"]), json.dumps(v["device_ids"]), int(v["check_cert"]))
        if fid:
            row = self.db.one("SELECT * FROM log_forwards WHERE id=?", (fid,))
            if not row or row["org_id"] != v["org_id"]:
                raise LogFwdError("This destination no longer exists.")
            if fid in self.busy:
                raise LogFwdError("This destination is being applied right now - try again in a minute.")
            self.db.run("""UPDATE log_forwards SET org_id=?, name=?, product=?, host=?, port=?, format=?, groups=?, src=?, ident=?, all_routers=?,
                           device_ids=?, check_cert=?, updated_at=? WHERE id=?""", (*vals, now, fid))
            return fid
        return self.db.run("""INSERT INTO log_forwards (org_id, name, product, host, port, format, groups, src, ident, all_routers, device_ids,
                              check_cert, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*vals, user, now, now))

    def targets(self, row):
        """The routers this destination should be on now."""
        if row["all_routers"]:
            return self.db.q("SELECT * FROM devices WHERE org_id=? AND state='adopted' ORDER BY name", (row["org_id"],))
        ids = json.loads(row["device_ids"] or "[]")
        if not ids:
            return []
        return self.db.q(f"SELECT * FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))}) ORDER BY name",
                         (row["org_id"], *ids))

    def cfg(self, row, d):
        """What the router gets, for this router's RouterOS version."""
        fmt = row["format"]
        if fmt.startswith("cef") and _ver(d["version"]) < (7, 18):
            raise LogFwdError(f"runs RouterOS {d['version'] or '?'} - CEF needs 7.18 or later (upgrade it, or use Syslog over UDP)")
        org = self.db.one("SELECT name FROM orgs WHERE id=?", (row["org_id"],))
        return {"remote": row["host"], "port": row["port"], "src": row["src"] or "", "format": fmt, "check_cert": bool(row["check_cert"]),
                "prefix": ident_for(row["ident"], org["name"] if org else "", d["name"]),
                "topics": topics_for(json.loads(row["groups"] or "[]"))}

    # --- applying ---------------------------------------------------------------------------------------------------
    def _set_state(self, fid, dev_id, st):
        row = self.db.one("SELECT state FROM log_forwards WHERE id=?", (fid,))
        cur = json.loads((row and row["state"]) or "{}")
        if st is None:
            cur.pop(str(dev_id), None)
        else:
            cur[str(dev_id)] = st
        self.db.run("UPDATE log_forwards SET state=? WHERE id=?", (json.dumps(cur), fid))

    def _apply_one(self, row, d):
        try:
            if not d["online"]:
                raise LogFwdError("offline - it's sent the settings when it's back")
            skipped = self.client_for(d).logfwd_apply(action_name(row["id"]), self.cfg(row, d))
            st = {"ok": True, "at": time.time(), "skipped": skipped}
            self.db.event(d["id"], d["org_id"], "log forwarding set", f"{row['name']} -> {row['host']}:{row['port']}")
        except (LogFwdError, RouterError) as e:
            if d["online"]:   # don't leave an older setting quietly sending
                try:
                    self.client_for(d).logfwd_clear(action_name(row["id"]))
                except RouterError:
                    pass
            st = {"ok": False, "at": time.time(), "error": str(e)[:300], "pending": not d["online"]}
        self._set_state(row["id"], d["id"], st)
        return st

    def _run(self, fid, fn):
        with self.lock:
            if fid in self.busy:
                return False
            self.busy.add(fid)

        def go():
            try:
                fn()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            finally:
                with self.lock:
                    self.busy.discard(fid)
        threading.Thread(target=go, daemon=True, name=f"logfwd-{fid}").start()
        return True

    def apply(self, fid, user):
        """Put this destination on its routers, and take it off routers it no longer includes."""
        def run():
            row = self.db.one("SELECT * FROM log_forwards WHERE id=?", (fid,))
            want = {d["id"]: d for d in self.targets(row)}
            for dev in list(json.loads(row["state"] or "{}")):
                if int(dev) not in want:
                    self._remove_from(row, int(dev))
            for d in want.values():
                self._apply_one(row, d)
            self.db.run("UPDATE log_forwards SET status='active', last_applied=? WHERE id=?", (time.time(), fid))
            self.db.audit(user, "log forwarding applied", row["name"], org_id=row["org_id"], detail=f"{len(want)} router(s)")
        self.db.run("UPDATE log_forwards SET status='applying' WHERE id=?", (fid,))
        return self._run(fid, run)

    def _remove_from(self, row, dev_id):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
        if d and d["online"]:
            try:
                self.client_for(d).logfwd_clear(action_name(row["id"]))
            except RouterError as e:
                self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": f"couldn't remove: {e}"[:300], "removing": True})
                return False
        elif d:   # offline: remember to remove it when it's back
            self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": "offline - removed when it's back", "removing": True})
            return False
        self._set_state(row["id"], dev_id, None)
        return True

    def disable(self, fid, user, delete=False):
        def run():
            row = self.db.one("SELECT * FROM log_forwards WHERE id=?", (fid,))
            left = [int(dev) for dev in json.loads(row["state"] or "{}") if not self._remove_from(row, int(dev))]
            if delete and not left:
                self.db.run("DELETE FROM log_forwards WHERE id=?", (fid,))
            else:
                self.db.run("UPDATE log_forwards SET status='disabled' WHERE id=?", (fid,))
            self.db.audit(user, "log forwarding deleted" if delete and not left else "log forwarding turned off", row["name"],
                          org_id=row["org_id"], detail=f"{len(left)} router(s) still to clean up when they're online" if left else "")
        self.db.run("UPDATE log_forwards SET status='applying' WHERE id=?", (fid,))
        return self._run(fid, run)

    def test(self, fid):
        """Each router writes one warning to its log - it goes out like any other, so the collector should show it."""
        row = self.db.one("SELECT * FROM log_forwards WHERE id=?", (fid,))
        out = []
        for d in self.targets(row):
            st = json.loads(row["state"] or "{}").get(str(d["id"])) or {}
            if not st.get("ok"):
                out.append({"device": d["name"], "ok": False, "detail": "not set up on this router yet"})
                continue
            try:
                self.client_for(d).logfwd_test(f"TikManager log forwarding test for {row['name']} from {d['name']}")
                out.append({"device": d["name"], "ok": True, "detail": "sent"})
            except RouterError as e:
                out.append({"device": d["name"], "ok": False, "detail": str(e)[:200]})
        return out

    # --- background: new routers, routers that were offline, removals that waited --------------------------------
    def sweep(self):
        for row in self.db.q("SELECT * FROM log_forwards WHERE status IN ('active','disabled')"):
            if row["id"] in self.busy:
                continue
            state = json.loads(row["state"] or "{}")
            want = {d["id"]: d for d in self.targets(row)} if row["status"] == "active" else {}
            todo = [d for i, d in want.items() if d["online"] and not (state.get(str(i)) or {}).get("ok")]
            gone = [int(i) for i in state if int(i) not in want]
            if not todo and not gone:
                continue

            def run(row=row, todo=todo, gone=gone):
                for dev in gone:
                    self._remove_from(row, dev)
                for d in todo:
                    self._apply_one(row, d)
            self._run(row["id"], run)

    def loop(self):
        while True:
            time.sleep(300)
            try:
                self.sweep()
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self):
        self.db.run("UPDATE log_forwards SET status='active' WHERE status='applying'")   # the sweep finishes what a restart cut short
        threading.Thread(target=self.loop, daemon=True, name="logfwd").start()
