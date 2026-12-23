"""Scanner access (Router Wizard > Scanner access): let a vulnerability scanner such as ConnectSecure read a client's
MikroTiks over their REST API.

ConnectSecure's probe (and similar scanners) sign in to each router over HTTPS and read its configuration. Setting that
up by hand on every router is error-prone, and done wrong it opens the router's web service to everyone. This does it
the same way on each of a client's routers:
- a user group `tm-scanner` that may only read (read, api, rest-api - not "sensitive", so passwords and keys stay hidden);
- a user (name of your choosing) in that group, allowed to sign in only from the scanner's address(es);
- the www-ssl service on with a certificate and reachable from those addresses (RouterOS.https_setup's rules: never
  opened to the world);
- an address list `tm-scanner` + a firewall accept rule for the HTTPS port from it, at the top of the input chain.
Everything carries the comment tag SCAN_TAG, so removing it takes away exactly that (www-ssl stays on - TikManager may
use it itself - but loses the scanner's addresses).

The password is derived from TikManager's key (security.derive, `scan:<id>:<generation>`), the same on all of the
client's routers so it's entered once in the scanner, and nothing is stored. It's shown when the setup is made and
when a new one is made ("New password"); there's no way to read it back later.
"""
import ipaddress
import json
import re
import threading
import time
import traceback

PRODUCTS = {
    "connectsecure": ("ConnectSecure", "the ConnectSecure probe (scan agent) on the client's network - its LAN address. In ConnectSecure, add "
                      "these routers' addresses with the user name and password below as credentials for the firewall / network device scan."),
    "other": ("Another scanner", "the scanner's address on the client's network."),
}
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{2,31}")
RESERVED = {"admin", "tikmanager", "tmsession"}


class ScanError(Exception):
    pass


class ScanAccess:
    def __init__(self, db, client_for, key, derive):
        self.db, self.client_for, self.key, self._derive = db, client_for, key, derive
        self.busy = set()
        self.lock = threading.Lock()

    def password(self, row):
        return self._derive(self.key, f"scan:{row['id']}:{row['gen']}", 20)

    # --- settings ---------------------------------------------------------------------------------------------------
    def validate(self, b):
        org = int(b.get("org_id") or 0)
        if not self.db.one("SELECT 1 FROM orgs WHERE id=?", (org,)):
            raise ScanError("Pick a client.")
        product = b.get("product") or "connectsecure"
        if product not in PRODUCTS:
            raise ScanError("Pick the scanner.")
        ips = []
        for part in re.split(r"[\s,]+", str(b.get("sources") or "")):
            if not part:
                continue
            try:
                n = ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise ScanError(f"'{part[:50]}' isn't an IP address (or network) the scanner connects from.") from None
            if n.version != 4 or n.prefixlen < 24:
                raise ScanError(f"{part}: give the scanner's own IPv4 address (or a network no bigger than a /24), not a whole range.")
            if not n.is_private:
                raise ScanError(f"{part} isn't a private address - the scanner should reach the routers from the client's own network.")
            s = str(n.network_address) if n.prefixlen == 32 else str(n)
            if s not in ips:
                ips.append(s)
        if not ips:
            raise ScanError("Give the address the scanner connects from (its probe's LAN address).")
        if len(ips) > 10:
            raise ScanError("At most 10 scanner addresses.")
        user = str(b.get("username") or "").strip()
        if not NAME_RE.fullmatch(user) or user.lower() in RESERVED:
            raise ScanError("The user name must be 3-32 letters, digits, . _ - starting with a letter (and not admin or tikmanager).")
        every = bool(b.get("all_routers"))
        ids = [] if every else sorted({int(x) for x in (b.get("device_ids") or [])})
        if ids:
            ok = {r["id"] for r in self.db.q(f"SELECT id FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))})", (org, *ids))}
            if ok != set(ids):
                raise ScanError("Every router must be an approved router of this client.")
        elif not every:
            raise ScanError("Pick the routers the scanner may read, or All of this client's routers.")
        return {"org_id": org, "product": product, "sources": ips, "username": user, "all_routers": every, "device_ids": ids}

    def save(self, sid, b, user):
        v = self.validate(b)
        now = time.time()
        if sid:
            row = self.db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
            if not row or row["org_id"] != v["org_id"]:
                raise ScanError("This setup no longer exists.")
            if sid in self.busy:
                raise ScanError("This setup is being applied right now - try again in a minute.")
            if row["username"] != v["username"]:   # a renamed user: take the old one off first, on the next apply
                self.db.run("UPDATE scan_access SET old_username=? WHERE id=?", (row["username"], sid))
            self.db.run("""UPDATE scan_access SET product=?, sources=?, username=?, all_routers=?, device_ids=?, updated_at=? WHERE id=?""",
                        (v["product"], json.dumps(v["sources"]), v["username"], int(v["all_routers"]), json.dumps(v["device_ids"]), now, sid))
            return sid, False
        if self.db.one("SELECT 1 FROM scan_access WHERE org_id=?", (v["org_id"],)):
            raise ScanError("This client already has scanner access set up - edit that one.")
        sid = self.db.run("""INSERT INTO scan_access (org_id, product, sources, username, all_routers, device_ids, gen, status, created_by, created_at, updated_at)
                             VALUES (?,?,?,?,?,?,1,'active',?,?,?)""", (v["org_id"], v["product"], json.dumps(v["sources"]), v["username"],
                                                                       int(v["all_routers"]), json.dumps(v["device_ids"]), user, now, now))
        return sid, True

    def new_password(self, sid):
        self.db.run("UPDATE scan_access SET gen=gen+1, updated_at=? WHERE id=?", (time.time(), sid))

    def targets(self, row):
        if row["all_routers"]:
            return self.db.q("SELECT * FROM devices WHERE org_id=? AND state='adopted' ORDER BY name", (row["org_id"],))
        ids = json.loads(row["device_ids"] or "[]")
        if not ids:
            return []
        return self.db.q(f"SELECT * FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))}) ORDER BY name",
                         (row["org_id"], *ids))

    def cfg(self, row):
        return {"user": row["username"], "password": self.password(row), "sources": json.loads(row["sources"] or "[]"),
                "old_user": row["old_username"] or None}

    # --- applying ---------------------------------------------------------------------------------------------------
    def _set_state(self, sid, dev_id, st):
        row = self.db.one("SELECT state FROM scan_access WHERE id=?", (sid,))
        cur = json.loads((row and row["state"]) or "{}")
        if st is None:
            cur.pop(str(dev_id), None)
        else:
            cur[str(dev_id)] = st
        self.db.run("UPDATE scan_access SET state=? WHERE id=?", (json.dumps(cur), sid))

    def _apply_one(self, row, d, router_error):
        try:
            if not d["online"]:
                raise ScanError("offline - set up when it's back")
            info = self.client_for(d).scan_apply(self.cfg(row))
            st = {"ok": True, "at": time.time(), "port": info.get("port"), "gen": row["gen"]}
            self.db.event(d["id"], d["org_id"], "scanner access set", f"{PRODUCTS.get(row['product'], ('?',))[0]}: user {row['username']}, "
                                                                     f"HTTPS port {info.get('port')} from {', '.join(json.loads(row['sources']))}")
        except (ScanError, router_error) as e:
            st = {"ok": False, "at": time.time(), "error": str(e)[:300], "pending": not d["online"]}
        self._set_state(row["id"], d["id"], st)
        return st

    def _remove_from(self, row, dev_id, router_error):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
        if d and d["online"]:
            try:
                self.client_for(d).scan_clear(json.loads(row["sources"] or "[]"))
            except router_error as e:
                self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": f"couldn't remove: {e}"[:300], "removing": True})
                return False
        elif d:
            self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": "offline - removed when it's back", "removing": True})
            return False
        self._set_state(row["id"], dev_id, None)
        return True

    def _run(self, sid, fn):
        with self.lock:
            if sid in self.busy:
                return False
            self.busy.add(sid)

        def go():
            try:
                fn()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            finally:
                with self.lock:
                    self.busy.discard(sid)
        threading.Thread(target=go, daemon=True, name=f"scanaccess-{sid}").start()
        return True

    def apply(self, sid, user, router_error):
        def run():
            row = self.db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
            want = {d["id"]: d for d in self.targets(row)}
            for dev in list(json.loads(row["state"] or "{}")):
                if int(dev) not in want:
                    self._remove_from(row, int(dev), router_error)
            for d in want.values():
                self._apply_one(row, d, router_error)
            if row["old_username"] and all((json.loads(self.db.one("SELECT state FROM scan_access WHERE id=?", (sid,))["state"] or "{}")
                                            .get(str(i)) or {}).get("ok") for i in want):
                self.db.run("UPDATE scan_access SET old_username=NULL WHERE id=?", (sid,))
            self.db.run("UPDATE scan_access SET status='active', last_applied=? WHERE id=?", (time.time(), sid))
            self.db.audit(user, "scanner access applied", f"{row['username']}", org_id=row["org_id"], detail=f"{len(want)} router(s)")
        self.db.run("UPDATE scan_access SET status='applying' WHERE id=?", (sid,))
        return self._run(sid, run)

    def remove(self, sid, user, router_error):
        """Take it off every router; the setup is deleted once no router still has it (offline ones: when they're back)."""
        def run():
            row = self.db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
            left = [int(dev) for dev in json.loads(row["state"] or "{}") if not self._remove_from(row, int(dev), router_error)]
            if not left:
                self.db.run("DELETE FROM scan_access WHERE id=?", (sid,))
            else:
                self.db.run("UPDATE scan_access SET status='removing' WHERE id=?", (sid,))
            self.db.audit(user, "scanner access removed", row["username"], org_id=row["org_id"], detail=f"{len(left)} router(s) left to clean up")
        return self._run(sid, run)

    def sweep(self, router_error):
        """Every few minutes: set up routers that were offline or adopted since, finish removals."""
        for row in self.db.q("SELECT * FROM scan_access WHERE status IN ('active','removing')"):
            if row["id"] in self.busy:
                continue
            state = json.loads(row["state"] or "{}")
            want = {d["id"]: d for d in self.targets(row)} if row["status"] == "active" else {}
            todo = [d for i, d in want.items() if d["online"] and not ((state.get(str(i)) or {}).get("ok") and (state.get(str(i)) or {}).get("gen") == row["gen"])]
            gone = [int(i) for i in state if int(i) not in want]
            if not todo and not gone and row["status"] == "active":
                continue

            def run(row=row, todo=todo, gone=gone):
                for dev in gone:
                    self._remove_from(row, dev, router_error)
                for d in todo:
                    self._apply_one(row, d, router_error)
                if row["status"] == "removing" and not json.loads(self.db.one("SELECT state FROM scan_access WHERE id=?", (row["id"],))["state"] or "{}"):
                    self.db.run("DELETE FROM scan_access WHERE id=?", (row["id"],))
            self._run(row["id"], run)

    def loop(self, router_error):
        while True:
            time.sleep(300)
            try:
                self.sweep(router_error)
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self, router_error):
        self.db.run("UPDATE scan_access SET status='active' WHERE status='applying'")
        threading.Thread(target=self.loop, args=(router_error,), daemon=True, name="scanaccess").start()

    # --- for the API ------------------------------------------------------------------------------------------------
    def public(self, row):
        out = dict(row)
        out["sources"], out["device_ids"] = json.loads(row["sources"] or "[]"), json.loads(row["device_ids"] or "[]")
        state = json.loads(row["state"] or "{}")
        names = {d["id"]: d for d in self.db.q("SELECT id, name, online FROM devices WHERE org_id=? AND state='adopted'", (row["org_id"],))}
        want = {d["id"] for d in self.targets(row)} if row["status"] != "removing" else set()
        out["routers"] = [{"id": i, "name": names[i]["name"] if i in names else f"router #{i}", "online": bool(names.get(i, {}).get("online")),
                           **(state.get(str(i)) or {"ok": False, "error": "not set up yet"})}
                          for i in sorted(want | {int(k) for k in state}, key=lambda i: names[i]["name"].lower() if i in names else "")]
        org = self.db.one("SELECT name FROM orgs WHERE id=?", (row["org_id"],))
        out["org"] = org["name"] if org else "?"
        out["product_name"] = PRODUCTS.get(row["product"], ("?",))[0]
        out["busy"] = row["id"] in self.busy
        for k in ("state", "gen", "old_username"):
            out.pop(k, None)
        return out
