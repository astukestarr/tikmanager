"""MPLS / VPLS wizard (Router Wizard > MPLS (VPLS)) - EXPERIMENTAL.

A guided, self-contained **VPLS pseudowire** between two of a client's MikroTik routers: it stretches a LAN (one bridge's
L2 domain) from site A to site B over MPLS. On each router the wizard sets up a loopback (the LDP transport address / LSR
id), the transit-link address on the interface that faces the other router, a route to the far loopback, MPLS LDP on the
transit interface, a VPLS interface to the far loopback, and that VPLS as a port on the chosen LAN bridge.

Like the other builders, everything the wizard writes carries the comment "TikManager MPLS #<id>", so a build removes
exactly what it added and two builds never touch each other or anything made by hand; both routers are backed up first.

Experimental: MPLS is sensitive to the wider topology and RouterOS version, so verify on real hardware. The two routers
must sit on a common transit link (directly, or an L2 path) on the interfaces you choose - this wizard builds a /30 across
that link, not a routed multi-hop core.
"""
import ipaddress
import json
import threading
import time
import traceback

from routeros import MPLS_TAG, RouterError

RESERVED = ipaddress.ip_network("10.77.0.0/16")   # TikManager's management tunnel
UP_SECONDS = 180


class MplsError(ValueError):
    pass


def ip32(s, label):
    """A single IPv4 address (a loopback /32), or raise."""
    try:
        return ipaddress.ip_address(str(s).strip().split("/")[0])
    except ValueError:
        raise MplsError(f"{label} {s!r} isn't a valid IP address (example: 10.255.0.1).") from None


def transit(s, label):
    """A transit-link address written as CIDR (10.255.255.1/30). Returns (ip, network)."""
    try:
        ifc = ipaddress.ip_interface(str(s).strip())
    except ValueError:
        raise MplsError(f"{label} {s!r} isn't a valid address with a prefix (example: 10.255.255.1/30).") from None
    if not 24 <= ifc.network.prefixlen <= 30:
        raise MplsError(f"{label} prefix should be between /24 and /30 (a /30 is typical for a point-to-point link).")
    return ifc.ip, ifc.network


def tag_for(build_id):
    return f"{MPLS_TAG} #{build_id}"


class MplsBuilds:
    def __init__(self, db, client_for, backups):
        self.db, self.client_for, self.backups = db, client_for, backups
        self.busy = set()
        self.lock = threading.Lock()

    # --- validation / saving ----------------------------------------------------------------------------------
    def _dev(self, device_id, org_id, label):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (device_id,))
        if not d or d["state"] != "adopted" or (org_id is not None and d["org_id"] != org_id):
            raise MplsError(f"The {label} must be an approved router of this client.")
        major = (d["version"] or "7").split(".")[0]
        if major.isdigit() and int(major) < 7:
            raise MplsError(f"{d['name']} runs RouterOS {d['version']} - MPLS/VPLS needs RouterOS 7 (upgrade it first).")
        return d

    def validate(self, b):
        org_id = b["org_id"]
        if b["a_device_id"] == b["b_device_id"]:
            raise MplsError("Site A and site B must be two different routers.")
        a = self._dev(b["a_device_id"], org_id, "site A router")
        bb = self._dev(b["b_device_id"], org_id, "site B router")
        a_if = (b.get("a_iface") or "").strip()
        b_if = (b.get("b_iface") or "").strip()
        if not a_if or not b_if:
            raise MplsError("Give the link interface on each router (the port that faces the other site).")
        a_br = (b.get("a_bridge") or "").strip()
        b_br = (b.get("b_bridge") or "").strip()
        if not a_br or not b_br:
            raise MplsError("Give the LAN bridge to extend on each router (for example \"bridge\").")

        a_lo = ip32(b.get("a_loopback"), "Site A loopback")
        b_lo = ip32(b.get("b_loopback"), "Site B loopback")
        if a_lo == b_lo:
            raise MplsError("The two loopback addresses must be different.")
        a_ip, a_net = transit(b.get("a_transit"), "Site A transit address")
        b_ip, b_net = transit(b.get("b_transit"), "Site B transit address")
        if a_net != b_net:
            raise MplsError(f"Both transit addresses must be on the same link subnet (A is {a_net}, B is {b_net}).")
        if a_ip == b_ip:
            raise MplsError("The two routers need different transit addresses on the shared link.")
        for lo in (a_lo, b_lo):
            if lo in a_net:
                raise MplsError(f"The loopback {lo} is inside the transit subnet {a_net} - give each loopback its own /32 (e.g. 10.255.0.1).")
            if ipaddress.ip_network(f"{lo}/32").overlaps(RESERVED):
                raise MplsError(f"The loopback {lo} overlaps TikManager's management network 10.77.0.0/16 - pick another.")
        if a_net.overlaps(RESERVED):
            raise MplsError(f"The transit subnet {a_net} overlaps TikManager's management network 10.77.0.0/16 - pick another.")

        try:
            vpls_id = int(b.get("vpls_id") or 0)
        except (TypeError, ValueError):
            raise MplsError("The VPLS id must be a whole number.") from None
        if not 1 <= vpls_id <= 4294967295:
            raise MplsError("The VPLS id must be between 1 and 4294967295.")
        return {"a": a, "b": bb, "a_iface": a_if, "b_iface": b_if, "a_bridge": a_br, "b_bridge": b_br,
                "a_loopback": str(a_lo), "b_loopback": str(b_lo), "a_transit": f"{a_ip}/{a_net.prefixlen}",
                "b_transit": f"{b_ip}/{b_net.prefixlen}", "a_transit_ip": str(a_ip), "b_transit_ip": str(b_ip),
                "vpls_id": vpls_id}

    def save(self, build_id, b, user):
        v = self.validate(b)
        now = time.time()
        fields = (b["org_id"], b.get("name") or "VPLS circuit", v["a"]["id"], v["a_iface"], v["a_transit"], v["a_loopback"], v["a_bridge"],
                  v["b"]["id"], v["b_iface"], v["b_transit"], v["b_loopback"], v["b_bridge"], v["vpls_id"])
        if build_id:
            row = self.db.one("SELECT * FROM mpls_builds WHERE id=?", (build_id,))
            if not row or row["org_id"] != b["org_id"]:
                raise MplsError("This circuit no longer exists.")
            if row["id"] in self.busy:
                raise MplsError("This circuit is being applied right now - try again in a minute.")
            self.db.run("""UPDATE mpls_builds SET org_id=?, name=?, a_device_id=?, a_iface=?, a_transit=?, a_loopback=?, a_bridge=?,
                           b_device_id=?, b_iface=?, b_transit=?, b_loopback=?, b_bridge=?, vpls_id=?, updated_at=? WHERE id=?""",
                        (*fields, now, build_id))
            return build_id
        return self.db.run("""INSERT INTO mpls_builds (org_id, name, a_device_id, a_iface, a_transit, a_loopback, a_bridge,
                              b_device_id, b_iface, b_transit, b_loopback, b_bridge, vpls_id, created_by, created_at, updated_at)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*fields, user, now, now))

    # --- applying ---------------------------------------------------------------------------------------------
    def _cfg(self, build_id, v, end):
        """The per-router config for mpls_apply. `end` is 'a' or 'b'; the far end's loopback and transit IP are the peer."""
        far = "b" if end == "a" else "a"
        return {"lo_name": f"tm-mpls-lo-{build_id}", "loopback": v[f"{end}_loopback"],
                "transit_iface": v[f"{end}_iface"], "transit_addr": v[f"{end}_transit"],
                "peer_loopback": v[f"{far}_loopback"], "peer_transit_ip": v[f"{far}_transit_ip"],
                "vpls_name": f"tm-vpls-{build_id}", "vpls_id": v["vpls_id"], "bridge": v[f"{end}_bridge"]}

    def apply(self, build_id, user):
        with self.lock:
            if build_id in self.busy:
                return False
            self.busy.add(build_id)
        self.db.run("UPDATE mpls_builds SET status='applying', last_error=NULL WHERE id=?", (build_id,))
        threading.Thread(target=self._apply, args=(build_id, user), daemon=True, name=f"mpls-{build_id}").start()
        return True

    def _apply(self, build_id, user):
        row = self.db.one("SELECT * FROM mpls_builds WHERE id=?", (build_id,))
        tag = tag_for(build_id)
        try:
            b = {"org_id": row["org_id"], "a_device_id": row["a_device_id"], "b_device_id": row["b_device_id"],
                 "a_iface": row["a_iface"], "b_iface": row["b_iface"], "a_bridge": row["a_bridge"], "b_bridge": row["b_bridge"],
                 "a_loopback": row["a_loopback"], "b_loopback": row["b_loopback"], "a_transit": row["a_transit"],
                 "b_transit": row["b_transit"], "vpls_id": row["vpls_id"]}
            v = self.validate(b)
            a, bb = v["a"], v["b"]
            offline = [d["name"] for d in (a, bb) if not d["online"]]
            if offline:
                raise MplsError(f"Offline, so nothing was changed: {', '.join(offline)}.")
            for d in (a, bb):   # a restore point on each router first
                r = self.backups.run(d["id"], "pre-mpls", user or "mpls-wizard")
                if not r.get("ok"):
                    raise MplsError(f"Stopped before changing anything: backup of {d['name']} failed ({r.get('detail')}).")
            self.client_for(a).mpls_apply(self._cfg(build_id, v, "a"), tag)
            self.client_for(bb).mpls_apply(self._cfg(build_id, v, "b"), tag)
            self.db.run("UPDATE mpls_builds SET status='active', last_error=NULL, last_applied=? WHERE id=?", (time.time(), build_id))
            self.db.event(a["id"], a["org_id"], "vpls circuit applied", f"{row['name']} (A {v['a_iface']})")
            self.db.event(bb["id"], bb["org_id"], "vpls circuit applied", f"{row['name']} (B {v['b_iface']})")
            self.db.audit(user, "vpls circuit applied", row["name"], org_id=row["org_id"])
        except (MplsError, RouterError) as e:
            self.db.run("UPDATE mpls_builds SET status='failed', last_error=? WHERE id=?", (str(e)[:500], build_id))
            self.db.audit(user, "vpls circuit apply failed", row["name"] if row else build_id, org_id=row["org_id"] if row else None, detail=str(e))
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            self.db.run("UPDATE mpls_builds SET status='failed', last_error=? WHERE id=?", (f"Error: {e}"[:500], build_id))
        finally:
            with self.lock:
                self.busy.discard(build_id)

    def disable(self, build_id, user, delete=False):
        """Remove the circuit from both routers (only what it added - matched by its tag), then mark it disabled or delete it."""
        with self.lock:
            if build_id in self.busy:
                return False
            self.busy.add(build_id)
        self.db.run("UPDATE mpls_builds SET status='applying' WHERE id=?", (build_id,))

        def run():
            row = self.db.one("SELECT * FROM mpls_builds WHERE id=?", (build_id,))
            tag = tag_for(build_id)
            failures = []
            try:
                for dev_id in (row["a_device_id"], row["b_device_id"]):
                    d = self.db.one("SELECT * FROM devices WHERE id=?", (dev_id,)) if dev_id else None
                    if not d:
                        continue
                    try:
                        self.client_for(d).mpls_clear(tag)
                    except RouterError as e:
                        failures.append(f"{d['name']}: {e}")
                if delete and not failures:
                    self.db.run("DELETE FROM mpls_builds WHERE id=?", (build_id,))
                else:
                    self.db.run("UPDATE mpls_builds SET status=?, last_error=?, a_ldp=NULL, b_ldp=NULL, vpls_state=NULL WHERE id=?",
                                ("failed" if failures else "disabled", "; ".join(failures)[:500] or None, build_id))
                self.db.audit(user, "vpls circuit deleted" if delete and not failures else "vpls circuit disabled", row["name"],
                              org_id=row["org_id"], detail="; ".join(failures))
            finally:
                with self.lock:
                    self.busy.discard(build_id)
        threading.Thread(target=run, daemon=True, name=f"mpls-off-{build_id}").start()
        return True

    # --- status -----------------------------------------------------------------------------------------------
    def check(self, build_id):
        row = self.db.one("SELECT * FROM mpls_builds WHERE id=?", (build_id,))
        if not row or row["status"] not in ("active", "failed"):
            return
        vpls_name = f"tm-vpls-{build_id}"
        a_ldp = b_ldp = None
        vpls_up = None
        for end, peer_lo in (("a", row["b_loopback"]), ("b", row["a_loopback"])):
            d = self.db.one("SELECT * FROM devices WHERE id=?", (row[f"{end}_device_id"],)) if row[f"{end}_device_id"] else None
            if not d or not d["online"]:
                continue
            try:
                ldp, running = self.client_for(d).vpls_status(vpls_name, peer_lo)
            except RouterError:
                continue
            if end == "a":
                a_ldp = "up" if ldp else "down"
            else:
                b_ldp = "up" if ldp else "down"
            if running is not None:
                vpls_up = (vpls_up is not False) and running   # both ends running = up
        self.db.run("UPDATE mpls_builds SET a_ldp=?, b_ldp=?, vpls_state=?, checked_at=? WHERE id=?",
                    (a_ldp, b_ldp, ("up" if vpls_up else "down" if vpls_up is False else None), time.time(), build_id))

    def loop(self):
        while True:
            time.sleep(60)
            try:
                for v in self.db.q("SELECT id FROM mpls_builds WHERE status IN ('active','failed')"):
                    if v["id"] not in self.busy:
                        self.check(v["id"])
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self):
        self.db.run("UPDATE mpls_builds SET status='failed', last_error='TikManager restarted while applying - apply again.' WHERE status='applying'")
        threading.Thread(target=self.loop, daemon=True, name="mpls-builds").start()
