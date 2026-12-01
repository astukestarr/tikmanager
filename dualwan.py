"""Dual-WAN failover wizard (Router Wizard > Dual-WAN) - EXPERIMENTAL.

Set up failover between two WAN uplinks on a single router: the primary is preferred, and traffic moves to the secondary
when the primary's internet is actually down - not just when the cable drops. It does this with RouterOS recursive
routing: a /32 route sends each WAN's monitor host (a reliable public IP) out that WAN, and two recursive default routes
(primary distance 1, secondary distance 2) each ping their monitor (check-gateway), so a WAN that can't reach the internet
drops out even while its link stays up. A srcnat masquerade is added on each WAN.

Everything the wizard writes carries the comment "TikManager Dual-WAN #<id>", so a build removes exactly what it added,
and the router is backed up before anything changes.

Experimental: this assumes a fairly standard setup (both WANs have their own gateway, and you have a monitor host to ping
through each). It does not add policy routing for inbound services on each WAN, and it is not a load balancer. Verify on a
non-production router first.
"""
import ipaddress
import threading
import time
import traceback

from routeros import DUALWAN_TAG, RouterError


class DualWanError(ValueError):
    pass


def ip(s, label):
    try:
        return str(ipaddress.ip_address(str(s).strip().split("/")[0]))
    except ValueError:
        raise DualWanError(f"{label} {s!r} isn't a valid IP address.") from None


def tag_for(build_id):
    return f"{DUALWAN_TAG} #{build_id}"


class DualWanBuilds:
    def __init__(self, db, client_for, backups):
        self.db, self.client_for, self.backups = db, client_for, backups
        self.busy = set()
        self.lock = threading.Lock()

    def validate(self, b):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (b.get("device_id"),))
        if not d or d["org_id"] != b["org_id"] or d["state"] != "adopted":
            raise DualWanError("The router must be an approved router of this client.")
        major = (d["version"] or "7").split(".")[0]
        if major.isdigit() and int(major) < 7:
            raise DualWanError(f"{d['name']} runs RouterOS {d['version']} - this wizard needs RouterOS 7.")
        pi = (b.get("pri_iface") or "").strip()
        si = (b.get("sec_iface") or "").strip()
        if not pi or not si:
            raise DualWanError("Give the interface for each WAN (the two internet uplinks).")
        if pi == si:
            raise DualWanError("The primary and secondary WAN must be two different interfaces.")
        pg = ip(b.get("pri_gateway"), "Primary WAN gateway")
        sg = ip(b.get("sec_gateway"), "Secondary WAN gateway")
        pm = ip(b.get("pri_monitor") or "8.8.8.8", "Primary monitor host")
        sm = ip(b.get("sec_monitor") or "1.1.1.1", "Secondary monitor host")
        mode = (b.get("mode") or "failover").strip()
        if mode not in ("failover", "balance"):
            raise DualWanError("Mode must be failover or load-balance.")
        lan = (b.get("lan_iface") or "").strip()
        if mode == "balance":
            if not lan:
                raise DualWanError("Load-balance mode needs the LAN interface - the inside interface whose new connections "
                                   "are split across the two WANs (for example your LAN bridge).")
            if lan in (pi, si):
                raise DualWanError("The LAN interface must be different from the two WAN interfaces.")
        elif pm == sm:
            raise DualWanError("The two monitor hosts must be different IPs, so each is reached through its own WAN "
                               "(for example 8.8.8.8 for the primary and 1.1.1.1 for the secondary).")
        return {"device": d, "mode": mode, "lan": lan, "pri_iface": pi, "sec_iface": si, "pri_gateway": pg, "sec_gateway": sg,
                "pri_monitor": pm, "sec_monitor": sm}

    def save(self, build_id, b, user):
        v = self.validate(b)
        now = time.time()
        fields = (b["org_id"], b.get("name") or "Dual-WAN", v["device"]["id"], v["mode"], v["lan"],
                  v["pri_iface"], v["pri_gateway"], v["pri_monitor"], v["sec_iface"], v["sec_gateway"], v["sec_monitor"])
        if build_id:
            row = self.db.one("SELECT * FROM dualwan_builds WHERE id=?", (build_id,))
            if not row or row["org_id"] != b["org_id"]:
                raise DualWanError("This setup no longer exists.")
            if row["id"] in self.busy:
                raise DualWanError("This setup is being applied right now - try again in a minute.")
            self.db.run("""UPDATE dualwan_builds SET org_id=?, name=?, device_id=?, mode=?, lan_iface=?, pri_iface=?, pri_gateway=?, pri_monitor=?,
                           sec_iface=?, sec_gateway=?, sec_monitor=?, updated_at=? WHERE id=?""", (*fields, now, build_id))
            return build_id
        return self.db.run("""INSERT INTO dualwan_builds (org_id, name, device_id, mode, lan_iface, pri_iface, pri_gateway, pri_monitor,
                              sec_iface, sec_gateway, sec_monitor, created_by, created_at, updated_at)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*fields, user, now, now))

    def _cfg(self, v, build_id):
        return {"mode": v["mode"], "lan": v["lan"], "id": build_id,
                "pri": {"iface": v["pri_iface"], "gateway": v["pri_gateway"], "monitor": v["pri_monitor"]},
                "sec": {"iface": v["sec_iface"], "gateway": v["sec_gateway"], "monitor": v["sec_monitor"]}}

    def apply(self, build_id, user):
        with self.lock:
            if build_id in self.busy:
                return False
            self.busy.add(build_id)
        self.db.run("UPDATE dualwan_builds SET status='applying', last_error=NULL WHERE id=?", (build_id,))
        threading.Thread(target=self._apply, args=(build_id, user), daemon=True, name=f"dualwan-{build_id}").start()
        return True

    def _apply(self, build_id, user):
        row = self.db.one("SELECT * FROM dualwan_builds WHERE id=?", (build_id,))
        tag = tag_for(build_id)
        try:
            v = self.validate({"org_id": row["org_id"], "device_id": row["device_id"], "mode": row["mode"], "lan_iface": row["lan_iface"],
                               "pri_iface": row["pri_iface"], "pri_gateway": row["pri_gateway"], "pri_monitor": row["pri_monitor"],
                               "sec_iface": row["sec_iface"], "sec_gateway": row["sec_gateway"], "sec_monitor": row["sec_monitor"]})
            d = v["device"]
            if not d["online"]:
                raise DualWanError(f"{d['name']} is offline, so nothing was changed.")
            r = self.backups.run(d["id"], "pre-dualwan", user or "dualwan-wizard")
            if not r.get("ok"):
                raise DualWanError(f"Stopped before changing anything: backup of {d['name']} failed ({r.get('detail')}).")
            self.client_for(d).dualwan_apply(self._cfg(v, build_id), tag)
            self.db.run("UPDATE dualwan_builds SET status='active', last_error=NULL, last_applied=? WHERE id=?", (time.time(), build_id))
            self.db.event(d["id"], d["org_id"], "dual-wan applied", f"{row['name']} ({v['pri_iface']} / {v['sec_iface']})")
            self.db.audit(user, "dual-wan applied", row["name"], org_id=row["org_id"])
        except (DualWanError, RouterError) as e:
            self.db.run("UPDATE dualwan_builds SET status='failed', last_error=? WHERE id=?", (str(e)[:500], build_id))
            self.db.audit(user, "dual-wan apply failed", row["name"] if row else build_id, org_id=row["org_id"] if row else None, detail=str(e))
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            self.db.run("UPDATE dualwan_builds SET status='failed', last_error=? WHERE id=?", (f"Error: {e}"[:500], build_id))
        finally:
            with self.lock:
                self.busy.discard(build_id)

    def disable(self, build_id, user, delete=False):
        with self.lock:
            if build_id in self.busy:
                return False
            self.busy.add(build_id)
        self.db.run("UPDATE dualwan_builds SET status='applying' WHERE id=?", (build_id,))

        def run():
            row = self.db.one("SELECT * FROM dualwan_builds WHERE id=?", (build_id,))
            tag = tag_for(build_id)
            err = None
            try:
                d = self.db.one("SELECT * FROM devices WHERE id=?", (row["device_id"],)) if row["device_id"] else None
                if d:
                    try:
                        self.client_for(d).dualwan_clear(tag)
                    except RouterError as e:
                        err = str(e)
                if delete and not err:
                    self.db.run("DELETE FROM dualwan_builds WHERE id=?", (build_id,))
                else:
                    self.db.run("UPDATE dualwan_builds SET status=?, last_error=?, active_wan=NULL WHERE id=?",
                                ("failed" if err else "disabled", err and err[:500], build_id))
                self.db.audit(user, "dual-wan deleted" if delete and not err else "dual-wan disabled", row["name"],
                              org_id=row["org_id"], detail=err or "")
            finally:
                with self.lock:
                    self.busy.discard(build_id)
        threading.Thread(target=run, daemon=True, name=f"dualwan-off-{build_id}").start()
        return True

    def check(self, build_id):
        row = self.db.one("SELECT * FROM dualwan_builds WHERE id=?", (build_id,))
        if not row or row["status"] not in ("active", "failed"):
            return
        active = None
        d = self.db.one("SELECT * FROM devices WHERE id=?", (row["device_id"],)) if row["device_id"] else None
        if d and d["online"]:
            try:
                active = self.client_for(d).dualwan_status(tag_for(build_id),
                                                           [row["pri_monitor"], row["pri_gateway"]], [row["sec_monitor"], row["sec_gateway"]])
            except RouterError:
                pass
        self.db.run("UPDATE dualwan_builds SET active_wan=?, checked_at=? WHERE id=?", (active, time.time(), build_id))

    def loop(self):
        while True:
            time.sleep(60)
            try:
                for v in self.db.q("SELECT id FROM dualwan_builds WHERE status IN ('active','failed')"):
                    if v["id"] not in self.busy:
                        self.check(v["id"])
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self):
        self.db.run("UPDATE dualwan_builds SET status='failed', last_error='TikManager restarted while applying - apply again.' WHERE status='applying'")
        threading.Thread(target=self.loop, daemon=True, name="dualwan-builds").start()
