"""IPAM (IP Address Management) - a separated workspace at /ipam, in the spirit of phpIPAM but native to TikManager.

A subnet can belong to a managed client (org) and/or a free-form section (folder for shared / infrastructure space).
The difference from a hand-kept IPAM: subnets and live IP usage are DISCOVERED from the managed MikroTiks (each router's
own addresses, ARP, DHCP leases and discovered neighbours) and overlaid on manual records - sync never clobbers a
manual edit. Everything is read-only for any technician; changes need the 'ipam' permission.

This is beta.1: sections, subnets, addresses, live sync and search. VLANs/VRFs, IPAM devices/locations and CSV import
land in later betas (their tables already exist).
"""
import csv
import io
import ipaddress
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

try:
    from devkind import kind as _devkind   # classify a managed MikroTik: router / switch / ap
except Exception:   # pragma: no cover - devkind is always present in the app
    def _devkind(model, board, override=None):
        return "router"



class _SafeCsv:
    """csv.writer whose cells can't start a formula (=, +, -, @): such a cell gets a leading ' (read back by _unsafe)."""
    def __init__(self, out):
        self.w = csv.writer(out)

    def writerow(self, row):
        self.w.writerow(["'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for v in row])


def _unsafe(v):
    """An imported cell written by _SafeCsv (or Excel's own '=...) back to its text."""
    return v[1:] if v[:1] == "'" and v[1:2] in ("=", "+", "-", "@") else v

class IpamError(ValueError):
    pass


def net(s):
    """Parse a CIDR (host bits allowed), e.g. 10.20.0.0/24. Raises IpamError."""
    try:
        return ipaddress.ip_network(str(s).strip(), strict=False)
    except ValueError:
        raise IpamError(f"{s!r} isn't a valid subnet (example: 192.168.10.0/24).") from None


def _ip(s):
    try:
        return ipaddress.ip_address(str(s).strip().split("/")[0])
    except ValueError:
        raise IpamError(f"{s!r} isn't a valid IP address.") from None


def _expand_vlan_ids(spec):
    """RouterOS bridge 'vlan-ids' -> a list of ints. Accepts "30", "30,40", "100-104" (ranges capped to stay sane)."""
    out = []
    for tok in str(spec or "").replace(" ", "").split(","):
        if not tok:
            continue
        if "-" in tok:
            try:
                lo, hi = (int(x) for x in tok.split("-", 1))
            except ValueError:
                continue
            if 0 < lo <= hi and hi - lo <= 256:   # ignore absurd ranges (a trunk "2-4094") - those aren't an inventory
                out.extend(range(lo, hi + 1))
        else:
            try:
                out.append(int(tok))
            except ValueError:
                pass
    return out


def _ipint(ip):
    """Integer form of an IPv4 address for ordered range queries; None for IPv6 (stored as TEXT order)."""
    try:
        a = ipaddress.ip_address(str(ip).split("/")[0])
        return int(a) if a.version == 4 else None
    except ValueError:
        return None


# Fields on an address row a sync is allowed to write (live-derived); everything else is the user's.
_LIVE_FIELDS = ("mac", "hostname", "last_seen")

FIELD_KINDS = ("text", "number", "date", "list")   # custom field types (ipam_fields.kind)
HISTORY_DAYS = 400   # how long the per-IP history is kept
_HIST_FIELDS = ("status", "hostname", "mac", "owner", "dns_name", "ptr", "notes")   # what a hand edit records
AUTO_SYNC_DEFAULT = 60   # minutes between background syncs of every client's routers (setting ipam_auto_sync; 0 = off)
DHCP_MIN_POOL = 6   # a smaller pool (a point-to-point link, one device) is always "full" - never worth a warning


def _mac(m):
    """A MAC in one spelling (AA:BB:CC:DD:EE:FF) so 'aa-bb-…' and 'AA:BB:…' compare equal."""
    return re.sub(r"[^0-9A-F]", "", str(m or "").upper())


class Ipam:
    def __init__(self, db, client_for, settings=None):
        self.db, self.client_for, self.settings = db, client_for, settings
        self.syncing = set()
        self.lock = threading.Lock()
        self.sync_all_state = {"running": False, "total": 0, "done": 0, "summary": {}, "at": 0}
        try:
            self.reserved = ipaddress.ip_network(getattr(settings, "wg_network", None) or "10.77.0.0/16", strict=False)
        except ValueError:
            self.reserved = ipaddress.ip_network("10.77.0.0/16")
        self._seed_types()
        self._backfill_hierarchy()

    _BUILTIN_TYPES = [("Router", "router"), ("Switch", "switch"), ("Access point", "ap"), ("Gateway", "gateway"),
                      ("Firewall", "firewall"), ("Server", "server"), ("Storage", "storage"), ("UPS", "ups"),
                      ("Camera", "camera"), ("Printer", "printer"), ("Phone", "phone"), ("Other", "other")]

    def _seed_types(self):
        """Create the built-in device types once (idempotent)."""
        try:
            for name, icon in self._BUILTIN_TYPES:
                if not self.db.one("SELECT 1 FROM ipam_device_types WHERE name=?", (name,)):
                    self.db.run("INSERT INTO ipam_device_types (name, icon, builtin) VALUES (?,?,1)", (name, icon))
        except Exception:
            pass   # a brand-new database may not have the table yet on the very first boot; next call seeds it

    def _backfill_hierarchy(self):
        """One-time migration for pre-existing flat data: give every location that has no building a default
        'Main Office' building and a 'Data Room' room, and adopt that location's existing racks into the Data Room.
        Idempotent - only touches locations with zero buildings, so it's a no-op on every boot after the first."""
        try:
            now = self._now()
            orphans = self.db.q("SELECT id FROM ipam_locations WHERE id NOT IN (SELECT location_id FROM ipam_buildings)")
            for l in orphans:
                bid = self.db.run("INSERT INTO ipam_buildings (name, location_id, created_by, created_at, updated_at) "
                                  "VALUES ('Main Office',?,?,?,?)", (l["id"], "system", now, now))
                rid = self.db.run("INSERT INTO ipam_rooms (name, building_id, created_by, created_at, updated_at) "
                                  "VALUES ('Data Room',?,?,?,?)", (bid, "system", now, now))
                # move the location's existing racks (attached by location_id) into its new Data Room...
                had = self.db.one("SELECT COUNT(*) AS n FROM ipam_racks WHERE location_id=? AND room_id IS NULL", (l["id"],))
                self.db.run("UPDATE ipam_racks SET room_id=? WHERE location_id=? AND room_id IS NULL", (rid, l["id"]))
                if not (had and had["n"]):   # ...or seed a default "Rack 1" when the location had none, so every Data Room has a rack
                    self._seed_rack(rid, "system")
        except Exception:
            pass   # tables may not exist yet on the very first boot; next start backfills

    # --- small helpers ------------------------------------------------------------------------------------------
    def _now(self):
        return time.time()

    def _org_name(self, org_id):
        if not org_id:
            return None
        r = self.db.one("SELECT name FROM orgs WHERE id=?", (org_id,))
        return r["name"] if r else None

    def _reserved(self, netobj):
        """Does this network sit inside TikManager's management tunnel (10.77/16)?"""
        try:
            return netobj.version == self.reserved.version and (netobj.subnet_of(self.reserved) or netobj.overlaps(self.reserved))
        except (TypeError, ValueError):
            return False

    def _counts(self, subnet):
        """(usable_hosts, {status: n}, used_total) for a subnet row, from its stored addresses."""
        try:
            netobj = ipaddress.ip_network(subnet["cidr"], strict=False)
        except ValueError:
            return 0, {}, 0
        if netobj.version == 4:
            usable = netobj.num_addresses - (2 if netobj.prefixlen <= 30 else 0)
        else:
            usable = min(netobj.num_addresses, 1 << 24)   # IPv6 is effectively unbounded; cap for a percentage
        rows = self.db.q("SELECT status, COUNT(*) AS n FROM ipam_addresses WHERE subnet_id=? GROUP BY status", (subnet["id"],))
        by = {r["status"]: r["n"] for r in rows}
        used = sum(by.values())
        return usable, by, used

    def _subnet_public(self, s, with_counts=True):
        out = dict(s)
        out["org"] = self._org_name(s.get("org_id"))
        out["reserved"] = self._reserved(net(s["cidr"])) if s.get("cidr") else False
        if s.get("vlan_id"):
            v = self.db.one("SELECT number, name FROM ipam_vlans WHERE id=?", (s["vlan_id"],))
            out["vlan"] = (f"VLAN {v['number']}" + (f" · {v['name']}" if v["name"] else "")) if v else None
        if s.get("vrf_id"):
            v = self.db.one("SELECT name FROM ipam_vrfs WHERE id=?", (s["vrf_id"],))
            out["vrf"] = v["name"] if v else None
        if with_counts:
            usable, by, used = self._counts(s)
            out["usable"] = usable
            out["counts"] = by
            out["used_total"] = used
            out["usage"] = round(100 * used / usable) if usable else 0
        if s.get("dhcp_size"):   # how full the DHCP pool is (separate from overall subnet usage)
            out["dhcp_usage"] = round(100 * (s.get("dhcp_used") or 0) / s["dhcp_size"])
        if s.get("dhcp_ranges"):   # the pool's address range(s), for the block map and the edit form
            try:
                out["dhcp_ranges"] = json.loads(s["dhcp_ranges"]) or []
            except (ValueError, TypeError):
                out["dhcp_ranges"] = []
        if s.get("device_id"):   # the router this subnet was discovered on / is gatewayed by - so you can jump to it
            dev = self.db.one("SELECT name FROM devices WHERE id=?", (s["device_id"],))
            out["router"] = dev["name"] if dev else None
        return out

    # --- sections -----------------------------------------------------------------------------------------------
    def tree(self, org=None):
        """Sections (nested) and, separately, the client pivot - what the left sidebar needs.
        A client user (org set) sees only their own organization's subnets - no free-form sections, no other clients."""
        if org:
            subs = [self._subnet_public(s) for s in
                    self.db.q("SELECT * FROM ipam_subnets WHERE org_id=? ORDER BY family, cidr", (int(org),))]
            clients = self.db.q("SELECT o.id, o.name, COUNT(s.id) AS subnets FROM orgs o "
                                "JOIN ipam_subnets s ON s.org_id=o.id WHERE o.id=? GROUP BY o.id", (int(org),))
            return {"sections": [], "subnets": subs, "clients": clients, "scoped": True}
        secs = self.db.q("SELECT * FROM ipam_sections ORDER BY pos, name")
        subs = [self._subnet_public(s) for s in self.db.q("SELECT * FROM ipam_subnets ORDER BY family, cidr")]
        clients = self.db.q("SELECT o.id, o.name, COUNT(s.id) AS subnets FROM orgs o "
                            "JOIN ipam_subnets s ON s.org_id=o.id GROUP BY o.id ORDER BY o.name")
        return {"sections": secs, "subnets": subs, "clients": clients}

    def syncable_orgs(self):
        """Clients the Sync picker offers: any with an adopted MikroTik OR a UniFi / UISP site (so a UniFi-only client
        with no MikroTik can still be synced - that's the whole point of the UniFi overlay)."""
        return self.db.q("""SELECT o.id, o.name,
            (SELECT COUNT(*) FROM devices d WHERE d.org_id=o.id AND d.state='adopted') AS routers,
            (SELECT COUNT(*) FROM devices d WHERE d.org_id=o.id AND d.state='adopted' AND d.online=1) AS online,
            (SELECT COUNT(*) FROM net_sites s WHERE s.org_id=o.id) AS unifi_sites
            FROM orgs o WHERE o.active=1 AND (
              EXISTS (SELECT 1 FROM devices d WHERE d.org_id=o.id AND d.state='adopted')
              OR EXISTS (SELECT 1 FROM net_sites s WHERE s.org_id=o.id))
            ORDER BY o.name""")

    def _usable(self, netobj):
        """Assignable host count for a network: IPv4 minus network+broadcast for /30 and larger; IPv6 capped so a
        huge prefix doesn't dominate utilization math."""
        if netobj.version == 4:
            return netobj.num_addresses - (2 if netobj.prefixlen <= 30 else 0)
        return min(netobj.num_addresses, 1 << 24)

    def dashboard(self, org=None):
        """A rich operations overview for someone running many clients' networks: headline counts, overall IP capacity
        and utilization, a health breakdown of every subnet, the address-status and discovery mix, a per-client
        rollup, device inventory by type, subnet-size spread, actionable alerts (near-full / over-threshold / stale /
        offline), the busiest subnets, what changed recently, and the hosts currently offline. Scoped to one client
        when `org` is set. One pass over subnets drives most of it; a few small GROUP BY queries do the rest."""
        oid = int(org) if org else None
        sw, sa = (" WHERE org_id=?", (oid,)) if oid else ("", ())
        now = self._now()
        week_ago, stale_cut = now - 7 * 86400, now - 30 * 86400
        org_names = {r["id"]: r["name"] for r in self.db.q("SELECT id, name FROM orgs")}

        def one(sql, args=()):
            r = self.db.one(sql, args)
            return (r["n"] if r and r["n"] is not None else 0)

        counts = {
            "subnets": one(f"SELECT COUNT(*) AS n FROM ipam_subnets{sw}", sa),
            "addresses": one("SELECT COUNT(*) AS n FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id"
                             + (" WHERE s.org_id=?" if oid else ""), sa),
            "vlans": one(f"SELECT COUNT(*) AS n FROM ipam_vlans{sw}", sa),
            "vrfs": one(f"SELECT COUNT(*) AS n FROM ipam_vrfs{sw}", sa),
            "devices": one(f"SELECT COUNT(*) AS n FROM ipam_devices{sw}", sa),
            "racks": one(f"SELECT COUNT(*) AS n FROM ipam_racks{sw}", sa),
            "locations": one(f"SELECT COUNT(*) AS n FROM ipam_locations{sw}", sa),
            "sections": 0 if oid else one("SELECT COUNT(*) AS n FROM ipam_sections"),
            "clients": 1 if oid else one("SELECT COUNT(DISTINCT org_id) AS n FROM ipam_subnets WHERE org_id IS NOT NULL"),
        }

        # ---- single pass over every subnet (with its used count) drives capacity, health, per-client, sizes, alerts
        main = self.db.q(
            "SELECT s.id, s.cidr, s.name, s.org_id, s.source, s.threshold, s.mark_full, s.family, s.first_seen, "
            "s.dhcp_size, s.dhcp_used, s.dhcp_pools, COALESCE(s.last_seen, s.first_seen, s.created_at) AS seen, "
            "(SELECT COUNT(*) FROM ipam_addresses a WHERE a.subnet_id=s.id) AS used "
            "FROM ipam_subnets s" + (" WHERE s.org_id=?" if oid else ""), sa)
        total_used = total_usable = v6 = new_subnets = full_n = 0
        bands = {"free": 0, "low": 0, "moderate": 0, "high": 0, "critical": 0, "full": 0}
        per_client, prefix, srcmix = {}, {}, {"discovered": 0, "manual": 0}
        util, over_threshold, dhcp_pools = [], [], []
        for r in main:
            srcmix[r["source"]] = srcmix.get(r["source"], 0) + 1
            if r["first_seen"] and r["first_seen"] >= week_ago:
                new_subnets += 1
            try:
                netobj = ipaddress.ip_network(r["cidr"], strict=False)
            except ValueError:
                continue
            prefix[netobj.prefixlen] = prefix.get(netobj.prefixlen, 0) + 1
            if netobj.version == 6:
                v6 += 1
            usable = self._usable(netobj)
            if usable <= 0:
                continue
            used, full = r["used"], bool(r["mark_full"])
            pct = 100 if full else round(100 * used / usable)
            total_used += used
            total_usable += usable
            if full or pct >= 100:
                bands["full"] += 1; full_n += 1
            elif pct >= 90:
                bands["critical"] += 1
            elif pct >= 75:
                bands["high"] += 1
            elif pct >= 50:
                bands["moderate"] += 1
            elif pct > 0:
                bands["low"] += 1
            else:
                bands["free"] += 1
            thr = r["threshold"] if r["threshold"] is not None else 80
            row = {"id": r["id"], "cidr": r["cidr"], "name": r["name"], "org": org_names.get(r["org_id"]),
                   "used": used, "usable": usable, "usage": pct}
            util.append(row)
            if not full and pct >= thr:
                over_threshold.append({**row, "threshold": thr})
            if (r["dhcp_size"] or 0) >= DHCP_MIN_POOL:   # a DHCP pool filling up - tracked separately from overall subnet usage
                du, dpct = r["dhcp_used"] or 0, min(100, round(100 * (r["dhcp_used"] or 0) / r["dhcp_size"]))
                if dpct >= 85:
                    dhcp_pools.append({"id": r["id"], "cidr": r["cidr"], "name": r["name"], "org": org_names.get(r["org_id"]),
                                       "used": du, "size": r["dhcp_size"], "usage": dpct, "pools": r["dhcp_pools"]})
            pc = per_client.setdefault(r["org_id"], {"org_id": r["org_id"], "name": org_names.get(r["org_id"]) or "Unassigned",
                                                     "subnets": 0, "used": 0, "usable": 0, "devices": 0})
            pc["subnets"] += 1; pc["used"] += used; pc["usable"] += usable
        util.sort(key=lambda x: (x["usage"], x["used"]), reverse=True)
        over_threshold.sort(key=lambda x: x["usage"], reverse=True)

        # devices per client (fold into the rollup; a client with devices but no subnets still shows)
        for r in self.db.q("SELECT org_id, COUNT(*) AS n FROM ipam_devices" + (" WHERE org_id=?" if oid else "") + " GROUP BY org_id", sa):
            pc = per_client.get(r["org_id"])
            if pc:
                pc["devices"] = r["n"]
            elif r["org_id"]:
                per_client[r["org_id"]] = {"org_id": r["org_id"], "name": org_names.get(r["org_id"]) or "Unassigned",
                                           "subnets": 0, "used": 0, "usable": 0, "devices": r["n"]}
        clients = []
        for pc in per_client.values():
            pc["usage"] = round(100 * pc["used"] / pc["usable"]) if pc["usable"] else 0
            clients.append(pc)
        clients.sort(key=lambda x: (x["usable"], x["used"], x["subnets"]), reverse=True)

        # address status + source mix, device types - small GROUP BYs
        amix = (" JOIN ipam_subnets s ON s.id=a.subnet_id" + (" WHERE s.org_id=?" if oid else ""))
        status_mix = {r["status"]: r["n"] for r in self.db.q(f"SELECT a.status, COUNT(*) AS n FROM ipam_addresses a{amix} GROUP BY a.status", sa)}
        addr_src = {r["source"]: r["n"] for r in self.db.q(f"SELECT a.source, COUNT(*) AS n FROM ipam_addresses a{amix} GROUP BY a.source", sa)}
        dev_types = [{"name": r["name"] or "Unspecified", "n": r["n"]} for r in self.db.q(
            "SELECT t.name AS name, COUNT(*) AS n FROM ipam_devices d LEFT JOIN ipam_device_types t ON t.id=d.type_id"
            + (" WHERE d.org_id=?" if oid else "") + " GROUP BY t.name ORDER BY n DESC", sa)]

        # recently seen / discovered subnets, and hosts currently offline
        rq = ("SELECT id, cidr, name, org_id, source, COALESCE(last_seen, first_seen, created_at) AS seen "
              "FROM ipam_subnets" + (" WHERE org_id=?" if oid else "") + " ORDER BY seen DESC LIMIT 8")
        recent = [{"id": r["id"], "cidr": r["cidr"], "name": r["name"], "org": org_names.get(r["org_id"]),
                   "source": r["source"], "seen": r["seen"]} for r in self.db.q(rq, sa)]
        oq = ("SELECT a.ip, a.hostname, a.last_seen, a.subnet_id, s.cidr, s.org_id FROM ipam_addresses a "
              "JOIN ipam_subnets s ON s.id=a.subnet_id WHERE a.status='offline'" + (" AND s.org_id=?" if oid else "")
              + " ORDER BY a.last_seen DESC LIMIT 10")
        offline = [{"ip": r["ip"], "hostname": r["hostname"], "subnet": r["cidr"], "subnet_id": r["subnet_id"],
                    "org": org_names.get(r["org_id"]), "last_seen": r["last_seen"]} for r in self.db.q(oq, sa)]

        offline_n = one("SELECT COUNT(*) AS n FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id "
                        "WHERE a.status='offline'" + (" AND s.org_id=?" if oid else ""), sa)
        stale_n = one("SELECT COUNT(*) AS n FROM ipam_subnets WHERE source='discovered' AND COALESCE(last_seen,0) < ?"
                      + (" AND org_id=?" if oid else ""), ((stale_cut, oid) if oid else (stale_cut,)))
        new_addr = one("SELECT COUNT(*) AS n FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id "
                       "WHERE a.created_at >= ?" + (" AND s.org_id=?" if oid else ""), ((week_ago, oid) if oid else (week_ago,)))

        capacity = {"used": total_used, "usable": total_usable, "free": max(0, total_usable - total_used),
                    "usage": round(100 * total_used / total_usable) if total_usable else 0, "v6_subnets": v6}
        # passive daily utilization snapshot (idempotent per day+scope; org_id 0 = the whole estate) -> the trend chart
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        try:
            self.db.run("INSERT OR REPLACE INTO ipam_stats_daily (day, org_id, used, usable, subnets, addresses) "
                        "VALUES (?,?,?,?,?,?)", (today, oid or 0, total_used, total_usable, counts["subnets"], counts["addresses"]))
        except Exception:
            pass   # a dashboard read must never fail because the snapshot write did
        trend = [{"day": t["day"], "used": t["used"], "usage": round(100 * t["used"] / t["usable"]) if t["usable"] else 0}
                 for t in self.db.q("SELECT day, used, usable FROM ipam_stats_daily WHERE org_id=? ORDER BY day DESC LIMIT 30",
                                    (oid or 0,))][::-1]
        dhcp_pools.sort(key=lambda x: x["usage"], reverse=True)
        alerts = {"over_threshold": over_threshold[:8], "over_threshold_n": len(over_threshold),
                  "full": full_n, "offline": offline_n, "stale": stale_n,
                  "dhcp_pools": dhcp_pools[:8], "dhcp_pools_n": len(dhcp_pools),
                  "dhcp_full": sum(1 for p in dhcp_pools if p["usage"] >= 100)}
        change = {"new_subnets": new_subnets, "new_addresses": new_addr}
        return {"counts": counts, "capacity": capacity, "health": bands, "status_mix": status_mix,
                "source_mix": {"subnets": srcmix, "addresses": addr_src}, "clients": clients[:12], "client_total": len(clients),
                "devices_by_type": dev_types, "prefix_sizes": sorted(({"pfx": k, "n": v} for k, v in prefix.items()), key=lambda x: x["pfx"]),
                "alerts": alerts, "change": change, "trend": trend, "utilization": util[:8], "recent": recent,
                "offline": offline, "scoped": bool(oid)}

    def section_save(self, b, user):
        name = str(b.get("name") or "").strip()[:80]
        if not name:
            raise IpamError("Give the section a name.")
        parent = int(b["parent_id"]) if b.get("parent_id") else None
        now = self._now()
        if b.get("id"):
            self.db.run("UPDATE ipam_sections SET name=?, description=?, parent_id=?, updated_at=? WHERE id=?",
                        (name, str(b.get("description") or "")[:500], parent, now, int(b["id"])))
            return int(b["id"])
        return self.db.run("INSERT INTO ipam_sections (parent_id, name, description, pos, created_by, created_at) "
                           "VALUES (?,?,?,?,?,?)", (parent, name, str(b.get("description") or "")[:500],
                                                    int(b.get("pos") or 0), user, now))

    def section_delete(self, sid):
        self.db.run("DELETE FROM ipam_sections WHERE id=?", (int(sid),))

    # --- subnets ------------------------------------------------------------------------------------------------
    def subnets(self, org_id=None, section_id=None, q=None):
        where, args = [], []
        if org_id:
            where.append("org_id=?"); args.append(int(org_id))
        if section_id:
            where.append("section_id=?"); args.append(int(section_id))
        if q:
            where.append("(cidr LIKE ? OR name LIKE ?)"); args += [f"%{q}%", f"%{q}%"]
        sql = "SELECT * FROM ipam_subnets" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY family, cidr"
        return [self._subnet_public(s) for s in self.db.q(sql, args)]

    def subnet(self, sid):
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (int(sid),))
        if not s:
            raise IpamError("That subnet doesn't exist.")
        out = self._subnet_public(s)
        out["addresses"] = self.db.q("""SELECT a.*, d.name AS port_device FROM ipam_addresses a
                                        LEFT JOIN devices d ON d.id=a.port_device_id
                                        WHERE a.subnet_id=? ORDER BY a.ip_sort, a.ip""", (int(sid),))
        return out

    def subnet_save(self, b, user):
        netobj = net(b.get("cidr"))
        cidr = str(netobj)
        org_id = int(b["org_id"]) if b.get("org_id") else None
        section_id = int(b["section_id"]) if b.get("section_id") else None
        if not org_id and not section_id:
            raise IpamError("A subnet needs a client or a section (or both).")
        if self._reserved(netobj) and not b.get("allow_reserved"):
            raise IpamError(f"{cidr} is inside TikManager's management range ({self.reserved}); it's reserved.")
        now = self._now()
        sid = b.get("id")
        # overlap guard within the same client (ignore an exact match to self; a true supernet/subnet nest is allowed)
        for other in self.db.q("SELECT id, cidr FROM ipam_subnets WHERE COALESCE(org_id,0)=? AND id!=?",
                               (org_id or 0, int(sid or 0))):
            o = net(other["cidr"])
            if o.version == netobj.version and o != netobj and o.overlaps(netobj) and not (o.subnet_of(netobj) or netobj.subnet_of(o)):
                raise IpamError(f"{cidr} overlaps {other['cidr']} already recorded for this client.")
        fields = dict(cidr=cidr, family=netobj.version, org_id=org_id, section_id=section_id,
                      vlan_id=int(b["vlan_id"]) if b.get("vlan_id") else None, vrf_id=int(b["vrf_id"]) if b.get("vrf_id") else None,
                      name=str(b.get("name") or "")[:120], gateway=str(b.get("gateway") or "")[:64] or None,
                      is_pool=1 if b.get("is_pool") else 0, mark_full=1 if b.get("mark_full") else 0,
                      notes=str(b.get("notes") or "")[:2000], updated_at=now)
        # Define a DHCP pool by hand (for a subnet with no router-synced pool). Blank clears it.
        if "dhcp_start" in b or "dhcp_end" in b:
            fields["dhcp_ranges"] = self._dhcp_range_json(b.get("dhcp_start"), b.get("dhcp_end"), netobj)
        if "threshold" in b:   # alert when this subnet is this % full (blank = the default, 80%)
            t = str(b.get("threshold") or "").strip().rstrip("%")
            if t and not (t.isdigit() and 1 <= int(t) <= 100):
                raise IpamError("The alert threshold is a percentage from 1 to 100 (or blank for 80%).")
            fields["threshold"] = int(t) if t else None
        if "watch" in b:
            fields["watch"] = 1 if b.get("watch") else 0
        if "scan" in b:   # scan it from its router with each scheduled sync (only a router-discovered subnet has one)
            fields["scan"] = 1 if b.get("scan") else 0
            if fields["scan"]:
                old = self.db.one("SELECT device_id, cidr FROM ipam_subnets WHERE id=?", (int(sid),)) if sid else None
                if not (old and old["device_id"]):
                    raise IpamError("Only a subnet found on a managed router can be scanned - there's no router to scan this one from.")
                if net(old["cidr"]).prefixlen < self.SCAN_MIN_PREFIX:
                    raise IpamError(f"Subnets up to a /{self.SCAN_MIN_PREFIX} can be scanned - this one is too big.")
        if "custom" in b:
            old = self.db.one("SELECT custom FROM ipam_subnets WHERE id=?", (int(sid),)) if sid else None
            fields["custom"] = self._custom("subnet", b.get("custom"), old["custom"] if old else None)
        if sid:
            cols = ", ".join(f"{k}=?" for k in fields)
            self.db.run(f"UPDATE ipam_subnets SET {cols} WHERE id=?", (*fields.values(), int(sid)))
            return int(sid)
        return self.db.run("INSERT INTO ipam_subnets (cidr, family, org_id, section_id, vlan_id, vrf_id, name, gateway, is_pool, "
                           "mark_full, notes, dhcp_ranges, threshold, watch, custom, source, first_seen, created_by, created_at, updated_at) "
                           "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'manual',?,?,?,?)",
                           (cidr, netobj.version, org_id, section_id, fields["vlan_id"], fields["vrf_id"], fields["name"],
                            fields["gateway"], fields["is_pool"], fields["mark_full"], fields["notes"],
                            fields.get("dhcp_ranges"), fields.get("threshold"), fields.get("watch", 0),
                            fields.get("custom", "{}"), now, user, now, now))

    @staticmethod
    def _dhcp_range_json(start, end, netobj):
        """Validate a hand-entered DHCP range and return it as JSON [["start","end"]], or None if blank."""
        start, end = str(start or "").strip(), str(end or "").strip()
        if not start and not end:
            return None
        if not start or not end:
            raise IpamError("A DHCP range needs both a start and an end address.")
        try:
            a, b2 = ipaddress.ip_address(start), ipaddress.ip_address(end)
        except ValueError:
            raise IpamError("The DHCP start and end must be valid IP addresses.")
        if a.version != netobj.version or a not in netobj or b2 not in netobj:
            raise IpamError(f"The DHCP range must be inside {netobj}.")
        if int(a) > int(b2):
            a, b2 = b2, a
        return json.dumps([[str(a), str(b2)]])

    def subnet_delete(self, sid):
        self.db.run("DELETE FROM ipam_subnets WHERE id=?", (int(sid),))

    def subnet_split(self, sid, newprefix, user):
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (int(sid),))
        if not s:
            raise IpamError("That subnet doesn't exist.")
        parent = net(s["cidr"])
        newprefix = int(newprefix)
        if newprefix <= parent.prefixlen or newprefix > (32 if parent.version == 4 else 128):
            raise IpamError(f"Pick a prefix longer than /{parent.prefixlen}.")
        kids = list(parent.subnets(new_prefix=newprefix))
        if len(kids) > 1024:
            raise IpamError("That split would make too many subnets at once.")
        now, made = self._now(), 0
        for k in kids:
            if self.db.one("SELECT id FROM ipam_subnets WHERE cidr=? AND COALESCE(org_id,0)=? AND COALESCE(section_id,0)=?",
                           (str(k), s["org_id"] or 0, s["section_id"] or 0)):
                continue
            self.db.run("INSERT INTO ipam_subnets (cidr, family, parent_id, org_id, section_id, source, created_by, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,'manual',?,?,?)", (str(k), k.version, int(sid), s["org_id"], s["section_id"], user, now, now))
            made += 1
        return {"created": made, "children": len(kids)}

    def first_free(self, sid):
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (int(sid),))
        if not s:
            raise IpamError("That subnet doesn't exist.")
        netobj = net(s["cidr"])
        taken = {r["ip"] for r in self.db.q("SELECT ip FROM ipam_addresses WHERE subnet_id=?", (int(sid),))}
        hosts = netobj.hosts() if netobj.prefixlen <= 30 else netobj
        gw = s.get("gateway")
        for h in hosts:
            ip = str(h)
            if ip == gw or ip in taken:
                continue
            return {"ip": ip}
        return {"ip": None}

    # --- addresses ----------------------------------------------------------------------------------------------
    def address_save(self, b, user):
        sid = int(b.get("subnet_id") or 0)
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (sid,))
        if not s:
            raise IpamError("Pick a subnet first.")
        ip = str(_ip(b.get("ip")))
        if ipaddress.ip_address(ip) not in net(s["cidr"]):
            raise IpamError(f"{ip} isn't inside {s['cidr']}.")
        status = str(b.get("status") or "used")
        if status not in ("used", "reserved", "dhcp", "offline", "gateway"):
            status = "used"
        now = self._now()
        row = dict(status=status, hostname=str(b.get("hostname") or "")[:120] or None, mac=str(b.get("mac") or "")[:32] or None,
                   owner=str(b.get("owner") or "")[:120] or None, dns_name=str(b.get("dns_name") or "")[:255] or None,
                   ptr=str(b.get("ptr") or "")[:255] or None, notes=str(b.get("notes") or "")[:2000] or None, updated_at=now)
        existing = self.db.one("SELECT * FROM ipam_addresses WHERE id=? AND subnet_id=?", (int(b["id"]), sid)) if b.get("id") else None
        existing = existing or self.db.one("SELECT * FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
        row["custom"] = self._custom("address", b.get("custom"), existing["custom"] if existing else None)
        if existing:
            if existing["ip"] != ip and self.db.one("SELECT 1 FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip)):
                raise IpamError(f"{ip} already has a record in this subnet.")
            cols = ", ".join(f"{k}=?" for k in row) + ", ip=?, ip_sort=?, source='manual'"
            self.db.run(f"UPDATE ipam_addresses SET {cols} WHERE id=?", (*row.values(), ip, _ipint(ip), existing["id"]))
            ch = {k: [existing[k], row[k]] for k in _HIST_FIELDS if (existing[k] or None) != (row[k] or None)}
            if existing["custom"] != row["custom"]:
                ch["custom"] = [json.loads(existing["custom"] or "{}"), json.loads(row["custom"])]
            if existing["ip"] != ip:   # renumbered: the old address's history says where it went
                self._hist(sid, existing["ip"], "removed", user, {"moved to": [None, ip]}, now)
                self._hist(sid, ip, "new", user, {k: [None, row[k]] for k in _HIST_FIELDS if row[k]}, now)
            elif ch:
                self._hist(sid, ip, "changed", user, ch, now)
            return existing["id"]
        aid = self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, owner, dns_name, ptr, "
                          "notes, custom, source, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'manual',?,?,?)",
                          (sid, ip, _ipint(ip), status, row["hostname"], row["mac"], row["owner"], row["dns_name"], row["ptr"],
                           row["notes"], row["custom"], user, now, now))
        self._hist(sid, ip, "new", user, {k: [None, row[k]] for k in _HIST_FIELDS if row[k]}, now)
        return aid

    def address_delete(self, aid, user="manual"):
        row = self.db.one("SELECT * FROM ipam_addresses WHERE id=?", (int(aid),))
        if not row:
            return
        self.db.run("DELETE FROM ipam_addresses WHERE id=?", (int(aid),))
        self._hist(row["subnet_id"], row["ip"], "removed", user,
                   {k: [row[k], None] for k in ("status", "hostname", "mac", "owner") if row[k]})

    # --- custom fields (Settings > Custom fields): extra columns on subnets / addresses ----------------------------
    def fields(self, scope=None):
        rows = self.db.q("SELECT * FROM ipam_fields" + (" WHERE scope=?" if scope else "") + " ORDER BY scope, pos, id",
                         (scope,) if scope else ())
        for r in rows:
            try:
                r["choices"] = json.loads(r["choices"]) if r["choices"] else []
            except ValueError:
                r["choices"] = []
        return rows

    def field_save(self, b, user):
        scope = b.get("scope")
        if scope not in ("subnet", "address"):
            raise IpamError("A custom field is for subnets or for addresses.")
        name = str(b.get("name") or "").strip()[:60]
        if not name:
            raise IpamError("Give the field a name.")
        kind = b.get("kind") if b.get("kind") in FIELD_KINDS else "text"
        choices = None
        if kind == "list":
            raw = b.get("choices")
            items = raw if isinstance(raw, list) else str(raw or "").replace("\n", ",").split(",")
            items = list(dict.fromkeys(str(x).strip()[:60] for x in items if str(x).strip()))[:50]
            if not items:
                raise IpamError("A list field needs its choices (separate them with commas).")
            choices = json.dumps(items)
        clash = self.db.one("SELECT id FROM ipam_fields WHERE scope=? AND lower(name)=lower(?) AND id!=?", (scope, name, int(b.get("id") or 0)))
        if clash:
            raise IpamError(f"There's already a field called {name} on {scope}es." if scope == "address" else
                            f"There's already a field called {name} on subnets.")
        if b.get("id"):
            self.db.run("UPDATE ipam_fields SET name=?, kind=?, choices=?, pos=? WHERE id=? AND scope=?",
                        (name, kind, choices, int(b.get("pos") or 0), int(b["id"]), scope))
            return int(b["id"])
        if len(self.fields(scope)) >= 30:
            raise IpamError("That's the most custom fields there can be (30).")
        return self.db.run("INSERT INTO ipam_fields (scope, name, kind, choices, pos, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                           (scope, name, kind, choices, int(b.get("pos") or 0), user, self._now()))

    def field_delete(self, fid):
        """Values stay in each record's JSON (harmless - unknown ids are ignored), so deleting a field is instant."""
        self.db.run("DELETE FROM ipam_fields WHERE id=?", (int(fid),))

    def _custom(self, scope, given, old_json):
        """Merge submitted custom values ({field id: value}) into a record's custom JSON, checked against each field's
        type. Fields not submitted keep their value; a blank value removes it."""
        try:
            cur = json.loads(old_json or "{}") or {}
        except ValueError:
            cur = {}
        if not isinstance(given, dict):
            return json.dumps(cur)
        for f in self.fields(scope):
            k = str(f["id"])
            if k not in given:
                continue
            v = str(given[k] if given[k] is not None else "").strip()[:500]
            if not v:
                cur.pop(k, None)
                continue
            if f["kind"] == "number":
                try:
                    float(v)
                except ValueError:
                    raise IpamError(f"{f['name']} has to be a number.") from None
            elif f["kind"] == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
                raise IpamError(f"{f['name']} has to be a date (YYYY-MM-DD).")
            elif f["kind"] == "list" and v not in f["choices"]:
                raise IpamError(f"{f['name']} has to be one of: {', '.join(f['choices'])}.")
            cur[k] = v
        return json.dumps(cur)

    # --- history: what happened to each IP ------------------------------------------------------------------------
    def _hist(self, sid, ip, kind, by, changes=None, now=None, auto=False):
        try:
            self.db.run("INSERT INTO ipam_history (subnet_id, ip, at, by, kind, changes, auto) VALUES (?,?,?,?,?,?,?)",
                        (sid, ip, now or self._now(), (by or "")[:120], kind, json.dumps(changes) if changes else None, 1 if auto else 0))
        except Exception:  # noqa: BLE001 - history must never stop a save or a sync
            pass

    def _hist_live(self, sid, ip, row, by, now, mac=None, status=None, host=None):
        """A discovery source (router, collector, UniFi) saw `ip`. Record 'new' the first time, and a different MAC
        than the one on file (a replaced device - or two devices fighting over one address). Hostname / status
        changes from discovery aren't recorded: two sources naming one host differently would fill the history."""
        if row is None:
            self._hist(sid, ip, "new", by, {k: [None, v] for k, v in (("status", status), ("mac", mac), ("hostname", host)) if v}, now, auto=True)
            return
        if not (mac and row["mac"]) or _mac(mac) == _mac(row["mac"]):
            return
        last = self.db.one("SELECT kind, changes FROM ipam_history WHERE subnet_id=? AND ip=? ORDER BY id DESC LIMIT 1", (sid, ip))
        if last and last["kind"] == "mac":   # don't repeat the same difference every sync (a manual row keeps its MAC)
            try:
                if _mac((json.loads(last["changes"] or "{}").get("mac") or [None, None])[1]) == _mac(mac):
                    return
            except ValueError:
                pass
        self._hist(sid, ip, "mac", by, {"mac": [row["mac"], mac]}, now, auto=True)

    def history(self, sid, ip, limit=200):
        rows = self.db.q("SELECT at, by, kind, changes FROM ipam_history WHERE subnet_id=? AND ip=? ORDER BY at DESC, id DESC LIMIT ?",
                         (int(sid), str(ip), int(limit)))
        names = {str(f["id"]): f["name"] for f in self.fields()}
        for r in rows:
            try:
                ch = json.loads(r["changes"] or "{}") or {}
            except ValueError:
                ch = {}
            if "custom" in ch:   # custom values: show the field names, not their ids
                b4, af = ch.pop("custom")
                for k in set(b4 or {}) | set(af or {}):
                    if (b4 or {}).get(k) != (af or {}).get(k):
                        ch[names.get(k, "field " + k)] = [(b4 or {}).get(k), (af or {}).get(k)]
            r["changes"] = ch
        return rows

    def prune_history(self):
        self.db.run("DELETE FROM ipam_history WHERE at < ?", (self._now() - HISTORY_DAYS * 86400,))

    # --- search -------------------------------------------------------------------------------------------------
    def search(self, q, org=None):
        q = (q or "").strip()
        if not q:
            return {"subnets": [], "addresses": []}
        like = f"%{q}%"
        og = " AND org_id=?" if org else ""
        oa = (int(org),) if org else ()
        # custom field values too - but not for a bare number, which would match the field ids in every record's JSON
        cust = not re.fullmatch(r"[\d.]+", q)
        subs = [self._subnet_public(s, with_counts=False) for s in
                self.db.q(f"SELECT * FROM ipam_subnets WHERE (cidr LIKE ? OR name LIKE ?{' OR custom LIKE ?' if cust else ''}){og} "
                          "ORDER BY cidr LIMIT 50", (like, like, *((like,) if cust else ()), *oa))]
        og2 = " AND s.org_id=?" if org else ""
        addrs = self.db.q("SELECT a.*, s.cidr AS subnet_cidr FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id "
                          f"WHERE (a.ip LIKE ? OR a.hostname LIKE ? OR a.mac LIKE ? OR a.owner LIKE ? OR a.notes LIKE ?"
                          f"{' OR a.custom LIKE ?' if cust else ''}){og2} ORDER BY a.ip_sort LIMIT 100",
                          (like, like, like, like, like, *((like,) if cust else ()), *oa))
        return {"subnets": subs, "addresses": addrs}

    # --- VLANs & VRFs -------------------------------------------------------------------------------------------
    def vlans(self, org_id=None):
        where = "WHERE v.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"SELECT v.*, o.name AS org, (SELECT COUNT(*) FROM ipam_subnets s WHERE s.vlan_id=v.id) AS subnets "
                        f"FROM ipam_vlans v LEFT JOIN orgs o ON o.id=v.org_id {where} ORDER BY v.l2domain, v.number", args)

    def vlan_save(self, b, user):
        number = int(b.get("number") or 0)
        if not (1 <= number <= 4094):
            raise IpamError("A VLAN number is 1-4094.")
        l2 = str(b.get("l2domain") or "default").strip()[:60] or "default"
        org_id = int(b["org_id"]) if b.get("org_id") else None
        if self.db.one("SELECT id FROM ipam_vlans WHERE number=? AND l2domain=? AND id!=?", (number, l2, int(b.get("id") or 0))):
            raise IpamError(f"VLAN {number} already exists in L2 domain '{l2}'.")
        now = self._now()
        if b.get("id"):
            self.db.run("UPDATE ipam_vlans SET number=?, name=?, l2domain=?, org_id=?, notes=?, updated_at=? WHERE id=?",
                        (number, str(b.get("name") or "")[:80], l2, org_id, str(b.get("notes") or "")[:500], now, int(b["id"])))
            return int(b["id"])
        return self.db.run("INSERT INTO ipam_vlans (number, name, l2domain, org_id, notes, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                           (number, str(b.get("name") or "")[:80], l2, org_id, str(b.get("notes") or "")[:500], user, now))

    def vlan_delete(self, vid):
        self.db.run("DELETE FROM ipam_vlans WHERE id=?", (int(vid),))

    def vrfs(self, org_id=None):
        where = "WHERE v.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"SELECT v.*, o.name AS org, (SELECT COUNT(*) FROM ipam_subnets s WHERE s.vrf_id=v.id) AS subnets "
                        f"FROM ipam_vrfs v LEFT JOIN orgs o ON o.id=v.org_id {where} ORDER BY v.name", args)

    def vrf_save(self, b, user):
        name = str(b.get("name") or "").strip()[:80]
        rd = str(b.get("rd") or "").strip()[:40]
        if not name or not rd:
            raise IpamError("A VRF needs a name and a route distinguisher (RD, e.g. 65000:1).")
        org_id = int(b["org_id"]) if b.get("org_id") else None
        now = self._now()
        if b.get("id"):
            self.db.run("UPDATE ipam_vrfs SET rd=?, name=?, description=?, org_id=?, updated_at=? WHERE id=?",
                        (rd, name, str(b.get("description") or "")[:300], org_id, now, int(b["id"])))
            return int(b["id"])
        return self.db.run("INSERT INTO ipam_vrfs (rd, name, description, org_id, created_by, created_at) VALUES (?,?,?,?,?,?)",
                           (rd, name, str(b.get("description") or "")[:300], org_id, user, now))

    def vrf_delete(self, vid):
        self.db.run("DELETE FROM ipam_vrfs WHERE id=?", (int(vid),))

    # --- device types, locations & devices ----------------------------------------------------------------------
    def device_types(self):
        return self.db.q("SELECT * FROM ipam_device_types ORDER BY builtin DESC, name")

    def _type_id(self, name):
        r = self.db.one("SELECT id FROM ipam_device_types WHERE name=?", (name,))
        return r["id"] if r else None

    def locations(self, org_id=None):
        where = "WHERE l.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"SELECT l.*, o.name AS org, (SELECT COUNT(*) FROM ipam_devices d WHERE d.location_id=l.id) AS devices, "
                        f"(SELECT COUNT(*) FROM ipam_buildings b WHERE b.location_id=l.id) AS buildings "
                        f"FROM ipam_locations l LEFT JOIN orgs o ON o.id=l.org_id {where} ORDER BY l.name", args)

    def location_save(self, b, user):
        name = str(b.get("name") or "").strip()[:120]
        if not name:
            raise IpamError("Give the location a name.")
        org_id = int(b["org_id"]) if b.get("org_id") else None
        now = self._now()
        pin = self._pin(b) if ("lat" in b or "lon" in b) else None   # where it is on the globe (left alone when not sent)
        if b.get("id"):
            self.db.run("UPDATE ipam_locations SET name=?, address=?, org_id=?, notes=?, updated_at=? WHERE id=?",
                        (name, str(b.get("address") or "")[:300] or None, org_id, str(b.get("notes") or "")[:1000] or None, now, int(b["id"])))
            if pin is not None:
                self.db.run("UPDATE ipam_locations SET lat=?, lon=? WHERE id=?", (*pin, int(b["id"])))
            return int(b["id"])
        lid = self.db.run("INSERT INTO ipam_locations (name, address, org_id, notes, created_by, created_at) VALUES (?,?,?,?,?,?)",
                          (name, str(b.get("address") or "")[:300] or None, org_id, str(b.get("notes") or "")[:1000] or None, user, now))
        if pin is not None:
            self.db.run("UPDATE ipam_locations SET lat=?, lon=? WHERE id=?", (*pin, lid))
        self._seed_building(lid, user)   # every location starts with a "Main Office" building (-> "Data Room" -> "Rack 1")
        return lid

    def _pin(self, b):
        """(lat, lon) from a form - both blank clears the pin; one without the other, or out of range, is refused."""
        lat, lon = str(b.get("lat") if b.get("lat") is not None else "").strip(), str(b.get("lon") if b.get("lon") is not None else "").strip()
        if not lat and not lon:
            return (None, None)
        if not lat or not lon:
            raise IpamError("Give both a latitude and a longitude, or leave both empty.")
        return (self._num(lat, "Latitude", -90, 90, 6), self._num(lon, "Longitude", -180, 180, 6))

    def globe(self, org=None):
        """Locations for the dashboard globe: where each is (its own pin, else where its site plan was taken from
        OpenStreetMap), what's there, and how many of its linked routers are offline. Ones with no position are
        counted, so the widget can say how many still need a pin."""
        where, args = ("WHERE l.org_id=?", (int(org),)) if org else ("", ())
        rows = self.db.q(f"""SELECT l.id, l.name, l.address, l.lat, l.lon, l.site_lat, l.site_lon, o.name AS org,
            (SELECT COUNT(*) FROM ipam_buildings b WHERE b.location_id=l.id) AS buildings,
            (SELECT COUNT(*) FROM ipam_rooms r JOIN ipam_buildings b ON b.id=r.building_id WHERE b.location_id=l.id) AS rooms,
            (SELECT COUNT(*) FROM ipam_racks k WHERE k.location_id=l.id) AS racks,
            (SELECT COUNT(*) FROM ipam_devices d WHERE d.location_id=l.id) AS devices,
            (SELECT COUNT(*) FROM ipam_devices d JOIN devices r ON r.id=d.device_id
               WHERE d.location_id=l.id AND r.state='adopted' AND r.online=0) AS down
            FROM ipam_locations l LEFT JOIN orgs o ON o.id=l.org_id {where} ORDER BY l.name""", args)
        out, missing = [], 0
        for r in rows:
            lat, lon = (r["lat"], r["lon"]) if r["lat"] is not None else (r["site_lat"], r["site_lon"])
            if lat is None or lon is None:
                missing += 1
                continue
            out.append({"id": r["id"], "name": r["name"], "address": r["address"] or "", "client": r["org"] or "",
                        "lat": lat, "lon": lon, "buildings": r["buildings"], "rooms": r["rooms"], "racks": r["racks"],
                        "devices": r["devices"], "down": r["down"]})
        return {"locations": out, "missing": missing}

    def location_delete(self, lid):
        self.db.run("DELETE FROM ipam_locations WHERE id=?", (int(lid),))

    # --- buildings & rooms (a location's physical hierarchy: Location > Building > Room > Rack) ------------------
    def _room_location(self, room_id):
        """(location_id, org_id) for a room, walked up room -> building -> location."""
        r = self.db.one("SELECT l.id AS loc, l.org_id AS org FROM ipam_rooms rm "
                        "JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id WHERE rm.id=?",
                        (int(room_id),))
        return (r["loc"], r["org"]) if r else (None, None)

    def _seed_building(self, location_id, user, name="Main Office"):
        """Create a building and its default 'Data Room' room (which seeds a 'Rack 1'). Returns the building id."""
        now = self._now()
        bid = self.db.run("INSERT INTO ipam_buildings (name, location_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?)",
                          (name, int(location_id), user, now, now))
        self._seed_room(bid, user)
        return bid

    def _seed_room(self, building_id, user, name="Data Room"):
        """Create a room and its default 'Rack 1'. Returns the room id."""
        now = self._now()
        rid = self.db.run("INSERT INTO ipam_rooms (name, building_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?)",
                          (name, int(building_id), user, now, now))
        self._seed_rack(rid, user)
        return rid

    def _seed_rack(self, room_id, user, name="Rack 1"):
        """Create a default rack in a room (location/org kept in step with the room). Returns the rack id."""
        loc, org = self._room_location(room_id)
        now = self._now()
        return self.db.run("INSERT INTO ipam_racks (name, size_u, org_id, location_id, room_id, created_by, created_at, updated_at) "
                           "VALUES (?,?,?,?,?,?,?,?)", (name, 42, org, loc, int(room_id), user, now, now))

    def buildings(self, location_id):
        return self.db.q("""SELECT b.*,
            (SELECT COUNT(*) FROM ipam_rooms r WHERE r.building_id=b.id) AS rooms,
            (SELECT COUNT(*) FROM ipam_racks k JOIN ipam_rooms r ON r.id=k.room_id WHERE r.building_id=b.id) AS racks
            FROM ipam_buildings b WHERE b.location_id=? ORDER BY b.name""", (int(location_id),))

    @staticmethod
    def _count(b, key, label, lo, hi):
        try:
            v = int(b.get(key) if b.get(key) not in (None, "") else lo)
        except (TypeError, ValueError):
            raise IpamError(f"{label} must be a whole number.") from None
        if not lo <= v <= hi:
            raise IpamError(f"{label} must be between {lo} and {hi}.")
        return v

    @staticmethod
    def floor_name(n, basements=1):
        """Floor 1, Floor 2 ... above ground; Basement (or Basement 1, 2 ... when there are several) below."""
        n = int(n or 1)
        return f"Floor {n}" if n > 0 else ("Basement" if basements <= 1 and n == -1 else f"Basement {-n}")

    def _building_physical(self, b, bid=None):
        """Floors, basements, footprint and storey height from a building save - only the fields sent. Taking floors away
        (or shrinking the footprint) is refused while a room is still on them (or would stand outside)."""
        out = {}
        if "floors" in b:
            out["floors"] = self._count(b, "floors", "Floors above ground", 1, 200)
        if "basements" in b:
            out["basements"] = self._count(b, "basements", "Basement levels", 0, 20)
        shaped = bid and self.db.one("SELECT 1 FROM ipam_buildings WHERE id=? AND outline IS NOT NULL", (int(bid),))
        for key, label in (("width_cm", "Building width"), ("depth_cm", "Building length")):
            if key in b and not shaped:   # an outlined building's size comes from its outline
                out[key] = self._length(b, key, label, 100, 100000)
        if "storey_cm" in b:
            out["storey_cm"] = self._length(b, "storey_cm", "Floor-to-floor height", 200, 2000)
        if bid:
            cur = self.db.one("SELECT floors, basements, width_cm, depth_cm FROM ipam_buildings WHERE id=?", (int(bid),)) or {}
            hi, lo = out.get("floors", cur.get("floors") or 1), -out.get("basements", cur.get("basements") or 0)
            for r in self.db.q("SELECT name, floor FROM ipam_rooms WHERE building_id=? AND (floor>? OR floor<? OR floor=0)", (int(bid), hi, lo)):
                raise IpamError(f"{r['name']} is on {self.floor_name(r['floor'])} - move it to another floor before taking that floor away.")
            w, d = out.get("width_cm", cur.get("width_cm")), out.get("depth_cm", cur.get("depth_cm"))
            for r in self.db.q("SELECT name, pos_x_cm, pos_y_cm FROM ipam_rooms WHERE building_id=? AND pos_x_cm IS NOT NULL", (int(bid),)):
                if (w and r["pos_x_cm"] > w) or (d and r["pos_y_cm"] > d):
                    raise IpamError(f"{r['name']} is placed outside that size - move it (Floor plan) before shrinking the building.")
        return out

    def building_save(self, b, user):
        name = str(b.get("name") or "").strip()[:120]
        if not name:
            raise IpamError("Give the building a name.")
        now = self._now()
        if b.get("id"):
            phys = self._building_physical(b, int(b["id"]))
            sets = {"name": name, "notes": str(b.get("notes") or "")[:1000] or None, "updated_at": now, **phys}
            if "address" in b:
                sets["address"] = str(b.get("address") or "").strip()[:300] or None
            self.db.run(f"UPDATE ipam_buildings SET {', '.join(f'{k}=?' for k in sets)} WHERE id=?", (*sets.values(), int(b["id"])))
            return int(b["id"])
        location_id = int(b["location_id"]) if b.get("location_id") else None
        if not location_id or not self.db.one("SELECT 1 FROM ipam_locations WHERE id=?", (location_id,)):
            raise IpamError("A building needs a location.")
        phys = self._building_physical(b)
        sets = {"name": name, "location_id": location_id, "notes": str(b.get("notes") or "")[:1000] or None,
                "address": str(b.get("address") or "").strip()[:300] or None, "created_by": user, "created_at": now, "updated_at": now, **phys}
        bid = self.db.run(f"INSERT INTO ipam_buildings ({', '.join(sets)}) VALUES ({', '.join('?' * len(sets))})", tuple(sets.values()))
        self._seed_room(bid, user)   # a new building starts with a "Data Room" room (-> "Rack 1")
        return bid

    def building_delete(self, bid):
        self.db.run("DELETE FROM ipam_buildings WHERE id=?", (int(bid),))   # rooms cascade; their racks keep their data, lose the room

    def rooms(self, building_id):
        return self.db.q("""SELECT r.*,
            (SELECT COUNT(*) FROM ipam_racks k WHERE k.room_id=r.id) AS racks,
            (SELECT COUNT(*) FROM ipam_devices d JOIN ipam_racks k ON k.id=d.rack_id WHERE k.room_id=r.id AND d.rack_u IS NOT NULL) AS devices
            FROM ipam_rooms r WHERE r.building_id=? ORDER BY r.name""", (int(building_id),))

    @staticmethod
    def _length(b, key, label, lo, hi):
        """A length in cm from a request body: blank/absent -> None, else a number in [lo, hi]."""
        v = b.get(key)
        if v in (None, ""):
            return None
        try:
            v = round(float(v), 1)
        except (TypeError, ValueError):
            raise IpamError(f"{label} must be a number.") from None
        if not lo <= v <= hi:
            raise IpamError(f"{label} must be between {lo / 100:g} m and {hi / 100:g} m.")
        return v

    def room_save(self, b, user):
        name = str(b.get("name") or "").strip()[:120]
        if not name:
            raise IpamError("Give the room a name.")
        now = self._now()
        size = {}
        for key, label in (("width_cm", "Room width"), ("depth_cm", "Room length"), ("height_cm", "Ceiling height")):
            if key in b:   # only touch what the caller sent, so a rename never clears a measured room
                size[key] = self._length(b, key, label, 50, 10000)
        if b.get("id"):
            rid = int(b["id"])
            if "floor" in b:
                bl = self.db.one("SELECT b.floors, b.basements FROM ipam_rooms r JOIN ipam_buildings b ON b.id=r.building_id WHERE r.id=?", (rid,))
                if bl:
                    size["floor"] = self._room_floor(b, bl)
            if size.get("width_cm") or size.get("depth_cm"):   # shrinking the room must not strand a placed rack outside it
                r = self.db.one("SELECT width_cm, depth_cm FROM ipam_rooms WHERE id=?", (rid,)) or {}
                w, d = size.get("width_cm", r.get("width_cm")), size.get("depth_cm", r.get("depth_cm"))
                for k in self.db.q("SELECT name, pos_x_cm, pos_y_cm FROM ipam_racks WHERE room_id=? AND pos_x_cm IS NOT NULL", (rid,)):
                    if (w and k["pos_x_cm"] > w) or (d and k["pos_y_cm"] > d):
                        raise IpamError(f"{k['name']} stands outside that size - move it (Arrange racks) before shrinking the room.")
            sets = {"name": name, "notes": str(b.get("notes") or "")[:1000] or None, "updated_at": now, **size}
            self.db.run(f"UPDATE ipam_rooms SET {', '.join(f'{k}=?' for k in sets)} WHERE id=?", (*sets.values(), rid))
            return rid
        building_id = int(b["building_id"]) if b.get("building_id") else None
        bl = building_id and self.db.one("SELECT floors, basements FROM ipam_buildings WHERE id=?", (building_id,))
        if not bl:
            raise IpamError("A room needs a building.")
        rid = self.db.run("INSERT INTO ipam_rooms (name, building_id, notes, created_by, created_at, updated_at, width_cm, depth_cm, height_cm, floor) "
                          "VALUES (?,?,?,?,?,?,?,?,?,?)", (name, building_id, str(b.get("notes") or "")[:1000] or None, user, now, now,
                                                           size.get("width_cm"), size.get("depth_cm"), size.get("height_cm"),
                                                           self._room_floor(b, bl) if "floor" in b else 1))
        self._seed_rack(rid, user)   # a new room starts with a "Rack 1"
        return rid

    def _room_floor(self, b, bl):
        try:
            f = int(b.get("floor") or 1)
        except (TypeError, ValueError):
            f = 0
        if f == 0 or f > (bl["floors"] or 1) or f < -(bl["basements"] or 0):
            raise IpamError("That floor isn't in this building - add it to the building first (Edit building).")
        return f

    TURNS = (0, 90, 180, 270)

    def building_plan(self, building_id, floor, rooms, user, outline=None, entrances=None, fixtures=None, removed=None, walls=None):
        """Save one floor's plan from the floor plan editor: every room's spot and turn, its size where it was drawn or
        resized, its name, and new rooms drawn on the plan (no id; created on that floor with no rack). `walls` replaces
        the walls drawn on that floor (None: leave them; []: none). Everything is
        checked before anything is written, so a bad room leaves the floor as it was."""
        bid = int(building_id)
        bl = self.db.one("SELECT location_id, floors, basements, width_cm, depth_cm, outline, walls FROM ipam_buildings WHERE id=?", (bid,))
        if not bl:
            raise IpamError("That building doesn't exist.")
        floor = self._room_floor({"floor": floor}, bl)
        if walls is not None:
            walls = self._check_walls(walls)
        shape = self._outline(bl["outline"])
        new_shape = False
        if outline is not None:   # [] clears it (back to a plain rectangle); a list of points sets it
            shape, new_shape = self._check_outline(outline), True
        if new_shape and entrances is None:   # a new outline has new sides, so entrances on the old ones go
            entrances = []
        if entrances is not None:   # doors in the outside wall, along the outline's edges (or the rectangle's 4 sides)
            ring = shape or ([[0, 0], [bl["width_cm"], 0], [bl["width_cm"], bl["depth_cm"]], [0, bl["depth_cm"]]] if bl["width_cm"] and bl["depth_cm"] else None)
            entrances = self._check_entrances(entrances, ring)
        def inside(x, y):
            if shape:
                return self._in_polygon(x, y, shape)
            return not ((bl["width_cm"] and x > bl["width_cm"]) or (bl["depth_cm"] and y > bl["depth_cm"]))
        if not isinstance(rooms, list) or len(rooms) > 500:
            raise IpamError("Nothing to save.")
        plan, seen = [], set()
        for item in rooms:
            name = str(item.get("name") or "").strip()[:120]
            if not name:
                raise IpamError("Every room needs a name.")
            rid = int(item.get("id") or 0) or None
            if rid:
                if rid in seen or not self.db.one("SELECT 1 FROM ipam_rooms WHERE id=? AND building_id=?", (rid, bid)):
                    raise IpamError(f"{name} isn't in this building any more - reload and try again.")
                seen.add(rid)
            x = self._length(item, "pos_x_cm", f"{name}: distance from the left wall", 0, 100000)
            y = self._length(item, "pos_y_cm", f"{name}: distance from the back wall", 0, 100000)
            if x is None or y is None:
                raise IpamError(f"{name} needs a spot on the plan.")
            if not inside(x, y):
                raise IpamError(f"{name} would be outside the building - move it inside the outline.")
            try:
                turn = int(item.get("turn") or 0) % 360
            except (TypeError, ValueError):
                turn = -1
            if turn not in self.TURNS:
                raise IpamError("A room turns by 0, 90, 180 or 270 degrees.")
            row = {"name": name, "pos_x_cm": x, "pos_y_cm": y, "turn": turn}
            if "width_cm" in item or not rid:
                w = self._length(item, "width_cm", f"{name}: width", 50, 10000)
                d = self._length(item, "depth_cm", f"{name}: length", 50, 10000)
                if not w or not d:
                    raise IpamError(f"Give {name} a width and a length.")
                if rid:   # a placed rack must still fit inside the resized room
                    for k in self.db.q("SELECT name, pos_x_cm, pos_y_cm FROM ipam_racks WHERE room_id=? AND pos_x_cm IS NOT NULL", (rid,)):
                        if k["pos_x_cm"] > w or k["pos_y_cm"] > d:
                            raise IpamError(f"{k['name']} stands outside {name} at that size - make the room bigger or move the rack first.")
                row.update(width_cm=w, depth_cm=d)
            if "doors" in item:
                row["doors"] = self._check_doors(item.get("doors"), name)
            plan.append((rid, row))
        gear = self._check_fixtures(fixtures, removed, bl["location_id"], bid, floor)
        now, created, changed = self._now(), [], []
        if new_shape:   # the building's size follows its outline
            if shape:
                self.db.run("UPDATE ipam_buildings SET outline=?, width_cm=?, depth_cm=?, updated_at=? WHERE id=?",
                            (json.dumps(shape), max(p[0] for p in shape), max(p[1] for p in shape), now, bid))
            else:
                self.db.run("UPDATE ipam_buildings SET outline=NULL, updated_at=? WHERE id=?", (now, bid))
            changed.append("outline")
        if entrances is not None:
            self.db.run("UPDATE ipam_buildings SET entrances=?, updated_at=? WHERE id=?", (json.dumps(entrances) if entrances else None, now, bid))
            changed.append("entrances")
        if walls is not None:
            every = self._walls(bl["walls"])
            every.pop(str(floor), None)
            if walls:
                every[str(floor)] = walls
            self.db.run("UPDATE ipam_buildings SET walls=?, updated_at=? WHERE id=?", (json.dumps(every, separators=(",", ":")) if every else None, now, bid))
            changed.append(f"{len(walls)} walls, doors and windows")
        for rid, row in plan:
            if rid:
                self.db.run(f"UPDATE ipam_rooms SET {', '.join(f'{k}=?' for k in row)}, updated_at=? WHERE id=?", (*row.values(), now, rid))
            else:
                created.append(self.db.run("INSERT INTO ipam_rooms (name, building_id, floor, pos_x_cm, pos_y_cm, turn, width_cm, depth_cm, doors, created_by, created_at, updated_at) "
                                           "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (row["name"], bid, floor, row["pos_x_cm"], row["pos_y_cm"], row["turn"],
                                                                                row["width_cm"], row["depth_cm"], row.get("doors"), user, now, now)))
            changed.append(row["name"])
        changed += self._write_fixtures(gear, bl["location_id"], bid, floor, user)
        return created, changed

    # --- equipment outside racks: on a wall, ceiling, pole or the ground --------------------------------------------
    MOUNTS = ("wall", "ceiling", "floor", "pole")

    def _check_fixtures(self, fixtures, removed, lid, bid=None, floor=None):
        """Equipment from a plan editor -> (rows to write, ids to delete), all checked. `bid` / `floor` say which plan it
        is on (None: the site plan, outdoors). Only what's sent is touched, so a plan open elsewhere can't wipe things."""
        if not isinstance(fixtures or [], list) or len(fixtures or []) > 2000 or not isinstance(removed or [], list):
            raise IpamError("Up to 2000 pieces of equipment on a plan.")
        mine = {r["id"] for r in self.db.q("SELECT id FROM ipam_fixtures WHERE location_id=? AND building_id IS ? AND floor IS ?", (lid, bid, floor))}
        rows = []
        for f in fixtures or []:
            kind = str(f.get("kind") or "") if isinstance(f, dict) else ""
            if not re.fullmatch(r"[a-z_]{2,24}", kind):
                raise IpamError("A piece of equipment has no kind.")
            name = str(f.get("name") or "").strip()[:120] or None
            label = name or kind.replace("_", " ")
            try:
                fid = int(f.get("id") or 0) or None
                dev = int(f.get("device_id") or 0) or None
            except (TypeError, ValueError):
                raise IpamError(f"{label}: reload and try again.") from None
            if fid and fid not in mine:
                raise IpamError(f"{label} isn't on this plan any more - reload and try again.")
            if dev and not self.db.one("SELECT 1 FROM ipam_devices WHERE id=?", (dev,)):
                raise IpamError(f"{label}: the device it's linked to doesn't exist any more.")
            if f.get("mount") not in self.MOUNTS:
                raise IpamError(f"{label} must be on a wall, ceiling, pole or the floor.")
            rows.append((fid, {"kind": kind, "name": name, "model": str(f.get("model") or "").strip()[:120] or None, "mount": f["mount"],
                               "x_cm": self._num(f.get("x_cm"), f"{label}: position", -1000000, 1000000),
                               "y_cm": self._num(f.get("y_cm"), f"{label}: position", -1000000, 1000000),
                               "z_cm": self._num(f.get("z_cm") or 0, f"{label}: height", 0, 20000),
                               "turn": self._num(f.get("turn") or 0, f"{label}: direction", -720, 720) % 360,
                               "width_cm": self._num(f["width_cm"], f"{label}: width", 1, 10000) if f.get("width_cm") else None,
                               "device_id": dev, "notes": str(f.get("notes") or "").strip()[:1000] or None}))
        return rows, [i for i in (removed or []) if i in mine]

    def _write_fixtures(self, gear, lid, bid, floor, user):
        rows, gone = gear
        now, added = self._now(), 0
        for fid, row in rows:
            if fid:
                self.db.run(f"UPDATE ipam_fixtures SET {', '.join(f'{k}=?' for k in row)}, updated_at=? WHERE id=?", (*row.values(), now, fid))
            else:
                full = {"location_id": lid, "building_id": bid, "floor": floor, **row, "created_by": user, "created_at": now, "updated_at": now}
                self.db.run(f"INSERT INTO ipam_fixtures ({', '.join(full)}) VALUES ({', '.join('?' * len(full))})", tuple(full.values()))
                added += 1
        for fid in gone:
            self.db.run("DELETE FROM ipam_fixtures WHERE id=?", (fid,))
        return [t for n, t in ((added, f"{added} equipment added"), (len(rows) - added, f"{len(rows) - added} equipment changed"),
                               (len(gone), f"{len(gone)} equipment removed")) if n]

    def building_equipment(self, building_id, floor, fixtures, removed, spots, user):
        """Equipment placed in a room's 3D view. It's kept in floor plan coordinates, so rooms on this floor that were never
        put on the plan are fixed where the view showed them (`spots`: [{id, x, y}]) - or the equipment would be left behind
        when they're laid out again. Returns what changed, for the audit log."""
        bid = int(building_id)
        bl = self.db.one("SELECT location_id, floors, basements FROM ipam_buildings WHERE id=?", (bid,))
        if not bl:
            raise IpamError("That building doesn't exist.")
        floor = self._room_floor({"floor": floor}, bl)
        gear = self._check_fixtures(fixtures, removed, bl["location_id"], bid, floor)
        if not isinstance(spots or [], list) or len(spots or []) > 500:
            raise IpamError("Nothing to save.")
        pins = []
        for s in spots or []:
            try:
                rid = int(s.get("id"))
            except (TypeError, ValueError, AttributeError):
                raise IpamError("A room has no id - reload and try again.") from None
            pins.append((self._num(s.get("x"), "A room's position", 0, 100000), self._num(s.get("y"), "A room's position", 0, 100000), self._now(), rid, bid))
        for p in pins:
            self.db.run("UPDATE ipam_rooms SET pos_x_cm=?, pos_y_cm=?, updated_at=? WHERE id=? AND building_id=? AND pos_x_cm IS NULL", p)
        return self._write_fixtures(gear, bl["location_id"], bid, floor, user)

    SITE_AREAS = ("lot", "lawn", "parking", "plaza", "water", "trees")
    SITE_LINES = ("road", "path", "fence")

    def _check_shape(self, item, name, bid=None):
        """A building's size taken from the map: {outline} or {width_cm, depth_cm}, and its floors -> the columns to set.
        Rooms already placed in it are slid along to fit (_fit_rooms)."""
        sh = item["shape"] if isinstance(item.get("shape"), dict) else {}
        pts = self._check_outline(sh.get("outline")) if sh.get("outline") else None
        w = max(p[0] for p in pts) if pts else self._length(sh, "width_cm", f"{name}: width", 100, 100000)
        d = max(p[1] for p in pts) if pts else self._length(sh, "depth_cm", f"{name}: length", 100, 100000)
        if not w or not d:
            raise IpamError(f"{name} needs a size.")
        cur = self.db.one("SELECT floors FROM ipam_buildings WHERE id=?", (bid,)) if bid else None
        floors = self._count(sh, "floors", f"{name}: floors", 1, 200)
        return {"outline": json.dumps(pts) if pts else None, "width_cm": w, "depth_cm": d, "entrances": None,
                "floors": max(floors, cur["floors"] if cur else 1)}

    def _fit_rooms(self, bid, pts, w, d):
        """A building got a new shape: slide its placed rooms, all together so the layout and the floors stay lined up, to
        where the most of them fit inside it. Returns (dx, dy, the names of rooms that still don't fit)."""
        rooms = []
        for r in self.db.q("SELECT name, pos_x_cm, pos_y_cm, width_cm, depth_cm, turn FROM ipam_rooms WHERE building_id=? AND pos_x_cm IS NOT NULL AND pos_y_cm IS NOT NULL", (bid,)):
            rw, rd = r["width_cm"] or 0, r["depth_cm"] or 0
            if r["turn"] in (90, 270):
                rw, rd = rd, rw
            rooms.append((r["name"], r["pos_x_cm"], r["pos_y_cm"], max(rw / 2 - 15, 0), max(rd / 2 - 15, 0)))   # 15 cm: walls may touch
        if not rooms:
            return 0, 0, []
        ring = pts or [[0, 0], [w, 0], [w, d], [0, d]]

        def fits(dx, dy):
            """(rooms wholly inside, rooms whose centre is inside)"""
            whole = mid = 0
            for _, x, y, hw, hd in rooms:
                if self._in_polygon(x + dx, y + dy, ring):
                    mid += 1
                    whole += all(self._in_polygon(x + dx + a * hw, y + dy + b * hd, ring) for a in (-1, 0, 1) for b in (-1, 0, 1) if a or b)
            return whole, mid
        n = len(rooms)
        if fits(0, 0) == (n, n):
            return 0, 0, []
        x1, x2 = min(r[1] - r[3] for r in rooms), max(r[1] + r[3] for r in rooms)
        y1, y2 = min(r[2] - r[4] for r in rooms), max(r[2] + r[4] for r in rooms)
        lox, loy = -min(r[1] for r in rooms), -min(r[2] for r in rooms)   # no room's centre left of or behind the building
        steps = lambda a, b: [a + (b - a) * i / 24 for i in range(25)]
        cx, cy = (w - x1 - x2) / 2, (d - y1 - y2) / 2   # in the middle: the tie-break
        best = max(((*fits(dx, dy), -(abs(dx - cx) + abs(dy - cy)), dx, dy)
                    for dx in {0, max(cx, lox), *(max(v, lox) for v in steps(-x1, w - x2))}
                    for dy in {0, max(cy, loy), *(max(v, loy) for v in steps(-y1, d - y2))}))
        dx, dy = round(best[3]), round(best[4])
        return dx, dy, [r[0] for r in rooms if not self._in_polygon(r[1] + dx, r[2] + dy, ring)]

    def site_plan(self, location_id, buildings, features, user, fixtures=None, removed=None, origin=None):
        """Save a location's site plan (the campus): where each building stands and which way it's turned, and the
        grounds drawn around them (lawns, car parks, roads, paths ...). Everything is checked before anything is written.
        Returns (what changed, for the audit log; rooms that don't fit a building's new shape)."""
        lid = int(location_id)
        if not self.db.one("SELECT 1 FROM ipam_locations WHERE id=?", (lid,)):
            raise IpamError("That location doesn't exist.")
        mine = {r["id"]: r["name"] for r in self.db.q("SELECT id, name FROM ipam_buildings WHERE location_id=?", (lid,))}
        moves, fresh = [], []
        for item in buildings or []:
            if isinstance(item, dict) and not item.get("id") and item.get("shape"):   # a new building, from a shape on the map
                name = str(item.get("name") or "").strip()[:120]
                if not name:
                    raise IpamError("Give the new building a name.")
                fresh.append({"name": name, "address": str(item.get("address") or "").strip()[:300] or None, **self._check_shape(item, name),
                              "site_x_cm": self._num(item.get("site_x_cm"), f"{name}: position", -1000000, 1000000),
                              "site_y_cm": self._num(item.get("site_y_cm"), f"{name}: position", -1000000, 1000000),
                              "site_turn": self._num(item.get("site_turn") or 0, f"{name}: turn", -720, 720) % 360})
                continue
            try:
                bid = int(item.get("id"))
            except (TypeError, ValueError, AttributeError):
                raise IpamError("A building on the plan has no id - reload and try again.") from None
            if bid not in mine:
                raise IpamError("A building on the plan isn't at this location any more - reload and try again.")
            x = self._num(item.get("site_x_cm"), f"{mine[bid]}: position", -1000000, 1000000)
            y = self._num(item.get("site_y_cm"), f"{mine[bid]}: position", -1000000, 1000000)
            t = self._num(item.get("site_turn") or 0, f"{mine[bid]}: turn", -720, 720) % 360
            moves.append((x, y, t, bid, self._check_shape(item, mine[bid], bid) if item.get("shape") else {}))
        grounds = None
        if features is not None:
            if not isinstance(features, list) or len(features) > 500:
                raise IpamError("Up to 500 things on a site plan.")
            grounds = []
            for f in features:
                kind = f.get("kind") if isinstance(f, dict) else None
                if kind not in self.SITE_AREAS + self.SITE_LINES:
                    raise IpamError("Something on the site plan isn't a lot, lawn, car park, plaza, water, trees, road, path or fence.")
                pts = f.get("pts")
                need = 3 if kind in self.SITE_AREAS else 2
                if not isinstance(pts, list) or not need <= len(pts) <= 300:
                    raise IpamError(f"A {kind} needs at least {need} points.")
                out = {"kind": kind, "name": str(f.get("name") or "").strip()[:80],
                       "pts": [[self._num(p[0], "A point", -1000000, 1000000), self._num(p[1], "A point", -1000000, 1000000)]
                               for p in pts if isinstance(p, (list, tuple)) and len(p) == 2]}
                if len(out["pts"]) != len(pts):
                    raise IpamError("A point on the site plan isn't an x, y pair.")
                if kind in self.SITE_LINES:
                    out["width"] = self._num(f.get("width") or {"road": 700, "path": 200}.get(kind, 10), f"The {kind}'s width", 5, 5000)
                grounds.append(out)
        gear = self._check_fixtures(fixtures, removed, lid)
        if origin:
            origin = (self._num(origin.get("lat"), "Latitude", -90, 90, 7), self._num(origin.get("lon"), "Longitude", -180, 180, 7))
        now, changed, out = self._now(), [], []
        for x, y, t, bid, shape in moves:
            if shape:   # its rooms and the equipment in it go along, as one
                dx, dy, left = self._fit_rooms(bid, json.loads(shape["outline"]) if shape["outline"] else None, shape["width_cm"], shape["depth_cm"])
                out += [f"{r} ({mine[bid]})" for r in left]
                if dx or dy:
                    self.db.run("UPDATE ipam_rooms SET pos_x_cm=pos_x_cm+?, pos_y_cm=pos_y_cm+?, updated_at=? WHERE building_id=? AND pos_x_cm IS NOT NULL AND pos_y_cm IS NOT NULL", (dx, dy, now, bid))
                    self.db.run("UPDATE ipam_fixtures SET x_cm=x_cm+?, y_cm=y_cm+?, updated_at=? WHERE building_id=?", (dx, dy, now, bid))
                    every = self._walls(self.db.one("SELECT walls FROM ipam_buildings WHERE id=?", (bid,))["walls"])
                    if every:
                        moved = {f: [[round(w[0] + dx, 1), round(w[1] + dy, 1), round(w[2] + dx, 1), round(w[3] + dy, 1), *w[4:]] for w in ws] for f, ws in every.items()}
                        self.db.run("UPDATE ipam_buildings SET walls=? WHERE id=?", (json.dumps(moved, separators=(",", ":")), bid))
                changed.append("new shape for " + mine[bid])
            sets = {"site_x_cm": x, "site_y_cm": y, "site_turn": t, "updated_at": now, **shape}
            self.db.run(f"UPDATE ipam_buildings SET {', '.join(f'{k}=?' for k in sets)} WHERE id=?", (*sets.values(), bid))
        for b in fresh:   # no rooms or racks made up: draw them on its floor plan
            full = {**b, "location_id": lid, "created_by": user, "created_at": now, "updated_at": now}
            self.db.run(f"INSERT INTO ipam_buildings ({', '.join(full)}) VALUES ({', '.join('?' * len(full))})", tuple(full.values()))
            changed.append("new building " + b["name"])
        if origin:
            self.db.run("UPDATE ipam_locations SET site_lat=?, site_lon=? WHERE id=?", (*origin, lid))
        if moves:
            changed.append(f"{len(moves)} building(s) placed")
        if grounds is not None:
            self.db.run("UPDATE ipam_locations SET site=?, updated_at=? WHERE id=?", (json.dumps(grounds) if grounds else None, now, lid))
            changed.append(f"{len(grounds)} grounds item(s)")
        return changed + self._write_fixtures(gear, lid, None, None, user), out

    WALLS = ("front", "back", "left", "right")
    SWINGS = ("in", "out", "none")

    @staticmethod
    def _num(v, label, lo, hi, places=1):
        try:
            v = round(float(v), places)
        except (TypeError, ValueError):
            raise IpamError(f"{label} must be a number.") from None
        if not lo <= v <= hi:
            raise IpamError(f"{label} is out of range.")
        return v

    def _check_doors(self, doors, name):
        """A room's doors from the floor plan editor -> the JSON to store ([] = no doors; None = the default door)."""
        if doors is None:
            return None
        if not isinstance(doors, list) or len(doors) > 20:
            raise IpamError(f"{name}: up to 20 doors.")
        out = []
        for d in doors:
            if not isinstance(d, dict) or d.get("wall") not in self.WALLS:
                raise IpamError(f"{name}: a door must be on the front, back, left or right wall.")
            out.append({"wall": d["wall"], "at": self._num(d.get("at"), f"{name}: door position", 0, 10000),
                        "width": self._num(d.get("width") or 90, f"{name}: door width", 40, 1000),
                        "swing": d.get("swing") if d.get("swing") in self.SWINGS else "in"})
        return json.dumps(out)

    def _check_walls(self, walls):
        """Walls from the floor plan editor: [x1, y1, x2, y2, kind] in cm from the building's back-left; kind w (wall),
        d (door) or n (window). A sixth value is that piece's own height; without it, it's as high as the floor."""
        if not isinstance(walls, list) or len(walls) > 1000:
            raise IpamError("Up to 1000 walls, doors and windows on a floor.")
        out = []
        for w in walls:
            if not isinstance(w, (list, tuple)) or len(w) not in (5, 6) or w[4] not in ("w", "d", "n"):
                raise IpamError("A wall on the plan isn't complete - reload and try again.")
            p = [self._num(v, "A wall's position", -100000, 100000) for v in w[:4]]
            if abs(p[0] - p[2]) + abs(p[1] - p[3]) >= 1:   # (a wall with no length is nothing)
                out.append([*p, w[4]] + ([self._num(w[5], "A wall's height", 50, 2000)] if len(w) == 6 and w[5] is not None else []))
        return out

    @staticmethod
    def _walls(raw):
        """The stored walls of a building -> {floor (text): [[x1, y1, x2, y2, kind], ...]}."""
        try:
            v = json.loads(raw) if raw else {}
        except ValueError:
            v = {}
        return v if isinstance(v, dict) else {}

    def _check_entrances(self, ents, ring):
        if not ents:
            return []
        if not ring:
            raise IpamError("Give the building a size or an outline before adding entrances.")
        if not isinstance(ents, list) or len(ents) > 50:
            raise IpamError("Up to 50 entrances.")
        out = []
        for e in ents:
            try:
                edge = int(e.get("edge"))
            except (TypeError, ValueError, AttributeError):
                raise IpamError("An entrance must be on a side of the building.") from None
            if not 0 <= edge < len(ring):
                raise IpamError("An entrance is on a side the building doesn't have any more - reload and try again.")
            out.append({"edge": edge, "at": self._num(e.get("at"), "Entrance position", 0, 100000),
                        "width": self._num(e.get("width") or 180, "Entrance width", 40, 5000)})
        return out

    @staticmethod
    def _json_list(raw):
        try:
            v = json.loads(raw) if raw else None
        except ValueError:
            return None
        return v if isinstance(v, list) else None

    @staticmethod
    def _outline(raw):
        try:
            pts = json.loads(raw) if raw else None
        except ValueError:
            return None
        return pts if isinstance(pts, list) and len(pts) >= 3 else None

    @staticmethod
    def _check_outline(pts):
        """An outline from the floor plan editor: 3-200 corners, each [x, y] in cm from the building's back-left (>= 0)."""
        if pts in ([], None):
            return None
        if not isinstance(pts, list) or not 3 <= len(pts) <= 200:
            raise IpamError("A building outline needs between 3 and 200 corners.")
        out = []
        for p in pts:
            try:
                x, y = round(float(p[0]), 1), round(float(p[1]), 1)
            except (TypeError, ValueError, IndexError):
                raise IpamError("A corner of the outline isn't a point.") from None
            if not (0 <= x <= 100000 and 0 <= y <= 100000):
                raise IpamError("The outline must stay within 1 km of the building's back-left corner.")
            out.append([x, y])
        if max(p[0] for p in out) - min(p[0] for p in out) < 100 or max(p[1] for p in out) - min(p[1] for p in out) < 100:
            raise IpamError("That outline is too small - a building is at least 1 m each way.")
        return out

    @staticmethod
    def _in_polygon(x, y, pts):
        """Is (x, y) inside the polygon (ray casting; points on an edge count as inside)?"""
        inside = False
        for i in range(len(pts)):
            (x1, y1), (x2, y2) = pts[i], pts[i - 1]
            if min(x1, x2) - 0.5 <= x <= max(x1, x2) + 0.5 and min(y1, y2) - 0.5 <= y <= max(y1, y2) + 0.5:
                cross = (x2 - x1) * (y - y1) - (y2 - y1) * (x - x1)
                if abs(cross) <= 0.5 * max(abs(x2 - x1), abs(y2 - y1), 1):
                    return True
            if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
                inside = not inside
        return inside

    def room_delete(self, rid):
        self.db.run("DELETE FROM ipam_rooms WHERE id=?", (int(rid),))   # racks in the room keep their data, lose the room link

    def devices_list(self, org_id=None):
        where = "WHERE d.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"""SELECT d.*, t.name AS type, t.icon AS type_icon, l.name AS location, o.name AS org,
            md.name AS linked_device, md.online AS linked_online
            FROM ipam_devices d LEFT JOIN ipam_device_types t ON t.id=d.type_id
            LEFT JOIN ipam_locations l ON l.id=d.location_id LEFT JOIN orgs o ON o.id=d.org_id
            LEFT JOIN devices md ON md.id=d.device_id {where} ORDER BY t.name, d.name""", args)

    def device_save(self, b, user):
        name = str(b.get("name") or "").strip()[:120]
        if not name:
            raise IpamError("Give the device a name.")
        now = self._now()
        fields = dict(name=name, type_id=int(b["type_id"]) if b.get("type_id") else None,
                      location_id=int(b["location_id"]) if b.get("location_id") else None,
                      org_id=int(b["org_id"]) if b.get("org_id") else None,
                      management_ip=str(b.get("management_ip") or "")[:64] or None,
                      description=str(b.get("description") or "")[:300] or None,
                      notes=str(b.get("notes") or "")[:2000] or None, updated_at=now)
        if b.get("id"):
            cols = ", ".join(f"{k}=?" for k in fields)
            self.db.run(f"UPDATE ipam_devices SET {cols} WHERE id=?", (*fields.values(), int(b["id"])))
            did = int(b["id"])
        else:
            did = self.db.run("INSERT INTO ipam_devices (name, type_id, location_id, org_id, management_ip, description, notes, "
                              "created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (name, fields["type_id"], fields["location_id"], fields["org_id"], fields["management_ip"],
                               fields["description"], fields["notes"], user, now, now))
        # link the address at this management IP to the device, so "make this IP a device" connects the two
        if fields["management_ip"]:
            self.db.run("UPDATE ipam_addresses SET ipam_device_id=? WHERE ipam_device_id IS NULL AND ip=? AND subnet_id IN "
                        "(SELECT id FROM ipam_subnets WHERE COALESCE(org_id,0)=?)", (did, fields["management_ip"], fields["org_id"] or 0))
        return did

    def device_delete(self, did):
        self.db.run("DELETE FROM ipam_devices WHERE id=?", (int(did),))

    # --- racks --------------------------------------------------------------------------------------------------
    def racks(self, org_id=None, room_id=None):
        where, args = [], []
        if org_id:
            where.append("r.org_id=?"); args.append(int(org_id))
        if room_id:
            where.append("r.room_id=?"); args.append(int(room_id))
        wsql = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.db.q(f"""SELECT r.*, l.name AS location, o.name AS org, rm.name AS room, b.name AS building,
            (SELECT COUNT(*) FROM ipam_devices d WHERE d.rack_id=r.id AND d.rack_u IS NOT NULL) AS devices
            FROM ipam_racks r LEFT JOIN ipam_locations l ON l.id=r.location_id LEFT JOIN orgs o ON o.id=r.org_id
            LEFT JOIN ipam_rooms rm ON rm.id=r.room_id LEFT JOIN ipam_buildings b ON b.id=rm.building_id
            {wsql} ORDER BY r.name""", args)
        used = self._used_units()
        return [{**r, "used_u": len(used.get(r["id"], ()))} for r in rows]

    # Gear deep enough to fill a unit front to back: with it in place nothing fits on the other side. Everything else
    # (switches, patch panels, blanks, PDUs ...) is shallow, so a unit can hold one at the front and one at the rear.
    FULL_DEPTH_ICONS = ("server", "storage", "ups")
    FULL_DEPTH_ITEMS = ("console", "shelf", "drawer")

    def _occupants(self, rid=None):
        """Everything on the rails of racks: (rack_id, id, kind 'dev'|'item', name, u, h, face, full_depth). What stands on
        a shelf isn't listed - the shelf takes the units."""
        w, a = ("WHERE d.rack_id=?", (int(rid),)) if rid else ("WHERE d.rack_id IS NOT NULL", ())
        out = [(d["rack_id"], d["id"], "dev", d["name"], d["rack_u"], d["rack_height"] or 1, d["rack_face"] or "front",
                (d["icon"] or "") in self.FULL_DEPTH_ICONS) for d in self.db.q(
            f"""SELECT d.id, d.name, d.rack_id, d.rack_u, d.rack_height, d.rack_face, t.icon FROM ipam_devices d
                LEFT JOIN ipam_device_types t ON t.id=d.type_id {w} AND d.rack_u IS NOT NULL AND d.shelf_id IS NULL""", a)]
        w2 = w.replace("d.rack_id", "rack_id")
        out += [(i["rack_id"], i["id"], "item", i["name"] or self.item_label(i), i["rack_u"], i["rack_height"] or 1, i["rack_face"] or "front",
                 i["kind"] in self.FULL_DEPTH_ITEMS) for i in self.db.q(f"SELECT * FROM ipam_rack_items {w2} AND shelf_id IS NULL", a)]
        return out

    def _used_units(self):
        """rack id -> the set of units with anything in them (front, rear or both - a unit counts once)."""
        used = {}
        for rid, _, _, _, u, h, _, _ in self._occupants():
            used.setdefault(rid, set()).update(range(u, u + h))
        return used

    # --- links: cables between IPAM devices, for the 3D view ----------------------------------------------------------
    LINK_MEDIA = ("copper", "fiber", "dac", "wireless", "none")   # none: "there is no cable here" - hides a found link

    def link_save(self, b, user):
        """Add or change a link between two IPAM devices. Returns (id, "A - B")."""
        lid = int(b["id"]) if b.get("id") else None
        if lid and not self.db.one("SELECT id FROM ipam_links WHERE id=?", (lid,)):
            raise IpamError("That link doesn't exist.")
        try:
            a, z = int(b.get("a_id") or 0), int(b.get("b_id") or 0)
        except (TypeError, ValueError):
            raise IpamError("Pick both devices.") from None
        da = self.db.one("SELECT id, name, org_id FROM ipam_devices WHERE id=?", (a,))
        dz = self.db.one("SELECT id, name, org_id FROM ipam_devices WHERE id=?", (z,))
        if not da or not dz:
            raise IpamError("Pick both devices.")
        if a == z:
            raise IpamError("A link needs two different devices.")
        if da["org_id"] and dz["org_id"] and da["org_id"] != dz["org_id"]:
            raise IpamError("Both devices must belong to the same client.")
        f = dict(a_id=a, a_port=str(b.get("a_port") or "").strip()[:60] or None, b_id=z, b_port=str(b.get("b_port") or "").strip()[:60] or None,
                 media=b.get("media") if b.get("media") in self.LINK_MEDIA else "copper", notes=str(b.get("notes") or "")[:500] or None,
                 updated_at=self._now())
        if not lid:   # a new link between two devices replaces an earlier "not a real link"
            self.db.run("DELETE FROM ipam_links WHERE media='none' AND ((a_id=? AND b_id=?) OR (a_id=? AND b_id=?))", (a, z, z, a))
        if lid:
            self.db.run(f"UPDATE ipam_links SET {', '.join(f'{k}=?' for k in f)} WHERE id=?", (*f.values(), lid))
        else:
            lid = self.db.run(f"INSERT INTO ipam_links (created_by, created_at, {', '.join(f)}) VALUES (?,?,{','.join('?' * len(f))})",
                              (user, f["updated_at"], *f.values()))
        return lid, f"{da['name']} - {dz['name']}"

    def link_org(self, lid):
        """The client a link belongs to (for scoping), and its label."""
        r = self.db.one("""SELECT a.org_id AS oa, z.org_id AS oz, a.name AS an, z.name AS zn FROM ipam_links k
            JOIN ipam_devices a ON a.id=k.a_id JOIN ipam_devices z ON z.id=k.b_id WHERE k.id=?""", (int(lid),))
        if not r:
            raise IpamError("That link doesn't exist.")
        return r["oa"] or r["oz"], f"{r['an']} - {r['zn']}"

    def link_delete(self, lid):
        _, label = self.link_org(lid)
        self.db.run("DELETE FROM ipam_links WHERE id=?", (int(lid),))
        return label

    def tree_links(self, units):
        """Links between the placed devices in the 3D tree (units: their rows): the ones added by hand, plus ones TikManager
        found itself - a managed router's stored MikroTik neighbours (MNDP / LLDP, refreshed every 15 minutes) matched to
        another placed device by its management IP, its name or its managed router's name. Found ones are left out when
        they duplicate a hand-made link, were hidden, or only pass through another device (see through())."""
        ids = {u["id"] for u in units}
        if not ids:
            return []
        qs = ",".join("?" * len(ids))
        out, pairs, hand = [], set(), set()
        for k in self.db.q(f"SELECT * FROM ipam_links WHERE a_id IN ({qs}) AND b_id IN ({qs})", (*ids, *ids)):
            if k["media"] == "none":   # a found link someone said isn't there
                pairs.add(frozenset((k["a_id"], k["b_id"]))); continue
            hand.add(frozenset((k["a_id"], k["b_id"])))
            out.append({"id": k["id"], "a": k["a_id"], "a_port": k["a_port"], "b": k["b_id"], "b_port": k["b_port"],
                        "media": k["media"], "notes": k["notes"], "auto": False})
            pairs.add(frozenset((k["a_id"], k["b_id"])))
        managed = [u for u in units if u.get("device_id")]
        if not managed:
            return out
        devs = {d["id"]: d for d in self.db.q(f"SELECT id, name, identity, neighbors FROM devices WHERE id IN ({','.join('?' * len(managed))})",
                                                tuple(u["device_id"] for u in managed))}
        by_ip, by_name = {}, {}
        for u in units:
            if u.get("management_ip"):
                by_ip[str(u["management_ip"]).split("/")[0].strip()] = u["id"]
            by_name.setdefault(str(u["name"] or "").strip().lower(), u["id"])
            d = devs.get(u.get("device_id"))
            for n in (d or {}).get("name"), (d or {}).get("identity"):
                if n:
                    by_name.setdefault(str(n).strip().lower(), u["id"])
        # what each managed device sees: {device: {neighbour: (its port, the neighbour's port, seen by LLDP)}}
        sees = {}
        for u in managed:
            try:
                nbs = json.loads((devs.get(u["device_id"]) or {}).get("neighbors") or "[]")
            except ValueError:
                continue
            for nb in nbs:
                other = None
                for a in (nb.get("address4"), nb.get("address")):
                    if a and str(a).split("/")[0] in by_ip:
                        other = by_ip[str(a).split("/")[0]]; break
                if other is None:
                    other = by_name.get(str(nb.get("identity") or "").strip().lower())
                if other is None or other == u["id"]:
                    continue
                ports = [p.strip() for p in str(nb.get("interface") or "").split(",") if p.strip()]
                port = next((p for p in ports if p.startswith("bond")), ports[0] if ports else None)   # a bond is one cable run
                now = (port, nb.get("interface-name") or None, "lldp" in str(nb.get("discovered-by") or "").lower())
                was = sees.setdefault(u["id"], {}).get(other)
                if was is None or (now[2] and not was[2]):
                    sees[u["id"]][other] = now
        port = lambda x, y: (sees.get(x, {}).get(y) or (None,))[0]

        def through(a, b):
            """Is there a third device between these two? MikroTik's discovery broadcasts cross bridges, so on a flat network
            every device sees every other. c stands between a and b when a reaches both on one port, but c reaches them on two."""
            for c in sees:
                if c in (a, b):
                    continue
                ca, cb = port(c, a), port(c, b)
                if not ca or not cb or ca == cb:
                    continue
                for x, y in ((a, b), (b, a)):
                    if port(x, y) and port(x, y) == port(x, c):
                        return True
            return False

        def cabled(a, b):
            """Do links added by hand already join these two, through other devices?"""
            seen, todo = {a}, [a]
            while todo:
                x = todo.pop()
                for pr in hand:
                    if x in pr:
                        y = next(iter(pr - {x}))
                        if y == b:
                            return True
                        if y not in seen:
                            seen.add(y); todo.append(y)
            return False

        for a, found in sees.items():
            for b, (pa, pb, lldp) in found.items():
                back = sees.get(b, {}).get(a)
                direct = lldp or bool(back and back[2])   # LLDP never crosses a switch: this really is the next device
                if frozenset((a, b)) in pairs or (not direct and (through(a, b) or cabled(a, b))):
                    continue
                pairs.add(frozenset((a, b)))
                out.append({"id": None, "a": a, "a_port": pa, "b": b, "b_port": (back[0] if back else None) or pb, "media": "copper",
                            "notes": None, "auto": True})
        return out

    def tree_links_for(self, org_id=None):
        """tree_links() for every placed device the 3D tree shows (one client, or all)."""
        where = "AND l.org_id=?" if org_id else ""
        units = self.db.q(f"""SELECT d.id, d.name, d.management_ip, CASE WHEN m.state='adopted' THEN d.device_id END AS device_id
            FROM ipam_devices d LEFT JOIN devices m ON m.id=d.device_id JOIN ipam_racks k ON k.id=d.rack_id
            JOIN ipam_rooms rm ON rm.id=k.room_id JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id
            WHERE d.rack_u IS NOT NULL {where}""", (int(org_id),) if org_id else ())
        return self.tree_links([dict(u) for u in units])

    def location_tree(self, org_id=None):
        """The whole Location > Building > Room > Rack > placed device hierarchy in one go, for the Locations tab's 3D
        view (which draws every level at once, so N per-level requests would be slow). A placed device linked to a
        managed MikroTik carries that router's online state; others have status None (TikManager can't tell)."""
        where, args = ("WHERE l.org_id=?", (int(org_id),)) if org_id else ("", ())
        locs = self.db.q(f"""SELECT l.id, l.name, l.address, l.org_id, o.name AS org, l.site, l.site_lat, l.site_lon FROM ipam_locations l
            LEFT JOIN orgs o ON o.id=l.org_id {where} ORDER BY l.name""", args)
        bldgs = self.db.q(f"""SELECT b.id, b.name, b.notes, b.location_id, b.floors, b.basements, b.width_cm, b.depth_cm, b.storey_cm, b.outline, b.entrances, b.walls,
            b.address, b.site_x_cm, b.site_y_cm, b.site_turn FROM ipam_buildings b
            JOIN ipam_locations l ON l.id=b.location_id {where} ORDER BY b.name""", args)
        rooms = self.db.q(f"""SELECT rm.id, rm.name, rm.notes, rm.building_id, rm.width_cm, rm.depth_cm, rm.height_cm, rm.floor,
            rm.pos_x_cm, rm.pos_y_cm, rm.turn, rm.doors FROM ipam_rooms rm
            JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id {where} ORDER BY rm.name""", args)
        racks = self.db.q(f"""SELECT k.id, k.name, k.size_u, k.room_id, k.description, k.notes, k.form, k.enclosed, k.floor_gap_cm,
            k.pos_x_cm, k.pos_y_cm, k.facing FROM ipam_racks k
            JOIN ipam_rooms rm ON rm.id=k.room_id JOIN ipam_buildings b ON b.id=rm.building_id
            JOIN ipam_locations l ON l.id=b.location_id {where} ORDER BY k.name""", args)
        units = self.db.q(f"""SELECT d.id, d.name, d.rack_id, d.rack_u, d.rack_height, d.rack_face, d.shelf_id, d.shelf_pos, d.shelf_w, d.management_ip, d.device_id,
            t.name AS type, t.icon AS type_icon, m.model, m.online, m.state
            FROM ipam_devices d LEFT JOIN ipam_device_types t ON t.id=d.type_id LEFT JOIN devices m ON m.id=d.device_id
            JOIN ipam_racks k ON k.id=d.rack_id JOIN ipam_rooms rm ON rm.id=k.room_id JOIN ipam_buildings b ON b.id=rm.building_id
            JOIN ipam_locations l ON l.id=b.location_id {where + (' AND' if where else 'WHERE')} d.rack_u IS NOT NULL
            ORDER BY d.rack_u DESC, d.shelf_pos""", args)
        items = self.db.q(f"""SELECT i.id, i.rack_id, i.kind, i.name, i.ports, i.media, i.vented, i.rack_u, i.rack_height, i.rack_face, i.shelf_id, i.shelf_pos, i.shelf_w
            FROM ipam_rack_items i JOIN ipam_racks k ON k.id=i.rack_id JOIN ipam_rooms rm ON rm.id=k.room_id
            JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id {where} ORDER BY i.rack_u DESC, i.shelf_pos""", args)
        by = lambda rows, key: {r[key]: [] for r in rows}
        rack_items = by(racks, "id")
        for i in items:   # patch panels, blanks, KVM ... (drawn in the rack, not counted as devices)
            rack_items.setdefault(i["rack_id"], []).append({**{c: i[c] for c in ("id", "kind", "name", "ports", "media", "vented", "rack_u", "shelf_id", "shelf_pos", "shelf_w")},
                                                            "rack_height": i["rack_height"] or 1, "label": self.item_label(i),
                                                            "rack_face": i["rack_face"] or "front", "full_depth": i["kind"] in self.FULL_DEPTH_ITEMS})
        rack_units = by(racks, "id")
        for u in units:
            linked = u["device_id"] and u["state"] == "adopted"
            rack_units.setdefault(u["rack_id"], []).append({
                "id": u["id"], "name": u["name"], "rack_u": u["rack_u"], "rack_height": u["rack_height"] or 1,
                "shelf_id": u["shelf_id"], "shelf_pos": u["shelf_pos"], "shelf_w": u["shelf_w"],
                "rack_face": u["rack_face"] or "front", "full_depth": (u["type_icon"] or "") in self.FULL_DEPTH_ICONS,
                "management_ip": u["management_ip"], "type": u["type"], "icon": u["type_icon"] or "other",
                "model": u["model"] if linked else None, "device_id": u["device_id"] if linked else None,
                "status": ("up" if u["online"] else "down") if linked else None})
        room_racks = by(rooms, "id")
        for k in racks:
            us, its = rack_units.get(k["id"], []), rack_items.get(k["id"], [])
            room_racks[k["room_id"]].append({**{c: k[c] for c in ("id", "name", "size_u", "description", "notes", "form", "enclosed",
                                                                  "floor_gap_cm", "pos_x_cm", "pos_y_cm", "facing", "room_id")},
                                             "used_u": len({n for x in us + its for n in range(x["rack_u"], x["rack_u"] + x["rack_height"])}),
                                             "units": us, "items": its})
        bldg_rooms = by(bldgs, "id")
        for rm in rooms:
            bldg_rooms[rm["building_id"]].append({**{c: rm[c] for c in ("id", "name", "notes", "width_cm", "depth_cm", "height_cm",
                                                                       "floor", "pos_x_cm", "pos_y_cm", "turn")},
                                                  "doors": self._json_list(rm["doors"]),
                                                  "racks": room_racks[rm["id"]]})
        loc_bldgs = by(locs, "id")
        for b in bldgs:
            loc_bldgs[b["location_id"]].append({**{c: b[c] for c in ("id", "name", "notes", "floors", "basements", "width_cm", "depth_cm", "storey_cm",
                                                                      "address", "site_x_cm", "site_y_cm", "site_turn")},
                                               "outline": self._outline(b["outline"]), "entrances": self._json_list(b["entrances"]) or [], "walls": self._walls(b["walls"]),
                                               "rooms": bldg_rooms[b["id"]]})
        loc_gear = by(locs, "id")
        for f in self.db.q(f"""SELECT f.id, f.location_id, f.building_id, f.floor, f.kind, f.name, f.model, f.mount, f.x_cm, f.y_cm, f.z_cm, f.turn,
                f.width_cm, f.device_id, f.notes, d.name AS device, d.management_ip, m.online, m.state
                FROM ipam_fixtures f JOIN ipam_locations l ON l.id=f.location_id LEFT JOIN ipam_devices d ON d.id=f.device_id
                LEFT JOIN devices m ON m.id=d.device_id {where} ORDER BY f.kind, f.name, f.id""", args):
            on, state = f.pop("online"), f.pop("state")
            loc_gear[f["location_id"]].append({**f, "status": ("up" if on else "down") if state == "adopted" else None})
        return [{"id": l["id"], "name": l["name"], "address": l["address"], "org_id": l["org_id"], "org": l["org"],
                 "site_lat": l["site_lat"], "site_lon": l["site_lon"], "fixtures": loc_gear[l["id"]],
                 "site": self._json_list(l["site"]) or [], "buildings": loc_bldgs[l["id"]]} for l in locs]

    def whereabouts(self, device_id=None, org_id=None, name=None, ip=None):
        """Where something stands, in words and as a link into the 3D view - so an alert can say "Main Office, Floor 2,
        Server room, Core Rack, U12". For a managed router (device_id), or a client's UniFi / UISP device (org_id + name
        and IP). [{id, name, text, hash}]; empty when it isn't placed anywhere, or it isn't certain which one it is."""
        if device_id:
            ids = [r["id"] for r in self.db.q("SELECT id FROM ipam_devices WHERE device_id=? ORDER BY id", (int(device_id),))]
        elif org_id and (name or ip):
            ip = str(ip or "").split("/")[0].strip()
            rows = self.db.q("SELECT id, name, management_ip FROM ipam_devices WHERE org_id=? AND device_id IS NULL", (int(org_id),))
            named = [r for r in rows if name and r["name"].strip().lower() == str(name).strip().lower()]
            both = [r for r in named if ip and r["management_ip"] == ip]
            byip = [r for r in rows if ip and r["management_ip"] == ip]
            if not named and byip:   # a renamed device: by address alone only when no other site of theirs uses that address too
                n = self.db.one("SELECT COUNT(*) AS n FROM net_devices d JOIN net_sites s ON s.id=d.site_key WHERE s.org_id=? "
                                "AND (d.ip=? OR d.ip LIKE ?)", (int(org_id), ip, ip + "/%"))["n"]
                byip = byip if n <= 1 else []
            hit = both or named or byip
            ids = [hit[0]["id"]] if len(hit) == 1 else []
        else:
            ids = []
        out = []
        for i in ids:
            d = self.db.one("""SELECT d.id, d.name, d.rack_u, d.rack_height, d.rack_face, d.shelf_id, k.id AS rack_id, k.name AS rack, rm.name AS room,
                rm.floor, b.name AS building, b.floors, b.basements, l.id AS loc_id, l.name AS location FROM ipam_devices d
                LEFT JOIN ipam_racks k ON k.id=d.rack_id LEFT JOIN ipam_rooms rm ON rm.id=k.room_id LEFT JOIN ipam_buildings b ON b.id=rm.building_id
                LEFT JOIN ipam_locations l ON l.id=COALESCE(b.location_id, k.location_id, d.location_id) WHERE d.id=?""", (i,))
            storey = lambda b, n: self.floor_name(n, b["basements"] or 0) if (b["floors"] or 1) > 1 or b["basements"] else None
            if d["rack_id"] and d["rack_u"]:
                top = d["rack_u"] + (d["rack_height"] or 1) - 1
                at = f"U{d['rack_u']}" + (f"-{top}" if top > d["rack_u"] else "")
                at = ("on the shelf at " if d["shelf_id"] else "") + at + (" (rear)" if d["rack_face"] == "rear" else "")
                parts = [d["location"], d["building"], storey(d, d["floor"]) if d["building"] else None, d["room"], d["rack"], at]
                hsh = f"at/dev/{i}" if d["room"] else None
            elif f := self.db.one("""SELECT f.id, f.floor, f.mount, f.x_cm, f.y_cm, f.building_id, b.name AS building, b.floors, b.basements,
                    l.name AS location FROM ipam_fixtures f JOIN ipam_locations l ON l.id=f.location_id
                    LEFT JOIN ipam_buildings b ON b.id=f.building_id WHERE f.device_id=? ORDER BY f.id""", (i,)):
                spot = {"wall": "on the wall", "ceiling": "on the ceiling", "pole": "on a pole"}.get(f["mount"], "on the floor" if f["building_id"] else "on the ground")
                parts = [f["location"], f["building"] or "outdoors", storey(f, f["floor"]) if f["building"] else None, self._room_at(f), spot]
                hsh = f"at/fix/{f['id']}"
            elif d["location"]:   # only its site is known
                parts, hsh = [d["location"]], f"at/loc/{d['loc_id']}"
            else:
                continue
            out.append({"id": i, "name": d["name"], "text": ", ".join(p for p in parts if p), "hash": hsh})
        return out

    def _room_at(self, f):
        """The name of the room a piece of equipment is in (or on the wall of), from the floor plan; None in a corridor."""
        for r in self.db.q("""SELECT name, width_cm, depth_cm, pos_x_cm, pos_y_cm, turn FROM ipam_rooms WHERE building_id=? AND floor=?
                              AND width_cm IS NOT NULL AND depth_cm IS NOT NULL AND pos_x_cm IS NOT NULL AND pos_y_cm IS NOT NULL""",
                           (f["building_id"] or 0, f["floor"] or 1)):
            w, d = (r["depth_cm"], r["width_cm"]) if r["turn"] in (90, 270) else (r["width_cm"], r["depth_cm"])
            if abs(f["x_cm"] - r["pos_x_cm"]) <= w / 2 and abs(f["y_cm"] - r["pos_y_cm"]) <= d / 2:
                return r["name"]
        return None

    def place_org(self, kind, pid):
        """The clients a location / building / room / rack belongs to (a rack has its own, and its location's)."""
        join = {"location": "ipam_locations l WHERE l.id=?",
                "building": "ipam_buildings b JOIN ipam_locations l ON l.id=b.location_id WHERE b.id=?",
                "room": "ipam_rooms rm JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id WHERE rm.id=?",
                "rack": "ipam_racks k LEFT JOIN ipam_rooms rm ON rm.id=k.room_id LEFT JOIN ipam_buildings b ON b.id=rm.building_id "
                        "LEFT JOIN ipam_locations l ON l.id=COALESCE(b.location_id, k.location_id) WHERE k.id=?"}[kind]
        r = self.db.one(f"SELECT l.org_id AS a, {'k.org_id' if kind == 'rack' else 'NULL'} AS b FROM {join}", (int(pid),)) or {}
        return {x for x in (r.get("a"), r.get("b")) if x}

    def all_rooms(self, org_id=None):
        """Every room as a flat list with its full path - for the 'which room' picker in the rack dialog and the Rooms
        tab (which also shows its size and how many racks / placed devices it holds)."""
        where = "WHERE l.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"""SELECT rm.id, rm.name AS room, b.name AS building, l.name AS location, l.org_id,
            rm.building_id, b.location_id, o.name AS org, rm.notes, rm.width_cm, rm.depth_cm, rm.height_cm, rm.floor, b.floors, b.basements,
            (SELECT COUNT(*) FROM ipam_racks k WHERE k.room_id=rm.id) AS racks,
            (SELECT COUNT(*) FROM ipam_devices d JOIN ipam_racks k ON k.id=d.rack_id WHERE k.room_id=rm.id AND d.rack_u IS NOT NULL) AS devices
            FROM ipam_rooms rm JOIN ipam_buildings b ON b.id=rm.building_id JOIN ipam_locations l ON l.id=b.location_id
            LEFT JOIN orgs o ON o.id=l.org_id {where} ORDER BY l.name, b.name, rm.name""", args)

    def all_buildings(self, org_id=None):
        """Every building as a flat list (the Buildings tab), with its location and what's in it."""
        where = "WHERE l.org_id=?" if org_id else ""
        args = (int(org_id),) if org_id else ()
        return self.db.q(f"""SELECT b.id, b.name, b.notes, b.location_id, l.name AS location, l.org_id, o.name AS org,
            b.floors, b.basements, b.width_cm, b.depth_cm, b.storey_cm, b.outline IS NOT NULL AS shaped, b.address,
            (SELECT COUNT(*) FROM ipam_rooms r WHERE r.building_id=b.id) AS rooms,
            (SELECT COUNT(*) FROM ipam_racks k JOIN ipam_rooms r ON r.id=k.room_id WHERE r.building_id=b.id) AS racks,
            (SELECT COUNT(*) FROM ipam_devices d JOIN ipam_racks k ON k.id=d.rack_id JOIN ipam_rooms r ON r.id=k.room_id
               WHERE r.building_id=b.id AND d.rack_u IS NOT NULL) AS devices
            FROM ipam_buildings b JOIN ipam_locations l ON l.id=b.location_id LEFT JOIN orgs o ON o.id=l.org_id
            {where} ORDER BY l.name, b.name""", args)

    def counts(self, org_id=None):
        """How many locations, buildings, rooms, racks and devices there are - the bubbles on the IPAM tabs."""
        o = int(org_id) if org_id else None
        loc = "l.org_id=?" if o else "1=1"
        a = (o,) if o else ()
        one = lambda sql: (self.db.one(sql, a) or {}).get("n", 0)
        return {
            "locations": one(f"SELECT COUNT(*) AS n FROM ipam_locations l WHERE {loc}"),
            "buildings": one(f"SELECT COUNT(*) AS n FROM ipam_buildings b JOIN ipam_locations l ON l.id=b.location_id WHERE {loc}"),
            "rooms": one(f"SELECT COUNT(*) AS n FROM ipam_rooms rm JOIN ipam_buildings b ON b.id=rm.building_id "
                         f"JOIN ipam_locations l ON l.id=b.location_id WHERE {loc}"),
            "racks": one("SELECT COUNT(*) AS n FROM ipam_racks r WHERE " + ("r.org_id=?" if o else "1=1")),
            "devices": one("SELECT COUNT(*) AS n FROM ipam_devices d WHERE " + ("d.org_id=?" if o else "1=1")),
        }

    def rack(self, rid):
        r = self.db.one("""SELECT r.*, l.name AS location, o.name AS org, rm.name AS room, b.name AS building,
            b.id AS building_id, b.location_id AS loc_id FROM ipam_racks r
            LEFT JOIN ipam_locations l ON l.id=r.location_id LEFT JOIN orgs o ON o.id=r.org_id
            LEFT JOIN ipam_rooms rm ON rm.id=r.room_id LEFT JOIN ipam_buildings b ON b.id=rm.building_id WHERE r.id=?""", (int(rid),))
        if not r:
            raise IpamError("That rack doesn't exist.")
        out = dict(r)
        out["units"] = [{**d, "full_depth": (d["icon"] or "") in self.FULL_DEPTH_ICONS} for d in self.db.q(
            """SELECT d.id, d.name, d.rack_u, d.rack_height, d.rack_face, d.shelf_id, d.shelf_pos, d.shelf_w, d.management_ip, t.name AS type, t.icon
            FROM ipam_devices d LEFT JOIN ipam_device_types t ON t.id=d.type_id
            WHERE d.rack_id=? AND d.rack_u IS NOT NULL ORDER BY d.rack_u DESC, d.shelf_pos""", (int(rid),))]
        out["used_u"] = len(self._used_units().get(int(rid), ()))
        out["items"] = self.rack_items(rid)
        return out

    # --- rack items: passive gear that takes rack units but isn't an IPAM device -----------------------------------
    ITEM_KINDS = {"patch": "Patch panel", "blank": "Blanking panel", "kvm": "KVM switch", "console": "Rack monitor / KVM console",
                  "cable": "Cable manager", "shelf": "Shelf", "drawer": "Drawer"}
    # Small gear with no rack ears and no address of its own, standing on a shelf: kind -> (what it is, usual width in cm).
    # (Devices in the IPAM list can stand on a shelf too.) Same list as GEAR in static/ipam.js.
    GEAR_KINDS = {"modem": ("Cable modem", 14), "ont": ("Fiber ONT", 15), "ispgw": ("ISP router / gateway", 22), "miniswitch": ("Small switch", 22),
                  "ata": ("Phone adapter (ATA)", 12), "converter": ("Media converter", 8), "recorder": ("Camera recorder", 30),
                  "hub": ("Controller / hub", 12), "minipc": ("Mini PC", 18), "strip": ("Power strip", 30), "gear": ("Other gear", 20)}
    SHELF_CM = 46   # usable width between the rails of a 19" rack
    SHELF_DEV_CM = {"switch": 22, "router": 18, "gateway": 18, "firewall": 22, "ap": 18, "server": 20, "storage": 22, "ups": 20}   # by type icon

    def rack_items(self, rid):
        return [{**i, "full_depth": i["kind"] in self.FULL_DEPTH_ITEMS} for i in self.db.q(
            "SELECT id, kind, name, ports, media, vented, rack_u, rack_height, rack_face, shelf_id, shelf_pos, shelf_w, notes FROM ipam_rack_items "
            "WHERE rack_id=? ORDER BY rack_u DESC, shelf_pos", (int(rid),))]

    @classmethod
    def item_label(cls, it):
        """What an item is, in words: '24-port patch panel (fiber)', 'Vented blanking panel'."""
        k = it.get("kind")
        if k == "patch":
            return f"{it['ports']}-port patch panel" + (" (fiber)" if it.get("media") == "fiber" else "") if it.get("ports") else "Patch panel"
        if k == "kvm":
            return f"{it['ports']}-port KVM switch" if it.get("ports") else "KVM switch"
        if k == "blank":
            return "Vented blanking panel" if it.get("vented") else "Blanking panel"
        if k in cls.GEAR_KINDS:
            return cls.GEAR_KINDS[k][0]
        return cls.ITEM_KINDS.get(k, "Rack item")

    # --- shelves: small things (a cable modem, a 5-port switch) standing side by side on a shelf in a rack ------------
    def _shelf(self, sid):
        try:
            s = self.db.one("SELECT * FROM ipam_rack_items WHERE id=? AND kind='shelf'", (int(sid),))
        except (TypeError, ValueError):
            s = None
        if not s:
            raise IpamError("That shelf doesn't exist.")
        return s

    def _on_shelf(self, sid):
        """What stands on a shelf, left to right: (table, id, width in cm)."""
        rows = [(r["shelf_pos"] or 0, t, r["id"], r["shelf_w"] or 20) for t in ("ipam_devices", "ipam_rack_items")
                for r in self.db.q(f"SELECT id, shelf_pos, shelf_w FROM {t} WHERE shelf_id=?", (int(sid),))]
        return [r[1:] for r in sorted(rows)]

    def _shelf_fit(self, s, b, usual, me=None):
        """The width (cm) of something going on shelf s, checked against the room left. me: (table, id) when it's there already."""
        try:
            w = float(b.get("shelf_w") or usual)
        except (TypeError, ValueError):
            raise IpamError("The width must be a number.") from None
        if not 2 <= w <= self.SHELF_CM:   # (also refuses NaN)
            raise IpamError(f"Something on a shelf can be 2-{self.SHELF_CM} cm wide (1-18 in).")
        left = self.SHELF_CM - sum(x[2] for x in self._on_shelf(s["id"]) if x[:2] != me)
        if w > left + 0.05:
            raise IpamError(f"That shelf has {max(left, 0):.0f} cm ({max(left, 0) / 2.54:.0f} in) of width left and this needs {w:.0f} cm ({w / 2.54:.0f} in).")
        return round(w, 1)

    def _shelf_put(self, s, table, oid, w, pos=None):
        """Stand a device or a piece of gear on shelf s, pos-th from the left (None: where it is, or the right-hand end)."""
        on = self._on_shelf(s["id"])
        was = next((i for i, x in enumerate(on) if x[:2] == (table, oid)), None)
        row = [x[:2] for x in on if x[:2] != (table, oid)]
        try:
            at = int(pos) if pos not in (None, "") else (was if was is not None else len(row))
        except (TypeError, ValueError):
            raise IpamError("The position must be a whole number.") from None
        row.insert(max(0, min(at, len(row))), (table, oid))
        self.db.run(f"UPDATE {table} SET rack_id=?, rack_u=?, rack_height=?, rack_face=?, shelf_id=?, shelf_w=?, updated_at=? WHERE id=?",
                    (s["rack_id"], s["rack_u"], s["rack_height"], s["rack_face"], s["id"], w, self._now(), oid))
        for i, (t, x) in enumerate(row):
            self.db.run(f"UPDATE {t} SET shelf_pos=? WHERE id=?", (i, x))

    def _check_free(self, rid, u, h, skip_device=None, skip_item=None, face="front", full=False):
        """Raise if units u..u+h-1 don't fit rack rid or are taken by a device or another item. Something on the other
        side (front / rear) only gets in the way when either of the two is full depth."""
        r = self.db.one("SELECT size_u FROM ipam_racks WHERE id=?", (int(rid),))
        if not r:
            raise IpamError("That rack doesn't exist.")
        if not 1 <= h <= r["size_u"]:
            raise IpamError(f"Height must be 1-{r['size_u']} U.")
        if u < 1 or u + h - 1 > r["size_u"]:
            raise IpamError(f"Something {h}U tall at U{u} won't fit in a {r['size_u']}U rack.")
        if face == "rear" and self.db.one("SELECT form FROM ipam_racks WHERE id=?", (int(rid),))["form"] != "four_post":
            raise IpamError("Only a 4-post rack has rear rails.")
        for _, oid, kind, name, lo, oh, oface, ofull in self._occupants(rid):
            if (kind == "dev" and oid == skip_device) or (kind == "item" and oid == skip_item):
                continue
            hi = lo + oh - 1
            if not (u + h - 1 < lo or u > hi) and (oface == face or full or ofull):
                side = "" if oface == face else (" at the " + oface)
                raise IpamError(f"U{u}-U{u + h - 1} overlaps {name} (U{lo}-U{hi}{side}).")

    def rack_item_save(self, b, user):
        """Add or change a rack item (and move it: rack_u / rack_height). Returns (id, label)."""
        iid = int(b["id"]) if b.get("id") else None
        old = self.db.one("SELECT * FROM ipam_rack_items WHERE id=?", (iid,)) if iid else None
        if iid and not old:
            raise IpamError("That rack item doesn't exist.")
        rid = old["rack_id"] if old else int(b.get("rack_id") or 0)
        if old and "shelf_id" in b and "shelf_pos" not in b and str(b["shelf_id"]) != str(old["shelf_id"]):
            b = {**b, "shelf_pos": None}   # onto another shelf, no spot picked: the right-hand end
        b = {**(old or {}), **{k: v for k, v in b.items() if k not in ("id", "rack_id")}}   # a move sends only rack_u: keep the rest
        kind = str(b.get("kind") or "")
        if kind in self.GEAR_KINDS:
            return self._gear_save(iid, old, kind, b, user)
        if kind not in self.ITEM_KINDS or (old and old["shelf_id"]):
            raise IpamError("Pick what kind of item it is.")
        if old and old["kind"] == "shelf" and kind != "shelf" and self._on_shelf(iid):
            raise IpamError("Take everything off the shelf first.")
        try:
            u = int(b.get("rack_u") or 0)
            h = int(b.get("rack_height") or 1)
            ports = int(b["ports"]) if b.get("ports") not in (None, "") else None
        except (TypeError, ValueError):
            raise IpamError("Unit, height and ports must be whole numbers.") from None
        if ports is not None and not 1 <= ports <= 288:
            raise IpamError("Ports must be between 1 and 288.")
        face = "rear" if b.get("rack_face") == "rear" else "front"
        self._check_free(rid, u, h, skip_item=iid, face=face, full=kind in self.FULL_DEPTH_ITEMS)
        f = dict(kind=kind, name=str(b.get("name") or "").strip()[:120] or None,
                 ports=ports if kind in ("patch", "kvm") else None,
                 media=(b.get("media") if b.get("media") in ("copper", "fiber") else "copper") if kind == "patch" else None,
                 vented=1 if (kind == "blank" and b.get("vented")) else 0, rack_u=u, rack_height=h, rack_face=face,
                 notes=str(b.get("notes") or "")[:1000] or None, updated_at=self._now())
        if iid:
            self.db.run(f"UPDATE ipam_rack_items SET {', '.join(f'{k}=?' for k in f)} WHERE id=?", (*f.values(), iid))
        else:
            iid = self.db.run(f"INSERT INTO ipam_rack_items (rack_id, created_by, created_at, {', '.join(f)}) VALUES (?,?,?,{','.join('?' * len(f))})",
                              (rid, user, f["updated_at"], *f.values()))
        if old and kind == "shelf":   # what stands on it goes along
            for t in ("ipam_devices", "ipam_rack_items"):
                self.db.run(f"UPDATE {t} SET rack_u=?, rack_height=?, rack_face=? WHERE shelf_id=?", (u, h, face, iid))
        return iid, f["name"] or self.item_label(f)

    def _gear_save(self, iid, old, kind, b, user):
        """Add or change a cable modem, ONT, small switch ... on a shelf (or move it to another one). Returns (id, label)."""
        if old and not old["shelf_id"]:
            raise IpamError("Pick what kind of item it is.")
        if not b.get("shelf_id"):
            raise IpamError("This has no rack ears - put it on a shelf.")
        s = self._shelf(b["shelf_id"])
        if old and s["rack_id"] != old["rack_id"]:
            raise IpamError("That shelf is in another rack.")
        w = self._shelf_fit(s, b, self.GEAR_KINDS[kind][1], ("ipam_rack_items", iid) if iid else None)
        f = dict(kind=kind, name=str(b.get("name") or "").strip()[:120] or None, notes=str(b.get("notes") or "")[:1000] or None, updated_at=self._now())
        if iid:
            self.db.run(f"UPDATE ipam_rack_items SET {', '.join(f'{k}=?' for k in f)} WHERE id=?", (*f.values(), iid))
        else:
            iid = self.db.run(f"INSERT INTO ipam_rack_items (rack_id, rack_u, created_by, created_at, {', '.join(f)}) VALUES (?,?,?,?,{','.join('?' * len(f))})",
                              (s["rack_id"], s["rack_u"], user, f["updated_at"], *f.values()))
        self._shelf_put(s, "ipam_rack_items", iid, w, b.get("shelf_pos"))
        return iid, f["name"] or self.item_label(f)

    def rack_item_delete(self, iid):
        it = self.db.one("SELECT * FROM ipam_rack_items WHERE id=?", (int(iid),))
        if not it:
            raise IpamError("That rack item doesn't exist.")
        if it["kind"] == "shelf":   # its devices go back to the unplaced list; modems and the like go with it
            self.db.run("UPDATE ipam_devices SET rack_id=NULL, rack_u=NULL, shelf_id=NULL, shelf_pos=NULL WHERE shelf_id=?", (int(iid),))
            self.db.run("DELETE FROM ipam_rack_items WHERE shelf_id=?", (int(iid),))
        self.db.run("DELETE FROM ipam_rack_items WHERE id=?", (int(iid),))
        return it["rack_id"], it["name"] or self.item_label(it)

    def rack_save(self, b, user):
        name = str(b.get("name") or "").strip()[:120]
        if not name:
            raise IpamError("Give the rack a name.")
        size_u = int(b.get("size_u") or 42)
        if not 1 <= size_u <= 100:
            raise IpamError("Rack size must be 1-100 U.")
        now = self._now()
        sid = b.get("id")
        if sid:
            top = self.db.one("SELECT MAX(t) AS t FROM (SELECT rack_u + rack_height - 1 AS t FROM ipam_devices WHERE rack_id=? AND rack_u IS NOT NULL "
                              "UNION ALL SELECT rack_u + rack_height - 1 FROM ipam_rack_items WHERE rack_id=?)", (int(sid), int(sid)))
            if top and top["t"] and top["t"] > size_u:
                raise IpamError(f"Something in the rack reaches U{top['t']} - move it before shrinking the rack to {size_u}U.")
        sets = dict(name=name, size_u=size_u,
                    description=str(b.get("description") or "")[:300] or None,
                    notes=str(b.get("notes") or "")[:2000] or None, updated_at=now)
        sets.update(self._rack_physical(b))
        if sid and sets.get("form", "four_post") != "four_post" and any(o[6] == "rear" for o in self._occupants(int(sid))):
            raise IpamError("Only a 4-post rack has rear rails - move the gear on the rear to the front first.")
        # A rack's room is authoritative: setting it pins the rack's location/client to that room's. Clearing it (or the
        # legacy location/client path) only touches a field the caller actually sent, so a plain name/size edit never detaches.
        if "room_id" in b and b.get("room_id"):
            loc, org = self._room_location(int(b["room_id"]))
            if loc is None:
                raise IpamError("That room doesn't exist.")
            sets["room_id"], sets["location_id"], sets["org_id"] = int(b["room_id"]), loc, org
        else:
            if "room_id" in b:
                sets["room_id"] = None   # explicitly detached from any room
            if "location_id" in b:
                sets["location_id"] = int(b["location_id"]) if b.get("location_id") else None
            if "org_id" in b:
                sets["org_id"] = int(b["org_id"]) if b.get("org_id") else None
        if "pos_x_cm" in sets:
            room = sets.get("room_id") if "room_id" in sets else (self.db.one("SELECT room_id FROM ipam_racks WHERE id=?", (int(sid),)) or {}).get("room_id") if sid else None
            self._check_in_room(room, sets["pos_x_cm"], sets["pos_y_cm"])
        if sid:
            if "room_id" in sets and "pos_x_cm" not in sets:   # moved to another room: its old spot means nothing there
                old = self.db.one("SELECT room_id FROM ipam_racks WHERE id=?", (int(sid),))
                if old and old["room_id"] != sets["room_id"]:
                    sets["pos_x_cm"] = sets["pos_y_cm"] = None
            cols = ", ".join(f"{k}=?" for k in sets)
            self.db.run(f"UPDATE ipam_racks SET {cols} WHERE id=?", (*sets.values(), int(sid)))
            return int(sid)
        sets.update(created_by=user, created_at=now)
        sets.setdefault("org_id", None); sets.setdefault("location_id", None); sets.setdefault("room_id", None)
        return self.db.run(f"INSERT INTO ipam_racks ({', '.join(sets)}) VALUES ({', '.join('?' for _ in sets)})", tuple(sets.values()))

    RACK_FORMS = ("four_post", "two_post", "wall")
    FACINGS = (0, 90, 180, 270)

    def _rack_physical(self, b):
        """The physical fields a rack save may carry (type, enclosure, height off the floor, position, facing) - only the
        ones sent, validated. A 2-post relay rack is always open."""
        out = {}
        if "form" in b:
            form = str(b.get("form") or "four_post")
            if form not in self.RACK_FORMS:
                raise IpamError("Rack type must be a 4-post floor rack, a 2-post relay rack or a wall-mount rack.")
            out["form"] = form
        if "enclosed" in b:
            out["enclosed"] = 1 if b.get("enclosed") in (1, True, "1", "true") else 0
        if out.get("form") == "two_post":
            out["enclosed"] = 0
        if "floor_gap_cm" in b:
            out["floor_gap_cm"] = self._length(b, "floor_gap_cm", "Height off the floor", 0, 500) or 0
        if "pos_x_cm" in b or "pos_y_cm" in b:
            x = self._length(b, "pos_x_cm", "Distance from the left wall", 0, 10000)
            y = self._length(b, "pos_y_cm", "Distance from the back wall", 0, 10000)
            if (x is None) != (y is None):
                raise IpamError("Give both distances (from the left and from the back wall), or neither.")
            out["pos_x_cm"], out["pos_y_cm"] = x, y
        if "facing" in b:
            try:
                f = int(b.get("facing") or 0) % 360
            except (TypeError, ValueError):
                f = -1
            if f not in self.FACINGS:
                raise IpamError("A rack faces the front, left, back or right wall.")
            out["facing"] = f
        return out

    def _check_in_room(self, room_id, x, y, name="The rack"):
        if room_id is None or x is None:
            return
        r = self.db.one("SELECT width_cm, depth_cm FROM ipam_rooms WHERE id=?", (int(room_id),)) or {}
        if (r.get("width_cm") and x > r["width_cm"]) or (r.get("depth_cm") and y > r["depth_cm"]):
            raise IpamError(f"{name} would stand outside the room - check the distances against the room's size.")

    def room_layout(self, room_id, racks, user):
        """Save where racks stand in a room (from Arrange racks in the 3D view): [{id, pos_x_cm, pos_y_cm, facing}]."""
        room_id = int(room_id)
        if not self.db.one("SELECT 1 FROM ipam_rooms WHERE id=?", (room_id,)):
            raise IpamError("That room doesn't exist.")
        if not isinstance(racks, list) or len(racks) > 500:
            raise IpamError("Nothing to save.")
        now, changed = self._now(), []
        for item in racks:
            k = self.db.one("SELECT id, name FROM ipam_racks WHERE id=? AND room_id=?", (int(item.get("id") or 0), room_id))
            if not k:
                raise IpamError("A rack in that layout isn't in this room any more - reload and try again.")
            p = self._rack_physical({key: item.get(key) for key in ("pos_x_cm", "pos_y_cm", "facing") if key in item})
            self._check_in_room(room_id, p.get("pos_x_cm"), p.get("pos_y_cm"), k["name"])
            p["updated_at"] = now
            self.db.run(f"UPDATE ipam_racks SET {', '.join(f'{c}=?' for c in p)} WHERE id=?", (*p.values(), k["id"]))
            changed.append(k["name"])
        return changed

    def rack_delete(self, rid):
        self.db.run("UPDATE ipam_devices SET rack_id=NULL, rack_u=NULL, shelf_id=NULL, shelf_pos=NULL WHERE rack_id=?", (int(rid),))
        self.db.run("DELETE FROM ipam_rack_items WHERE rack_id=?", (int(rid),))   # patch panels etc. go with their rack
        self.db.run("DELETE FROM ipam_racks WHERE id=?", (int(rid),))

    def rack_place(self, b):
        rid, did = int(b.get("rack_id") or 0), int(b.get("device_id") or 0)
        r = self.db.one("SELECT * FROM ipam_racks WHERE id=?", (rid,))
        d = self.db.one("SELECT * FROM ipam_devices WHERE id=?", (did,))
        if not r or not d:
            raise IpamError("Rack or device not found.")
        t = self.db.one("SELECT icon FROM ipam_device_types WHERE id=?", (d["type_id"],)) if d["type_id"] else None
        if b.get("shelf_id"):   # standing on a shelf instead of bolted to the rails
            s = self._shelf(b["shelf_id"])
            if s["rack_id"] != rid:
                raise IpamError("That shelf is in another rack.")
            usual = (d["shelf_id"] and d["shelf_w"]) or self.SHELF_DEV_CM.get(t["icon"] if t else "", 18)
            self._shelf_put(s, "ipam_devices", did, self._shelf_fit(s, b, usual, ("ipam_devices", did)), b.get("shelf_pos"))
            return {"id": did}
        u, h = int(b.get("rack_u") or 0), int(b.get("rack_height") or 1)
        face = "rear" if b.get("rack_face") == "rear" else "front"
        self._check_free(rid, u, h, skip_device=did, face=face, full=bool(t and t["icon"] in self.FULL_DEPTH_ICONS))   # devices and items share units
        self.db.run("UPDATE ipam_devices SET rack_id=?, rack_u=?, rack_height=?, rack_face=?, shelf_id=NULL, shelf_pos=NULL, updated_at=? WHERE id=?",
                    (rid, u, h, face, self._now(), did))
        return {"id": did}

    def rack_unplace(self, did):
        self.db.run("UPDATE ipam_devices SET rack_id=NULL, rack_u=NULL, shelf_id=NULL, shelf_pos=NULL WHERE id=?", (int(did),))

    def rack_placeable(self, rid):
        """Devices that can be put into this rack: not already placed, and (if the rack belongs to a client) that
        client's own devices or unassigned ones."""
        r = self.db.one("SELECT * FROM ipam_racks WHERE id=?", (int(rid),))
        if not r:
            raise IpamError("That rack doesn't exist.")
        og = "AND (d.org_id=? OR d.org_id IS NULL)" if r["org_id"] else ""
        oa = (r["org_id"],) if r["org_id"] else ()
        return self.db.q(f"""SELECT d.id, d.name, t.name AS type FROM ipam_devices d
            LEFT JOIN ipam_device_types t ON t.id=d.type_id WHERE d.rack_u IS NULL {og} ORDER BY d.name""", oa)

    # --- CSV import / export (phpIPAM-compatible headers, native fallback; import is ADD-ONLY, never overwrites) ---
    _ADDR_HEADERS = {"ip address": "ip", "ip": "ip", "address": "ip", "state": "status", "status": "status",
                     "description": "notes", "note": "notes", "notes": "notes", "hostname": "hostname", "host": "hostname",
                     "dns": "dns_name", "dns name": "dns_name", "dns_name": "dns_name", "mac": "mac", "mac address": "mac",
                     "owner": "owner", "ptr": "ptr", "subnet": "subnet", "cidr": "subnet", "network": "subnet"}
    _SUBNET_HEADERS = {"subnet": "cidr", "cidr": "cidr", "network": "cidr", "mask": "mask", "description": "name",
                       "name": "name", "gateway": "gateway", "client": "client", "organization": "client",
                       "note": "notes", "notes": "notes"}
    _STATE_MAP = {"used": "used", "offline": "offline", "reserved": "reserved", "dhcp": "dhcp", "gateway": "gateway",
                  "online": "used", "active": "used", "2": "used", "1": "offline", "0": "offline", "": "used"}

    @staticmethod
    def _rows(text):
        rows = [r for r in csv.reader(io.StringIO(text or "")) if any((c or "").strip() for c in r)]
        if not rows:
            raise IpamError("The file has no rows.")
        return [h.strip().lower() for h in rows[0]], rows[1:]

    def export_csv(self, kind="subnets", org_id=None):
        out = io.StringIO()
        w = _SafeCsv(out)   # hostnames come from DHCP and PTRs from DNS: a cell is never a spreadsheet formula
        def extra(fields, raw):   # custom field values, in the fields' order
            try:
                c = json.loads(raw or "{}") or {}
            except ValueError:
                c = {}
            return [c.get(str(f["id"]), "") for f in fields]
        if kind == "addresses":
            fl = self.fields("address")
            w.writerow(["IP address", "Subnet", "State", "Hostname", "MAC", "Owner", "DNS name", "PTR", "Source", "Note"]
                       + [f["name"] for f in fl])
            sql = ("SELECT a.ip, a.status, a.hostname, a.mac, a.owner, a.dns_name, a.ptr, a.source, a.notes, a.custom, s.cidr "
                   "FROM ipam_addresses a JOIN ipam_subnets s ON s.id=a.subnet_id")
            sql += (" WHERE COALESCE(s.org_id,0)=?" if org_id else "") + " ORDER BY s.cidr, a.ip_sort"
            for r in self.db.q(sql, (int(org_id),) if org_id else ()):
                w.writerow([r["ip"], r["cidr"], r["status"], r["hostname"] or "", r["mac"] or "", r["owner"] or "",
                            r["dns_name"] or "", r["ptr"] or "", r["source"], r["notes"] or ""] + extra(fl, r["custom"]))
        else:
            fl = self.fields("subnet")
            w.writerow(["Subnet", "Description", "Client", "Section", "VLAN", "VRF", "Gateway", "Source", "Note"]
                       + [f["name"] for f in fl])
            secname = {s["id"]: s["name"] for s in self.db.q("SELECT id, name FROM ipam_sections")}
            for s in self.subnets(org_id):
                w.writerow([s["cidr"], s.get("name") or "", s.get("org") or "", secname.get(s.get("section_id")) or "",
                            s.get("vlan") or "", s.get("vrf") or "", s.get("gateway") or "", s.get("source"), s.get("notes") or ""]
                           + extra(fl, s.get("custom")))
        return out.getvalue()

    def import_csv(self, kind, text, org_id=None, commit=False, user="import"):
        org_id = int(org_id) if org_id else None
        header, body = self._rows(text)
        hmap = self._ADDR_HEADERS if kind == "addresses" else self._SUBNET_HEADERS
        cols = {hmap[h]: i for i, h in enumerate(header) if h in hmap}
        # a column named like one of this kind's custom fields fills that field
        fby = {f["name"].lower(): f for f in self.fields("address" if kind == "addresses" else "subnet")}
        ccols = {i: fby[h] for i, h in enumerate(header) if h in fby and h not in hmap}

        def cell(r, k):
            i = cols.get(k)
            return _unsafe(r[i].strip()) if (i is not None and i < len(r)) else ""

        def custom_of(r, n):
            """The row's custom values as JSON, or None (and an error noted) if one doesn't fit its field."""
            given = {str(f["id"]): _unsafe(r[i].strip()) for i, f in ccols.items() if i < len(r) and r[i].strip()}
            try:
                return self._custom("address" if kind == "addresses" else "subnet", given, None)
            except IpamError as e:
                errors.append(f"row {n}: {e}")
                return None
        now = self._now()
        add, skip, errors, seen = [], 0, [], set()
        if kind == "addresses":
            if "ip" not in cols:
                raise IpamError("No IP column found (expected a header like 'IP address').")
            subs = []
            for r in self.db.q("SELECT id, cidr FROM ipam_subnets" + (" WHERE COALESCE(org_id,0)=?" if org_id else ""),
                               (org_id,) if org_id else ()):
                try:
                    subs.append((r["id"], ipaddress.ip_network(r["cidr"], strict=False)))
                except ValueError:
                    pass
            for n, r in enumerate(body, 2):
                raw = cell(r, "ip")
                if not raw:
                    continue
                try:
                    addr = ipaddress.ip_address(raw.split("/")[0])
                except ValueError:
                    errors.append(f"row {n}: '{raw}' isn't a valid IP"); continue
                match = None
                for sid, no in subs:
                    if addr in no and (match is None or no.prefixlen > match[1].prefixlen):
                        match = (sid, no)
                if not match:
                    errors.append(f"row {n}: {raw} is not inside a known subnet"); continue
                ip = str(addr)
                if (match[0], ip) in seen or self.db.one("SELECT 1 FROM ipam_addresses WHERE subnet_id=? AND ip=?", (match[0], ip)):
                    skip += 1; continue
                cj = custom_of(r, n)
                if cj is None:
                    continue
                seen.add((match[0], ip))
                add.append(dict(subnet_id=match[0], ip=ip, status=self._STATE_MAP.get(cell(r, "status").lower(), "used"),
                                hostname=cell(r, "hostname") or None, mac=cell(r, "mac") or None, owner=cell(r, "owner") or None,
                                dns_name=cell(r, "dns_name") or None, ptr=cell(r, "ptr") or None, notes=cell(r, "notes") or None,
                                custom=cj))
            if commit:
                for a in add:
                    self.db.run("INSERT OR IGNORE INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, owner, "
                                "dns_name, ptr, notes, custom, source, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'manual',?,?,?)",
                                (a["subnet_id"], a["ip"], _ipint(a["ip"]), a["status"], a["hostname"], a["mac"], a["owner"],
                                 a["dns_name"], a["ptr"], a["notes"], a["custom"], user, now, now))
                    self._hist(a["subnet_id"], a["ip"], "new", f"{user} (CSV import)",
                               {k: [None, a[k]] for k in _HIST_FIELDS if a.get(k)}, now)
            return {"kind": kind, "to_add": len(add), "skipped_existing": skip, "errors": errors[:50],
                    "committed": bool(commit), "sample": [a["ip"] for a in add[:12]]}
        # subnets
        if "cidr" not in cols:
            raise IpamError("No subnet column found (expected a header like 'Subnet' or 'CIDR').")
        by_name = {o["name"].lower(): o["id"] for o in self.db.q("SELECT id, name FROM orgs")}
        for n, r in enumerate(body, 2):
            raw, mask = cell(r, "cidr"), cell(r, "mask")
            if not raw:
                continue
            if "/" not in raw and mask:
                raw = raw + "/" + mask
            try:
                no = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                errors.append(f"row {n}: '{raw}' isn't a valid subnet"); continue
            oid = org_id if org_id is not None else (by_name.get(cell(r, "client").lower()) if cell(r, "client") else None)
            if self._reserved(no):
                errors.append(f"row {n}: {no} is in the reserved range"); continue
            if (str(no), oid or 0) in seen or self.db.one("SELECT 1 FROM ipam_subnets WHERE cidr=? AND COALESCE(org_id,0)=?", (str(no), oid or 0)):
                skip += 1; continue
            cj = custom_of(r, n)
            if cj is None:
                continue
            seen.add((str(no), oid or 0))
            add.append(dict(cidr=str(no), family=no.version, org_id=oid, name=cell(r, "name") or None,
                            gateway=cell(r, "gateway") or None, notes=cell(r, "notes") or None, custom=cj))
        if commit:
            for a in add:
                self.db.run("INSERT INTO ipam_subnets (cidr, family, org_id, name, gateway, notes, custom, source, first_seen, "
                            "created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,'manual',?,?,?,?)",
                            (a["cidr"], a["family"], a["org_id"], a["name"], a["gateway"], a["notes"], a["custom"], now, user, now, now))
        return {"kind": kind, "to_add": len(add), "skipped_existing": skip, "errors": errors[:50],
                "committed": bool(commit), "sample": [a["cidr"] for a in add[:12]]}

    def _vlan_for(self, org_id, number, name, now):
        """Find or create a VLAN by (number, l2domain='default') for auto-population from discovery. Returns its id."""
        if not number:
            return None
        row = self.db.one("SELECT id, name FROM ipam_vlans WHERE number=? AND l2domain='default'", (int(number),))
        if row:
            if name and not row["name"]:
                self.db.run("UPDATE ipam_vlans SET name=? WHERE id=?", (str(name)[:80], row["id"]))
            return row["id"]
        return self.db.run("INSERT INTO ipam_vlans (number, name, l2domain, org_id, created_by, created_at) VALUES (?,?,?,?,?,?)",
                           (int(number), str(name or "")[:80], "default", org_id, "sync", now))

    # --- live sync from the managed routers ---------------------------------------------------------------------
    # --- scanning a subnet from its router ------------------------------------------------------------------------
    SCAN_MIN_PREFIX = 22   # a /22 (1,022 hosts) at most: ip-scan sweeps at a few hundred addresses a second

    def scan(self, sid, user):
        """Sweep a subnet from the router it was discovered on (/tool/ip-scan): finds hosts that never show in the
        router's ARP or DHCP tables (quiet static devices), and their reverse DNS through the router - so the client's
        internal DNS names come in. New hosts are added as 'used' (source 'scan'); a known address only gets its
        last-seen time, a MAC it lacked, and its PTR name. Returns what was found, and where DNS disagrees."""
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (int(sid),))
        if not s:
            raise IpamError("That subnet doesn't exist.")
        netobj = ipaddress.ip_network(s["cidr"], strict=False)
        if netobj.version != 4:
            raise IpamError("Only IPv4 subnets can be scanned.")
        if netobj.prefixlen < self.SCAN_MIN_PREFIX:
            raise IpamError(f"Subnets up to a /{self.SCAN_MIN_PREFIX} can be scanned - this one is too big. Split it, or scan its parts.")
        d = self.db.one("SELECT * FROM devices WHERE id=? AND state='adopted'", (s["device_id"],)) if s["device_id"] else None
        if not d:
            raise IpamError("This subnet wasn't found on a managed router, so there's no router to scan it from.")
        if not d["online"]:
            raise IpamError(f"{d['name']} is offline, so it can't scan right now.")
        with self.lock:
            busy = self.__dict__.setdefault("scanning", set())
            if sid in busy:
                raise IpamError("This subnet is being scanned already.")
            busy.add(sid)
        try:
            hosts = netobj.num_addresses - (2 if netobj.prefixlen <= 30 else 0)
            secs = max(8, min(30, hosts // 25))
            try:
                found = self.client_for(d).ip_scan(str(netobj), secs)
            except Exception as e:   # RouterError and friends: say what the router said
                raise IpamError(f"{d['name']} couldn't scan: {e}"[:300]) from None
            now, by = self._now(), f"scan from {d['name']}"
            out = {"found": 0, "added": 0, "named": 0, "seconds": secs, "router": d["name"], "dns_differs": []}
            for h in found:
                try:
                    addr = ipaddress.ip_address(h["address"])
                except ValueError:
                    continue
                if addr not in netobj or addr in (netobj.network_address, netobj.broadcast_address) or addr in self.reserved:
                    continue
                ip, mac, ptr = str(addr), h.get("mac") or None, (h.get("dns") or "").rstrip(".") or None
                out["found"] += 1
                row = self.db.one("SELECT * FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
                if not row:
                    self._hist_live(sid, ip, None, by, now, mac, "used", None)
                    self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, mac, ptr, source, last_seen, created_at, updated_at) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?)", (sid, ip, _ipint(ip), "used", mac, ptr, "scan", now, now, now))
                    out["added"] += 1
                    out["named"] += 1 if ptr else 0
                    continue
                self._hist_live(sid, ip, row, by, now, mac, row["status"], None)
                newptr = ptr if ptr and (row["source"] != "manual" or not row["ptr"]) else row["ptr"]
                if newptr != row["ptr"]:
                    out["named"] += 1
                self.db.run("UPDATE ipam_addresses SET last_seen=?, mac=COALESCE(mac, ?), ptr=? WHERE id=?", (now, mac, newptr, row["id"]))
                if row["dns_name"] and ptr and row["dns_name"].rstrip(".").lower() != ptr.lower():
                    out["dns_differs"].append({"ip": ip, "dns_name": row["dns_name"], "ptr": ptr})
            self.db.run("UPDATE ipam_subnets SET scan_at=? WHERE id=?", (now, sid))
            return out
        finally:
            with self.lock:
                self.scanning.discard(sid)

    # --- which switch port each address is on --------------------------------------------------------------------
    def _sync_ports(self, org_id, results, now):
        """From every router's bridge host table (MAC -> port), pick the port each MAC is really plugged into: a MAC
        is seen on every bridge between it and the router, so prefer a port with no switch / AP / router neighbour on
        it (not an uplink), then the port with the fewest MACs (an access port, not a trunk). Records the port on every
        address with that MAC, and a 'moved' history entry when it changes. Returns how many addresses have a port."""
        seen, load, uplink, names = {}, {}, set(), {}
        for did, topo in results:
            if not topo:
                continue
            for nb in topo.get("neighbors") or []:   # something LLDP / MNDP / CDP-speaking on a port = an uplink
                for p in str(nb.get("interface") or "").split(","):
                    if p.strip():
                        uplink.add((did, p.strip()))
            for h in topo.get("hosts") or []:
                if str(h.get("local")).lower() == "true":
                    continue   # the bridge's own MACs
                m, port = _mac(h.get("mac-address")), (h.get("on-interface") or h.get("interface") or "").strip()
                if len(m) != 12 or not port or port == h.get("bridge"):
                    continue
                try:
                    vid = int(h["vid"]) if h.get("vid") not in (None, "") else None
                except (TypeError, ValueError):
                    vid = None
                seen.setdefault(m, []).append((did, port, vid))
                load[(did, port)] = load.get((did, port), 0) + 1
        if not seen:
            return 0
        best = {m: min(c, key=lambda x: ((x[0], x[1]) in uplink, load[(x[0], x[1])])) for m, c in seen.items()}
        for d in self.db.q("SELECT id, name FROM devices WHERE org_id=?", (org_id,)):
            names[d["id"]] = d["name"]
        n = 0
        rows = self.db.q("""SELECT a.id, a.subnet_id, a.ip, a.mac, a.port, a.port_device_id FROM ipam_addresses a
                            JOIN ipam_subnets s ON s.id=a.subnet_id WHERE s.org_id=? AND a.mac IS NOT NULL AND a.mac!=''""", (org_id,))
        for a in rows:
            b = best.get(_mac(a["mac"]))
            if not b:
                continue
            did, port, vid = b
            if a["port"] and (a["port"], a["port_device_id"]) != (port, did):
                where = lambda dv, p: f"{names.get(dv, 'router')} {p}"
                self._hist(a["subnet_id"], a["ip"], "moved", "router bridge tables",
                           {"port": [where(a["port_device_id"], a["port"]), where(did, port)]}, now, auto=True)
            self.db.run("UPDATE ipam_addresses SET port=?, port_device_id=?, port_vid=?, port_at=? WHERE id=?", (port, did, vid, now, a["id"]))
            n += 1
        return n

    def sync(self, org_id, user="sync", scan=False):
        org_id = int(org_id)
        with self.lock:
            if org_id in self.syncing:
                raise IpamError("A sync is already running for this client.")
            self.syncing.add(org_id)
        try:
            summary = {"routers": 0, "offline": 0, "subnets_added": 0, "subnets_seen": 0,
                       "addresses_added": 0, "addresses_updated": 0, "unifi": 0}
            now = self._now()
            devices = self.db.q("SELECT * FROM devices WHERE org_id=? AND state='adopted'", (org_id,))
            # 1) subnets from each router's cached networks (fast, DB-only) -> per-device {cidr: (id, netobj)}
            per_device = {}
            for d in devices:
                summary["routers"] += 1
                per_device[d["id"]] = (d, self._sync_subnets(org_id, d, now, summary))
            # 2) read each ONLINE router's live tables IN PARALLEL - the slow part (many RouterOS calls over the tunnel);
            #    done sequentially this timed out on big clients (30+ routers) past the reverse proxy's limit.
            online = [d for d in devices if d.get("online")]
            summary["offline"] = len(devices) - len(online)

            def read(d):
                try:
                    return d["id"], self.client_for(d).topology()
                except Exception:
                    return d["id"], None
            results = []
            if online:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(read, online))
            # 3) overlay live usage (DB writes are serialized by the shared connection lock)
            for did, topo in results:
                if topo is None:
                    summary["offline"] += 1
                    continue
                d, sub_by_net = per_device[did]
                self._sync_addresses(d, topo, sub_by_net, now, summary)
                self._sync_dhcp(d, topo, sub_by_net, now)
            # 3b) which switch port each MAC is on, from every router's bridge host table at once
            summary["ports"] = self._sync_ports(org_id, results, now)
            # 4) overlay the client's UniFi / UISP devices as addresses (and infer a /24 for a client with no MikroTik)
            self._sync_unifi(org_id, now, summary)
            # 5) auto-populate the infrastructure inventory (managed MikroTiks + UniFi APs/switches/gateways) and locations
            self._sync_devices(org_id, now, summary)
            # 6) background syncs also scan the subnets set to Scan, from their own routers (it takes a while: never in a
            #    sync someone is waiting on)
            if scan:
                summary["scanned"] = 0
                for s in self.db.q("SELECT id FROM ipam_subnets WHERE org_id=? AND scan=1 AND device_id IS NOT NULL", (org_id,)):
                    try:
                        self.scan(s["id"], "scheduled scan")
                        summary["scanned"] += 1
                    except Exception:
                        pass   # an offline router or a refused scan never stops the rest
            return summary
        finally:
            with self.lock:
                self.syncing.discard(org_id)

    def sync_all(self, user="sync"):
        """Sync every client with routers, one after another, in the background (the estate can be many routers).
        Returns immediately; poll sync_status() for progress."""
        orgs = [o["id"] for o in self.syncable_orgs()]
        if not orgs:
            raise IpamError("No clients with routers to sync.")
        with self.lock:
            if self.sync_all_state.get("running"):
                raise IpamError("A full sync is already running.")
            self.sync_all_state = {"running": True, "total": len(orgs), "done": 0,
                                   "summary": {"clients": 0, "routers": 0, "subnets_added": 0, "addresses_added": 0, "unifi": 0},
                                   "at": self._now()}

        def run():
            agg = self.sync_all_state["summary"]
            for oid in orgs:
                try:
                    r = self.sync(oid, user, scan=True)
                    agg["clients"] += 1
                    for k in ("routers", "subnets_added", "addresses_added", "unifi"):
                        agg[k] = agg.get(k, 0) + (r.get(k) or 0)
                except Exception:
                    pass   # one client's routers failing never stops the rest
                self.sync_all_state["done"] += 1
            self.sync_all_state["running"] = False
            self.sync_all_state["at"] = self._now()
        threading.Thread(target=run, daemon=True).start()
        return {"started": True, "clients": len(orgs)}

    def sync_status(self):
        st = self.sync_all_state
        return {"running": bool(st.get("running")), "total": st.get("total", 0), "done": st.get("done", 0), "summary": st.get("summary", {}),
                "auto_minutes": self.auto_minutes(), "last_auto": float(self.db.setting("ipam_auto_last", "0") or 0)}

    # --- background sync: keeps usage, history and the IPAM alerts current without anyone pressing Sync ----------
    def auto_minutes(self):
        try:
            return max(0, int(self.db.setting("ipam_auto_sync", str(AUTO_SYNC_DEFAULT)) or 0))
        except ValueError:
            return AUTO_SYNC_DEFAULT

    def set_auto_minutes(self, minutes):
        m = int(minutes or 0)
        if m and not 15 <= m <= 1440:
            raise IpamError("Sync every 15 to 1440 minutes, or 0 to turn it off.")
        self.db.set_setting("ipam_auto_sync", str(m))
        return m

    def auto_loop(self):
        time.sleep(300)   # let the poller see every router first
        while True:
            try:
                m = self.auto_minutes()
                last = float(self.db.setting("ipam_auto_last", "0") or 0)
                if m and self._now() - last >= m * 60 and not self.sync_all_state.get("running") and self.syncable_orgs():
                    self.db.set_setting("ipam_auto_last", str(self._now()))
                    self.sync_all("auto-sync")
                if time.strftime("%H") == "03":
                    self.prune_history()
            except Exception:  # noqa: BLE001 - one bad pass never stops the loop
                import traceback
                traceback.print_exc()
            time.sleep(60)

    def start(self):
        threading.Thread(target=self.auto_loop, daemon=True, name="ipam-sync").start()

    # --- alerts (alerts.py asks every minute): subnets / DHCP pools filling up, new devices on watched subnets ------
    WATCH_HOURS = 1   # a "new device" alert clears this long after the last new device turned up

    def conditions(self, kinds):
        """{key: (kind, device_id, org_id, title, detail)} - the IPAM problems present now (see alerts.KINDS)."""
        out, now = {}, self._now()
        names = {r["id"]: r["name"] for r in self.db.q("SELECT id, name FROM orgs")}
        where = lambda r: f"{r['cidr']}" + (f" ({r['name']})" if r["name"] else "") + (f" at {names[r['org_id']]}" if r["org_id"] in names else "")
        if kinds.get("ipam_full", {}).get("on"):
            pool_pct = kinds["ipam_full"].get("percent") or 90
            for r in self.db.q("SELECT s.*, (SELECT COUNT(*) FROM ipam_addresses a WHERE a.subnet_id=s.id) AS used FROM ipam_subnets s"):
                try:
                    usable = self._usable(ipaddress.ip_network(r["cidr"], strict=False))
                except ValueError:
                    continue
                # a /29 or smaller (links, small transit nets) is "full" by design - only when someone set a threshold
                if r["mark_full"] or usable <= 0 or (usable < 14 and r["threshold"] is None):
                    continue
                thr = r["threshold"] if r["threshold"] is not None else 80
                pct = round(100 * r["used"] / usable)
                if pct >= thr:
                    out[f"ipamfull:{r['id']}"] = ("ipam_full", r["device_id"], r["org_id"], f"Subnet {where(r)} is {pct}% full",
                        f"{r['used']} of {usable} addresses are in use (alert at {thr}%, set on the subnet in IPAM). "
                        "Free up addresses, shorten DHCP leases or plan a bigger subnet.")
                if (r["dhcp_size"] or 0) >= DHCP_MIN_POOL:
                    dp = round(100 * (r["dhcp_used"] or 0) / r["dhcp_size"])
                    if dp >= pool_pct:
                        out[f"ipamdhcp:{r['id']}"] = ("ipam_full", r["device_id"], r["org_id"], f"DHCP pool in {where(r)} is {dp}% full",
                            f"{r['dhcp_used'] or 0} of {r['dhcp_size']} addresses in the pool ({r['dhcp_pools'] or 'DHCP'}) are leased "
                            f"(alert at {pool_pct}%). When it's full, new devices get no address.")
        if kinds.get("ipam_new", {}).get("on"):
            rows = self.db.q("""SELECT h.subnet_id, h.ip, h.kind, h.at, h.by, h.changes, s.cidr, s.name, s.org_id, s.device_id
                FROM ipam_history h JOIN ipam_subnets s ON s.id=h.subnet_id
                WHERE s.watch=1 AND h.auto=1 AND h.kind IN ('new','mac') AND h.at > ? ORDER BY h.at""", (now - self.WATCH_HOURS * 3600,))
            per = {}
            for r in rows:
                per.setdefault(r["subnet_id"], []).append(r)
            for sid, evs in per.items():
                r0 = evs[0]
                lines = []
                for e in evs[:40]:
                    try:
                        ch = json.loads(e["changes"] or "{}") or {}
                    except ValueError:
                        ch = {}
                    if e["kind"] == "mac":
                        lines.append(f"- {e['ip']} now answers from MAC {(ch.get('mac') or [None, '?'])[1]} (was {(ch.get('mac') or ['?'])[0]}) - "
                                     "a replaced device, or two devices using the same address")
                    else:
                        what = ", ".join(str(v[1]) for k, v in ch.items() if k in ("hostname", "mac") and v[1])
                        lines.append(f"- {e['ip']} is new" + (f" ({what})" if what else "") + f", seen by {e['by']}")
                more = f"\n...and {len(evs) - 40} more" if len(evs) > 40 else ""
                n_new = sum(1 for e in evs if e["kind"] == "new")
                n_mac = len(evs) - n_new
                title = ", ".join(x for x in (f"{n_new} new device{'s' if n_new != 1 else ''}" if n_new else "",
                                              f"{n_mac} address{'es' if n_mac != 1 else ''} with a different MAC" if n_mac else "") if x)
                out[f"ipamnew:{sid}"] = ("ipam_new", r0["device_id"], r0["org_id"], f"{title} on {where(r0)}",
                    "\n".join(lines) + more + f"\n\nThis subnet is set to Watch in IPAM. The alert clears {self.WATCH_HOURS} hour"
                    f"{'s' if self.WATCH_HOURS != 1 else ''} after the last change.")
        return out

    def _upsert_subnet(self, org_id, netobj, d, iface, gw, name, now, summary, out):
        """Create or refresh one discovered subnet; record it in `out` ({cidr: (id, netobj)}). Returns the subnet id."""
        cidr = str(netobj)
        if cidr in out:
            return out[cidr][0]
        row = self.db.one("SELECT * FROM ipam_subnets WHERE cidr=? AND COALESCE(org_id,0)=?", (cidr, org_id or 0))
        if not row:
            sid = self.db.run("INSERT INTO ipam_subnets (cidr, family, org_id, device_id, interface, name, gateway, source, "
                              "first_seen, last_seen, created_at, updated_at) VALUES (?,?,?,?,?,?,?,'discovered',?,?,?,?)",
                              (cidr, 4, org_id, d["id"], iface, name, gw, now, now, now, now))
            summary["subnets_added"] += 1
        else:
            sid = row["id"]
            summary["subnets_seen"] += 1
            if row["source"] == "discovered":
                keep_name = row["name"] if (row["name"] and row["name"] != (row["interface"] or "")) else (name or row["name"])
                self.db.run("UPDATE ipam_subnets SET device_id=?, interface=?, name=?, gateway=?, last_seen=?, updated_at=? WHERE id=?",
                            (d["id"], iface, keep_name, gw or row["gateway"], now, now, sid))
            else:   # manual subnet: only touch presence, never its CIDR/name/notes
                self.db.run("UPDATE ipam_subnets SET device_id=COALESCE(device_id,?), last_seen=? WHERE id=?", (d["id"], now, sid))
        out[cidr] = (sid, netobj)
        return sid

    def _sync_subnets(self, org_id, d, now, summary):
        """Upsert the device's cached LAN networks (devices.networks) as discovered subnets. Returns {cidr: (id, netobj)}."""
        out = {}
        try:
            nets = json.loads(d.get("networks") or "[]")
        except (ValueError, TypeError):
            nets = []
        for n in nets:
            cidr = n.get("network") or ""
            if "/" not in cidr:
                continue
            try:
                netobj = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if netobj.version != 4 or self._reserved(netobj):
                continue
            gw = (n.get("address") or "").split("/")[0] or None
            self._upsert_subnet(org_id, netobj, d, n.get("interface"), gw, n.get("name") or n.get("interface") or "", now, summary, out)
        return out

    def _sync_addresses(self, d, topo, sub_by_net, now, summary):
        """Overlay live usage (router addresses, DHCP leases, ARP, neighbours) onto the matching subnets' addresses."""
        # auto-tag the device's discovered subnets with their VLAN. A subnet's stored interface is the VLAN interface's
        # NAME (e.g. "vlan20-guest"), which matches /interface/vlan's "name" - not its "interface" (the parent bridge).
        vlan_by_iface = {v.get("name"): v for v in topo.get("vlans") or [] if v.get("name")}
        # Capture EVERY VLAN the router reports (/interface/vlan) as its own inventory entry, even one with no
        # discovered subnet yet - so the VLANs tab mirrors the routers, not just VLANs whose subnet interface matched.
        for v in topo.get("vlans") or []:
            if v.get("vlan-id"):
                self._vlan_for(d.get("org_id"), v.get("vlan-id"), v.get("name"), now)
        # L2 VLANs defined only via bridge VLAN filtering (no L3 vlan interface). vlan-ids can be a list/range "30,40,100-104".
        for bv in topo.get("bridge_vlans") or []:
            if str(bv.get("dynamic")).lower() == "true":
                continue   # dynamic entries mirror learned tags, not configured VLANs
            for vid in _expand_vlan_ids(bv.get("vlan-ids")):
                if vid > 1:   # skip the default VLAN 1
                    self._vlan_for(d.get("org_id"), vid, bv.get("comment"), now)
        if vlan_by_iface:
            for sub in self.db.q("SELECT id, interface FROM ipam_subnets WHERE device_id=?", (d["id"],)):
                v = vlan_by_iface.get(sub["interface"])
                if v and v.get("vlan-id"):
                    vid = self._vlan_for(d.get("org_id"), v.get("vlan-id"), v.get("name"), now)
                    if vid:
                        self.db.run("UPDATE ipam_subnets SET vlan_id=COALESCE(vlan_id, ?) WHERE id=?", (vid, sub["id"]))
        # discover any extra PRIVATE LAN subnets straight off the router's live interface addresses (fallback / additions)
        for a in topo.get("addresses") or []:
            addr = a.get("address") or ""
            if "/" not in addr:
                continue
            try:
                netobj = ipaddress.ip_network(addr, strict=False)
            except ValueError:
                continue
            if netobj.version != 4 or netobj.prefixlen >= 31 or not netobj.is_private or self._reserved(netobj):
                continue
            if str(netobj) not in sub_by_net:
                self._upsert_subnet(d["org_id"], netobj, d, a.get("interface"), addr.split("/")[0],
                                    a.get("comment") or a.get("interface") or "", now, summary, sub_by_net)

        best = {}   # ip -> (priority, status, mac, hostname)   higher priority wins

        def note(ip, prio, status, mac=None, host=None):
            ip = (ip or "").split("/")[0].split("%")[0]
            if not ip:
                return
            cur = best.get(ip)
            if not cur or prio > cur[0]:
                best[ip] = (prio, status, mac or (cur[2] if cur else None), host or (cur[3] if cur else None))

        for a in topo.get("addresses") or []:        # the router's own interface addresses -> gateway
            note(a.get("address"), 4, "gateway")
        for l in topo.get("leases") or []:            # active DHCP leases
            if str(l.get("status") or "").lower() in ("bound", "waiting", "offered") or l.get("address"):
                note(l.get("address"), 3, "dhcp", l.get("mac"), l.get("host"))
        for a in topo.get("arp") or []:               # ARP: a host that answered
            if str(a.get("complete")).lower() == "true" or a.get("mac-address"):
                note(a.get("address"), 2, "used", a.get("mac-address"))
        for nb in topo.get("neighbors") or []:        # discovered neighbour devices
            note(nb.get("address") or nb.get("address4"), 1, "used", nb.get("mac-address"), nb.get("identity"))

        for ip, (_prio, status, mac, host) in best.items():
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or addr in self.reserved:
                continue
            match = next(((sid, no) for (sid, no) in sub_by_net.values() if addr in no), None)
            if not match:
                continue
            sid = match[0]
            row = self.db.one("SELECT * FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
            if status != "gateway":   # the router's own addresses aren't news
                self._hist_live(sid, ip, row, f"router {d.get('name') or d['id']}", now, mac, status, host)
            if not row:
                self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, source, last_seen, created_at, updated_at) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (sid, ip, _ipint(ip), status, host, mac, self._src_of(status), now, now, now))
                summary["addresses_added"] += 1
            elif row["source"] != "manual":   # never overwrite a manual record's status/fields
                self.db.run("UPDATE ipam_addresses SET status=?, mac=COALESCE(?, mac), hostname=COALESCE(?, hostname), "
                            "source=?, last_seen=?, updated_at=? WHERE id=?",
                            (status, mac, host, self._src_of(status), now, now, row["id"]))
                summary["addresses_updated"] += 1
            else:
                self.db.run("UPDATE ipam_addresses SET mac=COALESCE(mac,?), last_seen=? WHERE id=?", (mac, now, row["id"]))

    @staticmethod
    def _src_of(status):
        return {"gateway": "address", "dhcp": "lease", "used": "arp"}.get(status, "arp")

    # --- DHCP pool utilisation: how full each DHCP pool is (not the whole subnet) --------------------------------
    @staticmethod
    def _parse_ranges(s):
        """A MikroTik pool 'ranges' string -> [(start_int, end_int)]. Handles 'a-b', single IPs and comma/semicolon lists."""
        out = []
        for part in str(s or "").replace(";", ",").split(","):
            part = part.strip()
            if not part:
                continue
            a, _, b = part.partition("-")
            b = b or a
            try:
                lo, hi = int(ipaddress.ip_address(a.strip())), int(ipaddress.ip_address(b.strip()))
            except ValueError:
                continue
            if lo <= hi:
                out.append((lo, hi))
        return out

    def _dhcp_pool_stats(self, topo):
        """Per enabled DHCP server: the effective pool capacity and how many addresses are in use. The capacity follows
        the pool's next-pool chain (so overflow pools count) and only ever starts from a pool a DHCP server actually uses,
        so orphan pools in /ip/pool are ignored. 'Used' is bound dynamic leases plus in-pool static reservations."""
        pools = {p.get("name"): p for p in topo.get("pools") or [] if p.get("name")}

        def chain(name, seen):
            if not name or name in seen or name not in pools:
                return [], []
            seen.add(name)
            p = pools[name]
            rngs, names = self._parse_ranges(p.get("ranges")), [name]
            nxt = (p.get("next-pool") or "").strip()
            if nxt and nxt.lower() not in ("none", "static-only", ""):
                r2, n2 = chain(nxt, seen)
                rngs += r2
                names += n2
            return rngs, names
        used_ips = set()
        for l in topo.get("leases") or []:
            if l.get("disabled"):
                continue
            if str(l.get("status") or "").lower() == "bound" or not l.get("dynamic"):   # active lease or a static reservation
                try:
                    used_ips.add(int(ipaddress.ip_address((l.get("address") or "").split("/")[0])))
                except ValueError:
                    pass
        out = {}
        for srv in topo.get("dhcp_servers") or []:
            if str(srv.get("disabled")).lower() == "true":
                continue
            ranges, names = chain((srv.get("address-pool") or "").strip(), set())
            if not ranges:
                continue
            size = sum(hi - lo + 1 for lo, hi in ranges)
            used = sum(1 for x in used_ips if any(lo <= x <= hi for lo, hi in ranges))
            out[srv.get("name") or ""] = {"ranges": ranges, "size": size, "used": min(used, size), "pools": names}
        return out

    def _sync_dhcp(self, d, topo, sub_by_net, now):
        """Store each of this router's subnets' DHCP pool capacity / usage (cleared first, so a removed server/pool clears)."""
        self.db.run("UPDATE ipam_subnets SET dhcp_size=NULL, dhcp_used=NULL, dhcp_pools=NULL, dhcp_ranges=NULL WHERE device_id=?", (d["id"],))
        per_subnet = {}   # subnet_id -> {size, used, pools, ranges}  (a subnet may host more than one DHCP server)
        for srv in self._dhcp_pool_stats(topo).values():
            first = srv["ranges"][0][0]
            match = next(((sid, no) for (sid, no) in sub_by_net.values() if ipaddress.ip_address(first) in no), None)
            if not match:
                continue
            agg = per_subnet.setdefault(match[0], {"size": 0, "used": 0, "pools": [], "ranges": []})
            agg["size"] += srv["size"]
            agg["used"] += srv["used"]
            agg["pools"] += srv["pools"]
            agg["ranges"] += [[str(ipaddress.ip_address(lo)), str(ipaddress.ip_address(hi))] for lo, hi in srv["ranges"]]
        for sid, agg in per_subnet.items():
            self.db.run("UPDATE ipam_subnets SET dhcp_size=?, dhcp_used=?, dhcp_pools=?, dhcp_ranges=?, updated_at=? WHERE id=?",
                        (agg["size"], agg["used"], ",".join(dict.fromkeys(agg["pools"])), json.dumps(agg["ranges"]) if agg["ranges"] else None, now, sid))

    # --- ingest from a network collector (collectors.py: an on-site agent scans the LAN and reports) --------------
    def ingest(self, org_id, payload, user="collector"):
        """Fold a collector's sweep (subnets + live hosts) into IPAM under its client. Mirrors the router-sync
        reconciliation: match subnets by (org,cidr) and addresses by (subnet,ip); NEVER clobber a manual record, and
        rank collector data BELOW router/UniFi-derived rows (only update rows we own, else just enrich mac/hostname)."""
        org_id = int(org_id)
        now = self._now()
        summary = {"subnets_added": 0, "subnets_seen": 0, "addresses_added": 0, "addresses_updated": 0, "hosts": 0}
        out = {}   # cidr -> (sid, netobj)
        hosts = payload.get("hosts") or []

        nets = []
        for c in payload.get("subnets") or []:
            try:
                n = ipaddress.ip_network(str(c).strip(), strict=False)
            except ValueError:
                continue
            if n.version == 4 and not self._reserved(n):
                nets.append(n)
        # infer a /24 for any reported host not inside a reported subnet, so its address still has a home
        for h in hosts:
            ip = (h.get("ip") or "").split("/")[0].split("%")[0]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or addr in self.reserved or any(addr in n for n in nets):
                continue
            guess = ipaddress.ip_network(f"{ip}/24", strict=False)
            if not self._reserved(guess) and guess not in nets:
                nets.append(guess)
        for n in nets:
            self._ingest_subnet(org_id, n, now, summary, out)

        for h in hosts:
            ip = (h.get("ip") or "").split("/")[0].split("%")[0]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or addr in self.reserved:
                continue
            match = next(((sid, no) for (sid, no) in out.values() if addr in no), None)
            if not match:
                continue
            sid = match[0]
            mac = (h.get("mac") or "").strip() or None
            host = (h.get("hostname") or "").strip() or None
            summary["hosts"] += 1
            row = self.db.one("SELECT * FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
            self._hist_live(sid, ip, row, "collector", now, mac, "used", host)
            if not row:
                self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, source, last_seen, created_at, updated_at) "
                            "VALUES (?,?,?,?,?,?,'collector',?,?,?)", (sid, ip, _ipint(ip), "used", host, mac, now, now, now))
                summary["addresses_added"] += 1
            elif row["source"] in ("collector", None, ""):   # a row we own: refresh it (keep a gateway/dhcp status if set)
                self.db.run("UPDATE ipam_addresses SET status=CASE WHEN status IN ('gateway','dhcp') THEN status ELSE 'used' END, "
                            "mac=COALESCE(?, mac), hostname=COALESCE(?, hostname), source='collector', last_seen=?, updated_at=? WHERE id=?",
                            (mac, host, now, now, row["id"]))
                summary["addresses_updated"] += 1
            else:   # manual / router / unifi own this row - never touch its fields; only fill a blank mac + note presence
                self.db.run("UPDATE ipam_addresses SET mac=COALESCE(mac,?), last_seen=? WHERE id=?", (mac, now, row["id"]))

        # VLANs the agent read over SNMP (dot1q) - fold into the VLAN inventory (never clobbers a name already set)
        for v in payload.get("vlans") or []:
            try:
                num = int(v.get("number"))
            except (TypeError, ValueError):
                continue
            if num > 1:
                self._vlan_for(org_id, num, (v.get("name") or "").strip() or None, now)
                summary["vlans"] = summary.get("vlans", 0) + 1
        # SNMP-identified devices -> IPAM's infrastructure inventory (never clobbers a manual rename)
        for dv in payload.get("devices") or []:
            self._ingest_device(org_id, dv, now, summary)
        return summary

    def _collector_addr(self, sid, ip, status, mac, host, now, summary, notes=None):
        """Add / refresh one address a collector learned (sweep, DHCP lease or reservation). Same rules as ingest():
        never touch a manual / router / UniFi row beyond filling a blank MAC."""
        mac = (mac or "").strip().upper() or None
        host = (host or "").strip() or None
        row = self.db.one("SELECT * FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
        self._hist_live(sid, ip, row, "collector", now, mac, status, host)
        if not row:
            self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, notes, source, last_seen, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,'collector',?,?,?)", (sid, ip, _ipint(ip), status, host, mac, notes, now, now, now))
            summary["addresses_added"] = summary.get("addresses_added", 0) + 1
        elif row["source"] in ("collector", None, ""):
            self.db.run("UPDATE ipam_addresses SET status=CASE WHEN status='gateway' THEN status ELSE ? END, mac=COALESCE(?, mac), "
                        "hostname=COALESCE(?, hostname), notes=COALESCE(?, notes), source='collector', last_seen=?, updated_at=? WHERE id=?",
                        (status, mac, host, notes, now, now, row["id"]))
            summary["addresses_updated"] = summary.get("addresses_updated", 0) + 1
        else:
            self.db.run("UPDATE ipam_addresses SET mac=COALESCE(mac,?), last_seen=? WHERE id=?", (mac, now, row["id"]))

    def ingest_dhcp(self, org_id, dhcp):
        """Microsoft DHCP from a collector: each scope becomes (or refreshes) its subnet with the pool's range and use;
        reservations become reserved addresses, active leases DHCP addresses. A subnet whose DHCP a MikroTik serves
        (router sync filled its pool) keeps the router's figures."""
        org_id, now = int(org_id), self._now()
        summary, out = {"subnets_added": 0, "subnets_seen": 0, "scopes": 0}, {}
        for srv in (dhcp.get("servers") or [])[:10]:
            sname = str(srv.get("name") or "DHCP server")[:120]
            for sc in (srv.get("scopes") or [])[:500]:
                try:
                    n = ipaddress.ip_network(f"{sc.get('scope_id')}/{sc.get('mask')}", strict=False)
                    lo, hi = ipaddress.ip_address(str(sc.get("start"))), ipaddress.ip_address(str(sc.get("end")))
                except ValueError:
                    continue
                if n.version != 4 or self._reserved(n) or lo not in n or hi not in n or hi < lo:
                    continue
                summary["scopes"] += 1
                sid = self._ingest_subnet(org_id, n, now, summary, out)
                row = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (sid,))
                ups, args = [], []
                if not row.get("name") and sc.get("name"):
                    ups.append("name=?"); args.append(str(sc["name"])[:120])
                gw = str(sc.get("gateway") or "")
                if not row.get("gateway") and gw:
                    try:
                        if ipaddress.ip_address(gw) in n:
                            ups.append("gateway=?"); args.append(gw)
                    except ValueError:
                        pass
                ours = not row.get("dhcp_size") or str(row.get("dhcp_pools") or "").startswith("MS DHCP")
                if ours and (sc.get("state") or "").lower() != "inactive":
                    size = int(hi) - int(lo) + 1
                    used = sc.get("in_use") if isinstance(sc.get("in_use"), int) else None
                    ups += ["dhcp_size=?", "dhcp_used=?", "dhcp_ranges=?", "dhcp_pools=?"]
                    args += [size, used, json.dumps([[str(lo), str(hi)]]), f"MS DHCP {sname}: {sc.get('name') or n}"[:200]]
                if ups:
                    self.db.run(f"UPDATE ipam_subnets SET {', '.join(ups)}, updated_at=? WHERE id=?", (*args, now, sid))
                for r in (sc.get("reservations") or [])[:2000]:
                    try:
                        a = ipaddress.ip_address(str(r.get("ip")))
                    except ValueError:
                        continue
                    if a in n:
                        note = f"DHCP reservation on {sname}" + (f": {r['description']}" if r.get("description") else "")
                        self._collector_addr(sid, str(a), "reserved", r.get("mac"), r.get("name"), now, summary, note[:300])
                for le in (sc.get("leases") or [])[:5000]:
                    try:
                        a = ipaddress.ip_address(str(le.get("ip")))
                    except ValueError:
                        continue
                    state = str(le.get("state") or "")
                    if a not in n or not state.lower().startswith("active") or "reservation" in state.lower():
                        continue
                    self._collector_addr(sid, str(a), "dhcp", le.get("mac"), le.get("hostname"), now, summary)
        return summary

    def ingest_ad(self, org_id, ad):
        """Active Directory sites' subnets from a collector -> IPAM subnets (named after their site when unnamed)."""
        org_id, now = int(org_id), self._now()
        summary, out = {"subnets_added": 0, "subnets_seen": 0}, {}
        for site in (ad.get("sites") or [])[:200]:
            for sub in (site.get("subnets") or [])[:500]:
                try:
                    n = ipaddress.ip_network(str(sub.get("cidr")), strict=False)
                except ValueError:
                    continue
                if n.version != 4 or n.prefixlen < 8 or self._reserved(n):
                    continue
                sid = self._ingest_subnet(org_id, n, now, summary, out)
                label = str(site.get("name") or "")[:80] + (f" - {sub['location']}" if sub.get("location") else "")
                self.db.run("UPDATE ipam_subnets SET name=? WHERE id=? AND COALESCE(name,'')=''", (("AD site " + label)[:120], sid))
        return summary

    def _ingest_device(self, org_id, dv, now, summary):
        """Upsert an SNMP-discovered endpoint into ipam_devices, matched by (org, management_ip). source_auto=1."""
        ip = (dv.get("ip") or "").split("/")[0].strip()
        if not ip:
            return
        name = (dv.get("name") or "").strip() or ip
        descr = (dv.get("descr") or "").strip() or None
        tid = self._type_id(self._snmp_type(descr, dv.get("type")))
        row = self.db.one("SELECT id FROM ipam_devices WHERE COALESCE(org_id,0)=? AND management_ip=?", (org_id or 0, ip))
        if row:
            self.db.run("UPDATE ipam_devices SET type_id=COALESCE(type_id,?), description=COALESCE(description,?), updated_at=? WHERE id=?",
                        (tid, descr, now, row["id"]))
            did = row["id"]
        else:
            did = self.db.run("INSERT INTO ipam_devices (name, type_id, org_id, management_ip, description, source_auto, created_by, created_at, updated_at) "
                              "VALUES (?,?,?,?,?,1,'collector',?,?)", (name, tid, org_id, ip, descr, now, now))
            summary["devices_added"] = summary.get("devices_added", 0) + 1
        self.db.run("UPDATE ipam_addresses SET ipam_device_id=? WHERE ipam_device_id IS NULL AND ip=? AND subnet_id IN "
                    "(SELECT id FROM ipam_subnets WHERE COALESCE(org_id,0)=?)", (did, ip, org_id or 0))

    @staticmethod
    def _snmp_type(descr, hint=None):
        """Best-guess IPAM device type from an SNMP sysDescr / hint. Returns a seeded ipam_device_types name."""
        t = " " + (str(hint or "") + " " + str(descr or "")).lower() + " "
        if any(w in t for w in ("firewall", "fortigate", "fortios", "palo alto", "sonicwall", "pfsense")):
            return "Firewall"
        if "access point" in t or " ap " in t or "wireless" in t or "wi-fi" in t or "aironet" in t:
            return "Access point"
        if "switch" in t or "catalyst" in t or "procurve" in t or "aruba" in t:
            return "Switch"
        if any(w in t for w in ("router", "gateway", "mikrotik", "routeros", "edgerouter")):
            return "Router"
        return "Server"   # a sane default for anything else that answers SNMP

    def _ingest_subnet(self, org_id, netobj, now, summary, out):
        """Create or refresh one collector-reported subnet (no managed device behind it). Records it in `out`."""
        cidr = str(netobj)
        if cidr in out:
            return out[cidr][0]
        row = self.db.one("SELECT * FROM ipam_subnets WHERE cidr=? AND COALESCE(org_id,0)=?", (cidr, org_id or 0))
        if not row:
            sid = self.db.run("INSERT INTO ipam_subnets (cidr, family, org_id, name, source, first_seen, last_seen, created_at, updated_at) "
                              "VALUES (?,?,?,?,'collector',?,?,?,?)", (cidr, 4, org_id, "", now, now, now, now))
            summary["subnets_added"] += 1
        else:
            sid = row["id"]
            summary["subnets_seen"] += 1
            self.db.run("UPDATE ipam_subnets SET last_seen=?, updated_at=? WHERE id=?", (now, now, sid))
        out[cidr] = (sid, netobj)
        return sid

    _KIND_TYPE = {"router": "Router", "switch": "Switch", "ap": "Access point"}

    @staticmethod
    def _unifi_type(model, is_console, kind=None):
        """IPAM device type for a UniFi / UISP / EnGenius device: what the platform says it is, else a guess from its model code."""
        if kind:
            return {"ap": "Access point", "switch": "Switch", "gateway": "Gateway", "camera": "Camera"}.get(kind, "Other")
        m = str(model or "").upper()
        if is_console or any(k in m for k in ("UDM", "UXG", "USG", "UCG", "DREAM", "GATEWAY", "EDGEROUTER", "ER-")):
            return "Gateway"
        if any(k in m for k in ("USW", "US-", "US8", "US16", "US24", "US48", "FLEX", "SWITCH", "ES-")):
            return "Switch"
        if any(k in m for k in ("UAP", "U6", "U7", "NANOHD", "AC-", "ACCESS", "UALR", "UAX", "AP-", "WAVE")):
            return "Access point"
        return "Other"

    def _sync_devices(self, org_id, now, summary):
        """Auto-populate IPAM's INFRASTRUCTURE inventory from discovery: managed MikroTiks and UniFi / UISP
        APs/switches/gateways become ipam_devices; UniFi sites become locations. Client workstations are never added.
        A manual rename is never clobbered (name is set only when a device is first created)."""
        # locations from the client's UniFi / UISP sites
        loc_by_site = {}
        for s in self.db.q("SELECT DISTINCT name FROM net_sites WHERE org_id=? AND name IS NOT NULL AND name!=''", (org_id,)):
            row = self.db.one("SELECT id FROM ipam_locations WHERE name=? AND COALESCE(org_id,0)=?", (s["name"], org_id))
            if row:
                loc_by_site[s["name"]] = row["id"]
            else:
                loc_by_site[s["name"]] = self.db.run(
                    "INSERT INTO ipam_locations (name, org_id, created_by, created_at) VALUES (?,?,?,?)", (s["name"], org_id, "sync", now))
                self._seed_building(loc_by_site[s["name"]], "sync")   # a synced site gets Main Office -> Data Room -> Rack 1 too
                summary["locations_added"] = summary.get("locations_added", 0) + 1

        def link_addr(ip, ipam_device_id):
            if not ip:
                return
            self.db.run("UPDATE ipam_addresses SET ipam_device_id=? WHERE ipam_device_id IS NULL AND ip=? AND subnet_id IN "
                        "(SELECT id FROM ipam_subnets WHERE COALESCE(org_id,0)=?)", (ipam_device_id, ip, org_id))

        # managed MikroTiks -> ipam_devices, linked by device_id and typed by kind
        for d in self.db.q("SELECT id, name, model, board, kind_override, tunnel_ip, wan_ip FROM devices "
                           "WHERE org_id=? AND state='adopted'", (org_id,)):
            mip = (d.get("tunnel_ip") or d.get("wan_ip") or "").split("/")[0] or None
            tid = self._type_id(self._KIND_TYPE.get(_devkind(d.get("model"), d.get("board"), d.get("kind_override")), "Router"))
            row = self.db.one("SELECT id FROM ipam_devices WHERE device_id=?", (d["id"],))
            if row:
                self.db.run("UPDATE ipam_devices SET type_id=COALESCE(type_id,?), management_ip=COALESCE(management_ip,?), updated_at=? WHERE id=?",
                            (tid, mip, now, row["id"]))
                did = row["id"]
            else:
                did = self.db.run("INSERT INTO ipam_devices (name, type_id, org_id, device_id, management_ip, source_auto, created_by, created_at, updated_at) "
                                  "VALUES (?,?,?,?,?,1,?,?,?)", (d["name"], tid, org_id, d["id"], mip, "sync", now, now))
                summary["devices_added"] = summary.get("devices_added", 0) + 1
            link_addr(mip, did)

        # UniFi / UISP infrastructure (APs, switches, gateways) -> ipam_devices, matched by (org, management_ip)
        unifi = getattr(self, "unifi", None)
        if unifi:
            try:
                known = unifi.known_for_org(org_id) or {}
            except Exception:
                known = {}
            for _mac, info in known.items():
                ip = str(info.get("ip") or "").split("/")[0].strip()
                if not ip:
                    continue
                tid = self._type_id(self._unifi_type(info.get("model"), info.get("console"), info.get("kind")))
                lid = loc_by_site.get(info.get("site"))
                row = self.db.one("SELECT id FROM ipam_devices WHERE device_id IS NULL AND COALESCE(org_id,0)=? AND management_ip=?", (org_id, ip))
                if row:
                    self.db.run("UPDATE ipam_devices SET type_id=COALESCE(type_id,?), location_id=COALESCE(location_id,?), updated_at=? WHERE id=?",
                                (tid, lid, now, row["id"]))
                    did = row["id"]
                else:
                    did = self.db.run("INSERT INTO ipam_devices (name, type_id, location_id, org_id, management_ip, description, source_auto, "
                                      "created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,1,?,?,?)",
                                      (info.get("name") or info.get("model") or f"{info.get('source') or 'UniFi'} device", tid, lid, org_id, ip, info.get("model"), "sync", now, now))
                    summary["devices_added"] = summary.get("devices_added", 0) + 1
                link_addr(ip, did)

    _GUESS = "Inferred from UniFi (no configured network found)"
    _GUESS_EG = "Inferred from EnGenius devices"

    def _sync_unifi(self, org_id, now, summary):
        """Overlay the client's UniFi data onto IPAM, best source first:
        1) CONFIGURED networks from UniFi's Network integration API - real CIDR + VLAN, for EVERY site (gateway or not);
        2) connected clients and infrastructure devices, each placed into the most-specific matching subnet.
        A /24 is inferred only when nothing covers an IP, and is marked so a later real network replaces it. Manual
        records are never overwritten."""
        unifi = getattr(self, "unifi", None)
        if not unifi:
            return
        try:
            data = unifi.integration_data(org_id)
        except Exception:
            data = {"networks": [], "clients": [], "error": "integration API unreadable"}

        def subs():   # the client's subnets as (id, netobj, row)
            res = []
            for r in self.db.q("SELECT id, cidr, source, notes FROM ipam_subnets WHERE COALESCE(org_id,0)=?", (org_id,)):
                try:
                    res.append((r["id"], ipaddress.ip_network(r["cidr"], strict=False), r))
                except ValueError:
                    pass
            return res

        # 1) real configured networks -> subnets; a real network replaces any UniFi-guessed /24 it now covers
        unifi_pools = []   # (subnet_id, start_int, stop_int) for networks whose DHCP range we know
        for net in data.get("networks") or []:
            try:
                netobj = ipaddress.ip_network(net["cidr"], strict=False)
            except (ValueError, KeyError):
                continue
            if netobj.version != 4 or self._reserved(netobj):
                continue
            name = net.get("name") or net.get("site") or "UniFi"
            if net.get("vlan"):
                name = f"{name} (VLAN {net['vlan']})"
            sid = self._upsert_subnet(org_id, netobj, {"id": None}, None, None, name, now, summary, {})
            summary["unifi_networks"] = summary.get("unifi_networks", 0) + 1
            site = (net.get("site") or "").strip()   # the UniFi console/site this network lives on - how you identify it
            self.db.run("UPDATE ipam_subnets SET source_name=? WHERE id=?", (f"UniFi · {site}" if site else "UniFi", sid))
            ds, dp = net.get("dhcp_start"), net.get("dhcp_stop")   # the UniFi DHCP pool range, if the API gave one
            if ds and dp:
                try:
                    unifi_pools.append((sid, int(ipaddress.ip_address(ds)), int(ipaddress.ip_address(dp))))
                except ValueError:
                    pass
            else:   # DHCP off / not exposed - clear any stale UniFi pool figure (never touch a MikroTik pool)
                self.db.run("UPDATE ipam_subnets SET dhcp_size=NULL, dhcp_used=NULL, dhcp_pools=NULL WHERE id=? AND dhcp_pools='UniFi DHCP'", (sid,))
            if net.get("vlan"):   # auto-populate the VLAN and link the subnet
                vid = self._vlan_for(org_id, net.get("vlan"), net.get("name"), now)
                if vid:
                    self.db.run("UPDATE ipam_subnets SET vlan_id=COALESCE(vlan_id, ?) WHERE id=?", (vid, sid))
            for (oid, ono, orow) in subs():
                if oid != sid and ono != netobj and ono.subnet_of(netobj) and (orow.get("notes") or "") in (self._GUESS, self._GUESS_EG):
                    self.db.run("UPDATE OR IGNORE ipam_addresses SET subnet_id=? WHERE subnet_id=?", (sid, oid))
                    self.db.run("DELETE FROM ipam_subnets WHERE id=?", (oid,))

        # 2) addresses: real clients first, then the infrastructure devices (name/MAC)
        ips = {}
        for c in data.get("clients") or []:
            ip = str(c.get("ip") or "").split("/")[0].strip()
            if ip:
                ips[ip] = {"mac": c.get("mac"), "name": c.get("name")}
        try:
            for mac, d in (unifi.known_for_org(org_id) or {}).items():
                ip = str(d.get("ip") or "").split("/")[0].strip()
                if ip:
                    ips[ip] = {"mac": mac, "name": d.get("name") or d.get("model"), "site": d.get("site"), "source": d.get("source")}
        except Exception:
            pass

        # UniFi DHCP pool utilisation: how many of the DHCP range's addresses are taken by connected clients/devices
        if unifi_pools:
            ip_ints = set()
            for ip in ips:
                try:
                    ip_ints.add(int(ipaddress.ip_address(ip)))
                except ValueError:
                    pass
            for sid, lo, hi in unifi_pools:
                if lo > hi:
                    lo, hi = hi, lo
                size = hi - lo + 1
                used = sum(1 for x in ip_ints if lo <= x <= hi)
                self.db.run("UPDATE ipam_subnets SET dhcp_size=?, dhcp_used=?, dhcp_pools='UniFi DHCP', updated_at=? WHERE id=?",
                            (size, min(used, size), now, sid))

        current = subs()
        for ip, info in ips.items():
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or not addr.is_private or addr in self.reserved:
                continue
            match = None   # most-specific containing subnet
            for (oid, ono, _r) in current:
                if addr in ono and (match is None or ono.prefixlen > match[1].prefixlen):
                    match = (oid, ono)
            if match is None:
                netobj = ipaddress.ip_network(f"{ip}/24", strict=False)
                sid = self._upsert_subnet(org_id, netobj, {"id": None}, None, None, info.get("site") or info.get("source") or "UniFi", now, summary, {})
                self.db.run("UPDATE ipam_subnets SET notes=? WHERE id=? AND (notes IS NULL OR notes='')",
                            (self._GUESS_EG if info.get("source") == "EnGenius" else self._GUESS, sid))
                current = subs()
                match = (sid, netobj)
            self._put_unifi_address(match[0], ip, info.get("name"), info.get("mac"), now, summary, info.get("source") or "UniFi")

        if data.get("error"):
            summary["unifi_error"] = data["error"]

    def _put_unifi_address(self, sid, ip, name, mac, now, summary, source="UniFi"):
        row = self.db.one("SELECT id, source, mac FROM ipam_addresses WHERE subnet_id=? AND ip=?", (sid, ip))
        self._hist_live(sid, ip, row, source, now, mac, "used", name)
        if not row:
            self.db.run("INSERT INTO ipam_addresses (subnet_id, ip, ip_sort, status, hostname, mac, source, last_seen, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)", (sid, ip, _ipint(ip), "used", name, mac, source.lower(), now, now, now))
            summary["addresses_added"] += 1
            summary["unifi"] += 1
        elif row["source"] != "manual":   # keep a manual record's fields; enrich a discovered/live one with the UniFi name
            self.db.run("UPDATE ipam_addresses SET status=CASE WHEN status='gateway' THEN 'gateway' ELSE 'used' END, "
                        "hostname=COALESCE(?, hostname), mac=COALESCE(?, mac), source=?, last_seen=?, updated_at=? WHERE id=?",
                        (name, mac, source.lower(), now, now, row["id"]))
            summary["addresses_updated"] += 1
            summary["unifi"] += 1
        else:
            self.db.run("UPDATE ipam_addresses SET mac=COALESCE(mac,?), last_seen=? WHERE id=?", (mac, now, row["id"]))
