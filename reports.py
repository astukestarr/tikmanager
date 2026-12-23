"""Reports (the Reports page): client-ready PDF, Excel and CSV files built from what TikManager already keeps - routers,
their online / offline events, alerts, backups, RouterOS versions and CVEs, the audit log and IPAM.

Each report builds one dict (see pdfgen.py for its shape); pdfgen / xlsxgen / to_csv turn it into a file, and the
page shows the same dict as a preview. Availability is measured from the online / offline events the poller records
(a router counts as down from when TikManager marked it offline), kept 180 days.
"""
import calendar
import csv
import io
import ipaddress
import re
import time

import pdfgen
import xlsxgen

KINDS = {}   # alert kind -> label; filled from alerts.KINDS by the server
DAY = 86400
REPORTS = [   # id, title, about, uses the period, technicians only (admins), clients may run it
    ("summary", "Client summary", "The month at a glance for a client: availability, outages, alerts, backups, updates needed. "
                                  "The one to send every month.", True, False),
    ("inventory", "Router inventory", "Every router: model, serial number, RouterOS and firmware, addresses, status, age.", False, False),
    ("availability", "Availability", "Per router: uptime %, outages, time down, average latency and packet loss.", True, False),
    ("alerts", "Alerts", "Every alert raised in the period: when, how long, what.", True, False),
    ("backups", "Backups", "Last configuration backup of each router, backups taken in the period, failures.", True, False),
    ("updates", "Updates & security", "RouterOS versions against the newest, known vulnerabilities (CVEs), firmware, discontinued models.", False, False),
    ("guestwifi", "Guest Wi-Fi usage", "Each guest network: guests at the busiest hour, average guests, data downloaded and uploaded - "
                                       "by network and by day. Schedule it weekly for a client's front desk or manager.", True, False),
    ("ipam", "IP address usage", "Each subnet: usable addresses, how many are used, DHCP pool use.", False, False),
    ("changes", "Changes (audit log)", "Every change a person made in TikManager in the period - who, what, when.", True, True),
]
BY_ID = {r[0]: r for r in REPORTS}
PERIODS = ["this-month", "last-month", "7d", "30d", "90d", "custom"]


AVAIL_NOTE = ("Availability is measured by TikManager: a router counts as down from when it stopped answering TikManager until it "
              "answered again. Average latency and loss are to the ping target, from the hourly figures.")


class ReportError(ValueError):
    pass


# --- period -------------------------------------------------------------------------------------------------------
def period(kind, start=None, end=None, now=None):
    """(start, end, label) in the server's local time. Custom dates are YYYY-MM-DD, both days included."""
    now = now or time.time()
    lt = time.localtime(now)
    if kind == "last-month":
        y, m = (lt.tm_year, lt.tm_mon - 1) if lt.tm_mon > 1 else (lt.tm_year - 1, 12)
        s = time.mktime((y, m, 1, 0, 0, 0, 0, 0, -1))
        e = time.mktime((y, m, calendar.monthrange(y, m)[1] + 1, 0, 0, 0, 0, 0, -1))
        return s, e, time.strftime("%B %Y", time.localtime(s))
    if kind in ("7d", "30d", "90d"):
        days = int(kind[:-1])
        return now - days * DAY, now, f"Last {days} days"
    if kind == "custom":
        try:
            s = time.mktime(time.strptime(str(start), "%Y-%m-%d"))
            e = time.mktime(time.strptime(str(end), "%Y-%m-%d")) + DAY
        except ValueError:
            raise ReportError("Pick the dates as YYYY-MM-DD.") from None
        if e <= s:
            raise ReportError("The end date must be on or after the start date.")
        if e - s > 400 * DAY:
            raise ReportError("Pick at most 400 days.")
        return s, min(e, now), f"{time.strftime('%d %b %Y', time.localtime(s))} - {time.strftime('%d %b %Y', time.localtime(e - 1))}"
    s = time.mktime((lt.tm_year, lt.tm_mon, 1, 0, 0, 0, 0, 0, -1))   # this month (so far)
    return s, now, time.strftime("%B %Y", lt) + " (so far)"


# --- helpers ------------------------------------------------------------------------------------------------------
def _when(ts, fmt="%Y-%m-%d %H:%M"):
    return time.strftime(fmt, time.localtime(ts)) if ts else ""


def _dur(sec):
    sec = int(sec or 0)
    if sec < 60:
        return f"{sec}s" if sec else "0"
    m = sec // 60
    if m < 60:
        return f"{m}m"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h}h {m}m" if m else f"{h}h"
    d, h = divmod(h, 24)
    return f"{d}d {h}h" if h else f"{d}d"


def _pct(x, places=2):
    return None if x is None else round(100 * x, places)


def _vkey(v):
    """'7.20.2 (stable)' -> (7, 20, 2, 1); a beta / rc sorts before its release (as in the app's upgrade page)."""
    s = str(v or "").split(" ")[0]
    base = re.split(r"beta|rc", s)[0].rstrip(".")
    nums = [int(x) for x in re.findall(r"\d+", base)]
    return tuple(nums) + ((0,) if re.search(r"beta|rc", s) else (1,))


def newer(a, b):
    return bool(a and b) and _vkey(a) > _vkey(b)


def behind(d):
    return newer(d.get("ros_latest"), d.get("version"))


def _bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" or n >= 100 else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _avail_level(a):
    return None if a is None else "good" if a >= 0.999 else "warn" if a >= 0.99 else "bad"


class Reports:
    def __init__(self, db, brand=None):
        self.db, self.brand = db, brand

    def _devices(self, org):
        sql = ("SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id=d.org_id WHERE d.state='adopted'"
               + (" AND d.org_id=?" if org is not None else "") + " ORDER BY o.name, d.name")
        return self.db.q(sql, (int(org),) if org is not None else ())

    def _org_name(self, org):
        if org is None:
            return "All clients"
        r = self.db.one("SELECT name FROM orgs WHERE id=?", (int(org),))
        return r["name"] if r else "Unknown client"

    # --- availability -------------------------------------------------------------------------------------------
    def availability(self, devices, start, end):
        """{device id: {up, down, outages, monitored, avail, latency, loss}} over [start, end]."""
        end = min(end, time.time())
        ids = [d["id"] for d in devices]
        out = {}
        if not ids:
            return out
        marks = ",".join("?" * len(ids))
        evs = {}
        for e in self.db.q(f"SELECT device_id, ts, kind FROM events WHERE kind IN ('offline','online') AND device_id IN ({marks}) "
                           "AND ts>=? AND ts<? ORDER BY ts", (*ids, start, end)):
            evs.setdefault(e["device_id"], []).append(e)
        perf = {r["device_id"]: r for r in self.db.q(
            f"SELECT device_id, AVG(latency) AS latency, AVG(loss) AS loss FROM metrics_hourly WHERE iface='' AND device_id IN ({marks}) "
            "AND ts>=? AND ts<? GROUP BY device_id", (*ids, start, end))}
        for d in devices:
            first = max(start, d.get("adopted_at") or d.get("created_at") or start)
            if first >= end:
                out[d["id"]] = {"monitored": 0, "down": 0, "outages": 0, "avail": None, "latency": None, "loss": None}
                continue
            before = self.db.one("SELECT kind FROM events WHERE device_id=? AND kind IN ('offline','online') AND ts<? ORDER BY ts DESC LIMIT 1",
                                 (d["id"], first))
            down_since = first if before and before["kind"] == "offline" else None
            outages = 1 if down_since is not None else 0
            down = 0.0
            for e in evs.get(d["id"], []):
                if e["ts"] < first:
                    continue
                if e["kind"] == "offline":
                    if down_since is not None:   # offline twice in a row: the 'online' between them wasn't recorded
                        down += self._back_at(d["id"], down_since, e["ts"]) - down_since
                    down_since, outages = e["ts"], outages + 1
                elif e["kind"] == "online" and down_since is not None:
                    down += e["ts"] - down_since
                    down_since = None
            if down_since is not None:
                down += (self._back_at(d["id"], down_since, end) if d.get("online") else end) - down_since
            mon = end - first
            p = perf.get(d["id"]) or {}
            out[d["id"]] = {"monitored": mon, "down": down, "outages": outages, "avail": max(0.0, 1 - down / mon) if mon > 0 else None,
                            "latency": round(p["latency"], 1) if p.get("latency") is not None else None,
                            "loss": round(p["loss"], 2) if p.get("loss") is not None else None}
        return out

    def _back_at(self, device_id, since, until):
        """When a router came back after `since`, for outages whose 'online' event is missing (TikManager before 4.42
        didn't always record it): the first hour TikManager measured it again, else `until`."""
        r = self.db.one("SELECT MIN(ts) AS ts FROM metrics_hourly WHERE device_id=? AND iface='' AND ts>? AND ts<?", (device_id, since, until))
        return r["ts"] if r and r["ts"] else until

    def _avail_table(self, devices, av, multi):
        cols = ([{"label": "Client"}] if multi else []) + [
            {"label": "Router"}, {"label": "Site"}, {"label": "Availability %", "align": "right"}, {"label": "Outages", "align": "right"},
            {"label": "Time down", "align": "right"}, {"label": "Avg latency (ms)", "align": "right"}, {"label": "Avg loss %", "align": "right"}]
        rows = []
        for d in devices:
            a = av.get(d["id"]) or {}
            rows.append(([d["org"] or ""] if multi else []) + [
                d["name"], d.get("site") or "", {"v": _pct(a.get("avail"), 3) if a.get("avail") is not None else "not monitored", "level": _avail_level(a.get("avail"))},
                a.get("outages", 0), _dur(a.get("down")), a.get("latency"), a.get("loss")])
        return cols, rows

    # --- each report --------------------------------------------------------------------------------------------
    def _summary(self, org, start, end):
        devs = self._devices(org)
        multi = org is None
        av = self.availability(devs, start, end)
        mon = sum(a["monitored"] for a in av.values())
        fleet = (1 - sum(a["down"] for a in av.values()) / mon) if mon else None
        outages = sum(a["outages"] for a in av.values())
        alerts = self._alert_rows(org, start, end)
        backups = self.db.one("SELECT COUNT(*) AS n FROM backups WHERE ts>=? AND ts<?" + (" AND org_id=?" if org is not None else ""),
                              (start, end, *([int(org)] if org is not None else [])))["n"]
        stale = [d for d in devs if not d.get("last_backup_at") or d["last_backup_at"] < time.time() - 7 * DAY]
        sec = [d for d in devs if (d.get("cve_n") or 0) > 0]
        old = [d for d in devs if behind(d)]
        eol = [d for d in devs if d.get("lc_status") == "discontinued"]
        online = sum(1 for d in devs if d.get("online"))
        kpis = [
            {"label": "Routers", "value": len(devs)},
            {"label": "Online now", "value": f"{online} of {len(devs)}", "level": "good" if online == len(devs) else "warn"},
            {"label": "Availability", "value": f"{_pct(fleet, 3)}%" if fleet is not None else "-", "level": _avail_level(fleet)},
            {"label": "Outages", "value": outages, "level": "good" if not outages else "warn"},
            {"label": "Alerts raised", "value": len(alerts)},
            {"label": "Backups taken", "value": backups},
            {"label": "Need a security update", "value": len(sec), "level": "bad" if sec else "good"},
            {"label": "RouterOS behind newest", "value": len(old), "level": "warn" if old else "good"},
            {"label": "No backup in 7 days", "value": len(stale), "level": "bad" if stale else "good"},
            {"label": "Discontinued models", "value": len(eol), "level": "warn" if eol else None},
        ]
        acols, arows = self._avail_table(devs, av, multi)
        sections = [{"title": "At a glance", "kpis": kpis},
                    {"title": "Availability by router", "text": AVAIL_NOTE, "columns": acols, "rows": arows, "empty": "No routers."}]
        if sec or old:
            sections.append({"title": "Updates needed", "columns": [{"label": "Router"}, {"label": "RouterOS"}, {"label": "Newest"}, {"label": "Why"}],
                             "rows": self._updates_needed(sec, old, multi)})
        if stale:
            sections.append({"title": "Routers without a recent backup", "columns": [{"label": "Router"}, {"label": "Last backup"}, {"label": "Last error"}],
                             "rows": [[d["name"] + (f" ({d['org']})" if multi else ""), _when(d.get("last_backup_at")) or {"v": "never", "level": "bad"},
                                       d.get("last_backup_error") or ""] for d in stale]})
        if alerts:
            sections.append({"title": "Alerts", "columns": self._alert_cols(multi), "rows": alerts[:200],
                             "text": f"The first 200 of {len(alerts)} - the Alerts report has them all." if len(alerts) > 200 else None})
        return sections

    @staticmethod
    def _updates_needed(sec, old, multi):
        seen, rows = set(), []
        for d in sec + old:
            if d["id"] in seen:
                continue
            seen.add(d["id"])
            why = ({"v": f"{d['cve_n']} known vulnerabilities (highest score {d.get('cve_max') or '?'})", "level": "bad"}
                   if (d.get("cve_n") or 0) > 0 else "Newer RouterOS available")
            rows.append([d["name"] + (f" ({d['org']})" if multi else ""), d.get("version") or "", d.get("ros_latest") or "", why])
        return rows

    def _inventory(self, org, start, end):
        devs = self._devices(org)
        cols = [{"label": "Client"}, {"label": "Router"}, {"label": "Site"}, {"label": "Model"}, {"label": "Serial"}, {"label": "RouterOS"},
                {"label": "Firmware"}, {"label": "Public IP"}, {"label": "Status"}, {"label": "Last seen"}, {"label": "Made"}, {"label": "Lifecycle"}]
        rows = [[d["org"] or "", d["name"], d.get("site") or "", d.get("model") or d.get("board") or "", d.get("serial") or "",
                 d.get("version") or "", d.get("fw_current") or "", d.get("wan_ip") or d.get("public_ip") or "",
                 {"v": "online", "level": "good"} if d.get("online") else {"v": "offline", "level": "bad"},
                 _when(d.get("last_seen")), d.get("lc_made") or "",
                 {"v": "discontinued", "level": "warn"} if d.get("lc_status") == "discontinued" else (d.get("lc_status") or "")] for d in devs]
        models = {}
        for d in devs:
            models[d.get("model") or d.get("board") or "unknown"] = models.get(d.get("model") or d.get("board") or "unknown", 0) + 1
        return [{"title": "Totals", "kpis": [{"label": "Routers", "value": len(devs)}, {"label": "Online", "value": sum(1 for d in devs if d.get("online"))},
                                              {"label": "Models", "value": len(models)}]},
                {"title": "Routers", "columns": cols, "rows": rows, "empty": "No routers."},
                {"title": "By model", "columns": [{"label": "Model"}, {"label": "Routers", "align": "right"}],
                 "rows": sorted(([m, n] for m, n in models.items()), key=lambda r: -r[1])}]

    def _availability(self, org, start, end):
        devs = self._devices(org)
        av = self.availability(devs, start, end)
        cols, rows = self._avail_table(devs, av, org is None)
        mon = sum(a["monitored"] for a in av.values())
        fleet = (1 - sum(a["down"] for a in av.values()) / mon) if mon else None
        outs = self.db.q("SELECT e.ts, e.kind, e.detail, d.name, o.name AS org FROM events e JOIN devices d ON d.id=e.device_id LEFT JOIN orgs o "
                         "ON o.id=d.org_id WHERE e.kind IN ('offline','online') AND e.ts>=? AND e.ts<?" + (" AND d.org_id=?" if org is not None else "")
                         + " ORDER BY e.ts", (start, end, *([int(org)] if org is not None else [])))
        return [{"title": "Overall", "kpis": [{"label": "Availability", "value": f"{_pct(fleet, 3)}%" if fleet is not None else "-", "level": _avail_level(fleet)},
                                                {"label": "Outages", "value": sum(a["outages"] for a in av.values())},
                                                {"label": "Total time down", "value": _dur(sum(a["down"] for a in av.values()))}]},
                {"title": "By router", "text": AVAIL_NOTE, "columns": cols, "rows": rows, "empty": "No routers."},
                {"title": "Offline and back online", "columns": [{"label": "When"}, {"label": "Router"}, {"label": "Event"}, {"label": "Detail"}],
                 "rows": [[_when(e["ts"]), e["name"] + (f" ({e['org']})" if org is None and e["org"] else ""),
                           {"v": "offline", "level": "bad"} if e["kind"] == "offline" else {"v": "back online", "level": "good"}, e["detail"][:200]] for e in outs],
                 "empty": "No outages in this period."}]

    @staticmethod
    def _alert_cols(multi):
        return ([{"label": "Client"}] if multi else []) + [{"label": "Opened"}, {"label": "Resolved"}, {"label": "Lasted", "align": "right"},
                                                             {"label": "Kind"}, {"label": "Alert"}]

    def _alert_rows(self, org, start, end):
        rows = self.db.q("SELECT a.*, o.name AS org FROM alerts a LEFT JOIN orgs o ON o.id=a.org_id WHERE a.opened_at>=? AND a.opened_at<?"
                         + (" AND a.org_id=?" if org is not None else "") + " ORDER BY a.opened_at", (start, end, *([int(org)] if org is not None else [])))
        now = time.time()
        return [([r["org"] or ""] if org is None else []) + [
            _when(r["opened_at"]), _when(r["resolved_at"]) or {"v": "still open", "level": "bad"},
            _dur((r["resolved_at"] or now) - r["opened_at"]), KINDS.get(r["kind"], r["kind"]), r["title"]] for r in rows]

    def _alerts(self, org, start, end):
        rows = self._alert_rows(org, start, end)
        counts = {}
        k = 1 if org is None else 0
        for r in rows:
            counts[r[k + 3]] = counts.get(r[k + 3], 0) + 1
        return [{"title": "Totals", "kpis": [{"label": "Alerts raised", "value": len(rows)},
                                             {"label": "Still open", "value": sum(1 for r in rows if isinstance(r[k + 1], dict)),
                                              "level": "bad" if any(isinstance(r[k + 1], dict) for r in rows) else "good"}]},
                {"title": "By kind", "columns": [{"label": "Kind"}, {"label": "Alerts", "align": "right"}],
                 "rows": sorted(([n, c] for n, c in counts.items()), key=lambda x: -x[1]), "empty": "No alerts in this period."},
                {"title": "All alerts", "columns": self._alert_cols(org is None), "rows": rows, "empty": "No alerts in this period."}]

    def _backups(self, org, start, end):
        devs = self._devices(org)
        n = {r["device_id"]: r["n"] for r in self.db.q("SELECT device_id, COUNT(*) AS n FROM backups WHERE ts>=? AND ts<? GROUP BY device_id", (start, end))}
        now = time.time()
        rows = []
        for d in devs:
            last = d.get("last_backup_at")
            lvl = "bad" if not last or last < now - 7 * DAY else "warn" if last < now - 2 * DAY else "good"
            rows.append(([d["org"] or ""] if org is None else []) + [d["name"], {"v": _when(last) or "never", "level": lvl}, n.get(d["id"], 0),
                                                                     d.get("last_backup_error") or ""])
        cols = ([{"label": "Client"}] if org is None else []) + [{"label": "Router"}, {"label": "Last backup"},
                                                                 {"label": "Backups in period", "align": "right"}, {"label": "Last error"}]
        bad = sum(1 for d in devs if not d.get("last_backup_at") or d["last_backup_at"] < now - 7 * DAY)
        return [{"title": "Totals", "kpis": [{"label": "Backups taken", "value": sum(n.get(d["id"], 0) for d in devs)},
                                             {"label": "Routers backed up in 7 days", "value": f"{len(devs) - bad} of {len(devs)}", "level": "bad" if bad else "good"}]},
                {"title": "By router", "columns": cols, "rows": rows, "empty": "No routers."}]

    def _updates(self, org, start, end):
        devs = self._devices(org)
        rows = []
        for d in devs:
            cves = d.get("cve_n") or 0
            fw_up = newer(d.get("fw_upgrade"), d.get("fw_current"))
            rows.append(([d["org"] or ""] if org is None else []) + [
                d["name"], d.get("model") or d.get("board") or "", {"v": d.get("version") or "", "level": "warn" if behind(d) else None},
                d.get("ros_latest") or "", {"v": f"{cves} (highest {d.get('cve_max') or '?'})" if cves else "none known", "level": "bad" if cves else "good"},
                {"v": f"{d.get('fw_current')} -> {d.get('fw_upgrade')}", "level": "warn"} if fw_up else (d.get("fw_current") or ""),
                {"v": "discontinued", "level": "warn"} if d.get("lc_status") == "discontinued" else (d.get("lc_status") or ""),
                d.get("lc_suggest_name") or ""])
        cols = ([{"label": "Client"}] if org is None else []) + [
            {"label": "Router"}, {"label": "Model"}, {"label": "RouterOS"}, {"label": "Newest on its channel"}, {"label": "Known vulnerabilities"},
            {"label": "Firmware"}, {"label": "Lifecycle"}, {"label": "Suggested replacement"}]
        return [{"title": "Totals", "kpis": [
                    {"label": "Routers", "value": len(devs)},
                    {"label": "With known vulnerabilities", "value": sum(1 for d in devs if d.get("cve_n")), "level": "bad" if any(d.get("cve_n") for d in devs) else "good"},
                    {"label": "RouterOS behind newest", "value": sum(1 for d in devs if behind(d))},
                    {"label": "Discontinued models", "value": sum(1 for d in devs if d.get("lc_status") == "discontinued")}]},
                {"title": "By router", "columns": cols, "rows": rows, "empty": "No routers."}]

    def _ipam(self, org, start, end):
        subs = self.db.q("SELECT s.*, o.name AS org FROM ipam_subnets s LEFT JOIN orgs o ON o.id=s.org_id WHERE NOT EXISTS "
                         "(SELECT 1 FROM ipam_subnets c WHERE c.parent_id=s.id)" + (" AND s.org_id=?" if org is not None else "")
                         + " ORDER BY o.name, s.family, s.cidr", (int(org),) if org is not None else ())
        used = {r["subnet_id"]: r["n"] for r in self.db.q("SELECT subnet_id, COUNT(*) AS n FROM ipam_addresses WHERE status<>'offline' GROUP BY subnet_id")}
        rows = []
        for s in subs:
            try:
                n = ipaddress.ip_network(s["cidr"], strict=False)
            except ValueError:
                continue
            usable = n.num_addresses - (2 if n.version == 4 and n.prefixlen <= 30 else 0)
            u = used.get(s["id"], 0)
            pct = round(100 * u / usable) if usable and n.num_addresses < 2 ** 32 else None
            dhcp = round(100 * (s["dhcp_used"] or 0) / s["dhcp_size"]) if s.get("dhcp_size") else None
            th = s.get("threshold") or 80
            rows.append(([s["org"] or ""] if org is None else []) + [
                s["cidr"], s.get("name") or "", usable if n.num_addresses < 2 ** 32 else "IPv6", u,
                {"v": pct, "level": "bad" if pct is not None and pct >= th else "warn" if pct is not None and pct >= th - 15 else None},
                {"v": dhcp, "level": "bad" if dhcp is not None and dhcp >= 90 else None}])
        cols = ([{"label": "Client"}] if org is None else []) + [{"label": "Subnet"}, {"label": "Name"}, {"label": "Usable", "align": "right"},
                                                                 {"label": "Used", "align": "right"}, {"label": "Used %", "align": "right"},
                                                                 {"label": "DHCP pool used %", "align": "right"}]
        return [{"title": "Subnets", "columns": cols, "rows": rows, "empty": "No subnets in IPAM."}]

    def _guestwifi(self, org, start, end):
        """From guest_usage (guestnet.GuestNets.sample): hourly rows per router, added up per network, hour and day."""
        rows = self.db.q("SELECT u.net_id, u.hour, SUM(u.guests_max) AS peak, SUM(CAST(u.guests_sum AS REAL) / MAX(u.samples, 1)) AS avg, "
                         "SUM(u.down) AS down, SUM(u.up) AS up, g.name, g.ssid, o.name AS org FROM guest_usage u "
                         "JOIN guest_networks g ON g.id=u.net_id JOIN orgs o ON o.id=g.org_id WHERE u.hour>=? AND u.hour<?"
                         + (" AND g.org_id=?" if org is not None else "") + " GROUP BY u.net_id, u.hour ORDER BY o.name, g.name, u.hour",
                         (start, end, *([int(org)] if org is not None else [])))
        nets, days = {}, {}
        for r in rows:
            n = nets.setdefault(r["net_id"], {"org": r["org"], "name": r["name"], "ssid": r["ssid"] or "", "peak": 0, "peak_at": None,
                                             "avg": 0.0, "hours": 0, "down": 0, "up": 0})
            if (r["peak"] or 0) > n["peak"]:
                n["peak"], n["peak_at"] = r["peak"], r["hour"]
            n["avg"] += r["avg"] or 0
            n["hours"] += 1
            n["down"] += r["down"] or 0
            n["up"] += r["up"] or 0
            d = days.setdefault((r["net_id"], _when(r["hour"], "%Y-%m-%d")), {"peak": 0, "down": 0, "up": 0})
            d["peak"] = max(d["peak"], r["peak"] or 0)
            d["down"] += r["down"] or 0
            d["up"] += r["up"] or 0
        lead = (lambda n: [n["org"]]) if org is None else (lambda n: [])
        client = [{"label": "Client"}] if org is None else []
        top = max(nets.values(), key=lambda n: n["peak"], default=None)
        return [{"title": "Totals", "kpis": [
                    {"label": "Guest networks", "value": len(nets)},
                    {"label": "Downloaded", "value": _bytes(sum(n["down"] for n in nets.values()))},
                    {"label": "Uploaded", "value": _bytes(sum(n["up"] for n in nets.values()))},
                    {"label": "Most guests at once", "value": f"{top['peak']} ({_when(top['peak_at'], '%d %b %H:00')})" if top and top["peak"] else 0}]},
                {"title": "By guest network", "columns": client + [{"label": "Guest network"}, {"label": "Wi-Fi name"},
                    {"label": "Most guests at once", "align": "right"}, {"label": "When"}, {"label": "Average guests", "align": "right"},
                    {"label": "Downloaded", "align": "right"}, {"label": "Uploaded", "align": "right"}],
                 "rows": [lead(n) + [n["name"], n["ssid"], n["peak"], _when(n["peak_at"], "%d %b %H:00") if n["peak"] else "",
                                     round(n["avg"] / n["hours"], 1) if n["hours"] else 0, _bytes(n["down"]), _bytes(n["up"])] for n in nets.values()],
                 "empty": "No guest Wi-Fi readings in this period."},
                {"title": "By day", "columns": client + [{"label": "Day"}, {"label": "Guest network"}, {"label": "Most guests at once", "align": "right"},
                                                         {"label": "Downloaded", "align": "right"}, {"label": "Uploaded", "align": "right"}],
                 "rows": [lead(nets[gid]) + [day, nets[gid]["name"], d["peak"], _bytes(d["down"]), _bytes(d["up"])]
                          for (gid, day), d in sorted(days.items(), key=lambda kv: (nets[kv[0][0]]["org"], nets[kv[0][0]]["name"], kv[0][1]))],
                 "empty": "No guest Wi-Fi readings in this period."}]

    def _changes(self, org, start, end):
        rows = self.db.q("SELECT a.*, o.name AS org FROM audit a LEFT JOIN orgs o ON o.id=a.org_id WHERE a.ts>=? AND a.ts<?"
                         + (" AND a.org_id=?" if org is not None else "") + " ORDER BY a.ts LIMIT 20000", (start, end, *([int(org)] if org is not None else [])))
        people = {}
        for r in rows:
            people[r["user"] or "?"] = people.get(r["user"] or "?", 0) + 1
        return [{"title": "Totals", "kpis": [{"label": "Changes", "value": len(rows)}, {"label": "People", "value": len(people)}]},
                {"title": "By person", "columns": [{"label": "Who"}, {"label": "Changes", "align": "right"}],
                 "rows": sorted(([p, n] for p, n in people.items()), key=lambda x: -x[1]), "empty": "No changes in this period."},
                {"title": "All changes", "columns": ([{"label": "Client"}] if org is None else []) + [{"label": "When"}, {"label": "Who"}, {"label": "What"},
                                                                                                     {"label": "On"}, {"label": "Detail"}, {"label": "From"}],
                 "rows": [([r["org"] or ""] if org is None else []) + [_when(r["ts"]), r["user"] or "", r["action"], r["target"] or "",
                                                                       (r["detail"] or "")[:300], r["ip"] or ""] for r in rows],
                 "empty": "No changes in this period."}]

    # --- build --------------------------------------------------------------------------------------------------
    def build(self, rid, org=None, period_kind="last-month", start=None, end=None):
        if rid not in BY_ID:
            raise ReportError("Pick a report.")
        _, title, _, uses_period, _ = BY_ID[rid]
        s, e, label = period(period_kind, start, end)
        sections = getattr(self, "_" + rid)(org, s, e)
        b = self.brand.public() if self.brand else {}
        return {"id": rid, "title": f"{title} - {self._org_name(org)}",
                "subtitle": (label if uses_period else f"As of {time.strftime('%d %B %Y')}"),
                "company": b.get("company") or "TikManager", "accent": b.get("accent") or "#2563eb",
                "generated": "Generated " + time.strftime("%Y-%m-%d %H:%M"), "sections": sections,
                "file": f"{rid}-{_slug(self._org_name(org))}-{time.strftime('%Y%m%d', time.localtime(s if uses_period else time.time()))}"}


def _slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower()[:40] or "report"


def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not _num(s) else s


def _num(s):
    try:
        float(s)
        return True
    except ValueError:
        return False


def to_csv(report):
    """Every table one after the other, each under its title (Excel opens it; the .xlsx has one sheet per table)."""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([report["title"]])
    w.writerow([report.get("subtitle") or ""])
    for s in report["sections"]:
        if s.get("kpis"):
            w.writerow([])
            w.writerow([s.get("title") or ""])
            for k in s["kpis"]:
                w.writerow([_csv_safe(k["label"]), _csv_safe(pdfgen.text_of(k["value"]))])
        if s.get("columns"):
            w.writerow([])
            w.writerow([s.get("title") or ""])
            w.writerow([c["label"] for c in s["columns"]])
            for r in s.get("rows") or []:
                w.writerow([_csv_safe(c.get("v") if isinstance(c, dict) else c) for c in r])
    return out.getvalue()


def render(report, fmt, paper="letter"):
    """(bytes, content type, file extension)"""
    if fmt == "pdf":
        return pdfgen.render(report, paper), "application/pdf", "pdf"
    if fmt == "xlsx":
        return xlsxgen.render(report), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
    if fmt == "csv":
        return to_csv(report).encode("utf-8-sig"), "text/csv; charset=utf-8", "csv"
    raise ReportError("Pick PDF, Excel or CSV.")


def preview(report):
    """The report for the page: cells as {v, level} (numbers formatted), at most 500 rows a table."""
    secs = []
    for s in report["sections"]:
        t = {k: s[k] for k in ("title", "text", "empty", "columns") if s.get(k)}
        if s.get("kpis"):
            t["kpis"] = [{"label": k["label"], "value": pdfgen.text_of(k["value"]), "level": k.get("level")} for k in s["kpis"]]
        if s.get("columns"):
            rows = s.get("rows") or []
            t["rows"] = [[{"v": pdfgen.text_of(c), "level": pdfgen.level_of(c)} for c in r] for r in rows[:500]]
            t["more"] = max(0, len(rows) - 500)
        secs.append(t)
    return {k: report[k] for k in ("id", "title", "subtitle", "generated")} | {"sections": secs}

