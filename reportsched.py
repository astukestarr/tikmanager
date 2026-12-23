"""Scheduled report emails (Reports page > Scheduled emails): a report for one client (or all clients) emailed as PDF
and / or Excel, every month or every week, at a set hour (the server's local time).

A background thread looks every few minutes for schedules that are due, builds the report the same way the Reports
page does, and sends it with the configured email (Admin > Integrations > Email). A failure is kept on the schedule
(last_status / last_error) and tried again on the next run - it never stops the loop or other schedules.
"""
import re
import threading
import time
import traceback

import reports as reportlib

FREQS = ("monthly", "weekly")
FORMATS = ("pdf", "xlsx")
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[a-z]{2,}$", re.I)
MAX_RECIPIENTS = 20
DEFAULT_PERIOD = {"monthly": "last-month", "weekly": "7d"}


class ScheduleError(ValueError):
    pass


def next_run(freq, day, hour, after=None):
    """The next time (epoch) a schedule runs after `after`: monthly on day 1-28, weekly on weekday 0-6 (Monday = 0)."""
    after = after or time.time()
    lt = time.localtime(after)
    if freq == "weekly":
        for add in range(0, 8):
            t = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + add, hour, 0, 0, 0, 0, -1))
            if t > after and time.localtime(t).tm_wday == day:
                return t
    y, m = lt.tm_year, lt.tm_mon
    for _ in range(3):
        t = time.mktime((y, m, day, hour, 0, 0, 0, 0, -1))
        if t > after:
            return t
        y, m = (y, m + 1) if m < 12 else (y + 1, 1)
    raise ScheduleError("Couldn't work out the next run.")


def describe(s):
    at = f"{int(s['hour']):02d}:00"
    if s["freq"] == "weekly":
        return f"Every {WEEKDAYS[int(s['day'])]} at {at}"
    d = int(s["day"])
    suffix = "th" if 10 <= d % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(d % 10, "th")
    return f"Monthly on the {d}{suffix} at {at}"


class ReportSchedules:
    def __init__(self, db, reportgen, mailer, brand=None, public_url=""):
        self.db, self.gen, self.mailer, self.brand, self.public_url = db, reportgen, mailer, brand, public_url
        self.busy = set()
        self.lock = threading.Lock()

    # --- reading -------------------------------------------------------------------------------------------------
    def _row(self, r):
        out = dict(r)
        out["formats"] = [f for f in (r["formats"] or "").split(",") if f]
        out["when"] = describe(r)
        out["report_title"] = reportlib.BY_ID.get(r["report"], (None, r["report"]))[1]
        out["sending"] = r["id"] in self.busy
        return out

    def list(self, org=None):
        sql = "SELECT s.*, o.name AS org FROM report_schedules s LEFT JOIN orgs o ON o.id=s.org_id"
        rows = self.db.q(sql + (" WHERE s.org_id=?" if org is not None else "") + " ORDER BY o.name, s.name", (int(org),) if org is not None else ())
        return [self._row(r) for r in rows]

    def get(self, sid):
        r = self.db.one("SELECT s.*, o.name AS org FROM report_schedules s LEFT JOIN orgs o ON o.id=s.org_id WHERE s.id=?", (int(sid),))
        if not r:
            raise ScheduleError("That schedule doesn't exist.")
        return self._row(r)

    # --- saving --------------------------------------------------------------------------------------------------
    def save(self, b, who, admin=False):
        rid = str(b.get("report") or "")
        if rid not in reportlib.BY_ID:
            raise ScheduleError("Pick a report.")
        if reportlib.BY_ID[rid][4] and not admin:
            raise ScheduleError("Only administrators can schedule the Changes report.")
        org = b.get("org_id")
        org = int(org) if str(org or "").isdigit() else None
        if org is not None and not self.db.one("SELECT 1 FROM orgs WHERE id=?", (org,)):
            raise ScheduleError("Pick a customer.")
        freq = b.get("freq") if b.get("freq") in FREQS else "monthly"
        try:
            day, hour = int(b.get("day") if b.get("day") not in (None, "") else (1 if freq == "monthly" else 0)), int(b.get("hour") or 7)
        except (TypeError, ValueError):
            raise ScheduleError("Pick the day and hour.") from None
        if freq == "monthly" and not 1 <= day <= 28:
            raise ScheduleError("Pick a day of the month from 1 to 28 (every month has those).")
        if freq == "weekly" and not 0 <= day <= 6:
            raise ScheduleError("Pick a day of the week.")
        if not 0 <= hour <= 23:
            raise ScheduleError("Pick an hour from 0 to 23.")
        per = b.get("period") if b.get("period") in reportlib.PERIODS and b.get("period") != "custom" else DEFAULT_PERIOD[freq]
        fmts = [f for f in FORMATS if f in (b.get("formats") or [])]
        if not fmts:
            raise ScheduleError("Pick PDF, Excel or both.")
        rcpt = [e.strip() for e in re.split(r"[,;\s]+", str(b.get("recipients") or "")) if e.strip()]
        bad = [e for e in rcpt if not EMAIL.match(e)]
        if bad:
            raise ScheduleError(f"Not an email address: {bad[0]}")
        if not rcpt:
            raise ScheduleError("Give at least one email address to send it to.")
        if len(rcpt) > MAX_RECIPIENTS:
            raise ScheduleError(f"Send to at most {MAX_RECIPIENTS} addresses.")
        name = str(b.get("name") or "").strip()[:80] or f"{reportlib.BY_ID[rid][1]} - {self.gen._org_name(org)}"
        paper = "a4" if b.get("paper") == "a4" else "letter"
        note = str(b.get("note") or "").strip()[:1000]
        enabled = 0 if b.get("enabled") is False or b.get("enabled") == 0 else 1
        nxt = next_run(freq, day, hour)
        vals = (name, rid, org, freq, day, hour, per, ",".join(fmts), ", ".join(rcpt), paper, note, enabled, nxt)
        if b.get("id"):
            old = self.get(b["id"])
            if reportlib.BY_ID.get(old["report"], (0, 0, 0, 0, False))[4] and not admin:
                raise ScheduleError("Only administrators can change a Changes report schedule.")
            self.db.run("UPDATE report_schedules SET name=?, report=?, org_id=?, freq=?, day=?, hour=?, period=?, formats=?, recipients=?, "
                        "paper=?, note=?, enabled=?, next_run=? WHERE id=?", (*vals, old["id"]))
            return old["id"]
        return self.db.run("INSERT INTO report_schedules (name, report, org_id, freq, day, hour, period, formats, recipients, paper, note, "
                           "enabled, next_run, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (*vals, who, time.time()))

    def delete(self, sid):
        s = self.get(sid)
        self.db.run("DELETE FROM report_schedules WHERE id=?", (s["id"],))
        return s

    # --- sending -------------------------------------------------------------------------------------------------
    def send(self, sid, by="schedule"):
        """Build the report and email it now. Records the outcome on the schedule; returns it."""
        s = self.get(sid)
        with self.lock:
            if s["id"] in self.busy:
                raise ScheduleError("It's being sent right now.")
            self.busy.add(s["id"])
        try:
            if not (self.mailer and self.mailer.configured()):
                raise ScheduleError("Email isn't set up (Admin > Integrations > Email).")
            rep = self.gen.build(s["report"], s["org_id"], s["period"])
            files, big = [], []
            for fmt in s["formats"]:
                data, ctype, ext = reportlib.render(rep, fmt, s["paper"])
                files.append((f"{rep['file']}.{ext}", data, ctype))
            limit = self.mailer.attach_limit()
            while files and sum(len(f[1]) for f in files) > limit:   # too big for email: leave the largest out, say so
                biggest = max(files, key=lambda f: len(f[1]))
                files.remove(biggest)
                big.append(biggest[0])
            b = self.brand.public() if self.brand else {}
            company = b.get("company") or "TikManager"
            lines = [f"{rep['title']}", f"{rep['subtitle']}", ""]
            if s.get("note"):
                lines += [s["note"], ""]
            lines.append(("Attached: " + ", ".join(f[0] for f in files)) if files else "The report was too big to attach.")
            if big:
                lines.append(f"Too big to email: {', '.join(big)} - ask {company} for a copy.")
            contact = " / ".join(x for x in (b.get("support_email"), b.get("support_phone")) if x)
            lines += ["", f"Questions? Contact {company}" + (f": {contact}" if contact else "."), "",
                      f"You get this {describe(s).lower().split(' at ')[0]}. To stop it, ask {company}."]
            self.mailer.send(s["recipients"], f"{rep['title']} ({rep['subtitle']})", "\n".join(lines), attachments=files)
            status, err = ("sent" if not big else "sent (some files too big)"), (f"Too big to email: {', '.join(big)}" if big else None)
        except Exception as e:  # noqa: BLE001 - one schedule failing never stops the others
            status, err = "failed", str(e)[:400] or e.__class__.__name__
            if not isinstance(e, (ScheduleError, reportlib.ReportError)) and e.__class__.__name__ != "MailError":
                traceback.print_exc()
        finally:
            with self.lock:
                self.busy.discard(s["id"])
        self.db.run("UPDATE report_schedules SET last_run=?, last_status=?, last_error=?, last_by=? WHERE id=?",
                    (time.time(), status, err, by, s["id"]))
        return self.get(s["id"])

    def run_due(self, now=None):
        now = now or time.time()
        for s in self.db.q("SELECT id, freq, day, hour FROM report_schedules WHERE enabled=1 AND next_run<=?", (now,)):
            # move next_run on first, so a slow or failing send is never repeated in a loop
            self.db.run("UPDATE report_schedules SET next_run=? WHERE id=?", (next_run(s["freq"], s["day"], s["hour"], now), s["id"]))
            self.send(s["id"])

    def loop(self):
        time.sleep(90)
        while True:
            try:
                self.run_due()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            time.sleep(300)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="report-schedules").start()
