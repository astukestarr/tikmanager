"""Put sections of a saved backup back on its router - firewall, NAT, address lists, DHCP, DNS - tested like Safe Mode:
the router undoes it by itself after a few minutes unless a technician presses Keep (the same undo as the firewall and
port editors).

Why sections and not the whole router: an export can't be imported over a running configuration (every "add" would be a
duplicate), so a whole-router restore means wiping the router (reset-configuration) and rebuilding it from a file -
offline until it comes back, and stuck if anything goes wrong on the way. A section restore swaps one list-style menu at
a time, with no reboot: the entries there now go and the backup's come back, in the backup's order.

What it never touches:
- TikManager's own entries (comment containing "TikManager" - the tunnel's accept rule, managed blocklists): they stay as
  they are now, so the way TikManager reaches the router isn't changed by a restore. The backup's copies aren't re-added.
- Dynamic entries (leases handed out, RAM-only lists): they aren't in an export, and aren't removed.
"""
import re
import threading
import time

from firewall import UNDO_NAME as FW_UNDO
from ports import UNDO_NAME as PORTS_UNDO
from routeros import RouterError

UNDO_NAME = "tikmanager-restore-undo"
OTHER_UNDOS = (FW_UNDO, PORTS_UNDO)
TEST_MINUTES = 5
MINE = "TikManager"
MAX_ENTRIES = 1500   # per section: bigger ones (huge address lists) make router scripts too large to run safely

# (id, menu, label) - only list-style menus, where "remove what's there, add the backup's" puts it back exactly
SECTIONS = [
    ("filter", "/ip firewall filter", "Firewall rules"),
    ("nat", "/ip firewall nat", "NAT"),
    ("mangle", "/ip firewall mangle", "Mangle"),
    ("raw", "/ip firewall raw", "Raw"),
    ("address-list", "/ip firewall address-list", "Address lists"),
    ("ipv6-filter", "/ipv6 firewall filter", "IPv6 firewall rules"),
    ("dhcp-lease", "/ip dhcp-server lease", "DHCP reservations"),
    ("dhcp-network", "/ip dhcp-server network", "DHCP networks"),
    ("dns-static", "/ip dns static", "DNS static entries"),
]
BY_ID = {s[0]: s for s in SECTIONS}
VERBS = {"add", "set", "remove", "enable", "disable", "print", "export", "move", "unset", "reset"}


class RestoreError(Exception):
    pass


def logical_lines(text: str) -> list:
    """Export lines with RouterOS line continuations (a trailing backslash) joined back together."""
    out, cur = [], None
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip() if cur is None else cur + raw.strip()
        if line.endswith("\\") and not line.endswith("\\\\"):
            cur = line[:-1]
            continue
        cur = None
        out.append(line)
    if cur is not None:
        out.append(cur)
    return out


def parse(text: str) -> dict:
    """An export (plain or terse) -> {menu: [the arguments of each 'add' line]}, for the menus restore knows."""
    menus = {s[1] for s in SECTIONS}
    out, menu = {}, None
    for line in logical_lines(text):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        rest = s
        if s.startswith("/"):
            words = s.split(" ")
            path = []
            for w in words:
                if not w or "=" in w or w[0] in '["' or w in VERBS:
                    break
                path.append(w)
            menu = " ".join(path)
            rest = s[len(menu):].strip()
            if not rest:
                continue
        if menu in menus and rest.startswith("add "):
            out.setdefault(menu, []).append(rest[4:].strip())
    return out


def ours(args: str) -> bool:
    return MINE in args


def section_script(menu: str, adds: list) -> list:
    """Script lines that make `menu` hold exactly `adds` (plus TikManager's own and dynamic entries, left alone).
    Each add is wrapped so one the router refuses (e.g. it names an interface that's gone) doesn't stop the rest."""
    lines = [f':foreach i in=[{menu} find where !(comment~"{MINE}")] do={{ :local dy false; '
             f':do {{ :set dy [{menu} get $i dynamic] }} on-error={{}}; '
             f':if ($dy != true) do={{ :do {{ {menu} remove $i }} on-error={{}} }} }}']
    for a in adds:
        if not ours(a):
            lines.append(f":do {{ {menu} add {a} }} on-error={{ :set tmfail ($tmfail + 1) }}")
    return lines


def build_script(sections: dict, trailer: str = "") -> str:
    """{menu: [adds]} -> one script that swaps every section and prints how many entries the router refused."""
    body = [":local tmfail 0"]
    for menu, adds in sections.items():
        body += section_script(menu, adds)
    body.append(':put ("refused=" . $tmfail)')
    return "{\n" + "\n".join(body) + "\n}\n" + trailer


def undo_trailer() -> str:
    return (f'/system scheduler remove [find name="{UNDO_NAME}"]\n'
            f'/system script remove [find name="{UNDO_NAME}"]\n')


def quiet(fn, default=None):
    try:
        return fn()
    except RouterError:
        return default


class Restore:
    def __init__(self, db, client_for, backups):
        self.db, self.client_for, self.backups = db, client_for, backups
        self.pending = {}   # device id -> {"until", "by", "what"}
        self.lock = threading.Lock()
        self.busy = set()

    def _pending(self, d, r=None):
        p = self.pending.get(d["id"])
        if p and p["until"] < time.time() - 30:
            self.pending.pop(d["id"], None)
            self.db.event(d["id"], d["org_id"], "restore undone", "not kept in time - the router put the sections back as they were")
            p = None
        if not p and r is not None and quiet(lambda: r.undo_armed(UNDO_NAME), False):
            p = self.pending[d["id"]] = {"until": time.time() + 60, "by": "", "what": "a restore made before TikManager restarted"}
        return p

    def state(self, d) -> dict:
        p = self._pending(d, self.client_for(d) if d.get("online") else None)
        return {"pending": p and {"by": p["by"], "what": p["what"], "seconds": max(0, int(p["until"] - time.time()))},
                "test_minutes": TEST_MINUTES}

    def _backup(self, d, backup_id):
        b = self.db.one("SELECT id, device_id, ts FROM backups WHERE id=?", (int(backup_id or 0),))
        if not b or b["device_id"] != d["id"]:
            raise RestoreError("That backup isn't one of this router's.")
        return b, parse(self.backups.text_of(b["id"]))

    def _current(self, r, menus) -> dict:
        out = {}
        for menu in menus:
            try:
                out[menu] = parse(r.section_export(menu)).get(menu, [])
                expect = r.section_count(menu, MINE)
            except RouterError as e:
                raise RestoreError(f"Couldn't read {menu} from the router: {e}") from None
            got = len([a for a in out[menu] if not ours(a)])
            if got != expect:   # the undo is built from this: a short read would lose entries if it ran
                raise RestoreError(f"Couldn't read all of {menu} from the router ({got} of {expect} entries) - nothing was changed.")
        return out

    # --- what would change -------------------------------------------------------------------------------------
    def review(self, d, b) -> dict:
        _, saved = self._backup(d, b.get("backup_id"))
        r = self.client_for(d)
        rows = []
        for sid, menu, label in SECTIONS:
            want = [a for a in saved.get(menu, []) if not ours(a)]
            try:
                have = [a for a in self._current(r, [menu])[menu] if not ours(a)]
            except RestoreError as e:
                if want:   # in the backup but unreadable now (e.g. the IPv6 package is off): shown, not offered
                    rows.append({"id": sid, "label": label, "menu": menu, "backup": len(want), "now": None, "error": str(e)})
                continue
            if not want and not have:
                continue
            too_big = max(len(want), len(have)) > MAX_ENTRIES
            rows.append({"id": sid, "label": label, "menu": menu, "backup": len(want), "now": len(have),
                         "same": want == have, "too_big": too_big,
                         "added": len([a for a in want if a not in have]), "removed": len([a for a in have if a not in want])})
        return {"sections": rows, "test_minutes": TEST_MINUTES, "pending": bool(self._pending(d, r))}

    def _chosen(self, b, saved, now):
        ids = [x for x in b.get("sections") or [] if x in BY_ID]
        if not ids:
            raise RestoreError("Pick at least one section to restore.")
        pick = {}
        for sid in ids:
            menu = BY_ID[sid][1]
            if max(len(saved.get(menu, [])), len(now.get(menu, []))) > MAX_ENTRIES:
                raise RestoreError(f"{BY_ID[sid][2]} has over {MAX_ENTRIES} entries - too many to swap safely in one script. Restore it in Winbox.")
            pick[menu] = saved.get(menu, [])
        return pick

    def commands(self, d, b) -> str:
        """The script the router would run - shown before anything is changed."""
        _, saved = self._backup(d, b.get("backup_id"))
        r = self.client_for(d)
        menus = [BY_ID[x][1] for x in b.get("sections") or [] if x in BY_ID]
        return build_script(self._chosen(b, saved, self._current(r, menus)))

    # --- doing it ----------------------------------------------------------------------------------------------
    def apply(self, d, user, b) -> dict:
        with self.lock:
            if d["id"] in self.busy:
                raise RestoreError("A restore on this router is already running.")
            self.busy.add(d["id"])
        try:
            bk, saved = self._backup(d, b.get("backup_id"))
            r = self.client_for(d)
            # another test's undo would put its own snapshot back over the restore
            if self._pending(d, r) or any(quiet(lambda n=n: r.undo_armed(n), False) for n in OTHER_UNDOS):
                raise RestoreError("A change on this router is still being tested - keep it or undo it first.")
            menus = [BY_ID[x][1] for x in b.get("sections") or [] if x in BY_ID]
            now = self._current(r, menus)
            pick = self._chosen(b, saved, now)
            labels = [BY_ID[x][2] for x in b.get("sections") or [] if x in BY_ID]
            res = self.backups.run(d["id"], "pre-restore", user)   # today's configuration is kept as a version first
            if not res.get("ok"):
                raise RestoreError(f"Couldn't back up the router first, so nothing was changed: {res.get('detail')}")
            undo = build_script({m: now[m] for m in pick}, undo_trailer())
            try:   # armed before the change: if the restore cuts TikManager off, the router still puts it back
                r.undo_arm(UNDO_NAME, undo, f"{TEST_MINUTES}m", what="configuration")
            except RouterError as e:
                raise RestoreError(f"Couldn't set up the automatic undo, so nothing was changed: {e}") from None
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(bk["ts"]))
            what = f"{', '.join(labels)} from the backup of {when}"
            p = self.pending[d["id"]] = {"until": time.time() + TEST_MINUTES * 60, "by": user, "what": what}
            try:
                out = r.run_script(build_script(pick), timeout=300)
            except RouterError as e:
                raise RestoreError(f"The router stopped part-way ({e}). Press Undo to put the sections back as they were - "
                                   f"or the router does it by itself in {TEST_MINUTES} minutes.") from None
            m = re.search(r"refused=(\d+)", out or "")
            refused = int(m.group(1)) if m else 0
            reachable = bool(quiet(r.alive, False)) if hasattr(r, "alive") else True
            self.db.event(d["id"], d["org_id"], "restore", f"{what} by {user} - testing, undone in {TEST_MINUTES} min unless kept")
            self.db.audit(user, "backup restored (testing)", d["name"], detail=what + (f"; the router refused {refused} entries" if refused else ""),
                          org_id=d.get("org_id"))
            return {"ok": True, "refused": refused, "reachable": reachable,
                    "pending": {"by": p["by"], "what": p["what"], "seconds": TEST_MINUTES * 60}}
        finally:
            self.busy.discard(d["id"])

    def keep(self, d, user):
        p = self._pending(d, self.client_for(d))
        if not p:
            raise RestoreError("There's nothing waiting to be kept (the test may have run out and been undone).")
        try:
            self.client_for(d).undo_cancel(UNDO_NAME)
        except RouterError as e:
            raise RestoreError(f"Couldn't reach the router to keep the restore - it will undo it by itself: {e}") from None
        self.pending.pop(d["id"], None)
        self.db.event(d["id"], d["org_id"], "restore", f"kept by {user}")
        self.db.audit(user, "backup restore kept", d["name"], detail=p["what"], org_id=d.get("org_id"))
        return p["what"]

    def undo(self, d, user):
        p = self._pending(d, self.client_for(d))
        if not p:
            raise RestoreError("There's nothing to undo.")
        try:
            self.client_for(d).undo_run(UNDO_NAME)
        except RouterError as e:
            raise RestoreError(f"Couldn't reach the router - it will undo the restore by itself when the timer runs out: {e}") from None
        self.pending.pop(d["id"], None)
        self.db.event(d["id"], d["org_id"], "restore undone", f"by {user}")
        self.db.audit(user, "backup restore undone", d["name"], detail=p["what"], org_id=d.get("org_id"))
        return p["what"]
