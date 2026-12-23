"""Splash page library (Router Wizard > Guest network > Choose a design / Share this design).

- Built-in designs ship with TikManager (BUILTIN), so there's something to start from with no internet access.
- Community designs live in the community library repository (Admin > Integrations > GitHub, the same one as the script
  library) as `splash/<name>.json`:
      {"name": "...", "description": "...", "author": "github-user", "tags": ["hotel"],
       "design": {"title", "text", "terms", "button", "bg", "accent"}}
  Browsing needs no GitHub account (cached for an hour, like the script library).
- A design can only fill the designer's fields: guestnet.clean_splash() keeps the known fields and checks them, and
  render() escapes the text - so a design from the internet can't put anything else into a guest's page.
- Logos are never shared (they're a client's branding); using a design keeps the logo you already have.
- Sharing opens a pull request (ScriptLibrary.open_pr) so the library's owner reviews it, after the text is scanned for
  client names, e-mail addresses, phone numbers and public IP addresses - each must be fixed or confirmed.
"""
import json
import re
import threading
import time

from guestnet import DEFAULT_SPLASH, GuestError, clean_splash
from scriptlib import CACHE, LibraryError, secrets, slug

FOLDER = "splash/"
MAX_FILES = 200
PHONE = re.compile(r"(?<![\w.])(\+?\d[\d ().-]{7,}\d)(?![\w.])")

BUILTIN = [
    {"id": "b-plain", "name": "Plain", "description": "A simple welcome with short terms - fits anywhere.", "tags": ["general"], "design": dict(DEFAULT_SPLASH)},
    {"id": "b-hotel", "name": "Hotel / guest house", "description": "Warm welcome for overnight guests, stays online for the visit.",
     "tags": ["hotel", "hospitality"], "design": {
        "title": "Welcome - enjoy your stay", "text": "Complimentary Wi-Fi for our guests.\nNeed help connecting a TV or game console? Ask at the front desk.",
        "terms": "This service is for guests only. Please use it lawfully and considerately: no illegal downloads, no attacks on other devices, "
                 "and no excessive streaming that spoils it for others. Access may be monitored or stopped at any time.",
        "button": "Get online", "bg": "#f5efe6", "accent": "#8a5a2b"}},
    {"id": "b-cafe", "name": "Café / restaurant", "description": "Friendly and short - customers tap and go.", "tags": ["cafe", "retail"], "design": {
        "title": "Free Wi-Fi", "text": "Thanks for stopping by! Tap Connect to get online.",
        "terms": "Free Wi-Fi for customers. Be kind to the network: no large downloads or streaming in HD. We may limit or stop access at any time.",
        "button": "Connect", "bg": "#fff7ed", "accent": "#c2410c"}},
    {"id": "b-clinic", "name": "Waiting room (clinic / dental)", "description": "Calm design for patients and visitors; a reminder about privacy.",
     "tags": ["healthcare", "clinic"], "design": {
        "title": "Guest Wi-Fi", "text": "For patients and visitors while you wait.\nThis network is separate from our clinical systems.",
        "terms": "This is a public network provided as a courtesy. Don't use it to send private health or payment details unless the site you're on "
                 "is secure (https). Please use it lawfully; access may be monitored or stopped at any time.",
        "button": "Connect", "bg": "#eef6f8", "accent": "#0e7490"}},
    {"id": "b-office", "name": "Office visitors", "description": "Business look for visitors and contractors, with an acceptable-use note.",
     "tags": ["office", "business"], "design": {
        "title": "Visitor Wi-Fi", "text": "Internet access for visitors and contractors.\nIt doesn't reach our internal network or printers.",
        "terms": "By connecting you agree to our acceptable use: lawful use only, no attempts to access other devices or our internal systems, "
                 "no sharing of illegal or offensive material. Activity may be logged. Access ends at the end of your visit.",
        "button": "I agree - connect", "bg": "#f1f5f9", "accent": "#1e3a8a"}},
    {"id": "b-school", "name": "School / event", "description": "Bright design for events, open days and visitors at a school.",
     "tags": ["education", "event"], "design": {
        "title": "Welcome!", "text": "Event Wi-Fi for visitors.\nContent filtering is on for everyone's safety.",
        "terms": "This network is filtered and monitored. Use it respectfully and lawfully. Students should use their own school network instead.",
        "button": "Join", "bg": "#f0fdf4", "accent": "#15803d"}},
    {"id": "b-dark", "name": "Dark", "description": "Dark background, light card - looks good in lounges, bars and gyms.", "tags": ["general"], "design": {
        "title": "Guest Wi-Fi", "text": "Tap Connect and you're online.", "terms": "", "button": "Connect", "bg": "#111827", "accent": "#7c3aed"}},
]


def _scan_text(design):
    return "\n".join(str(design.get(k) or "") for k in ("title", "text", "terms", "button"))


def scan(design, names=()):
    """Things in a design's text that look private - shown before sharing, like the script library's secret scan."""
    text = _scan_text(design)
    out = secrets(text, names)
    for n, line in enumerate(text.splitlines(), 1):
        if PHONE.search(line) and not any(f["line"] == n for f in out):
            out.append({"line": n, "text": "a phone number", "code": line.strip()[:160]})
    return out


def _item(raw, path, repo):
    """A community file -> a listing item, or None if it isn't a design."""
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("design"), dict):
        return None
    try:
        design = clean_splash(d["design"], logo=False)
    except GuestError:
        return None
    clean = lambda v, n: re.sub(r"[\x00-\x1f]", " ", str(v or "")).strip()[:n]
    return {"id": f"c-{path}", "path": path, "repo": repo, "name": clean(d.get("name"), 80) or path.rsplit("/", 1)[-1][:-5],
            "description": clean(d.get("description"), 300), "author": clean(d.get("author"), 60),
            "tags": [clean(t, 30) for t in (d.get("tags") or []) if isinstance(t, str)][:8], "design": design}


class SplashLibrary:
    def __init__(self, lib):
        self.lib = lib   # the ScriptLibrary: same repository, GitHub token and pull-request code
        self._cache = None
        self.lock = threading.Lock()

    def listing(self, refresh=False):
        with self.lock:
            repo = self.lib.repo
            c = self._cache
            if c and c["repo"] == repo and not refresh and time.time() - c["at"] < CACHE:
                return c
            info = self.lib._gh("GET", f"/repos/{repo}")
            branch = info.get("default_branch") or "main"
            tree = self.lib._gh("GET", f"/repos/{repo}/git/trees/{branch}?recursive=1") or {} if info.get("size") else {}
            paths = [t["path"] for t in tree.get("tree") or [] if t.get("type") == "blob" and t["path"].startswith(FOLDER)
                     and t["path"].lower().endswith(".json")][:MAX_FILES]
            items = []
            for p in paths:
                try:
                    it = _item(self.lib._raw(repo, branch, p)[:65536], p, repo)
                except LibraryError:
                    continue
                if it:
                    it["url"] = f"https://github.com/{repo}/blob/{branch}/{p}"
                    items.append(it)
            self._cache = {"at": time.time(), "repo": repo, "url": f"https://github.com/{repo}/tree/{branch}/{FOLDER.rstrip('/')}",
                           "items": sorted(items, key=lambda x: x["name"].lower())}
            return self._cache

    def share(self, name, description, tags, design):
        me = self.lib.me()
        d = clean_splash(design, logo=False)
        d.pop("logo", None)
        content = json.dumps({"name": name, "description": description, "author": me, "tags": tags, "design": d}, indent=2) + "\n"
        url = self.lib.open_pr(f"{FOLDER}{slug(name)}.json", content, f"splash page: {name}",
                               f"A guest Wi-Fi splash page design.\n\n{description}\n\nTags: {', '.join(tags) or 'none'}\n\n"
                               "Text and colours only - TikManager escapes the text and never shares logos.")
        self._cache = None
        return url
