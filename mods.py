"""MODs - downloadable, declarative look-and-feel packages for TikManager (and its installable PWA).

A mod is a folder with a `mod.json` and, optionally, a `style.css` and image/font assets. It is **declarative only**:
CSS-variable tokens, an optional stylesheet, a light/dark mode and assets - never any JavaScript. That's what makes
importing a stranger's mod safe: a theme can restyle the app but can't run code, read sessions or reach the routers.

Built-in mods ship under `static/mods/<id>/`; community mods a person imports live under `data/mods/<id>/`. The client
(`static/mods.js`) applies the active mod CSP-safely - tokens via CSSOM `setProperty`, the stylesheet and assets served
same-origin from `/mods/<id>/...`. Which mod is active is per-person (users.prefs.mod), like the colour theme.
"""
import json
import re
import shutil
from pathlib import Path

ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,48}")        # mod ids and asset filenames: tight, no path traversal
FILE_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,64}")
# what /mods/<id>/<file> serves, and as what: a mod's files are never served as a page or a script (a .htm or .mjs
# there would run on TikManager's own origin, past the CSP); layout.html is fetched as text and sanitized by mods.js
SERVED = {".css": "text/css", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
          ".webp": "image/webp", ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf", ".otf": "font/otf",
          ".html": "text/plain; charset=utf-8"}
SERVED_EXT = tuple(SERVED)

def sanitize_css(css):
    """Make an imported mod's stylesheet safe to serve (it's served same-origin, so the strict CSP already blocks
    external loads - this is defence in depth). Strip @import, CSS expressions, and any url() pointing off-origin."""
    out = str(css or "")[:300000]
    out = re.sub(r"@import[^;]*;", "", out, flags=re.I)                 # no pulling in external stylesheets
    out = re.sub(r"expression\s*\(", "(", out, flags=re.I)             # old-IE css expressions
    out = re.sub(r"url\(\s*['\"]?\s*(?:https?:|//|javascript:|data:text/html)[^)]*\)", "none", out, flags=re.I)
    return out


CLASSIC = {"id": "classic", "name": "TikManager Classic", "author": "TikManager", "version": "",
           "description": "The standard TikManager look - your chosen colour theme and light/dark mode.",
           "tokens": {}, "css": False, "mode": None, "builtin": True, "swatch": []}


class Mods:
    def __init__(self, root, data_dir):
        self.builtin_dir = Path(root) / "static" / "mods"
        self.data_dir = Path(data_dir) / "mods"

    def _bases(self):
        return (self.builtin_dir, self.data_dir)

    def _read(self, base, mid):
        try:
            m = json.loads((base / mid / "mod.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(m, dict):
            return None
        m["id"] = mid
        m["builtin"] = base == self.builtin_dir
        return self._meta(m)

    @staticmethod
    def _meta(m):
        tokens = {k: v for k, v in (m.get("tokens") or {}).items()
                  if isinstance(k, str) and re.fullmatch(r"--[a-z0-9-]{1,48}", k)
                  and isinstance(v, str) and len(v) < 200 and not re.search(r"[;{}<>]", v)}
        mode = m.get("mode") if m.get("mode") in ("light", "dark") else None
        swatch = [s for s in (m.get("swatch") or [tokens.get("--accent"), tokens.get("--bg"), tokens.get("--panel")]) if s][:4]
        return {"id": m["id"], "name": str(m.get("name") or m["id"])[:80], "author": str(m.get("author") or "")[:80],
                "version": str(m.get("version") or "")[:24], "description": str(m.get("description") or "")[:300],
                "tokens": tokens, "mode": mode, "css": bool(m.get("css")), "layout": bool(m.get("layout")),
                "builtin": bool(m.get("builtin")),
                "swatch": [s for s in swatch if isinstance(s, str) and re.fullmatch(r"#[0-9a-fA-F]{3,8}|[a-z-]+", s)]}

    def list(self):
        """Every installed mod (built-ins first, then imported), Classic always present and first."""
        out = {"classic": dict(CLASSIC)}
        for base in self._bases():
            if base.is_dir():
                for d in sorted(base.iterdir()):
                    if d.is_dir() and ID_RE.fullmatch(d.name) and d.name != "classic":
                        if m := self._read(base, d.name):
                            out[d.name] = m
        return list(out.values())

    def get(self, mid):
        if mid == "classic":
            return dict(CLASSIC)
        if not ID_RE.fullmatch(mid or ""):
            return None
        for base in self._bases():
            if m := self._read(base, mid):
                return m
        return None

    def exists(self, mid):
        return mid == "classic" or self.get(mid) is not None

    def file_path(self, mid, fname):
        """A mod asset on disk, resolved safely (no traversal, must live inside that mod's folder). Built-in wins."""
        if not ID_RE.fullmatch(mid or "") or not FILE_RE.fullmatch(fname or ""):
            return None
        for base in self._bases():
            d = (base / mid).resolve()
            p = (d / fname).resolve()
            if d in p.parents and p.is_file():
                return p
        return None

    # --- importing + removing community mods (data/mods) ----------------------------------------------------------
    def import_mod(self, pkg):
        """Store a downloaded or pasted mod under data/mods/<id>/. pkg = {meta, css, assets:{name: bytes}}. The metadata
        is normalized and the CSS sanitized (no code is ever stored - tokens + CSS + images only). Returns the id."""
        meta = pkg.get("meta") if isinstance(pkg.get("meta"), dict) else (pkg if isinstance(pkg, dict) else {})
        mid = str(meta.get("id") or "").lower()
        if not ID_RE.fullmatch(mid) or mid == "classic":
            raise ValueError("A mod id must be lowercase letters, digits, - or _ (and can't be 'classic').")
        clean = self._meta({**meta, "id": mid, "builtin": False})
        has_css = bool(pkg.get("css"))
        has_layout = bool(pkg.get("layout"))
        d = self.data_dir / mid
        d.mkdir(parents=True, exist_ok=True)
        stored = {k: clean[k] for k in ("name", "author", "version", "description", "tokens", "mode", "swatch")}
        stored["css"] = has_css
        stored["layout"] = has_layout
        (d / "mod.json").write_text(json.dumps(stored, indent=2), encoding="utf-8")
        (d / "style.css").write_text(sanitize_css(pkg.get("css")), encoding="utf-8") if has_css else None
        # the layout HTML is sanitized again in the browser before it's ever inserted (mods.js), so storing is just capped
        (d / "layout.html").write_text(str(pkg.get("layout"))[:200000], encoding="utf-8") if has_layout else None
        for name, data in (pkg.get("assets") or {}).items():
            if (FILE_RE.fullmatch(name or "") and name.lower().endswith(SERVED_EXT) and not name.lower().endswith((".css", ".html")) and name != "style.css"
                    and isinstance(data, (bytes, bytearray)) and len(data) < 4 * 1024 * 1024):   # pictures and fonts only
                (d / name).write_bytes(data)
        return mid

    def remove(self, mid):
        """Delete an imported mod (built-ins and 'classic' can't be removed). Returns True if something was removed."""
        if not ID_RE.fullmatch(mid or "") or mid == "classic":
            return False
        d = (self.data_dir / mid).resolve()
        if d.is_dir() and self.data_dir.resolve() in d.parents:
            shutil.rmtree(d, ignore_errors=True)
            return True
        return False
