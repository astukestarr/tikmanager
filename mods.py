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
from pathlib import Path

ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,48}")        # mod ids and asset filenames: tight, no path traversal
FILE_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,64}")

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
                "tokens": tokens, "mode": mode, "css": bool(m.get("css")), "builtin": bool(m.get("builtin")),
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
