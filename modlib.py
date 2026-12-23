"""Community MOD library - browse and import look-and-feel mods from a GitHub repository (like the script library).

Each mod in the repo is a top-level folder with a `mod.json` (and optional `style.css` + image assets). Importing one
downloads and sanitizes it into `data/mods/`, after which anyone on this install can select it from the appearance menu.
No code is ever imported - mods are declarative (CSS-variable tokens + CSS + assets), so importing one is safe.

Browsing needs no GitHub account (one API call an hour for the folder list; files come from raw.githubusercontent.com).
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from mods import Mods
from version import __version__

CACHE = 3600          # seconds to cache the catalog
MAX_MODS = 200
UA = f"TikManager/{__version__} (self-hosted MikroTik controller)"
MOD_DIR = re.compile(r"([a-z0-9][a-z0-9_-]{0,48})/mod\.json")
ASSET = re.compile(r"[a-z0-9][a-z0-9._-]{0,64}")
ASSET_TYPES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff2", ".woff", ".ttf", ".otf")


class ModLibraryError(ValueError):
    pass


class ModLibrary:
    def __init__(self, repo_getter):
        self._repo = repo_getter          # callable returning the "owner/repo" string
        self._cache = None                # {at, repo, branch, url, mods}

    def repo(self):
        r = (self._repo() or "").strip().strip("/")
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", r):
            raise ModLibraryError("No mod library is configured (set it to owner/repository).")
        return r

    def _gh(self, path):
        req = urllib.request.Request("https://api.github.com" + path,
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": UA, "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read(4 * 1024 * 1024)
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            hint = {404: " - check the mod library repository exists and is public",
                    403: " - GitHub's hourly limit was reached; try again later"}.get(e.code, "")
            raise ModLibraryError(f"GitHub said {e.code}{hint}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ModLibraryError(f"Couldn't reach GitHub: {getattr(e, 'reason', e)}") from None

    def _raw(self, repo, branch, path, binary=False):
        url = f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(branch)}/{urllib.parse.quote(path)}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
                data = r.read(4 * 1024 * 1024)
                return data if binary else data.decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ModLibraryError(f"Couldn't download {path}: {getattr(e, 'reason', e)}") from None

    def listing(self, refresh=False):
        """The catalog of mods in the library repo (cached an hour). Each entry is normalized mod metadata."""
        repo = self.repo()
        if self._cache and not refresh and self._cache["repo"] == repo and time.time() - self._cache["at"] < CACHE:
            return self._cache
        info = self._gh(f"/repos/{repo}")
        branch = info.get("default_branch") or "main"
        # Read the file tree directly rather than trusting the repo's `size` field: GitHub reports 0 bytes for the first
        # few minutes after a repository's initial push, which would otherwise make a freshly-seeded library look empty.
        try:
            tree = self._gh(f"/repos/{repo}/git/trees/{urllib.parse.quote(branch)}?recursive=1") or {}
        except ModLibraryError:
            tree = {}          # a genuinely empty repo has no tree yet

        ids = [m.group(1) for t in (tree.get("tree") or [])
               if t.get("type") == "blob" and (m := MOD_DIR.fullmatch(t.get("path", "")))]
        mods = []
        for mid in ids[:MAX_MODS]:
            try:
                meta = json.loads(self._raw(repo, branch, f"{mid}/mod.json"))
            except (ModLibraryError, ValueError):
                continue
            if isinstance(meta, dict):
                meta["id"] = mid
                mods.append(Mods._meta(meta))
        self._cache = {"at": time.time(), "repo": repo, "branch": branch, "url": f"https://github.com/{repo}",
                       "mods": sorted(mods, key=lambda x: x["name"].lower())}
        return self._cache

    def fetch(self, mid):
        """Download a mod's files for import: {meta, css, assets:{name: bytes}}."""
        lst = self.listing()
        if not any(m["id"] == mid for m in lst["mods"]):
            raise ModLibraryError("That mod isn't in the library (refresh the list).")
        repo, branch = lst["repo"], lst["branch"]
        meta = json.loads(self._raw(repo, branch, f"{mid}/mod.json"))
        meta["id"] = mid
        css = self._raw(repo, branch, f"{mid}/style.css") if meta.get("css") else None
        layout = self._raw(repo, branch, f"{mid}/layout.html") if meta.get("layout") else None
        assets = {}
        for a in (meta.get("assets") or [])[:20]:
            if isinstance(a, str) and ASSET.fullmatch(a) and a.lower().endswith(ASSET_TYPES):   # pictures and fonts only - never anything a browser runs
                try:
                    assets[a] = self._raw(repo, branch, f"{mid}/{a}", binary=True)
                except ModLibraryError:
                    pass
        return {"meta": meta, "css": css, "layout": layout, "assets": assets}
