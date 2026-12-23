"""New-version check and the "Upgrade now" button.

- Every hour (and on demand) the newest release of the update repository (TM_UPDATE_REPO, default the project's GitHub
  repository) is looked up: its highest vX.Y.Z tag (a GitHub Release for that version adds its notes).
- Channels (Admin > Settings > Version & updates): **stable** (default) only sees vX.Y.Z; **beta** also sees
  vX.Y.Z-beta.N, which come first. Only the newest release on the channel is ever offered, so a beta that a later beta
  fixed is never installed again; RELEASES.json on the repository's default branch lists withdrawn versions (a broken
  beta with no fix yet), which are skipped here and refused by the root updater.
- Upgrading needs root, which the web app deliberately doesn't have. Clicking Upgrade writes the wanted version to
  <data>/update-request; the root-owned systemd unit tikmanager-update.path notices it and runs deploy/self-update.sh,
  which downloads that release, backs up code and database, installs it, restarts, rolls back if the new version doesn't
  start, and reports progress in /var/lib/tikmanager-update/status.json (root-owned; this service can only read it).
- Where updates come from is read by self-update.sh from the root-owned settings file only - never from anything the
  web app can change - so a compromised admin account can't make the server install someone else's code.
- Signed releases (MIN_SIGNED on): self-update.sh installs a release only if its .sig was made by a key in the installed
  deploy/release-signers. The maintainer signs each release on their own computer after GitHub builds it
  (tools/sign_release.py), so for a while a new release has no signature yet: it isn't offered until it has.
"""
import json
import os
import re
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

from version import __version__

CHECK_EVERY = 3600   # GitHub allows 60 unauthenticated requests an hour; this uses 2-3
SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?$")
USER_AGENT = f"TikManager/{__version__}"
CHANNELS = ("stable", "beta")
MIN_SIGNED = "4.42.0-beta.24"   # the first signed release (keep in step with deploy/self-update.sh)


def vtuple(v):
    """Sort key: 1.44.0-beta.1 < 1.44.0-beta.2 < 1.44.0 (a release comes after its betas). None if not a version."""
    m = SEMVER.match(str(v or "").strip())
    if not m:
        return None
    maj, mi, pa, beta = m.groups()
    return (int(maj), int(mi), int(pa), 0 if beta else 1, int(beta or 0))


def is_beta(v):
    return "-beta." in str(v or "")


def security_grade(fails, warns):
    """The server security check as a grade: 100 points, -20 per FAIL, -5 per WARN; any FAIL caps it at C, so a real
    problem can't hide behind lots of passes. A+ = nothing to fix or look at."""
    score = max(0, 100 - 20 * fails - 5 * warns)
    if fails:
        score = min(score, 79)
    grade = "A+" if not fails and not warns else "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {"score": score, "grade": grade}


class Updates:
    def __init__(self, settings):
        self.s = settings
        self.data = Path(settings.data_dir)
        self.request_file = self.data / "update-request"
        # written by the root updater in its own root-owned folder (never in ours, where links could be planted);
        # data/update-status.json is where versions before 1.1.1 wrote it, and dev mode reads it from there
        self.status_files = [Path("/var/lib/tikmanager-update/status.json"), self.data / "update-status.json"]
        # the read-only server security check (deploy/check.sh, run as root by tikmanager-check.service): results in the
        # root-owned folder; dev mode reads data/security.json. The web app can only ask for a run (an empty file).
        self.security_files = [Path("/var/lib/tikmanager-update/security.json"), self.data / "security.json"]
        self.security_request = self.data / "security-check-request"
        self.latest = {"version": None, "url": None, "notes": "", "checked_at": None, "error": None, "withdrawn": []}
        self.lock = threading.Lock()
        self.channel_store = None   # set by the server: (get, set) for the saved channel

    @property
    def channel(self):
        ch = self.channel_store[0]() if self.channel_store else "stable"
        return ch if ch in CHANNELS else "stable"

    def set_channel(self, ch):
        if ch not in CHANNELS:
            raise ValueError("The channel is stable or beta.")
        if self.channel_store:
            self.channel_store[1](ch)

    def withdrawn(self):
        """Versions pulled from RELEASES.json on the default branch: {"withdrawn": ["1.44.0-beta.1", ...]}. [] if none."""
        try:
            req = urllib.request.Request(f"https://raw.githubusercontent.com/{self.repo}/HEAD/RELEASES.json", headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read() or b"{}")
            return [str(v).lstrip("v") for v in data.get("withdrawn") or [] if vtuple(v)]
        except urllib.error.HTTPError as e:
            if e.code == 404:   # no file = nothing withdrawn
                return []
            raise

    @property
    def repo(self):
        return (getattr(self.s, "update_repo", "") or "").strip().strip("/")

    def supported(self):
        """One-click upgrade needs the root updater units the Linux installer sets up."""
        return os.name == "posix" and Path("/etc/systemd/system/tikmanager-update.path").exists()

    def _token(self):
        """A GitHub token raises the API limit from 60/hour (unauthenticated, per IP) to 5,000/hour - useful during fast
        beta iteration. Set TM_UPDATE_TOKEN (or settings.update_token); a read-only / public-repo token is plenty."""
        return (getattr(self.s, "update_token", "") or os.environ.get("TM_UPDATE_TOKEN", "") or "").strip()

    def _get(self, url):
        """A GitHub API call. Answers are kept with their ETag and asked for again conditionally: an unchanged answer
        (304) doesn't count against the 60-an-hour limit an installation without a token has."""
        headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
        tok = self._token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        cache = self.__dict__.setdefault("_etags", {})
        if url in cache:
            headers["If-None-Match"] = cache[url][0]
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read() or b"null")
                if r.headers.get("ETag"):
                    cache[url] = (r.headers["ETag"], data)
                return data
        except urllib.error.HTTPError as e:
            if e.code == 304 and url in cache:
                return cache[url][1]
            if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                reset = int(e.headers.get("X-RateLimit-Reset") or 0)
                mins = max(1, round((reset - time.time()) / 60)) if reset else None
                raise RuntimeError("GitHub's hourly limit for this server's address is used up"
                                   + (f" - it resets in about {mins} minutes" if mins else "")) from None
            raise

    def _tags(self):
        """Every tag name. Read from git's own list of the repository's refs (one request, whatever the number of tags,
        and not counted against the API limit); the API's tag pages are the fallback."""
        try:
            req = urllib.request.Request(f"https://github.com/{self.repo}.git/info/refs?service=git-upload-pack",
                                         headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as r:
                body = r.read(8_000_000).decode("utf-8", "replace")
            tags = sorted(set(re.findall(r"refs/tags/([^\s^]+)", body)))
            if tags:
                return tags
        except (OSError, ValueError):
            pass
        return self._api_tags()

    def _api_tags(self):
        """Every tag name - GitHub returns at most 100 per page, so read the pages until a short one (at most 10)."""
        out = []
        for page in range(1, 11):
            batch = self._get(f"https://api.github.com/repos/{self.repo}/tags?per_page=100&page={page}") or []
            out += [t.get("name") for t in batch if isinstance(t, dict)]
            if len(batch) < 100:
                break
        return out

    def downloads(self):
        """How many times each version's download file was fetched from GitHub (installs + one-click updates; the
        Release workflow publishes the files). [{version, beta, published, downloads}], newest first; cached an hour."""
        hit = getattr(self, "_dl", None)
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
        out = []
        if self.repo and re.fullmatch(r"[\w.-]+/[\w.-]+", self.repo):
            for page in (1, 2):
                batch = self._get(f"https://api.github.com/repos/{self.repo}/releases?per_page=100&page={page}") or []
                for r in batch if isinstance(batch, list) else []:
                    tag = str(r.get("tag_name") or "")
                    if not vtuple(tag):
                        continue
                    out.append({"version": tag.lstrip("v"), "beta": bool(r.get("prerelease")), "published": r.get("published_at"),
                                "downloads": sum(int(a.get("download_count") or 0) for a in r.get("assets") or [] if str(a.get("name", "")).endswith(".tar.gz"))})
                if len(batch) < 100:
                    break
        out.sort(key=lambda x: vtuple(x["version"]), reverse=True)
        self._dl = (time.time(), out)
        return out

    def check(self):
        if not self.repo or not re.fullmatch(r"[\w.-]+/[\w.-]+", self.repo):
            self.latest.update(error="No update repository configured (TM_UPDATE_REPO).", checked_at=time.time())
            return self.latest
        try:
            # the newest version is the highest vX.Y.Z tag (every version is tagged); a GitHub Release for that same
            # version only adds its notes - so a version pushed without a Release is never missed
            version = url = notes = None
            pulled = set(self.withdrawn())
            beta_ok = self.channel == "beta"
            tags = self._tags()
            # only the newest beta ever counts: an older one (e.g. one a later beta fixed) is never offered - not even
            # when the newest is withdrawn (then no beta is offered until a newer one is out)
            betas = [t for t in tags if vtuple(t) and is_beta(t)]
            newest_beta = max(betas, key=vtuple, default=None)
            pick = [t for t in tags if vtuple(t) and not is_beta(t)] + ([newest_beta] if beta_ok and newest_beta else [])
            best = max((t for t in pick if t.lstrip("v") not in pulled), key=vtuple, default=None)
            if best:
                version = best.lstrip("v")
                url = f"https://github.com/{self.repo}/blob/v{version}/CHANGELOG.md"
            try:
                rel = self._get(f"https://api.github.com/repos/{self.repo}/releases/latest")
                tag = str(rel.get("tag_name") or "")
                if (vtuple(tag) and tag.lstrip("v") not in pulled and (beta_ok or not is_beta(tag))
                        and (not version or vtuple(tag) >= vtuple(version))):
                    version, url, notes = rel["tag_name"].lstrip("v"), rel.get("html_url"), (rel.get("body") or "")[:4000]
            except urllib.error.HTTPError as e:
                if e.code != 404:   # 404 = no Release published: the tag is enough
                    raise
            self.latest.update(version=version, url=url, notes=notes or "", checked_at=time.time(), error=None, withdrawn=sorted(pulled),
                               signed=self._signed(version) if version else None)
        except Exception as e:  # noqa: BLE001 - offline, rate-limited...: try again later
            self.latest.update(checked_at=time.time(), error=f"Couldn't check for updates: {e}"[:200])
        return self.latest

    def _signed(self, version):
        """Whether the release has its signature yet: True / False, or None when there's no need (before MIN_SIGNED) or
        GitHub couldn't say (the root updater checks the signature itself either way)."""
        if vtuple(version) < vtuple(MIN_SIGNED):
            return None
        try:
            rel = self._get(f"https://api.github.com/repos/{self.repo}/releases/tags/v{version}") or {}
        except urllib.error.HTTPError as e:
            return False if e.code == 404 else None   # 404: the release isn't published yet
        except (OSError, RuntimeError, ValueError):
            return None
        return any(a.get("name") == f"tikmanager-{version}.tar.gz.sig" for a in rel.get("assets") or [])

    def installed(self):
        """When this version arrived (its version.py was written by the updater / installer) and, if the updater's last
        run put it there, the version it came from."""
        try:
            at = (Path(__file__).resolve().parent / "version.py").stat().st_mtime
        except OSError:
            at = None
        st = self.status()
        came = st.get("from") if st.get("state") == "done" and st.get("version") == __version__ and str(st.get("detail", "")).startswith("Upgraded") else None
        return {"installed_at": at, "upgraded_from": came}

    def info(self):
        cur, new = vtuple(__version__), vtuple(self.latest.get("version"))
        newer, waiting = bool(cur and new and new > cur), self.latest.get("signed") is False
        return {"version": __version__, "latest": self.latest.get("version"), "available": newer and not waiting, "awaiting_signature": newer and waiting,
                "channel": self.channel, "beta_installed": is_beta(__version__), "latest_beta": is_beta(self.latest.get("version")),
                "withdrawn_installed": __version__ in (self.latest.get("withdrawn") or []),
                "url": self.latest.get("url"), "notes": self.latest.get("notes"), "checked_at": self.latest.get("checked_at"),
                "error": self.latest.get("error"), "repo": self.repo, "supported": self.supported(), "status": self.status(),
                "security": self.security(), **self.installed()}

    def security_supported(self):
        return os.name == "posix" and Path("/etc/systemd/system/tikmanager-check.path").exists()

    def security(self):
        """Latest server security check: {at, fails, warns, results: [{status, section, text}], running, supported}."""
        out = {"supported": self.security_supported(), "running": self.security_request.exists()}
        for f in self.security_files:
            try:
                if f.stat().st_size > 512 * 1024:
                    continue
                d = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rows = [{"status": str(r.get("status"))[:8], "section": str(r.get("section"))[:60], "id": str(r.get("id") or "")[:40],
                     "text": str(r.get("text"))[:600]}
                    for r in (d.get("results") or [])[:200] if isinstance(r, dict)]
            out.update(at=d.get("at"), fails=int(d.get("fails") or 0), warns=int(d.get("warns") or 0), results=rows)
            out.update(security_grade(out["fails"], out["warns"]))
            break
        return out

    def request_security(self):
        if not self.security_supported():
            raise ValueError("The server security check needs a Linux installation made with deploy/install.sh (1.9.0 or later). "
                             "Run it by hand: sudo bash /opt/tikmanager/deploy/check.sh")
        if self.security_request.exists():
            raise ValueError("A security check is already running.")
        self.security_request.write_text("", encoding="utf-8")

    def status(self):
        st = {}
        for f in self.status_files:
            try:
                st = json.loads(f.read_text(encoding="utf-8"))
                break
            except (OSError, ValueError):
                continue
        if self.request_file.exists():
            st = {"state": "requested", "version": self.request_file.read_text(encoding="utf-8").strip()[:20], "detail": "Waiting for the updater to start"}
        return st

    def request(self, version):
        """Ask the root updater to install `version` (must be a newer released version)."""
        if not self.supported():
            raise ValueError("One-click upgrade needs a Linux installation made with deploy/install.sh. Upgrade manually (see README).")
        if not vtuple(version):
            raise ValueError("Pick a version like 1.2.3 or 1.2.3-beta.1.")
        if getattr(self.s, "update_check", True):   # a newer version may have come out since the last hourly check
            self.check()
        if self.latest.get("error"):
            # the check couldn't reach GitHub (rate-limited / offline): trust an explicit, newer-than-installed version
            # (the upgrade itself downloads the release archive, which isn't the rate-limited API)
            if not (vtuple(version) and vtuple(version) > vtuple(__version__)):
                raise ValueError(f"Couldn't check GitHub ({self.latest['error']}), and {version} isn't newer than the "
                                 f"installed {__version__}.")
        else:
            if self.latest.get("version") != version and vtuple(self.latest.get("version")) and vtuple(self.latest["version"]) > vtuple(version):
                raise ValueError(f"A newer version came out since the last check: {self.latest['version']}. The page now offers that one - "
                                 "click Upgrade now again to install it.")
            if self.latest.get("version") == version and self.latest.get("signed") is False:
                raise ValueError(f"{version} isn't signed yet - each release is signed shortly after it's published. Try again later.")
            if self.latest.get("version") != version or not self.info()["available"]:
                raise ValueError("That isn't the newest released version - check for updates first.")
        if self.status().get("state") in ("requested", "running"):
            raise ValueError("An upgrade is already in progress.")
        tmp = self.request_file.with_suffix(".tmp")
        tmp.write_text(version, encoding="utf-8")
        os.replace(tmp, self.request_file)   # the path unit fires on the final name only

    def loop(self):
        time.sleep(120)
        while True:
            try:
                if getattr(self.s, "update_check", True):
                    self.check()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            time.sleep(CHECK_EVERY)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="update-check").start()
