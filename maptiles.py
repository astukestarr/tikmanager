"""Street maps for the Locations globe: map squares (tiles) from OpenStreetMap - or another tile service an administrator
picks - fetched by this server and kept on disk, so the browser only ever loads from TikManager and the page's strict CSP
stays as it is. Only a square's numbers (zoom / x / y) go to the tile service, never a client's name; they do show which
area is being looked at. OpenStreetMap's tile policy asks for an identifying User-Agent, caching and attribution: each
square is fetched once and kept for KEEP_DAYS, and the map credits OpenStreetMap. Data (c) OpenStreetMap contributors, ODbL.
"""
import hashlib
import ipaddress
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from version import __version__

DEFAULT = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
MAX_Z = 19
KEEP_DAYS = 30
MAX_MB = 400            # the cache is trimmed (oldest first) past this
MAX_TILE = 1_500_000    # bytes - a map square is tens of KB
# OpenStreetMap forbids bulk downloading: fetches (cache misses) are budgeted, per person and for the whole server
RATE, BURST = 6.0, 120          # whole server: squares a second, and how many may come at once (a fresh view is ~40)
USER_RATE, USER_BURST = 3.0, 80   # one person
DAILY = 25_000                    # squares fetched a day, at most
TRIM_BYTES = 25_000_000           # trim the cache after this much is written
UA = f"TikManager/{__version__} (self-hosted MikroTik controller; Locations map)"
MAGIC = ((b"\x89PNG", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"RIFF", "image/webp"))


class _Redirected(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        raise _Redirected()


class TileError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


class MapTiles:
    def __init__(self, db, data_dir):
        self.db = db
        self.root = os.path.join(str(data_dir), "maptiles")
        self.gate = threading.Semaphore(4)   # a handful of fetches at a time - it's a shared, free service
        self.written = 0
        self.trimming = False
        self.lock = threading.Lock()
        self.buckets = {}   # who -> [tokens, last time]; None = the whole server
        self.day = [time.strftime("%Y-%m-%d"), 0]
        # never follow a redirect: the address that was checked is the only one fetched
        self.opener = urllib.request.build_opener(_NoRedirect)
        threading.Thread(target=self.trim, daemon=True, name="maptiles-trim").start()

    # --- which service ------------------------------------------------------------------------------------------
    def source(self):
        """The tile address template in use, or "" when street maps are turned off."""
        v = (self.db.setting("map_tiles", "") or "").strip()
        return "" if v == "off" else (v or DEFAULT)

    def public(self):
        v = (self.db.setting("map_tiles", "") or "").strip()
        return {"map_tiles": "off" if v == "off" else ("custom" if v else "osm"), "map_tiles_url": v if v not in ("", "off") else ""}

    def set_source(self, choice, url, admin):
        """choice: osm | off | custom (custom needs an administrator: the server will fetch from that address)."""
        if choice == "osm":
            self.db.set_setting("map_tiles", "")
        elif choice == "off":
            self.db.set_setting("map_tiles", "off")
        elif choice == "custom":
            if not admin:
                raise TileError(403, "Only an administrator can point the map at another tile service.")
            self.db.set_setting("map_tiles", self.check_url(url))
        else:
            raise TileError(400, "Pick OpenStreetMap, another tile service, or off.")
        return self.public()

    @staticmethod
    def check_url(url):
        url = str(url or "").strip()
        if len(url) > 300 or not all(k in url for k in ("{z}", "{x}", "{y}")):
            raise TileError(400, "A tile address has {z}, {x} and {y} in it - e.g. https://tile.example.com/{z}/{x}/{y}.png")
        u = urllib.parse.urlsplit(url.replace("{z}", "0").replace("{x}", "0").replace("{y}", "0"))
        host = (u.hostname or "").lower()
        if u.scheme != "https" or not host or u.username or u.password:
            raise TileError(400, "The tile address has to start with https:// and name a server.")
        if host == "localhost" or host.endswith((".local", ".internal", ".lan")):
            raise TileError(400, "The tile service has to be on the internet, not on this network.")
        try:   # every address the name points at has to be a public one - the server fetches from it
            addrs = {i[4][0] for i in socket.getaddrinfo(host, u.port or 443, proto=socket.IPPROTO_TCP)}
        except OSError:
            raise TileError(400, f"{host} couldn't be found.") from None
        if any(not ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs):
            raise TileError(400, "The tile service has to be on the internet, not on this network.")
        return url

    # --- one map square ----------------------------------------------------------------------------------------
    def _spend(self, who):
        """Take one fetch from the budgets (the whole server's and this person's), or refuse."""
        now = time.time()
        with self.lock:
            today = time.strftime("%Y-%m-%d")
            if self.day[0] != today:
                self.day = [today, 0]
            if self.day[1] >= DAILY:
                raise TileError(429, "The map has fetched as much as it may today - zoomed-in squares come back tomorrow.")
            if len(self.buckets) > 5000:
                self.buckets.clear()
            take = []
            for key, rate, burst in ((None, RATE, BURST), (who, USER_RATE, USER_BURST)):
                b = self.buckets.setdefault(key, [burst, now])
                b[0] = min(burst, b[0] + (now - b[1]) * rate); b[1] = now
                if b[0] < 1:
                    raise TileError(429, "The map is loading a lot at once - give it a moment.")
                take.append(b)
            for b in take:
                b[0] -= 1
            self.day[1] += 1

    def get(self, z, x, y, who=""):
        """(bytes, content type) for one square, from the disk cache or the tile service."""
        src = self.source()
        if not src:
            raise TileError(404, "Street maps are turned off (IPAM > Settings).")
        if not (0 <= z <= MAX_Z and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
            raise TileError(404, "No such map square.")
        folder = os.path.join(self.root, hashlib.sha1(src.encode()).hexdigest()[:10], str(z), str(x))
        path = os.path.join(folder, str(y))
        stale = None
        try:
            st = os.stat(path)
            with open(path, "rb") as f:
                data = f.read()
            if time.time() - st.st_mtime < KEEP_DAYS * 86400:
                return data, self._type(data)
            stale = data   # past its time: fetched again, but still good if the service can't answer
        except OSError:
            pass
        try:
            return self._fetch(src, z, x, y, folder, path, who)
        except TileError:
            if stale and self._type(stale):
                return stale, self._type(stale)
            raise

    def _fetch(self, src, z, x, y, folder, path, who):
        self._spend(who)
        url = src.replace("{z}", str(z)).replace("{x}", str(x)).replace("{y}", str(y))
        if not self.gate.acquire(timeout=20):
            raise TileError(503, "The map is busy - try again in a moment.")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "image/png,image/jpeg,image/webp,*/*;q=0.5"})
            with self.opener.open(req, timeout=15) as r:
                data = r.read(MAX_TILE + 1)
        except urllib.error.HTTPError as e:
            raise TileError(404 if e.code == 404 else 502, f"The tile service answered {e.code}.") from None
        except _Redirected:
            raise TileError(502, "The tile service sent the map somewhere else - TikManager doesn't follow that.") from None
        except (OSError, ValueError) as e:
            raise TileError(502, f"The tile service couldn't be reached: {e}"[:200]) from None
        finally:
            self.gate.release()
        ctype = self._type(data)
        if len(data) > MAX_TILE or not ctype:
            raise TileError(502, "The tile service didn't send a picture.")
        try:
            os.makedirs(folder, exist_ok=True)
            tmp = f"{path}.{threading.get_ident()}.tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
            with self.lock:
                self.written += len(data)
                trim = self.written >= TRIM_BYTES and not self.trimming
                if trim:
                    self.written, self.trimming = 0, True
            if trim:
                threading.Thread(target=self.trim, daemon=True, name="maptiles-trim").start()
        except OSError:
            pass   # a full disk never stops the map showing
        return data, ctype

    @staticmethod
    def _type(data):
        return next((t for m, t in MAGIC if data[:len(m)] == m), None)

    def trim(self):
        """Drop squares older than KEEP_DAYS, then the oldest until the cache is under MAX_MB."""
        try:
            self._trim()
        finally:
            self.trimming = False

    def _trim(self):
        files, total, cut = [], 0, time.time() - KEEP_DAYS * 86400
        for dirpath, _dirs, names in os.walk(self.root):
            for n in names:
                p = os.path.join(dirpath, n)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_mtime < cut or n.endswith(".tmp"):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                    continue
                files.append((st.st_mtime, st.st_size, p))
                total += st.st_size
        files.sort()
        for _m, size, p in files:
            if total <= MAX_MB * 1_000_000:
                break
            try:
                os.remove(p)
                total -= size
            except OSError:
                pass
