"""Building outlines, roads and car parks around a spot, from OpenStreetMap (its public Overpass service) - for the site plan
editor, so a campus can start from its real shapes. Asked only when a technician clicks Get shapes; only the coordinates and
a radius are sent, never a client's name. Data: (c) OpenStreetMap contributors, ODbL - the editor and 3D view say so."""
import json
import math
import threading
import urllib.parse
import urllib.request

from ipam import IpamError
from version import __version__

URL = "https://overpass-api.de/api/interpreter"
MAX_BYTES = 12_000_000
ROADS = {"motorway": 1400, "trunk": 1200, "primary": 1100, "secondary": 900, "tertiary": 800, "residential": 700, "unclassified": 600,
         "service": 500, "living_street": 500}
PATHS = {"footway", "path", "pedestrian", "cycleway", "steps"}
_lock = threading.Lock()   # one question at a time: it's a shared, free service


def _spot(d):
    try:
        lat, lon = float(d["lat"]), float(d["lon"])
    except (TypeError, ValueError, KeyError):
        raise IpamError("Look up the address first.") from None
    if not (-85 <= lat <= 85 and -180 <= lon <= 180):
        raise IpamError("Those coordinates aren't on the map.")
    return lat, lon


def parse(data, origin):
    """Overpass JSON -> shapes in cm from `origin` (x east, y south)."""
    lat0, lon0 = origin
    kx, ky = 11132000 * math.cos(math.radians(lat0)), 11113200

    def line(geom):
        return [[round((p["lon"] - lon0) * kx), round((lat0 - p["lat"]) * ky)] for p in geom or [] if p]

    def whole(v):
        try:
            return max(1, min(200, int(float(v))))
        except (TypeError, ValueError):
            return None
    blds, feats = [], []
    for e in data.get("elements") or []:
        t = e.get("tags") or {}
        geom = e.get("geometry")
        if e.get("type") == "relation":   # a building with a courtyard: its outer wall, when that's one closed line
            outer = [m for m in e.get("members") or [] if m.get("role") == "outer"]
            geom = outer[0].get("geometry") if len(outer) == 1 else None
        pts = line(geom)
        if len(pts) < 2:
            continue
        closed = len(pts) > 3 and pts[0] == pts[-1]
        name = str(t.get("name") or "")[:80]
        if t.get("building") and closed:
            addr = " ".join(x for x in (t.get("addr:housenumber"), t.get("addr:street")) if x)
            blds.append({"osm": f"{e['type'][0]}{e.get('id')}", "name": name, "address": addr[:200], "floors": whole(t.get("building:levels")), "pts": pts[:-1]})
        elif t.get("amenity") == "parking" and closed:
            feats.append({"kind": "parking", "name": name, "pts": pts[:-1][:300]})
        elif t.get("highway") in ROADS:
            feats.append({"kind": "road", "name": name, "pts": pts[:300], "width": ROADS[t["highway"]]})
        elif t.get("highway") in PATHS and t.get("area") != "yes":
            feats.append({"kind": "path", "name": name, "pts": pts[:300], "width": 200})
    return {"buildings": blds[:400], "features": feats[:300]}


def fetch(origin, around, radius):
    o, (lat, lon) = _spot(origin), _spot(around)
    try:
        r = max(30, min(600, int(radius or 150)))
    except (TypeError, ValueError):
        r = 150
    a = f"(around:{r},{lat:.6f},{lon:.6f})"
    q = (f'[out:json][timeout:40];(way{a}["building"];relation{a}["building"];way{a}["amenity"="parking"];way{a}["highway"];);out tags geom 900;')
    req = urllib.request.Request(URL, data=urllib.parse.urlencode({"data": q}).encode(),
                                 headers={"User-Agent": f"TikManager/{__version__} (self-hosted MikroTik controller)"})
    if not _lock.acquire(timeout=5):
        raise IpamError("Someone else is getting shapes right now - try again in a minute.")
    try:
        with urllib.request.urlopen(req, timeout=50) as resp:
            raw = resp.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise IpamError("That's too much map - pick a smaller area.")
        data = json.loads(raw)
    except (OSError, ValueError) as e:
        raise IpamError(f"OpenStreetMap didn't answer ({e}). It's a free service that's busy at times - try again in a minute, or draw the outline yourself.") from None
    finally:
        _lock.release()
    return parse(data, o)
