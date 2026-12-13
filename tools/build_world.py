"""Build the world data for Diagnostics > Traceroute from public-domain Natural Earth files:
  static/map/world.json  the globe: country shapes, state / province lines, cities to label
  static/map/codes.json  where a router probably is: airport and city names used in router names ("lax1", "frankfurt"),
                         and the middle of each country for addresses where only the country is known

Run this only to rebuild or refresh that data; the server never downloads anything.

  https://github.com/nvkelso/natural-earth-vector/tree/master/geojson
    ne_50m_admin_0_countries, ne_50m_admin_1_states_provinces_lines, ne_10m_populated_places_simple, ne_10m_airports (.geojson)

    python tools/build_world.py <folder with those four files>

Shapes use the same format as build_map.py: [x0, y0, dx1, dy1, ...] in 1/1000 degree.
"""
import json
import re
import sys
import unicodedata
from pathlib import Path

from build_map import OUT, encode, lines, load, rings

# Names carriers use that aren't airport codes or plain city names: data-center towns, metro codes, start of CLLI codes
ALIASES = {"ashburn": ("Ashburn", "US", 39.04, -77.49), "ash": "ashburn", "asbn": "ashburn", "asbnva": "ashburn", "iad": "ashburn", "nyc": "newyork", "nycm": "newyork",
           "nycmny": "newyork", "chi": "chicago", "chcg": "chicago", "chcgil": "chicago", "ord": "chicago", "dal": "dallas", "dfw": "dallas", "dlls": "dallas", "dllstx": "dallas",
           "lsan": "losangeles", "lsanca": "losangeles", "lax": "losangeles", "sttl": "seattle", "sttlwa": "seattle", "sea": "seattle", "snjs": "sanjose", "snjsca": "sanjose",
           "sjc": "sanjose", "sanjose": ("San Jose", "US", 37.34, -121.89), "pao": "paloalto", "plal": "paloalto", "paloalto": ("Palo Alto", "US", 37.44, -122.14),
           "sntc": "santaclara", "santaclara": ("Santa Clara", "US", 37.35, -121.96), "atln": "atlanta", "atlnga": "atlanta", "miam": "miami", "miamfl": "miami",
           "dnvr": "denver", "dnvrco": "denver", "phnx": "phoenix", "kscy": "kansascity", "hstn": "houston", "hstntx": "houston", "bstn": "boston", "nwrk": "newark",
           "ewr": "newark", "newark": ("Newark", "US", 40.74, -74.17), "phla": "philadelphia", "washdc": "washington", "wdc": "washington", "washington": ("Washington", "US", 38.9, -77.04), "stls": "stlouis", "stlouis": ("St. Louis", "US", 38.63, -90.2),
           "mpls": None, "slkc": "saltlakecity", "ptld": "portland", "portland": ("Portland", "US", 45.52, -122.68), "lsvg": "lasvegas", "toro": "toronto", "tor": "toronto", "mtl": "montreal", "ams": "amsterdam",
           "fra": "frankfurt", "ffm": "frankfurt", "lon": "london", "ldn": "london", "lhr": "london", "par": "paris", "cdg": "paris", "mil": "milan", "sto": "stockholm", "cph": "copenhagen",
           "mad": "madrid", "dub": "dublin", "waw": "warsaw", "prg": "prague", "vie": "vienna", "zrh": "zurich", "mrs": "marseille", "tok": "tokyo", "tyo": "tokyo", "nrt": "tokyo", "hnd": "tokyo",
           "osa": "osaka", "sel": "seoul", "icn": "seoul", "sin": "singapore", "sgp": "singapore", "hkg": "hongkong", "hongkong": ("Hong Kong", "HK", 22.32, 114.17), "syd": "sydney",
           "mel": "melbourne", "gru": "saopaulo", "sao": "saopaulo", "eze": "buenosaires", "jnb": "johannesburg", "bom": "mumbai", "maa": "chennai", "del": "delhi", "dxb": "dubai"}


def plain(s):
    return re.sub(r"[^a-z]", "", unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower())


def main(src):
    src = Path(src)
    world = {"countries": [], "lines": [], "cities": []}
    centers = {}
    for f in load(src, "ne_50m_admin_0_countries"):
        p = f["properties"]
        shapes = [e for e in (encode(r, 0.07, True) for r in rings(f["geometry"])) if e]
        if shapes:
            world["countries"].append({"n": p["NAME"], "x": round(p["LABEL_X"], 1), "y": round(p["LABEL_Y"], 1), "r": p.get("LABELRANK") or 5, "s": shapes})
        cc = p.get("ISO_A2_EH")
        if cc and cc != "-99":
            centers.setdefault(cc, [p["NAME"], round(p["LABEL_Y"], 2), round(p["LABEL_X"], 2)])
    for f in load(src, "ne_50m_admin_1_states_provinces_lines"):
        world["lines"] += [e for e in (encode(ln, 0.05, False) for ln in lines(f["geometry"])) if e]
    cities = {}
    places = sorted(load(src, "ne_10m_populated_places_simple"), key=lambda f: -(f["properties"].get("pop_max") or 0))
    for f in places:
        p, (x, y) = f["properties"], f["geometry"]["coordinates"]
        pop = p.get("pop_max") or 0
        name, cc = p.get("name") or "", p.get("iso_a2") or ""
        if pop >= 250_000 or p.get("adm0cap"):
            world["cities"].append([name, round(x, 2), round(y, 2), 0 if pop >= 5_000_000 else 1 if pop >= 1_500_000 else 2 if pop >= 600_000 else 3])
        key = plain(name)
        if len(key) >= 5 and pop >= 150_000:
            cities.setdefault(key, [name, cc, round(y, 2), round(x, 2)])
    codes = {}
    for f in load(src, "ne_10m_airports"):
        p, (x, y) = f["properties"], f["geometry"]["coordinates"]
        code = (p.get("iata_code") or "").lower()
        if len(code) == 3 and "military" not in (p.get("type") or ""):
            near = [q for q in places[:3000] if abs(q["geometry"]["coordinates"][0] - x) < 0.6 and abs(q["geometry"]["coordinates"][1] - y) < 0.45]
            city = near[0]["properties"] if near else {}   # named after the biggest city it serves (places are sorted by size)
            codes[code] = [city.get("name") or p.get("name") or code.upper(), city.get("iso_a2") or "", round(y, 2), round(x, 2)]
    for k, v in ALIASES.items():
        if isinstance(v, tuple):
            cities[k] = list(v)
    for k, v in ALIASES.items():
        if isinstance(v, str):
            if v in cities:
                codes[k] = cities[v]
            elif k in codes:   # the airport itself is close enough (its city goes by another name in Natural Earth)
                cities[v] = codes[k]
            else:
                sys.exit(f"alias {k}: no city {v}")
    for name, data in (("world", world), ("codes", {"codes": codes, "cities": cities, "countries": centers})):
        path = OUT / f"{name}.json"
        path.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False), encoding="utf-8", newline="\n")
        print(f"{path.name}: {path.stat().st_size // 1024} KB " + ", ".join(f"{k} {len(v)}" for k, v in data.items()))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
