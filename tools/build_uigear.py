"""Rebuild static/uigear.js (the Ubiquiti models offered when placing equipment) from Ubiquiti's public product list:
    curl -sLo public.json https://static.ui.com/fingerprint/ui/public.json && python tools/build_uigear.py public.json
Only product names are kept, sorted under the equipment kinds of static/fixtures.js."""
import json
import pathlib
import re
import sys

KIND = {"access-point": "ap", "camera": "camera", "switch": "switch", "router": "router", "gateway": "router", "console": "router", "modem": "modem",
        "card-reader": "reader", "access-hub": "access_panel", "intercom": "intercom", "doorlock": "lock", "chime": "siren", "alarm": "alarm_panel",
        "audio": "speaker", "viewer": "display", "phone": "phone", "light": "light", "antenna": "antenna", "radio": "antenna", "bridge": "antenna",
        "mesh-point": "ap", "sensor": "sensor", "power-supply": "power", "nas": "other", "olt": "switch", "network-server-host": "other"}
NAMED = [(r"doorbell|intercom", "intercom"), (r"smoke", "smoke"), (r"motion sensor|superlink entry|glassbreak|environment|air quality|protect sensor", "sensor"),
         (r"keypad", "keypad"), (r"siren", "siren"), (r"ev station", "ev"), (r"(door|gate|elevator|access|retrofit) hub|access ultra", "access_panel"),
         (r"^ufiber|fiber (nano|loco|instant|wifi|xg|xgs|active)", "ont"), (r"lte|u5g", "cell"), (r"floodlight|led panel", "light"),
         (r"superlink.*gateway|alarmhub", "alarm_panel"), (r"viewport|display", "display")]
SKIP = re.compile(r"unknown|keyfob|access card|\bfob\b|wizard|army knife|hosting|self hosted|surge|compliance|wifi system|^uos server", re.I)

out = {}
for d in json.load(open(sys.argv[1], encoding="utf-8"))["devices"]:
    line, name = d["line"]["name"], re.sub(r"\s+", " ", d["product"]["name"]).strip()
    if SKIP.search(name) or line in ("Unknown", "WiFiMan"):
        continue
    full = name if name.lower().startswith(line.lower().split()[0]) else f"{line} {name}"
    full = re.sub(r"^(UniFi \w+) \1", r"\1", full)
    full = re.sub(r"\b(Protect|Access|Connect|LED|LTE|Talk) \1\b", r"\1", full).replace("UFiber Fiber", "UFiber")
    kind = next((k for rx, k in NAMED if re.search(rx, full, re.I)), None) or KIND.get(d.get("deviceType"))
    if kind:
        out.setdefault(kind, set()).add(full)
lines = ["// Ubiquiti product names by equipment kind (fixtures.js) - made by tools/build_uigear.py, don't edit by hand.", "window.UiGear = {"]
lines += [f"  {k}: {json.dumps(sorted(v, key=str.lower))}," for k, v in sorted(out.items())]
pathlib.Path(__file__).resolve().parent.parent.joinpath("static", "uigear.js").write_text("\n".join(lines) + "\n};\n", encoding="utf-8")
print({k: len(v) for k, v in out.items()}, sum(map(len, out.values())))
