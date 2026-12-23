"""Guest networks (Router Wizard > Guest network) and the Front desk page.

A guest network is built the same way on each of a client's chosen MikroTiks (RouterOS.guest_apply): its own bridge
`tm-guest<id>` with a guest SSID on the router's own radios and/or a VLAN for other access points, its own subnet and
DHCP, firewall rules so guests reach only the internet (not the LAN, not the router), per-guest and total speed limits,
and optionally a click-through splash page (RouterOS hotspot, "trial" login) designed here. Everything on the router
carries the comment `TikManager Guest #<id>` or the `tm-guest<id>` name, so removing it takes away exactly that.

The splash page: TikManager renders it from the design (render()) and each router downloads it from TikManager's public
address (/guest-pages/<id>/<signature>/<file> - unauthenticated, the files are what any guest sees anyway).

Front desk: game consoles, smart TVs and the like can't click through a splash page. Staff with the Front desk
permission (client role, or a technician) see the devices on the guest network now and let one through by its MAC
(a hotspot IP binding of type "bypassed") for a while or until removed. Passes are kept here (table guest_passes) and
put back whenever the network is re-applied; expired ones are taken off by the sweep.

UniFi access points: a guest network with a VLAN can also be broadcast from the client's UniFi sites (ubnt.guest_ssid):
the same SSID, with client isolation, tagged with the guest VLAN - so UniFi guests land on the MikroTik's guest network
(subnet, firewall, speed limits, splash page and front desk all apply). The switches in between must carry the VLAN.

The guest Wi-Fi password is sealed with the vault; the API only says whether one is set. The one place it's shown is
the printable sign (sign(): the name, the password and a QR code phones join with), because that's what the sign is for -
opening one is audit-logged.

Scheduled password changes (rotate*): weekly or monthly at a set hour, TikManager makes a new easy-to-type password
(three words and a number), puts it on the routers and UniFi sites like any change, and emails it - with a printable
sign attached - to the people listed (the front desk), so the signs on the wall can be swapped the same day.
"""
import html
import ipaddress
import json
import re
import threading
import time
import secrets
import traceback
from pathlib import Path

import qrgen
from reportsched import describe as _describe, next_run

TUNNEL = ipaddress.ip_network("10.77.0.0/16")   # TikManager's own tunnel range
SESSIONS = {"1h": "1 hour", "4h": "4 hours", "1d": "1 day", "7d": "7 days"}
PASS_HOURS = {4: "4 hours", 24: "1 day", 72: "3 days", 168: "1 week", 0: "Until removed"}
COLOR = re.compile(r"#[0-9a-fA-F]{6}")
MAC = re.compile(r"([0-9A-F]{2}:){5}[0-9A-F]{2}")
IFNAME = re.compile(r"[A-Za-z0-9._-]{1,40}")
LOGO = re.compile(r"data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+")
DEFAULT_SPLASH = {"title": "Welcome", "text": "Free Wi-Fi for our guests. Please be considerate - no streaming of large files.",
                  "terms": "By connecting you agree to use this network lawfully and not to attack, disrupt or misuse it or other "
                           "people's devices. The network is provided as-is and may be monitored or stopped at any time.",
                  "button": "Connect", "bg": "#f3f5f8", "accent": "#2563eb", "logo": ""}
# a hint of what a device is, from its maker's MAC prefix or its name - so the front desk finds the console
MAKERS = {"Microsoft (Xbox?)": "7C:ED:8D 98:5F:D3 60:45:BD 30:59:B7 C8:3F:26", "Sony (PlayStation?)": "00:D9:D1 70:9E:29 BC:60:A7 F8:46:1C A8:E3:EE 00:04:1F",
          "Nintendo": "98:B6:E9 04:03:D6 7C:BB:8A E8:4E:CE 00:1F:32 DC:68:EB", "Roku": "B0:A7:37 DC:3A:5E CC:6D:A0 D8:31:34 AC:3A:7A",
          "Amazon (Fire TV / Echo?)": "F0:27:2D 74:C2:46 44:65:0D 68:37:E9 FC:65:DE", "Apple": "F0:18:98 A4:83:E7 3C:22:FB"}
OUI = {p: k for k, v in MAKERS.items() for p in v.split()}
CONSOLE = re.compile(r"xbox|playstation|\bps[345]\b|ps[345]-|nintendo|switch|roku|fire-?tv|chromecast|apple-?tv|\btv\b|-tv|tv-|smart-?tv|bravia|vizio|"
                     r"samsung-tv|lg-?webos|echo|alexa|sonos", re.I)


class GuestError(Exception):
    pass


SIGN_CSS = Path(__file__).resolve().parent / "static" / "sign.css"

# short, common, unambiguous words - a guest types the password on a phone or reads it off a sign
WORDS = """apple acorn amber anchor apron arrow aspen autumn badge bagel bamboo banjo basil beach beacon berry birch biscuit
blossom bonbon breeze brook bubble butter cactus candle canoe canyon carrot cedar cherry cider citrus clover cobalt cocoa comet
coral cotton cricket crystal daisy dolphin dune eagle ember falcon feather fern fiddle flint forest fossil fudge galaxy garden
ginger glacier grape harbor hazel honey island ivory jasmine jelly kayak kettle kiwi lagoon lantern lemon lily lotus mango maple
meadow melon mint mocha moon muffin nectar noodle oasis ocean olive orchid otter panda papaya peach pebble pepper pine pixel plum
pony poppy puffin quartz rain raven reef river robin rocket saffron sage sail salmon sequoia shell sierra silver sky sparrow
spruce star storm sugar summit sun sunset swan tango thistle tiger tulip tundra velvet violet walnut willow winter zebra""".split()
EMAILS = re.compile(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+")


def new_password():
    """e.g. maple-river-comet-42: about 27 bits from the words + 7 from the number; changed on a schedule, and it's a guest network."""
    return "-".join(secrets.choice(WORDS) for _ in range(3)) + f"-{secrets.randbelow(90) + 10}"


def _clean(s, n):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s or "")).strip()[:n]


def _t(s):
    """Text for a hotspot page: HTML-escaped, and $ escaped too - RouterOS would read "$(...)" as one of its variables."""
    return html.escape(s).replace("$", "&#36;")


def clean_splash(sp, logo=True):
    """A splash design with only the known fields, each checked - for the designer and for designs from the community
    library (which can't carry anything else into the page; render() escapes the text). logo=False drops the logo."""
    sp = sp if isinstance(sp, dict) else {}
    out = {k: _clean(sp.get(k, DEFAULT_SPLASH[k]), n) for k, n in (("title", 80), ("text", 600), ("terms", 3000), ("button", 30))}
    for k in ("bg", "accent"):
        out[k] = sp.get(k) if COLOR.fullmatch(str(sp.get(k) or "")) else DEFAULT_SPLASH[k]
    pic = str(sp.get("logo") or "") if logo else ""
    if pic and (not LOGO.fullmatch(pic) or len(pic) > 300_000):
        raise GuestError("The logo must be a PNG or JPEG picture under about 200 KB.")
    out["logo"] = pic
    return out


def render(sp, logo=True):
    """The splash page files from a design: {file name: html}. Hotspot variables ($(...)) are filled in by the router."""
    sp = {**DEFAULT_SPLASH, **(sp or {})}
    css = (f"*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
           f"background:{sp['bg']};font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#1f2937;padding:16px}}"
           f".card{{background:#fff;max-width:420px;width:100%;border-radius:14px;padding:28px 24px;box-shadow:0 6px 24px rgba(0,0,0,.12);text-align:center}}"
           f".logo{{max-width:220px;max-height:90px;margin:0 auto 12px;display:block}}h1{{font-size:24px;margin:0 0 8px}}"
           f"p{{margin:0 0 16px;color:#4b5563}}.err{{color:#b91c1c}}details{{text-align:left;font-size:13px;color:#4b5563;margin:0 0 12px}}"
           f"summary{{cursor:pointer;color:{sp['accent']}}}label{{display:block;text-align:left;font-size:14px;margin:0 0 16px}}"
           f"button,.btn{{display:inline-block;width:100%;border:0;border-radius:10px;padding:12px;font-size:17px;font-weight:600;"
           f"background:{sp['accent']};color:#fff;cursor:pointer;text-decoration:none}}")
    head = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{_t(sp["title"])}</title><style>{css}</style>')
    img = f'<img class="logo" src="{sp["logo"]}" alt="">' if logo and sp.get("logo") and LOGO.fullmatch(sp["logo"]) else ""
    text = "".join(f"<p>{_t(x)}</p>" for x in sp["text"].split("\n") if x.strip())
    terms = ""
    if sp["terms"].strip():
        terms = ('<details><summary>Terms of use</summary>' + "".join(f"<p>{_t(x)}</p>" for x in sp["terms"].split("\n") if x.strip()) +
                 '</details><label><input type="checkbox" required> I agree to the terms of use</label>')
    page = lambda body, extra="": f"{head}{extra}</head><body><main class=\"card\">{img}{body}</main></body></html>"
    return {
        "login.html": page(f'<h1>{_t(sp["title"])}</h1>{text}$(if error)<p class="err">$(error)</p>$(endif)'
                           f'<form action="$(link-login-only)" method="get"><input type="hidden" name="dst" value="$(link-orig)">'
                           f'<input type="hidden" name="username" value="T-$(mac-esc)">{terms}<button type="submit">{_t(sp["button"])}</button></form>'),
        "alogin.html": page("<h1>You're online</h1><p>Enjoy your stay.</p>", '<meta http-equiv="refresh" content="2; url=$(link-redirect)">'),
        "rlogin.html": page("<p>One moment…</p>", '<meta http-equiv="refresh" content="0; url=$(link-redirect)">'),
        "redirect.html": page("<p>One moment…</p>", '<meta http-equiv="refresh" content="0; url=$(link-redirect)">'),
        "status.html": page("<h1>You're online</h1>$(if session-time-left)<p>Time left: $(session-time-left)</p>$(endif)"
                            '<a class="btn" href="$(link-logout)">Disconnect</a>'),
        "logout.html": page("<h1>You're disconnected</h1><p>Thanks for visiting.</p>"
                            '<a class="btn" href="$(link-login)">Connect again</a>'),
        "error.html": page('<h1>Something went wrong</h1><p class="err">$(error)</p><a class="btn" href="$(link-login)">Try again</a>'),
    }


def preview(sp):
    """login.html as a guest sees it, for the designer (hotspot variables taken out)."""
    s = render(sp)["login.html"]
    s = re.sub(r"\$\(if error\).*?\$\(endif\)", "", s)
    return re.sub(r"\$\([a-z-]+\)", "", s).replace('action=""', 'action="#"')


def maker(mac, name):
    if name and CONSOLE.search(name):
        return "console / TV"
    m = (mac or "").upper()
    if m[:8] in OUI:
        return OUI[m[:8]]
    if len(m) >= 2 and m[1] in "26AE":
        return "phone / laptop (private address)"
    return ""


class GuestNets:
    def __init__(self, db, client_for, vault, page_url, unifi=None, net_error=Exception):
        self.db, self.client_for, self.vault, self.page_url = db, client_for, vault, page_url
        self.unifi, self.net_error = unifi, net_error
        self.busy = set()
        self.lock = threading.Lock()

    # --- settings ---------------------------------------------------------------------------------------------------
    def validate(self, b, has_psk=False):
        org = int(b.get("org_id") or 0)
        if not self.db.one("SELECT 1 FROM orgs WHERE id=?", (org,)):
            raise GuestError("Pick a client.")
        name = _clean(b.get("name"), 60)
        if not name:
            raise GuestError("Give the guest network a name (for you - e.g. Lobby guest Wi-Fi).")
        gw = "unifi" if b.get("gateway") == "unifi" else "mikrotik"   # unifi: each UniFi site's gateway runs it - no MikroTik involved
        wifi, vlan = bool(b.get("wifi")) and gw == "mikrotik", int(b.get("vlan") or 0)
        if gw == "unifi" and not 2 <= vlan <= 4009:
            raise GuestError("A guest network on UniFi gateways needs its own VLAN ID, between 2 and 4009 (UniFi's limit).")
        if not wifi and not vlan:
            raise GuestError("Put the guest network on the router's own Wi-Fi, on a VLAN for other access points, or both.")
        if vlan and not 2 <= vlan <= 4094:
            raise GuestError("The VLAN ID must be between 2 and 4094.")
        parent = _clean(b.get("vlan_parent") or "bridge", 40)
        if vlan and not IFNAME.fullmatch(parent):
            raise GuestError("The VLAN's interface must be an interface name such as bridge or ether2.")
        usites = sorted({str(x) for x in (b.get("unifi_sites") or [])})
        if usites:
            ok = {r["id"] for r in self.db.q(f"SELECT s.id FROM net_sites s JOIN net_accounts a ON a.id=s.account_id WHERE a.kind='unifi' AND s.org_id=? "
                                             f"AND s.id IN ({','.join('?' * len(usites))})", (org, *usites))}
            if ok != set(usites):
                raise GuestError("Every UniFi site must be one of this client's UniFi sites.")
            if not vlan:
                raise GuestError("UniFi access points carry the guest network on its VLAN - turn on the guest VLAN.")
        elif gw == "unifi":
            raise GuestError("Pick the UniFi sites whose gateways run the guest network.")
        ssid = _clean(b.get("ssid"), 32)
        if (wifi or usites) and not ssid:
            raise GuestError("Give the guest Wi-Fi a name (SSID).")
        security = "psk" if b.get("security") == "psk" else "open"
        pw = str(b.get("password") or "")
        if security == "psk" and (wifi or usites):
            if pw and not (8 <= len(pw) <= 63 and all(32 <= ord(c) < 127 for c in pw)):
                raise GuestError("The Wi-Fi password must be 8-63 ordinary characters (letters, digits, punctuation).")
            if not pw and not has_psk:
                raise GuestError("Type the guest Wi-Fi password (or make the guest Wi-Fi open).")
        try:
            net = ipaddress.ip_network(str(b.get("subnet") or "").strip(), strict=True)
        except ValueError:
            raise GuestError("The guest subnet must be a network such as 10.254.0.0/24 (the first address goes to the router).") from None
        if net.version != 4 or not net.is_private or not 16 <= net.prefixlen <= 28 or net.overlaps(TUNNEL):
            raise GuestError("The guest subnet must be a private IPv4 network between /16 and /28, outside 10.77.0.0/16 (TikManager's tunnels).")
        dns = "router" if b.get("dns") == "router" else "public"
        servers = []
        if dns == "public":
            for s in re.split(r"[\s,]+", str(b.get("dns_servers") or "1.1.1.1, 9.9.9.9")):
                if s:
                    try:
                        a = ipaddress.IPv4Address(s)
                    except ValueError:
                        raise GuestError(f"{s[:40]} isn't a DNS server address.") from None
                    if a.is_private:
                        raise GuestError(f"{s}: guests can't reach private addresses - use public DNS servers, or the router.")
                    servers.append(str(a))
            if not servers or len(servers) > 3:
                raise GuestError("Give one to three public DNS servers.")
        portal = "click" if b.get("portal") == "click" and gw == "mikrotik" else "none"   # TikManager's splash page runs on a MikroTik
        session = b.get("session") if b.get("session") in SESSIONS else "1d"
        speeds = {}
        for k in ("user_down", "user_up", "total_down", "total_up"):
            v = int(b.get(k) or 0) if gw == "mikrotik" else 0   # UniFi's API has no speed limits for a network
            if not 0 <= v <= 10000:
                raise GuestError("Speed limits are in Mbit/s, 0 (no limit) to 10000.")
            speeds[k] = v
        splash = clean_splash(b.get("splash"))
        every = bool(b.get("all_routers")) and gw == "mikrotik"
        ids = [] if every or gw == "unifi" else sorted({int(x) for x in (b.get("device_ids") or [])})
        if ids:
            ok = {r["id"] for r in self.db.q(f"SELECT id FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))})", (org, *ids))}
            if ok != set(ids):
                raise GuestError("Every router must be an approved router of this client.")
        elif not every and gw == "mikrotik":
            raise GuestError("Pick the routers for the guest network, or All of this client's routers.")
        rotate = b.get("rotate") if b.get("rotate") in ("weekly", "monthly") else "off"
        rday, rhour, notify = None, None, ""
        if rotate != "off":
            if security != "psk" or not (wifi or usites):
                raise GuestError("Only a guest Wi-Fi with a password can have its password changed on a schedule.")
            rday, rhour = int(b.get("rotate_day") or 0), int(b.get("rotate_hour") or 0)
            if (rotate == "weekly" and not 0 <= rday <= 6) or (rotate == "monthly" and not 1 <= rday <= 28):
                raise GuestError("Pick the day for the password change (monthly: the 1st to the 28th, so every month has it).")
            if not 0 <= rhour <= 23:
                raise GuestError("Pick the hour for the password change.")
            raw = [x for x in re.split(r"[\s,;]+", str(b.get("rotate_notify") or "")) if x]
            if len(raw) > 10 or any(not EMAILS.fullmatch(x) for x in raw):
                raise GuestError("Give up to 10 e-mail addresses for the new password, separated by commas.")
            notify = ", ".join(x.lower() for x in raw)
        return {"gateway": gw, "rotate": rotate, "rotate_day": rday, "rotate_hour": rhour, "rotate_notify": notify,
                "org_id": org, "name": name, "wifi": int(wifi), "ssid": ssid, "security": security, "password": pw, "vlan": vlan,
                "vlan_parent": parent, "subnet": str(net), "dns": dns, "dns_servers": ",".join(servers), "portal": portal, "session": session,
                **speeds, "splash": json.dumps(splash), "all_routers": int(every), "device_ids": json.dumps(ids), "unifi_sites": json.dumps(usites)}

    COLS = ("name", "wifi", "ssid", "security", "vlan", "vlan_parent", "subnet", "dns", "dns_servers", "portal", "session", "user_down", "user_up",
            "total_down", "total_up", "splash", "all_routers", "device_ids", "unifi_sites", "rotate", "rotate_day", "rotate_hour", "rotate_notify", "gateway")

    def save(self, gid, b, user):
        row = self.db.one("SELECT * FROM guest_networks WHERE id=?", (gid,)) if gid else None
        if gid and not row:
            raise GuestError("This guest network no longer exists.")
        v = self.validate(b, has_psk=bool(row and row["psk"]))
        if row and row["org_id"] != v["org_id"]:
            raise GuestError("A guest network can't move to another client.")
        if gid in self.busy:
            raise GuestError("This guest network is being applied right now - try again in a minute.")
        now = time.time()
        if row:
            self.db.run(f"UPDATE guest_networks SET {', '.join(f'{c}=?' for c in self.COLS)}, rev=rev+1, updated_at=? WHERE id=?",
                        (*[v[c] for c in self.COLS], now, gid))
        else:
            gid = self.db.run(f"INSERT INTO guest_networks (org_id, {', '.join(self.COLS)}, rev, status, created_by, created_at, updated_at) "
                              f"VALUES (?, {', '.join('?' * len(self.COLS))}, 1, 'active', ?, ?, ?)", (v["org_id"], *[v[c] for c in self.COLS], user, now, now))
        if v["security"] == "psk" and v["password"]:
            blob, enc = self.vault.seal(v["password"].encode(), f"guestnet:{gid}")
            self.db.run("UPDATE guest_networks SET psk=?, psk_enc=? WHERE id=?", (blob, enc, gid))
        elif v["security"] == "open":
            self.db.run("UPDATE guest_networks SET psk=NULL, psk_enc=NULL WHERE id=?", (gid,))
        same = row and (row["rotate"], row["rotate_day"], row["rotate_hour"]) == (v["rotate"], v["rotate_day"], v["rotate_hour"]) and row["rotate_next"]
        if v["rotate"] == "off":
            self.db.run("UPDATE guest_networks SET rotate_next=NULL WHERE id=?", (gid,))
        elif not same:   # a new or changed schedule: the next change from now
            self.db.run("UPDATE guest_networks SET rotate_next=? WHERE id=?", (next_run(v["rotate"], v["rotate_day"], v["rotate_hour"]), gid))
        return gid, not row

    def targets(self, row):
        if row["all_routers"]:
            return self.db.q("SELECT * FROM devices WHERE org_id=? AND state='adopted' ORDER BY name", (row["org_id"],))
        ids = json.loads(row["device_ids"] or "[]")
        if not ids:
            return []
        return self.db.q(f"SELECT * FROM devices WHERE org_id=? AND state='adopted' AND id IN ({','.join('?' * len(ids))}) ORDER BY name",
                         (row["org_id"], *ids))

    @staticmethod
    def tag(gid):
        return f"TikManager Guest #{gid}"

    def cfg(self, row, dev_id):
        net = ipaddress.ip_network(row["subnet"])
        hosts = list(net.hosts())
        sp = json.loads(row["splash"] or "{}")
        small = render(sp, logo=False)
        mbit = lambda n: f"{n}M" if n else ""
        return {"base": f"tm-guest{row['id']}", "wifi": bool(row["wifi"]), "ssid": row["ssid"],
                "password": self.vault.open(row["psk"], row["psk_enc"], f"guestnet:{row['id']}").decode() if row["security"] == "psk" and row["psk"] else "",
                "vlan": row["vlan"] or 0, "vlan_parent": row["vlan_parent"], "subnet": row["subnet"], "gateway": str(hosts[0]),
                "pool": f"{hosts[1]}-{hosts[-1]}", "dns": row["dns"], "dns_servers": (row["dns_servers"] or "").split(","), "lease": "1h",
                "portal": row["portal"], "session": row["session"], "user_up": mbit(row["user_up"]), "user_down": mbit(row["user_down"]),
                "total_up": mbit(row["total_up"]), "total_down": mbit(row["total_down"]),
                "pages": {f: (self.page_url(row["id"], f), small[f]) for f in small} if row["portal"] == "click" else {},
                "bypass": [{"mac": p["mac"], "label": p["label"]} for p in self.passes(row["id"], dev_id)]}

    # --- applying ---------------------------------------------------------------------------------------------------
    def _set_state(self, gid, dev_id, st):
        row = self.db.one("SELECT state FROM guest_networks WHERE id=?", (gid,))
        if not row:
            return
        cur = json.loads(row["state"] or "{}")
        if st is None:
            cur.pop(str(dev_id), None)
        else:
            cur[str(dev_id)] = {**(cur.get(str(dev_id)) or {}), **st}
        self.db.run("UPDATE guest_networks SET state=? WHERE id=?", (json.dumps(cur), gid))

    def _apply_one(self, row, d, router_error):
        try:
            if not d["online"]:
                raise GuestError("offline - set up when it's back")
            notes = self.client_for(d).guest_apply(self.cfg(row, d["id"]), self.tag(row["id"])) or []
            st = {"ok": True, "at": time.time(), "rev": row["rev"], "notes": notes, "error": None, "removing": False}
            self.db.event(d["id"], d["org_id"], "guest network set", f"{row['name']}: {row['subnet']}" + (f", SSID {row['ssid']}" if row["wifi"] else "")
                          + (f", VLAN {row['vlan']}" if row["vlan"] else "") + (", click-through page" if row["portal"] == "click" else ""))
        except (GuestError, router_error) as e:
            st = {"ok": False, "at": time.time(), "error": str(e)[:300], "pending": not d["online"]}
        self._set_state(row["id"], d["id"], st)
        return st

    def _remove_from(self, row, dev_id, router_error):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
        if d and d["online"]:
            try:
                self.client_for(d).guest_clear(self.tag(row["id"]), f"tm-guest{row['id']}")
            except router_error as e:
                self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": f"couldn't remove: {e}"[:300], "removing": True})
                return False
        elif d:
            self._set_state(row["id"], dev_id, {"ok": False, "at": time.time(), "error": "offline - removed when it's back", "removing": True})
            return False
        self._set_state(row["id"], dev_id, None)
        self.db.run("DELETE FROM guest_passes WHERE net_id=? AND device_id=?", (row["id"], dev_id))
        return True

    # --- UniFi access points ----------------------------------------------------------------------------------------
    def _unifi_set(self, gid, site, st):
        row = self.db.one("SELECT unifi_state FROM guest_networks WHERE id=?", (gid,))
        if not row:
            return
        cur = json.loads(row["unifi_state"] or "{}")
        if st is None:
            cur.pop(site, None)
        else:
            cur[site] = st
        self.db.run("UPDATE guest_networks SET unifi_state=? WHERE id=?", (json.dumps(cur), gid))

    def _unifi_sync(self, row, only_stale=False):
        """Put the guest SSID on each chosen UniFi site; take it off sites no longer chosen."""
        if not self.unifi:
            return
        want = json.loads(row["unifi_sites"] or "[]") if row["status"] != "removing" else []
        state = json.loads(row["unifi_state"] or "{}")
        for site in [s for s in state if s not in want]:
            self._unifi_drop(row, site, state[site])
        if not want:
            return
        cfg = {"label": f"Guest VLAN {row['vlan']} (TikManager)", "ssid": row["ssid"], "security": row["security"], "vlan": row["vlan"],
               "passphrase": self.vault.open(row["psk"], row["psk_enc"], f"guestnet:{row['id']}").decode() if row["security"] == "psk" and row["psk"] else ""}
        if row["gateway"] == "unifi":   # the site's UniFi gateway runs the guest subnet itself (DHCP, DNS, isolation)
            net = ipaddress.ip_network(row["subnet"])
            hosts = list(net.hosts())
            cfg["gw"] = {"host": str(hosts[0]), "prefix": net.prefixlen, "start": str(hosts[1]), "stop": str(hosts[-1]),
                         "dns": [x for x in (row["dns_servers"] or "").split(",") if x] if row["dns"] == "public" else []}
            cfg["label"] = f"{row['name']} (TikManager)"
        for site in want:
            prev = state.get(site) or {}
            if only_stale and prev.get("ok") and prev.get("rev") == row["rev"]:
                continue
            try:
                made = self.unifi.guest_ssid(site, cfg, prev)
                self._unifi_set(row["id"], site, {**made, "ok": True, "error": None, "at": time.time(), "rev": row["rev"]})
            except (self.net_error, ValueError) as e:
                self._unifi_set(row["id"], site, {**{k: prev.get(k) for k in ("network_id", "wifi_id", "made_network")}, "ok": False,
                                                  "error": str(e)[:300], "at": time.time()})

    def _unifi_drop(self, row, site, prev):
        try:
            self.unifi.guest_ssid_remove(site, prev or {})
            self._unifi_set(row["id"], site, None)
            return True
        except (self.net_error, ValueError) as e:
            if "gone" in str(e):   # the site (or its connection) was deleted: nothing left to remove
                self._unifi_set(row["id"], site, None)
                return True
            self._unifi_set(row["id"], site, {**(prev or {}), "ok": False, "removing": True, "error": f"couldn't remove: {e}"[:300], "at": time.time()})
            return False

    def _run(self, gid, fn):
        with self.lock:
            if gid in self.busy:
                return False
            self.busy.add(gid)

        def go():
            try:
                fn()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            finally:
                with self.lock:
                    self.busy.discard(gid)
        threading.Thread(target=go, daemon=True, name=f"guestnet-{gid}").start()
        return True

    def apply(self, gid, user, router_error):
        def run():
            row = self.db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
            want = {d["id"]: d for d in self.targets(row)}
            for dev in list(json.loads(row["state"] or "{}")):
                if int(dev) not in want:
                    self._remove_from(row, int(dev), router_error)
            for d in want.values():
                self._apply_one(row, d, router_error)
            self._unifi_sync(row)
            self.db.run("UPDATE guest_networks SET status='active', last_applied=? WHERE id=?", (time.time(), gid))
            self.db.audit(user, "guest network applied", row["name"], org_id=row["org_id"], detail=f"{len(want)} router(s)")
        self.db.run("UPDATE guest_networks SET status='applying' WHERE id=?", (gid,))
        return self._run(gid, run)

    def remove(self, gid, user, router_error):
        """Take it off every router; deleted once no router still has it (offline ones: when they're back)."""
        def run():
            row = self.db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
            left = [int(dev) for dev in json.loads(row["state"] or "{}") if not self._remove_from(row, int(dev), router_error)]
            if self.unifi:
                left += [s for s, st in json.loads(row["unifi_state"] or "{}").items() if not self._unifi_drop(row, s, st)]
            if not left:
                self.db.run("DELETE FROM guest_networks WHERE id=?", (gid,))
            else:
                self.db.run("UPDATE guest_networks SET status='removing' WHERE id=?", (gid,))
            self.db.audit(user, "guest network removed", row["name"], org_id=row["org_id"], detail=f"{len(left)} router(s) left to clean up")
        self.db.run("UPDATE guest_networks SET status='removing' WHERE id=?", (gid,))
        return self._run(gid, run)

    def sweep(self, router_error):
        """Every few minutes: routers that were offline or adopted since, changed settings, removals, expired passes."""
        now = time.time()
        for p in self.db.q("SELECT p.*, g.id AS gid FROM guest_passes p JOIN guest_networks g ON g.id=p.net_id WHERE p.expires_at IS NOT NULL AND p.expires_at < ?", (now,)):
            d = self.db.one("SELECT * FROM devices WHERE id=?", (p["device_id"],))
            if d and d["online"]:
                try:
                    self.client_for(d).guest_unbypass(p["mac"], self.tag(p["gid"]))
                except router_error:
                    continue
                self.db.run("DELETE FROM guest_passes WHERE id=?", (p["id"],))
                self.db.event(d["id"], d["org_id"], "guest pass ended", f"{p['label'] or p['mac']} ({p['mac']})")
            elif not d:
                self.db.run("DELETE FROM guest_passes WHERE id=?", (p["id"],))
        for row in self.db.q("SELECT * FROM guest_networks WHERE status IN ('active','removing')"):
            if row["id"] in self.busy:
                continue
            state = json.loads(row["state"] or "{}")
            want = {d["id"]: d for d in self.targets(row)} if row["status"] == "active" else {}
            todo = [d for i, d in want.items() if d["online"] and not ((state.get(str(i)) or {}).get("ok") and (state.get(str(i)) or {}).get("rev") == row["rev"])]
            gone = [int(i) for i in state if int(i) not in want]
            ustate = json.loads(row["unifi_state"] or "{}")
            uwant = json.loads(row["unifi_sites"] or "[]") if row["status"] == "active" else []
            ustale = any(not (ustate.get(s) or {}).get("ok") or (ustate.get(s) or {}).get("rev") != row["rev"] for s in uwant) or any(s not in uwant for s in ustate)
            if not todo and not gone and not ustale and row["status"] == "active":
                continue

            def run(row=row, todo=todo, gone=gone):
                for dev in gone:
                    self._remove_from(row, dev, router_error)
                for d in todo:
                    self._apply_one(row, d, router_error)
                self._unifi_sync(row, only_stale=True)
                left = self.db.one("SELECT state, unifi_state FROM guest_networks WHERE id=?", (row["id"],))
                if row["status"] == "removing" and left and not json.loads(left["state"] or "{}") and not json.loads(left["unifi_state"] or "{}"):
                    self.db.run("DELETE FROM guest_networks WHERE id=?", (row["id"],))
            self._run(row["id"], run)

    # --- scheduled password changes -----------------------------------------------------------------------------------
    mailer = None   # set by server.py

    def rotate(self, gid, user, router_error, scheduled=False):
        """A new password now: sealed, put on the routers and UniFi sites (apply), and emailed with a sign to rotate_notify."""
        row = self.db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
        if not row or row["status"] == "removing":
            raise GuestError("This guest network no longer exists.")
        if row["security"] != "psk" or not row["ssid"]:
            raise GuestError("This guest network has no Wi-Fi password to change.")
        if gid in self.busy:
            raise GuestError("This guest network is being applied right now - try again in a minute.")
        pw, now = new_password(), time.time()
        blob, enc = self.vault.seal(pw.encode(), f"guestnet:{gid}")
        nxt = next_run(row["rotate"], row["rotate_day"], row["rotate_hour"], after=now) if row["rotate"] != "off" else None
        self.db.run("UPDATE guest_networks SET psk=?, psk_enc=?, rev=rev+1, rotated_at=?, rotate_next=?, updated_at=? WHERE id=?",
                    (blob, enc, now, nxt, now, gid))
        self.db.audit(user, "guest Wi-Fi password changed", row["ssid"], org_id=row["org_id"],
                      detail=f"{row['name']} - {'on its schedule' if scheduled else 'by hand'}")   # never the password itself
        self.apply(gid, user, router_error)
        self.db.run("UPDATE guest_networks SET rotate_note=? WHERE id=?", (self._notify(gid), gid))
        return {"next": nxt}

    def _notify(self, gid):
        """Email the new password and a printable sign; returns a note for the status page."""
        row = self.db.one("SELECT g.*, o.name AS org FROM guest_networks g JOIN orgs o ON o.id=g.org_id WHERE g.id=?", (gid,))
        to = row["rotate_notify"] or ""
        if not to:
            return "Nobody to e-mail - print new signs from TikManager."
        if not self.mailer or not self.mailer.configured():
            return "Couldn't e-mail the new password: e-mail isn't set up (Admin > Integrations > Email)."
        pw = self.vault.open(row["psk"], row["psk_enc"], f"guestnet:{gid}").decode()
        when = time.strftime("%A %d %B, %H:%M", time.localtime(row["rotate_next"])) if row["rotate_next"] else ""
        text = (f"The guest Wi-Fi password for {row['ssid']} ({row['org']}) has changed.\n\n"
                f"Network: {row['ssid']}\nNew password: {pw}\n\n"
                "Guests who were connected need to join again with the new password. Swap the signs today: the attached sign "
                "(open it in a web browser and print) has the new password and a QR code guests can scan to join.\n\n"
                + (f"The next change is on {when}.\n" if when else ""))
        try:
            self.mailer.send(to, f"New guest Wi-Fi password - {row['ssid']}", text,
                             attachments=[(f"guest-wifi-sign-{re.sub(r'[^A-Za-z0-9]+', '-', row['ssid']).strip('-') or 'guest'}.html",
                                           self.sign(row, standalone=True).encode(), "text/html")])
        except Exception as e:  # noqa: BLE001 - the change itself worked; say what happened to the email
            return f"Couldn't e-mail the new password: {str(e)[:200]}"
        return f"New password e-mailed to {to}."

    def rotate_due(self, router_error):
        for row in self.db.q("SELECT id FROM guest_networks WHERE rotate != 'off' AND rotate_next IS NOT NULL AND rotate_next <= ? AND status='active'",
                             (time.time(),)):
            if row["id"] in self.busy:
                continue   # next round
            try:
                self.rotate(row["id"], "TikManager (schedule)", router_error, scheduled=True)
            except GuestError as e:
                self.db.run("UPDATE guest_networks SET rotate_note=? WHERE id=?", (f"Scheduled change skipped: {e}", row["id"]))

    # --- usage ------------------------------------------------------------------------------------------------------
    KEEP_DAYS = 400

    def sample(self, router_error):
        """Every 5 minutes: guests on now and bytes since the last reading, per network and router, into hourly rows."""
        now = time.time()
        hour = now - now % 3600
        for row in self.db.q("SELECT * FROM guest_networks WHERE status='active'"):
            if row["gateway"] == "unifi":   # UniFi-only: guests counted by address on each site; UniFi gives no byte counters
                for site, st in json.loads(row["unifi_state"] or "{}").items():
                    if not self.unifi or not (st or {}).get("ok"):
                        continue
                    try:
                        n = self.unifi.guest_clients(site, row["subnet"])
                    except (self.net_error, ValueError):
                        continue
                    self.record(row["id"], f"u:{site}", {"guests": n}, now)
                continue
            state = json.loads(row["state"] or "{}")
            for d in self.targets(row):
                if not d["online"] or not (state.get(str(d["id"])) or {}).get("ok"):
                    continue
                try:
                    u = self.client_for(d).guest_usage(f"tm-guest{row['id']}", row["portal"])
                except router_error:
                    continue
                self.record(row["id"], d["id"], u, now)
        self.db.run("DELETE FROM guest_usage WHERE hour < ?", (hour - self.KEEP_DAYS * 86400,))

    def record(self, gid, dev, u, now):
        hour = now - now % 3600
        prev = self.db.one("SELECT c_down, c_up FROM guest_usage WHERE net_id=? AND device_id=? ORDER BY hour DESC LIMIT 1", (gid, dev))

        def diff(new, old):
            if new is None or old is None:
                return 0   # no counter yet: start counting from here
            return new - old if new >= old else new   # lower than last time: the router restarted and counts from 0 again
        dd, du = diff(u.get("down"), prev and prev["c_down"]), diff(u.get("up"), prev and prev["c_up"])
        g = int(u.get("guests") or 0)
        self.db.run("INSERT INTO guest_usage (net_id, device_id, hour, guests_max, guests_sum, samples, down, up, last_at, last_guests, c_down, c_up) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?) ON CONFLICT (net_id, device_id, hour) DO UPDATE SET "
                    "guests_max=MAX(guests_max, excluded.guests_max), guests_sum=guests_sum+excluded.guests_sum, samples=samples+1, "
                    "down=down+excluded.down, up=up+excluded.up, last_at=excluded.last_at, last_guests=excluded.last_guests, "
                    "c_down=excluded.c_down, c_up=excluded.c_up",
                    (gid, dev, hour, g, g, dd, du, now, g, u.get("down"), u.get("up")))

    def usage(self, gids, now=None):
        """For the dashboard / the network's page: {gid: {now, routers_now, peak_24h, down_24h, up_24h, down_7d, up_7d, spark}}.
        spark = guests per hour over the last 24 hours (the hour's peak, routers added together), oldest first."""
        now = now or time.time()
        out = {g: {"now": 0, "routers_now": {}, "peak_24h": 0, "down_24h": 0, "up_24h": 0, "down_7d": 0, "up_7d": 0, "spark": [0] * 24, "since": None}
               for g in gids}
        if not gids:
            return out
        marks = ",".join("?" * len(gids))
        hour = now - now % 3600
        for r in self.db.q(f"SELECT net_id, device_id, last_guests FROM guest_usage WHERE net_id IN ({marks}) AND last_at >= ? "
                           f"AND hour >= ? ORDER BY hour", (*gids, now - 900, hour - 3600)):
            o = out[r["net_id"]]
            o["routers_now"][r["device_id"]] = r["last_guests"]   # the newest hour wins (ordered below)
        for o in out.values():
            o["now"] = sum(o["routers_now"].values())
        for r in self.db.q(f"SELECT net_id, hour, SUM(guests_max) AS g, SUM(down) AS d, SUM(up) AS u FROM guest_usage WHERE net_id IN ({marks}) "
                           f"AND hour > ? GROUP BY net_id, hour", (*gids, hour - 7 * 86400)):
            o = out[r["net_id"]]
            o["down_7d"] += r["d"] or 0
            o["up_7d"] += r["u"] or 0
            if r["hour"] > hour - 24 * 3600:
                o["down_24h"] += r["d"] or 0
                o["up_24h"] += r["u"] or 0
                o["peak_24h"] = max(o["peak_24h"], r["g"] or 0)
                o["spark"][23 - int((hour - r["hour"]) // 3600)] = r["g"] or 0
        for r in self.db.q(f"SELECT net_id, MIN(hour) AS h FROM guest_usage WHERE net_id IN ({marks}) GROUP BY net_id", tuple(gids)):
            out[r["net_id"]]["since"] = r["h"]
        return out

    def loop(self, router_error):
        while True:
            time.sleep(300)
            try:
                self.sample(router_error)
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                self.rotate_due(router_error)
                self.sweep(router_error)
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self, router_error):
        self.db.run("UPDATE guest_networks SET status='active' WHERE status='applying'")
        threading.Thread(target=self.loop, args=(router_error,), daemon=True, name="guestnet").start()

    # --- front desk -------------------------------------------------------------------------------------------------
    def passes(self, gid, dev_id=None):
        if dev_id is None:
            return self.db.q("SELECT * FROM guest_passes WHERE net_id=? ORDER BY added_at DESC", (gid,))
        return self.db.q("SELECT * FROM guest_passes WHERE net_id=? AND device_id=? ORDER BY added_at DESC", (gid, dev_id))

    def _router(self, row, dev_id):
        if row["portal"] != "click":
            raise GuestError("This guest network has no splash page, so every device is already let on.")
        if dev_id not in {d["id"] for d in self.targets(row)}:
            raise GuestError("That router isn't part of this guest network.")
        d = self.db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
        if not d["online"]:
            raise GuestError(f"{d['name']} is offline right now.")
        return d

    def hosts(self, row, dev_id):
        d = self._router(row, dev_id)
        mine = {p["mac"]: p for p in self.passes(row["id"], dev_id)}
        out = []
        for h in self.client_for(d).guest_hosts(f"tm-guest{row['id']}"):
            p = mine.get(h["mac"])
            out.append({**h, "maker": maker(h["mac"], h["name"]), "pass": {"id": p["id"], "label": p["label"], "expires_at": p["expires_at"],
                                                                           "added_by": p["added_by"]} if p else None})
        out.sort(key=lambda h: (h["authorized"] or h["bypassed"], not h["maker"].startswith(("console", "Microsoft", "Sony", "Nintendo", "Roku")), h["name"].lower()))
        return out

    def add_pass(self, row, dev_id, mac, label, hours, user, router_error):
        mac = str(mac or "").strip().upper().replace("-", ":")
        if not MAC.fullmatch(mac):
            raise GuestError("That isn't a MAC address (like 7C:ED:8D:12:34:56).")
        label = _clean(label, 60) or "device"
        hours = int(hours or 0)
        if hours not in PASS_HOURS:
            raise GuestError("Pick how long the device may stay on.")
        if len(self.passes(row["id"], dev_id)) >= 200:
            raise GuestError("This router already has 200 devices let through - remove some first.")
        d = self._router(row, dev_id)
        try:
            self.client_for(d).guest_bypass(f"tm-guest{row['id']}", mac, label, self.tag(row["id"]))
        except router_error as e:
            raise GuestError(f"{d['name']}: {e}") from None
        self.db.run("DELETE FROM guest_passes WHERE net_id=? AND device_id=? AND mac=?", (row["id"], dev_id, mac))
        exp = time.time() + hours * 3600 if hours else None
        self.db.run("INSERT INTO guest_passes (net_id, device_id, mac, label, added_by, added_at, expires_at) VALUES (?,?,?,?,?,?,?)",
                    (row["id"], dev_id, mac, label, user, time.time(), exp))
        self.db.event(d["id"], d["org_id"], "guest pass", f"{label} ({mac}) let onto {row['name']} by {user}, {PASS_HOURS[hours].lower()}")
        return mac

    def drop_pass(self, row, pid, router_error):
        p = self.db.one("SELECT * FROM guest_passes WHERE id=? AND net_id=?", (pid, row["id"]))
        if not p:
            raise GuestError("That pass no longer exists.")
        d = self.db.one("SELECT * FROM devices WHERE id=?", (p["device_id"],))
        if d and d["online"]:
            try:
                self.client_for(d).guest_unbypass(p["mac"], self.tag(row["id"]))
            except router_error as e:
                raise GuestError(f"{d['name']}: {e}") from None
        elif d:
            self.db.run("UPDATE guest_passes SET expires_at=? WHERE id=?", (time.time() - 1, pid))   # the sweep takes it off when it's back
            return p
        self.db.run("DELETE FROM guest_passes WHERE id=?", (pid,))
        return p

    # --- the printable sign -------------------------------------------------------------------------------------------
    LAYOUTS = {"page": 1, "cards": 4}   # one big sign, or four cards to cut out (desks, table tents, room folders)

    def sign(self, row, layout="page", show_password=True, standalone=False):
        """A printable page: the Wi-Fi name, the password and a QR code phones' cameras join with (no typing)."""
        if not row["ssid"] or not (row["wifi"] or json.loads(row["unifi_sites"] or "[]")):
            raise GuestError("This guest network has no Wi-Fi name that TikManager broadcasts, so there's nothing to put on a sign.")
        pw = self.vault.open(row["psk"], row["psk_enc"], f"guestnet:{row['id']}").decode() if row["security"] == "psk" and row["psk"] else ""
        sp = {**DEFAULT_SPLASH, **json.loads(row["splash"] or "{}")}
        accent = sp["accent"] if COLOR.fullmatch(str(sp.get("accent") or "")) else DEFAULT_SPLASH["accent"]
        logo = sp.get("logo") if LOGO.fullmatch(str(sp.get("logo") or "")) else ""
        e = html.escape
        qr = qrgen.svg(qrgen.wifi(row["ssid"], pw), px=10, title=f"QR code to join {row['ssid']}")
        steps = ["Open your phone's camera and point it at the code", "Tap the Wi-Fi notice to join"]
        if row["portal"] == "click":
            steps.append(f"On the page that opens, tick the box and tap {sp['button'] or 'Connect'}")
        if pw and show_password:
            cred = f'<div class="cred"><span>Password</span><b class="pw">{e(pw)}</b></div>'
        elif pw:
            cred = '<div class="cred"><span>Password</span><b>Scan the code, or ask at the desk</b></div>'
        else:
            cred = '<div class="cred"><span>Password</span><b>None needed</b></div>'
        card = (f'<section class="sign">'
                f'<svg class="band" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="4" fill="{accent}"/></svg>'
                + (f'<img class="logo" src="{e(logo)}" alt="">' if logo else "")
                + f'<h1>Free guest Wi-Fi</h1><div class="qr">{qr}</div>'
                f'<div class="cred"><span>Network</span><b>{e(row["ssid"])}</b></div>{cred}'
                f'<ol>{"".join(f"<li>{e(s)}</li>" for s in steps)}</ol></section>')
        n = self.LAYOUTS.get(layout, 1)
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
                f'<meta name="robots" content="noindex"><title>Guest Wi-Fi sign - {e(row["ssid"])}</title>'
                + (f"<style>{SIGN_CSS.read_text(encoding='utf-8')}</style></head>"   # an e-mail attachment: opened from disk, no server to load from
                   if standalone else '<link rel="stylesheet" href="/sign.css"><script src="/report.js" defer></script></head>')
                + f'<body class="l-{"cards" if n > 1 else "page"}">'
                + ("" if standalone else '<div class="bar noprint"><button id="printBtn" type="button">Print</button>'
                   '<span>Tip: print at 100% (no "fit to page") so the QR code stays sharp. Anyone who sees this sign can join the network.</span></div>')
                + f'<main>{card * n}</main></body></html>')

    # --- for the API ------------------------------------------------------------------------------------------------
    def public(self, row, full=True):
        out = {k: row[k] for k in ("id", "org_id", "name", "gateway", "wifi", "ssid", "security", "vlan", "vlan_parent", "subnet", "dns", "dns_servers", "portal",
                                   "session", "user_down", "user_up", "total_down", "total_up", "all_routers", "status", "last_applied")}
        out["device_ids"] = json.loads(row["device_ids"] or "[]")
        out["has_password"] = bool(row["psk"])
        out.update({k: row[k] for k in ("rotate", "rotate_day", "rotate_hour", "rotate_next", "rotated_at", "rotate_note")})
        out["rotate_text"] = _describe({"freq": row["rotate"], "day": row["rotate_day"], "hour": row["rotate_hour"]}) if row["rotate"] != "off" else ""
        if full:
            out["rotate_notify"] = row["rotate_notify"] or ""
        out["signable"] = bool(row["ssid"] and (row["wifi"] or json.loads(row["unifi_sites"] or "[]")))   # a printable sign makes sense
        if full:
            out["splash"] = {**DEFAULT_SPLASH, **json.loads(row["splash"] or "{}")}
        state = json.loads(row["state"] or "{}")
        names = {d["id"]: d for d in self.db.q("SELECT id, name, online FROM devices WHERE org_id=? AND state='adopted'", (row["org_id"],))}
        want = {d["id"] for d in self.targets(row)} if row["status"] != "removing" else set()
        out["routers"] = [{"id": i, "name": names[i]["name"] if i in names else f"router #{i}", "online": bool(names.get(i, {}).get("online")),
                           "passes": len(self.passes(row["id"], i)), **(state.get(str(i)) or {"ok": False, "error": "not set up yet"})}
                          for i in sorted(want | {int(k) for k in state}, key=lambda i: names[i]["name"].lower() if i in names else "")]
        for r in out["routers"]:
            r.pop("rev", None)
        org = self.db.one("SELECT name FROM orgs WHERE id=?", (row["org_id"],))
        out["org"] = org["name"] if org else "?"
        out["busy"] = row["id"] in self.busy
        out["unifi_sites"] = json.loads(row["unifi_sites"] or "[]")
        ust = json.loads(row["unifi_state"] or "{}")
        snames = {s["id"]: s["name"] for s in self.db.q("SELECT id, name FROM net_sites WHERE org_id=?", (row["org_id"],))}
        keep = ("ok", "error", "at", "removing")
        out["unifi"] = [{"id": s, "name": snames.get(s, s), **{k: (ust.get(s) or {}).get(k) for k in keep}, **({} if s in ust else {"error": "not set up yet"})}
                        for s in sorted(set(out["unifi_sites"]) | set(ust), key=lambda s: snames.get(s, s).lower())]
        return out
