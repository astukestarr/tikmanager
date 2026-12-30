"""Alerts: problems TikManager notices, sent as ConnectWise tickets, Teams messages, email and webhooks - opened when a problem starts
and closed when it clears.

- Every minute the conditions below are checked. A problem gets one row in `alerts` (key e.g. "offline:12") for as long
  as it lasts: when it starts, a ConnectWise ticket is opened (under the client's linked ConnectWise company, or the
  default company for server-wide problems) and / or a Teams card is posted; when it clears, the ticket gets an internal
  note and the closed status, and Teams gets a "resolved" card.
- Kinds (Alerts page > Settings turns each on / off and sets thresholds):
  offline (router offline N minutes - not while it's being upgraded), isp (an internet link down N minutes), reboot (unexpected restart), flagged (RouterOS device-mode says possibly
  compromised), patch (security release / high CVE for its RouterOS), backup_failed (latest backup attempt failed),
  cpu (average over 15 minutes), memory (10 minutes), temperature (3 readings in a row), firmware (new RouterOS on its channel), security (Security page warnings),
  server (server security check FAILs), website (Mozilla Observatory grade below A).
- No storms: if more than STORM routers go offline in the same minute (TikManager's own internet, most likely), one
  grouped alert is sent instead of one each.
"""
import hashlib
import json
import threading
import time
import traceback

from integrations import IntegrationError

STORM = 5
DROPS = 3   # a BGP / OSPF neighbor that drops this often in an hour is a problem, even if it is never down for long


def short(text, n=95):
    """A title that fits a ticket summary (ConnectWise allows 100 characters): cut at a word, with an ellipsis."""
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0].rstrip(" -,;:") + "…"
KINDS = {   # kind -> (label, on by default, threshold name, default threshold)
    "offline": ("Router offline", True, "minutes", 5),
    "flagged": ("Router flagged as possibly compromised (RouterOS device-mode)", True, None, None),
    "log": ("Log alert rules (Logs page) - matching router log lines", True, None, None),
    "reboot": ("Router restarted unexpectedly (not during an upgrade) - clears after 15 minutes", True, None, None),
    "isp": ("Internet link down (an ISP / WAN / LTE link of a router that's still reachable)", True, "minutes", 3),
    "patch": ("Router needs a RouterOS security update (MikroTik security release, or a high / critical CVE)", True, None, None),
    "cert": ("Router certificate expiring soon or expired (a cert the router presents, e.g. HTTPS / SSTP / hotspot)", True, "days", 14),
    "lte": ("Cellular link weak or not registered (an LTE interface with poor signal or no network - Monitoring > Cellular)", True, None, None),
    "firewall": ("Firewall exposure (a management service open to any address, or an input chain with no catch-all drop)", True, None, None),
    "vrrp": ("VRRP (gateway HA) instance invalid or down - the failover isn't protecting that gateway", True, None, None),
    "backup_failed": ("Configuration backup failed", True, None, None),
    "security": ("Security warnings (password guessing, a sign-in right after failures ...)", True, None, None),
    "server": ("Server security check finds a FAIL", True, None, None),
    "website": ("Website security grade drops below A", True, None, None),
    "connectivity": ("Connectivity test finds a port problem (e.g. HTTPS not reachable from the internet)", True, None, None),
    "offsite": ("Off-site backup failed", True, None, None),
    "cpu": ("Router CPU high (15-minute average)", False, "percent", 90),
    "memory": ("Router memory high (10-minute average)", False, "percent", 90),
    "temperature": ("Router too hot (3 readings in a row, 15 minutes)", False, "celsius", 70),
    "firmware": ("New RouterOS available for a router", False, None, None),
    "unifi": ("UniFi / UISP / EnGenius site has offline devices (one alert per site)", True, "minutes", 10),
    "net_license": ("EnGenius device licenses expired or ending soon (one alert per site)", True, None, None),
    "bgp": ("BGP peer drops 3 times in an hour, or is down (a configured BGP connection without an established session)", True, "minutes", 3),
    "ospf": ("OSPF neighbor drops 3 times in an hour, or is down (one that was connected is gone, or is stuck connecting)", True, "minutes", 3),
    "isp_outage": ("Possible ISP outage (several routers on the same ISP lost that link or went offline together - Network > ISPs)", True, None, None),
    "critical": ("Critical check down (a router can't reach an address it must - Monitoring > Critical checks)", True, "minutes", 2),
    "credential": ("A key or secret TikManager uses elsewhere (ConnectWise, Microsoft, GitHub ...) expires soon or has expired - Admin > Keys & expiry", True, "days", 30),
    "credential_use": ("A Microsoft app secret TikManager uses was used from an address that isn't TikManager's (Entra sign-in log)", True, None, None),
    "api_key": ("API key used from a new address, refused (expired or from an address it isn't allowed), or about to expire", True, None, None),
    "remote_access": ("Remote access: someone connected from a new address, or their key was used from two places (clears after an hour)", True, None, None),
    "ipam_full": ("IPAM: a subnet passes its alert threshold (set on the subnet, 80% by default), or a DHCP pool passes this", False, "percent", 90),
    "ipam_new": ("IPAM: a new device, or a known address with a different MAC, on a subnet set to Watch (clears after an hour)", True, None, None),
}
DEFAULTS = {"kinds": {k: {"on": v[1], "cw": v[1], "email": v[1], "teams": v[1], **({v[2]: v[3]} if v[2] else {})} for k, v in KINDS.items()},
            "cw": {"on": False, "board_id": None, "status_id": None, "closed_status_id": None, "priority_id": None, "company_id": None},
            "teams": {"on": False}, "email": {"on": False, "to": ""}}


class Alerts:
    def __init__(self, db, settings, integ, updates, observatory, secev):
        self.db, self.s, self.integ, self.updates, self.observatory, self.secev = db, settings, integ, updates, observatory, secev
        self.lock = threading.Lock()

    # --- settings ---------------------------------------------------------------------------------------------
    def settings(self):
        try:
            saved = json.loads(self.db.setting("alert_settings", "") or "{}")
        except ValueError:
            saved = {}
        out = json.loads(json.dumps(DEFAULTS))
        for k in ("cw", "teams", "email"):
            out[k].update({x: y for x, y in (saved.get(k) or {}).items() if x in out[k]})
        saved_kinds = saved.get("kinds") or {}
        for k, v in saved_kinds.items():
            if k in out["kinds"]:
                out["kinds"][k].update({x: y for x, y in v.items() if x in out["kinds"][k]})
        if saved_kinds and not any("cw" in (v or {}) for v in saved_kinds.values()):
            for kv in out["kinds"].values():   # old settings (one on/off per kind): route each on-kind to every channel, as before
                kv["cw"] = kv["email"] = kv["teams"] = bool(kv.get("on"))
        return out

    def save(self, b):
        cur = self.settings()
        num = lambda v, lo, hi: max(lo, min(hi, int(v)))
        for k, v in (b.get("kinds") or {}).items():
            if k not in KINDS:
                continue
            kc = cur["kinds"][k]
            kc["cw"], kc["email"], kc["teams"] = bool(v.get("cw")), bool(v.get("email")), bool(v.get("teams"))
            kc["on"] = kc["cw"] or kc["email"] or kc["teams"]   # a kind is evaluated if it routes to at least one channel
            th = KINDS[k][2]
            if th and v.get(th) not in (None, ""):
                kc[th] = num(v[th], 1, 1440) if th == "minutes" else num(v[th], 30, 120) if th == "celsius" else num(v[th], 50, 100)
        cw = b.get("cw") or {}
        for f in ("board_id", "status_id", "closed_status_id", "priority_id", "company_id"):
            if f in cw:
                cur["cw"][f] = int(cw[f]) if str(cw[f] or "").isdigit() else None
        em = b.get("email") or {}
        if "to" in em:
            from mailer import MailError, addresses
            try:
                cur["email"]["to"] = ", ".join(addresses(em.get("to") or ""))
            except MailError as e:
                raise ValueError(str(e)) from None
        if "teams_webhook" in b or b.get("teams_clear"):
            self.integ.save("teams", {"webhook": str(b.get("teams_webhook") or "")} if not b.get("teams_clear") else {"clear": ["webhook"]})
        # each channel is "on" when at least one kind routes to it - the per-kind checkboxes are the only switch
        cur["cw"]["on"] = any(kv.get("cw") for kv in cur["kinds"].values())
        cur["teams"]["on"] = any(kv.get("teams") for kv in cur["kinds"].values())
        cur["email"]["on"] = any(kv.get("email") for kv in cur["kinds"].values())
        if cur["cw"]["on"] and not cur["cw"]["board_id"]:
            raise ValueError("Pick the ConnectWise board tickets go to (under ConnectWise ticket settings) - some events are set to open a ticket.")
        if cur["email"]["on"] and not cur["email"]["to"]:
            raise ValueError("Add who alert emails go to (under Email) - some events are set to email.")
        if cur["teams"]["on"] and not self.integ.configured("teams"):
            raise ValueError("Paste the Teams workflow webhook URL first - some events are set to post to Teams.")
        self.db.set_setting("alert_settings", json.dumps(cur))
        return cur

    # --- what's wrong right now -------------------------------------------------------------------------------
    def conditions(self, cfg):
        """{key: (kind, device_id, org_id, title, detail)} for every problem present now."""
        k, now, out = cfg["kinds"], time.time(), {}
        devs = self.db.q("""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted'""")
        upgrading = {r["device_id"] for r in self.db.q("SELECT device_id FROM upgrades WHERE status='running'")}
        label = lambda d: f"{d['name']}" + (f" ({d['org']})" if d.get("org") else "")
        if k["offline"]["on"]:
            limit = now - k["offline"]["minutes"] * 60
            for d in devs:
                if not d["online"] and d["id"] not in upgrading and (d["last_seen"] or d["adopted_at"] or now) < limit:
                    out[f"offline:{d['id']}"] = ("offline", d["id"], d["org_id"], f"{label(d)} is offline",
                                                 f"Not reachable over its tunnel since {time.strftime('%Y-%m-%d %H:%M', time.localtime(d['last_seen'] or now))}. "
                                                 f"Last error: {d['last_error'] or 'none'}")
        if k.get("cert", {}).get("on"):
            thr = k["cert"]["days"]
            for d in devs:
                try:
                    certs = json.loads(d.get("certs") or "[]") or []
                except ValueError:
                    certs = []
                for c in certs:
                    days = c.get("days")
                    if not c.get("key") or days is None or days > thr:   # only certs the router presents, within the threshold
                        continue
                    when = "has expired" if days < 0 else f"expires in {days} day{'s' if days != 1 else ''}"
                    out[f"cert:{d['id']}:{c.get('name')}"] = ("cert", d["id"], d["org_id"], short(f"{label(d)}: certificate '{c.get('name')}' {when}"),
                        f"The certificate '{c.get('name')}' ({c.get('cn') or 'no common name'}) on {label(d)} {when} (valid until {c.get('invalid_after')}). "
                        "Renew or replace it on the router before it breaks HTTPS / VPN / hotspot access.")
        if k.get("lte", {}).get("on"):
            for d in devs:
                try:
                    links = json.loads(d.get("lte") or "[]") or []
                except ValueError:
                    links = []
                for ln in links:
                    if ln.get("disabled"):
                        continue
                    rsrp = ln.get("rsrp")
                    weak = rsrp is not None and rsrp <= -110
                    unreg = not ln.get("running") and (ln.get("registration") or "").lower() not in ("registered", "")
                    if not (weak or unreg):
                        continue
                    issue = "is not registered on the network" if unreg else f"has weak signal (RSRP {rsrp} dBm)"
                    extra = f" (operator {ln.get('operator')}, {ln.get('tech') or 'cellular'})." if ln.get("operator") else "."
                    out[f"lte:{d['id']}:{ln.get('name')}"] = ("lte", d["id"], d["org_id"], short(f"{label(d)}: cellular link '{ln.get('name')}' {issue}"),
                        f"The cellular link '{ln.get('name')}' on {label(d)} {issue}{extra} If it's a primary or failover WAN, the site may be slow or offline.")
        if k.get("firewall", {}).get("on"):
            for d in devs:
                try:
                    fs = json.loads(d.get("fw_audit") or "[]") or []
                except ValueError:
                    fs = []
                high = [f for f in fs if f.get("severity") == "high"]
                if high:
                    first = high[0]
                    extra = f" (and {len(high) - 1} more)" if len(high) > 1 else ""
                    out[f"firewall:{d['id']}"] = ("firewall", d["id"], d["org_id"], short(f"{label(d)}: firewall exposure - {first.get('text')}{extra}"),
                        f"{label(d)} has {len(high)} high-risk firewall / service exposure finding{'s' if len(high) != 1 else ''}: "
                        + "; ".join(f.get("text", "") for f in high[:4]) + ". Restrict the service to your management addresses, or add an input drop rule.")
        if k.get("vrrp", {}).get("on"):
            for d in devs:
                try:
                    vs = json.loads(d.get("vrrp") or "[]") or []
                except ValueError:
                    vs = []
                for v in vs:
                    if v.get("disabled"):
                        continue
                    if v.get("invalid") or not v.get("running"):
                        why = "is invalid (check its settings)" if v.get("invalid") else "is down"
                        out[f"vrrp:{d['id']}:{v.get('name')}"] = ("vrrp", d["id"], d["org_id"], short(f"{label(d)}: VRRP '{v.get('name')}' {why}"),
                            f"The VRRP instance '{v.get('name')}' on {label(d)} (interface {v.get('interface')}, VRID {v.get('vrid')}) {why}. "
                            "Gateway failover isn't protecting this network until it's healthy again.")
        creds = getattr(self, "creds", None)
        if k.get("credential", {}).get("on") and creds:
            for cid, title, detail in creds.expiring(k["credential"]["days"]):
                out[f"cred:{cid}"] = ("credential", None, None, short(title), detail)
        if k.get("credential_use", {}).get("on") and creds:
            for cid, title, detail in creds.used_elsewhere():
                out[f"creduse:{cid}"] = ("credential_use", None, None, short(title), detail)
        keys = getattr(self, "apikeys", None)
        if k.get("api_key", {}).get("on") and keys:
            for kid, what, title, detail in keys.flagged(now):
                out[f"apikey:{kid}:{what}"] = ("api_key", None, None, short(title), detail)
        remote = getattr(self, "remote", None)
        if k.get("remote_access", {}).get("on") and remote:
            for f in remote.flagged(now - 3600):
                shared = f["flag"] == "shared"
                out[f"ra:{f['id']}"] = ("remote_access", f["device_id"], f["org_id"],
                    short(f"{f['user_name']} on {f['router']}: " + ("VPN key used from two places" if shared else f"VPN connection from a new address ({f['public_ip']})")),
                    (f"{f['user_name']}'s remote-access key was used from two different internet addresses within minutes - the config may have been "
                     "copied. Check with them; if it isn't them, Revoke them on the router's Remote access tab and give them a new config."
                     if shared else f"{f['user_name']} connected from {f['public_ip']}, an address they haven't used before. Fine if they're travelling or on a "
                     "new network; otherwise Disable or Revoke them on the router's Remote access tab.")
                    + f" Started {time.strftime('%Y-%m-%d %H:%M', time.localtime(f['started_at']))}.")
        logs = getattr(self, "logs", None)
        if k["log"]["on"] and logs:
            out.update(logs.conditions(devs, label))
        if k["reboot"]["on"]:
            for d in devs:
                if d.get("last_reboot_why") == "unexpected" and (d.get("last_reboot") or 0) > now - 900:
                    out[f"reboot:{d['id']}:{int(d['last_reboot'])}"] = ("reboot", d["id"], d["org_id"], f"{label(d)} restarted unexpectedly",
                        f"It restarted at {time.strftime('%Y-%m-%d %H:%M', time.localtime(d['last_reboot']))} without an upgrade - power, a crash "
                        "(the router's log may say) or someone restarting it. Now up again.")
        isps = getattr(self, "isps", None)
        if k.get("isp_outage", {}).get("on") and isps:
            for g in isps.summary(devs):
                if g["outage"]:
                    hit = [x for x in g["links"] if x["state"] in ("down", "router offline")]
                    names = sorted({x["router"] for x in hit})
                    out[f"isp_outage:{g['key']}"] = ("isp_outage", None, None, short(f"Possible {g['name']} outage: {len(names)} routers affected"),
                        f"{len(hit)} of {len(g['links'])} internet links on {g['name']}" + (f" (AS{g['asn']})" if g["asn"] else "")
                        + f" are down or their routers offline: {', '.join(names[:15])}{'...' if len(names) > 15 else ''}. Probably the ISP rather than the sites - "
                        "check its status page or call it." + (f" Cloudflare Radar: {g['radar'][0]['summary']}" if any(r.get('ongoing') for r in g["radar"]) else ""))
        if k["isp"]["on"]:
            limit = now - k["isp"]["minutes"] * 60
            for d in devs:
                if not d["online"] or d["id"] in upgrading:
                    continue   # an offline router is the offline alert's business
                for n, l in (json.loads(d.get("isp_state") or "{}") or {}).items():
                    if not l.get("up") and (l.get("since") or now) < limit:
                        name = n + (f" ({l['comment']})" if l.get("comment") else "")
                        others = [x for x, y in json.loads(d["isp_state"]).items() if y.get("up") and x != n]
                        hint = isps.hint(d["id"], n) if isps else ""
                        out[f"isp:{d['id']}:{n}"] = ("isp", d["id"], d["org_id"], f"{label(d)}: internet link {name} is down",
                                                     f"Down since {time.strftime('%Y-%m-%d %H:%M', time.localtime(l.get('since') or now))}. "
                                                     + (f"Running on {', '.join(others)}." if others else "No other internet link is up - reachable some other way.")
                                                     + (f" {hint}." if hint else ""))
        if k.get("bgp", {}).get("on"):
            limit = now - k["bgp"]["minutes"] * 60
            for d in devs:
                if not d["online"] or d["id"] in upgrading:
                    continue
                try:
                    peers = json.loads(d.get("bgp_state") or "{}") or {}
                except ValueError:
                    peers = {}
                for n, p in peers.items():
                    drops = [t for t in p.get("drops") or [] if t > now - 3600]
                    if len(drops) >= DROPS and not (not p.get("up") and (p.get("since") or now) < limit):   # (the same key: one ticket for one bad neighbor)
                        out[f"bgp:{d['id']}:{n}"] = ("bgp", d["id"], d["org_id"], short(f"{label(d)}: BGP peer {n} keeps dropping"),
                            f"BGP peer {n} ({p.get('remote', '')}" + (f", AS {p['as']}" if p.get("as") else "") + f") dropped {len(drops)} times in the last hour. "
                            "Check the link to it for packet loss, and the hold time and limits on both ends.")
                    if not p.get("up") and (p.get("since") or now) < limit:
                        up = [x for x, y in peers.items() if y.get("up")]
                        out[f"bgp:{d['id']}:{n}"] = ("bgp", d["id"], d["org_id"], f"{label(d)}: BGP peer {n} is down",
                            f"BGP peer {n} ({p.get('remote', '')}" + (f", AS {p['as']}" if p.get("as") else "") + ") has had no established session since "
                            f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(p.get('since') or now))}. "
                            + (f"Still up: {', '.join(up)}." if up else "No other BGP peer on this router is up."))
        if k.get("ospf", {}).get("on"):
            limit = now - k["ospf"]["minutes"] * 60
            for d in devs:
                if not d["online"] or d["id"] in upgrading:
                    continue
                try:
                    nbs = json.loads(d.get("ospf_state") or "{}") or {}
                except ValueError:
                    nbs = {}
                for n, p in nbs.items():
                    who = p.get("router") or p.get("id")
                    full = f"OSPF neighbor {p.get('id')}" + (f" ({p['router']})" if p.get("router") else "") + f" on {p.get('iface') or '?'}" + (f", address {p['address']}," if p.get("address") else "")
                    drops = [t for t in p.get("drops") or [] if t > now - 3600]
                    if not p.get("up") and (p.get("since") or now) < limit:
                        up = [y.get("router") or y.get("id") for y in nbs.values() if y.get("up")]
                        stuck = p.get("state")
                        out[f"ospf:{d['id']}:{n}"] = ("ospf", d["id"], d["org_id"], short(f"{label(d)}: OSPF neighbor {who} {'is stuck connecting' if stuck else 'is down'}"),
                            f"{full} has {f'been in state {stuck}' if stuck else 'not answered'} since {time.strftime('%Y-%m-%d %H:%M', time.localtime(p.get('since') or now))}. "
                            + (f"Still connected: {', '.join(up[:8])}. " if up else "No other OSPF neighbor of this router is connected. ")
                            + ("Check that both ends have the same MTU, area, network type and timers." if stuck else "Check the link and the other router. "
                               "If it was removed on purpose, press Stop watching on the router's Routing tab."))
                    elif len(drops) >= DROPS:
                        out[f"ospf:{d['id']}:{n}"] = ("ospf", d["id"], d["org_id"], short(f"{label(d)}: OSPF neighbor {who} keeps dropping"),
                            f"{full} dropped {len(drops)} times in the last hour. Check the link for packet loss and for errors on {p.get('iface') or 'the interface'}.")
        checks = getattr(self, "checks", None)
        if k.get("critical", {}).get("on") and checks:
            limit = now - k["critical"]["minutes"] * 60
            byid = {d["id"]: d for d in devs}
            for x in checks.down():
                d = byid.get(x["device_id"])
                if d and (x["since"] or now) <= limit:
                    out[f"critical:{x['check_id']}:{d['id']}"] = ("critical", d["id"], d["org_id"], short(f"{label(d)} can't reach {x['check_name']} ({x['target']})"),
                        f"Critical check {x['check_name']}: {label(d)} has had no reply from {x['target']} since "
                        f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(x['since'] or now))} ({x['detail']}). The router itself is online.")
        if k["flagged"]["on"]:
            for d in devs:
                if d.get("dm_flagged"):
                    out[f"flagged:{d['id']}"] = ("flagged", d["id"], d["org_id"], f"{label(d)} flagged as possibly compromised",
                                                 "RouterOS checked its configuration at startup, found signs of unauthorized access and flagged "
                                                 "itself (device-mode). MikroTik's guidance is to treat it as compromised - see its page in TikManager.")
        if k["patch"]["on"]:
            for d in devs:
                if d.get("sec_target") or (d.get("cve_max") or 0) >= 7:
                    info = json.loads(d.get("sec_info") or "null") or {}
                    lines = [f"RouterOS {f['version']} ({f.get('date') or ''}): " + " ".join(f["items"])[:300] for f in info.get("fixes") or []]
                    lines += [f"{c['id']} (CVSS {c['score']}): {c['summary'][:200]}" + (f" Fixed in {c['fixed']}." if c.get("fixed") else "")
                              for c in (info.get("cves") or [])[:5] if (c.get("score") or 0) >= 7]
                    target = d.get("sec_target") or d.get("ros_latest") or "a newer version"
                    cur = str(d["version"] or "").split(" ")[0]
                    out[f"patch:{d['id']}:{cur}"] = ("patch", d["id"], d["org_id"], f"{label(d)} needs RouterOS {target} (security)",
                                                     f"Running {cur}.\n" + "\n".join(f"- {x}" for x in lines))
        if k["backup_failed"]["on"]:
            for d in devs:
                if d["last_backup_error"] and (d["last_backup_try"] or 0) > (d["last_backup_at"] or 0):
                    out[f"backup:{d['id']}"] = ("backup_failed", d["id"], d["org_id"], f"Backup of {label(d)} failed", d["last_backup_error"])
        if k["cpu"]["on"]:
            pct = k["cpu"]["percent"]
            for r in self.db.q("SELECT device_id, AVG(cpu) AS c, COUNT(*) AS n FROM metrics WHERE ts > ? GROUP BY device_id", (now - 900,)):
                d = next((x for x in devs if x["id"] == r["device_id"]), None)
                open_ = self.db.one("SELECT 1 FROM alerts WHERE key=? AND resolved_at IS NULL", (f"cpu:{r['device_id']}",))
                if d and r["n"] >= 5 and (r["c"] >= pct or (open_ and r["c"] >= pct - 20)):
                    out[f"cpu:{d['id']}"] = ("cpu", d["id"], d["org_id"], f"{label(d)} CPU at {r['c']:.0f}%", f"15-minute average {r['c']:.0f}% (alert at {pct}%).")
        if k["memory"]["on"]:
            pct = k["memory"]["percent"]
            for r in self.db.q("SELECT device_id, AVG(mem_pct) AS m, COUNT(*) AS n FROM metrics WHERE ts > ? AND mem_pct IS NOT NULL GROUP BY device_id", (now - 600,)):
                d = next((x for x in devs if x["id"] == r["device_id"]), None)
                open_ = self.db.one("SELECT 1 FROM alerts WHERE key=? AND resolved_at IS NULL", (f"mem:{r['device_id']}",))
                if d and r["n"] >= 5 and (r["m"] >= pct or (open_ and r["m"] >= pct - 10)):
                    out[f"mem:{d['id']}"] = ("memory", d["id"], d["org_id"], f"{label(d)} memory at {r['m']:.0f}%", f"10-minute average {r['m']:.0f}% (alert at {pct}%).")
        if k["temperature"]["on"]:
            lim = k["temperature"]["celsius"]
            rows = self.db.q("""SELECT device_id, ts, MAX(value) AS v FROM health_metrics WHERE ts > ? AND name LIKE '%temperature%' AND name NOT LIKE 'sfp:%'
                                GROUP BY device_id, ts ORDER BY ts""", (now - 16 * 60,))
            by = {}
            for r in rows:
                by.setdefault(r["device_id"], []).append(r["v"])
            for did, vals in by.items():
                d = next((x for x in devs if x["id"] == did), None)
                last = vals[-3:]
                open_ = self.db.one("SELECT 1 FROM alerts WHERE key=? AND resolved_at IS NULL", (f"temp:{did}",))
                if d and len(last) == 3 and (min(last) >= lim or (open_ and min(last) >= lim - 5)):
                    out[f"temp:{did}"] = ("temperature", did, d["org_id"], f"{label(d)} is running hot: {last[-1]:.0f}°C",
                                          f"The last three readings were {', '.join(f'{v:.0f}' for v in last)}°C (alert at {lim}°C). Check ventilation and fans.")
        if k["firmware"]["on"]:
            for d in devs:
                cur = str(d["version"] or "").split(" ")[0]
                if d.get("ros_latest") and cur and d["ros_latest"] != cur:
                    out[f"fw:{d['id']}:{d['ros_latest']}"] = ("firmware", d["id"], d["org_id"], f"RouterOS {d['ros_latest']} is available for {label(d)}",
                                                              f"Running {cur}. Upgrade from its page or Upgrades.")
        if k["security"]["on"]:
            for f in self.secev.summary(1)["flags"]:
                key = f.get("key") or hashlib.sha1(f["text"].encode()).hexdigest()[:16]
                out[f"sec:{key}"] = ("security", None, None, short("Security: " + f["text"]), f["text"])
        if k["server"]["on"]:
            sec = self.updates.security()
            fails = [r["text"] for r in sec.get("results") or [] if r.get("status") == "fail"]
            if fails:
                out["server-check"] = ("server", None, None, f"Server security check: {len(fails)} to fix", "\n".join(f"- {x}" for x in fails))
        reach = getattr(self, "reach", None)
        if k["connectivity"]["on"] and reach:
            bad = [r["text"] for r in reach.info().get("results") or [] if r.get("status") == "fail"]
            if bad:
                out["connectivity"] = ("connectivity", None, None, f"Connectivity test: {len(bad)} problem{'s' if len(bad) != 1 else ''}",
                                       "\n".join(f"- {x}" for x in bad))
        uni = getattr(self, "unifi", None)
        if k.get("unifi", {}).get("on") and uni:
            try:
                out.update(uni.conditions(k["unifi"].get("minutes") or 10))
            except Exception:  # noqa: BLE001 - UniFi trouble must not stop the other alerts
                traceback.print_exc()
        if k.get("net_license", {}).get("on") and uni:
            try:
                out.update(uni.license_conditions())
            except Exception:  # noqa: BLE001 - as above
                traceback.print_exc()
        ipam = getattr(self, "ipam", None)
        if ipam and (k.get("ipam_full", {}).get("on") or k.get("ipam_new", {}).get("on")):
            try:
                out.update(ipam.conditions(k))
            except Exception:  # noqa: BLE001 - IPAM trouble must not stop the other alerts
                traceback.print_exc()
        off = getattr(self, "offsite", None)
        if k["offsite"]["on"] and off:
            last = off.last()
            if last and last.get("ok") is False:
                out["offsite"] = ("offsite", None, None, "Off-site backup failed", f"{last.get('detail')}\nDestination: {off.where()}")
        if k["website"]["on"]:
            o = self.observatory.info()
            if o.get("grade") and not str(o["grade"]).upper().startswith("A"):
                out["website"] = ("website", None, None, f"Website security grade is {o['grade']} ({o.get('host')})",
                                  f"{o.get('passed')} of {o.get('total')} Mozilla Observatory tests passed. Report: {o.get('url')}")
        return out

    # --- notifying ----------------------------------------------------------------------------------------------
    def _link(self, device_id, kind=None):
        base = (getattr(self.s, "public_url", "") or "").rstrip("/")
        if kind in ("ipam_full", "ipam_new"):
            return f"{base}/ipam"
        return f"{base}/#router/{device_id}" if device_id else f"{base}/#unifi" if kind in ("unifi", "net_license") else f"{base}/#security"

    MAX_PLACES = 10

    def places(self, a) -> list:
        """Where the router (or a UniFi / UISP / EnGenius site's offline devices) an alert is about stand, from IPAM's locations:
        [{name, text, link}]. Never stops an alert going out: no placement, or trouble finding it, is just an empty list."""
        ipam, uni = getattr(self, "ipam", None), getattr(self, "unifi", None)
        if not ipam:
            return []
        base = (getattr(self.s, "public_url", "") or "").rstrip("/")
        try:
            found = []
            if a.get("device_id"):
                found = ipam.whereabouts(device_id=a["device_id"])
            elif uni and a.get("org_id") and str(a.get("key") or "").startswith("net:"):
                for name, ip in uni.offline_devices(a["key"][4:]):
                    found += ipam.whereabouts(org_id=a["org_id"], name=name, ip=ip)
            return [{"name": p["name"], "text": p["text"], "link": f"{base}/ipam#{p['hash']}" if p["hash"] else ""} for p in found[:self.MAX_PLACES]]
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            return []

    @staticmethod
    def _where(places) -> str:
        """The "Where" lines of a ticket / email."""
        if not places:
            return ""
        if len(places) == 1:
            p = places[0]
            return f"\n\nWhere: {p['text']}" + (f"\nShow it in 3D: {p['link']}" if p["link"] else "")
        return "\n\nWhere:\n" + "\n".join(f"- {p['name']}: {p['text']}" + (f" - {p['link']}" if p["link"] else "") for p in places)

    def _card(self, title, detail, resolved, link, client="", places=()):
        facts = [{"title": "When", "value": time.strftime("%Y-%m-%d %H:%M")}] + ([{"title": "Client", "value": client}] if client else [])
        facts += [{"title": "Where" if len(places) == 1 else p["name"], "value": p["text"]} for p in places]
        show = [{"type": "Action.OpenUrl", "title": "Show in 3D", "url": p["link"]} for p in places[:1] if p["link"] and len(places) == 1]
        return {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
                "body": [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "color": "Good" if resolved else "Attention",
                          "text": ("Resolved: " if resolved else "") + title},
                         {"type": "TextBlock", "wrap": True, "text": detail[:1500] or " "}, {"type": "FactSet", "facts": facts}],
                "actions": [{"type": "Action.OpenUrl", "title": "Open in TikManager", "url": link}] + show}

    def _company(self, cfg, org_id):
        if org_id:
            o = self.db.one("SELECT cw_id FROM orgs WHERE id=?", (org_id,))
            if o and o["cw_id"]:
                return o["cw_id"]
        return cfg["cw"].get("company_id")

    def notify_open(self, cfg, a):
        cw_note = teams_note = None
        kc = cfg["kinds"].get(a.get("kind") or "", {})   # which channels this kind of problem routes to
        client = (self.db.one("SELECT name FROM orgs WHERE id=?", (a["org_id"],)) or {}).get("name", "") if a["org_id"] else ""
        link = self._link(a["device_id"], a.get("kind"))
        places = self.places(a)
        where = self._where(places)
        if cfg["cw"]["on"] and kc.get("cw", True) and self.integ.configured("cw"):
            company = self._company(cfg, a["org_id"])
            if not company:
                cw_note = "No ticket: this client isn't linked to a ConnectWise company and no default company is set."
            else:
                try:
                    tid = self.integ.cw_ticket(company, cfg["cw"]["board_id"], short(f"[TikManager] {a['title']}", 100),
                                               f"{a['detail']}{where}\n\nOpened by TikManager. {link}\nTikManager closes this ticket when the problem clears.",
                                               cfg["cw"]["status_id"], cfg["cw"]["priority_id"])
                    self.db.run("UPDATE alerts SET cw_ticket=? WHERE id=?", (tid, a["id"]))
                except IntegrationError as e:
                    cw_note = f"Ticket not opened: {e}"
        if cfg["teams"]["on"] and kc.get("teams", True) and self.integ.configured("teams"):
            try:
                self.integ.teams_post(self._card(a["title"], a["detail"] or "", False, link, client, places))
            except IntegrationError as e:
                teams_note = f"Teams message not sent: {e}"
        self._hooks(a, "open", a["detail"], places)
        mailer = getattr(self, "mailer", None)
        if cfg["email"]["on"] and kc.get("email", True) and mailer and mailer.configured():
            try:
                mailer.send(cfg["email"]["to"], f"[TikManager] {a['title']}"[:200],
                            f"{a['detail'] or ''}{where}\n\n{'Client: ' + client + chr(10) if client else ''}Started: {time.strftime('%Y-%m-%d %H:%M')}\n{link}\n\n"
                            "TikManager sends another email when this clears.")
            except Exception as e:  # noqa: BLE001 - MailError
                teams_note = ((teams_note + " · ") if teams_note else "") + f"Email not sent: {e}"[:200]
        self.db.run("UPDATE alerts SET cw_note=?, teams_note=? WHERE id=?", (cw_note, teams_note, a["id"]))

    def _hooks(self, a, status, detail, places=()):
        wh = getattr(self, "webhooks", None)
        if not wh:
            return
        dev = self.db.one("SELECT d.name, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.id=?", (a["device_id"],)) if a.get("device_id") else None
        wh.send_all({"status": status, "kind": a.get("kind") or "", "title": a["title"], "detail": detail or "", "router": (dev or {}).get("name", ""),
                     "router_id": a.get("device_id"), "client": (dev or {}).get("org") or "", "link": self._link(a.get("device_id"), a.get("kind")),
                     "location": places[0]["text"] if len(places) == 1 else "; ".join(f"{p['name']}: {p['text']}" for p in places),
                     "location_link": places[0]["link"] if len(places) == 1 else "",
                     "time": time.strftime("%Y-%m-%d %H:%M")})

    def notify_resolved(self, cfg, a):
        mins = int((time.time() - a["opened_at"]) // 60)
        text = f"Resolved after {mins} minute{'s' if mins != 1 else ''} - TikManager no longer sees this problem."
        kc = cfg["kinds"].get(a.get("kind") or "", {})
        if a["cw_ticket"] and self.integ.configured("cw"):   # a ticket was opened: always close it
            try:
                self.integ.cw_close(a["cw_ticket"], text, cfg["cw"].get("closed_status_id"))
            except IntegrationError as e:
                self.db.run("UPDATE alerts SET cw_note=? WHERE id=?", (f"Ticket not closed: {e}", a["id"]))
        if cfg["teams"]["on"] and kc.get("teams", True) and self.integ.configured("teams"):
            try:
                self.integ.teams_post(self._card(a["title"], text, True, self._link(a["device_id"], a.get("kind"))))
            except IntegrationError:
                pass
        mailer = getattr(self, "mailer", None)
        if cfg["email"]["on"] and kc.get("email", True) and mailer and mailer.configured():
            try:
                mailer.send(cfg["email"]["to"], f"[TikManager] Resolved: {a['title']}"[:200], f"{text}\n\n{self._link(a['device_id'])}")
            except Exception:  # noqa: BLE001
                pass
        self._hooks(a, "resolved", text)

    def run_once(self):
        with self.lock:
            cfg = self.settings()
            now = time.time()
            current = self.conditions(cfg)
            open_rows = {r["key"]: r for r in self.db.q("SELECT * FROM alerts WHERE resolved_at IS NULL")}
            new = [(key, c) for key, c in current.items() if key not in open_rows]
            storm = [x for x in new if x[1][0] == "offline"]
            grouped = len(storm) > STORM
            for key, (kind, dev, org, title, detail) in new:
                aid = self.db.run("INSERT INTO alerts (key, kind, device_id, org_id, title, detail, opened_at) VALUES (?,?,?,?,?,?,?)",
                                  (key, kind, dev, org, title[:200], (detail or "")[:4000], now))
                if grouped and kind == "offline":
                    self.db.run("UPDATE alerts SET cw_note='Part of a grouped alert (many routers at once)' WHERE id=?", (aid,))
                    continue
                self.notify_open(cfg, self.db.one("SELECT * FROM alerts WHERE id=?", (aid,)))
            if grouped:   # one message for many routers going offline together
                names = ", ".join(c[3].replace(" is offline", "") for _, c in storm[:30])
                aid = self.db.run("INSERT INTO alerts (key, kind, title, detail, opened_at, resolved_at) VALUES (?,?,?,?,?,?)",
                                  (f"offline-many:{int(now)}", "offline", f"{len(storm)} routers went offline at once",
                                   f"Most likely a problem with TikManager's own connection (or its WireGuard), not the routers. Routers: {names}", now, now))
                self.notify_open(cfg, self.db.one("SELECT * FROM alerts WHERE id=?", (aid,)))
            for key, r in open_rows.items():
                if key not in current:
                    self.db.run("UPDATE alerts SET resolved_at=? WHERE id=?", (now, r["id"]))
                    if not (r["cw_note"] or "").startswith("Part of a grouped"):
                        self.notify_resolved(cfg, r)
            self.db.run("DELETE FROM alerts WHERE resolved_at IS NOT NULL AND resolved_at < ?", (now - 180 * 86400,))

    def test(self, channel):
        cfg = self.settings()
        a = {"title": "Test alert from TikManager", "detail": "If you can read this, alerts reach you here. Nothing is wrong.", "device_id": None, "org_id": None}
        if channel == "teams":
            self.integ.teams_post(self._card(a["title"], a["detail"], False, self._link(None)))
            return "Sent to Teams."
        if channel == "email":
            mailer = getattr(self, "mailer", None)
            if not (mailer and mailer.configured()):
                raise ValueError("Set up email first (Admin > Integrations > Email).")
            if not cfg["email"]["to"]:
                raise ValueError("Save who alert emails go to first.")
            mailer.send(cfg["email"]["to"], "[TikManager] Test alert", a["detail"])
            return f"Sent to {cfg['email']['to']}."
        if channel.startswith("webhook:"):
            from webhooks import WebhookError
            try:
                return self.webhooks.test(channel.split(":", 1)[1], self._link(None))
            except WebhookError as e:
                raise ValueError(str(e)) from None
        if channel == "cw":
            if not cfg["cw"]["board_id"] or not cfg["cw"]["company_id"]:
                raise ValueError("Save a board and a default company first.")
            tid = self.integ.cw_ticket(cfg["cw"]["company_id"], cfg["cw"]["board_id"], "[TikManager] Test alert", a["detail"], cfg["cw"]["status_id"], cfg["cw"]["priority_id"])
            self.integ.cw_close(tid, "Test finished - closing.", cfg["cw"]["closed_status_id"])
            return f"Opened and closed test ticket #{tid}."
        raise ValueError("Unknown channel.")

    def view(self, since_days=7):
        rows = self.db.q("""SELECT a.*, d.name AS device, o.name AS org FROM alerts a LEFT JOIN devices d ON d.id = a.device_id
                            LEFT JOIN orgs o ON o.id = a.org_id WHERE a.resolved_at IS NULL OR a.resolved_at > ? ORDER BY a.opened_at DESC LIMIT 500""",
                         (time.time() - since_days * 86400,))
        seen = {}
        for r in rows:
            if not r["resolved_at"]:   # looked up now rather than stored: it may have been moved since the alert opened
                k = r["device_id"] or r["key"]
                if k not in seen:
                    seen[k] = [{**p, "link": "/ipam" + p["link"].partition("/ipam")[2] if p["link"] else ""} for p in self.places(r)]
                r["places"] = seen[k]
        return {"open": [r for r in rows if not r["resolved_at"]], "recent": [r for r in rows if r["resolved_at"]],
                "kinds": {k: {"label": v[0], "threshold": v[2]} for k, v in KINDS.items()}}

    def loop(self):
        time.sleep(120)   # let the poller see every router first
        while True:
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            time.sleep(60)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="alerts").start()
