"""Prometheus metrics (GET /api/v1/metrics) and the Zabbix template that reads them.

Monitoring systems pull TikManager's view of the fleet instead of polling every router a second time: the poller has
already read CPU, memory, interfaces and sensors over the tunnel, so /metrics just renders what's in the database. It
sits on the read-only API (apikeys.py): an API key with the "metrics" scope, sent as `Authorization: Bearer <token>`
(Prometheus `authorization: credentials`, Zabbix's HTTP agent header). Nothing here talks to a router.

Labels carry names (router, client, site) so dashboards read well; series are keyed by device_id so a rename doesn't
start a new series in Zabbix. Values that the poller hasn't read (NULL) are left out rather than reported as 0.
"""
import json
import re
import time
import uuid

_UP = re.compile(r"(\d+)([wdhms])")
_UNIT = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def uptime_seconds(text):
    """RouterOS uptime ("2w3d04:05:06", "55d7h20m", "00:05:12") -> seconds, or None."""
    t = str(text or "").strip()
    if not t:
        return None
    total, rest = 0, t
    clock = re.search(r"(\d+):(\d{2}):(\d{2})$", t)
    if clock:
        total += int(clock.group(1)) * 3600 + int(clock.group(2)) * 60 + int(clock.group(3))
        rest = t[:clock.start()]
    parts = _UP.findall(rest)
    if not parts and not clock:
        return None
    return total + sum(int(n) * _UNIT[u] for n, u in parts)


def _esc(v):
    return str(v if v is not None else "").replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _num(v):
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    f = float(v)
    return str(int(f)) if f.is_integer() and abs(f) < 1e15 else repr(f)


class _Out:
    """Collects samples per metric so each gets one # HELP / # TYPE block, as the exposition format wants."""
    def __init__(self):
        self.order, self.meta, self.rows = [], {}, {}

    def add(self, name, kind, help_, labels, value):
        if value is None:
            return
        try:
            val = _num(value)
        except (TypeError, ValueError):
            return
        if name not in self.meta:
            self.order.append(name)
            self.meta[name] = (kind, help_)
            self.rows[name] = []
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items()) if labels else ""
        self.rows[name].append(f"{name}{{{lab}}} {val}" if lab else f"{name} {val}")

    def text(self):
        out = []
        for n in self.order:
            kind, help_ = self.meta[n]
            out += [f"# HELP {n} {help_}", f"# TYPE {n} {kind}"] + self.rows[n]
        return "\n".join(out) + "\n"


def render(db, version, ipam=True):
    """The whole fleet as Prometheus text exposition format (version 0.0.4)."""
    now = time.time()
    o = _Out()
    o.add("tikmanager_info", "gauge", "The TikManager server answering (always 1)", {"version": version}, 1)
    for r in db.q("SELECT state, COUNT(*) AS n FROM devices GROUP BY state"):
        o.add("tikmanager_devices", "gauge", "Routers known to TikManager, by state (pending = waiting for approval)",
              {"state": r["state"]}, r["n"])
    devs = db.q("""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id=d.org_id
                   WHERE d.state='adopted' ORDER BY d.id""")
    for d in devs:
        L = {"device_id": d["id"], "device": d["name"], "client": d["org"] or "", "site": d["site"] or "",
             "model": d["model"] or ""}
        g = lambda name, help_, v, **extra: o.add(name, "gauge", help_, {**L, **extra} if extra else L, v)
        g("tikmanager_device_up", "1 if the router answered TikManager's last poll", 1 if d["online"] else 0)
        g("tikmanager_device_info", "Router details as labels (always 1)", 1, version=d["version"] or "", serial=d["serial"] or "",
          board=d["board"] or "")
        g("tikmanager_device_last_seen_timestamp_seconds", "When the router last answered (Unix time)", d["last_seen"])
        if not d["online"]:
            continue   # the rest is the last poll's reading; a down router's old numbers would mislead a graph
        g("tikmanager_device_cpu_percent", "CPU load", d["cpu"])
        g("tikmanager_device_memory_used_bytes", "Memory in use", d["mem_used"])
        g("tikmanager_device_memory_total_bytes", "Memory installed", d["mem_total"])
        if d["hdd_total"]:
            g("tikmanager_device_disk_free_bytes", "Free storage", d["hdd_free"])
            g("tikmanager_device_disk_total_bytes", "Storage size", d["hdd_total"])
        g("tikmanager_device_uptime_seconds", "Time since the router last started", uptime_seconds(d["uptime"]))
        g("tikmanager_device_last_backup_timestamp_seconds", "When TikManager last saved a backup of it (Unix time)",
          d["last_backup_at"])
        if d["ros_latest"] and d["version"]:
            g("tikmanager_device_update_available", "1 if a newer RouterOS is out on the router's update channel",
              1 if str(d["ros_latest"]) != str(d["version"]).split(" ")[0] else 0)
        if d["cve_n"] is not None:
            g("tikmanager_device_cves", "Published CVEs that affect the RouterOS version it runs", d["cve_n"])
        for name, s in (_json(d["health"]) or {}).items():
            if isinstance(s, dict) and isinstance(s.get("value"), (int, float)):
                g("tikmanager_device_sensor", "Hardware sensor reading (temperature, voltage, fan, power)", s["value"],
                  sensor=name, unit=s.get("unit") or "")
        for i in _json(d["interfaces"]) or []:
            if not isinstance(i, dict) or not i.get("name") or i.get("disabled"):
                continue
            ex = {"interface": i["name"], "comment": i.get("comment") or ""}
            o.add("tikmanager_interface_up", "gauge", "1 if the interface is running", {**L, **ex}, 1 if i.get("running") else 0)
            o.add("tikmanager_interface_receive_bytes_total", "counter", "Bytes received", {**L, **ex}, i.get("rx"))
            o.add("tikmanager_interface_transmit_bytes_total", "counter", "Bytes sent", {**L, **ex}, i.get("tx"))
            o.add("tikmanager_interface_receive_bits_per_second", "gauge", "Receive rate at the last poll", {**L, **ex}, i.get("rx_bps"))
            o.add("tikmanager_interface_transmit_bits_per_second", "gauge", "Send rate at the last poll", {**L, **ex}, i.get("tx_bps"))
        for rd in (_json(d["wifi"]) or {}).get("radios") or []:
            if isinstance(rd, dict) and rd.get("name") and not rd.get("disabled"):
                g("tikmanager_wifi_clients", "Wireless clients connected to the radio", rd.get("clients"),
                  radio=rd["name"], ssid=rd.get("ssid") or "")
    o.add("tikmanager_alerts_open", "gauge", "Open alerts (all kinds)", {}, db.one(
        "SELECT COUNT(*) AS n FROM alerts WHERE resolved_at IS NULL")["n"])
    for r in db.q("SELECT kind, COUNT(*) AS n FROM alerts WHERE resolved_at IS NULL GROUP BY kind"):
        o.add("tikmanager_alerts_open_by_kind", "gauge", "Open alerts by kind", {"kind": r["kind"]}, r["n"])
    if ipam:
        _ipam(db, o)
    o.add("tikmanager_scrape_duration_seconds", "gauge", "Time taken to build this page", {}, round(time.time() - now, 4))
    return o.text()


def _ipam(db, o):
    """IPv4 subnet usage from IPAM (IPv6 is effectively never full, so it's left out)."""
    import ipaddress
    used = {r["subnet_id"]: r["n"] for r in db.q("SELECT subnet_id, COUNT(*) AS n FROM ipam_addresses GROUP BY subnet_id")}
    for s in db.q("""SELECT s.id, s.cidr, s.name, s.dhcp_size, s.dhcp_used, o.name AS org FROM ipam_subnets s
                     LEFT JOIN orgs o ON o.id=s.org_id WHERE s.family=4 OR s.family IS NULL ORDER BY s.id"""):
        try:
            n = ipaddress.ip_network(s["cidr"], strict=False)
        except ValueError:
            continue
        if n.version != 4:
            continue
        usable = n.num_addresses - (2 if n.prefixlen <= 30 else 0)
        L = {"subnet_id": s["id"], "subnet": s["cidr"], "name": s["name"] or "", "client": s["org"] or ""}
        o.add("tikmanager_ipam_subnet_used", "gauge", "Addresses in use in the subnet (IPAM)", L, used.get(s["id"], 0))
        o.add("tikmanager_ipam_subnet_size", "gauge", "Usable addresses in the subnet", L, usable)
        if s["dhcp_size"]:
            o.add("tikmanager_ipam_dhcp_pool_used", "gauge", "Leases in use in the subnet's DHCP pool", L, s["dhcp_used"] or 0)
            o.add("tikmanager_ipam_dhcp_pool_size", "gauge", "Addresses in the subnet's DHCP pool", L, s["dhcp_size"])


def _json(text):
    try:
        return json.loads(text) if text else None
    except (ValueError, TypeError):
        return None


# --- the Zabbix template ------------------------------------------------------------------------------------------
_NS = uuid.UUID("6f1f3c2e-5a41-4c8e-9d1b-7a1f0e2c9b40")   # fixed, so re-importing a newer template updates in place
TEMPLATE = "TikManager by HTTP"


def _u(name):
    return uuid.uuid5(_NS, name).hex


def zabbix_template(base_url):
    """A Zabbix 6.0+ template (JSON import format): one HTTP agent item fetches /api/v1/metrics every minute, and
    low-level discovery makes items and triggers per router, interface and subnet from it. Import it in Zabbix
    (Data collection > Templates > Import), link it to any host, and set {$TIKMANAGER.TOKEN} on the host."""
    master = "tikmanager.metrics"

    def dep(name, key, pattern, units="", vtype="FLOAT", extra=None):
        it = {"uuid": _u(key), "name": name, "type": "DEPENDENT", "key": key, "delay": "0", "value_type": vtype,
              "units": units, "master_item": {"key": master},
              "preprocessing": [{"type": "PROMETHEUS_PATTERN", "parameters": [pattern, "value", ""],
                                 "error_handler": "DISCARD_VALUE"}]}
        it.update(extra or {})
        return it

    def trig(expr, name, prio, desc=""):
        return {"uuid": _u("t:" + name), "expression": expr, "name": name, "priority": prio, "description": desc}

    def lld(name, key, metric, macros, items, extra_filter=None):
        rule = {"uuid": _u(key), "name": name, "type": "DEPENDENT", "key": key, "delay": "0", "master_item": {"key": master},
                "lifetime": "7d",
                "preprocessing": [{"type": "PROMETHEUS_TO_JSON", "parameters": [metric]}],
                "lld_macro_paths": [{"lld_macro": m, "path": p} for m, p in macros],
                "item_prototypes": items}
        if extra_filter:
            rule["filter"] = extra_filter
        return rule

    T = f"/{TEMPLATE}/"
    dev = 'device_id="{#ID}"'
    dev_items = [
        dep("{#CLIENT} {#NAME}: online", "tikmanager.device.up[{#ID}]", "tikmanager_device_up{" + dev + "}", vtype="UNSIGNED",
            extra={"valuemap": {"name": "Online"}, "trigger_prototypes": [trig(
                f"max({T}tikmanager.device.up[{{#ID}}],3m)=0", "{#CLIENT} {#NAME} is offline", "HIGH",
                "TikManager hasn't reached the router for 3 minutes.")]}),
        dep("{#CLIENT} {#NAME}: CPU", "tikmanager.device.cpu[{#ID}]", "tikmanager_device_cpu_percent{" + dev + "}", "%",
            extra={"trigger_prototypes": [trig(f"min({T}tikmanager.device.cpu[{{#ID}}],10m)>90",
                                               "{#CLIENT} {#NAME}: CPU above 90% for 10 minutes", "WARNING")]}),
        dep("{#CLIENT} {#NAME}: memory used", "tikmanager.device.mem.used[{#ID}]", "tikmanager_device_memory_used_bytes{" + dev + "}", "B"),
        dep("{#CLIENT} {#NAME}: memory total", "tikmanager.device.mem.total[{#ID}]", "tikmanager_device_memory_total_bytes{" + dev + "}", "B"),
        dep("{#CLIENT} {#NAME}: uptime", "tikmanager.device.uptime[{#ID}]", "tikmanager_device_uptime_seconds{" + dev + "}", "uptime",
            extra={"trigger_prototypes": [trig(f"last({T}tikmanager.device.uptime[{{#ID}}])<600",
                                               "{#CLIENT} {#NAME} restarted", "INFO", "Uptime is under 10 minutes.")]}),
        dep("{#CLIENT} {#NAME}: CVEs", "tikmanager.device.cves[{#ID}]", "tikmanager_device_cves{" + dev + "}", vtype="UNSIGNED"),
        dep("{#CLIENT} {#NAME}: update available", "tikmanager.device.update[{#ID}]", "tikmanager_device_update_available{" + dev + "}",
            vtype="UNSIGNED"),
    ]
    iface = 'device_id="{#ID}",interface="{#IFACE}"'
    if_items = [
        dep("{#NAME} {#IFACE}: running", "tikmanager.if.up[{#ID},\"{#IFACE}\"]", "tikmanager_interface_up{" + iface + "}", vtype="UNSIGNED"),
        dep("{#NAME} {#IFACE}: bits received", "tikmanager.if.in[{#ID},\"{#IFACE}\"]",
            "tikmanager_interface_receive_bits_per_second{" + iface + "}", "bps"),
        dep("{#NAME} {#IFACE}: bits sent", "tikmanager.if.out[{#ID},\"{#IFACE}\"]",
            "tikmanager_interface_transmit_bits_per_second{" + iface + "}", "bps"),
    ]
    sub = 'subnet_id="{#SID}"'
    ipam_items = [
        dep("{#CLIENT} {#SUBNET}: addresses used", "tikmanager.ipam.used[{#SID}]", "tikmanager_ipam_subnet_used{" + sub + "}", vtype="UNSIGNED"),
        dep("{#CLIENT} {#SUBNET}: size", "tikmanager.ipam.size[{#SID}]", "tikmanager_ipam_subnet_size{" + sub + "}", vtype="UNSIGNED"),
    ]
    ipam_items[0]["trigger_prototypes"] = [trig(
        f"last({T}tikmanager.ipam.used[{{#SID}}])/last({T}tikmanager.ipam.size[{{#SID}}])>0.9 and last({T}tikmanager.ipam.size[{{#SID}}])>=14",
        "{#CLIENT} {#SUBNET} is over 90% full", "WARNING")]
    template = {
        "uuid": _u("template"), "template": TEMPLATE, "name": TEMPLATE,
        "description": "Routers, interfaces and IPAM subnets from TikManager's Prometheus endpoint. Set {$TIKMANAGER.TOKEN} "
                       "to an API key with the 'metrics' scope (TikManager: Admin > API access).",
        "groups": [{"name": "Templates/Network devices"}],
        "items": [
            {"uuid": _u(master), "name": "TikManager: get metrics", "type": "HTTP_AGENT", "key": master, "delay": "1m",
             "history": "0", "trends": "0", "value_type": "TEXT", "url": "{$TIKMANAGER.URL}/api/v1/metrics",
             "headers": [{"name": "Authorization", "value": "Bearer {$TIKMANAGER.TOKEN}"}], "timeout": "15s"},
            dep("TikManager: open alerts", "tikmanager.alerts.open", "tikmanager_alerts_open", vtype="UNSIGNED"),
            dep("TikManager: routers waiting for approval", "tikmanager.devices.pending", 'tikmanager_devices{state="pending"}', vtype="UNSIGNED"),
        ],
        "discovery_rules": [
            lld("Routers", "tikmanager.devices.discovery", "tikmanager_device_up",
                [("{#ID}", "$.labels.device_id"), ("{#NAME}", "$.labels.device"), ("{#CLIENT}", "$.labels.client"),
                 ("{#SITE}", "$.labels.site"), ("{#MODEL}", "$.labels.model")], dev_items),
            lld("Interfaces", "tikmanager.interfaces.discovery", "tikmanager_interface_up",
                [("{#ID}", "$.labels.device_id"), ("{#NAME}", "$.labels.device"), ("{#IFACE}", "$.labels.interface"),
                 ("{#COMMENT}", "$.labels.comment")], if_items),
            lld("IPAM subnets", "tikmanager.ipam.discovery", "tikmanager_ipam_subnet_size",
                [("{#SID}", "$.labels.subnet_id"), ("{#SUBNET}", "$.labels.subnet"), ("{#CLIENT}", "$.labels.client")], ipam_items),
        ],
        "macros": [
            {"macro": "{$TIKMANAGER.URL}", "value": base_url.rstrip("/"), "description": "TikManager's address"},
            {"macro": "{$TIKMANAGER.TOKEN}", "type": "SECRET_TEXT", "value": "",
             "description": "An API key with the 'metrics' scope (Admin > API access)"},
        ],
        "valuemaps": [{"uuid": _u("vm:online"), "name": "Online",
                       "mappings": [{"value": "0", "newvalue": "Offline"}, {"value": "1", "newvalue": "Online"}]}],
    }
    return {"zabbix_export": {"version": "6.0", "groups": [{"uuid": _u("group"), "name": "Templates/Network devices"}],
                              "templates": [template]}}
