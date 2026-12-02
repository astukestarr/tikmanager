#!/usr/bin/env python3
"""TikManager Ubuntu Gateway agent (standard library only).

Run periodically by a systemd timer. It:
  - pulls its config from TikManager (bearer-authed) and applies it with wg-quick / wg syncconf -
    a management WireGuard interface (tmgw0) dialing back to TikManager, and an overlay interface (tmov0)
    that is the hub for remote routers and Windows clients;
  - reports this box's facts and its overlay peer handshakes back to TikManager.

Private keys live only in /etc/tikmanager-gateway/{mgmt,overlay}.key and never leave the box; TikManager only ever
receives the public keys and the status report. The enrol token in config.json is this box's only secret to TikManager.
"""
import json
import os
import socket
import ssl
import subprocess
import sys
import urllib.request

VERSION = "1.0.0"
CFG = "/etc/tikmanager-gateway/config.json"
MGMT_KEY, OV_KEY = "/etc/tikmanager-gateway/mgmt.key", "/etc/tikmanager-gateway/overlay.key"
MGMT_IF, OV_IF = "tmgw0", "tmov0"
MGMT_CONF, OV_CONF = f"/etc/wireguard/{MGMT_IF}.conf", f"/etc/wireguard/{OV_IF}.conf"


def cfg():
    with open(CFG, encoding="utf-8") as f:
        return json.load(f)


def http(method, path, body=None):
    c = cfg()
    req = urllib.request.Request(c["server"].rstrip("/") + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + c["key"], "Content-Type": "application/json",
                                          "X-Agent-Version": VERSION})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        return json.loads(r.read() or b"null")


def run(*args, inp=None):
    return subprocess.run(args, input=inp, capture_output=True, text=True, timeout=30)


def read_key(p):
    with open(p, encoding="utf-8") as f:
        return f.read().strip()


# --- facts about this box ----------------------------------------------------------------------------------------
def os_info():
    info = {"wireguard": (run("wg", "--version").stdout.split()[1] if run("wg", "--version").returncode == 0 else "")}
    try:
        rel = dict(l.strip().split("=", 1) for l in open("/etc/os-release", encoding="utf-8") if "=" in l)
        info["distro"] = rel.get("PRETTY_NAME", "").strip('"')
    except OSError:
        info["distro"] = ""
    info["kernel"] = run("uname", "-r").stdout.strip()
    info["hostname"] = socket.gethostname()
    info["cores"] = os.cpu_count() or 1
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            up = int(float(f.read().split()[0]))
        info["uptime"] = f"{up // 86400}d {up % 86400 // 3600}h"
    except OSError:
        info["uptime"] = ""
    try:
        mem = dict((p[0].rstrip(":"), int(p[1])) for p in (l.split() for l in open("/proc/meminfo", encoding="utf-8")) if len(p) >= 2)
        total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        info["mem_pct"] = round((total - avail) / total * 100) if total else None
    except OSError:
        info["mem_pct"] = None
    try:
        st = os.statvfs("/")
        info["disk_pct"] = round((st.f_blocks - st.f_bfree) / st.f_blocks * 100) if st.f_blocks else None
    except OSError:
        info["disk_pct"] = None
    return info


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


def wg_status(iface):
    r = run("wg", "show", iface, "dump")
    if r.returncode != 0:
        return {"peers": []}
    lines = r.stdout.strip().splitlines()
    peers = []
    for ln in lines[1:]:   # first line is the interface itself
        f = ln.split("\t")
        if len(f) >= 5:
            peers.append({"pubkey": f[0], "endpoint": f[2], "allowed": f[3],
                          "handshake": int(f[4]) if f[4].isdigit() else 0,
                          "rx": int(f[5]) if len(f) > 5 and f[5].isdigit() else 0,
                          "tx": int(f[6]) if len(f) > 6 and f[6].isdigit() else 0})
    return {"peers": peers}


# --- applying the config -----------------------------------------------------------------------------------------
def write_conf(path, text):
    old = ""
    try:
        with open(path, encoding="utf-8") as f:
            old = f.read()
    except OSError:
        pass
    if old == text:
        return False
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)
    return True


def apply_iface(iface, conf_path):
    up = run("wg", "show", iface).returncode == 0
    if not up:
        run("wg-quick", "up", conf_path)
    else:   # already up: apply changes without dropping the tunnel
        stripped = run("wg-quick", "strip", conf_path)
        if stripped.returncode == 0:
            run("wg", "syncconf", iface, "/dev/stdin", inp=stripped.stdout)


def mgmt_conf(m):
    if not m.get("address") or not m.get("peer_pubkey"):
        return None
    return (f"[Interface]\nPrivateKey = {read_key(MGMT_KEY)}\nAddress = {m['address']}\n\n"
            f"[Peer]\nPublicKey = {m['peer_pubkey']}\nEndpoint = {m['endpoint']}\n"
            f"AllowedIPs = {', '.join(m.get('allowed') or [])}\nPersistentKeepalive = {m.get('keepalive', 25)}\n")


def overlay_conf(o):
    if not o.get("address"):
        return None
    out = [f"[Interface]\nPrivateKey = {read_key(OV_KEY)}\nAddress = {o['address']}\nListenPort = {o.get('port', 51821)}\n"]
    for p in o.get("peers") or []:
        if p.get("pubkey") and p.get("allowed"):
            out.append(f"\n[Peer]\nPublicKey = {p['pubkey']}\nAllowedIPs = {', '.join(p['allowed'])}\n")
    return "".join(out)


# --- automatic updates (unattended-upgrades), driven by the policy TikManager pushes ------------------------------
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
TIMER_DROPIN = "/etc/systemd/system/apt-daily-upgrade.timer.d/tikmanager.conf"


def apply_updates(u):
    """Configure unattended-upgrades from the pushed policy. Idempotent (only writes/reloads on change)."""
    if not isinstance(u, dict):
        return
    if not u.get("enabled"):
        write_conf("/etc/apt/apt.conf.d/20auto-upgrades",
                   'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n')
        return
    origins = ['"${distro_id}:${distro_codename}-security";',
               '"${distro_id}ESMApps:${distro_codename}-apps-security";',
               '"${distro_id}ESM:${distro_codename}-infra-security";']
    if u.get("mode") == "all":
        origins.append('"${distro_id}:${distro_codename}-updates";')
    conf = ("Unattended-Upgrade::Allowed-Origins {\n  " + "\n  ".join(origins) + "\n};\n"
            + 'Unattended-Upgrade::Automatic-Reboot "%s";\n' % ("true" if u.get("auto_reboot") else "false")
            + 'Unattended-Upgrade::Automatic-Reboot-Time "%02d:00";\n' % int(u.get("reboot_hour", 4)))
    write_conf("/etc/apt/apt.conf.d/52tikmanager-unattended", conf)
    write_conf("/etc/apt/apt.conf.d/20auto-upgrades",
               'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    wd = u.get("weekday")
    day = (WEEKDAYS[wd] + " ") if isinstance(wd, int) and 0 <= wd <= 6 else ""
    oncal = "%s*-*-* %02d:00" % (day, int(u.get("hour", 3)))
    os.makedirs("/etc/systemd/system/apt-daily-upgrade.timer.d", exist_ok=True)
    if write_conf(TIMER_DROPIN, "[Timer]\nOnCalendar=\nOnCalendar=%s\nRandomizedDelaySec=0\nPersistent=true\n" % oncal):
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "apt-daily-upgrade.timer")
        run("systemctl", "restart", "apt-daily-upgrade.timer")


def sync():
    conf = http("GET", "/api/gateway/config")
    for iface, path, text in ((MGMT_IF, MGMT_CONF, mgmt_conf(conf.get("mgmt") or {})),
                              (OV_IF, OV_CONF, overlay_conf(conf.get("overlay") or {}))):
        if text:
            write_conf(path, text)
            apply_iface(iface, path)
    try:
        apply_updates(conf.get("updates") or {})
    except Exception as e:  # noqa: BLE001 - an update-config hiccup must not stop the WireGuard sync or the report
        print("tikmanager-gateway-agent: updates: %s" % e, file=sys.stderr)
    http("POST", "/api/gateway/report", {"os_info": os_info(), "wg_status": wg_status(OV_IF)})


def register(mgmt_pub, overlay_pub):
    endpoint = ""   # TikManager fills a usable endpoint on the admin side if this is blank
    http("POST", "/api/gateway/register", {"mgmt_pubkey": mgmt_pub, "overlay_pubkey": overlay_pub,
                                           "endpoint": endpoint, "lan_ip": lan_ip(), "os_info": os_info()})


if __name__ == "__main__":
    try:
        if "--register" in sys.argv:
            a = sys.argv
            register(a[a.index("--mgmt-pub") + 1] if "--mgmt-pub" in a else "",
                     a[a.index("--overlay-pub") + 1] if "--overlay-pub" in a else "")
        else:
            sync()
    except Exception as e:  # noqa: BLE001 - a timer run must not crash loudly; the next run retries
        print(f"tikmanager-gateway-agent: {e}", file=sys.stderr)
        sys.exit(1)
