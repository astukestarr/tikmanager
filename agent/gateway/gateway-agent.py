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
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.1.1"
CFG = "/etc/tikmanager-gateway/config.json"
MGMT_KEY, OV_KEY = "/etc/tikmanager-gateway/mgmt.key", "/etc/tikmanager-gateway/overlay.key"
MGMT_IF, OV_IF = "tmgw0", "tmov0"
MGMT_CONF, OV_CONF = f"/etc/wireguard/{MGMT_IF}.conf", f"/etc/wireguard/{OV_IF}.conf"


def cfg():
    with open(CFG, encoding="utf-8") as f:
        return json.load(f)


def _local(url):
    return urllib.parse.urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")


def server_url(c):
    """TikManager's address - HTTPS only, so the gateway's key is never sent where it can be read on the way."""
    s = c["server"].rstrip("/")
    if not s.startswith("https://") and not _local(s):
        raise RuntimeError(f"refusing to talk to {s}: TikManager's address must start with https:// (the gateway key would travel unencrypted)")
    return s


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://") and not _local(newurl):
            raise urllib.error.HTTPError(newurl, code, "refused a redirect to plain HTTP", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(req, ctx):
    return urllib.request.build_opener(_HttpsOnly(), urllib.request.HTTPSHandler(context=ctx)).open(req, timeout=30)


def http(method, path, body=None):
    c = cfg()
    req = urllib.request.Request(server_url(c) + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + c["key"], "Content-Type": "application/json",
                                          "X-Agent-Version": VERSION})
    with _open(req, ssl.create_default_context()) as r:
        return json.loads(r.read() or b"null")


def fetch_text(path):
    """GET a plain-text resource from TikManager (e.g. the agent script) - no bearer, no JSON parse."""
    c = cfg()
    req = urllib.request.Request(server_url(c) + path, headers={"X-Agent-Version": VERSION})
    with _open(req, ssl.create_default_context()) as r:
        return r.read().decode()


class _Res:   # stand-in result when a command can't run at all, so callers can just check .returncode
    def __init__(self, returncode=127, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def run(*args, inp=None, timeout=30):
    """Run a command, tolerating a missing binary (returncode 127) or a timeout (124) instead of raising - so e.g. a
    firewall check on a box that doesn't have `nft` yet reports 'not installed' rather than crashing the agent."""
    try:
        return subprocess.run(args, input=inp, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return _Res(127)
    except subprocess.TimeoutExpired:
        return _Res(124)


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
    info["pkg"] = pkg_mgr()                                      # which package manager this distro uses
    info["updates_managed"] = info["pkg"] in ("apt-get", "dnf")  # whether TikManager can drive automatic updates here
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


def lan_cidr():
    """The box's primary LAN network in CIDR (for the SSH-from-LAN firewall rule). Best-effort; '' if unknown."""
    ip = lan_ip()
    if not ip:
        return ""
    for ln in run("ip", "-o", "-f", "inet", "addr", "show").stdout.splitlines():
        parts = ln.split()
        for i, tok in enumerate(parts):
            if tok == "inet" and i + 1 < len(parts) and parts[i + 1].startswith(ip + "/"):
                try:
                    return str(ipaddress.ip_interface(parts[i + 1]).network)
                except ValueError:
                    return ""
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


# --- automatic updates, driven by the policy TikManager pushes ----------------------------------------------------
# Distro-aware: apt (Debian/Ubuntu) uses unattended-upgrades; dnf (Fedora/RHEL/Rocky/Alma) uses dnf-automatic. Other
# package managers get the gateway + firewall + tunnels, but automatic updates are left to the admin (skipped + logged).
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def pkg_mgr():
    for m in ("apt-get", "dnf", "yum", "zypper", "pacman"):
        if shutil.which(m):
            return m
    return ""


def _oncal(u):
    wd = u.get("weekday")
    day = (WEEKDAYS[wd] + " ") if isinstance(wd, int) and 0 <= wd <= 6 else ""
    return "%s*-*-* %02d:00" % (day, int(u.get("hour", 3)))


def _timer_schedule(timer, oncal):
    """Point a systemd timer at our schedule via a drop-in, without touching the unit itself."""
    d = "/etc/systemd/system/%s.d" % timer
    os.makedirs(d, exist_ok=True)
    if write_conf("%s/tikmanager.conf" % d, "[Timer]\nOnCalendar=\nOnCalendar=%s\nRandomizedDelaySec=0\nPersistent=true\n" % oncal):
        run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", timer)
    run("systemctl", "restart", timer)


def _apply_updates_apt(u):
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
    _timer_schedule("apt-daily-upgrade.timer", _oncal(u))


def _apply_updates_dnf(u):
    if not u.get("enabled"):
        run("systemctl", "disable", "--now", "dnf-automatic.timer")
        return
    # dnf-automatic applies at the timer time; reboot is "when-needed" (right after) rather than a separate hour
    conf = ("[commands]\nupgrade_type = %s\nrandom_sleep = 0\ndownload_updates = yes\napply_updates = yes\nreboot = %s\n\n"
            "[emitters]\nemit_via = stdio\n\n[base]\ndebuglevel = 1\n"
            % ("default" if u.get("mode") == "all" else "security", "when-needed" if u.get("auto_reboot") else "never"))
    write_conf("/etc/dnf/automatic.conf", conf)
    _timer_schedule("dnf-automatic.timer", _oncal(u))


def apply_updates(u):
    """Configure automatic updates from the pushed policy, using this distro's mechanism. Idempotent."""
    if not isinstance(u, dict):
        return
    mgr = pkg_mgr()
    if mgr == "apt-get":
        _apply_updates_apt(u)
    elif mgr == "dnf":
        _apply_updates_dnf(u)
    elif u.get("enabled"):
        print("tikmanager-gateway-agent: automatic updates aren't managed on this distro (%s); set them up manually"
              % (mgr or "unknown"), file=sys.stderr)


# --- host firewall (nftables), driven by the policy TikManager pushes --------------------------------------------
# TikManager manages only its own table `inet tikmanager`, so it never touches other nftables rules. Inbound is
# default-deny, but loopback, established/related and the WireGuard interfaces (tmgw0 management + tmov0 overlay) are
# ALWAYS accepted - so turning the firewall on can never cut off TikManager's management tunnel or the agent's own
# phone-home (which is established/return traffic over the box's normal internet route).
FW_FILE = "/etc/tikmanager-gateway/firewall.nft"
NFT_CONF = "/etc/nftables.conf"
FW_INCLUDE = 'include "%s"' % FW_FILE


def _nft_bin():
    return shutil.which("nft") or "/usr/sbin/nft"


def _ensure_nft():
    if run("nft", "--version").returncode == 0:
        return True
    mgr = pkg_mgr()
    if mgr == "apt-get":
        run("apt-get", "update", timeout=600)
        run("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "nftables", timeout=600)
    elif mgr == "dnf":
        run("dnf", "install", "-y", "nftables", timeout=600)
    elif mgr == "yum":
        run("yum", "install", "-y", "nftables", timeout=600)
    elif mgr == "zypper":
        run("zypper", "--non-interactive", "install", "-y", "nftables", timeout=600)
    elif mgr == "pacman":
        run("pacman", "-Sy", "--noconfirm", "--needed", "nftables", timeout=600)
    return run("nft", "--version").returncode == 0


FW_SERVICE = "/etc/systemd/system/tikmanager-firewall.service"


def _set_fw_service(on):
    """Load our nftables ruleset on every boot via our own systemd oneshot - distro-independent, so we don't have to know
    each distro's /etc/nftables.conf path or how its nftables.service is wired."""
    if on:
        unit = ("[Unit]\nDescription=TikManager gateway firewall (nftables)\nAfter=network-pre.target\n"
                "Wants=network-pre.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                "ExecStart=%s -f %s\nExecReload=%s -f %s\n[Install]\nWantedBy=multi-user.target\n"
                % (_nft_bin(), FW_FILE, _nft_bin(), FW_FILE))
        if write_conf(FW_SERVICE, unit):
            try:
                os.chmod(FW_SERVICE, 0o644)   # unit files should be world-readable (avoids a systemd warning)
            except OSError:
                pass
            run("systemctl", "daemon-reload")
        run("systemctl", "enable", "tikmanager-firewall.service")
    elif os.path.exists(FW_SERVICE):
        run("systemctl", "disable", "tikmanager-firewall.service")
        try:
            os.remove(FW_SERVICE)
        except OSError:
            pass
        run("systemctl", "daemon-reload")


def _set_nft_include(present):
    """Add or remove the firewall include in /etc/nftables.conf (appended AFTER its `flush ruleset`), so nftables.service
    loads our table at boot. We never reorder or remove anything else in that file."""
    try:
        with open(NFT_CONF, encoding="utf-8") as f:
            lines = [ln.rstrip("\n") for ln in f]
    except OSError:
        lines = ["#!/usr/sbin/nft -f", "flush ruleset"]
    has = any(ln.strip() == FW_INCLUDE for ln in lines)
    if present and not has:
        lines.append(FW_INCLUDE)
    elif not present and has:
        lines = [ln for ln in lines if ln.strip() != FW_INCLUDE]
    else:
        return
    with open(NFT_CONF, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def firewall_ruleset(fw, conf):
    ov_port = int((conf.get("overlay") or {}).get("port") or 51821)
    inp = ['iif "lo" accept', "ct state established,related accept", "ct state invalid drop",
           'iifname { "%s", "%s" } accept' % (MGMT_IF, OV_IF)]
    if fw.get("ping", True):
        inp += ["meta l4proto icmp accept", "meta l4proto ipv6-icmp accept"]
    ssh = fw.get("ssh") or "anywhere"
    if ssh == "anywhere":
        inp.append("tcp dport 22 accept")
    elif ssh == "lan":
        lc = lan_cidr()
        if lc:
            inp.append("tcp dport 22 ip saddr %s accept" % lc)
        # else: reachable only over WireGuard (already accepted above) - we never fall back to open-to-all
    # ssh == "wg": only via the WireGuard interfaces, which are already accepted
    inp.append("udp dport %d accept" % ov_port)   # the overlay WireGuard tunnel's inbound port

    def plist(v):
        return ", ".join(str(int(x)) for x in (v or []))
    if plist(fw.get("tcp")):
        inp.append("tcp dport { %s } accept" % plist(fw.get("tcp")))
    if plist(fw.get("udp")):
        inp.append("udp dport { %s } accept" % plist(fw.get("udp")))
    fwd = ["ct state established,related accept", 'iifname "%s" accept' % OV_IF, 'oifname "%s" accept' % OV_IF]
    return ("#!/usr/sbin/nft -f\n"
            "table inet tikmanager {}\n"            # ensure it exists so the delete can't fail (atomic replace idiom)
            "delete table inet tikmanager\n"
            "table inet tikmanager {\n"
            "  chain input {\n    type filter hook input priority 0; policy drop;\n    " + "\n    ".join(inp) + "\n  }\n"
            "  chain forward {\n    type filter hook forward priority 0; policy drop;\n    " + "\n    ".join(fwd) + "\n  }\n"
            "  chain output {\n    type filter hook output priority 0; policy accept;\n  }\n"
            "}\n")


def firewall_status(fw):
    """What the box's firewall actually looks like right now, so TikManager can confirm it's installed and active
    (not just that a policy was pushed). Reported on every check-in."""
    nft_ok = run("nft", "--version").returncode == 0
    active = nft_ok and run("nft", "list", "table", "inet", "tikmanager").returncode == 0
    return {"managed": bool(isinstance(fw, dict) and fw.get("enabled")), "installed": nft_ok, "active": bool(active)}


def apply_firewall(fw, conf):
    """Apply the pushed nftables policy to our own table. Idempotent (only writes/reloads on change)."""
    if not isinstance(fw, dict):
        return
    if not fw.get("enabled"):   # back out cleanly: drop our table + boot service, leave the rest of nftables alone
        if run("nft", "list", "table", "inet", "tikmanager").returncode == 0:
            run("nft", "delete", "table", "inet", "tikmanager")
        _set_fw_service(False)
        _set_nft_include(False)   # also remove the legacy /etc/nftables.conf include, if an older agent added one
        return
    if not _ensure_nft():
        return
    write_conf(FW_FILE, firewall_ruleset(fw, conf))
    run("nft", "-f", FW_FILE)      # apply now - replaces only our table, other tables untouched
    _set_fw_service(True)          # and load it on every boot (our own systemd unit, distro-independent)
    _set_nft_include(False)        # migrate off the old /etc/nftables.conf include if a previous agent added it


# --- self-update: replace this script in place when TikManager serves a newer agent ------------------------------
def _vt(s):
    return tuple(int(x) for x in re.findall(r"\d+", str(s or "")))


def self_update(latest):
    """If TikManager advertises a newer agent than we're running, download /gateway/agent.py and replace this script
    atomically. The next timer run (2 min) executes the new code - so agent changes reach deployed gateways without a
    reinstall. Only ever moves forward (strictly newer version), and sanity-checks the download before swapping."""
    if not latest or _vt(latest) <= _vt(VERSION):
        return
    new = fetch_text("/gateway/agent.py")
    if 'VERSION = "%s"' % latest not in new or "def sync(" not in new or len(new) < 1000:
        return   # not the agent we expected - don't swap
    me = os.path.realpath(__file__)
    tmp = me + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    os.chmod(tmp, 0o755)
    os.replace(tmp, me)   # atomic on the same filesystem
    print("tikmanager-gateway-agent: self-updated %s -> %s (next run uses it)" % (VERSION, latest), file=sys.stderr)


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
    try:
        apply_firewall(conf.get("firewall") or {}, conf)
    except Exception as e:  # noqa: BLE001 - a firewall hiccup must not stop the report; the next run retries
        print("tikmanager-gateway-agent: firewall: %s" % e, file=sys.stderr)
    http("POST", "/api/gateway/report", {"os_info": os_info(), "wg_status": wg_status(OV_IF),
                                         "firewall": firewall_status(conf.get("firewall") or {})})
    try:
        self_update(conf.get("agent_version"))   # last: apply/report with current code, then roll forward for next run
    except Exception as e:  # noqa: BLE001 - a self-update hiccup must not fail the run; the next run retries
        print("tikmanager-gateway-agent: self-update: %s" % e, file=sys.stderr)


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
