"""TikManager web server (standard library only). In production it listens on 127.0.0.1 behind Caddy.

    python server.py             (TM_DEV=1 for simulated routers and a local dev sign-in)
"""
import base64
import csv
import dataclasses
import html
import io
import zipfile
import ipaddress
import json
import mimetypes
import socket
import hmac
import secrets
import subprocess
import re
import threading
import time
import traceback
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import adoption
import topology
import discovered as discovered_mod
from config import ROOT, master_key, settings
from db import DB
from entra import STATE_COOKIE, AuthError, Entra
import difflib
from backups import Backups, normalize
from poller import Poller
from routeros import RouterError, RouterOS, SimRouter
from upgrades import CHANNELS as UPGRADE_CHANNELS, Upgrades
from vpn import VpnError, Vpns
from wgbuild import WgBuilds, WgError
from diagnostics import Diagnostics
import bgpcheck
import routingbuild
import routingrules
from traceroute import TraceError, Tracer, options as trace_options
from dnscheck import POPULAR, DnsCheck, DnsError
import diagbundle
import osmshapes
from maptiles import MapTiles, TileError
from ipam import Ipam, IpamError, FIELD_KINDS
from ipamreq import IpRequests
from collectors import agent_latest_version as agent_collector_version
import reports as reportlib
from reportsched import ReportSchedules, ScheduleError
from ipsecbuild import IpsecBuilds, IpsecError
from mplsbuild import MplsBuilds, MplsCores, MplsError
from dualwan import DualWanBuilds, DualWanError
import logforward
from logforward import LogForwards, LogFwdError
from firewall import Firewall, FirewallError
from ports import Ports, PortsError
from restore import Restore, RestoreError
import webauthn
from secevents import SecurityEvents
from observatory import Observatory
from reachability import Reachability
from offsite import OffsiteBackup, OffsiteError
from winbox import WinboxRelay
from ubnt import NetError, Ubnt
from wgport import WgPort
from mailer import Mailer, MailError
from lifecycle import Lifecycle
from rossec import RosSecurity
from autoblock import AutoBlock
from geoip import GeoError, GeoIP
from threatlists import SOURCES as THREAT_SOURCES, ThreatError, ThreatLists
from regionblock import RegionBlock, RegionError
from flows import Flows, MIN_MEM as FLOWS_MIN_MEM
from logarchive import LogArchive
import archivedest
from tunnels import Tunnels
import hoststat
from devkind import kind as device_kind, KINDS as DEVICE_KINDS
from routerlogs import RouterLogs, SEVERITIES as LOG_SEVERITIES
from webhooks import FORMATS as WEBHOOK_FORMATS, PLACEHOLDERS as WEBHOOK_PLACEHOLDERS, WebhookError, Webhooks
from alerts import Alerts, KINDS as ALERT_KINDS
from scriptlib import LibraryError, ScriptLibrary, secrets as script_secrets
from mikrotikdocs import DocsError, MikrotikDocs
import vpninv
import healthdash
healthdash.TM_IP = settings.wg_server_ip   # one-click "Limit WebFig to TikManager" uses it


def controller_ip_for(d):
    """The controller's address as this router reaches us from - the WireGuard IP, or (direct mode) the overlay IP.
    Used wherever a router's API user / web service / firewall is source-locked to the controller."""
    return settings.direct_controller_ip if (d and d.get("conn_mode") == "direct") else settings.wg_server_ip
import compliance
import dashboards
from messages import Messages
from checks import CheckError, Checks
from isp import ISPs
from roles import ADMIN as ROLE_ADMIN, CLIENT_LABEL, CLIENT_PERM_IDS, ClientRoles, LABEL as PERM_LABEL, NONE as ROLE_NONE, Roles, rule_for
import whatsnew
from f2b import F2b
from remoteaccess import RemoteAccess, RaError
from tasks import PLACEHOLDERS, Tasks, next_run
from apikeys import ApiKeys, KeyRefused, SCOPES as API_SCOPES
from credexpiry import CredExpiry
import endpoints
import metrics as prom   # Prometheus /api/v1/metrics + the Zabbix template
from mcpserver import Mcp
import scanaccess
from scanaccess import ScanAccess, ScanError
import guestnet
from guestnet import GuestNets, GuestError
import splashlib
from splashlib import SplashLibrary
from collectors import Collectors
from gateways import Gateways
from mods import Mods, SERVED as MOD_TYPES
from modlib import ModLibrary, ModLibraryError
from kb import Kb
from security import (MAX_FAILS, LOCK_SECONDS, SESSION_COOKIE, SESSION_SECONDS, RateLimiter, Sessions, check_password,
                      check_totp, cookie, derive, hash_password, new_totp_secret, password_problem, read_cookie, token,
                      token_hash, totp_uri)
from branding import Branding
from appsettings import AppSettings
from updates import Updates
MANAGED_VPN_OFF = "Site-to-site VPNs managed by TikManager are turned off for now (TM_MANAGED_VPN). VPNs already on the routers keep running."
from version import __version__
import urllib.request
from integrations import IntegrationError, Integrations, norm
from thumbs import Thumbs
from vault import Vault
from wg import WireGuard, valid_key

STATIC = ROOT / "static"
mimetypes.add_type("font/woff2", ".woff2")   # Windows' registry often lacks this; the UI font is served from static/fonts
MAX_BODY = 64 * 1024
TECH_ROLES = ("admin", "tech", "readonly")
CLIENT_ROLES = ("admin", "viewer")
INVITE_TTL = 7 * 86400
# appearance each person can pick (static/theme.js has the same lists)
THEMES = ("company", "navy", "slate", "ocean", "forest", "plum", "tiki")
MODES = ("system", "light", "dark")


def user_prefs(user_id) -> dict:
    row = db.one("SELECT prefs FROM users WHERE id=?", (user_id,))
    try:
        p = json.loads((row or {}).get("prefs") or "{}")
    except ValueError:
        p = {}
    out = {"theme": p.get("theme") if p.get("theme") in THEMES else "company",
           "mode": p.get("mode") if p.get("mode") in MODES else "system"}
    if isinstance(p.get("whatsnew"), dict):   # kept when the appearance is saved (the What's new tour's "seen" record)
        out["whatsnew"] = p["whatsnew"]
    if isinstance(p.get("dash"), dict):   # the person's "My dashboard" widget layout
        out["dash"] = p["dash"]
    if p.get("home") == "ipam":   # "Start in IPAM when I sign in" (the IPAM dashboard's checkbox)
        out["home"] = "ipam"
    if p.get("units") in ("metric", "imperial"):   # IPAM measurements: feet and inches or metres (unset = browser's locale)
        out["units"] = p["units"]
    return out

db = DB(settings.data_dir / "tikmanager.db")
KEY = master_key()
sessions = Sessions(db)
entra = Entra(settings)
from oidc import Oidc
oidc = Oidc(settings)
wg = WireGuard(settings)
tunnels = Tunnels(db, settings, wg)   # live per-router tunnel bandwidth (the Tunnels page)
poller = Poller(db, settings, KEY)
thumbs = Thumbs(settings.data_dir)
brand = Branding(db, settings.data_dir)
reportgen = reportlib.Reports(db, brand)   # Reports page: PDF / Excel / CSV
reportlib.KINDS.update({k: v[0].split(" (")[0] for k, v in ALERT_KINDS.items()})
REPORT_SLOTS = threading.BoundedSemaphore(2)   # big reports take seconds: at most two built at once
poller.thumbs = thumbs
backups = Backups(db, settings, Vault(KEY, dev=settings.dev), poller.client)
sysconf = AppSettings(db, backups.vault, settings)   # Admin > Settings values over the settings-file defaults
sysconf.apply()
updates = Updates(settings)
updates.channel_store = (lambda: db.setting("update_channel", "stable"), lambda ch: db.set_setting("update_channel", ch))
upgrades = Upgrades(db, poller.client, backups)
tasks = Tasks(db, poller.client, backups, upgrades)
integ =Integrations(db, backups.vault, settings)
upgrades.integ = integ   # lets the upgrade engine open/close ConnectWise tickets (constructed after upgrades)
vpns = Vpns(db, poller.client, backups)
wgbuilds = WgBuilds(db, poller.client, backups)   # Router Wizard > WireGuard Builder: point-to-point tunnel between two routers
ipsecbuilds = IpsecBuilds(db, poller.client, backups, backups.vault)   # Router Wizard > IPsec Tunnel: MikroTik to any-brand far end
mplsbuilds = MplsBuilds(db, poller.client, backups)   # Router Wizard > MPLS (VPLS): experimental L2 pseudowire between two routers
mplscores = MplsCores(db, poller.client, backups)   # Router Wizard > MPLS Core: experimental OSPF+LDP backbone across routers
scanacc = ScanAccess(db, poller.client, KEY, derive)   # Router Wizard > Scanner access: read-only REST login for ConnectSecure & co
GUEST_PREVIEWS = {}   # token -> (expires, html): splash page previews for the designer (Router Wizard > Guest network)


def guest_page_url(gid, name):
    """Where a router downloads a guest network's splash page file (unauthenticated - the pages are public anyway)."""
    return f"{settings.public_url.rstrip('/')}/guest-pages/{gid}/{derive(KEY, f'guest-pages:{gid}')}/{name}"


logfwd = LogForwards(db, poller.client)   # Router Wizard > Log forwarding: router logs to a client's SIEM / MDR
dualwanbuilds = DualWanBuilds(db, poller.client, backups)   # Router Wizard > Dual-WAN: experimental failover between two WAN uplinks
routingbuilds = routingbuild.RoutingBuilds(db, poller.client, backups, backups.vault, protect=settings.wg_network,   # Router Wizard > BGP / OSPF / Route Filter (experimental)
                                           watch=4 if settings.dev else routingbuild.WATCH)
diag = Diagnostics(db, poller.client, settings, poller.api_password)   # Diagnostics: Traffic Watch, Speed Test, Link test
maptiles = MapTiles(db, settings.data_dir)   # street-map squares for the Locations globe, fetched and cached here
ipam = Ipam(db, poller.client, settings)   # IPAM: separated /ipam workspace - subnets/addresses discovered from routers + manual
remote = RemoteAccess(db, poller.client, backups)   # Router page > Remote access (WireGuard for Windows into a router)
remote.start()   # automatic revoke at each person's expiry date
vpninv.SHOW_TM_VPN = not settings.managed_vpn   # while managed VPNs are off, their tunnels show read-only under Existing VPNs
firewall = Firewall(db, poller.client, backups)
ports = Ports(db, poller.client, backups)   # port diagram, VLAN grids, VLAN changes with automatic undo
restore = Restore(db, poller.client, backups)   # put sections of a backup back on its router, with automatic undo
passkeys = webauthn.Passkeys(db, settings.public_url)   # sign in with a passkey instead of password + authenticator code
observatory = Observatory(db, settings)   # Mozilla Observatory grade of the public URL
reach = Reachability(db, settings, observatory)   # connectivity test from the internet (on request)
secev = SecurityEvents(db, settings)   # sign-in attempts: TikManager, its Ubuntu server, routers
routerlogs = RouterLogs(db)   # every router log line, for the Logs page and log alert rules
secev.logs = routerlogs
library = ScriptLibrary(db, integ)   # community RouterOS script library on GitHub
splashes = SplashLibrary(library)   # splash page designs: built in + splash/*.json in the same community library
alerts = Alerts(db, settings, integ, updates, observatory, secev)   # ConnectWise tickets / Teams when something's wrong
alerts.reach = reach
alerts.logs = routerlogs
alerts.remote = remote   # unusual remote-access connections (new address, a key used from two places)
offsite = OffsiteBackup(db, settings, integ)   # backups to your own FTPS / FTP / WebDAV storage
alerts.offsite = offsite
unifi = Ubnt(db, backups.vault, settings)   # UniFi + UISP connections: sites and devices, each site assigned to a client
guestnets = GuestNets(db, poller.client, backups.vault, guest_page_url, unifi, NetError)   # Router Wizard > Guest network (+ UniFi SSIDs) + the Front desk page
alerts.unifi = unifi
ipreqs = IpRequests(db, ipam, None, settings.public_url)   # IP address requests (mailer set once it exists, below)
ipam.unifi = unifi   # IPAM sync also places a client's UniFi / UISP devices by their LAN IP
winbox = WinboxRelay(db, settings, secev, poller.client, backups)   # Winbox to routers through TikManager (on-demand, address-locked)
secev.winbox_who = winbox.who   # label router log lines from the relay with the session's technician
wgport = WgPort(db, settings, poller.client, sysconf)   # moving the WireGuard port without stranding routers
reach.wgport = wgport
mailer = Mailer(integ, settings)   # email: alerts, invitations, tests
ipreqs.mailer = mailer
schedules = ReportSchedules(db, reportgen, mailer, brand, settings.public_url)   # Reports > Scheduled emails
alerts.mailer = mailer
guestnets.mailer = mailer   # e-mails the new guest Wi-Fi password + sign after a scheduled change
alerts.ipam = ipam   # where a router stands (rack, room, floor), for the alert text and its 3D link
alerts.webhooks = Webhooks(db, backups.vault)   # alerts to Slack, Discord, ntfy, JSON or custom endpoints
lifecycle = Lifecycle(db, settings.data_dir, thumbs)   # router age and discontinued models (from mikrotik.com)
rossec = RosSecurity(db, settings.data_dir)   # known CVEs and missed MikroTik security releases per router
mdocs = MikrotikDocs(settings.data_dir)   # MikroTik's own documentation (manual.mikrotik.com) in the Help Center
autoblock = AutoBlock(db, settings, poller.client, secev)   # addresses guessing router passwords: blocked on every router
geo = GeoIP(settings.data_dir, lambda: integ.config("ipinfo").get("token", ""), dev=settings.dev)   # IPinfo Lite, per country
tracer = Tracer(diag, geo, STATIC / "map" / "codes.json")   # Diagnostics > Traceroute
dnscheck = DnsCheck(diag, tracer, db)   # Diagnostics > DNS Checker (places servers the way the traceroute does)
threats = ThreatLists(settings.data_dir, dev=settings.dev)   # known bad networks (Spamhaus DROP + FireHOL Level 1)
region = RegionBlock(db, settings, poller.client, geo, autoblock, threats)   # region (country) blocking + known bad networks per client
flowlog = Flows(db, settings, geo, poller.client, routerlogs)
archive = LogArchive(db, settings, integ, routerlogs, flowlog)   # long-term log/flow archiving to your own storage (compliance)
routerlogs.archive = archive   # archive-aware prune: keep a complete month locally until it's been archived off-appliance
flowlog.archive = archive
msgs = Messages(db)
roles = Roles(db, settings.tech_admins.split(","))
client_roles = ClientRoles(db)   # finer-grained roles for client users (Admin > Clients > Client roles)
checks = Checks(db, poller.client)   # critical checks: addresses a client's routers must reach (pinged from each router)
alerts.checks = checks
isps = ISPs(db, settings, geo, wg, lambda: integ.config("cloudflare").get("token", ""))   # which ISP each router's links use; outages
alerts.isps = isps   # technician roles and their permissions (Admin > Technicians > Roles)   # the bell: release notes and notices, acknowledged per person   # Flows pilot: Traffic Flow (IPFIX) over the tunnel
apikeys = ApiKeys(db)                  # Admin > API access: tokens that let other systems pull data over /api/v1
mcp = Mcp(db, __version__, device_kind)   # /api/v1/mcp: the same keys, read-only tools for AI assistants
alerts.apikeys = apikeys               # a key used from a new address, refused, or about to expire
creds = CredExpiry(db, integ, unifi, settings)   # Admin > Keys & expiry: when the keys TikManager uses elsewhere run out
alerts.creds = creds
collectors = Collectors(db, backups.vault)   # Admin > Collectors: on-site agents that scan a client's LAN and report to IPAM
gateways = Gateways(db, wg, backups.vault, poller.client, backups)   # Devices > Gateways: onsite Linux boxes managed over WireGuard
mods = Mods(ROOT, settings.data_dir)   # downloadable look-and-feel packages (static/mods built-ins + data/mods imports) for the app / PWA
modlib = ModLibrary(lambda: settings.mods_repo)   # the community mod library (a GitHub repo) to browse and import mods from
kb = Kb(db)                            # Help Center > Knowledge Base: how-to articles technicians write
api_limit = RateLimiter(300, 60)       # per key: 300 requests a minute
login_limit = RateLimiter(10, 300)     # per IP
topo_cache: dict = {}                  # device id -> (read at, raw tables) for the network map (60 s)
geo_lock = threading.Lock()
geo_last = [0.0]
adopt_limit = RateLimiter(30, 300)     # per IP
notes_limit = RateLimiter(60, 300)
def exceptions_map(device_ids=None):
    """Accepted findings that haven't expired: {device_id: {key: row}}."""
    out = {}
    for r in db.q("SELECT * FROM exceptions WHERE expires_at IS NULL OR expires_at > ?", (time.time(),)):
        if device_ids is None or r["device_id"] in device_ids:
            out.setdefault(r["device_id"], {})[r["key"]] = r
    return out


def switch_https(d, user, cl=None):
    """Move TikManager's management connection for router d to HTTPS: set up www-ssl (routeros.https_setup - keeps the
    port and certificate it has, limits who can reach it), prove HTTPS answers over the tunnel, and only then switch.
    If HTTPS doesn't answer, www-ssl is put back as it was and TikManager stays on HTTP. Returns a sentence for people."""
    cl = cl or poller.client(d)
    info = cl.https_setup(controller_ip_for(d))
    try:
        fp = cl.https_test(info["port"])
    except RouterError as e:
        try:
            cl.https_revert(info)
        except RouterError:
            pass
        raise RouterError(f"HTTPS didn't answer over the tunnel ({e}) - www-ssl was put back as it was and TikManager stays on HTTP.") from None
    db.run("UPDATE devices SET api_tls_port=?, api_tls_fp=?, api_tls_new=NULL WHERE id=?", (info["port"], fp, d["id"]))
    what = f"HTTPS on port {info['port']}" + (" (new self-signed certificate)" if info.get("created_cert") else "") + \
        (f"; www-ssl available from {info['allowed']}" if "address" in info.get("changed", {}) or "available-from" in info.get("changed", {}) else "")
    db.event(d["id"], d["org_id"], "management https", f"TikManager now manages the router over {what} (by {user})")
    return f"TikManager now uses {what}. HTTP still works as a fallback until you turn it off."


DIRECT_HTTPS_TRIED = {}   # device id -> when TikManager last tried to move it to HTTPS by itself


def direct_https_once():
    """Routers reached directly (not through TikManager's WireGuard tunnel) send their password across your own network,
    so TikManager moves each one still on plain HTTP to HTTPS by itself - the same proven switch as the button (HTTPS is
    tested before it's used, and put back if it doesn't answer). A router that fails is tried again a day later."""
    for d in db.q("SELECT * FROM devices WHERE conn_mode='direct' AND state='adopted' AND online=1 AND (api_tls_port IS NULL OR api_tls_port=0)"):
        if time.time() - DIRECT_HTTPS_TRIED.get(d["id"], 0) < 86400:
            continue
        DIRECT_HTTPS_TRIED[d["id"]] = time.time()
        try:
            switch_https(d, "TikManager, automatically")
        except RouterError as e:
            db.event(d["id"], d["org_id"], "management https", f"TikManager couldn't move this router to HTTPS by itself: {e} It stays on HTTP; "
                                                                "it tries again tomorrow, or use Settings > Management connection.")
        except Exception:  # noqa: BLE001
            traceback.print_exc()


def direct_https_loop():
    time.sleep(120)
    while True:
        try:
            direct_https_once()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        time.sleep(600)


f2b = F2b(settings)   # fail2ban on this server: Security page > Unblock
FIX_JOBS, FIX_LOCK = {}, threading.Lock()
GUARD_UNDO = "tikmanager-fix-undo"   # router script + scheduler that undo a guarded one-click fix unless TikManager cancels them   # Performance & security one-click fixes in progress (and the last hour's)
router_act_limit = RateLimiter(20, 300)   # VPN reconnects / re-reads per person (each one works a router)     # release-note lookups per technician (each may fetch from MikroTik)
pending_logins: dict = {}              # ticket -> {user_id, created, enroll_secret}
used_codes: dict = {}                  # (user_id, TOTP code) -> when it was used; a code signs in once
pending_lock = threading.Lock()

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://login.microsoftonline.com",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def winbox_allows_tikmanager(addresses, controller_ip=None):
    """A router's Winbox "Available From": empty = anyone; otherwise TikManager's address (its WireGuard IP, or the
    overlay IP for a direct router) must be in a listed network."""
    nets = [a.strip() for a in str(addresses or "").split(",") if a.strip()]
    for n in nets:
        try:
            if ipaddress.ip_address(controller_ip or settings.wg_server_ip) in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return not nets


def geocode(text):
    """Address -> up to 5 candidates via OpenStreetMap's Nominatim (their policy: identify yourself, at most one request a
    second). Only the typed text is sent, and only when someone clicks Look up."""
    with geo_lock:
        wait = 1.1 - (time.time() - geo_last[0])
        if wait > 0:
            time.sleep(wait)
        geo_last[0] = time.time()
    url = "https://nominatim.openstreetmap.org/search?" + urllib.parse.urlencode({"q": text, "format": "jsonv2", "limit": 5})
    req = urllib.request.Request(url, headers={"User-Agent": f"TikManager/{__version__} (self-hosted MikroTik controller)",
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            rows = json.loads(r.read() or b"[]")
    except Exception as e:  # noqa: BLE001 - offline, rate-limited...
        raise HttpError(502, f"The address lookup didn't answer ({e}). Enter the coordinates or pick the spot on the map instead.") from None
    return [{"label": x.get("display_name", "")[:200], "lat": float(x["lat"]), "lon": float(x["lon"])} for x in rows if x.get("lat")]


def csv_safe(v):
    """Text from outside (router names, carrier names) in a CSV cell: never something a spreadsheet would run as a formula."""
    v = str(v or "")
    return "'" + v if v[:1] in "=+-@\t\r" and v else v


class HttpError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def now():
    return time.time()


def new_ticket(user_id, enroll=False):
    t = token()
    with pending_lock:
        cutoff = now() - 600
        for k in [k for k, v in pending_logins.items() if v["created"] < cutoff]:
            del pending_logins[k]
        pending_logins[t] = {"user_id": user_id, "created": now(), "enroll_secret": new_totp_secret() if enroll else None}
    return t



# Authenticator secrets are sealed with the vault like every other secret: a copied database alone doesn't give anyone
# the second factor. Stored as "vault1:<base64>", bound to the user's id; older plain ones still work until sealed.
TOTP_SEALED = "vault1:"


def seal_totp(uid, secret):
    blob, enc = backups.vault.seal(secret.encode(), f"totp:{uid}")
    return secret if enc == "none" else TOTP_SEALED + base64.b64encode(blob).decode()


def open_totp(uid, stored):
    if not stored or not stored.startswith(TOTP_SEALED):
        return stored
    try:
        return backups.vault.open(base64.b64decode(stored[len(TOTP_SEALED):]), "aes-gcm", f"totp:{uid}").decode()
    except Exception:  # noqa: BLE001 - unreadable (master key replaced): no code will match; an admin resets MFA
        traceback.print_exc()
        return None


def seal_totp_secrets():
    """Seal authenticator secrets still stored the old way. Runs once, a while after start-up, so a version the
    updater has to roll back never finds secrets it can't read."""
    if not backups.vault.available:
        return
    for r in db.q("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE ?", (TOTP_SEALED + "%",)):
        db.run("UPDATE users SET totp_secret=? WHERE id=? AND totp_secret=?", (seal_totp(r["id"], r["totp_secret"]), r["id"], r["totp_secret"]))

class Handler(BaseHTTPRequestHandler):
    server_version = "TikManager"
    sys_version = ""

    def log_message(self, fmt, *args):   # keep logs short; no query strings (they may hold tokens)
        print(f"{self.client_ip()} {self.command} {self.path.split('?')[0][:80]} {args[1] if len(args) > 1 else ''}")

    # --- plumbing -------------------------------------------------------------------------------------------
    def client_ip(self):
        ip = self.client_address[0]
        if ip == settings.trusted_proxy and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[-1].strip()
        return ip

    def dev_login_allowed(self):
        """Dev sign-in: dev mode, a localhost public address, and a request straight from this machine. Behind Caddy every
        request arrives from 127.0.0.1 too, so the listen address alone proves nothing - a forwarded request (it carries
        X-Forwarded-For) is never accepted, even if TM_DEV were switched on by mistake on a real server."""
        if not settings.dev or self.headers.get("X-Forwarded-For") or self.headers.get("Forwarded"):
            return False
        host = urllib.parse.urlparse(settings.public_url).hostname or ""
        try:
            local = ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            local = False
        return local and host in ("localhost", "127.0.0.1", "::1")

    def send(self, status, body: bytes, ctype="application/json", headers=(), replace=None):
        """replace: security headers to send with another value instead (only for the sandboxed splash page preview)."""
        self.send_response(status)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, (replace or {}).get(k, v))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if ctype == "application/json" or ctype.startswith("text/plain"):
            self.send_header("Cache-Control", "no-store")
            if status == 200:   # open pages reload themselves after an upgrade (not shown to anyone who isn't signed in)
                self.send_header("X-TikManager-Version", __version__)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, data, status=200, headers=()):
        self.send(status, json.dumps(data, default=str).encode(), headers=headers)

    def redirect(self, location, headers=()):
        self.send_response(302)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    def static(self, name):
        p = (STATIC / name).resolve()
        if not p.is_relative_to(STATIC.resolve()) or not p.is_file():
            raise HttpError(404, "Not found.")
        ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        data = p.read_bytes()
        if ctype.startswith("text/html"):
            # Cache-bust local scripts/styles with the running version, so a browser can't keep serving a stale app.js
            # after an update (TikManager is a single-page app - without this, a reload may reuse the cached script).
            data = re.sub(rb'((?:src|href)="/[^"?]+\.(?:js|css))"', rb'\1?v=' + __version__.encode() + rb'"', data)
        self.send(200, data, ctype, headers=[("Cache-Control", "no-cache")])

    def body(self, limit=None) -> dict:
        """The request body, parsed. Kept for the rest of this request: reading the socket a second time would wait for
        data that never comes (the request hangs)."""
        cached = getattr(self, "_body", None)
        if cached and cached[0] is self.raw_requestline:   # the same request (a kept-alive connection reuses this object)
            return cached[1]
        n = int(self.headers.get("Content-Length") or 0)
        if n > (limit or MAX_BODY):
            raise HttpError(413, "Request too large.")
        raw = self.rfile.read(n) if n else b""
        if (self.headers.get("Content-Type") or "").startswith("application/json"):
            try:
                out = json.loads(raw or b"{}")
            except ValueError:
                raise HttpError(400, "Invalid JSON.") from None
        else:
            out = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        self._body = (self.raw_requestline, out)
        return out

    def session(self):
        return sessions.get(read_cookie(self.headers.get("Cookie"), SESSION_COOKIE))

    WAITING_OK = ("/api/me", "/api/logout", "/api/messages", "/api/messages/count", "/api/me/prefs", "/api/me/dashboard", "/api/mods", "/api/whats-new", "/api/whats-new/seen", "/api/branding")

    def require(self, tech=False, write=False, admin=False, perm=None):
        """The signed-in session, or an error. Technicians: write / admin / perm need a permission of their role - perm if
        given, else the one roles.RULES gives this path (else config for write, settings for admin)."""
        s = self.session()
        if not s:
            raise HttpError(401, "Please sign in.")
        if tech and s["kind"] != "tech":
            raise HttpError(403, "Only technicians can do that.")
        path = getattr(self, "route_path", "")
        if s["kind"] == "tech":
            if s["role"] == ROLE_NONE and not roles.is_admin(s) and path not in self.WAITING_OK:
                raise HttpError(403, "Your account is waiting for an administrator to give it a role (Admin > Technicians).")
            if write or admin or perm:
                need = perm or rule_for(path) or ("settings" if admin else "config")
                if need not in roles.perms(s):
                    r = roles.get(s["role"])
                    raise HttpError(403, f"Your role ({r['name'] if r else s['role']}) doesn't allow this - it needs: {PERM_LABEL[need]}.")
        elif admin and s["role"] != "admin":
            raise HttpError(403, "Only administrators can do that.")
        return s

    def can(self, s, perm):
        return s["kind"] == "tech" and perm in roles.perms(s)

    def _front_desk_ok(self, s, write=False):
        """Front desk: client users whose role has 'frontdesk'; technicians (letting a device through: the config permission)."""
        if s["kind"] == "client":
            if "frontdesk" not in self.client_perms(s):
                raise HttpError(403, "Your role doesn't include the Front desk.")
        elif write and "config" not in roles.perms(s):
            raise HttpError(403, "Your role doesn't allow this - it needs: " + PERM_LABEL["config"] + ".")

    def _front_desk_net(self, s, gid, write=False):
        self._front_desk_ok(s, write)
        row = db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
        if not row or not self.sees_org(s, row["org_id"]) or row["status"] == "removing":
            raise HttpError(404, "Not found.")
        return row

    def client_perms(self, s):
        """The client (customer) permission set of a signed-in client user; empty for technicians."""
        return client_roles.perms(s.get("role")) if s.get("kind") == "client" else set()

    def within_own(self, s, role_id):
        """Whether a technician holds every permission of a role (administrators: always; no access: always)."""
        if roles.is_admin(s) or role_id in (ROLE_NONE, "", None):
            return True
        r = roles.get(str(role_id))
        return bool(r) and set(r["perms"]) <= roles.perms(s)

    def client_can(self, s, perm):
        return s.get("kind") == "client" and perm in client_roles.perms(s.get("role"))

    def check_csrf(self, s):
        origin = self.headers.get("Origin")
        if origin and origin.rstrip("/") != settings.public_url:
            raise HttpError(403, "Cross-site request blocked.")
        if not s or not self.headers.get("X-CSRF-Token") or self.headers["X-CSRF-Token"] != s["csrf"]:
            raise HttpError(403, "Your session token is missing or out of date - reload the page.")

    def org_scope(self, s, org_id=None, column="org_id"):
        """SQL fragment + args limiting rows to what this user may see (clients: only their own organization).

        Techs: an explicit org_id wins (a page's own picker); otherwise the global Customer selector
        (self._req_org, set from ?org= in dispatch) scopes the whole app. Pass org_id="all" to opt a
        "list every customer" query out of the global selector so its dropdown keeps every option.
        """
        if s["kind"] == "client":
            ids = s.get("org_ids") or ([s["org_id"]] if s["org_id"] else [])
            req = getattr(self, "_req_org", None)   # the top-bar picker narrows a multi-client login to one of their clients
            if org_id != "all" and req and req in ids:
                ids = [req]
            if not ids:
                return "1=0", []
            return f"{column} IN ({','.join('?' * len(ids))})", list(ids)
        if org_id == "all":
            return "1=1", []
        if org_id in (None, "", 0):
            org_id = getattr(self, "_req_org", None)
        if org_id:
            return f"{column} = ?", [int(org_id)]
        return "1=1", []

    def sees_org(self, s, org_id):
        """True if this session may see rows for org_id (techs: any; clients: one of their assigned orgs)."""
        return s["kind"] != "client" or org_id in (s.get("org_ids") or [s["org_id"]])

    def vpn_sites(self, v):
        rows = db.q("""SELECT s.*, d.name, d.online, d.wan_ip, d.model, d.thumb_slug FROM vpn_sites s JOIN devices d ON d.id = s.device_id
                       WHERE s.vpn_id=? ORDER BY CASE WHEN s.device_id=? THEN 0 ELSE 1 END, d.name""", (v["id"], v["hub_device_id"]))
        for r in rows:
            r["subnets"] = json.loads(r["subnets"] or "[]")
            r["role"] = "hub" if r["device_id"] == v["hub_device_id"] else "spoke"
            r.pop("pubkey", None)
        return rows

    def ipsec_row(self, b):
        """Decode an ipsec_builds row for the API: JSON subnets out, the PSK never leaves (only via the reveal route)."""
        b = dict(b)
        b["local_subnets"] = json.loads(b.get("local_subnets") or "[]")
        b["remote_subnets"] = json.loads(b.get("remote_subnets") or "[]")
        b["local_nat"] = json.loads(b.get("local_nat") or "[]")
        b["up"] = b["status"] == "active" and b.get("peer_state") == "established"
        b["busy"] = b["id"] in ipsecbuilds.busy
        b["has_psk"] = bool(b.get("psk_blob"))   # an imported tunnel has no key until the tech enters one (re-apply is blocked until then)
        b.pop("psk_blob", None)
        b.pop("psk_alg", None)
        return b

    def wgb_row(self, b):
        """Decode a wg_builds row for the API: JSON subnets out, pubkeys hidden, busy flag, is-it-up."""
        b = dict(b)
        b["hub_subnets"] = json.loads(b.get("hub_subnets") or "[]")
        b["client_subnets"] = json.loads(b.get("client_subnets") or "[]")
        b["up"] = b["status"] == "active" and b.get("hub_hs") is not None and b["hub_hs"] < 180 and b.get("client_hs") is not None and b["client_hs"] < 180
        b["busy"] = b["id"] in wgbuilds.busy
        b.pop("hub_pubkey", None)
        b.pop("client_pubkey", None)
        return b

    def mpls_row(self, b):
        """Decode an mpls_builds row for the API: a busy flag and whether the VPLS is up (both ends running)."""
        b = dict(b)
        b["up"] = b["status"] == "active" and b.get("vpls_state") == "up"
        b["busy"] = b["id"] in mplsbuilds.busy
        return b

    def mplscore_row(self, c):
        """Decode an mpls_cores row for the API: members + live neighbour state JSON out, a busy flag, and whether the core
        looks up (every member reporting at least one OSPF and one LDP neighbour)."""
        c = dict(c)
        c["members"] = json.loads(c.get("members") or "[]")
        state = json.loads(c.get("state") or "{}")
        c["state"] = state
        vals = [state.get(str(m["device_id"])) for m in c["members"]]
        c["up"] = c["status"] == "active" and bool(vals) and all(v and v.get("ospf") and v.get("ldp") for v in vals)
        c["busy"] = c["id"] in mplscores.busy
        return c

    def mpls_cores_for(self, org_id):
        """Active MPLS cores for a client, for the VPLS wizard to offer as an attach point: id, name and member device ids."""
        return [{"id": c["id"], "name": c["name"], "device_ids": [m["device_id"] for m in json.loads(c["members"] or "[]")]}
                for c in db.q("SELECT id, name, members FROM mpls_cores WHERE org_id=? AND status='active' ORDER BY name", (org_id,))]

    def logfwd_row(self, r):
        """A log_forwards row for the API, with each router's state named."""
        out = dict(r)
        out["groups"], out["device_ids"] = json.loads(r["groups"] or "[]"), json.loads(r["device_ids"] or "[]")
        state = json.loads(r["state"] or "{}")
        names = {d["id"]: d for d in db.q("SELECT id, name, online, version FROM devices WHERE org_id=? AND state='adopted'", (r["org_id"],))}
        want = {d["id"] for d in logfwd.targets(r)} if r["status"] != "disabled" else set()
        out["routers"] = [{"id": i, "name": names[i]["name"] if i in names else f"router #{i}", "online": bool(names.get(i, {}).get("online")),
                           **(state.get(str(i)) or {"ok": False, "error": "not set up yet"})}
                          for i in sorted(want | {int(k) for k in state}, key=lambda i: names[i]["name"].lower() if i in names else "")]
        out["product_name"] = logforward.PRODUCTS.get(r["product"], ("?",))[0]
        out["busy"] = r["id"] in logfwd.busy
        del out["state"]
        return out

    def dualwan_row(self, b):
        """Decode a dualwan_builds row for the API: a busy flag and whether it's up (applied and a WAN is carrying traffic)."""
        b = dict(b)
        b["up"] = b["status"] == "active" and b.get("active_wan") in ("primary", "secondary")
        b["busy"] = b["id"] in dualwanbuilds.busy
        return b

    def routing_row(self, b):
        """A routing_builds row for the API: settings and live state decoded, never the key (only whether there is one)."""
        out = {k: b[k] for k in ("id", "org_id", "kind", "name", "status", "step", "last_error", "checked_at", "last_applied", "org") if k in b}
        out["config"], out["live"] = json.loads(b["config"] or "{}"), json.loads(b["live"] or "[]")
        out["has_key"], out["busy"] = bool(b["key_blob"]), b["id"] in routingbuilds.busy
        names = {d["id"]: d["name"] for d in db.q("SELECT id, name FROM devices WHERE org_id=?", (b["org_id"],))}
        out["devices"] = [{"id": i, "name": names.get(i, "(removed)")} for i in routingrules.device_ids(b["kind"], out["config"])]
        return out

    def diag_row(self, r):
        """A diag_runs row decoded for the API (params/result JSON out), with a busy flag."""
        out = diag.row(r)
        out["busy"] = r["id"] in diag.running
        return out

    def diag_csv(self, run):
        """Export a finished Diagnostics report as CSV."""
        out = io.StringIO()
        w = csv.writer(out)
        res = run.get("result") or {}
        if run["kind"] == "torch":
            w.writerow(["src", "dst", "service", "protocol", "port", "download_bytes", "upload_bytes", "total_bytes"])
            for c in res.get("connections", []):
                w.writerow([c["src"], c["dst"], c["service"], c["proto"], c["port"], c["rx"], c["tx"], c["bytes"]])
            fname = f"traffic-watch-{run['id']}.csv"
        elif run["kind"] == "link":
            w.writerow(["metric", "value"])
            for k, v in (("initiator", res.get("initiator")), ("target", res.get("target")), ("target_addr", res.get("target_addr")),
                         ("direction", res.get("direction")), ("download_mbps", res.get("down_mbps")), ("upload_mbps", res.get("up_mbps")),
                         ("streams", res.get("streams")), ("seconds", res.get("secs"))):
                w.writerow([k, v])
            fname = f"link-test-{run['id']}.csv"
        elif run["kind"] == "sniff":
            w.writerow(["row", "address", "protocol", "port", "service", "packets", "bytes"])
            for h in res.get("hosts", []):
                w.writerow(["host", h.get("address"), "", "", "", h.get("packets"), h.get("bytes")])
            for p in res.get("protocols", []):
                w.writerow(["protocol", "", p.get("proto"), p.get("port"), p.get("service"), p.get("packets"), p.get("bytes")])
            fname = f"packet-sniffer-{run['id']}.csv"
        elif run["kind"] == "trace":
            w.writerow(["hop", "address", "name", "network", "asn", "place", "place_based_on", "loss_pct", "avg_ms", "best_ms", "worst_ms", "added_ms", "distance_km", "note"])
            for h in res.get("hops", []):
                loc = h.get("loc") or {}
                w.writerow([h["n"], h["address"] or "*", csv_safe(h["host"]), csv_safe(h["org"]), h["asn"] or "", csv_safe(loc.get("name") or ""), loc.get("how") or "", h["loss"], h["avg"],
                            h["best"], h["worst"], h["added"], h["km"], csv_safe(h["note"])])
            fname = f"traceroute-{run['id']}.csv"
        elif run["kind"] == "dnscheck":
            w.writerow(["rank", "server", "provider", "router_uses", "dns_ms_median", "dns_ms_fastest", "dns_ms_slowest", "answered", "asked", "ping_ms", "place", "note"])
            for x in res.get("servers", []):
                w.writerow([x.get("rank") or "", x["ip"], csv_safe(x.get("provider") or x.get("org") or ""), x.get("mine") or "", x["dns"], x["fastest"], x["slowest"],
                            x["answered"], x["asked"], x["ping"], csv_safe((x.get("loc") or {}).get("name") or ""), csv_safe(x.get("note") or "")])
            fname = f"dns-check-{run['id']}.csv"
        elif run["kind"] == "bgpcheck":
            w.writerow(["severity", "connection", "finding", "detail", "fix", "command"])
            for f in res.get("findings", []):
                w.writerow([f["sev"]] + [csv_safe(f[k]) for k in ("conn", "title", "detail", "fix", "cmd")])
            fname = f"bgp-check-{run['id']}.csv"
        else:
            lat = res.get("latency") or {}
            w.writerow(["metric", "value"])
            for k, v in (("download_mbps", res.get("down_mbps")), ("sample_mb", res.get("size_mb")), ("seconds", res.get("secs")),
                         ("latency_avg_ms", lat.get("avg")), ("jitter_ms", lat.get("jitter")), ("loss_pct", lat.get("loss"))):
                w.writerow([k, v])
            fname = f"speed-test-{run['id']}.csv"
        return self.send(200, out.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
                         headers=[("Content-Disposition", f'attachment; filename="{fname}"')])

    def diag_email(self, run, to):
        """Email a finished Diagnostics report as plain text through the configured mailer."""
        if not to:
            raise MailError("Enter an email address to send the report to.")
        res = run.get("result") or {}
        dev = run.get("device") or "router"
        mb = lambda b: f"{(b or 0) / 1e6:.1f} MB"
        mbps = lambda b: f"{(b or 0) / 1e6:.1f} Mbps"
        if run["kind"] == "torch":
            subject = f"Traffic Watch report - {dev}"
            lines = [f"Traffic Watch on {dev} ({run.get('org') or ''})",
                     f"Scope: {res.get('scope')}    Duration: {res.get('duration_s')}s",
                     f"Total: {mb(res.get('total'))}  (download {mb(res.get('total_rx'))}, upload {mb(res.get('total_tx'))})",
                     f"Peak: {mbps(res.get('peak_bps'))}    Hosts: {res.get('hosts_seen')}    Connections: {res.get('connections_seen')}",
                     "", "Top talkers:"]
            lines += [f"  {h['key']:<18} {mb(h['bytes'])}  (down {mb(h['rx'])}, up {mb(h['tx'])})" for h in res.get("top_hosts", [])]
        elif run["kind"] == "link":
            subject = f"Link test report - {res.get('initiator')} -> {res.get('target')}"
            lines = [f"Link test: {res.get('initiator')} -> {res.get('target')} ({res.get('target_addr')})",
                     f"Direction: {res.get('direction')}    Streams: {res.get('streams')}    Duration: {res.get('secs')}s",
                     f"Download: {res.get('down_mbps')} Mbps    Upload: {res.get('up_mbps')} Mbps",
                     "", "Router-to-router throughput over the path between these two routers (not the public internet)."]
        elif run["kind"] == "sniff":
            subject = f"Packet Sniffer report - {dev}"
            lines = [f"Packet Sniffer on {dev} ({run.get('org') or ''})",
                     f"Scope: {res.get('scope')}    Duration: {res.get('duration_s')}s",
                     f"Packets: {res.get('packets')}    Captured: {mb(res.get('bytes'))}    Hosts: {res.get('hosts_seen')}",
                     "", "Top hosts:"]
            lines += [f"  {(h.get('address') or ''):<18} {mb(h.get('bytes'))}  ({h.get('packets')} pkts)" for h in res.get("hosts", [])]
        elif run["kind"] == "trace":
            subject = f"Traceroute report - {dev} to {res.get('target')}"
            lines = [f"Traceroute from {dev} ({run.get('org') or ''}) to {res.get('target')} ({res.get('ip')})", ""]
            lines += [f"- {f['text']}" for f in res.get("findings", [])] + ["", "Hops:"]
            lines += [f"  {h['n']:>2}  {h['address'] or '*':<16} {str(h['avg'] if h['avg'] is not None else '-'):>7} ms  {h['loss']:>3}% loss  {(h.get('loc') or {}).get('name') or ''}  {h['host']}"
                      + (f"\n      {h['note']}" if h["note"] else "") for h in res.get("hops", [])]
            c = res.get("compare")
            if c:
                lines += ["", f"Last traceroute to here: {time.strftime('%Y-%m-%d %H:%M', time.localtime(c['at']))}"
                          + (f", {c['ms_then']} ms then, {c['ms_now']} ms now" if c.get("diff") is not None else "")
                          + (f"; the way changed at hop {c['moved']['n']} ({c['moved']['was']} -> {c['moved']['now']})" if c.get("moved") else "; same way")]
            lines += ["", "Places are worked out from router names, timing and country data, so they can be off."]
        elif run["kind"] == "dnscheck":
            subject = f"DNS check report - {dev}"
            lines = [f"DNS Checker on {dev} ({run.get('org') or ''})", ""] + [f"- {f['text']}" + (f"\n  {f['cmd']}" if f.get("cmd") else "") for f in res.get("findings", [])]
            lines += ["", "Servers, fastest first (middle answer time):"]
            lines += [f"  {x.get('rank') or '-':>2}  {x['ip']:<16} {(str(x['dns']) + ' ms') if x['dns'] is not None else 'no answer':>10}  {x.get('provider') or x.get('org') or ''}"
                      + ("  (this router uses it)" if x.get("mine") in ("set", "isp") else "") for x in res.get("servers", [])]
        elif run["kind"] == "bgpcheck":
            subject = f"BGP check report - {dev}"
            lines = [f"BGP Config Checker on {dev} ({run.get('org') or ''})", ""]
            lines += [f"[{f['sev'].upper()}] {(f['conn'] + ': ') if f['conn'] else ''}{f['title']}\n  {f['detail']}" + (f"\n  Fix: {f['fix']}" if f["fix"] else "") for f in res.get("findings", [])] or ["Nothing to report."]
        else:
            lat = res.get("latency") or {}
            subject = f"Speed Test report - {dev}"
            lines = [f"Speed Test on {dev} ({run.get('org') or ''})",
                     f"Download: {res.get('down_mbps')} Mbps   (sample {res.get('size_mb')} MB in {res.get('secs')}s)",
                     f"Latency: {lat.get('avg')} ms    Jitter: {lat.get('jitter')} ms    Packet loss: {lat.get('loss')}%",
                     f"Source: {res.get('source')}"]
        mailer.send(to, subject, "\n".join(lines) + "\n\n- TikManager")

    # --- ConnectWise billing reconciliation -------------------------------------------------------------------
    @staticmethod
    def _norm_serial(s):
        """Serials for matching: strip anything but letters/digits, upper-case (ConnectWise and RouterOS can differ on case/dashes)."""
        return re.sub(r"[^A-Za-z0-9]", "", str(s or "")).upper()

    @staticmethod
    def _norm_name(s):
        """Names for matching an addition to a config: lower-case, letters/digits only."""
        return re.sub(r"[^a-z0-9]", "", str(s or "").lower())

    def _config_billed(self, cfg, bill_by_id, additions):
        """The active agreement addition that bills this configuration, or None. Matched by the configuration set on the
        addition, or (fallback) by the addition being named after the config or carrying its serial number."""
        a = bill_by_id.get(cfg["id"])
        if a:
            return a
        cn, cs = self._norm_name(cfg.get("name")), self._norm_serial(cfg.get("serial"))
        for a in additions:
            an = self._norm_name(a.get("name"))
            if an and ((cn and an == cn) or (cs and cs in self._norm_serial(a.get("name")))):
                return a
        return None

    @staticmethod
    def _cw_perm_hint(msg, needed):
        """A ConnectWise 403 only says 'no permission' - add which security-role option the API member is missing."""
        m = str(msg)
        if "403" in m or "permission" in m.lower():
            return (f"{m}  To fix: in ConnectWise, the API member's security role needs {needed} "
                    "(set its Inquire level to All, not My). The full list of options is in README “Integrations”.")
        return m

    def billing_report(self, org):
        """Reconcile one client's managed MikroTiks against its ConnectWise configurations and agreements: which are in CW
        (matched by serial), which are on an agreement (billed), and which are managed but not billed."""
        cw = integ.config("cw")
        tid = cw.get("mikrotik_type_id")
        type_id = int(tid) if str(tid or "").isdigit() else None
        cid = org["cw_id"]
        configs = integ.cw_configurations(cid, type_id)
        additions = integ.cw_billed(cid)   # [{agreement, name, config_ids}] on active agreements
        bill_by_id = {}
        for a in additions:
            for acid in a.get("config_ids") or []:
                bill_by_id.setdefault(acid, a)
        by_serial, by_id = {}, {}
        for c in configs:
            by_id[c["id"]] = c
            n = self._norm_serial(c["serial"])
            if n and n not in by_serial:
                by_serial[n] = c
        used, rows = set(), []
        for d in db.q("SELECT id, name, serial, model, site, cw_config_id FROM devices WHERE org_id=? AND state='adopted' ORDER BY name", (org["id"],)):
            override = d["cw_config_id"]
            if override:   # a technician matched this router to a specific configuration - it wins over the serial match
                cfg = by_id.get(override)
            else:
                n = self._norm_serial(d["serial"])
                cfg = by_serial.get(n) if n else None
            if cfg:
                used.add(cfg["id"])
            a = self._config_billed(cfg, bill_by_id, additions) if cfg else None
            billed_on = {"agreement": a["agreement"], "addition": a["name"]} if a else None
            rows.append({"device_id": d["id"], "name": d["name"], "serial": d["serial"] or "", "model": d["model"] or "",
                         "site": d["site"] or "", "config": cfg, "billed": bool(a), "billed_on": billed_on,
                         "override": override, "manual": bool(override and cfg)})
        orphans = [c for c in configs if c["id"] not in used]   # CW configs of this type with no managed router here
        return {"org": org["name"], "org_id": org["id"], "cw_id": cid, "type_id": type_id,
                "type_name": cw.get("mikrotik_type_name") or "", "has_type": bool(type_id),
                "managed": len(rows), "matched": sum(1 for r in rows if r["config"]), "billed": sum(1 for r in rows if r["billed"]),
                "missed": sum(1 for r in rows if not r["billed"]), "rows": rows, "orphans": orphans,
                "configs": [{"id": c["id"], "name": c["name"], "serial": c["serial"]} for c in configs]}

    def billing_all(self):
        """Reconcile every client linked to ConnectWise at once: aggregate tiles + every managed router with its client,
        so the billing page opens on the whole fleet. Per-client failures (a 403, etc.) are collected, not fatal."""
        cw = integ.config("cw")
        tid = cw.get("mikrotik_type_id")
        type_id = int(tid) if str(tid or "").isdigit() else None
        rows, orphans, errors, clients = [], [], [], []
        managed = matched = billed = missed = 0
        orgs = db.q("SELECT id, name, cw_id FROM orgs WHERE cw_id IS NOT NULL AND cw_id!='' AND active=1 ORDER BY name")

        def one(org):   # reconcile a single client - each is independent ConnectWise I/O, so these run in parallel
            try:
                return org, self.billing_report(org), None
            except IntegrationError as e:
                return org, None, self._cw_perm_hint(str(e), "Companies > Configurations: Inquire")

        # ConnectWise calls are I/O-bound; a small thread pool turns ~60 sequential clients into a handful of waves.
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one, orgs))
        for org, r, err in results:   # fold results back in the orgs' (name) order, so the output is stable
            if err is not None:
                errors.append({"org": org["name"], "error": err})
                continue
            clients.append({"org": org["name"], "org_id": org["id"], "managed": r["managed"],
                            "matched": r["matched"], "billed": r["billed"], "missed": r["missed"]})
            managed += r["managed"]; matched += r["matched"]; billed += r["billed"]; missed += r["missed"]
            for x in r["rows"]:
                x = dict(x); x["org"] = r["org"]; x["org_id"] = r["org_id"]; rows.append(x)
            for c in r["orphans"]:
                c = dict(c); c["org"] = r["org"]; orphans.append(c)
        rows.sort(key=lambda x: (x["org"].lower(), x["name"].lower()))
        return {"all": True, "type_id": type_id, "type_name": cw.get("mikrotik_type_name") or "",
                "has_type": bool(type_id), "managed": managed, "matched": matched, "billed": billed,
                "missed": missed, "rows": rows, "orphans": orphans, "clients": clients, "errors": errors}

    UPTIME_RANGES = {"1d": 86400, "3d": 3 * 86400, "7d": 7 * 86400, "14d": 14 * 86400, "1M": 30 * 86400}

    def uptime_report(self, d, rng, source="tikmanager"):
        """Uptime over the window, as ~40 status blocks + an overall %. Two sources:
        - 'tikmanager' (default): evidence-based from the management poll. A slice we actually polled in is proof the tunnel
          was up then (we reached the router), so it reads 'up'; a slice is 'down' only across a recorded, sustained outage
          (online/offline events, flap-damped); and a gap we can't tie to either reads 'nodata' - never an invented outage
          from a slow poll. (So a healthy, continuously-polled router reads 100%, matching the router's own tunnel counters.)
        - 'latency': from the router's own latency/loss to its ping target - whether the router itself is reaching the
          internet, independent of the management poll (so a slow/busy tunnel poll doesn't read as an outage)."""
        secs = self.UPTIME_RANGES.get(rng, 86400)
        now = time.time()
        start = now - secs
        if source == "latency":
            return self._uptime_latency(d, rng, secs, start, now)
        evs = db.q("SELECT kind, ts FROM events WHERE device_id=? AND kind IN ('online','offline') ORDER BY ts", (d["id"],))
        state_up = None
        for e in evs:   # the state as it was at the window's start = the last transition before it
            if e["ts"] <= start:
                state_up = e["kind"] == "online"
        if state_up is None:
            # No online/offline event before the window. If the first event inside it is 'online' with no preceding
            # 'offline', the router wasn't observed to go down (newly adopted, or old events aged out) - so assume it was
            # UP at the window's start, not down. A real outage would have logged an 'offline' event first.
            first_in = next((e for e in evs if e["ts"] > start), None)
            state_up = True if first_in else bool(d["online"])
        points = [(start, state_up)] + [(e["ts"], e["kind"] == "online") for e in evs if e["ts"] > start] + [(now, None)]
        n = 40
        bw = secs / n
        down = [0.0] * n
        # A down episode counts as a real outage only when BOTH hold: it lasted at least MIN_OUTAGE (a single slow/busy
        # management poll that cleared next poll is a hiccup, not an outage), AND the router actually restarted across it -
        # a 'rebooted' event, i.e. its system uptime reset. If the router stayed up the whole time (uptime kept climbing),
        # the "offline" was only the management tunnel being briefly unreachable, not the router going down, so it isn't
        # counted. (The Latency Target source answers "was the router reaching the internet" independently.)
        MIN_OUTAGE = 180
        reboots = [r["ts"] for r in db.q("SELECT ts FROM events WHERE device_id=? AND kind='rebooted' AND ts>=? AND ts<=?",
                                         (d["id"], start - 1800, now))]
        for i in range(len(points) - 1):
            t0, up = points[i]
            t1 = points[i + 1][0]
            if up or (t1 - t0) < MIN_OUTAGE:
                continue
            if not any(t0 - 120 <= rt <= t1 + 600 for rt in reboots):
                continue   # the router never restarted across this gap - it stayed up; a management blip, not an outage
            a = t0
            while a < t1:
                bi = min(n - 1, int((a - start) / bw))
                seg_end = min(t1, start + (bi + 1) * bw)
                down[bi] += seg_end - a
                a = seg_end
        # Poll samples (raw metrics within a week, hourly averages beyond) corroborate "up" - but only presence matters,
        # and the hourly rollup has gaps (e.g. after a TikManager restart), so they can't be the ONLY up-signal.
        tbl, iface = ("metrics", "") if secs <= 7 * 86400 else ("metrics_hourly", " AND iface=''")
        seen = [0] * n
        for r in db.q(f"SELECT ts FROM {tbl} WHERE device_id=? AND ts>=?{iface}", (d["id"], start)):
            seen[min(n - 1, max(0, int((r["ts"] - start) / bw)))] += 1
        # When did we first know this router? Before that a slice is genuinely 'nodata'. After it, the online/offline
        # timeline (now flap-damped, so trustworthy) tells up from down even with no stored sample - so a continuously
        # online router reads solid green, instead of a patchy 'nodata' wherever the hourly rollup has a gap.
        earliest = max(float(d.get("adopted_at") or 0), float(d.get("first_seen") or 0)) or (evs[0]["ts"] if evs else 0)
        blocks, up_n, down_n = [], 0, 0
        for i in range(n):
            dp = down[i]
            # Priority: pre-adoption -> nodata; a poll sample proves up (overrides a stale/false offline event); otherwise
            # the flap-damped timeline decides (down only across a recorded sustained outage we couldn't poll through, else
            # up). 'partial' = a brief recorded down inside an otherwise-up slice. down_pct follows the state, so a block's
            # tooltip never contradicts its colour.
            if earliest and (start + (i + 1) * bw) <= earliest:
                st, dpct = "nodata", 0.0
            elif seen[i]:
                if 1 < dp <= 0.5 * bw:
                    st, dpct = "partial", round(100 * dp / bw, 1)
                else:
                    st, dpct = "up", 0.0
                up_n += 1
            elif dp > 1:
                st, dpct, down_n = "down", round(100 * dp / bw, 1), down_n + 1
            else:
                st, dpct, up_n = "up", 0.0, up_n + 1
            blocks.append({"t": int(start + i * bw), "down_pct": dpct, "state": st})
        return {"range": rng, "source": "tikmanager", "blocks": blocks,
                "pct": round(100 * up_n / (up_n + down_n), 3) if (up_n + down_n) else None}

    def _uptime_latency(self, d, rng, secs, start, now):
        """Uptime from the router's latency/loss to its ping target: a slice is 'up' if the router reached the target,
        'down' if it measured but couldn't (100% loss / no reply), 'nodata' if nothing was measured. Raw metrics within a
        week, hourly averages beyond. A router with no internet ping target (an L2 switch) has no data here."""
        n = 40
        bw = secs / n
        tbl, iface = ("metrics", "") if secs <= 7 * 86400 else ("metrics_hourly", " AND iface=''")
        rows = db.q(f"SELECT ts, latency, loss FROM {tbl} WHERE device_id=? AND ts>=?{iface} ORDER BY ts", (d["id"], start))
        good = [0] * n   # reached the target at least once in the slice
        bad = [0] * n    # measured, but didn't reach it (100% loss / no reply)
        for r in rows:
            bi = min(n - 1, max(0, int((r["ts"] - start) / bw)))
            reached = r["latency"] is not None and (r["loss"] is None or r["loss"] < 100)
            (good if reached else bad)[bi] += 1
        blocks = []
        for i in range(n):
            tot = good[i] + bad[i]
            dp = (100 * bad[i] / tot) if tot else 0
            blocks.append({"t": int(start + i * bw), "down_pct": round(dp, 1),
                           "state": "nodata" if not tot else "up" if dp < 0.5 else "down" if dp > 99.5 else "partial"})
        total = sum(good) + sum(bad)
        return {"range": rng, "source": "latency", "pct": round(100 * sum(good) / total, 3) if total else None,
                "blocks": blocks, "no_data": total == 0,
                "target": d.get("ping_target") or getattr(settings, "ping_target", "") or "1.1.1.1"}

    def vpn_candidates(self, org_id, vpn_id):
        rows = db.q("""SELECT d.id, d.name, d.online, d.wan_ip, d.model, d.networks, d.thumb_slug, v.name AS other_vpn FROM devices d
                       LEFT JOIN vpn_sites s ON s.device_id = d.id AND s.vpn_id IS NOT ? LEFT JOIN vpns v ON v.id = s.vpn_id
                       WHERE d.org_id=? AND d.state='adopted' ORDER BY d.name""", (vpn_id, org_id))
        for r in rows:
            r["networks"] = json.loads(r["networks"] or "[]")
        return rows

    # --- client admins: Winbox and site-to-site VPNs, only where a TikManager administrator turned them on for the client ---
    def active_org(self, s):
        """The one client org a client login is looking at: the top-bar pick when it's theirs, their only org, else
        None (a multi-client login with nothing picked - the 'All my clients' view)."""
        if s["kind"] != "client":
            return None
        ids = s.get("org_ids") or ([s["org_id"]] if s["org_id"] else [])
        req = getattr(self, "_req_org", None)
        if req and req in ids:
            return req
        return ids[0] if len(ids) == 1 else None

    def client_access(self, s):
        """(winbox level 'off'/'read'/'full', vpn allowed) for a client user, in their org currently in context.

        The organization's Winbox (off/read/full) and VPN switches are the CEILING; the user's role decides what they
        get within it: 'config' -> full Winbox (capped by the org level), 'troubleshoot' -> read-only Winbox; 'vpn' ->
        VPN changes (only where the org's VPN switch is on). Technicians aren't limited here."""
        oid = self.active_org(s)
        if s["kind"] != "client" or not oid:
            return "off", False
        perms = client_roles.perms(s.get("role"))
        o = db.one("SELECT client_winbox, client_vpn FROM orgs WHERE id=?", (oid,)) or {}
        org_wb = o.get("client_winbox") if o.get("client_winbox") in ("read", "full") else "off"
        if "config" in perms:
            level = org_wb                                      # full Winbox, capped by the org (full / read / off)
        elif "troubleshoot" in perms:
            level = "read" if org_wb in ("read", "full") else "off"   # look, don't change
        else:
            level = "off"
        return level, bool(o.get("client_vpn")) and "vpn" in perms

    def require_ipam(self):
        """View access to IPAM: any technician (role-none already refused by require()), or a client user whose
        organization has IPAM turned on. Writes stay technician-only (ipam_post keeps tech=True, write=True)."""
        s = self.require()
        if s["kind"] == "client":
            ids = s.get("org_ids") or ([s["org_id"]] if s["org_id"] else [])
            pick = self.active_org(s) or (ids[0] if ids else None)   # the one ipam_get shows: IPAM must be on for *it*
            ids = [pick] if pick else []
            ok = ids and db.one(f"SELECT 1 FROM orgs WHERE client_ipam=1 AND id IN ({','.join('?' * len(ids))})", ids)
            if not ok:
                raise HttpError(403, "IPAM isn't turned on for your organization - ask your IT provider.")
        return s

    def require_vpn(self, write=False):
        """Technicians (write needs a non-read-only account), or a client user whose role allows it. Seeing VPNs/tunnels
        needs the 'troubleshoot' or 'vpn' client permission; *managing* site-to-site VPNs (write) needs the 'vpn'
        permission and the organization's VPN switch turned on."""
        s = self.require()
        if s["kind"] == "tech":
            if write and not self.can(s, "vpn"):
                raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL['vpn']}.")
            return s
        perms = self.client_perms(s)
        if write:
            if "vpn" not in perms:
                raise HttpError(403, "Your role doesn't allow changing VPNs.")
            if not self.client_access(s)[1]:
                raise HttpError(403, "Site-to-site VPNs aren't turned on for your organization - ask your IT provider.")
        elif not ({"troubleshoot", "vpn"} & perms):
            raise HttpError(403, "Your role doesn't allow seeing VPNs.")
        return s

    def require_winbox(self, d, s=None):
        """The Winbox router-login group this person gets on device d: 'read' / 'full'; refuses everyone else."""
        s = s or self.require()
        if s["kind"] == "tech":
            if s["role"] == ROLE_NONE and not roles.is_admin(s):
                raise HttpError(403, "Your account is waiting for an administrator to give it a role.")
            return s, "full" if self.can(s, "winbox") else "read"
        # client: client_access() already combines the org's Winbox ceiling with the user's role (config -> full,
        # troubleshoot -> read, otherwise off)
        level = self.client_access(s)[0]
        if level == "off" or not self.sees_org(s, d["org_id"]):
            raise HttpError(403, "Winbox isn't available for your account - ask your IT provider.")
        return s, level

    def vpn_for(self, s, vid):
        v = db.one("SELECT v.*, o.name AS org FROM vpns v JOIN orgs o ON o.id = v.org_id WHERE v.id=?", (int(vid),))
        if not v or not self.sees_org(s, v["org_id"]):
            raise HttpError(404, "VPN not found.")
        return v

    def device_for(self, s, did):
        d = db.one("SELECT * FROM devices WHERE id = ?", (int(did),))
        if not d or not self.sees_org(s, d["org_id"]):
            raise HttpError(404, "Device not found.")
        return d

    def start_session(self, user, ret="/", method=None):
        sid, _ = sessions.create(user["id"], self.client_ip())
        db.run("UPDATE users SET last_login=?, failed=0, locked_until=0 WHERE id=?", (now(), user["id"]))
        db.audit(user["email"], "sign-in" + (f" ({method})" if method else ""), ip=self.client_ip(), org_id=user.get("org_id"))
        secev.record("tikmanager", "login_ok", user["email"], self.client_ip(),
                     method or ("microsoft" if user["kind"] == "tech" else "password + MFA"))
        return cookie(SESSION_COOKIE, sid, SESSION_SECONDS, settings.secure_cookies)

    # --- routing ------------------------------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method):
        url = urllib.parse.urlparse(self.path)
        path, q = url.path, {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        self.route_path = path
        # Global "Customer" selector (top-bar pulldown): a technician narrows the whole app to one customer.
        # Carried on every read as ?org=<id>; org_scope() below applies it wherever an explicit org isn't passed.
        og = q.get("org")
        self._req_org = int(og) if (og or "").isdigit() and og not in ("0",) else None
        try:
            if method == "GET":
                self.route_get(path, q)
            else:
                self.route_post(path, q)
        except HttpError as e:
            if path.startswith("/api/") or path.startswith("/adopt/"):
                self.json({"error": str(e)}, e.status)
            elif e.status == 401:
                self.redirect("/login")
            else:
                self.send(e.status, f"<!doctype html><title>TikManager</title><p>{html.escape(str(e))}</p>".encode(), "text/html; charset=utf-8")
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self.json({"error": "Something went wrong on the server."}, 500)

    def do_OPTIONS(self):
        """CORS preflight for the outbound read API (browser clients). Everything else doesn't need it."""
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/v1/mcp":   # MCP: POST with a JSON body (only from our own origin - see mcp_post)
            return self.send(204, b"", "text/plain", headers=[("Access-Control-Allow-Origin", settings.public_url.rstrip("/")),
                             ("Access-Control-Allow-Methods", "POST, OPTIONS"),
                             ("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id"),
                             ("Access-Control-Max-Age", "86400")])
        if path == "/api/v1" or path.startswith("/api/v1/"):
            return self.send(204, b"", "text/plain", headers=[("Access-Control-Allow-Origin", "*"),
                             ("Access-Control-Allow-Methods", "GET, OPTIONS"), ("Access-Control-Allow-Headers", "Authorization"),
                             ("Access-Control-Max-Age", "86400")])
        return self.send(404, b"", "text/plain")

    CORS = (("Access-Control-Allow-Origin", "*"),)

    def api_key(self):
        """The API key this request carries (apikeys.py), checked and rate-limited. -> (row, scopes)."""
        try:
            key = apikeys.verify(self.headers.get("Authorization"), self.client_ip())
        except KeyRefused as e:
            secev.record("tikmanager", "api_key_refused", "", self.client_ip(), "API key", str(e), throttle=True)
            raise HttpError(403, str(e)) from None
        if not key:
            raise HttpError(401, "Missing or invalid API token. Send header 'Authorization: Bearer <token>'.")
        if not api_limit.allow(f"k{key['id']}"):
            raise HttpError(429, "Rate limit exceeded (300 requests per minute).")
        return key, json.loads(key["scopes"] or "[]")

    def mcp_post(self):
        """The MCP endpoint (mcpserver.py): Streamable HTTP, JSON responses only, no sessions. A browser page from another
        site is refused (the spec's DNS-rebinding guard); assistants and command-line clients send no Origin."""
        origin = (self.headers.get("Origin") or "").rstrip("/")
        if origin and origin != settings.public_url.rstrip("/"):
            raise HttpError(403, "Requests from other websites aren't accepted.")
        _, scopes = self.api_key()
        if "mcp" not in scopes:
            raise HttpError(403, "This API key doesn't have the 'mcp' scope (Admin > API access).")
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise HttpError(413, "Request too large.")
        try:
            msg = json.loads(self.rfile.read(n) or b"null")
        except ValueError:
            return self.json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: the body isn't JSON."}}, 400)
        if isinstance(msg, list):   # a JSON-RPC batch (allowed by the 2025-03-26 protocol)
            out = [r for r in (mcp.handle(m, scopes) for m in msg[:50]) if r is not None]
        else:
            out = mcp.handle(msg, scopes)
        if not out:   # only notifications / responses: accepted, nothing to say
            return self.send(202, b"", "text/plain")
        return self.json(out)

    def route_api_v1(self, path, q):
        """The outbound, read-only API (apikeys.py). Bearer-token auth, per-key rate limit, scoped to what the key allows.
        Every endpoint here is a GET and returns a generic shape - it never exposes TikManager-internal columns wholesale."""
        if path == "/api/v1/mcp":   # MCP is POST only; we offer no server-sent event stream
            raise HttpError(405, "The MCP endpoint takes POST requests (JSON-RPC). Point your MCP client at this address.")
        key, scopes = self.api_key()

        def need(scope):
            if scope not in scopes:
                raise HttpError(403, f"This API key doesn't have the '{scope}' scope.")

        if path in ("/api/v1", "/api/v1/"):   # discovery: what this key can call
            return self.json({"service": "TikManager", "version": __version__, "key": key["name"], "scopes": scopes,
                              "endpoints": ["/api/v1/health", "/api/v1/clients", "/api/v1/devices",
                                            "/api/v1/devices/{id}", "/api/v1/devices/{id}/neighbors", "/api/v1/alerts",
                                            "/api/v1/locations", "/api/v1/racks", "/api/v1/racks/{id}", "/api/v1/metrics",
                                            "POST /api/v1/mcp"]}, headers=self.CORS)
        if path == "/api/v1/metrics":   # Prometheus text format (metrics.py) - what the poller already read, no router calls
            need("metrics")
            body = prom.render(db, __version__, ipam="ipam" in scopes)   # subnet usage is IPAM data: it needs that scope too
            return self.send(200, body.encode(), "text/plain; version=0.0.4; charset=utf-8", headers=[("Cache-Control", "no-store")])
        if path == "/api/v1/health":
            need("health")
            row = db.one("""SELECT COUNT(*) AS routers, COALESCE(SUM(online),0) AS online,
                            COALESCE(SUM(CASE WHEN online=0 THEN 1 ELSE 0 END),0) AS offline FROM devices WHERE state='adopted'""")
            alerts_open = db.one("SELECT COUNT(*) AS n FROM alerts WHERE resolved_at IS NULL")["n"]
            clients = db.one("SELECT COUNT(*) AS n FROM orgs WHERE active=1")["n"]
            return self.json({"routers": row["routers"], "online": row["online"], "offline": row["offline"],
                              "alerts_open": alerts_open, "clients": clients, "at": time.time()}, headers=self.CORS)
        if path == "/api/v1/clients":
            need("clients")
            rows = db.q("""SELECT o.id, o.name, COUNT(d.id) AS routers, COALESCE(SUM(d.online),0) AS online
                           FROM orgs o LEFT JOIN devices d ON d.org_id=o.id AND d.state='adopted'
                           WHERE o.active=1 GROUP BY o.id, o.name ORDER BY o.name""")
            return self.json({"clients": [{"id": r["id"], "name": r["name"], "routers": r["routers"],
                              "online": r["online"]} for r in rows]}, headers=self.CORS)
        if path == "/api/v1/devices":
            need("devices")
            where, args = "d.state='adopted'", []
            if q.get("client") and str(q["client"]).isdigit():
                where += " AND d.org_id=?"; args.append(int(q["client"]))
            if q.get("online") in ("true", "false"):
                where += " AND d.online=?"; args.append(1 if q["online"] == "true" else 0)
            limit = max(1, min(1000, int(q["limit"]) if str(q.get("limit") or "").isdigit() else 500))
            offset = max(0, int(q["offset"]) if str(q.get("offset") or "").isdigit() else 0)
            total = db.one(f"SELECT COUNT(*) AS n FROM devices d WHERE {where}", args)["n"]
            rows = db.q(f"""SELECT d.id, d.org_id, o.name AS org, d.name, d.site, d.online, d.last_seen, d.first_seen,
                            d.model, d.board, d.serial, d.version, d.uptime, d.cpu, d.mem_used, d.mem_total,
                            d.public_ip, d.tunnel_ip, d.kind_override
                            FROM devices d LEFT JOIN orgs o ON o.id=d.org_id WHERE {where}
                            ORDER BY o.name, d.name LIMIT ? OFFSET ?""", (*args, limit, offset))
            return self.json({"total": total, "count": len(rows), "limit": limit, "offset": offset,
                              "devices": [self._api_device(r) for r in rows]}, headers=self.CORS)
        if m := re.fullmatch(r"/api/v1/devices/(\d+)", path):
            need("devices")
            r = db.one("""SELECT d.id, d.org_id, o.name AS org, d.name, d.site, d.online, d.last_seen, d.first_seen,
                          d.model, d.board, d.serial, d.version, d.uptime, d.cpu, d.mem_used, d.mem_total,
                          d.public_ip, d.tunnel_ip, d.kind_override
                          FROM devices d LEFT JOIN orgs o ON o.id=d.org_id WHERE d.id=? AND d.state='adopted'""", (int(m.group(1)),))
            if not r:
                raise HttpError(404, "No such router.")
            return self.json(self._api_device(r), headers=self.CORS)
        if m := re.fullmatch(r"/api/v1/devices/(\d+)/neighbors", path):   # this router's addresses/MACs + its /ip/neighbor table
            need("devices")
            d = db.one("""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id=d.org_id
                          WHERE d.id=? AND d.state='adopted'""", (int(m.group(1)),))
            if not d:
                raise HttpError(404, "No such router.")
            out = {"id": d["id"], "name": d["name"], "client": d["org"], "client_id": d["org_id"],
                   "online": bool(d["online"]), "read_at": time.time()}
            if d["online"]:
                try:
                    out.update(poller.client(d).api_topology())
                except RouterError as e:
                    out["error"] = str(e)
            return self.json(out, headers=self.CORS)
        if path == "/api/v1/alerts":
            need("alerts")
            rows = db.q("""SELECT a.id, a.kind, a.title, a.detail, a.opened_at, a.device_id, a.org_id,
                           d.name AS device, o.name AS org FROM alerts a LEFT JOIN devices d ON d.id=a.device_id
                           LEFT JOIN orgs o ON o.id=a.org_id WHERE a.resolved_at IS NULL ORDER BY a.opened_at DESC LIMIT 500""")
            return self.json({"alerts": [{"id": a["id"], "kind": a["kind"], "title": a["title"], "detail": a["detail"],
                              "opened_at": a["opened_at"], "device": a["device"], "device_id": a["device_id"],
                              "client": a["org"], "client_id": a["org_id"]} for a in rows]}, headers=self.CORS)
        if path == "/api/v1/locations":   # the physical hierarchy: location > building > room (what racks hang under)
            need("ipam")
            cw, ca = ("", [])
            if q.get("client") and str(q["client"]).isdigit():
                cw, ca = (" WHERE l.org_id=?", [int(q["client"])])
            locs = db.q(f"""SELECT l.id, l.name, l.address, l.org_id, o.name AS org FROM ipam_locations l
                            LEFT JOIN orgs o ON o.id=l.org_id{cw} ORDER BY o.name, l.name""", ca)
            blds, rooms = [], []
            if locs:
                lph = ",".join("?" * len(locs))
                blds = db.q(f"SELECT id, name, location_id FROM ipam_buildings WHERE location_id IN ({lph}) ORDER BY name",
                            [l["id"] for l in locs])
            if blds:
                bph = ",".join("?" * len(blds))
                rooms = db.q(f"SELECT id, name, building_id FROM ipam_rooms WHERE building_id IN ({bph}) ORDER BY name",
                             [b["id"] for b in blds])
            rooms_by_b = {}
            for r in rooms:
                rooms_by_b.setdefault(r["building_id"], []).append({"id": r["id"], "name": r["name"]})
            blds_by_l = {}
            for b in blds:
                blds_by_l.setdefault(b["location_id"], []).append(
                    {"id": b["id"], "name": b["name"], "rooms": rooms_by_b.get(b["id"], [])})
            return self.json({"locations": [{"id": l["id"], "name": l["name"], "address": l["address"] or None,
                              "client": l["org"], "client_id": l["org_id"], "buildings": blds_by_l.get(l["id"], [])}
                              for l in locs]}, headers=self.CORS)
        if path == "/api/v1/racks":
            need("ipam")
            where, args = [], []
            if q.get("client") and str(q["client"]).isdigit():
                where.append("r.org_id=?"); args.append(int(q["client"]))
            if q.get("room") and str(q["room"]).isdigit():
                where.append("r.room_id=?"); args.append(int(q["room"]))
            wsql = (" WHERE " + " AND ".join(where)) if where else ""
            rows = db.q(f"""SELECT {self._RACK_COLS} {self._RACK_FROM}{wsql} ORDER BY o.name, l.name, r.name""", args)
            return self.json({"racks": [self._api_rack(r) for r in rows]}, headers=self.CORS)
        if m := re.fullmatch(r"/api/v1/racks/(\d+)", path):
            need("ipam")
            r = db.one(f"""SELECT {self._RACK_COLS} {self._RACK_FROM} WHERE r.id=?""", (int(m.group(1)),))
            if not r:
                raise HttpError(404, "No such rack.")
            units = db.q("""SELECT d.id, d.name, d.rack_u, d.rack_height, d.shelf_id, d.management_ip, t.name AS type
                            FROM ipam_devices d LEFT JOIN ipam_device_types t ON t.id=d.type_id
                            WHERE d.rack_id=? AND d.rack_u IS NOT NULL ORDER BY d.rack_u DESC""", (r["id"],))
            out = self._api_rack(r)
            out["units"] = [{"id": u["id"], "name": u["name"], "type": u["type"], "u": u["rack_u"],
                             "height": u["rack_height"], "on_shelf": bool(u["shelf_id"]), "management_ip": u["management_ip"] or None} for u in units]
            return self.json(out, headers=self.CORS)
        raise HttpError(404, "No such API endpoint. See GET /api/v1 for the list.")

    def route_collector(self, method, path, q):
        """The collector agent API (collectors.py). Bearer token = a per-client enroll token; everything reported lands
        under that client. GET the scan config, POST a sweep -> IPAM. Never trusts an org id from the body."""
        row = collectors.verify(self.headers.get("Authorization"), self.client_ip(), self.headers.get("X-Agent-Version"))
        if not row:
            raise HttpError(401, "Missing or invalid collector token. Send header 'Authorization: Bearer <token>'.")
        if not api_limit.allow(f"c{row['id']}"):
            raise HttpError(429, "Rate limit exceeded (300 requests per minute).")
        if method == "GET" and path == "/api/collector/config":
            return self.json({"collector": row["name"], **collectors.config_for(row)})
        if method == "POST" and path == "/api/collector/report":
            b = self.body(limit=16 * 1024 * 1024)   # Active Directory and DHCP leases make a big report
            try:
                summary = ipam.ingest(row["org_id"], b)
                for kind in ("dhcp", "ad"):   # optional reads (agent 1.3.0+), only when turned on for this collector
                    if isinstance(b.get(kind), dict):
                        collectors.store(row, kind, b[kind])
                        summary[kind] = ipam.ingest_dhcp(row["org_id"], b[kind]) if kind == "dhcp" else ipam.ingest_ad(row["org_id"], b[kind])
            except IpamError as e:
                raise HttpError(400, str(e)) from None
            return self.json({"ok": True, **summary})
        raise HttpError(404, "No such collector endpoint.")

    def route_gateway(self, method, path, q):
        """The Ubuntu Gateway agent API (gateways.py). Bearer token = a per-gateway enrol token; the agent registers its
        WireGuard public keys, pulls the config to apply, and reports system + tunnel status."""
        row = gateways.verify(self.headers.get("Authorization"), self.client_ip(), self.headers.get("X-Agent-Version"))
        if not row:
            raise HttpError(401, "Missing or invalid gateway token. Send header 'Authorization: Bearer <token>'.")
        if not api_limit.allow(f"g{row['id']}"):
            raise HttpError(429, "Rate limit exceeded (300 requests per minute).")
        if method == "POST" and path == "/api/gateway/register":
            return self.json(gateways.register(row, self.body()))
        if method == "GET" and path == "/api/gateway/config":
            return self.json(gateways.config_for(row))
        if method == "POST" and path == "/api/gateway/report":
            return self.json(gateways.ingest(row, self.body()))
        raise HttpError(404, "No such gateway endpoint.")

    def _serve_gateway_script(self, path):
        """Serve the Linux installer / agent for an Ubuntu Gateway (generic - the key is passed as a param, never baked in)."""
        fn = "install-gateway.sh" if path.endswith("install.sh") else "gateway-agent.py"
        p = (ROOT / "agent" / "gateway" / fn).resolve()
        if not p.is_file():
            raise HttpError(404, "Not found.")
        self.send(200, p.read_bytes(), "text/plain; charset=utf-8", headers=[("Cache-Control", "no-store")])

    def _serve_collector_script(self, path):
        """Serve the PowerShell agent / installer (generic - the key is passed as a param, never baked into the file)."""
        fn = "install-collector.ps1" if path.endswith("install.ps1") else "agent.ps1"
        try:
            data = (ROOT / "agent" / fn).read_bytes()
        except OSError:
            raise HttpError(404, "Not found.")
        return self.send(200, data, "text/plain; charset=utf-8", headers=[("Cache-Control", "no-store")])

    @staticmethod
    def _api_device(r):
        return {"id": r["id"], "name": r["name"], "client": r["org"], "client_id": r["org_id"], "site": r["site"] or None,
                "model": r["model"], "kind": device_kind(r.get("model"), r.get("board"), r.get("kind_override")),
                "serial": r["serial"] or None, "online": bool(r["online"]),
                "ros_version": (r["version"] or "").split(" ")[0] or None, "uptime": r["uptime"],
                "cpu_percent": r["cpu"], "mem_used": r["mem_used"], "mem_total": r["mem_total"],
                "wan_ip": r["public_ip"] or None, "tunnel_ip": r["tunnel_ip"] or None,
                "last_seen": r["last_seen"], "first_seen": r["first_seen"]}

    # Shared SELECT for the outbound rack endpoints - a rack with its full path and fill, no internal columns.
    _RACK_COLS = ("r.id, r.name, r.size_u, r.org_id, o.name AS org, r.location_id, l.name AS location, "
                  "b.id AS building_id, b.name AS building, r.room_id, rm.name AS room, "
                  "(SELECT COUNT(*) FROM ipam_devices d WHERE d.rack_id=r.id AND d.rack_u IS NOT NULL) AS devices, "
                  "(SELECT COALESCE(SUM(d.rack_height),0) FROM ipam_devices d WHERE d.rack_id=r.id AND d.rack_u IS NOT NULL AND d.shelf_id IS NULL) "
                  "+ (SELECT COALESCE(SUM(s.rack_height),0) FROM ipam_rack_items s WHERE s.rack_id=r.id AND s.kind='shelf' "
                  "AND EXISTS (SELECT 1 FROM ipam_devices d WHERE d.shelf_id=s.id)) AS used_u")   # devices on a shelf: the shelf's units, once
    _RACK_FROM = ("FROM ipam_racks r LEFT JOIN orgs o ON o.id=r.org_id LEFT JOIN ipam_locations l ON l.id=r.location_id "
                  "LEFT JOIN ipam_rooms rm ON rm.id=r.room_id LEFT JOIN ipam_buildings b ON b.id=rm.building_id")

    @staticmethod
    def _api_rack(r):
        return {"id": r["id"], "name": r["name"], "size_u": r["size_u"], "client": r["org"], "client_id": r["org_id"],
                "location": r["location"], "location_id": r["location_id"], "building": r["building"],
                "building_id": r["building_id"], "room": r["room"], "room_id": r["room_id"],
                "devices": r["devices"], "used_u": r["used_u"]}

    def ipam_get(self, path, q):
        s = self.require_ipam()   # any technician, or a client user whose org has IPAM turned on; writes need 'ipam'
        # clients see one of their own organizations (the picked one, else their main); techs follow the ?org= selector
        org = (self.active_org(s) or (s.get("org_ids") or [s["org_id"]])[0]) if s["kind"] == "client" else self._req_org

        def owned(sid):   # a client may only open a subnet in their own organization
            d = ipam.subnet(int(sid))
            if org is not None and d.get("org_id") != org:
                raise HttpError(404, "Not found.")
            return d

        def place(kind, pid):   # ... and only their own locations, buildings, rooms and racks
            if s["kind"] == "client" and org not in ipam.place_org(kind, pid):
                raise HttpError(404, "Not found.")
            return int(pid)
        try:
            if path == "/api/ipam/dashboard":
                return self.json(ipam.dashboard(org))
            if path == "/api/ipam/requests":   # IP address requests: approvers see all (or ?org=), clients their organization's, others their own
                decide = self.can(s, "ipam")
                mine = None if (decide or s["kind"] == "client") else s["email"]
                rows = ipreqs.list(org, q.get("status"), mine)
                return self.json({"requests": rows, "can_decide": decide, "pending": sum(r["status"] == "pending" for r in rows),
                                  "notify": ", ".join(ipreqs.notify_list()) if decide else None,
                                  "email": bool(mailer.configured()) if decide else None})
            if path == "/api/ipam/tree":
                return self.json(ipam.tree(org))
            if path == "/api/ipam/sync-status":   # progress of a "sync all clients" run (fleet-wide: technicians only)
                if s["kind"] == "client":
                    return self.json({"running": False})
                return self.json(ipam.sync_status())
            if path == "/api/ipam/orgs":
                return self.json({"orgs": ipam.syncable_orgs() if s["kind"] != "client" else []})
            if path == "/api/ipam/unifi-probe":   # diagnostic: raw UniFi integration API response for a client
                if s["kind"] == "client":
                    raise HttpError(403, "Only technicians can do that.")
                if not getattr(ipam, "unifi", None):
                    raise HttpError(400, "No UniFi connection configured.")
                return self.json(ipam.unifi.integration_probe(int(q.get("org") or 0)))
            if path == "/api/ipam/subnets":
                return self.json({"subnets": ipam.subnets(org or q.get("org_id"),
                                                          None if org is not None else q.get("section_id"), q.get("q"))})
            if m := re.fullmatch(r"/api/ipam/subnets/(\d+)", path):
                return self.json(owned(m.group(1)))
            if m := re.fullmatch(r"/api/ipam/subnets/(\d+)/first-free", path):
                owned(m.group(1))
                return self.json(ipam.first_free(int(m.group(1))))
            if path == "/api/ipam/search":
                return self.json(ipam.search(q.get("q"), org))
            if path == "/api/ipam/fields":   # custom fields on subnets / addresses
                return self.json({"fields": ipam.fields(), "kinds": list(FIELD_KINDS)})
            if path == "/api/ipam/history":   # what happened to one IP (?subnet=<id>&ip=<address>)
                owned(q.get("subnet") or 0)
                return self.json({"history": ipam.history(int(q.get("subnet") or 0), str(q.get("ip") or "")[:64])})
            if path == "/api/ipam/settings":
                if s["kind"] == "client":
                    raise HttpError(403, "Only technicians can do that.")
                return self.json({"auto_minutes": ipam.auto_minutes(), **ipam.sync_status(), **maptiles.public(), "admin": self.can(s, "settings")})
            if path == "/api/ipam/vlans":
                return self.json({"vlans": ipam.vlans(org or q.get("org"))})
            if path == "/api/ipam/vrfs":
                return self.json({"vrfs": ipam.vrfs(org or q.get("org"))})
            if path == "/api/ipam/device-types":
                return self.json({"types": ipam.device_types()})
            if path == "/api/ipam/locations":
                return self.json({"locations": ipam.locations(org or q.get("org"))})
            if path == "/api/ipam/globe":   # the dashboard globe: located places, what's in them, offline routers there
                return self.json({**ipam.globe(org or q.get("org")), "tiles": bool(maptiles.source())})
            if m := re.fullmatch(r"/api/ipam/tiles/(\d{1,2})/(\d{1,7})/(\d{1,7})\.png", path):   # a street-map square (see maptiles.py)
                try:
                    data, ctype = maptiles.get(int(m.group(1)), int(m.group(2)), int(m.group(3)), who=s.get("email") or self.client_ip())
                except TileError as e:
                    raise HttpError(e.status, str(e)) from None
                return self.send(200, data, ctype, headers=[("Cache-Control", "private, max-age=604800")])
            if path == "/api/ipam/locations/tree":   # the full hierarchy, for the Locations tab's 3D view
                o = org or q.get("org")
                return self.json({"locations": ipam.location_tree(o), "links": ipam.tree_links_for(o)})
            if m := re.fullmatch(r"/api/ipam/locations/(\d+)/buildings", path):
                return self.json({"buildings": ipam.buildings(place("location", m.group(1)))})
            if m := re.fullmatch(r"/api/ipam/buildings/(\d+)/rooms", path):
                return self.json({"rooms": ipam.rooms(place("building", m.group(1)))})
            if m := re.fullmatch(r"/api/ipam/rooms/(\d+)/racks", path):
                return self.json({"racks": ipam.racks(room_id=place("room", m.group(1)))})
            if path == "/api/ipam/rooms":
                return self.json({"rooms": ipam.all_rooms(org or q.get("org"))})
            if path == "/api/ipam/buildings":   # every building (the Buildings tab)
                return self.json({"buildings": ipam.all_buildings(org or q.get("org"))})
            if path == "/api/ipam/counts":   # the count bubbles on the IPAM tabs
                o = org or q.get("org")
                return self.json({**ipam.counts(o), "requests": ipreqs.pending_count(o)})
            if path == "/api/ipam/devices":
                return self.json({"devices": ipam.devices_list(org or q.get("org"))})
            if path == "/api/ipam/racks":
                return self.json({"racks": ipam.racks(org or q.get("org"))})
            if m := re.fullmatch(r"/api/ipam/racks/(\d+)", path):
                return self.json(ipam.rack(place("rack", m.group(1))))
            if m := re.fullmatch(r"/api/ipam/racks/(\d+)/placeable", path):
                return self.json({"devices": ipam.rack_placeable(place("rack", m.group(1)))})
            if path == "/api/ipam/export.csv":
                kind = "addresses" if q.get("kind") == "addresses" else "subnets"
                csvtext = ipam.export_csv(kind, org if org is not None else q.get("org"))
                fname = f"ipam-{kind}-{time.strftime('%Y%m%d')}.csv"
                return self.send(200, csvtext.encode("utf-8-sig"), "text/csv; charset=utf-8",
                                 headers=[("Content-Disposition", f'attachment; filename="{fname}"')])
        except IpamError as e:
            raise HttpError(400, str(e)) from None
        raise HttpError(404, "Not found.")

    def schedule_post(self, path):
        """Scheduled report emails: add / change / delete / send now. They send client data to email addresses, so they
        need the 'clients' permission (the Changes report: administrators)."""
        s = self.require(tech=True, write=True, perm="clients")
        who, b, ip = s["email"], self.body(), self.client_ip()
        try:
            if path == "/api/reports/schedules":
                sid = schedules.save(b, who, admin=self.can(s, "settings"))
                r = schedules.get(sid)
                db.audit(who, "report schedule " + ("changed" if b.get("id") else "added"), r["name"], ip,
                         detail=f"{r['when']}; to {r['recipients']}"[:300], org_id=r["org_id"])
                return self.json(r)
            m = re.fullmatch(r"/api/reports/schedules/(\d+)/(delete|send)", path)
            if not m:
                raise HttpError(404, "Not found.")
            r = schedules.get(int(m.group(1)))
            if reportlib.BY_ID.get(r["report"], (0, 0, 0, 0, False))[4]:
                self.require(tech=True, admin=True)
            if m.group(2) == "delete":
                schedules.delete(r["id"])
                db.audit(who, "report schedule deleted", r["name"], ip, org_id=r["org_id"])
                return self.json({"ok": True})
            if r["sending"]:
                raise HttpError(409, "It's being sent right now.")
            db.audit(who, "report emailed now", r["name"], ip, detail=f"to {r['recipients']}"[:300], org_id=r["org_id"])
            threading.Thread(target=schedules.send, args=(r["id"], who), daemon=True, name="report-send").start()
            return self.json({"ok": True})
        except ScheduleError as e:
            raise HttpError(400, str(e)) from None

    def ipam_req_post(self, path):
        """IP address requests. Asking needs only IPAM view access (a client user whose organization has IPAM, or any
        technician); approving / turning down needs the technician IPAM permission."""
        s = self.require_ipam()
        who, b, ip = s["email"], self.body(), self.client_ip()
        org = (self.active_org(s) or (s.get("org_ids") or [s["org_id"]])[0]) if s["kind"] == "client" else None
        try:
            if path == "/api/ipam/requests":
                rid = ipreqs.create(b, who, org)
                r = ipreqs.get(rid)
                db.audit(who, "ip address requested", f"{r['ip'] or 'any address'} in {r['cidr']}", ip, detail=r["purpose"][:200], org_id=r["org_id"])
                return self.json({"id": rid})
            if path == "/api/ipam/requests/notify":
                self.require(tech=True, write=True, perm="ipam")
                emails = ipreqs.set_notify_list(b.get("emails"))
                db.audit(who, "ip request emails changed", f"{len(emails)} address(es)", ip)
                return self.json({"notify": ", ".join(emails)})
            m = re.fullmatch(r"/api/ipam/requests/(\d+)/(approve|reject|cancel)", path)
            if not m:
                raise HttpError(404, "Not found.")
            rid, act = int(m.group(1)), m.group(2)
            r = ipreqs.get(rid)
            if org is not None and r["org_id"] != org:
                raise HttpError(404, "Not found.")
            if act == "cancel":
                r = ipreqs.cancel(rid, who, own_only=not self.can(s, "ipam"))
                db.audit(who, "ip address request withdrawn", f"{r['ip'] or 'any address'} in {r['cidr']}", ip, org_id=r["org_id"])
                return self.json({"ok": True})
            self.require(tech=True, write=True, perm="ipam")
            if act == "approve":
                r = ipreqs.approve(rid, b, who)
                db.audit(who, "ip address request approved", f"{r['ip']} in {r['cidr']} for {r['requested_by']}", ip, org_id=r["org_id"])
            else:
                r = ipreqs.reject(rid, b, who)
                db.audit(who, "ip address request turned down", f"{r['cidr']} for {r['requested_by']}", ip, detail=r["note"][:200], org_id=r["org_id"])
            return self.json(r)
        except IpamError as e:
            raise HttpError(400, str(e)) from None

    def ipam_post(self, path, q):
        s = self.require(tech=True, write=True)   # RULES maps /api/ipam -> the 'ipam' permission
        who = s["email"]
        b = self.body()
        try:
            if path == "/api/ipam/sections":
                return self.json({"id": ipam.section_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/sections/(\d+)/delete", path):
                ipam.section_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/subnets":
                return self.json({"id": ipam.subnet_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/subnets/(\d+)/delete", path):
                ipam.subnet_delete(int(m.group(1))); return self.json({"ok": True})
            if m := re.fullmatch(r"/api/ipam/subnets/(\d+)/split", path):
                return self.json(ipam.subnet_split(int(m.group(1)), b.get("prefix"), who))
            if m := re.fullmatch(r"/api/ipam/subnets/(\d+)/scan", path):   # sweep it from its router (ip-scan + reverse DNS)
                sid = int(m.group(1))
                sub = db.one("SELECT cidr, org_id FROM ipam_subnets WHERE id=?", (sid,))
                if not sub:
                    raise IpamError("That subnet doesn't exist.")
                r = ipam.scan(sid, who)
                db.audit(who, "ipam subnet scanned", sub["cidr"], self.client_ip(), detail=f"{r['found']} answered, {r['added']} new",
                         org_id=sub["org_id"])
                return self.json(r)
            if path == "/api/ipam/addresses":
                return self.json({"id": ipam.address_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/addresses/(\d+)/delete", path):
                ipam.address_delete(int(m.group(1)), who); return self.json({"ok": True})
            if path == "/api/ipam/fields":
                fid = ipam.field_save(b, who)
                db.audit(who, "ipam custom field " + ("changed" if b.get("id") else "added"), str(b.get("name") or "")[:60], self.client_ip())
                return self.json({"id": fid})
            if m := re.fullmatch(r"/api/ipam/fields/(\d+)/delete", path):
                f = db.one("SELECT name FROM ipam_fields WHERE id=?", (int(m.group(1)),))
                ipam.field_delete(int(m.group(1)))
                db.audit(who, "ipam custom field removed", f["name"] if f else m.group(1), self.client_ip())
                return self.json({"ok": True})
            if path == "/api/ipam/settings":
                out = {}
                if "auto_minutes" in b:
                    mins = out["auto_minutes"] = ipam.set_auto_minutes(b.get("auto_minutes"))
                    db.audit(who, "ipam scheduled sync changed", f"{mins} minutes" if mins else "off", self.client_ip())
                cur = maptiles.public()
                if "map_tiles" in b and (b["map_tiles"] != cur["map_tiles"] or (b["map_tiles"] == "custom" and b.get("map_tiles_url") != cur["map_tiles_url"])):
                    try:
                        out.update(maptiles.set_source(b["map_tiles"], b.get("map_tiles_url"), self.can(s, "settings")))
                    except TileError as e:
                        raise HttpError(e.status, str(e)) from None
                    db.audit(who, "ipam street maps changed", {"osm": "OpenStreetMap", "off": "off"}.get(b["map_tiles"], "another tile service"), self.client_ip())
                return self.json(out)
            if path == "/api/ipam/vlans":
                return self.json({"id": ipam.vlan_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/vlans/(\d+)/delete", path):
                ipam.vlan_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/vrfs":
                return self.json({"id": ipam.vrf_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/vrfs/(\d+)/delete", path):
                ipam.vrf_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/locations":
                return self.json({"id": ipam.location_save(b, who)})
            if path == "/api/ipam/map-shapes":   # only when someone clicks Get shapes: the spot and a radius go to OpenStreetMap
                return self.json(osmshapes.fetch(b.get("origin"), b.get("around"), b.get("radius")))
            if m := re.fullmatch(r"/api/ipam/locations/(\d+)/site", path):   # the site plan editor: buildings placed, grounds drawn
                changed, out = ipam.site_plan(int(m.group(1)), b.get("buildings"), b.get("features"), who,
                                              b.get("fixtures"), b.get("fixtures_removed"), b.get("origin"))
                db.audit(who, "ipam site plan saved", f"location {m.group(1)}", self.client_ip(), detail=", ".join(changed))
                return self.json({"ok": True, "outside": out})
            if m := re.fullmatch(r"/api/ipam/locations/(\d+)/delete", path):
                ipam.location_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/buildings":
                return self.json({"id": ipam.building_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/buildings/(\d+)/delete", path):
                ipam.building_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/rooms":
                return self.json({"id": ipam.room_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/buildings/(\d+)/plan", path):   # the floor plan editor: rooms drawn, moved, resized
                created, changed = ipam.building_plan(int(m.group(1)), b.get("floor"), b.get("rooms"), who, b.get("outline"), b.get("entrances"),
                                                      b.get("fixtures"), b.get("fixtures_removed"), b.get("walls"))
                db.audit(who, "ipam floor plan saved", f"building {m.group(1)}", self.client_ip(),
                         detail=", ".join(changed) + (f" ({len(created)} new)" if created else ""))
                return self.json({"ok": True, "created": created})
            if m := re.fullmatch(r"/api/ipam/buildings/(\d+)/equipment", path):   # equipment added / moved in a room's 3D view
                changed = ipam.building_equipment(int(m.group(1)), b.get("floor"), b.get("fixtures"), b.get("fixtures_removed"), b.get("spots"), who)
                db.audit(who, "ipam equipment saved", f"building {m.group(1)}", self.client_ip(), detail=", ".join(changed))
                return self.json({"ok": True})
            if m := re.fullmatch(r"/api/ipam/rooms/(\d+)/delete", path):
                ipam.room_delete(int(m.group(1))); return self.json({"ok": True})
            if m := re.fullmatch(r"/api/ipam/rooms/(\d+)/layout", path):   # Arrange racks (3D view): where each rack stands
                moved = ipam.room_layout(int(m.group(1)), b.get("racks"), who)
                db.audit(who, "ipam rack layout saved", f"room {m.group(1)}", self.client_ip(), detail=", ".join(moved))
                return self.json({"ok": True, "racks": len(moved)})
            if path == "/api/ipam/devices":
                return self.json({"id": ipam.device_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/devices/(\d+)/delete", path):
                ipam.device_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/racks":
                return self.json({"id": ipam.rack_save(b, who)})
            if m := re.fullmatch(r"/api/ipam/racks/(\d+)/delete", path):
                ipam.rack_delete(int(m.group(1))); return self.json({"ok": True})
            if path == "/api/ipam/racks/place":
                return self.json(ipam.rack_place(b))
            if path == "/api/ipam/racks/items":   # add / change / move a patch panel, blank, KVM ... in a rack
                iid, label = ipam.rack_item_save(b, who)
                db.audit(who, "ipam rack item saved", label, self.client_ip(), detail=f"rack item {iid}")
                return self.json({"ok": True, "id": iid})
            if m := re.fullmatch(r"/api/ipam/racks/items/(\d+)/delete", path):
                rid, label = ipam.rack_item_delete(int(m.group(1)))
                db.audit(who, "ipam rack item removed", label, self.client_ip(), detail=f"rack {rid}")
                return self.json({"ok": True})
            if path == "/api/ipam/links":   # add / change a cable between two devices (drawn in 3D)
                lid, label = ipam.link_save(b, who)
                db.audit(who, "ipam link saved", label, self.client_ip(), detail=f"link {lid}")
                return self.json({"ok": True, "id": lid})
            if m := re.fullmatch(r"/api/ipam/links/(\d+)/delete", path):
                label = ipam.link_delete(int(m.group(1)))
                db.audit(who, "ipam link removed", label, self.client_ip())
                return self.json({"ok": True})
            if path == "/api/ipam/racks/unplace":
                ipam.rack_unplace(int(b.get("device_id") or 0)); return self.json({"ok": True})
            if path == "/api/ipam/import":
                kind = "addresses" if b.get("kind") == "addresses" else "subnets"
                return self.json(ipam.import_csv(kind, b.get("csv"), b.get("org_id"), bool(b.get("commit")), who))
            if path == "/api/ipam/sync":
                if str(b.get("org_id")) == "all":        # sync every client's routers (runs in the background)
                    return self.json(ipam.sync_all(who))
                if not b.get("org_id"):
                    raise IpamError("Pick a client to sync.")
                return self.json(ipam.sync(int(b["org_id"]), who))
        except IpamError as e:
            raise HttpError(400, str(e)) from None
        raise HttpError(404, "Not found.")

    def route_get(self, path, q):
        if path == "/api/v1" or path.startswith("/api/v1/"):
            return self.route_api_v1(path, q)
        if path.startswith("/api/collector/"):
            return self.route_collector("GET", path, q)
        if path in ("/collector/install.ps1", "/collector/agent.ps1"):
            return self._serve_collector_script(path)
        if path.startswith("/api/gateway/"):
            return self.route_gateway("GET", path, q)
        if path in ("/gateway/install.sh", "/gateway/agent.py"):
            return self._serve_gateway_script(path)
        if m := re.fullmatch(r"/guest-pages/(\d+)/([A-Za-z0-9]{24})/([a-z]+\.html)", path):   # a router downloading its splash page
            row = db.one("SELECT splash FROM guest_networks WHERE id=? AND portal='click'", (int(m.group(1)),))
            if not row or not hmac.compare_digest(m.group(2), derive(KEY, f"guest-pages:{m.group(1)}")):
                raise HttpError(404, "Not found.")
            pages = guestnet.render(json.loads(row["splash"] or "{}"))
            if m.group(3) not in pages:
                raise HttpError(404, "Not found.")
            return self.send(200, pages[m.group(3)].encode(), "text/html; charset=utf-8", headers=(("Cache-Control", "no-store"),))
        if path in ("/", "/index.html"):
            if not self.session():
                return self.redirect("/login")
            return self.static("index.html")
        if path == "/login":
            return self.static("login.html")
        if path == "/ipam":   # the separated IPAM workspace (its own page; ipam.js/ipam.css are auto-served below)
            self.require_ipam()   # technicians, or a client user whose org has IPAM turned on (read-only)
            return self.static("ipam.html")
        if path == "/help":   # the Help Center: the Manual (static/help.js) and the Knowledge Base (kb.py); help.js/help.css auto-served below
            if not self.session():
                return self.redirect("/login")
            return self.static("help.html")
        if path.startswith("/api/ipam/"):
            return self.ipam_get(path, q)
        if re.fullmatch(r"/invite/[A-Za-z0-9_-]{20,80}", path):
            return self.static("invite.html")
        if m := re.fullmatch(r"/map/(base|detail|world)\.json", path):   # built-in map data (public domain, tools/build_map.py)
            return self.static(f"map/{m.group(1)}.json")
        if path == "/sw.js":   # the PWA service worker, stamped with the running version so each release re-caches the shell
            try:
                js = (STATIC / "sw.js").read_text(encoding="utf-8")
            except OSError:
                raise HttpError(404, "Not found.")
            body = ("self.__V=%s;\n" % json.dumps(__version__)) + js
            return self.send(200, body.encode(), "application/javascript; charset=utf-8",
                             headers=[("Cache-Control", "no-cache"), ("Service-Worker-Allowed", "/")])
        if m := re.fullmatch(r"/mods/([a-z0-9][a-z0-9_-]{0,48})/([a-z0-9][a-z0-9._-]{0,64})", path):   # a mod's assets (style.css, logo, fonts) - same-origin so the strict CSP is satisfied
            p = mods.file_path(m.group(1), m.group(2))
            if not p:
                raise HttpError(404, "Not found.")
            ctype = MOD_TYPES.get(p.suffix.lower())
            if not ctype:   # anything else (an old import's .svg, .js, .htm ...) isn't served at all
                raise HttpError(404, "Not found.")
            return self.send(200, p.read_bytes(), ctype, headers=[("Cache-Control", "no-cache")])
        if re.fullmatch(r"/[a-z]+\.(js|css|svg)", path):
            return self.static(path[1:])
        if m := re.fullmatch(r"/fonts/([a-z0-9-]+\.woff2)", path):   # bundled UI font (Inter)
            return self.static(f"fonts/{m.group(1)}")
        if path in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"):   # app icons (deploy/make_icons.py)
            return self.static(path[1:])
        if path == "/manifest.webmanifest":   # lets phones and Chrome / Edge install TikManager as an app
            name = (brand.get().get("company") or "").strip()
            body = {"name": f"{name} TikManager".strip() if name else "TikManager", "short_name": "TikManager", "start_url": "/#dashboard/mine",
                    "scope": "/", "display": "standalone", "background_color": "#13233a", "theme_color": "#13233a",
                    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
                              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
                              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}],
                    # right-click the taskbar / dock icon, or long-press it on a phone: straight to IPAM
                    "shortcuts": [{"name": "IPAM", "short_name": "IPAM", "url": "/ipam", "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]},
                                  {"name": "Dashboard", "url": "/#dashboard/mine", "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]}]}
            return self.send(200, json.dumps(body).encode(), "application/manifest+json", headers=[("Cache-Control", "no-cache")])
        if m := re.fullmatch(r"/whatsnew/([a-z0-9-]+)\.jpg", path):   # What's new screenshots (dev-mode data only)
            return self.static(f"whatsnew/{m.group(1)}.jpg")
        if path == "/auth/login":
            use_oidc = q.get("provider") == "oidc" or (q.get("provider") != "microsoft" and settings.oidc_configured and not settings.entra_configured)
            if use_oidc:
                if not settings.oidc_configured:
                    raise HttpError(503, "OIDC sign-in isn't configured yet.")
                url, state = oidc.begin("/")
            else:
                if not settings.entra_configured:
                    raise HttpError(503, "Microsoft sign-in isn't configured yet.")
                url, state = entra.begin("/")
            return self.redirect(url, [("Set-Cookie", cookie(STATE_COOKIE, state, 600, settings.secure_cookies))])
        if path == "/auth/callback":
            return self.sso_callback(q)
        if m := re.fullmatch(r"/adopt/([A-Za-z0-9_-]{20,80})", path):
            return self.adopt_script(m.group(1), q.get("mode"))
        if path == "/api/branding":   # public: the sign-in page uses it too
            return self.json(brand.public())
        if path == "/branding/logo":
            data, ctype = brand.logo()
            if not data:
                raise HttpError(404, "No logo.")
            return self.send(200, data, ctype, headers=[("Cache-Control", "public, max-age=86400")])
        if m := re.fullmatch(r"/setup/([A-Za-z0-9_-]{20,100})", path):   # one-time first-run page
            if not self.setup_open(m.group(1)):
                raise HttpError(404, "This setup link isn't valid, or setup is already done (an administrator exists) - sign in instead.")
            return self.static("setup.html")
        if path == "/api/admin/system":
            self.require(tech=True, admin=True)
            data_bytes = 0
            for fpath in Path(settings.data_dir).rglob("*"):   # size of everything under the data folder (metadata only - fast)
                try:
                    if fpath.is_file():
                        data_bytes += fpath.stat().st_size
                except OSError:
                    pass
            try:
                db_bytes = Path(db.path).stat().st_size
            except OSError:
                db_bytes = 0
            return self.json({**sysconf.public(), "wg_server_pubkey": settings.wg_server_pubkey, "data_dir": str(settings.data_dir),
                              "backup_hour": backups.hour, "backup_keep_versions": backups.keep_versions, "public_url": settings.public_url,
                              "backup_mirror": backups.mirror_on, "backup_mirror_dir": str(backups.mirror_dir()),
                              "log_keep_days": routerlogs.keep_days(), "flow_keep_days": flowlog.keep_days(),
                              "data_dir_bytes": data_bytes, "db_bytes": db_bytes,
                              "disk": hoststat.disk(settings.data_dir), "auto_updates": hoststat.auto_updates(),
                              "router_log_lines": db.one("SELECT COUNT(*) AS n FROM router_logs")["n"],
                              "flow_rows": db.one("SELECT COUNT(*) AS n FROM flows")["n"],
                              "wg_endpoint": settings.wg_endpoint, "wg_network": settings.wg_network,
                              "encryption": "AES-256-GCM" if backups.vault.available else "not available (dev)",
                              "routers": db.one("SELECT COUNT(*) AS n FROM devices WHERE state='adopted'")["n"],
                              "backups": db.one("SELECT COUNT(*) AS n FROM backups")["n"]})
        if path == "/api/admin/lifecycle":   # replacement suggestions per router model
            self.require(tech=True, admin=True)
            return self.json({"models": lifecycle.models()})
        if path == "/api/admin/webhooks":
            self.require(tech=True, admin=True)
            from alerts import KINDS as ALERT_KINDS
            return self.json({"hooks": alerts.webhooks.public(), "formats": WEBHOOK_FORMATS, "placeholders": WEBHOOK_PLACEHOLDERS,
                              "kinds": {k: v[0] for k, v in ALERT_KINDS.items()}})
        if path == "/api/admin/connections":   # every system TikManager talks to and every way in, with findings (endpoints.py)
            self.require(tech=True, admin=True)
            return self.json(endpoints.build(db, settings, integ, unifi, creds, apikeys, alerts.webhooks,
                                             {k: v[0] for k, v in logforward.PRODUCTS.items()}))
        if path == "/api/admin/credentials":   # the keys TikManager uses elsewhere, with when they expire (never their values)
            self.require(tech=True, perm="integrations")
            return self.json({"creds": creds.list(), "alert_days": alerts.settings()["kinds"].get("credential", {}).get("days", 30)})
        if path == "/api/admin/api-keys":   # outbound read API tokens (administrators)
            self.require(tech=True, admin=True)
            return self.json({"keys": apikeys.list(), "scopes": API_SCOPES, "public_url": settings.public_url})
        if path == "/api/admin/zabbix-template":   # the Zabbix template for /api/v1/metrics, with this server's address filled in
            self.require(tech=True, admin=True)
            body = json.dumps(prom.zabbix_template(settings.public_url or f"https://{self.headers.get('Host', 'tikmanager')}"), indent=2)
            return self.send(200, body.encode(), "application/json",
                             headers=[("Content-Disposition", 'attachment; filename="tikmanager_zabbix_template.json"'),
                                      ("Cache-Control", "no-store")])
        if m := re.fullmatch(r"/api/admin/collectors/(\d+)/directory", path):   # its last Microsoft DHCP / Active Directory read
            self.require(tech=True, admin=True)
            d = collectors.directory(int(m.group(1)))
            if not d:
                raise HttpError(404, "No such collector.")
            return self.json(d)
        if path == "/api/admin/collectors":   # on-site network collectors, one per client (administrators)
            self.require(tech=True, admin=True)
            orgs = db.q("SELECT id, name FROM orgs WHERE active=1 ORDER BY name")
            return self.json({"collectors": collectors.list(), "orgs": orgs, "public_url": settings.public_url, "agent_latest": agent_collector_version()})
        if path == "/api/gateways":   # Ubuntu Gateways list (techs see them; clients, only their own)
            s = self.require(tech=True)
            orgs = db.q("SELECT id, name FROM orgs WHERE active=1 ORDER BY name")
            gws = gateways.list()
            return self.json({"gateways": gws, "orgs": orgs, "public_url": settings.public_url, "can_edit": self.can(s, "settings")})
        if m := re.fullmatch(r"/api/gateways/(\d+)", path):   # one gateway + its tunnels, clients, and management-tunnel telemetry
            self.require(tech=True)
            g = gateways.get(m.group(1))
            if not g:
                raise HttpError(404, "No such gateway.")
            row = gateways.row(m.group(1))
            xfer = wg.transfers().get(row["wg_pubkey"]) if row.get("wg_pubkey") else None
            g["mgmt"] = {"rx": xfer[0], "tx": xfer[1], "handshake": xfer[2], "endpoint": xfer[3]} if xfer else None
            g["tunnels"] = gateways.tunnels(m.group(1))
            g["clients"] = gateways.clients(m.group(1))
            return self.json(g)
        if path == "/api/gateway-master":   # the TikManager Master (this host): always present in the Ubuntu Gateways section
            self.require(tech=True)
            return self.json(gateways.master(__version__))
        if m := re.fullmatch(r"/api/gateways/(\d+)/tunnel-candidates", path):   # adopted RouterOS-7 routers a gateway tunnel can terminate on
            self.require(tech=True)
            return self.json({"routers": gateways.router_candidates()})
        if m := re.fullmatch(r"/api/gateways/(\d+)/clients/(\d+)/config", path):   # one client's WireGuard config - once
            s = self.require(tech=True, admin=True)
            try:
                name, conf = gateways.client_download(int(m.group(1)), int(m.group(2)), q.get("t") or "", s["email"])
            except ValueError as e:
                return self.send(410, str(e).encode(), "text/plain; charset=utf-8")
            fname = re.sub(r"-{2,}", "-", re.sub(r"[^A-Za-z0-9._-]+", "-", name)).strip("-")[:60] or "gateway-client"
            return self.send(200, conf.encode(), "text/plain; charset=utf-8",
                             headers=[("Content-Disposition", f'attachment; filename="{fname}.conf"'), ("Cache-Control", "no-store")])
        if path == "/api/kb":   # Knowledge Base articles (technicians read; administrators write)
            s = self.require(tech=True)   # internal team notes - never exposed to client-portal users
            return self.json({"articles": kb.list(), "can_edit": self.can(s, "settings")})   # same gate as the write routes (admin=True -> 'settings')
        if path == "/api/version":   # current version, newest release, upgrade progress (admins)
            self.require(tech=True, admin=True)
            return self.json({**updates.info(), "observatory": observatory.info(), "reachability": reach.info()})
        if path == "/api/login/options":
            return self.json({"entra": settings.entra_configured, "oidc": settings.oidc_configured,
                              "oidc_label": settings.oidc_label or "Single sign-on", "dev": self.dev_login_allowed(),
                              "passkeys": webauthn.available()})
        if path == "/api/me/passkeys":   # the signed-in person's own passkeys (password users only)
            s = self.require()
            return self.json({"available": webauthn.available(), "allowed": bool(self.passkey_user(s)),
                              "passkeys": passkeys.list(s["user_id"])})
        if path == "/api/mods":   # installed look-and-feel packages (mods.py) + which one this person has active
            s = self.require()
            active = user_prefs(s["user_id"]).get("mod") or "classic"
            if not mods.exists(active):
                active = "classic"
            return self.json({"mods": mods.list(), "active": active})
        if path == "/api/mods/library":   # browse the community mod library (a GitHub repo) - admins import from it
            self.require(tech=True, admin=True)
            try:
                lst = modlib.listing(refresh=q.get("refresh") == "1")
            except ModLibraryError as e:
                return self.json({"error": str(e), "repo": settings.mods_repo, "mods": []})
            installed = {m["id"] for m in mods.list()}
            return self.json({"repo": lst["repo"], "url": lst["url"],
                              "mods": [{**m, "installed": m["id"] in installed} for m in lst["mods"]]})
        if path == "/api/me":
            s = self.require()
            # A client login may span several clients (user_orgs). The top-bar picker chooses which one is in context;
            # `org` is that one's name (None = "All my clients"), and `orgs` lists every client they may switch between.
            cids = s.get("org_ids") or ([s["org_id"]] if s["org_id"] else [])
            cur = self.active_org(s)
            org = db.one("SELECT name FROM orgs WHERE id=?", (cur,)) if cur else None
            client_orgs = (db.q(f"SELECT id, name FROM orgs WHERE id IN ({','.join('?' * len(cids))}) ORDER BY name", cids)
                           if s["kind"] == "client" and cids else [])
            rl = (roles.get(s["role"]) if s["kind"] == "tech" else client_roles.get(s["role"]))
            return self.json({"email": s["email"], "name": s["name"], "kind": s["kind"], "role": s["role"],
                              "photo": (db.one("SELECT photo FROM users WHERE id=?", (s["user_id"],)) or {}).get("photo"),   # Microsoft profile photo (data: URL) for the account bubble
                              "org_id": cur if s["kind"] == "client" else s["org_id"], "orgs": client_orgs,
                              "perms": sorted(roles.perms(s)) if s["kind"] == "tech" else [], "is_admin": s["kind"] == "tech" and roles.is_admin(s),
                              "client_perms": sorted(self.client_perms(s)) if s["kind"] == "client" else [],
                              "role_name": rl["name"] if rl else s["role"],
                              "org": org["name"] if org else None, "csrf": s["csrf"], "dev": settings.dev, "version": __version__,
                              # admins see when a newer release is out (the banner with "Upgrade now")
                              "update": updates.info() if self.can(s, "settings") else None,
                              "prefs": user_prefs(s["user_id"]),
                              "passkeys": webauthn.available() and bool(self.passkey_user(s)),   # may add passkeys (Account menu)
                              "client_winbox": self.client_access(s)[0], "client_vpn": self.client_access(s)[1], "managed_vpn": settings.managed_vpn,
                              "client_ipam": bool(cids and db.one(f"SELECT 1 FROM orgs WHERE client_ipam=1 AND id IN ({','.join('?' * len(cids))})", cids)),
                              "viewing_as": {"by": s["real_email"]} if s.get("viewing_as") else None,
                              "unifi": (bool(db.one("SELECT 1 FROM net_accounts")) if s["kind"] == "tech"
                                        else bool(cids and db.one(f"SELECT 1 FROM net_sites WHERE org_id IN ({','.join('?' * len(cids))})", cids)))})
        if path == "/api/orgs":
            s = self.require()
            where, args = self.org_scope(s, "all", column="o.id")   # the customer directory + the top-bar picker: always every customer
            return self.json(db.q(f"""SELECT o.id, o.name, o.client_winbox, o.client_vpn, o.client_ipam, COUNT(d.id) AS devices, SUM(d.online) AS online,
                                       SUM(CASE WHEN d.state='adopted' AND d.online=0 THEN 1 ELSE 0 END) AS offline
                                       FROM orgs o LEFT JOIN devices d ON d.org_id = o.id WHERE {where} GROUP BY o.id ORDER BY o.name""", args))
        if path == "/api/devices":
            s = self.require()
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            rows = db.q(f"""SELECT d.id, d.org_id, o.name AS org, d.name, d.site, d.state, d.online, d.last_seen, d.identity, d.model,
                            d.version, d.uptime, d.cpu, d.mem_used, d.mem_total, d.tunnel_ip, d.last_error, d.serial, d.public_ip, d.first_seen,
                            d.thumb_slug, d.lc_status, d.lc_made, d.lc_slug, d.lc_suggest, d.lc_suggest_name, d.lc_suggest_why, d.dm_flagged, d.dm_mode, d.sec_target, d.cve_n, d.cve_max, d.sec_checked, d.isp_state, d.last_reboot, d.last_reboot_why, d.tags, d.notes, d.board, d.kind_override, d.conn_mode
                            FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE {where} ORDER BY d.state DESC, o.name, d.name""", args)
            for r in rows:
                r["isp_state"] = json.loads(r.get("isp_state") or "{}")
                r["tags"] = json.loads(r.get("tags") or "[]")
                r["kind"] = device_kind(r.get("model"), r.get("board"), r.get("kind_override"))
                if s["kind"] != "tech":
                    r.pop("notes", None)   # notes are TikManager-internal
            return self.json(rows)
        if path == "/api/sites":   # site map: each adopted router with its WAN address and LAN networks
            s = self.require()
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            rows = db.q(f"""SELECT d.id, d.org_id, o.name AS org, d.name, d.site, d.online, d.wan_ip, d.public_ip, d.model, d.thumb_slug,
                            d.networks, d.lat, d.lon, d.location, d.loc_source, v.name AS vpn, v.id AS vpn_id, CASE WHEN v.hub_device_id = d.id THEN 1 ELSE 0 END AS vpn_hub
                            FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            LEFT JOIN vpn_sites vs ON vs.device_id = d.id AND vs.state <> 'removing' LEFT JOIN vpns v ON v.id = vs.vpn_id
                            WHERE d.state='adopted' AND {where} ORDER BY o.name, d.name""", args)
            for r in rows:
                r["networks"] = json.loads(r["networks"] or "[]")
            return self.json(rows)
        if path == "/api/integrations":
            self.require(tech=True, admin=True)
            return self.json({"cw": integ.public("cw"), "itg": integ.public("itg"), "github": integ.public("github"), "mail": integ.public("mail"), "ipinfo": integ.public("ipinfo"), "cloudflare": integ.public("cloudflare"),
                              "itg_last_sync": json.loads(db.setting("itg_last_sync") or "null"), "itg_sync": integ.sync_state,
                              # set up elsewhere, shown on the Integrations page too
                              "teams": {"configured": integ.configured("teams")}, "webhooks": {"count": len(alerts.webhooks.public())},
                              "offsite": {"configured": integ.configured("offsite"), "last": offsite.last()},
                              "entra": {"configured": bool(settings.entra_configured)},
                              "ubnt": {"configured": bool(db.one("SELECT 1 FROM net_accounts")), "accounts": unifi.accounts()}})
        if path == "/api/unifi":   # UniFi sites with health (clients: their own), the clients to assign to, unplaced devices
            s = self.require()
            where, args = self.org_scope(s, column="s.org_id")
            out = {"sites": unifi.sites(where, args), "running": unifi.state["running"],
                   "configured": bool(db.one("SELECT 1 FROM net_accounts"))}
            if s["kind"] != "tech":   # the MSP's own connection names / consoles are its business
                for x in out["sites"]:
                    if not x["own_account"]:
                        x["account"] = "Managed by your IT provider"
            if s["kind"] == "tech":
                out["accounts"] = [{k: a[k] for k in ("id", "kind", "name", "org", "last", "sites")} for a in unifi.accounts()]
                out["orgs"] = db.q("SELECT id, name FROM orgs WHERE active=1 ORDER BY name")
                out["unplaced"] = unifi.unplaced()
            return self.json(out)
        if m := re.fullmatch(r"/api/unifi/sites/(.+)", path):   # one site's devices
            s = self.require()
            key = urllib.parse.unquote(m.group(1))
            site = db.one("SELECT * FROM net_sites WHERE id=?", (key,))
            if not site or not self.sees_org(s, site["org_id"]):
                raise HttpError(404, "Site not found.")
            return self.json({"devices": unifi.devices(key)})
        if m := re.fullmatch(r"/api/net/accounts/(\d+)/consoles", path):   # consoles under a UniFi connection (for local keys)
            self.require(tech=True)
            try:
                return self.json({"consoles": unifi.consoles(int(m.group(1)))})
            except NetError as e:
                raise HttpError(400, str(e)) from None
        if m := re.fullmatch(r"/api/net/accounts/(\d+)/local-probe", path):   # which transport reaches a console (read-only)
            self.require(tech=True)
            try:
                return self.json(unifi.local_probe(int(m.group(1)), q.get("host") or ""))
            except NetError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/integrations/cw/companies":   # PSA companies next to the TikManager clients they are linked to
            self.require(tech=True, admin=True)
            try:
                companies = integ.cw_companies(refresh=q.get("refresh") == "1")
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
            orgs = db.q("SELECT id, name, cw_id FROM orgs ORDER BY name")
            by_cw = {o["cw_id"]: o for o in orgs if o["cw_id"]}
            by_name = {norm(o["name"]): o for o in orgs if not o["cw_id"]}
            for c in companies:
                o = by_cw.get(c["id"])
                c["org"] = {"id": o["id"], "name": o["name"]} if o else None
                s_ = by_name.get(norm(c["name"])) if not o else None
                c["suggest"] = {"id": s_["id"], "name": s_["name"]} if s_ else None
            return self.json({"companies": companies, "orgs": orgs})
        if path == "/api/integrations/cw/find":   # why isn't a company in the list? (deleted / not visible to the API member)
            self.require(tech=True, admin=True)
            try:
                return self.json({"results": integ.cw_find(str(q.get("q") or ""))})
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
        if path == "/api/integrations/itg/orgs":   # TikManager clients with their IT Glue organization (or a name-match suggestion)
            self.require(tech=True, admin=True)
            try:
                lk = integ.itg_lookups(refresh=q.get("refresh") == "1")
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
            by_name = {norm(o["name"]): o for o in lk["orgs"]}
            orgs = db.q("""SELECT o.id, o.name, o.itg_id, COUNT(d.id) AS routers, SUM(CASE WHEN d.itg_config_id IS NOT NULL THEN 1 ELSE 0 END) AS synced,
                           SUM(CASE WHEN d.itg_error IS NOT NULL THEN 1 ELSE 0 END) AS errors
                           FROM orgs o LEFT JOIN devices d ON d.org_id = o.id AND d.state='adopted' GROUP BY o.id ORDER BY o.name""")
            for o in orgs:
                m = by_name.get(norm(o["name"])) if not o["itg_id"] else None
                o["suggest"] = m["id"] if m else None
            errors = db.q("SELECT d.name, d.itg_error FROM devices d WHERE d.itg_error IS NOT NULL LIMIT 20")
            return self.json({**lk, "clients": orgs, "errors": errors})
        if m := re.fullmatch(r"/api/devices/(\d+)/ra", path):   # remote access: settings, people, live handshakes
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            remote.prune()
            return self.json(remote.info(d["id"], live=q.get("live") == "1"))
        if m := re.fullmatch(r"/api/devices/(\d+)/ra/sessions(\.csv)?", path):   # remote access connection log
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            rows = remote.sessions(d["id"], limit=5000 if m.group(2) else 300)
            if not m.group(2):
                return self.json(rows)
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Person", "Tunnel IP", "From (public IP)", "Connected", "Disconnected", "Minutes", "Downloaded bytes", "Uploaded bytes"])
            fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else ""
            for r in rows:
                w.writerow([r["user_name"], r["tunnel_ip"], r["public_ip"], fmt(r["started_at"]), fmt(r["ended_at"]) or "still connected",
                            round(r["duration"] / 60), r["down"], r["up"]])
            db.audit(s["email"], "remote access log exported", d["name"], self.client_ip(), org_id=d["org_id"])
            fname = re.sub(r"[^A-Za-z0-9._-]+", "-", d["name"]) + f"-remote-access-{time.strftime('%Y%m%d')}.csv"
            return self.send(200, buf.getvalue().encode(), "text/csv; charset=utf-8", headers=[("Content-Disposition", f'attachment; filename="{fname}"')])
        if m := re.fullmatch(r"/api/devices/(\d+)/ra/users/(\d+)/config", path):   # one person's WireGuard config - once
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            try:
                name, conf = remote.download(d["id"], int(m.group(2)), q.get("t") or "", s["email"])
            except RaError as e:
                return self.send(410, str(e).encode(), "text/plain; charset=utf-8")
            fname = re.sub(r"-{2,}", "-", re.sub(r"[^A-Za-z0-9._-]+", "-", f"{d['name']}-{name}")).strip("-")[:60] or "remote-access"
            if q.get("format") == "ps1":   # for an RMM: installs WireGuard and the tunnel as a service (the same one download)
                return self.send(200, remote.rmm_script(name, conf).encode(), "text/plain; charset=utf-8",
                                 headers=[("Content-Disposition", f'attachment; filename="{fname}-install.ps1"'), ("Cache-Control", "no-store")])
            return self.send(200, conf.encode(), "text/plain; charset=utf-8",
                             headers=[("Content-Disposition", f'attachment; filename="{fname}.conf"'), ("Cache-Control", "no-store")])
        if path == "/api/health-dash":   # Performance & Security dashboard: every router's findings (healthdash.py)
            s = self.require(tech=True)
            where, args = self.org_scope(s, column="d.org_id")
            rows = db.q(f"""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND {where} ORDER BY o.name, d.name""", args)
            t_now = time.time()
            ids = [r["id"] for r in rows]   # per router through metrics_dev (device_id, ts) - not a scan of the week's metrics
            metrics = {r["device_id"]: {"lat": r["lat"], "loss": r["loss"], "cpu": r["cpu"], "mem": r["mem"]} for r in db.q(
                f"""SELECT device_id, AVG(latency) AS lat, AVG(loss) AS loss, AVG(cpu) AS cpu, AVG(mem_pct) AS mem FROM metrics
                    WHERE device_id IN ({",".join("?" * len(ids))}) AND ts > ? GROUP BY device_id""", (*ids, t_now - 3600))} if ids else {}
            flaps = {r["device_id"]: r["n"] for r in db.q(
                f"""SELECT device_id, COUNT(*) AS n FROM events WHERE device_id IN ({",".join("?" * len(ids))}) AND ts > ? AND kind='link down'
                    GROUP BY device_id""", (*ids, t_now - 86400))} if ids else {}
            found = healthdash.build(rows, metrics, flaps, t_now)
            ids = {r["id"]: r for r in rows}   # remote-access people: ending soon, or past their expiry (router offline)
            for u in db.q("SELECT name, device_id, expires_at FROM ra_users WHERE expires_at IS NOT NULL AND expires_at < ?", (t_now + 3 * 86400,)):
                r = ids.get(u["device_id"])
                if not r:
                    continue
                past = u["expires_at"] < t_now
                found.append({"device_id": r["id"], "router": r["name"], "org": r.get("org") or "", "severity": "high" if past else "low",
                              "category": "Hygiene", "title": "Remote access past its expiry" if past else "Remote access ending soon",
                              "detail": f"{u['name']}: " + ("still on the router (it was offline) - revoked as soon as it's back" if past
                                                            else f"access ends {time.strftime('%Y-%m-%d', time.localtime(u['expires_at']))}"),
                              "fix": "Router page > Remote access: extend the date if they still need it." if not past else "Bring the router online, or revoke by hand."})
            found.sort(key=lambda f: (healthdash.SEV_ORDER[f["severity"]], healthdash.CATEGORIES.index(f["category"]), f["org"], f["router"]))
            exc = exceptions_map({r["id"] for r in rows})
            for f in found:
                e = exc.get(f["device_id"], {}).get(f"hd:{f['title']}")
                f["accepted"] = {"id": e["id"], "reason": e["reason"], "by": e["created_by"], "at": e["created_at"]} if e else None
            open_found = [f for f in found if not f["accepted"]]
            unread = sum(1 for r in rows if r["online"] and not r.get("vpn_inv"))
            return self.json({"findings": found, "routers": len(rows), "online": sum(1 for r in rows if r["online"]),
                              "clean": len({r["id"] for r in rows} - {f["device_id"] for f in open_found}), "unread": unread,
                              "categories": healthdash.CATEGORIES, "checked_at": t_now,
                              "fixes": {k: {"label": v[0], "effect": v[3]} for k, v in healthdash.FIXES.items()},
                              # this person's newest fix job (running, or finished in the last 10 minutes) - the page shows its progress
                              "fix_job": next((j["id"] for j in sorted(FIX_JOBS.values(), key=lambda j: -j["started"]) if j["user"] == s["email"]
                                               and not j.get("dismissed") and (not j["finished"] or t_now - j["finished"] < 600)), None)})
        if m := re.fullmatch(r"/api/health-dash/fix/([\w-]+)", path):   # one fix job's per-router progress
            s = self.require(tech=True)
            j = FIX_JOBS.get(m.group(1))
            if not j or j["user"] != s["email"]:
                raise HttpError(404, "That fix job has finished and was cleared.")
            return self.json({"id": j["id"], "label": j["label"], "started": j["started"], "finished": j["finished"], "items": j["items"], "now": time.time()})
        if path == "/api/whats-new":   # the tour of what's new since the last full release (whatsnew.py); ?release= a past one
            s = self.require()
            if q.get("release"):
                t = whatsnew.tour(str(q["release"])[:20], s["kind"])
                if not t:
                    raise HttpError(404, "There's no tour for that release.")
                return self.json(t)
            return self.json(whatsnew.for_person(s["kind"], user_prefs(s["user_id"]).get("whatsnew")))
        if path == "/api/admin/downloads":   # Version & updates > Downloads from GitHub (installs + updates per version)
            self.require(tech=True, perm="settings")
            try:
                return self.json({"repo": updates.repo, "versions": updates.downloads()})
            except Exception as e:  # noqa: BLE001 - offline / rate-limited
                raise HttpError(502, f"Couldn't read the releases from GitHub: {e}"[:200]) from None
        if path == "/api/whats-new/history":   # Version & updates > What's new in past releases
            self.require(tech=True)
            return self.json(whatsnew.history())
        if path in ("/api/compliance", "/api/compliance/report"):   # framework scorecard; ?fw=cis8|nist171|pci4|hipaa &org=<id>
            s = self.require(tech=True)
            fw = q.get("fw") if q.get("fw") in compliance.FRAMEWORKS else "cis8"
            where, args = self.org_scope(s, column="d.org_id")
            lw, la = self.org_scope(s, "all", column="d.org_id")   # the page's own customer dropdown always lists everyone
            orgs = db.q(f"""SELECT DISTINCT o.id, o.name FROM orgs o JOIN devices d ON d.org_id = o.id WHERE d.state='adopted' AND {lw} ORDER BY o.name""", la)
            org = next((o for o in orgs if str(o["id"]) == str(q.get("org") or "")), None)
            rows = db.q(f"""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND {where} {"AND d.org_id=?" if org else ""} ORDER BY o.name, d.name""", args + ([org["id"]] if org else []))
            results = compliance.evaluate(rows, exceptions_map({r["id"] for r in rows}))
            card = compliance.scorecard(fw, rows, results)
            if path == "/api/compliance":
                return self.json({**card, "frameworks": {k: v["name"] for k, v in compliance.FRAMEWORKS.items()}, "orgs": orgs,
                                  "org": org["id"] if org else None, "labels": compliance.LABEL,
                                  "check_info": {k: {"title": v[0], "fix": v[2], "fix_id": v[3]} for k, v in compliance.CHECKS.items()},
                                  "routers": [{"id": r["id"], "name": r["name"], "org": r["org"] or "", "online": r["online"]} for r in rows]})
            client = org["name"] if org else (brand.get().get("company") or "All clients") + " - all clients"
            db.audit(s["email"], "compliance report", f"{compliance.FRAMEWORKS[fw]['short']}: {client}", self.client_ip(), org_id=org["id"] if org else None)
            fname = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{client}-{compliance.FRAMEWORKS[fw]['short']}-{time.strftime('%Y-%m-%d')}").strip("-")
            if q.get("format") == "csv":
                return self.send(200, compliance.report_csv(fw, card, rows).encode(), "text/csv; charset=utf-8",
                                 headers=[("Content-Disposition", f'attachment; filename="{fname}.csv"')])
            return self.send(200, compliance.report_html(fw, card, rows, results, client, brand.public(), html.escape).encode(), "text/html; charset=utf-8")
        if path == "/api/exceptions":   # accepted findings (a router's, or everything this person can see)
            s = self.require(tech=True)
            where, args = self.org_scope(s, column="d.org_id")
            return self.json(db.q(f"""SELECT e.*, d.name AS router, o.name AS org FROM exceptions e JOIN devices d ON d.id = e.device_id
                                     LEFT JOIN orgs o ON o.id = d.org_id WHERE {where} ORDER BY e.created_at DESC""", args))
        if m := re.fullmatch(r"/api/devices/(\d+)/logging", path):   # Logs tab: forwarded-topic picker
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            cur = None
            if d["online"]:
                try:
                    cur = poller.client(d).log_forwarding()
                except RouterError:
                    cur = None
            over, err = None, None
            if d["online"] and q.get("full"):
                try:
                    over = poller.client(d).logging_overview()
                except RouterError as e:
                    err = str(e)[:200]
            dests = []
            for r in db.q("SELECT f.*, o.name AS org FROM log_forwards f JOIN orgs o ON o.id = f.org_id WHERE f.org_id=? ORDER BY f.name", (d["org_id"],)):
                st = json.loads(r["state"] or "{}").get(str(d["id"]))
                on = r["status"] != "disabled" and (r["all_routers"] or d["id"] in json.loads(r["device_ids"] or "[]"))
                dests.append({"id": r["id"], "name": r["name"], "product": logforward.PRODUCTS.get(r["product"], ("?",))[0], "host": r["host"], "port": r["port"],
                              "status": r["status"], "all_routers": bool(r["all_routers"]), "included": bool(on), "state": st,
                              "action": logforward.action_name(r["id"])})
            return self.json({"topics": cur, "online": bool(d["online"]), "overview": over, "overview_error": err, "destinations": dests,
                              "default": adoption.log_topics(settings), "choices": ["info", "warning", "error", "critical"]})
        if m := re.fullmatch(r"/api/devices/(\d+)/flows(\.csv)?", path):   # router page > Flows (pilot)
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            f = {k: str(q.get(k) or "")[:80] for k in ("hours", "q", "local", "remote", "port", "proto", "dir", "country", "org", "view")}
            if m.group(2):
                f["limit"] = 20000
            x = flowlog.query(d, f)
            x.update(min_mem=FLOWS_MIN_MEM, mem_total=d.get("mem_total"), geo=bool(geo.meta()))
            if not m.group(2):
                return self.json(x)
            out = io.StringIO()
            w = csv.writer(out)
            cell = lambda v: ("'" + str(v)) if str(v or "")[:1] in ("=", "+", "-", "@", "\t", "\r") else str(v if v is not None else "")
            blocked = f["view"] == "blocked"
            w.writerow(["local", "local name", "remote", "country", "organisation", "service", "port", "protocol", "direction"]
                       + (["samples"] if blocked else ["download bytes", "upload bytes", "packets", "last seen"]))
            for r in x["rows"]:
                w.writerow([cell(r["local"]), cell(r["local_name"]), cell(r["remote"]), cell(r["country"]), cell(r["org"]), cell(r["service"]), r["port"],
                            cell(r["proto_name"]), r["dir"]] + ([r["hits"]] if blocked else [r["down"], r["up"], r["packets"],
                            time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last"]))]))
            db.audit(s["email"], "flows exported", d["name"], self.client_ip(), detail=f"{len(x['rows'])} rows")
            return self.send(200, out.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
                             headers=[("Content-Disposition", f'attachment; filename="flows-{d["id"]}-{time.strftime("%Y%m%d-%H%M")}.csv"')])
        if m := re.fullmatch(r"/api/devices/(\d+)/routing", path):   # router page > Routing: BGP (monitored) + OSPF, RIP, routes (live)
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            bgp = json.loads(d.get("bgp_state") or "null")
            out = {"online": d["online"], "bgp_state": bgp, "bgp_at": d.get("bgp_at"), "read_at": time.time(),
                   "ospf_state": json.loads(d.get("ospf_state") or "null"), "ospf_at": d.get("ospf_at")}
            if d["online"]:
                prefixes = sum(int(p.get("prefixes") or 0) for p in (bgp or {}).values() if str(p.get("prefixes") or "").isdigit())
                try:
                    out.update(poller.client(d).routing(prefixes))
                except RouterError as e:
                    out["error"] = str(e)
            return self.json(out)
        if m := re.fullmatch(r"/api/devices/(\d+)/snmp", path):   # router page > SNMP: service state + communities (read live)
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            out = {"online": d["online"], "read_at": time.time()}
            if d["online"]:
                try:
                    out.update(poller.client(d).snmp())
                except RouterError as e:
                    out["error"] = str(e)
            return self.json(out)
        if m := re.fullmatch(r"/api/devices/(\d+)/vpns", path):   # router page > VPNs: every VPN found on this router
            s = self.require_vpn()
            d = self.device_for(s, m.group(1))
            where, args = self.org_scope(s, column="d.org_id")
            # the other routers only for linking remote ends (names and addresses - not their whole inventories)
            routers = db.q(f"""SELECT d.id, o.name AS org, d.name, d.wan_ip, d.public_ip
                              FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where}""", args)
            me_row = d
            ra = db.one("SELECT state FROM ra_servers WHERE device_id=?", (d["id"],)) if s["kind"] == "tech" else None
            return self.json({"online": d["online"], "collected_at": d.get("vpn_inv_at"),
                              "tunnels": vpninv.for_device(me_row, routers) if me_row else None,
                              "remote_access": {"people": db.one("SELECT COUNT(*) AS n FROM ra_users WHERE device_id=?", (d["id"],))["n"],
                                                "connected": db.one("SELECT COUNT(*) AS n FROM ra_sessions WHERE device_id=? AND ended_at IS NULL", (d["id"],))["n"]}
                              if ra else None})
        if path == "/api/vpn-inventory":   # VPNs found on the routers (configured outside TikManager); a client admin: their own
            s = self.require_vpn()
            where, args = self.org_scope(s, column="d.org_id")
            # remote ends are matched only against routers this person may see, so a client never learns other clients' routers
            routers = db.q(f"""SELECT d.id, d.org_id, o.name AS org, d.name, d.online, d.wan_ip, d.public_ip, d.vpn_inv, d.vpn_inv_at
                              FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where} ORDER BY o.name, d.name""", args)
            out = []
            for r in routers:
                t = vpninv.for_device(r, routers)
                out.append({"id": r["id"], "org_id": r["org_id"], "org": r["org"], "name": r["name"], "online": r["online"],
                            "collected_at": r["vpn_inv_at"], "tunnels": t})
            return self.json(out)
        if (path in ("/api/vpns", "/api/vpn-candidates") or re.fullmatch(r"/api/vpns/\d+", path)) and not settings.managed_vpn:
            raise HttpError(404, MANAGED_VPN_OFF)
        if path == "/api/vpns":   # every site-to-site VPN with its sites' live state (a client admin: their own)
            s = self.require_vpn()
            where, args = self.org_scope(s, column="v.org_id")
            out = db.q(f"""SELECT v.*, o.name AS org, d.name AS hub FROM vpns v JOIN orgs o ON o.id = v.org_id
                          LEFT JOIN devices d ON d.id = v.hub_device_id WHERE {where} ORDER BY o.name, v.name""", args)
            for v in out:
                v["sites"] = self.vpn_sites(v)
            return self.json(out)
        if m := re.fullmatch(r"/api/vpns/(\d+)", path):
            s = self.require_vpn()
            v = self.vpn_for(s, m.group(1))
            v["sites"] = self.vpn_sites(v)
            v["busy"] = v["id"] in vpns.busy
            return self.json({"vpn": v, "candidates": self.vpn_candidates(v["org_id"], v["id"])})
        if path == "/api/vpn-candidates":   # a client's routers with their subnets, for a new VPN
            s = self.require_vpn()
            org_id = (self.active_org(s) or (s.get("org_ids") or [s["org_id"]])[0]) if s["kind"] == "client" else int(q.get("org_id") or 0)
            return self.json({"candidates": self.vpn_candidates(org_id, None)})
        # --- Diagnostics (technicians) ---
        if path == "/api/diag/candidates":   # routers to run a test against
            self.require(tech=True)
            return self.json({"routers": db.q("""SELECT d.id, d.name, o.name AS org, d.online, d.model, d.wan_ip FROM devices d
                                                 LEFT JOIN orgs o ON o.id=d.org_id WHERE d.state='adopted' ORDER BY o.name, d.name""")})
        if path == "/api/diag/interfaces":   # live interfaces for the Traffic Watch picker (the WAN is flagged)
            s = self.require(tech=True)
            d = self.device_for(s, int(q.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline - can't read its interfaces right now.")
            try:
                ifaces = poller.client(d).status().get("interfaces") or []
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}")
            return self.json({"interfaces": [{"name": i["name"], "type": i.get("type"), "running": i.get("running"), "wan": bool(i.get("default_route"))}
                                             for i in ifaces if not i.get("disabled")]})
        if path == "/api/diag/trace-options":   # Traceroute form: the router's ways out, and addresses traced from it before
            s = self.require(tech=True)
            d = self.device_for(s, int(q.get("device_id") or 0))
            return self.json(tracer.options(d, poller.client(d) if d["online"] else None))
        if path == "/api/diag/dns-always":   # DNS Checker: the servers every check also tests
            s = self.require(tech=True)
            return self.json({"servers": dnscheck.always(), "can_edit": self.can(s, "settings"),
                              "popular": [dict(zip(("name", "ip", "second", "note", "cc"), p)) for p in POPULAR]})
        if path == "/api/diag/runs":   # recent runs across all routers
            self.require(tech=True)
            rows = db.q("""SELECT r.*, d.name AS device, o.name AS org FROM diag_runs r LEFT JOIN devices d ON d.id=r.device_id
                           LEFT JOIN orgs o ON o.id=r.org_id ORDER BY r.created_at DESC LIMIT 100""")
            return self.json([self.diag_row(r) for r in rows])
        if m := re.fullmatch(r"/api/diag/runs/(\d+)", path):
            self.require(tech=True)
            r = db.one("""SELECT r.*, d.name AS device, o.name AS org FROM diag_runs r LEFT JOIN devices d ON d.id=r.device_id
                          LEFT JOIN orgs o ON o.id=r.org_id WHERE r.id=?""", (m.group(1),))
            if not r:
                raise HttpError(404, "Test not found.")
            return self.json(self.diag_row(r))
        if m := re.fullmatch(r"/api/diag/runs/(\d+)/csv", path):
            self.require(tech=True)
            r = db.one("SELECT * FROM diag_runs WHERE id=?", (m.group(1),))
            if not r or not r["result"]:
                raise HttpError(404, "No finished report to export.")
            return self.diag_csv(diag.row(r))
        if path == "/api/diag/bundle":   # scrubbed support bundle - safe to send in (no IPs, serials or keys; names hashed)
            s = self.require(tech=True)
            did = int(q.get("device") or 0)
            if did:
                self.device_for(s, did)   # access check (raises if they can't see it)
            bundle = diagbundle.build(db, device_id=did or None, version=__version__)
            headers = (("Content-Disposition", f'attachment; filename="tikmanager-diagnostics-{time.strftime("%Y%m%d")}.json"'),) if q.get("download") else ()
            return self.json(bundle, headers=headers)
        if m := re.fullmatch(r"/api/devices/(\d+)/uptime", path):   # uptime history bar (TikManager reachability, or the router's latency target)
            s = self.require()
            d = self.device_for(s, m.group(1))
            return self.json(self.uptime_report(d, q.get("range") or "1M", q.get("source") or "tikmanager"))
        # --- ConnectWise billing reconciliation (technicians) ---
        if path == "/api/billing/types":   # configuration types + the one chosen as "a managed MikroTik"
            self.require(tech=True)
            cw = integ.config("cw")
            try:
                types = integ.cw_config_types() if integ.configured("cw") else []
            except IntegrationError as e:
                raise HttpError(502, self._cw_perm_hint(str(e), "System > Table Setup: Inquire (to read the Configuration Types)"))
            return self.json({"configured": integ.configured("cw"), "type_id": cw.get("mikrotik_type_id") or "",
                              "type_name": cw.get("mikrotik_type_name") or "", "types": types})
        if path == "/api/billing/orgs":   # clients linked to a ConnectWise company, with their managed-router counts
            self.require(tech=True)
            rows = db.q("""SELECT o.id, o.name, o.cw_id, COUNT(d.id) AS routers FROM orgs o
                           LEFT JOIN devices d ON d.org_id=o.id AND d.state='adopted'
                           WHERE o.cw_id IS NOT NULL AND o.active=1 GROUP BY o.id, o.name, o.cw_id ORDER BY o.name""")
            return self.json({"configured": integ.configured("cw"), "orgs": [dict(r) for r in rows]})
        if path == "/api/billing/all":   # reconcile every linked client at once (the page's default view)
            self.require(tech=True)
            if not integ.configured("cw"):
                raise HttpError(400, "ConnectWise PSA isn't set up yet (Admin > Integrations).")
            try:
                if q.get("refresh"):
                    integ._cache.pop("billing_all", None)
                return self.json(integ._cached("billing_all", self.billing_all, 600))
            except IntegrationError as e:
                raise HttpError(502, self._cw_perm_hint(str(e), "Companies > Configurations: Inquire and Finance > Agreements: Inquire "
                                                               "(and System > Table Setup: Inquire to read the Configuration Type)"))
        if path == "/api/billing":   # reconcile one client
            self.require(tech=True)
            if not integ.configured("cw"):
                raise HttpError(400, "ConnectWise PSA isn't set up yet (Admin > Integrations).")
            org = db.one("SELECT * FROM orgs WHERE id=? AND cw_id IS NOT NULL", (int(q.get("org_id") or 0),))
            if not org:
                raise HttpError(404, "That client isn't linked to a ConnectWise company.")
            try:
                return self.json(self.billing_report(org))
            except IntegrationError as e:
                raise HttpError(502, self._cw_perm_hint(str(e), "Companies > Configurations: Inquire and Finance > Agreements: Inquire "
                                                               "(and System > Table Setup: Inquire to read the Configuration Type)"))
        # --- Wizards > WireGuard Builder (technicians) ---
        if path == "/api/wg-builds":   # every build with its live-ish status
            self.require(tech=True)
            rows = db.q("""SELECT b.*, o.name AS org, h.name AS hub, c.name AS client, c.org_id AS client_org_id, co.name AS client_org
                           FROM wg_builds b JOIN orgs o ON o.id = b.org_id LEFT JOIN devices h ON h.id = b.hub_device_id
                           LEFT JOIN devices c ON c.id = b.client_device_id LEFT JOIN orgs co ON co.id = c.org_id ORDER BY o.name, b.name""")
            return self.json([self.wgb_row(b) for b in rows])
        if m := re.fullmatch(r"/api/wg-builds/(\d+)", path):
            self.require(tech=True)
            b = db.one("""SELECT b.*, o.name AS org, h.name AS hub, c.name AS client, c.org_id AS client_org_id, co.name AS client_org
                          FROM wg_builds b JOIN orgs o ON o.id = b.org_id LEFT JOIN devices h ON h.id = b.hub_device_id
                          LEFT JOIN devices c ON c.id = b.client_device_id LEFT JOIN orgs co ON co.id = c.org_id WHERE b.id=?""", (m.group(1),))
            if not b:
                raise HttpError(404, "Build not found.")
            return self.json({"build": self.wgb_row(b), "candidates": self.vpn_candidates(b["org_id"], None)})
        if path == "/api/wg-build-candidates":   # a client's routers with their subnets, for a new build
            self.require(tech=True)
            return self.json({"candidates": self.vpn_candidates(int(q.get("org_id") or 0), None)})
        if m := re.fullmatch(r"/api/devices/(\d+)/wg-interfaces", path):   # the hub's existing WireGuard interfaces (live)
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline - can't read its WireGuard interfaces right now.")
            try:
                return self.json({"interfaces": poller.client(d).wg_list()})
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}")
        if m := re.fullmatch(r"/api/devices/(\d+)/bgp", path):   # the router's existing BGP AS, to prefill the wizard
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                return self.json({"as": None})
            try:
                return self.json({"as": poller.client(d).bgp_existing_as()})
            except RouterError:
                return self.json({"as": None})
        if m := re.fullmatch(r"/api/devices/(\d+)/wg-adoptable", path):   # existing (non-wizard) WireGuard interfaces to import
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline - can't read its WireGuard tunnels right now.")
            try:
                return self.json({"interfaces": poller.client(d).wg_adoptable()})
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}")
        if path == "/api/wg-adopt-preview":   # reconstruct a build from the two chosen ends, for the import review (no changes made)
            self.require(tech=True)
            try:
                return self.json({"preview": wgbuilds.adopt_preview(
                    {"hub_device_id": int(q.get("hub_device_id") or 0), "hub_iface": q.get("hub_iface") or "",
                     "client_device_id": int(q.get("client_device_id") or 0), "client_iface": q.get("client_iface") or ""})})
            except (WgError, RouterError) as e:
                raise HttpError(400, str(e))
        # --- Router Wizard > IPsec Tunnel (technicians) ---
        if path == "/api/ipsec-builds":
            self.require(tech=True)
            rows = db.q("""SELECT b.*, o.name AS org, d.name AS device FROM ipsec_builds b JOIN orgs o ON o.id = b.org_id
                           LEFT JOIN devices d ON d.id = b.device_id ORDER BY o.name, b.name""")
            return self.json([self.ipsec_row(b) for b in rows])
        if m := re.fullmatch(r"/api/ipsec-builds/(\d+)", path):
            self.require(tech=True)
            b = db.one("""SELECT b.*, o.name AS org, d.name AS device, d.wan_ip AS device_wan FROM ipsec_builds b JOIN orgs o ON o.id = b.org_id
                          LEFT JOIN devices d ON d.id = b.device_id WHERE b.id=?""", (m.group(1),))
            if not b:
                raise HttpError(404, "Tunnel not found.")
            return self.json({"build": self.ipsec_row(b), "candidates": self.vpn_candidates(b["org_id"], None)})
        if path == "/api/ipsec-candidates":
            self.require(tech=True)
            return self.json({"candidates": self.vpn_candidates(int(q.get("org_id") or 0), None)})
        if path == "/api/mpls-builds":
            self.require(tech=True)
            rows = db.q("""SELECT b.*, o.name AS org, a.name AS a_device, bd.name AS b_device FROM mpls_builds b JOIN orgs o ON o.id = b.org_id
                           LEFT JOIN devices a ON a.id = b.a_device_id LEFT JOIN devices bd ON bd.id = b.b_device_id ORDER BY o.name, b.name""")
            return self.json([self.mpls_row(b) for b in rows])
        if m := re.fullmatch(r"/api/mpls-builds/(\d+)", path):
            self.require(tech=True)
            b = db.one("""SELECT b.*, o.name AS org, a.name AS a_device, bd.name AS b_device FROM mpls_builds b JOIN orgs o ON o.id = b.org_id
                          LEFT JOIN devices a ON a.id = b.a_device_id LEFT JOIN devices bd ON bd.id = b.b_device_id WHERE b.id=?""", (m.group(1),))
            if not b:
                raise HttpError(404, "Circuit not found.")
            return self.json({"build": self.mpls_row(b), "candidates": self.vpn_candidates(b["org_id"], None), "cores": self.mpls_cores_for(b["org_id"])})
        if path == "/api/mpls-candidates":
            self.require(tech=True)
            oid = int(q.get("org_id") or 0)
            return self.json({"candidates": self.vpn_candidates(oid, None), "cores": self.mpls_cores_for(oid)})
        if path == "/api/mpls-cores":
            self.require(tech=True)
            rows = db.q("SELECT c.*, o.name AS org FROM mpls_cores c JOIN orgs o ON o.id = c.org_id ORDER BY o.name, c.name")
            return self.json([self.mplscore_row(c) for c in rows])
        if m := re.fullmatch(r"/api/mpls-cores/(\d+)", path):
            self.require(tech=True)
            c = db.one("SELECT c.*, o.name AS org FROM mpls_cores c JOIN orgs o ON o.id = c.org_id WHERE c.id=?", (m.group(1),))
            if not c:
                raise HttpError(404, "Core not found.")
            return self.json({"core": self.mplscore_row(c), "candidates": self.vpn_candidates(c["org_id"], None)})
        # --- Router Wizard > BGP / OSPF / Route Filter (experimental, technicians) ---
        if path == "/api/routing-builds":
            self.require(tech=True)
            rows = db.q("SELECT b.*, o.name AS org FROM routing_builds b JOIN orgs o ON o.id = b.org_id WHERE b.kind=? ORDER BY o.name, b.name", (str(q.get("kind") or ""),))
            return self.json([self.routing_row(b) for b in rows])
        if m := re.fullmatch(r"/api/routing-builds/(\d+)", path):
            self.require(tech=True)
            b = db.one("SELECT b.*, o.name AS org FROM routing_builds b JOIN orgs o ON o.id = b.org_id WHERE b.id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Setup not found.")
            return self.json({"build": self.routing_row(b), "candidates": self.vpn_candidates(b["org_id"], None)})
        if path == "/api/routing-candidates":
            self.require(tech=True)
            return self.json({"candidates": self.vpn_candidates(int(q.get("org_id") or 0), None)})
        if m := re.fullmatch(r"/api/devices/(\d+)/routing-facts", path):   # live: interfaces, addresses, BGP connections, OSPF instances - for the forms
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            try:
                return self.json({**routingbuild.facts(poller.client(d)), "wan_ip": d["wan_ip"], "networks": json.loads(d["networks"] or "[]")})
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}") from None
        if path == "/api/guest-networks":   # Router Wizard > Guest network (technicians)
            self.require(tech=True)
            return self.json({"items": [guestnets.public(r) for r in db.q("SELECT * FROM guest_networks ORDER BY id")],
                              "sessions": guestnet.SESSIONS, "defaults": guestnet.DEFAULT_SPLASH})
        if path == "/api/splash-library":   # designs for the guest network splash page: built in + the community library
            self.require(tech=True)
            out = {"builtin": splashlib.BUILTIN, "community": [], "can_share": integ.configured("github")}
            try:
                lst = splashes.listing(refresh=q.get("refresh") == "1")
                out.update(community=lst["items"], repo=lst["repo"], url=lst["url"])
            except LibraryError as e:
                out["error"] = str(e)
            return self.json(out)
        if path == "/api/guest-networks/usage":   # dashboard: guests on now, peak and traffic per guest network (clients: their own)
            s = self.require()
            where, args = self.org_scope(s, column="g.org_id")
            rows = db.q(f"SELECT g.id, g.name, g.ssid, g.org_id, g.portal, g.gateway, o.name AS org FROM guest_networks g JOIN orgs o ON o.id=g.org_id "
                        f"WHERE g.status='active' AND {where} ORDER BY o.name, g.name", args)
            use = guestnets.usage([r["id"] for r in rows])
            return self.json({"items": [{**r, **use[r["id"]], "routers_now": None} for r in rows]})
        if m := re.fullmatch(r"/api/guest-networks/(\d+)/usage", path):   # the network's page: the same, with guests per router
            s = self.require(tech=True)
            row = db.one("SELECT id FROM guest_networks WHERE id=?", (int(m.group(1)),))
            if not row:
                raise HttpError(404, "Not found.")
            u = guestnets.usage([row["id"]])[row["id"]]
            u["routers_now"] = {str(k): v for k, v in u["routers_now"].items()}
            return self.json(u)
        if path == "/api/guest-networks/unifi-sites":   # a client's UniFi sites that can broadcast its guest SSID
            self.require(tech=True)
            org = int(q.get("org_id") or 0)
            return self.json({"sites": [{"id": x["id"], "name": x["name"], "console": x["console"], "has_gateway": x["has_gateway"], "devices": x["devices"]}
                                        for x in unifi.sites("s.org_id=? AND a.kind='unifi'", (org,))]})
        if m := re.fullmatch(r"/api/guest-networks/preview/([A-Za-z0-9_-]{20,})", path):   # the designer's preview frame
            self.require(tech=True)
            hit = GUEST_PREVIEWS.get(m.group(1))
            if not hit or hit[0] < time.time():
                raise HttpError(404, "This preview has expired.")
            return self.send(200, hit[1].encode(), "text/html; charset=utf-8", headers=(("Cache-Control", "no-store"),), replace={
                "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
                "X-Frame-Options": "SAMEORIGIN"})
        if path == "/api/front-desk":   # networks with a splash page this user may let devices through
            s = self.require()
            self._front_desk_ok(s)
            where, args = self.org_scope(s, column="g.org_id")
            rows = db.q(f"SELECT g.* FROM guest_networks g WHERE g.portal='click' AND g.status='active' AND {where} ORDER BY g.name", args)
            return self.json({"items": [guestnets.public(r, full=False) for r in rows], "hours": guestnet.PASS_HOURS})
        if m := re.fullmatch(r"/api/guest-networks/(\d+)/sign", path):   # printable sign: Wi-Fi name, password, QR code
            s = self.require()
            row = self._front_desk_net(s, int(m.group(1)), write=True)   # it shows the password: Front desk staff, or technicians who manage configurations
            try:
                page = guestnets.sign(row, q.get("layout") or "page", q.get("password") != "0")
            except GuestError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "guest Wi-Fi sign opened", row["ssid"], self.client_ip(), detail=row["name"], org_id=row["org_id"])
            return self.send(200, page.encode(), "text/html; charset=utf-8", headers=(("Cache-Control", "no-store"),))
        if m := re.fullmatch(r"/api/front-desk/(\d+)/(\d+)/hosts", path):
            s = self.require()
            row = self._front_desk_net(s, int(m.group(1)))
            try:
                hosts = guestnets.hosts(row, int(m.group(2)))
            except GuestError as e:
                raise HttpError(400, str(e)) from None
            except RouterError as e:
                raise HttpError(502, f"Couldn't read the router: {e}") from None
            return self.json({"hosts": hosts, "passes": [dict(p) for p in guestnets.passes(row["id"], int(m.group(2)))]})
        if path == "/api/scan-access":   # Router Wizard > Scanner access (technicians)
            self.require(tech=True)
            return self.json({"items": [scanacc.public(r) for r in db.q("SELECT * FROM scan_access ORDER BY id")],
                              "products": {k: {"name": v[0], "hint": v[1]} for k, v in scanaccess.PRODUCTS.items()}})
        if path == "/api/log-forwards":
            self.require(tech=True)
            rows = db.q("SELECT f.*, o.name AS org FROM log_forwards f JOIN orgs o ON o.id = f.org_id ORDER BY o.name, f.name")
            return self.json({"forwards": [self.logfwd_row(r) for r in rows],
                              "products": {k: {"name": v[0], "hint": v[1], "docs": v[2]} for k, v in logforward.PRODUCTS.items()},
                              "formats": logforward.FORMATS, "groups": {k: v[0] for k, v in logforward.GROUPS.items()},
                              "default_groups": logforward.DEFAULT_GROUPS, "default_ident": logforward.DEFAULT_IDENT})
        if m := re.fullmatch(r"/api/log-forwards/(\d+)", path):
            self.require(tech=True)
            r = db.one("SELECT f.*, o.name AS org FROM log_forwards f JOIN orgs o ON o.id = f.org_id WHERE f.id=?", (m.group(1),))
            if not r:
                raise HttpError(404, "Destination not found.")
            return self.json(self.logfwd_row(r))
        if path == "/api/dualwan-builds":
            self.require(tech=True)
            rows = db.q("""SELECT b.*, o.name AS org, d.name AS device FROM dualwan_builds b JOIN orgs o ON o.id = b.org_id
                           LEFT JOIN devices d ON d.id = b.device_id ORDER BY o.name, b.name""")
            return self.json([self.dualwan_row(b) for b in rows])
        if m := re.fullmatch(r"/api/dualwan-builds/(\d+)", path):
            self.require(tech=True)
            b = db.one("""SELECT b.*, o.name AS org, d.name AS device FROM dualwan_builds b JOIN orgs o ON o.id = b.org_id
                          LEFT JOIN devices d ON d.id = b.device_id WHERE b.id=?""", (m.group(1),))
            if not b:
                raise HttpError(404, "Setup not found.")
            return self.json({"build": self.dualwan_row(b), "candidates": self.vpn_candidates(b["org_id"], None)})
        if path == "/api/dualwan-candidates":
            self.require(tech=True)
            return self.json({"candidates": self.vpn_candidates(int(q.get("org_id") or 0), None)})
        if m := re.fullmatch(r"/api/devices/(\d+)/ipsec-adoptable", path):   # existing (non-wizard) IPsec peers to import
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline - can't read its IPsec tunnels right now.")
            try:
                return self.json({"peers": poller.client(d).ipsec_adoptable()})
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}")
        if path == "/api/ipsec-adopt-read":   # the live read-back for one peer, for the import review (no changes made)
            s = self.require(tech=True)
            d = self.device_for(s, int(q.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            try:
                rd = poller.client(d).ipsec_adopt_read((q.get("peer") or "").strip())
            except RouterError as e:
                raise HttpError(502, f"Couldn't read {d['name']}: {e}")
            rd.pop("ids", None)   # internal object ids never leave the server
            return self.json({"read": rd})
        # --- scripts, groups, tasks (technicians) ---
        if path == "/api/scripts":
            self.require(tech=True)
            rows = db.q("""SELECT s.*, (SELECT COUNT(*) FROM tasks t WHERE t.script_id = s.id) AS tasks FROM scripts s ORDER BY s.name COLLATE NOCASE""")
            return self.json({"scripts": rows, "placeholders": list(PLACEHOLDERS)})
        if path == "/api/groups":
            self.require(tech=True)
            groups = db.q("SELECT * FROM router_groups ORDER BY name COLLATE NOCASE")
            for g in groups:
                g["device_ids"] = [r["device_id"] for r in db.q("SELECT device_id FROM group_members WHERE group_id=?", (g["id"],))]
            routers = db.q("""SELECT d.id, d.name, d.org_id, o.name AS org, d.online, d.model, d.tags FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                              WHERE d.state='adopted' ORDER BY o.name, d.name""")
            for r in routers:
                r["tags"] = json.loads(r["tags"] or "[]")
            tags = sorted({t for r in routers for t in r["tags"]}, key=str.lower)
            return self.json({"groups": groups, "routers": routers, "tags": tags, "orgs": db.q("SELECT id, name FROM orgs ORDER BY name")})
        if path == "/api/tasks":
            self.require(tech=True)
            rows = db.q("SELECT t.*, s.name AS script_name FROM tasks t LEFT JOIN scripts s ON s.id = t.script_id ORDER BY t.enabled DESC, t.next_run IS NULL, t.next_run, t.name")
            for t in rows:
                t["count"] = len(tasks.resolve(json.loads(t["targets"] or "{}")))
            return self.json(rows)
        if path == "/api/runs":
            self.require(tech=True)
            runs = db.q("""SELECT u.id, u.task_id, u.task_name, u.action, u.script_name, u.started_at, u.finished_at, u.status, u.by_user, u.trigger,
                           SUM(r.status='ok') AS ok, SUM(r.status='failed') AS failed, SUM(r.status='skipped') AS skipped,
                           SUM(r.status IN ('pending','running','waiting')) AS open, COUNT(r.id) AS total
                           FROM task_runs u LEFT JOIN task_results r ON r.run_id = u.id
                           WHERE (? = '' OR u.task_id = ?) GROUP BY u.id ORDER BY u.id DESC LIMIT 200""", (q.get("task_id", ""), q.get("task_id", "")))
            return self.json(runs)
        if m := re.fullmatch(r"/api/runs/(\d+)", path):
            self.require(tech=True)
            run = db.one("SELECT * FROM task_runs WHERE id=?", (int(m.group(1)),))
            if not run:
                raise HttpError(404, "Run not found.")
            run["results"] = db.q("SELECT * FROM task_results WHERE run_id=? ORDER BY device_name COLLATE NOCASE", (run["id"],))
            return self.json(run)
        if path == "/api/upgrades":   # routers with their versions, plus scheduled / recent upgrade jobs
            s = self.require(tech=True)
            routers = db.q("""SELECT d.id, d.org_id, o.name AS org, d.name, d.model, d.online, d.version, d.ros_channel, d.ros_latest, d.ros_checked, d.ros_status,
                              d.fw_current, d.fw_upgrade, d.thumb_slug, d.sec_target, d.cve_n, d.cve_max, d.tags FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                              WHERE d.state='adopted' ORDER BY o.name, d.name""")
            jobs = db.q("""SELECT u.*, d.name AS device, o.name AS org FROM upgrades u JOIN devices d ON d.id = u.device_id
                           LEFT JOIN orgs o ON o.id = u.org_id
                           WHERE u.status IN ('scheduled','running','held') OR u.created_at > ? ORDER BY
                           CASE u.status WHEN 'running' THEN 0 WHEN 'held' THEN 1 WHEN 'scheduled' THEN 2 ELSE 3 END, COALESCE(u.finished_at, u.scheduled_at) DESC
                           LIMIT 300""", (now() - 30 * 86400,))
            try:
                utc = json.loads(db.setting("upgrade_ticket") or "{}")
            except Exception:  # noqa: BLE001
                utc = {}
            ticketing = {"configured": bool(integ.configured("cw") and utc.get("board_id"))}
            return self.json({"routers": routers, "jobs": jobs, "channels": list(UPGRADE_CHANNELS), "ticketing": ticketing})
        if path == "/api/upgrades/ticket-settings":   # ConnectWise ticket settings for upgrades (board + statuses)
            self.require(tech=True)
            try:
                utc = json.loads(db.setting("upgrade_ticket") or "{}")
            except Exception:  # noqa: BLE001
                utc = {}
            return self.json({"cw_configured": integ.configured("cw"), "settings": utc})
        if path == "/api/library":   # the community script library (cached for an hour; ?refresh=1; ?eworm=1 adds eworm-de)
            self.require(tech=True)
            try:
                lst = library.listing(refresh=q.get("refresh") == "1", include_eworm=q.get("eworm") == "1")
            except LibraryError as e:
                raise HttpError(502, str(e)) from None
            return self.json({**lst, "can_share": integ.configured("github")})
        if path == "/api/library/script":
            self.require(tech=True)
            try:
                return self.json(library.get(q.get("path", "")[:300], repo=q.get("repo", "")[:80] or None))
            except LibraryError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/mikrotik-docs":   # MikroTik's own documentation index (manual.mikrotik.com, cached)
            s = self.require(tech=True)
            return self.json({**mdocs.index(), "can_refresh": self.can(s, "settings")})
        if path == "/api/mikrotik-docs/page":   # one doc page's body, sanitised
            self.require(tech=True)
            try:
                return self.json(mdocs.page(q.get("id", "")[:300]))
            except DocsError as e:
                raise HttpError(502, str(e)) from None
        if path == "/api/mikrotik-docs/img":   # CSP-safe proxy for an image on a MikroTik doc page
            self.require(tech=True)
            try:
                data, ctype = mdocs.image(q.get("u", "")[:600])
            except DocsError as e:
                raise HttpError(502, str(e)) from None
            return self.send(200, data, ctype, headers=[("Cache-Control", "public, max-age=86400")])
        if path == "/api/alerts":   # open and recent alerts; the settings (admins change them)
            s = self.require(tech=True)
            return self.json({**alerts.view(), "settings": alerts.settings(), "can_edit": self.can(s, "alerts"),
                              "cw_ready": integ.configured("cw"), "teams_ready": integ.configured("teams"), "mail_ready": mailer.configured()})
        if path == "/api/admin/alerts/cw-options":   # boards / statuses / priorities / companies for ticket settings
            self.require(tech=True, admin=True)
            try:
                board = q.get("board", "")
                return self.json({"boards": integ.cw_boards(), "statuses": integ.cw_statuses(int(board)) if board.isdigit() else [],
                                  "priorities": integ.cw_priorities(), "companies": [{"id": c["id"], "name": c["name"]} for c in integ.cw_companies()]})
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
        if path == "/api/admin/wgport":   # the WireGuard port, and how far a move to a new one has got
            self.require(tech=True, admin=True)
            return self.json(wgport.info())
        if path == "/api/admin/offsite":   # off-site backup settings + last result
            self.require(tech=True, admin=True)
            return self.json(offsite.public())
        if path == "/api/admin/archive":   # log archiving settings + last result
            self.require(tech=True, admin=True)
            return self.json(archive.public())
        if path == "/api/tunnels":   # live per-router WireGuard tunnel bandwidth (Tunnels page)
            s = self.require()
            if s["kind"] == "client" and not self.client_can(s, "troubleshoot"):
                raise HttpError(403, "Your role doesn't allow seeing the Tunnels page.")
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, o.name AS client, d.tunnel_ip, d.online, d.public_ip, d.wan_ip
                            FROM devices d LEFT JOIN orgs o ON o.id=d.org_id WHERE d.state='adopted' AND {where} ORDER BY d.name""", args)
            return self.json(tunnels.snapshot(rows))
        if m := re.fullmatch(r"/api/devices/(\d+)/winbox", path):   # the router's Winbox service + open sessions to it
            s = self.require()
            d = self.device_for(s, m.group(1))
            s, group = self.require_winbox(d, s)
            svc, err = None, None
            if d["state"] == "adopted" and d["online"]:
                try:
                    svc = poller.client(d).winbox_service()
                except RouterError as e:
                    err = str(e)
            tip = controller_ip_for(d)
            ok = bool(svc) and not svc["disabled"] and winbox_allows_tikmanager(svc["address"], tip)
            return self.json({"service": svc, "error": err, "reachable": ok, "tunnel_ip": tip, "host": urllib.parse.urlparse(settings.public_url).hostname,
                              "your_ip": self.client_ip(), "sessions": [x for x in winbox.view(s) if x["device_id"] == d["id"]],
                              "ports": f"{winbox.ports.start}-{winbox.ports.stop - 1}",
                              "can_fix": self.can(s, "config"), "group": group})
        if path == "/api/winbox":   # all open Winbox sessions (Security page)
            s = self.require(tech=True)
            return self.json({"sessions": winbox.view(s)})
        if path == "/api/routeros/notes":   # MikroTik's release notes for one RouterOS version (the "What's new" dialog)
            s = self.require(tech=True)
            if not notes_limit.allow(s["email"]):
                raise HttpError(429, "Too many release-note lookups - try again in a few minutes.")
            try:
                return self.json(rossec.notes(str(q.get("v") or "")[:20]))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
        if path in ("/api/logs", "/api/logs/export"):   # router log lines (technicians), newest first
            s = self.require(tech=True)
            f = {k: str(q.get(k) or "")[:120] for k in ("device_id", "org_id", "tag", "sev", "topic", "q", "hours", "before_id", "after_id")}
            for k in ("device_id", "org_id", "before_id", "after_id"):
                if f[k] and not f[k].isdigit():
                    raise HttpError(400, "Bad filter.")
            try:
                f["hours"] = str(float(f["hours"])) if f["hours"] else ""
            except ValueError:
                f["hours"] = ""
            if path.endswith("/export"):
                rows = routerlogs.query("1=1", [], f, limit=100000)
                out = io.StringIO()
                w = csv.writer(out)
                w.writerow(["time", "router", "client", "severity", "topics", "message"])
                cell = lambda v: ("'" + v) if str(v or "")[:1] in ("=", "+", "-", "@", "\t", "\r") else str(v or "")   # no spreadsheet formulas
                for r in rows:
                    w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), cell(r["device"]), cell(r["org"]), cell(r["severity"]),
                                cell(r["topics"]), cell(r["message"])])
                db.audit(s["email"], "router logs exported", f"{len(rows)} lines", self.client_ip())
                return self.send(200, out.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
                                 headers=[("Content-Disposition", f'attachment; filename="router-logs-{time.strftime("%Y%m%d-%H%M")}.csv"')])
            limit = 500 if f["after_id"] else 200
            return self.json({"lines": routerlogs.query("1=1", [], f, limit=limit), "severities": LOG_SEVERITIES})
        if path == "/api/logs/rules":
            self.require(tech=True)
            return self.json({"rules": routerlogs.rules(), "severities": LOG_SEVERITIES})
        if path == "/api/isps":   # Network > ISPs: every ISP the routers use, their links and any known problems
            s = self.require()
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            rows = db.q(f"SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where}", args)
            undetected = [{"id": r["id"], "name": r["name"], "org": r["org"] or "", "online": r["online"]} for r in rows
                          if json.loads(r["isp_state"] or "{}") and not json.loads(r["isp_info"] or "{}")]
            return self.json({"isps": isps.summary(rows), "undetected": undetected, "geo": bool(geo.meta()),
                              "radar": {"configured": bool(integ.config("cloudflare").get("token")), "at": isps.radar["at"], "error": isps.radar["error"]},
                              "can_detect": self.can(s, "devices"), "can_token": self.can(s, "integrations")})
        if path == "/api/checks":   # Monitoring > Critical checks: checks with each router's result (?org_id=)
            s = self.require(tech=True)
            org = int(q["org_id"]) if str(q.get("org_id") or "").isdigit() else None
            routers = db.q("SELECT d.id, d.name, d.org_id, d.tags, d.online FROM devices d WHERE d.state='adopted'" + (" AND d.org_id=?" if org else "") + " ORDER BY d.name",
                           (org,) if org else ())
            for r in routers:
                r["tags"] = json.loads(r["tags"] or "[]")
            return self.json({"checks": checks.status(org), "routers": routers, "orgs": db.q("SELECT id, name FROM orgs ORDER BY name"),
                              "can_edit": self.can(s, "devices")})
        if m := re.fullmatch(r"/api/devices/(\d+)/checks", path):   # router page: the critical checks that apply to this router
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            return self.json({"checks": checks.status(d["org_id"], d["id"]), "can_edit": self.can(s, "devices")})
        if path == "/api/roles":   # technician roles, their permissions and the default for new sign-ins
            s = self.require(tech=True)
            return self.json({**roles.public(), "can_edit": self.can(s, "techs"), "is_admin": roles.is_admin(s)})
        if path == "/api/client-roles":   # client (customer) roles and the permissions they can carry
            s = self.require()
            pub = client_roles.public()
            if s["kind"] == "tech":
                return self.json({**pub, "can_edit": self.can(s, "clients")})
            # a client user with the 'users' permission: the catalog (for names) + which roles they may assign (<= their own)
            if not self.client_can(s, "users"):
                raise HttpError(403, "Your role doesn't allow managing users.")
            mine = self.client_perms(s)
            return self.json({**pub, "can_edit": False, "assignable": [r["id"] for r in pub["roles"] if set(r["perms"]) <= mine]})
        if path == "/api/messages":   # the Message Center: unread (or all, ?all=1) messages for this person
            s = self.require()
            return self.json({"messages": msgs.list(s, q.get("all") == "1"), "unread": msgs.unread(s), "can_post": self.can(s, "settings")})
        if path == "/api/messages/count":   # the bell's number (checked every 2 minutes)
            s = self.require()
            return self.json({"unread": msgs.unread(s)})
        if m := re.fullmatch(r"/api/dashboard/(network|security|maintenance|mobile)", path):   # Dashboard boards (and the phone dashboard)
            s = self.require(tech=m.group(1) not in ("network", "mobile"))
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            rows = db.q(f"""SELECT d.*, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND {where} ORDER BY o.name, d.name""", args)
            board = m.group(1)
            out = (dashboards.network(db, rows, isps) if board == "network" else dashboards.maintenance(db, rows) if board == "maintenance"
                   else dashboards.mobile(db, rows, s["kind"] == "tech") if board == "mobile"
                   else dashboards.security(db, rows, geo if geo.meta() else None, autoblock, region))
            return self.json({**out, "read_at": time.time()})
        if path == "/api/dashboard/templates":   # saved dashboard layouts: the user's own + published ones (any signed-in user)
            s = self.require()
            adm = s["kind"] == "tech" and roles.is_admin(s)
            return self.json({"templates": dashboards.tpl_list(db, s["user_id"], adm), "can_publish": adm,
                              "published": dashboards.tpl_published_count(db), "max": dashboards.MAX_PUBLISHED})
        if m := re.fullmatch(r"/api/dashboard/templates/(\d+)", path):   # one template's layout, to load it
            s = self.require()
            t = dashboards.tpl_get(db, int(m.group(1)), s["user_id"], s["kind"] == "tech" and roles.is_admin(s))
            if not t:
                raise HttpError(404, "That template isn't available.")
            return self.json(t)
        if path == "/api/dashboard/config":   # how the standard boards are configured (on/off, rename, default template)
            s = self.require()
            return self.json({"boards": dashboards.boards_config(db), "can_admin": s["kind"] == "tech" and roles.is_admin(s)})
        if path == "/api/region":   # Security > Region blocking: the country data, one client's policy and its routers
            self.require(tech=True)
            orgs = db.q("SELECT id, name FROM orgs ORDER BY name")
            pols = region.policies()
            try:
                oid = int(q.get("org") or 0)
            except ValueError:
                oid = 0
            if not oid and orgs:
                oid = next((o["id"] for o in orgs if pols.get(str(o["id"]), {}).get("enabled")), orgs[0]["id"])
            pol = pols.get(str(oid))
            n, sizes = None, {}

            def size(p):   # entries on a router for this (effective) policy
                k = (tuple(p["countries"]), region.region_on(p), bool(p.get("threats")))
                if k not in sizes:
                    sizes[k] = len(region.target(p)) if region.active(p, None) else 0
                return sizes[k]
            if pol and region.active(pol, None) and (geo.meta() or threats.meta()):
                n = size(pol)
            routers = []
            for d in db.q("SELECT * FROM devices WHERE state='adopted' AND org_id=? ORDER BY name", (oid,)):
                st = region.state(d["id"]) or {}
                eff = region.effective(pol, d["id"]) if pol else None
                rn = size(eff) if eff and (geo.meta() or threats.meta()) else n
                routers.append({"id": d["id"], "name": d["name"], "online": d["online"], "model": d.get("model"), "mem_total": d.get("mem_total"),
                                "mem_used": d.get("mem_used"), "wans": region.wans(d), "skip": d["id"] in ((pol or {}).get("skip") or []),
                                "fits": region.capacity(d, rn)[0] if rn else None, "let_through": ((pol or {}).get("router_allow") or {}).get(str(d["id"])) or [],
                                **{k: st.get(k) for k in ("state", "detail", "entries", "hits", "synced_at", "checked_at")}})
            meta, tm_ = geo.meta(), threats.meta()
            return self.json({"orgs": [{"id": o["id"], "name": o["name"], "on": region.active(pols.get(str(o["id"])), None)} for o in orgs],
                              "org_id": oid, "policy": pol, "entries": n, "routers": routers, "countries": geo.countries(),
                              "geo": {"updated_at": meta.get("updated_at"), "source": meta.get("source"), "networks": meta.get("networks"),
                                      "running": geo.state["running"], "error": geo.state["error"], "token_set": bool(integ.config("ipinfo").get("token")),
                                      "dev": settings.dev},
                              "running": region.running, "bytes_per_entry": 600, "ram_share": 0.25,
                              "threat": {"entries": tm_.get("entries") or 0, "updated_at": tm_.get("updated_at"), "running": threats.state["running"],
                                         "error": threats.state["error"] or "; ".join(tm_.get("errors") or []) or None,
                                         "sources": [{"id": k, "name": v["name"], "info": v["info"], **((tm_.get("sources") or {}).get(k) or {})}
                                                     for k, v in THREAT_SOURCES.items()]}})
        if path == "/api/security/autoblock":   # auto-block settings, candidates, blocked addresses, routers without the drop rule
            self.require(tech=True)
            return self.json(autoblock.info())
        if path == "/api/security/routeros":   # routers with missed security releases / known CVEs
            s = self.require()
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.version, d.ros_latest, d.sec_target, d.cve_n, d.cve_max, d.sec_info, o.name AS org
                            FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where}""", args)
            return self.json(rossec.summary(rows))
        if path == "/api/security/certificates":   # certificates across the fleet, soonest expiry first
            s = self.require()
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.certs, d.certs_at, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND d.certs IS NOT NULL AND {where}""", args)
            out = []
            for d in rows:
                try:
                    certs = json.loads(d["certs"] or "[]")
                except ValueError:
                    certs = []
                for c in certs:
                    out.append({"device_id": d["id"], "device": d["name"], "org": d["org"], "certs_at": d["certs_at"], **c})
            out.sort(key=lambda x: (x.get("days") is None, x.get("days") if x.get("days") is not None else 1e9))
            return self.json({"certs": out, "warn_days": 14, "soon_days": 30})
        if path == "/api/security/firewall":   # firewall/service exposure findings across the fleet
            s = self.require(tech=True)
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.fw_audit, d.fw_audit_at, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND d.fw_audit IS NOT NULL AND d.fw_audit NOT IN ('', '[]') AND {where}""", args)
            out = []
            for d in rows:
                try:
                    fs = json.loads(d["fw_audit"] or "[]")
                except ValueError:
                    fs = []
                for f in fs:
                    out.append({"device_id": d["id"], "device": d["name"], "org": d["org"], "at": d["fw_audit_at"], **f})
            rank = {"high": 0, "medium": 1, "low": 2}
            out.sort(key=lambda x: (rank.get(x.get("severity"), 3), x.get("device") or ""))
            return self.json({"findings": out, "high": sum(1 for x in out if x.get("severity") == "high"), "routers": len(rows)})
        if path == "/api/security/containers":   # RouterOS containers across the fleet (inventory)
            s = self.require(tech=True)
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.containers, d.containers_at, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND d.containers IS NOT NULL AND d.containers NOT IN ('', '[]') AND {where}""", args)
            out = []
            for d in rows:
                try:
                    cs = json.loads(d["containers"] or "[]")
                except ValueError:
                    cs = []
                for c in cs:
                    out.append({"device_id": d["id"], "device": d["name"], "org": d["org"], "at": d["containers_at"], **c})
            out.sort(key=lambda x: (x.get("device") or "", x.get("name") or ""))
            return self.json({"containers": out, "routers": len(rows)})
        if path == "/api/wifi":   # wireless across the fleet - radios, client counts, SSIDs
            s = self.require(tech=True)
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.wifi, d.wifi_at, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND d.wifi IS NOT NULL AND d.wifi NOT IN ('', '{{}}') AND {where}""", args)
            radios, total, weak, aps, ssids = [], 0, 0, 0, {}
            for d in rows:
                try:
                    sm = json.loads(d["wifi"] or "{}")
                except ValueError:
                    sm = {}
                for r in sm.get("radios", []):
                    if r.get("disabled"):
                        continue
                    aps += 1; total += r.get("clients", 0) or 0; weak += r.get("weak", 0) or 0
                    key = r.get("ssid") or "(hidden)"; ssids[key] = ssids.get(key, 0) + (r.get("clients", 0) or 0)
                    radios.append({"device_id": d["id"], "device": d["name"], "org": d["org"], **r})
            radios.sort(key=lambda x: (-(x.get("weak") or 0), -(x.get("clients") or 0), x.get("device") or ""))
            return self.json({"radios": radios, "clients": total, "weak": weak, "aps": aps,
                              "ssids": sorted(([k, v] for k, v in ssids.items()), key=lambda x: -x[1])[:20]})
        if path == "/api/lte":   # LTE/cellular links across the fleet, weakest signal first
            s = self.require()
            where, args = self.org_scope(s, None, "d.org_id")
            rows = db.q(f"""SELECT d.id, d.name, d.lte, d.lte_at, o.name AS org FROM devices d LEFT JOIN orgs o ON o.id = d.org_id
                            WHERE d.state='adopted' AND d.lte IS NOT NULL AND d.lte NOT IN ('', '[]') AND {where}""", args)
            def quality(rsrp):
                if rsrp is None:
                    return ("unknown", 0)
                return ("excellent", 4) if rsrp >= -80 else ("good", 3) if rsrp >= -90 else ("fair", 2) if rsrp >= -100 else ("poor", 1) if rsrp >= -110 else ("bad", 0)
            out = []
            for d in rows:
                try:
                    links = json.loads(d["lte"] or "[]")
                except ValueError:
                    links = []
                for ln in links:
                    q, bars = quality(ln.get("rsrp"))
                    out.append({"device_id": d["id"], "device": d["name"], "org": d["org"], "lte_at": d["lte_at"], "quality": q, "bars": bars, **ln})
            out.sort(key=lambda x: (x["bars"], x.get("rsrp") if x.get("rsrp") is not None else 0))
            weak = sum(1 for x in out if not x.get("disabled") and (x["bars"] <= 1 or not x.get("running")))
            return self.json({"links": out, "weak": weak})
        if path == "/api/security":   # sign-in attempts and other security events (TikManager, Ubuntu server, routers)
            self.require(tech=True)
            try:
                hours = max(1, min(24 * 90, int(q.get("hours") or 24)))
            except ValueError:
                hours = 24
            out = secev.summary(hours, q.get("source", "")[:20], q.get("kind", "")[:20], q.get("q", "")[:100])
            # what "blocked" means right now, per address: fail2ban on this server (SSH) and/or the routers' block list
            out["blocks"] = {"server": f2b.status(), "routers": autoblock.blocks()}
            return self.json(out)
        if path == "/api/security/ip":   # geo + activity detail for one address (Security page: click an address)
            self.require(tech=True)
            ip = (q.get("ip") or "").strip()[:45]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return self.json({"error": "That isn't an IP address."}, 400)
            ip = str(addr)
            cc = org = ""
            asn = 0
            if addr.version == 4 and addr.is_global:
                try:
                    cc, org, asn = geo.lookup3(ip)
                except Exception:  # noqa: BLE001 - no geo data yet (no IPinfo token): show the rest
                    cc, org, asn = "", "", 0
            ptr = ""
            if addr.is_global:
                old = socket.getdefaulttimeout()
                socket.setdefaulttimeout(2)
                try:
                    ptr = socket.gethostbyaddr(ip)[0]
                except OSError:
                    ptr = ""
                finally:
                    socket.setdefaulttimeout(old)
            country = ""
            try:
                country = geo.names().get(cc, "") if cc else ""
            except Exception:  # noqa: BLE001
                country = ""
            banned = f2b.status().get("banned", {})
            return self.json({"ip": ip, "private": not addr.is_global, "ptr": ptr,
                              "geo": {"cc": cc, "country": country, "org": org, "asn": asn},
                              "protected": autoblock.protected(ip, autoblock.settings()),
                              "blocked_server": bool(banned.get(ip)), "blocked_routers": ip in autoblock.blocks(),
                              "activity": secev.ip_detail(ip)})
        if path == "/api/discovered":   # MikroTik neighbours of your routers that aren't in TikManager yet
            self.require(tech=True)
            devs = db.q("""SELECT id, name, identity, org_id, state, interfaces, networks, wan_ip, tunnel_ip, public_ip, neighbors, neighbors_at,
                           isp_ifaces FROM devices WHERE state IN ('adopted', 'pending')""")
            orgs = {o["id"]: o["name"] for o in db.q("SELECT id, name FROM orgs")}
            polled = [d for d in devs if d["state"] == "adopted"]
            wan = {}
            for d in polled:   # each router's internet links, as the ISP monitoring sees them
                try:
                    wan[d["id"]] = {i.get("name") for i in Poller.isp_links(json.loads(d["interfaces"] or "[]"), json.loads(d["isp_ifaces"] or "null"))}
                except (ValueError, TypeError):
                    pass
            ignored = json.loads(db.setting("discovered_ignore") or "{}")
            return self.json({"devices": discovered_mod.discovered(devs, orgs, wan, ignored), "routers": len(polled),
                              "read": sum(1 for d in polled if d["neighbors_at"]), "oldest": min((d["neighbors_at"] for d in polled if d["neighbors_at"]), default=None)})
        if path == "/api/adoption":
            s = self.require(tech=True)
            return self.json({"command": adoption.command(settings, self.enroll_token()),
                              "direct_command": adoption.command_direct(settings, self.enroll_token()),
                              "direct_ok": bool(settings.direct_controller_ip), "controller_ip": settings.direct_controller_ip,
                              "pending": db.one("SELECT COUNT(*) AS n FROM devices WHERE state='pending'")["n"],
                              "rotated_at": db.setting("enroll_rotated_at")})
        if m := re.fullmatch(r"/api/devices/(\d+)/topology", path):   # network map behind one router, read live
            s = self.require()
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            key = d["id"]
            hit = topo_cache.get(key)
            if not hit or time.time() - hit[0] > 60 or q.get("refresh") == "1":
                try:
                    hit = (time.time(), poller.client(d).topology())
                except RouterError as e:
                    raise HttpError(502, f"Couldn't read the router's tables: {e}") from None
                topo_cache[key] = hit
            # client users see their network, but not the full routing table (other networks an MSP connected)
            return self.json({**topology.build(hit[1], d, full=s["kind"] == "tech", known=unifi.known_for_org(d["org_id"])), "read_at": hit[0]})
        if m := re.fullmatch(r"/api/devices/(\d+)/firewall/lists", path):   # every address list and its size (slow on big routers)
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json({"counts": firewall.lists(d, fresh=q.get("fresh") == "1")})
            except FirewallError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/firewall/address-list", path):   # one address list's entries, read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json({"entries": firewall.entries(d, q.get("list", ""))})
            except FirewallError as e:
                raise HttpError(400, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/firewall", path):   # filter + NAT rules, read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json({**firewall.view(d), "can_edit": self.can(s, "config")})
            except FirewallError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/ports", path):   # ports, PoE, bridge VLANs, connected devices - read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json(ports.view(d))
            except PortsError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/cloud-dns", path):   # MikroTik Cloud (DDNS / Back To Home) + DNS, read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json(poller.client(d).cloud_dns())
            except RouterError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/queues", path):   # simple queues (bandwidth limits), read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json({"queues": poller.client(d).queues()})
            except RouterError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/hotspot", path):   # hotspot servers + active guests + User Manager count, read live
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json(poller.client(d).hotspot())
            except RouterError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/wireless", path):   # radios, links and connected clients, read live
            s = self.require()
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                w = poller.client(d).wireless()
            except RouterError as e:
                raise HttpError(502, str(e)) from None
            # the other end of a link / a client that is itself one of our routers (matched by its interface MACs -
            # a bridged radio link has no DHCP lease or ARP entry, and 60 GHz radios report only the MAC)
            where, args = self.org_scope(s, None, "org_id")
            known = {}
            for r in db.q(f"SELECT id, name, interfaces FROM devices WHERE state='adopted' AND id<>? AND {where}", [d["id"], *args]):
                for i in json.loads(r["interfaces"] or "[]"):
                    m = str(i.get("mac") or "").upper()
                    if m and m != "00:00:00:00:00:00":
                        known.setdefault(m, r)
            for p in w["peers"]:
                r = known.get(str(p.get("mac") or "").upper())
                if r:
                    p["device_id"], p["device_name"] = r["id"], r["name"]
                    p["name"] = p["name"] or r["name"]
            return self.json({**w, "read_at": now()})
        if m := re.fullmatch(r"/api/devices/(\d+)/dhcp", path):   # DHCP leases, read live from the router
            s = self.require()
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                return self.json({"leases": poller.client(d).dhcp_leases(), "read_at": now()})
            except RouterError as e:
                raise HttpError(502, f"Couldn't read the DHCP leases: {e}") from None
        if m := re.fullmatch(r"/api/devices/(\d+)", path):
            s = self.require()
            d = self.device_for(s, m.group(1))
            d.pop("token_hash", None)
            d["interfaces"] = json.loads(d["interfaces"] or "[]")
            d["dm_info"] = json.loads(d.get("dm_info") or "null")
            d["sec_info"] = json.loads(d.get("sec_info") or "null")
            d["health"] = json.loads(d.get("health") or "{}")
            d["isp_state"] = json.loads(d.get("isp_state") or "{}")
            d["isp_info"] = json.loads(d.get("isp_info") or "{}")
            d["bgp_state"] = json.loads(d.get("bgp_state") or "null")
            d["ospf_state"] = json.loads(d.get("ospf_state") or "null")
            d["isp_ifaces"] = json.loads(d.get("isp_ifaces") or "null")
            d["tags"] = json.loads(d.get("tags") or "[]")
            d["kind"] = device_kind(d.get("model"), d.get("board"), d.get("kind_override"))
            org = db.one("SELECT name FROM orgs WHERE id=?", (d["org_id"],)) if d["org_id"] else None
            d["org"] = org["name"] if org else ""
            d["upgrade"] = db.one("""SELECT id, status, step, scheduled_at, channel, firmware, created_by FROM upgrades
                                     WHERE device_id=? AND status IN ('scheduled','running') ORDER BY scheduled_at LIMIT 1""", (d["id"],))
            d["vpn"] = db.one("""SELECT v.id, v.name, v.status, s.state, s.tunnel_ip, s.handshake_age, s.ping_ms,
                                 CASE WHEN v.hub_device_id = s.device_id THEN 'hub' ELSE 'spoke' END AS role
                                 FROM vpn_sites s JOIN vpns v ON v.id = s.vpn_id WHERE s.device_id=?""", (d["id"],)) if s["kind"] == "tech" else None
            if s["kind"] == "tech" or self.client_access(s)[1]:   # remote ends are matched only against routers this person may see
                where, args = self.org_scope(s, column="d.org_id")
                d["vpn_found"] = vpninv.for_device(d, db.q(f"""SELECT d.id, d.name, d.wan_ip, d.public_ip, o.name AS org FROM devices d
                                                              LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where}""", args))
            d.pop("vpn_inv", None)
            d["last_upgrade"] = db.one("""SELECT status, detail, finished_at FROM upgrades WHERE device_id=? AND status IN ('done','failed')
                                          ORDER BY finished_at DESC LIMIT 1""", (d["id"],))
            d["events"] = db.q("SELECT ts, kind, detail FROM events WHERE device_id=? ORDER BY ts DESC LIMIT 50", (d["id"],))
            if s["kind"] != "tech":   # clients see their router, not TikManager's internal bookkeeping about it
                for k in ("wg_pubkey", "token_expires", "notes", "api_port", "api_tls_port", "api_tls_fp", "api_tls_new", "created_by", "thumb_tried", "itg_config_id",
                          "itg_synced_at", "itg_error", "vpn_inv_at", "ros_checked", "name_custom", "lc_checked"):
                    d.pop(k, None)
            return self.json(d)
        if m := re.fullmatch(r"/api/devices/(\d+)/series", path):   # chart data: traffic for one interface + WAN health
            s = self.require()
            d = self.device_for(s, m.group(1))
            span = {"1h": 3600, "1d": 86400, "1w": 7 * 86400, "1m": 30 * 86400}.get(q.get("range", "1d"), 86400)
            iface = str(q.get("iface") or "")[:40]
            since, bucket = now() - span, max(60, span // 360)
            b = f"CAST(ts / {bucket} AS INTEGER) * {bucket}"
            if span > 7 * 86400:   # the month view comes from hourly averages
                traffic = db.q(f"SELECT {b} AS t, AVG(rx_bps) AS rx, AVG(tx_bps) AS tx FROM metrics_hourly WHERE device_id=? AND iface=? AND ts>? GROUP BY t ORDER BY t",
                               (d["id"], iface, since))
                health = db.q(f"SELECT {b} AS t, AVG(latency) AS latency, MAX(loss) AS loss, AVG(cpu) AS cpu FROM metrics_hourly WHERE device_id=? AND iface='' AND ts>? GROUP BY t ORDER BY t",
                              (d["id"], since))
            else:
                table, extra = ("iface_metrics", "AND name=?") if iface else ("metrics", "")
                traffic = db.q(f"SELECT {b} AS t, AVG(rx_bps) AS rx, AVG(tx_bps) AS tx FROM {table} WHERE device_id=? AND ts>? {extra} GROUP BY t ORDER BY t",
                               (d["id"], since, *([iface] if iface else [])))
                health = db.q(f"SELECT {b} AS t, AVG(latency) AS latency, MAX(loss) AS loss, AVG(cpu) AS cpu FROM metrics WHERE device_id=? AND ts>? GROUP BY t ORDER BY t",
                              (d["id"], since))
            names = [r["name"] for r in db.q("SELECT DISTINCT name FROM iface_metrics WHERE device_id=? AND ts>? ORDER BY name", (d["id"], now() - 86400))]
            return self.json({"traffic": traffic, "health": health, "interfaces": names, "range": span, "bucket": bucket})
        if m := re.fullmatch(r"/api/devices/(\d+)/health", path):   # sensor / fibre history for the Hardware health card
            s = self.require()
            d = self.device_for(s, m.group(1))
            span = {"1h": 3600, "1d": 86400, "1w": 7 * 86400, "1m": 30 * 86400}.get(q.get("range", "1d"), 86400)
            bucket = max(300, span // 200)
            rows = db.q(f"""SELECT name, CAST(ts / {bucket} AS INTEGER) * {bucket} AS t, AVG(value) AS v FROM health_metrics
                            WHERE device_id=? AND ts>? GROUP BY name, t ORDER BY name, t""", (d["id"], now() - span))
            latest = json.loads(d.get("health") or "{}")
            series = {}
            for r in rows:
                series.setdefault(r["name"], []).append([r["t"], r["v"]])
            return self.json({"sensors": [{"name": n, "unit": (latest.get(n) or {}).get("unit", ""), "value": (latest.get(n) or {}).get("value"),
                                           "points": series.get(n, [])} for n in sorted(set(latest) | set(series), key=lambda n: (n.startswith("sfp:"), n))],
                              "at": d.get("health_at"), "range": span})
        if m := re.fullmatch(r"/thumb/([A-Za-z0-9_+.-]{1,80})", path):   # cached MikroTik product picture
            self.require()
            p = thumbs.path_for(m.group(1)) if db.one("SELECT 1 FROM devices WHERE thumb_slug=?", (m.group(1),)) else None
            if not p:
                raise HttpError(404, "No picture.")
            ctype = {"webp": "image/webp", "png": "image/png", "jpg": "image/jpeg"}[p.suffix[1:]]
            return self.send(200, p.read_bytes(), ctype, headers=[("Cache-Control", "private, max-age=604800")])
        if m := re.fullmatch(r"/api/devices/(\d+)/backups", path):
            s = self.require()
            d = self.device_for(s, m.group(1))
            rows = db.q("SELECT id, ts, checked_at, size, lines, added, removed, trigger, by_user FROM backups WHERE device_id=? ORDER BY ts DESC LIMIT 200", (d["id"],))
            can_restore = self.can(s, "config") and self.can(s, "backups") and d["state"] == "adopted"
            return self.json({"versions": rows, "last_backup_at": d["last_backup_at"], "last_backup_error": d["last_backup_error"],
                              "can_view": s["kind"] == "tech", "can_restore": can_restore, "online": bool(d["online"]),
                              "restore": restore.state(d) if can_restore else None})
        if m := re.fullmatch(r"/api/backups/(\d+)(/download|/diff)?", path):
            s = self.require(tech=True, perm="backups")   # configurations hold secrets: technicians whose role has backups
            b = db.one("SELECT b.*, d.name AS device, d.identity FROM backups b JOIN devices d ON d.id = b.device_id WHERE b.id=?", (int(m.group(1)),))
            if not b:
                raise HttpError(404, "Backup not found.")
            text = backups.text_of(b["id"])
            if m.group(2) == "/download":
                db.audit(s["email"], "backup downloaded", f"{b['device']} {time.strftime('%Y-%m-%d %H:%M', time.localtime(b['ts']))}", self.client_ip(), org_id=b["org_id"])
                fname = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{b['identity'] or b['device']}-{time.strftime('%Y%m%d-%H%M', time.localtime(b['ts']))}") + ".rsc"
                return self.send(200, text.encode(), "text/plain; charset=utf-8", headers=[("Content-Disposition", f'attachment; filename="{fname}"')])
            if m.group(2) == "/diff":
                prev = db.one("SELECT id, ts FROM backups WHERE device_id=? AND ts<? ORDER BY ts DESC LIMIT 1", (b["device_id"], b["ts"]))
                old = normalize(backups.text_of(prev["id"])).splitlines() if prev else []
                diff = list(difflib.unified_diff(old, normalize(text).splitlines(), "previous", "this version", lineterm="", n=2))
                return self.json({"diff": diff[2:] if len(diff) > 2 else [], "previous_ts": prev["ts"] if prev else None})
            db.audit(s["email"], "backup viewed", b["device"], self.client_ip(), org_id=b["org_id"])
            return self.json({"text": text, "ts": b["ts"], "device": b["device"]})
        if path == "/api/backups":
            s = self.require()
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            return self.json(db.q(f"""SELECT d.id, d.name, o.name AS org, d.org_id, d.online, d.last_backup_at, d.last_backup_try, d.last_backup_error,
                                       (SELECT COUNT(*) FROM backups b WHERE b.device_id=d.id) AS versions,
                                       (SELECT MAX(ts) FROM backups b WHERE b.device_id=d.id) AS last_change
                                       FROM devices d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted' AND {where} ORDER BY o.name, d.name""", args))
        if path == "/api/backups/changes":   # fleet-wide feed of configuration changes (one row per saved version), newest first
            s = self.require(tech=True)
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            try:
                days = min(365, max(1, int(q.get("days") or 30)))
            except (TypeError, ValueError):
                days = 30
            since = time.time() - days * 86400
            qq = (q.get("q") or "").strip()[:60]
            params = list(args) + [since] + ([f"%{qq}%"] if qq else [])
            rows = db.q(f"""SELECT b.id, b.device_id, b.ts, b.added, b.removed, b.lines, b.trigger, b.by_user, d.name AS device,
                             d.online, o.name AS org, d.org_id,
                             (SELECT COUNT(*) FROM backups e WHERE e.device_id=b.device_id AND e.ts < b.ts) AS prior
                             FROM backups b JOIN devices d ON d.id=b.device_id LEFT JOIN orgs o ON o.id=d.org_id
                             WHERE {where} AND b.ts >= ?{" AND d.name LIKE ?" if qq else ""}
                             ORDER BY b.ts DESC LIMIT 300""", params)
            return self.json({"changes": rows, "days": days, "can_view": self.can(s, "backups")})
        if path == "/api/backups/zip":   # every router's newest configuration in one zip: <client>/<router>_<date>.rsc
            s = self.require(tech=True, perm="backups")
            org = q.get("org_id")
            rows = backups.latest_all({int(org)} if org and str(org).isdigit() else None)
            if not rows:
                raise HttpError(404, "No backups yet.")
            buf = io.BytesIO()
            safe = lambda v: re.sub(r"[^A-Za-z0-9._ -]+", "_", str(v or "")).strip(" .") or "unnamed"
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for r in rows:
                    z.writestr(f"{safe(r['org'] or 'Unassigned')}/{safe(r['name'])}_{time.strftime('%Y-%m-%d', time.localtime(r['ts']))}.rsc", backups.text_of(r["id"]))
            db.audit(s["email"], "backups downloaded (zip)", f"{len(rows)} routers", self.client_ip())
            return self.send(200, buf.getvalue(), "application/zip",
                             headers=[("Content-Disposition", f'attachment; filename="tikmanager-backups-{time.strftime("%Y%m%d")}.zip"')])
        if path == "/api/events":
            s = self.require()
            where, args = self.org_scope(s, q.get("org_id"), "d.org_id")
            return self.json(db.q(f"""SELECT e.ts, e.kind, e.detail, e.device_id, d.name AS device, o.name AS org FROM events e
                                      JOIN devices d ON d.id = e.device_id LEFT JOIN orgs o ON o.id = d.org_id
                                      WHERE {where} ORDER BY e.ts DESC LIMIT 100""", args))
        if path == "/api/users":
            s = self.require()
            if s["kind"] == "client":
                if not self.client_can(s, "users"):
                    raise HttpError(403, "Your role doesn't allow managing your organization's users.")
                rows = db.q("SELECT id, email, name, kind, role, org_id, ms_login, sso_provider, totp_enabled, disabled, last_login, invite_expires FROM users WHERE org_id=? ORDER BY email", (s["org_id"],))
            else:
                rows = db.q("""SELECT u.id, u.email, u.name, u.kind, u.role, u.org_id, o.name AS org, u.ms_login, u.sso_provider, u.totp_enabled, u.disabled, u.last_login, u.invite_expires,
                               (SELECT GROUP_CONCAT(org_id) FROM user_orgs WHERE user_id = u.id) AS extra_orgs
                               FROM users u LEFT JOIN orgs o ON o.id = u.org_id ORDER BY u.kind DESC, o.name, u.email""")
            for r in rows:
                r["invited"] = bool(r.pop("invite_expires"))
                r["ms_login"] = bool(r.get("ms_login"))
                extra = [int(x) for x in str(r.pop("extra_orgs", "") or "").split(",") if x]   # every client this user may see
                r["org_ids"] = ([r["org_id"]] + [o for o in extra if o != r["org_id"]]) if r["org_id"] else extra
            return self.json(rows)
        if path == "/api/reports":   # the Reports page: which reports this person may run
            s = self.require()
            admin = self.can(s, "settings")
            return self.json({"reports": [{"id": r[0], "title": r[1], "about": r[2], "period": r[3]} for r in reportlib.REPORTS
                                          if not r[4] or admin],
                              "periods": reportlib.PERIODS, "client": s["kind"] == "client"})
        if path == "/api/reports/schedules":   # scheduled report emails (technicians; changing them needs the 'clients' permission)
            s = self.require(tech=True)
            org = int(q["org"]) if str(q.get("org") or "").isdigit() else None
            return self.json({"schedules": schedules.list(org), "can_edit": self.can(s, "clients"), "email": bool(mailer.configured()),
                              "attach_mb": mailer.attach_limit() // 1048576 if mailer.configured() else None})
        if m := re.fullmatch(r"/api/reports/([a-z]+)", path):   # ?org=&period=&from=&to=&format=json|pdf|xlsx|csv&paper=letter|a4
            s = self.require()
            rid = m.group(1)
            if rid not in reportlib.BY_ID:
                raise HttpError(404, "Not found.")
            if reportlib.BY_ID[rid][4]:
                self.require(tech=True, admin=True)   # the audit log: administrators (settings), as on Admin > Audit
            if s["kind"] == "client" and rid == "ipam":
                self.require_ipam()   # only where IPAM is turned on for them
            if s["kind"] == "client":   # client users: only the organization they're looking at
                org = self.active_org(s) or (s.get("org_ids") or [s["org_id"]])[0]
                if not org:
                    raise HttpError(403, "Your account isn't linked to an organization.")
            else:
                org = int(q["org"]) if str(q.get("org") or "").isdigit() else None
            fmt = q.get("format") or "json"
            if not REPORT_SLOTS.acquire(timeout=30):
                raise HttpError(503, "Other reports are being made right now - try again in a moment.")
            try:
                rep = reportgen.build(rid, org, q.get("period") or "last-month", q.get("from"), q.get("to"))
                if fmt == "json":
                    return self.json(reportlib.preview(rep))
                data, ctype, ext = reportlib.render(rep, fmt, "a4" if q.get("paper") == "a4" else "letter")
            except reportlib.ReportError as e:
                raise HttpError(400, str(e)) from None
            finally:
                REPORT_SLOTS.release()
            how = "inline" if fmt == "pdf" and q.get("open") == "1" else "attachment"   # Open PDF: show it in the browser
            return self.send(200, data, ctype, headers=[("Content-Disposition", f'{how}; filename="{rep["file"]}.{ext}"'),
                                                        ("Cache-Control", "no-store")])
        if path == "/api/audit":
            s = self.require(tech=True, admin=True)
            return self.json(db.q("SELECT ts, user, action, target, ip, detail FROM audit ORDER BY id DESC LIMIT 500"))
        if path == "/api/invite":
            u = self.invite_user(q.get("token", ""))
            return self.json({"email": u["email"], "name": u["name"]})
        raise HttpError(404, "Not found.")

    def route_post(self, path, q):
        # unauthenticated endpoints (each has its own protection)
        if path == "/api/v1/mcp":   # AI assistants: API key with the mcp scope, not a session (see mcp_post)
            return self.mcp_post()
        if path.startswith("/api/collector/"):   # collector agents: bearer token, not a session (see route_collector)
            return self.route_collector("POST", path, q)
        if path.startswith("/api/gateway/"):   # gateway agents: bearer token, not a session (see route_gateway)
            return self.route_gateway("POST", path, q)
        if path == "/api/login":
            return self.login_password()
        if path == "/api/login/mfa":
            return self.login_mfa()
        if path == "/api/login/passkey/options":   # sign in with a passkey: a one-time challenge (no account named yet)
            if not login_limit.allow(self.client_ip()):
                raise HttpError(429, "Too many sign-in attempts - wait a few minutes.")
            if not webauthn.available():
                raise HttpError(404, "Passkeys aren't available on this server.")
            return self.json(passkeys.login_options())
        if path == "/api/login/passkey":
            return self.login_passkey()
        if path == "/api/login/dev":
            return self.login_dev()
        if path == "/api/invite":
            return self.accept_invite()
        if path == "/api/setup":
            return self.first_run()
        if m := re.fullmatch(r"/adopt/([A-Za-z0-9_-]{20,80})/register", path):
            return self.adopt_register(m.group(1), q.get("mode"))
        # everything else: signed in + CSRF token
        s = self.session()
        self.check_csrf(s)
        if path == "/api/view-as/stop":
            if s.get("viewing_as"):
                db.run("UPDATE sessions SET as_user_id = NULL WHERE id_hash = ?", (token_hash(read_cookie(self.headers.get("Cookie"), SESSION_COOKIE)),))
                db.audit(s["real_email"], "stopped viewing as", s["email"], self.client_ip(), org_id=s["org_id"])
            return self.json({"ok": True})
        if s.get("viewing_as") and path != "/api/logout":   # "View as" is look-only: nothing can be changed in the user's name
            raise HttpError(403, f"You're viewing as {s['email']} - read-only. Stop viewing to make changes.")
        if path.startswith("/api/ipam/requests"):
            return self.ipam_req_post(path)
        if path.startswith("/api/reports/schedules"):
            return self.schedule_post(path)
        if path.startswith("/api/ipam/"):
            return self.ipam_post(path, q)
        if m := re.fullmatch(r"/api/users/(\d+)/view-as", path):   # administrators: see TikManager exactly as this client user does
            s = self.require(tech=True, admin=True)
            u = db.one("SELECT * FROM users WHERE id=?", (int(m.group(1)),))
            if not u or u["kind"] != "client":
                raise HttpError(400, "You can only view as a client user.")
            if u["disabled"]:
                raise HttpError(400, "That user is disabled.")
            db.run("UPDATE sessions SET as_user_id = ? WHERE id_hash = ?", (u["id"], token_hash(read_cookie(self.headers.get("Cookie"), SESSION_COOKIE))))
            db.audit(s["email"], "viewing as", u["email"], self.client_ip(), org_id=u["org_id"], detail="read-only")
            return self.json({"ok": True})
        if path == "/api/whats-new/seen":   # {ids: [...]} - "Got it, don't show again" (until the next full release)
            prefs = user_prefs(s["user_id"])
            prefs["whatsnew"] = whatsnew.mark_seen(prefs.get("whatsnew"), [str(x) for x in (self.body().get("ids") or [])][:100])
            db.run("UPDATE users SET prefs=? WHERE id=?", (json.dumps(prefs), s["user_id"]))
            return self.json({"ok": True})
        if path in ("/api/me/passkeys/options", "/api/me/passkeys/add") or re.fullmatch(r"/api/me/passkeys/\d+/remove", path):
            u = self.passkey_user(s)
            if not u:
                raise HttpError(400, "Passkeys are for people who sign in with a password - your sign-in already uses "
                                     "Microsoft or your identity provider, which handles MFA.")
            if not path.endswith("/remove") and now() - (s.get("created_at") or 0) > 900:
                # a passkey is a lasting way in: only from a fresh sign-in, so a borrowed or stolen session can't add one
                raise HttpError(403, "To add a passkey, sign out and sign in again first (it has to be within 15 minutes of signing in).")
            try:
                if path.endswith("/options"):
                    return self.json(passkeys.register_options(u))
                if path.endswith("/add"):
                    r = passkeys.register(u, self.body())
                    db.audit(u["email"], "passkey added", r["name"], self.client_ip(), org_id=u["org_id"])
                    return self.json({"ok": True, **r})
                r = passkeys.remove(u["id"], path.split("/")[4])
                db.audit(u["email"], "passkey removed", r["name"], self.client_ip(), org_id=u["org_id"])
                return self.json({"ok": True})
            except webauthn.PasskeyError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/me/prefs":   # the signed-in person's own appearance (theme + light/dark mode)
            b = self.body()
            prefs = user_prefs(s["user_id"])
            if b.get("theme") in THEMES:
                prefs["theme"] = b["theme"]
            if b.get("mode") in MODES:
                prefs["mode"] = b["mode"]
            if "mod" in b and mods.exists(b.get("mod") or ""):   # the active look-and-feel mod (mods.py)
                prefs["mod"] = b["mod"]
            if b.get("units") in ("metric", "imperial"):   # how IPAM shows room / rack measurements (stored in cm either way)
                prefs["units"] = b["units"]
            if b.get("home") in ("ipam", "app"):   # where this person lands after signing in (IPAM for people who mostly use it)
                prefs["home"] = b["home"]
            db.run("UPDATE users SET prefs=? WHERE id=?", (json.dumps(prefs), s["user_id"]))
            return self.json({"ok": True, "prefs": prefs})
        if path == "/api/mods/import":   # admins add a mod to this install - from the library ({id}) or pasted ({meta, css})
            self.require(tech=True, admin=True)
            b = self.body()
            try:
                pkg = modlib.fetch(str(b["id"])) if b.get("id") else {"meta": b.get("meta") or b, "css": b.get("css"), "layout": b.get("layout"), "assets": {}}
                mid = mods.import_mod(pkg)
            except (ModLibraryError, ValueError) as e:
                raise HttpError(400, str(e))
            return self.json({"ok": True, "id": mid, "mods": mods.list()})
        if mm := re.fullmatch(r"/api/mods/([a-z0-9][a-z0-9_-]{0,48})/delete", path):   # admins remove an imported mod
            self.require(tech=True, admin=True)
            if not mods.remove(mm.group(1)):
                raise HttpError(404, "No such imported mod (built-ins can't be removed).")
            return self.json({"ok": True, "mods": mods.list()})
        if path == "/api/me/dashboard":   # the signed-in person's "My dashboard" widget layout {widgets:[{id,x,y,w,h},...]}
            b = self.body()
            widgets = []
            clampi = lambda v, lo, hi, dv: min(hi, max(lo, int(v))) if isinstance(v, (int, float)) else dv
            for it in (b.get("widgets") or [])[:60]:
                if isinstance(it, dict) and isinstance(it.get("id"), str) and re.fullmatch(r"[a-z0-9-]{1,40}", it["id"]):
                    w = clampi(it.get("w"), 1, 12, 6)
                    widgets.append({"id": it["id"], "x": clampi(it.get("x"), 0, 12 - w, 0), "y": clampi(it.get("y"), 0, 400, 0),
                                    "w": w, "h": clampi(it.get("h"), 1, 12, 3)})
            prefs = user_prefs(s["user_id"])
            prefs["dash"] = {"widgets": widgets}
            db.run("UPDATE users SET prefs=? WHERE id=?", (json.dumps(prefs), s["user_id"]))
            return self.json({"ok": True, "dash": prefs["dash"]})
        if path == "/api/dashboard/templates":   # save a new template from a widget layout (any signed-in user)
            b = self.body()
            try:
                tid = dashboards.tpl_create(db, s["user_id"], b.get("name"), b.get("widgets") or [], s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "dashboard template saved", b.get("name") or str(tid), self.client_ip())
            return self.json({"ok": True, "id": tid})
        if m := re.fullmatch(r"/api/dashboard/templates/(\d+)/(delete|publish|unpublish|rename)", path):
            b = self.body()
            adm = s["kind"] == "tech" and roles.is_admin(s)
            act, tid = m.group(2), int(m.group(1))
            try:
                if act == "delete":
                    dashboards.tpl_delete(db, tid, s["user_id"], adm)
                elif act == "rename":
                    dashboards.tpl_rename(db, tid, s["user_id"], b.get("name"), adm)
                else:
                    dashboards.tpl_set_published(db, tid, act == "publish", adm)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], f"dashboard template {act}", str(tid), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/dashboard/config":   # admin: configure a standard board (enable/label/default template)
            if not (s["kind"] == "tech" and roles.is_admin(s)):
                raise HttpError(403, "Only an administrator can change the dashboards.")
            b = self.body()
            try:
                out = dashboards.set_board(db, b.get("board"), enabled=b.get("enabled"), label=b.get("label"),
                                           template_id=b.get("template_id"), user=s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "dashboard board configured", b.get("board"), self.client_ip())
            return self.json({"ok": True, "board": out})
        if path == "/api/logout":
            sessions.end(read_cookie(self.headers.get("Cookie"), SESSION_COOKIE))
            db.audit(s["email"], "sign-out", ip=self.client_ip())
            prov = (db.one("SELECT sso_provider FROM users WHERE email=?", (s["email"],)) or {}).get("sso_provider")
            logout = (oidc.logout_url() if prov == "oidc" and settings.oidc_configured
                      else entra.logout_url() if (prov == "microsoft" or s["kind"] == "tech") and settings.entra_configured else None)
            return self.json({"ok": True, "entra_logout": logout},
                             headers=[("Set-Cookie", cookie(SESSION_COOKIE, "", 0, settings.secure_cookies))])
        if path == "/api/orgs":
            s = self.require(tech=True, write=True)
            name = str(self.body().get("name") or "").strip()[:120]
            if not name:
                raise HttpError(400, "Give the client a name.")
            if db.one("SELECT id FROM orgs WHERE name=?", (name,)):
                raise HttpError(400, "A client with that name already exists.")
            oid = db.run("INSERT INTO orgs (name, created_at) VALUES (?,?)", (name, now()))
            db.audit(s["email"], "client created", name, self.client_ip(), org_id=oid)
            return self.json({"ok": True, "id": oid})
        if m := re.fullmatch(r"/api/orgs/(\d+)/access", path):   # what this client's admins may use: Winbox (off/read/full), site-to-site VPNs
            s = self.require(tech=True, admin=True)
            o = db.one("SELECT * FROM orgs WHERE id=?", (int(m.group(1)),))
            if not o:
                raise HttpError(404, "Client not found.")
            b = self.body()
            wb = b.get("winbox") if b.get("winbox") in ("off", "read", "full") else o["client_winbox"]
            vpn = bool(b["vpn"]) if "vpn" in b else bool(o["client_vpn"])
            ipm = bool(b["ipam"]) if "ipam" in b else bool(o["client_ipam"])
            db.run("UPDATE orgs SET client_winbox=?, client_vpn=?, client_ipam=? WHERE id=?", (wb, int(vpn), int(ipm), o["id"]))
            db.audit(s["email"], "client admin access changed", o["name"], self.client_ip(), org_id=o["id"],
                     detail=f"Winbox: {wb}, site-to-site VPNs: {'on' if vpn else 'off'}, IPAM: {'on' if ipm else 'off'}")
            if wb == "off":   # turning Winbox off closes this client's open sessions straight away
                for x in [x for x in winbox.view({"kind": "client", "org_id": o["id"], "email": ""})]:
                    if db.one("SELECT 1 FROM users WHERE email=? AND kind='client'", (x["user"],)):
                        winbox.close(x["port"], x["user"], True, why="Winbox turned off for the client")
            return self.json({"ok": True})
        if path == "/api/discovered/ignore":   # Discovered: hide a device (by MAC) that isn't one to adopt - or show it again
            s = self.require(tech=True, write=True)
            b = self.body()
            mac = discovered_mod.norm_mac(b.get("mac"))
            if not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", mac):
                raise HttpError(400, "That isn't a MAC address.")
            ign = json.loads(db.setting("discovered_ignore") or "{}")
            label = str(b.get("identity") or "")[:80]
            if b.get("ignore", True):
                ign[mac] = {"by": s["email"], "at": now(), "identity": label}
            else:
                ign.pop(mac, None)
            if len(ign) > 5000:
                raise HttpError(400, "That's too many ignored devices - unignore some first.")
            db.set_setting("discovered_ignore", json.dumps(ign))
            db.audit(s["email"], "discovered device ignored" if b.get("ignore", True) else "discovered device unignored", f"{label} {mac}".strip(), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/adoption/rotate":   # replace the adoption command; old copies stop working
            s = self.require(tech=True, admin=True)
            db.set_setting("enroll_version", int(db.setting("enroll_version", "1")) + 1)
            db.set_setting("enroll_rotated_at", now())
            db.audit(s["email"], "adoption command replaced", ip=self.client_ip())
            return self.json({"ok": True, "command": adoption.command(settings, self.enroll_token())})
        if m := re.fullmatch(r"/api/devices/(\d+)/approve", path):
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            b = self.body()
            org = db.one("SELECT * FROM orgs WHERE id=?", (int(b.get("org_id") or 0),))
            if not org:
                raise HttpError(400, "Pick the client this router belongs to.")
            direct = d["conn_mode"] == "direct"   # reached over your own overlay: no WireGuard key, no peer to add
            if not (d["tunnel_ip"] if direct else d["wg_pubkey"]):
                raise HttpError(400, "This router hasn't registered yet.")
            name = str(b.get("name") or "").strip()[:80]
            if not direct:
                gw = db.one("SELECT name FROM gateways WHERE tunnel_ip=?", (d["tunnel_ip"],))
                if gw:   # adding this peer would take the address away from the gateway (WireGuard gives it to the last one)
                    raise HttpError(409, f"This router was given {d['tunnel_ip']}, which the gateway {gw['name']} already uses. "
                                         "Reject it and run the adoption command on the router again to get a new address.")
                try:
                    wg.add_peer(d["wg_pubkey"], d["tunnel_ip"])
                except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
                    traceback.print_exc()
                    raise HttpError(500, f"Couldn't add this router to TikManager's WireGuard: {str(e).rstrip('. ')}. "
                                         "Nothing was changed; the router is still waiting for approval.") from None
            db.run("""UPDATE devices SET org_id=?, state='adopted', adopted_at=COALESCE(adopted_at, ?), last_poll=NULL,
                      name=CASE WHEN ?<>'' THEN ? ELSE name END, name_custom=CASE WHEN ?<>'' AND ?<>COALESCE(identity, '') THEN 1 ELSE name_custom END,
                      site=? WHERE id=?""",
                   (org["id"], now(), name, name, name, name, str(b.get("site") or d["site"] or "")[:120], d["id"]))
            db.event(d["id"], org["id"], "approved", f"by {s['email']} for {org['name']}")
            db.audit(s["email"], "router approved", d["name"], self.client_ip(), org_id=org["id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/firewall(/keep|/undo)?", path):   # a firewall change, tested like Safe Mode
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online.")
            try:
                if m.group(2):
                    changes = (firewall.keep if m.group(2) == "/keep" else firewall.undo)(d, s["email"])
                    what = "kept" if m.group(2) == "/keep" else "undone"
                    db.event(d["id"], d["org_id"], f"firewall changes {what}", f"{len(changes)} change(s) by {s['email']}")
                    db.audit(s["email"], f"firewall changes {what}", d["name"], self.client_ip(), org_id=d["org_id"], detail="; ".join(changes)[:4000])
                    return self.json({"ok": True, "changes": changes})
                r = firewall.change(d, s["email"], self.body())
            except FirewallError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "firewall rule changed (testing)", d["name"], self.client_ip(), org_id=d["org_id"], detail=r["summary"][:4000])
            if r["first"]:
                db.event(d["id"], d["org_id"], "firewall test started", f"by {s['email']} - undone automatically unless kept")
            return self.json(r)
        if m := re.fullmatch(r"/api/devices/(\d+)/location", path):   # where the router is, for the map
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            b = self.body()
            if b.get("clear"):
                db.run("UPDATE devices SET lat=NULL, lon=NULL, location=NULL, loc_source=NULL WHERE id=?", (d["id"],))
                db.audit(s["email"], "router location cleared", d["name"], self.client_ip(), org_id=d["org_id"])
                return self.json({"ok": True})
            try:
                lat, lon = float(b.get("lat")), float(b.get("lon"))
            except (TypeError, ValueError):
                raise HttpError(400, "Enter the latitude and longitude as numbers (e.g. 37.6872, -97.3301).") from None
            if not (-90 <= lat <= 90 and -180 <= lon <= 180):
                raise HttpError(400, "Latitude must be -90 to 90 and longitude -180 to 180.")
            label = re.sub(r"[\x00-\x1f]", " ", str(b.get("address") or "")).strip()[:200]
            db.run("UPDATE devices SET lat=?, lon=?, location=?, loc_source='manual' WHERE id=?", (round(lat, 6), round(lon, 6), label, d["id"]))
            db.audit(s["email"], "router location set", f"{d['name']}: {label or f'{lat:.4f}, {lon:.4f}'}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if path == "/api/geocode":   # optional address lookup: only what the person typed goes to OpenStreetMap's Nominatim
            s = self.require(tech=True, write=True)
            text = str(self.body().get("q") or "").strip()[:200]
            if len(text) < 3:
                raise HttpError(400, "Type an address or place.")
            return self.json({"results": geocode(text)})
        if m := re.fullmatch(r"/api/devices/(\d+)/rename", path):
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            b = self.body()
            name = str(b.get("name") or "").strip()[:80]
            # blank = follow the router's identity again
            db.run("UPDATE devices SET name=?, name_custom=?, site=? WHERE id=?",
                   (name or d["identity"] or d["name"], 1 if name else 0, str(b.get("site") if "site" in b else d["site"])[:120], d["id"]))
            db.audit(s["email"], "router renamed", f"{d['name']} -> {name or d['identity']}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/ports/(review|apply|keep|undo)", path):   # VLAN / port changes, tested like Safe Mode
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            b = self.body()
            try:
                if m.group(2) == "review":
                    return self.json(ports.review(d, b))
                if m.group(2) == "apply":
                    return self.json(ports.apply(d, s["email"], b))
                changes = ports.keep(d, s["email"]) if m.group(2) == "keep" else ports.undo(d, s["email"])
                return self.json({"ok": True, "changes": changes})
            except PortsError as e:
                raise HttpError(400, str(e)) from None
            except RouterError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/restore/(review|commands|apply|keep|undo)", path):   # sections of a backup, tested like Safe Mode
            s = self.require(tech=True, write=True)   # "config" (roles.RULES) - and it reads the backup, so "backups" too
            if not self.can(s, "backups"):
                raise HttpError(403, "Your role doesn't allow this - it needs both router configuration and backups.")
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            b = self.body()
            try:
                if m.group(2) == "review":
                    return self.json(restore.review(d, b))
                if m.group(2) == "commands":
                    return self.json({"script": restore.commands(d, b)})
                if m.group(2) == "apply":
                    return self.json(restore.apply(d, s["email"], b))
                what = restore.keep(d, s["email"]) if m.group(2) == "keep" else restore.undo(d, s["email"])
                return self.json({"ok": True, "what": what})
            except RestoreError as e:
                raise HttpError(400, str(e)) from None
            except RouterError as e:
                raise HttpError(502, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/meta", path):   # tags and notes (technicians)
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            b = self.body()
            tags = []
            for x in b.get("tags") or []:
                x = re.sub(r"[^\w .+-]", "", str(x)).strip()[:32]
                if x and x.lower() not in {t.lower() for t in tags}:
                    tags.append(x)
            notes = str(b.get("notes") or "")[:4000]
            kind_o = b.get("kind") if b.get("kind") in DEVICE_KINDS else None
            pt = str(b.get("ping_target") or "").strip()[:100]
            if pt and not re.fullmatch(r"[A-Za-z0-9.:_-]{1,100}", pt):
                raise HttpError(400, "The latency target is an IP address or host name.")
            db.run("UPDATE devices SET tags=?, notes=?, kind_override=?, ping_target=? WHERE id=?",
                   (json.dumps(tags[:20]) if tags else None, notes, kind_o, pt or None, d["id"]))
            db.audit(s["email"], "router tags / notes", d["name"], self.client_ip(), detail=f"tags: {', '.join(tags) or '-'}", org_id=d["org_id"])
            return self.json({"ok": True, "tags": tags[:20]})
        if m := re.fullmatch(r"/api/devices/(\d+)/isp", path):   # which interfaces are the router's internet links ([] = automatic)
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            names = {i.get("name") for i in json.loads(d["interfaces"] or "[]")}
            chosen = [str(x)[:64] for x in (self.body().get("ifaces") or []) if str(x) in names][:16]
            db.run("UPDATE devices SET isp_ifaces=?, isp_state=NULL WHERE id=?", (json.dumps(chosen) if chosen else None, d["id"]))
            db.audit(s["email"], "internet links set", f"{d['name']}: {', '.join(chosen) or 'automatic'}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/dhcp/make-static", path):   # convert a dynamic DHCP lease to static
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online.")
            lease_id = str(self.body().get("id") or "").strip()
            if not lease_id:
                raise HttpError(400, "Which lease?")
            try:
                poller.client(d).make_static(lease_id)
            except RouterError as e:
                raise HttpError(502, f"The router didn't accept it: {e}") from None
            db.event(d["id"], d["org_id"], "DHCP lease made static", f"lease {lease_id} by {s['email']}")
            db.audit(s["email"], "DHCP lease made static", f"router {d['identity'] or d['name']}, lease {lease_id}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/dhcp/comment", path):   # set/clear a DHCP lease's comment
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online.")
            lease_id = str(self.body().get("id") or "").strip()
            comment = str(self.body().get("comment") or "").strip()[:200]
            if not lease_id:
                raise HttpError(400, "Which lease?")
            try:
                poller.client(d).set_lease_comment(lease_id, comment)
            except RouterError as e:
                raise HttpError(502, f"The router didn't accept it: {e}") from None
            db.event(d["id"], d["org_id"], "DHCP lease comment", f"lease {lease_id} by {s['email']}")
            db.audit(s["email"], "DHCP lease comment set", f"router {d['identity'] or d['name']}, lease {lease_id}: {comment[:80]}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/cloud-enable", path):   # turn on MikroTik Cloud DDNS so the router gets its <serial>.sn.mynetname.net name
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online.")
            try:
                poller.client(d).cloud_enable()
                info = poller.client(d).cloud_dns()
            except RouterError as e:
                raise HttpError(502, f"The router didn't accept it: {e}") from None
            db.event(d["id"], d["org_id"], "cloud dns", f"MikroTik Cloud DDNS turned on by {s['email']}")
            db.audit(s["email"], "MikroTik Cloud DDNS enabled", f"router {d['identity'] or d['name']}: {info.get('dns_name') or '(name pending)'}", self.client_ip(), org_id=d["org_id"])
            return self.json(info)
        if m := re.fullmatch(r"/api/devices/(\d+)/identity", path):   # change /system identity on the router itself
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            ident = str(self.body().get("identity") or "").strip()
            if not ident or len(ident) > 64 or re.search(r"[\x00-\x1f\x7f\"\\$;{}\[\]]", ident):
                raise HttpError(400, "Use 1-64 characters, without quotes, backslashes, $ ; [ ] { }.")
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online to change its identity.")
            try:
                got = poller.client(d).set_identity(ident) or ident
            except RouterError as e:
                raise HttpError(502, f"The router didn't accept it: {e}") from None
            # TikManager's name follows the identity again (a custom name typed earlier is replaced)
            db.run("UPDATE devices SET identity=?, name=?, name_custom=0 WHERE id=?", (got, got, d["id"]))
            db.event(d["id"], d["org_id"], "identity changed", f"{d['identity'] or d['name']} -> {got} by {s['email']}")
            db.audit(s["email"], "router identity changed", f"{d['identity'] or d['name']} -> {got}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True, "identity": got})
        if m := re.fullmatch(r"/api/devices/(\d+)/snmp", path):   # router page > SNMP: change the service or a community (audited)
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be approved and online to change SNMP.")
            b = self.body()
            op = str(b.get("op") or "").strip()
            cli = poller.client(d)
            who = d["identity"] or d["name"]

            def _addr_ok(a):   # addresses: comma-separated IP / CIDR list (blank = any). Keep it to what SNMP accepts.
                return all(re.fullmatch(r"[0-9a-fA-F:.]+(/\d{1,3})?", x.strip()) for x in str(a).split(",") if x.strip())
            try:
                if op == "service":
                    fields = {}
                    if "enabled" in b:
                        fields["enabled"] = "yes" if b.get("enabled") else "no"
                    for k in ("contact", "location"):
                        if k in b:
                            fields[k] = str(b.get(k) or "")[:100]
                    cli.set_snmp(fields)
                    detail = ", ".join(f"{k}={v}" for k, v in fields.items()) or "no change"
                    db.audit(s["email"], "SNMP settings changed", f"router {who}: {detail}", self.client_ip(), org_id=d["org_id"])
                elif op in ("community-set", "community-add"):
                    name = str(b.get("name") or "").strip()
                    if op == "community-add" and (not name or len(name) > 100):
                        raise HttpError(400, "Give the community a name (1-100 characters).")
                    if name and re.search(r"[\x00-\x1f\x7f\"\\$;{}\[\]]", name):
                        raise HttpError(400, "The name can't contain quotes, backslashes, $ ; [ ] { }.")
                    if "addresses" in b and not _addr_ok(b.get("addresses")):
                        raise HttpError(400, "Addresses must be a comma-separated list of IPs or subnets (e.g. 10.0.0.0/8).")
                    fields = {}
                    for k in ("name", "addresses"):
                        if k in b:
                            fields[k] = str(b.get(k) or "")
                    if "write_access" in b:
                        fields["write-access"] = "yes" if b.get("write_access") else "no"
                    if b.get("disabled") is not None:
                        fields["disabled"] = "yes" if b.get("disabled") else "no"
                    if op == "community-add":
                        cli.add_snmp_community(fields)
                        db.audit(s["email"], "SNMP community added", f"router {who}: {name}", self.client_ip(), org_id=d["org_id"])
                    else:
                        cid = str(b.get("id") or "").strip()
                        if not cid:
                            raise HttpError(400, "Which community?")
                        cli.set_snmp_community(cid, fields)
                        db.audit(s["email"], "SNMP community changed", f"router {who}: {name or cid}", self.client_ip(), org_id=d["org_id"])
                elif op == "community-remove":
                    cid = str(b.get("id") or "").strip()
                    if not cid:
                        raise HttpError(400, "Which community?")
                    cli.remove_snmp_community(cid)
                    db.audit(s["email"], "SNMP community removed", f"router {who}: {cid}", self.client_ip(), org_id=d["org_id"])
                else:
                    raise HttpError(400, "Unknown SNMP operation.")
            except RouterError as e:
                raise HttpError(502, f"The router didn't accept it: {e}") from None
            return self.json(poller.client(d).snmp())
        if m := re.fullmatch(r"/api/devices/(\d+)/move", path):   # fix a router approved under the wrong client
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            org = db.one("SELECT * FROM orgs WHERE id=?", (int(self.body().get("org_id") or 0),))
            if not org:
                raise HttpError(400, "Pick the client to move it to.")
            if d["state"] != "adopted" or org["id"] == d["org_id"]:
                raise HttpError(400, "The router already belongs to that client." if org["id"] == d["org_id"] else "Approve the router first.")
            vpn = db.one("SELECT v.name FROM vpn_sites s JOIN vpns v ON v.id = s.vpn_id WHERE s.device_id=?", (d["id"],))
            if vpn:
                raise HttpError(400, f"Take it out of the site-to-site VPN \"{vpn['name']}\" first - a VPN belongs to one client.")
            old = db.one("SELECT name FROM orgs WHERE id=?", (d["org_id"],))
            # its history moves with it: the router was simply filed under the wrong client
            db.run("UPDATE devices SET org_id=?, itg_config_id=NULL, itg_error=NULL WHERE id=?", (org["id"], d["id"]))
            for table in ("events", "backups", "upgrades"):
                db.run(f"UPDATE {table} SET org_id=? WHERE device_id=?", (org["id"], d["id"]))
            db.event(d["id"], org["id"], "moved", f"from {old['name'] if old else 'no client'} to {org['name']} by {s['email']}")
            db.audit(s["email"], "router moved", f"{d['name']}: {old['name'] if old else '-'} -> {org['name']}", self.client_ip(), org_id=org["id"])
            return self.json({"ok": True})
        if path == "/api/devices/manual":   # add a router reachable over your own network (Netbird etc.) - no WireGuard
            s = self.require(tech=True, write=True)
            if not settings.direct_controller_ip:
                raise HttpError(400, "Set the controller's overlay IP in Admin > Settings before adding routers directly.")
            b = self.body()
            host = str(b.get("ip") or "").strip()
            if not host:
                raise HttpError(400, "Enter the router's address (its IP on your overlay).")
            user, pw = str(b.get("admin_user") or "").strip(), str(b.get("admin_pass") or "")
            if not user:
                raise HttpError(400, "Enter an admin username TikManager can use once to set the router up.")
            port = int(b.get("api_port") or 0) or 80
            tls = int(b.get("api_tls_port") or 0) or None
            if settings.dev:   # dev stands in for a reachable router
                cl, ident, board, serial, ver = SimRouter(0, host), host, "RB5009UG+S+", f"SIMD{secrets.randbelow(10**6):06d}", "7.19.4 (stable)"
            else:
                cl = RouterOS(host, user, pw, port=port, tls_port=tls)
                try:   # prove we can reach it and read who it is, before creating anything
                    res = cl.get("/system/resource") or {}
                    res = res[0] if isinstance(res, list) else res
                    idn = cl.get("/system/identity") or [{}]
                    ident = (idn[0] if isinstance(idn, list) else idn).get("name") or host
                    rb = cl.optional(lambda: cl.get("/system/routerboard")) or {}
                    rb = rb[0] if isinstance(rb, list) else rb
                    board, serial, ver = str(res.get("board-name") or ""), str(rb.get("serial-number") or ""), str(res.get("version") or "")
                except Exception as e:  # noqa: BLE001 - surface the router/connection error to the tech
                    raise HttpError(400, f"Couldn't reach the router at {host} over your network: {str(e)[:200]}")
            d = self.register_router(None, str(ident)[:80], board[:60], serial[:40], ver[:40],
                                     port, conn_mode="direct", mgmt_ip=host)
            try:   # set up the controller-only API user + web service, then forget the admin credential
                cl.provision_direct(settings.direct_controller_ip, derive(KEY, f"router-api:{d['id']}"))
            except Exception as e:  # noqa: BLE001 - roll the record back so a half-set-up router doesn't linger
                db.run("DELETE FROM devices WHERE id=? AND state='pending'", (d["id"],))
                raise HttpError(400, f"Reached the router but couldn't set it up: {str(e)[:200]}")
            db.audit(s["email"], "router added directly (no WireGuard)", f"{ident} at {host}", self.client_ip())
            return self.json({"ok": True, "id": d["id"]})
        if path == "/api/dev/register":   # dev only: stands in for a router running the adoption command
            if not settings.dev:
                raise HttpError(404, "Not found.")
            self.require(tech=True, write=True)
            r = __import__("random").Random()
            self.register_router(base64.b64encode(secrets.token_bytes(32)).decode(),
                                 r.choice(["MikroTik", "Main-Office", "Branch-Router", "Clinic-GW", "Warehouse-AP"]) + f"-{r.randint(1, 99)}",
                                 r.choice(["RB5009UG+S+", "hAP ax3", "CCR2004-16G-2S+", "hEX S"]), f"HG{r.randint(10 ** 7, 10 ** 8 - 1):X}",
                                 "7.19.4 (stable)")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/backup", path):
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            r = backups.run(d["id"], "manual", s["email"])
            db.audit(s["email"], "backup now", d["name"], self.client_ip(), org_id=d["org_id"], detail=r.get("detail", ""))
            return self.json(r, 200 if r.get("ok") else 502)
        if path == "/api/integrations/mail":   # email settings (Microsoft 365 or SMTP)
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                Mailer.validate({**mailer.config(), **{k: str(v).strip() for k, v in b.items() if isinstance(v, str)}})
                integ.save("mail", b)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            mailer._token = (None, 0)
            db.audit(s["email"], "integration settings changed", "Email", self.client_ip())
            return self.json({"ok": True, **integ.public("mail")})
        if path == "/api/integrations/mail/test":   # send a test message
            s = self.require(tech=True, admin=True)
            to = str(self.body().get("to") or s["email"]).strip()
            try:
                mailer.send(to, "TikManager test email", f"This is a test from TikManager ({settings.public_url}), sent by {s['email']}.\n\n"
                                                         "If you can read this, TikManager can send email - alerts and invitations will arrive like this.")
            except MailError as e:
                return self.json({"ok": False, "detail": str(e)})
            db.audit(s["email"], "test email sent", to, self.client_ip())
            return self.json({"ok": True, "detail": f"Sent to {to} - check the inbox (and spam folder)."})
        if path == "/api/integrations/github":   # community script library + the token used to share
            s = self.require(tech=True, admin=True)
            try:
                integ.save("github", self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            library.invalidate()
            db.audit(s["email"], "integration settings changed", "GitHub script library", self.client_ip())
            return self.json({"ok": True, **integ.public("github")})
        if path == "/api/integrations/github/test":
            self.require(tech=True, admin=True)
            try:
                lst = library.listing(refresh=True)
                who = ""
                if integ.configured("github"):
                    who = " Token belongs to " + (library._gh("GET", "/user", auth=True) or {}).get("login", "?") + "."
                return self.json({"ok": True, "detail": f"{len(lst['items'])} scripts in {library.repo}.{who}"})
            except LibraryError as e:
                return self.json({"ok": False, "detail": str(e)})
        if path == "/api/library/import":   # copy a community script into this TikManager's library (never runs it)
            s = self.require(tech=True, write=True)
            try:
                sc = library.get(str(self.body().get("path") or ""), repo=str(self.body().get("repo") or "") or None)
            except LibraryError as e:
                raise HttpError(400, str(e)) from None
            name = sc["name"][:100]
            src = "eworm-de/routeros-scripts" if sc.get("repo") == "eworm-de/routeros-scripts" else "community library"
            desc = (sc["description"] + (f" ({src}, by {sc['author']})" if sc["author"] else f" ({src})"))[:300]
            sid = db.run("INSERT INTO scripts (name, description, body, created_by, created_at, updated_by, updated_at) VALUES (?,?,?,?,?,?,?)",
                         (name, desc, sc["body"][:100000], s["email"], now(), s["email"], now()))
            db.audit(s["email"], "community script imported", name, self.client_ip(), detail=sc["url"])
            return self.json({"ok": True, "id": sid})
        if path == "/api/library/scan":   # secrets in a script before it's shared
            s = self.require(tech=True, write=True)
            names = [o["name"] for o in db.q("SELECT name FROM orgs")]
            return self.json({"findings": script_secrets(str(self.body().get("body") or ""), names)})
        if path == "/api/library/share":   # open a pull request on the community library
            s = self.require(tech=True, write=True)
            b = self.body()
            sc = db.one("SELECT * FROM scripts WHERE id=?", (int(b.get("id") or 0),))
            if not sc:
                raise HttpError(404, "Script not found.")
            name = re.sub(r"[\x00-\x1f]", " ", str(b.get("name") or sc["name"])).strip()[:80]
            desc = re.sub(r"[\x00-\x1f]", " ", str(b.get("description") or sc["description"])).strip()[:300]
            tags = [re.sub(r"[^a-z0-9 -]", "", t.lower()).strip()[:30] for t in str(b.get("tags") or "").split(",") if t.strip()][:8]
            ros = re.sub(r"[^0-9a-z .+-]", "", str(b.get("routeros") or "").lower())[:30]
            body = str(b.get("body") if b.get("body") is not None else sc["body"])[:100000]
            if not name or not desc:
                raise HttpError(400, "Give it a name and a description so others know what it does.")
            findings = script_secrets(body, [o["name"] for o in db.q("SELECT name FROM orgs")])
            if findings and not b.get("confirmed"):
                return self.json({"ok": False, "findings": findings}, 409)
            try:
                url = library.share(name, desc, tags, ros, body)
            except LibraryError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "script shared to the community library", name, self.client_ip(), detail=url or "")
            return self.json({"ok": True, "url": url})
        if m := re.fullmatch(r"/api/integrations/(cw|itg)", path):
            s = self.require(tech=True, admin=True)
            try:
                integ.save(m.group(1), self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "integration settings changed", {"cw": "ConnectWise PSA", "itg": "IT Glue"}[m.group(1)], self.client_ip())
            return self.json({"ok": True, **integ.public(m.group(1))})
        if m := re.fullmatch(r"/api/integrations/(cw|itg)/test", path):
            self.require(tech=True, admin=True)
            try:
                return self.json({"ok": True, "detail": integ.cw_test() if m.group(1) == "cw" else integ.itg_test()})
            except IntegrationError as e:
                return self.json({"ok": False, "detail": str(e)})
        if path == "/api/net/accounts":   # add / change a UniFi, UISP or EnGenius connection {id?, kind, name, url, key, org_id, trust_cert}
            s = self.require(tech=True, admin=True)
            b = self.body()
            org = db.one("SELECT id, name FROM orgs WHERE id=?", (int(b.get("org_id") or 0),)) if b.get("org_id") else None
            if b.get("org_id") and not org:
                raise HttpError(400, "Client not found.")
            try:
                aid = unifi.save(int(b["id"]) if b.get("id") else None, str(b.get("kind") or ""), b.get("name"), b.get("url"),
                                 str(b.get("key") or "").strip(), org["id"] if org else None, bool(b.get("trust_cert")))
            except (ValueError, NetError) as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "UniFi / UISP / EnGenius connection saved", str(b.get("name") or b.get("kind")), self.client_ip(), org_id=org["id"] if org else None,
                     detail=f"{b.get('kind')}{' ' + str(b.get('url')) if b.get('url') else ''}, {'client ' + org['name'] if org else 'MSP account'}"
                            f"{', certificate pinned' if b.get('trust_cert') else ''}")
            threading.Thread(target=unifi.sync, args=(s["email"], aid), daemon=True, name="net-sync-now").start()
            return self.json({"ok": True, "id": aid})
        if m := re.fullmatch(r"/api/net/accounts/(\d+)/(test|sync|delete)", path):
            s = self.require(tech=True, admin=m.group(2) != "sync")
            a = db.one("SELECT * FROM net_accounts WHERE id=?", (int(m.group(1)),))
            if not a:
                raise HttpError(404, "Connection not found.")
            if m.group(2) == "delete":
                unifi.delete(a["id"])
                db.audit(s["email"], "UniFi / UISP / EnGenius connection removed", a["name"], self.client_ip(), org_id=a["org_id"])
                return self.json({"ok": True})
            if m.group(2) == "test":
                try:
                    return self.json({"ok": True, "detail": unifi.test(a["id"])})
                except NetError as e:
                    return self.json({"ok": False, "detail": str(e)})
            res = unifi.sync(s["email"], a["id"])
            return self.json({"ok": True, "last": (res or [None])[0]})
        if m := re.fullmatch(r"/api/net/accounts/(\d+)/local-key", path):   # {host, key}: local API key for one console
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                r = unifi.set_local_key(int(m.group(1)), str(b.get("host") or ""), str(b.get("key") or ""))
            except NetError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "UniFi local console key " + ("saved" if r["key_set"] else "cleared"),
                     r["host"], self.client_ip())   # the key itself is never logged
            return self.json({"ok": True, **r})
        if path == "/api/unifi/sync":   # read every connection now
            s = self.require(tech=True)
            return self.json({"ok": True, "results": unifi.sync(s["email"]) or []})
        if path == "/api/unifi/assign":   # {site, org_id|null}: which client a UniFi site belongs to
            s = self.require(tech=True, write=True)
            b = self.body()
            site = db.one("SELECT s.*, a.org_id AS account_org FROM net_sites s JOIN net_accounts a ON a.id = s.account_id WHERE s.id=?", (str(b.get("site") or ""),))
            if not site:
                raise HttpError(404, "Site not found.")
            if site["account_org"]:
                raise HttpError(400, "This site comes from a client's own connection - everything in it belongs to that client.")
            if b.get("org_id") == "auto":   # back to automatic matching (public IP, then name) at the next sync
                db.run("UPDATE net_sites SET org_manual=0, org_id=NULL, matched=NULL WHERE id=?", (site["id"],))   # decided afresh
                db.audit(s["email"], "UniFi / UISP / EnGenius site set to automatic matching", site["name"], self.client_ip(), org_id=site["org_id"])
                threading.Thread(target=unifi.sync, args=(s["email"], site["account_id"]), daemon=True, name="net-sync-now").start()
                return self.json({"ok": True})
            org = db.one("SELECT id, name FROM orgs WHERE id=?", (int(b.get("org_id") or 0),)) if b.get("org_id") else None
            if b.get("org_id") and not org:
                raise HttpError(400, "Client not found.")
            db.run("UPDATE net_sites SET org_id=?, org_manual=1, matched=? WHERE id=?", (org["id"] if org else None, f"chosen by {s['email']}", site["id"]))
            db.audit(s["email"], "UniFi / UISP / EnGenius site assigned", f"{site['name']} -> {org['name'] if org else 'no client'}", self.client_ip(),
                     org_id=org["id"] if org else site["org_id"])
            return self.json({"ok": True})
        if path == "/api/integrations/cw/link":   # {cw_id, org_id} links; {cw_id} alone imports the company as a new client
            s = self.require(tech=True, admin=True)
            b = self.body()
            cw_id = int(b.get("cw_id") or 0)
            try:
                company = next((c for c in integ.cw_companies() if c["id"] == cw_id), None)
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
            if not company:
                raise HttpError(400, "That company wasn't found in ConnectWise PSA.")
            if db.one("SELECT id FROM orgs WHERE cw_id=?", (cw_id,)):
                raise HttpError(400, "That company is already linked.")
            if b.get("org_id"):
                org = db.one("SELECT * FROM orgs WHERE id=?", (int(b["org_id"]),))
                if not org:
                    raise HttpError(400, "Client not found.")
                db.run("UPDATE orgs SET cw_id=?, source='cw' WHERE id=?", (cw_id, org["id"]))
                db.audit(s["email"], "client linked to ConnectWise", f"{org['name']} = {company['name']}", self.client_ip(), org_id=org["id"])
            else:
                if db.one("SELECT id FROM orgs WHERE name=?", (company["name"],)):
                    raise HttpError(400, "A client with that name already exists - link it instead.")
                oid = db.run("INSERT INTO orgs (name, created_at, cw_id, source) VALUES (?,?,?,'cw')", (company["name"][:120], now(), cw_id))
                db.audit(s["email"], "client imported from ConnectWise", company["name"], self.client_ip(), org_id=oid)
            return self.json({"ok": True})
        if path == "/api/integrations/cw/unlink":
            s = self.require(tech=True, admin=True)
            org = db.one("SELECT * FROM orgs WHERE id=?", (int(self.body().get("org_id") or 0),))
            if org:
                db.run("UPDATE orgs SET cw_id=NULL, source='manual' WHERE id=?", (org["id"],))
                db.audit(s["email"], "client unlinked from ConnectWise", org["name"], self.client_ip(), org_id=org["id"])
            return self.json({"ok": True})
        if path == "/api/integrations/itg/link":   # {org_id, itg_id} - a blank itg_id unlinks
            s = self.require(tech=True, admin=True)
            b = self.body()
            org = db.one("SELECT * FROM orgs WHERE id=?", (int(b.get("org_id") or 0),))
            if not org:
                raise HttpError(400, "Client not found.")
            itg_id = str(b.get("itg_id") or "").strip()
            try:
                known = not itg_id or any(o["id"] == itg_id for o in integ.itg_lookups()["orgs"])
            except IntegrationError as e:
                raise HttpError(502, str(e)) from None
            if not known:
                raise HttpError(400, "That IT Glue organization wasn't found.")
            db.run("UPDATE orgs SET itg_id=? WHERE id=?", (itg_id or None, org["id"]))
            if not itg_id:
                db.run("UPDATE devices SET itg_config_id=NULL, itg_error=NULL WHERE org_id=?", (org["id"],))
            db.audit(s["email"], "client linked to IT Glue" if itg_id else "client unlinked from IT Glue", org["name"], self.client_ip(), org_id=org["id"])
            return self.json({"ok": True})
        if path == "/api/integrations/itg/sync":   # document every linked router in IT Glue now (background)
            s = self.require(tech=True, admin=True)
            if not integ.configured("itg"):
                raise HttpError(400, "Set up IT Glue first.")
            if not integ.sync_state.get("running"):
                threading.Thread(target=integ.itg_sync, args=(settings.public_url,), daemon=True, name="itg-sync").start()
                db.audit(s["email"], "IT Glue sync started", ip=self.client_ip())
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/vpn-reconnect", path):   # reconnect one VPN found on the router
            s = self.require_vpn(write=True)
            if not router_act_limit.allow(s["email"]):
                raise HttpError(429, "That's a lot of reconnects - wait a few minutes.")
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be online.")
            want = str(self.body().get("rid") or "")
            t = next((t for t in vpninv.normalize(json.loads(d.get("vpn_inv") or "null") or {}) if t.get("rid") == want), None)
            if not t:   # only something the inventory saw on this router - a request can't toggle anything else
                raise HttpError(400, "That VPN isn't in this router's list - read the routers again.")
            ref = json.loads(t["rid"])
            if ref["menu"] not in vpninv.RECONNECT_MENUS:
                raise HttpError(400, "That kind of VPN can't be reconnected from here.")
            try:
                n = poller.client(d).tunnel_reconnect(ref["menu"], ref["match"])
            except RouterError as e:
                raise HttpError(502, f"The router didn't do it: {e}") from None
            db.audit(s["email"], "vpn reconnected", d["name"], self.client_ip(), org_id=d["org_id"], detail=f"{t['kind']} {t['name']}")
            db.event(d["id"], d["org_id"], "vpn", f"{t['kind']} \"{t['name']}\" reconnected by {s['email']}")
            threading.Timer(15, lambda: poller.collect_vpns(d)).start()   # re-read once it has had time to come back
            return self.json({"ok": True, "count": n, "note": "" if n else "It wasn't connected - the router keeps trying on its own."})
        if (path == "/api/vpns" or path.startswith("/api/vpns/")) and not settings.managed_vpn:   # every managed-VPN change
            raise HttpError(404, MANAGED_VPN_OFF)
        if m := re.fullmatch(r"/api/vpns/(\d+)/reconnect", path):   # reconnect a TikManager VPN at one site (or every site)
            s = self.require_vpn(write=True)
            if not router_act_limit.allow(s["email"]):
                raise HttpError(429, "That's a lot of reconnects - wait a few minutes.")
            v = self.vpn_for(s, m.group(1))
            did = int(self.body().get("device_id") or 0)
            sites = db.q("SELECT d.* FROM vpn_sites s JOIN devices d ON d.id = s.device_id WHERE s.vpn_id=? AND s.state='applied'"
                         + (" AND d.id=?" if did else ""), (v["id"], did) if did else (v["id"],))
            if not sites:
                raise HttpError(400, "Nothing to reconnect - the VPN isn't applied at that site.")
            done, errs = [], []
            for d in sites:
                try:
                    if not d["online"]:
                        raise RouterError("offline")
                    poller.client(d).vpn_reconnect()
                    done.append(d["name"])
                except RouterError as e:
                    errs.append(f"{d['name']}: {e}")
            db.audit(s["email"], "vpn reconnected", v["name"], self.client_ip(), org_id=v["org_id"], detail=", ".join(done) + (f"; failed: {'; '.join(errs)}" if errs else ""))
            if not done:
                raise HttpError(502, "; ".join(errs))
            return self.json({"ok": True, "done": done, "errors": errs})
        if m := re.fullmatch(r"/api/devices/(\d+)/ra/cloud", path):   # use the router's IP Cloud DNS name as the address
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            try:
                r = remote.use_cloud(d["id"], s["email"])
            except RaError as e:
                raise HttpError(400, str(e)) from None
            return self.json({"ok": True, **r})
        if m := re.fullmatch(r"/api/devices/(\d+)/ra/users/(\d+)/link", path):   # a fresh one-time link for a waiting config
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            try:
                return self.json({"ok": True, **remote.new_link(d["id"], int(m.group(2)), s["email"])})
            except RaError as e:
                raise HttpError(400, str(e)) from None
        if m := re.fullmatch(r"/api/devices/(\d+)/ra/users/(\d+)/(disable|enable|expiry|access)", path):   # off / on, expiry, access
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            try:
                if m.group(3) == "expiry":
                    remote.set_expiry(d["id"], int(m.group(2)), self.body().get("date"), s["email"])
                elif m.group(3) == "access":
                    remote.set_access(d["id"], int(m.group(2)), self.body().get("access"), s["email"])
                else:
                    remote.set_disabled(d["id"], int(m.group(2)), m.group(3) == "disable", s["email"])
            except RaError as e:
                raise HttpError(400, str(e)) from None
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/ra(?:/(remove|users|users/(\d+)/revoke))?", path):   # remote access changes
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if not router_act_limit.allow(s["email"]):
                raise HttpError(429, "That's a lot of router changes - wait a few minutes.")
            try:
                if m.group(2) == "remove":
                    remote.remove(d["id"], s["email"])
                elif m.group(2) == "users":
                    b = self.body()
                    return self.json({"ok": True, **remote.add_user(d["id"], b.get("name"), s["email"], b.get("expires"), b.get("access"))})
                elif m.group(3):
                    remote.revoke(d["id"], int(m.group(3)), s["email"])
                else:
                    remote.setup(d["id"], self.body(), s["email"])
            except RaError as e:
                raise HttpError(400, str(e)) from None
            return self.json({"ok": True, **remote.info(d["id"])})
        if m := re.fullmatch(r"/api/devices/(\d+)/flows", path):   # {on, sample}: turn the Flows pilot on / off, or {sample}: change sampling
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            b = self.body()
            on = bool(b.get("on"))
            try:
                sample = int(b.get("sample") or 1)
            except (TypeError, ValueError):
                raise HttpError(400, "Pick how much to sample.") from None
            if (on or "on" not in b) and not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                if "on" not in b:
                    if not d.get("flows_on"):
                        raise ValueError("Flows is off on this router.")
                    flowlog.set_sample(d, sample, f" - by {s['email']}")
                    db.audit(s["email"], f"flows sampling 1 in {sample}", d["name"], self.client_ip())
                    return self.json({"ok": True})
                flowlog.enable(d, sample) if on else flowlog.disable(d)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            except RouterError as e:
                raise HttpError(502, str(e)) from None
            db.audit(s["email"], "flows turned " + ("on" if on else "off"), d["name"], self.client_ip())
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/logging", path):   # Logs tab: which RouterOS topics this router forwards to us
            s = self.require(tech=True, write=True, perm="config")
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(400, "The router is offline.")
            topics = [str(t) for t in (self.body().get("topics") or [])][:12]
            try:
                applied = poller.client(d).set_log_forwarding(controller_ip_for(d), settings.syslog_port, d["tunnel_ip"], topics)
            except RouterError as e:
                raise HttpError(502, str(e)) from None
            shown = ", ".join(applied) or "none"
            db.audit(s["email"], f"log forwarding set: {shown}", d["name"], self.client_ip(), org_id=d["org_id"])
            db.event(d["id"], d["org_id"], "log forwarding", f"{s['email']} set forwarded log topics to {shown}.")
            return self.json({"ok": True, "topics": applied})
        if m := re.fullmatch(r"/api/devices/(\d+)/logging/memory", path):   # Logs tab: how many lines the router keeps itself
            s = self.require(tech=True, write=True, perm="config")
            d = self.device_for(s, m.group(1))
            try:
                n = int(self.body().get("lines"))
            except (TypeError, ValueError):
                n = 0
            if not 100 <= n <= 65535:
                raise HttpError(400, "Lines kept must be 100 - 65535.")
            if not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                poller.client(d).set_memory_lines(n)
            except RouterError as e:
                raise HttpError(502, str(e)) from None
            db.audit(s["email"], f"log lines kept on router set to {n}", d["name"], self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/tls-trust", path):   # {fp}: trust the router's new HTTPS certificate (the one shown)
            s = self.require(tech=True, perm="config")
            d = self.device_for(s, m.group(1))
            fp = str(self.body().get("fp") or "")
            if not d.get("api_tls_new") or fp != d["api_tls_new"]:
                raise HttpError(400, "That isn't the certificate the router presented - reload the page.")
            db.run("UPDATE devices SET api_tls_fp=?, api_tls_new=NULL WHERE id=?", (fp, d["id"]))
            db.audit(s["email"], "router HTTPS certificate trusted", d["name"], self.client_ip(), org_id=d["org_id"], detail=f"{d.get('api_tls_fp')} -> {fp}")
            db.event(d["id"], d["org_id"], "https certificate trusted", f"{s['email']} trusted the new HTTPS certificate (SHA-256 {fp}).")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/bgp-check", path):   # BGP card > Check now
            s = self.require(tech=True)
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(400, "The router is offline.")
            r = poller.check_bgp(d)
            return self.json({"ok": True, "bgp_state": json.loads(r["bgp_state"] or "null"), "bgp_at": r["bgp_at"]})
        if m := re.fullmatch(r"/api/devices/(\d+)/ospf-forget", path):   # Routing tab > Stop watching an OSPF neighbor that's gone for good
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            gone = poller.forget_ospf(d, str(self.body().get("key") or "")[:300])
            if not gone:
                raise HttpError(400, "That neighbor isn't on the list any more, or it's connected again - refresh the page.")
            db.audit(s["email"], "OSPF neighbor no longer watched", d["name"], self.client_ip(), org_id=d["org_id"], detail=f"{gone['id']} on {gone.get('iface')}")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/mgmt-https", path):   # {on: true} switch TikManager to HTTPS; {on: false} back to HTTP
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if self.body().get("on"):
                if not d["online"]:
                    raise HttpError(400, "The router is offline.")
                bk = backups.run(d["id"], "pre-https", s["email"])
                if not bk.get("ok"):
                    raise HttpError(400, f"Not changed - the backup failed ({bk.get('detail')}).")
                try:
                    msg = switch_https(d, s["email"])
                except RouterError as e:
                    raise HttpError(400, str(e)) from None
                db.audit(s["email"], "management https", d["name"], self.client_ip(), org_id=d["org_id"])
                poller.collect_vpns(db.one("SELECT * FROM devices WHERE id=?", (d["id"],)))
                return self.json({"ok": True, "message": msg})
            db.run("UPDATE devices SET api_tls_port=NULL, api_tls_fp=NULL, api_tls_new=NULL WHERE id=?", (d["id"],))   # nothing changes on the router
            db.audit(s["email"], "management http", d["name"], self.client_ip(), org_id=d["org_id"])
            db.event(d["id"], d["org_id"], "management https", f"TikManager switched back to HTTP for this router (by {s['email']})")
            return self.json({"ok": True, "message": "TikManager uses HTTP for this router again (www-ssl was left as it is)."})
        if path == "/api/exceptions":   # accept a finding on one router: {device_id, key: "hd:<title>" | "cc:<check>", reason}
            s = self.require(tech=True, write=True)
            b = self.body()
            d = self.device_for(s, b.get("device_id"))
            key, reason = str(b.get("key") or "")[:200], str(b.get("reason") or "").strip()[:500]
            if not (key.startswith("hd:") or (key.startswith("cc:") and key[3:] in compliance.CHECKS)):
                raise HttpError(400, "Not something that can be accepted.")
            if len(reason) < 5:
                raise HttpError(400, "Give the reason (it goes in the compliance report) - e.g. \"FTP backs up the switches; port 21 is blocked from the internet\".")
            db.run("INSERT INTO exceptions (device_id, key, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?) "
                   "ON CONFLICT (device_id, key) DO UPDATE SET reason=excluded.reason, created_by=excluded.created_by, created_at=excluded.created_at",
                   (d["id"], key, reason, s["email"], time.time()))
            db.audit(s["email"], "finding accepted", f"{d['name']}: {key[3:]} - {reason}", self.client_ip(), org_id=d["org_id"])
            db.event(d["id"], d["org_id"], "finding accepted", f"{key[3:]}: {reason} (by {s['email']})")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/exceptions/(\d+)/delete", path):
            s = self.require(tech=True, write=True)
            e = db.one("SELECT * FROM exceptions WHERE id=?", (int(m.group(1)),))
            if not e:
                raise HttpError(404, "Already removed.")
            d = self.device_for(s, e["device_id"])
            db.run("DELETE FROM exceptions WHERE id=?", (e["id"],))
            db.audit(s["email"], "finding acceptance removed", f"{d['name']}: {e['key'][3:]}", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/health-dash/fix/([\w-]+)/dismiss", path):   # Dismiss: the finished job's box stays closed
            s = self.require(tech=True)
            j = FIX_JOBS.get(m.group(1))
            if j and j["user"] == s["email"]:
                j["dismissed"] = True
            return self.json({"ok": True})
        if path == "/api/health-dash/fix":   # one-click fixes: [{device_id, fix}] -> a background job the page follows
            s = self.require(tech=True, write=True)
            items, rows = [], {}
            for it in (self.body().get("items") or [])[:300]:
                fix = str(it.get("fix") or "")
                try:
                    d = self.device_for(s, it.get("device_id"))
                except HttpError as e:
                    items.append({"device_id": it.get("device_id"), "router": "?", "org": "", "fix": fix, "state": "failed", "detail": str(e)})
                    continue
                rows[d["id"]] = d
                try:
                    extra = healthdash.clean_extra(it.get("extra")) if fix == "www_tm" else []
                except ValueError:
                    raise HttpError(400, f"Not an address or network: {it.get('extra')}") from None
                items.append({"device_id": d["id"], "router": d["name"], "org": "", "fix": fix, "state": "queued", "detail": "", "extra": extra})
            job = {"id": secrets.token_urlsafe(8), "user": s["email"], "started": time.time(), "finished": None, "items": items,
                   "label": healthdash.FIXES[items[0]["fix"]][0] if items and items[0]["fix"] in healthdash.FIXES else "Fix"}
            with FIX_LOCK:
                for k in [k for k, j in FIX_JOBS.items() if time.time() - j["started"] > 3600]:
                    FIX_JOBS.pop(k)
                FIX_JOBS[job["id"]] = job
            ip = self.client_ip()

            def one(it):
                def st(state, detail=""):
                    it["state"], it["detail"], it["since"] = state, detail, time.time()
                d, fix = rows.get(it["device_id"]), it["fix"]
                if it["state"] != "queued":
                    return
                if fix not in healthdash.FIXES:
                    return st("failed", "Not a one-click fix.")
                d = db.one("SELECT * FROM devices WHERE id=?", (d["id"],)) or d   # fresh: online, latest settings read
                if not d["online"]:
                    return st("failed", "The router is offline.")
                # only when the finding is really there (so the button can't be used to change anything else)
                if not any(f.get("fix_id") == fix for f in healthdash.build([d], {}, {}, time.time())):
                    return st("done", "Already fixed.")
                st("backup", "Backing up…")
                bk = backups.run(d["id"], "pre-fix", s["email"])
                if not bk.get("ok"):
                    return st("failed", f"Not changed - the backup failed ({bk.get('detail')}).")
                if fix == "use_https":
                    try:
                        st("applying", "Setting up HTTPS (a new certificate can take a minute on small routers)…")
                        cl = poller.client(d)
                        msg = switch_https(d, s["email"], cl)
                        poller.collect_vpns(db.one("SELECT * FROM devices WHERE id=?", (d["id"],)))
                    except RouterError as e:
                        return st("failed", str(e))
                    db.audit(s["email"], "management https", d["name"], ip, org_id=d["org_id"])
                    return st("done", msg)
                try:
                    st("applying", "Changing the setting…")
                    inv = json.loads(d.get("vpn_inv") or "null") or {}
                    cl = poller.client(d)
                    path_, body = healthdash.fix_request(fix, inv, it.get("extra"))
                    if fix == "www_off":   # HTTP is TikManager's fallback - only drop it if a full backup works over HTTPS alone
                        st("checking", "Checking a backup works over HTTPS alone…")
                        try:
                            cl.tls_only = True
                            cl.export(sensitive=True)
                        except RouterError as e:
                            return st("failed", f"Kept WebFig over HTTP on: a backup over HTTPS alone didn't work ({e}) - HTTP is what keeps "
                                                "this router's backups working. Nothing was changed.")
                        finally:
                            cl.tls_only = False
                        st("applying", "Changing the setting…")
                    undo = healthdash.fix_undo(fix, inv) if fix in healthdash.GUARDED else None
                    if undo:   # it touches how TikManager reaches the router: arm an undo on the router first
                        cl.undo_arm(GUARD_UNDO, undo + f'\n/system scheduler remove [find name="{GUARD_UNDO}"]\n/system script remove [find name="{GUARD_UNDO}"]', delay="2m")
                    try:
                        cl.post(path_, body)
                    except RouterError as e:   # a known refusal with a known way round it (healthdash.fix_retry), else give up
                        alt = healthdash.fix_retry(fix, e, body)
                        if not alt:
                            raise
                        st("applying", "Changing the setting (second try)…")
                        cl.post(*alt)
                    st("checking", "Re-checking…")
                    if undo:
                        try:
                            cl.reachable()   # still reachable over the tunnel?
                        except RouterError:
                            return st("failed", "TikManager couldn't reach the router after the change - the router puts the old setting back "
                                                "by itself within 2 minutes. Nothing else to do.")
                        cl.undo_cancel(GUARD_UNDO)
                    poller.collect_vpns(d, cl)   # re-read, so the dashboard shows the result straight away
                except (RouterError, ValueError) as e:
                    return st("failed", f"The router refused it: {e}")
                label = healthdash.FIXES[fix][0]
                db.event(d["id"], d["org_id"], "security fix", f"{label} (by {s['email']}, backed up first)")
                db.audit(s["email"], "security fix", f"{d['name']}: {label}", ip, org_id=d["org_id"])
                st("done", "Fixed.")

            def run():
                from concurrent.futures import ThreadPoolExecutor
                try:
                    with ThreadPoolExecutor(6) as ex:
                        list(ex.map(one, items))
                except Exception:  # noqa: BLE001 - never leave the job "running"
                    traceback.print_exc()
                for it in items:
                    if it["state"] not in ("done", "failed"):
                        it["state"], it["detail"] = "failed", "Stopped unexpectedly - check the server log."
                job["finished"] = time.time()

            threading.Thread(target=run, daemon=True, name="health-fix").start()
            return self.json({"ok": True, "job": job["id"]})
        if path == "/api/vpn-inventory/refresh":   # re-read the VPNs on some routers (or every online one) now
            s = self.require_vpn()
            if s["kind"] == "client" and not router_act_limit.allow(s["email"]):
                raise HttpError(429, "The routers were just read - wait a few minutes.")
            ids = [int(x) for x in (self.body().get("device_ids") or []) if str(x).isdigit()]
            where, args = self.org_scope(s)
            rows = [self.device_for(s, i) for i in ids] if ids else db.q(f"SELECT * FROM devices WHERE state='adopted' AND online=1 AND {where}", args)
            if len(rows) <= 2:
                return self.json({"ok": True, "done": sum(1 for d in rows if poller.collect_vpns(d))})
            threading.Thread(target=lambda: [poller.collect_vpns(d) for d in rows], daemon=True, name="vpn-inventory").start()
            return self.json({"ok": True, "background": True, "count": len(rows)})
        if path == "/api/vpns":   # create / update; {apply: true} applies right away
            s = self.require_vpn(write=True)
            b = self.body()
            if b.get("id"):
                self.vpn_for(s, b["id"])   # a client admin can only change their own organization's VPNs
            try:
                org_id = (self.active_org(s) or (s.get("org_ids") or [s["org_id"]])[0]) if s["kind"] == "client" else int(b.get("org_id") or 0)
                sites = [{"device_id": int(x["device_id"]), "subnets": [str(n) for n in x.get("subnets") or []][:50]} for x in (b.get("sites") or [])[:250]]
                name = str(b.get("name") or "").strip()[:80] or "Site-to-site VPN"
                vid = vpns.save(int(b["id"]) if b.get("id") else None, org_id, name, int(b.get("hub_device_id") or 0),
                                str(b.get("endpoint") or "").strip()[:120], int(b.get("port") or 13232), str(b.get("tunnel_net") or "").strip(), sites, s["email"])
            except (VpnError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid VPN settings.") from None
            db.audit(s["email"], "vpn saved", name, self.client_ip(), org_id=org_id, detail=f"{len(sites)} routers")
            if b.get("apply"):
                vpns.apply(vid, s["email"])
            return self.json({"ok": True, "id": vid})
        if m := re.fullmatch(r"/api/vpns/(\d+)/(apply|disable|delete)", path):
            s = self.require_vpn(write=True)
            v = self.vpn_for(s, m.group(1))
            act = m.group(2)
            if act == "delete" and v["status"] in ("draft", "disabled") and not db.one(
                    "SELECT 1 FROM vpn_sites WHERE vpn_id=? AND state IN ('applied','failed','removing')", (v["id"],)):
                db.run("DELETE FROM vpns WHERE id=?", (v["id"],))   # never applied (or already removed): nothing on the routers
                db.audit(s["email"], "vpn deleted", v["name"], self.client_ip(), org_id=v["org_id"])
                return self.json({"ok": True, "deleted": True})
            started = vpns.apply(v["id"], s["email"]) if act == "apply" else vpns.disable(v["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This VPN is busy - wait for the current change to finish.")
            db.audit(s["email"], f"vpn {act} started", v["name"], self.client_ip(), org_id=v["org_id"])
            return self.json({"ok": True})
        # --- Wizards > WireGuard Builder (technicians) ---
        if path == "/api/wg-builds":   # create / update; {apply: true} applies right away
            s = self.require(tech=True, write=True)
            b = self.body()
            if b.get("id") and not db.one("SELECT 1 FROM wg_builds WHERE id=?", (int(b["id"]),)):
                raise HttpError(404, "Build not found.")
            build = {"org_id": int(b.get("org_id") or 0), "name": str(b.get("name") or "").strip()[:80] or "WireGuard tunnel",
                     "hub_device_id": int(b.get("hub_device_id") or 0), "hub_iface": str(b.get("hub_iface") or "").strip()[:60],
                     "hub_iface_existing": bool(b.get("hub_iface_existing")), "hub_tunnel_ip": str(b.get("hub_tunnel_ip") or "").strip(),
                     "hub_pubkey": str(b.get("hub_pubkey") or "").strip() or None, "client_device_id": int(b.get("client_device_id") or 0),
                     "client_iface": str(b.get("client_iface") or "").strip()[:60], "client_tunnel_ip": str(b.get("client_tunnel_ip") or "").strip(),
                     "port": int(b.get("port") or 13232), "endpoint": str(b.get("endpoint") or "").strip()[:120],
                     "hub_subnets": [str(n) for n in (b.get("hub_subnets") or [])][:50], "client_subnets": [str(n) for n in (b.get("client_subnets") or [])][:50],
                     "routing": str(b.get("routing") or "static").strip(), "bgp_type": str(b.get("bgp_type") or "").strip() or None,
                     "hub_as": int(b.get("hub_as")) if str(b.get("hub_as") or "").strip() else None,
                     "client_as": int(b.get("client_as")) if str(b.get("client_as") or "").strip() else None}
            try:
                bid = wgbuilds.save(int(b["id"]) if b.get("id") else None, build, s["email"])
            except (WgError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid build settings.") from None
            db.audit(s["email"], "wg build saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                wgbuilds.apply(bid, s["email"])
            return self.json({"ok": True, "id": bid})
        if m := re.fullmatch(r"/api/wg-builds/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            b = db.one("SELECT * FROM wg_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Build not found.")
            act = m.group(2)
            if act == "delete" and b["status"] in ("draft", "disabled"):   # nothing on the routers (never applied, or already removed)
                db.run("DELETE FROM wg_builds WHERE id=?", (b["id"],))
                db.audit(s["email"], "wg build deleted", b["name"], self.client_ip(), org_id=b["org_id"])
                return self.json({"ok": True, "deleted": True})
            started = wgbuilds.apply(b["id"], s["email"]) if act == "apply" else wgbuilds.disable(b["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This build is busy - wait for the current change to finish.")
            db.audit(s["email"], f"wg build {act} started", b["name"], self.client_ip(), org_id=b["org_id"])
            return self.json({"ok": True})
        if path == "/api/wg-builds/adopt":   # import an existing WireGuard tunnel (adopt in place - tags the peers/routes)
            s = self.require(tech=True, write=True)
            b = self.body()
            try:
                bid = wgbuilds.adopt({"name": str(b.get("name") or "").strip()[:80],
                                      "hub_device_id": int(b.get("hub_device_id") or 0), "hub_iface": str(b.get("hub_iface") or "").strip()[:60],
                                      "client_device_id": int(b.get("client_device_id") or 0), "client_iface": str(b.get("client_iface") or "").strip()[:60]},
                                     s["email"])
            except (WgError, RouterError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Couldn't import that tunnel.") from None
            return self.json({"ok": True, "id": bid})
        # --- Diagnostics (technicians) ---
        if path == "/api/diag/traffic":   # start a Traffic Watch (torch) run
            s = self.require(tech=True, write=True)
            b = self.body()
            d = self.device_for(s, int(b.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            rid = diag.start_torch(d, str(b.get("iface") or "").strip()[:40], int(b.get("minutes") or 2),
                                   str(b.get("filter") or "").strip()[:60], s["email"])
            db.audit(s["email"], "diagnostics traffic watch", d["name"], self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True, "id": rid})
        if path == "/api/diag/link":   # start a Link test (router-to-router bandwidth-test)
            s = self.require(tech=True, write=True)
            b = self.body()
            init = self.device_for(s, int(b.get("initiator_id") or 0))
            tgt = self.device_for(s, int(b.get("target_id") or 0))
            if init["id"] == tgt["id"]:
                raise HttpError(400, "Pick two different routers.")
            if not init["online"] or not tgt["online"]:
                raise HttpError(409, "Both routers must be online.")
            addr = str(b.get("target_addr") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9.:_-]{1,100}", addr):   # IP or host name the initiator can reach; no spaces/quotes (script-safe)
                raise HttpError(400, "Enter the target router's address (an IP or host name the initiating router can reach).")
            rid = diag.start_link(init, tgt, addr, str(b.get("direction") or "receive"), s["email"])
            db.audit(s["email"], "diagnostics link test", f"{init['name']} -> {tgt['name']}", self.client_ip(), org_id=init["org_id"])
            return self.json({"ok": True, "id": rid})
        if path in ("/api/diag/trace", "/api/diag/bgpcheck"):   # Traceroute to an address / BGP Config Checker (read-only)
            s = self.require(tech=True, write=True)
            b = self.body()
            d = self.device_for(s, int(b.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            if path.endswith("/trace"):
                try:
                    opts = trace_options(b)
                    rid = tracer.start(d, b.get("target"), s["email"], opts)
                except TraceError as e:
                    raise HttpError(400, str(e)) from None
                db.audit(s["email"], "diagnostics traceroute", d["name"], self.client_ip(), org_id=d["org_id"],
                         detail=(str(b.get("target") or "")[:100] + "".join(f" {k}={v}" for k, v in opts.items()))[:200])
            else:
                rid = diag.start_job("bgpcheck", d, {}, s["email"], f"BGP check started by {s['email']}", lambda job: bgpcheck.check(bgpcheck.gather(job.client, d["version"] or "")))
                db.audit(s["email"], "diagnostics BGP check", d["name"], self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True, "id": rid})
        if path == "/api/diag/dnscheck":   # DNS Checker: the router's DNS servers next to public ones (read-only)
            s = self.require(tech=True, write=True)
            b = self.body()
            d = self.device_for(s, int(b.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            try:
                rid = dnscheck.start(d, s["email"], b.get("extra") or "")
            except DnsError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "diagnostics DNS check", d["name"], self.client_ip(), org_id=d["org_id"], detail=str(b.get("extra") or "")[:100])
            return self.json({"ok": True, "id": rid})
        if path == "/api/diag/dns-always":   # save the servers every DNS check also tests (fleet-wide: an administrator setting)
            s = self.require(tech=True, admin=True)
            try:
                servers = dnscheck.save_always(self.body().get("text") or "")
            except DnsError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "DNS Checker always-tested list changed", f"{len(servers)} servers", self.client_ip())
            return self.json({"ok": True, "servers": servers})
        if path == "/api/diag/sniff":   # start a Packet Sniffer capture (metadata only, to router memory) - sensitive
            s = self.require(tech=True, perm="winbox")
            b = self.body()
            d = self.device_for(s, int(b.get("device_id") or 0))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            ip = str(b.get("ip") or "").strip()
            if ip and not re.fullmatch(r"[0-9A-Fa-f.:/]{1,49}", ip):   # IP or subnet, script-safe
                raise HttpError(400, "Enter a single IP or subnet to filter on (e.g. 192.168.1.50 or 192.168.1.0/24).")
            port = str(b.get("port") or "").strip()
            if port and not re.fullmatch(r"\d{1,5}", port):
                raise HttpError(400, "Port must be a number.")
            rid = diag.start_sniff(d, str(b.get("iface") or "").strip()[:40], ip, port, int(b.get("seconds") or 10), s["email"])
            db.audit(s["email"], "diagnostics packet sniffer", d["name"], self.client_ip(), org_id=d["org_id"],
                     detail=" ".join(x for x in [b.get("iface"), ip, ("port " + port) if port else ""] if x)[:200])
            return self.json({"ok": True, "id": rid})
        # --- ConnectWise billing reconciliation ---
        if path == "/api/billing/type":   # choose which Configuration Type a managed MikroTik is (admins)
            s = self.require(tech=True, admin=True)
            b = self.body()
            integ.save("cw", {"mikrotik_type_id": str(b.get("type_id") or ""), "mikrotik_type_name": str(b.get("type_name") or "")})
            db.audit(s["email"], "billing config type set", str(b.get("type_name") or ""), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/billing/create":   # create a ConnectWise configuration for a managed router that has none
            s = self.require(tech=True, write=True)
            b = self.body()
            if not integ.configured("cw"):
                raise HttpError(400, "ConnectWise PSA isn't set up yet.")
            cw = integ.config("cw")
            tid = cw.get("mikrotik_type_id")
            if not str(tid or "").isdigit():
                raise HttpError(400, "Choose the MikroTik configuration type first (at the top of this page).")
            d = self.device_for(s, int(b.get("device_id") or 0))
            if not d["org_id"]:
                raise HttpError(400, "That router isn't assigned to a client yet.")
            org = db.one("SELECT * FROM orgs WHERE id=? AND cw_id IS NOT NULL", (d["org_id"],))
            if not org:
                raise HttpError(400, "That router's client isn't linked to a ConnectWise company.")
            try:
                cfg = integ.cw_create_configuration(org["cw_id"], int(tid), d["name"], d["serial"] or "", d["model"] or "", d["site"] or "")
            except IntegrationError as e:
                raise HttpError(502, self._cw_perm_hint(str(e), "Companies > Configurations: Add"))
            db.audit(s["email"], "cw configuration created", f"{d['name']} ({d['serial'] or '?'})", self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True, "config": cfg})
        if path == "/api/billing/match":   # manually match a router to a ConnectWise configuration (or clear = back to serial)
            s = self.require(tech=True, write=True)
            b = self.body()
            d = self.device_for(s, int(b.get("device_id") or 0))
            cfg_id = b.get("config_id")
            cfg_id = int(cfg_id) if str(cfg_id or "").isdigit() else None
            db.run("UPDATE devices SET cw_config_id=? WHERE id=?", (cfg_id, d["id"]))
            db.audit(s["email"], "cw config match", d["name"], self.client_ip(), org_id=d["org_id"], detail=str(cfg_id or "auto (serial)"))
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/console", path):   # run a RouterOS command and return its output
            s = self.require(tech=True, perm="winbox")
            d = self.device_for(s, m.group(1))
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            cmd = str(self.body().get("command") or "").strip()
            if not cmd:
                raise HttpError(400, "Type a command.")
            db.audit(s["email"], "console command", d["name"], self.client_ip(), org_id=d["org_id"], detail=cmd[:400])
            try:
                out = poller.client(d).run_script(cmd, timeout=30)
            except RouterError as e:
                out = f"error: {e}"
            return self.json({"output": out})
        if m := re.fullmatch(r"/api/devices/(\d+)/reboot", path):   # reboot the router (technicians with config; clients with 'troubleshoot')
            s = self.require()
            if s["kind"] == "tech":
                if not self.can(s, "config"):
                    raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL['config']}.")
            elif not self.client_can(s, "troubleshoot"):
                raise HttpError(403, "Your role doesn't allow rebooting routers.")
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted":
                raise HttpError(409, "This router isn't adopted yet.")
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            if s["kind"] == "client" and not router_act_limit.allow(s["email"]):
                raise HttpError(429, "Please wait a moment before trying that again.")
            db.audit(s["email"], "router reboot", d["name"], self.client_ip(), org_id=d["org_id"])
            # mark it so the poller reads the coming restart as "requested", not "unexpected" (which would raise an alert)
            db.run("UPDATE devices SET reboot_req=? WHERE id=?", (time.time(), d["id"]))
            try:
                poller.client(d).reboot()
            except RouterError as e:
                raise HttpError(502, f"Couldn't reach {d['name']} to reboot it: {e}") from None
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/poe-cycle", path):   # power-cycle a PoE port (reboots the powered device)
            s = self.require()
            if s["kind"] == "tech":
                if not self.can(s, "config"):
                    raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL['config']}.")
            elif not self.client_can(s, "troubleshoot"):
                raise HttpError(403, "Your role doesn't allow power-cycling ports.")
            d = self.device_for(s, m.group(1))
            if d["state"] != "adopted":
                raise HttpError(409, "This router isn't adopted yet.")
            if not d["online"]:
                raise HttpError(409, f"{d['name']} is offline.")
            port = str(self.body().get("port") or "")[:32]
            if not port:
                raise HttpError(400, "Which port?")
            if s["kind"] == "client" and not router_act_limit.allow(s["email"]):
                raise HttpError(429, "Please wait a moment before trying that again.")
            db.audit(s["email"], "PoE power-cycle", f"{d['name']} {port}", self.client_ip(), org_id=d["org_id"])
            try:
                poller.client(d).poe_cycle(port)
            except RouterError as e:
                raise HttpError(502, f"Couldn't power-cycle {port} on {d['name']}: {e}") from None
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/diag/runs/(\d+)/cancel", path):
            s = self.require(tech=True, write=True)
            diag.cancel(int(m.group(1)), s["email"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/diag/runs/(\d+)/email", path):
            s = self.require(tech=True, write=True)
            run = db.one("""SELECT r.*, d.name AS device, o.name AS org FROM diag_runs r LEFT JOIN devices d ON d.id=r.device_id
                            LEFT JOIN orgs o ON o.id=r.org_id WHERE r.id=?""", (m.group(1),))
            if not run or not run["result"]:
                raise HttpError(404, "No finished report to email.")
            try:
                self.diag_email(diag.row(run), str(self.body().get("to") or "").strip())
            except MailError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "diagnostics report emailed", run["device"] or str(run["id"]), self.client_ip(), org_id=run["org_id"])
            return self.json({"ok": True})
        # --- Router Wizard > IPsec Tunnel (technicians) ---
        if path == "/api/ipsec-builds":   # create / update; {apply: true} applies right away
            s = self.require(tech=True, write=True)
            b = self.body()
            if b.get("id") and not db.one("SELECT 1 FROM ipsec_builds WHERE id=?", (int(b["id"]),)):
                raise HttpError(404, "Tunnel not found.")
            build = {"org_id": int(b.get("org_id") or 0), "name": str(b.get("name") or "").strip()[:80] or "IPsec tunnel",
                     "device_id": int(b.get("device_id") or 0), "remote_addr": str(b.get("remote_addr") or "").strip()[:120],
                     "ike": str(b.get("ike") or "ike2").strip(),
                     "local_subnets": [str(n) for n in (b.get("local_subnets") or [])][:50],
                     "remote_subnets": [str(n) for n in (b.get("remote_subnets") or [])][:50],
                     "local_nat": (b.get("local_nat") or [])[:50], "psk": str(b.get("psk") or "").strip()[:128],
                     **{k: str(b.get(k) or "").strip()[:120] for k in ("my_id_type", "my_id", "remote_id_type", "remote_id")},
                     **{k: str(b.get(k) or "").strip()[:40] or None for k in ("p1_enc", "p1_hash", "p1_dh", "p1_life", "p2_enc", "p2_auth", "pfs", "p2_life")}}
            try:
                bid = ipsecbuilds.save(int(b["id"]) if b.get("id") else None, build, s["email"])
            except (IpsecError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid tunnel settings.") from None
            db.audit(s["email"], "ipsec tunnel saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                try:
                    ipsecbuilds.apply(bid, s["email"])
                except IpsecError as e:   # e.g. an imported tunnel saved without its pre-shared key
                    raise HttpError(400, str(e)) from None
            return self.json({"ok": True, "id": bid})
        if path == "/api/ipsec-builds/adopt":   # import an existing IPsec tunnel (adopt in place - tags peer/identity/policies)
            s = self.require(tech=True, write=True)
            b = self.body()
            try:
                bid = ipsecbuilds.adopt({"org_id": int(b.get("org_id") or 0), "device_id": int(b.get("device_id") or 0),
                                         "peer_name": str(b.get("peer_name") or "").strip()[:60], "name": str(b.get("name") or "").strip()[:80],
                                         "psk": str(b.get("psk") or "").strip()[:128]}, s["email"])
            except (IpsecError, RouterError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Couldn't import that tunnel.") from None
            return self.json({"ok": True, "id": bid})
        if m := re.fullmatch(r"/api/ipsec-builds/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            b = db.one("SELECT * FROM ipsec_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Tunnel not found.")
            act = m.group(2)
            if act == "delete" and b["status"] in ("draft", "disabled"):   # nothing on the router (never applied, or already removed)
                db.run("DELETE FROM ipsec_builds WHERE id=?", (b["id"],))
                db.audit(s["email"], "ipsec tunnel deleted", b["name"], self.client_ip(), org_id=b["org_id"])
                return self.json({"ok": True, "deleted": True})
            try:
                started = ipsecbuilds.apply(b["id"], s["email"]) if act == "apply" else ipsecbuilds.disable(b["id"], s["email"], delete=act == "delete")
            except IpsecError as e:   # an imported tunnel can't be re-applied until its pre-shared key is entered
                raise HttpError(400, str(e)) from None
            if not started:
                raise HttpError(409, "This tunnel is busy - wait for the current change to finish.")
            db.audit(s["email"], f"ipsec tunnel {act} started", b["name"], self.client_ip(), org_id=b["org_id"])
            return self.json({"ok": True})
        if path == "/api/mpls-builds":   # create / update an experimental VPLS circuit; {apply: true} applies right away
            s = self.require(tech=True, write=True)
            b = self.body()
            if b.get("id") and not db.one("SELECT 1 FROM mpls_builds WHERE id=?", (int(b["id"]),)):
                raise HttpError(404, "Circuit not found.")
            build = {"org_id": int(b.get("org_id") or 0), "name": str(b.get("name") or "").strip()[:80] or "VPLS circuit",
                     "a_device_id": int(b.get("a_device_id") or 0), "b_device_id": int(b.get("b_device_id") or 0),
                     "vpls_id": b.get("vpls_id"), "core_id": int(b.get("core_id") or 0) or None,
                     **{k: str(b.get(k) or "").strip()[:60] for k in ("a_iface", "b_iface", "a_bridge", "b_bridge",
                                                                      "a_loopback", "b_loopback", "a_transit", "b_transit")}}
            try:
                bid = mplsbuilds.save(int(b["id"]) if b.get("id") else None, build, s["email"])
            except (MplsError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid circuit settings.") from None
            db.audit(s["email"], "vpls circuit saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                mplsbuilds.apply(bid, s["email"])
            return self.json({"ok": True, "id": bid})
        if m := re.fullmatch(r"/api/mpls-builds/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            b = db.one("SELECT * FROM mpls_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Circuit not found.")
            act = m.group(2)
            if act == "delete" and b["status"] in ("draft", "disabled"):   # nothing on the routers (never applied, or already removed)
                db.run("DELETE FROM mpls_builds WHERE id=?", (b["id"],))
                db.audit(s["email"], "vpls circuit deleted", b["name"], self.client_ip(), org_id=b["org_id"])
                return self.json({"ok": True, "deleted": True})
            started = mplsbuilds.apply(b["id"], s["email"]) if act == "apply" else mplsbuilds.disable(b["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This circuit is busy - wait for the current change to finish.")
            db.audit(s["email"], f"vpls circuit {act} started", b["name"], self.client_ip(), org_id=b["org_id"])
            return self.json({"ok": True})
        if path == "/api/mpls-cores":   # create / update an experimental MPLS core; {apply: true} applies right away
            s = self.require(tech=True, write=True)
            b = self.body()
            if b.get("id") and not db.one("SELECT 1 FROM mpls_cores WHERE id=?", (int(b["id"]),)):
                raise HttpError(404, "Core not found.")
            members = [{"device_id": int(m.get("device_id") or 0), "loopback": str(m.get("loopback") or "").strip()[:40],
                        "ifaces": [str(x).strip()[:60] for x in (m.get("ifaces") or [])][:20]}
                       for m in (b.get("members") or [])[:50]]
            build = {"org_id": int(b.get("org_id") or 0), "name": str(b.get("name") or "").strip()[:80] or "MPLS core",
                     "area_id": str(b.get("area_id") or "0.0.0.0").strip()[:20], "members": members,
                     "auto_addr": bool(b.get("auto_addr")), "transit_base": str(b.get("transit_base") or "").strip()[:40]}
            try:
                cid = mplscores.save(int(b["id"]) if b.get("id") else None, build, s["email"])
            except (MplsError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid core settings.") from None
            db.audit(s["email"], "mpls core saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                mplscores.apply(cid, s["email"])
            return self.json({"ok": True, "id": cid})
        if m := re.fullmatch(r"/api/mpls-cores/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            c = db.one("SELECT * FROM mpls_cores WHERE id=?", (m.group(1),))
            if not c:
                raise HttpError(404, "Core not found.")
            act = m.group(2)
            if act == "delete" and c["status"] in ("draft", "disabled"):
                if db.one("SELECT 1 FROM mpls_builds WHERE core_id=?", (c["id"],)):
                    raise HttpError(409, "A VPLS circuit still references this core - remove it first.")
                db.run("DELETE FROM mpls_cores WHERE id=?", (c["id"],))
                db.audit(s["email"], "mpls core deleted", c["name"], self.client_ip(), org_id=c["org_id"])
                return self.json({"ok": True, "deleted": True})
            started = mplscores.apply(c["id"], s["email"]) if act == "apply" else mplscores.disable(c["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This core is busy - wait for the current change to finish.")
            db.audit(s["email"], f"mpls core {act} started", c["name"], self.client_ip(), org_id=c["org_id"])
            return self.json({"ok": True})
        # --- Router Wizard > BGP / OSPF / Route Filter (experimental, technicians) ---
        if path in ("/api/routing-builds", "/api/routing-builds/preview", "/api/routing-builds/try"):   # save (and {apply: true}) / what would change / try a route
            s = self.require(tech=True, write=True)
            b = self.body()
            try:
                if path.endswith("/try"):
                    c = routingrules.clean_filter({**(b.get("config") or {}), "device_id": 0})
                    res = routingrules.try_route(c["rules"], c["final"], routingrules.clean_route(b.get("route") or {}))
                    return self.json({**res, "lines": [routingrules.rule_text(r, c["direction"]) for r in c["rules"]] + [c["final"]]})
                build = {"id": int(b["id"]) if b.get("id") else None, "org_id": int(b.get("org_id") or 0), "kind": str(b.get("kind") or ""), "name": str(b.get("name") or "")[:80],
                         "config": b.get("config") or {}, "key": str(b.get("key") or ""), "clear_key": bool(b.get("clear_key"))}
                if path.endswith("/preview"):
                    return self.json({"routers": routingbuilds.preview(build)})
                bid = routingbuilds.save(build["id"], build, s["email"])
            except RouterError as e:
                raise HttpError(502, f"Couldn't read the router: {e}") from None
            except (KeyError, TypeError, ValueError, AttributeError) as e:   # RoutingError is a ValueError
                raise HttpError(400, str(e) or "Invalid settings.") from None
            db.audit(s["email"], f"{routingrules.KINDS[build['kind']][0]} wizard saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                routingbuilds.apply(bid, s["email"])
            return self.json({"ok": True, "id": bid})
        if m := re.fullmatch(r"/api/routing-builds/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            b = db.one("SELECT * FROM routing_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Setup not found.")
            act = m.group(2)
            started = routingbuilds.apply(b["id"], s["email"]) if act == "apply" else routingbuilds.disable(b["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This setup is busy - wait for the current change to finish.")
            db.audit(s["email"], f"{routingrules.KINDS[b['kind']][0]} wizard {act} started", b["name"], self.client_ip(), org_id=b["org_id"])
            return self.json({"ok": True})
        if path == "/api/guest-networks":   # create / update a guest network, and apply it to its routers
            s = self.require(tech=True, write=True)
            b = self.body(limit=1_000_000)
            gid = int(b["id"]) if b.get("id") else None
            try:
                gid, new = guestnets.save(gid, b, s["email"])
            except (GuestError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid guest network settings.") from None
            row = db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
            db.audit(s["email"], "guest network " + ("created" if new else "changed"), row["name"], self.client_ip(), org_id=row["org_id"],
                     detail=f"{row['subnet']}" + (f", SSID {row['ssid']} ({row['security']})" if row["wifi"] else "") + (f", VLAN {row['vlan']}" if row["vlan"] else "")
                     + (", password changed" if b.get("password") and row["security"] == "psk" else ""))
            guestnets.apply(gid, s["email"], RouterError)
            return self.json({"ok": True, "id": gid})
        if path in ("/api/splash-library/scan", "/api/splash-library/share"):   # what looks private / propose a design (a pull request)
            s = self.require(tech=True, write=True)
            b = self.body()
            if path.endswith("/scan"):
                try:
                    design = guestnet.clean_splash(b.get("design"), logo=False)
                except GuestError as e:
                    raise HttpError(400, str(e)) from None
                names = [o["name"] for o in db.q("SELECT name FROM orgs")]
                return self.json({"findings": splashlib.scan(design, names) + splashlib.scan({"text": f"{b.get('name') or ''}\n{b.get('description') or ''}"}, names)})
            name = re.sub(r"[\x00-\x1f]", " ", str(b.get("name") or "")).strip()[:80]
            desc = re.sub(r"[\x00-\x1f]", " ", str(b.get("description") or "")).strip()[:300]
            tags = [re.sub(r"[^a-z0-9 -]", "", t.lower()).strip()[:30] for t in str(b.get("tags") or "").split(",") if t.strip()][:8]
            if not name or not desc:
                raise HttpError(400, "Give it a name and a description so others know when to use it.")
            try:
                design = guestnet.clean_splash(b.get("design"), logo=False)
            except GuestError as e:
                raise HttpError(400, str(e)) from None
            names = [o["name"] for o in db.q("SELECT name FROM orgs")]
            findings = splashlib.scan(design, names) + splashlib.scan({"text": f"{name}\n{desc}"}, names)
            if findings and not b.get("confirmed"):
                return self.json({"ok": False, "error": "Something in it looks private - fix it, or confirm it's fine to share.", "findings": findings}, 409)
            try:
                url = splashes.share(name, desc, tags, design)
            except LibraryError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "splash design shared", name, self.client_ip(), detail=url or "")
            return self.json({"ok": True, "url": url})
        if path == "/api/guest-networks/preview":   # the designer: render a design, view it at the returned address for 5 minutes
            self.require(tech=True)
            b = self.body(limit=1_000_000)
            try:
                v = guestnets.validate({**b, "org_id": db.one("SELECT id FROM orgs LIMIT 1")["id"], "name": "x", "wifi": 1, "ssid": "x",
                                        "security": "open", "subnet": "10.254.0.0/24", "all_routers": 1})
            except (GuestError, TypeError, ValueError) as e:
                raise HttpError(400, str(e)) from None
            for k in [k for k, (exp, _) in GUEST_PREVIEWS.items() if exp < now()]:   # (never assign `now` here: it would hide now() in all of route_post)
                GUEST_PREVIEWS.pop(k, None)
            if len(GUEST_PREVIEWS) > 200:
                GUEST_PREVIEWS.clear()
            tok = secrets.token_urlsafe(18)
            GUEST_PREVIEWS[tok] = (now() + 300, guestnet.preview(json.loads(v["splash"])))
            return self.json({"url": f"/api/guest-networks/preview/{tok}"})
        if m := re.fullmatch(r"/api/guest-networks/(\d+)/rotate", path):   # a new guest Wi-Fi password now (and e-mail it, like the schedule)
            s = self.require(tech=True, write=True)
            if not db.one("SELECT 1 FROM guest_networks WHERE id=?", (int(m.group(1)),)):
                raise HttpError(404, "Not found.")
            try:
                return self.json({"ok": True, **guestnets.rotate(int(m.group(1)), s["email"], RouterError)})
            except GuestError as e:
                raise HttpError(400, str(e)) from None
        if m := re.fullmatch(r"/api/guest-networks/(\d+)/(apply|remove)", path):
            s = self.require(tech=True, write=True)
            gid = int(m.group(1))
            row = db.one("SELECT * FROM guest_networks WHERE id=?", (gid,))
            if not row:
                raise HttpError(404, "Not found.")
            if gid in guestnets.busy:
                raise HttpError(409, "It's being applied right now - try again in a minute.")
            (guestnets.remove if m.group(2) == "remove" else guestnets.apply)(gid, s["email"], RouterError)
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/front-desk/(\d+)/pass", path):   # let a device through the splash page
            s = self.require()
            row = self._front_desk_net(s, int(m.group(1)), write=True)
            b = self.body()
            try:
                mac = guestnets.add_pass(row, int(b.get("device_id") or 0), b.get("mac"), b.get("label"), b.get("hours"), s["email"], RouterError)
            except (GuestError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid request.") from None
            db.audit(s["email"], "guest pass added", mac, self.client_ip(), org_id=row["org_id"], detail=f"{row['name']}: {b.get('label') or ''}")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/front-desk/(\d+)/pass/(\d+)/remove", path):
            s = self.require()
            row = self._front_desk_net(s, int(m.group(1)), write=True)
            try:
                p = guestnets.drop_pass(row, int(m.group(2)), RouterError)
            except GuestError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "guest pass removed", p["mac"], self.client_ip(), org_id=row["org_id"], detail=f"{row['name']}: {p['label'] or ''}")
            return self.json({"ok": True})
        if path == "/api/scan-access":   # create / update scanner access for a client, and apply it; a new one returns its password
            s = self.require(tech=True, write=True)
            b = self.body()
            sid = int(b["id"]) if b.get("id") else None
            try:
                sid, new = scanacc.save(sid, b, s["email"])
            except (ScanError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid scanner access settings.") from None
            row = db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
            db.audit(s["email"], "scanner access " + ("created" if new else "changed"), row["username"], self.client_ip(), org_id=row["org_id"],
                     detail=f"{row['product']} from {', '.join(json.loads(row['sources']))}")
            scanacc.apply(sid, s["email"], RouterError)
            return self.json({"ok": True, "id": sid, **({"password": scanacc.password(row)} if new else {})})
        if m := re.fullmatch(r"/api/scan-access/(\d+)/(apply|password|remove)", path):
            s = self.require(tech=True, write=True)
            sid, act = int(m.group(1)), m.group(2)
            row = db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
            if not row:
                raise HttpError(404, "Not found.")
            if sid in scanacc.busy:
                raise HttpError(409, "It's being applied right now - try again in a minute.")
            if act == "remove":
                scanacc.remove(sid, s["email"], RouterError)
                return self.json({"ok": True})
            out = {"ok": True}
            if act == "password":   # a new password on every router; shown once, here
                scanacc.new_password(sid)
                row = db.one("SELECT * FROM scan_access WHERE id=?", (sid,))
                out["password"] = scanacc.password(row)
                db.audit(s["email"], "scanner access new password", row["username"], self.client_ip(), org_id=row["org_id"])
            scanacc.apply(sid, s["email"], RouterError)
            return self.json(out)
        if path == "/api/log-forwards":   # create / update a log destination, and apply it to its routers
            s = self.require(tech=True, write=True)
            b = self.body()
            fid = int(b["id"]) if b.get("id") else None
            if fid and not db.one("SELECT 1 FROM log_forwards WHERE id=?", (fid,)):
                raise HttpError(404, "Destination not found.")
            try:
                fid = logfwd.save(fid, b, s["email"])
            except (LogFwdError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid log forwarding settings.") from None
            row = db.one("SELECT * FROM log_forwards WHERE id=?", (fid,))
            db.audit(s["email"], "log forwarding saved", row["name"], self.client_ip(), org_id=row["org_id"],
                     detail=f"{row['product']} {row['host']}:{row['port']} {row['format']}")
            if not logfwd.apply(fid, s["email"]):
                raise HttpError(409, "This destination is busy - wait for the current change to finish.")
            return self.json({"ok": True, "id": fid})
        if m := re.fullmatch(r"/api/log-forwards/(\d+)/(add|drop)-router", path):   # from a router's Logs tab
            s = self.require(tech=True, write=True)
            r = db.one("SELECT * FROM log_forwards WHERE id=?", (m.group(1),))
            if not r:
                raise HttpError(404, "Destination not found.")
            d = self.device_for(s, self.body().get("device_id"))
            if d["org_id"] != r["org_id"]:
                raise HttpError(400, "That router belongs to another client.")
            if r["all_routers"]:
                raise HttpError(400, "This destination already covers all of the client's routers - edit it to pick routers instead.")
            ids = set(json.loads(r["device_ids"] or "[]"))
            ids = ids | {d["id"]} if m.group(2) == "add" else ids - {d["id"]}
            if not ids:
                raise HttpError(400, "That's the destination's only router - turn the destination off or delete it instead.")
            db.run("UPDATE log_forwards SET device_ids=?, status='active', updated_at=? WHERE id=?", (json.dumps(sorted(ids)), time.time(), r["id"]))
            db.audit(s["email"], f"log forwarding router {'added' if m.group(2) == 'add' else 'removed'}", r["name"], self.client_ip(),
                     org_id=r["org_id"], detail=d["name"])
            if not logfwd.apply(r["id"], s["email"]):
                raise HttpError(409, "This destination is busy - try again in a minute.")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/log-forwards/(\d+)/(apply|disable|delete|test)", path):
            s = self.require(tech=True, write=True)
            r = db.one("SELECT * FROM log_forwards WHERE id=?", (m.group(1),))
            if not r:
                raise HttpError(404, "Destination not found.")
            act = m.group(2)
            if act == "test":
                db.audit(s["email"], "log forwarding test", r["name"], self.client_ip(), org_id=r["org_id"])
                return self.json({"results": logfwd.test(r["id"])})
            started = logfwd.apply(r["id"], s["email"]) if act == "apply" else logfwd.disable(r["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This destination is busy - wait for the current change to finish.")
            db.audit(s["email"], f"log forwarding {act} started", r["name"], self.client_ip(), org_id=r["org_id"])
            return self.json({"ok": True})
        if path == "/api/dualwan-builds":   # create / update dual-WAN failover; {apply: true} applies right away
            s = self.require(tech=True, write=True)
            b = self.body()
            if b.get("id") and not db.one("SELECT 1 FROM dualwan_builds WHERE id=?", (int(b["id"]),)):
                raise HttpError(404, "Setup not found.")
            build = {"org_id": int(b.get("org_id") or 0), "name": str(b.get("name") or "").strip()[:80] or "Dual-WAN",
                     "device_id": int(b.get("device_id") or 0), "mode": str(b.get("mode") or "failover").strip()[:20],
                     **{k: str(b.get(k) or "").strip()[:60] for k in ("lan_iface", "pri_iface", "sec_iface", "pri_gateway", "sec_gateway", "pri_monitor", "sec_monitor")}}
            try:
                bid = dualwanbuilds.save(int(b["id"]) if b.get("id") else None, build, s["email"])
            except (DualWanError, KeyError, TypeError, ValueError) as e:
                raise HttpError(400, str(e) or "Invalid dual-WAN settings.") from None
            db.audit(s["email"], "dual-wan saved", build["name"], self.client_ip(), org_id=build["org_id"])
            if b.get("apply"):
                dualwanbuilds.apply(bid, s["email"])
            return self.json({"ok": True, "id": bid})
        if m := re.fullmatch(r"/api/dualwan-builds/(\d+)/(apply|disable|delete)", path):
            s = self.require(tech=True, write=True)
            b = db.one("SELECT * FROM dualwan_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Setup not found.")
            act = m.group(2)
            if act == "delete" and b["status"] in ("draft", "disabled"):
                db.run("DELETE FROM dualwan_builds WHERE id=?", (b["id"],))
                db.audit(s["email"], "dual-wan deleted", b["name"], self.client_ip(), org_id=b["org_id"])
                return self.json({"ok": True, "deleted": True})
            started = dualwanbuilds.apply(b["id"], s["email"]) if act == "apply" else dualwanbuilds.disable(b["id"], s["email"], delete=act == "delete")
            if not started:
                raise HttpError(409, "This setup is busy - wait for the current change to finish.")
            db.audit(s["email"], f"dual-wan {act} started", b["name"], self.client_ip(), org_id=b["org_id"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/ipsec-builds/(\d+)/psk", path):   # reveal the pre-shared key to a technician (audited)
            s = self.require(tech=True, perm="vpn")   # a secret: only roles that may build VPNs (Read-only can't)
            b = db.one("SELECT * FROM ipsec_builds WHERE id=?", (m.group(1),))
            if not b:
                raise HttpError(404, "Tunnel not found.")
            db.audit(s["email"], "ipsec psk revealed", b["name"], self.client_ip(), org_id=b["org_id"])
            try:
                return self.json({"psk": ipsecbuilds.reveal_psk(b["id"])})
            except Exception as e:  # noqa: BLE001
                raise HttpError(500, f"Couldn't read the key: {e}") from None
        # --- scripts, groups, tasks ---
        if path == "/api/scripts":   # create / update {id?, name, description, body}
            s = self.require(tech=True, write=True)
            b = self.body()
            name, body = str(b.get("name") or "").strip()[:100], str(b.get("body") or "").replace("\r\n", "\n")
            if not name or not body.strip():
                raise HttpError(400, "Give the script a name and some RouterOS commands.")
            if len(body) > 32000:
                raise HttpError(400, "Scripts are limited to 32,000 characters.")
            desc = str(b.get("description") or "").strip()[:300]
            if b.get("id"):
                sid = int(b["id"])
                db.run("UPDATE scripts SET name=?, description=?, body=?, updated_by=?, updated_at=? WHERE id=?", (name, desc, body, s["email"], now(), sid))
            else:
                sid = db.run("INSERT INTO scripts (name, description, body, created_by, created_at, updated_by, updated_at) VALUES (?,?,?,?,?,?,?)",
                             (name, desc, body, s["email"], now(), s["email"], now()))
            db.audit(s["email"], "script saved", name, self.client_ip(), detail=body[:2000])
            return self.json({"ok": True, "id": sid})
        if m := re.fullmatch(r"/api/scripts/(\d+)/delete", path):
            s = self.require(tech=True, write=True)
            sc = db.one("SELECT * FROM scripts WHERE id=?", (int(m.group(1)),))
            if sc and db.one("SELECT 1 FROM tasks WHERE script_id=?", (sc["id"],)):
                raise HttpError(400, "Tasks still use this script - delete or change them first.")
            if sc:
                db.run("DELETE FROM scripts WHERE id=?", (sc["id"],))
                db.audit(s["email"], "script deleted", sc["name"], self.client_ip())
            return self.json({"ok": True})
        if path == "/api/groups":   # create / update {id?, name, description, device_ids}
            s = self.require(tech=True, write=True)
            b = self.body()
            name = str(b.get("name") or "").strip()[:80]
            if not name:
                raise HttpError(400, "Give the group a name.")
            clash = db.one("SELECT id FROM router_groups WHERE name=? AND id IS NOT ?", (name, int(b["id"]) if b.get("id") else None))
            if clash:
                raise HttpError(400, "A group with that name already exists.")
            if b.get("id"):
                gid = int(b["id"])
                db.run("UPDATE router_groups SET name=?, description=? WHERE id=?", (name, str(b.get("description") or "")[:300], gid))
            else:
                gid = db.run("INSERT INTO router_groups (name, description, created_at) VALUES (?,?,?)", (name, str(b.get("description") or "")[:300], now()))
            db.run("DELETE FROM group_members WHERE group_id=?", (gid,))
            for did in {int(x) for x in b.get("device_ids") or [] if str(x).isdigit()}:
                if db.one("SELECT 1 FROM devices WHERE id=?", (did,)):
                    db.run("INSERT INTO group_members (group_id, device_id) VALUES (?,?)", (gid, did))
            db.audit(s["email"], "group saved", name, self.client_ip(), detail=f"{len(b.get('device_ids') or [])} routers")
            return self.json({"ok": True, "id": gid})
        if m := re.fullmatch(r"/api/groups/(\d+)/delete", path):
            s = self.require(tech=True, write=True)
            g = db.one("SELECT * FROM router_groups WHERE id=?", (int(m.group(1)),))
            if g:
                db.run("DELETE FROM router_groups WHERE id=?", (g["id"],))
                db.audit(s["email"], "group deleted", g["name"], self.client_ip())
            return self.json({"ok": True})
        if path == "/api/tasks/preview":   # live "runs on N routers" count for the task dialog (resolves the same way the task will)
            self.require(tech=True)
            t = self.body().get("targets") or {}
            t = {"all": bool(t.get("all")),
                 **{k: [int(x) for x in t.get(k) or [] if str(x).isdigit()] for k in ("orgs", "groups", "devices")},
                 "tags": [str(x)[:32] for x in t.get("tags") or []]}
            routers = tasks.resolve(t)
            return self.json({"count": len(routers), "names": [r["name"] for r in routers[:15]]})
        if path == "/api/tasks":   # create / update a scheduled task
            s = self.require(tech=True, write=True)
            b = self.body()
            name = str(b.get("name") or "").strip()[:100]
            action = b.get("action") if b.get("action") in ("script", "upgrade") else "script"
            kind = b.get("kind") if b.get("kind") in ("once", "daily", "weekly", "hourly") else None
            targets = b.get("targets") or {}
            targets = {"all": bool(targets.get("all")), **{k: [int(x) for x in targets.get(k) or [] if str(x).isdigit()][:1000] for k in ("orgs", "groups", "devices")},
                       "tags": [str(x)[:32] for x in targets.get("tags") or []][:50]}
            if not name or not kind:
                raise HttpError(400, "Give the task a name and a schedule.")
            script_id = int(b.get("script_id") or 0) if action == "script" else None
            if action == "script" and not db.one("SELECT 1 FROM scripts WHERE id=?", (script_id,)):
                raise HttpError(400, "Pick the script to run.")
            if not (targets["all"] or targets["orgs"] or targets["groups"] or targets["devices"] or targets["tags"]):
                raise HttpError(400, "Pick which routers it runs on.")
            at_time = str(b.get("at_time") or "02:00")
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at_time):
                raise HttpError(400, "Pick a time like 02:00.")
            days = sorted({int(x) for x in b.get("days") or [] if str(x).isdigit() and 0 <= int(x) <= 6})
            if kind == "weekly" and not days:
                raise HttpError(400, "Pick at least one day of the week.")
            try:
                run_at = float(b["run_at"]) if b.get("run_at") else (now() if kind == "once" else None)
                hours = max(1, min(720, int(b.get("every_hours") or 24)))
            except (TypeError, ValueError):
                raise HttpError(400, "Invalid time.") from None
            opts = {"channel": b.get("channel") if b.get("channel") in UPGRADE_CHANNELS else "", "firmware": bool(b.get("firmware", True)),
                    "cw_ticket": bool(b.get("cw_ticket")) and action == "upgrade"}
            row = {"kind": kind, "run_at": run_at, "at_time": at_time, "days": json.dumps(days), "every_hours": hours,
                   "tz": str(b.get("tz") or "")[:60], "last_run": None}
            values = (name, action, script_id, json.dumps(opts), json.dumps(targets), kind, run_at, at_time, json.dumps(days), hours, row["tz"],
                      1 if b.get("backup_first", True) else 0, "wait" if b.get("offline") == "wait" else "skip",
                      1 if b.get("enabled", True) else 0, next_run(row), now())
            if b.get("id"):
                tid = int(b["id"])
                db.run("""UPDATE tasks SET name=?, action=?, script_id=?, options=?, targets=?, kind=?, run_at=?, at_time=?, days=?, every_hours=?, tz=?,
                          backup_first=?, offline=?, enabled=?, next_run=?, updated_at=?, last_run=NULL WHERE id=?""", (*values, tid))
            else:
                tid = db.run("""INSERT INTO tasks (name, action, script_id, options, targets, kind, run_at, at_time, days, every_hours, tz, backup_first,
                                offline, enabled, next_run, updated_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                             (*values, s["email"], now()))
            db.audit(s["email"], "task saved", name, self.client_ip(), detail=json.dumps({"action": action, "kind": kind, "targets": targets}))
            return self.json({"ok": True, "id": tid})
        if m := re.fullmatch(r"/api/tasks/(\d+)/(run|toggle|delete)", path):
            s = self.require(tech=True, write=True)
            t = db.one("SELECT * FROM tasks WHERE id=?", (int(m.group(1)),))
            if not t:
                raise HttpError(404, "Task not found.")
            act = m.group(2)
            if act == "run":
                try:
                    rid = tasks.start_run(t, s["email"], "run now")
                except ValueError as e:
                    raise HttpError(400, str(e)) from None
                db.audit(s["email"], "task run now", t["name"], self.client_ip())
                return self.json({"ok": True, "run_id": rid})
            if act == "toggle":
                on = 0 if t["enabled"] else 1
                db.run("UPDATE tasks SET enabled=?, next_run=? WHERE id=?", (on, next_run(t) if on else t["next_run"], t["id"]))
                db.audit(s["email"], "task enabled" if on else "task paused", t["name"], self.client_ip())
                return self.json({"ok": True, "enabled": on})
            db.run("DELETE FROM tasks WHERE id=?", (t["id"],))
            db.audit(s["email"], "task deleted", t["name"], self.client_ip())
            return self.json({"ok": True})
        if path == "/api/run-script":   # run a library script now on chosen routers (no saved task)
            s = self.require(tech=True, write=True)
            b = self.body()
            sc = db.one("SELECT * FROM scripts WHERE id=?", (int(b.get("script_id") or 0),))
            devices = [self.device_for(s, int(x)) for x in b.get("device_ids") or [] if str(x).isdigit()]
            if not sc or not devices:
                raise HttpError(400, "Pick a script and at least one router.")
            rid = tasks.start_run({"name": None, "action": "script", "script_id": sc["id"], "backup_first": bool(b.get("backup_first", True)),
                                   "offline": "skip"}, s["email"], "run now", [d for d in devices if d["state"] == "adopted"])
            db.audit(s["email"], "script run now", sc["name"], self.client_ip(), detail=", ".join(d["name"] for d in devices)[:500])
            return self.json({"ok": True, "run_id": rid})
        if path == "/api/upgrades":   # {device_ids: [...], when: epoch seconds or null for now, channel, firmware, stagger}
            s = self.require(tech=True, write=True)
            b = self.body()
            ids = [int(x) for x in (b.get("device_ids") or []) if str(x).isdigit()][:500]
            devices = [self.device_for(s, i) for i in ids]
            if not devices:
                raise HttpError(400, "Pick at least one router.")
            when = b.get("when")
            try:
                when = now() if when in (None, "", 0) else float(when)
                stagger = max(0, min(240, int(b.get("stagger") or 0)))
            except (TypeError, ValueError):
                raise HttpError(400, "Invalid time.") from None
            if when < now() - 300 or when > now() + 366 * 86400:
                raise HttpError(400, "Pick a time from now up to a year ahead.")
            try:
                max_fail = max(0, min(500, int(b.get("max_fail") or 0)))
            except (TypeError, ValueError):
                max_fail = 0
            try:
                created, skipped = upgrades.schedule(devices, max(when, now()), str(b.get("channel") or ""), bool(b.get("firmware", True)),
                                                     s["email"], stagger, sequential=bool(b.get("sequential")), max_fail=max_fail, pin=bool(b.get("pin")),
                                                     cw_ticket=bool(b.get("cw_ticket")))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "upgrade scheduled", f"{len(created)} router(s)", self.client_ip(),
                     detail=f"at {time.strftime('%Y-%m-%d %H:%M', time.localtime(when))}, channel {b.get('channel') or 'router default'}, "
                            f"firmware {'yes' if b.get('firmware', True) else 'no'}, stagger {stagger} min, one at a time {'yes' if b.get('sequential') else 'no'}, "
                            f"safety stop {max_fail or 'off'}, pinned {'yes' if b.get('pin') else 'no'}")
            return self.json({"ok": True, "created": len(created), "skipped": [{"name": n, "reason": r} for n, r in skipped]})
        if path == "/api/upgrades/ticket-settings":   # save the ConnectWise ticket settings for upgrades (admins)
            s = self.require(tech=True, admin=True)
            b = self.body()
            def _id(k):
                v = str(b.get(k) or "").strip()
                return int(v) if v.isdigit() else None
            cfg = {"board_id": _id("board_id"), "status_updating": _id("status_updating"), "status_trouble": _id("status_trouble"),
                   "status_closing": _id("status_closing"), "priority_id": _id("priority_id")}
            db.set_setting("upgrade_ticket", json.dumps({k: v for k, v in cfg.items() if v is not None}))
            db.audit(s["email"], "upgrade ticket settings saved", f"board {cfg['board_id']}", self.client_ip())
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/upgrades/batch/([0-9a-f]{12})/(resume|cancel)", path):   # a batch held by the safety stop
            s = self.require(tech=True, write=True)
            if m.group(2) == "resume":
                upgrades.resume(m.group(1), s["email"])
            else:
                upgrades.cancel_batch(m.group(1), s["email"])
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/upgrades/(\d+)/cancel", path):
            s = self.require(tech=True, write=True)
            j = upgrades.cancel(int(m.group(1)))
            if not j:
                raise HttpError(400, "Only upgrades that haven't started can be cancelled.")
            d = db.one("SELECT name FROM devices WHERE id=?", (j["device_id"],))
            db.event(j["device_id"], j["org_id"], "upgrade cancelled", f"by {s['email']}")
            db.audit(s["email"], "upgrade cancelled", d["name"] if d else j["device_id"], self.client_ip(), org_id=j["org_id"])
            return self.json({"ok": True})
        if path == "/api/upgrades/check":   # ask the selected routers (or all online ones) for their newest version now
            s = self.require(tech=True, write=True)
            ids = [int(x) for x in (self.body().get("device_ids") or []) if str(x).isdigit()]
            rows = [self.device_for(s, i) for i in ids] if ids else db.q("SELECT * FROM devices WHERE state='adopted' AND online=1")
            if len(rows) > 3:   # many routers: check in the background; the page refreshes to show results
                def check_all(rows=rows):
                    for d in rows[:500]:
                        try:
                            upgrades.check(d)
                        except RouterError:
                            pass
                threading.Thread(target=check_all, daemon=True, name="update-check").start()
                return self.json({"ok": True, "background": True, "count": len(rows)})
            out = []
            for d in rows[:200]:
                try:
                    i = upgrades.check(d)
                    out.append({"id": d["id"], "ok": True, "latest": i["latest"]})
                except RouterError as e:
                    out.append({"id": d["id"], "ok": False, "error": str(e)})
            return self.json({"ok": True, "results": out})
        if m := re.fullmatch(r"/api/devices/(\d+)/delete", path):
            s = self.require(tech=True, write=True)
            d = self.device_for(s, m.group(1))
            if d["wg_pubkey"]:
                wg.remove_peer(d["wg_pubkey"])
            db.run("DELETE FROM devices WHERE id=?", (d["id"],))
            db.audit(s["email"], "router removed", d["name"], self.client_ip(), org_id=d["org_id"])
            return self.json({"ok": True})
        if path == "/api/admin/branding":
            s = self.require(tech=True, admin=True)
            try:
                saved = brand.save(self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "branding changed", ip=self.client_ip())
            return self.json({"ok": True, **saved})
        if path == "/api/admin/branding/logo":
            s = self.require(tech=True, admin=True)
            try:
                saved = brand.set_logo(str(self.body().get("data") or ""))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "logo changed" if saved["logo_url"] else "logo removed", ip=self.client_ip())
            return self.json({"ok": True, **saved})
        if path == "/api/admin/alerts/settings":
            s = self.require(tech=True, admin=True)
            try:
                saved = alerts.save(self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "alert settings changed", ip=self.client_ip())
            return self.json({"ok": True, "settings": saved, "teams_ready": integ.configured("teams")})
        if path == "/api/admin/alerts/test":
            s = self.require(tech=True, admin=True)
            try:
                msg = alerts.test(str(self.body().get("channel") or ""))
            except (ValueError, IntegrationError) as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "test alert sent", ip=self.client_ip(), detail=msg)
            return self.json({"ok": True, "detail": msg})
        if path == "/api/admin/offsite":
            s = self.require(tech=True, admin=True)
            try:
                offsite.save(self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "off-site backup settings changed", offsite.where(), self.client_ip())
            return self.json({"ok": True, **offsite.public()})
        if path == "/api/admin/wgport":   # move WireGuard to another UDP port
            s = self.require(tech=True, admin=True)
            old = wgport.port
            try:
                wgport.start(int(str(self.body().get("port") or "0").strip() or 0))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "WireGuard port move started", f"UDP {old} -> {wgport.port}", self.client_ip())
            return self.json({"ok": True, **wgport.info()})
        if path == "/api/admin/wgport/close":   # finish a move: stop relaying the old port and close it
            s = self.require(tech=True, admin=True)
            try:
                old, left = wgport.old, wgport.close_old()
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "old WireGuard port closed", f"UDP {old}", self.client_ip(),
                     detail=f"{left} router(s) hadn't moved yet" if left else "every router had moved")
            return self.json({"ok": True, "left": left, **wgport.info()})
        if path == "/api/admin/offsite/test":
            s = self.require(tech=True, admin=True)
            try:
                return self.json({"ok": True, "detail": offsite.test()})
            except OffsiteError as e:
                return self.json({"ok": False, "detail": str(e)})
        if path == "/api/admin/offsite/run":   # back up now (in the background)
            s = self.require(tech=True, admin=True)
            if offsite.running:
                raise HttpError(400, "An off-site backup is already running.")
            threading.Thread(target=offsite.run, args=("manual",), daemon=True, name="offsite-now").start()
            db.audit(s["email"], "off-site backup started", offsite.where(), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/admin/archive":   # log archiving settings
            s = self.require(tech=True, admin=True)
            try:
                archive.save(self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "log archiving settings changed", archive.where(), self.client_ip())
            return self.json({"ok": True, **archive.public()})
        if path == "/api/admin/archive/test":
            self.require(tech=True, admin=True)
            try:
                return self.json({"ok": True, "detail": archive.test()})
            except archivedest.ArchiveError as e:
                return self.json({"ok": False, "detail": str(e)})
        if path == "/api/admin/archive/run":   # archive any complete, not-yet-archived months now (in the background)
            s = self.require(tech=True, admin=True)
            if archive.running:
                raise HttpError(400, "An archive run is already going.")
            threading.Thread(target=archive.run, args=("manual",), daemon=True, name="archive-now").start()
            db.audit(s["email"], "log archive run started", archive.where(), self.client_ip())
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/devices/(\d+)/winbox/(open|fix|enable)", path):
            # opening: any technician - the session's router login is read-only for read-only technicians; fixing the
            # router's Winbox service changes the router, so that needs write access
            # client admins may open (where turned on for their organization) but never change the router's Winbox service
            s = self.require(tech=m.group(2) != "open", write=m.group(2) != "open")
            d = self.device_for(s, m.group(1))
            s, group = self.require_winbox(d, s)
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router must be online.")
            cl = poller.client(d)
            try:
                if m.group(2) in ("fix", "enable"):   # let TikManager's address reach Winbox (and turn it on, restricted to that address)
                    svc = cl.winbox_allow(controller_ip_for(d), enable=m.group(2) == "enable")
                    db.audit(s["email"], "router Winbox service changed for TikManager", d["name"], self.client_ip(), org_id=d["org_id"],
                             detail=f"available from: {svc['address'] or 'anywhere'}, {'off' if svc['disabled'] else 'on'}")
                    return self.json({"ok": True, "service": svc})
                svc = cl.winbox_service()
            except RouterError as e:
                raise HttpError(502, f"The router didn't answer: {e}") from None
            if svc["disabled"]:
                raise HttpError(400, "Winbox is turned off on this router - turn it on for TikManager first.")
            if not winbox_allows_tikmanager(svc["address"]):
                raise HttpError(400, "This router's Winbox only accepts certain addresses - allow TikManager's tunnel address first.")
            allow = str(self.body().get("allow_ip") or self.client_ip()).strip()
            try:
                return self.json({"ok": True, "session": winbox.open(d, s["email"], allow, svc["port"], group),
                                  "host": urllib.parse.urlparse(settings.public_url).hostname})
            except ValueError as e:
                raise HttpError(400, str(e)) from None
        if m := re.fullmatch(r"/api/winbox/(\d+)/(extend|close)", path):
            s = self.require()   # a client admin can only extend / close their own sessions (winbox checks the owner)
            if s["kind"] == "client" and self.client_access(s)[0] == "off":
                raise HttpError(403, "Winbox isn't turned on for your organization.")
            try:
                if m.group(2) == "extend":
                    return self.json({"ok": True, "session": winbox.extend(int(m.group(1)), s["email"], s["kind"] == "tech" and roles.is_admin(s))})
                winbox.close(int(m.group(1)), s["email"], s["kind"] == "tech" and roles.is_admin(s), why=f"closed by {s['email']}")
                return self.json({"ok": True})
            except ValueError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/admin/reachability-test":   # connectivity test from the internet (runs ~20 s in the background)
            s = self.require(tech=True, admin=True)
            try:
                reach.start()
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "connectivity test started", observatory.host, self.client_ip())
            return self.json({"ok": True, "reachability": reach.info()})
        if path == "/api/admin/observatory-scan":   # Mozilla Observatory scan of the public URL, now
            s = self.require(tech=True, admin=True)
            try:
                res = observatory.scan()
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "Mozilla Observatory scan", observatory.host, self.client_ip(), detail=res.get("grade") or res.get("error") or "")
            return self.json({**updates.info(), "observatory": observatory.info()})
        if path == "/api/admin/security-check":   # ask the root helper to run the read-only server check now
            s = self.require(tech=True, admin=True)
            try:
                updates.request_security()
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "server security check requested", ip=self.client_ip())
            return self.json({**updates.info(), "observatory": observatory.info()})
        if path == "/api/admin/update-check":
            self.require(tech=True, admin=True)
            updates.check()
            return self.json(updates.info())
        if path == "/api/mikrotik-docs/refresh":   # pull MikroTik's documentation index again (runs in the background)
            s = self.require(tech=True)
            if not self.can(s, "settings"):
                raise HttpError(403, "You can't refresh the documentation.")
            if mdocs.status()["running"]:
                return self.json({"ok": True, **mdocs.status()})

            def run():
                try:
                    mdocs.refresh()
                except DocsError:
                    pass   # kept as "error" in the index, and shown on the page
                except Exception:  # noqa: BLE001
                    traceback.print_exc()
            threading.Thread(target=run, daemon=True, name="mikrotik-docs-refresh").start()
            db.audit(s["email"], "MikroTik documentation refresh", "manual.mikrotik.com", self.client_ip())
            return self.json({"ok": True, **mdocs.status(), "running": True})
        if path == "/api/admin/update-channel":   # stable (default) or beta - which releases this installation is offered
            s = self.require(tech=True, admin=True)
            ch = str(self.body().get("channel") or "")
            try:
                updates.set_channel(ch)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "update channel changed", ch, self.client_ip())
            updates.check()
            return self.json(updates.info())
        if path == "/api/admin/upgrade":   # hand the upgrade to the root updater (tikmanager-update.path)
            s = self.require(tech=True, admin=True)
            version = str(self.body().get("version") or "").strip()
            try:
                updates.request(version)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "upgrade requested", f"{__version__} -> {version}", self.client_ip())
            return self.json({"ok": True, **updates.info()})
        if path == "/api/admin/settings":   # Admin > Settings: staff sign-in, Microsoft sign-in, router settings
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                saved = sysconf.save(b)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            changed = sorted(k for k in b if k in ("tech_domains", "tech_admins", "entra_tenant_id", "entra_client_id", "wg_endpoint", "ping_target"))
            if b.get("entra_client_secret") or b.get("clear_entra_secret"):
                changed.append("entra_client_secret")
            db.audit(s["email"], "settings changed", ip=self.client_ip(), detail=", ".join(changed))   # names only, never values
            return self.json({"ok": True, **saved})
        if path in ("/api/logs/rules", "/api/logs/rules/delete", "/api/logs/rules/test"):
            s = self.require(tech=True, admin=not path.endswith("/test"))
            b = self.body()
            devs = db.q("SELECT id, name, org_id, tags FROM devices WHERE state='adopted'")
            try:
                if path.endswith("/test"):
                    return self.json(routerlogs.test(b, devs))
                if path.endswith("/delete"):
                    routerlogs.delete_rule(str(b.get("id") or ""))
                    db.audit(s["email"], "log alert rule deleted", str(b.get("id") or ""), self.client_ip())
                    return self.json({"ok": True})
                r = routerlogs.save_rule(b)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "log alert rule saved", r["name"], self.client_ip(), detail=r["pattern"])
            return self.json({"ok": True, "rule": r})
        if path in ("/api/admin/webhooks", "/api/admin/webhooks/delete"):
            s = self.require(tech=True, admin=True)
            b = self.body()
            from alerts import KINDS as ALERT_KINDS
            try:
                if path.endswith("/delete"):
                    alerts.webhooks.delete(str(b.get("id") or ""))
                    db.audit(s["email"], "webhook deleted", str(b.get("id") or ""), self.client_ip())
                    return self.json({"ok": True})
                h = alerts.webhooks.save(b, ALERT_KINDS)
            except WebhookError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "webhook saved", h["name"], self.client_ip(), detail=h["format"])
            return self.json({"ok": True, "id": h["id"]})
        if path == "/api/admin/credentials/check":   # read expiry dates from the services now
            s = self.require(tech=True, perm="integrations")
            n = creds.check_all(force=True)
            creds.check_use(force=True)
            return self.json({"ok": True, "read": n, "creds": creds.list()})
        if m := re.fullmatch(r"/api/admin/credentials/([a-z]+:[a-z0-9_]+)", path):   # dates for a key the service can't tell us about
            s = self.require(tech=True, perm="integrations")
            b = self.body()
            try:
                what = creds.set_manual(m.group(1), b.get("created"), b.get("expires"), bool(b.get("never")), b.get("note"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "key expiry date set", what, self.client_ip(),
                     detail="never expires" if b.get("never") else f"expires {b.get('expires') or 'unknown'}")
            return self.json({"ok": True, "creds": creds.list()})
        if path == "/api/admin/api-keys":   # create an outbound read API token (administrators); the token is shown once
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row, token = apikeys.create(b.get("name"), b.get("scopes"), s["email"],
                                            b.get("expires_days", 365), b.get("allow_ips", ""))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "API key created", row["name"], self.client_ip(), detail=",".join(row["scopes"]))
            return self.json({"ok": True, "key": row, "token": token})   # token: shown once, never retrievable again
        if m := re.fullmatch(r"/api/admin/api-keys/(\d+)", path):   # rename / change scopes / enable-disable
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row = apikeys.update(int(m.group(1)), name=b.get("name"), scopes=b.get("scopes"), enabled=b.get("enabled"),
                                     expires_days=b.get("expires_days"), allow_ips=b.get("allow_ips"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            if not row:
                raise HttpError(404, "No such API key.")
            db.audit(s["email"], "API key changed", row["name"], self.client_ip())
            return self.json({"ok": True, "key": row})
        if m := re.fullmatch(r"/api/admin/api-keys/(\d+)/delete", path):   # revoke a token for good
            s = self.require(tech=True, admin=True)
            apikeys.delete(int(m.group(1)))
            db.audit(s["email"], "API key revoked", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/admin/collectors":   # create a collector for a client; the enroll token + install command are shown once
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row, token = collectors.create(b.get("org_id"), b.get("name"), s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "collector created", f"{row['org']} / {row['name']}", self.client_ip())
            url = settings.public_url.rstrip("/")
            install = (f"powershell -ExecutionPolicy Bypass -Command \"& ([scriptblock]::Create("
                       f"(irm '{url}/collector/install.ps1'))) -Server '{url}' -Key '{token}'\"")
            return self.json({"ok": True, "collector": row, "token": token, "install": install})   # token: shown once
        if path == "/api/gateways":   # create an Ubuntu Gateway for a client; enrol token + install command shown once
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                g, token = gateways.create(b.get("org_id"), b.get("name"), s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "gateway created", f"{g['org']} / {g['name']}", self.client_ip())
            url = settings.public_url.rstrip("/")
            install = f"curl -fsSL {url}/gateway/install.sh | sudo bash -s -- --server {url} --key {token}"
            return self.json({"ok": True, "gateway": g, "token": token, "install": install})
        if m := re.fullmatch(r"/api/gateways/(\d+)", path):   # rename / site / notes / overlay / endpoint / lan / port
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                g = gateways.update(int(m.group(1)), name=b.get("name"), site=b.get("site"), notes=b.get("notes"),
                                    enabled=b.get("enabled"), overlay_net=b.get("overlay_net"), endpoint=b.get("endpoint"),
                                    lan_ip=b.get("lan_ip"), wg_port=b.get("wg_port"), update_policy=b.get("update_policy"),
                                    firewall_policy=b.get("firewall_policy"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            if not g:
                raise HttpError(404, "No such gateway.")
            db.audit(s["email"], "gateway changed", g["name"], self.client_ip())
            return self.json({"ok": True, "gateway": g})
        if m := re.fullmatch(r"/api/gateways/(\d+)/approve", path):   # create its management WireGuard peer + allocate its overlay
            s = self.require(tech=True, admin=True)
            try:
                g = gateways.approve(int(m.group(1)))
            except (ValueError, RuntimeError) as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "gateway approved", g["name"], self.client_ip(), org_id=g["org_id"])
            return self.json({"ok": True, "gateway": g})
        if m := re.fullmatch(r"/api/gateways/(\d+)/delete", path):   # revoke a gateway (removes its management peer)
            s = self.require(tech=True, admin=True)
            g = gateways.get(int(m.group(1)))
            gateways.delete(int(m.group(1)))
            if g:
                db.audit(s["email"], "gateway deleted", g["name"], self.client_ip())
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/gateways/(\d+)/tunnels", path):   # build a WireGuard tunnel from this gateway to a remote router
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                tid = gateways.create_tunnel(int(m.group(1)), b.get("router_device_id"), b.get("subnets_router") or [], s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "gateway tunnel created", f"gateway #{m.group(1)} -> router #{b.get('router_device_id')}", self.client_ip())
            if b.get("apply"):
                gateways.apply_tunnel(tid, s["email"])
            return self.json({"ok": True, "id": tid})
        if m := re.fullmatch(r"/api/gateway-tunnels/(\d+)/(apply|remove|delete)", path):
            s = self.require(tech=True, admin=True)
            act = m.group(2)
            started = (gateways.apply_tunnel(int(m.group(1)), s["email"]) if act == "apply"
                       else gateways.remove_tunnel(int(m.group(1)), s["email"], delete=act == "delete"))
            if not started:
                raise HttpError(409, "That tunnel is being applied right now - try again in a moment.")
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/gateways/(\d+)/clients", path):   # add a Windows/laptop client to the gateway's overlay
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                r = gateways.add_client(int(m.group(1)), b.get("name"), b.get("routes") or [], b.get("full"), s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            return self.json({"ok": True, **r})
        if m := re.fullmatch(r"/api/gateways/(\d+)/clients/(\d+)/(link|delete)", path):
            s = self.require(tech=True, admin=True)
            try:
                if m.group(3) == "link":
                    return self.json({"ok": True, **gateways.client_link(int(m.group(1)), int(m.group(2)))})
                gateways.remove_client(int(m.group(1)), int(m.group(2)), s["email"])
                return self.json({"ok": True})
            except ValueError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/dev/gateway":   # dev only: create + register a simulated gateway so the whole UI/flows are demoable
            if not settings.dev:
                raise HttpError(404, "Not found.")
            s = self.require(tech=True)
            org = db.one("SELECT id FROM orgs WHERE active=1 ORDER BY id LIMIT 1")
            if not org:
                raise HttpError(400, "Add a client first.")
            g, _tok = gateways.create(org["id"], "Ubuntu Gateway " + __import__("secrets").token_hex(2), s["email"])
            pub = lambda tag: base64.b64encode(__import__("hashlib").sha256(f"{tag}-{g['id']}".encode()).digest()).decode()
            gateways.register(gateways.row(g["id"]), {"mgmt_pubkey": pub("gwm"), "overlay_pubkey": pub("gwo"),
                              "endpoint": f"gw{g['id']}.example.com:51821", "lan_ip": "192.168.1.15",
                              "os_info": {"distro": "Ubuntu 24.04 LTS", "kernel": "6.8.0-56-generic", "cores": 2,
                                          "cpu_pct": 4, "mem_pct": 22, "disk_pct": 31, "uptime": "6 days, 2 hours", "wireguard": "1.0.20210914"}})
            return self.json({"ok": True, "gateway": gateways.get(g["id"])})
        if m := re.fullmatch(r"/api/admin/collectors/(\d+)", path):   # rename / enable-disable / scan ranges / interval
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row = collectors.update(int(m.group(1)), name=b.get("name"), enabled=b.get("enabled"),
                                        ranges=b.get("ranges"), interval_min=b.get("interval_min"),
                                        snmp_enabled=b.get("snmp_enabled"), communities=b.get("communities"),
                                        dhcp_enabled=b.get("dhcp_enabled"), dhcp_servers=b.get("dhcp_servers"), ad_enabled=b.get("ad_enabled"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            if not row:
                raise HttpError(404, "No such collector.")
            db.audit(s["email"], "collector changed", row["name"], self.client_ip())
            return self.json({"ok": True, "collector": row})
        if m := re.fullmatch(r"/api/admin/collectors/(\d+)/delete", path):   # revoke a collector for good
            s = self.require(tech=True, admin=True)
            collectors.delete(int(m.group(1)))
            db.audit(s["email"], "collector deleted", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/kb":   # add a Knowledge Base article (administrators)
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row = kb.create(b.get("title"), b.get("category"), b.get("body"), s["email"], b.get("pinned"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "kb article added", row["title"], self.client_ip())
            return self.json({"ok": True, "article": row})
        if m := re.fullmatch(r"/api/kb/(\d+)", path):   # edit an article (administrators)
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                row = kb.update(int(m.group(1)), title=b.get("title"), category=b.get("category"), body=b.get("body"), pinned=b.get("pinned"))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            if not row:
                raise HttpError(404, "No such article.")
            db.audit(s["email"], "kb article changed", row["title"], self.client_ip())
            return self.json({"ok": True, "article": row})
        if m := re.fullmatch(r"/api/kb/(\d+)/delete", path):   # delete an article (administrators)
            s = self.require(tech=True, admin=True)
            kb.delete(int(m.group(1)))
            db.audit(s["email"], "kb article deleted", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/isps/detect":   # look up every router's ISP now (and Cloudflare Radar)
            self.require(tech=True, perm="devices")
            threading.Thread(target=lambda: (isps.detect(), isps.refresh_radar(force=True)), daemon=True, name="isp-detect").start()
            return self.json({"ok": True})
        if path == "/api/isps/radar-test":   # check the Cloudflare Radar token now and say what came back
            self.require(tech=True, perm="integrations")
            r = isps.refresh_radar(force=True) or {}
            if r.get("error"):
                return self.json({"ok": False, "detail": r["error"]})
            return self.json({"ok": True, "detail": f"Connected - checked {r['asns']} ISP network{'s' if r['asns'] != 1 else ''}: "
                              + (f"{r['with_outages']} with outages in the last 7 days ({r['ongoing']} ongoing)." if r["with_outages"] else "no outages reported in the last 7 days.")})
        if path == "/api/isps/radar-token":   # {token}: Cloudflare Radar API token (stored encrypted)
            s = self.require(tech=True, perm="integrations")
            b = self.body()
            integ.save("cloudflare", {"token": str(b.get("token") or "").strip(), "clear": ["token"] if b.get("clear") else []})
            db.audit(s["email"], "integration settings changed", "Cloudflare Radar", self.client_ip())
            threading.Thread(target=lambda: isps.refresh_radar(force=True), daemon=True, name="radar").start()
            return self.json({"ok": True})
        if path == "/api/checks":   # add / change a critical check
            s = self.require(tech=True, perm="devices")
            try:
                cid = checks.save(self.body(), s["email"])
            except CheckError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "critical check saved", str(self.body().get("name") or self.body().get("target") or cid), self.client_ip())
            checks.run_now(cid)
            return self.json({"ok": True, "id": cid})
        if m := re.fullmatch(r"/api/checks/(\d+)/(delete|run|exclude|include)", path):   # exclude / include need {device_id}
            s = self.require(tech=True, perm="devices")
            cid, act = int(m.group(1)), m.group(2)
            try:
                if act == "delete":
                    checks.delete(cid)
                elif act == "run":
                    checks.run_now(cid)
                else:
                    checks.exclude(cid, int(self.body().get("device_id") or 0), act == "exclude")
            except CheckError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], f"critical check {act}", str(cid), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/roles":   # add / change a custom role {id?, name, perms, about}
            s = self.require(tech=True, perm="techs")
            b = self.body()
            if not roles.is_admin(s) and set(b.get("perms") or []) - roles.perms(s):
                raise HttpError(403, "You can only give a role permissions you have yourself.")
            if b.get("id") and not self.within_own(s, b["id"]):   # nor rewrite a role broader than yours (and everyone on it)
                raise HttpError(403, "You can only change a role whose permissions you all have yourself.")
            try:
                r = roles.save(b, s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "role saved", r["name"], self.client_ip(), detail=",".join(r["perms"]))
            return self.json({"ok": True, "role": r})
        if m := re.fullmatch(r"/api/roles/([\w-]+)/delete", path):
            s = self.require(tech=True, perm="techs")
            if not self.within_own(s, m.group(1)):
                raise HttpError(403, "You can only delete a role whose permissions you all have yourself.")
            try:
                roles.delete(m.group(1))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "role deleted", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/client-roles":   # add / change a custom client role {id?, name, perms, about}
            s = self.require(tech=True, perm="clients")
            try:
                r = client_roles.save(self.body(), s["email"])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "client role saved", r["name"], self.client_ip(), detail=",".join(r["perms"]))
            return self.json({"ok": True, "role": r})
        if m := re.fullmatch(r"/api/client-roles/([\w-]+)/delete", path):
            s = self.require(tech=True, perm="clients")
            try:
                client_roles.delete(m.group(1))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "client role deleted", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/roles/default":   # {role}: what new Microsoft sign-ins get
            s = self.require(tech=True, perm="techs")
            rid = str(self.body().get("role") or "")
            if not self.within_own(s, rid):   # new sign-ins would get more than whoever chose it has
                raise HttpError(403, "You can only make a role the default if you have all its permissions yourself.")
            try:
                roles.set_default(rid)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "default role for new sign-ins", rid, self.client_ip())
            return self.json({"ok": True})
        if path == "/api/messages/ack":   # {ids: [...]} or {all: true}
            s = self.require()
            b = self.body()
            n = msgs.ack(s, None if b.get("all") else [int(i) for i in b.get("ids") or [] if str(i).isdigit()][:500])
            return self.json({"ok": True, "acked": n, "unread": msgs.unread(s)})
        if path == "/api/messages/unack":   # {ids: [...]}: back to unread
            s = self.require()
            msgs.unack(s, [int(i) for i in self.body().get("ids") or [] if str(i).isdigit()][:500])
            return self.json({"ok": True, "unread": msgs.unread(s)})
        if path == "/api/messages/post":   # administrators: a notice to technicians or everyone {title, body, audience}
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                mid = msgs.post(b.get("title"), b.get("body"), b.get("audience") or "tech", s["email"], bool(b.get("always")))
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "message posted", str(b.get("title") or "")[:80], self.client_ip(), detail=str(b.get("audience")))
            return self.json({"ok": True, "id": mid})
        if m := re.fullmatch(r"/api/messages/(\d+)/delete", path):   # administrators: remove a notice (or a release note)
            s = self.require(tech=True, admin=True)
            msgs.delete(int(m.group(1)))
            db.audit(s["email"], "message deleted", m.group(1), self.client_ip())
            return self.json({"ok": True})
        if path == "/api/region/token":   # {token}: the IPinfo Lite token (stored encrypted, never sent back)
            s = self.require(tech=True, admin=True)
            b = self.body()   # read once - the request body can't be read twice
            integ.save("ipinfo", {"token": str(b.get("token") or "").strip(), "clear": ["token"] if b.get("clear") else []})
            db.audit(s["email"], "integration settings changed", "IPinfo (region blocking)", self.client_ip())
            if integ.config("ipinfo").get("token"):
                threading.Thread(target=lambda: geo.update() if not geo.state["running"] else None, daemon=True, name="geo-update").start()
            return self.json({"ok": True})
        if path == "/api/region/update":   # download the country data now (background)
            s = self.require(tech=True, admin=True)
            if not integ.config("ipinfo").get("token") and not settings.dev:
                raise HttpError(400, "Add your IPinfo Lite token first (free at ipinfo.io).")
            if not geo.state["running"]:
                def run():
                    try:
                        geo.update()
                        region.kick(manual=False)
                    except GeoError:
                        pass   # shown on the page (geo.state)
                threading.Thread(target=run, daemon=True, name="geo-update").start()
            return self.json({"ok": True})
        if path == "/api/region/threats/update":   # download the known-bad-network lists now (background)
            self.require(tech=True, admin=True)
            if not threats.state["running"]:
                def run_t():
                    try:
                        threats.update()
                        region.kick(manual=False)
                    except ThreatError:
                        pass   # shown on the page
                threading.Thread(target=run_t, daemon=True, name="threat-update").start()
            return self.json({"ok": True})
        if path == "/api/region/policy":   # {org_id, enabled, mode, direction, countries, skip, exceptions}
            s = self.require(tech=True, write=True)
            b = self.body()
            org = db.one("SELECT id, name FROM orgs WHERE id=?", (int(b.get("org_id") or 0),))
            if not org:
                raise HttpError(400, "Client not found.")
            if b.get("enabled") and not geo.countries():
                raise HttpError(400, "The country data hasn't been downloaded yet.")
            try:
                pol = region.save_policy(org["id"], b)
            except RegionError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "region blocking", org["name"], self.client_ip(),
                     detail=f"{'on' if pol['enabled'] else 'off'}: {pol['mode']} {','.join(pol['countries'])} ({pol['direction']})"
                            f"; known bad networks {'on' if pol['threats'] else 'off'}")
            region.kick(org["id"])
            return self.json({"ok": True, "policy": pol})
        if path == "/api/region/sync":   # {org_id}: bring this client's routers in line now
            self.require(tech=True, write=True)
            region.kick(int(self.body().get("org_id") or 0) or None)
            return self.json({"ok": True})
        if path == "/api/security/autoblock/settings":
            s = self.require(tech=True, admin=True)
            try:
                cfg = autoblock.save(self.body())
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "auto-block settings", cfg["mode"], self.client_ip(), json.dumps(cfg))
            return self.json(cfg)
        if path == "/api/security/unban":   # {ip}: lift fail2ban's ban on this server (SSH)
            s = self.require(tech=True, write=True)
            ip = str(self.body().get("ip") or "").strip()[:64]
            try:
                r = f2b.unban(ip)
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            if r["ok"]:
                secev.record("server", "unbanned", "", ip, "fail2ban", f"unblocked by {s['email']}")
                db.audit(s["email"], "address unblocked on the server (fail2ban)", ip, self.client_ip())
                return self.json({"ok": True})
            raise HttpError(400, f"fail2ban didn't unblock it: {r['detail']}")
        if path in ("/api/security/autoblock/block", "/api/security/autoblock/release"):
            s = self.require(tech=True, write=True)
            ip = str(self.body().get("ip") or "").strip()[:64]
            try:
                if path.endswith("/block"):
                    autoblock.block(ip, s["email"], reason="blocked by hand")
                    threading.Thread(target=lambda: (autoblock.push(), autoblock.ensure_rules()), daemon=True, name="autoblock-push").start()
                    return self.json({"ok": True})
                return self.json({"ok": True, "failed": [], "routers": autoblock.release(ip, s["email"])})
            except ValueError as e:
                raise HttpError(400, str(e)) from None
        if path == "/api/security/autoblock/rule":   # add the raw drop rule for the block list to one router
            s = self.require(tech=True, write=True)
            d = self.device_for(s, str(self.body().get("device_id") or "0"))
            if d["state"] != "adopted" or not d["online"]:
                raise HttpError(400, "The router is offline.")
            try:
                autoblock.add_rule(d, s["email"])
            except RouterError as e:
                raise HttpError(502, str(e)) from None
            return self.json({"ok": True})
        if path == "/api/admin/lifecycle":   # set / clear the standard replacement for a router model
            s = self.require(tech=True, admin=True)
            b = self.body()
            try:
                lifecycle.set_override(str(b.get("model") or "")[:80], str(b.get("product") or "")[:200])
            except ValueError as e:
                raise HttpError(400, str(e)) from None
            db.audit(s["email"], "replacement suggestion " + ("set" if b.get("product") else "cleared"), str(b.get("model") or "")[:80],
                     self.client_ip(), str(b.get("product") or "")[:200])
            return self.json({"ok": True})
        if path == "/api/admin/system":
            s = self.require(tech=True, admin=True)
            b = self.body()
            detail = []
            if "backup_hour" in b or "backup_keep_versions" in b:   # the Backups card
                try:
                    hour, keep = int(b.get("backup_hour")), int(b.get("backup_keep_versions"))
                except (TypeError, ValueError):
                    raise HttpError(400, "Enter whole numbers.") from None
                if not 0 <= hour <= 23 or not 1 <= keep <= 100:
                    raise HttpError(400, "Backup hour must be 0-23 and versions to keep 1-100.")
                db.set_setting("backup_hour", hour)
                db.set_setting("backup_keep_versions", keep)
                backups.prune()
                detail.append(f"backup hour {hour}, keep {keep} versions")
            if "backup_mirror" in b:
                db.set_setting("backup_mirror", "1" if b.get("backup_mirror") else "0")
            if "log_keep_days" in b or "flow_keep_days" in b:   # the Log retention card
                try:
                    lk, fk = int(b.get("log_keep_days")), int(b.get("flow_keep_days"))
                except (TypeError, ValueError):
                    raise HttpError(400, "Enter whole numbers.") from None
                if not (1 <= lk <= 90 and 1 <= fk <= 90):
                    raise HttpError(400, "Keep router logs and flows for 1 to 90 days.")
                db.set_setting("log_keep_days", lk)
                db.set_setting("flow_keep_days", fk)
                routerlogs.prune()   # apply right away so shrinking the window frees space now
                flowlog.prune()
                detail.append(f"logs {lk}d, flows {fk}d")
            db.audit(s["email"], "system settings changed", ip=self.client_ip(), detail="; ".join(detail))
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/users/(\d+)/role", path):
            s = self.require(tech=True, admin=True)
            u = db.one("SELECT * FROM users WHERE id=?", (int(m.group(1)),))
            role = str(self.body().get("role") or "")
            if not u:
                raise HttpError(404, "User not found.")
            if u["kind"] == "tech":
                if role != ROLE_NONE and not roles.get(role):
                    raise HttpError(400, "No such role.")
                if not self.can(s, "techs"):
                    raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL['techs']}.")
                # The 'techs' permission manages technicians, it doesn't make an administrator: a role you hand out (to
                # yourself too) has only permissions you hold, and nobody broader than you is moved.
                if not self.within_own(s, role) or not self.within_own(s, u["role"]):
                    raise HttpError(403, "You can only give or change roles whose permissions you all have yourself.")
                if (role == ROLE_ADMIN or u["role"] == ROLE_ADMIN) and not roles.is_admin(s):
                    raise HttpError(403, "Only administrators can make someone an administrator, or change an administrator's role.")
                if u["email"] == s["email"] and role != ROLE_ADMIN and roles.is_admin(s):
                    raise HttpError(400, "You can't remove your own administrator role.")
                if u["role"] == ROLE_ADMIN and role != ROLE_ADMIN and not db.one(
                        "SELECT 1 FROM users WHERE kind='tech' AND role=? AND disabled=0 AND id<>?", (ROLE_ADMIN, u["id"])):
                    raise HttpError(400, "That's the last administrator - make someone else an administrator first.")
            elif not client_roles.get(role):
                raise HttpError(400, "No such client role.")
            db.run("UPDATE users SET role=? WHERE id=?", (role, u["id"]))
            db.audit(s["email"], "role changed", u["email"], self.client_ip(), org_id=u["org_id"], detail=role)
            return self.json({"ok": True})
        if m := re.fullmatch(r"/api/users/(\d+)/edit", path):
            return self.edit_user(int(m.group(1)))
        if path == "/api/users/invite":
            return self.invite()
        if m := re.fullmatch(r"/api/users/(\d+)/(disable|enable|reset-mfa|resend|delete)", path):
            return self.user_action(int(m.group(1)), m.group(2))
        raise HttpError(404, "Not found.")

    # --- sign-in ------------------------------------------------------------------------------------------
    def sso_callback(self, q):
        # Route to whichever provider started this sign-in (each keeps its own pending-state table), so Microsoft and
        # OIDC can both be configured at once.
        state = q.get("state", "")
        prov = oidc if oidc.owns_state(state) else entra
        provider = "oidc" if prov is oidc else "microsoft"
        try:
            who, ret = prov.complete(q, read_cookie(self.headers.get("Cookie"), STATE_COOKIE))
        except AuthError as e:
            db.audit("", f"sign-in failed ({provider})", ip=self.client_ip(), detail=str(e))
            secev.record("tikmanager", "login_failed", "", self.client_ip(), provider, str(e)[:200])
            # the message can carry text from the callback URL (error_description) - always escaped
            return self.send(403, f"<!doctype html><title>TikManager</title><p>{html.escape(str(e))}</p><p><a href='/login'>Back</a></p>".encode(),
                             "text/html; charset=utf-8")
        email = who["email"]
        sub = who.get("oid") or who.get("sub")   # the IdP's stable subject id (Microsoft 'oid' / OIDC 'sub')
        admins = {x.strip().lower() for x in settings.tech_admins.split(",") if x.strip()}
        domains = {x.strip().lower().lstrip("@") for x in settings.tech_domains.split(",") if x.strip()}
        # the account is tied to the IdP's permanent subject id: a renamed/reused email never inherits the account
        user = db.one("SELECT * FROM users WHERE sso_provider=? AND entra_oid=?", (provider, sub))
        if user:
            email = user["email"]
        else:
            # Not linked yet: the address decides which account (or whether a technician account is made). From a
            # general OIDC provider that's only trusted when the provider verified it - otherwise anyone who can
            # register there as admin@yourcompany could take that account. (Microsoft: addresses are the tenant's own.)
            if provider == "oidc" and not who.get("email_verified"):
                why = "no email address" if not email else "an email address it hasn't verified"
                db.audit(email, "sign-in refused (oidc: unverified email)", ip=self.client_ip())
                secev.record("tikmanager", "login_failed", email, self.client_ip(), "oidc", f"the provider sent {why}")
                return self.send(403, ("<!doctype html><title>TikManager</title><meta name=viewport content='width=device-width'>"
                                       f"<p>Your sign-in provider sent {html.escape(why)}, so TikManager can't tell which account is "
                                       "yours. Ask whoever runs it to mark your email address as verified (and to include the "
                                       "<b>email</b> scope), then try again.</p><p><a href='/login'>Back</a></p>").encode(),
                                 "text/html; charset=utf-8")
            user = db.one("SELECT * FROM users WHERE email=?", (email,)) if email else None
        # Client (customer) users may use SSO only when it's turned on for clients and the account is set up for it.
        if user and user["kind"] == "client":
            client_ok = (provider == "microsoft" and settings.client_ms_mode in ("guest", "multi")) or \
                        (provider == "oidc" and settings.client_oidc_mode == "on")
            if not (client_ok and user["ms_login"] and (user["sso_provider"] or "microsoft") == provider):
                raise HttpError(403, "That address belongs to a client account - sign in with your password instead.")
            dom = (user["ms_domain"] or "").strip().lower()
            if dom and not (email.endswith("@" + dom) or (who.get("tid") or "").lower() == dom):
                db.audit(email, f"client {provider} sign-in refused (wrong domain)", ip=self.client_ip(), org_id=user["org_id"])
                raise HttpError(403, "This account signs in from a different domain - check with your IT provider.")
            if user["entra_oid"] and user["entra_oid"] != sub:
                db.audit(email, "sign-in refused (different account)", ip=self.client_ip(), org_id=user["org_id"])
                raise HttpError(403, f"{email} is linked to a different sign-in. Ask your IT provider to reset it.")
            if user["disabled"]:
                raise HttpError(403, "Your account is disabled.")
            if not user["entra_oid"]:
                db.run("UPDATE users SET entra_oid=?, sso_provider=? WHERE id=?", (sub, provider, user["id"]))
            db.audit(email, f"client {provider} sign-in", ip=self.client_ip(), org_id=user["org_id"])
            return self.redirect(ret or "/", [("Set-Cookie", self.start_session(user)), ("Set-Cookie", cookie(STATE_COOKIE, "", 0, settings.secure_cookies))])
        # Technicians: Microsoft requires membership of YOUR tenant; OIDC trusts the (signature-verified) issuer plus the
        # tech-domain / admin allowlist below.
        if provider == "microsoft" and not who.get("member", True):
            raise HttpError(403, "Only accounts from your own Microsoft organization can be technicians.")
        if user and user["entra_oid"] and user["entra_oid"] != sub:
            db.audit(email, "sign-in refused (different account)", ip=self.client_ip())
            raise HttpError(403, f"{email} is linked to a different sign-in. An administrator can use "
                                 "Reset sign-in for it on Admin > Technicians.")
        if user and not user["entra_oid"]:
            db.run("UPDATE users SET entra_oid=?, sso_provider=? WHERE id=?", (sub, provider, user["id"]))
            db.audit(email, f"account linked to its {provider} sign-in (first sign-in)", ip=self.client_ip())
        if not user:
            if email not in admins and email.split("@")[-1] not in domains:
                db.audit(email, "sign-in refused (not a technician)", ip=self.client_ip())
                raise HttpError(403, f"{email} isn't allowed to sign in to TikManager.")
            uid = db.run("INSERT INTO users (email, name, kind, role, created_at, entra_oid, sso_provider) VALUES (?,?,?,?,?,?,?)",
                         (email, who["name"], "tech", ROLE_ADMIN if email in admins else roles.default(), now(), sub, provider))
            user = db.one("SELECT * FROM users WHERE id=?", (uid,))
            db.audit(email, f"technician account created (first {provider} sign-in)", ip=self.client_ip(), detail=user["role"])
        if user["disabled"]:
            raise HttpError(403, "Your TikManager account is disabled.")
        if user["role"] == ROLE_NONE and email not in admins:
            return self.send(403, ("<!doctype html><title>TikManager</title><meta name=viewport content='width=device-width'>"
                                   "<p>You're signed in, but your TikManager account is waiting for an administrator to give it a role "
                                   "(Admin &gt; Technicians). Try again once they have.</p><p><a href='/login'>Back</a></p>").encode(),
                             "text/html; charset=utf-8")
        if who.get("photo") is not None:   # refresh the Microsoft profile photo for the account bubble (OIDC sends none)
            db.run("UPDATE users SET photo=? WHERE id=?", (who.get("photo") or None, user["id"]))
        set_cookie = self.start_session(user)
        return self.redirect(ret or "/", [("Set-Cookie", set_cookie), ("Set-Cookie", cookie(STATE_COOKIE, "", 0, settings.secure_cookies))])

    def login_password(self):
        ip = self.client_ip()
        if not login_limit.allow(ip):
            secev.record("tikmanager", "rate_limited", "", ip, "sign-in", "too many sign-in attempts from this address", throttle=True)
            raise HttpError(429, "Too many sign-in attempts - wait a few minutes.")
        b = self.body()
        email, pw = str(b.get("email") or "").strip().lower(), str(b.get("password") or "")
        u = db.one("SELECT * FROM users WHERE email=? AND password_hash IS NOT NULL AND ms_login=0", (email,))
        if u and u["locked_until"] > now():
            raise HttpError(429, "This account is locked for a few minutes after too many failed attempts.")
        ok = check_password(pw, u["password_hash"] if u else None)   # always hashes, so timing doesn't reveal which emails exist
        if not u or u["disabled"] or not ok:
            secev.record("tikmanager", "login_failed", email, ip, "password", "" if u else "no such account")
            if u:
                fails = u["failed"] + 1
                db.run("UPDATE users SET failed=?, locked_until=? WHERE id=?", (fails, now() + LOCK_SECONDS if fails >= MAX_FAILS else 0, u["id"]))
                if fails == MAX_FAILS:
                    secev.record("tikmanager", "locked", email, ip, "password", f"locked for {LOCK_SECONDS // 60} minutes after {fails} failed attempts")
            db.audit(email, "sign-in failed", ip=ip)
            raise HttpError(401, "Wrong email or password.")
        return self.json({"ticket": new_ticket(u["id"], enroll=not u["totp_enabled"]), "mfa": "verify" if u["totp_enabled"] else "enroll"})

    def login_mfa(self):
        ip = self.client_ip()
        if not login_limit.allow(ip):
            secev.record("tikmanager", "rate_limited", "", ip, "sign-in", "too many sign-in attempts from this address", throttle=True)
            raise HttpError(429, "Too many sign-in attempts - wait a few minutes.")
        b = self.body()
        with pending_lock:
            p = pending_logins.get(str(b.get("ticket") or ""))
        if not p or now() - p["created"] > 600:
            raise HttpError(401, "That sign-in expired - start again.")
        u = db.one("SELECT * FROM users WHERE id=?", (p["user_id"],))
        if not u or u["disabled"]:
            raise HttpError(401, "That sign-in expired - start again.")
        if u["locked_until"] > now():   # the lock covers the code step too, not just the password
            with pending_lock:
                pending_logins.pop(str(b.get("ticket") or ""), None)
            raise HttpError(429, "This account is locked for a few minutes after too many failed attempts.")
        if b.get("want_secret"):   # enrollment step 1: show the secret for the authenticator app
            if not p["enroll_secret"]:
                raise HttpError(400, "MFA is already set up for this account.")
            return self.json({"secret": p["enroll_secret"], "uri": totp_uri(p["enroll_secret"], u["email"])})
        secret = p["enroll_secret"] or open_totp(u["id"], u["totp_secret"])
        code = "".join(ch for ch in str(b.get("code") or "") if ch.isdigit())
        with pending_lock:   # a code works once: one seen over a shoulder or through a phishing proxy can't be replayed
            for k in [k for k, t in used_codes.items() if now() - t > 120]:
                used_codes.pop(k, None)
            reused = (u["id"], code) in used_codes
        if reused or not check_totp(secret, code):
            fails = u["failed"] + 1
            db.run("UPDATE users SET failed=?, locked_until=? WHERE id=?", (fails, now() + LOCK_SECONDS if fails >= MAX_FAILS else 0, u["id"]))
            db.audit(u["email"], "sign-in failed (MFA code)", ip=ip)
            secev.record("tikmanager", "mfa_failed", u["email"], ip, "MFA code")
            if fails == MAX_FAILS:
                secev.record("tikmanager", "locked", u["email"], ip, "MFA code", f"locked for {LOCK_SECONDS // 60} minutes after {fails} failed attempts")
            with pending_lock:   # a few wrong codes end this sign-in: guessing means starting over with the password
                p["code_fails"] = p.get("code_fails", 0) + 1
                if p["code_fails"] >= 3:
                    pending_logins.pop(str(b.get("ticket") or ""), None)
                    raise HttpError(401, "Too many wrong codes - sign in again.")
            raise HttpError(401, "That code didn't match - check the time on your phone and try again.")
        with pending_lock:
            pending_logins.pop(str(b.get("ticket")), None)
            used_codes[(u["id"], code)] = now()
        if p["enroll_secret"]:
            db.run("UPDATE users SET totp_secret=?, totp_enabled=1 WHERE id=?", (seal_totp(u["id"], p["enroll_secret"]), u["id"]))
            db.audit(u["email"], "MFA set up", ip=ip, org_id=u["org_id"])
        return self.json({"ok": True}, headers=[("Set-Cookie", self.start_session(u))])

    def passkey_user(self, s):
        """The signed-in person's user row if they may have passkeys: password users (never SSO ones - their identity
        provider does MFA), and never while an administrator is only viewing as them."""
        if not s or s.get("viewing_as"):
            return None
        u = db.one("SELECT * FROM users WHERE id=?", (s["user_id"],))
        return u if u and u["password_hash"] and not u["ms_login"] and not u["disabled"] else None

    def login_passkey(self):
        """Sign in with a passkey: it proves the device and the person (PIN / biometric), so no password or code."""
        ip = self.client_ip()
        if not login_limit.allow(ip):
            secev.record("tikmanager", "rate_limited", "", ip, "sign-in", "too many sign-in attempts from this address", throttle=True)
            raise HttpError(429, "Too many sign-in attempts - wait a few minutes.")
        try:
            pk = passkeys.login(self.body())
        except webauthn.PasskeyError as e:
            secev.record("tikmanager", "login_failed", "", ip, "passkey", str(e)[:200])
            raise HttpError(401, str(e)) from None
        u = db.one("SELECT * FROM users WHERE id=?", (pk["user_id"],))
        if not u or u["disabled"] or not u["password_hash"] or u["ms_login"]:
            secev.record("tikmanager", "login_failed", u["email"] if u else "", ip, "passkey", "account disabled or no longer a password account")
            raise HttpError(401, "This account can't sign in with a passkey - ask your administrator.")
        if u["locked_until"] > now():
            raise HttpError(429, "This account is locked for a few minutes after too many failed attempts.")
        return self.json({"ok": True}, headers=[("Set-Cookie", self.start_session(u, method="passkey"))])

    def setup_open(self, token):
        """The first-run link works only with the installer's token, and only until a technician admin exists."""
        return bool(settings.setup_token) and secrets.compare_digest(token, settings.setup_token) and not db.one(
            "SELECT 1 FROM users WHERE kind='tech' AND role='admin' AND disabled=0")

    def first_run(self):
        """Create the first admin (email + password; the authenticator app is set up at first sign-in), the company name
        and the staff email domains. Rate-limited, and dead once an admin exists."""
        ip = self.client_ip()
        if not login_limit.allow(ip):
            raise HttpError(429, "Too many attempts - wait a few minutes.")
        b = self.body()
        if not self.setup_open(str(b.get("token") or "")):
            raise HttpError(403, "This setup link isn't valid any more - sign in instead.")
        email, name = str(b.get("email") or "").strip().lower()[:200], str(b.get("name") or "").strip()[:100]
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email, re.I):
            raise HttpError(400, "Enter a valid email address.")
        problem = password_problem(str(b.get("password") or ""))
        if problem:
            raise HttpError(400, problem)
        company = str(b.get("company") or "").strip()[:60]
        if not company:
            raise HttpError(400, "Enter your company name.")
        domains = str(b.get("domains") or email.split("@")[-1])
        try:
            sysconf.save({"tech_domains": domains, "tech_admins": email})
            brand.save({"company": company})
        except ValueError as e:
            raise HttpError(400, str(e)) from None
        existing = db.one("SELECT * FROM users WHERE email=?", (email,))
        if existing:
            db.run("UPDATE users SET kind='tech', role='admin', org_id=NULL, password_hash=?, disabled=0 WHERE id=?",
                   (hash_password(b["password"]), existing["id"]))
        else:
            db.run("INSERT INTO users (email, name, kind, role, password_hash, created_at) VALUES (?,?,'tech','admin',?,?)",
                   (email, name or email, hash_password(b["password"]), now()))
        db.audit(email, "first admin created (setup)", ip=ip, detail=f"company {company}, staff domains {domains}")
        return self.json({"ok": True})

    def login_dev(self):
        if not self.dev_login_allowed():
            raise HttpError(404, "Not found.")
        u = db.one("SELECT * FROM users WHERE email='dev@local'")
        if not u:
            uid = db.run("INSERT INTO users (email, name, kind, role, created_at) VALUES ('dev@local','Dev Admin','tech','admin',?)", (now(),))
            u = db.one("SELECT * FROM users WHERE id=?", (uid,))
        return self.json({"ok": True}, headers=[("Set-Cookie", self.start_session(u))])

    # --- users and invitations ------------------------------------------------------------------------------
    def edit_user(self, uid):
        """Change an existing user: name, role, (client users) their assigned clients and their sign-in method."""
        s = self.require(tech=True)
        u = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not u:
            raise HttpError(404, "User not found.")
        need = "techs" if u["kind"] == "tech" else "clients"
        if not self.can(s, need):
            raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL[need]}.")
        b = self.body()
        name = str(b.get("name") if b.get("name") is not None else u["name"]).strip()[:120]
        role = str(b.get("role") or u["role"])
        if u["kind"] == "tech":   # same role rules as POST /api/users/{id}/role
            if role != ROLE_NONE and not roles.get(role):
                raise HttpError(400, "No such role.")
            if (role == ROLE_ADMIN or u["role"] == ROLE_ADMIN) and not roles.is_admin(s):
                raise HttpError(403, "Only administrators can make someone an administrator, or change an administrator's role.")
            if u["email"] == s["email"] and role != ROLE_ADMIN and roles.is_admin(s):
                raise HttpError(400, "You can't remove your own administrator role.")
            if u["role"] == ROLE_ADMIN and role != ROLE_ADMIN and not db.one(
                    "SELECT 1 FROM users WHERE kind='tech' AND role=? AND disabled=0 AND id<>?", (ROLE_ADMIN, u["id"])):
                raise HttpError(400, "That's the last administrator - make someone else an administrator first.")
            db.run("UPDATE users SET name=?, role=? WHERE id=?", (name, role, u["id"]))
            db.audit(s["email"], "user edited", u["email"], self.client_ip(), detail=f"role {role}")
            return self.json({"ok": True})
        # --- client user: role, assigned clients, and (optionally) sign-in method ---
        if not client_roles.get(role):
            raise HttpError(400, "No such client role.")
        org_ids = list(dict.fromkeys(int(x) for x in (b.get("org_ids") or []) if str(x).isdigit()))
        if not org_ids:
            raise HttpError(400, "Assign the user to at least one client.")
        found = {r["id"] for r in db.q(f"SELECT id FROM orgs WHERE id IN ({','.join('?' * len(org_ids))})", org_ids)}
        if len(found) != len(org_ids):
            raise HttpError(400, "One of those clients no longer exists.")
        primary = org_ids[0]
        db.run("UPDATE users SET name=?, role=?, org_id=? WHERE id=?", (name, role, primary, u["id"]))
        db.run("DELETE FROM user_orgs WHERE user_id=?", (u["id"],))
        for oid in org_ids[1:]:
            db.run("INSERT OR IGNORE INTO user_orgs (user_id, org_id) VALUES (?,?)", (u["id"], oid))
        result = {"ok": True}
        want = b.get("sign_in")
        cur_sso = (u["sso_provider"] or "microsoft") if u["ms_login"] else None
        if want in ("microsoft", "oidc") and cur_sso != want:   # SSO: no password/TOTP, the IdP does MFA, locked to their domain
            dom = str(b.get("ms_domain") or u["email"].split("@")[-1]).strip().lower()[:253]
            db.run("UPDATE users SET ms_login=1, ms_domain=?, sso_provider=?, password_hash=NULL, totp_secret=NULL, totp_enabled=0, "
                   "entra_oid=NULL, invite_hash=NULL, invite_expires=NULL WHERE id=?", (dom, want, u["id"]))
            passkeys.remove_all(u["id"])   # the identity provider signs them in now
            sessions.end_all_for(u["id"])
            db.audit(s["email"], f"user set to {want} sign-in", u["email"], self.client_ip(), org_id=primary)
            enabled = settings.client_ms_mode in ("guest", "multi") if want == "microsoft" else settings.client_oidc_mode == "on"
            result.update({"ms": True, "domain": dom, "provider": want, "enabled": enabled})
        elif want == "password" and u["ms_login"]:   # back to password + authenticator: send a fresh invite to set them up
            t = token()
            db.run("UPDATE users SET ms_login=0, sso_provider=NULL, entra_oid=NULL, invite_hash=?, invite_expires=? WHERE id=?",
                   (token_hash(t), now() + INVITE_TTL, u["id"]))
            sessions.end_all_for(u["id"])
            db.audit(s["email"], "user set to password sign-in", u["email"], self.client_ip(), org_id=primary)
            link = f"{settings.public_url}/invite/{t}"
            result.update({"link": link, "expires_days": INVITE_TTL // 86400, "emailed": self.email_invite(u["email"], link, s)})
        else:
            db.audit(s["email"], "user edited", u["email"], self.client_ip(), org_id=primary, detail=f"role {role}")
        return self.json(result)

    def invite(self):
        s = self.require(write=True)
        b = self.body()
        email = str(b.get("email") or "").strip().lower()[:200]
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email, re.I):
            raise HttpError(400, "Enter a valid email address.")
        if s["kind"] == "client":
            if not self.client_can(s, "users"):
                raise HttpError(403, "Your role doesn't allow inviting people.")
            role = str(b.get("role") or "viewer")
            if not client_roles.get(role):
                raise HttpError(400, "No such client role.")
            if not client_roles.perms(role) <= self.client_perms(s):   # can't grant a role broader than your own
                raise HttpError(403, "You can only give someone a role no broader than your own.")
            org_id = s["org_id"]
        else:
            org_id = int(b.get("org_id") or 0)
            role = str(b.get("role")) if client_roles.get(b.get("role")) else "viewer"
            if not db.one("SELECT id FROM orgs WHERE id=?", (org_id,)):
                raise HttpError(400, "Pick the client this person belongs to.")
        if db.one("SELECT id FROM users WHERE email=?", (email,)):
            raise HttpError(400, "There's already an account with that email.")
        if b.get("ms_login") and s["kind"] == "tech":   # a client user who signs in with Microsoft (no password/TOTP - Microsoft does MFA)
            dom = str(b.get("ms_domain") or email.split("@")[-1]).strip().lower()[:253]
            db.run("INSERT INTO users (email, name, kind, role, org_id, created_at, ms_login, ms_domain, sso_provider) VALUES (?,?,?,?,?,?,1,?,'microsoft')",
                   (email, str(b.get("name") or "")[:120], "client", role, org_id, now(), dom))
            db.audit(s["email"], "user invited (Microsoft sign-in)", email, self.client_ip(), org_id=org_id, detail=role)
            return self.json({"ok": True, "ms": True, "email": email, "domain": dom, "enabled": settings.client_ms_mode in ("guest", "multi")})
        t = token()
        db.run("INSERT INTO users (email, name, kind, role, org_id, invite_hash, invite_expires, created_at) VALUES (?,?,?,?,?,?,?,?)",
               (email, str(b.get("name") or "")[:120], "client", role, org_id, token_hash(t), now() + INVITE_TTL, now()))
        db.audit(s["email"], "user invited", email, self.client_ip(), org_id=org_id, detail=role)
        link = f"{settings.public_url}/invite/{t}"
        return self.json({"ok": True, "link": link, "expires_days": INVITE_TTL // 86400, "emailed": self.email_invite(email, link, s)})

    def email_invite(self, email, link, s):
        """Email an invitation if email is set up -> None (not set up), True (sent) or the error text."""
        if not mailer.configured():
            return None
        org = db.one("SELECT o.name FROM users u LEFT JOIN orgs o ON o.id = u.org_id WHERE u.email=?", (email,))
        company = (brand.public().get("company") or "Your IT provider")
        try:
            mailer.send(email, f"You're invited to {brand.public().get('product') or 'TikManager'}",
                        f"Hello,\n\n{s.get('name') or s['email']} invited you to see {(org or {}).get('name') or 'your'} network equipment in "
                        f"{brand.public().get('product') or 'TikManager'}, run by {company}.\n\nSet up your account (the link works for "
                        f"{INVITE_TTL // 86400} days and only once):\n{link}\n\nYou'll choose a password and set up an authenticator app.\n\n"
                        "If you weren't expecting this, you can ignore this email.")
            return True
        except MailError as e:
            return str(e)

    def user_action(self, uid, action):
        s = self.require(write=True)
        u = db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not u or (s["kind"] == "client" and (not self.client_can(s, "users") or not self.sees_org(s, u["org_id"]))):
            raise HttpError(404, "User not found.")
        if s["kind"] == "tech" and u["kind"] == "tech" and not self.can(s, "techs"):
            raise HttpError(403, f"Your role doesn't allow this - it needs: {PERM_LABEL['techs']}.")
        if s["kind"] == "tech" and u["kind"] == "tech" and u["role"] == ROLE_ADMIN and not roles.is_admin(s):
            raise HttpError(403, "Only administrators can change an administrator's account.")
        if u["email"] == s["email"] and action in ("disable", "delete"):
            raise HttpError(400, f"You can't {action} your own account.")
        if s["kind"] == "client" and not client_roles.perms(u["role"]) <= self.client_perms(s):   # same ceiling as invite()
            raise HttpError(403, "You can only manage people whose role is no broader than your own.")
        extra = {}
        if action == "delete":
            if u["kind"] == "tech" and u["role"] == ROLE_ADMIN and not db.one(
                    "SELECT 1 FROM users WHERE kind='tech' AND role=? AND disabled=0 AND id<>?", (ROLE_ADMIN, u["id"])):
                raise HttpError(400, "That's the last administrator - make someone else an administrator first.")
            sessions.end_all_for(uid)
            db.run("UPDATE sessions SET as_user_id=NULL WHERE as_user_id=?", (uid,))   # don't strand an admin viewing-as them
            db.run("DELETE FROM users WHERE id=?", (uid,))
        elif action in ("disable", "enable"):
            db.run("UPDATE users SET disabled=? WHERE id=?", (1 if action == "disable" else 0, uid))
            if action == "disable":
                sessions.end_all_for(uid)
        elif action == "reset-mfa":   # technicians: also unlinks the Microsoft account (renamed / replaced account)
            db.run("UPDATE users SET totp_enabled=0, totp_secret=NULL, entra_oid=NULL WHERE id=?", (uid,))
            passkeys.remove_all(uid)   # a lost phone or laptop: its passkeys go too, they set up MFA afresh
            sessions.end_all_for(uid)
        elif action == "resend":
            if u["kind"] != "client" or u["password_hash"] or u["ms_login"]:
                raise HttpError(400, "Only people who haven't accepted their invitation can be re-invited.")
            t = token()
            db.run("UPDATE users SET invite_hash=?, invite_expires=? WHERE id=?", (token_hash(t), now() + INVITE_TTL, uid))
            extra["link"] = f"{settings.public_url}/invite/{t}"
            extra["emailed"] = self.email_invite(u["email"], extra["link"], s)
            if s["kind"] == "client" and extra["emailed"]:   # it went to them: a client admin never needs the link itself
                extra.pop("link")
        db.audit(s["email"], f"user {action}", u["email"], self.client_ip(), org_id=u["org_id"])
        return self.json({"ok": True, **extra})

    def invite_user(self, t):
        u = db.one("SELECT * FROM users WHERE invite_hash=?", (token_hash(t),)) if t else None
        if not u or (u["invite_expires"] or 0) < now():
            raise HttpError(404, "This invitation link is invalid or has expired - ask for a new one.")
        return u

    def accept_invite(self):
        if not login_limit.allow(self.client_ip()):
            raise HttpError(429, "Too many attempts - wait a few minutes.")
        b = self.body()
        u = self.invite_user(str(b.get("token") or ""))
        if u["ms_login"]:   # signs in with their identity provider - a password would be a second way in
            raise HttpError(400, "This account signs in with your organization's sign-in provider, not a password.")
        pw = str(b.get("password") or "")
        if problem := password_problem(pw):
            raise HttpError(400, problem)
        db.run("UPDATE users SET password_hash=?, invite_hash=NULL, invite_expires=NULL, name=COALESCE(NULLIF(?, ''), name) WHERE id=?",
               (hash_password(pw), str(b.get("name") or "")[:120], u["id"]))
        db.audit(u["email"], "invitation accepted", ip=self.client_ip(), org_id=u["org_id"])
        return self.json({"ticket": new_ticket(u["id"], enroll=True), "mfa": "enroll"})

    # --- adoption ---------------------------------------------------------------------------------------------
    def enroll_token(self):
        """The one adoption token for all routers, derived from the master key (nothing to store or leak from the
        database); replacing the command bumps its version so old copies stop working."""
        return derive(KEY, f"enroll:{db.setting('enroll_version', '1')}", 40)

    def check_enroll(self, t):
        if not adopt_limit.allow(self.client_ip()):
            secev.record("tikmanager", "rate_limited", "", self.client_ip(), "adoption", "too many adoption requests from this address", throttle=True)
            raise HttpError(429, "Too many requests.")
        if not secrets.compare_digest(t, self.enroll_token()):
            secev.record("tikmanager", "adoption_rejected", "", self.client_ip(), "adoption", "an old or wrong adoption command was used", throttle=True)
            raise HttpError(404, "This adoption command is no longer valid - copy the current one from TikManager.")

    def controller_settings(self):
        if settings.wg_server_pubkey:
            return settings
        if settings.dev:
            return dataclasses.replace(settings, wg_server_pubkey=base64.b64encode(b"dev-controller-key-0123456789abc").decode())
        raise HttpError(503, "The controller's WireGuard key isn't configured (WG_SERVER_PUBKEY).")

    def adopt_script(self, t, mode=None):
        self.check_enroll(t)
        if mode == "direct":
            if not settings.direct_controller_ip:
                raise HttpError(400, "Direct (overlay) enrollment isn't set up: set the controller's overlay IP in Admin > Settings.")
            return self.send(200, adoption.stage1_direct(settings, t).encode(), "text/plain; charset=utf-8")
        self.controller_settings()
        self.send(200, adoption.stage1(settings, t).encode(), "text/plain; charset=utf-8")

    def register_router(self, pubkey, identity, model, serial, version, api_port=None, conn_mode="wireguard", mgmt_ip=None):
        """Create or update the router's record; returns it. A known key (WireGuard) or serial (direct) keeps its record
        (re-running the command); anything new waits for a tech to approve it."""
        ip = self.client_ip()
        if conn_mode == "direct":
            # Direct (overlay) routers are keyed off serial (fallback identity) and reached at the overlay IP they came
            # from. mgmt_ip is that address (the request's source), stored in tunnel_ip so the poller/Winbox use it.
            addr = mgmt_ip or ip
            keyc, keyv = ("serial", serial) if serial else ("identity", identity)
            d = db.one(f"SELECT * FROM devices WHERE conn_mode='direct' AND {keyc}=? AND {keyc}<>''", (keyv,)) if keyv else None
            if d:
                db.run("UPDATE devices SET identity=COALESCE(NULLIF(?, ''), identity), model=COALESCE(NULLIF(?, ''), model), "
                       "version=COALESCE(NULLIF(?, ''), version), public_ip=?, tunnel_ip=?, api_port=COALESCE(?, api_port), "
                       "name=CASE WHEN name_custom=0 AND ?<>'' THEN ? ELSE name END WHERE id=?",
                       (identity, model, version, ip, addr, api_port, identity, identity, d["id"]))
                db.event(d["id"], d["org_id"], "re-registered", f"direct from {addr}")
                return db.one("SELECT * FROM devices WHERE id=?", (d["id"],))
            if db.one("SELECT COUNT(*) AS n FROM devices WHERE state='pending'")["n"] >= 500:
                raise HttpError(429, "Too many routers are waiting for approval.")
            if db.one("SELECT id FROM devices WHERE tunnel_ip=?", (addr,)):   # the management address must be unique (one router per overlay IP)
                raise HttpError(400, f"Another router is already managed at {addr}. Each router needs its own overlay address.")
            did = db.run("""INSERT INTO devices (org_id, name, name_custom, identity, model, serial, version, tunnel_ip, conn_mode, state,
                            public_ip, first_seen, created_at, created_by, api_port) VALUES (NULL,?,0,?,?,?,?,?,'direct','pending',?,?,?,'router',?)""",
                         (identity or serial or "New router", identity, model, serial, version, addr, ip, now(), now(), api_port))
            db.event(did, None, "registered", f"direct {model} {serial} from {addr}".strip())
            db.audit("router", "router registered (direct, waiting for approval)", identity or serial, ip)
            return db.one("SELECT * FROM devices WHERE id=?", (did,))
        d = db.one("SELECT * FROM devices WHERE wg_pubkey=?", (pubkey,))
        if d:
            db.run("UPDATE devices SET identity=COALESCE(NULLIF(?, ''), identity), model=COALESCE(NULLIF(?, ''), model), serial=COALESCE(NULLIF(?, ''), serial), "
                   "version=COALESCE(NULLIF(?, ''), version), public_ip=?, api_port=COALESCE(?, api_port), "
                   "name=CASE WHEN name_custom=0 AND ?<>'' THEN ? ELSE name END WHERE id=?",
                   (identity, model, serial, version, ip, api_port, identity, identity, d["id"]))
            db.event(d["id"], d["org_id"], "re-registered", f"from {ip}")
            return db.one("SELECT * FROM devices WHERE id=?", (d["id"],))
        if db.one("SELECT COUNT(*) AS n FROM devices WHERE state='pending'")["n"] >= 500:
            raise HttpError(429, "Too many routers are waiting for approval.")
        used = {r["tunnel_ip"] for r in db.q("SELECT tunnel_ip FROM devices WHERE tunnel_ip IS NOT NULL "
                                             "UNION SELECT tunnel_ip FROM gateways WHERE tunnel_ip IS NOT NULL")}   # gateways share the network
        did = db.run("""INSERT INTO devices (org_id, name, name_custom, identity, model, serial, version, wg_pubkey, tunnel_ip, state,
                        public_ip, first_seen, created_at, created_by, api_port) VALUES (NULL,?,0,?,?,?,?,?,?,'pending',?,?,?,'router',?)""",
                     (identity or serial or "New router", identity, model, serial, version, pubkey, wg.next_ip(used), ip, now(), now(), api_port))
        db.event(did, None, "registered", f"{model} {serial} from {ip}".strip())
        db.audit("router", "router registered (waiting for approval)", identity or serial, ip)
        return db.one("SELECT * FROM devices WHERE id=?", (did,))

    def adopt_register(self, t, mode=None):
        self.check_enroll(t)
        b = self.body()
        clean = lambda k, n: re.sub(r"[^\w .()+-]", "", str(b.get(k) or ""))[:n].strip()
        www = str(b.get("www") or "")
        api_port = int(www) if www.isdigit() and 0 < int(www) < 65536 else None
        if mode == "direct":
            if not settings.direct_controller_ip:
                raise HttpError(400, "Direct (overlay) enrollment isn't set up: set the controller's overlay IP in Admin > Settings.")
            d = self.register_router(None, clean("identity", 80), clean("model", 60), clean("serial", 40), clean("version", 40),
                                     api_port, conn_mode="direct", mgmt_ip=self.client_ip())
            return self.send(200, adoption.stage2_direct(settings, d, derive(KEY, f"router-api:{d['id']}")).encode(), "text/plain; charset=utf-8")
        cs = self.controller_settings()
        pubkey = str(b.get("pubkey") or "").replace(" ", "+")   # '+' arrives as a space in form encoding
        if not valid_key(pubkey):
            raise HttpError(400, "Missing or invalid WireGuard public key.")
        d = self.register_router(pubkey, clean("identity", 80), clean("model", 60), clean("serial", 40), clean("version", 40), api_port)
        port = cs.wg_endpoint.rpartition(":")[2]
        if port.isdigit():   # the port this router will dial (for moving it later: wgport.py)
            db.run("UPDATE devices SET wg_port=? WHERE id=?", (int(port), d["id"]))
        self.send(200, adoption.stage2(cs, d, derive(KEY, f"router-api:{d['id']}")).encode(), "text/plain; charset=utf-8")


def main():
    wg.sync([(d["wg_pubkey"], d["tunnel_ip"]) for d in db.q("SELECT wg_pubkey, tunnel_ip FROM devices WHERE state='adopted' AND wg_pubkey IS NOT NULL")])
    db.run("UPDATE diag_runs SET status='failed', error='TikManager restarted during this test.' WHERE status='running'")
    poller.start()
    threading.Timer(900, seal_totp_secrets).start()   # after the updater has seen this version start (it rolls back code, not data)
    backups.start()
    upgrades.start()
    tasks.start()
    updates.start()
    creds.start()
    integ.start(settings.public_url)
    if settings.managed_vpn:   # off: no background checks of managed VPNs either (nothing touches those routers)
        vpns.start()
    wgbuilds.start()   # WireGuard Builder tunnels are tech-built regardless of the managed-VPN switch
    gateways.start()   # Ubuntu Gateway <-> router tunnel health loop
    ipsecbuilds.start()   # IPsec Tunnel wizard
    mplsbuilds.start()   # MPLS (VPLS) wizard (experimental)
    mplscores.start()   # MPLS Core wizard (experimental)
    dualwanbuilds.start()   # Dual-WAN failover wizard (experimental)
    logfwd.start()
    scanacc.start(RouterError)
    guestnets.start(RouterError)
    schedules.start()
    threading.Thread(target=direct_https_loop, daemon=True, name="direct-https").start()
    routingbuilds.start()   # BGP / OSPF / Route Filter wizards (experimental)
    secev.start()
    routerlogs.start()
    observatory.start()
    reach.start_loop()
    offsite.start()
    archive.start()
    tunnels.start()
    wgport.start_loop()
    alerts.start()
    ipam.start()   # scheduled IPAM sync (Settings in IPAM; hourly by default) + history clean-up
    unifi.start()
    region.start()
    flowlog.start()
    checks.start()
    isps.start()
    try:
        msgs.sync_releases()   # this version's release notes in everyone's Message Center
        msgs.seed_guides()     # built-in guides (putting TikManager on your phone), once
    except Exception:  # noqa: BLE001 - never stop the server over the Message Center
        traceback.print_exc()
    lifecycle.start()
    rossec.start()
    mdocs.start()
    autoblock.start()
    if settings.dev:
        secev.seed_dev()
        routerlogs.seed_dev(db.q("SELECT id FROM devices WHERE state='adopted'"))
    srv = ThreadingHTTPServer((settings.host, settings.port), Handler)
    srv.daemon_threads = True
    print(f"TikManager on http://{settings.host}:{settings.port} (public URL {settings.public_url})" + ("  [DEV MODE: simulated routers]" if settings.dev else ""))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
