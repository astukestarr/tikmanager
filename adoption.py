"""The RouterOS v7 scripts a router runs to join TikManager.

Stage 1 is the same for every router (one adoption command for the whole MSP): it creates the router's WireGuard
interface - the private key never leaves the router - and registers the router's public key, identity, model and
serial. The controller answers with stage 2, made for that router: tunnel address, controller peer, a 'tikmanager'
user that may only log in from the controller, HTTP management for the controller only, and log forwarding.
The router then waits for a technician to approve it; until then the controller has no peer for it, so its tunnel
can't come up and nothing is polled.
"""
import re
from datetime import datetime
from urllib.parse import urlparse


def _q(s: str) -> str:
    """Quote a value for a RouterOS script string."""
    return '"' + re.sub(r'(["\\$])', r"\\\1", str(s)) + '"'


def log_topics(s) -> list:
    """The RouterOS log topics a router should forward to TikManager, from settings.syslog_topics (default
    warning/error/critical - "info" is the firehose). Sanitised, since each is interpolated into a router command."""
    raw = (getattr(s, "syslog_topics", "") or "warning,error,critical").split(",")
    want = [t for t in (re.sub(r"[^a-z0-9-]", "", t.strip().lower()) for t in raw) if t]
    return want or ["warning", "error", "critical"]


def _log_rules(s) -> str:
    """The '/system logging add ...' lines that feed the tikmanager action - one per forwarded topic."""
    return "\n".join(f"/system logging add topics={t} action=$tm" for t in log_topics(s))


MARK = "# TikManager"   # every script TikManager serves starts with this line


def _import_checked(s, f: str) -> str:
    """Import a downloaded script only if it's really ours. RouterOS fetch doesn't check HTTPS certificates by default,
    so a DNS filter, proxy or captive portal that answers for our name gets its block page saved and run - which fails
    with a baffling "expected command name (line 1 column 1)". Check the first line and say what happened instead."""
    host = urlparse(s.public_url).hostname or s.public_url
    msg = (f"TikManager: this isn't the adoption script - something on this network (a DNS filter, proxy or captive portal) "
           f"answered instead of {host}. Allow {host} in the filter, or check :resolve {host}")
    # Older RouterOS can't read a file over 4 KB (stage 2 is bigger) - it gives "" or an error. Block pages are small,
    # so only a first line we could read and isn't ours stops the import.
    return (f':local tmc ""; :do {{ :set tmc [:pick [/file get {f} contents] 0 {len(MARK)}] }} on-error={{}}; '
            f':if ($tmc = "" || $tmc = {_q(MARK)}) do={{ /import {f}; /file remove {f} }} '
            f'else={{ /file remove {f}; :error {_q(msg)} }}')


def command(s, token: str) -> str:
    url = f"{s.public_url}/adopt/{token}"
    return f'/tool fetch url="{url}" dst-path=tikmanager.rsc; {_import_checked(s, "tikmanager.rsc")}'


def command_direct(s, token: str) -> str:
    """Overlay (no-WireGuard) adoption command - the router registers over your own network (e.g. Netbird)."""
    url = f"{s.public_url}/adopt/{token}?mode=direct"
    return f'/tool fetch url="{url}" dst-path=tikmanager.rsc; {_import_checked(s, "tikmanager.rsc")}'


def stage1(s, token: str) -> str:
    reg = f"{s.public_url}/adopt/{token}/register"
    return f"""# TikManager - adopt this router (RouterOS 7). Generated {datetime.now():%Y-%m-%d %H:%M}.
# Registers the router; a technician then approves it and picks the client.
{{
:if ([:pick [/system resource get version] 0 1] < "7") do={{ :error "TikManager needs RouterOS v7 or newer" }}
:local tm "tikmanager"
:if ([:len [/interface wireguard find name=$tm]] = 0) do={{
  :local port 53231
  :while ([:len [/interface wireguard find where listen-port=$port]] > 0) do={{ :set port ($port + 1) }}
  /interface wireguard add name=$tm listen-port=$port comment="TikManager"
}}
:local www [/ip service get www port]
:local pk [/interface wireguard get [find name=$tm] public-key]
:local serial ""
:do {{ :set serial [/system routerboard get serial-number] }} on-error={{}}
:local model [/system resource get board-name]
:local ident [/system identity get name]
/tool fetch url={_q(reg)} http-method=post http-header-field="Content-Type: application/x-www-form-urlencoded" http-data=("pubkey=" . $pk . "&serial=" . $serial . "&model=" . $model . "&version=" . [/system resource get version] . "&identity=" . $ident . "&www=" . $www) dst-path=tikmanager2.rsc
:delay 1s
{_import_checked(s, "tikmanager2.rsc")}
}}
"""


def stage2(s, device: dict, api_password: str) -> str:
    host, _, port = s.wg_endpoint.rpartition(":")
    srv, ip = s.wg_server_ip, device["tunnel_ip"]
    return f"""# TikManager - settings for this router (tunnel {ip}). Safe to run again.
{{
:local tm "tikmanager"
:local tmport [/interface wireguard get [find name=$tm] listen-port]
:if ([:len [/interface wireguard find where listen-port=$tmport and name!=$tm]] > 0) do={{
  :local p 53231
  :while ([:len [/interface wireguard find where listen-port=$p]] > 0) do={{ :set p ($p + 1) }}
  /interface wireguard set [find name=$tm] listen-port=$p
}}
# RouterOS disables an interface whose port was taken (comment "Listen port already used") - switch it back on
/interface wireguard set [find name=$tm] disabled=no comment="TikManager"
/interface wireguard peers remove [find interface=$tm]
/interface wireguard peers add interface=$tm public-key={_q(s.wg_server_pubkey)} endpoint-address={_q(host)} endpoint-port={int(port or 51820)} allowed-address={srv}/32 persistent-keepalive=25s comment="TikManager controller"
# old tunnel addresses too (an earlier tikmanager interface that was removed leaves its address behind)
/ip address remove [find interface=$tm]
/ip address remove [find comment="TikManager"]
/ip address add address={ip}/32 network={srv} interface=$tm comment="TikManager"
# the accept rule for TikManager: added if missing; an existing one is pointed at this interface (it may still name a
# removed one), switched on and moved to the top
:if ([:len [/ip firewall filter find comment="TikManager"]] = 0) do={{
  :if ([:len [/ip firewall filter find]] > 0) do={{
    /ip firewall filter add chain=input in-interface=$tm src-address={srv} action=accept comment="TikManager" place-before=0
  }} else={{ /ip firewall filter add chain=input in-interface=$tm src-address={srv} action=accept comment="TikManager" }}
}} else={{
  /ip firewall filter set [find comment="TikManager"] chain=input in-interface=$tm src-address={srv} action=accept disabled=no
  :do {{ /ip firewall filter move [find comment="TikManager"] destination=0 }} on-error={{}}
}}
# the tunnel's own UDP port: TikManager can reach the router even after its firewall's connection tracking has
# forgotten the tunnel (short udp-timeout). WireGuard ignores anything not signed by TikManager's key.
:local wgport [/interface wireguard get [find name=$tm] listen-port]
/ip firewall filter remove [find comment="TikManager tunnel"]
:if ([:len [/ip firewall filter find]] > 0) do={{
  /ip firewall filter add chain=input protocol=udp dst-port=$wgport action=accept comment="TikManager tunnel" place-before=0
}}
:if ([:len [/user group find name=$tm]] = 0) do={{ /user group add name=$tm policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff comment="TikManager" }} else={{ /user group set [find name=$tm] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff }}
/user remove [find name=$tm]
/user add name=$tm group=$tm password={_q(api_password)} address={srv}/32 comment="TikManager - do not remove"
# HTTP management for the controller. RouterOS 7.2x renamed the service's "address" to "available-from" - handle both.
# Both names only appear inside :parse strings: RouterOS checks a whole script before running any of it, and one
# parameter name it doesn't know makes it reject everything (7.19 ran nothing after creating the interface).
:local www [/ip service get www disabled]
:local prop "available-from"
:local addr ""
:do {{ :local g [:parse ":return [/ip service get www available-from]"]; :set addr [$g] }} on-error={{
  :set prop "address"; :local g [:parse ":return [/ip service get www address]"]; :set addr [$g] }}
:local want ""
:if ($www = true) do={{ /ip service set www disabled=no; :set want "{srv}/32" }} else={{
  :if ([:len $addr] > 0 && [:typeof [:find [:tostr $addr] "{srv}/"]] = "nil") do={{
    :foreach a in=$addr do={{ :set want ($want . $a . ",") }}
    :set want ($want . "{srv}/32")
  }}
}}
:if ([:len $want] > 0) do={{
  :local setwww [:parse ("/ip service set www " . $prop . "=\\"" . $want . "\\"")]
  $setwww
}}
/system logging remove [find action=$tm]
/system logging action remove [find name=$tm]
/system logging action add name=$tm target=remote remote={srv} remote-port={s.syslog_port} src-address={ip}
{_log_rules(s)}
:put "TikManager: registered. A technician will approve this router; it shows online within a minute after that."
}}
"""


def stage1_direct(s, token: str) -> str:
    """Overlay (no-WireGuard) adoption: the router registers over your own network. TikManager records the address the
    router reaches it from (its overlay IP) as the management address, then polls it there - no tunnel is built."""
    reg = f"{s.public_url}/adopt/{token}/register?mode=direct"
    return f"""# TikManager - adopt this router over your own network, no WireGuard. Generated {datetime.now():%Y-%m-%d %H:%M}.
# Run it on the router while it can reach {s.public_url} over your overlay (e.g. Netbird); a technician then approves it.
{{
:if ([:pick [/system resource get version] 0 1] < "7") do={{ :error "TikManager needs RouterOS v7 or newer" }}
:local www [/ip service get www port]
:local serial ""
:do {{ :set serial [/system routerboard get serial-number] }} on-error={{}}
:local model [/system resource get board-name]
:local ident [/system identity get name]
/tool fetch url={_q(reg)} http-method=post http-header-field="Content-Type: application/x-www-form-urlencoded" http-data=("serial=" . $serial . "&model=" . $model . "&version=" . [/system resource get version] . "&identity=" . $ident . "&www=" . $www) dst-path=tikmanager2.rsc
:delay 1s
{_import_checked(s, "tikmanager2.rsc")}
}}
"""


def _direct_body(s, ip: str, api_password: str) -> str:
    """The RouterOS commands that set a router up for direct (overlay) management: a controller-only API user and web
    service, a firewall accept and syslog forwarding - all locked to the controller's overlay IP. No WireGuard.
    `ip` is the router's own management address (its overlay IP); srv is the controller's overlay IP."""
    srv = s.direct_controller_ip
    return f"""{{
:local tm "tikmanager"
:if ([:len [/user group find name=$tm]] = 0) do={{ /user group add name=$tm policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff comment="TikManager" }} else={{ /user group set [find name=$tm] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff }}
/user remove [find name=$tm]
/user add name=$tm group=$tm password={_q(api_password)} address={srv}/32 comment="TikManager - do not remove"
# HTTP management for the controller only. RouterOS 7.2x renamed www "address" to "available-from" - handle both.
:local www [/ip service get www disabled]
:local prop "available-from"
:local addr ""
:do {{ :local g [:parse ":return [/ip service get www available-from]"]; :set addr [$g] }} on-error={{
  :set prop "address"; :local g [:parse ":return [/ip service get www address]"]; :set addr [$g] }}
:local want ""
:if ($www = true) do={{ /ip service set www disabled=no; :set want "{srv}/32" }} else={{
  :if ([:len $addr] > 0 && [:typeof [:find [:tostr $addr] "{srv}/"]] = "nil") do={{
    :foreach a in=$addr do={{ :set want ($want . $a . ",") }}
    :set want ($want . "{srv}/32")
  }}
}}
:if ([:len $want] > 0) do={{
  :local setwww [:parse ("/ip service set www " . $prop . "=\\"" . $want . "\\"")]
  $setwww
}}
# Accept the controller (its overlay address) to the input chain - added if missing, else re-pointed and moved to top.
:if ([:len [/ip firewall filter find comment="TikManager"]] = 0) do={{
  :if ([:len [/ip firewall filter find]] > 0) do={{
    /ip firewall filter add chain=input src-address={srv} action=accept comment="TikManager" place-before=0
  }} else={{ /ip firewall filter add chain=input src-address={srv} action=accept comment="TikManager" }}
}} else={{
  /ip firewall filter set [find comment="TikManager"] chain=input src-address={srv} in-interface="" action=accept disabled=no
  :do {{ /ip firewall filter move [find comment="TikManager"] destination=0 }} on-error={{}}
}}
/system logging remove [find action=$tm]
/system logging action remove [find name=$tm]
/system logging action add name=$tm target=remote remote={srv} remote-port={s.syslog_port} src-address={ip}
{_log_rules(s)}
}}"""


def stage2_direct(s, device: dict, api_password: str) -> str:
    ip = device["tunnel_ip"]
    return f"# TikManager - settings for this router (managed over your own network at {ip}, no WireGuard). Safe to run again.\n" + _direct_body(s, ip, api_password)
