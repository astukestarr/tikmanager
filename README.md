# TikManager

A self-hosted **network management platform** for MSPs and IT teams, built around MikroTik RouterOS: adopt routers with
one command, monitor them (health, uptime, ISPs, packet loss), back up their configuration nightly, upgrade firmware
safely on a schedule, push scripts and run commands, build WireGuard and IPsec tunnels and BGP / OSPF routing with guided
wizards, alert when BGP or OSPF neighbors go down, run on-demand diagnostics (even a traceroute and a DNS speed check on a 3D globe), keep them secure and compliant, and give people
remote access. On top of that it gives you:

- **IPAM** - a full IP Address Management workspace that **discovers** subnets, live IP usage and VLANs from your
  managed MikroTiks and UniFi/UISP, with a visual IP map, a capacity dashboard, VLANs, VRFs, devices and more - plus
  your sites, buildings, floors, rooms and racks **in 3D**, drawn to scale: campus site plans, floor plans you draw
  or trace from a picture, every device in its rack units, the cables between them, and the cameras, access points and panels that aren't in a rack.
  Print any of it as clean **site sheets**, and let alerts tell you which rack to walk to.
- **Network collectors** - a lightweight agent you push from PowerShell or an RMM to a box at a client that has **no**
  MikroTik or UniFi, so its network (and, over SNMP, its devices and VLANs) still shows up in IPAM.
- **Guest Wi-Fi** - guest networks set up the same way on all of a client's MikroTiks, UniFi access points, or UniFi
  gateways alone: isolated from the client's network, with speed limits, a click-through splash page you design, a
  **Front desk** page for letting consoles and TVs through, a printable QR-code sign, scheduled password changes and
  usage figures.
- **Reports** - client summaries, availability, alerts, backups, updates, IP usage and guest Wi-Fi as PDF, Excel or CSV,
  emailed to clients on a schedule.
- **For your security tools** - send router logs to a client's SIEM / MDR (Arctic Wolf, Huntress, CrowdStrike ...),
  give a vulnerability scanner read-only access, track every key's expiry, and install only releases signed with the
  maintainer's key.
- **A global Customer selector** - pick one client and the whole app follows, so you can focus on one at a time.

It installs on an Ubuntu server with one command and updates itself from the web page with one click. Python 3 standard
library only on the server (plus Ubuntu's `python3-cryptography` for encrypting stored configs), SQLite, WireGuard and
Caddy. No build step, no package manager.

| IPAM: a live operations dashboard | IPAM: a visual map of every IP |
|---|---|
| ![IPAM dashboard](docs/screenshots/ipam-dashboard.jpg) | ![IPAM visual map](docs/screenshots/ipam-map.jpg) |
| **Network collectors for clients with no MikroTik or UniFi** | **Focus the whole app on one customer** |
| ![Collectors](docs/screenshots/collectors.jpg) | ![Customer selector](docs/screenshots/dashboard-overview.jpg) |
| **Every router at a glance** | **One router: health, traffic, upgrades** |
| ![Routers list](docs/screenshots/routers.jpg) | ![Router page](docs/screenshots/router.jpg) |
| **Firewall rules, edited like WebFig - with automatic undo** | **Where every router is** |
| ![Firewall rule editor](docs/screenshots/firewall-rule.jpg) | ![Site map](docs/screenshots/site-map.jpg) |

*(Screenshots from dev mode with simulated routers - no real client data.)*

MIT licensed - see [LICENSE](LICENSE). Found a security problem? Please report it privately: [SECURITY.md](SECURITY.md).

**Contributions:** TikManager is source-available but **not open to outside contributions** - I don't accept pull
requests, and forking is off. Bug reports and feature ideas via Issues and Discussions are very welcome and do shape
the roadmap; I just build the changes myself so the auth and router-management code stays to one reviewed standard.

- [Install on a server](#install-on-a-server-ubuntu-2604-lts) · [First run](#first-run) ·
  [Microsoft sign-in](#microsoft-sign-in-for-your-technicians) · [What is configured where](#what-is-configured-where)
- [Updating TikManager](#updating-tikmanager) - what changed in each version: [CHANGELOG.md](CHANGELOG.md)
- Using it: [Routers](#routers) · [Maps](#maps-where-routers-are-and-whats-behind-them) · [WireGuard port](#changing-the-wireguard-port) · [Winbox](#winbox-through-tikmanager) · [Firewall & NAT](#firewall--nat-rules) · [IPAM](#ipam-ip-address-management) ([sites, floors & equipment](#site-plans-floor-plans-and-equipment), [site sheets](#printable-site-sheets)) · [Collectors](#network-collectors-clients-with-no-mikrotik-or-unifi) · [Discovered](#discovered-mikrotiks-not-in-tikmanager-yet) · [Security](#security-sign-in-attempts-everywhere) · [Alerts](#alerts-connectwise-tickets-teams-and-email) · [Clients and their users](#clients-and-their-users) ·
  [Configuration backups](#configuration-backups) · [Router upgrades](#router-upgrades-routeros-and-firmware) ·
  [Site-to-site VPN](#site-to-site-vpn) · [Router Wizard](#router-wizard-wireguard-and-ipsec-tunnels) ([BGP, OSPF & route filters](#bgp-ospf-and-route-filter-wizards-experimental), [log forwarding](#log-forwarding-to-a-clients-siem-or-mdr), [scanner access](#scanner-access)) · [Guest Wi-Fi](#guest-wi-fi) · [Reports](#reports) · [Remote access](#remote-access-wireguard-for-windows) · [Router health](#router-health-dashboard) · [Diagnostics](#diagnostics-traffic-watch-packet-sniffer-link-test) ([traceroute, DNS & BGP checkers](#traceroute-dns-checker-and-bgp-config-checker-experimental)) · [MikroTik docs](#mikrotik-docs-in-the-help-center) · [Compliance](#compliance) · [Tasks](#tasks-scripts-groups-schedules-automatic-firmware-updates) ·
  [Integrations](#integrations) · [API, metrics & AI assistants](#outbound-api-let-other-systems-pull-data) · [Admin](#admin)
- Running it: [Keeping it secure](#keeping-it-secure) · [Where things live](#where-things-live-on-the-server) ·
  [Troubleshooting adoption](#if-a-router-registers-but-never-comes-online)
- Design and security model: [ARCHITECTURE.md](ARCHITECTURE.md). Changing the code (with or without an AI assistant):
  [CLAUDE.md](CLAUDE.md). Try it without routers: [dev mode](#try-it-locally-dev-mode-simulated-routers).

## Install on a server (Ubuntu 26.04 LTS)

Before you start:
- a VM, ideally in a DMZ that can't reach your LAN (routers connect to it from the internet);
- a DNS name for it (e.g. `tikmanager.example.com`) pointing at your public IP;
- your firewall forwarding **443/tcp** (and 80/tcp, which helps Let's Encrypt) and **51820/udp** to the VM;
- SSH access to the VM from your LAN.

On the server, download the installer and run it:

    curl -fsSL https://raw.githubusercontent.com/astukestarr/tikmanager/main/deploy/get.sh -o get.sh
    sudo bash get.sh --host tikmanager.example.com --lan 192.168.1.0/24

- `--host` is the public DNS name; `--lan` is the only subnet allowed to SSH to the server. Leave either out and it
  asks (it suggests the server's own subnet for `--lan`).
- It downloads the newest TikManager release from GitHub (`--version 1.2.0` picks one), checks it, and installs
  WireGuard, Caddy (HTTPS via Let's Encrypt), the firewall, fail2ban and the service.
- It **ends by printing a one-time setup link** - open it to create your administrator account ([First run](#first-run)).
- Prefer one line? `curl -fsSL <that URL> | sudo bash -s -- --host ... --lan ...` does the same; downloading first
  lets you read the script before running it as root.
- Running your own fork? Add `--repo yourname/tikmanager`: it installs from your repository, and your servers take
  their updates from it too.

From a Windows PC instead (copies this folder to the server over SSH; asks for the server user's password and sudo
password):

    powershell -ExecutionPolicy Bypass -File .\deploy\push.ps1 -VM youruser@VM-IP -Install -HostName tikmanager.example.com -Lan 192.168.1.0/24

(or copy the folder to the server yourself and run `sudo bash deploy/install.sh --host ... --lan ...`).

### First run

1. Open the setup link. Enter your company name, your name, email and a password (14+ characters) and the email
   domain(s) of your staff. That creates the first administrator; the link stops working afterwards.
2. Sign in with that email and password - you'll be asked to set up an authenticator app (required).
3. **Admin > Settings**: set up Microsoft sign-in for your technicians (below), check the staff domains and admins.
4. **Admin > Branding**: logo, colour, sign-in message, support contact shown to clients. Until you upload a logo,
   TikManager shows its own (the name, with the T drawn as a tiki torch).
5. **Clients**: add your clients (or import them from ConnectWise PSA on Admin > Integrations).
6. **Routers > Adopt routers**: copy the adoption command and paste it into a router's terminal (RouterOS 7), then
   approve the router and pick its client.

### Microsoft sign-in for your technicians

Entra admin center > App registrations > New registration:
- Name **TikManager**, *Accounts in this organizational directory only*.
- Redirect URI: platform **Web**, `https://<your TikManager name>/auth/callback` (Admin > Settings shows the exact value).
- Certificates & secrets > New client secret (copy the **Value**).
- No API permissions are needed beyond the default *User.Read*.

Enter the Directory (tenant) ID, Application (client) ID and secret on **Admin > Settings** - no restart needed.
- Anyone from your staff email domains becomes a technician at first sign-in; the administrator emails become admins.
- Only members of your own organization can be **technicians** - guest or other-tenant accounts can't (they can only be
  client users, see below).
- Each technician is tied to their Microsoft account at first sign-in, so a renamed or reused email address doesn't
  inherit someone else's TikManager account. If you replace someone's Microsoft account, use **Reset sign-in** for
  them on Admin > Technicians.
- The first administrator's password account keeps working as a way in if Microsoft sign-in is ever broken.

**Client (customer) users can sign in with Microsoft too** (optional, off by default - clients otherwise use a password +
authenticator). On **Admin > Settings** pick a mode: *Guests in our tenant* (B2B-invite them into your Azure AD; they sign
in through your tenant, so your Conditional Access and access reviews apply - a single-tenant app is fine) or *Their own
Microsoft* (they sign in from their own tenant - set the app registration to *Accounts in any organizational directory*).
Either way, first invite the client user on the **Users** tab with the **Microsoft sign-in** option: they're matched by
email, locked to that domain, and set no password/TOTP (Microsoft handles MFA). Your staff sign-in is unchanged.

### What is configured where

| Setting | Where |
|---|---|
| Company name, logo, colours, sign-in message, support contact | Admin > Branding |
| Staff email domains, administrators, Microsoft sign-in, WireGuard address, latency test target | Admin > Settings |
| Backup time and versions kept | Admin > Settings |
| ConnectWise PSA, IT Glue | Admin > Integrations |
| Public address, data folder, port, controller WireGuard key, where updates come from | `/etc/tikmanager/tikmanager.env`, written by the installer (see `.env.example`) |

Settings saved on the web pages override the settings file; secrets entered there are stored encrypted with a key
derived from the server's master key and are never shown again.

## Updating TikManager

Versions are numbered `MAJOR.MINOR.PATCH` ([semantic versioning](https://semver.org)): a **patch** (1.2.**1**) only
fixes things, a **minor** version (1.**3**.0) adds features, and both are safe to install with the button. A **major**
version (**2**.0.0) needs something from you, and [CHANGELOG.md](CHANGELOG.md) says what. Your data, settings, keys and
routers are kept by every upgrade.

**Which version am I on?** Next to the logo at the top of every page ("v1.4.0"), and on **Admin > Settings > Version
& updates**, which also shows the newest release, when TikManager last checked and where updates come from.

**How do I know there's a new one?** Every hour TikManager asks GitHub for the newest release. When there is one,
administrators see a **banner across the top of every page** - "TikManager X is available. You're on Y." - with What's
new and **Upgrade now** (x hides it for a day; a newer release shows it again). Open pages pick it up within 5 minutes,
and show progress while an upgrade runs. **Check for updates** next to the version number at the top (or on the
Version & updates card) checks immediately.

**Upgrading with one click** (administrators):
1. Click the **Update available** badge (or go to Admin > Settings). **What's new** opens that version's notes.
2. Click **Upgrade now**, then click again to confirm.
3. The card shows progress. The server downloads the release from GitHub, checks it, backs up the current code
   (`/opt/tikmanager.prev`) and the database (`/var/backups/tikmanager/backup-before-<version>.db`, root only; the last
   3 are kept), installs it and restarts TikManager. That takes about a minute; the page says "Restarting..." and
   reloads by itself on the new version.
4. If the new version doesn't start, the server puts the previous version back automatically and the card says
   "Last upgrade failed" with the reason. Routers are not touched by an upgrade, so monitoring carries on either way.

**Stable or beta** (Admin > Settings > Version & updates > Channel): **Stable** (the default) gets releases once they've
been tested. **Beta** gets new features and fixes first (versions like 1.45.0-beta.2), which may have rough edges. Only the
newest beta is ever offered - a beta that a later beta fixes is never installed again - and a version listed as withdrawn
in the repository's RELEASES.json is never offered or installed. Switching back to Stable keeps the version you have until
the next stable release, which is then offered as usual.

**Upgrading from a terminal** (same steps, same safety net), on the server:

    sudo bash /opt/tikmanager/deploy/self-update.sh            # newest stable release
    sudo bash /opt/tikmanager/deploy/self-update.sh beta       # newest release, betas included
    sudo bash /opt/tikmanager/deploy/self-update.sh 1.2.0      # a specific version
    journalctl -u tikmanager-update                            # what the last upgrade did

The updater never installs an older version than the one you have - from the button it can't, and by hand only if you
insist: `sudo TM_ALLOW_DOWNGRADE=1 bash /opt/tikmanager/deploy/self-update.sh 1.0.0`. To undo the last upgrade, the
steps below are simpler.

**Servers installed before 1.0.0** don't have the updater yet. Install it once by copying the current code over from a
Windows PC, after which the button works:

    powershell -ExecutionPolicy Bypass -File .\deploy\push.ps1 -VM youruser@VM-IP

(or copy the folder to the server and run `sudo bash deploy/update.sh`). The same command is how you deploy code you've
changed yourself without publishing a release.

**Coming from 1.1.0 or older:** from 1.1.1 on, pre-upgrade database copies are kept in `/var/backups/tikmanager/`. Old
copies in the previous place can be deleted:
`sudo rm -f /var/lib/tikmanager/backup-before-*.db /var/lib/tikmanager/update-status.json`

**Going back to the previous version by hand** (rarely needed - a failed upgrade rolls back by itself):

    sudo rsync -a --delete /opt/tikmanager.prev/ /opt/tikmanager/ && sudo systemctl restart tikmanager

If you also need the database as it was before the upgrade (newer versions only *add* to the database, so the previous
version normally runs fine on it):

    sudo systemctl stop tikmanager
    sudo cp /var/backups/tikmanager/backup-before-<version>.db /var/lib/tikmanager/tikmanager.db
    sudo rm -f /var/lib/tikmanager/tikmanager.db-wal /var/lib/tikmanager/tikmanager.db-shm
    sudo chown tikmanager:tikmanager /var/lib/tikmanager/tikmanager.db && sudo systemctl start tikmanager

Anything recorded since the upgrade (new backups, metrics, events) is lost when you restore the database.

**Where updates come from** is `TM_UPDATE_REPO` in `/etc/tikmanager/tikmanager.env` (default the public
`astukestarr/tikmanager` repository). It can only be changed in that root-owned file, never on the web pages, so a
stolen administrator account can't make the server install someone else's code. Running your own modified copy? Fork
the repository, point `TM_UPDATE_REPO` at your fork (or install with `get.sh --repo`) and publish your own `vX.Y.Z`
tags (see [CLAUDE.md](CLAUDE.md#releasing-a-new-version)). `TM_UPDATE_CHECK=0` turns off the hourly check (the button
still works).

**Signed releases** (from 4.42.0): every release is signed on the maintainer's own computer, and the server installs an
upgrade only if its signature matches one of the release keys it already has (`deploy/release-signers`, checked with
`ssh-keygen -Y verify`). So even someone who got into the GitHub account couldn't push code to your server. A release
can take a little while to be signed after it's published; until then Version & updates says **waiting for its
signature** instead of offering Upgrade now. The installer (`get.sh`) checks the signature too. A fork signs with its
own keys in its own `deploy/release-signers`.

## TikManager on your phone (or as a desktop app)

TikManager installs like an app - its own icon, no browser bars, opening on the Dashboard (on a phone, the phone
dashboard: what needs attention, a router search, alerts and events).

- **Android (Chrome):** open your TikManager address and sign in, then menu (⋮) > **Install app** (on some phones **Add to
  Home screen**, then **Install**). Pick Install rather than Create shortcut if both are offered - the shortcut opens in
  a browser tab instead of as an app.
- **iPhone / iPad (Safari - it has to be Safari):** open your TikManager address and sign in, tap **Share** (the square
  with the arrow) > **Add to Home Screen** > **Add**. Open it from the home screen; the first time, sign in again (iOS
  keeps an installed app's sign-in separate from Safari's).
- **Windows / Mac (Chrome or Edge):** the install icon at the right of the address bar, or menu > **Install TikManager**
  (Edge: Apps > Install this site as an app).

It's the same TikManager: everything stays on your server, sign-in works as in the browser, and updates arrive with
the server's - there's nothing to update on the phone.

## ISPs

**Network > ISPs** lists every internet provider your routers use - found per internet link from its public address, or
(behind a modem's NAT) the address the router reaches TikManager from, or the LTE operator - with each router and link on
it. When several routers on the same ISP lose that link or go offline together it shows **possible outage**, raises the
**Possible ISP outage** alert and adds a hint to their link-down alerts. Optionally, a free Cloudflare Radar API token
adds Cloudflare's verified outages per ISP. Each ISP also links to **IODA** (Georgia Tech's outage measurements for that
network) and **GeoBlackout** (outage reports from the public, in the 34 countries it covers) to check from outside;
alerts about a likely ISP outage include the IODA link. These are links only - no data from either site is copied.

## Critical checks

**Monitoring > Critical checks**: addresses a client's routers must reach - "every router at Acme can get to
192.168.100.5". A check applies to all of the client's routers, routers with a tag, or chosen routers, with exclusions.
Each router pings the address every minute (optionally from its LAN address, for VPNs that only carry LAN traffic); after
the chosen number of failed rounds it's down - a router event and the **Critical check down** alert, cleared when it
answers again. Router pages show their checks, with **Add a check** and **Exclude this router**.

## Technician roles

**Admin > Technicians**: each technician has a role, and a role is a set of permissions - what they can *change*
(everyone can look at what their role lets them open). Built in: **Administrator** (everything), **Technician** (routers,
security and clients - not the Admin pages) and **Read-only**. Add your own under **Roles** (or **Copy** a built-in one):
devices, router configuration, Winbox, upgrades, backups, remote access, site-to-site VPNs, scripts and tasks, Flows,
blocking, clients, technicians and roles, alerts, integrations, settings. **New Microsoft sign-ins get** the default role
you pick - or **No access (waiting)**, so new people wait on this page until you give them a role. The server enforces
every permission.

## Message Center

The bell at the top right shows how many messages you haven't read: each new version's release notes (added by
themselves when the server starts on a new version) and notices administrators post to technicians or everyone. Click a
message to read it - that acknowledges it - or open the **Message Center** to see Unread or All, select several and
**Acknowledge selected** / **Mark unread**, or **Acknowledge all** at once. Each person has their own; a new account
starts with the last 14 days.

## Devices (routers, switches, access points)

The sidebar's **Devices** group lists All devices, Access points, Routers and Switches - the kind comes from the
model and can be changed per device (Settings tab > Tags, notes & type).


**Routers** lists every approved router with its status, client, site, model, RouterOS version, uptime, CPU and when it
was last seen, and its **age**. Filter by client, status (including **Discontinued model** and **5+ years old**) or text; click a column header to sort by it (click again to reverse - Status
puts offline routers first). Routers that registered but aren't approved yet are listed above, under **Waiting for
approval**. Click a router for its page: charts, interfaces, DHCP clients, backups, upgrades, scripts and events.

**Internet links:** each router's ISP / WAN / LTE links (found from interface comments like "ISP1" or "Backup WAN",
or picked on the router's Settings tab) are shown with their state, address and which one carries the traffic; events
and an alert when one goes down, comes back or changes address.

**Hardware health:** each router's page graphs its sensors (temperatures, voltage, fans, power) and fibre modules'
light levels every 5 minutes for 30 days; alerts can fire when a router runs hot or out of memory.

**Auto-block:** addresses that keep failing to sign in to your routers (counted across the fleet) can be listed
(audit) or blocked on every router automatically, via the `tikmanager-blocklist` address list with a RouterOS timeout.
Each router needs one rule that drops the list - TikManager adds it to routers that lack it whenever something is blocked
(Auto-block > Settings can turn that off); **without it the address is only listed, not dropped**; the Security
page says so at the top, shows "dropped on N of M" per blocked address, and adds the rule (one router, or all). A block
stops connections from that address straight to a router; Winbox through TikManager's relay comes from TikManager's own
address and isn't affected. **Unblock** (Top addresses, or Auto-block > Blocked now) releases it at once and takes it off
the routers in the background. Non-public addresses, TikManager, your routers and a whitelist are never blocked. Off
until an administrator turns it on.

**Region blocking:** per client, Block or Allow only a list of countries - Incoming, Outgoing or Both - on its routers,
with per-router exceptions (leave a router out, or let some countries through on it). Country data is IPinfo Lite (free
token; downloaded daily by TikManager, never by routers). The `tikmanager-geo` address list lives in router RAM only and is
loaded in small batches with a CPU watchdog; routers without the memory for it are skipped; a startup scheduler keeps the
rules off after a reboot until the list is back. TikManager, your routers and addresses your people actually used are
never blocked. IP address data powered by [IPinfo](https://ipinfo.io). **Block known bad networks** (same card, per
client) drops Spamhaus DROP and FireHOL Level 1 networks both ways - downloaded daily by TikManager, public IPv4 only.

**Flows (pilot):** router page > Flows lists conversations through a router - client, destination, country, organisation,
service, download / upload - with filters, CSV and what region blocking dropped. Opt-in per router (128 MB+): RouterOS
Traffic Flow (IPFIX) to TikManager over the tunnel (UDP 2055), 10-minute summaries kept 7 days. On routers with FastTrack
the byte counts are low (FastTracked packets skip Traffic Flow).

**RouterOS security:** each router's page says whether MikroTik has released a security fix newer than its RouterOS
on its channel (read from MikroTik's changelogs) and lists known CVEs for its version (NIST's vulnerability database,
daily); the Upgrades page badges them, Security > Vulnerabilities lists the fleet, and an alert can open a ticket. **What's new**
shows MikroTik's release notes for a version, security lines first, before you upgrade.

**Routing tab** (router page): BGP, OSPF (neighbors and their state), RIP and the route table (active routes by protocol,
default routes), read live with Refresh.

**BGP:** on routers running BGP (an enabled instance on RouterOS 7.20+, or configured connections on older 7.x), every
BGP connection is checked each minute against its session: a BGP card on the router's Overview, events when a peer drops
or comes back, a **BGP peer down** alert and a finding on Router health. Listening ranges (dynamic peers) are
left out. A peer that drops 3 times in an hour raises an alert too, even if it's back within seconds each time.

**OSPF:** every router with an enabled OSPF instance has its neighbors read each minute, and the ones that were connected
are watched: one that goes missing or is stuck connecting for 3 minutes raises an **OSPF neighbor down** alert (naming the
interface, with what to check), shows on the Network dashboard and Router health, and is listed on the router's Routing
tab under **Watched neighbors** - **Stop watching** forgets one you took out for good. Disabling the interface on the
router itself counts as deliberate. Neighbors that drop 3 times in an hour alert like BGP peers.

**Flagged routers:** RouterOS 7.13+ flags itself when it finds signs of unauthorized access in its configuration
(device-mode); MikroTik says to treat such a router as compromised. TikManager reads the flag hourly and shows it on the
router's page (with what to do), in the routers list and on the Dashboard, and raises an alert.

**Wireless** (tab on routers with radios - legacy wireless, wifi or 60 GHz): each radio's settings and, read live every
10 seconds, either the **point-to-point link** (signal at both ends, SNR, CCQ, rates, distance, link uptime, the other
end) or, for an **access point**, its **clients** (signal, SNR, CCQ, rates, connected time, traffic; weakest first,
searchable) - handy for an office AP or an ISP sector full of CPEs.

**Lifecycle - how old, and still sold?** Each router's page shows when it was **made** and whether MikroTik has
**discontinued** the model; the Dashboard lists discontinued and 5+-year-old routers, oldest first, so replacements can
be planned (clients see their own). Both come from MikroTik: the age from the router's factory firmware (the RouterOS
version it shipped with, dated by MikroTik's changelog - accurate to a few months), "discontinued" from the model's
mikrotik.com product page (checked weekly). MikroTik publishes no end-of-support dates - a discontinued model still gets
RouterOS updates for now. Each discontinued or old router also gets a **suggested replacement** - a current MikroTik
model of the same kind (from a short list per old family, shown only while MikroTik still sells it). Administrators can
set their own standard model per router model on Admin > Settings > **Replacement suggestions**.

**Adding routers:** **Adopt routers** shows the adoption command (the same for every router). Paste it into the
router's terminal (Winbox > New Terminal, or SSH); the router registers itself, then a technician approves it and picks
its client. It needs RouterOS 7 (it copes with settings that newer 7.x versions renamed) and is safe to run again on a
router that's already adopted - for example after a failed attempt. On the router it creates a WireGuard interface
`tikmanager` (the private key never leaves the router), a `tikmanager` user that may only log in from TikManager, a
firewall rule letting TikManager in through the tunnel, web (REST) access for TikManager and log forwarding.

**RouterOS 7.13+ device-mode:** adoption downloads a script with `/tool fetch` and imports it, so the router's
device-mode must allow `fetch`. Routers in `mode: home` have it off by default, and the command stops with
`failure: not allowed by device-mode`; `/system device-mode print` then shows `fetch: no`. Turn it on at the router:

    /system device-mode update fetch=yes

RouterOS won't apply that until someone confirms it in person within the time it prints - press the unit's reset/mode
button once, or cold power-cycle it (a software `/system reboot` does not count). This can't be done over SSH or the
API by design. Turn on `scheduler` at the same time (`/system device-mode update scheduler=yes fetch=yes`) if you use
the firewall-rule undo or schedule Tasks to run on the router - both add a temporary scheduler. `mode: enterprise`
routers usually allow both already.

**Ports** (router page tab, technicians): a UniFi-style port diagram (speed, PoE, uplink, connected devices), VLAN
grids (native / tagged / blocked per VLAN) or a port table, and VLAN management - native and tagged VLANs per port,
add / rename / delete VLANs, VLAN filtering - with the commands shown first and an automatic undo unless you press
Keep within 5 minutes. TikManager's own management port and VLAN are protected.

**Logs** (technicians): every router log line (info and up), live, searchable by router / client / tag / severity /
topic / text, exportable as CSV, kept 14 days; each router also has a Logs tab. **Alert rules** turn a matching line
(N times in M minutes) into an alert.

**Tags and notes** (router page > Settings): tag routers (*core*, *poe-switch* ...) to filter the Routers page and to
target Tasks by tag; notes (technicians only) hold rack positions, ISP contracts and the like, and are searchable.

**Changing a router** (bottom of its page, **Manage**): set its identity on the router, its name and site in
TikManager, or move it to another client (its backups and history move with it).

**Removing a router:** its page > **Manage** > **Remove router** (click twice). TikManager forgets it and closes its
tunnel; if it's in a site-to-site VPN, take it out of the VPN first. What the adoption command created stays on the
router - to remove that too, paste this into the router's terminal:

    /system logging remove [find action=tikmanager]
    /system logging action remove [find name=tikmanager]
    /ip firewall filter remove [find comment="TikManager"]
    /user remove [find name=tikmanager]
    /user group remove [find name=tikmanager]
    /ip address remove [find comment="TikManager"]
    /interface wireguard remove [find name=tikmanager]

and remove `10.77.0.1/32` from IP > Services > www (*Available From*) if it was added there.

## Maps: where routers are, and what's behind them

**Site map > Map** shows every router where it is. Zoom from the whole country down to town level: state borders,
county lines, interstates and the name of every incorporated US city and town appear as you zoom in (wheel, pinch,
double-click or +/-; drag to pan). Routers close together show as a numbered group - click it to zoom in; red means at
least one is offline. Click a router to open it. The map is drawn by TikManager from built-in public-domain data
(Natural Earth and the US Census Bureau), so nothing is loaded from other sites.

**A router's location** is set on its page (**Location > Set location**): type an address, press **Look up** (optional
- only the text you type is sent to OpenStreetMap's address search), type the coordinates, or click the spot on the
map. Routers with a GPS receiver place themselves; a location set by hand always wins. Routers without one are listed
under the map, and so are routers set to exactly the same spot (on the map, clicking such a group lists its routers).

**Network map** (each router's page): Internet and its gateway -> the router -> each network / VLAN -> the switches and
access points found by neighbour discovery (MNDP / LLDP / CDP), each with the devices on its port -> groups of devices:
phones, printers, servers & VMs, cameras, computers, personal devices, IoT and unidentified. Click a group to list its
devices (name, IP, MAC, port). Routes to other networks (VPN, static, dynamic) are listed for technicians; client users
see their networks but not the routing table. Infrastructure and routes come straight from the router; end devices are
recognised by their maker and name, so some stay "Unidentified" (unlike a scanner, the router doesn't probe them).

## Changing the WireGuard port

Routers connect to TikManager on **UDP 51820** unless you pick another port at install (`--wg-port`). To change it
later - e.g. a network that blocks 51820 - use **Admin > Settings > WireGuard port** (or **Use UDP 443**, the port most
likely to get through restrictive networks):
1. Forward the new UDP port to the server on your edge firewall, keeping the old one forwarded for now.
2. Press **Move**. The server switches ports; TikManager relays the old port to the new one so nobody drops off, and
   switches every router's tunnel to the new port (offline routers when they reconnect).
3. When the card shows every router moved, press **Close old port**, then remove the old forward on your edge firewall.

## Winbox through TikManager

**Router page > Winbox > Open Winbox** (technicians) gives you an address like
`tikmanager.example.com:40012` to type into Winbox's **Connect To**, and a login made just for that session. TikManager relays
that port to the router's Winbox over the router's tunnel, so Winbox is never open on the router's internet side and
routers without a public address work too.

- Only your public address can use the session (change it if your Winbox goes out through a VPN); anything else is
  disconnected and shows on the Security page.
- 30 minutes, **Extend** for 30 more (up to 4 hours), closed after 10 minutes without traffic or with **Close**.
- **Your own login for the session**: TikManager creates a temporary router user just for you (e.g. `alan.tm`, random
  password - hidden on the page, with Copy and Show - only for you) in the router's **full** group - or **read** if you're a read-only technician in TikManager -
  that can only sign in through TikManager, and deletes it when the session ends. The router's log then says
  "changed by alan.tm".
- **What you changed**: a configuration backup is taken when the session ends (labelled with the session and you), so
  **What changed** shows exactly what it did; the Security page labels the router's log lines with your name.
- If the router's Winbox is turned off or limited to certain addresses, the box offers a one-click fix (write access)
  that lets only TikManager's tunnel address in.
- **Setup:** forward **TCP 40000-40049** to the TikManager server on your edge firewall (the installer / upgrade opens
  it in ufw). `TM_WINBOX_PORTS` changes the range - change the ufw rule and your edge firewall to match.

## Firewall & NAT rules

Each router's page has a **Firewall & NAT** card (technicians): the filter and NAT rules in order, with what each matches
and how much traffic it has seen; pick a chain to narrow the list. Technicians with write access can **add**, **edit**,
**enable / disable**, **delete** and move rules **up / down**. The rule editor is laid out like WebFig: add a match field
with **+**, remove it with **-**, tick **!** for "not"; interfaces, interface lists and address lists are picked from the router's own.

Changes are tested first, like **Safe Mode** in Winbox (Safe Mode itself only exists inside a Winbox / terminal
session, which the REST API TikManager uses doesn't have, so TikManager does the same thing with a router script):
1. Before the first change, TikManager backs up the router (unless it was backed up in the last 10 minutes), saves a
   script on the router that restores the filter and NAT rules exactly as they are, and a scheduler that runs it in
   5 minutes (`tikmanager-fw-undo` in System > Scripts / Scheduler).
2. It makes the change and checks it can still reach the router. Each further change restarts the 5 minutes.
3. Check the site still works, then press **Keep changes** (the script and scheduler are removed) - or **Undo now**.
   If nobody keeps the changes in time, or a change cut TikManager off, the router puts the rules back by itself.

TikManager's own rules (comment starting "TikManager": its management rule and the site-to-site VPN rules) and dynamic
rules are locked. Only the common fields can be set (addresses, ports, protocol, interfaces and lists - address lists are picked from the router's own -, connection
state, NAT targets, jump / reject / address-list options, log, comment); other settings a rule already has are left
alone. Each change, keep and undo is in the audit log and the router's events. Very large rule sets (where the
restore script would be over 60 KB) are refused - change those in Winbox with Safe Mode.

**Address lists** (third tab): pick a list, search it, and add, edit, enable / disable or remove addresses - **Add
address** can also start a new list. Entries a rule added by itself (dynamic, with a timeout) can be removed but not
edited. These changes are tested the same way: the undo script re-adds what was removed, removes what was added and
sets edited entries back.

## Community script library

**Tasks > Scripts > Community library** lists RouterOS scripts shared in a public GitHub repository - by default
[astukestarr/routeros-scripts](https://github.com/astukestarr/routeros-scripts) (Admin > Integrations > GitHub). Open
one to read it in full - lines that deserve a second look (resets, users, file deletion, downloads, schedulers,
services, firewall removals, updates, TikManager's own access) are highlighted - and import it into your own scripts.
Nothing runs until you run it.

**Share** next to one of your scripts sends it to the library as a pull request for its owner to review. TikManager
first checks it for passwords, keys, public IP addresses, e-mail addresses and client names, and each finding must be
removed or confirmed. Sharing needs a GitHub token (classic, only the `public_repo` scope) on Admin > Integrations.

## IPAM: IP address management

**IPAM** (at the top of the sidebar, or `/ipam`) is a full IP Address Management workspace in the spirit of phpIPAM, but
it *knows your gear*. Organise address space by client and by free-form sections, with nested subnets, VLANs, VRFs,
devices, locations and racks - and a **visual map of every IP** (used, reserved, DHCP, gateway or free) at a glance.

![IPAM visual map](docs/screenshots/ipam-subnets.jpg)

- **Discovery, not data entry.** *Sync from routers* reads a client's managed MikroTiks and UniFi/UISP and fills IPAM in:
  the subnets on each device, who's actually using each address (router addresses, DHCP leases, ARP, neighbours), and the
  **VLANs** - both routed (`/interface/vlan`) and layer-2 bridge VLANs, plus UniFi's network VLANs. It **never overwrites
  anything you typed by hand**, and leaves TikManager's own management range alone. Sync one client or the whole estate.
- **A real dashboard:** capacity, a 30-day utilization trend, subnet-health bands, an address-status donut, actionable
  alerts (over-threshold, full, offline, stale) and a per-client footprint rollup you can click into.
- **Promote a found IP to a device** in one click - the device-create form opens pre-filled with what's known (name, IP,
  client) and links the address to it.
- **Overlaps** between a client's own subnets are flagged; the **MikroTik default** (192.168.88.0/24) is marked.
- VLANs / VRFs / locations / buildings / rooms / racks / devices tabs (each with a count), DNS & PTR fields, and **CSV
  import/export** (phpIPAM-compatible; import only ever adds). Turn on a per-client toggle (Admin > Clients) to let a
  client see **their own** IPAM, read-only.
- **Locations in 3D.** Switch Locations from **List** to **3D** to walk from a site into its buildings, a floor,
  a room with its racks where they really stand, and a single rack. Give rooms a size and racks a type (4-post, 2-post,
  wall-mount; enclosed or open), height off the floor and position, then **Arrange racks** by dragging them on the
  floor. Devices linked to a managed router show online / offline lights. Lengths in feet or metres, per person. Scroll
  zooms in where you point, right-drag or the arrow keys move the view, and double-clicking a device opens its properties.
- **Rack elevations.** Drag devices into rack units, and from **Panels & accessories** add patch panels (16/24/48-port,
  copper or fiber), solid or vented blanking panels, KVM switches, rack monitors, cable managers, drawers and shelves. Small
  switches, cable modems and other little boxes go side by side **on a shelf**. **+ New device**
  creates a device for the rack's client and location, ready to drag in. **3D view** shows the same rack standing in its
  room.
- **Front and rear.** A 4-post rack has a **Front / Rear** switch: shallow gear (switches, patch panels, blanks) can share a
  unit back-to-back, while full-depth gear (servers, storage, UPS, monitor drawers, shelves) takes the unit on both sides.
  Turn the rack around in 3D to see the back.
- **Links between devices.** In 3D, pick a device and **+ Link** it to another (ports, copper / fiber / DAC / wireless).
  Cables run across trays from rack to rack in the room view. Links between managed MikroTiks that are directly connected
  appear on their own; **Hide** removes one that's wrong.
- **Scanning and switch ports.** **Scan** on a subnet has its router sweep it (up to a /22) and look up reverse DNS, so
  quiet devices with fixed addresses (printers, badge readers) show up; tick **Scan** on a subnet to sweep it with every
  scheduled sync. Each address shows the **switch port** its device is plugged into, read from the routers' bridge host
  tables.
- **Your own fields and a history.** **Settings** adds custom fields (text, number, date, pick-list) to subnets or
  addresses - in the tables, search and CSV. Each address has a **History**: who added, changed or renumbered it, and
  when a router first saw it or saw a new MAC (kept 400 days).
- **IPAM alerts and scheduled sync.** Alerts when a subnet or DHCP pool passes its threshold, or a new device turns up
  on a **watched** subnet. Every client syncs in the background (every 60 minutes by default; IPAM > Settings).
- **Address requests.** People who can't change IPAM (client users, technicians without the IPAM permission) ask for an
  address on **Requests** or a subnet's **Request an address**; a technician approves it (it's reserved for them) or
  turns it down, and both sides are emailed.
- **Maps of your locations.** The IPAM dashboard opens with a map of every location that has a place (red where a router
  is offline), from the globe down to street level (OpenStreetMap squares, fetched and cached by your server; IPAM >
  Settings > Street maps). My dashboard has the same **Locations globe**. **Start in IPAM when I sign in** suits people
  who mostly use IPAM.

### Site plans, floor plans and equipment

All in **IPAM > Locations > 3D**:

![A campus in 3D](docs/releases/4.27.0/campus.jpg)

- **Site plan** (on a location): drag its buildings to where they stand, turn them, and draw the lot, lawns, car parks, roads,
  paths, fences, water and trees. **Shapes from map** looks up the address and offers the building outlines
  [OpenStreetMap](https://www.openstreetmap.org/copyright) has there, for a new building or one you already made (it keeps
  its rooms and racks). Nothing is sent until you click, and then only the address and its position.
- **Floors:** Edit building takes the number of floors and basement levels; each room is on one. 3D shows them stacked.
- **Floor plan** (on a floor): draw rooms to scale, move, resize and turn them, add doors and entrances, and give the
  building any outline. Racks and equipment move with their room.
- **Walls from a picture** (Floor plan > **Walls** > **Pick a picture**): TikManager finds the walls, doors and windows in a
  PNG, JPEG or WebP of a floor plan and shows them as a draft over it. Type the building's width, or measure something you
  know, to set the scale, then **Use these walls**. The picture stays in your browser; it isn't uploaded or saved. Only
  straight up-down and left-right walls are found, so expect some tidying up on busy drawings.
- **Walls by hand:** the same tool draws, stretches, changes and removes walls, doors and windows, with Undo. Shift+click or
  Shift+drag picks several, and each can have its own height. With **Draw room**, click inside a closed rectangular space to
  make it a room.
- **Low walls / Full height** (a building's 3D view): cut the walls down to see into the rooms, or show them at their real
  height. Set the building's with **Floor to floor** in Edit building.

![Walls, doors and windows found in a picture of a floor plan](docs/releases/4.34.0/walls.jpg)

- **Equipment outside racks:** access points, cameras, ONTs, access control / alarm / fire panels, mini splits, gates, signs
  and more, on a wall, the ceiling, the floor or a pole. Add it on either plan, or in a room's 3D view with
  **+ Equipment** (the room needs a width and length). Link a piece to its IPAM device to see its address and whether it's online.

![Adding a camera in a room's 3D view](docs/releases/4.27.0/equipment.jpg)

### Printable site sheets

**Print sheets**, on a location or a building (3D or List), makes pages to print or save as a PDF - for a client handover
or the binder in the truck: the site plan, each floor plan with its equipment numbered and listed, close-ups of small
rooms, front and rear rack drawings with what's in every unit, and the cables. Tick what to include; IP addresses can be
left off, and your notes are left out unless you tick them.

![Site sheets: the site plan of a campus](docs/releases/4.28.0/sheet-site.jpg)

## Network collectors: clients with no MikroTik or UniFi

Some client sites have nothing TikManager manages. A **collector** fixes that: a lightweight agent you install on a
Windows box there - **push it from PowerShell or an RMM** (Syncro, NinjaOne…) with a one-line command. It scans the LAN
(ping, ARP, reverse-DNS) and reports live hosts straight into IPAM, under the client its enroll key belongs to.

![Collectors](docs/screenshots/collectors.jpg)

- Create one per client on **Admin > Collectors**; you get a one-time key and a ready install command. Scan ranges and
  interval are configured in TikManager and pulled by the agent (no reinstall to change them).
- Turn on **SNMP (v2c)** and give it a read-only community string, and the agent also reads device names and models
  (typed as switch / router / firewall / AP), **VLANs off any SNMP switch**, and ARP tables - all folded into IPAM.
  Community strings are sent only to the agent, never shown on the admin page.
- The agent is dependency-free (no Python or binary on the box), and everything it reports follows the same rule as
  router sync: it never overwrites your manual records or richer router/UniFi data.
- **Microsoft DHCP and Active Directory** (switches on the collector's Edit): DHCP scopes become IPAM subnets with their
  reservations and leases; AD sites' subnets go into IPAM, and **View** points out computers on Windows that's out of
  support, stale computer accounts, a single domain controller and nearly full or unprotected scopes. User accounts
  are never read.
- From agent 1.3.0 collectors update themselves; gateways and collectors only talk to TikManager over HTTPS.

## Discovered: MikroTiks not in TikManager yet

**Discovered** (technicians) lists the MikroTik devices your routers see next to them in **IP > Neighbors** (MNDP / LLDP /
CDP) that aren't in TikManager: identity, model, RouterOS version (v6 is flagged - TikManager needs RouterOS 7), IP and
MAC, which router saw it on which port, and its uptime. Each router's neighbours are read every 15 minutes. A device
counts as already in TikManager when one of its MACs, its IP or its identity matches a router TikManager has (or is
waiting to approve) - except the factory identity "MikroTik". Routers only see devices on their own networks that have
discovery turned on (IP > Neighbors > Discovery Settings). **Adopt routers** on the page gives you the command to run.

Devices seen only on a router's internet link (or announcing a public address) are other people's routers on the ISP's
network, so they're hidden; **Show the ... seen on internet links** brings them back. **Ignore** hides any device for
everyone (who ignored it is shown, and **Unignore** brings it back). Your routers can be seen by the ISP's network the
same way - Router health flags those that announce themselves on their internet link, with a one-click fix.

## Alerts: ConnectWise tickets, Teams and email

**Alerts** (technicians; administrators change the settings) - when something's wrong, TikManager opens a
**ConnectWise ticket**, posts to **Teams** and / or sends an **email**, and closes the ticket / posts "resolved" when it clears:
- **What**: a router offline for N minutes (not during an upgrade), an unexpected restart, an internet link down N minutes, a router RouterOS flagged as possibly compromised, a failed backup, Security-page warnings, a FAIL
  from the server security check, the website grade dropping below A; optionally high CPU, high memory, a router running hot and new RouterOS versions.
- **ConnectWise**: tickets go to the client's linked company (Clients page) or a default company you choose; pick the
  board, the status for new tickets, the status when it clears (or leave it open with a note) and the priority. The
  API member needs Service Desk > Service Tickets: Add, Edit and Inquire, plus Close Service Tickets: Edit and Inquire to
  close a ticket when the alert clears (full list of ConnectWise security-role options under **Integrations** below).
- **Teams**: in the channel, **...** > **Workflows** > **Post to a channel when a webhook request is received**; paste
  the URL it gives you. It's stored encrypted like the other integration keys.
- **Where it is**: if the device is placed in IPAM (in a rack, on a shelf or on a floor plan), the alert, ticket, email, Teams
  message and webhook say which building, floor, room, rack and unit, with a **Show in 3D** link straight to it.
- When more than 5 routers drop in the same minute you get one grouped alert, not a ticket each.
- **Email**: set up email first (Integrations, below), then list the addresses (comma-separated).
- **Webhooks**: Slack, Discord, Telegram (a bot token from @BotFather and a chat id), ntfy (phone push), TikManager JSON
  or a custom HTTPS endpoint (method, headers, body template with {{placeholders}}); optional HMAC signing; each can be
  limited to some kinds of alert.
- **Send a test ticket** / **Send a test to Teams** / **Send a test email** / **Test** (webhooks) check the setup.

## Security: sign-in attempts everywhere

**Security** (technicians) shows every attempt to sign in to TikManager, its Ubuntu server and your routers, and who
changed router configuration:
- **TikManager**: failed passwords and MFA codes, failed Microsoft sign-ins, lock-outs, addresses refused for too many
  attempts, wrong adoption commands, and successful sign-ins.
- **Ubuntu server**: SSH sign-ins, sudo password failures and fail2ban blocks - read every 5 minutes by
  `tikmanager-authlog.timer` (root, read-only: the web app can't read the system journal itself). An address fail2ban
  has banned right now shows "blocked: server SSH" (it guards SSH to the server only) with **Unblock**, done by
  `tikmanager-unban.path` / `deploy/f2b-unban.sh` (root; it accepts only "unban <IP address>").
- **Routers**: login failures and logins (Winbox, SSH, WebFig, API) and "changed by" lines from the log each router sends
  TikManager over its tunnel (set up at adoption; received on the tunnel address only). TikManager's own routine
  REST logins are left out.

It totals them for 24 hours, 7 days or 30 days, lists the top addresses trying to get in, and flags what's worth a look:
password guessing, one address trying several systems, a success right after failures (check it was really them), and
TikManager's own router login failing (someone guessing it, or its password changed). Events are kept 90 days.

## Clients and their users

**Clients** are your customers; every router belongs to one. Add them by hand or import them from ConnectWise PSA.

Each client can have its own users (**Users > Invite**): they get an invitation link, choose a password (14+
characters) and must set up an authenticator app. **Client admins** can invite and manage their organization's users;
**viewers** can only look. Client users see only their own routers - status, charts, interfaces, DHCP clients, events
and that backups exist - never configurations, secrets, scripts or other clients. Technicians can disable users, send
a new invitation link, or reset someone's authenticator app.

**Winbox and site-to-site VPNs for client admins** (off by default): on **Clients**, an administrator can give a
client's admins **Winbox** to their own routers - *read-only* or *full* router login, through the same address-locked,
30-minute relay technicians use - and/or let them create and change **site-to-site VPNs** between their own routers.
Viewers never get either; client admins can't change a router's Winbox service (a technician turns it on for
TikManager). Every session and change is audit-logged, and turning Winbox off closes that client's open sessions.

**View as** (administrators): on **Users**, *View as* next to a client user shows TikManager exactly as that person sees
it - their menu, routers, pages and buttons - to check what they can reach. It's look-only: every change is refused
until you click **Stop viewing** in the purple banner, and starting / stopping is audit-logged.

Sign-in is protected: after 5 wrong passwords or codes an account is locked for 15 minutes, three wrong authenticator
codes end the sign-in attempt, each authenticator code works only once, and every sign-in is in the audit log.

**Passkeys**: anyone who signs in with a password can add passkeys (account menu > **Passkeys**) - Windows Hello,
Touch ID, a phone, a password manager or a security key - and then use **Sign in with a passkey**, which replaces both
the password and the code and can't be used on a look-alike site. Reset MFA removes them. Passkeys need `TM_PUBLIC_URL`
to be the HTTPS address people use.

The built-in **Front desk** client role is for staff who only let guests' devices onto the guest Wi-Fi (see
[Guest Wi-Fi](#guest-wi-fi)).

## Configuration backups

Each export is checked for completeness before it's stored. The Backups page shows coverage (backed up / overdue /
failed / none), **Download all (zip)** gets every router's newest configuration at once, and Admin > Settings can keep
a plain-text copy of each latest configuration in `<data>/exports` (off by default; make it a git repository for a
change history).

Every approved router is exported nightly (Admin > Settings sets the hour; default 02:00 server time) over its tunnel as
a **script** (`/export show-sensitive`) - import it with `/import` on any RouterOS 7 router, including a different
model (adjust interface names as needed). A new version is stored only when the configuration changes, and each router
keeps its newest 10 versions (Admin > Settings; the oldest is removed when a new one is saved). Each is compressed and
encrypted with AES-256-GCM using a key derived from the master key, so the database alone reveals no router passwords.
Only technicians can view, compare ("What changed") or download versions; every view and download is audit-logged.

**Restoring a backup, section by section**: **Restore…** next to a version shows which parts differ from the router now
(firewall rules, NAT, mangle, raw, address lists, IPv6 firewall, DHCP reservations and networks, DNS static entries).
Pick the ones to put back; **Show the commands** shows the exact script first. Like the firewall editor it undoes itself
after 5 minutes unless you press **Keep the restore**, and it never touches TikManager's own or dynamic entries. Needs
both the router configuration and backups permissions.

## Router upgrades (RouterOS and firmware)

When upgrading several routers: a **safety stop** holds the rest after N failures (resume or cancel them on the
Upgrades page), **one at a time** runs them strictly in the order you set, and **only the version shown now** skips a
release MikroTik publishes between scheduling and running.

(For upgrading TikManager itself, see [Updating TikManager](#updating-tikmanager).)

**Upgrades** (technicians) lists every router's RouterOS version, the newest on its update channel (each router asks
MikroTik's server twice a day, or on **Check for updates**) and its RouterBOARD firmware. Upgrade one router from its
page, or tick several and **Upgrade selected**: now or at a scheduled time, on the router's own channel or stable /
long-term, optionally with the RouterBOARD firmware, and optionally staggered (N minutes between routers; at most 4
upgrade at once). Each job backs the router up first and stops if that fails, downloads the new RouterOS, reboots,
waits up to 15 minutes for the new version, then stages the matching firmware and reboots once more. Scheduled jobs can
be cancelled until they start; every step is shown on the router's page, in its events and in the audit log.

## Site-to-site VPN

> **Turned off for now (1.45.1):** VPNs built and managed by TikManager are switched off until they've been tested
> further - the page shows only **Existing VPNs on routers**, and tunnels TikManager already built keep running and show
> there read-only. `TM_MANAGED_VPN=1` in `/etc/tikmanager/tikmanager.env` (then restart the service) turns it on for testing.

**Site-to-site VPN** (technicians) connects a client's routers with WireGuard, hub and spoke. Pick the client, tick its
routers, choose the hub and the subnets each site shares (pre-filled from the site map, guest networks unticked), then
**Save and apply**. The hub needs a public address: its WAN IP is used automatically; if it sits behind NAT, enter its
public IP or DDNS name and forward the UDP port (default 13232) to it. Spokes can be behind NAT/CGNAT.

Before anything changes: overlapping subnets (and clashes with the tunnel network or TikManager's 10.77.0.0/16) are
refused, every router must be online and on RouterOS 7, and each is backed up. The routers create their own keys
(private keys never leave them). Each gets an interface `tikmanager-vpn`, an address on the tunnel network
(10.250.x.0/24 unless you set one; hub = .1), peers, routes to the other sites' subnets and accept rules at the top of
its firewall (hub: the UDP port; all: ICMP from the tunnel, forwarding to/from it) - all commented `TikManager VPN`.
Apply again replaces exactly those objects; **Disable**, **Delete** or unticking a router removes them and the
interface. Spoke-to-spoke traffic goes through the hub. Tunnel status (handshake age, ping to the hub, traffic) is
checked every minute and shown on the VPN, the router page and the site map. If a site masquerades *all* outgoing
traffic (a srcnat rule without an out-interface), restrict that rule to the WAN so site-to-site traffic isn't NATed.

**Existing VPNs on routers** (second tab) lists VPNs configured outside TikManager - WireGuard peers, IPsec peers with
their policies, L2TP/SSTP/OpenVPN/PPTP clients and servers (with who is connected), EoIP/GRE/IPIP tunnels - read every
15 minutes or on demand, read-only. Only names, addresses, subnets, status and traffic are read (a field whitelist: no
passwords, pre-shared keys or private keys). A remote end that is another TikManager router's WAN/public IP is shown as
that router; PPTP and IPsec without phase 2 are flagged. The same list appears on each router's page. Client admins
with site-to-site VPNs turned on see this tab too, for their own routers only (remote ends are matched only against
their own routers, so other clients' routers are never named).

**Restart tunnel**: each existing VPN that is switched on has a **Restart tunnel** button (and each site of a TikManager VPN on
its page) - for a tunnel that's stuck; click it twice to confirm. The Site-to-site VPN page refreshes every 30 seconds, and
**Read routers again** fills the list in as the routers answer. IPsec drops its active peer so it renegotiates; WireGuard peers, L2TP / SSTP /
OpenVPN / PPTP clients and EoIP / GRE / IPIP tunnels are switched off and straight back on (TikManager VPNs: their
WireGuard peers) - by the router itself, in one short script, so it comes back on even when the tunnel being switched off
is the one TikManager's connection runs over. Only a tunnel found in that router's inventory can be reconnected (never TikManager's own management
tunnel, never anything else), by technicians with write access or client admins with site-to-site VPNs turned on, for
their own routers. Every reconnect is audit-logged and recorded in the router's events.

## Router Wizard (WireGuard and IPsec tunnels)

**Router Wizard** (sidebar, technicians) is a set of guided, step-by-step jobs for building tunnels. Each tunnel is tracked,
both routers are backed up first, and everything it writes is tagged so it removes cleanly.

- **WireGuard Builder** - a point-to-point WireGuard tunnel between two of a client's routers (the client end can even be a
  different client). Attach to a hub's existing WireGuard interface or create a new one; choose the tunnel addresses and the
  subnets each side advertises (including downstream subnets). Routing is static routes or **BGP** (eBGP or iBGP), reusing a
  router's existing AS. Live handshake/BGP status; Disable/Delete removes exactly what it added.
- **IPsec Tunnel** - a policy-based IKEv2 tunnel from a MikroTik to an **any-brand** firewall (Fortinet, Cisco, pfSense...).
  TikManager configures the MikroTik end and gives you a copyable far-end settings sheet, including the pre-shared key
  (sealed on the server, shown only on an explicit Reveal). Advanced editor for every phase-1/2 value and IKEv1; optional
  1:1 NAT (netmap) for overlapping subnets; IKE identities for a router behind NAT.
- **Import existing** - adopt a WireGuard or IPsec tunnel already on your routers so it shows in the wizard and can be
  managed, without re-applying or re-keying the running tunnel. Removing an imported tunnel just un-tags it.

### BGP, OSPF and Route Filter wizards (experimental)

Try these on a router that isn't critical first.

- **BGP** - connect a router to an internet provider, someone else's router, or another of your own routers (both ends are
  then set up together). Filters are built in: only the networks you list go out, only the routes you choose come in. Needs
  RouterOS 7.20 or newer.
- **OSPF** - one area across several of a client's routers, with a key on every link.
- **Route Filter** - build the rules for a BGP connection or OSPF instance, and try a route against them before anything
  touches the router.

Each shows every command first and backs the routers up. While a change is made, a timer on the router undoes it within 5
minutes if TikManager can't reach the router any more. Disable or Delete takes everything off again.

### Log forwarding to a client's SIEM or MDR

**Router Wizard > Log forwarding** sends router logs to a client's security service - Arctic Wolf, Huntress, CrowdStrike,
Fluency, Omniviz or any syslog collector. Pick the collector's address, the format (syslog over UDP, CEF over UDP / TCP,
or **CEF over TLS** with the collector's certificate checked), and what to send (errors and warnings, sign-ins and
changes, firewall, VPNs, DHCP, links, wireless or everything), for some routers or all of a client's routers, new ones
included. A log identifier (`TM-{client}-{router}`) goes in front of every line, **Send a test message** checks it end to
end, and turning it off removes exactly what was added. Each router's **Logs** tab shows where its logs go and can add it
to or take it off a destination.

### Scanner access

**Router Wizard > Scanner access** prepares all of a client's routers for a vulnerability scanner such as ConnectSecure
that reads MikroTiks over their REST API: a read-only user that can sign in only from the scanner's addresses, HTTPS
reachable from those addresses only, and a firewall rule letting the scanner in. One user name and password per client
(shown once, never stored); **Remove** takes away exactly what was added.

## Guest Wi-Fi

**Router Wizard > Guest network** sets up guest Wi-Fi the same way on a client's MikroTiks (all of them, new ones too, or
the ones you pick): a guest SSID on the router's radios and / or a guest VLAN for other access points, its own subnet and
DHCP, public DNS, guests reaching only the internet, and speed limits per guest and in total. Remove takes away exactly
what was added; the Wi-Fi password is stored encrypted.

- **UniFi**: tick a client's UniFi sites to broadcast the guest SSID from their access points on the guest VLAN - or,
  for a client with only UniFi gear, pick **UniFi gateways** and TikManager makes the isolated guest network on each
  site's UniFi gateway too (UniFi Network 10 or newer).
- **Splash page**: an optional click-through page you design (heading, text, terms, colours, logo) with a live preview,
  or start from a built-in or community design (**Choose a design**; **Share this design** proposes yours to the
  community library).
- **Front desk** (Network > Front desk): staff let game consoles, TVs and streaming sticks through the splash page for
  a few hours to a week. Client users get it with the **Front desk** permission.
- **Print a sign**: the network name, password and a QR code to join; one big sign or four cards.
- **Password changes**: a new easy-to-type password every week or month, put on the routers and UniFi sites and emailed
  with a fresh sign to the people you list; **New password now** for when one has spread too far.
- **Usage**: guests on now, the busiest hour and data used, on the network's page, the **Guest Wi-Fi** widget on My
  dashboard and the Guest Wi-Fi usage report.

## Reports

**Reports** (sidebar): pick a report, a period and a customer, then preview it or download it as **PDF**, **Excel** or
**CSV** - client summary, router inventory, availability, alerts, backups, updates & security, IP address usage, guest
Wi-Fi usage and changes (the audit log, administrators only). PDFs carry your branding. Client users can run them for
their own organization. **Scheduled emails** sends any report to a client or to yourselves every week or month, with the
PDF and / or Excel file attached; everything is made on your server.

## UniFi and UISP

TikManager can show your Ubiquiti networks next to the MikroTiks: **Admin > Integrations > UniFi & UISP** holds any number
of **connections**, each one of:
- **UniFi** - an API key from **unifi.ui.com > Settings > API** (Ubiquiti's Site Manager API: read-only, it can't change
  UniFi settings), created while signed in as the account that owns or is super admin of the consoles.
- **UISP** - the UISP server's address (`https://your-uisp-server`) and an API token from **UISP > Settings > Users > API
  tokens** (a read-only token is enough). The server must be reachable on the internet - addresses on localhost, a private
  LAN or link-local are refused. A UISP server with a self-signed certificate can be trusted with **Trust this
  server's certificate**: TikManager records its SHA-256 fingerprint and refuses the connection if it ever changes
  (verification is never simply switched off).

Each connection either belongs to **your MSP account** - its sites are matched to clients automatically, first by
**public IP** (a site whose public address is the WAN / public IP of one of a client's routers belongs to that client;
UniFi: the site's WAN address, or the console's - also for a console at the customer running several of their sites, such
as a Cloud Key with no UniFi gateway, but never a hosted network server's; UISP: the public address of a device at the
site), then by name - or to **one client** (their own UniFi account or UISP server): everything in it belongs to that
client. On **Devices > UniFi / UISP** each site shows its public IP and why it has its client; choosing a client by hand
sticks (syncs never change it) until you pick **Match automatically** again. Connections are read every 10 minutes (or **Sync now**); keys and
tokens are stored encrypted and never shown again.

**Devices > UniFi / UISP** lists every site with its client, source, devices, offline devices (and since when),
firmware updates waiting and, for UniFi, client counts, WAN uptime, ISP and internet issues; click a site for its
devices (model, IP, status, firmware and the update available). Client users see their own sites there (read-only).
UISP subscriber locations (endpoints) are marked as such. A UniFi console that runs several sites (a self-hosted or Cloud
Key network server) doesn't tell the cloud API which site each device is on: TikManager asks the console through
Ubiquiti's cloud connector where it can and matches gateways by MAC; devices it still can't place are listed for
technicians only. On a router's **network map**, UniFi / UISP devices the router sees are badged **UniFi** / **UISP** (matched
by MAC: name, model, status, firmware update and site) - including devices that are only in the router's bridge host table
(no IP, e.g. on a management VLAN), placed at their port - and other Ubiquiti gear **Ubiquiti**. When a UniFi / UISP
switch is behind a router port, it's shown as that port's switch and everything behind the port hangs under it; every
device in the router's bridge host table is shown (not only those with an IP in ARP / DHCP). Only devices at that
router's location (in its tables) are shown, not the client's other locations. Alerts: **UniFi / UISP site has offline devices** (Alerts > Settings) - one alert per site, after 10
minutes by default.

## Router health dashboard

**Monitoring > Router health** (technicians) checks every router and lists what needs fixing, worst first, each
with how to fix it. Tiles per category (click one to filter); filter by severity, client or text. It refreshes every
minute and uses what TikManager already reads - nothing extra is polled. Findings that come down to one setting
(SSH strong crypto, Telnet / FTP / plain-text API on, SOCKS, web proxy, UPnP, bandwidth test server, MAC Telnet on every
interface, neighbor discovery on the internet link, NTP off) have a **Fix** button and a **Fix all** per kind: each router is backed up first, only that setting
is changed, and the router is re-read. The checks:

- **Internet** - router offline, an internet link down (running on the backup), unstable link (3+ drops in 24 h),
  packet loss or high latency to the internet over the last hour.
- **Performance** - CPU or memory high over the last hour, storage nearly full, flash bad blocks, temperatures of 75 °C
  and up, a restart in the last 24 hours.
- **Open ports & services** - management services (Telnet, FTP, WebFig, SSH, Winbox, API) reachable from the internet
  (no address restriction and no catch-all drop in the input chain, or an input rule accepting them from anywhere), no
  catch-all drop at all, plain-text services enabled, an open DNS resolver, SOCKS, web proxy, UPnP, the bandwidth test
  server, MAC Telnet on every interface, SNMP, and a router that **announces itself on its internet link** (neighbor
  discovery there tells the ISP's network its identity, model, RouterOS version, MAC and address).
- **Weak encryption / old VPNs** - PPTP servers and clients, L2TP without IPsec, IPsec proposals or profiles with
  DES / 3DES / MD5 / SHA1 / modp1024, IPsec aggressive mode, weak OpenVPN ciphers, SSH without strong crypto.
- **VPN problems** - tunnels that are down (laptops dialling in aren't counted), IPsec without phase 2.
- **Updates & CVEs** - routers RouterOS itself flagged, known vulnerabilities, RouterOS and RouterBOOT updates,
  discontinued models.
- **Backups** - no configuration backup in 7 days. **Hygiene** - the default 'admin' user enabled, NTP off.

The service, firewall, DNS / UPnP / proxy, SSH, NTP, user-name and cipher settings come with the 15-minute VPN
inventory (a field whitelist: no passwords, keys or SNMP community names are read).

Findings that aren't a problem on a router can be **accepted** with a reason (see [Compliance](#compliance)).

## Diagnostics (Traffic Watch, Packet Sniffer, Link test)

**Diagnostics** (sidebar, technicians) runs on-demand tests against a router, each saving a report you can revisit, email or
download as CSV.

- **Traffic Watch** - watch a router's live traffic for a set number of minutes and see who's using the connection: top
  talkers, destinations, services, connections and throughput over time, with an optional filter to one interface or
  address. It uses the router's `/tool torch`, so its user needs the `sniff` policy (newly adopted routers get it; on
  existing routers add it once, below).
- **Packet Sniffer** - capture packets on a chosen interface for a set number of seconds and see a summary (protocols, top
  talkers, conversations). It uses `/tool sniffer` with a memory limit, so nothing is written to flash. Also needs the
  `sniff` policy.
- **Link test** - real throughput between two of your routers (RAM-to-RAM, multiple TCP streams), which *can* show gigabit
  over a LAN, WAN or site-to-site path. It briefly turns on the target's bandwidth-test server and restores it after, and
  measures the path between the two routers - not the public internet.

Traffic Watch and the Packet Sniffer need the `sniff` policy; grant it once on an existing router with
`/user group set [find name=tikmanager] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff`.

Each router's page also has an **Uptime** bar (1M / 14d / 7d / 3d / 1d, with the overall uptime %, from its online/offline
history) and a **Console** tab that runs a RouterOS command and shows the output - a command runner (use Winbox for a full
interactive session).

### Traceroute, DNS Checker and BGP Config Checker (experimental)

- **Traceroute** - pick a router and an address and follow the path on a 3D globe: every hop, its time and packet loss, and
  where a delay really starts. It allows for distance, so an ocean crossing isn't called slow. Hops are placed from router
  names, timing and country data (connect IPinfo in Admin > Integrations for countries), so places can be off. Set the
  router's location on its page for better results. **More options** traces from one of the router's addresses or over
  one of its routing tables (to test each internet connection), with UDP instead of ICMP probes, or with more hops. A
  traceroute to an address the router traced before is **compared with last time** (faster or slower, where the way
  changed, links to earlier runs); a chart shows every hop's time, and **Save picture** downloads the globe.
- **DNS Checker** - times the router's own DNS servers (set by hand or handed out by the ISP) against well-known public
  resolvers for its country (Cloudflare, Google, Quad9 and others, plus national ones such as CIRA Canadian Shield or
  DNS4EU), measured on the router itself. It ranks them by answer time, maps on the globe where the answers come from, and
  says when the router's servers are slow, miss lookups or are the only one, with the command to switch. Keep your own
  resolvers on its **Always tested** list (administrators edit it) and every check includes them; **Also test** adds an
  address for one run. Only reputable public resolvers are listed, and it changes nothing on the router. Next to the form,
  a list of **popular public DNS servers** gives both addresses of each and what it filters (malware, ads, adult sites, or
  nothing), each with a **Copy** button.
- **BGP Config Checker** - reads a router's BGP connections, filters and sessions and lists what's wrong or risky, with how to
  fix it: missing or wide-open filters, rules that are never reached, and networks on your announce list (up to 200 IPv4 per
  connection) that the output filter stops. It only reads.

## MikroTik docs in the Help Center

**Help > Official MikroTik docs** (technicians) lists MikroTik's own documentation from manual.mikrotik.com, searchable and
readable without leaving TikManager. The list is refreshed daily; **Refresh from MikroTik** does it now.

## What's new tour

After an update, technicians see a short tour of everything since the last full release - one feature per slide with a
screenshot, Next / Back, and **Show me**. **Got it - don't show again** hides it until the next full release (a later
beta's new slides still show once); **What's new** in the top bar opens it any time. Admin > Settings > Version &
updates > **What's new in past releases** has the release notes of this release line and the 5 before it, and their
tours where they have one.

## Compliance

**Monitoring > Compliance** (technicians) scores the routers against the network-device controls of **CIS Controls v8**,
**NIST SP 800-171 Rev. 2 / CMMC Level 2**, **PCI DSS 4.0** and the **HIPAA Security Rule**, for all clients or one. No
framework has a MikroTik benchmark, so each control is mapped to the router settings an auditor would look at
(compliance.py): management reachable from the internet, deny-by-default input and forward firewall, encrypted
management (Telnet / FTP / API off, WebFig over HTTP limited to the management address), SSH strong crypto, VPN crypto,
the default admin account, RADIUS sign-in, MFA (always "needs review" - RouterOS has none built in), central logging,
NTP, unneeded services, SNMP v3, a login notice, firmware and CVEs, backups, and - for 800-171 - FIPS-validated
cryptography, which MikroTik can't provide (CUI needs a FIPS-validated VPN on top).

- **Client report (PDF)** opens a branded report (Admin > Branding: company name and logo) to print or save as PDF:
  score, scope - it is evidence for these controls, not a certification - per-router results, each control with its
  evidence, a remediation plan, and documented exceptions. **CSV for auditors** has every router x control x check.
- **Accept** a finding on a router when it isn't a problem there (e.g. FTP used to back up switches, port 21 blocked
  from the internet), with the reason. It leaves the Router health list and its one-click fixes and shows in
  compliance as **Met with exception**, with the reason, who and when. Per item: accepting FTP doesn't excuse Telnet.

TikManager manages routers over REST on the WebFig (www) service, inside its WireGuard tunnel. Unless that service is
limited to management addresses (/ip service set www address=...), "Management traffic is encrypted" isn't met - WebFig
answers plain HTTP on the LAN. **Never disable www while TikManager uses it** - switch the router to HTTPS first (router
page > Settings > Management connection, or Fix all on "TikManager manages this router over HTTP"), then **Turn off
WebFig over HTTP**. Use the one-click **Limit WebFig
(HTTP) to TikManager** on Router health (you can also allow the client's admin addresses; www-ssl and Winbox
aren't touched, and the router undoes it by itself if TikManager loses contact), or accept it with the reason.

### HTTPS management connection

TikManager talks to each router's REST API inside its WireGuard tunnel, over HTTP by default. **Switch to HTTPS**
(router Settings tab, or the one-click fix for many routers) backs the router up and readies www-ssl without disturbing
anyone using it: it keeps an existing certificate (makes a self-signed `tikmanager-https` one only if there's none),
keeps a port other than 443, and moves 443 to 8443 / 9443 / 10443 / 18443 only when SSTP or another service already
holds 443. It makes sure www-ssl isn't open to the world: TikManager's tunnel address only if the service was off, the
private ranges + TikManager if it was open to everyone, the existing "available from" list + TikManager otherwise. It
switches only after HTTPS answers; otherwise www-ssl is put back as it was. HTTP stays as a fallback (used only when
the HTTPS connection can't be opened, and recorded as an event) until you turn WebFig over HTTP off. The certificate
isn't verified - the router is already authenticated by its WireGuard key inside the tunnel, and client certificates
get renewed - its fingerprint at switch time is shown on the Settings tab.

## Remote access (WireGuard for Windows)

An SSTP replacement: people connect to a client's router with the free **WireGuard** app (Windows, macOS, phones) -
faster, more reliable on poor connections, no certificates. Technicians set it up per router on the router page >
**Remote access**:

1. Check the suggested settings: the **address people connect to** (best: the router's MikroTik **Cloud DNS** name,
   which follows its public IP - **Use Cloud DNS** fills it in and turns IP Cloud on if needed; or a public IP / your own
   DNS name; forward the UDP port to the router if it sits behind another firewall), the **UDP port**, an **address range**
   for the people connecting (picked so it doesn't overlap the router's networks), **DNS** (the office DNS server, plus
   the Windows domain, e.g. `192.168.1.10, corp.local` - the domain becomes the search domain and the RMM script pins it
   to the office DNS server, since on a split tunnel Windows otherwise asks the laptop's own DNS) and **what goes through the tunnel**: only the office networks you tick
   (recommended), or all traffic.
2. **Set up remote access**. TikManager backs the router up, then adds a WireGuard interface, its gateway address and
   firewall rules (the UDP port open, people let through to the networks, ping - and DNS when it points at the router)
   at the top of the firewall. Everything carries the comment "TikManager remote access", so **Remove remote access**
   takes off exactly that (after another backup).
3. **Add person** for each laptop - optionally with an **expiry date** (revoked automatically at the end of that day) and
   **what they may reach**: everything, or only some servers and services (e.g. one file server over SMB, one web app
   over HTTP). The router enforces it with one firewall rule per allowed destination and a final drop for the rest of
   the tunnel. TikManager makes the key pair, adds only that peer on the router (nobody else drops)
   and offers **one download** - either an **RMM install script** or the .conf file. The config holds the private key:
   TikManager keeps it encrypted only until it's downloaded (or 7 days) and then deletes it - don't email it. **Revoke** removes just
   that person; **Disable** switches them off for now (same config when enabled again).
4. On the laptop - best: run the **RMM install script** as SYSTEM from Syncro or any RMM. It installs WireGuard if
   missing (newest MSI from download.wireguard.com, signature checked), saves the config readable by SYSTEM /
   Administrators only, installs the tunnel as an always-on service and adds the DNS rule for the domain; the person
   never handles a file. By hand: install WireGuard, **Import tunnel(s) from file**, pick the .conf, **Activate**, then
   delete the .conf (without admin rights a one-time Windows setting is needed to switch tunnels on).

The tab shows each person's last handshake and traffic, read live from the router when you open it, and a **connection
log** - who connected, when, from which public IP, for how long and how much data (read every 2 minutes, kept 400 days,
**Export CSV** for auditors). Connections from an address the person never used, or their key used from two places
within minutes (a copied config), are flagged in the log and raise a **Remote access** alert. WireGuard has no second
factor: a lost laptop means **Revoke** for that person - the tab's warning box lists the rest (BitLocker, MFA on what's
behind the VPN, least access, expiry dates; not FIPS-validated, so not for NIST 800-171 / CMMC).

## Tasks (scripts, groups, schedules, automatic firmware updates)

**Tasks** (technicians): a **Scripts** library of RouterOS scripts (placeholders `{{identity}} {{name}} {{client}}
{{site}} {{wan_ip}} {{tunnel_ip}}` are filled per router), **Groups** of routers you pick, and **Scheduled tasks**: run
a script - or upgrade firmware - on all routers, clients, groups and/or individual routers, once (now or at a time),
daily, on chosen weekdays or every N hours, in the timezone of the person who set it. Script runs back each router up
first (on by default; a router is skipped if that fails), run via REST `execute` over the tunnel (8 at a time), and
keep each router's output in **History**. Offline routers are skipped, or run when they come back within 24 hours. A
firmware task gives every target router with a newer RouterOS (or RouterBOARD firmware) the Upgrades page's safe
upgrade and skips routers already up to date - e.g. "All routers, Sundays 02:00" keeps everything current. Each router
page also has **Run script...** for a one-off. Every change and run is audit-logged.

## Integrations

Admin > Integrations (administrators). Keys are typed on the page, stored encrypted (AES-256-GCM, derived from the
master key) and never shown again - the page only says a key is saved. The server needs outbound HTTPS to the PSA and
IT Glue.

- **ConnectWise PSA** - site, company ID, the public/private key of a dedicated **API member**, and your client ID from
  developer.connectwise.com. The API member needs a **security role** (System > Security Roles) with the options below.
  Set every **Inquire** level to **All**, not My - an API member isn't assigned to records, so "My" would see nothing.

  | What you use | Security role option(s) it needs |
  |---|---|
  | List / link companies (always) | Companies > Company Maintenance: **Inquire** |
  | ConnectWise billing - match routers to configurations and agreements | Companies > Configurations: **Inquire** · Finance > Agreements: **Inquire** · System > Table Setup: **Inquire** (reads the Configuration Type) |
  | ConnectWise billing - "Create in ConnectWise" button | Companies > Configurations: **Add** |
  | Tickets from Alerts and from firmware upgrades (open + note + set status) | Service Desk > Service Tickets: **Add**, **Edit**, **Inquire** · System > Table Setup: **Inquire** (reads the boards, statuses and priorities) |
  | Closing those tickets when the alert clears / the upgrade finishes | Service Desk > Close Service Tickets: **Edit** and **Inquire** |
  | Attaching the pre-upgrade backup to the upgrade ticket | Companies > Manage Attachments: **Add** (called Manage Documents in older ConnectWise) |

  If you only use the **reports** (no tickets and no "Create in ConnectWise"), a **read-only** role with just the three
  billing **Inquire** options is enough. The integration lists companies (filter by type/status) so you can import them
  as clients or link existing clients; matching names are suggested.
- **IT Glue** - region and an API key (leave "Password access" off). Link each client to its IT Glue organization (name
  matches are suggested), pick the configuration type for routers, then **Sync now** or leave the nightly update on.
  Each router becomes/updates a configuration (name, hostname, WAN IP, serial, MAC, RouterOS version, link back to
  TikManager); an existing configuration with the same serial is reused instead of duplicated.

- **Email** - how TikManager sends alerts, client invitations and tests:
  - **Microsoft 365** (recommended there; Microsoft is retiring password SMTP): in Entra, register a single-tenant app,
    add the Microsoft Graph *application* permission **Mail.Send**, grant admin consent and create a client secret.
    **Limit it to the From mailbox** (Exchange Online: application access policy, or RBAC for Applications) -
    otherwise the app could send as anyone in the tenant.
  - **SMTP** - any provider; STARTTLS (587) or TLS (465), certificate checked. "None" is allowed only to a relay on
    the server itself (localhost).

Router thumbnails are matched by model against mikrotik.com's product catalog (refreshed weekly), downloaded once into
`/var/lib/tikmanager/thumbs/` and served by TikManager itself. Discontinued models are found through mikrotik.com's sitemap; CHR shows a generic icon.

## Outbound API (let other systems pull data)

**Admin > API access** creates read-only tokens so another system - an RMM, a dashboard, a billing or reporting tool - can
pull data from TikManager over a small HTTP API. It is **read-only**: every endpoint is a `GET`, and nothing in the API can
change a router, a ticket or a setting.

- **Authentication:** a bearer token. Send `Authorization: Bearer <token>` on every request. A token is shown **once** when
  you create it (TikManager stores only its SHA-256 hash); if you lose it, revoke the key and make a new one.
- **Scopes:** each key is limited to the areas it was granted - `devices`, `clients`, `alerts`, `health`, `ipam`, `metrics`,
  `mcp`. Calling an endpoint outside the key's scopes returns `403`.
- **Expiry and allowed addresses:** new keys last a year by default (30 days to 2 years, or never) and can be limited to
  the addresses that use them; a key used from a new address, refused or about to expire raises an alert.
- **Rate limit:** 300 requests per minute per key (`429` over that).
- **Base URL:** `https://<your TikManager>/api/v1`.

| Endpoint | Scope | Returns |
|---|---|---|
| `GET /api/v1` | any | What this key can call (service, version, scopes, endpoints) |
| `GET /api/v1/health` | health | Fleet counts: routers, online, offline, open alerts, clients |
| `GET /api/v1/clients` | clients | Each client (organisation) with its router and online counts |
| `GET /api/v1/devices` | devices | Routers (id, name, client, model, serial, online, RouterOS version, uptime, CPU/memory, WAN/tunnel IP, first/last seen). Filters: `?client=<id>`, `?online=true|false`; paging: `?limit=` (max 1000), `?offset=` |
| `GET /api/v1/devices/{id}` | devices | One router, same fields |
| `GET /api/v1/devices/{id}/neighbors` | devices | This router's own `addresses` and interface `macs`, plus the `neighbors` it discovers (`/ip/neighbor` - MNDP/LLDP/CDP: interface, MAC, identity, platform, address). Lets a topology/monitoring tool recognise the router by any of its addresses and draw its links. Read live over the tunnel (needs no change on the router); `online: false` if it's unreachable |
| `GET /api/v1/alerts` | alerts | Open alerts (kind, title, detail, device, client, opened time) |
| `GET /api/v1/locations` | ipam | The physical hierarchy - each location with its address, client, and nested buildings → rooms. Filter: `?client=<id>` |
| `GET /api/v1/racks` | ipam | Racks with their full path (client, location, building, room), size in U, device count and used U. Filters: `?client=<id>`, `?room=<id>` |
| `GET /api/v1/racks/{id}` | ipam | One rack, same fields plus `units[]` - each mounted device with its name, type, U position, height, management IP and `on_shelf` (it sits on a shelf at that position) |

The `ipam` endpoints let another system (for example a network-monitoring tool) mirror TikManager's rack layout over its API
key - the rack browser only shares racks with a signed-in browser session, so an API key needs this scope to read them.

Example:

```
curl -H "Authorization: Bearer tk_xxxxxxxx" https://tik.example.com/api/v1/devices?online=false
```

CORS is open (`Access-Control-Allow-Origin: *`) so a browser-based dashboard can call it directly with its token. Keys are
managed only by administrators, and every create / change / revoke is in the audit log.

**Prometheus and Zabbix**: `GET /api/v1/metrics` (scope `metrics`) gives every router's state, CPU, memory, storage,
uptime, backups, updates, CVEs, sensors, interfaces, WiFi clients, open alerts and IPAM usage in the Prometheus format -
readings TikManager already took, so routers aren't polled twice. **Download the Zabbix template** on Admin > API access
gives a Zabbix 6+ template with your server's address filled in.

**AI assistants (MCP)**: `/api/v1/mcp` is a read-only MCP server, so Claude Code, VS Code (GitHub Copilot), Cursor and
other MCP clients can answer questions like "which routers at this client are offline?" or "where is 10.20.0.15 plugged
in?". Give a key the `mcp` scope plus the areas the assistant may read; the AI assistants card shows the line to add it.
Nothing it can call changes anything, but what it reads goes to the assistant's AI provider.

## Admin

Admin (administrators only):
- **Branding** - product and company name, accent colour, logo (PNG/JPEG/WebP; without one the built-in TikManager
  logo is shown), sign-in message, support contact shown to clients.
- **Technicians** - roles (admin / tech / read-only), disable or enable, **Reset sign-in** (unlinks the Microsoft
  account and resets the authenticator app).
- **Integrations** - ConnectWise PSA and IT Glue (above).
- **Settings** - version & updates, staff sign-in, Microsoft sign-in, router settings, backup time and retention.
- **Keys & expiry** - every key, token and secret TikManager uses to reach another service, with when it was made and
  expires (read by itself where the service can say), and an alert 30 days ahead. For Microsoft app secrets it also shows
  where the app last signed in from and alerts if the secret is used from anywhere but TikManager.
- **Connections** - every system TikManager talks to and every way into it, with how (HTTPS, WireGuard, plain HTTP ...),
  its key and expiry, and what to fix. Built from the saved settings; nothing is contacted.

The **Audit log** (administrators) records every sign-in and every change, with who, when and from where.

**Appearance** (everyone): the palette button in the top bar chooses **light, dark or system** mode and a colour
theme - **Company colours** (the accent from Admin > Branding, the default), Navy, Slate, Ocean, Forest, Plum or Tiki.
It's saved to each person's account, so it follows them to any device.

## Keeping it secure

TikManager can change every router it manages, so treat the server like the keys to your clients' networks.
- Put it in a DMZ that can't reach your LAN; only 443/tcp and 51820/udp should reach it from the internet.
- Keep technician accounts on Microsoft sign-in with MFA in your tenant; give read-only to people who only need to look.
- The adoption command works for every router until you replace it: after adopting a batch of routers, an administrator
  should click **Replace command** on the Adopt routers dialog (routers already adopted keep working).
- Install updates when the badge appears; security fixes are called out in [CHANGELOG.md](CHANGELOG.md).
- Running a fork that your servers update from? Turn on two-factor authentication for your GitHub account and protect
  your `v*` tags - whoever can publish a release there can update your servers.
- Ubuntu installs its own security updates automatically (unattended-upgrades); check Caddy now and then with
  `sudo apt upgrade` - it comes from Caddy's own package repository.

**Check the server**: TikManager runs a read-only security check of its own server daily, after every upgrade and
when you click **Run check** on **Admin > Version & updates**, where the results are shown with a grade (A+ = nothing to fix or look at; any FAIL = C at best) (set up by the installer, or
by upgrading to 1.9.0). You can also run it in a terminal:

    sudo bash /opt/tikmanager/deploy/check.sh

It checks the firewall (only 80, 443, 51820 and SSH from your LAN), SSH (no root login; keys rather than passwords;
fail2ban), automatic security updates and pending reboots, IP forwarding off, that the server can't open connections
into your LAN, what listens on the network, the HTTPS certificate, permissions on the key and settings files, that the
service can't change its own code, the service's sandbox, and how old the newest database copy is. Each line is PASS,
WARN or FAIL with what to do; it never changes anything. Two things it can't do for you: keep a copy of
`/etc/tikmanager/master.key` (and the database) somewhere off the server, and block the server from your LAN on your
network firewall.

### Fixing server security findings

Each WARN or FAIL on **Admin > Version & updates** has a **How to fix** link with these steps. Run the commands on the
TikManager server (SSH, as a user with sudo), then click **Run check** again.

| Finding | Fix |
|---|---|
| ufw is off | `sudo ufw --force enable` (the installer's rules are still there) |
| ufw doesn't deny incoming | `sudo ufw default deny incoming && sudo ufw reload` |
| SSH open to the whole internet | From your LAN or the console: `sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp` (your LAN), then `sudo ufw status numbered` and `sudo ufw delete <number>` for the 22/tcp ALLOW Anywhere rule |
| Extra ufw rules | `sudo ufw status numbered`, then `sudo ufw delete <number>` for rules you don't need |
| Root may sign in over SSH | `echo 'PermitRootLogin no' \| sudo tee -a /etc/ssh/sshd_config.d/01-hardening.conf` then `sudo sshd -t && sudo systemctl reload ssh` |
| SSH accepts passwords | On your PC: `ssh-keygen -t ed25519` and copy the key to the server (`~/.ssh/authorized_keys`); check key sign-in works in a new window; then `echo 'PasswordAuthentication no' \| sudo tee -a /etc/ssh/sshd_config.d/01-hardening.conf` and `sudo sshd -t && sudo systemctl reload ssh` |
| fail2ban isn't running | `sudo systemctl enable --now fail2ban` |
| Automatic security updates are off | `sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades` (answer Yes) |
| Security updates waiting | `sudo apt update && sudo apt upgrade` |
| Reboot needed | `sudo reboot` out of hours (routers keep working; TikManager is offline for about a minute) - or turn on automatic restarts (next row) |
| Nobody restarts the server / Caddy only updates by hand | `sudo install -m 0644 /opt/tikmanager/deploy/apt-unattended.conf /etc/apt/apt.conf.d/52tikmanager-unattended` (done by the installer and every upgrade from 1.9.2): restarts at 03:00 only when an update needs it, and includes Caddy's repository |
| Caddy's repository set aside | It wasn't answering (Cloudsmith "402" when its quota runs out). When `curl -sI https://dl.cloudsmith.io/public/caddy/stable/deb/debian/dists/any-version/InRelease` shows 200 again: `sudo mv /etc/apt/sources.list.d/caddy-stable.list.disabled /etc/apt/sources.list.d/caddy-stable.list && sudo apt update && sudo apt upgrade` |
| IP forwarding is on | `sudo sysctl -w net.ipv4.ip_forward=0` and `echo 'net.ipv4.ip_forward=0' \| sudo tee /etc/sysctl.d/90-tikmanager.conf` |
| Server can reach your LAN | Block only connections the server *starts* - your SSH / web access and the routers' tunnels (WireGuard, 10.77.x.x) keep working. Best on your **network firewall**, with the server in its own subnet / VLAN; on a MikroTik in front of it: `/ip firewall filter add chain=forward src-address=<server> dst-address=<LAN> connection-state=new action=drop` above your forward accepts (plus a DNS accept if your DNS server is on the LAN). Extra layer on the server, in this order: `sudo ufw allow out proto udp from any port 51820 to <LAN>`, `sudo ufw allow out to <DNS server> port 53` (if it's on the LAN), `sudo ufw deny out to <LAN>` |
| Also listening | `sudo ss -tulpn` to see the program; `sudo systemctl disable --now <service>` if you don't need it |
| TM_HOST isn't 127.0.0.1 | Set `TM_HOST=127.0.0.1` in `/etc/tikmanager/tikmanager.env`, then `sudo systemctl restart tikmanager` |
| Caddy isn't running | `sudo systemctl restart caddy`; `sudo journalctl -u caddy -n 50 --no-pager` |
| Certificate expiring / unreadable | Check the DNS name points at the server and ports 80 + 443 reach it; `sudo journalctl -u caddy --since '2 days ago' \| grep -iE 'error\|certificate'` |
| Key / settings file permissions | `sudo chown root:tikmanager <file> && sudo chmod 640 <file>` (master.key, tikmanager.env); `/etc/wireguard/wg0.conf`: `sudo chown root:root` and `sudo chmod 600` |
| Service can write its own code | `sudo chown -R root:root /opt/tikmanager && sudo chmod -R go-w /opt/tikmanager` |
| Data folder not private | `sudo chown -R tikmanager:tikmanager /var/lib/tikmanager && sudo chmod o-rwx /var/lib/tikmanager` |
| tikmanager account can log in / is an admin | `sudo usermod -s /usr/sbin/nologin tikmanager`; `sudo gpasswd -d tikmanager sudo` |
| tikmanager isn't running | `sudo systemctl restart tikmanager`; `sudo journalctl -u tikmanager -n 50 --no-pager` |
| Service sandbox changed | `sudo rm -rf /etc/systemd/system/tikmanager.service.d`, `sudo cp /opt/tikmanager/deploy/tikmanager.service /etc/systemd/system/`, `sudo systemctl daemon-reload && sudo systemctl restart tikmanager` |
| No database copy / old copy | `sudo systemctl stop tikmanager && sudo tar czf /root/tikmanager-$(date +%F).tgz /var/lib/tikmanager /etc/tikmanager; sudo systemctl start tikmanager`, then download it to a safe place and delete it from the server - it contains the master key |

**Connectivity test**: Admin > Version & updates > **Run test** checks from the internet that HTTPS (443) and HTTP (80)
are reachable, SSH (22) and TikManager's own app port are not, and the DNS name points here - tried from 3 countries by
check-host.net - and confirms WireGuard (UDP 51820) by routers connecting from elsewhere. Each problem says how to fix
it. It also runs once after every upgrade.

**Website security grade**: Admin > Version & updates also shows the grade Mozilla's
[HTTP Observatory](https://developer.mozilla.org/en-US/observatory) gives TikManager's public address (security headers,
cookies, HTTPS redirects), checked weekly, after every upgrade and on **Scan now**. Only the host name is sent to
Mozilla. Set `TM_OBSERVATORY=0` in `/etc/tikmanager/tikmanager.env` to turn it off.

How it's built to be safe (tunnels, encryption, least privilege, the updater): [ARCHITECTURE.md](ARCHITECTURE.md).

## Off-site backup and restoring

**Admin > Settings > Off-site backup** copies TikManager to storage you own, daily: FTPS (recommended), FTP or WebDAV
(Nextcloud, ownCloud, Synology / QNAP, Box ...). **Full** backs up everything needed to rebuild the server - the
database (routers, clients, users, the routers' configuration backups, settings, scripts), the master key, the settings
file and branding; **Scripts only** backs up the script library. Backups are encrypted with your passphrase before they
leave the server (a full backup must be). **Keep the passphrase somewhere else too** - a backup can't be opened without
it. If the storage is on your LAN and you've blocked the server from the LAN, allow just that address:
`sudo ufw insert 1 allow out to <storage IP>`.

**Restoring from an off-site backup** (new or rebuilt server):
1. Install TikManager as usual (`get.sh`) with the **same public name**, so routers find it again.
2. Copy the newest `.tmbak` file to the server and open it: `python3 /opt/tikmanager/tools/tmbak.py <file>.tmbak restore`
   (asks for the passphrase).
3. Put it in place and restart:

       sudo systemctl stop tikmanager
       sudo install -o tikmanager -g tikmanager -m 600 restore/tikmanager.db /var/lib/tikmanager/tikmanager.db
       sudo install -o root -g tikmanager -m 640 restore/master.key /etc/tikmanager/master.key
       sudo cp -r restore/branding /var/lib/tikmanager/ && sudo chown -R tikmanager:tikmanager /var/lib/tikmanager/branding
       sudo systemctl start tikmanager

4. Compare `restore/tikmanager.env` with `/etc/tikmanager/tikmanager.env` and copy over anything you'd changed, then
   `sudo systemctl restart tikmanager`. Keep the new server's own WireGuard key (`WG_SERVER_PUBKEY`), or restore the old
   `/etc/wireguard/wg0.conf` too if you have it - otherwise re-run the adoption command on each router so it learns the
   new key.
5. Delete the `restore` folder - it contains the master key.

## Where things live on the server

| What | Where |
|---|---|
| Code | `/opt/tikmanager` (root-owned, read-only to the service) |
| Database | `/var/lib/tikmanager/tikmanager.db` |
| Settings / master key | `/etc/tikmanager/` (root:tikmanager, 0640) - back up `master.key`: without it stored configurations can't be decrypted |
| WireGuard | `/etc/wireguard/wg0.conf` (controller key); router peers come from the database |
| Logs | `journalctl -u tikmanager`, `/var/log/caddy/tikmanager.log` |
| Updater | `tikmanager-update.path` / `.service` (root), log `journalctl -u tikmanager-update`, progress `/var/lib/tikmanager-update/status.json` |
| Before the last upgrade | code `/opt/tikmanager.prev`, database `/var/backups/tikmanager/backup-before-<version>.db` (last 3, root only) |

The service runs as user `tikmanager` with only `CAP_NET_ADMIN` and a read-only filesystem except its data folder.

## If a router registers but never comes online

The router reaches TikManager over HTTPS to register, but monitoring needs its WireGuard tunnel (UDP 51820) to reach
the server.
1. On the server: `sudo wg show` - no "latest handshake" under the router's peer means its packets aren't arriving.
2. `sudo timeout 40 tcpdump -lni <nic> udp port 51820` on the server shows whether anything arrives at all.
3. On the edge router, the port forward must be **UDP** 51820 -> the server (a TCP-only rule passes HTTPS but not
   WireGuard):
   `/ip firewall nat add chain=dstnat dst-address=<public IP> protocol=udp dst-port=51820 action=dst-nat to-addresses=<server IP> comment="TikManager WireGuard"`
4. After adding or changing that rule, clear the router's old connection-tracking entry - otherwise packets keep
   following it and skip the new rule: `/ip firewall connection remove [find protocol=udp dst-address~"<public IP>:51820"]`
5. A router whose handshake failed stops retrying after ~90 s; `/ping 10.77.0.1 count=5` on the router makes it try again.

If the adoption command stops right after creating the `tikmanager` interface, the router's terminal (or
`/log print`) shows why; run the command again once that's fixed - it picks up where it left off.

`failure: not allowed by device-mode` when you paste the command means RouterOS 7.13+ is blocking `/tool fetch`;
enable device-mode `fetch` first (see **Adding routers** above), then run the command again.

## Try it locally (dev mode, simulated routers)

    set TM_DEV=1
    set TM_PORT=8801
    set TM_PUBLIC_URL=http://localhost:8801
    python server.py

Open http://localhost:8801 and use **Dev sign-in** (only offered when you open it on the same machine, never through a
proxy). Dev mode simulates routers, so every page works without hardware. Data goes to `./data/` (delete it to start
over).
