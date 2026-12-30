# Changelog

Versions follow [semantic versioning](https://semver.org): **patch** (1.0.x) = fixes, **minor** (1.x.0) = new features,
safe to upgrade with the button; **major** (x.0.0) = changes that need manual steps (described here).

## 4.43.0-beta.1 - 2026-12-30

- **EnGenius Cloud** (Admin > Integrations > UniFi, UISP & EnGenius): add a connection with an EnGenius Cloud API key - your
  own account's, or a client's. Its networks show up with your UniFi and UISP sites, matched to clients by public IP, then
  by the network's or organization's name (or chosen by hand). Each lists its access points, switches, gateways, PDUs and
  cameras with status, address, firmware and Wi-Fi clients. TikManager only reads; it changes nothing in EnGenius.
- EnGenius devices are recognised on routers' network maps and added to IPAM, and a site with offline devices raises the
  same alert as a UniFi site.
- **EnGenius licenses**: devices whose license has expired or is about to are marked, with a new alert (one per site). Turn
  it off under Alerts > Settings if you let licenses lapse on purpose.
- This is built from EnGenius's published API reference and tested with sample data, not yet with a real account: if a
  connection fails or something looks wrong, please report what it says.
- Changing a saved connection to another type now asks for its key again, so a key is never sent to a different service.

## 4.42.0 - 2026-12-23

Everything from the 4.35 - 4.42 betas, in one stable release. Nothing to do after upgrading; read the two security notes
at the end first. The details of each are in the beta sections below.

- **Guest Wi-Fi** (Router Wizard > Guest network): guest networks on a client's MikroTiks, UniFi access points or UniFi
  gateways alone - isolated, with speed limits, a click-through splash page (built-in and community designs), the
  **Front desk** page for consoles and TVs, a printable QR-code sign, scheduled password changes and usage figures
  (a My dashboard widget and a report).
- **Reports**: client summary, inventory, availability, alerts, backups, updates & security, IP usage and guest Wi-Fi as
  PDF, Excel or CSV, and **scheduled report emails**.
- **Log forwarding** to a client's SIEM / MDR (Arctic Wolf, Huntress, CrowdStrike, Fluency, Omniviz, any syslog), CEF
  over TLS included, and a logging overview on each router's Logs tab.
- **Scanner access**: read-only, address-locked REST access for vulnerability scanners such as ConnectSecure.
- **Restore a backup section by section**, undoing itself unless you keep it.
- **IPAM**: at the top of the sidebar; custom fields, per-address history, IPAM alerts, scheduled sync, scanning a subnet
  from its router, the switch port of every address, address requests, and maps of your locations from the globe down
  to street level.
- **Collectors** read Microsoft DHCP and Active Directory, and update themselves.
- **Passkeys** for sign-in; **Prometheus metrics**, a **Zabbix template** and a read-only **MCP server** for AI
  assistants.
- **Keys & expiry** and **Connections** (Admin): every key with its expiry, and every system TikManager talks to with
  what to fix. API keys can expire and be limited to addresses.
- **Discovered** hides other people's routers on the ISP side and can ignore any device; **Router health** flags
  routers that announce themselves on their internet link, with a one-click fix.
- **Signed releases**: from this version on, a server installs only releases signed with the maintainer's key.
- Fixes: adopting behind a DNS filter, approving routers (and the other saves broken in 4.42.0-beta.16-21), outages
  recorded properly, maps no longer catching the scroll wheel, Check for updates hitting GitHub's limit.

**Security notes.** Sign-in through an OIDC provider (Pocket ID, Authentik, Keycloak ...) now needs the provider to say
the email address is verified - before upgrading, mark the addresses of people who haven't signed in to TikManager yet
as verified there (4.41.0-beta.3). If you change where an integration connects, you're asked to type its secret again
(4.41.0-beta.2).

## 4.42.0-beta.27 - 2026-12-23

- **"Announces itself on the internet link" finds more routers, and is easier to find.** The finding is on
  **Monitoring > Router health** (the Discovered page pointed somewhere else). Besides routers whose neighbor discovery
  is set to every interface, it now also flags any router that has actually seen other routers on its internet link -
  for example one whose LAN interface list also holds the internet link - and says how many it sees there.

## 4.42.0-beta.26 - 2026-12-23

- Housekeeping only - nothing changes on your server: the release keys file keeps Unix line endings on Windows copies of
  the code (so copying code to a server from Windows can't break the signature check), and the made-up data for
  simulated routers in dev mode uses a neutral user name.

## 4.42.0-beta.25 - 2026-12-23

- **Discovered: other people's routers are hidden, and you can ignore any device.** Routers seen only on one of your
  routers' internet links (or announcing a public address) are someone else's routers on the ISP's network - never
  something to adopt - so the Discovered page now hides them; **Show the ... seen on internet links** brings them back,
  marked *internet side*. Every device also has **Ignore** (and **Unignore** under *Show the ... ignored*); who ignored
  it is shown and audit-logged.
- **New security finding: "Announces itself on the internet link".** A router whose neighbor discovery (MNDP / LLDP /
  CDP) runs on every interface tells everyone on the ISP's network its identity, model, RouterOS version, MAC and
  address - which is how those other routers showed up on your Discovered page. Performance & Security flags it with a
  one-click fix, **Announce the router only on its LAN** (the network map and Discovered keep working); the compliance
  check for unneeded services counts it too. A router without an interface list called LAN is left as it is.

## 4.42.0-beta.24 - 2026-12-23

- **Signed releases.** From this version on, every TikManager release is signed on the maintainer's own computer, and a
  server installs an upgrade only if its signature matches the release keys it already has (`deploy/release-signers`).
  So even someone who got into the GitHub account couldn't push code to your server. Nothing to do on your side.
  - A new release can take a little while to be signed after it's published. Until then, Version & updates says
    **waiting for its signature** instead of offering Upgrade now.
  - The installer (`get.sh`) checks the signature too, for releases from 4.42.0 on.
  - Upgrading by hand to a version from before signing needs `TM_ALLOW_UNSIGNED=1` in front of `self-update.sh`.
  - This version itself is installed the old way (your current updater doesn't check signatures yet); every upgrade
    after it is checked.

## 4.42.0-beta.23 - 2026-12-23

- **Guest networks for clients with only UniFi gear.** In Router Wizard > Guest network, **What runs the guest network** can
  now be **UniFi gateways** instead of MikroTik routers. On each UniFi site you tick, TikManager makes the guest network on
  the site's UniFi gateway - its own VLAN and subnet, addresses handed out by the gateway, public DNS if you pick it,
  isolated from the site's other networks and in the Hotspot firewall zone where the site has one - and puts the guest SSID
  (with client isolation) on the site's access points. Removing it takes off exactly what TikManager made.
  - Printable signs, scheduled password changes and **New password now** work the same. Guests on now and the busiest hour
    show on the network's page, the Guest Wi-Fi widget and the report; UniFi doesn't report how much data guests use.
  - Splash pages, speed limits and the Front desk need a MikroTik, so they aren't offered for these.
  - TikManager won't take over a network it didn't make: a site that already has a network on the chosen VLAN says so.
    It needs UniFi Network 10 or newer and a UniFi gateway at the site.

## 4.42.0-beta.22 - 2026-12-23

- **Fixed: "Something went wrong on the server" when approving a router** (since 4.42.0-beta.16). The same mistake also
  broke adding a client, importing a ConnectWise company as a new client, replacing the adoption command, saving scripts,
  router groups and scheduled tasks, importing a community script, scheduling RouterOS upgrades, and adding a passkey.
  Routers left under Waiting for approval can be approved after upgrading; there's no need to run the command on them again.
- **Approving a router now says what went wrong** if it can't be added to TikManager's WireGuard, and leaves the router
  waiting so you can try again.
- **Fixed: routers reached directly (without the WireGuard tunnel) couldn't be approved** - TikManager said they hadn't
  registered yet.
- **Fixed: a new router could be given a tunnel address an Ubuntu gateway already uses.** A router already waiting with
  such an address isn't approved; TikManager says to reject it and run the adoption command on it again.

## 4.42.0-beta.21 - 2026-12-23

- **Guest Wi-Fi usage.** Every 5 minutes TikManager reads from each router how many guests are on a guest network and how
  much they downloaded and uploaded, and keeps hourly figures for 400 days (a router restart doesn't upset the totals).
  - **My dashboard** has a new **Guest Wi-Fi** widget: for each guest network, guests on now, the busiest hour, a bar
    chart of the last 24 hours, and data down / up over 24 hours and 7 days. Client users see their own networks only.
  - The guest network's page has a **Usage** card, and its Routers list shows **Guests now** on each router.
  - **Reports > Guest Wi-Fi usage** (PDF, Excel or CSV, and in scheduled report e-mails): totals, each guest network
    (most guests at once, average guests, data) and each day - handy for showing a client what their guest Wi-Fi is used for.
- **Maps no longer catch the scroll wheel.** Scrolling over a map or globe (Locations, Site map, Traceroute, DNS Checker)
  now scrolls the page, as you'd expect. Zoom with **Ctrl + scroll** (**⌘ + scroll** on a Mac), a trackpad pinch or the
  + / − buttons; a plain scroll over a map shows a short reminder.

## 4.42.0-beta.20 - 2026-12-22

- **Scheduled guest Wi-Fi password changes.** A guest Wi-Fi with a password can change it by itself every week or every
  month, on the day and hour you pick (this server's time). TikManager makes an easy-to-type password (like
  `maple-river-comet-42`), puts it on the routers and UniFi sites, and e-mails it with a ready-to-print sign attached to
  the people you list - usually the front desk - so the signs can be swapped the same day.
  - The guest network's page shows when the next change is and how the last e-mail went, and has **New password now**
    (for when a password has spread too far). The Front desk page shows the next change too.
  - Guests who are connected need to join again with the new password. The audit log records each change, never the
    password. The e-mail carries the password in plain text, so send it only to the people who swap the signs.

## 4.42.0-beta.19 - 2026-12-22

- **Printable guest Wi-Fi sign.** A guest network's page and the Front desk page have **Print a sign**: a page with the
  Wi-Fi name, the password and a QR code - guests point their phone's camera at it and join, no typing. Pick one big sign
  (wall, door, reception) or four cards to cut out (rooms, tables, desk stands), and whether to print the password as
  well (for laptops and devices without a camera). The sign uses the splash page's colour and logo.
  - It's the one place TikManager shows a guest Wi-Fi password, so only Front desk staff and technicians allowed to
    change router configuration can open it, and each time it's opened goes in the audit log.
  - When you change the password, print new signs.

## 4.42.0-beta.18 - 2026-12-22

- **Splash page library.** In the guest network's splash page designer, **Choose a design** opens ready-made designs
  with a live preview: built-in ones (plain, hotel, café, waiting room, office visitors, school / event, dark) and the
  community's, from the same GitHub library as community scripts (Admin > Integrations > GitHub, folder `splash/`).
  Using one replaces the text and colours and keeps your logo.
  - **Share this design** proposes yours to the community library as a pull request, so the library's owner reviews it
    first. Only text and colours are shared - never the logo. Client names, e-mail addresses, phone numbers and public
    IP addresses in the text are pointed out first and must be changed or confirmed. Sharing needs the GitHub token on
    Admin > Integrations.
  - A community design can only fill in the designer's fields, which are checked and escaped like your own, so it
    can't add anything else to a guest's page.

## 4.42.0-beta.17 - 2026-12-22

- **Guest networks on UniFi access points.** A guest network with a VLAN can now also be broadcast from the client's
  UniFi sites: tick them under the guest VLAN (Router Wizard > Guest network). TikManager adds the guest SSID - with the
  same password, and client isolation on - to each site, tagged with the guest VLAN, so UniFi guests get the MikroTik's
  guest network: its subnet, firewall, speed limits, splash page and Front desk.
  - It uses the site's existing network for that VLAN if there is one, otherwise makes a VLAN-only one. Removing the
    guest network (or unticking a site) takes off the SSID, and the VLAN network only if TikManager made it.
  - A site that already has a Wi-Fi with that name is left alone and says so. A site that can't be changed shows
    UniFi's answer, and is tried again every few minutes.
  - Needs UniFi Network 10 or newer on the console. A console your UniFi account doesn't own needs a local API key
    (Admin > Integrations > UniFi & UISP). The switches between the access points and the MikroTik must carry the VLAN.

## 4.42.0-beta.16 - 2026-12-22

- **Guest networks (Router Wizard > Guest network).** Set up guest Wi-Fi on a client's MikroTiks (all of them, new ones
  too, or the ones you pick), the same way on each:
  - a guest SSID on the router's own radios (open or with a password), and/or a guest VLAN for other access points
    (UniFi, Aruba...) whose guest SSID tags it. If the bridge filters VLANs, the VLAN is added to its VLAN table;
  - its own subnet and DHCP, with public DNS servers (or the router's);
  - guests reach only the internet: not the client's network, not the router, and nothing can connect to them;
  - speed limits per guest and for all guests together;
  - optionally a **click-through splash page** you design in TikManager - heading, text, terms of use with an "I agree"
    box, button, colours and a logo - with a live preview. Guests are online for 1 hour to 7 days, then click again.
  - A router where the guest subnet overlaps one it already uses, or with no radios of its own, says so and is left
    alone. **Remove** takes away exactly what was added. The Wi-Fi password is stored encrypted and never shown.
- **Front desk (Network > Front desk).** Game consoles, smart TVs and streaming sticks can't click a splash page. The
  Front desk page lists the devices on the guest network now, with a hint of what each is (Xbox, PlayStation, Roku, TV
  ...). Staff click **Let through**, say what it is (e.g. "Room 12 Xbox") and for how long (4 hours to a week, or until
  removed); a device that isn't connected yet can be added by its MAC address. Passes end by themselves.
  - Client users get it with the new client permission **Front desk** - there's a built-in **Front desk** client role
    for staff who should only see their routers and let devices on. Client admins have it too; technicians need the
    configuration permission.
- Admin > Connections lists the splash page address routers download their pages from.

## 4.42.0-beta.15 - 2026-12-22

- **Scanner access (Router Wizard > Scanner access).** Vulnerability scanners such as ConnectSecure read MikroTik
  routers over their REST API. Set a client up once and TikManager prepares all of its routers (or the ones you pick;
  routers adopted later are added by themselves) the same way:
  - a read-only user group and user - it can't change anything and can't see passwords or keys - that may sign in
    only from the scanner's address(es);
  - the router's HTTPS service reachable from those addresses. If it was off, it's turned on for the scanner only
    (with a certificate the router makes); if it was open to everyone, it's limited to private addresses. It's
    never opened to the world;
  - a firewall rule at the top of the input chain letting the scanner in.
  - One user name and password for the whole client, to enter in the scanner (in ConnectSecure, as the credentials
    for the firewall / network device scan). The password is shown once and never stored; **New password** makes a
    new one on every router. A router where someone already made a user with that name is left alone and says so.
  - **Remove** takes away exactly what was added. Admin > Connections lists each client's scanner access.

## 4.42.0-beta.14 - 2026-12-22

- **Encrypted log forwarding (Router Wizard > Log forwarding).** New format **CEF over TLS**: routers send their logs
  to the collector encrypted, so they can also cross networks you don't control. The port switches to 6514 (the usual
  TLS syslog port) when you pick it.
  - **Check the collector's certificate** is on by default: each router then only sends to a collector whose
    certificate is signed by a CA imported on the router (System > Certificates > Import) and names the collector's IP
    address. If the check fails the router sends nothing and keeps trying. Turn it off only for a collector with a
    self-made certificate on the client's own network - Admin > Connections flags a TLS destination without the check.
  - Needs a RouterOS version that can send logs over TLS; an older router reports "this RouterOS can't send logs
    encrypted (TLS)" on the destination's page - upgrade it, or pick CEF over TCP.
  - Huntress doesn't accept TLS syslog, so TLS can't be picked for it. Arctic Wolf's sensor and Fluency's collector
    accept it.

## 4.42.0-beta.13 - 2026-12-22

- **Log forwarding: better guidance per service.** The hints under "Where the logs go" now follow each vendor's own
  syslog setup guide, with a link to it: Arctic Wolf (the sensor, port 514, UDP or TCP), Huntress Managed SIEM (turn
  on the syslog collector, match its protocol, keep the port to itself, no TLS) and Fluency (the local Fluency
  Collector on UDP / TCP 514, not the cloud endpoint). Omniviz doesn't publish its settings, so the hint says to ask
  them. The defaults (port 514, syslog over UDP) suit all of them.
- Fix: editing a log destination always showed "Syslog over UDP" as its format, so saving a CEF destination
  without noticing switched it back to plain syslog. The saved format is now shown.

## 4.42.0-beta.12 - 2026-12-22

- Fix (dev mode only - real routers aren't affected): after a simulated RouterBOARD firmware upgrade and reboot, that
  simulated router's Firewall, NAT and address-list pages stopped working, because the firmware version was stored
  where the simulated firewall lives.

## 4.42.0-beta.11 - 2026-12-22

- **Ask an AI assistant about your fleet (Admin > API access > AI assistants).** TikManager is now a read-only
  [MCP](https://modelcontextprotocol.io) server at `/api/v1/mcp`, so Claude Code, VS Code (GitHub Copilot), Cursor and
  other MCP clients can answer questions like "which routers at this client are offline?", "where is 10.20.0.15
  plugged in?" or "which routers haven't been backed up this week?".
  - Tools: fleet summary, clients, routers (filter by client, status, name), one router in detail (open alerts, last
    backup, recent events), router events, alerts (open or recently resolved), backup status, RouterOS versions, IPAM
    address search (IP, MAC or hostname - with the switch port it was last seen on) and IPAM subnets.
  - Everything is read-only: the tools only read what TikManager already has - nothing calls a router or changes a
    setting.
  - It uses the existing API keys: give a key the new **mcp** scope plus the areas the assistant may read (health,
    clients, devices, alerts, ipam). Tools for areas the key doesn't have aren't offered. Expiry, allowed addresses and
    new-address alerts work as for any API key. The card shows the line to add it to Claude Code and the VS Code /
    Cursor settings.
  - What the assistant reads goes to its AI provider - keep the key's scopes to what's needed (Admin > Connections
    notes it on keys with the mcp scope). Router names, hostnames and alert texts come from client networks, so the
    server tells the assistant to treat them as data, not instructions.

## 4.42.0-beta.10 - 2026-12-22

- **Collectors read Microsoft DHCP and Active Directory (Admin > Collectors > Edit).** Two new switches per collector:
  - **Microsoft DHCP** - every scope with its range, gateway, lease time, how full it is, reservations, leases and
    failover. Scopes go into IPAM as subnets with their pool use (a subnet whose DHCP a MikroTik serves keeps the
    router's figures); reservations become reserved addresses and active leases DHCP addresses, with name and MAC.
    Manual entries and addresses learned from routers or UniFi are never changed. List the DHCP servers to read, or
    leave it blank to read the box itself (if it's a DHCP server) or every DHCP server authorised in AD. Needs the
    DhcpServer PowerShell module: install the collector on the DHCP server, or add the RSAT DHCP tools to the box and
    its computer account to the **DHCP Users** group.
  - **Active Directory** - the domain and its functional level, domain controllers (Windows version, site, roles),
    sites and their subnets, and every computer account (Windows version, last sign-in, OU, disabled). Read with
    the box's own computer account and built-in Windows parts - nothing to install; the box must be joined to the
    domain. User accounts are not read. AD sites' subnets are added to IPAM, named after their site.
  - **View** on the collector shows the last read, with what to look at: computers on Windows that's out of support
    (Windows 7 / 8, Server 2012 and older) or ending (Windows 10, Server 2016), enabled computer accounts not signed
    in for 90 days, a single domain controller, an old functional level, sites without subnets, scopes 80% / 95%
    full, failover that isn't Normal, and no failover. Computers are matched to their IPAM address by name.
- **Collector agent 1.3.0 updates itself.** From 1.3.0, a collector fetches a newer agent from TikManager by itself
  (the new file has to load cleanly before it replaces the old one). Collectors on 1.2.x or older need the install
  command run once more (Admin > Collectors shows which); they keep working as before until then.
- Collector reports can now be up to 16 MB (big domains and lease tables); other requests keep their limit.

## 4.42.0-beta.9 - 2026-12-22

- **Scheduled report emails (Reports > Scheduled emails).** Email any report to a client - or to yourselves - every
  month (on a day from the 1st to the 28th) or every week, at the hour you pick (this server's time). Attach the PDF,
  the Excel file or both, add a short message, and send it to up to 20 addresses. Each schedule shows when it last
  went out, whether that worked (and why not), and when it goes next; **Send now** sends it straight away.
  - Uses your email setup (Admin > Integrations > Email - SMTP or Microsoft 365). Attachments can be up to 10 MB
    with SMTP and about 3 MB with Microsoft 365; a file that's bigger is left out and the email says so.
  - If the server was off when a report was due, it goes out once when it's back.
  - Adding or changing schedules needs the **Clients** permission (the Changes report: administrators). Every change
    and every Send now is in the audit log.
- Email can now carry attachments (used by scheduled reports).

## 4.42.0-beta.8 - 2026-12-22

- **Reports (new page in the sidebar): PDF, Excel and CSV.** Pick a report, a period (last month, this month, the last
  7 / 30 / 90 days or your own dates) and the customer at the top (or all customers), then preview it or download it.
  - **Client summary** - the month at a glance to send a client: availability, outages, alerts, backups, routers that
    need a security update or are behind on RouterOS, routers without a recent backup.
  - **Router inventory**, **Availability** (uptime %, outages, time down, latency and loss per router),
    **Alerts**, **Backups**, **Updates & security** (CVEs, firmware, discontinued models and suggested replacements),
    **IP address usage** and **Changes** (the audit log - administrators only).
  - PDFs carry your company name and accent colour (Admin > Branding), on Letter or A4 paper, with page numbers.
    Excel files have a Summary sheet and one sheet per table, with filters and coloured good / warning / bad cells.
  - Client users can run the reports for their own organization (IP address usage only where IPAM is on for them).
  - Everything is made on your server; nothing is sent anywhere.
- **Fixed: a router coming back online wasn't always recorded** (since 1.46.1), so a router's uptime bar could show it
  as down after an outage it had recovered from. New outages are recorded properly; for earlier ones, the reports take
  the time TikManager next measured the router as the time it came back.

## 4.42.0-beta.7 - 2026-12-22

- **IP address requests (IPAM > Requests).** People who can't change IPAM themselves - your clients' users (where
  IPAM is on for them) and technicians without the IPAM permission - can ask for an address: pick the subnet, say what
  it's for, and optionally the address, device name and MAC. Each subnet has a "Request an address" button for them.
  A technician with the IPAM permission approves it (the address is reserved in IPAM with the requester as its owner,
  and they can give a different address or add a note) or turns it down with a reason. An address asked for in an open
  request isn't offered to anyone else. Nothing is changed on a router.
- The requester is emailed the answer, and the addresses in "Email new requests to" (on the Requests tab) hear about
  each new request - both once email is set up on Admin > Integrations. The Requests tab shows how many are waiting.

## 4.42.0-beta.6 - 2026-12-22

Security follow-ups from the Connections review. Nothing to do after upgrading.

- **Routers reached directly now move to HTTPS by themselves.** A router TikManager reaches directly (not through
  its WireGuard tunnel) and still on plain HTTP is moved to HTTPS within a few minutes - the same switch as the button
  on the router's Settings: HTTPS is set up and proved before it's used, and put back if it doesn't answer. A router
  that can't be moved stays on HTTP, gets an event saying why, and is tried again the next day.
- **Warnings where a password could travel unprotected** on Off-site backup and Log archiving: when the storage's
  certificate check is unticked, and when plain FTP is chosen.
- **Gateways and collectors only talk to TikManager over HTTPS.** Their installers refuse a server address that
  isn't `https://` (except this machine itself), and the agents refuse to send their key to a plain HTTP address or
  follow a redirect to one. Gateways update to agent 1.1.1 by themselves; collectors get agent 1.2.1 when you
  run their install command again (existing collectors keep working as they are).

## 4.42.0-beta.5 - 2026-12-22

- **Connections** (Admin, new tab): every system TikManager talks to and every way into it, in one list - the
  services it signs in to (ConnectWise, IT Glue, GitHub, Cloudflare, IPinfo, email, Microsoft / OIDC sign-in, UniFi /
  UISP), where alerts go (Teams, webhooks), backup and log archive storage, routers, gateways and log destinations,
  the public data it downloads, and API keys and collectors that reach it. Each shows where it goes, how (HTTPS,
  WireGuard, plain HTTP ...), its key and expiry, and what to fix:
  - **Fix this** - a key or password could be read or stolen on the way: plain HTTP, FTP or unencrypted SMTP, a
    certificate that isn't checked, routers reached directly over plain HTTP, or an expired key.
  - **Worth a look** - a key in an address, a key that never expires or whose expiry isn't recorded, an API key usable
    from any address or never used, router logs sent unencrypted across the internet, a collector that's gone quiet.
  Built from the saved settings only - nothing is contacted, and keys are never shown.

## 4.42.0-beta.4 - 2026-12-22

- **Logging on each router** (a router's Logs tab, new section at the top), read from the router when you open it:
  - **Where its logs go** - kept on the router, TikManager, each security service, and any other log server someone
    set up by hand (marked "set up outside TikManager") - with which topics go to each and the log identifier.
  - **Lines kept on the router** - change how many lines the router's own log keeps (it loses them on a reboot;
    TikManager keeps 14 days of what it's sent).
  - **Security services (SIEM / MDR)** - the client's log destinations, whether this router sends to each, and
    **Send from this router too** / **Stop sending from this router**; **Send this router's logs to a security
    service…** opens the Log forwarding wizard with the client and router already picked.
  - **Firewall logging** - how many firewall rules (filter, NAT, raw, mangle) have Log turned on, since firewall lines
    only exist for those, with a link to the Firewall tab.

## 4.42.0-beta.3 - 2026-12-22

- **Log forwarding** (Router Wizard, new): send router logs to a client's security service - Arctic Wolf, Huntress,
  CrowdStrike (Falcon LogScale / Next-Gen SIEM), Fluency, Omniviz, or any syslog collector or SIEM.
  - Pick the collector's address and port, the format (syslog over UDP on any RouterOS 7; CEF over UDP or TCP on
    RouterOS 7.18 or later), and what to send: errors and warnings, sign-ins and changes, firewall, VPNs, DHCP,
    links up / down, wireless, or everything.
  - Send to several routers at once, or to **all of a client's routers** - routers adopted later are added by
    themselves, and routers that were offline get it when they're back.
  - A **log identifier** goes in front of every line (default `TM-{client}-{router}`, e.g.
    `TM-Acme-Dental-Main-Office`), so the SIEM can tell which client and router each line came from.
  - **Send a test message** has each router write a warning that should show up in the service.
  - Each router gets one logging action (`tmlog<number>`) and its rules - nothing else; TikManager's own logging is
    untouched, and turning a destination off removes exactly what it added.
  - Logs are sent unencrypted, so send them to a collector on the client's own network or over a VPN.

## 4.42.0-beta.2 - 2026-12-22

- **Microsoft app secrets: where they're used from.** For the Microsoft apps TikManager signs in with (Microsoft sign-in,
  and email through Microsoft 365), TikManager now reads Microsoft's sign-in log every hour and shows on Admin > Keys &
  expiry the address each app last signed in from. If the app's secret is used - or tried - from any address other than
  TikManager's own, you get a new alert, **A Microsoft app secret was used from an address that isn't TikManager's**:
  the secret has probably been copied, so replace it. This needs the Microsoft Graph application permission
  **AuditLog.Read.All** (with admin consent) on the app and an Entra ID P1 or P2 licence; without them the page says so
  and nothing else changes. If something else of yours also uses the same app, give TikManager its own app.
- Other services TikManager uses (ConnectWise, IT Glue, GitHub, UniFi ...) don't say through their APIs where a key was
  used from, so this check is Microsoft-only.

## 4.42.0-beta.1 - 2026-12-22

Keep track of API keys - the ones other systems use to reach TikManager, and the ones TikManager uses to reach other
services. There's nothing you need to do after upgrading.

- **Keys & expiry** (Admin, new tab): every key, token and secret TikManager uses to reach another service -
  ConnectWise, IT Glue, Teams, GitHub, IPinfo, Cloudflare, email, off-site backup and log archive storage, UniFi / UISP,
  and the Microsoft or OIDC sign-in secret - with when it was made and when it expires. Where the service can say, the
  dates are read once a day by themselves: GitHub tokens, Cloudflare tokens, Azure SAS tokens, and Microsoft app
  secrets (if the app has the Microsoft Graph permission Application.Read.All - otherwise enter the date). For the rest,
  enter the dates when you make the key (**Set dates**). A new alert, **A key or secret expires soon**, warns you 30 days
  ahead (change it in the alert settings). Replacing a key clears its dates; the keys themselves are never shown.
- **TikManager's API keys** (Admin > API access) now:
  - **expire** - new keys last a year by default (30 days to 2 years, or never); renew one with Edit > Expires and it
    keeps the same token. Existing keys don't expire until you set it.
  - can be **limited to the addresses** that use them (your Prometheus or RMM server). From anywhere else the key is
    refused, even if it's been copied.
  - raise an alert (**API key used from a new address, refused, or about to expire**) when a key without an address
    limit is used from an address it hasn't been used from before, when a key is refused, and a week before one expires.
- **TikManager's own router login is watched.** The router user TikManager signs in with only accepts TikManager's
  address. If a router's log shows that user signing in from anywhere else (an API call, Winbox ...), it's recorded on
  the Security page and raises a Security alert - someone has its password and has changed it on the router.

## 4.41.0-beta.4 - 2026-12-22

The last of the smaller security fixes from the review. There's nothing you need to do after upgrading.

- **Authenticator secrets are encrypted.** The secret behind each person's authenticator code is now stored sealed
  with TikManager's vault, like every other secret, so a copy of the database alone doesn't give away anyone's second
  factor. Existing ones are sealed automatically about 15 minutes after the upgrade; nobody has to set up MFA again.
- **The Technicians permission no longer makes someone an administrator.** A technician who manages technicians (but
  isn't an Administrator) can only hand out, change, delete or make default a role whose permissions they all hold
  themselves, and can't change the role of someone with more permissions than they have. Changing a technician's role
  also needs the Technicians permission now.
- **ConnectWise:** the site has to be on the internet - a name that leads to this server or a private network address
  is refused.
- **Server helpers:** the root helpers behind Unblock, the WireGuard port move and Upgrade now read the web app's
  request as the TikManager service user, so they can't be tricked into reading another file.

## 4.41.0-beta.3 - 2026-12-22

A security fix for sign-in through an OIDC provider (Pocket ID, Authentik, Keycloak, Okta and the like). Microsoft
sign-in isn't affected.

- **TikManager only trusts an email address the provider has verified.** An OIDC sign-in that isn't linked to a
  TikManager account yet is matched to one by its email address, and a staff-domain address can create a technician
  account. Until now, an unverified address - or a user name that looked like one - was enough. On a provider where
  people can register themselves, someone could have signed up as your administrator's address and signed in as them.
  Now the provider has to send the **email** claim with **email_verified** true.
- **People who already sign in through your provider aren't affected** - once linked, an account is recognised by its
  permanent id at the provider, not its address.
- **Before upgrading,** if your provider doesn't verify addresses by default, mark the addresses of anyone who hasn't
  signed in to TikManager yet as verified there (in Pocket ID: edit the user and tick *Email verified*). They're told
  what to ask for if theirs isn't.

## 4.41.0-beta.2 - 2026-12-22

A security fix. There's nothing you need to do after upgrading.

- **Saved passwords and keys only go where they were saved for.** Integration settings never show a saved secret, but
  until now someone who could edit them could point an integration at a server of their own, leave the secret blank,
  and TikManager would send the saved one there. Now, if you change where an integration connects, you're asked to
  type its secret again:
  - **Email (SMTP or Microsoft 365):** the server, port, tenant or app id.
  - **ConnectWise:** the site. **IT Glue:** the region.
  - **Off-site backup and log archive:** the server, address, S3 endpoint/region/bucket or Azure account.
  - **UISP:** the address.
  - **Webhooks:** the host. Their saved header values and signing secret have to be typed again (a new path on the
    same host is fine).
  Switching an off-site backup or archive to a different kind of storage simply drops the old service's secrets.

## 4.41.0-beta.1 - 2026-12-22

A street-level map of your locations. There's nothing you need to do after upgrading.

- **Locations map on the IPAM dashboard.** The IPAM dashboard now opens with a map of every location that has a place
  (red pins where a router is offline). It zooms from the whole globe all the way down to the street, with street names
  and building outlines, so you can see exactly where a site is. Pick a pin, then **Street view** to fly down to it, or
  **Go inside** to walk through its buildings in 3D. The Locations globe on My dashboard zooms to the street too.
- **Where the street maps come from.** They're OpenStreetMap's maps, fetched by your TikManager server and kept on disk
  for 30 days - your browser only ever loads from TikManager. Only the map squares' numbers are sent to OpenStreetMap
  (they do show which area is being looked at), never a client's name. Turn them off, or (administrators) point the map
  at another tile service, in **IPAM > Settings > Street maps**.
- The What's new slide for the Locations globe now says how to add it if you've arranged My dashboard before:
  **Edit layout > + Add widget > Locations globe**. (A dashboard you've arranged yourself never gets new widgets added
  for you.)

**Security fixes** from a full review of TikManager. Nothing to do after upgrading, but read the first two:

- **Client user management:** a client user who may manage their organization's people can now only re-invite,
  disable, delete or reset someone whose role is no broader than their own (the same rule as inviting). A re-invite
  link is emailed to the person and no longer shown to a client admin. People who sign in with Microsoft or your
  identity provider can't be given a password through an invitation link, and can't sign in with one.
- **Adding a passkey** now needs a fresh sign-in (within 15 minutes), so a borrowed or stolen browser session can't
  add a lasting way in. If you're asked to, sign out and back in, then add it.
- An authenticator code now works only once, so one seen over a shoulder can't be used again.
- Revealing an IPsec tunnel's pre-shared key now needs the **Site-to-site VPNs** permission (Read-only technicians
  could see them).
- API keys: a key must have at least one scope (none ticked used to mean "everything"), and `/api/v1/metrics`
  includes IPAM subnet usage only for keys that also have the **ipam** scope.
- Client users only see IPAM for an organization that has IPAM turned on, even when they belong to several, and no
  longer see the fleet-wide "sync all" progress. Deleting a user now needs the **Clients** permission, like the other
  user actions.
- Routers: TikManager no longer follows a redirect from a router (its login is never sent elsewhere) and stops
  reading an answer past 200 MB. The Packet Sniffer interface name and DHCP lease / SNMP community ids are checked
  before they're sent to a router.
- Gateways: keys and addresses a gateway reports are checked strictly before they go into WireGuard configs.
- Spreadsheet exports (IPAM and compliance) can no longer contain a cell that Excel would run as a formula - a host
  name or PTR record from a client's network starting with `=` is written as text. IPAM import reads them back.
- Mods: only pictures, fonts and the stylesheet are imported and served; a mod's layout is served as text. A mod
  can't carry anything a browser would run.
- Street maps: TikManager fetches only a limited number of map squares a second (per person and in all) and per
  day, as OpenStreetMap asks, keeps using a cached square if the map service doesn't answer, and never follows a
  redirect from the map service.
- Help pages: a link in a knowledge-base article can't point off-site while looking like a TikManager page.

## 4.40.1-beta.1 - 2026-12-22

A small change. There's nothing you need to do after upgrading.

- The made-up clients in dev mode's demo data were tidied: one is renamed. This affects only test installations running in dev
  mode - nothing on a real server changes.

## 4.40.0-beta.1 - 2026-12-22

Scanning subnets from their routers, and the switch port each device is on. There's nothing you need to do after
upgrading.

- **Scan a subnet from its router.** Open a subnet in IPAM and press **Scan**. The router it was found on sweeps it (up to
  a /22, in about 10-30 seconds) and finds devices that never show in its ARP or DHCP tables - printers, badge readers
  and other quiet devices with a fixed address. It also looks up each address's reverse DNS through the router, so the
  names from the client's own DNS server come in. New devices are added as **used** with the source **scan**; nothing you
  typed in by hand is changed. If an address's DNS name in IPAM doesn't match what its reverse DNS says, you're shown
  the list.
- **Scan with every scheduled sync.** Tick **Scan** when you edit a subnet, and it's swept each time the scheduled sync
  runs. The subnet shows when it was last scanned.
- **Switch port per IP.** Each address now shows the switch port its device is plugged into and the router or switch it's
  on (with the VLAN), read from the routers' bridge host tables on every sync. When a device is seen on several ports,
  TikManager picks the one that isn't a link to another switch or access point. The address's history notes when a
  device moves to another port.
## 4.39.2-beta.1 - 2026-12-22

A fix. There's nothing you need to do after upgrading.

- **Check for updates** could show **Couldn't check** for up to an hour. Each check asked GitHub for the list of versions
  a page at a time, and with over 400 versions that used up GitHub's limit of 60 requests an hour for a server
  without a GitHub token. TikManager now reads the list of versions in one request that doesn't count against that limit,
  and asks for the latest release only when it has changed. If the limit is ever reached anyway, the message says when it
  resets.

## 4.39.1-beta.1 - 2026-12-22

IPAM dashboard tidy-up. There's nothing you need to do after upgrading.

- The IPAM dashboard's cards no longer leave empty gaps on wide screens. **Alerts** now runs the full width, with the
  DHCP pools filling up and the subnets over their threshold side by side (the worst 8 of each). The numbers beside the
  bars no longer wrap one character per line.
- DHCP pools with fewer than 6 addresses (point-to-point links, a pool for a single device) are no longer listed as
  filling up or alerted on - they're always `full` by design.
- **Recently seen subnets** and **Hosts offline** get two columns of room on wide screens, so their tables don't wrap.

## 4.39.0-beta.1 - 2026-12-22

A globe of your locations. There's nothing you need to do after upgrading.

- **Locations globe** on My dashboard (Edit layout > + Add widget if you've already arranged your dashboard; it's
  there by default otherwise). Every IPAM location with a position is a pin, red when a router there is offline. Pick
  one to fly down to it and see its buildings, rooms, racks and devices. **Go inside** takes you straight into its
  buildings in 3D. Anyone who can open IPAM sees it, and client users only see their own locations.
- **A position for each location.** Editing a location in IPAM > Locations now has **Find the address on the map**
  (only the address is sent, to OpenStreetMap, as on the Site map), or type the latitude and longitude yourself.
  Locations whose site plan was taken from OpenStreetMap are already placed.
## 4.38.1-beta.1 - 2026-12-22

A fix. There's nothing you need to do after upgrading.

- The **IPAM** item at the top of the sidebar (new in 4.37) showed as a large black square with a plain link under it.
  It now looks like the other sidebar items.

## 4.38.0-beta.1 - 2026-12-22

Prometheus and Zabbix. There's nothing you need to do after upgrading.

- **Prometheus metrics.** TikManager's read-only API has a new endpoint, `/api/v1/metrics`, in the format Prometheus,
  Grafana Agent and VictoriaMetrics read. It covers:
  - every router: online, CPU, memory, storage, uptime, last backup, whether a RouterOS update is out, and its CVE count
  - hardware sensors (temperatures, voltage, fans)
  - traffic and status for each interface, and WiFi clients for each radio
  - open alerts, and IPAM subnet and DHCP pool usage

  These are the readings TikManager already took, so routers aren't polled a second time. Make an API key with the new
  **metrics** scope (Admin > API access); that page shows the lines to add to `prometheus.yml`. Existing keys don't
  get the new scope until you tick it.
- **Zabbix template.** Admin > API access > **Download the Zabbix template** (Zabbix 6.0 or later), with this server's
  address already filled in. Import it, link it to a host and put the API key in the host's `{$TIKMANAGER.TOKEN}`
  macro. It finds routers, interfaces and IPAM subnets by itself. Its triggers cover a router offline for 3 minutes,
  CPU over 90% for 10 minutes, a router that restarted, and a subnet over 90% full.
## 4.37.0-beta.1 - 2026-12-22

IPAM: easier to get to, your own fields, a history for each address, and alerts. There's nothing you need to do after
upgrading.

- **IPAM is at the top of the sidebar**, just under Dashboard, instead of inside Network. People who use TikManager
  mostly for IPAM can tick **Start in IPAM when I sign in** on the IPAM dashboard. It's a per-person setting, and
  **Back to TikManager** still goes to the dashboard. An installed TikManager app also has an **IPAM** shortcut
  (right-click the taskbar icon, or long-press it on a phone).
- **Custom fields.** IPAM's new **Settings** button adds fields of your own to subnets or addresses: text, a number, a
  date or a pick-list (a circuit ID, a cost centre, an asset tag, a warranty date). They show in the address table and on
  the subnet page, in search, and in CSV export and import (a column named after the field).
- **History for each address.** An address's edit window has a **History** list showing who added, changed, renumbered
  or removed it and what changed, and when a router, the collector or UniFi first saw it or saw a different MAC. It's kept
  for 400 days.
- **IPAM alerts** (Admin > Alerts, both new):
  - **IPAM: a subnet passes its alert threshold.** Set a threshold on a subnet (80% by default) and get an alert when it
    passes. A DHCP pool that passes the percentage you set on the alert (90% by default) also raises one. Off until
    you turn it on.
  - **IPAM: a new device on a watched subnet.** Tick **Watch** on a subnet (a server or management network, say). You're
    alerted when an unknown device, or a known address with a different MAC, turns up there. It clears an hour after the
    last change.
- **Scheduled sync.** IPAM syncs every client's routers (and UniFi / UISP) in the background, every 60 minutes by
  default. Change the interval or turn it off in IPAM > Settings.
- Editing an address can now change its IP (renumber it). TikManager refuses an IP that's already in use.
## 4.36.0-beta.1 - 2026-12-22

Passkeys. There's nothing you need to do after upgrading.

- **Sign in with a passkey.** Anyone who signs in with a password (client users, and technicians who aren't on Microsoft
  or single sign-on) can add passkeys from the account menu (top right) > **Passkeys**: Windows Hello, Touch ID, a phone,
  a password manager or a security key such as a YubiKey. The sign-in page then has **Sign in with a passkey**, which
  replaces both the password and the authenticator code - the device checks a PIN, fingerprint or face first, and a
  passkey only works on this TikManager's own address, so a look-alike phishing site can't use it. The password and
  authenticator app keep working too.
- TikManager keeps only each passkey's public key. Passkeys need the server's public address (the `TM_PUBLIC_URL`
  setting) to be the one people use, over HTTPS - they're tied to that host name.
- **Reset MFA** on a person (Clients & users, Admin > Technicians) also removes their passkeys, for a lost phone or
  laptop; switching someone to Microsoft or single sign-on removes them too. Adding, removing and signing in with a
  passkey are in the audit log, and failed passkey sign-ins are on the Security page and count towards the sign-in
  rate limit.

## 4.35.0-beta.1 - 2026-12-22

Restore a backup to its router. There's nothing you need to do after upgrading.

- **Restore from a backup, section by section.** On a router's Backups tab, **Restore…** next to a saved version shows
  which parts of it differ from the router now: firewall rules, NAT, mangle, raw, address lists, IPv6 firewall rules,
  DHCP reservations, DHCP networks and DNS static entries. Pick the ones to put back. What's in those sections now is
  removed and the backup's entries are added back in the same order - no reboot, and **Show the commands** shows the
  exact script first.
- **It undoes itself unless you keep it,** like the firewall and port editors: TikManager backs up today's
  configuration, then sets the router to put the sections back by itself after 5 minutes unless you press **Keep the
  restore**. A restore that cuts something off fixes itself.
- **What it never touches:** TikManager's own entries (its tunnel rule, managed blocklists) and dynamic entries (leases
  handed out, temporary list entries) stay exactly as they are, so a restore can't cut TikManager off from the router.
  Interfaces, bridges, wireless and other settings aren't restored - use the backup's `.rsc` for those.
- Sections with more than 1,500 entries (very large address lists) aren't offered: restore them in Winbox. If the
  router refuses an entry (for example one that names an interface that's gone), the rest still go in and TikManager
  tells you how many were refused.
- Needs a technician role with both **router configuration** and **backups**.

## 4.34.1-beta.1 - 2026-12-22

A fix for adopting routers behind a DNS filter. There's nothing you need to do after upgrading.

- **Fixed: adoption behind a DNS filter, proxy or captive portal.** When something on the router's network (DNSFilter,
  for example) blocked TikManager's address, the router downloaded the filter's "Website Filtered" page instead of the
  adoption script and failed with the confusing "Script Error: expected command name (line 1 column 1)". The adoption
  command now checks it got TikManager's script before running it, and otherwise says that a filter answered instead
  and which address to allow. Copy the adoption command again to get the new one.

## 4.34.0 - 2026-12-18

Floor plans can be drawn from a picture, and buildings show in 3D with real walls. There's nothing you need to do after
upgrading.

- **Floor plans: draw the walls from a picture.** In a building's Floor plan, pick Walls, then Pick a picture (PNG, JPEG
  or WebP). TikManager finds the walls, doors and windows and shows them as a draft over the picture. Set the scale by
  typing the building's width or measuring something you know, then pick Use these walls. It can also set the building's
  outline. The picture stays in your browser: it isn't uploaded or saved. Angled walls aren't found, and busy drawings
  need some tidying up afterwards.
- **Floor plans: walls, doors and windows by hand.** The same Walls tool draws, stretches, changes and removes them, with
  Undo. Shift+click or Shift+drag picks several at once. They show in 3D and on printed site sheets.
- **Floor plans: a height for each wall,** for example 9' offices inside a taller shop.
- **Floor plans: rooms from walls.** With Draw room, click inside a closed rectangular space to make it a room, with its
  doors in place.
- **3D buildings: Low walls or Full height.** Cut the walls down to see into the rooms, or show them at their real height.
- **Fixed:** large buildings, and tall ones with their floors stacked, ran off the screen in 3D.
- **Fixed since beta 2:** wall heights on the floor plan were hard to read in dark mode.

## 4.34.0-beta.2 - 2026-12-18

- **3D buildings: Low walls or Full height.** A new switch at the top of a building's 3D view. Low walls (as before) lets
  you see into the rooms; Full height draws the walls at the building's Floor to floor height (Edit building), with wall
  above the doors. Your browser remembers which you picked.
- **Floor plans: a height for each wall.** In Floor plan > Walls, pick one or more walls and type their height, for example
  9' offices inside a taller shop. It shows in 3D with Full height picked. Doors and windows have their own height too.
- **Floor plans: change several walls at once.** Shift+click adds a wall to the selection, Shift+drag picks everything in a
  box, and there are Select all and Select inside walls buttons.
- **Fixed:** tall buildings with their floors stacked ran off the screen in 3D, and clicking a drawn wall now selects the
  room behind it.

## 4.34.0-beta.1 - 2026-12-18

- **Floor plans: draw the walls from a picture.** In a building's Floor plan, pick Walls, then Pick a picture (PNG, JPEG
  or WebP). TikManager finds the walls, doors and windows and shows them as a draft over the picture. Set the scale by
  typing the building's width or measuring something you know, then pick Use these walls. It can also set the building's
  outline. The picture stays in your browser: it isn't uploaded or saved. Angled walls aren't found, and busy drawings
  need some tidying up afterwards.
- **Floor plans: walls, doors and windows by hand.** The same Walls tool draws, stretches, changes and removes them, with
  Undo. They show in the 3D view and on printed site sheets.
- **Floor plans: rooms from walls.** With Draw room, click inside a closed rectangular space to make it a room, with its
  doors in place.
- **Fixed:** large buildings ran off the screen in the 3D view.

## 4.33.0 - 2026-12-15

A small convenience in the DNS Checker. There's nothing you need to do after upgrading.

- **DNS Checker: copy buttons.** Every address in the popular public DNS servers list has a Copy button. If the browser
  won't allow copying, the address is selected instead so Ctrl+C copies it.

## 4.33.0-beta.1 - 2026-12-15

- **DNS Checker: copy buttons.** Every address in the popular public DNS servers list has a Copy button. If the browser
  won't allow copying, the address is selected instead so Ctrl+C copies it.

## 4.32.0 - 2026-12-15

A reference list of DNS servers and outside views of each ISP. There's nothing you need to do after upgrading.

- **DNS Checker: popular public DNS servers.** Next to the form, a list of well-known public resolvers - Cloudflare, Google,
  Quad9, OpenDNS, AdGuard, Control D, CleanBrowsing, DNS4EU and others - with both addresses and what each one filters
  (malware, ads, adult sites, or nothing).
- **ISPs: check elsewhere.** Each ISP on Network > ISPs links to IODA (Georgia Tech's outage measurements for that
  network) and GeoBlackout (outage reports from the public, for the 34 countries it covers). Alerts about a likely ISP
  outage end with the IODA link. Links only - neither site's data is copied into TikManager.

## 4.32.0-beta.1 - 2026-12-15

- **DNS Checker: popular public DNS servers.** Next to the form, a list of well-known public resolvers - Cloudflare, Google,
  Quad9, OpenDNS, AdGuard, Control D, CleanBrowsing, DNS4EU and others - with both addresses and what each one filters
  (malware, ads, adult sites, or nothing), to pick from when you set a router's DNS or fill the Always tested list.
- **ISPs: check elsewhere.** Opening an ISP on Network > ISPs now links to IODA (Georgia Tech's outage measurements for
  that network) and to GeoBlackout (outage reports from the public, for the 34 countries it covers). Alerts about a likely
  ISP outage end with the IODA link. These are links only - neither site's data is copied into TikManager.

## 4.31.0 - 2026-12-14

A DNS Checker. There's nothing you need to do after upgrading.

- **DNS Checker** (Diagnostics, experimental). Every new website or app connection starts with a name lookup, so a slow DNS
  server makes a fast line feel slow. Pick a router: it times the router's own DNS servers (set by hand or handed out by the
  ISP) against well-known public resolvers for its country - Cloudflare, Google, Quad9, OpenDNS and others, plus national
  ones such as CIRA Canadian Shield or DNS4EU - measured on the router itself, ranks them and maps on a globe where the
  answers come from. It says when the router's servers don't answer, miss lookups, are much slower than the fastest, or
  when there's only one, with the command to fix it. It changes nothing on the router.
- **Always tested list.** Keep up to 10 DNS servers (your own resolvers, or the ones you recommend) on the DNS Checker
  page; every check on every router tests them too. Anyone who can change settings can edit it. **Also test** adds up to
  5 addresses for a single run.
- A router with no saved location and no known country is drawn next to its nearest DNS server instead of leaving the
  globe empty. Set the router's location on its page for the best map.

## 4.31.0-beta.3 - 2026-12-14

- **DNS Checker: Always tested list.** Keep a list of up to 10 DNS servers (your own resolvers, or the ones you recommend
  to clients) on the DNS Checker page, each with a name if you like. Every DNS check on every router tests them, right after
  the router's own servers, and marks them "always tested" in the results. Anyone who can change settings can edit it; the
  change is audit-logged.

## 4.31.0-beta.2 - 2026-12-14

- **DNS Checker: the globe stayed empty** for a router with no saved location whose country couldn't be found (IPinfo
  not connected, or the router's internet address isn't public). The router is now drawn next to the DNS server with the
  shortest ping (the big public services answer from a site close by), with every server and the lines to them; if nothing
  can be placed at all, the servers that can are still shown.

## 4.31.0-beta.1 - 2026-12-14

- **DNS Checker** (Diagnostics, experimental). Every new website or app connection starts with a name lookup, so a slow DNS
  server makes a fast line feel slow. Pick a router: it asks its own DNS servers (set by hand or handed out by the ISP) and
  well-known public ones for its country - Cloudflare, Google, Quad9, OpenDNS and others, plus national ones such as CIRA
  Canadian Shield or DNS4EU - for a few popular names, ranks them by how fast they answer, and maps on a globe where the
  answers come from. It says when the router's servers don't answer, miss lookups, are much slower than the fastest, or
  when there's only one, with the command to fix it. You can add up to 5 servers of your own to test. It changes nothing.
- Times are measured on the router itself, so the way to TikManager doesn't count. Only reputable public resolvers are
  listed, not the open servers found by scanning the internet.

## 4.30.0 - 2026-12-13

Routing alerts and a better traceroute. There's nothing you need to do after upgrading.

- **Alert when an OSPF neighbor goes down.** TikManager reads each router's OSPF neighbors every minute and remembers the
  ones that were connected. One that goes missing or is stuck connecting for 3 minutes raises an alert naming the router,
  the neighbor and the interface. It's on by default (Monitoring > Alerts > Settings). Down neighbors also show on the
  Network dashboard, in Router health and on the router's Routing tab, where **Stop watching** forgets one for good.
  Routers already running OSPF are picked up within 15 minutes of the upgrade.
- **Alert when a BGP or OSPF neighbor keeps dropping:** 3 drops in an hour, even if it's back within seconds each time.
- **Traceroute** (Diagnostics), with ideas from Open Visual Traceroute:
  - **More options**: trace from one of the router's addresses or over one of its routing tables (test each internet
    connection), use UDP probes instead of ICMP, and change the max hops.
  - **Compared with last time**: faster or slower than the last traceroute to the same address, where the way changed, and
    links to earlier runs. A clear slowdown or a target that stopped answering shows under What we found.
  - A **time chart** of every hop, linked to the globe and the table, and **Save picture** to download the globe.

## 4.30.0-beta.2 - 2026-12-13

Traceroute improvements, with ideas from Open Visual Traceroute.

- **Pick the way out.** Under **More options**, you can trace from one of the router's addresses or over one of its routing
  tables, so a router with two internet connections can be tested on each. You can also send **UDP probes** instead of ICMP,
  for networks that drop one kind, and change the **max hops**.
- **Compared with last time.** When a router has traced to the same address the same way before, the report says whether
  it's faster or slower now, and where the way changed. Earlier runs are listed with links. A noticeable slowdown, a target
  that stopped answering, or a path through other networks shows up under What we found. The address box also suggests
  addresses traced from that router before.
- **Time chart.** A chart above the hop table shows each hop's average time, with a band from its fastest to its slowest
  answer. Click a point to select that hop on the globe and in the table.
- **Save picture** downloads the globe as it is on screen, with a line saying which router and address it shows, for
  tickets and reports.

## 4.30.0-beta.1 - 2026-12-12

- **Alert when an OSPF neighbor goes down.** TikManager now reads each router's OSPF neighbors every minute and remembers the
  ones that were connected. If one goes missing or gets stuck connecting for 3 minutes, you get an alert that names the
  router, the neighbor and the interface. It's on by default (Monitoring > Alerts > Settings) and goes wherever
  your other alerts go.
- **Alert when a BGP or OSPF neighbor keeps dropping.** A neighbor that drops 3 times in an hour now raises an alert even if
  it's back within seconds each time. BGP peers that stay down already had an alert; that one works as before.
- OSPF neighbors that are down also show on the Network dashboard, in Router health, in the router's events and on its
  Routing tab. Took a router out for good? Press **Stop watching** there and its alert closes.
- Routers already running OSPF are picked up within 15 minutes of the upgrade. An OSPF neighbor that's already gone by then
  isn't known to TikManager, so it can't be reported.

## 4.29.0 - 2026-12-12

Routing tools, and MikroTik's documentation back in the Help Center. There's nothing you need to do after upgrading. The
routing tools are marked **Experimental**: try the wizards on a router that isn't critical first.

- **Traceroute on a globe** (Diagnostics). Pick a router and an address and see the path on a 3D globe, with every hop's
  time and where the delay or packet loss really starts. Places are worked out from router names, timing and country data
  (connect IPinfo in Admin > Integrations for countries), so they can be off.
- **BGP Config Checker** (Diagnostics). Lists what's wrong or risky in a router's BGP settings, filters and sessions, with
  how to fix it. It follows every IPv4 network on your announce list through the output filter and names the rule that
  stops it. It changes nothing.
- **BGP, OSPF and Route Filter wizards** (Router Wizard). You see every command first and the routers are backed up. While
  a change is made, a timer on the router undoes it within 5 minutes if TikManager can't reach the router any more.
  Disable or Delete takes everything off again. BGP needs RouterOS 7.20 or newer.
- **Official MikroTik docs work again** (Help Center). MikroTik moved its documentation to manual.mikrotik.com; TikManager
  now reads the new site, nearly 2,000 pages. The new list is fetched by itself soon after the upgrade.

## 4.29.0-beta.2 - 2026-12-12

- **Official MikroTik docs work again** (Help Center). MikroTik moved its documentation to manual.mikrotik.com, so the list
  could no longer be refreshed and pages didn't open. TikManager now reads the new site: nearly 2,000 pages, including the
  command reference and the hardware guides. The new list is fetched by itself soon after the upgrade.
- Links between pages open inside TikManager, search also looks at each page's description, and the list on the left is
  grouped in MikroTik's own order. If a refresh fails, the page now says why and keeps the list you have.
- **BGP Config Checker follows your announced networks through the output filter.** Until now it looked at each filter as a
  whole. Now it checks every network you announce against the rules, jumps and address lists included, and tells you which
  ones never reach the neighbor and which rule stops them. When the answer depends on something it can't see, it says so.

## 4.29.0-beta.1 - 2026-12-12

Five new tools, all marked **Experimental**. Try them on a router that isn't critical first.

- **Traceroute on a globe** (Diagnostics). Pick a router and an address, and watch the way there appear on a 3D globe: every
  stop, its time, and where the delay or packet loss really starts. It knows how long the distance alone takes, so an
  ocean crossing isn't called slow and one router that just answers late isn't blamed. Click a hop to go to it, or fly
  along the whole path. Places are worked out from router names, timing and country data (connect IPinfo in Admin >
  Integrations for countries), so they can be off.
- **BGP Config Checker** (Diagnostics). Reads a router's BGP settings, filters and sessions, and lists what's wrong or
  risky with how to fix it. It changes nothing.
- **BGP wizard** (Router Wizard). Connects a router to an internet provider, someone else's router, or another of your
  own routers, where it sets up both ends. Filters are built in: only the networks you list go out, only the routes you
  choose come in. Needs RouterOS 7.20 or newer.
- **OSPF wizard** (Router Wizard). One area across several of a client's routers, with a key on every link.
- **Route Filter wizard** (Router Wizard). Builds the rules for a BGP connection or OSPF instance, and lets you try a
  route against them before anything touches the router.

The wizards show every command first and back the routers up. While a change is made, a timer on the router undoes it
within 5 minutes if TikManager can't reach the router any more. Disable or Delete takes everything off again.

## 4.28.0 - 2026-12-12

The same as 4.28.0-beta.1, with a What's new tour:

- **Security fix: IPAM locations are private to each client.** If you turned IPAM on for a client, that client's users could
  open another client's building, room or rack, and its list of devices, by asking TikManager for it by number. The web app
  never offered them that, but it wasn't refused. It is now. **If any of your clients have IPAM turned on, upgrade soon.**
  Technicians aren't affected, and neither are installations where no client has IPAM turned on.
- **Alerts say where the device is.** When a router, or an offline UniFi or UISP device, is placed in IPAM, its alert gives
  the building, floor, room, rack and unit, with a **Show in 3D** link that opens right at it. ConnectWise tickets, emails,
  Teams messages and webhooks have it too; custom webhooks get `location` and `location_link`.
- **Printable site sheets.** **Print sheets** on a location or building makes clean pages to print or save as a PDF: site
  plan, floor plans with numbered equipment, rack drawings, equipment lists with IP addresses, and cables. Choose what to
  include; your notes are left out unless you tick them.

## 4.28.0-beta.1 - 2026-12-12

- **Security fix: IPAM locations are private to each client.** If you turned IPAM on for a client, that client's users could
  open another client's building, room or rack, and its list of devices, by asking TikManager for it by number. The web app
  never offered them that, but it wasn't refused. It is now. Technicians aren't affected, and neither are installations
  where no client has IPAM turned on.
- **Alerts say where the device is.** When a router, or an offline UniFi or UISP device, is placed in IPAM, its alert gives
  the building, floor, room, rack and unit, with a **Show in 3D** link that opens right at it. ConnectWise tickets, emails,
  Teams messages and webhooks have it too; custom webhooks get `location` and `location_link`.
- **Printable site sheets.** **Print sheets** on a location or building makes clean pages to print or save as a PDF: site
  plan, floor plans with numbered equipment, rack drawings, equipment lists with IP addresses, and cables. Choose what to
  include; your notes are left out unless you tick them.

## 4.27.0 - 2026-12-12

Everything from 4.27.0-beta.1 to beta.6 - whole sites, floors and floor plans, and equipment outside racks, in IPAM's 3D
Locations:

- **Floors.** A building takes a number of floors and basement levels, and each room says which one it's on. 3D shows the
  floors stacked; click one to open it.
- **Floor plans you draw.** **Floor plan** opens a floor on a to-scale grid: drag out new rooms, move, resize and turn them,
  or type exact sizes. Give the building any outline, not just a rectangle. The **Doors** tool puts doors and entrances
  where they really are, and a door in a wall two rooms share opens into both.
- **Site plans and campuses.** A location's **Site plan** lays out all its buildings to scale, with lot lines, fences, lawns,
  car parks, roads, paths, water and trees. The location's 3D view becomes the whole campus. Each building can have its
  own street address.
- **Building shapes from the map.** **Shapes from map** looks up the address and offers the outlines OpenStreetMap has there,
  for a new building or one you've already made - its rooms, racks and equipment stay and are moved to fit. Nothing is sent
  until you click, and then only the address and its position.
- **Equipment that isn't in a rack.** Access points, cameras, fiber ONTs, cell repeaters, access control / alarm / fire
  panels, mini splits, gates, signs and more, on a wall, the ceiling, the floor or a pole. Add it on the floor plan, the
  site plan, or right in a room's 3D view with **+ Equipment**. Pick from about 550 Ubiquiti models or type any other, and
  link a piece to its IPAM device to see its address and whether it's online.
- **Things on a rack shelf.** Drag small switches, cable modems, media converters and other little boxes onto a shelf, side
  by side.
- **Links between switches are right.** Only directly connected neighbours are shown as cabled, and **Hide** removes one
  that's still wrong. Each cable in a rack is drawn from device to device.
- **Easier to move around in 3D.** Scrolling zooms in where you point; right-drag, the arrow keys or ▲ ▼ move the view;
  double-click a device for its properties.
- Servers, storage and UPSes look more like themselves in racks, and **Drawer** is a new accessory.
- Fixed: on a brand-new install, Flows could fail until TikManager had been restarted once.
- A What's new tour of all this after upgrading, for technicians (also under Admin > Settings > Version & updates), and
  an updated in-app Manual.

Safe to upgrade with the button. New tables and columns are added automatically; existing rooms start on Floor 1, not yet
placed on a floor plan.

## 4.27.0-beta.6 - 2026-12-12

- **Add equipment right in a room's 3D view.** Open a room, click **+ Equipment**, pick what it is and click where it
  goes: on a wall at the height you want, on the floor, or on the ceiling. Drag a piece along a wall or up and down it.
  Double-click one that's already there to change or move it. It's the same equipment the floor plan shows, so either
  way works. The room needs a width and length first (Edit room).

Beta: installations on the Beta channel only. Safe to upgrade with the button.

## 4.27.0-beta.5 - 2026-12-12

- **Put things on a shelf.** Cable modems, fiber ONTs, 5- and 8-port switches and other gear with no rack ears can now
  stand on a shelf in a rack, several side by side. Drag them from the new **On a shelf** list, or drag an IPAM device
  onto the shelf. Click one to set its name, width and position; drag it to move it along or to another shelf. They show
  in 3D too, and cables run to the device itself.
- Moving a shelf moves what's on it. Taking a shelf out puts its devices back in the unplaced list.
- **Give a building you already made its real shape.** With **Shapes from map**, pick your building under **Use it for**
  and it takes the shape from the map, keeping its rooms, racks and equipment. They move together to fit; any room that
  still doesn't fit is named so you can move it, where saving used to be refused. Doors in the outside wall need placing
  again.
- **Move around in 3D.** Scrolling now zooms in on whatever the mouse points at, and you can slide the view up, down and
  sideways: right-drag, the arrow keys, or the new ▲ ▼ buttons. Zoomed in on a rack, picking a device in the list brings
  it to the middle. You can zoom in further, and on a phone or tablet pinch and two-finger drag work.
- **Double-click a device in the 3D rack** to open its properties (or use **Properties** on its card). Works for patch
  panels and things on a shelf too.
- **Shapes from map** shows a spinner while it waits for OpenStreetMap.
- In the API, `units[]` of a rack says whether a device stands on a shelf (`on_shelf`).

Beta: installations on the Beta channel only. Safe to upgrade with the button.

## 4.27.0-beta.4 - 2026-12-12

- **Equipment that isn't in a rack.** The floor plan and the site plan have a new **Equipment** tool: access points,
  cameras, fiber ONTs, cable modems, cell repeaters, access control / alarm / fire panels, door readers, mini splits,
  ground bars, battery backups and more - on a wall, the ceiling, the floor or a pole, at the height you set. Outdoors:
  gates, LED signs, light poles, EV chargers, utility boxes. Wall-mounted things jump onto the nearest wall, cameras
  show which way they look, and moving a room or building takes its equipment along. Type any make and model, or pick
  from 550 Ubiquiti ones. Link a piece to its IPAM device to see its address and whether it's online.
- **Building shapes from the map.** On the site plan, **Shapes from map** looks up the address and offers the building
  outlines, roads, paths and car parks OpenStreetMap has there. Click one to use its shape. Nothing is sent until you
  click, and then only the address and its position.
- **Lot lines and fences.** Draw the property line, or type the lot's width and depth; its area shows in the list.
- **Doors go through shared walls.** Put two rooms side by side and a door in one opens into the other. Rooms now snap
  against each other when you drag or resize them.
- **Links between switches are right.** MikroTik discovery is passed on by switches, so every device on a flat network
  appeared to be cabled to every other one. TikManager now works out which are directly connected from the ports they're
  seen on. **Hide** on a device's card removes one it still gets wrong. In a rack, each cable is drawn as its own loop
  from device to device.
- **Racks look more like racks.** Servers and storage show drive bays, a UPS its vents and display, and **Drawer** is a
  new accessory.
- In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds an equipment table and map position
columns automatically).

## 4.27.0-beta.3 - 2026-12-11

- **Doors where they really are.** On the floor plan, the new **Doors** tool adds a door wherever you click a room's
  wall - as many as a room has - and an entrance wherever you click the building's outside wall. Drag doors along the
  wall (or round a corner), set their width, and which way they open. 3D draws a gap in the wall at each door and a
  mat at each entrance. Rooms you haven't changed keep their one door in the middle of the front wall.
- **Campus site plans.** A location's new **Site plan** lays out all its buildings to scale, for a college, school or
  any site with several buildings: drag each one to where it stands, turn it to any angle, and draw the grounds - lawns,
  car parks, plazas, water, trees, roads and paths. The location's 3D view becomes the whole campus, every building as
  tall as its floors.
- **Building addresses.** Each building can have its own street address (Edit building), shown in 3D and in the
  building lists.
- In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds door, address and site plan
columns automatically).

## 4.27.0-beta.2 - 2026-12-11

- **Draw your floor plans.** On a building floor in 3D, **Floor plan** opens a top-down plan on a grid, drawn to scale.
  Drag out a rectangle to draw a new room (just type its name), drag rooms to move them, pull any edge or corner to
  resize, R turns, or type exact sizes and distances in the side panel. The floor below shows as dashed outlines for
  lining rooms up. Overlapping rooms, or rooms outside the building, turn red. This replaces 4.27.0-beta.1's Arrange
  rooms.
- **Odd-shaped buildings.** Under Building outline, click each corner of the building to draw its shape - an L, a T or
  anything else - then drag corners, add one on any side, or delete one. 3D draws the building in that shape on every
  floor, and rooms must stand inside it.
- In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds an outline column to buildings
automatically).

## 4.27.0-beta.1 - 2026-12-11

- **Floors.** Edit building takes how many floors it has above ground and how many basement levels, and each room gets a
  Floor (asked only when its building has more than one; + Room starts on the floor you're looking at). The Rooms tab and
  a building's room list show it.
- **Floor plans you build yourself.** Give a building its width, length and floor-to-floor height (all optional). In 3D a
  multi-floor building shows its floors stacked - click one (or pick it under Floors) to open its plan, Esc goes back.
  On a floor, **Arrange rooms** works like Arrange racks: drag rooms where they really are, arrow keys nudge, R turns,
  overlapping rooms turn red, then Save layout. Racks move and turn with their room. Rooms not placed yet are lined up
  in a row. Floors can't be taken away while rooms are on them, nor the building shrunk past a placed room.
- In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds floor and size columns to buildings
and floor and position columns to rooms automatically; every existing room starts on Floor 1, not yet placed).

## 4.26.1-beta.1 - 2026-12-11

- **What's new tour for 4.26.** After upgrading, technicians get a short tour of the 4.26 features: cables between
  devices drawn in 3D (and how to add one), gear on the back of a rack, and + New device on the rack page. It's also under
  Admin > Settings > Version & updates.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.26.0 - 2026-12-11

- **Links between devices, drawn in 3D.** In a rack's 3D view, pick a device and click **+ Link** to record a cable to
  another placed device - its port, the other end's port, and copper, fiber, DAC or wireless. In the room view cables rise
  out of the racks and run across a cable tray at the right height; in the rack view they run down the side of the rails,
  and cables to other racks leave through the roof. Each device lists its links (Edit / ×). Links between managed
  MikroTiks that see each other as neighbours (MNDP / LLDP, matched by management IP or name) appear on their own.
- **Gear on the back of a rack.** A 4-post rack's elevation page has a **Front / Rear** switch, and new devices and panels go
  on the side you're looking at. Shallow gear (switches, patch panels, blanks, PDUs) can share a unit with something on the
  other side; full-depth gear (servers, storage, UPS, rack monitor drawers, shelves) fills the unit front to back and shows
  greyed on the other side. Free units say what's behind them. In 3D, rear gear hangs from the rear rails, and a cabinet's
  back door is see-through up close. **Filled** counts each unit once, whichever side it's used on.
- **+ New device on the rack page.** The Devices box has a **+ New device** button that creates a device for the rack's
  client and location, so it lands in the list ready to drag in.
- In-app Manual updated.

Safe to upgrade with the button (adds one table and a column on rack devices and rack items automatically; everything
already in a rack stays on the front). Same as 4.26.0-beta.1.

## 4.26.0-beta.1 - 2026-12-11

- **Links between devices, drawn in 3D.** In a rack's 3D view, pick a device and click **+ Link** to record a cable to
  another placed device - its port, the other end's port, and copper, fiber, DAC or wireless. In the room view cables rise
  out of the racks and run across a cable tray at the right height; in the rack view they run down the side of the rails,
  and cables to other racks leave through the roof. Each device lists its links (Edit / ×). Links between managed
  MikroTiks that see each other as neighbours (MNDP / LLDP, matched by management IP or name) appear on their own.
- **Gear on the back of a rack.** A 4-post rack's elevation page has a **Front / Rear** switch, and new devices and panels go
  on the side you're looking at. Shallow gear (switches, patch panels, blanks, PDUs) can share a unit with something on the
  other side; full-depth gear (servers, storage, UPS, rack monitor drawers, shelves) fills the unit front to back and shows
  greyed on the other side. Free units say what's behind them. In 3D, rear gear hangs from the rear rails, and a cabinet's
  back door is see-through up close. **Filled** counts each unit once, whichever side it's used on.
- **+ New device on the rack page.** The Devices box has a **+ New device** button that creates a device for the rack's
  client and location, so it lands in the list ready to drag in.
- In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds one table and a column on rack
devices and rack items automatically; everything already in a rack stays on the front).

## 4.25.1 - 2026-12-11

- **What's new tour for 4.25.** After upgrading, technicians get a short tour of the 4.25 features: Locations in 3D, room
  sizes and Arrange racks, patch panels and blanking panels, racks in 3D, and the Buildings and Rooms tabs. It's also under
  Admin > Settings > Version & updates.

Safe to upgrade with the button (no database changes).

## 4.25.1-beta.1 - 2026-12-11

- **What's new tour for 4.25.** After upgrading, technicians get a short tour of the 4.25 features: Locations in 3D, room
  sizes and Arrange racks, patch panels and blanking panels, racks in 3D, and the Buildings and Rooms tabs. It's also under
  Admin > Settings > Version & updates.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.25.0 - 2026-12-11

Everything from 4.25.0-beta.1 to beta.6 - IPAM locations, buildings, rooms and racks in 3D:

- **Locations in 3D.** The IPAM **Locations** tab has a **List / 3D** switch: sites, buildings, a to-scale floor plan of
  each building, the racks standing in each room, and a single rack with every device in its units. Click to open, drag
  to orbit, scroll to zoom, Esc or the breadcrumbs to go back. Devices linked to a managed router show a green (online)
  or blinking red (offline) light, and offline counts roll up to rooms and sites. Client users with IPAM see it read-only.
- **Room sizes and real rack placement.** Rooms take a width, length and ceiling height; racks take a type (4-post,
  2-post relay rack, wall-mount), enclosed or open, height off the floor, and where they stand and face. **Arrange racks**
  lets you drag them into place on the floor (snapping, arrow keys, R to turn; overlaps block Save).
- **Feet or metres, per person** - type lengths as `16' 5"`, `5.2 m` or `120 cm`; the **ft | m** switch is remembered
  for your account.
- **Buildings and Rooms tabs**, with the IPAM tabs in hierarchy order (Locations › Buildings › Rooms › Racks › Devices)
  and a count bubble on each.
- **Patch panels, blanking panels, KVM and monitors in racks.** The rack elevation page has a **Panels & accessories**
  box (beside Devices): drag 16/24/48-port patch panels, fiber panels, solid or vented blanks, KVM switches, rack
  monitors, cable managers and shelves onto free units, or add a custom item. They take up units but aren't devices.
  In 3D they're drawn as what they are, and free units show as open slots.
- **3D view button** on the rack elevation page, and **Open elevation** in 3D to come back.
- Fixed in the betas: Edit rack didn't open for wall-mount racks.

Safe to upgrade with the button. New columns on rooms and racks and one new table (rack items) are added automatically;
existing racks become enclosed 4-post floor racks, not placed yet. See the release notes on GitHub for screenshots.

## 4.25.0-beta.6 - 2026-12-11

- **Panels & accessories next to Devices.** On a rack's elevation page the Panels & accessories box now sits to the right
  of the Devices box instead of under it, so a long list of unplaced devices no longer pushes the patch panels and
  blanks out of sight. On narrow screens the two still stack.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.25.0-beta.5 - 2026-12-11

- **Patch panels, blanking panels, KVM and monitors in racks.** A rack's elevation page has a new **Panels & accessories**
  box: drag a ready-made item onto a free unit - 16, 24 and 48-port patch panels (48-port in 1U or 2U), a fiber panel,
  solid or vented blanking panels (1U / 2U) for airflow, a KVM switch, a rack monitor / KVM console, cable managers and
  shelves. **+ Custom item** covers anything else (type, ports, copper or fiber, solid or vented, 1-6U, a name and notes).
  Click an item in the rack to rename, change or move it; × takes it out. Items take up their units (the Filled count
  includes them, and nothing can be placed on top of them) but don't appear on the Devices tab, as they have no address.
- **Drawn as what they are in 3D**: patch panels with their ports, perforated vented blanks, KVM consoles, cable managers
  and shelves; click one for its details. Free units now show as open slots, so only the blanking panels you've recorded
  are drawn as blanks. In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (adds one database table automatically).

## 4.25.0-beta.4 - 2026-12-11

- **Fixed: Edit rack didn't open for a wall-mount rack** (since 4.25.0-beta.2). The dialog stopped while filling in the
  rack's height off the floor; it now opens with everything filled in.
- **3D view from a rack's elevation.** The rack page where you place devices has a new **3D view** button: it opens that
  rack in 3D, standing in its room. **Open elevation** in 3D brings you back. In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.25.0-beta.3 - 2026-12-11

- **Buildings and Rooms tabs in IPAM.** Two new tabs list every building and every room across all locations (for the
  customer picked at the top), with their location, client and what they hold - a room also shows its size. Open one to
  jump to it under Locations (breadcrumbs, + Room / + Rack, List / 3D); **+ Building** and **+ Room** work from these tabs
  too, with a picker for where it goes. Edit and Delete work from the lists.
- **Tabs in hierarchy order, with counts.** The IPAM tabs now run Locations › Buildings › Rooms › Racks › Devices, and
  each shows a bubble with how many there are for the selected customer, updated as soon as you add or delete one.
- New read endpoints `GET /api/ipam/buildings` and `GET /api/ipam/counts` (scoped like the other IPAM lists). In-app
  Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.25.0-beta.2 - 2026-12-11

- **Room sizes and real rack placement (IPAM Locations).** **Edit room** now takes the room's width, length and ceiling
  height, and the 3D view draws the room to scale. **Edit rack** adds the rack's **type** (4-post floor rack, 2-post
  relay rack or wall-mount), **enclosed cabinet or open frame**, its **height off the floor**, and **where it stands**
  (distance from the left and back walls, and which wall its front faces). Racks are drawn as what they are - a cabinet,
  an open frame, a 2-post relay rack, or a wall-mount hung at its height - with each device as its own box on the rails,
  and the building floor plan shows rooms and racks to scale.
- **Arrange racks.** In a sized room's 3D view, click **Arrange racks** to drag racks into place on the floor (snaps every
  5 cm / 2 in, stays inside the room; arrow keys nudge, R turns). Wall-mounts stick to the nearest wall; overlapping
  racks show red and block Save. Saving is audit-logged. Racks not placed yet stand along the back wall.
- **Feet or metres, per person.** Lengths can be typed as `16' 5"`, `16 ft`, `5.2 m` or `120 cm`; a **ft | m** switch in
  the 3D bar picks how they're shown and is remembered for your account (default follows your browser's language).
- New columns on `ipam_rooms` (width / depth / height) and `ipam_racks` (form, enclosed, floor gap, position, facing) -
  added automatically on upgrade; existing racks become enclosed 4-post racks on the floor, not placed yet. New endpoint
  `POST /api/ipam/rooms/<id>/layout`. In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (the new columns add themselves).

## 4.25.0-beta.1 - 2026-12-11

- **IPAM Locations in 3D.** The **Locations** tab has a new **List / 3D** switch (top right; remembered per browser).
  3D shows your sites, their buildings, a floor plan of each building's rooms, the racks standing in a room, and a
  single rack with every placed device in its units. Click anything to open it, drag to orbit, scroll to zoom, and use
  the breadcrumbs or Esc to go back up. Rack devices linked to a managed router show a green (online) or blinking red
  (offline) light, and offline counts roll up to rooms and sites. The side panel lists the current level with totals and
  has the same **+ Add** / **Edit** buttons as the list; on a rack, **Open elevation** goes to the existing drag-and-drop
  page, and Back returns you to the rack in 3D. Client users with IPAM get the same view, read-only. Drawn with plain
  CSS 3D (no new libraries; works under the existing Content-Security-Policy). New read endpoint
  `GET /api/ipam/locations/tree` returns the whole hierarchy in one call. In-app Manual updated.

Beta: installations on the Beta channel only. Safe to upgrade with the button (no database changes).

## 4.24.0 - 2026-12-09

- **Update check tells you *why* when it can't find a version.** When the newest-RouterOS column on **Upgrades** (and a
  router's own upgrade box) shows **unknown**, TikManager now stores and shows the router's own status line — the reason
  it came back without a version, e.g. *ERROR: could not resolve dns name*. This is almost always the **router itself not
  being able to reach MikroTik's update server** (its DNS can't resolve `download.mikrotik.com`, or outbound to MikroTik
  is blocked at that site), not a TikManager problem. The router page's upgrade box also now distinguishes *couldn't get
  the newest version* (checked, no answer) from *not checked for updates yet*. New `devices.ros_status` column
  (self-migrates on upgrade). In-app Manual updated.

Safe to upgrade with the button (or `self-update.sh`).

## 4.23.0 - 2026-12-09

Rolls up the 4.23.0 beta line:

- **Router SNMP tab** — view and change a router's `/snmp` service and communities from the router page, through the
  audited write path (no Winbox needed).
- **Router page: Cloud URL** — the router's permanent MikroTik Cloud DNS name (`<serial>.sn.mynetname.net`) on the
  overview sidebar and Cloud & DNS card, with a **Turn on** button when Cloud DDNS is off.
- **Check for updates now** — force an immediate RouterOS newest-version re-check from a single router's page, instead of
  waiting for the ~12-hour sweep (closes the lag where a router shows a newer release but TikManager still reads "up to date").
- **Outbound API** — a new read-only `ipam` scope with `GET /api/v1/locations`, `/racks` and `/racks/{id}` to mirror the
  rack layout, plus `GET /api/v1/devices/{id}/neighbors` for topology mapping.
- **Collector secrets hardened at rest** — the agent's enrol key is now DPAPI-encrypted in a locked-down config folder
  (agent → 1.2.0), and SNMP community strings are sealed in the AES-256-GCM vault server-side. Both self-migrate on upgrade.

Safe to upgrade with the button (or `self-update.sh`). The beta entries below carry the full detail of each change.

## 4.23.0-beta.7 - 2026-12-09

- **Turn on MikroTik Cloud DDNS from TikManager.** When a router has no Cloud DNS name because DDNS is off, the
  **Cloud URL** sidebar row and the **Cloud & DNS** card (Overview tab) now show a **Turn on** button (techs who can
  change configuration). It enables `/ip cloud ddns-enabled=yes` on the router, waits for it to receive its
  `<serial>.sn.mynetname.net` name, and shows it — audited as a config change. In-app Manual updated.

## 4.23.0-beta.6 - 2026-12-09

- **Router page: Cloud URL.** The device overview now lists the router's MikroTik Cloud DNS name
  (`<serial>.sn.mynetname.net`) right under Tunnel IP, read live from `/ip cloud`. It's the permanent remote-access
  address people can reach the router by. Shown for techs on online, adopted routers; omitted when the router has no
  Cloud DDNS set up. (No new polling — reuses the existing `/cloud-dns` endpoint.)
- **Router page: "Check for updates now".** The upgrade box on a router's page now has a *Check for updates now* link
  (next to "last checked …"), so a tech looking at one router can force an immediate re-check against MikroTik instead of
  waiting for the twice-daily sweep or going to the Upgrades page. This closes the gap where a router itself shows a newer
  RouterOS (e.g. just-released 7.25.3) but TikManager still reads "up to date" from its cached result — TikManager checks
  each router's newest version about every 12 hours, so there's a lag right after MikroTik publishes a release. In-app
  Manual updated.

## 4.23.0-beta.5 - 2026-12-07

- **Collector SNMP community strings are now encrypted at rest.** A collector's read-only SNMP community strings were
  stored in clear text in the `collectors.config` column; they're now sealed with the same AES-256-GCM vault that
  protects router configurations and webhook secrets (bound to a `collector:<id>` context), stored as a blob, and only
  ever decrypted to hand to the authenticated agent over HTTPS — the admin page still shows a count only, never the
  strings. Any collector created before this **self-migrates** on the next restart (the plaintext strings are resealed
  and the clear copy dropped). No reconfiguration needed. In-app Manual updated. (On a dev box without the
  `cryptography` package the vault stores as-is, exactly as it already does for router configs.)

## 4.23.0-beta.4 - 2026-12-07

- **Collector enrol keys are now protected at rest on the client.** Previously the network-collector agent stored its
  enrol key in clear text in `C:\ProgramData\TikManagerCollector\config.json`, in a folder with default permissions that
  let any local user read it. The installer now (1) **locks the folder to SYSTEM + Administrators** (strips inherited
  Users access) and (2) **encrypts the key with Windows DPAPI** (LocalMachine scope) so config.json holds ciphertext, not
  the token — and a copied-off file can't be used on another machine. The agent decrypts at run time (it runs as SYSTEM).
  Collectors installed before this **self-migrate** on their next run (lock the ACL, re-store the key encrypted, drop the
  clear copy) — no reinstall needed, though an existing box only picks up the new agent when the installer is re-pushed.
  Agent version → 1.2.0. (Server-side storage was already a SHA-256 hash and is unchanged.) In-app Manual updated.

## 4.23.0-beta.3 - 2026-12-07

- **Outbound API: `GET /api/v1/devices/{id}/neighbors`** (scope `devices`), so a topology or monitoring tool can map a
  router and draw its links without touching the router. It returns the router's **own addresses and interface MACs**
  (so the tool can recognise the router by any of its addresses — e.g. when it's monitored at its public IP but a switch
  only sees its LAN MAC) plus the **neighbours it discovers** (`/ip/neighbor` — MNDP/LLDP/CDP: interface, MAC, identity,
  platform, address). Read live over the management tunnel, so it needs no LLDP toggle or WAN-side SNMP on the router;
  returns `online: false` when the router is unreachable. New `RouterOS.api_topology()` (with a `SimRouter` demo backend).
  README table and in-app Manual endpoint list updated.

## 4.23.0-beta.2 - 2026-12-05

- **Outbound API: a new `ipam` scope and rack endpoints**, so another system (for example a network-monitoring tool) can
  mirror TikManager's rack layout over its API key. The rack browser only shares racks with a signed-in browser session,
  so an API key had no way to read them — the new read-only, scoped endpoints fix that. Added `GET /api/v1/locations`
  (the Location › Building › Room hierarchy, with `?client=<id>`), `GET /api/v1/racks` (racks with their full path, size,
  device count and used U; filters `?client=<id>`, `?room=<id>`) and `GET /api/v1/racks/{id}` (one rack plus `units[]` —
  each mounted device with its name, type, U position, height and management IP). All GET, bearer-token, rate-limited and
  revocable like the rest of the API. README table and in-app Manual updated.

## 4.23.0-beta.1 - 2026-12-05

- **Router page: a new SNMP tab** (technicians, router online) to view and change a router's SNMP settings without
  Winbox. It reads `/snmp` and `/snmp/community` live and shows the service's **enabled** state, **contact** and
  **location**, plus each **community** — its string, allowed **addresses**, **write access** and whether it's disabled.
  You can turn SNMP on/off, edit the contact/location, and **add, edit and remove communities** (the built-in default
  community can't be removed). Addresses are validated as an IP/subnet list, and **every change goes through the audited
  write path** (`POST /api/devices/<id>/snmp`), like the other router writes. New `RouterOS.snmp()` / `set_snmp()` /
  `set_snmp_community()` / `add_snmp_community()` / `remove_snmp_community()` (with a `SimRouter` demo backend) and a
  `GET /api/devices/<id>/snmp` read endpoint. In-app Manual updated.

## 4.22.0 - 2026-12-05

- **IPAM Locations gain a physical hierarchy: Location › Building › Room › Rack.** Open a location on the **Locations**
  tab to drill into its buildings, each building's rooms, and each room's racks, with breadcrumbs to walk back up.
  **Every location now starts with a Main Office building, a Data Room in it, and a Rack 1 in that** — all created
  automatically and **renamable at any time** — and you can add as many buildings, rooms and racks as you like (a new
  building seeds its own Data Room + Rack 1; a new room seeds its own Rack 1). A rack lives in a room, and its **room
  sets its location and client**; move a rack between rooms from its Edit dialog. The **Racks** tab still lists every
  rack across all rooms and opens each one's elevation. Existing installs migrate automatically on upgrade: each
  current location gets a Main Office + Data Room, and its existing racks move into that Data Room (a location that had
  no racks gets a default Rack 1). New `ipam_buildings` / `ipam_rooms` tables and a `room_id` on racks; new
  `GET/POST /api/ipam/buildings` and `/api/ipam/rooms` endpoints. In-app Manual updated.

## 4.22.0-beta.1 - 2026-12-05

- **IPAM Locations now have a physical hierarchy: Location › Building › Room › Rack.** Open a location on the
  **Locations** tab to drill into its buildings, each building's rooms, and each room's racks, with breadcrumbs to
  walk back up. **Every location now starts with a Main Office building, a Data Room in it, and a Rack 1 in that** —
  all created automatically and **renamable at any time** — and you can add as many buildings, rooms and racks as you
  like (a new building seeds its own Data Room + Rack 1, a new room seeds its own Rack 1). A rack lives in a room, and
  its **room sets its location and client**; you can move a rack between rooms from its Edit dialog. The **Racks** tab
  still lists every rack across all rooms and opens each one's elevation. Existing installs are migrated on upgrade:
  each current location gets a Main Office + Data Room, and its existing racks are moved into that Data Room (a
  location that had no racks gets a default Rack 1). Added new tables `ipam_buildings` / `ipam_rooms` and a `room_id`
  on racks; new `GET/POST /api/ipam/buildings` and `/api/ipam/rooms` endpoints. Updated the in-app Manual.

## 4.21.1-beta.3 - 2026-12-04

- **Remote access: hand out a config by Copy or QR, not just a file.** A router's Remote access tab now offers a
  **Copy / QR** option next to the RMM script and .conf download. It reveals the person's WireGuard config once (same
  one-time key) so you can **copy** it — ideal for a **Mac**, where you paste into WireGuard's *Add empty tunnel* — or
  **scan the QR** with the WireGuard phone app (*Create from QR code*). No file to move onto a remote machine, which
  was the sore point when setting a Mac up over a remote-support session. The built-in QR generator (`qr.js`) now goes
  up to version 20 so a full tunnel config fits. Added a **Remote access** section to the in-app Manual.

## 4.21.1-beta.2 - 2026-12-04

- **Scheduled tasks now show how many routers they'll run on, live.** When you build or edit a task, the **Runs on**
  heading shows a running count — e.g. *runs on 32 routers* — that updates as you change **All routers**, **Clients**,
  **Groups**, **Tags** or individual routers, and lists the first several by name. Picking a client (or group/tag) has
  always scoped the run to that client's adopted routers; previously the dialog gave no feedback that it had, and the
  individual-router picker's "0 selected" could look like nothing was chosen. The task itself resolved correctly either
  way — this just makes the scope visible before you save. (New `POST /api/tasks/preview` resolves the selection exactly
  as the task will.)

## 4.21.1-beta.1 - 2026-12-03

- **Fixed false "internet link down" alarms.** The internet-link monitor was flagging interfaces that had never
  actually carried internet — an administratively **disabled** port, a not-yet-connected PPPoE, or an empty/bridged
  interface — as links that were "down for N days." It now only tracks and alarms a link once it has genuinely been
  up at least once, and ignores disabled interfaces entirely. Genuine links that are down now but were up before this
  fix are preserved (seeded from their last-known address), so real outages still alarm. Clears on the next poll after
  upgrade.

## 4.21.0 - 2026-12-03

Stable release of the 4.21.0 line. Highlights:

- **Install TikManager as an app (PWA).** Install it as a clean, windowed app from the appearance menu (or the browser's
  install icon); the installed app opens straight to your dashboards. Upgrades now reload every open page — the installed
  app included — onto the new version by themselves, and a reminder dot on the appearance button offers the install when
  it's available. On Windows, a link to the companion **PWA View** tool can merge installed apps into one tabbed window.
- **Mods: look-and-feel packs.** Pick a **Mod** from the appearance menu to restyle the whole app. Mods are declarative
  (colour tokens + CSS + an optional sanitised `layout.html` frame, never any code) and are applied per person. A **Full
  layout** mod rebuilds the entire frame — the appearance menu labels each mod *Full layout* or *Colour only*. Built-ins
  include **Classic**, **LCARS**, **NERV**, **Paper Ledger**, **Star Wars**, **Lord of the Rings**, **Harry Potter** and
  **Starfleet**.
- **Community mod library.** Administrators can import mods from a GitHub repository (appearance → *Browse the mod
  library*); imported CSS is sanitised and served same-origin, and mods carry no code, so importing one is safe.
- **Microsoft-style account bubble** in the top bar — your Microsoft profile photo (or your initials) with a flyout for
  your name, email, role and sign-out.
- Numerous fixes, including upgrades that apply without a manual refresh and the installed app no longer getting stuck on
  "updating".

Per-beta detail for 4.21.0-beta.1 … .15 follows.

## 4.21.0-beta.15 - 2026-12-03

- **A reminder to install the app.** When TikManager can be installed as an app and isn't yet, a small dot appears on
  the appearance button. Open the appearance menu to install it — or click **Ignore** there to dismiss the dot for good.
  The dot never shows inside the installed app or once you've installed it.

## 4.21.0-beta.14 - 2026-12-03

- **Appearance menu suggests PWA View on Windows.** Next to "Install TikManager as an app", Windows users now see a link
  to [PWA View](https://github.com/astukestarr/PWA-View) — a companion tool that merges installed web apps (TikManager
  included) into a single tabbed window.

## 4.21.0-beta.13 - 2026-12-03

- **Full-layout mods now look right in the installed app.** A layout mod's frame expects the management sidebar, which
  the installed app (PWA) hides to stay dashboards-only — so the frame's nav column showed up as an empty rail. In the
  installed app, mods now apply their colours and panel styling without the frame, so a themed dashboard stays clean and
  intentional; the full frame still appears in a normal browser tab.

## 4.21.0-beta.12 - 2026-12-03

- **The appearance menu now labels each mod "Full layout" or "Colour only".** So it's clear which mods rebuild the whole
  frame (LCARS, NERV, Paper Ledger, and imported ones like BSG / Stark) and which only change the palette (Star Wars,
  Lord of the Rings, Harry Potter, Starfleet).
- **Upgrades now apply without a manual refresh.** After the server restarts onto a new version, every open page — and
  the installed app (PWA) — reloads itself onto the new build as soon as the server is back, instead of running the old
  cached page until someone refreshes. The version check also polls quickly while an upgrade is running, and a new
  service worker taking over triggers the reload for every user (not just administrators). This fixes a mod appearing to
  "only change the colours" (stale pre-upgrade code) and the installed app getting stuck on "updating".

## 4.21.0-beta.11 - 2026-12-03

- **Mod library fix: a freshly-created library repository now lists its mods.** The library skipped reading a repository
  that GitHub still reported as 0 bytes — the `size` field lags for a few minutes after a repository's first push — so a
  brand-new `tikmanager-mods` showed "No mods in the library yet" even though the mods were already pushed. It now reads
  the repository's file tree directly and treats only a genuinely empty repo as empty.

## 4.21.0-beta.10 - 2026-12-03

- **Two more full-layout mods: NERV and Paper Ledger.** Building on the LCARS console, two new built-in example mods
  reshape the whole interface, not just the colours. **NERV** is an Evangelion-style command monitor — a hazard-stripe
  frame, an angular sidebar, bone-white data panels on black and condensed uppercase labels. **Paper Ledger** turns the
  dashboard into an inked estate ledger on aged parchment — a leather margin, gold rules, serif lettering and a wax seal,
  with the parchment grain drawn in-page from an inline SVG (no external images). Both are declarative (tokens + CSS + a
  slotted `layout.html`, no code) and reskin the real dashboard, so importing this kind of mod stays safe. Pick either
  from the appearance menu.

## 4.21.0-beta.9 - 2026-12-02

- **Mods can now rearrange the whole interface (layout templates).** A mod may supply a `layout.html` - an HTML frame
  with `data-slot="nav" | "topbar" | "main"` placeholders - and TikManager moves its live navigation, header and main
  area into them. So a mod isn't limited to colours and CSS: it can wrap the app in a bespoke frame. The **LCARS** mod
  now does exactly this - a real Star Trek console: an orange elbow, a colour-block sidebar, a header sweep with an
  end-cap. The template is **sanitized** (allowlisted tags/attributes, no scripts, no inline styles) and the app only
  ever *moves* its own live elements into it, so the app stays fully functional and importing a layout mod is still safe.
  Switching mods cleanly restores the standard layout.

## 4.21.0-beta.8 - 2026-12-02

- **Four themed example mods** (pop-culture look-and-feel packs), to show what mods can do and to get you started:
  **Star Wars** (deep-space black, crawl-yellow, Sith-red alerts), **Lord of the Rings** (parchment + One-Ring gold,
  serif), **Harry Potter** (candlelit Gryffindor maroon + gold + scarlet, serif), and **Star Trek: Starfleet** (a sleek
  dark command console in Starfleet blue; the classic **LCARS** mod is still here too). Pick one from the appearance menu.

## 4.21.0-beta.7 - 2026-12-02

- **Microsoft-style account bubble.** The top bar now shows a round **account avatar** instead of your name — your
  **Microsoft profile photo** if you have one (fetched at sign-in), otherwise your initials. Click it for a flyout with
  your name, email, role and **Sign out**. The sidebar avatar uses the photo too. (The photo needs the `User.Read`
  Microsoft permission, which the sign-in now requests; it's best-effort and never blocks sign-in.)

## 4.21.0-beta.6 - 2026-12-02

- **Community mod library.** Administrators can now **import mods** into the install — appearance menu → *Browse the
  mod library*. It browses a GitHub repository of community mods (each a folder with a `mod.json`, `style.css` and image
  assets), imports one with a click, lets you remove imported ones, or paste a mod from a file. Imported CSS is
  sanitized and served same-origin; mods carry **no code** (tokens + CSS + images only), so importing one is safe. The
  repository is set with `TM_MODS_REPO` (default `astukestarr/tikmanager-mods`). Everyone can then pick any installed
  mod from the appearance menu.

## 4.21.0-beta.5 - 2026-12-02

- **PWA: the header auto-hides for a clean dashboard.** In the installed app the top bar tucks away; bring it back by
  hovering the top edge or clicking the little pull-tab (click again to hide). When you open a detail page it stays
  pinned so you always have the home link back to the dashboard.
- **Dashboard header tidied.** Dropped the redundant board name and today's date; the heading now shows the **customer
  scope** instead — and it (and the dashboard data) update when you change the **Customer** picker, which previously
  looked like it did nothing.

## 4.21.0-beta.4 - 2026-12-02

- **The installed app (PWA) is now a dashboards-only view.** When TikManager is launched as an installed app (standalone
  window), it hides the management sidebar and shows just the dashboard — its board tabs (My dashboard / Overview /
  Network / Security / Maintenance) are the navigation, and a brand/home link in the top bar returns you to it. The
  normal browser tab is unchanged and keeps the full app.

## 4.21.0-beta.3 - 2026-12-02

- **Fix: the appearance menu's buttons (Install app, and the mode / theme / mod pickers) stopped responding.** The new
  Mod cards reuse the theme-card styling, and the theme-swatch colouring loop assumed every such card has a colour
  swatch — it didn't on the mod cards, so it threw partway through and aborted the rest of the menu's setup, leaving
  those buttons without their click handlers. The colouring is now scoped to the theme cards only. (This is what made
  "Install as an app" seem dead; beta.2's modal fix was real but not the cause.)

## 4.21.0-beta.2 - 2026-12-02

- **Fix: the "Install as an app" button appeared to do nothing.** It lives in the appearance menu, which is a modal
  dialog, so the browser's native install prompt was opening *behind* it. The button now closes the menu first, so the
  install prompt shows.

## 4.21.0-beta.1 - 2026-12-02

- **Install TikManager as an app (PWA), and Mods.** TikManager now ships a **service worker**, so Chrome/Edge (and
  phones) can **install it as an app** — a windowed, fast-loading install that opens straight to your dashboard. Find
  **Install TikManager as an app** in the appearance menu (or the browser's install icon).
- **Mods** — downloadable look-and-feel packages chosen from the appearance menu. A mod restyles the whole app (colours,
  shapes, typography) via CSS-variable tokens + an optional stylesheet; **TikManager Classic** is the standard look, and
  a demo **LCARS** (Star Trek) mod shows what's possible. Your choice is saved to your account and follows you across
  devices. Mods are **declarative only** (no code), so they're safe to install. Groundwork for a **community mod
  library** (import/share mods, like the script library) lands next.

## 4.20.0 - 2026-12-02

Stable release of the 4.20.0 line. Highlights:

- **Gateways** (Devices → Gateways): onsite Linux boxes TikManager manages over WireGuard — build the "good" WireGuard
  tunnels from a gateway out to remote routers and Windows/laptop clients, instead of attaching IPsec to a client's
  firewall. Runs on **any popular Linux distribution**, and includes a managed **nftables host firewall**, **automatic
  OS updates**, a **self-updating agent**, per-gateway setup guides, and the always-present **TikManager Master** view.
- **My dashboard & dashboard templates**: a per-user drag-and-drop widget grid, plus saveable/publishable dashboard
  templates and admin control over the standard boards.
- **More RouterOS monitoring**: certificate expiry, LTE/cellular, PoE power-cycle, containers, a fleet firewall-exposure
  audit, VRRP high availability, cloud/DNS and bandwidth queues; a fleet-wide **WiFi** view with guest access; and a new
  **Vulnerabilities** page (missed security releases + known CVEs).
- **Router Wizards**: Dual-WAN (failover and PCC load-balancing) and experimental MPLS/VPLS core builds.
- **Config change feed** over nightly backups, the **Official MikroTik docs** reader, community script-library sources,
  a visual refresh, and collapsible cards throughout.
- Numerous fixes, including the one-click upgrade button and a navigation bug that could re-render a router over other
  pages.

Per-beta detail for 4.20.0-beta.1 … .43 follows.

## 4.20.0-beta.43 - 2026-12-02

- **Gateways run on any popular Linux distribution** (renamed from "Ubuntu Gateways"). The installer now detects the
  box's package manager — **apt** (Debian/Ubuntu), **dnf**/**yum** (Fedora/RHEL/Rocky/Alma), **zypper** (openSUSE) or
  **pacman** (Arch) — and installs WireGuard, nftables and the agent accordingly; it needs systemd (which the popular
  server distros all use). Automatic updates use each distro's own mechanism — **unattended-upgrades** on apt systems,
  **dnf-automatic** on dnf systems; on other distros the gateway still runs and the Settings section says updates aren't
  managed there. The firewall now loads at boot via its own small systemd service instead of Debian's
  `/etc/nftables.conf`, so it's distro-independent. The section is renamed **Devices → Gateways** throughout.

## 4.20.0-beta.42 - 2026-12-02

- **Ubuntu Gateways list: an Agent column.** The gateways table now shows each gateway's running agent version, with a
  `→ x.y.z` badge when a newer agent is rolling out to it — so you can track the self-update across the fleet at a glance.

## 4.20.0-beta.41 - 2026-12-02

- **Ubuntu Gateway: the agent updates itself, and reports its firewall state.** Each gateway's agent now checks its
  version against TikManager on every check-in and, when it's behind, downloads and swaps in the new agent in place —
  so agent changes (new firewall/update options, fixes) reach deployed gateways within a couple of minutes with **no
  reinstall**. The gateway's **Overview** gained a **Firewall** panel that confirms the real state on the box — *Active*
  once nftables is installed and TikManager's rules are loaded, *Installing…* while the agent is still adding nftables
  on a minimal box, or *Not managed* — so you can see the firewall is actually in place, not just configured. The agent
  version (and whether it's updating) shows in the Overview sidebar. Also hardened the agent's command runner to treat a
  missing binary as a clean failure instead of crashing (e.g. a firewall check before nftables is installed).

## 4.20.0-beta.40 - 2026-12-02

- **Ubuntu Gateway: managed host firewall (nftables).** A gateway's **Settings** now has a **Firewall** section: turn on
  a managed **nftables** firewall on the box (default-deny inbound), choose how **inbound SSH** is allowed (anywhere,
  LAN + WireGuard, or WireGuard-only), whether it **answers ping**, and any **extra inbound TCP/UDP ports**. It's
  lock-out-proof by design — TikManager manages only its own nftables table and always keeps loopback, established
  traffic and both WireGuard interfaces (management + overlay) open, and permits the overlay's WireGuard port and the
  overlay↔LAN routing for you. The installer now adds **nftables**, and the agent installs it even on a minimal Ubuntu;
  turning the section off cleanly removes TikManager's firewall table and leaves the rest of the box's rules alone.

## 4.20.0-beta.39 - 2026-12-02

- **Fix: a page would keep flipping back to a router you'd left.** If you opened a router and navigated away before it
  finished loading, the old page load would resolve a moment later and arm a 30-second auto-refresh for *that* router —
  which then re-rendered it over whatever page you were on, every 30 seconds, on any page. Navigation now carries a
  generation token, so a page load that finishes after you've moved on no longer arms its auto-refresh. (Overlapping
  router loads could leak several such timers; this stops them at the source.)

## 4.20.0-beta.38 - 2026-12-02

- **Security → Vulnerabilities: the cards fold.** Each section — RouterOS vulnerabilities, Certificates, Firewall
  exposure, Containers — is now collapsible; click its heading to fold the table away and keep the page short, while
  the count in the heading (e.g. *Firewall exposure (4)*) stays visible. Groundwork for collapsible cards elsewhere.

## 4.20.0-beta.37 - 2026-12-02

- **Router Ports tab: the VLAN tagging list is collapsible.** Click a VLAN to fold its port grid away, or use the
  new **Collapse all / Expand all** button in the VLAN tagging header. Handy on switches with many VLANs, where the
  stacked port grids made the page long to scroll.

## 4.20.0-beta.36 - 2026-12-02

- **Ubuntu Gateway: managed automatic updates (compliance).** A gateway's **Settings** now has an **Automatic updates**
  section: turn on **unattended-upgrades**, choose **security-only or all updates**, set a **day and time** window, and
  optionally **auto-reboot** at a set hour when an update needs it. The installer adds `unattended-upgrades`, and the
  agent applies the policy (apt config + the `apt-daily-upgrade.timer` schedule) on each check-in - central, auditable
  patching for the onsite box.

## 4.20.0-beta.35 - 2026-12-02

- **Ubuntu Gateway: overlay subnets are checked for collisions.** When you set or auto-allocate a gateway's overlay,
  TikManager now rejects a range that overlaps **the management network**, **another gateway's overlay**, **the
  gateway's own LAN**, or **any subnet it already knows for that client** (from IPAM). That last check catches a
  conflict a couple of hops into the client's network, not just the gateway's directly-connected LAN - as long as a
  managed router advertises the subnet. The auto-allocator also skips all of these.
- **Ubuntu Gateway page refreshes itself.** The Overview tab now updates on its own, so the management-tunnel handshake
  and traffic appear without a manual reload. First real-hardware gateway (Ubuntu 26.04) is live and handshaking.

## 4.20.0-beta.34 - 2026-12-02

- **Ubuntu Gateway installer: clean IP-forwarding setup on minimal Ubuntu.** The installer wrote the `ip_forward`
  sysctl into `/etc/sysctl.conf`, which a minimized Ubuntu (e.g. 26.04 server) doesn't have, printing a
  `grep: /etc/sysctl.conf: No such file or directory` error (it still applied). It now drops
  `/etc/sysctl.d/99-tikmanager-gateway.conf`, which works everywhere. First **real-hardware** gateway install confirmed
  working on Ubuntu 26.04.

## 4.20.0-beta.33 - 2026-12-02

- **My dashboard: widgets can be a single row tall.** The height control's smallest step was 2 rows, so a one-row
  widget like the **counts tile** always reserved too much space in edit mode. You can now set a widget's height to
  **1** (the ↕ button cycles 1 · 2 · 3 · 4 · 6), so the counts row can be exactly its own size.

## 4.20.0-beta.32 - 2026-12-02

- **My dashboard: no more empty gaps in the display.** Widgets now **size to their content** when you're just viewing
  the dashboard (and empty rows collapse), so a widget set taller than its content — like the counts row — no longer
  leaves a big empty band below it. **Edit mode is unchanged**: it keeps the fixed grid and footprints so you can still
  place and size widgets precisely; the height you set is the edit-time footprint, and the display packs to content.

## 4.20.0-beta.31 - 2026-12-02

- **Dashboard templates, part 2: admin board controls.** From the **Templates** dialog an administrator can now
  configure the standard boards for everyone: **turn a board on/off** (hides its tab), **rename** a tab, and set a
  **published template as the default** for **Overview / Network / Security / Maintenance** — the template's widgets
  replace that board's built-in content, with the built-in board as the fallback when no template is set. My dashboard
  stays per-user. (Applies to staff and client-portal users.)

## 4.20.0-beta.30 - 2026-12-02

- **Dashboard templates (new).** A **Templates** button on My dashboard lets anyone **save their current layout as a
  template** and **load a template** (it opens in edit mode to review, then Save or Cancel). Keep as many of your own as
  you like. An **administrator** can **publish** up to ten templates so every user — staff or client-portal — can pick
  them. (Admin board controls — turn boards on/off, rename them, and set a template as a board's default — come next.)

## 4.20.0-beta.29 - 2026-12-02

- **Dashboard edit mode: softer, neutral styling.** The widget-footprint highlight is now a subtle **grey** (it was
  using the brand accent, which made every widget look like an alert); the grid and outlines are neutral dashed guides.

## 4.20.0-beta.28 - 2026-12-02

- **My dashboard edit mode: you can now see the grid and each widget's footprint.** While editing, a faint 12-column
  **grid** shows behind the widgets, and every widget's **full footprint** is tinted — so you can see exactly how much
  space a widget takes (including the reserved height its content doesn't fill) before you drag or resize, instead of
  finding out by trial and error. Edit mode also gains a **Cancel** button (next to **Save**) that discards your changes
  and leaves the dashboard as it was.

## 4.20.0-beta.27 - 2026-12-02

- **TikManager Master: live bandwidth chart.** Under System, the Master page now has a **live download/upload chart**
  of the whole management network — the same chart the router pages use — showing total WireGuard traffic to and from
  this server over the last few minutes, updating as you watch (with the per-connection bandwidth table below it).

## 4.20.0-beta.26 - 2026-12-02

- **TikManager Master page: more metrics + per-connection bandwidth.** The Master page now shows router-style host
  health — **CPU load** (1/5/15-min), memory and disk meters, cores and uptime — and a **Connections** table of every
  adopted router and onsite gateway on the management network, each with its tunnel address, online state, last
  handshake, and **live bandwidth** (↓ in / ↑ out) to and from this server, with the cumulative tunnel total on hover.
  The table refreshes every few seconds and sorts the busiest connections to the top.

## 4.20.0-beta.25 - 2026-12-02

- **Help Center: "Official MikroTik docs" is now a proper two-pane reader.** Renamed from "MikroTik docs"; the list of
  pages now sits in the **left** sidebar (grouped, searchable, with the admin Refresh button at the top), and clicking a
  page opens it on the **right without losing the list** — so you can jump between topics. Added **Official MikroTik
  docs** to the **?** Help menu (app and IPAM) alongside Manual and Knowledge Base.

## 4.20.0-beta.24 - 2026-12-02

- **Fixed: "Upgrade now" (and the hand-run updater) failing on servers with many tags.** `deploy/self-update.sh`
  built the list of available versions by concatenating the GitHub tags JSON through **environment variables**, which
  overflowed the OS argument/environment limit once a repository had enough tags (`python3: Argument list too long` →
  the version list came back empty → `JSONDecodeError`), so the Upgrade button did nothing. The updater now streams each
  page of tags to Python over **stdin** and keeps only the small list of tag names, so it scales to any number of tags.
  *(The fix ships in this version's `self-update.sh`; install beta.24 once — by hand or, if your button still works,
  the button — and the button works normally from then on.)*

## 4.20.0-beta.23 - 2026-12-02

- **Ubuntu Gateways: the TikManager Master is now shown.** The top of **Devices > Ubuntu Gateways** always shows the
  **TikManager Master** — the Ubuntu server TikManager itself runs on, the hub of the management WireGuard network.
  Open it for that server's own health (distribution, kernel, memory, disk, uptime, WireGuard) and the management
  network (subnet, this server's address, how many routers and gateways are connected). Always present; not approved or
  removed like an onsite gateway.
- **Gateway → router tunnels are now in the Router Wizard too.** Alongside the shortcut on each gateway's **Tunnels**
  tab, the **Router Wizard** has a new **Gateway → router** wizard: pick a gateway, pick the remote router, build the
  tunnel — same backend. (An on-site Ubuntu box that already runs another WireGuard tunnel can be used; the agent only
  manages its own interfaces.) Manual updated.

## 4.20.0-beta.22 - 2026-12-02

- **Ubuntu Gateways: diagrams + per-gateway Setup guide.** The Help Center manual now shows a **topology diagram** of
  how an Ubuntu Gateway fits in (the overlay, the gateway, the client firewall's static route, the recommended VLAN),
  and each gateway's **Setup guide** tab draws that same diagram with *that* gateway's real overlay subnet, endpoint and
  LAN address — plus copy-paste **static-route** commands (MikroTik and Linux), the VLAN recommendation and which UDP
  port to forward. The Help Center's manual renderer gained inline-SVG support for diagrams (CSP-safe, themed for light
  and dark). This completes the Ubuntu Gateway feature.

## 4.20.0-beta.21 - 2026-12-02

- **Ubuntu Gateways: Windows / laptop clients.** A gateway's **Clients** tab can now hand individual people a WireGuard
  VPN straight into the gateway. **Add client** generates the key pair on the server (TikManager keeps only the public
  key), builds the config, and lets you download it **once** (install it in the WireGuard app). By default the client
  reaches the gateway's overlay; you can add more subnets or choose a **full tunnel**. The gateway's agent adds the peer
  on its next check-in; **Remove** drops it. The private key is destroyed as soon as the config is downloaded (or after
  7 days). Manual updated.

## 4.20.0-beta.20 - 2026-12-02

- **Ubuntu Gateways: build tunnels to remote routers.** A gateway's **Tunnels** tab now has **Build a tunnel** — pick an
  adopted RouterOS-7 router (and optionally the LAN subnets behind it), and TikManager gives it a `/32` on the gateway's
  overlay, configures the **router end live over its API** (WireGuard interface, peer dialing the gateway's public
  endpoint, routes and firewall rules), and hands the **gateway end** to the gateway's agent. This is the way to reach a
  remote site through the gateway instead of attaching IPsec to the client's firewall. Everything on the router is
  tagged `TikManager GW #<id>`, so **Remove** / **Delete** take out exactly what was added (the router is backed up
  first). Tunnel health is polled; the list refreshes while a tunnel is applying. Manual updated.

## 4.20.0-beta.19 - 2026-12-02

- **Ubuntu Gateways (new, under Devices).** You can now stand up a small **Ubuntu box at a client site** that
  TikManager manages over WireGuard, so you can build the "good" WireGuard tunnels from that gateway to remote routers
  (and to Windows clients) instead of attaching IPsec to the client's existing firewall. **Devices > Ubuntu Gateways**
  lists them; **Build a gateway** creates one for a client and shows a one-line installer
  (`curl … | sudo bash -s -- --server … --key …`) to run on the box. The box's agent installs WireGuard, generates its
  keys **locally** (private keys never leave it), and registers; you then **Approve** it, and TikManager allocates its
  management `/32`, carves it an overlay subnet (e.g. `10.10.0.0/24`), and manages it. Each gateway has its own page
  (system health, management-tunnel status, Tunnels, Clients, a Setup guide, and Settings). The gateway↔router tunnel
  builder, Windows-client VPNs and the diagrammed setup guide land in the next updates. Manual updated.

## 4.20.0-beta.18 - 2026-12-02

- **Fleet-wide WiFi view.** A new **Monitoring > WiFi** page rolls up wireless across the whole fleet: total connected
  **clients**, **radios (APs)** serving them, and clients on a **weak signal** (below −75 dBm), with every access point
  (router, SSID, band, channel, client count) and a breakdown **by SSID**. Summarised from each AP every ~12 minutes
  (only routers that actually have radios are polled). The per-router **Wireless** tab stays the live view.
- **Guest access (Hotspot / User Manager).** A router running a Hotspot now shows a **Guest access** card on its
  **Network** tab - how many guests are connected right now (address, MAC, uptime) and, if it runs User Manager, how
  many accounts it holds. Read live. Manual updated for both.

## 4.20.0-beta.17 - 2026-12-02

- **My dashboard: free-placement grid.** The widget board is now a true 12-column grid you can lay out however you
  like - **drag any widget to any cell**, set its **width *and* height**, and leave gaps wherever you want. Widgets
  never overlap: drop one where another sits and the rest shuffle down. Existing layouts migrate automatically. (Each
  widget's cell is positioned from JavaScript, keeping the strict CSP intact; on phones the grid stacks to one column.)

## 4.20.0-beta.16 - 2026-12-02

- **Bandwidth (queues).** A router's **Network** tab now shows a **Bandwidth (queues)** card when it has simple queues -
  each queue's target, its upload / download limits and the current rate (read live).
- **Dashboard polish:** the Overview no longer repeats **Hardware lifecycle** (Fleet health already summarises it);
  fixed the missing gap between the KPI tiles and the widgets below; the dashboard tabs and card titles are bolder.
- **My dashboard:** **Edit layout** is now instant (it renders from cached data and loads only the boards it's
  missing, in the background, instead of re-fetching everything first). Widgets can also be sized down to a **quarter**
  width, so you can fit more across a row.

## 4.20.0-beta.15 - 2026-12-02

- **Fix: the one-click Upgrade button could fail when GitHub's API was briefly rate-limited.** The updater's
  "is this the newest beta?" check parsed the GitHub tags response without guarding against an empty / non-array reply,
  so a rate-limited or hiccuping API crashed the whole upgrade (a `JSONDecodeError`), leaving the install on its old
  version with no visible reason. `self-update.sh` now stops paging gracefully on a bad response and treats the
  redundant newest-beta check as advisory when GitHub can't be read (the web app has already validated the version).
  Upgrading by hand was never affected.
- **Dashboard KPI tiles:** shorter, with the label beside the number instead of under it, and the stray connector
  bracket removed.

## 4.20.0-beta.14 - 2026-12-02

- **Cloud & DNS card.** The router page **Overview** now shows a **Cloud & DNS** card: the router's MikroTik Cloud
  dynamic-DNS name and public address, any **Back To Home** users, and its DNS servers, cache and whether it answers
  DNS for the LAN - a quick look at a site's remote-access name and DNS. Read live (`/ip/cloud`, `/ip/dns`).
- **Fix:** the Cellular page's fleet card had reused the name `lteCard`, which clobbered the per-router **LTE signal**
  card on the Overview tab (introduced in beta.9). Renamed the fleet function; the per-router card works again.

## 4.20.0-beta.13 - 2026-12-02

- **VRRP (gateway high-availability) monitoring.** When a router runs VRRP, its router page **Network** tab now shows a
  **High availability (VRRP)** card with each instance's interface, VRID, priority and role (master / backup), read
  every ten minutes. An **invalid** or **down** instance - meaning the failover isn't protecting that gateway - is
  flagged, and a new **vrrp** alert fires when one goes bad. SimRouter grows a VRRP pair for the demo. Manual updated.

## 4.20.0-beta.12 - 2026-12-02

- **Fleet firewall exposure audit.** A new **Firewall exposure** card on Security > Vulnerabilities checks every
  router's management services and input firewall (every 30 minutes) and flags what looks open: a management service
  (**Winbox, SSH, API, WebFig, Telnet, FTP**) left with no source restriction on `/ip service`, or an **input chain
  with no catch-all drop** so traffic to the router is accepted by default. High-risk findings are called out and a new
  **firewall** alert fires when one appears. SimRouter grows demo exposure. Manual updated.

## 4.20.0-beta.11 - 2026-12-01

- **Container inventory.** TikManager now lists any **RouterOS 7 containers** running across the fleet, on a new
  **Containers** card on Security > Vulnerabilities - the router, container name and image, its interface and whether
  it's running (read every 15 minutes). Containers run real software on the router, so this is a quick way to see where
  they're in use and spot one you didn't expect. SimRouter grows a couple of demo containers. Manual updated.

## 4.20.0-beta.10 - 2026-12-01

- **PoE power-cycle.** A port that's powering a device over PoE now has a **⟳ Power-cycle** action on the router's
  **Ports** tab - in the port table and in the editor when you select the port - that briefly cuts power to reboot the
  attached device (a camera, access point or phone) without a site visit. It's audited and permission-gated exactly
  like a reboot (technicians who can change configuration, or client users with the Troubleshoot role). Manual updated.

## 4.20.0-beta.9 - 2026-12-01

- **LTE / cellular monitoring.** A new **Monitoring > Cellular** page lists every LTE link across the fleet, weakest
  signal first, read every ten minutes from each router that has a cellular interface - operator, radio technology and
  band, the signal numbers (RSRP / RSRQ / SINR) with a strength meter, and whether the link is up and registered. Weak
  or unregistered links are flagged, the Network dashboard gains a **Weak cellular** tile, and a new **cellular** alert
  (Monitoring > Alerts) fires when a link's signal goes bad or it drops off the network - important where LTE is a
  site's primary or failover internet. SimRouter grows a cellular interface for the demo. Manual updated.

## 4.20.0-beta.8 - 2026-12-01

- **Certificate expiry monitoring.** TikManager now reads the certificates on every router (hourly) and shows them on
  **Security > Vulnerabilities** in a new **Certificates** card - soonest expiry first, with expired and
  about-to-expire ones flagged in red. A certificate the router *presents* (HTTPS / WebFig, SSTP, hotspot, OpenVPN)
  that lapses breaks that access, so there's a new **certificate** alert (Monitoring > Alerts) that warns a set number
  of days before one expires (default 14). Trust-only certificates are shown greyed and don't alert. Manual updated.

## 4.20.0-beta.7 - 2026-12-01

- **MikroTik's own documentation in the Help Center.** A new **MikroTik docs** tab brings help.mikrotik.com's
  RouterOS documentation inside TikManager - search every topic and read it in place, with images and formatting,
  without leaving for a browser. It pulls a searchable index (RouterOS, RouterOS knowledge base, Quick Guides,
  General guides, SwOS) from MikroTik's Confluence REST API, kept current by **Refresh from MikroTik** (admins) and a
  daily background refresh. Page bodies are fetched on demand and sanitised to a safe allow-list; images are proxied
  so they load under the strict CSP, and every page keeps a **View on MikroTik** link to the original. Technician-only
  (`mikrotikdocs.py`, `/api/mikrotik-docs`); client users don't see it. **Manual** updated to document the new tab.

## 4.20.0-beta.6 - 2026-12-01

- **Community script library: optionally include `eworm-de/routeros-scripts`.** A checkbox at the top of the
  Community library folds in the well-known external eworm-de RouterOS script framework (GPL-3.0) alongside the scripts
  shared by other TikManager users. Its entries are marked with an **eworm** tag and labelled on import, and because
  they come straight from that project (not TikManager-reviewed), the full script and its "read these lines" warnings
  are shown before you import - importing still only copies a script into your own list, it never runs anything. The
  listing stays snappy (eworm's file names fill the browse list; each script's body is fetched only when you open it),
  and the source is cached for an hour like the main library.
- **Manual:** brought the in-app Manual up to date - the Dashboard page now documents **My dashboard** and the Overview
  fleet-health / links-down / lifecycle widgets, and **Tasks & scripts** documents the Community library and the eworm
  option.

## 4.20.0-beta.5 - 2026-12-01

- **My dashboard: a per-user, drag-and-drop widget grid.** A new first Dashboard tab, "My dashboard", that each
  person arranges themselves. Click **Edit layout** to drag widgets to reorder, cycle their width (third / half /
  full), remove them, or **+ Add widget** from a catalog spanning every board - fleet counts, Fleet health, Internet
  links down, Hardware lifecycle, offline routers, recent events, plus network / security / maintenance cards. The
  layout is saved per user (server-side, so it follows you across devices) and respects the customer filter and
  tech-only gating. Widgets reuse the existing dashboard pieces, so the preset boards stay the single source of truth.

## 4.20.0-beta.4 - 2026-12-01

- **Strict-CSP cleanup: the last inline `style=` attributes are gone.** TikManager ships a deliberately strict Content
  Security Policy (`style-src 'self'`, no `'unsafe-inline'`), so any HTML `style="…"` attribute is blocked by the
  browser and logs an *"Applying inline style violates … 'style-src 'self''"* console error. Four such attributes
  remained - three in the **Adopt routers** dialog and one in the **IP-address detail** dialog (the "Recent events"
  heading) - all of them small top/bottom-margin nudges. They now use CSS classes (`.dlg-subhead`, `.dlg-subhead-gap`,
  `.ipd-events-head` in `styles.css`), matching the existing pattern where widths are applied from JS rather than inline.
  Same spacing as before, in both light and dark themes; the console errors those dialogs produced are gone, and the CSP
  stays exactly as strict. No behaviour or data changes.

## 4.20.0-beta.3 - 2026-12-01

- **Dashboard polish (mockup pass 2).** Three tweaks toward the mockup: the UI now uses **Inter** (bundled locally at
  `static/fonts/inter.woff2`, served same-origin so the strict CSP is unchanged - no Google Fonts call); the top KPI
  tiles are **more compact** (less padding, smaller value/icon); and the dashboard tabs (Overview/Network/Security/
  Maintenance) now sit **under the title, left-aligned, as an underline tab bar** instead of a boxed control on the right.

## 4.20.0-beta.2 - 2026-12-01

- **Dashboard: "Internet links down" alert card.** The links-down card now reads as an alert - a red left accent, a
  red warning-triangle header icon, a "N links" count pill, and a red status dot before each router - so a link outage
  stands out next to the Fleet health card. Same table, clearer at a glance; both themes. (Matches the mockup's red
  alert-card treatment.)

## 4.20.0-beta.1 - 2026-12-01

- **Dashboard: Fleet health card.** The Overview now leads with a fleet-health bar - one glance shows how many routers are
  online as a green/red proportion bar ("12 of 13 online"), pairing with "Internet links down" in a two-column row. Below
  it a "Lifecycle summary" gives two mini-tiles - discontinued models (amber when any) and devices over 5 years old - each
  jumping to the Hardware lifecycle table. Matches the mockup's right-column widget, both themes. (Bar widths are set from
  JS, since the security policy blocks inline styles.)

## 4.19.0-beta.3 - 2026-12-01

- **Visual refresh: consistency sweep.** The icon chips and card-header icons now apply across the whole app, not just the
  dashboard: after every render, metric tiles get a status icon chip and card headers get a title icon, picked the same
  way. So the Upgrades, Security, Health, Diagnostics, Tunnels and router pages match the dashboard. (The custom health
  "category" tiles keep their own look; a card or tile can opt out with a `no-ic` class.)

## 4.19.0-beta.2 - 2026-12-01

- **Visual refresh: card-header icons.** Dashboard cards now show a small accent-tinted icon next to their title, chosen
  from the title - a download glyph for upgrade/firmware cards, an alert for "...down/failed/problems", layers for
  hardware/discontinued, a shield for security, an activity pulse for latency/health, and a list glyph otherwise - so the
  dashboard reads at a glance and matches the mockup's icon+title headers.

## 4.19.0-beta.1 - 2026-12-01

- **Visual refresh (light and dark).** A tasteful polish across the app: metric tiles now carry a soft, colour-matched
  **icon chip** (a check, warning, alert or activity glyph by status) next to a bigger value, cards and tiles have gentle
  depth - including in **dark mode**, which was flat before - and a subtle lift on hover. The header uses a clean hairline
  instead of a shadow band, segmented toggles (time ranges, uptime source, Coverage/Recent changes) show the active
  choice as a solid accent chip, and cards, controls and tables are a touch softer and rounder. All theme-token based, so
  it follows the chosen accent and both light/dark modes.

## 4.18.0-beta.1 - 2026-12-01

- **MPLS Core: auto-address the backbone.** The MPLS Core wizard can now address the backbone for you instead of requiring
  the core-facing links to be pre-addressed. Turn on **Auto-address the backbone** and give a **backbone subnet** (e.g.
  10.254.0.0/24); the wizard assigns each router a host address in it on its first core interface, so OSPF adjacency forms
  without you touching the links. (This assumes all core routers share one L2 segment - a core switch or VLAN.) The core
  status page shows the subnet and each router's assigned backbone IP. Leaving it off keeps the original behaviour (you've
  already addressed the links). Still experimental - test on a lab first.

## 4.17.0-beta.1 - 2026-12-01

- **Dual-WAN: load-balancing (PCC) mode.** The Dual-WAN wizard now offers **Load-balance** alongside Failover. In
  load-balance mode, new connections from the LAN are split across both WANs by a **per-connection classifier** - each
  connection stays on one WAN (so sessions don't break mid-stream), replies return the same way, and if one WAN's gateway
  stops responding its share moves to the other. Pick the mode, give each WAN its interface + gateway, and the **LAN
  interface** whose traffic to split; the wizard adds the NAT masquerade, the mangle marking rules and two routing tables,
  all tagged for clean removal, with the router backed up first. Failover mode is unchanged.
  **Experimental:** PCC assumes a standard inside/outside layout and even 2-way split; verify on a non-production router.

## 4.16.0-beta.1 - 2026-12-01

- **Backups: a fleet-wide "Recent changes" feed - what changed on which router, and when.** The Backups page gets a
  **Coverage / Recent changes** toggle. *Recent changes* lists every configuration change across all your routers,
  newest first (each saved version is one change), with the **+added / -removed** line counts, what triggered it
  (nightly, a manual backup, or "before a firewall change", with who did it), and a link to the router. **What changed**
  opens the exact diff (green added, red removed) and **View** shows the whole config; filter by **period** (7 days to a
  year) and by router. It reuses the nightly `.rsc` exports already captured - no new data collection - so you get an
  at-a-glance change log for the whole fleet, and viewing a config still needs the Backups permission.

## 4.15.0-beta.1 - 2026-12-01

- **New wizard: Dual-WAN failover - experimental.** A Router Wizard card that sets up failover between two internet
  uplinks on a single router. The primary is preferred; traffic moves to the secondary when the primary's internet is
  **actually down** - not just when the cable drops - and back when it recovers. It uses RouterOS recursive routing: a
  /32 route sends each WAN's **monitor host** (a reliable public IP, e.g. 8.8.8.8 and 1.1.1.1) out that WAN, and two
  recursive default routes (primary distance 1, secondary distance 2) each ping their monitor, so a WAN that can't reach
  the internet drops out even with its link up. A NAT masquerade is added on each WAN. Pick the router, give each WAN its
  interface + gateway (ISP next hop) + a different monitor IP; the router is backed up first and everything is tagged
  `TikManager Dual-WAN #<id>` for clean removal. The status page shows which uplink is carrying traffic.
  **Experimental:** it assumes a standard two-gateway setup, adds no inbound policy routing per WAN, and is failover, not
  load balancing - verify on a non-production router first.

## 4.14.0-beta.2 - 2026-12-01

- **New wizard: MPLS Core - experimental**, and VPLS can now ride it. A second Router Wizard card builds an **OSPF
  area-0 + LDP backbone** across several of a client's routers: each member gets a loopback (its OSPF router-id and LDP
  transport), OSPF advertises the loopbacks and forms adjacency on the core-facing interfaces you list, and LDP runs on
  the same interfaces - so **any two members can carry a VPLS even when they aren't directly linked** (multi-hop), not
  just a directly-cabled pair. Each router is backed up first; everything is tagged `TikManager MPLS-Core #<id>` for
  clean removal; the status page shows live OSPF/LDP neighbour counts per router.
- The **MPLS (VPLS)** wizard now has an **"MPLS core"** option: attach a circuit to a core and it skips its own
  loopback/transit/LDP (the core provides them) - you just pick two member routers and the LAN bridge at each end. A core
  that a VPLS circuit is riding can't be disabled or deleted until the circuit is removed.
  **Experimental:** the core-facing links must already be IP-addressed and reach each other (this adds the OSPF+LDP
  control plane, not the link addressing); verify on a lab before production.

## 4.14.0-beta.1 - 2026-12-01

- **New wizard: MPLS (VPLS) - experimental.** A new card in the Router Wizard builds an **L2 VPLS pseudowire** between
  two of a client's MikroTik routers, stretching one LAN (a bridge's L2 domain) from site A to site B over MPLS. Pick the
  two routers, the interface on each that faces the other site, and the LAN bridge to extend; the wizard sets up a
  loopback (the LDP transport/LSR id), a transit /30 across the link, MPLS LDP on the transit interface, the VPLS
  interface to the far loopback, and bridges it into the chosen LAN - on both routers, each object tagged
  `TikManager MPLS #<id>` for clean removal, with a backup of each router taken first. Like the other builders it has
  Save draft / Save & apply / Re-apply / Disable / Delete, and shows live LDP-neighbour and VPLS state.
  **Experimental:** MPLS is sensitive to the wider topology and RouterOS version, and the two routers must share a link
  on the chosen interfaces (this builds a point-to-point transit, not a routed multi-hop core) - verify on a lab or
  non-production pair before using it in production.

## 4.13.3 - 2026-12-01

- **Uptime (TikManager source): a management-tunnel blip no longer counts as the router going down.** The bar was still
  showing amber "partial" blocks for brief unreachable moments (often just a slow management poll) even though the router
  never restarted. It now counts a gap as real downtime only if the router **actually rebooted** across it (its system
  uptime reset - a `rebooted` event). If the router stayed up the whole time, the blip was only the management tunnel
  being momentarily unreachable, not an outage, so it's not shown. A router that never went down now reads a solid green
  bar. (Latency Target still answers "was the router reaching the internet" on its own.)

## 4.13.2 - 2026-12-01

- **Uptime (TikManager source): a healthy router reads solid green, no stray "no-data".** 4.13.1 decided "up" only from
  stored poll samples, but the hourly rollup has gaps (e.g. right after a TikManager restart/upgrade), so a router that
  never went down could show grey "no-data" blocks. It now also trusts the flap-damped online/offline timeline: a slice
  where the router was online with no recorded outage is **up**, sample or not. Grey "no-data" is reserved for time
  **before the router was adopted**. A continuously-online router now shows a full green bar.

## 4.13.1 - 2026-12-01

- **Uptime (TikManager source) is now evidence-based - no more invented outages.** The TikManager view used to infer the
  whole timeline from online/offline events, so a slow or stale management poll could paint the bar red even when the
  router never went down. It now works from evidence: a slice counts **up** only where we actually polled the router (we
  reached it, so the tunnel was up); **down** only across a recorded, sustained outage we genuinely couldn't poll through;
  and **nodata** (grey) for any gap we can't attribute - never a guessed outage. A healthy, continuously-polled router now
  reads **100%**, matching the router's own tunnel counters in Winbox, instead of an invented figure like 82%. (Latency
  Target - the default - is unchanged.)

## 4.13.0 - 2026-12-01

- **Choose which log topics each router forwards - stop the "info" firehose.** A router's **Logs** tab now has a
  **Forwarded to TikManager** control: tick the RouterOS log topics it sends up the tunnel. On a busy router **info** is a
  firehose (every firewall `log=yes` hit, DHCP and more) and can be *megabits a second* of continuous tunnel traffic, so
  the new default for freshly-adopted routers forwards only **warning / error / critical**. Untick **info** on an existing
  router and click **Apply** and it's changed live - no need to re-run the adoption command. (The default is also settable
  with `TM_SYSLOG_TOPICS`.) Techs with write access only; applies to the router over its API, and is audited.

## 4.12.6 - 2026-12-01

- **Uptime (TikManager source): short management-poll blips no longer count as outages, retroactively.** The TikManager
  view is built from recorded online/offline events, and until the flap damping in 4.12.4, a single slow or busy tunnel
  poll logged a brief "offline" that the bar counted as real downtime - so a router that never actually went down could
  show a low uptime %. The bar and the % now **ignore any down episode shorter than three minutes** (the same threshold
  the poller uses), so those transient blips drop out of the history immediately instead of waiting a month to age out.
  A real outage of three minutes or more still shows. (Latency Target is unaffected - it was already independent of the
  management poll.)

## 4.12.5 - 2026-12-01

- **Uptime: the Latency Target default now actually applies.** A browser that had used the Uptime source toggle before
  Latency Target became the default kept showing the old TikManager view (the choice was remembered). The remembered
  setting is reset once, so every browser now opens on Latency Target; deliberately switching to TikManager is still
  remembered.

## 4.12.4 - 2026-12-01

- **Uptime: "Latency Target" is the default view now, and fewer false outages.** The Uptime bar defaults to the
  **Latency Target** source - whether the router itself reached its ping target - instead of TikManager's management-poll
  reachability, because it reflects the router actually working (the toggle label is clearer too). And the poller now
  waits for **three consecutive failed polls** (about three minutes) before marking a router offline, so a single slow or
  busy poll over the tunnel no longer shows as downtime on the TikManager view. (Outages already recorded still show until
  they age out - switch to Latency Target to see the real history right away.)

## 4.12.3 - 2026-12-01

- **Uptime bar: choose the source, so you're not shown outages that aren't real.** Every router's **Uptime** bar now has
  a **TikManager / Latency** toggle. **TikManager** (the existing view) is whether TikManager could reach the router over
  its management tunnel; **Latency** is whether the router itself was reaching its ping target - its internet - from the
  latency/loss it reports, so a slow or busy management poll no longer reads as the router going down. Pick whichever you
  trust; your choice is remembered. (A router with no internet ping target, like an L2 switch, has no Latency data and
  says so.) Also fixed the TikManager view counting a router as down before its first recorded online/offline event (a
  freshly-adopted router, or one whose old events had aged out) - it's treated as up now unless an outage was recorded.

## 4.12.2 - 2026-12-01

- **Client roles are easier to find, and the update tour explains them.** The **Client roles** card now sits at the
  **top** of **Clients & users › Clients** - before it was below the client list, so on a long list you had to scroll
  past every client to reach it. The **What's new** tour (which had fallen behind) now covers the 4.12 release - custom
  client roles, clients seeing their own VPN tunnels, and the Reboot button - with a screenshot and a **Show me** link
  straight to the right page, and the changelog points to the correct location. Also fixed a Content-Security-Policy
  warning from an inline style in the roles table.

## 4.12.1 - 2026-12-01

- **Fixed: new features could stay hidden after an update until a hard refresh.** Because TikManager is a single-page
  app, a browser could keep running the old `app.js` after an update (so, for example, the new **Client roles** card
  didn't appear on **Clients & users › Clients** until a forced reload). The page now tags its scripts and styles with
  the running version, so an update always loads the fresh page on the next normal reload. *(If you're on 4.12.0 now and
  don't see Client roles, one hard refresh - Ctrl+Shift+R - fixes it; from 4.12.1 on it's automatic.)*

## 4.12.0 - 2026-12-01

- **Custom client roles.** Client users were only ever **Admin** or **Viewer**. You can now define your own client roles
  in **Clients & users › Clients** (the **Client roles** card at the top of that page) by ticking client permissions, and
  assign any of them per client user - so a user
  can do basic troubleshooting without being able to change router configuration. The permissions are **Troubleshoot**
  (reboot, read-only Winbox, see the Tunnels page, diagnostics), **Config** (full Winbox - only where that client's
  Winbox switch is Full), **VPN** (manage site-to-site VPNs - only where VPN is on for the client), and **Users** (invite
  and manage their own organization's users). The per-client Winbox / VPN switches stay the ceiling; a role grants within
  it. Built-in **Admin** (all) and **Viewer** (none) are unchanged, so existing users keep exactly what they had. A client
  user who can invite others can only grant a role no broader than their own.

## 4.11.0-beta.1 - 2026-11-30

- **Client admins can see VPN tunnels.** A client's own admin accounts can now open the **Monitoring › Tunnels** page
  (live WireGuard bandwidth of each of their routers' link to TikManager, scoped to their own routers) and the
  read-only **VPNs** view (the site-to-site and other VPNs found on their routers). Seeing VPNs needs only an admin
  account; **creating or changing** site-to-site VPNs still requires the per-client *"Client admins: site-to-site VPNs"*
  switch (Admin › Clients). Client viewers see neither.
- **Reboot a router.** The router page has a **Reboot router** button for technicians (who can change configuration)
  and for any client admin (their own routers). It asks for confirmation, is audited, and a reboot started this way is
  recorded as *requested* so it is no longer reported as an unexpected restart (no false "restarted unexpectedly"
  alert). Client reboots are rate-limited.

- **IPAM: DHCP pools on the block map.** A subnet's DHCP pool range is now drawn on the visual IP map - the addresses
  inside the pool are outlined so you can see at a glance which part of the subnet the DHCP server hands out, with a
  **DHCP pool** entry added to the map legend. Router-synced pools fill this in automatically on the next sync.
- **IPAM: define a DHCP pool by hand.** The subnet edit dialog now has **DHCP pool start / end** fields, so you can
  record the pool range on a subnet that wasn't imported from a router (or correct one) and have it show on the map.
  Leaving them blank clears a hand-set range; the range must sit inside the subnet.
- **IPAM: faster address entry.** Adding an address to a subnet now pre-fills the first three octets from the subnet
  (e.g. `10.1.20.`) and drops the cursor at the end, so you only type the last octet.
- **Dev: the simulated-Winbox stand-in no longer crashes a second dev instance.** If its port is already taken, dev mode
  now skips the optional stand-in instead of failing to start.

## 4.9.0-beta.4 - 2026-11-27

- **Removed the hybrid test lab.** The per-device simulator flag, the "Seed demo fleet" seeder, the dev-only **TikLab**
  Admin section, the `deploy/chr-lab.sh` / `deploy/CHR-TESTLAB.md` CHR setup, and the `/api/dev/lab`,
  `/api/dev/seed-fleet` and `/api/dev/clear-sims` endpoints are all gone. Dev mode's simulator is back to its original
  all-or-nothing behaviour. The upgrade self-heal and diagnostics bundle from beta.3 are kept.

## 4.9.0-beta.3 - 2026-11-27

- **Upgrades no longer show a false "update failure" when a router just comes back slowly.** A big router behind a
  tunnel can take longer than the wait window to answer after a RouterOS install; the job was then marked failed even
  though the router returned fine on the new version, and the scary note stuck until someone cleared it by hand. A new
  reconcile pass now watches for this: when a device from a "didn't come back" failure polls back online **on the target
  version**, the job self-heals to *done* ("came back late"), the device event and ConnectWise ticket are corrected, and
  — if the job also wanted RouterBOARD firmware and it's still behind — the firmware step is re-queued so it isn't left
  stranded (unless too much time has passed, in which case it's just flagged for the operator). The real danger (a router
  that never comes back) still fails as before. The RouterOS and firmware **wait windows are now adjustable** on the
  Upgrades page (`upgrade_install_wait_min` / `upgrade_back_wait_min`) for slow boards or slow tunnels.
- **Diagnostics bundle (router page → "Diagnostics bundle…", technicians).** A scrubbed support bundle a tech can send
  in instead of a screenshot — which leaks the public WAN IP, serial and site name. Built on an **allowlist** (only
  known-safe, useful fields), it keeps what's needed to debug — model, board, versions, the upgrade timeline and device
  events — and **drops** every public/WAN/tunnel IP, MAC and key. Names, serials and keys become **stable one-way
  hashes** (`router-7f3a2c`), so the same router reads the same across a bundle and across repeat submissions ("it
  happened again") without anyone learning which router it is. Review it on screen, then copy or download the JSON.

## 4.8.2 - 2026-11-25

- **Port diagram: renamed ports show their number again.** A port renamed with a text suffix (e.g. `ether1-gateway`,
  `sfp1-slave-local`) was drawn with its whole name inside the tile, which overflowed and wrapped into the row below.
  Each tile now shows just the port number, and any label without a number is clipped rather than wrapped.
- **Ports tab no longer auto-refreshes under you.** The router page's 30-second refresh rebuilt the Ports tab,
  wiping a port selection, a half-set VLAN change or the scroll position. It's now paused while the Ports tab is open
  (as it already was for Remote access); use the **Refresh** button when you want fresh data.

## 4.8.1 - 2026-11-25

- **Port diagram: "Disabled" and "No link" ports no longer look the same.** On a router's Ports tab, disabled ports
  are now drawn with a diagonal hatch instead of a flat grey fill, so they read as distinct from unconnected ("No
  link") ports in both light and dark themes — the two fill colours were nearly identical before.

## 4.8.0 - 2026-11-24

- **Sign in with any OpenID Connect provider (Pocket ID, Authentik, Keycloak, Okta, Google…).** Alongside — or
  instead of — Microsoft, you can now point TikManager at any standards-compliant OIDC identity provider. Set the
  issuer, client ID and secret in **Admin → Settings → Single sign-on (OIDC)**; staff then sign in with the new
  button (still gated by the technician email-domain allowlist), and client users can be set to OIDC sign-in,
  domain-locked, when "Client OIDC sign-in" is on. Microsoft and OIDC can both be configured at once. The ID token's
  **signature is verified against the provider's published keys (RS256/JWKS)** on top of the issuer, audience, nonce,
  expiry and email-verified checks — stdlib only, no new dependencies.
- **Manage routers without a TikManager WireGuard tunnel.** If your routers are already reachable over your own
  overlay (Netbird, Tailscale, a routed WAN), you can now manage them there instead of building a TikManager tunnel.
  Set **this server's overlay IP** in Admin → Settings, then on **Adopt routers** either run the new *"over your own
  network"* command on a router (it registers over the overlay and TikManager reaches it at the address it comes
  from), or **add one by its address** with a one-time admin login (TikManager sets up its own API user and forgets
  the login). Direct routers get the same controller-only hardening — the `tikmanager` API user and web service are
  locked to the controller's overlay IP — just no WireGuard. Everything works except the WireGuard-only features
  (tunnel bandwidth, the WireGuard Builder). The controller must be able to reach the router back over your overlay.

## 4.6.0 - 2026-11-24

- **Edit any user.** The Users screen gains an **Edit** button on every user (technicians): change their **name** and
  **role**, and for a client user the **clients** they can see and their **sign-in method** - all in one dialog. (The
  role could only be changed for technicians, on Admin > Technicians, before.)
- **One client login can span several clients.** A client user can be assigned to **more than one client**; they then
  get the same top-bar **Customer picker** staff have (limited to their own clients, plus "All my clients"), and every
  page, dashboard and count follows the picked client. Picking a client that isn't theirs does nothing - they can only
  ever see their assigned clients.
- **Microsoft-only sign-in is now visible and changeable.** The Microsoft sign-in box makes a user **Microsoft-only**:
  no password or authenticator, Microsoft handles MFA, locked to their email domain - and a user set up for a password
  is refused Microsoft sign-in (and vice-versa). The Users table now shows a **Microsoft** marker for those users, and
  Edit can switch a user between Microsoft-only and password + authenticator (switching to password sends a fresh setup
  link). Microsoft sign-in for clients still needs *Client Microsoft sign-in* turned on in Admin > Settings.

## 4.5.1 - 2026-11-17

- **Fix: upgrades failed on large databases ("Couldn't back up the database - not installed").** The pre-upgrade
  database backup used SQLite's `serialize()`, which has to hold the whole database in one chunk and refuses past ~2 GB
  (`unable to serialize 'main'`) - so once a server's logs/flows pushed the database over that size, every "Upgrade now"
  failed at the backup step. The backup now uses SQLite's online-backup API, copying the database page by page with
  bounded memory and no size limit (still a consistent snapshot taken by the service's own user and streamed to the
  root-only backup folder, so the updater's security model is unchanged). The failure message now also includes the
  real reason when a backup can't be made. If your server is already over the limit, the broken backup runs before the
  fix installs, so run the fixed updater once by hand as root -
  `curl -fsSL https://raw.githubusercontent.com/astukestarr/tikmanager/v4.5.1/deploy/self-update.sh -o /tmp/tm-su.sh && sudo bash /tmp/tm-su.sh latest` -
  and the button works normally afterwards.
- **"Input firewall has no catch-all drop" now suggests the actual RouterOS command.** The Router health finding used to
  describe the fix in prose only; it now spells out the command to run -
  `/ip firewall filter add chain=input action=drop in-interface-list=!LAN comment="drop all not coming from LAN"` -
  with a reminder to first accept established/related traffic and TikManager's tunnel, and to have an interface list
  named `LAN` holding your LAN ports, so the drop doesn't lock out management.
- **Clearer empty device lists.** When you select a customer who has no managed devices (for example a client synced
  from ConnectWise who has no MikroTiks), the device list now says plainly *"<Customer> has no managed devices yet"*
  with a hint to use **Adopt devices**, instead of the generic "No devices match" that read like a filter problem. The
  "No devices match" message is still used when your own filters or search exclude everything. Same on the Access
  points / Routers / Switches pages.
- **DHCP clients table is colour-coded for readability.** Host names are bold to anchor each row, the type shows as a
  **Static** (blue) / **Dynamic** (grey) badge, a bound lease's status is green, and the Expires time turns amber under
  30 minutes and red under 5, so a wide row reads at a glance. Subtle zebra striping and a row highlight on hover, all
  from the theme palette so it follows light/dark and the accent themes. The lease-expiry column header now reads
  **Expires**.

## 4.5.1-beta.5 - 2026-11-17

- **Fix: upgrades failed on large databases ("Couldn't back up the database - not installed").** The pre-upgrade
  database backup used SQLite's `serialize()`, which has to hold the whole database in one chunk and refuses past ~2 GB
  (`unable to serialize 'main'`) - so once a server's logs/flows pushed the database over that size, every "Upgrade now"
  failed at the backup step. The backup now uses SQLite's online-backup API, copying the database page by page with
  bounded memory and no size limit (still a consistent snapshot taken by the service's own user and streamed to the
  root-only backup folder, so the updater's security model is unchanged). The failure message now also includes the
  real reason when a backup can't be made.

## 4.5.1-beta.4 - 2026-11-17

- **"Input firewall has no catch-all drop" now suggests the actual RouterOS command.** The Router health finding used to
  describe the fix in prose only; it now spells out the command to run -
  `/ip firewall filter add chain=input action=drop in-interface-list=!LAN comment="drop all not coming from LAN"` -
  with a reminder to first accept established/related traffic and TikManager's tunnel, and to have an interface list
  named `LAN` holding your LAN ports, so the drop doesn't lock out management.

## 4.5.1-beta.3 - 2026-11-10

- **Clearer empty device lists.** When you select a customer who has no managed devices (for example a client synced
  from ConnectWise who has no MikroTiks), the device list now says plainly *"<Customer> has no managed devices yet"*
  with a hint to use **Adopt devices**, instead of the generic "No devices match" that read like a filter problem. The
  "No devices match" message is still used when your own filters or search exclude everything. Same on the Access
  points / Routers / Switches pages ("…has no managed access points yet", etc.).

## 4.5.1-beta.2 - 2026-11-09

- DHCP clients: the lease-expiry column header now reads **Expires** (was "Expires after").

## 4.5.1-beta.1 - 2026-11-09

- **DHCP clients table is colour-coded for readability.** Host names are bold to anchor each row, the type shows as a
  **Static** (blue) / **Dynamic** (grey) badge, a bound lease's status is green, and the Expires-after time turns amber
  under 30 minutes and red under 5, so a wide row reads at a glance. Subtle zebra striping and a row highlight on hover.
  All from the theme palette, so it follows light/dark and the accent themes.

## 4.5.0 - 2026-11-09

A more capable DHCP clients table on each router's Network tab.

- **Make static.** Each dynamic lease gets a **Make static** button that reserves the IP on the router
  (`/ip/dhcp-server/lease make-static`, technician + write, audited).
- **Sortable columns.** Sort by any column - host, IP, MAC, status, type, last seen, expires. The chosen sort is kept,
  so the live re-read of the leases no longer bounces you back to IP order.
- **Expires-after column.** See when each lease expires at a glance.
- **Editable comment.** The Comment column is now editable - click it to set or change a lease's comment (written to
  the router, technician + write, audited). It opens in a small dialog, so the live re-read can't wipe a half-typed
  comment.
- **Fix:** the "Upgrade now" banner now opens the Updates & Security tab, not Settings.

## 4.4.0 - 2026-11-09

Server-drive and host-security visibility, plus a tidier Admin.

- **Server drive usage, shown graphically.** Admin > Settings > Log retention now draws a usage bar for the whole
  server drive - its total size, how much is used, and how much is free - above the TikManager data-folder breakdown,
  so you can see the headroom behind the retention windows at a glance (the bar turns amber past 75% and red past 90%).
- **Automatic security updates check.** Admin > Settings > About this installation shows whether the host installs
  security updates automatically (Debian/Ubuntu `unattended-upgrades`): **On**, **Off** (with the one command to turn
  it back on), or not applicable on non-APT hosts. Mirrors `deploy/check.sh` so the same check is visible in the UI.
- **New Admin tab: Updates & Security.** The **Version & updates** card (with its server/website security grades) and
  **Off-site backup** move out of the long Settings page into their own tab, so updates and security sit together.
- The Tunnels page heading now reads **TikManager Tunnels**.

## 4.3.0 - 2026-11-08

- **Off-site backup can write to the same destinations as log archiving.** Admin > Settings > Off-site backup now
  supports a **local folder / mounted drive**, **Amazon S3** (and any S3-compatible store - Backblaze B2, Wasabi,
  MinIO, Cloudflare R2, DigitalOcean Spaces), **Azure Blob Storage** and **Google Drive**, in addition to the existing
  FTPS/FTP and WebDAV - all standard-library, with the same passphrase encryption. (Off-site backup and log archiving
  now share one destination layer, so every destination works the same for both.)

## 4.2.0 - 2026-11-08

Long-term log retention, compliance archiving, and a live tunnel bandwidth page.

- **Log retention is now configurable, up to 90 days.** Admin > Settings > Log retention sets how long router logs
  (the Logs page) and traffic flows (the router Flows tab) are kept - 1 to 90 days each, up from a fixed 14 and 7. The
  card shows the data folder and database size and the current line/row counts, so you can see what logs cost.
- **Log archiving for long-term (compliance) retention.** Admin > Settings > Log archiving keeps logs and flows off
  this server for years: each completed calendar month is written as one compressed CSV on/after the 1st of the next
  month, kept forever by default (an optional months ceiling prunes old archives). Destinations: a local folder /
  mounted drive, Amazon S3 (and any S3-compatible store - Backblaze B2, Wasabi, MinIO, Cloudflare R2, DigitalOcean
  Spaces), Azure Blob Storage, Google Drive, FTPS/FTP and WebDAV - all standard-library (no extra packages), optionally
  encrypted with a passphrase. Local pruning is archive-aware: a completed month is always kept on the appliance until
  it has been safely archived, so a 31-day month is never lost even with a short retention window.
- **Live tunnel bandwidth page (Monitoring > Tunnels).** Every router's WireGuard tunnel to TikManager with its live
  up/down bandwidth (from the controller's per-peer counters), refreshed every few seconds: router, client, tunnel IP,
  handshake age, in/out rate, a sparkline and cumulative bytes, with fleet totals. Sortable, and it honours the global
  Customer selector.

## 4.2.0-beta.4 - 2026-11-08

- **Live tunnel bandwidth page.** A new **Monitoring > Tunnels** page lists every router's WireGuard tunnel to
  TikManager with its live up/down bandwidth, read from the controller's per-peer counters (`wg show`) and refreshed
  every few seconds. Each row shows the router, client, tunnel IP, handshake age, in/out rate, a short sparkline and
  the cumulative bytes each way; the header totals in/out across the whole fleet. Sortable by throughput, name or
  client, and it honours the global Customer selector. (Logs, flows, backups, polling and log archiving all ride these
  tunnels, so this shows the traffic they add.)

## 4.2.0-beta.3 - 2026-11-08

- **Log archiving for long-term (compliance) retention.** A new **Log archiving** panel on Admin > Settings keeps
  router logs and traffic flows off this server for years. Each completed calendar month is written as one compressed
  CSV on/after the 1st of the following month, and kept forever by default (an optional months ceiling prunes old
  archives). Destinations: a **local folder / mounted drive**, **Amazon S3** (and any S3-compatible store - Backblaze
  B2, Wasabi, MinIO, Cloudflare R2, DigitalOcean Spaces), **Azure Blob Storage** (SAS token or account key),
  **Google Drive** (service account), **FTPS/FTP** and **WebDAV** - all with standard-library HTTP (no extra packages),
  optionally encrypted with a passphrase. Local pruning is now **archive-aware**: a completed month is always kept on
  the appliance until it has been safely archived, so a 31-day month is never lost even with a short retention window.
- **Local log retention can now go up to 90 days** (was 30), for both router logs and flows.

## 4.2.0-beta.2 - 2026-11-08

- **Log retention card shows what logs cost.** The Log retention panel now shows the data folder size, the database
  size (where logs and flows live), and the current router-log line count and flow row count - so you can see the
  disk impact before raising a retention value.

## 4.2.0-beta.1 - 2026-11-08

- **Choose how long logs are kept (up to 30 days).** A new **Log retention** panel on Admin > Settings sets how many
  days of router syslog lines (the Logs page - logins, DHCP, firewall `log=yes` traffic) and Traffic Flow conversations
  (the router Flows tab) TikManager keeps - 1 to 30 days each, up from a fixed 14 and 7. The per-router safety caps now
  scale with the window, so a longer retention isn't quietly truncated for a normal router. Older data is still pruned
  hourly, and lowering a value frees space right away. Note: 30 days of Flows can use a lot of disk on a busy router -
  keep an eye on the Data folder size (About this installation).

## 4.1.5 - 2026-11-08

- **Admin tabs wrap on a phone.** In 4.1.4 the tab row scrolled sideways, so Settings (the last tab) was off-screen
  until you swiped. The tabs now wrap onto two rows instead, so every tab - including Settings - is visible without
  scrolling. Desktop is unchanged (one row).

## 4.1.4 - 2026-11-08

- **More mobile fixes.** The Admin tab row (Branding … Settings) was stretching the page wider than the screen on a
  phone - it now scrolls on its own. Wide form controls and long file paths on the Settings tab no longer run off the
  edge (controls cap at the column width; long paths wrap). And the Messages / Help dropdowns are now centred on a
  phone instead of being pinned to the right. Desktop is unchanged.

## 4.1.3 - 2026-11-08

- **Mobile top bar fixes.** On a phone the Messages and Help dropdowns are anchored to their icon, which sits in the
  middle of the top bar, so they used to run off the left edge of the screen (the content was clipped). They now pin
  into the viewport. The top bar also stays on one line - the version chip is hidden (it's in the sidebar and Admin >
  Updates), Sign out no longer wraps, and the customer picker shrinks to fit instead of pushing items off-screen.

## 4.1.2 - 2026-11-08

- **The Knowledge Base refuses to store secrets.** Saving a KB article whose body looks like it contains a live
  credential - an API key/token format (AWS, GitHub, Google, Slack, a JWT or a PEM private key) or a labelled
  `password=`/`secret=`/`api_key=` with a real random value - is now rejected with a message pointing to Admin >
  Integrations. Placeholders (`YOUR_KEY`, `<secret>`, `$env:TOKEN`) and ordinary mentions of "password" are not
  flagged. Belt-and-suspenders after making the Knowledge Base technician-only in 4.1.1.

## 4.1.2-beta.1 - 2026-11-08

- **Knowledge Base refuses to store secrets.** Saving a KB article whose body looks like it contains a live
  credential - an API key/token format (AWS, GitHub, Google, Slack, a JWT or a PEM private key) or a labelled
  `password=`/`secret=`/`api_key=` with a real random value - is now rejected with a message pointing to Admin >
  Integrations. Placeholders (`YOUR_KEY`, `<secret>`, `$env:TOKEN`) and ordinary mentions of "password" are not
  flagged. Belt-and-suspenders after making the Knowledge Base technician-only in 4.1.1.

## 4.1.1 - 2026-11-08

The 4.1.1 patch. Since 4.1.0:

- **Security: the Knowledge Base is technician-only.** Its read endpoint was open to any signed-in account, which
  included client-portal users, so a client could read your team's internal how-to notes. It now requires a technician
  session (writes were already administrator-only), and the Help Center hides the Knowledge Base tab for client users -
  they keep the Manual.
- **IPAM: UniFi-discovered subnets are now identified.** A UniFi subnet has no MikroTik router, so its Router column
  was blank; it now shows **"UniFi · <site>"** (the console/site it came from), on the subnet list and detail.

## 4.1.1-beta.2 - 2026-11-06

- **Security: Knowledge Base is technician-only.** The `/api/kb` read endpoint was open to any signed-in account,
  which included client-portal users, so a client could read your team's internal how-to notes. It now requires a
  technician session (writes were already administrator-only). The Help Center hides the Knowledge Base tab for
  client users; they keep the Manual.

## 4.1.1-beta.1 - 2026-11-06

- **IPAM: identify UniFi-discovered subnets.** A UniFi subnet has no MikroTik router, so its Router column was blank.
  It now shows **"UniFi · <site>"** (the console/site the network came from), on the subnet list and detail, so you can
  tell where it lives. (MikroTik subnets still show their router, linked.)

## 4.1.0 - 2026-11-06

The 4.1 release. Highlights since 4.0:

- **Help Center** - an in-app **Manual** (every page, with a full **Administration** chapter) and a team-run
  **Knowledge Base**, reached from a **?** menu in the top bar and at the top of IPAM. Both have live search; admins
  add, categorise, pin and edit KB articles right in the app.
- **IPAM: DHCP pool utilisation** - see how full each **DHCP pool** is, separately from overall subnet usage (a subnet
  can be nearly empty while its pool is full - that's when a client can't get a device online). A pool bar on the subnet
  detail and list, and a **Dashboard alert** for pools at 85%+. MikroTik pools follow the **next-pool chain** and ignore
  orphan pools; UniFi networks use their DHCP range.
- **IPAM: the router behind a subnet** - a **Router** chip on the subnet (and in the list) linking to that router's
  page, so you can find the gear behind an IP.

## 4.1.0-beta.5 - 2026-11-06

- **IPAM: show the router a subnet lives on.** The subnet detail now has a **Router** chip (the MikroTik it was
  discovered on / is gatewayed by), linking straight to that router's page - so when you're looking at an IP or subnet
  you can find the gear behind it. The Subnets list's Router column now shows the router name (linked) instead of only
  the interface.

## 4.1.0-beta.4 - 2026-11-06

- **DHCP pool utilisation: UniFi networks + a dashboard alert.** UniFi networks now get the same DHCP pool bar as
  MikroTik (from the network's DHCP start/stop range; usage = connected clients/devices in that range). And the IPAM
  **Dashboard** now flags **DHCP pools at 85%+** - an alert tile and a "DHCP pools filling up" list (with each pool's
  fill bar, clickable to the subnet) - and counts them in the **Attention** total, so you spot a pool about to run out
  of addresses before a client calls.

## 4.1.0-beta.3 - 2026-11-06

- **IPAM: DHCP pool utilisation.** A subnet can be nearly empty while its **DHCP pool** is full - that's when a client
  "can't get one device to connect". IPAM now shows, separately from overall subnet usage, how full each DHCP pool is:
  a **DHCP pool X / Y · Z%** bar on the subnet detail and a compact bar in the subnet list, turning amber then red as it
  fills (with a "near full" / "FULL" note). Capacity follows the MikroTik **next-pool chain**, so an overflow pool is
  counted even when nothing else references it, and it only ever counts pools a **DHCP server actually uses** - so
  orphan pools in `/ip/pool` are ignored. "Used" is bound dynamic leases plus in-pool static reservations.

## 4.1.0-beta.2 - 2026-11-06

- **Manual: a much deeper Administration chapter.** The brief "Admin settings" page is now a full **Administration**
  section in the Manual, with its own chapter for each Admin tab - **Branding**, **Technicians & roles**,
  **Integrations**, **API access**, **Collectors** and **Settings (system)**, plus the **Audit log** - explaining what
  each field does and how to use it (staff & client Microsoft sign-in, backups and the plain-text mirror, the WireGuard
  address, version & updates, and more).

## 4.1.0-beta.1 - 2026-11-06

- **Help Center** - a new **Manual** and **Knowledge Base**, reached from a **?** menu in the top bar (and at the top of
  IPAM). The Manual walks through TikManager page by page and ships with the app. The Knowledge Base is your team's own
  growing set of how-to articles - a client quirk, a workaround, a step list the Manual doesn't cover - that
  administrators add, categorise, pin and edit right in the app (no code, no redeploy). Both have a live search; the
  Manual has a contents sidebar. Everything signed-in users read; administrators write.

## 4.0.0 - 2026-11-05

A major release. TikManager grew from a MikroTik controller into a **network management platform** for MSPs - with
full IP address management, agent-based discovery for networks it doesn't manage, and a client-first way of working.

- **IPAM - a complete IP Address Management workspace** (`/ipam`), in the spirit of phpIPAM but aware of your gear.
  Sections and per-client views, nested subnets, a visual IP map (used / reserved / DHCP / gateway / free), VLANs,
  VRFs, devices, locations and racks, DNS/PTR, CSV import/export - and a dashboard with capacity, a 30-day utilization
  trend, subnet health and alerts. It **discovers subnets, live IP usage and VLANs straight from the managed MikroTiks
  and UniFi/UISP** (routed and layer-2 bridge VLANs), overlaid on your manual records and never clobbering them. Sync
  one client or the whole estate at once. Promote a discovered IP to a **device** in one click - the device form opens
  pre-filled (name, IP, client) and the address is linked to it. Clients can get a read-only view of their own IPAM.
- **Network collectors** - a lightweight agent you install on a Windows box at a client with **no MikroTik or UniFi**,
  pushable from PowerShell or an RMM. It scans the LAN (ping, ARP, reverse-DNS) and, with **SNMP (v2c)** turned on,
  reads device names/models, VLANs and ARP tables off any SNMP switch - all folded into IPAM under that client.
- **A global Customer selector** at the top of the whole app: pick one customer and every page, list and count follows,
  so you can focus on one client at a time. Defaults to all customers and remembers your choice.
- Plus everything from the 3.7 cycle: parallel and whole-estate sync, UniFi network/VLAN discovery, and more (see the
  3.7.0-beta entries below).

Upgrading from 3.x is automatic - new tables are created on first boot; nothing to migrate.

## 3.7.0-beta.30 - 2026-11-05

Collectors: **SNMP can be turned on when you create a collector**, not only afterwards - the New collector dialog now has
the SNMP toggle and community-string field, so a box is configured for device + VLAN discovery from its very first run.
(Config changes - ranges, SNMP, communities - are still picked up automatically on the next sweep; no reinstall.)

## 3.7.0-beta.29 - 2026-11-05

**Collectors can now scan over SNMP (v2c) - device names, VLANs and ARP tables.** Turn it on per collector
(Admin > Collectors > Edit) and give it one or more read-only community strings. The agent then queries each SNMP-capable
device it finds and reports: the device's name and model (typed into IPAM - switch / router / firewall / AP), its **VLANs**
(so you get VLANs off any SNMP switch, not just MikroTik), and its ARP table (more IP-to-MAC coverage). Community strings
are sent only to the agent over HTTPS and never shown back on the admin page. SNMP is built into the agent with no extra
dependencies. Device and VLAN records never overwrite your manual names.

## 3.7.0-beta.28 - 2026-11-05

**Network collectors (Admin > Collectors) - see clients that have no MikroTik or UniFi.** A lightweight PowerShell
agent you install on a Windows box at a client site (push it from your RMM, or run the one-line command by hand). It
scans the local network - ping, ARP and reverse-DNS - and reports back into IPAM, so unmanaged client networks show up
with their live hosts. Each collector is created per client (Admin > Collectors): you get a one-time enroll key and a
ready install command; the key ties everything the agent finds to that client. Reported hosts/subnets land in IPAM with
a **collector** source badge and never overwrite your manual edits or richer router/UniFi data. This is v1 (discovery
sweep only); SNMP device + VLAN discovery is coming next.

## 3.7.0-beta.27 - 2026-11-05

**IPAM now discovers layer-2 VLANs too.** A sync reads each router/switch's bridge VLAN table
(`/interface/bridge/vlan`), so VLANs defined purely by bridge VLAN filtering - access/trunk VLANs with no L3
VLAN interface and no IP of their own - now appear on the VLANs tab alongside the routed ones. VLAN-id lists
and small ranges ("30,40" / "100-104") are expanded; the default VLAN 1 and absurd trunk ranges are skipped;
a VLAN already found as an `/interface/vlan` keeps its interface name. Re-sync a client (or All clients) to pick
them up.

## 3.7.0-beta.26 - 2026-11-05

IPAM fixes and a bulk sync:

- **VLANs now capture the full inventory.** A sync records every VLAN a router reports (`/interface/vlan`), not just
  the ones whose subnet interface happened to match a VLAN name - so VLANs like a PhoneVLAN that didn't line up with a
  discovered subnet now appear on the VLANs tab.
- **Sync all clients at once.** "Sync from routers" has an **All clients (every router)** option that discovers the
  whole estate in one go. It runs in the background (the estate can be many routers) with a live "x of y clients"
  progress toast, then refreshes when it's done.

## 3.7.0-beta.25 - 2026-11-05

A global **Customer** selector in the top bar: pick one customer and the whole app follows it - every page, list and
nav count shows only that customer's data. It defaults to **All customers**, remembers your choice, and is shared with
the IPAM workspace too. Technicians only; client users already see just their own organization, so nothing changes for
them. Built on the existing per-request org scoping (`org_scope`), so the account-wide pages (Admin, Settings, Users,
Integrations, Audit) stay unfiltered.

## 3.7.0-beta.24 - 2026-11-05

Added a **utilization trend** to the IPAM Dashboard: a 30-day area chart of overall IP utilization, with the change
over the period. The dashboard quietly records one snapshot per day (per estate and per client), so the line builds
itself over time - a fresh install shows "collecting history" until it has a few days. New table `ipam_stats_daily`
(created automatically; nothing to migrate).

## 3.7.0-beta.23 - 2026-11-05

A completely rebuilt **IPAM Dashboard** - an operations overview for running many clients' networks at a glance:

- **Hero KPI row:** clients, subnets, overall IP utilization, addresses tracked (with "new this week"), devices,
  and an "Attention" tile that sums everything needing a look.
- **IP capacity** gauge: a donut of used vs free across every subnet, with the real usable-address totals.
- **Subnet health:** a stacked bar placing every subnet into Empty / Light / Moderate / High / Critical / Full bands.
- **Address status** donut: used / DHCP / reserved / gateway / offline across all tracked hosts.
- **Alerts:** over-threshold, full, offline-host and stale-subnet counts, plus the list of subnets past their
  threshold with a utilization bar - the things to act on.
- **Clients by footprint:** a per-client rollup (subnets, IPs used, utilization bar, devices); click a client to
  jump straight to its subnets.
- **Devices by type**, **Subnet sizes** (by prefix length), and **Discovery vs manual** (how much came from Sync vs
  was entered by hand, for both subnets and addresses).
- The existing **Busiest subnets**, **Recently seen** and **Hosts offline** panels, refreshed.

All charts are drawn inline (SVG + CSS), so there's nothing new to load and it stays within the strict CSP. Scopes
to a single client for client users viewing their own IPAM.

## 3.7.0-beta.22 - 2026-11-05

The "Subnets (IPAM)" menu entry now looks like the other items in the Network group - it was rendering as a plain
blue underlined link (it's the one nav item that opens a separate page) instead of the muted nav style.

## 3.7.0-beta.21 - 2026-11-05

The merged Network-menu entry that opens the IPAM workspace is now labeled **Subnets (IPAM)** - keeping the familiar
word while naming the workspace - instead of just "IPAM".

## 3.7.0-beta.20 - 2026-11-05

The old read-only **Subnets** page is folded into the **IPAM** workspace, removing the confusing duplicate in the
Network menu. The Network group now lists IPAM instead of both; opening the old Subnets link (or an old `#subnets`
bookmark) sends anyone who can use IPAM straight there. A client without IPAM access still sees the old read-only
subnet list - give a client IPAM access (Admin > Clients) for them to use the full workspace.

## 3.7.0-beta.19 - 2026-11-05

IPAM racks: a **device palette** now sits beside the rack elevation listing the client's unplaced devices, and you can
**drag a device straight onto a free unit** to place it — set its height (1U-12U) on the chip first for taller gear.
The "Place device" dialog is still there for precise entry, and a free unit highlights as you drag over it.

## 3.7.0-beta.18 - 2026-11-05

IPAM gains **Racks** (like phpIPAM's rack management). A new Racks tab lists your equipment racks (size in U, how full,
device count, location, client), and opening one shows a **visual rack elevation** — units numbered top to bottom, with
each device drawn as a block spanning its height. Create racks, then **place devices** from the Devices inventory at a
chosen unit and height; placements can't overlap or run past the top of the rack, and a device's client scopes which
rack it can go in. Remove a device from a rack with the × on its block. Racks are also counted on the Dashboard.
(Deploy note: adds the `ipam_racks` table and three columns on `ipam_devices` - `rack_id`, `rack_u`, `rack_height` -
applied automatically on first start.)

## 3.7.0-beta.17 - 2026-11-05

IPAM now opens on a **Dashboard** — a phpIPAM-style overview and the new landing tab. It shows **Statistics**
(sections, clients, subnets, tracked addresses, VLANs, VRFs, devices, locations, each a link to its tab), the
**busiest subnets** by utilization with usage bars, the **most recently seen / discovered subnets**, and any **hosts
currently marked offline**. Every subnet on it links straight to its detail, and a client user sees the figures for
their own space only. The Subnets tab and the rest are unchanged, one click away.

## 3.7.0-beta.16 - 2026-11-05

IPAM: the **VLANs** and **Devices** tables are now **sortable** — click any column header to sort (click again to
reverse), including **Client**. Management IP sorts in numeric address order (so .10 follows .9, not .1), and the
chosen order is kept when the table re-renders after an edit.

## 3.7.0-beta.15 - 2026-11-05

Groundwork for reading **UniFi consoles you don't own**. The Site Manager cloud API only returns networks/VLANs for a
console the API key's account owns (others 403 with "not the owner of this host"), but UniFi lets a non-owner read a
console with a **local** API key created on it (the console → Settings → Integrations → Create New API Key; use a
View&nbsp;Only admin). A UniFi connection can now store a local API key per console (sealed in the connection's
encrypted secret, never shown again), and a new **Test transports** button on each console reports, read-only, which
path actually reaches it — the cloud connector proxy with the account's Site Manager key (the current path), or the
same proxy carrying the local key. This settles, per console, whether a stored local key is enough or a direct read is
needed. Found under **Admin → Integrations → UniFi & UISP → Edit a connection**. Nothing changes for consoles that
already sync.

## 3.7.0-beta.14 - 2026-11-05

IPAM sync now explains *why* a client's UniFi networks and VLANs didn't come in, instead of flashing a bare "404".
When the UniFi Network integration API can't read a console, the sync says which consoles failed and why - a **403**
means the API key's UniFi account doesn't own/admin that console (the console is managed but not owned), and a **404**
means the console wasn't found or is offline. The message distinguishes "none of this client's consoles could be read -
no networks or VLANs imported" from "2 of 20 couldn't be read; the other 18 synced", and stays on screen long enough to
read. Consoles that answer are still synced regardless of the ones that don't - the integration path itself works
(confirmed live against consoles the key owns). The 403 case is fixed in UniFi, by giving the key's account owner/admin
access to that console; TikManager now just tells you that's what's needed.

## 3.7.0-beta.13 - 2026-11-05

Mobile polish for the IPAM workspace. On a phone the sections & clients list is now a slide-in drawer (a ☰ button in
the header opens it; tap the dimmed area or pick an entry to close it) instead of a fixed column that crowded the page,
the tab strip scrolls sideways when the tabs don't fit, and wide subnet/device tables scroll within the page instead of
being clipped off the right edge. No change on desktop. (The rest of TikManager was already laid out for narrow screens
- this release brings IPAM, the newest workspace, up to the same standard.)

## 3.7.0-beta.12 - 2026-11-04

The IPAM workspace fills out: VLANs, VRFs, Devices, Locations, DNS/PTR, CSV import/export, and read access for
clients. (Deploy note: this adds two columns - `orgs.client_ipam` and `ipam_devices.source_auto` - both applied
automatically on first start.)

- **VLANs & VRFs.** A VLANs tab and a VRFs tab, each with create / edit / delete, plus VLAN and VRF pickers on the
  subnet editor. Sync now **auto-populates VLANs** from what it discovers - RouterOS `/interface/vlan` and UniFi
  network VLAN ids - and links each subnet to its VLAN. (A discovered subnet's stored interface is the VLAN
  interface's *name*, e.g. `vlan20-guest`, so it's matched to the VLAN by name, not by the parent bridge - otherwise
  the bridge LANs were mis-tagged and the real VLAN subnets missed.)
- **Devices & Locations.** A Devices tab (infrastructure inventory - routers, switches, APs, gateways, ...) and a
  Locations tab, each with create / edit / delete and built-in device types. Sync **auto-populates** the inventory:
  each managed MikroTik and each UniFi / UISP AP, switch and gateway becomes a device (typed from its model and
  linked back to the managed record), and each UniFi site becomes a location. Client workstations are never added, and
  a manual rename is never overwritten.
- **DNS / PTR.** Addresses gain an editable PTR (reverse-DNS) field alongside the DNS name.
- **CSV import / export.** Export the current view (subnets or IP addresses) as CSV with phpIPAM-compatible headers.
  Import a CSV (phpIPAM headers or TikManager's own export columns are both recognised) with a preview first; import is
  **add-only** - it never changes or removes anything you already have, and addresses are matched into their subnet by
  containment.
- **Clients can view their own IPAM.** A new per-client **IPAM** access toggle (Admin > Clients). When on, that
  client's users may open the IPAM workspace **read-only**, scoped to their own organization - only their own subnets,
  addresses, VLANs, VRFs, devices and locations, with every editing control hidden. All changes stay technician-only.

## 3.7.0-beta.11 - 2026-11-04

- **Updates: survive GitHub's API rate limit.** The update check uses GitHub's API, which allows only 60 requests/hour
  per IP when unauthenticated - easy to hit during fast beta iteration, giving a "403 rate limit exceeded" on Check for
  updates. Two fixes: (1) if you set **`TM_UPDATE_TOKEN`** (or `settings.update_token`) to a GitHub token, the updater
  authenticates and gets 5,000/hour; (2) when the check can't reach GitHub (rate-limited or offline), **Upgrade now**
  for an explicitly-newer version is still allowed - the upgrade downloads the release archive, which isn't the
  rate-limited API - instead of being blocked with "check for updates first".

## 3.7.0-beta.10 - 2026-11-04

- **IPAM: resolve the real UniFi console id (fixes the integration-API 403).** A stored UniFi site id is
  `1:<hostId>:<siteId>`, where the real `/v1/hosts` console id is the `<hostId>` embedded in the middle. The UniFi
  networks pull now reads `/v1/hosts` and matches each site to the console id it contains, instead of guessing by
  splitting the string - so the real networks (CIDR + VLAN) come through.

## 3.7.0-beta.9 - 2026-11-04

- **IPAM: a richer UniFi integration-API probe** (`/api/ipam/unifi-probe`) - dumps sample host records and tries the
  connector proxy per console, to diagnose why a client's real networks don't come in.

## 3.7.0-beta.8 - 2026-11-04

- **IPAM: fix the UniFi real-networks pull (403 "host not found").** The UniFi console id was taken from the wrong part
  of the stored site id. A site id is `hostId:siteId`, but the hostId itself contains colons
  (`1:<hex>:<num>`), so splitting on the *first* colon yielded just `"1"` - not a real console - and the Network
  integration API returned 403. It now splits on the *last* colon, so the real networks (CIDR + VLAN) come through for
  UniFi sites.

## 3.7.0-beta.7 - 2026-11-04

- **IPAM: a UniFi integration-API probe** (`GET /api/ipam/unifi-probe?org=<id>`, technician-only, read-only). For a
  client's first few UniFi consoles it reports the host record, the raw result/error of the Network integration API
  calls, and a sample network object - a diagnostic for why a client's real networks don't come in (e.g. the 403
  "host not found" seen on some consoles).

## 3.7.0-beta.6 - 2026-11-04

- **IPAM: pull the real networks (and clients) from UniFi - every site, not just ones with a gateway.** The UniFi sync
  now reads each site's **configured networks** from UniFi's Network integration API (the same cloud-connector proxy
  TikManager already uses - no VPN, works for switch/AP-only sites too), so a subnet comes in with its **real CIDR, VLAN
  and name** instead of a guessed /24. It also reads each site's **connected clients** and places them as addresses, so
  the map shows real occupancy. When a real network arrives, any earlier guessed /24 it covers is migrated onto it and
  removed ("real wins"). If the integration API can't be reached the sync still falls back to device-IP inference and
  notes it. The subnet field name isn't documented and varies by controller version, so TikManager detects the CIDR
  defensively (it scans each network object for a private `x.x.x.x/n`).

## 3.7.0-beta.5 - 2026-11-04

- **IPAM: fix a crash (frozen tab) when opening a 192.168.x / 172.x subnet.** Opening the subnet map computed the
  network address with a bitwise `&`, which in JavaScript returns a *signed* 32-bit integer - so for any subnet whose
  first octet is 128 or higher (192.168.x, 172.16-31.x) the start address went negative and the per-IP map loop tried to
  run billions of times, freezing the browser tab. The address is now coerced to unsigned, so every subnet opens
  instantly. (10.x subnets were unaffected, which is why it looked intermittent.)
- **IPAM: you can now sync a UniFi-only client.** The "Sync from routers" picker listed only clients with an adopted
  MikroTik, so a UniFi-only client (no MikroTik) couldn't be selected at all - even though the sync can pull its UniFi
  devices. The picker now also lists clients that have a UniFi / UISP site (shown as "(UniFi)").

## 3.7.0-beta.4 - 2026-11-04

- **IPAM: Sync also pulls in UniFi / UISP devices.** "Sync from routers" now places a client's UniFi and UISP devices
  (gateway, switches, APs) into IPAM by their LAN IP - with the device's name and MAC. A device whose IP falls in a
  subnet discovered from a MikroTik lands there (enriching the map); for a client with **no MikroTik**, the subnet is
  inferred from the device's IP (a /24), so **UniFi-only clients now get IPAM too** - pairing with the new "No MikroTik
  attached" UniFi filter. Gateways keep their "gateway" status, and manual records are never overwritten.

## 3.7.0-beta.3 - 2026-11-04

- **UniFi / UISP: find UniFi routers with no MikroTik.** The Match filter on the UniFi page gains a **"No MikroTik
  attached"** option: it lists UniFi sites that have a UniFi gateway/router but whose client has **no** MikroTik managed
  in TikManager - the gaps where you're running UniFi routing without a TikManager-managed router. Such sites also show a
  small **"no MikroTik"** badge in the list. ("Attached" is judged per client: a site counts as covered when its
  assigned client has at least one adopted MikroTik.)

## 3.7.0-beta.2 - 2026-11-04

- **IPAM: "Sync from routers" now reads routers in parallel.** On a client with many routers (e.g. 30+), the sync read
  each router's live tables one after another, which could run past the reverse-proxy timeout and never finish. It now
  reads up to 8 routers at once (subnet discovery from cached data stays instant; only the live reads are parallelised),
  so a large client syncs in a fraction of the time. Database writes are still serialised, and the reconciliation is
  unchanged. (Same fix the ConnectWise billing "All clients" view got in 3.5.1.)

## 3.7.0-beta.1 - 2026-11-04

**IPAM: a new IP Address Management workspace (Network > IPAM).** A separated workspace at `/ipam` in the spirit of
phpIPAM, but built into TikManager and aware of your routers. Organise address space **by client and by free-form
sections**, with nested subnets, each subnet's usage %, and a **visual subnet map** - a grid of every IP coloured by
status (used, reserved, DHCP, gateway, free), with a /24-block heatmap and drill-down for large subnets. Add and edit
subnets and addresses by hand, split a subnet, search across every IP / subnet / hostname / MAC, and a built-in subnet
calculator. Technician-only, gated by a new **IPAM** permission (Admin > Technicians > Roles); every technician can view.

- **Discovers subnets and live usage from your routers.** **Sync from routers** reads a client's managed MikroTiks and
  fills the IPAM automatically: the LAN subnets on each router, and who is actually using each address - from the
  router's own interface addresses (gateway), DHCP leases (with MAC and host name), ARP, and discovered neighbours.
  Discovered records carry a "discovered" badge; a re-sync **never overwrites anything you entered by hand** (manual
  subnets and addresses keep their name, notes, owner and forced status), and TikManager's own management range
  (`10.77.0.0/16`) is left alone. Works against the dev simulator out of the box.
- IPv4 now; the data model is IPv6-ready (live IPv6 discovery, VLANs/VRFs, IPAM devices/locations and CSV import follow
  in later betas).

## 3.6.0-beta.1 - 2026-11-04

**Outbound API: let other systems pull data from TikManager.** A new **Admin > API access** page creates read-only bearer
tokens so an RMM, dashboard, or billing/reporting tool can pull inventory, status, clients, alerts and fleet health over a
small HTTP API at `/api/v1`. Each key is scoped (`devices` / `clients` / `alerts` / `health`), shown once on creation
(only its SHA-256 hash is stored), rate-limited (300 req/min), and revokable. It is strictly **read-only** - every endpoint
is a GET and nothing in the API can change a router, ticket or setting. CORS is open so browser dashboards can call it with
a token. Endpoints and examples are in the README's "Outbound API" section. (New module `apikeys.py`, `api_keys` table.)

## 3.5.1 - 2026-11-04

**ConnectWise billing: the "All clients" view loads fast.** Reconciling every linked client used to run one client's
ConnectWise calls after another, so a large fleet could take long enough to time out behind a reverse proxy (the page
seemed to never load). The clients are now reconciled in parallel (up to 8 at once), which turns ~60 sequential clients
into a handful of waves, and the result is cached for 10 minutes (the **Refresh** button still forces a live re-read).

## 3.5.0 - 2026-11-04

**ConnectWise interoperability, plus per-event alert channels.** The stable release of everything in the 3.5.0 betas:

- **ConnectWise billing (Clients & users).** Finds managed MikroTiks that aren't billed. Each router is matched to a
  ConnectWise configuration by serial (or matched by hand), and "billed" means that configuration is on an active
  agreement. The page **opens on all clients at once** - aggregate tiles (managed / in ConnectWise / billed / missed
  billing) and every managed router with its client - then you can pick one client to create a missing configuration in
  ConnectWise or override a match. Read-only against your ConnectWise; the configuration type is an admin setting.
- **Upgrade → ConnectWise ticket.** A firmware upgrade (one-off, or a scheduled **Task**) can open a ConnectWise ticket,
  attach the pre-upgrade backup, and close it when the upgrade finishes - boards, statuses and priorities are pulled from
  ConnectWise. The task editor has the same **Open a ConnectWise ticket for each upgrade** option as the Upgrades dialog.
  If a ticket can't be opened or the backup can't attach, the reason is recorded on the router's Events.
- **Alerts: choose channels per event.** "What to alert on" is a table with a **CW Ticket**, **Email** and **Teams**
  checkbox per event (with a select-all box per column), so each event routes to only the channels you want. Settings is
  its own tab. Existing setups are migrated.
- **Diagnostics:** Traffic Watch and the Packet Sniffer are out of "Experimental"; the unreliable fetch-based Speed Test
  was removed (use the Link test for throughput).

Each ConnectWise feature names the exact security-role option in its error if the API member lacks permission; the full
list is in the README "Integrations" section.

## 3.5.0-beta.17 - 2026-11-04

**Upgrade ticket: attach the backup as `.txt` so ConnectWise accepts it.** ConnectWise rejects file extensions that
aren't in its Allowed File Types, and `.rsc` isn't one - so the pre-upgrade backup wouldn't attach. It's a plain-text
export, so it's now attached as `<router>-pre-upgrade.txt` (router name sanitised). If it still doesn't attach, the
router's Events now show the exact reason (beta.15).

## 3.5.0-beta.16 - 2026-11-04

**Alerts settings: select-all per channel, and a clearer "default company".** The CW&nbsp;Ticket / Email / Teams columns
each have a tick box in the header that selects or clears that whole column at once (it shows a dash when only some
events are ticked). The "Default company" field is now labelled a fallback and explained: a ticket always goes to the
ConnectWise company the router's client is linked to (Clients page); the default company is used only when a router's
client isn't linked, or for TikManager / server-wide alerts.

## 3.5.0-beta.15 - 2026-11-04

**Upgrade → ConnectWise ticket: failures are now visible, and the backup-attach permission is named correctly.** When an
upgrade can't open its ticket (e.g. the API member lost Service Tickets: Add) or can't attach the backup, it was logged
silently - now it's recorded as a ConnectWise event on the router (Events / Logs) with the actual error, so you can see
why. The attachment uses `/system/documents` (verified against the ConnectWise REST spec); the permission for it is
**Companies > Manage Attachments: Add** (Manage Documents in older ConnectWise) - corrected in the README.

## 3.5.0-beta.14 - 2026-11-04

**Alerts: choose channels per event.** "What to alert on" is now a table with a **CW Ticket**, **Email** and **Teams**
checkbox for each event, so you can send (say) "router offline" to a ConnectWise ticket but "new RouterOS available" to
email only. An event with no channel ticked is off. The old single on/off plus global channel switches are replaced by
this; existing setups are migrated (each previously-on event keeps going to whichever channels were on).

## 3.5.0-beta.13 - 2026-11-04

**Alerts page: Settings is now its own tab.** The alert settings (what to alert on, ConnectWise tickets, email, Teams,
webhooks) used to sit below the open/resolved alert tables - you had to scroll past everything to reach them. The page
now has **Active** and **Settings** tabs, so the configuration is one click away.

## 3.5.0-beta.12 - 2026-11-04

**Alerts: the ConnectWise permissions note is now complete.** The Alerts > Settings page said the API member only needed
Service Tickets Add/Edit/Inquire; it now lists everything alert tickets use - Service Tickets (Add/Edit/Inquire), Close
Service Tickets (Edit/Inquire) to close a ticket when the problem clears, Table Setup (Inquire) for the board/status/
priority lists, and Company Maintenance (Inquire) - so closing tickets doesn't 403.

## 3.5.0-beta.11 - 2026-11-04

**Diagnostics tidy-up.** Removed the fetch-based **Speed Test** (flash-write and single-stream limits made its number
unreliable - use the **Link test** for real throughput). **Traffic Watch** and the **Packet Sniffer** lost their
"Experimental" tag now that they're proven on hardware; Link test keeps it. Old Speed Test reports still open from the
history.

## 3.5.0-beta.10 - 2026-11-04

**ConnectWise billing fixes** (verified against the ConnectWise REST spec):
- **"billed" now actually matches.** The agreement-configurations endpoint returns a list of configuration *references*
  (each item's own `id` is the configuration id), not objects wrapped in a `configuration` field - beta.9 read the wrong
  field, so everything still showed "not billed". A config attached to an active agreement now correctly counts as billed.
- **Inactive configurations are hidden.** Configurations that are inactive/retired in ConnectWise (`activeFlag` false, or
  an inactive status) no longer appear in the managed list or the "no managed router" list.

## 3.5.0-beta.9 - 2026-11-04

**ConnectWise billing: count a MikroTik as billed when its configuration is attached to the agreement.** The most common
setup attaches the configuration to the **agreement itself** (the agreement's Configurations tab) and uses a generic
product addition for the price - so a router was wrongly showing "not billed". Billing now reads each active agreement's
attached configurations (`/finance/agreements/{id}/configurations`) as the primary "billed" signal, and still falls back
to a configuration set on an addition, or an addition named after the config / carrying its serial.

## 3.5.0-beta.8 - 2026-11-04

**ConnectWise billing: "billed" detection is more forgiving.** A managed MikroTik now counts as billed if its
configuration is set on an active agreement addition **or** the addition is named after the configuration / carries its
serial number - so it's recognised however you structure the addition, not only when the config object is attached.

## 3.5.0-beta.7 - 2026-11-04

**Packet Sniffer fix.** The capture set `memory-limit=10MiB`, a unit some RouterOS builds reject ("invalid trailing
characters"), which failed the whole capture - and because the first attempt right after granting `sniff` could still
hit the router's pre-grant session, it sometimes mislabeled this as a missing-permission error. Each sniffer setting is
now applied in its own tolerant step (a property this build doesn't accept falls back to the default instead of sinking
the capture), and the memory cap uses a unit RouterOS accepts. Grant `sniff` per router as before.

## 3.5.0-beta.6 - 2026-11-04

**ConnectWise billing: a permission error now tells you which option to grant.** When ConnectWise returns "403 / no
security permission", the billing page used to show only that - now it names the exact security-role option the API
member is missing (e.g. *Companies > Configurations: Inquire*, *Finance > Agreements: Inquire*, *System > Table Setup:
Inquire*, or *Companies > Configurations: Add* for the Create button) and points to the README's full list.

## 3.5.0-beta.5 - 2026-11-04

**ConnectWise billing: match a router to a configuration by hand.** When a router's serial doesn't line up with its
ConnectWise configuration (a serial typo, a swapped unit, or a config with no serial), each row on the billing page now
has a **Match** dropdown to point it at the right configuration - or back to "Auto (by serial)". A hand-matched router
is tagged "manual", and the billed/missed counts use the chosen configuration. Stored per router (`devices.cw_config_id`).

## 3.5.0-beta.4 - 2026-11-04

**Upgrades can open a ConnectWise ticket.** When you upgrade a router (now or scheduled), tick "Open a ConnectWise
ticket" and TikManager will, for each router: open a ticket on the ConnectWise company linked to that client, attach the
pre-upgrade backup, move it to your "while updating" status, then close it when the upgrade finishes - or move it to your
"trouble" status if it fails.

- Set it up once on the **Upgrades page → ConnectWise ticket settings** (administrators): pick the board, priority, and
  the three statuses (while updating / on trouble / when closing) - all chosen from dropdowns read live from ConnectWise.
- The option only appears on the upgrade dialog once those settings are saved.

## 3.5.0-beta.3 - 2026-11-04

**New: ConnectWise billing reconciliation** (Clients & users → ConnectWise billing). Finds managed MikroTiks that
aren't on a ConnectWise agreement - the ones you may be missing billing for.

- Pick the **Configuration Type** that represents a managed MikroTik (admins, saved once).
- For a client linked to a ConnectWise company, it matches each managed router to a configuration **by serial number**
  and shows whether that configuration is on an active agreement addition ("billed"). Headline counts: managed, in
  ConnectWise, billed, and **missed billing**.
- **Create in ConnectWise** makes a configuration (name, serial, model, site, chosen type) for a managed router that
  has none, so it can then be added to an agreement.
- Lists ConnectWise configurations of that type with no matching managed router (decommissioned, serial mismatch, or
  managed elsewhere).

Needs a ConnectWise API member with Configurations (read/write) and Agreements (read). Technician-only; the type is set
by administrators.

## 3.5.0-beta.2 - 2026-11-04

**New Diagnostics test: Packet Sniffer.** Capture packet metadata on a router for a few seconds and see who's talking,
and which protocols and ports are in use - top hosts and a protocol/port breakdown, with a downloadable/emailable report.

- Runs in the router's **memory** - no capture file is written to flash, and only metadata is kept (addresses, counts,
  protocol/port), never packet contents.
- Optional filters: one interface, one IP/subnet, one port. Captures are short (5-60s) to stay gentle on the router.
- Uses the RouterOS `sniff` permission (granted at adoption as of beta.1). Shown and runnable only to technicians with
  the **Winbox** permission; every capture is audited.

## 3.5.0-beta.1 - 2026-11-04

**Traffic Watch can watch one interface again.** The test now has a "Watch" choice:
- **All traffic (whole router)** - the default, reads connection tracking, needs only the `read` permission (works on
  any adopted router, including L2 switches).
- **A specific interface** - watches just that interface with torch, for a finer per-interface view. Torch needs the
  RouterOS `sniff` permission.

New and re-adopted routers now get the `sniff` permission automatically. To watch an interface on a router adopted
before this release, an admin grants it once:
`/user group set [find name=tikmanager] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp,sniff`
(if you don't, "All traffic" still works with no change). The test tells you the exact command if the permission is missing.

## 3.4.0 - 2026-11-04

Everything since 3.2.0, tested and released together.

**Diagnostics** - a new sidebar section of on-demand tests, each saving a report you can revisit, email or download as CSV:
- **Traffic Watch** - watch a router's live traffic for a set time and see who's using the connection (top talkers,
  destinations, services, connections, throughput over time). Reads the router's connection tracking, so no extra router
  permission is needed. Filter to one address to zero in on an issue.
- **Speed Test** - a quick internet reachability/latency/jitter check from the router (rough download figure - not a
  line-rate test). Needs the TikManager router user to have the `ftp` policy (new routers get it; grant it once on existing
  routers: `/user group set [find name=tikmanager] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp`).
- **Link test** - real throughput between two of your routers (RAM-to-RAM, 20 TCP streams) - can show gigabit over a LAN,
  WAN or site-to-site path. Briefly enables the target's bandwidth-test server and restores it after.

**Router page**
- **Uptime history bar** - 1M / 14d / 7d / 3d / 1d, with the overall uptime %, from each router's online/offline history.
- **Console** - run a RouterOS command and see the output in the browser (common commands as one-click chips, Up/Down
  history). A command runner, not an interactive shell - use Winbox for that. Needs the Winbox permission.
- **Per-router latency target** (Settings tab) - override the global ping target for a router that can't reach it.

**Reliability & fixes**
- Scheduled upgrades: one flaky router (or a TikManager restart mid-batch) no longer holds or fails the whole batch.
- The Upgrades page no longer jumps to the top every 20 seconds, and keeps the "checking for updates" note.
- Switches / internal routers with no default route no longer show a false 100% packet loss.

**People**
- **Delete users** (not just disable) on the Users and Technicians pages, with guards and a confirmation.
- **A QR code** on the two-step sign-in setup screen (the typed key stays as a fallback).
- **Microsoft sign-in for client users** (optional, **off by default**): invite a client user with the Microsoft option,
  then let them sign in either as a guest in your tenant (your Conditional Access applies) or from their own Microsoft
  (multi-tenant app) - matched by email, locked to its domain, no password/TOTP. Staff sign-in is unchanged.

## 3.4.0-beta.5 - 2026-11-04

- **Client Microsoft sign-in is now a choice of mode** (Admin > Settings), not just on/off:
  - **Guests in our tenant** - you B2B-invite the client user into your own Azure AD; they sign in **through your tenant**,
    so your **Conditional Access and access reviews govern them**. A single-tenant app is fine.
  - **Their own Microsoft** - they sign in from their own tenant (needs the app registration set to multi-tenant).
  Either way you still invite the user in TikManager first (Users tab > Microsoft sign-in), matched by email and locked to
  its domain. Off by default; staff sign-in unchanged.

## 3.4.0-beta.4 - 2026-11-04

- **Client users can sign in with Microsoft (optional, off by default).** Turn on "Let client users sign in with Microsoft"
  in Admin > Settings (it needs the app registration set to **multi-tenant**), then invite a client user with the new
  **Microsoft sign-in** option. They sign in with the normal "Sign in with Microsoft" button - either as a **guest you
  invited into your tenant** or from **their own Microsoft** - matched to their email address and **locked to its domain**,
  with no TikManager password or TOTP (Microsoft handles MFA). Your own staff sign-in is unchanged, and technicians still
  must be members of your tenant (guests/other tenants can only be client users). While the toggle is off, nothing changes.

## 3.4.0-beta.3 - 2026-11-04

- **Per-router latency target.** A router's **Settings** tab now has a "Latency target" field that overrides the global
  ping target just for that router - useful when a router can't reach the global target (e.g. a switch with no internet:
  point it at its gateway). Blank keeps the global default.
- **Console: history and clear.** Up/Down arrow recalls previous commands (kept per router while the app is open), and a
  **Clear** button empties the output. (Interactive shell access stays in Winbox.)

## 3.4.0-beta.2 - 2026-11-04

- **Console: common command chips.** The Console page now has one-click chips for common read-only RouterOS commands
  (resources, interfaces, addresses, routes, ARP, DHCP leases, firewall, connections, DNS, services, WireGuard peers,
  BGP sessions, ping, recent logs) - click to run, or edit in the box first.

## 3.4.0-beta.1 - 2026-11-04

Two additions to the router page:

- **Uptime history bar.** The router's Overview now shows an uptime bar - pick **1M / 14d / 7d / 3d / 1d** and see a block
  per slice (green up, amber partial, red down) with the overall **uptime %** for that window. It's computed from the
  router's own online/offline history (kept 180 days), so it needs no new data collection.
- **Console.** A new **Console** tab runs a RouterOS command on the router and shows the output in the browser. It's a
  command runner - one command at a time, through TikManager's limited router user, and every command is logged - not an
  interactive shell (no prompts, Safe Mode or editors); for a full interactive session use Winbox. Technician-only, and
  it needs the Winbox permission.

## 3.3.0-beta.10 - 2026-11-04

- **Link test: clearer "can't connect" guidance.** When the bandwidth-test can't reach the target, the message now
  explains the target must be on a path the initiator can actually reach (shared LAN/WAN/site-to-site, TCP 2000 open) -
  two routers at different sites with no path between them can't be tested.

## 3.3.0-beta.9 - 2026-11-04

- The Diagnostics tests now carry an **"Experimental"** badge, since they're new and still being proven on real hardware.

## 3.3.0-beta.8 - 2026-11-04

- **Link test fix.** The bandwidth-test used the wrong parameter name (`tcp-connection-count`); RouterOS calls it
  `connection-count`, so the test failed with "bad parameter". Corrected.

## 3.3.0-beta.7 - 2026-11-04

**New Diagnostics test: Link test** - measure real throughput **between two of your routers**, which (unlike the internet
Speed Test) *can* show gigabit. It runs a RouterOS `bandwidth-test` over the path between them: **RAM-to-RAM (no disk
bottleneck), TCP, 20 parallel streams**. Pick the initiating router, the target router, the address the initiator reaches
it at (prefilled with the target's WAN IP), and the direction (download / upload / both). TikManager briefly turns on the
target's bandwidth-test server for the test and restores it afterward, authenticating as its own router user. It measures
the LAN / WAN / site-to-site path between the two routers - **not** the public internet (nothing router-side can measure
that honestly; use a browser speed test on a PC behind the router for internet line rate).

## 3.3.0-beta.6 - 2026-11-04

- **Speed Test is labelled honestly.** Its download is a single stream saved to the router's storage, so flash-write
  speed and single-stream TCP cap it well below a fast link's real rate (a gigabit link reads far lower). The result now
  says so plainly and the figure is marked "Download (rough)" - it's an internet reachability/latency check (trust the
  latency, jitter and loss), not a line-rate speed test. For true throughput, use a browser speed test on a PC behind the
  router, or a router-to-router bandwidth test.

## 3.3.0-beta.5 - 2026-11-04

Speed Test now works on real routers (two issues found running it live):

- **Download no longer fails on big-flash routers.** It sized the test download to the router's free storage (up to
  120 MB), but Cloudflare's test endpoint rejects any request of 100 MB or more with HTTP 403. The request is now
  **capped at 90 MB**.
- **The router user needs the `ftp` policy to download.** `/tool fetch` requires it, and TikManager's least-privilege
  router user didn't have it. **Newly adopted routers now get it automatically.** On **existing** routers an
  administrator must grant it once (TikManager can't grant itself a policy it doesn't hold): on the router, run
  `/user group set [find name=tikmanager] policy=read,write,policy,test,api,rest-api,sensitive,reboot,ftp`. The Speed
  Test spells out this exact command when it detects the missing policy.

## 3.3.0-beta.4 - 2026-11-04

- **Speed Test now reports the router's exact fetch error.** When `/tool fetch` fails it captures the router's actual
  message (via `:onerror`) and shows it, so a blocked download can be pinpointed - a missing user policy, device-mode,
  DNS, or no flash space - instead of a generic "error".

## 3.3.0-beta.3 - 2026-11-04

- **Delete users.** The Users and Technicians pages now have a **Delete** next to Disable (administrators only, with a
  confirmation). You can't delete your own account or the last administrator, and deleting someone ends their sessions.
- **A QR code on the two-step sign-in setup.** When a client user sets up their authenticator app, the enrolment screen
  now shows a **scannable QR code** as well as the typed key (the key stays as a fallback). The QR is drawn in the
  browser with no external libraries.
- **No more false 100% packet loss on switches.** TikManager measured internet latency/loss by pinging from every device
  - including L2 switches and internal routers that have no route to the internet, which then showed a permanent **100%
  packet loss** (and a false "packet loss to the internet" finding in Router health). It now **skips that ping on devices
  with no default route**, so those devices show no latency/loss instead of a false alarm.

## 3.3.0-beta.2 - 2026-11-04

Fixes from running Diagnostics on real hardware:

- **Traffic Watch no longer needs the `sniff` permission.** Torch requires RouterOS's `sniff` policy, which TikManager's
  least-privilege router user deliberately doesn't have - so it failed with "not enough permissions". Traffic Watch now
  reads the router's **connection tracking** (`/ip/firewall/connection`) instead, which needs only `read`, and samples
  the per-connection byte counters over the run. Same report (top talkers, destinations, services, connections,
  throughput over time); it covers **all traffic through the router** (with an optional address filter) rather than one
  interface. Best run on a router that routes traffic - a pure switch tracks little.
- **Speed Test failures now say why.** When the test file won't download, the report shows the router's actual fetch
  status so you can tell internet/DNS problems from a blocked `/tool fetch` (RouterOS device-mode) or no flash space.
  (A router with no internet route - e.g. a core switch - can't run it.)

## 3.3.0-beta.1 - 2026-11-04

**New: Diagnostics** - a sidebar section (just below Router Wizard) of on-demand tests you run against a router, each one
saving a report you can revisit, email, or download as CSV. Two tests to start:

- **Traffic Watch** - pick a router and an interface (the WAN by default), watch its live traffic for a set number of
  minutes (1-15, long enough to recreate the issue), and get a report of who's using the connection: total data each way,
  peak throughput, top talkers, top destinations, a service breakdown, the top connections, and throughput over time.
  Filter to one address to zero in on a single device. It samples torch in short windows in the background, so the report
  fills in as it runs and the test survives a slow link. (Verified in dev against simulated routers; the exact torch read
  is confirmed against live hardware before this goes stable.)
- **Speed Test** - measure a site's internet **download** speed, latency and jitter from the router itself. It fetches a
  sample sized to the router's free storage from Cloudflare's speed service (so it works on every board, flash and all)
  and pings for latency. Download only - RouterOS can't source a large upload from fetch.

Reports can be **emailed** (using the configured mail setup) or **downloaded as CSV**. Tests are technician-only, and an
in-flight test is marked failed if TikManager restarts (it can't resume).

## 3.2.1-beta.1 - 2026-11-04

More reliable scheduled upgrades - a single flaky router (or a TikManager restart) no longer holds or fails a whole batch.

- **The safety stop now only counts failures where the router was actually changed.** A router that was offline, whose
  pre-upgrade backup failed, or that couldn't even check/download an update is marked failed but **no longer trips the
  safety stop** - nothing was changed on it, so there's no reason to hold the rest of the batch. The stop still fires on
  the real danger: a router that was upgraded and didn't come back (a bad release). Previously, with the safety stop set
  to 1, one router whose backup wouldn't read could hold the entire fleet night after night.
- **A TikManager restart mid-upgrade no longer just fails every in-flight job.** On startup each one is re-checked against
  its router: if it came back on a newer version the upgrade is recorded as done; otherwise it's re-queued (the job
  re-checks the version and only installs if the router is still behind, so a retry is safe).
- **The Upgrades page no longer jumps back to the top every 20 seconds.** Its auto-refresh now keeps your scroll position
  (including inside the Upgrade jobs list) and holds off while you're typing in a field, so you can read the jobs list -
  or use **Check for updates** - without it pulling you back up to the top. The "checking for updates..." progress note
  also now survives the refresh instead of flickering away.

## 3.2.0 - 2026-11-04

**New: import existing tunnels into the Router Wizard.** Both wizards gain an **Import existing** button that adopts a
tunnel already configured on your routers (by hand or another tool) so it shows in the wizard and can be disabled or
deleted - without re-applying, re-keying or restarting the running tunnel ("adopt in place").

- **IPsec** - pick the local router, read its existing IPsec peers, review the settings TikManager reads live (crypto,
  subnets, IKE identities), and import. The peer, its identity and its policies are tagged in place; the shared
  profile/proposal and your own NAT/firewall are left alone. The **pre-shared key isn't read** - an imported tunnel is
  view/disable/delete right away, and re-applying (to fully manage it) is blocked until you enter the key under Edit.
- **WireGuard** - pick the interface on each end (they must be peered with each other); TikManager reads both routers
  live, reconstructs the tunnel, and tags the peers and routes in place. The interfaces and addresses are left alone.
- Imported tunnels carry an **"imported"** pill; editing and re-applying graduates them to fully managed.
- **Removing an imported tunnel is non-destructive.** Since importing only *adds a comment* to objects the wizard didn't
  create, "Remove from wizard" just clears that comment and forgets the tunnel - the peers, identities, policies, routes
  and interfaces are left exactly as they are, so the running tunnel keeps working. (To change or tear one down, Edit and
  re-apply first to bring it fully under the wizard.) Only static routes are tagged, so a router's dynamic "connected"
  route for the tunnel subnet is left alone.

Also: the Upgrades page's **Upgrade jobs** table now scrolls within the card (with a sticky header) instead of running
off the bottom of the page when there are many jobs.

## 3.1.0 - 2026-11-03

**New: Router Wizard** - a sidebar section (just below Dashboard) of guided, step-by-step jobs on your routers. Two
wizards to start:

- **WireGuard Builder** - connect two of a client's routers with a point-to-point WireGuard tunnel. Pick a hub (a new
  interface, or attach to one that's already there), a client router (it can even be at a different client), the tunnel
  addresses, and the subnets each end advertises - including downstream subnets. Routing is **static routes or BGP**
  (eBGP or iBGP): BGP reuses a router's existing AS so a new tunnel slots into an existing fabric, the hub acts as a
  route reflector for iBGP, and it advertises only your own subnets. Each tunnel is backed up first, tracked with live
  handshake/BGP status, and everything it writes is tagged so Disable/Delete removes exactly what it added.

- **IPsec Tunnel** - connect a MikroTik to an **any-brand** firewall (Fortinet, Cisco, SonicWall, pfSense...). TikManager
  configures the MikroTik end and gives you a copyable **far-end settings sheet** - all the parameters and the pre-shared
  key - to set up the other box. Policy-based IKEv2 by default with an Advanced editor for every phase-1/phase-2 value,
  lifetimes, PFS (including off), and IKEv1. You can set the **pre-shared key** (Generate / Copy) and name the tunnel up
  front, do **1:1 NAT (netmap)** for overlapping subnets (a whole mapped subnet, or specific host mappings), and set the
  **IKE identities (My ID / Remote ID)** - needed when the router is behind NAT. The pre-shared key is sealed on the
  server and only shown on an explicit Reveal.

Both wizards return to their tunnel list after Apply/Delete (the list refreshes itself while a tunnel is applying), and a
wizard-built tunnel shows a "wizard" link in "Existing VPNs on routers" to jump back to it.

Also in this release: the "What's new" walkthrough appears again after upgrades (its pointer had fallen behind).

## 3.1.0-beta.11 - 2026-11-03

- **IPsec wizard: set the IKE identities (My ID / Remote ID).** On the far-end step you can now set the local identity -
  essential when the router is **behind NAT**, where the automatic ID is the private IP and the far end rejects it. Set
  My ID to **Address = your public IP** (it must match the peer's remote-id); FQDN / user-FQDN / key-id are also
  available, and a Remote ID can be set to match what the far end sends. Both default to Auto. The far-end settings sheet
  lists the identity so the other box can be configured to match.
- **Spot wizard-built tunnels and jump back to them.** In "Existing VPNs on routers", a tunnel the Router Wizard created
  now shows a small **wizard ↗** link next to its name that opens its wizard page.

## 3.1.0-beta.10 - 2026-11-03

- **IPsec wizard: 1:1 NAT (netmap) for overlapping subnets.** On the Local subnets step you can now present a local
  network to the far end as a **different** range. Two kinds: a **mapped subnet** (e.g. `192.168.0.0/24` seen as
  `172.16.2.0/24`, host octet preserved so `.4` = `.4`), and **specific host mappings** (e.g. `172.16.0.5` =
  `192.168.0.4`, with any unmapped address deliberately unreachable). TikManager writes the netmap NAT pair and points the
  IPsec policy at the mapped range; the far-end settings sheet shows the mapped ranges (what the remote must use) plus the
  real-address translations for your records.
- **Name your tunnel up front.** The IPsec wizard now asks for a friendly tunnel name on the first step (e.g.
  "Connection to Pepsi") instead of only on the last.

## 3.1.0-beta.9 - 2026-11-03

- **IPsec wizard: more crypto control and a key you can see.** The Advanced section now also sets the **phase-1 and
  phase-2 lifetimes** (e.g. 8h / 1d / 30m), and the **PFS group** can be turned off ("none (off)"). The **pre-shared
  key** is now shown on the Review step with **Generate** and **Copy** buttons - set your own or generate a strong one,
  and copy it right there to configure the far end. (On the tunnel's page the key still has Reveal, now with a Copy
  button too.) The far-end settings sheet includes the lifetimes.

## 3.1.0-beta.8 - 2026-11-03

- **Fix: IPsec tunnels failed to apply** with *"unknown parameter comment"*. The IPsec profile and proposal menus have no
  comment field in RouterOS, so the wizard no longer tags them - it identifies them by their (TikManager-specific) name
  instead, and removes them that way. Re-apply any IPsec tunnel that landed in "Needs attention".

## 3.1.0-beta.7 - 2026-11-03

- **The tunnel list now refreshes itself while a tunnel is applying**, in both the WireGuard Builder and the IPsec
  Tunnel. After Apply you land on the list and the status updates on its own from "Applying..." to Active or Needs
  attention - no more manual refresh to find out what happened.

## 3.1.0-beta.6 - 2026-11-03

- **Wizards return to the tunnel list after Apply and Delete** instead of sitting on the review/status screen (both the
  WireGuard Builder and the IPsec Tunnel). The list shows the new or changed tunnel with its live status.
- **Router Wizard moved up the sidebar** to just below Dashboard.
- **BGP: a clear error instead of an invalid eBGP connection.** eBGP needs a different AS on each side; if both routers
  resolve to the same AS (for example both already run one shared BGP instance), the wizard now says so and stops,
  rather than pushing a connection RouterOS rejects with *"invalid 'remote-as' and 'local-role' combination"*. Use iBGP
  for a single shared AS. Deleting a BGP tunnel now also removes the shared `tikmanager-bgp` instance once no tunnel uses
  it, so a leftover AS can't trip up a later build.

## 3.1.0-beta.5 - 2026-11-03

- **New wizard: IPsec Tunnel** (Router Wizard > IPsec Tunnel). Connect one of a client's MikroTik routers to an
  **any-brand** firewall - Fortinet, Cisco, SonicWall, pfSense, anything that speaks IPsec. (MikroTik-to-MikroTik should
  still use the WireGuard Builder.) It's a guided, policy-based site-to-site tunnel: pick the local router and its
  subnets, enter the far end's address and subnets, and choose the encryption (modern IKEv2 / AES-256 / SHA-256 / DH
  group 14 + PFS by default, with an Advanced section for every phase-1/phase-2 value and an IKEv1 fallback).
- **One-sided, with a far-end settings sheet.** TikManager configures only the MikroTik (profile, proposal, peer,
  identity, a policy per subnet pair, NAT bypass and the IKE/ESP firewall rules), then the tunnel's page shows a
  **copyable parameter sheet** - all the values plus the generated **pre-shared key** (revealed on a button) and
  per-vendor notes - so you can set up the other box. Live IPsec state is shown, everything is tagged for clean
  Disable/Delete, and the router is backed up first. The pre-shared key is sealed at rest and never shown except on that
  explicit reveal.

## 3.1.0-beta.4 - 2026-11-03

- **Fix: BGP tunnels failed to apply** with *"unknown parameter address-families"* on RouterOS 7.24/7.25. The BGP
  connection no longer sends `address-families` (it defaults to `ip`, and RouterOS rejects it as an explicit REST
  parameter). Re-apply any BGP tunnel that landed in "Needs attention" after upgrading.

## 3.1.0-beta.3 - 2026-11-03

- **BGP routing in the WireGuard Builder.** On the Routing step you can now choose **BGP** instead of static routes, and
  pick **eBGP** (a different AS per side, the default for joining two sites) or **iBGP** (one shared AS) - with an info
  button explaining the difference. The wizard writes real RouterOS 7 BGP: it reuses the router's existing BGP instance
  and AS when there is one (so it slots into an existing fabric) or creates a shared `tikmanager-bgp` instance, advertises
  the chosen subnets via `output.network` + a firewall address-list, and for iBGP makes the **hub a route reflector** so
  spokes can reach each other. Each build also gets its own safety route-filters (advertise only your own subnets; accept
  only private ranges). BGP peers over the tunnel addresses; the tunnel still only passes the listed subnets. Removal
  takes out the connection, filters and address-list but leaves the shared instance in place.
- **"Router Wizard" landing.** The sidebar entry is now **Router Wizard** (same icon) and opens a page of tiles, one per
  wizard, with the WireGuard Builder as the first. More wizards will appear here as tiles.

## 3.1.0-beta.2 - 2026-11-03

- **WireGuard Builder: peers are now named after the router on the other end.** Each tunnel's peer shows the remote
  router's name (the hub's peer is named for the client router, and vice versa) instead of a generic tag, so the Peers
  list on the router reads clearly. The TikManager tag stays in the peer's comment, so Disable/Delete still removes
  exactly what the build added. Re-apply an existing tunnel to rename its peers. (Peer names need RouterOS 7.15+; on older
  routers the peer is still created, just without a name.)
- **WireGuard Builder: the client end can now be a router from a different client.** The Client router step has an
  organization picker, so you can connect a hub at one client to a router at another (for example a shared service or a
  site you host). It defaults to the hub's client.
- **WireGuard Builder: the tunnel status page no longer flickers.** It was redrawing the whole page every few seconds as
  the handshake age ticked, which reset buttons and scrolling; it now updates the status values in place.

## 3.1.0-beta.1 - 2026-11-03

**New: a Wizards section, starting with a WireGuard Builder.** A new **Wizards** group in the sidebar for guided,
step-by-step jobs. The first wizard connects two of a client's routers with a point-to-point WireGuard tunnel.

- **Wizards > WireGuard Builder** walks you through a hub-and-client tunnel: pick the hub (create a brand-new WireGuard
  interface, or attach to one that's **already on the router**), pick the client router, set the tunnel addresses and the
  subnets each end should reach - including **downstream** subnets behind another router (with a reminder that the
  downstream router may need its own route back). Both routers are backed up first.
- **Tracked and removable.** Each tunnel you build is listed with its live handshake status, and everything the wizard
  writes on a router is tagged `TikManager WG #<id>`, so Disable/Delete removes exactly what it added and never touches
  anything configured by hand. It sits alongside the existing managed Site-to-site VPN - it doesn't change it.
- **Static routing** for now; BGP is shown as a "coming soon" option and will arrive in a later release.
- **Fixed: the "What's new" walkthrough stopped appearing after an upgrade.** Its release pointer had fallen behind the
  shipping versions, so no tour matched the running version. It now tracks the current release again (and shows this one).

## 3.0.0 - 2026-11-03

**Automated Firmware updates fixed.** Scheduled and one-click RouterOS / RouterBOARD upgrades now run reliably across the
whole fleet - including the low-flash 16 MB boards (hEX, hAP ac² / ac) that used to reboot and come back on the old
version. (Despite the major version number, this is a normal one-click / in-app upgrade - **no manual steps**.)

- **Upgrades now use the router's native "Download & Install"** (`/system package update install`) - the same atomic
  operation Winbox does - instead of staging the package with `download` and then issuing a separate reboot. The old
  two-step path could leave a router on the old version, which is what made whole batches of 16 MB boards report *"didn't
  come back on 7.x after 15 minutes"* and trip the batch safety stop. RouterOS stages the packages in a reserved area, so
  **free flash space is irrelevant** - a 16 MB board with 3 MB free upgrades fine. TikManager now waits once (up to 30
  minutes) for the router to return on the new version, and the matching RouterBOARD firmware applies on the following
  reboot as before. Verified live on a 16 MB hEX: RouterOS 7.24.5 → 7.25.1 and firmware 7.24.5 → 7.25.1.

## 2.1.3-beta.1 - 2026-11-03

Upgrades now use the router's native Download & Install - fixes upgrades on low-flash boards. No manual steps.

- **RouterOS upgrades now use `/system package update install`** (the router's own "Download & Install", the same thing
  Winbox does) instead of staging the package with `download` and then issuing a separate reboot. The old two-step path
  could leave a router back on the old version - most visibly on **16 MB boards** (hEX, hAP ac²), which is why a batch of
  those would each report *"didn't come back on 7.x after 15 minutes."* The native install downloads, stages (in a
  reserved area - **free flash space doesn't matter**, a 16 MB board with 3 MB free installs fine) and reboots in one
  atomic operation, and TikManager waits once (up to 30 min) for the router to come back on the new version. This is
  what was holding up the big Alliance Ag batch.

## 2.1.2-beta.2 - 2026-11-02

More clickable tiles, no manual steps.

- **Summary tiles are clickable on more pages.** On **Router health** the Critical and High tiles filter the findings by
  severity (the category tiles already did); on **Compliance** the "Not met" tile shows only the controls not met; and on
  **Upgrades** "Routers with a RouterOS update" filters the list and the job tiles jump to the upgrade jobs. Each scrolls
  you to the matching list. (The dashboard and Backups tiles were already clickable.)

## 2.1.2-beta.1 - 2026-11-02

Sign-ins & events page, no manual steps.

- **Click an address to look it up.** On Sign-ins & events, clicking an address (in Top addresses or the Events list)
  opens a panel with where it is (country and network / ASN, from the IPinfo Lite data TikManager already holds locally),
  its reverse DNS, what it's been doing over the last 90 days (failed sign-ins, the usernames and routers it tried,
  first / last seen), and whether it's blocked right now - with buttons to block it on every router, unblock it, or jump
  to its events, and links to IPinfo, AbuseIPDB and VirusTotal.
- **The Sign-ins & events summary tiles are clickable.** TikManager / Ubuntu server / Router filter the Events list to
  that source and jump to it.

## 2.1.1 - 2026-11-02

The full release of 2.1.1-beta.1 and beta.2. No manual steps.

- **Telegram as a webhook format.** Alerts can now go to Telegram: pick **Telegram** when adding a webhook (Alerts >
  Webhooks), paste a bot token from **@BotFather** and the **chat id**, and each alert - when it opens and when it clears
  - arrives as a Telegram message, with an emoji for opened / resolved, the router and client, and a link back into
  TikManager. The bot token is stored encrypted like every other webhook secret.
- **Adopting a router on RouterOS 7.13+ in `mode: home`** needs device-mode's `fetch` turned on first
  (`/system device-mode update fetch=yes`, confirmed in person with the button or a power-cycle). The **Adding routers**
  section and the adoption troubleshooting now spell this out.

## 2.1.1-beta.2 - 2026-11-02

Telegram alerts, no manual steps.

- **Telegram as a webhook format.** Alerts can now go to Telegram: pick **Telegram** when adding a webhook (Alerts >
  Webhooks), paste a bot token from **@BotFather** and the **chat id**, and each alert - when it opens and when it clears
  - arrives as a Telegram message, with an emoji for opened / resolved, the router and client, and a link back into
  TikManager. The bot token is stored encrypted like every other webhook secret, and the sendMessage URL is built from
  it (never shown back to the browser). Works for a direct chat, a group (negative id) or a channel (bot added as admin).

## 2.1.1-beta.1 - 2026-11-02

Docs only, no manual steps.

- **Adopting a router on RouterOS 7.13+ in `mode: home`** needs device-mode's `fetch` turned on first, or the adoption
  command stops with `failure: not allowed by device-mode`. The **Adding routers** section now has the
  `/system device-mode update fetch=yes` step and the in-person confirmation it needs (reset/mode button or a cold
  power-cycle - a software reboot doesn't count), plus a note to enable `scheduler` too for the firewall-rule undo and
  on-router Tasks. The adoption troubleshooting now names the error.

## 2.1.0 - 2026-10-28

Remote access: clearer Windows setup, and the tab stays put (release of 2.1.0-beta.1). No manual steps.

- **How to run a WireGuard tunnel as an always-on Windows service.** The Remote access tab now spells out the two ways to
  connect a Windows PC once someone has their `.conf` - the simple GUI import, or installing the tunnel as a Windows
  service so it connects at startup with no WireGuard window open (best for unattended or headless PCs). A **Copy link**
  button for the WireGuard for Windows download page and a **Copy command** button for the
  `wireguard.exe /installtunnelservice` command, placed above the connection log.
- **The Remote access tab no longer auto-refreshes** every 30 seconds, so it doesn't jump while you read the steps or copy
  a command; switch tabs and back to pull fresh connection status.

## 2.1.0-beta.1 - 2026-10-28

- **Remote access: how to run a tunnel as an always-on Windows service.** The Remote access tab now spells out the two
  ways to connect a Windows PC once someone has their `.conf` - the simple GUI import, or installing the tunnel as a
  Windows service so it connects at startup with no WireGuard window open (best for unattended or headless PCs). There's
  a **Copy link** button for the WireGuard for Windows download page and a **Copy command** button for the
  `wireguard.exe /installtunnelservice` command, with a note on removing it again. (The RMM install script already did all
  this automatically; this is for setting one up by hand.)

## 2.0.1 - 2026-10-19

The full release of 2.0.1-beta.1 to beta.4 - fixes for big and busy routers, no manual steps.

- **Firewall tab on big routers** - rules show as soon as they're read; address lists (tens of thousands of entries with
  region blocking / known bad networks) are counted in the background instead of holding up the tab. Rule reads get a
  minute on core routers.
- **Flows can't slow TikManager down any more** - at most 40 flow packets a second are read per router; the rest are
  dropped unread.
- **Flows packet sampling** - every packet, 1 in 10, 1 in 100 or 1 in 1,000 (RouterOS 7), picked when turning Flows on
  and changeable any time; bytes are multiplied back up. A router over budget is sampled more thinly by itself, and Flows
  is turned off only when even 1 in 1,000 is too much.
- **Routers with WebFig over HTTP off** no longer show offline for 10 minutes after one slow HTTPS answer.
- **What's new** - the 2.0 tour also shows for anyone upgrading straight to 2.0.1 (not again for those who've seen it).

## 2.0.1-beta.4 - 2026-10-19

- **Flows on busy and core routers: packet sampling** - when turning Flows on, pick how much the router looks at: every
  packet (branch routers), 1 in 10, 1 in 100 or 1 in 1,000 (core routers), and change it any time in the Flows sidebar.
  TikManager multiplies the bytes and packets back up, so the figures are estimates, but the top talkers, destinations and
  countries come out the same. A router that sends more than TikManager reads is now sampled more thinly by itself, a
  step every 5 minutes, and Flows is turned off only when even 1 in 1,000 is too much (or the router can't sample).
  Sampling needs RouterOS 7; turning Flows off puts the router's own sampling settings back.

## 2.0.1-beta.3 - 2026-10-19

- **Firewall tab still slow to load on a router with region blocking or big blocklists** - counting the address lists
  meant reading every entry (tens of thousands with region blocking / known bad networks), which ran past its limit and
  held up the whole tab for a minute and a half. The rules now show as soon as they're read, and the address lists are
  counted separately in the background (kept for 10 minutes; changing an address list refreshes them).

## 2.0.1-beta.2 - 2026-10-19

- **Flows on a busy core router slowed all of TikManager** - a router carrying a lot of traffic sends thousands of flow
  packets a second, and TikManager read every one, so its requests to routers started timing out (routers flapping
  offline, the Firewall tab not loading). Each router's flow packets are now read up to 40 a second (templates always) and
  the rest dropped unread, and a router that stays over that for 5 minutes gets Flows turned off, with an event saying
  why. Flows is meant for branch routers, not the core.

## 2.0.1-beta.1 - 2026-10-19

- **Firewall tab stuck on "Reading the rules…" on big routers** - reading every filter / NAT rule (and the address lists)
  had the usual 8 seconds, which a core router with a large ruleset can't answer in; the read timed out after a long
  wait. These reads now get a minute.
- **Routers with WebFig over HTTP off showed offline for 10 minutes after one slow HTTPS answer** - after an HTTPS hiccup
  TikManager used HTTP for 10 minutes, and HTTP is refused on those routers. Now a refused HTTP goes straight back to
  HTTPS (with a longer timeout), and the router stays online.

## 2.0.0 - 2026-10-19

TikManager 2 - the full release of 2.0.0-beta.1 to beta.25. A new major version for its size, but **no manual steps**:
existing data, settings and routers keep working - upgrade with the button. (The updater opens UDP 2055 on the tunnel
only, for Flows. Region blocking and the ISP names need a free IPinfo Lite token - Security > Blocking.)

**Security**
- **Region blocking** (Security > Blocking) - per client, Block or Allow only a list of countries, Incoming, Outgoing or
  Both, with per-router exceptions (leave a router out, or let countries through on just that router). Country data from
  IPinfo Lite, downloaded daily by TikManager. Built for small routers: a RAM-only address list loaded in batches with a
  CPU watchdog, skipped where it would need more than a quarter of the free memory, rules held off after a restart until
  the list is back. TikManager, the routers' own addresses and addresses your people use are never blocked; TikManager's
  own addresses are let through before any drop rule, and rule changes are tested like Safe Mode.
- **Block known bad networks** - Spamhaus DROP and FireHOL Level 1, both directions, per client.
- **Security menu** - Sign-ins & events, Blocking, Vulnerabilities and Compliance under their own heading; Monitoring >
  Performance & security is now **Router health**.
- **Technician roles** - build roles from individual permissions (devices, router configuration, Winbox, upgrades,
  backups, remote access, VPNs, tasks, Flows, blocking, clients, technicians, alerts, integrations, settings); pick the
  role new Microsoft sign-ins get, or have them wait for one. The server enforces every permission.
- **Routers' HTTPS certificates are pinned** - a changed certificate is refused (never accepted silently, never a reason to
  drop to HTTP) until a technician trusts it.
- Security review fixes: configuration backups need the backups permission; task placeholders are escaped; links from
  outside data open http(s) only.

**Monitoring**
- **Critical checks** - addresses a client's routers must reach (all routers, tagged routers or chosen ones, with
  exclusions), pinged every minute from each router (optionally from its LAN address), with a Critical check down alert,
  a filter, and a card on each router page.
- **ISPs** (Network > ISPs) - each router's ISP per internet link, a possible-outage warning and alert when several
  routers on the same ISP drop together, and Cloudflare Radar outages (optional free token, with Test).
- **Flows (pilot)** - router page > Flows: who talks to what, with names, country, organisation and service, filters,
  CSV and what blocking dropped. Opt-in per router (128 MB+), over the tunnel.

**Dashboards and the app**
- **Dashboard boards** - Overview, Network, Security and Maintenance tabs; every tile clicks through; the refresh keeps
  your board and place.
- **Phone dashboard** - opens on phones: what needs attention, router search, alerts; and TikManager **installs as an
  app** (Android: Install app; iPhone: Add to Home Screen) with its own icon.
- **Message Center** - the bell: release notes and notices for each person, acknowledged one by one or all at once,
  including a guide to putting TikManager on your phone.

**Updates and adoption**
- Upgrade now checks for updates first, so a newer beta is never refused.
- Each version tag gets a GitHub Release automatically; installs and updates download its file, so **Downloads from
  GitHub** (Version & updates) counts them.
- Re-adopting a router repairs a TikManager firewall rule left pointing at a removed interface, removes old tunnel
  addresses and accepts the tunnel's port.

## 2.0.0-beta.25 - 2026-10-19

- **Critical checks filter, by router** - typing a router's name kept every check that router is on (a check for all of a
  client's routers includes all of them), so the list barely changed. Now matching routers are listed with their result
  for each check right under the filter box, and checks still narrow by name, address, client or tag.

## 2.0.0-beta.24 - 2026-10-19

- **Dashboard: the 30-second refresh jumped to another board and back to the top** - opened from the left menu, the
  refresh redrew the board last picked in this browser (which another tab, or the installed app, may have changed)
  instead of the one on screen. It now refreshes the board you're looking at and keeps your place on the page.

## 2.0.0-beta.23 - 2026-10-19

- **Re-adopting a router repairs TikManager's firewall rule** - when the router's `tikmanager` interface had been removed
  (a reset, or by hand) and the adoption command was run again, the new interface was created but the existing
  "TikManager" accept rule still named the removed one (`in-interface=*E`, "no interface"), so the router's own firewall
  dropped TikManager. The adoption command now points that rule at the current interface, switches it on and moves it to
  the top; removes tunnel addresses left on a removed interface; and accepts the tunnel's UDP port
  ("TikManager tunnel"), so a short connection-tracking UDP timeout (e.g. `udp-timeout=10s`) can't cut TikManager off.
  WireGuard ignores anything not signed with TikManager's key, so that port reveals nothing.

## 2.0.0-beta.22 - 2026-10-19

From the 2.0 beta test:

- **Critical checks: a filter** - type part of a check's name, address, client, tag or router to narrow the list.
- **Flows: filter dropdowns** - Client, Country, Service and Direction above the list (clicking a value in the table still
  filters too).
- **Version & updates: What's new in past releases / Downloads from GitHub stay open** - they closed by themselves while a
  check was running and the card refreshed.
- **Network > ISPs: Test for the Cloudflare Radar token** - checks it straight away and says what came back.

## 2.0.0-beta.21 - 2026-10-19

- **Region blocking: the Include checkbox snapped back** when ticked or unticked, so leaving a router out looked like it
  did nothing. It now keeps your change, the row says "left out when saved" / "included when saved", and Save and apply
  stores it.

## 2.0.0-beta.20 - 2026-10-19

Security review fixes:

- **Configuration backups need the backups permission to view, compare or download** (one router or the all-routers
  zip). They include secrets (passwords, keys); before, any technician could open them, Read-only included.
- **Task placeholders are escaped** - `{{identity}}`, `{{name}}`, `{{site}}`, `{{client}}` are filled in as safe RouterOS
  string content (quotes, `$`, `?` and backslashes escaped; `; [ ] { }` and control characters removed), so a router
  identity (set on the router itself) can't add commands to a task's script. Use placeholders inside quotes.
- **Links from outside data only open http(s) addresses** (Cloudflare Radar outage links and the other links built from
  stored or downloaded URLs) - never `javascript:` or `data:` links.

## 2.0.0-beta.19 - 2026-10-19

- **Install and update counts** - every version tag pushed to GitHub now gets a GitHub Release automatically
  (`.github/workflows/release.yml`): the download file `tikmanager-<version>.tar.gz` and that version's changelog
  section as notes, betas marked as pre-releases. The installer and the one-click updater download that file (falling
  back to the tag's archive for older versions), so GitHub counts each install and update per version - shown on Admin >
  Settings > Version & updates > **Downloads from GitHub**.

## 2.0.0-beta.18 - 2026-10-19

- **Routers' HTTPS certificates are pinned** - every HTTPS connection to a router now checks the certificate against the
  SHA-256 TikManager saw when it switched the router to HTTPS (routers switched before this: the first certificate seen
  from now on). A different certificate is refused - never silently accepted and never a reason to fall back to HTTP -
  the router shows the error, an event records the old and new fingerprints, and **Trust the new certificate** on the
  router's Settings tab (Management connection; "config" permission) accepts it when the change was expected (a renewed
  or replaced certificate). Before, the certificate was recorded but not checked.

## 2.0.0-beta.17 - 2026-10-17

- **Each router's ISP, per internet link** - shown on the router page (Internet links > ISP) and found every 10 minutes:
  the link's own public address looked up in the IPinfo data (provider name, ASN, country); behind a modem's or the
  carrier's NAT, the public address the router actually reaches TikManager from (its WireGuard endpoint - this also keeps
  the router's public address current); for LTE / 5G, the operator the modem reports. A backup link behind NAT is
  remembered from when it last carried traffic.
- **Network > ISPs** - every ISP your routers use, with each router and link on it, its status and public address, and
  known problems: **possible outage** when several routers on the same ISP lose that link or go offline together (at
  least 2, and at least 30% of its links); routers without a detected ISP are listed too.
- **Cloudflare Radar** (optional, free API token with Radar Read - Network > ISPs or Admin > Integrations) - Cloudflare's
  verified outages for each ISP in use, last 7 days, checked every 30 minutes.
- **Alerts**: a new **Possible ISP outage** alert (one per ISP, listing the routers), and internet-link-down alerts now
  say when other routers on the same ISP are down too ("likely an ISP outage") or Cloudflare reports one. The Network
  dashboard has an **ISP outages** tile.
- The IPinfo data now keeps each network's ASN (downloaded again with the next daily update).

## 2.0.0-beta.16 - 2026-10-17

- **Critical checks** (Monitoring > Critical checks, and a card on each router's page) - addresses a client's routers must
  always reach (a file server, a phone system, the far end of a VPN). A check applies to all of a client's routers, the
  ones with a tag, or chosen routers - with exclusions for routers that don't need it (**Exclude** on the check, or
  **Exclude this router** on the router page). **Add a check** on a router page makes one for that router.
  - Each online router pings the address every minute (3 pings), optionally **from its LAN address** for site-to-site
    VPNs that only carry LAN-to-LAN traffic. It's **down** after the chosen number of failed rounds in a row (default 3) -
    a router event, and the new **Critical check down** alert (Alerts; after 2 minutes by default; Teams, email,
    ConnectWise and webhooks like the others), resolved when it answers again. An offline router's checks aren't judged.
  - Shown on the Network dashboard (a tile and a list) and the phone dashboard's Needs attention.
  - Editing checks needs the "devices" permission (renamed to include critical checks).

## 2.0.0-beta.15 - 2026-10-17

- **Your own technician roles** (Admin > Technicians > Roles) - a role is a set of permissions, ticked one by one: adopt and
  manage devices, change router configuration, Winbox (full - without it, read-only), upgrades, backups and configuration
  downloads, remote access, site-to-site VPNs, scripts and tasks, Flows, blocking, clients and client users, technicians
  and roles, alerts, integrations, settings. Administrator, Technician and Read-only stay as built-in roles (Copy one to
  start your own). The server checks every change against the person's role and says which permission is missing.
  Existing technicians keep the role they had. Only administrators make administrators; the last administrator can't
  be demoted; people can only hand out permissions they have.
- **Default role for new Microsoft sign-ins** (Admin > Technicians) - any role, or **No access (waiting)**: the account
  appears on the Technicians list marked "waiting for a role" and can't use TikManager until you give it one. Addresses
  listed as administrators in the server settings are always administrators.
- **Messages for everyone, now and later** - a notice can be marked **Show to new users too**, so accounts created later
  get it as well. TikManager posts one itself: **Put TikManager on your phone's home screen** (iPhone, Android, Windows /
  Mac steps), to everyone.

## 2.0.0-beta.14 - 2026-10-17

- **Message Center** - a bell, top right, with a count of unread messages: each new version's release notes (added by
  itself when the server starts on a new version) and notices administrators post (to technicians or everyone). Click
  the bell for the newest, or open the **Message Center**: Unread / All, open a message to read (and acknowledge) it,
  select several and **Acknowledge selected** or **Mark unread**, or **Acknowledge all** at once. Each person has their
  own. New accounts start with the last 14 days only.
- **Install TikManager on a phone or computer** - TikManager now has an app manifest and icons, so Android (Chrome:
  menu > Install app / Add to Home screen), iPhone and iPad (Safari: Share > Add to Home Screen) and Chrome / Edge on a
  computer install it as an app with its own icon, opening straight to the Dashboard without the browser bars.
- **Dashboard tabs didn't switch boards** - clicking Network, Security or Maintenance reloaded the board you were on.
  Fixed. Clicking a page in the left menu (Dashboard included) now starts at the top of the page.

## 2.0.0-beta.13 - 2026-10-17

- **Phone dashboard** - on a phone (a screen up to 700 px wide) the Dashboard opens a version made for it: a green /
  amber / red banner (**All good** or **N need attention**), Online / Offline / Alerts / Issues buttons, a search box to
  find a router by name, client, site or address, **Needs attention** worst first (possibly compromised, offline,
  internet links and BGP peers down, backup problems) - each one tap from its router page - open alerts and recent
  events. Refreshed every 30 seconds (not while typing). **Full dashboards** at the bottom switches that phone to the
  normal boards; **Phone view** on the tabs switches back. Works for client users too (their own routers; alerts and
  backups are for technicians).

## 2.0.0-beta.12 - 2026-10-17

- **Dashboards, like Report Center's** - the Dashboard has tabs: **Overview** (as before), **Network** (routers online,
  internet links and BGP peers down, latency, packet loss, busiest CPUs and memory, links dropping most), **Security**
  (technicians: failed sign-ins and the top addresses behind them with their country, auto-blocked addresses, what region
  blocking and known bad networks dropped by country, routers with CVEs, blocking coverage) and **Maintenance**
  (technicians: backup problems, routers behind on RouterOS, firmware to apply, what's scheduled in the next 7 days,
  failed upgrades, discontinued models). The last board picked is remembered; `#dashboard/network` etc. link straight
  to one. Built from what TikManager already stores - nothing extra is read from routers.
- **Every dashboard tile does something** - click it to jump to its list on the board (highlighted), or to open the page
  that deals with it (Routers, Blocking...).

## 2.0.0-beta.11 - 2026-10-17

- **Security has its own heading in the menu**, with **Sign-ins & events** (the old Security page: sign-in attempts,
  top addresses, events), **Blocking** (auto-block, region blocking, known bad networks), **Vulnerabilities** (RouterOS
  security releases and CVEs) and **Compliance** (moved from Monitoring).
- **Monitoring > Performance & security is now Router health** (same checks and one-click fixes), so there's one place
  called Security.

## 2.0.0-beta.10 - 2026-10-17

- **Region blocking: Save token did nothing** - the request read its body twice and the second read waited forever, so
  the IPinfo token was never stored and no answer came back. Fixed, and the server now keeps a request's body after the
  first read, so no other page can hang the same way.

## 2.0.0-beta.9 - 2026-10-17

- **Region blocking: the country box said nothing when there was no country data** - with the known-bad-network lists
  downloaded but no IPinfo data yet, typing a country found nothing. The box is now replaced by why: the IPinfo token
  isn't saved, the download is running, or the download failed (with IPinfo's error).

## 2.0.0-beta.8 - 2026-10-16

- **Flows: Turn on Flows failed with `input does not match any value of version`** (RouterOS 7.24) - MikroTik's docs say
  `IPFIX`, the router wanted something else. TikManager now tries `ipfix`, `IPFIX` and `10`, then falls back to NetFlow v9
  (the collector reads both). Nothing on the router changed in the failed attempt.

## 2.0.0-beta.7 - 2026-10-16

- **Flows: Turn on Flows failed on real routers** with `unknown parameter comment` - RouterOS Traffic Flow targets have
  no comment. TikManager's target is now recognised by its address and port (TikManager's tunnel address, UDP 2055); the
  version is sent as `IPFIX`, and if a router doesn't know `src-address` the target is added without it. The failed
  attempt changed nothing on the router.

## 2.0.0-beta.6 - 2026-10-16

- **Upgrade now checks for updates first** - when a newer version came out after the last hourly check (e.g. beta.5
  published while beta.4 was on offer), the page now offers the newest one straight away instead of the updater
  refusing the older one ("isn't the newest beta - not installed"). That message now also says what to do: Check for
  updates, then Upgrade now.

## 2.0.0-beta.5 - 2026-10-16

- **Block known bad networks** (Security > Region blocking, per client, with or without region blocking) - hijacked and
  criminal networks, botnet controllers and the worst attackers from **Spamhaus DROP** and **FireHOL Level 1**, dropped
  in **both directions** on the client's routers.
  - TikManager downloads both lists daily (free, no sign-up; a few thousand networks), keeps only public IPv4 networks
    (FireHOL Level 1 also lists private and reserved ranges - those are left out) and merges them. If a list can't be
    downloaded, its last good copy is kept; a result over 20,000 networks isn't used.
  - Same safeguards as region blocking: a second RAM-only address list (`tikmanager-threat`), loaded in batches with the CPU
    watchdog, counted in the same memory budget, TikManager and everything never-blocked cut out, rules after
    TikManager's return rules, Safe Mode on rule changes, the startup guard after a reboot, per-router Include.
  - Flows > Blocked shows which drops came from region blocking and which from the known-bad lists (log prefix
    `tm-threat-`).

## 2.0.0-beta.4 - 2026-10-16

- **Flows (pilot)** - router page > **Flows**: who on the network talks to what, like UniFi's Insights > Flows. Each
  conversation with the client (named from DHCP leases), destination, country and organisation (IPinfo Lite), service,
  direction, download and upload; top destinations, clients, countries and organisations; 1h / 1D / 1W; search; click any
  client, destination, country, organisation, service, protocol or direction to filter on it; **Download CSV**. **Blocked**
  shows what region blocking dropped (a sample).
  - **Opt-in per router**, off by default, and refused on routers with less than 128 MB of memory. Turning it on sets
    RouterOS Traffic Flow (a 4k-entry cache - about 1 MB - and short timeouts; left as it is if Traffic Flow is already in
    use) and a target to TikManager's tunnel address, UDP 2055 - over the WireGuard tunnel only. Turning it off puts the
    router's previous Traffic Flow settings back.
  - TikManager collects IPFIX / NetFlow v9 and keeps 10-minute summaries for 7 days (at most 4,000 conversations per router
    per 10 minutes; at most 1.5 million rows per router).
  - Routers using FastTrack (MikroTik's default firewall) list every conversation, but their byte counts are far too low -
    FastTracked packets skip Traffic Flow. The tab says so; TikManager doesn't turn FastTrack off.
  - The server's firewall allows UDP 2055 on the tunnel only (the updater adds the rule).
- **Region blocking logs a sample of what it drops** (at most 6 connections a minute per router, prefix `tm-geo-`) for
  Flows > Blocked.
- The IPinfo data also keeps each range's organisation, for Flows.

## 2.0.0-beta.3 - 2026-10-16

- **Region blocking can never block TikManager** - the rules are now jumps (new connections on the internet links) into
  TikManager's own chains, `tikmanager-geo-in` / `tikmanager-geo-out`, whose first rules return TikManager's addresses
  (its web address and the WireGuard endpoint the routers dial) to the router's normal rules before anything is dropped -
  whatever the country list holds. In Allow mode private addresses (an upstream router, CGNAT) return too. If
  TikManager's address can't be looked up, nothing is changed.
- **Safe Mode for region rules** - before changing a router's region rules TikManager arms an undo on the router, then
  checks it can still reach the router; if not, the router removes the region rules by itself within 5 minutes, an event
  says so, and that router isn't retried automatically for 24 hours (**Sync now** retries).
- Dropped counts only the drop rules.

## 2.0.0-beta.2 - 2026-10-16

- **Region blocking: typing a country works** - the country boxes (Countries, and Let through here per router) now
  suggest matches as you type (by name or 2-letter code, with entry counts); Enter or a click adds it, arrow keys move
  through the list. Before, only an exact pick from the browser's list was accepted. Picking and removing countries no
  longer re-reads the page from the server, so it's instant.

## 2.0.0-beta.1 - 2026-10-16

TikManager 2 - a new major version for a big new feature. **No manual steps**: existing data and settings keep working,
upgrade with the button (beta channel).

- **Region blocking** (Security > Region blocking) - per client, like UniFi's: **Block** or **Allow only** a list of
  countries, **Incoming** (from the internet to the router and its port forwards - the default), **Outgoing** (from the
  client's network out, with a warning: big services answer from all over the world) or **Both**.
  - Country data from **IPinfo Lite** (free token from ipinfo.io, entered on the Security page or Admin > Integrations and
    stored encrypted). TikManager downloads it daily and merges each country into the fewest networks; routers never
    download anything. IPv4 only for now.
  - **Never blocked**: TikManager's server, every router's own addresses, addresses your people used in the last 90 days
    (TikManager and router sign-ins, remote access), the auto-block whitelist and the client's own exceptions - cut out
    of the list in Block mode, added to it in Allow mode.
  - **Per router**: leave a router out, or **let countries through** on just that router (Block: left off its list;
    Allow: added to it).
  - **Safe on small routers**: one address list (`tikmanager-geo`) whose entries have a timeout, so it lives in RAM only
    (no flash writes, not in exports or backups; renewed weekly); loaded 150 entries at a time with pauses, slowing down
    when the CPU is busy and pausing above 85%; later changes send only the differences. A router where the list would
    take more than a quarter of its free memory is skipped (shown per router). Rules are firewall filter rules with
    `connection-state=new` on the internet links, so replies and TikManager's tunnel aren't touched.
  - **After a restart** the list is gone (RAM only), so a startup scheduler disables the region rules until TikManager
    has loaded it again - Allow mode can't lock everyone out.
  - Per router: status (loading, active, paused, not enough memory), entries, packets dropped; router events and the
    audit log record each change.

## 1.46.1 - 2026-10-16

The full release of 1.46.1-beta.1 to beta.5 - a patch with new monitoring: existing data and settings keep working,
upgrade with the button.

- **BGP monitoring** - on routers running BGP (an enabled BGP instance on RouterOS 7.20+, or configured connections on
  older 7.x), every BGP connection is checked each minute against its session: router events when a peer drops or comes
  back, a **BGP peer down** alert (after 3 minutes by default) and a finding on Performance & security. Peers written with
  a prefix (`remote.address=10.10.7.100/32`) count as one peer; listening ranges are left out.
- **Routing tab** on the router page: BGP (peers, when last checked, **Check now**), OSPF (instances, areas, neighbors and
  their state), RIP (instances, neighbors) and the route table (active routes by protocol, default routes), read live
  with Refresh.
- **Version & updates**: **Installed** and **Last checked** with dates and times, and **What's new in past releases** - the
  release notes of this release line and the 5 before it, with their tours where they have one.
- **Update checks read every version tag** (all pages, not only the first 100) - in TikManager, the one-click updater and
  the installer.

## 1.46.1-beta.5 - 2026-10-16

- **Version & updates shows dates and times**: **Installed** - when this version was installed (and the version it was
  upgraded from, when the one-click updater did it) - and **Last checked** with the date and time of the last update check
  (plus how long ago). **Check for updates** checks right away, as before.

## 1.46.1-beta.4 - 2026-10-16

- **Fix: BGP didn't show on routers whose peers are written with a prefix** (`remote.address=10.10.7.100/32`, as RouterOS
  7.20+ shows them) - those were taken for listening ranges and left out. A /32 (or /128) is one peer; only real ranges
  (dynamic peers) are left out.
- **Routing tab** on the router page (technicians): **BGP** (the monitored peers, when they were last checked, and
  **Check now** - reads the router's BGP settings and sessions straight away), **OSPF** (instances, areas, neighbors with
  their state - Full or not, up for, state changes), **RIP** (instances and neighbors) and **Routes** (active routes counted
  by protocol and the default routes). Read live when the tab opens, with **Refresh**; the route table isn't listed when BGP
  brings in more than 5,000 prefixes. The BGP card moved here from the Overview.

## 1.46.1-beta.3 - 2026-10-16

- **BGP monitoring** - only on routers running BGP (an enabled BGP instance on RouterOS 7.20+; on older RouterOS 7, configured
  connections). Each enabled BGP connection (the configured peer, not a listening range) is checked every minute against
  /routing/bgp/session: established, or down - including a peer that never answers, which has no session at all. A **BGP**
  card on the router's Overview (peer, remote address and AS, established / down, for how long, prefixes), router events
  when a peer drops or comes back, a **BGP peer down** alert (Alerts settings, after 3 minutes by default - ticket, Teams,
  email like the others) and a high finding on Performance & security. New peers appear with the next settings read
  (within 15 minutes).

## 1.46.1-beta.2 - 2026-10-16

- **What's new in past releases** (Admin > Settings > Version & updates): this release line and the 5 before it, each
  with its release notes (every full release in that line, from the changelog the installation shipped with - works
  offline) and a **Tour** button for releases that have a What's new tour (1.46 so far; later releases keep theirs).
  Looking at a past tour doesn't change what the next update shows.

## 1.46.1-beta.1 - 2026-10-16

- **Update checks read every version tag**: GitHub lists at most 100 tags per request and this project is close to
  that, so TikManager's update check, the root updater (Upgrade now) and the installer now read all the pages (up to
  1,000 tags) instead of only the first 100. Nothing changes for you today - it keeps future versions from being
  missed. (The Beta channel already offers a full release when it's newer than the newest beta.)

## 1.46.0 - 2026-10-16

The full release of the 1.46.0 betas (beta.1 to beta.23) - a minor version: existing data and settings keep working,
upgrade with the button. Details of each change are in the beta sections below.

- **Remote access with WireGuard for Windows** (router page > Remote access) - an SSTP replacement: per-person keys and
  configs, the router's MikroTik Cloud DNS name as the address, office DNS with the domain (search suffix, and a name
  rule pinning it to the office DNS server), per-person access limits enforced by the router, expiry dates, disable /
  enable, a one-time config download or an **RMM install script** (installs WireGuard and the tunnel as a service), a
  400-day connection log with CSV export, unusual-connection alerts (new address, key used from two places) and a
  warnings box on handing out access safely.
- **Performance & security dashboard** (Monitoring) - every router checked for internet problems, performance, exposed
  services, weak encryption and old VPNs, VPN problems, updates and CVEs, backups and hygiene.
- **One-click fixes** - backed up first, one setting changed, re-checked; Fix all with per-router progress in the
  background, Copy failures / Copy results, and **Show routers - pick which** to fix only some. Fixes that touch how
  TikManager reaches a router arm an undo on the router first.
- **Accept a finding** with a reason - it leaves the dashboard and shows in compliance as met with a documented exception.
- **Compliance** (Monitoring) - CIS Controls v8, NIST SP 800-171 / CMMC Level 2, PCI DSS 4.0 and HIPAA, with a branded
  **client report** (print / save as PDF) and a CSV for auditors.
- **HTTPS management connection** - Switch to HTTPS (router Settings, or Fix all): keeps a router's www-ssl port and
  certificate (8443 when SSTP holds 443), never leaves www-ssl open to the internet, switches only once HTTPS answers,
  and falls back to HTTP safely (reads only; never a repeated change). Then WebFig over plain HTTP can be turned off -
  only after a backup is proven over HTTPS alone. WebFig is never disabled while TikManager depends on it.
- **Security page and auto-block** - "blocked" says what it is (routers: dropped on N of M; server SSH via fail2ban; was
  blocked), **Unblock** on Top addresses (routers, and fail2ban on TikManager's server through a new root helper),
  instant Unblock, and blocking now adds the drop rule to routers that lack it (a setting can turn that off).
- **VPNs tab** on every router page; **paste coordinates** from Google Maps into a router's location; **What's new
  tour** after updates (once per full release).
- **Fixes**: router pages failing to load (beta.2), SSH strong-crypto and MAC Telnet fixes on routers that refused them,
  HTTPS certificate signing ("CA not found"), backups cut off over HTTPS, Logs > Export CSV, Security "show", a finished
  fix box that kept coming back, router pages scrolling sideways on narrow screens, and RouterOS 7.20+ (renamed
  "available-from", and dynamic connection entries no longer read as open services). Sign-in errors during setup now
  say how to fix them.
- **Faster**: indexed queries for the dashboard's recent events, Performance & security, the remote access log, and a
  lighter VPNs tab.

## 1.46.0-beta.23 - 2026-10-16

- **Fix: services already limited kept showing as open** (e.g. "Limit WebFig over HTTPS" listed a router whose www-ssl
  was already limited to the LAN and TikManager). RouterOS 7.20+ also lists each open connection in /ip service as a
  dynamic entry - TikManager's own HTTPS session shows up as a second "www-ssl" with no address list - and that entry
  was read as the service. Dynamic and connection entries are now ignored everywhere (Performance & security,
  Compliance, the WebFig fixes, Switch to HTTPS and the Winbox relay check). Routers read before this update are
  right straight away; the next settings read (15 minutes) also records which entries are dynamic.

## 1.46.0-beta.22 - 2026-10-16

- **One-click fixes: see and pick the routers** - each kind of fix has **Show routers - pick which**, listing the
  routers it applies to (with their client) with a checkbox each (all ticked), plus All / None. Untick the ones to
  leave alone and the button becomes **Fix N selected**. The choice stays while you're on the page.

## 1.46.0-beta.21 - 2026-10-16

- **Blocking now actually blocks**: whenever an address is blocked (by hand or automatically), TikManager adds the
  auto-block drop rule (`/ip firewall raw ... action=drop src-address-list=tikmanager-blocklist`) to every online
  router that doesn't have it - before, a router without it only listed the address, so the block did nothing there.
  The rule drops only addresses on the list. Auto-block > Settings has a checkbox to turn this off (on by default).
- **Fix: Logs > Export CSV failed** ("Something went wrong on the server") - a CSV export added to the same part of
  the server in 1.46.0-beta.6 broke it. A check for that kind of mistake now covers the whole code.

## 1.46.0-beta.20 - 2026-10-16

- **Fix: Auto-block's Unblock seemed to do nothing** - it took the address off every router one after another before
  answering (minutes with many routers), and if any router couldn't be reached the card didn't refresh. Unblock now
  releases the address at once (the row goes away) and takes it off the routers in the background, 8 at a time, asking
  each router only for that address; a router it can't reach gets an event (the entry expires there by itself).
- **Unblock on Security > Top addresses**, and "blocked" now says what it is: **blocked on routers: dropped on N of M**
  (auto-block - only routers with the drop rule actually drop it), **blocked: server SSH** (fail2ban on TikManager's
  server, which guards SSH to the server only), or **was blocked** (the block has ended). Each current block has its
  own **Unblock**. Unblocking a fail2ban ban uses a new root helper (tikmanager-unban.path, installed by this update;
  it accepts only "unban <IP address>").
- **A warning at the top of the Security page** when blocked addresses aren't dropped everywhere because routers lack the
  drop rule (they were only being listed), with a link to add it. The Auto-block card also explains that Winbox through
  TikManager's relay comes from TikManager's own address, so a block on your address doesn't stop it.

## 1.46.0-beta.19 - 2026-10-16

- **Fix: backups over HTTPS could fail with "IncompleteRead"** - some routers cut a large answer (the backup's export)
  short over www-ssl. A read that's cut off is now asked for again over HTTPS, then - if WebFig over HTTP is still on -
  over HTTP (recorded as a router event); changes are never re-sent. The error says what happened ("the router's
  answer was cut off") instead of IncompleteRead.
- **Turn off WebFig over HTTP** first takes a full backup over HTTPS alone, and keeps HTTP on (changing nothing) if that
  doesn't work - so a router that cuts HTTPS answers short never loses the HTTP its backups need.

## 1.46.0-beta.18 - 2026-10-16

- Sign-in error hints point to the right place: the Microsoft client secret, client ID and tenant ID are set on
  **Admin > Settings > Microsoft sign-in** (stored encrypted; reach it with the first administrator's password
  account when Microsoft sign-in is broken), which overrides the settings file - not by editing tikmanager.env.

## 1.46.0-beta.17 - 2026-10-16

- **What's new tour**: when you open TikManager after an update, a short tour shows everything since the last full release
  (1.45.1) - one feature per slide with a screenshot, **Next** / **Back** (or the arrow keys), and **Show me** to open
  the page. **Got it - don't show again** hides it until the next full release; closing it (or **Remind me later**)
  shows it again next time. Slides added by a later beta show up on their own. **What's new** in the top bar opens the
  whole tour any time. Technicians only.
- **Fix: a finished fix job's box kept coming back** after Dismiss (on a reload, or when returning to the page within
  10 minutes). Dismiss is now remembered by the server, and a refresh that was already loading can't redraw it.
- **Fix: router pages scrolled sideways on narrow screens** - a wide table (the VPNs tab, for one) widened the whole page.
  Tables now scroll inside their own box.
- **Sign-in errors explain the fix**: when Microsoft rejects a sign-in during setup, the message now says what to do -
  e.g. AADSTS7000215 (the client secret's ID was used instead of its Value), an expired secret, a redirect URI that
  doesn't match (with the exact value to add), or a wrong client / tenant ID.

## 1.46.0-beta.16 - 2026-10-16

- **Fix: Switch to HTTPS still failed with "failure: CA not found"**. The real cause: the certificate TikManager made
  was a pure server certificate (no key-cert-sign), so RouterOS couldn't sign it with itself and looked for a separate
  CA. It's now made with key-cert-sign (as RouterOS's own default template has). An unsigned template left by an
  earlier try is deleted and made again. Nothing changed on the routers that failed - run it again.

## 1.46.0-beta.15 - 2026-10-16

- **Copy failures / Copy results** on the one-click fix progress box: the job as plain text - a line with what ran,
  the counts, the TikManager version and the time, then one line per router (router, result, error), tab-separated
  so it also pastes into a spreadsheet.
- **Fix: Switch to HTTPS failed with "failure: CA not found"** when signing the new certificate: the REST call's
  arguments differ between RouterOS versions, so it now signs with the terminal command (/certificate sign
  tikmanager-https, through /execute like the backups' export). An unsigned certificate left by the failed try is
  signed and used rather than waited on; if signing fails, the half-made certificate is removed and the router's own
  message is shown. Nothing on www-ssl changes until the certificate exists. Run Fix all again.

## 1.46.0-beta.14 - 2026-10-16

- **TikManager can manage routers over HTTPS** (router page > Settings > Management connection > **Switch to HTTPS**,
  or **Fix all** on Performance & security's "TikManager manages this router over HTTP"). After a backup, TikManager
  gets www-ssl ready without disturbing anyone using it: an existing certificate is kept (a self-signed
  "tikmanager-https" one is made only when there's none); a port other than 443 is kept, and 443 moves to 8443 (or
  9443 ...) only when SSTP or another service already uses it; and www-ssl is not left open to the world - TikManager's
  tunnel address only if it was off, the private ranges (10/8, 172.16/12, 192.168/16) + TikManager if it was open to
  everyone, the existing list + TikManager otherwise. TikManager switches only after HTTPS answers over its tunnel; if
  it doesn't, www-ssl is put back exactly as it was and nothing changes. HTTP keeps working: if HTTPS ever stops
  answering, TikManager carries on over HTTP and records an event (it retries HTTPS after 10 minutes). The fallback only
  happens when the HTTPS connection can't be opened, so a command is never sent twice. **Use HTTP again** switches
  back without touching the router.
- Once a router is on HTTPS, "WebFig over plain HTTP enabled" offers **Turn off WebFig over HTTP** (guarded: the router
  turns it back on by itself within 2 minutes if TikManager loses contact), and "www-ssl reachable from the internet"
  offers **Limit WebFig over HTTPS to the LAN and TikManager** (guarded too).
- RouterOS 7.20+ renamed the services' "address" to "available-from": the dashboard, compliance and the WebFig fixes
  now read and set either, so a restricted service on a newer router is no longer reported as open.

## 1.46.0-beta.13 - 2026-10-16

- **Fix: Security > Worth a look > show seemed to do nothing** - it filtered the Events list, which is at the bottom
  of the page, without going there. It now jumps to Events and says what's shown ("Showing 22 events matching
  203.0.113.66") with **Show everything** to clear the filter. Clicking an address in Top addresses does the same.

## 1.46.0-beta.12 - 2026-10-16

- **Fix: the dashboard told you to disable WebFig (www)** for "WebFig over plain HTTP enabled" - that would cut
  TikManager off, because it manages routers through REST on that service. The advice now says not to, and there's a
  new one-click fix, **Limit WebFig (HTTP) to TikManager**: www's "available from" becomes TikManager's tunnel address
  plus any addresses / networks you also allow (asked when you click Fix - e.g. the client's admin PC or LAN). WebFig
  over HTTPS (www-ssl, on whatever port) and Winbox are separate services and aren't touched. It's guarded: an undo is
  armed on the router first, TikManager checks it can still reach the router, and only then cancels the undo -
  otherwise the router puts the old setting back by itself within 2 minutes. The finding now only appears when
  WebFig over HTTP is open to every address, and "www reachable from the internet" offers the same fix.
- Faster pages (code checkup): the dashboard's recent events (every 30 s) and event pruning use a new time index
  instead of sorting up to 180 days of events; Performance & security's latency / loss / CPU and link-flap figures read
  each router's last hour through its index instead of scanning a week of metrics, every minute the page is open.

## 1.46.0-beta.11 - 2026-10-16

- **Compliance** (Monitoring > Compliance): every router checked against the network-device controls of **CIS Controls
  v8**, **NIST SP 800-171 / CMMC Level 2**, **PCI DSS 4.0** and the **HIPAA Security Rule** - for all clients or one.
  Each control shows met / not met / needs review per router with the evidence read from the router (management
  exposure, deny-by-default firewall on input and forward, encrypted management, SSH crypto, VPN crypto, default admin,
  RADIUS sign-in, MFA, central logging, NTP, unneeded services, SNMP, login notice, firmware / CVEs, backups; and FIPS
  for 800-171, which MikroTik can't meet). **Client report (PDF)**: a branded report to hand the client - score, scope
  (evidence for these controls, not a certification), per-router results, every control with its evidence, a
  remediation plan and the documented exceptions - printed or saved as PDF from the browser. **CSV for auditors**:
  every router x control x check with the evidence. Report downloads are audit-logged.
- **Accept a finding** (Performance & security and Compliance): "not a problem on this router, because ..." - e.g. FTP
  that backs up switches and phone systems, with port 21 blocked from the internet. The finding leaves the dashboard's
  list, counts and one-click fixes (**Show accepted** brings it back, with **Undo**), and compliance shows it as **Met
  with exception** with the reason, who accepted it and when. Exceptions are per item: accepting FTP doesn't excuse
  Telnet. Audit-logged and recorded as a router event.
- New read-only settings for these checks: remote logging actions and rules, RADIUS / AAA, SNMP community security
  (never the community name), the login note, and the firewall's NAT-state matcher.
- **Fix: "Limit MAC Telnet to the LAN" failed** with "input does not match any value of allowed-interface-list" on
  devices without an interface list called LAN (switches, custom setups): those now get MAC Telnet turned off
  (allowed-interface-list=none) on a second try. MAC Winbox is a separate setting and isn't touched.
- Code checkup: the router page's VPNs tab no longer loads every router's VPN inventory on each refresh (only names
  and addresses to link remote ends); the remote access connection log got indexes for its per-person and alert
  queries, and its 400-day pruning runs every 10 minutes instead of every 2.

## 1.46.0-beta.10 - 2026-10-16

- **Fix: "Turn on SSH strong crypto" failed** with "strong-crypto and none cipher can't be used at the same time" on
  routers whose SSH cipher list allows null (no encryption). When a router gives that answer, the fix now sets the
  cipher list to aes-ctr, aes-gcm together with strong-crypto (a second try - routers that don't need it are left as
  they were). The dashboard also reads the SSH cipher list and says when null is allowed. Routers that failed: run
  **Fix all** again.
- The fix progress box shows how long each router has been on its current step (a large router's backup can take up to
  3 minutes - it says so after 30 seconds).

## 1.46.0-beta.9 - 2026-10-16

- **One-click fixes show their progress**: **Fix** / **Fix all** now starts a background job and a progress box lists
  every router with its step - waiting, backing up, changing, re-checking, done or failed (with the reason) - and a
  progress bar, updated every 1.5 seconds; up to 6 routers at a time. The findings refresh when it finishes. The box
  comes back after a page reload or when you return to the page (for 10 minutes after it finishes) until you
  **Dismiss** it.
- Borders on the remote access warning box and the one-click fixes box now show (they used an undefined colour).

## 1.46.0-beta.8 - 2026-10-16

- **One-click fixes on Performance & security**: findings that come down to one setting get a **Fix** button, and a
  **One-click fixes** box lists each kind with **Fix all N** for the routers shown (filters apply): SSH strong crypto,
  disable Telnet / FTP / the plain-text API (8728), turn off SOCKS / web proxy / UPnP / the bandwidth test server, MAC
  Telnet limited to the LAN list, NTP on. Each router is backed up first (nothing changes if the backup fails), only
  that one setting is changed - from a fixed list, never text from the finding - and the router is re-read so the
  finding clears. Every fix is a router event and in the audit log. WebFig (www) is never offered: TikManager itself
  talks to routers over REST on it.
- **VPNs tab on the router page**: every VPN on that router (the same read-only inventory as Site-to-site VPN >
  Existing VPNs) with status, remote end, networks / users, traffic, **Restart tunnel** and **Read again**, plus a
  line for remote access (people, connected now).
- **Paste coordinates into the location**: `39.21029769702689, -96.48699887138372` (Google Maps' copy format) pasted
  into the address, latitude or longitude box - or typed in the address box and **Look up** - fills both coordinates
  and moves the map pin, without sending anything to the address search.
- Remote access screens: spacing that the page's security policy was blocking now applies.

## 1.46.0-beta.7 - 2026-10-16

- **DNS suffix for the office domain**: the RMM install script now also sets the domain (e.g. `corp.local`) as the
  tunnel adapter's DNS suffix, so typing `ad` finds `ad.corp.local`. Where a global DNS suffix search list is already
  set on the laptop (often by Group Policy - Windows then ignores per-connection suffixes), the domain is added to it.
  The .conf file already carries the domain as its search domain (WireGuard applies it when the tunnel is up).

## 1.46.0-beta.6 - 2026-10-16

- **Remote access connection log**: who connected, when, from which public IP, for how long and how much data - read
  from the router every 2 minutes (one read-only request), a new session when someone reconnects from a different IP,
  kept 400 days. Shown on the Remote access tab with **Export CSV** for auditors (the export is audit-logged).
- **Download config sits next to the person** (no more scrolling up): right after adding someone their row is
  highlighted with **Download config**; if the page was reloaded before downloading, **Get download link** makes a fresh
  one-time link (the old one stops working; the key stays encrypted until that one download).
- **RMM install script**: next to the person, alongside the .conf file (one download - pick one). PowerShell to run as
  SYSTEM from Syncro or any RMM: installs WireGuard if missing (newest MSI from download.wireguard.com, signature
  checked), saves the config readable by SYSTEM / Administrators only, and installs the tunnel as an always-on Windows
  service. The person never handles the config file.
- **Unusual-connection alerts** (new alert type, on by default): someone connecting from an address they've never used,
  or their key used from two internet addresses within minutes (a copied config). Flagged in the connection log too,
  and recorded as router events.
- **Warnings on the Remote access tab**: a config is a key, don't email it, least access and expiry dates, BitLocker
  and MFA on what's behind the VPN, and the compliance limits (not FIPS-validated - not for NIST 800-171 / CMMC).
- **Office DNS for Windows domains**: the DNS setting now takes the domain too (e.g. `192.168.1.10, corp.local`) - it
  becomes the tunnel's search domain, and the RMM script adds a Windows name-resolution rule (NRPT) so that domain
  always goes to the office DNS server; on a split tunnel Windows otherwise keeps asking the laptop's own DNS. People
  limited to some servers now get the DNS server routed and allowed (port 53). Configs made before a change don't
  pick it up - give those people a new config.

## 1.46.0-beta.5 - 2026-10-16

- **Remote access: per-person access.** Each person can reach **Everything** the setup allows, or **Only these servers** -
  a server IP plus a service (SMB, HTTP, HTTPS, Remote Desktop, SSH, Ping, everything on it, or a custom TCP / UDP port).
  The router enforces it: remote access's single forward rule is replaced by one accept rule per allowed destination
  and a final drop for everything else from the tunnel, so editing the config on the laptop gains nothing. Restricted
  people's configs only route their servers. Set it when adding the person, or **change** it any time.
  Routers set up with an earlier beta keep the old "everyone reaches everything" rule until the next change on the tab
  (adding / revoking someone, saving access, or Save and apply).
- **Disable / Enable** a person (their peer is switched off on the router; same config when enabled again) - for leave
  or a lost laptop.
- **Expiry dates**: optional when adding a person, editable later. Access is revoked automatically at the end of that day
  (your time zone); a reminder event 3 days before, and the Performance & security dashboard lists access ending soon
  or past its expiry on an offline router.

## 1.46.0-beta.4 - 2026-10-16

- **Remote access: use the router's MikroTik Cloud DNS name** (<serial>.sn.mynetname.net) as the address people connect
  to - it follows the router's public IP when the ISP changes it. The Remote access tab shows the router's Cloud DNS name
  and status; **Use Cloud DNS** (or **Turn it on and use it**, which switches on IP Cloud DDNS on the router) makes it the
  address. New setups pick the Cloud name by default when the router has one. Configs not downloaded yet are updated;
  the page says how many were already handed out with the old address.

## 1.46.0-beta.3 - 2026-10-16

- **Fix: router pages showed "Something went wrong on the server"** (the traffic / CPU graphs failed to load) in
  1.46.0-beta.2 - a variable in the new dashboard code clashed with a helper the graphs use.

## 1.46.0-beta.2 - 2026-10-16

- **Remote access with WireGuard for Windows** (router page > Remote access, technicians) - an SSTP replacement. Set it
  up per router (address people connect to, UDP port, an address range picked to avoid the router's networks, optional
  DNS, office networks only or all traffic); TikManager backs the router up and adds a tagged WireGuard interface, its
  address and firewall rules. **Add person** makes a key pair, adds only that peer, and offers ONE download of the
  WireGuard config - the private key is then deleted (or after 7 days). **Revoke** removes one person; **Remove remote
  access** takes off exactly what was added. Live last-handshake and traffic per person.
- **Performance & security dashboard** (Monitoring > Performance & security, technicians): every router checked for
  internet problems (offline, link down, unstable link, loss, latency), performance (CPU, memory, storage, bad blocks,
  temperature, restarts), open ports and exposed services (management services reachable from the internet, no
  catch-all input drop, plain-text services, open DNS resolver, SOCKS / proxy / UPnP ...), weak encryption and old VPN
  technologies (PPTP, L2TP without IPsec, weak IPsec / OpenVPN ciphers, aggressive mode, SSH crypto), VPN problems,
  updates and CVEs, backups and hygiene - worst first, each with how to fix it. The 15-minute read-only inventory now
  also reads the router's services, input firewall rules, DNS / UPnP / SOCKS / proxy / MAC server / SNMP / SSH / NTP
  settings, user names and IPsec / OpenVPN cipher settings (no secrets).
- Remote-access people no longer show up as unknown WireGuard peers under Existing VPNs.
- Includes 1.46.0-beta.1 (UniFi / UISP Match filter).

## 1.46.0-beta.1 - 2026-10-16

- **UniFi / UISP page: Match filter** (technicians) - All sites, Matched to a client, Matched automatically, Chosen by
  hand, or Not matched, alongside the client, search and "Offline or updates only" filters.

## 1.45.1 - 2026-10-16

- **Site-to-site VPNs managed by TikManager are turned off for now**, until they've been tested further. The "Managed by
  TikManager" tab, New VPN and the VPN pages are gone, nothing can create, change, apply, remove or restart a managed VPN,
  and TikManager no longer checks them in the background. **VPNs already built on routers keep running untouched**; they
  show read-only under Site-to-site VPN ("Built by TikManager"), and on the router page. Existing VPNs and Restart tunnel
  for them work as before. To try the feature on a test server: `TM_MANAGED_VPN=1` in /etc/tikmanager/tikmanager.env,
  then `sudo systemctl restart tikmanager`.

## 1.45.0 - 2026-10-15

Release of 1.45.0-beta.1 (tested), unchanged:
- **Site-to-site VPN page refreshes by itself** every 30 seconds.
- **"Reconnect" is now "Restart tunnel"** (click twice to confirm) and shows the fresh tunnel state afterwards.
- **Read routers again** fills the list in as the routers answer; neither button stays greyed out any more.

## 1.45.0-beta.1 - 2026-10-15

- **Site-to-site VPN page refreshes by itself** every 30 seconds (paused while you're using a filter or a restart is
  armed), so tunnel states stay current.
- **"Reconnect" is now "Restart tunnel"**, confirmed with a second click instead of a pop-up. Afterwards it shows
  Restarted, then the fresh tunnel state about 18 seconds later - the button no longer stays greyed out.
- **Read routers again** no longer leaves its button greyed out and the old list on screen: the list fills in by itself as
  the routers answer (about a minute), and the button comes back when it's done.

## 1.44.0 - 2026-10-15

Release of 1.44.0-beta.1 (tested), unchanged:
- **Beta channel for updates** - Admin > Settings > Version & updates > Channel: **Stable** (default) or **Beta**. From now on
  new features and fixes come out as betas first (1.45.0-beta.1 ...) for installations that opt in, and are released to
  everyone once tested. Only the newest beta is ever offered, and withdrawn versions are never offered or installed.
- **Fix: VPN Reconnect could leave a tunnel switched off and the router cut off from TikManager** - the router now runs
  the off-and-on itself, so it always comes back on. Details under 1.44.0-beta.1.

## 1.44.0-beta.1 - 2026-10-15

- **Beta channel for updates**: Admin > Settings > Version & updates > Channel - **Stable** (default) or **Beta**. Beta
  installations get new versions (1.45.0-beta.1 ...) before they're released to everyone. Only the newest beta is ever
  offered, so a beta that a later beta fixed is never installed again, and versions the maintainer withdraws (listed in
  the repository's RELEASES.json) are never offered or installed. The root updater checks the same rules, and
  `self-update.sh beta` installs the newest beta from a terminal.
- **Fix: VPN Reconnect could leave a tunnel switched off and the router cut off from TikManager.** Reconnect sent "off" and
  "on" as two separate requests; when the tunnel being switched off carried the router's other traffic (WireGuard tunnels
  running over an L2TP / SSTP / OpenVPN client or a GRE / EoIP link), TikManager's own connection dropped with it and the
  "on" never arrived. The router now runs the whole off - 2 seconds - on itself as one background script, so it always
  comes back on. TikManager VPN reconnects also double-check each peer's tag before touching it.
- If a router dropped out after a Reconnect before this fix: on the router, `/interface print where disabled` and
  `/interface wireguard peers print where disabled`, then enable what was switched off.

## 1.43.6 - 2026-10-13

- **Network map layout for routers with many networks**: only networks with something on them get a column - busiest
  first, so the LAN with the switches and devices sits right under the router instead of off to the side. Networks with
  nothing seen (guest / HVAC VLANs, point-to-point links, tunnels) are listed in one compact line underneath.
- **One node per switch**: a switch that's both a UniFi / UISP device (bridge table) and an LLDP / CDP neighbour (often
  announced from another of its MACs) is shown once, e.g. "Downstairs Spearville - UniFi (bridge table), lldp".

## 1.43.5 - 2026-10-13

- **Network map: the switch behind each port, and every device**: when a UniFi / UISP switch is in the router's bridge table
  on a port, it's shown as that port's switch (e.g. "sfp-sfpplus1 -> Downstairs Spearville, US 48 PoE 750W" - the biggest
  one if there are several) and everything behind the port hangs under it, instead of under whatever other neighbour was
  heard on that port first. Devices that are only in the bridge host table (no IP in ARP / DHCP - other VLANs, idle
  devices) are now shown too, recognised by maker like the rest (up to 3,000 per map).

## 1.43.4 - 2026-10-13

- **UniFi / UISP devices drawn on the network map**: each recognised device is shown by name under the switch / network
  it's behind - AP or switch icon, model and IP, a green / red status dot and ↑ when an update is waiting (hover for
  port, firmware and site). Before, they were only counted inside the "Network devices" bubble. Clicking the
  "N UniFi / UISP" count in the map header lists them all with where they sit, port, status and firmware.

## 1.43.3 - 2026-10-13

- **Network map shows only the UniFi / UISP devices at that location**: devices are matched against the router's own
  tables - ARP, DHCP, neighbours and now the **bridge host table** - so UniFi / UISP gear with no IP there (switches and
  APs on a management VLAN) is placed on the map at its port / VLAN, badged and marked "bridge table". The list of the
  client's devices from every location ("From UniFi / UISP") is gone; the map header counts the UniFi / UISP devices
  recognised at this location.

## 1.43.2 - 2026-10-13

- **UniFi devices on multi-site consoles**: when only one of a console's sites reports any devices, the devices Ubiquiti's
  API doesn't place are that site's (e.g. a Cloud Key with a main site and an empty second one) - they now show on the
  site and on the network map instead of under "not matched to a site".
- **Network map**: devices of a multi-site console that still can't be placed on a site are used for the router's client
  when every site of that console belongs to that client - so they're badged UniFi / listed, not just "Ubiquiti".

## 1.43.1 - 2026-10-13

- **Public-IP site matching for multi-site consoles at the customer**: a UniFi console on the customer's network that runs
  several of their sites (e.g. a Cloud Key with no UniFi gateway, so the sites report no WAN address) is matched by the
  console's own public IP - shown as "Console's public IP ... = router ...". Not for hosted / self-hosted network servers
  or consoles with more than 10 sites, whose address is the MSP's or Ubiquiti's, not the customer's.

## 1.43.0 - 2026-10-13

- **UniFi / UISP on the network map**: devices the router sees that a UniFi / UISP connection knows (matched by MAC) get a
  **UniFi** / **UISP** badge with their name, model, site, status and firmware update (the switch / AP icon and the device
  lists too); other Ubiquiti gear is badged **Ubiquiti** (by MAC prefix or what it announces). The router's client's
  UniFi / UISP devices it doesn't see - behind a UniFi gateway, at another site, offline - are listed under
  **From UniFi / UISP** with their status and updates. Only that client's sites are used.
- **Sites matched to clients by public IP**: a site whose public address equals the WAN / public IP of one of a client's
  routers belongs to that client - before the name match. UniFi: the site's reported WAN address, or the console's own
  address when it runs only that site (never a hosted multi-site server's); UISP: the public address of a device at the
  site. The UniFi / UISP page shows each site's public IP and why it has its client ("Public IP ... = router ...",
  "matched by name", "chosen by hand").
- A client chosen by hand now sticks - syncs never change it - until **Match automatically** is picked again, which works
  the client out afresh.

## 1.42.2 - 2026-10-13

- **UISP connections**: every address of the UISP server is tried (IPv4 first) instead of only the first one DNS returns -
  a server with an IPv6 address but no working IPv6 route used to time out. When none answers, the error names each
  address and port tried and what to check (TikManager's outbound firewall, an allowlist in front of UISP, hairpin NAT).

## 1.42.1 - 2026-10-13

Security review of 1.38.0 - 1.42.0 (client Winbox / VPNs, View as, VPN inventory and reconnect, UniFi / UISP). Fixed:
- **View as showed the client's Winbox password**: an administrator viewing as a client user who had a Winbox session
  open got that session's router password. The password now only ever goes to the person who opened the session.
- **View as outlived the administrator role**: a session already viewing as someone kept doing so after the account
  stopped being an administrator. It now ends as soon as the real account isn't an administrator any more.
- **UISP connections could point at TikManager's own server or network**: the address is now resolved and refused
  unless every address is public (no localhost, LAN, link-local or cloud metadata), checked when the connection is
  saved and on every request, and TikManager connects to the address it checked (a second DNS answer can't redirect it).
  Error replies are no longer echoed back.
- **A client's own UISP / UniFi data is bounded and cleaned**: at most 20 MB per response and 2,000 sites / 10,000
  devices per connection; every value stored as plain, length-limited text. Names that go into alerts (Teams cards,
  ConnectWise tickets, email, webhooks) are stripped of markup and links, so a device name can't put a clickable link
  or formatting into your Teams channel.
- **MSP connection names hidden from client users** (they see "Managed by your IT provider").
- **Rate limits** on VPN reconnects (everyone) and VPN re-reads (client admins): 20 per 5 minutes per person.

## 1.42.0 - 2026-10-13

- **UniFi and UISP**: **Admin > Integrations > UniFi & UISP** takes any number of connections - **UniFi** (an API key from
  unifi.ui.com, Ubiquiti's read-only Site Manager API) and **UISP** servers (address + API token). Each belongs to your
  MSP account (assign each site to a client; first matched by name) or to **one client** (their own UniFi account / UISP
  server - everything in it is theirs).
  - **Devices > UniFi / UISP**: every site with client, source, devices, offline devices (and since when), firmware
    updates waiting, and for UniFi clients, WAN uptime, ISP and internet issues; click a site for its devices (model, IP,
    status, firmware, update available). Client users see their own sites, read-only.
  - Synced every 10 minutes or with **Sync now**; keys / tokens are sealed with the vault and never shown again.
  - A UISP server with a self-signed certificate can be trusted by **pinning** its certificate's SHA-256 (the connection
    is refused if it changes) - never by turning verification off. UISP addresses must be `https://host[:port]`.
  - UniFi consoles that run several sites: devices are placed through the console's integration API via Ubiquiti's cloud
    connector where available, and gateways by MAC; the rest are listed for technicians.
  - New alert **UniFi / UISP site has offline devices** - one per site (a dead console is one alert), after 10 minutes by
    default.

## 1.41.0 - 2026-10-13

- **Reconnect a VPN tunnel**: a **Reconnect** button on every existing VPN (the Existing VPNs tab and the router's
  "VPNs on this router") and on every site of a TikManager VPN. IPsec drops its active peer so it renegotiates straight
  away; WireGuard peers, L2TP / SSTP / OpenVPN / PPTP clients and EoIP / GRE / IPIP tunnels are switched off and back on
  (only ones that are switched on); a TikManager VPN reconnects its WireGuard peers at that site. It asks first (the
  tunnel drops for a few seconds) and re-reads the router about 15 seconds later.
  - Only a tunnel the router's inventory found can be reconnected - the server looks the request up there, so a request
    can't switch anything else on the router - and never TikManager's own management tunnel.
  - Technicians with write access, and client admins with site-to-site VPNs turned on (their own routers only).
    Audit-logged and recorded in the router's events.
- Client admins with site-to-site VPNs turned on also see **VPNs on this router** on their routers' pages (remote ends
  matched only against their own routers).

## 1.40.0 - 2026-10-13

- **Existing VPNs on routers for client admins**: client admins with site-to-site VPNs turned on now also get the
  **Existing VPNs on routers** tab (VPNs set up outside TikManager - WireGuard, IPsec, L2TP / SSTP / OpenVPN / PPTP,
  EoIP / GRE / IPIP) and **Read routers again**, for their own routers only. A tunnel's remote end is matched only
  against their own routers, so another client's router is never named; asking to re-read another client's router
  returns "not found". Nothing new is read from routers (still no passwords or keys).

## 1.39.0 - 2026-10-13

- **View as** for administrators: **Users > View as** next to a client user shows TikManager exactly as they see it -
  their sidebar, routers, pages, Winbox / VPN access - so you can check what a client can reach. Look-only: every change
  is refused while viewing (the server enforces it, not just the page), a purple banner says who you're viewing as, and
  **Stop viewing** returns you to your own account. Only administrators can use it, only for client users (not
  technicians or disabled users), and starting / stopping is audit-logged.

## 1.38.0 - 2026-10-13

- **Winbox and site-to-site VPNs for client admins**, turned on per client by an administrator on **Clients** (off by
  default):
  - **Winbox**: *Off*, *Read-only* or *Full*. The client's admins get the Winbox box on their routers' Overview and open
    sessions through the same relay as technicians - locked to their address, 30 minutes, with a temporary router login
    in the group chosen here. They can extend and close their own sessions only, can't change a router's Winbox service
    (Turn on / Allow TikManager stay with technicians), and only ever see their own organization's sessions. Turning
    Winbox off for a client closes its open sessions straight away.
  - **Site-to-site VPNs**: the client's admins see **Network > Site-to-site VPN** and can create, apply, disable and
    delete VPNs between their own routers. Everything is limited to their organization - the client is fixed to theirs,
    other clients' VPNs return "not found", and every router in a VPN must belong to them. The "Existing VPNs on
    routers" tab stays technician-only.
  - Client **viewers** never get either. Changing these switches is administrator-only and audit-logged.

## 1.37.1 - 2026-10-12

Security review of everything added since 1.19.1 (email, lifecycle, wireless, flagged routers, RouterOS security,
auto-block, hardware health, internet links, restarts, tags, webhooks, logs, safer upgrades, ports / VLANs, sidebar,
integrations). Every new endpoint requires the right sign-in and role, every POST is CSRF-checked, and router / server
text reaches the page escaped. Fixed:
- **Ports / VLANs undo script**: values written into the on-router undo script weren't escaped for RouterOS's `$` and
  `?` - RouterOS expands `$variables` and runs `$[commands]` inside quoted strings, so a port or VLAN comment
  containing `$[...]` could have run a command when the undo fired. Now escaped (as the firewall undo already was),
  and raw values from the router (pvid, frame types, PoE mode) are checked before they go in.
- **Webhooks**: redirects are no longer followed (a public endpoint could have redirected an alert to a LAN address),
  and the connection goes to the address that was checked rather than looking the name up again (DNS rebinding).
  Line breaks in header values (e.g. an ntfy title from a router name) are removed, and one failing webhook can no
  longer stop the remaining alerts of that round from being sent.
- **Release notes** ("What's new") are for technicians only, accept only plausible RouterOS version numbers and are
  rate-limited - before, any signed-in user could make the server fetch arbitrary version numbers.
- **Log alert rules**: regular expressions that can backtrack for ever ((a+)+, back-references) are refused, so a rule
  can't hang the alert checker.
- **Log CSV export**: every text column (not only the message) is protected against spreadsheet formulas.
- **Plain-text backup copy**: its folders are now readable by TikManager only (the files already were).

## 1.37.0 - 2026-10-12

- **New sidebar**, laid out like Report Center's: collapsible groups with counts - **Devices**, **Network** (site map,
  subnets, Discovered, site-to-site VPN), **Monitoring** (Alerts with the open count, Logs, Security), **Maintenance**
  (Backups, Upgrades, Tasks), **Clients & users** and **Admin**. Open groups are remembered in the browser; the group of
  the page you're on always opens.
- **Devices** instead of Routers, with **All devices**, **Access points**, **Routers** and **Switches** (counts beside
  each). The kind comes from the model (CRS / CSS = switch; cAP, wAP, SXT, LHG, NetMetal, Cube ... = access point;
  everything else, hAP and Chateau included, = router) and can be set per device on its Settings tab
  (**Tags, notes & type**). All devices shows a Type column.
- **Admin > Integrations** redesigned like Report Center's: a category filter and search on the left, one card per
  integration (ConnectWise, IT Glue, Email, Teams, Webhooks, GitHub, Off-site backup, Microsoft sign-in) with its
  status - Connected / Error / Set up / Not set up - and **Edit** / **Test**. Edit opens that integration on its own
  page (with ← All integrations); Teams, Webhooks, Off-site backup and sign-in take you to where they're set up.

## 1.36.0 - 2026-10-12

- **Ports tab** on the router page (technicians), laid out like UniFi's Ports page:
  - **Port diagram**: odd ports on top, even below, SFP ports as their own block; coloured by link speed (FE / GbE /
    2.5 GbE / 10 GbE), no link and disabled; PoE out ⚡ and uplink ↑; the connected device's name above / below each
    port (neighbour, DHCP name, IP or MAC). Click ports to select them, shift-click for a range.
  - **VLANs on**: a **Native VLAN** row and a **VLAN tagging** grid per VLAN (tagged / blocked / native), with the
    VLAN's name and subnet, and a search.
  - **VLANs off**: a **port table** - port, name, status / speed, connection, PoE (mode and watts), native VLAN, tagged
    VLANs, hardware offload - with status and native-VLAN filters.
- **Managing ports and VLANs** (MikroTik bridge VLAN filtering):
  - Selected ports: native VLAN, tagged VLANs (leave / allow all / block all / custom), name, enabled, PoE out.
  - VLANs: add (optionally with the router itself tagged), rename, delete; VLAN filtering on / off per bridge.
  - Every change is shown as **RouterOS commands** to review first; then the router is backed up and an **automatic
    undo** is armed on the router - it puts the bridge VLAN table, bridge ports, VLAN filtering and touched ports back
    exactly as they were unless you press **Keep** within 5 minutes, so a change that cuts TikManager off undoes itself.
  - The port and VLAN TikManager reaches the router through are protected: that port can't be disabled, keeps its
    management VLAN (other VLANs can be added or removed), and VLAN filtering can't be turned on until the management
    VLAN is set up to survive it. Rows shared by several VLANs (vlan-ids=30,40) are split as needed.
  - Older switch-chip VLAN setups (CRS1xx/2xx) are shown read-only.
- The router page's tabs wrap onto a second line when there are many.

## 1.35.0 - 2026-10-12

- **Safer mass upgrades** (Upgrade dialog with several routers):
  - **Safety stop** (on by default): after N upgrades in the batch fail (default 1), the rest are **held** - nothing
    more is touched until someone presses **Resume them** or **Cancel them** on the Upgrades page.
  - **One at a time, in this order**: routers upgrade strictly one after another, each starting only when the previous
    one has finished; ↑ / ↓ set the order (e.g. the switch that powers the APs last).
  - **Only install the version shown now** (on by default): the job remembers the newest RouterOS when it was
    scheduled; if MikroTik publishes something newer before it runs, nothing is installed and the job shows
    **Skipped** - nobody installs a release they didn't review.
  - Held and skipped jobs are listed with the reason; the router's events say so too.

## 1.34.0 - 2026-10-12

- **Logs** (new page, technicians; and a **Logs** tab on each router): every line your routers send - info, warning,
  error, critical, as set up at adoption - not just the security lines. Newest first, live (new lines appear every
  5 seconds; **Pause**), filters by router, client, tag, severity, topic and text, **Load older**, and **Export CSV** of
  whatever the filters show. Kept 14 days and at most 20,000 lines per router; a router sending more than 300 lines a
  minute is capped, so one can't flood the rest.
- **Log alert rules** (Logs page, administrators): text or /regex/, optional topics and minimum severity, for all
  routers, a client, a tag or one router, and "N matching lines within M minutes" - e.g. *PPPoE keeps dropping*:
  topic ppp, errors, 3 in 10 minutes. A match becomes an alert (ticket / Teams / email / webhooks) that clears when the
  lines stop. **Try it on the last 24 hours** shows what a rule would have caught before you save it.
- Existing routers need no change: they already send these topics.

## 1.33.0 - 2026-10-12

- **Backups are checked before they're stored**: an export that looks cut short (empty, no RouterOS header, no
  configuration sections, ending mid-command, or a fraction of the last version's size) is not saved - the last good
  version stays the restore point and the attempt shows as failed. A configuration that really did shrink a lot is
  accepted when two exports in a row agree.
- **Backup coverage** at the top of the Backups page: backed up in the last 2 nights / overdue / latest attempt
  failed / no backup yet - click one to list those routers.
- **Download all (zip)**: every router's newest configuration in one zip, laid out <client>/<router>_<date>.rsc
  (technicians; audited).
- **Plain-text copy** (Admin > Settings > Backups, off by default): each router's latest configuration also written to
  <data>/exports/<client>/<router>.rsc - make that folder a git repository and every change is committed, for a free
  history, or point your own backup tool at it. The copies aren't encrypted and contain passwords (readable only by
  TikManager), hence off by default.

## 1.32.0 - 2026-10-12

- **Webhooks** (Alerts page, administrators): every alert - when it opens and when it clears - to any number of
  endpoints, each optionally limited to some kinds of alert:
  - **Slack**, **Discord**, **ntfy** (push notifications to your phone), **TikManager JSON**, or **Custom** - your own
    method, headers and body template with {{placeholders}} (title, detail, status, kind, router, client, link, time,
    summary), escaped for JSON when the body is JSON, so an SMS gateway or another ticket system can be driven.
  - Optional **signing**: X-TikManager-Signature: sha256=HMAC(timestamp.body) with X-TikManager-Timestamp.
  - **Test** button and the last result per webhook. URLs, secrets and header values are stored encrypted and never
    shown again.
  - Only https:// to internet addresses - a webhook can't be pointed at this server or anything on a LAN.

## 1.31.0 - 2026-10-12

- **Tags and notes** for routers (router page > Settings > **Tags & notes**): tags such as *core*, *poe-switch* or
  *tower-north* (suggested from the ones already in use), and free-text notes - rack position, ISP contract, quirks.
  - Tags show under the router's name in the list and on its page; the Routers page has a **tag filter**, and its
    search also finds tags and notes. The Upgrades search finds tags too.
  - **Tasks can target tags** - a task for *core* runs on whatever routers carry that tag when it runs.
  - Notes are for technicians only: clients don't see them. Changes are audited.

## 1.30.0 - 2026-10-12

- **Restart detection**: a router that restarts is noticed from its uptime going back - also when it was back before
  anyone could see it offline. An event says when it restarted and how long it had been up; the router's page shows
  **Last restart** (marked *unexpected* unless an upgrade was running). New alert (on by default): **Router restarted
  unexpectedly** - not during an upgrade; it clears by itself after 15 minutes.

## 1.29.0 - 2026-10-12

- **Internet links**: each router's ISP / WAN / LTE links are watched every minute - up or down, their address, since
  when, and which one carries the traffic now (the default route), so a failover to LTE is visible.
  - Which interfaces count: automatic (a comment saying ISP, WAN, internet, Starlink, DSL, LTE or 5G - e.g. "ISP1",
    "ISP2 LTE", "Backup WAN" - plus PPPoE clients and LTE modems, else the default route's interface), or picked on the
    router's Settings tab.
  - Router page: an **Internet links** card. Events when a link goes down, comes back or changes its address.
    Dashboard: **Internet links down** on routers that are still reachable.
  - New alert (on by default): **Internet link down** for N minutes (default 3) on a router that's still reachable - the
    detail says which link it's running on instead. An offline router stays the offline alert's business.

## 1.28.0 - 2026-10-12

- **Hardware health** (router page, Overview): every sensor the board has - temperatures, voltage, fans, power - and
  each fibre module's light in / light out (dBm) and temperature, read every 5 minutes and kept 30 days. Each reading
  is a tile with its current value, a line over the chart's time range and the low-high; weak fibre light and hot
  temperatures are coloured. The Interfaces table shows fibre light levels too. Fibre readings come from the port
  monitor TikManager already reads each minute, so they cost no extra router requests.
- **New alerts** (off by default, Alerts > Settings): **Router memory high** (10-minute average, default 90%) and
  **Router too hot** (three readings in a row - 15 minutes - over the limit, default 70°C; fibre modules don't count),
  so a brief spike stays quiet. Both clear with a little hysteresis rather than flapping.

## 1.27.0 - 2026-10-12

- **Auto-block** (Security page): an address with N failed sign-ins to your routers within M minutes - counted across
  the whole fleet, from the routers' logs (default 5 in 10 minutes) - is blocked on **every** router: it goes on the
  `tikmanager-blocklist` address list with a RouterOS timeout (default 72 hours), so routers forget it on their own;
  routers that were offline get it when they're back.
  - Modes: **Off** (default), **Audit** (lists them; block by hand) and **Block automatically**.
  - Never blocked: anything that isn't a public address, TikManager itself, your routers' own addresses and a
    whitelist. An address unblocked by hand isn't re-blocked for its old failures.
  - TikManager doesn't change firewall rules on its own: the card lists routers with no rule dropping the list and can
    add one (`/ip firewall raw add chain=prerouting action=drop src-address-list=tikmanager-blocklist`, which only drops
    listed addresses) - per router or all at once. Blocks, unblocks and rule changes are audited.

## 1.26.0 - 2026-10-12

- **RouterOS security**: two separate signals per router, kept apart because they claim different things:
  - **Security releases** - MikroTik's own changelogs are read (once per release) and a router is marked when a release
    newer than its RouterOS, on the way to its channel's newest, fixed something security-related (a CVE named, or a
    "security issue / update / fix", vulnerability, exploit ... line - including notices like 7.24.2's "important
    security update" that name no CVE). MikroTik's "!)" alone isn't taken as security: it marks any important change.
  - **Known CVEs** - NIST's National Vulnerability Database (refreshed daily) is matched on the router's RouterOS
    version, with CVSS score, summary and the version that fixes it. Informational; NVD ranges are sometimes imprecise.
  - Router page: a **Security** line in the side panel and a **RouterOS security** card listing the security releases
    (with their notes) and CVEs. Upgrades page: **security** and **CVE** badges. Security page: a **RouterOS
    vulnerabilities** card for the whole fleet. New alert (on by default): **Router needs a RouterOS security update**
    (a security release, or a CVE scored 7 or more).
- **What's new**: MikroTik's release notes for a version, security lines first, one click from the router's upgrade
  box, the Upgrades table and the security card - read before you upgrade.
- Fixed: router age (1.22.0) couldn't read MikroTik's newer changelog date format (e.g. "2026-09-03"), so routers
  that left the factory with recent RouterOS showed no age.

## 1.25.0 - 2026-10-12

- **Compromised-router detection**: RouterOS (7.13+) checks its own configuration at startup and, on finding signs of
  unauthorized access, turns off the risky settings and flags itself (device-mode). MikroTik's guidance is to treat a
  flagged router as compromised - but the flag lived only on the router. TikManager now reads it every hour:
  - a red banner on the router's page with what to do (look for what you didn't add, Netinstall and restore a trusted
    configuration, how the flag is cleared), a **Flagged** badge in the routers list, and a tile and card on the Dashboard;
  - an event when a router becomes flagged, and a new alert (**Router flagged as possibly compromised**, on by
    default) as a ConnectWise ticket / Teams card / email;
  - the router's device mode is shown on its page. Read-only: device-mode can only be changed at the router.

## 1.24.2 - 2026-10-11

- **Wireless tab, 60 GHz access point side**: in multipoint mode the AP's own interface reports "not running" while
  each connected station has its own interface, so the AP showed its station with no signal, rate or distance. Each
  station's link is now read from its own interface (signal, quality %, MCS, rate, distance), and the radio shows how
  many stations are connected. 60 GHz distances in the client table are in metres.

## 1.24.1 - 2026-10-11

- **Wireless tab names the other end** when it's one of your routers in TikManager (matched by its interface MAC
  addresses), with a link to its page - 60 GHz radios report only the far end's MAC, and a bridged link has no DHCP
  lease or ARP entry to take a name from. Clients only see matches among their own routers.
- 60 GHz rates show as e.g. "2.3 Gbps" (the radio reports plain bits per second), distance in metres, and "Link up" is
  left out when the radio doesn't report it.

## 1.24.0 - 2026-10-11

- **Suggested replacement** for discontinued and 5+-year-old routers - on the router page and in the Dashboard's
  Lifecycle card, with a link to the model's mikrotik.com page and why it fits (e.g. hAP ac² -> hAP ax², CCR1009 ->
  CCR2004-16G-2S+, RB2011 -> L009UiGS-RM, cAP ac -> cAP ax, SXTsq 5 ac -> SXTsq 5 ax). MikroTik names no successors,
  so TikManager has a short list per old family; a suggestion is only shown while MikroTik still sells it (checked on
  its product page).
- **Your own standard** per model: Admin > Settings > **Replacement suggestions** lists the discontinued / old models
  in use; paste a mikrotik.com product link to suggest that instead (clear it to go back). Changes are audited.

## 1.23.1 - 2026-10-11

- **Wireless tab: 60 GHz radios** - the tab now appears for every 60 GHz interface type, and connected 60 GHz stations
  (the dynamic *w60g-station* interfaces of a multipoint AP) are shown as clients of their radio instead of being
  missed. When a router has no radio TikManager recognises, the tab lists the interface types the router reported, so
  an unusual model can be added.

## 1.23.0 - 2026-10-11

- **Wireless tab** on the router page (routers with radios): read live from the router and refreshed every 10 seconds
  while it's open (**Pause** stops it). Works with all three MikroTik radio menus - legacy wireless (incl. NV2 /
  Nstreme), the wifi package and 60 GHz (w60g).
  - Each radio: mode, SSID, band, channel / frequency, width, protocol, noise floor, CCQ and TX power.
  - **Point-to-point links** (station, or an AP in bridge mode): signal at both ends, signal-to-noise, CCQ, TX / RX
    rates, distance, link uptime and who it's connected to - coloured excellent / good / fair / poor.
  - **Access points** (office Wi-Fi or an ISP sector): every client with name, IP, MAC, signal (bar and dBm, plus what
    the client hears where the radio reports it), SNR, CCQ, rates, band, distance, connected time, traffic and
    RouterOS version; average signal and how many are weak; weakest first, searchable. Names and IPs come from the
    radio, DHCP leases or ARP.

## 1.22.0 - 2026-10-11

- **Router lifecycle**: how old each router is and whether MikroTik has discontinued the model, so replacements can be
  planned (and clients can see it too).
  - **Age** comes from the router's factory firmware - the RouterOS version it left the factory with - dated by
    MikroTik's own changelog (to within a few months; factory firmware 3.x means before about 2017).
  - **Discontinued** comes from the model's mikrotik.com product page, re-read weekly. MikroTik publishes no
    end-of-life or end-of-support dates (sites like eol.network use the same "Discontinued" mark), so discontinued
    means no longer sold, not unsupported.
  - Router page: **Made** and **Lifecycle** (with a link to the product page) and a note when it's time to plan a
    replacement. Routers list: an **Age** column (sortable) and **Discontinued model** / **5+ years old** filters.
    Dashboard: a **Lifecycle** card listing discontinued and old routers, oldest first.
- Discontinued models now get their product picture too (found through mikrotik.com's sitemap).

## 1.21.0 - 2026-10-11

- **Email** (Admin > Integrations > Email): TikManager can send email through **Microsoft 365** (Microsoft Graph,
  an app with the Mail.Send application permission - limit it to the sending mailbox) or any **SMTP** server
  (STARTTLS or TLS with the certificate checked; unencrypted only to a relay on the server itself). Secrets are stored
  encrypted like the other integration keys. **Send a test to me** checks the setup.
- **Client invitations are emailed** when email is set up (the link is still shown, in case you'd rather send it).
- **Email alerts**: Alerts > Settings can email each problem, and when it clears, to one or more addresses.
- Addresses are validated (no header injection) and at most 200 emails an hour are sent.
- **Fixed**: long values (addresses, folders) ran off the page in About this installation and other cards.

## 1.20.0 - 2026-10-11

- **Server security grade** (Admin > Version & updates): the server security check now shows a grade, like the website
  grade. 100 points, minus 20 for each FAIL and 5 for each WARN; any FAIL means C at best, so a real problem can't hide
  behind lots of passes; **A+** means nothing to fix or look at.

## 1.19.1 - 2026-10-11

Security review of everything added since 1.8.1 (security events, alerts, off-site backup, script library, Winbox
relay, WireGuard port, connectivity test, root helpers). All 110 API endpoints require the right sign-in, every POST
is CSRF-checked, nothing server-supplied reaches the page unescaped, and the strict content security policy still
holds. Fixed:
- **Moving the WireGuard port could strand routers** (1.19.0): routers were switched before the server confirmed it had
  moved - e.g. "Use UDP 443" while Caddy holds UDP 443 for HTTP/3 would point every router at a port WireGuard
  wasn't listening on. Now the root helper first checks the port is free (and says what's using it and how to free
  it), nothing on any router changes until the server has really switched, and a failure changes nothing at all.
  New installs turn off Caddy's HTTP/3 (TikManager doesn't use it), so UDP 443 is free; on existing servers the
  helper explains the one-line Caddy change if you want UDP 443.
- **The old-port relay is bounded** (512 senders at once) - UDP sender addresses can be faked, so it could otherwise be
  made to open sockets without limit.
- **Router log flood limit**: 120 lines a minute per router are kept, so one misbehaving router can't fill the database
  (routers can only send over their own tunnel).
- **Off-site backup to WebDAV requires https://** - plain http would send the storage password unencrypted.
- The "one event per 5 minutes" throttle no longer grows without limit under attack from many addresses.

## 1.19.0 - 2026-10-11

- **Change the WireGuard port** (Admin > Settings > **WireGuard port**) - e.g. when an ISP or a client's network blocks
  51820, or something else needs it. **Use UDP 443** is one click: the port most likely to get through restrictive
  networks (hotels, guest Wi-Fi, some mobile carriers). Routers already adopted are moved **without dropping off**:
  1. Forward the new UDP port to the server on your edge firewall (keep the old one for now) and press Move.
  2. A root helper (`tikmanager-wgport.*`) moves wg0 to the new port and opens it in the server firewall; TikManager
     relays the old port to the new one meanwhile, so routers still on the old port stay connected.
  3. Every online router's tunnel is switched to the new port through that tunnel; offline routers are switched as
     soon as they reconnect. The card lists who hasn't moved yet.
  4. **Close old port** stops the relay and removes the old port from the server firewall.
  New adoptions use the new port immediately. Moving away from a port below 1024 (e.g. from 443) moves online routers
  first, because the old port can't be relayed.
- New installs: `--wg-port <port>` (also via `get.sh`) picks the port from the start.
- The connectivity test, the server security check and their How to fix steps now use the actual WireGuard port
  instead of assuming 51820.

## 1.18.0 - 2026-10-11

- **Router page in tabs**: the right side is split into **Overview** (traffic chart, health, interfaces), **Network**
  (DHCP clients, VPNs, network map), **Firewall**, **Backups**, **Events** and **Settings** (location, manage) instead
  of one very long page. Only the open tab is loaded, so pages open faster; the tab you were on is remembered when you
  move to another router. **Back up now** on the left opens Backups and starts the backup there.
- **The left panel scrolls on its own** when it's taller than the window (it stays below the top bar), so everything in
  it - upgrades, Winbox, health - is reachable without scrolling to the bottom of the page first.

## 1.17.2 - 2026-10-11

- Fixed: on the router page, the Winbox address, login and password (and their Copy / Show buttons) ran off the side
  panel. Each value now has its own full-width line with the buttons underneath, and a long address breaks at a dot
  or before the port - never in the middle of the port number. Copying still copies the whole address.

## 1.17.1 - 2026-10-11

- **Winbox session password hidden**: it shows as dots on the router page (and isn't in the page's text, so it stays out
  of screenshots and screen shares). **Copy** copies it; **Show** reveals it for 10 seconds if copying is blocked.

## 1.17.0 - 2026-10-11

- **Who changed what over Winbox**:
  - **A router login per session**: Open Winbox now also creates a temporary login on the router just for you (e.g.
    `alan.tm`, random password shown only to you), allowed to sign in only from TikManager's tunnel address, and deletes
    it when the session ends. It's in the router's **full** group for TikManager administrators and technicians, and
    **read** for read-only technicians - who can now open Winbox too, to look but not change. The router's own log then
    says "changed by alan.tm", and nobody needs the shared admin password day to day. Leftover session logins (e.g.
    after a restart) are removed within the hour.
  - **A backup when the session ends**: labelled "after Winbox session 14:02-14:31 · technician", so a configuration's
    **What changed** shows exactly what that session did (nothing is saved if nothing changed).
  - **Router log lines are labelled with the session's technician** on the Security page - "Winbox session of
    alan@..." - and "probably the Winbox session of ... (shared router login admin)" when someone signs in with a
    shared login through the relay.
- Configuration backups now show why each version was taken (nightly, by hand, before a firewall change, after a
  Winbox session) and who caused it - before, everything but manual backups said "nightly".

## 1.16.0 - 2026-10-11

- **Winbox through TikManager** (router page > Winbox > **Open Winbox**, technicians with write access): TikManager opens
  a port from a small pool (TCP 40000-40049) on its own address and relays it to the router's Winbox over the router's
  existing tunnel - so Winbox never has to be open on a router's internet side, and it works for routers with no public
  address of their own. Type the `host:port` it shows into Winbox's Connect To and sign in with your own router login.
  - Each session only accepts **your public address** (editable, e.g. if your Winbox goes out through a VPN); anyone
    else is disconnected at once and it's recorded on the Security page.
  - **30 minutes** (Extend adds 30, up to 4 hours), closed after 10 minutes without traffic, or with Close.
  - A relay inside TikManager - IP forwarding stays off on the server; Winbox's own encryption passes through untouched.
  - Every session (who, router, from where, how long, how much) is in the audit log and on the Security page.
  - If a router's Winbox is off or only accepts certain addresses, one click lets TikManager's tunnel address in (turning
    it on restricts it to that address alone, never the internet).
  - **Forward TCP 40000-40049 to the TikManager server on your edge firewall.** This upgrade opens the range in the
    server's own firewall (ufw); the security check expects it.

## 1.15.0 - 2026-10-11

- **Off-site backup** (Admin > Settings): a copy of TikManager on storage you own - **FTPS** (recommended), FTP or
  **WebDAV** (Nextcloud, ownCloud, Synology / QNAP, Box ...). Choose **Full** (the database - routers, clients, users,
  the routers' configuration backups, settings, scripts - plus the master key, the settings file and branding:
  everything to rebuild TikManager on a new server) or **Scripts only**. Backups are **encrypted with your passphrase**
  (scrypt + AES-256-GCM) before they leave the server; a full backup must be. Daily at the hour you pick, plus **Back up
  now** and **Test connection**; the newest N copies are kept on the storage. A failed backup can raise an alert.
- `tools/tmbak.py` opens a backup with its passphrase; the README explains how to restore a server from it.

## 1.14.0 - 2026-10-11

- **Connectivity test** (Admin > Version & updates > **Run test**): checks from the internet, the way routers and people
  reach TikManager, that the firewall is set up right:
  - **DNS**: the public name points at this server (Cloudflare's public DNS).
  - **Open**: HTTPS (TCP 443 - sign-in, router adoption) and HTTP (TCP 80 - certificate renewals, redirect), each tried
    from 3 servers in different countries (check-host.net).
  - **Closed**: SSH (TCP 22) and TikManager's own app port - they must not be reachable from the internet.
  - **WireGuard (UDP 51820)** can't be tested by a public checker (WireGuard only answers routers that have its key), so
    routers online over their tunnels from other places are the proof.
  Each problem has **How to fix** steps. It runs on request and once after every upgrade; only the host name is sent to
  those services. A failed check can raise an alert (Alerts > Settings > "Connectivity test finds a port problem").

## 1.13.0 - 2026-10-09

- **Community script library** (Tasks > Scripts > **Community library**): browse and search RouterOS scripts shared by
  other TikManager users in a public GitHub repository (default
  [astukestarr/routeros-scripts](https://github.com/astukestarr/routeros-scripts); Admin > Integrations > GitHub
  changes it). Each script is shown in full before you import it, with the lines that deserve a second look
  highlighted (factory reset, users, deleting files, downloads, schedulers, services, firewall removals, updates,
  anything touching TikManager's own access). Importing copies it into your scripts - nothing runs until you run it.
- **Share** (next to each of your scripts): opens a **pull request** on the library, so its owner reviews it before
  anyone else gets it. Before anything is sent, TikManager scans the script for passwords, keys, pre-shared keys, public
  IP addresses, e-mail addresses and your clients' names; each finding must be removed or confirmed. Sharing needs a
  GitHub token (a classic token with only the `public_repo` scope) saved on Admin > Integrations > GitHub; browsing
  needs no account.

## 1.12.0 - 2026-10-09

- **Alerts** (new page): TikManager now tells you when something's wrong - as a **ConnectWise ticket** and / or a
  **Teams message** - when a problem starts, and closes the ticket (internal note + the closed status you pick) and
  posts "resolved" when it clears. Alert on: a router offline for N minutes (not while it's being upgraded), a failed
  configuration backup, Security-page warnings (password guessing, one address trying several systems, a sign-in
  right after failures, TikManager's own router login failing), a FAIL from the server security check, the website
  security grade dropping below A - and optionally high CPU or a new RouterOS version.
  - Tickets go to the client's linked ConnectWise company; a default company (e.g. your own) is used for unlinked
    clients and for TikManager / server problems. You pick the board, new and closed statuses and priority. The
    ConnectWise API member needs **Service Desk > Service Tickets: Add, Edit and Inquire**.
  - Teams: in the channel, ... > Workflows > "Post to a channel when a webhook request is received", and paste the URL.
  - No storms: when more than 5 routers go offline in the same minute (most likely TikManager's own connection), one
    grouped alert is sent instead of one each.
  - **Send a test ticket / Send a test to Teams** buttons; open and resolved alerts (7 days) are listed on the page.

## 1.11.1 - 2026-10-09

- **Updates are found from tags, not GitHub Releases**: the newest version is now always the highest `vX.Y.Z` tag, and a
  GitHub Release for that version only adds its notes ("What's new"). Before, once a Release had been published, a
  later version pushed without its own Release would not have been offered. Applies to the update check, the one-click
  upgrade and the installer.
- MIT license, a security policy (`SECURITY.md`: report problems privately on GitHub), screenshots in the README, and
  `tools/release_notes.py` (prints a version's changelog section for its GitHub Release).

## 1.11.0 - 2026-10-09

- **Website security grade** on Admin > Version & updates: TikManager asks Mozilla's HTTP Observatory to check its
  public address from the internet - security headers, cookies, HTTPS redirects - weekly, after every upgrade, and
  when you click **Scan now**, and shows the grade (A+ to F), the points, how many tests passed and a link to
  Mozilla's full report. Only the host name is sent to Mozilla (it's public already). Skipped in dev mode and for
  addresses the internet can't reach; `TM_OBSERVATORY=0` turns it off.

## 1.10.0 - 2026-10-09

- **Security** (new page, technicians): sign-in attempts on everything someone could try to get into, in one place -
  - **TikManager itself**: failed passwords, wrong MFA codes, failed Microsoft sign-ins, accounts locked after too
    many failures, addresses refused for too many attempts, old or wrong adoption commands - and successful sign-ins.
  - **Its Ubuntu server**: SSH sign-ins (failed and accepted), sudo password failures and fail2ban blocks, collected
    every 5 minutes by a small read-only root service (`tikmanager-authlog.*`, set up by the installer and this upgrade).
  - **Routers**: Winbox / SSH / WebFig / API login failures and logins, and who changed the configuration ("changed
    by alan@10.0.20.15"). Routers already send their log to TikManager over the tunnel (since adoption); TikManager now
    receives it - on the tunnel address only - and leaves out its own routine logins.
  - Totals for 24 hours / 7 days / 30 days, the **top addresses trying to get in** (where they tried, which usernames,
    whether fail2ban blocked them), routers with the most failures, a searchable event list, and **Worth a look**
    flags: password guessing (10+ tries in an hour), one address trying several systems, a successful sign-in right
    after a run of failures, and TikManager's own router login failing. Kept 90 days.

## 1.9.2 - 2026-10-09

- **Automatic restarts and Caddy updates**: the installer and every upgrade now set Ubuntu's automatic security updates
  to restart the server at 03:00 - only when an update needs it (kernel / core libraries) - and to keep Caddy updated
  too (it comes from its own repository, which the automatic updates skipped). Routers keep working during the
  restart; TikManager is offline for about a minute. The server security check reports both.
- **Installs no longer fail when Caddy's repository is down.** Caddy's packages are hosted on Cloudsmith, which refuses
  downloads ("402 Payment Required") when the project's free quota runs out - as it has since 2026-10-09. The installer
  now sets that repository aside when it's the only one failing and installs Caddy's official package from GitHub
  instead (checked against the release's SHA-512 checksums). The security check says when the repository has been set
  aside and how to turn it back on.
- **Server can reach your LAN - corrected steps**: block only connections the server starts, with the WireGuard
  exception first so tunnels to routers on that LAN keep working, and an example rule for a MikroTik in front of the
  server.

## 1.9.1 - 2026-10-09

- **How to fix** on every server security WARN / FAIL (Admin > Version & updates): why it matters, the steps, and the
  exact commands - with commands for your PC and for the server shown separately - plus a link to the same steps in
  the README ("Fixing server security findings"). Each check now carries an ID in its results so the right steps
  always show.

## 1.9.0 - 2026-10-09

- **Server security on Admin > Version & updates.** The read-only server check (`deploy/check.sh`) now runs by itself
  - daily, after every upgrade, and when an administrator clicks **Run check** - and its results show on the page:
  what to fix, what to look at, and what passed. It runs as root through a small fixed service
  (`tikmanager-check.*`, like the upgrade helper): the web app can only ask for a run and read the results; it can't
  change what runs. Set up by the installer, and on existing servers by this upgrade.
- **Security best practices** list under it: the things a script can't check for you (an off-server copy of the
  master key, blocking the server from your LAN, MFA, replacing the adoption command, ...).
- Fixed: the **Check for updates** button on the Version & updates card could act on the top-bar button instead (both
  had the same ID since 1.6.1).

## 1.8.1 - 2026-10-09

Security checkup of everything added since 1.1.1 (firewall / NAT / address-list editing, Discovered, maps and address
lookup, appearance, update checks). No serious problems found; these tighten things up:
- **Firewall undo script runs with fewer rights**: the script and scheduler TikManager leaves on a router during a test
  now only have read and write (they had policy and test as well, which they never needed).
- **Router IDs are checked** before they're used in a REST request or the undo script, so a router reporting a
  malformed item ID can't get anything extra into the script.
- **Discovered**: a router's neighbour list is capped (500 devices, 200 characters per field), so a misbehaving router
  can't fill TikManager's database.
- The version header that lets open pages reload after an upgrade is no longer sent to people who aren't signed in.

## 1.8.0 - 2026-10-09

- **Discovered** (new page, technicians): MikroTik devices your routers see next to them in IP > Neighbors (MNDP / LLDP /
  CDP) that aren't in TikManager - routers, switches and access points you could adopt. Each shows its identity,
  model, RouterOS version (flagged when it's still on v6), IP and MAC, which routers saw it on which port, and how long
  it's been up. A device already counts as in TikManager when its MAC, IP or identity matches a router TikManager has
  or is waiting to approve (the factory identity "MikroTik" alone doesn't count). Neighbours are read every 15
  minutes; filter by client or search.

## 1.7.0 - 2026-10-09

- **Address lists** - a third tab on a router's Firewall & NAT card, like WebFig's Address Lists: pick a list (with how
  many entries it has), search it, and add, edit, enable / disable or remove addresses. **Add address** can create a
  new list; an entry can be moved to another list. Entries added by rules (dynamic, with a timeout) can be removed -
  e.g. to unblock an address a port-scan rule caught - but not edited.
- Address-list changes are **tested like rule changes** (Keep / Undo, undone by the router itself after 5 minutes if
  not kept), so removing your own address from an allow list can't lock you out for good. Lists can be huge, so they
  aren't copied: each change adds its own reverse step to the undo script. Rule and address-list changes can be mixed
  in one test.

## 1.6.5 - 2026-10-09

- **Firewall rule editor: Chain and Jump target are pulldowns** of every chain on the router (the built-in ones plus
  any custom chains its rules use or jump to), with **New chain…** to type a new one. Before, the chain box only
  suggested names matching what was already in it, so only the current chain was offered.

## 1.6.4 - 2026-10-09

- **Open pages pick up a new version by themselves.** A browser tab opened before TikManager was upgraded kept running
  the old page (so new features - like 1.6.3's rule editor - didn't appear until you reloaded). Pages now reload on
  their own once the server reports a new version - never while a dialog is open or you're typing.

## 1.6.3 - 2026-10-09

- **Firewall rule editor laid out like WebFig**: Enabled and Comment at the top, then General (chain and match fields)
  and Action. Match fields are added with **+** and removed with **-**, and each has a **!** (not) switch.
  In / Out Interface offer the router's interfaces plus all ethernet / ppp / vlan / wireless; interface lists and
  address lists are pulldowns of the router's own; Connection State and Connection NAT State are tick boxes. Ports can
  only be set once a protocol with ports (tcp, udp ...) is chosen; action-specific fields (jump target, reject with,
  address list, NAT targets) appear for the action picked.

## 1.6.2 - 2026-10-09

- **Firewall rules: address lists are pulldowns.** Source and destination address list now offer the router's own
  address lists ("in" or "not in" each one) instead of a text box; "Add to address list" suggests the existing lists
  and still accepts a new name. Changes to a rule's lists show in the audit log.

## 1.6.1 - 2026-10-09

- **Updates show up sooner**: TikManager now checks GitHub for a new release every hour (was once a day), and open
  pages pick up the answer within 5 minutes (was 30).
- **Check for updates** button next to the version number at the top of every page (administrators) - asks GitHub
  right away and says "Up to date" or which version is available (and shows the banner again if it was hidden).

## 1.6.0 - 2026-10-09

- **Firewall & NAT rules** on each router's page (technicians): filter and NAT rules with their traffic counters, by
  chain. Technicians with write access can add, edit, enable / disable, delete and reorder rules.
- **Changes are tested like Safe Mode in Winbox.** Before the first change TikManager saves the current rules on the
  router and starts a 5-minute timer; after each change it checks it can still reach the router. Press **Keep
  changes** once you've checked everything still works, or **Undo now**. If nobody keeps them in time - or a change
  cuts TikManager off - the router puts the rules back by itself. The router is backed up before the first change
  (unless it was in the last 10 minutes). TikManager's own rules and dynamic rules are locked; every change is in the
  audit log.
- **Site map**: routers set to the same spot no longer hide each other - clicking a group that can't be separated by
  zooming lists its routers, and a **Routers sharing a location** list under the map shows them so a wrong one is easy
  to find and fix.
- **Server security check**: `sudo bash /opt/tikmanager/deploy/check.sh` checks the Ubuntu server is still locked down
  (firewall, SSH, automatic updates, open ports, certificate, file permissions, the service's sandbox, whether the
  server can reach your LAN) and says what to fix. It only reads; it never changes anything.

## 1.5.1 - 2026-10-09

- **Router upgrades**: downloading a new RouterOS could fail with "HTTP 400: Session closed" on routers with a slower
  internet connection - RouterOS ends any single API request after about a minute, and a big download takes longer.
  The download now runs as a background job on the router while TikManager watches its progress (up to 15 minutes).
  A failed download never reboots the router; just run the upgrade again.

## 1.5.0 - 2026-10-09

- **Geographic map** (Site map > Map): every router where it is, from the whole country down to town level - state
  borders, county lines, interstates and the name of every incorporated US city and town appear as you zoom in. Routers
  group into numbered clusters when zoomed out (red if one is offline); click one to open it. Drawn by TikManager from
  built-in public-domain map data - nothing is loaded from other sites.
- **Router location**: set on the router's page - type an address, look it up (optional: only the text you type is
  sent to OpenStreetMap's address search), enter coordinates, or click the spot on the map. Routers with a GPS receiver
  place themselves; a location set by hand always wins.
- **Network map** on each router's page (like Auvik's): Internet and gateway -> router -> its networks and VLANs ->
  switches and access points found by neighbour discovery (MNDP / LLDP / CDP), each with the devices on its port ->
  groups of devices (phones, printers, servers & VMs, cameras, computers, personal devices, IoT, unidentified) -
  click a group for its devices (name, IP, MAC, port). Routes to other networks (VPN, static, dynamic) are listed
  for technicians; client users see their networks but not the routing table.

## 1.4.0 - 2026-10-09

- **New look**: a full-height coloured sidebar with the logo, who's signed in and an icon for every page; a clean top
  bar; cards with soft shadows; KPI tiles with a coloured top edge; calmer tables. Works on phones (the menu slides in).
- **Appearance, per person**: the palette button in the top bar picks light, dark or system mode and a colour theme -
  Company colours (the accent from Admin > Branding, the default), Navy, Slate, Ocean, Forest, Plum or Tiki. Saved to
  each person's account, so it follows them to every device.
- **New version banner**: when a newer release is out, administrators see a banner across the top of every page with
  the new and current version, What's new and Upgrade now (hide it for a day with x). It checks again every 30
  minutes, and shows progress while an upgrade runs.
- The installed version is shown next to the logo for everyone.

## 1.3.0 - 2026-10-09

- **Subnets in use**: a new Subnets page lists every LAN subnet on every approved router, grouped by client, with its
  name, router, interface, gateway and size. Subnets that overlap another of the same client's subnets are flagged (a
  site-to-site VPN couldn't route both), as are the MikroTik factory default (192.168.88.0/24) and ranges also used at
  other clients. Search by subnet, name, router or an IP address (finds the subnet it belongs to), show only overlaps,
  and export to CSV. Client users see only their own.

## 1.2.0 - 2026-10-08

- **Install straight on Ubuntu**: `deploy/get.sh` downloads the newest release from GitHub on the server itself and
  installs it - no Windows PC or file copying needed. It asks for the public name and LAN subnet if you leave them out
  (and suggests the server's own subnet). See README > Install on a server.
- **Forks**: `--repo owner/repository` (get.sh and install.sh) installs from your own repository and makes it the
  server's update source.
- Existing installations: nothing to do - upgrade with the button as usual.

## 1.1.1 - 2026-10-08

Security fixes from a review of the whole project. Upgrade with the button as usual.

- **Updater**: the root updater no longer writes into the web app's own folder, where a compromised web app could have
  planted links to make root overwrite or hand over other files. Upgrade progress now lives in
  `/var/lib/tikmanager-update/`, and database copies taken before an upgrade in `/var/backups/tikmanager/` (root only).
  The updater also refuses to install an older version than the one installed.
- **Sign-in**: an account locked after failed attempts can no longer keep trying authenticator codes, and three wrong
  codes end the sign-in. Signing in with an unknown email takes as long as with a known one.
- **Microsoft sign-in**: guest accounts are refused, and each technician is tied to their Microsoft account's permanent
  ID, so a renamed or reused email address doesn't inherit an old account. Admin > Technicians > **Reset sign-in**
  unlinks an account (and resets its authenticator app).
- **Error pages** escape everything they show (a crafted sign-in link could put fake text on the page).
- **Dev sign-in** only works for requests made on the machine itself, never through Caddy, even if dev mode were
  switched on by mistake.
- **Client users** no longer receive TikManager's internal notes and bookkeeping fields for their routers.

## 1.1.0 - 2026-10-08

- **Routers list**: click a column header to sort by it (Status, Client, Router, Site, Model, RouterOS, Uptime, CPU,
  Last seen); click again to reverse. Status sorts offline routers first. The sort is kept while you use the app.

## 1.0.0 - 2026-10-08

First public release.

- **Adoption**: one command for every router (RouterOS 7); routers register, a technician approves them and picks the
  client. WireGuard tunnel per router (keys stay on the router), automatic free listen port, idempotent re-runs.
- **Monitoring**: status, interfaces, traffic and latency/packet-loss charts (1 h - 1 month), DHCP clients, LTE, Wi-Fi,
  site map with subnets and overlap warnings, events.
- **Configuration backups**: nightly `/export` as a restorable script, deduplicated, encrypted, diff between versions,
  keep the newest N per router.
- **Upgrades**: RouterOS / RouterBOARD firmware now, scheduled, or in bulk with stagger; backup first, automatic waits.
- **Tasks**: script library with per-router placeholders, router groups, scheduled script runs and automatic firmware
  updates, run history with output.
- **Site-to-site VPN**: WireGuard hub and spoke built and removed by TikManager; inventory of VPNs already on routers.
- **Router identity** changeable from the web; move routers between clients.
- **Clients and users**: client portal (read-only) with password + mandatory TOTP; technicians via Microsoft Entra;
  roles; audit log.
- **Integrations**: ConnectWise PSA (client import) and IT Glue (router documentation).
- **Setup and settings**: one-time first-run link; Admin > Settings for staff sign-in, Microsoft sign-in, router and
  backup settings; branding, with a built-in TikManager logo (the T drawn as a tiki torch) until you upload your own.
- **Updates**: version shown in the app, daily check for new releases, one-click upgrade with automatic roll-back.
