"""What's new: a short tour of everything since the last full release, shown once per person when they open TikManager.

Each slide has an id; a person's "seen" ids are kept in their preferences (users.prefs "whatsnew"). The tour shows the
slides they haven't seen - so a later beta's new slides show up on their own - and **Got it - don't show again** marks
them all seen. The record is keyed by the release and whether it's a beta, so installing a new full (stable) release
starts afresh. When RELEASE doesn't match the running version (slides not written for it yet), nothing is shown.

Screenshots live in static/whatsnew/ (taken from dev mode's simulated routers - no real client data).
"""
import re
from pathlib import Path

from version import __version__

RELEASE = "4.43.0"   # the release these slides describe
SINCE = "4.42.0"     # the full release before it

# id, title, text, screenshot (static/whatsnew/<img>.jpg) or None, where "Show me" goes (a page) or None, who: tech / all
SLIDES_2_0 = [
    {"id": "region-blocking", "title": "Region blocking", "img": "region", "view": "blocking", "who": "tech",
     "text": "Security > Blocking > Region blocking drops new connections from (or to) whole countries on a client's routers - Block or "
             "Allow only, Incoming, Outgoing or Both, like UniFi. Country data comes from IPinfo Lite (free token, updated "
             "daily). TikManager, your routers and addresses your people used in the last 90 days are never blocked."},
    {"id": "region-safe", "title": "Safe on small routers", "img": None, "view": "blocking", "who": "tech",
     "text": "The list lives in router memory only - no flash writes, not in backups - and is loaded a little at a time, slowing "
             "down when the CPU is busy. A router where it would take more than a quarter of its free memory is skipped, and "
             "after a restart the rules wait until TikManager has reloaded the list."},
    {"id": "region-per-router", "title": "Different countries on one router", "img": None, "view": "blocking", "who": "tech",
     "text": "Leave a router out, or let some countries through on just that router (Let through here) - e.g. one site that "
             "works with China and the UK while the client's other sites block them."},
    {"id": "dashboards", "title": "Dashboards", "img": None, "view": "dashboard", "who": "tech",
     "text": "The Dashboard has tabs, like Report Center: Overview, Network, Security and Maintenance. Click any tile to jump "
             "to its list or open the page that deals with it."},
    {"id": "isps", "title": "ISPs and outages", "img": None, "view": "isps", "who": "tech",
     "text": "Network > ISPs: which provider each router's internet links use, and a possible-outage warning (and alert) when "
             "several routers on the same ISP drop together - so you know whether to call the ISP or go to the site."},
    {"id": "critical-checks", "title": "Critical checks", "img": None, "view": "checks", "who": "tech",
     "text": "Monitoring > Critical checks: make sure a client's routers can always reach an address - a server, a phone system, "
             "the far end of a VPN. Every router pings it each minute (with exclusions, tags or chosen routers) and an alert "
             "fires when one can't."},
    {"id": "roles", "title": "Your own technician roles", "img": None, "view": "admin", "who": "tech",
     "text": "Admin > Technicians > Roles: build roles from individual permissions (upgrades, backups, Winbox, firewall changes, "
             "blocking, clients, settings...) and pick the role new Microsoft sign-ins get - or make them wait for you."},
    {"id": "message-center", "title": "Message Center", "img": None, "view": "messages", "who": "all",
     "text": "The bell at the top right counts your unread messages: each new version's release notes and notices from your "
             "administrators. Click one to read it, or acknowledge them all at once in the Message Center."},
    {"id": "phone", "title": "A dashboard for your phone", "img": None, "view": "dashboard", "who": "all",
     "text": "Open TikManager on a phone and the Dashboard shows what needs attention, worst first, with a router search - "
             "one tap to any router. Install it like an app: Android - Chrome menu > Install app; iPhone - Safari > Share > "
             "Add to Home Screen."},
    {"id": "security-menu", "title": "Security has its own menu", "img": None, "view": "blocking", "who": "tech",
     "text": "Security > Sign-ins & events, Blocking, Vulnerabilities and Compliance. Monitoring > Performance & security is "
             "now Router health."},
    {"id": "known-bad", "title": "Block known bad networks", "img": None, "view": "blocking", "who": "tech",
     "text": "One switch per client next to Region blocking: hijacked and criminal networks, botnet controllers and the worst "
             "attackers (Spamhaus DROP + FireHOL Level 1, updated daily) are dropped both ways. A few thousand entries - fine "
             "on every router - with the same safeguards as region blocking."},
    {"id": "flows", "title": "Flows (pilot)", "img": None, "view": "routers", "who": "tech",
     "text": "Router page > Flows: who talks to what - clients, destinations, countries, organisations, services, download and "
             "upload - with filters and CSV, plus what region blocking dropped. Opt-in per router (128 MB or more), sent over "
             "the tunnel with RouterOS Traffic Flow."},
]

SLIDES_1_46 = [
    {"id": "health-dash", "title": "Performance & security dashboard", "img": "dashboard", "view": "health", "who": "tech",
     "text": "Monitoring > Performance & security checks every router for internet problems, performance, open ports and "
             "exposed services, weak encryption and old VPN types (PPTP, L2TP without IPsec), VPNs that are down, updates "
             "and CVEs, backups and hygiene - worst first, each with how to fix it. It uses what TikManager already reads."},
    {"id": "one-click-fixes", "title": "One-click fixes", "img": "fixes", "view": "health", "who": "tech",
     "text": "Findings that come down to one setting get a Fix button, and Fix all does every router shown. Each router is "
             "backed up first, only that one setting is changed, and the router is re-checked. Fixes that touch how "
             "TikManager reaches the router (like limiting WebFig) arm an undo on the router that puts things back by "
             "itself if TikManager loses contact."},
    {"id": "fix-progress", "title": "Watch fixes run - and copy the results", "img": "progress", "view": "health", "who": "tech",
     "text": "Fix all runs in the background, up to 6 routers at a time, with each router's step (backing up, changing, "
             "re-checking) and the reason when one fails. Copy failures / Copy results gives you the list as text for a "
             "ticket or an email. It keeps running if you leave the page."},
    {"id": "accept-findings", "title": "Accept a finding", "img": "accept", "view": "health", "who": "tech",
     "text": "When something isn't a problem on a particular router - say FTP that backs up the switches, with port 21 "
             "blocked from the internet - choose Accept and give the reason. It leaves the list and the fixes, and shows in "
             "compliance reports as met with a documented exception. Show accepted brings it back, with Undo."},
    {"id": "compliance", "title": "Compliance: CIS v8, NIST 800-171, PCI DSS 4.0, HIPAA", "img": "compliance", "view": "compliance",
     "who": "tech",
     "text": "Monitoring > Compliance scores the routers against the network-device controls of four frameworks, for all "
             "clients or one, with the evidence for every control (firewall default deny, encrypted management, VPN crypto, "
             "default accounts, central logging, NTP, firmware, backups...). Details shows each router; Accept records an "
             "exception."},
    {"id": "client-report", "title": "A report to hand the client", "img": "report", "view": "compliance", "who": "tech",
     "text": "Client report (PDF) opens a report with your company name and logo - score, scope (evidence for these "
             "controls, not a certification), each router, every control with its evidence, a remediation plan and the "
             "documented exceptions. Print it or save it as PDF. CSV for auditors has every check."},
    {"id": "https-mgmt", "title": "Manage routers over HTTPS", "img": "https", "view": "health", "who": "tech",
     "text": "Switch to HTTPS (router > Settings, or Fix all) moves TikManager's own connection to www-ssl - keeping the "
             "port and certificate a router already has, moving to 8443 when SSTP holds 443, and never leaving www-ssl "
             "open to the internet. It switches only after HTTPS answers, and falls back to HTTP if HTTPS ever stops. Then "
             "WebFig over plain HTTP can be turned off."},
    {"id": "remote-access", "title": "Remote access with WireGuard for Windows", "img": "remote-setup", "view": "routers", "who": "tech",
     "text": "An SSTP replacement on each router's Remote access tab: people connect with the free WireGuard app. Set the "
             "address (or the router's MikroTik Cloud DNS name), the networks they reach and the office DNS - with the "
             "domain, so names like fileserver and corp.local work. The warnings box covers handing out access safely."},
    {"id": "remote-people", "title": "Per-person access, expiry and an RMM install script", "img": "remote-people", "view": "routers",
     "who": "tech",
     "text": "Limit each person to certain servers and services (one file server over SMB, one web app over HTTPS) - the "
             "router enforces it. Give temps an expiry date, Disable someone for now, Revoke for good. Hand out access with "
             "the RMM install script (it installs WireGuard and the tunnel as a service, so nobody handles a key file) or "
             "a one-time .conf download."},
    {"id": "remote-log", "title": "Connection log and unusual-connection alerts", "img": "remote-log", "view": "routers", "who": "tech",
     "text": "Who connected, when, from where and for how long - kept 400 days, with Export CSV for auditors. A connection "
             "from an address someone has never used, or one person's key used from two places at once, is flagged and "
             "raises an alert."},
    {"id": "router-vpns", "title": "Every VPN on the router page", "img": "vpns", "view": "routers", "who": "tech",
     "text": "Each router has a VPNs tab: every VPN on it with its status, the far end (linked when it's another of your "
             "routers), networks or users and traffic - with Restart tunnel and Read again - plus who's connected through "
             "remote access."},
    {"id": "smaller", "title": "Smaller improvements", "img": None, "view": None, "who": "tech",
     "text": "UniFi / UISP: a Match filter (matched, not matched, chosen by hand). Router location: paste coordinates "
             "straight from Google Maps (39.2103, -96.4870). Security > Worth a look > show now jumps to the matching "
             "events. Router pages no longer scroll sideways on narrow screens. RouterOS 7.20's renamed \"available-from\" "
             "is understood everywhere."},
]
SLIDES_3_1 = [
    {"id": "wizards", "title": "Router Wizard", "img": "wgbuild", "view": "wizards", "who": "tech",
     "text": "A new Router Wizard in the sidebar: a page of tiles for guided, step-by-step jobs on your routers. The first is the "
             "WireGuard Builder - more will follow."},
    {"id": "wg-builder", "title": "WireGuard Builder", "img": None, "view": "wgbuild", "who": "tech",
     "text": "Wizards > WireGuard Builder connects two of a client's routers with a point-to-point tunnel, step by step: pick a hub "
             "(a brand-new interface or one that's already on the router), a client router, the tunnel addresses, and the subnets "
             "each end should reach - including downstream subnets behind another router. Both routers are backed up first."},
    {"id": "wg-builder-managed", "title": "Tracked and removable", "img": None, "view": "wgbuild", "who": "tech",
     "text": "Each tunnel you build is listed with its live handshake status, and everything the wizard writes on a router is tagged, "
             "so one click removes exactly what it added and nothing made by hand."},
    {"id": "wg-builder-bgp", "title": "Static routes or BGP", "img": None, "view": "wgbuild", "who": "tech",
     "text": "Choose how the tunnel routes: static routes, or BGP (eBGP or iBGP) where the two routers peer and exchange routes "
             "dynamically. BGP reuses a router's existing AS when it has one, so a new tunnel slots into an existing fabric."},
    {"id": "ipsec-wizard", "title": "IPsec Tunnel wizard", "img": None, "view": "ipsec", "who": "tech",
     "text": "A second Router Wizard: a policy-based IPsec tunnel from a MikroTik to an any-brand firewall (Fortinet, Cisco, "
             "pfSense...). TikManager sets up the MikroTik end and gives you a copyable settings sheet - with the pre-shared key - "
             "to configure the other box."},
]
SLIDES_3_2 = [
    {"id": "wizard-import", "title": "Import existing tunnels", "img": None, "view": "wizards", "who": "tech",
     "text": "Both Router Wizards now have an Import existing button: adopt a WireGuard or IPsec tunnel that's already on your routers so "
             "it shows in the wizard and can be disabled or deleted - without re-applying, re-keying or restarting the running tunnel. "
             "TikManager reads the tunnel live and tags it in place."},
    {"id": "import-ipsec", "title": "Imported tunnels, step by step", "img": None, "view": "ipsec", "who": "tech",
     "text": "IPsec: pick the router, review the settings read from it, and import - the pre-shared key isn't read, so re-applying is "
             "blocked until you enter it. WireGuard: pick the interface on each end and TikManager reconstructs the tunnel. Imported "
             "tunnels carry an \"imported\" pill; editing and re-applying graduates them to fully managed."},
]
SLIDES_3_3 = [
    {"id": "diagnostics", "title": "Diagnostics", "img": None, "view": "diag", "who": "tech",
     "text": "A new Diagnostics section in the sidebar: on-demand tests you run against a router, each one saving a report you can "
             "revisit, email or download as CSV."},
    {"id": "traffic-watch", "title": "Traffic Watch", "img": None, "view": "diag", "who": "tech",
     "text": "Pick a router, watch its live traffic for a set number of minutes - long enough to recreate the issue - and get a report "
             "of who's using the connection: top talkers, destinations, services and connections, plus throughput over time. Filter to "
             "one address to zero in. It reads the router's connection tracking, so no extra router permissions are needed."},
    {"id": "speed-test", "title": "Speed Test", "img": None, "view": "diag", "who": "tech",
     "text": "Check a site's internet reachability, latency and jitter from the router itself (with a rough download figure). A quick "
             "'is the internet up and healthy' test - not a line-rate speed test (a single fetch to the router's storage can't measure a "
             "fast link). Needs the router user's 'ftp' policy (new routers get it; existing ones need it granted once)."},
    {"id": "link-test", "title": "Link test", "img": None, "view": "diag", "who": "tech",
     "text": "Measure real throughput between two of your routers - RAM-to-RAM with 20 TCP streams, so it can show gigabit over a LAN, "
             "WAN or site-to-site link. Pick the two routers, the address and the direction; TikManager briefly turns on the target's "
             "bandwidth-test server and restores it after. This measures the path between the routers, not the public internet."},
]
SLIDES_3_4 = [
    {"id": "uptime-bar", "title": "Uptime history", "img": None, "view": "routers", "who": "tech",
     "text": "Every router's page now has an Uptime bar: pick 1M / 14d / 7d / 3d / 1d and see a block per slice (green up, "
             "amber partial, red down) with the overall uptime % for the window, worked out from the router's own online/offline "
             "history."},
    {"id": "console", "title": "Console", "img": None, "view": "routers", "who": "tech",
     "text": "A Console tab on the router page runs a RouterOS command and shows the output, right in the browser. It's a command "
             "runner (one command at a time, through TikManager's limited router user, every command logged) - for a full interactive "
             "session use Winbox. Needs the Winbox permission."},
    {"id": "client-ms-signin", "title": "Microsoft sign-in for client users", "img": None, "view": "admin", "who": "techadmin",
     "text": "Optional (off by default): let client users sign in with Microsoft instead of a password. Turn it on in Admin > Settings "
             "(needs a multi-tenant app registration), then invite a client user with the Microsoft sign-in option - they use their own "
             "Microsoft, or a guest account in your tenant, matched to their email and locked to its domain. Your staff sign-in is unchanged."},
]
SLIDES_3_5 = [
    {"id": "cw-billing", "title": "ConnectWise billing", "img": None, "view": "billing", "who": "tech",
     "text": "A new ConnectWise billing page (Clients & users) finds managed MikroTiks that aren't on a ConnectWise agreement - the ones "
             "you may be missing billing for. It matches each router to a configuration by serial number, shows whether that configuration "
             "is on an active agreement, and lists the gaps. Create a missing configuration in ConnectWise, or match one by hand, right there."},
    {"id": "upgrade-ticket", "title": "Upgrade → ConnectWise ticket", "img": None, "view": "upgrades", "who": "tech",
     "text": "When you upgrade a router, tick “Open a ConnectWise ticket” to open a ticket on the client's company, attach the "
             "pre-upgrade backup, and close it when the upgrade finishes (or flag it if it fails). Set the board and the three statuses once "
             "under the Upgrades page's ConnectWise ticket settings."},
    {"id": "alert-channels", "title": "Alerts: a channel per event", "img": None, "view": "alerts", "who": "tech",
     "text": "Alert settings are now their own tab, and “What to alert on” is a table: tick ConnectWise ticket, Email and/or Teams "
             "for each event - so a router going offline can open a ticket while a new-RouterOS notice only emails. Tick a column header to "
             "set a whole column at once."},
    {"id": "packet-sniffer", "title": "Packet Sniffer + per-interface Traffic Watch", "img": None, "view": "diag", "who": "tech",
     "text": "Diagnostics gains a Packet Sniffer - capture packet metadata (who's talking, which protocols and ports) in the router's memory "
             "for a few seconds - and Traffic Watch can now watch a single interface. Both use the router's 'sniff' permission, granted when "
             "the router is adopted (grant it once on routers adopted earlier). The old fetch-based Speed Test is gone; use the Link test."},
]
SLIDES_3_6 = [
    {"id": "api-access", "title": "Outbound API: let other systems pull data", "img": None, "view": "admin", "who": "techadmin",
     "text": "Admin > API access creates read-only tokens so another system - an RMM, a dashboard, a billing or reporting tool - can "
             "pull data from TikManager over a small HTTP API (routers, clients, alerts, fleet health). Each key is a bearer token "
             "with its own scopes, shown once when you create it and revokable any time. It's read-only: nothing in the API can change "
             "a router or a setting. See the endpoints and examples in the README's \"Outbound API\" section."},
]
SLIDES_3_7 = [
    {"id": "ipam", "title": "IPAM: IP Address Management", "img": "ipam", "view": None, "who": "tech",
     "text": "A new IPAM workspace (Network > IPAM) in the spirit of phpIPAM, but it knows your routers. Organise address space "
             "by client and by free-form sections, with nested subnets and a visual map of every IP - used, reserved, DHCP, "
             "gateway or free - at a glance. IPv4 now; IPv6 is coming."},
    {"id": "ipam-sync", "title": "IPAM discovers subnets from your routers", "img": None, "view": None, "who": "tech",
     "text": "Sync from routers reads a client's managed MikroTiks and fills the IPAM in automatically: the subnets on each router "
             "and who's actually using each address - from the router's own addresses, DHCP leases, ARP and discovered neighbours. "
             "It also reads a client's UniFi networks (the real subnets and VLANs, for every site - gateway or not) and places "
             "its UniFi devices and connected clients into them. "
             "It never overwrites anything you typed by hand, and leaves TikManager's own management range alone."},
    {"id": "ipam-vlans-vrfs", "title": "IPAM: VLANs & VRFs", "img": None, "view": None, "who": "tech",
     "text": "IPAM now has VLANs and VRFs tabs, and you can tie a subnet to a VLAN or VRF. Sync fills VLANs in for you - "
             "from the routers' VLAN interfaces and from UniFi's network VLAN ids - and links each subnet to its VLAN automatically."},
    {"id": "ipam-devices", "title": "IPAM: Devices & Locations", "img": None, "view": None, "who": "tech",
     "text": "New Devices and Locations tabs hold your infrastructure - routers, switches, access points, gateways - and the sites "
             "they live at. Sync adds them for you: each managed MikroTik and each UniFi AP, switch and gateway becomes a device, "
             "and each UniFi site becomes a location. Add anything else by hand."},
    {"id": "ipam-csv", "title": "IPAM: import and export CSV", "img": None, "view": None, "who": "tech",
     "text": "Export subnets or IP addresses as CSV (phpIPAM-compatible), and import a CSV with a preview first. Import only ever "
             "adds new rows - it never changes or removes anything you already have. Addresses also gained a reverse-DNS (PTR) field."},
    {"id": "ipam-client-access", "title": "IPAM: let clients see their own", "img": None, "view": "clients", "who": "techadmin",
     "text": "A new per-client IPAM toggle in Admin > Clients. Turn it on and that client's users can open IPAM read-only, scoped to "
             "just their own organisation - their subnets, addresses, VLANs and devices, with no editing. Everything stays "
             "technician-only to change."},
    {"id": "ipam-dashboard", "title": "IPAM: a real operations dashboard", "img": "ipam-dashboard", "view": None, "who": "tech",
     "text": "The IPAM Dashboard is rebuilt for running many clients at once: hero tiles (clients, subnets, overall IP "
             "utilization, devices, and what needs attention), an IP-capacity gauge, a subnet-health breakdown, an "
             "address-status donut, actionable alerts (over-threshold, full, offline, stale), a per-client footprint rollup "
             "you can click into, plus device-type, subnet-size and discovered-vs-manual charts. All drawn inline - nothing "
             "extra to load."},
    {"id": "ipam-ip-to-device", "title": "IPAM: turn a found IP into a device", "img": "ipam-device", "view": None, "who": "tech",
     "text": "Found an IP you want to track as infrastructure? Open it and hit \"Make this IP a device\" - the device form "
             "opens pre-filled with what's already known (name, IP, client), and the address is linked to the new device."},
    {"id": "customer-selector", "title": "Focus the whole app on one customer", "img": "customer-selector", "view": None, "who": "tech",
     "text": "A new Customer pulldown at the top of every page. Pick a customer and the entire app follows - every page, "
             "list and menu count shows only their data - then set it back to All customers when you're done. It remembers "
             "your choice and carries into the IPAM workspace too."},
    {"id": "ipam-sync-all", "title": "IPAM: sync every client at once", "img": None, "view": None, "who": "tech",
     "text": "IPAM's \"Sync from routers\" now has an All clients option that discovers your whole estate in one go, in the "
             "background with a progress count. VLAN discovery is more complete too - every VLAN a router reports now shows "
             "on the VLANs tab, including layer-2 VLANs defined purely by bridge VLAN filtering (no IP of their own)."},
    {"id": "collectors", "title": "Network collectors for unmanaged clients", "img": "collectors", "view": "admin", "who": "tech",
     "text": "Install a lightweight agent on a Windows box at a client with no MikroTik or UniFi - push it from your RMM or "
             "paste a one-line command. It scans the LAN (ping, ARP, reverse-DNS) and reports live hosts into IPAM under that "
             "client. Create one per client on Admin > Collectors."},
    {"id": "collectors-snmp", "title": "Collectors: SNMP device & VLAN discovery", "img": "collectors-snmp", "view": "admin", "who": "tech",
     "text": "Turn on SNMP (v2c) for a collector and give it a read-only community string. It then reads device names and "
             "models (typed as switch / router / firewall / AP), VLANs off any SNMP switch, and ARP tables - all folded into "
             "IPAM. Community strings are sent only to the agent, never shown on the admin page."},
]
SLIDES_4_1 = [
    {"id": "help-center", "title": "A Help Center: Manual & Knowledge Base", "img": None, "view": None, "who": "all",
     "text": "A new ? menu in the top bar (and at the top of IPAM) opens the Help Center. The Manual walks through "
             "TikManager page by page and ships with the app. The Knowledge Base is your team's own how-to articles - a "
             "client quirk, a workaround, a step list - that administrators add, categorise, pin and edit right in the app, "
             "no code needed. Both have a live search."},
    {"id": "dhcp-pools", "title": "IPAM: see how full each DHCP pool is", "img": None, "view": None, "who": "tech",
     "text": "A subnet can be nearly empty while its DHCP pool is full - that's when a client can't get a device online. "
             "IPAM now shows each DHCP pool's utilisation separately: a DHCP pool X / Y bar on the subnet, amber then red "
             "as it fills. Capacity follows the MikroTik next-pool chain (overflow pools count) and ignores orphan pools "
             "nothing uses."},
]
SLIDES_4_2 = [
    {"id": "log-retention", "title": "Choose how long logs are kept", "img": None, "view": "admin", "who": "techadmin",
     "text": "Admin > Settings > Log retention sets how long TikManager keeps router syslog lines (the Logs page - logins, "
             "DHCP, firewall log=yes traffic) and Traffic Flow conversations (the router Flows tab) - 1 to 90 days each, up "
             "from a fixed 14 and 7. The card shows the data folder and database size so you can see what logs cost before "
             "raising a value."},
    {"id": "log-archiving", "title": "Archive logs for years (compliance)", "img": None, "view": "admin", "who": "techadmin",
     "text": "Admin > Settings > Log archiving keeps logs and flows for the long term, off this server. Each completed month "
             "is written as one compressed CSV on/after the 1st of the next month and kept forever by default - to a local "
             "folder or mount, Amazon S3 (or S3-compatible), Azure Blob, Google Drive, FTPS/FTP or WebDAV. While it's on, a "
             "month is always kept locally until it has been safely archived, whatever the retention window is."},
    {"id": "tunnels", "title": "Live tunnel bandwidth", "img": None, "view": "tunnels", "who": "tech",
     "text": "Monitoring > Tunnels lists every router's WireGuard tunnel to TikManager with its live up/down bandwidth - logs, "
             "flows, backups, polling and log archiving all ride these tunnels. Sort by throughput, watch each tunnel's "
             "sparkline and the total in/out across the fleet, with handshake age and online state."},
]
SLIDES_4_3 = [
    {"id": "offsite-destinations", "title": "Off-site backup to more places", "img": None, "view": "admin", "who": "techadmin",
     "text": "Admin > Settings > Off-site backup now writes to the same destinations as log archiving: a local folder or "
             "mounted drive, Amazon S3 (or S3-compatible - Backblaze B2, Wasabi, MinIO, R2, Spaces), Azure Blob Storage and "
             "Google Drive, as well as FTPS/FTP and WebDAV. The same encrypted TikManager backup - just more places to keep it."},
]
SLIDES_4_4 = [
    {"id": "server-drive", "title": "Server drive usage at a glance", "img": None, "view": "admin", "who": "techadmin",
     "text": "Admin > Settings > Log retention now draws a usage bar for the whole server drive - total, used and how "
             "much is free - above the TikManager data-folder figures, so you can see the headroom behind the retention "
             "windows. About this installation also shows an Automatic security updates check: whether the host installs "
             "security updates on its own (Debian/Ubuntu unattended-upgrades), with the one command to fix it if it is off."},
]
SLIDES_4_5 = [
    {"id": "dhcp-make-static", "title": "DHCP clients: make static, sort, see expiry", "img": None, "view": "router", "who": "tech",
     "text": "On a router's Network tab the DHCP clients table now sorts by any column (IP, last seen, expires and the "
             "rest), shows how long until each lease expires, and lets you edit a lease's comment. Each dynamic lease "
             "gets a Make static button that reserves the IP on the router. Your chosen sort sticks, so the live "
             "refresh no longer resets it."},
]
SLIDES_4_12 = [
    {"id": "client-roles", "title": "Custom client roles", "img": "client-roles", "view": "clients", "who": "techadmin",
     "text": "Clients & users > Clients now has a Client roles card at the top of the page. Client users were only ever "
             "Admin or Viewer; now you can define your own roles by ticking permissions - Troubleshoot (reboot, read-only "
             "Winbox, the Tunnels page, diagnostics), Config (full Winbox), VPN (manage site-to-site VPNs) and Users "
             "(manage their own organisation's users) - and assign any of them per client user. So a client can do basic "
             "troubleshooting without being able to change router configuration. The per-client Winbox / VPN switches below "
             "stay the ceiling; a role only grants within them. Built-in Admin and Viewer are unchanged."},
    {"id": "client-tunnels", "title": "Clients can see their own VPN tunnels", "img": None, "view": "tunnels", "who": "tech",
     "text": "A client user with a troubleshooting role can open Monitoring > Tunnels (the live WireGuard bandwidth of "
             "their own routers' link to TikManager) and the read-only VPNs view, scoped to just their own routers. "
             "Creating or changing site-to-site VPNs still needs the per-client VPN switch and the VPN permission."},
    {"id": "client-reboot", "title": "Reboot a router", "img": None, "view": "routers", "who": "tech",
     "text": "The router page has a Reboot router button - for technicians who can change configuration, and for any "
             "client user whose role includes Troubleshoot (their own routers only). It confirms first, is audited, and a "
             "reboot started this way is recorded as requested, so it no longer trips the 'restarted unexpectedly' alert."},
]
SLIDES_4_25 = [
    {"id": "ipam-3d", "title": "IPAM: your sites, rooms and racks in 3D", "img": "ipam-3d-room", "view": None, "who": "tech",
     "text": "In IPAM > Locations, switch from List to 3D (top right). Walk from a site into its buildings, a to-scale floor "
             "plan of the rooms, a room with its racks where they really stand, and a single rack with every device in its "
             "units. Click to open, drag to orbit, scroll to zoom, Esc to go back up. Devices linked to a managed router "
             "show a green or blinking red light, and offline counts roll up to rooms and sites."},
    {"id": "ipam-arrange", "title": "Room sizes and Arrange racks", "img": "ipam-3d-arrange", "view": None, "who": "tech",
     "text": "Edit room takes its width, length and ceiling height; Edit rack takes its type (4-post, 2-post relay rack or "
             "wall-mount), enclosed or open, height off the floor and which wall it faces. Then click Arrange racks in a "
             "room's 3D view and drag racks into place - arrow keys nudge, R turns, overlaps show red. Lengths are typed "
             "and shown in feet or metres (the ft | m switch, remembered for you)."},
    {"id": "ipam-rack-items", "title": "Patch panels, blanks, KVM and monitors", "img": "ipam-rack-items", "view": None, "who": "tech",
     "text": "A rack's elevation page has a Panels & accessories box beside Devices: drag 16, 24 or 48-port patch panels, "
             "fiber panels, solid or vented blanking panels for airflow, KVM switches, rack monitors, cable managers and "
             "shelves onto free units, or add a custom item. Click one in the rack to change or move it. They take up "
             "units but aren't devices, so they stay off the Devices tab."},
    {"id": "ipam-rack-3d", "title": "Every rack, drawn as it is", "img": "ipam-rack-items-3d", "view": None, "who": "tech",
     "text": "The 3D view button on a rack's elevation page shows it standing in its room - patch panels with their ports, "
             "vented blanks, cable managers and KVM consoles, with free units as open slots. Click anything for its "
             "details; Open elevation takes you back."},
    {"id": "ipam-bldg-rooms", "title": "Buildings and Rooms tabs, with counts", "img": "ipam-rooms-tab", "view": None, "who": "tech",
     "text": "IPAM's tabs now run Locations > Buildings > Rooms > Racks > Devices, each with a count for the customer picked "
             "at the top. Buildings and Rooms list everything across your locations; open one to jump to it, or add a "
             "building or room straight from the tab."},
]
SLIDES_4_26 = [
    {"id": "ipam-links", "title": "Cables between devices, drawn in 3D", "img": "ipam-links-room", "view": None, "who": "tech",
     "text": "Record which device plugs into which - ports, and copper, fiber, DAC or wireless - and IPAM draws the cable. In a "
             "room's 3D view cables rise out of the racks and run across a cable tray to the other rack, coloured by cable "
             "type. Links between managed MikroTiks that see each other as neighbours appear on their own."},
    {"id": "ipam-links-add", "title": "Adding a link", "img": "ipam-links-rack", "view": None, "who": "tech",
     "text": "Open a rack in 3D and click a device: its card has + Link and a list of its links with Edit and ×. In the "
             "rack, cables run down the side of the rails, and cables to another rack leave through the roof."},
    {"id": "ipam-rack-rear", "title": "Gear on the back of the rack, and + New device", "img": "ipam-rack-rear", "view": None, "who": "tech",
     "text": "A 4-post rack's page has a Front / Rear switch - whatever you drag in goes on the side you're looking at. Switches, "
             "patch panels and blanks can share a unit back-to-back; servers, storage and UPSes take both sides and show "
             "greyed from the other one. Turn the rack around in 3D to see the back. + New device in the Devices box creates "
             "a device for this rack's client and location, ready to drag in."},
]
SLIDES_4_27 = [
    {"id": "ipam-campus", "title": "Your whole site in 3D", "img": "ipam-campus", "view": None, "who": "tech",
     "text": "A location with several buildings - a college, a school, a plant - now shows them where they stand, as tall as their "
             "floors, with lawns, car parks, roads and trees. Find it in IPAM > Locations > 3D. Click a building to go inside. "
             "Each building can have its own street address."},
    {"id": "ipam-siteplan", "title": "Draw the site, or bring it in from the map", "img": "ipam-siteplan", "view": None, "who": "tech",
     "text": "Open a location in 3D and click Site plan: drag buildings into place, turn them, and draw the lot and grounds. Shapes from map "
             "looks up the address in OpenStreetMap and offers the real building outlines. Already made the building? Choose it under "
             "Use it for - it takes the shape and keeps its rooms and racks."},
    {"id": "ipam-floors", "title": "Buildings with floors", "img": "ipam-floors", "view": None, "who": "tech",
     "text": "Edit building takes how many floors and basement levels there are, and each room says which one it's on. In 3D "
             "the floors are stacked: click one, or pick it under Floors, to see just that floor."},
    {"id": "ipam-floorplan", "title": "Draw your floor plans", "img": "ipam-floorplan", "view": None, "who": "tech",
     "text": "Open a floor and click Floor plan: drag out a rectangle for a new room, move and resize rooms, and click walls to add "
             "doors where they really are. Building outline draws any shape, not just a rectangle. Racks move with their room."},
    {"id": "ipam-equipment", "title": "Cameras, access points and panels too", "img": "ipam-equipment", "view": None, "who": "tech",
     "text": "Put equipment that isn't in a rack where it hangs: access points, cameras, fiber ONTs, alarm and fire panels, mini "
             "splits, gates and more. Open a room in 3D, click + Equipment, pick one and click the wall, floor or ceiling. It "
             "works on the floor plan and site plan too. Give the room a width and length first (Edit room)."},
    {"id": "ipam-shelf", "title": "Things on a rack shelf", "img": "ipam-shelf", "view": None, "who": "tech",
     "text": "Add a shelf to a rack, then drag small switches, cable modems and other little boxes onto it, side by side. 3D draws each one "
             "on the shelf with its cables."},
    {"id": "ipam-3d-moving", "title": "Easier to get around in 3D", "img": None, "view": None, "who": "tech",
     "text": "Scrolling zooms in where you point. Right-drag, the arrow keys or the up and down buttons move the view. "
             "Double-click a device to open its properties. Links between switches now show which ones are really cabled together; "
             "Hide on a device's card removes one that's wrong."},
]
SLIDES_4_28 = [
    {"id": "alert-where", "title": "Alerts tell you where to go", "img": "alert-where", "view": "alerts", "who": "tech",
     "text": "An alert about a device you've placed in IPAM now gives its building, floor, room, rack and unit, with a Show in 3D "
             "link straight to it. ConnectWise tickets, emails, Teams messages and webhooks say it too. To get it for a router, "
             "put it in a rack in IPAM > Racks."},
    {"id": "site-sheets", "title": "Print your sites", "img": "sheet-site", "view": None, "who": "tech",
     "text": "Open a location or building in IPAM > Locations and click Print sheets: the site plan, each floor plan with its "
             "equipment numbered, close-ups of small rooms, and the cables, ready to print or save as a PDF. Handy for a client "
             "handover or the binder in the truck."},
    {"id": "site-sheets-racks", "title": "Rack drawings, front and back", "img": "sheet-rack", "view": None, "who": "tech",
     "text": "The sheets draw every rack that has something in it, with a list of what's in each unit and its IP address. Tick what to "
             "include at the top. Your own notes are left out unless you tick Our notes, as these often go to a client."},
    {"id": "ipam-client-private", "title": "Security fix for client logins", "img": None, "view": None, "who": "tech",
     "text": "If a client has IPAM turned on, their users could read another client's buildings, rooms and racks by asking the "
             "server for them by number. The pages never offered it, but it wasn't refused. Now it is. There's nothing you need to do."},
]
SLIDES_4_29 = [
    {"id": "trace-globe", "title": "Traceroute on a globe", "img": "trace-globe", "view": "diag", "who": "tech",
     "text": "Diagnostics > Traceroute: pick a router and an address, and watch the path appear on a 3D globe. Click a hop to go to "
             "it, or fly along the whole way. Places are worked out from router names, timing and country data, so they can be off. "
             "Experimental."},
    {"id": "trace-why", "title": "See where it really gets slow", "img": "trace-hops", "view": "diag", "who": "tech",
     "text": "Every hop has its time, what it added and its packet loss, and What we found says where a delay or loss really starts. "
             "It knows how long the distance alone takes, so an ocean crossing isn't called slow, and one router that just answers "
             "late isn't blamed."},
    {"id": "bgp-checker", "title": "BGP Config Checker", "img": "bgp-check", "view": "diag", "who": "tech",
     "text": "Diagnostics > BGP Config Checker reads a router's BGP settings, filters and sessions and lists what's wrong or risky, "
             "with how to fix it. It follows every IPv4 network on your announce list through the output filter and names the rule that "
             "stops it. It changes nothing. Experimental."},
    {"id": "routing-wizards", "title": "BGP and OSPF wizards", "img": "bgp-wizard", "view": "wizards", "who": "tech",
     "text": "Router Wizard can connect a router to an internet provider or another router with BGP, or join a client's routers with "
             "OSPF. You see every command first, the routers are backed up, and a timer on the router undoes the change if TikManager "
             "loses contact. Needs RouterOS 7.20 or newer for BGP. Experimental, so start with a router that isn't critical."},
    {"id": "filter-wizard", "title": "Route Filter wizard", "img": "filter-wizard", "view": "wizards", "who": "tech",
     "text": "Choose which routes a BGP connection or OSPF instance takes in or sends out, without writing the rules yourself. Try a "
             "route against them before anything touches the router. Experimental."},
    {"id": "mikrotik-docs", "title": "MikroTik's docs, back in the Help Center", "img": "mikrotik-docs", "view": None, "who": "tech",
     "text": "MikroTik moved its documentation to a new site, which broke the copy in Help > Official MikroTik docs. It now reads the new "
             "one: nearly 2,000 pages, with the command reference and hardware guides, and links that open inside TikManager."},
]
SLIDES_4_30 = [
    {"id": "ospf-alerts", "title": "Alerts when an OSPF neighbor goes down", "img": "ospf-watch", "view": "alerts", "who": "tech",
     "text": "TikManager now reads each router's OSPF neighbors every minute and remembers the ones that were connected. If one goes "
             "missing or gets stuck connecting for 3 minutes, you get an alert naming the router, the neighbor and the interface. "
             "The router's Routing tab lists what's watched; took a router out for good? Press Stop watching."},
    {"id": "neighbor-drops", "title": "Neighbors that keep dropping", "img": None, "view": "alerts", "who": "tech",
     "text": "A BGP peer or OSPF neighbor that drops 3 times in an hour now raises an alert, even when it's back within seconds each "
             "time - the kind of flapping that never trips a 'down' alert but is felt by everyone on the link."},
    {"id": "trace-options", "title": "Traceroute over each internet connection", "img": "trace-options", "view": "diag", "who": "tech",
     "text": "Diagnostics > Traceroute > More options: trace from one of the router's addresses or over one of its routing tables, "
             "so a router with two connections can be tested on each. UDP probes get past networks that drop ICMP, and max hops "
             "can be changed."},
    {"id": "trace-compare", "title": "Compared with last time", "img": "trace-compare", "view": "diag", "who": "tech",
     "text": "A traceroute to an address the router has traced before says whether it's faster or slower now and where the way "
             "changed, with links to the earlier runs. The new chart shows each hop's time with its fastest-to-slowest band - "
             "click a point to find the hop - and Save picture downloads the globe for a ticket."},
]
SLIDES_4_31 = [
    {"id": "dns-checker", "title": "DNS Checker: is the router's DNS slow?", "img": "dns-check", "view": "diag", "who": "tech",
     "text": "Diagnostics > DNS Checker (experimental) times the router's own DNS servers against well-known public ones for its "
             "country, from the router itself, ranks them and shows on the globe where the answers come from. It says when the "
             "router's servers are slow, miss lookups or are the only one, with the command to switch. It changes nothing."},
    {"id": "dns-always", "title": "Servers that are always compared", "img": "dns-always", "view": "diag", "who": "tech",
     "text": "Put your own resolvers - or the ones you recommend to clients - on the DNS Checker's Always tested list, and every "
             "check on every router includes them, marked in the results. Add a one-off address for a single run in Also test."},
]
SLIDES_4_32 = [
    {"id": "dns-popular", "title": "Popular public DNS servers at hand", "img": "dns-popular", "view": "diag", "who": "tech",
     "text": "The DNS Checker now lists well-known public resolvers next to its form - Cloudflare, Google, Quad9, OpenDNS, AdGuard, "
             "Control D, CleanBrowsing, DNS4EU and more - with both addresses and what each one filters: malware, ads, adult "
             "sites, or nothing. Handy when you set a router's DNS or fill the Always tested list."},
    {"id": "isp-elsewhere", "title": "Is it the ISP? Check elsewhere", "img": "isp-elsewhere", "view": "isps", "who": "tech",
     "text": "Open an ISP on Network > ISPs for links to IODA (Georgia Tech's outage measurements for that network) and "
             "GeoBlackout (outage reports from the public, in the 34 countries it covers). Alerts about a likely ISP outage "
             "now end with the IODA link."},
]
SLIDES_4_33 = [
    {"id": "dns-copy", "title": "Copy a DNS server in one click", "img": "dns-copy", "view": "diag", "who": "tech",
     "text": "Every address in the DNS Checker's popular public DNS servers list now has a Copy button - paste it straight into "
             "Winbox, a router's DNS settings or the Always tested list. If your browser won't allow copying, the address is "
             "selected so Ctrl+C does it."},
]
SLIDES_4_34 = [
    {"id": "walls-picture", "title": "Draw a floor plan from a picture", "img": "walls-picture", "view": None, "who": "tech",
     "text": "In IPAM > Locations > 3D, open a building, then Floor plan > Walls > Pick a picture. TikManager finds the walls, "
             "doors and windows and shows them as a draft over your picture. Type the building's width to set the scale, then Use "
             "these walls. The picture stays in your browser. Busy drawings need some tidying up, and angled walls are drawn by hand."},
    {"id": "walls-edit", "title": "Walls, doors and windows by hand", "img": "walls-edit", "view": None, "who": "tech",
     "text": "The same Walls tool draws, stretches, changes and removes walls, doors and windows, with Undo. Shift+click or "
             "Shift+drag picks several at once, so you can give a block of offices 9' walls inside a taller shop. With Draw room, "
             "click inside a closed rectangular space to make it a room."},
    {"id": "walls-3d", "title": "See a building at full wall height", "img": "walls-3d", "view": None, "who": "tech",
     "text": "A building's 3D view has a Low walls / Full height switch. Low walls lets you see into the rooms; Full height draws the "
             "walls as high as they really are, with the openings for doors and windows. Set the building's height with Floor to "
             "floor in Edit building. Drawn walls print on site sheets too."},
]
SLIDES_4_35 = [
    {"id": "backup-restore", "title": "Restore a backup to its router", "img": "backup-restore", "view": None, "who": "tech",
     "text": "On a router's Backups tab, Restore… next to a saved version shows which sections differ from the router now - firewall, "
             "NAT, address lists, DHCP reservations and networks, DNS static entries. Pick the ones to put back. No reboot, and the router "
             "puts them back by itself after 5 minutes unless you press Keep the restore. TikManager's own entries are never touched."},
]
SLIDES_4_36 = [
    {"id": "passkeys", "title": "Sign in with a passkey", "img": "passkeys", "view": None, "who": "all",
     "text": "People who sign in with a password can add passkeys - Windows Hello, Touch ID, a phone or a security key - from the "
             "account menu (top right) > Passkeys. Then Sign in with a passkey replaces the password and the authenticator code. A "
             "passkey only works on this TikManager's own address, so it can't be phished. Resetting someone's MFA removes their passkeys."},
]
SLIDES_4_37 = [
    {"id": "ipam-fields", "title": "IPAM: your own fields, each IP's history, alerts", "img": "ipam-fields", "view": None, "who": "tech",
     "text": "IPAM is now at the top of the sidebar, and a checkbox on its dashboard opens it when you sign in. Its Settings button adds "
             "your own fields to subnets and addresses (a circuit ID, an asset tag, a warranty date) and syncs every router on a "
             "schedule. Each address keeps a history of who changed what. Give a subnet its own alert threshold, or set it to Watch "
             "to be alerted when a new device or a different MAC turns up there."},
]
SLIDES_4_38 = [
    {"id": "prometheus", "title": "Prometheus and Zabbix", "img": "prometheus", "view": "admin", "who": "techadmin",
     "text": "Graph and alert on your routers in the monitoring you already run. Admin > API access has a Prometheus endpoint "
             "(status, CPU, memory, uptime, sensors, interface traffic, WiFi clients, open alerts and IPAM subnet usage) and a Zabbix "
             "template that finds every router, interface and subnet by itself. Make an API key with the metrics scope for it."},
]
SLIDES_4_39 = [
    {"id": "locations-globe", "title": "A globe of your locations", "img": "locations-globe", "view": None, "who": "tech",
     "text": "My dashboard has a Locations globe with a pin for every IPAM location (red when a router there is offline). Pick a "
             "pin to fly down to it and see what's there, then Go inside to walk through its buildings in 3D. Give a location its "
             "place with Find the address on the map when you edit it in IPAM > Locations. Arranged your dashboard before? "
             "Add it with Edit layout > + Add widget > Locations globe."},
]
SLIDES_4_40 = [
    {"id": "ipam-scan", "title": "Scan subnets, and see each device's switch port", "img": "ipam-scan", "view": None, "who": "tech",
     "text": "Open a subnet in IPAM and press Scan: its router sweeps the subnet and finds devices that never show in its ARP or "
             "DHCP tables, with their names from the client's own DNS. Tick Scan when you edit a subnet to do it with every "
             "scheduled sync. Each address also shows the switch port its device is plugged into, read from the routers' "
             "bridge tables, and its history notes when it moves to another port."},
]
SLIDES_4_41 = [
    {"id": "locations-street", "title": "Your locations, down to the street", "img": "locations-street", "view": None, "who": "tech",
     "text": "The IPAM dashboard opens with a map of your locations, and it zooms from the whole globe down to the street - with "
             "street names and building outlines - so you can see exactly where a site is before you go inside its buildings in 3D. "
             "Pick a pin and press Street view. The same map is on the My dashboard globe. The street maps come from OpenStreetMap "
             "through your TikManager server; turn them off in IPAM > Settings."},
]
SLIDES_4_42 = [
    {"id": "connections", "title": "Every connection, checked", "img": "connections", "view": None, "who": "tech",
     "text": "Admin > Connections lists every system TikManager talks to - ConnectWise, IT Glue, Microsoft, UniFi, webhooks, backup "
             "storage, routers, log destinations - and every way into it, and flags anything that would let a key or password be read "
             "or stolen on the way: plain HTTP or FTP, a certificate that isn't checked, a key in an address, keys that never expire, "
             "and API keys usable from anywhere."},
    {"id": "log-forwarding", "title": "Send router logs to the client's SIEM", "img": "log-forwarding", "view": "logfwd", "who": "tech",
     "text": "Router Wizard > Log forwarding sends router logs to a client's security service - Arctic Wolf, Huntress, CrowdStrike, "
             "Fluency, Omniviz or any syslog collector. Pick the routers (or all of the client's, so new ones are added by themselves), "
             "what to send, and a log identifier like TM-{client}-{router} so every line says where it came from. Send a test message "
             "to check it arrives; turning it off removes exactly what was added."},
    {"id": "keys-expiry", "title": "Know when your keys run out", "img": "keys-expiry", "view": None, "who": "tech",
     "text": "Admin > Keys & expiry lists every key and secret TikManager uses to reach other services - ConnectWise, IT Glue, "
             "Microsoft, GitHub, UniFi and more - with when it was made and when it expires. Dates are read from the service where "
             "it can say (GitHub, Cloudflare, Azure, Microsoft app secrets); for the rest, enter them when you make the key. You get "
             "an alert 30 days before one runs out. TikManager's own API keys now expire too, can be limited to the addresses that "
             "use them, and alert you when one is used from somewhere new - and you're alerted if TikManager's own router login is "
             "ever used from anywhere but TikManager."},
]
SLIDES_4_43 = [
    {"id": "engenius", "title": "EnGenius networks next to your MikroTiks", "img": None, "view": "unifi", "who": "tech",
     "text": "Connect an EnGenius Cloud account under Admin > Integrations and its networks, access points, switches, gateways, PDUs "
             "and cameras show up with your UniFi and UISP sites: matched to clients, with offline alerts, firmware updates and "
             "devices whose EnGenius license has expired or is about to. TikManager only reads - it changes nothing in EnGenius."},
]
SLIDES = SLIDES_4_43   # the current release line's slides (what's new since the last full release, 4.42.0)
IDS = {s["id"] for s in SLIDES}

# Every release's tour stays here, so Admin > Settings > Version & updates can show past ones. When a new release line
# starts, add its tour as a new entry (keep its screenshots under their own names) and point RELEASE / SINCE / SLIDES at it.
TOURS = {"4.43.0": {"since": "4.42.0", "slides": SLIDES_4_43}, "4.42.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37 + SLIDES_4_38 + SLIDES_4_39 + SLIDES_4_40 + SLIDES_4_41 + SLIDES_4_42}, "4.41.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37 + SLIDES_4_38 + SLIDES_4_39 + SLIDES_4_40 + SLIDES_4_41}, "4.40.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37 + SLIDES_4_38 + SLIDES_4_39 + SLIDES_4_40}, "4.39.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37 + SLIDES_4_38 + SLIDES_4_39}, "4.38.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37 + SLIDES_4_38}, "4.37.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36 + SLIDES_4_37}, "4.36.0": {"since": "4.34.0", "slides": SLIDES_4_35 + SLIDES_4_36}, "4.35.0": {"since": "4.34.0", "slides": SLIDES_4_35}, "4.34.0": {"since": "4.33.0", "slides": SLIDES_4_34}, "4.33.0": {"since": "4.32.0", "slides": SLIDES_4_33}, "4.32.0": {"since": "4.31.0", "slides": SLIDES_4_32}, "4.31.0": {"since": "4.30.0", "slides": SLIDES_4_31}, "4.30.0": {"since": "4.29.0", "slides": SLIDES_4_30}, "4.29.0": {"since": "4.28.0", "slides": SLIDES_4_29}, "4.28.0": {"since": "4.27.0", "slides": SLIDES_4_28}, "4.27.0": {"since": "4.26.0", "slides": SLIDES_4_27}, "4.26.0": {"since": "4.25.0", "slides": SLIDES_4_26}, "4.25.0": {"since": "4.24.0", "slides": SLIDES_4_25}, "4.12.0": {"since": "4.10.0", "slides": SLIDES_4_12}, "4.5.0": {"since": "4.4.0", "slides": SLIDES_4_5}, "4.4.0": {"since": "4.3.0", "slides": SLIDES_4_4}, "4.3.0": {"since": "4.2.0", "slides": SLIDES_4_3}, "4.2.0": {"since": "4.1.0", "slides": SLIDES_4_2}, "4.1.0": {"since": "4.0.0", "slides": SLIDES_4_1}, "4.0.0": {"since": "3.6.0", "slides": SLIDES_3_7}, "3.7.0": {"since": "3.6.0", "slides": SLIDES_3_7}, "3.6.0": {"since": "3.5.0", "slides": SLIDES_3_6}, "3.5.0": {"since": "3.4.0", "slides": SLIDES_3_5}, "3.4.0": {"since": "3.2.0", "slides": SLIDES_3_3 + SLIDES_3_4}, "3.3.0": {"since": "3.2.0", "slides": SLIDES_3_3}, "3.2.0": {"since": "3.1.0", "slides": SLIDES_3_2}, "3.1.0": {"since": "3.0.0", "slides": SLIDES_3_1},
         "2.0.0": {"since": "1.46.1", "slides": SLIDES_2_0}, "1.46.0": {"since": "1.45.1", "slides": SLIDES_1_46}}
CHANGELOG = Path(__file__).resolve().parent / "CHANGELOG.md"
STABLE = re.compile(r"^## (\d+)\.(\d+)\.(\d+)(?: - (\S+))?\s*$")


def _blocks(lines):
    """A changelog section -> [{kind: p|li, text}] (bullets joined with their continuation lines; markdown left as text)."""
    out = []
    for line in lines:
        s = line.rstrip()
        if not s.strip():
            if out and out[-1]["kind"] == "p" and out[-1]["text"]:
                out.append({"kind": "p", "text": ""})   # paragraph break
            continue
        if s.startswith("- "):
            out.append({"kind": "li", "text": s[2:].strip()})
        elif s.startswith("  ") and out and out[-1]["kind"] == "li":
            out[-1]["text"] += " " + s.strip()
        elif out and out[-1]["kind"] == "p" and out[-1]["text"]:
            out[-1]["text"] += " " + s.strip()
        else:
            if out and out[-1]["kind"] == "p" and not out[-1]["text"]:
                out.pop()
            out.append({"kind": "p", "text": s.strip()})
    return [b for b in out if b["text"]]


def _vt(v):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?", v)
    return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1, int(m[4] or 0)) if m else (0,)


def history(lines=6):
    """The newest full-release lines up to the installed version (this one and the 5 before it), newest first:
    [{line: "1.46", tour: "1.46.0" or None, releases: [{version, date, blocks}]}] - from the CHANGELOG.md this
    installation shipped with, so it works offline. Betas are left out (their changes are summed up in the release)."""
    try:
        text = CHANGELOG.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    sections, cur = [], None
    for line in text:
        if line.startswith("## "):
            m = STABLE.match(line)
            cur = {"version": ".".join(m.group(1, 2, 3)), "date": m.group(4) or "", "lines": []} if m else None
            if cur:
                sections.append(cur)
        elif cur is not None:
            cur["lines"].append(line)
    mine = _vt(__version__)
    out = []
    for sec in sections:
        if _vt(sec["version"]) > mine:
            continue
        line_id = ".".join(sec["version"].split(".")[:2])
        if not out or out[-1]["line"] != line_id:
            if len(out) == lines:
                break
            tour = next((r for r in TOURS if r.startswith(line_id + ".")), None)
            out.append({"line": line_id, "tour": tour, "releases": []})
        out[-1]["releases"].append({"version": sec["version"], "date": sec["date"], "blocks": _blocks(sec["lines"])})
    return out


def tour(release, kind):
    """A past release's tour, to look at again (nothing is marked seen)."""
    t = TOURS.get(release)
    if not t:
        return None
    return {"release": release, "since": t["since"], "version": __version__, "history": True,
            "slides": [s for s in t["slides"] if s["who"] == "all" or kind == "tech"], "unseen": []}


def key():
    """What a person's "seen" record belongs to: the release, and whether it's still in beta (a full release resets).
    Patch releases after it (2.0.1, 2.0.2-beta.1...) share the full release's record - no tour again for a fix."""
    base = __version__.split("-")[0]
    if base != RELEASE:
        return RELEASE
    return __version__ if "-" not in __version__ else base + "-beta"


def active():
    """The slides cover the release and its patch releases (2.0.x): upgrading from 1.46 straight to 2.0.1 still shows them."""
    minor = lambda v: v.split("-")[0].rsplit(".", 1)[0]
    return minor(__version__) == minor(RELEASE)


def for_person(kind, saved):
    """The tour for this person: {release, since, slides, unseen}. saved: their prefs["whatsnew"] ({key, seen})."""
    slides = [s for s in SLIDES if s["who"] == "all" or kind == "tech"] if active() else []
    seen = set((saved or {}).get("seen") or []) if (saved or {}).get("key") == key() else set()
    return {"release": RELEASE, "since": SINCE, "version": __version__, "slides": slides,
            "unseen": [s["id"] for s in slides if s["id"] not in seen]}


def mark_seen(saved, ids):
    seen = set((saved or {}).get("seen") or []) if (saved or {}).get("key") == key() else set()
    return {"key": key(), "seen": sorted((seen | set(ids)) & IDS)}
