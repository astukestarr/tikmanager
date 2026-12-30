"use strict";
// Help Center: the Manual (written below, static) and the Knowledge Base (kb.py, administrators edit it).
// CSP forbids inline scripts/handlers, so everything binds via addEventListener + data-* delegation.

let me = null, kb = { articles: [], can_edit: false };
let mdocs = { loaded: false, items: [], spaces: [], can_refresh: false, fetched_at: null, running: false };
let mdPage = null;                  // open MikroTik doc page id, or null for the list
let tab = "manual";                 // "manual" | "kb" | "mikrotik"
let kbCat = "";                     // Knowledge Base category filter ("" = all)
let query = "";                     // search text (all tabs)

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", "X-CSRF-Token": me?.csrf || "", ...(opts.headers || {}) } });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = "/login"; throw new Error("Signed out"); }
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}
const post = (path, data = {}) => api(path, { method: "POST", body: JSON.stringify(data) });

// --- light markup: **bold**, `code`, [text](href) ------------------------------------------------------------
function mdInline(s) {
  return esc(s)
    .replace(/\[([^\]]+)\]\((\/(?!\/)[^)\s]+|https?:\/\/[^)\s]+)\)/g, '<a href="$2">$1</a>')
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`(.+?)`/g, "<code>$1</code>");
}
// server-side _blocks output (KB bodies): [{kind:'p'|'li', text}]
function blocksHtml(blocks) {
  let out = "", ul = false;
  for (const b of blocks || []) {
    if (b.kind === "li") { if (!ul) { out += "<ul>"; ul = true; } out += `<li>${mdInline(b.text)}</li>`; }
    else { if (ul) { out += "</ul>"; ul = false; } out += `<p>${mdInline(b.text)}</p>`; }
  }
  return out + (ul ? "</ul>" : "");
}
// Manual body: array of strings (paragraph) | {h} (subhead) | {ul:[...]} | {svg} (an inline diagram, authored here)
function bodyHtml(body) {
  return body.map((b) => {
    if (typeof b === "string") return `<p>${mdInline(b)}</p>`;
    if (b.h) return `<h3>${esc(b.h)}</h3>`;
    if (b.ul) return `<ul>${b.ul.map((li) => `<li>${mdInline(li)}</li>`).join("")}</ul>`;
    if (b.svg) return `<figure class="gwd-fig">${b.svg}${b.cap ? `<figcaption>${mdInline(b.cap)}</figcaption>` : ""}</figure>`;
    return "";
  }).join("");
}

// A generic gateway topology diagram for the manual (placeholder addresses). Inline SVG, themed via tokens in
// styles.css (.gwd ...), CSP-safe. The per-gateway Setup guide (app.js) draws the same shape with real addresses.
const GW_MANUAL_SVG = (() => {
  const o = "10.10.10.0/24", hub = "10.10.10.1", lan = "192.168.1.15", fw = "192.168.1.1", ep = "gateway.example.com:51821", base = "10.10.10";
  const box = (x, y, w, h, cls, lines) => `<rect class="box ${cls || ""}" x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/>` +
    lines.map((ln, i) => `<text class="${ln.c || "ttl"}" x="${x + w / 2}" y="${y + 21 + i * 16}" text-anchor="middle">${esc(ln.t)}</text>`).join("");
  return `<svg class="gwd" viewBox="0 0 520 476" role="img" aria-label="Gateway topology">
    <defs>
      <marker id="gwar" markerWidth="9" markerHeight="9" refX="6" refY="3" orient="auto"><path class="arw" d="M0 0l6 3-6 3z"/></marker>
      <marker id="gwarn" markerWidth="9" markerHeight="9" refX="6" refY="3" orient="auto"><path class="ar" d="M0 0l6 3-6 3z"/></marker>
    </defs>
    ${box(24, 16, 214, 56, "", [{ t: "Remote router" }, { t: base + ".20  ·  over WireGuard", c: "mono" }])}
    ${box(282, 16, 214, 56, "", [{ t: "Windows / laptop client" }, { t: base + ".30  ·  WireGuard app", c: "mono" }])}
    <text class="sub" x="260" y="92" text-anchor="middle">WireGuard overlay ${esc(o)}</text>
    <path class="ln wg" d="M131 72 V112 H260 V146" marker-end="url(#gwar)"/>
    <path class="ln wg" d="M389 72 V112 H260"/>
    ${box(150, 146, 220, 80, "soft", [{ t: "Linux gateway" }, { t: "overlay hub " + hub, c: "mono" }, { t: "LAN " + lan, c: "mono" }])}
    <text class="capw" x="260" y="250" text-anchor="middle">dials in to ${esc(ep)}</text>
    <path class="ln" d="M260 226 V300" marker-end="url(#gwarn)"/>
    <text class="cap" x="272" y="284">↕ dedicated VLAN (recommended)</text>
    ${box(96, 300, 328, 64, "acc", [{ t: "Client firewall / router — " + fw }, { t: "static route  " + o + "  →  " + lan, c: "mono" }])}
    <path class="ln" d="M260 364 V412" marker-end="url(#gwarn)"/>
    ${box(170, 412, 180, 48, "", [{ t: "Client LAN" }, { t: "sees the remote-user traffic", c: "sub" }])}
  </svg>`;
})();

// =====================================================================================================
//  THE MANUAL  — grouped to match the left sidebar in the app. Generic by design (no client names).
// =====================================================================================================
const MANUAL = [
  { group: "Getting started", items: [
    { id: "welcome", title: "Welcome to TikManager", body: [
      "TikManager is a management platform for a fleet of networks. It adopts your MikroTik routers, switches and access points, pulls in UniFi / UISP gear, and discovers everything else on each site's LAN — then gives you one place to monitor, back up, upgrade, secure and document all of it, per client.",
      { h: "How it's organised" },
      "The left sidebar groups every page by what it's for: **Devices** (your gear), **Network** (how sites connect, plus IPAM), **Monitoring** (health, checks, alerts, logs), **Security**, **Maintenance** (backups, upgrades, tasks) and **Clients & users**. **Admin** holds settings, integrations and the audit log.",
      "The top bar carries the global **Customer** selector, the **?** Help menu, the **bell** (Message Center) and appearance (light / dark and colour).",
      "Not every page is shown to everyone — your role decides what you can see and change, and client users see a trimmed, read-only view of only their own gear.",
    ] },
    { id: "basics", title: "Signing in & the basics", body: [
      "Sign in with your Microsoft account (if your company turned that on) or your TikManager password. A new technician account waits for an administrator to give it a role before it can do anything. Your **account bubble** (top-right) shows your **Microsoft profile photo** if you have one, otherwise your initials; click it for your name, email and role, and to **sign out**.",
      { h: "The Customer selector" },
      "The **Customer** pull-down in the top bar floats across the whole app. Leave it on **All customers** to see the fleet, or pick one client and every page — dashboards, devices, IPAM, reports — narrows to just that customer until you change it back. Your choice follows you from page to page, including into IPAM.",
      { h: "Appearance, mods & installing the app" },
      "The **appearance** button (top bar) switches light / dark mode and the accent colour, and chooses a **Mod**. A mod restyles the whole app — colours, shapes and typography. **TikManager Classic** is the standard look; the built-in full-layout mods — **LCARS**, **NERV** and **Paper Ledger** — change the whole feel, frame and typography, not just the colours. The appearance menu marks each mod **Full layout** (it rebuilds the frame) or **Colour only** (it just changes the palette). Your choice is saved to your account, so it follows you to every device. Administrators can **import more mods** from the community **mod library** (appearance menu → *Browse the mod library*): mods come from a GitHub repository (each a folder with a `mod.json`, a `style.css`, image assets, and an optional `layout.html`), or you can paste one from a file. A mod can also **rearrange the whole interface**: its `layout.html` is an HTML frame with `data-slot=\"nav\"`, `data-slot=\"topbar\"` and `data-slot=\"main\"` placeholders, and TikManager moves its live navigation, header and main area into them — so a mod like **LCARS** can wrap the app in a real console frame, not just recolour it. Mods are **declarative only** — tokens, CSS, images and that slotted HTML (sanitized, no scripts), never code — so importing one is safe. The repository is set with `TM_MODS_REPO` (default `astukestarr/tikmanager-mods`).",
      "TikManager also **installs as an app** (a PWA — Progressive Web App). On your phone, open it in the browser and use **Add to Home Screen** (iPhone) or **Install app** (Android). On a desktop (Chrome / Edge), use **Install TikManager as an app** in the appearance menu, or the install icon in the address bar. When it can be installed and isn't yet, a small dot appears on the appearance button as a reminder — **Ignore** in the appearance menu hides it for good. The installed app is a **dashboards-only** view — a clean, windowed app that opens straight to your dashboard, with the board tabs (My dashboard / Overview / Network / Security / Maintenance) for switching between them, and no management sidebar. (The normal browser keeps the full app.) A full-layout mod shows its colours and panels in the installed app, but not its frame — the installed app has no sidebar for a frame to wrap. On Windows, the companion tool **PWA View** (linked in the appearance menu) can merge your installed apps, TikManager included, into a single tabbed window.",
    ] },
  ] },

  { group: "Devices", items: [
    { id: "dashboard", title: "Dashboard", body: [
      "The Dashboard is the fleet at a glance. The tabs sit under the title: **My dashboard** (your own), then the ready-made **Overview**, **Network**, **Security** and **Maintenance** boards. Each tile is a count that matters — routers offline, alerts open, backups overdue, updates waiting — and clicking a tile jumps to the list or page behind it. The Overview board also shows a **fleet-health bar** (the online / offline split at a glance), an **Internet links down** alert card when any site has lost its uplink, and a **hardware lifecycle** summary.",
      "With a customer selected, the Dashboard shows only that client's numbers.",
      { h: "My dashboard — arrange your own" },
      "**My dashboard** is the first tab and it's yours to lay out, on a free 12-column grid. Click **Edit layout** and you can **drag a widget anywhere** on the grid, change its **width** (quarter, third, half or full) and its **height**, and **remove** the ones you don't want; **+ Add widget** opens a catalog of everything the ready-made boards show — fleet counts, the fleet-health bar, links-down, lifecycle, offline routers, recent events, plus the network, security and maintenance cards. Widgets never overlap — drop one where another sits and the others shuffle down, and you can leave gaps wherever you like. Click **Done** to save.",
      "Your layout is saved to **your account**, so it follows you to any device you sign in on, and it's yours alone — it doesn't change what anyone else sees. Technician-only widgets only appear for technicians.",
      { h: "Templates" },
      "The **Templates** button lets you **save your current layout as a template** and **load a template** into My dashboard (it opens in edit mode so you can review and Save, or Cancel to keep what you had). You can keep as many of your own as you like. An **administrator** can **publish** up to ten templates so they're available to everyone — handy for a standard \"NOC view\" or a client-friendly layout. Templates work for staff and client-portal users alike.",
      { h: "Admin: the standard boards" },
      "From the same **Templates** dialog an administrator can configure the standard boards for everyone: **turn a board on or off** (hides its tab), **rename** a tab, and set a **published template as a board's default** for **Overview**, **Network**, **Security** or **Maintenance** — the template's widgets then replace that board's built-in content (the built-in board is the fallback when no template is set). My dashboard always stays each person's own.",
    ] },
    { id: "wizards", title: "Router Wizard", body: [
      "Wizards build a piece of configuration for you and push it, instead of hand-typing it on each router.",
      { ul: [
        "**WireGuard Builder** — a point-to-point WireGuard tunnel between two routers (hub and client end, which can even be a different customer). TikManager generates the keys, addresses and peers, tags the tunnel so it can be tracked and removed cleanly, and names each peer after the router at the far end.",
        "**IPsec Tunnel** — the MikroTik end of an IPsec tunnel to an any-brand remote end (one-sided), for connecting to a firewall that isn't a MikroTik.",
        "**BGP** *(experimental)* — connect a router to a BGP neighbor: an internet provider, someone else's router, or another of your routers (both ends are then set up together). Only the networks you list are announced and only the routes you choose are accepted. Needs RouterOS 7.20 or newer.",
        "**OSPF** *(experimental)* — let a client's routers learn each other's networks by themselves. Pick the routers, the interfaces that join them and the networks to share.",
        "**Route Filter** *(experimental)* — choose which routes a BGP connection or OSPF instance takes in or sends out, and change their preference on the way. **Try a route** shows what your rules would do with it before anything touches the router.",
      ] },
      "The three routing wizards show every command first (**Check and preview**), back the routers up, and set a timer on the router itself: if the change cuts it off from TikManager, the router undoes it within 5 minutes. **Disable** or **Delete** takes everything off again.",
      "Anything a wizard builds is tracked, so you can see it and remove it later without hunting through the config.",
    ] },
    { id: "diagnostics", title: "Diagnostics", body: [
      "Diagnostics runs on-demand tests against one router and saves the report.",
      { ul: [
        "**Traffic Watch** — a live look at who is using the connection right now (a torch-style capture), with a short who's-using-it report.",
        "**Speed Test** — a download / latency check from the router.",
        "**Traceroute** *(experimental)* — pick a router and an address, and see every stop on the way on a globe, with its time. It points out where the delay or packet loss really starts: one slow or silent router in the middle is usually harmless, and distance alone takes time. Drag to turn, scroll or pinch to zoom, click a hop to go there, or **Fly along the path**. **More options** traces over a particular internet connection (a source address or routing table) or with UDP probes; a later traceroute to the same address is compared with the last one, and **Save picture** downloads the globe.",
        "**DNS Checker** *(experimental)* — times the router's own DNS servers against well-known public ones for its country, from the router, ranks them and maps where the answers come from. It tells you when the router's servers are slow, miss lookups or are the only one, with the command to switch. Add up to 5 servers of your own to test (a client's domain controller, say). Servers you always want compared (your own resolvers, say) go on the page's **Always tested** list, which an administrator keeps.",
        "**BGP Config Checker** *(experimental)* — reads a router's BGP settings, filters and sessions and lists what's wrong or risky, with how to fix it. It also follows every network you announce through the output filter, and names the rule that stops it. It changes nothing.",
      ] },
      "Places in a traceroute are worked out from the city names carriers put in their routers' names, the answer times and country data, so they can be off. Saving the router's location makes the first part exact.",
      "Diagnostics is technician-only. Each run is kept so you can compare before and after a change.",
    ] },
    { id: "devices", title: "Devices (routers, switches, APs)", body: [
      "The **Devices** group lists everything TikManager manages, filtered by kind — All devices, Access points, Routers, Switches. Each row shows the model, site, firmware, uptime and health at a glance.",
      { h: "Adopting a router" },
      "To bring a new MikroTik under management, run the adoption one-liner on it (TikManager shows the exact command). Once adopted, TikManager polls it, charts its traffic and health, backs it up and can upgrade it.",
      { h: "The router page" },
      "Click any device to open its page: an overview, interfaces and traffic charts, an **Uptime** history bar (how much of the last day / week / month it was online), its backups, and a **Console** tab that runs a single RouterOS command through the API (audited — it is a command runner, not a full SSH session; Winbox stays the place for interactive work).",
      "On the **Ports** tab, a port that's powering a device over **PoE** shows a **⟳ cycle** button: it briefly cuts power to that port to reboot the attached device — a camera, access point or phone — without a trip to the site. It's audited, and available to technicians who can change configuration (and client users with the Troubleshoot role).",
      "When a router runs **OSPF**, TikManager remembers every neighbor that was connected and checks them each minute. The **Routing** tab lists any that are down, stuck connecting or dropping, and the **OSPF neighbor down** alert covers them. **BGP** peers are watched the same way. Removed a router for good? Press **Stop watching** next to it on the Routing tab and the alert closes.",
      "When a router runs **VRRP** (two routers sharing a gateway IP for failover), the **Network** tab shows a **High availability (VRRP)** card with each instance's interface, priority and role (master / backup) — and flags one that's **invalid** or **down**, which means the failover isn't protecting that gateway. The **vrrp** alert (Monitoring > Alerts) covers it.",
      "The **Overview** tab's **Cloud & DNS** card shows the router's MikroTik Cloud settings — its **dynamic-DNS** name and public address, and any **Back To Home** users — alongside its DNS servers and cache, so you can see a site's remote-access name and DNS at a glance. The overview **sidebar** also lists the **Cloud URL** (that same `<serial>.sn.mynetname.net` name) beside the router's WAN and tunnel addresses for quick reference. If a router has **Cloud DDNS off** (no name yet), both the sidebar row and the card show a **Turn on** button — a technician can enable it from here, and TikManager waits for the router to receive its permanent name (the change is audited).",
      "When a router shapes traffic with **simple queues**, the **Network** tab shows a **Bandwidth (queues)** card listing each queue's target, its upload / download limits and the current rate — handy for seeing a guest-network cap or a per-client limit at a glance.",
      "A router running a **Hotspot** shows a **Guest access** card on the **Network** tab: how many guests are connected right now (with each one's address, MAC and uptime) and, if the router runs **User Manager**, how many accounts it holds.",
      "The **SNMP** tab (technicians, router online) reads the router's **SNMP** service live and lets you change it through the audited write path. Turn the service **on or off**, set its **contact** and **location**, and manage the **communities** — the shared strings a monitoring tool (PRTG, LibreNMS, Zabbix…) sends to authenticate (SNMP v1/v2c). For each community you can edit the **community string**, limit it to your monitoring server's subnet under **Addresses** (blank = any), toggle **Write access** (leave off unless the tool must change the router) and **Disable** it, as well as **add** and **remove** communities. The built-in **default** community can't be removed. Every change is logged in the audit trail.",
    ] },
    { id: "gateways", title: "Gateways", body: [
      "A **Gateway** is a small Linux box you put at a client's site so TikManager can build the **good** WireGuard tunnels from there — to remote routers, and to Windows / laptop clients — **instead of attaching IPsec to the client's existing firewall**. It's useful when you don't control (or don't want to touch) the main-office firewall: the gateway terminates the tunnels, and the firewall simply routes one subnet to it. It runs on any of the popular Linux distributions — Ubuntu/Debian, Fedora/RHEL/Rocky/Alma, openSUSE or Arch (anything with systemd); the installer sorts out the packages for you. (A box that's **already on-site** — even one already running its own WireGuard tunnel for another project — can be used too: the installer adds TikManager's own interfaces and leaves anything else on the box alone.)",
      { h: "The TikManager Master" },
      "The top of **Devices > Gateways** always shows the **TikManager Master** — the server TikManager itself runs on. It's the hub of the **management** WireGuard network that every adopted router and onsite gateway connects back to. Open it to see that server's own health (distribution, kernel, **CPU load**, memory, disk, uptime, WireGuard), a **live bandwidth chart** of the whole management network (the same download/upload chart the router pages use), and a **Connections** table of every router and gateway on the network, each with its address, last handshake and **live bandwidth** (↓ in / ↑ out) to and from this server — so you can see at a glance which sites are busy. It's always present; unlike an onsite gateway it isn't approved or removed.",
      { h: "How it fits together" },
      "There are two WireGuard overlays. The gateway dials **out** to TikManager and becomes a managed peer on the **management** overlay (a `/32`, like an adopted router) — that's how TikManager reaches and configures it. The gateway is also the **hub** of its **own overlay subnet** (for example `10.10.10.0/24`), which the remote routers and Windows clients join. The client's firewall just needs a **static route** for that overlay subnet pointing at the gateway's LAN address. For security, it's recommended to put a **VLAN between the gateway and the firewall**, so remote-user traffic comes in through the gateway, crosses the VLAN to the firewall, and then out to the LAN — which means the firewall still sees (and can filter) all of it.",
      { svg: GW_MANUAL_SVG, cap: "The remote router and Windows clients join the gateway's WireGuard overlay (`10.10.10.0/24` here). The client's firewall routes that subnet to the gateway's LAN address, ideally over a dedicated VLAN. Each gateway's own **Setup guide** tab shows this with its real addresses." },
      { h: "The one thing on the client's firewall: a static route" },
      "The firewall doesn't run WireGuard — it only needs a **static route** telling it the overlay subnet is reached via the gateway's LAN address. On a MikroTik: `/ip route add dst-address=10.10.10.0/24 gateway=192.168.1.15`. On a Linux firewall: `ip route add 10.10.10.0/24 via 192.168.1.15`. On any other firewall it's the same idea — destination `10.10.10.0/24`, next hop `192.168.1.15`. Forward the gateway's WireGuard UDP port to it if it's behind NAT.",
      { h: "Setting one up" },
      "Open **Devices > Gateways** and click **Build a gateway**, pick the client, and TikManager shows a one-line installer to run on the Linux box (`curl … | sudo bash -s -- --server … --key …`). The installer **detects the distro's package manager** (apt, dnf, yum, zypper or pacman) and installs WireGuard, nftables and a small agent, **generates the gateway's keys on the box itself** (the private keys never leave it — TikManager only ever stores the public keys), and registers. The gateway then shows as **Waiting for approval**; click **Approve** and TikManager gives it a management address and carves it an overlay subnet. (The box needs systemd — which the popular server distributions all use.)",
      { h: "The gateway's page" },
      "Each gateway has its own page: **Overview** (its system health and the management-tunnel status), **Tunnels** (the WireGuard tunnels to remote routers), **Clients** (Windows / laptop VPN peers), a **Setup guide** (the firewall-route and VLAN examples for that specific gateway), and **Settings**.",
      { h: "Tunnels to remote routers" },
      "On the gateway's **Tunnels** tab — or from **Router Wizard > Gateway → router** — **Build a tunnel** connects an adopted RouterOS-7 router through this gateway. Pick the router and, optionally, the LAN subnets behind it; TikManager gives the router a `/32` on the gateway's overlay, then configures the **router end live over its API** — it creates a WireGuard interface, peers it to the gateway (dialing the gateway's public endpoint), and adds the routes and firewall rules — while the **gateway end** is handed to the gateway's agent on its next check-in. Everything it writes on the router carries a `TikManager GW #<id>` label, so **Remove** (clear it from the router) and **Delete** take out exactly what the tunnel added and nothing made by hand. The router is backed up first.",
      { h: "Windows / laptop clients" },
      "The **Clients** tab hands individual people a WireGuard VPN straight into the gateway — a laptop or PC runs the standard WireGuard app. **Add client** generates a key pair **here** (TikManager keeps only the public key), builds the config, and lets you download it **once**; install it in WireGuard with *Add Tunnel → Import from file*. By default the client reaches the gateway's overlay (you can add more subnets, or tick **full tunnel** to send all its traffic through the gateway). The gateway's agent adds the peer on its next check-in, and **Remove** drops it.",
      { h: "The per-gateway Setup guide" },
      "Each gateway's **Setup guide** tab draws the diagram above with *that* gateway's real overlay subnet, endpoint and LAN address, and gives you the exact static-route command (MikroTik and Linux) to copy onto the client's firewall, plus the VLAN recommendation and which UDP port to forward.",
      { h: "Automatic updates" },
      "A gateway's **Settings** tab has an **Automatic updates** section so the onsite box stays patched for compliance: turn it on, choose **security-only** or **all** updates, set a **day and time** window, and optionally **auto-reboot** when an update needs one. The agent applies it with the distro's own mechanism on its next check-in — **unattended-upgrades** on Debian/Ubuntu, **dnf-automatic** on Fedora/RHEL/Rocky/Alma. On other distributions the gateway still runs, but automatic updates are left to you (the Settings section says so). When you set a gateway's **overlay subnet**, TikManager also checks it doesn't collide with the management network, another gateway, the gateway's own LAN, or any subnet it already knows for that client.",
      { h: "The agent keeps itself current" },
      "The small agent on the box **updates itself**: on each check-in it asks TikManager for the current agent version and, if it's behind, downloads the new agent and swaps itself in place — so improvements (new firewall or update options, fixes) reach every deployed gateway within a couple of minutes, with no reinstall. The gateway's **Overview** shows the running agent version, and marks it *updating →* when a newer one is rolling out.",
      { h: "Host firewall" },
      "The **Settings** tab also has a **Firewall** section that puts a managed **nftables** firewall on the box — **default-deny inbound**, installed automatically even on a minimal install. It's lock-out-proof by design: TikManager manages only its own nftables table and **always** keeps loopback, established traffic and both WireGuard interfaces (management + overlay) open, so turning it on can never cut off management or a tech's way in. Choose how **inbound SSH** is allowed — from anywhere, from the LAN and WireGuard only, or over WireGuard only — whether the box **answers ping**, and any **extra inbound TCP/UDP ports** to open. The overlay's own WireGuard port and the overlay-to-LAN routing are permitted for you — so **adding a tunnel or a client later needs no firewall change** (the whole overlay interface is already trusted). The gateway's **Overview** has a **Firewall** panel that confirms the real state on the box — *Active* once nftables is installed and the rules are loaded, or *Installing…* while the agent is still installing nftables. Turn the section off and the agent cleanly removes its firewall table and leaves the rest of the box's nftables alone.",
    ] },
    { id: "unifi", title: "UniFi, UISP, EnGenius", body: [
      "If you connect a UniFi account, a UISP server or an EnGenius Cloud account (Admin > Integrations), its sites, gateways, switches and access points show up here alongside your MikroTiks, and flow into IPAM.",
      "**EnGenius** is read-only: TikManager changes nothing there. Each EnGenius network is a site, and devices whose EnGenius license has expired or is about to are marked, with an alert per site.",
    ] },
  ] },

  { group: "Network", items: [
    { id: "sitemap", title: "Site map", body: [
      "The Site map plots every site on a map so you can see the fleet geographically and spot a whole site that's down. Device locations come from what TikManager can discover plus any you set.",
    ] },
    { id: "isps", title: "ISPs & outages", body: [
      "**Network > ISPs** shows which provider each router's internet links use. When several routers on the same ISP drop at once, TikManager raises a possible-outage warning (and an alert) — so you know whether to call the ISP or drive to the site. ISP and outage data is enriched from public sources and, optionally, Cloudflare Radar.",
    ] },
    { id: "discovered", title: "Discovered", body: [
      "**Discovered** is everything TikManager has seen on your sites' networks that isn't yet a managed device — turned up by router neighbour discovery, UniFi, and the on-site collectors. It's the pool you promote from: adopt a MikroTik, or note a device in IPAM.",
    ] },
    { id: "ipam", title: "IPAM — IP address management", body: [
      "**Subnets (IPAM)** opens the IPAM workspace: a phpIPAM-style home for every subnet, IP, VLAN, VRF, device and location across your clients. Open it from the sidebar or at **/ipam**; it has its own **?** Help button too.",
      { h: "What's in it" },
      { ul: [
        "**Dashboard** — utilisation, a 30-day trend, and what needs attention.",
        "**Subnets** — grouped into sections and by client, each with a visual IP map; free IPs are shown by absence, never materialised.",
        "**VLANs / VRFs**, **Devices** and **Locations** — auto-populated from your routers, switches (incl. L2 bridge VLANs) and UniFi.",
        "**Racks** — a visual rack elevation; drag devices from the inventory into rack units. **Panels & accessories** beside it adds patch panels (16/24/48-port, copper or fiber), solid or vented blanking panels, KVM switches, rack monitors, cable managers, shelves and drawers: drag one onto a free unit, click it to change it, × to take it out. Gear with no rack ears goes **on a shelf**: drag a cable modem, ONT, small switch, phone adapter or power strip from **On a shelf** onto a shelf in the rack, or drag a device there from the Devices box. Several stand side by side until the shelf is full (about 18 inches); drag one to move it along or to another shelf, and click it to set its name and width. They take up units but aren't devices (no address), so they don't show on the Devices tab. **+ New device** in the Devices box creates a device for the rack's client and location, ready to drag in. A 4-post rack has a **Front / Rear** switch: gear on the rear rails can share a unit with shallow gear at the front (a switch behind a patch panel), while full-depth gear (servers, storage, UPS, rack monitor drawers, shelves, drawers) fills the unit on both sides and shows greyed on the other side.",
        "**DNS / PTR**, and add-only **CSV import / export**.",
      ] },
      { h: "Locations: buildings, rooms and racks" },
      "Open a **Location** to drill into its physical hierarchy: a location holds one or more **buildings**, each building one or more **rooms**, and each room one or more **racks**. Breadcrumbs at the top walk you back up. Every new location starts with a **Main Office** building, a **Data Room** inside it, and a **Rack 1** inside that — each created automatically and renamable at any time, and you can add more of any of them. A rack's **room sets its location and client**; move a rack between rooms from its Edit dialog. The **Buildings**, **Rooms** and **Racks** tabs each list every one across all locations (for the customer picked at the top) - open a building or room there to jump to it under Locations, or add one with its picker. The bubble on each of the Locations, Buildings, Rooms, Racks and Devices tabs shows how many there are.",
      { h: "Locations in 3D" },
      "Switch the Locations tab from **List** to **3D** (top right; your choice is remembered) to see the same hierarchy as a 3D model: sites, then buildings, a floor plan of rooms, the racks standing in a room, and finally a single rack with every placed device in its units. **Click** anything to open it, **drag** to turn the view, **scroll** to zoom in where the mouse points, and **right-drag** (or the arrow keys, or ▲ ▼) to move up, down and sideways. On a phone, pinch to zoom and move two fingers to slide. Zoomed in on a rack, picking a device in the list brings it into view; **double-click** a device or panel to change its properties. Use the breadcrumbs or **Esc** to go back up. Devices linked to a managed router show a **green** (online) or **blinking red** (offline) light, and offline counts roll up to rooms and sites. The side panel lists what's at the current level and has the same **+ Add** and **Edit** buttons as the list; on a rack, **Open elevation** takes you to the drag-and-drop page for placing devices, and that page's **3D view** button brings you back to the rack in 3D. Turn a rack around to see the gear on its rear rails (a cabinet's back door is see-through up close). **Links:** pick a device in a rack and click **+ Link** to record a cable to another device (ports, copper / fiber / DAC / wireless). Links are drawn in 3D - down the side of the rack, and between racks up through the roof and across a cable tray - and listed on the device. Links between managed MikroTiks that see each other (MNDP / LLDP neighbours) appear on their own.",
      { h: "Room sizes and rack placement" },
      "Give a room its **width** (left wall to right wall), **length** (back wall to front wall) and ceiling height under **Edit room**, and the 3D view draws it to scale. Under **Edit rack**, set its **type** (4-post floor rack, 2-post relay rack or wall-mount), whether it's an **enclosed cabinet** or **open frame**, its **height off the floor**, and where it stands - its centre's distance from the left and back walls, and which wall its front faces. Type lengths however you like (`16' 5\"`, `16 ft`, `5.2 m`, `120 cm`); the **ft | m** switch in the 3D bar sets how you see them.",
      "The easy way to place racks: open a sized room in 3D and click **Arrange racks**. Drag racks around the floor (they snap every 5 cm / 2 in and stay inside the room), nudge the selected one with the arrow keys (Shift for bigger steps), turn it with **R**, then **Save layout**. Wall-mount racks stay flat against the nearest wall; racks that overlap turn red and must be moved apart before you can save. Racks you haven't placed yet stand in a row along the back wall.",
      "**Floors and floor plans.** In **Edit building**, set how many **floors** it has above ground and how many **basement levels**, and optionally its **width, length and floor-to-floor height**. Each room has a **Floor** (asked when its building has more than one). In 3D a multi-floor building shows its floors stacked - click a floor (or pick it under **Floors** in the side panel) to see it, and **Esc** goes back to all floors.",
      "**Drawing a floor plan.** On a floor, click **Floor plan** for a top-down plan on a grid. **Draw room**: drag out a rectangle and type its name - a new room, on this floor, with no rack. **Move & resize**: drag a room to move it, pull any edge or corner to resize it, **R** turns it, the arrow keys nudge it (Shift for bigger steps); or type its exact width, length and distance from the walls in the side panel. Rooms snap every 15 cm / 6 in; scroll to zoom, drag empty space to pan. Rooms that overlap, or stand outside the building, turn red. The rooms on the floor below show as dashed outlines, so you can line rooms up above them. **Save plan** keeps it all; **Cancel** throws it away.",
      "**Doors and entrances.** Under **Doors** on the floor plan, click a room's wall to add a door there, or the building's outside wall for an entrance. Click a door to change its width and which way it opens (in, out or no swing); drag it along the wall, or round the corner onto another wall; **Delete** removes it. A room with no doors set has one in the middle of its front wall. 3D draws a gap in the wall at each door, and a mat outside each entrance. When two rooms stand side by side, a door in one opens through the other's wall too - drag a room close to another and it snaps against it.",
      "**Equipment that isn't in a rack.** Under **Equipment** on the floor plan (or on the **Site plan**, for things outdoors), pick what it is - access point, camera, ONT, cable modem, alarm or fire panel, mini split, gate, LED sign ... - then click where it goes; hold **Shift** to place several. Wall-mounted things jump onto the nearest wall and face away from it. Set its name, make and model (Ubiquiti models are suggested; type any other), how it's mounted, its height, which way it faces, and - if it's also in IPAM - the device it is, which adds its address and online state. You can also do this **in 3D**: open a room, click **+ Equipment**, pick a kind and click the wall at the height you want, the floor, or anywhere for a ceiling-mounted one; turn the view to reach the other walls, then **Save equipment**. Double-click a piece in the room to change it. Drag to move it, **R** turns it 15°, **Delete** removes it. Equipment in a room moves with the room. 3D shows each piece at its height, with roughly what a camera sees, and lists them all under **Equipment**.",
      "**Site plans and campuses.** A location with several buildings - a college, a school, an industrial estate - can be laid out to scale: open the location in 3D and click **Site plan**. Drag each building to where it stands and turn it by its round handle (it snaps every 5°; hold Shift for any angle), or type the angle. **Draw an area** adds the lot (property line - or type its width and depth), a lawn, car park, plaza, water or trees (click each corner); **Road, path or fence** adds one along the points you click (Enter to finish), and you can set its width. Click anything you drew to rename it, reshape it by its corners or remove it. In 3D the location then shows the whole campus: every building to scale, as tall as its floors, with the grounds around it - click a building to go in. Each building can also have its own **Address** (Edit building) when it differs from the location's.",
      "**Building shapes from the map.** On the site plan, click **Shapes from map**, check the address and click **Look up**, then pick the right match. The buildings OpenStreetMap has there show in blue: click one, pick what to **Use it for** - a building you already have, or a new one - and click **Use this shape**. A building you already have keeps its rooms, racks and equipment: they move together to fit the new shape, and you're told about any room that doesn't fit so you can move it on the Floor plan. Doors in its outside wall need placing again. You can add the roads, paths and car parks too. It only asks OpenStreetMap when you click, and sends just the address and its position. Lot lines aren't on OpenStreetMap - use the deed, survey or county property map.",
      "**Links.** The 3D view draws cables between devices: ones you add with **+ Link** on a device's card, and ones found by neighbour discovery on managed routers and switches. When a found one isn't a real cable, click **Hide** next to it; adding the link yourself brings it back.",
      "**Odd-shaped buildings.** Under **Building outline**, click **Draw outline** and click each corner of the building (it snaps to the grid); click the first corner again, or press **Enter**, to close it. Then drag corners to adjust, click a **+** on a side to add a corner, or pick a corner and press **Delete** to remove it. The outline is the building's shape on every floor and in 3D, and sets its overall width and length. **Back to a rectangle** removes it.",
      "**Print sheets.** On a location or building (3D or List), **Print sheets** makes a clean set of pages: the site plan, each floor plan with its equipment numbered, close-ups of small rooms, rack drawings with what's in every unit, and the cables. Tick what to include - **Our notes** is off to begin with, as these often go to a client - then **Print / save as PDF**. Good for a client handover or the binder in the truck.",
      { h: "Where the data comes from" },
      "IPAM fills itself from live router and UniFi syncs and from the on-site collectors, and **never clobbers anything you entered by hand** — manual edits always win. Use **Sync from routers** to refresh now; the badge on each subnet / address shows its source (manual, discovered, router, unifi, collector).",
      { h: "Make an IP a device" },
      "Found an IP that's really a piece of infrastructure? Open the address and choose **Make this IP a device** — it opens the device form pre-filled with the name, IP and client, and links the address to the new device.",
      "Client users whose organisation has IPAM turned on can view their own IPAM, read-only.",
    ] },
    { id: "collectors", title: "Network collectors", body: [
      "Collectors reach the sites where you have no MikroTik or UniFi. A collector is a lightweight **PowerShell agent** that runs as a scheduled task on any Windows box at the client — easy to push with an RMM — and scans the local network, reporting what it finds straight into IPAM under that client.",
      { ul: [
        "It sweeps with ping, ARP and reverse-DNS, and (optional) uses **SNMP** to identify devices and pull VLANs off managed switches.",
        "Each collector is tied to one client by an enrol key; create it under **Admin > Collectors**, which shows a one-time key and a copy-paste install command.",
        "You can turn SNMP on at install time or later, and set the scan ranges and interval per collector.",
      ] },
      "Managing collectors is administrator-only; what they discover shows up for anyone who can see that client's IPAM.",
    ] },
    { id: "vpn", title: "Site-to-site VPN", body: [
      "**Site-to-site VPN** manages hub-and-spoke WireGuard between sites — one client per tunnel. For a quick one-off link between two routers, reach for the **WireGuard Builder** wizard instead; this page is for the standing, multi-site picture.",
    ] },
    { id: "remoteaccess", title: "Remote access (WireGuard into a router)", body: [
      "A router's **Remote access** tab (technicians) gives individual people a WireGuard VPN straight into that site — an SSTP replacement, per router. Set it up once: a UDP port, an address range for the people connecting, the address they connect to (the router's public IP, or its **IP Cloud** DNS name), and what the tunnel carries — the office networks only (split tunnel) or everything. TikManager backs the router up, then adds a WireGuard interface and the firewall rules, all tagged so **Remove** takes out exactly what it added.",
      "**Each person** gets their own key pair (generated here; only their peer is added on the router, so revoking one doesn't touch anyone else). Give them only the servers and services they need, and an **expiry date** for temps and contractors. The **connection log** shows who connected, from where and when, and flags a key used from two places at once or a brand-new address.",
      { h: "Handing out a config — one reveal, three ways" },
      "A person's config holds their private key, so TikManager hands it over **once** and then deletes its copy. Pick whichever suits the device:",
      "• **RMM install script** (Windows, best) — PowerShell you run from your RMM as SYSTEM; it installs WireGuard and the tunnel as an always-on service, so the person never handles a file.",
      "• **.conf file** — the file to import by hand (Windows: *Add Tunnel → Import from file*).",
      "• **Copy / QR** — shows the config to **copy** (best for a **Mac**: open WireGuard → **Add empty tunnel…**, delete the sample, paste, Save) and as a **QR code** to **scan on a phone** (WireGuard app → **＋** → **Create from QR code**). No file to move onto the machine — handy over a remote-support session.",
      "All three spend the same one-time key, so pick one. If a reveal is interrupted (the page was reloaded before it was used), **Get download link** mints a fresh one-time link; if the key is already gone, revoke the person and add them again.",
    ] },
  ] },

  { group: "Monitoring", items: [
    { id: "health", title: "Router health", body: [
      "Router health collects board sensors and fibre (SFP) readings — temperature, voltage, CPU, memory, optical levels — every few minutes and keeps 30 days, so you can catch a router cooking or an SFP degrading before it fails.",
    ] },
    { id: "checks", title: "Critical checks", body: [
      "A critical check makes sure a client's routers can always reach an address that matters — a server, a phone system, the far end of a VPN. Every router pings it each minute (you can exclude routers, or target by tag), and an alert fires the moment one can't.",
    ] },
    { id: "wifi", title: "WiFi", body: [
      "**Monitoring > WiFi** rolls up the wireless across your whole fleet: how many **clients** are connected, how many **radios (access points)** are serving them, and how many clients have a **weak signal** (below −75 dBm). It lists every access point — the router, SSID, band, channel and client count — and breaks the clients down **by SSID**, summarised from each AP every few minutes.",
      "For the live picture of one router's radios and who's connected to them, open that router and use its **Wireless** tab.",
    ] },
    { id: "cellular", title: "Cellular", body: [
      "**Monitoring > Cellular** lists every LTE / cellular link across your fleet, weakest signal first, read every ten minutes from each router that has a cellular interface. For each link it shows the operator, radio technology and band, the signal numbers (**RSRP** is the key one — closer to zero is stronger — plus RSRQ and SINR), a signal-strength meter, and whether the link is up and registered.",
      "A weak or unregistered link is flagged, and the **cellular** alert (on the Alerts page) tells you when one goes bad — useful when LTE is a site's primary or failover internet. The Network dashboard also shows a **Weak cellular** tile when any link is struggling.",
    ] },
    { id: "alerts", title: "Alerts & webhooks", body: [
      "**Alerts** is the running list of what's wrong — offline routers, failed checks, possible ISP outages, overdue backups, health thresholds. Acknowledge one to quiet it.",
      "If the device is in IPAM, its alert also says **where it stands** - building, floor, room, rack and unit - with a **Show in 3D** link straight to it. Tickets, emails, Teams messages and webhooks carry the same place and link. Nothing shows until you've placed the device in a rack, on a shelf or on a floor plan.",
      "Under Admin you can send alerts out by **webhook** (to Teams, Slack or anything that takes a POST), choosing the format and which kinds of alert go where.",
    ] },
    { id: "logs", title: "Logs", body: [
      "Routers can forward their log lines to TikManager, kept for 14 days and searchable in one place across the fleet — handy for tracing an event without logging into each router.",
    ] },
  ] },

  { group: "Security", items: [
    { id: "signins", title: "Sign-ins & events", body: [
      "The security page tracks sign-ins to TikManager and notable events, so you can see who did what and spot a login that shouldn't have happened. Every change that matters is also written to the **Audit log** (Admin).",
    ] },
    { id: "blocking", title: "Blocking", body: [
      "**Security > Blocking** drops unwanted traffic on a client's routers.",
      { ul: [
        "**Region blocking** stops connections to or from whole countries (Block, or Allow-only; incoming, outgoing or both) — like UniFi. Country data is updated daily.",
        "The block list lives in **router memory only** — no flash writes, not in backups — loaded gently and backing off when the CPU is busy, and skipped on a router too small to hold it safely. TikManager, your routers and addresses your people used recently are never blocked.",
        "You can leave a router out, or let some countries through on just one site.",
      ] },
    ] },
    { id: "vulns", title: "Vulnerabilities", body: [
      "The Vulnerabilities page flags routers running firmware with known issues, or settings that leave a router exposed, so you can prioritise what to patch — and tie straight into **Upgrades** to fix it.",
      { h: "Certificates" },
      "The **Certificates** card lists the certificates on your routers and when each one expires, read hourly. A certificate the router *presents* — HTTPS / WebFig, SSTP, hotspot, OpenVPN — that lapses will break that access, so expiring and expired ones are flagged in red (trust-only certificates are shown greyed). Turn on the **certificate** alert (Monitoring > Alerts) to be told a set number of days before one expires.",
      { h: "Firewall exposure" },
      "The **Firewall exposure** card checks every router's management services and input firewall (every thirty minutes) and flags what looks open: a management service — **Winbox, SSH, API, WebFig** — left with no source restriction on `/ip service`, or an **input chain with no catch-all drop** (so traffic to the router is accepted by default). High-risk findings are called out, and the **firewall** alert (Monitoring > Alerts) tells you when one appears. The fix is to restrict the service to your management addresses or add an input drop rule — the router's own **Firewall** tab is where you do it.",
      { h: "Containers" },
      "The **Containers** card lists any **RouterOS 7 containers** running across your fleet, read every fifteen minutes — the router, the container name and image, its interface and whether it's running. Containers run real software on the router, so this is a quick way to see where they're in use and to spot one you didn't expect.",
    ] },
    { id: "compliance", title: "Compliance", body: [
      "Compliance checks your routers against a framework — CIS v8, NIST 800-171, PCI DSS 4.0, HIPAA — and shows pass / fail / manual per control, with a client-facing report. Where a finding is fine on a given router, accept it with a reason so it stops counting.",
    ] },
  ] },

  { group: "Maintenance", items: [
    { id: "backups", title: "Backups", body: [
      "TikManager backs up every adopted router on a schedule and keeps a history, so you can see what changed and restore a known-good config. Backups are encrypted at rest. Set the hour and how many versions to keep under Admin > System.",
    ] },
    { id: "upgrades", title: "Upgrades", body: [
      "**Upgrades** runs RouterOS / RouterBOARD upgrades — now or scheduled, one router or many.",
      { h: "How TikManager knows what's newest" },
      "Each online router is asked about **every 12 hours** which version is newest on its update channel, so right after MikroTik publishes a release there can be a lag before TikManager reflects it — a router may already show a newer RouterOS while its page still reads *up to date* from the last check. To refresh immediately, use **Check for updates now** on the router's own page (next to *last checked …* in its upgrade box), or select routers on the Upgrades page and **Check for updates now** there. Both re-ask MikroTik on the spot and update what's shown.",
      "If the newest-version column shows **unknown** (rather than *not checked yet*), TikManager asked the router but it came back without a version — almost always because the **router itself couldn't reach MikroTik's update server** (its DNS can't resolve `download.mikrotik.com`, or outbound access to MikroTik is blocked at that site). The router's own reason is now shown beneath *unknown* (and on its upgrade box), e.g. *ERROR: could not resolve dns name* — fix the router's DNS or outbound path, then **Check for updates now**.",
      { h: "Safe by design" },
      "A batch upgrade watches each router come back. The **safety stop** only counts a real failure — a router that changed but didn't come back — not one that was simply offline or whose backup failed first, so a flaky site doesn't halt the whole run. If the server restarts mid-run, in-flight jobs are re-checked and re-queued, and **Resume** runs held jobs straight away.",
    ] },
    { id: "tasks", title: "Tasks & scripts", body: [
      "Keep a library of RouterOS scripts and run them against one router or a group, now or on a schedule. **Tasks** is the record of those scheduled runs and firmware jobs, with the result from each router.",
      "When you build a task, pick who it runs on in any mix: **All routers**, whole **Clients**, **Groups**, **Tags**, or individual routers. The **Runs on** heading shows a live count — e.g. *runs on 32 routers* — so you can see exactly what a client or group resolves to before you save. Picking a client runs the task on every one of that client's adopted routers; you don't also have to tick them individually.",
      { h: "Community library" },
      "On the **Scripts** tab, **Community library** browses ready-made RouterOS scripts shared by other TikManager users (reviewed by the library's owner before they're added). Importing one copies it into your own list — nothing runs until you run it, and anything worth a second look is flagged first.",
      "Tick **Also include eworm-de/routeros-scripts** at the top of the library to fold in that large external community framework as well. Those come straight from the eworm-de project (GPL-3.0) and aren't TikManager-reviewed, so they're marked with an **eworm** tag — read each one before importing.",
    ] },
  ] },

  { group: "Clients & users", items: [
    { id: "clients", title: "Clients", body: [
      "A client (organisation) groups a customer's sites, devices, subnets and users. Most pages can be narrowed to one client with the top-bar **Customer** selector; the Clients page is where you manage the list itself.",
      "**Client roles** — the card at the top of **Clients & users > Clients** — decide what each client user can do. Alongside the built-in **Admin** (everything their organisation is allowed) and **Viewer** (read-only), add your own by ticking permissions: **Troubleshoot** (reboot, read-only Winbox, the Tunnels page, diagnostics), **Config** (full Winbox), **VPN** (manage site-to-site VPNs) and **Users** (manage their own org's users). Assign a role per client user on the **Users** tab. The per-client **Winbox** and **site-to-site VPN** switches in the table below stay the ceiling — a role only grants what that client is allowed.",
    ] },
    { id: "billing", title: "ConnectWise billing", body: [
      "If you connect ConnectWise, TikManager reconciles the MikroTiks it manages against your ConnectWise configurations and agreements — surfacing **managed-but-not-billed** gear — and can create or match a configuration in ConnectWise. It can also open, attach a backup to, and close a ticket for a firmware upgrade.",
    ] },
    { id: "users", title: "Users, roles & client access", body: [
      "**Users** (administrators) manages who can sign in.",
      { ul: [
        "**Technicians** get a **role**, and the role's permissions decide which pages they see and what they can change (Admin > Technicians).",
        "**Client users** sign in to a view of only their own organisation. Their **client role** (set on the Clients page — see **Client roles**) decides what they can do, from read-only (**Viewer**) up to **Admin**, or a custom role in between. Invite them by email on the Users tab — optionally including their IPAM; you can also allow client sign-in with Microsoft.",
        "**View as** lets an administrator see TikManager exactly as a chosen client user does (read-only), to check what they'll see before you hand it over.",
      ] },
    ] },
  ] },

  { group: "Administration", items: [
    { id: "admin", title: "The Admin area", body: [
      "**Admin** (sidebar → Admin → Settings, or the gear icon) is where you configure TikManager itself. It's split into tabs — **Branding**, **Technicians**, **Integrations**, **API access**, **Collectors** and **Settings** — and you only see the tabs your role's permissions allow, so a technician without administrator rights sees a subset (or none).",
      "**Every change made in Admin is written to the Audit log** (who, what, when and from where), so there's always a record.",
      "The sections below walk through each tab in turn.",
    ] },
    { id: "admin-branding", title: "Admin · Branding", body: [
      "Branding is what everyone sees, including clients on the sign-in page. It makes TikManager look like your own tool.",
      { h: "What you can set" },
      { ul: [
        "**Product name** and **Company name** — shown in the top bar and on sign-in.",
        "**Accent colour** — the theme colour across the app (a live preview updates as you pick).",
        "**Support email** and **Support phone** — shown to client users so they know how to reach you.",
        "**Message on the sign-in page** — a short note (maintenance window, a welcome line) shown under the sign-in box.",
      ] },
      { h: "Logo" },
      "Upload a **PNG, JPEG or WebP up to 512 KB**; wide logos (about 4:1) look best, as it sits next to the product name. You can replace or remove it any time. Save branding and the change is live immediately for everyone.",
    ] },
    { id: "admin-techs", title: "Admin · Technicians & roles", body: [
      "Technicians are your own staff. This tab lists them and controls what each can do.",
      { h: "How someone becomes a technician" },
      "Anyone who signs in with Microsoft from one of your **staff email domains** (set on the Settings tab) is created as a technician automatically. A brand-new account has **no role** and can't do anything until an administrator gives it one — it sits on a \"waiting for a role\" screen. Emails listed as **Administrator emails** (Settings tab) are always full administrators.",
      { h: "Roles & permissions" },
      "A **role** is a named set of permissions, and every technician has exactly one. Permissions gate each part of the app — for example devices, configuration changes, alerts, integrations, managing other technicians, and settings. Build the roles that match how your team works (for example a read-only \"Help Desk\" role, a \"Network\" role that can change configuration, and a full \"Admin\" role) and assign one to each person. Change a person's role here any time; it takes effect at their next page load.",
      "Because permissions decide which **sidebar items and Admin tabs** appear, a role is also how you keep juniors out of destructive actions while still letting them see what they need.",
    ] },
    { id: "admin-integrations", title: "Admin · Integrations", body: [
      "Integrations is the catalog of other systems TikManager pulls from or pushes to. Each system is a card with just the fields it needs — a URL, an API key, an account id — and a short note on where to get them.",
      { ul: [
        "Examples: **UniFi / UISP** (pull in their gear and networks), **ConnectWise** (billing reconciliation and tickets), **Cloudflare Radar** (ISP outage data), IP-geolocation, security tools and more.",
        "**Secrets are encrypted at rest** — on Windows with the machine's DPAPI, on Linux with a key file — and written to `data/secrets.dat`. They never appear in code, logs, the changelog or backups.",
        "**Blank means off.** A card you don't fill in simply leaves that feature disabled, and the rest of TikManager works without it. Fill a card in and its reports and features light up.",
      ] },
      "After entering a key, most cards have a **Test** button so you can confirm the connection before relying on it.",
    ] },
    { id: "admin-api", title: "Admin · API access", body: [
      "API access lets **other systems read from TikManager** over a small HTTP API (`/api/v1`) — for an RMM, a dashboard, or a billing / reporting tool.",
      { ul: [
        "Create a **bearer token**; it's shown **once** at creation, so copy it then. Store it in the other system as a secret.",
        "Each token has its own **scopes** (devices, clients, alerts, fleet health, and **IPAM** — locations, racks and their device layout) — grant only what that integration needs. The IPAM scope lets another system, such as a network-monitoring tool, mirror your rack layout over its key; without it, racks are only visible to a signed-in browser session.",
        "It is **read-only**: nothing in the API can change a router or a setting. Requests are **rate-limited**, and you can **revoke** a token any time, which immediately stops it working.",
      ] },
      "The README's \"Outbound API\" section lists the endpoints and example requests.",
    ] },
    { id: "admin-collectors", title: "Admin · Collectors", body: [
      "Collectors are the on-site network agents for clients with no MikroTik or UniFi (see the **Network collectors** chapter for the full picture).",
      "On this tab you **create one collector per client**. TikManager shows a **one-time enrol key** and a **copy-paste install command** to run from your RMM or a PowerShell prompt on any Windows box at that client. Afterwards you can set each collector's **scan ranges**, how often it runs, and whether to turn on **SNMP** (with a read-only community string, which is sent only to the agent and never shown back here), or disable it.",
      "The enrol key is kept safely at both ends. In TikManager it's stored only as a **SHA-256 hash** (a leaked database can't be used to report data). On the client, the installer writes it **encrypted at rest** (Windows DPAPI, machine-scoped, so a copied-off file is useless elsewhere) into a folder **locked to SYSTEM and Administrators** — a standard user on the box can't read it. Collectors installed before this was added **migrate themselves** the next time the agent runs. Lost or exposed a key? **Revoke** the collector here and re-install; nothing it ever sent can change a router.",
      "The **SNMP community strings** you enter are also **encrypted at rest** (AES-256-GCM, the same vault that protects router configurations) — they're only ever decrypted to send to the authenticated agent over HTTPS, and this page shows a count, never the strings. Communities saved before this was added are resealed automatically on the next restart.",
    ] },
    { id: "admin-settings", title: "Admin · Settings (system)", body: [
      "The **Settings** tab holds the server-wide configuration. It's the longest tab; here's each card.",
      { h: "Version & updates" },
      "Shows the version you're running against the **newest release on GitHub**, and the changelog for anything newer. Administrators get a one-click **Upgrade now** (also offered as a banner across the app when an update is out). On Linux this pulls and restarts; on Windows it applies what's waiting in the update folder.",
      { h: "Staff sign-in (Microsoft / Entra ID)" },
      "Your technicians sign in with Microsoft. Set your **staff email domains** (anyone from these becomes a technician at first sign-in) and your **administrator emails** (always full admins). The **Entra ID** fields — Directory (tenant) ID, Application (client) ID and a client secret — come from an App registration in the Entra admin center; TikManager shows the exact **redirect URI** to paste into that registration.",
      { h: "Client (customer) Microsoft sign-in" },
      "**Off by default** — clients use a password and authenticator app. You can instead let client users sign in with Microsoft, either as **guests in your tenant** (B2B-invited, so your Conditional Access applies) or with **their own Microsoft** (needs a multi-tenant app registration). Either way you first invite the client user on the **Users** tab with the \"Microsoft sign-in\" option, which locks them to their email's domain. Your staff sign-in is unaffected.",
      { h: "Routers" },
      "The **WireGuard address routers connect to** is baked into the adoption command, so routers know how to reach this server; change it only if that differs from the web address (routers already adopted keep the address they were given). The **latency test target** is the address diagnostics pings for its speed/latency checks.",
      { h: "Backups" },
      "Set the **nightly backup time** (server clock) and how many **versions to keep per router** — a new version is saved only when the configuration actually changes, and the oldest is dropped past the limit. Stored configurations are **encrypted**. Optionally keep a **plain-text mirror** of each router's latest config in a folder you choose: handy to `git init` for a free change history, but note those copies are **unencrypted and contain passwords**, so protect that folder.",
      { h: "Off-site backup, replacement suggestions & about" },
      "**Off-site backup** copies your backups off the server. **Replacement suggestions** tunes the end-of-life guidance shown per router model. **About this installation** lists the public address, the controller's WireGuard key and network, the data folder, and how many routers and backups are stored.",
    ] },
    { id: "admin-audit", title: "Admin · Audit log", body: [
      "The **Audit log** (sidebar → Admin → Audit log) is the record of **every sign-in and every change**, newest first (the last 500). Each row shows when it happened, who did it, the action, what it affected, the address it came from, and a detail line. Nothing here can be edited — it's your accountability trail for who changed what.",
    ] },
  ] },

  { group: "Staying current", items: [
    { id: "messages", title: "Message Center (the bell)", body: [
      "The **bell** in the top bar is the Message Center: each new TikManager version's release notes (added automatically) and any notices your administrators post. A number on the bell is how many you haven't read. Acknowledge a message and it stops counting; it stays under **All**. Administrators can post a notice to technicians or to everyone.",
    ] },
    { id: "help", title: "This Help Center", body: [
      "You're in it. The **Manual** (this tab) explains the app page by page and ships with TikManager. The **Knowledge Base** is your team's own growing set of how-to articles — a client quirk, a workaround, a step list — that administrators add and edit right here. Reach both from the **?** menu in the top bar anywhere in the app, including IPAM.",
      { h: "MikroTik docs" },
      "The **Official MikroTik docs** tab brings MikroTik's own documentation (manual.mikrotik.com) inside TikManager — pick a topic from the list on the **left** and it opens on the right, with the list still there to jump around; the search box filters every RouterOS topic. An administrator keeps it current with **Refresh from MikroTik** (it also refreshes itself daily), and every page has a **View on MikroTik** link for the original. It's a reference for technicians; client users don't see it.",
    ] },
  ] },
];

// =====================================================================================================
//  Rendering
// =====================================================================================================
function flatSections() { return MANUAL.flatMap((g) => g.items.map((it) => ({ ...it, group: g.group }))); }

function manualMatch(sec) {
  if (!query) return true;
  const hay = (sec.title + " " + sec.group + " " + sec.body.map((b) => typeof b === "string" ? b : (b.h || (b.ul || []).join(" "))).join(" ")).toLowerCase();
  return hay.includes(query);
}

function renderToc() {
  const toc = $("toc");
  if (tab === "mikrotik") { renderMdToc(); return; }
  if (tab !== "manual") { toc.innerHTML = ""; return; }
  toc.innerHTML = MANUAL.map((g) => {
    const items = g.items.filter(manualMatch);
    if (!items.length) return "";
    return `<div class="toc-group"><div class="toc-label">${esc(g.group)}</div>
      ${items.map((it) => `<button class="toc-item" type="button" data-goto="${it.id}">${esc(it.title)}</button>`).join("")}</div>`;
  }).join("") || `<p class="muted pad">No manual topics match “${esc(query)}”.</p>`;
}

// The MikroTik docs navigation, in the left sidebar (grouped by space). Clicking an item opens it on the right, keeping
// this list in place. An administrator's Refresh button sits at the top.
function renderMdToc() {
  const toc = $("toc");
  const items = mdocs.items.filter(mdMatch);
  const bySpace = {};
  for (const it of items) (bySpace[it.spaceName] = bySpace[it.spaceName] || []).push(it);
  const groups = Object.keys(bySpace);   // in MikroTik's own menu order; closed until searched, as there are nearly 2,000 pages
  const opened = new Set(toc.dataset.q ? [] : [...toc.querySelectorAll("details[open]")].map((d) => d.dataset.g));   // a search opens them all; that doesn't stick
  toc.dataset.q = query;
  const refresh = mdocs.can_refresh ? `<div class="toc-group"><button class="btn block" type="button" id="mdRefresh" ${mdocs.running ? "disabled" : ""}>${mdocs.running ? "Refreshing…" : "Refresh from MikroTik"}</button></div>` : "";
  if (!mdocs.items.length) { toc.innerHTML = refresh + `<p class="muted pad">${mdocs.running ? "Pulling the index…" : "Nothing pulled yet."}</p>`; return; }
  toc.innerHTML = refresh + (groups.length ? groups.map((g) => `<details class="toc-group" data-g="${esc(g)}" ${query || opened.has(g) || bySpace[g].some((it) => it.id === mdPage) ? "open" : ""}><summary class="toc-label">${esc(g)}</summary>
      ${bySpace[g].map((it) => `<button class="toc-item${it.id === mdPage ? " active" : ""}" type="button" data-mdpage="${esc(it.id)}">${esc(it.title)}</button>`).join("")}</details>`).join("")
    : `<p class="muted pad">Nothing matches “${esc(query)}”.</p>`);
}

function renderManual() {
  const secs = flatSections().filter(manualMatch);
  const main = $("main");
  main.innerHTML = `<p class="manual-intro">The TikManager manual, page by page. Use the contents on the left or search above.${me?.kind === "client" ? "" : ""}</p>`
    + (secs.length ? secs.map((s) => `<section class="manual-sec" id="sec-${s.id}">
        <div class="sec-group">${esc(s.group)}</div><h2>${esc(s.title)}</h2>${bodyHtml(s.body)}</section>`).join("")
      : `<p class="muted">Nothing in the manual matches “${esc(query)}”. Try the Knowledge Base tab.</p>`);
  if (query) highlight(main);
}

function kbCategories() {
  const cats = [...new Set(kb.articles.map((a) => a.category).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  return cats;
}
function kbMatch(a) {
  if (kbCat && a.category !== kbCat) return false;
  if (!query) return true;
  const hay = (a.title + " " + a.category + " " + a.blocks.map((b) => b.text).join(" ")).toLowerCase();
  return hay.includes(query);
}
function kbDay(ts) { return new Date((ts || 0) * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }); }

function renderKb() {
  $("toc").innerHTML = "";
  const main = $("main");
  const cats = kbCategories();
  const arts = kb.articles.filter(kbMatch);
  main.innerHTML = `<div class="kb-head"><h2>Knowledge Base</h2><span class="spacer"></span>
      ${kb.can_edit ? `<button class="btn primary" type="button" id="kbNew">New article</button>` : ""}</div>
    ${cats.length ? `<div class="kb-cats"><button class="kb-cat ${kbCat ? "" : "active"}" type="button" data-cat="">All</button>
      ${cats.map((c) => `<button class="kb-cat ${kbCat === c ? "active" : ""}" type="button" data-cat="${esc(c)}">${esc(c)}</button>`).join("")}</div>` : ""}
    ${arts.length ? `<div class="kb-list">${arts.map(kbCard).join("")}</div>`
      : `<div class="kb-empty card"><p class="muted">${kb.articles.length
          ? `No articles match ${query ? `“${esc(query)}”` : "this category"}.`
          : "No articles yet." + (kb.can_edit ? " Add the first one with <b>New article</b> — a client quirk, a workaround, a step list the Manual doesn't cover." : " Your administrators will add how-to articles here.")}</p></div>`}`;
  if (query) highlight(main);
}
function kbCard(a) {
  return `<div class="kb-art" data-art="${a.id}">
    <button class="kb-art-head" type="button" data-arttoggle="${a.id}">
      ${a.pinned ? `<span class="kb-pin" title="Pinned" aria-hidden="true">★</span>` : ""}
      <span class="kb-t">${esc(a.title)}</span>
      ${a.category ? `<span class="kb-pill">${esc(a.category)}</span>` : ""}
      <span class="kb-chev" aria-hidden="true">›</span></button>
    <div class="kb-art-body" hidden>
      ${blocksHtml(a.blocks) || `<p class="muted">No details.</p>`}
      <div class="kb-meta"><span>By ${esc(a.created_by || "TikManager")} · updated ${kbDay(a.updated_at || a.ts)}</span><span class="spacer"></span>
        ${kb.can_edit ? `<button class="linkish small" type="button" data-artedit="${a.id}">Edit</button>
          <button class="linkish small" type="button" data-artdel="${a.id}">Delete</button>` : ""}</div>
    </div></div>`;
}

function highlight(root) {
  const rx = new RegExp("(" + query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "gi");
  const walk = (node) => {
    for (const child of [...node.childNodes]) {
      if (child.nodeType === 3) {
        if (rx.test(child.nodeValue)) {
          const span = document.createElement("span");
          span.innerHTML = esc(child.nodeValue).replace(rx, "<mark>$1</mark>");
          child.replaceWith(span);
        }
      } else if (child.nodeType === 1 && !["A", "CODE", "MARK", "BUTTON"].includes(child.tagName)) {
        walk(child);
      }
    }
  };
  walk(root);
}

function render() {
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  renderToc();
  if (tab === "manual") renderManual();
  else if (tab === "mikrotik") { if (mdPage) openMdPage(mdPage); else renderMikrotik(); }
  else renderKb();
}

// --- MikroTik documentation (mikrotikdocs.py): searchable index + in-app reader -------------------------------
function mdMatch(it) { return !query || (it.title + " " + it.spaceName + " " + (it.desc || "")).toLowerCase().includes(query); }
function mdWhen(ts) { return ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "never"; }
async function loadMdocs() { mdocs = { ...(await api("/api/mikrotik-docs")), loaded: true }; }

// The right pane when no document is open: the heading + a prompt to pick one from the left nav. The list itself lives
// in the left sidebar (renderMdToc), so this never clears #toc.
function renderMikrotik() {
  const main = $("main");
  const head = `<div class="kb-head"><h2>Official MikroTik docs</h2><span class="spacer"></span>
      <a class="btn" href="${esc(mdocs.home || "https://manual.mikrotik.com")}" target="_blank" rel="noopener noreferrer">manual.mikrotik.com ↗</a></div>
    <p class="small muted">MikroTik's <b>own, official</b> documentation from <a href="${esc(mdocs.home || "https://manual.mikrotik.com")}" target="_blank" rel="noopener noreferrer">manual.mikrotik.com</a>, mirrored here and kept in step on a daily refresh.
      ${mdocs.fetched_at ? ` Last updated ${esc(mdWhen(mdocs.fetched_at))}.` : " Not pulled yet."} <span id="mdStatus" class="status err">${mdocs.running ? "" : esc(mdocs.error || "")}</span></p>`;
  if (!mdocs.items.length) {
    main.innerHTML = head + `<div class="kb-empty card"><p class="muted">${mdocs.running
      ? "Pulling the documentation index from MikroTik…"
      : "No documentation pulled yet." + (mdocs.can_refresh ? " Use <b>Refresh from MikroTik</b> on the left." : " An administrator can pull it with Refresh.")}</p></div>`;
    if (mdocs.running) setTimeout(refreshMdPoll, 2500);
    return;
  }
  main.innerHTML = head + `<div class="kb-empty card"><p class="muted">Pick a document from the list on the left to read it here. Use the search box above to find a topic across every page.</p></div>`;
}

async function openMdPage(id) {
  const main = $("main");
  mdPage = id;
  renderMdToc();   // keep the left nav, mark this page active
  $("toc").querySelector(".toc-item.active")?.scrollIntoView({ block: "nearest" });
  main.innerHTML = `<p class="muted pad">Loading…</p>`;
  let p;
  try { p = await api(`/api/mikrotik-docs/page?id=${encodeURIComponent(id)}`); }
  catch (e) { main.innerHTML = `<p class="status err">${esc(e.message)}</p>`; return; }
  if (mdPage !== id) return;   // a different doc was clicked while this loaded
  main.innerHTML = `<div class="kb-head"><div class="sec-group">${esc(p.space || "MikroTik")}</div><span class="spacer"></span>
      <a class="btn" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">View on MikroTik ↗</a></div>
    <h2>${esc(p.title)}</h2>
    <div class="md-doc">${p.html || `<p class="muted">This page has no printable content — open it on MikroTik.</p>`}</div>`;
}

async function refreshMdPoll() {
  try { await loadMdocs(); } catch {}
  if (tab === "mikrotik") { renderMdToc(); if (!mdPage) renderMikrotik(); }
  if (mdocs.running && tab === "mikrotik") setTimeout(refreshMdPoll, 2500);
}
async function doMdRefresh() {
  const btn = $("mdRefresh"); if (btn) { btn.disabled = true; btn.textContent = "Refreshing…"; }
  try { await post("/api/mikrotik-docs/refresh"); mdocs.running = true; refreshMdPoll(); }
  catch (e) { const st = $("mdStatus"); if (st) { st.textContent = e.message; st.className = "status err"; } if (btn) { btn.disabled = false; btn.textContent = "Refresh from MikroTik"; } }
}

// --- KB editing (administrators) -----------------------------------------------------------------------------
function kbDialog(a) {
  $("dlgTitle").textContent = a ? "Edit article" : "New article";
  $("dlgBody").innerHTML = `
    <label class="kb-dlg-field"><span>Title</span><input id="fTitle" maxlength="150" value="${esc(a?.title || "")}"></label>
    <label class="kb-dlg-field"><span>Category <span class="muted">(optional — groups articles)</span></span>
      <input id="fCat" maxlength="60" list="catList" value="${esc(a?.category || "")}" placeholder="e.g. ConnectWise, Onboarding">
      <datalist id="catList">${kbCategories().map((c) => `<option value="${esc(c)}">`).join("")}</datalist></label>
    <label class="kb-dlg-field"><span>Article</span>
      <textarea id="fBody" rows="12" placeholder="Plain text. Lines starting with '- ' become bullets; **bold**, \`code\` and [links](/page) work.">${esc(a?.body || "")}</textarea></label>
    <label class="chk"><input type="checkbox" id="fPin" ${a?.pinned ? "checked" : ""}> Pin to the top</label>`;
  $("dlgMsg").classList.add("hidden");
  dlgSave = async () => {
    const payload = { title: $("fTitle").value, category: $("fCat").value, body: $("fBody").value, pinned: $("fPin").checked };
    const r = a ? await post(`/api/kb/${a.id}`, payload) : await post("/api/kb", payload);
    await loadKb();
    render();
    // re-open the saved article
    const card = document.querySelector(`.kb-art[data-art="${r.article.id}"]`);
    if (card) { card.classList.add("open"); card.querySelector(".kb-art-body").hidden = false; card.scrollIntoView({ block: "center" }); }
  };
  $("dlg").showModal();
}
let dlgSave = null;

async function loadKb() { kb = await api("/api/kb"); }

// --- wiring --------------------------------------------------------------------------------------------------
function setTab(t) {
  tab = t;
  if (t !== "mikrotik") mdPage = null;
  history.replaceState(null, "", "#" + t);
  render();
  if (t === "kb" && !kb.loaded) loadKb().then(() => { kb.loaded = true; render(); }).catch(() => {});
  if (t === "mikrotik" && !mdocs.loaded) loadMdocs().then(() => render()).catch(() => {});
}

async function init() {
  try { me = await api("/api/me"); } catch { return; }
  const body = document.querySelector(".help-body");
  // The Knowledge Base is internal team notes - technicians only. Client-portal users see the Manual alone.
  const client = me?.kind === "client";
  if (client) { ['kb', 'mikrotik'].forEach((t) => { const el = document.querySelector(`#tabs [data-tab="${t}"]`); if (el) el.hidden = true; }); }
  $("tabs").addEventListener("click", (e) => { const b = e.target.closest("[data-tab]"); if (b) { kbCat = ""; setTab(b.dataset.tab); } });
  $("sideToggle").addEventListener("click", () => body.classList.toggle("side-open"));
  $("sideBackdrop").addEventListener("click", () => body.classList.remove("side-open"));

  let timer;
  $("search").addEventListener("input", (e) => {
    clearTimeout(timer); const v = e.target.value.trim().toLowerCase();
    timer = setTimeout(() => { query = v; render(); }, 180);
  });

  $("toc").addEventListener("click", (e) => {
    const md = e.target.closest("[data-mdpage], #mdRefresh");
    if (md) {
      if (md.id === "mdRefresh") return doMdRefresh();
      document.querySelectorAll("#toc .toc-item").forEach((i) => i.classList.toggle("active", i === md));
      body.classList.remove("side-open");
      return openMdPage(md.dataset.mdpage);
    }
    const b = e.target.closest("[data-goto]"); if (!b) return;
    const sec = $("sec-" + b.dataset.goto);
    if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    document.querySelectorAll(".toc-item").forEach((i) => i.classList.toggle("active", i === b));
    body.classList.remove("side-open");
  });

  $("main").addEventListener("click", async (e) => {
    const md = e.target.closest("[data-mdpage], #mdRefresh");
    if (md) {
      if (md.id === "mdRefresh") return doMdRefresh();
      if (e.ctrlKey || e.metaKey || e.shiftKey) return;   // a link in a page, opened in a new tab on purpose: MikroTik's own page
      e.preventDefault();
      scrollTo({ top: 0 });
      return openMdPage(md.dataset.mdpage);
    }
    const t = e.target.closest("[data-arttoggle], [data-artedit], [data-artdel], [data-cat], #kbNew");
    if (!t) return;
    if (t.id === "kbNew") return kbDialog(null);
    if (t.dataset.cat !== undefined) { kbCat = t.dataset.cat; return render(); }
    const id = +(t.dataset.arttoggle || t.dataset.artedit || t.dataset.artdel);
    const art = kb.articles.find((a) => a.id === id);
    if (t.dataset.arttoggle) {
      const card = t.closest(".kb-art"); const open = card.classList.toggle("open");
      card.querySelector(".kb-art-body").hidden = !open;
    } else if (t.dataset.artedit) {
      kbDialog(art);
    } else if (t.dataset.artdel) {
      if (confirm(`Delete “${art.title}”? This can't be undone.`)) { await post(`/api/kb/${id}/delete`); await loadKb(); render(); }
    }
  });

  $("dlgForm").addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.value === "save" && dlgSave) {
      e.preventDefault();
      try { await dlgSave(); $("dlg").close(); }
      catch (err) { const m = $("dlgMsg"); m.textContent = err.message; m.classList.remove("hidden"); }
    }
  });

  // open on the tab from the hash (#manual / #kb / #mikrotik); clients only ever get the Manual
  const h = location.hash.slice(1);
  tab = (!client && (h === "kb" || h === "mikrotik")) ? h : "manual";
  render();
  if (tab === "kb") { await loadKb(); kb.loaded = true; render(); }
  if (tab === "mikrotik") { try { await loadMdocs(); } catch {} render(); }
}

init().catch(() => {});
