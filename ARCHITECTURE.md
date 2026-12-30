# TikManager - architecture and security model

A self-hosted controller for MikroTik RouterOS 7 routers, for an MSP / IT team (technicians) and its clients (each
client sees only its own routers).

## Where it runs

```
Internet
   |  443/tcp (web UI + router adoption)        51820/udp (WireGuard from routers)
[ Edge firewall ] ---- forwards ONLY these two to the TikManager VM ----
   |
 DMZ VLAN  (recommended: DMZ -> LAN denied entirely; SSH to the VM only from the LAN/VPN)
   |
 TikManager VM (Ubuntu 26.04 LTS)
   Caddy :443  (Let's Encrypt TLS, HSTS, size/time limits) -> app on 127.0.0.1:8800
   WireGuard wg0 10.77.0.1/16  (one /32 per router)
   app: Python 3 stdlib + SQLite, runs as user "tikmanager" (no shell, no sudo, CAP_NET_ADMIN only)
```

- Only 443/tcp and 51820/udp are public; the app listens on localhost. Router management traffic (REST API, logs)
  only ever travels inside WireGuard - routers never expose management ports to the internet.
- Put the VM where a compromise can't reach the rest of your network (its own DMZ, no route to the LAN).

## How a router joins

1. **Adoption command** (Routers > Adopt routers) - one command for the whole MSP, containing an enrollment token derived
   from the master key (Replace command rotates it; routers already adopted are unaffected).
2. **Stage 1** (`adoption.stage1`): the router creates its WireGuard interface `tikmanager` on a free port (53231+) -
   the private key never leaves the router - and posts its public key, serial, model, version and identity.
3. **Stage 2** (`adoption.stage2`, generated for that router): a /32 tunnel address, the controller as WireGuard peer,
   a firewall accept rule for the controller, a `tikmanager` user (password derived from the master key per router,
   allowed only from 10.77.0.1), the www service opened to the controller, and remote logging over the tunnel.
4. The router is **pending** until a technician approves it and picks its client; only then is its peer added to wg0.
   Re-running the command is safe (it re-registers the same key).

RouterOS checks a whole script before running any of it and rejects all of it over one parameter name it doesn't know,
even in a branch that never runs. So anything that differs between 7.x versions (e.g. the www service's `address`,
renamed `available-from` in 7.2x) is built at run time with `:parse` instead of written out in the script.

## Versions and updates

- `version.py` holds the version (semantic: patch = fixes, minor = features, major = admin action needed);
  `CHANGELOG.md` says what changed; each release is a `vX.Y.Z` tag on GitHub, each beta a `vX.Y.Z-beta.N` tag
  (sorted before its release: 1.44.0-beta.1 < 1.44.0-beta.2 < 1.44.0).
- `updates.py` checks the update repository hourly and serves Admin > Settings > Version & updates and the "Update
  available" badge. It offers the newest release on the installation's channel (saved setting `update_channel`):
  **stable** = the highest `vX.Y.Z` tag; **beta** = that or the newest beta, whichever is higher - older betas are
  never offered, even when the newest one is withdrawn. `RELEASES.json` on the default branch lists withdrawn versions,
  which are skipped. A GitHub Release for the chosen version adds its notes.
- The web app runs without root, so it can't install anything itself. **Upgrade now** only writes the wanted version
  number to `/var/lib/tikmanager/update-request`. The root-owned systemd unit `tikmanager-update.path` notices the file
  and starts `tikmanager-update.service`, which runs `deploy/self-update.sh` as root:
  1. reads the repository from `TM_UPDATE_REPO` in the root-owned settings file - never from anything the web app can
     write - and accepts only a version number (`X.Y.Z` or `X.Y.Z-beta.N`) from the request, never an older version
     than the installed one, never one withdrawn in `RELEASES.json`, and from the web never a beta that isn't the
     newest beta;
  2. downloads the release file `tikmanager-<version>.tar.gz` (versions before signing: else the tag's archive) and,
     from 4.42.0-beta.24 on, its `.sig`: it installs only if `ssh-keygen -Y verify` finds the signature made by a key in
     the **installed** `deploy/release-signers` (never the download's own copy). The maintainer signs each release on
     their own computer with `tools/sign_release.py`, which first checks that every file GitHub built matches their local
     tag - so a compromised GitHub account or release workflow can't get code onto servers. `updates.py` doesn't offer
     a release until its `.sig` is up. Then it checks the download is TikManager, that its `version.py` matches (so an
     older signed file can't be replayed under a newer name) and that its Python compiles;
  3. backs up the code to `/opt/tikmanager.prev` and the database to `/var/backups/tikmanager/backup-before-<version>.db`
     (root only, last 3 kept);
  4. installs with the new version's own `deploy/update.sh` and restarts; if the service isn't running 5 seconds later,
     restores `/opt/tikmanager.prev` and restarts the old version;
  5. reports each step in `/var/lib/tikmanager-update/status.json` (root-owned, readable by the service), which the
     Version & updates card shows.
- The updater never writes, as root, into `/var/lib/tikmanager`: that folder belongs to the service user, and a
  compromised web app could plant links there that make root overwrite or hand over other files. It only reads the
  request file there (a regular file, not a link), and the database copy is read by the service's own user and streamed
  to root.
- Database changes must be additive (`DB.migrate()` adds columns/tables), so a rolled-back older version still runs on
  the upgraded database.

## What runs where (server modules)

| Module | Does |
|---|---|
| `server.py` | HTTP server, routing, auth, all JSON APIs (`route_get` / `route_post`) |
| `db.py` | SQLite schema + migrations; one shared connection used under a lock |
| `config.py` | settings-file values (`/etc/tikmanager/tikmanager.env`) |
| `appsettings.py` | Admin > Settings values stored in the DB (override the settings file; secret encrypted) |
| `security.py` | scrypt passwords, TOTP, sessions, rate limiting, key derivation |
| `metrics.py` | Prometheus text format at `/api/v1/metrics` (API key scope `metrics`) rendered from what the poller stored - no router calls; `zabbix_template()` = a Zabbix 6.0 template (HTTP agent + dependent items + low-level discovery, fixed uuid5s so re-imports update in place) |
| `endpoints.py` | Admin > Connections: built from saved settings (nothing contacted) - every outbound connection and way in, with how it travels, its key and expiry, and bad / warn findings (plain HTTP/FTP/SMTP, unchecked certificates, keys in addresses, unencrypted router or log traffic across the internet, API keys without expiry or address limit) |
| `ipamreq.py` | IP address requests: a client user or a technician without the IPAM permission asks for an address in a subnet (a specific one or the next free); a technician with IPAM approves (the address is reserved in IPAM with the requester as owner - nothing changes on a router) or turns it down with a reason. Email to the requester and to the "Email new requests to" list. Table `ipam_requests` |
| `reports.py` | Reports page: client summary, inventory, availability (from the online / offline events, gaps closed with the hourly metrics), alerts, backups, updates & security, IP address usage, changes (audit log, administrators). Builds one report dict; `pdfgen.py` (PDF with the standard Helvetica fonts, nothing embedded) and `xlsxgen.py` (zipfile + XML) turn it into files - standard library only |
| `reportsched.py` | Scheduled report emails: a report for one client (or all) as PDF and / or Excel, monthly or weekly at an hour (server time). A thread every 5 minutes sends what's due (next_run moved on first, so a failing send never loops); outcome kept on the schedule. Attachments over the provider's limit (`mailer.MAX_ATTACH`) are left out and the email says so. Table `report_schedules` |
| `logforward.py` | Router Wizard > Log forwarding: per-client destinations (SIEM / MDR collector, format, topics, log identifier, routers or all of a client's) -> one remote logging action `tmlog<id>` + its topic rules per router; a 5-minute sweep adds new / back-online routers and finishes removals |
| `scanaccess.py` | Router Wizard > Scanner access: per client, a read-only REST login for a vulnerability scanner (ConnectSecure & co) on all / chosen routers - `RouterOS.scan_apply` makes group `tm-scanner` (read, api, rest-api; no sensitive), the user (sign-in only from the scanner's addresses), www-ssl via `https_setup` + the scanner's addresses, address list + input accept rule, all tagged `SCAN_TAG`; `scan_clear` removes exactly those (www-ssl off if only the scanner was allowed). Password = `derive(KEY, scan:<id>:<gen>)`, shown on create / New password only, never stored; 5-minute sweep for new / back-online routers and removals |
| `guestnet.py` | Router Wizard > Guest network + the Front desk page: per client, a guest network on all / chosen routers - `RouterOS.guest_apply` builds bridge `tm-guest<id>` (virtual SSID per radio and/or a VLAN), subnet + DHCP, firewall (guests reach only the internet), masquerade, speed limits, and optionally a click-through hotspot (trial login) whose pages (`render()`) each router downloads from `/guest-pages/<id>/<signature>/<file>` (unauthenticated, signed), falling back to `/file add` without the logo; `guest_clear` removes exactly that (comment `TikManager Guest #<id>`, names `tm-guest<id>*`). Wi-Fi password sealed with the vault. Front desk: `guest_hosts`, passes = hotspot IP bindings of type bypassed (table `guest_passes`, re-added on every apply, expired ones removed by the 5-minute sweep); client permission `frontdesk` + built-in client role Front desk. UniFi: with a VLAN, the same SSID can be broadcast from the client's UniFi sites (`Ubnt.guest_ssid` / `guest_ssid_remove`: Network integration API through the cloud connector, the console's local key if saved - a VLAN-only network (reused if the site has one; removed only if TikManager made it) + a STANDARD Wi-Fi broadcast with client isolation), state in `guest_networks.unifi_state`, retried by the sweep |
| `splashlib.py` | Splash page designs: `BUILTIN` (shipped) + the community library = `splash/*.json` in the script library's repository (`SplashLibrary.listing`, cached an hour; each file passes `guestnet.clean_splash`, so only checked text and colours reach a page, never a logo); `scan` (client names, e-mail, public IPs, phone numbers) before `share`, which opens a pull request through `ScriptLibrary.open_pr` |
| `qrgen.py` | QR codes in the standard library (byte mode, error correction Q falling back to M, versions 1-40, best mask), `svg()` for a strict-CSP page and `wifi()` = the `WIFI:` text phone cameras join with. Used by the printable guest Wi-Fi sign (`GuestNets.sign`, `/api/guest-networks/<id>/sign`, `static/sign.css`) - the one place a guest password is shown; opening one is audit-logged |
| (guest password schedule) | `GuestNets.rotate_due` runs in the guest network loop (every 5 minutes): a network whose `rotate_next` has passed gets `new_password()` (three words + a number), sealed like any password, applied to its routers and UniFi sites, audit-logged without the password, and e-mailed with a standalone sign (`sign(standalone=True)`, CSS inlined) to `rotate_notify`; the result goes in `rotate_note` |
| (guest Wi-Fi usage) | `GuestNets.sample` runs first in the same 5-minute loop: for each active guest network on each online router, `RouterOS.guest_usage` reads guests (hotspot active entries for click-through, else bound DHCP leases) and the guest bridge's byte counters; `record` keeps one row per network, router and hour in `guest_usage` (peak and summed guests, bytes as differences of the raw counters - a lower counter means the router restarted), pruned after 400 days; read by the Guest Wi-Fi widget, the network's Usage card and the Guest Wi-Fi usage report |
| (UniFi-only guest networks) | A guest network with `gateway = 'unifi'` has no MikroTik: `_unifi_sync` passes the subnet, DHCP range and DNS (`cfg["gw"]`) and `Ubnt.guest_ssid` makes a GATEWAY-managed network on each chosen site through the Network integration API (isolated, `internetAccessEnabled`, in the site's `Hotspot` firewall zone when there is one; a VLAN another network already uses is refused, never taken over) plus the guest SSID; the network is always TikManager's (`made_network`), so removal deletes both. Usage readings count the site's clients whose address is in the guest subnet (`guest_clients`; UniFi's API has no per-client bytes) under `device_id = 'u:<site>'` |
| `collectors.py` | Admin > Collectors: per-client Windows agents (`agent/agent.ps1`, scheduled task as SYSTEM, bearer key stored as a SHA-256 hash). The agent pulls `/api/collector/config`, sweeps (ping / ARP / reverse DNS / SNMP) and posts `/api/collector/report` -> `Ipam.ingest`. Optional (agent 1.3.0+, which updates itself from `agent_latest_version()`): Microsoft DHCP (DhcpServer cmdlets) -> `Ipam.ingest_dhcp` (scopes = subnets with pool use, reservations, leases) and Active Directory (.NET, computer account, no users) -> `Ipam.ingest_ad` (site subnets); the cleaned last read is kept in `collectors.dhcp_data` / `ad_data` with `dhcp_findings` / `ad_findings` (unsupported Windows, stale computer accounts, one DC, full scopes, failover) |
| `mcpserver.py` | Read-only MCP server at `POST /api/v1/mcp` (Streamable HTTP, JSON responses, stateless, batches accepted): `initialize` / `ping` / `tools/list` / `tools/call`. Auth = an API key with the `mcp` scope (`api_key()` in `server.py`, shared with `/api/v1`); each tool in `TOOLS` also needs its own read scope and is hidden without it. Tools are SELECTs only (fleet summary, clients, routers, router details, events, alerts, backups, RouterOS versions, IPAM address search, subnets). A request with a foreign `Origin` is refused; the server's instructions tell assistants that device-supplied text is data |
| `credexpiry.py` | Admin > Keys & expiry: every key/secret TikManager holds for other services (fingerprinted, never stored twice or shown) with made / expires dates - read once a day from GitHub, Cloudflare, Azure SAS and Microsoft Graph where they can say, otherwise entered; feeds the `credential` alert |
| `maptiles.py` | Street-map squares for the Locations globe: fetched from OpenStreetMap (or an admin-chosen HTTPS tile service on a public address) and cached in `data/maptiles` for 30 days (trimmed past 400 MB), so the browser only loads from TikManager; only z/x/y leave the server |
| `webauthn.py` | passkeys (WebAuthn): minimal CBOR decoder, COSE keys (ES256 / EdDSA / RS256) via python3-cryptography, one-time 5-minute challenges, checks origin = public URL, RP ID hash, user present + verified, signature and sign counter; table `passkeys` keeps only public keys |
| `entra.py` | Microsoft Entra OIDC sign-in (PKCE) for technicians |
| `adoption.py` | the RouterOS scripts routers run to join |
| `wg.py` | adds / removes WireGuard peers on wg0 |
| `routeros.py` | REST client for routers (and `SimRouter`, the dev-mode simulator) |
| `poller.py` | polls every adopted router each minute; metrics, events, VPN inventory |
| `backups.py` + `vault.py` | nightly `/export show-sensitive`, deduplicated, gzip + AES-256-GCM |
| `restore.py` | puts sections of a backup back on its router (firewall, NAT, address lists, DHCP, DNS static): removes what's there and re-adds the backup's entries, never TikManager's own or dynamic ones; undo script + scheduler armed first, Keep within 5 min |
| `upgrades.py` | RouterOS / RouterBOARD upgrade jobs (backup first, wait for reboot) |
| `tasks.py` | script library, groups, scheduled script runs and firmware updates |
| `firewall.py` | filter / NAT rule and address-list changes, tested like Safe Mode: undo script + scheduler on the router, Keep / Undo, locked rules |
| `vpn.py` / `vpninv.py` | site-to-site WireGuard VPNs it builds / VPNs already on routers (read-only) |
| `healthdash.py` | Performance & Security dashboard: findings per router from status, metrics, link events, health, security checks, backups and the 15-minute inventory |
| `remoteaccess.py` | remote access per router: WireGuard for Windows etc. into a router (`RA_IFACE` "tikmanager-ra", everything tagged `RA_TAG`); client key pairs made here, the config downloadable once |
| `integrations.py` | ConnectWise PSA (client import) and IT Glue (router documentation) |
| `branding.py`, `thumbs.py` | branding settings; router product pictures from mikrotik.com |
| `ports.py` | Ports tab: port diagram / VLAN grids from bridge + VLAN tables, VLAN changes planned as RouterOS commands, applied with an on-router undo script (Keep within 5 min) |
| `routerlogs.py` | every router log line (from secevents' syslog listener): batched store, Logs page queries, log alert rules |
| `webhooks.py` | alert webhooks: Slack / Discord / ntfy / JSON / custom templates, HMAC signing, public-HTTPS-only URLs (encrypted at rest) |
| `autoblock.py` | auto-block: router sign-in failures per address across the fleet -> `tikmanager-blocklist` on every router (timeout); `autoblock`, `autoblock_push` tables |
| `rossec.py` | RouterOS security: MikroTik changelogs (security releases, release notes) and NVD CVEs per router; `sec_*` / `cve_*` device columns |
| `lifecycle.py` | router age (factory firmware's release date) and discontinued models (mikrotik.com product page); `lc_*` device columns |
| `version.py`, `updates.py` | the running version; hourly new-release check and the "Upgrade now" request |
| `deploy/` | `get.sh` (download the newest release on the server and install it), installer `install.sh`, read-only server security check `check.sh`, `update.sh` (install copied code), `self-update.sh` + `tikmanager-update.*` (root updater), `tikmanager-authlog.*` + `collect-auth.py` (this server's sign-in attempts, as root, every 5 min), `tikmanager-check.*` (runs `check.sh` as root daily / on request / after upgrades and writes results the app reads), Caddy and systemd files |
| `scriptlib.py` | community script library on GitHub: listing / import (no account), share as a pull request (token), danger + secret scans |
| `mailer.py` | sending email: Microsoft Graph (client credentials, sendMail) or SMTP (STARTTLS / TLS); address validation, 200 an hour |
| `alerts.py` | alerts: checks every minute, opens / closes ConnectWise tickets and posts Teams cards (via `integrations.py`) |
| `wgport.py` | moving the WireGuard port: root helper `deploy/wg-port.sh` (via `tikmanager-wgport.*`) switches wg0 + ufw; a UDP relay keeps the old port working; routers switched over their tunnels |
| `winbox.py` | Winbox relay: on-demand, address-locked, time-limited ports (40000-40049) relayed to routers' Winbox over their tunnels (asyncio, no IP forwarding) |
| `ubnt.py` | UniFi (unifi.ui.com Site Manager API) and UISP (NMS API v2.1) connections in `net_accounts` (MSP account, or one client's own); sites / devices synced every 10 min into `net_sites` / `net_devices`, sites assigned to clients; per-site offline alerts. Secrets sealed (`netacct:<id>`); a UISP self-signed certificate is pinned by SHA-256 |
| `engenius.py` | EnGenius Cloud (REST API v2) as a third kind of connection for `ubnt.py`: organizations, networks and devices with their licenses, read-only; the key goes only to EnGenius's API address (redirects aren't followed) |
| `offsite.py` | off-site backup to FTPS / FTP / WebDAV: full (DB snapshot + master key + settings + branding) or scripts, encrypted with a passphrase (scrypt + AES-GCM); `tools/tmbak.py` opens it |
| `reachability.py` | connectivity test from the internet: DNS, TCP 443/80 open and 22/app port closed (check-host.net), WireGuard via routers online |
| `observatory.py` | weekly Mozilla HTTP Observatory grade of the public URL (only the host name is sent) |
| `secevents.py` | the Security page: sign-in events from TikManager, the Ubuntu server (`deploy/collect-auth.py`, root, every 5 min) and router logs (UDP syslog on the tunnel address) |
| `discovered.py` | the Discovered page: MikroTik neighbours (stored by the poller every 15 min) that match no router TikManager has |
| `topology.py` | the network map behind a router: Internet, networks, switches / APs, device groups, routes (from `RouterOS.topology()`) |
| `tools/build_map.py` | rebuilds the built-in map data (`static/map/*.json`) from public-domain sources - run by hand, never by the server |
| `static/` | the single-page web app (`app.js`), the geographic map (`geomap.js`, drawn on a canvas from `map/*.json`), sign-in, invite and first-run pages, `theme.js` (each person's colour theme and light/dark mode, applied before the page draws), built-in logo (`wordmark.svg`) and icon (`logo.svg`) |

## Accounts and tenants

- **Organizations** = clients. Every device, backup, event and run belongs to one; every query a client user can make
  is scoped to their organization server-side (`org_scope`, `device_for`).
- **Technicians** sign in with Microsoft Entra (your tenant only; guest accounts are refused); who may sign in (email
  domains) and who becomes an admin are set on Admin > Settings. Each technician is bound to Microsoft's permanent user
  ID at first sign-in, so a renamed or reused email address doesn't inherit someone else's account (Admin >
  Technicians > Reset sign-in unlinks it). Roles: admin / tech / read-only. A password + authenticator account (the first
  administrator, created by the one-time setup link) works without Microsoft.
- **Passkeys** (`webauthn.py`): any password account may add passkeys (account menu > Passkeys) and then sign in with one
  instead of password + TOTP - user verification (PIN / biometric) is required and the passkey is bound to the public
  URL's host, so it is phishing-resistant MFA by itself. Reset MFA and a switch to SSO delete the person's passkeys.
- **Client users** are invited by email link; password (14+ characters, scrypt) and **mandatory TOTP**. Roles: client
  admin / viewer. Clients see their routers, backups' existence and events, but never configurations or secrets, and
  can't change routers - except where a TikManager administrator turns on, per client (Clients page), **Winbox**
  (off / read-only / full router login) and/or **site-to-site VPNs** for that client's admins. Both stay inside the
  client's own organization (`require_winbox`, `require_vpn`, `vpn_for`, and VPN validation of every router's client);
  viewers never get them, client admins can't change a router's Winbox service, and turning Winbox off closes the
  client's open sessions.
- **View as**: an administrator's session can point at a client user (`sessions.as_user_id`); `Sessions.get` then
  returns that user's kind / role / organization, so every check runs exactly as for them. While it's set, every POST
  except Stop and Sign out is refused (look-only), and start / stop are audit-logged under the administrator.

## Security controls

- Caddy: automatic TLS, HTTP->HTTPS, HSTS, body/header limits, timeouts. App binds to 127.0.0.1 and trusts
  X-Forwarded-For only from Caddy.
- Sessions: random token (only its hash stored), HttpOnly, Secure, SameSite=Lax, 10 h absolute / 60 min idle; CSRF token
  header and Origin check on every state-changing request; strict Content-Security-Policy (no inline script or style
  attributes - widths are set from JS).
- Sign-in rate limiting and lockout (the lock covers the authenticator-code step; three wrong codes end the sign-in);
  dev sign-in only for requests made directly on the machine itself, never through Caddy; audit log of every sign-in and change (secrets are never logged - only which
  setting changed).
- Secrets: router API passwords are derived from the master key (`/etc/tikmanager/master.key`, root:tikmanager 0640)
  and never stored; stored router configurations, integration keys and the Microsoft client secret are AES-256-GCM
  encrypted with keys derived from it. A copy of the database alone reveals no credentials.
- Router-side: the `tikmanager` user only accepts logins from the controller's tunnel address; management services are
  reachable only through the tunnel.
- VM: unattended security upgrades, ufw (443/tcp + 51820/udp from anywhere, SSH from the LAN only), fail2ban.
- Updates: the service user can only *request* a version; the root updater decides where code comes from (root-owned
  settings file) and installs only a verified release tag (see "Versions and updates").

## Not built yet (ideas)

Syslog collection and search, remote WebFig/Winbox through the controller, RouterOS 6 support (no WireGuard), PSA
ticket creation for alerts.
