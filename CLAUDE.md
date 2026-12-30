# TikManager - notes for working on this code (Claude Code and humans)

Self-hosted MikroTik RouterOS 7 controller for MSPs. Read [README.md](README.md) (install, features) and
[ARCHITECTURE.md](ARCHITECTURE.md) (modules, data flow, security model) first.

## Run and test

```
set TM_DEV=1
set TM_PORT=8801
set TM_PUBLIC_URL=http://localhost:8801
python server.py
```
Open http://localhost:8801, **Dev sign-in**. `TM_DEV=1` replaces real routers with `routeros.SimRouter` (and demo
data for integrations), so every page works without hardware. Data lives in `./data/` - delete it for a clean start.
To test the first-run flow: also set `TM_SETUP_TOKEN=<anything 20+ chars>` and a fresh `TM_DATA` folder, then open
`/setup/<token>`.

There is no test suite; verify changes by:
1. `python -m py_compile *.py` (syntax),
2. running the dev server and exercising the page/endpoint in a browser (check the console for errors),
3. for logic that's hard to reach in the UI, a short Python script against a temp `DB(...)` and `SimRouter` objects.

Shipping changes: release a new version (below) and upgrade with Admin > Settings > Upgrade now. To try unreleased code
on a server: `deploy/push.ps1 -VM user@host` (Windows) or copy the folder and `sudo bash deploy/update.sh`.

## Ground rules (keep these - they're what makes it safe to expose to the internet)

- **Standard library only** on the server (plus `python3-cryptography`, used by `vault.py`). No pip packages, no npm,
  no build step. The front end is plain JS in `static/`.
- **Strict CSP**: no inline `<script>`, no `onclick=` attributes, no inline `style="..."` attributes in markup the app
  generates (set sizes with `el.style.x = ...` from JS, or CSS classes). Load nothing from other origins.
- **Escape everything** inserted into HTML with `esc()` (`static/app.js`). Never build HTML from unescaped data.
- **Every state-changing request is a POST** made with `post()` (it sends the CSRF header). Server side, everything after
  the unauthenticated routes in `route_post` goes through `check_csrf`.
- **Authorization on every endpoint**: `self.require(tech=..., write=..., admin=...)`; client users only ever see their
  own organization - use `self.org_scope(...)` for list queries and `self.device_for(s, id)` for a single router.
  Configurations, secrets, scripts, VPNs and upgrades are technician-only - except Winbox sessions and site-to-site VPNs,
  which a TikManager administrator can turn on per client for that client's **admins** (`orgs.client_winbox` /
  `client_vpn`; enforced by `require_winbox()` / `require_vpn()` / `vpn_for()` in `server.py` - use them, never `tech=True`
  alone, on Winbox and VPN endpoints).
- **Secrets never stored in plain text**: router passwords are derived (`security.derive(KEY, purpose)`); anything else
  secret is sealed with the vault (`backups.vault.seal(data, context)`), and APIs return only "saved: yes/no", never the
  value. Never log secrets; audit-log only *which* setting changed.
- **Audit**: `db.audit(user, action, target, ip, detail=..., org_id=...)` for every change a person makes;
  `db.event(device_id, org_id, kind, detail)` for things that happen to a router.
- **Database**: use `db.q` / `db.one` / `db.run` (one shared connection under a lock - don't open your own connections).
  New table: add it to `SCHEMA` in `db.py`. New column on an existing table: add it to `SCHEMA` *and* to the column list
  in `DB.migrate()` so existing databases get it.
- **Routers**: talk to them through `RouterOS` (REST over the tunnel). Anything you add there needs a matching method on
  `SimRouter` so dev mode keeps working. Read-only inventory reads whitelist fields (see `RouterOS.INVENTORY`) so
  passwords/keys are never pulled into TikManager. Things TikManager creates on a router carry a comment tag
  (`TikManager`, `TikManager VPN`) so they can be removed exactly.
- **Background work**: long jobs run in daemon threads (see `poller.py`, `backups.py`, `upgrades.py`, `tasks.py`) and
  never let one failing router stop the loop (catch `RouterError` per router).
- **Settings**: things an administrator should change go on Admin > Settings (`appsettings.py` FIELDS + the form in
  `adminSystem()` in `static/app.js`), not in code. Only bootstrap values (public address, data folder, port, keys) live
  in the settings file (`.env.example` lists them). Branding (company name, logo, colours) is `branding.py`.

## Where to change common things

| Want to... | Look at |
|---|---|
| Add a page / tab in the web app | `static/app.js` (`VIEWS`, `go()`), `static/index.html` nav |
| Add an API | `server.py` `route_get` / `route_post` |
| Poll something new from routers | `routeros.RouterOS.status()` (+ `SimRouter.status()`), `poller.poll_one` |
| Change what the adoption script does | `adoption.py` (it runs on every re-run - keep it idempotent) |
| Add an admin setting | `appsettings.py` FIELDS + `adminSystem()` |
| Add an integration | `integrations.py` + Admin > Integrations in `app.js` |
| Firewall / NAT editing (fields, locked rules, undo timer) | `firewall.py` (`FIELDS`, `ACTIONS`, `protected()`, `restore_script()`), `RouterOS.fw_*` / `undo_*` (+ `SimRouter`), `loadFirewall()` / `fwDialog()` in `app.js` |
| Community script library (danger / secret patterns, sharing) | `scriptlib.py` (`DANGER`, `SECRETS`, `share()`), `libraryDialog()` / `shareDialog()` in `app.js`; library repo `astukestarr/routeros-scripts` |
| Wireless tab (radios, links, AP clients) | `RouterOS.wireless()` / `SimRouter.wireless()`, `/api/devices/{id}/wireless`, `loadWireless()` in `app.js` |
| Internet links (ISP / WAN / LTE state) | `Poller.isp_links/track_isp`, `isp` alert kind, `ispCard/ispSettings` in `app.js` |
| Hardware health (sensors, SFP) | `RouterOS.health()`, `health_metrics` table, `/api/devices/{id}/health`, `hwCard()` in `app.js` |
| Sidebar / navigation | `NAV`, `renderNav`, `navActive`, `refreshNavCounts` in `app.js`; device kinds in `devkind.py` |
| Ports and VLANs | `ports.py` (`build`, `plan`, `undo_script`, `apply/keep/undo`), `RouterOS.port_data/br_*`, `portsTab/portEditor/ptChange` in `app.js` |
| Restoring a backup to its router (sections, automatic undo) | `restore.py` (`SECTIONS`, `parse` = export text -> per-menu add lines, `build_script`, `Restore.review/apply/keep/undo`), `RouterOS.section_export` / `section_count` (+ `SimRouter`), `/api/devices/<id>/restore/*`, `rsDialog` / `rsPendingBox` in `app.js` |
| Passkeys (sign-in without password + code) | `webauthn.py` (`Passkeys.register_options/register/login_options/login`, `cbor_decode`, `cose_to_key`), table `passkeys`, `passkey_user()` / `login_passkey()` + `/api/me/passkeys*` / `/api/login/passkey*` in `server.py`, `static/passkey.js` (browser side), `passkeysDialog()` in `app.js`, the button in `login.html` / `login.js` |
| Router logs and log alert rules | `routerlogs.py` (`parse`, `query`, `conditions`), `logsPage/logViewer/logRulesCard` in `app.js` |
| Webhooks (alert destinations) | `webhooks.py` (`build`, `send_all`, `check_url`), `alerts._hooks`, `webhooksCard/webhookDialog` in `app.js` |
| ISPs & outages | `isp.py` (`detect`, `summary`, `hint`, `refresh_radar`), `wg.endpoints()`, `geoip.lookup3`, `isp_outage` in `alerts.py`, `ispsPage()` in `app.js` |
| Critical checks | `checks.py` (`Checks.save` / `applies` / `run_once` / `status` / `down`), `ping_check` in `routeros.py`, `critical` in `alerts.py`, `checksPage()` / `routerChecks()` / `checkEditor()` in `app.js` |
| Technician roles & permissions | `roles.py` (`PERMS`, `RULES` path->permission, `Roles`), `require(perm=)` / `can()` in `server.py`, `can()` / `adminTechs()` in `app.js` |
| Message Center (the bell) | `messages.py` (`sync_releases`, `list`, `ack`, `post`), `bellPop()` / `messagesPage()` in `app.js` |
| App install (PWA) | `/manifest.webmanifest` in `server.py`, icons from `deploy/make_icons.py`, head tags in `index.html` / `login.html` |
| Dashboard boards | `dashboards.py` (`network`, `security`, `maintenance`), `dashboard(board)` / `dash*` / `bindTiles()` in `app.js` |
| Flows pilot (IPFIX) | `flows.py` (`Parser`, `Flows.add` / `flush` / `query` / `_blocked`, `enable` / `disable`), `traffic_flow*` in `routeros.py`, `flowsTab()` in `app.js` |
| Region blocking (countries per client) + known bad networks | `threatlists.py` (Spamhaus DROP + FireHOL Level 1), `geoip.py` (IPinfo Lite -> merged per-country lists), `regionblock.py` (`policies`, `effective`, `protected`, `target`, `sync_router`, `_ensure_rules`, `remove`), `cpu_load` / `geo_boot_guard` in `routeros.py`, `regionCard()` in `app.js` |
| Auto-block (fleet-wide blocklist) | `autoblock.py` (`candidates`, `block`, `release` + `_remove_everywhere`, `push`, `add_rule`, `blocks`), `autoBlockCard()` / `secBlocks()` in `app.js` |
| Unblock on this server (fail2ban) | `f2b.py`, `deploy/f2b-unban.sh` + `tikmanager-unban.path/.service` (root; installed by `install.sh` / `update.sh`), `/api/security/unban` |
| RouterOS security (CVEs, security releases, What's new) | `rossec.py` (`security_items`, `releases_between`, `cves_for`), `secState/secCard/notesDialog/rosSecCard` in `app.js` |
| Router lifecycle (age, discontinued, replacements) | `lifecycle.py` (`REPLACEMENTS`, overrides in setting `lifecycle_suggest`), `lcYears/lcMade/lcFlag/lcSuggest/lifecycleCard/lcAdminCard` in `app.js` |
| Performance & Security dashboard | `healthdash.py` (`build`, `exposure`, `CATEGORIES`), extra fields in `RouterOS.INVENTORY`, `/api/health-dash`, `healthPage()` in `app.js` |
| What's new tour (slides, screenshots, acknowledgement) | `whatsnew.py`, `static/whatsnew/*.jpg`, `/api/whats-new` (+ `/seen`), `whatsNew()` in `app.js`; stored in `users.prefs.whatsnew` |
| Compliance (frameworks, client report) | `compliance.py` (`CHECKS`, `FRAMEWORKS`, `evaluate`, `scorecard`, `report_html/csv`), `/api/compliance*`, `compliancePage()` in `app.js`, `static/report.css` + `report.js` |
| Accepted findings (exceptions) | `exceptions` table, `exceptions_map()` + `/api/exceptions` in `server.py`; keys `hd:<dashboard title>` / `cc:<check id>`; `compliance.HD` / `ITEM_HD` map them onto checks |
| HTTPS management connection | `RouterOS(tls_port=...)` + `_req` fallback (`NoConnection` only), `https_setup/test/revert` (+ `SimRouter`), `Poller.client/_tls_fallback`, `switch_https()` + `/api/devices/<id>/mgmt-https` in `server.py`, `devices.api_tls_port/api_tls_fp` |
| One-click security fixes (e.g. `discovery_lan` = neighbor discovery only on the LAN, `discovery_everywhere`) | `healthdash.FIXES` / `fix_request` / `fix_retry`, `/api/health-dash/fix` (background job, `FIX_JOBS`), `fixJobBox()` in `app.js` |
| Remote access (WireGuard for Windows into a router) | `remoteaccess.py` (`RemoteAccess.setup/add_user/download/revoke/remove`, `keypair`), `RouterOS.ra_*`, `raTab()` in `app.js` |
| API keys (expiry, allowed addresses, new-address alerts) | `apikeys.py` (`create/update` `expires_days` / `allow_ips`, `verify` -> `KeyRefused`, `flagged`), `api_key` in `alerts.py`, `adminApi()` / `akDialog()` in `app.js` |
| Keys & expiry (keys TikManager uses elsewhere) | `credexpiry.py` (`INTEGRATION_SECRETS`, `_present`, `_read` = GitHub / Cloudflare / Azure SAS / Entra Graph, `set_manual`, `expiring`; `check_use` / `used_elsewhere` = Entra sign-in log addresses), table `cred_dates`, `credential` in `alerts.py`, `/api/admin/credentials*`, `adminKeys()` / `credDialog()` in `app.js` |
| Log forwarding wizard (router logs to a client's SIEM / MDR) | `logforward.py` (`PRODUCTS`, `FORMATS`, `GROUPS` = topics, `ident_for`, `LogForwards.save/apply/disable/test/sweep`), table `log_forwards`, `RouterOS.logfwd_apply/clear/test` (+ `SimRouter`), `/api/log-forwards*`, `logFwdView` / `logFwdForm` / `logFwdStatus` in `app.js`; per router: `RouterOS.logging_overview` / `set_memory_lines`, `/api/devices/<id>/logging?full=1` (+ `/memory`), `/api/log-forwards/<id>/add-router` / `drop-router`, `logSetup()` on the router's Logs tab |
| Connections inventory (every outbound / inbound connection, with findings) | `endpoints.py` (`build`, `PUBLIC`, `_key_findings` from credexpiry), `/api/admin/connections`, `adminConnections()` in `app.js` - add new outbound connections here when you add an integration |
| Prometheus metrics / Zabbix template | `metrics.py` (`render` - add new series there, labels keyed by `device_id`; `zabbix_template`), scope `metrics` in `apikeys.SCOPES`, `/api/v1/metrics` + `/api/admin/zabbix-template` in `server.py` (imported as `prom`), the Prometheus & Zabbix card in `adminApi()` in `app.js` |
| Collectors (Windows agent: sweep, SNMP, Microsoft DHCP, Active Directory) | `agent/agent.ps1` (`$AgentVersion`; `Update-Agent`, `Read-Dhcp`, `Read-AD`), `agent/install-collector.ps1`, `collectors.py` (`config_for`, `clean_dhcp` / `clean_ad` = what's kept, `dhcp_findings` / `ad_findings`, `OS_ENDED`, `directory`), `Ipam.ingest` / `ingest_dhcp` / `ingest_ad`, `route_collector` in `server.py` (report body up to 16 MB), `adminCollectors` / `colDialog` / `colDirectory` in `app.js` |
| MCP server for AI assistants (read-only tools) | `mcpserver.py` (`TOOLS` = name, scope, inputSchema; `Mcp.handle`; one `t_<name>` method per tool - SELECTs only, never a router call or a change), scope `mcp` in `apikeys.SCOPES`, `mcp_post()` / `api_key()` in `server.py`, the AI assistants card in `adminApi()` in `app.js` |
| Guest networks, splash page designer, Front desk (letting consoles / TVs through) | `guestnet.py` (`GuestNets.validate/save/cfg/apply/remove/sweep`, `render` / `preview` = the splash page, `hosts` / `add_pass` / `drop_pass`, `maker`), tables `guest_networks` / `guest_passes`, `RouterOS.guest_apply` / `guest_clear` / `_guest_pages` / `guest_hosts` / `guest_bypass` / `guest_unbypass` (+ `SimRouter`), `Ubnt.guest_ssid` / `guest_ssid_remove` / `UnifiClient.send` (UniFi SSIDs on the guest VLAN), `/api/guest-networks*`, `/api/front-desk*` and the unauthenticated `/guest-pages/...` in `server.py`, client permission `frontdesk` in `roles.py`, `guestNetView` / `gnForm` / `gnStatus` / `frontDeskPage` in `app.js` |
| Scheduled guest Wi-Fi password changes | `guestnet.py` (`new_password` / `WORDS`, `GuestNets.rotate` / `_notify` / `rotate_due`, columns `rotate*` on `guest_networks`; times from `reportsched.next_run`), `/api/guest-networks/<id>/rotate`, the `gnRot*` fields in `gnForm` and the Password changes line in `gnStatus` in `app.js` |
| Guest Wi-Fi usage (guests now, traffic, dashboard widget, report) | `guestnet.py` (`GuestNets.sample` / `record` / `usage`, `KEEP_DAYS`), table `guest_usage`, `RouterOS.guest_usage` (+ `SimRouter`), `/api/guest-networks/usage` + `/api/guest-networks/<id>/usage` in `server.py`, `_guestwifi` in `reports.py`, `guest-wifi` in `WIDGETS` + `guestWifiCard` / `guSpark` and the `guUse` card in `gnStatus` in `app.js` |
| UniFi-only guest networks (a UniFi gateway runs it, no MikroTik) | column `gateway` on `guest_networks` (`mikrotik` / `unifi`; `validate` forces no router Wi-Fi, splash page, speed limits or routers for `unifi`), `cfg["gw"]` in `GuestNets._unifi_sync`, `Ubnt._gateway_net` / `guest_ssid` (gateway-managed network, Hotspot zone, refuses a VLAN another network uses) / `guest_clients` (guests by address) in `ubnt.py`, the `u:<site>` readings in `GuestNets.sample`, `gnGw` / `uni` in `gnForm` / `gnStatus` in `app.js` |
| Signed releases (servers install only releases signed with the maintainer's key) | `deploy/release-signers` (trusted keys, OpenSSH allowed-signers format; the same keys in `deploy/get.sh`), the `NEED_SIG` / `ssh-keygen -Y verify` block in `deploy/self-update.sh` (`MIN_SIGNED`), `MIN_SIGNED` / `_signed` / `awaiting_signature` in `updates.py`, `tools/sign_release.py` (run by the maintainer: compares GitHub's file with the tag via `git cat-file`, signs, uploads the `.sig`) |
| Printable guest Wi-Fi sign (QR code to join) | `GuestNets.sign` (`LAYOUTS`) in `guestnet.py`, `qrgen.py` (`encode` / `svg` / `wifi`), `/api/guest-networks/<id>/sign` in `server.py` (Front desk staff or technicians with `config`; audit-logged), `static/sign.css`, `signDialog()` in `app.js` |
| Splash page library (built-in designs, community designs, sharing) | `splashlib.py` (`BUILTIN`, `SplashLibrary.listing/share`, `scan`), `guestnet.clean_splash`, `ScriptLibrary.open_pr` / `me` in `scriptlib.py`, `/api/splash-library*` in `server.py`, `splashPicker` / `splashShare` in `app.js`; files live in `splash/` of the community library repo |
| Scanner access (ConnectSecure reading routers over REST) | `scanaccess.py` (`ScanAccess.validate/save/apply/remove/sweep`, `PRODUCTS`), table `scan_access`, `RouterOS.scan_apply` / `scan_clear` (`SCAN_TAG`, `SCAN_GROUP`; + `SimRouter`), `/api/scan-access*` in `server.py`, `scanAccessView` / `saDialog` / `saPassword` in `app.js`, the inbound entry in `endpoints.py` |
| Send email | `mailer.Mailer.send()` (`attachments=[(name, bytes, type)]`) (`server.mailer`, `alerts.mailer`); settings in `integrations.py` FIELDS "mail" |
| EnGenius Cloud (read-only: networks, devices, licenses) | `engenius.py` (`EngeniusClient.fetch` / `_device` = the fields taken, `LISTS`, `_demo`), connection kind `engenius` in `ubnt.KINDS` (same tables, sync and pages as UniFi / UISP), `Ubnt.license_conditions` = the `net_license` alert, `uLicense` in `app.js` |
| UniFi / UISP connections, sites, devices | `ubnt.py` (`UnifiClient`, `UispClient`, `Ubnt.sync_account/sites/conditions`), `/api/net/*` and `/api/unifi*` in `server.py`, `unifiPage()` / `wireNetAccounts()` in `app.js` |
| Alerts (kinds, thresholds, tickets, Teams, email) | `alerts.py` (`KINDS`, `conditions()`, `notify_open/resolved()`), `Integrations.cw_ticket/cw_close/teams_post`, `alertsPage()` in `app.js` |
| WireGuard port (move, relay, helper) | `wgport.py`, `deploy/wg-port.sh` + `tikmanager-wgport.*`, `RouterOS.set_controller_port`, `devices.wg_port`, `wgPortCard()` in `app.js`; installer `--wg-port` |
| Winbox relay (sessions, ports, router Winbox fix) | `winbox.py`, `RouterOS.winbox_service/winbox_allow` (+ `SimRouter`), `winbox_allows_tikmanager()` + `/api/devices/<id>/winbox*` in `server.py`, `loadWinbox()` in `app.js`; `TM_WINBOX_PORTS` |
| Off-site backup / restore | `offsite.py` (`build()`, `encrypt()`, destinations), `tools/tmbak.py`, `offsiteCard()` in `app.js`; README "Off-site backup and restoring" |
| Connectivity test (outside-in ports) | `reachability.py`, `reachBox()` + `SEC_FIXES.net_*` in `app.js` |
| Website security grade (Mozilla Observatory) | `observatory.py`, `obsBox()` in `app.js`; `TM_OBSERVATORY` |
| Security page (events, flags, router log parsing) | `secevents.py` (`parse_router()`, `summary()`), `deploy/collect-auth.py` (Ubuntu side), `secev.record(...)` calls in `server.py`, `securityPage()` in `app.js` |
| Discovered page (which neighbours count as new, internet-side ones, ignored devices) | `discovered.py` (`known_sets()` / `match()`, `public()` + the `wan` links = `internet`; setting `discovered_ignore` via `/api/discovered/ignore`), `RouterOS.mikrotik_neighbors()` (+ `SimRouter`), poller (every `INVENTORY_SECONDS`), `discoveredPage()` in `app.js` |
| Server hardening check | `deploy/check.sh` (read-only; keep it in step with `install.sh`; `--json` for the app), `tikmanager-check.*` units, `Updates.security()`, `securityBox()` + `SEC_FIXES` (How to fix, by check ID) in `app.js`; README "Fixing server security findings" |
| BGP / OSPF / Route Filter wizards (experimental) | `routingrules.py` (checks the form, makes the objects and filter rules, `try_route`), `routingbuild.py` (`RoutingBuilds.preview/apply/disable/check`, undo timer, `sweep` = routers still to clean up), table `routing_builds`, `RouterOS.rt_*` (+ `SimRouter`), `rwView` / `rwForm` in `static/routing.js` |
| BGP / OSPF neighbor state and alerts | `Poller.track_bgp` / `track_ospf` / `_drops` / `forget_ospf` (`devices.bgp_state` / `ospf_state`), `RouterOS.ospf_neighbors` (+ `SimRouter`), `bgp` / `ospf` in `alerts.py`, `bgpCard` / `ospfWatch` in `app.js` |
| DNS Checker | `dnscheck.py` (`PUBLIC` = the public resolvers by country, `candidates`, `rank`, `findings`, `always_servers` + `DnsCheck.always` / `save_always` = the saved list (setting `dns_always`), `DnsCheck._measure` / `_place` = map via a short traceroute), `RouterOS.dns_config` / `dns_time` (+ `SimRouter.SIM_DNS`), `/api/diag/dnscheck` + `/api/diag/dns-always`, `diagDnsForm` / `dnsAlways` / `diagDnsPage` / `dnsStops` in `static/routing.js` |
| BGP Config Checker | `bgpcheck.py` (`gather`, `check`; `parse_rule` / `Follow` = which way a network takes through a filter chain), `diagBgpReport` in `static/routing.js` |
| Traceroute on the globe | `traceroute.py` (`Places.from_name`, `locate`, `analyze`, `options` = form choices, `compare` = against the last run, `Tracer`), `RouterOS.traceroute` / `trace_options` (+ `SimRouter`), `/api/diag/trace-options`, `diagTracePage` / `traceStops` / `traceChart` / `traceCompare` in `static/routing.js`, `Globe.picture`, `static/globe.js`; map data `static/map/world.json` + `codes.json` (rebuild with `tools/build_world.py`) |
| Network map (what's shown, device recognition) | `topology.py` (`OUI` / `NAMES` decide device kinds), `RouterOS.topology()` (+ `SimRouter.topology()`), `loadTopology()` in `app.js` |
| IPAM floors, floor plans, doors, building outlines, campus site plans, links, rear-mounted gear | `ipam.py` (`building_plan`, `_check_doors` / `_check_entrances`, `site_plan`, `_check_outline` / `_in_polygon`, `_room_floor`, `tree_links`, `_check_free`), `static/floorplan.js` (2D floor plan editor), `static/siteplan.js` (2D site plan editor), `static/ipamscene.js` (`bldgLayout`, `siteLayout`, `sceneLocation`, `sceneBuilding`, `openPlan` / `openSite`, `drawRack`), `rackElevation` in `static/ipam.js` |
| Walls on floor plans, and drawing them from a picture | `static/wallscan.js` (`scan` = walls / doors / windows from pixels, `spaceAt`, `outline`; runs in the browser, the picture is never sent), `loadPicture` / `useScan` / `wallSide` / `putIn` / `roomFrom` in `static/floorplan.js`, `ipam_buildings.walls` + `Ipam._check_walls`, `drawWalls` / `openTo` in `static/ipamscene.js` |
| Equipment outside racks (cameras, ONTs, panels, gates ...), shapes from OpenStreetMap | `static/fixtures.js` (kinds + the Equipment tool both plan editors share), `static/uigear.js` (Ubiquiti names; rebuild with `tools/build_uigear.py`), `ipam.py` (`_check_fixtures`, table `ipam_fixtures`), `drawFixture` in `static/ipamscene.js`, `osmshapes.py` + `mapSide` / `shapeOf` in `static/siteplan.js` |
| IPAM custom fields, per-IP history, IPAM alerts, scheduled sync, "Start in IPAM" | `ipam.py` (`field_save` / `_custom`, tables `ipam_fields` / `ipam_history` with `_hist` / `_hist_live` (`auto` = seen by discovery), `conditions` = `ipam_full` / `ipam_new` alerts, `auto_loop`), `settingsDialog` / `customInputs` / `historyBox` / `homeToggle` in `static/ipam.js`, `prefs.home` in `user_prefs()` + the redirect at the end of `init()` in `app.js` |
| IP address requests (ask / approve / turn down) | `ipamreq.py` (`IpRequests.create/approve/reject/cancel`, `_free` / `_next_free` also skip addresses promised to open requests), table `ipam_requests`, `/api/ipam/requests*` (`ipam_req_post` in `server.py`: asking needs only IPAM view access, deciding needs the `ipam` permission), `showRequests` / `requestDialog` / `approveDialog` / `rejectDialog` in `static/ipam.js` |
| Reports (PDF / Excel / CSV) | `reports.py` (`REPORTS`, `period`, `Reports._<id>` per report, `availability`, `render`, `preview`), `pdfgen.py` (report dict -> PDF; `PDF_MAX_ROWS`), `xlsxgen.py` (report dict -> .xlsx), `/api/reports*` in `server.py` (clients: their own organization; `changes` = administrators), `reportsPage()` in `app.js` |
| Scheduled report emails | `reportsched.py` (`ReportSchedules.save/send/run_due`, `next_run`), table `report_schedules`, `/api/reports/schedules*` (`schedule_post` in `server.py`; needs the `clients` permission), `schedCard` / `schedDialog` in `app.js`; attachments: `Mailer.send(attachments=...)` / `attach_limit()` |
| IPAM scanning from routers (ip-scan + reverse DNS), switch port per IP | `Ipam.scan` (`SCAN_MIN_PREFIX`; `ipam_subnets.scan` / `scan_at`, run from `sync(scan=True)` = scheduled syncs only), `Ipam._sync_ports` (bridge host tables -> `ipam_addresses.port` / `port_device_id` / `port_vid`; uplinks = ports with a neighbour), `RouterOS.ip_scan` (+ `SimRouter`), `/api/ipam/subnets/<id>/scan`, `scanSubnet` / the Switch port column in `showSubnet` in `static/ipam.js` |
| Things on a rack shelf (cable modems, small switches) | `ipam.py` (`GEAR_KINDS`, `_shelf_fit`, `_shelf_put`, `_gear_save`; columns `shelf_id` / `shelf_pos` / `shelf_w`), `GEAR` / `shelfRow` / `shelfDialog` in `static/ipam.js`, `spots` in `drawRack` in `static/ipamscene.js` |
| Placing equipment in a room's 3D view | `startGear` / `sight` / `gearPoint` / `gearWall` / `saveGear` in `static/ipamscene.js` (the tool is `Fixtures.tool`, in room coordinates), `Ipam.building_equipment`, `/api/ipam/buildings/{id}/equipment` |
| Links between devices in 3D (which found neighbours are really direct) | `ipam.tree_links` (`through`, `cabled`; media `none` = hidden) |
| Where a device stands, in alerts; links into 3D | `Ipam.whereabouts` / `place_org`, `places()` in `alerts.py`, `location` / `location_link` in `webhooks.py`, `#at/<kind>/<id>` in `openAt()` (`static/ipam.js`) and `Loc3D.open`, kept through sign-in by `static/login.js` |
| Locations globe / street map (My dashboard widget, top of the IPAM dashboard) | `Ipam.globe` + `_pin` (`ipam_locations.lat/lon`, else `site_lat/site_lon`), `/api/ipam/globe`, `static/locglobe.js` (`LocGlobe`: one kept `Globe` moved into each placeholder; `Globe.wake()`), `loc-globe` in `WIDGETS` + `locGlobeCard` / `mountLocGlobe` in `app.js`, `locMapCard` in `static/ipam.js`; street maps = `opts.tiles` + `_tiles` / `_tile` / `zoomFor` in `static/globe.js`, served by `maptiles.py` (`MapTiles.get` = fetch + disk cache, `check_url`, setting `map_tiles`) at `/api/ipam/tiles/z/x/y.png`, chosen in IPAM > Settings; position fields in `locationDialog` in `static/ipam.js` |
| Printable site sheets | `static/sitesheet.js` (`SiteSheet.open`; uses `Loc3D.plan` so plans match the 3D view), `.ss*` + print rules in `static/ipam.css`, `rackElevation(r, side, ro)` in `static/ipam.js` |
| Geographic map / map data | `static/geomap.js`; rebuild `static/map/*.json` with `python tools/build_map.py <sources>` (instructions inside) |
| Change the colours or add a theme | `static/styles.css` (the token block at the top: one `[data-theme=...]` rule per theme, dark mode below it), `static/theme.js` + `THEMES` in `server.py` + `THEME_INFO` in `app.js` (name and swatch) |
| Change the default logo / favicon | `static/wordmark.svg` (logo: the name with the T as a tiki torch), `static/logo.svg` (torch icon, favicon); an uploaded logo on Admin > Branding replaces the wordmark |

## Releasing a new version

Versions are semantic (`MAJOR.MINOR.PATCH`): patch = fixes only, minor = new features that keep existing data and
settings working, major = something an administrator has to act on. **Every change to what runs on the server gets a
new version** - don't push code changes without one. To release:
1. Bump `__version__` in `version.py` and add a section at the top of `CHANGELOG.md` (newest first, plain English for
   the administrators who'll read it before clicking Upgrade; for a major version, the steps they must take).
2. Commit, then tag and push: `git tag -a v1.2.0 -m "TikManager 1.2.0" && git push && git push origin v1.2.0` - push only the
   new tag, never `--tags` (that also pushes any stray local tags, and each one gets a GitHub Release).
   **The GitHub Release is created automatically** - don't make one by hand. Pushing a `v*` tag runs
   `.github/workflows/release.yml`, which checks `version.py` matches the tag, builds `tikmanager-<version>.tar.gz` (what
   the installer and the one-click updater download), and publishes the release titled "TikManager <version>" with that
   version's `CHANGELOG.md` section as the notes (the "What's new" button links to them). Betas are marked as
   pre-releases. Screenshots for a release line can go in `docs/releases/X.Y.Z/gallery.md` (GitHub only).
3. **Have the maintainer sign it** (from 4.42.0-beta.24 on servers refuse unsigned releases): once the workflow has
   published the release, ask them to run `python tools/sign_release.py X.Y.Z` on their computer - it checks GitHub's
   file against the local tag, asks for the key's passphrase, and uploads the `.sig`. Never sign for them and never ask
   for the key or passphrase; the private key never leaves their computer. Until it's signed, servers show the release
   as "waiting for its signature". Keys: `deploy/release-signers` (+ the copy in `deploy/get.sh`).
4. Check GitHub has it: `git ls-remote --tags origin`, `git show origin/main:version.py`, and that the workflow made the
   release with its `.tar.gz` (the repository's Actions / Releases pages) - if it failed (e.g. `version.py` didn't match
   the tag), fix the cause and release a new patch rather than moving the tag.
5. Installations see the update within an hour (or at once with "Check for updates") and upgrade with one click
   (`updates.py` -> `deploy/self-update.sh`, which runs the new version's `deploy/update.sh`).

**What's new tour.** `whatsnew.py` describes the current release (`RELEASE`, `SINCE` = the full release before it, and
`SLIDES`, with screenshots in `static/whatsnew/` taken from dev mode - never real client data). When a feature worth
showing lands, add a slide; when a new release line starts (e.g. 1.47.0-beta.1), add its tour to `TOURS` (keep the old
ones - Version & updates shows past tours and release notes via `history()`; give new screenshots their own names), and
set `RELEASE`/`SINCE`/`SLIDES` to it - if `RELEASE` doesn't match the running version, no tour is shown on load.

**Beta first.** Every new change is released as a beta: version `X.Y.Z-beta.N` (e.g. `1.45.0-beta.1`, then `-beta.2`
for the next fix), tag `vX.Y.Z-beta.N`, changelog heading `## X.Y.Z-beta.N - date`. Only installations on the Beta
channel (Admin > Settings > Version & updates) see betas, and only the newest beta is ever offered - so a beta that a
later beta fixes is never installed again. When the maintainer has tested a beta and says to **release it**, release the
same code as `X.Y.Z` (stable): bump `version.py`, add a `## X.Y.Z` changelog section summing up its betas, tag `vX.Y.Z`,
and **update `README.md`** so its intro and the "Using it" table of contents (and a short section per area) cover anything
new since the last stable release - new pages, sections and features. (Betas don't touch the README; it's refreshed only
at a full/stable release, so it always describes what Stable-channel users are actually running.) Never release a stable
version without that go-ahead. To pull a broken version with no fix yet, add it to `withdrawn` in
`RELEASES.json` and push (no new version needed - it's read from the default branch); installations skip it and the root
updater refuses it.

Never move or reuse a tag that's already on GitHub: servers only offer a version *newer* than their own, so changed
code under an old number never reaches them - release a new patch instead. Changes to documentation only (README,
ARCHITECTURE, CLAUDE.md) don't change what runs, so they're pushed without a new version and show up on GitHub at once;
they ride along in the next release.

A release must still start against an older database: add new columns/tables in `db.py`'s migrations rather than
assuming a fresh schema, because the updater rolls back the code (not the data) if the new version fails to start.

## Style

Match the surrounding code: short docstrings that explain *why*, plain-English UI text addressed to an MSP technician,
no new dependencies.
