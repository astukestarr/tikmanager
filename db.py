"""SQLite storage. One connection per thread; every query that returns client data takes the caller's org scope."""
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS orgs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, created_at REAL NOT NULL,
  cw_id INTEGER UNIQUE, source TEXT NOT NULL DEFAULT 'manual', active INTEGER NOT NULL DEFAULT 1,
  itg_id TEXT,                              -- linked IT Glue organization
  client_winbox TEXT NOT NULL DEFAULT 'off', -- client admins may open Winbox to their routers: off / read / full
  client_vpn INTEGER NOT NULL DEFAULT 0,     -- client admins may manage their site-to-site VPNs
  client_ipam INTEGER NOT NULL DEFAULT 0     -- client users may VIEW their own IPAM (read-only)
);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('tech', 'client')),
  role TEXT NOT NULL,                       -- tech: admin/tech/readonly; client: admin/viewer
  org_id INTEGER REFERENCES orgs(id) ON DELETE CASCADE,   -- clients only
  password_hash TEXT, totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0,
  invite_hash TEXT, invite_expires REAL,
  failed INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, last_login REAL,
  entra_oid TEXT,                           -- Microsoft's permanent user ID, bound at first Microsoft sign-in (techs, and MS client users)
  prefs TEXT,                               -- personal settings (JSON): appearance - colour theme and light/dark mode
  ms_login INTEGER NOT NULL DEFAULT 0,      -- SSO users who sign in with an IdP instead of a password/TOTP (the IdP does MFA)
  ms_domain TEXT,                           -- that SSO user is locked to this email domain (or tenant id) - hardening
  sso_provider TEXT,                        -- which IdP: 'microsoft' | 'oidc' (NULL for password users); entra_oid holds its subject
  photo TEXT                                -- Microsoft profile photo (data: URL), refreshed on sign-in
);
-- Extra clients a client user may see (beyond their primary users.org_id). Lets one client login span several orgs.
CREATE TABLE IF NOT EXISTS user_orgs (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, org_id)
);
-- Passkeys (WebAuthn / FIDO2) of password users: sign in with one instead of password + authenticator code (webauthn.py).
-- Only the public key is kept; the private key never leaves the person's device or password manager.
CREATE TABLE IF NOT EXISTS passkeys (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id TEXT NOT NULL UNIQUE,             -- the credential id (base64url), as the browser sends it back
  public_key TEXT NOT NULL, alg INTEGER NOT NULL,   -- SubjectPublicKeyInfo (base64) + COSE algorithm (-7 ES256, -8 EdDSA, -257 RS256)
  sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', aaguid TEXT,
  created_at REAL NOT NULL, last_used REAL
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at REAL NOT NULL, expires REAL NOT NULL, last_seen REAL NOT NULL, ip TEXT,
  as_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL   -- "View as": an administrator seeing what this client user sees
);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, org_id INTEGER REFERENCES orgs(id) ON DELETE CASCADE,   -- NULL until a tech approves it
  name TEXT NOT NULL, name_custom INTEGER NOT NULL DEFAULT 0, site TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
  public_ip TEXT, first_seen REAL,
  tunnel_ip TEXT UNIQUE, wg_pubkey TEXT UNIQUE,   -- tunnel_ip is the management address: WG-assigned, or (direct mode) the router's own reachable IP
  conn_mode TEXT NOT NULL DEFAULT 'wireguard',     -- 'wireguard' (TikManager tunnel) | 'direct' (reached over your own overlay, e.g. Netbird)
  token_hash TEXT, token_expires REAL,
  state TEXT NOT NULL DEFAULT 'pending',    -- pending (registered, waiting for a tech to approve) / adopted
  adopted_at REAL, last_seen REAL, last_poll REAL, online INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  identity TEXT, model TEXT, serial TEXT, version TEXT, board TEXT, uptime TEXT,
  cpu INTEGER, mem_used INTEGER, mem_total INTEGER, wan_ip TEXT,
  hdd_free INTEGER, hdd_total INTEGER, bad_blocks TEXT, fw_current TEXT, fw_upgrade TEXT,
  last_backup_at REAL, last_backup_try REAL, last_backup_error TEXT, thumb_slug TEXT, thumb_tried REAL,
  interfaces TEXT, networks TEXT,           -- JSON
  ros_channel TEXT, ros_latest TEXT, ros_checked REAL, ros_status TEXT,   -- newest RouterOS on the router's update channel (checked twice a day); ros_status = the router's own reason when no version came back
  itg_config_id TEXT, itg_synced_at REAL, itg_error TEXT,   -- IT Glue configuration this router is documented as
  vpn_inv TEXT, vpn_inv_at REAL,
  neighbors TEXT, neighbors_at REAL,       -- MikroTik devices next to it (/ip neighbor), for Discovered
  wg_port INTEGER,                         -- the UDP port this router dials TikManager on (wgport.py)
  fw_factory TEXT,                         -- RouterOS version it left the factory with (dates it, lifecycle.py)
  lc_slug TEXT, lc_status TEXT, lc_made TEXT, lc_checked REAL,   -- lifecycle: product page, discontinued/current/virtual, factory firmware date
  lc_suggest TEXT, lc_suggest_name TEXT, lc_suggest_why TEXT,   -- suggested replacement (product page slug, name, why)
  dm_mode TEXT, dm_flagged INTEGER, dm_info TEXT, dm_checked REAL,   -- RouterOS device-mode (hourly); flagged = possibly compromised
  sec_target TEXT, cve_n INTEGER, cve_max REAL, sec_info TEXT, sec_version TEXT, sec_checked REAL,   -- rossec.py: security releases / CVEs
  health TEXT, health_at REAL,             -- latest sensor readings {name: {value, unit}} (health_metrics has the history)
  certs TEXT, certs_at REAL,               -- certificates on the router with days-to-expiry (hourly); for the Certificates card + alert
  lte TEXT, lte_at REAL,                    -- LTE/cellular interfaces with signal (every ~10 min); for the Cellular page + weak-signal alert
  containers TEXT, containers_at REAL,      -- RouterOS 7 containers on the router (every ~15 min); for the Containers inventory card
  fw_audit TEXT, fw_audit_at REAL,          -- firewall/service exposure findings (every ~30 min); for the Firewall exposure card + alert
  vrrp TEXT, vrrp_at REAL,                   -- VRRP (gateway HA) interfaces + state (every ~10 min); for the router HA card + alert
  wifi TEXT, wifi_at REAL,                    -- per-router wireless summary (radios + client counts, every ~12 min); for the fleet WiFi page
  bgp_at REAL,                              -- when the BGP sessions were last read
  flows_on INTEGER NOT NULL DEFAULT 0, flows_prev TEXT, flows_sample INTEGER NOT NULL DEFAULT 1,   -- Flows pilot: on, and the Traffic Flow settings to put back
  bgp_state TEXT,                           -- BGP peers (JSON {name: {up, remote, as, since, uptime, prefixes}}); NULL = no BGP
  ospf_state TEXT, ospf_at REAL,           -- OSPF neighbors seen (JSON {instance/router id/interface: {up, state, address, since ...}}); NULL = no OSPF
  isp_ifaces TEXT, isp_state TEXT,         -- internet links: chosen interfaces (JSON, null = automatic) and their state
  isp_info TEXT,                            -- which ISP each internet link uses (isp.py): {link: {name, asn, cc, ip, how, at}}
  last_reboot REAL, last_reboot_why TEXT,  -- last restart TikManager noticed (uptime went back): upgrade / unexpected / requested
  reboot_req REAL,                          -- when a reboot was asked for from TikManager (so the restart reads as "requested", not "unexpected")
  tags TEXT,                               -- JSON list of tags (technicians), e.g. ["core", "poe-switch"]
  kind_override TEXT,                      -- router / switch / ap when the automatic guess (devkind.py) is wrong
  ping_target TEXT,                        -- per-router latency/loss ping target (blank = the global Admin > Settings target)
  cw_config_id INTEGER,                    -- manual ConnectWise configuration match (billing); NULL = match by serial number
  lat REAL, lon REAL, location TEXT,       -- where it is (map): typed in, picked on the map, or from the router's GPS
  loc_source TEXT,                          -- manual / gps (manual always wins)
  api_port INTEGER,                         -- the router's www (REST) port, reported when it runs the adoption command
  api_tls_port INTEGER,                     -- www-ssl port when TikManager manages the router over HTTPS (NULL = HTTP)
  api_tls_fp TEXT,                          -- that certificate's SHA-256, pinned: a different one is refused (routeros.CertChanged)
  api_tls_new TEXT,                         -- a different certificate the router presented, waiting to be trusted                         -- VPNs already configured on the router (raw, whitelisted fields)
  created_at REAL NOT NULL, created_by TEXT
);
CREATE INDEX IF NOT EXISTS devices_org ON devices(org_id);
CREATE TABLE IF NOT EXISTS metrics (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, ts REAL NOT NULL,
  cpu INTEGER, mem_pct REAL, rx_bps REAL, tx_bps REAL, latency REAL, loss REAL
);
CREATE INDEX IF NOT EXISTS metrics_dev ON metrics(device_id, ts);
CREATE TABLE IF NOT EXISTS iface_metrics (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, ts REAL NOT NULL, name TEXT NOT NULL,
  rx_bps REAL, tx_bps REAL
);
CREATE INDEX IF NOT EXISTS iface_metrics_dev ON iface_metrics(device_id, name, ts);
CREATE TABLE IF NOT EXISTS metrics_hourly (           -- hourly averages kept 90 days (for the 1W/1M charts); iface '' = whole router (WAN)
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, ts REAL NOT NULL, iface TEXT NOT NULL,
  rx_bps REAL, tx_bps REAL, cpu REAL, latency REAL, loss REAL, PRIMARY KEY (device_id, iface, ts)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  org_id INTEGER, ts REAL NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_dev ON events(device_id, ts);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);   -- recent events (dashboard, every 30 s) and pruning
CREATE TABLE IF NOT EXISTS backups (
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, org_id INTEGER,
  ts REAL NOT NULL, checked_at REAL, size INTEGER, sha256 TEXT NOT NULL, blob BLOB NOT NULL, enc TEXT NOT NULL,
  trigger TEXT, by_user TEXT, added INTEGER, removed INTEGER, lines INTEGER
);
CREATE INDEX IF NOT EXISTS backups_dev ON backups(device_id, ts);
CREATE TABLE IF NOT EXISTS upgrades (                 -- RouterOS / RouterBOARD upgrade jobs, now or scheduled
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, org_id INTEGER,
  batch TEXT, scheduled_at REAL NOT NULL, channel TEXT, firmware INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'scheduled',          -- scheduled / running / done / failed / cancelled / held (safety stop) / skipped (pinned)
  step TEXT, from_version TEXT, to_version TEXT, detail TEXT,
  created_by TEXT, created_at REAL NOT NULL, started_at REAL, finished_at REAL,
  seq INTEGER, sequential INTEGER NOT NULL DEFAULT 0,  -- order in its batch; 1 = one at a time, each after the previous succeeded
  max_fail INTEGER,                                   -- safety stop: hold the rest of the batch after this many failures
  pin_version TEXT,                                   -- don't install anything newer than this (the version reviewed when scheduling)
  cw_ticket_on INTEGER NOT NULL DEFAULT 0,            -- open a ConnectWise ticket for this upgrade (attach backup, close when done)
  cw_ticket INTEGER                                   -- the ConnectWise ticket number once opened
);
CREATE INDEX IF NOT EXISTS upgrades_due ON upgrades(status, scheduled_at);
CREATE TABLE IF NOT EXISTS vpns (                     -- site-to-site WireGuard VPN, hub and spoke, one client each
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  hub_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, endpoint TEXT, port INTEGER NOT NULL DEFAULT 13232,
  tunnel_net TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft',   -- draft / applying / active / failed / disabled
  last_error TEXT, last_applied REAL, created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS vpn_sites (
  id INTEGER PRIMARY KEY, vpn_id INTEGER NOT NULL REFERENCES vpns(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,   -- a router is in at most one VPN
  tunnel_ip TEXT NOT NULL, subnets TEXT NOT NULL DEFAULT '[]', pubkey TEXT,
  state TEXT NOT NULL DEFAULT 'pending',            -- pending / applied / failed / removing
  last_error TEXT, applied_at REAL, handshake_age INTEGER, ping_ms REAL, rx INTEGER, tx INTEGER, checked_at REAL
);
CREATE TABLE IF NOT EXISTS wg_builds (               -- WireGuard Builder wizard: one point-to-point tunnel (hub <-> client)
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  hub_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  hub_iface TEXT, hub_iface_existing INTEGER NOT NULL DEFAULT 0, hub_tunnel_ip TEXT, hub_pubkey TEXT,
  client_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  client_iface TEXT, client_tunnel_ip TEXT, client_pubkey TEXT,
  tunnel_net TEXT, endpoint TEXT, port INTEGER NOT NULL DEFAULT 13232,
  hub_subnets TEXT NOT NULL DEFAULT '[]', client_subnets TEXT NOT NULL DEFAULT '[]',
  routing TEXT NOT NULL DEFAULT 'static',            -- static / bgp
  bgp_type TEXT, hub_as INTEGER, client_as INTEGER, bgp_state TEXT,   -- BGP routing: ebgp / ibgp, the AS on each side, live session state
  status TEXT NOT NULL DEFAULT 'draft',              -- draft / applying / active / failed / disabled
  adopted INTEGER NOT NULL DEFAULT 0,                -- imported from an existing tunnel (tagged in place; interfaces are left alone)
  last_error TEXT, hub_hs INTEGER, client_hs INTEGER, ping_ms REAL, checked_at REAL,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS ipsec_builds (            -- IPsec Tunnel wizard: a MikroTik local end to an any-brand remote end (one-sided)
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,   -- the local MikroTik (the only side TikManager configures)
  remote_addr TEXT,                                 -- the far end's public IP or DNS name (not a managed device)
  ike TEXT NOT NULL DEFAULT 'ike2',                 -- ike2 / ike (IKEv1 for old gear)
  p1_enc TEXT, p1_hash TEXT, p1_dh TEXT, p1_life TEXT, p2_enc TEXT, p2_auth TEXT, pfs TEXT, p2_life TEXT,   -- phase-1 / phase-2 crypto + lifetimes
  local_subnets TEXT NOT NULL DEFAULT '[]', remote_subnets TEXT NOT NULL DEFAULT '[]',
  local_nat TEXT NOT NULL DEFAULT '[]',             -- 1:1 NAT (netmap): [{mode:netmap, real, mapped} | {mode:hosts, hosts:[{mapped, real}]}]
  my_id_type TEXT, my_id TEXT, remote_id_type TEXT, remote_id TEXT,   -- IKE identities (My ID / Remote ID) - needed when behind NAT
  psk_blob BLOB, psk_alg TEXT,                      -- the pre-shared key, sealed by vault.py; never stored or listed in plain text
  status TEXT NOT NULL DEFAULT 'draft',             -- draft / applying / active / failed / disabled
  adopted INTEGER NOT NULL DEFAULT 0,               -- imported from an existing tunnel (peer/identity/policies tagged in place; PSK not captured)
  last_error TEXT, peer_state TEXT, checked_at REAL,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS mpls_cores (              -- MPLS Core wizard (experimental): an OSPF area-0 + LDP backbone across N of a client's routers
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  area_id TEXT NOT NULL DEFAULT '0.0.0.0',           -- OSPF area id (0.0.0.0 = backbone)
  auto_addr INTEGER NOT NULL DEFAULT 0,              -- 1 = the wizard addresses the backbone: each member gets an address in transit_base on its first core interface (all members share one L2 backbone segment)
  transit_base TEXT,                                 -- auto_addr: the shared backbone subnet (e.g. 10.254.0.0/24), one host address per member
  members TEXT NOT NULL DEFAULT '[]',                -- JSON: [{device_id, loopback (/32 - OSPF router-id + LDP transport), ifaces:[core-facing interfaces]}]
  status TEXT NOT NULL DEFAULT 'draft',              -- draft / applying / active / failed / disabled
  last_error TEXT, state TEXT, checked_at REAL,      -- state: JSON summary of live OSPF/LDP neighbour counts per member
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS mpls_builds (             -- MPLS/VPLS wizard (experimental): an L2 VPLS pseudowire between two of a client's MikroTik routers
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  a_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,   -- end A
  a_iface TEXT, a_transit TEXT, a_loopback TEXT, a_bridge TEXT,    -- A's link interface to B, its transit addr (CIDR), its loopback /32 (LDP id), the LAN bridge to extend
  b_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,   -- end B
  b_iface TEXT, b_transit TEXT, b_loopback TEXT, b_bridge TEXT,
  vpls_id INTEGER,                                   -- the VPLS/VC id (same on both ends)
  core_id INTEGER REFERENCES mpls_cores(id) ON DELETE SET NULL,    -- set = ride an existing MPLS core (loopbacks/LDP already there); null = self-contained (builds its own transit + LDP)
  status TEXT NOT NULL DEFAULT 'draft',              -- draft / applying / active / failed / disabled
  last_error TEXT, a_ldp TEXT, b_ldp TEXT, vpls_state TEXT, checked_at REAL,   -- live LDP-neighbour + VPLS running state
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS dualwan_builds (          -- Dual-WAN wizard (experimental): failover between two WAN uplinks on one router
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  mode TEXT NOT NULL DEFAULT 'failover',             -- failover (recursive routing, primary preferred) / balance (PCC load balancing across both)
  pri_iface TEXT, pri_gateway TEXT, pri_monitor TEXT,   -- primary WAN: out-interface, next-hop gateway, a host pinged through it to prove the link really works
  sec_iface TEXT, sec_gateway TEXT, sec_monitor TEXT,   -- secondary WAN
  lan_iface TEXT,                                    -- balance mode only: the inside/LAN interface whose new connections are split across the two WANs
  status TEXT NOT NULL DEFAULT 'draft',              -- draft / applying / active / failed / disabled
  last_error TEXT, active_wan TEXT, checked_at REAL,    -- active_wan: which uplink is currently carrying traffic (primary / secondary / down)
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS log_forwards (            -- Logging wizard (logforward.py): router logs to a client's SIEM / MDR collector
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  product TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 514,
  format TEXT NOT NULL DEFAULT 'syslog-udp',         -- syslog-udp / cef-udp / cef-tcp / cef-tls
  check_cert INTEGER NOT NULL DEFAULT 1,             -- cef-tls: the router checks the collector's certificate
  groups TEXT,                                       -- JSON list of logforward.GROUPS keys
  src TEXT,                                          -- optional source address on the router
  ident TEXT,                                        -- log identifier template put in front of every line: {client} {router}
  all_routers INTEGER NOT NULL DEFAULT 0, device_ids TEXT,   -- all of the client's routers (new ones too), or these
  state TEXT,                                        -- JSON {device_id: {ok, at, error, skipped, removing}}
  status TEXT NOT NULL DEFAULT 'active',             -- active / applying / disabled
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS guest_networks (          -- Router Wizard > Guest network (guestnet.py)
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL,
  wifi INTEGER NOT NULL DEFAULT 1, ssid TEXT, security TEXT NOT NULL DEFAULT 'open',
  psk BLOB, psk_enc TEXT,                            -- the guest Wi-Fi password, sealed with the vault (context guestnet:<id>)
  vlan INTEGER, vlan_parent TEXT, subnet TEXT NOT NULL, dns TEXT NOT NULL DEFAULT 'public', dns_servers TEXT,
  portal TEXT NOT NULL DEFAULT 'none', session TEXT,  -- portal: none / click (click-through splash page, RouterOS hotspot trial login)
  user_down INTEGER, user_up INTEGER, total_down INTEGER, total_up INTEGER,   -- Mbit/s, 0 = no limit
  splash TEXT,                                       -- JSON design of the splash page (guestnet.render)
  all_routers INTEGER NOT NULL DEFAULT 1, device_ids TEXT,
  unifi_sites TEXT, unifi_state TEXT,                -- UniFi sites (net_sites ids) broadcasting the guest SSID on the guest VLAN; JSON {site: {ok, network_id, wifi_id, made_network, rev}}
  rev INTEGER NOT NULL DEFAULT 1,                    -- bumped on every change; a router whose state has an older rev is re-applied
  state TEXT, status TEXT NOT NULL DEFAULT 'active', -- state: JSON {device_id: {ok, at, error, notes, rev}}; status active / applying / removing
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL,
  rotate TEXT NOT NULL DEFAULT 'off', rotate_day INTEGER, rotate_hour INTEGER,   -- scheduled password change: off / weekly (day 0-6) / monthly (day 1-28), at hour (server time)
  rotate_notify TEXT, rotate_next REAL, rotated_at REAL, rotate_note TEXT,         -- who's emailed the new password + sign; next / last change; last email result
  gateway TEXT NOT NULL DEFAULT 'mikrotik'           -- mikrotik (its routers run the guest subnet) / unifi (each UniFi site's gateway does: no MikroTik)
);
CREATE TABLE IF NOT EXISTS guest_usage (              -- guest network usage per router and hour (guestnet.GuestNets.sample), kept 400 days
  net_id INTEGER NOT NULL REFERENCES guest_networks(id) ON DELETE CASCADE, device_id INTEGER NOT NULL, hour REAL NOT NULL,   -- hour: its start (epoch)
                                                                                   -- device_id: the router, or 'u:<net_sites id>' (text) for a UniFi gateway's site
  guests_max INTEGER NOT NULL DEFAULT 0, guests_sum INTEGER NOT NULL DEFAULT 0, samples INTEGER NOT NULL DEFAULT 0,   -- average = sum / samples
  down INTEGER NOT NULL DEFAULT 0, up INTEGER NOT NULL DEFAULT 0,                  -- bytes guests downloaded / uploaded in the hour
  last_at REAL, last_guests INTEGER, c_down INTEGER, c_up INTEGER,                 -- the last reading: guests then, the router's raw counters (for the next difference)
  PRIMARY KEY (net_id, device_id, hour)
);
CREATE TABLE IF NOT EXISTS guest_passes (            -- Front desk: devices let through a guest network's splash page (by MAC) on one router
  id INTEGER PRIMARY KEY, net_id INTEGER NOT NULL REFERENCES guest_networks(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL, mac TEXT NOT NULL, label TEXT, added_by TEXT, added_at REAL NOT NULL,
  expires_at REAL                                    -- NULL = until removed
);
CREATE TABLE IF NOT EXISTS scan_access (             -- Router Wizard > Scanner access (scanaccess.py): read-only REST login for a scanner
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  product TEXT NOT NULL, sources TEXT NOT NULL,      -- scanner (connectsecure / other), JSON list of the addresses it connects from
  username TEXT NOT NULL, old_username TEXT,         -- the router user (old_username: to remove after a rename)
  all_routers INTEGER NOT NULL DEFAULT 1, device_ids TEXT,
  gen INTEGER NOT NULL DEFAULT 1,                    -- password generation: the password is derived from the key + id + gen, never stored
  state TEXT, status TEXT NOT NULL DEFAULT 'active', -- state: JSON {device_id: {ok, at, error, port, gen}}; status active / applying / removing
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS routing_builds (          -- BGP / OSPF / Route Filter wizards (experimental, routingbuild.py)
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, name TEXT NOT NULL,            -- kind: bgp / ospf / filter
  config TEXT NOT NULL DEFAULT '{}',                 -- the form's settings as JSON (routingrules.CLEAN checks them); never the key
  key_blob BLOB, key_alg TEXT,                       -- BGP MD5 / OSPF key, sealed by vault.py
  status TEXT NOT NULL DEFAULT 'draft',              -- draft / applying / active / failed / disabled
  step TEXT, last_error TEXT,                        -- step: what an apply is doing right now
  state TEXT NOT NULL DEFAULT '{}',                  -- JSON: what's on which router, what to put back, routers still to clean up
  live TEXT, checked_at REAL,                        -- JSON: per router, whether it's working
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL, last_applied REAL
);
CREATE TABLE IF NOT EXISTS diag_runs (               -- Diagnostics: on-demand tests against one router, each with a saved report
  id INTEGER PRIMARY KEY, org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,                                 -- torch (Traffic Watch) / link / sniff / trace (Traceroute) / bgpcheck / speedtest
  iface TEXT,                                         -- the interface watched/tested (blank = the router's WAN)
  params TEXT NOT NULL DEFAULT '{}',                  -- what was asked for (minutes, filter, ...) as JSON
  status TEXT NOT NULL DEFAULT 'running',             -- running / done / failed / cancelled
  progress REAL,                                      -- 0..1 while a run is in progress
  result TEXT,                                        -- the finished report (aggregates + time series) as JSON
  error TEXT, started_at REAL, finished_at REAL,
  created_by TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ra_servers (               -- remote access (WireGuard for Windows ...) into one router
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, port INTEGER NOT NULL, pool TEXT NOT NULL,
  endpoint TEXT NOT NULL, split INTEGER NOT NULL DEFAULT 1, routes TEXT NOT NULL DEFAULT '[]', dns TEXT NOT NULL DEFAULT '',
  pubkey TEXT, state TEXT NOT NULL DEFAULT 'pending',   -- applying / applied / failed
  last_error TEXT, applied_at REAL, created_by TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ra_users (                 -- one person (device) per row; the private key only until the config is downloaded
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES ra_servers(device_id) ON DELETE CASCADE,
  name TEXT NOT NULL, ip TEXT NOT NULL, pubkey TEXT NOT NULL, created_by TEXT, created_at REAL NOT NULL,
  state TEXT NOT NULL DEFAULT 'applying', last_error TEXT,
  cfg_blob BLOB, cfg_alg TEXT, cfg_token TEXT, cfg_expires REAL, downloaded_at REAL,
  disabled INTEGER NOT NULL DEFAULT 0,               -- switched off for now (peer disabled on the router), same config
  expires_at REAL, reminded INTEGER NOT NULL DEFAULT 0,   -- revoked automatically then; a reminder event 3 days before
  access TEXT                                          -- NULL = everything the setup allows; else JSON [{host, service, proto, ports}]
);
CREATE TABLE IF NOT EXISTS exceptions (               -- accepted findings: "this is fine on this router, because ..."
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  key TEXT NOT NULL,                                   -- hd:<Performance & security finding title> or cc:<compliance check id>
  reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL,
  UNIQUE (device_id, key)
);
CREATE TABLE IF NOT EXISTS ra_sessions (              -- remote access connection log: who was connected, when, from where
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES ra_users(id) ON DELETE SET NULL, user_name TEXT NOT NULL, tunnel_ip TEXT, public_ip TEXT,
  started_at REAL NOT NULL, last_seen REAL NOT NULL, ended_at REAL, rx0 INTEGER, tx0 INTEGER, rx INTEGER, tx INTEGER,
  flag TEXT                                            -- new_ip (an address this person never used) / shared (the key used from two places)
);
CREATE INDEX IF NOT EXISTS ra_sessions_dev ON ra_sessions(device_id, started_at);
CREATE INDEX IF NOT EXISTS ra_sessions_user ON ra_sessions(user_id, started_at);   -- unusual-connection checks (per person)
CREATE INDEX IF NOT EXISTS ra_sessions_started ON ra_sessions(started_at);         -- alerts: flagged sessions in the last hour
CREATE INDEX IF NOT EXISTS ra_sessions_ended ON ra_sessions(ended_at);             -- pruning
CREATE TABLE IF NOT EXISTS scripts (                  -- script library
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', body TEXT NOT NULL,
  created_by TEXT, created_at REAL NOT NULL, updated_by TEXT, updated_at REAL
);
CREATE TABLE IF NOT EXISTS router_groups (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id INTEGER NOT NULL REFERENCES router_groups(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, PRIMARY KEY (group_id, device_id)
);
CREATE TABLE IF NOT EXISTS tasks (                    -- scheduled script runs / firmware upgrades
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, action TEXT NOT NULL DEFAULT 'script',   -- script / upgrade
  script_id INTEGER REFERENCES scripts(id) ON DELETE RESTRICT, options TEXT NOT NULL DEFAULT '{}',
  targets TEXT NOT NULL DEFAULT '{}',                -- {all, orgs: [], groups: [], devices: []}
  kind TEXT NOT NULL,                                -- once / daily / weekly / hourly
  run_at REAL, at_time TEXT, days TEXT, every_hours INTEGER, tz TEXT,
  backup_first INTEGER NOT NULL DEFAULT 1, offline TEXT NOT NULL DEFAULT 'skip',   -- skip / wait (up to 24 h)
  enabled INTEGER NOT NULL DEFAULT 1, next_run REAL, last_run REAL, last_status TEXT,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS task_runs (
  id INTEGER PRIMARY KEY, task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL, task_name TEXT, action TEXT NOT NULL DEFAULT 'script',
  script_name TEXT, script_body TEXT, options TEXT, backup_first INTEGER NOT NULL DEFAULT 1, offline TEXT NOT NULL DEFAULT 'skip',
  started_at REAL NOT NULL, finished_at REAL, status TEXT NOT NULL DEFAULT 'running', by_user TEXT, trigger TEXT
);
CREATE TABLE IF NOT EXISTS task_results (
  id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES task_runs(id) ON DELETE CASCADE,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, device_name TEXT,
  status TEXT NOT NULL DEFAULT 'pending',            -- pending / running / waiting / ok / failed / skipped
  output TEXT, started_at REAL, finished_at REAL, wait_until REAL
);
CREATE INDEX IF NOT EXISTS task_results_run ON task_results(run_id, status);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, user TEXT, org_id INTEGER, action TEXT NOT NULL,
  target TEXT, ip TEXT, detail TEXT
);
-- sign-in attempts and other security events from TikManager itself, the Ubuntu server and the routers (secevents.py)
CREATE TABLE IF NOT EXISTS sec_events (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,   -- source: tikmanager / server / router
  user TEXT, ip TEXT, device_id INTEGER, via TEXT, detail TEXT, uid TEXT UNIQUE          -- uid: de-duplicates imported events
);
CREATE INDEX IF NOT EXISTS sec_events_ts ON sec_events(ts);
CREATE TABLE IF NOT EXISTS check_defs (             -- critical checks (checks.py): an address a client's routers must reach
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL, target TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'all', tag TEXT NOT NULL DEFAULT '',   -- all / tag / routers
  routers TEXT NOT NULL DEFAULT '[]', exclude TEXT NOT NULL DEFAULT '[]',   -- JSON device ids
  from_lan INTEGER NOT NULL DEFAULT 0, fail_after INTEGER NOT NULL DEFAULT 3, enabled INTEGER NOT NULL DEFAULT 1, notes TEXT NOT NULL DEFAULT '',
  created_by TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS check_state (            -- each router's latest result for each check that applies to it
  check_id INTEGER NOT NULL REFERENCES check_defs(id) ON DELETE CASCADE, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  up INTEGER, fails INTEGER NOT NULL DEFAULT 0, since REAL, last_at REAL, latency REAL, loss REAL, detail TEXT,
  PRIMARY KEY (check_id, device_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (               -- Message Center (messages.py): release notes and notices
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,   -- release / notice
  title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', version TEXT, audience TEXT NOT NULL DEFAULT 'tech',   -- tech / all
  created_by TEXT, always INTEGER NOT NULL DEFAULT 0   -- 1 = new accounts get it too, however long after it was posted
);
CREATE TABLE IF NOT EXISTS message_acks (           -- who acknowledged which message
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  acked_at REAL NOT NULL, PRIMARY KEY (user_id, message_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kb_articles (            -- Knowledge Base (kb.py): how-to articles technicians write, shown in the Help Center
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, updated_at REAL,
  title TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
  pinned INTEGER NOT NULL DEFAULT 0, created_by TEXT
);
CREATE TABLE IF NOT EXISTS flows (                  -- Flows pilot (flows.py): conversations summed per 10 minutes, kept 7 days
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, ts INTEGER NOT NULL,
  local TEXT NOT NULL, remote TEXT NOT NULL, port INTEGER NOT NULL, proto INTEGER NOT NULL, dir TEXT NOT NULL,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0, flows INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (device_id, ts, local, remote, port, proto, dir)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS region_sync (            -- region blocking: where each router's list stands
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  state TEXT NOT NULL DEFAULT 'off',                 -- off / loading / synced / paused / waiting / too_big / error
  detail TEXT, mode TEXT, entries INTEGER, target_hash TEXT, hits INTEGER,
  synced_at REAL, refreshed_at REAL, checked_at REAL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS health_metrics (   -- board sensors and fibre (SFP) readings every 5 minutes, kept 30 days
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, ts REAL NOT NULL, name TEXT NOT NULL, value REAL
);
CREATE INDEX IF NOT EXISTS health_dev ON health_metrics(device_id, ts);
CREATE TABLE IF NOT EXISTS router_logs (   -- every log line routers send (routerlogs.py), kept 14 days
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  topics TEXT, severity TEXT, message TEXT
);
CREATE INDEX IF NOT EXISTS router_logs_dev ON router_logs(device_id, id);
CREATE INDEX IF NOT EXISTS router_logs_ts ON router_logs(ts);
CREATE TABLE IF NOT EXISTS autoblock (     -- addresses blocked on every router (autoblock.py)
  ip TEXT PRIMARY KEY, blocked_at REAL, until REAL, failures INTEGER, by TEXT, reason TEXT, released_at REAL
);
CREATE TABLE IF NOT EXISTS autoblock_push (   -- which router has which block (error = couldn't add it)
  ip TEXT NOT NULL, device_id INTEGER NOT NULL, pushed_at REAL, error TEXT, PRIMARY KEY (ip, device_id)
);
CREATE INDEX IF NOT EXISTS sec_events_ip ON sec_events(ip, ts);
-- alerts (alerts.py): one row per problem while it lasts; key identifies the problem (e.g. offline:12)
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, key TEXT NOT NULL, kind TEXT NOT NULL, device_id INTEGER, org_id INTEGER,
  title TEXT NOT NULL, detail TEXT, opened_at REAL NOT NULL, resolved_at REAL,
  cw_ticket INTEGER, cw_note TEXT, teams_note TEXT
);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts(resolved_at, key);
CREATE TABLE IF NOT EXISTS net_accounts (                -- UniFi / UISP / EnGenius connections (ubnt.py; its KINDS); org_id set = one client's own account
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, url TEXT,
  org_id INTEGER REFERENCES orgs(id) ON DELETE CASCADE, secret TEXT, last TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS net_sites (
  id TEXT PRIMARY KEY,                                    -- "<account id>:<site id on the platform>"
  account_id INTEGER NOT NULL REFERENCES net_accounts(id) ON DELETE CASCADE, name TEXT, internal TEXT, console TEXT, gateway_mac TEXT,
  type TEXT, org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL, stats TEXT, seen_at REAL,
  wan_ip TEXT,                                            -- the site's public address (matched against routers' WAN / public IPs)
  matched TEXT,                                           -- why it has its client: "Public IP ... = router ...", "name", "chosen by ..."
  org_manual INTEGER NOT NULL DEFAULT 0                   -- 1: a person chose the client - syncs never change it
);
CREATE TABLE IF NOT EXISTS net_devices (
  id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES net_accounts(id) ON DELETE CASCADE,
  site_key TEXT,                                          -- NULL: a UniFi multi-site console's device not matched to a site
  host TEXT, mac TEXT, name TEXT, model TEXT, ip TEXT, status TEXT, version TEXT, update_available TEXT,
  is_console INTEGER NOT NULL DEFAULT 0, startup_time TEXT, offline_since REAL, updated_at REAL,
  dev_kind TEXT,                                          -- ap / switch / gateway / pdu / camera, where the platform says (EnGenius)
  license TEXT, license_until REAL                        -- EnGenius device license: 'expired' / 'soon' (NULL = fine or none), and when it ends
);
CREATE INDEX IF NOT EXISTS net_devices_site ON net_devices(site_key);
CREATE TABLE IF NOT EXISTS api_keys (                 -- outbound read API tokens (apikeys.py): other systems pull data
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL,   -- prefix = the token's first chars, shown so a key is recognisable
  token_hash TEXT NOT NULL UNIQUE,                    -- SHA-256 of the token; the token itself is shown once, never stored
  scopes TEXT NOT NULL DEFAULT '[]',                  -- JSON list from apikeys.SCOPES; what this key may read
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT, created_at REAL NOT NULL, last_used REAL, last_ip TEXT, calls INTEGER NOT NULL DEFAULT 0,
  expires REAL,                                       -- stops working after this (NULL = never)
  allow_ips TEXT NOT NULL DEFAULT '',                 -- addresses / networks it may be used from, one per line ('' = anywhere)
  ips_seen TEXT NOT NULL DEFAULT '[]',                -- JSON: addresses it has been used from (newest last, at most 20)
  new_ip TEXT, new_ip_at REAL,                        -- the last first-time address (an alert for an hour)
  denied_ip TEXT, denied_at REAL, denied_why TEXT     -- the last refused use: expired, or from an address not allowed
);
CREATE INDEX IF NOT EXISTS api_keys_hash ON api_keys(token_hash);
CREATE TABLE IF NOT EXISTS cred_dates (               -- when the keys TikManager uses elsewhere were made / expire (credexpiry.py)
  id TEXT PRIMARY KEY,                                -- which credential: 'cw:private_key', 'signin:entra', 'netacct:3' ...
  fp TEXT,                                            -- short SHA-256 of the value: a replaced key doesn't keep the old one's dates
  created REAL, expires REAL, never INTEGER NOT NULL DEFAULT 0,
  source TEXT,                                        -- 'auto' (read from the service) / 'manual' (entered)
  checked_at REAL, error TEXT, note TEXT,
  last_ip TEXT, last_use REAL,                        -- Microsoft apps: the newest sign-in with the secret, from Entra's sign-in log
  odd_ip TEXT, odd_at REAL, odd_ok INTEGER,           -- the newest one NOT from TikManager's own address (odd_ok: it succeeded)
  use_error TEXT, use_checked REAL                    -- why the sign-in log couldn't be read (permission / licence)
);
CREATE TABLE IF NOT EXISTS collectors (               -- Auvik-style network collectors (collectors.py): a per-client agent
  id INTEGER PRIMARY KEY,                             --   installed on a box at the site, scans the LAN and reports to IPAM
  org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,   -- the client this collector reports for (key is org-bound)
  name TEXT NOT NULL, prefix TEXT NOT NULL,           -- prefix = the enroll token's first chars, shown so it's recognisable
  token_hash TEXT NOT NULL UNIQUE,                    -- SHA-256 of the enroll token (tkc_…); the token is shown once, never stored
  enabled INTEGER NOT NULL DEFAULT 1,
  config TEXT NOT NULL DEFAULT '{}',                  -- JSON the agent pulls: {ranges:[cidr…], interval_min, (v2) snmp:{…}}
  agent_version TEXT, last_seen REAL, last_ip TEXT,
  dhcp_data TEXT, dhcp_at REAL,                       -- latest Microsoft DHCP read (collectors.clean_dhcp), when
  ad_data TEXT, ad_at REAL,                           -- latest Active Directory read (collectors.clean_ad), when
  created_by TEXT, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS collectors_hash ON collectors(token_hash);
CREATE TABLE IF NOT EXISTS gateways (                 -- Ubuntu Gateway (gateways.py): an onsite Linux box TikManager manages over WireGuard
  id INTEGER PRIMARY KEY,
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL,   -- the client; NULL until approved
  name TEXT NOT NULL, site TEXT, notes TEXT, tags TEXT,
  prefix TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,   -- enrol token tkg_… (SHA-256, shown once, never stored)
  enabled INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL DEFAULT 'pending',              -- pending | adopted
  wg_pubkey TEXT UNIQUE,                              -- the gateway's management WireGuard public key (on wg0)
  tunnel_ip TEXT UNIQUE,                              -- its /32 on TikManager's management overlay (settings.wg_network)
  overlay_net TEXT,                                   -- its own overlay subnet (hub for remote routers + clients), e.g. 10.10.10.0/24
  overlay_pubkey TEXT,                                -- the gateway's overlay WireGuard public key (hub side)
  wg_port INTEGER,                                    -- the UDP port its overlay listens on
  endpoint TEXT,                                      -- public host:port the firewall / clients reach it on
  lan_ip TEXT,                                        -- its LAN address (for the firewall-route example)
  agent_version TEXT, last_seen REAL, last_ip TEXT,
  os_info TEXT, wg_status TEXT,                       -- JSON report: system facts, and live overlay peer handshakes
  update_policy TEXT,                                -- JSON: automatic-updates (unattended-upgrades) config the agent applies
  firewall_policy TEXT,                              -- JSON: host firewall (nftables) policy the agent applies
  created_by TEXT, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS gateways_hash ON gateways(token_hash);
CREATE TABLE IF NOT EXISTS gateway_tunnels (          -- a WireGuard tunnel from a gateway's overlay to a remote MikroTik
  id INTEGER PRIMARY KEY,
  gateway_id INTEGER NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
  router_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  router_iface TEXT, router_pubkey TEXT, gateway_peer_pubkey TEXT,
  overlay_ip_router TEXT,                             -- the router's /32 in the gateway overlay
  subnets_router TEXT,                               -- JSON: LAN subnets behind the router
  status TEXT NOT NULL DEFAULT 'draft',              -- draft | applying | active | failed | disabled
  last_error TEXT, last_applied REAL,
  router_hs REAL, gateway_hs REAL, checked_at REAL,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS gateway_clients (          -- a Windows/laptop WireGuard client peer on a gateway's overlay
  id INTEGER PRIMARY KEY,
  gateway_id INTEGER NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
  name TEXT NOT NULL, overlay_ip TEXT, pubkey TEXT,
  cfg_blob TEXT, cfg_alg TEXT,                        -- vault-sealed client config (the private key handed over once)
  dl_token_hash TEXT, dl_expires REAL,               -- one-time download token
  created_by TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS dash_templates (           -- a saved dashboard layout (widgets) a user can load, or an admin can publish to everyone
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  layout TEXT NOT NULL DEFAULT '[]',                  -- JSON: [{id,x,y,w,h}, ...] (same shape as users.prefs.dash.widgets)
  owner_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,   -- the person who made it (NULL = a built-in / system template)
  published INTEGER NOT NULL DEFAULT 0,               -- 1 = live for everyone (admins publish up to a cap)
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS dash_boards (              -- admin configuration of the standard dashboard boards (install-wide)
  board TEXT PRIMARY KEY,                             -- mine | overview | network | security | maintenance
  enabled INTEGER NOT NULL DEFAULT 1,                -- show this board's tab to users
  label TEXT,                                         -- a custom name for the tab (NULL = the built-in name)
  template_id INTEGER REFERENCES dash_templates(id) ON DELETE SET NULL,   -- a template that overrides the built-in board (overview/network/security/maintenance)
  updated_by TEXT, updated_at REAL
);
-- IPAM (IP Address Management): a separated workspace at /ipam. Subnets/addresses are discovered live from the
-- managed routers and overlaid on manual records. A subnet can belong to a client (org_id) and/or a free-form section.
CREATE TABLE IF NOT EXISTS ipam_sections (            -- free-form folders for shared / infrastructure space (nested)
  id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES ipam_sections(id) ON DELETE CASCADE,
  name TEXT NOT NULL, description TEXT, pos INTEGER NOT NULL DEFAULT 0,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS ipam_vlans (
  id INTEGER PRIMARY KEY, number INTEGER NOT NULL, name TEXT, l2domain TEXT NOT NULL DEFAULT 'default',
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL, section_id INTEGER REFERENCES ipam_sections(id) ON DELETE SET NULL,
  notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS ipam_vrfs (
  id INTEGER PRIMARY KEY, rd TEXT NOT NULL, name TEXT NOT NULL, description TEXT,
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL, created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS ipam_subnets (            -- the core CIDR records (nested supernet/subnet tree)
  id INTEGER PRIMARY KEY, cidr TEXT NOT NULL, family INTEGER NOT NULL DEFAULT 4,
  parent_id INTEGER REFERENCES ipam_subnets(id) ON DELETE SET NULL,
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL, section_id INTEGER REFERENCES ipam_sections(id) ON DELETE SET NULL,
  vlan_id INTEGER REFERENCES ipam_vlans(id) ON DELETE SET NULL, vrf_id INTEGER REFERENCES ipam_vrfs(id) ON DELETE SET NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,   -- the MikroTik this was discovered on / is gatewayed by
  interface TEXT, name TEXT, gateway TEXT, is_pool INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'manual',               -- 'manual' | 'discovered'
  mark_full INTEGER NOT NULL DEFAULT 0, threshold INTEGER, locked INTEGER NOT NULL DEFAULT 0,
  dhcp_size INTEGER, dhcp_used INTEGER, dhcp_pools TEXT,   -- DHCP pool capacity / in-use (MikroTik pool chain, or UniFi range)
  dhcp_ranges TEXT,   -- the pool's address range(s) for the block map: JSON [["start","end"],...] (synced, or set by hand)
  source_name TEXT,   -- where a non-MikroTik subnet came from (e.g. a UniFi site/console), when there's no device_id
  notes TEXT, custom TEXT NOT NULL DEFAULT '{}', first_seen REAL, last_seen REAL,
  watch INTEGER NOT NULL DEFAULT 0,   -- alert when a new device, or a known address with a different MAC, turns up here
  scan INTEGER NOT NULL DEFAULT 0, scan_at REAL,   -- scan it from its router with each scheduled sync; when it was last scanned
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ipam_subnets_org ON ipam_subnets(org_id);
CREATE INDEX IF NOT EXISTS ipam_subnets_section ON ipam_subnets(section_id);
CREATE INDEX IF NOT EXISTS ipam_subnets_parent ON ipam_subnets(parent_id);
CREATE TABLE IF NOT EXISTS ipam_device_types (        -- catalog of IPAM device types (router, switch, AP, ...)
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, icon TEXT, builtin INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ipam_locations (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT, lat REAL, lon REAL,
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL, notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL,
  site TEXT,                                            -- the site plan's grounds: JSON [{kind: lot|lawn|parking|plaza|water|trees|road|path|fence, name, pts: [[x, y] cm], width}]
  site_lat REAL, site_lon REAL                          -- where the site plan's 0, 0 is on the map (set when shapes were taken from OpenStreetMap)
);
CREATE TABLE IF NOT EXISTS ipam_buildings (           -- a building at a location; every location gets one ("Main Office") by default
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  location_id INTEGER NOT NULL REFERENCES ipam_locations(id) ON DELETE CASCADE,
  notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL,
  floors INTEGER NOT NULL DEFAULT 1, basements INTEGER NOT NULL DEFAULT 0,   -- floors above ground (1, 2 ...) and below (-1, -2 ...)
  width_cm REAL, depth_cm REAL, storey_cm REAL,         -- footprint (left->right, back->front) and floor-to-floor height; NULL = not measured
  outline TEXT,                                         -- an odd-shaped building's outline: JSON [[x, y], ...] in cm from the back-left; NULL = a rectangle
  entrances TEXT,                                       -- doors in the outside wall: JSON [{edge, at, width}] (edge i runs from corner i to i+1); NULL = none
  walls TEXT,                                           -- walls drawn on its floor plans (or traced from a picture): JSON {floor: [[x1, y1, x2, y2, w|d|n, height?], ...]} in cm; d = door, n = window
  address TEXT,                                         -- its own street address, when it differs from its location's (a campus)
  site_x_cm REAL, site_y_cm REAL,                       -- its centre on the location's site plan (cm from the plan's origin); NULL = not placed
  site_turn REAL NOT NULL DEFAULT 0                     -- turned on the site plan, degrees clockwise
);
CREATE INDEX IF NOT EXISTS ipam_buildings_loc ON ipam_buildings(location_id);
CREATE TABLE IF NOT EXISTS ipam_rooms (               -- a room in a building; every building gets one ("Data Room") by default
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  building_id INTEGER NOT NULL REFERENCES ipam_buildings(id) ON DELETE CASCADE,
  notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL,
  width_cm REAL, depth_cm REAL, height_cm REAL,         -- floor size (left->right wall, back->front wall) and ceiling; NULL = not measured
  floor INTEGER NOT NULL DEFAULT 1,                     -- which floor of its building: 1, 2 ... above ground, -1, -2 ... basements
  pos_x_cm REAL, pos_y_cm REAL,                         -- the room's centre on its floor plan, from the building's left / back wall; NULL = not placed
  turn INTEGER NOT NULL DEFAULT 0,                      -- turned on the plan by 0 / 90 / 180 / 270 degrees
  doors TEXT                                            -- JSON [{wall: front|back|left|right, at (cm along it), width, swing: in|out|none}]; NULL = one door mid-front
);
CREATE INDEX IF NOT EXISTS ipam_rooms_bldg ON ipam_rooms(building_id);
CREATE TABLE IF NOT EXISTS ipam_racks (               -- equipment racks (phpIPAM "Racks"): a frame of N rack units
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, size_u INTEGER NOT NULL DEFAULT 42,
  org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL,
  location_id INTEGER REFERENCES ipam_locations(id) ON DELETE SET NULL,
  room_id INTEGER REFERENCES ipam_rooms(id) ON DELETE SET NULL,   -- which room the rack sits in (location_id kept in step for compat)
  description TEXT, notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL,
  form TEXT NOT NULL DEFAULT 'four_post',               -- four_post (floor) | two_post (relay rack, always open) | wall (wall-mount)
  enclosed INTEGER NOT NULL DEFAULT 1,                  -- 1: cabinet with side panels, 0: open frame
  floor_gap_cm REAL NOT NULL DEFAULT 0,                 -- floor to the bottom of the rack (e.g. a wall-mount hung at 120 cm)
  pos_x_cm REAL, pos_y_cm REAL,                         -- the rack's centre on the room floor, from the left / back wall; NULL = not placed
  facing INTEGER NOT NULL DEFAULT 0                     -- where its front faces: 0 front wall, 90 left wall, 180 back wall, 270 right wall
);
CREATE INDEX IF NOT EXISTS ipam_racks_room ON ipam_racks(room_id);
CREATE TABLE IF NOT EXISTS ipam_rack_items (           -- passive gear in a rack (patch panels, blanks, KVM, monitors, ...) - not IPAM devices
  id INTEGER PRIMARY KEY, rack_id INTEGER NOT NULL REFERENCES ipam_racks(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                                   -- patch | blank | kvm | console | cable | shelf ..., or (on a shelf) a key of Ipam.GEAR_KINDS
  name TEXT, ports INTEGER, media TEXT,                 -- ports: patch panels / KVM switches; media: copper | fiber (patch panels)
  vented INTEGER NOT NULL DEFAULT 0,                    -- blanking panels: vented (perforated) or solid
  rack_u INTEGER NOT NULL, rack_height INTEGER NOT NULL DEFAULT 1, notes TEXT,
  rack_face TEXT NOT NULL DEFAULT 'front',             -- front or rear rails
  shelf_id INTEGER, shelf_pos INTEGER, shelf_w REAL,    -- standing on a shelf (another rack item): order from the left, width in cm
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ipam_rack_items_rack ON ipam_rack_items(rack_id);
CREATE TABLE IF NOT EXISTS ipam_fixtures (             -- equipment that isn't in a rack: on a wall, ceiling, pole or the ground (cameras, ONTs, panels, signs ...)
  id INTEGER PRIMARY KEY, location_id INTEGER NOT NULL REFERENCES ipam_locations(id) ON DELETE CASCADE,
  building_id INTEGER REFERENCES ipam_buildings(id) ON DELETE CASCADE, floor INTEGER,   -- NULL: outdoors, on the location's site plan
  kind TEXT NOT NULL, name TEXT, model TEXT,            -- kind: a key of KINDS in static/fixtures.js
  mount TEXT NOT NULL DEFAULT 'wall',                   -- wall | ceiling | floor | pole
  x_cm REAL NOT NULL, y_cm REAL NOT NULL,               -- on the building's floor plan, or the site plan
  z_cm REAL NOT NULL DEFAULT 0, turn REAL NOT NULL DEFAULT 0, width_cm REAL,   -- height off the floor; facing (0 = towards the front); width when not the usual
  device_id INTEGER REFERENCES ipam_devices(id) ON DELETE SET NULL,   -- optional: the same thing in the IPAM device list
  notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ipam_fixtures_loc ON ipam_fixtures(location_id);
CREATE TABLE IF NOT EXISTS ipam_links (                -- a cable between two IPAM devices (switch uplinks, router to switch ...), drawn in 3D
  id INTEGER PRIMARY KEY,
  a_id INTEGER NOT NULL REFERENCES ipam_devices(id) ON DELETE CASCADE, a_port TEXT,
  b_id INTEGER NOT NULL REFERENCES ipam_devices(id) ON DELETE CASCADE, b_port TEXT,
  media TEXT NOT NULL DEFAULT 'copper',                 -- copper | fiber | dac | wireless | none (a found link that isn't real)
  notes TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ipam_links_a ON ipam_links(a_id);
CREATE INDEX IF NOT EXISTS ipam_links_b ON ipam_links(b_id);
CREATE TABLE IF NOT EXISTS ipam_devices (             -- IPAM's own inventory of non-managed endpoints (phpIPAM "devices")
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, type_id INTEGER REFERENCES ipam_device_types(id) ON DELETE SET NULL,
  location_id INTEGER REFERENCES ipam_locations(id) ON DELETE SET NULL, org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,   -- optional link to a managed MikroTik
  management_ip TEXT, description TEXT, notes TEXT, custom TEXT NOT NULL DEFAULT '{}',
  source_auto INTEGER NOT NULL DEFAULT 0,               -- 1: created by Sync (discovered infrastructure), 0: added by hand
  rack_id INTEGER REFERENCES ipam_racks(id) ON DELETE SET NULL,  -- placement: which rack, starting unit, height in U
  rack_u INTEGER, rack_height INTEGER NOT NULL DEFAULT 1,
  rack_face TEXT NOT NULL DEFAULT 'front',             -- mounted on the rack's front or rear rails
  shelf_id INTEGER, shelf_pos INTEGER, shelf_w REAL,    -- standing on a shelf (a rack item); rack_u / height / face then copy the shelf's
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS ipam_addresses (           -- individual host records / the live-usage overlay
  id INTEGER PRIMARY KEY, subnet_id INTEGER NOT NULL REFERENCES ipam_subnets(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, ip_sort INTEGER,                   -- integer form of the IP for ordered range queries (IPv4; IPv6 is TEXT-ordered)
  status TEXT NOT NULL DEFAULT 'used',                 -- used | reserved | dhcp | offline | gateway
  hostname TEXT, mac TEXT, device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  ipam_device_id INTEGER REFERENCES ipam_devices(id) ON DELETE SET NULL, owner TEXT,
  source TEXT NOT NULL DEFAULT 'manual',               -- manual | arp | lease | neighbor | address
  dns_name TEXT, ptr TEXT, notes TEXT, custom TEXT NOT NULL DEFAULT '{}', last_seen REAL,
  created_by TEXT, created_at REAL NOT NULL, updated_at REAL,
  port TEXT, port_device_id INTEGER, port_vid INTEGER, port_at REAL   -- the switch port its MAC was last seen on (bridge host tables)
);
CREATE INDEX IF NOT EXISTS ipam_addresses_subnet ON ipam_addresses(subnet_id, ip_sort);
CREATE INDEX IF NOT EXISTS ipam_addresses_device ON ipam_addresses(device_id);
CREATE UNIQUE INDEX IF NOT EXISTS ipam_addresses_uq ON ipam_addresses(subnet_id, ip);
-- Custom fields an IPAM user adds to subnets or addresses (e.g. "Circuit ID", "Cost centre"). Values live in the record's
-- `custom` JSON, keyed by the field's id, so removing a field never touches the records.
CREATE TABLE IF NOT EXISTS ipam_fields (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL,        -- 'subnet' | 'address'
  name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'text',   -- text | number | date | list
  choices TEXT,                                       -- JSON list, for kind 'list'
  pos INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at REAL NOT NULL
);
-- What happened to each IP over time: who added / changed / removed it by hand, when discovery first saw it, and when it
-- turned up with a different MAC (a replaced device, or two devices fighting over one address). Kept 400 days.
CREATE TABLE IF NOT EXISTS ipam_history (
  id INTEGER PRIMARY KEY, subnet_id INTEGER NOT NULL REFERENCES ipam_subnets(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, at REAL NOT NULL, by TEXT,        -- a person's email, or the source: sync / collector / unifi / import
  kind TEXT NOT NULL,                                 -- new | changed | mac | removed
  changes TEXT,                                       -- JSON {field: [before, after]}
  auto INTEGER NOT NULL DEFAULT 0                     -- 1 = discovery saw it (what Watch alerts on), 0 = a person / an import
);
CREATE INDEX IF NOT EXISTS ipam_history_ip ON ipam_history(subnet_id, ip, at);
-- IP address requests (ipamreq.py): a client user or a technician without the IPAM permission asks for an address; a
-- technician with it approves (the address is reserved in IPAM, address_id) or turns it down with a reason (note).
CREATE TABLE IF NOT EXISTS ipam_requests (
  id INTEGER PRIMARY KEY, org_id INTEGER REFERENCES orgs(id) ON DELETE SET NULL,
  subnet_id INTEGER REFERENCES ipam_subnets(id) ON DELETE CASCADE,
  ip TEXT,                                            -- the address asked for (NULL = any free one), then the one given
  hostname TEXT, mac TEXT, purpose TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',             -- pending | approved | rejected | cancelled
  requested_by TEXT NOT NULL, requested_at REAL NOT NULL,
  decided_by TEXT, decided_at REAL, note TEXT, address_id INTEGER
);
CREATE INDEX IF NOT EXISTS ipam_requests_status ON ipam_requests(status, org_id);
-- Scheduled report emails (reportsched.py): a report (reports.REPORTS id) for one client (org_id) or all (NULL), monthly
-- on day 1-28 or weekly on weekday 0-6 (Monday = 0), at hour 0-23 server time; formats = "pdf,xlsx".
CREATE TABLE IF NOT EXISTS report_schedules (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, report TEXT NOT NULL, org_id INTEGER REFERENCES orgs(id) ON DELETE CASCADE,
  freq TEXT NOT NULL DEFAULT 'monthly', day INTEGER NOT NULL DEFAULT 1, hour INTEGER NOT NULL DEFAULT 7,
  period TEXT NOT NULL DEFAULT 'last-month', formats TEXT NOT NULL DEFAULT 'pdf', recipients TEXT NOT NULL,
  paper TEXT NOT NULL DEFAULT 'letter', note TEXT, enabled INTEGER NOT NULL DEFAULT 1, next_run REAL,
  last_run REAL, last_status TEXT, last_error TEXT, last_by TEXT, created_by TEXT, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ipam_history_at ON ipam_history(at);
CREATE TABLE IF NOT EXISTS ipam_stats_daily (          -- one utilization snapshot per day (org_id 0 = whole estate)
  day TEXT NOT NULL, org_id INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0,
  usable INTEGER NOT NULL DEFAULT 0, subnets INTEGER NOT NULL DEFAULT 0, addresses INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, org_id)
);
"""


class DB:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._c = None
        self.lock = threading.RLock()
        self.write_lock = self.lock   # (older name)
        with self.lock:
            self.migrate()
            self.conn().executescript(SCHEMA)

    def migrate(self):
        """Bring an existing database up to the current schema (adds columns; rebuilds devices so org_id may be NULL)."""
        c = self.conn()
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "orgs" in tables:
            cols = {r[1] for r in c.execute("PRAGMA table_info(orgs)")}
            for col, ddl in (("cw_id", "INTEGER"), ("source", "TEXT NOT NULL DEFAULT 'manual'"), ("active", "INTEGER NOT NULL DEFAULT 1"), ("itg_id", "TEXT"),
                             ("client_winbox", "TEXT NOT NULL DEFAULT 'off'"), ("client_vpn", "INTEGER NOT NULL DEFAULT 0"),
                             ("client_ipam", "INTEGER NOT NULL DEFAULT 0")):
                if col not in cols:
                    c.execute(f"ALTER TABLE orgs ADD COLUMN {col} {ddl}")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS orgs_cw ON orgs(cw_id)")
        if "ipam_devices" in tables and "source_auto" not in {r[1] for r in c.execute("PRAGMA table_info(ipam_devices)")}:
            c.execute("ALTER TABLE ipam_devices ADD COLUMN source_auto INTEGER NOT NULL DEFAULT 0")
        if "ipam_subnets" in tables:
            scols = {r[1] for r in c.execute("PRAGMA table_info(ipam_subnets)")}
            for col, ddl in (("dhcp_size", "INTEGER"), ("dhcp_used", "INTEGER"), ("dhcp_pools", "TEXT"), ("source_name", "TEXT"), ("dhcp_ranges", "TEXT"),
                             ("watch", "INTEGER NOT NULL DEFAULT 0"), ("scan", "INTEGER NOT NULL DEFAULT 0"), ("scan_at", "REAL")):
                if col not in scols:
                    c.execute(f"ALTER TABLE ipam_subnets ADD COLUMN {col} {ddl}")
        if "guest_networks" in tables:   # 4.42: guest SSID on UniFi access points
            gcols = {r[1] for r in c.execute("PRAGMA table_info(guest_networks)")}
            for col in ("unifi_sites", "unifi_state"):
                if col not in gcols:
                    c.execute(f"ALTER TABLE guest_networks ADD COLUMN {col} TEXT")
            for col, ddl in (("rotate", "TEXT NOT NULL DEFAULT 'off'"), ("rotate_day", "INTEGER"), ("rotate_hour", "INTEGER"), ("rotate_notify", "TEXT"),
                             ("rotate_next", "REAL"), ("rotated_at", "REAL"), ("rotate_note", "TEXT"),   # 4.42: scheduled password changes
                             ("gateway", "TEXT NOT NULL DEFAULT 'mikrotik'")):   # 4.42: UniFi-only guest networks
                if col not in gcols:
                    c.execute(f"ALTER TABLE guest_networks ADD COLUMN {col} {ddl}")
        if "log_forwards" in tables:   # 4.42: encrypted (TLS) log forwarding
            if "check_cert" not in {r[1] for r in c.execute("PRAGMA table_info(log_forwards)")}:
                c.execute("ALTER TABLE log_forwards ADD COLUMN check_cert INTEGER NOT NULL DEFAULT 1")
        if "collectors" in tables:   # 4.42: Microsoft DHCP / Active Directory reads
            kcols = {r[1] for r in c.execute("PRAGMA table_info(collectors)")}
            for col, ddl in (("dhcp_data", "TEXT"), ("dhcp_at", "REAL"), ("ad_data", "TEXT"), ("ad_at", "REAL")):
                if col not in kcols:
                    c.execute(f"ALTER TABLE collectors ADD COLUMN {col} {ddl}")
        if "cred_dates" in tables:   # 4.42.1: where Microsoft app secrets were last used from
            ccols = {r[1] for r in c.execute("PRAGMA table_info(cred_dates)")}
            for col, ddl in (("last_ip", "TEXT"), ("last_use", "REAL"), ("odd_ip", "TEXT"), ("odd_at", "REAL"), ("odd_ok", "INTEGER"),
                             ("use_error", "TEXT"), ("use_checked", "REAL")):
                if col not in ccols:
                    c.execute(f"ALTER TABLE cred_dates ADD COLUMN {col} {ddl}")
        if "api_keys" in tables:   # 4.42: expiry, allowed addresses, new-address and refused-use alerts
            kcols = {r[1] for r in c.execute("PRAGMA table_info(api_keys)")}
            for col, ddl in (("expires", "REAL"), ("allow_ips", "TEXT NOT NULL DEFAULT ''"), ("ips_seen", "TEXT NOT NULL DEFAULT '[]'"),
                             ("new_ip", "TEXT"), ("new_ip_at", "REAL"), ("denied_ip", "TEXT"), ("denied_at", "REAL"), ("denied_why", "TEXT")):
                if col not in kcols:
                    c.execute(f"ALTER TABLE api_keys ADD COLUMN {col} {ddl}")
        if "ipam_addresses" in tables:   # 4.40: the switch port an address's MAC is on
            acols = {r[1] for r in c.execute("PRAGMA table_info(ipam_addresses)")}
            for col, ddl in (("port", "TEXT"), ("port_device_id", "INTEGER"), ("port_vid", "INTEGER"), ("port_at", "REAL")):
                if col not in acols:
                    c.execute(f"ALTER TABLE ipam_addresses ADD COLUMN {col} {ddl}")
        if "ipam_devices" in tables:
            idcols = {r[1] for r in c.execute("PRAGMA table_info(ipam_devices)")}
            for col, ddl in (("rack_id", "INTEGER"), ("rack_u", "INTEGER"), ("rack_height", "INTEGER NOT NULL DEFAULT 1"),
                             ("rack_face", "TEXT NOT NULL DEFAULT 'front'"), ("shelf_id", "INTEGER"), ("shelf_pos", "INTEGER"), ("shelf_w", "REAL")):
                if col not in idcols:
                    c.execute(f"ALTER TABLE ipam_devices ADD COLUMN {col} {ddl}")
        if "ipam_rack_items" in tables:   # 4.26: rear-mounted gear; 4.27: things standing on a shelf
            icols = {r[1] for r in c.execute("PRAGMA table_info(ipam_rack_items)")}
            for col, ddl in (("rack_face", "TEXT NOT NULL DEFAULT 'front'"), ("shelf_id", "INTEGER"), ("shelf_pos", "INTEGER"), ("shelf_w", "REAL")):
                if col not in icols:
                    c.execute(f"ALTER TABLE ipam_rack_items ADD COLUMN {col} {ddl}")
        if "ipam_racks" in tables and "room_id" not in {r[1] for r in c.execute("PRAGMA table_info(ipam_racks)")}:
            c.execute("ALTER TABLE ipam_racks ADD COLUMN room_id INTEGER REFERENCES ipam_rooms(id) ON DELETE SET NULL")
        if "ipam_racks" in tables:   # 4.25: rack type, height off the floor and where it stands in its room
            kcols = {r[1] for r in c.execute("PRAGMA table_info(ipam_racks)")}
            for col, ddl in (("form", "TEXT NOT NULL DEFAULT 'four_post'"), ("enclosed", "INTEGER NOT NULL DEFAULT 1"),
                             ("floor_gap_cm", "REAL NOT NULL DEFAULT 0"), ("pos_x_cm", "REAL"), ("pos_y_cm", "REAL"),
                             ("facing", "INTEGER NOT NULL DEFAULT 0")):
                if col not in kcols:
                    c.execute(f"ALTER TABLE ipam_racks ADD COLUMN {col} {ddl}")
        if "ipam_rooms" in tables:   # 4.25: room size, so racks can be placed in it to scale; 4.27: floor and floor-plan spot
            rcols = {r[1] for r in c.execute("PRAGMA table_info(ipam_rooms)")}
            for col, ddl in (("width_cm", "REAL"), ("depth_cm", "REAL"), ("height_cm", "REAL"), ("floor", "INTEGER NOT NULL DEFAULT 1"),
                             ("pos_x_cm", "REAL"), ("pos_y_cm", "REAL"), ("turn", "INTEGER NOT NULL DEFAULT 0"), ("doors", "TEXT")):
                if col not in rcols:
                    c.execute(f"ALTER TABLE ipam_rooms ADD COLUMN {col} {ddl}")
        if "ipam_buildings" in tables:   # 4.27: floors, basements and the building's footprint
            bcols = {r[1] for r in c.execute("PRAGMA table_info(ipam_buildings)")}
            for col, ddl in (("floors", "INTEGER NOT NULL DEFAULT 1"), ("basements", "INTEGER NOT NULL DEFAULT 0"),
                             ("width_cm", "REAL"), ("depth_cm", "REAL"), ("storey_cm", "REAL"), ("outline", "TEXT"), ("entrances", "TEXT"),
                             ("address", "TEXT"), ("site_x_cm", "REAL"), ("site_y_cm", "REAL"), ("site_turn", "REAL NOT NULL DEFAULT 0"), ("walls", "TEXT")):
                if col not in bcols:
                    c.execute(f"ALTER TABLE ipam_buildings ADD COLUMN {col} {ddl}")
        if "ipam_locations" in tables:   # 4.27: site plan grounds and where the plan is on the map
            lcols = {r[1] for r in c.execute("PRAGMA table_info(ipam_locations)")}
            for col, ddl in (("site", "TEXT"), ("site_lat", "REAL"), ("site_lon", "REAL")):
                if col not in lcols:
                    c.execute(f"ALTER TABLE ipam_locations ADD COLUMN {col} {ddl}")
        if "users" in tables and "entra_oid" not in {r[1] for r in c.execute("PRAGMA table_info(users)")}:
            c.execute("ALTER TABLE users ADD COLUMN entra_oid TEXT")
        if "users" in tables and "prefs" not in {r[1] for r in c.execute("PRAGMA table_info(users)")}:
            c.execute("ALTER TABLE users ADD COLUMN prefs TEXT")
        if "users" in tables:
            ucols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
            if "ms_login" not in ucols:
                c.execute("ALTER TABLE users ADD COLUMN ms_login INTEGER NOT NULL DEFAULT 0")
            if "ms_domain" not in ucols:
                c.execute("ALTER TABLE users ADD COLUMN ms_domain TEXT")
            if "sso_provider" not in ucols:
                c.execute("ALTER TABLE users ADD COLUMN sso_provider TEXT")
                c.execute("UPDATE users SET sso_provider='microsoft' WHERE entra_oid IS NOT NULL OR (kind='tech')")   # existing SSO/tech users are Microsoft
            if "photo" not in ucols:
                c.execute("ALTER TABLE users ADD COLUMN photo TEXT")   # Microsoft profile photo (data: URL), refreshed on sign-in
        if "messages" in tables and "always" not in {r[1] for r in c.execute("PRAGMA table_info(messages)")}:
            c.execute("ALTER TABLE messages ADD COLUMN always INTEGER NOT NULL DEFAULT 0")
        if "net_sites" in tables:
            cols = {r[1] for r in c.execute("PRAGMA table_info(net_sites)")}
            for col, ddl in (("wan_ip", "TEXT"), ("matched", "TEXT"), ("org_manual", "INTEGER NOT NULL DEFAULT 0")):
                if col not in cols:
                    c.execute(f"ALTER TABLE net_sites ADD COLUMN {col} {ddl}")
        if "net_devices" in tables:   # 4.43: EnGenius device kinds and licenses
            ncols = {r[1] for r in c.execute("PRAGMA table_info(net_devices)")}
            for col, ddl in (("dev_kind", "TEXT"), ("license", "TEXT"), ("license_until", "REAL")):
                if col not in ncols:
                    c.execute(f"ALTER TABLE net_devices ADD COLUMN {col} {ddl}")
        if "net_accounts" in tables:   # 4.43: EnGenius - the table only allowed 'unifi' and 'uisp' (rebuilt like devices, below)
            sql = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='net_accounts'").fetchone()[0]
            if "CHECK" in sql:
                cols = ", ".join(r[1] for r in c.execute("PRAGMA table_info(net_accounts)"))
                c.execute("PRAGMA foreign_keys=OFF")   # or dropping the old table would take every site and device with it
                try:
                    c.execute("BEGIN")
                    c.execute("CREATE TABLE net_accounts_new" + SCHEMA.split("CREATE TABLE IF NOT EXISTS net_accounts")[1].split("\n);")[0] + "\n)")
                    c.execute(f"INSERT INTO net_accounts_new ({cols}) SELECT {cols} FROM net_accounts")
                    c.execute("DROP TABLE net_accounts")
                    c.execute("ALTER TABLE net_accounts_new RENAME TO net_accounts")
                    c.execute("COMMIT")
                except Exception:
                    if c.in_transaction:
                        c.execute("ROLLBACK")
                    raise
                finally:
                    c.execute("PRAGMA foreign_keys=ON")
        if "ra_users" in tables:
            rcols = {r[1] for r in c.execute("PRAGMA table_info(ra_users)")}
            for col, ddl in (("disabled", "INTEGER NOT NULL DEFAULT 0"), ("expires_at", "REAL"), ("reminded", "INTEGER NOT NULL DEFAULT 0"), ("access", "TEXT")):
                if col not in rcols:
                    c.execute(f"ALTER TABLE ra_users ADD COLUMN {col} {ddl}")
        if "ra_sessions" in tables and "flag" not in {r[1] for r in c.execute("PRAGMA table_info(ra_sessions)")}:
            c.execute("ALTER TABLE ra_sessions ADD COLUMN flag TEXT")
        if "sessions" in tables and "as_user_id" not in {r[1] for r in c.execute("PRAGMA table_info(sessions)")}:
            c.execute("ALTER TABLE sessions ADD COLUMN as_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL")
        if "wg_builds" in tables:
            wcols = {r[1] for r in c.execute("PRAGMA table_info(wg_builds)")}
            for col, ddl in (("bgp_type", "TEXT"), ("hub_as", "INTEGER"), ("client_as", "INTEGER"), ("bgp_state", "TEXT"),
                             ("adopted", "INTEGER NOT NULL DEFAULT 0")):
                if col not in wcols:
                    c.execute(f"ALTER TABLE wg_builds ADD COLUMN {col} {ddl}")
        if "gateway_tunnels" in tables:
            gcols = {r[1] for r in c.execute("PRAGMA table_info(gateway_tunnels)")}
            for col, ddl in (("last_error", "TEXT"), ("last_applied", "REAL"), ("updated_at", "REAL")):
                if col not in gcols:
                    c.execute(f"ALTER TABLE gateway_tunnels ADD COLUMN {col} {ddl}")
        if "gateways" in tables and "update_policy" not in {r[1] for r in c.execute("PRAGMA table_info(gateways)")}:
            c.execute("ALTER TABLE gateways ADD COLUMN update_policy TEXT")
        if "gateways" in tables and "firewall_policy" not in {r[1] for r in c.execute("PRAGMA table_info(gateways)")}:
            c.execute("ALTER TABLE gateways ADD COLUMN firewall_policy TEXT")
        if "ipsec_builds" in tables:
            icols = {r[1] for r in c.execute("PRAGMA table_info(ipsec_builds)")}
            for col, ddl in (("p1_life", "TEXT"), ("p2_life", "TEXT"), ("local_nat", "TEXT NOT NULL DEFAULT '[]'"),
                             ("my_id_type", "TEXT"), ("my_id", "TEXT"), ("remote_id_type", "TEXT"), ("remote_id", "TEXT"),
                             ("adopted", "INTEGER NOT NULL DEFAULT 0")):
                if col not in icols:
                    c.execute(f"ALTER TABLE ipsec_builds ADD COLUMN {col} {ddl}")
        if "upgrades" in tables:
            ucols = {r[1] for r in c.execute("PRAGMA table_info(upgrades)")}
            for col, ddl in (("seq", "INTEGER"), ("sequential", "INTEGER NOT NULL DEFAULT 0"), ("max_fail", "INTEGER"), ("pin_version", "TEXT"),
                             ("cw_ticket_on", "INTEGER NOT NULL DEFAULT 0"), ("cw_ticket", "INTEGER")):
                if col not in ucols:
                    c.execute(f"ALTER TABLE upgrades ADD COLUMN {col} {ddl}")
        if "metrics" in tables:
            mcols = {r[1] for r in c.execute("PRAGMA table_info(metrics)")}
            for col in ("latency", "loss"):
                if col not in mcols:
                    c.execute(f"ALTER TABLE metrics ADD COLUMN {col} REAL")
        if "mpls_builds" in tables:
            if "core_id" not in {r[1] for r in c.execute("PRAGMA table_info(mpls_builds)")}:
                c.execute("ALTER TABLE mpls_builds ADD COLUMN core_id INTEGER REFERENCES mpls_cores(id) ON DELETE SET NULL")
        if "dualwan_builds" in tables:
            if "lan_iface" not in {r[1] for r in c.execute("PRAGMA table_info(dualwan_builds)")}:
                c.execute("ALTER TABLE dualwan_builds ADD COLUMN lan_iface TEXT")
        if "mpls_cores" in tables:
            cc = {r[1] for r in c.execute("PRAGMA table_info(mpls_cores)")}
            if "auto_addr" not in cc:
                c.execute("ALTER TABLE mpls_cores ADD COLUMN auto_addr INTEGER NOT NULL DEFAULT 0")
            if "transit_base" not in cc:
                c.execute("ALTER TABLE mpls_cores ADD COLUMN transit_base TEXT")
        if "devices" in tables:
            info = {r[1]: r for r in c.execute("PRAGMA table_info(devices)")}
            for col, ddl in (("hdd_free", "INTEGER"), ("hdd_total", "INTEGER"), ("bad_blocks", "TEXT"), ("fw_current", "TEXT"),
                             ("fw_upgrade", "TEXT"), ("public_ip", "TEXT"), ("first_seen", "REAL"), ("last_backup_at", "REAL"),
                             ("last_backup_try", "REAL"), ("last_backup_error", "TEXT"), ("thumb_slug", "TEXT"), ("thumb_tried", "REAL"), ("networks", "TEXT"),
                             ("ros_channel", "TEXT"), ("ros_latest", "TEXT"), ("ros_checked", "REAL"), ("ros_status", "TEXT"),
                             ("itg_config_id", "TEXT"), ("itg_synced_at", "REAL"), ("itg_error", "TEXT"),
                             ("vpn_inv", "TEXT"), ("vpn_inv_at", "REAL"), ("api_port", "INTEGER"), ("api_tls_port", "INTEGER"), ("api_tls_fp", "TEXT"), ("api_tls_new", "TEXT"),
                             ("lat", "REAL"), ("lon", "REAL"), ("location", "TEXT"), ("loc_source", "TEXT"),
                             ("neighbors", "TEXT"), ("neighbors_at", "REAL"), ("wg_port", "INTEGER"),
                             ("fw_factory", "TEXT"), ("lc_slug", "TEXT"), ("lc_status", "TEXT"), ("lc_made", "TEXT"), ("lc_checked", "REAL"),
                             ("lc_suggest", "TEXT"), ("lc_suggest_name", "TEXT"), ("lc_suggest_why", "TEXT"),
                             ("dm_mode", "TEXT"), ("dm_flagged", "INTEGER"), ("dm_info", "TEXT"), ("dm_checked", "REAL"),
                             ("sec_target", "TEXT"), ("cve_n", "INTEGER"), ("cve_max", "REAL"), ("sec_info", "TEXT"), ("sec_version", "TEXT"),
                             ("sec_checked", "REAL"), ("health", "TEXT"), ("health_at", "REAL"), ("isp_ifaces", "TEXT"), ("isp_state", "TEXT"), ("bgp_state", "TEXT"), ("bgp_at", "REAL"), ("flows_on", "INTEGER NOT NULL DEFAULT 0"), ("flows_prev", "TEXT"), ("flows_sample", "INTEGER NOT NULL DEFAULT 1"), ("isp_info", "TEXT"),
                             ("last_reboot", "REAL"), ("last_reboot_why", "TEXT"), ("reboot_req", "REAL"), ("tags", "TEXT"), ("kind_override", "TEXT"), ("ping_target", "TEXT"),
                             ("cw_config_id", "INTEGER"), ("conn_mode", "TEXT NOT NULL DEFAULT 'wireguard'"),
                             ("certs", "TEXT"), ("certs_at", "REAL"), ("lte", "TEXT"), ("lte_at", "REAL"),
                             ("containers", "TEXT"), ("containers_at", "REAL"), ("fw_audit", "TEXT"), ("fw_audit_at", "REAL"),
                             ("vrrp", "TEXT"), ("vrrp_at", "REAL"), ("wifi", "TEXT"), ("wifi_at", "REAL"),
                             ("ospf_state", "TEXT"), ("ospf_at", "REAL")):
                if col not in info and "name_custom" in info:   # (older schemas are rebuilt below with every column)
                    c.execute(f"ALTER TABLE devices ADD COLUMN {col} {ddl}")
            if info["org_id"][3] == 1 or "name_custom" not in info:   # org_id NOT NULL (old schema)
                # SQLite's documented way to change a table: build the new one, copy, drop the old, rename the new into place
                # (renaming the OLD table instead would repoint metrics/events at it).
                old = list(info)
                c.execute("PRAGMA foreign_keys=OFF")
                c.execute("BEGIN")
                dev_sql = "CREATE TABLE devices_new" + SCHEMA.split("CREATE TABLE IF NOT EXISTS devices")[1].split(";")[0]
                c.execute(dev_sql)
                new = [r[1] for r in c.execute("PRAGMA table_info(devices_new)")]
                common = ", ".join(x for x in old if x in new)
                c.execute(f"INSERT INTO devices_new ({common}) SELECT {common} FROM devices")
                c.execute("UPDATE devices_new SET name_custom = 1")   # names typed before this change were chosen by a person
                c.execute("DROP TABLE devices")
                c.execute("ALTER TABLE devices_new RENAME TO devices")
                c.execute("COMMIT")
                c.execute("PRAGMA foreign_keys=ON")

    def setting(self, k, default=None):
        r = self.one("SELECT v FROM settings WHERE k=?", (k,))
        return r["v"] if r else default

    def set_setting(self, k, v):
        self.run("INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    def conn(self) -> sqlite3.Connection:
        """ONE connection for the whole process, shared by every thread and used under self.lock.
        (A connection per thread leaked: TikManager starts short-lived threads for every web request, poll round,
        backup, upgrade and task, and their connections piled up until the process ran out of file handles.)"""
        if self._c is None:
            c = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=15000")
            self._c = c
        return self._c

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn().execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        with self.lock:
            r = self.conn().execute(sql, args).fetchone()
            return dict(r) if r else None

    def run(self, sql, args=()):
        with self.lock:
            return self.conn().execute(sql, args).lastrowid

    def many(self, sql, rows):
        """One statement for many rows, in one transaction (batched inserts)."""
        with self.lock:
            c = self.conn()
            c.execute("BEGIN")
            try:
                c.executemany(sql, rows)
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def audit(self, user, action, target="", ip="", detail="", org_id=None):
        self.run("INSERT INTO audit (ts, user, org_id, action, target, ip, detail) VALUES (?,?,?,?,?,?,?)",
                 (time.time(), user, org_id, action, str(target)[:300], ip, json.dumps(detail)[:2000] if not isinstance(detail, str) else detail[:2000]))

    def event(self, device_id, org_id, kind, detail=""):
        self.run("INSERT INTO events (device_id, org_id, ts, kind, detail) VALUES (?,?,?,?,?)", (device_id, org_id, time.time(), kind, detail[:1000]))
