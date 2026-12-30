"use strict";
// IPAM workspace. CSP forbids inline scripts/handlers, so everything binds via addEventListener + data-* delegation.

let me = null, tree = { sections: [], subnets: [], clients: [] }, current = null; // current = {kind:'all'|'section'|'client', id}
let readonly = false;   // client users may VIEW their own IPAM but change nothing (writes are technician-only)
// Global "Customer" selector, shared with the main app via localStorage: "" = all, else an org id (techs only)
let appOrg = "";
try { appOrg = localStorage.getItem("tm.customer") || ""; } catch { /* private window */ }

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, opts = {}) {
  // follow the shared Customer selection on reads, so IPAM shows the same customer as the rest of the app
  if ((opts.method || "GET").toUpperCase() === "GET" && appOrg && me?.kind === "tech" && !/^\/api\/(me|orgs)\b/.test(path)) {
    path += (path.includes("?") ? "&" : "?") + "org=" + encodeURIComponent(appOrg);
  }
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", "X-CSRF-Token": me?.csrf || "", ...(opts.headers || {}) } });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = "/login"; throw new Error("Signed out"); }
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}
const post = async (path, data = {}) => {
  const r = await api(path, { method: "POST", body: JSON.stringify(data) });
  if (/^\/api\/ipam\/(locations|buildings|rooms|racks|devices|import)/.test(path) && typeof countsSoon === "function") countsSoon();
  return r;
};

// Help menu (the "?" icon): a small dropdown to the Help Center's Manual and Knowledge Base
const HELP_ITEMS = [
  { href: "/help#manual", ic: "📘", main: "Manual", sub: "How TikManager works, page by page" },
  { href: "/help#kb", ic: "💡", main: "Knowledge Base", sub: "How-to articles your team writes" },
  { href: "/help#mikrotik", ic: "📡", main: "Official MikroTik docs", sub: "MikroTik's own RouterOS documentation" },
];
function setupHelpMenu() {
  const btn = $("helpBtn"), pop = $("helpPop");
  if (!btn || !pop) return;
  pop.innerHTML = HELP_ITEMS.map((i) => `<a class="help-item" role="menuitem" href="${i.href}"><span class="hi-ic" aria-hidden="true">${i.ic}</span>
    <span class="hi-main"><span>${i.main}</span><span class="hi-sub">${i.sub}</span></span></a>`).join("");
  btn.addEventListener("click", (e) => { e.stopPropagation(); const open = pop.classList.toggle("hidden"); btn.setAttribute("aria-expanded", open ? "false" : "true"); });
  document.addEventListener("click", (e) => { if (!e.target.closest(".help-wrap")) closeHelp(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeHelp(); });
}
function closeHelp() { $("helpPop")?.classList.add("hidden"); $("helpBtn")?.setAttribute("aria-expanded", "false"); }

// ---- data model helpers -------------------------------------------------------------------------------------
function ipToInt(ip) { return ip.split(".").reduce((a, o) => (a << 8 >>> 0) + (+o), 0) >>> 0; }
function intToIp(n) { return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join("."); }
function parseCidr(cidr) {
  const [base, pfxs] = String(cidr).split("/");
  const pfx = +pfxs;
  if (base.includes(":")) return { v6: true, cidr, pfx };            // IPv6: no grid math in beta.1
  // `&` returns a SIGNED 32-bit int, so for a first octet >= 128 (192.168.x, 172.x) net goes negative and the grid
  // loop `for (n=first; n<=last; …)` would run billions of times - coerce back to unsigned with >>> 0.
  const net = (ipToInt(base) & (pfx === 0 ? 0 : (0xffffffff << (32 - pfx)) >>> 0)) >>> 0;
  return { v6: false, pfx, net, size: pfx >= 32 ? 1 : 2 ** (32 - pfx), first: net, last: (net + (pfx >= 32 ? 0 : 2 ** (32 - pfx) - 1)) >>> 0 };
}

// ---- left tree ----------------------------------------------------------------------------------------------
function renderTree() {
  const t = $("tree"); t.textContent = "";
  const all = el("div", "tree-item" + (current?.kind === "all" ? " active" : ""), "All subnets");
  all.dataset.kind = "all"; t.appendChild(all);

  const secWrap = el("div", "tree-group");
  secWrap.appendChild(el("div", "tree-label", "Sections"));
  const roots = tree.sections.filter((s) => !s.parent_id);
  const kids = (pid) => tree.sections.filter((s) => s.parent_id === pid);
  const addSec = (s, depth) => {
    const row = el("div", "tree-item" + (current?.kind === "section" && current.id === s.id ? " active" : ""));
    row.style.paddingLeft = (12 + depth * 14) + "px";
    row.dataset.kind = "section"; row.dataset.id = s.id;
    row.appendChild(el("span", "tree-name", s.name));
    const edit = el("button", "tree-edit", "⋯"); edit.dataset.editsection = s.id; edit.title = "Edit section";
    row.appendChild(edit); secWrap.appendChild(row);
    kids(s.id).forEach((k) => addSec(k, depth + 1));
  };
  if (!roots.length) secWrap.appendChild(el("div", "muted tree-empty", "No sections yet."));
  roots.forEach((s) => addSec(s, 0));
  t.appendChild(secWrap);

  const cliWrap = el("div", "tree-group");
  cliWrap.appendChild(el("div", "tree-label", "Clients"));
  if (!tree.clients.length) cliWrap.appendChild(el("div", "muted tree-empty", "No client subnets yet — Sync from routers."));
  tree.clients.forEach((c) => {
    const row = el("div", "tree-item" + (current?.kind === "client" && current.id === c.id ? " active" : ""));
    row.dataset.kind = "client"; row.dataset.id = c.id;
    row.appendChild(el("span", "tree-name", c.name));
    row.appendChild(el("span", "tree-count", String(c.subnets)));
    cliWrap.appendChild(row);
  });
  t.appendChild(cliWrap);
}

// ---- subnet list --------------------------------------------------------------------------------------------
function currentSubnets() {
  if (!current || current.kind === "all") return tree.subnets;
  if (current.kind === "section") return tree.subnets.filter((s) => s.section_id === current.id);
  return tree.subnets.filter((s) => s.org_id === current.id);
}
function usageBar(s) {
  const wrap = el("div", "usebar");
  const fill = el("span", "usebar-fill"); fill.style.width = Math.min(100, s.usage || 0) + "%";
  if ((s.usage || 0) >= 90) fill.classList.add("hot"); else if ((s.usage || 0) >= 70) fill.classList.add("warm");
  wrap.appendChild(fill);
  const lbl = el("span", "usebar-txt", (s.usage || 0) + "%"); wrap.appendChild(lbl);
  return wrap;
}
// A subnet's DHCP pool fill (how full the pool is - separate from overall subnet usage). null when there's no pool.
function dhcpPoolBar(s, compact) {
  if (!s.dhcp_size) return null;
  const pct = s.dhcp_usage || 0;
  const bar = el("span", "usebar"); bar.style.width = compact ? "90px" : "260px"; bar.style.maxWidth = compact ? "" : "40vw";
  const fill = el("span", "usebar-fill"); fill.style.width = Math.min(100, pct) + "%";
  if (pct >= 90) fill.classList.add("hot"); else if (pct >= 70) fill.classList.add("warm");
  bar.appendChild(fill);
  bar.appendChild(el("span", "usebar-txt", pct + "%"));
  if (s.dhcp_pools) bar.title = `DHCP pool chain: ${s.dhcp_pools}`;
  if (compact) return bar;
  const row = el("div"); row.style.cssText = "display:flex;align-items:center;gap:10px;margin:4px 0 12px";
  const lbl = el("span"); lbl.style.cssText = "font-size:13px;white-space:nowrap";
  lbl.appendChild(el("b", null, "DHCP pool "));
  lbl.appendChild(document.createTextNode(`${s.dhcp_used} / ${s.dhcp_size}` + (pct >= 100 ? " · FULL" : pct >= 90 ? " · near full" : "")));
  row.appendChild(lbl); row.appendChild(bar);
  return row;
}
function showSubnets() {
  const m = $("main"); m.textContent = "";
  const head = el("div", "main-head");
  const title = current?.kind === "client" ? (tree.clients.find((c) => c.id === current.id)?.name || "Client")
    : current?.kind === "section" ? (tree.sections.find((s) => s.id === current.id)?.name || "Section") : "All subnets";
  head.appendChild(el("h1", null, title));
  const actions = el("div", "main-head-actions");
  if (!readonly) {
    const addBtn = el("button", "btn primary", "+ Subnet"); addBtn.dataset.newsubnet = "1"; actions.appendChild(addBtn);
    if (current?.kind === "client") { const sb = el("button", "btn", "Sync this client"); sb.dataset.syncorg = current.id; actions.appendChild(sb); }
  }
  head.appendChild(actions); m.appendChild(head);

  const rows = currentSubnets();
  if (!rows.length) { m.appendChild(el("p", "muted pad", "No subnets here yet. Add one, or Sync from routers to discover them.")); return; }
  const tbl = el("table", "ipam-table");
  const cols = ["Subnet", "Name", "Client", "Router", "Usage", "Source"]; if (!readonly) cols.push("");
  const thead = el("tr"); cols.forEach((h) => thead.appendChild(el("th", null, h)));
  const th = el("thead"); th.appendChild(thead); tbl.appendChild(th);
  const tb = el("tbody");
  rows.forEach((s) => {
    const tr = el("tr", "sub-row"); tr.dataset.subnet = s.id;
    const c0 = el("td"); const a = el("a", "cidr", s.cidr); a.dataset.subnet = s.id; c0.appendChild(a);
    if (s.reserved) c0.appendChild(el("span", "pill reserved", "reserved"));
    tr.appendChild(c0);
    tr.appendChild(el("td", null, s.name || ""));
    tr.appendChild(el("td", null, s.org || ""));
    const rc = el("td", "muted");
    if (s.router) { const a = el("a", null, s.router); a.href = "/#router/" + s.device_id; rc.appendChild(a); if (s.interface) rc.appendChild(el("span", "muted small", " · " + s.interface)); }
    else if (s.source_name) rc.textContent = s.source_name;   // e.g. "UniFi · <site>" for a UniFi-discovered subnet
    else rc.textContent = s.interface || "";
    tr.appendChild(rc);
    const cu = el("td"); cu.appendChild(usageBar(s));
    const pb = dhcpPoolBar(s, true);
    if (pb) { const dr = el("div"); dr.style.cssText = "display:flex;align-items:center;gap:4px;margin-top:3px"; const t = el("span", "muted"); t.style.fontSize = "10px"; t.textContent = "DHCP"; dr.appendChild(t); dr.appendChild(pb); cu.appendChild(dr); }
    tr.appendChild(cu);
    const cs = el("td"); cs.appendChild(el("span", "pill " + (s.source === "discovered" ? "disc" : "man"), s.source)); tr.appendChild(cs);
    if (!readonly) { const last = el("td"); const del = el("button", "btn tiny danger", "Delete"); del.dataset.delsubnet = s.id; last.appendChild(del); tr.appendChild(last); }
    tb.appendChild(tr);
  });
  tbl.appendChild(tb); m.appendChild(tbl);
}

// ---- subnet detail + visual map ----------------------------------------------------------------------------
const STATUSES = ["free", "used", "reserved", "dhcp", "offline", "gateway"];
async function showSubnet(id) {
  const m = $("main"); m.textContent = "Loading…";
  let d;
  try { d = await api("/api/ipam/subnets/" + id); } catch (e) { m.textContent = e.message; return; }
  m.textContent = "";
  const head = el("div", "main-head");
  const h = el("h1", null, d.cidr); if (d.reserved) h.appendChild(el("span", "pill reserved", " reserved"));
  head.appendChild(h);
  const acts = el("div", "main-head-actions");
  const back = el("button", "btn", "← Subnets"); back.dataset.back = "1"; acts.appendChild(back);
  if (!readonly) {
    const edit = el("button", "btn", "Edit"); edit.dataset.editsubnet = d.id; acts.appendChild(edit);
    const split = el("button", "btn", "Split"); split.dataset.splitsubnet = d.id; acts.appendChild(split);
    if (d.device_id && d.family !== 6) {
      const sc = el("button", "btn", "Scan"); sc.dataset.scansubnet = d.id;
      sc.title = "Sweep this subnet from " + (d.router || "its router") + " for quiet devices, and look up their DNS names"; acts.appendChild(sc);
    }
    const addA = el("button", "btn primary", "+ Address"); addA.dataset.newaddr = d.id; acts.appendChild(addA);
  }
  if (!canIpam()) { const rq = el("button", "btn primary", "Request an address"); rq.dataset.reqnew = d.id; acts.appendChild(rq); }
  head.appendChild(acts); m.appendChild(head);

  const meta = el("div", "meta-row");
  const chip = (k, v) => { const c = el("span", "chip"); c.appendChild(el("b", null, k + " ")); c.appendChild(document.createTextNode(v)); return c; };
  meta.appendChild(chip("Name", d.name || "—"));
  meta.appendChild(chip("Client", d.org || "—"));
  if (d.router) {   // which router this subnet lives on - click through to its page to find the gear behind an IP
    const rc = el("span", "chip"); rc.appendChild(el("b", null, "Router "));
    const a = el("a", null, d.router); a.href = "/#router/" + d.device_id; a.title = "Open this router";
    rc.appendChild(a); if (d.interface) rc.appendChild(el("span", "muted small", " · " + d.interface));
    meta.appendChild(rc);
  } else if (d.source_name) meta.appendChild(chip("Discovered on", d.source_name));   // UniFi-sourced: show its site/console
  if (d.vlan) meta.appendChild(chip("VLAN", d.vlan));
  if (d.vrf) meta.appendChild(chip("VRF", d.vrf));
  meta.appendChild(chip("Gateway", d.gateway || "—"));
  meta.appendChild(chip("Usable", String(d.usable)));
  meta.appendChild(chip("Used", (d.used_total || 0) + " (" + (d.usage || 0) + "%)"));
  meta.appendChild(chip("Source", d.source));
  if (d.threshold != null) meta.appendChild(chip("Alert at", d.threshold + "%"));
  if (d.watch) meta.appendChild(chip("Watching", "new devices"));
  if (d.scan || d.scan_at) meta.appendChild(chip("Scanned", (d.scan_at ? fmtAgo(d.scan_at) : "not yet") + (d.scan ? " · with each sync" : "")));
  const sv = custOf(d);
  scopeFields("subnet").forEach((f) => { if (sv[String(f.id)]) meta.appendChild(chip(f.name, sv[String(f.id)])); });
  m.appendChild(meta);
  const dhcpRow = dhcpPoolBar(d, false); if (dhcpRow) m.appendChild(dhcpRow);

  const byIp = {}; (d.addresses || []).forEach((a) => (byIp[a.ip] = a));
  m.appendChild(renderMap(d, byIp));

  // address table
  if ((d.addresses || []).length) {
    const tbl = el("table", "ipam-table");
    const af = scopeFields("address");
    const hasPort = d.addresses.some((a) => a.port);
    const acols = ["IP", "Status", "Hostname", "MAC", ...(hasPort ? ["Switch port"] : []), "Owner", ...af.map((f) => f.name), "Source"];
    if (!readonly) acols.push("");
    const tr = el("tr"); acols.forEach((x) => tr.appendChild(el("th", null, x)));
    const th = el("thead"); th.appendChild(tr); tbl.appendChild(th);
    const tb = el("tbody");
    d.addresses.slice().sort((a, b) => (a.ip_sort || 0) - (b.ip_sort || 0)).forEach((a) => {
      const r = el("tr");
      r.appendChild(el("td", "mono", a.ip));
      const st = el("td"); st.appendChild(statusPill(a.status)); r.appendChild(st);
      const hn = el("td", null, a.hostname || "");   // the reverse-DNS name a scan found, when it says something the hostname doesn't
      if (a.ptr) {
        hn.title = "Reverse DNS: " + a.ptr;
        if (a.ptr.split(".")[0].toLowerCase() !== (a.hostname || "").toLowerCase()) {   // only when it names it differently
          const p = el("span", "muted small block mono nowrap", a.ptr); p.title = "Reverse DNS (PTR)"; hn.appendChild(p);
        }
      }
      r.appendChild(hn);
      r.appendChild(el("td", "mono muted", a.mac || ""));
      if (hasPort) {   // where its MAC was last seen in a router's bridge host table
        const pc = el("td", "nowrap");
        if (a.port) {
          pc.appendChild(el("span", "mono", a.port));
          pc.appendChild(el("span", "muted small block", (a.port_device || "router") + (a.port_vid ? " · VLAN " + a.port_vid : "")));
          pc.title = "Last seen there " + fmtAgo(a.port_at);
        }
        r.appendChild(pc);
      }
      r.appendChild(el("td", null, a.owner || ""));
      const av = custOf(a); af.forEach((f) => r.appendChild(el("td", null, av[String(f.id)] || "")));
      r.appendChild(el("td", "muted", a.source));
      if (!readonly) {
        const last = el("td"); const e = el("button", "btn tiny", "Edit"); e.dataset.editaddr = a.id; e.dataset.subnet = d.id; last.appendChild(e);
        const del = el("button", "btn tiny danger", "×"); del.dataset.deladdr = a.id; del.dataset.subnet = d.id; last.appendChild(del);
        r.appendChild(last);
      }
      tb.appendChild(r);
    });
    tbl.appendChild(tb); m.appendChild(tbl);
  }
  current = { ...current, subnet: d.id };
}
function statusPill(s) { const p = el("span", "pill st-" + s, s); return p; }

function renderMap(d, byIp) {
  const wrap = el("div", "map-wrap");
  const legend = el("div", "legend");
  STATUSES.forEach((s) => { const l = el("span", "legend-item"); l.appendChild(el("span", "dot dot-" + s)); l.appendChild(document.createTextNode(s)); legend.appendChild(l); });
  if ((d.dhcp_ranges || []).length) { const l = el("span", "legend-item"); l.appendChild(el("span", "dot dot-dhcppool")); l.appendChild(document.createTextNode("DHCP pool")); legend.appendChild(l); }
  wrap.appendChild(legend);
  const p = parseCidr(d.cidr);
  if (p.v6) { wrap.appendChild(el("p", "muted", "Visual map is IPv4-only for now.")); return wrap; }
  if (p.size > 4096) {                       // big subnet: /24 occupancy heatmap with drill-down
    wrap.appendChild(heatmap(d, byIp, p));
    return wrap;
  }
  wrap.appendChild(grid(d, byIp, p.first, p.last));
  return wrap;
}
// The subnet's DHCP pool range(s) as unsigned-int [lo, hi] pairs, for shading the map.
function dhcpRangeInts(d) {
  return (d.dhcp_ranges || []).map((r) => [ipToInt(r[0]) >>> 0, ipToInt(r[1]) >>> 0]).filter((r) => r[0] && r[1]);
}
function grid(d, byIp, first, last) {
  const g = el("div", "ipgrid");
  const netIp = intToIp(first), bcast = intToIp(last);
  const dr = dhcpRangeInts(d);
  const inDhcp = (n) => dr.some(([lo, hi]) => (n >>> 0) >= lo && (n >>> 0) <= hi);
  for (let n = first; n <= last; n++) {
    const ip = intToIp(n);
    let status = "free";
    const a = byIp[ip];
    if (a) status = a.status;
    else if (ip === d.gateway) status = "gateway";
    else if ((last - first) >= 3 && (ip === netIp || ip === bcast)) status = "reserved";
    const cell = el("span", "cell cell-" + status);
    const dhcp = inDhcp(n) && status !== "gateway";
    if (dhcp) cell.classList.add("in-dhcp");
    cell.title = ip + (a ? " · " + a.status + (a.hostname ? " · " + a.hostname : "") : " · free") + (dhcp ? " · in DHCP pool" : "");
    cell.dataset.ip = ip; cell.dataset.subnet = d.id; if (a) cell.dataset.addr = a.id;
    g.appendChild(cell);
  }
  return g;
}
function heatmap(d, byIp, p) {
  const wrap = el("div"); wrap.appendChild(el("p", "muted small", "Large subnet — showing /24 blocks by occupancy. Click a block to open it."));
  const blocks = el("div", "heatblocks");
  const used = {};
  Object.values(byIp).forEach((a) => { const b = (ipToInt(a.ip) & 0xffffff00) >>> 0; used[b] = (used[b] || 0) + 1; });
  for (let b = (p.first & 0xffffff00) >>> 0; b <= p.last; b = (b + 256) >>> 0) {
    const n = used[b] || 0;
    const cell = el("span", "heatcell");
    const lvl = n === 0 ? 0 : n < 8 ? 1 : n < 32 ? 2 : n < 128 ? 3 : 4;
    cell.classList.add("heat-" + lvl);
    cell.title = intToIp(b) + "/24 · " + n + " in use";
    cell.textContent = intToIp(b).split(".").slice(2).join(".");
    cell.dataset.block = b; cell.dataset.subnet = d.id;
    blocks.appendChild(cell);
    if (b > 0xffffff00) break;
  }
  wrap.appendChild(blocks);
  return wrap;
}
function showBlock(d, byIp, base) {        // drill into one /24 of a big subnet
  const m = $("main");
  const old = m.querySelector(".block-drill"); if (old) old.remove();
  const wrap = el("div", "block-drill");
  wrap.appendChild(el("h3", null, intToIp(base) + "/24"));
  wrap.appendChild(grid(d, byIp, base, (base + 255) >>> 0));
  m.appendChild(wrap);
  wrap.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// ---- dialogs (sections / subnets / addresses / split / calculator) ------------------------------------------
let dlgSave = null;
function openDlg(title, bodyEl, onSave) {
  $("dlgTitle").textContent = title; const b = $("dlgBody"); b.textContent = ""; b.appendChild(bodyEl);
  $("dlgMsg").classList.add("hidden"); $("dlgSave").classList.toggle("hidden", !onSave); dlgSave = onSave;
  $("dlg").showModal();
}
function field(label, input) { const l = el("label", "field", label + " "); l.appendChild(input); return l; }
function inp(id, val, ph) { const i = el("input"); i.id = id; if (val != null) i.value = val; if (ph) i.placeholder = ph; return i; }
// ---- lengths (room size, rack position / height off the floor). Stored in cm; shown in each person's units ----
function lenUnits() { return me?.prefs?.units || (navigator.language === "en-US" ? "imperial" : "metric"); }
async function setLenUnits(u) {
  if (!me) return; me.prefs = { ...(me.prefs || {}), units: u };
  try { await post("/api/me/prefs", { units: u }); } catch { /* still applies for this visit */ }
}
// For display: 16′ 5″ or 5.00 m / 120 cm
function fmtLen(cm) {
  if (cm == null || cm === "") return "";
  if (lenUnits() === "imperial") { const i = Math.round(cm / 2.54), f = Math.floor(i / 12), r = i % 12; return f ? f + "′" + (r ? " " + r + "″" : "") : r + "″"; }
  return cm >= 100 ? (cm / 100).toFixed(2) + " m" : Math.round(cm) + " cm";
}
// For an input box: 16' 5" or 5 m - something parseLen() reads back exactly
function lenValue(cm) {
  if (cm == null || cm === "") return "";
  if (lenUnits() === "imperial") { const i = Math.round(cm / 2.54), f = Math.floor(i / 12), r = i % 12; return f ? f + "'" + (r ? " " + r + '"' : "") : r + '"'; }
  return cm >= 100 ? +(cm / 100).toFixed(2) + " m" : Math.round(cm) + " cm";
}
// Read what someone typed: 16' 5", 16ft 5in, 5 in, 5.2 m, 120 cm, 1200 mm, or a bare number (feet / metres). Blank -> null.
function parseLen(v) {
  v = String(v == null ? "" : v).trim().toLowerCase().replace(/[′’]/g, "'").replace(/[″”]/g, '"');
  if (!v) return null;
  const n = "(\\d+(?:\\.\\d+)?)"; let m;
  if ((m = v.match(new RegExp("^" + n + "\\s*(?:'|ft|feet|foot)\\s*(?:" + n + "\\s*(?:\"|in|inch|inches)?)?$")))) return (+m[1] * 12 + +(m[2] || 0)) * 2.54;
  if ((m = v.match(new RegExp("^" + n + "\\s*(?:\"|in|inch|inches)$")))) return +m[1] * 2.54;
  if ((m = v.match(new RegExp("^" + n + "\\s*cm$")))) return +m[1];
  if ((m = v.match(new RegExp("^" + n + "\\s*mm$")))) return +m[1] / 10;
  if ((m = v.match(new RegExp("^" + n + "\\s*m$")))) return +m[1] * 100;
  if ((m = v.match(new RegExp("^" + n + "$")))) return +m[1] * (lenUnits() === "imperial" ? 30.48 : 100);
  return NaN;
}
function lenField(id, label) {   // read a length input; throws a plain-English error the dialog shows
  const v = parseLen($(id).value);
  if (Number.isNaN(v)) throw new Error(label + " isn't a length I can read - try " + (lenUnits() === "imperial" ? `12' 6" or 3 ft` : "3.5 m or 120 cm") + ".");
  return v == null ? null : Math.round(v * 10) / 10;
}
const lenHint = () => (lenUnits() === "imperial" ? `e.g. 16' 5"` : "e.g. 5 m");

// ---- custom fields (Settings > Custom fields): extra inputs on the subnet / address dialogs ---------------------
const scopeFields = (scope) => fieldsCache.filter((f) => f.scope === scope);
function custOf(rec) { try { return (typeof rec?.custom === "string" ? JSON.parse(rec.custom) : rec?.custom) || {}; } catch { return {}; } }
function customInputs(scope, rec) {
  const box = el("div"), vals = custOf(rec);
  scopeFields(scope).forEach((f) => {
    const v = vals[String(f.id)] || "";
    let input;
    if (f.kind === "list") input = sel("cf_" + f.id, [{ value: "", label: "(none)" }, ...f.choices.map((c) => ({ value: c, label: c }))], v);
    else { input = inp("cf_" + f.id, v); if (f.kind === "number") input.inputMode = "decimal"; if (f.kind === "date") input.type = "date"; }
    box.appendChild(field(f.name, input));
  });
  return box;
}
function readCustom(scope) {
  const out = {}; scopeFields(scope).forEach((f) => { const i = $("cf_" + f.id); if (i) out[f.id] = i.value; }); return out;
}
function checkbox(id, label, checked, hint) {
  const l = el("label", "field check"); const c = el("input"); c.type = "checkbox"; c.id = id; c.checked = !!checked;
  l.appendChild(c); l.appendChild(document.createTextNode(" " + label));
  if (hint) l.appendChild(el("span", "muted small block", hint));
  return l;
}

// ---- history of one IP (who added / changed / removed it, when discovery saw it, a different MAC) -------------------
const HIST_KIND = { new: "Added", changed: "Changed", mac: "Different MAC", moved: "Moved port", removed: "Removed" };
async function historyBox(subnetId, ip) {
  const box = el("details", "ip-history"); box.appendChild(el("summary", null, "History of " + ip));
  const body = el("div", "muted small", "Loading…"); box.appendChild(body);
  box.addEventListener("toggle", async () => {
    if (!box.open || box.dataset.loaded) return;
    box.dataset.loaded = "1";
    let h; try { h = (await api(`/api/ipam/history?subnet=${subnetId}&ip=${encodeURIComponent(ip)}`)).history || []; } catch (e) { body.textContent = e.message; return; }
    body.textContent = "";
    if (!h.length) { body.textContent = "Nothing recorded for this address yet."; return; }
    const ul = el("ul", "hist-list");
    h.forEach((x) => {
      const li = el("li");
      li.appendChild(el("b", null, (HIST_KIND[x.kind] || x.kind) + " "));
      li.appendChild(el("span", "muted", new Date(x.at * 1000).toLocaleString() + (x.by ? " · " + x.by : "")));
      const ch = Object.entries(x.changes || {});
      if (ch.length) li.appendChild(el("div", "hist-ch", ch.map(([k, [a, b]]) => (a == null || a === "" ? `${k}: ${b}` : b == null || b === "" ? `${k}: ${a} (cleared)` : `${k}: ${a} → ${b}`)).join(" · ")));
      ul.appendChild(li);
    });
    body.appendChild(ul);
  });
  return box;
}

// ---- Settings: scheduled sync + custom fields -------------------------------------------------------------------
async function settingsDialog() {
  let st = {}; try { st = await api("/api/ipam/settings"); } catch (e) { return toast(e.message); }
  await loadFields();
  const box = el("div");
  box.appendChild(el("h3", null, "Scheduled sync"));
  box.appendChild(el("p", "muted small", "TikManager syncs every client's routers (and UniFi / UISP / EnGenius) in the background, so usage, each IP's history and " +
    "the IPAM alerts (Alerts settings: subnet filling up, new device on a watched subnet) stay current. 0 turns it off." +
    (st.last_auto ? " Last run: " + new Date(st.last_auto * 1000).toLocaleString() + "." : "")));
  const mins = inp("f_auto", st.auto_minutes ?? 60); mins.type = "number"; mins.min = "0"; mins.max = "1440";
  box.appendChild(field("Sync every (minutes)", mins));
  box.appendChild(el("h3", null, "Street maps"));
  box.appendChild(el("p", "muted small", "The Locations map zooms down to the street on map squares this server fetches and keeps for 30 days - your " +
    "browser only ever loads from TikManager. Only the squares' numbers go to the map service (they do show which area is being looked at), " +
    "never a client's name." + (st.admin ? "" : " An administrator can point it at another tile service.")));
  const tOpts = [{ value: "osm", label: "OpenStreetMap" }, { value: "off", label: "Off - the globe only" }];
  if (st.admin || st.map_tiles === "custom") tOpts.push({ value: "custom", label: "Another tile service" });
  const tSel = sel("f_tiles", tOpts, st.map_tiles || "osm"); tSel.disabled = !st.admin && st.map_tiles === "custom";
  box.appendChild(field("Street maps from", tSel));
  const tUrl = inp("f_tiles_url", st.map_tiles_url || "", "https://tile.example.com/{z}/{x}/{y}.png"); tUrl.disabled = !st.admin;
  const tUrlField = field("Tile address", tUrl); tUrlField.hidden = tSel.value !== "custom"; box.appendChild(tUrlField);
  tSel.addEventListener("change", () => { tUrlField.hidden = tSel.value !== "custom"; });
  box.appendChild(el("h3", null, "Custom fields"));
  box.appendChild(el("p", "muted small", "Extra details to keep on each subnet or address - a circuit ID, a cost centre, a warranty date. They show in the " +
    "edit dialogs and the address table, are searchable, and go in the CSV export (and are read back on import, by column name)."));
  const list = el("div", "cf-list");
  const draw = () => {
    list.textContent = "";
    if (!fieldsCache.length) list.appendChild(el("p", "muted", "No custom fields yet."));
    fieldsCache.forEach((f) => {
      const row = el("div", "cf-row");
      row.appendChild(el("b", null, f.name));
      row.appendChild(el("span", "muted small", ` ${f.scope === "subnet" ? "subnets" : "addresses"} · ${f.kind}${f.kind === "list" ? ": " + f.choices.join(", ") : ""}`));
      const del = el("button", "btn tiny danger", "Remove"); del.type = "button";
      del.addEventListener("click", async () => {
        if (!confirm(`Remove the field ${f.name}? The values already entered stay stored but are no longer shown.`)) return;
        try { await post(`/api/ipam/fields/${f.id}/delete`); await loadFields(); draw(); } catch (e) { toast(e.message); }
      });
      row.appendChild(del); list.appendChild(row);
    });
  };
  draw(); box.appendChild(list);
  const add = el("div", "cf-add");
  add.appendChild(field("New field", inp("cf_name", "", "e.g. Circuit ID")));
  add.appendChild(field("On", sel("cf_scope", [{ value: "address", label: "Addresses" }, { value: "subnet", label: "Subnets" }], "address")));
  const kindSel = sel("cf_kind", [{ value: "text", label: "Text" }, { value: "number", label: "Number" }, { value: "date", label: "Date" }, { value: "list", label: "Pick from a list" }], "text");
  add.appendChild(field("Type", kindSel));
  const choices = field("Choices (comma-separated)", inp("cf_choices", "", "e.g. Fiber, Cable, LTE")); choices.hidden = true; add.appendChild(choices);
  const addBtn = el("button", "btn", "Add field"); addBtn.type = "button"; add.appendChild(addBtn);
  box.appendChild(add);
  kindSel.addEventListener("change", () => { choices.hidden = kindSel.value !== "list"; });
  addBtn.addEventListener("click", async () => {
    $("dlgMsg").classList.add("hidden");
    try {
      await post("/api/ipam/fields", { name: $("cf_name").value, scope: $("cf_scope").value, kind: kindSel.value, choices: $("cf_choices").value });
      $("cf_name").value = ""; $("cf_choices").value = ""; await loadFields(); draw();
    } catch (e) { const m = $("dlgMsg"); m.textContent = e.message; m.classList.remove("hidden"); }
  });
  openDlg("IPAM settings", box, async () => {
    await post("/api/ipam/settings", { auto_minutes: +$("f_auto").value || 0,
      ...(tSel.disabled ? {} : { map_tiles: tSel.value, map_tiles_url: tUrl.value.trim() }) });
    toast("Saved.");
  });
}

function sel(id, opts, val) { const s = el("select"); s.id = id; opts.forEach((o) => { const op = el("option", null, o.label); op.value = o.value; if (String(o.value) === String(val)) op.selected = true; s.appendChild(op); }); return s; }

function sectionDialog(s) {
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", s?.name || "", "e.g. Core infrastructure")));
  box.appendChild(field("Description", inp("f_desc", s?.description || "")));
  const parents = [{ value: "", label: "(top level)" }, ...tree.sections.filter((x) => x.id !== s?.id).map((x) => ({ value: x.id, label: x.name }))];
  box.appendChild(field("Inside section", sel("f_parent", parents, s?.parent_id || "")));
  let del = null;
  if (s?.id) { del = el("button", "btn danger", "Delete section"); del.type = "button"; del.dataset.delsection = s.id; box.appendChild(del); }
  openDlg(s?.id ? "Edit section" : "New section", box, async () => {
    await post("/api/ipam/sections", { id: s?.id, name: $("f_name").value, description: $("f_desc").value, parent_id: $("f_parent").value || null });
    await reload();
  });
}
function subnetDialog(s) {
  const box = el("div");
  box.appendChild(field("Subnet (CIDR)", inp("f_cidr", s?.cidr || "", "192.168.10.0/24")));
  box.appendChild(field("Name", inp("f_name", s?.name || "")));
  const clientOpts = [{ value: "", label: "(none)" }, ...tree.clients.map((c) => ({ value: c.id, label: c.name }))];
  // clients list only has those with subnets; include the current one regardless
  box.appendChild(field("Client", sel("f_org", clientOpts, s?.org_id || (current?.kind === "client" ? current.id : ""))));
  const secOpts = [{ value: "", label: "(none)" }, ...tree.sections.map((x) => ({ value: x.id, label: x.name }))];
  box.appendChild(field("Section", sel("f_section", secOpts, s?.section_id || (current?.kind === "section" ? current.id : ""))));
  const vlanOpts = [{ value: "", label: "(none)" }, ...vlansCache.map((v) => ({ value: v.id, label: `VLAN ${v.number}` + (v.name ? ` · ${v.name}` : "") }))];
  box.appendChild(field("VLAN", sel("f_vlan", vlanOpts, s?.vlan_id || "")));
  const vrfOpts = [{ value: "", label: "(none)" }, ...vrfsCache.map((v) => ({ value: v.id, label: `${v.name} (${v.rd})` }))];
  box.appendChild(field("VRF", sel("f_vrf", vrfOpts, s?.vrf_id || "")));
  box.appendChild(field("Gateway", inp("f_gw", s?.gateway || "")));
  // DHCP pool range - fill in to show the pool on the block map when it wasn't imported from a router.
  const r0 = (s?.dhcp_ranges || [])[0] || ["", ""];
  box.appendChild(field("DHCP pool start", inp("f_dhcp_start", r0[0] || "", "e.g. 192.168.10.100")));
  box.appendChild(field("DHCP pool end", inp("f_dhcp_end", r0[1] || "", "e.g. 192.168.10.200")));
  box.appendChild(field("Notes", inp("f_notes", s?.notes || "")));
  box.appendChild(customInputs("subnet", s));
  const thr = inp("f_thr", s?.threshold ?? "", "80"); thr.type = "number"; thr.min = "1"; thr.max = "100";
  box.appendChild(field("Alert when this full (%)", thr));
  box.appendChild(checkbox("f_watch", "Watch: alert on a new device, or an address answering from a different MAC", s?.watch,
    "Turn the IPAM alerts on and pick where they go in Alerts settings."));
  if (s?.device_id) box.appendChild(checkbox("f_scan", "Scan: sweep it from its router with each scheduled sync", s?.scan,
    "Finds devices that never show in the router's ARP or DHCP tables, and their names from the client's own DNS. Up to a /22."));
  openDlg(s?.id ? "Edit subnet" : "New subnet", box, async () => {
    await post("/api/ipam/subnets", { id: s?.id, cidr: $("f_cidr").value, name: $("f_name").value, org_id: $("f_org").value || null,
      section_id: $("f_section").value || null, vlan_id: $("f_vlan").value || null, vrf_id: $("f_vrf").value || null, gateway: $("f_gw").value,
      dhcp_start: $("f_dhcp_start").value, dhcp_end: $("f_dhcp_end").value, notes: $("f_notes").value,
      threshold: $("f_thr").value, watch: $("f_watch").checked, ...($("f_scan") ? { scan: $("f_scan").checked } : {}),
      custom: readCustom("subnet") });
    await reload();
    if (s?.id && current?.subnet === s.id) await showSubnet(s.id);
  });
}
function addrDialog(subnetId, a, ip) {
  const box = el("div");
  // Pre-fill the first three octets from the subnet so you only type the last octet when adding an address.
  let ipVal = a?.ip || ip || "";
  if (!ipVal) {
    const sub = (tree.subnets || []).find((s) => s.id === subnetId);
    const net = sub && sub.cidr && !sub.cidr.includes(":") ? sub.cidr.split("/")[0].split(".") : null;
    if (net && net.length === 4) ipVal = net.slice(0, 3).join(".") + ".";
  }
  const ipInput = inp("f_ip", ipVal);
  box.appendChild(field("IP", ipInput));
  if (ipVal.endsWith(".")) setTimeout(() => { ipInput.focus(); ipInput.setSelectionRange(ipVal.length, ipVal.length); }, 30);
  box.appendChild(field("Status", sel("f_status", ["used", "reserved", "dhcp", "offline", "gateway"].map((x) => ({ value: x, label: x })), a?.status || "used")));
  box.appendChild(field("Hostname", inp("f_host", a?.hostname || "")));
  box.appendChild(field("MAC", inp("f_mac", a?.mac || "")));
  box.appendChild(field("Owner", inp("f_owner", a?.owner || "")));
  box.appendChild(field("DNS name", inp("f_dns", a?.dns_name || "")));
  box.appendChild(field("PTR (reverse DNS)", inp("f_ptr", a?.ptr || "")));
  box.appendChild(field("Notes", inp("f_notes", a?.notes || "")));
  box.appendChild(customInputs("address", a));
  // promote this IP to a device: opens the device-create dialog pre-filled with what we already know
  const theIp = a?.ip || ip || "";
  if (theIp && !theIp.endsWith(".")) historyBox(subnetId, theIp).then((h) => box.appendChild(h));   // also for a free IP: who had it before
  if (theIp && !readonly) {
    const row = el("div", "pad-t");
    const mk = el("button", "btn", "Make this IP a device →"); mk.type = "button";
    mk.addEventListener("click", () => {
      $("dlg").close();
      const org = (tree.subnets.find((s) => s.id === subnetId) || {}).org_id || "";
      deviceDialog({ name: a?.hostname || theIp, management_ip: theIp, org_id: org });
    });
    row.appendChild(mk); box.appendChild(row);
  }
  openDlg(a?.id ? "Edit " + a.ip : "New address", box, async () => {
    await post("/api/ipam/addresses", { id: a?.id, subnet_id: subnetId, ip: $("f_ip").value, status: $("f_status").value,
      hostname: $("f_host").value, mac: $("f_mac").value, owner: $("f_owner").value, dns_name: $("f_dns").value, ptr: $("f_ptr").value, notes: $("f_notes").value,
      custom: readCustom("address") });
    await showSubnet(subnetId);
  });
}
function splitDialog(s) {
  const box = el("div");
  box.appendChild(el("p", "muted", "Split " + s.cidr + " into equal smaller subnets."));
  const cur = parseCidr(s.cidr).pfx;
  box.appendChild(field("New prefix", inp("f_pfx", cur + 1)));
  openDlg("Split " + s.cidr, box, async () => {
    const r = await post("/api/ipam/subnets/" + s.id + "/split", { prefix: +$("f_pfx").value });
    await reload(); toast("Created " + r.created + " of " + r.children + " subnets.");
  });
}
function calcDialog() {
  const box = el("div", "calc");
  box.appendChild(field("Subnet (CIDR)", inp("c_cidr", "192.168.1.0/24")));
  const out = el("pre", "calc-out"); out.id = "c_out"; box.appendChild(out);
  const run = () => {
    try {
      const p = parseCidr($("c_cidr").value.trim());
      if (p.v6) { out.textContent = "IPv6 — calculator is IPv4-only for now."; return; }
      const mask = intToIp((p.pfx === 0 ? 0 : (0xffffffff << (32 - p.pfx)) >>> 0));
      const usable = p.pfx >= 31 ? p.size : p.size - 2;
      out.textContent = `Network:   ${intToIp(p.net)}/${p.pfx}\nNetmask:   ${mask}\nFirst host: ${intToIp(p.pfx >= 31 ? p.first : (p.first + 1) >>> 0)}\nLast host:  ${intToIp(p.pfx >= 31 ? p.last : (p.last - 1) >>> 0)}\nBroadcast: ${intToIp(p.last)}\nAddresses: ${p.size}  ·  Usable: ${usable}`;
    } catch (e) { out.textContent = "Enter a valid CIDR, e.g. 10.0.0.0/24"; }
  };
  box.querySelector("input").addEventListener("input", run);
  openDlg("Subnet calculator", box, null); run();
}
function exportDialog() {
  const box = el("div");
  box.appendChild(el("p", "muted", "Download the current view as CSV (headers are phpIPAM-compatible)."));
  const q = (kind) => "/api/ipam/export.csv?kind=" + kind + (current?.kind === "client" ? "&org=" + current.id : "");
  const row = el("div", "main-head-actions");
  const mk = (kind, label) => { const a = el("a", "btn", label); a.href = q(kind); a.setAttribute("download", ""); return a; };
  row.appendChild(mk("subnets", "Subnets CSV")); row.appendChild(mk("addresses", "Addresses CSV"));
  box.appendChild(row);
  openDlg("Export CSV", box, null);
}
function importDialog() {
  const box = el("div");
  box.appendChild(field("What", sel("f_kind", [{ value: "subnets", label: "Subnets" }, { value: "addresses", label: "IP addresses" }], "subnets")));
  box.appendChild(field("Client (optional)", sel("f_org", clientOpts(), current?.kind === "client" ? current.id : "")));
  const fileL = el("label", "field", "CSV file "); const file = el("input"); file.type = "file"; file.accept = ".csv,text/csv"; file.id = "f_file"; fileL.appendChild(file); box.appendChild(fileL);
  const ta = el("textarea"); ta.id = "f_csv"; ta.rows = 8; ta.placeholder = "…or paste CSV here. Headers like 'Subnet','Description' (subnets) or 'IP address','State','Hostname','MAC' (addresses).";
  box.appendChild(field("CSV", ta));
  box.appendChild(el("p", "muted small", "Import only adds new rows — it never changes or removes anything you already have."));
  const prev = el("button", "btn", "Preview"); prev.type = "button"; prev.dataset.ipampreview = "1"; box.appendChild(prev);
  const out = el("pre", "calc-out"); out.id = "imp_out"; out.hidden = true; box.appendChild(out);
  file.addEventListener("change", () => { const f = file.files[0]; if (!f) return; const rd = new FileReader(); rd.onload = () => { ta.value = rd.result; }; rd.readAsText(f); });
  openDlg("Import from CSV", box, async () => {
    const r = await post("/api/ipam/import", { kind: $("f_kind").value, org_id: $("f_org").value || null, csv: $("f_csv").value, commit: true });
    toast(`Imported ${r.to_add} ${r.kind}; skipped ${r.skipped_existing} already present${r.errors.length ? ", " + r.errors.length + " errors" : ""}.`);
    await loadLookups(); await reload();
  });
}

// ---- scan a subnet from its router ----------------------------------------------------------------------------
async function scanSubnet(id, btn) {
  btn.disabled = true; const was = btn.textContent; btn.textContent = "Scanning…";
  toast("Scanning from the router - this takes up to half a minute…", 40000);
  let r;
  try { r = await post("/api/ipam/subnets/" + id + "/scan"); } catch (e) { btn.disabled = false; btn.textContent = was; return toast(e.message, 9000); }
  toast(`${r.found} answered on ${r.router}: ${r.added} new, ${r.named} DNS name${r.named === 1 ? "" : "s"} found.`, 6000);
  await showSubnet(id);
  if ((r.dns_differs || []).length) {   // the DNS name typed in IPAM and what the client's DNS says don't agree
    const box = el("div");
    box.appendChild(el("p", "muted", "These addresses have a DNS name in IPAM that their reverse DNS doesn't match - one of the two is out of date."));
    const tbl = el("table", "ipam-table"); const hr = el("tr");
    ["IP", "DNS name in IPAM", "Reverse DNS says"].forEach((x) => hr.appendChild(el("th", null, x)));
    const th = el("thead"); th.appendChild(hr); tbl.appendChild(th); const tb = el("tbody");
    r.dns_differs.forEach((x) => { const tr = el("tr"); [x.ip, x.dns_name, x.ptr].forEach((v) => tr.appendChild(el("td", "mono", v))); tb.appendChild(tr); });
    tbl.appendChild(tb); box.appendChild(tbl);
    openDlg("DNS doesn't match", box, null);
  }
}

// ---- sync + search ------------------------------------------------------------------------------------------
async function syncOrg(orgId, label) {
  toast("Syncing" + (label ? " " + label : "") + "…");
  try { const r = await post("/api/ipam/sync", { org_id: orgId });
    let msg = `Synced ${r.routers} router(s): +${r.subnets_added} subnets, +${r.addresses_added} addresses`;
    if (r.unifi) msg += ` (${r.unifi} from UniFi${r.unifi_networks ? ", " + r.unifi_networks + " networks" : ""})`;
    if (r.offline) msg += `, ${r.offline} offline`;
    if (r.unifi_error) msg += ` — UniFi: ${r.unifi_error}`;
    toast(msg + ".", r.unifi_error ? 12000 : 4000);   // leave an actionable UniFi note up long enough to read
    await reload();
  } catch (e) { toast(e.message); }
}
async function syncAll() {
  let r; try { r = await post("/api/ipam/sync", { org_id: "all" }); } catch (e) { return toast(e.message); }
  toast(`Syncing all ${r.clients} client${r.clients === 1 ? "" : "s"} in the background…`, 60000);
  const poll = async () => {
    let st; try { st = await api("/api/ipam/sync-status"); } catch (e) { return; }
    if (st.running) { toast(`Syncing clients… ${st.done}/${st.total}`, 60000); return setTimeout(poll, 3000); }
    const s = st.summary || {};
    toast(`Synced ${s.clients != null ? s.clients : st.done} clients: +${s.subnets_added || 0} subnets, +${s.addresses_added || 0} addresses across ${s.routers || 0} routers.`, 9000);
    await reload();
  };
  setTimeout(poll, 3000);
}
async function syncPicker() {
  const box = el("div");
  box.appendChild(el("p", "muted", "Pick a client to discover its subnets and live IP usage from its routers - or sync every client at once."));
  let orgs = [];
  try { orgs = (await api("/api/ipam/orgs")).orgs || []; } catch (e) { /* fall back to clients already in IPAM */ }
  if (!orgs.length) orgs = tree.clients.map((c) => ({ id: c.id, name: c.name, routers: "" }));
  const opts = [{ value: "all", label: "All clients (every router)" }].concat(
    orgs.map((o) => ({ value: o.id, label: o.name + (o.routers ? ` (${o.routers} router${o.routers === 1 ? "" : "s"})` : o.unifi_sites ? " (UniFi)" : "") })));
  box.appendChild(field("Client", sel("f_org", opts)));
  openDlg("Sync from routers", box, async () => { const id = $("f_org").value; if (id === "all") await syncAll(); else if (id) await syncOrg(+id); });
}
let searchTimer = null;
async function doSearch(q) {
  const m = $("main");
  if (!q.trim()) return showSubnets();
  let r; try { r = await api("/api/ipam/search?q=" + encodeURIComponent(q)); } catch (e) { return; }
  m.textContent = ""; m.appendChild(el("h1", null, "Search: " + q));
  if (r.subnets.length) { m.appendChild(el("h3", null, "Subnets"));
    r.subnets.forEach((s) => { const a = el("a", "result cidr", s.cidr + (s.name ? " — " + s.name : "")); a.dataset.subnet = s.id; m.appendChild(a); }); }
  if (r.addresses.length) { m.appendChild(el("h3", null, "Addresses"));
    r.addresses.forEach((a) => { const d = el("a", "result"); d.textContent = a.ip + " — " + (a.hostname || a.owner || a.status) + " (in " + a.subnet_cidr + ")";
      d.dataset.subnet = a.subnet_id; m.appendChild(d); }); }
  if (!r.subnets.length && !r.addresses.length) m.appendChild(el("p", "muted", "Nothing found."));
}

// ---- toast --------------------------------------------------------------------------------------------------
let toastTimer = null;
function toast(msg, ms) {
  let t = $("toast"); if (!t) { t = el("div", "toast"); t.id = "toast"; document.body.appendChild(t); }
  t.textContent = msg; t.classList.add("show"); clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), ms || 4000);
}

// ---- tabs: VLANs / VRFs / Devices / Locations ---------------------------------------------------------------
let tab = "dashboard";
let allOrgs = [], vlansCache = [], vrfsCache = [], typesCache = [], locsCache = [], fieldsCache = [];
function clientOpts(selId) { return [{ value: "", label: "(none)" }, ...allOrgs.map((o) => ({ value: o.id, label: o.name }))]; }
async function loadLookups() {
  try { allOrgs = (await api("/api/ipam/orgs")).orgs || []; } catch (e) { allOrgs = tree.clients || []; }
  try { vlansCache = (await api("/api/ipam/vlans")).vlans || []; } catch (e) { vlansCache = []; }
  try { vrfsCache = (await api("/api/ipam/vrfs")).vrfs || []; } catch (e) { vrfsCache = []; }
  try { typesCache = (await api("/api/ipam/device-types")).types || []; } catch (e) { typesCache = []; }
  try { locsCache = (await api("/api/ipam/locations")).locations || []; } catch (e) { locsCache = []; }
  await loadFields();
}
async function loadFields() { try { fieldsCache = (await api("/api/ipam/fields")).fields || []; } catch (e) { fieldsCache = []; } }
function setTab(t) {
  tab = t; Loc3D.leave();
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
  document.body.classList.toggle("tab-subnets", t === "subnets");   // mobile: only the subnets tab has a tree drawer
  const body = $("side").closest(".ipam-body");
  body.classList.toggle("no-side", t !== "subnets");
  body.classList.remove("side-open");   // close the mobile drawer on any tab switch
  if (t === "subnets") { current = { kind: "all" }; renderTree(); showSubnets(); }
  else if (t === "dashboard") showDashboard();
  else if (t === "vlans") showVlans();
  else if (t === "vrfs") showVrfs();
  else if (t === "devices") showDevices();
  else if (t === "racks") showRacks();
  else if (t === "locations") showLocations();
  else if (t === "buildings") showBuildingsList();
  else if (t === "rooms") showRoomsList();
  else if (t === "requests") showRequests();
  refreshTabCounts();
}
// The count bubbles on Locations / Buildings / Rooms / Racks / Devices (for the selected customer)
async function refreshTabCounts() {
  let c; try { c = await api("/api/ipam/counts"); } catch { return; }
  for (const k of ["locations", "buildings", "rooms", "racks", "devices", "requests"]) {
    const b = document.querySelector(`#tabs [data-tab="${k}"]`); if (!b) continue;
    let n = b.querySelector(".tab-count"); if (!n) { n = el("span", "tab-count"); b.appendChild(n); }
    n.textContent = String(c[k] ?? 0);
    if (k === "requests") { n.classList.toggle("hidden", !c[k]); n.title = c[k] ? c[k] + " waiting for an answer" : ""; }
  }
}
let countsTimer = null;   // after any IPAM change, refresh the bubbles (once, even if several saves land together)
function countsSoon() { clearTimeout(countsTimer); countsTimer = setTimeout(refreshTabCounts, 400); }
// Open a building or room from the flat Buildings / Rooms tabs inside the Locations hierarchy (its breadcrumbs, + Room ...)
function openInLocations(loc, bldg, room) {
  tab = "locations";
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "locations"));
  locNav = { loc, bldg, room: null };
  return room ? showRoom(room) : showBuilding(bldg);
}
// After a building / room is added, edited or deleted: redraw whichever page it was done from
function afterPlaceChange(fallback) {
  if (tab === "buildings") return showBuildingsList();
  if (tab === "rooms") return showRoomsList();
  return fallback();
}
// Jump to a subnet's detail from anywhere (e.g. a dashboard widget): switch to the Subnets tab, then open it.
function openSubnet(id) {
  tab = "subnets";
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "subnets"));
  document.body.classList.add("tab-subnets");
  const body = $("side").closest(".ipam-body"); body.classList.remove("no-side", "side-open");
  current = { kind: "all" }; renderTree(); showSubnet(id);
}
function listHead(title, addLabel, addAttr) {
  const head = el("div", "main-head"); head.appendChild(el("h1", null, title));
  const acts = el("div", "main-head-actions");
  if (!readonly) { const add = el("button", "btn primary", addLabel); add.dataset[addAttr] = "1"; acts.appendChild(add); }
  head.appendChild(acts); return head;
}
function table(cols, rows, rowFn) {
  const tbl = el("table", "ipam-table"); const tr = el("tr"); cols.forEach((h) => tr.appendChild(el("th", null, h)));
  const th = el("thead"); th.appendChild(tr); tbl.appendChild(th); const tb = el("tbody");
  rows.forEach((r) => tb.appendChild(rowFn(r))); tbl.appendChild(tb); return tbl;
}
// A table whose columns can be clicked to sort. `columns` = [{label, cls?, cell(row)->string|Node, sort?(row)->value}].
// A column with a `sort` accessor gets a clickable header (first click ascending, then toggles). The chosen column and
// direction are remembered per `key`, so a re-render (e.g. after an edit) keeps the same order.
const sortState = {};
function sortableTable(key, columns, rows) {
  const st = sortState[key] || (sortState[key] = { col: null, dir: 1 });
  const wrap = el("div");
  const val = (v) => (v == null ? "" : v);
  const cmp = (a, b) => (typeof a === "number" && typeof b === "number"
    ? a - b : String(val(a)).localeCompare(String(val(b)), undefined, { numeric: true, sensitivity: "base" }));
  const draw = () => {
    wrap.textContent = "";
    const tbl = el("table", "ipam-table"); const head = el("thead"); const tr = el("tr");
    columns.forEach((c, i) => {
      const th = el("th", c.cls);
      if (c.sort) {
        const b = el("button", "th-sort" + (st.col === i ? " sorted" : ""), c.label); b.type = "button";
        if (st.col === i) b.appendChild(el("span", "th-arrow", st.dir > 0 ? "▲" : "▼"));
        b.addEventListener("click", () => { if (st.col === i) st.dir = -st.dir; else { st.col = i; st.dir = 1; } draw(); });
        th.appendChild(b);
      } else th.textContent = c.label;
      tr.appendChild(th);
    });
    head.appendChild(tr); tbl.appendChild(head); const tb = el("tbody");
    let data = rows;
    if (st.col != null && columns[st.col] && columns[st.col].sort) {
      const sf = columns[st.col].sort; data = rows.slice().sort((a, b) => cmp(sf(a), sf(b)) * st.dir);
    }
    data.forEach((r) => {
      const row = el("tr");
      columns.forEach((c) => { const td = el("td", c.cls); const v = c.cell(r); if (v instanceof Node) td.appendChild(v); else if (v != null) td.textContent = String(v); row.appendChild(td); });
      tb.appendChild(row);
    });
    tbl.appendChild(tb); wrap.appendChild(tbl);
  };
  draw();
  return wrap;
}
// The Edit / Delete buttons shared by the VLAN / VRF / Device / Location rows (wired by delegation on #main via data-*).
function rowActions(editAttr, delAttr, id, delLabel) {
  const span = el("span", "row-actions");
  const e = el("button", "btn tiny", "Edit"); e.dataset[editAttr] = id; span.appendChild(e);
  const d = el("button", "btn tiny danger", delLabel || "Delete"); d.dataset[delAttr] = id; span.appendChild(d);
  return span;
}
// ---- dashboard ----------------------------------------------------------------------------------------------
function dashCard(title, bodyNode, wide) {
  const c = el("div", "dash-card" + (wide ? " wide" : "")); c.appendChild(el("div", "dash-head", title));
  const b = el("div", "dash-body"); if (bodyNode) b.appendChild(bodyNode); c.appendChild(b); return c;
}
function dashStat(label, value, gotab) {
  const row = el("div", "dash-stat"); const name = el("span", "dash-stat-label", label);
  if (gotab != null && value) { name.dataset.gotab = gotab; name.classList.add("dash-link"); }
  row.appendChild(name); row.appendChild(el("span", "dash-stat-n", String(value ?? 0))); return row;
}
function cidrLink(id, cidr) { const a = el("a", "cidr", cidr); a.dataset.dashsubnet = id; return a; }
// ---- dashboard chart primitives (CSP-safe: SVG geometry via attributes, colour via classes, bar widths via .style) ----
const SVGNS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) { const e = document.createElementNS(SVGNS, tag); for (const k in attrs || {}) e.setAttribute(k, attrs[k]); return e; }
function fmtNum(n) { return (n == null ? 0 : n).toLocaleString(); }
function fmtBig(n) {   // compact for hero tiles: 1.2k, 3.4M
  n = n || 0; if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M";
  if (n >= 1e4) return Math.round(n / 1e3) + "k"; if (n >= 1e3) return (n / 1e3).toFixed(1) + "k"; return String(n);
}
function donut(segments, total, opts) {
  opts = opts || {}; const r = 52, cx = 64, cy = 64, C = 2 * Math.PI * r;
  const svg = svgEl("svg", { viewBox: "0 0 128 128", class: "donut" });
  svg.appendChild(svgEl("circle", { cx, cy, r, fill: "none", class: "donut-bg" }));
  let off = 0;
  if (total > 0) segments.forEach((s) => {
    if (!s.value) return; const frac = s.value / total;
    svg.appendChild(svgEl("circle", { cx, cy, r, fill: "none", class: "donut-seg " + s.cls,
      "stroke-dasharray": (frac * C).toFixed(2) + " " + (C - frac * C).toFixed(2),
      "stroke-dashoffset": (-off * C).toFixed(2), transform: "rotate(-90 " + cx + " " + cy + ")" }));
    off += frac;
  });
  if (opts.center != null) { const t = svgEl("text", { x: cx, y: cy - 1, class: "donut-center", "text-anchor": "middle" }); t.textContent = opts.center; svg.appendChild(t); }
  if (opts.sub != null) { const t = svgEl("text", { x: cx, y: cy + 17, class: "donut-sub", "text-anchor": "middle" }); t.textContent = opts.sub; svg.appendChild(t); }
  return svg;
}
function legend(items) {
  const L = el("div", "legend");
  items.forEach((it) => { if (!it.value && it.hideZero) return;
    const w = el("span", "legend-item"); w.appendChild(el("span", "legend-dot " + it.cls));
    w.appendChild(el("span", "legend-txt", it.label + (it.value != null ? " · " + fmtNum(it.value) : ""))); L.appendChild(w); });
  return L;
}
function segBar(parts, total) {
  const bar = el("div", "seg-bar");
  if (total > 0) parts.forEach((p) => { if (!p.value) return;
    const s = el("div", "seg " + p.cls); s.style.width = (100 * p.value / total) + "%"; s.title = p.label + ": " + p.value; bar.appendChild(s); });
  else bar.appendChild(el("div", "seg band-free w-100"));
  return bar;
}
function hbarRow(label, value, max, cls, suffix, sub) {
  const row = el("div", "hbar-row");
  const lab = el("span", "hbar-label ellip", label); if (sub) lab.title = sub; row.appendChild(lab);
  const track = el("div", "hbar-track"); const fill = el("div", "hbar-fill " + (cls || ""));
  fill.style.width = (max ? Math.max(2, Math.round(100 * value / max)) : 0) + "%"; track.appendChild(fill); row.appendChild(track);
  row.appendChild(el("span", "hbar-n", suffix != null ? suffix : fmtNum(value))); return row;
}
function heroTile(value, label, sub, tone, gotab) {
  const t = el("div", "hero-tile" + (tone ? " " + tone : "")); if (gotab) { t.dataset.gotab = gotab; t.classList.add("clk"); }
  t.appendChild(el("div", "hero-n", value)); t.appendChild(el("div", "hero-label", label));
  if (sub != null) t.appendChild(el("div", "hero-sub", sub)); return t;
}
function trendChart(points) {
  const W = 600, H = 130, pad = 8;
  const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, class: "trend", preserveAspectRatio: "none" });
  const n = points.length, maxV = Math.max(10, ...points.map((p) => p.usage));   // floor at 10% so a low-usage line isn't a spike
  const X = (i) => pad + (n <= 1 ? (W - 2 * pad) / 2 : i * (W - 2 * pad) / (n - 1));
  const Y = (v) => H - pad - (v / maxV) * (H - 2 * pad);
  for (let g = 1; g <= 3; g++) { const gy = (H - 2 * pad) * g / 4 + pad; svg.appendChild(svgEl("line", { x1: pad, y1: gy, x2: W - pad, y2: gy, class: "trend-grid" })); }
  let line = ""; points.forEach((p, i) => { line += (i ? "L" : "M") + X(i).toFixed(1) + " " + Y(p.usage).toFixed(1) + " "; });
  if (n >= 2) {
    svg.appendChild(svgEl("path", { d: "M" + X(0).toFixed(1) + " " + (H - pad) + " " + line.replace(/^M/, "L") + "L" + X(n - 1).toFixed(1) + " " + (H - pad) + " Z", class: "trend-area" }));
    svg.appendChild(svgEl("path", { d: line.trim(), class: "trend-line" }));
  }
  points.forEach((p, i) => { if (n <= 14 || i === n - 1) svg.appendChild(svgEl("circle", { cx: X(i).toFixed(1), cy: Y(p.usage).toFixed(1), r: i === n - 1 ? 4 : 2.5, class: "trend-dot" })); });
  return svg;
}
function utilTone(p) { return p >= 90 ? "hot" : p >= 75 ? "warm" : ""; }
function fmtAgo(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return "just now";
  const m = s / 60; if (m < 90) return Math.round(m) + "m ago";
  const h = m / 60; if (h < 36) return Math.round(h) + "h ago";
  const d = h / 24; if (d < 45) return Math.round(d) + "d ago";
  return Math.round(d / 30) + "mo ago";
}
// "Start in IPAM": for people who use TikManager mostly for IPAM - they land here after signing in (app.js reads prefs.home)
function homeToggle() {
  const l = el("label", "home-toggle small"); l.title = "Open IPAM instead of the TikManager dashboard when you sign in";
  const c = el("input"); c.type = "checkbox"; c.checked = me?.prefs?.home === "ipam";
  c.addEventListener("change", async () => {
    try { const r = await post("/api/me/prefs", { home: c.checked ? "ipam" : "app" }); me.prefs = r.prefs; toast(c.checked ? "IPAM opens when you sign in." : "The dashboard opens when you sign in."); }
    catch (e) { c.checked = !c.checked; toast(e.message); }
  });
  l.appendChild(c); l.appendChild(document.createTextNode(" Start in IPAM when I sign in"));
  return l;
}
// The Locations map at the top of the dashboard (static/locglobe.js): one kept globe, moved into each new dashboard.
// It fills in by itself once its data is here, so the rest of the dashboard never waits for it.
let ipamGlobe = null;
function locMapCard() {
  const card = el("div", "dash-card wide loc-globe-card"), head = el("div", "dash-head", "Locations");
  const sub = el("span", "muted small"); head.appendChild(sub); card.appendChild(head);
  const body = el("div", "dash-body"); body.appendChild(el("p", "muted", "Loading the map…")); card.appendChild(body);
  api("/api/ipam/globe").then((x) => {
    if (!card.isConnected) return;   // the page moved on meanwhile
    body.textContent = "";
    const n = x.locations.length;
    sub.textContent = n ? ` ${n} location${n === 1 ? "" : "s"}${x.missing ? ` · ${x.missing} without a position yet` : ""}` : "";
    if (!n) {
      body.appendChild(el("p", "muted", "No locations on the map yet. In Locations, edit a location and use Find the address on the map" +
        (x.missing ? ` (${x.missing} location${x.missing === 1 ? " is" : "s are"} waiting for one).` : ".")));
      return;
    }
    if (!window.LocGlobe) { body.appendChild(el("p", "muted", "The map couldn't be loaded.")); return; }
    const host = el("div"); body.appendChild(host);
    ipamGlobe ||= new LocGlobe({ open: (l) => { location.hash = "at/loc/" + l.id; } });
    ipamGlobe.mount(host, x);
  }).catch((e) => { body.textContent = ""; body.appendChild(el("p", "muted", e.message)); });
  return card;
}

async function showDashboard() {
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/dashboard"); } catch (e) { m.textContent = e.message; return; }
  m.textContent = "";
  const c = r.counts, cap = r.capacity, al = r.alerts;
  const head = el("div", "main-head"); head.appendChild(el("h1", null, "Dashboard"));
  head.appendChild(el("span", "muted small", r.scoped ? "This client" : fmtNum(c.clients) + " clients · " + fmtNum(c.subnets) + " subnets · " + fmtNum(cap.usable) + " addressable IPs"));
  head.appendChild(homeToggle());
  m.appendChild(head);

  // ---- Hero KPI row ----
  const hero = el("div", "ipam-hero");
  const alertN = al.over_threshold_n + al.full + al.offline + al.stale + (al.dhcp_pools_n || 0);
  if (!r.scoped) hero.appendChild(heroTile(fmtNum(c.clients), "Clients", fmtNum(c.sections) + " sections", "", "subnets"));
  hero.appendChild(heroTile(fmtNum(c.subnets), "Subnets", fmtNum(cap.v6_subnets) + " IPv6", "", "subnets"));
  hero.appendChild(heroTile(cap.usage + "%", "IP utilization", fmtBig(cap.used) + " of " + fmtBig(cap.usable), cap.usage >= 85 ? "hot" : cap.usage >= 70 ? "warm" : "ok"));
  hero.appendChild(heroTile(fmtNum(c.addresses), "Addresses tracked", (r.change.new_addresses ? "+" + fmtNum(r.change.new_addresses) + " this week" : "live overlay"), ""));
  hero.appendChild(heroTile(fmtNum(c.devices), "Devices", fmtNum(c.vlans) + " VLANs · " + fmtNum(c.vrfs) + " VRFs", "", "devices"));
  hero.appendChild(heroTile(fmtNum(alertN), "Attention", alertN ? "needs a look" : "all clear", alertN ? "hot" : "ok"));
  m.appendChild(hero);
  m.appendChild(locMapCard());

  const grid = el("div", "dash-grid");

  // ---- Capacity gauge ----
  const capBody = el("div", "cap-wrap");
  capBody.appendChild(donut([{ value: cap.used, cls: "seg-used" }, { value: cap.free, cls: "seg-free" }], cap.usable || 1,
    { center: cap.usage + "%", sub: "used" }));
  const capStats = el("div", "cap-stats");
  const chip = (lab, val, cls) => { const d = el("div", "cap-chip " + (cls || "")); d.appendChild(el("div", "cap-chip-n", fmtNum(val))); d.appendChild(el("div", "cap-chip-l", lab)); return d; };
  capStats.appendChild(chip("IPs in use", cap.used, "ok"));
  capStats.appendChild(chip("Free", cap.free, ""));
  capStats.appendChild(chip("Addressable", cap.usable, ""));
  capBody.appendChild(capStats);
  grid.appendChild(dashCard("IP capacity", capBody));

  // ---- Utilization trend (daily snapshots) ----
  const tr = r.trend || [];
  const trBody = el("div", "trend-wrap");
  if (tr.length >= 2) {
    const first = tr[0], last = tr[tr.length - 1], delta = last.usage - first.usage;
    const cap2 = el("div", "trend-cap");
    cap2.appendChild(el("span", "trend-now", last.usage + "%"));
    const dChip = el("span", "trend-delta " + (delta > 0 ? "up" : delta < 0 ? "down" : ""), (delta > 0 ? "▲ +" : delta < 0 ? "▼ " : "±") + delta + "% over " + tr.length + " days");
    cap2.appendChild(dChip); trBody.appendChild(cap2);
    trBody.appendChild(trendChart(tr));
    const ax = el("div", "trend-axis"); ax.appendChild(el("span", "muted small", (first.day || "").slice(5))); ax.appendChild(el("span", "muted small", (last.day || "").slice(5))); trBody.appendChild(ax);
  } else {
    trBody.appendChild(el("p", "muted small", "Collecting history — the utilization trend records one point per day. Check back tomorrow to see the line build."));
  }
  grid.appendChild(dashCard("Utilization trend", trBody, true));

  // ---- Subnet health ----
  const h = r.health, htot = Object.values(h).reduce((a, b) => a + b, 0);
  const hBody = el("div");
  hBody.appendChild(segBar([
    { value: h.free, cls: "band-free", label: "Empty" }, { value: h.low, cls: "band-low", label: "Light" },
    { value: h.moderate, cls: "band-moderate", label: "Moderate" }, { value: h.high, cls: "band-high", label: "High" },
    { value: h.critical, cls: "band-critical", label: "Critical" }, { value: h.full, cls: "band-full", label: "Full" },
  ], htot));
  hBody.appendChild(legend([
    { label: "Empty", value: h.free, cls: "band-free" }, { label: "Light <50%", value: h.low, cls: "band-low" },
    { label: "Moderate", value: h.moderate, cls: "band-moderate" }, { label: "High 75%+", value: h.high, cls: "band-high" },
    { label: "Critical 90%+", value: h.critical, cls: "band-critical" }, { label: "Full", value: h.full, cls: "band-full" },
  ]));
  grid.appendChild(dashCard("Subnet health · " + fmtNum(htot) + " subnets", hBody));

  // ---- Address status mix ----
  const sm = r.status_mix, smOrder = [["used", "seg-used", "Used"], ["dhcp", "seg-dhcp", "DHCP"],
    ["reserved", "seg-reserved", "Reserved"], ["gateway", "seg-gateway", "Gateway"], ["offline", "seg-offline", "Offline"]];
  const smTotal = Object.values(sm).reduce((a, b) => a + b, 0);
  const smBody = el("div", "mix-wrap");
  if (smTotal) {
    smBody.appendChild(donut(smOrder.map(([k, cls]) => ({ value: sm[k] || 0, cls })), smTotal, { center: fmtBig(smTotal), sub: "hosts" }));
    smBody.appendChild(legend(smOrder.map(([k, cls, lab]) => ({ label: lab, value: sm[k] || 0, cls, hideZero: true }))));
  } else smBody.appendChild(el("p", "muted small", "No host records yet — run Sync or add addresses."));
  grid.appendChild(dashCard("Address status", smBody));

  // ---- Alerts ----
  const aBody = el("div");
  const aRow = el("div", "alert-tiles");
  const aTile = (n, lab, cls) => { const d = el("div", "alert-tile " + (n ? cls : "ok")); d.appendChild(el("div", "alert-n", fmtNum(n))); d.appendChild(el("div", "alert-l", lab)); return d; };
  aRow.appendChild(aTile(al.over_threshold_n, "Over threshold", "warn"));
  aRow.appendChild(aTile(al.full, "Full", "hot"));
  if ((al.dhcp_pools_n || 0) || al.dhcp_full) aRow.appendChild(aTile(al.dhcp_pools_n || 0, "DHCP pools ≥85%", "hot"));
  aRow.appendChild(aTile(al.offline, "Offline hosts", "warn"));
  aRow.appendChild(aTile(al.stale, "Stale subnets", "warn"));
  aBody.appendChild(aRow);
  // two short lists side by side: DHCP pools filling up (which pool to expand before devices get no address), and
  // subnets over their threshold. Each shows the worst first, at most LIST_N.
  const LIST_N = 8;
  const lists = el("div", "alert-lists");
  const usageList = (title, rows, figure, empty) => {
    const box = el("div", "alert-list"); box.appendChild(el("div", "alert-list-h", title));
    if (!rows.length) { box.appendChild(el("p", "muted small", empty)); return box; }
    const t = el("table", "ipam-table dash-table"); const tb = el("tbody");
    rows.slice(0, LIST_N).forEach((s) => {
      const row = el("tr");
      const c0 = el("td", "al-net"); c0.appendChild(cidrLink(s.id, s.cidr)); if (!r.scoped && s.org) c0.appendChild(el("div", "muted small", s.org)); row.appendChild(c0);
      const bc = el("td", "al-bar"); const bar = el("div", "dash-bar mini"); const f = el("div", "dash-bar-fill " + utilTone(s.usage)); f.style.width = Math.min(100, s.usage) + "%"; bar.appendChild(f); bc.appendChild(bar); row.appendChild(bc);
      row.appendChild(el("td", "mono small right nowrap", figure(s))); tb.appendChild(row);
    });
    t.appendChild(tb); box.appendChild(t);
    if (rows.length > LIST_N) box.appendChild(el("p", "muted small", `and ${rows.length - LIST_N} more`));
    return box;
  };
  const pools = al.dhcp_pools || [], poolsN = al.dhcp_pools_n || pools.length;
  const pl = usageList("DHCP pools filling up", pools, (s) => `${s.used} of ${s.size} · ${s.usage}%`, "No DHCP pool is over 85%.");
  if (poolsN > pools.length) pl.appendChild(el("p", "muted small", `${poolsN} pools in all are over 85%.`));
  lists.appendChild(pl);
  lists.appendChild(usageList("Subnets over their threshold", al.over_threshold, (s) => `${s.usage}%`, "Nothing over threshold."));
  aBody.appendChild(lists);
  grid.appendChild(dashCard("Alerts", aBody, true));

  // ---- Top clients rollup (wide) ----
  if (!r.scoped && r.clients.length) {
    const cBody = el("div");
    const t = el("table", "ipam-table dash-table"); const thead = el("thead"), tr = el("tr");
    ["Client", "Subnets", "IPs used", "Utilization", "Devices"].forEach((hd, i) => tr.appendChild(el("th", i >= 1 ? "right" : null, hd)));
    thead.appendChild(tr); t.appendChild(thead); const tb = el("tbody");
    r.clients.forEach((cl) => {
      const row = el("tr");
      const nm = el("td"); const link = el("span", "dash-link", cl.name); link.dataset.gotabclient = cl.org_id || ""; nm.appendChild(link); row.appendChild(nm);
      row.appendChild(el("td", "mono small right", fmtNum(cl.subnets)));
      row.appendChild(el("td", "mono small right", fmtNum(cl.used) + " / " + fmtBig(cl.usable)));
      const uc = el("td", "util-cell"); const wrap = el("div", "util-inline"); const bar = el("div", "dash-bar mini"); const f = el("div", "dash-bar-fill " + utilTone(cl.usage)); f.style.width = Math.min(100, cl.usage) + "%"; bar.appendChild(f); wrap.appendChild(bar); wrap.appendChild(el("span", "mono small", cl.usage + "%")); uc.appendChild(wrap); row.appendChild(uc);
      row.appendChild(el("td", "mono small right", fmtNum(cl.devices))); tb.appendChild(row);
    });
    t.appendChild(tb); cBody.appendChild(t);
    if (r.client_total > r.clients.length) cBody.appendChild(el("p", "muted small pad", "Showing the top " + r.clients.length + " of " + r.client_total + " clients by size."));
    grid.appendChild(dashCard("Clients by footprint", cBody, true));
  }

  // ---- Devices by type ----
  if (r.devices_by_type.length) {
    const dBody = el("div", "hbars"); const dmax = Math.max(...r.devices_by_type.map((d) => d.n), 1);
    r.devices_by_type.slice(0, 8).forEach((d) => dBody.appendChild(hbarRow(d.name, d.n, dmax, "bar-accent")));
    grid.appendChild(dashCard("Devices by type", dBody));
  }

  // ---- Subnet size spread ----
  if (r.prefix_sizes.length) {
    const pBody = el("div", "hbars"); const pmax = Math.max(...r.prefix_sizes.map((p) => p.n), 1);
    r.prefix_sizes.slice(-10).forEach((p) => pBody.appendChild(hbarRow("/" + p.pfx, p.n, pmax, "bar-info")));
    grid.appendChild(dashCard("Subnet sizes", pBody));
  }

  // ---- Discovery mix ----
  const sx = r.source_mix; const subT = (sx.subnets.discovered || 0) + (sx.subnets.manual || 0);
  const adS = sx.addresses || {}; const adT = Object.values(adS).reduce((a, b) => a + b, 0);
  const sxBody = el("div");
  sxBody.appendChild(el("div", "mix-label", "Subnets"));
  sxBody.appendChild(segBar([{ value: sx.subnets.discovered || 0, cls: "seg-disc", label: "Discovered" }, { value: sx.subnets.manual || 0, cls: "seg-man", label: "Manual" }], subT));
  sxBody.appendChild(legend([{ label: "Discovered", value: sx.subnets.discovered || 0, cls: "seg-disc" }, { label: "Manual", value: sx.subnets.manual || 0, cls: "seg-man" }]));
  sxBody.appendChild(el("div", "mix-label", "Addresses by source"));
  sxBody.appendChild(segBar([
    { value: adS.arp || 0, cls: "seg-used", label: "ARP" }, { value: adS.lease || 0, cls: "seg-dhcp", label: "DHCP lease" },
    { value: adS.neighbor || 0, cls: "seg-gateway", label: "Neighbor" }, { value: adS.address || 0, cls: "seg-reserved", label: "Router addr" },
    { value: adS.manual || 0, cls: "seg-man", label: "Manual" }], adT));
  sxBody.appendChild(legend([
    { label: "ARP", value: adS.arp || 0, cls: "seg-used", hideZero: true }, { label: "DHCP", value: adS.lease || 0, cls: "seg-dhcp", hideZero: true },
    { label: "Neighbor", value: adS.neighbor || 0, cls: "seg-gateway", hideZero: true }, { label: "Router", value: adS.address || 0, cls: "seg-reserved", hideZero: true },
    { label: "Manual", value: adS.manual || 0, cls: "seg-man", hideZero: true }]));
  grid.appendChild(dashCard("Discovery vs manual", sxBody));

  // ---- Busiest subnets ----
  if (r.utilization.length) {
    const ul = el("div", "dash-util");
    r.utilization.forEach((s) => {
      const row = el("div", "dash-util-row");
      const top = el("div", "dash-util-top"); top.appendChild(cidrLink(s.id, s.cidr));
      if (s.name) top.appendChild(el("span", "muted small ellip", s.name));
      top.appendChild(el("span", "dash-util-pct", s.usage + "%")); row.appendChild(top);
      const bar = el("div", "dash-bar"); const f = el("div", "dash-bar-fill " + utilTone(s.usage)); f.style.width = Math.min(100, Math.max(0, s.usage)) + "%"; bar.appendChild(f); row.appendChild(bar);
      row.appendChild(el("div", "muted small", fmtNum(s.used) + " of " + fmtNum(s.usable) + " used" + (!r.scoped && s.org ? " · " + s.org : "")));
      ul.appendChild(row);
    });
    grid.appendChild(dashCard("Busiest subnets", ul));
  }

  // ---- Recently seen subnets ----
  const recentBody = el("div");
  if (r.recent.length) {
    const t = el("table", "ipam-table dash-table"); const thead = el("thead"), tr = el("tr");
    ["Subnet", "Name", ...(r.scoped ? [] : ["Client"]), "Source", "Seen"].forEach((hd) => tr.appendChild(el("th", null, hd)));
    thead.appendChild(tr); t.appendChild(thead); const tb = el("tbody");
    r.recent.forEach((s) => {
      const row = el("tr");
      const c0 = el("td"); c0.appendChild(cidrLink(s.id, s.cidr)); row.appendChild(c0);
      row.appendChild(el("td", "small", s.name || "—"));
      if (!r.scoped) row.appendChild(el("td", "small", s.org || "—"));
      const src = el("td"); src.appendChild(el("span", "pill " + (s.source === "manual" ? "man" : "disc"), s.source || "manual")); row.appendChild(src);
      row.appendChild(el("td", "muted small", fmtAgo(s.seen))); tb.appendChild(row);
    });
    t.appendChild(tb); recentBody.appendChild(t);
  } else recentBody.appendChild(el("p", "muted small", "No subnets yet."));
  const rc = dashCard("Recently seen subnets", recentBody); rc.classList.add("half"); grid.appendChild(rc);

  // ---- Hosts offline ----
  const offBody = el("div");
  if (r.offline.length) {
    const t = el("table", "ipam-table dash-table"); const thead = el("thead"), tr = el("tr");
    ["Address", "Hostname", "Subnet", "Last seen"].forEach((hd) => tr.appendChild(el("th", null, hd)));
    thead.appendChild(tr); t.appendChild(thead); const tb = el("tbody");
    r.offline.forEach((a) => {
      const row = el("tr");
      row.appendChild(el("td", "mono small", a.ip));
      row.appendChild(el("td", "small ellip", a.hostname || "—"));
      const sc = el("td"); sc.appendChild(cidrLink(a.subnet_id, a.subnet)); row.appendChild(sc);
      row.appendChild(el("td", "muted small", fmtAgo(a.last_seen))); tb.appendChild(row);
    });
    t.appendChild(tb); offBody.appendChild(t);
  } else offBody.appendChild(el("p", "muted small", "No hosts are marked offline. 🎉"));
  const oc = dashCard("Hosts offline", offBody); if (r.offline.length) oc.classList.add("half"); grid.appendChild(oc);

  m.appendChild(grid);
}
// ---- IP address requests: people who can't edit IPAM ask; technicians with the IPAM permission approve ----------
let reqCache = [], reqShow = "pending";
function canIpam() { return me?.kind === "tech" && (me.perms || []).includes("ipam"); }
async function showRequests() {
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/requests" + (reqShow === "pending" ? "?status=pending" : "")); } catch (e) { m.textContent = e.message; return; }
  reqCache = r.requests; m.textContent = "";
  const head = el("div", "main-head"); head.appendChild(el("h1", null, "IP address requests"));
  const acts = el("div", "main-head-actions");
  for (const [k, label] of [["pending", "Waiting"], ["all", "All"]]) { const b = el("button", "btn" + (reqShow === k ? " active" : ""), label); b.dataset.reqshow = k; acts.appendChild(b); }
  const add = el("button", "btn primary", "Request an address"); add.dataset.reqnew = ""; acts.appendChild(add);
  head.appendChild(acts); m.appendChild(head);
  m.appendChild(el("p", "muted pad", r.can_decide
    ? "People who can't change IPAM themselves - your clients' users, and technicians without the IPAM permission - ask for an address here. " +
      "Approving reserves it in IPAM with them as its owner (nothing is changed on a router); turning one down needs a reason, which they're told."
    : "Ask for an address and a technician reserves it for you in IPAM, so nobody else is given it. You're emailed when it's answered."));
  if (r.can_decide) {
    const row = el("div", "req-notify");
    const f = field("Email new requests to", inp("reqNotify", r.notify || "", "e.g. noc@yourmsp.com, separate several with commas"));
    row.appendChild(f); const sv = el("button", "btn", "Save"); sv.type = "button"; sv.dataset.reqnotify = "1"; row.appendChild(sv);
    if (!r.email) row.appendChild(el("span", "muted small", "Email isn't set up (Admin > Integrations > Email) - nobody is emailed until it is."));
    m.appendChild(row);
  }
  if (!r.requests.length) { m.appendChild(el("p", "muted pad", reqShow === "pending" ? "Nothing waiting for an answer." : "No requests yet.")); return; }
  const status = (q) => { const s = el("span", "pill req-" + q.status, { pending: "waiting", approved: "approved", rejected: "turned down", cancelled: "withdrawn" }[q.status] || q.status);
    if (q.decided_by) s.title = (q.status === "cancelled" ? "Withdrawn" : "Answered") + " by " + q.decided_by + " " + fmtAgo(q.decided_at) + (q.note ? ": " + q.note : ""); return s; };
  const cols = [
    { label: "Asked", cls: "muted", cell: (q) => fmtAgo(q.requested_at), sort: (q) => -q.requested_at },
    { label: "Client", cell: (q) => q.org || "", sort: (q) => (q.org || "").toLowerCase() },
    { label: "Subnet", cls: "mono", cell: (q) => q.cidr + (q.subnet_name ? " · " + q.subnet_name : ""), sort: (q) => q.cidr },
    { label: "Address", cls: "mono", cell: (q) => q.ip || (q.status === "pending" ? "next free" : ""), sort: (q) => q.ip || "" },
    { label: "Device", cell: (q) => [q.hostname, q.mac].filter(Boolean).join(" · "), sort: (q) => q.hostname || "" },
    { label: "For", cell: (q) => { const d = el("span", null, q.purpose); if (q.note) d.appendChild(el("div", "muted small", "Answer: " + q.note)); return d; } },
    { label: "Asked by", cell: (q) => q.requested_by, sort: (q) => q.requested_by },
    { label: "Status", cell: status, sort: (q) => q.status },
    { label: "", cell: (q) => {
      const span = el("span", "row-actions"); if (q.status !== "pending") return span;
      if (r.can_decide) {
        const a = el("button", "btn tiny primary", "Approve"); a.dataset.reqapprove = q.id; span.appendChild(a);
        const x = el("button", "btn tiny danger", "Turn down"); x.dataset.reqreject = q.id; span.appendChild(x);
      } else if ((q.requested_by || "").toLowerCase() === (me.email || "").toLowerCase()) {
        const c = el("button", "btn tiny", "Withdraw"); c.dataset.reqcancel = q.id; span.appendChild(c);
      }
      return span; } },
  ];
  m.appendChild(sortableTable("requests", cols, r.requests));
}
function requestDialog(subnetId) {
  const leaf = tree.subnets.filter((s) => !tree.subnets.some((c) => c.parent_id === s.id));
  if (!leaf.length) return toast("There are no subnets to ask for an address in yet.");
  const box = el("div");
  box.appendChild(field("Subnet", sel("rq_subnet", leaf.map((s) => ({ value: s.id, label: s.cidr + (s.name ? " · " + s.name : "") + (s.org && !tree.scoped ? " (" + s.org + ")" : "") })), subnetId || leaf[0].id)));
  box.appendChild(field("Address (optional)", inp("rq_ip", "", "leave empty for the next free one")));
  box.appendChild(field("What it's for", inp("rq_purpose", "", "e.g. Reception printer")));
  box.appendChild(field("Device name (optional)", inp("rq_host", "", "e.g. PRN-FRONTDESK")));
  box.appendChild(field("MAC address (optional)", inp("rq_mac", "", "e.g. 00:11:22:33:44:55 - lets IPAM match the device when it turns up")));
  openDlg("Request an IP address", box, async () => {
    await post("/api/ipam/requests", { subnet_id: +$("rq_subnet").value, ip: $("rq_ip").value.trim(), purpose: $("rq_purpose").value,
      hostname: $("rq_host").value, mac: $("rq_mac").value.trim() });
    toast("Request sent - you'll be emailed when it's answered."); countsSoon();
    if (tab === "requests") await showRequests();
  });
}
async function approveDialog(q) {
  if (!q) return;
  let free = ""; if (!q.ip) { try { free = (await api("/api/ipam/subnets/" + q.subnet_id + "/first-free")).ip || ""; } catch { /* the server picks one */ } }
  const box = el("div");
  box.appendChild(el("p", "muted", q.requested_by + " asked for " + (q.ip || "an address") + " in " + q.cidr + " - " + q.purpose));
  box.appendChild(field("Address to give", inp("ra_ip", q.ip || free, "the next free one")));
  box.appendChild(field("Note to them (optional)", inp("ra_note", "", "e.g. Set the gateway to " + (tree.subnets.find((s) => s.id === q.subnet_id)?.gateway || "the router"))));
  box.appendChild(el("p", "muted small", "The address is reserved in IPAM with " + q.requested_by + " as its owner. Nothing is changed on a router."));
  openDlg("Approve request", box, async () => {
    await post("/api/ipam/requests/" + q.id + "/approve", { ip: $("ra_ip").value.trim(), note: $("ra_note").value });
    toast("Approved."); countsSoon(); await showRequests();
  });
}
function rejectDialog(q) {
  if (!q) return;
  const box = el("div");
  box.appendChild(el("p", "muted", q.requested_by + " asked for " + (q.ip || "an address") + " in " + q.cidr + " - " + q.purpose));
  box.appendChild(field("Why (they're told)", inp("rr_note", "", "e.g. Laptops use DHCP - no fixed address needed")));
  openDlg("Turn down request", box, async () => {
    await post("/api/ipam/requests/" + q.id + "/reject", { note: $("rr_note").value });
    toast("Turned down."); countsSoon(); await showRequests();
  });
}

async function showVlans() {
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/vlans"); } catch (e) { m.textContent = e.message; return; }
  vlansCache = r.vlans; m.textContent = ""; m.appendChild(listHead("VLANs", "+ VLAN", "newvlan"));
  if (!r.vlans.length) { m.appendChild(el("p", "muted pad", "No VLANs yet — add one, or they appear as Sync discovers them from routers and UniFi.")); return; }
  const cols = [
    { label: "VLAN", cls: "mono", cell: (v) => String(v.number), sort: (v) => v.number },
    { label: "Name", cell: (v) => v.name || "", sort: (v) => (v.name || "").toLowerCase() },
    { label: "L2 domain", cls: "muted", cell: (v) => v.l2domain, sort: (v) => (v.l2domain || "").toLowerCase() },
    { label: "Client", cell: (v) => v.org || "", sort: (v) => (v.org || "").toLowerCase() },
    { label: "Subnets", cell: (v) => String(v.subnets), sort: (v) => v.subnets },
  ];
  if (!readonly) cols.push({ label: "", cell: (v) => rowActions("editvlan", "delvlan", v.id) });
  m.appendChild(sortableTable("vlans", cols, r.vlans));
}
function vlanDialog(v) {
  const box = el("div");
  box.appendChild(field("VLAN number", inp("f_num", v?.number || "", "1-4094")));
  box.appendChild(field("Name", inp("f_name", v?.name || "")));
  box.appendChild(field("L2 domain", inp("f_l2", v?.l2domain || "default")));
  box.appendChild(field("Client", sel("f_org", clientOpts(), v?.org_id || "")));
  box.appendChild(field("Notes", inp("f_notes", v?.notes || "")));
  openDlg(v?.id ? "Edit VLAN " + v.number : "New VLAN", box, async () => {
    await post("/api/ipam/vlans", { id: v?.id, number: +$("f_num").value, name: $("f_name").value, l2domain: $("f_l2").value, org_id: $("f_org").value || null, notes: $("f_notes").value });
    await loadLookups(); await showVlans();
  });
}
async function showVrfs() {
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/vrfs"); } catch (e) { m.textContent = e.message; return; }
  vrfsCache = r.vrfs; m.textContent = ""; m.appendChild(listHead("VRFs", "+ VRF", "newvrf"));
  if (!r.vrfs.length) { m.appendChild(el("p", "muted pad", "No VRFs yet.")); return; }
  m.appendChild(table(["RD", "Name", "Description", "Client", "Subnets", ...(readonly ? [] : [""])], r.vrfs, (v) => {
    const row = el("tr");
    row.appendChild(el("td", "mono", v.rd));
    row.appendChild(el("td", null, v.name));
    row.appendChild(el("td", "muted", v.description || ""));
    row.appendChild(el("td", null, v.org || ""));
    row.appendChild(el("td", null, String(v.subnets)));
    if (!readonly) {
      const last = el("td"); const e = el("button", "btn tiny", "Edit"); e.dataset.editvrf = v.id; last.appendChild(e);
      const d = el("button", "btn tiny danger", "Delete"); d.dataset.delvrf = v.id; last.appendChild(d); row.appendChild(last);
    }
    return row;
  }));
}
function vrfDialog(v) {
  const box = el("div");
  box.appendChild(field("Route distinguisher (RD)", inp("f_rd", v?.rd || "", "65000:1")));
  box.appendChild(field("Name", inp("f_name", v?.name || "")));
  box.appendChild(field("Description", inp("f_desc", v?.description || "")));
  box.appendChild(field("Client", sel("f_org", clientOpts(), v?.org_id || "")));
  openDlg(v?.id ? "Edit VRF" : "New VRF", box, async () => {
    await post("/api/ipam/vrfs", { id: v?.id, rd: $("f_rd").value, name: $("f_name").value, description: $("f_desc").value, org_id: $("f_org").value || null });
    await loadLookups(); await showVrfs();
  });
}
async function showDevices() {
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/devices"); } catch (e) { m.textContent = e.message; return; }
  if (!locsCache.length || !typesCache.length) await loadLookups();
  m.textContent = ""; m.appendChild(listHead("Devices", "+ Device", "newdevice"));
  m.appendChild(el("p", "muted small pad", "Infrastructure — routers, switches, access points, gateways and the like. Sync adds managed MikroTiks and UniFi devices automatically; add others by hand."));
  if (!r.devices.length) { m.appendChild(el("p", "muted pad", "No devices yet — add one, or Sync a client to discover its infrastructure.")); return; }
  const cols = [
    { label: "Device", cell: (d) => d.name, sort: (d) => (d.name || "").toLowerCase() },
    { label: "Type", cell: (d) => d.type || "—", sort: (d) => (d.type || "").toLowerCase() },
    { label: "Management IP", cls: "mono", cell: (d) => d.management_ip || "", sort: (d) => ipKey(d.management_ip) },
    { label: "Location", cell: (d) => d.location || "", sort: (d) => (d.location || "").toLowerCase() },
    { label: "Client", cell: (d) => d.org || "", sort: (d) => (d.org || "").toLowerCase() },
    { label: "Source", cell: (d) => el("span", "pill " + (d.source_auto ? "disc" : "man"), d.source_auto ? "discovered" : "manual"), sort: (d) => (d.source_auto ? "discovered" : "manual") },
  ];
  if (!readonly) cols.push({ label: "", cell: (d) => rowActions("editdevice", "deldevice", d.id) });
  m.appendChild(sortableTable("devices", cols, r.devices));
}
// Sort key for an IPv4 address so .10 sorts after .9 (empty sorts last).
function ipKey(ip) {
  const m = String(ip || "").match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/);
  return m ? (((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4]) : Number.MAX_SAFE_INTEGER;
}
// pre: for a new device, values to start with ({org_id, location_id}); after: what to show once it's saved
function deviceDialog(d, pre, after) {
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", d?.name || "")));
  const typeOpts = [{ value: "", label: "(none)" }, ...typesCache.map((t) => ({ value: t.id, label: t.name }))];
  box.appendChild(field("Type", sel("f_type", typeOpts, d?.type_id || "")));
  box.appendChild(field("Management IP", inp("f_mip", d?.management_ip || "")));
  const locOpts = [{ value: "", label: "(none)" }, ...locsCache.map((l) => ({ value: l.id, label: l.name }))];
  box.appendChild(field("Location", sel("f_loc", locOpts, d?.location_id || pre?.location_id || "")));
  box.appendChild(field("Client", sel("f_org", clientOpts(), d?.org_id || pre?.org_id || "")));
  box.appendChild(field("Description", inp("f_desc", d?.description || "")));
  box.appendChild(field("Notes", inp("f_notes", d?.notes || "")));
  openDlg(d?.id ? "Edit device" : "New device", box, async () => {
    await post("/api/ipam/devices", { id: d?.id, name: $("f_name").value, type_id: $("f_type").value || null, management_ip: $("f_mip").value,
      location_id: $("f_loc").value || null, org_id: $("f_org").value || null, description: $("f_desc").value, notes: $("f_notes").value });
    await (after ? after() : showDevices());
  });
}
// ---- locations drill-down: Location > Building > Room > Rack ------------------------------------------------
// locNav tracks where we are in the drill-down so a re-render (after add/edit/delete) returns to the same level.
let locNav = { loc: null, bldg: null, room: null };   // each = {id, name}
let bldgCache = [], roomCache = [], roomRackCache = [];
// List (tables) or 3D (ipamscene.js) - remembered per browser. Both views share locNav, so switching keeps your level.
let locView = "list";
try { locView = localStorage.getItem("tm.ipam.locview") === "3d" ? "3d" : "list"; } catch { /* private window */ }
function locViewToggle() {
  const seg = el("div", "seg-toggle");
  [["list", "List"], ["3d", "3D"]].forEach(([v, t]) => {
    const b = el("button", v === locView ? "on" : null, t); b.type = "button"; b.dataset.locview = v;
    b.title = v === "3d" ? "See locations, buildings, rooms and racks in 3D" : "Show as tables"; seg.appendChild(b);
  });
  return seg;
}
// List mode: leave the 3D view (if it was showing) and put the List/3D switch in the page header
// "Print sheets": the location or building on paper (sitesheet.js) - for client users too, they can see it all anyway
function sheetButton(locId, bldgId) {
  const b = el("button", "btn tiny", "Print sheets"); b.type = "button"; b.dataset.sheet = locId + ":" + (bldgId || "");
  b.title = "Plans, racks and equipment lists of this " + (bldgId ? "building" : "location") + ", to print or save as a PDF"; return b;
}
function locListHead(head) { Loc3D.leave(); head.querySelector(".main-head-actions").prepend(locViewToggle()); return head; }
function renderLocNav() {
  if (locNav.room) return showRoom(locNav.room);
  if (locNav.bldg) return showBuilding(locNav.bldg);
  if (locNav.loc) return showLocation(locNav.loc);
  return showLocations();
}
// A breadcrumb trail of buttons; the last crumb is the current (plain text) level.
function crumbs(trail) {
  const bar = el("div", "ipam-crumbs");
  trail.forEach((c, i) => {
    if (i) bar.appendChild(el("span", "crumb-sep", "›"));
    if (c.go) { const b = el("button", "crumb-link", c.label); b.type = "button"; b.dataset[c.go] = "1"; bar.appendChild(b); }
    else bar.appendChild(el("span", "crumb-cur", c.label));
  });
  return bar;
}
async function showLocations() {
  locNav = { loc: null, bldg: null, room: null }; rackReturn = null; rackOpen = null;
  if (locView === "3d") return Loc3D.show([]);
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/locations"); } catch (e) { m.textContent = e.message; return; }
  locsCache = r.locations; m.textContent = ""; m.appendChild(locListHead(listHead("Locations", "+ Location", "newlocation")));
  m.appendChild(el("p", "muted small pad", "Sites where infrastructure lives — open one to manage its buildings, rooms and racks. "
    + "Every new location starts with a Main Office building, a Data Room, and a Rack 1 (all renamable). Sync adds a location for each UniFi / UISP / EnGenius site."));
  if (!r.locations.length) { m.appendChild(el("p", "muted pad", "No locations yet.")); return; }
  m.appendChild(table(["Location", "Address", "Client", "Buildings", "Devices", ...(readonly ? [] : [""])], r.locations, (l) => {
    const row = el("tr");
    const nm = el("td"); const a = el("a", "cidr", l.name); a.dataset.openloc = l.id; nm.appendChild(a); row.appendChild(nm);
    row.appendChild(el("td", "muted", l.address || ""));
    row.appendChild(el("td", null, l.org || ""));
    row.appendChild(el("td", null, String(l.buildings)));
    row.appendChild(el("td", null, String(l.devices)));
    if (!readonly) {
      const last = el("td"); const e = el("button", "btn tiny", "Edit"); e.dataset.editlocation = l.id; last.appendChild(e);
      const x = el("button", "btn tiny danger", "Delete"); x.dataset.dellocation = l.id; last.appendChild(x); row.appendChild(last);
    }
    return row;
  }));
}
function locationDialog(l) {
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", l?.name || "")));
  box.appendChild(field("Address", inp("f_addr", l?.address || "")));
  // where it is on the dashboard globe: look the address up (only the address goes to OpenStreetMap), or type it in
  const pos = el("div", "field-row");
  pos.appendChild(field("Latitude", inp("f_lat", l?.lat ?? "")));
  pos.appendChild(field("Longitude", inp("f_lon", l?.lon ?? "")));
  box.appendChild(pos);
  const find = el("div", "loc-find");
  const fb = el("button", "btn small", "Find the address on the map"); fb.type = "button";
  const picks = el("div", "loc-picks");
  fb.addEventListener("click", async () => {
    picks.textContent = "Looking it up…";
    try {
      const r = await post("/api/geocode", { q: $("f_addr").value });
      picks.textContent = "";
      if (!r.results.length) { picks.textContent = "Nothing found for that address - type the latitude and longitude instead."; return; }
      r.results.forEach((x) => {
        const b = el("button", "btn tiny loc-pick", x.label); b.type = "button";
        b.addEventListener("click", () => { $("f_lat").value = x.lat.toFixed(6); $("f_lon").value = x.lon.toFixed(6); picks.textContent = "Set - save to keep it."; });
        picks.appendChild(b);
      });
    } catch (e) { picks.textContent = e.message; }
  });
  find.appendChild(fb); find.appendChild(el("span", "muted small", " Puts it on the dashboard's globe. Only the address is sent, to OpenStreetMap."));
  box.appendChild(find); box.appendChild(picks);
  box.appendChild(field("Notes", inp("f_notes", l?.notes || "")));
  openDlg(l?.id ? "Edit location" : "New location", box, async () => {
    await post("/api/ipam/locations", { id: l?.id, name: $("f_name").value, address: $("f_addr").value, org_id: $("f_org").value || null, notes: $("f_notes").value,
      lat: $("f_lat").value, lon: $("f_lon").value });
    await loadLookups();
    if (l?.id && locNav.loc && locNav.loc.id === l.id) { locNav.loc.name = $("f_name").value; await renderLocNav(); } else await showLocations();
  });
}
// Level 2: a location's buildings
async function showLocation(loc) {
  locNav = { loc, bldg: null, room: null }; rackReturn = null; rackOpen = null;
  if (locView === "3d") return Loc3D.show([loc.id]);
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/locations/" + loc.id + "/buildings"); } catch (e) { m.textContent = e.message; return; }
  bldgCache = r.buildings; m.textContent = "";
  m.appendChild(crumbs([{ label: "Locations", go: "locback" }, { label: loc.name }]));
  m.appendChild(locListHead(listHead("Buildings · " + loc.name, "+ Building", "newbuilding")));
  m.querySelector(".main-head-actions").prepend(sheetButton(loc.id, null));
  if (!r.buildings.length) { m.appendChild(el("p", "muted pad", "No buildings yet.")); return; }
  m.appendChild(table(["Building", "Address", "Rooms", "Racks", ...(readonly ? [] : [""])], r.buildings, (b) => {
    const row = el("tr");
    const nm = el("td"); const a = el("a", "cidr", b.name); a.dataset.openbldg = b.id; nm.appendChild(a); row.appendChild(nm);
    row.appendChild(el("td", "muted", b.address || ""));
    row.appendChild(el("td", null, String(b.rooms)));
    row.appendChild(el("td", null, String(b.racks)));
    if (!readonly) row.appendChild((() => { const td = el("td"); td.appendChild(rowActions("editbuilding", "delbuilding", b.id)); return td; })());
    return row;
  }));
}
// Floors of a building: 1, 2 ... above ground, -1, -2 ... basements
const multiLevel = (b) => (b?.floors || 1) > 1 || (b?.basements || 0) > 0;
const floorName = (b, n) => (n > 0 ? "Floor " + n : (b?.basements || 0) <= 1 && n === -1 ? "Basement" : "Basement " + -n);
function floorChoices(b) {
  const o = [];
  for (let i = 1; i <= (b?.floors || 1); i++) o.push({ value: i, label: floorName(b, i) });
  for (let i = 1; i <= (b?.basements || 0); i++) o.push({ value: -i, label: floorName(b, -i) });
  return o;
}
function buildingDialog(b) {
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", b?.name || "", "e.g. Main Office")));
  const pickLoc = !b?.id && !locNav.loc;   // adding from the Buildings tab: say which location it's at
  if (pickLoc) box.appendChild(field("Location", sel("f_loc", (locsCache || []).map((l) => ({ value: l.id, label: l.name + (l.org ? " · " + l.org : "") })), "")));
  const locAddr = (locNav.loc && (locsCache || []).find((l) => l.id === locNav.loc.id)?.address) || locNav.loc?.address || "";
  box.appendChild(field("Address", inp("f_baddr", b?.address || "", locAddr ? "Same as the location (" + locAddr + ")" : "e.g. 12 Quad Road - if it has its own")));
  const lv = el("div", "field-row");
  lv.appendChild(field("Floors above ground", inp("f_floors", String(b?.floors || 1))));
  lv.appendChild(field("Basement levels", inp("f_basements", String(b?.basements || 0))));
  box.appendChild(lv);
  const shaped = !!(b?.outline || b?.shaped);   // an odd-shaped building: its size comes from the outline drawn on the floor plan
  const size = el("div", "field-row");
  if (!shaped) {
    size.appendChild(field("Width", inp("f_bw", lenValue(b?.width_cm), lenUnits() === "imperial" ? `e.g. 120'` : "e.g. 36 m")));
    size.appendChild(field("Length", inp("f_bd", lenValue(b?.depth_cm), lenUnits() === "imperial" ? `e.g. 80'` : "e.g. 24 m")));
  }
  size.appendChild(field("Floor to floor", inp("f_bs", lenValue(b?.storey_cm), lenUnits() === "imperial" ? `e.g. 12'` : "e.g. 3.6 m")));
  box.appendChild(size);
  box.appendChild(el("p", "muted small", shaped
    ? "This building's shape is drawn on the floor plan (" + fmtLen(b.width_cm) + " × " + fmtLen(b.depth_cm) + " overall) - change it there, under Building outline."
    : "Optional. A width and length draw the building to scale; for an L, T or other shape, draw its outline on the floor plan (3D view > a floor > Floor plan). "
      + "Floor to floor sets how far apart floors stack in 3D."));
  box.appendChild(field("Notes", inp("f_notes", b?.notes || "")));
  if (!b?.id) box.appendChild(el("p", "muted small", "A new building starts with a Data Room and a Rack 1 (both renamable)."));
  openDlg(b?.id ? "Edit building" : "New building", box, async () => {
    await post("/api/ipam/buildings", { id: b?.id, location_id: pickLoc ? $("f_loc").value : locNav.loc?.id, name: $("f_name").value, notes: $("f_notes").value, address: $("f_baddr").value,
      floors: $("f_floors").value.trim() || 1, basements: $("f_basements").value.trim() || 0,
      ...(shaped ? {} : { width_cm: lenField("f_bw", "Width"), depth_cm: lenField("f_bd", "Length") }), storey_cm: lenField("f_bs", "Floor to floor") });
    if (b?.id && locNav.bldg && locNav.bldg.id === b.id) { locNav.bldg.name = $("f_name").value; await renderLocNav(); } else await afterPlaceChange(() => showLocation(locNav.loc));
  });
}
// Level 3: a building's rooms
async function showBuilding(bldg) {
  locNav.bldg = bldg; locNav.room = null; rackReturn = null; rackOpen = null;
  if (locView === "3d") return Loc3D.show([locNav.loc.id, bldg.id]);
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/buildings/" + bldg.id + "/rooms"); } catch (e) { m.textContent = e.message; return; }
  roomCache = r.rooms; m.textContent = "";
  m.appendChild(crumbs([{ label: "Locations", go: "locback" }, { label: locNav.loc.name, go: "bldgback" }, { label: bldg.name }]));
  m.appendChild(locListHead(listHead("Rooms · " + bldg.name, "+ Room", "newroom")));
  m.querySelector(".main-head-actions").prepend(sheetButton(locNav.loc.id, bldg.id));
  if (!r.rooms.length) { m.appendChild(el("p", "muted pad", "No rooms yet.")); return; }
  const bl = (bldgCache || []).find((x) => x.id === bldg.id), ml = multiLevel(bl);
  m.appendChild(table(["Room", ...(ml ? ["Floor"] : []), "Racks", "Devices", ...(readonly ? [] : [""])], r.rooms, (rm) => {
    const row = el("tr");
    const nm = el("td"); const a = el("a", "cidr", rm.name); a.dataset.openroom = rm.id; nm.appendChild(a); row.appendChild(nm);
    if (ml) row.appendChild(el("td", null, floorName(bl, rm.floor || 1)));
    row.appendChild(el("td", null, String(rm.racks)));
    row.appendChild(el("td", null, String(rm.devices)));
    if (!readonly) row.appendChild((() => { const td = el("td"); td.appendChild(rowActions("editroom", "delroom", rm.id)); return td; })());
    return row;
  }));
}
function roomDialog(rm) {
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", rm?.name || "", "e.g. Data Room")));
  const pickBldg = !rm?.id && !locNav.bldg;   // adding from the Rooms tab: say which building it's in
  if (pickBldg) box.appendChild(field("Building", sel("f_bldg", (bldgCache || []).map((x) => ({ value: x.id, label: x.location + " › " + x.name })), "")));
  // which floor - only asked when its building has more than one
  const bldgOf = () => (pickBldg ? (bldgCache || []).find((x) => x.id === +$("f_bldg").value)
    : rm?.floors != null ? rm : (bldgCache || []).find((x) => x.id === (rm?.building_id || locNav.bldg?.id)) || locNav.bldg);
  const floorBox = el("div");
  const fillFloor = () => {
    floorBox.textContent = ""; const b = bldgOf();
    if (multiLevel(b)) floorBox.appendChild(field("Floor", sel("f_floor", floorChoices(b), rm?.floor || Loc3D.floor() || 1)));
  };
  box.appendChild(floorBox);
  const size = el("div", "field-row");
  size.appendChild(field("Width", inp("f_rw", lenValue(rm?.width_cm), lenHint())));
  size.appendChild(field("Length", inp("f_rd", lenValue(rm?.depth_cm), lenHint())));
  size.appendChild(field("Ceiling", inp("f_rh", lenValue(rm?.height_cm), lenUnits() === "imperial" ? `e.g. 9'` : "e.g. 2.7 m")));
  box.appendChild(size);
  box.appendChild(el("p", "muted small", "Optional. Width runs from the left wall to the right wall, length from the back wall to the front wall "
    + "(as the 3D view draws the room). With a size set you can place racks exactly - drag them in 3D (Arrange racks) or type their position."));
  box.appendChild(field("Notes", inp("f_notes", rm?.notes || "")));
  if (!rm?.id) box.appendChild(el("p", "muted small", "A new room starts with a Rack 1 (renamable)."));
  openDlg(rm?.id ? "Edit room" : "New room", box, async () => {
    await post("/api/ipam/rooms", { id: rm?.id, building_id: pickBldg ? $("f_bldg").value : locNav.bldg?.id, name: $("f_name").value, notes: $("f_notes").value,
      floor: $("f_floor") ? +$("f_floor").value : undefined,
      width_cm: lenField("f_rw", "Width"), depth_cm: lenField("f_rd", "Length"), height_cm: lenField("f_rh", "Ceiling height") });
    if (rm?.id && locNav.room && locNav.room.id === rm.id) { locNav.room.name = $("f_name").value; await renderLocNav(); } else await afterPlaceChange(() => showBuilding(locNav.bldg));
  });
  fillFloor();   // after the dialog is open, so the building picker can be read
  if (pickBldg) $("f_bldg").addEventListener("change", fillFloor);
}
// Level 4: a room's racks (open a rack to see its elevation)
async function showRoom(room) {
  locNav.room = room; rackReturn = null; rackOpen = null;
  if (locView === "3d") return Loc3D.show([locNav.loc.id, locNav.bldg.id, room.id]);
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/rooms/" + room.id + "/racks"); } catch (e) { m.textContent = e.message; return; }
  roomRackCache = r.racks; m.textContent = "";
  m.appendChild(crumbs([{ label: "Locations", go: "locback" }, { label: locNav.loc.name, go: "bldgback" },
    { label: locNav.bldg.name, go: "roomback" }, { label: room.name }]));
  m.appendChild(locListHead(listHead("Racks · " + room.name, "+ Rack", "newroomrack")));
  if (!r.racks.length) { m.appendChild(el("p", "muted pad", "No racks in this room yet.")); return; }
  m.appendChild(table(["Rack", "Size", "Filled", "Devices", ...(readonly ? [] : [""])], r.racks, (k) => {
    const row = el("tr");
    const nm = el("td"); const a = el("a", "cidr", k.name); a.dataset.roomrack = k.id; nm.appendChild(a); row.appendChild(nm);
    row.appendChild(el("td", "mono", k.size_u + "U"));
    row.appendChild(el("td", null, k.used_u + " / " + k.size_u + "U"));
    row.appendChild(el("td", null, String(k.devices)));
    if (!readonly) row.appendChild((() => { const td = el("td"); td.appendChild(rowActions("editrack", "delrack", k.id)); return td; })());
    return row;
  }));
}

// ---- flat Buildings / Rooms tabs (every building or room for the selected customer) --------------------------
async function showBuildingsList() {
  locNav = { loc: null, bldg: null, room: null }; rackReturn = null; rackOpen = null; Loc3D.leave();
  const m = $("main"); m.textContent = "Loading…";
  let r; try { [r, locsCache] = await Promise.all([api("/api/ipam/buildings"), api("/api/ipam/locations").then((x) => x.locations)]); } catch (e) { m.textContent = e.message; return; }
  bldgCache = r.buildings; m.textContent = "";
  const head = listHead("Buildings", "+ Building", "newbuilding");
  if (!locsCache.length) head.querySelector("[data-newbuilding]")?.remove();   // a building needs a location to be at
  m.appendChild(head);
  m.appendChild(el("p", "muted small pad", "Every building across all locations. Open one to see its rooms and racks."));
  if (!r.buildings.length) { m.appendChild(el("p", "muted pad", locsCache.length ? "No buildings yet." : "No buildings yet - add a location first (Locations tab).")); return; }
  const cols = [
    { label: "Building", cell: (b) => { const a = el("a", "cidr", b.name); a.dataset.listbldg = b.id; return a; }, sort: (b) => b.name.toLowerCase() },
    { label: "Location", cell: (b) => b.location || "", sort: (b) => (b.location || "").toLowerCase() },
    { label: "Address", cell: (b) => b.address || "", sort: (b) => (b.address || "").toLowerCase() },
    { label: "Client", cell: (b) => b.org || "", sort: (b) => (b.org || "").toLowerCase() },
    { label: "Rooms", cell: (b) => String(b.rooms), sort: (b) => b.rooms },
    { label: "Racks", cell: (b) => String(b.racks), sort: (b) => b.racks },
    { label: "Devices", cell: (b) => String(b.devices), sort: (b) => b.devices },
  ];
  if (!readonly) cols.push({ label: "", cell: (b) => rowActions("editbuilding", "delbuilding", b.id) });
  m.appendChild(sortableTable("buildings", cols, r.buildings));
}
async function showRoomsList() {
  locNav = { loc: null, bldg: null, room: null }; rackReturn = null; rackOpen = null; Loc3D.leave();
  const m = $("main"); m.textContent = "Loading…";
  let r; try { [r, bldgCache] = await Promise.all([api("/api/ipam/rooms"), api("/api/ipam/buildings").then((x) => x.buildings)]); } catch (e) { m.textContent = e.message; return; }
  roomCache = r.rooms.map((x) => ({ ...x, name: x.room })); m.textContent = "";
  const head = listHead("Rooms", "+ Room", "newroom");
  if (!bldgCache.length) head.querySelector("[data-newroom]")?.remove();   // a room needs a building to be in
  m.appendChild(head);
  m.appendChild(el("p", "muted small pad", "Every room across all buildings. Open one to see its racks; give it a size (Edit) to place racks where they stand in 3D."));
  if (!roomCache.length) { m.appendChild(el("p", "muted pad", "No rooms yet.")); return; }
  const cols = [
    { label: "Room", cell: (x) => { const a = el("a", "cidr", x.name); a.dataset.listroom = x.id; return a; }, sort: (x) => x.name.toLowerCase() },
    { label: "Building", cell: (x) => x.building || "", sort: (x) => (x.building || "").toLowerCase() },
    { label: "Floor", cell: (x) => (multiLevel(x) ? floorName(x, x.floor || 1) : ""), sort: (x) => x.floor || 1 },
    { label: "Location", cell: (x) => x.location || "", sort: (x) => (x.location || "").toLowerCase() },
    { label: "Client", cell: (x) => x.org || "", sort: (x) => (x.org || "").toLowerCase() },
    { label: "Size", cell: (x) => (x.width_cm && x.depth_cm ? fmtLen(x.width_cm) + " × " + fmtLen(x.depth_cm) : ""), sort: (x) => (x.width_cm || 0) * (x.depth_cm || 0) },
    { label: "Racks", cell: (x) => String(x.racks), sort: (x) => x.racks },
    { label: "Devices", cell: (x) => String(x.devices), sort: (x) => x.devices },
  ];
  if (!readonly) cols.push({ label: "", cell: (x) => rowActions("editroom", "delroom", x.id) });
  m.appendChild(sortableTable("rooms", cols, roomCache));
}

// ---- racks --------------------------------------------------------------------------------------------------
let rackOpen = null;   // the rack id whose elevation is showing (so edits/placements re-render it)
let rackReturn = null; // where a rack elevation's "← Back" goes: a locNav snapshot when opened from a room, else null (flat Racks)
async function showRacks() {
  rackOpen = null; rackReturn = null; locNav = { loc: null, bldg: null, room: null };
  const m = $("main"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/racks"); } catch (e) { m.textContent = e.message; return; }
  m.textContent = ""; m.appendChild(listHead("Racks", "+ Rack", "newrack"));
  m.appendChild(el("p", "muted small pad", "Every equipment rack across all rooms. Open a rack to see its elevation and place devices into rack units. "
    + "A rack lives in a room (Locations › building › room); you can also move one between rooms from its Edit dialog."));
  if (!r.racks.length) { m.appendChild(el("p", "muted pad", "No racks yet — add one, then place devices into it.")); return; }
  const cols = [
    { label: "Rack", cell: (k) => { const a = el("a", "cidr", k.name); a.dataset.openrack = k.id; return a; }, sort: (k) => (k.name || "").toLowerCase() },
    { label: "Size", cls: "mono", cell: (k) => k.size_u + "U", sort: (k) => k.size_u },
    { label: "Filled", cell: (k) => k.used_u + " / " + k.size_u + "U", sort: (k) => k.used_u },
    { label: "Devices", cell: (k) => String(k.devices), sort: (k) => k.devices },
    { label: "Room", cell: (k) => k.room ? (k.building ? k.building + " › " + k.room : k.room) : "", sort: (k) => (k.room || "").toLowerCase() },
    { label: "Location", cell: (k) => k.location || "", sort: (k) => (k.location || "").toLowerCase() },
    { label: "Client", cell: (k) => k.org || "", sort: (k) => (k.org || "").toLowerCase() },
  ];
  if (!readonly) cols.push({ label: "", cell: (k) => rowActions("editrack", "delrack", k.id) });
  m.appendChild(sortableTable("racks", cols, r.racks));
}
// A rack elevation drawn as a table: one row per U (top-numbered down to 1); a device is a cell spanning its height
// with rowspan, so no dynamic inline styles are needed. Covered units below a device emit no slot cell.
// ---- rack items: passive gear (patch panels, blanks, KVM, monitors, cable managers, shelves) ---------------------
const ITEM_KINDS = { patch: "Patch panel", blank: "Blanking panel", kvm: "KVM switch", console: "Rack monitor / KVM console", cable: "Cable manager", shelf: "Shelf", drawer: "Drawer" };
// Small gear that stands on a shelf: kind -> [what it is, usual width in cm]. Same list as Ipam.GEAR_KINDS on the server.
const GEAR = { modem: ["Cable modem", 14], ont: ["Fiber ONT", 15], ispgw: ["ISP router / gateway", 22], miniswitch: ["Small switch", 22], ata: ["Phone adapter (ATA)", 12],
  converter: ["Media converter", 8], recorder: ["Camera recorder", 30], hub: ["Controller / hub", 12], minipc: ["Mini PC", 18], strip: ["Power strip", 30], gear: ["Other gear", 20] };
const SHELF_CM = 46;
const shelvesOf = (r) => (r?.items || []).filter((i) => i.kind === "shelf");
// what stands on a shelf, left to right: devices and gear together (gear: true)
const onShelf = (r, sid) => [...(r.units || []), ...(r.items || []).map((i) => ({ ...i, gear: true }))].filter((x) => x.shelf_id === sid).sort((a, b) => a.shelf_pos - b.shelf_pos);
const shelfLabel = (s) => (s.name || "Shelf") + " at U" + s.rack_u;
function itemLabel(it) {   // same words as ipam.item_label on the server
  if (GEAR[it.kind]) return GEAR[it.kind][0];
  if (it.kind === "patch") return it.ports ? it.ports + "-port patch panel" + (it.media === "fiber" ? " (fiber)" : "") : "Patch panel";
  if (it.kind === "kvm") return it.ports ? it.ports + "-port KVM switch" : "KVM switch";
  if (it.kind === "blank") return it.vented ? "Vented blanking panel" : "Blanking panel";
  return ITEM_KINDS[it.kind] || "Rack item";
}
// The ready-made items in the palette: drag one onto a free unit
const ITEM_PRESETS = [
  { kind: "patch", ports: 16, media: "copper", rack_height: 1 }, { kind: "patch", ports: 24, media: "copper", rack_height: 1 },
  { kind: "patch", ports: 48, media: "copper", rack_height: 1 }, { kind: "patch", ports: 48, media: "copper", rack_height: 2 },
  { kind: "patch", ports: 24, media: "fiber", rack_height: 1 }, { kind: "blank", rack_height: 1 }, { kind: "blank", rack_height: 2 },
  { kind: "blank", vented: 1, rack_height: 1 }, { kind: "blank", vented: 1, rack_height: 2 }, { kind: "kvm", ports: 8, rack_height: 1 },
  { kind: "console", rack_height: 1 }, { kind: "cable", rack_height: 1 }, { kind: "cable", rack_height: 2 },
  { kind: "shelf", rack_height: 1 }, { kind: "shelf", rack_height: 2 }, { kind: "drawer", rack_height: 2 }, { kind: "drawer", rack_height: 3 },
];
function itemInfo(it) {
  return [(it.rack_height || 1) + "U", it.name ? itemLabel(it) : "", it.notes || ""].filter(Boolean).join(" · ");
}
// Which side of a 4-post rack the elevation shows (and new gear goes on). 2-post and wall-mount racks only have a front.
let rackFace = "front";
const faceOf = (d) => d.rack_face || "front";
// side / ro: which side to draw, and without the edit buttons - for the printable sheets (sitesheet.js)
function rackElevation(r, side = rackFace, ro = readonly) {
  const face = r.form === "four_post" ? side : "front", byTop = {}, covered = {}, behind = {};
  [...(r.units || []), ...(r.items || []).map((i) => ({ ...i, item: true }))].filter((d) => !d.shelf_id).forEach((d) => {
    const h = Math.max(1, d.rack_height || 1), top = d.rack_u + h - 1;
    if (faceOf(d) === face) { byTop[top] = d; for (let u = d.rack_u; u <= top; u++) covered[u] = d; }
    else if (d.full_depth) { byTop[top] = { ...d, ghost: true }; for (let u = d.rack_u; u <= top; u++) covered[u] = d; }   // fills the unit to this side too
    else for (let u = d.rack_u; u <= top; u++) behind[u] = d;   // shallow gear on the other side: this side is still free
  });
  const wrap = el("div", "rack-wrap"); const tbl = el("table", "rack"); const tb = el("tbody");
  for (let u = r.size_u; u >= 1; u--) {
    const tr = el("tr");
    tr.appendChild(el("td", "rack-u", String(u)));
    if (byTop[u] && byTop[u].ghost) {   // full-depth gear mounted on the other side
      const d = byTop[u], td = el("td", "rack-ghost"); td.rowSpan = Math.max(1, d.rack_height || 1);
      td.appendChild(el("span", "rack-dev-name", d.name || itemLabel(d)));
      td.appendChild(el("span", "rack-dev-info", "Mounted at the " + faceOf(d) + " · full depth"));
      tr.appendChild(td);
    } else if (byTop[u] && byTop[u].item) {   // a patch panel, blank ... - click to change it, x to take it out
      const it = byTop[u]; const td = el("td", "rack-item rack-item-" + it.kind + (it.vented ? " vented" : "")); td.rowSpan = Math.max(1, it.rack_height || 1);
      if (!ro) { td.dataset.edititem = it.id; td.title = "Click to change"; }
      td.appendChild(el("span", "rack-dev-name", it.name || itemLabel(it)));
      td.appendChild(el("span", "rack-dev-info", itemInfo(it)));
      if (it.kind === "shelf") td.appendChild(shelfRow(r, it, td, ro));
      if (!ro) { const x = el("button", "rack-remove", "×"); x.dataset.delitem = it.id; x.title = "Take out of the rack"; td.appendChild(x); }
      tr.appendChild(td);
    } else if (byTop[u]) {
      const d = byTop[u]; const td = el("td", "rack-dev"); td.rowSpan = Math.max(1, d.rack_height || 1);
      td.appendChild(el("span", "rack-dev-name", d.name));
      td.appendChild(el("span", "rack-dev-info", (d.rack_height || 1) + "U" + (d.type ? " · " + d.type : "") + (d.management_ip ? " · " + d.management_ip : "")));
      if (!ro) { const x = el("button", "rack-remove", "×"); x.dataset.unplace = d.id; x.title = "Remove from rack"; td.appendChild(x); }
      tr.appendChild(td);
    } else if (!covered[u]) {
      const s = el("td", "rack-slot"); s.dataset.dropu = u;
      if (behind[u] && behind[u].rack_u + (behind[u].rack_height || 1) - 1 === u) {   // say what's on the other side of a free unit
        const b = behind[u]; s.appendChild(el("span", "rack-behind", (faceOf(b) === "rear" ? "Rear: " : "Front: ") + (b.name || itemLabel(b))));
      }
      tr.appendChild(s);
    }
    tb.appendChild(tr);
  }
  tbl.appendChild(tb); wrap.appendChild(tbl); return wrap;
}
// What stands on a shelf, side by side and as wide as it is. Drop small gear or a device here; drag a piece to move it along.
function shelfRow(r, s, td, ro = readonly) {
  const row = el("div", "shelf-row"), on = onShelf(r, s.id);
  td.dataset.shelf = s.id;
  on.forEach((x) => {
    const c = el("div", "shelf-thing" + (x.gear ? " gear" : "")); c.style.flexGrow = x.shelf_w || 20;
    const name = x.name || itemLabel(x);
    c.title = [name, x.gear ? (x.name ? itemLabel(x) : "") : x.type, x.management_ip, x.notes].filter(Boolean).join(" · ") + (ro ? "" : " - click to change, drag to move");
    c.appendChild(el("span", "shelf-name", name));
    if (!ro) {
      c.draggable = true; c.dataset.shelfthing = (x.gear ? "gear:" : "dev:") + x.id;
      const del = el("button", "rack-remove", "×"); del.title = "Take off the shelf"; if (x.gear) del.dataset.delitem = x.id; else del.dataset.unplace = x.id; c.appendChild(del);
    }
    row.appendChild(c);
  });
  const left = SHELF_CM - on.reduce((n, x) => n + (x.shelf_w || 20), 0);
  if (left >= 2) {   // the room that's left, to scale
    const free = el("div", "shelf-free"); free.style.flexGrow = left;
    if (!ro) { const b = el("button", "btn tiny", on.length ? "+" : "+ Put something on it"); b.type = "button"; b.dataset.addgear = s.id; b.title = fmtLen(left) + " of width left"; free.appendChild(b); }
    row.appendChild(free);
  }
  return row;
}
async function showRack(id) {
  const m = $("main"); m.classList.remove("main-3d"); m.textContent = "Loading…";
  let r; try { r = await api("/api/ipam/racks/" + id); } catch (e) { m.textContent = e.message; return; }
  if (rackOpen !== r.id) rackFace = "front";   // a different rack opens on its front
  rackOpen = r.id; m.textContent = "";
  const head = el("div", "main-head");
  const back = el("button", "btn", rackReturn ? "← " + (rackReturn.room?.name || "Room") : "← Racks");
  back.dataset.racksback = "1"; head.appendChild(back);
  head.appendChild(el("h1", null, r.name));
  const acts = el("div", "main-head-actions");
  if (r.room_id && r.loc_id) {   // the same rack, drawn in 3D (Locations › … › rack); "Open elevation" there comes back here
    const v = el("button", "btn", "3D view"); v.dataset.rack3d = r.id; v.title = "See this rack in 3D, standing in its room"; acts.appendChild(v);
  }
  if (!readonly) {
    const place = el("button", "btn primary", "+ Place device"); place.dataset.placedev = r.id; acts.appendChild(place);
    const ed = el("button", "btn", "Edit rack"); ed.dataset.editrack = r.id; acts.appendChild(ed);
  }
  head.appendChild(acts); m.appendChild(head);
  const meta = el("div", "meta-row");
  const chip = (label, val) => { const c = el("span", "chip"); c.appendChild(el("b", null, label + " ")); c.appendChild(document.createTextNode(val)); return c; };
  meta.appendChild(chip("Size", r.size_u + "U")); meta.appendChild(chip("Filled", (r.used_u || 0) + " / " + r.size_u + "U"));
  if (r.location) meta.appendChild(chip("Location", r.location));
  if (r.org) meta.appendChild(chip("Client", r.org));
  m.appendChild(meta);
  if (r.description) m.appendChild(el("p", "muted", r.description));

  let avail = [];
  if (!readonly) { try { avail = (await api("/api/ipam/racks/" + id + "/placeable")).devices; } catch (e) { avail = []; } }
  const layout = el("div", "rack-layout");
  const col = el("div", "rack-col");
  if (r.form === "four_post") {   // Front / Rear: which rails the elevation shows, and where new gear goes
    const n = (f) => [...(r.units || []), ...(r.items || [])].filter((d) => !d.shelf_id && faceOf(d) === f).length;
    const seg = el("div", "seg-toggle rack-faces");
    [["front", "Front"], ["rear", "Rear"]].forEach(([v, t]) => {
      const b = el("button", v === rackFace ? "on" : null, t + (n(v) ? " (" + n(v) + ")" : "")); b.type = "button"; b.dataset.rackface = v;
      b.title = v === "rear" ? "Gear mounted on the rear rails" : "Gear mounted on the front rails"; seg.appendChild(b);
    });
    col.appendChild(seg);
  }
  const elev = rackElevation(r); col.appendChild(elev); layout.appendChild(col);
  if (!readonly) { const side = el("div", "rack-side"); side.appendChild(devicePalette(avail)); side.appendChild(itemPalette(id, shelvesOf(r).length)); layout.appendChild(side); }
  m.appendChild(layout);
  rackCache = r;

  if (!readonly) {   // drag a device chip from the palette onto a free unit to place it there
    const place = async (deviceId, h, u) => {
      try { await post("/api/ipam/racks/place", { rack_id: id, device_id: deviceId, rack_u: u, rack_height: h, rack_face: curFace(r) }); await showRack(id); }
      catch (e) { toast(e.message); }
    };
    layout.addEventListener("dragstart", (e) => {
      const pre = e.target.closest("[data-preset]");
      if (pre) { e.dataTransfer.setData("text/plain", JSON.stringify({ preset: +pre.dataset.preset })); e.dataTransfer.effectAllowed = "copy"; return; }
      const gp = e.target.closest("[data-gearpreset]"), st = e.target.closest("[data-shelfthing]");
      if (gp) { e.dataTransfer.setData("text/plain", JSON.stringify({ newgear: gp.dataset.gearpreset })); e.dataTransfer.effectAllowed = "copy"; return; }
      if (st) {   // already on a shelf: along it, to another shelf, or (a device) onto the rails
        const [k, n] = st.dataset.shelfthing.split(":");
        e.dataTransfer.setData("text/plain", JSON.stringify(k === "dev" ? { id: +n, h: 1 } : { gear: +n })); e.dataTransfer.effectAllowed = "move"; st.classList.add("dragging"); return;
      }
      const grip = e.target.closest(".pal-grip"); if (!grip) return;
      const chip = grip.closest(".pal-dev");
      e.dataTransfer.setData("text/plain", JSON.stringify({ id: +chip.dataset.dev, h: +(chip.querySelector(".pal-h")?.value || 1) }));
      e.dataTransfer.effectAllowed = "move"; chip.classList.add("dragging");
    });
    layout.addEventListener("dragend", (e) => { const chip = e.target.closest(".pal-dev, .shelf-thing"); if (chip) chip.classList.remove("dragging"); });
    const target = (e) => e.target.closest(".rack-slot[data-dropu], .rack-item[data-shelf]");
    const putOnShelf = async (d, s, x) => {   // where along the shelf: before the first thing whose middle is right of the cursor
      const things = [...s.querySelectorAll(".shelf-thing:not(.dragging)")];
      const at = things.filter((t) => { const q = t.getBoundingClientRect(); return q.left + q.width / 2 < x; }).length, on = { shelf_id: +s.dataset.shelf, shelf_pos: at };
      try {
        if (d.id) await post("/api/ipam/racks/place", { rack_id: id, device_id: d.id, ...on });
        else if (d.newgear) await post("/api/ipam/racks/items", { rack_id: id, kind: d.newgear, ...on });
        else if (d.gear) await post("/api/ipam/racks/items", { id: d.gear, ...on });
        else return toast("That mounts on the rails - drop it on a free unit.");
        await showRack(id);
      } catch (e) { toast(e.message); }
    };
    elev.addEventListener("dragover", (e) => { const s = target(e); if (s) { e.preventDefault(); s.classList.add("drop-hi"); } });
    elev.addEventListener("dragleave", (e) => { const s = target(e); if (s && !s.contains(e.relatedTarget)) s.classList.remove("drop-hi"); });
    elev.addEventListener("drop", (e) => {
      const s = target(e); if (!s) return;
      e.preventDefault(); s.classList.remove("drop-hi");
      let d; try { d = JSON.parse(e.dataTransfer.getData("text/plain")); } catch (x) { return; }
      if (s.dataset.shelf) return d && putOnShelf(d, s, e.clientX);
      if (d && (d.newgear || d.gear)) return toast("That has no rack ears - drop it on a shelf.");
      if (d && d.preset != null) {   // a ready-made item from the palette
        const p = ITEM_PRESETS[d.preset];
        if (p) post("/api/ipam/racks/items", { ...p, rack_id: id, rack_u: +s.dataset.dropu, rack_face: curFace(r) }).then(() => showRack(id)).catch((x) => toast(x.message));
        return;
      }
      if (d && d.id) place(d.id, d.h || 1, +s.dataset.dropu);
    });
  }
}
// The palette of unplaced devices beside the elevation: drag a chip onto a free unit (set its height on the chip first).
function devicePalette(devices) {
  const box = el("div", "rack-palette");
  const hd = el("div", "rack-palette-head", "Devices");
  // a device that isn't in IPAM yet: create it here (for this rack's client and location) and it lands in this list
  const add = el("button", "btn tiny", "+ New device"); add.dataset.newrackdev = "1"; hd.appendChild(add); box.appendChild(hd);
  if (!devices.length) {
    box.appendChild(el("p", "muted small", "No unplaced devices for this rack. Click + New device to add one, or assign existing devices to this rack's client."));
    return box;
  }
  box.appendChild(el("p", "muted small", "Drag a device onto a free unit, or onto a shelf if it has no rack ears. Set its height first if it's taller than 1U."));
  devices.forEach((d) => {
    const chip = el("div", "pal-dev"); chip.dataset.dev = d.id;
    const grip = el("span", "pal-grip", "⠿"); grip.draggable = true; grip.title = "Drag onto the rack"; chip.appendChild(grip);
    const nm = el("span", "pal-main"); nm.appendChild(el("span", "pal-name", d.name));
    if (d.type) nm.appendChild(el("span", "muted small", d.type)); chip.appendChild(nm);
    const h = el("select", "pal-h"); [1, 2, 3, 4, 6, 8, 10, 12].forEach((n) => { const o = el("option", null, n + "U"); o.value = n; h.appendChild(o); });
    h.title = "Height in rack units"; chip.appendChild(h);
    box.appendChild(chip);
  });
  return box;
}
// A cable between two placed devices (switch uplink, router to switch ...): drawn in the 3D room and rack views
function linkDialog(fromId, l) {
  const devs = Loc3D.devices(), me = devs.find((d) => d.id === fromId);
  const others = devs.filter((d) => d.id !== fromId && (!me?.org_id || !d.org_id || d.org_id === me.org_id))
    .sort((a, b) => (a.room + a.rack + a.name).localeCompare(b.room + b.rack + b.name));
  const box = el("div");
  box.appendChild(el("p", "muted small", "From " + (me ? me.name + " (" + me.rack + ")" : "this device") + ". Links found by neighbour discovery appear on their own."));
  const flip = l && l.b === fromId;   // editing from the far end: show this device's port first
  const row1 = el("div", "field-row");
  row1.appendChild(field("Its port", inp("f_lap", (flip ? l?.b_port : l?.a_port) || "", "e.g. sfp-sfpplus1")));
  const other = sel("f_lb", others.map((d) => ({ value: d.id, label: d.name + " - " + d.rack + (d.room ? ", " + d.room : "") })), l ? (flip ? l.a : l.b) : "");
  row1.appendChild(field("Goes to", other)); box.appendChild(row1);
  const row2 = el("div", "field-row");
  row2.appendChild(field("Their port", inp("f_lbp", (flip ? l?.a_port : l?.b_port) || "", "e.g. ether1")));
  row2.appendChild(field("Cable", sel("f_lm", [{ value: "copper", label: "Copper" }, { value: "fiber", label: "Fiber" }, { value: "dac", label: "DAC / twinax" },
    { value: "wireless", label: "Wireless" }], l?.media || "copper"))); box.appendChild(row2);
  box.appendChild(field("Notes", inp("f_ln", l?.notes || "", "optional - e.g. LACP bond 1, 10G uplink")));
  if (!others.length) { box.appendChild(el("p", "muted", "Place another device in a rack first - a link joins two placed devices.")); openDlg("Add link", box, null); return; }
  openDlg(l ? "Change link" : "Add link", box, async () => {
    await post("/api/ipam/links", { id: l?.id, a_id: fromId, a_port: $("f_lap").value, b_id: +$("f_lb").value, b_port: $("f_lbp").value,
      media: $("f_lm").value, notes: $("f_ln").value });
    await Loc3D.show(Loc3D.here());
  });
}
// Panels & accessories: ready-made items to drag onto the rack, or "Custom item" for anything else
function itemPalette(rackId, shelves) {
  const box = el("div", "rack-palette");
  const hd = el("div", "rack-palette-head", "Panels & accessories");
  const add = el("button", "btn tiny", "+ Custom item"); add.dataset.newitem = rackId; hd.appendChild(add); box.appendChild(hd);
  box.appendChild(el("p", "muted small", "Drag one onto a free unit - patch panels, blanking panels for airflow, KVM, monitors. Click it in the rack to change it."));
  const grid = el("div", "pal-items");
  ITEM_PRESETS.forEach((p, i) => {
    const c = el("div", "pal-item rack-item-" + p.kind + (p.vented ? " vented" : "")); c.draggable = true; c.dataset.preset = i;
    c.title = "Drag onto a free unit";
    c.appendChild(el("span", "pal-item-sw")); c.appendChild(el("span", "pal-item-name", itemLabel(p)));
    c.appendChild(el("span", "pal-item-u", p.rack_height + "U")); grid.appendChild(c);
  });
  box.appendChild(grid);
  box.appendChild(el("div", "rack-palette-head shelf-head", "On a shelf"));
  box.appendChild(el("p", "muted small", shelves ? "Small gear with no rack ears: drag it onto a shelf. Something with an address, like a managed switch, is better added under Devices and dragged onto the shelf from there."
    : "Cable modems, small switches and other gear with no rack ears stand on a shelf. Drag a Shelf into the rack first."));
  if (shelves) {
    const g2 = el("div", "pal-items");
    Object.entries(GEAR).forEach(([kind, [label, w]]) => {
      const c = el("div", "pal-item"); c.draggable = true; c.dataset.gearpreset = kind; c.title = "Drag onto a shelf";
      c.appendChild(el("span", "pal-item-sw")); c.appendChild(el("span", "pal-item-name", label)); c.appendChild(el("span", "pal-item-u", fmtLen(w))); g2.appendChild(c);
    });
    box.appendChild(g2);
  }
  return box;
}
// Something standing on a shelf: x = a device or gear already there, or null to add gear to shelf `sid`
function shelfDialog(sid, x, after) {
  const r = rackCache, box = el("div"), gear = !x || x.gear, shelves = shelvesOf(r);
  const kind = sel("f_gkind", Object.entries(GEAR).map(([value, [label]]) => ({ value, label })), x?.gear ? x.kind : "modem");
  let exact = x ? x.shelf_w : GEAR.modem[1], shown = lenValue(exact);   // the box shows whole inches: untouched, the exact width is kept
  const width = inp("f_gw", shown);
  if (gear) {
    const r1 = el("div", "field-row"); r1.appendChild(field("What it is", kind)); r1.appendChild(field("Name", inp("f_gname", x?.name || "", "optional - e.g. ISP modem"))); box.appendChild(r1);
    kind.addEventListener("change", () => { if (width.value !== shown) return; exact = GEAR[kind.value][1]; width.value = shown = lenValue(exact); });   // a width you typed stays
  }
  const where = sel("f_gshelf", shelves.map((s) => ({ value: s.id, label: shelfLabel(s) })), x?.shelf_id || sid);
  const spot = sel("f_gpos", [], ""), n = (id) => onShelf(r, +id).filter((y) => !(x && y.id === x.id && !!y.gear === !!x.gear));
  const spots = () => {   // "Left end", "After <name>" ...
    spot.textContent = ""; const others = n(where.value);
    [["Left end", 0], ...others.map((o, i) => ["After " + (o.name || itemLabel(o)), i + 1])].forEach(([t, v]) => { const o = el("option", null, t); o.value = v; spot.appendChild(o); });
    spot.value = x && +where.value === x.shelf_id ? x.shelf_pos : others.length;
  };
  where.addEventListener("change", spots); spots();
  const r2 = el("div", "field-row"); r2.appendChild(field("Shelf", where)); r2.appendChild(field("Position", spot)); r2.appendChild(field("Width", width)); box.appendChild(r2);
  if (gear) box.appendChild(field("Notes", inp("f_gnotes", x?.notes || "", "optional - e.g. account or circuit number")));
  if (!x) box.appendChild(el("p", "muted small", "To put a device from the IPAM list here, drag it onto the shelf or use + Place device."));
  openDlg(x ? "Change " + (x.name || itemLabel(x)) : "Put on the shelf", box, async () => {
    const at = { shelf_id: +where.value, shelf_pos: +spot.value, shelf_w: width.value === shown ? exact : lenField("f_gw", "Width") };
    if (gear) await post("/api/ipam/racks/items", { id: x?.id, rack_id: r.id, kind: kind.value, name: $("f_gname").value, notes: $("f_gnotes").value, ...at });
    else await post("/api/ipam/racks/place", { rack_id: r.id, device_id: x.id, ...at });
    await (after ? after() : showRack(r.id));
  });
}
let rackCache = null;   // the rack whose elevation is showing (its items, for the edit dialog)
const faceSel = (id, v) => sel(id, [{ value: "front", label: "Front" }, { value: "rear", label: "Rear" }], v || "front");
const curFace = (r) => (r.form === "four_post" ? rackFace : "front");
// Double-click (or Properties) in the 3D rack view: the dialog for that device, panel or piece of gear, then back to 3D
async function openProps(kind, id, rackId) {
  const back = () => Loc3D.show(Loc3D.here());
  try {
    if (kind === "dev") {
      const d = ((await api("/api/ipam/devices")).devices || []).find((x) => x.id === id);
      return d ? deviceDialog(d, null, back) : toast("That device isn't in IPAM any more.");
    }
    rackCache = await api("/api/ipam/racks/" + rackId);
    const it = rackCache.items.find((x) => x.id === id);
    if (!it) return toast("That isn't in the rack any more.");
    return it.shelf_id ? shelfDialog(it.shelf_id, { ...it, gear: true }, back) : itemDialog(rackId, it, back);
  } catch (e) { toast(e.message); }
}
function itemDialog(rackId, it, after) {
  const box = el("div");
  const kind = sel("f_ikind", Object.entries(ITEM_KINDS).map(([value, label]) => ({ value, label })), it?.kind || "patch");
  const row1 = el("div", "field-row"); row1.appendChild(field("Type", kind));
  const ports = inp("f_iports", it?.ports ?? 24, "e.g. 24"); const portsF = field("Ports", ports); row1.appendChild(portsF);
  box.appendChild(row1);
  const row2 = el("div", "field-row");
  const media = sel("f_imedia", [{ value: "copper", label: "Copper (RJ45)" }, { value: "fiber", label: "Fiber" }], it?.media || "copper");
  const mediaF = field("Media", media); row2.appendChild(mediaF);
  const vent = sel("f_ivent", [{ value: "0", label: "Solid" }, { value: "1", label: "Vented (perforated)" }], it?.vented ? "1" : "0");
  const ventF = field("Panel", vent); row2.appendChild(ventF);
  box.appendChild(row2);
  const row3 = el("div", "field-row");
  row3.appendChild(field("Height", sel("f_ih", [1, 2, 3, 4, 5, 6].map((n) => ({ value: n, label: n + "U" })), it?.rack_height || 1)));
  row3.appendChild(field("Bottom unit (U)", inp("f_iu", it?.rack_u ?? "", "lowest U it sits in")));
  box.appendChild(row3);
  if (rackCache?.form === "four_post") row3.appendChild(field("Side", faceSel("f_iface", it ? faceOf(it) : rackFace)));
  box.appendChild(field("Name", inp("f_iname", it?.name || "", "optional - e.g. PP-A (floor 2 drops)")));
  box.appendChild(field("Notes", inp("f_inotes", it?.notes || "")));
  const sync = () => {   // (the elements themselves, not $(): this first runs before the dialog is on the page)
    portsF.hidden = !["patch", "kvm"].includes(kind.value); mediaF.hidden = kind.value !== "patch"; ventF.hidden = kind.value !== "blank";
  };
  kind.addEventListener("change", sync); sync();
  openDlg(it?.id ? "Change " + itemLabel(it).toLowerCase() : "Add to the rack", box, async () => {
    await post("/api/ipam/racks/items", { id: it?.id, rack_id: rackId, kind: kind.value, ports: ports.value, media: media.value, vented: vent.value === "1",
      rack_height: +$("f_ih").value, rack_u: +$("f_iu").value || 0, name: $("f_iname").value, notes: $("f_inotes").value,
      rack_face: $("f_iface") ? $("f_iface").value : "front" });
    await (after ? after() : showRack(rackId));
  });
}
async function rackDialog(k, fixedRoomId) {
  let rooms = [];
  try { rooms = (await api("/api/ipam/rooms")).rooms || []; } catch { rooms = []; }
  const box = el("div");
  box.appendChild(field("Name", inp("f_name", k?.name || "")));
  box.appendChild(field("Size (U)", inp("f_size", k?.size_u || 42, "e.g. 42")));
  const roomOpts = [{ value: "", label: "(none — unassigned)" },
    ...rooms.map((r) => ({ value: r.id, label: r.location + " › " + r.building + " › " + r.room }))];
  const roomSel = sel("f_room", roomOpts, fixedRoomId || k?.room_id || "");
  if (fixedRoomId) roomSel.disabled = true;   // adding inside a room: the room is fixed
  box.appendChild(field("Room", roomSel));
  box.appendChild(el("p", "muted small", "A rack's room sets its location and client. Move it by picking another room here."));
  // What kind of rack, and how it stands: drives how the 3D view draws it
  const form = sel("f_form", [{ value: "four_post", label: "4-post floor rack" }, { value: "two_post", label: "2-post relay rack (open)" },
    { value: "wall", label: "Wall-mount rack" }], k?.form || "four_post");
  const encl = sel("f_encl", [{ value: "1", label: "Enclosed cabinet" }, { value: "0", label: "Open frame" }], k ? (k.enclosed ? "1" : "0") : "1");
  const kind = el("div", "field-row"); kind.appendChild(field("Type", form)); kind.appendChild(field("Sides", encl)); box.appendChild(kind);
  const gap = inp("f_gap", k?.floor_gap_cm ? lenValue(k.floor_gap_cm) : "", lenUnits() === "imperial" ? `0, or e.g. 4' for a wall-mount` : "0, or e.g. 1.2 m for a wall-mount");
  box.appendChild(field("Height off the floor", gap));
  // (uses the elements themselves, not $(): this first runs before the dialog is on the page)
  const syncForm = () => {
    encl.disabled = form.value === "two_post"; if (form.value === "two_post") encl.value = "0";
    if (form.value === "wall" && !parseLen(gap.value)) gap.value = lenValue(lenUnits() === "imperial" ? 121.92 : 120);   // wall-mounts usually hang ~1.2 m up
  };
  form.addEventListener("change", syncForm); syncForm();
  const pos = el("div", "field-row");
  pos.appendChild(field("From left wall", inp("f_px", lenValue(k?.pos_x_cm), "not placed")));
  pos.appendChild(field("From back wall", inp("f_py", lenValue(k?.pos_y_cm), "not placed")));
  pos.appendChild(field("Front faces", sel("f_face", [{ value: 0, label: "Front wall" }, { value: 90, label: "Left wall" }, { value: 180, label: "Back wall" },
    { value: 270, label: "Right wall" }], k?.facing || 0)));
  box.appendChild(pos);
  box.appendChild(el("p", "muted small", "Where the rack's centre stands in the room. Easier: open the room in 3D and use Arrange racks to drag it into place."));
  box.appendChild(field("Description", inp("f_desc", k?.description || "")));
  box.appendChild(field("Notes", inp("f_notes", k?.notes || "")));
  openDlg(k?.id ? "Edit rack" : "New rack", box, async () => {
    const roomId = fixedRoomId || $("f_room").value || "";
    const body = { id: k?.id, name: $("f_name").value, size_u: +$("f_size").value, room_id: roomId, description: $("f_desc").value, notes: $("f_notes").value,
      form: form.value, enclosed: encl.value === "1", floor_gap_cm: lenField("f_gap", "Height off the floor") || 0, facing: +$("f_face").value };
    // a position only means something in the room it was measured in - moving rooms clears it (the server does that)
    if (!k?.id || String(roomId) === String(k.room_id || "")) { body.pos_x_cm = lenField("f_px", "From left wall"); body.pos_y_cm = lenField("f_py", "From back wall"); }
    await post("/api/ipam/racks", body);
    if (rackOpen) await showRack(rackOpen);
    else if (locNav.room) await showRoom(locNav.room);
    else await showRacks();
  });
}
async function placeDialog(rackId) {
  let avail; try { avail = (await api("/api/ipam/racks/" + rackId + "/placeable")).devices; } catch (e) { toast(e.message); return; }
  const box = el("div");
  if (!avail.length) { box.appendChild(el("p", "muted small", "No unplaced devices for this rack. Add devices on the Devices tab first (or assign them to this rack's client).")); openDlg("Place device", box, null); return; }
  const devOpts = avail.map((d) => ({ value: d.id, label: d.name + (d.type ? " (" + d.type + ")" : "") }));
  box.appendChild(field("Device", sel("f_dev", devOpts, "")));
  const shelves = shelvesOf(rackCache), where = sel("f_where", [{ value: "", label: "On the rails" }, ...shelves.map((s) => ({ value: s.id, label: "On " + shelfLabel(s) }))], "");
  if (shelves.length) box.appendChild(field("Where", where));
  const rails = el("div"); box.appendChild(rails);
  rails.appendChild(field("Bottom unit (U)", inp("f_u", "1", "lowest U it occupies")));
  rails.appendChild(field("Height (U)", inp("f_h", "1", "how many U tall")));
  if (rackCache?.form === "four_post") rails.appendChild(field("Side", faceSel("f_face", rackFace)));
  where.addEventListener("change", () => { rails.hidden = !!where.value; });
  openDlg("Place device", box, async () => {
    if (where.value) { await post("/api/ipam/racks/place", { rack_id: rackId, device_id: +$("f_dev").value, shelf_id: +where.value }); return showRack(rackId); }
    await post("/api/ipam/racks/place", { rack_id: rackId, device_id: +$("f_dev").value, rack_u: +$("f_u").value, rack_height: +$("f_h").value,
      rack_face: $("f_face") ? $("f_face").value : "front" });
    await showRack(rackId);
  });
}

// ---- load / route -------------------------------------------------------------------------------------------
async function reload() { tree = await api("/api/ipam/tree"); renderTree(); if (tab !== "subnets") return setTab(tab); if (current?.subnet) await showSubnet(current.subnet); else showSubnets(); }

// Top-bar "Customer" pulldown, shared with the main app: pick one customer and IPAM shows only theirs.
async function setupCustomerPicker() {
  if (me.kind !== "tech") return;   // client users see only their own org; no picker
  const sel = $("custSel"); if (!sel) return;
  let orgs = [];
  try { orgs = await api("/api/orgs"); } catch { return; }
  sel.innerHTML = `<option value="">All customers</option>` + orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("");
  if (appOrg && !orgs.some((o) => String(o.id) === appOrg)) { appOrg = ""; try { localStorage.setItem("tm.customer", ""); } catch { /* private */ } }
  sel.value = appOrg;
  $("custWrap").classList.remove("hidden");
  $("custWrap").classList.toggle("allcust", !appOrg);
  sel.addEventListener("change", async () => {
    appOrg = sel.value;
    try { localStorage.setItem("tm.customer", appOrg); } catch { /* private */ }
    $("custWrap").classList.toggle("allcust", !appOrg);
    current = { kind: "all" };
    await reload();
  });
}

// /ipam#at/<kind>/<id>: straight to one thing in 3D - the "Show in 3D" link in an alert. kind: loc | bldg | room | rack | dev | fix
const AT = /^#at\/(loc|bldg|room|rack|dev|fix)\/(\d+)$/;
async function openAt() {
  const t = AT.exec(location.hash); if (!t) return;
  SiteSheet.close();
  history.replaceState(null, "", "/ipam");   // so the same link works again, and a reload stays where you've moved on to
  locView = "3d"; tab = "locations"; rackReturn = null; rackOpen = null;
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "locations"));
  let ok = await Loc3D.open(t[1], +t[2]);
  if (!ok && appOrg) {   // it's another customer's: show all customers rather than nothing
    appOrg = ""; try { localStorage.setItem("tm.customer", ""); } catch { /* private */ }
    if ($("custSel")) $("custSel").value = ""; $("custWrap")?.classList.add("allcust");
    tree = await api("/api/ipam/tree"); renderTree();
    ok = await Loc3D.open(t[1], +t[2]);
    if (ok) toast("Showing all customers - it belongs to a different one than you had picked.");
  }
  if (!ok) toast("That isn't placed any more - it may have been moved or deleted.");
}

async function init() {
  try { me = await api("/api/me"); } catch (e) { return; }
  readonly = me.kind !== "tech";   // a client user: read-only
  if (readonly) { $("newSection").hidden = true; $("syncBtn").hidden = true; $("importBtn").hidden = true; $("settingsBtn").hidden = true; }
  if (window.BRAND && window.BRAND.company) document.title = "IPAM · " + window.BRAND.company;
  current = { kind: "all" };
  try { tree = await api("/api/ipam/tree"); } catch (e) { $("main").textContent = e.message; return; }
  renderTree(); if (!AT.test(location.hash)) setTab(location.hash === "#requests" ? "requests" : "dashboard");
  loadLookups();
  setupCustomerPicker();
  openAt();
  window.addEventListener("hashchange", openAt);

  // tabs
  $("tabs").addEventListener("click", (e) => { const b = e.target.closest("[data-tab]"); if (b) setTab(b.dataset.tab); });

  // mobile sections/clients drawer
  const ipamBody = document.querySelector(".ipam-body");
  $("sideToggle").addEventListener("click", () => ipamBody.classList.toggle("side-open"));
  $("sideBackdrop").addEventListener("click", () => ipamBody.classList.remove("side-open"));

  // top bar
  $("newSection").addEventListener("click", () => sectionDialog(null));
  $("syncBtn").addEventListener("click", syncPicker);
  $("calcBtn").addEventListener("click", calcDialog);
  $("exportBtn").addEventListener("click", exportDialog);
  $("importBtn").addEventListener("click", importDialog);
  $("settingsBtn").addEventListener("click", settingsDialog);
  setupHelpMenu();
  $("search").addEventListener("input", (e) => { clearTimeout(searchTimer); const v = e.target.value; searchTimer = setTimeout(() => doSearch(v), 250); });

  // dialog save
  $("dlgForm").addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.value === "save" && dlgSave) {
      e.preventDefault();
      try { await dlgSave(); $("dlg").close(); }
      catch (err) { const m = $("dlgMsg"); m.textContent = err.message; m.classList.remove("hidden"); }
    } // cancel: let the dialog close normally
  });

  // tree clicks
  $("tree").addEventListener("click", (e) => {
    const es = e.target.closest("[data-editsection]"); if (es) { e.stopPropagation(); const s = tree.sections.find((x) => x.id === +es.dataset.editsection); return sectionDialog(s); }
    const item = e.target.closest(".tree-item"); if (!item) return;
    current = item.dataset.kind === "all" ? { kind: "all" } : { kind: item.dataset.kind, id: +item.dataset.id };
    e.currentTarget.closest(".ipam-body").classList.remove("side-open");   // mobile: close the drawer after picking
    renderTree(); showSubnets();
  });

  // main delegation
  $("main").addEventListener("click", async (e) => {
    const t = e.target;
    const sub = t.closest("[data-subnet]");
    // read-only client: ignore every write/edit affordance (map cells open the address editor otherwise)
    if (readonly && (t.classList.contains("cell") || ["newvlan", "editvlan", "delvlan", "newvrf", "editvrf", "delvrf",
      "newsubnet", "editsubnet", "splitsubnet", "scansubnet", "newaddr", "syncorg", "delsubnet", "editaddr", "deladdr",
      "newdevice", "editdevice", "deldevice", "newlocation", "editlocation", "dellocation",
      "newbuilding", "editbuilding", "delbuilding", "newroom", "editroom", "delroom", "newroomrack",
      "newrack", "editrack", "delrack", "placedev", "unplace", "newitem", "delitem", "edititem", "addgear", "newrackdev", "newlink", "editlink", "dellink", "hidelink", "rackface"].some((k) => t.dataset[k] != null))) return;
    // IP address requests
    if (t.dataset.reqnew != null) return requestDialog(t.dataset.reqnew ? +t.dataset.reqnew : null);
    if (t.dataset.reqapprove != null) return approveDialog(reqCache.find((r) => r.id === +t.dataset.reqapprove));
    if (t.dataset.reqreject != null) return rejectDialog(reqCache.find((r) => r.id === +t.dataset.reqreject));
    if (t.dataset.reqcancel != null) { if (confirm("Withdraw this request?")) { try { await post("/api/ipam/requests/" + t.dataset.reqcancel + "/cancel"); } catch (err) { toast(err.message); } await showRequests(); } return; }
    if (t.dataset.reqshow != null) { reqShow = t.dataset.reqshow; return showRequests(); }
    if (t.dataset.reqnotify != null) {
      try { const r = await post("/api/ipam/requests/notify", { emails: $("reqNotify").value }); $("reqNotify").value = r.notify; toast("Saved."); } catch (err) { toast(err.message); }
      return;
    }
    // Racks
    if (t.dataset.openrack != null) { rackReturn = null; return showRack(+t.dataset.openrack); }
    if (t.dataset.roomrack != null) { rackReturn = { ...locNav }; return showRack(+t.dataset.roomrack); }
    if (t.dataset.racksback != null) { if (rackReturn) { locNav = rackReturn; rackReturn = null; return renderLocNav(); } return showRacks(); }
    if (t.dataset.newrack != null) return rackDialog(null);
    if (t.dataset.newroomrack != null) return rackDialog(null, locNav.room?.id);
    if (t.dataset.editrack != null) { const k = await api("/api/ipam/racks/" + t.dataset.editrack); return rackDialog(k); }
    if (t.dataset.delrack != null) { if (confirm("Delete this rack? Devices in it are kept but unplaced.")) { await post("/api/ipam/racks/" + t.dataset.delrack + "/delete"); if (locNav.room) await showRoom(locNav.room); else await showRacks(); } return; }
    if (t.dataset.placedev != null) return placeDialog(+t.dataset.placedev);
    if (t.dataset.newitem != null) return itemDialog(+t.dataset.newitem, null);
    if (t.dataset.rackface != null) { rackFace = t.dataset.rackface; if (rackOpen) await showRack(rackOpen); return; }
    // links between devices (3D rack view's device card)
    if (t.dataset.newlink != null) return linkDialog(+t.dataset.newlink, null);
    if (t.dataset.editlink != null) { const l = Loc3D.link(+t.dataset.editlink); if (l) return linkDialog(l.a, l); return; }
    if (t.dataset.dellink != null) {
      if (!confirm("Remove this link?")) return;
      await post("/api/ipam/links/" + t.dataset.dellink + "/delete"); return Loc3D.show(Loc3D.here());
    }
    if (t.dataset.hidelink != null) {   // a link discovery got wrong
      if (!confirm("Hide this link? Use it when there is no cable straight between these two. To bring it back, add the link yourself with + Link.")) return;
      const [a_id, b_id] = t.dataset.hidelink.split("-").map(Number);
      await post("/api/ipam/links", { a_id, b_id, media: "none" }); return Loc3D.show(Loc3D.here());
    }
    if (t.dataset.newrackdev != null && rackCache) {
      const k = rackCache;
      return deviceDialog(null, { org_id: k.org_id, location_id: k.location_id || k.loc_id }, () => showRack(k.id));
    }
    if (t.dataset.addgear != null) return shelfDialog(+t.dataset.addgear, null);
    if (t.dataset.delitem != null) {
      const on = onShelf(rackCache || {}, +t.dataset.delitem);
      if (on.length && !confirm("Take this shelf out? " + on.map((x) => x.name || itemLabel(x)).join(", ") + (on.length > 1 ? " are" : " is") + " on it. IPAM devices go back to the Devices list; the rest is removed with the shelf.")) return;
      await post("/api/ipam/racks/items/" + t.dataset.delitem + "/delete"); if (rackOpen) await showRack(rackOpen); return;
    }
    const st = t.dataset.unplace == null && t.closest("[data-shelfthing]");
    if (st && !readonly) {
      const [k, n] = st.dataset.shelfthing.split(":"), from = k === "gear" ? rackCache.items : rackCache.units, x = from.find((y) => y.id === +n);
      return x && shelfDialog(x.shelf_id, k === "gear" ? { ...x, gear: true } : x);
    }
    const ei = t.dataset.unplace == null && t.closest("[data-edititem]");
    if (ei && !readonly) return itemDialog(rackOpen, (rackCache?.items || []).find((x) => x.id === +ei.dataset.edititem));
    if (t.dataset.rack3d != null) {   // elevation -> the rack in 3D (switches Locations to 3D, which is remembered)
      const k = await api("/api/ipam/racks/" + t.dataset.rack3d);
      locView = "3d"; try { localStorage.setItem("tm.ipam.locview", "3d"); } catch { /* private */ }
      tab = "locations"; document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "locations"));
      rackReturn = null; rackOpen = null;
      return Loc3D.show([k.loc_id, k.building_id, k.room_id], k.id);
    }
    if (t.dataset.unplace != null) { await post("/api/ipam/racks/unplace", { device_id: +t.dataset.unplace }); if (rackOpen) await showRack(rackOpen); return; }
    // Locations: List / 3D switch (both views keep the same level)
    if (t.dataset.sheet) {
      const [l, b] = t.dataset.sheet.split(":"); t.disabled = true;
      try { await SiteSheet.open(+l, +b || null); } catch (x) { toast(x.message); } finally { t.disabled = false; }
      return;
    }
    if (t.dataset.locview != null) {
      locView = t.dataset.locview; try { localStorage.setItem("tm.ipam.locview", locView); } catch { /* private */ }
      if (locView === "list") Loc3D.leave();
      return renderLocNav();
    }
    // Locations drill-down: Location > Building > Room
    if (t.dataset.openloc != null) return showLocation(locsCache.find((x) => x.id === +t.dataset.openloc) || { id: +t.dataset.openloc, name: "Location" });
    if (t.dataset.listbldg != null) { const b = bldgCache.find((x) => x.id === +t.dataset.listbldg); if (b) return openInLocations({ id: b.location_id, name: b.location }, { id: b.id, name: b.name }); return; }
    if (t.dataset.listroom != null) { const r = roomCache.find((x) => x.id === +t.dataset.listroom); if (r) return openInLocations({ id: r.location_id, name: r.location }, { id: r.building_id, name: r.building }, { id: r.id, name: r.name }); return; }
    if (t.dataset.openbldg != null) { const b = bldgCache.find((x) => x.id === +t.dataset.openbldg); return showBuilding({ id: +t.dataset.openbldg, name: b?.name || "Building" }); }
    if (t.dataset.openroom != null) { const r = roomCache.find((x) => x.id === +t.dataset.openroom); return showRoom({ id: +t.dataset.openroom, name: r?.name || "Room" }); }
    if (t.dataset.locback != null) return showLocations();
    if (t.dataset.bldgback != null) return showLocation(locNav.loc);
    if (t.dataset.roomback != null) return showBuilding(locNav.bldg);
    if (t.dataset.newbuilding != null) return buildingDialog(null);
    if (t.dataset.editbuilding != null) return buildingDialog(bldgCache.find((x) => x.id === +t.dataset.editbuilding));
    if (t.dataset.delbuilding != null) { if (confirm("Delete this building and its rooms? Racks in it keep their data but lose the room.")) { await post("/api/ipam/buildings/" + t.dataset.delbuilding + "/delete"); await afterPlaceChange(() => showLocation(locNav.loc)); } return; }
    if (t.dataset.newroom != null) return roomDialog(null);
    if (t.dataset.editroom != null) return roomDialog(roomCache.find((x) => x.id === +t.dataset.editroom));
    if (t.dataset.delroom != null) { if (confirm("Delete this room? Racks in it keep their data but lose the room.")) { await post("/api/ipam/rooms/" + t.dataset.delroom + "/delete"); await afterPlaceChange(() => showBuilding(locNav.bldg)); } return; }
    // Dashboard widgets
    if (t.dataset.gotab != null) return setTab(t.dataset.gotab);
    if (t.dataset.gotabclient != null) { const id = +t.dataset.gotabclient || null; setTab("subnets"); if (id) { current = { kind: "client", id }; renderTree(); showSubnets(); } return; }
    if (t.dataset.dashsubnet != null) return openSubnet(+t.dataset.dashsubnet);
    // Devices / Locations
    if (t.dataset.newdevice != null) return deviceDialog(null);
    if (t.dataset.editdevice != null) { const r = await api("/api/ipam/devices"); return deviceDialog((r.devices || []).find((x) => x.id === +t.dataset.editdevice)); }
    if (t.dataset.deldevice != null) { if (confirm("Delete this device?")) { await post("/api/ipam/devices/" + t.dataset.deldevice + "/delete"); await showDevices(); } return; }
    if (t.dataset.newlocation != null) return locationDialog(null);
    if (t.dataset.editlocation != null) return locationDialog(locsCache.find((x) => x.id === +t.dataset.editlocation));
    if (t.dataset.dellocation != null) { if (confirm("Delete this location? Devices keep their data but lose the location.")) { await post("/api/ipam/locations/" + t.dataset.dellocation + "/delete"); await loadLookups(); await showLocations(); } return; }
    // VLANs / VRFs
    if (t.dataset.newvlan != null) return vlanDialog(null);
    if (t.dataset.editvlan != null) return vlanDialog(vlansCache.find((v) => v.id === +t.dataset.editvlan));
    if (t.dataset.delvlan != null) { if (confirm("Delete this VLAN? Subnets keep their data but lose the VLAN link.")) { await post("/api/ipam/vlans/" + t.dataset.delvlan + "/delete"); await loadLookups(); await showVlans(); } return; }
    if (t.dataset.newvrf != null) return vrfDialog(null);
    if (t.dataset.editvrf != null) return vrfDialog(vrfsCache.find((v) => v.id === +t.dataset.editvrf));
    if (t.dataset.delvrf != null) { if (confirm("Delete this VRF?")) { await post("/api/ipam/vrfs/" + t.dataset.delvrf + "/delete"); await loadLookups(); await showVrfs(); } return; }
    if (t.dataset.back != null) return showSubnets();
    if (t.dataset.newsubnet != null) return subnetDialog(null);
    if (t.dataset.editsubnet != null) return subnetDialog(tree.subnets.find((x) => x.id === +t.dataset.editsubnet));
    if (t.dataset.splitsubnet != null) return splitDialog(tree.subnets.find((x) => x.id === +t.dataset.splitsubnet) || { id: +t.dataset.splitsubnet, cidr: "" });
    if (t.dataset.scansubnet != null) return scanSubnet(+t.dataset.scansubnet, t);
    if (t.dataset.newaddr != null) return addrDialog(+t.dataset.newaddr, null, null);
    if (t.dataset.syncorg != null) return syncOrg(+t.dataset.syncorg, tree.clients.find((c) => c.id === +t.dataset.syncorg)?.name);
    if (t.dataset.delsubnet != null) { if (confirm("Delete this subnet and its addresses?")) { await post("/api/ipam/subnets/" + t.dataset.delsubnet + "/delete"); current = { ...current, subnet: null }; await reload(); } return; }
    if (t.dataset.editaddr != null) { const d = await api("/api/ipam/subnets/" + t.dataset.subnet); return addrDialog(+t.dataset.subnet, (d.addresses || []).find((a) => a.id === +t.dataset.editaddr)); }
    if (t.dataset.deladdr != null) { if (confirm("Delete this address?")) { await post("/api/ipam/addresses/" + t.dataset.deladdr + "/delete"); await showSubnet(+t.dataset.subnet); } return; }
    if (t.dataset.block != null) {   // heatmap drill-down
      const d = await api("/api/ipam/subnets/" + t.dataset.subnet); const byIp = {}; (d.addresses || []).forEach((a) => (byIp[a.ip] = a));
      return showBlock(d, byIp, (+t.dataset.block) >>> 0);
    }
    if (t.classList.contains("cell")) { const aid = t.dataset.addr; const d = await api("/api/ipam/subnets/" + t.dataset.subnet);
      return addrDialog(+t.dataset.subnet, aid ? (d.addresses || []).find((a) => a.id === +aid) : null, t.dataset.ip); }
    if (t.dataset.subnet != null && (t.classList.contains("cidr") || t.classList.contains("result") || t.closest(".sub-row"))) {
      return showSubnet(+t.dataset.subnet);
    }
  });

  // dialog body delegation (delete buttons inside a form)
  $("dlgBody").addEventListener("click", async (e) => {
    const ds = e.target.closest("[data-delsection]"); if (ds) { e.preventDefault(); if (confirm("Delete this section? Its subnets stay but lose the folder.")) { await post("/api/ipam/sections/" + ds.dataset.delsection + "/delete"); $("dlg").close(); await reload(); } return; }
    const pv = e.target.closest("[data-ipampreview]"); if (pv) {
      e.preventDefault(); const out = $("imp_out"); out.hidden = false; out.textContent = "Checking…";
      try {
        const r = await post("/api/ipam/import", { kind: $("f_kind").value, org_id: $("f_org").value || null, csv: $("f_csv").value, commit: false });
        out.textContent = `Would add ${r.to_add} ${r.kind}.\nAlready present (skipped): ${r.skipped_existing}.`
          + (r.sample.length ? `\nFirst: ${r.sample.join(", ")}` : "")
          + (r.errors.length ? `\n\n${r.errors.length} row(s) with problems:\n- ${r.errors.join("\n- ")}` : "");
      } catch (err) { out.textContent = err.message; }
    }
  });
}
document.addEventListener("DOMContentLoaded", init);
