"use strict";
// TikManager single-page app. Every request carries the session's CSRF token; the server enforces who can see what.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ago = (ts) => {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 90 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");
const bytes = (n) => { if (!n) return "0"; const u = ["B", "KB", "MB", "GB", "TB"]; const i = Math.min(4, Math.floor(Math.log(n) / Math.log(1024))); return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`; };
// RouterOS uptime ("1w2d3h4m5s", "55d7h20m") -> "9 weeks, 3 days" style, two largest units
function uptime(s, short = false) {
  if (!s) return "—";
  const unit = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  let secs = 0;
  for (const [, n, u] of String(s).matchAll(/(\d+)([wdhms])/g)) secs += Number(n) * unit[u];
  if (!secs) return String(s);
  const parts = [[Math.floor(secs / 86400), "day"], [Math.floor((secs % 86400) / 3600), "hour"], [Math.floor((secs % 3600) / 60), "minute"]];
  const first = parts.findIndex(([n]) => n > 0);
  if (first < 0) return short ? "<1m" : "less than a minute";
  const top = parts.slice(first, first + 2).filter(([n]) => n > 0);
  return short ? top.map(([n, w]) => `${n}${w[0]}`).join(" ") : top.map(([n, w]) => `${n} ${w}${n === 1 ? "" : "s"}`).join(", ");
}
const bps = (n) => (n == null ? "—" : n < 1e6 ? `${(n / 1e3).toFixed(0)} kbps` : `${(n / 1e6).toFixed(1)} Mbps`);

let me = null, view = "dashboard", timer = null;
// Global "Customer" selector (top bar): "" = all customers, else an org id. Techs only; the whole app follows it.
let appOrg = "";
try { appOrg = localStorage.getItem("tm.customer") || ""; } catch { /* private window */ }
// endpoints that are account-wide, never scoped to one customer (the selector's own source, identity, version, admin)
const ORG_GLOBAL = /^\/api\/(me|orgs|version|branding|whats-new|messages|admin|integrations|isps\/radar)\b/;

// a page opened before TikManager was upgraded keeps running the old code: reload once the server reports a new
// version - but not while a dialog is open or someone is typing (the next request after that does it)
function newVersionLoaded(v) {
  if (!me?.version || v === me.version || $("dlg")?.open || document.activeElement?.closest?.("#main input, #main select, #main textarea")) return;
  try { if (sessionStorage.getItem("reloadedFor") === v) return; sessionStorage.setItem("reloadedFor", v); } catch {}
  location.reload();
}

async function api(path, opts = {}) {
  // reads follow the chosen customer, so every page and nav count shows just their data (server scopes via org_scope)
  if ((opts.method || "GET").toUpperCase() === "GET" && appOrg && !ORG_GLOBAL.test(path)
      && (me?.kind !== "client" || (me?.orgs || []).length > 1)) {   // a client spanning several clients can pick one, like a tech
    path += (path.includes("?") ? "&" : "?") + "org=" + encodeURIComponent(appOrg);
  }
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", "X-CSRF-Token": me?.csrf || "", ...(opts.headers || {}) } });
  const sv = r.headers.get("X-TikManager-Version");
  if (sv) setTimeout(() => newVersionLoaded(sv), 0);
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = "/login"; throw new Error("Signed out"); }
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}
const post = (path, data = {}) => api(path, { method: "POST", body: JSON.stringify(data) });
const isTech = () => me.kind === "tech";
// what a technician's role lets them change (roles.py); the server checks every change as well
// a link from data (an outside service, a stored URL): only http(s) - never javascript: or data:
const safeUrl = (u) => /^https?:\/\//i.test(String(u || "")) ? String(u) : "#";
const can = (p) => isTech() && (me.perms || []).includes(p);
const canWrite = () => isTech() && (me.perms || []).length > 0;
const adminArea = () => ["settings", "techs", "integrations", "alerts"].some(can);
// client admins get Winbox / site-to-site VPNs only where a TikManager administrator turned them on for their organization
const canWinbox = () => isTech() || (me.client_winbox && me.client_winbox !== "off");
const canVpn = () => canWrite() || (me.kind === "client" && !!me.client_vpn);
// client (customer) permissions, from the user's client role (roles.py CLIENT_PERMS). Empty for technicians.
const clientCan = (p) => me.kind === "client" && (me.client_perms || []).includes(p);
// SEE VPNs/tunnels: a client needs 'troubleshoot' or 'vpn'; MANAGING site-to-site VPNs still needs canVpn (the per-client switch + 'vpn')
const canSeeVpn = () => isTech() || clientCan("troubleshoot") || clientCan("vpn");
// reboot a router: technicians who can change config, or a client whose role includes 'troubleshoot'
const canReboot = () => (isTech() ? can("config") : clientCan("troubleshoot"));
// "Acme staff" once Admin > Branding has a company name, otherwise "Staff"
const staffName = () => (window.BRAND && window.BRAND.company ? `${window.BRAND.company} staff` : "Staff");

// MikroTik product picture (cached by TikManager), or a generic router icon
function thumbImg(d, cls) {
  return `<img class="${cls}" src="${d.thumb_slug ? `/thumb/${encodeURIComponent(d.thumb_slug)}` : "/router.svg"}" alt="${esc(d.model || "router")}" loading="lazy">`;
}

// Lifecycle (lifecycle.py): age from the factory firmware's release date, "discontinued" from MikroTik's product page
const LC_OLD = 5;   // years
function lcYears(d) {
  if (!d.lc_made) return null;
  const t = Date.parse(d.lc_made === "<2017" ? "2017-01-01" : d.lc_made);
  return Number.isNaN(t) ? null : (Date.now() - t) / (365.25 * 864e5);
}
function lcAge(d) {   // "6 yr" / "9+ yr"
  const y = lcYears(d);
  return y == null ? "" : `${Math.max(0, Math.floor(y))}${d.lc_made === "<2017" ? "+" : ""} yr`;
}
function lcMade(d) {   // "about Apr 2020"
  if (d.lc_made === "<2017") return "before about 2017";
  const t = Date.parse(d.lc_made || "");
  return Number.isNaN(t) ? "" : `about ${new Date(t).toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" })}`;
}
const lcSuggest = (d) => d.lc_suggest ? `<a href="https://mikrotik.com/product/${encodeURIComponent(d.lc_suggest)}" target="_blank" rel="noopener noreferrer">${esc(d.lc_suggest_name || d.lc_suggest)}</a>` : "";
const lcFlag = (d) => d.lc_status === "discontinued" ? `<span class="pill lc-disc">Discontinued</span>`
  : (lcYears(d) ?? 0) >= LC_OLD ? `<span class="pill lc-old">${LC_OLD}+ years</span>` : "";

// RouterOS security (rossec.py): missed MikroTik security releases and known CVEs
function secState(d) {
  if (d.sec_target) return ["warn", `Security update ${d.sec_target}`];
  if (d.cve_n) return [d.cve_max >= 7 ? "err" : "warn", `${d.cve_n} known CVE${d.cve_n === 1 ? "" : "s"}`];
  return d.sec_checked ? ["ok", "No known issues"] : null;
}
const cveText = (c) => `<span title="${esc(c.summary)}">${esc(c.summary.length > 220 ? `${c.summary.slice(0, 220).replace(/\s+\S*$/, "")}…` : c.summary)}</span>`;
const cvePill = (c) => `<span class="pill ${c.score >= 9 ? "cve-crit" : c.score >= 7 ? "cve-high" : "cve-med"}">${c.score ?? "?"}</span>`;
async function notesDialog(v) {
  dialog(`<h2>What's new in RouterOS ${esc(v)}</h2><p class="muted">Reading MikroTik's release notes…</p>`);
  try {
    const n = await api(`/api/routeros/notes?v=${encodeURIComponent(v)}`);
    dialog(`<h2>What's new in RouterOS ${esc(v)}</h2>${n.date ? `<p class="small muted">Released ${esc(n.date)}</p>` : ""}
      ${n.security.length ? `<div class="sec-notes"><b>Security</b><ul>${n.security.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></div>` : ""}
      <pre class="ros-notes">${esc(n.text.split("\n").slice(1).join("\n").trim())}</pre>
      <div class="actions"><a href="https://mikrotik.com/download/changelogs" target="_blank" rel="noopener noreferrer">All MikroTik changelogs</a><span class="spacer"></span>
        <button class="btn" type="button" data-close>Close</button></div>`);
    $("dlg").classList.add("wide");
  } catch (e) { dialog(`<h2>What's new in RouterOS ${esc(v)}</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`); }
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-notes]");
  if (b) { e.preventDefault(); e.stopPropagation(); notesDialog(b.dataset.notes); }
});
function secCard(d) {   // router page, Overview tab
  const s = d.sec_info;
  if (!s || (!s.fixes.length && !s.cves.length)) return "";
  return `<div class="card sec-card"><h2>RouterOS security</h2>
    ${s.fixes.length ? `<p>MikroTik has released <b>security fixes</b> newer than ${esc(shortVer(d.version))} on this router's channel - upgrade to at least
      <b>${esc(s.fixes[s.fixes.length - 1].version)}</b>${d.ros_latest ? ` (newest: ${esc(d.ros_latest)})` : ""}.</p>
      <ul class="sec-fixes">${s.fixes.map((f) => `<li><b>${esc(f.version)}</b>${f.date ? ` <span class="small muted">${esc(f.date)}</span>` : ""}
        ${isTech() ? `<button class="linkish" type="button" data-notes="${esc(f.version)}">what's new</button>` : ""}<div class="small">${f.items.map(esc).join("<br>")}</div></li>`).join("")}</ul>` : ""}
    ${s.cves.length ? `<h3>Known vulnerabilities (CVEs) for RouterOS ${esc(shortVer(d.version))}</h3>
      <div class="table-wrap"><table><thead><tr><th>CVE</th><th>Score</th><th>What</th><th>Fixed in</th></tr></thead><tbody>
      ${s.cves.map((c) => `<tr><td class="nowrap"><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a></td>
        <td>${cvePill(c)}</td><td class="small">${cveText(c)}</td><td class="nowrap">${c.fixed ? esc(c.fixed) : `<span class="muted">—</span>`}</td></tr>`).join("")}</tbody></table></div>
      ${d.ros_latest && s.cves.some((c) => c.fixed && newer(c.fixed, d.ros_latest)) ? `<p class="small status warn">Some fixes are newer than anything on this router's
        ${esc(d.ros_channel || "")} channel (newest ${esc(d.ros_latest)}) - a different channel may have them.</p>` : ""}
      <p class="small muted">From NIST's National Vulnerability Database, matched on the RouterOS version. Informational - NVD ranges are sometimes imprecise.</p>` : ""}</div>`;
}

const tagPills = (tags) => (tags || []).map((t) => `<span class="pill tag">${esc(t)}</span>`).join(" ");

function stateDot(d) {
  if (d.state !== "adopted") return `<span class="dot pending"></span>Waiting for approval`;
  return d.online ? `<span class="dot on"></span>Online` : `<span class="dot off"></span>Offline`;
}

function setBars(root) {   // widths are set from JS: the security policy doesn't allow inline style attributes
  root.querySelectorAll(".bar > i[data-pct]").forEach((i) => { i.style.width = `${Math.min(100, Number(i.dataset.pct) || 0)}%`; });
  root.querySelectorAll(".fh-seg[data-fhw]").forEach((s) => { s.style.width = `${Math.min(100, Number(s.dataset.fhw) || 0)}%`; });
}

// --- views ------------------------------------------------------------------------------------------------
// Dashboard: boards like Report Center's - Overview, plus Network for everyone and Security / Maintenance for technicians
// (dashboards.py). The board picked last is remembered per browser; #dashboard/<board> links straight to one.
const DASH_BOARDS = [["mine", "My dashboard"], ["overview", "Overview"], ["network", "Network"], ["security", "Security", "tech"], ["maintenance", "Maintenance", "tech"]];
// Phones get their own dashboard (dashMobile): a narrow screen, unless the person picked the full dashboards there.
// tmMobile: "off" = full dashboards on this phone; anything else = automatic.
const phoneScreen = () => matchMedia("(max-width: 700px)").matches;
const mobilePref = () => { try { return localStorage.getItem("tmMobile") || "auto"; } catch (e) { return "auto"; } };
const setMobilePref = (v) => { try { localStorage.setItem("tmMobile", v); } catch (e) { /* private window */ } };
const mobileView = () => phoneScreen() && mobilePref() !== "off";
let boardCfg = null;   // admin board configuration (on/off, custom label, default template), fetched once
async function dashboard(board) {
  if (board === "mobile" || (mobileView() && !board)) return dashMobile();
  if (!boardCfg) { try { boardCfg = (await api("/api/dashboard/config")).boards || {}; } catch { boardCfg = {}; } }
  const lab = (b, l) => (boardCfg[b] && boardCfg[b].label) || l;   // admin's custom tab name, else the built-in
  const boards = DASH_BOARDS.filter(([b, , who]) => (!who || isTech()) && !(boardCfg[b] && boardCfg[b].enabled === false));
  if (!boards.length) { $("main").innerHTML = `<div class="card"><p class="muted">No dashboards are enabled.</p></div>`; return; }
  let saved = null;
  try { saved = localStorage.getItem("tmBoard"); } catch (e) { /* private window */ }
  board = boards.some(([b]) => b === board) ? board : boards.some(([b]) => b === saved) ? saved : boards[0][0];
  try { localStorage.setItem("tmBoard", board); } catch (e) { /* private window */ }
  const name = lab(board, boards.find(([b]) => b === board)[1]);
  if (!$("dashBody") || $("main").dataset.board !== board) {
    $("main").dataset.board = board;
    $("main").innerHTML = `<div class="dash-head"><div><h1 id="dashScope"></h1></div>
      <div class="dash-tabs" role="tablist" aria-label="Dashboards">${boards.map(([b, l]) => `<a role="tab" href="#dashboard/${b}" class="${b === board ? "on" : ""}" aria-selected="${b === board}">${esc(lab(b, l))}</a>`).join("")}
        ${phoneScreen() ? `<a href="#dashboard/mobile" id="toMobile">Phone view</a>` : ""}</div></div>
      <div id="dashBody"><p class="muted">Loading…</p></div>`;
  }
  history.replaceState(null, "", `#dashboard/${board}`);
  // the heading shows the customer scope (updates when you change the Customer picker), not today's date
  const scope = ($("custSel") && $("custSel").selectedOptions[0] && $("custSel").selectedOptions[0].textContent) || me.org || "All customers";
  if ($("dashScope")) $("dashScope").textContent = scope;
  $("toMobile")?.addEventListener("click", () => setMobilePref("auto"));
  if (board === "mine") return dashMine();
  const tplId = boardCfg[board] && boardCfg[board].template_id;   // an admin template overriding this standard board
  if (tplId) return dashBoardTemplate(tplId);
  if (board === "overview") return dashOverview();
  const x = await api(`/api/dashboard/${board}`);
  if (!$("dashBody")) return;
  ({ network: dashNetwork, security: dashSecurity, maintenance: dashMaintenance })[board](x);
  bindRows();
  bindTiles();
}

// The phone dashboard: is everything OK, find a router, what needs attention (worst first, one tap to the router),
// open alerts and recent events. Refreshed every 30 seconds like the others (not while typing in the search box).
const mView = { q: "" };
async function dashMobile() {
  const x = await api("/api/dashboard/mobile");
  const fresh = !$("mDash");
  if (fresh) {
    $("main").dataset.board = "mobile";
    $("main").innerHTML = `<div class="m-dash" id="mDash"><div id="mStatus"></div>
      <input id="mQ" type="search" placeholder="Find a router, client or address" aria-label="Find a router" value="${esc(mView.q)}" autocomplete="off">
      <div id="mFound"></div><div id="mBody"></div>
      <p class="m-foot"><button class="linkish small" type="button" id="mFull">Full dashboards</button></p></div>`;
    $("mQ").addEventListener("input", (e) => { mView.q = e.target.value; found(); });
    $("mFull").addEventListener("click", () => { setMobilePref("off"); go("dashboard", "overview"); });
  }
  history.replaceState(null, "", "#dashboard/mobile");
  const bad = x.attention.filter((i) => i.level <= 1).length;
  const since = (t) => t ? ago(t) : "";
  const level = ["bad", "bad", "warn", "warn"];
  $("mStatus").innerHTML = `<div class="m-status ${x.attention_count ? (bad ? "bad" : "warn") : "good"}">
      <div class="m-big">${x.attention_count ? `${x.attention_count} need${x.attention_count === 1 ? "s" : ""} attention` : "All good"}</div>
      <div class="small">${x.online} of ${x.total} online${me.org ? ` · ${esc(me.org)}` : ""}</div></div>
    <div class="m-kpis">
      <button type="button" class="m-kpi" data-mgo="routers"><b>${x.online}/${x.total}</b><span>Online</span></button>
      <button type="button" class="m-kpi ${x.total - x.online ? "bad" : ""}" data-mjump="mAttn"><b>${x.total - x.online}</b><span>Offline</span></button>
      ${isTech() ? `<button type="button" class="m-kpi ${x.alerts.length ? "bad" : ""}" data-mjump="mAlerts"><b>${x.alerts.length}</b><span>Alerts</span></button>` : ""}
      <button type="button" class="m-kpi ${x.attention_count ? "warn" : ""}" data-mjump="mAttn"><b>${x.attention_count}</b><span>Issues</span></button></div>`;
  const row = (r, main, sub, right, cls = "") => `<button type="button" class="m-row ${cls}" ${r.id ? `data-mdev="${r.id}"` : ""}>
      <span class="m-main">${main}</span><span class="m-sub">${sub}</span><span class="m-right">${right}</span></button>`;
  $("mBody").innerHTML = `
    <h2 id="mAttn">Needs attention</h2>
    ${x.attention.length ? `<div class="m-list">${x.attention.map((i) => row(i, `<span class="dot ${i.level <= 1 ? "off" : "pending"}"></span>${esc(i.name)}`,
        `<b class="${level[i.level]}-t">${esc(i.what)}</b>${i.detail ? ` · ${esc(i.detail)}` : ""}${!me.org && i.org ? ` · ${esc(i.org)}` : ""}`, since(i.since))).join("")}</div>`
      : `<p class="small muted">Nothing needs attention.</p>`}
    ${isTech() ? `<h2 id="mAlerts">Open alerts</h2>${x.alerts.length ? `<div class="m-list">${x.alerts.map((a) => row(a, esc(a.title), `${esc(a.name || a.org || "")}${a.detail ? ` · ${esc(a.detail)}` : ""}`, since(a.opened_at))).join("")}</div>`
      : `<p class="small muted">No open alerts.</p>`}` : ""}
    <h2>Recent events</h2>
    ${x.events.length ? `<div class="m-list">${x.events.map((e) => row(e, esc(e.name), `<span class="pill">${esc(e.kind)}</span> ${esc(e.detail || "")}`, since(e.ts))).join("")}</div>`
      : `<p class="small muted">No events yet.</p>`}`;
  const found = () => {
    const q = mView.q.trim().toLowerCase();
    $("mFound").innerHTML = q ? `<div class="m-list m-found">${x.routers.filter((r) => `${r.name} ${r.org} ${r.site} ${r.ip} ${r.model}`.toLowerCase().includes(q)).slice(0, 12)
      .map((r) => row(r, `<span class="dot ${r.online ? "on" : "off"}"></span>${esc(r.name)}`, esc([r.org, r.site, r.ip].filter(Boolean).join(" · ")), "›")).join("")
      || `<p class="small muted">No router matches.</p>`}</div>` : "";
    bind($("mFound"));
  };
  const bind = (root) => root.querySelectorAll("[data-mdev]").forEach((b) => b.addEventListener("click", () => go("router", b.dataset.mdev)));
  found();
  bind($("mBody"));
  $("mStatus").querySelectorAll("[data-mgo]").forEach((b) => b.addEventListener("click", () => go(b.dataset.mgo)));
  $("mStatus").querySelectorAll("[data-mjump]").forEach((b) => b.addEventListener("click", () => $(b.dataset.mjump)?.scrollIntoView({ behavior: "smooth", block: "start" })));
}

// small helpers for the boards. A tile always does something: "@card" scrolls to that card on the board (and flashes it),
// "view" or "view/arg" opens that page.
// Icon chip for a metric tile, keyed off its status class (good / warn / bad / neutral), coloured by the tile accent.
const TILE_ICONS = {
  good: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m8.4 12 2.4 2.4 4.8-5.2"/></svg>',
  warn: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 2.5 20h19L12 3.5z"/><path d="M12 10v4.2M12 17.2h.01"/></svg>',
  bad: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.3v6M12 16.4h.01"/></svg>',
  neutral: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h3.5l2.4 7 4-14 2.4 7H21"/></svg>',
};
const tileIconKey = (cls) => /\bgood\b/.test(cls) ? "good" : /\bwarn\b/.test(cls) ? "warn" : /\bbad\b/.test(cls) ? "bad" : "neutral";
const tIcon = (cls) => `<span class="tic">${TILE_ICONS[tileIconKey(cls)]}</span>`;
const dTile = (v, l, cls = "", sub = "", act = "") => `<button type="button" class="tile tile-btn ${cls}" data-tact="${esc(act)}" title="${act.startsWith("@") ? "Show the list" : "Open"}">
  ${tIcon(cls)}<span class="tcol"><div class="v">${v}</div><div class="l">${l}</div>${sub ? `<div class="small muted">${sub}</div>` : ""}</span></button>`;
// A small icon chip for a card header, chosen from the title (dashboard cards). Pass icon=false to a dCard to omit it.
const CARD_ICONS = {
  alert: TILE_ICONS.warn, activity: TILE_ICONS.neutral,
  save: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h11l3 3v15H5z"/><path d="M8 3v6h7V3M8 14h8"/></svg>',
  shield: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 5 6v5c0 4 3 7 7 9 4-2 7-5 7-9V6l-7-3z"/></svg>',
  download: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v11M7.5 10 12 14.5 16.5 10M5 20h14"/></svg>',
  layers: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 3 9 5-9 5-9-5 9-5zM3 13l9 5 9-5M3 17l9 5 9-5"/></svg>',
  globe: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>',
  list: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></svg>',
};
const cardIconKey = (title) => { const t = String(title).toLowerCase();
  return /down|fail|problem|drop|flap|loss|stuck|offline|compromis|missed/.test(t) ? "alert"
    : /latenc|cpu|memor|busiest|health|quality|traffic|signal|speed|bandwidth|throughput|uptime/.test(t) ? "activity"
    : /backup/.test(t) ? "save"
    : /cve|secur|block|threat|attack|getting in|unauthor|firewall|vuln|login/.test(t) ? "shield"
    : /upgrade|firmware|routeros|behind|schedul|apply|version/.test(t) ? "download"
    : /discontinued|model|hardware|lifecycle|device|port|interface/.test(t) ? "layers"
    : /countr|region|geo|site|map|location/.test(t) ? "globe"
    : "list"; };
const cardIcon = (title) => { const k = cardIconKey(title);
  return `<span class="card-ic">${CARD_ICONS[k]}</span>`;
};
const dCard = (title, body, more = "", id = "", icon) => `<div class="card"${id ? ` id="${id}"` : ""}><div class="row card-head">${icon === false ? "" : (icon && CARD_ICONS[icon] ? `<span class="card-ic">${CARD_ICONS[icon]}</span>` : cardIcon(title))}<h2>${title}</h2><span class="spacer"></span>${more}</div>${body}</div>`;

// Consistency sweep: after any render, give metric tiles an icon chip and card headers a title icon, so the whole app
// matches the dashboard without editing every render site. Idempotent (marks what it touches); skips opted-out nodes.
function decorateTiles(root) {
  (root || document).querySelectorAll(".tiles > .tile:not([data-ticed]):not(.h-tile):not(.no-ic)").forEach((t) => {
    t.setAttribute("data-ticed", "1");
    if (t.querySelector(":scope > .tic") || t.querySelector(":scope > .tcol")) return;   // already in icon-chip form (dTile/backups)
    const chip = document.createElement("span"); chip.className = "tic"; chip.innerHTML = TILE_ICONS[tileIconKey(t.className)];
    const col = document.createElement("span"); col.className = "tcol";
    while (t.firstChild) col.appendChild(t.firstChild);
    t.append(chip, col);
  });
}
function decorateCards(root) {
  (root || document).querySelectorAll(".card:not([data-cardic]):not(.no-ic)").forEach((c) => {
    c.setAttribute("data-cardic", "1");
    if (c.querySelector(":scope > .card-head")) return;   // dCard already added the icon
    const first = c.firstElementChild;
    let head = null, h2 = null;
    if (first && first.tagName === "H2") { h2 = first; }
    else if (first && first.classList.contains("row")) { h2 = first.querySelector(":scope > h2"); if (h2) head = first; }
    if (!h2 || !h2.textContent.trim()) return;
    const chip = document.createElement("span"); chip.className = "card-ic"; chip.innerHTML = CARD_ICONS[cardIconKey(h2.textContent)];
    if (head) { head.classList.add("card-head"); head.insertBefore(chip, h2); }
    else { const row = document.createElement("div"); row.className = "row card-head"; c.insertBefore(row, h2); row.append(chip, h2); }
  });
}
let _decT;
function decorateSweep() { const m = $("main"); if (!m) return; decorateTiles(m); decorateCards(m); }
function startDecorateObserver() {
  const m = $("main"); if (!m || startDecorateObserver.on) return; startDecorateObserver.on = true;
  new MutationObserver(() => { clearTimeout(_decT); _decT = setTimeout(decorateSweep, 30); }).observe(m, { childList: true, subtree: true });
  decorateSweep();
}
const dTable = (rows, cols, empty) => rows.length ? `<div class="table-wrap"><table><thead><tr>${cols.map(([, h]) => `<th>${h}</th>`).join("")}</tr></thead><tbody>
  ${rows.map((r) => `<tr${r.id ? ` class="click" data-dev="${r.id}"` : ""}>${cols.map(([k, , f]) => `<td class="small">${f ? f(r[k], r) : esc(String(r[k] ?? ""))}</td>`).join("")}</tr>`).join("")}
  </tbody></table></div>` : `<p class="small muted">${empty}</p>`;
const dRouter = (v, r) => `${r.online === false ? `<span class="dot off"></span>` : ""}${esc(v)}${!me.org && r.org ? ` <span class="muted">${esc(r.org)}</span>` : ""}`;
const dBars = (items, label, val) => items.length ? `<div class="dash-bars">${items.map((i) => { const max = Math.max(...items.map(val)) || 1;
  return `<div class="dash-bar"><span>${label(i)}</span><div class="bar"><i data-pct="${Math.round(100 * val(i) / max)}"></i></div><b>${val(i).toLocaleString()}</b></div>`; }).join("")}</div>` : "";
function bindTiles() {
  document.querySelectorAll("#main [data-tact]").forEach((b) => b.addEventListener("click", () => {
    const act = b.dataset.tact;
    if (act.startsWith("@")) {
      const c = $(act.slice(1));
      if (!c) return;
      c.scrollIntoView({ behavior: "smooth", block: "start" });
      c.classList.remove("sec-flash"); void c.offsetWidth; c.classList.add("sec-flash");
    } else if (act) {
      const [v, ...rest] = act.split("/");
      go(v, rest.join("/") || undefined);
    }
  }));
}

function dashNetwork(x) {
  const down = (s) => s ? durShort(Date.now() / 1000 - s) : "";
  $("dashBody").innerHTML = `<div class="tiles">
      ${dTile(`${x.online}/${x.total}`, "Routers online", x.online < x.total ? "warn" : "good", "", "routers/router")}
      ${dTile(x.links_down.length, "Internet links down", x.links_down.length ? "bad" : "good", `of ${x.links_total}`, "@dnLinks")}
      ${x.bgp_total ? dTile(x.bgp_down.length, "BGP peers down", x.bgp_down.length ? "bad" : "good", `of ${x.bgp_total}`, "@dnBgp") : ""}
    ${x.ospf_total ? dTile(x.ospf_down.length, "OSPF neighbors down", x.ospf_down.length ? "bad" : "good", `of ${x.ospf_total}`, "@dnOspf") : ""}
      ${x.isps_total ? dTile(x.isp_problems.filter((g) => g.outage || g.radar).length, "ISP outages", x.isp_problems.some((g) => g.outage || g.radar) ? "bad" : "good", `of ${x.isps_total} ISPs`, "isps") : ""}
      ${x.checks_total ? dTile(x.checks_down.length, "Critical checks down", x.checks_down.length ? "bad" : "good", `of ${x.checks_total}`, "@dnChecks") : ""}
      ${dTile(x.avg_latency != null ? `${x.avg_latency} ms` : "—", "Average latency", "", "last hour", "@dnLat")}
      ${dTile(x.lossy.length, "Routers with packet loss", x.lossy.length ? "warn" : "good", "last hour", "@dnLoss")}</div>
    <div class="dash-grid">
      ${dCard("Internet links down", dTable(x.links_down, [["name", "Router", dRouter], ["link", "Link", (v, r) => `<span class="mono">${esc(v)}</span> <span class="muted">${esc(r.comment)}</span>`], ["since", "Down for", down]], "Every internet link is up."), "", "dnLinks")}
      ${x.bgp_total ? dCard("BGP peers down", dTable(x.bgp_down, [["name", "Router", dRouter], ["peer", "Peer"], ["remote", "Address", (v) => `<span class="mono">${esc(v)}</span>`], ["since", "Down for", down]], "Every BGP peer is established."), "", "dnBgp") : ""}
      ${x.ospf_total ? dCard("OSPF neighbors down", dTable(x.ospf_down, [["name", "Router", dRouter], ["peer", "Neighbor"], ["iface", "Interface", (v) => `<span class="mono">${esc(v)}</span>`], ["since", "Down for", down]], "Every OSPF neighbor is connected."), "", "dnOspf") : ""}
      ${x.checks_total ? dCard("Critical checks down", dTable(x.checks_down, [["name", "Router", dRouter], ["check_name", "Can't reach", (v, r) => `${esc(v)} <span class="mono muted">${esc(r.target)}</span>`],
        ["since", "Since", (v) => v ? durShort(Date.now() / 1000 - v) : ""]], "Every router reaches its critical addresses."), `<a class="small" href="#checks">Critical checks</a>`, "dnChecks") : ""}
      ${dCard("Highest latency (last hour)", dTable(x.latency, [["name", "Router", dRouter], ["value", "Average", (v) => `${v} ms`]], "No latency readings yet."), "", "dnLat")}
      ${dCard("Packet loss (last hour)", dTable(x.lossy, [["name", "Router", dRouter], ["value", "Worst", (v) => `${v}%`]], "No packet loss."), "", "dnLoss")}
      ${dCard("Busiest CPUs (last hour)", dTable(x.cpu, [["name", "Router", dRouter], ["value", "Average", (v) => `<div class="row"><div class="bar"><i data-pct="${v}"></i></div>${v}%</div>`]], "No readings yet."))}
      ${dCard("Most memory used (last hour)", dTable(x.mem, [["name", "Router", dRouter], ["value", "Average", (v) => `<div class="row"><div class="bar"><i data-pct="${v}"></i></div>${v}%</div>`]], "No readings yet."))}
      ${dCard("Links dropping most (24 hours)", dTable(x.flaps, [["name", "Router"], ["n", "Times down"]], "No link went down in the last 24 hours."))}
    </div>`;
}

function dashSecurity(x) {
  const cc = (c, n) => c ? `<span class="pill fl-cc" title="${esc(n || c)}">${esc(c)}</span>` : "";
  const reg = x.region || {};
  $("dashBody").innerHTML = `<div class="tiles">
      ${dTile(x.failed_24h.toLocaleString(), "Failed router sign-ins", x.failed_24h ? "warn" : "good", "last 24 hours", "@dsTop")}
      ${dTile(x.blocked_now, "Addresses auto-blocked", "", "now", "blocking")}
      ${dTile(x.drops_24h.toLocaleString(), "Drops logged", "", `region ${x.drops_by_kind.geo.toLocaleString()} · known bad ${x.drops_by_kind.threat.toLocaleString()} (sample, 24 h)`, "@dsDrops")}
      ${dTile(x.cve_routers, "Routers with known CVEs", x.cve_routers ? "bad" : "good", "", "@dsCves")}
      ${x.flagged.length ? dTile(x.flagged.length, "Flagged as compromised", "bad", "", "@dsCover") : ""}</div>
    <div class="dash-grid">
      ${dCard("Top addresses trying to get in (24 hours)", dTable(x.top_ips, [["ip", "Address", (v, r) => `<span class="mono">${esc(v)}</span> ${cc(r.country)}${r.org ? `<div class="muted">${esc(r.org)}</div>` : ""}`],
        ["n", "Failed"], ["routers", "Routers"], ["last", "Last", (v) => ago(v)]], "No failed sign-ins in the last 24 hours."), `<a class="small" href="#security">Sign-ins &amp; events</a>`, "dsTop")}
      ${dCard("Dropped by country (24 hours)", dBars(x.drops_by_country, (i) => `${cc(i.code === "??" ? "" : i.code, i.name)} ${esc(i.name)}`, (i) => i.n)
        || `<p class="small muted">Nothing logged - region blocking and known bad networks log a sample of what they drop (a few a minute per router).</p>`, `<a class="small" href="#blocking">Blocking</a>`, "dsDrops")}
      ${dCard("Routers with known CVEs", dTable(x.cves, [["name", "Router", dRouter], ["version", "RouterOS"], ["cves", "CVEs"], ["max", "Worst score", (v) => v != null ? `<span class="pill ${v >= 7 ? "up-failed" : "up-sched"}">${v}</span>` : ""]],
        "No known CVEs for the RouterOS versions in use."), `<a class="small" href="#vulns">Vulnerabilities</a>`, "dsCves")}
      ${dCard("Blocking coverage", `<p class="small"><b>${reg.region ?? 0}</b> of ${x.clients_total} client${x.clients_total === 1 ? "" : "s"} with region blocking ·
          <b>${reg.threats ?? 0}</b> blocking known bad networks</p>
        ${Object.keys(x.region_states).length ? `<p class="small">${Object.entries(x.region_states).map(([k, n]) => `${n} ${esc((RG_STATE[k] || [0, k])[1])}`).join(" · ")}</p>` : ""}
        ${x.flagged.length ? `<h3>Flagged as possibly compromised</h3>${dTable(x.flagged, [["name", "Router", dRouter]], "")}` : ""}`, `<a class="small" href="#blocking">Set up</a>`, "dsCover")}
    </div>`;
}

function dashMaintenance(x) {
  const t = (v) => v ? new Date(v * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "";
  $("dashBody").innerHTML = `<div class="tiles">
      ${dTile(x.backup_bad.length, "Backup problems", x.backup_bad.length ? "bad" : "good", "failed or over 2 days old", "@dmBackup")}
      ${dTile(x.behind.length, "Behind on RouterOS", x.behind.length ? "warn" : "good", `of ${x.total}`, "@dmBehind")}
      ${dTile(x.firmware.length, "Firmware to apply", x.firmware.length ? "warn" : "good", "after the next restart", "@dmFw")}
      ${dTile(x.scheduled.length + x.tasks.length, "Scheduled", "", "next 7 days", "@dmSched")}
      ${dTile(x.failed_upgrades.length, "Failed upgrades", x.failed_upgrades.length ? "bad" : "good", "last 7 days", "@dmFailed")}</div>
    <div class="dash-grid">
      ${dCard("Backup problems", dTable(x.backup_bad, [["name", "Router", dRouter], ["last", "Last backup", (v) => v ? ago(v) : "never"], ["error", "Problem", (v) => `<span class="muted">${esc(v)}</span>`]],
        "Every router has a backup from the last 2 days."), `<a class="small" href="#backups">Backups</a>`, "dmBackup")}
      ${dCard("Behind on RouterOS", dTable(x.behind.slice(0, 15), [["name", "Router", dRouter], ["version", "Running"], ["latest", "Newest on its channel"]], "Every router runs the newest RouterOS on its channel.")
        + (x.behind.length > 15 ? `<p class="small muted">${x.behind.length - 15} more on Upgrades.</p>` : ""), `<a class="small" href="#upgrades">Upgrades</a>`, "dmBehind")}
      ${dCard("Scheduled in the next 7 days", dTable([...x.scheduled.map((u) => ({ ...u, what: `RouterOS ${u.to_version || "upgrade"}${u.status === "held" ? " (held)" : ""}`, when: u.scheduled_at })),
        ...x.tasks.map((k) => ({ name: k.name, what: `Task (${k.kind})`, when: k.next_run }))].sort((a, b) => a.when - b.when),
        [["when", "When", t], ["name", "Router / task"], ["what", "What"]], "Nothing scheduled."), `<a class="small" href="#tasks">Tasks</a>`, "dmSched")}
      ${dCard("Failed upgrades (7 days)", dTable(x.failed_upgrades, [["name", "Router"], ["to_version", "To"], ["finished_at", "When", (v) => ago(v)], ["detail", "Why", (v) => `<span class="muted">${esc(v || "")}</span>`]], "No failed upgrades."), `<a class="small" href="#upgrades">Upgrades</a>`, "dmFailed")}
      ${dCard("Firmware to apply", dTable(x.firmware, [["name", "Router", dRouter], ["current", "Current"], ["upgrade", "Installed, applies on restart"]], "Firmware matches RouterOS everywhere."), "", "dmFw")}
      ${dCard("Discontinued models", dTable(x.discontinued, [["name", "Router", dRouter], ["model", "Model"], ["made", "Made"]], "No discontinued models."))}
    </div>`;
}

// --- Reusable dashboard pieces (shared by the preset boards and the "My dashboard" widget catalog) -----------------
function ovKpis(devices, adopted, offline) {
  return `<div class="tiles">
      ${dTile(adopted.length, "Devices", "", "", "routers")}
      ${dTile(adopted.length - offline.length, "Online", "good", "", "routers")}
      ${dTile(offline.length, "Offline", offline.length ? "bad" : "", "", "@doOffline")}
      ${dTile(devices.length - adopted.length, "Waiting for approval", "warn", "", devices.length > adopted.length && isTech() ? "@doPending" : "routers")}
      ${adopted.some((d) => d.dm_flagged) ? dTile(adopted.filter((d) => d.dm_flagged).length, "Flagged as compromised", "bad", "", "@doFlag") : ""}
    </div>`;
}
// The alert-styled "Internet links down" card; "" when every link is up (so the Overview can pair it with Fleet health only then).
function linksDownCard(adopted) {
  const down = adopted.filter((d) => d.online).flatMap((d) => Object.entries(d.isp_state || {}).filter(([, l]) => !l.up).map(([n, l]) => ({ d, n, l })));
  if (!down.length) return "";
  return `<div class="card alert-card no-ic"><div class="row card-head">
      <span class="card-ic alert">${CARD_ICONS.alert}</span><h2>Internet links down</h2>
      <span class="count-pill">${down.length} link${down.length === 1 ? "" : "s"}</span></div>
    <p class="small muted">Routers remain reachable through another link or tunnel.</p>
    <div class="table-wrap"><table><thead><tr><th>Router</th>${me.org ? "" : "<th>Client</th>"}<th>Link</th><th>Down for</th></tr></thead><tbody>
    ${down.map(({ d, n, l }) => `<tr class="click" data-dev="${d.id}"><td><span class="dot off"></span>${esc(d.name)}</td>${me.org ? "" : `<td>${esc(d.org || "")}</td>`}
      <td><span class="mono">${esc(n)}</span> <span class="muted small">${esc(l.comment || "")}</span></td><td class="small"><span class="pill lc-disc">${l.since ? durShort(Date.now() / 1000 - l.since) : ""}</span></td></tr>`).join("")}
    </tbody></table></div></div>`;
}
function offlineCard(offline) {
  return `<div class="card" id="doOffline"><h2>Offline routers</h2>${offline.length ? table(offline, ["state", "org", "name", "last_seen", "last_error"]) : `<p class="muted">Everything is online.</p>`}</div>`;
}
function eventsCard(events) {
  return `<div class="card"><h2>Recent events</h2>${events.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Router</th><th>Client</th><th>Event</th><th>Detail</th></tr></thead><tbody>
    ${events.slice(0, 25).map((e) => `<tr class="click" data-dev="${e.device_id}"><td>${when(e.ts)}</td><td>${esc(e.device)}</td><td>${esc(e.org)}</td>
      <td><span class="pill">${esc(e.kind)}</span></td><td class="muted">${esc(e.detail)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">No events yet.</p>`}</div>`;
}
const netKpis = (x) => `<div class="tiles">
    ${dTile(`${x.online}/${x.total}`, "Routers online", x.online < x.total ? "warn" : "good", "", "routers/router")}
    ${dTile(x.links_down.length, "Internet links down", x.links_down.length ? "bad" : "good", `of ${x.links_total}`, "@dnLinks")}
    ${x.bgp_total ? dTile(x.bgp_down.length, "BGP peers down", x.bgp_down.length ? "bad" : "good", `of ${x.bgp_total}`, "@dnBgp") : ""}
    ${x.ospf_total ? dTile(x.ospf_down.length, "OSPF neighbors down", x.ospf_down.length ? "bad" : "good", `of ${x.ospf_total}`, "@dnOspf") : ""}
    ${dTile(x.avg_latency != null ? `${x.avg_latency} ms` : "—", "Average latency", "", "last hour", "@dnLat")}
    ${dTile(x.lossy.length, "Routers with packet loss", x.lossy.length ? "warn" : "good", "last hour", "@dnLoss")}
    ${x.lte_total ? dTile(x.lte_weak.length, "Weak cellular", x.lte_weak.length ? "bad" : "good", `of ${x.lte_total} LTE`, "cellular") : ""}</div>`;
const secKpis = (x) => `<div class="tiles">
    ${dTile(x.failed_24h.toLocaleString(), "Failed router sign-ins", x.failed_24h ? "warn" : "good", "last 24 hours", "@dsTop")}
    ${dTile(x.blocked_now, "Addresses auto-blocked", "", "now", "blocking")}
    ${dTile(x.cve_routers, "Routers with known CVEs", x.cve_routers ? "bad" : "good", "", "@dsCves")}
    ${x.flagged.length ? dTile(x.flagged.length, "Flagged as compromised", "bad", "", "@dsCover") : ""}</div>`;
const maintKpis = (x) => `<div class="tiles">
    ${dTile(x.backup_bad.length, "Backup problems", x.backup_bad.length ? "bad" : "good", "failed or over 2 days old", "@dmBackup")}
    ${dTile(x.behind.length, "Behind on RouterOS", x.behind.length ? "warn" : "good", `of ${x.total}`, "@dmBehind")}
    ${dTile(x.firmware.length, "Firmware to apply", x.firmware.length ? "warn" : "good", "after the next restart", "@dmFw")}
    ${dTile(x.scheduled.length + x.tasks.length, "Scheduled", "", "next 7 days", "@dmSched")}
    ${dTile(x.failed_upgrades.length, "Failed upgrades", x.failed_upgrades.length ? "bad" : "good", "last 7 days", "@dmFailed")}</div>`;

// --- My dashboard: a per-user, drag-and-drop grid assembled from widgets ------------------------------------------
// Each widget: {id, title, cat, need ('dev'|'net'|'sec'|'maint'), w (default span /12), tech?, render(ctx)}.
// render() reads ctx[need], which dashMine() has loaded. Reuses the shared pieces above so the preset boards stay the source of truth.
const WIDGETS = [
  { id: "fleet-kpis", title: "Fleet counts", cat: "Overview", need: "dev", w: 12, render: (c) => ovKpis(c.dev.devices, c.dev.adopted, c.dev.offline) },
  { id: "fleet-health", title: "Fleet health", cat: "Overview", need: "dev", w: 6, render: (c) => fleetHealthCard(c.dev.adopted) },
  { id: "links-down", title: "Internet links down", cat: "Overview", need: "dev", w: 6, render: (c) => linksDownCard(c.dev.adopted) || dCard("Internet links down", `<p class="muted">Every internet link is up.</p>`, "", "", "alert") },
  { id: "lifecycle", title: "Hardware lifecycle", cat: "Overview", need: "dev", w: 12, render: (c) => lifecycleCard(c.dev.adopted) || dCard("Hardware lifecycle", `<p class="muted">No discontinued or ageing routers.</p>`, "", "", "layers") },
  { id: "offline", title: "Offline routers", cat: "Overview", need: "dev", w: 6, render: (c) => offlineCard(c.dev.offline) },
  { id: "events", title: "Recent events", cat: "Overview", need: "dev", w: 12, render: (c) => eventsCard(c.dev.events) },
  { id: "net-kpis", title: "Network counts", cat: "Network", need: "net", w: 12, tech: true, render: (c) => netKpis(c.net) },
  { id: "net-links", title: "Internet links down (detail)", cat: "Network", need: "net", w: 6, tech: true, render: (c) => { const x = c.net, dn = (s) => s ? durShort(Date.now() / 1000 - s) : ""; return dCard("Internet links down", dTable(x.links_down, [["name", "Router", dRouter], ["link", "Link", (v, r) => `<span class="mono">${esc(v)}</span> <span class="muted">${esc(r.comment)}</span>`], ["since", "Down for", dn]], "Every internet link is up.")); } },
  { id: "net-latency", title: "Highest latency", cat: "Network", need: "net", w: 6, tech: true, render: (c) => dCard("Highest latency (last hour)", dTable(c.net.latency, [["name", "Router", dRouter], ["value", "Average", (v) => `${v} ms`]], "No latency readings yet.")) },
  { id: "net-cpu", title: "Busiest CPUs", cat: "Network", need: "net", w: 6, tech: true, render: (c) => dCard("Busiest CPUs (last hour)", dTable(c.net.cpu, [["name", "Router", dRouter], ["value", "Average", (v) => `<div class="row"><div class="bar"><i data-pct="${v}"></i></div>${v}%</div>`]], "No readings yet.")) },
  { id: "net-mem", title: "Most memory used", cat: "Network", need: "net", w: 6, tech: true, render: (c) => dCard("Most memory used (last hour)", dTable(c.net.mem, [["name", "Router", dRouter], ["value", "Average", (v) => `<div class="row"><div class="bar"><i data-pct="${v}"></i></div>${v}%</div>`]], "No readings yet.")) },
  { id: "sec-kpis", title: "Security counts", cat: "Security", need: "sec", w: 12, tech: true, render: (c) => secKpis(c.sec) },
  { id: "sec-top-ips", title: "Top addresses trying to get in", cat: "Security", need: "sec", w: 6, tech: true, render: (c) => { const x = c.sec, cc = (a, n) => a ? `<span class="pill fl-cc" title="${esc(n || a)}">${esc(a)}</span>` : ""; return dCard("Top addresses trying to get in (24 hours)", dTable(x.top_ips, [["ip", "Address", (v, r) => `<span class="mono">${esc(v)}</span> ${cc(r.country)}${r.org ? `<div class="muted">${esc(r.org)}</div>` : ""}`], ["n", "Failed"], ["routers", "Routers"], ["last", "Last", (v) => ago(v)]], "No failed sign-ins in the last 24 hours.")); } },
  { id: "sec-cves", title: "Routers with known CVEs", cat: "Security", need: "sec", w: 6, tech: true, render: (c) => dCard("Routers with known CVEs", dTable(c.sec.cves, [["name", "Router", dRouter], ["version", "RouterOS"], ["cves", "CVEs"], ["max", "Worst score", (v) => v != null ? `<span class="pill ${v >= 7 ? "up-failed" : "up-sched"}">${v}</span>` : ""]], "No known CVEs for the RouterOS versions in use.")) },
  { id: "loc-globe", title: "Locations globe", cat: "Overview", need: "loc", w: 12, ipam: true, render: (c) => locGlobeCard(c.loc) },
  { id: "maint-kpis", title: "Maintenance counts", cat: "Maintenance", need: "maint", w: 12, tech: true, render: (c) => maintKpis(c.maint) },
  { id: "maint-backups", title: "Backup problems", cat: "Maintenance", need: "maint", w: 6, tech: true, render: (c) => dCard("Backup problems", dTable(c.maint.backup_bad, [["name", "Router", dRouter], ["last", "Last backup", (v) => v ? ago(v) : "never"], ["error", "Problem", (v) => `<span class="muted">${esc(v)}</span>`]], "Every router has a backup from the last 2 days.")) },
  { id: "maint-behind", title: "Behind on RouterOS", cat: "Maintenance", need: "maint", w: 6, tech: true, render: (c) => dCard("Behind on RouterOS", dTable(c.maint.behind.slice(0, 15), [["name", "Router", dRouter], ["version", "Running"], ["latest", "Newest on its channel"]], "Every router runs the newest RouterOS on its channel.")) },
];
const canUseWidget = (w) => (!w.tech || isTech()) && (!w.ipam || navOk("ipam"));

// --- Locations globe: every IPAM location with a position as a pin; pick one to fly down to it, then into its 3D buildings.
// The Locations globe (static/locglobe.js) is a canvas that keeps animating, so one is kept and moved into the widget's
// placeholder after each re-render (the board repaints whenever a widget's data arrives) instead of being rebuilt every time.
let locGlobe = null;
function locGlobeCard(x) {
  const n = x.locations.length;
  const sub = n ? `${n} location${n === 1 ? "" : "s"}${x.missing ? ` · ${x.missing} without a position yet` : ""}` : "";
  return `<div class="card lg-card"><div class="row"><h2>Locations</h2><span class="muted small">${esc(sub)}</span></div>
    ${n ? `<div class="lg-host" data-locglobe></div>`
      : `<p class="muted">No locations on the globe yet. In IPAM > Locations, edit a location and use <b>Find the address on the map</b>${x.missing ? ` (${x.missing} location${x.missing === 1 ? " is" : "s are"} waiting for one)` : ""}.</p>
         <a class="btn" href="/ipam">Open IPAM</a>`}</div>`;
}
function mountLocGlobe() {
  const host = document.querySelector("[data-locglobe]");
  const x = mineCtx && mineCtx.loc;
  if (!host || !x || !window.LocGlobe) return;
  locGlobe ||= new LocGlobe();
  locGlobe.mount(host, x);
}
// My dashboard = a free-placement grid: each widget has a position (x column, y row) and a size (w columns, h rows).
const W_COLS = 12, W_ROWH = 118, W_GAP = 16, W_WSTEPS = [6, 12, 4, 3], W_HSTEPS = [1, 2, 3, 4, 6];
const mineDefaultLayout = () => [{ id: "fleet-kpis", x: 0, y: 0, w: 12, h: 1 }, { id: "links-down", x: 0, y: 1, w: 6, h: 3 },
  { id: "fleet-health", x: 6, y: 1, w: 6, h: 3 }, { id: "offline", x: 0, y: 4, w: 6, h: 3 }, { id: "events", x: 6, y: 4, w: 6, h: 3 },
  { id: "loc-globe", x: 0, y: 7, w: 12, h: 4 }];   // left out by mineLayout() for anyone without IPAM
const wHit = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;   // do two footprints overlap?
function wPack(moved, list) {   // resolve overlaps by pushing the OTHER widget down (the one you moved/resized stays put); gaps elsewhere are kept
  let g = 0, changed = true;
  while (changed && g++ < 800) {
    changed = false;
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) {
      const a = list[i], b = list[j];
      if (!wHit(a, b)) continue;
      const push = (a === moved) ? b : (b === moved) ? a : (a.y >= b.y ? a : b);
      push.y += 1; changed = true;
    }
  }
}
function mineLayout() {
  const saved = me.prefs && me.prefs.dash && Array.isArray(me.prefs.dash.widgets) ? me.prefs.dash.widgets : null;
  const src = saved && saved.length ? saved : mineDefaultLayout();
  let rx = 0, ry = 0, rh = 0, list = [];   // pack old width-only layouts into rows (advance y by the tallest widget in the row), once
  for (const it of src) {
    const wdef = WIDGETS.find((x) => x.id === it.id); if (!wdef || !canUseWidget(wdef)) continue;
    const w = Math.max(1, Math.min(12, it.w || wdef.w || 6)), h = Math.max(1, Math.min(12, it.h || 3));
    let x = it.x, y = it.y;
    if (x == null || y == null) { if (rx + w > 12) { ry += rh; rx = 0; rh = 0; } x = rx; y = ry; rx += w; rh = Math.max(rh, h); }
    list.push({ id: it.id, x: Math.max(0, Math.min(12 - w, x)), y: Math.max(0, y), w, h });
  }
  return list;   // may be empty (all removed) - the board shows an add hint
}
let mineEdit = false, mineWork = null, mineCtx = null;
const DASH_FETCH = {   // the data each widget needs, by widget.need (shared by My dashboard and template-backed boards)
  dev: () => Promise.all([api("/api/devices"), api("/api/events")]).then(([devices, events]) => { const adopted = devices.filter((d) => d.state === "adopted"); return { devices, events, adopted, offline: adopted.filter((d) => !d.online) }; }),
  net: () => api("/api/dashboard/network"), sec: () => api("/api/dashboard/security"), maint: () => api("/api/dashboard/maintenance"),
  loc: () => api("/api/ipam/globe"),
};
async function dashMine() {
  const layout = mineEdit ? mineWork : mineLayout();
  const needs = new Set(layout.map((it) => WIDGETS.find((w) => w.id === it.id)).filter(Boolean).map((w) => w.need));
  if (mineEdit) WIDGETS.filter(canUseWidget).forEach((w) => needs.add(w.need));   // editing: the palette can add any widget
  mineCtx = mineCtx || {};
  mineRender();   // show the layout at once with whatever's already loaded - entering edit mode is instant
  await Promise.all([...needs].filter((k) => mineCtx[k] == null).map((k) =>   // only the boards we don't have yet, in the background
    DASH_FETCH[k]().then((v) => { mineCtx[k] = v; if ($("dashBody")) mineRender(); }).catch(() => {})));
}
// A standard board overridden by an admin-assigned template: render the template's widgets read-only (no edit controls).
async function dashBoardTemplate(tid) {
  mineEdit = false; mineWork = null;
  let t;
  try { t = await api(`/api/dashboard/templates/${tid}`); } catch { $("dashBody").innerHTML = `<div class="card"><p class="muted">This dashboard's template isn't available.</p></div>`; return; }
  const layout = t.widgets || [];
  mineCtx = mineCtx || {};
  const needs = new Set(layout.map((it) => WIDGETS.find((w) => w.id === it.id)).filter(Boolean).map((w) => w.need));
  const paint = () => {
    if (!$("dashBody")) return;
    $("dashBody").innerHTML = layout.length ? `<div class="w-grid">${layout.map((it) => mineCell(it)).join("")}</div>` : `<div class="card"><p class="muted">This dashboard has no widgets.</p></div>`;
    const grid = $("dashBody").querySelector(".w-grid");
    if (grid) layout.forEach((it) => { const el = grid.querySelector(`.w-item[data-id="${it.id}"]`); if (el) { el.style.gridColumn = `${it.x + 1} / span ${it.w}`; el.style.gridRow = `${it.y + 1} / span ${it.h}`; } });
    bindRows(); bindTiles(); setBars($("main"));
    mountLocGlobe();
  };
  paint();
  await Promise.all([...needs].filter((k) => mineCtx[k] == null).map((k) =>
    DASH_FETCH[k]().then((v) => { mineCtx[k] = v; paint(); }).catch(() => {})));
}
function mineRender() {
  if (!$("dashBody")) return;
  const layout = mineEdit ? mineWork : mineLayout();
  $("dashBody").innerHTML = mineToolbar() +
    (layout.length ? `<div class="w-grid${mineEdit ? " editing" : ""}">${layout.map((it) => mineCell(it)).join("")}</div>`
      : `<div class="card w-empty"><p class="muted">No widgets yet.${mineEdit ? ` Use <b>+ Add widget</b> above.` : ` Click <b>Edit layout</b> to add some.`}</p></div>`);
  const grid = $("dashBody").querySelector(".w-grid");   // CSP-safe positioning: set each widget's grid cell via CSSOM, not an inline style attribute
  if (grid) layout.forEach((it) => { const el = grid.querySelector(`.w-item[data-id="${it.id}"]`); if (el) { el.style.gridColumn = `${it.x + 1} / span ${it.w}`; el.style.gridRow = `${it.y + 1} / span ${it.h}`; } });
  if (grid && mineEdit && layout.length) {   // a faint 12-column grid behind the widgets, so the cells and each widget's footprint are visible while editing
    const rows = Math.max(1, ...layout.map((it) => it.y + it.h));
    const bg = document.createElement("div"); bg.className = "w-grid-bg"; bg.setAttribute("aria-hidden", "true");
    bg.innerHTML = '<span class="w-cell"></span>'.repeat(rows * W_COLS);
    grid.prepend(bg);
  }
  mineBind();
  bindRows(); bindTiles(); setBars($("main"));
  mountLocGlobe();
}
function mineCell(it) {
  const wdef = WIDGETS.find((w) => w.id === it.id); if (!wdef) return "";
  let body;
  try { body = mineCtx[wdef.need] != null ? wdef.render(mineCtx) : `<div class="card"><p class="muted small">Loading…</p></div>`; }
  catch (e) { body = `<div class="card"><p class="muted">Couldn't render this widget.</p></div>`; }
  return `<div class="w-item" data-id="${esc(it.id)}" data-w="${it.w}" draggable="${mineEdit ? "true" : "false"}">
    ${mineEdit ? `<div class="w-ctrl"><span class="w-grip">⠿ ${esc(wdef.title)}</span><span class="spacer"></span>
      <button type="button" class="w-size" title="Width">${it.w >= 12 ? "◫ full" : it.w <= 3 ? "▯ quarter" : it.w <= 4 ? "▯ third" : "▭ half"}</button>
      <button type="button" class="w-size-h" title="Height">↕ ${it.h}</button>
      <button type="button" class="w-del" title="Remove">✕</button></div>` : ""}
    <div class="w-body">${body}</div></div>`;
}
function mineToolbar() {
  return `<div class="row mine-bar">${mineEdit
    ? `<button class="btn primary" type="button" id="mineAddBtn">+ Add widget</button>
       <button class="btn" type="button" id="mineDoneBtn">Save</button>
       <button class="btn ghost" type="button" id="mineCancelBtn">Cancel</button>
       <span class="spacer"></span><button class="btn" type="button" id="mineTplBtn">Templates</button>`
    : `<span class="small muted">Your widgets — arrange this dashboard however you like.</span><span class="spacer"></span>
       <button class="btn" type="button" id="mineTplBtn">Templates</button>
       <button class="btn" type="button" id="mineEditBtn">Edit layout</button>`}</div>`;
}
function mineBind() {
  $("mineEditBtn")?.addEventListener("click", () => { mineEdit = true; mineWork = mineLayout().map((x) => ({ ...x })); dashMine(); });
  $("mineDoneBtn")?.addEventListener("click", async () => { await mineSave(mineWork); mineEdit = false; mineWork = null; mineRender(); });
  $("mineCancelBtn")?.addEventListener("click", () => {   // discard the edits (mineWork is a working copy; nothing was saved)
    const changed = JSON.stringify(mineWork) !== JSON.stringify(mineLayout());
    if (changed && !confirm("Discard your layout changes?")) return;
    mineEdit = false; mineWork = null; mineRender();
  });
  $("mineAddBtn")?.addEventListener("click", mineOpenPalette);
  $("mineTplBtn")?.addEventListener("click", mineTemplatesDialog);
  if (!mineEdit) return;
  const grid = $("dashBody").querySelector(".w-grid"); if (!grid) return;
  grid.querySelectorAll(".w-item").forEach((el) => {
    el.addEventListener("dragstart", (e) => { el.classList.add("dragging"); e.dataTransfer.setData("text/plain", el.dataset.id); e.dataTransfer.effectAllowed = "move"; });
    el.addEventListener("dragend", () => el.classList.remove("dragging"));
  });
  grid.addEventListener("dragover", (e) => { e.preventDefault(); e.dataTransfer.dropEffect = "move"; });
  grid.addEventListener("drop", (e) => {   // drop onto any cell: place the widget there (nudged clear if it lands on another)
    e.preventDefault();
    const id = e.dataTransfer.getData("text/plain"); const it = mineWork.find((x) => x.id === id); if (!it) return;
    const r = grid.getBoundingClientRect();
    it.x = Math.max(0, Math.min(W_COLS - it.w, Math.floor((e.clientX - r.left) / ((r.width + W_GAP) / W_COLS))));
    it.y = Math.max(0, Math.floor((e.clientY - r.top) / (W_ROWH + W_GAP)));
    wPack(it, mineWork);
    mineRender();
  });
  grid.querySelectorAll(".w-size").forEach((b) => b.addEventListener("click", () => mineResize(b.closest(".w-item").dataset.id)));
  grid.querySelectorAll(".w-size-h").forEach((b) => b.addEventListener("click", () => mineResizeH(b.closest(".w-item").dataset.id)));
  grid.querySelectorAll(".w-del").forEach((b) => b.addEventListener("click", () => mineRemove(b.closest(".w-item").dataset.id)));
}
function mineResize(id) { const it = mineWork.find((x) => x.id === id); if (!it) return; const i = W_WSTEPS.indexOf(it.w); it.w = W_WSTEPS[(i < 0 ? 0 : i + 1) % W_WSTEPS.length]; it.x = Math.min(it.x, 12 - it.w); wPack(it, mineWork); mineRender(); }
function mineResizeH(id) { const it = mineWork.find((x) => x.id === id); if (!it) return; const i = W_HSTEPS.indexOf(it.h); it.h = W_HSTEPS[(i < 0 ? 0 : i + 1) % W_HSTEPS.length]; wPack(it, mineWork); mineRender(); }
function mineRemove(id) { mineWork = mineWork.filter((x) => x.id !== id); mineRender(); }
async function mineSave(layout) {
  try { const r = await post("/api/me/dashboard", { widgets: (layout || []).map((x) => ({ id: x.id, x: x.x, y: x.y, w: x.w, h: x.h })) });
    if (me.prefs) me.prefs.dash = r.dash; else me.prefs = { dash: r.dash }; }
  catch (e) { alert("Couldn't save your dashboard: " + e.message); }
}
function mineOpenPalette() {
  const have = new Set(mineWork.map((x) => x.id));
  const avail = WIDGETS.filter((w) => canUseWidget(w) && !have.has(w.id));
  const cats = [...new Set(avail.map((w) => w.cat))];
  dialog(`<h2>Add a widget</h2>${avail.length ? cats.map((cat) => `<h3>${esc(cat)}</h3><div class="w-pal">${avail.filter((w) => w.cat === cat).map((w) => `<button type="button" class="w-pal-item" data-add="${esc(w.id)}">${esc(w.title)}</button>`).join("")}</div>`).join("") : `<p class="muted">Every widget is already on your dashboard.</p>`}
    <div class="actions"><button class="btn" type="button" data-close>Close</button></div>`);
  $("dlg").querySelectorAll("[data-add]").forEach((b) => b.addEventListener("click", () => { const w = WIDGETS.find((x) => x.id === b.dataset.add); if (w) { const y = mineWork.reduce((m, it) => Math.max(m, it.y + it.h), 0); mineWork.push({ id: w.id, x: 0, y, w: Math.min(12, w.w || 6), h: 3 }); } $("dlg").close(); mineRender(); }));
}
async function mineTemplatesDialog() {
  let x, cfg;
  try { [x, cfg] = await Promise.all([api("/api/dashboard/templates"), api("/api/dashboard/config")]); } catch (e) { alert(e.message); return; }
  const tpls = x.templates || [], admin = !!cfg.can_admin, pub = tpls.filter((t) => t.published);
  const reload = () => { $("dlg").close(); mineTemplatesDialog(); };
  const err = (e) => { const m = $("tplMsg"); if (m) { m.textContent = e.message; m.className = "status err"; } };
  const BORDER = ["mine", "overview", "network", "security", "maintenance"];
  const boardsHtml = !admin ? "" : `<h3>Standard boards <span class="small muted">(admin)</span></h3>
    <p class="small muted">Turn a board on or off for everyone, rename its tab, or set a <b>published</b> template as a board's default (overrides the built-in board; My dashboard stays per-user).</p>
    <div class="board-cfg">${BORDER.map((k) => { const bc = cfg.boards[k]; return `<div class="board-row" data-board="${k}">
        <label class="chk"><input type="checkbox" data-ben ${bc.enabled ? "checked" : ""}> on</label>
        <input class="board-label" data-blabel maxlength="40" value="${esc(bc.custom_label || "")}" placeholder="${esc(bc.name)}">
        ${k === "mine" ? `<span class="small muted" title="My dashboard is each user's own layout">per-user</span>`
          : `<select data-btpl><option value="">Built-in</option>${pub.map((t) => `<option value="${t.id}"${bc.template_id === t.id ? " selected" : ""}>${esc(t.name)}</option>`).join("")}</select>`}
        <button class="btn small" type="button" data-bsave="${k}">Save</button></div>`; }).join("")}</div>`;
  dialog(`<h2>Dashboard templates</h2>
    <p class="small muted">Save your current layout as a template, or load one into My dashboard (you review it before saving).</p>
    <label class="field">Save current dashboard as a template
      <span class="row"><input id="tplName" maxlength="60" placeholder="e.g. NOC view"><button class="btn primary" type="button" id="tplSave">Save</button></span></label>
    <h3>Load a template</h3>
    ${tpls.length ? `<div class="tpl-list">${tpls.map((t) => `<div class="tpl-row">
        <div><b>${esc(t.name)}</b> <span class="small muted">${t.widgets} widget${t.widgets === 1 ? "" : "s"}${t.published ? ` · <span class="pill">Published</span>` : ""}${t.mine ? " · yours" : (t.created_by ? " · by " + esc(t.created_by) : "")}</span></div>
        <span class="spacer"></span>
        <button class="btn small" type="button" data-tplload="${t.id}">Load</button>
        ${x.can_publish ? `<button class="btn small" type="button" data-tplpub="${t.id}">${t.published ? "Unpublish" : "Publish"}</button>` : ""}
        ${(t.mine || x.can_publish) ? `<button class="btn small ghost" type="button" data-tpldel="${t.id}">Delete</button>` : ""}</div>`).join("")}</div>`
      : `<p class="muted">No templates yet. Save your current dashboard above to create the first one.</p>`}
    ${x.can_publish ? `<p class="small muted">Published templates are available to every user — ${x.published}/${x.max} published.</p>` : ""}
    ${boardsHtml}
    <div class="actions"><button class="btn" type="button" data-close>Close</button><span class="status" id="tplMsg"></span></div>`);
  document.querySelectorAll("[data-bsave]").forEach((b) => b.addEventListener("click", async () => {
    const row = b.closest(".board-row"), key = b.dataset.bsave;
    const body = { board: key, enabled: row.querySelector("[data-ben]").checked, label: row.querySelector("[data-blabel]").value };
    const sel = row.querySelector("[data-btpl]"); if (sel) body.template_id = Number(sel.value) || 0;
    try { await post("/api/dashboard/config", body); boardCfg = null; b.textContent = "Saved"; setTimeout(() => { b.textContent = "Save"; }, 1200); } catch (e) { err(e); }
  }));
  $("tplSave").addEventListener("click", async () => {
    const layout = mineEdit ? mineWork : mineLayout();
    if (!layout.length) { err({ message: "Add some widgets first." }); return; }
    try { await post("/api/dashboard/templates", { name: $("tplName").value, widgets: layout }); reload(); } catch (e) { err(e); }
  });
  document.querySelectorAll("[data-tplload]").forEach((b) => b.addEventListener("click", () => loadTemplate(Number(b.dataset.tplload))));
  document.querySelectorAll("[data-tplpub]").forEach((b) => b.addEventListener("click", async () => {
    const t = tpls.find((z) => z.id === Number(b.dataset.tplpub));
    try { await post(`/api/dashboard/templates/${b.dataset.tplpub}/${t && t.published ? "unpublish" : "publish"}`, {}); reload(); } catch (e) { err(e); }
  }));
  document.querySelectorAll("[data-tpldel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Delete this template?")) return;
    try { await post(`/api/dashboard/templates/${b.dataset.tpldel}/delete`, {}); reload(); } catch (e) { err(e); }
  }));
}
async function loadTemplate(tid) {
  let t;
  try { t = await api(`/api/dashboard/templates/${tid}`); } catch (e) { alert(e.message); return; }
  $("dlg").close();
  mineEdit = true; mineWork = (t.widgets || []).map((w) => ({ ...w }));   // load into edit mode so the user reviews, then Saves (or Cancels to keep the old one)
  dashMine();
}

async function dashOverview() {
  const [devices, events] = await Promise.all([api("/api/devices"), api("/api/events")]);
  const adopted = devices.filter((d) => d.state === "adopted");
  const offline = adopted.filter((d) => !d.online);
  if (!$("dashBody")) return;
  $("dashBody").innerHTML = `<div class="tiles">
      ${dTile(adopted.length, "Devices", "", "", "routers")}
      ${dTile(adopted.length - offline.length, "Online", "good", "", "routers")}
      ${dTile(offline.length, "Offline", offline.length ? "bad" : "", "", "@doOffline")}
      ${dTile(devices.length - adopted.length, "Waiting for approval", "warn", "", devices.length > adopted.length && isTech() ? "@doPending" : "routers")}
      ${adopted.some((d) => d.dm_flagged) ? dTile(adopted.filter((d) => d.dm_flagged).length, "Flagged as compromised", "bad", "", "@doFlag") : ""}
    </div>
    ${adopted.some((d) => d.dm_flagged) ? `<div class="card flag-card" id="doFlag"><h2>Flagged as possibly compromised</h2>
      <p class="small">RouterOS found signs of unauthorized access in their configuration. Open each one for what to do.</p>
      ${table(adopted.filter((d) => d.dm_flagged), ["state", "org", "name", "model", "version", "last_seen"])}</div>` : ""}
    ${isTech() && devices.length > adopted.length ? `<div class="card" id="doPending"><h2>Waiting for approval</h2>${pendingTable(devices.filter((d) => d.state !== "adopted"))}</div>` : ""}
    ${(() => {
      const down = adopted.filter((d) => d.online).flatMap((d) => Object.entries(d.isp_state || {}).filter(([, l]) => !l.up).map(([n, l]) => ({ d, n, l })));
      const linksCard = down.length ? `<div class="card alert-card no-ic"><div class="row card-head">
          <span class="card-ic alert">${CARD_ICONS.alert}</span><h2>Internet links down</h2>
          <span class="count-pill">${down.length} link${down.length === 1 ? "" : "s"}</span></div>
        <p class="small muted">Routers remain reachable through another link or tunnel.</p>
        <div class="table-wrap"><table><thead><tr><th>Router</th>${me.org ? "" : "<th>Client</th>"}<th>Link</th><th>Down for</th></tr></thead><tbody>
        ${down.map(({ d, n, l }) => `<tr class="click" data-dev="${d.id}"><td><span class="dot off"></span>${esc(d.name)}</td>${me.org ? "" : `<td>${esc(d.org || "")}</td>`}
          <td><span class="mono">${esc(n)}</span> <span class="muted small">${esc(l.comment || "")}</span></td><td class="small"><span class="pill lc-disc">${l.since ? durShort(Date.now() / 1000 - l.since) : ""}</span></td></tr>`).join("")}
        </tbody></table></div></div>` : "";
      const health = fleetHealthCard(adopted);
      return linksCard ? `<div class="dash-split">${linksCard}${health}</div>` : health;
    })()}
    <div class="card" id="doOffline"><h2>Offline routers</h2>${offline.length ? table(offline, ["state", "org", "name", "last_seen", "last_error"]) : `<p class="muted">Everything is online.</p>`}</div>
    <div class="card"><h2>Recent events</h2>${events.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Router</th><th>Client</th><th>Event</th><th>Detail</th></tr></thead><tbody>
      ${events.slice(0, 25).map((e) => `<tr class="click" data-dev="${e.device_id}"><td>${when(e.ts)}</td><td>${esc(e.device)}</td><td>${esc(e.org)}</td>
        <td><span class="pill">${esc(e.kind)}</span></td><td class="muted">${esc(e.detail)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">No events yet.</p>`}</div>`;
  bindRows();
  bindPending();
  bindTiles();
  setBars($("main"));
}

// Dashboard: at-a-glance fleet health - an online/offline proportion bar + a lifecycle summary that jumps to the table.
function fleetHealthCard(adopted) {
  const total = adopted.length, offline = adopted.filter((d) => !d.online).length, online = total - offline;
  const disc = adopted.filter((d) => d.lc_status === "discontinued").length;
  const old = adopted.filter((d) => (lcYears(d) ?? 0) >= LC_OLD).length;
  const hasLife = adopted.some((d) => d.lc_status === "discontinued" || (lcYears(d) ?? 0) >= LC_OLD);
  const lifeAct = hasLife ? "@doLife" : "routers";
  // Proportional widths; a single offline router still shows a visible sliver (min 8%).
  const onW = total ? Math.max(offline ? 8 : 100, Math.min(100, Math.round((online / total) * 100))) : 100;
  const bar = !total ? `<div class="fh-empty muted small">No devices yet.</div>`
    : `<div class="fh-bar" role="img" aria-label="${online} of ${total} routers online">
        <div class="fh-seg fh-on" data-fhw="${onW}"><span>${online}</span></div>
        ${offline ? `<div class="fh-seg fh-off" data-fhw="${100 - onW}"><span>${offline}</span></div>` : ""}
      </div>`;
  return `<div class="card fleet-health no-ic">
    <div class="row card-head"><span class="card-ic">${CARD_ICONS.activity}</span><h2>Fleet health</h2>
      <span class="spacer"></span><span class="small muted">${online} of ${total} online</span></div>
    ${bar}
    <div class="row card-head fh-sub"><span class="card-ic">${CARD_ICONS.layers}</span><h2>Lifecycle summary</h2></div>
    <div class="fh-tiles">
      <button type="button" class="fh-tile tile-btn${disc ? " warn" : ""}" data-tact="${lifeAct}" title="${hasLife ? "Show the list" : "Open Routers"}">
        <div class="v">${disc}</div><div class="l">Discontinued model${disc === 1 ? "" : "s"}</div></button>
      <button type="button" class="fh-tile tile-btn${old ? " warn" : ""}" data-tact="${lifeAct}" title="${hasLife ? "Show the list" : "Open Routers"}">
        <div class="v">${old}</div><div class="l">Device${old === 1 ? "" : "s"} over ${LC_OLD} years</div></button>
    </div></div>`;
}

// Dashboard: discontinued and old routers, oldest first, so replacements can be planned
function lifecycleCard(adopted) {
  const flagged = adopted.filter((d) => d.lc_status === "discontinued" || (lcYears(d) ?? 0) >= LC_OLD)
    .sort((a, b) => (lcYears(b) ?? -1) - (lcYears(a) ?? -1));
  if (!flagged.length) return "";
  const disc = flagged.filter((d) => d.lc_status === "discontinued").length, old = flagged.filter((d) => (lcYears(d) ?? 0) >= LC_OLD).length;
  return `<div class="card" id="doLife"><h2>Hardware lifecycle</h2>
    <p class="small muted">${disc} discontinued by MikroTik · ${old} over ${LC_OLD} years old. Age comes from each router's factory firmware;
      MikroTik publishes no end-of-support dates, so "discontinued" means no longer sold. Suggested replacements are current
      MikroTik models of the same kind${can("settings") ? ` - set your own standard per model on Admin &gt; Settings` : ""}.</p>
    <div class="table-wrap"><table><thead><tr><th>Router</th>${me.org ? "" : "<th>Client</th>"}<th>Model</th><th>Made</th><th>Age</th><th></th><th>Suggested replacement</th></tr></thead><tbody>
    ${flagged.slice(0, 25).map((d) => `<tr class="click" data-dev="${d.id}"><td>${esc(d.name)}</td>${me.org ? "" : `<td>${d.org ? esc(d.org) : `<span class="muted">Unassigned</span>`}</td>`}
      <td>${esc(d.model || "")}</td><td>${esc(lcMade(d))}</td><td class="nowrap">${esc(lcAge(d))}</td><td>${d.lc_status === "discontinued" ? `<span class="pill lc-disc">Discontinued</span>` : ""}</td>
      <td class="lc-sug">${lcSuggest(d) || `<span class="muted">—</span>`}</td></tr>`).join("")}
    </tbody></table></div>${flagged.length > 25 ? `<p class="small muted">${flagged.length - 25} more on the Routers page (Status filter).</p>` : ""}</div>`;
}

// Routers that ran the adoption command and wait for a tech to pick their client
function pendingTable(rows) {
  return `<div class="table-wrap"><table><thead><tr><th>Router identity</th><th>Model</th><th>Serial</th><th>RouterOS</th><th>From</th><th>Registered</th><th></th></tr></thead><tbody>
    ${rows.map((d) => `<tr><td><strong>${esc(d.identity || d.name)}</strong></td><td>${esc(d.model || "")}</td><td class="mono">${esc(d.serial || "")}</td>
      <td>${esc((d.version || "").replace(" (stable)", ""))}</td><td class="mono">${esc(d.public_ip || "")}</td><td>${ago(d.first_seen)}</td>
      <td class="row">${canWrite() ? `<button class="btn primary" type="button" data-approve="${d.id}">Approve</button>
        <button class="btn danger" type="button" data-reject="${d.id}">Reject</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
}

function bindPending() {
  document.querySelectorAll("[data-approve]").forEach((b) => b.addEventListener("click", () => approve(b.dataset.approve)));
  document.querySelectorAll("[data-reject]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Click again"; return; }
    await post(`/api/devices/${b.dataset.reject}/delete`);
    go(view);
  }));
}

async function approve(id) {
  const [d, orgs] = await Promise.all([api(`/api/devices/${id}`), api("/api/orgs")]);
  if (!orgs.length) { alert("Add the client first (Clients page)."); return; }
  dialog(`<h2>Approve ${esc(d.identity || d.name)}</h2>
    <p class="muted small">${esc(d.model || "")} · serial <span class="mono">${esc(d.serial || "—")}</span> · RouterOS ${esc(d.version || "")} · registered from <span class="mono">${esc(d.public_ip || "")}</span>${d.conn_mode === "direct" ? ` · <span class="pill">over your own network at ${esc(d.tunnel_ip || "")}</span>` : ""}</p>
    <div class="grid2">
      <label class="field">Client <select id="pOrg">${orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select></label>
      <label class="field">Name in TikManager <input id="pName" value="${esc(d.identity || d.name)}" maxlength="80"></label>
      <label class="field">Site / address <input id="pSite" value="${esc(d.site || "")}" maxlength="120"></label>
    </div>
    <p class="small muted">Leave the name as the router's identity to keep them in sync; a different name sticks.</p>
    <div class="actions"><button class="btn primary" type="button" id="pOk">Approve</button><button class="btn" type="button" data-close>Cancel</button>
      <span class="status" id="pStatus"></span></div>`);
  $("pOk").addEventListener("click", async () => {
    try {
      await post(`/api/devices/${id}/approve`, { org_id: $("pOrg").value, name: $("pName").value, site: $("pSite").value });
      $("dlg").close();
      go("router", id);
    } catch (e) { $("pStatus").textContent = e.message; $("pStatus").className = "status err"; }
  });
}

// Sort routers by a table column. Status: offline before online (ascending). Empty values always go last.
const upSecs = (s) => { let n = 0; for (const [, v, u] of String(s || "").matchAll(/(\d+)([wdhms])/g)) n += Number(v) * { w: 604800, d: 86400, h: 3600, m: 60, s: 1 }[u]; return n || null; };
function sortRouters(rows, sort) {
  if (!sort || !sort.key) return rows;
  const val = (d) => ({ state: d.state !== "adopted" ? -1 : d.online ? 1 : 0, uptime: upSecs(d.uptime), cpu: d.cpu, last_seen: d.last_seen, age: lcYears(d) })[sort.key]
    ?? (sort.key in { state: 1, uptime: 1, cpu: 1, last_seen: 1, age: 1 } ? null : String(d[sort.key] ?? "").trim() || null);
  const dir = sort.dir === "desc" ? -1 : 1;
  return [...rows].sort((a, b) => {
    const x = val(a), y = val(b);
    if (x == null || y == null) return x == null && y == null ? 0 : x == null ? 1 : -1;
    const c = typeof x === "number" ? x - y : x.localeCompare(y, undefined, { numeric: true, sensitivity: "base" });
    return c * dir || String(a.name || "").localeCompare(String(b.name || ""), undefined, { numeric: true });
  });
}

// sort = { key, dir } makes the headers clickable buttons (data-sort); the caller re-sorts and redraws
function table(rows, cols, sort) {
  const head = { state: "Status", org: "Client", name: "Device", site: "Site", model: "Model", version: "RouterOS", uptime: "Uptime",
                 cpu: "CPU", last_seen: "Last seen", last_error: "Problem", tunnel_ip: "Tunnel IP", age: "Age", kind: "Type" };
  head.thumb = "";
  const th = (c) => {
    if (!sort || c === "thumb") return `<th>${head[c]}</th>`;
    const on = sort.key === c, aria = on ? (sort.dir === "desc" ? "descending" : "ascending") : "none";
    return `<th aria-sort="${aria}"><button type="button" class="th-sort${on ? " on" : ""}" data-sort="${c}">${head[c]}<span class="th-arrow">${on ? (sort.dir === "desc" ? "▼" : "▲") : ""}</span></button></th>`;
  };
  const cell = (d, c) => c === "thumb" ? thumbImg(d, "thumb-sm") : c === "state" ? stateDot(d) : c === "last_seen" ? ago(d.last_seen)
    : c === "cpu" ? (d.cpu == null ? "" : `<div class="row"><div class="bar"><i data-pct="${d.cpu}"></i></div>${d.cpu}%</div>`)
    : c === "uptime" ? `<span class="nowrap" title="${esc(uptime(d.uptime))}">${esc(d.uptime ? uptime(d.uptime, true) : "")}</span>`
    : c === "version" ? esc((d.version || "").replace(" (stable)", ""))
    : c === "kind" ? `<span class="small">${esc(KIND_LABEL[d.kind] || "")}</span>`
    : c === "age" ? `<span class="nowrap"${d.lc_made ? ` title="Made ${esc(lcMade(d))}"` : ""}>${esc(lcAge(d))}</span> ${lcFlag(d)}`
    : c === "org" ? (d.org ? esc(d.org) : `<span class="muted">Unassigned</span>`)
    : c === "name" ? `${esc(d.name ?? "")}${d.dm_flagged ? ` <span class="pill dm-flag" title="RouterOS flagged it as possibly compromised">Flagged</span>` : ""}${(d.tags || []).length ? `<div class="tag-row">${tagPills(d.tags)}</div>` : ""}` : esc(d[c] ?? "");
  return `<div class="table-wrap"><table><thead><tr>${cols.map(th).join("")}</tr></thead><tbody>
    ${rows.map((d) => `<tr class="click" data-dev="${d.id}">${cols.map((c) => `<td>${cell(d, c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

function bindRows() {
  document.querySelectorAll("tr[data-dev]").forEach((tr) => tr.addEventListener("click", (e) => { if (!e.target.closest("a")) go("router", tr.dataset.dev); }));
  setBars($("main"));
}

let routerSort = { key: "", dir: "asc" };   // kept while you move around the app
const KIND_LABEL = { ap: "Access point", router: "Router", switch: "Switch" };
async function routers(kind) {
  kind = ["ap", "router", "switch"].includes(kind) ? kind : "";
  const [all, orgs] = await Promise.all([api("/api/devices"), api("/api/orgs")]);
  const pending = all.filter((d) => d.state !== "adopted");
  const devices = kind ? all.filter((d) => d.state !== "adopted" || d.kind === kind) : all;
  const title = { "": "All devices", ap: "Access points", router: "Routers", switch: "Switches" }[kind];
  const n = devices.length - pending.length;
  $("main").innerHTML = `<div class="row"><div><h1>${title}</h1><p class="muted">${n} ${kind ? (n === 1 ? KIND_LABEL[kind].toLowerCase() : title.toLowerCase()) : `device${n === 1 ? "" : "s"}`}</p></div><span class="spacer"></span>
      ${isTech() ? `<button class="btn primary" type="button" id="adoptBtn">Adopt devices</button>` : ""}</div>
    ${isTech() && pending.length ? `<div class="card"><h2>Waiting for approval (${pending.length})</h2>${pendingTable(pending)}</div>` : ""}
    <div class="card"><div class="row">
      ${isTech() ? `<select id="fOrg" aria-label="Client"><option value="">All clients</option>${orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>` : ""}
      <select id="fState" aria-label="Status"><option value="">Any status</option><option value="online">Online</option><option value="offline">Offline</option>
        <option value="disc">Discontinued model</option><option value="old">${LC_OLD}+ years old</option></select>
      ${(() => { const all = [...new Set(devices.flatMap((d) => d.tags || []))].sort((a, b) => a.localeCompare(b));
        return all.length ? `<select id="fTag" aria-label="Tag"><option value="">Any tag</option>${all.map((t) => `<option>${esc(t)}</option>`).join("")}</select>` : ""; })()}
      <input id="fText" placeholder="Search name, model, version, notes…" aria-label="Search">
    </div><div id="list"></div></div>`;
  const noun = kind ? title.toLowerCase() : "devices";
  // Is this scoped set genuinely empty (a customer with no managed devices, or an empty fleet), vs. filtered to nothing?
  const anyAdopted = devices.some((d) => d.state === "adopted");
  const custName = appOrg ? (orgs.find((x) => String(x.id) === appOrg) || {}).name : "";
  const draw = () => {
    const o = $("fOrg")?.value, st = $("fState").value, t = $("fText").value.toLowerCase(), tag = $("fTag")?.value;
    const rows = devices.filter((d) => d.state === "adopted" && (!o || String(d.org_id) === o) && (!st || (st === "disc" ? d.lc_status === "discontinued" : st === "old" ? (lcYears(d) ?? 0) >= LC_OLD : !!d.online === (st === "online")))
      && (!tag || (d.tags || []).includes(tag))
      && (!t || `${d.name} ${d.identity} ${d.model} ${d.version} ${d.site} ${d.org} ${(d.tags || []).join(" ")} ${d.notes || ""}`.toLowerCase().includes(t)));
    const cols = [...(isTech() ? ["thumb", "state", "org", "name"] : ["thumb", "state", "name"]), ...(kind ? [] : ["kind"]), "site", "model", "age", "version", "uptime", "cpu", "last_seen"];
    // When the customer (or whole fleet) simply has nothing managed, say so plainly instead of the filter-style "No … match".
    const empty = !anyAdopted
      ? `<p class="muted">${custName ? `${esc(custName)} has no managed ${noun} yet.` : `No managed ${noun} yet.`}` +
        `${isTech() ? ` Use <strong>Adopt devices</strong> above to add one.` : ""}</p>`
      : `<p class="muted">No ${noun} match.</p>`;
    $("list").innerHTML = rows.length ? table(sortRouters(rows, routerSort), cols, routerSort) : empty;
    bindRows();
    // click a header to sort by it; click it again to reverse
    $("list").querySelectorAll("[data-sort]").forEach((b) => b.addEventListener("click", () => {
      const k = b.dataset.sort;
      routerSort = { key: k, dir: routerSort.key === k && routerSort.dir === "asc" ? "desc" : "asc" };
      draw();
    }));
  };
  ["fOrg", "fState", "fText", "fTag"].forEach((id) => $(id)?.addEventListener("input", draw));
  draw();
  bindPending();
  $("adoptBtn")?.addEventListener("click", showAdoption);
}

async function showAdoption() {
  const r = await api("/api/adoption");
  const direct = r.direct_ok
    ? `<div class="code" id="cmdD">${esc(r.direct_command)}</div>
       <p class="small muted">The router registers over your overlay and TikManager reaches it at the address it comes from (its ${esc(r.controller_ip ? "Netbird-style" : "overlay")} IP). No WireGuard is set up on it. The controller must be able to reach the router back over the overlay.</p>
       <div class="actions"><button class="btn" type="button" id="copyD">Copy command</button>
         ${me.dev ? `<button class="btn" type="button" id="simD">Simulate (dev)</button>` : ""}<span class="status" id="cStatusD"></span></div>
       <h3 class="dlg-subhead">…or add one by its address</h3>
       <p class="small muted">If the router can't dial out, point TikManager at it. Give an admin login it can use <b>once</b> to set up its own API user — the login isn't stored.</p>
       <div class="grid2">
         <label class="field">Router address (its overlay IP) <input id="mIp" placeholder="100.x.y.z"></label>
         <label class="field">API port <input id="mPort" type="number" placeholder="80"></label>
         <label class="field">Admin username <input id="mUser" placeholder="admin"></label>
         <label class="field">Admin password <input id="mPass" type="password"></label>
       </div>
       <div class="actions"><button class="btn primary" type="button" id="mAdd">Add router</button><span class="status" id="mStatus"></span></div>`
    : `<p class="small muted">Set the <b>controller's overlay IP</b> (this server's Netbird/Tailscale address) in <b>Admin → Settings</b> to enable no-WireGuard enrollment.</p>`;
  dialog(`<h2>Adopt routers</h2>
    <h3>Over WireGuard (default)</h3>
    <p>Paste this into any router's terminal (Winbox → New Terminal, or SSH). It builds a tunnel to TikManager, registers itself, and shows under
      <strong>Waiting for approval</strong>, where you pick its client.</p>
    <div class="code" id="cmd">${esc(r.command)}</div>
    <p class="small muted">Same command for every router. Needs RouterOS 7 and internet access from the router. Routers can't do anything until a
      technician approves them; if this command ever leaks, an admin can replace it.</p>
    <div class="actions"><button class="btn primary" type="button" id="copy">Copy command</button>
      ${me.dev ? `<button class="btn" type="button" id="sim">Simulate a router registering (dev)</button>` : ""}
      ${can("settings") ? `<button class="btn danger" type="button" id="rotate">Replace command</button>` : ""}
      <span class="status" id="cStatus"></span></div>
    <h3 class="dlg-subhead dlg-subhead-gap">Over your own network (Netbird, Tailscale, routed WAN…)</h3>
    ${direct}
    <div class="actions"><button class="btn" type="button" data-close>Done</button></div>`);
  const say = (t, k) => { $("cStatus").textContent = t; $("cStatus").className = `status ${k || ""}`; };
  $("copy").addEventListener("click", async () => { await navigator.clipboard.writeText($("cmd").textContent); say("Copied.", "ok"); });
  $("sim")?.addEventListener("click", async () => { await post("/api/dev/register"); say("A simulated router registered.", "ok"); });
  $("copyD")?.addEventListener("click", async () => { await navigator.clipboard.writeText($("cmdD").textContent); const e = $("cStatusD"); e.textContent = "Copied."; e.className = "status ok"; });
  $("simD")?.addEventListener("click", async () => { try { await post("/api/devices/manual", { ip: `100.64.0.${2 + Math.floor(Math.random() * 250)}`, admin_user: "admin", admin_pass: "x" }); const e = $("cStatusD"); e.textContent = "A simulated direct router was added."; e.className = "status ok"; } catch (err) { const e = $("cStatusD"); e.textContent = err.message; e.className = "status err"; } });
  $("mAdd")?.addEventListener("click", async () => {
    const st = $("mStatus"); st.textContent = "Connecting…"; st.className = "status";
    try {
      await post("/api/devices/manual", { ip: $("mIp").value.trim(), api_port: +$("mPort").value || 0, admin_user: $("mUser").value.trim(), admin_pass: $("mPass").value });
      st.textContent = "Added — find it under Waiting for approval."; st.className = "status ok";
      $("mIp").value = $("mUser").value = $("mPass").value = "";
    } catch (err) { st.textContent = err.message; st.className = "status err"; }
  });
  $("rotate")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again - old copies stop working"; return; }
    const n = await post("/api/adoption/rotate");
    $("cmd").textContent = n.command;
    say("Replaced. Routers already adopted keep working.", "ok");
  });
  $("dlg").addEventListener("close", () => { if (view === "routers" || view === "dashboard") go(view); }, { once: true });
}

// --- router page (UniFi-style: summary panel on the left, activity chart and details on the right) ----------------
const rView = { range: "1d", iface: "", latency: true, loss: true };   // kept across the page's 30-second refresh

const UPRANGES = ["1M", "14d", "7d", "3d", "1d"];
// Uptime source: "latency" (did the router reach its own ping target - the default, since it reflects the router actually
// working) or "tikmanager" (could TikManager reach the router over its management tunnel). Remembered per browser.
// Key is "...2" so any browser that remembered the old TikManager default (before Latency Target became the default)
// falls through to Latency Target; only a fresh, deliberate choice is remembered.
function upSrc() { try { return localStorage.getItem("tmUptimeSrc2") === "tikmanager" ? "tikmanager" : "latency"; } catch { return "latency"; } }
function setUpSrc(v) { try { localStorage.setItem("tmUptimeSrc2", v); } catch { /* private window */ } }
async function loadUptime(d) {
  rView.uprange = rView.uprange || "1M";
  const src = upSrc();
  const card = $("uptimeCard");
  let data;
  try { data = await api(`/api/devices/${d.id}/uptime?range=${rView.uprange}&source=${src}`); } catch { if (card) card.innerHTML = ""; return; }
  if (!card) return;
  const pct = data.pct;
  const cls = pct == null ? "muted" : pct >= 99.9 ? "status ok" : pct >= 99 ? "" : "status warn";
  const srcSeg = `<div class="seg" role="group" aria-label="Uptime source">
    <button type="button" data-upsrc="tikmanager" class="${src === "tikmanager" ? "on" : ""}" title="Whether TikManager could reach the router over its management tunnel">TikManager</button>
    <button type="button" data-upsrc="latency" class="${src === "latency" ? "on" : ""}" title="Whether the router itself could reach its latency target (its internet), from the latency/loss data${data.target ? ` - target ${data.target}` : ""}">Latency Target</button></div>`;
  const body = data.no_data
    ? `<p class="small muted">No latency data for this router yet - it has no internet ping target (for example an L2 switch), or none has been collected over this window. Switch to <b>TikManager</b> above for its reachability history.</p>`
    : `<div class="uptime-bar">${data.blocks.map((b) => `<i class="ub ${b.state}" title="${new Date(b.t * 1000).toLocaleString()}${b.state === "nodata" ? " · not measured" : ` · ${(100 - b.down_pct).toFixed(1)}% up`}"></i>`).join("")}</div>
    <div class="row small muted"><span>${rView.uprange} ago</span><span class="spacer"></span><b class="${cls}">${pct == null ? "—" : pct + "% up"}</b><span class="spacer"></span><span>now</span></div>`;
  card.innerHTML = `<div class="row"><h2>Uptime</h2><span class="spacer"></span>${srcSeg}
    <div class="seg" role="group" aria-label="Uptime range">${UPRANGES.map((k) => `<button type="button" data-uprange="${k}" class="${rView.uprange === k ? "on" : ""}">${k}</button>`).join("")}</div></div>
    ${body}`;
  card.querySelectorAll("[data-uprange]").forEach((b) => b.addEventListener("click", () => { rView.uprange = b.dataset.uprange; loadUptime(d); }));
  card.querySelectorAll("[data-upsrc]").forEach((b) => b.addEventListener("click", () => { setUpSrc(b.dataset.upsrc); loadUptime(d); }));
}
// Common, read-only RouterOS commands offered as one-click chips on the Console page.
const CONSOLE_CMDS = [
  ["Resources", "/system resource print"], ["RouterBOARD", "/system routerboard print"], ["Health", "/system health print"],
  ["Interfaces", "/interface print"], ["Addresses", "/ip address print"], ["Routes", "/ip route print"],
  ["ARP", "/ip arp print"], ["DHCP leases", "/ip dhcp-server lease print"], ["Neighbors", "/ip neighbor print"],
  ["Firewall", "/ip firewall filter print"], ["NAT", "/ip firewall nat print"], ["Connections", "/ip firewall connection print"],
  ["DNS", "/ip dns print"], ["Services", "/ip service print"], ["WireGuard peers", "/interface wireguard peers print"],
  ["BGP sessions", "/routing bgp session print"], ["Ping 1.1.1.1", "/ping 1.1.1.1 count=4"], ["Recent logs", "/log print"],
];
const conHistory = {};   // per-device command history, kept while the app is open
function consoleTab(d) {
  const out = $("conOut"), cmd = $("conCmd"), form = $("conForm");
  if (!form) return;
  const hist = conHistory[d.id] = conHistory[d.id] || [];
  let hi = hist.length;   // points past the end; ↑ walks back
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const c = cmd.value.trim();
    if (!c) return;
    if (hist[hist.length - 1] !== c) hist.push(c);
    hi = hist.length;
    out.textContent += `[${d.name}] > ${c}\n`;
    cmd.value = ""; cmd.disabled = true;
    try { const r = await post(`/api/devices/${d.id}/console`, { command: c }); out.textContent += (r.output && r.output.trim() ? r.output.replace(/\s+$/, "") : "(no output)") + "\n\n"; }
    catch (err) { out.textContent += "error: " + err.message + "\n\n"; }
    cmd.disabled = false; cmd.focus(); out.scrollTop = out.scrollHeight;
  });
  cmd.addEventListener("keydown", (e) => {
    if (e.key === "ArrowUp" && hi > 0) { e.preventDefault(); hi--; cmd.value = hist[hi]; cmd.setSelectionRange(cmd.value.length, cmd.value.length); }
    else if (e.key === "ArrowDown") { e.preventDefault(); hi = Math.min(hist.length, hi + 1); cmd.value = hi < hist.length ? hist[hi] : ""; }
  });
  $("conClear")?.addEventListener("click", () => { out.textContent = ""; cmd.focus(); });
  document.querySelectorAll("[data-cmd]").forEach((b) => b.addEventListener("click", () => { cmd.value = b.dataset.cmd; form.requestSubmit(); }));
  cmd.focus();
}
async function router(id) {
  const d = await api(`/api/devices/${id}`);
  const memPct = d.mem_total ? Math.round(100 * d.mem_used / d.mem_total) : null;
  const diskPct = d.hdd_total ? Math.round(100 * (d.hdd_total - d.hdd_free) / d.hdd_total) : null;
  const wan = (d.interfaces || []).find((i) => /wan/i.test(i.comment || "")) || (d.interfaces || []).find((i) => i.name === "ether1");
  const fwState = d.fw_current ? (d.fw_upgrade && d.fw_upgrade !== d.fw_current ? `<span class="status warn">Upgrade to ${esc(d.fw_upgrade)}</span>` : `<span class="muted">Up to date</span>`) : "";
  const kv = (k, v, raw) => `<div class="kv"><span>${k}</span><span class="${raw ? "" : "mono"}">${raw ? v : esc(v || "—")}</span></div>`;
  const meter = (label, pct, text) => `<div class="meter"><div class="row small"><span>${label}</span><span class="spacer"></span><span class="muted">${text}</span></div>
    <div class="bar"><i data-pct="${pct ?? 0}" class="${pct >= 90 ? "hot" : pct >= 75 ? "warm" : ""}"></i></div></div>`;
  // the right side is split into tabs (only the open one is built and loaded); remembered across routers and refreshes
  const adopted = d.state === "adopted";
  const radios = (d.interfaces || []).some(isRadio);
  const tabs = adopted ? [["overview", "Overview"], ["network", "Network"], ...(d.online && isTech() ? [["ports", "Ports"]] : []), ...(radios ? [["wireless", "Wireless"]] : []),
    ...(d.online && isTech() ? [["firewall", "Firewall"]] : []), ...(isTech() ? [["routing", "Routing"], ["flows", "Flows"]] : []), ...(canSeeVpn() ? [["vpns", "VPNs"]] : []), ...(isTech() ? [["remote", "Remote access"]] : []),
    ...(d.online && isTech() ? [["snmp", "SNMP"]] : []),
    ["backups", "Backups"], ["events", "Events"], ...(isTech() ? [["logs", "Logs"]] : []), ...(d.online && can("winbox") ? [["console", "Console"]] : []), ["settings", canWrite() ? "Settings" : "Location"]] : [];
  if (adopted && !tabs.some(([k]) => k === rView.rtab)) rView.rtab = "overview";
  const tab = adopted ? rView.rtab : "events";
  const on = (k) => !adopted || tab === k;
  $("main").innerHTML = `<p><a href="#" id="back">← Devices</a></p>
  <div class="dev-layout">
    <aside class="card dev-side">
      <div class="dev-head">${thumbImg(d, "thumb-lg")}</div>
      <div class="dev-name">${esc(d.name)}</div>
      <div class="dev-sub">${stateDot(d)}${d.state === "adopted" ? ` <span class="muted small">· seen ${ago(d.last_seen)}</span>` : ""}</div>
      ${(d.tags || []).length ? `<div class="tag-row dev-tags">${tagPills(d.tags)}</div>` : ""}
      ${isTech() && d.notes ? `<div class="dev-notes small"><b>Notes</b><div>${esc(d.notes)}</div></div>` : ""}
      ${d.state !== "adopted" ? `<p class="small">Registered ${ago(d.first_seen)} from <span class="mono">${esc(d.public_ip || "")}</span>. Approve it to pick its client and start monitoring.</p>
        ${canWrite() ? `<button class="btn primary wide" type="button" data-approve="${d.id}">Approve</button>` : ""}` : ""}
      <div class="kvs">
        ${kv("Client", d.org || "Unassigned")}${d.site ? kv("Site", d.site) : ""}
        ${kv("WAN IP", d.wan_ip)}${kv("Tunnel IP", d.tunnel_ip)}${d.state === "adopted" && d.online && isTech() ? kv("Cloud URL", `<span id="cdnsSideVal" class="muted small">Loading…</span>`, true) : ""}${kv("Uptime", uptime(d.uptime))}${d.last_reboot ? kv("Last restart", `${ago(d.last_reboot)}${d.last_reboot_why === "unexpected" ? ` <span class="status warn">unexpected</span>` : d.last_reboot_why === "upgrade" ? ` <span class="muted">(upgrade)</span>` : ""}`, true) : ""}
        ${kv("RouterOS", esc((d.version || "—").replace(" (stable)", "")), true)}${d.fw_current ? kv("Firmware", `${esc(d.fw_current)} ${fwState}`, true) : ""}
        ${kv("Model", d.model)}${kv("Serial", d.serial)}${d.dm_mode ? kv("Device mode", `${esc(d.dm_mode)}${d.dm_flagged ? ` <span class="pill dm-flag">flagged</span>` : ""}`, true) : ""}
        ${d.state === "adopted" && secState(d) ? kv("Security", `<span class="status ${secState(d)[0]}">${esc(secState(d)[1])}</span>`, true) : ""}
        ${d.state === "adopted" ? kv("Made", d.lc_made ? `${esc(lcMade(d))} <span class="muted">(${esc(lcAge(d))})</span>` : d.lc_status === "virtual" ? `<span class="muted">Virtual (CHR)</span>` : `<span class="muted">—</span>`, true) : ""}
        ${d.state === "adopted" && d.lc_status && d.lc_status !== "virtual" ? kv("Lifecycle", `${d.lc_status === "discontinued" ? `<span class="status warn">Discontinued by MikroTik</span>` : `<span class="status ok">Current model</span>`}
          ${d.lc_slug ? ` <a href="https://mikrotik.com/product/${encodeURIComponent(d.lc_slug)}" target="_blank" rel="noopener noreferrer">product page</a>` : ""}`, true) : ""}
      </div>
      ${d.state === "adopted" && (d.lc_status === "discontinued" || (lcYears(d) ?? 0) >= LC_OLD) ? `<p class="small muted lc-note">${d.lc_status === "discontinued"
        ? "MikroTik no longer sells this model. It still gets RouterOS updates for now (MikroTik publishes no end-of-support date), but plan its replacement."
        : `This router is over ${LC_OLD} years old - worth planning its replacement.`}
        ${d.lc_suggest ? `<br><b>Suggested replacement:</b> ${lcSuggest(d)} <span class="muted">- ${esc(d.lc_suggest_why || "")}</span>` : ""}</p>` : ""}
      ${d.state === "adopted" && isTech() ? upgradeBox(d) : ""}
      ${d.state === "adopted" && canWinbox() ? `<div class="up-box" id="wbBox"><div class="row small"><b>Winbox</b></div><p class="small muted">Loading…</p></div>` : ""}
      ${d.vpn && me.managed_vpn ? `<div class="up-box"><div class="row small"><b>Site-to-site VPN</b><span class="spacer"></span><a href="#vpn/${d.vpn.id}">${esc(d.vpn.name)}</a></div>
        <div class="small">${d.vpn.role === "hub" ? "Hub" : "Spoke"} · <span class="mono">${esc(d.vpn.tunnel_ip)}</span></div>${tunnelState(d.vpn)}</div>`
      : d.vpn ? `<div class="up-box"><div class="row small"><b>Site-to-site VPN</b></div><div class="small muted">${d.vpn.role === "hub" ? "Hub" : "Spoke"} of "${esc(d.vpn.name)}",
        built by TikManager. Managed VPNs are turned off for now - the tunnel is left running as it is (see Site-to-site VPN for its state).</div></div>` : ""}
      ${d.state === "adopted" ? `
      ${meter("CPU", d.cpu, d.cpu != null ? `${d.cpu}%` : "—")}
      ${meter("Memory", memPct, d.mem_total ? `${bytes(d.mem_used)} / ${bytes(d.mem_total)}` : "—")}
      ${d.hdd_total ? meter("Disk", diskPct, `${bytes(d.hdd_total - d.hdd_free)} / ${bytes(d.hdd_total)}`) : ""}
      <div class="thru"><span class="small muted">Throughput${wan ? ` (${esc(wan.name)})` : ""}</span>
        <div><span class="in">↓ ${bps(wan?.rx_bps)}</span> <span class="out">↑ ${bps(wan?.tx_bps)}</span></div></div>
      <svg class="spark" id="spark" role="img" aria-label="Last hour of WAN traffic"></svg>
      ${canWrite() ? `<button class="btn wide" type="button" id="sideBackup">Back up now</button>
      <button class="btn wide" type="button" id="sideScript" ${d.online ? "" : "disabled"}>Run script...</button>` : ""}
      ${isTech() ? `<button class="btn wide" type="button" id="sideDiag" title="A scrubbed support bundle - no IPs, serials or keys">Diagnostics bundle...</button>` : ""}
      ${canReboot() ? `<button class="btn wide danger" type="button" id="sideReboot" ${d.online ? "" : "disabled"} title="${d.online ? "Restart this router - it drops off the network for about a minute" : "The router is offline"}">Reboot router</button>` : ""}` : ""}
    </aside>
    <section class="dev-main">
      ${adopted ? `<div class="tabs rtabs" role="tablist" aria-label="Router sections">${tabs.map(([k, l]) =>
        `<button type="button" role="tab" data-rtab="${k}" class="${k === tab ? "active" : ""}" aria-selected="${k === tab}">${l}</button>`).join("")}</div>` : ""}
      ${adopted && d.last_error && !d.online ? `<div class="card"><span class="status err">${esc(d.last_error)}</span></div>` : ""}
      ${adopted && d.dm_flagged ? `<div class="card flag-card"><h2>RouterOS has flagged this router as possibly compromised</h2>
        <p>At startup RouterOS checks its own configuration; it found signs of unauthorized access, turned off the risky settings and flagged itself
          (<span class="mono">/system device-mode</span>). MikroTik's guidance is to <b>treat it as compromised</b>.</p>
        <ol class="small"><li>Look for users, scheduler entries, scripts, files, SOCKS / proxy settings and firewall rules you didn't add (the Backups tab compares configurations over time).</li>
          <li>The safe way back: <b>Netinstall</b> the router, install current RouterOS, change every password, then restore a configuration you trust.</li>
          <li>Clearing the flag needs someone at the router: <span class="mono">/system device-mode update flagged=no</span>, then press the button or power-cycle it when asked.</li></ol>
        ${d.dm_info && d.dm_info.attempts ? `<p class="small muted">Device-mode change attempts: ${d.dm_info.attempts}</p>` : ""}</div>` : ""}
      ${adopted && tab === "overview" ? `
      <div class="card" id="uptimeCard"><p class="small muted">Loading uptime…</p></div>
      <div class="card">
        <div class="chart-toolbar">
          <select id="cIface" aria-label="Interface"><option value="">WAN (internet)</option></select>
          <label class="chk"><input type="checkbox" id="cLat" ${rView.latency ? "checked" : ""}><i class="sw lat"></i> Latency</label>
          <label class="chk"><input type="checkbox" id="cLoss" ${rView.loss ? "checked" : ""}><i class="sw loss"></i> Packet loss</label>
          <span class="spacer"></span>
          <div class="seg" role="group" aria-label="Time range">${["1h", "1d", "1w", "1m"].map((r) => `<button type="button" data-range="${r}" class="${rView.range === r ? "on" : ""}">${r.toUpperCase()}</button>`).join("")}</div>
        </div>
        <div class="act-wrap"><svg class="act" id="act" role="img" aria-label="Internet activity"></svg><div class="tip hidden" id="tip"></div></div>
        <div class="legend small"><span><i class="sw in"></i> Download</span><span><i class="sw out"></i> Upload</span>
          <span class="muted" id="cNote"></span></div>
      </div>
      <div class="health" id="health"></div>
      ${ispCard(d)}
      ${isTech() && adopted ? `<div id="ckRoot"></div>` : ""}
      ${secCard(d)}
      ${Object.keys(d.health || {}).length ? `<div class="card" id="hwCard"><h2>Hardware health</h2><p class="muted small">Loading…</p></div>` : ""}
      ${lteCard(d.interfaces || [])}
      ${d.online && isTech() ? `<div class="card" id="cdnsCard"><h2>Cloud &amp; DNS</h2><p class="muted small">Reading…</p></div>` : ""}
      <div class="card"><h2>Interfaces</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Status</th><th>Details</th><th>In now</th><th>Out now</th><th>Total in / out</th><th>Comment</th></tr></thead><tbody>
        ${(d.interfaces || []).map((i) => `<tr><td class="mono">${esc(i.name)}</td><td>${esc(i.type)}</td>
          <td>${i.disabled ? `<span class="pill">disabled</span>` : i.running ? `<span class="dot on"></span>up` : `<span class="dot off"></span>down`}</td>
          <td class="small">${esc(ifaceDetail(i))}</td><td class="mono">${i.running ? bps(i.rx_bps) : ""}</td><td class="mono">${i.running ? bps(i.tx_bps) : ""}</td>
          <td class="small nowrap">${bytes(i.rx)} / ${bytes(i.tx)}</td><td class="muted">${esc(i.comment)}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
      ${adopted && tab === "network" ? `
      ${d.online ? "" : `<div class="card"><p class="muted">The router is offline - DHCP clients and the network map are read live from it.</p></div>`}
      ${d.online ? `<div class="card" id="dhcpCard"><div class="row"><h2>DHCP clients</h2><span class="spacer"></span>
        <input id="dhcpQ" type="search" placeholder="Search name, IP, MAC" aria-label="Search DHCP clients">
        <button class="btn" type="button" id="dhcpRefresh">Refresh</button></div><div id="dhcpBody"><p class="muted small">Reading leases...</p></div></div>` : ""}
      ${d.vpn_found && d.vpn_found.length ? `<div class="card"><div class="row"><h2>VPNs on this router</h2><span class="spacer"></span><span class="small muted">read ${ago(d.vpn_inv_at)}</span></div>
        <div class="table-wrap"><table><thead><tr><th>Type</th><th>Name</th><th>Remote end</th><th>Status</th><th>Networks / users</th><th>Traffic</th><th>Notes</th><th></th></tr></thead>
        <tbody>${tunnelRows(d.vpn_found.map((t) => ({ r: d, t })), false)}</tbody></table></div></div>` : ""}
      ${vrrpCard(d)}
      ${d.online && isTech() ? `<div class="card" id="queuesCard"><h2>Bandwidth (queues)</h2><p class="muted small">Reading…</p></div>` : ""}
      ${d.online && isTech() ? `<div class="card" id="hsCard"><h2>Guest access (Hotspot)</h2><p class="muted small">Reading…</p></div>` : ""}
      ${d.online ? `<div class="card" id="topoCard"><h2>Network map</h2><p class="muted small">Reading the router's routes, neighbours and devices...</p></div>` : ""}` : ""}
      ${adopted && tab === "wireless" ? (d.online ? `<div class="card" id="wlCard"><div class="row"><h2>Wireless</h2><span class="spacer"></span>
          <input id="wlQ" type="search" placeholder="Search client, IP, MAC" aria-label="Search wireless clients" value="${esc(wlView.q)}">
          <select id="wlSort" aria-label="Sort clients"><option value="weak">Weakest signal first</option><option value="strong">Strongest signal first</option><option value="name">Name</option></select>
          <button class="btn" type="button" id="wlLive" aria-pressed="${wlView.live}">${wlView.live ? "Pause" : "Resume"}</button></div>
          <p class="small muted" id="wlAt">Reading the radios...</p></div><div id="wlBody"></div>`
        : `<div class="card"><h2>Wireless</h2><p class="muted">The router is offline - wireless information is read live from it.</p></div>`) : ""}
      ${adopted && tab === "firewall" ? `<div class="card" id="fwCard"><h2>Firewall &amp; NAT</h2><p class="muted small">Reading the rules...</p></div>` : ""}
      ${adopted && tab === "logs" ? `<div class="card" id="rLogSetup"></div>${canWrite() ? `<div class="card" id="rLogFwd"></div>` : ""}<div class="card" id="rLogs"></div>` : ""}
      ${adopted && tab === "ports" ? `<div id="ptRoot"><div class="card"><h2>Ports</h2><p class="muted small">Reading the ports…</p></div></div>` : ""}
      ${adopted && tab === "backups" ? `<div class="card" id="bkCard"><h2>Configuration backups</h2><p class="muted">Loading…</p></div>` : ""}
      ${adopted && tab === "flows" ? `<div id="flRoot"><div class="card"><h2>Flows</h2><p class="muted small">Loading…</p></div></div>` : ""}
      ${adopted && tab === "routing" ? `<div id="rtRoot"><div class="card"><h2>Routing</h2><p class="muted small">Loading…</p></div></div>` : ""}
      ${adopted && tab === "snmp" ? `<div id="snmpRoot"><div class="card"><h2>SNMP</h2><p class="muted small">Reading the router's SNMP settings…</p></div></div>` : ""}
      ${adopted && tab === "vpns" ? `<div id="rvRoot"><div class="card"><h2>VPNs</h2><p class="muted small">Loading…</p></div></div>` : ""}
      ${adopted && tab === "remote" ? `<div id="raRoot"><div class="card"><h2>Remote access</h2><p class="muted small">Loading…</p></div></div>` : ""}
      ${adopted && tab === "settings" ? `<div class="card" id="locCard"><h2>Location</h2></div>` : ""}
      ${adopted && tab === "settings" && canWrite() ? `<div class="card"><h2>Tags, notes &amp; type</h2>
        <label class="field">Tags (comma-separated - e.g. core, poe-switch, tower-north) <input id="mTags" value="${esc((d.tags || []).join(", "))}" list="mTagList" spellcheck="false"></label>
        <datalist id="mTagList"></datalist>
        <label class="field">Notes (technicians only - clients don't see them) <textarea id="mNotes" rows="4" maxlength="4000">${esc(d.notes || "")}</textarea></label>
        <label class="field">Device type <select id="mKind"><option value="">Automatic (${esc(KIND_LABEL[d.kind] || "Router")} from its model)</option>
          ${Object.entries(KIND_LABEL).map(([k, l]) => `<option value="${k}" ${d.kind_override === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <label class="field">Latency target <input id="mPing" value="${esc(d.ping_target || "")}" placeholder="blank = the global default (Admin &gt; Settings)" spellcheck="false" maxlength="100">
          <span class="small muted">The address this router pings for its latency/packet-loss figure. Override it when the router can't reach the global target (e.g. a switch with no internet - point it at its gateway).</span></label>
        <div class="actions"><button class="btn primary" type="button" id="mSave">Save</button><span class="status" id="mMetaStatus"></span></div></div>` : ""}
      ${adopted && tab === "settings" && canWrite() ? ispSettings(d) : ""}
      ${adopted && tab === "settings" && canWrite() ? `<div class="card"><h2>Management connection</h2>
        <p class="small muted">How TikManager talks to this router's REST API - always inside its encrypted WireGuard tunnel.</p>
        ${d.api_tls_port ? `<p><span class="pill up-done">HTTPS</span> on port <b>${esc(String(d.api_tls_port))}</b></p>
          <p class="small">Trusted certificate (pinned): <span class="mono small" title="SHA-256">${d.api_tls_fp ? esc(d.api_tls_fp) : "trusted on first connection"}</span></p>
          ${d.api_tls_new ? `<div class="ab-warn"><b>The router presented a different HTTPS certificate</b> - TikManager isn't using it (and won't fall back to HTTP for it)
            until you trust it. Expected after the certificate was renewed or replaced; if nobody changed it, find out why first.
            <div class="small">New: <span class="mono">${esc(d.api_tls_new)}</span></div>
            ${can("config") ? `<div class="actions"><button class="btn primary small" type="button" id="tlsTrust" data-fp="${esc(d.api_tls_new)}">Trust the new certificate</button><span class="status small" id="tlsSt"></span></div>` : ""}</div>` : ""}
          <p class="small muted">If HTTPS stops answering, TikManager carries on over HTTP (while WebFig over HTTP is on) and records an event - but a <b>changed certificate</b>
            is never accepted that way. Once HTTPS works, Router health offers to turn WebFig over HTTP off.</p>
          <div class="row"><button class="btn" type="button" id="mgHttp">Use HTTP again</button><span class="status" id="mgSt"></span></div>`
        : `<p><span class="pill up-run">HTTP</span> - the REST API on the router's www service.</p>
          <p class="small muted"><b>Switch to HTTPS</b> sets up www-ssl and moves TikManager to it only once HTTPS answers - HTTP keeps working meanwhile.
            A port other than 443 and an existing certificate are kept; 443 moves to 8443 only if SSTP or another service uses it.
            www-ssl is limited to the LAN ranges + TikManager if it was open to everyone (TikManager only if it was off). The router is backed up first.</p>
          <div class="row"><button class="btn primary" type="button" id="mgHttps">Switch to HTTPS</button><span class="status" id="mgSt"></span></div>`}</div>` : ""}
      ${on("events") ? `<div class="card"><h2>Events</h2>${d.events.length ? `<table><tbody>${d.events.map((e) => `<tr><td class="nowrap">${when(e.ts)}</td><td><span class="pill">${esc(e.kind)}</span></td><td class="muted">${esc(e.detail)}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">None yet.</p>`}</div>` : ""}
      ${canWrite() && on("settings") ? `<div class="card"><h2>Manage</h2>
        ${d.state === "adopted" ? `<div class="row"><label class="field">Router identity (on the MikroTik) <input id="rIdent" value="${esc(d.identity || "")}" maxlength="64" spellcheck="false"></label>
          <button class="btn" type="button" id="rIdentSet" ${d.online ? "" : "disabled title=\"The router is offline\""}>Set on router</button></div>
          <p class="small muted">Changes <span class="mono">/system identity</span> on the router; the name in TikManager follows it.${d.online ? "" : " The router must be online."}</p>
          <div class="row"><label class="field">Name in TikManager <input id="rName" value="${d.name_custom ? esc(d.name) : ""}" placeholder="${esc(d.identity || d.name)} (router identity)" maxlength="80"></label>
          <label class="field">Site / address <input id="rSite" value="${esc(d.site || "")}" maxlength="120"></label>
          <button class="btn" type="button" id="rSave">Save</button></div>
          <p class="small muted">Leave the name blank to follow the router's identity.</p>
          <div class="row"><label class="field">Client <select id="rOrg" aria-label="Client"><option value="${d.org_id}">${esc(d.org || "")}</option></select></label>
            <button class="btn" type="button" id="rMove" disabled>Move to this client</button></div>
          <p class="small muted">Moves the router with its backups, events and upgrade history. Users of the old client lose access to it.</p>` : ""}
        <div class="actions"><button class="btn danger" type="button" id="remove">${d.state === "adopted" ? "Remove router" : "Reject"}</button><span class="status" id="mStatus"></span></div>
        <p class="small muted">Removing it disconnects the tunnel. On the router you can then delete the <span class="mono">tikmanager</span> interface, user, logging action and firewall rule.</p></div>` : ""}
      ${adopted && tab === "console" ? `<div class="card" id="consoleCard"><h2>Console</h2>
        <p class="small muted">Runs one RouterOS command at a time through TikManager's limited router user and shows the output - it's a command runner, not an interactive shell (no prompts, Safe Mode or editors). Every command is logged. For a full interactive session use Winbox.</p>
        <div class="console-cmds">${CONSOLE_CMDS.map((c) => `<button type="button" class="cmd-chip" data-cmd="${esc(c[1])}" title="${esc(c[1])}">${esc(c[0])}</button>`).join("")}</div>
        <pre class="console-out" id="conOut" aria-live="polite"></pre>
        <form id="conForm" class="row"><input id="conCmd" class="mono console-in" placeholder="/system resource print — ↑/↓ for history" spellcheck="false" autocomplete="off" autocapitalize="off">
          <button class="btn primary" type="submit">Run</button><button class="btn" type="button" id="conClear">Clear</button></form></div>` : ""}
    </section>
  </div>`;
  setBars($("main"));
  $("back").addEventListener("click", (e) => { e.preventDefault(); go("routers"); });
  document.querySelectorAll("[data-rtab]").forEach((b) => b.addEventListener("click", () => { rView.rtab = b.dataset.rtab; router(d.id); }));
  bindPending();
  $("rIdentSet")?.addEventListener("click", async () => {
    const v = $("rIdent").value.trim();
    if (!v || v === d.identity) { $("mStatus").textContent = "Type the new identity first."; $("mStatus").className = "status err"; return; }
    $("rIdentSet").disabled = true;
    try { await post(`/api/devices/${d.id}/identity`, { identity: v }); router(d.id); }
    catch (err) { $("rIdentSet").disabled = false; $("mStatus").textContent = err.message; $("mStatus").className = "status err"; }
  });
  $("rSave")?.addEventListener("click", async () => {
    try { await post(`/api/devices/${d.id}/rename`, { name: $("rName").value, site: $("rSite").value }); router(d.id); }
    catch (err) { $("mStatus").textContent = err.message; $("mStatus").className = "status err"; }
  });
  if ($("rOrg")) {
    api("/api/orgs").then((orgs) => {
      $("rOrg").innerHTML = orgs.map((o) => `<option value="${o.id}" ${o.id === d.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("");
    }).catch(() => {});
    $("rOrg").addEventListener("change", () => { $("rMove").disabled = +$("rOrg").value === d.org_id; });
    $("rMove").addEventListener("click", async () => {
      const name = $("rOrg").selectedOptions[0].textContent;
      if ($("rMove").dataset.confirm !== "1") { $("rMove").dataset.confirm = "1"; $("rMove").textContent = `Click again to move to ${name}`; return; }
      try { await post(`/api/devices/${d.id}/move`, { org_id: $("rOrg").value }); router(d.id); }
      catch (err) { $("mStatus").textContent = err.message; $("mStatus").className = "status err"; $("rMove").dataset.confirm = ""; $("rMove").textContent = "Move to this client"; }
    });
  }
  $("remove")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to remove"; return; }
    try { await post(`/api/devices/${d.id}/delete`); go("routers"); } catch (err) { $("mStatus").textContent = err.message; $("mStatus").className = "status err"; }
  });
  if (d.state !== "adopted") return;
  $("sideBackup")?.addEventListener("click", () => {   // opens the Backups tab and starts one there
    if ($("bkNow")) return $("bkNow").click();
    rView.rtab = "backups";
    rView.backupNow = true;
    router(d.id);
  });
  $("sideScript")?.addEventListener("click", () => runScriptOn(d));
  $("sideDiag")?.addEventListener("click", () => diagBundle(d));
  $("sideReboot")?.addEventListener("click", async (e) => {
    if (!confirm(`Reboot ${d.name}? It will drop off the network for about a minute while it restarts.`)) return;
    const b = e.currentTarget; b.disabled = true; b.textContent = "Rebooting…";
    try { await post(`/api/devices/${d.id}/reboot`); b.textContent = "Reboot sent"; }
    catch (err) { alert(err.message); b.disabled = false; b.textContent = "Reboot router"; }
  });
  $("rUpgrade")?.addEventListener("click", () => upgradeDialog([d], () => router(d.id)));
  $("rCheckUpd")?.addEventListener("click", async (e) => {
    const b = e.currentTarget; b.disabled = true; b.textContent = "Checking…";
    try { await post("/api/upgrades/check", { device_ids: [d.id] }); router(d.id); }   // re-asks MikroTik, then redraws with the fresh result
    catch (err) { b.disabled = false; b.textContent = "Check for updates now"; const n = b.closest(".up-recheck"); if (n) n.insertAdjacentHTML("beforeend", ` <span class="status err">${esc(err.message)}</span>`); }
  });
  $("rUpCancel")?.addEventListener("click", async () => { await post(`/api/upgrades/${d.upgrade.id}/cancel`); router(d.id); });
  if ($("bkCard")) loadBackups(d).then(() => { if (rView.backupNow) { rView.backupNow = false; $("bkNow")?.click(); } });
  if ($("dhcpCard")) loadDhcp(d);
  if ($("cdnsCard")) loadCloudDns(d);
  if ($("cdnsSideVal")) loadCloudSide(d);
  if ($("queuesCard")) loadQueues(d);
  if ($("hsCard")) loadHotspot(d);
  if ($("uptimeCard")) loadUptime(d);
  if ($("consoleCard")) consoleTab(d);
  if ($("wlCard")) loadWireless(d);
  if ($("rLogFwd") || $("rLogSetup")) logForwarding(d);
  if ($("rLogs")) logViewer($("rLogs"), { device_id: d.id });
  if ($("ptRoot")) portsTab(d);
  if ($("mSave")) {
    api("/api/devices").then((all) => { $("mTagList").innerHTML = [...new Set(all.flatMap((x) => x.tags || []))].map((t) => `<option value="${esc(t)}">`).join(""); }).catch(() => {});
    $("mSave").addEventListener("click", async () => {
      try {
        await post(`/api/devices/${d.id}/meta`, { tags: $("mTags").value.split(",").map((x) => x.trim()).filter(Boolean), notes: $("mNotes").value, kind: $("mKind").value, ping_target: $("mPing").value.trim() });
        refreshNavCounts();
        router(d.id);
      } catch (e) { $("mMetaStatus").textContent = e.message; $("mMetaStatus").className = "status err"; }
    });
  }
  $("ispSave")?.addEventListener("click", async () => {
    const ifaces = [...document.querySelectorAll("[data-isp]:checked")].map((c) => c.dataset.isp);
    try { await post(`/api/devices/${d.id}/isp`, { ifaces: $("ispAuto").checked ? [] : ifaces }); $("ispStatus").textContent = "Saved - shown after the next poll (about a minute)."; $("ispStatus").className = "status ok"; }
    catch (e) { $("ispStatus").textContent = e.message; $("ispStatus").className = "status err"; }
  });
  $("ispAuto")?.addEventListener("change", (e) => document.querySelectorAll("[data-isp]").forEach((c) => { c.disabled = e.target.checked; }));
  if ($("topoCard")) loadTopology(d);
  if ($("fwCard")) loadFirewall(d);
  if ($("raRoot")) raTab(d);
  const mg = async (on) => {
    const b = $(on ? "mgHttps" : "mgHttp");
    b.disabled = true; $("mgSt").textContent = on ? "Backing up, then setting up HTTPS (a new certificate can take a minute)…" : "…"; $("mgSt").className = "status";
    rView.hold = true;
    try { const r = await post(`/api/devices/${d.id}/mgmt-https`, { on }); rView.hold = false; await router(d.id); $("mgSt") && ($("mgSt").textContent = r.message, $("mgSt").className = "status ok"); }
    catch (e) { rView.hold = false; b.disabled = false; $("mgSt").textContent = e.message; $("mgSt").className = "status err"; }
  };
  $("mgHttps")?.addEventListener("click", () => mg(true));
  $("tlsTrust")?.addEventListener("click", async (e) => {
    if (!confirm("Trust this new certificate for this router from now on?")) return;
    e.target.disabled = true;
    try { await post(`/api/devices/${d.id}/tls-trust`, { fp: e.target.dataset.fp }); router(d.id); }
    catch (err) { e.target.disabled = false; $("tlsSt").textContent = err.message; $("tlsSt").className = "status small err"; }
  });
  $("mgHttp")?.addEventListener("click", () => mg(false));
  if ($("rvRoot")) rvTab(d).catch(() => {});
  if ($("rtRoot")) routingTab(d).catch(() => {});
  if ($("snmpRoot")) snmpTab(d).catch((e) => { if ($("snmpRoot")) $("snmpRoot").innerHTML = `<div class="card"><h2>SNMP</h2><p class="status err">${esc(e.message)}</p></div>`; });
  if ($("ckRoot")) routerChecks(d).catch(() => {});
  if ($("flRoot")) flowsTab(d).catch((e) => { if ($("flRoot")) $("flRoot").innerHTML = `<div class="card"><h2>Flows</h2><p class="status err">${esc(e.message)}</p></div>`; });
  if ($("wbBox")) loadWinbox(d);
  loadLocation(d);
  api(`/api/devices/${d.id}/series?range=1h`).then((s) => sparkline($("spark"), s.traffic)).catch(() => {});
  if (tab !== "overview") return;
  const load = async () => {
    const s = await api(`/api/devices/${d.id}/series?range=${rView.range}&iface=${encodeURIComponent(rView.iface)}`);
    const sel = $("cIface");
    if (sel && sel.options.length === 1) {
      sel.insertAdjacentHTML("beforeend", s.interfaces.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join(""));
      sel.value = rView.iface;
    }
    activityChart($("act"), s, rView);
    healthStrip(s, d, memPct, diskPct);
    if ($("hwCard")) hwCard(d);
  };
  $("cIface").addEventListener("change", (e) => { rView.iface = e.target.value; load(); });
  $("cLat").addEventListener("change", (e) => { rView.latency = e.target.checked; load(); });
  $("cLoss").addEventListener("change", (e) => { rView.loss = e.target.checked; load(); });
  document.querySelectorAll("[data-range]").forEach((b) => b.addEventListener("click", () => {
    rView.range = b.dataset.range;
    document.querySelectorAll("[data-range]").forEach((x) => x.classList.toggle("on", x === b));
    load();
  }));
  await load();
}

// Wireless tab: radios (legacy wireless, wifi, 60 GHz), point-to-point link quality and AP client lists, read live every 10 s
const isRadio = (i) => /^(wlan|wifi|w60g|wireless|wifiwave2)/i.test(i.type || "") || /60g/i.test(i.type || "") || /^(wlan|wifi|w60g)/i.test(i.name || "");
const wlView = { q: "", sort: "weak", live: true, token: 0 };
const wlTone = { good: "ok", warn: "warn", bad: "err" };
function wlSig(dbm) {   // received signal (dBm) -> [word, tone]
  if (dbm == null) return ["", ""];
  return dbm >= -60 ? ["Excellent", "good"] : dbm >= -70 ? ["Good", "good"] : dbm >= -78 ? ["Fair", "warn"] : ["Poor", "bad"];
}
const wlPct = (q) => (q == null ? ["", ""] : q >= 80 ? ["Excellent", "good"] : q >= 60 ? ["Good", "good"] : q >= 40 ? ["Fair", "warn"] : ["Poor", "bad"]);
const wlRange = (v, good, ok) => (v == null ? "" : v >= good ? "good" : v >= ok ? "warn" : "bad");
function wlMode(r) {
  const m = r.mode || "";
  if (m === "ap-bridge" || (r.kind === "wifi" && m === "ap")) return "Access point";
  if (m === "bridge") return "Point-to-point (AP end)";
  if (m.startsWith("station")) return "Station";
  return m || "—";
}
const wlIsLink = (r, peers) => r.mode === "bridge" || (r.mode || "").startsWith("station") || (r.kind === "w60g" && r.mode !== "ap-bridge" && peers.length <= 1);
const wlRate = (s) => /^\d{4,}$/.test(String(s || "")) ? bpsShort(+s).replace(/([GMk])$/, " $1bps").replace(/^(\d+(\.\d)?)$/, "$1 bps")   // plain bits/s (60 GHz)
  : String(s || "").replace(/-\d+MHz.*$/, "").replace(/Mbps$/, " Mbps").replace(/Gbps$/, " Gbps");
const wlPeer = (p) => p.device_id ? `<a href="#router/${p.device_id}">${esc(p.device_name)}</a>` : p.name ? esc(p.name) : "";

async function loadWireless(d) {
  let token = ++wlView.token;
  const alive = () => token === wlView.token && $("wlCard") && rView.rtab === "wireless";
  $("wlSort").value = wlView.sort;
  let last = null;
  const draw = () => {
    if (!last || !$("wlBody")) return;
    const q = wlView.q.toLowerCase();
    const anyAp = last.radios.some((r) => !wlIsLink(r, last.peers.filter((p) => p.interface === r.name)));
    $("wlQ").classList.toggle("hidden", !anyAp);
    $("wlSort").classList.toggle("hidden", !anyAp);
    $("wlBody").innerHTML = last.radios.length ? last.radios.map((r) => {
      const peers = last.peers.filter((p) => p.interface === r.name);
      const facts = [r.ssid && `SSID <b>${esc(r.ssid)}</b>`, r.band && esc(r.band), (r.channel || r.frequency) && `<span class="mono">${esc(r.channel || `${r.frequency} MHz`)}</span>`,
        r.width && `width ${esc(r.width)}`, r.protocol && esc(r.protocol.toUpperCase()), r.noise != null && `noise ${r.noise} dBm`,
        r.ccq != null && `CCQ ${r.ccq}%`, r.tx_power && `TX power ${esc(String(r.tx_power).replace(/dBm$/, ""))} dBm`].filter(Boolean).join(" · ");
      const head = `<div class="row"><h2 class="mono">${esc(r.name)}</h2><span class="pill">${esc(wlMode(r))}</span>
        ${r.disabled ? `<span class="pill">disabled</span>` : r.running ? (r.status ? `<span class="small muted">${esc(r.status)}</span>` : "") : `<span class="status err">not running</span>`}
        ${r.master ? `<span class="small muted">virtual AP on ${esc(r.master)}</span>` : ""}</div>${facts ? `<p class="small muted wl-facts">${facts}</p>` : ""}`;
      if (wlIsLink(r, peers)) {
        const p = peers[0];
        if (!p) return `<div class="card">${head}<p class="status err">Not connected${r.mode.startsWith("station") ? " - searching for its access point" : " - no station connected"}.</p></div>`;
        const [sw, st] = r.kind === "w60g" && p.quality != null ? wlPct(p.quality) : wlSig(p.signal);
        const [rw, rt] = wlSig(p.remote_signal);
        const cells = [
          ["Signal", r.kind === "w60g" && p.quality != null ? `${p.quality}%` : p.signal != null ? `${p.signal} dBm` : "—", st, sw],
          ...(p.remote_signal != null ? [["Remote end hears", `${p.remote_signal} dBm`, rt, rw]] : []),
          ...(p.snr != null ? [["Signal / noise", `${p.snr} dB`, wlRange(p.snr, 30, 20), ""]] : []),
          ...(p.ccq != null ? [["CCQ", `${p.ccq}%`, wlRange(p.ccq, 80, 60), ""]] : []),
          ["TX rate", wlRate(p.tx_rate) || "—", "", p.mcs ? `MCS ${esc(p.mcs)}` : ""],
          ...(p.rx_rate ? [["RX rate", wlRate(p.rx_rate), "", ""]] : []),
          ...(p.distance ? [["Distance", `${esc(p.distance)}${/^[\d.]+$/.test(p.distance) ? (r.kind === "w60g" ? " m" : " km") : ""}`, "", ""]] : []),
          ...(p.uptime ? [["Link up", uptime(p.uptime, true), "", ""]] : [])];
        return `<div class="card">${head}<div class="health">${cells.map(([k, v, c, sub]) => `<div class="hcell ${c}"><div class="hv">${v}</div>
            <div class="hl">${k}${sub ? ` · ${sub}` : ""}</div></div>`).join("")}</div>
          <p class="small">Connected to <b>${wlPeer(p) || "(no name)"}</b>${p.device_id ? ` <span class="muted">(in TikManager)</span>` : ""}${p.ip ? ` · <span class="mono">${esc(p.ip)}</span>` : ""} · <span class="mono">${esc(p.mac)}</span>
            ${p.version ? ` · RouterOS ${esc(p.version)}` : ""}${p.tx_bytes != null ? ` · ${bytes(p.tx_bytes)} sent, ${bytes(p.rx_bytes)} received` : ""}</p></div>`;
      }
      // access point: its clients
      const shown = peers.filter((p) => !q || `${p.name} ${p.ip} ${p.mac} ${p.comment}`.toLowerCase().includes(q))
        .sort((a, b) => wlView.sort === "name" ? String(a.name || a.mac).localeCompare(String(b.name || b.mac), undefined, { numeric: true })
          : ((a.signal ?? 0) - (b.signal ?? 0)) * (wlView.sort === "weak" ? 1 : -1));
      const sigs = peers.map((p) => p.signal).filter((v) => v != null);
      const avg = sigs.length ? Math.round(sigs.reduce((x, y) => x + y, 0) / sigs.length) : null;
      const weak = sigs.filter((v) => v < -78).length;
      const has = (k) => peers.some((p) => p[k] != null && p[k] !== "");
      const col = { snr: has("snr"), ccq: has("ccq"), dist: has("distance"), band: has("band"), ver: has("version") };
      return `<div class="card">${head}
        <p class="small">${peers.length} client${peers.length === 1 ? "" : "s"}${avg != null ? ` · average signal <b class="status ${wlTone[wlSig(avg)[1]]}">${avg} dBm</b>` : ""}${weak ? ` · <span class="status warn">${weak} weak (below -78 dBm)</span>` : ""}</p>
        ${shown.length ? `<div class="table-wrap"><table><thead><tr><th>Client</th><th>IP</th><th>Signal</th>${col.snr ? "<th>SNR</th>" : ""}${col.ccq ? "<th>CCQ</th>" : ""}
          <th>TX / RX rate</th>${col.band ? "<th>Band</th>" : ""}${col.dist ? "<th>Distance</th>" : ""}<th>Connected</th><th>Traffic (to / from)</th>${col.ver ? "<th>RouterOS</th>" : ""}</tr></thead><tbody>
          ${shown.map((p) => { const [w, t] = wlSig(p.signal); const pct = p.signal == null ? 0 : Math.max(4, Math.min(100, Math.round((p.signal + 95) * 100 / 55)));
            return `<tr><td>${wlPeer(p) || `<span class="muted">—</span>`}<div class="small muted mono">${esc(p.mac)}</div></td><td class="mono small">${esc(p.ip || "")}</td>
              <td class="nowrap"><div class="row wl-sig"><div class="bar"><i data-pct="${pct}" class="${t === "bad" ? "hot" : t === "warn" ? "warm" : ""}"></i></div>
                <span class="status ${wlTone[t] || ""}">${p.signal ?? "—"}</span></div><div class="small muted">${p.quality != null ? `${p.quality}% · ${wlPct(p.quality)[0]}` : w}${p.remote_signal != null ? ` · remote ${p.remote_signal}` : ""}${p.mcs ? ` · MCS ${esc(p.mcs)}` : ""}</div></td>
              ${col.snr ? `<td class="status ${wlTone[wlRange(p.snr, 30, 20)] || ""}">${p.snr ?? ""}</td>` : ""}${col.ccq ? `<td class="status ${wlTone[wlRange(p.ccq, 80, 60)] || ""}">${p.ccq != null ? `${p.ccq}%` : ""}</td>` : ""}
              <td class="small nowrap">${esc(wlRate(p.tx_rate))} / ${esc(wlRate(p.rx_rate))}</td>${col.band ? `<td class="small">${esc(p.band || "")}</td>` : ""}
              ${col.dist ? `<td class="small">${p.distance ? `${esc(p.distance)}${/^[\d.]+$/.test(p.distance) ? (r.kind === "w60g" ? " m" : " km") : ""}` : ""}</td>` : ""}<td class="small nowrap">${esc(p.uptime ? uptime(p.uptime, true) : "")}</td>
              <td class="small nowrap">${p.tx_bytes != null ? `${bytes(p.tx_bytes)} / ${bytes(p.rx_bytes)}` : ""}</td>${col.ver ? `<td class="small">${esc(p.version || "")}</td>` : ""}</tr>`; }).join("")}
          </tbody></table></div>` : `<p class="muted small">${peers.length ? "No clients match." : "No clients connected."}</p>`}</div>`;
    }).join("") : `<div class="card"><p class="muted">No radios found on this router.${last.types && last.types.length ? ` Its interface types: <span class="mono">${esc(last.types.join(", "))}</span>.` : ""}</p></div>`;
    setBars($("wlBody"));
  };
  const tick = async () => {
    if (!alive()) return;
    try {
      last = await api(`/api/devices/${d.id}/wireless`);
      if (!alive()) return;
      $("wlAt").textContent = `Read live from the router at ${new Date(last.read_at * 1000).toLocaleTimeString()}${wlView.live ? " - updates every 10 seconds" : " - paused"}.`;
      $("wlAt").className = "small muted";
      draw();
    } catch (e) {
      if (!alive()) return;
      $("wlAt").textContent = e.message;
      $("wlAt").className = "status err small";
    }
    if (wlView.live) setTimeout(() => { if (!document.hidden) tick(); else setTimeout(tick, 10000); }, 10000);
  };
  $("wlQ").addEventListener("input", (e) => { wlView.q = e.target.value; draw(); });
  $("wlSort").addEventListener("change", (e) => { wlView.sort = e.target.value; draw(); });
  $("wlLive").addEventListener("click", () => {
    wlView.live = !wlView.live;
    $("wlLive").textContent = wlView.live ? "Pause" : "Resume";
    $("wlLive").setAttribute("aria-pressed", String(wlView.live));
    if (wlView.live) { token = ++wlView.token; tick(); } else wlView.token++;   // resuming starts a fresh loop; pausing stops the old one
    if (!wlView.live) $("wlAt").textContent = $("wlAt").textContent.replace(" - updates every 10 seconds", " - paused");
  });
  await tick();
}

// DHCP leases (read live from the router when the page opens or on Refresh). The sort is kept in dhcpView so the
// periodic/Refresh re-read (loadDhcp runs again) doesn't throw you back to the default order.
const dhcpView = { q: "", sort: "ip", dir: 1 };
const ipKey = (a) => (a || "").split(".").map((n) => n.padStart(3, "0")).join(".");
const dhcpKey = {   // how each sortable column compares (numbers sort numerically, text alphabetically)
  host: (l) => (l.host || "~").toLowerCase(), ip: (l) => ipKey(l.address), mac: (l) => (l.mac || "").toLowerCase(),
  status: (l) => l.status || "", type: (l) => (l.dynamic ? "dynamic" : "static"),
  last_seen: (l) => (l.last_seen == null ? Infinity : l.last_seen), expires: (l) => (l.expires == null ? Infinity : l.expires),
};
function vrrpCard(d) {
  let rows = [];
  try { rows = JSON.parse(d.vrrp || "[]") || []; } catch (e) { rows = []; }
  if (!rows.length) return "";
  const badge = (v) => v.invalid ? `<span class="pill bad">invalid</span>` : v.disabled ? `<span class="pill">disabled</span>`
    : !v.running ? `<span class="pill bad">down</span>` : v.master ? `<span class="pill ok">master</span>` : v.backup ? `<span class="pill">backup</span>` : `<span class="pill">up</span>`;
  return `<div class="card"><div class="row"><h2>High availability (VRRP)</h2><span class="spacer"></span><span class="small muted">read ${ago(d.vrrp_at)}</span></div>
    <p class="small muted">Virtual Router Redundancy — two routers share a gateway IP; the one with the higher priority is <b>master</b>, the other stands by as <b>backup</b>. An <b>invalid</b> or <b>down</b> instance means the failover isn't protecting this gateway.</p>
    <div class="table-wrap"><table><thead><tr><th>Instance</th><th>Interface</th><th>VRID</th><th>Priority</th><th>Role</th></tr></thead><tbody>
    ${rows.map((v) => `<tr><td>${esc(v.name || "")}</td><td class="mono small">${esc(v.interface || "")}</td><td>${esc(String(v.vrid ?? ""))}</td><td>${v.priority ?? ""}</td><td>${badge(v)}</td></tr>`).join("")}
    </tbody></table></div></div>`;
}

async function loadHotspot(d) {
  let x;
  try { x = await api(`/api/devices/${d.id}/hotspot`); } catch (e) { if ($("hsCard")) $("hsCard").innerHTML = `<h2>Guest access (Hotspot)</h2><p class="status err small">${esc(e.message)}</p>`; return; }
  if (!$("hsCard")) return;
  if (!((x.servers || []).length || x.active_count || x.userman_users)) { $("hsCard").remove(); return; }   // no hotspot / user-manager here
  const a = x.active || [];
  $("hsCard").innerHTML = `<h2>Guest access <span class="small muted">(hotspot)</span></h2>
    <p class="small muted">${x.active_count} guest${x.active_count === 1 ? "" : "s"} connected right now${x.userman_users != null ? ` · ${x.userman_users} User Manager account${x.userman_users === 1 ? "" : "s"}` : ""}.</p>
    ${a.length ? `<div class="table-wrap"><table><thead><tr><th>User</th><th>Address</th><th>MAC</th><th>Uptime</th></tr></thead><tbody>
      ${a.map((g) => `<tr><td>${esc(g.user || "—")}</td><td class="mono small">${esc(g.address || "")}</td><td class="mono small">${esc(g.mac || "")}</td><td class="small nowrap">${esc(g.uptime || "")}</td></tr>`).join("")}
      </tbody></table>${x.active_count > a.length ? `<p class="small muted">Showing ${a.length} of ${x.active_count}.</p>` : ""}</div>` : `<p class="muted small">No guests connected right now.</p>`}`;
}

async function loadQueues(d) {
  let x;
  try { x = await api(`/api/devices/${d.id}/queues`); } catch (e) { if ($("queuesCard")) $("queuesCard").innerHTML = `<h2>Bandwidth (queues)</h2><p class="status err small">${esc(e.message)}</p>`; return; }
  if (!$("queuesCard")) return;
  const q = x.queues || [];
  if (!q.length) { $("queuesCard").innerHTML = `<h2>Bandwidth (queues)</h2><p class="muted small">No simple queues on this router — nothing is bandwidth-limited here.</p>`; return; }
  const lim = (up, down) => up || down ? `${esc(down || "—")} down / ${esc(up || "—")} up` : `<span class="muted">no limit</span>`;
  $("queuesCard").innerHTML = `<h2>Bandwidth (queues) <span class="small muted">(${q.length})</span></h2>
    <p class="small muted">Simple queues on this router — per-target upload / download limits, with the current rate.</p>
    <div class="table-wrap"><table><thead><tr><th>Queue</th><th>Target</th><th>Limit</th><th>Now</th></tr></thead><tbody>
    ${q.map((r) => `<tr class="${r.disabled ? "muted" : ""}"><td>${esc(r.name)}${r.disabled ? ` <span class="pill">disabled</span>` : ""}${r.comment ? `<div class="muted small">${esc(r.comment)}</div>` : ""}</td>
      <td class="mono small">${esc(r.target)}</td><td class="small">${lim(r.up_limit, r.down_limit)}</td>
      <td class="small nowrap">${r.down_rate || r.up_rate ? `${esc(r.down_rate || "0")} / ${esc(r.up_rate || "0")}` : ""}</td></tr>`).join("")}
    </tbody></table></div>`;
}

// Fills the "Cloud URL" row in the device sidebar - the router's permanent <serial>.sn.mynetname.net name (read live).
async function loadCloudSide(d) {
  const el = $("cdnsSideVal");
  if (!el) return;
  let x;
  try { x = await api(`/api/devices/${d.id}/cloud-dns`); } catch { el.closest(".kv")?.remove(); return; }   // offline / no access
  if (!$("cdnsSideVal")) return;
  if (x.dns_name) {
    el.className = "mono";
    el.innerHTML = `${esc(x.dns_name)}${x.ddns_enabled ? "" : ` <span class="pill">off</span>`}`;
  } else if (canWrite()) {   // DDNS not set up - let a tech turn it on from here
    el.className = "";
    el.innerHTML = `<span class="muted">off</span> · <button class="linkish" type="button" id="cdnsEnable">Turn on</button>`;
    $("cdnsEnable")?.addEventListener("click", async (ev) => {
      const b = ev.currentTarget; b.disabled = true; b.textContent = "Turning on…";
      try {
        const r = await post(`/api/devices/${d.id}/cloud-enable`, {});
        if (!$("cdnsSideVal")) return;
        if (r.dns_name) { el.className = "mono"; el.innerHTML = esc(r.dns_name); }
        else { el.className = ""; el.innerHTML = `<span class="muted">on — the router is getting its name…</span>`; }
      } catch (e2) { b.disabled = false; b.textContent = "Turn on"; el.insertAdjacentHTML("beforeend", ` <span class="status err small">${esc(e2.message)}</span>`); }
    });
  } else {
    el.closest(".kv")?.remove();   // MikroTik Cloud DDNS not set up and the viewer can't change it
  }
}

async function loadCloudDns(d) {
  let x;
  try { x = await api(`/api/devices/${d.id}/cloud-dns`); } catch (e) { if ($("cdnsCard")) $("cdnsCard").innerHTML = `<h2>Cloud &amp; DNS</h2><p class="status err small">${esc(e.message)}</p>`; return; }
  if (!$("cdnsCard")) return;
  const row = (k, v) => v ? `<div class="kv"><span>${k}</span><span>${v}</span></div>` : "";
  $("cdnsCard").innerHTML = `<h2>Cloud &amp; DNS</h2>
    <p class="small muted">MikroTik Cloud (dynamic DNS and Back To Home) and the router's DNS settings.</p>
    <div class="grid2">
      ${row("DDNS name", x.dns_name ? `<span class="mono">${esc(x.dns_name)}</span> ${x.ddns_enabled ? `<span class="pill ok">on</span>` : `<span class="pill">off</span>`}` : (x.ddns_enabled ? `<span class="pill ok">on</span>` : `<span class="muted">off</span>${canWrite() ? ` · <button class="linkish" type="button" id="cdnsCardEnable" title="Turn on MikroTik Cloud DDNS so the router gets a permanent name">Turn on</button>` : ""}`))}
      ${row("Public address", x.public_address ? `<span class="mono">${esc(x.public_address)}</span>` : "")}
      ${row("Back To Home", x.bth_users && x.bth_users.length ? `<span class="pill ok">${x.bth_users.length} user${x.bth_users.length > 1 ? "s" : ""}</span> <span class="muted small">${x.bth_users.map((u) => esc(u.name)).join(", ")}</span>` : `<span class="muted">none</span>`)}
      ${row("DNS servers", x.dns_servers ? `<span class="mono">${esc(x.dns_servers)}</span>${x.dns_dynamic ? ` <span class="muted small">+ ${esc(x.dns_dynamic)} (dynamic)</span>` : ""}` : (x.dns_dynamic ? `<span class="mono">${esc(x.dns_dynamic)}</span> <span class="muted small">(dynamic)</span>` : ""))}
      ${row("DNS cache used", x.cache_used ? esc(x.cache_used) : "")}
      ${row("Answers DNS for the LAN", x.allow_remote ? `<span class="pill warn">yes</span> <span class="muted small">reachable from the network</span>` : `<span class="muted">no</span>`)}
    </div>`;
  $("cdnsCardEnable")?.addEventListener("click", async (ev) => {
    const b = ev.currentTarget; b.disabled = true; b.textContent = "Turning on…";
    try { await post(`/api/devices/${d.id}/cloud-enable`, {}); loadCloudDns(d); if ($("cdnsSideVal")) loadCloudSide(d); }
    catch (e) { b.disabled = false; b.textContent = "Turn on"; b.insertAdjacentHTML("afterend", ` <span class="status err small">${esc(e.message)}</span>`); }
  });
}

async function loadDhcp(d) {
  let x;
  try { x = await api(`/api/devices/${d.id}/dhcp`); }
  catch (e) { if ($("dhcpBody")) $("dhcpBody").innerHTML = `<p class="status err small">${esc(e.message)}</p>`; return; }
  if (!$("dhcpBody")) return;
  const since = (s) => (s == null ? "" : s < 90 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`);
  const dur = (s) => (s == null ? "—" : s <= 0 ? "expired" : s < 90 ? "< 1 min" : s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} d`);
  const expCls = (s, dyn) => (!dyn || s == null ? "" : s <= 0 ? " c-bad" : s < 300 ? " c-bad" : s < 1800 ? " c-warn" : "");   // lease expiry urgency colour
  const write = canWrite();
  const all = x.leases.slice();
  const draw = () => {
    const q = dhcpView.q.toLowerCase();
    const key = dhcpKey[dhcpView.sort] || dhcpKey.ip;
    const rows = all.filter((l) => !q || `${l.host} ${l.address} ${l.mac} ${l.comment}`.toLowerCase().includes(q))
      .sort((a, b) => { const ka = key(a), kb = key(b); const c = typeof ka === "number" ? ka - kb : String(ka).localeCompare(String(kb)); return (c || ipKey(a.address).localeCompare(ipKey(b.address))) * dhcpView.dir; });
    const bound = all.filter((l) => l.status === "bound").length;
    const th = (k, label, cls = "") => `<th class="dhcp-sort${cls ? " " + cls : ""}${dhcpView.sort === k ? " on" : ""}" data-sort="${k}" role="button" tabindex="0" aria-sort="${dhcpView.sort === k ? (dhcpView.dir > 0 ? "ascending" : "descending") : "none"}">${label}${dhcpView.sort === k ? (dhcpView.dir > 0 ? " ▲" : " ▼") : ""}</th>`;
    $("dhcpBody").innerHTML = `<p class="small muted">${bound} connected (bound) · ${all.length} leases · read ${since(Date.now() / 1000 - x.read_at) || "just now"}</p>
      ${rows.length ? `<div class="table-wrap"><table class="dhcp-tbl"><thead><tr>${th("host", "Host name")}${th("ip", "IP address")}${th("mac", "MAC address")}<th>Network</th>${th("status", "Status")}${th("type", "Type")}${th("last_seen", "Last seen", "nowrap")}${th("expires", "Expires", "nowrap")}<th>Comment</th>${write ? "<th></th>" : ""}</tr></thead><tbody>
      ${rows.map((l) => `<tr class="${l.disabled || l.blocked ? "muted" : ""}"><td class="c-host">${esc(l.host || "—")}</td><td class="mono">${esc(l.address)}</td><td class="mono small">${esc(l.mac)}</td>
        <td class="small">${esc(l.server)}${l.interface ? ` <span class="muted">(${esc(l.interface)})</span>` : ""}</td>
        <td>${l.status === "bound" ? `<span class="dot on"></span><span class="c-ok">bound</span>` : `<span class="dot off"></span>${esc(l.status || "—")}`}${l.blocked ? ` <span class="pill">blocked</span>` : ""}${l.disabled ? ` <span class="pill">disabled</span>` : ""}</td>
        <td class="small"><span class="lease-type ${l.dynamic ? "dynamic" : "static"}">${l.dynamic ? "dynamic" : "static"}</span></td><td class="small nowrap">${since(l.last_seen)}</td><td class="small nowrap${expCls(l.expires, l.dynamic)}">${l.dynamic ? dur(l.expires) : "—"}</td><td class="small">${write && l.id ? `<button class="linkish" type="button" data-editcomment="${esc(String(l.id))}" data-comment="${esc(l.comment || "")}" title="Edit the comment on this lease">${l.comment ? esc(l.comment) : `<span class="muted">＋ comment</span>`}</button>` : `<span class="muted">${esc(l.comment)}</span>`}</td>
        ${write ? `<td class="nowrap">${l.dynamic && l.id ? `<button class="btn small" type="button" data-makestatic="${esc(String(l.id))}" title="Reserve this IP for this device - converts the dynamic lease to a static one on the router">Make static</button>` : ""}</td>` : ""}</tr>`).join("")}
      </tbody></table></div>` : `<p class="muted small">${all.length ? "Nothing matches." : "This router has no DHCP leases (no DHCP server, or nothing connected)."}</p>`}`;
  };
  $("dhcpQ").value = dhcpView.q;
  $("dhcpQ").oninput = (e) => { dhcpView.q = e.target.value; draw(); };
  $("dhcpRefresh").onclick = () => { $("dhcpBody").innerHTML = `<p class="muted small">Reading leases...</p>`; loadDhcp(d); };
  $("dhcpBody").onclick = async (e) => {   // delegated: header sort + Make static (dhcpBody persists across draws)
    const h = e.target.closest("[data-sort]");
    if (h) { const k = h.dataset.sort; if (dhcpView.sort === k) dhcpView.dir *= -1; else { dhcpView.sort = k; dhcpView.dir = 1; } return draw(); }
    const ms = e.target.closest("[data-makestatic]");
    if (ms) {
      ms.disabled = true; ms.textContent = "Working…";
      try { await post(`/api/devices/${d.id}/dhcp/make-static`, { id: ms.dataset.makestatic }); loadDhcp(d); }
      catch (err) { ms.disabled = false; ms.textContent = "Make static"; alert(err.message); }
      return;
    }
    const ec = e.target.closest("[data-editcomment]");
    if (ec) {   // a modal, so the live re-read of leases can't wipe a half-typed comment
      const id = ec.dataset.editcomment, cur = ec.dataset.comment || "";
      dialog(`<h2>Lease comment</h2>
        <label class="field">Comment <input id="dhCmt" maxlength="200" value="${esc(cur)}" spellcheck="false" placeholder="e.g. Jenn's laptop, or Reserved for printer"></label>
        <div class="actions"><button class="btn primary" type="button" id="dhCmtSave">Save</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="dhCmtMsg"></span></div>`);
      $("dhCmt").focus();
      const save = async () => {
        $("dhCmtSave").disabled = true; $("dhCmtMsg").textContent = "Saving…"; $("dhCmtMsg").className = "status";
        try { await post(`/api/devices/${d.id}/dhcp/comment`, { id, comment: $("dhCmt").value }); $("dlg").close(); loadDhcp(d); }
        catch (err) { $("dhCmtSave").disabled = false; $("dhCmtMsg").textContent = err.message; $("dhCmtMsg").className = "status err"; }
      };
      $("dhCmtSave").onclick = save;
      $("dhCmt").onkeydown = (ev) => { if (ev.key === "Enter") { ev.preventDefault(); save(); } };
    }
  };
  $("dhcpBody").onkeydown = (e) => { const h = e.target.closest && e.target.closest("[data-sort]"); if (h && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); h.click(); } };
  draw();
}

// Upgrade status / button in the router page's side panel (technicians)
// --- Winbox through TikManager (winbox.py): an address-locked, time-limited port relayed over the router's tunnel ----
async function loadWinbox(d) {
  const el = $("wbBox");
  if (!el) return;
  let w;
  try { w = await api(`/api/devices/${d.id}/winbox`); } catch (e) { el.innerHTML = `<div class="row small"><b>Winbox</b></div><p class="small status err">${esc(e.message)}</p>`; return; }
  if (!$("wbBox")) return;
  const s = w.sessions.find((x) => x.mine) || w.sessions[0];
  const svc = w.service;
  const left = (x) => Math.max(0, Math.round((x.expires - Date.now() / 1000) / 60));
  let body;
  if (s && s.mine) {
    body = `<p class="small">In Winbox, <b>Connect To</b>:</p>
      <div class="wb-addr"><span class="mono wb-host" data-copy>${esc(w.host).replace(/\./g, ".<wbr>")}<wbr>:${s.port}</span><button class="btn" type="button" data-copybtn>Copy</button></div>
      <p class="small">Login <span class="small muted">(${s.group === "read" ? "read-only - you can look, not change" : "full"}; only for this session)</span>:</p>
      <div class="wb-addr"><span class="mono" data-copy>${esc(s.router_user)}</span><button class="btn" type="button" data-copybtn>Copy</button></div>
      <div class="wb-addr"><span class="mono wb-secret" id="wbPass" aria-label="Password (hidden)">••••••••••••••••</span>
        <button class="btn" type="button" id="wbPassShow" aria-pressed="false">Show</button><button class="btn" type="button" id="wbPassCopy">Copy</button></div>
      <p class="small muted">Open to <span class="mono">${esc(s.allow_ip)}</span> only · closes in ${left(s)} min (or after 10 min without traffic) ·
        ${s.conns ? `${s.conns} connection${s.conns === 1 ? "" : "s"}, ${bytes(s.bytes)}` : "not connected yet"}. The login is deleted when the session
        ends and a backup records what changed.</p>
      <div class="row"><button class="btn" type="button" id="wbExtend">Extend 30 min</button><button class="btn" type="button" id="wbClose">Close</button></div>`;
  } else if (!svc) {
    body = `<p class="small muted">${esc(w.error || "The router must be online to open Winbox.")}</p>`;
  } else if (svc.disabled) {
    body = `<p class="small">Winbox is turned off on this router.</p>
      ${w.can_fix ? `<button class="btn" type="button" id="wbEnable">Turn on for TikManager only</button>` : `<p class="small muted">${isTech() ? "A technician with write access" : "Your IT provider"} can turn it on for TikManager.</p>`}
      <p class="small muted">Turns Winbox on, reachable only from TikManager's tunnel address (${esc(w.tunnel_ip)}) - not from the internet or the LAN.</p>`;
  } else if (!w.reachable) {
    body = `<p class="small">Winbox only accepts <span class="mono">${esc(svc.address)}</span>, so TikManager can't reach it.</p>
      ${w.can_fix ? `<button class="btn" type="button" id="wbFix">Allow TikManager's tunnel address</button>` : `<p class="small muted">${isTech() ? "A technician with write access" : "Your IT provider"} can allow it.</p>`}
      <p class="small muted">Adds ${esc(w.tunnel_ip)}/32 to Winbox's "Available From" - nothing else changes.</p>`;
  } else {
    body = `<p class="small muted">Opens a port on TikManager, relayed to this router's Winbox over its tunnel - no Winbox port on the router's internet side.
        Only your address can use it, for 30 minutes, with a ${w.group === "read" ? "read-only" : "full"} router login made just for the session.</p>
      <label class="field small">Your public address <input id="wbIp" value="${esc(w.your_ip)}" spellcheck="false"></label>
      <button class="btn primary" type="button" id="wbOpen">Open Winbox</button>
      ${s ? `<p class="small muted">${esc(s.user)} has a session open to this router.</p>` : ""}`;
  }
  el.innerHTML = `<div class="row small"><b>Winbox</b><span class="spacer"></span>${s && s.mine ? `<span class="pill up-done">open</span>` : ""}</div>${body}<p class="small status" id="wbStatus"></p>`;
  const say = (m, c = "err") => { $("wbStatus").textContent = m; $("wbStatus").className = `small status ${c}`; };
  const act = async (url, body) => { try { await post(url, body || {}); rView.hold = false; loadWinbox(d); } catch (e) { say(e.message); } };
  $("wbOpen")?.addEventListener("click", () => act(`/api/devices/${d.id}/winbox/open`, { allow_ip: $("wbIp").value.trim() }));
  $("wbFix")?.addEventListener("click", () => act(`/api/devices/${d.id}/winbox/fix`));
  $("wbEnable")?.addEventListener("click", () => act(`/api/devices/${d.id}/winbox/enable`));
  $("wbExtend")?.addEventListener("click", () => act(`/api/winbox/${s.port}/extend`));
  $("wbClose")?.addEventListener("click", () => act(`/api/winbox/${s.port}/close`));
  $("wbIp")?.addEventListener("focus", () => { rView.hold = true; });
  // the password stays hidden on the page (and out of its text - screenshots, screen shares); Copy copies it, Show reveals it for 10 s
  let hideTimer;
  $("wbPassCopy")?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(s.password || ""); say("Password copied - paste it into Winbox.", "ok"); }
    catch { say("The browser blocked copying - use Show and type it in."); }
  });
  $("wbPassShow")?.addEventListener("click", () => {
    const shown = $("wbPassShow").getAttribute("aria-pressed") === "true";
    clearTimeout(hideTimer);
    const set = (on) => {
      if (!$("wbPass")) return;
      $("wbPass").textContent = on ? s.password || "" : "••••••••••••••••";
      $("wbPassShow").textContent = on ? "Hide" : "Show";
      $("wbPassShow").setAttribute("aria-pressed", String(on));
    };
    set(!shown);
    if (!shown) hideTimer = setTimeout(() => set(false), 10000);
  });
  el.querySelectorAll("[data-copybtn]").forEach((b) => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(b.previousElementSibling.textContent); say("Copied - paste it into Winbox.", "ok"); }
    catch { say("Select it and copy it (the browser blocked copying)."); }
  }));
}

function upgradeBox(d) {
  const j = d.upgrade, last = d.last_upgrade;
  const avail = hasUpdate(d), fw = fwUpdate(d);
  let html = "";
  if (j) html = `<div class="up-box">${upStatus(j)}${j.status === "scheduled" && canWrite() ? `<button class="btn wide" type="button" id="rUpCancel">Cancel scheduled upgrade</button>` : ""}</div>`;
  else {
    html = `<div class="up-box ${avail || fw ? "avail" : ""}">${avail ? `<b>RouterOS ${esc(d.ros_latest)} is available</b><div class="small muted">${esc(d.ros_channel || "")} channel ·
        <button class="linkish" type="button" data-notes="${esc(d.ros_latest)}">what's new</button></div>${d.sec_target ? `<div class="small status warn">Includes security fixes</div>` : ""}`
      : fw ? `<b>RouterBOARD firmware ${esc(d.fw_upgrade)} is available</b>` : d.ros_latest ? `<span class="small status ok">RouterOS is up to date</span>`
        : d.ros_checked ? `<span class="small status warn">Couldn't get the newest version from MikroTik</span>${d.ros_status ? `<div class="small muted">Router reported: ${esc(d.ros_status)}</div>` : ""}` : `<span class="small muted">Not checked for updates yet</span>`}
      ${canWrite() ? `<button class="btn wide ${avail || fw ? "primary" : ""}" type="button" id="rUpgrade">${avail || fw ? "Upgrade..." : "Upgrade / change channel..."}</button>` : ""}
      ${canWrite() && d.online ? `<div class="row small up-recheck"><button class="linkish" type="button" id="rCheckUpd" title="Ask MikroTik now for the newest version on this router's channel">Check for updates now</button>${d.ros_checked ? `<span class="muted">checked ${ago(d.ros_checked)}</span>` : ""}</div>` : ""}</div>`;
  }
  if (last && !j) html += `<p class="small ${last.status === "failed" ? "status err" : "muted"}">Last upgrade ${ago(last.finished_at)}: ${esc(last.detail || last.status)}</p>`;
  return html;
}

// A scrubbed support bundle the tech can send in instead of a screenshot - no IPs, serials or keys; names one-way hashed.
async function diagBundle(d) {
  let bundle;
  try { bundle = await api(`/api/diag/bundle?device=${d.id}`); }
  catch (e) { return say(`Couldn't build the bundle: ${e.message || e}`, "err"); }
  const text = JSON.stringify(bundle, null, 2);
  const ref = (bundle.devices && bundle.devices[0] && bundle.devices[0].ref) || "device";
  dialog(`<h2>Diagnostics bundle</h2>
    <p class="small muted">Safe to send to support. Router names, serials and keys are replaced with one-way hashes;
      public, WAN and tunnel IPs are dropped; no credentials or config are included. Review it below before you send it.</p>
    <textarea class="diag-text mono" id="diagText" readonly spellcheck="false">${esc(text)}</textarea>
    <div class="actions"><button class="btn primary" type="button" id="diagCopy">Copy</button>
      <button class="btn" type="button" id="diagDl">Download .json</button>
      <span class="spacer"></span><button class="btn" type="button" data-close>Close</button></div>`);
  $("dlg").classList.add("wide");
  $("diagCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); say("Copied - paste it into your email to support.", "ok"); }
    catch { $("diagText").select(); say("Select the text and copy it (the browser blocked copying)."); }
  });
  $("diagDl").addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    a.download = `tikmanager-diag-${ref}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}

// Internet links (ISP / WAN / LTE): up or down, address, since when, which one carries the traffic now
const durShort = (s) => s < 3600 ? `${Math.max(1, Math.round(s / 60))} min` : s < 86400 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} d`;
function ispCard(d) {
  const links = Object.entries(d.isp_state || {});
  if (!links.length) return "";
  const now = Date.now() / 1000;
  return `<div class="card"><div class="row"><h2>Internet links</h2><span class="spacer"></span>
      ${links.some(([, l]) => !l.up) ? `<span class="status warn small">${links.filter(([, l]) => !l.up).length} down</span>` : `<span class="status ok small">all up</span>`}</div>
    <div class="table-wrap"><table><thead><tr><th>Link</th><th>ISP</th><th>Status</th><th>Address</th><th>For</th><th></th></tr></thead><tbody>
    ${links.map(([n, l]) => { const i = (d.isp_info || {})[n]; return `<tr><td><span class="mono">${esc(n)}</span>${l.comment ? ` <span class="muted small">${esc(l.comment)}</span>` : ""}</td>
      <td class="small">${i ? `<a href="#isps">${esc(i.name)}</a>${i.asn ? ` <span class="muted">AS${i.asn}</span>` : ""}${i.stale ? ` <span class="muted">(last seen)</span>` : ""}` : `<span class="muted">—</span>`}</td>
      <td>${l.up ? `<span class="dot on"></span>up` : `<span class="dot off"></span><b class="status err">down</b>`}</td>
      <td class="mono small">${esc(l.addr || "")}</td><td class="small nowrap">${l.since ? durShort(now - l.since) : ""}</td>
      <td>${l.active ? `<span class="pill" title="The default route uses this link now">carrying traffic</span>` : ""}</td></tr>`; }).join("")}</tbody></table></div>
    <p class="small muted">Events and an alert when a link goes down, comes back or changes address. Which interfaces count is set on the Settings tab.</p></div>`;
}
// router page > Flows (pilot, flows.py): conversations through the router from Traffic Flow (IPFIX), like UniFi's Insights > Flows
const flView = { id: null, hours: 24, view: "all", q: "", f: {} };
const FL_FILTERS = [["local", "Client"], ["remote", "Destination"], ["country", "Country"], ["org", "Organisation"], ["port", "Port"], ["proto", "Protocol"], ["dir", "Direction"]];
const flBytes = (n) => n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} KB` : `${n} B`;
// the Flows filter dropdowns: their choices come from what's listed now (plus a value already filtered on)
function flSelects(x) {
  const uniq = (pairs) => [...new Map(pairs.filter(([v]) => v !== "" && v != null)).entries()].sort((a, b) => String(a[1]).localeCompare(String(b[1]), undefined, { numeric: true }));
  const rows = x.rows || [];
  const keep = (k, list) => flView.f[k] && !list.some(([v]) => String(v) === String(flView.f[k])) ? [[flView.f[k], flView.f[k]], ...list] : list;
  return [
    ["local", "Client", keep("local", uniq(rows.map((r) => [r.local, r.local_name ? `${r.local_name} (${r.local})` : r.local])))],
    ["country", "Country", keep("country", uniq(rows.map((r) => [r.country, r.country_name || r.country])))],
    ["port", "Service", keep("port", uniq(rows.filter((r) => r.port).map((r) => [r.port, r.service])))],
    ["dir", "Direction", keep("dir", uniq(rows.map((r) => [r.dir, { out: "Outgoing", in: "Incoming", local: "Local", transit: "Transit" }[r.dir] || r.dir])))],
  ].filter(([, , opts]) => opts.length);
}
async function flowsTab(d) {
  if (flView.id !== d.id) Object.assign(flView, { id: d.id, f: {}, q: "", view: "all" });
  const qs = new URLSearchParams({ hours: flView.hours, view: flView.view, q: flView.q, ...flView.f });
  const x = await api(`/api/devices/${d.id}/flows?${qs}`);
  const root = $("flRoot");
  if (!root) return;
  if (!x.on && !x.rows.length) {
    const small = x.mem_total && x.mem_total < x.min_mem;
    root.innerHTML = `<div class="card"><h2>Flows <span class="pill">pilot</span></h2>
      <p class="small">See who on this network talks to what - each conversation with its destination, country, organisation, service and how much
        went each way, plus what region blocking dropped. Like UniFi's Flows, for MikroTik.</p>
      <p class="small muted">Turning it on sets RouterOS Traffic Flow on this router (a small 4k-entry cache - about 1 MB of memory - and short
        timeouts) and sends the records to TikManager over the tunnel only. It costs the router a little CPU per connection, so try it on bigger
        routers first and watch the CPU on the Overview. Turning it off puts the router's previous Traffic Flow settings back.
        Kept ${7} days in 10-minute summaries.</p>
      <p class="small muted">On a busy or core router, sample: the router then looks at only 1 packet in 10, 100 or 1,000, and TikManager multiplies
        the bytes back up - estimates, but the top talkers and destinations show the same. (Sampling needs RouterOS 7.) If a router sends more than
        TikManager reads, TikManager samples more thinly by itself, and turns Flows off only if even 1 in 1,000 is too much.</p>
      ${small ? `<p class="small status warn">This router has ${Math.round(x.mem_total / 2 ** 20)} MB of memory - Flows is only for routers with 128 MB or more.</p>`
        : canWrite() ? `<div class="actions">${`<select id="flSample" aria-label="How much to record">${[[1, "Every packet - branch routers"], [10, "1 packet in 10"], [100, "1 in 100 - busy routers"], [1000, "1 in 1,000 - core routers"]].map(([n, l]) => `<option value="${n}" ${n === 1 ? "selected" : ""}>${l}</option>`).join("")}</select>`}<button class="btn primary" type="button" id="flOn" ${d.online ? "" : "disabled"}>Turn on Flows</button><span class="status small" id="flMsg"></span></div>` : ""}</div>`;
    $("flOn")?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      try { await post(`/api/devices/${d.id}/flows`, { on: true, sample: +$("flSample").value }); $("flMsg").textContent = "On - the first records arrive within a minute or two."; $("flMsg").className = "status small ok"; setTimeout(() => flowsTab(d).catch(() => {}), 2500); }
      catch (err) { e.target.disabled = false; $("flMsg").textContent = err.message; $("flMsg").className = "status small err"; }
    });
    return;
  }
  const blocked = x.view === "blocked";
  const chip = (k, v, label) => `<button type="button" class="linkish" data-flf="${k}" data-flv="${esc(String(v))}" title="Filter on this">${label}</button>`;
  const top = (title, list, k, fmt) => `<div class="card fl-top"><div class="small muted">${title}</div>${(list || []).length ? (list).map((t) =>
      `<div class="fl-row">${chip(k, t.key, esc(t.label || t.key))}<span class="small muted">${fmt(t)}</span></div>`).join("") : `<div class="small muted">—</div>`}</div>`;
  const ago2 = x.last_seen ? `last record ${ago(x.last_seen)}` : x.on ? "waiting for the first records" : "off";
  const dirs = { out: "↑ out", in: "↓ in", local: "local", transit: "transit", other: "" };
  root.innerHTML = `<div class="fl-layout">
    <aside class="card fl-side">
      <input id="flQ" type="search" placeholder="Search…" value="${esc(flView.q)}" aria-label="Search flows">
      <div class="seg fl-seg" role="group">${[[1, "1h"], [24, "1D"], [168, "1W"]].map(([h, l]) => `<button type="button" data-flh="${h}" class="${flView.hours === h ? "on" : ""}">${l}</button>`).join("")}</div>
      <div class="small muted fl-h">Flows</div>
      ${[["all", "All flows"], ["blocked", "Blocked (region / known bad)"]].map(([k, l]) => `<label class="chk"><input type="radio" name="flView" value="${k}" ${flView.view === k ? "checked" : ""}> ${l}</label>`).join("")}
      <div class="fl-filters">${flSelects(x).map(([k, label, opts]) => `<label class="field fl-sel">${label}<select data-flsel="${k}">
        <option value="">Any</option>${opts.map(([v, l]) => `<option value="${esc(String(v))}" ${String(flView.f[k] ?? "") === String(v) ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label>`).join("")}</div>
      ${Object.keys(flView.f).length ? `<div class="small muted fl-h">Filters</div><div class="rg-chips">${Object.entries(flView.f).map(([k, v]) =>
        `<span class="rg-chip">${esc((FL_FILTERS.find((f) => f[0] === k) || [k, k])[1])}: ${esc(k === "proto" ? ({ 6: "TCP", 17: "UDP", 1: "ICMP" }[v] || v) : v)}<button type="button" class="rg-x" data-flclear="${k}" aria-label="Remove filter">×</button></span>`).join("")}</div>
        <button class="linkish small" type="button" id="flClear">Clear filters</button>` : `<p class="small muted">Pick a filter above, or click any client, destination, country or service in the table.</p>`}
      <div class="fl-h"><a class="btn small" href="/api/devices/${d.id}/flows.csv?${qs}" download>Download CSV</a></div>
      <div class="small muted fl-h">${esc(ago2)}</div>
      ${x.on && x.sample > 1 ? `<div class="small muted">Sampling 1 packet in ${x.sample.toLocaleString()} - bytes are estimates</div>` : ""}
      ${canWrite() && x.on ? `<label class="field fl-sel">Sampling ${`<select id="flSampleOn" aria-label="How much to record">${[[1, "Every packet - branch routers"], [10, "1 packet in 10"], [100, "1 in 100 - busy routers"], [1000, "1 in 1,000 - core routers"]].map(([n, l]) => `<option value="${n}" ${n === x.sample ? "selected" : ""}>${l}</option>`).join("")}</select>`}</label><span class="status small" id="flSampleMsg"></span>
        <button class="linkish small" type="button" id="flOff">Turn Flows off</button>` : ""}
    </aside>
    <div class="fl-main">
      ${blocked ? `<div class="fl-tops">${top("Blocked by country", x.top_country, "country", (t) => `${t.hits} sample${t.hits === 1 ? "" : "s"}`)}</div>
        <p class="small muted">A sample of what region blocking dropped - its log rules record at most a few dropped connections a minute per router.</p>`
      : `<div class="fl-tops">${top("Top destinations", x.top_remote, "remote", (t) => flBytes(t.bytes))}${top("Top clients", x.top_local, "local", (t) => flBytes(t.bytes))}
        ${top("Top countries", x.top_country, "country", (t) => flBytes(t.bytes))}${top("Top organisations", x.top_org, "org", (t) => flBytes(t.bytes))}</div>`}
      <div class="card"><div class="row"><span class="small muted">${x.count.toLocaleString()} conversation${x.count === 1 ? "" : "s"}${blocked ? "" : ` · ${flBytes(x.total || 0)}`}${x.count > x.rows.length ? ` (top ${x.rows.length} shown)` : ""}</span></div>
      ${x.rows.length ? `<div class="table-wrap"><table class="fl-table"><thead><tr><th>Client</th><th>Destination</th><th>Service</th><th>Dir.</th>
          ${blocked ? "<th>Samples</th><th>Action</th>" : "<th>Download</th><th>Upload</th>"}<th>Last</th></tr></thead><tbody>
        ${x.rows.map((r) => `<tr><td>${chip("local", r.local, r.local_name ? `${esc(r.local_name)} <span class="muted small">${esc(r.local)}</span>` : esc(r.local))}</td>
          <td>${chip("remote", r.remote, esc(r.remote))}${r.country ? ` ${chip("country", r.country, `<span class="pill fl-cc" title="${esc(r.country_name)}">${esc(r.country)}</span>`)}` : ""}
            ${r.org ? `<div class="small">${chip("org", r.org, `<span class="muted">${esc(r.org)}</span>`)}</div>` : ""}</td>
          <td class="small">${r.port ? chip("port", r.port, esc(r.service)) : esc(r.service)} <span class="muted">${chip("proto", r.proto, esc(r.proto_name))}</span></td>
          <td class="small nowrap">${r.dir in dirs && r.dir !== "other" ? chip("dir", r.dir, dirs[r.dir]) : ""}</td>
          ${blocked ? `<td>${r.hits}</td><td><span class="pill up-failed" title="${esc(r.action === "Region" ? "Region blocking" : "Known bad networks list")}">Block · ${esc(r.action === "Region" ? "region" : "known bad")}</span></td>` : `<td class="small nowrap">${flBytes(r.down)}</td><td class="small nowrap">${flBytes(r.up)}</td>`}
          <td class="small nowrap">${ago(r.last)}</td></tr>`).join("")}</tbody></table></div>`
        : `<p class="small muted">${x.on && !x.last_seen ? "Nothing yet - records arrive within a minute or two of turning Flows on." : "Nothing matches."}</p>`}</div>
      ${x.fasttrack && !blocked ? `<p class="small status warn">This router uses FastTrack (MikroTik's default firewall), which skips Traffic Flow after the first
        packets of each connection - every conversation is listed, but download and upload are far lower than the real traffic. Turning FastTrack off
        would make them accurate at the cost of much more CPU, so TikManager leaves it alone.</p>` : ""}
      ${x.geo ? "" : `<p class="small muted">Countries and organisations appear once the IPinfo data is downloaded (Security > Blocking > Region blocking).</p>`}
      <p class="small muted">Countries and organisations: IP address data powered by <a href="https://ipinfo.io" target="_blank" rel="noopener">IPinfo</a>.</p>
    </div></div>`;
  const again = () => flowsTab(d).catch(() => {});
  let t;
  $("flQ").addEventListener("input", (e) => { clearTimeout(t); t = setTimeout(() => { flView.q = e.target.value; again().then(() => { const i = $("flQ"); i?.focus(); i?.setSelectionRange(i.value.length, i.value.length); }); }, 400); });
  root.querySelectorAll("[data-flh]").forEach((b) => b.addEventListener("click", () => { flView.hours = +b.dataset.flh; again(); }));
  root.querySelectorAll("[name=flView]").forEach((r) => r.addEventListener("change", () => { flView.view = r.value; again(); }));
  root.querySelectorAll("[data-flf]").forEach((b) => b.addEventListener("click", () => { flView.f[b.dataset.flf] = b.dataset.flv; again(); }));
  root.querySelectorAll("[data-flclear]").forEach((b) => b.addEventListener("click", () => { delete flView.f[b.dataset.flclear]; again(); }));
  root.querySelectorAll("[data-flsel]").forEach((s) => s.addEventListener("change", () => { if (s.value) flView.f[s.dataset.flsel] = s.value; else delete flView.f[s.dataset.flsel]; again(); }));
  $("flClear")?.addEventListener("click", () => { flView.f = {}; again(); });
  $("flSampleOn")?.addEventListener("change", async (e) => {
    e.target.disabled = true;
    try { await post(`/api/devices/${d.id}/flows`, { sample: +e.target.value }); again(); }
    catch (err) { e.target.disabled = false; $("flSampleMsg").textContent = err.message; $("flSampleMsg").className = "status small err"; }
  });
  $("flOff")?.addEventListener("click", async (e) => {
    if (!confirm("Turn Flows off on this router? Its previous Traffic Flow settings are put back; what was collected stays until it ages out.")) return;
    e.target.disabled = true;
    try { await post(`/api/devices/${d.id}/flows`, { on: false }); again(); } catch (err) { alert(err.message); e.target.disabled = false; }
  });
}

// router page > Routing: BGP (monitored every minute) and OSPF, RIP and the route table (read live when the tab opens)
async function routingTab(d) {
  const root = $("rtRoot");
  const x = await api(`/api/devices/${d.id}/routing`);
  if (!$("rtRoot")) return;
  const when = (t) => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
  const kv = (rows, cols) => rows.length ? `<div class="table-wrap"><table><thead><tr>${cols.map(([, l]) => `<th>${l}</th>`).join("")}</tr></thead><tbody>
      ${rows.map((r) => `<tr>${cols.map(([k, , f]) => `<td class="small">${f ? f(r[k], r) : esc(String(r[k] ?? ""))}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : "";
  const off = (v) => String(v) === "true" ? ` <span class="pill up-cancelled">disabled</span>` : "";
  const ospfState = (v) => `${/^full$/i.test(v || "") ? `<span class="dot on"></span>` : `<span class="dot off"></span>`}${esc(v || "?")}`;
  const ospf = x.ospf_instances || [], rip = x.rip_instances || [], rt = x.routes || {};
  const kinds = { connect: "connected", static: "static", bgp: "BGP", ospf: "OSPF", rip: "RIP", dhcp: "DHCP", vpn: "VPN", modem: "modem", copy: "copy", other: "other" };
  root.innerHTML = `<div class="row rt-head"><span class="small muted">${x.error ? `<span class="status err">${esc(x.error)}</span>` : `Read ${when(x.read_at)}`}</span>
      <span class="spacer"></span><button class="btn small" type="button" id="rtRefresh">Refresh</button></div>
    ${bgpCard({ ...d, bgp_state: x.bgp_state, bgp_at: x.bgp_at }) || `<div class="card"><h2>BGP</h2><p class="small muted">No BGP on this router (no enabled BGP
      instance or connection). It's picked up within 15 minutes of being set up.</p></div>`}
    <div class="card"><h2>OSPF</h2>${ospf.length ? `${kv(ospf, [["name", "Instance", (v, r) => esc(v || "") + off(r.disabled)], ["version", "Version"], ["router-id", "Router ID"]])}
        ${kv(x.ospf_areas || [], [["name", "Area", (v, r) => esc(v || "") + off(r.disabled)], ["area-id", "Area ID"], ["instance", "Instance"], ["type", "Type"]])}
        <h3>Neighbors</h3>${kv(x.ospf_neighbors || [], [["router-id", "Router ID"], ["address", "Address"], ["interface", "Interface"], ["area", "Area"],
          ["state", "State", ospfState], ["adjacency", "Up for"], ["state-changes", "Changes"]]) || `<p class="small status warn">No OSPF neighbors.</p>`}`
      : `<p class="small muted">No OSPF on this router.</p>`}${ospfWatch(x)}</div>
    <div class="card"><h2>RIP</h2>${rip.length ? `${kv(rip, [["name", "Instance", (v, r) => esc(v || "") + off(r.disabled)]])}
        <h3>Neighbors</h3>${kv(x.rip_neighbors || [], [["address", "Address"], ["instance", "Instance"], ["routes", "Routes"], ["packets-total", "Packets"],
          ["bad-packets", "Bad packets"], ["timeout", "Timeout"]]) || `<p class="small status warn">No RIP neighbors.</p>`}`
      : `<p class="small muted">No RIP on this router.</p>`}</div>
    <div class="card"><h2>Routes</h2>${rt.skipped ? `<p class="small muted">${esc(rt.skipped)}</p>` : rt.active != null ? `
        <p class="small"><b>${rt.active}</b> active route${rt.active === 1 ? "" : "s"}: ${Object.entries(rt.by_kind || {}).sort((a, b) => b[1] - a[1])
          .map(([k, n]) => `${n} ${esc(kinds[k] || k)}`).join(" · ")}</p>
        ${(rt.defaults || []).length ? kv(rt.defaults, [["gateway", "Default route via"], ["kind", "Type", (v) => esc(kinds[v] || v || "")], ["distance", "Distance"], ["table", "Table"]])
          : `<p class="small status warn">No active default route.</p>`}` : `<p class="small muted">${x.online ? "Couldn't read the route table." : "The router is offline."}</p>`}</div>`;
  $("rtRefresh").addEventListener("click", () => { $("rtRefresh").disabled = true; routingTab(d).catch(() => {}); });
  root.querySelectorAll("[data-ospf-forget]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`Stop watching OSPF neighbor ${b.dataset.who}? Its alert closes. If it ever connects again, TikManager picks it up by itself.`)) return;
    b.disabled = true;
    try { await post(`/api/devices/${d.id}/ospf-forget`, { key: b.dataset.ospfForget }); await routingTab(d); }
    catch (err) { b.disabled = false; $("ospfSay").textContent = err.message; }
  }));
  $("bgpCheck")?.addEventListener("click", async (e) => {
    e.target.disabled = true; e.target.textContent = "Checking…";
    try { await post(`/api/devices/${d.id}/bgp-check`); await routingTab(d); }
    catch (err) { e.target.disabled = false; e.target.textContent = "Check now"; $("bgpAt").textContent = err.message; $("bgpAt").className = "small status err"; }
  });
}

// router page > SNMP: the /snmp service and its communities, read live and edited through the audited write path (tech + online)
function snmpCommBlock(c, rw) {
  const on = (v) => String(v) === "true";
  const v3 = (c.security || "none") !== "none", dflt = on(c.default), cid = c[".id"] || "";
  return `<div class="snmp-comm" data-cid="${esc(cid)}">
    <div class="row">
      <label class="field">${v3 ? "Name" : "Community string"} <input class="snName" value="${esc(c.name || "")}" ${rw ? "" : "disabled"} maxlength="100" spellcheck="false"></label>
      <label class="field">Addresses <input class="snAddr" value="${esc(c.addresses || "")}" ${rw ? "" : "disabled"} placeholder="blank = any (0.0.0.0/0)" spellcheck="false"></label>
    </div>
    <div class="row">
      <label class="chk"><input type="checkbox" class="snWrite" ${on(c["write-access"]) ? "checked" : ""} ${rw ? "" : "disabled"}> Write access</label>
      <label class="chk"><input type="checkbox" class="snDisabled" ${on(c.disabled) ? "checked" : ""} ${rw ? "" : "disabled"}> Disabled</label>
      <span class="small muted">${v3 ? `v3 (${esc(c.security)})` : "v1/v2c"}${dflt ? " · default" : ""}</span>
      <span class="spacer"></span>
      ${rw ? `<button class="btn small" type="button" data-snsave>Save</button>
        ${dflt ? "" : `<button class="btn small danger" type="button" data-snremove>Remove</button>`}
        <span class="status small" data-snst></span>` : ""}
    </div></div>`;
}
async function snmpTab(d) {
  const root = $("snmpRoot");
  const x = await api(`/api/devices/${d.id}/snmp`);
  if (!$("snmpRoot")) return;
  const when = (t) => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
  const on = (v) => String(v) === "true", rw = canWrite();
  if (!x.online) { root.innerHTML = `<div class="card"><h2>SNMP</h2><p class="muted">The router is offline - SNMP is read live from it.</p></div>`; return; }
  if (x.error) { root.innerHTML = `<div class="card"><h2>SNMP</h2><p class="status err">${esc(x.error)}</p></div>`; return; }
  const set = x.settings || {}, comms = x.communities || [], enabled = on(set.enabled);
  root.innerHTML = `
    <div class="row rt-head"><span class="small muted">Read ${when(x.read_at)}</span><span class="spacer"></span>
      <button class="btn small" type="button" id="snmpRefresh">Refresh</button></div>
    <div class="card"><div class="row"><h2>SNMP service</h2><span class="spacer"></span>
      ${enabled ? `<span class="status ok small">enabled</span>` : `<span class="status warn small">disabled</span>`}</div>
      <p class="small muted">SNMP lets a monitoring tool read this router (interface counters, CPU, memory, uptime) over UDP 161. It's read-only unless a community below is given write access.</p>
      ${rw ? `<label class="chk"><input type="checkbox" id="snEnabled" ${enabled ? "checked" : ""}> Enabled</label>
        <label class="field">Contact <input id="snContact" value="${esc(set.contact || "")}" maxlength="100"></label>
        <label class="field">Location <input id="snLocation" value="${esc(set.location || "")}" maxlength="100"></label>
        <div class="actions"><button class="btn primary" type="button" id="snSave">Save</button><span class="status" id="snSt"></span></div>`
        : `<p class="small">Contact: ${esc(set.contact || "—")} · Location: ${esc(set.location || "—")}</p>`}</div>
    <div class="card"><div class="row"><h2>Communities</h2><span class="spacer"></span>
      ${rw ? `<button class="btn small" type="button" id="snAdd">Add community</button>` : ""}</div>
      <p class="small muted">A community is the shared string a monitoring tool sends to authenticate (SNMP v1/v2c). Put your monitoring server's subnet under Addresses, and leave Write access off unless the tool needs to change the router.</p>
      <div id="snComms">${comms.map((c) => snmpCommBlock(c, rw)).join("") || `<p class="small muted">No communities.</p>`}</div></div>`;
  $("snmpRefresh").addEventListener("click", () => { $("snmpRefresh").disabled = true; snmpTab(d).catch(() => {}); });
  $("snSave")?.addEventListener("click", async () => {
    const btn = $("snSave"); btn.disabled = true; $("snSt").textContent = "Saving…"; $("snSt").className = "status";
    try {
      await post(`/api/devices/${d.id}/snmp`, { op: "service", enabled: $("snEnabled").checked, contact: $("snContact").value, location: $("snLocation").value });
      await snmpTab(d);
    } catch (e) { btn.disabled = false; $("snSt").textContent = e.message; $("snSt").className = "status err"; }
  });
  $("snAdd")?.addEventListener("click", () => {
    if ($("snNew")) { $("snNew").querySelector(".snName").focus(); return; }
    const box = document.createElement("div");
    box.innerHTML = snmpCommBlock({ ".id": "", name: "", addresses: "", "write-access": "false", disabled: "false" }, true);
    const block = box.firstElementChild;
    block.id = "snNew";
    block.querySelector(".row:last-child").insertAdjacentHTML("beforeend", `<button class="btn small" type="button" data-sncancel>Cancel</button>`);
    const empty = $("snComms").querySelector("p.muted");
    if (empty) empty.remove();
    $("snComms").insertAdjacentElement("afterbegin", block);
    block.querySelector(".snName").focus();
  });
  $("snComms")?.addEventListener("click", async (e) => {
    const block = e.target.closest("[data-cid], #snNew"); if (!block) return;
    if (e.target.matches("[data-sncancel]")) { block.remove(); if (!$("snComms").children.length) $("snComms").innerHTML = `<p class="small muted">No communities.</p>`; return; }
    const st = block.querySelector("[data-snst]");
    if (e.target.matches("[data-snsave]")) {
      const payload = { name: block.querySelector(".snName").value.trim(), addresses: block.querySelector(".snAddr").value.trim(),
        write_access: block.querySelector(".snWrite").checked, disabled: block.querySelector(".snDisabled").checked };
      const cid = block.dataset.cid;
      payload.op = cid ? "community-set" : "community-add";
      if (cid) payload.id = cid;
      e.target.disabled = true; st.textContent = "Saving…"; st.className = "status small";
      try { await post(`/api/devices/${d.id}/snmp`, payload); await snmpTab(d); }
      catch (err) { e.target.disabled = false; st.textContent = err.message; st.className = "status small err"; }
    } else if (e.target.matches("[data-snremove]")) {
      if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to remove"; return; }
      e.target.disabled = true;
      try { await post(`/api/devices/${d.id}/snmp`, { op: "community-remove", id: block.dataset.cid }); await snmpTab(d); }
      catch (err) { e.target.disabled = false; st.textContent = err.message; st.className = "status small err"; }
    }
  });
}

// OSPF neighbors TikManager remembers (poller.track_ospf): the ones that are down, or dropped lately - the live table can't show those
function ospfWatch(x) {
  const all = Object.entries(x.ospf_state || {}), now = Date.now() / 1000;
  if (!all.length) return "";
  const lately = (p) => (p.drops || []).filter((t) => t > now - 3600).length;
  const bad = all.filter(([, p]) => !p.up || lately(p));
  return `<h3>Watched neighbors</h3>${bad.length ? `<div class="table-wrap"><table><thead><tr><th>Neighbor</th><th>Interface</th><th>Status</th><th>For</th><th title="Times it dropped in the last hour">Drops/h</th><th></th></tr></thead><tbody>
      ${bad.map(([k, p]) => `<tr><td>${p.router ? `<b>${esc(p.router)}</b> ` : ""}<span class="mono small">${esc(p.id)}</span></td><td class="mono small">${esc(p.iface || "")}</td>
        <td class="nowrap">${p.up ? `<span class="dot on"></span>connected` : `<span class="dot off"></span><b class="status err">${p.state ? `stuck (${esc(p.state)})` : "down"}</b>`}</td>
        <td class="small nowrap">${p.since ? durShort(now - p.since) : ""}</td><td class="small">${lately(p) || ""}</td>
        <td>${!p.up && !p.state && can("config") ? `<button class="btn small nowrap" type="button" data-ospf-forget="${esc(k)}" data-who="${esc(p.router || p.id)}">Stop watching</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="small status ok">All ${all.length} connected.</p>`}
    <p class="small status err" id="ospfSay"></p>
    <p class="small muted">${x.ospf_at ? `Checked ${ago(x.ospf_at)}. ` : ""}TikManager remembers every neighbor that was once connected, and alerts (Monitoring > Alerts) when one
      goes missing, gets stuck connecting or keeps dropping.</p>`;
}

// BGP peers - only on routers running BGP (poller.track_bgp): each configured connection and whether its session is up
function bgpCard(d) {
  const peers = Object.entries(d.bgp_state || {});
  if (!peers.length) return "";
  const now = Date.now() / 1000, down = peers.filter(([, p]) => !p.up).length;
  return `<div class="card"><div class="row"><h2>BGP</h2><span class="spacer"></span>
      ${down ? `<span class="status warn small">${down} down</span>` : `<span class="status ok small">all established</span>`}
      ${isTech() && d.online ? `<button class="btn small" type="button" id="bgpCheck">Check now</button>` : ""}</div>
    <p class="small muted" id="bgpAt">${d.bgp_at ? `Checked ${new Date(d.bgp_at * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" })} (${ago(d.bgp_at)})` : ""}</p>
    <div class="table-wrap"><table><thead><tr><th>Peer</th><th>Remote</th><th>Session</th><th>For</th><th>Prefixes</th></tr></thead><tbody>
    ${peers.map(([n, p]) => `<tr><td><b>${esc(n)}</b>${p.role ? ` <span class="muted small">${esc(p.role)}</span>` : ""}${p.comment ? `<div class="small muted">${esc(p.comment)}</div>` : ""}</td>
      <td class="mono small">${esc(p.remote || "")}${p.as ? `<div class="muted">AS ${esc(String(p.as))}</div>` : ""}</td>
      <td>${p.up ? `<span class="dot on"></span>established` : `<span class="dot off"></span><b class="status err">down</b>`}</td>
      <td class="small nowrap">${p.since ? durShort(now - p.since) : ""}</td><td class="small">${esc(String(p.prefixes || ""))}</td></tr>`).join("")}</tbody></table></div>
    <p class="small muted">Each configured BGP connection and whether its session is established - checked every minute (new peers within 15
      minutes, or at once with Check now). Events and an alert (Alerts > BGP peer down) when one is down, or drops 3 times in an hour.</p></div>`;
}
function ispSettings(d) {
  const ifs = (d.interfaces || []).filter((i) => !["wg", "bridge", "vlan", "loopback"].includes(i.type) && i.name !== "tikmanager");
  const auto = !d.isp_ifaces || !d.isp_ifaces.length, cur = new Set(auto ? Object.keys(d.isp_state || {}) : d.isp_ifaces);
  return `<div class="card"><h2>Internet links</h2>
    <p class="small muted">The interfaces facing your internet providers (including LTE / backup links). Automatic picks interfaces whose comment says
      ISP, WAN, internet, Starlink, DSL, LTE or 5G (e.g. "ISP1", "ISP2 LTE", "Backup WAN"), PPPoE clients and LTE modems - or the one the default route uses.</p>
    <label class="chk"><input type="checkbox" id="ispAuto" ${auto ? "checked" : ""}> Automatic</label>
    <div class="isp-pick">${ifs.map((i) => `<label class="chk"><input type="checkbox" data-isp="${esc(i.name)}" ${cur.has(i.name) ? "checked" : ""} ${auto ? "disabled" : ""}>
      <span class="mono">${esc(i.name)}</span>${i.comment ? ` <span class="muted small">${esc(i.comment)}</span>` : ""}</label>`).join("")}</div>
    <div class="actions"><button class="btn primary" type="button" id="ispSave">Save</button><span class="status" id="ispStatus"></span></div></div>`;
}

// Hardware health: board sensors and fibre modules, current value + a line over the selected range (every 5 minutes)
function hwLabel(n) {
  const sfp = n.match(/^sfp:(.+):(rx|tx|temp)$/);
  if (sfp) return `${sfp[1]} ${{ rx: "light in", tx: "light out", temp: "module temp" }[sfp[2]]}`;
  return n.replace(/-/g, " ").replace(/^cpu /, "CPU ").replace(/^psu/, "PSU ").replace(/(\D)(\d)$/, "$1 $2");
}
function hwTone(n, v, unit) {
  if (v == null) return "";
  if (unit === "°C") return v >= 80 ? "bad" : v >= 65 ? "warn" : "good";
  if (/^sfp:.+:rx$/.test(n)) return v < -25 ? "bad" : v < -20 ? "warn" : "good";
  return "";
}
function miniLine(svg, pts) {
  if (!svg || pts.length < 2) return;
  const W = svg.clientWidth || 200, H = 36, vs = pts.map((p) => p[1]);
  let lo = Math.min(...vs), hi = Math.max(...vs);
  if (hi - lo < 1e-9) { lo -= 1; hi += 1; }
  const t0 = pts[0][0], t1 = pts[pts.length - 1][0];
  const x = (t) => (W * (t - t0)) / Math.max(1, t1 - t0), y = (v) => H - 3 - ((H - 6) * (v - lo)) / (hi - lo);
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.innerHTML = `<polyline class="l-in" fill="none" points="${pts.map((p) => `${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join(" ")}"/>`;
}
async function hwCard(d) {
  let h;
  try { h = await api(`/api/devices/${d.id}/health?range=${rView.range}`); } catch (e) { return; }
  if (!$("hwCard")) return;
  const fmt = (v, u) => v == null ? "—" : `${Math.abs(v) >= 100 ? Math.round(v) : v.toFixed(1)}${u === "°C" ? "°C" : u ? ` ${u}` : ""}`;
  const range = (pts, u) => pts.length > 1 ? `${fmt(Math.min(...pts.map((p) => p[1])), u)} – ${fmt(Math.max(...pts.map((p) => p[1])), u)}` : "";
  $("hwCard").innerHTML = `<div class="row"><h2>Hardware health</h2><span class="spacer"></span><span class="small muted">${h.at ? `read ${ago(h.at)}` : ""}</span></div>
    <div class="hw-grid">${h.sensors.map((x, k) => `<div class="hw-tile ${hwTone(x.name, x.value, x.unit)}"><div class="row small"><span>${esc(hwLabel(x.name))}</span>
      <span class="spacer"></span><b>${fmt(x.value, x.unit)}</b></div><svg class="hw-line" id="hw${k}" role="img" aria-label="${esc(hwLabel(x.name))} over time"></svg>
      <div class="small muted">${range(x.points, x.unit)}</div></div>`).join("")}</div>
    <p class="small muted">Every 5 minutes, kept 30 days. Fibre light levels (dBm) below about -20 dBm are getting weak.</p>`;
  h.sensors.forEach((x, k) => miniLine($(`hw${k}`), x.points));
}

// Health strip under the chart: averages over the selected range
function healthStrip(s, d, memPct, diskPct) {
  const h = s.health.filter((x) => x.latency != null);
  const avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);
  const lat = avg(h.map((x) => x.latency));
  const loss = avg(s.health.filter((x) => x.loss != null).map((x) => x.loss));
  const cpu = avg(s.health.filter((x) => x.cpu != null).map((x) => x.cpu));
  const tone = (v, good, ok) => (v == null ? "" : v <= good ? "good" : v <= ok ? "warn" : "bad");
  const label = { "1h": "last hour", "1d": "last 24 hours", "1w": "last 7 days", "1m": "last 30 days" }[rView.range];
  $("health").innerHTML = [["Latency", lat != null ? `${lat.toFixed(0)} ms` : "—", tone(lat, 40, 100)],
    ["Packet loss", loss != null ? `${loss.toFixed(loss < 1 ? 2 : 1)}%` : "—", tone(loss, 0.5, 2)],
    ["Average CPU", cpu != null ? `${cpu.toFixed(0)}%` : "—", tone(cpu, 60, 85)],
    ["Memory", memPct != null ? `${memPct}%` : "—", tone(memPct, 75, 90)],
    ["Disk", diskPct != null ? `${diskPct}%` : "—", tone(diskPct, 80, 90)]]
    .map(([k, v, c]) => `<div class="hcell ${c}"><div class="hv">${v}</div><div class="hl">${k}${k === "Latency" || k === "Packet loss" || k === "Average CPU" ? ` · ${label}` : ""}</div></div>`).join("");
}

function sparkline(svg, pts) {
  if (!svg || pts.length < 2) return;
  const W = svg.clientWidth || 260, H = 40;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const max = Math.max(1, ...pts.map((p) => Math.max(p.rx || 0, p.tx || 0)));
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
  const x = (t) => (W * (t - t0)) / Math.max(1, t1 - t0), y = (v) => H - 2 - ((H - 4) * (v || 0)) / max;
  const line = (k) => pts.map((p) => `${x(p.t).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  svg.innerHTML = `<polygon class="area-in" points="0,${H} ${line("rx")} ${W},${H}"/><polyline class="l-in" fill="none" points="${line("rx")}"/>
    <polyline class="l-out" fill="none" points="${line("tx")}"/>`;
}

// The big chart: download area, upload line, latency (right axis) and packet loss marks, with a hover readout
function activityChart(svg, s, opt) {
  if (!svg) return;
  const W = Math.max(320, svg.clientWidth || 800), H = 280, L = 56, R = opt.latency ? 48 : 12, T = 12, B = 26;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const tr = s.traffic, hl = s.health;
  if (tr.length < 2 && hl.length < 2) { svg.innerHTML = `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" class="axis">Collecting data…</text>`; $("cNote").textContent = ""; return; }
  const now = Date.now() / 1000, t0 = now - s.range, t1 = now;
  const x = (t) => L + ((W - L - R) * (t - t0)) / (t1 - t0);
  const maxBps = niceMax(Math.max(1, ...tr.map((p) => Math.max(p.rx || 0, p.tx || 0))));
  const maxLat = niceMax(Math.max(10, ...hl.map((p) => p.latency || 0)));
  const yB = (v) => H - B - ((H - B - T) * (v || 0)) / maxBps, yL = (v) => H - B - ((H - B - T) * (v || 0)) / maxLat;
  const fmtT = (t) => { const dt = new Date(t * 1000); return s.range <= 86400 ? dt.toLocaleTimeString([], { hour: "numeric", minute: s.range <= 3600 ? "2-digit" : undefined }) : dt.toLocaleDateString([], { month: "short", day: "numeric" }); };
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const yy = T + ((H - B - T) * i) / 4;
    g += `<line class="grid" x1="${L}" y1="${yy}" x2="${W - R}" y2="${yy}"/><text class="axis" x="${L - 6}" y="${yy + 3}" text-anchor="end">${esc(bpsShort(maxBps * (1 - i / 4)))}</text>`;
    if (opt.latency) g += `<text class="axis" x="${W - R + 6}" y="${yy + 3}">${Math.round(maxLat * (1 - i / 4))}${i === 0 ? " ms" : ""}</text>`;
  }
  for (let i = 0; i <= 5; i++) { const tt = t0 + ((t1 - t0) * i) / 5; g += `<text class="axis" x="${x(tt)}" y="${H - 8}" text-anchor="${i === 0 ? "start" : i === 5 ? "end" : "middle"}">${esc(i === 5 ? "Now" : fmtT(tt))}</text>`; }
  const pts = (k, yf, src) => src.filter((p) => p[k] != null).map((p) => `${x(p.t).toFixed(1)},${yf(p[k]).toFixed(1)}`).join(" ");
  const inPts = pts("rx", yB, tr);
  let body = tr.length > 1 ? `<polygon class="area-in" points="${x(tr[0].t).toFixed(1)},${H - B} ${inPts} ${x(tr[tr.length - 1].t).toFixed(1)},${H - B}"/>
    <polyline class="l-in" fill="none" points="${inPts}"/><polyline class="l-out" fill="none" points="${pts("tx", yB, tr)}"/>` : "";
  if (opt.latency) body += `<polyline class="l-lat" fill="none" points="${pts("latency", yL, hl)}"/>`;
  if (opt.loss) body += hl.filter((p) => p.loss > 0).map((p) => `<rect class="r-loss" x="${(x(p.t) - 1.5).toFixed(1)}" y="${T}" width="3" height="${H - B - T}" opacity="${Math.min(0.5, 0.15 + p.loss / 100)}"/>`).join("");
  svg.innerHTML = g + body + `<line class="cursor hidden" id="cur" x1="0" y1="${T}" x2="0" y2="${H - B}"/>`;
  const peak = tr.reduce((m, p) => Math.max(m, p.rx || 0), 0);
  $("cNote").textContent = tr.length ? `Peak download ${bps(peak)}` : "";
  const byT = (arr, t) => arr.reduce((best, p) => (!best || Math.abs(p.t - t) < Math.abs(best.t - t) ? p : best), null);
  svg.onmousemove = (ev) => {
    const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) * W) / r.width;
    if (px < L || px > W - R) { svg.onmouseleave(); return; }
    const t = t0 + ((px - L) * (t1 - t0)) / (W - L - R), a = byT(tr, t), h = byT(hl, t);
    const cur = $("cur"); cur.setAttribute("x1", px); cur.setAttribute("x2", px); cur.classList.remove("hidden");
    const tip = $("tip");
    tip.innerHTML = `<b>${esc(new Date((a || h).t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }))}</b>
      ${a ? `<div><i class="sw in"></i> ${bps(a.rx)} <i class="sw out"></i> ${bps(a.tx)}</div>` : ""}
      ${h && h.latency != null ? `<div><i class="sw lat"></i> ${h.latency.toFixed(0)} ms${h.loss ? ` · <span class="status err">${h.loss.toFixed(0)}% loss</span>` : ""}</div>` : ""}`;
    tip.classList.remove("hidden");
    const left = (px / W) * r.width;
    tip.style.left = `${Math.min(r.width - 180, Math.max(0, left + 12))}px`;
  };
  svg.onmouseleave = () => { $("cur")?.classList.add("hidden"); $("tip")?.classList.add("hidden"); };
}
function niceMax(v) { const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v); }
function bpsShort(n) { return n >= 1e9 ? `${(n / 1e9).toFixed(1)}G` : n >= 1e6 ? `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M` : n >= 1e3 ? `${(n / 1e3).toFixed(0)}k` : `${Math.round(n)}`; }
// --- configuration backups (export scripts, restorable on a different model) ------------------------------------
async function loadBackups(d) {
  const card = $("bkCard");
  if (!card) return;
  const b = await api(`/api/devices/${d.id}/backups`);
  const v = b.versions;
  card.innerHTML = `<div class="row"><h2>Configuration backups</h2><span class="spacer"></span>
      ${canWrite() ? `<button class="btn" type="button" id="bkNow">Back up now</button>` : ""}</div>
    <p class="muted small">Nightly export script (<span class="mono">.rsc</span>) with passwords and keys, stored encrypted - import it on any
      RouterOS 7 router, including a different model. A new version is kept only when the configuration changes.
      Last checked: ${b.last_backup_at ? ago(b.last_backup_at) : "never"}.</p>
    ${b.last_backup_error ? `<p class="status err">Last attempt failed: ${esc(b.last_backup_error)}</p>` : ""}
    ${rsPendingBox(b)}
    <span class="status" id="bkStatus"></span>
    ${v.length ? `<div class="table-wrap"><table><thead><tr><th>Saved</th><th>Changes</th><th>Size</th><th>By</th><th></th></tr></thead><tbody>
      ${v.map((x, i) => `<tr><td>${when(x.ts)}${i === 0 ? ` <span class="pill">latest</span>` : ""}</td>
        <td>${i === v.length - 1 ? `first backup (${x.lines} lines)` : `<span class="add">+${x.added}</span> / <span class="del">-${x.removed}</span>`}</td>
        <td>${bytes(x.size)}</td><td class="small muted">${esc(x.trigger === "manual" ? x.by_user : x.trigger === "nightly" || !x.trigger ? "nightly"
          : `${BK_TRIGGER[x.trigger] || x.trigger}${x.by_user && x.by_user !== "schedule" ? ` · ${x.by_user}` : ""}`)}</td>
        <td class="row">${b.can_view ? `<button class="btn" type="button" data-bk-view="${x.id}">View</button>
          ${i < v.length - 1 ? `<button class="btn" type="button" data-bk-diff="${x.id}">What changed</button>` : ""}
          <a class="btn" href="/api/backups/${x.id}/download">Download .rsc</a>` : ""}
          ${b.can_restore && b.online ? `<button class="btn" type="button" data-bk-restore="${x.id}">Restore…</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted">No backups yet - the first one runs tonight${canWrite() ? ", or click Back up now" : ""}.</p>`}`;
  $("bkNow")?.addEventListener("click", async (e) => {
    e.target.disabled = true; e.target.textContent = "Backing up…";
    try { const r = await post(`/api/devices/${d.id}/backup`); $("bkStatus").textContent = r.detail; $("bkStatus").className = "status ok"; loadBackups(d); }
    catch (err) { $("bkStatus").textContent = err.message; $("bkStatus").className = "status err"; e.target.disabled = false; e.target.textContent = "Back up now"; }
  });
  card.querySelectorAll("[data-bk-view]").forEach((btn) => btn.addEventListener("click", () => bkShowVersion(btn.dataset.bkView)));
  card.querySelectorAll("[data-bk-diff]").forEach((btn) => btn.addEventListener("click", () => bkShowDiff(btn.dataset.bkDiff)));
  card.querySelectorAll("[data-bk-restore]").forEach((btn) => btn.addEventListener("click", () => rsDialog(d, +btn.dataset.bkRestore)));
  rsBindPending(d, b);
}
const BK_TRIGGER = { "pre-firewall": "before a firewall change", "pre-vlan": "before a port / VLAN change", "pre-restore": "before a restore" };

// --- restoring sections of a backup (restore.py): firewall, NAT, DHCP, DNS ... with the automatic undo -----------------
function rsPendingBox(b) {
  const p = b.restore && b.restore.pending;
  if (!p) return "";
  return `<div class="fw-pending"><div><b>Testing a restore</b> - ${esc(p.what)}.
      <span id="rsLeft">The router puts it back in <b>${fwClock(p.seconds)}</b></span> unless you keep it.</div>
    <div class="fw-pending-acts"><button class="btn primary" type="button" id="rsKeep">Keep the restore</button>
      <button class="btn" type="button" id="rsUndo">Undo now</button></div></div>`;
}
let rsTimer = null;
function rsBindPending(d, b) {
  clearInterval(rsTimer);
  const p = b.restore && b.restore.pending;
  if (!p) return;
  let left = p.seconds;
  rsTimer = setInterval(() => {
    const el = $("rsLeft");
    if (!el) { clearInterval(rsTimer); return; }
    left = Math.max(0, left - 1);
    el.innerHTML = left ? `The router puts it back in <b>${fwClock(left)}</b>` : "The router is putting it back now";
    if (!left) { clearInterval(rsTimer); setTimeout(() => loadBackups(d), 35000); }
  }, 1000);
  const act = async (what, btn) => {
    btn.disabled = true;
    try {
      const r = await post(`/api/devices/${d.id}/restore/${what}`);
      await loadBackups(d);
      $("bkStatus").textContent = what === "keep" ? `Kept: ${r.what}.` : `Undone - the sections are back as they were before the restore.`;
      $("bkStatus").className = "status ok";
    } catch (e) { $("bkStatus").textContent = e.message; $("bkStatus").className = "status err"; btn.disabled = false; }
  };
  $("rsKeep")?.addEventListener("click", (e) => act("keep", e.target));
  $("rsUndo")?.addEventListener("click", (e) => act("undo", e.target));
}
async function rsDialog(d, backupId) {
  dialog(`<h2>Restore from a backup</h2><p class="muted">Reading the router's current settings…</p>`);
  let r;
  try { r = await post(`/api/devices/${d.id}/restore/review`, { backup_id: backupId }); }
  catch (e) { dialog(`<h2>Restore from a backup</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`); return; }
  const usable = (x) => x.now != null && !x.too_big;
  const rows = r.sections.map((x) => `<tr class="${usable(x) ? "" : "muted"}">
      <td><label class="rs-pick"><input type="checkbox" data-rs="${esc(x.id)}" ${usable(x) && !x.same && x.backup ? "checked" : ""} ${usable(x) && !r.pending ? "" : "disabled"}> ${esc(x.label)}</label></td>
      <td>${x.backup}</td><td>${x.now == null ? "—" : x.now}</td>
      <td class="small">${x.error ? `<span class="status err">${esc(x.error)}</span>` : x.too_big ? "Too many entries to swap safely - restore it in Winbox."
        : x.same ? "Same as now" : !x.backup ? `<span class="del">The backup has none - restoring removes all ${x.now}</span>`
        : `<span class="add">+${x.added}</span> / <span class="del">-${x.removed}</span>`}</td></tr>`).join("");
  dialog(`<h2>Restore from a backup</h2>
    <p class="small">Puts the chosen sections back the way they were in this backup: what's there now is removed and the backup's entries are
      added back in their order. No reboot. TikManager's own entries (its tunnel rule, managed blocklists) and dynamic ones stay as they are.</p>
    <p class="small">The router keeps today's settings and puts them back by itself after <b>${r.test_minutes} minutes</b> unless you press
      <b>Keep the restore</b> - so a restore that cuts something off undoes itself. A backup of today's configuration is saved first.</p>
    ${r.pending ? `<p class="status err">Another change on this router is still being tested - keep it or undo it first.</p>` : ""}
    ${r.sections.length ? `<div class="table-wrap"><table><thead><tr><th>Section</th><th>In the backup</th><th>Now</th><th>Difference</th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : `<p class="muted">Nothing in this backup that TikManager can restore (firewall, NAT, address lists, DHCP, DNS static).</p>`}
    <details id="rsCmdBox"><summary>Show the commands</summary><pre class="code cfg" id="rsCmds">Pick sections to see the script.</pre></details>
    <p class="status" id="rsStatus"></p>
    <div class="actions"><button class="btn primary" type="button" id="rsGo" disabled>Restore with ${r.test_minutes}-minute undo</button>
      <button class="btn" type="button" data-close>Cancel</button></div>`);
  $("dlg").classList.add("wide");
  const picked = () => [...document.querySelectorAll("[data-rs]:checked")].map((c) => c.dataset.rs);
  const refresh = async () => {
    $("rsGo").disabled = !picked().length || r.pending;
    if (!$("rsCmdBox").open) return;
    if (!picked().length) { $("rsCmds").textContent = "Pick sections to see the script."; return; }
    $("rsCmds").textContent = "Building…";
    try { $("rsCmds").textContent = (await post(`/api/devices/${d.id}/restore/commands`, { backup_id: backupId, sections: picked() })).script; }
    catch (e) { $("rsCmds").textContent = e.message; }
  };
  document.querySelectorAll("[data-rs]").forEach((c) => c.addEventListener("change", refresh));
  $("rsCmdBox").addEventListener("toggle", refresh);
  refresh();
  $("rsGo").addEventListener("click", async (e) => {
    e.target.disabled = true; e.target.textContent = "Restoring…";
    $("rsStatus").textContent = "Backing up today's configuration, then restoring…"; $("rsStatus").className = "status";
    try {
      const res = await post(`/api/devices/${d.id}/restore/apply`, { backup_id: backupId, sections: picked() });
      $("dlg").close();
      await loadBackups(d);
      $("bkStatus").textContent = `Restored${res.refused ? ` - the router refused ${res.refused} ${res.refused === 1 ? "entry" : "entries"} (e.g. one that names an interface that's gone)` : ""}. `
        + (res.reachable ? "Check that everything still works, then press Keep the restore." : "TikManager can't reach the router right now - it will put the sections back by itself.");
      $("bkStatus").className = res.refused || !res.reachable ? "status err" : "status ok";
    } catch (err) {
      $("rsStatus").textContent = err.message; $("rsStatus").className = "status err";
      e.target.disabled = false; e.target.textContent = `Restore with ${r.test_minutes}-minute undo`;
    }
  });
}

// Shared config-backup dialogs (used by the router Backups tab and the fleet Recent changes feed).
async function bkShowVersion(id) {
  const r = await api(`/api/backups/${id}`);
  dialog(`<h2>${esc(r.device)} - ${when(r.ts)}</h2><pre class="code cfg">${esc(r.text)}</pre>
    <div class="actions"><a class="btn primary" href="/api/backups/${id}/download">Download .rsc</a><button class="btn" type="button" data-close>Close</button></div>`);
  $("dlg").classList.add("wide");
}
async function bkShowDiff(id) {
  let r;
  try { r = await api(`/api/backups/${id}/diff`); } catch (e) { dialog(`<h2>What changed</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`); return; }
  dialog(`<h2>What changed</h2><p class="muted small">${r.previous_ts ? `Compared with the version from ${when(r.previous_ts)}.` : "This is the first saved version."} Green lines were added, red removed.</p>
    <pre class="code cfg">${r.diff.map((l) => `<span class="${l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : ""}">${esc(l)}</span>`).join("\n") || "No differences."}</pre>
    <div class="actions"><a class="btn" href="/api/backups/${id}/download">Download .rsc</a><button class="btn" type="button" data-close>Close</button></div>`);
  $("dlg").classList.add("wide");
}

const bkView = { show: "", mode: "coverage", days: 30, q: "" };
const bkTabs = () => `<div class="seg" role="group" aria-label="Backups view">
    <button type="button" data-bkmode="coverage" class="${bkView.mode === "coverage" ? "on" : ""}">Coverage</button>
    <button type="button" data-bkmode="changes" class="${bkView.mode === "changes" ? "on" : ""}">Recent changes</button></div>`;
const bkBindTabs = () => document.querySelectorAll("[data-bkmode]").forEach((b) => b.addEventListener("click", () => { if (bkView.mode !== b.dataset.bkmode) { bkView.mode = b.dataset.bkmode; backupsView(); } }));
function bkState(r) {   // coverage: none / failing / overdue / ok
  if (!r.versions) return "none";
  if (r.last_backup_error && (r.last_backup_try || 0) > (r.last_backup_at || 0)) return "failing";
  if (!r.last_backup_at || Date.now() / 1000 - r.last_backup_at > 2 * 86400 + 6 * 3600) return "overdue";
  return "ok";
}
async function backupsView() {
  if (bkView.mode === "changes") return backupsChanges();
  const all = await api("/api/backups");
  const n = (s) => all.filter((r) => bkState(r) === s).length;
  const rows = bkView.show ? all.filter((r) => bkState(r) === bkView.show) : all;
  const tile = (s, label, tone) => { const cls = `${n(s) ? tone : s === "ok" ? "good" : ""} ${bkView.show === s ? "on" : ""}`;
    return `<button type="button" class="tile bk-tile ${cls}" data-bkshow="${s}">
    ${tIcon(cls)}<span class="tcol"><div class="v">${n(s)}</div><div class="l">${label}</div></span></button>`; };
  $("main").innerHTML = `<div class="row"><div><h1>Backups</h1><p class="muted">Every approved router is exported nightly; a new version is saved when its configuration changes,
      after checking the export is complete.</p></div><span class="spacer"></span>
      ${isTech() && all.some((r) => r.versions) ? `<a class="btn" href="/api/backups/zip" download>Download all (zip)</a>` : ""}</div>
    <div class="row">${bkTabs()}</div>
    <div class="tiles">${tile("ok", "Backed up (last 2 nights)", "good")}${tile("overdue", "Overdue - no backup for over 2 nights", "warn")}
      ${tile("failing", "Latest attempt failed", "bad")}${tile("none", "No backup yet", "bad")}</div>
    ${bkView.show ? `<p class="small">Showing ${rows.length} of ${all.length} - <button class="linkish" type="button" data-bkshow="">show all</button></p>` : ""}
    <div class="card"><div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>Last checked</th><th>Last change</th><th>Versions</th><th>Problem</th></tr></thead><tbody>
      ${rows.map((r) => `<tr class="click" data-dev="${r.id}"><td>${esc(r.name)}</td><td>${esc(r.org || "")}</td>
        <td>${r.last_backup_at ? ago(r.last_backup_at) : `<span class="status err">never</span>`}</td><td>${r.last_change ? when(r.last_change) : "—"}</td>
        <td>${r.versions}</td><td class="small">${r.last_backup_error ? `<span class="status err">${esc(r.last_backup_error)}</span>` : !r.online ? "offline" : ""}</td></tr>`).join("")
        || `<tr><td colspan="6" class="muted">${all.length ? "None in this group." : "No approved routers yet."}</td></tr>`}</tbody></table></div></div>`;
  bindRows();
  bkBindTabs();
  document.querySelectorAll("[data-bkshow]").forEach((b) => b.addEventListener("click", () => { bkView.show = bkView.show === b.dataset.bkshow ? "" : b.dataset.bkshow; backupsView(); }));
}

async function backupsChanges() {
  const r = await api(`/api/backups/changes?days=${bkView.days}${bkView.q ? `&q=${encodeURIComponent(bkView.q)}` : ""}`);
  const rows = r.changes;
  const chg = (x) => x.prior === 0 ? `<span class="muted">first backup (${x.lines} lines)</span>` : `<span class="add">+${x.added}</span> / <span class="del">-${x.removed}</span>`;
  const who = (x) => esc(x.trigger === "manual" ? (x.by_user || "manual") : x.trigger === "nightly" || !x.trigger ? "nightly"
    : `${x.trigger === "pre-firewall" ? "before a firewall change" : (x.trigger || "").replace(/^pre-/, "before ")}${x.by_user && x.by_user !== "schedule" ? ` · ${x.by_user}` : ""}`);
  $("main").innerHTML = `<div class="row"><div><h1>Backups</h1><p class="muted">Every configuration change, newest first - each row is a saved version. Click <b>What changed</b> to see the exact lines.</p></div>
      <span class="spacer"></span>${isTech() ? `<a class="btn" href="/api/backups/zip" download>Download all (zip)</a>` : ""}</div>
    <div class="row">${bkTabs()}<span class="spacer"></span>
      <label class="field inline">Period <select id="bkDays">${[7, 30, 90, 365].map((d) => `<option value="${d}" ${bkView.days === d ? "selected" : ""}>${d === 365 ? "1 year" : d + " days"}</option>`).join("")}</select></label>
      <input id="bkQ" type="search" placeholder="Filter by router" value="${esc(bkView.q)}" aria-label="Filter by router">
    </div>
    <div class="card"><div class="table-wrap"><table><thead><tr><th>When</th><th>Router</th><th>Client</th><th>Change</th><th>By</th><th></th></tr></thead><tbody>
      ${rows.map((x) => `<tr><td>${when(x.ts)}</td><td><a href="#router/${x.device_id}/backups">${esc(x.device)}</a>${x.online ? "" : ` <span class="small muted">offline</span>`}</td>
        <td>${esc(x.org || "")}</td><td>${chg(x)}</td><td class="small muted">${who(x)}</td>
        <td>${r.can_view ? `<button class="btn" type="button" data-bk-diff="${x.id}">What changed</button> <button class="btn" type="button" data-bk-view="${x.id}">View</button>` : ""}</td></tr>`).join("")
        || `<tr><td colspan="6" class="muted">No configuration changes in this period.</td></tr>`}</tbody></table></div></div>`;
  bkBindTabs();
  $("bkDays")?.addEventListener("change", (e) => { bkView.days = +e.target.value; backupsChanges(); });
  let t; $("bkQ")?.addEventListener("input", (e) => { clearTimeout(t); bkView.q = e.target.value; t = setTimeout(backupsChanges, 300); });
  if (bkView.q) { const qi = $("bkQ"); if (qi) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); } }   // keep the cursor after a filter re-render
  document.querySelectorAll("[data-bk-diff]").forEach((b) => b.addEventListener("click", () => bkShowDiff(b.dataset.bkDiff)));
  document.querySelectorAll("[data-bk-view]").forEach((b) => b.addEventListener("click", () => bkShowVersion(b.dataset.bkView)));
}

// one line of type-specific detail per interface (what Cloutik's interface report carries)
function ifaceDetail(i) {
  if (i.vlan_id) return `VLAN ${i.vlan_id} on ${i.parent || "?"}`;
  if (i.ssid !== undefined) return [i.ssid && `SSID ${i.ssid}`, i.band, i.freq && `${i.freq} MHz`, i.mode].filter(Boolean).join(" · ");
  if (i.operator !== undefined) return [i.operator, i.access, i.band_lte, i.rsrp && `RSRP ${i.rsrp}`].filter(Boolean).join(" · ");
  return [i.speed, i.sfp && i.sfp.rx != null && `light in ${i.sfp.rx} / out ${i.sfp.tx} dBm`, i.mac].filter(Boolean).join(" · ");
}

// LTE signal at a glance: RSRP/RSRQ/SINR with plain-English quality
function lteCard(ifaces) {
  const lte = ifaces.filter((i) => i.operator !== undefined);
  if (!lte.length) return "";
  const q = (v, good, ok) => (v == null || v === "" ? "" : Number(v) >= good ? "good" : Number(v) >= ok ? "warn" : "bad");
  const label = { good: "good", warn: "fair", bad: "poor", "": "" };
  return `<div class="card"><h2>LTE signal</h2>${lte.map((i) => `<p class="muted">${esc(i.name)} · ${esc(i.operator || "no operator")} · ${esc(i.access || "")} ${esc(i.band_lte || "")}${i.cell ? ` · cell ${esc(i.cell)}` : ""}</p>
    <div class="tiles">${[["RSRP", i.rsrp, "dBm", q(i.rsrp, -90, -105)], ["RSRQ", i.rsrq, "dB", q(i.rsrq, -10, -15)], ["SINR", i.sinr, "dB", q(i.sinr, 13, 0)],
      ["RSSI", i.rssi, "dBm", q(i.rssi, -65, -85)]].map(([k, v, u, c]) => `<div class="tile ${c}"><div class="v">${v ?? "—"}<span class="small"> ${u}</span></div>
      <div class="l">${k}${label[c] ? ` · ${label[c]}` : ""}</div></div>`).join("")}</div>`).join("")}</div>`;
}



async function clients() {
  const [orgs, CR] = await Promise.all([api("/api/orgs"), api("/api/client-roles")]);
  const CRbyId = Object.fromEntries(CR.roles.map((r) => [r.id, r]));
  $("main").innerHTML = `<div class="row"><div><h1>Clients</h1><p class="muted">Each client sees only its own routers.</p></div><span class="spacer"></span></div>
    ${canWrite() ? `<div class="card"><form id="oForm" class="row"><input id="oName" placeholder="New client name" maxlength="120" required aria-label="Client name">
      <button class="btn primary" type="submit">Add client</button><span class="status" id="oStatus"></span></form></div>` : ""}
    <div class="card"><div class="row"><h2>Client roles</h2><span class="spacer"></span>${CR.can_edit ? `<button class="btn primary" type="button" id="croleNew">New client role</button>` : ""}</div>
      <p class="small muted">Roles for your clients' own users. <b>Admin</b> gets everything that client is allowed; <b>Viewer</b> only looks. Add roles in between -
        e.g. a troubleshooter who can reboot and open read-only Winbox but can't change settings. The per-client switches below are the ceiling; a role grants within it.
        Built-in roles can't be edited; <b>Copy</b> one to start your own.</p>
      <div class="table-wrap"><table class="role-table"><thead><tr><th>Role</th>${CR.perms.map((p) => `<th title="${esc(p.label)}">${esc(p.id)}</th>`).join("")}<th>Users</th><th></th></tr></thead><tbody>
      ${CR.roles.map((r) => `<tr><td><b>${esc(r.name)}</b>${r.builtin ? ` <span class="pill">built-in</span>` : ""}<div class="small muted">${esc(r.about || "")}</div></td>
        ${CR.perms.map((p) => `<td class="small">${r.perms.includes(p.id) ? "✓" : `<span class="muted">—</span>`}</td>`).join("")}
        <td>${r.users}</td><td class="nowrap">${CR.can_edit ? `${r.builtin ? "" : `<button class="btn small" type="button" data-credit="${r.id}">Edit</button>`}
          <button class="btn small" type="button" data-crcopy="${r.id}">Copy</button>
          ${r.builtin ? "" : `<button class="btn small danger" type="button" data-crdel="${r.id}">Delete</button>`}` : ""}</td></tr>`).join("")}
      </tbody></table></div><span class="status" id="crStatus"></span></div>
    <div class="card"><div class="table-wrap"><table><thead><tr><th>Client</th><th>Routers</th><th>Online</th><th>Offline</th>
      <th title="The ceiling for this client's own users - their role (below) decides who actually gets it">Client users: Winbox</th><th>Client users: site-to-site VPNs</th>
      <th title="Lets this client's users view their own IP addresses (read-only)">Client users: IPAM</th></tr></thead><tbody>
      ${orgs.map((o) => `<tr><td>${esc(o.name)}</td><td>${o.devices}</td><td>${o.online || 0}</td><td>${o.offline ? `<span class="status err">${o.offline}</span>` : 0}</td>
        <td>${can("clients") ? `<select data-oacc="${o.id}" data-k="winbox" aria-label="Winbox for ${esc(o.name)}'s admins">${[["off", "Off"], ["read", "Read-only"], ["full", "Full"]].map(([k, l]) =>
          `<option value="${k}" ${o.client_winbox === k ? "selected" : ""}>${l}</option>`).join("")}</select>` : esc({ off: "Off", read: "Read-only", full: "Full" }[o.client_winbox] || "Off")}</td>
        <td>${can("clients") ? `<label class="small"><input type="checkbox" data-oacc="${o.id}" data-k="vpn" ${o.client_vpn ? "checked" : ""}> Allowed</label>` : o.client_vpn ? "Allowed" : "Off"}</td>
        <td>${can("clients") ? `<label class="small"><input type="checkbox" data-oacc="${o.id}" data-k="ipam" ${o.client_ipam ? "checked" : ""}> Allowed</label>` : o.client_ipam ? "Allowed" : "Off"}</td></tr>`).join("")
        || `<tr><td colspan="7" class="muted">No clients yet.</td></tr>`}
    </tbody></table></div>
    <p class="small muted">Off by default. Winbox gives the client's admins a Winbox session to their own routers through TikManager (address-locked, 30 minutes,
      a temporary router login - read-only or full, as chosen here). Site-to-site VPNs lets them create and change WireGuard VPNs between their own routers.
      IPAM lets this client's users open the IPAM workspace to view their own subnets and IP addresses, read-only - they can't change anything or see other clients.
      Every session and change is in the audit log.</p><p class="small status" id="oAccStatus"></p></div>`;
  const croleEditor = (r, copy) => {
    const have = new Set(r ? r.perms : []);
    dialog(`<h2>${r && !copy ? `Edit client role: ${esc(r.name)}` : r ? `New client role from ${esc(r.name)}` : "New client role"}</h2>
      <label class="field">Name <input id="crName" maxlength="60" value="${esc(r && !copy ? r.name : r ? `${r.name} (copy)` : "")}"></label>
      <label class="field">Description <input id="crAbout" maxlength="200" value="${esc(r ? r.about || "" : "")}" placeholder="What this role is for"></label>
      <div class="role-perms"><fieldset><legend>Client permissions</legend>${CR.perms.map((p) => `<label class="chk">
          <input type="checkbox" value="${p.id}" ${have.has(p.id) ? "checked" : ""}> ${esc(p.label)}</label>`).join("")}</fieldset></div>
      <p class="small muted">Full Winbox and VPN changes also depend on the per-client switches above - a role only grants what that client is allowed.</p>
      <div class="actions"><button class="btn primary" type="button" id="crSave">Save role</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="crMsg"></span></div>`);
    $("crSave").addEventListener("click", async () => {
      try {
        await post("/api/client-roles", { id: r && !copy ? r.id : "", name: $("crName").value, about: $("crAbout").value,
          perms: [...document.querySelectorAll(".role-perms input:checked")].map((c) => c.value) });
        $("dlg").close(); clients();
      } catch (e) { $("crMsg").textContent = e.message; $("crMsg").className = "status err"; }
    });
  };
  $("croleNew")?.addEventListener("click", () => croleEditor(null));
  document.querySelectorAll("[data-credit]").forEach((b) => b.addEventListener("click", () => croleEditor(CRbyId[b.dataset.credit])));
  document.querySelectorAll("[data-crcopy]").forEach((b) => b.addEventListener("click", () => croleEditor(CRbyId[b.dataset.crcopy], true)));
  document.querySelectorAll("[data-crdel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`Delete the client role ${CRbyId[b.dataset.crdel].name}?`)) return;
    try { await post(`/api/client-roles/${b.dataset.crdel}/delete`); clients(); } catch (e) { $("crStatus").textContent = e.message; $("crStatus").className = "status err"; }
  }));
  document.querySelectorAll("[data-oacc]").forEach((el) => el.addEventListener("change", async () => {
    const body = el.dataset.k === "vpn" ? { vpn: el.checked } : el.dataset.k === "ipam" ? { ipam: el.checked } : { winbox: el.value };
    const st = $("oAccStatus");
    try { await post(`/api/orgs/${el.dataset.oacc}/access`, body); st.textContent = "Saved."; st.className = "small status ok"; }
    catch (err) { st.textContent = err.message; st.className = "small status err"; clients(); }
  }));
  $("oForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await post("/api/orgs", { name: $("oName").value }); clients(); } catch (err) { $("oStatus").textContent = err.message; $("oStatus").className = "status err"; }
  });
}

async function users() {
  const [rows, orgs, croles] = await Promise.all([api("/api/users"), isTech() ? api("/api/orgs") : Promise.resolve([]), api("/api/client-roles")]);
  const croleName = (id) => (croles.roles.find((r) => r.id === id) || {}).name || id;
  const inviteRoles = isTech() ? croles.roles : croles.roles.filter((r) => (croles.assignable || []).includes(r.id));
  $("main").innerHTML = `<h1>Users</h1><p class="muted">${isTech() ? `${staffName()} sign in with Microsoft. Client users are invited and must set up an authenticator app.` : "People in your organization."}</p>
    ${(can("clients") || clientCan("users")) ? `<div class="card"><h2>Invite a client user</h2><form id="iForm" class="row">
      ${isTech() ? `<select id="iOrg" aria-label="Client">${orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>` : ""}
      <input id="iEmail" type="email" placeholder="Email" required aria-label="Email"><input id="iName" placeholder="Name" aria-label="Name">
      <select id="iRole" aria-label="Role">${inviteRoles.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("")}</select>
      ${isTech() ? `<label class="chk" title="Create a client user who signs in with Microsoft (no password/TOTP - Microsoft does MFA). Needs 'Client Microsoft sign-in' turned on in Admin > Settings."><input type="checkbox" id="iMs"> Microsoft sign-in</label>` : ""}
      <button class="btn primary" type="submit">Create</button></form><div id="iResult"></div></div>` : ""}
    <div class="card"><div class="table-wrap"><table><thead><tr><th>Email</th><th>Name</th><th>Type</th>${isTech() ? "<th>Client</th>" : ""}<th>Role</th><th>MFA</th><th>Last sign-in</th><th></th></tr></thead><tbody>
      ${rows.map((u) => `<tr><td>${esc(u.email)}${u.disabled ? ` <span class="pill">disabled</span>` : ""}${u.invited ? ` <span class="pill">invited</span>` : ""}</td>
        <td>${esc(u.name)}</td><td>${u.kind === "tech" ? esc((window.BRAND && window.BRAND.company) || "Staff") : "Client"}</td>${isTech() ? `<td>${esc(u.org || "")}</td>` : ""}<td>${u.kind === "client" ? esc(croleName(u.role)) : esc(u.role)}</td>
        <td>${u.kind === "tech" || u.ms_login ? (u.sso_provider === "oidc" ? "OIDC" : "Microsoft") : u.totp_enabled ? "✓" : "—"}</td><td>${ago(u.last_login)}</td>
        <td class="row">${u.email === me.email ? "" : `
          ${isTech() ? `<button class="btn" type="button" data-edit="${u.id}">Edit</button>` : ""}
          ${u.invited ? `<button class="btn" type="button" data-act="resend" data-id="${u.id}">New link</button>` : ""}
          ${u.kind === "client" && u.totp_enabled ? `<button class="btn" type="button" data-act="reset-mfa" data-id="${u.id}">Reset MFA</button>` : ""}
          ${u.kind === "client" && !u.disabled && can("clients") ? `<button class="btn" type="button" data-viewas="${u.id}" title="See TikManager exactly as this user does (read-only)">View as</button>` : ""}
          <button class="btn" type="button" data-act="${u.disabled ? "enable" : "disable"}" data-id="${u.id}">${u.disabled ? "Enable" : "Disable"}</button>
          <button class="btn danger" type="button" data-act="delete" data-id="${u.id}">Delete</button>`}</td></tr>`).join("")}
    </tbody></table></div></div>`;
  $("iForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/users/invite", { org_id: $("iOrg")?.value, email: $("iEmail").value, name: $("iName").value, role: $("iRole").value, ms_login: $("iMs")?.checked || false });
      if (r.ms) {
        $("iResult").innerHTML = `<p class="status ok">Created. ${esc(r.email)} can now sign in at the sign-in page with <b>Sign in with Microsoft</b> (locked to the <b>${esc(r.domain)}</b> domain). No password needed - Microsoft handles MFA.</p>
          ${r.enabled ? "" : `<p class="status err small">Note: Client Microsoft sign-in is turned off - enable it in Admin &gt; Settings &gt; Microsoft sign-in before they can sign in.</p>`}`;
        setTimeout(users, 4000);
        return;
      }
      $("iResult").innerHTML = `${r.emailed === true ? `<p class="status ok">Invitation emailed.</p><p class="small muted">The link, if you'd rather send it yourself (valid ${r.expires_days} days):</p>`
        : `${typeof r.emailed === "string" ? `<p class="status err">The email couldn't be sent: ${esc(r.emailed)}</p>` : ""}<p>Send this link to the person (valid ${r.expires_days} days). They'll choose a password and set up their authenticator app.</p>`}
        <div class="code">${esc(r.link)}</div>`;
      setTimeout(users, 15000);
    } catch (err) { $("iResult").innerHTML = `<p class="status err">${esc(err.message)}</p>`; }
  });
  document.querySelectorAll("[data-viewas]").forEach((b) => b.addEventListener("click", async () => {
    try { await post(`/api/users/${b.dataset.viewas}/view-as`); location.href = "/#dashboard"; location.reload(); } catch (err) { alert(err.message); }
  }));
  document.querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", () => editUserDialog(rows.find((u) => String(u.id) === b.dataset.edit), orgs)));
  document.querySelectorAll("[data-act]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.act === "delete" && !confirm("Permanently delete this user? This can't be undone.")) return;
    try {
      const r = await post(`/api/users/${b.dataset.id}/${b.dataset.act}`);
      if (r.link) { dialog(`<h2>New invitation link</h2>${r.emailed === true ? `<p class="status ok">Emailed to them.</p>` : typeof r.emailed === "string" ? `<p class="status err">The email couldn't be sent: ${esc(r.emailed)}</p>` : ""}
        <div class="code">${esc(r.link)}</div><div class="actions"><button class="btn" type="button" data-close>Done</button></div>`); }
      else users();
    } catch (err) { alert(err.message); }
  }));
}

// Edit an existing user: name + role for anyone; a client user's assigned clients and sign-in method too.
async function editUserDialog(u, orgs) {
  if (!u) return;
  const isClient = u.kind === "client";
  let roleOpts;
  if (isClient) {
    const CR = await api("/api/client-roles").catch(() => ({ roles: [{ id: "viewer", name: "Viewer" }, { id: "admin", name: "Admin" }] }));
    roleOpts = CR.roles.map((r) => `<option value="${esc(r.id)}"${u.role === r.id ? " selected" : ""}>${esc(r.name)}</option>`).join("");
  } else {
    const R = await api("/api/roles").catch(() => ({ roles: [], no_access: { id: "none", name: "No access" } }));
    roleOpts = [...R.roles, R.no_access].map((r) => `<option value="${esc(r.id)}"${u.role === r.id ? " selected" : ""}>${esc(r.name)}</option>`).join("");
  }
  const cur = new Set((u.org_ids || []).map(String));
  const clientsField = isClient ? `<label class="field">Clients <span class="small muted">(hold Ctrl/Cmd to choose several; the first is their main one)</span>
      <select id="euOrgs" multiple size="${Math.min(8, Math.max(3, orgs.length))}">${orgs.map((o) => `<option value="${o.id}"${cur.has(String(o.id)) ? " selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : "";
  const signinField = isClient ? `<label class="field">Sign-in method
      <select id="euSignin"><option value="password"${u.ms_login ? "" : " selected"}>Password + authenticator</option><option value="microsoft"${u.ms_login && u.sso_provider !== "oidc" ? " selected" : ""}>Microsoft only</option><option value="oidc"${u.sso_provider === "oidc" ? " selected" : ""}>Single sign-on (OIDC)</option></select>
      <span class="small muted">SSO (Microsoft / OIDC): no password, the identity provider does MFA, locked to their email domain. Switching to password sends a fresh setup link; switching to SSO drops the current password/authenticator. OIDC needs "Client OIDC sign-in" on in Admin → Settings.</span></label>` : "";
  dialog(`<h2>Edit ${esc(u.email)}</h2>
    <label class="field">Name <input id="euName" value="${esc(u.name)}" maxlength="120"></label>
    <label class="field">Role <select id="euRole">${roleOpts}</select></label>
    ${clientsField}${signinField}
    <div id="euStatus" class="status"></div>
    <div class="actions"><button class="btn primary" type="button" id="euSave">Save</button><button class="btn" type="button" data-close>Cancel</button></div>`);
  const st = (m, ok) => { $("euStatus").textContent = m; $("euStatus").className = `status ${ok ? "ok" : "err"}`; };
  $("euSave").addEventListener("click", async () => {
    const body = { name: $("euName").value, role: $("euRole").value };
    if (isClient) {
      body.org_ids = [...$("euOrgs").selectedOptions].map((o) => +o.value);
      body.sign_in = $("euSignin").value;
      if (!body.org_ids.length) return st("Pick at least one client.");
    }
    $("euSave").disabled = true;
    try {
      const r = await post(`/api/users/${u.id}/edit`, body);
      $("dlg").close();
      if (r.link) dialog(`<h2>Password setup link</h2>${r.emailed === true ? `<p class="status ok">Emailed to them.</p>` : typeof r.emailed === "string" ? `<p class="status err">The email couldn't be sent: ${esc(r.emailed)}</p>` : `<p class="small muted">Send this link to the person (valid ${r.expires_days} days):</p>`}
        <div class="code">${esc(r.link)}</div><div class="actions"><button class="btn" type="button" data-close>Done</button></div>`);
      users();
    } catch (e) { $("euSave").disabled = false; st(e.message); }
  });
}

// --- Admin: branding, technicians, system ---------------------------------------------------------------------
const ADMIN_TABS = [["branding", "Branding"], ["techs", "Technicians"], ["integrations", "Integrations"], ["keys", "Keys & expiry"], ["connections", "Connections"], ["api", "API access"], ["collectors", "Collectors"], ["security", "Updates & Security"], ["system", "Settings"]];
const adminTabOk = (k) => ({ branding: can("settings"), techs: can("techs") || isTech(), integrations: can("integrations"), keys: can("integrations"), connections: can("settings"), api: can("settings"), collectors: can("settings"), security: can("settings"), system: can("settings") || can("alerts") })[k];
async function admin(tab) {
  tab = tab && adminTabOk(tab) ? tab : (ADMIN_TABS.find(([k]) => adminTabOk(k)) || ["techs"])[0];
  $("main").innerHTML = `<h1>Admin</h1><div class="tabs" role="tablist">
      ${ADMIN_TABS.filter(([k]) => adminTabOk(k)).map(([k, l]) => `<button type="button" role="tab" data-tab="${k}" class="${k === tab ? "active" : ""}">${l}</button>`).join("")}
    </div><div id="adminBody"></div>`;
  document.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => admin(b.dataset.tab)));
  const tabs = { branding: adminBranding, techs: adminTechs, integrations: adminIntegrations, keys: adminKeys, connections: adminConnections, api: adminApi, collectors: adminCollectors, security: adminSecurity, system: adminSystem };
  await (tabs[tab] || adminBranding)();
}

async function adminBranding() {
  const b = await api("/api/branding");
  $("adminBody").innerHTML = `<div class="card"><h2>Branding</h2><p class="muted">Shown to everyone, including clients on the sign-in page.</p>
    <div class="grid2">
      <label class="field">Product name <input id="bProduct" value="${esc(b.product)}" maxlength="60"></label>
      <label class="field">Company name <input id="bCompany" value="${esc(b.company)}" maxlength="60"></label>
      <label class="field">Accent colour <span class="row"><input id="bAccent" type="color" value="${esc(b.accent)}"><span class="mono" id="bAccentHex">${esc(b.accent)}</span></span></label>
      <label class="field">Support email (shown to clients) <input id="bEmail" type="email" value="${esc(b.support_email)}" maxlength="120"></label>
      <label class="field">Support phone <input id="bPhone" value="${esc(b.support_phone)}" maxlength="40"></label>
    </div>
    <label class="field">Message on the sign-in page <textarea id="bMsg" rows="2" maxlength="500">${esc(b.login_message)}</textarea></label>
    <div class="actions"><button class="btn primary" type="button" id="bSave">Save branding</button><span class="status" id="bStatus"></span></div></div>
    <div class="card"><h2>Logo</h2><p class="muted">PNG, JPEG or WebP, up to 512 KB; wide logos look best (about 4:1). Shown next to the product name.</p>
      <div class="row">${b.logo_url ? `<img class="logo-preview" src="${esc(b.logo_url)}" alt="Current logo">` : `<span class="muted">No logo yet.</span>`}
        <input type="file" id="bLogo" accept="image/png,image/jpeg,image/webp">
        ${b.logo_url ? `<button class="btn danger" type="button" id="bLogoRemove">Remove logo</button>` : ""}<span class="status" id="lStatus"></span></div></div>`;
  $("bAccent").addEventListener("input", () => { $("bAccentHex").textContent = $("bAccent").value; applyBrand({ ...b, accent: $("bAccent").value }); });
  const say = (id, t, k) => { $(id).textContent = t; $(id).className = `status ${k || ""}`; };
  $("bSave").addEventListener("click", async () => {
    try {
      const r = await post("/api/admin/branding", { product: $("bProduct").value, company: $("bCompany").value, accent: $("bAccent").value,
        support_email: $("bEmail").value, support_phone: $("bPhone").value, login_message: $("bMsg").value });
      applyBrand(r); say("bStatus", "Saved.", "ok");
    } catch (e) { say("bStatus", e.message, "err"); }
  });
  $("bLogo").addEventListener("change", () => {
    const f = $("bLogo").files[0];
    if (!f) return;
    if (f.size > 512 * 1024) { say("lStatus", "That file is over 512 KB.", "err"); return; }
    const rd = new FileReader();
    rd.onload = async () => {
      try { const r = await post("/api/admin/branding/logo", { data: rd.result }); applyBrand(r); adminBranding(); }
      catch (e) { say("lStatus", e.message, "err"); }
    };
    rd.readAsDataURL(f);
  });
  $("bLogoRemove")?.addEventListener("click", async () => { const r = await post("/api/admin/branding/logo", { data: "" }); applyBrand(r); adminBranding(); });
}

async function adminTechs() {
  const [all, R] = await Promise.all([api("/api/users"), api("/api/roles")]);
  const techs = all.filter((u) => u.kind === "tech");
  const roleList = [...R.roles, R.no_access];
  const byId = Object.fromEntries(roleList.map((r) => [r.id, r]));
  const edit = R.can_edit;
  const groups = [...new Set(R.perms.map((p) => p.group))];
  $("adminBody").innerHTML = `<div class="card"><h2>Technicians</h2><p class="muted">${staffName()} sign in with Microsoft and appear here after their first sign-in.
      What each role can change is below (Roles). Everyone can look at everything their role lets them open.</p>
    <div class="row tech-default"><label class="field">New Microsoft sign-ins get <select id="tDefault" ${edit ? "" : "disabled"}>
        ${roleList.filter((r) => r.id !== "admin").map((r) => `<option value="${r.id}" ${R.default === r.id ? "selected" : ""}>${esc(r.name)}</option>`).join("")}</select></label>
      <span class="small muted">"No access (waiting)" lets them sign in but nothing more until you give them a role here. Addresses listed as administrators in the
        server's settings are always administrators.</span></div>
    <div class="table-wrap"><table><thead><tr><th>Email</th><th>Name</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead><tbody>
    ${techs.map((u) => `<tr><td>${esc(u.email)}${u.disabled ? ` <span class="pill">disabled</span>` : ""}${u.role === "none" ? ` <span class="pill up-sched">waiting for a role</span>` : ""}</td><td>${esc(u.name)}</td>
      <td><select data-role="${u.id}" ${u.email === me.email || !edit || (u.role === "admin" && !R.is_admin) ? "disabled" : ""} aria-label="Role for ${esc(u.email)}">
        ${roleList.filter((r) => r.id !== "admin" || R.is_admin || u.role === "admin").map((r) => `<option value="${r.id}" ${u.role === r.id ? "selected" : ""}>${esc(r.name)}</option>`).join("")}
        ${byId[u.role] ? "" : `<option selected>${esc(u.role)} (missing)</option>`}</select></td>
      <td>${ago(u.last_login)}</td><td class="nowrap">${u.email === me.email || !edit ? "" : `<button class="btn" type="button" data-act="${u.disabled ? "enable" : "disable"}" data-id="${u.id}">${u.disabled ? "Enable" : "Disable"}</button>
        <button class="btn" type="button" data-act="reset-mfa" data-id="${u.id}" title="Unlinks the Microsoft account (for a renamed or replaced account) and resets the authenticator app">Reset sign-in</button>
        <button class="btn danger" type="button" data-act="delete" data-id="${u.id}">Delete</button>`}</td></tr>`).join("")}
    </tbody></table></div><span class="status" id="tStatus"></span></div>
    <div class="card"><div class="row"><h2>Roles</h2><span class="spacer"></span>${edit ? `<button class="btn primary" type="button" id="roleNew">New role</button>` : ""}</div>
      <p class="small muted">A role is a set of permissions - what someone can change. Built-in roles can't be edited; <b>Copy</b> one to start your own.</p>
      <div class="table-wrap"><table class="role-table"><thead><tr><th>Role</th>${groups.map((g) => `<th>${esc(g)}</th>`).join("")}<th>People</th><th></th></tr></thead><tbody>
      ${R.roles.map((r) => `<tr><td><b>${esc(r.name)}</b>${r.builtin ? ` <span class="pill">built-in</span>` : ""}<div class="small muted">${esc(r.about || "")}</div></td>
        ${groups.map((g) => { const ps = R.perms.filter((p) => p.group === g), n = ps.filter((p) => r.perms.includes(p.id)).length;
          return `<td class="small" title="${esc(ps.filter((p) => r.perms.includes(p.id)).map((p) => p.label).join("\n"))}">${n === ps.length ? "All" : n ? `${n} of ${ps.length}` : `<span class="muted">—</span>`}</td>`; }).join("")}
        <td>${r.users}</td><td class="nowrap">${edit ? `${r.builtin ? "" : `<button class="btn small" type="button" data-redit="${r.id}">Edit</button>`}
          <button class="btn small" type="button" data-rcopy="${r.id}">Copy</button>
          ${r.builtin ? "" : `<button class="btn small danger" type="button" data-rdel="${r.id}">Delete</button>`}` : ""}</td></tr>`).join("")}
      </tbody></table></div><span class="status" id="rStatus"></span></div>`;
  const msg = (id, m, ok) => { $(id).textContent = m; $(id).className = `status ${ok ? "ok" : "err"}`; };
  $("tDefault")?.addEventListener("change", async (e) => { try { await post("/api/roles/default", { role: e.target.value }); msg("tStatus", "Saved.", true); } catch (err) { msg("tStatus", err.message); } });
  document.querySelectorAll("[data-role]").forEach((s) => s.addEventListener("change", async () => {
    try { await post(`/api/users/${s.dataset.role}/role`, { role: s.value }); msg("tStatus", "Saved.", true); adminTechs(); }
    catch (e) { msg("tStatus", e.message); adminTechs(); }
  }));
  document.querySelectorAll("#adminBody [data-act]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.act === "delete" && !confirm("Permanently delete this technician? This can't be undone.")) return;
    try { await post(`/api/users/${b.dataset.id}/${b.dataset.act}`); adminTechs(); } catch (e) { msg("tStatus", e.message); } }));
  const editor = (r, copy) => {
    const have = new Set(r ? r.perms : []);
    dialog(`<h2>${r && !copy ? `Edit role: ${esc(r.name)}` : r ? `New role from ${esc(r.name)}` : "New role"}</h2>
      <label class="field">Name <input id="reName" maxlength="60" value="${esc(r && !copy ? r.name : r ? `${r.name} (copy)` : "")}"></label>
      <label class="field">Description <input id="reAbout" maxlength="200" value="${esc(r ? r.about || "" : "")}" placeholder="What this role is for"></label>
      <div class="role-perms">${groups.map((g) => `<fieldset><legend>${esc(g)}</legend>${R.perms.filter((p) => p.group === g).map((p) => `<label class="chk">
          <input type="checkbox" value="${p.id}" ${have.has(p.id) ? "checked" : ""} ${!R.is_admin && !me.perms.includes(p.id) ? "disabled title=\"You can only give permissions you have\"" : ""}> ${esc(p.label)}</label>`).join("")}</fieldset>`).join("")}</div>
      <p class="small muted">Without a permission, people with this role can still look but not change (Winbox opens read-only).</p>
      <div class="actions"><button class="btn primary" type="button" id="reSave">Save role</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="reMsg"></span></div>`);
    $("reSave").addEventListener("click", async () => {
      try {
        await post("/api/roles", { id: r && !copy ? r.id : "", name: $("reName").value, about: $("reAbout").value,
          perms: [...document.querySelectorAll(".role-perms input:checked")].map((c) => c.value) });
        $("dlg").close(); adminTechs();
      } catch (e) { msg("reMsg", e.message); }
    });
  };
  $("roleNew")?.addEventListener("click", () => editor(null));
  document.querySelectorAll("[data-redit]").forEach((b) => b.addEventListener("click", () => editor(byId[b.dataset.redit])));
  document.querySelectorAll("[data-rcopy]").forEach((b) => b.addEventListener("click", () => editor(byId[b.dataset.rcopy], true)));
  document.querySelectorAll("[data-rdel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`Delete the role ${byId[b.dataset.rdel].name}?`)) return;
    try { await post(`/api/roles/${b.dataset.rdel}/delete`); adminTechs(); } catch (e) { msg("rStatus", e.message); }
  }));
}

// --- Network > ISPs (isp.py): every ISP the routers use, which routers / links are on it, and known problems ---------------
const ispView = { open: null };
const ISP_STATE = { up: ["dot on", "up"], down: ["dot off", "down"], "router offline": ["dot off", "router offline"], unknown: ["dot pending", "unknown (router offline)"] };
// Outside views of an ISP, as links only (their data isn't copied into TikManager): IODA (Georgia Tech) measures each
// network itself; GeoBlackout collects outage reports from the public, for the countries below (country code -> its path).
const GEOBLACKOUT = { US: "us", CA: "en-ca", MX: "mx", GT: "gt", AR: "ar", BR: "br", CL: "cl", CO: "co", PE: "pe", VE: "ve", BE: "be", DK: "dk", DE: "de",
  ES: "es", FR: "fr", IE: "ie", IT: "it", NL: "nl", NO: "no", AT: "at", PL: "pl", PT: "pt", CH: "ch", FI: "fi", SE: "se", GB: "uk", ZA: "za", IN: "en-in",
  ID: "id", SG: "en-sg", TR: "tr", JP: "jp", AU: "au", NZ: "nz" };
function ispElsewhere(g) {
  const a = (href, text, title) => `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" title="${esc(title)}">${esc(text)}</a>`;
  const links = [g.asn ? a(`https://ioda.inetintel.cc.gatech.edu/asn/${Number(g.asn)}`, `IODA (AS${Number(g.asn)})`, "Georgia Tech's outage measurements for this network") : "",
    GEOBLACKOUT[g.cc] ? a(`https://geoblackout.com/${GEOBLACKOUT[g.cc]}`, `GeoBlackout (${g.cc})`, "Outage reports from the public in this country") : ""].filter(Boolean);
  return links.length ? `<p class="small isp-else">Check elsewhere: ${links.join(" · ")}</p>` : "";
}

async function ispsPage() {
  const x = await api("/api/isps");
  const bad = x.isps.filter((g) => g.outage || g.radar.some((r) => r.ongoing));
  const day = (s) => s ? new Date(s).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "";
  $("main").innerHTML = `<div class="row"><div><h1>ISPs</h1><p class="muted">Every internet provider your routers use - found from each internet link's public address
      (or, behind a modem's NAT, the address the router reaches TikManager from), every 10 minutes - and whether one seems to be down.</p></div>
      <span class="spacer"></span>${x.can_detect ? `<button class="btn" type="button" id="ispDetect">Check now</button>` : ""}</div>
    ${bad.length ? `<div class="ab-warn"><b>${bad.length} ISP${bad.length === 1 ? "" : "s"} with problems:</b> ${bad.map((g) => esc(g.name)).join(", ")} - several of your routers on
      ${bad.length === 1 ? "it" : "each"} lost the link or went offline together${bad.some((g) => g.radar.some((r) => r.ongoing)) ? ", or Cloudflare Radar reports an outage" : ""}. Probably the ISP, not the sites.</div>` : ""}
    ${x.geo ? "" : `<div class="ab-warn small">ISP names come from the IPinfo data - add your free IPinfo token on Security &gt; Blocking (Region blocking) first.</div>`}
    <div class="card">${x.isps.length ? `<div class="isp-list">${x.isps.map((g) => {
        const ongoing = g.radar.filter((r) => r.ongoing);
        return `<div class="isp ${ispView.open === g.key ? "open" : ""}">
          <button type="button" class="isp-head" data-ispopen="${esc(g.key)}" aria-expanded="${ispView.open === g.key}">
            <span><b>${esc(g.name)}</b> <span class="small muted">${g.asn ? `AS${g.asn}` : ""}${g.cc ? ` · ${esc(g.cc)}` : ""} · ${g.routers} router${g.routers === 1 ? "" : "s"}, ${g.links.length} link${g.links.length === 1 ? "" : "s"}</span></span>
            <span class="isp-sum">${g.outage ? `<span class="pill up-failed">possible outage</span>` : ""}${ongoing.length ? `<span class="pill up-failed">Radar: outage</span>` : ""}
              ${g.down ? `<span class="pill up-sched">${g.down} link${g.down === 1 ? "" : "s"} down</span>` : ""}${g.offline ? `<span class="pill up-sched">${g.offline} router${g.offline === 1 ? "" : "s"} offline</span>` : ""}
              ${!g.affected && !ongoing.length ? `<span class="pill up-done">OK</span>` : ""}</span></button>
          ${ispView.open === g.key ? `<div class="isp-body">${ispElsewhere(g)}
            ${g.radar.length ? `<div class="isp-radar">${g.radar.map((r) => `<div class="small"><b>${r.ongoing ? "Ongoing" : "Ended"}</b> - ${esc(r.summary || r.cause || "outage")}
              <span class="muted">${day(r.start)}${r.end ? ` to ${day(r.end)}` : ""}</span>${r.link ? ` <a href="${esc(safeUrl(r.link))}" target="_blank" rel="noopener noreferrer">details</a>` : ""}</div>`).join("")}
              <div class="small muted">Cloudflare Radar - last 7 days</div></div>` : ""}
            <div class="table-wrap"><table><thead><tr><th>Router</th><th>Link</th><th>Status</th><th>Public address</th><th>Since</th></tr></thead><tbody>
            ${g.links.map((l) => { const [dot, label] = ISP_STATE[l.state] || ["dot pending", l.state];
              return `<tr class="click" data-dev="${l.device_id}"><td>${esc(l.router)}${!me.org && l.org ? ` <span class="muted small">${esc(l.org)}</span>` : ""}</td>
                <td><span class="mono">${esc(l.link)}</span>${l.comment ? ` <span class="muted small">${esc(l.comment)}</span>` : ""}${l.active ? ` <span class="pill" title="Carries the router's traffic now">active</span>` : ""}</td>
                <td class="small"><span class="${dot}"></span>${esc(label)}</td>
                <td class="small"><span class="mono">${esc(l.ip)}</span>${l.how ? `<div class="muted">${esc(l.how)}${l.stale ? " · last seen" : ""}</div>` : ""}</td>
                <td class="small nowrap">${l.since && l.state !== "up" ? ago(l.since) : ""}</td></tr>`; }).join("")}</tbody></table></div></div>` : ""}</div>`; }).join("")}</div>`
      : `<p class="muted">No ISPs found yet. They're looked up every 10 minutes${x.geo ? "" : " once the IPinfo data is downloaded"}.</p>`}</div>
    ${x.undetected.length ? `<div class="card"><h2>Routers without a detected ISP (${x.undetected.length})</h2><p class="small muted">Their internet links have private addresses and
      TikManager couldn't see the public address they reach it from yet (or there's no IPinfo data for it). Backup links behind a modem show up once they've carried traffic.</p>
      <p class="small">${x.undetected.map((r) => `<a href="#router/${r.id}">${esc(r.name)}</a>${r.org && !me.org ? ` <span class="muted">${esc(r.org)}</span>` : ""}`).join(" · ")}</p></div>` : ""}
    <div class="card"><h2>Cloudflare Radar</h2><p class="small muted">Optional: Cloudflare's verified internet outages for each ISP above (free - create an API token with
      <b>Radar Read</b> at dash.cloudflare.com &gt; My Profile &gt; API Tokens). Checked every 30 minutes.</p>
      <p class="small">${x.radar.configured ? `Connected${x.radar.at ? ` · checked ${ago(x.radar.at)}` : ""}` : "Not set up"}${x.radar.error ? ` <span class="status err">${esc(x.radar.error)}</span>` : ""}</p>
      ${x.can_token ? `<div class="row"><input id="cfToken" type="password" autocomplete="new-password" spellcheck="false" placeholder="${x.radar.configured ? "saved - leave blank to keep" : "API token"}">
        <button class="btn" type="button" id="cfSave">Save token</button>${x.radar.configured ? `<button class="btn" type="button" id="cfTest">Test</button><button class="btn ghost" type="button" id="cfClear">Remove</button>` : ""}<span class="status small" id="cfMsg"></span></div>` : ""}</div>`;
  const again = () => ispsPage().catch((e) => { $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; });
  bindRows();
  $("main").querySelectorAll("[data-ispopen]").forEach((b) => b.addEventListener("click", () => { ispView.open = ispView.open === b.dataset.ispopen ? null : b.dataset.ispopen; again(); }));
  $("ispDetect")?.addEventListener("click", async (e) => { e.target.disabled = true; e.target.textContent = "Checking…"; await post("/api/isps/detect"); setTimeout(again, 4000); });
  const tok = async (body) => { try { await post("/api/isps/radar-token", body); $("cfMsg").textContent = "Saved."; $("cfMsg").className = "status small ok"; setTimeout(again, 3000); }
    catch (e) { $("cfMsg").textContent = e.message; $("cfMsg").className = "status small err"; } };
  $("cfSave")?.addEventListener("click", () => tok({ token: $("cfToken").value }));
  $("cfClear")?.addEventListener("click", () => tok({ clear: true }));
  $("cfTest")?.addEventListener("click", async (e) => {
    e.target.disabled = true; $("cfMsg").textContent = "Testing…"; $("cfMsg").className = "status small";
    try { const r = await post("/api/isps/radar-test"); $("cfMsg").textContent = r.detail; $("cfMsg").className = `status small ${r.ok ? "ok" : "err"}`; }
    catch (err) { $("cfMsg").textContent = err.message; $("cfMsg").className = "status small err"; }
    e.target.disabled = false;
  });
}

// --- Critical checks (checks.py): addresses a client's routers must reach, pinged from each router ------------------------
const ckView = { org: "", open: null, q: "" };
const ckState = (r) => !r.online ? ["", "router offline"] : r.up === 1 ? ["up-done", "reachable"] : r.up === 0 ? ["up-failed", "unreachable"]
  : r.fails ? ["up-sched", `failing (${r.fails})`] : ["up-cancelled", "waiting"];
const ckScope = (c, routers) => {
  const ex = c.exclude.length ? ` · ${c.exclude.length} excluded` : "";
  if (c.scope === "all") return `all routers${ex}`;
  if (c.scope === "tag") return `routers tagged ${esc(c.tag)}${ex}`;
  return c.routers.map((id) => esc((routers || []).find((r) => r.id === id)?.name || `#${id}`)).join(", ");
};
async function checkEditor(c, preset = {}) {
  const x = await api(`/api/checks${(c?.org_id || preset.org_id) ? `?org_id=${c?.org_id || preset.org_id}` : ""}`);
  const cur = { org_id: c?.org_id || preset.org_id || x.orgs[0]?.id, name: c?.name || "", target: c?.target || "", scope: c?.scope || preset.scope || "all",
    tag: c?.tag || "", routers: c?.routers || preset.routers || [], exclude: c?.exclude || [], from_lan: c ? !!c.from_lan : false, fail_after: c?.fail_after || 3,
    enabled: c ? !!c.enabled : true, notes: c?.notes || "" };
  const draw = async () => {
    const all = (await api(`/api/checks?org_id=${cur.org_id}`)).routers;
    const tags = [...new Set(all.flatMap((r) => r.tags))].sort();
    const box = (name, list) => `<div class="ck-routers">${all.map((r) => `<label class="chk"><input type="checkbox" name="${name}" value="${r.id}" ${list.includes(r.id) ? "checked" : ""}>
      <span class="dot ${r.online ? "on" : "off"}"></span>${esc(r.name)}${r.tags.length ? ` <span class="muted small">${r.tags.map(esc).join(", ")}</span>` : ""}</label>`).join("") || `<span class="small muted">This client has no routers.</span>`}</div>`;
    dialog(`<h2>${c ? "Edit critical check" : "New critical check"}</h2>
      <div class="grid2"><label class="field">Client <select id="ckOrg" ${preset.org_id ? "disabled" : ""}>${x.orgs.map((o) => `<option value="${o.id}" ${o.id === +cur.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>
        <label class="field">Name <input id="ckName" maxlength="80" value="${esc(cur.name)}" placeholder="File server"></label>
        <label class="field">Address to reach <input id="ckTarget" maxlength="120" value="${esc(cur.target)}" placeholder="192.168.100.5" spellcheck="false"></label>
        <label class="field">Down after <select id="ckFail">${[1, 2, 3, 5, 10].map((n) => `<option value="${n}" ${cur.fail_after === n ? "selected" : ""}>${n} failed round${n === 1 ? "" : "s"} (${n} min)</option>`).join("")}</select></label></div>
      <div class="small muted">Which routers must reach it</div>
      <div class="seg ck-scope" role="group">${[["all", "All the client's routers"], ["tag", "Routers with a tag"], ["routers", "Chosen routers"]].map(([k, l]) =>
        `<button type="button" data-ckscope="${k}" class="${cur.scope === k ? "on" : ""}">${l}</button>`).join("")}</div>
      ${cur.scope === "tag" ? `<label class="field">Tag <select id="ckTag"><option value="">Pick a tag…</option>${tags.map((t) => `<option ${t === cur.tag ? "selected" : ""}>${esc(t)}</option>`).join("")}</select></label>
        ${tags.length ? "" : `<p class="small muted">None of this client's routers has a tag yet - add tags on the router pages (Settings).</p>`}` : ""}
      ${cur.scope === "routers" ? `<div class="small muted">Routers</div>${box("ckR", cur.routers)}` : `<details ${cur.exclude.length ? "open" : ""}><summary class="small">Exclusions - routers that don't need it (${cur.exclude.length})</summary>${box("ckX", cur.exclude)}</details>`}
      <label class="chk"><input type="checkbox" id="ckLan" ${cur.from_lan ? "checked" : ""}> Ping from the router's LAN address (for site-to-site VPNs that only carry LAN-to-LAN traffic)</label>
      <label class="chk"><input type="checkbox" id="ckOn" ${cur.enabled ? "checked" : ""}> Checking (untick to pause it)</label>
      <label class="field">Notes <input id="ckNotes" maxlength="300" value="${esc(cur.notes)}" placeholder="Why it matters, who to call"></label>
      <div class="actions"><button class="btn primary" type="button" id="ckSave">Save check</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="ckMsg"></span></div>`);
    const keep = () => Object.assign(cur, { org_id: +$("ckOrg").value, name: $("ckName").value, target: $("ckTarget").value, fail_after: +$("ckFail").value,
      tag: $("ckTag")?.value ?? cur.tag, from_lan: $("ckLan").checked, enabled: $("ckOn").checked, notes: $("ckNotes").value,
      routers: $("ckTag") || document.querySelector("[name=ckX]") ? cur.routers : [...document.querySelectorAll("[name=ckR]:checked")].map((i) => +i.value),
      exclude: document.querySelector("[name=ckX]") ? [...document.querySelectorAll("[name=ckX]:checked")].map((i) => +i.value) : cur.exclude });
    document.querySelectorAll("[data-ckscope]").forEach((b) => b.addEventListener("click", () => { keep(); cur.scope = b.dataset.ckscope; draw(); }));
    $("ckOrg").addEventListener("change", () => { keep(); cur.routers = []; cur.exclude = []; draw(); });
    $("ckSave").addEventListener("click", async () => {
      keep();
      try { await post("/api/checks", { ...cur, id: c?.id || 0 }); $("dlg").close(); if (view === "checks") checksPage(); else if ($("ckRoot")) routerChecks(preset.device); }
      catch (e) { $("ckMsg").textContent = e.message; $("ckMsg").className = "status err"; }
    });
  };
  draw();
}

async function checksPage() {
  const x = await api(`/api/checks${ckView.org ? `?org_id=${ckView.org}` : ""}`);
  const down = x.checks.reduce((n, c) => n + c.down, 0);
  $("main").innerHTML = `<div class="row"><div><h1>Critical checks</h1><p class="muted">Addresses a client's routers must be able to reach - a file server, a phone
      system, the other end of a VPN. Each router pings them every minute; one that stops answering raises an alert (Alerts &gt; Critical check down).</p></div>
      <span class="spacer"></span>${x.can_edit ? `<button class="btn primary" type="button" id="ckNew">New check</button>` : ""}</div>
    <div class="card"><div class="row"><select id="ckOrgF" aria-label="Client"><option value="">All clients</option>${x.orgs.map((o) => `<option value="${o.id}" ${String(o.id) === ckView.org ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select>
        <input id="ckQ" type="search" placeholder="Filter by check, address, client or router" aria-label="Filter checks" value="${esc(ckView.q)}">
        <span class="spacer"></span><span class="small ${down ? "status err" : "muted"}">${down ? `${down} router${down === 1 ? " can't" : "s can't"} reach a critical address` : `${x.checks.length} check${x.checks.length === 1 ? "" : "s"}${x.checks.length ? " - all reachable" : ""}`}</span></div>
      <div id="ckHits" class="ck-hits"></div>
      ${x.checks.length ? `<div class="ck-list">${x.checks.map((c) => `<div class="ck ${ckView.open === c.id ? "open" : ""}" data-cktext="${esc([c.name, c.target, c.org, c.tag].join(" ").toLowerCase())}" data-ckrouters="${esc(c.results.map((r) => r.name).join("|").toLowerCase())}">
          <button type="button" class="ck-head" data-ckopen="${c.id}" aria-expanded="${ckView.open === c.id}">
            <span class="ck-name"><b>${esc(c.name)}</b> <span class="mono small">${esc(c.target)}</span>${c.enabled ? "" : ` <span class="pill">paused</span>`}
              <span class="small muted">· ${esc(c.org || "")} · ${ckScope(c, x.routers)}</span></span>
            <span class="ck-sum">${c.down ? `<span class="pill up-failed">${c.down} down</span>` : ""}<span class="pill up-done">${c.up} up</span>${c.waiting ? `<span class="pill">${c.waiting} waiting</span>` : ""}</span></button>
          ${ckView.open === c.id ? `<div class="ck-body">${c.notes ? `<p class="small">${esc(c.notes)}</p>` : ""}
            ${c.results.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Status</th><th>Reply</th><th>Since</th><th>Checked</th><th></th></tr></thead><tbody>
              ${c.results.map((r) => { const [cls, l] = ckState(r); return `<tr><td><a href="#router/${r.device_id}">${esc(r.name)}</a></td><td><span class="pill ${cls}">${l}</span>${r.up === 0 && r.detail ? `<div class="small muted">${esc(r.detail)}</div>` : ""}</td>
                <td class="small">${[r.latency != null ? `${r.latency} ms` : "", r.loss ? `${r.loss}% lost` : ""].filter(Boolean).join(" · ")}</td><td class="small nowrap">${r.since && r.up != null ? ago(r.since) : ""}</td>
                <td class="small nowrap">${r.last_at ? ago(r.last_at) : ""}</td>
                <td>${x.can_edit ? `<button class="linkish small" type="button" data-ckex="${c.id}:${r.device_id}">Exclude</button>` : ""}</td></tr>`; }).join("")}</tbody></table></div>`
              : `<p class="small muted">No router this check applies to.</p>`}
            ${x.can_edit ? `<div class="actions"><button class="btn small" type="button" data-ckedit="${c.id}">Edit</button><button class="btn small" type="button" data-ckrun="${c.id}">Check now</button>
              <button class="btn small danger" type="button" data-ckdel="${c.id}">Delete</button></div>` : ""}</div>` : ""}</div>`).join("")}</div>`
        : `<p class="muted">No critical checks${ckView.org ? " for this client" : ""} yet.${x.can_edit ? " New check adds one - for all of a client's routers, the ones with a tag, or chosen routers." : ""}</p>`}</div>`;
  const again = () => checksPage().catch((e) => { $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; });
  $("ckNew")?.addEventListener("click", () => checkEditor(null, ckView.org ? { org_id: +ckView.org } : {}));
  $("ckOrgF").addEventListener("change", (e) => { ckView.org = e.target.value; again(); });
  // filtered in place - no reload, the box keeps its focus. A check matches by its name, address, client or tag, or by one
  // of its routers - and routers that match are listed with their result for each check, above the list
  const ckFilter = () => {
    const q = ckView.q.trim().toLowerCase();
    let shown = 0;
    $("main").querySelectorAll("[data-cktext]").forEach((el) => {
      el.hidden = !!q && !el.dataset.cktext.includes(q) && !el.dataset.ckrouters.split("|").some((n) => n.includes(q));
      shown += el.hidden ? 0 : 1;
    });
    const hits = q ? x.checks.flatMap((c) => c.results.filter((r) => r.name.toLowerCase().includes(q)).map((r) => ({ c, r }))) : [];
    $("ckHits").innerHTML = hits.length ? `<div class="small muted">Routers matching "${esc(ckView.q.trim())}" - ${hits.length} result${hits.length === 1 ? "" : "s"}</div>
      <div class="table-wrap"><table><thead><tr><th>Router</th><th>Check</th><th>Status</th><th>Reply</th><th>Checked</th></tr></thead><tbody>
      ${hits.map(({ c, r }) => { const [cls, l] = ckState(r); return `<tr><td><a href="#router/${r.device_id}">${esc(r.name)}</a></td>
        <td>${esc(c.name)} <span class="mono small muted">${esc(c.target)}</span></td><td><span class="pill ${cls}">${l}</span>${r.up === 0 && r.detail ? `<div class="small muted">${esc(r.detail)}</div>` : ""}</td>
        <td class="small">${r.latency != null ? `${r.latency} ms` : ""}</td><td class="small nowrap">${r.last_at ? ago(r.last_at) : ""}</td></tr>`; }).join("")}</tbody></table></div>` : "";
    let none = $("ckNone");
    if (q && !shown && !none) { $("main").querySelector(".ck-list")?.insertAdjacentHTML("afterend", `<p class="small muted" id="ckNone">No check or router matches.</p>`); }
    else if ((!q || shown) && none) none.remove();
  };
  $("ckQ").addEventListener("input", (e) => { ckView.q = e.target.value; ckFilter(); });
  ckFilter();
  $("main").querySelectorAll("[data-ckopen]").forEach((b) => b.addEventListener("click", () => { const id = +b.dataset.ckopen; ckView.open = ckView.open === id ? null : id; again(); }));
  $("main").querySelectorAll("[data-ckedit]").forEach((b) => b.addEventListener("click", () => checkEditor(x.checks.find((c) => c.id === +b.dataset.ckedit))));
  $("main").querySelectorAll("[data-ckrun]").forEach((b) => b.addEventListener("click", async () => { b.disabled = true; b.textContent = "Checking…"; await post(`/api/checks/${b.dataset.ckrun}/run`); setTimeout(again, 4000); }));
  $("main").querySelectorAll("[data-ckdel]").forEach((b) => b.addEventListener("click", async () => { if (!confirm("Delete this critical check?")) return; await post(`/api/checks/${b.dataset.ckdel}/delete`); again(); }));
  $("main").querySelectorAll("[data-ckex]").forEach((b) => b.addEventListener("click", async () => {
    const [cid, did] = b.dataset.ckex.split(":");
    try { await post(`/api/checks/${cid}/exclude`, { device_id: +did }); again(); } catch (e) { alert(e.message); }
  }));
}

// router page > Overview: the critical checks this router runs
async function routerChecks(d) {
  const x = await api(`/api/devices/${d.id}/checks`);
  const root = $("ckRoot");
  if (!root) return;
  if (!x.checks.length && !x.can_edit) { root.innerHTML = ""; return; }
  root.innerHTML = `<div class="card"><div class="row"><h2>Critical checks</h2><span class="spacer"></span>
      ${x.can_edit && d.org_id ? `<button class="btn small" type="button" id="ckAddHere">Add a check</button>` : ""}</div>
    ${x.checks.length ? `<div class="table-wrap"><table><thead><tr><th>Check</th><th>Status</th><th>Reply</th><th></th></tr></thead><tbody>
      ${x.checks.map((c) => { const r = c.results[0] || {}; const [cls, l] = ckState({ ...r, online: d.online });
        return `<tr><td><b>${esc(c.name)}</b> <span class="mono small">${esc(c.target)}</span>${c.enabled ? "" : ` <span class="pill">paused</span>`}<div class="small muted">${c.scope === "routers" && c.routers.length === 1 ? "this router" : c.scope === "all" ? "all of the client's routers" : c.scope === "tag" ? `routers tagged ${esc(c.tag)}` : "chosen routers"}</div></td>
          <td><span class="pill ${cls}">${l}</span>${r.up === 0 ? `<div class="small muted">${esc(r.detail || "")}${r.since ? ` · since ${ago(r.since)}` : ""}</div>` : ""}</td>
          <td class="small">${r.latency != null ? `${r.latency} ms ` : ""}${r.last_at ? `<span class="muted">${r.latency != null ? "· " : "checked "}${ago(r.last_at)}</span>` : ""}</td>
          <td class="nowrap">${x.can_edit ? `${c.scope !== "routers" || c.routers.length > 1 ? `<button class="linkish small" type="button" data-ckx="${c.id}" title="This router doesn't need it">Exclude this router</button>` : `<button class="linkish small" type="button" data-cke="${c.id}">Edit</button>`}` : ""}</td></tr>`; }).join("")}
      </tbody></table></div>` : `<p class="small muted">None. Add a check to make sure this router can always reach an address - a server, a phone system, the far end of a VPN.
      It's pinged every minute and alerts when it stops answering.</p>`}</div>`;
  $("ckAddHere")?.addEventListener("click", () => checkEditor(null, { org_id: d.org_id, scope: "routers", routers: [d.id], device: d }));
  root.querySelectorAll("[data-cke]").forEach((b) => b.addEventListener("click", () => checkEditor(x.checks.find((c) => c.id === +b.dataset.cke), { device: d })));
  root.querySelectorAll("[data-ckx]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Exclude this router from the check? The other routers keep checking.")) return;
    try { await post(`/api/checks/${b.dataset.ckx}/exclude`, { device_id: d.id }); routerChecks(d); } catch (e) { alert(e.message); }
  }));
}

// --- Admin > Integrations: ConnectWise PSA and IT Glue ---------------------------------------------------------------
// Keys are typed here and stored encrypted on the server; saved secrets are never sent back (the field shows "saved").
const intView = { q: "", open: null, cat: "", iq: "", result: {} };
// Admin > Integrations, laid out like Report Center's: category filter + search on the left, one card per integration
// (status, Edit, Test); Edit opens that integration on its own.
const INTEGRATIONS = [
  { id: "cw", name: "ConnectWise PSA", cat: "PSA & documentation", color: "#0f6cbd", test: true,
    about: "Import companies as clients, link clients, and open alert tickets." },
  { id: "itg", name: "IT Glue", cat: "PSA & documentation", color: "#00a3a3", test: true,
    about: "Document every router as an IT Glue configuration, kept up to date nightly." },
  { id: "mail", name: "Email", cat: "Notifications", color: "#7a5af8", test: "Send a test to me",
    about: "Send alerts, client invitations and tests via Microsoft 365 or SMTP." },
  { id: "teams", name: "Microsoft Teams", cat: "Notifications", color: "#4b53bc", link: "alerts",
    about: "Post alerts to a Teams channel (set up on the Alerts page)." },
  { id: "webhooks", name: "Webhooks", cat: "Notifications", color: "#e8611a", link: "alerts",
    about: "Alerts to Slack, Discord, Telegram, ntfy or any HTTPS endpoint (Alerts page)." },
  { id: "ubnt", name: "UniFi & UISP", cat: "Network", color: "#006fff",
    about: "UniFi (unifi.ui.com) and UISP sites and devices - your accounts and clients' own - each site assigned to a client." },
  { id: "cloudflare", name: "Cloudflare Radar", cat: "Network", color: "#f38020", link: "isps",
    about: "Verified internet outages for the ISPs your routers use (free API token) - set up on Network > ISPs." },
  { id: "ipinfo", name: "IPinfo", cat: "Security", color: "#3f65f5", link: "region",
    about: "Country data (IPinfo Lite, free) for region blocking - set up on Security > Blocking." },
  { id: "github", name: "GitHub script library", cat: "Scripts", color: "#24292f", test: true,
    about: "Browse the community RouterOS script library; share scripts with a token." },
  { id: "offsite", name: "Off-site backup", cat: "Backup", color: "#2e9d5b", link: "system",
    about: "Encrypted copies of TikManager's data to S3, Azure, Google Drive, FTPS/FTP or WebDAV (Admin > Settings)." },
  { id: "entra", name: "Microsoft sign-in", cat: "Sign-in", color: "#0078d4", link: "system",
    about: "Staff sign in with their Microsoft accounts (Entra ID - Admin > Settings)." },
];
const integInitials = (n) => n.replace(/[^A-Za-z0-9 ]/g, "").split(/\s+/).map((w) => w[0]).slice(0, 2).join("").toUpperCase();
function integState(x, r) {
  const res = intView.result[x.id];
  if (x.id === "webhooks") return r.webhooks.count ? ["ok", `${r.webhooks.count} webhook${r.webhooks.count === 1 ? "" : "s"}`] : ["off", "Not set up"];
  if (x.id === "ubnt") { const a = r.ubnt.accounts; return !a.length ? ["off", "Not set up"] : a.some((y) => y.last && !y.last.ok) ? ["err", "A connection failed"] : ["ok", `${a.length} connection${a.length === 1 ? "" : "s"}`]; }
  if (x.id === "github" && !r.github.configured) return ["ok", "Browsing (no token)"];
  if (x.id === "offsite" && r.offsite.configured && r.offsite.last && r.offsite.last.ok === false) return ["err", "Last backup failed"];
  if (!r[x.id]?.configured) return ["off", "Not set up"];
  if (res) return res.ok ? ["ok", "Connected"] : ["err", "Error"];
  return ["ok", "Set up"];
}
async function adminIntegrations() {
  const r = await api("/api/integrations");
  intView.result = intView.result || {};
  if (intView.open) return integDetail(r, intView.open);
  const counts = {};
  INTEGRATIONS.forEach((x) => { counts[x.cat] = (counts[x.cat] || 0) + 1; });
  const draw = () => {
    const q = (intView.iq || "").toLowerCase();
    const shown = INTEGRATIONS.filter((x) => (!intView.cat || x.cat === intView.cat) && (!q || `${x.name} ${x.about} ${x.cat}`.toLowerCase().includes(q)));
    $("integGrid").innerHTML = shown.map((x) => {
      const [cls, label] = integState(x, r), res = intView.result[x.id];
      return `<div class="integ-card"><div class="integ-head"><span class="integ-logo" data-color="${x.color}">${integInitials(x.name)}</span>
          <span class="integ-name">${esc(x.name)}</span><span class="integ-tag">${esc(x.cat)}</span></div>
        <div class="integ-about">${esc(x.about)}</div>
        <div class="integ-msg" title="${esc(res?.msg || "")}">${esc(res?.msg || "")}</div>
        <div class="integ-btns"><button class="btn" type="button" data-iopen="${x.id}">✎ Edit${x.link ? " ↗" : ""}</button>
          ${x.test && r[x.id]?.configured ? `<button class="btn ghost" type="button" data-iquick="${x.id}">${x.test === true ? "Test" : "Send test"}</button>` : ""}</div>
        <div class="integ-status ${cls}">${esc(label)}</div></div>`;
    }).join("") || `<p class="muted">No integrations match.</p>`;
    document.querySelectorAll("#integGrid .integ-logo").forEach((el) => { el.style.background = el.dataset.color; });
    document.querySelectorAll("[data-iopen]").forEach((b) => b.addEventListener("click", () => {
      const x = INTEGRATIONS.find((y) => y.id === b.dataset.iopen);
      if (x.link === "alerts") return go("alerts");
      if (x.link === "isps") return go("isps");
      if (x.link === "region") return go("blocking").then?.(() => setTimeout(() => $("rgCard")?.scrollIntoView({ block: "start" }), 600));
      if (x.link === "system") return admin("system").then(() => setTimeout(() => (x.id === "offsite" ? $("offCard") : $("cfDomains")?.closest(".card"))?.scrollIntoView({ block: "start" }), 400));
      intView.open = x.id;
      adminIntegrations();
    }));
    document.querySelectorAll("[data-iquick]").forEach((b) => b.addEventListener("click", async () => {
      const kind = b.dataset.iquick;
      intView.result[kind] = { ok: true, msg: "Testing…" }; draw();
      try { const t = await post(`/api/integrations/${kind}/test`); intView.result[kind] = { ok: t.ok, msg: t.detail }; }
      catch (e) { intView.result[kind] = { ok: false, msg: e.message }; }
      draw();
    }));
  };
  $("adminBody").innerHTML = `<p class="muted">Every system TikManager connects to. Keys and passwords are stored encrypted and never shown again.</p>
    <div class="integ-layout"><aside class="card integ-filter"><input id="integQ" type="search" placeholder="Search…" value="${esc(intView.iq || "")}">
        <div class="small muted integ-ftitle">Category</div>
        ${[["", "All", INTEGRATIONS.length], ...Object.entries(counts)].map(([k, l, n]) => `<label><input type="radio" name="integCat" value="${esc(k)}" ${(intView.cat || "") === k ? "checked" : ""}>
          ${esc(k ? k : l)}<span class="n">${k ? counts[k] : n}</span></label>`).join("")}</aside>
      <div class="integ-grid" id="integGrid"></div></div>`;
  $("integQ").addEventListener("input", (e) => { intView.iq = e.target.value; draw(); });
  document.querySelectorAll("[name=integCat]").forEach((c) => c.addEventListener("change", () => { intView.cat = c.value; draw(); }));
  draw();
}
async function integDetail(r, kind) {
  const x = INTEGRATIONS.find((y) => y.id === kind);
  const field = (k2, k, label, o = {}) => `<label class="field">${label}
    <input id="i_${k2}_${k}" ${o.secret ? `type="password" autocomplete="new-password" placeholder="${r[k2][`${k}_set`] ? "saved - leave blank to keep" : ""}"` : `value="${esc(r[k2][k] || "")}" placeholder="${esc(o.ph || "")}"`} spellcheck="false"></label>`;
  const pill = (c) => c ? `<span class="pill up-done">Set up</span>` : `<span class="pill">Not set up</span>`;
  const forms = {
    cw: () => `
    <div class="card"><div class="row"><h2>ConnectWise PSA</h2>${pill(r.cw.configured)}</div>
      <p class="small muted">Import companies as TikManager clients, or link the clients you already have. Create an API member
        (System > Members > API Members) with a read-only security role, then generate its keys. The client ID comes from developer.connectwise.com.</p>
      <div class="grid2">${field("cw", "site", "Site", { ph: "api-na.myconnectwise.net" })}${field("cw", "company", "Company ID")}
        ${field("cw", "public_key", "Public key")}${field("cw", "private_key", "Private key", { secret: true })}
        ${field("cw", "client_id", "Client ID")}${field("cw", "codebase", "Codebase", { ph: "v4_6_release" })}</div>
      <div class="actions"><button class="btn primary" type="button" data-isave="cw">Save</button><button class="btn" type="button" data-itest="cw">Test connection</button>
        <span class="status" id="iStatus_cw"></span></div>
      ${r.cw.configured ? `<h3>Companies</h3><div class="row"><input id="cwQ" type="search" placeholder="Search companies" value="${esc(intView.q)}">
        <label class="chk"><input type="checkbox" id="cwActive" ${r.cw.active_only !== "0" ? "checked" : ""}> Active only</label><span class="spacer"></span>
        <button class="btn" type="button" id="cwLoad">Refresh from PSA</button></div>
        <div class="cw-types" id="cwTypes"></div><div id="cwBody"><p class="muted small">Loading companies...</p></div>` : ""}
    </div>`,
    mail: () => `
    <div class="card" id="mailCard"><div class="row"><h2>Email</h2>${pill(r.mail.configured)}</div>
      <p class="small muted">Lets TikManager send email: alerts (Alerts > Settings), client invitations and tests.</p>
      <label class="field">Send with <select id="i_mail_provider"><option value="graph">Microsoft 365 (recommended for Microsoft 365)</option><option value="smtp">SMTP server</option></select></label>
      <div class="grid2">${field("mail", "from_address", "From address", { ph: "tikmanager@example.com" })}${field("mail", "from_name", "From name", { ph: "TikManager" })}</div>
      <div class="mail-graph"><p class="small muted">Microsoft 365: in Entra, register an app (single tenant), add the <b>Microsoft Graph application permission Mail.Send</b> and grant
          admin consent, then create a client secret. <b>Limit it to the From mailbox</b> (Exchange: application access policy / RBAC for Applications) - otherwise it could
          send as anyone. Microsoft is retiring password-based SMTP for Microsoft 365, so this is the way that keeps working.</p>
        <div class="grid2">${field("mail", "tenant_id", "Tenant ID")}${field("mail", "client_id", "Client (app) ID")}${field("mail", "client_secret", "Client secret", { secret: true })}</div></div>
      <div class="mail-smtp hidden"><p class="small muted">Any SMTP provider (Google Workspace, SendGrid, Mailgun, your own server). The connection is encrypted and the certificate checked;
          unencrypted is only allowed to a relay on this server (localhost).</p>
        <div class="grid2">${field("mail", "host", "SMTP server", { ph: "smtp.example.com" })}${field("mail", "port", "Port", { ph: "587" })}
          <label class="field">Encryption <select id="i_mail_security"><option value="starttls">STARTTLS (port 587)</option><option value="tls">TLS (port 465)</option><option value="none">None (local relay only)</option></select></label>
          ${field("mail", "username", "User name")}${field("mail", "password", "Password", { secret: true })}</div></div>
      <div class="actions"><button class="btn primary" type="button" data-isave="mail">Save</button><button class="btn" type="button" data-itest="mail">Send a test to me</button>
        <span class="status" id="iStatus_mail"></span></div></div>`,
    github: () => `
    <div class="card"><div class="row"><h2>GitHub script library</h2>${r.github.configured ? `<span class="pill up-done">Sharing set up</span>` : `<span class="pill">Browse only</span>`}</div>
      <p class="small muted">The community library of RouterOS scripts (Tasks > Scripts > Community library). Browsing needs no account. To <b>share</b> scripts
        (as pull requests the library's owner reviews), save a GitHub token: a <b>classic</b> token with only the <span class="mono">public_repo</span> scope
        (github.com > Settings > Developer settings > Personal access tokens > Tokens (classic)).</p>
      <div class="grid2">${field("github", "library", "Library repository", { ph: "astukestarr/routeros-scripts" })}${field("github", "token", "GitHub token", { secret: true })}</div>
      <div class="actions"><button class="btn primary" type="button" data-isave="github">Save</button><button class="btn" type="button" data-itest="github">Test</button>
        <span class="status" id="iStatus_github"></span></div></div>`,
    ubnt: () => `
    <div class="card"><div class="row"><h2>Connections</h2></div>
      <p class="small muted">Each connection is a <b>UniFi</b> account (unifi.ui.com - an API key from Settings &gt; API, Ubiquiti's read-only Site Manager API) or a
        <b>UISP</b> server (its address + an API token from UISP &gt; Settings &gt; Users &gt; API tokens; read-only is enough). Mark a connection as a client's own
        and everything in it belongs to that client; for your own (MSP) accounts, assign each site to a client on <a href="#unifi">Devices &gt; UniFi / UISP</a>.
        Read every 10 minutes.</p>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Belongs to</th><th>Sites</th><th>Last sync</th><th></th></tr></thead><tbody>
      ${r.ubnt.accounts.map((a) => `<tr><td><b>${esc(a.name)}</b>${a.url ? `<div class="small muted mono">${esc(a.url)}</div>` : ""}</td>
        <td>${a.kind === "uisp" ? "UISP" : "UniFi"}${a.pinned ? ` <span class="pill" title="Self-signed certificate trusted by its fingerprint">pinned certificate</span>` : ""}</td>
        <td>${a.org ? esc(a.org) : `<span class="muted">Your MSP account</span>`}</td><td>${a.sites}</td>
        <td class="small">${a.last ? `<span class="${a.last.ok ? "status ok" : "status err"}">${a.last.ok ? "OK" : "Failed"}</span> ${ago(a.last.at)}<div class="muted">${esc(a.last.detail)}</div>` : "never"}</td>
        <td class="row"><button class="btn small" type="button" data-na="sync" data-id="${a.id}">Sync</button><button class="btn small" type="button" data-na="test" data-id="${a.id}">Test</button>
          <button class="btn small" type="button" data-na="edit" data-id="${a.id}">Edit</button><button class="btn small danger" type="button" data-na="delete" data-id="${a.id}">Remove</button></td></tr>`).join("")
        || `<tr><td colspan="6" class="muted">No connections yet - Add connection.</td></tr>`}</tbody></table></div>
      <div class="actions"><button class="btn primary" type="button" id="naNew">Add connection</button><span class="status" id="iStatus_ubnt"></span></div>
      <div id="naForm"></div></div>`,
    itg: () => `
    <div class="card"><div class="row"><h2>IT Glue</h2>${pill(r.itg.configured)}</div>
      <p class="small muted">Document every router in IT Glue as a configuration (name, model, serial, WAN IP, RouterOS version and a link back here).
        Create the key under Account > Settings > API Keys - leave "Password access" off.</p>
      <div class="grid2"><label class="field">Region <select id="i_itg_region">${[["us", "United States"], ["eu", "Europe"], ["au", "Australia"]].map(([v, l]) => `<option value="${v}" ${r.itg.region === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        ${field("itg", "api_key", "API key", { secret: true })}</div>
      <div class="actions"><button class="btn primary" type="button" data-isave="itg">Save</button><button class="btn" type="button" data-itest="itg">Test connection</button>
        <span class="status" id="iStatus_itg"></span></div>
      ${r.itg.configured ? `<div id="itgBody"><p class="muted small">Loading IT Glue organizations...</p></div>` : ""}
    </div>`,
  };
  const [cls, label] = integState(x, r);
  $("adminBody").innerHTML = `<div class="integ-back"><button class="linkish" type="button" id="integBack">← All integrations</button></div>
    <div class="integ-detail-head"><span class="integ-logo" id="integLogo">${integInitials(x.name)}</span><div><h2>${esc(x.name)}</h2><div class="muted small">${esc(x.about)}</div></div>
      <span class="spacer"></span><span class="integ-status ${cls}">${esc(label)}</span></div>
    <div class="integ-detail-body">${forms[kind]()}</div>`;
  $("integLogo").style.background = x.color;
  $("integBack").addEventListener("click", () => { intView.open = null; adminIntegrations(); });
  const say = (kind, msg, ok) => { $(`iStatus_${kind}`).textContent = msg; $(`iStatus_${kind}`).className = `status ${ok ? "ok" : "err"}`; };
  document.querySelectorAll("[data-isave]").forEach((b) => b.addEventListener("click", async () => {
    const kind = b.dataset.isave, body = {};
    document.querySelectorAll(`[id^="i_${kind}_"]`).forEach((el) => { body[el.id.slice(kind.length + 3)] = el.value; });
    try { await post(`/api/integrations/${kind}`, body); intView.result[kind] = { ok: true, msg: "Saved." }; await adminIntegrations(); say(kind, "Saved.", true); } catch (e) { say(kind, e.message); }
  }));
  document.querySelectorAll("[data-itest]").forEach((b) => b.addEventListener("click", async () => {
    const kind = b.dataset.itest;
    say(kind, "Testing...", true);
    try { const x = await post(`/api/integrations/${kind}/test`); intView.result[kind] = { ok: x.ok, msg: x.detail }; say(kind, x.detail, x.ok); } catch (e) { intView.result[kind] = { ok: false, msg: e.message }; say(kind, e.message); }
  }));
  if ($("i_mail_provider")) {   // Email card: show the fields for the chosen way of sending
    $("i_mail_provider").value = r.mail.provider || "graph";
    $("i_mail_security").value = r.mail.security || "starttls";
    const mailKind = () => { const g = $("i_mail_provider").value === "graph"; document.querySelector(".mail-graph").classList.toggle("hidden", !g); document.querySelector(".mail-smtp").classList.toggle("hidden", g); };
    $("i_mail_provider").addEventListener("change", mailKind);
    mailKind();
  }
  if (kind === "cw" && r.cw.configured) loadCw(false);   // only the open integration's lists
  if (kind === "itg" && r.itg.configured) loadItg(r, false);
  if (kind === "ubnt") wireNetAccounts(r);
}
// UniFi & UISP connections: add / edit / test / sync / remove
async function wireNetAccounts(r) {
  const orgs = await api("/api/orgs").catch(() => []);
  const say = (m, ok) => { $("iStatus_ubnt").textContent = m; $("iStatus_ubnt").className = `status ${ok ? "ok" : "err"}`; };
  const form = (a) => {
    a = a || { kind: "unifi", name: "", url: "", org_id: null };
    $("naForm").innerHTML = `<h3>${a.id ? `Edit ${esc(a.name)}` : "Add a connection"}</h3>
      <div class="grid2"><label class="field">Type <select id="naKind"><option value="unifi">UniFi (unifi.ui.com)</option><option value="uisp">UISP server</option></select></label>
        <label class="field">Name <input id="naName" value="${esc(a.name)}" placeholder="e.g. Our UniFi account, Miller Farms UISP" maxlength="80"></label>
        <label class="field na-uisp">UISP address <input id="naUrl" value="${esc(a.url || "")}" placeholder="https://uisp.example.com" spellcheck="false"></label>
        <label class="field"><span id="naKeyLabel">API key</span> <input id="naKey" type="password" autocomplete="new-password" placeholder="${a.key_set ? "saved - leave blank to keep" : ""}" spellcheck="false"></label>
        <label class="field">Belongs to <select id="naOrg"><option value="">Your MSP account - assign sites to clients</option>${orgs.map((o) => `<option value="${o.id}" ${o.id === a.org_id ? "selected" : ""}>Client: ${esc(o.name)} (their own)</option>`).join("")}</select></label>
        <label class="chk na-uisp"><input type="checkbox" id="naPin" ${a.pinned ? "checked" : ""}> Trust this server's certificate (self-signed)</label></div>
      <p class="small muted na-uisp">Only tick this for a UISP server with a self-signed certificate: TikManager records the certificate's fingerprint now and refuses the
        connection if it ever changes. A normal (e.g. Let's Encrypt) certificate needs nothing.</p>
      <div class="actions"><button class="btn primary" type="button" id="naSave">Save and sync</button><button class="btn" type="button" id="naCancel">Cancel</button></div>
      ${a.id ? `<div class="na-local" id="naLocal"><h4>Consoles you don't own — local API keys</h4>
        <p class="small muted">A console that returns <b>“not the owner” (403)</b> can still be read with a <b>local</b> API key created on it
          (in UniFi: the console → Settings → Integrations → Create New API Key; use a <b>View&nbsp;Only</b> admin). Paste it here, then
          <b>Test transports</b> to see which path reaches it.</p>
        <div id="naLocalList" class="small muted">Loading consoles…</div></div>` : ""}`;
    $("naKind").value = a.kind;
    const kindUi = () => { const uisp = $("naKind").value === "uisp"; document.querySelectorAll(".na-uisp").forEach((el) => el.classList.toggle("hidden", !uisp));
      $("naKeyLabel").textContent = uisp ? "API token" : "API key"; if ($("naLocal")) $("naLocal").classList.toggle("hidden", uisp); };
    $("naKind").addEventListener("change", kindUi); kindUi();
    if (a.id && a.kind === "unifi") loadLocalKeys(a.id);
    $("naCancel").addEventListener("click", () => { $("naForm").innerHTML = ""; });
    $("naSave").addEventListener("click", async () => {
      say("Saving...", true);
      try {
        await post("/api/net/accounts", { id: a.id, kind: $("naKind").value, name: $("naName").value, url: $("naUrl").value, key: $("naKey").value,
          org_id: $("naOrg").value ? +$("naOrg").value : null, trust_cert: $("naKind").value === "uisp" && $("naPin").checked });
        intView.result.ubnt = { ok: true }; await adminIntegrations(); say("Saved - syncing in the background (refresh in a moment).", true);
      } catch (e) { say(e.message); }
    });
  };
  $("naNew").addEventListener("click", () => form());
  document.querySelectorAll("[data-na]").forEach((b) => b.addEventListener("click", async () => {
    const a = r.ubnt.accounts.find((y) => y.id === +b.dataset.id), act = b.dataset.na;
    if (act === "edit") return form(a);
    if (act === "delete" && !confirm(`Remove the connection "${a.name}"? Its sites and devices disappear from TikManager (nothing changes in UniFi / UISP).`)) return;
    say(act === "sync" ? "Syncing..." : act === "test" ? "Testing..." : "Removing...", true);
    try {
      const x = await post(`/api/net/accounts/${a.id}/${act}`);
      if (act === "test") return say(x.detail, x.ok);
      await adminIntegrations(); say(act === "sync" ? (x.last && !x.last.ok ? x.last.detail : "Synced.") : "Removed.", !(x.last && !x.last.ok));
    } catch (e) { say(e.message); }
  }));
}
// Per-console local API keys for a UniFi connection: paste a key for a console you don't own, then test which transport reaches it.
async function loadLocalKeys(aid) {
  const box = $("naLocalList"); if (!box) return;
  let cs;
  try { cs = (await api(`/api/net/accounts/${aid}/consoles`)).consoles; } catch (e) { box.innerHTML = `<span class="status err">${esc(e.message)}</span>`; return; }
  if (!cs.length) { box.textContent = "No consoles found on this connection yet — sync it first."; return; }
  box.innerHTML = cs.map((c) => `<div class="na-console" data-host="${esc(c.host)}">
      <div class="row"><b>${esc(c.name)}</b>${c.key_set ? ` <span class="status ok small">local key saved</span>` : ""}${c.public ? "" : ` <span class="muted small">(no public address — direct read not possible)</span>`}</div>
      <div class="row"><input type="password" class="naLKey" autocomplete="new-password" placeholder="${c.key_set ? "saved — paste a new one to replace" : "local API key"}" spellcheck="false">
        <button class="btn" type="button" data-lk="save">Save key</button>${c.key_set ? `<button class="btn" type="button" data-lk="clear">Remove</button>` : ""}
        <button class="btn" type="button" data-lk="test">Test transports</button></div>
      <div class="na-lresult small"></div></div>`).join("");
  box.querySelectorAll(".na-console").forEach((row) => {
    const host = row.dataset.host, out = row.querySelector(".na-lresult"), keyIn = row.querySelector(".naLKey");
    const on = (act, fn) => row.querySelector(`[data-lk="${act}"]`)?.addEventListener("click", fn);
    on("save", async () => {
      if (!keyIn.value.trim()) { out.innerHTML = `<span class="status err">Paste a key first.</span>`; return; }
      out.textContent = "Saving…";
      try { await post(`/api/net/accounts/${aid}/local-key`, { host, key: keyIn.value.trim() }); keyIn.value = ""; await loadLocalKeys(aid); }
      catch (e) { out.innerHTML = `<span class="status err">${esc(e.message)}</span>`; }
    });
    on("clear", async () => {
      out.textContent = "Removing…";
      try { await post(`/api/net/accounts/${aid}/local-key`, { host, key: "" }); await loadLocalKeys(aid); }
      catch (e) { out.innerHTML = `<span class="status err">${esc(e.message)}</span>`; }
    });
    on("test", async () => {
      out.textContent = "Testing transports…";
      try {
        const r = await api(`/api/net/accounts/${aid}/local-probe?host=${encodeURIComponent(host)}`);
        out.innerHTML = r.transports.map((t) => `${t.ok ? "✅" : "❌"} ${esc(t.name)} — ${t.ok ? `reached, ${t.sites} site(s)` : esc(t.error)}`).join("<br>");
      } catch (e) { out.innerHTML = `<span class="status err">${esc(e.message)}</span>`; }
    });
  });
}

// Which ConnectWise company types count as customers: saved on the server; first time, everything except the usual
// non-customer types (vendors, prospects, partners, former clients...) is ticked.
const NOT_CUSTOMER = /\b(vendors?|suppliers?|prospects?|leads?|partners?|competitors?|former|inactive|distributors?|manufacturers?|carriers?|isps?|internal|not[- ]?a[- ]?fit)\b/i;
const INACTIVE = /inactive|no longer|not[- ]?approved|deleted|former|closed|cancel/i;
const NO_TYPE = "(no type)";
async function loadCw(refresh) {
  let x, cfg;
  try { [x, cfg] = await Promise.all([api(`/api/integrations/cw/companies${refresh ? "?refresh=1" : ""}`), api("/api/integrations")]); }
  catch (e) { $("cwBody").innerHTML = `<p class="status err">${esc(e.message)}</p>`; return; }
  const typesOf = (c) => (c.types ? c.types.split(", ").filter(Boolean) : []).concat(c.types ? [] : [NO_TYPE]);
  const counts = {};
  x.companies.forEach((c) => typesOf(c).forEach((t) => { counts[t] = (counts[t] || 0) + 1; }));
  const types = Object.keys(counts).sort((a, b) => a.localeCompare(b));
  // saved as {show, known}: types first seen later start ticked unless they look like vendors, prospects, etc.
  let saved = null;
  try { saved = cfg.cw.show_types ? JSON.parse(cfg.cw.show_types) : null; } catch { saved = null; }
  if (Array.isArray(saved)) saved = { show: saved, known: types };   // older format: everything present was a deliberate choice
  const known = new Set(saved ? saved.known : []);
  const byDefault = (t) => t !== NO_TYPE && !NOT_CUSTOMER.test(t);
  const shown = new Set(types.filter((t) => (saved && known.has(t) ? saved.show.includes(t) : byDefault(t))));
  let active = cfg.cw.active_only !== "0";
  const persist = () => post("/api/integrations/cw", { show_types: JSON.stringify({ show: [...shown], known: [...new Set([...known, ...types])] }),
                                                      active_only: active ? "1" : "0" }).catch(() => {});
  $("cwTypes").innerHTML = `<span class="small muted">Show types:</span> ${types.map((t) => `<label class="chk"><input type="checkbox" data-cwtype="${esc(t)}" ${shown.has(t) ? "checked" : ""}>
    ${esc(t)} <span class="muted small">(${counts[t]})</span></label>`).join("")}`;
  const isActive = (c) => !INACTIVE.test(c.status || "");
  const free = x.orgs.filter((o) => !o.cw_id);
  const draw = () => {
    const q = intView.q.toLowerCase();
    const hit = (c) => !q || `${c.name} ${c.identifier}`.toLowerCase().includes(q);
    const typeOk = (c) => typesOf(c).some((t) => shown.has(t));
    const rows = x.companies.filter((c) => hit(c) && (c.org || (typeOk(c) && (!active || isActive(c)))));   // linked ones always show
    // a search that matches companies the filters hide says which and why (e.g. a customer with no type set)
    const hidden = q ? x.companies.filter((c) => hit(c) && !rows.includes(c)) : [];
    $("cwBody").innerHTML = `<p class="small muted">${rows.length} companies shown of ${x.companies.length} in ConnectWise · ${x.companies.filter((c) => c.org).length} linked</p>
      ${q && !rows.length && !hidden.length ? `<p class="small status warn" id="cwFind">No company in the list matches "${esc(intView.q)}" - asking ConnectWise directly...</p>` : ""}
      ${hidden.length ? `<p class="small status warn">Hidden by the filters: ${hidden.slice(0, 10).map((c) => `${esc(c.name)} (type: ${esc(c.types || "none")}, status: ${esc(c.status || "none")})`).join("; ")}${hidden.length > 10 ? ` and ${hidden.length - 10} more` : ""}</p>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Company</th><th>Type</th><th>Status</th><th>TikManager client</th></tr></thead><tbody>
      ${rows.slice(0, 2000).map((c) => `<tr><td><b>${esc(c.name)}</b> <span class="small muted mono">${esc(c.identifier)}</span></td><td class="small">${esc(c.types || "—")}</td>
        <td class="small">${esc(c.status)}</td><td>${c.org ? `<span class="status ok">${esc(c.org.name)}</span> <button class="btn" type="button" data-unlink="${c.org.id}">Unlink</button>`
          : `<div class="row">${c.suggest ? `<button class="btn" type="button" data-link="${c.id}" data-org="${c.suggest.id}">Link to ${esc(c.suggest.name)}</button>` : ""}
            ${free.length ? `<select data-pick="${c.id}" aria-label="Link to client"><option value="">Link to...</option>${free.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>` : ""}
            <button class="btn" type="button" data-import="${c.id}">Import as new client</button></div>`}</td></tr>`).join("")}</tbody></table></div>`;
    if ($("cwFind")) {   // not in the list at all: deleted in ConnectWise, or the API member can't see it
      const asked = intView.q;
      clearTimeout(loadCw.findTimer);
      loadCw.findTimer = setTimeout(async () => {
        if (intView.q !== asked || !$("cwFind")) return;
        try {
          const f = (await api(`/api/integrations/cw/find?q=${encodeURIComponent(asked)}`)).results;
          const inList = (id) => x.companies.some((c) => c.id === id);
          $("cwFind").innerHTML = f.length ? f.map((c) => `${esc(c.name)}: ${c.deleted ? "marked <b>deleted</b> in ConnectWise" : inList(c.id) ? "in the list" :
              `exists (type: ${esc(c.types || "none")}, status: ${esc(c.status || "none")}) but wasn't in the list - click Refresh from PSA`}`).join("<br>")
            : `ConnectWise returned no company matching "${esc(asked)}" to TikManager's API member - check the spelling, or the member's security role
               (Companies: Inquire level "All", no location / business unit restriction).`;
        } catch (e) { $("cwFind").textContent = e.message; }
      }, 500);
    }
    const act = async (body) => { try { await post("/api/integrations/cw/link", body); loadCw(false); } catch (e) { alert(e.message); } };
    $("cwBody").querySelectorAll("[data-link]").forEach((b) => b.addEventListener("click", () => act({ cw_id: b.dataset.link, org_id: b.dataset.org })));
    $("cwBody").querySelectorAll("[data-pick]").forEach((s) => s.addEventListener("change", () => s.value && act({ cw_id: s.dataset.pick, org_id: s.value })));
    $("cwBody").querySelectorAll("[data-import]").forEach((b) => b.addEventListener("click", () => act({ cw_id: b.dataset.import })));
    $("cwBody").querySelectorAll("[data-unlink]").forEach((b) => b.addEventListener("click", async () => { await post("/api/integrations/cw/unlink", { org_id: b.dataset.unlink }); loadCw(false); }));
  };
  $("cwTypes").querySelectorAll("[data-cwtype]").forEach((c) => c.addEventListener("change", () => { c.checked ? shown.add(c.dataset.cwtype) : shown.delete(c.dataset.cwtype); persist(); draw(); }));
  $("cwQ").oninput = (e) => { intView.q = e.target.value; draw(); };
  $("cwActive").onchange = (e) => { active = e.target.checked; persist(); draw(); };
  $("cwLoad").onclick = () => loadCw(true);
  draw();
}
async function loadItg(r, refresh) {
  let x;
  try { x = await api(`/api/integrations/itg/orgs${refresh ? "?refresh=1" : ""}`); }
  catch (e) { $("itgBody").innerHTML = `<p class="status err">${esc(e.message)}</p>`; return; }
  const ls = r.itg_last_sync, opt = (rows, cur) => rows.map((o) => `<option value="${esc(o.id)}" ${String(cur) === String(o.id) ? "selected" : ""}>${esc(o.name)}</option>`).join("");
  $("itgBody").innerHTML = `<h3>Router documentation</h3><div class="grid2">
      <label class="field">Configuration type for routers <select id="itgType"><option value="">Pick one...</option>${opt(x.types, r.itg.config_type_id)}</select></label>
      <label class="field">Configuration status <select id="itgStatus"><option value="">(IT Glue default)</option>${opt(x.statuses, r.itg.config_status_id)}</select></label></div>
    <label class="chk"><input type="checkbox" id="itgNightly" ${r.itg.sync === "1" ? "checked" : ""}> Update IT Glue every night</label>
    <div class="actions"><button class="btn primary" type="button" id="itgSave">Save</button><button class="btn" type="button" id="itgSync" ${r.itg.config_type_id ? "" : "disabled"}>Sync now</button>
      <button class="btn" type="button" id="itgRefresh">Refresh from IT Glue</button><span class="status" id="itgMsg"></span></div>
    <p class="small muted">${r.itg_sync && r.itg_sync.running ? "A sync is running now..." : ls ? `Last sync ${ago(ls.finished)}: ${ls.ok} updated, ${ls.failed} failed, ${ls.skipped} skipped (client not linked).` : "Not synced yet."}</p>
    ${x.errors.length ? `<ul class="small status err">${x.errors.map((e) => `<li>${esc(e.name)}: ${esc(e.itg_error)}</li>`).join("")}</ul>` : ""}
    <h3>Clients</h3><div class="table-wrap"><table><thead><tr><th>TikManager client</th><th>Routers</th><th>IT Glue organization</th></tr></thead><tbody>
    ${x.clients.map((c) => `<tr><td><b>${esc(c.name)}</b></td><td class="small">${c.routers}${c.routers ? ` · ${c.synced || 0} in IT Glue${c.errors ? ` · <span class="status err">${c.errors} failed</span>` : ""}` : ""}</td>
      <td><div class="row"><select data-itg="${c.id}" aria-label="IT Glue organization for ${esc(c.name)}"><option value="">Not linked</option>${opt(x.orgs, c.itg_id)}</select>
        ${!c.itg_id && c.suggest ? `<button class="btn" type="button" data-itgsug="${c.id}" data-val="${esc(c.suggest)}">Link to ${esc((x.orgs.find((o) => o.id === c.suggest) || {}).name || "")}</button>` : ""}</div></td></tr>`).join("")}
    </tbody></table></div>`;
  const msg = (m, ok) => { $("itgMsg").textContent = m; $("itgMsg").className = `status ${ok ? "ok" : "err"}`; };
  const link = async (org, val) => { try { await post("/api/integrations/itg/link", { org_id: org, itg_id: val }); loadItg(r, false); } catch (e) { msg(e.message); } };
  $("itgBody").querySelectorAll("[data-itg]").forEach((s) => s.addEventListener("change", () => link(s.dataset.itg, s.value)));
  $("itgBody").querySelectorAll("[data-itgsug]").forEach((b) => b.addEventListener("click", () => link(b.dataset.itgsug, b.dataset.val)));
  $("itgSave").onclick = async () => {
    try {
      await post("/api/integrations/itg", { config_type_id: $("itgType").value, config_status_id: $("itgStatus").value, sync: $("itgNightly").checked ? "1" : "0" });
      r = await api("/api/integrations"); loadItg(r, false);
    } catch (e) { msg(e.message); }
  };
  $("itgSync").onclick = async () => {
    try { await post("/api/integrations/itg/sync"); msg("Syncing in the background - refresh in a minute to see the results.", true); } catch (e) { msg(e.message); }
  };
  $("itgRefresh").onclick = () => loadItg(r, true);
}
// --- the WireGuard port routers connect to, and moving it without stranding routers (wgport.py) -----------------------
async function wgPortCard() {
  const el = $("wgCard");
  if (!el) return;
  let w;
  try { w = await api("/api/admin/wgport"); } catch (e) { el.innerHTML = `<h2>WireGuard port</h2><p class="status err">${esc(e.message)}</p>`; return; }
  const h = w.helper || {};
  const left = w.routers.filter((r) => r.port !== w.port);
  const moving = !!w.old;
  el.innerHTML = `<div class="row"><h2>WireGuard port</h2><span class="spacer"></span><span class="pill">UDP ${w.port}</span></div>
    ${w.busy ? `<p class="status">Checking the new port and switching the server… routers aren't touched until the server has switched.</p>` : ""}
    ${w.error && !w.busy ? `<p class="status err">The port wasn't changed: ${esc(w.error)}</p>` : ""}
    ${moving ? `
      <p>Moving routers from <b>UDP ${w.old}</b> to <b>UDP ${w.port}</b>: <b>${w.moved} of ${w.total}</b> done.
        ${w.relay ? "The old port is relayed to the new one meanwhile, so nobody drops off."
          : w.old < 1024 ? `<span class="small">UDP ${w.old} can't be relayed (ports below 1024 need extra rights), so online routers were moved first. Offline ones need
              the adoption command re-run - or forward UDP ${w.old} to UDP ${w.port} on your edge firewall until they're back.</span>`
          : `<span class="status warn">Waiting for the server to switch ports…</span>`}</p>
      ${h.state === "failed" ? `<p class="status err small">${esc(h.detail)}</p>` : ""}
      ${left.length ? `<p class="small">Still on UDP ${w.old} (moved automatically once online):</p><ul class="small wg-left">${left.map((r) =>
        `<li><span class="dot ${r.online ? "on" : "off"}"></span>${esc(r.name)}${r.online ? "" : " <span class=\"muted\">(offline)</span>"}</li>`).join("")}</ul>`
        : `<p class="status ok small">Every router now uses UDP ${w.port}.</p>`}
      <div class="actions"><button class="btn primary" type="button" id="wgClose">${left.length ? `Close UDP ${w.old} anyway` : `Close old port UDP ${w.old}`}</button>
        <span class="status" id="wgStatus"></span></div>
      <p class="small muted">Closing stops the relay and removes UDP ${w.old} from the server's firewall${left.length ? ` - the ${left.length} router${left.length === 1 ? "" : "s"} above would lose their tunnel until you re-run the adoption command on them` : ""}.
        Then remove its forward on your edge firewall.</p>`
    : `
      <p class="small muted">The UDP port routers build their tunnel to. Change it if your ISP or a client's network blocks it, or something else needs it. Routers already
        adopted are moved safely: the old port keeps working (relayed) until every router has switched, then you close it.</p>
      <ol class="small">
        <li><b>First</b>, forward the new UDP port to this server on your edge firewall - keep UDP ${w.port} forwarded too for now.</li>
        <li>Press <b>Move</b>. The server switches, and each router is updated through its tunnel (offline ones when they come back).</li>
        <li>When the list shows every router moved, press <b>Close old port</b> and remove the old forward.</li>
      </ol>
      <div class="row"><label class="field">New UDP port <input id="wgNew" inputmode="numeric" placeholder="e.g. 41194" class="wg-port-input"></label>
        <button class="btn primary" type="button" id="wgMove" ${w.supported ? "" : "disabled"}>Move</button>
        <button class="btn" type="button" id="wg443" ${w.supported && w.port !== 443 ? "" : "disabled"} title="UDP 443 gets through most restrictive networks (hotels, guest Wi-Fi, some mobile carriers)">Use UDP 443</button>
        <span class="status" id="wgStatus"></span></div>
      <p class="small muted">UDP 443 is the port most likely to get through very restrictive networks - they rarely block anything that looks like web traffic.
        ${w.supported ? "" : "<br>Moving the port needs a Linux server set up with the installer (1.19.0 or later)."}</p>`}`;
  const say = (m, c = "err") => { $("wgStatus").textContent = m; $("wgStatus").className = `status ${c}`; };
  const move = async (port) => {
    if (!port) return say("Type the new port first.");
    if (!confirm(`Have you forwarded UDP ${port} to this server on your edge firewall? Routers will start using it straight away.`)) return;
    try { await post("/api/admin/wgport", { port }); wgPortCard(); } catch (e) { say(e.message); }
  };
  $("wgMove")?.addEventListener("click", () => move($("wgNew").value.trim()));
  $("wg443")?.addEventListener("click", () => move("443"));
  $("wgClose")?.addEventListener("click", async (e) => {
    if (left.length && e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = `Click again - ${left.length} router(s) will drop off`; return; }
    try { const r = await post("/api/admin/wgport/close"); wgPortCard(); } catch (err) { say(err.message); }
  });
  if (moving || w.busy) setTimeout(() => { if ($("wgCard")) wgPortCard(); }, w.busy ? 3000 : 15000);
}

// --- off-site backup to your own storage: local / S3 / Azure / Google Drive / FTPS / FTP / WebDAV (offsite.py) --------
async function offsiteCard() {
  const el = $("offCard");
  if (!el) return;
  let o;
  try { o = await api("/api/admin/offsite"); } catch (e) { el.innerHTML = `<h2>Off-site backup</h2><p class="status err">${esc(e.message)}</p>`; return; }
  const v = (k) => esc(o[k] || "");
  const last = o.last || {};
  el.innerHTML = `<div class="row"><h2>Off-site backup</h2>${o.configured ? `<span class="pill up-done">Set up</span>` : `<span class="pill">Not set up</span>`}<span class="spacer"></span>
      ${o.running ? `<span class="status">Backing up…</span>` : last.at ? `<span class="small ${last.ok ? "status ok" : "status err"}">${last.ok ? "Last backup" : "Last attempt failed"} ${ago(last.at)}</span>` : ""}</div>
    <p class="muted small">A copy off this server, on storage you own - if the server dies, this is what you rebuild from. <b>Full</b> = the database (routers, clients,
      users, the routers' configuration backups, settings, scripts) + master key + settings file + branding; <b>Scripts</b> = your script library only.
      Encrypted with your passphrase before it leaves the server.</p>
    ${last.detail ? `<p class="small ${last.ok ? "" : "status err"}">${esc(last.detail)}</p>` : ""}
    <div class="grid2">
      <label class="field">Where <select id="ofKind">
        <option value="local">Local folder / mounted drive</option><option value="s3">Amazon S3 (or S3-compatible: Backblaze B2, Wasabi, MinIO, R2, Spaces)</option>
        <option value="azure">Azure Blob Storage</option><option value="gdrive">Google Drive (service account)</option>
        <option value="ftps">FTPS (FTP over TLS)</option><option value="ftp">FTP (unencrypted connection - backup must be encrypted)</option>
        <option value="webdav">WebDAV (Nextcloud, ownCloud, Synology, QNAP, Box ...)</option></select></label>
      <label class="field">What <select id="ofWhat"><option value="full">Full - everything to rebuild TikManager</option><option value="scripts">Scripts only</option></select></label>

      <label class="field ofd" data-for="local">Folder / mount path <input id="ofPath" value="${v("path")}" placeholder="/mnt/backup  or  D:\\\\tikmanager-backup" spellcheck="false"></label>

      <label class="field ofd" data-for="ftps ftp">FTP server <input id="ofHost" value="${v("host")}" placeholder="nas.example.com" spellcheck="false"></label>
      <label class="field ofd" data-for="ftps ftp">Port <input id="ofPort" value="${v("port")}" placeholder="21" inputmode="numeric"></label>
      <label class="field ofd" data-for="webdav">WebDAV address <input id="ofUrl" value="${v("url")}" placeholder="https://cloud.example.com/remote.php/dav/files/backup/" spellcheck="false"></label>
      <label class="field ofd" data-for="ftps ftp webdav">Folder <input id="ofFolder" value="${v("folder")}" placeholder="tikmanager" spellcheck="false"></label>
      <label class="field ofd" data-for="ftps ftp webdav">User name <input id="ofUser" value="${v("username")}" autocomplete="off" spellcheck="false"></label>
      <label class="field ofd" data-for="ftps ftp webdav">Password <input id="ofPass" type="password" autocomplete="new-password" placeholder="${o.password_set ? "saved - leave blank to keep" : ""}"></label>

      <label class="field ofd" data-for="s3">Bucket <input id="ofS3Bucket" value="${v("s3_bucket")}" placeholder="my-backups" spellcheck="false"></label>
      <label class="field ofd" data-for="s3">Region <input id="ofS3Region" value="${v("s3_region")}" placeholder="us-east-1" spellcheck="false"></label>
      <label class="field ofd" data-for="s3">Endpoint (blank = AWS) <input id="ofS3Endpoint" value="${v("s3_endpoint")}" placeholder="s3.us-west-002.backblazeb2.com ..." spellcheck="false"></label>
      <label class="field ofd" data-for="s3">Access key ID <input id="ofS3Key" value="${v("s3_access_key")}" autocomplete="off" spellcheck="false"></label>
      <label class="field ofd" data-for="s3">Secret access key <input id="ofS3Secret" type="password" autocomplete="new-password" placeholder="${o.s3_secret_key_set ? "saved - leave blank to keep" : ""}"></label>
      <label class="field ofd" data-for="s3">Key prefix (optional) <input id="ofS3Prefix" value="${v("s3_prefix")}" placeholder="tikmanager" spellcheck="false"></label>

      <label class="field ofd" data-for="azure">Storage account <input id="ofAzAccount" value="${v("az_account")}" placeholder="mystorageacct" spellcheck="false"></label>
      <label class="field ofd" data-for="azure">Container <input id="ofAzContainer" value="${v("az_container")}" placeholder="backups" spellcheck="false"></label>
      <label class="field ofd" data-for="azure">Blob prefix (optional) <input id="ofAzPrefix" value="${v("az_prefix")}" placeholder="tikmanager" spellcheck="false"></label>
      <label class="field ofd" data-for="azure">SAS token (recommended) <input id="ofAzSas" type="password" autocomplete="new-password" placeholder="${o.az_sas_set ? "saved - leave blank to keep" : "sv=...&sig=..."}"></label>
      <label class="field ofd" data-for="azure">…or account key <input id="ofAzKey" type="password" autocomplete="new-password" placeholder="${o.az_key_set ? "saved - leave blank to keep" : "only if no SAS token"}"></label>

      <label class="field ofd" data-for="gdrive">Drive folder id <input id="ofGFolder" value="${v("g_folder_id")}" placeholder="share this folder with the service account" spellcheck="false"></label>

      <label class="field">Encryption passphrase (12+ characters) <input id="ofPhrase" type="password" autocomplete="new-password" placeholder="${o.passphrase_set ? "saved - leave blank to keep" : "required for full backups"}"></label>
      <label class="field">Schedule <select id="ofSched"><option value="daily">Daily</option><option value="off">Only when I click Back up now</option></select></label>
      <label class="field">At (server time) <select id="ofHour">${[...Array(24).keys()].map((h) => `<option value="${h}" ${String(h) === String(o.hour) ? "selected" : ""}>${String(h).padStart(2, "0")}:00</option>`).join("")}</select></label>
      <label class="field">Copies to keep on the storage <input id="ofKeep" value="${v("keep")}" inputmode="numeric"></label>
    </div>
    <label class="field ofd" data-for="gdrive">Service-account JSON key <textarea id="ofGJson" rows="4" spellcheck="false" placeholder="${o.g_sa_json_set ? "saved - leave blank to keep" : "paste the full service-account JSON key"}"></textarea></label>
    <label class="chk ofd" data-for="ftps webdav"><input type="checkbox" id="ofVerify" ${o.verify === "0" ? "" : "checked"}> Check the storage's certificate (untick only for a NAS with a self-signed certificate)</label>
    <p class="small status err hidden" id="ofVerifyWarn"><b>Certificate checking is off:</b> anyone between this server and the storage can pose as it and take its password. Leave it off only for a NAS on your own network with a self-signed certificate.</p><p class="small status warn ofd" data-for="ftp"><b>Plain FTP:</b> the storage password travels unencrypted (the backups themselves are encrypted). Use FTPS, WebDAV over HTTPS or cloud storage where you can.</p>
    <p class="small muted"><b>Keep the passphrase somewhere else too</b> (e.g. your password manager) - without it a backup can't be opened, and it's what you'll need if
      this server is gone. If the storage is on your LAN and you blocked this server from the LAN (Connectivity test > How to fix), allow just the storage's address:
      <span class="mono">sudo ufw insert 1 allow out to &lt;storage IP&gt;</span>. Restore steps: README > "Restoring from an off-site backup".</p>
    <div class="actions"><button class="btn primary" type="button" id="ofSave">Save</button><button class="btn" type="button" id="ofTest" ${o.configured ? "" : "disabled"}>Test connection</button>
      <button class="btn" type="button" id="ofRun" ${o.configured && !o.running ? "" : "disabled"}>Back up now</button><span class="status" id="ofStatus"></span></div>`;
  $("ofKind").value = o.kind || "ftps"; $("ofWhat").value = o.what; $("ofSched").value = o.schedule;
  const kind = () => { const d = $("ofKind").value; el.querySelectorAll("[data-for]").forEach((x) => x.classList.toggle("hidden", !x.dataset.for.split(" ").includes(d))); };
  const ofWarn = () => $("ofVerifyWarn").classList.toggle("hidden", !["ftps", "webdav"].includes($("ofKind").value) || $("ofVerify").checked);
  $("ofKind").addEventListener("change", () => { kind(); ofWarn(); }); $("ofVerify").addEventListener("change", ofWarn); kind(); ofWarn();
  const say = (m, c = "") => { $("ofStatus").textContent = m; $("ofStatus").className = `status ${c}`; };
  $("ofSave").addEventListener("click", async () => {
    const b = { kind: $("ofKind").value, what: $("ofWhat").value, schedule: $("ofSched").value, hour: $("ofHour").value, keep: $("ofKeep").value,
      verify: $("ofVerify").checked ? "1" : "0", path: $("ofPath").value, host: $("ofHost").value, port: $("ofPort").value, url: $("ofUrl").value,
      folder: $("ofFolder").value, username: $("ofUser").value, s3_bucket: $("ofS3Bucket").value, s3_region: $("ofS3Region").value,
      s3_endpoint: $("ofS3Endpoint").value, s3_access_key: $("ofS3Key").value, s3_prefix: $("ofS3Prefix").value, az_account: $("ofAzAccount").value,
      az_container: $("ofAzContainer").value, az_prefix: $("ofAzPrefix").value, g_folder_id: $("ofGFolder").value };
    if ($("ofPass").value) b.password = $("ofPass").value;
    if ($("ofPhrase").value) b.passphrase = $("ofPhrase").value;
    if ($("ofS3Secret").value) b.s3_secret_key = $("ofS3Secret").value;
    if ($("ofAzSas").value) b.az_sas = $("ofAzSas").value;
    if ($("ofAzKey").value) b.az_key = $("ofAzKey").value;
    if ($("ofGJson").value.trim()) b.g_sa_json = $("ofGJson").value.trim();
    try { await post("/api/admin/offsite", b); await offsiteCard(); $("ofStatus").textContent = "Saved."; $("ofStatus").className = "status ok"; } catch (e) { say(e.message, "err"); }
  });
  $("ofTest").addEventListener("click", async () => { say("Connecting…"); try { const r = await post("/api/admin/offsite/test"); say(r.detail, r.ok ? "ok" : "err"); } catch (e) { say(e.message, "err"); } });
  $("ofRun").addEventListener("click", async () => {
    try { await post("/api/admin/offsite/run"); say("Backing up…"); const poll = setInterval(async () => { const x = await api("/api/admin/offsite"); if (!x.running) { clearInterval(poll); offsiteCard(); } }, 3000); }
    catch (e) { say(e.message, "err"); }
  });
}

// Admin > Settings: long-term log/flow archiving to your own storage (compliance) - one compressed CSV per month
async function archiveCard() {
  const el = $("archiveCard");
  if (!el) return;
  let o;
  try { o = await api("/api/admin/archive"); } catch (e) { el.innerHTML = `<h2>Log archiving</h2><p class="status err">${esc(e.message)}</p>`; return; }
  const v = (k) => esc(o[k] || "");
  const st = o.state || {};
  const through = (k) => st[k] ? esc(st[k]) : "—";
  el.innerHTML = `<div class="row"><h2>Log archiving</h2>${o.configured ? `<span class="pill up-done">On</span>` : `<span class="pill">Off</span>`}<span class="spacer"></span>
      ${o.running ? `<span class="status">Archiving…</span>` : st.last_run ? `<span class="small ${st.last_ok ? "status ok" : "status err"}">${st.last_ok ? "Last run" : "Last run failed"} ${ago(st.last_run)}</span>` : ""}</div>
    <p class="muted small">Keep <b>router logs</b> and <b>traffic flows</b> for the long term (compliance) off this server. Each completed calendar month is written as one
      compressed CSV on/after the 1st of the next month, and kept forever by default. While this is on, a month is always kept locally until it has been safely
      archived - whatever the Log retention window above is set to.</p>
    ${o.configured ? `<p class="small">Archived through — logs: <b>${through("logs_through")}</b>, flows: <b>${through("flows_through")}</b>${o.where ? ` · to ${esc(o.where)}` : ""}</p>` : ""}
    ${st.last_detail ? `<p class="small ${st.last_ok ? "" : "status err"}">${esc(st.last_detail)}</p>` : ""}
    <label class="chk"><input type="checkbox" id="arEnabled" ${o.enabled ? "checked" : ""}> Archive logs off this server</label>
    <div class="grid2">
      <label class="field">What <select id="arWhat"><option value="both">Router logs and flows</option><option value="logs">Router logs only</option><option value="flows">Flows only</option></select></label>
      <label class="field">Where <select id="arDest">
        <option value="local">Local folder / mounted drive</option><option value="s3">Amazon S3 (or S3-compatible: Backblaze B2, Wasabi, MinIO, R2, Spaces)</option>
        <option value="azure">Azure Blob Storage</option><option value="gdrive">Google Drive (service account)</option>
        <option value="ftps">FTPS (FTP over TLS)</option><option value="ftp">FTP (unencrypted connection - set a passphrase)</option><option value="webdav">WebDAV</option></select></label>

      <label class="field ar" data-for="local">Folder / mount path <input id="arPath" value="${v("path")}" placeholder="/mnt/archive  or  D:\\\\tikmanager-archive" spellcheck="false"></label>

      <label class="field ar" data-for="ftps ftp">FTP server <input id="arHost" value="${v("host")}" placeholder="nas.example.com" spellcheck="false"></label>
      <label class="field ar" data-for="ftps ftp">Port <input id="arPort" value="${v("port")}" placeholder="21" inputmode="numeric"></label>
      <label class="field ar" data-for="webdav">WebDAV address <input id="arUrl" value="${v("url")}" placeholder="https://cloud.example.com/remote.php/dav/files/archive/" spellcheck="false"></label>
      <label class="field ar" data-for="ftps ftp webdav">Folder <input id="arFolder" value="${v("folder")}" placeholder="tikmanager-logs" spellcheck="false"></label>
      <label class="field ar" data-for="ftps ftp webdav">User name <input id="arUser" value="${v("username")}" autocomplete="off" spellcheck="false"></label>
      <label class="field ar" data-for="ftps ftp webdav">Password <input id="arPass" type="password" autocomplete="new-password" placeholder="${o.password_set ? "saved - leave blank to keep" : ""}"></label>

      <label class="field ar" data-for="s3">Bucket <input id="arS3Bucket" value="${v("s3_bucket")}" placeholder="my-log-archive" spellcheck="false"></label>
      <label class="field ar" data-for="s3">Region <input id="arS3Region" value="${v("s3_region")}" placeholder="us-east-1" spellcheck="false"></label>
      <label class="field ar" data-for="s3">Endpoint (blank = AWS) <input id="arS3Endpoint" value="${v("s3_endpoint")}" placeholder="s3.us-east-1.amazonaws.com / s3.us-west-002.backblazeb2.com ..." spellcheck="false"></label>
      <label class="field ar" data-for="s3">Access key ID <input id="arS3Key" value="${v("s3_access_key")}" autocomplete="off" spellcheck="false"></label>
      <label class="field ar" data-for="s3">Secret access key <input id="arS3Secret" type="password" autocomplete="new-password" placeholder="${o.s3_secret_key_set ? "saved - leave blank to keep" : ""}"></label>
      <label class="field ar" data-for="s3">Key prefix (optional) <input id="arS3Prefix" value="${v("s3_prefix")}" placeholder="tikmanager" spellcheck="false"></label>

      <label class="field ar" data-for="azure">Storage account <input id="arAzAccount" value="${v("az_account")}" placeholder="mystorageacct" spellcheck="false"></label>
      <label class="field ar" data-for="azure">Container <input id="arAzContainer" value="${v("az_container")}" placeholder="logs" spellcheck="false"></label>
      <label class="field ar" data-for="azure">Blob prefix (optional) <input id="arAzPrefix" value="${v("az_prefix")}" placeholder="tikmanager" spellcheck="false"></label>
      <label class="field ar" data-for="azure">SAS token (recommended) <input id="arAzSas" type="password" autocomplete="new-password" placeholder="${o.az_sas_set ? "saved - leave blank to keep" : "sv=...&sig=..."}"></label>
      <label class="field ar" data-for="azure">…or account key <input id="arAzKey" type="password" autocomplete="new-password" placeholder="${o.az_key_set ? "saved - leave blank to keep" : "only if no SAS token"}"></label>

      <label class="field ar" data-for="gdrive">Drive folder id <input id="arGFolder" value="${v("g_folder_id")}" placeholder="share this folder with the service account" spellcheck="false"></label>
    </div>
    <label class="field ar" data-for="gdrive">Service-account JSON key <textarea id="arGJson" rows="4" spellcheck="false" placeholder="${o.g_sa_json_set ? "saved - leave blank to keep" : "paste the full service-account JSON key"}"></textarea></label>
    <div class="grid2">
      <label class="field">Encryption passphrase (12+ characters, optional) <input id="arPhrase" type="password" autocomplete="new-password" placeholder="${o.passphrase_set ? "saved - leave blank to keep" : "required for plain FTP"}"></label>
      <label class="field">Keep archives for <input id="arKeep" value="${v("keep_months")}" inputmode="numeric" placeholder="0"> months <span class="small muted">(0 = forever)</span></label>
    </div>
    <label class="chk ar" data-for="ftps webdav"><input type="checkbox" id="arVerify" ${o.verify === "0" ? "" : "checked"}> Check the storage's certificate (untick only for a self-signed NAS)</label>
    <p class="small status err hidden" id="arVerifyWarn"><b>Certificate checking is off:</b> anyone between this server and the storage can pose as it and take its password. Leave it off only for a NAS on your own network with a self-signed certificate.</p><p class="small status warn ar" data-for="ftp"><b>Plain FTP:</b> the storage password travels unencrypted (the backups themselves are encrypted). Use FTPS, WebDAV over HTTPS or cloud storage where you can.</p>
    <p class="small muted">Logs contain IP addresses and host names - set a passphrase (or an encrypted/cloud destination) if that matters. <b>Google Drive:</b> create a
      service account, download its JSON key, and share the target Drive folder with the service account's email. True immutability (WORM) is set on the storage
      itself (S3 Object Lock, Azure immutability).</p>
    <div class="actions"><button class="btn primary" type="button" id="arSave">Save</button><button class="btn" type="button" id="arTest" ${o.configured ? "" : "disabled"}>Test connection</button>
      <button class="btn" type="button" id="arRun" ${o.configured && !o.running ? "" : "disabled"}>Archive now</button><span class="status" id="arStatus"></span></div>`;
  $("arWhat").value = o.what; $("arDest").value = o.dest || "local";
  const show = () => { const d = $("arDest").value; el.querySelectorAll("[data-for]").forEach((x) => x.classList.toggle("hidden", !x.dataset.for.split(" ").includes(d))); };
  const arWarn = () => $("arVerifyWarn").classList.toggle("hidden", !["ftps", "webdav"].includes($("arDest").value) || $("arVerify").checked);
  $("arDest").addEventListener("change", () => { show(); arWarn(); }); $("arVerify").addEventListener("change", arWarn); show(); arWarn();
  const say = (m, c = "") => { $("arStatus").textContent = m; $("arStatus").className = `status ${c}`; };
  $("arSave").addEventListener("click", async () => {
    const b = { enabled: $("arEnabled").checked ? "1" : "", what: $("arWhat").value, dest: $("arDest").value, keep_months: $("arKeep").value,
      path: $("arPath").value, host: $("arHost").value, port: $("arPort").value, url: $("arUrl").value, folder: $("arFolder").value, username: $("arUser").value,
      verify: $("arVerify").checked ? "1" : "0", s3_bucket: $("arS3Bucket").value, s3_region: $("arS3Region").value, s3_endpoint: $("arS3Endpoint").value,
      s3_access_key: $("arS3Key").value, s3_prefix: $("arS3Prefix").value, az_account: $("arAzAccount").value, az_container: $("arAzContainer").value,
      az_prefix: $("arAzPrefix").value, g_folder_id: $("arGFolder").value };
    if ($("arPass").value) b.password = $("arPass").value;
    if ($("arPhrase").value) b.passphrase = $("arPhrase").value;
    if ($("arS3Secret").value) b.s3_secret_key = $("arS3Secret").value;
    if ($("arAzSas").value) b.az_sas = $("arAzSas").value;
    if ($("arAzKey").value) b.az_key = $("arAzKey").value;
    if ($("arGJson").value.trim()) b.g_sa_json = $("arGJson").value.trim();
    try { await post("/api/admin/archive", b); await archiveCard(); const s2 = $("arStatus"); if (s2) { s2.textContent = "Saved."; s2.className = "status ok"; } } catch (e) { say(e.message, "err"); }
  });
  $("arTest").addEventListener("click", async () => { say("Connecting…"); try { const r = await post("/api/admin/archive/test"); say(r.detail, r.ok ? "ok" : "err"); } catch (e) { say(e.message, "err"); } });
  $("arRun").addEventListener("click", async () => {
    try { await post("/api/admin/archive/run"); say("Archiving…"); const poll = setInterval(async () => { const x = await api("/api/admin/archive"); if (!x.running) { clearInterval(poll); archiveCard(); } }, 3000); }
    catch (e) { say(e.message, "err"); }
  });
}

// Admin > Settings: the suggested replacement for each discontinued / old router model, and your own standard per model
async function lcAdminCard() {
  let x;
  try { x = await api("/api/admin/lifecycle"); } catch (e) { $("lcAdmin").innerHTML = `<h2>Replacement suggestions</h2><p class="status err">${esc(e.message)}</p>`; return; }
  $("lcAdmin").innerHTML = `<h2>Replacement suggestions</h2>
    <p class="small muted">For routers that are discontinued or over ${LC_OLD} years old TikManager suggests a current MikroTik model of the same kind
      (shown on the router page and the Dashboard). To suggest your own standard model instead, paste its mikrotik.com product link; clear it to go back.</p>
    ${x.models.length ? `<div class="table-wrap"><table><thead><tr><th>Model</th><th>Routers</th><th>Suggested</th><th>Your standard (mikrotik.com product link)</th><th></th></tr></thead><tbody>
      ${x.models.map((m, k) => `<tr><td>${esc(m.model)}${m.board && m.board !== m.model ? `<div class="small muted">${esc(m.board)}</div>` : ""}${m.status === "discontinued" ? ` <span class="pill lc-disc">Discontinued</span>` : ""}</td>
        <td>${m.routers}</td><td>${m.suggest ? lcSuggest({ lc_suggest: m.suggest, lc_suggest_name: m.suggest_name }) : `<span class="muted">none yet</span>`}</td>
        <td><input id="lcO${k}" value="${m.override ? `https://mikrotik.com/product/${esc(m.override)}` : ""}" placeholder="https://mikrotik.com/product/..." spellcheck="false" aria-label="Standard replacement for ${esc(m.model)}"></td>
        <td class="nowrap"><button class="btn" type="button" data-lcsave="${k}">Save</button></td></tr>`).join("")}</tbody></table></div>
      <p class="status small" id="lcStatus"></p>` : `<p class="muted">No discontinued or old routers right now.</p>`}`;
  document.querySelectorAll("[data-lcsave]").forEach((b) => b.addEventListener("click", async () => {
    const m = x.models[+b.dataset.lcsave];
    try {
      await post("/api/admin/lifecycle", { model: m.model, product: $(`lcO${b.dataset.lcsave}`).value.trim() });
      $("lcStatus").textContent = `Saved - routers with ${m.model} are re-checked within a minute.`;
      $("lcStatus").className = "status ok small";
      setTimeout(lcAdminCard, 4000);
    } catch (e) { $("lcStatus").textContent = e.message; $("lcStatus").className = "status err small"; }
  }));
}

// --- Admin > Connections: every system TikManager talks to and every way in, with what could go wrong (endpoints.py) ---
async function adminConnections() {
  const d = await api("/api/admin/connections");
  const st = { only: d.summary.bad || d.summary.warn ? "issues" : "all" };
  const lvl = { bad: ["up-failed", "Fix this"], warn: ["up-run", "Worth a look"], ok: ["up-done", "OK"] };
  const draw = () => {
    const shown = d.connections.filter((c) => st.only === "all" || c.level !== "ok");
    $("adminBody").innerHTML = `<div class="card"><div class="row"><h2>Connections</h2><span class="spacer"></span>
        <select id="cnOnly" aria-label="Show"><option value="issues" ${st.only === "issues" ? "selected" : ""}>Only what needs a look</option><option value="all" ${st.only === "all" ? "selected" : ""}>Everything</option></select></div>
      <p class="muted">Every system TikManager talks to, and every way into it, from its saved settings - with anything that would let a key or
        password be read or stolen on the way (plain HTTP or FTP, a certificate that isn't checked, a key in an address), keys that never expire
        or whose expiry isn't known, and API keys usable from anywhere. Nothing is contacted to build this; keys are never shown.</p>
      <div class="row"><span class="pill up-failed">${d.summary.bad} to fix</span> <span class="pill up-run">${d.summary.warn} worth a look</span> <span class="pill up-done">${d.summary.ok} OK</span></div></div>
      ${d.groups.map((g) => { const rows = shown.filter((c) => c.group === g.id); return rows.length ? `<div class="card"><h2>${esc(g.label)}</h2>
        <div class="table-wrap"><table><thead><tr><th>Connection</th><th>Where</th><th>How</th><th></th><th>Findings</th></tr></thead><tbody>
        ${rows.map((c) => `<tr><td><b>${c.link ? `<a href="#${esc(c.link)}">${esc(c.what)}</a>` : esc(c.what)}</b>${c.auth ? `<div class="small muted">${esc(c.auth)}</div>` : ""}</td>
          <td class="small mono">${esc(c.where || "")}</td><td class="small">${esc(c.how)}</td>
          <td><span class="pill ${lvl[c.level][0]}">${lvl[c.level][1]}</span></td>
          <td class="small">${c.findings.filter((f) => f.level !== "ok" || c.level === "ok").map((f) => `<div class="${f.level === "bad" ? "status err" : f.level === "warn" ? "" : "muted"}">${esc(f.text)}</div>`).join("")}
            ${c.key_id ? `<div><a href="#admin/keys" class="small">Key dates</a></div>` : ""}</td></tr>`).join("")}
        </tbody></table></div></div>` : ""; }).join("")}
      ${shown.length ? "" : `<div class="card"><p class="status ok">Nothing needs a look. Choose Everything to see all ${d.connections.length} connections.</p></div>`}`;
    $("cnOnly").addEventListener("change", (e) => { st.only = e.target.value; draw(); });
  };
  draw();
}

// --- Admin > Keys & expiry: when the keys and secrets TikManager uses elsewhere run out (credexpiry.py) -------------
async function adminKeys(d) {
  d = d || await api("/api/admin/credentials");
  const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "";
  const state = (c) => {
    if (c.never) return `<span class="pill up-done">never expires</span>`;
    if (c.expires == null) return `<span class="pill">unknown</span>`;
    if (c.days_left < 0) return `<span class="pill up-failed">expired</span>`;
    if (c.days_left <= d.alert_days) return `<span class="pill up-run">${c.days_left} day${c.days_left === 1 ? "" : "s"} left</span>`;
    return `<span class="pill up-done">${c.days_left} days left</span>`;
  };
  $("adminBody").innerHTML = `<div class="card"><div class="row"><h2>Keys &amp; expiry</h2><span class="spacer"></span>
      <button class="btn" type="button" id="crCheck">Read dates from the services now</button></div>
    <p class="muted">Every key, token and secret TikManager uses to reach another service, and when it runs out - so a ConnectWise key or a
      Microsoft app secret doesn't quietly stop working one morning. Where the service can say (GitHub, Cloudflare, Azure SAS tokens, and
      Microsoft app secrets when the app may read itself), the dates are read by themselves once a day; for the rest, enter them when you
      make the key. You get an alert ${esc(String(d.alert_days))} days before one expires (Admin &gt; Settings &gt; Alerts). Replacing a
      key clears its dates. The keys themselves are never shown here.</p><span class="status" id="crStatus"></span></div>
    <div class="card">${d.creds.length ? `<div class="table-wrap"><table><thead><tr><th>Key</th><th>Made</th><th>Expires</th><th></th><th>Where it's from</th><th></th></tr></thead><tbody>
      ${d.creds.map((c) => `<tr>
        <td><b>${esc(c.what)}</b><div class="small muted">${esc(c.where)}</div>${c.note ? `<div class="small">${esc(c.note)}</div>` : ""}</td>
        <td class="small nowrap">${day(c.created) || `<span class="muted">-</span>`}</td>
        <td class="small nowrap">${c.never ? "never" : day(c.expires) || `<span class="muted">not known</span>`}</td>
        <td>${state(c)}</td>
        <td class="small">${c.source === "auto" ? `read from the service ${c.checked_at ? ago(c.checked_at) : ""}` : c.source === "manual" ? "entered by you" : c.auto ? "not read yet" : "the service can't say - enter it"}
          ${c.error ? `<div class="small status err">${esc(c.error)}</div>` : ""}
          ${c.watch ? (c.odd_at && Date.now() / 1000 - c.odd_at < 7 * 86400 ? `<div class="small status err">${c.odd_ok ? "Signed in" : "Tried to sign in"} from <span class="mono">${esc(c.odd_ip)}</span> ${ago(c.odd_at)} - not TikManager</div>` : "")
            + (c.last_use ? `<div class="small muted">Last used from <span class="mono">${esc(c.last_ip || "?")}</span> ${ago(c.last_use)}</div>` : "")
            + (c.use_error ? `<div class="small muted">${esc(c.use_error)}</div>` : "") : ""}</td>
        <td><button class="btn small" type="button" data-credit="${esc(c.id)}">${c.source === "manual" || !c.auto ? "Set dates" : "Override"}</button></td>
      </tr>`).join("")}</tbody></table></div>` : `<p class="muted">TikManager isn't holding any keys for other services yet - they appear here as you set up integrations.</p>`}</div>`;
  const msg = (m, ok) => { const e = $("crStatus"); if (e) { e.textContent = m; e.className = `status ${ok ? "ok" : "err"}`; } };
  $("crCheck").addEventListener("click", async () => {
    msg("Reading…", true);
    try { const r = await post("/api/admin/credentials/check", {}); await adminKeys({ ...d, creds: r.creds }); msg(`Read ${r.read} date${r.read === 1 ? "" : "s"} from the services.`, true); }
    catch (e) { msg(e.message); }
  });
  document.querySelectorAll("[data-credit]").forEach((b) => b.addEventListener("click", () => credDialog(d.creds.find((c) => c.id === b.dataset.credit), d)));
}
function credDialog(c, d) {
  const iso = (t) => t ? new Date(t * 1000).toISOString().slice(0, 10) : "";
  dialog(`<h2>${esc(c.what)}</h2>
    <p class="small muted">When this key was made and when it runs out - usually shown where you made it (e.g. ConnectWise: My Account &gt; API Keys;
      Microsoft Entra: App registrations &gt; Certificates &amp; secrets).${c.auto ? " TikManager reads this one by itself; a date you enter here is replaced at the next successful read." : ""}</p>
    <div class="grid2"><label class="field">Made <input type="date" id="crMade" value="${iso(c.created)}"></label>
      <label class="field">Expires <input type="date" id="crExp" value="${iso(c.expires)}"></label></div>
    <label class="chk"><input type="checkbox" id="crNever" ${c.never ? "checked" : ""}> It never expires</label>
    <label class="field">Note <input id="crNote" maxlength="200" value="${esc(c.note || "")}" placeholder="e.g. made under the svc-tikmanager account"></label>
    <div class="actions"><button class="btn primary" type="button" id="crSave">Save</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="crDlg"></span></div>`);
  const sync = () => { $("crExp").disabled = $("crNever").checked; };
  $("crNever").addEventListener("change", sync); sync();
  $("crSave").addEventListener("click", async () => {
    try {
      const r = await post(`/api/admin/credentials/${c.id}`, { created: $("crMade").value, expires: $("crExp").value, never: $("crNever").checked, note: $("crNote").value });
      $("dlg").close(); adminKeys({ ...d, creds: r.creds });
    } catch (e) { $("crDlg").textContent = e.message; $("crDlg").className = "status err"; }
  });
}

// --- Admin > API access: read-only tokens so other systems can pull TikManager data over /api/v1 --------------------
async function adminApi() {
  const d = await api("/api/admin/api-keys");
  const base = `${d.public_url || location.origin}/api/v1`;
  const scopeList = Object.entries(d.scopes);
  $("adminBody").innerHTML = `<div class="card"><div class="row"><h2>API access</h2><span class="spacer"></span><button class="btn primary" type="button" id="akNew">New key</button></div>
      <p class="muted">Let other systems pull data from TikManager - inventory, status, alerts - over a read-only API. Each key is a
        bearer token with its own scopes; it's shown once when you create it and can be revoked any time. Nothing here can change a router.</p>
      <p class="small">Base URL <code class="mono">${esc(base)}</code> · send header <code class="mono">Authorization: Bearer &lt;token&gt;</code> · read-only (GET) · 300 requests/minute per key.</p>
      <p class="small muted">Endpoints: <code class="mono">/health</code> · <code class="mono">/clients</code> · <code class="mono">/devices</code> · <code class="mono">/devices/{id}</code> · <code class="mono">/devices/{id}/neighbors</code> · <code class="mono">/alerts</code> · <code class="mono">/locations</code> · <code class="mono">/racks</code> · <code class="mono">/racks/{id}</code> · <code class="mono">/metrics</code>. <code class="mono">GET ${esc(base)}</code> lists what a key can call.</p>
      <span class="status" id="akStatus"></span></div>
    <div class="card"><h2>Prometheus &amp; Zabbix</h2>
      <p class="muted">Graph and alert on your routers in the monitoring you already run. <code class="mono">${esc(base)}/metrics</code> gives every
        router's status, CPU, memory, uptime, sensors, interface traffic and WiFi clients, open alerts and IPAM subnet usage, in Prometheus format.
        It shows what TikManager last read, so routers aren't polled twice. Create a key with the <b>metrics</b> scope for it (add the <b>ipam</b> scope too for IPAM subnet and DHCP pool usage).</p>
      <p class="small"><b>Prometheus</b> - add to <code class="mono">prometheus.yml</code>:</p>
      <pre class="cfg small">scrape_configs:
  - job_name: tikmanager
    scheme: ${esc(base.split(":")[0])}
    metrics_path: /api/v1/metrics
    authorization:
      credentials: &lt;the key&gt;
    static_configs:
      - targets: ["${esc(base.replace(/^https?:\/\//, "").replace(/\/api\/v1$/, ""))}"]</pre>
      <p class="small"><b>Zabbix 6.0 or later</b> - import the template (Data collection &gt; Templates &gt; Import), link it to a host, and set the
        host's <code class="mono">{$TIKMANAGER.TOKEN}</code> macro to the key. It finds routers, interfaces and IPAM subnets by itself, with triggers for
        a router offline, high CPU, a restart and a subnet over 90% full.</p>
      <a class="btn" href="/api/admin/zabbix-template" download>Download the Zabbix template</a></div>
    <div class="card">${d.keys.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Token</th><th>Scopes</th><th>Status</th><th>Expires</th><th>Allowed from</th><th>Last used</th><th>Calls</th><th></th></tr></thead><tbody>
      ${d.keys.map((k) => `<tr>
        <td><b>${esc(k.name)}</b>${k.denied_at && Date.now() / 1000 - k.denied_at < 7 * 86400 ? `<div class="small status err">Refused ${esc(k.denied_why === "expired" ? "after it expired" : "from an address not allowed")}: <span class="mono">${esc(k.denied_ip || "")}</span> · ${ago(k.denied_at)}</div>` : ""}</td>
        <td class="small mono">${esc(k.prefix)}</td>
        <td class="small">${k.scopes.length === scopeList.length ? "all" : k.scopes.map((x) => esc(x)).join(", ")}</td>
        <td>${k.expired ? `<span class="pill up-failed">expired</span>` : k.enabled ? `<span class="pill up-done">enabled</span>` : `<span class="pill up-run">disabled</span>`}</td>
        <td class="small nowrap">${k.expires ? `${esc(new Date(k.expires * 1000).toLocaleDateString())}${!k.expired && k.expires - Date.now() / 1000 < 7 * 86400 ? ` <span class="pill up-run">soon</span>` : ""}` : `<span class="muted">never</span>`}</td>
        <td class="small mono">${k.allow_ips.length ? k.allow_ips.map((x) => esc(x)).join("<br>") : `<span class="muted">anywhere</span>`}</td>
        <td class="small">${k.last_used ? ago(k.last_used) : "<span class='muted'>never</span>"}${k.last_ip ? `<div class="small muted mono">${esc(k.last_ip)}</div>` : ""}</td>
        <td class="small">${k.calls || 0}</td>
        <td class="nowrap"><button class="btn small" type="button" data-akedit="${k.id}">Edit</button>
          <button class="btn small" type="button" data-aktog="${k.id}" data-on="${k.enabled ? 1 : 0}">${k.enabled ? "Disable" : "Enable"}</button>
          <button class="btn small danger" type="button" data-akdel="${k.id}">Revoke</button></td>
      </tr>`).join("")}</tbody></table></div>` : `<p class="muted">No API keys yet. Create one to let another system pull data.</p>`}</div>`;
  const msg = (m, ok) => { const e = $("akStatus"); if (e) { e.textContent = m; e.className = `status ${ok ? "ok" : "err"}`; } };
  $("akNew").addEventListener("click", () => akDialog(null, d.scopes));
  document.querySelectorAll("[data-akedit]").forEach((b) => b.addEventListener("click", () => akDialog(d.keys.find((k) => k.id === +b.dataset.akedit), d.scopes)));
  document.querySelectorAll("[data-aktog]").forEach((b) => b.addEventListener("click", async () => {
    try { await post(`/api/admin/api-keys/${b.dataset.aktog}`, { enabled: b.dataset.on !== "1" }); adminApi(); } catch (e) { msg(e.message); }
  }));
  document.querySelectorAll("[data-akdel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Revoke this API key? Any system using it stops working immediately. This can't be undone.")) return;
    try { await post(`/api/admin/api-keys/${b.dataset.akdel}/delete`); adminApi(); } catch (e) { msg(e.message); }
  }));
}
function akDialog(k, scopes) {
  const entries = Object.entries(scopes);
  const checked = (s) => !k || k.scopes.includes(s);
  const expOpts = [[30, "30 days"], [90, "90 days"], [180, "6 months"], [365, "1 year"], [730, "2 years"], ["never", "Never (not recommended)"]];
  const expNow = k ? (k.expires ? (k.expired ? "Expired " : "Expires ") + new Date(k.expires * 1000).toLocaleDateString() : "Never expires") : "";
  dialog(`<h2>${k ? "Edit API key" : "New API key"}</h2>
    <label class="field">Name <input id="akName" maxlength="100" value="${esc(k?.name || "")}" placeholder="e.g. Grafana, RMM sync"></label>
    <label class="field">Expires <select id="akExp">${k ? `<option value="">Keep: ${esc(expNow)}</option>` : ""}
      ${expOpts.map(([v, l]) => `<option value="${v}" ${!k && v === 365 ? "selected" : ""}>${k && v !== "never" ? "Renew for " + esc(l) : esc(l)}</option>`).join("")}</select></label>
    <p class="small muted">A key that runs out stops working; you get an alert a week before. Renewing keeps the same token.</p>
    <label class="field">Allowed from <textarea id="akIps" rows="3" class="mono" placeholder="Anywhere - or e.g. 203.0.113.10 (your Prometheus server) or 198.51.100.0/24">${esc((k?.allow_ips || []).join("\n"))}</textarea></label>
    <p class="small muted">The addresses or networks the system using this key connects from, one per line (as TikManager sees them - the
      key's <b>Last used</b> address). From anywhere else the key is refused, even if it's been copied. Empty = any address; then you get an
      alert when it's used from a new one.</p>
    <h3>Scopes</h3><p class="small muted">What this key may read. Leave all ticked for full read access.</p>
    <div class="ak-scopes">${entries.map(([id, label]) => `<label class="chk"><input type="checkbox" class="akScope" value="${id}" ${checked(id) ? "checked" : ""}> <b>${esc(id)}</b> — ${esc(label)}</label>`).join("")}</div>
    <div class="actions"><button class="btn primary" type="button" id="akSave">${k ? "Save" : "Create key"}</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="akDlgStatus"></span></div>`);
  $("akSave").addEventListener("click", async () => {
    const name = $("akName").value.trim();
    const sel = [...document.querySelectorAll(".akScope:checked")].map((x) => x.value);
    const st = $("akDlgStatus"); st.textContent = "Saving…"; st.className = "status";
    try {
      const body = { name, scopes: sel, allow_ips: $("akIps").value };
      if ($("akExp").value) body.expires_days = $("akExp").value;
      const r = await post(k ? `/api/admin/api-keys/${k.id}` : "/api/admin/api-keys", body);
      $("dlg").close();
      if (r.token) akShowToken(r.token, r.key.name);
      admin("api");
    } catch (e) { st.textContent = e.message; st.className = "status err"; }
  });
}
function akShowToken(token, name) {
  dialog(`<h2>API key created</h2>
    <p>Copy this token now — it's shown <b>once</b> and can't be retrieved again. If you lose it, revoke the key and make a new one.</p>
    <p class="small muted">Key: <b>${esc(name)}</b></p>
    <div class="row"><input id="akToken" class="mono grow" value="${esc(token)}" readonly spellcheck="false">
      <button class="btn" type="button" id="akCopy">Copy</button></div>
    <p class="small muted">Use it as <code class="mono">Authorization: Bearer ${esc(token.slice(0, 11))}…</code></p>
    <div class="actions"><button class="btn primary" type="button" data-close>Done</button></div>`);
  $("akCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(token); $("akCopy").textContent = "Copied"; }
    catch { const i = $("akToken"); i.focus(); i.select(); $("akCopy").textContent = "Press Ctrl+C"; }
  });
}

// --- Admin > Collectors: on-site agents that scan a client's LAN (no MikroTik/UniFi needed) and report to IPAM --------
async function adminCollectors() {
  const d = await api("/api/admin/collectors");
  const seen = (c) => c.last_seen ? ago(c.last_seen) : "<span class='muted'>never</span>";
  $("adminBody").innerHTML = `<div class="card"><div class="row"><h2>Collectors</h2><span class="spacer"></span><button class="btn primary" type="button" id="colNew" ${d.orgs.length ? "" : "disabled"}>New collector</button></div>
      <p class="muted">A lightweight agent you install on a Windows box at a client site. It scans the local network (ping, ARP, reverse-DNS) and
        reports back into IPAM - so you can see clients that have no managed MikroTik or UniFi. Each collector is tied to one client by its key.</p>
      <p class="small">Push the install command from your RMM (Syncro, NinjaOne…) or run it by hand on the box. The key is shown <b>once</b>; everything the agent finds lands under its client.</p>
      ${d.orgs.length ? "" : `<p class="small err">Add a client first - collectors are created per client.</p>`}
      <span class="status" id="colStatus"></span></div>
    <div class="card">${d.collectors.length ? `<div class="table-wrap"><table><thead><tr><th>Client</th><th>Name</th><th>Key</th><th>Status</th><th>Last report</th><th>Agent</th><th></th></tr></thead><tbody>
      ${d.collectors.map((c) => `<tr>
        <td><b>${esc(c.org || "—")}</b></td>
        <td>${esc(c.name)}</td>
        <td class="small mono">${esc(c.prefix)}</td>
        <td>${c.enabled ? `<span class="pill up-done">enabled</span>` : `<span class="pill up-run">disabled</span>`}</td>
        <td class="small">${seen(c)}${c.last_ip ? `<div class="small muted mono">${esc(c.last_ip)}</div>` : ""}</td>
        <td class="small">${c.agent_version ? esc(c.agent_version) : "<span class='muted'>—</span>"}</td>
        <td class="nowrap"><button class="btn small" type="button" data-coledit="${c.id}">Edit</button>
          <button class="btn small" type="button" data-coltog="${c.id}" data-on="${c.enabled ? 1 : 0}">${c.enabled ? "Disable" : "Enable"}</button>
          <button class="btn small danger" type="button" data-coldel="${c.id}">Remove</button></td>
      </tr>`).join("")}</tbody></table></div>` : `<p class="muted">No collectors yet.${d.orgs.length ? " Create one for a client to scan its network." : ""}</p>`}</div>`;
  const msg = (m, ok) => { const e = $("colStatus"); if (e) { e.textContent = m; e.className = `status ${ok ? "ok" : "err"}`; } };
  $("colNew")?.addEventListener("click", () => colDialog(null, d.orgs));
  document.querySelectorAll("[data-coledit]").forEach((b) => b.addEventListener("click", () => colDialog(d.collectors.find((c) => c.id === +b.dataset.coledit), d.orgs)));
  document.querySelectorAll("[data-coltog]").forEach((b) => b.addEventListener("click", async () => {
    try { await post(`/api/admin/collectors/${b.dataset.coltog}`, { enabled: b.dataset.on !== "1" }); adminCollectors(); } catch (e) { msg(e.message); }
  }));
  document.querySelectorAll("[data-coldel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Remove this collector? Its agent stops reporting (uninstall the scheduled task on the box separately). This can't be undone.")) return;
    try { await post(`/api/admin/collectors/${b.dataset.coldel}/delete`); adminCollectors(); } catch (e) { msg(e.message); }
  }));
}
function colDialog(c, orgs) {
  dialog(`<h2>${c ? "Edit collector" : "New collector"}</h2>
    ${c ? `<p class="small muted">Client: <b>${esc(c.org || "—")}</b></p>` : `<label class="field">Client <select id="colOrg">${orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select></label>`}
    <label class="field">Name <input id="colName" maxlength="100" value="${esc(c?.name || "")}" placeholder="e.g. Main office box"></label>
    <label class="field">Scan every (minutes) <input id="colInt" type="number" min="5" max="1440" value="${c?.interval_min || 30}"></label>
    <label class="field">Scan ranges <span class="small muted">optional - one CIDR per line; leave blank to sweep the box's own subnets</span>
      <textarea id="colRanges" rows="3" class="mono" placeholder="192.168.10.0/24&#10;10.20.0.0/23">${esc((c?.ranges || []).join("\n"))}</textarea></label>
    <label class="chk"><input type="checkbox" id="colSnmp" ${c?.snmp_enabled ? "checked" : ""}> Scan devices over SNMP (v2c) — pulls device names, VLANs and ARP tables</label>
    <label class="field">SNMP community strings <span class="small muted">one per line${c?.snmp_communities ? ` · ${c.snmp_communities} set — leave blank to keep` : ""}; tried read-only, in order (e.g. public)</span>
      <textarea id="colComm" rows="2" class="mono" placeholder="public"></textarea></label>
    <div class="actions"><button class="btn primary" type="button" id="colSave">${c ? "Save" : "Create collector"}</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="colDlgStatus"></span></div>`);
  $("colSave").addEventListener("click", async () => {
    const name = $("colName").value.trim();
    const ranges = $("colRanges").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    const interval_min = +$("colInt").value || 30;
    const st = $("colDlgStatus"); st.textContent = "Saving…"; st.className = "status";
    const snmp_enabled = $("colSnmp").checked;
    const comm = $("colComm").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    try {
      let body;
      if (c) {
        body = { name, ranges, interval_min, snmp_enabled };
        if (comm.length) body.communities = comm;   // blank = keep the existing ones
      } else { body = { org_id: +$("colOrg").value, name }; }
      const r = await post(c ? `/api/admin/collectors/${c.id}` : "/api/admin/collectors", body);
      // a brand-new collector: apply its ranges/interval/SNMP in the same go, so it's configured from the first run
      if (!c && r.collector) await post(`/api/admin/collectors/${r.collector.id}`, { ranges, interval_min, snmp_enabled, communities: comm });
      $("dlg").close();
      if (r.install) colShowInstall(r.install, r.token, r.collector);
      admin("collectors");
    } catch (e) { st.textContent = e.message; st.className = "status err"; }
  });
}
function colShowInstall(install, token, c) {
  dialog(`<h2>Collector created</h2>
    <p>Run this on a Windows box at <b>${esc(c?.org || "the client")}</b> (push it from your RMM, or paste into an elevated PowerShell). The key is shown <b>once</b>.</p>
    <label class="field small muted">Install command (PowerShell / RMM)
      <textarea id="colCmd" rows="4" class="mono" readonly spellcheck="false">${esc(install)}</textarea></label>
    <div class="row"><button class="btn" type="button" id="colCopy">Copy command</button>
      <span class="small muted">Key: <code class="mono">${esc((token || "").slice(0, 12))}…</code></span></div>
    <p class="small muted">It installs a scheduled task "TikManager Collector" that scans and reports on your interval. Re-running it is safe (idempotent).</p>
    <div class="actions"><button class="btn primary" type="button" data-close>Done</button></div>`);
  $("colCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(install); $("colCopy").textContent = "Copied"; }
    catch { const i = $("colCmd"); i.focus(); i.select(); $("colCopy").textContent = "Press Ctrl+C"; }
  });
}

// A graphical read-out of the server drive: used vs free, coloured as it fills. Widths are applied by setBars()
// after render (the security policy forbids inline style attributes).
function diskMeter(s) {
  const d = s.disk;
  if (!d || !d.total) {
    return `<p class="small muted">Server drive usage is unavailable on this host.</p>`;
  }
  const cls = d.pct >= 90 ? "hot" : d.pct >= 75 ? "warm" : "";
  return `<div class="meter">
    <div class="row"><b>Server drive</b><span class="small muted mono">${esc(s.data_dir || "")}</span></div>
    <div class="bar"><i data-pct="${d.pct}" class="${cls}"></i></div>
    <p class="small muted"><b>${flBytes(d.free)}</b> free of <b>${flBytes(d.total)}</b> — ${flBytes(d.used)} used (${d.pct}%).</p>
  </div>`;
}

// The "Automatic security updates" line for the About card: a pass/warn/neutral chip plus a short fix hint.
function autoUpdateRow(s) {
  const a = s.auto_updates || {};
  let chip = `<span class="pill">n/a</span>`;
  if (a.applicable && a.ok === true) chip = `<span class="pill sec-pill-ok">On</span>`;
  else if (a.applicable && a.ok === false) chip = `<span class="pill sec-pill-warn">Off</span>`;
  const fix = a.fix ? ` <span class="mono">${esc(a.fix)}</span>` : "";
  return `<div class="kv"><span>Automatic security updates</span><span>${chip}</span></div>
    <p class="small muted">${esc(a.detail || "")}${fix}</p>`;
}

// Admin > Updates & Security: the version/update controls and the off-site backup destination, split out of Settings.
async function adminSecurity() {
  $("adminBody").innerHTML = `
    <div class="card" id="verCard"><h2>Version &amp; updates</h2><p class="muted">Loading…</p></div>
    <div class="card" id="offCard"><h2>Off-site backup</h2><p class="muted">Loading…</p></div>`;
  versionCard();
  offsiteCard();
}

async function adminSystem() {
  const s = await api("/api/admin/system");
  const f = (id, label, val, o = {}) => `<label class="field">${label} <input id="${id}" value="${esc(val || "")}" placeholder="${esc(o.ph || "")}" ${o.type ? `type="${o.type}"` : ""} spellcheck="false" ${o.auto ? `autocomplete="${o.auto}"` : ""}></label>`;
  $("adminBody").innerHTML = `
    <div class="card" id="archiveCard"><h2>Log archiving</h2><p class="muted">Loading…</p></div>
    <div class="card" id="wgCard"><h2>WireGuard port</h2><p class="muted">Loading…</p></div>
    <div class="card"><h2>Staff sign-in</h2>
      <p class="muted">Your technicians sign in with Microsoft. Anyone from these email domains becomes a technician at first sign-in;
        the listed emails become administrators. Roles can be changed on the Technicians tab.</p>
      <div class="grid2">${f("cfDomains", "Staff email domains (comma-separated)", s.tech_domains, { ph: "example.com" })}
        ${f("cfAdmins", "Administrator emails (comma-separated)", s.tech_admins, { ph: "you@example.com" })}</div>
      <h3>Microsoft sign-in (Entra ID)</h3>
      <p class="small muted">In Entra admin center: App registrations > New registration (single tenant). Redirect URI (Web):
        <span class="mono">${esc(s.redirect_uri)}</span>. Then Certificates &amp; secrets > New client secret.</p>
      <div class="grid2">${f("cfTenant", "Directory (tenant) ID", s.entra_tenant_id, { ph: "00000000-0000-0000-0000-000000000000" })}
        ${f("cfClient", "Application (client) ID", s.entra_client_id, { ph: "00000000-0000-0000-0000-000000000000" })}
        <label class="field">Client secret <input id="cfSecret" type="password" autocomplete="new-password" placeholder="${s.entra_client_secret_set ? "saved - leave blank to keep" : ""}"></label></div>
      <label class="field">Client (customer) Microsoft sign-in <select id="cfMsMode">
        <option value="off" ${!s.client_ms_mode || s.client_ms_mode === "off" ? "selected" : ""}>Off - clients use a password + authenticator</option>
        <option value="guest" ${s.client_ms_mode === "guest" ? "selected" : ""}>Guests in our tenant - they sign in through your tenant</option>
        <option value="multi" ${s.client_ms_mode === "multi" ? "selected" : ""}>Their own Microsoft - needs a multi-tenant app</option></select></label>
      <p class="small muted">Off by default (only your staff use Microsoft). Either way you first invite the client user on the Users tab with the
        "Microsoft sign-in" option (matched to their email, locked to its domain). <b>Guests in our tenant:</b> B2B-invite them into your Azure AD;
        they sign in through your tenant, so your Conditional Access and access reviews apply (single-tenant app is fine). <b>Their own Microsoft:</b>
        set the app registration to multi-tenant; they sign in from their own tenant. Your staff sign-in is unchanged.</p>
      <h3>Single sign-on (OIDC) — Pocket ID, Authentik, Keycloak, Okta, Google…</h3>
      <p class="small muted">Any OpenID Connect provider, alongside or instead of Microsoft. In your provider create an app with redirect URI
        <span class="mono">${esc(s.redirect_uri)}</span> and scopes <span class="mono">openid profile email</span>. Staff still need their email domain in the
        technician allowlist above; the ID token's signature is verified against the provider's keys.</p>
      <div class="grid2">${f("cfOidcIssuer", "Issuer URL", s.oidc_issuer, { ph: "https://id.example.com" })}
        ${f("cfOidcClient", "Client ID", s.oidc_client_id, { ph: "tikmanager" })}
        <label class="field">Client secret <input id="cfOidcSecret" type="password" autocomplete="new-password" placeholder="${s.oidc_client_secret_set ? "saved - leave blank to keep" : ""}"></label>
        ${f("cfOidcLabel", "Button label", s.oidc_label, { ph: "Pocket ID" })}
        ${f("cfOidcScopes", "Scopes", s.oidc_scopes, { ph: "openid profile email" })}</div>
      <label class="field">Client (customer) OIDC sign-in <select id="cfOidcMode">
        <option value="off" ${s.client_oidc_mode !== "on" ? "selected" : ""}>Off - only staff use OIDC</option>
        <option value="on" ${s.client_oidc_mode === "on" ? "selected" : ""}>On - client users may sign in with OIDC (domain-locked)</option></select></label>
      <h3>Routers</h3>
      <div class="grid2">${f("cfEndpoint", "WireGuard address routers connect to", s.wg_endpoint, { ph: "tikmanager.example.com:51820" })}
        ${f("cfPing", "Latency test target", s.ping_target, { ph: "1.1.1.1" })}</div>
      <p class="small muted">Change the WireGuard address only if routers must reach this server by a different name or port than the web address
        (the adoption command uses it; routers already adopted keep the address they were given).</p>
      <div class="grid2">${f("cfDirectIp", "This server's overlay IP (no-WireGuard mode)", s.direct_controller_ip, { ph: "e.g. this server's Netbird IP" })}</div>
      <p class="small muted">Set this to manage routers over your own network (Netbird, Tailscale, a routed WAN) instead of a TikManager WireGuard tunnel.
        It's the address a router reaches this server at; a direct router's API user and web service are locked to it. Leave blank to keep WireGuard-only.</p>
      <div class="actions"><button class="btn primary" type="button" id="cfSave">Save settings</button><span class="status" id="cfStatus"></span></div>
    </div>
    <div class="card"><h2>Backups</h2><div class="row">
      <label class="field">Nightly backup time (server clock) <select id="sHour">${Array.from({ length: 24 }, (_, h) => `<option value="${h}" ${h === s.backup_hour ? "selected" : ""}>${String(h).padStart(2, "0")}:00</option>`).join("")}</select></label>
      <label class="field">Versions to keep per router <input id="sKeep" type="number" min="1" max="100" value="${s.backup_keep_versions}"></label>
      <button class="btn primary" type="button" id="sSave">Save</button><span class="status" id="sStatus"></span></div>
      <p class="small muted">A new version is saved only when the configuration changes; when a router has more than this, the oldest is removed. Stored configurations are encrypted with ${esc(s.encryption)}.</p>
      <label class="chk"><input type="checkbox" id="sMirror" ${s.backup_mirror ? "checked" : ""}> Also keep a plain-text copy of each router's latest configuration in
        <span class="mono">${esc(s.backup_mirror_dir)}</span></label>
      <p class="small muted">Off by default: the copies are <b>not encrypted</b> and contain passwords (files are readable only by TikManager). Make that folder a git repository
        (<span class="mono">git init</span>) and every change is committed - a free history - or point your own backup tool at it.</p></div>
    <div class="card"><h2>Log retention</h2><div class="row">
      <label class="field">Router logs (Logs page) <input id="sLogDays" type="number" min="1" max="90" value="${s.log_keep_days}"> days</label>
      <label class="field">Traffic flows (router Flows tab) <input id="sFlowDays" type="number" min="1" max="90" value="${s.flow_keep_days}"> days</label>
      <button class="btn primary" type="button" id="sKeepSave">Save</button><span class="status" id="sKeepStatus"></span></div>
      ${diskMeter(s)}
      <p class="small muted">TikManager data folder: <b>${flBytes(s.data_dir_bytes || 0)}</b> (database ${flBytes(s.db_bytes || 0)}) ·
        router logs <b>${(s.router_log_lines || 0).toLocaleString()}</b> lines · flows <b>${(s.flow_rows || 0).toLocaleString()}</b> rows.</p>
      <p class="small muted">How long syslog lines (logins, DHCP, firewall <span class="mono">log=yes</span> traffic) and Traffic Flow conversations are kept, 1–90 days.
        Older data is removed hourly; lowering a value frees space right away. <b>Flows can use a lot of disk on a busy router</b>
        (every conversation, every 10 minutes) — the database figure above is most of what logs and flows cost. With <b>Log archiving</b> on (below),
        a completed month is always kept here until it has been safely archived, whatever this value is.</p></div>
    <div class="card" id="lcAdmin"><h2>Replacement suggestions</h2><p class="muted">Loading…</p></div>
    <div class="card"><h2>About this installation</h2><div class="grid2">
      ${[["Public address", s.public_url], ["WireGuard address", s.wg_endpoint], ["Controller WireGuard key", s.wg_server_pubkey], ["Tunnel network", s.wg_network],
         ["Data folder", s.data_dir], ["Approved routers", s.routers], ["Stored backup versions", s.backups]]
        .map(([k, v]) => `<div class="kv"><span>${k}</span><span class="mono">${esc(v)}</span></div>`).join("")}</div>
      ${autoUpdateRow(s)}
      <p class="small muted">The public address is set when TikManager is installed (the HTTPS certificate depends on it).</p></div>`;
  setBars($("main"));
  archiveCard();
  lcAdminCard();
  wgPortCard();
  const say = (id, m, ok) => { $(id).textContent = m; $(id).className = `status ${ok ? "ok" : "err"}`; };
  $("cfSave").addEventListener("click", async () => {
    try {
      await post("/api/admin/settings", { tech_domains: $("cfDomains").value, tech_admins: $("cfAdmins").value, entra_tenant_id: $("cfTenant").value,
        entra_client_id: $("cfClient").value, entra_client_secret: $("cfSecret").value, client_ms_mode: $("cfMsMode").value, wg_endpoint: $("cfEndpoint").value, ping_target: $("cfPing").value, direct_controller_ip: $("cfDirectIp").value,
        oidc_issuer: $("cfOidcIssuer").value, oidc_client_id: $("cfOidcClient").value, oidc_client_secret: $("cfOidcSecret").value, oidc_label: $("cfOidcLabel").value, oidc_scopes: $("cfOidcScopes").value, client_oidc_mode: $("cfOidcMode").value });
      await adminSystem(); say("cfStatus", "Saved.", true);
    } catch (e) { say("cfStatus", e.message); }
  });
  $("sSave").addEventListener("click", async () => {
    try { await post("/api/admin/system", { backup_hour: $("sHour").value, backup_keep_versions: $("sKeep").value, backup_mirror: $("sMirror").checked }); say("sStatus", "Saved.", true); }
    catch (e) { say("sStatus", e.message); }
  });
  $("sKeepSave").addEventListener("click", async () => {
    try { await post("/api/admin/system", { log_keep_days: $("sLogDays").value, flow_keep_days: $("sFlowDays").value }); say("sKeepStatus", "Saved.", true); }
    catch (e) { say("sKeepStatus", e.message); }
  });
}

async function audit() {
  const rows = await api("/api/audit");
  $("main").innerHTML = `<h1>Audit log</h1><p class="muted">Every sign-in and change, newest first (last 500).</p>
    <div class="card"><div class="table-wrap"><table><thead><tr><th>When</th><th>Who</th><th>Action</th><th>What</th><th>From</th><th>Detail</th></tr></thead><tbody>
    ${rows.map((a) => `<tr><td>${when(a.ts)}</td><td>${esc(a.user)}</td><td>${esc(a.action)}</td><td>${esc(a.target)}</td><td class="mono">${esc(a.ip)}</td><td class="muted">${esc(a.detail)}</td></tr>`).join("")}
    </tbody></table></div></div>`;
}

// --- firmware upgrades: now, scheduled, or many routers at once -----------------------------------------------------
function vkey(v) {   // "7.20.2 (stable)" -> comparable array; betas/rcs sort before the release
  const s = String(v || "").split(" ")[0], base = s.split(/beta|rc/)[0];
  return base.split(".").map(Number).concat(/beta|rc/.test(s) ? [0] : [1]);
}
const newer = (a, b) => { const x = vkey(a), y = vkey(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };
const hasUpdate = (d) => !!d.ros_latest && newer(d.ros_latest, d.version);
const fwUpdate = (d) => !!d.fw_upgrade && !!d.fw_current && newer(d.fw_upgrade, d.fw_current);
const shortVer = (v) => String(v || "").split(" ")[0];
function upStatus(j) {
  if (!j) return "";
  if (j.status === "running") return `<span class="pill up-run">Upgrading</span> <span class="small muted">${esc(j.step || "")}</span>`;
  if (j.status === "scheduled") return `<span class="pill up-sched">Scheduled</span> <span class="small muted">${when(j.scheduled_at)}</span>`;
  return `<span class="pill up-${j.status}">${esc({ done: "Done", failed: "Failed", cancelled: "Cancelled", held: "Held", skipped: "Skipped" }[j.status] || j.status)}</span>`;
}

function upgradeDialog(list, onDone) {
  const bulk = list.length > 1, avail = list.filter(hasUpdate).length;
  const t = new Date(); t.setDate(t.getDate() + (t.getHours() >= 2 ? 1 : 0)); t.setHours(2, 0, 0, 0);   // default: 02:00 tonight
  const local = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  dialog(`<h2>Upgrade ${bulk ? `${list.length} routers` : esc(list[0].name)}</h2>
    <p class="small muted">${bulk ? `${avail} of ${list.length} have a newer RouterOS available: ${esc(list.slice(0, 6).map((d) => d.name).join(", "))}${list.length > 6 ? ` and ${list.length - 6} more` : ""}.`
      : `RouterOS ${esc(shortVer(list[0].version))}${hasUpdate(list[0]) ? ` → <b>${esc(list[0].ros_latest)}</b> available` : list[0].ros_latest ? " (newest on its channel)" : ""}${list[0].fw_current ? ` · RouterBOARD ${esc(list[0].fw_current)}` : ""}`}</p>
    <fieldset class="up-when"><legend class="small muted">When</legend>
      <label class="chk"><input type="radio" name="upWhen" value="now" checked> Now</label>
      <label class="chk"><input type="radio" name="upWhen" value="later"> Later: <input type="datetime-local" id="upAt" value="${local(t)}" min="${local(new Date())}"></label>
    </fieldset>
    <div class="grid2">
      <label class="field">Update channel <select id="upChan"><option value="">Router's current channel</option><option value="stable">stable</option><option value="long-term">long-term</option></select></label>
      ${bulk ? `<label class="field">Stagger (minutes between routers) <input id="upStag" type="number" min="0" max="240" value="0"></label>` : ""}
    </div>
    <label class="chk"><input type="checkbox" id="upFw" checked> Also update the RouterBOARD firmware (one more reboot)</label>
    ${bulk ? `<fieldset class="up-safe"><legend class="small muted">Safety</legend>
      <label class="chk"><input type="checkbox" id="upStop" checked> Safety stop: hold the rest after <input id="upMaxFail" type="number" min="1" max="500" value="1"> failed upgrade(s)</label>
      <label class="chk"><input type="checkbox" id="upSeq"> One at a time, in this order (each starts when the previous one has finished)</label>
      <ol class="up-order hidden" id="upOrder"></ol></fieldset>` : ""}
    <label class="chk"><input type="checkbox" id="upPin" checked> Only install the RouterOS version shown now - if MikroTik publishes a newer one before this runs, skip it</label>
    ${upView.ticketing?.configured ? `<label class="chk"><input type="checkbox" id="upTicket"> Open a ConnectWise ticket for each upgrade - attach the backup, and close it when the upgrade finishes</label>` : ""}
    <p class="small muted">Each router is backed up first (the upgrade stops if the backup fails), then reboots - expect 2-5 minutes offline per reboot.
      ${bulk ? "At most 4 routers upgrade at the same time (or one at a time, if ticked); with a stagger they start one after another." : ""}</p>
    <div class="actions"><button class="btn primary" type="button" id="upOk">Upgrade now</button><button class="btn" type="button" data-close>Cancel</button>
      <span class="status" id="upStatus"></span></div>`);
  const order = [...list];
  const drawOrder = () => {
    if (!$("upOrder")) return;
    $("upOrder").innerHTML = order.map((d, i) => `<li><span>${esc(d.name)} <span class="muted small">${esc(d.org || "")}</span></span><span class="spacer"></span>
      <button class="linkish" type="button" data-mv="${i}" data-dir="-1" ${i ? "" : "disabled"} aria-label="Move ${esc(d.name)} up">↑</button>
      <button class="linkish" type="button" data-mv="${i}" data-dir="1" ${i < order.length - 1 ? "" : "disabled"} aria-label="Move ${esc(d.name)} down">↓</button></li>`).join("");
    $("upOrder").querySelectorAll("[data-mv]").forEach((b) => b.addEventListener("click", () => {
      const i = +b.dataset.mv, j = i + +b.dataset.dir;
      [order[i], order[j]] = [order[j], order[i]];
      drawOrder();
    }));
  };
  $("upSeq")?.addEventListener("change", (e) => { $("upOrder").classList.toggle("hidden", !e.target.checked); if ($("upStag")) $("upStag").disabled = e.target.checked; drawOrder(); });
  const sync = () => { $("upOk").textContent = document.querySelector("[name=upWhen]:checked").value === "now" ? "Upgrade now" : "Schedule"; };
  document.querySelectorAll("[name=upWhen]").forEach((r) => r.addEventListener("change", sync));
  $("upAt").addEventListener("focus", () => { document.querySelector("[name=upWhen][value=later]").checked = true; sync(); });
  $("upOk").addEventListener("click", async () => {
    const later = document.querySelector("[name=upWhen]:checked").value === "later";
    const at = later ? new Date($("upAt").value).getTime() / 1000 : null;
    if (later && !(at > Date.now() / 1000 - 60)) { $("upStatus").textContent = "Pick a time in the future."; $("upStatus").className = "status err"; return; }
    $("upOk").disabled = true;
    try {
      const r = await post("/api/upgrades", { device_ids: order.map((d) => d.id), when: at, channel: $("upChan").value, firmware: $("upFw").checked,
                                              stagger: $("upStag") ? $("upStag").value : 0, sequential: $("upSeq")?.checked || false,
                                              max_fail: $("upStop")?.checked ? $("upMaxFail").value : 0, pin: $("upPin").checked,
                                              cw_ticket: $("upTicket")?.checked || false });
      if (r.skipped.length) {
        dialog(`<h2>${r.created ? `${r.created} upgrade${r.created === 1 ? "" : "s"} ${later ? "scheduled" : "started"}` : "Nothing scheduled"}</h2>
          <p class="small">Skipped:</p><ul class="small">${r.skipped.map((x) => `<li>${esc(x.name)} - ${esc(x.reason)}</li>`).join("")}</ul>
          <div class="actions"><button class="btn" type="button" data-close>OK</button></div>`);
      } else $("dlg").close();
      onDone && onDone();
    } catch (e) { $("upOk").disabled = false; $("upStatus").textContent = e.message; $("upStatus").className = "status err"; }
  });
}

async function wireUpTicketPanel() {
  const body = $("upTicketBody"); if (!body) return;
  let cfg;
  try { cfg = await api("/api/upgrades/ticket-settings"); } catch (e) { body.innerHTML = `<p class="small status err">${esc(e.message)}</p>`; return; }
  if (!cfg.cw_configured) { body.innerHTML = `<p class="small muted">Connect ConnectWise in <a href="#admin">Admin → Integrations</a> to open tickets for upgrades.</p>`; return; }
  const s = cfg.settings || {};
  let opts;
  try { opts = await api(`/api/admin/alerts/cw-options?board=${s.board_id || ""}`); } catch (e) { body.innerHTML = `<p class="small status err">${esc(e.message)}</p>`; return; }
  const sel = (v, want) => String(v) === String(want) ? "selected" : "";
  const boardOpts = (w) => `<option value="">— none —</option>` + (opts.boards || []).map((b) => `<option value="${b.id}" ${sel(b.id, w)}>${esc(b.name)}</option>`).join("");
  const statusOpts = (w) => `<option value="">— leave unchanged —</option>` + (opts.statuses || []).map((st) => `<option value="${st.id}" ${sel(st.id, w)}>${esc(st.name)}</option>`).join("");
  const prioOpts = (w) => `<option value="">— default —</option>` + (opts.priorities || []).map((p) => `<option value="${p.id}" ${sel(p.id, w)}>${esc(p.name)}</option>`).join("");
  body.innerHTML = `<p class="small muted">With this set, ticking "Open a ConnectWise ticket" when you upgrade opens a ticket on this board, attaches the pre-upgrade backup, moves it to the "while updating" status, then closes it when the upgrade finishes - or moves it to the trouble status if it fails.</p>
    <div class="grid2">
      <label class="field">Board <select id="utBoard">${boardOpts(s.board_id)}</select></label>
      <label class="field">Priority <select id="utPrio">${prioOpts(s.priority_id)}</select></label>
      <label class="field">Status while updating <select id="utUpd">${statusOpts(s.status_updating)}</select></label>
      <label class="field">Status on trouble (failed) <select id="utTrb">${statusOpts(s.status_trouble)}</select></label>
      <label class="field">Status when closing <select id="utCls">${statusOpts(s.status_closing)}</select></label>
    </div>
    <p class="small muted">Statuses come from the chosen board - pick the board first, then the three statuses.</p>
    <div class="actions"><button class="btn primary" type="button" id="utSave">Save</button></div><p class="small status" id="utMsg"></p>`;
  $("utBoard").addEventListener("change", async () => {
    try {
      const o = await api(`/api/admin/alerts/cw-options?board=${$("utBoard").value}`);
      opts.statuses = o.statuses || [];
      for (const id of ["utUpd", "utTrb", "utCls"]) $(id).innerHTML = statusOpts("");
    } catch (e) { /* keep prior statuses */ }
  });
  $("utSave").addEventListener("click", async () => {
    $("utMsg").textContent = "Saving…"; $("utMsg").className = "small status";
    try {
      await post("/api/upgrades/ticket-settings", { board_id: $("utBoard").value, priority_id: $("utPrio").value,
        status_updating: $("utUpd").value, status_trouble: $("utTrb").value, status_closing: $("utCls").value });
      $("utMsg").textContent = "Saved. The upgrade dialog now offers a ConnectWise ticket."; $("utMsg").className = "small status ok";
    } catch (e) { $("utMsg").textContent = e.message; $("utMsg").className = "small status err"; }
  });
}

const upView = { q: "", org: "", only: false, sel: new Set(), msg: "", msgUntil: 0 };
async function upgradesView() {
  const r = await api("/api/upgrades");
  upView.ticketing = r.ticketing || {};
  const active = new Map(r.jobs.filter((j) => j.status === "scheduled" || j.status === "running").map((j) => [j.device_id, j]));
  const ids = new Set(r.routers.map((d) => d.id));
  upView.sel.forEach((id) => { if (!ids.has(id)) upView.sel.delete(id); });
  const orgs = [...new Map(r.routers.map((d) => [d.org_id, d.org || "Unassigned"])).entries()];
  const count = (st) => r.jobs.filter((j) => j.status === st).length;
  $("main").innerHTML = `<h1>Upgrades</h1><p class="muted">RouterOS and RouterBOARD firmware - upgrade now, schedule it, or pick many routers at once.</p>
    <div class="tiles">
      <button type="button" class="tile tile-btn ${r.routers.some(hasUpdate) ? "warn" : "good"} ${upView.only ? "sel" : ""}" data-uponly title="Show only routers with an update"><div class="v">${r.routers.filter(hasUpdate).length}</div><div class="l">Routers with a RouterOS update</div></button>
      <button type="button" class="tile tile-btn" data-upjump="upJobs" title="Go to the upgrade jobs"><div class="v">${count("scheduled")}</div><div class="l">Scheduled</div></button>
      <button type="button" class="tile tile-btn" data-upjump="upJobs" title="Go to the upgrade jobs"><div class="v">${count("running")}</div><div class="l">Upgrading now</div></button>
      <button type="button" class="tile tile-btn ${count("failed") ? "bad" : ""}" data-upjump="upJobs" title="Go to the upgrade jobs"><div class="v">${count("failed")}</div><div class="l">Failed (30 days)</div></button>
    </div>
    ${adminArea() ? `<details class="card" id="upTicketPanel"><summary><b>ConnectWise ticket settings</b> <span class="small muted">— open a ticket for upgrades</span></summary>
      <div id="upTicketBody"><p class="small muted">Loading…</p></div></details>` : ""}
    <div class="card" id="upList">
      <div class="row"><input id="upQ" type="search" placeholder="Search routers" value="${esc(upView.q)}">
        ${orgs.length > 1 ? `<select id="upOrg"><option value="">All clients</option>${orgs.map(([id, n]) => `<option value="${id}">${esc(n)}</option>`).join("")}</select>` : ""}
        <label class="chk"><input type="checkbox" id="upOnly" ${upView.only ? "checked" : ""}> Only routers with an update</label>
        <span class="spacer"></span>
        ${canWrite() ? `<button class="btn" type="button" id="upCheck">Check for updates</button>
        <button class="btn primary" type="button" id="upGo" disabled>Upgrade selected</button>` : ""}</div>
      <p class="small muted" id="upMsg"></p>
      <div class="table-wrap"><table><thead><tr>${canWrite() ? `<th><input type="checkbox" id="upAll" aria-label="Select all shown"></th>` : ""}<th></th><th>Router</th><th>Model</th>
        <th>RouterOS</th><th>Newest</th><th>RouterBOARD</th><th>Upgrade</th></tr></thead><tbody id="upRows"></tbody></table></div>
    </div>
    ${(() => {
      const held = {};
      r.jobs.filter((j) => j.status === "held" && j.batch).forEach((j) => { (held[j.batch] = held[j.batch] || []).push(j); });
      return Object.entries(held).map(([b, js]) => `<div class="card flag-card"><h2>Safety stop: ${js.length} upgrade${js.length === 1 ? "" : "s"} held</h2>
        <p class="small">${esc(js[0].detail || "")}</p><p class="small muted">${esc(js.slice(0, 8).map((j) => j.device).join(", "))}${js.length > 8 ? ` and ${js.length - 8} more` : ""}</p>
        ${canWrite() ? `<div class="actions"><button class="btn primary" type="button" data-batch="${b}" data-act="resume">Resume them</button>
          <button class="btn" type="button" data-batch="${b}" data-act="cancel">Cancel them</button></div>` : ""}</div>`).join("");
    })()}
    <div class="card" id="upJobs"><h2>Upgrade jobs</h2>${r.jobs.length ? `<div class="table-wrap scroll-y"><table><thead><tr><th>When</th><th>Router</th><th>Client</th><th>Change</th><th>Status</th><th>By</th><th></th></tr></thead><tbody>
      ${r.jobs.map((j) => `<tr><td class="nowrap">${when(j.finished_at || j.started_at || j.scheduled_at)}</td><td><a href="#router/${j.device_id}">${esc(j.device)}</a></td><td>${esc(j.org || "")}</td>
        <td class="nowrap">${esc(j.from_version || "")}${j.to_version && j.to_version !== j.from_version ? ` → ${esc(j.to_version)}` : ""}${j.channel ? ` <span class="small muted">(${esc(j.channel)})</span>` : ""}</td>
        <td>${upStatus(j)}${j.detail ? `<div class="small muted">${esc(j.detail)}</div>` : ""}</td><td class="small">${esc(j.created_by || "")}</td>
        <td>${j.status === "scheduled" && canWrite() ? `<button class="btn" type="button" data-cancel="${j.id}">Cancel</button>` : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No upgrades yet.</p>`}</div>`;
  if ($("upOrg")) $("upOrg").value = upView.org;
  wireUpTicketPanel();
  // Keep the "checking for updates..." progress note across the 20s auto-refresh (it clears itself after a few minutes).
  if ($("upMsg")) $("upMsg").textContent = Date.now() < upView.msgUntil ? upView.msg : (upView.msg = "");
  const upMsgSet = (t) => { upView.msg = t; upView.msgUntil = Date.now() + 180000; if ($("upMsg")) $("upMsg").textContent = t; };
  let shown = [];
  const draw = () => {
    const q = upView.q.toLowerCase();
    shown = r.routers.filter((d) => (!upView.org || String(d.org_id) === upView.org) && (!upView.only || hasUpdate(d) || fwUpdate(d)) &&
      (!q || [d.name, d.org, d.model, d.version, ...(d.tags || [])].some((v) => (v || "").toLowerCase().includes(q))));
    $("upRows").innerHTML = shown.map((d) => `<tr>${canWrite() ? `<td><input type="checkbox" data-sel="${d.id}" ${upView.sel.has(d.id) ? "checked" : ""} aria-label="Select ${esc(d.name)}"></td>` : ""}
      <td>${thumbImg(d, "thumb-sm")}</td>
      <td><a href="#router/${d.id}"><b>${esc(d.name)}</b></a><div class="small muted"><span class="dot ${d.online ? "on" : "off"}"></span>${esc(d.org || "Unassigned")}</div></td>
      <td class="small">${esc(d.model || "")}</td><td class="mono">${esc(shortVer(d.version))}</td>
      <td>${d.ros_latest ? `${hasUpdate(d) ? `<button class="linkish status warn" type="button" data-notes="${esc(d.ros_latest)}" title="What's new"><b>${esc(d.ros_latest)}</b></button>` : `<span class="muted">${esc(d.ros_latest)}</span>`} <span class="small muted">${esc(d.ros_channel || "")}</span>
        ${d.sec_target ? ` <span class="pill cve-high" title="A security release newer than this router's RouterOS">security</span>` : ""}${d.cve_n ? ` <span class="pill ${d.cve_max >= 7 ? "cve-high" : "cve-med"}" title="Known CVEs for its RouterOS version">${d.cve_n} CVE</span>` : ""}`
        : `<span class="small muted" ${d.ros_status ? `title="The router reported: ${esc(d.ros_status)}"` : ""}>${d.ros_checked ? "unknown" : "not checked yet"}</span>${d.ros_checked && d.ros_status ? `<div class="small muted">${esc(d.ros_status)}</div>` : ""}`}</td>
      <td class="small">${d.fw_current ? `${esc(d.fw_current)}${fwUpdate(d) ? ` → <b class="status warn">${esc(d.fw_upgrade)}</b>` : ""}` : `<span class="muted">—</span>`}</td>
      <td>${active.has(d.id) ? upStatus(active.get(d.id)) : hasUpdate(d) || fwUpdate(d) ? `<span class="small status warn">Update available</span>` : d.ros_latest ? `<span class="small status ok">Up to date</span>` : ""}</td></tr>`).join("")
      || `<tr><td colspan="8" class="muted">No routers match.</td></tr>`;
    document.querySelectorAll("[data-sel]").forEach((c) => c.addEventListener("change", () => { c.checked ? upView.sel.add(+c.dataset.sel) : upView.sel.delete(+c.dataset.sel); sel(); }));
    sel();
  };
  const sel = () => {
    if (!$("upGo")) return;
    $("upGo").disabled = !upView.sel.size;
    $("upGo").textContent = upView.sel.size ? `Upgrade ${upView.sel.size} selected` : "Upgrade selected";
    $("upAll").checked = shown.length > 0 && shown.every((d) => upView.sel.has(d.id));
  };
  $("upQ").addEventListener("input", (e) => { upView.q = e.target.value; draw(); });
  $("upOrg")?.addEventListener("change", (e) => { upView.org = e.target.value; draw(); });
  $("upOnly").addEventListener("change", (e) => { upView.only = e.target.checked; draw(); document.querySelector("[data-uponly]")?.classList.toggle("sel", upView.only); });
  document.querySelector("[data-uponly]")?.addEventListener("click", () => { upView.only = true; if ($("upOnly")) $("upOnly").checked = true; draw();
    document.querySelector("[data-uponly]").classList.add("sel"); $("upList")?.scrollIntoView({ behavior: "smooth", block: "start" }); });
  document.querySelectorAll("[data-upjump]").forEach((b) => b.addEventListener("click", () => $(b.dataset.upjump)?.scrollIntoView({ behavior: "smooth", block: "start" })));
  $("upAll")?.addEventListener("change", (e) => { shown.forEach((d) => (e.target.checked ? upView.sel.add(d.id) : upView.sel.delete(d.id))); draw(); });
  $("upGo")?.addEventListener("click", () => upgradeDialog(r.routers.filter((d) => upView.sel.has(d.id)), () => { upView.sel.clear(); upgradesView(); }));
  $("upCheck")?.addEventListener("click", async () => {
    $("upCheck").disabled = true; upMsgSet("Asking the routers for their newest version...");
    try {
      const x = await post("/api/upgrades/check", { device_ids: [...upView.sel] });
      if (x.background) { upMsgSet(`Checking ${x.count} routers in the background - this page refreshes as results come in.`); }
      else { upView.msg = ""; upView.msgUntil = 0; upgradesView(); }
    } catch (e) { upMsgSet(e.message); $("upCheck").disabled = false; }
  });
  document.querySelectorAll("[data-cancel]").forEach((b) => b.addEventListener("click", async () => { await post(`/api/upgrades/${b.dataset.cancel}/cancel`); upgradesView(); }));
  document.querySelectorAll("[data-batch]").forEach((b) => b.addEventListener("click", async () => { await post(`/api/upgrades/batch/${b.dataset.batch}/${b.dataset.act}`); upgradesView(); }));
  draw();
}
// --- tasks: scripts, groups, scheduled script runs and firmware upgrades ---------------------------------------------
let taskTab = "tasks";
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const runPill = (st) => `<span class="pill ${{ ok: "up-done", done: "up-done", failed: "up-failed", running: "up-run", pending: "up-run", waiting: "up-sched", skipped: "up-cancelled" }[st] || ""}">${esc(st)}</span>`;
function scheduleText(t) {
  if (t.kind === "once") return `Once, ${when(t.run_at)}`;
  if (t.kind === "hourly") return `Every ${t.every_hours} hour${t.every_hours === 1 ? "" : "s"}`;
  if (t.kind === "daily") return `Daily at ${t.at_time}`;
  return `${JSON.parse(t.days || "[]").map((d) => DAYS[d]).join(", ")} at ${t.at_time}`;
}
function targetText(tg, ref) {
  if (tg.all) return "All routers";
  const parts = [];
  if (tg.orgs?.length) parts.push(tg.orgs.map((id) => ref.orgs.find((o) => o.id === id)?.name || "?").join(", "));
  if (tg.groups?.length) parts.push(tg.groups.map((id) => `group ${ref.groups.find((g) => g.id === id)?.name || "?"}`).join(", "));
  if (tg.tags?.length) parts.push(tg.tags.map((t) => `tag ${t}`).join(", "));
  if (tg.devices?.length) parts.push(tg.devices.length <= 3 ? tg.devices.map((id) => ref.routers.find((r) => r.id === id)?.name || "?").join(", ") : `${tg.devices.length} routers`);
  return parts.join(" · ");
}

async function tasksView() {
  $("main").innerHTML = `<div class="row"><h1>Tasks</h1><span class="spacer"></span>
      ${canWrite() ? `<button class="btn primary" type="button" id="tkNew">${{ tasks: "New task", scripts: "New script", groups: "New group", history: "New task" }[taskTab]}</button>` : ""}</div>
    <div class="tabs" role="tablist">${[["tasks", "Scheduled tasks"], ["scripts", "Scripts"], ["groups", "Groups"], ["history", "History"]].map(([k, l]) =>
      `<button type="button" role="tab" data-ttab="${k}" class="${k === taskTab ? "active" : ""}">${l}</button>`).join("")}</div><div id="tkBody" class="tk-body"></div>`;
  document.querySelectorAll("[data-ttab]").forEach((b) => b.addEventListener("click", () => { taskTab = b.dataset.ttab; tasksView(); }));
  const ref = await api("/api/groups");
  try { const ut = await api("/api/upgrades/ticket-settings"); ref.upTicket = !!(ut.cw_configured && ut.settings && ut.settings.board_id); } catch (e) { ref.upTicket = false; }
  const scripts = await api("/api/scripts");
  $("tkNew")?.addEventListener("click", () => (taskTab === "scripts" ? scriptEditor(null, scripts) : taskTab === "groups" ? groupEditor(null, ref) : taskEditor(null, ref, scripts)));
  if (taskTab === "scripts") return scriptsTab(scripts, ref);
  if (taskTab === "groups") return groupsTab(ref);
  if (taskTab === "history") return historyTab();
  const rows = await api("/api/tasks");
  $("tkBody").innerHTML = `<div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Task</th><th>Does</th><th>Runs on</th><th>Schedule</th><th>Next run</th><th>Last run</th><th></th></tr></thead><tbody>
    ${rows.map((t) => { const tg = JSON.parse(t.targets || "{}"), o = JSON.parse(t.options || "{}");
      return `<tr class="${t.enabled ? "" : "muted"}"><td><b>${esc(t.name)}</b>${t.enabled ? "" : ` <span class="pill">paused</span>`}</td>
      <td class="small">${t.action === "upgrade" ? `Firmware upgrade${o.channel ? ` (${esc(o.channel)})` : ""}${o.firmware ? " + RouterBOARD" : ""}` : `Script: ${esc(t.script_name || "?")}`}</td>
      <td class="small">${esc(targetText(tg, ref))} <span class="muted">(${t.count})</span></td><td class="small">${esc(scheduleText(t))}</td>
      <td class="small nowrap">${t.enabled && t.next_run ? when(t.next_run) : "—"}</td><td class="small">${t.last_run ? `${ago(t.last_run)}<div class="muted">${esc(t.last_status || "")}</div>` : "never"}</td>
      <td class="nowrap">${canWrite() ? `<button class="btn" type="button" data-trun="${t.id}">Run now</button> <button class="btn" type="button" data-tedit="${t.id}">Edit</button>
        <button class="btn" type="button" data-ttog="${t.id}">${t.enabled ? "Pause" : "Resume"}</button> <button class="btn danger" type="button" data-tdel="${t.id}">Delete</button>` : ""}
        <button class="btn" type="button" data-thist="${t.id}">History</button></td></tr>`; }).join("")}
    </tbody></table></div>` : `<p class="muted">No tasks yet. A task runs a script, or upgrades firmware, on chosen routers - now, once later, or on a schedule.</p>`}</div>`;
  const act = async (url) => { try { const r = await post(url); if (r.run_id) return runDialog(r.run_id); tasksView(); } catch (e) { alert(e.message); } };
  document.querySelectorAll("[data-trun]").forEach((b) => b.addEventListener("click", () => act(`/api/tasks/${b.dataset.trun}/run`)));
  document.querySelectorAll("[data-ttog]").forEach((b) => b.addEventListener("click", () => act(`/api/tasks/${b.dataset.ttog}/toggle`)));
  document.querySelectorAll("[data-tdel]").forEach((b) => b.addEventListener("click", () => {
    if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Click again"; return; }
    act(`/api/tasks/${b.dataset.tdel}/delete`);
  }));
  document.querySelectorAll("[data-tedit]").forEach((b) => b.addEventListener("click", () => taskEditor(rows.find((t) => t.id === +b.dataset.tedit), ref, scripts)));
  document.querySelectorAll("[data-thist]").forEach((b) => b.addEventListener("click", () => historyTab(+b.dataset.thist)));
}

// router picker used by tasks and groups: search + client filter + checkboxes
function routerPicker(el, ref, selected, onChange) {
  const sel = new Set(selected);
  const ping = () => onChange && onChange();
  let q = "", org = "";
  const draw = () => {
    const rows = ref.routers.filter((r) => (!org || String(r.org_id) === org) && (!q || `${r.name} ${r.org || ""} ${r.model || ""}`.toLowerCase().includes(q)));
    el.querySelector(".rp-list").innerHTML = rows.map((r) => `<label class="chk"><input type="checkbox" value="${r.id}" ${sel.has(r.id) ? "checked" : ""}>
      <span class="dot ${r.online ? "on" : "off"}"></span>${esc(r.name)} <span class="muted small">${esc(r.org || "")}</span></label>`).join("") || `<span class="muted small">No routers match.</span>`;
    el.querySelectorAll(".rp-list input").forEach((c) => c.addEventListener("change", () => { c.checked ? sel.add(+c.value) : sel.delete(+c.value); el.querySelector(".rp-count").textContent = `${sel.size} selected`; ping(); }));
    el.querySelector(".rp-count").textContent = `${sel.size} selected`;
  };
  el.innerHTML = `<div class="row"><input type="search" class="rp-q" placeholder="Search routers"><select class="rp-org"><option value="">All clients</option>${ref.orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>
    <button class="btn" type="button">Select shown</button><span class="small muted rp-count"></span></div><div class="rp-list"></div>`;
  el.querySelector(".rp-q").addEventListener("input", (e) => { q = e.target.value.toLowerCase(); draw(); });
  el.querySelector(".rp-org").addEventListener("change", (e) => { org = e.target.value; draw(); });
  el.querySelector(".row .btn").addEventListener("click", () => { el.querySelectorAll(".rp-list input").forEach((c) => sel.add(+c.value)); draw(); ping(); });
  draw();
  return () => [...sel];
}

function taskEditor(t, ref, scripts, preset = {}) {
  const tg = t ? JSON.parse(t.targets || "{}") : preset.targets || {};
  const o = t ? JSON.parse(t.options || "{}") : { firmware: true };
  const local = (ts) => { const d = new Date((ts || Date.now() / 1000 + 3600) * 1000); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
  const days = t ? JSON.parse(t.days || "[]") : [6];
  dialog(`<h2>${t ? "Edit task" : "New task"}</h2>
    <div class="grid2"><label class="field">Name <input id="tName" maxlength="100" value="${esc(t?.name || preset.name || "")}" placeholder="e.g. Nightly firmware updates"></label>
      <label class="field">Does <select id="tAction"><option value="script">Run a script</option><option value="upgrade">Upgrade firmware (when an update is available)</option></select></label></div>
    <div id="tScriptBox" class="grid2"><label class="field">Script <select id="tScript">${scripts.scripts.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join("")}</select></label></div>
    <div id="tUpBox" class="grid2"><label class="field">Update channel <select id="tChan"><option value="">Router's current channel</option><option value="stable">stable</option><option value="long-term">long-term</option></select></label>
      <label class="chk"><input type="checkbox" id="tFw" ${o.firmware !== false ? "checked" : ""}> Also RouterBOARD firmware</label></div>
    ${ref.upTicket ? `<label class="chk" id="tTicketBox"><input type="checkbox" id="tTicket" ${o.cw_ticket ? "checked" : ""}> Open a ConnectWise ticket for each upgrade - attach the backup, and close it when the upgrade finishes</label>` : ""}
    <h3>Runs on <span class="small muted" id="tOnRun"></span></h3>
    <label class="chk"><input type="checkbox" id="tAll" ${tg.all ? "checked" : ""}> All routers</label>
    <div id="tPick"><div class="grid2"><label class="field">Clients <select id="tOrgs" multiple size="4">${ref.orgs.map((x) => `<option value="${x.id}" ${(tg.orgs || []).includes(x.id) ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select></label>
      <label class="field">Groups <select id="tGroups" multiple size="4">${ref.groups.map((g) => `<option value="${g.id}" ${(tg.groups || []).includes(g.id) ? "selected" : ""}>${esc(g.name)}</option>`).join("")}</select></label>
      ${(ref.tags || []).length ? `<label class="field">Tags <select id="tTags" multiple size="4">${ref.tags.map((x) => `<option ${(tg.tags || []).includes(x) ? "selected" : ""}>${esc(x)}</option>`).join("")}</select></label>` : ""}</div>
      <p class="small muted">Ctrl-click to pick several. Plus individual routers:</p><div id="tRouters" class="rp"></div></div>
    <h3>When</h3>
    <div class="row"><select id="tKind"><option value="once">Once</option><option value="daily">Every day</option><option value="weekly">Every week</option><option value="hourly">Every N hours</option></select>
      <span id="tOnce"><label class="chk"><input type="radio" name="tOnceWhen" value="now" ${t?.run_at ? "" : "checked"}> now</label> <label class="chk"><input type="radio" name="tOnceWhen" value="at" ${t?.run_at ? "checked" : ""}> at</label>
        <input type="datetime-local" id="tAt" value="${local(t?.run_at)}"></span>
      <span id="tTime">at <input type="time" id="tHHMM" value="${esc(t?.at_time || "02:00")}"></span>
      <span id="tDays">${DAYS.map((d, i) => `<label class="chk"><input type="checkbox" value="${i}" ${days.includes(i) ? "checked" : ""}>${d}</label>`).join("")}</span>
      <span id="tHours">every <input type="number" id="tEvery" min="1" max="720" value="${t?.every_hours || 24}"> hours</span></div>
    <h3>Options</h3>
    <label class="chk" id="tBackupBox"><input type="checkbox" id="tBackup" ${t ? (t.backup_first ? "checked" : "") : "checked"}> Back up each router first (skip it if the backup fails)</label>
    <div class="row"><span class="small">If a router is offline:</span><select id="tOffline"><option value="skip">skip it</option><option value="wait">run when it comes back (within 24 h)</option></select></div>
    <p class="small muted" id="tHelp"></p>
    <div class="actions"><button class="btn primary" type="button" id="tSave">Save task</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="tStatus"></span></div>`);
  $("dlg").classList.add("wide");
  $("tAction").value = t?.action || preset.action || (scripts.scripts.length ? "script" : "upgrade");
  if (t?.script_id || preset.script_id) $("tScript").value = t?.script_id || preset.script_id;
  $("tChan").value = o.channel || "";
  $("tKind").value = t?.kind || preset.kind || "once";
  $("tOffline").value = t?.offline || "skip";
  let pvSeq = 0, pvTimer = null;
  const preview = () => {   // show, live, how many routers the whole selection (All / Clients / Groups / Tags / individual) will actually run on
    clearTimeout(pvTimer);
    pvTimer = setTimeout(async () => {
      const my = ++pvSeq, out = $("tOnRun");
      const body = { all: $("tAll").checked, orgs: [...$("tOrgs").selectedOptions].map((x) => +x.value), groups: [...$("tGroups").selectedOptions].map((x) => +x.value), tags: $("tTags") ? [...$("tTags").selectedOptions].map((x) => x.value) : [], devices: pick() };
      try {
        const r = await post("/api/tasks/preview", { targets: body });
        if (my !== pvSeq || !out) return;
        out.textContent = r.count ? `— ${r.count} router${r.count === 1 ? "" : "s"}${r.names && r.names.length ? ": " + r.names.join(", ") + (r.count > r.names.length ? ", …" : "") : ""}` : "— none selected yet";
      } catch { if (my === pvSeq && out) out.textContent = ""; }
    }, 250);
  };
  const pick = routerPicker($("tRouters"), ref, tg.devices || [], preview);
  ["tOrgs", "tGroups"].forEach((id) => $(id).addEventListener("change", preview));
  $("tTags")?.addEventListener("change", preview);
  $("tAll").addEventListener("change", preview);
  const sync = () => {
    const up = $("tAction").value === "upgrade", k = $("tKind").value;
    $("tScriptBox").classList.toggle("hidden", up); $("tUpBox").classList.toggle("hidden", !up); $("tBackupBox").classList.toggle("hidden", up);
    $("tTicketBox")?.classList.toggle("hidden", !up);
    $("tPick").classList.toggle("hidden", $("tAll").checked);
    $("tOnce").classList.toggle("hidden", k !== "once"); $("tTime").classList.toggle("hidden", k !== "daily" && k !== "weekly");
    $("tDays").classList.toggle("hidden", k !== "weekly"); $("tHours").classList.toggle("hidden", k !== "hourly");
    $("tHelp").textContent = up ? "Each router with a newer RouterOS (or RouterBOARD firmware) gets the Upgrades page's safe upgrade: backup, download, reboot, wait for it to come back. Routers already up to date are skipped."
      : `Placeholders filled per router: ${scripts.placeholders.map((p) => `{{${p}}}`).join(" ")}`;
  };
  ["tAction", "tKind", "tAll"].forEach((id) => $(id).addEventListener("change", sync));
  $("tAt").addEventListener("focus", () => { document.querySelector("[name=tOnceWhen][value=at]").checked = true; });
  sync();
  preview();
  $("tSave").addEventListener("click", async () => {
    const k = $("tKind").value, onceAt = document.querySelector("[name=tOnceWhen]:checked").value === "at";
    const body = { id: t?.id, name: $("tName").value, action: $("tAction").value, script_id: $("tScript").value, channel: $("tChan").value, firmware: $("tFw").checked, cw_ticket: $("tTicket")?.checked || false,
      targets: { all: $("tAll").checked, orgs: [...$("tOrgs").selectedOptions].map((x) => +x.value), groups: [...$("tGroups").selectedOptions].map((x) => +x.value), tags: $("tTags") ? [...$("tTags").selectedOptions].map((x) => x.value) : [], devices: pick() },
      kind: k, run_at: k === "once" && onceAt ? new Date($("tAt").value).getTime() / 1000 : null, at_time: $("tHHMM").value,
      days: [...document.querySelectorAll("#tDays input:checked")].map((x) => +x.value), every_hours: $("tEvery").value,
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone, backup_first: $("tBackup").checked, offline: $("tOffline").value, enabled: t ? !!t.enabled : true };
    try { await post("/api/tasks", body); $("dlg").close(); taskTab = "tasks"; if (view === "tasks") tasksView(); else go("tasks"); }
    catch (e) { $("tStatus").textContent = e.message; $("tStatus").className = "status err"; }
  });
}

// --- community script library on GitHub (scriptlib.py): browse + import, share as a pull request -------------------
let libEworm = false;   // include eworm-de/routeros-scripts (the external community framework) in the listing
async function libraryDialog() {
  dialog(`<h2>Community script library</h2><p class="muted small">Loading…</p>`);
  $("dlg").classList.add("wide");
  const url = (refresh) => `/api/library${libEworm || refresh ? "?" : ""}${[libEworm ? "eworm=1" : "", refresh ? "refresh=1" : ""].filter(Boolean).join("&")}`;
  let lib;
  try { lib = await api(url()); } catch (e) { $("dlgBody").innerHTML = `<h2>Community script library</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`; $("dlgBody").querySelector("[data-close]").onclick = () => $("dlg").close(); return; }
  const EW = "eworm-de/routeros-scripts";
  const draw = (q = "") => {
    const ql = q.toLowerCase();
    const rows = lib.items.filter((i) => !ql || `${i.name} ${i.description} ${i.tags.join(" ")} ${i.author} ${i.repo === EW ? "eworm" : ""}`.toLowerCase().includes(ql));
    $("libList").innerHTML = rows.length ? rows.map((i) => `<button type="button" class="lib-item" data-path="${esc(i.path)}" data-repo="${esc(i.repo || "")}"><b>${esc(i.name)}${i.repo === EW ? ` <span class="pill">eworm</span>` : ""}</b>
        <span class="small muted">${esc(i.description || (i.repo === EW ? "From the eworm-de framework — open to read it before importing." : ""))}</span>
        <span class="small">${i.tags.map((t) => `<span class="pill">${esc(t)}</span>`).join(" ")}${i.author ? ` <span class="muted">by ${esc(i.author)}</span>` : ""}${i.routeros ? ` <span class="muted">· RouterOS ${esc(i.routeros)}</span>` : ""}</span></button>`).join("")
      : `<p class="muted">${lib.items.length ? "Nothing matches." : "The library is empty so far - be the first to share a script."}</p>`;
    $("libList").querySelectorAll("[data-path]").forEach((b) => b.addEventListener("click", () => libraryScript(b.dataset.path, b.dataset.repo)));
  };
  $("dlgBody").innerHTML = `<h2>Community script library</h2>
    <p class="small muted">Scripts shared by other TikManager users in <a href="${esc(safeUrl(lib.url))}" target="_blank" rel="noopener noreferrer">${esc(lib.repo)}</a>, reviewed by its owner before
      they're added. Importing copies a script into your own list - nothing runs until you run it.</p>
    <label class="chk"><input type="checkbox" id="libEworm" ${libEworm ? "checked" : ""}> Also include <a href="https://github.com/eworm-de/routeros-scripts" target="_blank" rel="noopener noreferrer">eworm-de/routeros-scripts</a>
      <span class="muted">— a large external RouterOS script framework (GPL-3.0). These come straight from that project and aren't TikManager-reviewed; read each one before importing.</span></label>
    <div class="row"><input id="libQ" type="search" placeholder="Search name, description, tag, author" aria-label="Search the library">
      <span class="spacer"></span><button class="btn" type="button" id="libRefresh">Refresh</button><button class="btn" type="button" data-close>Close</button></div>
    <div id="libList" class="lib-list"></div>`;
  $("dlgBody").querySelector("[data-close]").onclick = () => $("dlg").close();
  $("libQ").addEventListener("input", () => draw($("libQ").value.trim()));
  $("libEworm").addEventListener("change", async (e) => {
    libEworm = e.target.checked;
    $("libList").innerHTML = `<p class="muted small">Loading…</p>`;
    try { lib = await api(url()); draw($("libQ").value.trim()); }
    catch (err) { libEworm = false; e.target.checked = false; $("libList").innerHTML = `<p class="status err">${esc(err.message)}</p>`; }
  });
  $("libRefresh").addEventListener("click", async () => { lib = await api(url(true)); draw($("libQ").value.trim()); });
  draw();
}

async function libraryScript(path, repo) {
  let s;
  try { s = await api(`/api/library/script?path=${encodeURIComponent(path)}${repo ? `&repo=${encodeURIComponent(repo)}` : ""}`); } catch (e) { alert(e.message); return; }
  dialog(`<h2>${esc(s.name)}</h2>
    <p class="small muted">${esc(s.description || "")}${s.author ? ` · by ${esc(s.author)}` : ""}${s.routeros ? ` · RouterOS ${esc(s.routeros)}` : ""} ·
      <a href="${esc(safeUrl(s.url))}" target="_blank" rel="noopener noreferrer">view on GitHub</a></p>
    ${s.warnings.length ? `<div class="lib-warn"><b>Read these lines before you run it:</b><ul class="small">${s.warnings.map((w) => `<li>line ${w.line}: ${esc(w.text)} - <span class="mono">${esc(w.code)}</span></li>`).join("")}</ul></div>`
      : `<p class="small status ok">No commands that usually need a second look - still read it before running it on a router.</p>`}
    <pre class="code script-box lib-body">${esc(s.body)}</pre>
    <div class="actions">${canWrite() ? `<button class="btn primary" type="button" id="libImport">Import into my scripts</button>` : ""}
      <button class="btn" type="button" id="libBack">Back</button><span class="status" id="libStatus"></span></div>`);
  $("dlg").classList.add("wide");
  $("libBack").addEventListener("click", libraryDialog);
  $("libImport")?.addEventListener("click", async () => {
    try { await post("/api/library/import", { path, repo: s.repo || repo || "" }); $("dlg").close(); taskTab = "scripts"; tasksView(); }
    catch (e) { $("libStatus").textContent = e.message; $("libStatus").className = "status err"; }
  });
}

async function shareDialog(s, canShare) {
  if (!canShare) {
    dialog(`<h2>Share to the community library</h2><p>An administrator needs to save a GitHub token on <b>Admin > Integrations > GitHub</b> first
      (a classic token with only the <span class="mono">public_repo</span> scope). Shared scripts arrive as a pull request the library's owner reviews.</p>
      <div class="actions"><button class="btn" type="button" data-close>Close</button></div>`);
    return;
  }
  dialog(`<h2>Share "${esc(s.name)}"</h2>
    <p class="small muted">This opens a pull request on the community library; its owner reviews it before anyone else gets it. Make sure the script has
      nothing specific to a client: no passwords, keys, public IP addresses or names - use {{placeholders}} or :local variables instead.</p>
    <div class="grid2"><label class="field">Name <input id="shName" maxlength="80" value="${esc(s.name)}"></label>
      <label class="field">Works on RouterOS <input id="shRos" maxlength="30" placeholder="e.g. 7.12+"></label></div>
    <label class="field">What it does (for others) <input id="shDesc" maxlength="300" value="${esc(s.description.replace(/ \(community library[^)]*\)$/, ""))}"></label>
    <label class="field">Tags (comma-separated) <input id="shTags" maxlength="200" placeholder="security, firewall, ssh"></label>
    <label class="field">Script (edit out anything private) <textarea id="shBody" class="code script-box" spellcheck="false">${esc(s.body)}</textarea></label>
    <div id="shFind"></div>
    <div class="actions"><button class="btn primary" type="button" id="shGo">Check and share</button><button class="btn" type="button" data-close>Cancel</button>
      <span class="status" id="shStatus"></span></div>`);
  $("dlg").classList.add("wide");
  let confirmed = false;
  const scan = async () => {
    const r = await post("/api/library/scan", { body: $("shBody").value });
    $("shFind").innerHTML = r.findings.length ? `<div class="lib-warn"><b>This looks private - remove it, or tick the box if it's fine to share:</b>
      <ul class="small">${r.findings.map((f) => `<li>line ${f.line}: ${esc(f.text)} - <span class="mono">${esc(f.code)}</span></li>`).join("")}</ul>
      <label class="chk"><input type="checkbox" id="shOk"> I checked these - they're placeholders or fine to share</label></div>` : `<p class="small status ok">No passwords, keys, public IP addresses or client names found.</p>`;
    $("shOk")?.addEventListener("change", () => { confirmed = $("shOk").checked; });
    return r.findings.length;
  };
  $("shBody").addEventListener("change", () => { confirmed = false; scan(); });
  scan();
  $("shGo").addEventListener("click", async () => {
    $("shGo").disabled = true;
    $("shStatus").textContent = "Checking…";
    const n = await scan();
    if (n && !confirmed) { $("shGo").disabled = false; $("shStatus").textContent = "Fix or confirm the lines above first."; $("shStatus").className = "status err"; return; }
    $("shStatus").textContent = "Opening the pull request on GitHub…";
    try {
      const r = await post("/api/library/share", { id: s.id, name: $("shName").value, description: $("shDesc").value, tags: $("shTags").value,
        routeros: $("shRos").value, body: $("shBody").value, confirmed });
      $("dlgBody").innerHTML = `<h2>Shared - thank you</h2><p>Pull request opened: <a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a></p>
        <p class="small muted">It appears in the library once the owner merges it.</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`;
      $("dlgBody").querySelector("[data-close]").onclick = () => $("dlg").close();
    } catch (e) { $("shGo").disabled = false; $("shStatus").textContent = e.message; $("shStatus").className = "status err"; }
  });
}

function scriptsTab(scripts, ref) {
  $("tkBody").innerHTML = `<div class="row lib-bar"><span class="small muted">Your scripts. Browse ready-made ones shared by other TikManager users:</span>
      <button class="btn" type="button" id="libOpen">Community library</button></div>
    <div class="card">${scripts.scripts.length ? `<div class="table-wrap"><table><thead><tr><th>Script</th><th>Description</th><th>Used by</th><th>Updated</th><th></th></tr></thead><tbody>
    ${scripts.scripts.map((s) => `<tr><td><b>${esc(s.name)}</b></td><td class="small muted">${esc(s.description)}</td><td class="small">${s.tasks} task${s.tasks === 1 ? "" : "s"}</td>
      <td class="small">${ago(s.updated_at)} · ${esc(s.updated_by || "")}</td><td class="nowrap">${canWrite() ? `<button class="btn" type="button" data-sedit="${s.id}">Edit</button>
      <button class="btn" type="button" data-srun="${s.id}">Run / schedule...</button> <button class="btn" type="button" data-sshare="${s.id}">Share</button>
      <button class="btn danger" type="button" data-sdel="${s.id}">Delete</button>` : `<button class="btn" type="button" data-sedit="${s.id}">View</button>`}</td></tr>`).join("")}
    </tbody></table></div>` : `<p class="muted">No scripts yet. Add RouterOS commands you want to push to routers, e.g. a firewall rule or an NTP setting.</p>`}</div>`;
  $("libOpen").addEventListener("click", libraryDialog);
  document.querySelectorAll("[data-sshare]").forEach((b) => b.addEventListener("click", async () => {
    let canShare = false;
    try { canShare = (await api("/api/library")).can_share; } catch { canShare = false; }
    shareDialog(scripts.scripts.find((s) => s.id === +b.dataset.sshare), canShare);
  }));
  document.querySelectorAll("[data-sedit]").forEach((b) => b.addEventListener("click", () => scriptEditor(scripts.scripts.find((s) => s.id === +b.dataset.sedit), scripts)));
  document.querySelectorAll("[data-srun]").forEach((b) => b.addEventListener("click", () => { const s = scripts.scripts.find((x) => x.id === +b.dataset.srun); taskEditor(null, ref, scripts, { action: "script", script_id: s.id, name: s.name }); }));
  document.querySelectorAll("[data-sdel]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Click again"; return; }
    try { await post(`/api/scripts/${b.dataset.sdel}/delete`); tasksView(); } catch (e) { alert(e.message); }
  }));
}

function scriptEditor(s, scripts) {
  dialog(`<h2>${s ? esc(s.name) : "New script"}</h2>
    <div class="grid2"><label class="field">Name <input id="sName" maxlength="100" value="${esc(s?.name || "")}"></label>
      <label class="field">Description <input id="sDesc" maxlength="300" value="${esc(s?.description || "")}"></label></div>
    <label class="field">RouterOS script <textarea id="sBody" class="code script-box" spellcheck="false" placeholder="/system ntp client set enabled=yes servers=time.cloudflare.com">${esc(s?.body || "")}</textarea></label>
    <p class="small muted">Runs as TikManager's account on each router (REST "execute"); whatever it prints with :put is saved as the output.
      Placeholders: ${scripts.placeholders.map((p) => `<span class="mono">{{${p}}}</span>`).join(" ")}</p>
    ${canWrite() ? `<div class="actions"><button class="btn primary" type="button" id="sSave">Save</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="sStatus"></span></div>` : ""}`);
  $("dlg").classList.add("wide");
  $("sSave")?.addEventListener("click", async () => {
    try { await post("/api/scripts", { id: s?.id, name: $("sName").value, description: $("sDesc").value, body: $("sBody").value }); $("dlg").close(); taskTab = "scripts"; tasksView(); }
    catch (e) { $("sStatus").textContent = e.message; $("sStatus").className = "status err"; }
  });
}

function groupsTab(ref) {
  $("tkBody").innerHTML = `<div class="card">${ref.groups.length ? `<div class="table-wrap"><table><thead><tr><th>Group</th><th>Description</th><th>Routers</th><th></th></tr></thead><tbody>
    ${ref.groups.map((g) => `<tr><td><b>${esc(g.name)}</b></td><td class="small muted">${esc(g.description)}</td>
      <td class="small">${g.device_ids.length}: ${esc(g.device_ids.slice(0, 6).map((id) => ref.routers.find((r) => r.id === id)?.name || "?").join(", "))}${g.device_ids.length > 6 ? "..." : ""}</td>
      <td class="nowrap">${canWrite() ? `<button class="btn" type="button" data-gedit="${g.id}">Edit</button> <button class="btn danger" type="button" data-gdel="${g.id}">Delete</button>` : ""}</td></tr>`).join("")}
    </tbody></table></div>` : `<p class="muted">No groups yet. Groups are named sets of routers (e.g. "Gas stations") that tasks can target.</p>`}</div>`;
  document.querySelectorAll("[data-gedit]").forEach((b) => b.addEventListener("click", () => groupEditor(ref.groups.find((g) => g.id === +b.dataset.gedit), ref)));
  document.querySelectorAll("[data-gdel]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Click again"; return; }
    await post(`/api/groups/${b.dataset.gdel}/delete`); tasksView();
  }));
}

function groupEditor(g, ref) {
  dialog(`<h2>${g ? "Edit group" : "New group"}</h2>
    <div class="grid2"><label class="field">Name <input id="gName" maxlength="80" value="${esc(g?.name || "")}"></label>
      <label class="field">Description <input id="gDesc" maxlength="300" value="${esc(g?.description || "")}"></label></div>
    <h3>Routers</h3><div id="gPick" class="rp"></div>
    <div class="actions"><button class="btn primary" type="button" id="gSave">Save group</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="gStatus"></span></div>`);
  $("dlg").classList.add("wide");
  const pick = routerPicker($("gPick"), ref, g?.device_ids || []);
  $("gSave").addEventListener("click", async () => {
    try { await post("/api/groups", { id: g?.id, name: $("gName").value, description: $("gDesc").value, device_ids: pick() }); $("dlg").close(); taskTab = "groups"; tasksView(); }
    catch (e) { $("gStatus").textContent = e.message; $("gStatus").className = "status err"; }
  });
}

async function historyTab(taskId) {
  taskTab = "history";
  document.querySelectorAll("[data-ttab]").forEach((b) => b.classList.toggle("active", b.dataset.ttab === "history"));
  const runs = await api(`/api/runs${taskId ? `?task_id=${taskId}` : ""}`);
  $("tkBody").innerHTML = `<div class="card">${taskId ? `<p class="small">Runs of one task · <a href="#" id="hAll">show all</a></p>` : ""}
    ${runs.length ? `<div class="table-wrap"><table><thead><tr><th>Started</th><th>Task</th><th>Does</th><th>Status</th><th>Results</th><th>By</th></tr></thead><tbody>
    ${runs.map((u) => `<tr class="click" data-run="${u.id}"><td class="nowrap">${when(u.started_at)}</td><td>${esc(u.task_name || "Run now")}</td>
      <td class="small">${u.action === "upgrade" ? "Firmware upgrade" : `Script: ${esc(u.script_name || "")}`}</td><td>${runPill(u.status)}</td>
      <td class="small">${u.ok || 0} ok · ${u.failed || 0} failed · ${u.skipped || 0} skipped${u.open ? ` · ${u.open} to go` : ""}</td><td class="small">${esc(u.by_user || "")} <span class="muted">(${esc(u.trigger || "")})</span></td></tr>`).join("")}
    </tbody></table></div>` : `<p class="muted">Nothing has run yet.</p>`}</div>`;
  $("hAll")?.addEventListener("click", (e) => { e.preventDefault(); historyTab(); });
  document.querySelectorAll("[data-run]").forEach((r) => r.addEventListener("click", () => runDialog(+r.dataset.run)));
}

async function runDialog(id) {
  const u = await api(`/api/runs/${id}`);
  const open = u.results.some((r) => ["pending", "running"].includes(r.status));
  dialog(`<h2>${esc(u.task_name || "Run now")} - ${when(u.started_at)}</h2>
    <p class="small muted">${u.action === "upgrade" ? "Firmware upgrade" : `Script: ${esc(u.script_name || "")}`} · ${runPill(u.status)} · by ${esc(u.by_user || "")}${open ? " · refreshing..." : ""}</p>
    <div class="table-wrap"><table><thead><tr><th>Router</th><th>Status</th><th>Output</th></tr></thead><tbody>
    ${u.results.map((r) => `<tr><td class="nowrap">${r.device_id ? `<a href="#router/${r.device_id}">${esc(r.device_name)}</a>` : esc(r.device_name)}</td><td>${runPill(r.status)}</td>
      <td>${r.output ? `<pre class="code run-out">${esc(r.output)}</pre>` : `<span class="muted small">${r.status === "waiting" ? "waiting for the router to come online" : ""}</span>`}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">No routers matched the targets.</td></tr>`}
    </tbody></table></div>
    ${u.script_body ? `<details><summary class="small">Script that ran</summary><pre class="code">${esc(u.script_body)}</pre></details>` : ""}
    <div class="actions"><button class="btn" type="button" data-close>Close</button></div>`);
  $("dlg").classList.add("wide");
  if (open) setTimeout(() => { if ($("dlg").open && $("dlgBody").textContent.includes("refreshing")) runDialog(id); }, 3000);
}

// "Run script" on the router page
async function runScriptOn(d) {
  const scripts = await api("/api/scripts");
  if (!scripts.scripts.length) { alert("Add a script first (Tasks > Scripts)."); return; }
  dialog(`<h2>Run a script on ${esc(d.name)}</h2>
    <label class="field">Script <select id="rsScript">${scripts.scripts.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join("")}</select></label>
    <pre class="code" id="rsBody"></pre>
    <label class="chk"><input type="checkbox" id="rsBackup" checked> Back up the router first</label>
    <div class="actions"><button class="btn primary" type="button" id="rsGo">Run now</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="rsStatus"></span></div>`);
  $("dlg").classList.add("wide");
  const show = () => { $("rsBody").textContent = scripts.scripts.find((s) => s.id === +$("rsScript").value)?.body || ""; };
  $("rsScript").addEventListener("change", show); show();
  $("rsGo").addEventListener("click", async () => {
    try { const r = await post("/api/run-script", { script_id: $("rsScript").value, device_ids: [d.id], backup_first: $("rsBackup").checked }); runDialog(r.run_id); }
    catch (e) { $("rsStatus").textContent = e.message; $("rsStatus").className = "status err"; }
  });
}
// --- version and updates ------------------------------------------------------------------------------------------
// The "new version" banner under the top bar, on every page (administrators: only they can upgrade). Hidden for a day
// with × (for that version only), replaced by a progress line while an upgrade runs.
function showUpdate(u) {
  const banner = $("updateBanner");
  if (!banner || !u) return banner?.classList.add("hidden");
  const st = u.status || {};
  const busy = ["requested", "running"].includes(st.state);
  let snooze = {};
  try { snooze = JSON.parse(localStorage.getItem("updateSnooze") || "{}"); } catch {}
  const snoozed = snooze.v === u.latest && snooze.until > Date.now();
  banner.classList.toggle("hidden", !(busy || (u.available && !snoozed)));
  banner.classList.toggle("busy", busy);
  $("ubText").innerHTML = busy
    ? `<b>Upgrading TikManager to ${esc(st.version || u.latest || "")}…</b> ${esc(st.detail || "")} - it restarts by itself in about a minute.`
    : `<b>TikManager ${esc(u.latest || "")} is available.</b> You're on ${esc(u.version || "")}.`;
  $("ubNotes").classList.toggle("hidden", busy || !u.url);
  if (u.url) $("ubNotes").href = u.url;
  $("ubGo").classList.toggle("hidden", busy);
  $("ubClose").classList.toggle("hidden", busy);
  $("ubGo").onclick = () => go("admin", "security");   // Version & updates now lives on the Updates & Security tab
  $("ubClose").onclick = () => {
    try { localStorage.setItem("updateSnooze", JSON.stringify({ v: u.latest, until: Date.now() + 86400000 })); } catch {}
    banner.classList.add("hidden");
  };
}

// administrators: the server checks GitHub every hour; the page re-reads its answer every 5 minutes (no GitHub call),
// and "Check for updates" next to the version asks GitHub right away
function watchUpdates() {
  if (!me.update) return;
  // Poll the version: reload as soon as the server comes back on a new version, so every page (and the installed app)
  // picks up the new build instead of running stale JavaScript - and poll fast while an upgrade is actually running.
  let timer = null;
  const schedule = (ms) => { clearTimeout(timer); timer = setTimeout(poll, ms); };
  async function poll() {
    try {
      const u = await api("/api/version");
      if (u && u.version && u.version !== me.version) { location.reload(); return; }   // the upgrade finished
      showUpdate(u);
      schedule(["requested", "running"].includes((u.status || {}).state) ? 15000 : 5 * 60 * 1000);
    } catch { schedule(15000); }   // server restarting / unreachable - check back soon
  }
  schedule(5 * 60 * 1000);
  const b = $("verCheck");
  b.classList.remove("hidden");
  b.addEventListener("click", async () => {
    b.disabled = true;
    b.textContent = "Checking…";
    try {
      const u = await post("/api/admin/update-check");
      if (u.available) { try { localStorage.removeItem("updateSnooze"); } catch {} }   // asked on purpose: show it even if hidden earlier
      showUpdate(u);
      if (["requested", "running"].includes((u.status || {}).state)) schedule(3000);   // an upgrade is running - watch it closely
      b.textContent = u.error ? "Couldn't check" : u.available ? `${u.latest} available` : "Up to date";
      b.title = u.error || `Checked just now - newest release ${u.latest || "unknown"}`;
    } catch (e) { b.textContent = "Couldn't check"; b.title = e.message; }
    setTimeout(() => { b.disabled = false; b.textContent = "Check for updates"; }, 5000);
  });
}

async function versionCard() {
  const el = $("verCard");
  if (!el) return;
  const reopen = ["wnHistBox", "dlBox"].filter((id) => $(id)?.open);   // the card redraws itself while a check runs: keep these open
  let u;
  try { u = await api("/api/version"); }
  catch { el.innerHTML = `<h2>Version &amp; updates</h2><p class="muted">Restarting… this page reloads when the new version is up.</p>`; setTimeout(versionCard, 4000); return; }
  if (u.version !== me.version) { location.reload(); return; }   // the upgrade finished
  showUpdate(u);
  const st = u.status || {};
  const busy = ["requested", "running"].includes(st.state);
  const result = st.state === "done" ? `<p class="status ok">${esc(st.detail || "")}</p>`
    : st.state === "failed" ? `<p class="status err">Last upgrade failed: ${esc(st.detail || "")}</p>` : "";
  el.innerHTML = `<h2>Version &amp; updates</h2>
    <div class="grid2"><div class="kv"><span>This installation</span><span class="mono">${esc(u.version)}</span></div>
      <div class="kv"><span>Newest release</span><span class="mono">${esc(u.latest || "—")}</span></div>
      <div class="kv"><span>Installed</span><span>${u.installed_at ? `${fullTime(u.installed_at)}${u.upgraded_from ? ` <span class="small muted">(from ${esc(u.upgraded_from)})</span>` : ""}` : "—"}</span></div>
      <div class="kv"><span>Last checked</span><span>${u.checked_at ? `${fullTime(u.checked_at)} <span class="small muted">(${ago(u.checked_at)})</span>` : "not yet"}</span></div>
      <div class="kv"><span>Updates from</span><span class="mono">${esc(u.repo ? `github.com/${u.repo}` : "—")}</span></div>
      <div class="kv"><span>Channel</span><span><select id="verChannel" aria-label="Update channel">
        <option value="stable" ${u.channel !== "beta" ? "selected" : ""}>Stable (recommended)</option>
        <option value="beta" ${u.channel === "beta" ? "selected" : ""}>Beta - newest changes first</option></select></span></div></div>
    ${u.channel === "beta" ? `<p class="small muted">Beta releases get new features and fixes before they're released to everyone, and may have rough
      edges. Only the newest beta is ever offered, so a beta that a later one fixed is never installed. Switch back to Stable any time:
      you stay on this version until the next stable release, which is offered as usual.</p>` : ""}
    ${u.withdrawn_installed ? `<p class="small status err">This version (${esc(u.version)}) was withdrawn - upgrade when a newer version is offered.</p>` : ""}
    ${u.beta_installed && u.channel !== "beta" ? `<p class="small muted">This is a beta version; the next stable release will be offered when it's out.</p>` : ""}
    ${u.error ? `<p class="small status err">${esc(u.error)}</p>` : ""}
    ${busy ? `<p class="status">Upgrading to ${esc(st.version)}: ${esc(st.detail || "")}…</p>` : result}
    ${u.available && !busy ? `<div class="up-box avail"><b>TikManager ${esc(u.latest)} is available${u.latest_beta ? " (beta)" : ""}.</b>
        ${u.url ? `<a href="${esc(safeUrl(u.url))}" target="_blank" rel="noopener noreferrer">What's new</a>` : ""}
        <p class="small muted">The server backs up the current version and the database, installs ${esc(u.latest)} and restarts (about a minute).
          If the new version doesn't start, it goes back to ${esc(u.version)} automatically. The server security check below runs again afterwards.</p>
        ${u.supported ? `<button class="btn primary" type="button" id="verUpgrade">Upgrade now</button>`
          : `<p class="small">One-click upgrade needs a Linux server set up with the installer. Upgrade from a terminal instead:
             <span class="mono">sudo bash /opt/tikmanager/deploy/self-update.sh</span></p>`}</div>`
      : !busy && u.latest && !u.available ? `<p class="small status ok">You're on the newest version.</p>`
      : !busy && u.checked_at && !u.error ? `<p class="small muted">No releases have been published yet.</p>` : ""}
    <div class="actions"><button class="btn" type="button" id="verCheckCard" ${busy ? "disabled" : ""}>Check for updates</button><span class="status" id="verStatus"></span></div>
    <details class="wn-hist" id="wnHistBox"><summary>What's new in past releases</summary><div id="wnHist"><p class="small muted">Loading…</p></div></details>
    <details class="wn-hist" id="dlBox"><summary>Downloads from GitHub</summary><div id="dlList"><p class="small muted">Loading…</p></div></details>
    ${securityBox(u.security || {}, u)}`;
  $("wnHistBox")?.addEventListener("toggle", (e) => { if (e.target.open && !e.target.dataset.loaded) { e.target.dataset.loaded = "1"; wnHistory(); } });
  $("dlBox")?.addEventListener("toggle", async (e) => {
    if (!e.target.open || e.target.dataset.loaded) return;
    e.target.dataset.loaded = "1";
    try {
      const x = await api("/api/admin/downloads");
      const total = x.versions.reduce((n, v) => n + v.downloads, 0);
      $("dlList").innerHTML = x.versions.length ? `<p class="small muted">Each install and one-click update downloads its version's file from github.com/${esc(x.repo)},
          and GitHub counts them - ${total.toLocaleString()} in all. Versions published before the counting began have no file, so they show 0. Updated hourly.</p>
        <div class="table-wrap"><table><thead><tr><th>Version</th><th>Published</th><th>Downloads</th></tr></thead><tbody>
        ${x.versions.slice(0, 30).map((v) => `<tr><td>${esc(v.version)}${v.beta ? ` <span class="pill">beta</span>` : ""}</td>
          <td class="small">${v.published ? new Date(v.published).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }) : ""}</td>
          <td class="num">${v.downloads.toLocaleString()}</td></tr>`).join("")}</tbody></table></div>`
        : `<p class="small muted">No GitHub Releases yet. They're made automatically for each version tag pushed from now on.</p>`;
    } catch (err) { $("dlList").innerHTML = `<p class="small status err">${esc(err.message)}</p>`; }
  });
  el.querySelectorAll(".sec-howto").forEach((b) => b.addEventListener("click", () => {
    const box = b.nextElementSibling, open = box.classList.toggle("hidden") === false;
    b.setAttribute("aria-expanded", String(open));
    b.textContent = open ? "Hide steps" : "How to fix";
  }));
  $("reachRun")?.addEventListener("click", async () => {
    $("reachRun").disabled = true;
    try { await post("/api/admin/reachability-test"); versionCard(); }
    catch (e) { $("reachRun").disabled = false; $("secStatus").textContent = e.message; $("secStatus").className = "status err"; }
  });
  $("obsScan")?.addEventListener("click", async () => {
    $("obsScan").disabled = true;
    $("obsScan").textContent = "Scanning…";
    try { await post("/api/admin/observatory-scan"); versionCard(); }
    catch (e) { $("obsScan").disabled = false; $("obsScan").textContent = "Scan now"; $("secStatus").textContent = e.message; $("secStatus").className = "status err"; }
  });
  $("secRun")?.addEventListener("click", async () => {
    $("secRun").disabled = true;
    try { await post("/api/admin/security-check"); versionCard(); }
    catch (e) { $("secRun").disabled = false; $("secStatus").textContent = e.message; $("secStatus").className = "status err"; }
  });
  $("verChannel")?.addEventListener("change", async (e) => {
    $("verStatus").textContent = "Saving…";
    try { await post("/api/admin/update-channel", { channel: e.target.value }); versionCard(); }
    catch (err) { $("verStatus").textContent = err.message; $("verStatus").className = "status err"; }
  });
  $("verCheckCard")?.addEventListener("click", async () => {
    $("verStatus").textContent = "Checking…";
    try { await post("/api/admin/update-check"); versionCard(); } catch (e) { $("verStatus").textContent = e.message; $("verStatus").className = "status err"; }
  });
  $("verUpgrade")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = `Click again to upgrade to ${u.latest}`; return; }
    e.target.disabled = true;
    try { await post("/api/admin/upgrade", { version: u.latest }); versionCard(); }
    catch (err) {
      if (/newer version came out/.test(err.message)) {   // the offer was out of date: redraw with the newest, keep the message
        await versionCard(); if ($("verStatus")) { $("verStatus").textContent = err.message; $("verStatus").className = "status warn"; } return;
      }
      e.target.disabled = false; $("verStatus").textContent = err.message; $("verStatus").className = "status err";
    }
  });
  reopen.forEach((id) => { if ($(id)) $(id).open = true; });   // fires their toggle handlers, which load them again
  if (busy || u.security?.running || u.reachability?.running) setTimeout(versionCard, 4000);
}

// "How to fix" for each server security finding (ids come from deploy/check.sh; README "Fixing server security
// findings" has the same steps). Commands run on the TikManager server over SSH, as a user with sudo.
const SSH_DROPIN = "/etc/ssh/sshd_config.d/01-hardening.conf";   // 01-: read before Ubuntu's / cloud-init's own files
const SEC_FIXES = {
  ufw_off: { why: "Without the firewall, everything listening on the server is reachable.",
    steps: ["Turn the firewall back on - the rules the installer added are still there:"], cmds: ["sudo ufw --force enable", "sudo ufw status verbose"] },
  ufw_default: { why: "Anything not explicitly allowed should be blocked.", cmds: ["sudo ufw default deny incoming", "sudo ufw reload"] },
  ssh_open: { why: "SSH open to the internet gets password-guessing attempts all day.",
    steps: ["Do this from your LAN (or the server's console), so you can't lock yourself out.",
      "Allow SSH from your LAN only (use your LAN's subnet), then remove the rule that allows it from anywhere:"],
    cmds: ["sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp", "sudo ufw status numbered", "sudo ufw delete <number of the 22/tcp ALLOW Anywhere rule>"] },
  ufw_extra: { why: "Every open port is something to attack; keep only what TikManager needs (80, 443, 51820, SSH from the LAN).",
    steps: ["List the rules with numbers and delete the ones you don't need:"], cmds: ["sudo ufw status numbered", "sudo ufw delete <number>"] },
  ssh_root: { why: "Sign in as yourself and use sudo, so every action is tied to a person.",
    cmds: [`echo 'PermitRootLogin no' | sudo tee -a ${SSH_DROPIN}`, "sudo sshd -t && sudo systemctl reload ssh"] },
  ssh_password: { why: "Keys can't be guessed; passwords can.",
    steps: ["1. On your PC (PowerShell): make a key if you don't have one, then copy it to the server - replace user and server.",
      "2. Open a NEW window and check you can sign in with the key without a password. Keep your current session open until then.",
      "3. Then turn off password sign-in on the server."],
    pc: ["ssh-keygen -t ed25519",
      "type $env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh user@server \"mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys\""],
    cmds: [`echo 'PasswordAuthentication no' | sudo tee -a ${SSH_DROPIN}`, "sudo sshd -t && sudo systemctl reload ssh"] },
  fail2ban: { why: "fail2ban blocks addresses that keep failing to sign in.", cmds: ["sudo systemctl enable --now fail2ban", "sudo fail2ban-client status sshd"] },
  auto_updates: { why: "Security fixes for Ubuntu should install without anyone remembering to.",
    steps: ["Answer Yes when asked:"], cmds: ["sudo apt install -y unattended-upgrades", "sudo dpkg-reconfigure -plow unattended-upgrades"] },
  pending_updates: { why: "Automatic updates install these within a day; this means some are waiting (or held back).",
    steps: ["Install them now (TikManager keeps running; Caddy may restart for a moment):"], cmds: ["sudo apt update && sudo apt upgrade"] },
  reboot: { why: "Kernel and library fixes only take effect after a restart.",
    steps: ["Restart out of hours - routers keep working; TikManager is offline for about a minute. Better: turn on automatic restarts (see the \"nobody restarts the server\" finding) so this happens by itself at 03:00."],
    cmds: ["sudo reboot"] },
  auto_reboot: { why: "Automatic updates install kernel fixes, but they only take effect after a restart - this lets the server restart itself at 03:00, only when an update needs it.",
    steps: ["Install TikManager's settings for automatic updates (also done by every TikManager upgrade from 1.9.2):"],
    cmds: ["sudo install -m 0644 /opt/tikmanager/deploy/apt-unattended.conf /etc/apt/apt.conf.d/52tikmanager-unattended"] },
  caddy_repo: { why: "Caddy's repository (Cloudsmith) sometimes refuses downloads for days when its free quota runs out, so it was set aside to keep the rest of the updates working.",
    steps: ["Check whether it answers again - the first line should say 200, not 402:",
      "When it does, turn it back on and update:"],
    cmds: ["curl -sI https://dl.cloudsmith.io/public/caddy/stable/deb/debian/dists/any-version/InRelease | head -1",
      "sudo mv /etc/apt/sources.list.d/caddy-stable.list.disabled /etc/apt/sources.list.d/caddy-stable.list", "sudo apt update && sudo apt upgrade"] },
  caddy_updates: { why: "Caddy (the HTTPS front door) comes from its own package repository, which Ubuntu's automatic updates skip unless told about it.",
    steps: ["Install TikManager's settings for automatic updates (also done by every TikManager upgrade from 1.9.2):"],
    cmds: ["sudo install -m 0644 /opt/tikmanager/deploy/apt-unattended.conf /etc/apt/apt.conf.d/52tikmanager-unattended"] },
  ip_forward: { why: "With forwarding on, the server could route traffic between routers or into your LAN.",
    cmds: ["sudo sysctl -w net.ipv4.ip_forward=0", "echo 'net.ipv4.ip_forward=0' | sudo tee /etc/sysctl.d/90-tikmanager.conf"] },
  lan_reach: { why: "If the server is ever compromised, it shouldn't be a way into your office network.",
    steps: ["Block only connections the server STARTS - your SSH / web access and the routers' tunnels keep working (replies are always allowed, and routers reach TikManager through the WireGuard tunnel on 10.77.x.x, not the LAN).",
      "Best: on your network firewall, with the server in its own subnet / VLAN (a DMZ). On a MikroTik in front of it (server 10.0.30.5, LAN 10.0.20.0/24 - use yours), above your forward accept rules - plus an accept for DNS to your DNS server just above it if that server is on the LAN:",
      "/ip firewall filter add chain=forward src-address=10.0.30.5 dst-address=10.0.20.0/24 connection-state=new action=drop comment=\"TikManager server may not start connections into the LAN\"",
      "If the server shares a subnet with your PCs, traffic never passes the router - move it to its own VLAN.",
      "Extra layer on the server itself (in this order: the WireGuard exception keeps tunnels to routers on that LAN working; the DNS line only if your DNS server is on it):"],
    cmds: ["sudo ufw allow out proto udp from any port 51820 to 10.0.20.0/24", "sudo ufw allow out to 10.0.20.1 port 53", "sudo ufw deny out to 10.0.20.0/24"] },
  listening: { why: "Something besides TikManager is listening for connections.",
    steps: ["See which program it is, then stop it (or uninstall its package) if you don't need it:"], cmds: ["sudo ss -tulpn", "sudo systemctl disable --now <service name>"] },
  app_bind: { why: "The app must only be reachable through Caddy (HTTPS), never directly.",
    steps: ["Set TM_HOST=127.0.0.1 in the settings file and restart:"], cmds: ["sudo nano /etc/tikmanager/tikmanager.env", "sudo systemctl restart tikmanager"] },
  caddy: { why: "Caddy is the HTTPS front door - without it nobody (and no router) can reach TikManager.",
    cmds: ["sudo systemctl restart caddy", "sudo journalctl -u caddy -n 50 --no-pager"] },
  cert: { why: "Caddy renews the certificate by itself; when it can't, it's usually DNS or a blocked port 80/443.",
    steps: ["Check that the DNS name still points at this server and that ports 80 and 443 reach it from the internet, then look at Caddy's log:"],
    cmds: ["sudo journalctl -u caddy --since '2 days ago' --no-pager | grep -iE 'error|certificate'", "sudo systemctl reload caddy"] },
  perm_key: { why: "The master key decrypts router passwords and backups - only root and the service may read it.",
    cmds: ["sudo chown root:tikmanager /etc/tikmanager/master.key", "sudo chmod 640 /etc/tikmanager/master.key"] },
  perm_env: { why: "The settings file holds secrets.", cmds: ["sudo chown root:tikmanager /etc/tikmanager/tikmanager.env", "sudo chmod 640 /etc/tikmanager/tikmanager.env"] },
  perm_wg: { why: "It holds the controller's WireGuard private key.", cmds: ["sudo chown root:root /etc/wireguard/wg0.conf", "sudo chmod 600 /etc/wireguard/wg0.conf"] },
  code_writable: { why: "If the service could change its own code, a bug could become a permanent backdoor.",
    cmds: ["sudo chown -R root:root /opt/tikmanager", "sudo chmod -R go-w /opt/tikmanager"] },
  data_private: { why: "The database and backups should only be readable by the service.",
    cmds: ["sudo chown -R tikmanager:tikmanager /var/lib/tikmanager", "sudo chmod o-rwx /var/lib/tikmanager"] },
  login_shell: { why: "The service account should never be usable for signing in.", cmds: ["sudo usermod -s /usr/sbin/nologin tikmanager"] },
  admin_group: { why: "The service account must not have admin (sudo) rights.", steps: ["Remove it from the group(s) shown by the first command:"],
    cmds: ["id tikmanager", "sudo gpasswd -d tikmanager sudo"] },
  service_running: { why: "TikManager itself isn't running.", cmds: ["sudo systemctl restart tikmanager", "sudo journalctl -u tikmanager -n 50 --no-pager"] },
  service_user: { why: "The service's sandbox settings were changed.", steps: ["Put the original service file back (and remove any overrides):"],
    cmds: ["systemctl cat tikmanager", "sudo rm -rf /etc/systemd/system/tikmanager.service.d", "sudo cp /opt/tikmanager/deploy/tikmanager.service /etc/systemd/system/", "sudo systemctl daemon-reload && sudo systemctl restart tikmanager"] },
  db_copy: { why: "If the server dies, the database and master key are what you need to rebuild it.",
    steps: ["Make a copy now (TikManager stops for a few seconds), then download it to a safe place (WinSCP or scp) and delete it from the server. It contains the master key - store it like a password."],
    cmds: ["sudo systemctl stop tikmanager && sudo tar czf /root/tikmanager-$(date +%F).tgz /var/lib/tikmanager /etc/tikmanager; sudo systemctl start tikmanager"] },
};
SEC_FIXES.sandbox = SEC_FIXES.caps = SEC_FIXES.service_user;
Object.assign(SEC_FIXES, {
  net_dns: { why: "Routers and people find TikManager by its name - it must point at the public address your firewall forwards to this server.",
    steps: ["At your DNS provider, set an A record for TikManager's name to your public IP (the one your firewall forwards to this server). Check it from your PC:"],
    pc: ["Resolve-DnsName <your TikManager name> -Server 1.1.1.1"] },
  net_443: { why: "People sign in and routers adopt over HTTPS - without it nothing can reach TikManager.",
    steps: ["On your internet firewall / router, forward (or allow) TCP 443 to this server's address. On the server itself it's already allowed - check:"],
    cmds: ["sudo ufw status | grep 443"] },
  net_80: { why: "Caddy renews the HTTPS certificate through port 80 (Let's Encrypt checks it) and redirects plain HTTP to HTTPS. Without it the certificate expires within 90 days.",
    steps: ["On your internet firewall / router, forward (or allow) TCP 80 to this server, like 443. On the server:"], cmds: ["sudo ufw status | grep 80"] },
  net_22: { why: "SSH open to the internet gets password-guessing all day; manage the server from your LAN or a VPN instead.",
    steps: ["Remove the port forward / allow rule for TCP 22 on your internet firewall, and allow SSH on the server from your LAN only:"],
    cmds: ["sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp", "sudo ufw status numbered", "sudo ufw delete <number of the 22/tcp ALLOW Anywhere rule>"] },
  net_app: { why: "TikManager's app port must only be reachable through Caddy (HTTPS) - open, it bypasses HTTPS entirely.",
    steps: ["Remove any port forward for it on your internet firewall, and make sure the app only listens locally:"],
    cmds: ["grep TM_HOST /etc/tikmanager/tikmanager.env   # should say TM_HOST=127.0.0.1", "sudo systemctl restart tikmanager"] },
  net_wg: { why: "Routers build their tunnel to TikManager over its WireGuard UDP port (Admin > Settings > WireGuard port) - blocked, they register but never come online.",
    steps: ["On your internet firewall / router, forward that UDP port to this server (it can't be tested from outside: WireGuard only answers routers that have its key). On the server:"],
    cmds: ["sudo wg show wg0 listen-port", "sudo ufw status | grep udp", "sudo wg show wg0 latest-handshakes"] },
  net_ip: { why: "The test couldn't learn this server's public address (Cloudflare didn't answer) - the other results still count.", steps: ["Run the test again in a minute."] },
});

// connectivity test from the internet (reachability.py): DNS, TCP 443 / 80 open, 22 / app port closed, WireGuard via routers
function reachBox(r, row) {
  if (!r.supported) return `<div class="obs"><h3>Connectivity test</h3><p class="small muted">Checks from the internet that the right ports are open
    (and the wrong ones closed) once TikManager has a public address - not in dev mode.</p></div>`;
  const res = r.results || [], fails = res.filter((x) => x.status === "fail").length, warns = res.filter((x) => x.status === "warn").length;
  return `<div class="obs"><div class="row"><h3>Connectivity test</h3>
      ${r.running ? `<span class="status">Testing from the internet… (about 20 seconds)</span>`
        : r.at ? `<span class="small muted">Tested ${ago(r.at)}</span>${fails ? `<span class="pill sec-pill-fail">${fails} problem${fails === 1 ? "" : "s"}</span>` : ""}${warns ? `<span class="pill sec-pill-warn">${warns} to look at</span>` : ""}${!fails && !warns ? `<span class="pill sec-pill-ok">Reachable and locked down</span>` : ""}`
        : `<span class="small muted">Not run yet.</span>`}
      <span class="spacer"></span><button class="btn" type="button" id="reachRun" ${r.running ? "disabled" : ""}>Run test</button></div>
    <p class="small muted">Checks from outside, the way routers and people reach ${esc(r.host)}: DNS, HTTPS (443) and HTTP (80) open, SSH (22) and TikManager's own
      app port closed - tried from 3 countries by check-host.net - and WireGuard (UDP 51820) confirmed by routers connecting from elsewhere. Only the host name is sent.</p>
    ${res.length ? `<ul class="sec-list">${res.slice().sort((a, b) => ({ fail: 0, warn: 1, pass: 2 }[a.status] - { fail: 0, warn: 1, pass: 2 }[b.status])).map((x) => row({ ...x, section: { net_dns: "DNS", net_wg: "WireGuard", net_ip: "Network" }[x.id] || "Ports" })).join("")}</ul>` : ""}</div>`;
}

// Mozilla HTTP Observatory grade of the public address (observatory.py): weekly, after upgrades, or Scan now
function obsBox(o) {
  if (!o.supported) return `<div class="obs"><h3>Website security grade</h3><p class="small muted">Mozilla's Observatory can grade TikManager's HTTPS
    security settings once it has a public address (not in dev mode).</p></div>`;
  const g = (o.grade || "").toUpperCase(), tone = g.startsWith("A") ? "good" : g.startsWith("B") || g.startsWith("C") ? "warn" : "bad";
  return `<div class="obs"><div class="row"><h3>Website security grade</h3>
      ${g ? `<span class="obs-grade obs-${tone}">${esc(g)}</span><span class="small muted">${o.score} points · ${o.passed} of ${o.total} tests passed${o.failed ? ` · <b>${o.failed} failed</b>` : ""} · checked ${ago(o.checked_at)}</span>`
        : o.error ? `<span class="status err small">${esc(o.error)}</span>` : `<span class="small muted">Not scanned yet.</span>`}
      <span class="spacer"></span><button class="btn" type="button" id="obsScan">Scan now</button></div>
    <p class="small muted">Mozilla's HTTP Observatory checks ${esc(o.host)} from the internet - security headers, cookies, HTTPS redirects - weekly and after every
      upgrade. Only the address is sent to Mozilla.${o.url ? ` <a href="${esc(safeUrl(o.url))}" target="_blank" rel="noopener noreferrer">Full report</a>` : ""}</p></div>`;
}

// the read-only server check (deploy/check.sh), run as root daily, after upgrades and on request
function securityBox(s, u = {}) {
  const bad = (s.results || []).filter((r) => r.status !== "pass").sort((a, b) => (a.status === "fail" ? 0 : 1) - (b.status === "fail" ? 0 : 1)), ok = (s.results || []).filter((r) => r.status === "pass");
  const guide = u.repo ? `https://github.com/${u.repo}/blob/v${u.version}/README.md#fixing-server-security-findings` : "";
  const fixFor = (r) => {
    const f = r.status !== "pass" && SEC_FIXES[r.id];
    if (!f) return "";
    return `<button class="sec-howto" type="button" aria-expanded="false">How to fix</button>
      <div class="sec-fix hidden"><p class="small">${esc(f.why)}</p>${(f.steps || []).map((x) => `<p class="small">${esc(x)}</p>`).join("")}
        ${(f.pc || []).length ? `<p class="small"><b>On your PC</b> (PowerShell):</p><pre class="sec-cmd">${f.pc.map(esc).join("\n")}</pre>
          <p class="small"><b>On the TikManager server:</b></p>` : ""}
        ${(f.cmds || []).length ? `<pre class="sec-cmd">${f.cmds.map(esc).join("\n")}</pre>` : ""}
        <p class="small muted">Run these on the TikManager server (SSH, as a user with sudo), then click <b>Run check</b>.
          ${guide ? `<a href="${esc(safeUrl(guide))}" target="_blank" rel="noopener noreferrer">More in the guide</a>` : ""}</p></div>`;
  };
  const row = (r) => `<li class="sec-${esc(r.status)}"><span class="sec-tag">${esc(r.status.toUpperCase())}</span><span class="small muted">${esc(r.section)}</span>
      <span>${esc(r.text)} ${fixFor(r)}</span></li>`;
  const head = s.running ? `<span class="status">Running the check…</span>`
    : s.at ? `<span class="small muted">Checked ${ago(s.at)}</span>
        ${s.fails ? `<span class="pill sec-pill-fail">${s.fails} to fix</span>` : ""}${s.warns ? `<span class="pill sec-pill-warn">${s.warns} to look at</span>` : ""}
        ${!s.fails && !s.warns ? `<span class="pill sec-pill-ok">All checks passed</span>` : ""}`
    : `<span class="small muted">Not run yet.</span>`;
  const g = s.grade && !s.running ? s.grade : "", gtone = g.startsWith("A") ? "good" : g === "B" || g === "C" ? "warn" : "bad";
  return `<div class="sec-box"><div class="row"><h3>Server security</h3>${g ? `<span class="obs-grade obs-${gtone}" title="${s.score} of 100 points">${esc(g)}</span>` : ""}${head}<span class="spacer"></span>
      ${s.supported ? `<button class="btn" type="button" id="secRun" ${s.running ? "disabled" : ""}>Run check</button>` : ""}</div>
    <p class="small muted">A read-only check of this server: firewall, SSH, automatic updates, open ports, HTTPS certificate, key-file permissions,
      the service's sandbox, and whether the server can reach your LAN. It runs daily, after every upgrade and when you click Run check; it never
      changes anything - each item says what to do.${g ? ` <b>Grade:</b> 100 points, minus 20 for each FAIL and 5 for each WARN; any FAIL means C at best,
      A+ means nothing to fix or look at.` : ""}</p>
    ${bad.length ? `<ul class="sec-list">${bad.map(row).join("")}</ul>` : ""}
    ${ok.length ? `<details><summary class="small">${ok.length} passed</summary><ul class="sec-list">${ok.map(row).join("")}</ul></details>` : ""}
    ${obsBox(u.observatory || {})}
    ${reachBox(u.reachability || {}, row)}
    <details class="sec-best"><summary><b>Security best practices</b> <span class="small muted">- what the check can't see for you</span></summary>
      <ul class="small">
        <li><b>Keep a copy of <span class="mono">/etc/tikmanager/master.key</span> and the database off this server</b> (password manager or offline
          storage). Without the key, saved router passwords and configuration backups can't be decrypted.</li>
        <li><b>Block this server from your LAN</b> on your network firewall (a DMZ); only 443/tcp and 51820/udp should reach it from the internet.
          The check spot-tests this, but the real control is your firewall.</li>
        <li><b>Technicians sign in with Microsoft and MFA</b> in your tenant; give read-only to people who only need to look, and remove leavers
          in Entra ID straight away.</li>
        <li><b>Replace the adoption command</b> (Adopt routers > Replace command) after adopting a batch of routers - until then it works for any router.</li>
        <li><b>Install TikManager updates</b> when the banner appears; security fixes are called out in the changelog.</li>
        <li><b>Test firewall changes before keeping them</b> - press Keep only once you've checked the site still works.</li>
        <li><b>Running your own fork?</b> Turn on two-factor authentication for the GitHub account and protect its <span class="mono">v*</span>
          tags - whoever can publish a release there can update your servers.</li>
        <li><b>SSH with keys only</b>, from your LAN only, and keep the Ubuntu account that has sudo to the people who need it.</li>
      </ul></details>
    ${s.supported ? "" : `<p class="small">This server doesn't have the scheduled check yet (it's set up by the installer and by upgrades from 1.9.0). Run it by hand:
      <span class="mono">sudo bash /opt/tikmanager/deploy/check.sh</span></p>`}
    <p class="status" id="secStatus"></p></div>`;
}

// --- shell ------------------------------------------------------------------------------------------------
function dialog(html) {
  $("dlg").classList.remove("wide");
  $("dlgBody").innerHTML = html;
  $("dlgBody").querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => $("dlg").close()));
  if (!$("dlg").open) $("dlg").showModal();
}

// --- passkeys (webauthn.py): sign in with Windows Hello, Touch ID, a phone or a security key instead of password + code ---
async function passkeysDialog(msg) {
  let r;
  try { r = await api("/api/me/passkeys"); } catch (e) { dialog(`<h2>Passkeys</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`); return; }
  dialog(`<h2>Passkeys</h2>
    <p class="small">A passkey signs you in with your device's PIN, fingerprint or face - Windows Hello, Touch ID, your phone or a security
      key - instead of your password and authenticator code. It only works on this TikManager's own address, so it can't be phished.
      Your password and authenticator app keep working too.</p>
    ${r.passkeys.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Added</th><th>Last used</th><th></th></tr></thead><tbody>
      ${r.passkeys.map((p) => `<tr><td>${esc(p.name)}</td><td>${when(p.created_at)}</td><td>${p.last_used ? ago(p.last_used) : "never"}</td>
        <td><button class="btn" type="button" data-pk-remove="${p.id}">Remove</button></td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted">You haven't added a passkey yet.</p>`}
    <label class="field">Name for a new passkey <input id="pkName" maxlength="60" placeholder="e.g. Work laptop, iPhone, YubiKey"></label>
    <p class="status ${msg ? msg[1] : ""}" id="pkStatus">${msg ? esc(msg[0]) : ""}</p>
    <div class="actions"><button class="btn primary" type="button" id="pkAdd">Add a passkey</button><button class="btn" type="button" data-close>Close</button></div>`);
  $("pkAdd").addEventListener("click", async (e) => {
    e.target.disabled = true;
    $("pkStatus").textContent = "Follow your browser's prompt…"; $("pkStatus").className = "status";
    try {
      const cred = await TMPasskey.create(await post("/api/me/passkeys/options"));
      const res = await post("/api/me/passkeys/add", { ...cred, name: $("pkName").value });
      passkeysDialog([`Added "${res.name}" - next time, pick Sign in with a passkey.`, "ok"]);
    } catch (err) { $("pkStatus").textContent = err.message; $("pkStatus").className = "status err"; e.target.disabled = false; }
  });
  document.querySelectorAll("[data-pk-remove]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Remove this passkey? You can still sign in with your password and authenticator code.")) return;
    try { await post(`/api/me/passkeys/${b.dataset.pkRemove}/remove`); passkeysDialog(["Removed.", "ok"]); }
    catch (err) { $("pkStatus").textContent = err.message; $("pkStatus").className = "status err"; }
  }));
}

// --- appearance: each person's colour theme and light / dark mode (theme.js applies it; saved on the server) -----------
const THEME_INFO = {   // name and swatch colours (sidebar, accent) shown in the chooser
  company: ["Company colours", "#0c2d5a", ""], navy: ["Navy", "#0c2d5a", "#2f7cf6"], slate: ["Slate", "#1f2937", "#4f6bed"],
  ocean: ["Ocean", "#0b4f5c", "#0e9f9a"], forest: ["Forest", "#173d2c", "#2e9d5b"], plum: ["Plum", "#3b1f5e", "#8b5cf6"],
  tiki: ["Tiki", "#4a2a14", "#e8611a"],
};

function showAppearance() {
  const cur = { theme: document.documentElement.dataset.theme, mode: document.documentElement.dataset.mode };
  let curMod = window.TM_MOD_ACTIVE || "classic";
  const company = (window.BRAND && window.BRAND.accent) || "#e2462f";
  const draw = () => {
    $("apBody").innerHTML = `
      <div class="field-label small muted">Mode</div>
      <div class="ap-modes" role="radiogroup" aria-label="Mode">${[["system", "System"], ["light", "Light"], ["dark", "Dark"]].map(([v, l]) =>
        `<button type="button" role="radio" aria-checked="${cur.mode === v}" class="${cur.mode === v ? "on" : ""}" data-ap-mode="${v}">${l}</button>`).join("")}</div>
      <p class="small muted">System follows your computer's or phone's light / dark setting.</p>
      <div class="field-label small muted">Theme</div>
      <div class="ap-themes" role="radiogroup" aria-label="Theme">${(window.TM_THEMES || Object.keys(THEME_INFO)).map((k) => {
        const [name, side, accent] = THEME_INFO[k] || [k, "#333", "#888"];
        const on = cur.theme === k;
        return `<button type="button" role="radio" aria-checked="${on}" class="ap-theme ${on ? "on" : ""}" data-theme-pick="${k}" data-side="${side}" data-acc="${accent || company}">
          <span class="ap-swatch"><span class="sb"><i></i><i></i><i></i></span><span class="pg"><i></i><i></i></span></span>
          <span class="ap-name">${esc(name)}${on ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>` : ""}</span></button>`;
      }).join("")}</div>
      <p class="small muted">Company colours uses the accent set on Admin &gt; Branding. Your choice is saved to your account, so it follows you to other devices.</p>
      <div class="field-label small muted">Mod</div>
      <div class="ap-themes" role="radiogroup" aria-label="Mod">${(window.TM_MODS || [{ id: "classic", name: "TikManager Classic", swatch: [] }]).map((m) => {
        const on = curMod === m.id;
        return `<button type="button" role="radio" aria-checked="${on}" class="ap-theme ${on ? "on" : ""}" data-mod-pick="${esc(m.id)}">
          <span class="ap-swatch mod-sw">${(m.swatch || []).slice(0, 3).map((c) => `<i data-c="${esc(c)}"></i>`).join("") || `<i data-c="var(--accent)"></i><i data-c="var(--panel)"></i><i data-c="var(--bg)"></i>`}</span>
          <span class="ap-name">${esc(m.name)}${on ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>` : ""}</span>
          ${m.id === "classic" ? "" : `<span class="ap-kind${m.layout ? " layout" : ""}">${m.layout ? "Full layout" : "Colour only"}</span>`}</button>`;
      }).join("")}</div>
      <p class="small muted">Mods restyle the app; a <b>Full layout</b> mod also rebuilds the whole frame, while a <b>Colour only</b> mod just changes the palette. <b>TikManager Classic</b> is the standard look.${me.is_admin ? "" : " More mods can be added by an administrator from the mod library."}</p>
      ${me.is_admin ? `<div class="actions"><button class="btn" type="button" id="apModLib">Browse the mod library…</button><span class="spacer"></span></div>` : ""}
      ${window.TM_INSTALL ? `<div class="actions"><button class="btn" type="button" id="apInstall">Install TikManager as an app</button>${(() => { try { return localStorage.getItem("pwaNudgeDismissed") === "1"; } catch { return false; } })() ? "" : `<button class="btn" type="button" id="apIgnore" title="Hide the reminder dot on the appearance button">Ignore</button>`}<span class="spacer"></span></div>` : ""}
      ${/Windows/i.test(navigator.userAgent) ? `<p class="small muted">On Windows, <a href="https://github.com/astukestarr/PWA-View" target="_blank" rel="noopener noreferrer">PWA View</a> can merge your installed apps — like TikManager — into one tabbed window.</p>` : ""}
      <div class="actions"><span class="spacer"></span><span class="status" id="apStatus"></span><button class="btn" type="button" data-close>Done</button></div>`;
    $("apBody").querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => $("dlg").close()));
    // swatch colours come from data attributes (no inline styles: the security policy forbids them). Only the theme
    // cards have the .sb/.pg swatch + data-side/data-acc; the mod cards reuse .ap-theme styling but are coloured below.
    $("apBody").querySelectorAll("[data-theme-pick]").forEach((b) => {
      b.querySelector(".sb").style.background = b.dataset.side;
      b.style.setProperty("--sw-accent", b.dataset.acc);
    });
    $("apBody").querySelectorAll("[data-ap-mode]").forEach((b) => b.addEventListener("click", () => { cur.mode = b.dataset.apMode; save(); }));
    $("apBody").querySelectorAll("[data-theme-pick]").forEach((b) => b.addEventListener("click", () => { cur.theme = b.dataset.themePick; save(); }));
    // mod swatch colours (no inline styles: set them via CSSOM, like the theme swatches)
    $("apBody").querySelectorAll(".mod-sw i").forEach((i) => { i.style.background = i.dataset.c; });
    $("apBody").querySelectorAll("[data-mod-pick]").forEach((b) => b.addEventListener("click", () => {
      curMod = b.dataset.modPick;
      window.TM_MOD_ACTIVE = curMod;
      window.applyMod((window.TM_MODS || []).find((m) => m.id === curMod) || { id: "classic" });
      cur.mode = document.documentElement.dataset.mode;   // a mod may have forced light/dark
      draw();
      post("/api/me/prefs", { mod: curMod }).then(() => { if ($("apStatus")) { $("apStatus").textContent = "Saved"; $("apStatus").className = "status ok"; } })
        .catch((e) => { if ($("apStatus")) { $("apStatus").textContent = e.message; $("apStatus").className = "status err"; } });
    }));
    $("apInstall")?.addEventListener("click", async () => {
      const p = window.TM_INSTALL; if (!p) return;
      $("dlg").close();   // close this modal FIRST, or Chrome's install dialog opens behind it (top layer) and seems to do nothing
      p.prompt();
      try { await p.userChoice; } catch (e) { /* dismissed */ }
      window.TM_INSTALL = null;
      window.updatePwaNudge?.();   // installed or declined: no longer installable, so drop the reminder dot
    });
    $("apIgnore")?.addEventListener("click", (e) => {
      try { localStorage.setItem("pwaNudgeDismissed", "1"); } catch {}
      window.updatePwaNudge?.();
      e.currentTarget.remove();   // dismissed: hide the reminder dot and this button
    });
    $("apModLib")?.addEventListener("click", () => { $("dlg").close(); modLibraryDialog(); });
  };
  const save = () => {
    window.setAppearance(cur);
    draw();
    post("/api/me/prefs", cur).then(() => { if ($("apStatus")) { $("apStatus").textContent = "Saved"; $("apStatus").className = "status ok"; } })
      .catch((e) => { if ($("apStatus")) { $("apStatus").textContent = e.message; $("apStatus").className = "status err"; } });
  };
  dialog(`<h2>Appearance</h2><div id="apBody"></div>`);
  draw();
}

// Admin: browse the community mod library (a GitHub repo), import mods into this install, remove imported ones, or
// paste one from a file. Mods are declarative (tokens + CSS + images) - no code - so importing one is safe.
async function modLibraryDialog() {
  dialog(`<h2>Mod library</h2><div id="mlBody"><p class="muted">Loading…</p></div>`);
  $("dlg").classList.add("wide");
  const swatches = (m) => `<span class="ml-sw">${(m.swatch || []).slice(0, 3).map((c) => `<i data-c="${esc(c)}"></i>`).join("") || `<i data-c="var(--panel)"></i>`}</span>`;
  const card = (m, btn) => `<div class="ml-card">${swatches(m)}<div class="ml-meta"><b>${esc(m.name)}</b>${m.author ? ` <span class="small muted">· ${esc(m.author)}</span>` : ""}
    <div class="small muted">${esc(m.description || "")}</div></div>${btn}</div>`;
  const draw = async () => {
    let d;
    try { d = await api("/api/mods/library"); } catch (e) { $("mlBody").innerHTML = `<p class="status err">${esc(e.message)}</p><div class="actions"><span class="spacer"></span><button class="btn" type="button" data-close>Done</button></div>`; wire(); return; }
    const installed = (window.TM_MODS || []).filter((m) => !m.builtin);
    $("mlBody").innerHTML = `
      <p class="small muted">Import community mods from <span class="mono">${esc(d.repo || "the library")}</span> — importing adds a mod to this install for everyone to choose.${d.error ? ` <span class="status warn">${esc(d.error)}</span>` : ""}</p>
      ${(d.mods || []).length ? `<div class="ml-grid">${d.mods.map((m) => card(m, m.installed ? `<span class="pill ok">installed</span>` : `<button class="btn small" type="button" data-import="${esc(m.id)}">Import</button>`)).join("")}</div>`
        : (d.error ? "" : `<p class="muted small">No mods in the library yet.</p>`)}
      <h3>Installed mods</h3>
      ${installed.length ? `<div class="ml-grid">${installed.map((m) => card(m, `<button class="btn small" type="button" data-rmmod="${esc(m.id)}">Remove</button>`)).join("")}</div>`
        : `<p class="muted small">Only the built-ins (TikManager Classic, LCARS) are installed so far.</p>`}
      <details class="wn-hist"><summary>Import a mod from a file</summary>
        <p class="small muted">Paste a mod's JSON — a <span class="mono">mod.json</span> with the stylesheet added as a <span class="mono">"css"</span> string.</p>
        <textarea id="mlPaste" class="note" rows="6" placeholder='{"id":"mymod","name":"My mod","mode":"dark","tokens":{"--accent":"#ff8800","--bg":"#101014"},"css":"[data-mod=\\"mymod\\"] .card{border-radius:18px}"}'></textarea>
        <div class="actions"><button class="btn" type="button" id="mlPasteGo">Import pasted mod</button><span class="status" id="mlMsg"></span></div></details>
      <div class="actions"><span class="spacer"></span><button class="btn" type="button" data-close>Done</button></div>`;
    wire();
  };
  const wire = () => {
    $("mlBody").querySelectorAll(".ml-sw i").forEach((i) => { i.style.background = i.dataset.c; });
    $("mlBody").querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => $("dlg").close()));
    $("mlBody").querySelectorAll("[data-import]").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true; b.textContent = "Importing…";
      try { const r = await post("/api/mods/import", { id: b.dataset.import }); window.TM_MODS = r.mods; draw(); }
      catch (e) { b.disabled = false; b.textContent = "Import"; alert(e.message); }
    }));
    $("mlBody").querySelectorAll("[data-rmmod]").forEach((b) => b.addEventListener("click", async () => {
      if (!confirm("Remove this mod from the install? Anyone using it is switched back to Classic.")) return;
      try {
        const r = await post(`/api/mods/${b.dataset.rmmod}/delete`, {}); window.TM_MODS = r.mods;
        if (window.TM_MOD_ACTIVE === b.dataset.rmmod) { window.applyMod({ id: "classic" }); window.TM_MOD_ACTIVE = "classic"; post("/api/me/prefs", { mod: "classic" }).catch(() => {}); }
        draw();
      } catch (e) { alert(e.message); }
    }));
    $("mlPasteGo")?.addEventListener("click", async () => {
      let meta;
      try { meta = JSON.parse($("mlPaste").value); } catch { $("mlMsg").textContent = "That isn't valid JSON."; $("mlMsg").className = "status err"; return; }
      try { const r = await post("/api/mods/import", { meta, css: meta.css }); window.TM_MODS = r.mods; $("mlMsg").textContent = `Imported "${meta.id}".`; $("mlMsg").className = "status ok"; draw(); }
      catch (e) { $("mlMsg").textContent = e.message; $("mlMsg").className = "status err"; }
    });
  };
  await draw();
}

// --- network map behind one router (Internet -> router -> networks -> switches / APs -> device groups) -------------------
const TI = (d) => `<svg viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
const TOPO_ICONS = {
  cloud: TI('<path d="M7 18a4.5 4.5 0 0 1-.5-9A6 6 0 0 1 18 9.5a4 4 0 0 1-.5 8.5z"/>'),
  router: TI('<rect x="2.5" y="13" width="19" height="7" rx="2"/><path d="M6.5 16.5h.01M10 16.5h.01M8 13l-2-6M16 13l2-6"/>'),
  net: TI('<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/>'),
  network: TI('<rect x="2" y="8" width="20" height="8" rx="2"/><path d="M6 12h.01M9 12h.01M12 12h.01M15 12h.01M18 12h.01"/>'),
  ap: TI('<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>'),
  phone: TI('<path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2"/>'),
  printer: TI('<path d="M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="7"/>'),
  camera: TI('<path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2"/>'),
  server: TI('<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/>'),
  computer: TI('<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>'),
  mobile: TI('<rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/>'),
  iot: TI('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>'),
  unknown: TI('<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6M12 17h.01"/>'),
};
const isAp = (i) => /ap|wap|cap|wifi|wireless|uap|u6|u7|access/i.test(`${i.model} ${i.name}`);

// UniFi / UISP / Ubiquiti badge for a map entry (topology.ubnt_tag)
const ubBadge = (u) => !u ? "" : `<span class="pill ub-badge ${u.source ? "" : "ub-guess"} ${u.status && u.status !== "online" ? "ub-off" : ""}" title="${esc(u.source
  ? [`${u.source}: ${u.name || ""}`, u.model, u.site && `site ${u.site}`, u.status, u.version && `firmware ${u.version}`, u.update && `update ${u.update} available`].filter(Boolean).join(" · ")
  : "Ubiquiti device (by its MAC address / announcement) - not in any UniFi / UISP connection")}">${esc(u.source || "Ubiquiti")}${u.update ? " ↑" : ""}</span>`;
const ubDevs = (groups) => groups.flatMap((g) => g.devices).filter((x) => x.ubnt && x.ubnt.source);
const ubIsAp = (x) => /\b(ap|u6|u7|uap|ac|nano|lite|beam|rocket|mesh|in-?wall|pro max|flexhd|bea?con)\b/i.test(`${x.ubnt.model || ""} ${x.ubnt.name || x.name}`);
const ubChips = (groups) => { const list = ubDevs(groups); return list.length ? `<div class="tubchips">${list.map((x) => { const on = !x.ubnt.status || x.ubnt.status === "online";
  return `<span class="tubchip ${on ? "" : "off"}" title="${esc([`${x.ubnt.source}: ${x.ubnt.name || x.name}`, x.ubnt.model, x.ip, x.port && `port ${x.port}`, x.bridge_only && "bridge table only",
    x.ubnt.version && `firmware ${x.ubnt.version}`, x.ubnt.update && `update ${x.ubnt.update} available`, x.ubnt.site && `site ${x.ubnt.site}`].filter(Boolean).join(" · "))}">
    <span class="dot ${on ? "on" : "off"}"></span><span class="tic">${ubIsAp(x) ? TOPO_ICONS.ap : TOPO_ICONS.network}</span>
    <span><b>${esc(x.ubnt.name || x.name)}</b><small>${esc([x.ubnt.model, x.ip].filter(Boolean).join(" · "))}</small></span>${x.ubnt.update ? `<span class="tub-up" title="Update available">↑</span>` : ""}</span>`; }).join("")}</div>` : ""; };
async function loadTopology(d, refresh = false) {
  const card = $("topoCard");
  if (!card) return;
  let t;
  try { t = await api(`/api/devices/${d.id}/topology${refresh ? "?refresh=1" : ""}`); }
  catch (e) { card.innerHTML = `<h2>Network map</h2><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("topoCard")) return;
  const bubbles = (groups, where) => groups.map((g) => `<button type="button" class="tbub k-${esc(g.kind)}" data-where="${where}" data-kind="${esc(g.kind)}"
      title="${esc(g.label)}: ${g.count}"><span class="tic">${TOPO_ICONS[g.kind] || TOPO_ICONS.unknown}</span><b class="tcnt">${g.count}</b><span class="tlbl">${esc(g.label)}</span></button>`).join("");
  const gw = t.internet.gateways;
  card.innerHTML = `<div class="row"><h2>Network map</h2><span class="spacer"></span>
      <span class="small muted">${t.infra} switch${t.infra === 1 ? "" : "es"} / APs · ${t.devices} devices${t.ubnt_matched ? ` · <button type="button" class="pill ub-badge" id="topoUb" title="List them">${t.ubnt_matched} UniFi / UISP</button>` : ""} · read ${ago(t.read_at)}</span>
      <button class="btn" type="button" id="topoRefresh">Refresh</button></div>
    <div class="topo">
      <div class="tnode tcloud"><span class="tic">${TOPO_ICONS.cloud}</span><span><b>Internet</b>${gw.length ? `<small>${gw.map((g) => `via ${esc(g.gateway)}${gw.length > 1 ? (g.active ? " (active)" : " (standby)") : ""}`).join(" · ")}</small>` : ""}</span></div>
      <div class="tstem"></div>
      <div class="trouter-row">
        <div class="tnode trouter"><span class="tic">${TOPO_ICONS.router}</span><span><b>${esc(d.name)}</b><small>${esc(t.internet.wan_ip || "")}${t.internet.interface ? ` · WAN ${esc(t.internet.interface)}` : ""}</small></span></div>
      </div>
      <div class="tstem"></div>
      <div class="tnets ${t.networks.filter((n) => n.infra.length || n.groups.length).length <= 1 ? "single" : ""}">${t.networks.map((n, ni) => !n.infra.length && !n.groups.length ? "" : `<div class="tcol">
        <div class="tnode tnet"><span class="tic">${TOPO_ICONS.net}</span><span><b>${esc(n.name)}</b><small class="mono">${esc(n.network)}${n.vlan ? ` · VLAN ${esc(n.vlan)}` : ""}</small></span></div>
        ${n.infra.map((i, ii) => `<div class="tbranch"><div class="tnode tinfra"><span class="tic">${isAp(i) ? TOPO_ICONS.ap : TOPO_ICONS.network}</span>
            <span><b>${esc(i.name)}</b> ${ubBadge(i.ubnt)}<small>${esc([(i.ubnt && i.ubnt.model) || i.model || i.platform, i.ip, i.port ? `port ${i.port}` : ""].filter(Boolean).join(" · "))}</small></span></div>
            ${ubChips(i.groups)}${i.groups.length ? `<div class="tgroups">${bubbles(i.groups, `${ni}.${ii}`)}</div>` : ""}</div>`).join("")}
        ${n.groups.length ? `<div class="tbranch direct">${n.infra.length ? `<div class="small muted tdirect">Directly on the router</div>` : ""}${ubChips(n.groups)}<div class="tgroups">${bubbles(n.groups, `${ni}`)}</div></div>` : ""}
      </div>`).join("")}</div>
      ${t.networks.some((n) => !n.infra.length && !n.groups.length) ? `<div class="tempty-nets small"><span class="muted">Also on this router (no devices seen):</span>
        ${t.networks.filter((n) => !n.infra.length && !n.groups.length).map((n) => `<span class="tempty-net" title="${esc(n.interface)}"><b>${esc(n.name)}</b> <span class="mono muted">${esc(n.network)}${n.vlan ? ` · VLAN ${esc(n.vlan)}` : ""}</span></span>`).join("")}</div>` : ""}
    </div>
    ${t.routes.length ? `<div class="troutes"><div class="small muted">Routes to other networks</div>${t.routes.map((r) => `<div class="troute ${r.active ? "" : "off"}">
          <span class="pill r-${esc(r.kind)}">${esc({ vpn: "VPN", static: "Static", dynamic: "Dynamic" }[r.kind] || r.kind)}</span>
          <span class="mono">${esc(r.dst)}</span><span class="small muted">via ${esc(r.gateway)}${r.comment ? ` · ${esc(r.comment)}` : ""}${r.active ? "" : " · inactive"}</span></div>`).join("")}</div>`
          : t.routes_hidden ? `<div class="troutes small muted">This router also routes to other networks (shown to technicians).</div>` : ""}
    <div id="topoList"></div>
    <p class="small muted">Switches and access points come from neighbour discovery (MNDP / LLDP / CDP); devices from the ARP table and
      DHCP leases, recognised by maker and name - some stay Unidentified. <b>UniFi</b> / <b>UISP</b> badges: matched by MAC to your UniFi / UISP
      connections - including devices only in the router's bridge table (no IP), placed at their port; <b>Ubiquiti</b>: Ubiquiti gear no
      connection knows. Only devices at this router's location are shown. Click a group to list its devices.</p>`;
  const show = (where, kind) => {
    rView.topoSel = [where, kind];
    const [ni, ii] = where.split(".").map(Number);
    const n = t.networks[ni], holder = ii === undefined || Number.isNaN(ii) ? n : n.infra[ii];
    const g = (holder?.groups || []).find((x) => x.kind === kind);
    document.querySelectorAll(".tbub").forEach((b) => b.classList.toggle("on", b.dataset.where === where && b.dataset.kind === kind));
    if (!g) { $("topoList").innerHTML = ""; return; }
    $("topoList").innerHTML = `<div class="topo-list"><div class="row"><b>${esc(g.label)}</b><span class="muted small">${esc(holder.name)} · ${g.count}</span>
        <span class="spacer"></span><button class="btn" type="button" id="topoClose">Close</button></div>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>IP address</th><th>MAC address</th><th>Port</th></tr></thead>
      <tbody>${g.devices.map((x) => `<tr><td>${esc(x.name)} ${ubBadge(x.ubnt)}${x.ubnt && x.ubnt.model ? `<div class="small muted">${esc(x.ubnt.model)}${x.ubnt.site ? ` · ${esc(x.ubnt.site)}` : ""}</div>` : ""}</td>
        <td class="mono">${esc(x.ip)}${x.bridge_only ? `<div class="small muted" title="Not in the router's ARP / DHCP tables - found in its bridge host table">bridge table</div>` : ""}</td>
        <td class="mono small">${esc(x.mac)}</td><td class="mono small">${esc(x.port)}</td></tr>`).join("")}</tbody></table></div></div>`;
    $("topoClose").addEventListener("click", () => { rView.topoSel = null; show("-", "-"); });
  };
  card.querySelectorAll(".tbub").forEach((b) => b.addEventListener("click", () => show(b.dataset.where, b.dataset.kind)));
  $("topoUb")?.addEventListener("click", () => {   // every UniFi / UISP device on this map, with where it sits
    const rows = t.networks.flatMap((n) => [...ubDevs(n.groups).map((x) => [x, n.name]), ...n.infra.flatMap((i) => ubDevs(i.groups).map((x) => [x, `${n.name} › ${i.name}`]))]);
    $("topoList").innerHTML = `<div class="topo-list"><div class="row"><b>UniFi / UISP devices here</b><span class="muted small">${rows.length}</span><span class="spacer"></span>
        <a class="btn" href="#unifi">UniFi / UISP sites</a><button class="btn" type="button" id="topoClose">Close</button></div>
      <div class="table-wrap"><table><thead><tr><th>Device</th><th>Model</th><th>IP</th><th>Behind</th><th>Port</th><th>Status</th><th>Firmware</th></tr></thead><tbody>
      ${rows.map(([x, where]) => `<tr><td><b>${esc(x.ubnt.name || x.name)}</b> ${ubBadge(x.ubnt)}</td><td>${esc(x.ubnt.model || "")}</td><td class="mono small">${esc(x.ip || "")}${x.bridge_only ? `<div class="small muted">bridge table</div>` : ""}</td>
        <td class="small">${esc(where)}</td><td class="mono small">${esc(x.port || "")}</td><td>${esc(x.ubnt.status || "")}</td>
        <td class="small">${esc(x.ubnt.version || "")}${x.ubnt.update ? ` <span class="pill up-run">→ ${esc(x.ubnt.update)}</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
    $("topoClose").addEventListener("click", () => { $("topoList").innerHTML = ""; });
  });
  $("topoRefresh").addEventListener("click", () => loadTopology(d, true));
  if (rView.topoSel) show(...rView.topoSel);
}

// --- firewall filter + NAT rules: changes are tested like RouterOS Safe Mode - the router undoes them unless kept -------
const FW_MATCH = [["protocol", ""], ["src-address", "from "], ["src-address-list", "from list "], ["src-port", "src port "],
  ["dst-address", "to "], ["dst-address-list", "to list "], ["dst-port", "port "], ["in-interface", "in "], ["in-interface-list", "in list "],
  ["out-interface", "out "], ["out-interface-list", "out list "], ["connection-state", "state "], ["connection-nat-state", "nat state "]];
const FW_LABELS = { "src-address": "Source address", "dst-address": "Destination address", "src-port": "Source port", "dst-port": "Destination port",
  "in-interface": "In interface", "out-interface": "Out interface", "in-interface-list": "In interface list", "out-interface-list": "Out interface list",
  "src-address-list": "Source address list", "dst-address-list": "Destination address list", "connection-state": "Connection state",
  "connection-nat-state": "Connection NAT state", protocol: "Protocol", "jump-target": "Jump to chain", "reject-with": "Reject with",
  "address-list": "Add to address list", "address-list-timeout": "List timeout", "to-addresses": "To addresses", "to-ports": "To ports",
  "log-prefix": "Log prefix", comment: "Comment" };
const FW_SHOW = {   // fields that only apply to some actions
  "jump-target": ["jump"], "reject-with": ["reject"], "address-list": ["add-src-to-address-list", "add-dst-to-address-list"],
  "address-list-timeout": ["add-src-to-address-list", "add-dst-to-address-list"], "to-addresses": ["src-nat", "dst-nat", "netmap", "same"],
  "to-ports": ["src-nat", "dst-nat", "redirect", "netmap", "same"] };
let fwTimer = null;
const fwMatch = (r) => FW_MATCH.filter(([k]) => r[k]).map(([k, p]) => `${p}${r[k]}`).join(" · ") || "everything";
const fwClock = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

async function loadFirewall(d, note) {
  const card = $("fwCard");
  if (!card) return;
  clearInterval(fwTimer);
  const v = rView.fw || (rView.fw = { sec: "filter", chain: "", list: "", q: "" });
  let f, entries = [];
  if (!card.querySelector("table")) card.innerHTML = `<h2>Firewall &amp; NAT</h2><p class="muted">Reading the firewall from the router - a big core router can take up to a minute…</p>`;
  try {
    f = await api(`/api/devices/${d.id}/firewall`);
    if (v.sec === "address-list") {
      if (!f.address_lists.includes(v.list)) v.list = f.address_lists[0] || "";
      if (v.list) entries = (await api(`/api/devices/${d.id}/firewall/address-list?list=${encodeURIComponent(v.list)}`)).entries;
    }
  } catch (e) { card.innerHTML = `<h2>Firewall &amp; NAT</h2><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("fwCard")) return;
  const isList = v.sec === "address-list";
  const rules = isList ? [] : f[v.sec], chains = [...new Set(rules.map((r) => r.chain))];
  if (v.chain && !chains.includes(v.chain)) v.chain = "";
  const shown = rules.filter((r) => !v.chain || r.chain === v.chain);
  const ql = v.q.toLowerCase();
  const shownEntries = entries.filter((e) => !ql || `${e.address} ${e.comment || ""}`.toLowerCase().includes(ql));
  const edit = f.can_edit, p = f.pending;
  const listsLoaded = f.address_lists_loaded;
  const tabs = [["filter", "Filter", f.filter.length], ["nat", "NAT", f.nat.length], ["address-list", "Address lists", listsLoaded ? f.address_lists.length : "…"]];
  card.innerHTML = `<div class="row"><h2>Firewall &amp; NAT</h2>
      <div class="seg" role="group" aria-label="Rule set">${tabs.map(([k, l, n]) =>
        `<button type="button" data-fwsec="${k}" class="${v.sec === k ? "on" : ""}">${l} (${n})</button>`).join("")}</div>
      ${isList ? `<select id="fwList" aria-label="Address list">${f.address_lists.map((l) => `<option value="${esc(l)}" ${l === v.list ? "selected" : ""}>${esc(l)}${listsLoaded ? ` (${(f.address_list_counts[l] || 0).toLocaleString()})` : ""}</option>`).join("")}</select>
        <input id="fwQ" type="search" placeholder="Search address or comment" aria-label="Search the list" value="${esc(v.q)}">`
        : `<select id="fwChain" aria-label="Chain"><option value="">All chains</option>${chains.map((c) => `<option ${c === v.chain ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>`}
      <span class="spacer"></span>
      ${edit ? `<button class="btn primary" type="button" id="fwAdd">${isList ? "Add address" : "Add rule"}</button>` : ""}
      <button class="btn" type="button" id="fwRefresh">Refresh</button></div>
    ${p ? `<div class="fw-pending"><div><b>Testing ${p.changes.length} change${p.changes.length === 1 ? "" : "s"}</b> -
        <span id="fwLeft">${p.seconds == null ? "the router undoes them soon" : `the router undoes them in <b>${fwClock(p.seconds)}</b>`}</span> unless you keep them.
        <ul class="small">${p.changes.map((c) => `<li>${esc(c)}</li>`).join("")}</ul></div>
        ${edit ? `<div class="fw-pending-acts"><button class="btn primary" type="button" id="fwKeep">Keep changes</button>
          <button class="btn" type="button" id="fwUndo">Undo now</button></div>` : ""}</div>` : ""}
    <p class="status" id="fwStatus"></p>
    ${isList ? `<div class="table-wrap"><table class="fw-table"><thead><tr><th>Address</th><th>Comment</th><th>Timeout</th><th>Added</th>${edit ? "<th></th>" : ""}</tr></thead><tbody>
      ${shownEntries.slice(0, 1000).map((e) => `<tr class="${e.disabled === "true" ? "fw-off" : ""}">
        <td class="mono">${esc(e.address)}${e.disabled === "true" ? ` <span class="small muted">(off)</span>` : ""}</td>
        <td class="muted small">${esc(e.comment || "")}${e.dynamic === "true" ? ` <span class="pill" title="Added by a firewall rule; removed when the timeout runs out">dynamic</span>` : ""}</td>
        <td class="small nowrap">${esc(e.timeout || (e.dynamic === "true" ? "" : "permanent"))}</td>
        <td class="small nowrap muted">${esc(e["creation-time"] || "")}</td>
        ${edit ? `<td class="fw-acts nowrap">${e.dynamic === "true" ? "" : `
          <button class="btn" type="button" data-al="${e.disabled === "true" ? "enable" : "disable"}" data-id="${esc(e[".id"])}">${e.disabled === "true" ? "Enable" : "Disable"}</button>
          <button class="btn" type="button" data-al="edit" data-id="${esc(e[".id"])}">Edit</button>`}
          <button class="btn" type="button" data-al="remove" data-id="${esc(e[".id"])}">Remove</button></td>` : ""}</tr>`).join("")}
      ${shownEntries.length ? "" : `<tr><td colspan="5" class="muted">${f.address_lists.length ? (v.q ? "Nothing matches." : "This list is empty.") : "No address lists on this router yet - Add address creates one."}</td></tr>`}
      </tbody></table></div>
      ${shownEntries.length > 1000 ? `<p class="small muted">Showing the first 1,000 of ${shownEntries.length.toLocaleString()} - search to narrow it down.</p>` : ""}`
    : `<div class="table-wrap"><table class="fw-table"><thead><tr><th>#</th><th>Chain</th><th>Action</th><th>Match</th>${v.sec === "nat" ? "<th>Translate to</th>" : ""}
      <th>Comment</th><th>Traffic</th>${edit ? "<th></th>" : ""}</tr></thead><tbody>
      ${shown.map((r) => { const i = rules.indexOf(r); return `<tr class="${r.disabled === "true" ? "fw-off" : ""} ${r.invalid === "true" ? "fw-bad" : ""}">
        <td class="muted">${i + 1}</td><td class="mono">${esc(r.chain)}</td>
        <td><span class="pill fw-${esc(r.action)}">${esc(r.action)}</span>${r["jump-target"] ? ` <span class="small muted">→ ${esc(r["jump-target"])}</span>` : ""}
          ${r.disabled === "true" ? ` <span class="small muted">(off)</span>` : ""}</td>
        <td class="small">${esc(fwMatch(r))}</td>
        ${v.sec === "nat" ? `<td class="mono small">${esc([r["to-addresses"], r["to-ports"] && `port ${r["to-ports"]}`].filter(Boolean).join(" "))}</td>` : ""}
        <td class="muted small">${esc(r.comment || "")}${r.dynamic === "true" ? ` <span class="pill">dynamic</span>` : ""}</td>
        <td class="small nowrap">${bytes(+r.bytes || 0)} · ${(+r.packets || 0).toLocaleString()} pkts</td>
        ${edit ? `<td class="fw-acts nowrap">${r.protected ? `<span class="small muted" title="Needed by TikManager or made by RouterOS - read-only here">locked</span>` : `
          <button class="btn" type="button" data-fw="up" data-id="${esc(r[".id"])}" title="Move up" aria-label="Move up">↑</button>
          <button class="btn" type="button" data-fw="down" data-id="${esc(r[".id"])}" title="Move down" aria-label="Move down">↓</button>
          <button class="btn" type="button" data-fw="${r.disabled === "true" ? "enable" : "disable"}" data-id="${esc(r[".id"])}">${r.disabled === "true" ? "Enable" : "Disable"}</button>
          <button class="btn" type="button" data-fw="edit" data-id="${esc(r[".id"])}">Edit</button>
          <button class="btn" type="button" data-fw="remove" data-id="${esc(r[".id"])}">Delete</button>`}</td>` : ""}</tr>`; }).join("")}
      ${shown.length ? "" : `<tr><td colspan="8" class="muted">No rules${v.chain ? ` in ${esc(v.chain)}` : ""}.</td></tr>`}</tbody></table></div>`}
    <p class="small muted">Changes are tested first, like Safe Mode in Winbox: before the first one TikManager saves an undo script on the router and
      starts a ${f.test_minutes}-minute timer. Press <b>Keep changes</b> once you've checked everything still works - otherwise (or if a change cuts
      TikManager off) the router undoes the changes by itself. TikManager's own rules and dynamic rules are locked.</p>`;
  const status = (msg, cls = "") => { $("fwStatus").textContent = msg; $("fwStatus").className = `status ${cls}`; };
  if (note) status(note[0], note[1]);
  if (!listsLoaded && !v.listsBusy) {   // every address list and its size: slow on a router with big blocklists, so after the rules
    v.listsBusy = true;
    api(`/api/devices/${d.id}/firewall/lists`).then((r) => {   // the next load gets them from the server's cache
      v.listsBusy = false;
      const b = document.querySelector('#fwCard [data-fwsec="address-list"]');
      if (b) b.textContent = `Address lists (${Object.keys(r.counts).length})`;
      if (v.sec === "address-list" && $("fwCard")) loadFirewall(d);
    })
      .catch(() => { v.listsBusy = false; });
  }
  card.querySelectorAll("[data-fwsec]").forEach((b) => b.addEventListener("click", () => { v.sec = b.dataset.fwsec; v.chain = ""; v.q = ""; loadFirewall(d); }));
  $("fwChain")?.addEventListener("change", () => { v.chain = $("fwChain").value; loadFirewall(d); });
  $("fwList")?.addEventListener("change", () => { v.list = $("fwList").value; v.q = ""; loadFirewall(d); });
  $("fwQ")?.addEventListener("change", () => { v.q = $("fwQ").value.trim(); loadFirewall(d); });
  $("fwRefresh").addEventListener("click", () => loadFirewall(d));
  if (p && p.seconds != null) {
    const end = Date.now() + p.seconds * 1000;
    fwTimer = setInterval(() => {
      if (!$("fwLeft")) { clearInterval(fwTimer); return; }
      const left = Math.max(0, Math.round((end - Date.now()) / 1000));
      $("fwLeft").innerHTML = left ? `the router undoes them in <b>${fwClock(left)}</b>` : "time's up - the router is undoing them";
      if (!left) { clearInterval(fwTimer); setTimeout(() => loadFirewall(d, ["The changes weren't kept, so the router undid them.", "warn"]), 8000); }
    }, 1000);
  }
  const send = async (url, body, busy) => {
    card.querySelectorAll("button").forEach((b) => { b.disabled = true; });
    status(busy);
    try { return await post(url, body); }
    catch (e) { await loadFirewall(d, [e.message, "err"]); return null; }
  };
  const change = async (body, busy) => {
    const r = await send(`/api/devices/${d.id}/firewall`, { section: v.sec, ...body }, busy);
    if (!r) return false;
    await loadFirewall(d, r.reachable ? [`Done - ${r.summary}. Check that everything still works, then press Keep changes.`, "ok"]
      : ["TikManager can't reach the router after this change. Unless it comes back, the router will undo it by itself when the timer runs out.", "err"]);
    return true;
  };
  $("fwKeep")?.addEventListener("click", async () => {
    if (await send(`/api/devices/${d.id}/firewall/keep`, {}, "Keeping the changes...")) loadFirewall(d, ["Changes kept.", "ok"]);
  });
  $("fwUndo")?.addEventListener("click", async () => {
    if (await send(`/api/devices/${d.id}/firewall/undo`, {}, "Undoing the changes...")) loadFirewall(d, ["Undone - everything is back as it was.", "ok"]);
  });
  $("fwAdd")?.addEventListener("click", () => isList ? alDialog(f, v.list, null, (body, busy) => { if (body.rule?.list) v.list = body.rule.list; return change(body, busy); })
    : fwDialog(d, f, v.sec, null, change, v.chain));
  card.querySelectorAll("[data-al]").forEach((b) => b.addEventListener("click", () => {
    const op = b.dataset.al, e = entries.find((x) => x[".id"] === b.dataset.id);
    if (!e) return;
    if (op === "edit") return alDialog(f, v.list, e, (body, busy) => { if (body.rule?.list) v.list = body.rule.list; return change({ ...body, list: e.list }, busy); });
    if (op === "remove") {
      if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Sure?"; return; }
      return change({ op, id: e[".id"], list: e.list }, `Removing ${e.address}...`);
    }
    return change({ op, id: e[".id"], list: e.list }, `${op === "enable" ? "Enabling" : "Disabling"} ${e.address}...`);
  }));
  card.querySelectorAll("[data-fw]").forEach((b) => b.addEventListener("click", async () => {
    const op = b.dataset.fw, r = rules.find((x) => x[".id"] === b.dataset.id);
    if (!r) return;
    if (op === "edit") return fwDialog(d, f, v.sec, r, change);
    if (op === "remove") {
      if (b.dataset.confirm !== "1") { b.dataset.confirm = "1"; b.textContent = "Sure?"; return; }
      return change({ op, id: r[".id"] }, "Deleting the rule...");
    }
    if (op === "enable" || op === "disable") return change({ op, id: r[".id"] }, `${op === "enable" ? "Enabling" : "Disabling"} the rule...`);
    // up / down: past the neighbouring rule in the list as shown (so it stays within the chain being viewed)
    const k = shown.indexOf(r);
    if (op === "up") {
      if (k <= 0) return;
      return change({ op: "move", id: r[".id"], before: shown[k - 1][".id"] }, "Moving the rule...");
    }
    if (k >= shown.length - 1) return;
    const after = rules[rules.indexOf(shown[k + 1]) + 1];
    return change({ op: "move", id: r[".id"], before: after ? after[".id"] : null }, "Moving the rule...");
  }));
}

// an address-list entry: list (pick or new), address, timeout, comment - like WebFig's Address Lists form
function alDialog(f, list, e, change) {
  const cur = e || { list, disabled: "false" };
  const lists = [...new Set([...(f.address_lists || []), ...(cur.list ? [cur.list] : [])])];
  rView.hold = true;
  dialog(`<h2>${e ? "Edit address" : "Add address"}</h2>
    <form id="alForm" class="fw-form">
      <div class="fw-row on"><span class="fw-lbl">Enabled</span><span class="fw-val"><input type="checkbox" name="enabled" ${cur.disabled === "true" ? "" : "checked"} aria-label="Enabled"></span></div>
      <div class="fw-row on"><span class="fw-lbl">List</span><span class="fw-val"><select name="list">${lists.map((l) => `<option value="${esc(l)}" ${l === cur.list ? "selected" : ""}>${esc(l)}</option>`).join("")}
        <option value="__new" ${lists.length ? "" : "selected"}>New list…</option></select>
        <input name="list-new" class="${lists.length ? "hidden" : ""}" placeholder="list name" maxlength="63" spellcheck="false"></span></div>
      <div class="fw-row on"><span class="fw-lbl">Address</span><span class="fw-val"><input name="address" value="${esc(cur.address || "")}" required spellcheck="false"
        placeholder="203.0.113.7, 10.0.0.0/24, 10.0.0.1-10.0.0.9 or a DNS name"></span></div>
      <div class="fw-row on"><span class="fw-lbl">Timeout</span><span class="fw-val"><input name="timeout" value="${esc(e ? "" : "")}" spellcheck="false"
        placeholder="blank = permanent (e.g. 1d, 2h30m)" ${e ? "disabled title=\"Set when the address is added\"" : ""}></span></div>
      <div class="fw-row on"><span class="fw-lbl">Comment</span><span class="fw-val"><input name="comment" value="${esc(cur.comment || "")}" maxlength="200"></span></div>
      <p class="small muted">Rules that use this list match the new address straight away. The change is tested first: the router undoes it in
        ${f.test_minutes} minutes unless you keep it - so removing your own address from an allow list can't lock you out for good.</p>
      <p class="status err" id="alErr"></p>
      <div class="row"><span class="spacer"></span><button class="btn" type="button" data-close>Cancel</button>
        <button class="btn primary" type="submit">${e ? "Save and test" : "Add and test"}</button></div>
    </form>`);
  $("dlg").classList.add("fw-dlg");
  $("dlg").addEventListener("close", () => { rView.hold = false; $("dlg").classList.remove("fw-dlg"); }, { once: true });
  const form = $("alForm");
  form.elements.list.addEventListener("change", () => {
    form.elements["list-new"].classList.toggle("hidden", form.elements.list.value !== "__new");
    if (form.elements.list.value === "__new") form.elements["list-new"].focus();
  });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const vals = {
      list: form.elements.list.value === "__new" ? form.elements["list-new"].value.trim() : form.elements.list.value,
      address: form.elements.address.value.trim(), comment: form.elements.comment.value.trim(),
      disabled: form.elements.enabled.checked ? "false" : "true",
    };
    if (!vals.list) { $("alErr").textContent = "Type the new list's name."; return; }
    if (!vals.address) { $("alErr").textContent = "Type an address."; return; }
    let body;
    if (e) {
      const diff = {};
      for (const [k, val] of Object.entries(vals)) if (val !== (e[k] ?? (k === "disabled" ? "false" : ""))) diff[k] = val;
      if (!Object.keys(diff).length) { $("alErr").textContent = "Nothing changed."; return; }
      body = { op: "edit", id: e[".id"], rule: diff };
    } else {
      if (form.elements.timeout.value.trim()) vals.timeout = form.elements.timeout.value.trim();
      body = { op: "add", rule: Object.fromEntries(Object.entries(vals).filter(([k, val]) => val !== "" && !(k === "disabled" && val === "false"))) };
    }
    form.querySelector("[type=submit]").disabled = true;
    $("dlg").close();
    await change(body, e ? `Saving ${vals.address}...` : `Adding ${vals.address} to ${vals.list}...`);
  });
}

// the rule editor, laid out like WebFig: match fields are added with +, each with - (remove) and ! (not)
const FW_PORT_PROTOS = ["tcp", "udp", "udp-lite", "sctp", "dccp"];
const FW_PROTOS = ["tcp", "udp", "icmp", "icmpv6", "gre", "ipsec-esp", "ipsec-ah", "ospf", "igmp", "l2tp", "sctp", "udp-lite", "dccp", "vrrp", "pim", "ipip", "ipencap", "etherip"];
const FW_STATES = ["invalid", "established", "related", "new", "untracked"];
const FW_GENERAL = [   // [field, kind]; null = divider
  ["src-address", "text", "e.g. 192.168.1.0/24 or 10.0.0.1-10.0.0.9"], ["dst-address", "text", "e.g. 203.0.113.10"],
  ["src-address-list", "alist"], ["dst-address-list", "alist"], null,
  ["protocol", "proto"], ["src-port", "port", "e.g. 1024-65535"], ["dst-port", "port", "e.g. 80,443"], null,
  ["in-interface", "iface"], ["out-interface", "iface"], null,
  ["in-interface-list", "ilist"], ["out-interface-list", "ilist"], null,
  ["connection-state", "states"], ["connection-nat-state", "nat"]];

function fwDialog(d, f, sec, rule, change, chain = "") {
  const fields = f.fields[sec], rules = f[sec];
  const cur = rule || { chain: chain || (sec === "nat" ? "dstnat" : "input"), action: sec === "nat" ? "dst-nat" : "accept" };
  const chains = [...new Set([...(sec === "nat" ? ["srcnat", "dstnat"] : ["input", "forward", "output"]), ...rules.map((r) => r.chain),
    ...rules.map((r) => r["jump-target"]).filter(Boolean)])];
  // a pulldown of every chain on the router, or "New chain..." to type one
  const chainPick = (name, sel, blank) => `<select name="${name}" data-chain>${blank != null ? opt("", blank, sel || "") : ""}
      ${[...chains, ...(sel && !chains.includes(sel) ? [sel] : [])].map((c) => opt(c, c, sel)).join("")}<option value="__new">New chain…</option></select>
    <input name="${name}-new" class="hidden" placeholder="chain name" spellcheck="false" maxlength="40">`;
  const opt = (v, label, sel) => `<option value="${esc(v)}" ${v === sel ? "selected" : ""}>${esc(label ?? v)}</option>`;
  const choose = (name, values, sel, blank) => {   // a pulldown that keeps a value the router no longer offers
    const list = [...values];
    if (sel && !list.some((x) => (Array.isArray(x) ? x[0] : x) === sel)) list.push([sel, `${sel} (not on the router)`]);
    return `<select name="${name}">${blank != null ? opt("", blank, sel || "") : ""}${list.map((x) => Array.isArray(x) ? opt(x[0], x[1], sel) : opt(x, x, sel)).join("")}</select>`;
  };
  const control = (k, kind, ph, val) => {
    if (kind === "alist") return choose(k, f.address_lists || [], val, "");
    if (kind === "iface") return choose(k, [["all-ethernet", "all ethernet"], ["all-ppp", "all ppp"], ["all-vlan", "all vlan"], ["all-wireless", "all wireless"], ...(f.interfaces || [])], val, "");
    if (kind === "ilist") return choose(k, [...(f.interface_lists || []), "all", "dynamic", "static", "none"], val, "");
    if (kind === "proto") return `<input name="${k}" list="fwProtos" value="${esc(val)}" placeholder="name or number" spellcheck="false">`;
    if (kind === "states" || kind === "nat") {
      const set = val.split(",");
      return `<span class="fw-checks">${(kind === "states" ? FW_STATES : ["srcnat", "dstnat"]).map((s) =>
        `<label class="chk"><input type="checkbox" data-state="${k}" value="${s}" ${set.includes(s) ? "checked" : ""}> ${s}</label>`).join("")}</span>`;
    }
    return `<input name="${k}" value="${esc(val)}" placeholder="${esc(ph || "")}" spellcheck="false">`;
  };
  const row = ([k, kind, ph]) => {
    if (!fields.includes(k)) return "";
    const raw = cur[k] || "", not = raw.startsWith("!"), val = not ? raw.slice(1) : raw;
    return `<div class="fw-row ${raw ? "on" : ""}" data-row="${k}" data-kind="${kind}">
      <span class="fw-lbl">${esc(FW_LABELS[k] || k)}</span>
      <button class="fw-add" type="button" title="Add ${esc(FW_LABELS[k] || k)}" aria-label="Add ${esc(FW_LABELS[k] || k)}">+</button>
      <span class="fw-val"><button class="fw-del" type="button" title="Remove" aria-label="Remove ${esc(FW_LABELS[k] || k)}">−</button>
        <label class="fw-not" title="Not: match everything except this"><input type="checkbox" data-not="${k}" ${not ? "checked" : ""}><span>!</span></label>
        ${control(k, kind, ph, val)}</span></div>`;
  };
  const plain = (k, html) => fields.includes(k) ? `<div class="fw-row on" data-act="${k}"><span class="fw-lbl">${esc(FW_LABELS[k] || k)}</span><span class="fw-val">${html}</span></div>` : "";
  rView.hold = true;
  dialog(`<h2>${rule ? "Edit" : "New"} ${sec === "nat" ? "NAT" : "firewall"} rule</h2>
    <form id="fwForm" class="fw-form">
      <div class="fw-row on"><span class="fw-lbl">Enabled</span><span class="fw-val"><input type="checkbox" name="enabled" ${cur.disabled === "true" ? "" : "checked"} aria-label="Enabled"></span></div>
      <div class="fw-row on"><span class="fw-lbl">Comment</span><span class="fw-val"><input name="comment" value="${esc(cur.comment || "")}" maxlength="200"></span></div>
      <h3 class="fw-sec">General</h3>
      <div class="fw-row on"><span class="fw-lbl">Chain</span><span class="fw-val">${chainPick("chain", cur.chain || "")}</span></div>
      ${FW_GENERAL.map((x) => x ? row(x) : `<hr class="fw-hr">`).join("")}
      <h3 class="fw-sec">Action</h3>
      ${plain("action", choose("action", f.actions[sec], cur.action))}
      ${plain("jump-target", chainPick("jump-target", cur["jump-target"] || "", "pick a chain"))}
      ${plain("reject-with", choose("reject-with", ["icmp-network-unreachable", "icmp-host-unreachable", "icmp-port-unreachable", "icmp-protocol-unreachable",
        "icmp-net-prohibited", "icmp-host-prohibited", "icmp-admin-prohibited", "tcp-reset"], cur["reject-with"] || "", "default"))}
      ${plain("address-list", `<input name="address-list" list="fwLists" value="${esc(cur["address-list"] || "")}" placeholder="pick or type a new list" spellcheck="false">`)}
      ${plain("address-list-timeout", `<input name="address-list-timeout" value="${esc(cur["address-list-timeout"] || "")}" placeholder="none-dynamic, 1d, 00:30:00">`)}
      ${plain("to-addresses", `<input name="to-addresses" value="${esc(cur["to-addresses"] || "")}" placeholder="e.g. 192.168.1.20" spellcheck="false">`)}
      ${plain("to-ports", `<input name="to-ports" value="${esc(cur["to-ports"] || "")}" placeholder="e.g. 3389" spellcheck="false">`)}
      <div class="fw-row on"><span class="fw-lbl">Log</span><span class="fw-val"><input type="checkbox" name="log" ${cur.log === "true" ? "checked" : ""} aria-label="Log"></span></div>
      ${plain("log-prefix", `<input name="log-prefix" value="${esc(cur["log-prefix"] || "")}" maxlength="50">`)}
      ${rule ? "" : `<h3 class="fw-sec">Position</h3><div class="fw-row on"><span class="fw-lbl">Place</span><span class="fw-val"><select name="before"><option value="">At the end</option>
        ${rules.map((r, i) => `<option value="${esc(r[".id"])}">Above #${i + 1}: ${esc(`${r.chain} ${r.action} ${r.comment || fwMatch(r)}`).slice(0, 90)}</option>`).join("")}</select></span></div>`}
      <datalist id="fwLists">${(f.address_lists || []).map((l) => `<option value="${esc(l)}">`).join("")}</datalist>
      <datalist id="fwProtos">${FW_PROTOS.map((x) => `<option value="${x}">`).join("")}</datalist>
      <p class="small muted">Fields left out match anything; tick ! to match everything except the value. The change is tested first: the router puts
        the rules back in ${f.test_minutes} minutes unless you keep it.</p>
      <p class="status err" id="fwFormErr"></p>
      <div class="row"><span class="spacer"></span><button class="btn" type="button" data-close>Cancel</button>
        <button class="btn primary" type="submit">${rule ? "Save and test" : "Add and test"}</button></div>
    </form>`);
  $("dlg").classList.add("fw-dlg");
  $("dlg").addEventListener("close", () => { rView.hold = false; $("dlg").classList.remove("fw-dlg"); }, { once: true });
  const form = $("fwForm");
  const ports = () => FW_PORT_PROTOS.includes((form.elements.protocol?.value || "").trim()) && !form.querySelector("[data-not=protocol]")?.checked
    && form.querySelector("[data-row=protocol]")?.classList.contains("on");
  const refresh = () => {
    const a = form.elements.action.value;
    form.querySelectorAll("[data-act]").forEach((el) => { const k = el.dataset.act; el.classList.toggle("hidden", Boolean(FW_SHOW[k] && !FW_SHOW[k].includes(a))); });
    const p = ports();   // like WebFig: ports only once a protocol with ports is chosen
    form.querySelectorAll("[data-kind=port]").forEach((el) => { el.classList.toggle("disabled", !p); el.querySelector(".fw-add").disabled = !p; if (!p) el.classList.remove("on"); });
  };
  form.querySelectorAll("[data-row]").forEach((el) => {
    el.querySelector(".fw-add").addEventListener("click", () => { el.classList.add("on"); el.querySelector("input:not([type=checkbox]), select")?.focus(); refresh(); });
    el.querySelector(".fw-del").addEventListener("click", () => { el.classList.remove("on"); refresh(); });
  });
  form.querySelectorAll("[data-chain]").forEach((s) => s.addEventListener("change", () => {
    const box = form.elements[`${s.name}-new`];
    box.classList.toggle("hidden", s.value !== "__new");
    if (s.value === "__new") box.focus();
  }));
  const chainVal = (name) => form.elements[name].value === "__new" ? form.elements[`${name}-new`].value.trim() : form.elements[name].value;
  form.elements.action.addEventListener("change", refresh);
  form.elements.protocol?.addEventListener("input", refresh);
  form.querySelector("[data-not=protocol]")?.addEventListener("change", refresh);
  refresh();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const vals = {};
    form.querySelectorAll("[data-row]").forEach((el) => {
      const k = el.dataset.row;
      let v = "";
      if (el.classList.contains("on")) {
        v = ["states", "nat"].includes(el.dataset.kind) ? [...el.querySelectorAll("[data-state]:checked")].map((c) => c.value).join(",")
          : (form.elements[k]?.value || "").trim();
        if (v && el.querySelector(`[data-not="${k}"]`).checked) v = `!${v}`;
      }
      vals[k] = v;
    });
    form.querySelectorAll("[data-act]").forEach((el) => {
      const k = el.dataset.act;
      vals[k] = el.classList.contains("hidden") ? "" : k === "jump-target" ? chainVal(k) : form.elements[k].value.trim();
    });
    vals.chain = chainVal("chain");
    if (!vals.chain) { $("fwFormErr").textContent = "Type the new chain's name."; return; }
    vals.comment = form.elements.comment.value.trim();
    vals.disabled = form.elements.enabled.checked ? "false" : "true";
    vals.log = form.elements.log.checked ? "true" : "false";
    for (const k of Object.keys(vals)) if (!fields.includes(k)) delete vals[k];
    let body;
    if (rule) {   // send only what changed; a field removed is cleared on the rule
      const diff = {};
      for (const [k, val] of Object.entries(vals)) {
        const was = rule[k] ?? (k === "log" || k === "disabled" ? "false" : "");
        if (val !== was) diff[k] = val;
      }
      if (!Object.keys(diff).length) { $("fwFormErr").textContent = "Nothing changed."; return; }
      body = { op: "edit", id: rule[".id"], rule: diff };
    } else {
      body = { op: "add", rule: Object.fromEntries(Object.entries(vals).filter(([, val]) => val !== "" && val !== "false")), before: form.elements.before.value || null };
    }
    form.querySelector("[type=submit]").disabled = true;
    $("dlg").close();
    await change(body, rule ? "Saving the rule..." : "Adding the rule...");
  });
}

// --- where the router is: shown on a small map; technicians type an address, look it up, or click the spot -------------
function loadLocation(d) {
  const card = $("locCard");
  if (!card) return;
  const has = d.lat != null && d.lon != null;
  const src = d.loc_source === "gps" ? "from the router's GPS" : d.loc_source === "manual" ? "set by hand" : "";
  card.innerHTML = `<div class="row"><h2>Location</h2><span class="spacer"></span>
      ${canWrite() ? `<button class="btn" type="button" id="locEdit">${has ? "Change" : "Set location"}</button>` : ""}</div>
    <p class="${has ? "" : "muted"}">${has ? `${esc(d.location || "")} <span class="mono small muted">${Number(d.lat).toFixed(5)}, ${Number(d.lon).toFixed(5)}</span>
      ${src ? `<span class="small muted">· ${src}</span>` : ""}` : "Not set yet - it won't appear on the map until it is."}</p>
    <div id="locEditor"></div>
    <div class="loc-map" id="locMap"></div>`;
  const map = new GeoMap($("locMap"), { pins: has ? [{ id: d.id, name: d.name, lat: d.lat, lon: d.lon, online: d.online }] : [], fitOnLoad: true });
  $("locEdit")?.addEventListener("click", () => {
    rView.hold = true;   // don't let the page's auto-refresh throw the edit away
    let pick = has ? [d.lat, d.lon] : null;
    $("locEdit").remove();
    $("locEditor").innerHTML = `<div class="loc-edit">
      <label class="field">Address or description (shown on the router page)
        <span class="row"><input id="locAddr" value="${esc(d.location || "")}" maxlength="200" placeholder="e.g. 123 Main St, Wichita, KS - or paste coordinates: 37.6872, -97.3301">
        <button class="btn" type="button" id="locLook" title="Sends only this text to OpenStreetMap's address search">Look up</button></span></label>
      <div id="locHits"></div>
      <div class="row"><label class="field">Latitude <input id="locLat" inputmode="decimal" value="${has ? d.lat : ""}" placeholder="37.68720"></label>
        <label class="field">Longitude <input id="locLon" inputmode="decimal" value="${has ? d.lon : ""}" placeholder="-97.33010"></label></div>
      <p class="small muted">Or click the spot on the map below (zoom in for towns and streets' worth of detail).</p>
      <div class="actions"><button class="btn primary" type="button" id="locSave">Save location</button>
        ${has ? `<button class="btn danger" type="button" id="locClear">Remove</button>` : ""}
        <button class="btn" type="button" id="locCancel">Cancel</button><span class="status" id="locStatus"></span></div></div>`;
    const setPick = (lat, lon, zoom) => {
      pick = [lat, lon]; $("locLat").value = lat; $("locLon").value = lon; map.setPick(lat, lon);
      if (zoom) { const [x, y] = map.project(lat, lon); map.fitBox(x - 0.05, y - 0.05, x + 0.05, y + 0.05, 600); }
    };
    map.opts.onPick = (lat, lon) => setPick(lat, lon, false);
    if (pick) map.setPick(...pick);
    const typed = () => { const lat = parseFloat($("locLat").value), lon = parseFloat($("locLon").value); if (!Number.isNaN(lat) && !Number.isNaN(lon)) setPick(lat, lon, true); };
    $("locLat").addEventListener("change", typed); $("locLon").addEventListener("change", typed);
    const say = (t, k) => { $("locStatus").textContent = t; $("locStatus").className = `status ${k || ""}`; };
    // "39.21029769702689, -96.48699887138372" (Google Maps' copy format) pasted into the address, latitude or longitude box
    const coords = (s) => {
      const m = String(s || "").trim().match(/^\(?\s*(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)\s*\)?$/);
      if (!m) return null;
      const lat = Number(m[1]), lon = Number(m[2]);
      return Math.abs(lat) <= 90 && Math.abs(lon) <= 180 ? [Number(lat.toFixed(6)), Number(lon.toFixed(6))] : null;
    };
    ["locAddr", "locLat", "locLon"].forEach((id) => $(id).addEventListener("paste", (e) => {
      const c = coords(e.clipboardData?.getData("text"));
      if (!c) return;
      e.preventDefault();
      setPick(c[0], c[1], true);
      $("locHits").innerHTML = "";
      say(id === "locAddr" ? "Coordinates filled in - add an address or description above if you like." : "Coordinates filled in.", "ok");
    }));
    $("locLook").addEventListener("click", async () => {
      const c = coords($("locAddr").value);
      if (c) { setPick(c[0], c[1], true); $("locAddr").value = ""; say("Coordinates filled in - add an address or description above if you like.", "ok"); return; }
      say("Looking up…");
      try {
        const r = await post("/api/geocode", { q: $("locAddr").value });
        say(r.results.length ? "" : "Nothing found - try a simpler address, or click the map.", r.results.length ? "" : "err");
        $("locHits").innerHTML = r.results.map((x, i) => `<button type="button" class="loc-hit" data-i="${i}">${esc(x.label)}</button>`).join("");
        $("locHits").querySelectorAll(".loc-hit").forEach((b) => b.addEventListener("click", () => {
          const x = r.results[Number(b.dataset.i)];
          setPick(Number(x.lat.toFixed(6)), Number(x.lon.toFixed(6)), true);
          $("locHits").innerHTML = "";
        }));
      } catch (e) { say(e.message, "err"); }
    });
    const done = () => { rView.hold = false; router(d.id); };
    $("locCancel").addEventListener("click", done);
    $("locSave").addEventListener("click", async () => {
      try { await post(`/api/devices/${d.id}/location`, { lat: $("locLat").value, lon: $("locLon").value, address: $("locAddr").value }); done(); }
      catch (e) { say(e.message, "err"); }
    });
    $("locClear")?.addEventListener("click", async (e) => {
      if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to remove"; return; }
      await post(`/api/devices/${d.id}/location`, { clear: true }); done();
    });
  });
}

// --- the Map tab of the Site map: every router where it is ---------------------------------------------------------
function geoTab(rows, body) {
  const placed = rows.filter((d) => d.lat != null), missing = rows.filter((d) => d.lat == null);
  const spots = new Map();
  for (const d of placed) { const k = `${d.lat},${d.lon}`; spots.set(k, [...(spots.get(k) || []), d]); }
  const dupes = [...spots.values()].filter((g) => g.length > 1);
  body.innerHTML = `<div class="card geo-card"><div class="geo-wrap" id="geoMap"></div>
      <div class="row small muted geo-legend"><span><span class="dot on"></span>Online</span><span><span class="dot off"></span>Offline (or a group with one offline)</span>
        <span>Numbers are groups of routers - click one to zoom in (or list them, if they're in the same spot).</span><span class="spacer"></span><span>${placed.length} of ${rows.length} routers placed</span></div></div>
    ${dupes.length ? `<div class="card"><h2>Routers sharing a location (${dupes.reduce((n, g) => n + g.length, 0)})</h2>
      <p class="small muted">These routers are set to exactly the same spot, so they show as one group on the map. If one is wrong, open it and use
        <b>Set location</b>.</p>
      ${dupes.map((g) => `<div class="geo-dupe"><span class="small muted">${esc(g[0].location || `${g[0].lat.toFixed(4)}, ${g[0].lon.toFixed(4)}`)}</span>
        <div class="geo-missing">${g.map((d) => `<a href="#router/${d.id}" data-dev="${d.id}"><span class="dot ${d.online ? "on" : "off"}"></span>${esc(d.name)}<span class="small muted"> · ${esc(d.org || "")}</span></a>`).join("")}</div></div>`).join("")}</div>` : ""}
    ${missing.length ? `<div class="card"><h2>No location yet (${missing.length})</h2><p class="small muted">Open a router and use <b>Set location</b>
      (type an address, look it up, or click the spot on the map). Routers with GPS place themselves.</p>
      <div class="geo-missing">${missing.map((d) => `<a href="#router/${d.id}" data-dev="${d.id}"><span class="dot ${d.online ? "on" : "off"}"></span>${esc(d.name)}<span class="small muted"> · ${esc(d.org || "")}</span></a>`).join("")}</div></div>` : ""}`;
  new GeoMap($("geoMap"), { pins: placed.map((d) => ({ id: d.id, name: d.name, lat: d.lat, lon: d.lon, online: d.online, sub: [d.org, d.site].filter(Boolean).join(" · ") })),
                           onSelect: (p) => go("router", p.id) });
  body.querySelectorAll("[data-dev]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); go("router", a.dataset.dev); }));
}

// --- site map (like UniFi's Site Manager): every router with its WAN address and the LAN networks behind it -------------
const sitesView = { org: "", q: "", tab: "map" };

function cidrRange(c) {   // "192.168.1.0/24" -> [first, last] as numbers
  const [ip, bits] = c.split("/"), n = ip.split(".").reduce((a, o) => a * 256 + Number(o), 0), size = 2 ** (32 - Number(bits));
  return [n - (n % size), n - (n % size) + size - 1];
}

async function sites() {
  const rows = await api("/api/sites");
  // networks that overlap another router of the same client can't be joined site-to-site (SD-WAN) without renumbering
  const flat = rows.flatMap((d) => d.networks.map((n) => ({ d, n, r: cidrRange(n.network) })));
  for (const a of flat) {
    a.n.clash = flat.filter((b) => b.d.id !== a.d.id && b.d.org_id === a.d.org_id && b.r[0] <= a.r[1] && a.r[0] <= b.r[1]).map((b) => b.d.name);
  }
  const orgs = [...new Map(rows.map((d) => [d.org_id, d.org || "Unassigned"])).entries()];
  const clashes = flat.filter((x) => x.n.clash.length).length;
  $("main").innerHTML = `<h1>Site map</h1>
    <div class="tabs" role="tablist">${[["map", "Map"], ["sites", "Networks"]].map(([k, l]) =>
      `<button type="button" role="tab" data-smtab="${k}" class="${sitesView.tab === k ? "active" : ""}">${l}</button>`).join("")}</div>
    <div class="row sm-filters"><input id="smQ" type="search" placeholder="Search routers, networks or subnets" value="${esc(sitesView.q)}">
      ${orgs.length > 1 ? `<select id="smOrg"><option value="">All clients</option>${orgs.map(([id, n]) => `<option value="${id}">${esc(n)}</option>`).join("")}</select>` : ""}
      <span class="spacer"></span><span class="small muted">${rows.length} routers · ${flat.length} networks${clashes ? ` · <span class="status warn">${clashes} overlapping</span>` : ""}</span></div>
    <div id="smBody"></div>`;
  if ($("smOrg")) $("smOrg").value = sitesView.org;
  const draw = () => {
    const q = sitesView.q.toLowerCase();
    const shown = rows.filter((d) => (!sitesView.org || String(d.org_id) === sitesView.org) &&
      (!q || [d.name, d.wan_ip, d.site, d.org].concat(d.networks.flatMap((n) => [n.name, n.network])).some((v) => (v || "").toLowerCase().includes(q))));
    if (sitesView.tab === "map") return geoTab(shown, $("smBody"));
    const groups = new Map();
    shown.forEach((d) => { if (!groups.has(d.org_id)) groups.set(d.org_id, []); groups.get(d.org_id).push(d); });
    $("smBody").innerHTML = shown.length ? [...groups.values()].map((list) => `<section class="sm-org"><h2>${esc(list[0].org || "Unassigned")}</h2><div class="sm-tree">
      ${list.map((d) => `<div class="sm-row">
        <a class="sm-dev" href="#router/${d.id}" data-dev="${d.id}"><span class="dot ${d.online ? "on" : "off"}"></span>${thumbImg(d, "thumb-xs")}
          <span><b>${esc(d.name)}</b><span class="mono small muted">${esc(d.wan_ip || d.public_ip || "—")}</span>
          ${d.vpn ? `<span class="small vpn-tag">VPN ${d.vpn_hub ? "hub" : "spoke"} · ${esc(d.vpn)}</span>` : ""}</span></a>
        <div class="sm-nets">${d.networks.length ? d.networks.map((n) => `<div class="sm-net ${n.clash.length ? "clash" : ""}" ${n.clash.length ? `title="Overlaps ${esc(n.clash.join(", "))}"` : ""}>
            <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="1.5" y="2.5" width="13" height="9" rx="1.5"/><path d="M5 14h6M8 11.5V14"/></svg>
            <span><b>${esc(n.name)}</b><span class="mono small muted">${esc(n.network)}</span>${n.clash.length ? `<span class="small status warn">Overlaps ${esc(n.clash.join(", "))}</span>` : ""}</span></div>`).join("")
          : `<div class="sm-net empty small muted">No networks reported yet</div>`}</div></div>`).join("")}</div></section>`).join("")
      : `<p class="muted">No routers match.</p>`;
    document.querySelectorAll("[data-dev]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); go("router", a.dataset.dev); }));
  };
  document.querySelectorAll("[data-smtab]").forEach((b) => b.addEventListener("click", () => { sitesView.tab = b.dataset.smtab; sites(); }));
  $("smQ").addEventListener("input", (e) => { sitesView.q = e.target.value; draw(); });
  $("smOrg")?.addEventListener("change", (e) => { sitesView.org = e.target.value; draw(); });
  draw();
}
// --- subnets in use: every LAN subnet per client, with overlaps and reused ranges flagged ---------------------------------
const subnetsView = { org: "", q: "", problems: false };
const ipNum = (ip) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);

// --- Alerts: problems TikManager noticed, sent as ConnectWise tickets / Teams messages (alerts.py) -------------------
let alertTab = "active";
async function alertsPage() {
  const a = await api("/api/alerts");
  const st = a.settings;
  const where = (r) => r.device_id ? `<a href="#router/${r.device_id}" data-dev="${r.device_id}">${esc(r.device || "router")}</a>${r.org ? ` <span class="muted small">· ${esc(r.org)}</span>` : ""}` : `<span class="muted">TikManager</span>`;
  const stands = (r) => (r.places || []).map((p) => `<div class="small muted">${r.places.length > 1 ? `${esc(p.name)}: ` : ""}${esc(p.text)}${p.link ? ` <a class="nowrap" href="${esc(p.link)}">Show in 3D</a>` : ""}</div>`).join("");
  const sent = (r) => [r.cw_ticket ? `<span class="pill">Ticket #${esc(r.cw_ticket)}</span>` : "", r.cw_note ? `<span class="small status warn">${esc(r.cw_note)}</span>` : "",
    r.teams_note ? `<span class="small status warn">${esc(r.teams_note)}</span>` : ""].filter(Boolean).join(" ");
  const row = (r) => `<tr><td class="nowrap small">${when(r.opened_at)}</td><td>${esc(r.title)}<div class="small muted">${esc((r.detail || "").slice(0, 180))}</div></td>
    <td class="small">${where(r)}${stands(r)}</td><td class="small">${r.resolved_at ? `resolved after ${Math.max(1, Math.round((r.resolved_at - r.opened_at) / 60))} min` : `<b>open</b> ${ago(r.opened_at)}`}</td><td>${sent(r)}</td></tr>`;
  const channels = [st.cw.on ? "ConnectWise tickets" : "", st.teams.on ? "Teams" : "", st.email.on ? "email" : ""].filter(Boolean);
  $("main").innerHTML = `<h1>Alerts</h1>
    <p class="muted">Problems TikManager notices, ${channels.length ? `sent as ${channels.join(" and ")}` : "<b>not sent anywhere yet</b> - set up ConnectWise or Teams below"} -
      opened when a problem starts and closed when it clears.</p>
    <div class="tabs" role="tablist">${[["active", "Active"]].concat(a.can_edit ? [["settings", "Settings"]] : []).map(([k, l]) =>
      `<button type="button" role="tab" data-altab="${k}" class="${k === (a.can_edit ? alertTab : "active") ? "active" : ""}">${l}</button>`).join("")}</div>
    <div id="alActiveTab"><div class="card"><h2>Open (${a.open.length})</h2>${a.open.length ? `<div class="table-wrap"><table><thead><tr><th>Since</th><th>Problem</th><th>Where</th><th>Status</th><th>Sent</th></tr></thead>
      <tbody>${a.open.map(row).join("")}</tbody></table></div>` : `<p class="muted">Nothing's wrong right now.</p>`}</div>
    <div class="card"><h2>Resolved in the last 7 days (${a.recent.length})</h2>${a.recent.length ? `<div class="table-wrap"><table><thead><tr><th>Started</th><th>Problem</th><th>Where</th><th>Status</th><th>Sent</th></tr></thead>
      <tbody>${a.recent.map(row).join("")}</tbody></table></div>` : `<p class="muted">None.</p>`}</div></div>
    ${a.can_edit ? `<div id="alSettingsTab"><div class="card" id="alSettings"><h2>Settings</h2>
      <h3 class="al-h">What to alert on</h3>
      <p class="small muted">Tick which channels each event should go to. An event with none ticked is off. Set up each channel's details below.</p>
      <div class="table-wrap"><table class="al-table"><thead><tr><th>Event</th><th>CW&nbsp;Ticket</th><th>Email</th><th>Teams</th></tr>
        <tr class="al-allrow"><th class="small muted">All events →</th>
          <th class="al-c"><input type="checkbox" data-all="cw" title="Tick or untick every event for ConnectWise tickets"></th>
          <th class="al-c"><input type="checkbox" data-all="email" title="Tick or untick every event for email"></th>
          <th class="al-c"><input type="checkbox" data-all="teams" title="Tick or untick every event for Teams"></th></tr></thead><tbody>${Object.entries(a.kinds).map(([k, m]) => `<tr>
        <td>${esc(m.label)}${m.threshold ? ` <span class="small muted">- ${m.threshold === "minutes" ? "after" : "above"} <input type="number" class="al-th" data-th="${k}" value="${esc(st.kinds[k][m.threshold])}" min="1" max="${{ percent: 100, celsius: 120 }[m.threshold] || 1440}"> ${{ percent: "%", celsius: "°C" }[m.threshold] || "min"}</span>` : ""}</td>
        <td class="al-c"><input type="checkbox" data-ch="cw" data-kind="${k}" ${st.kinds[k].cw ? "checked" : ""} aria-label="ConnectWise ticket for ${esc(m.label)}"></td>
        <td class="al-c"><input type="checkbox" data-ch="email" data-kind="${k}" ${st.kinds[k].email ? "checked" : ""} aria-label="Email for ${esc(m.label)}"></td>
        <td class="al-c"><input type="checkbox" data-ch="teams" data-kind="${k}" ${st.kinds[k].teams ? "checked" : ""} aria-label="Teams for ${esc(m.label)}"></td></tr>`).join("")}</tbody></table></div>
      <h3 class="al-h">ConnectWise ticket settings</h3>
      ${a.cw_ready ? `<div class="grid2" id="alCwFields"><p class="small muted">Loading boards…</p></div>
        <p class="small muted">A ticket always goes to the ConnectWise company its router's client is linked to (set that link on the <a href="#clients">Clients</a> page).
          The <b>default company</b> below is only a fallback - used when a router's client isn't linked to a ConnectWise company yet, and for TikManager /
          server-wide alerts that aren't about one particular router. The ConnectWise API member's security role needs <b>Service Desk &gt; Service Tickets: Add, Edit, Inquire</b>,
          <b>Service Desk &gt; Close Service Tickets: Edit, Inquire</b> (to close a ticket when the problem clears), <b>System &gt; Table Setup: Inquire</b>
          (for the board / status / priority lists) and <b>Companies &gt; Company Maintenance: Inquire</b>. Set each Inquire to All. Full list in the README.</p>`
        : `<p class="small muted">Connect ConnectWise PSA on Admin > Integrations first.</p>`}
      <h3 class="al-h">Email</h3>
      ${a.mail_ready ? `<label class="field">Send alert emails to <input id="alEmailTo" value="${esc(st.email.to || "")}" placeholder="noc@example.com, alan@example.com" spellcheck="false"></label>`
        : `<p class="small muted">Set up email on Admin > Integrations > Email first.</p>`}
      <h3 class="al-h">Microsoft Teams</h3>
      <label class="field">Workflow webhook URL ${a.teams_ready ? `<span class="small status ok">saved - leave blank to keep it</span>` : ""}
        <input id="alTeamsUrl" type="password" autocomplete="off" placeholder="https://...logic.azure.com/... or ...powerplatform.com/..."></label>
      <p class="small muted">In Teams: the channel's <b>...</b> > <b>Workflows</b> > <b>Post to a channel when a webhook request is received</b>, then paste the URL it gives you.</p>
      <div class="actions"><button class="btn primary" type="button" id="alSave">Save</button>
        ${a.cw_ready ? `<button class="btn" type="button" data-test="cw">Send a test ticket</button>` : ""}
        <button class="btn" type="button" data-test="teams" ${a.teams_ready ? "" : "disabled"}>Send a test to Teams</button>
        ${a.mail_ready ? `<button class="btn" type="button" data-test="email">Send a test email</button>` : ""}<span class="status" id="alStatus"></span></div></div>` : ""}
    ${a.can_edit ? `<div class="card" id="whCard"><h2>Webhooks</h2><p class="muted small">Loading…</p></div></div>` : ""}`;
  $("main").querySelectorAll("[data-dev]").forEach((x) => x.addEventListener("click", (e) => { e.preventDefault(); go("router", x.dataset.dev); }));
  const showAlTab = () => {
    const t = a.can_edit ? alertTab : "active";
    if ($("alActiveTab")) $("alActiveTab").hidden = t !== "active";
    if ($("alSettingsTab")) $("alSettingsTab").hidden = t !== "settings";
    document.querySelectorAll("[data-altab]").forEach((b) => b.classList.toggle("active", b.dataset.altab === t));
  };
  document.querySelectorAll("[data-altab]").forEach((b) => b.addEventListener("click", () => { alertTab = b.dataset.altab; showAlTab(); }));
  showAlTab();
  if (!a.can_edit) return;
  const status = (m, c = "") => { $("alStatus").textContent = m; $("alStatus").className = `status ${c}`; };
  const cwFields = async (board) => {
    if (!$("alCwFields")) return;
    try {
      const o = await api(`/api/admin/alerts/cw-options?board=${board || ""}`);
      const sel = (id, list, cur, blank) => `<select id="${id}">${blank ? `<option value="">${blank}</option>` : ""}${list.map((x) => `<option value="${x.id}" ${String(x.id) === String(cur) ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select>`;
      $("alCwFields").innerHTML = `<label class="field">Board ${sel("alBoard", o.boards, board, "pick a board")}</label>
        <label class="field">Default company <span class="small muted">(fallback - see note below)</span> ${sel("alCompany", o.companies, st.cw.company_id, "none (only use the router's linked company)")}</label>
        <label class="field">Status for new tickets ${sel("alStatusNew", o.statuses.filter((x) => !x.closed), st.cw.status_id, "board default")}</label>
        <label class="field">Status when it clears ${sel("alStatusClosed", o.statuses.filter((x) => x.closed), st.cw.closed_status_id, "leave open (add a note only)")}</label>
        <label class="field">Priority ${sel("alPriority", o.priorities, st.cw.priority_id, "board default")}</label>`;
      $("alBoard").addEventListener("change", () => { st.cw.board_id = $("alBoard").value; cwFields($("alBoard").value); });
    } catch (e) { $("alCwFields").innerHTML = `<p class="status err small">${esc(e.message)}</p>`; }
  };
  cwFields(st.cw.board_id);
  const syncAll = () => document.querySelectorAll("[data-all]").forEach((m) => {   // the column's "all" box reflects its events
    const boxes = [...document.querySelectorAll(`[data-ch="${m.dataset.all}"]`)];
    const on = boxes.filter((c) => c.checked).length;
    m.checked = on > 0 && on === boxes.length;
    m.indeterminate = on > 0 && on < boxes.length;
  });
  document.querySelectorAll("[data-all]").forEach((m) => m.addEventListener("change", () => {
    document.querySelectorAll(`[data-ch="${m.dataset.all}"]`).forEach((c) => { c.checked = m.checked; });
    m.indeterminate = false;
  }));
  document.querySelectorAll("[data-ch]").forEach((c) => c.addEventListener("change", syncAll));
  syncAll();
  $("alSave").addEventListener("click", async () => {
    const kinds = {};
    $("main").querySelectorAll("[data-ch]").forEach((c) => { const k = c.dataset.kind; (kinds[k] = kinds[k] || {})[c.dataset.ch] = c.checked; });
    $("main").querySelectorAll("[data-th]").forEach((i) => { const k = i.dataset.th; (kinds[k] = kinds[k] || {})[a.kinds[k].threshold] = i.value; });
    const body = { kinds };
    if ($("alEmailTo")) body.email = { to: $("alEmailTo").value };
    if ($("alTeamsUrl").value.trim()) body.teams_webhook = $("alTeamsUrl").value.trim();
    if ($("alBoard")) body.cw = { board_id: $("alBoard").value, company_id: $("alCompany")?.value, status_id: $("alStatusNew")?.value,
      closed_status_id: $("alStatusClosed")?.value, priority_id: $("alPriority")?.value };
    try { await post("/api/admin/alerts/settings", body); await alertsPage(); $("alStatus").textContent = "Saved."; $("alStatus").className = "status ok"; }
    catch (e) { status(e.message, "err"); }
  });
  $("main").querySelectorAll("[data-test]").forEach((b) => b.addEventListener("click", async () => {
    status("Sending…");
    try { status((await post("/api/admin/alerts/test", { channel: b.dataset.test })).detail, "ok"); } catch (e) { status(e.message, "err"); }
  }));
  if ($("whCard")) webhooksCard();
}

// Alerts page: webhooks to Slack, Discord, ntfy, JSON or a custom endpoint (webhooks.py)
async function webhooksCard() {
  const x = await api("/api/admin/webhooks");
  if (!$("whCard")) return;
  $("whCard").innerHTML = `<div class="row"><h2>Webhooks</h2><span class="spacer"></span><button class="btn" type="button" id="whAdd">Add webhook</button></div>
    <p class="small muted">Each alert - when it opens and when it clears - to Slack, Discord, Telegram, ntfy (push to your phone), TikManager JSON or any HTTPS endpoint in your own format
      (an SMS gateway, a ticket system ...). Only https:// to internet addresses.</p>
    ${x.hooks.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Format</th><th>Sends to</th><th>Alerts</th><th>Last</th><th></th></tr></thead><tbody>
      ${x.hooks.map((h) => `<tr><td>${esc(h.name)}${h.on ? "" : ` <span class="pill">off</span>`}</td><td>${esc(x.formats[h.format] || h.format)}</td><td class="mono small">${esc(h.host)}</td>
        <td class="small">${h.kinds.length ? h.kinds.map((k) => esc((x.kinds[k] || k).split(" (")[0])).join(", ") : "all"}</td>
        <td class="small">${h.last ? `<span class="status ${h.last.ok ? "ok" : "err"}">${esc(h.last.msg)}</span> <span class="muted">${ago(h.last.at)}</span>` : `<span class="muted">—</span>`}</td>
        <td class="nowrap"><button class="btn" type="button" data-whtest="${h.id}">Test</button> <button class="btn" type="button" data-whedit="${h.id}">Edit</button></td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted small">No webhooks yet.</p>`}<p class="status small" id="whStatus"></p>`;
  const say = (m, ok) => { $("whStatus").textContent = m; $("whStatus").className = `status small ${ok ? "ok" : "err"}`; };
  $("whAdd").addEventListener("click", () => webhookDialog(x, null));
  $("whCard").querySelectorAll("[data-whedit]").forEach((b) => b.addEventListener("click", () => webhookDialog(x, x.hooks.find((h) => h.id === b.dataset.whedit))));
  $("whCard").querySelectorAll("[data-whtest]").forEach((b) => b.addEventListener("click", async () => {
    say("Sending…", true);
    try { say((await post("/api/admin/alerts/test", { channel: `webhook:${b.dataset.whtest}` })).detail, true); } catch (e) { say(e.message); }
    webhooksCard();
  }));
}
function webhookDialog(x, h) {
  const v = h || { name: "", format: "slack", on: true, kinds: [], method: "POST", body: "", content_type: "application/json", header_names: [] };
  dialog(`<h2>${h ? "Edit" : "Add"} webhook</h2>
    <div class="grid2"><label class="field">Name <input id="whName" value="${esc(v.name)}" maxlength="60"></label>
      <label class="field">Format <select id="whFmt">${Object.entries(x.formats).map(([k, l]) => `<option value="${k}" ${v.format === k ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label></div>
    <label class="field" id="whUrlRow">URL ${h ? `<span class="small muted">(saved for ${esc(h.host)} - leave blank to keep)</span>` : ""}<input id="whUrl" type="password" autocomplete="off" placeholder="https://..."></label>
    <div id="whTelegram" class="hidden">
      <label class="field">Bot token ${h && v.format === "telegram" ? `<span class="small muted">(saved - leave blank to keep)</span>` : ""}<input id="whTgToken" type="password" autocomplete="off" placeholder="123456789:AA... from @BotFather"></label>
      <label class="field">Chat id <input id="whTgChat" value="${esc(v.chat || "")}" placeholder="e.g. 123456789, or -1001234567890 for a group / channel"></label>
      <p class="small muted">Create a bot with <b>@BotFather</b> for the token. Message the bot once, then open <span class="mono">https://api.telegram.org/bot&lt;token&gt;/getUpdates</span> and copy <span class="mono">chat.id</span>. For a group add the bot (its id is negative); for a channel add it as an admin.</p></div>
    <p class="small muted wh-help" id="whHelp"></p>
    <div id="whCustom"><div class="grid2"><label class="field">Method <select id="whMethod">${["POST", "PUT", "GET"].map((m) => `<option ${v.method === m ? "selected" : ""}>${m}</option>`).join("")}</select></label>
      <label class="field">Content type <input id="whCtype" value="${esc(v.content_type || "application/json")}"></label></div>
      <label class="field">Body <textarea id="whBody" rows="4" spellcheck="false" placeholder='{"to": ["+15551234567"], "text": "{{summary}}"}'>${esc(v.body || "")}</textarea></label>
      <p class="small muted">Placeholders (also in the URL): ${x.placeholders.map((p) => `<span class="mono">{{${p}}}</span>`).join(" ")} - escaped for JSON when the content type is JSON.</p>
      <label class="field">Headers, one "Name: value" per line ${v.header_names.length ? `<span class="small muted">(saved: ${esc(v.header_names.join(", "))} - "Name:" alone keeps a saved value)</span>` : ""}
        <textarea id="whHeaders" rows="2" spellcheck="false">${esc(v.header_names.map((n) => `${n}:`).join("\n"))}</textarea></label></div>
    <label class="field" id="whSecRow">Signing secret (optional) ${v.has_secret ? `<span class="small muted">(saved - leave blank to keep, or <label class="chk"><input type="checkbox" id="whSecClear"> remove</label>)</span>` : ""}
      <input id="whSecret" type="password" autocomplete="off" placeholder="adds X-TikManager-Signature: sha256=HMAC(timestamp.body)"></label>
    <label class="field">Which alerts (none ticked = all)<div class="wh-kinds">${Object.entries(x.kinds).map(([k, l]) => `<label class="chk"><input type="checkbox" data-whk="${k}" ${v.kinds.includes(k) ? "checked" : ""}> ${esc(l.split(" (")[0])}</label>`).join("")}</div></label>
    <label class="chk"><input type="checkbox" id="whOn" ${v.on ? "checked" : ""}> On</label>
    <div class="actions">${h ? `<button class="btn danger" type="button" id="whDel">Delete</button>` : ""}<span class="spacer"></span><span class="status" id="whDlgStatus"></span>
      <button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="button" id="whSave">Save</button></div>`);
  $("dlg").classList.add("wide");
  const help = { slack: "Slack: an app's Incoming Webhook URL (api.slack.com > Your apps > Incoming Webhooks).", discord: "Discord: channel settings > Integrations > Webhooks > Copy Webhook URL.",
    ntfy: "ntfy: the topic URL, e.g. https://ntfy.sh/your-secret-topic (install the ntfy app and subscribe to the same topic). For a protected topic add an Authorization header.",
    json: "TikManager JSON: {event (alert.opened / alert.resolved / test), status, kind, title, detail, router, router_id, client, link, time, source}.", custom: "Your own method, headers and body." };
  const mode = () => { const f = $("whFmt").value; $("whHelp").textContent = help[f] || "";
    $("whCustom").classList.toggle("hidden", f !== "custom"); $("whTelegram").classList.toggle("hidden", f !== "telegram");
    $("whUrlRow").classList.toggle("hidden", f === "telegram"); $("whSecRow").classList.toggle("hidden", f === "telegram"); };
  $("whFmt").addEventListener("change", mode); mode();
  $("whSave").addEventListener("click", async () => {
    const b = { id: h ? h.id : "", name: $("whName").value, format: $("whFmt").value, url: $("whUrl").value, on: $("whOn").checked,
      kinds: [...document.querySelectorAll("[data-whk]:checked")].map((c) => c.dataset.whk), secret: $("whSecret").value, secret_clear: $("whSecClear")?.checked || false };
    if (b.format === "custom") Object.assign(b, { method: $("whMethod").value, content_type: $("whCtype").value, body: $("whBody").value, headers: $("whHeaders").value });
    else if (b.format === "telegram") Object.assign(b, { tg_token: $("whTgToken").value, tg_chat: $("whTgChat").value });
    else if (h) b.headers = v.header_names.map((n) => `${n}:`).join("\n");
    try { await post("/api/admin/webhooks", b); $("dlg").close(); webhooksCard(); }
    catch (e) { $("whDlgStatus").textContent = e.message; $("whDlgStatus").className = "status err"; }
  });
  $("whDel")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    await post("/api/admin/webhooks/delete", { id: h.id }); $("dlg").close(); webhooksCard();
  });
}

// --- Ports: port diagram, VLAN grids / port table, port + VLAN changes tested with automatic undo (ports.py) -----------
const ptView = { vlans: true, diagram: true, devices: true, sel: new Set(), q: "", status: "", native: "", tick: 0, vcollapsed: new Set() };
// Short tile label: the port number. Prefer trailing digits (ether5, sfp-sfpplus2), but fall back to the first digit
// run so renamed ports with a text suffix (ether1-gateway, sfp1-slave-local) still show "1" instead of the whole name.
const ptNum = (n) => (n.match(/(\d+)(?:-\d+)?$/) || n.match(/(\d+)/) || [, n])[1];
function ptLayout(ports) {   // UniFi-style: odd ports on top, even below; SFP ports as their own block
  const split = (list) => list.length > 6 ? [list.filter((_, i) => i % 2 === 0), list.filter((_, i) => i % 2 === 1)] : [list, []];
  return [split(ports.filter((p) => !p.sfp)), split(ports.filter((p) => p.sfp))];
}
function ptGrid(ports, cell, labels) {
  const block = ([top, bottom]) => !top.length ? "" : `<div class="pt-block">
    ${labels ? `<div class="pt-row pt-labels">${top.map((p) => `<span title="${esc(labels(p))}">${esc(labels(p))}</span>`).join("")}</div>` : ""}
    <div class="pt-row">${top.map(cell).join("")}</div>${bottom.length ? `<div class="pt-row">${bottom.map(cell).join("")}${"<span class=\"pt-gap\"></span>".repeat(top.length - bottom.length)}</div>` : ""}
    ${labels && bottom.length ? `<div class="pt-row pt-labels">${bottom.map((p) => `<span title="${esc(labels(p))}">${esc(labels(p))}</span>`).join("")}</div>` : ""}</div>`;
  return `<div class="pt-face">${ptLayout(ports).map(block).join("")}</div>`;
}
const ptDevice = (p) => p.neighbor || (p.devices[0] && (p.devices[0].name || p.devices[0].ip || p.devices[0].mac.slice(-5))) || "";
async function portsTab(d) {
  const token = ++ptView.tick;
  let v;
  try { v = await api(`/api/devices/${d.id}/ports`); } catch (e) { if ($("ptRoot")) $("ptRoot").innerHTML = `<div class="card"><h2>Ports</h2><p class="status err">${esc(e.message)}</p></div>`; return; }
  if (!$("ptRoot") || token !== ptView.tick) return;
  const byName = Object.fromEntries(v.ports.map((p) => [p.name, p]));
  [...ptView.sel].forEach((n) => { if (!byName[n]) ptView.sel.delete(n); });
  const sel = () => v.ports.filter((p) => ptView.sel.has(p.name));
  const vname = (id) => { const x = v.vlans.find((y) => y.id === id); return x && x.name ? `${x.name} (${id})` : `VLAN ${id}`; };
  const tip = (p) => [p.name, p.comment, p.disabled ? "disabled" : p.running ? p.rate || "up" : "no link", p.poe ? `PoE ${p.poe}${p.poe_watts ? ` ${p.poe_watts}` : ""}` : "",
    p.pvid ? `native ${vname(p.pvid)}` : "", p.tagged.length ? `tagged ${p.tagged.join(", ")}` : "", p.mgmt ? "TikManager's way in" : "", ...p.devices.slice(0, 3).map((x) => x.name || x.ip || x.mac)].filter(Boolean).join("\n");
  const cell = (inner, cls) => (p) => `<button type="button" class="pt ${cls(p)} ${ptView.sel.has(p.name) ? "sel" : ""}" data-pt="${esc(p.name)}" title="${esc(tip(p))}">${inner(p)}</button>`;
  const faceCls = (p) => p.disabled ? "pt-off" : !p.running ? "pt-down" : `pt-${(p.speed || "1g").replace(".", "")}`;
  const face = cell((p) => `<span class="pt-n">${esc(ptNum(p.name))}</span>${p.poe_status === "powered-on" ? `<i class="pt-poe" aria-hidden="true">⚡</i>` : ""}${p.uplink ? `<i class="pt-up" aria-hidden="true">↑</i>` : ""}`, faceCls);
  const native = cell((p) => `<span class="pt-n">${p.pvid ?? "–"}</span>`, (p) => p.bridge ? "pt-native" : "pt-none");
  const vgrid = (vl) => cell((p) => `<span class="pt-n">${esc(ptNum(p.name))}</span>`, (p) => !p.bridge || p.bridge !== vl.bridge ? "pt-none" : p.pvid === vl.id ? "pt-nat" : p.tagged.includes(vl.id) ? "pt-tag" : "pt-blk");
  const vq = ptView.q.toLowerCase();
  const shownV = v.vlans.filter((x) => !vq || `${x.id} ${x.name} ${x.subnet}`.toLowerCase().includes(vq));
  const rows = v.ports.filter((p) => (!ptView.status || (ptView.status === "up" ? p.running && !p.disabled : !p.running || p.disabled)) && (!ptView.native || String(p.pvid) === ptView.native));
  const secs = v.pending ? v.pending.seconds : 0;
  $("ptRoot").innerHTML = `
    ${v.pending ? `<div class="card pt-pending"><div class="row"><b>Testing port / VLAN changes</b><span class="spacer"></span><span id="ptCount" class="mono">${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}</span></div>
      <p class="small">The router undoes them by itself when the timer runs out - press <b>Keep</b> once everything still works. ${v.pending.by ? `By ${esc(v.pending.by)}.` : ""}</p>
      <ul class="small mono pt-changes">${v.pending.changes.map((c) => `<li>${esc(c)}</li>`).join("")}</ul>
      <div class="actions"><button class="btn primary" type="button" id="ptKeep">Keep</button><button class="btn" type="button" id="ptUndo">Undo now</button><span class="status" id="ptPStatus"></span></div></div>` : ""}
    ${v.switch_chip ? `<div class="card"><p class="status warn">This router's VLANs are set up on the switch chip (older CRS1xx/2xx style) - shown here read-only; TikManager changes bridge VLAN filtering only.</p></div>` : ""}
    ${v.bridges.filter((b) => !b.filtering && v.ports.some((p) => p.bridge === b.name)).map((b) => `<div class="card ab-warn"><b>VLAN filtering is off on ${esc(b.name)}</b> - its ports pass every VLAN;
      the native / tagged settings below are only enforced once it's on. Turn it on in the VLANs card below when the ports are set up.</div>`).join("")}
    <div class="card"><div class="row"><h2>Ports</h2><span class="spacer"></span>
      <label class="chk"><input type="checkbox" data-ptopt="diagram" ${ptView.diagram ? "checked" : ""}> Port diagram</label>
      <label class="chk"><input type="checkbox" data-ptopt="devices" ${ptView.devices ? "checked" : ""}> Connected devices</label>
      <label class="chk"><input type="checkbox" data-ptopt="vlans" ${ptView.vlans ? "checked" : ""}> VLANs</label>
      <button class="btn" type="button" id="ptRefresh">Refresh</button></div>
      ${ptView.diagram ? `${ptGrid(v.ports, face, ptView.devices ? ptDevice : null)}
        <div class="pt-legend small"><span><i class="sw2 pt-100m"></i>FE</span><span><i class="sw2 pt-1g"></i>GbE</span><span><i class="sw2 pt-25g"></i>2.5 GbE</span>
          <span><i class="sw2 pt-10g"></i>10 GbE</span><span><i class="sw2 pt-down"></i>No link</span><span><i class="sw2 pt-off"></i>Disabled</span><span>⚡ PoE out</span><span>↑ Uplink</span>
          <span class="muted">Click ports to select them (shift-click: a range)</span></div>` : ""}
      ${ptView.vlans ? `<h3>Native VLAN</h3>${ptGrid(v.ports, native)}
        <div class="row pt-vhead"><h3>VLAN tagging</h3><span class="pt-legend small"><span><i class="sw2 pt-tag"></i>Tagged</span><span><i class="sw2 pt-blk"></i>Blocked</span><span><i class="sw2 pt-nat"></i>Native</span></span>
          <span class="spacer"></span>${shownV.length > 1 ? `<button class="btn small" type="button" id="ptColAll">${shownV.every((x) => ptView.vcollapsed.has(Number(x.id))) ? "Expand all" : "Collapse all"}</button>` : ""}
          <input id="ptQ" type="search" placeholder="Search VLAN ID, name or subnet" value="${esc(ptView.q)}"></div>
        ${shownV.map((x) => `<div class="pt-vlan${ptView.vcollapsed.has(Number(x.id)) ? " collapsed" : ""}">
          <button type="button" class="pt-vtog row small" data-vtog="${x.id}" aria-expanded="${!ptView.vcollapsed.has(Number(x.id))}"><span class="pt-chev" aria-hidden="true">▾</span><b>${esc(x.name || "VLAN")} (${x.id})</b>${x.mgmt ? ` <span class="pill">TikManager's way in</span>` : ""}<span class="spacer"></span>
          <span class="muted">${esc(x.subnet || "")}${x.bridge ? ` · ${esc(x.bridge)}` : ""}</span></button>
          <div class="pt-vgrid">${ptGrid(v.ports, vgrid(x))}</div></div>`).join("") || `<p class="muted small">No VLANs${vq ? " match" : " in the bridge VLAN table yet"}.</p>`}`
      : `<div class="row pt-filters"><select id="ptStatus" aria-label="Status"><option value="">Any status</option><option value="up">In use</option><option value="down">Not connected / disabled</option></select>
          <select id="ptNative" aria-label="Native VLAN"><option value="">Any native VLAN</option>${[...new Set(v.ports.map((p) => p.pvid).filter((x) => x != null))].sort((a, b) => a - b).map((x) => `<option value="${x}">${esc(vname(x))}</option>`).join("")}</select>
          <span class="small muted">${rows.length} of ${v.ports.length} ports</span></div>
        <div class="table-wrap"><table><thead><tr><th><input type="checkbox" id="ptAll" aria-label="Select all shown"></th><th>Port</th><th>Name</th><th>Status</th><th>Connection</th><th>PoE</th><th>Native VLAN</th><th>Tagged VLANs</th><th>HW offload</th></tr></thead><tbody>
        ${rows.map((p) => `<tr class="${ptView.sel.has(p.name) ? "pt-selrow" : ""}"><td><input type="checkbox" data-ptsel="${esc(p.name)}" ${ptView.sel.has(p.name) ? "checked" : ""} aria-label="Select ${esc(p.name)}"></td>
          <td class="mono">${esc(p.name)}${p.uplink ? ` <span class="pill">uplink</span>` : ""}</td><td>${esc(p.comment)}</td>
          <td>${p.disabled ? `<span class="pill">disabled</span>` : p.running ? `<span class="dot on"></span>${esc(p.rate || "up")}` : `<span class="dot off"></span>no link`}</td>
          <td class="small">${esc(ptDevice(p))}${p.devices.length > 1 ? ` <span class="muted">+${p.devices.length - 1}</span>` : ""}</td>
          <td class="small">${p.poe ? `${esc(p.poe)}${p.poe_watts ? ` · ${esc(p.poe_watts)}` : ""}${p.poe_status === "powered-on" && canReboot() && d.online ? ` <button class="linkish small" type="button" data-poecycle="${esc(p.name)}" title="Power-cycle this PoE port — reboots the powered device">⟳ cycle</button>` : ""}` : "—"}</td>
          <td>${p.bridge ? esc(vname(p.pvid)) : `<span class="muted">routed</span>`}</td>
          <td class="small">${p.bridge ? (p.tagged.length ? esc(p.tagged.join(", ")) : `<span class="muted">none</span>`) : ""}</td>
          <td class="small">${p.hw_offload == null ? "" : p.hw_offload ? `<span class="status ok">yes</span>` : `<span class="status warn">no</span>`}</td></tr>`).join("")}</tbody></table></div>`}
    </div>
    <div id="ptEdit"></div>
    <div class="card"><div class="row"><h2>VLANs</h2><span class="spacer"></span>${canWrite() && v.bridges.length ? `<button class="btn" type="button" id="ptAddV">Add VLAN</button>` : ""}</div>
      ${v.vlans.length ? `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Name</th><th>Bridge</th><th>Subnet</th><th>Ports</th><th>Router</th><th></th></tr></thead><tbody>
        ${v.vlans.map((x) => `<tr><td class="mono">${x.id}</td><td>${esc(x.name)}</td><td class="mono small">${esc(x.bridge || "")}</td><td class="mono small">${esc(x.subnet || "")}</td><td>${x.ports}</td>
          <td class="small">${x.l3 ? esc(x.l3) : x.cpu ? "tagged on the bridge" : `<span class="muted">—</span>`}</td>
          <td class="nowrap">${canWrite() && x.rows.length ? `<button class="btn" type="button" data-vren="${x.id}">Rename</button> <button class="btn" type="button" data-vdel="${x.id}">Delete</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
        : `<p class="muted small">No VLANs yet.</p>`}
      <h3>VLAN filtering</h3>${v.bridges.map((b) => `<div class="row small"><span class="mono">${esc(b.name)}</span><span>${b.filtering ? `<span class="status ok">on</span>` : `<span class="status warn">off</span>`}</span>
        ${canWrite() ? `<button class="btn" type="button" data-vfilt="${esc(b.name)}" data-on="${b.filtering ? 0 : 1}">${b.filtering ? "Turn off" : "Turn on"}</button>` : ""}</div>`).join("") || `<p class="muted small">No bridges.</p>`}
      <p class="small muted">Every change is shown as RouterOS commands first, the router is backed up, and the router undoes it by itself after ${v.test_minutes} minutes unless you press Keep -
        so a change that cuts TikManager off puts itself back. The port and VLAN TikManager reaches the router through can't be changed here.</p></div>`;
  // --- selection
  let last = null;
  const pick = (n, shift) => {
    if (shift && last) {
      const names = v.ports.map((p) => p.name), a = names.indexOf(last), b = names.indexOf(n);
      names.slice(Math.min(a, b), Math.max(a, b) + 1).forEach((x) => ptView.sel.add(x));
    } else ptView.sel.has(n) ? ptView.sel.delete(n) : ptView.sel.add(n);
    last = n;
    redrawSel();
  };
  const redrawSel = () => {
    document.querySelectorAll("#ptRoot [data-pt]").forEach((b) => b.classList.toggle("sel", ptView.sel.has(b.dataset.pt)));
    document.querySelectorAll("#ptRoot [data-ptsel]").forEach((c) => { c.checked = ptView.sel.has(c.dataset.ptsel); c.closest("tr").classList.toggle("pt-selrow", c.checked); });
    portEditor(d, v, sel());
  };
  document.querySelectorAll("#ptRoot [data-pt]").forEach((b) => b.addEventListener("click", (e) => pick(b.dataset.pt, e.shiftKey)));
  document.querySelectorAll("#ptRoot [data-ptsel]").forEach((c) => c.addEventListener("change", () => pick(c.dataset.ptsel, false)));
  $("ptAll")?.addEventListener("change", (e) => { rows.forEach((p) => (e.target.checked ? ptView.sel.add(p.name) : ptView.sel.delete(p.name))); redrawSel(); });
  document.querySelectorAll("[data-ptopt]").forEach((c) => c.addEventListener("change", () => { ptView[c.dataset.ptopt] = c.checked; portsTab(d); }));
  document.querySelectorAll("[data-poecycle]").forEach((b) => b.addEventListener("click", async () => {
    const port = b.dataset.poecycle;
    if (!confirm(`Power-cycle PoE on ${port}? This briefly cuts power to — and reboots — the device plugged into that port.`)) return;
    b.disabled = true; const old = b.textContent; b.textContent = "Cycling…";
    try { await post(`/api/devices/${d.id}/poe-cycle`, { port }); b.textContent = "Cycled ✓"; setTimeout(() => portsTab(d), 7000); }
    catch (e) { b.disabled = false; b.textContent = old; alert(e.message); }
  }));
  $("ptRefresh").addEventListener("click", () => portsTab(d));
  $("ptQ")?.addEventListener("input", (e) => { ptView.q = e.target.value; clearTimeout(ptView.qt); ptView.qt = setTimeout(() => portsTab(d).then(() => { $("ptQ")?.focus(); }), 250); });
  document.querySelectorAll("[data-vtog]").forEach((b) => b.addEventListener("click", () => {   // collapse/expand one VLAN's port grid (no re-render, keeps scroll)
    const id = Number(b.dataset.vtog), el = b.closest(".pt-vlan"), col = el.classList.toggle("collapsed");
    if (col) ptView.vcollapsed.add(id); else ptView.vcollapsed.delete(id);
    b.setAttribute("aria-expanded", String(!col));
    const all = $("ptColAll"); if (all) all.textContent = [...document.querySelectorAll(".pt-vlan")].every((x) => x.classList.contains("collapsed")) ? "Expand all" : "Collapse all";
  }));
  $("ptColAll")?.addEventListener("click", (e) => {
    const collapse = [...document.querySelectorAll(".pt-vlan")].some((x) => !x.classList.contains("collapsed"));
    document.querySelectorAll(".pt-vlan").forEach((el) => {
      const id = Number(el.querySelector("[data-vtog]")?.dataset.vtog);
      el.classList.toggle("collapsed", collapse);
      el.querySelector("[data-vtog]")?.setAttribute("aria-expanded", String(!collapse));
      if (collapse) ptView.vcollapsed.add(id); else ptView.vcollapsed.delete(id);
    });
    e.target.textContent = collapse ? "Expand all" : "Collapse all";
  });
  if ($("ptStatus")) { $("ptStatus").value = ptView.status; $("ptNative").value = ptView.native; }
  $("ptStatus")?.addEventListener("change", (e) => { ptView.status = e.target.value; portsTab(d); });
  $("ptNative")?.addEventListener("change", (e) => { ptView.native = e.target.value; portsTab(d); });
  // --- pending test
  if (v.pending) {
    let left = secs;
    const t = setInterval(() => {
      if (!$("ptCount") || token !== ptView.tick) return clearInterval(t);
      left = Math.max(0, left - 1);
      $("ptCount").textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
      if (!left) { clearInterval(t); setTimeout(() => portsTab(d), 4000); }
    }, 1000);
    const act = (what) => async () => {
      try { await post(`/api/devices/${d.id}/ports/${what}`); portsTab(d); }
      catch (e) { $("ptPStatus").textContent = e.message; $("ptPStatus").className = "status err"; }
    };
    $("ptKeep").addEventListener("click", act("keep"));
    $("ptUndo").addEventListener("click", act("undo"));
  }
  // --- VLAN management
  $("ptAddV")?.addEventListener("click", () => {
    dialog(`<h2>Add VLAN</h2><div class="grid2"><label class="field">VLAN ID <input id="avId" type="number" min="1" max="4094"></label>
      <label class="field">Name <input id="avName" maxlength="60" placeholder="Cameras"></label></div>
      <label class="field">Bridge <select id="avBr">${v.bridges.map((b) => `<option>${esc(b.name)}</option>`).join("")}</select></label>
      <label class="chk"><input type="checkbox" id="avCpu"> The router itself is on this VLAN (tag the bridge - needed for its own VLAN interface / DHCP server)</label>
      <div class="actions"><button class="btn primary" type="button" id="avOk">Review</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="avSt"></span></div>`);
    $("avOk").addEventListener("click", () => ptChange(d, { op: "vlan_add", id: $("avId").value, name: $("avName").value, bridge: $("avBr").value, cpu: $("avCpu").checked }));
  });
  document.querySelectorAll("[data-vren]").forEach((b) => b.addEventListener("click", () => {
    const x = v.vlans.find((y) => String(y.id) === b.dataset.vren);
    dialog(`<h2>Rename VLAN ${x.id}</h2><label class="field">Name <input id="rvName" value="${esc(x.name)}" maxlength="60"></label>
      <div class="actions"><button class="btn primary" type="button" id="rvOk">Review</button><button class="btn" type="button" data-close>Cancel</button></div>`);
    $("rvOk").addEventListener("click", () => ptChange(d, { op: "vlan_rename", id: x.id, name: $("rvName").value }));
  }));
  document.querySelectorAll("[data-vdel]").forEach((b) => b.addEventListener("click", () => ptChange(d, { op: "vlan_delete", id: +b.dataset.vdel })));
  document.querySelectorAll("[data-vfilt]").forEach((b) => b.addEventListener("click", () => ptChange(d, { op: "filtering", bridge: b.dataset.vfilt, on: b.dataset.on === "1" })));
  portEditor(d, v, sel());
}
function portEditor(d, v, sel) {
  const el = $("ptEdit");
  if (!el) return;
  if (!sel.length || !canWrite()) { el.innerHTML = ""; return; }
  const bridged = sel.filter((p) => p.bridge), bridge = bridged[0]?.bridge;
  const bvl = v.vlans.filter((x) => x.bridge === bridge);
  const same = (f) => sel.every((p) => JSON.stringify(f(p)) === JSON.stringify(f(sel[0])));
  const pv = same((p) => p.pvid) ? sel[0].pvid : null;
  const poe = sel.some((p) => p.poe);
  el.innerHTML = `<div class="card pt-editor"><div class="row"><h2>${sel.length === 1 ? `Port ${esc(sel[0].name)}` : `${sel.length} ports selected`}</h2><span class="spacer"></span>
      <button class="btn" type="button" id="peClear">Clear selection</button></div>
    <p class="small muted">${esc(sel.map((p) => p.name).join(", "))}${sel.some((p) => p.mgmt) ? ` - <b>${esc(v.mgmt.port)}</b> is how TikManager reaches this router: it keeps ${v.mgmt.vid ? `VLAN ${v.mgmt.vid}` : "its current setup"} and can't be disabled` : ""}</p>
    <div class="grid2">
      ${sel.length === 1 ? `<label class="field">Name (comment) <input id="peName" value="${esc(sel[0].comment)}" maxlength="100"></label>` : ""}
      <label class="field">Port <select id="peEn"><option value="">Leave as is</option><option value="on">Enabled</option><option value="off">Disabled</option></select></label>
      ${poe ? `<label class="field">PoE out <select id="pePoe"><option value="">Leave as is</option><option value="auto-on">Auto on</option><option value="off">Off</option></select></label>` : ""}
      ${bridged.length === sel.length ? `<label class="field">Native VLAN (untagged) <select id="pePvid"><option value="">Leave as is${pv ? ` (${pv})` : " (mixed)"}</option>
        ${bvl.map((x) => `<option value="${x.id}">${esc(x.name ? `${x.name} (${x.id})` : `VLAN ${x.id}`)}</option>`).join("")}<option value="1">Default (1)</option></select></label>` : ""}
    </div>
    ${bridged.length === sel.length ? `<fieldset class="pe-tag"><legend class="small muted">Tagged VLANs</legend>
      <label class="chk"><input type="radio" name="peT" value="keep" checked> Leave as is</label>
      <label class="chk"><input type="radio" name="peT" value="all"> Allow all</label>
      <label class="chk"><input type="radio" name="peT" value="none"> Block all (access port)</label>
      <label class="chk"><input type="radio" name="peT" value="custom"> Custom</label>
      <div class="pe-vl hidden" id="peVl">${bvl.map((x) => `<label class="chk"><input type="checkbox" data-pev="${x.id}" ${sel.every((p) => p.tagged.includes(x.id)) ? "checked" : ""}> ${esc(x.name ? `${x.name} (${x.id})` : `VLAN ${x.id}`)}</label>`).join("") || `<span class="muted small">No VLANs on ${esc(bridge || "")} yet - add one below.</span>`}</div></fieldset>`
      : `<p class="small muted">${bridged.length ? "Some" : "These"} ports aren't in a bridge (routed), so they have no VLANs here.</p>`}
    <div class="actions"><button class="btn primary" type="button" id="peGo">Review changes</button>
      ${sel.length === 1 && sel[0].poe_status === "powered-on" && canReboot() && d.online ? `<button class="btn" type="button" id="pePoeCycle" title="Briefly cut power to reboot the device on this port">⟳ Power-cycle PoE</button>` : ""}
      <span class="status" id="peSt"></span></div></div>`;
  $("peClear").addEventListener("click", () => { ptView.sel.clear(); portsTab(d); });
  $("pePoeCycle")?.addEventListener("click", async () => {
    const port = sel[0].name;
    if (!confirm(`Power-cycle PoE on ${port}? This briefly cuts power to — and reboots — the device plugged into that port.`)) return;
    const b = $("pePoeCycle"); b.disabled = true; b.textContent = "Cycling…";
    try { await post(`/api/devices/${d.id}/poe-cycle`, { port }); $("peSt").textContent = `Power-cycled ${port}.`; $("peSt").className = "status ok"; b.textContent = "Cycled ✓"; setTimeout(() => portsTab(d), 7000); }
    catch (e) { b.disabled = false; b.textContent = "⟳ Power-cycle PoE"; $("peSt").textContent = e.message; $("peSt").className = "status err"; }
  });
  document.querySelectorAll("[name=peT]").forEach((r) => r.addEventListener("change", () => $("peVl").classList.toggle("hidden", r.value !== "custom" || !r.checked)));
  $("peGo").addEventListener("click", () => {
    const b = { op: "ports", ports: sel.map((p) => p.name) };
    if ($("peName")) b.comment = $("peName").value;
    if ($("peEn").value) b.disabled = $("peEn").value === "off";
    if ($("pePoe")?.value) b.poe = $("pePoe").value;
    if ($("pePvid")?.value) b.pvid = $("pePvid").value;
    const tm = document.querySelector("[name=peT]:checked")?.value;
    if (tm && tm !== "keep") { b.tagged_mode = tm; b.tagged = [...document.querySelectorAll("[data-pev]:checked")].map((c) => +c.dataset.pev); }
    ptChange(d, b);
  });
}
async function ptChange(d, body) {   // review the RouterOS commands, then apply them as a test with automatic undo
  let r;
  try { r = await post(`/api/devices/${d.id}/ports/review`, body); }
  catch (e) { dialog(`<h2>Can't make this change</h2><p class="status err">${esc(e.message)}</p><div class="actions"><button class="btn" type="button" data-close>OK</button></div>`); return; }
  dialog(`<h2>Review changes</h2><p class="small">TikManager will run these on <b>${esc(d.name)}</b>, after a backup, as a test: the router puts everything back by itself in 5 minutes unless you press Keep.</p>
    <pre class="ros-notes">${esc(r.commands.join("\n"))}</pre>
    ${r.warnings.map((w) => `<p class="small status warn">${esc(w)}</p>`).join("")}
    <div class="actions"><button class="btn primary" type="button" id="pcGo">Apply (test for 5 minutes)</button><button class="btn" type="button" data-close>Cancel</button><span class="status" id="pcSt"></span></div>`);
  $("dlg").classList.add("wide");
  $("pcGo").addEventListener("click", async () => {
    $("pcGo").disabled = true; $("pcSt").textContent = "Applying…"; $("pcSt").className = "status";
    try {
      const res = await post(`/api/devices/${d.id}/ports/apply`, body);
      $("dlg").close();
      if (!res.reachable) alert("TikManager can't reach the router after the change - it will undo it by itself within 5 minutes.");
      ptView.sel.clear();
      portsTab(d);
    } catch (e) { $("pcGo").disabled = false; $("pcSt").textContent = e.message; $("pcSt").className = "status err"; portsTab(d); }
  });
}

// --- Logs: every line routers send, searchable, live, with alert rules (routerlogs.py) ------------------------------
const logView = { sev: "", q: "", topic: "", hours: "24", org: "", tag: "", device: "", live: true };
const SEV_CLASS = { critical: "bad", error: "bad", warning: "warn", info: "", debug: "muted" };
async function logsPage() {
  const [devs, orgs] = await Promise.all([api("/api/devices"), api("/api/orgs")]);
  $("main").innerHTML = `<div class="row"><div><h1>Logs</h1><p class="muted">Every log line your routers send (info, warning, error, critical) - kept 14 days, newest first.</p></div></div>
    <div class="card" id="logMain"></div><div class="card" id="logRules"><h2>Alert rules</h2><p class="muted small">Loading…</p></div>`;
  logViewer($("logMain"), {}, { devs: devs.filter((d) => d.state === "adopted"), orgs });
  logRulesCard(devs.filter((d) => d.state === "adopted"), orgs);
}
// Which RouterOS log topics this router forwards to TikManager. "info" is the firehose on a busy router, so admins can
// drop it here without re-running the adoption command; the change is applied to the router live.
// The router's own logging setup (Logs tab): where its logs go, security services it sends to, firewall rules that log
function logSetup(d, r) {
  const el = $("rLogSetup");
  if (!el) return;
  const w = canWrite(), o = r.overview;
  const dests = Object.fromEntries(r.destinations.map((x) => [x.action, x]));
  const where = (a) => {
    if (a.name === "tikmanager") return ["TikManager", "this server - shown below and on the Logs page"];
    if (dests[a.name]) { const x = dests[a.name]; return [x.product, `<a href="#logfwd/${x.id}">${esc(x.name)}</a>${x.name.includes(a.remote || "-") ? "" : ` · <span class="mono">${esc(a.remote || "")}</span>`} <span class="mono small">port ${esc(a["remote-port"] || "")}</span>`, true]; }
    if (a.target === "memory") return ["Kept on the router", `the last ${esc(a["memory-lines"] || "1000")} lines (RouterOS Log)`, true];
    if (a.target === "disk") return ["Saved on the router's disk", esc(a["disk-file-name"] || "log"), true];
    if (a.target === "echo") return ["Console", "shown on the router's terminal", true];
    if (a.target === "remote") return ["Another log server", `<span class="mono">${esc(a.remote || "")}:${esc(a["remote-port"] || "514")}</span> <span class="pill">set up outside TikManager</span>`, true];
    return [a.target, esc(a.name), true];
  };
  const fed = (name) => o.rules.filter((x) => x.action === name);
  const shown = o ? o.actions.filter((a) => fed(a.name).length || (a.target === "remote" && a.remote && a.remote !== "0.0.0.0")) : [];
  const fw = o ? o.firewall : null;
  const fwLine = fw ? ["filter", "nat", "raw", "mangle"].filter((s) => fw[s] && fw[s].rules).map((s) => `${s}: <b>${fw[s].logged}</b> of ${fw[s].rules}`).join(" · ") : "";
  const mem = o ? o.actions.find((a) => a.name === "memory") : null;
  el.innerHTML = `<div class="row"><h2>Logging on this router</h2><span class="spacer"></span>${r.online ? `<button class="btn small" type="button" id="lsReload">Read again</button>` : ""}</div>
    ${!r.online ? `<p class="small muted">The router is offline - its logging setup shows when it's back.</p>`
      : !o ? `<p class="small status err">Couldn't read the router's logging setup${r.overview_error ? `: ${esc(r.overview_error)}` : ""}.</p>`
      : `<p class="small muted">Everything this router logs and where it goes, read from the router just now.</p>
      <div class="table-wrap"><table><thead><tr><th>Goes to</th><th></th><th>Which logs</th></tr></thead><tbody>
      ${shown.map((a) => { const [k, v] = where(a), rl = fed(a.name), pre = [...new Set(rl.map((x) => x.prefix).filter(Boolean))];
        return `<tr><td><b>${esc(k)}</b></td><td class="small">${v}${pre.length ? `<div class="small muted">identifier <span class="mono">${esc(pre.join(", "))}</span></div>` : ""}</td>
          <td class="small mono">${rl.length ? rl.map((x) => `${esc(x.topics)}${x.disabled ? " (off)" : ""}`).join(", ") : `<span class="muted">nothing sent</span>`}</td></tr>`; }).join("")}
      </tbody></table></div>
      ${mem && w ? `<div class="row small"><label class="field inline">Lines kept on the router <input id="lsMem" type="number" min="100" max="65535" value="${esc(mem["memory-lines"] || "1000")}"></label>
        <button class="btn small" type="button" id="lsMemSave">Save</button><span class="status" id="lsMemSay"></span></div>
        <p class="small muted">The router's own log (Winbox / WebFig Log) keeps this many lines in memory and loses them on a reboot - TikManager keeps 14 days of what it's sent.</p>` : ""}`}
    <h3>Security services (SIEM / MDR)</h3>
    ${r.destinations.length ? `<div class="table-wrap"><table><tbody>${r.destinations.map((x) => `<tr><td><a href="#logfwd/${x.id}"><b>${esc(x.name)}</b></a><div class="small muted">${esc(x.product)} · <span class="mono">${esc(x.host)}:${x.port}</span></div></td>
      <td>${!x.included ? `<span class="muted small">not sent from this router</span>` : x.state && x.state.ok ? `<span class="status ok">Sending</span>` : `<span class="status ${x.state && x.state.pending ? "warn" : "err"}">${esc((x.state && x.state.error) || "being set up")}</span>`}
        ${x.status === "disabled" ? ` <span class="pill">off</span>` : ""}</td>
      <td>${w && x.status !== "disabled" ? x.all_routers ? `<span class="small muted">all of the client's routers</span>` : x.included ? `<button class="btn small" type="button" data-lsdrop="${x.id}">Stop sending from this router</button>` : `<button class="btn small" type="button" data-lsadd="${x.id}">Send from this router too</button>` : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="small muted">This router doesn't send logs to a security service (Arctic Wolf, Huntress, CrowdStrike ...).</p>`}
    ${w ? `<div class="row"><button class="btn" type="button" id="lsNew">Send this router's logs to a security service…</button><span class="status" id="lsSay"></span></div>` : ""}
    ${o ? `<h3>Firewall logging</h3><p class="small">Rules with <b>Log</b> turned on: ${fwLine || "no firewall rules"}.</p>
      <p class="small muted">Firewall lines only exist for rules with Log on - turn it on for the drop rules you want a security service to see${d.online ? `, on the <a href="#" id="lsFw">Firewall tab</a>` : ""}.</p>` : ""}`;
  const say = (m, ok) => { const s = $("lsSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  $("lsReload")?.addEventListener("click", () => logForwarding(d));
  $("lsFw")?.addEventListener("click", (e) => { e.preventDefault(); rView.rtab = "firewall"; router(d.id); });
  $("lsNew")?.addEventListener("click", () => { sessionStorage.setItem("lfPrefill", JSON.stringify({ org_id: d.org_id, device_id: d.id })); go("logfwd", "new"); });
  $("lsMemSave")?.addEventListener("click", async () => {
    const s = $("lsMemSay");
    try { await post(`/api/devices/${d.id}/logging/memory`, { lines: +$("lsMem").value }); s.textContent = "Saved."; s.className = "status ok"; }
    catch (e) { s.textContent = e.message; s.className = "status err"; }
  });
  el.querySelectorAll("[data-lsadd],[data-lsdrop]").forEach((b) => b.addEventListener("click", async () => {
    const add = !!b.dataset.lsadd;
    try { await post(`/api/log-forwards/${b.dataset.lsadd || b.dataset.lsdrop}/${add ? "add" : "drop"}-router`, { device_id: d.id });
      say(add ? "Setting it up on this router…" : "Removing it from this router…", true); setTimeout(() => logForwarding(d), 2500); }
    catch (e) { say(e.message); }
  }));
}
async function logForwarding(d) {
  const el = $("rLogFwd");
  if ($("rLogSetup")) $("rLogSetup").innerHTML = `<div class="row"><h2>Logging on this router</h2></div><p class="small muted">Reading the router…</p>`;
  if (el) el.innerHTML = `<div class="row"><h2>Forwarded to TikManager</h2></div><p class="small muted">Loading…</p>`;
  let r;
  try { r = await api(`/api/devices/${d.id}/logging?full=1`); } catch { if (el) el.innerHTML = ""; if ($("rLogSetup")) $("rLogSetup").innerHTML = ""; return; }
  logSetup(d, r);
  if (!el) return;
  const sel = new Set(r.topics || r.default || []);
  el.innerHTML = `<div class="row"><h2>Forwarded to TikManager</h2></div>
    <p class="small muted">Which RouterOS log topics this router sends up the tunnel. <b>info</b> is high-volume on a busy router
      (every firewall <span class="mono">log=yes</span> hit, DHCP and more) and can be megabits a second - leave it off unless you need it.
      warning, error and critical are light.</p>
    ${r.topics === null && r.online ? `<p class="small status warn">Couldn't read the current setting from the router - the checkboxes show the default.</p>` : ""}
    <div class="row">${r.choices.map((t) => `<label class="chk"><input type="checkbox" value="${t}" ${sel.has(t) ? "checked" : ""}> ${t}${t === "info" ? ` <span class="pill">high volume</span>` : ""}</label>`).join("")}</div>
    <div class="row"><button class="btn primary" type="button" id="rLogFwdApply" ${r.online ? "" : "disabled"}>Apply to router</button>
      ${r.online ? "" : `<span class="small muted">Router is offline - available when it's back.</span>`}
      <span class="status" id="rLogFwdMsg"></span></div>`;
  $("rLogFwdApply")?.addEventListener("click", async () => {
    const b = $("rLogFwdApply"), msg = $("rLogFwdMsg");
    const topics = [...el.querySelectorAll('input[type="checkbox"]:checked')].map((i) => i.value);
    b.disabled = true; b.textContent = "Applying…"; if (msg) { msg.textContent = ""; msg.className = "status"; }
    try {
      const res = await post(`/api/devices/${d.id}/logging`, { topics });
      if (msg) { msg.textContent = `Now forwarding ${res.topics.length ? res.topics.join(", ") : "nothing"}.`; msg.className = "status ok"; }
      b.textContent = "Apply to router";
    } catch (e) { if (msg) { msg.textContent = e.message; msg.className = "status err"; } b.textContent = "Apply to router"; }
    b.disabled = false;
  });
}
async function logViewer(el, fixed, ref) {
  const token = (logViewer.n = (logViewer.n || 0) + 1);
  const st = fixed.device_id ? { sev: "", q: "", topic: "", hours: "24", live: true } : logView;
  const tags = ref ? [...new Set(ref.devs.flatMap((d) => d.tags || []))].sort() : [];
  el.innerHTML = `<div class="row log-filters">
      ${ref ? `<select id="lgDev" aria-label="Router"><option value="">All routers</option>${ref.devs.map((d) => `<option value="${d.id}">${esc(d.name)}</option>`).join("")}</select>
        <select id="lgOrg" aria-label="Client"><option value="">All clients</option>${ref.orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>
        ${tags.length ? `<select id="lgTag" aria-label="Tag"><option value="">Any tag</option>${tags.map((t) => `<option>${esc(t)}</option>`).join("")}</select>` : ""}` : ""}
      <select id="lgSev" aria-label="Severity"><option value="">Any severity</option><option value="warning">Warning and worse</option><option value="error">Errors and worse</option><option value="critical">Critical</option></select>
      <select id="lgHours" aria-label="Period"><option value="1">Last hour</option><option value="6">6 hours</option><option value="24">24 hours</option><option value="168">7 days</option><option value="">All (14 days)</option></select>
      <input id="lgTopic" placeholder="Topic (e.g. dhcp)" aria-label="Topic" spellcheck="false">
      <input id="lgQ" type="search" placeholder="Search messages" aria-label="Search messages">
      <span class="spacer"></span><button class="btn" type="button" id="lgLive" aria-pressed="${st.live}">${st.live ? "Pause" : "Live"}</button>
      <a class="btn" id="lgCsv" href="#" download>Export CSV</a></div>
    <div class="table-wrap"><table class="log-table"><thead><tr><th>Time</th>${fixed.device_id ? "" : "<th>Router</th>"}<th>Severity</th><th>Topics</th><th>Message</th></tr></thead><tbody id="lgRows"></tbody></table></div>
    <div class="row"><button class="btn" type="button" id="lgMore">Load older</button><span class="small muted" id="lgInfo"></span></div>`;
  const q = el.querySelector.bind(el);
  const set = (id, v) => { if (q(`#${id}`)) q(`#${id}`).value = v ?? ""; };
  set("lgSev", st.sev); set("lgHours", st.hours); set("lgTopic", st.topic); set("lgQ", st.q); set("lgDev", st.device); set("lgOrg", st.org); set("lgTag", st.tag);
  let rows = [];
  const params = (extra = {}) => new URLSearchParams(Object.entries({ device_id: fixed.device_id || st.device || "", org_id: st.org || "", tag: st.tag || "", sev: st.sev, topic: st.topic,
    q: st.q, hours: st.hours, ...extra }).filter(([, v]) => v !== "" && v != null)).toString();
  const line = (r) => `<tr class="sev-${esc(r.severity)}"><td class="nowrap small mono">${new Date(r.ts * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" })}</td>
    ${fixed.device_id ? "" : `<td class="small"><a href="#router/${r.device_id}">${esc(r.device)}</a></td>`}<td><span class="pill log-sev ${SEV_CLASS[r.severity] || ""}">${esc(r.severity)}</span></td>
    <td class="small mono">${esc(r.topics)}</td><td class="log-msg">${esc(r.message)}</td></tr>`;
  const draw = () => {
    q("#lgRows").innerHTML = rows.map(line).join("") || `<tr><td colspan="5" class="muted">No log lines match${fixed.device_id ? " - the router may not have sent any yet" : ""}.</td></tr>`;
    q("#lgInfo").textContent = rows.length ? `${rows.length} line${rows.length === 1 ? "" : "s"} shown` : "";
    q("#lgMore").disabled = rows.length < 200;
    q("#lgCsv").href = `/api/logs/export?${params()}`;
  };
  const load = async () => { rows = (await api(`/api/logs?${params()}`)).lines; draw(); };
  const alive = () => logViewer.n === token && document.body.contains(el);
  const tick = async () => {
    if (!alive()) return;
    if (st.live && !document.hidden && rows.length) {
      try {
        const fresh = (await api(`/api/logs?${params({ after_id: rows[0].id })}`)).lines;
        if (fresh.length && alive()) { rows = [...fresh, ...rows].slice(0, 2000); draw(); }
      } catch (e) { /* next round */ }
    } else if (st.live && !rows.length) { try { await load(); } catch (e) { /* next round */ } }
    setTimeout(tick, 5000);
  };
  const refilter = () => {
    st.sev = q("#lgSev").value; st.hours = q("#lgHours").value; st.topic = q("#lgTopic").value.trim(); st.q = q("#lgQ").value.trim();
    if (q("#lgDev")) { st.device = q("#lgDev").value; st.org = q("#lgOrg").value; st.tag = q("#lgTag")?.value || ""; }
    load();
  };
  let timer;
  ["lgSev", "lgHours", "lgDev", "lgOrg", "lgTag"].forEach((id) => q(`#${id}`)?.addEventListener("change", refilter));
  ["lgTopic", "lgQ"].forEach((id) => q(`#${id}`).addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(refilter, 350); }));
  q("#lgLive").addEventListener("click", () => { st.live = !st.live; q("#lgLive").textContent = st.live ? "Pause" : "Live"; q("#lgLive").setAttribute("aria-pressed", String(st.live)); });
  q("#lgMore").addEventListener("click", async () => {
    const older = (await api(`/api/logs?${params({ before_id: rows[rows.length - 1].id })}`)).lines;
    rows = rows.concat(older); draw();
  });
  try { await load(); } catch (e) { q("#lgRows").innerHTML = `<tr><td colspan="5" class="status err">${esc(e.message)}</td></tr>`; }
  setTimeout(tick, 5000);
}
async function logRulesCard(devs, orgs) {
  const x = await api("/api/logs/rules");
  if (!$("logRules")) return;
  const admin = can("alerts");
  const scopeText = (r) => r.scope === "org" ? `client ${orgs.find((o) => String(o.id) === r.target)?.name || "?"}` : r.scope === "tag" ? `tag ${r.target}`
    : r.scope === "device" ? devs.find((d) => String(d.id) === r.target)?.name || "?" : "all routers";
  $("logRules").innerHTML = `<div class="row"><h2>Alert rules</h2><span class="spacer"></span>${admin ? `<button class="btn" type="button" id="lrAdd">Add rule</button>` : ""}</div>
    <p class="small muted">Get an alert (ticket / Teams / email / webhooks - Alerts page) when a log line matches N times within M minutes; it clears when it stops.</p>
    ${x.rules.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Looks for</th><th>On</th><th>When</th><th></th></tr></thead><tbody>
      ${x.rules.map((r) => `<tr><td>${esc(r.name)}${r.on ? "" : ` <span class="pill">off</span>`}</td><td class="mono small">${esc(r.pattern)}${r.topics ? ` <span class="muted">topics ${esc(r.topics)}</span>` : ""}${r.sev ? ` <span class="muted">${esc(r.sev)}+</span>` : ""}</td>
        <td class="small">${esc(scopeText(r))}</td><td class="small">${r.count}× in ${r.minutes} min</td><td>${admin ? `<button class="btn" type="button" data-lredit="${r.id}">Edit</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted small">No rules yet.${admin ? " Examples: <span class=\"mono\">login failure</span> 10× in 5 min; <span class=\"mono\">/link down/</span> on tag core; topic <span class=\"mono\">ppp</span>, errors, 3× in 10 min." : ""}</p>`}`;
  $("lrAdd")?.addEventListener("click", () => logRuleDialog(null, devs, orgs, x.severities));
  document.querySelectorAll("[data-lredit]").forEach((b) => b.addEventListener("click", () => logRuleDialog(x.rules.find((r) => r.id === b.dataset.lredit), devs, orgs, x.severities)));
}
function logRuleDialog(r, devs, orgs, sevs) {
  const v = r || { name: "", pattern: "", topics: "", sev: "", scope: "all", target: "", count: 5, minutes: 10, on: true };
  const tags = [...new Set(devs.flatMap((d) => d.tags || []))].sort();
  dialog(`<h2>${r ? "Edit" : "Add"} log alert rule</h2>
    <label class="field">Name <input id="lrName" value="${esc(v.name)}" maxlength="80" placeholder="PPPoE keeps dropping"></label>
    <label class="field">Text to look for, or /regular expression/ <input id="lrPat" value="${esc(v.pattern)}" maxlength="200" spellcheck="false" placeholder="disconnected  or  /link (down|flapping)/"></label>
    <div class="grid2"><label class="field">Topics (optional, comma-separated) <input id="lrTopics" value="${esc(v.topics)}" placeholder="ppp, interface" spellcheck="false"></label>
      <label class="field">Minimum severity <select id="lrSev"><option value="">Any</option>${sevs.slice(1).map((s) => `<option ${v.sev === s ? "selected" : ""}>${s}</option>`).join("")}</select></label></div>
    <div class="grid2"><label class="field">Routers <select id="lrScope"><option value="all">All routers</option><option value="org">A client</option>${tags.length ? `<option value="tag">A tag</option>` : ""}<option value="device">One router</option></select></label>
      <label class="field" id="lrTargetWrap">Which <select id="lrTarget"></select></label></div>
    <div class="grid2"><label class="field">Matching lines <input id="lrCount" type="number" min="1" max="10000" value="${v.count}"></label>
      <label class="field">within (minutes) <input id="lrMin" type="number" min="1" max="1440" value="${v.minutes}"></label></div>
    <label class="chk"><input type="checkbox" id="lrOn" ${v.on ? "checked" : ""}> On</label>
    <div id="lrTest" class="small"></div>
    <div class="actions">${r ? `<button class="btn danger" type="button" id="lrDel">Delete</button>` : ""}<button class="btn" type="button" id="lrTry">Try it on the last 24 hours</button>
      <span class="spacer"></span><span class="status" id="lrStatus"></span><button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="button" id="lrSave">Save</button></div>`);
  $("dlg").classList.add("wide");
  const targets = () => {
    const s = $("lrScope").value;
    $("lrTargetWrap").classList.toggle("hidden", s === "all");
    $("lrTarget").innerHTML = s === "org" ? orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")
      : s === "tag" ? tags.map((t) => `<option>${esc(t)}</option>`).join("") : s === "device" ? devs.map((d) => `<option value="${d.id}">${esc(d.name)}</option>`).join("") : "";
  };
  $("lrScope").value = v.scope; targets(); if (v.target) $("lrTarget").value = v.target;
  $("lrScope").addEventListener("change", targets);
  const body = () => ({ id: r ? r.id : "", name: $("lrName").value, pattern: $("lrPat").value, topics: $("lrTopics").value, sev: $("lrSev").value, scope: $("lrScope").value,
    target: $("lrTarget").value, count: $("lrCount").value, minutes: $("lrMin").value, on: $("lrOn").checked });
  const err = (e) => { $("lrStatus").textContent = e.message; $("lrStatus").className = "status err"; };
  $("lrTry").addEventListener("click", async () => {
    try {
      const t = await post("/api/logs/rules/test", { ...body(), name: body().name || "test" });
      $("lrTest").innerHTML = t.total ? `<p><b>${t.total}</b> matching line${t.total === 1 ? "" : "s"} in the last 24 hours:</p><ul>${t.routers.map((x) => `<li>${esc(x.name)}: ${x.lines} - latest <span class="mono">${esc(x.latest)}</span></li>`).join("")}</ul>`
        : `<p class="muted">Nothing matched in the last 24 hours.</p>`;
    } catch (e) { err(e); }
  });
  $("lrSave").addEventListener("click", async () => { try { await post("/api/logs/rules", body()); $("dlg").close(); logsPage(); } catch (e) { err(e); } });
  $("lrDel")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    await post("/api/logs/rules/delete", { id: r.id }); $("dlg").close(); logsPage();
  });
}

// --- Security: sign-in attempts on TikManager, its Ubuntu server and the routers ----------------------------------
const secView = { hours: 24, source: "", kind: "", q: "" };
const SEC_SOURCE = { tikmanager: "TikManager", server: "Ubuntu server", router: "Router" };
const SEC_KIND = { login_failed: "Failed sign-in", mfa_failed: "Wrong MFA code", sudo_failed: "sudo password wrong", locked: "Account locked",
  rate_limited: "Too many attempts", adoption_rejected: "Bad adoption command", login_ok: "Signed in", banned: "Blocked", unbanned: "Unblocked", config_change: "Config changed", remote_session: "Winbox session opened",
  remote_rejected: "Winbox: wrong address" };

async function certCard() {
  let x;
  try { x = await api("/api/security/certificates"); } catch (e) { if ($("certCard")) $("certCard").innerHTML = `<summary><h2>Certificates</h2></summary><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("certCard")) return;
  const rows = x.certs || [];
  const within = (c, n) => c.days !== null && c.days !== undefined && c.days <= n;
  const bad = rows.filter((c) => c.key && within(c, x.warn_days)).length;
  const soon = rows.filter((c) => c.key && !within(c, x.warn_days) && within(c, x.soon_days)).length;
  const show = rows.filter((c) => c.key || c.days == null || within(c, x.soon_days)).slice(0, 200);
  const badge = (c) => c.days == null ? `<span class="pill">no date</span>`
    : c.days < 0 ? `<span class="pill cve-crit">expired ${-c.days}d ago</span>`
    : within(c, x.warn_days) ? `<span class="pill cve-crit">${c.days}d left</span>`
    : within(c, x.soon_days) ? `<span class="pill cve-med">${c.days}d left</span>`
    : `<span class="pill">${c.days}d</span>`;
  $("certCard").innerHTML = `<summary><h2>Certificates</h2></summary>
    <p class="small muted">Certificates on your routers and when they expire (read hourly). A cert the router <i>presents</i> — HTTPS / WebFig, SSTP, hotspot, OpenVPN — that lapses breaks that access; trust-only certs are shown greyed.
      ${bad ? `<b class="status err">${bad} expired or within ${x.warn_days} days.</b>` : soon ? `<b class="status warn">${soon} within ${x.soon_days} days.</b>` : rows.length ? "All current." : ""}</p>
    ${show.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>Certificate</th><th>Common name</th><th>Expires</th><th>Status</th></tr></thead><tbody>
      ${show.map((c) => `<tr><td><a href="#router/${c.device_id}">${esc(c.device)}</a></td><td>${c.org ? esc(c.org) : `<span class="muted">—</span>`}</td>
        <td${c.key ? "" : ' class="muted"'}>${esc(c.name)}${c.ca ? ` <span class="pill">CA</span>` : ""}${c.key ? "" : ` <span class="small">trust-only</span>`}</td>
        <td class="muted">${esc(c.cn || "")}</td><td class="nowrap">${esc((c.invalid_after || "").slice(0, 10))}</td><td>${badge(c)}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No certificates collected yet — they're read hourly from each adopted router.</p>`}`;
}

async function fwAuditCard() {
  let x;
  try { x = await api("/api/security/firewall"); } catch (e) { if ($("fwaCard")) $("fwaCard").innerHTML = `<summary><h2>Firewall exposure</h2></summary><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("fwaCard")) return;
  const f = x.findings || [];
  const sev = (s) => s === "high" ? `<span class="pill cve-crit">high</span>` : s === "medium" ? `<span class="pill cve-med">medium</span>` : `<span class="pill">${esc(s || "low")}</span>`;
  $("fwaCard").innerHTML = `<summary><h2>Firewall exposure <span class="small muted">(${f.length})</span></h2></summary>
    <p class="small muted">Routers whose management services or input firewall look exposed, checked every 30 minutes — a management service (Winbox, SSH, API, WebFig) with no source restriction, or an input chain with no catch-all drop.
      ${x.high ? `<b class="status err">${x.high} high-risk.</b>` : f.length ? "" : "Nothing exposed."}</p>
    ${f.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>Risk</th><th>Finding</th></tr></thead><tbody>
      ${f.map((r) => `<tr><td><a href="#router/${r.device_id}">${esc(r.device)}</a></td><td>${r.org ? esc(r.org) : `<span class="muted">—</span>`}</td>
        <td>${sev(r.severity)}</td><td class="small">${esc(r.text)}${r.port ? ` <span class="muted">(port ${esc(r.port)})</span>` : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No firewall exposure found across the fleet.</p>`}`;
}

async function containersCard() {
  let x;
  try { x = await api("/api/security/containers"); } catch (e) { if ($("ctrCard")) $("ctrCard").innerHTML = `<summary><h2>Containers</h2></summary><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("ctrCard")) return;
  const rows = x.containers || [];
  $("ctrCard").innerHTML = `<summary><h2>Containers <span class="small muted">(${rows.length})</span></h2></summary>
    <p class="small muted">RouterOS 7 containers running on your routers (read every 15 minutes). Containers run real software on the router — a container you don't recognise is worth a look.</p>
    ${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>Container</th><th>Image</th><th>Interface</th><th>Status</th></tr></thead><tbody>
      ${rows.map((c) => `<tr><td><a href="#router/${c.device_id}">${esc(c.device)}</a></td><td>${c.org ? esc(c.org) : `<span class="muted">—</span>`}</td>
        <td>${esc(c.name)}</td><td class="mono small">${esc(c.image || "")}</td><td class="small muted">${esc(c.interface || "")}</td>
        <td>${/running/i.test(c.status) ? `<span class="pill ok">${esc(c.status)}</span>` : `<span class="pill">${esc(c.status || "—")}</span>`}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No containers found on any router.</p>`}`;
}

async function rosSecCard() {
  let x;
  try { x = await api("/api/security/routeros"); } catch (e) { if ($("rosSec")) $("rosSec").innerHTML = `<summary><h2>RouterOS vulnerabilities</h2></summary><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("rosSec")) return;
  $("rosSec").innerHTML = `<summary><h2>RouterOS vulnerabilities</h2></summary>
    <p class="small muted">Routers below a MikroTik security release on their channel, and known CVEs for the RouterOS version they run
      (NIST NVD${x.nvd_at ? `, checked ${ago(x.nvd_at)}` : ""}).</p>
    ${x.routers.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>RouterOS</th><th>Security update</th><th>CVEs</th></tr></thead><tbody>
      ${x.routers.map((r) => `<tr class="click" data-dev="${r.id}"><td>${esc(r.name)}</td><td>${esc(r.org || "")}</td><td class="mono">${esc(shortVer(r.version))}</td>
        <td>${r.sec_target ? `<span class="status warn">${esc(r.sec_target)} or newer</span>` : `<span class="muted">—</span>`}</td>
        <td>${r.cve_n ? `${r.cve_n} ${cvePill({ score: r.cve_max })}` : `<span class="muted">—</span>`}</td></tr>`).join("")}</tbody></table></div>
      ${x.cves.length ? `<details><summary>${x.cves.length} CVE${x.cves.length === 1 ? "" : "s"} affecting your routers</summary><div class="table-wrap"><table><thead><tr><th>CVE</th><th>Score</th><th>Routers</th><th>What</th><th>Fixed in</th></tr></thead><tbody>
        ${x.cves.map((c) => `<tr><td class="nowrap"><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a></td><td>${cvePill(c)}</td>
          <td>${c.routers}</td><td class="small">${cveText(c)}</td><td class="nowrap">${esc(c.fixed || "")}</td></tr>`).join("")}</tbody></table></div></details>` : ""}`
    : `<p class="status ok">No router is missing a security release or running a RouterOS version with a known CVE.</p>`}`;
  bindRows();
}

// Security page: addresses guessing router passwords, blocked on every router (autoblock.py)
async function autoBlockCard() {
  let x;
  try { x = await api("/api/security/autoblock"); } catch (e) { if ($("abCard")) $("abCard").innerHTML = `<h2>Auto-block</h2><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("abCard")) return;
  const c = x.settings, admin = can("blocking");
  const modeText = { off: "Off", audit: "Audit - list them, block by hand", block: "Block automatically" };
  $("abCard").innerHTML = `<div class="row"><h2>Auto-block</h2><span class="pill ${c.mode === "block" ? "ab-on" : ""}">${esc(modeText[c.mode])}</span></div>
    <p class="small muted">A block stops connections from that address straight to a router - only on routers with the drop rule below. Winbox through
      TikManager's relay comes from TikManager's own address, so it isn't affected (that's also the way in if you block yourself).</p>
    <p class="small muted">An address with ${c.threshold} failed sign-ins to your routers within ${c.minutes} minutes - across the whole fleet - is
      ${c.mode === "block" ? "blocked" : "listed"}; blocking puts it on the <span class="mono">${esc(x.list)}</span> address list of <b>every</b> router for ${c.hours} hours
      (RouterOS removes it by itself). Private addresses, TikManager, your routers' own addresses and the whitelist are never blocked.</p>
    ${c.mode !== "off" && x.no_rule.length ? `<div class="ab-warn"><b>${x.no_rule.length} router${x.no_rule.length === 1 ? "" : "s"} don't drop the list yet</b> - an address on the list is
      only blocked where a firewall rule drops it. TikManager can add one (<span class="mono">/ip firewall raw add chain=prerouting action=drop src-address-list=${esc(x.list)}</span> - it drops only listed addresses):
      <div class="ab-rules">${x.no_rule.slice(0, 40).map((r) => `<span class="ab-r"><a href="#router/${r.id}">${esc(r.name)}</a>${canWrite() ? ` <button class="btn" type="button" data-abrule="${r.id}">Add rule</button>` : ""}</span>`).join("")}</div>
      ${canWrite() && x.no_rule.length > 1 ? `<button class="btn primary" type="button" id="abRuleAll">Add the rule to all ${x.no_rule.length}</button>` : ""}</div>` : ""}
    <h3>Blocked now (${x.blocked.length})</h3>
    ${x.blocked.length ? `<div class="table-wrap"><table><thead><tr><th>Address</th><th>Why</th><th>Since</th><th>Until</th><th>On routers</th><th></th></tr></thead><tbody>
      ${x.blocked.map((b) => `<tr><td class="mono">${esc(b.ip)}</td><td class="small">${esc(b.reason || b.by || "")}</td><td class="small nowrap">${ago(b.blocked_at)}</td>
        <td class="small nowrap">${when(b.until)}</td><td class="small">dropped on <b>${b.enforced}</b>${b.enforced < x.routers_total ? ` <span class="muted">(listed on ${b.routers}; ${x.routers_total - b.enforced} without the drop rule)</span>` : ""} / ${x.routers_total}</td>
        <td>${canWrite() ? `<button class="btn" type="button" data-abrel="${esc(b.ip)}">Unblock</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted small">Nothing is blocked.</p>`}
    <h3>Over the threshold now (${x.candidates.length})</h3>
    ${x.candidates.length ? `<div class="table-wrap"><table><thead><tr><th>Address</th><th>Failures</th><th>Routers</th><th>Usernames tried</th><th>Last</th><th></th></tr></thead><tbody>
      ${x.candidates.map((a) => `<tr><td class="mono">${esc(a.ip)}</td><td>${a.failures}</td><td>${a.routers}</td><td class="small mono">${esc(a.users.join(", "))}</td>
        <td class="small nowrap">${ago(a.last)}</td><td>${a.protected ? `<span class="small muted">never blocked (${esc(a.protected)})</span>`
          : x.blocked.some((b) => b.ip === a.ip) ? `<span class="small status ok">blocked</span>` : canWrite() ? `<button class="btn" type="button" data-abblock="${esc(a.ip)}">Block</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted small">No address is over the threshold right now.</p>`}
    ${admin ? `<details class="ab-set"><summary>Settings</summary>
      <div class="row"><label class="field">Mode <select id="abMode">${Object.entries(modeText).map(([k, l]) => `<option value="${k}" ${c.mode === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <label class="field">Failed sign-ins <input id="abTh" type="number" min="2" max="1000" value="${c.threshold}"></label>
        <label class="field">within (minutes) <input id="abMin" type="number" min="1" max="1440" value="${c.minutes}"></label>
        <label class="field">Block for (hours) <input id="abHours" type="number" min="1" max="720" value="${c.hours}"></label></div>
      <label class="field">Whitelist - never blocked (addresses or networks, one per line) <textarea id="abWl" rows="3" spellcheck="false">${esc(c.whitelist.join("\n"))}</textarea></label>
      <label class="chk"><input type="checkbox" id="abAutoRule" ${c.auto_rule !== false ? "checked" : ""}> Add the drop rule to routers that don't have it when something is blocked (recommended -
        without it a router only lists the address). The rule drops only addresses on the list.</label>
      <div class="actions"><button class="btn primary" type="button" id="abSave">Save</button><span class="status" id="abStatus"></span></div></details>` : ""}
    <p class="status small" id="abMsg"></p>`;
  const msg = (m, ok) => { $("abMsg").textContent = m; $("abMsg").className = `status small ${ok ? "ok" : "err"}`; };
  const act = async (fn) => { try { await fn(); autoBlockCard(); } catch (e) { msg(e.message); } };
  $("abCard").querySelectorAll("[data-abblock]").forEach((b) => b.addEventListener("click", () => act(() => post("/api/security/autoblock/block", { ip: b.dataset.abblock }))));
  $("abCard").querySelectorAll("[data-abrel]").forEach((b) => b.addEventListener("click", () => {
    b.disabled = true; b.textContent = "Unblocking…";
    act(async () => {   // released at once; the routers are cleaned up in the background (events say if one couldn't be)
      const r = await post("/api/security/autoblock/release", { ip: b.dataset.abrel });
      msg(`${b.dataset.abrel} unblocked - being taken off ${r.routers ?? "the"} router${r.routers === 1 ? "" : "s"} now.`, true);
    });
  }));
  $("abCard").querySelectorAll("[data-abrule]").forEach((b) => b.addEventListener("click", () => { b.disabled = true; act(() => post("/api/security/autoblock/rule", { device_id: b.dataset.abrule })); }));
  $("abRuleAll")?.addEventListener("click", async (e) => {
    e.target.disabled = true;
    const bad = [];
    for (const r of x.no_rule) { try { await post("/api/security/autoblock/rule", { device_id: r.id }); } catch (err) { bad.push(`${r.name}: ${err.message}`); } }
    await autoBlockCard();
    if (bad.length) msg(`Couldn't add it on: ${bad.join("; ")}`);
  });
  $("abSave")?.addEventListener("click", async () => {
    try {
      await post("/api/security/autoblock/settings", { mode: $("abMode").value, threshold: $("abTh").value, minutes: $("abMin").value, hours: $("abHours").value, whitelist: $("abWl").value, auto_rule: $("abAutoRule").checked });
      await autoBlockCard();
      msg("Saved.", true);
    } catch (e) { $("abStatus").textContent = e.message; $("abStatus").className = "status err"; }
  });
}

// Security page > Region blocking (regionblock.py): per client, Block or Allow countries, incoming / outgoing / both - like UniFi's
const rgView = { org: null, draft: null, msg: "" };
const RG_STATE = { off: ["", "off"], loading: ["up-run", "loading"], synced: ["up-done", "active"], paused: ["up-sched", "paused (busy CPU)"],
  waiting: ["up-sched", "waiting"], too_big: ["up-failed", "not enough memory"], error: ["up-failed", "error"] };
async function regionCard(local) {   // local: redraw from the data already read (edits not saved yet)
  let x;
  try { x = local && rgView.x ? rgView.x : (rgView.x = await api(`/api/region${rgView.org ? `?org=${rgView.org}` : ""}`)); }
  catch (e) { if ($("rgCard")) $("rgCard").innerHTML = `<h2>Region blocking</h2><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("rgCard")) return;
  if (rgView.org !== x.org_id || !rgView.draft) {
    rgView.org = x.org_id;
    const p = x.policy || {};
    rgView.draft = { enabled: !!p.enabled, threats: !!p.threats, mode: p.mode || "block", direction: p.direction || "incoming", countries: [...(p.countries || [])],
      skip: [...(p.skip || [])], exceptions: (p.exceptions || []).join("\n"), router_allow: { ...(p.router_allow || {}) } };
  }
  const dr = rgView.draft, admin = can("blocking"), g = x.geo;
  const byCode = Object.fromEntries(x.countries.map((c) => [c.code, c]));
  const tl = x.threat || { entries: 0, sources: [] };
  const est = (dr.enabled ? dr.countries.reduce((n, c) => n + (byCode[c]?.entries || 0), 0) : 0) + (dr.threats ? tl.entries : 0);
  const mb = (n) => `${(n * x.bytes_per_entry / 1e6).toFixed(n * x.bytes_per_entry < 1e7 ? 1 : 0)} MB`;
  const dirty = JSON.stringify(dr) !== JSON.stringify((() => { const p = x.policy || {}; return { enabled: !!p.enabled, threats: !!p.threats, mode: p.mode || "block",
    direction: p.direction || "incoming", countries: [...(p.countries || [])], skip: [...(p.skip || [])], exceptions: (p.exceptions || []).join("\n"),
    router_allow: { ...(p.router_allow || {}) } }; })());
  const seg = (id, val, opts) => `<div class="seg" role="group" id="${id}">${opts.map(([k, l]) => `<button type="button" data-v="${k}" class="${val === k ? "on" : ""}">${l}</button>`).join("")}</div>`;
  const data = g.updated_at ? `${esc(g.source)} · updated ${ago(g.updated_at)} · ${(g.networks || 0).toLocaleString()} networks, ${x.countries.length} countries`
    : g.token_set || g.dev ? "not downloaded yet" : "needs an IPinfo Lite token (free)";
  $("rgCard").innerHTML = `<div class="row"><h2>Region blocking</h2><span class="pill ${x.policy?.enabled ? "ab-on" : ""}">${x.policy?.enabled ? `${x.policy.mode === "allow" ? "Allow only" : "Block"} · ${x.policy.countries.length} countr${x.policy.countries.length === 1 ? "y" : "ies"}` : "Off"}</span>
      ${x.policy?.threats ? `<span class="pill ab-on">Known bad networks</span>` : ""}
      <span class="spacer"></span><label class="field rg-org">Client <select id="rgOrg">${x.orgs.map((o) => `<option value="${o.id}" ${o.id === x.org_id ? "selected" : ""}>${esc(o.name)}${o.on ? " ●" : ""}</option>`).join("")}</select></label></div>
    <p class="small muted">Drop new connections from (or to) whole countries on this client's routers. Replies and connections already open aren't touched, and TikManager's
      own addresses are let through before any rule drops anything; rule changes are tested like Safe Mode. Never blocked: TikManager, the routers' own addresses, addresses your people actually used in the last 90 days (sign-ins,
      remote access) and the auto-block whitelist. The list lives in each router's memory only (no flash writes, not in backups) and is loaded a little at a
      time; a router where it would take more than a quarter of its free memory is skipped.</p>
    <div class="rg-data small"><span>Country data: ${data}</span>
      ${g.running ? `<span class="status">Downloading…</span>` : ""}${g.error ? `<span class="status err">${esc(g.error)}</span>` : ""}
      ${admin && (g.token_set || g.dev) && !g.running ? `<button class="btn small" type="button" id="rgUpdate">Update now</button>` : ""}</div>
    ${admin ? `<details class="rg-token" ${g.token_set || g.dev ? "" : "open"}><summary class="small">IPinfo token ${g.token_set ? "(saved)" : ""}</summary>
      <p class="small muted">Sign up free at <a href="https://ipinfo.io/signup" target="_blank" rel="noopener">ipinfo.io</a>, then copy the token from your
        dashboard. TikManager downloads IPinfo Lite once a day (about 25 MB) - your routers never download anything.</p>
      <div class="row"><input id="rgToken" type="password" autocomplete="new-password" spellcheck="false" placeholder="${g.token_set ? "saved - leave blank to keep" : "token"}">
        <button class="btn" type="button" id="rgTokenSave">Save token</button><span class="status small" id="rgTokenMsg"></span></div></details>` : ""}
    ${!x.countries.length && !tl.entries && admin ? `<div class="rg-threat small"><b>Known bad networks</b> (Spamhaus DROP + FireHOL Level 1) - free, no sign-up.
      <button class="btn small" type="button" id="rgThreatUpdate">Download the lists</button></div>` : ""}
    ${x.countries.length || tl.entries ? `
    <div class="rg-threat"><label class="chk"><input type="checkbox" id="rgThreats" ${dr.threats ? "checked" : ""} ${canWrite() && tl.entries ? "" : "disabled"}>
        <b>Block known bad networks</b> for this client - both directions</label>
      <div class="small muted">Hijacked and criminal networks, botnet controllers and the worst attackers:
        ${tl.sources.map((s) => `<a href="${esc(safeUrl(s.info))}" target="_blank" rel="noopener">${esc(s.name)}</a>${s.entries ? ` (${s.entries.toLocaleString()})` : ""}`).join(" + ")}
        - ${tl.entries ? `${tl.entries.toLocaleString()} networks after merging, updated ${ago(tl.updated_at)}, refreshed daily` : "not downloaded yet"}.
        Small enough for every router (about ${mb(tl.entries || 4000)}). Works with or without region blocking; private addresses and everything that's never blocked stay out.</div>
      <div class="rg-data small">${tl.running ? `<span class="status">Downloading…</span>` : ""}${tl.error ? `<span class="status warn">${esc(tl.error)}</span>` : ""}
        ${admin && !tl.running ? `<button class="btn small" type="button" id="rgThreatUpdate">${tl.entries ? "Update now" : "Download the lists"}</button>` : ""}</div></div>
    <label class="chk rg-on"><input type="checkbox" id="rgEnabled" ${dr.enabled ? "checked" : ""} ${canWrite() ? "" : "disabled"}> Region blocking on for this client</label>
    <div class="rg-grid">
      <div><div class="small muted">Mode</div>${seg("rgMode", dr.mode, [["block", "Block"], ["allow", "Allow only"]])}
        <div class="small muted rg-hint">${dr.mode === "allow" ? "Only the countries below get through - everything else is dropped." : "The countries below are dropped."}</div></div>
      <div><div class="small muted">Direction</div>${seg("rgDir", dr.direction, [["incoming", "Incoming"], ["outgoing", "Outgoing"], ["both", "Both"]])}
        <div class="small muted rg-hint">${{ incoming: "From the internet to the router and its port forwards.", outgoing: "From the client's network out to the internet.", both: "Both ways." }[dr.direction]}</div></div>
    </div>
    ${dr.direction !== "incoming" ? `<div class="ab-warn small"><b>Outgoing can break things people use.</b> Big services (Microsoft, Google, Amazon, Cloudflare,
      app updates, CDNs) answer from servers all over the world, so blocking a country outgoing can stop websites and apps working in ways that are hard to trace.
      Incoming is the safe choice for most clients.</div>` : ""}
    ${dr.mode === "allow" ? `<div class="ab-warn small"><b>Allow only drops every other country</b> - including staff travelling abroad and cloud services hosted elsewhere.
      Lists are also big (the United States alone is about ${(byCode.US?.entries || 0).toLocaleString()} entries, ${mb(byCode.US?.entries || 0)}), so small routers may be skipped.</div>` : ""}
    <div class="small muted">Countries</div>
    <div class="rg-chips">${dr.countries.map((c) => `<span class="rg-chip">${esc(byCode[c]?.name || c)} <span class="muted">${(byCode[c]?.entries || 0).toLocaleString()}</span>
        ${canWrite() ? `<button type="button" class="rg-x" data-rgdel="${c}" aria-label="Remove ${esc(byCode[c]?.name || c)}">×</button>` : ""}</span>`).join("") || `<span class="small muted">None picked.</span>`}
      ${canWrite() ? (x.countries.length ? `<span class="rg-pick"><input id="rgAdd" placeholder="Add a country…" aria-label="Add a country" autocomplete="off" spellcheck="false"></span>`
        : `<span class="small status warn">No country data yet - ${g.error ? `the IPinfo download failed (${esc(g.error)})` : g.running ? "downloading now…" : g.token_set ? "click Update now above" : "save your IPinfo token above (IPinfo token)"}.</span>`) : ""}</div>
    <p class="small muted">About <b>${est.toLocaleString()}</b> address-list entries (${mb(est)} of router memory)${x.entries != null && !dirty ? ` - ${x.entries.toLocaleString()} after
      adding / cutting out the never-blocked addresses` : ""}.</p>
    <details class="rg-exc"><summary class="small">Also never block (addresses or networks)</summary>
      <textarea id="rgExc" rows="3" spellcheck="false" ${canWrite() ? "" : "disabled"} placeholder="one per line">${esc(dr.exceptions)}</textarea></details>
    ${canWrite() ? `<div class="actions"><button class="btn primary" type="button" id="rgSave" ${dirty ? "" : "disabled"}>Save and apply</button>
      ${x.policy?.enabled ? `<button class="btn" type="button" id="rgSync">Sync now</button>` : ""}<span class="status small" id="rgMsg">${esc(rgView.msg)}</span></div>` : ""}
    <h3>Routers</h3>
    ${x.routers.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Free memory</th><th>Status</th><th>Let through here</th><th>Entries</th><th>Dropped</th><th>Include</th></tr></thead><tbody>
      ${x.routers.map((r) => { const free = r.mem_total ? r.mem_total - (r.mem_used || 0) : null, [cls, label] = RG_STATE[r.state || "off"] || ["", r.state];
        return `<tr><td><a href="#router/${r.id}">${esc(r.name)}</a>${r.online ? "" : ` <span class="small muted">(offline)</span>`}</td>
          <td class="small nowrap">${free != null ? `${Math.round(free / 1e6)} MB${r.fits === false ? ` <span class="status warn">too little for this list</span>` : ""}` : "—"}</td>
          <td class="small">${dr.skip.includes(r.id) ? `<span class="pill">${r.skip ? "left out" : "left out when saved"}</span>` : !r.skip ? `<span class="pill ${cls}">${esc(label)}</span>` : `<span class="pill">included when saved</span>`}${r.detail ? `<div class="small muted">${esc(r.detail)}</div>` : ""}</td>
          <td class="small"><div class="rg-chips rg-rchips">${(dr.router_allow[r.id] || []).map((c) => `<span class="rg-chip">${esc(byCode[c]?.name || c)}${canWrite()
              ? ` <button type="button" class="rg-x" data-rgrdel="${r.id}:${c}" aria-label="Stop letting ${esc(byCode[c]?.name || c)} through">×</button>` : ""}</span>`).join("")}
            ${canWrite() ? `<span class="rg-pick"><input class="rg-radd" data-rgradd="${r.id}" placeholder="+ country" autocomplete="off" spellcheck="false" aria-label="Let a country through on ${esc(r.name)}"></span>` : ""}</div></td>
          <td class="small">${r.entries != null && r.state && r.state !== "off" ? r.entries.toLocaleString() : ""}</td>
          <td class="small">${r.hits ? Number(r.hits).toLocaleString() : ""}</td>
          <td><input type="checkbox" data-rgskip="${r.id}" ${dr.skip.includes(r.id) ? "" : "checked"} ${canWrite() ? "" : "disabled"} aria-label="Include ${esc(r.name)}"></td></tr>`; }).join("")}</tbody></table></div>`
      : `<p class="small muted">This client has no routers.</p>`}
    <p class="small muted">Let through here: countries this one router lets through even though the client's policy doesn't - in Block mode they're
      left off its list, in Allow mode added to it.</p>` : ""}
    <p class="small muted rg-credit">IP address data powered by <a href="https://ipinfo.io" target="_blank" rel="noopener">IPinfo</a> (IPinfo Lite, CC BY-SA 4.0).</p>`;
  const redraw = () => regionCard(true).catch(() => {}), reload = () => regionCard().catch(() => {});
  const keep = () => { if ($("rgExc")) dr.exceptions = $("rgExc").value; };
  $("rgOrg").addEventListener("change", (e) => { rgView.org = +e.target.value; rgView.draft = null; rgView.msg = ""; reload(); });
  $("rgUpdate")?.addEventListener("click", async (e) => { e.target.disabled = true; try { await post("/api/region/update"); } catch (err) { rgView.msg = err.message; } setTimeout(reload, 1500); });
  $("rgTokenSave")?.addEventListener("click", async () => {
    try { await post("/api/region/token", { token: $("rgToken").value }); $("rgTokenMsg").textContent = "Saved - downloading the country data…"; $("rgTokenMsg").className = "status small ok"; setTimeout(reload, 3000); }
    catch (e) { $("rgTokenMsg").textContent = e.message; $("rgTokenMsg").className = "status small err"; }
  });
  $("rgEnabled")?.addEventListener("change", (e) => { keep(); dr.enabled = e.target.checked; redraw(); });
  $("rgThreats")?.addEventListener("change", (e) => { keep(); dr.threats = e.target.checked; redraw(); });
  $("rgThreatUpdate")?.addEventListener("click", async (e) => { e.target.disabled = true; try { await post("/api/region/threats/update"); } catch (err) { rgView.msg = err.message; } setTimeout(reload, 2500); });
  $("rgMode")?.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { keep(); dr.mode = b.dataset.v; redraw(); }));
  $("rgDir")?.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { keep(); dr.direction = b.dataset.v; redraw(); }));
  $("rgCard").querySelectorAll("[data-rgdel]").forEach((b) => b.addEventListener("click", () => { keep(); dr.countries = dr.countries.filter((c) => c !== b.dataset.rgdel); redraw(); }));
  $("rgCard").querySelectorAll("[data-rgskip]").forEach((c) => c.addEventListener("change", () => {
    keep(); const id = +c.dataset.rgskip; dr.skip = c.checked ? dr.skip.filter((i) => i !== id) : [...dr.skip, id]; redraw();
  }));
  // type-ahead: matches by name (start of any word first) or the 2-letter code; click one, or Enter for the top match
  const picker = (inp, taken, pick) => {
    const box = document.createElement("div");
    box.className = "rg-sugg hidden";
    inp.after(box);
    let hits = [], at = 0;
    const show = () => {
      const q = inp.value.trim().toLowerCase();
      if (!q) { box.classList.add("hidden"); hits = []; return; }
      const score = (c) => { const n = c.name.toLowerCase(); return c.code.toLowerCase() === q ? 0 : n.startsWith(q) ? 1 : n.split(/[\s(,-]+/).some((w) => w.startsWith(q)) ? 2 : n.includes(q) ? 3 : 9; };
      hits = x.countries.filter((c) => !taken().includes(c.code)).map((c) => [score(c), c]).filter(([s]) => s < 9)
        .sort((a, b) => a[0] - b[0] || a[1].name.localeCompare(b[1].name)).slice(0, 8).map(([, c]) => c);
      at = 0;
      box.innerHTML = hits.length ? hits.map((c, i) => `<button type="button" class="${i === at ? "on" : ""}" data-cc="${c.code}">${esc(c.name)} <span class="muted">${c.code} · ${c.entries.toLocaleString()}</span></button>`).join("")
        : `<span class="small muted">No country matches.</span>`;
      box.classList.remove("hidden");
      box.querySelectorAll("[data-cc]").forEach((b) => b.addEventListener("mousedown", (e) => { e.preventDefault(); pick(b.dataset.cc); }));
    };
    inp.addEventListener("input", show);
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && hits.length) { e.preventDefault(); pick(hits[at].code); }
      else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && hits.length) {
        e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length;
        box.querySelectorAll("[data-cc]").forEach((b, i) => b.classList.toggle("on", i === at));
      } else if (e.key === "Escape") { inp.value = ""; box.classList.add("hidden"); }
    });
    inp.addEventListener("blur", () => setTimeout(() => box.classList.add("hidden"), 150));
  };
  const refocus = (sel) => document.querySelector(sel)?.focus();   // the local redraw has already replaced the card
  if ($("rgAdd")) picker($("rgAdd"), () => dr.countries, (cc) => {
    keep(); dr.countries = [...dr.countries, cc].sort((a, b) => (byCode[a].name).localeCompare(byCode[b].name)); redraw(); refocus("#rgAdd");
  });
  $("rgCard").querySelectorAll("[data-rgrdel]").forEach((b) => b.addEventListener("click", () => {
    keep(); const [id, c] = b.dataset.rgrdel.split(":"); const left = (dr.router_allow[id] || []).filter((y) => y !== c);
    if (left.length) dr.router_allow[id] = left; else delete dr.router_allow[id];
    redraw();
  }));
  $("rgCard").querySelectorAll("[data-rgradd]").forEach((i) => { const id = i.dataset.rgradd; picker(i, () => dr.router_allow[id] || [], (cc) => {
    keep(); dr.router_allow[id] = [...(dr.router_allow[id] || []), cc].sort(); redraw(); refocus(`[data-rgradd="${id}"]`);
  }); });
  $("rgExc")?.addEventListener("input", () => { keep(); if ($("rgSave")) $("rgSave").disabled = false; });
  $("rgSave")?.addEventListener("click", async (e) => {
    keep(); e.target.disabled = true;
    try { await post("/api/region/policy", { org_id: x.org_id, ...dr }); rgView.draft = null; rgView.msg = dr.enabled ? "Saved - the routers are being updated now." : "Saved."; reload(); }
    catch (err) { e.target.disabled = false; $("rgMsg").textContent = err.message; $("rgMsg").className = "status small err"; }
  });
  $("rgSync")?.addEventListener("click", async (e) => { e.target.disabled = true; await post("/api/region/sync", { org_id: x.org_id }).catch(() => {}); rgView.msg = "Syncing…"; setTimeout(reload, 2500); });
  rgView.dirty = dirty;
  if (!local && (x.running || x.routers.some((r) => r.state === "loading") || g.running || tl.running)) setTimeout(() => { if ($("rgCard") && !rgView.dirty) reload(); }, 5000);
}

// Security > Blocking: auto-block (password guessers), region blocking and known bad networks
async function blockingPage() {
  $("main").innerHTML = `<h1>Blocking</h1>
    <p class="muted">What your routers drop before it reaches them: addresses guessing router passwords (auto-block), whole countries (region
      blocking) and known bad networks. TikManager, your routers and the addresses your people use are never blocked.</p>
    <div class="card" id="abCard"><h2>Auto-block</h2><p class="muted small">Loading…</p></div>
    <div class="card" id="rgCard"><h2>Region blocking</h2><p class="muted small">Loading…</p></div>`;
  autoBlockCard();
  regionCard();
}

// Security > Vulnerabilities: missed MikroTik security releases and known CVEs per router
async function vulnsPage() {
  $("main").innerHTML = `<h1>Vulnerabilities</h1>
    <p class="muted">Routers whose RouterOS has a newer security fix on its channel (from MikroTik's changelogs) or known CVEs for its version
      (NIST's vulnerability database, checked daily). Upgrade them on Maintenance &gt; Upgrades.</p>
    <details class="card" id="rosSec" open><summary><h2>RouterOS vulnerabilities</h2></summary><p class="muted small">Loading…</p></details>
    <details class="card" id="certCard" open><summary><h2>Certificates</h2></summary><p class="muted small">Loading…</p></details>
    <details class="card" id="fwaCard" open><summary><h2>Firewall exposure</h2></summary><p class="muted small">Loading…</p></details>
    <details class="card" id="ctrCard" open><summary><h2>Containers</h2></summary><p class="muted small">Loading…</p></details>`;
  rosSecCard();
  certCard();
  fwAuditCard();
  containersCard();
}

async function wifiPage() {
  $("main").innerHTML = `<h1>WiFi</h1>
    <p class="muted">Wireless across your fleet — radios, connected clients and where the signal is weak. Summarised from each access point every few minutes.</p>
    <div id="wifiCard"><p class="muted pad">Loading…</p></div>`;
  wifiCard();
}
async function wifiCard() {
  let x;
  try { x = await api("/api/wifi"); } catch (e) { if ($("wifiCard")) $("wifiCard").innerHTML = `<div class="card"><p class="status err">${esc(e.message)}</p></div>`; return; }
  if (!$("wifiCard")) return;
  const rr = x.radios || [];
  $("wifiCard").innerHTML = `<div class="tiles">
      ${dTile(x.clients, "Wireless clients", "", "", "")}
      ${dTile(x.aps, "Radios (APs)", "", "", "")}
      ${dTile(x.weak, "Weak-signal clients", x.weak ? "warn" : "good", "below −75 dBm", "")}</div>
    ${x.ssids && x.ssids.length ? `<div class="card"><h2>By SSID</h2><p>${x.ssids.map(([s, n]) => `<span class="pill">${esc(s)} <b>${n}</b></span>`).join(" ")}</p></div>` : ""}
    <div class="card"><h2>Access points <span class="small muted">(${rr.length})</span></h2>
      ${rr.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>SSID</th><th>Band</th><th>Channel</th><th>Clients</th><th>Weak</th></tr></thead><tbody>
      ${rr.map((r) => `<tr><td><a href="#router/${r.device_id}">${esc(r.device)}</a> <span class="muted small">${esc(r.name || "")}</span></td><td>${r.org ? esc(r.org) : `<span class="muted">—</span>`}</td>
        <td>${esc(r.ssid || "(hidden)")}</td><td class="small">${esc(r.band || "")}</td><td class="small nowrap">${esc(String(r.channel || ""))}</td>
        <td>${r.clients}</td><td>${r.weak ? `<span class="pill warn">${r.weak}</span>` : "0"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No access points reporting yet — wireless is summarised from each AP every few minutes.</p>`}</div>`;
}

async function cellularPage() {
  $("main").innerHTML = `<h1>Cellular</h1>
    <p class="muted">LTE / cellular links across your fleet, weakest signal first — read every 10 minutes from each router that has a cellular interface.
      <b>RSRP</b> is the key number (closer to 0 is stronger): roughly −80 and up is excellent, −90 good, −100 fair, −110 poor, below −110 bad.</p>
    <div class="card" id="lteCard"><h2>Cellular links</h2><p class="muted small">Loading…</p></div>`;
  cellularLinksCard();
}
async function cellularLinksCard() {
  let x;
  try { x = await api("/api/lte"); } catch (e) { if ($("lteCard")) $("lteCard").innerHTML = `<h2>Cellular links</h2><p class="status err">${esc(e.message)}</p>`; return; }
  if (!$("lteCard")) return;
  const links = x.links || [];
  const QC = { excellent: "ok", good: "ok", fair: "warn", poor: "warn", bad: "bad", unknown: "" };
  const bars = (n) => `<span class="sig" title="${n}/4">${[0, 1, 2, 3].map((i) => `<i class="${i < n ? "on" : ""}"></i>`).join("")}</span>`;
  $("lteCard").innerHTML = `<h2>Cellular links <span class="small muted">(${links.length})</span></h2>
    ${x.weak ? `<p class="small status err">${x.weak} link${x.weak > 1 ? "s" : ""} with weak signal or not registered.</p>` : links.length ? `<p class="small status ok">All cellular links have usable signal.</p>` : ""}
    ${links.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Client</th><th>Operator</th><th>Tech</th><th>Band</th><th>RSRP</th><th>SINR</th><th>Signal</th><th>Status</th></tr></thead><tbody>
      ${links.map((l) => `<tr><td><a href="#router/${l.device_id}">${esc(l.device)}</a> <span class="muted small">${esc(l.name)}</span></td><td>${l.org ? esc(l.org) : `<span class="muted">—</span>`}</td>
        <td>${esc(l.operator || "")}</td><td>${esc(l.tech || "")}</td><td class="muted">${esc(l.band || "")}</td>
        <td class="nowrap">${l.rsrp == null ? "" : `${l.rsrp} dBm`}</td><td class="nowrap">${l.sinr == null ? "" : `${l.sinr} dB`}</td>
        <td class="nowrap">${bars(l.bars)} <span class="pill ${QC[l.quality] || ""}">${esc(l.quality)}</span></td>
        <td>${l.running ? `<span class="pill ok">up${l.session_uptime ? ` · ${esc(l.session_uptime)}` : ""}</span>` : `<span class="pill bad">${esc(l.registration || "down")}</span>`}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No cellular links found yet — routers with an LTE interface report signal every 10 minutes.</p>`}`;
}

// what "blocked" means for one address right now - each with its own Unblock (fail2ban here guards SSH to TikManager's
// server only; the routers' block list only drops on routers that have the drop rule)
function secBlocks(s, a) {
  const srv = s.blocks?.server?.banned?.[a.ip], rt = s.blocks?.routers?.[a.ip];
  const btn = (where) => canWrite() ? ` <button class="btn small" type="button" data-secunban="${where}" data-ip2="${esc(a.ip)}">Unblock</button>` : "";
  const out = [];
  if (srv !== undefined) out.push(`<div><span class="pill up-failed" title="fail2ban on the TikManager server (${esc(srv || "sshd")}) - it blocks SSH to the server only, not the web app, the Winbox relay or your routers">blocked: server SSH</span>${btn("server")}</div>`);
  if (rt) out.push(`<div><span class="pill ${rt.enforced ? "up-failed" : "up-run"}" title="On the block list of ${rt.routers} of ${rt.total} routers; dropped only on the ${rt.enforced} that have the drop rule (Auto-block below). Winbox through TikManager's relay comes from TikManager's own address, so it isn't affected.">blocked on routers: dropped on ${rt.enforced} of ${rt.total}</span>${btn("routers")}</div>`);
  if (!out.length && a.banned) out.push(`<div><span class="pill up-cancelled" title="It was blocked during this period; the block has ended or been lifted">was blocked</span></div>`);
  return out.join("");
}

async function securityPage() {
  const s = await api(`/api/security?hours=${secView.hours}&source=${encodeURIComponent(secView.source)}&kind=${encodeURIComponent(secView.kind)}&q=${encodeURIComponent(secView.q)}`);
  const tile = (src, icon) => {
    const t = s.totals[src];
    return `<button type="button" class="tile tile-btn ${t.failed ? "warn" : "good"}" data-secsrc="${src}" title="Show ${esc(SEC_SOURCE[src])} events below"><div class="l">${esc(SEC_SOURCE[src])}</div><div class="v">${t.failed}</div>
      <div class="small muted">failed attempt${t.failed === 1 ? "" : "s"} · ${t.ok} sign-in${t.ok === 1 ? "" : "s"}${src === "server" ? ` · ${t.banned} blocked` : ""}${src === "router" ? ` · ${t.changes} change${t.changes === 1 ? "" : "s"}` : ""}</div></button>`;
  };
  $("main").innerHTML = `<h1>Sign-ins &amp; events</h1>
    <p class="muted">Sign-in attempts on TikManager itself, its Ubuntu server (SSH, sudo, fail2ban) and your routers (Winbox, SSH, WebFig, API) -
      and who changed router configuration. Kept 90 days.</p>
    <div class="row"><div class="seg" role="group" aria-label="Period">${[[24, "24 hours"], [168, "7 days"], [720, "30 days"]].map(([h, l]) =>
      `<button type="button" data-h="${h}" class="${secView.hours === h ? "on" : ""}">${l}</button>`).join("")}</div></div>
    ${(() => { const rb = Object.values(s.blocks?.routers || {}); const gap = rb.filter((b) => b.enforced < b.total);
      return gap.length ? `<div class="ab-warn"><b>${gap.length} blocked address${gap.length === 1 ? " isn't" : "es aren't"} being dropped everywhere</b> -
        auto-block puts addresses on every router's auto-block address list, but only routers with the drop rule act on it
        (${Math.min(...gap.map((b) => b.enforced))} of ${gap[0].total} have it). <a href="#" id="secToRule">Add the drop rule</a></div>` : ""; })()}
    <div class="tiles sec-kpis">${tile("tikmanager")}${tile("server")}${tile("router")}</div>
    ${s.flags.length ? `<div class="card"><h2>Worth a look</h2><ul class="sec-flags">${s.flags.map((f) =>
      `<li class="flag-${esc(f.level)}">${esc(f.text)}${f.ip ? ` <button class="linkish" type="button" data-ip="${esc(f.ip)}">show</button>` : ""}</li>`).join("")}</ul></div>` : ""}
    <div class="grid2">
      <div class="card"><h2>Top addresses trying to get in</h2>${s.top_ips.length ? `<div class="table-wrap"><table><thead><tr><th>Address</th><th>Attempts</th><th>Tried</th><th>Usernames</th><th>Last</th></tr></thead><tbody>
        ${s.top_ips.map((a) => `<tr><td class="mono"><button class="linkish mono" type="button" data-ipinfo="${esc(a.ip)}" title="Look up this address">${esc(a.ip)}</button>${secBlocks(s, a)}</td>
          <td>${a.count}</td><td class="small">${esc(a.targets.join(", "))}</td><td class="small mono">${esc(a.users.join(", "))}</td><td class="small nowrap">${ago(a.last)}</td></tr>`).join("")}
        </tbody></table></div>` : `<p class="muted">No failed attempts in this period.</p>`}</div>
      <div class="card"><h2>Routers with failed sign-ins</h2>${s.routers.length ? `<table><tbody>${s.routers.map((r) =>
        `<tr><td>${esc(r.name)}</td><td class="num">${r.count}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">None in this period.</p>`}
        <p class="small muted">Router logins and changes come from the log each router sends TikManager over its tunnel. Routers adopted before 1.10.0 already send it.</p></div>
    </div>
    <div class="card" id="secEvents"><div class="row"><h2>Events</h2><span class="spacer"></span>
        <select id="secSrc" aria-label="Where"><option value="">Everywhere</option>${Object.entries(SEC_SOURCE).map(([k, l]) => `<option value="${k}" ${secView.source === k ? "selected" : ""}>${l}</option>`).join("")}</select>
        <select id="secKind" aria-label="What"><option value="">Everything</option><option value="failed" ${secView.kind === "failed" ? "selected" : ""}>Failures only</option>
          ${Object.entries(SEC_KIND).map(([k, l]) => `<option value="${k}" ${secView.kind === k ? "selected" : ""}>${l}</option>`).join("")}</select>
        <input id="secQ" type="search" placeholder="Address, user, router" aria-label="Search events" value="${esc(secView.q)}"></div>
      ${secView.q || secView.source || secView.kind ? `<div class="sec-filter small">Showing ${s.total_events.toLocaleString()} event${s.total_events === 1 ? "" : "s"}
        ${secView.q ? `matching <b class="mono">${esc(secView.q)}</b>` : ""}${secView.source ? ` on ${esc(SEC_SOURCE[secView.source] || secView.source)}` : ""}${secView.kind ? ` · ${esc(secView.kind === "failed" ? "failures only" : SEC_KIND[secView.kind] || secView.kind)}` : ""}
        <button class="btn small" type="button" id="secClear">Show everything</button></div>` : ""}
      ${s.events.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Where</th><th>What</th><th>User</th><th>From</th><th>How</th><th>Details</th></tr></thead><tbody>
        ${s.events.map((e) => `<tr class="${e.kind === "login_ok" || e.kind === "config_change" ? "" : "sec-row-bad"}"><td class="nowrap small">${when(e.ts)}</td>
          <td class="small">${e.device_id ? `<a href="#router/${e.device_id}" data-dev="${e.device_id}">${esc(e.device || "router")}</a>` : esc(SEC_SOURCE[e.source] || e.source)}</td>
          <td><span class="pill sec-k-${esc(e.kind)}">${esc(SEC_KIND[e.kind] || e.kind)}</span></td><td class="mono small">${esc(e.user || "")}</td>
          <td class="mono small">${e.ip ? `<button class="linkish mono" type="button" data-ipinfo="${esc(e.ip)}" title="Look up this address">${esc(e.ip)}</button>` : ""}</td><td class="small">${esc(e.via || "")}</td><td class="small muted">${esc(e.detail || "")}</td></tr>`).join("")}</tbody></table></div>
        ${s.total_events > s.events.length ? `<p class="small muted">Newest 500 of ${s.total_events.toLocaleString()} - narrow it down with the filters.</p>` : ""}`
        : `<p class="muted">Nothing in this period.</p>`}</div>`;
  const reload = () => securityPage().catch((e) => { $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; });
  $("secToRule")?.addEventListener("click", (e) => { e.preventDefault(); go("blocking"); });
  // Unblock from Top addresses: fail2ban on this server, or the routers' block list
  $("main").querySelectorAll("[data-secunban]").forEach((b) => b.addEventListener("click", async () => {
    const [where, ip] = [b.dataset.secunban, b.dataset.ip2];
    b.disabled = true; b.textContent = "Unblocking…";
    try {
      await (where === "server" ? post("/api/security/unban", { ip }) : post("/api/security/autoblock/release", { ip }));
      reload();
    } catch (e) { b.disabled = false; b.textContent = "Unblock"; alert(e.message); }
  }));
  $("main").querySelectorAll("[data-h]").forEach((b) => b.addEventListener("click", () => { secView.hours = +b.dataset.h; reload(); }));
  // "show" / an address: filter the Events list to it and jump there (it's at the bottom of the page)
  $("main").querySelectorAll("[data-ip]").forEach((b) => b.addEventListener("click", () => {
    secView.q = b.dataset.ip; secView.source = ""; secView.kind = ""; secView.jump = true; reload(); }));
  // the three summary tiles: filter the Events list to that source and jump to it
  $("main").querySelectorAll("[data-secsrc]").forEach((b) => b.addEventListener("click", () => {
    secView.source = b.dataset.secsrc; secView.q = ""; secView.kind = ""; secView.jump = true; reload(); }));
  // click an address: geo lookup + what it's been doing, with block / show-events actions
  $("main").querySelectorAll("[data-ipinfo]").forEach((b) => b.addEventListener("click", () => ipDetailDialog(b.dataset.ipinfo)));
  $("secClear")?.addEventListener("click", () => { secView.q = ""; secView.source = ""; secView.kind = ""; reload(); });
  if (secView.jump) { secView.jump = false; $("secEvents").scrollIntoView({ behavior: "smooth", block: "start" }); $("secEvents").classList.add("sec-flash"); }
  $("main").querySelectorAll("[data-dev]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); go("router", a.dataset.dev); }));
  $("secSrc").addEventListener("change", () => { secView.source = $("secSrc").value; reload(); });
  $("secKind").addEventListener("change", () => { secView.kind = $("secKind").value; reload(); });
  $("secQ").addEventListener("change", () => { secView.q = $("secQ").value.trim(); reload(); });
}

// Click an address on the Security page: geo lookup (IPinfo Lite data, held locally), reverse DNS, what it's tried, and
// whether it's blocked - with Show-events / Block / Unblock actions and links to public reputation lookups.
async function ipDetailDialog(ip) {
  dialog(`<h2>Address <span class="mono">${esc(ip)}</span></h2><p class="muted" id="ipdBody">Looking it up…</p>`);
  let d;
  try { d = await api(`/api/security/ip?ip=${encodeURIComponent(ip)}`); }
  catch (e) { const el = $("ipdBody"); if (el) { el.innerHTML = `<span class="status err">${esc(e.message)}</span>`; } return; }
  const g = d.geo || {}, a = d.activity || {}, rows = [];
  rows.push(["Address", `<span class="mono">${esc(d.ip)}</span>${d.private ? ` <span class="pill">private / internal</span>` : ""}`]);
  if (g.cc || g.country) rows.push(["Country", `${cc(g.cc)} ${esc(g.country || g.cc)}`]);
  if (g.org) rows.push(["Network", `${esc(g.org)}${g.asn ? ` <span class="muted">(AS${g.asn})</span>` : ""}`]);
  if (d.ptr) rows.push(["Reverse DNS", `<span class="mono">${esc(d.ptr)}</span>`]);
  rows.push(["Failed sign-ins", `${a.attempts} in the last ${a.days} days${a.ok ? ` · <b>${a.ok} successful</b>` : ""}`]);
  if (a.last) rows.push(["Last seen", ago(a.last)]);
  if (a.first && a.first !== a.last) rows.push(["First seen", ago(a.first)]);
  if (a.users?.length) rows.push(["Usernames tried", a.users.map(([u, n]) => `<span class="mono">${esc(u)}</span> <span class="muted">${n}</span>`).join(", ")]);
  if (a.targets?.length) rows.push(["Systems tried", a.targets.map(esc).join(", ")]);
  const bstate = [];
  if (d.blocked_server) bstate.push("server SSH (fail2ban)");
  if (d.blocked_routers) bstate.push("the routers' block list");
  rows.push(["Blocked now", bstate.length ? `yes - ${bstate.join(" and ")}` : (d.protected ? `no - never blocked (${esc(d.protected)})` : "no")]);
  const recent = (a.recent || []).length ? `<h3 class="small ipd-events-head">Recent events</h3><div class="table-wrap"><table><tbody>${a.recent.map((e) =>
    `<tr><td class="small nowrap">${when(e.ts)}</td><td class="small">${esc(e.device)}</td><td><span class="pill sec-k-${esc(e.kind)}">${esc(SEC_KIND[e.kind] || e.kind)}</span></td><td class="mono small">${esc(e.user)}</td><td class="small muted">${esc(e.via)}</td></tr>`).join("")}</tbody></table></div>` : "";
  const q = encodeURIComponent(ip);
  const canBlock = canWrite() && !d.private && !d.protected;
  const html = `<div id="ipdBody"><table class="ipd"><tbody>${rows.map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join("")}</tbody></table>${recent}
    <p class="small muted">Reputation lookups: <a href="https://ipinfo.io/${q}" target="_blank" rel="noopener">IPinfo</a> ·
      <a href="https://www.abuseipdb.com/check/${q}" target="_blank" rel="noopener">AbuseIPDB</a> ·
      <a href="https://www.virustotal.com/gui/ip-address/${q}" target="_blank" rel="noopener">VirusTotal</a></p>
    <div class="actions"><button class="btn" type="button" id="ipdEvents">Show these events</button>
      ${d.blocked_routers ? `<button class="btn" type="button" id="ipdUnblock">Unblock on routers</button>`
        : (canBlock ? `<button class="btn danger" type="button" id="ipdBlock">Block on all routers</button>` : "")}
      <span class="spacer"></span><span class="status" id="ipdStatus"></span><button class="btn primary" type="button" data-close>Close</button></div></div>`;
  $("ipdBody").outerHTML = html;
  $("ipdEvents").addEventListener("click", () => { $("dlg").close(); secView.q = ip; secView.source = ""; secView.kind = ""; secView.jump = true;
    securityPage().catch((e) => { $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; }); });
  const act = async (btn, url, label) => { btn.disabled = true; btn.textContent = `${label}…`;
    try { await post(url, { ip }); $("dlg").close(); securityPage(); }
    catch (e) { $("ipdStatus").textContent = e.message; $("ipdStatus").className = "status err"; btn.disabled = false; btn.textContent = label; } };
  $("ipdBlock")?.addEventListener("click", (e) => act(e.target, "/api/security/autoblock/block", "Block on all routers"));
  $("ipdUnblock")?.addEventListener("click", (e) => act(e.target, "/api/security/autoblock/release", "Unblock on routers"));
}

// --- Discovered: MikroTik devices your routers see next to them (IP > Neighbors) that aren't in TikManager yet ----------
const discView = { org: "", q: "" };

async function discoveredPage() {
  const r = await api("/api/discovered");
  const orgs = [...new Map(r.devices.flatMap((x) => x.seen.map((s) => [s.org_id, s.org || "Unassigned"]))).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  $("main").innerHTML = `<h1>Discovered</h1>
    <p class="muted">MikroTik devices your routers see next to them (IP &gt; Neighbors: MNDP / LLDP / CDP) that aren't in TikManager. A device counts as
      already here when its MAC, IP or identity matches a router TikManager has (or is waiting to approve).</p>
    <div class="card"><div class="row">
      <select id="dOrg" aria-label="Client"><option value="">All clients</option>${orgs.map(([id, n]) => `<option value="${id}" ${String(id) === discView.org ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>
      <input id="dQ" type="search" placeholder="Search identity, model, IP, MAC" aria-label="Search" value="${esc(discView.q)}">
      <span class="spacer"></span>
      <span class="small muted">${r.read} of ${r.routers} routers read${r.oldest ? ` · oldest ${ago(r.oldest)}` : ""} · every 15 minutes</span>
      <button class="btn primary" type="button" id="dAdopt">Adopt routers</button></div>
      <div id="dList"></div></div>
    <p class="small muted">Routers only see neighbours on their own networks, and only devices that announce themselves (IP &gt; Neighbors &gt;
      Discovery Settings on both ends). Neighbours behind another router or on a port with discovery turned off won't show.</p>`;
  const draw = () => {
    const q = discView.q.toLowerCase();
    const rows = r.devices.filter((x) => (!discView.org || x.seen.some((s) => String(s.org_id) === discView.org))
      && (!q || `${x.identity} ${x.board} ${x.address} ${x.mac} ${x.version}`.toLowerCase().includes(q)));
    $("dList").innerHTML = rows.length ? `<div class="table-wrap"><table><thead><tr><th>Identity</th><th>Model</th><th>RouterOS</th><th>IP address</th>
        <th>MAC address</th><th>Seen by</th><th>Up</th></tr></thead><tbody>
      ${rows.map((x) => `<tr><td><b>${esc(x.identity || "(no identity)")}</b>${x.identity === "MikroTik" ? ` <span class="pill" title="Still has the factory identity">default</span>` : ""}</td>
        <td>${esc(x.board)}</td><td class="small">${esc(x.version)}${/^6\./.test(x.version) ? ` <span class="pill" title="TikManager needs RouterOS 7 (REST API)">needs v7</span>` : ""}</td>
        <td class="mono">${esc(x.address)}</td><td class="mono small">${esc(x.mac)}</td>
        <td class="small">${x.seen.map((s) => `<a href="#router/${s.device_id}" data-dev="${s.device_id}">${esc(s.router)}</a> <span class="muted">· ${esc(s.org)}${s.interface ? ` · ${esc(s.interface)}` : ""}</span>`).join("<br>")}</td>
        <td class="small nowrap">${esc(x.uptime)}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="muted">${r.devices.length ? "Nothing matches." : r.read ? "Every MikroTik your routers can see is already in TikManager." : "Neighbours are read every 15 minutes - check back shortly."}</p>`;
    $("dList").querySelectorAll("[data-dev]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); go("router", a.dataset.dev); }));
  };
  draw();
  $("dOrg").addEventListener("change", () => { discView.org = $("dOrg").value; draw(); });
  $("dQ").addEventListener("input", () => { discView.q = $("dQ").value.trim(); draw(); });
  $("dAdopt").addEventListener("click", showAdoption);
}

async function subnetsPage() {
  // Subnets now live in the IPAM workspace. Anyone who can open IPAM goes straight there (a stale #subnets link or
  // old habit lands in the right place); a client without IPAM access keeps this read-only view.
  if (isTech() || (me.kind === "client" && me.client_ipam)) { location.href = "/ipam"; return; }
  const rows = await api("/api/sites");   // the same client-scoped data as the site map
  const list = rows.flatMap((d) => d.networks.map((n) => {
    const [first, last] = cidrRange(n.network), bits = Number(n.network.split("/")[1]);
    return { d, n, first, last, bits, org: d.org || "Unassigned", hosts: bits >= 31 ? 2 ** (32 - bits) : 2 ** (32 - bits) - 2,
             gateway: (n.address || "").split("/")[0] };
  }));
  for (const a of list) {
    const overlap = (b) => b !== a && b.first <= a.last && a.first <= b.last;
    // same client, another router (or a second network on the same router): a site-to-site VPN couldn't route both
    a.clash = list.filter((b) => overlap(b) && b.d.org_id === a.d.org_id && (b.d.id !== a.d.id || b.n.interface !== a.n.interface));
    // another client: harmless on its own, worth knowing before connecting two clients or merging
    a.elsewhere = [...new Set(list.filter((b) => overlap(b) && b.d.org_id !== a.d.org_id).map((b) => b.org))];
    a.factory = a.n.network === "192.168.88.0/24";
  }
  const orgs = [...new Map(rows.map((d) => [d.org_id, d.org || "Unassigned"])).entries()].sort((x, y) => x[1].localeCompare(y[1]));
  const problems = list.filter((a) => a.clash.length).length;
  $("main").innerHTML = `<h1>Subnets in use</h1>
    <p class="muted">Every LAN subnet on every approved router, grouped by client. Read from the routers each time they're polled.</p>
    <div class="row"><input id="snQ" type="search" placeholder="Search subnets, IPs, names or routers" value="${esc(subnetsView.q)}" aria-label="Search">
      ${orgs.length > 1 ? `<select id="snOrg" aria-label="Client"><option value="">All clients</option>${orgs.map(([id, n]) => `<option value="${id}">${esc(n)}</option>`).join("")}</select>` : ""}
      <label class="chk"><input type="checkbox" id="snProb" ${subnetsView.problems ? "checked" : ""}> Only overlaps</label>
      <span class="spacer"></span><span class="small muted">${list.length} subnets · ${new Set(list.map((a) => a.d.org_id)).size} clients
        ${problems ? ` · <span class="status warn">${problems} overlapping</span>` : ""}</span>
      <button class="btn" type="button" id="snCsv">Export CSV</button></div>
    <div id="snBody"></div>`;
  if ($("snOrg")) $("snOrg").value = subnetsView.org;

  const matches = (a) => {
    const q = subnetsView.q.trim().toLowerCase();
    if (subnetsView.org && String(a.d.org_id) !== subnetsView.org) return false;
    if (subnetsView.problems && !a.clash.length) return false;
    if (!q) return true;
    // an IP address finds the subnet it belongs to
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) { const n = ipNum(q); return n >= a.first && n <= a.last; }
    return [a.n.network, a.n.name, a.n.interface, a.gateway, a.d.name, a.org].some((v) => (v || "").toLowerCase().includes(q));
  };
  const note = (a) => [
    a.clash.length ? `<span class="status warn">Overlaps ${esc([...new Set(a.clash.map((b) => b.d.id === a.d.id ? `${b.n.name} (same router)` : b.d.name))].join(", "))}</span>` : "",
    a.factory ? `<span class="pill">MikroTik default</span>` : "",
    a.elsewhere.length ? `<span class="small muted" title="${esc(a.elsewhere.join(", "))}">Also used at ${a.elsewhere.length} other client${a.elsewhere.length === 1 ? "" : "s"}</span>` : "",
  ].filter(Boolean).join(" ");
  const shown = () => list.filter(matches).sort((x, y) => x.org.localeCompare(y.org) || x.first - y.first || x.bits - y.bits);

  const draw = () => {
    const items = shown();
    const groups = new Map();
    items.forEach((a) => { if (!groups.has(a.org)) groups.set(a.org, []); groups.get(a.org).push(a); });
    $("snBody").innerHTML = items.length ? [...groups.entries()].map(([org, g]) => `<div class="card">
      <div class="row"><h2>${esc(org)}</h2><span class="spacer"></span><span class="small muted">${g.length} subnet${g.length === 1 ? "" : "s"} on ${new Set(g.map((a) => a.d.id)).size} router${new Set(g.map((a) => a.d.id)).size === 1 ? "" : "s"}</span></div>
      <div class="table-wrap"><table><thead><tr><th>Subnet</th><th>Name</th><th>Router</th><th>Interface</th><th>Gateway</th><th class="num">Usable</th><th>Notes</th></tr></thead>
      <tbody>${g.map((a) => `<tr class="${a.clash.length ? "sn-clash" : ""}"><td class="mono"><b>${esc(a.n.network)}</b></td><td>${esc(a.n.name)}</td>
        <td><a href="#router/${a.d.id}"><span class="dot ${a.d.online ? "on" : "off"}"></span>${esc(a.d.name)}</a></td>
        <td class="mono small">${esc(a.n.interface || "")}</td><td class="mono small">${esc(a.gateway)}</td>
        <td class="num">${a.hosts.toLocaleString()}</td><td>${note(a)}</td></tr>`).join("")}</tbody></table></div></div>`).join("")
      : `<p class="muted">No subnets match.</p>`;
  };
  $("snQ").addEventListener("input", (e) => { subnetsView.q = e.target.value; draw(); });
  $("snOrg")?.addEventListener("change", (e) => { subnetsView.org = e.target.value; draw(); });
  $("snProb").addEventListener("change", (e) => { subnetsView.problems = e.target.checked; draw(); });
  $("snCsv").addEventListener("click", () => {
    const cell = (v) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const lines = [["Client", "Subnet", "Name", "Router", "Interface", "Gateway", "Usable hosts", "Overlaps", "Also used at"].join(",")]
      .concat(shown().map((a) => [a.org, a.n.network, a.n.name, a.d.name, a.n.interface, a.gateway, a.hosts,
        a.clash.map((b) => b.d.name).join("; "), a.elsewhere.join("; ")].map(cell).join(",")));
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([lines.join("\r\n")], { type: "text/csv" }));
    link.download = `subnets-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  draw();
}
// --- Performance & Security dashboard (healthdash.py) ------------------------------------------------------------------
const hView = { cat: "", sev: "", org: "", q: "", busy: false, job: null, jobData: null, dismissed: null,
  fixOpen: new Set(), fixOff: {} };   // one-click fixes: which kinds show their routers, and routers un-ticked per kind
const FIX_STATE = { queued: ["Waiting", ""], backup: ["Backing up", "up-run"], applying: ["Changing", "up-run"], checking: ["Re-checking", "up-run"],
  done: ["Done", "up-done"], failed: ["Failed", "up-failed"] };
// the progress box for a one-click fix job: one line per router, updated every 1.5 s while it runs
function fixJobBox() {
  const j = hView.jobData;
  if (!j) return "";
  const n = j.items.length, fin = j.items.filter((y) => y.state === "done" || y.state === "failed").length, bad = j.items.filter((y) => y.state === "failed").length;
  return `<div class="h-job"><div class="row"><b>${esc(j.label)}</b><span class="small ${j.finished ? (bad ? "status warn" : "status ok") : "muted"}">
      ${j.finished ? `finished - ${n - bad} of ${n} done${bad ? `, ${bad} failed` : ""}` : `${fin} of ${n} finished · up to 6 routers at a time`}</span>
      <span class="spacer"></span>${bad ? `<button class="btn small" type="button" data-hjobcopy="failed" title="Copy the failed routers and their errors as text">Copy failures (${bad})</button>` : ""}
      <button class="btn small" type="button" data-hjobcopy="all" title="Copy every router and its result as text">Copy results</button>
      ${j.finished ? `<button class="btn small" type="button" id="hJobClose">Dismiss</button>` : ""}</div>
    <div class="bar"><i data-pct="${n ? Math.round(100 * fin / n) : 100}"></i></div>
    <div class="table-wrap"><table class="h-job-list"><tbody>${j.items.map((y) => `<tr><td><a href="#router/${y.device_id}">${esc(y.router)}</a></td>
      <td><span class="pill ${FIX_STATE[y.state]?.[1] || ""}">${FIX_STATE[y.state]?.[0] || esc(y.state)}</span></td>
      <td class="small ${y.state === "failed" ? "status err" : "muted"}">${esc(y.detail || "")}${FIX_STATE[y.state]?.[1] === "up-run" && y.since && j.now
        ? ` ${Math.max(0, Math.round(j.now - y.since))} s${y.state === "backup" && j.now - y.since > 30 ? " - a large router's backup can take up to 3 minutes" : ""}` : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
}
async function followFixJob() {
  clearTimeout(hView.poll);
  const id = hView.job;
  if (!id) return;
  let data;
  try { data = await api(`/api/health-dash/fix/${id}`); } catch (e) { if (hView.job === id) { hView.job = hView.jobData = null; hView.busy = false; } return; }
  if (hView.job !== id) return;   // dismissed (or another job started) while this was loading
  hView.jobData = data;
  hView.busy = !hView.jobData.finished;
  if (view !== "health") return;
  if ($("hJob")) { $("hJob").innerHTML = fixJobBox(); setBars($("hJob")); $("hJobClose")?.addEventListener("click", closeFixJob); }
  if (hView.jobData.finished) { if (!hView.shownDone) { hView.shownDone = true; healthPage().catch(() => {}); } return; }   // refresh the findings once
  hView.poll = setTimeout(followFixJob, 1500);
}
// Copy failures / Copy all: the job as plain text (one router per line) - for a ticket, an email or support
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) { /* not allowed here: fall back to a selection */ }
  const ta = document.createElement("textarea");
  ta.value = text; ta.setAttribute("readonly", ""); ta.className = "offscreen";
  document.body.appendChild(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
  ta.remove();
  return ok;
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-hjobcopy]");
  const j = hView.jobData;
  if (!b || !j) return;
  const rows = j.items.filter((y) => b.dataset.hjobcopy === "all" || y.state === "failed");
  const n = j.items.length, bad = j.items.filter((y) => y.state === "failed").length;
  const text = [`${j.label} - ${j.finished ? "finished" : "running"}: ${n - bad - j.items.filter((y) => y.state !== "done" && y.state !== "failed").length} done, ${bad} failed, ${n} routers`
    + ` (TikManager ${me.version || "?"}, ${new Date().toLocaleString()})`,
    ...rows.map((y) => `${y.router}\t${FIX_STATE[y.state]?.[0] || y.state}\t${y.detail || ""}`)].join("\n");
  const ok = await copyText(text);
  const was = b.textContent;
  b.textContent = ok ? `Copied ${rows.length} line${rows.length === 1 ? "" : "s"}` : "Couldn't copy - select the list and press Ctrl+C";
  setTimeout(() => { if (b.isConnected) b.textContent = was; }, 2500);
});
function closeFixJob() {
  const id = hView.job;
  hView.dismissed = id; hView.job = hView.jobData = null; hView.busy = false; clearTimeout(hView.poll);
  if ($("hJob")) $("hJob").innerHTML = "";
  if (id) post(`/api/health-dash/fix/${id}/dismiss`).catch(() => {});   // stays closed after a reload too
}
const SEV_PILL = { critical: "up-failed", high: "up-failed", medium: "up-run", low: "" };
async function healthPage() {
  const x = await api("/api/health-dash");
  const all = x.findings, f = all.filter((y) => !y.accepted), accepted = all.filter((y) => y.accepted);
  const count = (fn) => f.filter(fn).length;
  const routersWith = (fn) => new Set(f.filter(fn).map((y) => y.device_id)).size;
  const tile = (cat, label, sub) => { const n = routersWith((y) => y.category === cat); const worst = f.find((y) => y.category === cat)?.severity;
    return `<button type="button" class="tile ${n ? (worst === "critical" || worst === "high" ? "bad" : "warn") : "good"} h-tile ${hView.cat === cat ? "sel" : ""}" data-hcat="${cat}">
      <div class="l">${label}</div><div class="v">${n}</div><div class="small muted">${n ? `router${n === 1 ? "" : "s"} · ${count((y) => y.category === cat)} finding${count((y) => y.category === cat) === 1 ? "" : "s"}` : sub}</div></button>`; };
  const orgs = [...new Set(f.map((y) => y.org).filter(Boolean))].sort();
  $("main").innerHTML = `<div class="row"><div><h1>Router health</h1>
      <p class="muted">Every router checked for internet problems, performance, open ports and exposed services, weak encryption and old VPN technologies,
        VPN problems, updates and backups - from what TikManager already reads (VPN and service settings every 15 minutes, read-only).</p></div>
      <span class="spacer"></span><span class="small muted">updates every minute</span></div>
    <div class="tiles">
      <button type="button" class="tile tile-btn ${count((y) => y.severity === "critical") ? "bad" : "good"} ${hView.sev === "critical" ? "sel" : ""}" data-hsev="critical"><div class="l">Critical</div><div class="v">${count((y) => y.severity === "critical")}</div><div class="small muted">fix first</div></button>
      <button type="button" class="tile tile-btn ${count((y) => y.severity === "high") ? "warn" : "good"} ${hView.sev === "high" ? "sel" : ""}" data-hsev="high"><div class="l">High</div><div class="v">${count((y) => y.severity === "high")}</div><div class="small muted">high and up</div></button>
      <div class="tile good"><div class="l">Routers with nothing to fix</div><div class="v">${x.clean}</div><div class="small muted">of ${x.routers} (${x.online} online)</div></div></div>
    <div class="tiles h-cats">${tile("Internet", "Internet", "links and lines fine")}${tile("Performance", "Performance", "CPU, memory, storage OK")}
      ${tile("Exposure", "Open ports &amp; services", "nothing exposed")}${tile("Encryption", "Weak encryption / old VPNs", "strong everywhere")}
      ${tile("VPN", "VPN problems", "tunnels up")}${tile("Updates", "Updates &amp; CVEs", "up to date")}${tile("Backups", "Backups", "all recent")}${tile("Hygiene", "Hygiene", "admin user, NTP")}</div>
    ${x.unread ? `<p class="small muted">${x.unread} online router${x.unread === 1 ? " hasn't" : "s haven't"} had their settings read yet - service, firewall and cipher checks fill in within 15 minutes.</p>` : ""}
    <div class="card" id="hFindings"><div class="row">
      <select id="hSev" aria-label="Severity"><option value="">Any severity</option><option value="critical">Critical</option><option value="high">High and up</option><option value="medium">Medium and up</option></select>
      <select id="hCat" aria-label="Category"><option value="">All categories</option>${x.categories.map((c) => `<option>${c}</option>`).join("")}</select>
      ${orgs.length > 1 ? `<select id="hOrg" aria-label="Client"><option value="">All clients</option>${orgs.map((o) => `<option>${esc(o)}</option>`).join("")}</select>` : ""}
      <input id="hQ" type="search" placeholder="Search routers and findings" value="${esc(hView.q)}">
      ${accepted.length ? `<label class="chk"><input type="checkbox" id="hAcc" ${hView.acc ? "checked" : ""}> Show accepted (${accepted.length})</label>` : ""}
      <span class="spacer"></span><span class="small muted" id="hCount"></span></div>
      <div id="hJob">${fixJobBox()}</div>
      <div id="hFixes"></div>
      <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Router</th><th>Finding</th><th>Details</th><th>How to fix</th></tr></thead><tbody id="hRows"></tbody></table></div></div>`;
  const draw = () => {
    const rank = { critical: 0, high: 1, medium: 2, low: 3 }, q = hView.q.toLowerCase();
    const rows = (hView.acc ? all : f).filter((y) => (!hView.cat || y.category === hView.cat) && (!hView.sev || rank[y.severity] <= rank[hView.sev]) && (!hView.org || y.org === hView.org)
      && (!q || `${y.router} ${y.org} ${y.title} ${y.detail}`.toLowerCase().includes(q)));
    $("hCount").textContent = `${rows.length} of ${f.length} findings${accepted.length ? ` · ${accepted.length} accepted` : ""}`;
    $("hRows").innerHTML = rows.map((y) => `<tr><td><span class="pill ${SEV_PILL[y.severity]}">${y.severity}</span><div class="small muted">${esc(y.category)}</div></td>
      <td><a href="#router/${y.device_id}">${esc(y.router)}</a>${y.org ? `<div class="small muted">${esc(y.org)}</div>` : ""}</td>
      <td><b>${esc(y.title)}</b>${y.accepted ? `<div><span class="pill up-cancelled">Accepted</span></div>` : ""}</td><td class="small">${esc(y.detail)}</td>
      <td class="small muted">${y.accepted ? `<b>Accepted</b> by ${esc(y.accepted.by)} ${ago(y.accepted.at)}: ${esc(y.accepted.reason)}
          ${canWrite() ? `<div><button class="btn small" type="button" data-hunacc="${y.accepted.id}">Undo</button></div>` : ""}` : `${esc(y.fix)}
        <div class="row h-acts">${y.fix_id && canWrite() ? `<button class="btn small" type="button" data-hfix="${y.fix_id}" data-hdev="${y.device_id}" ${hView.busy ? "disabled" : ""} title="${esc(x.fixes[y.fix_id].effect)}">Fix</button>` : ""}
          ${canWrite() ? `<button class="btn small" type="button" data-hacc="${esc(y.title)}" data-hdev="${y.device_id}" title="Not a problem on this router (e.g. the port is blocked from the internet) - record why; it leaves the list and shows as a documented exception in compliance reports">Accept…</button>` : ""}</div>`}</td></tr>`).join("")
      || `<tr><td colspan="5" class="muted">${f.length ? "Nothing matches." : "Nothing to fix - every router passes every check."}</td></tr>`;
    // one-click fixes for what's shown (filters apply): one line per kind of fix, Fix all
    const groups = {};
    const orgOf = {};
    rows.filter((y) => y.fix_id && !y.accepted).forEach((y) => { (groups[y.fix_id] ||= new Map()).set(y.device_id, y.router); orgOf[y.device_id] = y.org; });
    document.querySelectorAll("[data-hacc]").forEach((b) => b.addEventListener("click", async () => {
      const r = rows.find((y) => String(y.device_id) === b.dataset.hdev && y.title === b.dataset.hacc);
      const reason = prompt(`Accept "${b.dataset.hacc}" on ${r?.router || "this router"}?\n\nWhy is it not a problem here? This goes in compliance reports.\n(e.g. "FTP backs up the switches and phone system; port 21 is blocked from the internet")`);
      if (reason == null) return;
      try { await post("/api/exceptions", { device_id: Number(b.dataset.hdev), key: `hd:${b.dataset.hacc}`, reason }); healthPage().catch(() => {}); }
      catch (e) { alert(e.message); }
    }));
    document.querySelectorAll("[data-hunacc]").forEach((b) => b.addEventListener("click", async () => {
      try { await post(`/api/exceptions/${b.dataset.hunacc}/delete`); healthPage().catch(() => {}); } catch (e) { alert(e.message); }
    }));
    const keys = Object.keys(groups);
    $("hFixes").innerHTML = keys.length && canWrite() ? `<div class="h-fixes"><b>One-click fixes</b> <span class="small muted">for the findings shown - each router is backed up
        first, then the one setting is changed and the router re-checked</span>${keys.map((k) => {
          const off = hView.fixOff[k] || new Set(), all = [...groups[k].entries()], pick = all.filter(([id]) => !off.has(id)), open = hView.fixOpen.has(k);
          return `<div class="h-fix"><div><b>${esc(x.fixes[k].label)}</b>
            <span class="small muted">${groups[k].size} router${groups[k].size === 1 ? "" : "s"} · ${esc(x.fixes[k].effect)}</span>
            <a href="#" class="small" data-hfixlist="${k}">${open ? "Hide routers" : "Show routers - pick which"}</a></div>
            <button class="btn small primary" type="button" data-hfixall="${k}" ${hView.busy || !pick.length ? "disabled" : ""}>${pick.length === all.length
              ? `Fix ${all.length === 1 ? "it" : `all ${all.length}`}` : `Fix ${pick.length} selected`}</button></div>
          ${open ? `<div class="h-fix-list"><div class="small"><a href="#" data-hfixpick="${k}" data-v="all">All</a> · <a href="#" data-hfixpick="${k}" data-v="none">None</a></div>
            ${all.map(([id, name]) => `<label class="chk"><input type="checkbox" data-hfixsel="${k}" value="${id}" ${off.has(id) ? "" : "checked"}> ${esc(name)}${orgOf[id] ? ` <span class="small muted">${esc(orgOf[id])}</span>` : ""}</label>`).join("")}</div>` : ""}`; }).join("")}</div>` : "";
    document.querySelectorAll("[data-hfixall]").forEach((b) => b.addEventListener("click", () => {
      const off = hView.fixOff[b.dataset.hfixall] || new Set();
      runFix(b.dataset.hfixall, [...groups[b.dataset.hfixall].entries()].filter(([id]) => !off.has(id)));
    }));
    document.querySelectorAll("[data-hfixlist]").forEach((a) => a.addEventListener("click", (e) => {
      e.preventDefault(); const k = a.dataset.hfixlist; hView.fixOpen.has(k) ? hView.fixOpen.delete(k) : hView.fixOpen.add(k); draw(); }));
    document.querySelectorAll("[data-hfixsel]").forEach((c) => c.addEventListener("change", () => {
      const k = c.dataset.hfixsel, off = (hView.fixOff[k] ||= new Set()), id = Number(c.value);
      c.checked ? off.delete(id) : off.add(id); draw(); }));
    document.querySelectorAll("[data-hfixpick]").forEach((a) => a.addEventListener("click", (e) => {
      e.preventDefault(); const k = a.dataset.hfixpick;
      hView.fixOff[k] = a.dataset.v === "all" ? new Set() : new Set(groups[k].keys()); draw(); }));
    document.querySelectorAll("[data-hfix]").forEach((b) => b.addEventListener("click", () =>
      runFix(b.dataset.hfix, [[Number(b.dataset.hdev), rows.find((y) => String(y.device_id) === b.dataset.hdev)?.router || ""]])));
  };
  const runFix = async (fix, routers) => {
    const label = x.fixes[fix].label;
    let extra = "";
    if (fix === "www_tm") {   // who else may still use WebFig over plain HTTP (e.g. the client's admin PC or LAN)
      extra = prompt(`${label} on ${routers.length === 1 ? routers[0][1] : `${routers.length} routers`}?\n\n${x.fixes[fix].effect}\n\n`
        + "Also allow these addresses / networks to use WebFig over HTTP (optional, comma-separated - e.g. 192.168.10.0/24). Leave blank for TikManager only:", "");
      if (extra == null) return;
    } else if (!confirm(`${label} on ${routers.length === 1 ? routers[0][1] : `${routers.length} routers`}?\n\nEach router is backed up first. ${x.fixes[fix].effect}`)) return;
    hView.busy = true;
    document.querySelectorAll("[data-hfixall], [data-hfix]").forEach((b) => { b.disabled = true; });
    try {
      const r = await post("/api/health-dash/fix", { items: routers.map(([id]) => ({ device_id: id, fix, extra })) });
      hView.job = r.job; hView.shownDone = false;
      hView.jobData = { label, finished: null, items: routers.map(([id, name]) => ({ device_id: id, router: name, state: "queued", detail: "" })) };
      $("hJob").innerHTML = fixJobBox(); setBars($("hJob"));
      $("hJob").scrollIntoView({ block: "nearest" });
      followFixJob();
    } catch (e) { hView.busy = false; $("hJob").innerHTML = `<p class="status err">${esc(e.message)}</p>`; draw(); }
  };
  ["hSev", "hCat", "hOrg"].forEach((id) => { const el = $(id); if (!el) return; const k = { hSev: "sev", hCat: "cat", hOrg: "org" }[id]; el.value = hView[k];
    el.addEventListener("change", (e) => { hView[k] = e.target.value; draw(); document.querySelectorAll("[data-hcat]").forEach((t) => t.classList.toggle("sel", t.dataset.hcat === hView.cat));
      document.querySelectorAll("[data-hsev]").forEach((t) => t.classList.toggle("sel", t.dataset.hsev === hView.sev)); }); });
  $("hQ").addEventListener("input", (e) => { hView.q = e.target.value; draw(); });
  $("hAcc")?.addEventListener("change", (e) => { hView.acc = e.target.checked; draw(); });
  document.querySelectorAll("[data-hcat]").forEach((t) => t.addEventListener("click", () => {
    hView.cat = hView.cat === t.dataset.hcat ? "" : t.dataset.hcat; $("hCat").value = hView.cat; draw();
    document.querySelectorAll("[data-hcat]").forEach((b) => b.classList.toggle("sel", b.dataset.hcat === hView.cat)); }));
  // the Critical / High tiles: filter the findings to that severity and jump to the list
  document.querySelectorAll("[data-hsev]").forEach((t) => t.addEventListener("click", () => {
    hView.sev = hView.sev === t.dataset.hsev ? "" : t.dataset.hsev; hView.cat = "";
    if ($("hSev")) $("hSev").value = hView.sev; if ($("hCat")) $("hCat").value = ""; draw();
    document.querySelectorAll("[data-hsev]").forEach((b) => b.classList.toggle("sel", b.dataset.hsev === hView.sev));
    document.querySelectorAll("[data-hcat]").forEach((b) => b.classList.remove("sel"));
    $("hFindings")?.scrollIntoView({ behavior: "smooth", block: "start" }); }));
  draw();
  setBars($("hJob"));
  $("hJobClose")?.addEventListener("click", closeFixJob);
  // a fix job still running (or just finished) - also after a reload or coming back to the page
  if (!hView.job && x.fix_job && x.fix_job !== hView.dismissed) { hView.job = x.fix_job; hView.shownDone = true; }
  if (hView.job && !hView.poll_on) { hView.poll_on = true; followFixJob().finally(() => { hView.poll_on = false; }); }
}

// --- What's new: a tour of everything since the last full release (whatsnew.py) ---------------------------------------
// On load it shows the slides this person hasn't acknowledged; "Got it - don't show again" acknowledges them until the
// next full release. Closing (x, Esc, Remind me later) shows them again next time. The top bar's "What's new" shows all.
async function whatsNew(all, release) {
  let x;
  try { x = await api(release ? `/api/whats-new?release=${encodeURIComponent(release)}` : "/api/whats-new"); } catch (e) { if (release) alert(e.message); return; }
  if (!release) $("wnOpen")?.classList.toggle("hidden", !x.slides.length);
  if ($("wnOpen") && !$("wnOpen").dataset.wired) { $("wnOpen").dataset.wired = "1"; $("wnOpen").addEventListener("click", () => whatsNew(true)); }
  const slides = all ? x.slides : x.slides.filter((s) => x.unseen.includes(s.id));
  if (!slides.length || (!all && me.viewing_as)) return;
  const dlg = $("wnDlg");
  let i = 0;
  const ack = async () => { try { await post("/api/whats-new/seen", { ids: x.slides.map((s) => s.id) }); } catch (e) { /* view-as is read-only */ } dlg.close(); };
  const draw = () => {
    const s = slides[i], last = i === slides.length - 1;
    dlg.innerHTML = `<div class="wn-head"><div><b id="wnTitle">What's new in TikManager ${esc(x.release.replace(/\.0$/, ""))}</b>
        <div class="small muted">everything since ${esc(x.since)} · ${i + 1} of ${slides.length}</div></div>
        <button class="icon-btn" type="button" id="wnX" aria-label="Close" title="Close - show me again next time">✕</button></div>
      <div class="wn-body">${s.img ? `<img class="wn-img" src="/whatsnew/${esc(s.img)}.jpg" alt="${esc(s.title)}">` : ""}
        <h2>${esc(s.title)}</h2><p>${esc(s.text)}</p>
        ${s.view ? `<a href="#${esc(s.view)}" id="wnShow" class="small">Show me →</a>` : ""}</div>
      <div class="wn-dots">${slides.map((_, k) => `<button type="button" class="${k === i ? "on" : ""}" data-wnk="${k}" aria-label="Slide ${k + 1}"></button>`).join("")}</div>
      <div class="wn-foot">
        <button class="btn" type="button" id="wnBack" ${i ? "" : "disabled"}>← Back</button>
        <span class="spacer"></span>
        ${x.history ? (last ? `<button class="btn primary" type="button" id="wnLater">Close</button>` : `<button class="btn primary" type="button" id="wnNext">Next →</button>`)
          : last ? `<button class="btn" type="button" id="wnLater">Remind me later</button>
          <button class="btn primary" type="button" id="wnAck">Got it - don't show again</button>`
          : `<button class="linkish small" type="button" id="wnAck">Don't show again</button><button class="btn primary" type="button" id="wnNext">Next →</button>`}</div>`;
    $("wnX").addEventListener("click", () => dlg.close());
    $("wnBack").addEventListener("click", () => { i--; draw(); });
    $("wnNext")?.addEventListener("click", () => { i++; draw(); });
    $("wnLater")?.addEventListener("click", () => dlg.close());
    $("wnAck")?.addEventListener("click", ack);
    $("wnShow")?.addEventListener("click", () => dlg.close());
    dlg.querySelectorAll("[data-wnk]").forEach((b) => b.addEventListener("click", () => { i = +b.dataset.wnk; draw(); }));
  };
  dlg.onkeydown = (e) => {
    if (e.key === "ArrowRight" && i < slides.length - 1) { i++; draw(); }
    if (e.key === "ArrowLeft" && i > 0) { i--; draw(); }
  };
  draw();
  if (!dlg.open) dlg.showModal();
}

const fullTime = (t) => new Date(t * 1000).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
// Version & updates > What's new in past releases: this release line and the 5 before it, from the installed changelog
const mdInline = (t) => esc(t).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>");   // escaped first
async function wnHistory() {
  const box = $("wnHist");
  let h;
  try { h = await api("/api/whats-new/history"); } catch (e) { box.innerHTML = `<p class="small status err">${esc(e.message)}</p>`; return; }
  if (!h.length) { box.innerHTML = `<p class="small muted">No release notes found in this installation.</p>`; return; }
  const day = (d) => { const t = Date.parse(d); return Number.isNaN(t) ? esc(d) : new Date(t + 43200000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }); };
  box.innerHTML = h.map((l, i) => {
    const first = l.releases[l.releases.length - 1], newest = l.releases[0];
    return `<div class="wnh"><div class="row"><b>${esc(l.line)}</b>${i === 0 ? ` <span class="pill up-done">this version</span>` : ""}
        <span class="small muted">${day(first.date)}${l.releases.length > 1 ? ` · latest ${esc(newest.version)}, ${day(newest.date)}` : ""}</span><span class="spacer"></span>
        ${l.tour ? `<button class="btn small" type="button" data-wntour="${esc(l.tour)}">Tour</button>` : ""}
        <button class="btn small" type="button" data-wnnotes="${i}">Release notes</button></div>
      <div class="wnh-notes" id="wnN${i}" hidden>${l.releases.map((r) => `<h4>${esc(r.version)} <span class="small muted">${day(r.date)}</span></h4>
        ${(() => { let out = "", ul = false; for (const b of r.blocks) {
          if (b.kind === "li") { if (!ul) { out += "<ul>"; ul = true; } out += `<li>${mdInline(b.text)}</li>`; }
          else { if (ul) { out += "</ul>"; ul = false; } out += `<p>${mdInline(b.text)}</p>`; } }
          return out + (ul ? "</ul>" : ""); })()}`).join("")}</div></div>`;
  }).join("");
  box.querySelectorAll("[data-wntour]").forEach((b) => b.addEventListener("click", () => whatsNew(true, b.dataset.wntour)));
  box.querySelectorAll("[data-wnnotes]").forEach((b) => b.addEventListener("click", () => {
    const n = $(`wnN${b.dataset.wnnotes}`); n.hidden = !n.hidden; b.textContent = n.hidden ? "Release notes" : "Hide notes"; }));
}

// --- Message Center (messages.py): the bell, top right - release notes and notices, acknowledged per person -------------
const msgView = { all: false, open: null, sel: new Set(), ackOpen: false };   // ackOpen: the open message was just clicked - acknowledge it
const msgDay = (t) => new Date(t * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
const blocksHtml = (blocks) => { let out = "", ul = false; for (const b of blocks) {
  if (b.kind === "li") { if (!ul) { out += "<ul>"; ul = true; } out += `<li>${mdInline(b.text)}</li>`; }
  else { if (ul) { out += "</ul>"; ul = false; } out += `<p>${mdInline(b.text)}</p>`; } }
  return out + (ul ? "</ul>" : ""); };
function setBell(n) {
  const el = $("bellN");
  if (!el) return;
  el.textContent = n > 99 ? "99+" : String(n);
  el.classList.toggle("hidden", !n);
  $("bellBtn").title = n ? `${n} unread message${n === 1 ? "" : "s"}` : "Messages";
}
async function refreshBell() { try { setBell((await api("/api/messages/count")).unread); } catch (e) { /* signed out or offline */ } }
async function bellPop() {
  const pop = $("bellPop");
  if (!pop.classList.contains("hidden")) return closeBell();
  pop.classList.remove("hidden");
  $("bellBtn").setAttribute("aria-expanded", "true");
  pop.innerHTML = `<p class="small muted">Loading…</p>`;
  let x;
  try { x = await api("/api/messages"); } catch (e) { pop.innerHTML = `<p class="small status err">${esc(e.message)}</p>`; return; }
  setBell(x.unread);
  pop.innerHTML = `<div class="row bell-head"><b>Messages</b><span class="spacer"></span>${x.unread ? `<button class="linkish small" type="button" id="bellAll">Acknowledge all (${x.unread})</button>` : ""}</div>
    ${x.messages.length ? `<div class="bell-list">${x.messages.slice(0, 6).map((m) => `<button type="button" class="bell-item" data-bmsg="${m.id}">
        <span class="bell-t">${esc(m.title)}</span><span class="small muted">${m.kind === "release" ? "Release notes" : "Notice"} · ${msgDay(m.ts)}</span></button>`).join("")}</div>
      ${x.messages.length > 6 ? `<p class="small muted">${x.messages.length - 6} more unread</p>` : ""}` : `<p class="small muted">You're all caught up.</p>`}
    <div class="bell-foot"><button class="btn small" type="button" id="bellCenter">Message Center</button></div>`;
  pop.querySelectorAll("[data-bmsg]").forEach((b) => b.addEventListener("click", () => { closeBell(); msgView.all = false; msgView.open = +b.dataset.bmsg; msgView.ackOpen = true; go("messages"); }));
  $("bellCenter").addEventListener("click", () => { closeBell(); go("messages"); });
  $("bellAll")?.addEventListener("click", async () => { const r = await post("/api/messages/ack", { all: true }); setBell(r.unread); closeBell(); if (view === "messages") messagesPage(); });
}
function closeBell() { $("bellPop")?.classList.add("hidden"); $("bellBtn")?.setAttribute("aria-expanded", "false"); }

// --- Help menu (the "?" icon): a small dropdown to the Help Center's Manual and Knowledge Base -----------------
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
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    const open = pop.classList.toggle("hidden");
    btn.setAttribute("aria-expanded", open ? "false" : "true");
  });
}
function closeHelp() { $("helpPop")?.classList.add("hidden"); $("helpBtn")?.setAttribute("aria-expanded", "false"); }

async function messagesPage() {
  const x = await api(`/api/messages${msgView.all ? "?all=1" : ""}`);
  setBell(x.unread);
  msgView.sel = new Set([...msgView.sel].filter((id) => x.messages.some((m) => m.id === id)));
  const opened = msgView.open;
  if (msgView.ackOpen && opened && x.messages.some((m) => m.id === opened && !m.acked)) {   // clicking a message open acknowledges it (once)
    const r = await post("/api/messages/ack", { ids: [opened] }); setBell(r.unread); x.unread = r.unread;
    x.messages.forEach((m) => { if (m.id === opened) m.acked = true; });
  }
  msgView.ackOpen = false;
  $("main").innerHTML = `<div class="row"><div><h1>Message Center</h1><p class="muted">News about TikManager: each new version's release notes${x.can_post ? " and notices you post" : " and notices from your administrators"}.
      Acknowledge a message and it stops counting on the bell; it stays here under All.</p></div></div>
    <div class="card">
      <div class="row msg-bar"><div class="seg" role="group" aria-label="Show"><button type="button" data-mall="0" class="${msgView.all ? "" : "on"}">Unread (${x.unread})</button>
          <button type="button" data-mall="1" class="${msgView.all ? "on" : ""}">All</button></div>
        <span class="spacer"></span>
        ${x.messages.length ? `<label class="chk small"><input type="checkbox" id="msgSelAll" ${msgView.sel.size && msgView.sel.size === x.messages.length ? "checked" : ""}> Select all</label>` : ""}
        <button class="btn small" type="button" id="msgAckSel" ${msgView.sel.size ? "" : "disabled"}>Acknowledge selected</button>
        ${msgView.all ? `<button class="btn small" type="button" id="msgUnack" ${msgView.sel.size ? "" : "disabled"}>Mark unread</button>` : ""}
        ${x.unread ? `<button class="btn primary small" type="button" id="msgAckAll">Acknowledge all (${x.unread})</button>` : ""}</div>
      ${x.messages.length ? `<div class="msg-list">${x.messages.map((m) => `<div class="msg ${m.acked ? "" : "unread"} ${opened === m.id ? "open" : ""}">
          <div class="msg-row"><input type="checkbox" data-msel="${m.id}" ${msgView.sel.has(m.id) ? "checked" : ""} aria-label="Select ${esc(m.title)}">
            <button type="button" class="msg-title" data-mopen="${m.id}" aria-expanded="${opened === m.id}">${m.acked ? "" : `<span class="dot msg-dot"></span>`}${esc(m.title)}</button>
            <span class="pill ${m.kind === "release" ? "up-run" : "up-sched"}">${m.kind === "release" ? "Release notes" : m.always ? "Guide" : m.audience === "all" ? "Notice · everyone" : "Notice"}</span>
            <span class="small muted nowrap">${msgDay(m.ts)}</span></div>
          ${opened === m.id ? `<div class="msg-body">${blocksHtml(m.blocks) || `<p class="muted small">No details.</p>`}
            <div class="row small muted">From ${esc(m.created_by || "TikManager")}<span class="spacer"></span>
              ${x.can_post ? `<button class="linkish small" type="button" data-mdel="${m.id}">Delete for everyone</button>` : ""}</div></div>` : ""}</div>`).join("")}</div>`
        : `<p class="muted">${msgView.all ? "No messages yet." : "You're all caught up - nothing unread."}</p>`}
    </div>
    ${x.can_post ? `<details class="card msg-post"><summary><b>Post a message</b> <span class="small muted">(administrators)</span></summary>
      <label class="field">Title <input id="mpTitle" maxlength="150"></label>
      <label class="field">Message <textarea id="mpBody" rows="5" placeholder="Plain text. Lines starting with '- ' become bullets; **bold** and \`code\` work."></textarea></label>
      <label class="field">For <select id="mpAud"><option value="tech">Technicians</option><option value="all">Everyone (technicians and client users)</option></select></label>
      <label class="chk"><input type="checkbox" id="mpAlways"> Show to new users too - people who get an account later see it as well (otherwise only accounts that exist now, or are made within 14 days)</label>
      <div class="actions"><button class="btn primary" type="button" id="mpSend">Post</button><span class="status small" id="mpMsg"></span></div></details>` : ""}`;
  const again = () => messagesPage().catch((e) => { $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; });
  $("main").querySelectorAll("[data-mall]").forEach((b) => b.addEventListener("click", () => { msgView.all = b.dataset.mall === "1"; msgView.sel.clear(); again(); }));
  $("main").querySelectorAll("[data-mopen]").forEach((b) => b.addEventListener("click", () => { const id = +b.dataset.mopen; msgView.open = msgView.open === id ? null : id; msgView.ackOpen = !!msgView.open; again(); }));
  $("main").querySelectorAll("[data-msel]").forEach((c) => c.addEventListener("change", () => { c.checked ? msgView.sel.add(+c.dataset.msel) : msgView.sel.delete(+c.dataset.msel); again(); }));
  $("msgSelAll")?.addEventListener("change", (e) => { msgView.sel = e.target.checked ? new Set(x.messages.map((m) => m.id)) : new Set(); again(); });
  $("msgAckSel")?.addEventListener("click", async () => { const r = await post("/api/messages/ack", { ids: [...msgView.sel] }); msgView.sel.clear(); setBell(r.unread); again(); });
  $("msgUnack")?.addEventListener("click", async () => { const r = await post("/api/messages/unack", { ids: [...msgView.sel] }); msgView.sel.clear(); setBell(r.unread); again(); });
  $("msgAckAll")?.addEventListener("click", async () => { const r = await post("/api/messages/ack", { all: true }); msgView.sel.clear(); setBell(r.unread); again(); });
  $("main").querySelectorAll("[data-mdel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Delete this message for everyone?")) return;
    await post(`/api/messages/${b.dataset.mdel}/delete`); msgView.open = null; again();
  }));
  $("mpSend")?.addEventListener("click", async () => {
    try { await post("/api/messages/post", { title: $("mpTitle").value, body: $("mpBody").value, audience: $("mpAud").value, always: $("mpAlways").checked }); msgView.all = true; again(); }
    catch (e) { $("mpMsg").textContent = e.message; $("mpMsg").className = "status small err"; }
  });
  if (opened) document.querySelector(".msg.open")?.scrollIntoView({ block: "nearest" });
}

// --- compliance: routers against CIS v8 / NIST 800-171 / PCI DSS 4.0 / HIPAA, and a client report (compliance.py) ------
const cView = { fw: "cis8", org: "", open: null, failOnly: false };
const C_PILL = { pass: "up-done", accepted: "up-done", fail: "up-failed", manual: "up-run", unknown: "up-cancelled", na: "up-cancelled" };
async function compliancePage() {
  const x = await api(`/api/compliance?fw=${cView.fw}&org=${encodeURIComponent(cView.org)}`);
  const L = x.labels, pill = (st) => `<span class="pill ${C_PILL[st]}">${esc(L[st])}</span>`;
  const names = Object.fromEntries(x.routers.map((r) => [r.id, r.name]));
  const qs = `fw=${cView.fw}&org=${encodeURIComponent(cView.org)}`;
  $("main").innerHTML = `<div class="row"><div><h1>Compliance</h1>
      <p class="muted">Routers checked against the network-device controls of common frameworks, from the settings TikManager reads (read-only).
        A router covers only its part of a framework - the report says so - so this is evidence for these controls, not a certification.</p></div></div>
    <div class="card"><div class="row">
      <select id="cFw" aria-label="Framework">${Object.entries(x.frameworks).map(([k, n]) => `<option value="${k}" ${k === x.framework ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>
      <select id="cOrg" aria-label="Client"><option value="">All clients</option>${x.orgs.map((o) => `<option value="${o.id}" ${String(o.id) === String(cView.org) ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select>
      <label class="chk"><input type="checkbox" id="cFail" ${cView.failOnly ? "checked" : ""}> Not met only</label>
      <span class="spacer"></span>
      <a class="btn primary" href="/api/compliance/report?${qs}" target="_blank" rel="noopener" title="Opens the client report - print it or save it as PDF">Client report (PDF)</a>
      <a class="btn" href="/api/compliance/report?${qs}&format=csv" download>CSV for auditors</a></div>
    ${cView.org ? "" : `<p class="small muted">Pick a client for their report; "All clients" gives a fleet-wide view.</p>`}</div>
    <div class="tiles">
      <div class="tile ${x.score == null ? "" : x.score >= 90 ? "good" : x.score >= 70 ? "warn" : "bad"}"><div class="l">Controls met</div><div class="v">${x.score == null ? "—" : `${x.score}%`}</div><div class="small muted">of the checked controls</div></div>
      <div class="tile good"><div class="l">Met</div><div class="v">${x.met}</div><div class="small muted">${x.accepted ? `${x.accepted} with an accepted exception` : "all routers pass"}</div></div>
      <button type="button" class="tile tile-btn ${x.not_met ? "bad" : "good"} ${cView.failOnly ? "sel" : ""}" data-cfail title="Show only the controls not met"><div class="l">Not met</div><div class="v">${x.not_met}</div><div class="small muted">on one router or more</div></button>
      <div class="tile ${x.review ? "warn" : "good"}"><div class="l">Needs review</div><div class="v">${x.review}</div><div class="small muted">depends on something outside the router</div></div></div>
    <div class="card" id="cControls"><div class="table-wrap"><table><thead><tr><th>Control</th><th>Requirement</th><th>Result</th><th>Routers not meeting it</th></tr></thead>
      <tbody>${x.controls.filter((c) => !cView.failOnly || c.status === "fail").map((c) => `<tr class="c-row" data-ctl="${esc(c.id)}"><td class="nowrap"><b>${esc(c.id)}</b></td>
        <td>${esc(c.title)}<div class="small muted">${c.checks.map((k) => esc(x.check_info[k].title)).join(" · ")}</div></td><td>${pill(c.status)}</td>
        <td class="small">${c.failing.length ? `${c.failing.slice(0, 4).map((i) => esc(names[i])).join(", ")}${c.failing.length > 4 ? ` +${c.failing.length - 4} more` : ""}` : ""}
          <div><a href="#" data-copen="${esc(c.id)}">${cView.open === c.id ? "Hide" : "Details"}</a></div></td></tr>
        ${cView.open === c.id ? `<tr><td></td><td colspan="3"><table class="c-detail"><tbody>${x.routers.map((r) => { const p = c.routers[r.id];
          return p.checks.map((ch, i) => `<tr>${i === 0 ? `<td rowspan="${p.checks.length}" class="nowrap"><a href="#router/${r.id}">${esc(r.name)}</a>${r.org && !cView.org ? `<div class="small muted">${esc(r.org)}</div>` : ""}</td>` : ""}
            <td class="small">${esc(ch.title)}</td><td>${pill(ch.status)}</td><td class="small">${esc(ch.evidence)}
            ${ch.status === "fail" && canWrite() && !["fips"].includes(ch.id) ? `<div class="row h-acts">${x.check_info[ch.id].fix_id ? `<a class="btn small" href="#health">Fix on Router health</a>` : ""}
              <button class="btn small" type="button" data-cacc="${esc(ch.id)}" data-cdev="${r.id}" title="Not a problem on this router - record why (shown in the report as a documented exception)">Accept…</button></div>` : ""}</td></tr>`).join(""); }).join("")}
          </tbody></table></td></tr>` : ""}`).join("")}</tbody></table></div></div>`;
  $("cFw").addEventListener("change", (e) => { cView.fw = e.target.value; cView.open = null; compliancePage(); });
  $("cOrg").addEventListener("change", (e) => { cView.org = e.target.value; compliancePage(); });
  $("cFail").addEventListener("change", (e) => { cView.failOnly = e.target.checked; compliancePage(); });
  document.querySelector("[data-cfail]")?.addEventListener("click", () => { cView.failOnly = !cView.failOnly; cView.jump = true; compliancePage(); });
  document.querySelectorAll("[data-copen]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); cView.open = cView.open === a.dataset.copen ? null : a.dataset.copen; compliancePage(); }));
  document.querySelectorAll("[data-cacc]").forEach((b) => b.addEventListener("click", async () => {
    const reason = prompt(`Accept "${x.check_info[b.dataset.cacc].title}" on ${names[b.dataset.cdev]}?\n\nWhy is it fine here? This goes in the client report as a documented exception.`);
    if (reason == null) return;
    try { await post("/api/exceptions", { device_id: Number(b.dataset.cdev), key: `cc:${b.dataset.cacc}`, reason }); compliancePage(); } catch (e) { alert(e.message); }
  }));
  if (cView.jump) { cView.jump = false; $("cControls")?.scrollIntoView({ behavior: "smooth", block: "start" }); }
}

// --- remote access: WireGuard for Windows (etc.) into this router (remoteaccess.py) ------------------------------------
const raLinks = {};   // "router:person" -> one-time download link, kept while the page is open (the server only has its hash)
// who may reach what: Everything, or only some servers and services (the router enforces it - remoteaccess.ra_access)
function raAccessEditor(el, acc, services) {
  const opts = Object.entries(services).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("");
  const row = (e = {}) => `<div class="row ra-acc-row u-accrow">
      <input class="raHost mono u-w190" placeholder="server IP, e.g. 192.168.1.20" value="${esc(e.host || "")}">
      <select class="raSvc">${opts}</select>
      <select class="raProto" ${e.service === "custom" ? "" : "hidden"}><option value="tcp">TCP</option><option value="udp">UDP</option></select>
      <input class="raPorts u-w120" placeholder="ports, e.g. 8080" value="${esc(e.service === "custom" ? e.ports || "" : "")}" ${e.service === "custom" ? "" : "hidden"}>
      <button class="btn small" type="button" data-rarm title="Remove">✕</button></div>`;
  el.innerHTML = `<label class="chk"><input type="radio" name="raAccMode${el.id}" value="all" ${acc ? "" : "checked"}> Everything this remote access reaches</label>
    <label class="chk"><input type="radio" name="raAccMode${el.id}" value="only" ${acc ? "checked" : ""}> Only these servers</label>
    <div class="raAccList u-ml22" ${acc ? "" : "hidden"}>${(acc || [{}]).map(row).join("")}
      <button class="btn small" type="button" data-raaddrow>+ Add server</button>
      <div class="small muted">Everything else from this person is blocked by the router - even if they edit their config.</div></div>`;
  [...el.querySelectorAll(".ra-acc-row")].forEach((r, i) => { const e = (acc || [{}])[i] || {}; r.querySelector(".raSvc").value = e.service || "smb"; r.querySelector(".raProto").value = e.proto || "tcp"; });
  el.addEventListener("change", (ev) => {
    if (ev.target.name === `raAccMode${el.id}`) el.querySelector(".raAccList").hidden = ev.target.value !== "only";
    if (ev.target.classList.contains("raSvc")) { const r = ev.target.closest(".ra-acc-row"); const c = ev.target.value === "custom"; r.querySelector(".raProto").hidden = !c; r.querySelector(".raPorts").hidden = !c; }
  });
  el.addEventListener("click", (ev) => {
    if (ev.target.closest("[data-rarm]")) { ev.target.closest(".ra-acc-row").remove(); }
    if (ev.target.closest("[data-raaddrow]")) { ev.target.insertAdjacentHTML("beforebegin", row()); const r = [...el.querySelectorAll(".ra-acc-row")].pop(); r.querySelector(".raSvc").value = "smb"; }
  });
  // value(): null = everything; [] entries otherwise
  return () => el.querySelector(`input[name="raAccMode${el.id}"]:checked`).value === "all" ? null
    : [...el.querySelectorAll(".ra-acc-row")].filter((r) => r.querySelector(".raHost").value.trim()).map((r) => ({
      host: r.querySelector(".raHost").value.trim(), service: r.querySelector(".raSvc").value, proto: r.querySelector(".raProto").value, ports: r.querySelector(".raPorts").value.trim() }));
}
async function raTab(d, note) {
  const root = $("raRoot");
  if (!root) return;
  rView.hold = false;
  let x;
  try { x = await api(`/api/devices/${d.id}/ra?live=1`); }
  catch (e) { root.innerHTML = `<div class="card"><h2>Remote access</h2><p class="status err">${esc(e.message)}</p></div>`; return; }
  if (!$("raRoot")) return;
  const srv = x.server, cfg = srv || x.suggest, rw = canWrite();
  const nets = [...new Set([...(x.networks || []).map((n) => n.network), ...(cfg.routes || [])])];
  const netName = (n) => (x.networks.find((y) => y.network === n) || {}).name || "";
  const day = (ts) => { if (!ts) return ""; const t = new Date(ts * 1000); return `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, "0")}-${String(t.getDate()).padStart(2, "0")}`; };
  const endOfDay = (v) => v ? new Date(`${v}T23:59:59`).getTime() / 1000 : "";   // this browser's end of that day
  const soon = (u) => u.expires_at && u.expires_at - Date.now() / 1000 < 3 * 86400;
  const userRows = (x.users || []).map((u) => `<tr id="raU${u.id}"${u.disabled ? ' class="row-off"' : ""}><td><b>${esc(u.name)}</b>${u.disabled ? ' <span class="pill up-cancelled">Disabled</span>' : ""}
      <div class="small muted">added ${ago(u.created_at)} by ${esc(u.created_by || "?")}</div>
      <div class="small">Access: <b>${esc(u.access_text)}</b> ${rw ? `<a href="#" data-raacc="${u.id}">change</a>` : ""}</div>
      <div id="raAccEd${u.id}" class="ra-acc" hidden></div>
      ${rw ? `<div class="small"><label>Expires <input type="date" class="raExp" data-id="${u.id}" value="${day(u.expires_at)}" min="${day(Date.now() / 1000 + 86400)}"></label>
        ${u.expires_at ? `<span class="${soon(u) ? "status warn" : "muted"}">${soon(u) ? "soon - " : ""}access is revoked at the end of that day</span>` : `<span class="muted">never</span>`}</div>`
        : u.expires_at ? `<div class="small muted">expires ${day(u.expires_at)}</div>` : ""}</td>
      <td class="mono">${esc(u.ip)}</td>
      <td>${u.handshake_age == null ? `<span class="small muted">${u.on_router === false ? "missing on the router" : "never connected"}</span>`
        : `<span class="small ${u.handshake_age < 180 ? "status ok" : "muted"}"><span class="dot ${u.handshake_age < 180 ? "on" : "off"}"></span>${u.handshake_age < 180 ? "Connected" : `last ${uptime(`${u.handshake_age}s`, true)} ago`}</span>`}</td>
      <td class="small nowrap">${u.rx != null ? `↓ ${bytes(u.tx)} ↑ ${bytes(u.rx)}` : ""}</td>
      <td class="nowrap">${u.download && rw ? (raLinks[`${d.id}:${u.id}`]
          ? `<a class="btn small primary" href="${raLinks[`${d.id}:${u.id}`]}&format=ps1" download data-radl="${u.id}" title="PowerShell for your RMM (run as SYSTEM): installs WireGuard and this tunnel as an always-on service - the person never handles a file. One download only.">RMM install script</a>
             <a class="btn small" href="${raLinks[`${d.id}:${u.id}`]}" download data-radl="${u.id}" title="The .conf file to import by hand. One download only - it holds their private key, which TikManager then deletes">.conf file</a>
             <button class="btn small" type="button" data-raqr="${u.id}" title="Show the config to copy (Mac / Windows: paste into WireGuard → Add empty tunnel) or scan it as a QR code (phone). Shown once - it holds their private key, which TikManager then deletes.">Copy / QR</button>
             <div class="small muted">one reveal - pick one</div>`
          : `<button class="btn small" type="button" data-ralink="${u.id}" title="Makes a new one-time download link">Get download link</button>`)
        : u.downloaded_at ? `<span class="small muted">config handed out ${ago(u.downloaded_at)}</span>` : u.download ? `<span class="small muted">config not downloaded yet</span>` : `<span class="small muted">config expired</span>`}</td>
      <td class="nowrap">${rw ? `<button class="btn small" type="button" data-raoff="${u.id}" data-on="${u.disabled ? 1 : 0}" title="${u.disabled ? "Let them connect again with the same config" : "Stop them connecting for now - same config when you enable them again"}">${u.disabled ? "Enable" : "Disable"}</button>
        <button class="btn small danger" type="button" data-rarevoke="${u.id}" data-name="${esc(u.name)}" title="Remove them for good - their config stops working">Revoke</button>` : ""}</td></tr>`).join("");
  root.innerHTML = `
    ${note ? `<div class="card up-box avail">${note}</div>` : ""}
    <div class="card"><div class="row"><h2>Remote access</h2><span class="spacer"></span>
        ${srv ? `<span class="pill ${srv.state === "applied" ? "up-done" : srv.state === "failed" ? "up-failed" : "up-run"}">${esc({ applied: "On", failed: "Needs attention", applying: "Applying…" }[srv.state] || srv.state)}</span>` : `<span class="pill">Not set up</span>`}</div>
      <p class="small muted">People connect to this router with the free <b>WireGuard</b> app (Windows: wireguard.com/install) - faster and simpler than SSTP, no certificates.
        Each person gets their own key; revoke one without touching the others. ${x.online ? "" : "<b>The router is offline</b> - changes wait until it's back."}</p>
      <div class="ra-warn small"><b>⚠ Before you hand out access</b><ul>
        <li><b>A config is a key.</b> Anyone who has the file can connect from anywhere until you <b>Revoke</b> it - there's no password or second factor in it.</li>
        <li><b>Don't email configs.</b> Use the <b>RMM install script</b> (the person never handles a file), or a one-time secret link. After importing a .conf by hand, delete the file.</li>
        <li><b>Give each person only what they need</b> (their servers and services), and an <b>expiry date</b> for temps and contractors.</li>
        <li><b>Laptops need BitLocker</b>, and put <b>MFA on what's behind the VPN</b> (Windows / RDP sign-in, the app, Microsoft 365) - then a stolen config only reaches a login prompt.</li>
        <li><b>Watch the connection log and alerts</b>: a new address or a key used from two places is flagged.</li>
        <li><b>Compliance:</b> WireGuard on MikroTik isn't FIPS-validated - not for NIST 800-171 / CMMC (CUI). For HIPAA it fits with MFA on the systems behind it, BitLocker and the connection log.</li></ul></div>
      ${srv && srv.last_error ? `<p class="status err small">${esc(srv.last_error)}</p>` : ""}
      <div class="grid2">
        <label class="field">Address people connect to <input id="raEp" value="${esc(cfg.endpoint || "")}" placeholder="public IP or DNS name" ${rw ? "" : "disabled"}>
          <span class="small muted">The router's public IP, or a DNS name pointing at it. Behind another firewall? Forward the UDP port to this router.</span>
          <span class="small" id="raCloud">${!x.cloud ? `<span class="muted">Cloud DNS: couldn't read it${x.online ? "" : " (router offline)"}.</span>`
            : x.cloud.name ? `Cloud DNS: <span class="mono">${esc(x.cloud.name)}</span>${x.cloud.address ? ` <span class="muted">(${esc(x.cloud.address)})</span>` : ""}
                ${(cfg.endpoint || "") === x.cloud.name ? ` <span class="status ok">in use</span>` : rw ? ` <button class="btn small" type="button" id="raUseCloud">Use Cloud DNS</button>` : ""}`
            : `<span class="muted">Cloud DNS is off on this router.</span> ${rw ? `<button class="btn small" type="button" id="raUseCloud">Turn it on and use it</button>` : ""}`}</span></label>
        <label class="field">UDP port <input id="raPort" inputmode="numeric" value="${esc(cfg.port)}" ${rw ? "" : "disabled"}></label>
        <label class="field">Address range for people <input id="raPool" class="mono" value="${esc(cfg.pool)}" ${rw && !(x.users || []).length ? "" : "disabled"}>
          <span class="small muted">Each person gets one address from it; must not overlap the router's networks.${(x.users || []).length ? " Remove everyone to change it." : ""}</span></label>
        <label class="field">DNS for people <input id="raDns" value="${esc(cfg.dns || "")}" placeholder="e.g. 192.168.1.10, corp.local" ${rw ? "" : "disabled"}>
          <span class="small muted">The office DNS server${cfg.dns ? "" : " - <b>set this on a Windows domain</b>, or names like fileserver and corp.local go to the laptop's own DNS"}.
            Add the <b>domain</b> too (e.g. <span class="mono">192.168.1.10, corp.local</span>): it becomes the DNS suffix (type <span class="mono">ad</span>, get
            <span class="mono">ad.corp.local</span>), and the RMM install script also sets it on the tunnel adapter and pins the domain to the office DNS server. Only configs made after a change get it - give existing people a new config.</span></label>
      </div>
      <div class="field"><span>What goes through the tunnel</span>
        <label class="chk"><input type="radio" name="raSplit" value="1" ${cfg.split !== 0 && cfg.split !== false ? "checked" : ""} ${rw ? "" : "disabled"}> Only the office networks (recommended)</label>
        <div id="raNets" class="small u-nets">${nets.map((n) => `<label class="chk"><input type="checkbox" class="raNet" value="${esc(n)}" ${(cfg.routes || []).includes(n) ? "checked" : ""} ${rw ? "" : "disabled"}>
          <span class="mono">${esc(n)}</span> ${netName(n) ? `<span class="muted">${esc(netName(n))}</span>` : ""}</label>`).join("<br>")}
          ${rw ? `<br><input class="u-w260" id="raExtra" placeholder="add another network, e.g. 10.10.0.0/16">` : ""}</div>
        <label class="chk"><input type="radio" name="raSplit" value="0" ${cfg.split === 0 || cfg.split === false ? "checked" : ""} ${rw ? "" : "disabled"}> All traffic (their internet goes through the office too)</label></div>
      ${rw ? `<div class="actions"><button class="btn primary" type="button" id="raSave">${srv ? "Save and apply" : "Set up remote access"}</button>
        ${srv ? `<button class="btn danger" type="button" id="raRemove">Remove remote access</button>` : ""}<span class="status" id="raStatus"></span></div>
        <p class="small muted">${srv ? "Saving re-applies the router side (people stay connected)." : "TikManager backs the router up first, then adds a WireGuard interface, its address and the firewall rules - all tagged so they can be removed exactly."}</p>` : ""}
      ${x.live_error ? `<p class="small status err">Couldn't read live status: ${esc(x.live_error)}</p>` : ""}</div>
    ${srv ? `<div class="card"><div class="row"><h2>People (${(x.users || []).length})</h2></div>
      ${rw && srv.state === "applied" ? `<div class="row"><input class="u-w320" id="raName" placeholder="Name - e.g. Jane Smith - Laptop" maxlength="60">
        <label class="small">Expires (optional) <input type="date" id="raNewExp" min="${day(Date.now() / 1000 + 86400)}"></label>
        <button class="btn primary" type="button" id="raAdd">Add person</button><span class="status" id="raUStatus"></span></div>
        <div class="small u-reach"><b>What they may reach</b><div id="raNewAcc"></div></div>` : ""}
      ${(x.users || []).length ? `<div class="table-wrap"><table><thead><tr><th>Person</th><th>Address</th><th>Status</th><th>Traffic</th><th>Config</th><th></th></tr></thead><tbody>${userRows}</tbody></table></div>`
        : `<p class="muted small">Nobody yet - add a person to get their WireGuard config.</p>`}
      <div class="u-mt14">
        <h3 class="u-m0">Connect on Windows</h3>
        <p class="small muted">Once the person has their <b>.conf</b>, two ways to run it:</p>
        <ol class="small">
          <li><b>Simple (GUI):</b> install WireGuard, open it, <b>Import tunnel(s) from file</b>, pick the .conf, then click <b>Activate</b>.
            People without admin rights need a one-time setting to let them switch tunnels on.</li>
          <li><b>Always-on (Windows service):</b> runs the tunnel as a service, so it connects at startup with no WireGuard window open and
            reconnects on its own - best for unattended or headless PCs. Install WireGuard, then run the command below in an
            <b>elevated Command Prompt</b> (Run as administrator), pointing at the .conf you saved. Remove it later with
            <span class="mono">wireguard.exe /uninstalltunnelservice &lt;name&gt;</span> (name = the .conf's file name, without <span class="mono">.conf</span>).</li>
        </ol>
        <p class="small muted u-m0"><b>1. Install WireGuard for Windows</b> - the download page:</p>
        <div class="code" id="raWgUrl">https://www.wireguard.com/install/</div>
        <div class="actions"><button class="btn small" type="button" id="raCopyUrl">Copy link</button></div>
        <p class="small muted u-m0"><b>2. Run the tunnel as a service</b> - elevated Command Prompt; change the path to where you saved the .conf:</p>
        <div class="code" id="raSvcCmd">"C:\\Program Files\\WireGuard\\wireguard.exe" /installtunnelservice "C:\\path\\to\\your.conf"</div>
        <div class="actions"><button class="btn small" type="button" id="raCopyCmd">Copy command</button><span class="status" id="raInstallMsg"></span></div>
        <p class="small muted">Or skip the file entirely - the <b>RMM install script</b> next to each person above installs WireGuard and the tunnel service for you.</p>
      </div>
      <div class="u-mt14" id="raLog"></div></div>` : ""}`;
  const say = (id, m, ok) => { const el = $(id); if (el) { el.textContent = m; el.className = `status ${ok ? "ok" : "err"}`; } };
  const raCopy = async (srcId, ok) => {
    try { await navigator.clipboard.writeText($(srcId).textContent); say("raInstallMsg", ok, true); }
    catch { say("raInstallMsg", "Couldn't copy - select the text and copy it by hand.", false); }
  };
  $("raCopyUrl")?.addEventListener("click", () => raCopy("raWgUrl", "Link copied - open it in a browser on the PC."));
  $("raCopyCmd")?.addEventListener("click", () => raCopy("raSvcCmd", "Command copied - run it in an elevated Command Prompt, with the path to your .conf."));
  $("raSave")?.addEventListener("click", async () => {
    const split = document.querySelector('input[name="raSplit"]:checked')?.value !== "0";
    const routes = [...document.querySelectorAll(".raNet:checked")].map((c) => c.value).concat(($("raExtra")?.value || "").split(",").map((s) => s.trim()).filter(Boolean));
    $("raSave").disabled = true; say("raStatus", "Backing up the router and applying…", true);
    try {
      await post(`/api/devices/${d.id}/ra`, { endpoint: $("raEp").value, port: $("raPort").value, pool: $("raPool").value, dns: $("raDns").value, split, routes });
      raTab(d, srv ? "Saved and applied." : "Remote access is set up. Add the people who'll connect below.");
    } catch (e) { $("raSave").disabled = false; say("raStatus", e.message); }
  });
  $("raUseCloud")?.addEventListener("click", async (e) => {
    const b = e.target;
    if (!srv) {   // not set up yet: just fill the field (turning Cloud DNS on first if needed)
      if (x.cloud?.name) { $("raEp").value = x.cloud.name; b.replaceWith(Object.assign(document.createElement("span"), { className: "status ok", textContent: "filled in - save to use it" })); return; }
    }
    b.disabled = true; b.textContent = x.cloud?.name ? "Switching…" : "Turning on Cloud DNS…";
    try {
      const r = await post(`/api/devices/${d.id}/ra/cloud`);
      if (!srv) { raTab(d); return; }
      raTab(d, `People now connect to <span class="mono">${esc(r.cloud.name)}</span>.` + (r.stale
        ? ` <b>${r.stale} config${r.stale === 1 ? " was" : "s were"} already handed out with the old address</b> - those people keep working while the router's IP stays the same; to move them to the Cloud name, revoke and add them again.`
        : " Configs not downloaded yet were updated too."));
    } catch (err) { b.disabled = false; b.textContent = x.cloud?.name ? "Use Cloud DNS" : "Turn it on and use it"; say("raStatus", err.message); }
  });
  const newAcc = $("raNewAcc") ? raAccessEditor($("raNewAcc"), null, x.services) : null;
  if ($("raLog")) api(`/api/devices/${d.id}/ra/sessions`).then((rows) => {
    if (!$("raLog")) return;
    const when = (t) => t ? new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "";
    $("raLog").innerHTML = `<div class="row"><h3 class="u-m0">Connection log</h3><span class="spacer"></span>
        <a class="btn small" href="/api/devices/${d.id}/ra/sessions.csv" download>Export CSV</a></div>
      <p class="small muted">Who connected, when and from where - read from the router every 2 minutes, kept 400 days.</p>
      ${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Person</th><th>From</th><th>Connected</th><th>Disconnected</th><th>Duration</th><th>Data</th></tr></thead><tbody>
        ${rows.slice(0, 100).map((r) => `<tr><td>${esc(r.user_name)}${r.flag === "shared" ? ' <span class="pill up-failed" title="Their key was used from two internet addresses within minutes - the config may have been copied">two places</span>'
            : r.flag === "new_ip" ? ' <span class="pill up-run" title="An address this person has not used before">new address</span>' : ""}</td><td class="mono small">${esc(r.public_ip || "")}</td><td class="small">${when(r.started_at)}</td>
          <td class="small">${r.active ? '<span class="status ok">connected now</span>' : when(r.ended_at)}</td><td class="small">${uptime(`${Math.round(r.duration)}s`, true)}</td>
          <td class="small nowrap">↓ ${bytes(r.down)} ↑ ${bytes(r.up)}</td></tr>`).join("")}</tbody></table></div>`
        : `<p class="small muted">No connections logged yet.</p>`}`;
  }).catch(() => {});
  document.querySelectorAll("[data-raacc]").forEach((a) => a.addEventListener("click", (ev) => {
    ev.preventDefault();
    const u = x.users.find((y) => String(y.id) === a.dataset.raacc), box = $(`raAccEd${u.id}`);
    if (!box.hidden) { box.hidden = true; return; }
    box.hidden = false;
    box.innerHTML = `<div id="raAccIn${u.id}"></div><div class="row u-mt6"><button class="btn small primary" type="button" id="raAccSave${u.id}">Save access</button>
      <span class="status" id="raAccSt${u.id}"></span></div>`;
    const val = raAccessEditor($(`raAccIn${u.id}`), u.access, x.services);
    rView.hold = true;   // don't redraw the page under the editor
    $(`raAccSave${u.id}`).addEventListener("click", async () => {
      try { await post(`/api/devices/${d.id}/ra/users/${u.id}/access`, { access: val() }); raTab(d, `Access for ${esc(u.name)} saved and applied on the router.`); }
      catch (e) { $(`raAccSt${u.id}`).textContent = e.message; $(`raAccSt${u.id}`).className = "status err"; }
    });
  }));
  $("raRemove")?.addEventListener("click", async (e) => {
    if (e.target.dataset.armed !== "1") { e.target.dataset.armed = "1"; const n = (x.users || []).length; e.target.textContent = n ? `Click again - ${n} ${n === 1 ? "person loses" : "people lose"} access` : "Click again to remove"; return; }
    e.target.disabled = true; say("raStatus", "Backing up and removing…", true);
    try { await post(`/api/devices/${d.id}/ra/remove`); raTab(d, "Remote access was removed from the router."); }
    catch (err) { e.target.disabled = false; say("raStatus", err.message); }
  });
  $("raAdd")?.addEventListener("click", async () => {
    const name = $("raName").value.trim();
    if (!name) return say("raUStatus", "Type the person's name first.");
    $("raAdd").disabled = true; say("raUStatus", "Adding…", true);
    try {
      const r = await post(`/api/devices/${d.id}/ra/users`, { name, expires: endOfDay($("raNewExp")?.value), access: newAcc ? newAcc() : null });
      raLinks[`${d.id}:${r.id}`] = `/api/devices/${d.id}/ra/users/${r.id}/config?t=${encodeURIComponent(r.token)}`;
      await raTab(d, `<b>${esc(name)}</b> was added - the <b>RMM install script</b> (best) or the <b>.conf file</b> is next to them below. One download only: it holds their
        private key, which TikManager then deletes. Don't email it.`);
      const row = $(`raU${r.id}`);
      if (row) { row.scrollIntoView({ block: "center" }); row.classList.add("ra-new"); }
    } catch (e) { $("raAdd").disabled = false; say("raUStatus", e.message); }
  });
  document.querySelectorAll("[data-radl]").forEach((a) => a.addEventListener("click", () => {
    delete raLinks[`${d.id}:${a.dataset.radl}`];
    setTimeout(() => raTab(d, "Config downloaded - TikManager has deleted its copy of the key."), 1500);
  }));
  document.querySelectorAll("[data-raqr]").forEach((b) => b.addEventListener("click", async () => {
    const uid = b.dataset.raqr, url = raLinks[`${d.id}:${uid}`];
    if (!url) return;
    b.disabled = true;
    try {
      const r = await fetch(url, { headers: { "X-CSRF-Token": me?.csrf || "" } });   // same one-time endpoint as the .conf download - reading it spends the key
      if (!r.ok) throw new Error((await r.text().catch(() => "")) || "Couldn't get the config.");
      const conf = await r.text();
      const u = (x.users || []).find((y) => String(y.id) === uid) || {};
      delete raLinks[`${d.id}:${uid}`];
      raConfigDialog(u.name || "Remote access", conf);
      setTimeout(() => raTab(d, "Config revealed - TikManager has deleted its copy of the key. Paste it into WireGuard, or scan the QR."), 300);
    } catch (e) { b.disabled = false; say("raUStatus", e.message); }
  }));
  document.querySelectorAll("[data-ralink]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      const r = await post(`/api/devices/${d.id}/ra/users/${b.dataset.ralink}/link`);
      raLinks[`${d.id}:${r.id}`] = `/api/devices/${d.id}/ra/users/${r.id}/config?t=${encodeURIComponent(r.token)}`;
      await raTab(d);
      $(`raU${r.id}`)?.classList.add("ra-new");
    } catch (e) { b.disabled = false; say("raUStatus", e.message); }
  }));
  document.querySelectorAll("[data-raoff]").forEach((b) => b.addEventListener("click", async () => {
    const enable = b.dataset.on === "1";
    b.disabled = true;
    try { await post(`/api/devices/${d.id}/ra/users/${b.dataset.raoff}/${enable ? "enable" : "disable"}`); raTab(d, enable ? "Enabled - they can connect again with their existing config." : "Disabled - they can't connect until you enable them again."); }
    catch (e) { b.disabled = false; say("raUStatus", e.message); }
  }));
  document.querySelectorAll(".raExp").forEach((inp) => inp.addEventListener("change", async () => {
    try { await post(`/api/devices/${d.id}/ra/users/${inp.dataset.id}/expiry`, { date: endOfDay(inp.value) }); raTab(d, inp.value ? `Access ends at the end of ${esc(inp.value)} - TikManager revokes it then.` : "No expiry any more."); }
    catch (e) { say("raUStatus", e.message); raTab(d); }
  }));
  document.querySelectorAll("[data-rarevoke]").forEach((b) => b.addEventListener("click", async () => {
    if (b.dataset.armed !== "1") { b.dataset.armed = "1"; b.textContent = "Click again to revoke"; return; }
    b.disabled = true;
    try { await post(`/api/devices/${d.id}/ra/users/${b.dataset.rarevoke}/revoke`); raTab(d, `${esc(b.dataset.name)} can no longer connect.`); }
    catch (e) { b.disabled = false; b.textContent = "Revoke"; say("raUStatus", e.message); }
  }));
}

// one-time reveal of a person's WireGuard config: copy it (Mac/Windows paste into "Add empty tunnel") or scan the QR (phone)
function raConfigDialog(name, conf) {
  const qr = window.tmQrSvg ? window.tmQrSvg(conf) : null;
  dialog(`<h2>WireGuard config — ${esc(name)}</h2>
    <p class="small muted">Shown once - it holds the private key, which TikManager has now deleted. Don't email it.</p>
    <div class="ra-cfg">
      <div class="ra-cfg-text">
        <textarea id="raCfgText" class="mono" rows="11" readonly spellcheck="false" onclick="this.select()">${esc(conf)}</textarea>
        <div class="row u-mt6"><button class="btn primary" type="button" id="raCfgCopy">Copy config</button><span class="status small" id="raCfgMsg"></span></div>
        <p class="small muted u-mt6"><b>Mac / Windows:</b> open WireGuard → <b>Add empty tunnel…</b> (the ＋ button), delete the sample text, paste this, Save.</p>
      </div>
      <div class="ra-cfg-qr">${qr
        ? `${qr}<p class="small muted"><b>Phone:</b> WireGuard app → <b>＋</b> → <b>Create from QR code</b>, then scan.</p>`
        : `<p class="small muted">This config is too long for a QR code - use <b>Copy config</b> and paste it in.</p>`}</div>
    </div>
    <div class="actions"><button class="btn" type="button" data-close>Done</button></div>`);
  $("dlg").classList.add("wide");
  $("raCfgCopy").addEventListener("click", async () => {
    const msg = (t, ok) => { $("raCfgMsg").textContent = t; $("raCfgMsg").className = `status small ${ok ? "ok" : "err"}`; };
    try { await navigator.clipboard.writeText(conf); msg("Copied.", true); }
    catch { const t = $("raCfgText"); t.focus(); t.select(); msg("Press Ctrl/⌘-C to copy."); }
  });
}

// --- site-to-site VPN (WireGuard, hub and spoke) ----------------------------------------------------------------------
const vpnPill = (st) => `<span class="pill ${{ active: "up-done", failed: "up-failed", applying: "up-run", disabled: "up-cancelled" }[st] || ""}">${esc({ draft: "Draft", applying: "Applying...", active: "Active", failed: "Needs attention", disabled: "Disabled" }[st] || st)}</span>`;
function tunnelState(s) {
  if (s.state === "pending") return `<span class="muted small">Not applied yet</span>`;
  if (s.state === "removing") return `<span class="muted small">Being removed</span>`;
  if (s.state === "failed") return `<span class="status err small">${esc(s.last_error || "Failed")}</span>`;
  if (s.handshake_age == null) return `<span class="status err small"><span class="dot off"></span>No handshake yet</span>`;
  const up = s.handshake_age < 180;
  return `<span class="small ${up ? "status ok" : "status err"}"><span class="dot ${up ? "on" : "off"}"></span>${up ? "Up" : "Down"}</span>
    <span class="small muted">handshake ${uptime(`${s.handshake_age}s`, true)} ago${s.ping_ms != null ? ` · ${Math.round(s.ping_ms)} ms to hub` : ""}</span>`;
}

// VPNs already configured on routers (found read-only, not managed by TikManager)
const tunPill = (st) => `<span class="pill ${{ up: "up-done", down: "up-failed", listening: "up-run", disabled: "up-cancelled" }[st] || ""}">${esc({ up: "Up", down: "Down", listening: "Listening", disabled: "Disabled" }[st] || st)}</span>`;
function tunnelRows(list, showRouter) {
  return list.map(({ r, t }) => `<tr>${showRouter ? `<td><a href="#router/${r.id}">${esc(r.name)}</a> <span class="dot ${r.online ? "on" : "off"}"></span></td>` : ""}
    <td class="nowrap">${esc(t.kind)}</td><td>${esc(t.name)}${t.wizard ? ` <a class="pill wiz-link" href="#${t.wizard.view}/${t.wizard.id}" title="Created by the Router Wizard - open it">wizard ↗</a>` : ""}</td>
    <td class="small">${t.peer ? `<a href="#router/${t.peer.id}"><b>${esc(t.peer.name)}</b></a>${t.peer.org && showRouter && t.peer.org !== r.org ? ` <span class="muted">(${esc(t.peer.org)})</span>` : ""}<div class="mono muted">${esc(t.remote)}</div>`
      : `<span class="mono">${esc(t.remote || "—")}</span>`}</td>
    <td>${tunPill(t.status)}${t.since ? `<div class="small muted">${esc(t.since)}</div>` : ""}</td>
    <td class="mono small">${(t.networks || []).slice(0, 6).map(esc).join("<br>")}${(t.networks || []).length > 6 ? `<br>+${t.networks.length - 6} more` : ""}
      ${(t.users || []).length ? `<div class="small">${t.users.slice(0, 8).map(esc).join("<br>")}</div>` : ""}</td>
    <td class="small nowrap">${t.rx || t.tx ? `↓ ${bytes(t.rx)} ↑ ${bytes(t.tx)}` : ""}</td>
    <td class="small ${/insecure|no phase 2/.test(t.notes || "") ? "status warn" : "muted"}">${esc(t.notes || "")}</td>
    <td>${canVpn() && t.rid && t.status !== "disabled" && r.online ? `<button class="btn small nowrap" type="button" data-recon="${r.id}" data-rid="${esc(t.rid)}" data-rname="${esc(t.name)}"
      title="Switches this tunnel off and straight back on (on the router itself) - for a tunnel that's stuck. Anyone using it is cut off for a few seconds.">Restart tunnel</button>` : ""}</td></tr>`).join("");
}
// Restart one existing VPN (any list of tunnelRows): click twice (no pop-up), ask the router, then show the fresh state
let vpnHold = 0;   // auto-refresh waits while a restart is armed or running, so the button isn't redrawn under the click
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-recon]");
  if (!b || b.disabled) return;
  if (b.dataset.armed !== "1") {
    b.dataset.armed = "1"; b.textContent = "Click again to restart"; b.classList.add("danger"); vpnHold++;
    setTimeout(() => { if (b.dataset.armed === "1") { b.dataset.armed = ""; b.textContent = "Restart tunnel"; b.classList.remove("danger"); vpnHold--; } }, 6000);
    return;
  }
  b.dataset.armed = "busy"; b.disabled = true; b.classList.remove("danger"); b.textContent = "Restarting…";
  try {
    const r = await post(`/api/devices/${b.dataset.recon}/vpn-reconnect`, { rid: b.dataset.rid });
    b.textContent = r.note ? "Not connected" : "Restarted"; b.title = r.note || "Showing the new state in a moment.";
  } catch (err) { b.textContent = "Didn't restart"; b.title = err.message; }
  // the server re-reads that router about 15 s after a restart: show the fresh state, which also brings the button back
  setTimeout(() => {
    vpnHold--; b.disabled = false; b.dataset.armed = ""; b.textContent = "Restart tunnel";
    if (view === "vpns" && vpnTab === "found") vpnFound().catch(() => {});
    if (rvDev && $("rvRoot")) rvTab(rvDev).catch(() => {});
  }, 18000);
});
// router page > VPNs: every VPN on this one router (the same read-only inventory as Site-to-site VPN > Existing VPNs)
let rvDev = null;
async function rvTab(d) {
  rvDev = d;
  const x = await api(`/api/devices/${d.id}/vpns`);
  if (!$("rvRoot")) return;
  const r = { id: d.id, name: d.name, online: x.online, org: d.org };
  const list = (x.tunnels || []).map((t) => ({ r, t }));
  const down = list.filter(({ t }) => t.status === "down").length;
  $("rvRoot").innerHTML = `<div class="card"><div class="row"><h2 class="u-m0">VPNs</h2><span class="spacer"></span>
      ${x.online ? `<button class="btn small" type="button" id="rvRead">Read again</button>` : ""}</div>
    <p class="small muted">${x.tunnels == null ? "Not read yet - VPNs are read every 15 minutes (read-only)."
      : `${list.length} VPN connection${list.length === 1 ? "" : "s"}${down ? ` · <b>${down} down</b>` : ""} · read ${x.collected_at ? ago(x.collected_at) : "?"} (every 15 minutes, read-only). Linked names are other TikManager routers.`}</p>
    ${x.remote_access ? `<p class="small">Remote access (WireGuard for people): <b>${x.remote_access.people}</b> ${x.remote_access.people === 1 ? "person" : "people"},
      ${x.remote_access.connected} connected now - <a href="#" id="rvRa">Remote access tab</a></p>` : ""}
    ${list.length ? `<div class="table-wrap"><table><thead><tr><th>Type</th><th>Name</th><th>Remote end</th><th>Status</th><th>Networks / users</th><th>Traffic</th><th>Notes</th><th></th></tr></thead>
      <tbody>${tunnelRows(list, false)}</tbody></table></div>` : x.tunnels ? `<p class="muted">No VPNs on this router.</p>` : ""}</div>`;
  $("rvRa")?.addEventListener("click", (e) => { e.preventDefault(); rView.rtab = "remote"; router(d.id); });
  $("rvRead")?.addEventListener("click", async () => {
    $("rvRead").disabled = true; $("rvRead").textContent = "Reading…";
    try { await post("/api/vpn-inventory/refresh", { device_ids: [d.id] }); } catch (e) { /* the next read shows the state */ }
    rvTab(d).catch(() => {});
  });
}
const foundView = { org: "", kind: "", problems: false };
async function vpnFound(reading = false) {
  const rows = await api("/api/vpn-inventory");
  const all = rows.flatMap((r) => (r.tunnels || []).map((t) => ({ r, t })));
  const orgs = [...new Map(rows.map((r) => [r.org_id, r.org || "Unassigned"])).entries()];
  const kinds = [...new Set(all.map((x) => x.t.kind))].sort();
  const unread = rows.filter((r) => r.tunnels == null).length, none = rows.filter((r) => r.tunnels && !r.tunnels.length).length;
  $("vpnBody").innerHTML = `<div class="card"><div class="row">
      ${orgs.length > 1 ? `<select id="fOrg"><option value="">All clients</option>${orgs.map(([id, n]) => `<option value="${id}">${esc(n)}</option>`).join("")}</select>` : ""}
      <select id="fKind"><option value="">All types</option>${kinds.map((k) => `<option>${esc(k)}</option>`).join("")}</select>
      <label class="chk"><input type="checkbox" id="fProb" ${foundView.problems ? "checked" : ""}> Down or needing attention only</label>
      <span class="spacer"></span><span class="small muted">updates every 30 s</span>
      <button class="btn" type="button" id="fRefresh" ${reading ? "disabled" : ""}>${reading ? "Reading routers…" : "Read routers again"}</button></div>
    <p class="small muted" id="fMsg">${all.length} VPN connections on ${rows.length - none - unread} routers · read every 15 minutes, read-only (no passwords or keys are collected).
      ${none ? `${none} routers have no other VPNs.` : ""} ${unread ? `${unread} not read yet.` : ""} Linked names are other TikManager routers.</p>
    <div class="table-wrap"><table><thead><tr><th>Router</th><th>Type</th><th>Name</th><th>Remote end</th><th>Status</th><th>Networks / users</th><th>Traffic</th><th>Notes</th><th></th></tr></thead>
      <tbody id="fRows"></tbody></table></div></div>`;
  if ($("fOrg")) $("fOrg").value = foundView.org;
  $("fKind").value = foundView.kind;
  const draw = () => {
    const list = all.filter(({ r, t }) => (!foundView.org || String(r.org_id) === foundView.org) && (!foundView.kind || t.kind === foundView.kind) &&
      (!foundView.problems || t.status === "down" || /insecure|no phase 2/.test(t.notes || "")));
    $("fRows").innerHTML = tunnelRows(list, true) || `<tr><td colspan="9" class="muted">Nothing matches.</td></tr>`;
  };
  $("fOrg")?.addEventListener("change", (e) => { foundView.org = e.target.value; draw(); });
  $("fKind").addEventListener("change", (e) => { foundView.kind = e.target.value; draw(); });
  $("fProb").addEventListener("change", (e) => { foundView.problems = e.target.checked; draw(); });
  $("fRefresh").addEventListener("click", async () => {
    const b = $("fRefresh");
    b.disabled = true; b.textContent = "Reading routers…";
    try {
      const x = await post("/api/vpn-inventory/refresh");
      if (!x.background) return vpnFound();
      $("fMsg").textContent = `Reading ${x.count} routers - the list fills in by itself as they answer (about a minute).`;
      // redraw as answers come in; the last pass brings the button back
      [15, 35, 60].forEach((s, i) => setTimeout(() => { if (view === "vpns" && vpnTab === "found") vpnFound(i < 2).catch(() => {}); }, s * 1000));
    } catch (err) { b.disabled = false; b.textContent = "Read routers again"; $("fMsg").textContent = err.message; }
  });
  draw();
}

let vpnTab = "managed";
async function vpnsView() {
  if (!me.managed_vpn) vpnTab = "found";   // VPNs managed by TikManager are turned off for now (TM_MANAGED_VPN)
  $("main").innerHTML = `<div class="row"><h1>Site-to-site VPN</h1><span class="spacer"></span>
      ${canVpn() && me.managed_vpn ? `<button class="btn primary" type="button" id="vpnNew">New VPN</button>` : ""}</div>
    ${me.managed_vpn ? `<div class="tabs" role="tablist">${[["managed", "Managed by TikManager"], ["found", "Existing VPNs on routers"]].map(([k, l]) =>
      `<button type="button" role="tab" data-vtab="${k}" class="${k === vpnTab ? "active" : ""}">${l}</button>`).join("")}</div>` : ""}
    <div id="vpnBody"></div>`;
  document.querySelectorAll("[data-vtab]").forEach((b) => b.addEventListener("click", () => { vpnTab = b.dataset.vtab; vpnsView(); }));
  $("vpnNew")?.addEventListener("click", () => go("vpn", "new"));
  if (vpnTab === "found") return vpnFound();
  const rows = await api("/api/vpns");
  $("vpnBody").innerHTML = `<p class="muted">Connect a client's sites with WireGuard: one hub with a public address, every other router dials in to it.
      The routers make their own keys; TikManager backs each one up before changing anything.</p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>VPN</th><th>Client</th><th>Hub</th><th>Sites up</th><th>Status</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((v) => { const up = v.sites.filter((s) => s.state === "applied" && s.handshake_age != null && s.handshake_age < 180).length;
        return `<tr class="click" data-vpn="${v.id}"><td><b>${esc(v.name)}</b><div class="small muted mono">${esc(v.tunnel_net)}</div></td><td>${esc(v.org)}</td><td>${esc(v.hub || "—")}</td>
          <td>${up} / ${v.sites.length}</td><td>${vpnPill(v.status)}${v.last_error ? `<div class="small status err">${esc(v.last_error)}</div>` : ""}</td><td class="small">${v.last_applied ? ago(v.last_applied) : "never"}</td></tr>`; }).join("")}
      </tbody></table></div>` : `<p class="muted">No VPNs yet.${canVpn() ? " Click New VPN to connect a client's sites." : ""}</p>`}</div>`;
  document.querySelectorAll("[data-vpn]").forEach((r) => r.addEventListener("click", () => go("vpn", r.dataset.vpn)));
}

async function vpnView(id) {
  if (!me.managed_vpn) return go("vpns");   // turned off for now - the list of existing VPNs instead
  const isNew = id === "new";
  const orgs = isNew ? await api("/api/orgs") : [];
  let v = null, cands = [];
  if (!isNew) ({ vpn: v, candidates: cands } = await api(`/api/vpns/${id}`));
  const st = { org_id: v ? v.org_id : orgs[0]?.id, hub: v ? v.hub_device_id : null, sites: new Map() };
  if (v) v.sites.filter((s) => s.state !== "removing").forEach((s) => st.sites.set(s.device_id, { subnets: new Set(s.subnets), custom: "" }));
  const ro = !canVpn();
  $("main").innerHTML = `<p><a href="#vpns">← Site-to-site VPN</a></p>
    <div class="row"><h1>${isNew ? "New site-to-site VPN" : esc(v.name)}</h1><span id="vpnPill">${v ? vpnPill(v.status) : ""}</span></div>
    ${v ? `<div class="card" id="vpnStatus"></div>` : ""}
    <div class="card"><h2>${isNew ? "Set up" : "Settings"}</h2>
      <div class="grid2">
        ${isNew ? `<label class="field">Client <select id="vOrg">${orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select></label>`
          : `<div class="kv"><span>Client</span><span>${esc(v.org)}</span></div>`}
        <label class="field">Name <input id="vName" maxlength="80" value="${esc(v ? v.name : "Site-to-site VPN")}" ${ro ? "disabled" : ""}></label>
      </div>
      <h3>Routers</h3><p class="small muted">Tick the routers to connect, choose the hub, and the subnets each site shares (taken from the site map).</p>
      <div class="table-wrap"><table><thead><tr><th>Include</th><th>Hub</th><th>Router</th><th>Subnets to share</th></tr></thead><tbody id="vRows"></tbody></table></div>
      <div id="vWarn"></div>
      <h3>Hub connection</h3><div class="grid2">
        <label class="field">Public address of the hub <input id="vEp" maxlength="120" value="${esc(v?.endpoint || "")}" ${ro ? "disabled" : ""}></label>
        <label class="field">WireGuard UDP port <input id="vPort" type="number" min="1" max="65535" value="${v ? v.port : 13232}" ${ro ? "disabled" : ""}></label>
        <label class="field">Tunnel network <input id="vNet" value="${esc(v?.tunnel_net || "")}" placeholder="automatic (10.250.x.0/24)" ${ro ? "disabled" : ""}></label>
      </div>
      <p class="small muted">Leave the address blank to use the hub's public WAN IP. If the hub sits behind another router or NAT, enter its public IP or DDNS name
        (IP > Cloud) and forward the UDP port to it. Each router is backed up first; the change replaces only what TikManager added (tagged "TikManager VPN").</p>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="vApply">Save and apply</button><button class="btn" type="button" id="vSave">Save draft</button>
        ${v && v.status !== "draft" ? `<button class="btn" type="button" id="vDisable">Disable</button>` : ""}${v ? `<button class="btn danger" type="button" id="vDelete">Delete</button>` : ""}
        <span class="status" id="vStatus"></span></div>`}
    </div>`;
  const say = (m, ok) => { $("vStatus").textContent = m; $("vStatus").className = `status ${ok ? "ok" : "err"}`; };
  const draw = () => {
    $("vRows").innerHTML = cands.length ? cands.map((d) => {
      const s = st.sites.get(d.id), on = !!s, pub = d.wan_ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(d.wan_ip);
      return `<tr class="${d.other_vpn ? "muted" : ""}"><td><input type="checkbox" data-vin="${d.id}" ${on ? "checked" : ""} ${d.other_vpn || ro ? "disabled" : ""} aria-label="Include ${esc(d.name)}"></td>
        <td><input type="radio" name="vHub" value="${d.id}" ${st.hub === d.id ? "checked" : ""} ${!on || ro ? "disabled" : ""} aria-label="${esc(d.name)} is the hub"></td>
        <td><b>${esc(d.name)}</b> <span class="dot ${d.online ? "on" : "off"}"></span><div class="small muted">${esc(d.model || "")} · WAN <span class="mono">${esc(d.wan_ip || "—")}</span>
          ${d.wan_ip ? (pub ? `<span class="pill">public</span>` : `<span class="pill">behind NAT</span>`) : ""}${d.other_vpn ? ` · in "${esc(d.other_vpn)}"` : ""}</div></td>
        <td>${on ? `<div class="vsubs">${d.networks.map((n) => `<label class="chk"><input type="checkbox" data-vsub="${d.id}" value="${esc(n.network)}" ${s.subnets.has(n.network) ? "checked" : ""} ${ro ? "disabled" : ""}>
            ${esc(n.name)} <span class="mono small">${esc(n.network)}</span></label>`).join("")}
            ${[...s.subnets].filter((x) => !d.networks.some((n) => n.network === x)).map((x) => `<label class="chk"><input type="checkbox" data-vsub="${d.id}" value="${esc(x)}" checked ${ro ? "disabled" : ""}> <span class="mono small">${esc(x)}</span></label>`).join("")}
            ${ro ? "" : `<input class="vadd" data-vadd="${d.id}" placeholder="add subnet, e.g. 10.20.0.0/24" aria-label="Add a subnet for ${esc(d.name)}">`}</div>` : `<span class="small muted">${d.networks.length} networks</span>`}</td></tr>`;
    }).join("") : `<tr><td colspan="4" class="muted">This client has no approved routers.</td></tr>`;
    // live overlap check (the server checks again before saving)
    const chosen = [...st.sites.entries()].flatMap(([did, s]) => [...s.subnets].map((n) => ({ did, n, r: cidrRange(n) })));
    const clashes = [];
    chosen.forEach((a, i) => chosen.slice(i + 1).forEach((b) => { if (a.did !== b.did && a.r[0] <= b.r[1] && b.r[0] <= a.r[1]) clashes.push(`${a.n} (${cands.find((d) => d.id === a.did)?.name}) overlaps ${b.n} (${cands.find((d) => d.id === b.did)?.name})`); }));
    const hub = cands.find((d) => d.id === st.hub);
    $("vEp").placeholder = hub ? (hub.wan_ip && !/^(10\.|192\.168\.|172\.|100\.)/.test(hub.wan_ip) ? `${hub.wan_ip} (hub's WAN IP)` : "required - the hub is behind NAT") : "pick a hub first";
    $("vWarn").innerHTML = clashes.length ? `<p class="status err small">Overlapping subnets - renumber one site or untick one: ${clashes.map(esc).join("; ")}</p>` : "";
    document.querySelectorAll("[data-vin]").forEach((c) => c.addEventListener("change", () => {
      const d = cands.find((x) => x.id === +c.dataset.vin);
      if (c.checked) st.sites.set(d.id, { subnets: new Set(d.networks.filter((n) => !/guest/i.test(n.name)).map((n) => n.network)) });
      else { st.sites.delete(d.id); if (st.hub === d.id) st.hub = null; }
      if (!st.hub && st.sites.size) st.hub = (cands.find((x) => st.sites.has(x.id) && x.wan_ip && !/^(10\.|192\.168\.|172\.|100\.)/.test(x.wan_ip)) || {}).id || [...st.sites.keys()][0];
      draw();
    }));
    document.querySelectorAll("[name=vHub]").forEach((r) => r.addEventListener("change", () => { st.hub = +r.value; draw(); }));
    document.querySelectorAll("[data-vsub]").forEach((c) => c.addEventListener("change", () => { const s = st.sites.get(+c.dataset.vsub); c.checked ? s.subnets.add(c.value) : s.subnets.delete(c.value); draw(); }));
    document.querySelectorAll("[data-vadd]").forEach((i) => i.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || !i.value.trim()) return;
      if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(i.value.trim())) { say("Enter a subnet like 10.20.0.0/24."); return; }
      st.sites.get(+i.dataset.vadd).subnets.add(i.value.trim()); draw();
    }));
  };
  const loadCands = async () => { cands = (await api(`/api/vpn-candidates?org_id=${st.org_id}`)).candidates; st.sites.clear(); st.hub = null; draw(); };
  if (isNew) { if (!orgs.length) { $("vRows").innerHTML = `<tr><td colspan="4" class="muted">Add a client first.</td></tr>`; return; } $("vOrg").addEventListener("change", (e) => { st.org_id = +e.target.value; loadCands(); }); await loadCands(); }
  else draw();
  const save = async (apply) => {
    try {
      const r = await post("/api/vpns", { id: v?.id, org_id: st.org_id, name: $("vName").value, hub_device_id: st.hub, endpoint: $("vEp").value, port: $("vPort").value,
        tunnel_net: $("vNet").value, apply, sites: [...st.sites.entries()].map(([device_id, s]) => ({ device_id, subnets: [...s.subnets] })) });
      if (isNew) go("vpn", r.id); else { say(apply ? "Saved - applying to the routers..." : "Saved.", true); refresh(); }
    } catch (e) { say(e.message); }
  };
  $("vApply")?.addEventListener("click", () => save(true));
  $("vSave")?.addEventListener("click", () => save(false));
  $("vDisable")?.addEventListener("click", async () => { try { await post(`/api/vpns/${v.id}/disable`); say("Removing the VPN from the routers...", true); refresh(); } catch (e) { say(e.message); } });
  $("vDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { const r = await post(`/api/vpns/${v.id}/delete`); if (r.deleted) go("vpns"); else { say("Removing from the routers, then deleting...", true); refresh(); } } catch (err) { say(err.message); }
  });
  // status card refreshes on its own (the form keeps your edits)
  const refresh = async () => {
    if (!v) return;
    let x;
    try { x = await api(`/api/vpns/${v.id}`); } catch { if (view === "vpn") go("vpns"); return; }
    const w = x.vpn;
    $("vpnPill").innerHTML = vpnPill(w.status);
    $("vpnStatus").innerHTML = `<div class="row"><h2>Tunnels</h2><span class="spacer"></span><span class="small muted">${w.last_applied ? `applied ${ago(w.last_applied)}` : "not applied yet"} · tunnel network <span class="mono">${esc(w.tunnel_net)}</span> · port ${w.port}</span>
        ${canVpn() && w.status !== "applying" && w.status !== "draft" ? `<button class="btn" type="button" id="vReapply">Apply again</button>` : ""}</div>
      ${w.last_error ? `<p class="status err small">${esc(w.last_error)}</p>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Role</th><th>Router</th><th>Tunnel IP</th><th>Shares</th><th>Tunnel</th><th>Traffic</th><th></th></tr></thead><tbody>
      ${w.sites.map((s) => `<tr><td><span class="pill ${s.role === "hub" ? "up-sched" : ""}">${s.role}</span></td><td><a href="#router/${s.device_id}">${esc(s.name)}</a> <span class="dot ${s.online ? "on" : "off"}"></span></td>
        <td class="mono">${esc(s.tunnel_ip)}</td><td class="mono small">${s.subnets.map(esc).join("<br>")}</td><td>${tunnelState(s)}</td>
        <td class="small nowrap">${s.rx != null ? `↓ ${bytes(s.rx)} ↑ ${bytes(s.tx)}` : ""}</td>
        <td>${canVpn() && s.state === "applied" && s.online && w.status !== "applying" ? `<button class="btn small nowrap" type="button" data-vrecon="${s.device_id}" data-vname="${esc(s.name)}"
          title="Switches this site's tunnel off and straight back on (on the router itself). Anyone using it is cut off for a few seconds.">Restart tunnel</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
    document.querySelectorAll("[data-vrecon]").forEach((b) => b.addEventListener("click", async () => {
      if (b.dataset.armed !== "1") {   // click twice (no pop-up); the 5-second refresh redraws the button if it's left
        b.dataset.armed = "1"; b.textContent = "Click again to restart"; b.classList.add("danger"); vpnHold++;
        setTimeout(() => { if (b.dataset.armed === "1") vpnHold--; }, 6000);
        return;
      }
      b.dataset.armed = ""; vpnHold--; b.disabled = true; b.classList.remove("danger"); b.textContent = "Restarting…";
      try { await post(`/api/vpns/${v.id}/reconnect`, { device_id: +b.dataset.vrecon }); say(`Restarted the tunnel at ${b.dataset.vname} - the handshake shows within a few seconds.`, true); }
      catch (err) { say(err.message); }
      refresh();
    }));
    $("vReapply")?.addEventListener("click", async () => { try { await post(`/api/vpns/${v.id}/apply`); refresh(); } catch (e) { say(e.message); } });
  };
  if (v) { await refresh(); clearInterval(timer); timer = setInterval(() => { if (view === "vpn" && !vpnHold) refresh(); }, 5000); }
}

// ===== Router Wizard: a landing of tiles, one per wizard =============================================================
const WIZARDS = [
  { view: "wgbuild", title: "WireGuard Builder", icon: "vpns",
    desc: "Connect two routers with a point-to-point WireGuard tunnel - static routes or BGP, step by step." },
  { view: "ipsec", title: "IPsec Tunnel", icon: "security",
    desc: "Connect a MikroTik to an any-brand firewall (Fortinet, Cisco, pfSense...) with a policy-based IPsec tunnel." },
  { view: "gwtunnel", title: "Gateway → router", icon: "vpns",
    desc: "Build a WireGuard tunnel from a gateway's overlay out to a remote MikroTik — instead of IPsec on the client's firewall." },
  { view: "mplscore", title: "MPLS Core", icon: "wizards", experimental: true,
    desc: "Build an OSPF + LDP backbone across several routers, so loopbacks are reachable and VPLS can span more than a directly-linked pair." },
  { view: "mpls", title: "MPLS (VPLS)", icon: "wizards", experimental: true,
    desc: "Stretch a LAN between two sites over MPLS - an L2 VPLS pseudowire, self-contained or riding an MPLS core." },
  { view: "logfwd", title: "Log forwarding", icon: "security",
    desc: "Send router logs to the client's SIEM or MDR - Arctic Wolf, Huntress, CrowdStrike, Fluency, Omniviz or any syslog collector - from one router or all of them." },
  { view: "dualwan", title: "Dual-WAN failover", icon: "network", experimental: true,
    desc: "Fail over between two internet uplinks on one router - traffic moves to the backup when the primary's internet is actually down, not just the cable." },
  { view: "bgpwiz", title: "BGP", icon: "network", experimental: true,
    desc: "Connect a router to a BGP neighbor - an internet provider or another of your routers - with safe filters built in." },
  { view: "ospfwiz", title: "OSPF", icon: "sites", experimental: true,
    desc: "Let a client's routers learn each other's networks by themselves: one area across several routers, with a key on every link." },
  { view: "filterwiz", title: "Route Filter", icon: "security", experimental: true,
    desc: "Choose which routes a BGP connection or OSPF instance takes in or sends out, and try a route against the rules first." },
];
function wizardsLanding() {
  $("main").innerHTML = `<div class="row"><h1>Router Wizard</h1></div>
    <p class="muted">Guided, step-by-step jobs on your routers. Pick a wizard to start.</p>
    <div class="wiz-tiles">${WIZARDS.map((w) => `<button type="button" class="wiz-tile" data-wiz="${w.view}">
        <span class="wiz-ico">${NAV_ICONS[w.icon] || NAV_ICONS_EXTRA[w.icon] || ""}</span>
        <span class="wiz-name">${esc(w.title)}${w.experimental ? ` <span class="pill">Experimental</span>` : ""}</span><span class="wiz-desc">${esc(w.desc)}</span></button>`).join("")}</div>`;
  document.querySelectorAll("[data-wiz]").forEach((b) => b.addEventListener("click", () => go(b.dataset.wiz)));
}

// ===== Router Wizard > MPLS (VPLS) - experimental (mplsbuild.py) =====================================================
let mplsEdit = false;   // "Edit settings" on an applied circuit re-opens the form prefilled
async function mplsView(arg) {
  if (!arg) return mplsList();
  const isNew = arg === "new";
  let build = null, cands = [];
  const orgs = isNew ? await api("/api/orgs") : [];
  if (!isNew) {
    try { ({ build, candidates: cands } = await api(`/api/mpls-builds/${arg}`)); }
    catch { return go("mpls"); }
    if (build.status !== "draft" && !mplsEdit) return mplsStatus(build, cands);
  }
  return mplsForm(isNew, build, cands, orgs);
}

async function mplsList() {
  const rows = await api("/api/mpls-builds");
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>MPLS (VPLS)</h1> <span class="pill">Experimental</span><span class="spacer"></span>
      ${isTech() ? `<button class="btn primary" type="button" id="mplsNew">New circuit</button>` : ""}</div>
    <p class="muted">Stretch a LAN between two of a client's routers over MPLS - an L2 <b>VPLS pseudowire</b>. The two routers must sit on a common link
      (directly, or an L2 path) on the interfaces you pick; the wizard builds a loopback, a transit /30, MPLS LDP and the VPLS on each, and bridges it into
      the LAN you choose. Both routers are backed up first and everything is tagged for clean removal. <b>Experimental - verify on real hardware.</b></p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Circuit</th><th>Client</th><th>Site A ↔ Site B</th><th>VPLS id</th><th>Status</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((b) => `<tr class="click" data-mpls="${b.id}"><td><b>${esc(b.name)}</b></td><td>${esc(b.org)}</td>
        <td>${esc(b.a_device || "—")} <span class="mono small">${esc(b.a_iface || "")}</span> ↔ ${esc(b.b_device || "—")} <span class="mono small">${esc(b.b_iface || "")}</span></td>
        <td class="mono">${esc(String(b.vpls_id || ""))}</td><td>${vpnPill(b.status)}${b.up ? ` <span class="pill up-done">up</span>` : ""}${b.last_error ? `<div class="small status err">${esc(b.last_error)}</div>` : ""}</td>
        <td class="small">${b.last_applied ? ago(b.last_applied) : "never"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No circuits yet.${isTech() ? " Click New circuit to create one." : ""}</p>`}</div>`;
  $("mplsNew")?.addEventListener("click", () => go("mpls", "new"));
  document.querySelectorAll("[data-mpls]").forEach((r) => r.addEventListener("click", () => go("mpls", r.dataset.mpls)));
  clearTimeout(window._mplsListT);
  if (rows.some((b) => b.status === "applying")) window._mplsListT = setTimeout(() => { if (location.hash === "#mpls") mplsList(); }, 3000);
}

async function mplsForm(isNew, build, cands, orgs) {
  let allOrgs = orgs.length ? orgs : [];
  if (!allOrgs.length) { try { allOrgs = await api("/api/orgs"); } catch { allOrgs = []; } }
  if (isNew && !allOrgs.length) { $("main").innerHTML = `<p><a href="#mpls">← MPLS (VPLS)</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  const b = build || {};
  const st = { org_id: build ? build.org_id : allOrgs[0].id, core_id: b.core_id || 0 };
  let cores = [];
  const loadCands = async () => { try { const r = await api(`/api/mpls-candidates?org_id=${st.org_id}`); cands = r.candidates; cores = r.cores || []; } catch { cands = []; cores = []; } };
  await loadCands();
  const vplsDefault = b.vpls_id || (100 + Math.floor(Math.random() * 900));
  const say = (m, ok) => { const s = $("mplsSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const core = () => cores.find((c) => c.id === st.core_id);
  const devOpts = (sel) => { const c = core(); const list = c ? cands.filter((d) => c.device_ids.includes(d.id)) : cands;
    return `<option value="">Pick a router…</option>` + list.map((d) => `<option value="${d.id}" ${d.id === sel ? "selected" : ""}>${esc(d.name)}${d.online ? "" : " (offline)"}</option>`).join(""); };
  const draw = () => {
    const onCore = !!st.core_id;
    const endFields = (x, dev, lo) => `<label class="field">Router <select id="mpls${x.toUpperCase()}">${devOpts(dev)}</select></label>
      ${onCore ? "" : `<label class="field">Link interface (facing the other site) <input id="mpls${x.toUpperCase()}if" maxlength="60" value="${esc(b[x + "_iface"] || "")}" placeholder="ether1"></label>`}
      <label class="field">LAN bridge to extend <input id="mpls${x.toUpperCase()}br" maxlength="60" value="${esc(b[x + "_bridge"] || "bridge")}"></label>
      ${onCore ? "" : `<label class="field">Loopback (/32) <input id="mpls${x.toUpperCase()}lo" maxlength="40" value="${esc(b[x + "_loopback"] || lo)}"></label>
      <label class="field">Transit address <input id="mpls${x.toUpperCase()}tr" maxlength="40" value="${esc(b[x + "_transit"] || (lo === "10.255.0.1" ? "10.255.255.1/30" : "10.255.255.2/30"))}"></label>`}`;
    $("main").innerHTML = `<p><a href="#mpls">← MPLS (VPLS)</a></p>
      <div class="row"><h1>${isNew ? "New VPLS circuit" : esc(b.name || "VPLS circuit")}</h1> <span class="pill">Experimental</span></div>
      <div class="card wiz-note"><p class="small">${onCore
        ? "Riding the selected <b>MPLS core</b>: pick two of its routers - the core already provides the loopbacks and MPLS, so you only choose the LAN bridge to extend at each end. Both routers are backed up before any change."
        : "This builds MPLS/LDP and a VPLS pseudowire on both routers to bridge two LANs into one L2 domain. The two routers must share a link on the interfaces you choose. To span more than a directly-linked pair, build an <b>MPLS Core</b> first and attach it below. <b>Test on a lab or non-production pair first.</b> Both routers are backed up before any change."}</p></div>
      <div class="card"><div class="grid2">
        ${isNew ? `<label class="field">Client <select id="mplsOrg">${allOrgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : `<div class="kv"><span>Client</span><span>${esc(b.org || "")}</span></div>`}
        <label class="field">Name <input id="mplsName" maxlength="80" value="${esc(b.name || "VPLS circuit")}"></label>
        <label class="field">MPLS core <select id="mplsCore"><option value="0">None - self-contained</option>${cores.map((c) => `<option value="${c.id}" ${c.id === st.core_id ? "selected" : ""}>${esc(c.name)}</option>`).join("")}</select></label>
      </div>${!cores.length && isNew ? `<p class="small muted">No MPLS cores for this client yet - build one in the <a href="#mplscore">MPLS Core</a> wizard to span more than a directly-linked pair.</p>` : ""}</div>
      <div class="grid2">
        <div class="card"><h2>Site A</h2>${endFields("a", b.a_device_id, "10.255.0.1")}</div>
        <div class="card"><h2>Site B</h2>${endFields("b", b.b_device_id, "10.255.0.2")}</div>
      </div>
      <div class="card"><label class="field">VPLS id <input id="mplsVid" type="number" min="1" value="${esc(String(vplsDefault))}"></label>
        <p class="small muted">A number identifying this pseudowire; the same on both ends.${onCore ? "" : " The two transit addresses must be on the same small subnet (a /30 is typical), one per router."}</p></div>
      <div class="actions"><button class="btn primary" type="button" id="mplsApply">Save &amp; apply</button><button class="btn" type="button" id="mplsSave">Save draft</button>
        <span class="status" id="mplsSay"></span></div>`;
    $("mplsOrg")?.addEventListener("change", async (e) => { st.org_id = +e.target.value; st.core_id = 0; await loadCands(); draw(); });
    $("mplsCore").addEventListener("change", (e) => { st.core_id = +e.target.value; draw(); });
    const collect = () => ({ id: b.id || null, org_id: st.org_id, name: $("mplsName").value, core_id: st.core_id || null,
      a_device_id: +$("mplsA").value, b_device_id: +$("mplsB").value,
      a_iface: $("mplsAif")?.value || "", b_iface: $("mplsBif")?.value || "", a_bridge: $("mplsAbr").value, b_bridge: $("mplsBbr").value,
      a_loopback: $("mplsAlo")?.value || "", b_loopback: $("mplsBlo")?.value || "", a_transit: $("mplsAtr")?.value || "", b_transit: $("mplsBtr")?.value || "", vpls_id: +$("mplsVid").value });
    const save = async (apply) => {
      try { const r = await post("/api/mpls-builds", { ...collect(), apply }); mplsEdit = false; go("mpls", apply ? String(r.id) : ""); }
      catch (e) { say(e.message); }
    };
    $("mplsSave").addEventListener("click", () => save(false));
    $("mplsApply").addEventListener("click", () => save(true));
  };
  draw();
}

async function mplsStatus(build, cands) {
  const ro = !isTech();
  const ldp = (v) => v == null ? "<span class='muted'>unknown</span>" : v === "up" ? `<span class="status ok">LDP up</span>` : `<span class="status err">LDP down</span>`;
  $("main").innerHTML = `<p><a href="#mpls">← MPLS (VPLS)</a></p>
    <div class="row"><h1>${esc(build.name)}</h1> <span class="pill">Experimental</span> <span id="mplsPill">${vpnPill(build.status)}${build.up ? ` <span class="pill up-done">up</span>` : ""}</span></div>
    ${build.last_error ? `<div class="card"><p class="status err">${esc(build.last_error)}</p></div>` : ""}
    <div class="card"><h2>Circuit</h2>
      <div class="grid2"><div>
        <div class="kv"><span>Site A</span><span>${esc(build.a_device || "")} <span class="mono small">${esc(build.a_iface || "")}</span></span></div>
        <div class="kv"><span>A loopback</span><span class="mono">${esc(build.a_loopback || "")}</span></div>
        <div class="kv"><span>A bridge</span><span class="mono">${esc(build.a_bridge || "")}</span></div>
        <div class="kv"><span>A LDP</span><span>${ldp(build.a_ldp)}</span></div>
      </div><div>
        <div class="kv"><span>Site B</span><span>${esc(build.b_device || "")} <span class="mono small">${esc(build.b_iface || "")}</span></span></div>
        <div class="kv"><span>B loopback</span><span class="mono">${esc(build.b_loopback || "")}</span></div>
        <div class="kv"><span>B bridge</span><span class="mono">${esc(build.b_bridge || "")}</span></div>
        <div class="kv"><span>B LDP</span><span>${ldp(build.b_ldp)}</span></div>
      </div></div>
      <div class="kv"><span>VPLS id</span><span class="mono">${esc(String(build.vpls_id || ""))}</span></div>
      <div class="kv"><span>VPLS state</span><span>${build.vpls_state === "up" ? `<span class="status ok">up</span>` : build.vpls_state === "down" ? `<span class="status err">down</span>` : "<span class='muted'>unknown</span>"}</span></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="mplsEditBtn">Edit settings</button><button class="btn" type="button" id="mplsReapply">Re-apply</button>
        ${build.status !== "disabled" ? `<button class="btn" type="button" id="mplsDisable">Disable</button>` : ""}<button class="btn danger" type="button" id="mplsDelete">Delete</button>
        <span class="status" id="mplsSay"></span></div>`}</div>`;
  const say = (m, ok) => { const s = $("mplsSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  $("mplsEditBtn")?.addEventListener("click", () => { mplsEdit = true; mplsForm(false, build, cands, []); });
  $("mplsReapply")?.addEventListener("click", async () => { try { await post(`/api/mpls-builds/${build.id}/apply`); say("Applying to the routers…", true); } catch (e) { say(e.message); } });
  $("mplsDisable")?.addEventListener("click", async () => { try { await post(`/api/mpls-builds/${build.id}/disable`); say("Removing from the routers…", true); } catch (e) { say(e.message); } });
  $("mplsDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/mpls-builds/${build.id}/delete`); go("mpls"); } catch (err) { say(err.message); }
  });
  clearTimeout(window._mplsStatusT);
  if (["active", "applying", "failed"].includes(build.status)) window._mplsStatusT = setTimeout(async () => {
    if (location.hash === `#mpls/${build.id}`) { try { const r = await api(`/api/mpls-builds/${build.id}`); if (!mplsEdit) mplsStatus(r.build, r.candidates); } catch (e) { /* keep showing */ } }
  }, 5000);
}

// ===== Router Wizard > MPLS Core - experimental (mplsbuild.py MplsCores) =============================================
let mplsCoreEdit = false;
async function mplsCoreView(arg) {
  if (!arg) return mplsCoreList();
  const isNew = arg === "new";
  let core = null, cands = [];
  const orgs = isNew ? await api("/api/orgs") : [];
  if (!isNew) {
    try { ({ core, candidates: cands } = await api(`/api/mpls-cores/${arg}`)); }
    catch { return go("mplscore"); }
    if (core.status !== "draft" && !mplsCoreEdit) return mplsCoreStatus(core, cands);
  }
  return mplsCoreForm(isNew, core, cands, orgs);
}

async function mplsCoreList() {
  const rows = await api("/api/mpls-cores");
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>MPLS Core</h1> <span class="pill">Experimental</span><span class="spacer"></span>
      ${isTech() ? `<button class="btn primary" type="button" id="mcNew">New core</button>` : ""}</div>
    <p class="muted">Build an <b>OSPF area-0 + LDP backbone</b> across several of a client's routers: each gets a loopback, OSPF advertises the loopbacks, and LDP exchanges
      MPLS labels - so any two members can carry a VPLS even when they aren't directly linked. The core-facing links must already be IP-addressed and reach each other; the
      wizard adds the control plane. Each router is backed up first and everything is tagged for clean removal. <b>Experimental - verify on real hardware.</b></p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Core</th><th>Client</th><th>Routers</th><th>Status</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((c) => `<tr class="click" data-mc="${c.id}"><td><b>${esc(c.name)}</b></td><td>${esc(c.org)}</td><td>${c.members.length} router${c.members.length === 1 ? "" : "s"}</td>
        <td>${vpnPill(c.status)}${c.up ? ` <span class="pill up-done">up</span>` : ""}${c.last_error ? `<div class="small status err">${esc(c.last_error)}</div>` : ""}</td>
        <td class="small">${c.last_applied ? ago(c.last_applied) : "never"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No cores yet.${isTech() ? " Click New core to create one." : ""}</p>`}</div>`;
  $("mcNew")?.addEventListener("click", () => go("mplscore", "new"));
  document.querySelectorAll("[data-mc]").forEach((r) => r.addEventListener("click", () => go("mplscore", r.dataset.mc)));
  clearTimeout(window._mcListT);
  if (rows.some((c) => c.status === "applying")) window._mcListT = setTimeout(() => { if (location.hash === "#mplscore") mplsCoreList(); }, 3000);
}

async function mplsCoreForm(isNew, core, cands, orgs) {
  let allOrgs = orgs.length ? orgs : [];
  if (!allOrgs.length) { try { allOrgs = await api("/api/orgs"); } catch { allOrgs = []; } }
  if (isNew && !allOrgs.length) { $("main").innerHTML = `<p><a href="#mplscore">← MPLS Core</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  const c = core || {};
  const st = { org_id: core ? core.org_id : allOrgs[0].id, name: c.name || "MPLS core", area_id: c.area_id || "0.0.0.0",
    auto_addr: !!c.auto_addr, transit_base: c.transit_base || "10.254.0.0/24",
    members: (c.members && c.members.length ? c.members.map((m) => ({ device_id: m.device_id, loopback: m.loopback, ifaces: (m.ifaces || []).join(", ") }))
      : [{ device_id: 0, loopback: "10.255.0.1", ifaces: "" }, { device_id: 0, loopback: "10.255.0.2", ifaces: "" }]) };
  const loadCands = async () => { try { cands = (await api(`/api/mpls-candidates?org_id=${st.org_id}`)).candidates; } catch { cands = []; } };
  if (isNew) await loadCands();
  const say = (m, ok) => { const s = $("mcSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const devOpts = (sel) => `<option value="">Pick a router…</option>` + cands.map((d) => `<option value="${d.id}" ${d.id === sel ? "selected" : ""}>${esc(d.name)}${d.online ? "" : " (offline)"}</option>`).join("");
  const readInputs = () => { st.name = $("mcName")?.value ?? st.name; st.area_id = $("mcArea")?.value ?? st.area_id;
    if ($("mcAuto")) st.auto_addr = $("mcAuto").checked; if ($("mcBase")) st.transit_base = $("mcBase").value;
    st.members = st.members.map((m, i) => ({ device_id: +($(`mcDev${i}`)?.value || 0), loopback: $(`mcLo${i}`)?.value ?? m.loopback, ifaces: $(`mcIf${i}`)?.value ?? m.ifaces })); };
  const draw = () => {
    $("main").innerHTML = `<p><a href="#mplscore">← MPLS Core</a></p>
      <div class="row"><h1>${isNew ? "New MPLS core" : esc(c.name || "MPLS core")}</h1> <span class="pill">Experimental</span></div>
      <div class="card wiz-note"><p class="small">Each router gets a loopback (its OSPF router-id and LDP transport). OSPF (area ${esc(st.area_id)}) advertises the loopbacks and forms adjacency on the
        core-facing interfaces you list; LDP runs on the same interfaces. ${st.auto_addr
          ? "<b>Auto-address the backbone</b> is on: the wizard gives each router's <b>first</b> core interface an address in the backbone subnet below, so you don't pre-address the links - this assumes all core routers share one L2 segment (a core switch or VLAN)."
          : "<b>The core-facing links must already be IP-addressed and reach each other</b> - this adds the OSPF+LDP control plane, not the link addressing. Turn on auto-addressing below to have the wizard address a shared backbone segment for you."} Test on a lab first.</p></div>
      <div class="card"><div class="grid2">
        ${isNew ? `<label class="field">Client <select id="mcOrg">${allOrgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : `<div class="kv"><span>Client</span><span>${esc(c.org || "")}</span></div>`}
        <label class="field">Name <input id="mcName" maxlength="80" value="${esc(st.name)}"></label>
        <label class="field">OSPF area <input id="mcArea" maxlength="20" value="${esc(st.area_id)}"></label>
        ${st.auto_addr ? `<label class="field">Backbone subnet <input id="mcBase" class="mono" maxlength="40" value="${esc(st.transit_base)}" placeholder="10.254.0.0/24"></label>` : ""}
      </div>
        <div class="row"><label class="chk"><input type="checkbox" id="mcAuto" ${st.auto_addr ? "checked" : ""}> Auto-address the backbone (assign each router's first core interface an address in a shared subnet)</label></div></div>
      <div class="card"><h2>Routers in the core</h2>
        <div class="table-wrap"><table><thead><tr><th>Router</th><th>Loopback (/32)</th><th>Core-facing interfaces</th><th></th></tr></thead><tbody>
        ${st.members.map((m, i) => `<tr>
          <td><select id="mcDev${i}">${devOpts(m.device_id)}</select></td>
          <td><input id="mcLo${i}" class="mono" maxlength="40" value="${esc(m.loopback)}"></td>
          <td><input id="mcIf${i}" maxlength="200" value="${esc(m.ifaces)}" placeholder="ether1, ether2"></td>
          <td>${st.members.length > 2 ? `<button class="btn" type="button" data-mcrm="${i}">Remove</button>` : ""}</td></tr>`).join("")}
        </tbody></table></div>
        <div class="row"><button class="btn" type="button" id="mcAdd">Add a router</button></div>
        <p class="small muted">List each router's interfaces that connect to the other core members (comma-separated). OSPF + LDP run on those.</p></div>
      <div class="actions"><button class="btn primary" type="button" id="mcApply">Save &amp; apply</button><button class="btn" type="button" id="mcSave">Save draft</button>
        <span class="status" id="mcSay"></span></div>`;
    $("mcOrg")?.addEventListener("change", async (e) => { readInputs(); st.org_id = +e.target.value; st.members = st.members.map((m) => ({ ...m, device_id: 0 })); await loadCands(); draw(); });
    $("mcAuto").addEventListener("change", (e) => { readInputs(); st.auto_addr = e.target.checked; draw(); });
    $("mcAdd").addEventListener("click", () => { readInputs(); st.members.push({ device_id: 0, loopback: `10.255.0.${st.members.length + 1}`, ifaces: "" }); draw(); });
    document.querySelectorAll("[data-mcrm]").forEach((bt) => bt.addEventListener("click", () => { readInputs(); st.members.splice(+bt.dataset.mcrm, 1); draw(); }));
    const collect = () => { readInputs(); return { id: c.id || null, org_id: st.org_id, name: st.name, area_id: st.area_id, auto_addr: st.auto_addr, transit_base: st.transit_base,
      members: st.members.map((m) => ({ device_id: m.device_id, loopback: m.loopback, ifaces: String(m.ifaces || "").split(",").map((x) => x.trim()).filter(Boolean) })) }; };
    const save = async (apply) => { try { const r = await post("/api/mpls-cores", { ...collect(), apply }); mplsCoreEdit = false; go("mplscore", apply ? String(r.id) : ""); } catch (e) { say(e.message); } };
    $("mcSave").addEventListener("click", () => save(false));
    $("mcApply").addEventListener("click", () => save(true));
  };
  draw();
}

async function mplsCoreStatus(core, cands) {
  const ro = !isTech();
  const nb = (v) => v == null ? "<span class='muted'>unknown</span>" : `<span class="${v.ospf && v.ldp ? "status ok" : "status err"}">OSPF ${v.ospf} · LDP ${v.ldp}</span>`;
  const byId = {}; (cands || []).forEach((d) => (byId[d.id] = d.name));
  $("main").innerHTML = `<p><a href="#mplscore">← MPLS Core</a></p>
    <div class="row"><h1>${esc(core.name)}</h1> <span class="pill">Experimental</span> <span id="mcPill">${vpnPill(core.status)}${core.up ? ` <span class="pill up-done">up</span>` : ""}</span></div>
    ${core.last_error ? `<div class="card"><p class="status err">${esc(core.last_error)}</p></div>` : ""}
    <div class="card"><h2>Core</h2><div class="kv"><span>OSPF area</span><span class="mono">${esc(core.area_id || "0.0.0.0")}</span></div>
      ${core.auto_addr ? `<div class="kv"><span>Backbone subnet (auto-addressed)</span><span class="mono">${esc(core.transit_base || "")}</span></div>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Router</th><th>Loopback</th>${core.auto_addr ? "<th>Backbone IP</th>" : ""}<th>Interfaces</th><th>Neighbours</th></tr></thead><tbody>
      ${(core.members || []).map((m) => `<tr><td>${esc(byId[m.device_id] || ("#" + m.device_id))}</td><td class="mono">${esc(m.loopback)}</td>
        ${core.auto_addr ? `<td class="mono small">${esc(m.addr || "")}</td>` : ""}
        <td class="mono small">${(m.ifaces || []).map(esc).join(", ")}</td><td>${nb((core.state || {})[String(m.device_id)])}</td></tr>`).join("")}
      </tbody></table></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="mcEditBtn">Edit settings</button><button class="btn" type="button" id="mcReapply">Re-apply</button>
        ${core.status !== "disabled" ? `<button class="btn" type="button" id="mcDisable">Disable</button>` : ""}<button class="btn danger" type="button" id="mcDelete">Delete</button>
        <span class="status" id="mcSay"></span></div>`}</div>`;
  const say = (m, ok) => { const s = $("mcSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  $("mcEditBtn")?.addEventListener("click", () => { mplsCoreEdit = true; mplsCoreForm(false, core, cands, []); });
  $("mcReapply")?.addEventListener("click", async () => { try { await post(`/api/mpls-cores/${core.id}/apply`); say("Applying to the routers…", true); } catch (e) { say(e.message); } });
  $("mcDisable")?.addEventListener("click", async () => { try { await post(`/api/mpls-cores/${core.id}/disable`); say("Removing from the routers…", true); } catch (e) { say(e.message); } });
  $("mcDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/mpls-cores/${core.id}/delete`); go("mplscore"); } catch (err) { say(err.message); }
  });
  clearTimeout(window._mcStatusT);
  if (["active", "applying", "failed"].includes(core.status)) window._mcStatusT = setTimeout(async () => {
    if (location.hash === `#mplscore/${core.id}`) { try { const r = await api(`/api/mpls-cores/${core.id}`); if (!mplsCoreEdit) mplsCoreStatus(r.core, r.candidates); } catch (e) { /* keep showing */ } }
  }, 5000);
}

// ===== Router Wizard > Log forwarding (logforward.py) ===============================================================
function lfRouterState(r) {
  if (r.removing) return `<span class="status warn">${esc(r.error || "being removed")}</span>`;
  if (r.ok) return `<span class="status ok">Sending</span>${r.skipped && r.skipped.length ? `<div class="small muted">Not on this router: ${esc(r.skipped.join(", "))}</div>` : ""}`;
  return `<span class="status ${r.pending ? "warn" : "err"}">${esc(r.error || "not set up yet")}</span>`;
}
async function logFwdView(arg) {
  const meta = await api("/api/log-forwards");
  if (!arg) return logFwdList(meta);
  if (arg === "new") return logFwdForm(meta, null);
  let f;
  try { f = await api(`/api/log-forwards/${arg}`); } catch { return go("logfwd"); }
  return logFwdStatus(meta, f);
}
function logFwdList(meta) {
  const rows = meta.forwards;
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>Log forwarding</h1><span class="spacer"></span>
      ${isTech() ? `<button class="btn primary" type="button" id="lfNew">New destination</button>` : ""}</div>
    <p class="muted">Send router logs to a client's security service - Arctic Wolf, Huntress, CrowdStrike, Fluency, Omniviz or any syslog collector or SIEM.
      Pick the routers (or all of the client's, so new ones are added by themselves), what to send, and a log identifier so every line says which client and
      router it came from. TikManager adds only its own logging action and rules to each router, and removes exactly those when you turn it off.</p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Destination</th><th>Client</th><th>Sends to</th><th>Routers</th></tr></thead><tbody>
      ${rows.map((f) => { const ok = f.routers.filter((r) => r.ok).length; return `<tr class="click" data-lf="${f.id}"><td><b>${esc(f.name)}</b><div class="small muted">${esc(f.product_name)}</div></td>
        <td>${esc(f.org)}</td><td class="mono small">${esc(f.host)}:${f.port}<div class="small muted">${esc(meta.formats[f.format] || f.format)}</div></td>
        <td>${f.status === "disabled" ? `<span class="pill">off</span>` : f.status === "applying" || f.busy ? `<span class="pill">applying…</span>` : `<span class="status ${ok === f.routers.length ? "ok" : "warn"}">${ok} of ${f.routers.length} sending</span>`}
          ${f.all_routers ? `<div class="small muted">all of the client's routers</div>` : ""}</td></tr>`; }).join("")}
      </tbody></table></div>` : `<p class="muted">No destinations yet.${isTech() ? " Click New destination to send a client's router logs to their SIEM or MDR." : ""}</p>`}</div>`;
  $("lfNew")?.addEventListener("click", () => go("logfwd", "new"));
  document.querySelectorAll("[data-lf]").forEach((r) => r.addEventListener("click", () => go("logfwd", r.dataset.lf)));
  clearTimeout(window._lfT);
  if (rows.some((f) => f.status === "applying" || f.busy)) window._lfT = setTimeout(() => { if (location.hash === "#logfwd") logFwdView(); }, 3000);
}
async function logFwdForm(meta, f) {
  const orgs = await api("/api/orgs");
  if (!orgs.length) { $("main").innerHTML = `<p><a href="#logfwd">← Log forwarding</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  const st = { org_id: f ? f.org_id : orgs[0].id, product: f ? f.product : "arcticwolf", all: f ? !!f.all_routers : true,
    ids: new Set(f ? f.device_ids : []), groups: new Set(f ? f.groups : meta.default_groups) };
  const pre = !f && JSON.parse(sessionStorage.getItem("lfPrefill") || "null");   // "Send this router's logs to ..." on a router's Logs tab
  sessionStorage.removeItem("lfPrefill");
  if (pre && orgs.some((o) => o.id === pre.org_id)) { st.org_id = pre.org_id; st.all = false; st.ids.add(pre.device_id); }
  let cands = [];
  const loadCands = async () => { try { cands = (await api(`/api/dualwan-candidates?org_id=${st.org_id}`)).candidates; } catch { cands = []; } };
  await loadCands();
  const orgName = () => (orgs.find((o) => o.id === st.org_id) || {}).name || "";
  const slug = (s) => String(s || "").trim().replace(/\s+/g, "-").replace(/[^A-Za-z0-9._-]+/g, "").slice(0, 40);
  const preview = () => { const t = $("lfIdent").value, r = cands[0] ? cands[0].name : "Main-Office";
    $("lfIdentEx").textContent = t ? `e.g. ${t.replace("{client}", slug(orgName())).replace("{router}", slug(r))} system,info,account user admin logged in from 192.0.2.10 via winbox` : "No identifier: lines go out as the router writes them."; };
  const draw = () => {
    const p = meta.products[st.product], v = st.vals || f || { port: 514, format: "syslog-udp", ident: meta.default_ident };
    $("main").innerHTML = `<p><a href="${f ? `#logfwd/${f.id}` : "#logfwd"}">← ${f ? esc(f.name) : "Log forwarding"}</a></p>
      <div class="row"><h1>${f ? "Edit destination" : "New log destination"}</h1></div>
      <div class="card"><h2>1. Where the logs go</h2><div class="grid2">
        ${f ? `<div class="kv"><span>Client</span><span>${esc(f.org)}</span></div>` : `<label class="field">Client <select id="lfOrg">${orgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>`}
        <label class="field">Service <select id="lfProd">${Object.entries(meta.products).map(([k, v]) => `<option value="${k}" ${k === st.product ? "selected" : ""}>${esc(v.name)}</option>`).join("")}</select></label>
        <label class="field">Collector IP address <input id="lfHost" maxlength="45" value="${esc(v.host || "")}" placeholder="e.g. 10.0.10.25"></label>
        <label class="field">Port <input id="lfPort" type="number" min="1" max="65535" value="${+v.port || 514}"></label>
        <label class="field">Format <select id="lfFmt">${Object.entries(meta.formats).map(([k, v]) => `<option value="${k}" ${k === v.format ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label>
        <label class="field">Name <input id="lfName" maxlength="80" value="${esc(v.name || "")}" placeholder="${esc(p.name)}"></label>
      </div><p class="small muted">Point it at ${esc(p.hint)} Logs travel unencrypted, so send them to a collector on the client's own network or over a VPN - not across the internet.</p></div>
      <div class="card"><h2>2. Which routers</h2>
        <label class="chk"><input type="checkbox" id="lfAll" ${st.all ? "checked" : ""}> All of this client's routers - routers adopted later are added by themselves</label>
        ${st.all ? "" : cands.length ? `<div class="lf-routers">${cands.map((d) => `<label class="chk"><input type="checkbox" data-lfdev="${d.id}" ${st.ids.has(d.id) ? "checked" : ""}> ${esc(d.name)}${d.online ? "" : ` <span class="muted small">(offline - set up when it's back)</span>`}</label>`).join("")}</div>` : `<p class="muted">This client has no approved routers yet.</p>`}</div>
      <div class="card"><h2>3. What to send</h2>
        <div class="lf-groups">${Object.entries(meta.groups).map(([k, v]) => `<label class="chk"><input type="checkbox" data-lfg="${k}" ${st.groups.has(k) ? "checked" : ""}> ${esc(v)}</label>`).join("")}</div>
        <p class="small muted">Firewall logs come only from firewall rules with <b>Log</b> turned on - edit a rule on the router's Firewall tab to log what it drops.</p></div>
      <div class="card"><h2>4. Log identifier</h2>
        <label class="field">Put this in front of every line <input id="lfIdent" maxlength="60" value="${esc(v.ident || "")}"></label>
        <p class="small muted">So the SIEM can tell which client and router each line came from, even when several share one address. Use <span class="mono">{client}</span> and
          <span class="mono">{router}</span>; letters, digits, . _ - only (no spaces). Leave it empty to send lines as they are.</p>
        <p class="small mono" id="lfIdentEx"></p>
        <details><summary class="small">Advanced</summary><label class="field">Send from (one of the router's addresses; empty = the router picks) <input id="lfSrc" maxlength="45" value="${esc(v.src || "")}"></label></details></div>
      <div class="actions"><button class="btn primary" type="button" id="lfSave">${f ? "Save and apply" : "Create and apply"}</button><span class="status" id="lfSay"></span></div>`;
    $("lfOrg")?.addEventListener("change", async (e) => { keep(); st.org_id = +e.target.value; st.ids.clear(); await loadCands(); draw(); });
    $("lfProd").addEventListener("change", (e) => { keep(); st.product = e.target.value; draw(); });
    $("lfAll").addEventListener("change", (e) => { keep(); st.all = e.target.checked; draw(); });
    $("lfIdent").addEventListener("input", preview); preview();
    $("lfSave").addEventListener("click", async () => {
      keep();
      const say = $("lfSay");
      try {
        const r = await post("/api/log-forwards", { id: f ? f.id : null, org_id: st.org_id, product: st.product, ...st.vals, all_routers: st.all, device_ids: [...st.ids], groups: [...st.groups] });
        go("logfwd", String(r.id));
      } catch (e) { say.textContent = e.message; say.className = "status err"; }
    });
  };
  const keep = () => {   // what's typed survives a redraw
    st.vals = { host: $("lfHost").value, port: +$("lfPort").value, format: $("lfFmt").value, name: $("lfName").value, ident: $("lfIdent").value, src: $("lfSrc").value };
    document.querySelectorAll("[data-lfdev]").forEach((c) => c.checked ? st.ids.add(+c.dataset.lfdev) : st.ids.delete(+c.dataset.lfdev));
    st.groups = new Set([...document.querySelectorAll("[data-lfg]")].filter((c) => c.checked).map((c) => c.dataset.lfg));
  };
  draw();
}
function logFwdStatus(meta, f) {
  const ro = !isTech();
  $("main").innerHTML = `<p><a href="#logfwd">← Log forwarding</a></p>
    <div class="row"><h1>${esc(f.name)}</h1> ${f.status === "disabled" ? `<span class="pill">off</span>` : ""}</div>
    <div class="card"><div class="grid2"><div>
        <div class="kv"><span>Client</span><span>${esc(f.org)}</span></div>
        <div class="kv"><span>Service</span><span>${esc(f.product_name)}</span></div>
        <div class="kv"><span>Sends to</span><span class="mono">${esc(f.host)}:${f.port}</span></div>
        <div class="kv"><span>Format</span><span>${esc(meta.formats[f.format] || f.format)}</span></div>
      </div><div>
        <div class="kv"><span>What</span><span>${f.groups.map((g) => esc(meta.groups[g] || g)).join(", ")}</span></div>
        <div class="kv"><span>Log identifier</span><span class="mono">${esc(f.ident || "none")}</span></div>
        <div class="kv"><span>Routers</span><span>${f.all_routers ? "all of the client's, new ones too" : `${f.device_ids.length} chosen`}</span></div>
      </div></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="lfTest">Send a test message</button><button class="btn" type="button" id="lfEdit">Edit</button>
        <button class="btn" type="button" id="lfApply">${f.status === "disabled" ? "Turn on" : "Apply again"}</button>
        ${f.status !== "disabled" ? `<button class="btn" type="button" id="lfOff">Turn off</button>` : ""}<button class="btn danger" type="button" id="lfDel">Delete</button>
        <span class="status" id="lfSay"></span></div>`}</div>
    <div class="card"><h2>Routers</h2>${f.routers.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>State</th><th>Last change</th></tr></thead><tbody>
      ${f.routers.map((r) => `<tr><td>${esc(r.name)}${r.online ? "" : ` <span class="pill">offline</span>`}</td><td>${lfRouterState(r)}</td><td class="small muted">${r.at ? ago(r.at) : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No routers.</p>`}<div id="lfTestOut"></div></div>`;
  const say = (m, ok) => { const s = $("lfSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const act = async (a, done) => { try { await post(`/api/log-forwards/${f.id}/${a}`, {}); say(done, true); setTimeout(() => logFwdView(String(f.id)), 1500); } catch (e) { say(e.message); } };
  $("lfEdit")?.addEventListener("click", () => logFwdForm(meta, f));
  $("lfApply")?.addEventListener("click", () => act("apply", "Applying to the routers…"));
  $("lfOff")?.addEventListener("click", () => act("disable", "Removing from the routers…"));
  $("lfDel")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/log-forwards/${f.id}/delete`, {}); go("logfwd"); } catch (err) { say(err.message); }
  });
  $("lfTest")?.addEventListener("click", async () => {
    say("Sending…", true);
    try {
      const r = await post(`/api/log-forwards/${f.id}/test`, {});
      say("");
      $("lfTestOut").innerHTML = `<p class="small">Each router wrote a warning, <span class="mono">TikManager log forwarding test for ${esc(f.name)} from &lt;router&gt;</span>${f.groups.includes("problems") ? "" : " - it only goes out if Errors and warnings is sent"}. Look for it in ${esc(f.product_name)}:</p>
        <ul class="small">${r.results.map((x) => `<li>${esc(x.device)}: <span class="status ${x.ok ? "ok" : "err"}">${esc(x.detail)}</span></li>`).join("")}</ul>`;
    } catch (e) { say(e.message); }
  });
  clearTimeout(window._lfT);
  if (f.status === "applying" || f.busy) window._lfT = setTimeout(() => { if (location.hash === `#logfwd/${f.id}`) logFwdView(String(f.id)); }, 2500);
}

// ===== Router Wizard > Dual-WAN failover - experimental (dualwan.py) =================================================
let dualWanEdit = false;
const dwActive = (b) => b.status !== "active" ? "—" : b.active_wan === "primary" ? `<span class="status ok">Primary</span>` : b.active_wan === "secondary" ? `<span class="status warn">Secondary</span>` : b.active_wan === "down" ? `<span class="status err">Both down</span>` : "<span class='muted'>…</span>";
async function dualWanView(arg) {
  if (!arg) return dualWanList();
  const isNew = arg === "new";
  let build = null, cands = [];
  const orgs = isNew ? await api("/api/orgs") : [];
  if (!isNew) {
    try { ({ build, candidates: cands } = await api(`/api/dualwan-builds/${arg}`)); }
    catch { return go("dualwan"); }
    if (build.status !== "draft" && !dualWanEdit) return dualWanStatus(build, cands);
  }
  return dualWanForm(isNew, build, cands, orgs);
}

async function dualWanList() {
  const rows = await api("/api/dualwan-builds");
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>Dual-WAN failover</h1> <span class="pill">Experimental</span><span class="spacer"></span>
      ${isTech() ? `<button class="btn primary" type="button" id="dwNew">New setup</button>` : ""}</div>
    <p class="muted">Fail over between two internet uplinks on one router. The primary is preferred; traffic moves to the secondary when the primary's internet is actually
      down (each uplink is proved by pinging a monitor host through it), and back when it recovers. A NAT masquerade is added on each WAN. The router is backed up first and
      everything is tagged for clean removal. <b>Experimental - verify on a non-production router first.</b></p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Setup</th><th>Client</th><th>Router</th><th>WANs</th><th>Status</th><th>Active</th></tr></thead><tbody>
      ${rows.map((b) => `<tr class="click" data-dw="${b.id}"><td><b>${esc(b.name)}</b></td><td>${esc(b.org)}</td><td>${esc(b.device || "—")}</td>
        <td class="mono small">${esc(b.pri_iface || "")} / ${esc(b.sec_iface || "")}</td>
        <td>${vpnPill(b.status)}${b.last_error ? `<div class="small status err">${esc(b.last_error)}</div>` : ""}</td>
        <td>${dwActive(b)}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No setups yet.${isTech() ? " Click New setup to create one." : ""}</p>`}</div>`;
  $("dwNew")?.addEventListener("click", () => go("dualwan", "new"));
  document.querySelectorAll("[data-dw]").forEach((r) => r.addEventListener("click", () => go("dualwan", r.dataset.dw)));
  clearTimeout(window._dwListT);
  if (rows.some((b) => b.status === "applying")) window._dwListT = setTimeout(() => { if (location.hash === "#dualwan") dualWanList(); }, 3000);
}

async function dualWanForm(isNew, build, cands, orgs) {
  let allOrgs = orgs.length ? orgs : [];
  if (!allOrgs.length) { try { allOrgs = await api("/api/orgs"); } catch { allOrgs = []; } }
  if (isNew && !allOrgs.length) { $("main").innerHTML = `<p><a href="#dualwan">← Dual-WAN failover</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  const b = build || {};
  const st = { org_id: build ? build.org_id : allOrgs[0].id, mode: b.mode || "failover" };
  const loadCands = async () => { try { cands = (await api(`/api/dualwan-candidates?org_id=${st.org_id}`)).candidates; } catch { cands = []; } };
  if (isNew) await loadCands();
  const say = (m, ok) => { const s = $("dwSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const devOpts = (sel) => `<option value="">Pick a router…</option>` + cands.map((d) => `<option value="${d.id}" ${d.id === sel ? "selected" : ""}>${esc(d.name)}${d.online ? "" : " (offline)"}</option>`).join("");
  const draw = () => {
    const bal = st.mode === "balance";
    $("main").innerHTML = `<p><a href="#dualwan">← Dual-WAN failover</a></p>
      <div class="row"><h1>${isNew ? "New dual-WAN setup" : esc(b.name || "Dual-WAN")}</h1> <span class="pill">Experimental</span></div>
      <div class="card wiz-note"><p class="small">${bal
        ? "<b>Load balancing (PCC):</b> new connections from the LAN are split across both WANs by a per-connection classifier - each connection stays on one WAN (so sessions don't break), and if one WAN's gateway stops responding its share moves to the other. A NAT masquerade is added on each WAN, with mangle rules and two routing tables. Give each WAN its <b>interface</b> and <b>gateway</b>, and the <b>LAN interface</b> whose traffic to split."
        : "<b>Failover:</b> the router prefers the <b>primary</b> and falls back to the <b>secondary</b>. Each WAN is proved by pinging a <b>monitor host</b> (a reliable public IP) through it, so a primary whose internet is down - even with the cable up - fails over, and back when it recovers. A NAT masquerade is added on each WAN. Give each WAN its <b>gateway</b> and a <b>different monitor IP</b>."}
        Back up first; test on a non-production router.</p></div>
      <div class="card"><div class="grid2">
        ${isNew ? `<label class="field">Client <select id="dwOrg">${allOrgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : `<div class="kv"><span>Client</span><span>${esc(b.org || "")}</span></div>`}
        <label class="field">Name <input id="dwName" maxlength="80" value="${esc(b.name || "Dual-WAN")}"></label>
        <label class="field">Router <select id="dwDev">${devOpts(b.device_id)}</select></label>
        <label class="field">Mode <select id="dwMode"><option value="failover" ${!bal ? "selected" : ""}>Failover (primary preferred)</option><option value="balance" ${bal ? "selected" : ""}>Load-balance (split across both)</option></select></label>
        ${bal ? `<label class="field">LAN interface <input id="dwLan" maxlength="60" value="${esc(b.lan_iface || "bridge")}" placeholder="bridge"></label>` : ""}
      </div></div>
      <div class="grid2">
        <div class="card"><h2>${bal ? "First WAN" : "Primary WAN"}</h2>
          <label class="field">Interface <input id="dwPif" maxlength="60" value="${esc(b.pri_iface || "")}" placeholder="ether1"></label>
          <label class="field">Gateway (next hop) <input id="dwPgw" maxlength="60" value="${esc(b.pri_gateway || "")}" placeholder="the ISP gateway IP"></label>
          ${bal ? "" : `<label class="field">Monitor host <input id="dwPmon" maxlength="60" value="${esc(b.pri_monitor || "8.8.8.8")}"></label>`}
        </div>
        <div class="card"><h2>${bal ? "Second WAN" : "Secondary WAN"}</h2>
          <label class="field">Interface <input id="dwSif" maxlength="60" value="${esc(b.sec_iface || "")}" placeholder="ether2"></label>
          <label class="field">Gateway (next hop) <input id="dwSgw" maxlength="60" value="${esc(b.sec_gateway || "")}" placeholder="the ISP gateway IP"></label>
          ${bal ? "" : `<label class="field">Monitor host <input id="dwSmon" maxlength="60" value="${esc(b.sec_monitor || "1.1.1.1")}"></label>`}
        </div>
      </div>
      <div class="actions"><button class="btn primary" type="button" id="dwApply">Save &amp; apply</button><button class="btn" type="button" id="dwSave">Save draft</button>
        <span class="status" id="dwSay"></span></div>`;
    $("dwOrg")?.addEventListener("change", async (e) => { st.org_id = +e.target.value; await loadCands(); draw(); });
    $("dwMode").addEventListener("change", (e) => { st.mode = e.target.value; draw(); });
    const collect = () => ({ id: b.id || null, org_id: st.org_id, name: $("dwName").value, device_id: +$("dwDev").value, mode: st.mode, lan_iface: $("dwLan")?.value || "",
      pri_iface: $("dwPif").value, pri_gateway: $("dwPgw").value, pri_monitor: $("dwPmon")?.value || "",
      sec_iface: $("dwSif").value, sec_gateway: $("dwSgw").value, sec_monitor: $("dwSmon")?.value || "" });
    const save = async (apply) => { try { const r = await post("/api/dualwan-builds", { ...collect(), apply }); dualWanEdit = false; go("dualwan", apply ? String(r.id) : ""); } catch (e) { say(e.message); } };
    $("dwSave").addEventListener("click", () => save(false));
    $("dwApply").addEventListener("click", () => save(true));
  };
  draw();
}

async function dualWanStatus(build, cands) {
  const ro = !isTech();
  const bal = build.mode === "balance";
  $("main").innerHTML = `<p><a href="#dualwan">← Dual-WAN failover</a></p>
    <div class="row"><h1>${esc(build.name)}</h1> <span class="pill">Experimental</span> <span class="pill">${bal ? "Load-balance" : "Failover"}</span> <span id="dwPill">${vpnPill(build.status)}</span></div>
    ${build.last_error ? `<div class="card"><p class="status err">${esc(build.last_error)}</p></div>` : ""}
    <div class="card"><h2>${bal ? "Load balancing" : "Failover"}</h2>
      <div class="kv"><span>Router</span><span>${esc(build.device || "")}</span></div>
      ${bal ? `<div class="kv"><span>LAN interface (split)</span><span class="mono">${esc(build.lan_iface || "")}</span></div>
        <div class="kv"><span>Router's own traffic via</span><span>${dwActive(build)}</span></div>`
        : `<div class="kv"><span>Currently using</span><span>${dwActive(build)}</span></div>`}
      <div class="grid2"><div>
        <div class="kv"><span>${bal ? "First WAN" : "Primary WAN"}</span><span class="mono">${esc(build.pri_iface || "")}</span></div>
        <div class="kv"><span>Gateway</span><span class="mono">${esc(build.pri_gateway || "")}</span></div>
        ${bal ? "" : `<div class="kv"><span>Monitor</span><span class="mono">${esc(build.pri_monitor || "")}</span></div>`}
      </div><div>
        <div class="kv"><span>${bal ? "Second WAN" : "Secondary WAN"}</span><span class="mono">${esc(build.sec_iface || "")}</span></div>
        <div class="kv"><span>Gateway</span><span class="mono">${esc(build.sec_gateway || "")}</span></div>
        ${bal ? "" : `<div class="kv"><span>Monitor</span><span class="mono">${esc(build.sec_monitor || "")}</span></div>`}
      </div></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="dwEditBtn">Edit settings</button><button class="btn" type="button" id="dwReapply">Re-apply</button>
        ${build.status !== "disabled" ? `<button class="btn" type="button" id="dwDisable">Disable</button>` : ""}<button class="btn danger" type="button" id="dwDelete">Delete</button>
        <span class="status" id="dwSay"></span></div>`}</div>`;
  const say = (m, ok) => { const s = $("dwSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  $("dwEditBtn")?.addEventListener("click", () => { dualWanEdit = true; dualWanForm(false, build, cands, []); });
  $("dwReapply")?.addEventListener("click", async () => { try { await post(`/api/dualwan-builds/${build.id}/apply`); say("Applying to the router…", true); } catch (e) { say(e.message); } });
  $("dwDisable")?.addEventListener("click", async () => { try { await post(`/api/dualwan-builds/${build.id}/disable`); say("Removing from the router…", true); } catch (e) { say(e.message); } });
  $("dwDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/dualwan-builds/${build.id}/delete`); go("dualwan"); } catch (err) { say(err.message); }
  });
  clearTimeout(window._dwStatusT);
  if (["active", "applying", "failed"].includes(build.status)) window._dwStatusT = setTimeout(async () => {
    if (location.hash === `#dualwan/${build.id}`) { try { const r = await api(`/api/dualwan-builds/${build.id}`); if (!dualWanEdit) dualWanStatus(r.build, r.candidates); } catch (e) { /* keep showing */ } }
  }, 5000);
}

// ===== Router Wizard > WireGuard Builder (wgbuild.py) ================================================================
const BGP_INFO = `<b>eBGP</b> — a different AS on each side, the standard for joining two separate sites. Routes propagate on their own,
  so a hub with several spokes relays routes between them with no extra setup, and AS-path gives built-in loop protection.<br><br>
  <b>iBGP</b> — one AS shared by both ends: a single routing domain. Fine for two routers, but a hub won't pass one spoke's routes
  to another unless it's set up as a route reflector. Pick this only if both ends really are one AS you control end to end.<br><br>
  For most WireGuard site-to-site tunnels, <b>eBGP</b> is the better default.`;
let wgbEdit = false;   // "Edit settings" on an applied build re-opens the stepper prefilled
const wgbNextIp = (cidr) => { const m = /^(\d+\.\d+\.\d+\.)(\d+)(\/\d+)$/.exec((cidr || "").trim()); return m ? `${m[1]}${(+m[2] + 1) & 255}${m[3]}` : ""; };

async function wgbuildView(arg) {
  if (!arg) return wgbList();
  if (arg === "import") return wgbImport();
  const isNew = arg === "new";
  let build = null, cands = [];
  const orgs = isNew ? await api("/api/orgs") : [];
  if (!isNew) {
    try { ({ build, candidates: cands } = await api(`/api/wg-builds/${arg}`)); }
    catch { return go("wgbuild"); }
    if (build.status !== "draft" && !wgbEdit) return wgbStatus(build, cands);
  }
  return wgbWizard(isNew, build, cands, orgs);
}

async function wgbList() {
  const rows = await api("/api/wg-builds");
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>WireGuard Builder</h1><span class="spacer"></span>
      ${isTech() ? `<button class="btn" type="button" id="wgbImport">Import existing</button> <button class="btn primary" type="button" id="wgbNew">New build</button>` : ""}</div>
    <p class="muted">Build a point-to-point WireGuard tunnel between two of a client's routers, step by step: pick a hub (a new interface or one that's already
      there), a client router, the tunnel addresses, and the subnets each end should reach. Both routers are backed up first, and everything the wizard adds is
      tagged so it can be removed cleanly.</p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Tunnel</th><th>Client</th><th>Hub → Client router</th><th>Routing</th><th>Status</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((b) => `<tr class="click" data-wgb="${b.id}"><td><b>${esc(b.name)}</b><div class="small muted mono">${esc(b.tunnel_net || "")}</div></td>
        <td>${esc(b.org)}</td><td>${esc(b.hub || "—")} <span class="mono small">${esc(b.hub_iface || "")}</span> → ${esc(b.client || "—")} <span class="mono small">${esc(b.client_iface || "")}</span>${b.client_org && b.client_org !== b.org ? ` <span class="pill">${esc(b.client_org)}</span>` : ""}</td>
        <td>${b.routing === "bgp" ? "BGP" : "Static"}</td><td>${vpnPill(b.status)}${b.adopted ? ` <span class="pill">imported</span>` : ""}${b.up ? ` <span class="pill up-done">up</span>` : ""}${b.last_error ? `<div class="small status err">${esc(b.last_error)}</div>` : ""}</td>
        <td class="small">${b.last_applied ? ago(b.last_applied) : "never"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No tunnels yet.${isTech() ? " Click New build to create one, or Import existing to adopt one that's already on the routers." : ""}</p>`}</div>`;
  $("wgbNew")?.addEventListener("click", () => go("wgbuild", "new"));
  $("wgbImport")?.addEventListener("click", () => go("wgbuild", "import"));
  document.querySelectorAll("[data-wgb]").forEach((r) => r.addEventListener("click", () => go("wgbuild", r.dataset.wgb)));
  clearTimeout(window._wgbListT);   // while a tunnel is applying, refresh the list so its status updates on its own
  if (rows.some((b) => b.status === "applying")) window._wgbListT = setTimeout(() => { if (location.hash === "#wgbuild") wgbList(); }, 3000);
}

const WGB_STEPS = ["Hub router", "Hub interface", "Client router", "Client interface", "Routing", "Review"];

async function wgbWizard(isNew, build, cands, orgs) {
  const st = {
    id: build ? build.id : null, step: 1,
    org_id: build ? build.org_id : (orgs[0] ? orgs[0].id : null),
    client_org_id: build ? (build.client_org_id || build.org_id) : (orgs[0] ? orgs[0].id : null),
    hub_id: build ? build.hub_device_id : null, hub_existing: build ? !!build.hub_iface_existing : false,
    hub_iface: build ? build.hub_iface : "", hub_ip: build ? `${build.hub_tunnel_ip}/${(build.tunnel_net || "").split("/")[1] || "24"}` : "10.80.0.1/24",
    hub_port: build ? build.port : 13232, hub_pubkey: build ? build.hub_pubkey : null, hub_subnets: new Set(build ? build.hub_subnets : []),
    client_id: build ? build.client_device_id : null, client_iface: build ? build.client_iface : "",
    client_ip: build ? `${build.client_tunnel_ip}/${(build.tunnel_net || "").split("/")[1] || "24"}` : "", client_port: build ? build.port : 13232,
    client_subnets: new Set(build ? build.client_subnets : []), endpoint: build ? (build.endpoint || "") : "",
    routing: build ? (build.routing || "static") : "static",
    bgp_type: build && build.bgp_type ? build.bgp_type : "ebgp",
    hub_as: build && build.hub_as ? build.hub_as : 65010, client_as: build && build.client_as ? build.client_as : 65011,
  };
  let hubIfaces = null, ifacesError = "";   // loaded on demand when "use existing" is chosen
  let bgpInfoOpen = false;   // the eBGP-vs-iBGP info popover on the Routing step
  let allOrgs = orgs.length ? orgs : [];
  let ccands = cands;   // client-end candidates - the client router may belong to a different client from the hub
  const dev = (id) => cands.find((d) => d.id === id);
  const cdev = (id) => ccands.find((d) => d.id === id);
  const loadCands = async () => { cands = (await api(`/api/wg-build-candidates?org_id=${st.org_id}`)).candidates; };
  const loadClientCands = async () => { ccands = st.client_org_id === st.org_id ? cands : (await api(`/api/wg-build-candidates?org_id=${st.client_org_id}`)).candidates; };
  if (!allOrgs.length) { try { allOrgs = await api("/api/orgs"); } catch (e) { allOrgs = []; } }
  if (isNew && !allOrgs.length) { $("main").innerHTML = `<p><a href="#wgbuild">← WireGuard Builder</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  if (isNew) await loadCands();
  if (!isNew && st.client_org_id !== st.org_id) await loadClientCands();

  const say = (m, ok) => { const s = $("wgbSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const header = () => `<p><a href="#wgbuild">← WireGuard Builder</a></p>
    <div class="row"><h1>${isNew ? "New WireGuard tunnel" : esc(build.name || "WireGuard tunnel")}</h1></div>
    <ol class="wgb-steps">${WGB_STEPS.map((s, i) => `<li class="${i + 1 === st.step ? "on" : i + 1 < st.step ? "done" : ""}">${esc(s)}</li>`).join("")}</ol>`;

  // live subnet-overlap warning (server checks again)
  const overlapWarn = () => {
    const h = [...st.hub_subnets].map((n) => ({ n, r: cidrRange(n) })).filter((x) => x.r);
    const c = [...st.client_subnets].map((n) => ({ n, r: cidrRange(n) })).filter((x) => x.r);
    const clash = [];
    h.forEach((a) => c.forEach((b) => { if (a.r[0] <= b.r[1] && b.r[0] <= a.r[1]) clash.push(`${a.n} (hub) overlaps ${b.n} (client)`); }));
    return clash.length ? `<p class="status err small">The two ends can't advertise the same range: ${clash.map(esc).join("; ")}</p>` : "";
  };
  const subList = (router, chosen, kind) => `<div class="vsubs">${((router && router.networks) || []).map((n) =>
      `<label class="chk"><input type="checkbox" data-wsub="${kind}" value="${esc(n.network)}" ${chosen.has(n.network) ? "checked" : ""}> ${esc(n.name)} <span class="mono small">${esc(n.network)}</span></label>`).join("")}
    ${[...chosen].filter((x) => !((router && router.networks) || []).some((n) => n.network === x)).map((x) =>
      `<label class="chk"><input type="checkbox" data-wsub="${kind}" value="${esc(x)}" checked> <span class="mono small">${esc(x)}</span></label>`).join("")}
    <input class="vadd" data-wadd="${kind}" placeholder="add a downstream subnet, e.g. 10.20.0.0/24" aria-label="Add a subnet"></div>
    <p class="small muted">Ticked subnets are advertised over the tunnel. For a <b>downstream</b> subnet (behind another router), the downstream router may also need a route back to the other site.</p>`;

  const draw = async () => {
    let body = "";
    if (st.step === 1) {
      body = `<div class="card"><h2>Which router is the hub?</h2>
        <p class="small muted">The hub has a public address and listens for the tunnel; the client router dials in to it.</p>
        ${isNew ? `<label class="field">Client <select id="wgbOrg">${orgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : `<div class="kv"><span>Client</span><span>${esc(build.org || "")}</span></div>`}
        <div class="table-wrap"><table><thead><tr><th>Hub</th><th>Router</th></tr></thead><tbody id="wgbHubRows"></tbody></table></div></div>`;
    } else if (st.step === 2) {
      const hub = dev(st.hub_id);
      const pub = hub && hub.wan_ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(hub.wan_ip);
      body = `<div class="card"><h2>Hub interface on ${esc(hub ? hub.name : "")}</h2>
        <div class="wgb-choice"><label class="chk"><input type="radio" name="wgbHE" value="new" ${!st.hub_existing ? "checked" : ""}> Create a new WireGuard interface</label>
          <label class="chk"><input type="radio" name="wgbHE" value="existing" ${st.hub_existing ? "checked" : ""}> Use an interface that's already on this router</label></div>
        <div id="wgbHubIf"></div>
        <h3>Subnets the client should reach (at the hub)</h3>${subList(hub, st.hub_subnets, "hub")}
        <h3>Hub's public address</h3><div class="grid2">
          <label class="field">Public address of the hub <input id="wgbEp" maxlength="120" value="${esc(st.endpoint)}" placeholder="${hub ? (pub ? `${esc(hub.wan_ip)} (hub's WAN IP)` : "required — the hub is behind NAT") : ""}"></label></div>
        <p class="small muted">Leave blank to use the hub's public WAN IP. Behind NAT, enter its public IP or DDNS name and forward the UDP port to it.</p></div>`;
    } else if (st.step === 3) {
      body = `<div class="card"><h2>Which router is the client end?</h2>
        <p class="small muted">It keeps a tunnel open to the hub (persistent keepalive), so it works behind NAT.</p>
        <label class="field">Client router's organization <select id="wgbClientOrg">${allOrgs.map((o) => `<option value="${o.id}" ${o.id === st.client_org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>
        <p class="small muted">Usually the same client as the hub, but you can connect a router from a different client here.</p>
        <div class="table-wrap"><table><thead><tr><th>Client</th><th>Router</th></tr></thead><tbody id="wgbCliRows"></tbody></table></div></div>`;
    } else if (st.step === 4) {
      const cl = cdev(st.client_id);
      body = `<div class="card"><h2>Client interface on ${esc(cl ? cl.name : "")}</h2>
        <div class="grid2">
          <label class="field">Interface name <input id="wgbCName" maxlength="60" value="${esc(st.client_iface)}"></label>
          <label class="field">Tunnel address (in ${esc((st.hub_ip || "").split("/")[0] ? st.hub_ip.replace(/\.\d+(\/\d+)$/, ".0$1") : "the hub's subnet")}) <input id="wgbCip" maxlength="40" value="${esc(st.client_ip)}" placeholder="10.80.0.2/24"></label>
          <label class="field">Listen port <input id="wgbCport" type="number" min="1" max="65535" value="${st.client_port}"></label>
        </div>
        <h3>Subnets the hub should reach (at the client)</h3>${subList(cl, st.client_subnets, "client")}</div>`;
    } else if (st.step === 5) {
      const isB = st.routing === "bgp";
      body = `<div class="card"><h2>Routing</h2>
        <div class="wgb-choice"><label class="chk"><input type="radio" name="wgbRt" value="static" ${!isB ? "checked" : ""}> Static routes <span class="small muted">— the wizard adds a route to each advertised subnet</span></label>
          <label class="chk"><input type="radio" name="wgbRt" value="bgp" ${isB ? "checked" : ""}> BGP <span class="small muted">— the two routers peer and exchange routes dynamically</span></label></div>
        <div id="wgbBgp" ${isB ? "" : "hidden"}>
          <div class="wgb-bgptype"><span class="small b">BGP type</span>
            <label class="chk"><input type="radio" name="wgbBt" value="ebgp" ${st.bgp_type === "ebgp" ? "checked" : ""}> eBGP</label>
            <label class="chk"><input type="radio" name="wgbBt" value="ibgp" ${st.bgp_type === "ibgp" ? "checked" : ""}> iBGP</label>
            <button type="button" class="info-btn" id="wgbBgpInfo" aria-label="eBGP vs iBGP" title="eBGP vs iBGP">i</button></div>
          <div id="wgbBgpHelp" class="info-pop" ${bgpInfoOpen ? "" : "hidden"}>${BGP_INFO}</div>
          <div class="grid2" id="wgbAsFields"></div>
          <p class="small muted" id="wgbBgpNote"></p>
          <p class="small muted">BGP advertises the same subnets you picked on the previous steps. WireGuard still only passes those listed subnets, so re-run the wizard if the set changes.</p>
        </div></div>`;
    } else {
      const hub = dev(st.hub_id), cl = cdev(st.client_id);
      const cOrg = st.client_org_id !== st.org_id ? (allOrgs.find((o) => o.id === st.client_org_id) || {}).name : "";
      const sum = (label, v) => `<div class="kv"><span>${esc(label)}</span><span>${v}</span></div>`;
      body = `<div class="card"><h2>Review</h2>
        <label class="field">Name <input id="wgbName" maxlength="80" value="${esc(build ? build.name : "WireGuard tunnel")}"></label>
        <div class="grid2">
          <div>${sum("Hub", `${esc(hub ? hub.name : "")} <span class="mono small">${esc(st.hub_iface)}</span>${st.hub_existing ? " (existing)" : " (new)"}`)}
            ${sum("Hub tunnel IP", `<span class="mono">${esc(st.hub_ip)}</span>`)}${sum("Public address", esc(st.endpoint || (hub && hub.wan_ip) || "—"))}
            ${sum("UDP port", st.hub_port)}${sum("Hub advertises", [...st.hub_subnets].map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—")}</div>
          <div>${sum("Client", `${esc(cl ? cl.name : "")} <span class="mono small">${esc(st.client_iface)}</span>${cOrg ? ` <span class="pill">${esc(cOrg)}</span>` : ""}`)}
            ${sum("Client tunnel IP", `<span class="mono">${esc(st.client_ip)}</span>`)}${sum("Routing", st.routing === "bgp" ? `${st.bgp_type === "ibgp" ? "iBGP" : "eBGP"} (AS ${st.hub_as} ${st.bgp_type === "ibgp" ? "" : "↔ AS " + st.client_as})` : "Static routes")}
            ${sum("Client advertises", [...st.client_subnets].map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—")}</div>
        </div>${overlapWarn()}
        <div class="actions"><button class="btn primary" type="button" id="wgbApply">Save &amp; apply</button><button class="btn" type="button" id="wgbSave">Save draft</button>
          <span class="status" id="wgbSay"></span></div>
        <p class="small muted">Both routers are backed up first. Everything the wizard adds is tagged "TikManager WG #${st.id || "new"}" so it can be removed cleanly from the build list.</p></div>`;
    }
    const nav = `<div class="actions">${st.step > 1 ? `<button class="btn" type="button" id="wgbBack">Back</button>` : ""}
      ${st.step < 6 ? `<button class="btn primary" type="button" id="wgbNext">Next</button>` : ""}<span class="status" id="wgbNav"></span></div>`;
    $("main").innerHTML = header() + body + nav;
    wire();
  };

  const wire = () => {
    $("wgbBack")?.addEventListener("click", () => { st.step--; draw(); });
    $("wgbNext")?.addEventListener("click", () => next());
    // step 1
    $("wgbOrg")?.addEventListener("change", async (e) => { st.org_id = +e.target.value; st.client_org_id = st.org_id; st.hub_id = st.client_id = null; await loadCands(); ccands = cands; draw(); });
    const hubRows = $("wgbHubRows");
    if (hubRows) hubRows.innerHTML = cands.length ? cands.map((d) => wgbRouterRow(d, "H", st.hub_id)).join("") : `<tr><td colspan="2" class="muted">This client has no approved routers.</td></tr>`;
    document.querySelectorAll('[name="wgbH"]').forEach((r) => r.addEventListener("change", () => { st.hub_id = +r.value; }));
    // step 2
    document.querySelectorAll('[name="wgbHE"]').forEach((r) => r.addEventListener("change", async () => { st.hub_existing = r.value === "existing"; if (st.hub_existing && hubIfaces === null) { drawHubIf(); await loadIfaces(); } drawHubIf(); }));
    if (st.step === 2) { drawHubIf(); if (st.hub_existing && hubIfaces === null) loadIfaces().then(drawHubIf); }
    $("wgbEp")?.addEventListener("input", (e) => { st.endpoint = e.target.value.trim(); });
    // step 3
    $("wgbClientOrg")?.addEventListener("change", async (e) => { st.client_org_id = +e.target.value; st.client_id = null; await loadClientCands(); draw(); });
    const cliRows = $("wgbCliRows");
    if (cliRows) cliRows.innerHTML = ccands.filter((d) => !(st.client_org_id === st.org_id && d.id === st.hub_id)).map((d) => wgbRouterRow(d, "C", st.client_id)).join("") || `<tr><td colspan="2" class="muted">This client has no approved routers.</td></tr>`;
    document.querySelectorAll('[name="wgbC"]').forEach((r) => r.addEventListener("change", () => { st.client_id = +r.value; }));
    // step 4
    $("wgbCName")?.addEventListener("input", (e) => { st.client_iface = e.target.value.trim(); });
    $("wgbCip")?.addEventListener("input", (e) => { st.client_ip = e.target.value.trim(); });
    $("wgbCport")?.addEventListener("input", (e) => { st.client_port = +e.target.value || 13232; });
    // step 5 (routing)
    document.querySelectorAll('[name="wgbRt"]').forEach((r) => r.addEventListener("change", () => {
      st.routing = r.value; const box = $("wgbBgp"); if (box) box.hidden = st.routing !== "bgp";
      if (st.routing === "bgp") { drawBgpAs(); prefillBgp(); }
    }));
    document.querySelectorAll('[name="wgbBt"]').forEach((r) => r.addEventListener("change", () => {
      st.bgp_type = r.value; if (st.bgp_type === "ibgp") st.client_as = st.hub_as; drawBgpAs();
    }));
    $("wgbBgpInfo")?.addEventListener("click", () => { bgpInfoOpen = !bgpInfoOpen; const h = $("wgbBgpHelp"); if (h) h.hidden = !bgpInfoOpen; });
    if (st.step === 5) { drawBgpAs(); if (st.routing === "bgp") prefillBgp(); }
    // subnet checklists (steps 2 and 4)
    document.querySelectorAll("[data-wsub]").forEach((c) => c.addEventListener("change", () => { const set = c.dataset.wsub === "hub" ? st.hub_subnets : st.client_subnets; c.checked ? set.add(c.value) : set.delete(c.value); }));
    document.querySelectorAll("[data-wadd]").forEach((i) => i.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || !i.value.trim()) return;
      if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(i.value.trim())) { $("wgbNav").textContent = "Enter a subnet like 10.20.0.0/24."; return; }
      (i.dataset.wadd === "hub" ? st.hub_subnets : st.client_subnets).add(i.value.trim()); draw();
    }));
    // step 6
    $("wgbName")?.addEventListener("input", (e) => { if (build) build.name = e.target.value; });
    $("wgbSave")?.addEventListener("click", () => save(false));
    $("wgbApply")?.addEventListener("click", () => save(true));
  };

  const loadIfaces = async () => {
    try { hubIfaces = (await api(`/api/devices/${st.hub_id}/wg-interfaces`)).interfaces; ifacesError = ""; }
    catch (e) { hubIfaces = []; ifacesError = e.message; }
  };
  const drawBgpAs = () => {
    const box = $("wgbAsFields"); if (!box) return;
    if (st.bgp_type === "ebgp") {
      box.innerHTML = `<label class="field">Hub AS <input id="wgbHubAs" type="number" min="1" max="4294967295" value="${st.hub_as}"></label>
        <label class="field">Client AS <input id="wgbCliAs" type="number" min="1" max="4294967295" value="${st.client_as}"></label>`;
      $("wgbHubAs").addEventListener("input", (e) => { st.hub_as = +e.target.value || 0; });
      $("wgbCliAs").addEventListener("input", (e) => { st.client_as = +e.target.value || 0; });
    } else {
      box.innerHTML = `<label class="field">AS number (both ends) <input id="wgbHubAs" type="number" min="1" max="4294967295" value="${st.hub_as}"></label>`;
      $("wgbHubAs").addEventListener("input", (e) => { st.hub_as = st.client_as = +e.target.value || 0; });
    }
  };
  let bgpPrefilled = false;
  const prefillBgp = async () => {   // reuse a router's existing BGP AS instead of configuring a conflicting one
    if (bgpPrefilled) return; bgpPrefilled = true;
    const notes = [];
    for (const [side, id] of [["hub", st.hub_id], ["client", st.client_id]]) {
      try {
        const r = await api(`/api/devices/${id}/bgp`); const a = parseInt(r && r.as, 10);
        if (a) { if (side === "hub") st.hub_as = a; else if (st.bgp_type === "ebgp") st.client_as = a; notes.push(`${side === "hub" ? "Hub" : "Client"} already runs BGP AS ${a} — reusing it`); }
      } catch (e) { /* offline or no BGP: keep the default */ }
    }
    if (st.bgp_type === "ibgp") st.client_as = st.hub_as;
    if ($("wgbAsFields")) drawBgpAs();
    const n = $("wgbBgpNote"); if (n) n.textContent = notes.join("; ");
  };
  const drawHubIf = () => {
    const box = $("wgbHubIf"); if (!box) return;
    if (!st.hub_existing) {
      box.innerHTML = `<div class="grid2">
        <label class="field">Interface name <input id="wgbHName" maxlength="60" value="${esc(st.hub_iface || "wg-tunnel")}"></label>
        <label class="field">Listen port <input id="wgbHport" type="number" min="1" max="65535" value="${st.hub_port}"></label>
        <label class="field">Interface address <input id="wgbHip" maxlength="40" value="${esc(st.hub_ip)}" placeholder="10.80.0.1/24"></label></div>`;
      $("wgbHName").addEventListener("input", (e) => { st.hub_iface = e.target.value.trim(); });
      $("wgbHport").addEventListener("input", (e) => { st.hub_port = +e.target.value || 13232; });
      $("wgbHip").addEventListener("input", (e) => { st.hub_ip = e.target.value.trim(); if (!st.client_ip) st.client_ip = wgbNextIp(st.hub_ip); });
      if (!st.hub_iface) st.hub_iface = "wg-tunnel";
    } else if (ifacesError) {
      box.innerHTML = `<p class="status err small">${esc(ifacesError)}</p>`;
    } else if (hubIfaces && !hubIfaces.length) {
      box.innerHTML = `<p class="muted small">This router has no WireGuard interfaces yet — choose "Create a new interface" above.</p>`;
    } else if (hubIfaces) {
      box.innerHTML = `<div class="table-wrap"><table><thead><tr><th></th><th>Interface</th><th>Address</th><th>Port</th></tr></thead><tbody>${hubIfaces.map((w) =>
        `<tr><td><input type="radio" name="wgbHIf" value="${esc(w.name)}" ${st.hub_iface === w.name ? "checked" : ""}></td>
          <td><b>${esc(w.name)}</b>${w.disabled ? ` <span class="pill">disabled</span>` : ""}</td><td class="mono small">${esc((w.addresses || []).join(", ") || "—")}</td><td class="small">${esc(w.listen_port || "—")}</td></tr>`).join("")}</tbody></table></div>`;
      document.querySelectorAll('[name="wgbHIf"]').forEach((r) => r.addEventListener("change", () => {
        const w = hubIfaces.find((x) => x.name === r.value); st.hub_iface = w.name; st.hub_pubkey = w.public_key;
        st.hub_port = +w.listen_port || st.hub_port; if (w.addresses && w.addresses[0]) { st.hub_ip = w.addresses[0]; if (!st.client_ip) st.client_ip = wgbNextIp(st.hub_ip); }
      }));
    } else {
      box.innerHTML = `<p class="muted small">Loading…</p>`;
    }
  };

  const next = () => {
    const nav = (m) => { $("wgbNav").textContent = m; };
    if (st.step === 1 && !st.hub_id) return nav("Pick the hub router.");
    if (st.step === 2) {
      if (!st.hub_iface) return nav("Name the hub interface (or pick an existing one).");
      if (!st.hub_existing && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(st.hub_ip)) return nav("Enter the hub interface address like 10.80.0.1/24.");
      if (!st.client_ip) st.client_ip = wgbNextIp(st.hub_ip);
    }
    if (st.step === 3 && (!st.client_id || st.client_id === st.hub_id)) return nav("Pick a client router (not the hub).");
    if (st.step === 3 && !st.client_iface) st.client_iface = "wg-to-hub";
    if (st.step === 4) {
      if (!st.client_iface) return nav("Name the client interface.");
      if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(st.client_ip)) return nav("Enter the client tunnel address like 10.80.0.2/24.");
    }
    if (st.step === 5 && st.routing === "bgp") {
      if (!(st.hub_as >= 1 && st.hub_as <= 4294967295)) return nav("Enter a hub AS number (1–4294967295).");
      if (st.bgp_type === "ebgp" && !(st.client_as >= 1 && st.client_as <= 4294967295)) return nav("Enter a client AS number.");
      if (st.bgp_type === "ebgp" && st.hub_as === st.client_as) return nav("eBGP needs a different AS on each side (or pick iBGP).");
    }
    st.step++; draw();
  };

  const save = async (apply) => {
    try {
      await post("/api/wg-builds", {
        id: st.id, org_id: st.org_id, name: $("wgbName") ? $("wgbName").value : (build ? build.name : "WireGuard tunnel"),
        hub_device_id: st.hub_id, hub_iface: st.hub_iface, hub_iface_existing: st.hub_existing, hub_tunnel_ip: st.hub_ip, hub_pubkey: st.hub_pubkey,
        client_device_id: st.client_id, client_iface: st.client_iface, client_tunnel_ip: st.client_ip, port: st.hub_port,
        endpoint: st.endpoint, hub_subnets: [...st.hub_subnets], client_subnets: [...st.client_subnets],
        routing: st.routing, bgp_type: st.bgp_type, hub_as: st.hub_as, client_as: st.client_as, apply });
      wgbEdit = false;
      go("wgbuild");   // back to the tunnel list (it shows the new/updated tunnel and its status)
    } catch (e) { say(e.message); }
  };

  draw();
}

function wgbRoutingText(b) {
  if (b.routing !== "bgp") return "Static routes";
  const t = b.bgp_type === "ibgp" ? "iBGP" : "eBGP";
  const asn = b.bgp_type === "ibgp" ? `AS ${esc(String(b.hub_as))}` : `AS ${esc(String(b.hub_as))} ↔ AS ${esc(String(b.client_as))}`;
  const state = b.bgp_state ? ` · <span class="${b.bgp_state === "established" ? "status ok" : "status err"}">BGP ${esc(b.bgp_state)}</span>` : "";
  return `${t} (${asn})${state}`;
}
const wgbRouterRow = (d, grp, chosen) => {
  const pub = d.wan_ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(d.wan_ip);
  return `<tr><td><input type="radio" name="wgb${grp}" value="${d.id}" ${chosen === d.id ? "checked" : ""} aria-label="${esc(d.name)}"></td>
    <td><b>${esc(d.name)}</b> <span class="dot ${d.online ? "on" : "off"}"></span><div class="small muted">${esc(d.model || "")} · WAN <span class="mono">${esc(d.wan_ip || "—")}</span>
      ${d.wan_ip ? (pub ? ` <span class="pill">public</span>` : ` <span class="pill">behind NAT</span>`) : ""} · ${(d.networks || []).length} subnets</div></td></tr>`;
};

async function wgbStatus(build, cands) {
  const ro = !isTech();
  const hs = (v) => v == null ? "<span class='muted'>no handshake</span>" : v < 180 ? `<span class="status ok">handshake ${v}s ago</span>` : `<span class="status err">last handshake ${Math.round(v / 60)}m ago</span>`;
  $("main").innerHTML = `<p><a href="#wgbuild">← WireGuard Builder</a></p>
    <div class="row"><h1>${esc(build.name)}</h1><span id="wgbPill">${vpnPill(build.status)}${build.adopted ? ` <span class="pill">imported</span>` : ""}${build.up ? ` <span class="pill up-done">up</span>` : ""}</span></div>
    ${build.last_error ? `<div class="card"><p class="status err">${esc(build.last_error)}</p></div>` : ""}
    ${build.adopted ? `<div class="card wiz-note"><p class="small"><b>Imported tunnel.</b> It was read live from both routers and tagged in place; nothing on the routers was changed. <b>Remove from wizard</b> just clears the wizard's label and forgets it — the peers, routes and interfaces are left exactly as they are, so the running tunnel is untouched. To change or tear it down, Edit &amp; re-apply first to bring it fully under the wizard.</p></div>` : ""}
    <div class="card"><h2>Tunnel</h2>
      <div class="grid2"><div><div class="kv"><span>Hub</span><span>${esc(build.hub || "")} <span class="mono small">${esc(build.hub_iface)}</span>${build.hub_iface_existing ? " (existing)" : ""}</span></div>
        <div class="kv"><span>Hub tunnel IP</span><span class="mono">${esc(build.hub_tunnel_ip || "")}</span></div>
        <div class="kv"><span>Public address</span><span>${esc(build.endpoint || "WAN IP")}</span></div>
        <div class="kv"><span>Hub status</span><span id="wgbHubHs">${hs(build.hub_hs)}</span></div></div>
      <div><div class="kv"><span>Client</span><span>${esc(build.client || "")} <span class="mono small">${esc(build.client_iface)}</span>${build.client_org && build.client_org !== build.org ? ` <span class="pill">${esc(build.client_org)}</span>` : ""}</span></div>
        <div class="kv"><span>Client tunnel IP</span><span class="mono">${esc(build.client_tunnel_ip || "")}</span></div>
        <div class="kv"><span>Routing</span><span id="wgbRouting">${wgbRoutingText(build)}</span></div>
        <div class="kv"><span>Client status</span><span id="wgbCliHs">${hs(build.client_hs)}${build.ping_ms != null ? ` · ping ${Math.round(build.ping_ms)}ms` : ""}</span></div></div></div>
      <div class="kv"><span>Hub advertises</span><span>${(build.hub_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div>
      <div class="kv"><span>Client advertises</span><span>${(build.client_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="wgbEditBtn">Edit settings</button><button class="btn" type="button" id="wgbReapply">Re-apply</button>
        ${build.status !== "disabled" && !build.adopted ? `<button class="btn" type="button" id="wgbDisable">Disable</button>` : ""}<button class="btn danger" type="button" id="wgbDelete">${build.adopted ? "Remove from wizard" : "Delete"}</button>
        <span class="status" id="wgbSay"></span></div>`}</div>`;
  const say = (m, ok) => { $("wgbSay").textContent = m; $("wgbSay").className = `status ${ok ? "ok" : "err"}`; };
  $("wgbEditBtn")?.addEventListener("click", () => { wgbEdit = true; wgbWizard(false, build, cands, []); });
  $("wgbReapply")?.addEventListener("click", async () => { try { await post(`/api/wg-builds/${build.id}/apply`); say("Applying to the routers…", true); } catch (e) { say(e.message); } });
  $("wgbDisable")?.addEventListener("click", async () => { try { await post(`/api/wg-builds/${build.id}/disable`); say("Removing from the routers…", true); } catch (e) { say(e.message); } });
  $("wgbDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/wg-builds/${build.id}/delete`); go("wgbuild"); } catch (err) { say(err.message); }
  });
  // live refresh while applied - update the status values in place so the page doesn't flicker, reset buttons or lose scroll
  let cur = build;
  clearInterval(window._wgbTimer);
  window._wgbTimer = setInterval(async () => {
    if (view !== "wgbuild") { clearInterval(window._wgbTimer); return; }
    let b;
    try { b = (await api(`/api/wg-builds/${cur.id}`)).build; } catch { clearInterval(window._wgbTimer); return; }
    if (b.status !== cur.status) return wgbStatus(b, cands);   // status changed: buttons/pills/error block differ - full redraw
    cur = b;
    const pill = $("wgbPill"); if (pill) pill.innerHTML = `${vpnPill(b.status)}${b.up ? ` <span class="pill up-done">up</span>` : ""}`;
    const hh = $("wgbHubHs"); if (hh) hh.innerHTML = hs(b.hub_hs);
    const ch = $("wgbCliHs"); if (ch) ch.innerHTML = hs(b.client_hs) + (b.ping_ms != null ? ` · ping ${Math.round(b.ping_ms)}ms` : "");
    const rt = $("wgbRouting"); if (rt) rt.innerHTML = wgbRoutingText(b);
  }, 15000);
}

// ===== Router Wizard > IPsec Tunnel (ipsecbuild.py) - MikroTik local end to an any-brand far end =====================
const IPSEC_DEF = { ike: "ike2", p1_enc: "aes-256", p1_hash: "sha256", p1_dh: "modp2048", p1_life: "1d", p2_enc: "aes-256-cbc", p2_auth: "sha256", pfs: "modp2048", p2_life: "30m" };
function genPsk() { const a = new Uint8Array(24); crypto.getRandomValues(a); return btoa(String.fromCharCode(...a)).replace(/[^A-Za-z0-9]/g, "").slice(0, 32); }
const IPSEC_OPTS = {
  p1_enc: ["aes-256", "aes-192", "aes-128", "3des"], p1_hash: ["sha256", "sha512", "sha1", "md5"],
  p1_dh: ["modp2048", "modp3072", "modp4096", "ecp256", "ecp384", "modp1536", "modp1024"],
  p2_enc: ["aes-256-cbc", "aes-256-gcm", "aes-192-cbc", "aes-128-cbc", "3des"], p2_auth: ["sha256", "sha512", "sha1", "md5"],
  pfs: ["modp2048", "ecp256", "modp3072", "modp1536", "modp1024", "none"],
};
const DH_GRP = { modp1024: "group 2", modp1536: "group 5", modp2048: "group 14", modp3072: "group 15", modp4096: "group 16", ecp256: "group 19", ecp384: "group 20" };
const IPSEC_STEPS = ["Local router", "Local subnets", "Remote end", "Encryption", "Review"];
const ipsecSubnet = (s) => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test((s || "").trim());

async function ipsecView(arg) {
  if (!arg) return ipsecList();
  if (arg === "import") return ipsecImport();
  const isNew = arg === "new";
  let build = null, cands = [];
  const orgs = isNew ? await api("/api/orgs") : [];
  if (!isNew) {
    try { ({ build, candidates: cands } = await api(`/api/ipsec-builds/${arg}`)); }
    catch { return go("ipsec"); }
    if (build.status !== "draft" && !ipsecEdit) return ipsecStatus(build, cands);
  }
  return ipsecWizard(isNew, build, cands, orgs);
}
let ipsecEdit = false;

async function ipsecList() {
  const rows = await api("/api/ipsec-builds");
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>IPsec Tunnel</h1><span class="spacer"></span>
      ${isTech() ? `<button class="btn" type="button" id="ipImport">Import existing</button> <button class="btn primary" type="button" id="ipNew">New tunnel</button>` : ""}</div>
    <p class="muted">A policy-based IPsec site-to-site tunnel from one of a client's MikroTik routers to an <b>any-brand</b> firewall
      (Fortinet, Cisco, SonicWall, pfSense...). TikManager sets up the MikroTik end and gives you the matching settings to enter on the
      other box. For MikroTik-to-MikroTik, use the WireGuard Builder instead.</p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>Tunnel</th><th>Client</th><th>Local router → Remote</th><th>Status</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((b) => `<tr class="click" data-ip="${b.id}"><td><b>${esc(b.name)}</b></td><td>${esc(b.org)}</td>
        <td>${esc(b.device || "—")} → <span class="mono small">${esc(b.remote_addr || "")}</span></td>
        <td>${vpnPill(b.status)}${b.adopted ? ` <span class="pill">imported</span>` : ""}${b.up ? ` <span class="pill up-done">up</span>` : ""}${b.last_error ? `<div class="small status err">${esc(b.last_error)}</div>` : ""}</td>
        <td class="small">${b.last_applied ? ago(b.last_applied) : "never"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No IPsec tunnels yet.${isTech() ? " Click New tunnel to create one, or Import existing to adopt one that's already on a router." : ""}</p>`}</div>`;
  $("ipNew")?.addEventListener("click", () => go("ipsec", "new"));
  $("ipImport")?.addEventListener("click", () => go("ipsec", "import"));
  document.querySelectorAll("[data-ip]").forEach((r) => r.addEventListener("click", () => go("ipsec", r.dataset.ip)));
  clearTimeout(window._ipsecListT);   // while a tunnel is applying, refresh the list so its status updates on its own
  if (rows.some((b) => b.status === "applying")) window._ipsecListT = setTimeout(() => { if (location.hash === "#ipsec") ipsecList(); }, 3000);
}

async function ipsecWizard(isNew, build, cands, orgs) {
  const st = {
    id: build ? build.id : null, step: 1, adv: false,
    name: build ? (build.name || "") : "",
    org_id: build ? build.org_id : (orgs[0] ? orgs[0].id : null),
    device_id: build ? build.device_id : null, remote_addr: build ? (build.remote_addr || "") : "",
    local_subnets: new Set(build ? build.local_subnets : []), remote_subnets: new Set(build ? build.remote_subnets : []),
    nat_netmap: build ? (build.local_nat || []).filter((e) => e.mode === "netmap").map((e) => ({ real: e.real, mapped: e.mapped })) : [],
    nat_hosts: build ? (((build.local_nat || []).find((e) => e.mode === "hosts") || { hosts: [] }).hosts || []).map((h) => ({ mapped: h.mapped, real: h.real })) : [],
    ike: build ? (build.ike || "ike2") : "ike2", psk: "",
    my_id_type: build && build.my_id_type ? build.my_id_type : "auto", my_id: build ? (build.my_id || "") : "",
    remote_id_type: build && build.remote_id_type ? build.remote_id_type : "auto", remote_id: build ? (build.remote_id || "") : "",
    ...Object.fromEntries(["p1_enc", "p1_hash", "p1_dh", "p1_life", "p2_enc", "p2_auth", "pfs", "p2_life"].map((k) => [k, build && build[k] ? build[k] : IPSEC_DEF[k]])),
  };
  let allOrgs = orgs.length ? orgs : [];
  const dev = (id) => cands.find((d) => d.id === id);
  const loadCands = async () => { cands = (await api(`/api/ipsec-candidates?org_id=${st.org_id}`)).candidates; };
  if (!allOrgs.length) { try { allOrgs = await api("/api/orgs"); } catch (e) { allOrgs = []; } }
  if (isNew && !allOrgs.length) { $("main").innerHTML = `<p><a href="#ipsec">← IPsec Tunnel</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  if (isNew) await loadCands();
  const say = (m, ok) => { const s = $("ipSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const header = () => `<p><a href="#ipsec">← IPsec Tunnel</a></p><div class="row"><h1>${isNew ? "New IPsec tunnel" : esc(build.name || "IPsec tunnel")}</h1></div>
    <ol class="wgb-steps">${IPSEC_STEPS.map((s, i) => `<li class="${i + 1 === st.step ? "on" : i + 1 < st.step ? "done" : ""}">${esc(s)}</li>`).join("")}</ol>`;
  // subnet picker: a checklist of the router's connected subnets (when given) + free-form chips + an add box
  const subPick = (router, chosen, kind) => `<div class="vsubs">${((router && router.networks) || []).map((n) =>
      `<label class="chk"><input type="checkbox" data-isub="${kind}" value="${esc(n.network)}" ${chosen.has(n.network) ? "checked" : ""}> ${esc(n.name)} <span class="mono small">${esc(n.network)}</span></label>`).join("")}
    ${[...chosen].filter((x) => !((router && router.networks) || []).some((n) => n.network === x)).map((x) =>
      `<label class="chk"><input type="checkbox" data-isub="${kind}" value="${esc(x)}" checked> <span class="mono small">${esc(x)}</span></label>`).join("")}
    <input class="vadd" data-iadd="${kind}" placeholder="add a subnet, e.g. 10.20.0.0/24" aria-label="Add a subnet"></div>`;
  const sel = (k, label) => `<label class="field">${esc(label)} <select data-crypto="${k}">${IPSEC_OPTS[k].map((o) =>
      `<option value="${o}" ${st[k] === o ? "selected" : ""}>${o === "none" ? "none (off)" : esc(o)}${k.endsWith("dh") || k === "pfs" ? (DH_GRP[o] ? ` (${DH_GRP[o]})` : "") : ""}</option>`).join("")}</select></label>`;
  const life = (k, label) => `<label class="field">${esc(label)} <input data-crypto="${k}" maxlength="20" value="${esc(st[k])}" placeholder="${esc(IPSEC_DEF[k])}"></label>`;
  const natRow = (i, which, aKey, bKey, aPh, bPh) => `<div class="ip-natrow" data-which="${which}">
      <input data-nat="${aKey}" data-i="${i}" value="${esc((which === "map" ? st.nat_netmap : st.nat_hosts)[i][aKey])}" placeholder="${aPh}">
      <span>→</span><input data-nat="${bKey}" data-i="${i}" value="${esc((which === "map" ? st.nat_netmap : st.nat_hosts)[i][bKey])}" placeholder="${bPh}">
      <button type="button" class="btn icon" data-natrm="${which}" data-i="${i}" aria-label="Remove">✕</button></div>`;
  const drawNat = () => {
    const m = $("ipNatMap"); if (m) m.innerHTML = st.nat_netmap.map((_, i) => natRow(i, "map", "real", "mapped", "192.168.0.0/24", "172.16.2.0/24")).join("");
    const h = $("ipNatHost"); if (h) h.innerHTML = st.nat_hosts.map((_, i) => natRow(i, "host", "mapped", "real", "172.16.0.5", "192.168.0.4")).join("");
    document.querySelectorAll("[data-nat]").forEach((inp) => inp.addEventListener("input", (e) => {
      const arr = inp.closest(".ip-natrow").dataset.which === "map" ? st.nat_netmap : st.nat_hosts; arr[+inp.dataset.i][inp.dataset.nat] = e.target.value.trim();
    }));
    document.querySelectorAll("[data-natrm]").forEach((b) => b.addEventListener("click", () => {
      (b.dataset.natrm === "map" ? st.nat_netmap : st.nat_hosts).splice(+b.dataset.i, 1); drawNat();
    }));
  };

  const draw = () => {
    let body = "";
    if (st.step === 1) {
      body = `<div class="card"><h2>Which MikroTik is the local end?</h2>
        <p class="small muted">TikManager configures this router; the far end is any other firewall you set up by hand.</p>
        <label class="field">Tunnel name <input id="ipNameTop" maxlength="80" value="${esc(st.name)}" placeholder="e.g. Connection to Pepsi"></label>
        ${isNew ? `<label class="field">Client <select id="ipOrg">${allOrgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : `<div class="kv"><span>Client</span><span>${esc(build.org || "")}</span></div>`}
        <div class="table-wrap"><table><thead><tr><th>Use</th><th>Router</th></tr></thead><tbody id="ipRows"></tbody></table></div></div>`;
    } else if (st.step === 2) {
      const d = dev(st.device_id);
      body = `<div class="card"><h2>Local subnets on ${esc(d ? d.name : "")}</h2>
        <p class="small muted">The networks on this side that should reach the far end (ticked are included). Leave all unticked if every local network is 1:1 NAT'd below.</p>${subPick(d, st.local_subnets, "local")}
        <h3>1:1 NAT (optional)</h3>
        <p class="small muted">Present a local network to the far end as a <b>different</b> range (for overlapping subnets). The far end uses the mapped range; the router translates 1:1 — host .4 maps to .4.</p>
        <div class="ip-nat"><div class="small b">Mapped subnets <span class="muted">real → mapped (same size)</span></div><div id="ipNatMap"></div>
          <button type="button" class="btn" id="ipNatMapAdd">Add mapped subnet</button></div>
        <div class="ip-nat"><div class="small b">Specific host mappings <span class="muted">mapped IP → real IP (only these are reachable)</span></div><div id="ipNatHost"></div>
          <button type="button" class="btn" id="ipNatHostAdd">Add host mapping</button></div></div>`;
    } else if (st.step === 3) {
      const idSel = (id, cur, opts) => `<select id="${id}">${opts.map((o) => `<option value="${o[0]}" ${cur === o[0] ? "selected" : ""}>${esc(o[1])}</option>`).join("")}</select>`;
      body = `<div class="card"><h2>The far end</h2>
        <label class="field">Remote public IP or DNS name <input id="ipRemote" maxlength="120" value="${esc(st.remote_addr)}" placeholder="203.0.113.10 or vpn.example.com"></label>
        <h3>Remote subnets</h3><p class="small muted">The networks behind the far-end firewall that this side should reach.</p>${subPick(null, st.remote_subnets, "remote")}
        <h3>IKE identity <span class="small muted">— set when this router is behind NAT, or the far end expects a specific ID</span></h3>
        <p class="small muted">Behind NAT the automatic ID is the private IP, which the far end usually rejects. Set <b>My ID</b> to <b>Address</b> = your public IP (it must match the peer's remote-id). Leave both Auto otherwise.</p>
        <div class="grid2">
          <label class="field">My ID ${idSel("ipMyType", st.my_id_type, [["auto", "Auto"], ["address", "Address (IP)"], ["fqdn", "FQDN"], ["user-fqdn", "User FQDN"], ["key-id", "Key ID"]])}</label>
          <label class="field">My ID value <input id="ipMyVal" maxlength="120" value="${esc(st.my_id)}" placeholder="e.g. 64.32.39.177" ${st.my_id_type === "auto" ? "disabled" : ""}></label>
          <label class="field">Remote ID ${idSel("ipRemType", st.remote_id_type, [["auto", "Auto"], ["fqdn", "FQDN"], ["user-fqdn", "User FQDN"], ["key-id", "Key ID"], ["ignore", "Ignore"]])}</label>
          <label class="field">Remote ID value <input id="ipRemVal" maxlength="120" value="${esc(st.remote_id)}" placeholder="what the far end sends" ${["auto", "ignore"].includes(st.remote_id_type) ? "disabled" : ""}></label>
        </div></div>`;
    } else if (st.step === 4) {
      body = `<div class="card"><h2>Encryption</h2>
        <div class="wgb-choice"><label class="chk"><input type="radio" name="ipIke" value="ike2" ${st.ike === "ike2" ? "checked" : ""}> IKEv2 <span class="small muted">— recommended</span></label>
          <label class="chk"><input type="radio" name="ipIke" value="ike" ${st.ike === "ike" ? "checked" : ""}> IKEv1 <span class="small muted">— only for older gear that can't do IKEv2</span></label></div>
        <p class="small muted">Defaults are modern and widely compatible: AES-256 / SHA-256 / DH group 14, with PFS. Open Advanced to change them.</p>
        <button type="button" class="btn" id="ipAdvBtn">${st.adv ? "Hide" : "Advanced"} settings</button>
        <div id="ipAdv" ${st.adv ? "" : "hidden"}><h3>Phase 1 (IKE)</h3><div class="grid2">${sel("p1_enc", "Encryption")}${sel("p1_hash", "Hash")}${sel("p1_dh", "DH group")}${life("p1_life", "Lifetime")}</div>
          <h3>Phase 2 (ESP)</h3><div class="grid2">${sel("p2_enc", "Encryption")}${sel("p2_auth", "Auth")}${sel("pfs", "PFS group")}${life("p2_life", "Lifetime")}</div>
          <p class="small muted">Lifetime is a time like 8h, 1d or 30m. PFS group "none (off)" disables perfect forward secrecy.</p></div></div>`;
    } else {
      const d = dev(st.device_id);
      if (!st.id && !st.psk) st.psk = genPsk();   // a key is ready to copy as soon as you reach Review on a new tunnel
      const sum = (l, v) => `<div class="kv"><span>${esc(l)}</span><span>${v}</span></div>`;
      body = `<div class="card"><h2>Review</h2>
        <label class="field">Name <input id="ipName" maxlength="80" value="${esc(st.name)}" placeholder="e.g. Connection to Pepsi"></label>
        <div class="grid2"><div>${sum("Local router", esc(d ? d.name : ""))}${sum("Local subnets", [...st.local_subnets].map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—")}
            ${(st.nat_netmap.some((e) => e.real && e.mapped) || st.nat_hosts.some((h) => h.mapped && h.real)) ? sum("1:1 NAT", [
              ...st.nat_netmap.filter((e) => e.real && e.mapped).map((e) => `<span class="mono small">${esc(e.mapped)}=${esc(e.real)}</span>`),
              ...st.nat_hosts.filter((h) => h.mapped && h.real).map((h) => `<span class="mono small">${esc(h.mapped)}=${esc(h.real)}</span>`)].join(" ")) : ""}
            ${sum("IKE", st.ike === "ike2" ? "IKEv2" : "IKEv1")}${sum("Phase 1", `${esc(st.p1_enc)} / ${esc(st.p1_hash)} / ${esc(st.p1_dh)} / ${esc(st.p1_life)}`)}</div>
          <div>${sum("Remote", esc(st.remote_addr))}${sum("Remote subnets", [...st.remote_subnets].map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—")}
            ${sum("PFS", st.pfs === "none" ? "off" : esc(st.pfs))}${sum("Phase 2", `${esc(st.p2_enc)} / ${esc(st.p2_auth)} / ${esc(st.p2_life)}`)}</div></div>
        <h3>Pre-shared key</h3>
        <div class="ip-psk"><input id="ipPskIn" class="field" maxlength="128" value="${esc(st.psk)}" ${st.id ? `placeholder="leave blank to keep the current key"` : ""}>
          <button type="button" class="btn" id="ipGen">Generate</button><button type="button" class="btn" id="ipCopyPsk">Copy</button></div>
        <p class="small muted">Shared with the far end to bring the tunnel up. Keep it safe; it's sealed on the server and shown again (Reveal) on the tunnel's page. The local router is backed up first, and everything is tagged "TikManager IPsec #${st.id || "new"}".</p>
        <div class="actions"><button class="btn primary" type="button" id="ipApply">Save &amp; apply</button><button class="btn" type="button" id="ipSaveBtn">Save draft</button><span class="status" id="ipSay"></span></div></div>`;
    }
    const nav = `<div class="actions">${st.step > 1 ? `<button class="btn" type="button" id="ipBack">Back</button>` : ""}${st.step < 5 ? `<button class="btn primary" type="button" id="ipNext">Next</button>` : ""}<span class="status" id="ipNav"></span></div>`;
    $("main").innerHTML = header() + body + nav;
    wire();
  };

  const wire = () => {
    $("ipBack")?.addEventListener("click", () => { st.step--; draw(); });
    $("ipNext")?.addEventListener("click", () => next());
    $("ipOrg")?.addEventListener("change", async (e) => { st.org_id = +e.target.value; st.device_id = null; await loadCands(); draw(); });
    const rows = $("ipRows");
    if (rows) rows.innerHTML = cands.length ? cands.map((d) => `<tr><td><input type="radio" name="ipDev" value="${d.id}" ${st.device_id === d.id ? "checked" : ""} aria-label="${esc(d.name)}"></td>
      <td><b>${esc(d.name)}</b> <span class="dot ${d.online ? "on" : "off"}"></span><div class="small muted">${esc(d.model || "")} · WAN <span class="mono">${esc(d.wan_ip || "—")}</span> · ${(d.networks || []).length} subnets</div></td></tr>`).join("") : `<tr><td colspan="2" class="muted">This client has no approved routers.</td></tr>`;
    document.querySelectorAll('[name="ipDev"]').forEach((r) => r.addEventListener("change", () => { st.device_id = +r.value; }));
    $("ipNameTop")?.addEventListener("input", (e) => { st.name = e.target.value; });
    if (st.step === 2) drawNat();
    $("ipNatMapAdd")?.addEventListener("click", () => { st.nat_netmap.push({ real: "", mapped: "" }); drawNat(); });
    $("ipNatHostAdd")?.addEventListener("click", () => { st.nat_hosts.push({ mapped: "", real: "" }); drawNat(); });
    $("ipRemote")?.addEventListener("input", (e) => { st.remote_addr = e.target.value.trim(); });
    $("ipMyType")?.addEventListener("change", (e) => { st.my_id_type = e.target.value; draw(); });
    $("ipMyVal")?.addEventListener("input", (e) => { st.my_id = e.target.value.trim(); });
    $("ipRemType")?.addEventListener("change", (e) => { st.remote_id_type = e.target.value; draw(); });
    $("ipRemVal")?.addEventListener("input", (e) => { st.remote_id = e.target.value.trim(); });
    document.querySelectorAll('[name="ipIke"]').forEach((r) => r.addEventListener("change", () => { st.ike = r.value; }));
    $("ipAdvBtn")?.addEventListener("click", () => { st.adv = !st.adv; draw(); });
    document.querySelectorAll("[data-crypto]").forEach((s) => ["change", "input"].forEach((ev) => s.addEventListener(ev, (e) => { st[s.dataset.crypto] = e.target.value.trim(); })));
    $("ipPskIn")?.addEventListener("input", (e) => { st.psk = e.target.value.trim(); });
    $("ipGen")?.addEventListener("click", () => { st.psk = genPsk(); $("ipPskIn").value = st.psk; });
    $("ipCopyPsk")?.addEventListener("click", async () => { try { await navigator.clipboard.writeText($("ipPskIn").value); $("ipNav").textContent = "Key copied."; } catch (e) { $("ipNav").textContent = "Copy failed."; } });
    document.querySelectorAll("[data-isub]").forEach((c) => c.addEventListener("change", () => { const set = c.dataset.isub === "local" ? st.local_subnets : st.remote_subnets; c.checked ? set.add(c.value) : set.delete(c.value); }));
    document.querySelectorAll("[data-iadd]").forEach((i) => i.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || !i.value.trim()) return;
      if (!ipsecSubnet(i.value)) { $("ipNav").textContent = "Enter a subnet like 10.20.0.0/24."; return; }
      (i.dataset.iadd === "local" ? st.local_subnets : st.remote_subnets).add(i.value.trim()); draw();
    }));
    $("ipName")?.addEventListener("input", (e) => { st.name = e.target.value; });
    $("ipSaveBtn")?.addEventListener("click", () => save(false));
    $("ipApply")?.addEventListener("click", () => save(true));
  };

  const next = () => {
    const nav = (m) => { $("ipNav").textContent = m; };
    if (st.step === 1 && !st.device_id) return nav("Pick the local router.");
    if (st.step === 2 && !st.local_subnets.size && !st.nat_netmap.some((e) => e.real && e.mapped) && !st.nat_hosts.some((h) => h.mapped && h.real))
      return nav("Add at least one local subnet, or a 1:1 NAT mapping.");
    if (st.step === 3 && !st.remote_addr) return nav("Enter the far end's public IP or DNS name.");
    if (st.step === 3 && !st.remote_subnets.size) return nav("Add at least one remote subnet.");
    st.step++; draw();
  };

  const save = async (apply) => {
    try {
      const local_nat = [
        ...st.nat_netmap.filter((e) => e.real && e.mapped).map((e) => ({ mode: "netmap", real: e.real, mapped: e.mapped })),
        ...(st.nat_hosts.filter((h) => h.mapped && h.real).length ? [{ mode: "hosts", hosts: st.nat_hosts.filter((h) => h.mapped && h.real).map((h) => ({ mapped: h.mapped, real: h.real })) }] : []),
      ];
      await post("/api/ipsec-builds", {
        id: st.id, org_id: st.org_id, name: (st.name || "").trim() || "IPsec tunnel",
        device_id: st.device_id, remote_addr: st.remote_addr, ike: st.ike, psk: st.psk,
        p1_enc: st.p1_enc, p1_hash: st.p1_hash, p1_dh: st.p1_dh, p1_life: st.p1_life,
        p2_enc: st.p2_enc, p2_auth: st.p2_auth, pfs: st.pfs, p2_life: st.p2_life,
        my_id_type: st.my_id_type, my_id: st.my_id, remote_id_type: st.remote_id_type, remote_id: st.remote_id,
        local_subnets: [...st.local_subnets], remote_subnets: [...st.remote_subnets], local_nat, apply });
      ipsecEdit = false;
      go("ipsec");   // back to the tunnel list
    } catch (e) { say(e.message); }
  };
  draw();
}

function ipsecAdvertised(b) {   // what the far end sees as the networks behind the MikroTik (real subnets + any 1:1-NAT mapped ranges)
  const out = [...(b.local_subnets || [])];
  (b.local_nat || []).forEach((e) => {
    if (e.mode === "netmap") out.push(e.mapped);
    else if (e.mode === "hosts") (e.hosts || []).forEach((h) => out.push(h.mapped + "/32"));
  });
  return out;
}
function ipsecSheet(b) {   // the parameter sheet for the far-end firewall (written from its point of view)
  const dh = (v) => `${v}${DH_GRP[v] ? ` (${DH_GRP[v]})` : ""}`;
  const rows = [
    ["Peer / remote gateway", b.device_wan || "the MikroTik's public IP"],
    ["IKE version", b.ike === "ike2" ? "IKEv2" : "IKEv1"],
    ["Phase 1 (IKE)", `${b.p1_enc} · ${b.p1_hash} · DH ${dh(b.p1_dh)} · lifetime ${b.p1_life || "1d"}`],
    ["Phase 2 (ESP)", `${b.p2_enc} · ${b.p2_auth} · PFS ${b.pfs === "none" ? "off" : dh(b.pfs)} · lifetime ${b.p2_life || "30m"}`],
    ["Their local subnets", (b.remote_subnets || []).join(", ") || "—"],
    ["Their remote subnets (behind the MikroTik)", ipsecAdvertised(b).join(", ") || "—"],
  ];
  if (b.my_id_type && b.my_id_type !== "auto" && b.my_id) rows.push(["Our IKE ID — set as the peer's remote-id", `${b.my_id_type}: ${b.my_id}`]);
  if (["fqdn", "user-fqdn", "key-id"].includes(b.remote_id_type) && b.remote_id) rows.push(["Peer's IKE ID (its my-id)", `${b.remote_id_type}: ${b.remote_id}`]);
  (b.local_nat || []).forEach((e) => {
    if (e.mode === "netmap") rows.push(["1:1 NAT (for your records)", `${e.mapped} on the tunnel = ${e.real} real`]);
    else if (e.mode === "hosts") (e.hosts || []).forEach((h) => rows.push(["1:1 host NAT", `${h.mapped} = ${h.real} real`]));
  });
  return rows;
}

async function ipsecStatus(build, cands) {
  const ro = !isTech();
  const stText = build.peer_state ? (build.peer_state === "established" ? `<span class="status ok">established</span>` : `<span class="status err">${esc(build.peer_state)}</span>`) : "<span class='muted'>not connected</span>";
  $("main").innerHTML = `<p><a href="#ipsec">← IPsec Tunnel</a></p>
    <div class="row"><h1>${esc(build.name)}</h1><span>${vpnPill(build.status)}${build.adopted ? ` <span class="pill">imported</span>` : ""}${build.up ? ` <span class="pill up-done">up</span>` : ""}</span></div>
    ${build.last_error ? `<div class="card"><p class="status err">${esc(build.last_error)}</p></div>` : ""}
    ${build.adopted ? `<div class="card wiz-note"><p class="small"><b>Imported tunnel.</b> It was tagged in place; nothing on the router was changed, and TikManager didn't read its pre-shared key${build.has_psk ? "" : " (the Reveal button has nothing to show)"}.
      <b>Remove from wizard</b> just clears the wizard's label and forgets it — the peer, identity and policies are left exactly as they are, so the running tunnel is untouched. To re-apply or fully manage it, Edit it and enter the key; re-applying rebuilds the tunnel under the wizard's own settings. The crypto below was read from the router${(build.local_nat || []).length === 0 ? "; if the tunnel uses 1:1 NAT, the mapped ranges were captured but not the real-LAN mapping" : ""}.</p></div>` : ""}
    <div class="card"><h2>Tunnel</h2>
      <div class="grid2"><div><div class="kv"><span>Local router</span><span>${esc(build.device || "")}</span></div>
        <div class="kv"><span>Local subnets</span><span>${(build.local_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div>
        ${(build.local_nat || []).length ? `<div class="kv"><span>1:1 NAT</span><span>${(build.local_nat || []).flatMap((e) => e.mode === "netmap" ? [`${e.mapped}=${e.real}`] : (e.hosts || []).map((h) => `${h.mapped}=${h.real}`)).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ")}</span></div>` : ""}
        <div class="kv"><span>IPsec state</span><span id="ipState">${stText}</span></div></div>
      <div><div class="kv"><span>Remote</span><span class="mono">${esc(build.remote_addr || "")}</span></div>
        <div class="kv"><span>Remote subnets</span><span>${(build.remote_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div>
        <div class="kv"><span>Encryption</span><span>${esc(build.ike === "ike2" ? "IKEv2" : "IKEv1")} · ${esc(build.p1_enc)}/${esc(build.p1_hash)}</span></div></div></div>
      ${ro ? "" : `<div class="actions"><button class="btn primary" type="button" id="ipEditBtn">Edit settings</button><button class="btn" type="button" id="ipReapply">Re-apply</button>
        ${build.status !== "disabled" && !build.adopted ? `<button class="btn" type="button" id="ipDisable">Disable</button>` : ""}<button class="btn danger" type="button" id="ipDelete">${build.adopted ? "Remove from wizard" : "Delete"}</button><span class="status" id="ipSay"></span></div>`}</div>
    <div class="card"><h2>Far-end settings</h2>
      <p class="small muted">Enter these on the other firewall (${esc(build.remote_addr || "the far end")}) to bring the tunnel up. Perspective is the far end's.</p>
      <div class="table-wrap"><table><tbody>${ipsecSheet(build).map(([k, v]) => `<tr><td class="small muted">${esc(k)}</td><td class="mono small">${esc(v)}</td></tr>`).join("")}
        <tr><td class="small muted">Pre-shared key</td><td><span class="mono small" id="ipPsk">••••••••••••</span> ${ro ? "" : `<button type="button" class="btn" id="ipReveal">Reveal</button> <button type="button" class="btn" id="ipCopyKey">Copy</button>`}</td></tr></tbody></table></div>
      <div class="actions"><button type="button" class="btn" id="ipCopy">Copy settings</button><span class="status" id="ipCopySay"></span></div>
      <p class="small muted">Vendor notes — <b>Fortinet:</b> Phase 1 = IKEv${build.ike === "ike2" ? "2" : "1"}, set the proposal to match; add firewall policies both ways plus static routes to the remote subnets. <b>pfSense:</b> Phase 1 + a Phase 2 per subnet pair; remember the firewall rules on the IPsec tab. <b>Cisco ASA:</b> matching IKEv2 proposal, crypto map with the ACL for the subnet pairs, and <span class="mono">no-nat</span> exemption.</p></div>`;
  const say = (m, ok) => { $("ipSay").textContent = m; $("ipSay").className = `status ${ok ? "ok" : "err"}`; };
  $("ipEditBtn")?.addEventListener("click", () => { ipsecEdit = true; ipsecWizard(false, build, cands, []); });
  $("ipReapply")?.addEventListener("click", async () => { try { await post(`/api/ipsec-builds/${build.id}/apply`); say("Applying to the router…", true); } catch (e) { say(e.message); } });
  $("ipDisable")?.addEventListener("click", async () => { try { await post(`/api/ipsec-builds/${build.id}/disable`); say("Removing from the router…", true); } catch (e) { say(e.message); } });
  $("ipDelete")?.addEventListener("click", async (e) => {
    if (e.target.dataset.confirm !== "1") { e.target.dataset.confirm = "1"; e.target.textContent = "Click again to delete"; return; }
    try { await post(`/api/ipsec-builds/${build.id}/delete`); go("ipsec"); } catch (err) { say(err.message); }
  });
  let psk = null;
  const getPsk = async () => { if (psk == null) psk = (await post(`/api/ipsec-builds/${build.id}/psk`)).psk || ""; return psk; };
  $("ipReveal")?.addEventListener("click", async () => {
    try { $("ipPsk").textContent = (await getPsk()) || "(none)"; } catch (e) { $("ipPsk").textContent = e.message; }
  });
  $("ipCopyKey")?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(await getPsk()); $("ipCopySay").textContent = "Key copied."; $("ipCopySay").className = "status ok"; }
    catch (e) { $("ipCopySay").textContent = "Copy failed."; $("ipCopySay").className = "status err"; }
  });
  $("ipCopy")?.addEventListener("click", async () => {
    const lines = ipsecSheet(build).map(([k, v]) => `${k}: ${v}`);
    try { lines.push(`Pre-shared key: ${await getPsk()}`); await navigator.clipboard.writeText(lines.join("\n")); $("ipCopySay").textContent = "Copied."; $("ipCopySay").className = "status ok"; }
    catch (e) { $("ipCopySay").textContent = "Copy failed - select the table manually."; $("ipCopySay").className = "status err"; }
  });
  clearInterval(window._ipsecTimer);
  window._ipsecTimer = setInterval(async () => {
    if (view !== "ipsec") { clearInterval(window._ipsecTimer); return; }
    let b; try { b = (await api(`/api/ipsec-builds/${build.id}`)).build; } catch { clearInterval(window._ipsecTimer); return; }
    if (b.status !== build.status) return ipsecStatus(b, cands);
    const el = $("ipState"); if (el) el.innerHTML = b.peer_state ? (b.peer_state === "established" ? `<span class="status ok">established</span>` : `<span class="status err">${esc(b.peer_state)}</span>`) : "<span class='muted'>not connected</span>";
  }, 15000);
}

// ---- Import (adopt) an existing IPsec tunnel into the wizard --------------------------------------------------------
async function ipsecImport() {
  const orgs = await api("/api/orgs").catch(() => []);
  if (!orgs.length) { $("main").innerHTML = `<p><a href="#ipsec">← IPsec Tunnel</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  const st = { org_id: orgs[0].id, device_id: null, cands: [], peers: null, peer: null, read: null, name: "", psk: "", busy: false };
  const dev = () => st.cands.find((d) => d.id === st.device_id);
  const say = (m, ok) => { const s = $("ipiSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const loadCands = async () => { st.cands = (await api(`/api/ipsec-candidates?org_id=${st.org_id}`)).candidates; };
  await loadCands();

  const reviewCard = () => {
    const r = st.read;
    const row = (k, v) => `<div class="kv"><span>${esc(k)}</span><span>${v}</span></div>`;
    const subs = (a) => (a || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—";
    return `<div class="card"><h2>Import "${esc(st.peer)}"</h2>
      <p class="small muted">Read live from ${esc((dev() || {}).name || "the router")}. Adopting tags this tunnel in place; it isn't restarted or changed.</p>
      <label class="field">Name <input id="ipiName" maxlength="80" value="${esc(st.name)}" placeholder="e.g. Connection to Pepsi"></label>
      <div class="grid2"><div>${row("Remote", `<span class="mono">${esc(r.remote_addr)}</span>`)}${row("IKE", r.ike === "ike2" ? "IKEv2" : "IKEv1")}
          ${row("Phase 1", `${esc(r.p1.enc)} / ${esc(r.p1.hash)} / ${esc(r.p1.dh)}${r.p1.life ? ` / ${esc(r.p1.life)}` : ""}`)}${row("Local subnets", subs(r.local_subnets))}</div>
        <div>${row("Phase 2", `${esc(r.p2.enc)} / ${esc(r.p2.auth)}${r.p2.life ? ` / ${esc(r.p2.life)}` : ""}`)}${row("PFS", r.p2.pfs === "none" ? "off" : esc(r.p2.pfs))}
          ${row("Remote subnets", subs(r.remote_subnets))}${(r.my_id_type && r.my_id_type !== "auto") ? row("My ID", `${esc(r.my_id_type)}: ${esc(r.my_id)}`) : ""}</div></div>
      ${r.has_nat ? `<p class="small status warn">This router has 1:1 NAT (netmap) rules. The mapped ranges are captured as the local subnets; the real-LAN mapping isn't read back — add it under Edit if you later fully manage this tunnel.</p>` : ""}
      <h3>Pre-shared key <span class="small muted">— optional now</span></h3>
      <div class="ip-psk"><input id="ipiPsk" class="field" maxlength="128" value="${esc(st.psk)}" placeholder="leave blank — enter it later to re-apply"></div>
      <p class="small muted">TikManager can't read the key off the router. Adopting works without it (view, disable, delete). Enter it here, or later under Edit, to re-apply or fully manage the tunnel.</p>
      <div class="actions"><button class="btn primary" type="button" id="ipiAdopt" ${st.busy ? "disabled" : ""}>Import tunnel</button><span class="status" id="ipiSay2"></span></div></div>`;
  };

  const draw = () => {
    $("main").innerHTML = `<p><a href="#ipsec">← IPsec Tunnel</a></p>
      <div class="row"><h1>Import an IPsec tunnel</h1></div>
      <p class="muted">Bring an IPsec tunnel that's already on a router into the wizard. TikManager reads its settings live and tags it in
        place — the running tunnel isn't changed or restarted. The pre-shared key can't be read back, so re-applying an imported tunnel is
        blocked until you enter the key.</p>
      <div class="card"><h2>Local router</h2>
        <label class="field">Client <select id="ipiOrg">${orgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>
        <div class="table-wrap"><table><thead><tr><th>Use</th><th>Router</th></tr></thead><tbody>
          ${st.cands.length ? st.cands.map((d) => `<tr><td><input type="radio" name="ipiDev" value="${d.id}" ${st.device_id === d.id ? "checked" : ""} ${d.online ? "" : "disabled"} aria-label="${esc(d.name)}"></td>
            <td><b>${esc(d.name)}</b> <span class="dot ${d.online ? "on" : "off"}"></span><div class="small muted">${esc(d.model || "")}${d.online ? "" : " · offline"}</div></td></tr>`).join("")
            : `<tr><td colspan="2" class="muted">This client has no approved routers.</td></tr>`}
        </tbody></table></div>
        <div class="actions"><button class="btn primary" type="button" id="ipiFind" ${st.device_id ? "" : "disabled"}>Find IPsec tunnels</button><span class="status" id="ipiSay"></span></div></div>
      ${st.peers ? `<div class="card"><h2>Tunnels on ${esc((dev() || {}).name || "")}</h2>
        ${st.peers.length ? `<div class="table-wrap"><table><thead><tr><th>Use</th><th>Peer</th><th>Remote</th><th>Policies</th></tr></thead><tbody>
          ${st.peers.map((p) => `<tr><td><input type="radio" name="ipiPeer" value="${esc(p.name)}" ${st.peer === p.name ? "checked" : ""}></td>
            <td><b>${esc(p.name || "")}</b></td><td class="mono small">${esc(p.remote)}</td><td>${p.policies}</td></tr>`).join("")}
        </tbody></table></div><div class="actions"><button class="btn" type="button" id="ipiRead" ${st.peer ? "" : "disabled"}>Read settings</button></div>`
          : `<p class="muted">No importable IPsec tunnels on this router (wizard-built tunnels and remote-access responders are hidden).</p>`}</div>` : ""}
      ${st.read ? reviewCard() : ""}`;
    wire();
  };

  const wire = () => {
    $("ipiOrg")?.addEventListener("change", async (e) => { st.org_id = +e.target.value; st.device_id = null; st.peers = null; st.peer = null; st.read = null; await loadCands(); draw(); });
    document.querySelectorAll('[name="ipiDev"]').forEach((r) => r.addEventListener("change", () => { st.device_id = +r.value; st.peers = null; st.peer = null; st.read = null; draw(); }));
    $("ipiFind")?.addEventListener("click", async () => {
      say("Reading the router…", true);
      try { st.peers = (await api(`/api/devices/${st.device_id}/ipsec-adoptable`)).peers; st.peer = null; st.read = null; draw(); }
      catch (e) { say(e.message); }
    });
    document.querySelectorAll('[name="ipiPeer"]').forEach((r) => r.addEventListener("change", () => { st.peer = r.value; st.read = null; draw(); }));
    $("ipiRead")?.addEventListener("click", async () => {
      try { st.read = (await api(`/api/ipsec-adopt-read?device_id=${st.device_id}&peer=${encodeURIComponent(st.peer)}`)).read; st.name = st.name || `IPsec: ${st.peer}`; draw(); }
      catch (e) { say(e.message); }
    });
    $("ipiName")?.addEventListener("input", (e) => { st.name = e.target.value; });
    $("ipiPsk")?.addEventListener("input", (e) => { st.psk = e.target.value.trim(); });
    $("ipiAdopt")?.addEventListener("click", async () => {
      const s2 = (m, ok) => { const el = $("ipiSay2"); if (el) { el.textContent = m; el.className = `status ${ok ? "ok" : "err"}`; } };
      st.busy = true; s2("Importing…", true);
      try { const { id } = await post("/api/ipsec-builds/adopt", { org_id: st.org_id, device_id: st.device_id, peer_name: st.peer, name: st.name, psk: st.psk }); go("ipsec", String(id)); }
      catch (e) { st.busy = false; s2(e.message); }
    });
  };
  draw();
}

// ---- Import (adopt) an existing WireGuard tunnel into the wizard ----------------------------------------------------
async function wgbImport() {
  const orgs = await api("/api/orgs").catch(() => []);
  if (!orgs.length) { $("main").innerHTML = `<p><a href="#wgbuild">← WireGuard Builder</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  // each end: { org_id, cands, device_id, ifaces (null until loaded), iface }
  const end = (o) => ({ org_id: o, cands: [], device_id: null, ifaces: null, iface: "" });
  const st = { hub: end(orgs[0].id), client: end(orgs[0].id), name: "", preview: null, busy: false };
  const loadCands = async (e) => { e.cands = (await api(`/api/wg-build-candidates?org_id=${e.org_id}`)).candidates; };
  const devName = (e) => (e.cands.find((d) => d.id === e.device_id) || {}).name || "";
  await loadCands(st.hub); st.client.cands = st.hub.cands;
  const say = (m, ok) => { const s = $("wgiSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };

  const endCard = (key, title) => {
    const e = st[key];
    return `<div class="card"><h2>${title}</h2>
      <label class="field">Client <select data-wgiorg="${key}">${orgs.map((o) => `<option value="${o.id}" ${o.id === e.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>
      <div class="table-wrap"><table><thead><tr><th>Use</th><th>Router</th></tr></thead><tbody>
        ${e.cands.length ? e.cands.map((d) => `<tr><td><input type="radio" name="wgidev-${key}" value="${d.id}" ${e.device_id === d.id ? "checked" : ""} ${d.online ? "" : "disabled"}></td>
          <td><b>${esc(d.name)}</b> <span class="dot ${d.online ? "on" : "off"}"></span><div class="small muted">${esc(d.model || "")}${d.online ? "" : " · offline"}</div></td></tr>`).join("")
          : `<tr><td colspan="2" class="muted">This client has no approved routers.</td></tr>`}
      </tbody></table></div>
      ${e.device_id ? (e.ifaces ? `<label class="field">WireGuard interface <select data-wgiiface="${key}">
          <option value="">— pick an interface —</option>${e.ifaces.map((w) => `<option value="${esc(w.name)}" ${e.iface === w.name ? "selected" : ""}>${esc(w.name)} — ${esc((w.addresses || []).join(", ") || "no address")} · ${w.peers} peer(s)</option>`).join("")}</select></label>
          ${e.ifaces.length ? "" : `<p class="small muted">No importable WireGuard interfaces on ${esc(devName(e))}.</p>`}`
        : `<div class="actions"><button class="btn" type="button" data-wgiload="${key}">List interfaces</button></div>`) : ""}</div>`;
  };

  const draw = () => {
    const ready = st.hub.device_id && st.hub.iface && st.client.device_id && st.client.iface && st.hub.device_id !== st.client.device_id;
    $("main").innerHTML = `<p><a href="#wgbuild">← WireGuard Builder</a></p>
      <div class="row"><h1>Import a WireGuard tunnel</h1></div>
      <p class="muted">Adopt a WireGuard tunnel that's already running between two of your routers. Pick the interface on each end — they must be
        peered with each other. TikManager reads both ends live and tags the peers and routes in place; the interfaces are left alone and the
        tunnel isn't restarted.</p>
      ${endCard("hub", "Hub end")}
      ${endCard("client", "Client end")}
      <div class="card"><div class="actions"><button class="btn primary" type="button" id="wgiPrev" ${ready ? "" : "disabled"}>Preview</button><span class="status" id="wgiSay"></span></div>
        ${st.preview ? `<h2>Reconstructed tunnel</h2>
          <label class="field">Name <input id="wgiName" maxlength="80" value="${esc(st.name)}" placeholder="e.g. HQ ↔ Branch"></label>
          <div class="grid2"><div><div class="kv"><span>Hub</span><span>${esc(st.preview.hub)} <span class="mono small">${esc(st.preview.hub_iface)}</span></span></div>
              <div class="kv"><span>Hub tunnel IP</span><span class="mono">${esc(st.preview.hub_tunnel_ip)}</span></div>
              <div class="kv"><span>Hub advertises</span><span>${(st.preview.hub_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div></div>
            <div><div class="kv"><span>Client</span><span>${esc(st.preview.client)} <span class="mono small">${esc(st.preview.client_iface)}</span></span></div>
              <div class="kv"><span>Client tunnel IP</span><span class="mono">${esc(st.preview.client_tunnel_ip)}</span></div>
              <div class="kv"><span>Client advertises</span><span>${(st.preview.client_subnets || []).map((x) => `<span class="mono small">${esc(x)}</span>`).join(" ") || "—"}</span></div></div></div>
          <div class="kv"><span>Public endpoint</span><span class="mono">${esc(st.preview.endpoint || "—")}:${st.preview.port}</span></div>
          <div class="actions"><button class="btn primary" type="button" id="wgiAdopt" ${st.busy ? "disabled" : ""}>Import tunnel</button><span class="status" id="wgiSay2"></span></div>` : ""}</div>`;
    wire();
  };

  const wire = () => {
    document.querySelectorAll("[data-wgiorg]").forEach((s) => s.addEventListener("change", async (e) => {
      const k = s.dataset.wgiorg, en = st[k]; en.org_id = +e.target.value; en.device_id = null; en.ifaces = null; en.iface = ""; st.preview = null;
      try { await loadCands(en); } catch (err) { say(err.message); } draw();
    }));
    ["hub", "client"].forEach((k) => document.querySelectorAll(`[name="wgidev-${k}"]`).forEach((r) => r.addEventListener("change", () => {
      st[k].device_id = +r.value; st[k].ifaces = null; st[k].iface = ""; st.preview = null; draw();
    })));
    document.querySelectorAll("[data-wgiload]").forEach((b) => b.addEventListener("click", async () => {
      const k = b.dataset.wgiload, en = st[k];
      say("Reading the router…", true);
      try { en.ifaces = (await api(`/api/devices/${en.device_id}/wg-adoptable`)).interfaces; draw(); } catch (e) { say(e.message); }
    }));
    document.querySelectorAll("[data-wgiiface]").forEach((s) => s.addEventListener("change", (e) => { st[s.dataset.wgiiface].iface = e.target.value; st.preview = null; draw(); }));
    $("wgiName")?.addEventListener("input", (e) => { st.name = e.target.value; });
    $("wgiPrev")?.addEventListener("click", async () => {
      say("Reading both ends…", true);
      try {
        st.preview = (await api(`/api/wg-adopt-preview?hub_device_id=${st.hub.device_id}&hub_iface=${encodeURIComponent(st.hub.iface)}&client_device_id=${st.client.device_id}&client_iface=${encodeURIComponent(st.client.iface)}`)).preview;
        say("", true); draw();
      } catch (e) { say(e.message); }
    });
    $("wgiAdopt")?.addEventListener("click", async () => {
      const s2 = (m, ok) => { const el = $("wgiSay2"); if (el) { el.textContent = m; el.className = `status ${ok ? "ok" : "err"}`; } };
      st.busy = true; s2("Importing…", true);
      try { const { id } = await post("/api/wg-builds/adopt", { name: st.name, hub_device_id: st.hub.device_id, hub_iface: st.hub.iface, client_device_id: st.client.device_id, client_iface: st.client.iface }); go("wgbuild", String(id)); }
      catch (e) { st.busy = false; s2(e.message); }
    });
  };
  draw();
}

// ===== Diagnostics (diagnostics.py) =================================================================================
const DIAG_TESTS = [
  { kind: "traffic", title: "Traffic Watch", icon: "monitor",
    desc: "Watch live traffic on a router for a set time, then see who's using the connection - top talkers, connections and protocols." },
  { kind: "sniff", title: "Packet Sniffer", icon: "diag", perm: "winbox",
    desc: "Capture packet metadata for a few seconds (who talked to whom, protocols and ports) - in the router's memory, no contents saved. Needs the Winbox permission." },
  { kind: "link", title: "Link test", icon: "vpns", exp: true,
    desc: "Measure real throughput between two of your routers (RAM-to-RAM, 20 TCP streams) over the LAN, WAN or a tunnel - can show gigabit." },
  { kind: "trace", title: "Traceroute", icon: "network", exp: true,
    desc: "Follow the way from a router to any address on a 3D globe: every stop, its time, and where it gets slow." },
  { kind: "dnscheck", title: "DNS Checker", icon: "network", exp: true,
    desc: "Time the router's DNS servers against well-known public ones near it, see on a globe where the answers come from, and get the fastest." },
  { kind: "bgpcheck", title: "BGP Config Checker", icon: "security", exp: true,
    desc: "Read a router's BGP settings, filters and sessions, and list what's wrong or risky with how to fix it. Changes nothing." },
];
const fmtBytes = (b) => { b = Math.max(0, b || 0); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return `${b.toFixed(i === 0 || b >= 100 ? 0 : 1)} ${u[i]}`; };
const fmtBps = (b) => { b = Math.max(0, b || 0); const u = ["bps", "Kbps", "Mbps", "Gbps"]; let i = 0; while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; } return `${b.toFixed(i === 0 || b >= 100 ? 0 : 1)} ${u[i]}`; };
const diagKind = (r) => r.kind === "torch" ? "Traffic Watch" : r.kind === "link" ? "Link test" : r.kind === "sniff" ? "Packet Sniffer" : r.kind === "trace" ? "Traceroute" : r.kind === "bgpcheck" ? "BGP Config Checker" : r.kind === "dnscheck" ? "DNS Checker" : "Speed Test";
const diagStatus = (r) => r.status === "running" ? `<span class="pill up-run">running${r.progress ? ` ${Math.round(r.progress * 100)}%` : ""}</span>`
  : r.status === "done" ? `<span class="pill up-done">done</span>` : r.status === "cancelled" ? `<span class="pill">stopped</span>` : `<span class="status err">failed</span>`;
function diagSummary(r) {
  const x = r.result;
  if (!x) return r.status === "failed" ? `<span class="status err">${esc(r.error || "failed")}</span>` : "—";
  if (r.kind === "torch") return `${fmtBytes(x.total)} · peak ${fmtBps(x.peak_bps)} · ${x.hosts_seen} hosts`;
  if (r.kind === "link") return `${x.down_mbps ?? "—"}↓ / ${x.up_mbps ?? "—"}↑ Mbps → ${esc(x.target || "")}`;
  if (r.kind === "sniff") return `${(x.packets || 0).toLocaleString()} packets · ${fmtBytes(x.bytes)} · ${x.hosts_seen} hosts`;
  if (r.kind === "trace") return `${esc(x.target)} · ${x.reached ? `${Math.round(x.total_ms || 0)} ms` : "no answer from the target"} · ${x.hops.length} hops${x.findings.some((f) => f.sev === "bad") ? ` · <span class="status err">trouble on the way</span>` : ""}`;
  if (r.kind === "dnscheck") { const f = x.servers.find((s) => s.rank === 1), m = x.servers.filter((s) => s.mine === "set" || s.mine === "isp" ).map((s) => s.dns == null ? "no answer" : `${Math.round(s.dns)} ms`);
    return `${x.servers.length} servers${f ? ` · fastest ${esc(f.provider || f.ip)} ${Math.round(f.dns)} ms` : ""}${m.length ? ` · the router's: ${m.join(", ")}` : ""}${x.findings.some((y) => y.sev === "bad") ? ` · <span class="status err">problem</span>` : ""}`; }
  if (r.kind === "bgpcheck") return x.configured ? `${x.connections.length} connection${x.connections.length === 1 ? "" : "s"} · ${x.counts.fail || 0} problems · ${x.counts.warn || 0} warnings` : "BGP isn't set up";
  return `${x.down_mbps} Mbps down${x.latency && x.latency.avg != null ? ` · ${x.latency.avg} ms` : ""}`;
}

async function diagView(arg) {
  if (arg === "traffic") return diagForm(arg);
  if (arg === "link") return diagLinkForm();
  if (arg === "sniff") return diagSniffForm();
  if (arg === "trace") return diagTraceForm();
  if (arg === "bgpcheck") return diagBgpForm();
  if (arg === "dnscheck") return diagDnsForm();
  if (/^\d+$/.test(arg || "")) return diagReport(arg);
  return diagLanding();
}

async function diagLinkForm() {
  const { routers } = await api("/api/diag/candidates");
  const online = routers.filter((r) => r.online);
  const opts = online.map((r) => `<option value="${r.id}" data-wan="${esc(r.wan_ip || "")}">${esc(r.name)}${r.org ? ` — ${esc(r.org)}` : ""}</option>`).join("");
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>Link test</h1></div>
    <p class="muted">Measure real throughput between two of your routers (RAM-to-RAM, 20 TCP streams) over the LAN, WAN or a tunnel - this can show gigabit.
      It briefly turns on the target's bandwidth-test server and restores it after, and measures the path between the two routers, not the public internet.</p>
    <div class="card">
      <label class="field">From (initiator) <select id="dInit">${opts}</select></label>
      <label class="field">To (target) <select id="dTgt">${opts}</select></label>
      <label class="field">Target address <input id="dAddr" placeholder="IP the initiator can reach the target at" spellcheck="false"></label>
      <p class="small muted">The address the initiating router reaches the target at (its LAN, WAN or tunnel IP, depending on the path). Prefilled with the target's WAN IP as a guess - change it if that's not the reachable one.</p>
      <label class="field">Direction <select id="dDir"><option value="receive" selected>Download (initiator ← target)</option><option value="send">Upload (initiator → target)</option><option value="both">Both</option></select></label>
      ${online.length >= 2 ? "" : `<p class="small status err">Need at least two online routers.</p>`}
      <div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length >= 2 ? "" : "disabled"}>Start test</button></div>
      <p class="small status" id="dMsg"></p>
    </div>`;
  const tgt = $("dTgt");
  if (tgt && tgt.options.length > 1) tgt.selectedIndex = 1;
  const fillAddr = () => { const o = $("dTgt").selectedOptions[0]; $("dAddr").value = (o && o.dataset.wan) || ""; };
  fillAddr();
  $("dTgt").addEventListener("change", fillAddr);
  $("dStart")?.addEventListener("click", async () => {
    $("dStart").disabled = true; $("dMsg").textContent = "Starting…"; $("dMsg").className = "small status";
    try {
      const r = await post("/api/diag/link", { initiator_id: +$("dInit").value, target_id: +$("dTgt").value, target_addr: $("dAddr").value.trim(), direction: $("dDir").value });
      go("diag", r.id);
    } catch (e) { $("dMsg").textContent = e.message; $("dMsg").className = "small status err"; $("dStart").disabled = false; }
  });
}
function diagLinkReport(x) {
  return `<div class="tiles">${diagKpi(`${x.down_mbps ?? "—"}<span class="small"> Mbps</span>`, "Download")}${diagKpi(`${x.up_mbps ?? "—"}<span class="small"> Mbps</span>`, "Upload")}
      ${diagKpi(x.streams ?? "—", "Streams")}${diagKpi((x.secs ?? "—") + "s", "Duration")}</div>
    <div class="card"><p class="small">${esc(x.initiator || "")} → ${esc(x.target || "")} <span class="mono">${esc(x.target_addr || "")}</span> · direction: ${esc(x.direction || "")}</p>
      <p class="small muted">${esc(x.note || "")}</p></div>`;
}

async function diagSniffForm() {
  const { routers } = await api("/api/diag/candidates");
  const online = routers.filter((r) => r.online);
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>Packet Sniffer</h1></div>
    <p class="muted">Capture packet metadata on a router for a few seconds to see who's talking and which protocols and ports are in use.
      It runs in the router's memory - no capture file is written to flash and no packet contents are kept, only metadata. Needs the router's 'sniff' permission.</p>
    <div class="card">
      <label class="field">Router <select id="dRouter">${online.map((r) => `<option value="${r.id}">${esc(r.name)}${r.org ? ` — ${esc(r.org)}` : ""}</option>`).join("")}</select></label>
      ${online.length ? "" : `<p class="small status err">No routers are online right now.</p>`}
      <label class="field">Interface <select id="dIface"><option value="">All interfaces</option></select></label>
      <label class="field">Capture for <select id="dSec"><option value="10" selected>10 seconds</option><option value="20">20 seconds</option><option value="30">30 seconds</option><option value="60">60 seconds</option></select></label>
      <label class="field">Only this IP / subnet (optional) <input id="dIp" placeholder="e.g. 192.168.1.50 or 192.168.1.0/24" spellcheck="false"></label>
      <label class="field">Only this port (optional) <input id="dPort" placeholder="e.g. 443" inputmode="numeric" spellcheck="false"></label>
      <p class="small muted">Tip: filter to one device or port to keep the capture focused. Short captures are gentler on the router.</p>
      <div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length ? "" : "disabled"}>Start capture</button></div>
      <p class="small status" id="dMsg"></p>
    </div>`;
  const loadIfaces = async () => {
    const sel = $("dIface"); if (!sel) return;
    const keep = sel.value;
    sel.innerHTML = `<option value="">All interfaces</option>`;
    const id = +$("dRouter").value; if (!id) return;
    try {
      const { interfaces } = await api(`/api/diag/interfaces?device_id=${id}`);
      for (const i of interfaces) sel.insertAdjacentHTML("beforeend",
        `<option value="${esc(i.name)}">${esc(i.name)}${i.wan ? " (WAN)" : ""}${i.running ? "" : " — down"}</option>`);
      if (keep && [...sel.options].some((o) => o.value === keep)) sel.value = keep;
    } catch (e) { /* All interfaces still works */ }
  };
  $("dRouter")?.addEventListener("change", loadIfaces);
  loadIfaces();
  $("dStart")?.addEventListener("click", async () => {
    $("dStart").disabled = true; $("dMsg").textContent = "Starting…"; $("dMsg").className = "small status";
    try {
      const r = await post("/api/diag/sniff", { device_id: +$("dRouter").value, iface: $("dIface").value,
        seconds: +$("dSec").value, ip: $("dIp").value.trim(), port: $("dPort").value.trim() });
      go("diag", r.id);
    } catch (e) { $("dMsg").textContent = e.message; $("dMsg").className = "small status err"; $("dStart").disabled = false; }
  });
}
function diagSniffReport(x) {
  const B = (r) => fmtBytes(r.bytes), PK = (r) => (r.packets || 0).toLocaleString();
  return `<div class="tiles">${diagKpi((x.packets || 0).toLocaleString(), "Packets")}${diagKpi(fmtBytes(x.bytes), "Captured")}
      ${diagKpi(x.hosts_seen ?? "—", "Hosts")}${diagKpi((x.duration_s ?? "—") + "s", "Duration")}</div>
    <div class="card"><h2>Top hosts</h2>${diagTbl(x.hosts, [["address", "Address"], ["bytes", "Bytes", B], ["packets", "Packets", PK]], "No packets captured.")}</div>
    <div class="card"><h2>By protocol / port</h2>${diagTbl(x.protocols, [["service", "Service"], ["proto", "Protocol"], ["port", "Port"], ["bytes", "Bytes", B], ["packets", "Packets", PK]], "—")}</div>
    <div class="card"><p class="small muted">${esc(x.note || "")}</p></div>`;
}

async function diagLanding() {
  const runs = await api("/api/diag/runs");
  $("main").innerHTML = `<div class="row"><h1>Diagnostics</h1></div>
    <p class="muted">On-demand tests you run against a router - each one saves a report you can revisit, email or export.</p>
    <div class="wiz-tiles">${DIAG_TESTS.filter((t) => !t.perm || can(t.perm)).map((t) => `<button type="button" class="wiz-tile" data-diag="${t.kind}">
      ${t.exp ? `<span class="exp-badge">Experimental</span>` : ""}
      <span class="wiz-ico">${NAV_ICONS[t.icon] || NAV_ICONS_EXTRA[t.icon] || ""}</span>
      <span class="wiz-name">${esc(t.title)}</span><span class="wiz-desc">${esc(t.desc)}</span></button>`).join("")}</div>
    <div class="card"><h2>Recent tests</h2>${runs.length ? `<div class="table-wrap"><table><thead><tr><th>Test</th><th>Router</th><th>Client</th><th>Result</th><th>Status</th><th>When</th></tr></thead><tbody>
      ${runs.map((r) => `<tr class="click" data-run="${r.id}"><td><b>${diagKind(r)}</b></td><td>${esc(r.device || "—")}</td>
        <td class="small">${esc(r.org || "")}</td><td class="small">${diagSummary(r)}</td><td>${diagStatus(r)}</td><td class="small">${ago(r.created_at)}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No tests yet. Pick one above to start.</p>`}</div>`;
  document.querySelectorAll("[data-diag]").forEach((b) => b.addEventListener("click", () => go("diag", b.dataset.diag)));
  document.querySelectorAll("[data-run]").forEach((r) => r.addEventListener("click", () => go("diag", r.dataset.run)));
  clearTimeout(window._diagLT);
  if (runs.some((r) => r.status === "running")) window._diagLT = setTimeout(() => { if (location.hash === "#diag") diagLanding(); }, 4000);
}

async function diagForm() {
  const { routers } = await api("/api/diag/candidates");
  const online = routers.filter((r) => r.online);
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>Traffic Watch</h1></div>
    <p class="muted">Watch a router's live traffic for a set time to catch an issue as it happens, then get a report of who's using the connection.
      Watch the whole router (connection tracking - no extra permissions) or pick one interface (torch - needs the 'sniff' permission, granted when the router is adopted).</p>
    <div class="card">
      <label class="field">Router <select id="dRouter">${online.map((r) => `<option value="${r.id}">${esc(r.name)}${r.org ? ` — ${esc(r.org)}` : ""}</option>`).join("")}</select></label>
      ${online.length ? "" : `<p class="small status err">No routers are online right now.</p>`}
      <label class="field">Watch <select id="dIface"><option value="">All traffic (whole router)</option></select></label>
      <p class="small muted" id="dIfaceMsg">All traffic uses connection tracking (any router). A specific interface uses torch and needs the 'sniff' permission.</p>
      <label class="field">Watch for <select id="dMin"><option value="1">1 minute</option><option value="2" selected>2 minutes</option>
        <option value="5">5 minutes</option><option value="10">10 minutes</option><option value="15">15 minutes</option></select></label>
      <label class="field">Only this address (optional) <input id="dFilter" placeholder="e.g. 192.168.1.50 or 192.168.1.0/24" spellcheck="false"></label>
      <p class="small muted">Tip: filter to one device's address to zero in on the issue you're recreating.</p>
      <div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length ? "" : "disabled"}>Start test</button></div>
      <p class="small status" id="dMsg"></p>
    </div>`;
  const loadIfaces = async () => {
    const sel = $("dIface"); if (!sel) return;
    const keep = sel.value;
    sel.innerHTML = `<option value="">All traffic (whole router)</option>`;
    const id = +$("dRouter").value; if (!id) return;
    try {
      const { interfaces } = await api(`/api/diag/interfaces?device_id=${id}`);
      for (const i of interfaces) sel.insertAdjacentHTML("beforeend",
        `<option value="${esc(i.name)}">${esc(i.name)}${i.wan ? " (WAN)" : ""}${i.running ? "" : " — down"}</option>`);
      if (keep && [...sel.options].some((o) => o.value === keep)) sel.value = keep;
    } catch (e) { const m = $("dIfaceMsg"); if (m) { m.textContent = "Couldn't read this router's interfaces - you can still watch All traffic."; } }
  };
  $("dRouter")?.addEventListener("change", loadIfaces);
  loadIfaces();
  $("dStart")?.addEventListener("click", async () => {
    $("dStart").disabled = true; $("dMsg").textContent = "Starting…"; $("dMsg").className = "small status";
    try {
      const r = await post("/api/diag/traffic", { device_id: +$("dRouter").value, minutes: +$("dMin").value, filter: $("dFilter").value.trim(), iface: $("dIface").value });
      go("diag", r.id);
    } catch (e) { $("dMsg").textContent = e.message; $("dMsg").className = "small status err"; $("dStart").disabled = false; }
  });
}

function diagChart(series) {
  const pts = (series || []).filter((p) => p && typeof p.bps === "number");
  if (pts.length < 2) return `<p class="small muted">Not enough samples to chart yet.</p>`;
  const W = 800, H = 120, max = Math.max(1, ...pts.map((p) => p.bps));
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t || t0 + 1;
  const x = (t) => (W * (t - t0)) / Math.max(1, t1 - t0), y = (v) => H - 4 - (H - 8) * (v / max);
  const poly = pts.map((p) => `${x(p.t).toFixed(1)},${y(p.bps).toFixed(1)}`).join(" ");
  return `<svg class="diag-chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Throughput over time">
    <polygon class="area" points="0,${H} ${poly} ${W},${H}"/><polyline class="line" points="${poly}"/></svg>
    <div class="small muted">Peak ${fmtBps(max)} · ${pts.length} samples</div>`;
}
const diagTbl = (rows, cols, empty) => rows && rows.length ? `<div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${c[1]}</th>`).join("")}</tr></thead><tbody>
  ${rows.map((r) => `<tr>${cols.map((c) => `<td class="small">${c[2] ? c[2](r) : esc(String(r[c[0]] ?? ""))}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : `<p class="small muted">${empty}</p>`;
const diagKpi = (v, l) => `<div class="tile"><div class="v">${v}</div><div class="l">${l}</div></div>`;

function diagTorchReport(x, running, progress) {
  const B = (r) => fmtBytes(r.bytes), RX = (r) => fmtBytes(r.rx), TX = (r) => fmtBytes(r.tx);
  return `${running ? `<p class="small muted">Running${progress ? ` — ${Math.round(progress * 100)}%` : ""}. The report updates as data comes in.</p>` : ""}
    <div class="tiles">${diagKpi(fmtBytes(x.total), "Total data")}${diagKpi(fmtBytes(x.total_rx), "Downloaded")}${diagKpi(fmtBytes(x.total_tx), "Uploaded")}
      ${diagKpi(fmtBps(x.peak_bps), "Peak throughput")}${diagKpi(x.hosts_seen ?? "—", "Hosts")}${diagKpi(x.connections_seen ?? "—", "Connections")}</div>
    <div class="card"><h2>Throughput over time</h2>${diagChart(x.series)}</div>
    <div class="card"><h2>Top talkers</h2>${diagTbl(x.top_hosts, [["key", "Host"], ["bytes", "Total", B], ["rx", "Down", RX], ["tx", "Up", TX]], "No traffic seen.")}</div>
    <div class="card"><h2>Top destinations</h2>${diagTbl(x.top_dests, [["key", "Destination"], ["bytes", "Total", B]], "No traffic seen.")}</div>
    <div class="card"><h2>By service</h2>${diagTbl(x.protocols, [["service", "Service"], ["bytes", "Total", B], ["rx", "Down", RX], ["tx", "Up", TX]], "—")}</div>
    <div class="card"><h2>Top connections</h2>${diagTbl(x.connections, [["src", "From"], ["dst", "To"], ["service", "Service"], ["bytes", "Total", B], ["rx", "Down", RX], ["tx", "Up", TX]], "No connections seen.")}</div>`;
}
function diagSpeedReport(x) {
  const lat = x.latency || {};
  return `<div class="tiles">${diagKpi(`${x.down_mbps ?? "—"}<span class="small"> Mbps</span>`, "Download (rough)")}
      ${diagKpi(lat.avg != null ? `${lat.avg}<span class="small"> ms</span>` : "—", "Latency")}
      ${diagKpi(lat.jitter != null ? `${lat.jitter}<span class="small"> ms</span>` : "—", "Jitter")}
      ${diagKpi(lat.loss != null ? `${lat.loss}%` : "—", "Packet loss")}</div>
    <div class="card"><p class="small">Sample: ${x.size_mb} MB in ${x.secs}s from <span class="mono">${esc(x.source || "")}</span>.</p>
      <p class="small muted">${esc(x.note || "")}</p></div>`;
}

// under every report: Stop while it runs, then CSV and email
const diagShare = (r) => r.status === "running" ? `<div class="actions"><button class="btn" type="button" id="dCancel">Stop test</button></div>` : r.status === "done" ? `<div class="actions"><a class="btn" href="/api/diag/runs/${r.id}/csv">Download CSV</a>
      <button class="btn" type="button" id="dEmail">Email report</button></div>
      <div id="dEmailBox" hidden><label class="field">Send to <input id="dTo" type="email" placeholder="name@example.com"></label>
        <div class="actions"><button class="btn primary" type="button" id="dSend">Send</button></div><p class="small status" id="dSendMsg"></p></div>` : "";
function bindDiagShare(r) {
  $("dCancel")?.addEventListener("click", async () => { $("dCancel").disabled = true; try { await post(`/api/diag/runs/${r.id}/cancel`); } catch (e) { } diagReport(r.id); });
  $("dEmail")?.addEventListener("click", () => { const box = $("dEmailBox"); if (box) box.hidden = !box.hidden; });
  $("dSend")?.addEventListener("click", async () => {
    $("dSend").disabled = true; $("dSendMsg").textContent = "Sending…"; $("dSendMsg").className = "small status";
    try { await post(`/api/diag/runs/${r.id}/email`, { to: $("dTo").value.trim() }); $("dSendMsg").textContent = "Sent."; $("dSendMsg").className = "small status ok"; }
    catch (e) { $("dSendMsg").textContent = e.message; $("dSendMsg").className = "small status err"; $("dSend").disabled = false; }
  });
}

async function diagReport(id) {
  let r;
  try { r = await api(`/api/diag/runs/${id}`); } catch { return go("diag"); }
  const x = r.result, running = r.status === "running";
  clearTimeout(window._diagRT);
  if (location.hash !== `#diag/${id}`) return;   // the page moved on while this was loading
  if (running) window._diagRT = setTimeout(() => { if (location.hash === `#diag/${r.id}`) diagReport(r.id); }, 3000);
  if (r.kind === "trace") return diagTracePage(r);
  if (r.kind === "dnscheck") return diagDnsPage(r);
  const head = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>${diagKind(r)}</h1><span class="spacer"></span>${diagStatus(r)}</div>
    <p class="muted">${esc(r.device || "")}${r.org ? ` — ${esc(r.org)}` : ""}${x && x.scope ? ` · ${esc(x.scope)}` : ""} · started ${when(r.started_at || r.created_at)}</p>`;
  let body;
  if (r.status === "failed") body = `<div class="card"><p class="status err">${esc(r.error || "The test failed.")}</p></div>`;
  else if (!x) body = `<div class="card"><p class="muted">Running… the report will fill in as data comes in.${r.progress ? ` (${Math.round(r.progress * 100)}%)` : ""}</p></div>`;
  else body = r.kind === "torch" ? diagTorchReport(x, running, r.progress) : r.kind === "link" ? diagLinkReport(x) : r.kind === "sniff" ? diagSniffReport(x) : r.kind === "bgpcheck" ? diagBgpReport(x) : diagSpeedReport(x);
  $("main").innerHTML = head + body + diagShare(r);
  bindDiagShare(r);
}

// ===== ConnectWise billing reconciliation (server billing_report / integrations.cw_*) ==============================
async function billingPage() {
  let info;
  try { info = await api("/api/billing/types"); } catch (e) { $("main").innerHTML = `<div class="row"><h1>ConnectWise billing</h1></div><div class="card"><p class="status err">${esc(e.message)}</p></div>`; return; }
  if (!info.configured) {
    $("main").innerHTML = `<div class="row"><h1>ConnectWise billing</h1></div>
      <div class="card"><p class="muted">Connect ConnectWise PSA in <a href="#admin">Admin → Integrations</a> to reconcile your managed MikroTiks against your configurations and agreements.</p></div>`;
    return;
  }
  const { orgs } = await api("/api/billing/orgs");
  const isAdmin = adminArea();
  const typeOpts = `<option value="">— pick a type —</option>` + info.types.map((t) =>
    `<option value="${t.id}" ${String(t.id) === String(info.type_id) ? "selected" : ""}>${esc(t.name)}</option>`).join("");
  $("main").innerHTML = `<div class="row"><h1>ConnectWise billing</h1></div>
    <p class="muted">Find managed MikroTiks that aren't on a ConnectWise agreement - the ones you may be missing billing for. A router is matched
      to a configuration by serial number; "billed" means its configuration is set on an active agreement addition.</p>
    <div class="card">
      <div class="row"><label class="field grow">MikroTik configuration type
        ${isAdmin ? `<select id="bType">${typeOpts}</select>` : `<input value="${esc(info.type_name || "(not set)")}" disabled>`}</label>
        ${isAdmin ? `<button class="btn" type="button" id="bTypeSave">Save</button>` : ""}</div>
      <p class="small muted">The ConnectWise Configuration Type a managed MikroTik is - used to match routers and to create configurations.${info.type_id ? "" : " Set this first for accurate results."}</p>
      <p class="small status" id="bTypeMsg"></p>
    </div>
    ${orgs.length ? `<div class="card"><label class="field">Client <select id="bOrg"><option value="all">All clients</option>${orgs.map((o) =>
        `<option value="${o.id}">${esc(o.name)} (${o.routers} router${o.routers === 1 ? "" : "s"})</option>`).join("")}</select></label></div>`
      : `<div class="card"><p class="muted">No clients are linked to a ConnectWise company yet. Link them in <a href="#clients">Clients</a>.</p></div>`}
    <div id="bReport"></div>`;
  if (isAdmin) $("bTypeSave")?.addEventListener("click", async () => {
    const sel = $("bType"), id = sel.value, name = sel.selectedOptions[0]?.textContent || "";
    $("bTypeMsg").textContent = "Saving…"; $("bTypeMsg").className = "small status";
    try { await post("/api/billing/type", { type_id: id, type_name: id ? name : "" }); $("bTypeMsg").textContent = "Saved."; $("bTypeMsg").className = "small status ok"; if ($("bOrg")) billingReport($("bOrg").value, true); }
    catch (e) { $("bTypeMsg").textContent = e.message; $("bTypeMsg").className = "small status err"; }
  });
  $("bOrg")?.addEventListener("change", () => billingReport($("bOrg").value));
  if (orgs.length) billingReport("all");   // default to the whole fleet
}
async function billingReport(orgId, refresh) {
  const box = $("bReport"); if (!box) return;
  const all = !orgId || orgId === "all";
  box.innerHTML = `<div class="card"><p class="muted">Loading from ConnectWise…${all ? " (all clients - this can take a moment)" : ""}</p></div>`;
  let r;
  try { r = await api(all ? `/api/billing/all${refresh ? "?refresh=1" : ""}` : `/api/billing?org_id=${orgId}`); }
  catch (e) { box.innerHTML = `<div class="card"><p class="status err">${esc(e.message)}</p></div>`; return; }
  const pill = (ok, yes, no) => ok ? `<span class="pill up-done">${yes}</span>` : `<span class="pill up-run">${no}</span>`;
  const cfgOpt = (selId) => `<option value="">Auto (by serial)</option>` + (r.configs || []).map((c) =>
    `<option value="${c.id}" ${String(c.id) === String(selId) ? "selected" : ""}>${esc(c.name)}${c.serial ? ` — ${esc(c.serial)}` : ""}</option>`).join("");
  const rows = r.rows.map((x) => `<tr>
    ${all ? `<td class="small">${esc(x.org || "")}</td>` : ""}
    <td><b>${esc(x.name)}</b></td><td class="small mono">${esc(x.serial || "—")}</td><td class="small">${esc(x.model || "")}</td>
    <td class="small">${x.config ? `${esc(x.config.name)}${x.manual ? ` <span class="pill" title="Matched by hand, not by serial">manual</span>` : ""}` : `<span class="status err">not in ConnectWise</span>`}</td>
    <td>${x.config ? pill(x.billed, "billed", "not billed") : pill(false, "", "not billed")}${x.billed_on ? `<div class="small muted">${esc(x.billed_on.agreement)}</div>` : ""}</td>
    <td class="small">${all ? "" : `<select class="bmatch" data-match="${x.device_id}" aria-label="Match ${esc(x.name)} to a ConnectWise configuration">${cfgOpt(x.override)}</select>`}
      ${x.config ? "" : ` <button class="btn small" type="button" data-create="${x.device_id}" ${r.has_type ? "" : "disabled"}>Create in ConnectWise</button>`}</td>
  </tr>`).join("");
  const headCols = `${all ? "<th>Client</th>" : ""}<th>Router</th><th>Serial</th><th>Model</th><th>ConnectWise config</th><th>Billing</th><th>Match</th>`;
  const errBox = all && r.errors && r.errors.length ? `<div class="card"><p class="small status err">Couldn't reconcile ${r.errors.length} client${r.errors.length === 1 ? "" : "s"}:</p>
      <ul class="small muted">${r.errors.map((e) => `<li><b>${esc(e.org)}</b>: ${esc(e.error)}</li>`).join("")}</ul></div>` : "";
  box.innerHTML = `<div class="tiles">${diagKpi(r.managed, "Managed")}${diagKpi(r.matched, "In ConnectWise")}${diagKpi(r.billed, "Billed")}${diagKpi(`<span class="${r.missed ? "status err" : ""}">${r.missed}</span>`, "Missed billing")}</div>
    ${all ? `<div class="row"><p class="small muted grow">${r.clients ? r.clients.length : 0} client${(r.clients || []).length === 1 ? "" : "s"} linked to ConnectWise. Pick one above to match or create configs.</p><button class="btn small" type="button" id="bRefresh">Refresh</button></div>` : ""}
    ${r.has_type ? "" : `<div class="card"><p class="small status err">No configuration type is set, so this matched across every configuration type. Set the MikroTik type above for accurate results.</p></div>`}
    ${errBox}
    <div class="card"><h2>${all ? "All managed MikroTiks" : `${esc(r.org)} — managed MikroTiks`}</h2>
      ${r.rows.length ? `<div class="table-wrap"><table><thead><tr>${headCols}</tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">No managed routers${all ? "" : " for this client"}.</p>`}
      <p class="small status" id="bRepMsg"></p></div>
    ${r.orphans.length ? `<div class="card"><h2>ConnectWise configs with no managed router (${r.orphans.length})</h2>
      <p class="small muted">Configurations of this type in ConnectWise that don't match any managed MikroTik here - possibly decommissioned, a serial mismatch, or managed elsewhere.</p>
      <div class="table-wrap"><table><thead><tr>${all ? "<th>Client</th>" : ""}<th>Config</th><th>Serial</th><th>Model</th><th>Site</th></tr></thead><tbody>
        ${r.orphans.map((c) => `<tr>${all ? `<td class="small">${esc(c.org || "")}</td>` : ""}<td class="small">${esc(c.name)}</td><td class="small mono">${esc(c.serial || "—")}</td><td class="small">${esc(c.model || "")}</td><td class="small">${esc(c.site || "")}</td></tr>`).join("")}</tbody></table></div></div>` : ""}`;
  $("bRefresh")?.addEventListener("click", () => billingReport("all", true));
  box.querySelectorAll("[data-create]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true; b.textContent = "Creating…";
    const msg = $("bRepMsg"); if (msg) { msg.textContent = ""; msg.className = "small status"; }
    try { await post("/api/billing/create", { device_id: +b.dataset.create }); billingReport(orgId, true); }
    catch (e) { b.disabled = false; b.textContent = "Create in ConnectWise"; if (msg) { msg.textContent = e.message; msg.className = "small status err"; } }
  }));
  box.querySelectorAll(".bmatch").forEach((sel) => sel.addEventListener("change", async () => {
    const msg = $("bRepMsg"); if (msg) { msg.textContent = ""; msg.className = "small status"; }
    sel.disabled = true;
    try { await post("/api/billing/match", { device_id: +sel.dataset.match, config_id: sel.value }); billingReport(orgId, true); }
    catch (e) { sel.disabled = false; if (msg) { msg.textContent = e.message; msg.className = "small status err"; } }
  }));
}

// Tunnels: live WireGuard bandwidth for every TikManager<->router tunnel (polled every few seconds by go())
let tunView = { sort: "bw", dir: -1 };
function tunRate(b) { b = b || 0; return b >= 1e9 ? (b / 1e9).toFixed(2) + " Gb/s" : b >= 1e6 ? (b / 1e6).toFixed(1) + " Mb/s" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kb/s" : Math.round(b) + " b/s"; }
function tunAge(s) { if (s == null) return "—"; if (s < 60) return s + "s ago"; if (s < 3600) return Math.round(s / 60) + "m ago"; if (s < 86400) return Math.round(s / 3600) + "h ago"; return Math.round(s / 86400) + "d ago"; }
function tunSpark(spark) {
  if (!spark || spark.length < 2) return "";
  const vals = spark.map((p) => (p[0] || 0) + (p[1] || 0)), max = Math.max(1, ...vals), w = 96, h = 22, step = w / (vals.length - 1);
  const pts = vals.map((v, i) => `${(i * step).toFixed(1)},${(h - (v / max) * (h - 2) - 1).toFixed(1)}`).join(" ");
  return `<svg class="tun-spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}"/></svg>`;
}
async function tunnelsView() {
  const d = await api("/api/tunnels");
  const rows = d.tunnels.slice(), key = tunView.sort, dir = tunView.dir;
  rows.sort((a, b) => {
    if (key === "name" || key === "client") return dir * String(a[key] || "").localeCompare(String(b[key] || ""));
    const av = key === "bw" ? a.in_bps + a.out_bps : (a[key] || 0), bv = key === "bw" ? b.in_bps + b.out_bps : (b[key] || 0);
    return dir * (av - bv);
  });
  const th = (k, label) => `<th data-sort="${k}" class="tun-sort${tunView.sort === k ? " on" : ""}">${label}${tunView.sort === k ? (tunView.dir < 0 ? " ▾" : " ▴") : ""}</th>`;
  $("main").innerHTML = `<div class="row"><h1>TikManager Tunnels</h1><span class="spacer"></span>
      <span class="small muted">${d.tunnels.length} tunnels · ${d.agg.online} online · WireGuard ${esc(d.interface)}${d.dev ? " · simulated (dev)" : ""} · live every ${d.sample_secs}s</span></div>
    <p class="muted">Live bandwidth on each router's WireGuard tunnel to TikManager - logs, flows, backups and polling all ride these, and so does log archiving.
      <b>In</b> is from the router to TikManager; <b>Out</b> is from TikManager to the router.</p>
    <div class="tiles">
      <div class="tile"><div class="l">Total in (from routers)</div><div class="v">${tunRate(d.agg.in_bps)}</div></div>
      <div class="tile"><div class="l">Total out (to routers)</div><div class="v">${tunRate(d.agg.out_bps)}</div></div>
      <div class="tile"><div class="l">Tunnels online</div><div class="v">${d.agg.online} / ${d.tunnels.length}</div></div>
    </div>
    <div class="card"><div class="table-wrap"><table class="tun-table"><thead><tr>
      ${th("name", "Router")}${th("client", "Client")}<th>Tunnel IP</th>${th("handshake_age", "Handshake")}${th("in_bps", "In ↓")}${th("out_bps", "Out ↑")}<th>Last 2½ min</th><th>Total</th>
    </tr></thead><tbody>
    ${rows.length ? rows.map((t) => `<tr class="${t.online ? "" : "tun-off"}">
        <td><a href="#router/${t.device_id}">${esc(t.name)}</a>${t.online ? "" : ` <span class="pill">offline</span>`}</td>
        <td class="muted">${esc(t.client)}</td><td class="mono">${esc(t.tunnel_ip)}</td>
        <td class="small ${t.handshake_age != null && t.handshake_age < 180 ? "" : "muted"}">${tunAge(t.handshake_age)}</td>
        <td class="mono">${tunRate(t.in_bps)}</td><td class="mono">${tunRate(t.out_bps)}</td>
        <td>${tunSpark(t.spark)}</td><td class="small muted">↓ ${flBytes(t.in_total)} · ↑ ${flBytes(t.out_total)}</td></tr>`).join("")
    : `<tr><td colspan="8" class="muted">No adopted routers yet.</td></tr>`}
    </tbody></table></div></div>`;
  $("main").querySelectorAll("th[data-sort]").forEach((h) => h.addEventListener("click", () => {
    const k = h.dataset.sort;
    if (tunView.sort === k) tunView.dir = -tunView.dir; else { tunView.sort = k; tunView.dir = (k === "name" || k === "client") ? 1 : -1; }
    tunnelsView();
  }));
}

const NAV_ICONS = {
"dashboard": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"3\" y=\"3\" width=\"7\" height=\"9\" rx=\"1.5\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"5\" rx=\"1.5\"/><rect x=\"14\" y=\"12\" width=\"7\" height=\"9\" rx=\"1.5\"/><rect x=\"3\" y=\"16\" width=\"7\" height=\"5\" rx=\"1.5\"/></svg>",
"routers": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"2.5\" y=\"13\" width=\"19\" height=\"7\" rx=\"2\"/><path d=\"M6.5 16.5h.01M10 16.5h.01M8 13l-2-6M16 13l2-6M5 7.5a1.5 1.5 0 1 0 0-.01M19 7.5a1.5 1.5 0 1 0 0-.01\"/></svg>",
"sites": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"5\" r=\"2.5\"/><circle cx=\"5\" cy=\"19\" r=\"2.5\"/><circle cx=\"19\" cy=\"19\" r=\"2.5\"/><path d=\"M12 7.5v4M12 11.5 5 16.5M12 11.5l7 5\"/></svg>",
"subnets": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"2\"/><path d=\"M3 9h18M3 15h18M9 3v18\"/></svg>",
"discovered": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"11\" cy=\"11\" r=\"6.5\"/><path d=\"m16 16 4.5 4.5M11 8v6M8 11h6\"/></svg>",
"alerts": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z\"/><path d=\"M10 20a2 2 0 0 0 4 0\"/></svg>",
"logs": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7 3h8l4 4v14H7z\"/><path d=\"M15 3v4h4M10 11h6M10 15h6M10 19h4\"/></svg>",
"security": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z\"/><path d=\"M12 9v4M12 16h.01\"/></svg>",
"vpns": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"5\" y=\"11\" width=\"14\" height=\"10\" rx=\"2\"/><path d=\"M8 11V7a4 4 0 0 1 8 0v4\"/></svg>",
"backups": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><ellipse cx=\"12\" cy=\"5.5\" rx=\"8\" ry=\"3\"/><path d=\"M4 5.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6M4 11.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6\"/></svg>",
"upgrades": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 16V8M8.5 11.5 12 8l3.5 3.5\"/></svg>",
"tasks": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M9 6h11M9 12h11M9 18h11\"/><path d=\"m3.5 6 1.5 1.5L7.5 5M3.5 12l1.5 1.5 2.5-2.5M3.5 18l1.5 1.5 2.5-2.5\"/></svg>",
"clients": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M3 21V7l9-4 9 4v14\"/><path d=\"M9 21v-6h6v6M8 10h.01M12 10h.01M16 10h.01\"/></svg>",
"users": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"9\" cy=\"8\" r=\"3.5\"/><path d=\"M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14.5a6.5 6.5 0 0 1 3.5 5.5\"/></svg>",
"audit": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M6 3h9l4 4v14H6z\"/><path d=\"M14 3v5h5M9 13h6M9 17h4\"/></svg>",
"admin": "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"3\"/><path d=\"M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z\"/></svg>"
};
const NAV_ICONS_EXTRA = {
  network: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
  monitor: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h4l2-6 4 12 2-6h6"/></svg>',
  maint: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/></svg>',
  wizards: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 20 10-10M14 6l1.5 1.5"/><path d="M18 3v3M21 6h-3M5 4v2M6 5H4M18 15v2M19 16h-2"/></svg>',
  diag: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h3l2-5 3 10 2-7 1.5 4H21"/></svg>',
};
const CHEV = '<svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>';
// who sees what: "tech" = technicians, "admin" = technicians or client admins, "techadmin" = administrators
// --- Gateways (gateways.py): onsite Linux boxes managed over WireGuard -------------------------------------
let gwView = { tab: "overview" };
async function gatewaysPage() {
  let x, m = null;
  try { [x, m] = await Promise.all([api("/api/gateways"), api("/api/gateway-master").catch(() => null)]); }
  catch (e) { $("main").innerHTML = `<div class="card"><p class="status err">${esc(e.message)}</p></div>`; return; }
  const gws = x.gateways || [], pending = gws.filter((g) => g.state !== "adopted"), live = gws.filter((g) => g.state === "adopted");
  const online = (g) => g.last_seen && Date.now() / 1000 - g.last_seen < 600;
  const mos = (m && m.os_info) || {};
  $("main").innerHTML = `<div class="row"><h1>Gateways</h1><span class="spacer"></span>${x.can_edit ? `<button class="btn primary" type="button" id="gwNew">Build a gateway</button>` : ""}</div>
    <p class="muted">Onsite Linux boxes TikManager manages over WireGuard — build the "good" WireGuard tunnels from a gateway to remote routers and Windows clients, instead of attaching IPsec to a client's firewall.</p>
    ${m ? `<div class="card click gw-master" id="gwMaster"><div class="row"><h2>TikManager Master <span class="pill">this server</span></h2><span class="spacer"></span><span class="small muted">${esc(mos.distro || "")}</span></div>
      <p class="small muted">The server running TikManager — the hub of the management WireGuard network. Always here; onsite gateways connect back to it.</p>
      <div class="gw-master-kv">
        <span>Management network</span><span class="mono">${esc(m.mgmt_net || "")}</span>
        <span>This server</span><span class="mono">${esc(m.server_ip || "")}</span>
        <span>Routers connected</span><span>${m.routers_online}/${m.routers}</span>
        <span>Gateways</span><span>${m.gateways}</span>
      </div></div>` : ""}
    ${pending.length ? `<div class="card"><h2>Waiting for approval</h2>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Client</th><th>Registered</th><th>Last seen</th><th></th></tr></thead><tbody>
      ${pending.map((g) => `<tr><td>${esc(g.name)}</td><td>${g.org ? esc(g.org) : `<span class="muted">—</span>`}</td>
        <td>${g.registered ? `<span class="status ok">yes</span>` : `<span class="muted">not yet — run the installer on the box</span>`}</td>
        <td class="small">${g.last_seen ? ago(g.last_seen) : "never"}</td>
        <td class="nowrap">${x.can_edit ? `<button class="btn small" type="button" data-gwapprove="${g.id}" ${g.registered ? "" : "disabled"} title="${g.registered ? "" : "The gateway must register first"}">Approve</button> <button class="btn small" type="button" data-gwdel="${g.id}">Remove</button>` : ""}</td></tr>`).join("")}
      </tbody></table></div></div>` : ""}
    <div class="card"><h2>Gateways <span class="small muted">(${live.length})</span></h2>
      ${live.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Client</th><th>Site</th><th>Overlay</th><th>Status</th><th>Last seen</th><th>Agent</th></tr></thead><tbody>
      ${live.map((g) => `<tr class="click" data-gw="${g.id}"><td>${esc(g.name)}</td><td>${g.org ? esc(g.org) : `<span class="muted">—</span>`}</td>
        <td class="small">${esc(g.site || "")}</td><td class="mono small">${esc(g.overlay_net || "")}</td>
        <td>${online(g) ? `<span class="dot on"></span>online` : `<span class="dot off"></span>offline`}</td><td class="small">${g.last_seen ? ago(g.last_seen) : "never"}</td>
        <td class="small">${g.agent_version ? `${esc(g.agent_version)}${g.agent_latest && g.agent_latest !== g.agent_version ? ` <span class="pill warn" title="Updates itself to ${esc(g.agent_latest)} on its next check-in">→ ${esc(g.agent_latest)}</span>` : ""}` : `<span class="muted">—</span>`}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No gateways yet.${x.can_edit ? " Click <b>Build a gateway</b> to set one up at a client site." : ""}</p>`}</div>`;
  $("gwNew")?.addEventListener("click", () => gwBuildDialog(x.orgs));
  $("gwMaster")?.addEventListener("click", () => go("gwmaster"));
  document.querySelectorAll("[data-gw]").forEach((tr) => tr.addEventListener("click", () => go("gateway", tr.dataset.gw)));
  document.querySelectorAll("[data-gwapprove]").forEach((b) => b.addEventListener("click", async () => { b.disabled = true; try { await post(`/api/gateways/${b.dataset.gwapprove}/approve`, {}); gatewaysPage(); } catch (e) { b.disabled = false; alert(e.message); } }));
  document.querySelectorAll("[data-gwdel]").forEach((b) => b.addEventListener("click", async () => { if (!confirm("Remove this gateway? Its management tunnel is torn down.")) return; try { await post(`/api/gateways/${b.dataset.gwdel}/delete`, {}); gatewaysPage(); } catch (e) { alert(e.message); } }));
}
function gwBuildDialog(orgs) {
  dialog(`<h2>Build a gateway</h2>
    <p class="small muted">Create the gateway, then run the installer on the Ubuntu box. It installs WireGuard + the agent, which registers with TikManager; approve it here and TikManager builds the management tunnel.</p>
    <label class="field">Client <select id="gwOrg">${(orgs || []).map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select></label>
    <label class="field">Name <input id="gwName" value="Gateway" maxlength="100"></label>
    <div class="actions"><button class="btn primary" type="button" id="gwCreate">Create</button><button class="btn" type="button" data-close>Close</button><span class="status" id="gwMsg"></span></div>`);
  $("gwCreate").addEventListener("click", async () => {
    try { const r = await post("/api/gateways", { org_id: $("gwOrg").value, name: $("gwName").value }); gwShowInstall(r.install, r.token); }
    catch (e) { $("gwMsg").textContent = e.message; $("gwMsg").className = "status err"; }
  });
}
function gwShowInstall(install, token) {
  dialog(`<h2>Install the gateway agent</h2>
    <p class="small muted">Run this on the Ubuntu box (as a user with sudo). It's shown once — the enrol key <span class="mono">${esc((token || "").slice(0, 12))}…</span> isn't stored.</p>
    <pre class="code" id="gwInstall">${esc(install)}</pre>
    <div class="actions"><button class="btn" type="button" id="gwCopy">Copy command</button><button class="btn primary" type="button" id="gwDone">Done</button><span class="status" id="gwCopied"></span></div>`);
  $("gwCopy").addEventListener("click", () => { navigator.clipboard?.writeText(install).then(() => { $("gwCopied").textContent = "Copied."; }).catch(() => {}); });
  $("gwDone").addEventListener("click", () => { $("dlg").close(); gatewaysPage(); });
}
let gwmTimer = null, gwmSeries = [], gwmPrev = null;
const GWM_WINDOW = 300;   // the live bandwidth chart shows the last 5 minutes
async function gatewayMasterPage() {
  let m;
  try { m = await api("/api/gateway-master"); } catch (e) { $("main").innerHTML = `<div class="card"><p class="status err">${esc(e.message)}</p><p><a href="#gateways">← Gateways</a></p></div>`; return; }
  const os = m.os_info || {};
  const kv = (k, v) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`;
  const meter = (pct) => pct == null ? "—" : `<span class="mini-meter"><span style="width:${Math.max(2, Math.min(100, pct))}%"></span></span> ${pct}%`;
  const rate = (v) => v == null ? `<span class="muted">—</span>` : `${bytes(v)}/s`;
  const conns = m.connections || [];
  // live aggregate bandwidth: the per-second rate across all tunnels, from the change in the cumulative totals between polls
  const now = Date.now() / 1000;
  if (gwmPrev) {
    const dt = now - gwmPrev.t;
    if (dt > 0 && dt < 60 && m.total_rx >= gwmPrev.rx && m.total_tx >= gwmPrev.tx) {
      gwmSeries.push({ t: now, rx: (m.total_rx - gwmPrev.rx) / dt, tx: (m.total_tx - gwmPrev.tx) / dt });
    }
  }
  gwmPrev = { t: now, rx: m.total_rx || 0, tx: m.total_tx || 0 };
  gwmSeries = gwmSeries.filter((p) => p.t >= now - GWM_WINDOW);
  const curBw = gwmSeries[gwmSeries.length - 1] || { rx: 0, tx: 0 };
  $("main").innerHTML = `<div class="dev-layout">
    <aside class="card dev-side">
      <a class="small" href="#gateways" id="gwmBack">← Gateways</a>
      <h2>TikManager Master</h2>
      <p><span class="dot on"></span>this server${m.version ? ` <span class="small muted">· v${esc(m.version)}</span>` : ""}</p>
      ${kv("Hostname", esc(os.hostname || "—"))}${kv("Role", "Management hub (WireGuard)")}
      ${kv("Management network", `<span class="mono">${esc(m.mgmt_net || "—")}</span>`)}${kv("This server", `<span class="mono">${esc(m.server_ip || "—")}</span>`)}
      ${kv("Public endpoint", `<span class="mono small">${esc(m.endpoint || "—")}</span>`)}
      ${kv("Connections", `${m.routers_online + (conns.filter((c) => c.kind === "gateway" && c.online).length)} up / ${conns.length}`)}
    </aside>
    <section class="dev-main">
      <div class="card"><h2>System</h2><div class="grid2">
        ${kv("Distribution", esc(os.distro || "—"))}${kv("Kernel", `<span class="mono small">${esc(os.kernel || "—")}</span>`)}
        ${kv("CPU cores", os.cores ?? "—")}${kv("Load (1 / 5 / 15 m)", os.load ? `<span class="mono">${os.load.join("  ")}</span>` : "—")}
        ${kv("Memory", meter(os.mem_pct))}${kv("Disk", meter(os.disk_pct))}
        ${kv("Uptime", esc(os.uptime || "—"))}${kv("WireGuard", esc(os.wireguard || "—"))}</div></div>
      <div class="card"><div class="row"><h2>Live bandwidth</h2><span class="spacer"></span>
        <span class="small"><span class="in">↓ ${bps(curBw.rx)}</span> &nbsp; <span class="out">↑ ${bps(curBw.tx)}</span></span></div>
        <p class="small muted">Total WireGuard traffic across the whole management network (every router and gateway), sampled live.</p>
        <div class="act-wrap"><svg class="act" id="mAct" role="img" aria-label="Live management bandwidth"></svg><div class="tip hidden" id="tip"></div></div>
        <div class="legend small"><span><i class="sw in"></i> Download (in)</span><span><i class="sw out"></i> Upload (out)</span><span class="muted" id="cNote"></span></div>
      </div>
      <div class="card"><div class="row"><h2>Connections <span class="small muted">(${conns.length})</span></h2><span class="spacer"></span>
        <span class="small muted">Total ↓ ${bytes(m.total_rx || 0)} · ↑ ${bytes(m.total_tx || 0)}</span></div>
        <p class="small muted">Each adopted router and onsite gateway over the management WireGuard network. <b>↓/↑ are live bandwidth</b> to/from this server (updates every few seconds); the tunnel total is in the tooltip.</p>
        ${conns.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Address</th><th>Status</th><th>Last handshake</th><th class="num">↓ in</th><th class="num">↑ out</th></tr></thead><tbody>
          ${conns.map((c) => `<tr><td>${c.kind === "gateway" ? `<a href="#gateway/${c.id}">${esc(c.name)}</a>` : `<a href="#router/${c.id}">${esc(c.name)}</a>`}${c.org ? ` <span class="small muted">${esc(c.org)}</span>` : ""}</td>
            <td><span class="pill">${c.kind}</span></td><td class="mono small">${esc(c.tunnel_ip || "")}</td>
            <td>${c.online ? `<span class="dot on"></span>online` : `<span class="dot off"></span>offline`}</td>
            <td class="small">${c.handshake ? ago(c.handshake) : "—"}</td>
            <td class="num" title="${bytes(c.rx || 0)} total">${rate(c.rx_rate)}</td><td class="num" title="${bytes(c.tx || 0)} total">${rate(c.tx_rate)}</td></tr>`).join("")}
        </tbody></table></div>` : `<p class="muted">No routers or gateways are connected to the management network yet.</p>`}</div>
    </section></div>`;
  $("gwmBack").addEventListener("click", (e) => { e.preventDefault(); go("gateways"); });
  activityChart($("mAct"), { traffic: gwmSeries, health: [], range: GWM_WINDOW }, { latency: false, loss: false });
  clearTimeout(gwmTimer);
  gwmTimer = setTimeout(() => {
    if (location.hash !== "#gwmaster" || document.hidden) return;
    const y = window.scrollY; gatewayMasterPage().then(() => window.scrollTo({ top: y })).catch(() => {});
  }, 5000);
}
async function gatewayPage(id) {
  let g;
  try { g = await api(`/api/gateways/${id}`); } catch (e) { $("main").innerHTML = `<div class="card"><p class="status err">${esc(e.message)}</p><p><a href="#gateways">← Gateways</a></p></div>`; return; }
  const online = g.last_seen && Date.now() / 1000 - g.last_seen < 600, os = g.os_info || {}, tab = gwView.tab;
  const tabs = [["overview", "Overview"], ["tunnels", "Tunnels"], ["clients", "Clients"], ["setup", "Setup guide"], ["settings", "Settings"]];
  const kv = (k, v) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`;
  $("main").innerHTML = `<div class="dev-layout">
    <aside class="card dev-side">
      <a class="small" href="#gateways" id="gwBack">← Gateways</a>
      <h2>${esc(g.name)}</h2>
      <p>${online ? `<span class="dot on"></span>online` : `<span class="dot off"></span>offline`} <span class="small muted">${g.last_seen ? `· seen ${ago(g.last_seen)}` : ""}</span></p>
      ${kv("Client", g.org ? esc(g.org) : "—")}${kv("Site", esc(g.site || "—"))}
      ${kv("Management IP", `<span class="mono">${esc(g.tunnel_ip || "—")}</span>`)}${kv("Overlay subnet", `<span class="mono">${esc(g.overlay_net || "—")}</span>`)}
      ${kv("Public endpoint", `<span class="mono small">${esc(g.endpoint || "—")}</span>`)}${kv("LAN address", `<span class="mono small">${esc(g.lan_ip || "—")}</span>`)}
      ${kv("Agent", g.agent_version ? `${esc(g.agent_version)}${g.agent_latest && g.agent_latest !== g.agent_version ? ` <span class="pill warn" title="A newer agent is available; the gateway updates itself on its next check-in">updating → ${esc(g.agent_latest)}</span>` : g.agent_latest ? ` <span class="muted small">· up to date</span>` : ""}` : "—")}
    </aside>
    <section class="dev-main">
      <div class="tabs">${tabs.map(([k, l]) => `<button type="button" role="tab" class="${k === tab ? "on" : ""}" data-gwtab="${k}">${l}</button>`).join("")}</div>
      ${tab === "overview" ? `<div class="card"><h2>System</h2><div class="grid2">
        ${kv("Distribution", esc(os.distro || "—"))}${kv("Kernel", `<span class="mono small">${esc(os.kernel || "—")}</span>`)}${kv("Cores", os.cores ?? "—")}${kv("WireGuard", esc(os.wireguard || "—"))}
        ${kv("CPU", os.cpu_pct != null ? os.cpu_pct + "%" : "—")}${kv("Memory", os.mem_pct != null ? os.mem_pct + "%" : "—")}${kv("Disk", os.disk_pct != null ? os.disk_pct + "%" : "—")}${kv("Uptime", esc(os.uptime || "—"))}</div></div>
        <div class="card"><h2>Management tunnel</h2>${g.mgmt ? `<div class="grid2">
          ${kv("Last handshake", g.mgmt.handshake ? ago(g.mgmt.handshake) : "never")}${kv("Peer endpoint", `<span class="mono small">${esc(g.mgmt.endpoint || "—")}</span>`)}
          ${kv("Received", bytes(g.mgmt.rx || 0))}${kv("Sent", bytes(g.mgmt.tx || 0))}</div>` : `<p class="muted small">No handshake yet — the gateway connects to TikManager once it's approved and its agent has run.</p>`}</div>
        <div class="card"><h2>Firewall</h2>${(() => { const f = os.firewall;
          if (!f) return `<p class="muted small">This gateway's agent doesn't report firewall status yet — it will once the agent updates itself (within a couple of minutes).</p>`;
          if (!f.managed) return `<p class="small"><span class="pill">Not managed</span> TikManager isn't managing this box's firewall. Turn it on under <b>Settings → Firewall</b>.</p>`;
          if (!f.installed) return `<p class="small"><span class="status warn">Installing…</span> nftables isn't on the box yet — the agent is installing it; this clears on the next check-in.</p>`;
          if (!f.active) return `<p class="small"><span class="status warn">Pending</span> Managed, but the rules aren't loaded yet — they apply on the next check-in.</p>`;
          return `<p class="small"><span class="status ok">Active</span> nftables is installed and TikManager's rules are loaded — default-deny inbound, with the WireGuard tunnels and management always kept open.</p>`; })()}</div>` : ""}
      ${tab === "tunnels" ? gwTunnelsCard(g) : ""}
      ${tab === "clients" ? gwClientsCard(g) : ""}
      ${tab === "setup" ? gwSetupCard(g) : ""}
      ${tab === "settings" ? gwSettingsCard(g) : ""}
    </section></div>`;
  $("gwBack").addEventListener("click", (e) => { e.preventDefault(); go("gateways"); });
  document.querySelectorAll("[data-gwtab]").forEach((b) => b.addEventListener("click", () => { gwView.tab = b.dataset.gwtab; gatewayPage(id); }));
  gwBind(g);
  clearTimeout(gwView._refresh);   // the Overview tab (system + management-tunnel status) refreshes itself so the handshake shows without a reload
  if (gwView.tab === "overview") gwView._refresh = setTimeout(() => { if (location.hash === `#gateway/${id}` && gwView.tab === "overview" && !document.hidden) gatewayPage(id); }, 10000);
}
const GW_TSTATE = { active: ["ok", "active"], applying: ["warn", "applying…"], failed: ["err", "failed"], disabled: ["muted", "disabled"], draft: ["muted", "not applied"] };
function gwTunnelsCard(g) {
  const t = g.tunnels || [], ready = g.state === "adopted";
  const hs = (s) => s == null ? "—" : (s < 1200 ? `<span class="status ok">${ago(Date.now() / 1000 - s)}</span>` : `<span class="muted">${ago(Date.now() / 1000 - s)}</span>`);
  return `<div class="card"><div class="row"><h2>Tunnels to routers</h2><span class="spacer"></span>${ready ? `<button class="btn" type="button" id="gwAddTunnel">Build a tunnel</button>` : ""}</div>
    <p class="small muted">WireGuard tunnels from this gateway's overlay (<span class="mono">${esc(g.overlay_net || "")}</span>) out to remote MikroTik routers. TikManager configures the router end; the gateway end is pushed to its agent.</p>
    ${!ready ? `<p class="muted">Approve the gateway first.</p>` : t.length ? `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Overlay IP</th><th>LAN behind it</th><th>Status</th><th>Handshake</th><th></th></tr></thead><tbody>
      ${t.map((x) => { const [cls, lbl] = GW_TSTATE[x.status] || ["muted", x.status]; const busy = x.busy || x.status === "applying";
        return `<tr><td>${x.router_device_id ? `<a href="#router/${x.router_device_id}">${esc(x.router || "router")}</a>` : esc(x.router || "—")}</td>
        <td class="mono small">${esc(x.overlay_ip_router || "")}</td>
        <td class="mono small">${(x.subnets_router || []).map(esc).join("<br>") || "<span class='muted'>—</span>"}</td>
        <td><span class="status ${cls}">${esc(lbl)}</span>${x.last_error ? ` <span class="small muted" title="${esc(x.last_error)}">ⓘ</span>` : ""}</td>
        <td class="small">${hs(x.router_hs)}</td>
        <td class="nowrap">${busy ? `<span class="small muted">working…</span>` : `${["draft", "failed", "disabled"].includes(x.status) ? `<button class="btn small" type="button" data-gwtapply="${x.id}">${x.status === "draft" ? "Apply" : "Re-apply"}</button> ` : ""}${x.status === "active" ? `<button class="btn small" type="button" data-gwtremove="${x.id}">Remove</button> ` : ""}<button class="btn small" type="button" data-gwtdel="${x.id}">Delete</button>`}</td></tr>`; }).join("")}
      </tbody></table></div>${t.some((x) => x.status === "applying") ? `<p class="small muted">Applying a tunnel runs in the background — this list refreshes.</p>` : ""}`
      : `<p class="muted">No tunnels yet. Click <b>Build a tunnel</b> to connect a remote router through this gateway instead of attaching IPsec to the client's firewall.</p>`}</div>`;
}
async function gwTunnelDialog(g, onDone) {
  const done = onDone || (() => { gwView.tab = "tunnels"; gatewayPage(g.id); });
  let x;
  try { x = await api(`/api/gateways/${g.id}/tunnel-candidates`); } catch (e) { alert(e.message); return; }
  const routers = x.routers || [];
  dialog(`<h2>Build a tunnel from ${esc(g.name)}</h2>
    ${routers.length ? `<p class="small muted">TikManager builds the WireGuard interface, peer and routes on the router (over its API), and adds the router to this gateway's overlay. The router dials the gateway at <span class="mono">${esc(g.endpoint || "—")}</span>.</p>
    <label class="field">Remote router <select id="gwtRouter">${routers.map((r) => `<option value="${r.id}"${r.online ? "" : " disabled"}>${esc(r.org ? r.org + " / " : "")}${esc(r.name)}${r.online ? "" : " (offline)"}</option>`).join("")}</select></label>
    <label class="field">LAN subnets behind the router <span class="small muted">(optional, one per line — the gateway and other peers can then reach them)</span>
      <textarea id="gwtSubs" rows="3" class="mono" placeholder="192.168.20.0/24"></textarea></label>
    <label class="chk"><input type="checkbox" id="gwtApply" checked> Apply to the router now</label>
    <div class="actions"><button class="btn primary" type="button" id="gwtCreate">Build tunnel</button><button class="btn" type="button" data-close>Close</button><span class="status" id="gwtMsg"></span></div>`
    : `<p class="muted">No adopted RouterOS-7 routers are available to connect. Adopt a router first.</p><div class="actions"><button class="btn" type="button" data-close>Close</button></div>`}`);
  $("gwtCreate")?.addEventListener("click", async () => {
    const subs = ($("gwtSubs").value || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    $("gwtCreate").disabled = true;
    try { await post(`/api/gateways/${g.id}/tunnels`, { router_device_id: $("gwtRouter").value, subnets_router: subs, apply: $("gwtApply").checked }); $("dlg").close(); done(); }
    catch (e) { $("gwtMsg").textContent = e.message; $("gwtMsg").className = "status err"; $("gwtCreate").disabled = false; }
  });
}
function gwClientsCard(g) {
  const c = g.clients || [], ready = g.state === "adopted";
  return `<div class="card"><div class="row"><h2>Windows / laptop clients</h2><span class="spacer"></span>${ready ? `<button class="btn" type="button" id="gwAddClient">Add client</button>` : ""}</div>
    <p class="small muted">WireGuard clients that connect straight to this gateway. The key is generated here and the config is handed over <b>once</b> — install it in the WireGuard app.</p>
    ${!ready ? `<p class="muted">Approve the gateway first.</p>` : c.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Overlay IP</th><th>Added</th><th></th></tr></thead><tbody>
      ${c.map((x) => `<tr><td>${esc(x.name)}</td><td class="mono small">${esc(x.overlay_ip || "")}</td><td class="small">${x.created_at ? ago(x.created_at) : ""}</td>
        <td class="nowrap">${x.download ? `<button class="btn small" type="button" data-gwclink="${x.id}">Get config</button> ` : ""}<button class="btn small" type="button" data-gwcdel="${x.id}">Remove</button></td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">No clients yet. Click <b>Add client</b> to generate a config for a laptop or PC.</p>`}</div>`;
}
async function gwClientDialog(g) {
  dialog(`<h2>Add a client to ${esc(g.name)}</h2>
    <p class="small muted">A WireGuard key pair is generated here; TikManager keeps only the public key and hands the config over once. The client reaches the gateway at <span class="mono">${esc(g.endpoint || "—")}</span>.</p>
    <label class="field">Name <input id="gwcName" maxlength="60" placeholder="Jane Smith - Laptop"></label>
    <label class="field">Extra subnets to reach <span class="small muted">(optional, one per line — the gateway overlay ${esc(g.overlay_net || "")} is always included)</span>
      <textarea id="gwcSubs" rows="2" class="mono" placeholder="192.168.1.0/24"></textarea></label>
    <label class="chk"><input type="checkbox" id="gwcFull"> Send <b>all</b> the client's traffic through the gateway (full tunnel)</label>
    <div class="actions"><button class="btn primary" type="button" id="gwcCreate">Create config</button><button class="btn" type="button" data-close>Close</button><span class="status" id="gwcMsg"></span></div>`);
  $("gwcCreate").addEventListener("click", async () => {
    const subs = ($("gwcSubs").value || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    $("gwcCreate").disabled = true;
    try { const r = await post(`/api/gateways/${g.id}/clients`, { name: $("gwcName").value, routes: subs, full: $("gwcFull").checked }); gwClientConfig(g, r.id, r.token); }
    catch (e) { $("gwcMsg").textContent = e.message; $("gwcMsg").className = "status err"; $("gwcCreate").disabled = false; }
  });
}
function gwClientConfig(g, cid, token) {
  const url = `/api/gateways/${g.id}/clients/${cid}/config?t=${encodeURIComponent(token)}`;
  dialog(`<h2>Client config ready</h2>
    <p class="small muted">Download it now and give it to the person — it can be downloaded <b>once</b>. Install it in the WireGuard app (Add Tunnel → Import from file).</p>
    <div class="actions"><a class="btn primary" href="${url}" download>Download .conf</a><button class="btn" type="button" id="gwcDone">Done</button></div>`);
  $("gwcDone").addEventListener("click", () => { $("dlg").close(); gwView.tab = "clients"; gatewayPage(g.id); });
}
function gwDiagram(v) {
  const o = v.overlay || "10.10.10.0/24", hub = v.hub || "10.10.10.1", lan = v.lan || "192.168.1.15",
    fw = v.fw || "192.168.1.1", ep = v.endpoint || "gateway.example.com:51821", port = v.port || "51821",
    base = (o.split("/")[0] || "10.10.10.0").replace(/\.\d+$/, "");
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
    ${box(150, 146, 220, 80, "soft", [{ t: "Linux gateway" }, { t: "overlay hub " + hub, c: "mono" }, { t: "LAN " + lan + "  ·  UDP " + port, c: "mono" }])}
    <text class="capw" x="260" y="250" text-anchor="middle">dials in to ${esc(ep)}</text>
    <path class="ln" d="M260 226 V300" marker-end="url(#gwarn)"/>
    <text class="cap" x="272" y="284">↕ dedicated VLAN (recommended)</text>
    ${box(96, 300, 328, 64, "acc", [{ t: "Client firewall / router — " + fw }, { t: "static route  " + o + "  →  " + lan, c: "mono" }])}
    <path class="ln" d="M260 364 V412" marker-end="url(#gwarn)"/>
    ${box(170, 412, 180, 48, "", [{ t: "Client LAN" }, { t: "sees the remote-user traffic", c: "sub" }])}
  </svg>`;
}
function gwSetupCard(g) {
  const o = g.overlay_net || "10.10.10.0/24", lan = g.lan_ip || "192.168.1.15", ep = g.endpoint || "(set a public endpoint)";
  const v = { overlay: o, hub: (o && o.split("/")[0]) ? o.split("/")[0].replace(/\.0$/, ".1") : "", lan, endpoint: ep, port: g.wg_port || 51821 };
  const ros = `/ip route add dst-address=${o} gateway=${lan} comment="route to the gateway overlay"`;
  const linux = `# on the client firewall (Linux): route the overlay to the gateway's LAN IP\nip route add ${o} via ${lan}`;
  return `<div class="card gw-setup"><h2>Setup guide</h2>
    <p class="muted">How this gateway fits in, with its own addresses filled in. Build the tunnels on the <b>Tunnels</b> tab and client configs on <b>Clients</b>; the one piece that lives on the client's own firewall is the static route below.</p>
    ${gwDiagram(v)}
    <h3>1 · Route the overlay on the client's firewall</h3>
    <p class="small muted">The firewall doesn't run WireGuard — it only needs to know that the overlay subnet <span class="mono">${esc(o)}</span> is reached via the gateway's LAN address <span class="mono">${esc(lan)}</span>. Add that one static route:</p>
    <div class="snip-row"><pre class="snip">${esc(ros)}</pre><button class="btn small" type="button" data-copy="${esc(ros)}">Copy</button></div>
    <p class="small muted">On a non-MikroTik firewall it's the same idea — destination <span class="mono">${esc(o)}</span>, gateway <span class="mono">${esc(lan)}</span>:</p>
    <div class="snip-row"><pre class="snip">${esc(linux)}</pre><button class="btn small" type="button" data-copy="${esc(linux)}">Copy</button></div>
    <h3>2 · (Recommended) a VLAN between the gateway and the firewall</h3>
    <p class="small muted">For security, put the Ubuntu gateway on its own VLAN to the firewall. Remote-user traffic then comes <b>in through the gateway</b>, crosses the VLAN to the firewall, and only then reaches the LAN — so the firewall sees and can filter all of it, instead of it arriving already inside the LAN. Give the gateway a NIC (or tagged sub-interface) on that VLAN at <span class="mono">${esc(lan)}</span>, put the firewall's VLAN interface in the same subnet, and point the route above at it.</p>
    <h3>3 · Open the gateway's port</h3>
    <p class="small muted">Remote routers and clients reach this gateway at <span class="mono">${esc(ep)}</span>. Forward <b>UDP ${esc(String(g.wg_port || 51821))}</b> from the public side to the gateway if it sits behind NAT.</p>
  </div>`;
}
function gwSettingsCard(g) {
  return `<div class="card"><h2>Settings</h2>
    <div class="grid2">
      <label class="field">Name <input id="gwsName" value="${esc(g.name)}" maxlength="100"></label>
      <label class="field">Site <input id="gwsSite" value="${esc(g.site || "")}" maxlength="120"></label>
      <label class="field">Overlay subnet <input id="gwsOverlay" class="mono" value="${esc(g.overlay_net || "")}" placeholder="10.10.10.0/24"></label>
      <label class="field">Public endpoint <input id="gwsEndpoint" class="mono" value="${esc(g.endpoint || "")}" placeholder="gateway.example.com:51821"></label>
      <label class="field">LAN address <input id="gwsLan" class="mono" value="${esc(g.lan_ip || "")}" placeholder="192.168.1.15"></label>
      <label class="field">Overlay UDP port <input id="gwsPort" class="mono" value="${esc(String(g.wg_port || ""))}" placeholder="51821"></label>
    </div>
    ${(() => { const up = g.update_policy || {}, hrs = Array.from({ length: 24 }, (_, i) => i), days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      const hopt = (sel) => hrs.map((h) => `<option value="${h}"${sel === h ? " selected" : ""}>${String(h).padStart(2, "0")}:00</option>`).join("");
      return `<h3 class="gw-up-h">Automatic updates</h3>
      <p class="small muted">The agent keeps the box patched on a schedule you set (compliance-friendly), using the distro's own mechanism — <b>unattended-upgrades</b> on Debian/Ubuntu, <b>dnf-automatic</b> on Fedora/RHEL.${g.os_info && g.os_info.updates_managed === false ? ` <span class="status warn">This box (${esc(g.os_info.distro || g.os_info.pkg || "this distro")}) isn't one of those, so TikManager can't manage its updates — set them up manually. The firewall and tunnels still work.</span>` : ""}</p>
      <label class="chk"><input type="checkbox" id="gupEnabled" ${up.enabled ? "checked" : ""}> Keep this gateway patched automatically</label>
      <div class="grid2 gw-up-mt">
        <label class="field">What to install <select id="gupMode"><option value="security"${up.mode !== "all" ? " selected" : ""}>Security updates only</option><option value="all"${up.mode === "all" ? " selected" : ""}>All updates</option></select></label>
        <label class="field">When <span class="row"><select id="gupDay"><option value="">Every day</option>${days.map((d, i) => `<option value="${i}"${up.weekday === i ? " selected" : ""}>${d}</option>`).join("")}</select><select id="gupHour">${hopt(up.hour ?? 3)}</select></span></label>
      </div>
      <label class="chk gw-up-mt"><input type="checkbox" id="gupReboot" ${up.auto_reboot ? "checked" : ""}> Reboot automatically if an update needs it, at <select id="gupRebootHour">${hopt(up.reboot_hour ?? 4)}</select></label>`; })()}
    ${(() => { const fw = g.firewall_policy || {}, ssh = fw.ssh || "anywhere";
      const so = (v, t) => `<option value="${v}"${ssh === v ? " selected" : ""}>${t}</option>`;
      return `<h3 class="gw-up-h">Firewall</h3>
      <p class="small muted">A managed <b>nftables</b> firewall on the box — default-deny inbound. TikManager always keeps loopback, established traffic and the WireGuard tunnels (management + overlay) open, so this can't cut off management or lock you out. Installed automatically even on a minimal Ubuntu.</p>
      <label class="chk"><input type="checkbox" id="gfwEnabled" ${fw.enabled ? "checked" : ""}> Manage this gateway's host firewall</label>
      <div class="grid2 gw-up-mt">
        <label class="field">Inbound SSH <select id="gfwSsh">${so("anywhere", "From anywhere")}${so("lan", "LAN + WireGuard only")}${so("wg", "Over WireGuard only")}</select></label>
        <label class="chk"><input type="checkbox" id="gfwPing" ${fw.ping !== false ? "checked" : ""}> Answer ping (ICMP)</label>
      </div>
      <div class="grid2 gw-up-mt">
        <label class="field">Extra inbound TCP ports <input id="gfwTcp" class="mono" value="${esc((fw.tcp || []).join(" "))}" placeholder="e.g. 443 8080"></label>
        <label class="field">Extra inbound UDP ports <input id="gfwUdp" class="mono" value="${esc((fw.udp || []).join(" "))}" placeholder="e.g. 1194"></label>
      </div>`; })()}
    <div class="actions"><button class="btn primary" type="button" id="gwsSave">Save</button><button class="btn" type="button" id="gwsDel">Remove gateway</button><span class="status" id="gwsMsg"></span></div></div>`;
}
// Wire the Tunnels card's buttons (shared by the gateway page and the WireGuard Wizard). `rerender` redraws whichever
// view is showing the card; `pollOk` says whether an auto-refresh should still fire (the right view is still open).
function gwBindTunnels(g, rerender, pollOk) {
  $("gwAddTunnel")?.addEventListener("click", () => gwTunnelDialog(g, rerender));
  const act = (id, a, confirmMsg) => async () => { if (confirmMsg && !confirm(confirmMsg)) return; try { await post(`/api/gateway-tunnels/${id}/${a}`, {}); rerender(); } catch (e) { alert(e.message); } };
  document.querySelectorAll("[data-gwtapply]").forEach((b) => b.addEventListener("click", act(b.dataset.gwtapply, "apply")));
  document.querySelectorAll("[data-gwtremove]").forEach((b) => b.addEventListener("click", act(b.dataset.gwtremove, "remove", "Remove this tunnel from the router? The router's WireGuard interface for it is deleted.")));
  document.querySelectorAll("[data-gwtdel]").forEach((b) => b.addEventListener("click", act(b.dataset.gwtdel, "delete", "Delete this tunnel? It's removed from the router and the gateway.")));
  if ((g.tunnels || []).some((x) => x.status === "applying" || x.busy)) {
    clearTimeout(gwView._poll); gwView._poll = setTimeout(() => { if (!pollOk || pollOk()) rerender(); }, 3000);
  }
}
function gwBind(g) {
  $("gwAddClient")?.addEventListener("click", () => gwClientDialog(g));
  document.querySelectorAll("[data-gwclink]").forEach((b) => b.addEventListener("click", async () => { try { const r = await post(`/api/gateways/${g.id}/clients/${b.dataset.gwclink}/link`, {}); gwClientConfig(g, Number(b.dataset.gwclink), r.token); } catch (e) { alert(e.message); } }));
  document.querySelectorAll("[data-gwcdel]").forEach((b) => b.addEventListener("click", async () => { if (!confirm("Remove this client? Its config stops working once the gateway's agent next checks in.")) return; try { await post(`/api/gateways/${g.id}/clients/${b.dataset.gwcdel}/delete`, {}); gwView.tab = "clients"; gatewayPage(g.id); } catch (e) { alert(e.message); } }));
  if (gwView.tab === "tunnels") gwBindTunnels(g, () => { gwView.tab = "tunnels"; gatewayPage(g.id); }, () => location.hash === `#gateway/${g.id}` && gwView.tab === "tunnels");
  document.querySelectorAll(".gw-setup [data-copy]").forEach((b) => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); const o = b.textContent; b.textContent = "Copied"; setTimeout(() => { b.textContent = o; }, 1200); } catch { /* clipboard blocked */ }
  }));
  $("gwsSave")?.addEventListener("click", async () => {
    const body = { name: $("gwsName").value, site: $("gwsSite").value, overlay_net: $("gwsOverlay").value, endpoint: $("gwsEndpoint").value, lan_ip: $("gwsLan").value, wg_port: $("gwsPort").value,
      update_policy: { enabled: $("gupEnabled").checked, mode: $("gupMode").value, weekday: $("gupDay").value === "" ? null : Number($("gupDay").value),
        hour: Number($("gupHour").value), auto_reboot: $("gupReboot").checked, reboot_hour: Number($("gupRebootHour").value) },
      firewall_policy: { enabled: $("gfwEnabled").checked, ssh: $("gfwSsh").value, ping: $("gfwPing").checked, tcp: $("gfwTcp").value, udp: $("gfwUdp").value } };
    try { await post(`/api/gateways/${g.id}`, body); $("gwsMsg").textContent = "Saved."; $("gwsMsg").className = "status ok"; gatewayPage(g.id); }
    catch (e) { $("gwsMsg").textContent = e.message; $("gwsMsg").className = "status err"; }
  });
  $("gwsDel")?.addEventListener("click", async () => { if (!confirm(`Remove ${g.name}? Its management tunnel is torn down.`)) return; try { await post(`/api/gateways/${g.id}/delete`, {}); go("gateways"); } catch (e) { alert(e.message); } });
}

// Router Wizard > Gateway → router: the same gateway→router tunnel builder, reached from the WireGuard wizards.
let gwWizSel = 0;
async function gwTunnelWizard() {
  const back = `<p><a href="#wizards">← Router Wizard</a></p>`;
  let list;
  try { list = await api("/api/gateways"); } catch (e) { $("main").innerHTML = `${back}<div class="card"><p class="status err">${esc(e.message)}</p></div>`; return; }
  const gws = (list.gateways || []).filter((g) => g.state === "adopted");
  if (!gws.length) {
    $("main").innerHTML = `${back}<div class="row"><h1>Gateway → router</h1></div>
      <div class="card"><p class="muted">No approved Gateways yet. Set one up under <a href="#gateways">Devices → Gateways</a> first, then come back to build a tunnel from it.</p></div>`;
    return;
  }
  if (!gws.some((g) => g.id === gwWizSel)) gwWizSel = gws[0].id;
  const render = async () => {
    let g = null;
    try { g = await api(`/api/gateways/${gwWizSel}`); } catch { /* fall through */ }
    $("main").innerHTML = `${back}
      <div class="row"><h1>Gateway → router tunnel</h1></div>
      <p class="muted">Build a WireGuard tunnel from a gateway's overlay out to a remote MikroTik — the "good" tunnel in place of IPsec on the client's firewall. TikManager configures the router end live and hands the gateway end to its agent. (Also available on each gateway's <b>Tunnels</b> tab.)</p>
      <div class="card"><label class="field">Gateway <select id="gwwSel">${gws.map((x) => `<option value="${x.id}"${x.id === gwWizSel ? " selected" : ""}>${esc(x.org ? x.org + " / " : "")}${esc(x.name)}${x.site ? " · " + esc(x.site) : ""}</option>`).join("")}</select></label></div>
      ${g ? gwTunnelsCard(g) : `<div class="card"><p class="status err">Couldn't load that gateway.</p></div>`}`;
    $("gwwSel").addEventListener("change", () => { gwWizSel = Number($("gwwSel").value); render(); });
    if (g) gwBindTunnels(g, render, () => location.hash === "#gwtunnel");
  };
  await render();
}

const NAV = [
  { view: "dashboard", label: "Dashboard", icon: "dashboard" },
  { link: "/ipam", label: "IPAM", icon: "subnets", who: "ipam" },   // its own workspace; near the top for people who mostly use it
  { view: "wizards", label: "Router Wizard", icon: "wizards", who: "tech" },
  { view: "diag", label: "Diagnostics", icon: "diag", who: "tech" },
  { group: "Devices", icon: "routers", count: "devices", items: [
    { view: "routers", label: "All devices", count: "devices" }, { view: "routers", arg: "ap", label: "Access points", count: "ap" },
    { view: "routers", arg: "router", label: "Routers", count: "router" }, { view: "routers", arg: "switch", label: "Switches", count: "switch" },
    { view: "unifi", label: "UniFi / UISP", count: "unifi", who: "unifi" },
    { view: "gateways", label: "Gateways", who: "tech" }] },
  { group: "Network", icon: "network", items: [
    { view: "sites", label: "Site map" }, { view: "isps", label: "ISPs" }, { view: "discovered", label: "Discovered", who: "tech" },
    { view: "vpns", label: "Site-to-site VPN", who: "vpn" }] },
  { group: "Monitoring", icon: "monitor", count: "alerts", items: [
    { view: "health", label: "Router health", who: "tech" }, { view: "tunnels", label: "Tunnels", who: "troubleshoot" }, { view: "checks", label: "Critical checks", who: "tech" },
    { view: "wifi", label: "WiFi", who: "tech" }, { view: "cellular", label: "Cellular", who: "tech" }, { view: "alerts", label: "Alerts", who: "tech", count: "alerts" },
    { view: "logs", label: "Logs", who: "tech" }] },
  { group: "Security", icon: "security", items: [
    { view: "security", label: "Sign-ins & events", who: "tech" }, { view: "blocking", label: "Blocking", who: "tech" },
    { view: "vulns", label: "Vulnerabilities", who: "tech" }, { view: "compliance", label: "Compliance", who: "tech" }] },
  { group: "Maintenance", icon: "maint", items: [
    { view: "backups", label: "Backups", who: "tech" }, { view: "upgrades", label: "Upgrades", who: "tech", count: "updates" }, { view: "tasks", label: "Tasks", who: "tech" }] },
  { group: "Clients & users", icon: "clients", items: [{ view: "clients", label: "Clients", who: "tech" },
    { view: "billing", label: "ConnectWise billing", who: "tech" }, { view: "users", label: "Users", who: "cusers" }] },
  { group: "Admin", icon: "admin", items: [{ view: "audit", label: "Audit log", who: "techadmin" }, { view: "admin", label: "Settings", who: "techadmin" }] },
];
const navCounts = {};
const navOk = (who) => !who || (who === "unifi" ? !!me.unifi : who === "tech" ? isTech() : who === "vpn" ? canSeeVpn() : who === "troubleshoot" ? isTech() || clientCan("troubleshoot") : who === "cusers" ? isTech() || clientCan("users") : who === "ipam" ? isTech() || (me.kind === "client" && !!me.client_ipam) : who === "admin" ? isTech() || (me.kind === "client" && me.role === "admin") : adminArea());
const navOpen = () => { try { return new Set(JSON.parse(localStorage.getItem("tmNavOpen") || '["Devices"]')); } catch (e) { return new Set(["Devices"]); } };
function renderNav() {
  const open = navOpen();
  const cnt = (k) => k && navCounts[k] ? `<span class="nav-count">${navCounts[k]}</span>` : "";
  const icon = (k) => NAV_ICONS[k] || NAV_ICONS_EXTRA[k] || "";
  $("navItems").innerHTML = NAV.map((n) => {
    if (n.view) return navOk(n.who) ? `<button type="button" class="nav-top" data-view="${n.view}">${icon(n.icon)}<span class="nav-label">${esc(n.label)}</span></button>` : "";
    if (n.link) return navOk(n.who) ? `<a class="nav-top" href="${esc(n.link)}">${icon(n.icon)}<span class="nav-label">${esc(n.label)}</span></a>` : "";
    const items = n.items.filter((i) => navOk(i.who));
    if (!items.length) return "";
    if (items.length === 1 && n.group !== "Devices") {   // a group with one visible page: show the page itself
      const i = items[0];
      return `<button type="button" class="nav-top" data-view="${i.view}"${i.arg ? ` data-arg="${i.arg}"` : ""}>${icon(n.icon)}<span class="nav-label">${esc(i.label)}</span>${cnt(i.count)}</button>`;
    }
    return `<div class="nav-group ${open.has(n.group) ? "open" : ""}" data-group="${esc(n.group)}">
      <button type="button" class="nav-cat" data-toggle="${esc(n.group)}" aria-expanded="${open.has(n.group)}">${icon(n.icon)}<span class="nav-label">${esc(n.group)}</span>${cnt(n.count)}${CHEV}</button>
      <div class="nav-sub">${items.map((i) => i.link
        ? `<a class="nav-item" href="${esc(i.link)}"><span class="nav-label">${esc(i.label)}</span></a>`
        : `<button type="button" class="nav-item" data-view="${i.view}"${i.arg ? ` data-arg="${i.arg}"` : ""}>
        <span class="nav-label">${esc(i.label)}</span>${cnt(i.count)}</button>`).join("")}</div></div>`;
  }).join("");
  navActive();
}
function navActive() {
  const [h, arg] = location.hash.slice(1).split("/");
  const v = h === "router" ? "routers" : h === "vpn" ? "vpns" : (h === "wgbuild" || h === "ipsec" || h === "mpls" || h === "mplscore" || h === "dualwan" || h === "logfwd" || h === "bgpwiz" || h === "ospfwiz" || h === "filterwiz") ? "wizards" : h || "dashboard";
  const a = h === "routers" ? arg || "" : "";
  document.querySelectorAll("#navItems [data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === v && (v !== "routers" || (b.dataset.arg || "") === a)));
  document.querySelectorAll("#navItems .nav-group").forEach((g) => {   // the open page's group stays open
    if (g.querySelector(".active") && !g.classList.contains("open")) { g.classList.add("open"); g.querySelector(".nav-cat").setAttribute("aria-expanded", "true"); }
  });
}
// --- UniFi (unifi.ui.com): sites with health, assigned to clients; devices per site -----------------------------------------
const uView = { org: "", q: "", open: null, problems: false, match: "" };
const fmtMac = (m) => (String(m || "").match(/.{2}/g) || []).join(":").toUpperCase();
const pct = (v) => v == null ? "—" : `${Number(v).toFixed(Number(v) >= 99.95 ? 0 : 2)}%`;
async function unifiPage() {
  let x;
  try { x = await api("/api/unifi"); } catch (e) { $("main").innerHTML = `<h1>UniFi</h1><p class="status err">${esc(e.message)}</p>`; return; }
  const tech = isTech();
  $("main").innerHTML = `<div class="row"><div><h1>UniFi / UISP</h1><p class="muted">${tech ? "Sites and devices from your UniFi and UISP connections. Assign each site of your own accounts to a client - client users see their own sites here."
      : "Your UniFi network: sites, devices and their health."}</p></div><span class="spacer"></span>
      ${tech ? `<button class="btn" type="button" id="uSync" ${x.running ? "disabled" : ""}>${x.running ? "Syncing..." : "Sync now"}</button>` : ""}</div>
    ${!x.configured && tech ? `<div class="card"><p>Add a UniFi or UISP connection on <a href="#admin">Admin &gt; Integrations &gt; UniFi &amp; UISP</a> to see sites here.</p></div>` : ""}
    <div class="card"><div class="row">
      ${tech ? `<select id="uOrg" aria-label="Client"><option value="">All clients</option><option value="none">Not assigned</option>${(x.orgs || []).map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("")}</select>` : ""}
      ${tech ? `<select id="uMatch" aria-label="Match"><option value="">All sites</option><option value="matched">Matched to a client</option>
        <option value="auto">Matched automatically</option><option value="manual">Chosen by hand</option><option value="none">Not matched</option>
        <option value="nomk">No MikroTik attached</option></select>` : ""}
      <input id="uQ" type="search" placeholder="Search sites, consoles, devices" value="${esc(uView.q)}" aria-label="Search">
      <label class="chk"><input type="checkbox" id="uProb" ${uView.problems ? "checked" : ""}> Offline or updates only</label><span class="spacer"></span>
      ${tech ? (x.accounts || []).filter((a) => a.last && !a.last.ok).map((a) => `<span class="small status err" title="${esc(a.last.detail)}">${esc(a.name)}: sync failed</span>`).join(" ") : ""}</div>
      <div class="table-wrap"><table><thead><tr><th>Site</th>${tech ? "<th>Client</th>" : ""}<th>Source</th><th>Devices</th><th>Offline</th><th>Updates</th><th>Clients</th><th>WAN uptime</th><th>ISP</th></tr></thead>
        <tbody id="uRows"></tbody></table></div></div>
    ${tech && x.unplaced && x.unplaced.length ? `<div class="card"><h2>Devices not matched to a site (${x.unplaced.length})</h2>
      <p class="small muted">These are on UniFi consoles that run several sites, and Ubiquiti's cloud API doesn't say which site each belongs to (and the console's own
        integration API wasn't reachable through the cloud connector). They're shown here for technicians only.</p>
      <div class="table-wrap"><table><thead><tr><th>Device</th><th>Console</th><th>Model</th><th>IP</th><th>Status</th><th>Firmware</th></tr></thead><tbody>
      ${x.unplaced.map((d) => `<tr><td>${esc(d.name)}<div class="small muted mono">${esc(fmtMac(d.mac))}</div></td><td>${esc(d.account)}${d.console ? ` / ${esc(d.console)}` : ""}</td><td>${esc(d.model || "")}</td>
        <td class="mono small">${esc(d.ip || "")}</td><td>${uStatus(d)}</td><td class="small">${esc(d.version || "")}${d.update_available ? ` <span class="pill up-run">→ ${esc(d.update_available)}</span>` : ""}</td></tr>`).join("")}
      </tbody></table></div></div>` : ""}`;
  if ($("uOrg")) $("uOrg").value = uView.org;
  if ($("uMatch")) $("uMatch").value = uView.match;
  // matched = the site is linked to a client: automatically (by name ...) or chosen by hand on this page
  const byMatch = (s) => !uView.match || (uView.match === "none" ? !s.org_id : uView.match === "matched" ? !!s.org_id
    : uView.match === "manual" ? !!s.org_id && !!s.manual : uView.match === "nomk" ? s.has_gateway && !!s.org_id && !s.has_mikrotik : !!s.org_id && !s.manual);
  const draw = () => {
    const q = uView.q.toLowerCase();
    const rows = x.sites.filter((s) => (!uView.org || (uView.org === "none" ? !s.org_id : String(s.org_id) === uView.org))
      && (!q || `${s.name} ${s.internal} ${s.console || ""} ${s.account || ""} ${s.org || ""} ${s.isp || ""} ${s.address || ""}`.toLowerCase().includes(q))
      && (!uView.problems || s.offline || s.updates) && byMatch(s));
    $("uRows").innerHTML = rows.map((s) => `<tr class="click" data-usite="${esc(s.id)}"><td><b>${esc(s.name)}</b>${s.type === "endpoint" ? ` <span class="pill">subscriber</span>` : ""}${s.internet_issues ? ` <span class="pill up-failed">internet issues</span>` : ""}${s.has_gateway && s.org_id && !s.has_mikrotik ? ` <span class="pill" title="UniFi gateway here, but this client has no MikroTik managed in TikManager">no MikroTik</span>` : ""}
        ${s.address ? `<div class="small muted">${esc(s.address)}</div>` : ""}${s.wan_ip ? `<div class="small muted mono" title="Public IP">${esc(s.wan_ip)}</div>` : ""}</td>
      ${tech ? `<td class="noclick">${canWrite() && !s.own_account ? `<select data-uassign="${esc(s.id)}" aria-label="Client for ${esc(s.name)}">
          <option value="auto">${s.manual ? "↺ Match automatically" : "— automatic —"}</option><option value="" ${s.manual && !s.org_id ? "selected" : ""}>— not assigned —</option>${(x.orgs || []).map((o) =>
        `<option value="${o.id}" ${o.id === s.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select>
          <div class="small muted">${s.matched ? esc(s.matched.startsWith("chosen") ? "chosen by hand" : s.matched === "name" ? "matched by name" : s.matched) : s.org_id ? "" : "no match"}</div>`
        : `${esc(s.org || "—")}${s.own_account ? ` <span class="small muted">(their own)</span>` : ""}`}</td>` : ""}
      <td class="small"><span class="pill">${s.kind === "uisp" ? "UISP" : "UniFi"}</span> ${esc(s.account || "")}${s.console ? `<div class="muted">${esc(s.console)}</div>` : ""}</td><td>${s.devices}</td>
      <td>${s.offline ? `<span class="status err">${s.offline}</span>${s.offline_since ? `<div class="small muted">since ${ago(s.offline_since)}</div>` : ""}` : `<span class="status ok">0</span>`}</td>
      <td>${s.updates ? `<span class="pill up-run">${s.updates}</span>` : "0"}</td>
      <td class="small">${s.wifi_clients != null || s.wired_clients != null ? `${(s.wifi_clients || 0) + (s.wired_clients || 0)} <span class="muted">(${s.wifi_clients || 0} WiFi · ${s.wired_clients || 0} wired)</span>` : "—"}</td>
      <td>${pct(s.wan_uptime)}</td><td class="small">${esc(s.isp || "—")}</td></tr>
      ${uView.open === s.id ? `<tr class="u-detail"><td colspan="${tech ? 9 : 8}"><div id="uDev"><p class="small muted">Loading devices...</p></div></td></tr>` : ""}`).join("")
      || `<tr><td colspan="9" class="muted">${x.sites.length ? "Nothing matches." : tech ? "No sites yet - sync, or check the API key." : "No UniFi sites are assigned to you yet."}</td></tr>`;
    if (uView.open && $("uDev")) loadUDevices(uView.open);
  };
  draw();
  $("uQ").addEventListener("input", (e) => { uView.q = e.target.value; draw(); });
  $("uProb").addEventListener("change", (e) => { uView.problems = e.target.checked; draw(); });
  $("uOrg")?.addEventListener("change", (e) => { uView.org = e.target.value; draw(); });
  $("uMatch")?.addEventListener("change", (e) => { uView.match = e.target.value; draw(); });
  $("uRows").addEventListener("click", (e) => {
    if (e.target.closest(".noclick")) return;
    const tr = e.target.closest("[data-usite]");
    if (tr) { uView.open = uView.open === tr.dataset.usite ? null : tr.dataset.usite; draw(); }
  });
  $("uRows").addEventListener("change", async (e) => {
    const sel = e.target.closest("[data-uassign]");
    if (!sel) return;
    try {
      await post("/api/unifi/assign", { site: sel.dataset.uassign, org_id: sel.value === "auto" ? "auto" : sel.value ? +sel.value : null });
      if (sel.value === "auto") setTimeout(unifiPage, 2500); else { const s = x.sites.find((y) => y.id === sel.dataset.uassign); s.org_id = sel.value ? +sel.value : null; s.manual = true; s.matched = "chosen"; }
    } catch (err) { alert(err.message); unifiPage(); }
  });
  $("uSync")?.addEventListener("click", async () => {
    $("uSync").disabled = true; $("uSync").textContent = "Syncing...";
    try { await post("/api/unifi/sync"); } catch (err) { alert(err.message); }
    unifiPage(); refreshNavCounts();
  });
}
const uStatus = (d) => { const on = String(d.status || "").toLowerCase() === "online";
  return `<span class="small ${on ? "status ok" : "status err"}"><span class="dot ${on ? "on" : "off"}"></span>${esc(d.status || "unknown")}</span>${!on && d.offline_since ? `<div class="small muted">since ${ago(d.offline_since)}</div>` : ""}`; };
async function loadUDevices(key) {
  let r;
  try { r = await api(`/api/unifi/sites/${encodeURIComponent(key)}`); } catch (e) { if ($("uDev")) $("uDev").innerHTML = `<p class="status err small">${esc(e.message)}</p>`; return; }
  if (!$("uDev") || uView.open !== key) return;
  $("uDev").innerHTML = r.devices.length ? `<div class="table-wrap"><table><thead><tr><th>Device</th><th>Model</th><th>IP</th><th>Status</th><th>Firmware</th><th>Up since</th></tr></thead><tbody>
    ${r.devices.map((d) => `<tr><td><b>${esc(d.name)}</b>${d.is_console ? ` <span class="pill">console</span>` : ""}<div class="small muted mono">${esc(fmtMac(d.mac))}</div></td>
      <td>${esc(d.model || d.shortname || "")}</td><td class="mono small">${esc(d.ip || "")}</td><td>${uStatus(d)}</td>
      <td class="small">${esc(d.version || "")}${d.update_available ? ` <span class="pill up-run" title="Update available">→ ${esc(d.update_available)}</span>` : ""}</td>
      <td class="small">${d.startup_time && String(d.status).toLowerCase() === "online" ? esc(new Date(d.startup_time).toLocaleString()) : ""}</td></tr>`).join("")}</tbody></table></div>`
    : `<p class="small muted">No devices matched to this site.</p>`;
}

// The top-bar "Customer" pulldown: pick one customer and the whole app (every page + the nav counts) follows.
async function setupCustomerPicker() {
  const multiClient = me.kind === "client" && (me.orgs || []).length > 1;   // a client login assigned to several clients
  if (!isTech() && !multiClient) return;   // single-org client users are locked to their one org; no picker
  const sel = $("custSel");
  if (!sel) return;
  let orgs = [];
  try { orgs = await api("/api/orgs"); } catch { return; }
  sel.innerHTML = `<option value="">${isTech() ? "All customers" : "All my clients"}</option>` + orgs.map((o) => `<option value="${o.id}">${esc(o.name)}</option>`).join("");
  if (appOrg && !orgs.some((o) => String(o.id) === appOrg)) { appOrg = ""; try { localStorage.setItem("tm.customer", ""); } catch { /* private */ } }
  sel.value = appOrg;
  $("custWrap").classList.remove("hidden");
  $("custWrap").classList.toggle("allcust", !appOrg);
  sel.addEventListener("change", () => {
    appOrg = sel.value;
    try { localStorage.setItem("tm.customer", appOrg); } catch { /* private */ }
    $("custWrap").classList.toggle("allcust", !appOrg);
    refreshNavCounts();                                     // nav badges follow the customer too
    go(view, location.hash.slice(1).split("/")[1] || "");  // re-render the open page, now scoped
  });
}

async function refreshNavCounts() {
  try {
    const devs = (await api("/api/devices")).filter((d) => d.state === "adopted");
    navCounts.devices = devs.length;
    for (const k of ["ap", "router", "switch"]) navCounts[k] = devs.filter((d) => d.kind === k).length;
    if (me.unifi) { const u = await api("/api/unifi").catch(() => null); navCounts.unifi = u ? u.sites.filter((s) => s.offline).length || "" : ""; }
    if (isTech()) {
      const a = await api("/api/alerts").catch(() => null);
      navCounts.alerts = a ? a.open.length : 0;
    }
  } catch (e) { return; }
  renderNav();
}
const VIEWS = { isps: ispsPage, checks: checksPage, messages: messagesPage, health: healthPage, cellular: cellularPage, wifi: wifiPage, gateways: gatewaysPage, gateway: gatewayPage, gwmaster: gatewayMasterPage, gwtunnel: gwTunnelWizard, compliance: compliancePage, blocking: blockingPage, vulns: vulnsPage, unifi: unifiPage, dashboard, routers, sites, subnets: subnetsPage, discovered: discoveredPage, security: securityPage, logs: logsPage, alerts: alertsPage, tasks: tasksView, vpns: vpnsView, vpn: vpnView, wizards: wizardsLanding, wgbuild: wgbuildView, ipsec: ipsecView, mpls: mplsView, mplscore: mplsCoreView, dualwan: dualWanView, logfwd: logFwdView, bgpwiz: bgpWizView, ospfwiz: ospfWizView, filterwiz: filterWizView, diag: diagView, upgrades: upgradesView, backups: backupsView, clients, users, audit, billing: billingPage, tunnels: tunnelsView, admin: (tab) => admin(tab || undefined) };
let navSeq = 0;   // bumped on every go(); a page load that finishes after a newer go() is stale and must not arm its auto-refresh
async function go(v, arg) {
  const seq = ++navSeq;
  view = v;
  rView.hold = false;
  // installed PWA: the header auto-hides on the dashboard (clean), but stays pinned open elsewhere so there's always a
  // way back (its brand/home link). The board tabs handle moving between dashboards.
  if (document.documentElement.hasAttribute("data-pwa")) document.documentElement.classList.toggle("pwa-pin", v !== "dashboard");
  clearInterval(timer);
  history.replaceState(null, "", arg != null && arg !== "" ? `#${v}/${arg}` : `#${v}`);
  navActive();
  try {
    await (v === "router" ? router(arg) : VIEWS[v](arg));
    // a newer navigation started while this page was still loading: don't arm a stale auto-refresh. Otherwise a slow
    // router load that resolves after you've moved on would set a 30 s timer that keeps re-rendering that router over
    // whatever page you're now on - and since `timer` only holds the last one, overlapping loads leak uncancellable ones.
    if (seq !== navSeq) return;
    // auto-refresh, skipped while someone is typing in a field on the page
    // the dashboard refreshes the board on screen (not the last one picked - another tab may have changed that) and keeps
    // the scroll position
    // Ports is skipped too: the 30 s rebuild would wipe a port selection, a half-set VLAN change or the scroll position.
    if (v === "dashboard" || v === "router") timer = setInterval(() => { if (rView.hold || vpnHold || (v === "router" && (rView.rtab === "remote" || rView.rtab === "ports")) || document.activeElement?.closest?.("#main input, #main select, #main textarea")) return;
      const y = window.scrollY, board = v === "dashboard" ? $("main").dataset.board || arg : null;
      (v === "router" ? router(arg) : dashboard(board)).then(() => { if (v === "dashboard" && $("main").dataset.board === board) window.scrollTo({ top: y }); }).catch(() => {}); }, 30000);
    if (v === "upgrades") timer = setInterval(() => {
      if ($("dlg").open || document.hidden || $("upTicketPanel")?.open || document.activeElement?.closest?.("#main input, #main select")) return;
      const y = window.scrollY, jobs = $("upJobs")?.querySelector(".scroll-y"), jy = jobs ? jobs.scrollTop : 0;
      upgradesView().then(() => { window.scrollTo({ top: y }); const j = $("upJobs")?.querySelector(".scroll-y"); if (j) j.scrollTop = jy; }).catch(() => {}); }, 20000);
    // Site-to-site VPN list: fresh tunnel states every 30 s (not while a restart is armed or a filter is being used)
    if (v === "health") timer = setInterval(() => { if (hView.busy || document.hidden || document.activeElement?.closest?.("#main input, #main select")) return; healthPage().catch(() => {}); }, 60000);
    if (v === "tunnels") timer = setInterval(() => { if (document.hidden || document.activeElement?.closest?.("#main input, #main select")) return; const y = window.scrollY; tunnelsView().then(() => window.scrollTo({ top: y })).catch(() => {}); }, 5000);
    if (v === "vpns") timer = setInterval(() => { if (vpnHold || document.hidden || document.activeElement?.closest?.("#main input, #main select, #main textarea")) return;
      (vpnTab === "found" ? vpnFound() : vpnsView()).catch(() => {}); }, 30000);
  } catch (e) { if (seq === navSeq) $("main").innerHTML = `<p class="status err">${esc(e.message)}</p>`; }
}

// keep --stick-top = the sticky top bar's height (it grows when the update banner shows), for panels that stick below it
function trackStickyTop() {
  const bar = document.querySelector(".top-sticky");
  if (!bar) return;
  const set = () => document.documentElement.style.setProperty("--stick-top", `${bar.offsetHeight}px`);
  set();
  if (window.ResizeObserver) new ResizeObserver(set).observe(bar);
}

async function init() {
  trackStickyTop();
  me = await api("/api/me");
  // the account bubble (top bar): the person's Microsoft profile photo if we have one, else their initials. Clicking it
  // opens a flyout with their name / email / role and Sign out (Microsoft-account style).
  const who = me.name || me.email || "";
  const avInit = who.split(/[\s@.]+/).filter(Boolean).map((w) => w[0]).slice(0, 2).join("").toUpperCase();
  const avHtml = me.photo ? `<img src="${esc(me.photo)}" alt="">` : esc(avInit || "?");
  $("acctAv").innerHTML = avHtml;
  $("acctPop").innerHTML = `<div class="acct-head"><span class="avatar acct-av-lg">${avHtml}</span>
      <div class="acct-id"><b>${esc(who)}</b>${me.email ? `<span class="small muted">${esc(me.email)}</span>` : ""}
      <span class="small muted">${me.kind === "tech" ? esc(me.role_name || me.role) : esc((me.org || "Client") + " · " + (me.role_name || me.role))}</span></div></div>
    ${me.passkeys && window.TMPasskey?.supported() ? `<button class="btn" type="button" id="acctPasskeys">Passkeys</button>` : ""}
    <button class="btn" type="button" id="logout">Sign out</button>`;
  $("acctPasskeys")?.addEventListener("click", () => { $("acctPop").classList.add("hidden"); passkeysDialog(); });
  $("acctBtn").addEventListener("click", (e) => { e.stopPropagation(); const open = $("acctPop").classList.toggle("hidden") === false; $("acctBtn").setAttribute("aria-expanded", String(open)); closeBell(); closeHelp(); });
  $("logout").addEventListener("click", async () => { const r = await post("/api/logout"); location.href = r.entra_logout || "/login"; });
  $("navAvatar").innerHTML = avHtml;
  $("navName").textContent = who;
  $("navRole").textContent = me.kind === "tech" ? me.role_name || me.role
    : `${me.org || "Client"} · ${me.role_name || me.role}`;
  $("navUser").hidden = false;
  if (isTech() && me.role === "none" && !me.is_admin) {
    $("main").innerHTML = `<div class="card"><h1>Waiting for a role</h1><p>You're signed in, but your account doesn't have a role yet. An administrator gives you one on
      Admin &gt; Technicians - then reload this page.</p></div>`;
    $("navItems").innerHTML = "";
    return;
  }
  // appearance: the person's saved choice (theme.js already applied this browser's last one)
  if (me.prefs) window.setAppearance(me.prefs);
  window.loadMods?.();   // fetch installed mods + apply the person's active one (mods.js already painted the cached choice)
  $("appearanceBtn").addEventListener("click", showAppearance);
  // PWA install nudge: a dot on the appearance button when the app can be installed and the person hasn't dismissed it.
  const updatePwaNudge = () => {
    const el = $("apNudge"); if (!el) return;
    let dismissed = false; try { dismissed = localStorage.getItem("pwaNudgeDismissed") === "1"; } catch {}
    el.hidden = !(window.TM_INSTALL && !document.documentElement.hasAttribute("data-pwa") && !dismissed);
  };
  window.updatePwaNudge = updatePwaNudge;
  document.addEventListener("tm-installable", updatePwaNudge);   // browser says it can be installed
  document.addEventListener("tm-installed", () => { try { localStorage.setItem("pwaNudgeDismissed", "1"); } catch {} updatePwaNudge(); });
  updatePwaNudge();
  // PWA: the pull tab pins the auto-hiding header open / closed (hover-reveal is handled in CSS)
  $("pwaTab")?.addEventListener("click", () => {
    const open = document.documentElement.classList.toggle("pwa-head");
    $("pwaTab").setAttribute("aria-expanded", String(open));
  });
  // phone: the menu slides in; choosing a page or tapping beside it closes it
  $("menuBtn").addEventListener("click", (e) => { e.stopPropagation(); $("nav").classList.toggle("open"); });
  document.querySelector(".content").addEventListener("click", () => $("nav").classList.remove("open"));
  $("devBadge").classList.toggle("hidden", !me.dev);
  if (me.viewing_as) {   // look-only: every change is refused by the server; the banner says so and stops it
    $("viewAsText").textContent = `Viewing as ${me.email}${me.org ? ` (${me.org}, ${me.role === "admin" ? "client admin" : "viewer"})` : ""} - this is exactly what they see. Read-only: nothing can be changed.`;
    $("viewAsBar").classList.remove("hidden");
    $("viewAsStop").addEventListener("click", async () => { try { await post("/api/view-as/stop"); } catch (e) { /* signed out */ } location.href = "/#users"; location.reload(); });
  }
  $("navVersion").textContent = me.version ? `TikManager ${me.version}` : "";
  // the installed version, next to the logo, for everyone
  $("verChip").textContent = me.version ? `v${me.version}` : "";
  $("verChip").classList.toggle("hidden", !me.version);
  showUpdate(me.update);
  watchUpdates();
  renderNav();
  $("navItems").addEventListener("click", (e) => {
    const t = e.target.closest("[data-toggle]");
    if (t) {   // open / close a group (remembered in this browser)
      const g = t.closest(".nav-group"), isOpen = !g.classList.contains("open"), open = navOpen();
      g.classList.toggle("open", isOpen); t.setAttribute("aria-expanded", String(isOpen));
      isOpen ? open.add(t.dataset.toggle) : open.delete(t.dataset.toggle);
      try { localStorage.setItem("tmNavOpen", JSON.stringify([...open])); } catch (err) { /* private window */ }
      return;
    }
    const b = e.target.closest("[data-view]");
    if (b) { $("nav").classList.remove("open"); window.scrollTo({ top: 0 }); go(b.dataset.view, b.dataset.arg); }   // a menu click starts at the top
  });
  setupCustomerPicker();
  refreshNavCounts();
  setInterval(refreshNavCounts, 60000);
  refreshBell();
  setInterval(refreshBell, 120000);
  $("bellBtn").addEventListener("click", (e) => { e.stopPropagation(); bellPop(); });
  setupHelpMenu();
  const closeAcct = () => { $("acctPop")?.classList.add("hidden"); $("acctBtn")?.setAttribute("aria-expanded", "false"); };
  document.addEventListener("click", (e) => { if (!e.target.closest(".bell-wrap")) closeBell(); if (!e.target.closest(".help-wrap")) closeHelp(); if (!e.target.closest(".acct-wrap")) closeAcct(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeBell(); closeHelp(); closeAcct(); } });
  whatsNew(false);
  const route = () => {
    const [h, arg] = location.hash.slice(1).split("/");
    if (h === "router" && arg) go("router", arg); else if (h === "vpn" && arg) go("vpn", arg); else if (h === "gateway" && arg) go("gateway", arg); else if ((h === "wgbuild" || h === "ipsec" || h === "mpls" || h === "mplscore" || h === "dualwan" || h === "logfwd" || h === "bgpwiz" || h === "ospfwiz" || h === "filterwiz" || h === "diag") && arg) go(h, arg); else if ((h === "admin" || h === "routers" || h === "dashboard") && arg) go(h, arg); else go(VIEWS[h] && h !== "vpn" ? h : "dashboard");
  };
  window.addEventListener("hashchange", route);   // links, typed URLs and Back (go() uses replaceState, which doesn't fire this)
  let next = "";   // a link (an alert's "Show in 3D", a router's page) that had to go through sign-in first: login.js kept it
  try { next = sessionStorage.getItem("tm.next") || ""; sessionStorage.removeItem("tm.next"); } catch { /* private window */ }
  if (!location.hash && /^#at\/[a-z]+\/\d+$/.test(next)) { location.replace("/ipam" + next); return; }
  if (!location.hash && /^#[a-z]+(\/[\w-]+)*$/.test(next)) history.replaceState(null, "", next);
  // "Start in IPAM" (a checkbox on the IPAM dashboard): the first time TikManager opens in this tab, go to IPAM. Once per tab, so
  // "Back to TikManager" from IPAM stays here.
  let first = false;
  try { first = !sessionStorage.getItem("tm.home"); sessionStorage.setItem("tm.home", "1"); } catch { /* private window */ }
  const launched = !location.hash || (location.hash === "#dashboard/mine" && matchMedia("(display-mode: standalone)").matches);   // the installed app starts there
  if (first && launched && !next && me.prefs?.home === "ipam" && navOk("ipam")) { location.replace("/ipam"); return; }
  startDecorateObserver();   // icon-chip metric tiles + card-header icons, app-wide, after every render
  route();
}
init().catch(() => {});
