"use strict";
// Routing pages (experimental): Router Wizard > BGP, OSPF and Route Filter (routingbuild.py), and Diagnostics > Traceroute
// (traceroute.py, drawn by globe.js) and BGP Config Checker (bgpcheck.py). Loaded before app.js; uses its helpers (api, post,
// esc, go, can ...) only once a page is opened.

const RW = {
  bgp: { view: "bgpwiz", title: "BGP", add: "New connection", what: "Connection", icon: "network",
    intro: `Connect a router to a BGP neighbor: your internet provider, another company's router, or another of your own routers (both ends are then set up together).
      Filters are part of it: only the networks you list are announced, and only the routes you choose are accepted.` },
  ospf: { view: "ospfwiz", title: "OSPF", add: "New area", what: "Setup", icon: "sites",
    intro: `Let a client's routers learn each other's networks by themselves. Pick the routers, the interfaces that join them and the networks to share -
      one area, the same settings and key everywhere.` },
  filter: { view: "filterwiz", title: "Route Filter", add: "New filter", what: "Filter", icon: "security",
    intro: `Choose which routes a BGP connection or OSPF instance takes in or sends out, and change them on the way (preference, MED, AS path).
      Try a route against the rules before anything touches the router.` },
};
let rwEdit = false;   // "Edit settings" on an applied setup re-opens the form filled in
const bgpWizView = (arg) => rwView("bgp", arg), ospfWizView = (arg) => rwView("ospf", arg), filterWizView = (arg) => rwView("filter", arg);
const rwHere = (kind, arg) => location.hash === `#${RW[kind].view}${arg ? `/${arg}` : ""}`;

async function rwView(kind, arg) {
  if (!arg) { rwEdit = false; return rwList(kind); }
  if (arg === "new") return rwForm(kind, null, []);
  let x;
  try { x = await api(`/api/routing-builds/${arg}`); } catch { return go(RW[kind].view); }
  if (x.build.kind !== kind) return go(RW[x.build.kind].view, String(x.build.id));
  if (x.build.status !== "draft" && !rwEdit) return rwStatus(kind, x.build);
  return rwForm(kind, x.build, x.candidates);
}

async function rwList(kind) {
  const k = RW[kind], rows = await api(`/api/routing-builds?kind=${kind}`);
  $("main").innerHTML = `<p><a href="#wizards">← Router Wizard</a></p>
    <div class="row"><h1>${k.title}</h1> <span class="pill">Experimental</span><span class="spacer"></span>
      ${can("config") ? `<button class="btn primary" type="button" id="rwNew">${k.add}</button>` : ""}</div>
    <p class="muted">${k.intro} Routers are backed up first, a change that cuts a router off is undone by the router itself, and everything is tagged so it can be removed again.
      <b>Experimental - try it on a router that isn't critical first.</b></p>
    <div class="card">${rows.length ? `<div class="table-wrap"><table><thead><tr><th>${k.what}</th><th>Client</th><th>Routers</th><th>Status</th><th>Working</th><th>Last applied</th></tr></thead><tbody>
      ${rows.map((b) => `<tr class="click" data-rw="${b.id}"><td><b>${esc(b.name)}</b></td><td>${esc(b.org)}</td><td>${b.devices.map((d) => esc(d.name)).join(", ") || "—"}</td>
        <td>${vpnPill(b.status)}${b.last_error ? `<div class="small status err">${esc(b.last_error)}</div>` : ""}</td><td>${rwLive(b)}</td>
        <td class="small">${b.last_applied ? ago(b.last_applied) : "never"}</td></tr>`).join("")}
      </tbody></table></div>` : `<p class="muted">Nothing here yet.${can("config") ? ` Click ${k.add} to start.` : ""}</p>`}</div>`;
  $("rwNew")?.addEventListener("click", () => go(k.view, "new"));
  document.querySelectorAll("[data-rw]").forEach((r) => r.addEventListener("click", () => go(k.view, r.dataset.rw)));
  clearTimeout(window._rwT);
  if (rows.some((b) => b.busy)) window._rwT = setTimeout(() => { if (rwHere(kind)) rwList(kind); }, 3000);
}
const rwLive = (b) => b.status !== "active" ? "—" : !b.live.length ? `<span class="muted">Checking…</span>`
  : b.live.every((l) => l.ok) ? `<span class="status ok">Yes</span>` : `<span class="status warn">${b.live.filter((l) => !l.ok).length} of ${b.live.length} not yet</span>`;

// --- the status page of something that has been applied -----------------------------------------------------------------
function rwSummary(kind, c, names) {
  const kv = (a, b) => `<div class="kv"><span>${a}</span><span>${b}</span></div>`, dev = (id) => esc(names[id] || "?");
  if (kind === "bgp") {
    const recv = Object.fromEntries(RW_RECEIVE), side = (p) => kv("Announces", c[p + "networks"].map(esc).join(", ") || "nothing") + kv("Accepts", esc(recv[c[p + "receive"]]) + (c[p + "accept"].length ? `: ${c[p + "accept"].map(esc).join(", ")}` : ""))
      + (c[p + "originate"] !== "never" ? kv("Default route", "given to the neighbor") : "");
    return `<div class="grid2"><div><h3>${dev(c.device_id)}</h3>${kv("AS", c.local_as)}${kv("Address", esc(c.local_addr || "automatic"))}${side("")}</div>
      <div><h3>${c.peer_device_id ? dev(c.peer_device_id) : "Neighbor"}</h3>${kv("AS", c.remote_as)}${kv("Address", esc(c.remote_addr))}${c.peer_device_id ? side("peer_") : ""}</div></div>`;
  }
  if (kind === "ospf") return kv("Area", esc(c.area)) + kv("Key on the links", c.auth ? "yes" : "no") + `<div class="table-wrap"><table><thead><tr><th>Router</th><th>Router ID</th><th>Links</th><th>Shared networks</th></tr></thead><tbody>
    ${c.members.map((m) => `<tr><td>${dev(m.device_id)}</td><td class="mono small">${esc(m.router_id)}</td><td class="small">${m.links.map(esc).join(", ")}</td><td class="small">${m.lans.map(esc).join(", ") || "—"}</td></tr>`).join("")}</tbody></table></div>`;
  return kv("Router", dev(c.device_id)) + kv("Used by", c.target.type === "none" ? "nothing yet" : esc(c.target.name)) + kv("Direction", c.direction === "in" ? "routes coming in" : "routes going out")
    + kv("Rules", c.rules.length) + kv("Everything else", c.final === "accept" ? "accepted" : "rejected");
}

function rwStatus(kind, b) {
  const k = RW[kind], names = Object.fromEntries(b.devices.map((d) => [d.id, d.name]));
  $("main").innerHTML = `<p><a href="#${k.view}">← ${k.title}</a></p>
    <div class="row"><h1>${esc(b.name)}</h1> <span class="pill">Experimental</span> ${vpnPill(b.status)}</div>
    ${b.busy ? `<div class="card"><p class="muted">${esc(b.step || "Working…")}</p></div>` : b.last_error ? `<div class="card"><p class="status err">${esc(b.last_error)}</p></div>` : ""}
    ${b.status === "active" ? `<div class="card"><div class="row"><h2>Is it working?</h2><span class="spacer"></span><span class="small muted">${b.checked_at ? `checked ${ago(b.checked_at)}` : ""}</span></div>
      ${b.live.length ? b.live.map((l) => `<div class="kv"><span>${esc(l.device)}</span><span class="status ${l.ok ? "ok" : "warn"}">${esc(l.text)}</span></div>`).join("") : `<p class="muted">Checking…</p>`}</div>` : ""}
    <div class="card"><h2>Settings</h2><div class="kv"><span>Client</span><span>${esc(b.org)}</span></div>${rwSummary(kind, b.config, names)}
      ${can("config") ? `<div class="actions"><button class="btn primary" type="button" data-act="edit" ${b.busy ? "disabled" : ""}>Edit settings</button><button class="btn" type="button" data-act="apply" ${b.busy ? "disabled" : ""}>${b.status === "disabled" ? "Turn on" : "Apply again"}</button>
        ${b.status !== "disabled" ? `<button class="btn" type="button" data-act="disable" ${b.busy ? "disabled" : ""}>Disable</button>` : ""}<button class="btn danger" type="button" data-act="delete" ${b.busy ? "disabled" : ""}>Delete</button>
        <span class="status" id="rwSay"></span></div>` : ""}</div>`;
  let armed = false;
  document.querySelectorAll("[data-act]").forEach((x) => x.addEventListener("click", async () => {
    const act = x.dataset.act;
    if (act === "edit") { rwEdit = true; return rwView(kind, String(b.id)); }
    if (act === "delete" && !armed) { armed = true; x.textContent = "Click again to delete"; return; }
    try {
      await post(`/api/routing-builds/${b.id}/${act}`);
      if (act === "delete") go(k.view); else rwView(kind, String(b.id));
    } catch (e) { $("rwSay").textContent = e.message; $("rwSay").className = "status err"; }
  }));
  clearTimeout(window._rwT);
  window._rwT = setTimeout(function again() {
    if (!rwHere(kind, b.id) || rwEdit) return;
    if (armed) { window._rwT = setTimeout(again, 4000); return; }   // don't redraw the button someone is about to click again
    rwView(kind, String(b.id));
  }, b.busy ? 2000 : 8000);
}

// --- the form -------------------------------------------------------------------------------------------------------------
const RW_RECEIVE = [["private", "Private networks only (10.x, 172.16-31.x, 192.168.x)"], ["list", "Only the networks I list"], ["default", "Only a default route"],
  ["internet", "The full internet table (bogus routes removed)"], ["all", "Everything"], ["none", "Nothing"]];
const RW_LIMITS = [["", "No limit"], ["10", "10 routes"], ["100", "100 routes"], ["1000", "1,000 routes"], ["10000", "10,000 routes"], ["100000", "100,000 routes"], ["1000000", "1 million routes"], ["10000000", "10 million routes"]];
const RW_EMPTY = {
  bgp: () => ({ rel: "isp", device_id: 0, peer_device_id: 0, local_as: "", remote_as: "", local_addr: "", remote_addr: "", router_id: "", peer_router_id: "", multihop: false, firewall: true,
    networks: "", receive: "default", accept: "", originate: "never", pass_on: false, peer_networks: "", peer_receive: "private", peer_accept: "", peer_originate: "never", peer_pass_on: false,
    blackhole: false, prefer: "normal", limit: "100" }),
  ospf: () => ({ area: "0.0.0.0", net_type: "broadcast", auth: true, firewall: true, members: [rwMember(), rwMember()] }),
  filter: () => ({ device_id: 0, direction: "in", target: { type: "none", name: "" }, final: "reject", rules: [rwRule()] }),
};
const rwMember = () => ({ device_id: 0, router_id: "", links: [], lans: [], cost: "", default: false, static: false });
const rwRule = (match = {}, action = "accept", note = "", set = {}) => ({ match: { how: "within", ...match }, set, action, note });
const rwNet = (cidr) => {   // "192.168.88.1/24" -> "192.168.88.0/24"
  const [a, p] = String(cidr).split("/"), n = a.split(".").reduce((x, o) => x * 256 + +o, 0), size = 2 ** (32 - (p == null ? 32 : +p)), f = Math.floor(n / size) * size;
  return `${[24, 16, 8, 0].map((s) => Math.floor(f / 2 ** s) % 256).join(".")}/${p == null ? 32 : p}`;
};
const rwAddrs = (f) => (f?.interfaces || []).filter((i) => !i.disabled).flatMap((i) => i.addresses.map((a) => ({ a, ip: a.split("/")[0], net: rwNet(a), iface: i.name })));

async function rwForm(kind, build, cands) {
  const k = RW[kind], here = build ? String(build.id) : "new";
  let orgs = [];
  if (!build) {
    try { orgs = await api("/api/orgs"); } catch { orgs = []; }
    if (!orgs.length) { $("main").innerHTML = `<p><a href="#${k.view}">← ${k.title}</a></p><div class="card"><p class="muted">Add a client first.</p></div>`; return; }
  }
  const cfg = { ...RW_EMPTY[kind](), ...(build ? JSON.parse(JSON.stringify(build.config)) : {}) };
  if (kind === "bgp" && build) {
    for (const f of ["networks", "accept", "peer_networks", "peer_accept"]) cfg[f] = [].concat(cfg[f] || []).join("\n");
    cfg.rel = cfg.peer_device_id ? "own" : ["default", "internet"].includes(cfg.receive) ? "isp" : "other";
  }
  const st = { org_id: build ? build.org_id : orgs[0].id, name: build ? build.name : "", key: "", clear_key: false, cfg, facts: {}, err: {}, preview: null, route: { prefix: "", protocol: "bgp", as_path: "", communities: "" }, tried: null };
  const alive = () => rwHere(kind, here) && (!build || build.status === "draft" || rwEdit);
  const picked = () => kind === "ospf" ? cfg.members.map((m) => m.device_id) : [cfg.device_id, kind === "bgp" && cfg.rel === "own" ? cfg.peer_device_id : 0];
  const loadCands = async () => { try { cands = (await api(`/api/routing-candidates?org_id=${st.org_id}`)).candidates; } catch { cands = []; } };
  const loadFacts = async (id) => {
    if (!id || st.facts[id] || st.err[id] === "") return;
    st.err[id] = "";
    try { st.facts[id] = await api(`/api/devices/${id}/routing-facts`); delete st.err[id]; } catch (e) { st.err[id] = e.message; }
    if (!alive()) return;
    suggest(); draw();
  };
  const set = (path, v) => { const p = path.split("."), last = p.pop(); p.reduce((o, x) => o[x], cfg)[last] = v; };
  const get = (path) => path.split(".").reduce((o, x) => o?.[x], cfg) ?? "";

  // fill in what the routers themselves can tell; never over something typed
  const suggest = () => {
    const rid = (id) => { const f = st.facts[id]; return f ? f.bgp[0]?.router_id || f.ospf[0]?.router_id || (rwAddrs(f).find((x) => /^(10|192|172)\./.test(x.ip)) || rwAddrs(f)[0] || {}).ip || "" : ""; };
    if (kind === "ospf") return cfg.members.forEach((m) => { if (!m.router_id) m.router_id = rid(m.device_id); });
    if (kind !== "bgp") return;
    const a = st.facts[cfg.device_id], b = cfg.rel === "own" && st.facts[cfg.peer_device_id];
    if (a) { cfg.local_as ||= a.bgp[0]?.as || ""; cfg.router_id ||= rid(cfg.device_id); }
    if (b) { cfg.remote_as ||= b.bgp[0]?.as || ""; cfg.peer_router_id ||= rid(cfg.peer_device_id); }
    if (a && b && !cfg.local_addr && !cfg.remote_addr) {   // the two share a network: that's where they meet
      const inside = (x) => /^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(x.ip);   // rather a private network than the internet side
      for (const x of rwAddrs(a).sort((p, q) => inside(q) - inside(p))) { const y = rwAddrs(b).find((q) => q.net === x.net && q.ip !== x.ip); if (y) { cfg.local_addr = x.ip; cfg.remote_addr = y.ip; break; } }
    }
  };

  // --- small pieces of markup; data-f = where the value lives in cfg, data-r = redraw when it changes
  const inp = (label, f, o = {}) => `<label class="field">${label} <input data-f="${f}" maxlength="${o.max || 60}" value="${esc(get(f))}" placeholder="${esc(o.ph || "")}" spellcheck="false" autocomplete="off" ${o.list ? `list="${o.list}"` : ""} ${o.num ? `inputmode="numeric"` : ""}></label>`;
  const sel = (label, f, opts, redraw) => `<label class="field">${label} <select data-f="${f}" ${redraw ? "data-r" : ""}>${opts.map(([v, t]) => `<option value="${esc(v)}" ${String(get(f)) === String(v) ? "selected" : ""}>${esc(t)}</option>`).join("")}</select></label>`;
  const chk = (label, f, redraw) => `<label class="chk"><input type="checkbox" data-f="${f}" ${redraw ? "data-r" : ""} ${get(f) ? "checked" : ""}> ${label}</label>`;
  const area = (label, f, ph) => `<label class="field">${label} <textarea data-f="${f}" rows="3" spellcheck="false" placeholder="${esc(ph)}">${esc(get(f))}</textarea></label>`;
  const router = (label, f) => sel(label, f, [["0", "Pick a router…"], ...cands.map((d) => [d.id, d.name + (d.online ? "" : " (offline)")])], true)
    + (+get(f) && !st.facts[get(f)] ? `<p class="small ${st.err[get(f)] ? "status err" : "muted"}">${esc(st.err[get(f)] || "Reading the router…")}</p>` : "");
  const list = (id, f) => `<datalist id="${id}">${rwAddrs(f).map((x) => `<option value="${esc(x.ip)}">${esc(x.iface)}</option>`).join("")}</datalist>`;
  const netChips = (f, id) => { const nets = [...new Set(rwAddrs(st.facts[id]).map((x) => x.net))].filter((n) => !String(get(f)).includes(n)); return nets.length ? `<div class="rw-chips">${nets.slice(0, 12).map((n) => `<button type="button" class="btn small" data-net="${f}" data-v="${esc(n)}">+ ${esc(n)}</button>`).join("")}</div>` : ""; };
  const ifChips = (f, facts) => `<div class="rw-chips">${facts.interfaces.filter((i) => !i.disabled && (i.addresses.length || get(f).includes(i.name))).map((i) =>
    `<label class="chk rw-if"><input type="checkbox" data-list="${f}" data-v="${esc(i.name)}" ${get(f).includes(i.name) ? "checked" : ""}> ${esc(i.name)} <span class="small muted">${esc(i.addresses[0] || "")}</span></label>`).join("") || `<span class="small muted">No interface with an address.</span>`}</div>`;

  const side = (p, id) => `${area("Networks to announce", p + "networks", "One per line, such as 192.0.2.0/24")}${netChips(p + "networks", id)}
    ${sel("Routes to accept from the other side", p + "receive", RW_RECEIVE, true)}${get(p + "receive") === "list" ? area("Networks to accept", p + "accept", "One per line") : ""}
    ${sel("Give the other side a default route", p + "originate", [["never", "No"], ["if-installed", "Yes, while this router has one"], ["always", "Yes, always"]])}
    ${chk("Also pass on routes learned from other BGP neighbors", p + "pass_on")}`;

  const body = {
    bgp: () => {
      const own = cfg.rel === "own", a = st.facts[cfg.device_id], ibgp = cfg.local_as && String(cfg.local_as) === String(cfg.remote_as);
      return `<div class="card"><h2>Who is the neighbor?</h2><div class="seg" role="group">${[["isp", "Internet provider"], ["own", "Another of our routers"], ["other", "Someone else's router"]].map(([v, t]) => `<button type="button" data-rel="${v}" class="${cfg.rel === v ? "on" : ""}" aria-pressed="${cfg.rel === v}">${t}</button>`).join("")}</div>
          <p class="small muted">${own ? "Both routers are set up together, with matching settings and filters." : "Only your router is set up. The other side needs your AS, your address, and the same key if you use one."}</p></div>
        <div class="grid2 rw-sides"><div class="card"><h2>This router</h2>${router("Router", "device_id")}${list("rwA", a)}
            ${inp("AS number", "local_as", { ph: "e.g. 65001", num: 1 })}${inp(`Address the session uses${own || cfg.multihop ? "" : " (optional)"}`, "local_addr", { list: "rwA", ph: "e.g. 10.0.0.1" })}${inp("Router ID", "router_id", { list: "rwA", ph: "an address of this router" })}
            ${side("", cfg.device_id)}</div>
          <div class="card"><h2>The neighbor</h2>${own ? router("Router", "peer_device_id") + list("rwB", st.facts[cfg.peer_device_id]) : ""}
            ${inp("AS number", "remote_as", { ph: "e.g. 65002", num: 1 })}${inp("Address", "remote_addr", { list: "rwB", ph: "e.g. 10.0.0.2" })}
            ${own ? inp("Router ID", "peer_router_id", { list: "rwB" }) + side("peer_", cfg.peer_device_id) : ""}
            ${ibgp ? `<p class="small muted">Same AS on both sides: this is an internal (iBGP) session.</p>` : ""}</div></div>
        <div class="card"><h2>Options</h2><div class="grid2"><div>${keyBox("Key (MD5, optional)", "Both sides need exactly the same key.")}
            ${sel("Shut the session down above", "limit", RW_LIMITS)}${sel("Use of this neighbor", "prefer", [["normal", "Normal"], ["preferred", "Preferred over other neighbors"], ["backup", "Backup: only when others are gone"]])}</div>
          <div class="rw-checks">${chk("The neighbor is more than one hop away", "multihop", true)}${chk("Allow BGP from this neighbor in the firewall", "firewall")}${chk("Announce my networks even without a route for them", "blackhole")}</div></div></div>`;
    },
    ospf: () => `<div class="card"><h2>Area</h2><div class="grid2"><div>${inp("Area", "area", { ph: "0.0.0.0" })}${sel("Links between routers are", "net_type", [["broadcast", "Ordinary networks (Ethernet, VLAN, bridge)"], ["ptp", "Point to point (tunnels, or two routers on a cable)"]])}</div>
          <div class="rw-checks">${chk("Protect the links with a key", "auth", true)}${cfg.auth ? keyBox("Key", "Leave empty to have one made. The same key goes on every router here.") : ""}${chk("Allow OSPF on the links in the firewall", "firewall")}</div></div></div>
      ${cfg.members.map((m, i) => { const f = st.facts[m.device_id]; return `<div class="card"><div class="row"><h2>Router ${i + 1}</h2><span class="spacer"></span>${cfg.members.length > 1 ? `<button class="btn small" type="button" data-del="members.${i}">Remove</button>` : ""}</div>
        <div class="grid2"><div>${router("Router", `members.${i}.device_id`)}${list(`rwM${i}`, f)}${inp("Router ID", `members.${i}.router_id`, { list: `rwM${i}`, ph: "an address of this router" })}${inp("Cost of its links (optional)", `members.${i}.cost`, { num: 1, ph: "automatic" })}</div>
          <div>${f ? `<b class="small">Links to the other routers</b>${ifChips(`members.${i}.links`, f)}<b class="small">Networks to share (no OSPF is spoken there)</b>${ifChips(`members.${i}.lans`, f)}` : ""}
            <div class="rw-checks">${chk("Give the others a default route while this router has one", `members.${i}.default`)}${chk("Share its static routes too", `members.${i}.static`)}</div></div></div></div>`; }).join("")}
      ${cfg.members.length < 12 ? `<p><button class="btn" type="button" id="rwAddM">Add a router</button></p>` : ""}`,
    filter: () => {
      const f = st.facts[cfg.device_id], bgp = cfg.target.type !== "ospf", inn = cfg.direction === "in";
      const targets = [["none|", "Nothing yet - only create the rules"], ...(f ? f.connections.map((c) => [`bgp|${c.name}`, `BGP connection ${c.name}${c.wizard ? " (made by the BGP wizard)" : ""}`]).concat(f.ospf.map((o) => [`ospf|${o.name}`, `OSPF instance ${o.name}`])) : [])];
      const cur = `${cfg.target.type}|${cfg.target.name}`;
      if (!targets.some(([v]) => v === cur)) targets.push([cur, cfg.target.name]);
      return `<div class="card"><h2>Where is it used?</h2><div class="grid2"><div>${router("Router", "device_id")}</div><div>
            <label class="field">For <select id="rwTarget">${targets.map(([v, t]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(t)}</option>`).join("")}</select></label>
            ${sel("Routes", "direction", [["in", "Coming in (what this router learns)"], ["out", "Going out (what it tells others)"]], true)}</div></div></div>
        <div class="card"><div class="row"><h2>Rules</h2><span class="spacer"></span><label class="small">Start from <select id="rwTpl"><option value="">a template…</option>${RW_TPL.filter((t) => (!t.dir || t.dir === cfg.direction) && (bgp || !t.bgp)).map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join("")}</select></label></div>
          <p class="small muted">A route goes through the rules from the top; the first rule that accepts or rejects it decides.</p>
          ${cfg.rules.map((r, i) => ruleBox(r, i, bgp, inn)).join("")}
          <p><button class="btn" type="button" id="rwAddR">Add a rule</button></p>
          ${sel("Every route no rule decided", "final", [["reject", "Reject it"], ["accept", "Accept it"]], true)}</div>
        <div class="card"><h2>Try a route</h2><p class="small muted">See what these rules would do with a route. Nothing is sent to the router.</p>
          <div class="grid2"><label class="field">Network <input data-t="prefix" value="${esc(st.route.prefix)}" placeholder="e.g. 203.0.113.0/24" spellcheck="false"></label>
            ${bgp ? `<label class="field">AS path (optional) <input data-t="as_path" value="${esc(st.route.as_path)}" placeholder="e.g. 65001 65010" spellcheck="false"></label><label class="field">Communities (optional) <input data-t="communities" value="${esc(st.route.communities)}" placeholder="e.g. 65001:100" spellcheck="false"></label>` : ""}</div>
          <div class="actions"><button class="btn" type="button" id="rwTry">Try it</button></div><div id="rwTried">${st.tried || ""}</div></div>`;
    },
  };
  const ruleBox = (r, i, bgp, inn) => { const p = `rules.${i}.`; return `<div class="rw-rule" data-rule="${i + 1}"><div class="row"><b>Rule ${i + 1}</b><input class="grow" data-f="${p}note" maxlength="80" value="${esc(r.note || "")}" placeholder="What it's for (optional)" aria-label="Note for rule ${i + 1}">
      <button class="btn small" type="button" data-up="${i}" ${i ? "" : "disabled"} aria-label="Move rule ${i + 1} up">↑</button><button class="btn small" type="button" data-down="${i}" ${i < cfg.rules.length - 1 ? "" : "disabled"} aria-label="Move rule ${i + 1} down">↓</button>
      <button class="btn small" type="button" data-del="rules.${i}">Remove</button></div>
    <div class="grid2"><div><b class="small">If the route…</b>${inp("is for network (empty = any)", p + "match.prefix", { ph: "e.g. 10.0.0.0/8" })}
        ${sel("matching", p + "match.how", [["within", "it and anything inside it"], ["exact", "exactly that network"], ["longer", "only smaller networks inside it"], ["range", "by prefix length, from - to"]], true)}
        ${r.match.how === "range" ? `<div class="row">${inp("from /", p + "match.min", { num: 1, max: 2 })}${inp("to /", p + "match.max", { num: 1, max: 2 })}</div>` : ""}
        ${bgp ? inp("started in AS", p + "match.as_from", { num: 1, ph: "any" }) + inp("passes through AS", p + "match.as_via", { num: 1, ph: "any" }) + inp("has community", p + "match.community", { ph: "any, e.g. 65001:100" }) : ""}
        ${inn ? "" : sel("was learned from", p + "match.protocol", [["", "anywhere"], ["connected", "a connected network"], ["static", "a static route"], ["bgp", "BGP"], ["ospf", "OSPF"], ["rip", "RIP"], ["dhcp", "DHCP"], ["vpn", "a VPN"]])}</div>
      <div><b class="small">…then</b>${sel("do this", p + "action", [["accept", "Accept it"], ["reject", "Reject it"], ["continue", "Change it and go on to the next rule"]], true)}
        ${r.action === "reject" ? "" : `${bgp ? inp("set local preference (higher wins)", p + "set.local_pref", { num: 1, ph: "don't change" }) + inp("set MED (lower wins)", p + "set.med", { num: 1, ph: "don't change" }) : ""}
          ${bgp && !inn ? inp("add our AS this many extra times (makes the way look longer)", p + "set.prepend", { num: 1, ph: "don't change" }) : ""}${inn ? inp("set distance", p + "set.distance", { num: 1, ph: "don't change" }) : ""}
          ${!bgp && !inn ? inp("set metric", p + "set.metric", { num: 1, ph: "don't change" }) : ""}${bgp ? inp("add community", p + "set.community", { ph: "none" }) : ""}`}</div></div></div>`; };
  const keyBox = (label, hint) => `<label class="field">${label} <input id="rwKey" type="password" maxlength="64" autocomplete="new-password" value="${esc(st.key)}" placeholder="${build?.has_key ? "saved - type to replace" : ""}"></label><p class="small muted">${hint}</p>
    ${build?.has_key && kind === "bgp" ? `<label class="chk"><input type="checkbox" id="rwClear" ${st.clear_key ? "checked" : ""}> Remove the saved key</label>` : ""}`;

  const draw = () => {
    const focus = document.activeElement?.dataset?.f, y = scrollY;
    $("main").innerHTML = `<p><a href="#${k.view}">← ${k.title}</a></p>
      <div class="row"><h1>${build ? esc(build.name) : k.add}</h1> <span class="pill">Experimental</span></div>
      <div id="rwForm"><div class="card"><div class="grid2">
          ${build ? `<div class="kv"><span>Client</span><span>${esc(build.org)}</span></div>` : `<label class="field">Client <select id="rwOrg">${orgs.map((o) => `<option value="${o.id}" ${o.id === st.org_id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>`}
          <label class="field">Name <input id="rwName" maxlength="80" value="${esc(st.name)}" placeholder="${{ bgp: "e.g. Main internet line", ospf: "e.g. Head office and branches", filter: "e.g. Only our networks" }[kind]}"></label></div></div>
        ${body[kind]()}
        <div class="actions"><button class="btn primary" type="button" id="rwCheck">Check and preview</button><button class="btn" type="button" id="rwSave">Save as draft</button><span class="status" id="rwSay"></span></div>
        <div id="rwPreview"></div></div>`;
    if (focus) document.querySelector(`[data-f="${focus}"]`)?.focus({ preventScroll: true });
    scrollTo(0, y);
    bind();
  };
  const say = (m, ok) => { const s = $("rwSay"); if (s) { s.textContent = m; s.className = `status ${ok ? "ok" : "err"}`; } };
  const payload = () => {
    const c = JSON.parse(JSON.stringify(cfg));
    if (kind === "bgp" && cfg.rel !== "own") c.peer_device_id = 0;
    delete c.rel;
    return { id: build?.id || null, org_id: st.org_id, kind, name: st.name, config: c, key: st.key, clear_key: st.clear_key };
  };
  const save = async (apply) => {
    try { const r = await post("/api/routing-builds", { ...payload(), apply }); rwEdit = false; if (rwHere(kind, r.id)) rwView(kind, String(r.id)); else go(k.view, apply ? String(r.id) : ""); } catch (e) { say(e.message); $("rwSay")?.scrollIntoView({ block: "center" }); }
  };
  const bind = () => {
    const form = $("rwForm"), stale = () => { if ($("rwPreview")) $("rwPreview").innerHTML = ""; };
    form.addEventListener("input", (e) => {
      const t = e.target;
      if (t.dataset.t) { st.route[t.dataset.t] = t.value; return; }
      if (t.id === "rwName") st.name = t.value;
      if (t.id === "rwKey") st.key = t.value;
      if (t.dataset.f && t.type !== "checkbox" && t.tagName !== "SELECT") set(t.dataset.f, t.value);
      stale();
    });
    form.addEventListener("change", async (e) => {
      const t = e.target;
      if (t.id === "rwClear") st.clear_key = t.checked;
      if (t.id === "rwOrg") { st.org_id = +t.value; Object.assign(cfg, RW_EMPTY[kind](), kind === "bgp" ? { rel: cfg.rel } : {}); await loadCands(); if (alive()) draw(); return; }
      if (t.id === "rwTarget") { const i = t.value.indexOf("|"); cfg.target = { type: t.value.slice(0, i), name: t.value.slice(i + 1) }; st.tried = null; return draw(); }
      if (t.id === "rwTpl" && t.value) { const x = RW_TPL.find((q) => q.id === t.value).make(); cfg.rules = x.rules; cfg.final = x.final; st.tried = null; return draw(); }
      if (t.dataset.list) { const l = get(t.dataset.list); set(t.dataset.list, t.checked ? [...l, t.dataset.v] : l.filter((x) => x !== t.dataset.v)); return; }
      if (!t.dataset.f || (t.type !== "checkbox" && t.tagName !== "SELECT")) return;
      const dev = t.dataset.f.endsWith("device_id");
      if (dev) {   // what was filled in for the old router doesn't fit the new one
        if (kind === "bgp") Object.assign(cfg, t.dataset.f === "device_id" ? { router_id: "", local_addr: "", local_as: "" } : { peer_router_id: "", remote_addr: "", remote_as: "" });
        if (kind === "ospf") Object.assign(cfg.members[+t.dataset.f.split(".")[1]], { router_id: "", links: [], lans: [] });
        if (kind === "filter") cfg.target = { type: "none", name: "" };
      }
      set(t.dataset.f, t.type === "checkbox" ? t.checked : dev ? +t.value : t.value);
      if (t.dataset.f.endsWith(".action") && t.value === "reject") set(t.dataset.f.replace("action", "set"), {});
      if (t.dataset.f === "direction") { cfg.rules.forEach((r) => { r.set = {}; delete r.match.protocol; }); st.tried = null; }
      stale();
      if (dev) { suggest(); draw(); loadFacts(+t.value); } else if ("r" in t.dataset) draw();
    });
    form.addEventListener("click", async (e) => {
      const t = e.target.closest("button");
      if (!t) return;
      if (t.dataset.rel) {
        cfg.rel = t.dataset.rel;
        if (!build) { cfg.receive = { isp: "default", own: "private", other: "list" }[cfg.rel]; cfg.limit = cfg.rel === "isp" ? "100" : "1000"; }
        suggest(); return draw();
      }
      if (t.dataset.net) { set(t.dataset.net, (String(get(t.dataset.net)).trim() + "\n" + t.dataset.v).trim()); return draw(); }
      if (t.dataset.del) { const [l, i] = t.dataset.del.split("."); cfg[l].splice(+i, 1); return draw(); }
      const mv = t.dataset.up ?? t.dataset.down;
      if (mv != null) { const i = +mv, j = t.dataset.up != null ? i - 1 : i + 1; [cfg.rules[i], cfg.rules[j]] = [cfg.rules[j], cfg.rules[i]]; return draw(); }
      if (t.id === "rwAddM") { cfg.members.push(rwMember()); return draw(); }
      if (t.id === "rwAddR") { cfg.rules.push(rwRule()); return draw(); }
      if (t.id === "rwTry") {
        try {
          const r = await post("/api/routing-builds/try", { config: payload().config, route: { ...st.route, protocol: cfg.target.type === "ospf" ? "ospf" : "bgp" } });
          const ch = { local_pref: "local preference", med: "MED", prepend: "extra AS entries", distance: "distance", metric: "metric", community: "community added" };
          st.tried = `<p class="status ${r.verdict === "accept" ? "ok" : "err"}">${r.verdict === "accept" ? "Accepted" : "Rejected"} ${r.rule ? `by rule ${r.rule}` : "- no rule decided, so the last line does"}${Object.keys(r.changes).length ? `, with ${Object.entries(r.changes).map(([a, b]) => `${ch[a]} ${esc(b)}`).join(", ")}` : ""}.</p>
            <pre class="cfg">${r.lines.map((l, i) => `<span class="${(r.rule || r.lines.length) === i + 1 ? "rw-hit" : ""}">${esc(l)}</span>`).join("")}</pre>`;
        } catch (err) { st.tried = `<p class="status err">${esc(err.message)}</p>`; }
        if ($("rwTried")) $("rwTried").innerHTML = st.tried;
        return;
      }
      if (t.id === "rwSave") return save(false);
      if (t.id === "rwCheck") {
        t.disabled = true; say("Checking against the routers…", true);
        try {
          const { routers } = await post("/api/routing-builds/preview", payload());
          if (!alive() || !$("rwPreview")) return;
          const bad = routers.some((r) => r.errors.length);
          say("", true);
          $("rwPreview").innerHTML = `<div class="card"><h2>What will change</h2>${routers.map((r) => `<h3>${esc(r.device)}</h3>
              ${r.errors.map((x) => `<p class="status err">${esc(x)}</p>`).join("")}${r.warnings.map((x) => `<p class="status warn">${esc(x)}</p>`).join("")}
              ${r.lines.length ? `<pre class="cfg">${r.lines.map((l) => `<span>${esc(l)}</span>`).join("")}</pre>` : ""}`).join("")}
            <p class="small muted">${bad ? "Nothing can be applied until the problems above are solved." : "Each router is backed up first. If a router can't be reached after its change, the change is taken off again."}</p>
            ${bad ? "" : `<div class="actions"><button class="btn primary" type="button" id="rwApply">Apply to ${routers.length > 1 ? `${routers.length} routers` : "the router"}</button></div>`}</div>`;
          $("rwApply")?.addEventListener("click", () => { $("rwApply").disabled = true; save(true); });
          $("rwPreview").scrollIntoView({ block: "nearest", behavior: "smooth" });
        } catch (err) { say(err.message); }
        if (t.isConnected) t.disabled = false;
      }
    });
  };
  if (!build) await loadCands();
  draw();
  picked().filter(Boolean).forEach(loadFacts);
}
const RW_TPL = [
  { id: "default", name: "Only a default route", dir: "in", make: () => ({ final: "reject", rules: [rwRule({ prefix: "0.0.0.0/0", how: "exact" }, "accept", "Default route")] }) },
  { id: "private", name: "Only private networks", make: () => ({ final: "reject", rules: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map((p) => rwRule({ prefix: p }, "accept", "Private networks")) }) },
  { id: "internet", name: "Internet routes, without bogus ones", dir: "in", bgp: true, make: () => ({ final: "accept", rules: [...["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"].map((p) => rwRule({ prefix: p }, "reject", "Never valid on the internet")),
    rwRule({ how: "range", min: 25, max: 32 }, "reject", "Smaller than /24")] }) },
  { id: "backup", name: "Make this the backup way in", dir: "out", bgp: true, make: () => ({ final: "reject", rules: [rwRule({ prefix: "" }, "accept", "Your network here - looks 3 steps longer", { prepend: 3 })] }) },
];

// ===== Diagnostics > BGP Config Checker =============================================================================
async function diagBgpForm() {
  const online = (await api("/api/diag/candidates")).routers.filter((r) => r.online);
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>BGP Config Checker</h1> <span class="pill">Experimental</span></div>
    <p class="muted">Reads a router's BGP settings, filters and session states, and lists what's wrong or risky with how to fix it. It only reads - nothing is changed.</p>
    <div class="card">${diagRouterPick(online)}<div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length ? "" : "disabled"}>Check this router</button></div><p class="small status" id="dMsg"></p></div>`;
  diagStart("/api/diag/bgpcheck", () => ({}));
}
const diagRouterPick = (online) => `<label class="field">Router <select id="dRouter">${online.map((r) => `<option value="${r.id}">${esc(r.name)}${r.org ? ` — ${esc(r.org)}` : ""}</option>`).join("")}</select></label>${online.length ? "" : `<p class="small status err">No routers are online right now.</p>`}`;
function diagStart(path, extra) {
  $("dStart").addEventListener("click", async () => {
    $("dStart").disabled = true; $("dMsg").textContent = "Starting…"; $("dMsg").className = "small status";
    try { go("diag", (await post(path, { device_id: +$("dRouter").value, ...extra() })).id); }
    catch (e) { $("dMsg").textContent = e.message; $("dMsg").className = "small status err"; $("dStart").disabled = false; }
  });
}
function diagBgpReport(x) {
  if (!x.configured) return `<div class="card"><p>BGP isn't set up on this router.</p>${can("config") ? `<p class="small muted">The <a href="#bgpwiz">BGP wizard</a> can set it up.</p>` : ""}</div>`;
  const pill = { fail: `<span class="pill up-failed">Problem</span>`, warn: `<span class="pill up-run">Warning</span>`, info: `<span class="pill">Note</span>` };
  return `<div class="tiles">${diagKpi(x.connections.length, "Connections")}${diagKpi(x.connections.filter((c) => c.up).length, "Connected")}${diagKpi(x.counts.fail || 0, "Problems")}${diagKpi(x.counts.warn || 0, "Warnings")}</div>
    <div class="card"><h2>Connections</h2>${diagTbl(x.connections, [["name", "Name"], ["remote", "Neighbor", (c) => `<span class="mono">${esc(String(c.remote).replace(/\/32$/, ""))}</span>`], ["local_as", "Our AS"], ["remote_as", "Their AS"],
      ["up", "State", (c) => c.disabled ? `<span class="muted">Disabled</span>` : c.up ? `<span class="status ok">Connected${c.uptime ? ` for ${esc(c.uptime)}` : ""}</span>` : `<span class="status err">Not connected</span>`], ["prefixes", "Routes received", (c) => c.prefixes == null ? "—" : Number(c.prefixes).toLocaleString()]], "No connections.")}</div>
    <div class="card"><h2>Findings</h2>${x.findings.length ? x.findings.map((f) => `<div class="rw-find ${f.sev}"><div>${pill[f.sev] || ""} <b>${esc(f.title)}</b>${f.conn ? ` <span class="small muted">${esc(f.conn)}</span>` : ""}</div>
      <p class="small">${esc(f.detail)}</p>${f.fix ? `<p class="small"><b>Fix:</b> ${esc(f.fix)}</p>` : ""}${f.cmd ? `<pre class="cfg">${esc(f.cmd)}</pre>` : ""}</div>`).join("") : `<p class="status ok">Nothing to fix.</p>`}</div>`;
}

// ===== Diagnostics > Traceroute ======================================================================================
async function diagTraceForm() {
  const online = (await api("/api/diag/candidates")).routers.filter((r) => r.online);
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>Traceroute</h1> <span class="pill">Experimental</span></div>
    <p class="muted">Follow the way from a router to any address, see every stop on a globe with its time, and find out where it gets slow.</p>
    <div class="card">${diagRouterPick(online)}<label class="field">Trace to <input id="dTarget" maxlength="250" value="8.8.8.8" placeholder="e.g. 8.8.8.8 or www.example.com" spellcheck="false" autocapitalize="off" list="dRecent"></label><datalist id="dRecent"></datalist>
      <details class="tr-more"><summary>More options</summary>
        <label class="field">Go out through <select id="dWay"><option value="">Automatic (the main routing table)</option></select></label>
        <p class="small muted">On a router with more than one internet connection, pick the connection's address or routing table to trace over it.</p>
        <div class="row"><label class="field">Probes <select id="dProto"><option value="icmp">ICMP (ping)</option><option value="udp">UDP (like Linux and macOS)</option></select></label>
          <label class="field">Max hops <input id="dHops" type="number" min="5" max="64" value="30"></label></div>
        <p class="small muted">Some networks drop ICMP but pass UDP, or the other way round: if hops stop answering partway, try the other kind.</p></details>
      <div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length ? "" : "disabled"}>Start traceroute</button></div><p class="small status" id="dMsg"></p></div>`;
  const way = () => { const v = $("dWay").value; return { src: v.startsWith("a:") ? v.slice(2) : "", table: v.startsWith("t:") ? v.slice(2) : "" }; };
  diagStart("/api/diag/trace", () => ({ target: $("dTarget").value.trim(), proto: $("dProto").value, max_hops: +$("dHops").value || 30, ...way() }));
  $("dTarget").addEventListener("keydown", (e) => { if (e.key === "Enter") $("dStart").click(); });
  let ask = 0;
  const load = async () => {   // the picked router's ways out and earlier targets
    const n = ++ask, id = $("dRouter")?.value;
    $("dWay").innerHTML = `<option value="">Automatic (the main routing table)</option>`; $("dRecent").innerHTML = "";
    if (!id) return;
    let o;
    try { o = await api(`/api/diag/trace-options?device_id=${id}`); } catch { return; }
    if (n !== ask) return;
    $("dWay").insertAdjacentHTML("beforeend", (o.addresses.length ? `<optgroup label="From the address">${o.addresses.map((a) => `<option value="a:${esc(a.address)}">${esc(a.address)} (${esc(a.interface)})</option>`).join("")}</optgroup>` : "")
      + (o.tables.length ? `<optgroup label="Routing table">${o.tables.map((t) => `<option value="t:${esc(t)}">${esc(t)}</option>`).join("")}</optgroup>` : ""));
    $("dRecent").innerHTML = o.recent.map((t) => `<option value="${esc(t)}"></option>`).join("");
  };
  $("dRouter")?.addEventListener("change", load);
  load();
}
const miles = (km) => `${Math.round(km * 0.6214).toLocaleString()} mi`;
const trMs = (v) => v == null ? "—" : `${v < 10 ? v.toFixed(1) : Math.round(v)} ms`;

// Hops -> points on the globe. Hops in one place are one stop; a hop known only by country joins the stop beside it in that
// country (its "place" is just the middle of the map) and gets a dashed point of its own only when nothing better is there.
function traceStops(hops) {
  const key = (l) => `${l.lat.toFixed(1)},${l.lon.toFixed(1)}`, RANK = { bad: 3, warn: 2, info: 1, ok: 0 };
  const sure = (h) => h.loc && h.loc.how !== "country", stops = [], legs = [];
  let gap = 0, gapLevel = "ok";   // delay of hops that have no place, counted on the next line drawn
  hops.forEach((h, i) => {
    const level = h.level || (h.added >= 25 ? "info" : "ok"), prev = stops[stops.length - 1];
    const next = hops.slice(i + 1).find(sure);
    const join = prev && (!h.loc || h.loc.how === "time" || (!sure(h) && prev.cc === h.loc.cc) || key(h.loc) === prev.key);
    if (join) { if (h.address) { prev.hops.push(h.n); prev.ms = h.avg ?? prev.ms; } if (!h.loc || !sure(h)) { gap += h.added || 0; } if (RANK[level] > RANK[prev.level]) prev.level = level; return; }
    if (!h.loc || (!sure(h) && next && next.loc.cc === h.loc.cc)) { gap += h.added || 0; if (RANK[level] > RANK[gapLevel]) gapLevel = level; return; }
    if (prev) legs.push({ ms: (h.added || 0) + gap, level: RANK[level] > RANK[gapLevel] ? level : gapLevel, approx: !!h.loc.approx });
    stops.push({ key: key(h.loc), cc: h.loc.cc, lat: h.loc.lat, lon: h.loc.lon, name: h.loc.name, approx: !sure(h), router: h.loc.how === "router", level, ms: h.avg, added: (h.added || 0) + gap, hops: [h.n] });
    gap = 0; gapLevel = "ok";
  });
  return { legs, stops: stops.map((s) => ({ ...s, n: s.hops.length > 1 ? `${s.hops[0]}+` : String(s.hops[0]), label: s.name,
    sub: s.router ? "your router" : `${trMs(s.ms)}${s.added >= 1 ? ` · +${trMs(s.added)}` : ""}` })) };
}

let trace = null;   // the traceroute on screen: { id, globe, sig } - kept between refreshes, so the globe doesn't jump
async function diagTracePage(r) {
  const x = r.result, running = r.status === "running";
  if (!trace || trace.id !== r.id || !trace.globe.cv.isConnected) {
    $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>Traceroute</h1> <span class="pill">Experimental</span><span class="spacer"></span><span id="trState"></span></div>
      <p class="muted" id="trHead"></p>
      <div class="tr-top"><div id="trGlobe"></div><div class="card" id="trSide"></div></div>
      <div class="card"><h2>Every hop</h2><div id="trChart" class="tr-chart"></div><div id="trHops"></div>
        <p class="small muted">Places are worked out, not measured: from the city names carriers put in their routers' names, the answer time (a signal can't outrun light) and country data. Dashed points are only known by country.</p></div><div id="trShare"></div>`;
    trace = { id: r.id, sig: "", touched: false, share: "" };
    trace.globe = new Globe($("trGlobe"), { onSelect: (s) => traceMark(s.hops), onPlay: (on) => { const b = $("trFly"); if (b) b.textContent = on ? "Stop" : "Fly along the path"; } });
    Globe.load().then(() => { if (trace) trace.globe.dirty = true; }).catch((e) => { $("trHead").textContent = e.message; });
  }
  const t = trace, hops = x?.hops || [];
  $("trState").innerHTML = diagStatus(r);
  const o = x?.opts || {}, how = [o.proto === "udp" ? "UDP probes" : "", o.src ? `from ${o.src}` : "", o.table ? `routing table ${o.table}` : "", o.max_hops ? `max ${o.max_hops} hops` : ""].filter(Boolean);
  $("trHead").textContent = `${r.device || ""}${r.org ? ` — ${r.org}` : ""} · ${x?.scope || "starting"}${how.length ? ` · ${how.join(", ")}` : ""} · started ${when(r.started_at || r.created_at)}`;
  const sig = JSON.stringify(x);
  if (x && t.sig !== sig) {
    const { stops, legs } = traceStops(hops), first = !t.stops, shape = stops.map((s) => s.key).join(">");
    t.stops = stops;
    t.globe.setPath(stops, legs);
    if (t.shape !== shape) { t.shape = shape; t.globe.fit(first); }   // only move the view when the way itself changed
    t.sig = sig;
    const max = Math.max(1, ...hops.map((h) => h.avg || 0));
    $("trHops").innerHTML = `<div class="table-wrap"><table class="tr-hops"><thead><tr><th>#</th><th>Router</th><th>Place</th><th>Time</th><th>Added</th><th>Loss</th><th></th></tr></thead><tbody>
      ${hops.map((h) => `<tr class="click ${h.level || ""}" data-hop="${h.n}" tabindex="0"><td><b>${h.n}</b></td>
        <td>${h.address ? `<span class="mono small">${esc(h.address)}</span>${h.host ? `<div class="small">${esc(h.host)}</div>` : ""}${h.org ? `<div class="small muted">${esc(h.org)}${h.asn ? ` (AS${h.asn})` : ""}</div>` : ""}` : `<span class="muted">No answer</span>`}</td>
        <td class="small">${h.loc ? `${esc(h.loc.name)}${h.loc.approx ? ` <span class="muted">${h.loc.how === "country" ? "(country only)" : "(nearby)"}</span>` : ""}` : "—"}${h.km ? `<div class="muted">${miles(h.km)} on</div>` : ""}</td>
        <td class="small" title="${h.best == null ? "" : `fastest ${h.best} ms, slowest ${h.worst} ms`}">${trMs(h.avg)}<div class="tr-bar"><i data-w="${h.avg ? Math.round(100 * h.avg / max) : 0}"></i></div></td>
        <td class="small">${h.added >= 0.5 ? `+${trMs(h.added)}` : "—"}</td><td class="small">${h.address ? `${h.loss}%` : "—"}</td><td class="small">${esc(h.note || "")}</td></tr>`).join("")}</tbody></table></div>`;
    $("trHops").querySelectorAll("[data-w]").forEach((b) => { b.style.width = `${b.dataset.w}%`; });
    $("trChart").innerHTML = traceChart(hops);
    $("trChart").querySelectorAll("[data-hop]").forEach((p) => p.addEventListener("click", () => $("trHops").querySelector(`[data-hop="${p.dataset.hop}"]`)?.click()));
    $("trHops").querySelectorAll("[data-hop]").forEach((row) => {
      const pick = () => { const n = +row.dataset.hop, i = t.stops.findIndex((s) => s.hops.includes(n)); traceMark([n]); if (i >= 0) t.globe.select(i); };
      row.addEventListener("click", pick);
      row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    $("trSide").innerHTML = `<div class="tr-kpis"><div><b>${x.reached ? trMs(x.total_ms) : "—"}</b><span>there and back</span></div><div><b>${hops.length}</b><span>hops</span></div><div><b>${x.km ? miles(x.km) : "—"}</b><span>at least</span></div></div>
      <h2>${running ? "So far" : "What we found"}</h2>${x.findings.map((f) => `<p class="rw-find ${f.sev === "bad" ? "fail" : f.sev}">${esc(f.text)}${f.hop ? ` <button type="button" class="btn small" data-goto="${f.hop}">Show</button>` : ""}</p>`).join("")}
      ${traceCompare(x)}
      <div class="actions">${t.stops.length > 1 ? `<button type="button" class="btn primary" id="trFly">Fly along the path</button>` : ""}<button type="button" class="btn" id="trPic">Save picture</button></div>
      <p class="small tr-key"><i class="ok"></i>normal <i class="info"></i>long distance <i class="warn"></i>unclear delay <i class="bad"></i>slow or losing packets</p>
      ${x.origin && !x.origin.approx ? "" : `<p class="small muted">This router has no saved location, so delays near it can't be compared with distance. Set it on the router's page.</p>`}
      ${x.geo ? "" : `<p class="small muted">Hops without a city in their name have no place: connect IPinfo in Admin > Integrations to add countries.</p>`}`;
    $("trFly")?.addEventListener("click", () => { if (t.globe.playing) t.globe.stop(); else { $("trGlobe").scrollIntoView({ block: "nearest" }); t.globe.play(); } });
    $("trPic").addEventListener("click", async () => {
      const blob = await t.globe.picture(`${r.device || ""} ${x.scope}${x.reached && x.total_ms != null ? ` · ${trMs(x.total_ms)}` : ""} · ${when(r.started_at || r.created_at)}`);
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `traceroute-${r.id}.png`; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    });
    $("trSide").querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => $("trHops").querySelector(`[data-hop="${b.dataset.goto}"]`)?.click()));
  }
  if (!x) $("trSide").innerHTML = r.status === "failed" ? `<p class="status err">${esc(r.error || "The traceroute failed.")}</p>` : `<p class="muted">${running ? "Asking the first routers on the way…" : "Stopped before anything answered."}</p>`;
  else if (r.status === "failed" && !$("trErr")) $("trSide").insertAdjacentHTML("afterbegin", `<p class="status err" id="trErr">${esc(r.error || "The traceroute failed.")}</p>`);
  if (t.share !== r.status) { t.share = r.status; $("trShare").innerHTML = diagShare(r); bindDiagShare(r); }
}
function traceMark(list) {
  $("trHops").querySelectorAll("[data-hop]").forEach((row) => row.classList.toggle("sel", list.includes(+row.dataset.hop)));
  $("trChart").querySelectorAll("[data-hop]").forEach((p) => p.classList.toggle("sel", list.includes(+p.dataset.hop)));
}

// The time to every hop as a chart: the line is the average, the band from fastest to slowest answer. Where the line climbs
// and stays up is where the time goes; a single spike that drops back is a router slow to answer, not a slow way.
function traceChart(hops) {
  const ok = hops.filter((h) => h.avg != null);
  if (ok.length < 2) return "";
  const W = 720, H = 170, L = 44, R = 12, T = 10, B = 24, n = hops.length;
  const top = Math.max(...ok.map((h) => h.avg)) * 1.1, high = Math.max(1, top, Math.min(Math.max(...ok.map((h) => h.worst ?? h.avg)), top * 1.5));
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000].find((v) => high / v <= 5) || 1000, cap = Math.ceil(high / step) * step;   // the top line is a round number
  const x = (h) => L + (n > 1 ? (h.n - hops[0].n) * (W - L - R) / (n - 1) : 0), y = (v) => H - B - Math.min(v, cap) / cap * (H - B - T);
  const pt = (h, v) => `${x(h).toFixed(1)},${y(v).toFixed(1)}`;
  let grid = "";
  for (let v = 0; v <= cap; v += step) grid += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"></line><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v} ms</text>`;
  const band = ok.map((h) => pt(h, h.best ?? h.avg)).concat(ok.slice().reverse().map((h) => pt(h, h.worst ?? h.avg))).join(" ");
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Time to each hop. The table below has the same numbers.">${grid}
    <polygon class="band" points="${band}"></polygon><polyline class="line" points="${ok.map((h) => pt(h, h.avg)).join(" ")}"></polyline>
    ${hops.map((h) => `<text x="${x(h)}" y="${H - 6}" text-anchor="middle">${h.n}</text>` + (h.avg == null
      ? `<g class="miss" data-hop="${h.n}"><title>Hop ${h.n}: no answer</title><text x="${x(h)}" y="${H - B - 4}" text-anchor="middle">×</text></g>`
      : `<circle class="${h.level || (h.added >= 25 ? "info" : "ok")}" data-hop="${h.n}" cx="${x(h)}" cy="${y(h.avg)}" r="5"><title>Hop ${h.n}${h.host ? ` (${esc(h.host)})` : ""}: ${trMs(h.avg)}${h.best != null ? `, fastest ${trMs(h.best)}, slowest ${trMs(h.worst)}` : ""}</title></circle>`)).join("")}</svg>`;
}

// This traceroute next to the last one from the same router to the same place, the same way.
function traceCompare(x) {
  const c = x.compare;
  if (!c) return "";
  const d = c.diff, same = !c.moved && JSON.stringify(c.nets_then) === JSON.stringify(c.nets_now);
  const time = d == null ? (c.reached_then && !c.reached_now ? "The target answered then, but not now." : !c.reached_then && c.reached_now ? "The target didn't answer then; it does now." : "")
    : Math.abs(d) < Math.max(3, 0.1 * c.ms_then) ? `About as fast: ${trMs(c.ms_now)} now, ${trMs(c.ms_then)} then.` : `${trMs(Math.abs(d))} ${d > 0 ? "slower" : "faster"}: ${trMs(c.ms_now)} now, ${trMs(c.ms_then)} then.`;
  const way = same ? "Same way as then." : c.moved ? `The way changed at hop ${c.moved.n}: <span class="mono">${esc(c.moved.now)}</span>, was <span class="mono">${esc(c.moved.was)}</span>.` : "The hops are the same, but answer for other networks.";
  const past = (x.history || []).map((h) => `<a href="#diag/${h.id}">${esc(when(h.at))}</a> ${h.reached ? trMs(h.ms) : "didn't reach"}`).join("<br>");
  return `<h2>Compared with last time</h2><p class="small">${esc(time)} ${way}</p>
    <details class="small"><summary>Earlier traceroutes to here (${(x.history || []).length})</summary><p>${past}</p></details>`;
}

// ===== Diagnostics > DNS Checker (dnscheck.py) ========================================================================
async function diagDnsForm() {
  const [cand, always] = await Promise.all([api("/api/diag/candidates"), api("/api/diag/dns-always")]);
  const online = cand.routers.filter((r) => r.online);
  $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>DNS Checker</h1> <span class="pill">Experimental</span></div>
    <p class="muted">Every new website or app connection starts with a name lookup. This asks the router's DNS servers and well-known public ones in its
      country for a few popular names, from the router, ranks them by how fast they answer and maps where the answers come from. It changes nothing.</p>
    <div class="dn-form"><div><div class="card">${diagRouterPick(online)}<label class="field">Also test <span class="muted">(optional - up to 5 addresses, e.g. a client's own DNS server)</span>
      <input id="dExtra" maxlength="200" placeholder="e.g. 192.168.1.10" spellcheck="false" autocapitalize="off"></label>
      <div class="actions"><button class="btn primary" type="button" id="dStart" ${online.length ? "" : "disabled"}>Check DNS</button></div><p class="small status" id="dMsg"></p>
      <p class="small muted">Only reputable public resolvers are listed - not the open servers found by scanning the internet, which are often someone's misconfigured router.</p></div>
    <div class="card" id="dAlways"></div></div>
    <div class="card dn-popular"><h2>Popular public DNS servers</h2>
      <div class="table-wrap"><table><thead><tr><th>Provider</th><th>Addresses</th><th>What it does</th></tr></thead><tbody>
      ${(always.popular || []).map((p) => `<tr><td><b>${esc(p.name)}</b>${p.cc ? ` <span class="muted small">${esc(p.cc)}</span>` : ""}</td>
        <td class="mono">${[p.ip, p.second].filter(Boolean).map((a) => `<div class="dn-addr"><span>${esc(a)}</span><button type="button" class="dn-copy" data-copy="${esc(a)}" title="Copy ${esc(a)}" aria-label="Copy ${esc(a)}">Copy</button></div>`).join("")}</td>
        <td class="small">${esc(p.note)}</td></tr>`).join("")}</tbody></table></div></div></div>`;
  diagStart("/api/diag/dnscheck", () => ({ extra: $("dExtra").value.trim() }));
  document.querySelector(".dn-popular").addEventListener("click", async (e) => {
    const b = e.target.closest("[data-copy]");
    if (!b) return;
    const ok = await copyText(b.dataset.copy);
    if (!ok) {   // the browser wouldn't copy: select the address so Ctrl+C does
      const r = document.createRange(); r.selectNodeContents(b.previousElementSibling);
      getSelection().removeAllRanges(); getSelection().addRange(r);
    }
    b.textContent = ok ? "Copied" : "Ctrl+C";
    b.classList.toggle("ok", ok);
    setTimeout(() => { b.textContent = "Copy"; b.classList.remove("ok"); }, 1500);
  });
  dnsAlways(always);
}

// Servers every DNS check also tests - e.g. your own resolvers, or ones you recommend to clients. One list for all routers.
function dnsAlways(a, editing) {
  const box = $("dAlways"), text = a.servers.map((s) => `${s.ip}${s.name ? ` ${s.name}` : ""}`).join("\n");
  box.innerHTML = `<div class="row"><h2>Always tested</h2><span class="spacer"></span>${a.can_edit && !editing ? `<button class="btn" type="button" id="daEdit">Edit</button>` : ""}</div>
    <p class="small muted">Servers added to every DNS check, on every router - such as your own resolvers or the ones you recommend.</p>
    ${editing ? `<label class="field">One server a line: its IPv4 address, then a name if you like <span class="muted">(up to 10)</span>
        <textarea id="daText" rows="5" spellcheck="false" autocapitalize="off" placeholder="192.0.2.53 Our resolver">${esc(text)}</textarea></label>
      <div class="actions"><button class="btn primary" type="button" id="daSave">Save</button><button class="btn" type="button" id="daCancel">Cancel</button></div><p class="small status" id="daMsg"></p>`
    : a.servers.length ? `<div class="table-wrap"><table><tbody>${a.servers.map((s) => `<tr><td class="mono">${esc(s.ip)}</td><td>${esc(s.name || "")}</td></tr>`).join("")}</tbody></table></div>`
    : `<p class="muted small">None yet.${a.can_edit ? "" : " An administrator can add them."}</p>`}`;
  $("daEdit")?.addEventListener("click", () => dnsAlways(a, true));
  $("daCancel")?.addEventListener("click", () => dnsAlways(a));
  $("daSave")?.addEventListener("click", async () => {
    try {
      const r = await post("/api/diag/dns-always", { text: $("daText").value });
      dnsAlways({ ...a, servers: r.servers });
    } catch (e) { $("daMsg").textContent = e.message; $("daMsg").className = "small status err"; }
  });
}

const dnsLevel = (s, best) => s.dns == null ? "bad" : best == null || s.dns <= Math.max(best * 1.5, best + 10) ? "ok" : s.dns <= best * 3 ? "warn" : "bad";
const dnsMine = (s) => s.mine === "set" || s.mine === "isp";

// Servers -> points on the globe: the router in the middle, a line to every place answers come from (servers answering
// from the same place share a point, numbered with the best rank there).
function dnsStops(x) {
  const best = x.servers.find((s) => s.rank === 1)?.dns, key = (l) => `${l.lat.toFixed(1)},${l.lon.toFixed(1)}`, RANK = { bad: 3, warn: 2, ok: 0 };
  const o = x.origin, stops = [];
  if (o) stops.push({ key: key(o), lat: o.lat, lon: o.lon, name: "Your router", approx: !!o.approx, router: true, level: "ok", ips: [], list: [], n: "R" });
  for (const s of x.servers) {
    if (!s.loc) continue;
    const lv = dnsLevel(s, best);
    let st = stops.find((t) => t.key === key(s.loc));
    if (!st) stops.push(st = { key: key(s.loc), lat: s.loc.lat, lon: s.loc.lon, name: s.loc.name, approx: s.loc.how === "country", level: lv, ips: [], list: [] });
    st.ips.push(s.ip); st.list.push(s);
    if (!st.router && RANK[lv] < RANK[st.level]) st.level = lv;   // the point shows its best server
  }
  for (const st of stops) {
    const ok = st.list.filter((s) => s.dns != null).sort((a, b) => a.dns - b.dns), top = ok[0];
    const names = [...new Set(st.list.map((s) => s.provider || (dnsMine(s) ? "your ISP" : s.ip)))];
    if (!st.router) { st.n = top ? String(top.rank) : "×"; st.label = names.length > 2 ? `${names.slice(0, 2).join(", ")} +${names.length - 2}` : names.join(", "); }
    else st.label = "Your router";
    st.sub = top ? `${st.router ? `${names.join(", ")} ` : `${st.name} · `}${trMs(top.dns)}` : st.router ? (st.list.length ? `${st.list.length} not answering` : "") : `${st.name} · no answer`;
  }
  const legs = o ? stops.slice(1).map((st, i) => ({ a: 0, b: i + 1, ms: Math.min(...st.list.map((s) => s.dns ?? 999)), level: st.level, approx: st.approx })) : [];
  return { stops, legs };   // no router point: the servers alone, without lines
}

let dnsView = null;   // the DNS check on screen: { id, globe, sig }
function diagDnsPage(r) {
  const x = r.result, running = r.status === "running";
  if (!dnsView || dnsView.id !== r.id || !dnsView.globe.cv.isConnected) {
    $("main").innerHTML = `<p><a href="#diag">← Diagnostics</a></p><div class="row"><h1>DNS Checker</h1> <span class="pill">Experimental</span><span class="spacer"></span><span id="dnState"></span></div>
      <p class="muted" id="dnHead"></p>
      <div class="tr-top"><div id="dnGlobe"></div><div class="card" id="dnSide"></div></div>
      <div class="card"><h2>Servers, fastest first</h2><div id="dnList"></div>
        <p class="small muted">Times are measured on the router: the middle of 6 lookups of popular names, which every server has cached - so it's the network plus the
          server. Ping is the network alone. Big public services answer from the site nearest to you, so their place is worked out from a short traceroute.</p></div><div id="dnShare"></div>`;
    dnsView = { id: r.id, sig: "", share: "" };
    dnsView.globe = new Globe($("dnGlobe"), { onSelect: (st) => dnsMark(st.ips), onPlay: (on) => { const b = $("dnFly"); if (b) b.textContent = on ? "Stop" : "Visit each one"; } });
    Globe.load().then(() => { if (dnsView) dnsView.globe.dirty = true; }).catch((e) => { $("dnHead").textContent = e.message; });
  }
  const v = dnsView;
  $("dnState").innerHTML = diagStatus(r);
  $("dnHead").textContent = `${r.device || ""}${r.org ? ` — ${r.org}` : ""}${x?.cc ? ` · public servers for ${x.cc}` : ""} · started ${when(r.started_at || r.created_at)}`;
  const sig = JSON.stringify(x);
  if (x && v.sig !== sig) {
    const { stops, legs } = dnsStops(x), shape = stops.map((s) => s.key).join(">");
    v.stops = stops;
    v.globe.setPath(stops, legs);
    if (v.shape !== shape) { v.globe.fit(!v.shape); v.shape = shape; }
    v.sig = sig;
    const best = x.servers.find((s) => s.rank === 1), max = Math.max(1, ...x.servers.map((s) => s.slowest || s.dns || 0));
    const tag = (s) => s.mine === "set" ? `<span class="pill up-done">router uses it</span>` : s.mine === "isp" ? `<span class="pill up-done">router uses it (from the ISP)</span>` : s.mine === "added" ? `<span class="pill">added</span>` : s.mine === "always" ? `<span class="pill">always tested</span>` : "";
    $("dnList").innerHTML = `<div class="table-wrap"><table class="tr-hops dn-list"><thead><tr><th>#</th><th>Server</th><th>Answers from</th><th>DNS time</th><th>Ping</th><th>Answered</th><th></th></tr></thead><tbody>
      ${x.servers.map((s) => `<tr class="click ${dnsLevel(s, best?.dns) === "bad" ? "bad" : dnsLevel(s, best?.dns) === "warn" ? "warn" : ""}" data-ip="${esc(s.ip)}" tabindex="0"><td><b>${s.rank ?? "—"}</b></td>
        <td><b>${esc(s.provider || s.org || (s.mine === "isp" ? "Your ISP" : s.ip))}</b> ${tag(s)}<div class="mono small">${esc(s.ip)}</div></td>
        <td class="small">${s.loc ? `${esc(s.loc.name)}${s.loc.how === "router" ? ` <span class="muted">(near the router)</span>` : s.loc.how === "country" ? ` <span class="muted">(country only)</span>` : ""}` : "—"}</td>
        <td class="small" title="${s.fastest == null ? "" : `fastest ${s.fastest} ms, slowest ${s.slowest} ms`}">${s.dns == null ? `<span class="status err">no answer</span>` : `<b>${trMs(s.dns)}</b>`}<div class="tr-bar"><i data-w="${s.dns ? Math.round(100 * s.dns / max) : 0}"></i></div></td>
        <td class="small">${trMs(s.ping)}</td><td class="small">${s.answered} of ${s.asked}</td><td class="small">${esc(s.note || "")}</td></tr>`).join("")}</tbody></table></div>`;
    $("dnList").querySelectorAll("[data-w]").forEach((b) => { b.style.width = `${b.dataset.w}%`; });
    $("dnList").querySelectorAll("[data-ip]").forEach((row) => {
      const pick = () => { const i = v.stops.findIndex((st) => st.ips.includes(row.dataset.ip)); dnsMark([row.dataset.ip]); if (i >= 0) v.globe.select(i); };
      row.addEventListener("click", pick);
      row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    const mine = x.servers.filter(dnsMine).filter((s) => s.dns != null).sort((a, b) => a.dns - b.dns)[0];
    $("dnSide").innerHTML = `<div class="tr-kpis"><div><b>${best ? trMs(best.dns) : "—"}</b><span>fastest${best ? ` (${esc(best.provider || best.ip)})` : ""}</span></div>
        <div><b>${mine ? trMs(mine.dns) : "—"}</b><span>the router's own</span></div><div><b>${x.tested}${x.tested < x.total ? ` of ${x.total}` : ""}</b><span>servers</span></div></div>
      <h2>${running ? "So far" : "What we found"}</h2>${x.findings.map((f) => `<div class="rw-find ${f.sev === "bad" ? "fail" : f.sev}"><p class="small">${esc(f.text)}</p>${f.cmd ? `<pre class="cfg">${esc(f.cmd)}</pre>` : ""}</div>`).join("")}
      <div class="actions">${v.stops.length > 1 ? `<button type="button" class="btn primary" id="dnFly">Visit each one</button>` : ""}<button type="button" class="btn" id="dnPic">Save picture</button></div>
      <p class="small tr-key"><i class="ok"></i>fast <i class="warn"></i>slower <i class="bad"></i>slow or not answering</p>
      ${x.origin && !x.origin.approx ? "" : `<p class="small muted">This router has no saved location, so it's drawn ${x.origin?.how === "guess" ? "next to the DNS server with the shortest ping" : x.origin ? "in the middle of its country" : "nowhere - only the servers are shown"}. Set it on the router's page.</p>`}
      ${x.geo ? "" : `<p class="small muted">Connect IPinfo in Admin > Integrations so the router's country (and its public DNS servers) can be found.</p>`}`;
    $("dnFly")?.addEventListener("click", () => { if (v.globe.playing) v.globe.stop(); else { $("dnGlobe").scrollIntoView({ block: "nearest" }); v.globe.play(); } });
    $("dnPic").addEventListener("click", async () => {
      const blob = await v.globe.picture(`${r.device || ""} · DNS servers${best ? ` · fastest ${best.provider || best.ip} ${trMs(best.dns)}` : ""} · ${when(r.started_at || r.created_at)}`);
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `dns-check-${r.id}.png`; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    });
  }
  if (!x) $("dnSide").innerHTML = r.status === "failed" ? `<p class="status err">${esc(r.error || "The DNS check failed.")}</p>` : `<p class="muted">${running ? "Reading the router's DNS settings…" : "Stopped before anything answered."}</p>`;
  else if (r.status === "failed" && !$("dnErr")) $("dnSide").insertAdjacentHTML("afterbegin", `<p class="status err" id="dnErr">${esc(r.error || "The DNS check failed.")}</p>`);
  if (v.share !== r.status) { v.share = r.status; $("dnShare").innerHTML = diagShare(r); bindDiagShare(r); }
}
function dnsMark(ips) {
  $("dnList").querySelectorAll("[data-ip]").forEach((row) => row.classList.toggle("sel", ips.includes(row.dataset.ip)));
}
