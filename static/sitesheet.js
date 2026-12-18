"use strict";
// IPAM > Locations: printable site sheets - a location or one building on paper (or a PDF, from the browser's print dialog):
// the site plan, every floor's plan with its equipment numbered and listed below it, and each rack's drawing with what's in
// it. For the truck, a site survey or handing to the client. Drawn from the same tree and the same layout as the 3D view
// (Loc3D.plan), over the page: while it's open only the sheets show, so printing the page prints just them.
// Uses ipam.js globals at call time (el, api, toast, fmtLen, lenUnits, rackElevation). CSP: geometry through attributes.
window.SiteSheet = (function () {
  const NS = "http://www.w3.org/2000/svg", P = () => Loc3D.plan;
  const DRAW_W = 690, DRAW_H = 520;   // the most a drawing takes of a page (CSS px: fits A4 and Letter, upright)
  let host = null, body = null, loc = null, only = null, links = [], title = "";
  // what's on the sheets. Notes are off to begin with: they're the technicians' own, and these may go to the client
  const opt = { site: true, floors: true, racks: true, cables: true, ip: true, notes: false, lines: false };
  const OPTS = [["site", "Site plan"], ["floors", "Floor plans"], ["racks", "Racks"], ["cables", "Cables"], ["ip", "IP addresses"], ["notes", "Our notes"], ["lines", "Space to write"]];

  function svg(tag, attrs, parent, text) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }
  const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
  const pts = (ring) => ring.map((p) => p.join(",")).join(" ");
  const racksOf = (b) => b.rooms.flatMap((r) => r.racks.map((k) => ({ k, r })));
  const unitsIn = (b) => racksOf(b).reduce((n, x) => n + x.k.units.length, 0);
  const onFloor = (b, r) => (P().levelsOf(b).includes(P().floorOf(r)) ? P().floorOf(r) : 1);

  // ---- drawings ------------------------------------------------------------------------------------------------------
  // a drawing of x1..x2 by y1..y2 (cm), scaled to fit the page; px(n) = n printed pixels in its units
  function canvas(x1, y1, x2, y2, maxW = DRAW_W, maxH = DRAW_H) {
    const pad = 0.03 * Math.max(x2 - x1, y2 - y1) + 20; x1 -= pad; y1 -= pad; x2 += pad; y2 += pad;
    const w = x2 - x1, h = y2 - y1, s = Math.min(maxW / w, maxH / h), px = (n) => n / s, foot = px(26);
    const S = svg("svg", { class: "ss-draw", viewBox: `${x1} ${y1} ${w} ${h + foot}`, width: w * s, height: (h + foot) * s, role: "img" });
    return { S, px, s, x1, y1, x2, y2, bottom: y2 + foot };
  }
  function scaleBar(c) {   // a round length, about a fifth of the drawing
    const imp = lenUnits() === "imperial", unit = imp ? 30.48 : 100, want = (c.x2 - c.x1) / 5 / unit;
    const p = Math.pow(10, Math.floor(Math.log10(Math.max(want, 1)))), n = [5, 2, 1].map((m) => m * p).find((v) => v <= want) || 1;
    const x = c.x1 + c.px(6), y = c.bottom - c.px(8), end = x + n * unit;
    svg("path", { d: `M ${x} ${y - c.px(5)} V ${y} H ${end} V ${y - c.px(5)}`, class: "ss-scale", "stroke-width": c.px(1.5) }, c.S);
    svg("text", { x: end + c.px(6), y, "font-size": c.px(10), class: "ss-small" }, c.S, imp ? n + " ft" : n >= 1000 ? n / 1000 + " km" : n + " m");
  }
  function textIn(c, words, x, y, w, size) {   // a name in a box: wrapped, and smaller when it has to be
    const t = String(words).split(/\s+/);
    for (let f = size; ; f -= 1) {
      const max = Math.max(1, Math.floor(w * c.s / (f * 0.56))), lines = [];
      for (const q of t) { const last = lines[lines.length - 1]; if (last && (last + " " + q).length <= max) lines[lines.length - 1] = last + " " + q; else lines.push(q); }
      if (f > 6 && lines.some((l) => l.length > max)) continue;
      const e = svg("text", { x, y: y - c.px((lines.length - 1) * f * 0.55), "font-size": c.px(f), class: "ss-name" }, c.S);
      lines.forEach((l, i) => svg("tspan", { x, dy: c.px(f * (i ? 1.1 : 0.35)) }, e, l));
      return;
    }
  }
  // numbered markers, nudged apart where they'd cover each other (a line leads back to the real spot)
  function markers(c, list) {
    const R = 8, used = [], free = (x, y) => used.every((u) => Math.hypot(u.x - x, u.y - y) >= c.px(R * 2 + 3));
    for (const m of list) {
      let x = m.x, y = m.y;
      for (let ring = 1; !free(x, y) && ring < 6; ring++) for (let a = 0; a < 8 && !free(x, y); a++) {
        x = m.x + Math.cos(a * Math.PI / 4) * c.px(R * 2.4 * ring); y = m.y + Math.sin(a * Math.PI / 4) * c.px(R * 2.4 * ring);
      }
      used.push({ x, y });
      if (x !== m.x || y !== m.y) {
        svg("line", { x1: m.x, y1: m.y, x2: x, y2: y, class: "ss-lead", "stroke-width": c.px(1) }, c.S);
        svg("circle", { cx: m.x, cy: m.y, r: c.px(2), fill: m.color }, c.S);
      }
      if (m.square) svg("rect", { x: x - c.px(R + 2), y: y - c.px(R - 1), width: c.px(R * 2 + 4), height: c.px(R * 2 - 2), rx: c.px(2), class: "ss-mark", fill: m.color, "stroke-width": c.px(1) }, c.S);
      else svg("circle", { cx: x, cy: y, r: c.px(R), class: "ss-mark", fill: m.color, "stroke-width": c.px(1) }, c.S);
      svg("text", { x, y: y + c.px(3.2), "font-size": c.px(9), class: "ss-no" }, c.S, m.no);
    }
  }
  const gearMarks = (fx) => fx.map((f, i) => ({ x: f.x_cm, y: f.y_cm, no: String(i + 1), color: Fixtures.kindOf(f).color }));
  const isLine = (f) => f.kind === "road" || f.kind === "path" || f.kind === "fence";

  function drawSite(l, out) {
    const items = P().siteLayout(l), feats = l.site || []; let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    const take = ([x, y]) => { x1 = Math.min(x1, x); y1 = Math.min(y1, y); x2 = Math.max(x2, x); y2 = Math.max(y2, y); };
    items.forEach((it) => P().footOn(it).forEach(take)); feats.forEach((f) => f.pts.forEach(take)); out.forEach((f) => take([f.x_cm, f.y_cm]));
    const c = canvas(x1, y1, x2, y2), layer = (f) => (f.kind === "lot" ? 0 : isLine(f) ? 2 : 1);
    [...feats].sort((a, b) => layer(a) - layer(b)).forEach((f) => {
      if (isLine(f)) svg("polyline", { points: pts(f.pts), class: "ss-line ss-" + f.kind, "stroke-width": f.kind === "fence" ? c.px(1.5) : f.width || 300 }, c.S);
      else svg("polygon", { points: pts(f.pts), class: "ss-area ss-" + f.kind, "stroke-width": c.px(f.kind === "lot" ? 2 : 0.7), "stroke-dasharray": f.kind === "lot" ? `${c.px(10)} ${c.px(4)}` : null }, c.S);
    });
    feats.filter((f) => f.name).forEach((f) => {
      const n = f.pts.length;
      svg("text", { x: f.pts.reduce((a, p) => a + p[0] / n, 0), y: f.pts.reduce((a, p) => a + p[1] / n, 0), "font-size": c.px(9), class: "ss-fname" }, c.S, f.name);
    });
    items.forEach((it) => {
      svg("polygon", { points: pts(P().footOn(it)), class: "ss-bldg", "stroke-width": c.px(1.2), "stroke-dasharray": it.placed ? null : `${c.px(5)} ${c.px(3)}` }, c.S);
      textIn(c, it.b.name, it.cx, it.cy, Math.max(it.w, it.d), 11);
    });
    markers(c, gearMarks(out)); scaleBar(c);
    if (l.site_lat != null) {   // taken from the map, so up is north
      const x = c.x2 - c.px(14), y = c.bottom - c.px(20);
      svg("path", { d: `M ${x} ${y} l ${c.px(5)} ${c.px(14)} l ${-c.px(5)} ${-c.px(4)} l ${-c.px(5)} ${c.px(4)} Z`, class: "ss-north" }, c.S);
      svg("text", { x: x - c.px(12), y: y + c.px(12), "font-size": c.px(10), class: "ss-n" }, c.S, "N");
    }
    return c.S;
  }

  // One floor, or with `focus` a close-up of one of its rooms. Returns { S, close }: the drawing, and the rooms too small on
  // it for what's in them - their racks and equipment are left to a close-up of their own.
  function drawFloor(b, f, rooms, fx, tags, focus) {
    const L = P().bldgLayout(b), drawn = P().wallsOn(b, f), doors = P().openTo(b, f, P().floorDoors(b, f)), ring = P().ringOf(b);
    const at = (r) => { const s = L.spots[r.id], z = L.size[r.id], t = s.turn === 90 || s.turn === 270; return { s, z, w: t ? z.d : z.w, d: t ? z.w : z.d }; };   // its spot, and its size as it's turned
    let x1 = 0, y1 = 0, x2 = ring ? L.W : 0, y2 = ring ? L.D : 0;
    const take = (a, e, g, h) => { x1 = Math.min(x1, a); y1 = Math.min(y1, e); x2 = Math.max(x2, g); y2 = Math.max(y2, h); };
    rooms.forEach((r) => { const { s, w, d } = at(r); take(s.x - w / 2, s.y - d / 2, s.x + w / 2, s.y + d / 2); });
    fx.forEach((q) => take(q.x_cm, q.y_cm, q.x_cm, q.y_cm));
    drawn.forEach(([a, e, g, h]) => take(Math.min(a, g), Math.min(e, h), Math.max(a, g), Math.max(e, h)));
    if (focus) { const { s, w, d } = at(focus), m = 45; x1 = s.x - w / 2 - m; y1 = s.y - d / 2 - m; x2 = s.x + w / 2 + m; y2 = s.y + d / 2 + m; }
    const c = focus ? canvas(x1, y1, x2, y2, 325, 300) : canvas(x1, y1, x2, y2), marks = [], home = {};   // home: equipment -> the room it's in
    gearMarks(fx).forEach((m, i) => { const r = rooms.find((q) => { const { s, w, d } = at(q); return Math.abs(m.x - s.x) <= w / 2 + 25 && Math.abs(m.y - s.y) <= d / 2 + 25; }); home[i] = r?.id; });
    const has = (r) => r.racks.length + fx.filter((q, i) => home[i] === r.id).length;
    const close = focus ? [] : rooms.filter((r) => { const { w, d } = at(r); return has(r) && (w * c.s < 110 || d * c.s < 75); });
    if (ring) {
      svg("polygon", { points: pts(ring), class: "ss-slab" }, c.S);
      if (!drawn.length) ring.forEach((p, i) => {   // the outside wall, open at the entrances (walls drawn on the plan include it)
        const q = ring[(i + 1) % ring.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1, u = [(q[0] - p[0]) / len, (q[1] - p[1]) / len];
        P().wallRuns(len, (b.entrances || []).filter((e) => e.edge === i)).forEach(([a, z]) =>
          svg("line", { x1: p[0] + u[0] * a, y1: p[1] + u[1] * a, x2: p[0] + u[0] * z, y2: p[1] + u[1] * z, class: "ss-wall", "stroke-width": c.px(3) }, c.S));
      });
    }
    rooms.forEach((r) => {
      const { s, z } = at(r), w = z.w, d = z.d, t = s.turn || 0, co = Math.cos(t * Math.PI / 180), si = Math.sin(t * Math.PI / 180);
      const g = svg("g", { transform: `translate(${s.x} ${s.y}) rotate(${t}) translate(${-w / 2} ${-d / 2})` }, c.S);
      svg("rect", { x: 0, y: 0, width: w, height: d, class: "ss-room" }, g);
      const run = (wall, len, pt) => P().wallRuns(len, doors[r.id].filter((x) => x.wall === wall)).forEach(([a, e]) => {
        const p = pt(a), q = pt(e);
        svg("line", { x1: p[0], y1: p[1], x2: q[0], y2: q[1], class: "ss-wall", "stroke-width": c.px(1.6), "stroke-dasharray": s.placed ? null : `${c.px(5)} ${c.px(4)}` }, g);
      });
      run("back", w, (v) => [v, 0]); run("front", w, (v) => [v, d]); run("left", d, (v) => [0, v]); run("right", d, (v) => [w, v]);
      r.racks.forEach((k) => {
        const q = z.lay.spots[k.id], fp = P().footprint(k, q.facing), lx = q.x - w / 2, ly = q.y - d / 2;
        svg("rect", { x: q.x - fp.w / 2, y: q.y - fp.d / 2, width: fp.w, height: fp.d, class: "ss-rack" }, g);
        if (!close.includes(r) && (!focus || focus === r)) marks.push({ x: s.x + lx * co - ly * si, y: s.y + lx * si + ly * co, no: tags[k.id], color: "#252b34", square: true });
      });
    });
    drawn.forEach(([a, e, g, h, k]) => { if (k !== "d") svg("line", { x1: a, y1: e, x2: g, y2: h, class: k === "n" ? "ss-win" : "ss-wall", "stroke-width": c.px(k === "n" ? 1.2 : 2.2) }, c.S); });   // a door is a gap
    const all = marks.concat(gearMarks(fx).filter((m, i) => (focus ? home[i] === focus.id : !close.some((r) => r.id === home[i]))));
    if (!focus) rooms.forEach((r) => {   // names over everything, where no marker covers them: the middle, else further to the front or back
      const { s, w, d } = at(r), half = Math.min(w * 0.46, c.px(r.name.length * 3.3)) + c.px(9), tall = c.px(16);
      const clear = (dy) => !all.some((m) => Math.abs(m.x - s.x) < half && Math.abs(m.y - s.y - dy) < tall);
      textIn(c, r.name, s.x, s.y + ([0, 0.15, -0.15, 0.28, -0.28, 0.38, -0.38].map((k) => k * d).find(clear) ?? 0), w * 0.92, 11);
    });
    markers(c, all); scaleBar(c);
    return { S: c.S, close };
  }

  // ---- lists ---------------------------------------------------------------------------------------------------------
  function table(heads, rows) {
    const t = el("table", "ss-table"), h = el("tr"), th = el("thead"), tb = el("tbody");
    const keep = heads.map((x, i) => !i || rows.some((r) => r[i] != null && r[i] !== ""));   // a column with nothing in it isn't printed
    heads.forEach((x, i) => { if (keep[i]) h.appendChild(el("th", null, x)); });
    rows.forEach((r) => { const tr = el("tr"); r.forEach((v, i) => { if (keep[i]) tr.appendChild(el("td", null, v == null ? "" : String(v))); }); tb.appendChild(tr); });
    th.appendChild(h); t.appendChild(th); t.appendChild(tb); return t;
  }
  const gearTable = (fx) => table(["No.", "What", "Name / model", "Where", "IP address", "Notes"], fx.map((f, i) =>
    [i + 1, Fixtures.kindOf(f).label, [f.name || f.device, f.model].filter(Boolean).join(" · "), (Fixtures.MOUNTS[f.mount] || "") + (f.z_cm ? ", " + fmtLen(f.z_cm) + " up" : ""),
      opt.ip ? f.management_ip : "", opt.notes ? f.notes : ""]));
  function writeIn(box) {
    if (!opt.lines) return;
    const w = el("div", "ss-lines"); w.appendChild(el("span", null, "Notes")); for (let i = 0; i < 4; i++) w.appendChild(el("i")); box.appendChild(w);
  }

  function rackSheet(b, r, k, tag) {
    const box = el("section", "ss-rackbox"), h = el("h4"), things = [...k.units.map((u) => ({ ...u, what: u.type || "" })), ...k.items.map((i) => ({ ...i, what: i.label }))];
    h.appendChild(el("span", "ss-tag", tag)); h.appendChild(document.createTextNode(k.name)); box.appendChild(h);
    box.appendChild(el("p", "ss-sub", [P().multiLevel(b) ? P().floorName(b, P().floorOf(r)) : "", r.name, k.size_u + "U", P().rackKind(k), k.used_u + "U used"].filter(Boolean).join(" · ")));
    if (opt.notes && (k.description || k.notes)) box.appendChild(el("p", "ss-note", [k.description, k.notes].filter(Boolean).join("\n")));
    const row = el("div", "ss-rackrow"), rear = k.form === "four_post" && things.some((x) => !x.shelf_id && x.rack_face === "rear");
    const shown = opt.ip ? k : { ...k, units: k.units.map((u) => ({ ...u, management_ip: null })) };
    const side = (face, name) => { const c = el("div", "ss-elev"); if (rear) c.appendChild(el("div", "ss-face", name)); c.appendChild(rackElevation(shown, face, true)); row.appendChild(c); };
    side("front", "Front"); if (rear) side("rear", "Rear");
    things.sort((a, z) => z.rack_u - a.rack_u || (a.shelf_id ? 1 : 0) - (z.shelf_id ? 1 : 0) || (a.shelf_pos || 0) - (z.shelf_pos || 0));
    const list = table(["Unit", "Name", "What", "IP address"], things.map((x) => [(x.shelf_id ? "↳ " : "") + P().uSpan(x) + (x.rack_face === "rear" && !x.shelf_id ? " rear" : ""),
      x.name || x.what, [x.name ? x.what : "", x.model].filter(Boolean).join(" · "), opt.ip ? x.management_ip : ""]));
    if (rear) { box.appendChild(row); box.appendChild(list); } else { row.appendChild(list); box.appendChild(row); }
    writeIn(box); return box;
  }

  function buildingSheets(b) {
    const racks = racksOf(b), tags = {}; racks.forEach((x, i) => { tags[x.k.id] = "R" + (i + 1); });   // how the plan and the lists refer to a rack
    const wrap = el("section", "ss-part"), ml = P().multiLevel(b);
    wrap.appendChild(el("h2", null, b.name));
    wrap.appendChild(el("p", "ss-sub", [b.address, ml ? plural(b.floors || 1, "floor") + (b.basements ? " + " + plural(b.basements, "basement") : "") : "", b.width_cm && b.depth_cm ? fmtLen(b.width_cm) + " × " + fmtLen(b.depth_cm) : "",
      plural(b.rooms.length, "room"), plural(racks.length, "rack"), plural(unitsIn(b), "device")].filter(Boolean).join(" · ")));
    if (opt.notes && b.notes) wrap.appendChild(el("p", "ss-note", b.notes));
    let first = true;
    if (opt.floors) for (const f of P().levelsOf(b)) {
      const rooms = b.rooms.filter((r) => onFloor(b, r) === f), fx = (loc.fixtures || []).filter((q) => q.building_id === b.id && (q.floor || 1) === f);
      if (!rooms.length && !fx.length && !P().wallsOn(b, f).length) continue;
      const sec = el("section", "ss-floor" + (first ? "" : " next")); first = false;
      if (ml) sec.appendChild(el("h3", null, P().floorName(b, f)));
      const plan = drawFloor(b, f, rooms, fx, tags); sec.appendChild(plan.S);
      if (plan.close.length) {
        const g = el("div", "ss-close");
        plan.close.forEach((r) => { const q = el("figure"); q.appendChild(el("figcaption", null, r.name + " close up")); q.appendChild(drawFloor(b, f, rooms, fx, tags, r).S); g.appendChild(q); });
        sec.appendChild(g);
      }
      if (rooms.some((r) => r.pos_x_cm == null)) sec.appendChild(el("p", "ss-sub", "Rooms with dashed walls haven't been placed on the floor plan yet, so they may not be where they're drawn."));
      const here = racks.filter((x) => onFloor(b, x.r) === f);
      if (here.length) sec.appendChild(table(["Rack", "Name", "Room", "Size", "In use"], here.map((x) => [tags[x.k.id], x.k.name, x.r.name, x.k.size_u + "U · " + P().rackKind(x.k), x.k.used_u + "U · " + plural(x.k.units.length, "device")])));
      if (fx.length) sec.appendChild(gearTable(fx));
      writeIn(sec); wrap.appendChild(sec);
    }
    if (opt.racks) {
      const full = racks.filter((x) => x.k.units.length || x.k.items.length), bare = racks.filter((x) => !full.includes(x));
      if (full.length) wrap.appendChild(el("h3", null, "Racks"));
      full.forEach((x) => wrap.appendChild(rackSheet(b, x.r, x.k, tags[x.k.id])));
      if (bare.length) wrap.appendChild(el("p", "ss-sub", "Nothing recorded in: " + bare.map((x) => `${tags[x.k.id]} ${x.k.name} (${x.r.name})`).join(", ") + "."));
    }
    if (opt.cables) {
      const at = {}, all = {};
      racks.forEach((x) => x.k.units.forEach((u) => { at[u.id] = `${u.name} (${tags[x.k.id]} ${P().uSpan(u)})`; }));
      loc.buildings.forEach((q) => racksOf(q).forEach((x) => x.k.units.forEach((u) => { all[u.id] = `${u.name} (${q.name}, ${x.k.name})`; })));
      const mine = links.filter((l) => l.media !== "none" && (at[l.a] || at[l.b]) && all[l.a] && all[l.b]);
      if (mine.length) {
        wrap.appendChild(el("h3", null, "Cables"));
        wrap.appendChild(table(["From", "Port", "To", "Port", "Type", "Notes"], mine.map((l) =>
          [at[l.a] || all[l.a], l.a_port, at[l.b] || all[l.b], l.b_port, (P().LINK_MEDIA[l.media] || "Copper") + (l.auto ? " (found by discovery)" : ""), opt.notes ? l.notes : ""])));
      }
    }
    return wrap;
  }

  function render() {
    body.textContent = "";
    const B = window.BRAND || {}, bl = only ? loc.buildings.filter((b) => b.id === only) : loc.buildings, out = (loc.fixtures || []).filter((f) => !f.building_id);
    const when = new Date().toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
    const hd = el("header", "ss-head"), tx = el("div");
    if (B.logo_url) { const i = el("img", "ss-logo"); i.src = B.logo_url; i.alt = ""; hd.appendChild(i); }
    tx.appendChild(el("div", "ss-sub", [B.company || B.product || "TikManager", when].join(" · ")));
    tx.appendChild(el("h1", null, loc.name + (only ? " · " + bl[0].name : "")));
    tx.appendChild(el("div", "ss-sub", [loc.org, (only && bl[0].address) || loc.address].filter(Boolean).join(" · ")));
    hd.appendChild(tx); body.appendChild(hd);
    if (!only) {
      if (opt.site && ((loc.site || []).length || out.length || bl.length > 1)) {
        const s = el("section", "ss-site"); s.appendChild(el("h2", null, "Site plan")); s.appendChild(drawSite(loc, out));
        if (loc.site_lat != null) s.appendChild(el("p", "ss-sub", "Map shapes © OpenStreetMap contributors"));
        if (bl.some((b) => b.site_x_cm == null)) s.appendChild(el("p", "ss-sub", "Buildings with a dashed outline haven't been placed on the site plan yet."));
        if (out.length) s.appendChild(gearTable(out));
        writeIn(s); body.appendChild(s);
      }
      if (bl.length > 1) body.appendChild(table(["Building", "Address", "Floors", "Rooms", "Racks", "Devices"], bl.map((b) =>
        [b.name, b.address, (b.floors || 1) + (b.basements ? " + " + plural(b.basements, "basement") : ""), b.rooms.length, racksOf(b).length, unitsIn(b)])));
    }
    // a building with no rooms placed and nothing in it yet doesn't get a page of its own
    const worth = (b) => Object.keys(b.walls || {}).length > 0 || only || racksOf(b).some((x) => x.k.units.length || x.k.items.length) || b.rooms.some((r) => r.pos_x_cm != null) || (loc.fixtures || []).some((f) => f.building_id === b.id);
    const bare = bl.filter((b) => !worth(b));
    bl.filter(worth).forEach((b) => body.appendChild(buildingSheets(b)));
    if (bare.length) body.appendChild(el("p", "ss-sub", "No floor plan or equipment recorded yet in: " + bare.map((b) => b.name).join(", ") + "."));
    body.appendChild(el("footer", "ss-sub", `Prepared ${when} with ${B.product || "TikManager"}.`));
  }

  // ---- open / close --------------------------------------------------------------------------------------------------
  const keys = (e) => {   // the 3D view underneath has its own arrow keys and Esc
    e.stopPropagation(); if (e.key === "Escape") { e.preventDefault(); close(); }
  };
  async function open(locId, bldgId) {
    if (host) return;
    const r = await api("/api/ipam/locations/tree"), l = (r.locations || []).find((x) => x.id === locId), b = l && bldgId ? l.buildings.find((x) => x.id === bldgId) : null;
    if (!l || (bldgId && !b)) return toast("That isn't there any more - it may have been deleted.");
    loc = l; links = r.links || []; only = bldgId || null; title = document.title;
    host = el("div", "ss"); host.id = "siteSheet"; body = el("div", "ss-page");
    const bar = el("div", "ss-bar"), pr = el("button", "btn primary", "Print / save as PDF"), x = el("button", "btn", "Close");
    pr.type = x.type = "button"; pr.addEventListener("click", () => window.print()); x.addEventListener("click", close);
    bar.appendChild(pr); bar.appendChild(x);
    OPTS.filter(([k]) => !(only && k === "site")).forEach(([k, t]) => {
      const lb = el("label", "ss-opt"), i = el("input"); i.type = "checkbox"; i.checked = opt[k];
      i.addEventListener("change", () => { opt[k] = i.checked; render(); });
      lb.appendChild(i); lb.appendChild(document.createTextNode(t)); bar.appendChild(lb);
    });
    host.appendChild(bar); host.appendChild(body); render();
    document.title = [l.name, b?.name, "site sheets"].filter(Boolean).join(" - ");   // what the PDF will be called
    document.body.appendChild(host); document.documentElement.classList.add("ss-open"); window.scrollTo(0, 0);
    window.addEventListener("keydown", keys, true); pr.focus();
  }
  function close() {
    if (!host) return;
    host.remove(); host = body = null; document.title = title;
    document.documentElement.classList.remove("ss-open"); window.removeEventListener("keydown", keys, true);
    window.dispatchEvent(new Event("resize"));   // the 3D view measures itself again
  }
  return { open, close };
})();
