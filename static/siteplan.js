"use strict";
// IPAM > Locations: the site plan editor - a location's grounds from above, drawn to scale on a grid (SVG, 1 unit =
// 1 cm): a campus, an industrial estate, a school. Drag the buildings to where they stand and turn them to any angle,
// and draw what's around them - lawns, car parks, plazas, water, trees (areas) and roads and paths (lines with a width).
// Opened from the 3D view (ipamscene.js), which hands it the location's buildings (their footprints and where they are)
// and gets told when the plan was saved. Uses ipam.js globals at call time (el, post, toast, fmtLen, lenUnits, lenValue, parseLen).
// CSP: no inline styles in markup - SVG geometry is set through attributes.
window.SitePlan = (function () {
  const NS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  const AREAS = { lot: "Lot / property line", lawn: "Lawn", parking: "Car park", plaza: "Plaza / paving", water: "Water", trees: "Trees" };
  const LINES = { road: "Road", path: "Path", fence: "Fence" };
  const KIND = { ...AREAS, ...LINES };
  const isLine = (k) => k in LINES;
  const snapStep = () => (lenUnits() === "imperial" ? 60.96 : 50);   // 2 ft / 50 cm
  const snap = (v) => Math.round(v / snapStep()) * snapStep();
  const r1 = (v) => Math.round(v * 10) / 10;
  const rad = (a) => a * Math.PI / 180;

  const areaOf = (P) => Math.abs(P.reduce((a, p, i) => { const q = P[(i + 1) % P.length]; return a + p[0] * q[1] - q[0] * p[1]; }, 0)) / 2;   // cm2
  function fmtArea(a) {
    const m = a / 10000;
    if (lenUnits() !== "imperial") return Math.round(m).toLocaleString() + " m²" + (m > 2000 ? " (" + (m / 10000).toFixed(2) + " ha)" : "");
    const f = m * 10.7639; return Math.round(f).toLocaleString() + " sq ft" + (f > 5000 ? " (" + (f / 43560).toFixed(2) + " acres)" : "");
  }
  // An outline from the map (site cm, any angle) -> a building: turned square, so its floor plan has straight walls
  function shapeOf(pts) {
    let P = pts.filter((p, i) => { const q = pts[(i + 1) % pts.length]; return Math.hypot(p[0] - q[0], p[1] - q[1]) > 15; });
    P = P.filter((p, i) => { const a = P[(i + P.length - 1) % P.length], b = P[(i + 1) % P.length], l = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
      return Math.abs((b[0] - a[0]) * (a[1] - p[1]) - (a[0] - p[0]) * (b[1] - a[1])) / l > 12; });   // drop points along a straight side
    if (P.length < 3) P = pts;
    let best = 0, ang = 0;
    P.forEach((p, i) => { const q = P[(i + 1) % P.length], l = Math.hypot(q[0] - p[0], q[1] - p[1]); if (l > best) { best = l; ang = Math.atan2(q[1] - p[1], q[0] - p[0]) * 180 / Math.PI; } });
    ang = ((ang % 90) + 90) % 90; if (ang > 45) ang -= 90;
    const c = Math.cos(rad(ang)), s = Math.sin(rad(ang)), Q = P.map(([x, y]) => [x * c + y * s, -x * s + y * c]);   // turned back by ang
    const x1 = Math.min(...Q.map((p) => p[0])), y1 = Math.min(...Q.map((p) => p[1])), w = Math.max(...Q.map((p) => p[0])) - x1, d = Math.max(...Q.map((p) => p[1])) - y1;
    const mx = x1 + w / 2, my = y1 + d / 2, box = areaOf(Q) / (w * d) > 0.97;
    const ring = box ? [[0, 0], [w, 0], [w, d], [0, d]] : Q.map(([x, y]) => [r1(x - x1), r1(y - y1)]);
    return { ring, w, d, cx: mx * c - my * s, cy: mx * s + my * c, turn: (ang + 360) % 360, shape: box ? { width_cm: r1(w), depth_cm: r1(d) } : { outline: ring } };
  }
  // The same footprint on the same spot, its plan turned a quarter at a time, to lie the way building b's own plan does:
  // wide where it was wide, its front towards the same side.
  function likePlan(f, b) {
    const ways = [f];
    for (let i = 0; i < 3; i++) {
      const p = ways[i], ring = p.ring.map(([x, y]) => [r1(y), r1(p.w - x)]);
      ways.push({ ...p, ring, w: p.d, d: p.w, turn: (p.turn + 90) % 360, shape: p.shape.outline ? { outline: ring } : { width_cm: p.shape.depth_cm, depth_cm: p.shape.width_cm } });
    }
    const off = (a) => { const q = Math.abs(a - (b.turn || 0)) % 360; return Math.min(q, 360 - q); }, long = (x) => (x.w > x.d * 1.1 ? 1 : x.d > x.w * 1.1 ? -1 : 0);
    const same = ways.filter((x) => !b.w || !long(b) || !long(x) || long(x) === long(b));
    return same.sort((x, y) => off(x.turn) - off(y.turn))[0];
  }

  let st = null;   // the open editor (see open())

  // a building's footprint on the site: its ring (local cm from its back-left corner) turned about its centre and moved
  function ringOn(b) {
    const c = Math.cos(rad(b.turn)), s = Math.sin(rad(b.turn));
    return b.ring.map(([x, y]) => { const u = x - b.w / 2, v = y - b.d / 2; return [b.cx + u * c - v * s, b.cy + u * s + v * c]; });
  }
  function bounds() {
    let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    const take = (p) => { x1 = Math.min(x1, p[0]); y1 = Math.min(y1, p[1]); x2 = Math.max(x2, p[0]); y2 = Math.max(y2, p[1]); };
    st.bldgs.forEach((b) => ringOn(b).forEach(take));
    st.feats.forEach((f) => f.pts.forEach(take)); st.gear.list.forEach((f) => take([f.x_cm, f.y_cm]));
    if (x1 === Infinity) { x1 = 0; y1 = 0; x2 = 5000; y2 = 3000; }
    return { x1, y1, x2, y2 };
  }
  const selB = () => (st.sel && st.sel.b != null ? st.bldgs.find((b) => b.id === st.sel.b) || null : null);
  const selF = () => (st.sel && st.sel.f != null ? st.feats[st.sel.f] || null : null);

  function open(opts) {
    st = { ...opts, bldgs: opts.buildings.map((b) => ({ ...b, ring: b.ring.map((p) => [...p]) })), feats: (opts.site || []).map((f) => ({ ...f, pts: f.pts.map((p) => [...p]) })),
      featsChanged: false, moved: new Set(opts.buildings.filter((b) => !b.placed).map((b) => b.id)), sel: null, tool: "move", kind: "lawn",
      drawPts: null, hover: null, dirty: false, view: null, drag: null,
      outdoors: true, origin: opts.loc.lat != null ? { lat: opts.loc.lat, lon: opts.loc.lon } : null, newOrigin: false, map: null, found: null, cand: null, radius: 150, busy: "", newB: 0 };
    st.gear = Fixtures.tool(st, { draw, side, snap, wall: gearWall });
    st.root = el("div", "fp sp");
    st.svg = svg("svg", { class: "fp-svg" }, st.root);
    st.hint = el("div", "fp-hint"); st.root.appendChild(st.hint);
    const zoom = el("div", "fp-zoom");
    [["+", "Zoom in", "in"], ["−", "Zoom out", "out"], ["Fit", "Show the whole site", "fit"]].forEach(([t, ti, a]) => {
      const b = el("button", "btn tiny", t); b.type = "button"; b.title = ti; b.dataset.spzoom = a; zoom.appendChild(b);
    });
    st.root.appendChild(zoom);
    opts.host.textContent = ""; opts.host.appendChild(st.root);
    bind();
    fit(); draw(); side();
  }
  function close(saved) { if (!st) return; const done = st.onClose; st = null; done(saved); }
  function cancel() {
    if (st.dirty && !confirm("Leave the site plan without saving your changes?")) return;
    close(false);
  }
  const isOpen = () => !!st;
  function gearWall(p) {   // the outside wall nearest a point, for equipment on the outside of a building
    let best = null; const tol = 30 / st.view.s;
    for (const b of st.bldgs) {
      const R = ringOn(b), sq = R.reduce((s, c, j) => { const e = R[(j + 1) % R.length]; return s + c[0] * e[1] - e[0] * c[1]; }, 0);
      R.forEach((a, i) => {
        const q = R[(i + 1) % R.length], len = Math.hypot(q[0] - a[0], q[1] - a[1]) || 1, u = [(q[0] - a[0]) / len, (q[1] - a[1]) / len];
        const at = Math.min(Math.max((p.x - a[0]) * u[0] + (p.y - a[1]) * u[1], 0), len), x = a[0] + u[0] * at, y = a[1] + u[1] * at, off = Math.hypot(p.x - x, p.y - y);
        if (off > tol || (best && best.off <= off)) return;
        best = { x, y, off, n: sq > 0 ? [u[1], -u[0]] : [-u[1], u[0]] };
      });
    }
    return best;
  }

  // ---- view: the SVG viewBox in cm ---------------------------------------------------------------------------------
  function fit(only) {   // everything, or just these points
    const b = only ? { x1: Math.min(...only.map((p) => p[0])), y1: Math.min(...only.map((p) => p[1])), x2: Math.max(...only.map((p) => p[0])), y2: Math.max(...only.map((p) => p[1])) } : bounds(), w0 = b.x2 - b.x1, d0 = b.y2 - b.y1, pad = Math.max(w0, d0) * 0.08 + 500;
    const W = st.svg.clientWidth || 800, H = st.svg.clientHeight || 600, w = w0 + pad * 2, d = d0 + pad * 2, s = Math.min(W / w, H / d);
    st.view = { s, x: b.x1 - pad - (W / s - w) / 2, y: b.y1 - pad - (H / s - d) / 2 };
  }
  function applyView() {
    const W = st.svg.clientWidth || 800, H = st.svg.clientHeight || 600, v = st.view;
    st.svg.setAttribute("viewBox", `${v.x} ${v.y} ${W / v.s} ${H / v.s}`);
  }
  function zoomAt(f, px, py) {
    const v = st.view, s2 = Math.min(Math.max(v.s * f, 0.0005), 2);
    const p = toPlan(px, py); v.x = p.x - (p.x - v.x) * v.s / s2; v.y = p.y - (p.y - v.y) * v.s / s2; v.s = s2;
    draw();
  }
  function toPlan(cx, cy) { const r = st.svg.getBoundingClientRect(); return { x: st.view.x + (cx - r.left) / st.view.s, y: st.view.y + (cy - r.top) / st.view.s }; }
  // the grid square for this zoom: the smallest round length at least 14 px across
  function gridStep() {
    const steps = lenUnits() === "imperial" ? [30.48, 152.4, 304.8, 1524, 3048, 15240, 30480] : [100, 500, 1000, 5000, 10000, 50000, 100000];
    return steps.find((g) => g * st.view.s >= 14) || steps[steps.length - 1];
  }

  // ---- drawing -----------------------------------------------------------------------------------------------------
  function draw() {
    applyView();
    const S = st.svg, s = st.view.s, px = (n) => n / s;
    S.textContent = "";
    S.classList.toggle("drawing", st.tool !== "move");
    const defs = svg("defs", {}, S), g1 = gridStep();
    const p1 = svg("pattern", { id: "spGrid", width: g1, height: g1, patternUnits: "userSpaceOnUse" }, defs);
    svg("path", { d: `M ${g1} 0 L 0 0 0 ${g1}`, class: "fp-grid", "stroke-width": px(1) }, p1);
    const g10 = g1 * 10, p10 = svg("pattern", { id: "spGrid10", width: g10, height: g10, patternUnits: "userSpaceOnUse" }, defs);
    svg("rect", { width: g10, height: g10, fill: "url(#spGrid)" }, p10);
    svg("path", { d: `M ${g10} 0 L 0 0 0 ${g10}`, class: "fp-grid10", "stroke-width": px(1.2) }, p10);
    const v = st.view, W = (S.clientWidth || 800) / s, H = (S.clientHeight || 600) / s;
    svg("rect", { x: v.x, y: v.y, width: W, height: H, fill: "url(#spGrid10)" }, S);

    // the grounds: areas first, then roads and paths over them
    const lay = (f) => (f.kind === "lot" ? 0 : isLine(f.kind) ? 2 : 1), order = st.feats.map((f, i) => i).sort((a, b) => lay(st.feats[a]) - lay(st.feats[b]));
    for (const i of order) {
      const f = st.feats[i], picked = st.sel?.f === i, pts = f.pts.map((p) => p.join(",")).join(" ");
      if (isLine(f.kind)) {
        svg("polyline", { points: pts, class: "sp-line sp-" + f.kind + (picked ? " sel" : ""), "stroke-width": f.kind === "fence" ? px(3) : f.width, "data-f": i }, S);
        if (f.kind === "road") svg("polyline", { points: pts, class: "sp-road-mid", "stroke-width": px(1.5), "stroke-dasharray": `${px(10)} ${px(8)}` }, S);
      } else svg("polygon", { points: pts, class: "sp-area sp-" + f.kind + (picked ? " sel" : ""), "stroke-width": px(f.kind === "lot" ? 4 : picked ? 2.5 : 1),
        "stroke-dasharray": f.kind === "lot" ? `${px(14)} ${px(5)} ${px(3)} ${px(5)}` : null, "data-f": i }, S);
      if (f.kind === "lot") f.pts.forEach((p, j) => {
        const q = f.pts[(j + 1) % f.pts.length], l = Math.hypot(q[0] - p[0], q[1] - p[1]);
        if (l * s > 60) svg("text", { x: (p[0] + q[0]) / 2, y: (p[1] + q[1]) / 2 - px(6), class: "fp-size", "font-size": px(10.5) }, S).textContent = fmtLen(l);
      });
      if (f.name && f.pts.length) {
        const c = f.pts.reduce((a, p) => [a[0] + p[0] / f.pts.length, a[1] + p[1] / f.pts.length], [0, 0]);
        svg("text", { x: c[0], y: c[1], class: "sp-fname", "font-size": px(11) }, S).textContent = f.name;
      }
    }
    // buildings
    for (const b of st.bldgs) {
      const picked = st.sel?.b === b.id;
      svg("polygon", { points: ringOn(b).map((p) => p.join(",")).join(" "), class: "sp-bldg" + (picked ? " sel" : "") + (b.placed || b.touched ? "" : " auto"),
        "stroke-width": px(picked ? 2.5 : 1.5), "data-b": b.id }, S);
      svg("text", { x: b.cx, y: b.cy + px(4), class: "fp-name", "font-size": px(13), "data-b": b.id }, S).textContent = b.name;
      if (b.address && Math.min(b.w, b.d) * s > 40) svg("text", { x: b.cx, y: b.cy + px(18), class: "fp-size", "font-size": px(10), "data-b": b.id }, S).textContent = b.address;
    }
    st.gear.draw(S, px);
    // shapes from the map, waiting to be used
    if (st.tool === "map" && st.map) st.map.buildings.forEach((m, i) => {
      if (m.used) return;
      svg("polygon", { points: m.pts.map((p) => p.join(",")).join(" "), class: "sp-cand" + (st.cand === i ? " sel" : ""), "stroke-width": px(st.cand === i ? 3 : 1.5), "data-cand": i }, S);
      if (m.name || m.address) { const n = m.pts.length; svg("text", { x: m.pts.reduce((a, p) => a + p[0] / n, 0), y: m.pts.reduce((a, p) => a + p[1] / n, 0), class: "fp-size", "font-size": px(10.5) }, S).textContent = m.name || m.address; }
    });
    // the picked building's turn handle, above its back wall
    const sb = st.tool === "move" && selB();
    if (sb) {
      const c = Math.cos(rad(sb.turn)), sn = Math.sin(rad(sb.turn)), off = sb.d / 2 + px(28);
      const hx = sb.cx + off * sn, hy = sb.cy - off * c, ex = sb.cx + (sb.d / 2) * sn, ey = sb.cy - (sb.d / 2) * c;
      svg("line", { x1: ex, y1: ey, x2: hx, y2: hy, class: "sp-turnline", "stroke-width": px(1.5) }, S);
      svg("circle", { cx: hx, cy: hy, r: px(8), class: "sp-turn", "data-turn": "1", "stroke-width": px(1.5) }, S);
    }
    // the picked ground's corners (+ on each side to add one)
    const sf = st.tool === "move" && selF();
    if (sf) {
      const P = sf.pts, n = isLine(sf.kind) ? P.length - 1 : P.length;
      for (let i = 0; i < n; i++) {
        const a = P[i], q = P[(i + 1) % P.length];
        if (Math.hypot(q[0] - a[0], q[1] - a[1]) * s > 30) svg("circle", { cx: (a[0] + q[0]) / 2, cy: (a[1] + q[1]) / 2, r: px(6), class: "fp-mid", "data-mid": i, "stroke-width": px(1.5) }, S);
      }
      P.forEach((p, i) => svg("circle", { cx: p[0], cy: p[1], r: px(7), class: "fp-pt" + (i === st.selPt ? " sel" : ""), "data-pt": i, "stroke-width": px(1.5) }, S));
    }
    // something being drawn
    if (st.drawPts) {
      const P = st.drawPts, line = isLine(st.kind), all = P.concat(st.hover ? [st.hover] : []);
      if (all.length > 1) svg("polyline", { points: all.map((p) => p.join(",")).join(" "), class: line ? "sp-line sp-" + st.kind + " drawing" : "fp-trace",
        "stroke-width": line ? defaultWidth(st.kind) : px(2.5) }, S);
      P.forEach((p, i) => svg("circle", { cx: p[0], cy: p[1], r: px(i === 0 && !line ? 8 : 5), class: "fp-pt" + (i === 0 && !line ? " first" : ""), "data-first": i === 0 && !line ? "1" : null, "stroke-width": px(1.5) }, S));
      if (st.hover && P.length) { const a = P[P.length - 1]; svg("text", { x: (a[0] + st.hover[0]) / 2, y: (a[1] + st.hover[1]) / 2 - px(6), class: "fp-size", "font-size": px(11) }, S).textContent = fmtLen(Math.hypot(st.hover[0] - a[0], st.hover[1] - a[1])); }
    }
    // north, for reading the plan
    const nx = v.x + W - px(36), ny = v.y + px(40);
    svg("path", { d: `M ${nx} ${ny - px(16)} L ${nx + px(7)} ${ny + px(6)} L ${nx} ${ny + px(1)} L ${nx - px(7)} ${ny + px(6)} Z`, class: "sp-north" }, S);
    svg("text", { x: nx, y: ny + px(20), class: "fp-size", "font-size": px(11) }, S).textContent = "N";
    hint();
  }
  const defaultWidth = (k) => (k === "fence" ? 10 : k === "road" ? (lenUnits() === "imperial" ? 731.52 : 700) : (lenUnits() === "imperial" ? 182.88 : 200));   // 24 ft / 7 m, 6 ft / 2 m
  function hint() {
    const g = "Grid: " + fmtLen(gridStep()) + " squares";
    st.hint.textContent = (st.tool === "gear" ? "Pick equipment, then click where it goes · drag to move it · R turns it 15° · Delete removes it"
      : st.tool === "map" ? "Click a blue building to use its shape · drag empty space to pan · scroll to zoom" : st.drawPts
      ? (isLine(st.kind) ? "Click along the " + LINES[st.kind].toLowerCase() + " · press Enter (or double-click) to finish · Esc to cancel"
        : "Click each corner of the " + AREAS[st.kind].toLowerCase() + " · click the first corner (or press Enter) to finish · Esc to cancel")
      : "Drag a building to move it · drag its round handle to turn it (Shift: no snapping) · R turns 15° · click grounds to change them · drag empty space to pan · scroll to zoom") + " · " + g;
  }

  // ---- side panel ----------------------------------------------------------------------------------------------------
  function side() {
    const S = st.side; S.textContent = "";
    const hd = el("div", "l3-hd");
    hd.appendChild(el("div", "l3-kind", "Location · " + st.loc.name));
    hd.appendChild(el("h2", null, "Site plan"));
    const tools = el("div", "seg-toggle fp-tools");
    [["move", "Move & turn"], ["area", "Draw an area"], ["line", "Road, path or fence"], ["gear", "Equipment"], ["map", "Shapes from map"]].forEach(([v, t]) => {
      const b = el("button", st.tool === v ? "on" : null, t); b.type = "button"; b.dataset.sptool = v; tools.appendChild(b);
    });
    hd.appendChild(tools);
    const acts = el("div", "l3-acts");
    const save = el("button", "btn tiny primary", "Save plan"); save.type = "button"; save.dataset.spsave = "1"; save.disabled = !!st.drawPts;
    const cancel = el("button", "btn tiny", "Cancel"); cancel.type = "button"; cancel.dataset.spcancel = "1";
    acts.appendChild(save); acts.appendChild(cancel); hd.appendChild(acts);
    S.appendChild(hd);

    if (st.tool === "area" || st.tool === "line") {
      const box = el("div", "l3-detail fp-card"), list = st.tool === "area" ? AREAS : LINES;
      box.appendChild(el("h3", null, st.tool === "area" ? "Draw an area" : "Draw a road, path or fence"));
      const kinds = el("div", "seg-toggle");
      for (const k in list) { const b = el("button", st.kind === k ? "on" : null, list[k]); b.type = "button"; b.dataset.spkind = k; kinds.appendChild(b); }
      box.appendChild(kinds);
      box.appendChild(el("p", "muted small", st.tool === "area" ? "Click each corner on the plan; click the first corner again (or press Enter) to finish."
        : "Click along its middle; press Enter or double-click to finish. You can change its width afterwards."));
      if (st.kind === "lot") {   // a plain lot by its size
        const w = el("input"), d = el("input"), r = el("div", "fp-row"); w.dataset.splot = "w"; d.dataset.splot = "d"; w.placeholder = d.placeholder = lenUnits() === "imperial" ? "e.g. 200'" : "e.g. 60 m";
        r.appendChild(fieldRow("Lot width", w)); r.appendChild(fieldRow("Lot depth", d)); box.appendChild(r);
        const a = el("div", "l3-acts"), b = el("button", "btn tiny", "Make a rectangular lot"); b.type = "button"; b.dataset.spmklot = "1"; a.appendChild(b); box.appendChild(a);
        box.appendChild(el("p", "muted small", "Lot sizes are on the deed, survey or county property map - OpenStreetMap doesn't have them. Drag its corners afterwards."));
      }
      S.appendChild(box);
    }
    if (st.tool === "gear") return st.gear.side(S);
    if (st.tool === "map") return mapSide(S);
    const b = st.tool === "move" && selB(), f = st.tool === "move" && selF();
    if (b) {
      const card = el("div", "l3-detail fp-card");
      card.appendChild(el("h3", null, b.name));
      card.appendChild(el("p", "muted small", [b.address || "No address of its own (Edit building)", fmtLen(b.w) + " × " + fmtLen(b.d) + (b.sized ? "" : " (size not set - drawn from its rooms)")].join(" · ")));
      const t = el("input"); t.value = String(Math.round(b.turn * 10) / 10); t.dataset.spf = "turn";
      card.appendChild(fieldRow("Turned (degrees)", t));
      const a = el("div", "l3-acts");
      [["⟲ 15°", "-15"], ["15° ⟳", "15"], ["Straight", "0"]].forEach(([tx, v]) => { const bt = el("button", "btn tiny", tx); bt.type = "button"; bt.dataset.sprot = v; a.appendChild(bt); });
      card.appendChild(a);
      S.appendChild(card);
    } else if (f) {
      const card = el("div", "l3-detail fp-card");
      card.appendChild(el("h3", null, KIND[f.kind]));
      const n = el("input"); n.value = f.name || ""; n.placeholder = isLine(f.kind) ? "e.g. College Drive" : "e.g. Main Quad"; n.dataset.spf = "name";
      card.appendChild(fieldRow("Name", n));
      const k = el("select"); k.dataset.spf = "kind";
      for (const x in (isLine(f.kind) ? LINES : AREAS)) { const o = el("option", null, KIND[x]); o.value = x; if (x === f.kind) o.selected = true; k.appendChild(o); }
      card.appendChild(fieldRow("Kind", k));
      if (!isLine(f.kind)) card.appendChild(el("p", "small", "Size: " + fmtArea(areaOf(f.pts))));
      if (isLine(f.kind) && f.kind !== "fence") { const w = el("input"); w.value = lenValue(r1(f.width)); w.dataset.spf = "width"; card.appendChild(fieldRow("Width", w)); }
      card.appendChild(el("p", "muted small", "Drag its corners to reshape it, click a + to add one, pick one and press Delete to remove it."));
      const a = el("div", "l3-acts"), del = el("button", "btn tiny", "Remove"); del.type = "button"; del.dataset.spdel = "1"; a.appendChild(del);
      card.appendChild(a);
      S.appendChild(card);
    }
    S.appendChild(el("div", "l3-sect", "Buildings"));
    const list = el("div", "l3-list");
    st.bldgs.forEach((x) => {
      const it = el("div", "l3-item" + (st.sel?.b === x.id ? " sel" : "")); it.dataset.sppick = x.id;
      const sw = el("span", "sw"); sw.style.background = "#a9b4c5"; it.appendChild(sw);
      const tx = el("span", "tx"); tx.appendChild(el("b", null, x.name));
      tx.appendChild(el("span", null, [x.address, x.placed || st.moved.has(x.id) && x.touched ? "" : "not placed yet"].filter(Boolean).join(" · ") || fmtLen(x.w) + " × " + fmtLen(x.d))); it.appendChild(tx);
      list.appendChild(it);
    });
    S.appendChild(list);
    if (st.bldgs.some((x) => !x.placed && !x.touched)) S.appendChild(el("p", "muted small l3-note", "Buildings not placed yet are lined up in a row - drag each to where it stands. Saving places them all."));
    if (st.feats.length) {
      S.appendChild(el("div", "l3-sect", "Grounds"));
      const gl = el("div", "l3-list");
      st.feats.forEach((x, i) => {
        const it = el("div", "l3-item" + (st.sel?.f === i ? " sel" : "")); it.dataset.spfeat = i;
        const sw = el("span", "sw sp-sw-" + x.kind); it.appendChild(sw);
        const tx = el("span", "tx"); tx.appendChild(el("b", null, x.name || KIND[x.kind])); tx.appendChild(el("span", null, [x.name ? KIND[x.kind] : "", x.kind === "lot" ? fmtArea(areaOf(x.pts)) : ""].filter(Boolean).join(" · "))); it.appendChild(tx);
        gl.appendChild(it);
      });
      S.appendChild(gl);
    }
  }
  // ---- shapes from the map (OpenStreetMap, through the server - only when someone clicks) ------------------------------
  function mapSide(S) {
    const c = el("div", "l3-detail fp-card"), btn = (t, k, v, p) => { const b = el("button", "btn tiny" + (p ? " primary" : ""), t); b.type = "button"; b.dataset[k] = v; b.disabled = !!st.busy; return b; };
    c.appendChild(el("h3", null, "Shapes from the map"));
    if (st.busy) {   // looking something up: a spinner, so it's plain that it's still going
      const p = el("div", "spin-row small"); p.setAttribute("role", "status"); p.appendChild(el("span", "spinner")); p.appendChild(el("span", null, st.busy)); c.appendChild(p);
    }
    if (!st.origin) {
      const q = el("input"); q.value = st.q ?? st.loc.address ?? ""; q.dataset.spq = "1"; c.appendChild(fieldRow("Address", q));
      const a = el("div", "l3-acts"); a.appendChild(btn("Look up", "splook", "1", !st.found)); c.appendChild(a);
      (st.found || []).forEach((x, i) => { const it = el("div", "l3-item"), t = el("span", "tx"); it.dataset.spspot = i; t.appendChild(el("b", null, "Use this one")); t.appendChild(el("span", null, x.label)); it.appendChild(t); c.appendChild(it); });
      if (st.found && !st.found.length) c.appendChild(el("p", "small", "Nothing found - try it without the suite number, or just the street and town."));
    } else {
      const r = el("select"); r.dataset.sprad = "1"; [100, 150, 300, 600].forEach((m) => { const o = el("option", null, fmtLen(m * 100)); o.value = m; o.selected = m === st.radius; r.appendChild(o); });
      c.appendChild(fieldRow("How far around", r));
      const a = el("div", "l3-acts"); a.appendChild(btn(st.map ? "Get shapes again" : "Get shapes", "spget", "1", !st.map));
      if (st.map && st.map.features.length) a.appendChild(btn("Add " + st.map.features.length + " roads, paths & car parks", "spfeats", "1"));
      c.appendChild(a);
    }
    const m = st.map && st.cand != null && st.map.buildings[st.cand];
    if (m) {
      const f = shapeOf(m.pts);
      c.appendChild(el("h3", null, m.name || m.address || "Building"));
      c.appendChild(el("p", "muted small", [fmtLen(f.w) + " × " + fmtLen(f.d), fmtArea(areaOf(f.ring)), m.floors ? m.floors + (m.floors > 1 ? " floors" : " floor") : ""].filter(Boolean).join(" · ")));
      const s = el("select"); s.dataset.spas = "1"; [...st.bldgs.filter((b) => b.id > 0 || !b.shape).map((b) => [b.id, b.name + " - the building you already have"]), ["", "A new building"]].forEach(([v, t]) => { const o = el("option", null, t); o.value = v; s.appendChild(o); });
      // most likely: one that isn't on the plan yet, the one standing about here, or the only one there is
      const free = st.bldgs.filter((b) => b.id > 0 && !b.shape), guess = free.find((b) => !b.placed && !b.touched) || free.find((b) => Math.hypot(b.cx - f.cx, b.cy - f.cy) < Math.max(f.w, f.d) / 2) || (free.length === 1 && st.bldgs.length === 1 ? free[0] : null);
      s.value = guess ? String(guess.id) : "";
      c.appendChild(fieldRow("Use it for", s));
      const n = el("input"); n.dataset.spnew = "1"; n.value = m.name || m.address || "Building " + (st.bldgs.length + 1);
      const nf = fieldRow("Name", n), keep = el("p", "muted small", "Its rooms, racks and equipment stay in it, moved together to fit the new shape. Doors in its outside wall need placing again.");
      const which = () => { nf.hidden = !!s.value; keep.hidden = !s.value; }; s.addEventListener("change", which); which();
      c.appendChild(nf); c.appendChild(keep);
      const a = el("div", "l3-acts"); a.appendChild(btn("Use this shape", "spuse", "1", true)); c.appendChild(a);
    } else if (st.map) c.appendChild(el("p", "muted small", st.map.buildings.length ? "Found " + st.map.buildings.length + (st.map.buildings.length > 1 ? " buildings" : " building") + " (blue). Click one on the plan to use it." : "No buildings drawn there on OpenStreetMap - draw the outline on the building's floor plan instead."));
    c.appendChild(el("p", "muted small", "Building shapes © OpenStreetMap contributors (ODbL). Only the address and its spot on the map are sent, when you click."));
    S.appendChild(c);
  }
  async function busy(msg, fn) {
    const me0 = st; st.busy = msg; side();
    try { await fn(me0); } catch (e) { toast(e.message); }
    if (st === me0) { st.busy = ""; draw(); side(); }
  }
  function lookUp() {
    const q = (st.side.querySelector("[data-spq]").value || "").trim(); st.q = q;
    return busy("Looking it up…", async (me0) => { me0.found = (await post("/api/geocode", { q })).results; });
  }
  function useSpot(x) {   // the address goes in the middle of what's already placed
    const on = st.bldgs.filter((b) => b.placed || b.touched).flatMap(ringOn).concat(st.feats.flatMap((f) => f.pts));
    const mid = (i) => (on.length ? (Math.min(...on.map((p) => p[i])) + Math.max(...on.map((p) => p[i]))) / 2 : 0);
    st.around = { lat: x.lat, lon: x.lon }; st.found = null; st.newOrigin = true;
    st.origin = { lat: x.lat + mid(1) / 11113200, lon: x.lon - mid(0) / (11132000 * Math.cos(rad(x.lat))) };
    return getShapes();
  }
  function getShapes() {
    return busy("Asking OpenStreetMap… this can take up to a minute.", async (me0) => {
      const r = await post("/api/ipam/map-shapes", { origin: me0.origin, around: me0.around || me0.origin, radius: me0.radius });
      me0.map = r; me0.cand = null;
      if (st === me0 && r.buildings.length) fit(r.buildings.flatMap((b) => b.pts).concat(st.bldgs.filter((b) => b.placed).flatMap(ringOn)));
    });
  }
  function useShape() {
    const m = st.map.buildings[st.cand], as = st.side.querySelector("[data-spas]").value, name = st.side.querySelector("[data-spnew]").value.trim();
    let f = shapeOf(m.pts), b = as ? st.bldgs.find((x) => x.id === +as) : null;
    if (!b) { if (!name) return toast("Give the new building a name."); b = { id: -(++st.newB), name, address: m.address }; st.bldgs.push(b); }
    const held = b.ring ? Fixtures.hold(st.gear.list, b, 60) : [];
    if (b.ring) f = likePlan(f, b);
    Object.assign(b, f, { sized: true, touched: true, shape: { ...f.shape, floors: m.floors || 1 } });
    Fixtures.carry(held, b); st.moved.add(b.id); m.used = true; st.cand = null; st.dirty = true; draw(); side();
  }
  function fieldRow(label, input) { const l = el("label", "field", label + " "); l.appendChild(input); return l; }
  function typed(inp) {
    const k = inp.dataset.spf, b = selB(), f = selF();
    if (k === "turn" && b) {
      const v = parseFloat(inp.value);
      if (Number.isNaN(v)) { toast("Type the angle in degrees, e.g. 30."); return side(); }
      setTurn(b, v); return;
    }
    if (!f) return;
    if (k === "name") f.name = inp.value.trim().slice(0, 80);
    else if (k === "kind") f.kind = inp.value;
    else if (k === "width") {
      const v = parseLen(inp.value);
      if (v == null || Number.isNaN(v) || v < 50) { toast("A road or path is at least 50 cm (2 ft) wide."); return side(); }
      f.width = v;
    }
    st.featsChanged = true; st.dirty = true; draw(); side();
  }

  // ---- input ---------------------------------------------------------------------------------------------------------
  function setTurn(b, a) { const held = Fixtures.hold(st.gear.list, b, 60); b.turn = ((a % 360) + 360) % 360; Fixtures.carry(held, b); st.moved.add(b.id); st.dirty = true; draw(); side(); }
  function setTool(t) {
    st.tool = t; st.drawPts = null; st.hover = null; st.selPt = null; st.sel = null;
    if (t === "area" && !(st.kind in AREAS)) st.kind = "lawn";
    if (t === "line" && !(st.kind in LINES)) st.kind = "road";
    if (t === "area" || t === "line") st.drawPts = [];
    draw(); side();
  }
  function finishDraw() {
    const P = st.drawPts, line = isLine(st.kind);
    if (!P || P.length < (line ? 2 : 3)) { toast(line ? "Click at least two points along it." : "An area needs at least three corners."); return; }
    const f = { kind: st.kind, name: "", pts: P };
    if (line) f.width = defaultWidth(st.kind);
    st.feats.push(f); st.featsChanged = true; st.dirty = true;
    st.drawPts = null; st.hover = null; st.tool = "move"; st.sel = { f: st.feats.length - 1 };
    draw(); side();
    setTimeout(() => { const n = st && st.side.querySelector('[data-spf="name"]'); if (n) n.focus(); }, 0);   // after the click that finished it
  }
  function removeFeat() {
    if (!selF()) return;
    st.feats.splice(st.sel.f, 1); st.sel = null; st.selPt = null; st.featsChanged = true; st.dirty = true; draw(); side();
  }
  function bind() {
    const S = st.svg, root = st.root, sideEl = st.side;
    root.addEventListener("click", (e) => {
      const z = e.target.closest("[data-spzoom]"); if (!z) return;
      const r = S.getBoundingClientRect();
      if (z.dataset.spzoom === "fit") { fit(); draw(); } else zoomAt(z.dataset.spzoom === "in" ? 1.25 : 0.8, r.left + r.width / 2, r.top + r.height / 2);
    });
    sideEl.onclick = (e) => {
      if (!st) return;
      const t = e.target.closest("button, .l3-item"); if (!t) return;
      if (st.gear.click(t)) return;
      if (t.dataset.splook) return lookUp();
      if (t.dataset.spspot != null) return st.busy ? null : useSpot(st.found[+t.dataset.spspot]);
      if (t.dataset.spget) return getShapes();
      if (t.dataset.spuse) return useShape();
      if (t.dataset.spfeats) { st.map.features.forEach((f) => st.feats.push({ ...f })); st.map.features = []; st.featsChanged = true; st.dirty = true; draw(); return side(); }
      if (t.dataset.spmklot) {
        const [w, d] = ["w", "d"].map((k) => parseLen(sideEl.querySelector(`[data-splot="${k}"]`).value));
        if (!(w >= 100) || !(d >= 100)) return toast("Type the lot's width and depth.");
        const b = bounds(), x = snap((b.x1 + b.x2 - w) / 2), y = snap((b.y1 + b.y2 - d) / 2);
        st.drawPts = [[x, y], [x + w, y], [x + w, y + d], [x, y + d]]; finishDraw(); fit(); return draw();
      }
      if (t.dataset.sptool) return setTool(t.dataset.sptool);
      if (t.dataset.spkind) { st.kind = t.dataset.spkind; st.drawPts = []; draw(); return side(); }
      if (t.dataset.spsave) return save();
      if (t.dataset.spcancel) return cancel();
      if (t.dataset.sprot) { const b = selB(); if (b) setTurn(b, +t.dataset.sprot === 0 ? 0 : b.turn + +t.dataset.sprot); return; }
      if (t.dataset.spdel) return removeFeat();
      if (t.dataset.sppick) { st.tool = "move"; st.drawPts = null; st.sel = { b: +t.dataset.sppick }; draw(); return side(); }
      if (t.dataset.spfeat != null) { st.tool = "move"; st.drawPts = null; st.sel = { f: +t.dataset.spfeat }; st.selPt = null; draw(); return side(); }
    };
    sideEl.onchange = (e) => { if (!st || st.gear.change(e.target)) return; if (e.target.dataset.sprad) st.radius = +e.target.value; if (e.target.dataset.spf) typed(e.target); };

    S.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      const p = toPlan(e.clientX, e.clientY), t = e.target;
      const base = { sx: e.clientX, sy: e.clientY, px: p.x, py: p.y, moved: false };
      if (st.drawPts) {   // click points of the area / road being drawn
        const P = st.drawPts, q = [snap(p.x), snap(p.y)];
        if (t.dataset.first && P.length >= 3) return finishDraw();
        const last = P[P.length - 1];
        if (!last || last[0] !== q[0] || last[1] !== q[1]) P.push(q);
        draw(); return side();
      }
      if (st.tool === "gear" && st.gear.down(e, p)) { S.setPointerCapture(e.pointerId); return; }
      if (st.tool === "map" && t.dataset.cand != null) { st.cand = +t.dataset.cand; draw(); return side(); }
      if (st.tool !== "move") { st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; return; }
      if (t.dataset.turn) { st.drag = { ...base, kind: "turn", held: Fixtures.hold(st.gear.list, selB(), 60) }; S.setPointerCapture(e.pointerId); return; }
      const f = selF();
      if (f && t.dataset.mid != null) {   // a new corner in the middle of a side, dragged at once
        const i = +t.dataset.mid, a = f.pts[i], b = f.pts[(i + 1) % f.pts.length];
        f.pts.splice(i + 1, 0, [snap((a[0] + b[0]) / 2), snap((a[1] + b[1]) / 2)]);
        st.selPt = i + 1; st.featsChanged = true; st.dirty = true;
        st.drag = { ...base, kind: "pt", i: i + 1 }; S.setPointerCapture(e.pointerId); draw(); return;
      }
      if (f && t.dataset.pt != null) { st.selPt = +t.dataset.pt; st.drag = { ...base, kind: "pt", i: +t.dataset.pt }; S.setPointerCapture(e.pointerId); draw(); return; }
      const bid = t.closest("[data-b]")?.dataset.b;
      if (bid) {
        st.sel = { b: +bid }; st.selPt = null; const b = selB();
        st.drag = { ...base, kind: "bldg", cx: b.cx, cy: b.cy, held: Fixtures.hold(st.gear.list, b, 60) }; S.setPointerCapture(e.pointerId); draw(); return side();
      }
      const fi = t.dataset.f;
      if (fi != null) {
        st.sel = { f: +fi }; st.selPt = null;
        st.drag = { ...base, kind: "feat", pts: st.feats[+fi].pts.map((q) => [...q]) }; S.setPointerCapture(e.pointerId); draw(); return side();
      }
      if (st.sel) { st.sel = null; st.selPt = null; draw(); side(); }
      st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y };
    });
    S.addEventListener("pointermove", (e) => {
      const p = toPlan(e.clientX, e.clientY);
      if (st.drawPts) { st.hover = [snap(p.x), snap(p.y)]; if (!st.drag) { draw(); return; } }
      if (st.tool === "gear" && st.gear.move(e, p)) return;
      const d = st.drag; if (!d) return;
      if (!d.moved && Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 3) return;
      d.moved = true;
      const dx = p.x - d.px, dy = p.y - d.py;
      if (d.kind === "pan") { st.view.x = d.vx - (e.clientX - d.sx) / st.view.s; st.view.y = d.vy - (e.clientY - d.sy) / st.view.s; return draw(); }
      st.dirty = true;
      if (d.kind === "bldg") { const b = selB(); b.cx = snap(d.cx + dx); b.cy = snap(d.cy + dy); b.touched = true; st.moved.add(b.id); Fixtures.carry(d.held, b); return draw(); }
      if (d.kind === "turn") {
        const b = selB(), a = Math.atan2(p.x - b.cx, -(p.y - b.cy)) * 180 / Math.PI;
        b.turn = ((e.shiftKey ? Math.round(a) : Math.round(a / 5) * 5) + 360) % 360; st.moved.add(b.id); Fixtures.carry(d.held, b); return draw();
      }
      st.featsChanged = true;
      if (d.kind === "pt") { selF().pts[d.i] = [snap(p.x), snap(p.y)]; return draw(); }
      if (d.kind === "feat") { const sx = snap(dx), sy = snap(dy); selF().pts = d.pts.map(([x, y]) => [x + sx, y + sy]); return draw(); }
    });
    S.addEventListener("pointerup", () => { const d = st && st.drag; if (!st) return; if (st.gear.up()) return side(); st.drag = null; if (d && d.moved && d.kind !== "pan") side(); });
    S.addEventListener("dblclick", (e) => { if (st.drawPts && isLine(st.kind)) { e.preventDefault(); finishDraw(); } });
    S.addEventListener("wheel", (e) => { e.preventDefault(); zoomAt(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX, e.clientY); }, { passive: false });
    if (!bound) {
      bound = true;
      document.addEventListener("keydown", (e) => {
        if (!st || !st.root.isConnected || document.getElementById("dlg")?.open) return;
        if (e.target.closest && e.target.closest("input, select, textarea")) return;
        if (st.tool === "gear" && st.gear.key(e)) { e.stopImmediatePropagation(); return; }
        if (e.key === "Escape") {
          e.stopImmediatePropagation();
          if (st.drawPts && st.drawPts.length) st.drawPts = [];
          else if (st.drawPts) { st.drawPts = null; st.tool = "move"; }
          else if (st.tool !== "move") st.tool = "move";
          else if (st.selPt != null) st.selPt = null; else st.sel = null;
          st.hover = null; draw(); side(); return;
        }
        if (e.key === "Enter" && st.drawPts) { e.preventDefault(); return finishDraw(); }
        if (e.key === "Delete" || e.key === "Backspace") {
          const f = selF(); if (!f) return;
          e.preventDefault();
          if (st.selPt != null) {
            if (f.pts.length <= (isLine(f.kind) ? 2 : 3)) { toast(isLine(f.kind) ? "A road or path needs at least two points." : "An area needs at least three corners."); return; }
            f.pts.splice(st.selPt, 1); st.selPt = null; st.featsChanged = true; st.dirty = true; draw(); return side();
          }
          return removeFeat();
        }
        const b = selB(); if (!b || st.tool !== "move") return;
        if (e.key === "r" || e.key === "R") return setTurn(b, b.turn + (e.shiftKey ? -15 : 15));
        const n = snapStep() * (e.shiftKey ? 10 : 1);
        const mv = { ArrowLeft: [-n, 0], ArrowRight: [n, 0], ArrowUp: [0, -n], ArrowDown: [0, n] }[e.key];
        if (mv) { e.preventDefault(); const held = Fixtures.hold(st.gear.list, b, 60); b.cx += mv[0]; b.cy += mv[1]; Fixtures.carry(held, b); st.moved.add(b.id); st.dirty = true; draw(); }
      }, true);
      window.addEventListener("resize", () => { if (st && st.root.isConnected) draw(); });
    }
  }
  let bound = false;

  async function save() {
    const body = { buildings: st.bldgs.filter((b) => st.moved.has(b.id)).map((b) => ({ id: b.id > 0 ? b.id : undefined, name: b.name, address: b.address, shape: b.shape,
      site_x_cm: r1(b.cx), site_y_cm: r1(b.cy), site_turn: r1(b.turn) })), ...st.gear.body() };
    if (st.newOrigin) body.origin = st.origin;
    if (st.featsChanged) body.features = st.feats.map((f) => ({ kind: f.kind, name: f.name || "", pts: f.pts.map(([x, y]) => [r1(x), r1(y)]), ...(isLine(f.kind) ? { width: r1(f.width) } : {}) }));
    let r; try { r = await post("/api/ipam/locations/" + st.loc.id + "/site", body); }
    catch (e) { toast(e.message); return; }
    toast("Site plan saved." + (r.outside?.length ? " These rooms don't fit the new shape - move them on the building's Floor plan: " + r.outside.join(", ") + "." : ""));
    close(true);
  }
  function drop() { st = null; }
  return { open, isOpen, cancel, drop };
})();
