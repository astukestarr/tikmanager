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
  const AREAS = { lawn: "Lawn", parking: "Car park", plaza: "Plaza / paving", water: "Water", trees: "Trees" };
  const LINES = { road: "Road", path: "Path" };
  const KIND = { ...AREAS, ...LINES };
  const isLine = (k) => k in LINES;
  const snapStep = () => (lenUnits() === "imperial" ? 60.96 : 50);   // 2 ft / 50 cm
  const snap = (v) => Math.round(v / snapStep()) * snapStep();
  const r1 = (v) => Math.round(v * 10) / 10;
  const rad = (a) => a * Math.PI / 180;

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
    st.feats.forEach((f) => f.pts.forEach(take));
    if (x1 === Infinity) { x1 = 0; y1 = 0; x2 = 5000; y2 = 3000; }
    return { x1, y1, x2, y2 };
  }
  const selB = () => (st.sel && st.sel.b != null ? st.bldgs.find((b) => b.id === st.sel.b) || null : null);
  const selF = () => (st.sel && st.sel.f != null ? st.feats[st.sel.f] || null : null);

  function open(opts) {
    st = { ...opts, bldgs: opts.buildings.map((b) => ({ ...b, ring: b.ring.map((p) => [...p]) })), feats: (opts.site || []).map((f) => ({ ...f, pts: f.pts.map((p) => [...p]) })),
      featsChanged: false, moved: new Set(opts.buildings.filter((b) => !b.placed).map((b) => b.id)), sel: null, tool: "move", kind: "lawn",
      drawPts: null, hover: null, dirty: false, view: null, drag: null };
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

  // ---- view: the SVG viewBox in cm ---------------------------------------------------------------------------------
  function fit() {
    const b = bounds(), w0 = b.x2 - b.x1, d0 = b.y2 - b.y1, pad = Math.max(w0, d0) * 0.08 + 500;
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
    const order = st.feats.map((f, i) => i).sort((a, b) => (isLine(st.feats[a].kind) ? 1 : 0) - (isLine(st.feats[b].kind) ? 1 : 0));
    for (const i of order) {
      const f = st.feats[i], picked = st.sel?.f === i, pts = f.pts.map((p) => p.join(",")).join(" ");
      if (isLine(f.kind)) {
        svg("polyline", { points: pts, class: "sp-line sp-" + f.kind + (picked ? " sel" : ""), "stroke-width": f.width, "data-f": i }, S);
        if (f.kind === "road") svg("polyline", { points: pts, class: "sp-road-mid", "stroke-width": px(1.5), "stroke-dasharray": `${px(10)} ${px(8)}` }, S);
      } else svg("polygon", { points: pts, class: "sp-area sp-" + f.kind + (picked ? " sel" : ""), "stroke-width": px(picked ? 2.5 : 1), "data-f": i }, S);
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
  const defaultWidth = (k) => (k === "road" ? (lenUnits() === "imperial" ? 731.52 : 700) : (lenUnits() === "imperial" ? 182.88 : 200));   // 24 ft / 7 m, 6 ft / 2 m
  function hint() {
    const g = "Grid: " + fmtLen(gridStep()) + " squares";
    st.hint.textContent = (st.drawPts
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
    [["move", "Move & turn"], ["area", "Draw an area"], ["line", "Draw a road or path"]].forEach(([v, t]) => {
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
      box.appendChild(el("h3", null, st.tool === "area" ? "Draw an area" : "Draw a road or path"));
      const kinds = el("div", "seg-toggle");
      for (const k in list) { const b = el("button", st.kind === k ? "on" : null, list[k]); b.type = "button"; b.dataset.spkind = k; kinds.appendChild(b); }
      box.appendChild(kinds);
      box.appendChild(el("p", "muted small", st.tool === "area" ? "Click each corner on the plan; click the first corner again (or press Enter) to finish."
        : "Click along its middle; press Enter or double-click to finish. You can change its width afterwards."));
      S.appendChild(box);
    }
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
      if (isLine(f.kind)) { const w = el("input"); w.value = lenValue(r1(f.width)); w.dataset.spf = "width"; card.appendChild(fieldRow("Width", w)); }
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
        const tx = el("span", "tx"); tx.appendChild(el("b", null, x.name || KIND[x.kind])); tx.appendChild(el("span", null, x.name ? KIND[x.kind] : "")); it.appendChild(tx);
        gl.appendChild(it);
      });
      S.appendChild(gl);
    }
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
  function setTurn(b, a) { b.turn = ((a % 360) + 360) % 360; st.moved.add(b.id); st.dirty = true; draw(); side(); }
  function setTool(t) {
    st.tool = t; st.drawPts = null; st.hover = null; st.selPt = null; st.sel = null;
    if (t === "area" && !(st.kind in AREAS)) st.kind = "lawn";
    if (t === "line" && !(st.kind in LINES)) st.kind = "road";
    if (t !== "move") st.drawPts = [];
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
      if (t.dataset.sptool) return setTool(t.dataset.sptool);
      if (t.dataset.spkind) { st.kind = t.dataset.spkind; st.drawPts = []; draw(); return side(); }
      if (t.dataset.spsave) return save();
      if (t.dataset.spcancel) return cancel();
      if (t.dataset.sprot) { const b = selB(); if (b) setTurn(b, +t.dataset.sprot === 0 ? 0 : b.turn + +t.dataset.sprot); return; }
      if (t.dataset.spdel) return removeFeat();
      if (t.dataset.sppick) { st.tool = "move"; st.drawPts = null; st.sel = { b: +t.dataset.sppick }; draw(); return side(); }
      if (t.dataset.spfeat != null) { st.tool = "move"; st.drawPts = null; st.sel = { f: +t.dataset.spfeat }; st.selPt = null; draw(); return side(); }
    };
    sideEl.onchange = (e) => { if (st && e.target.dataset.spf) typed(e.target); };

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
      if (st.tool !== "move") return;
      if (t.dataset.turn) { st.drag = { ...base, kind: "turn" }; S.setPointerCapture(e.pointerId); return; }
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
        st.drag = { ...base, kind: "bldg", cx: b.cx, cy: b.cy }; S.setPointerCapture(e.pointerId); draw(); return side();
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
      const d = st.drag; if (!d) return;
      if (!d.moved && Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 3) return;
      d.moved = true;
      const dx = p.x - d.px, dy = p.y - d.py;
      if (d.kind === "pan") { st.view.x = d.vx - (e.clientX - d.sx) / st.view.s; st.view.y = d.vy - (e.clientY - d.sy) / st.view.s; return draw(); }
      st.dirty = true;
      if (d.kind === "bldg") { const b = selB(); b.cx = snap(d.cx + dx); b.cy = snap(d.cy + dy); b.touched = true; st.moved.add(b.id); return draw(); }
      if (d.kind === "turn") {
        const b = selB(), a = Math.atan2(p.x - b.cx, -(p.y - b.cy)) * 180 / Math.PI;
        b.turn = ((e.shiftKey ? Math.round(a) : Math.round(a / 5) * 5) + 360) % 360; st.moved.add(b.id); return draw();
      }
      st.featsChanged = true;
      if (d.kind === "pt") { selF().pts[d.i] = [snap(p.x), snap(p.y)]; return draw(); }
      if (d.kind === "feat") { const sx = snap(dx), sy = snap(dy); selF().pts = d.pts.map(([x, y]) => [x + sx, y + sy]); return draw(); }
    });
    S.addEventListener("pointerup", () => { const d = st && st.drag; if (!st) return; st.drag = null; if (d && d.moved && d.kind !== "pan") side(); });
    S.addEventListener("dblclick", (e) => { if (st.drawPts && isLine(st.kind)) { e.preventDefault(); finishDraw(); } });
    S.addEventListener("wheel", (e) => { e.preventDefault(); zoomAt(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX, e.clientY); }, { passive: false });
    if (!bound) {
      bound = true;
      document.addEventListener("keydown", (e) => {
        if (!st || !st.root.isConnected || document.getElementById("dlg")?.open) return;
        if (e.target.closest && e.target.closest("input, select, textarea")) return;
        if (e.key === "Escape") {
          e.stopImmediatePropagation();
          if (st.drawPts && st.drawPts.length) st.drawPts = [];
          else if (st.drawPts) { st.drawPts = null; st.tool = "move"; }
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
        if (mv) { e.preventDefault(); b.cx += mv[0]; b.cy += mv[1]; st.moved.add(b.id); st.dirty = true; draw(); }
      }, true);
      window.addEventListener("resize", () => { if (st && st.root.isConnected) draw(); });
    }
  }
  let bound = false;

  async function save() {
    const body = { buildings: st.bldgs.filter((b) => st.moved.has(b.id)).map((b) => ({ id: b.id, site_x_cm: r1(b.cx), site_y_cm: r1(b.cy), site_turn: r1(b.turn) })) };
    if (st.featsChanged) body.features = st.feats.map((f) => ({ kind: f.kind, name: f.name || "", pts: f.pts.map(([x, y]) => [r1(x), r1(y)]), ...(isLine(f.kind) ? { width: r1(f.width) } : {}) }));
    try { await post("/api/ipam/locations/" + st.loc.id + "/site", body); }
    catch (e) { toast(e.message); return; }
    toast("Site plan saved.");
    close(true);
  }
  function drop() { st = null; }
  return { open, isOpen, cancel, drop };
})();
