"use strict";
// IPAM > Locations: the floor plan editor - one floor of a building, top-down, drawn to scale on a grid (SVG, 1 unit =
// 1 cm). Draw rooms by dragging out a rectangle, move them, pull their edges to resize, turn them with R, and draw the
// building's own outline when it isn't a plain rectangle. Opened from the 3D view (ipamscene.js), which hands it the
// floor's rooms and gets told when the plan was saved. Uses ipam.js globals at call time (el, post, toast, fmtLen,
// lenUnits, lenValue, parseLen). CSP: no inline styles in markup - SVG geometry is set through attributes.
window.FloorPlan = (function () {
  const NS = "http://www.w3.org/2000/svg";
  const MIN = 50;   // the smallest room side (cm)
  function svg(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  const snapStep = () => (lenUnits() === "imperial" ? 15.24 : 10);            // 6 in / 10 cm
  const gridStep = () => (lenUnits() === "imperial" ? 30.48 : 50);            // 1 ft / 50 cm
  const snap = (v) => Math.round(v / snapStep()) * snapStep();
  const r1 = (v) => Math.round(v * 10) / 10;
  const turned = (t) => t === 90 || t === 270;

  let st = null;   // the open editor (see open())

  // A room's footprint on the plan (axis-aligned, as rooms only turn in quarter turns): centre, width (x) and depth (y)
  const fpOf = (r) => (turned(r.turn) ? { w: r.d, d: r.w } : { w: r.w, d: r.d });
  const boxOf = (r) => { const f = fpOf(r); return { x1: r.cx - f.w / 2, y1: r.cy - f.d / 2, x2: r.cx + f.w / 2, y2: r.cy + f.d / 2 }; };
  function setFp(r, x1, y1, x2, y2) {   // a new footprint -> centre and the room's own width / length
    r.cx = (x1 + x2) / 2; r.cy = (y1 + y2) / 2;
    const w = x2 - x1, d = y2 - y1;
    if (turned(r.turn)) { r.w = d; r.d = w; } else { r.w = w; r.d = d; }
  }
  function inPoly(x, y, pts) {
    let inside = false;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
      const [xi, yi] = pts[i], [xj, yj] = pts[j];
      if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) inside = !inside;
    }
    return inside;
  }
  function bounds() {   // what the plan must show: the building, every room, and the floor below
    const o = st.outline, b = st.bldg;
    let x2 = b.width_cm || st.extent.w, y2 = b.depth_cm || st.extent.d;
    if (o) for (const [x, y] of o) { x2 = Math.max(x2, x); y2 = Math.max(y2, y); }
    for (const r of st.rooms.concat(st.ghosts)) { const bb = boxOf(r); x2 = Math.max(x2, bb.x2); y2 = Math.max(y2, bb.y2); }
    return { w: x2, d: y2 };
  }
  function outside(r) {   // is the room's centre outside the building?
    if (st.outline) return !inPoly(r.cx, r.cy, st.outline);
    const b = st.bldg;
    return (b.width_cm && r.cx > b.width_cm) || (b.depth_cm && r.cy > b.depth_cm);
  }
  function clashes() {
    const out = new Set(), R = st.rooms;
    for (let i = 0; i < R.length; i++) for (let j = i + 1; j < R.length; j++) {
      const a = boxOf(R[i]), b = boxOf(R[j]);
      if (a.x1 < b.x2 - 0.5 && b.x1 < a.x2 - 0.5 && a.y1 < b.y2 - 0.5 && b.y1 < a.y2 - 0.5) { out.add(R[i].key); out.add(R[j].key); }
    }
    return out;
  }
  const selRoom = () => st.rooms.find((r) => r.key === st.sel) || null;
  // keep a room on the plan (nothing left of / behind the building's back-left corner) and no smaller than its racks need
  function keepIn(r) {
    const minW = Math.max(MIN, r.minW || 0), minD = Math.max(MIN, r.minD || 0);
    r.w = Math.max(r.w, minW); r.d = Math.max(r.d, minD);
    const f = fpOf(r);
    r.cx = Math.max(r.cx, f.w / 2); r.cy = Math.max(r.cy, f.d / 2);
  }

  // ---- open / close ------------------------------------------------------------------------------------------------
  // opts: { host, side, bldg {id, name, width_cm, depth_cm, outline}, floor, floorLabel, extent {w, d},
  //         rooms [{id, name, cx, cy, w, d, turn, measured, minW, minD, racks: [{x1, y1, x2, y2, name}] (room coords)}],
  //         ghosts [{name, cx, cy, w, d, turn}], ghostLabel, onClose(saved) }
  function open(opts) {
    st = { ...opts, rooms: opts.rooms.map((r, i) => ({ ...r, key: "r" + (r.id || "n" + i) })), outline: opts.bldg.outline ? opts.bldg.outline.map((p) => [...p]) : null,
      outlineChanged: false, sel: null, selPt: null, tool: "move", draw: null, drawPts: null, newN: 0, dirty: false, view: null, drag: null };
    st.root = el("div", "fp");
    st.svg = svg("svg", { class: "fp-svg" }, st.root);
    st.hint = el("div", "fp-hint"); st.root.appendChild(st.hint);
    const zoom = el("div", "fp-zoom");
    [["+", "Zoom in", "in"], ["−", "Zoom out", "out"], ["Fit", "Show the whole floor", "fit"]].forEach(([t, ti, a]) => {
      const b = el("button", "btn tiny", t); b.type = "button"; b.title = ti; b.dataset.fpzoom = a; zoom.appendChild(b);
    });
    st.root.appendChild(zoom);
    opts.host.textContent = ""; opts.host.appendChild(st.root);
    bind();
    fit(); draw(); side();
  }
  function close(saved) {
    if (!st) return;
    const done = st.onClose; st = null;
    done(saved);
  }
  function cancel() {
    if (st.dirty && !confirm("Leave the floor plan without saving your changes?")) return;
    close(false);
  }
  const isOpen = () => !!st;

  // ---- view: the SVG viewBox in cm ---------------------------------------------------------------------------------
  function fit() {
    const b = bounds(), pad = Math.max(b.w, b.d) * 0.08 + 100, W = st.svg.clientWidth || 800, H = st.svg.clientHeight || 600;
    const w = b.w + pad * 2, d = b.d + pad * 2, s = Math.min(W / w, H / d);
    st.view = { s, x: -pad - (W / s - w) / 2, y: -pad - (H / s - d) / 2 };
  }
  function applyView() {
    const W = st.svg.clientWidth || 800, H = st.svg.clientHeight || 600, v = st.view;
    st.svg.setAttribute("viewBox", `${v.x} ${v.y} ${W / v.s} ${H / v.s}`);
  }
  function zoomAt(f, px, py) {   // px, py: the screen point that stays put
    const v = st.view, s2 = Math.min(Math.max(v.s * f, 0.02), 8);
    const p = toPlan(px, py); v.x = p.x - (p.x - v.x) * v.s / s2; v.y = p.y - (p.y - v.y) * v.s / s2; v.s = s2;
    draw();
  }
  function toPlan(cx, cy) { const r = st.svg.getBoundingClientRect(); return { x: st.view.x + (cx - r.left) / st.view.s, y: st.view.y + (cy - r.top) / st.view.s }; }

  // ---- drawing -----------------------------------------------------------------------------------------------------
  function draw() {
    applyView();
    const S = st.svg, s = st.view.s, px = (n) => n / s;   // n screen pixels in plan units
    S.textContent = "";
    S.classList.toggle("drawing", st.tool !== "move");
    const defs = svg("defs", {}, S), g1 = gridStep();
    const p1 = svg("pattern", { id: "fpGrid", width: g1, height: g1, patternUnits: "userSpaceOnUse" }, defs);
    svg("path", { d: `M ${g1} 0 L 0 0 0 ${g1}`, class: "fp-grid", "stroke-width": px(1) }, p1);
    const g10 = g1 * 10, p10 = svg("pattern", { id: "fpGrid10", width: g10, height: g10, patternUnits: "userSpaceOnUse" }, defs);
    svg("rect", { width: g10, height: g10, fill: "url(#fpGrid)" }, p10);
    svg("path", { d: `M ${g10} 0 L 0 0 0 ${g10}`, class: "fp-grid10", "stroke-width": px(1.2) }, p10);
    const v = st.view, W = (S.clientWidth || 800) / s, H = (S.clientHeight || 600) / s;
    svg("rect", { x: v.x, y: v.y, width: W, height: H, fill: "url(#fpGrid10)" }, S);
    svg("path", { d: `M 0 ${v.y} V ${v.y + H} M ${v.x} 0 H ${v.x + W}`, class: "fp-axis", "stroke-width": px(1.5) }, S);

    // the building
    const b = st.bldg, oEdit = st.tool === "outline";
    if (st.outline) svg("polygon", { points: st.outline.map((p) => p.join(",")).join(" "), class: "fp-bldg", "stroke-width": px(3) }, S);
    else if (b.width_cm && b.depth_cm) svg("rect", { x: 0, y: 0, width: b.width_cm, height: b.depth_cm, class: "fp-bldg", "stroke-width": px(3) }, S);
    else { const e = bounds(); svg("rect", { x: 0, y: 0, width: e.w, height: e.d, class: "fp-bldg loose", "stroke-width": px(2), "stroke-dasharray": `${px(8)} ${px(6)}` }, S); }

    // the floor below, faintly, so rooms can be stacked over it
    for (const r of st.ghosts) {
      const bb = boxOf(r);
      svg("rect", { x: bb.x1, y: bb.y1, width: bb.x2 - bb.x1, height: bb.y2 - bb.y1, class: "fp-ghost", "stroke-width": px(1), "stroke-dasharray": `${px(5)} ${px(4)}` }, S);
      svg("text", { x: (bb.x1 + bb.x2) / 2, y: bb.y2 - px(6), class: "fp-ghost-t", "font-size": px(11) }, S).textContent = r.name;
    }

    // rooms
    const clash = clashes();
    for (const r of st.rooms) {
      const g = svg("g", { transform: `translate(${r.cx} ${r.cy}) rotate(${r.turn}) translate(${-r.w / 2} ${-r.d / 2})`, "data-room": r.key,
        class: "fp-room" + (r.key === st.sel ? " sel" : "") + (clash.has(r.key) ? " clash" : outside(r) ? " out" : "") + (r.measured || r.sized ? "" : " auto") }, S);
      svg("rect", { x: 0, y: 0, width: r.w, height: r.d, "stroke-width": px(r.key === st.sel ? 2.5 : 1.5) }, g);
      svg("path", { d: `M ${r.w * 0.38} ${r.d} H ${r.w * 0.62}`, class: "fp-door", "stroke-width": px(4) }, g);   // the front wall's door
      for (const k of r.racks || []) svg("rect", { x: k.x1, y: k.y1, width: k.x2 - k.x1, height: k.y2 - k.y1, class: "fp-rack" }, g);
      const t = svg("text", { x: r.cx, y: r.cy - px(2), class: "fp-name", "font-size": px(13), "data-room": r.key }, S); t.textContent = r.name;
      const f = fpOf(r);
      if (f.w * s > 60 && f.d * s > 34) svg("text", { x: r.cx, y: r.cy + px(13), class: "fp-size", "font-size": px(10.5), "data-room": r.key }, S).textContent = fmtLen(r.w) + " × " + fmtLen(r.d);
    }
    // the picked room's handles: corners and edge midpoints of its footprint
    const sr = !oEdit && selRoom();
    if (sr) {
      const bb = boxOf(sr), hs = px(11), mx = (bb.x1 + bb.x2) / 2, my = (bb.y1 + bb.y2) / 2, eg = px(12);
      // each whole edge can be pulled (a wide invisible strip), the corners by their handles
      [["n", bb.x1, bb.y1 - eg / 2, bb.x2 - bb.x1, eg], ["s", bb.x1, bb.y2 - eg / 2, bb.x2 - bb.x1, eg],
        ["w", bb.x1 - eg / 2, bb.y1, eg, bb.y2 - bb.y1], ["e", bb.x2 - eg / 2, bb.y1, eg, bb.y2 - bb.y1]]
        .forEach(([h, x, y, w, hh]) => svg("rect", { x, y, width: w, height: hh, class: "fp-edge h-" + h, "data-h": h }, S));
      [["nw", bb.x1, bb.y1], ["n", mx, bb.y1], ["ne", bb.x2, bb.y1], ["e", bb.x2, my], ["se", bb.x2, bb.y2], ["s", mx, bb.y2], ["sw", bb.x1, bb.y2], ["w", bb.x1, my]]
        .forEach(([h, x, y]) => svg("rect", { x: x - hs / 2, y: y - hs / 2, width: hs, height: hs, class: "fp-h h-" + h, "data-h": h, "stroke-width": px(1.5) }, S));
    }
    // a room being drawn
    if (st.draw) {
      const d = st.draw, x1 = Math.min(d.x0, d.x1), y1 = Math.min(d.y0, d.y1), w = Math.abs(d.x1 - d.x0), h = Math.abs(d.y1 - d.y0);
      svg("rect", { x: x1, y: y1, width: w, height: h, class: "fp-new", "stroke-width": px(2) }, S);
      if (w && h) svg("text", { x: x1 + w / 2, y: y1 + h / 2 + px(4), class: "fp-size", "font-size": px(12) }, S).textContent = fmtLen(w) + " × " + fmtLen(h);
    }
    // the outline's corners (and + on each side to add one), or the outline being drawn
    if (oEdit && st.drawPts) {
      const P = st.drawPts;
      if (P.length) svg("polyline", { points: P.concat(st.hover ? [st.hover] : []).map((p) => p.join(",")).join(" "), class: "fp-trace", "stroke-width": px(2.5) }, S);
      P.forEach((p, i) => svg("circle", { cx: p[0], cy: p[1], r: px(i === 0 ? 8 : 5), class: "fp-pt" + (i === 0 ? " first" : ""), "data-first": i === 0 ? "1" : null, "stroke-width": px(1.5) }, S));
      if (st.hover && P.length) { const a = P[P.length - 1]; svg("text", { x: (a[0] + st.hover[0]) / 2, y: (a[1] + st.hover[1]) / 2 - px(6), class: "fp-size", "font-size": px(11) }, S).textContent = fmtLen(Math.hypot(st.hover[0] - a[0], st.hover[1] - a[1])); }
    } else if (oEdit && st.outline) {
      const O = st.outline;
      O.forEach((p, i) => {
        const q = O[(i + 1) % O.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]);
        if (len * s > 70) svg("text", { x: (p[0] + q[0]) / 2, y: (p[1] + q[1]) / 2 - px(6), class: "fp-size", "font-size": px(10.5) }, S).textContent = fmtLen(len);
        if (len * s > 30) svg("circle", { cx: (p[0] + q[0]) / 2, cy: (p[1] + q[1]) / 2, r: px(6), class: "fp-mid", "data-mid": i, "stroke-width": px(1.5) }, S);
      });
      O.forEach((p, i) => svg("circle", { cx: p[0], cy: p[1], r: px(7), class: "fp-pt" + (i === st.selPt ? " sel" : ""), "data-pt": i, "stroke-width": px(1.5) }, S));
    }
    hint();
  }
  function hint() {
    const t = st.tool;
    st.hint.textContent = t === "room" ? "Drag out a rectangle to draw a room · Esc to stop"
      : t === "outline" ? (st.drawPts ? "Click each corner of the building · click the first corner (or press Enter) to finish · Esc to cancel"
        : "Drag a corner to move it · click a + to add a corner · pick a corner and press Delete to remove it")
      : "Drag a room to move it · pull its edges to resize · R turns it · drag empty space to pan · scroll to zoom";
  }

  // ---- side panel ----------------------------------------------------------------------------------------------------
  function side() {
    const S = st.side; S.textContent = "";
    const hd = el("div", "l3-hd");
    hd.appendChild(el("div", "l3-kind", "Building · " + st.bldg.name));
    hd.appendChild(el("h2", null, "Floor plan" + (st.floorLabel ? " · " + st.floorLabel : "")));
    const tools = el("div", "seg-toggle fp-tools");
    [["move", "Move & resize"], ["room", "Draw room"], ["outline", "Building outline"]].forEach(([v, t]) => {
      const b = el("button", st.tool === v ? "on" : null, t); b.type = "button"; b.dataset.fptool = v; tools.appendChild(b);
    });
    hd.appendChild(tools);
    const clash = clashes(), out = st.rooms.filter(outside);
    const acts = el("div", "l3-acts");
    const save = el("button", "btn tiny primary", "Save plan"); save.type = "button"; save.dataset.fpsave = "1"; save.disabled = !!clash.size || !!out.length || !!st.drawPts;
    const cancel = el("button", "btn tiny", "Cancel"); cancel.type = "button"; cancel.dataset.fpcancel = "1";
    acts.appendChild(save); acts.appendChild(cancel); hd.appendChild(acts);
    S.appendChild(hd);
    if (clash.size) S.appendChild(el("p", "small l3-note bad", "Rooms overlap (shown in red) - move them apart to save."));
    if (out.length) S.appendChild(el("p", "small l3-note bad", (out.length === 1 ? out[0].name + " is" : out.length + " rooms are") + " outside the building - move " + (out.length === 1 ? "it" : "them") + " in, or change the outline."));

    if (st.tool === "outline") {
      const box = el("div", "l3-detail");
      box.appendChild(el("h3", null, "Building outline"));
      box.appendChild(el("p", "muted small", st.outline ? "The building's shape on every floor. " + st.outline.length + " corners · " + fmtLen(Math.max(...st.outline.map((p) => p[0]))) + " × " + fmtLen(Math.max(...st.outline.map((p) => p[1]))) + " overall."
        : st.bldg.width_cm && st.bldg.depth_cm ? "A plain rectangle, " + fmtLen(st.bldg.width_cm) + " × " + fmtLen(st.bldg.depth_cm) + " (Edit building). Draw an outline for an L, T or any other shape."
          : "No size or shape yet. Draw the outline by clicking each corner of the building - for an odd-shaped building too."));
      const a = el("div", "l3-acts");
      const add = (t, k, primary) => { const b = el("button", "btn tiny" + (primary ? " primary" : ""), t); b.type = "button"; b.dataset.fpo = k; a.appendChild(b); };
      if (st.drawPts) add("Cancel drawing", "stop");
      else {
        add(st.outline ? "Draw it again" : "Draw outline", "draw", !st.outline);
        if (!st.outline && st.bldg.width_cm && st.bldg.depth_cm) add("Start from the rectangle", "rect");
        if (st.outline) add("Back to a rectangle", "clear");
      }
      box.appendChild(a);
      if (st.outline && st.selPt != null && !st.drawPts) {
        const p = st.outline[st.selPt];
        box.appendChild(el("p", "small", "Corner " + (st.selPt + 1) + ": " + fmtLen(p[0]) + " from the left, " + fmtLen(p[1]) + " from the back."));
      }
      S.appendChild(box);
    }

    const r = st.tool !== "outline" && selRoom();
    if (r) {
      const card = el("div", "l3-detail fp-card");
      const name = el("input"); name.value = r.name; name.dataset.fpf = "name"; name.maxLength = 120;
      card.appendChild(fieldRow("Name", name));
      const sz = el("div", "fp-row");
      sz.appendChild(fieldRow("Width", lenInput("w", r.w))); sz.appendChild(fieldRow("Length", lenInput("d", r.d)));
      card.appendChild(sz);
      const bb = boxOf(r), ps = el("div", "fp-row");
      ps.appendChild(fieldRow("From left", lenInput("x", bb.x1))); ps.appendChild(fieldRow("From back", lenInput("y", bb.y1)));
      card.appendChild(ps);
      if (!r.measured && !r.sized) card.appendChild(el("p", "muted small", "Not measured - drawn just big enough for its racks. Resize it to give it a real size."));
      if (r.minW || r.minD) card.appendChild(el("p", "muted small", "Can't be smaller than its racks need (" + fmtLen(r.minW || MIN) + " × " + fmtLen(r.minD || MIN) + ")."));
      const a = el("div", "l3-acts");
      [["⟲ Turn", "-1"], ["Turn ⟳", "1"]].forEach(([t, v]) => { const b = el("button", "btn tiny", t); b.type = "button"; b.dataset.fprot = v; a.appendChild(b); });
      if (!r.id) { const b = el("button", "btn tiny", "Remove"); b.type = "button"; b.dataset.fpdel = "1"; a.appendChild(b); }
      card.appendChild(a);
      S.appendChild(card);
    }
    S.appendChild(el("div", "l3-sect", "Rooms on this floor"));
    const list = el("div", "l3-list");
    if (!st.rooms.length) list.appendChild(el("p", "muted small l3-none", "No rooms on this floor yet - pick Draw room and drag one out."));
    st.rooms.forEach((x) => {
      const it = el("div", "l3-item" + (x.key === st.sel ? " sel" : "")); it.dataset.fppick = x.key;
      const sw = el("span", "sw"); sw.style.background = clash.has(x.key) || outside(x) ? "var(--bad)" : "#d6dde7"; it.appendChild(sw);
      const tx = el("span", "tx"); tx.appendChild(el("b", null, x.name));
      tx.appendChild(el("span", null, [fmtLen(x.w) + " × " + fmtLen(x.d), x.id ? "" : "new"].filter(Boolean).join(" · "))); it.appendChild(tx);
      list.appendChild(it);
    });
    S.appendChild(list);
    if (st.ghosts.length) S.appendChild(el("p", "muted small l3-note", "Dashed outlines are the rooms on " + st.ghostLabel + ", for lining rooms up above them."));
  }
  function fieldRow(label, input) { const l = el("label", "field", label + " "); l.appendChild(input); return l; }
  function lenInput(k, v) { const i = el("input"); i.value = lenValue(r1(v)); i.dataset.fpf = k; return i; }
  // a typed value in the side panel
  function typed(inp) {
    const r = selRoom(); if (!r) return;
    const k = inp.dataset.fpf;
    if (k === "name") { r.name = inp.value.trim() || r.name; st.dirty = true; draw(); return side(); }
    const v = parseLen(inp.value);
    if (v == null || Number.isNaN(v) || v < 0) { toast("That isn't a length I can read - try " + (lenUnits() === "imperial" ? `12' 6"` : "3.5 m") + "."); return side(); }
    const bb = boxOf(r);
    if (k === "w" || k === "d") { r[k] = Math.max(MIN, v); r.sized = true; const f = fpOf(r); r.cx = bb.x1 + f.w / 2; r.cy = bb.y1 + f.d / 2; }
    else if (k === "x") r.cx = v + (bb.x2 - bb.x1) / 2;
    else r.cy = v + (bb.y2 - bb.y1) / 2;
    keepIn(r); st.dirty = true; draw(); side();
  }

  // ---- input ---------------------------------------------------------------------------------------------------------
  function setTool(t) {
    st.tool = t; st.draw = null; st.drawPts = null; st.hover = null; st.selPt = null;
    if (t === "outline" && !st.outline && !(st.bldg.width_cm && st.bldg.depth_cm)) st.drawPts = [];
    draw(); side();
  }
  function finishOutline() {
    const P = st.drawPts;
    if (!P || P.length < 3) { toast("An outline needs at least three corners."); return; }
    st.outline = P; st.outlineChanged = true; st.dirty = true; st.drawPts = null; st.hover = null;
    draw(); side();
  }
  function turn(dir) {
    const r = selRoom(); if (!r) return;
    r.turn = ((r.turn + dir * 90) % 360 + 360) % 360; keepIn(r); st.dirty = true; draw(); side();
  }
  function nudge(dx, dy) {
    const r = selRoom(); if (!r) return;
    r.cx += dx; r.cy += dy; keepIn(r); st.dirty = true; draw(); side();
  }
  function bind() {
    const S = st.svg, root = st.root, sideEl = st.side;
    root.addEventListener("click", (e) => {
      const z = e.target.closest("[data-fpzoom]"); if (!z) return;
      const r = S.getBoundingClientRect();
      if (z.dataset.fpzoom === "fit") { fit(); draw(); } else zoomAt(z.dataset.fpzoom === "in" ? 1.25 : 0.8, r.left + r.width / 2, r.top + r.height / 2);
    });
    sideEl.onclick = (e) => {
      if (!st) return;
      const t = e.target.closest("button, .l3-item"); if (!t) return;
      if (t.dataset.fptool) return setTool(t.dataset.fptool);
      if (t.dataset.fpsave) return save();
      if (t.dataset.fpcancel) return cancel();
      if (t.dataset.fprot) return turn(+t.dataset.fprot);
      if (t.dataset.fpdel) { st.rooms = st.rooms.filter((r) => r.key !== st.sel); st.sel = null; draw(); return side(); }
      if (t.dataset.fppick) { st.sel = t.dataset.fppick; if (st.tool === "outline") st.tool = "move"; draw(); return side(); }
      const o = t.dataset.fpo;
      if (o === "draw") { st.drawPts = []; st.selPt = null; }
      else if (o === "stop") { st.drawPts = null; st.hover = null; }
      else if (o === "rect") { const b = st.bldg; st.outline = [[0, 0], [b.width_cm, 0], [b.width_cm, b.depth_cm], [0, b.depth_cm]]; st.outlineChanged = true; st.dirty = true; }
      else if (o === "clear") { if (!confirm("Go back to a plain rectangle? The building keeps its overall width and length.")) return; st.outline = null; st.outlineChanged = true; st.dirty = true; st.selPt = null; }
      if (o) { draw(); side(); }
    };
    sideEl.onchange = (e) => { if (st && e.target.dataset.fpf) typed(e.target); };

    S.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      const p = toPlan(e.clientX, e.clientY), t = e.target;
      const base = { sx: e.clientX, sy: e.clientY, px: p.x, py: p.y, id: e.pointerId, moved: false };
      if (st.tool === "outline") {
        if (st.drawPts) {   // click corners
          const P = st.drawPts, q = [Math.max(0, snap(p.x)), Math.max(0, snap(p.y))];
          if (t.dataset.first && P.length >= 3) return finishOutline();
          const last = P[P.length - 1];
          if (!last || last[0] !== q[0] || last[1] !== q[1]) P.push(q);
          draw(); return side();
        }
        if (t.dataset.mid != null) {   // add a corner in the middle of a side, and start dragging it
          const i = +t.dataset.mid, a = st.outline[i], b = st.outline[(i + 1) % st.outline.length];
          st.outline.splice(i + 1, 0, [snap((a[0] + b[0]) / 2), snap((a[1] + b[1]) / 2)]);
          st.selPt = i + 1; st.outlineChanged = true; st.dirty = true;
          st.drag = { ...base, kind: "pt", i: i + 1 }; S.setPointerCapture(e.pointerId); draw(); return side();
        }
        if (t.dataset.pt != null) { st.selPt = +t.dataset.pt; st.drag = { ...base, kind: "pt", i: +t.dataset.pt }; S.setPointerCapture(e.pointerId); draw(); return side(); }
        st.selPt = null; st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; draw(); return side();
      }
      if (t.dataset.h) {   // resize from a handle
        const r = selRoom(), bb = boxOf(r);
        st.drag = { ...base, kind: "size", h: t.dataset.h, bb };
        S.setPointerCapture(e.pointerId); return;
      }
      const rk = t.closest("[data-room]")?.dataset.room;
      if (rk && st.tool === "move") {
        st.sel = rk; const r = selRoom();
        st.drag = { ...base, kind: "move", cx: r.cx, cy: r.cy };
        S.setPointerCapture(e.pointerId); draw(); return side();
      }
      if (st.tool === "room") {
        const x = Math.max(0, snap(p.x)), y = Math.max(0, snap(p.y));
        st.draw = { x0: x, y0: y, x1: x, y1: y }; st.drag = { ...base, kind: "draw" }; S.setPointerCapture(e.pointerId); return;
      }
      if (st.sel) { st.sel = null; draw(); side(); }
      st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y };
    });
    S.addEventListener("pointermove", (e) => {
      const p = toPlan(e.clientX, e.clientY);
      if (st.tool === "outline" && st.drawPts) { st.hover = [Math.max(0, snap(p.x)), Math.max(0, snap(p.y))]; if (!st.drag) { draw(); return; } }
      const d = st.drag; if (!d) return;
      if (!d.moved && Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 3) return;
      d.moved = true;
      const dx = p.x - d.px, dy = p.y - d.py;
      if (d.kind === "pan") { st.view.x = d.vx - (e.clientX - d.sx) / st.view.s; st.view.y = d.vy - (e.clientY - d.sy) / st.view.s; return draw(); }
      if (d.kind === "draw") { st.draw.x1 = Math.max(0, snap(p.x)); st.draw.y1 = Math.max(0, snap(p.y)); return draw(); }
      if (d.kind === "pt") { st.outline[d.i] = [Math.max(0, snap(p.x)), Math.max(0, snap(p.y))]; st.outlineChanged = true; st.dirty = true; return draw(); }
      const r = selRoom(); if (!r) return;
      st.dirty = true;
      if (d.kind === "move") {   // snap the room's back-left corner to the grid
        const f = fpOf(r);
        r.cx = snap(d.cx + dx - f.w / 2) + f.w / 2; r.cy = snap(d.cy + dy - f.d / 2) + f.d / 2; keepIn(r);
      } else {
        let { x1, y1, x2, y2 } = d.bb; const h = d.h;
        if (h.includes("w")) x1 = Math.min(snap(x1 + dx), x2 - MIN); if (h.includes("e")) x2 = Math.max(snap(x2 + dx), x1 + MIN);
        if (h.includes("n")) y1 = Math.min(snap(y1 + dy), y2 - MIN); if (h.includes("s")) y2 = Math.max(snap(y2 + dy), y1 + MIN);
        setFp(r, Math.max(0, x1), Math.max(0, y1), x2, y2); r.sized = true;
        // not smaller than its racks need (the room's own axes)
        const minW = Math.max(MIN, r.minW || 0), minD = Math.max(MIN, r.minD || 0);
        if (r.w < minW || r.d < minD) { r.w = Math.max(r.w, minW); r.d = Math.max(r.d, minD); }
      }
      draw();
    });
    S.addEventListener("pointerup", () => {
      const d = st.drag; st.drag = null;
      if (!d) return;
      if (d.kind === "draw") {
        const a = st.draw; st.draw = null;
        const x1 = Math.min(a.x0, a.x1), y1 = Math.min(a.y0, a.y1), w = Math.abs(a.x1 - a.x0), h = Math.abs(a.y1 - a.y0);
        if (w >= MIN && h >= MIN) {
          st.newN++;
          const r = { id: null, key: "new" + st.newN, name: "Room " + (st.rooms.length + 1), cx: x1 + w / 2, cy: y1 + h / 2, w, d: h, turn: 0, sized: true, racks: [] };
          st.rooms.push(r); st.sel = r.key; st.tool = "move"; st.dirty = true;
          draw(); side();
          const n = st.side.querySelector('[data-fpf="name"]'); if (n) { n.focus(); n.select(); }
          return;
        }
        draw();
      }
      side();
    });
    S.addEventListener("wheel", (e) => { e.preventDefault(); zoomAt(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX, e.clientY); }, { passive: false });
    if (!bound) {
      bound = true;
      document.addEventListener("keydown", (e) => {
        if (!st || !st.root.isConnected || document.getElementById("dlg")?.open) return;
        if (e.target.closest && e.target.closest("input, select, textarea")) return;
        if (e.key === "Escape") {
          e.stopImmediatePropagation();
          if (st.drawPts) { st.drawPts = null; st.hover = null; } else if (st.tool !== "move") st.tool = "move"; else st.sel = null;
          draw(); side(); return;
        }
        if (e.key === "Enter" && st.drawPts) { e.preventDefault(); return finishOutline(); }
        if ((e.key === "Delete" || e.key === "Backspace") && st.tool === "outline" && st.selPt != null && st.outline) {
          e.preventDefault();
          if (st.outline.length <= 3) { toast("An outline needs at least three corners."); return; }
          st.outline.splice(st.selPt, 1); st.selPt = null; st.outlineChanged = true; st.dirty = true; draw(); side(); return;
        }
        if ((e.key === "Delete" || e.key === "Backspace") && selRoom() && !selRoom().id) { e.preventDefault(); st.rooms = st.rooms.filter((r) => r.key !== st.sel); st.sel = null; draw(); side(); return; }
        const n = snapStep() * (e.shiftKey ? 10 : 1);
        const mv = { ArrowLeft: [-n, 0], ArrowRight: [n, 0], ArrowUp: [0, -n], ArrowDown: [0, n] }[e.key];
        if (mv && selRoom()) { e.preventDefault(); nudge(...mv); }
        else if ((e.key === "r" || e.key === "R") && selRoom()) turn(e.shiftKey ? -1 : 1);
      }, true);
      window.addEventListener("resize", () => { if (st && st.root.isConnected) draw(); });
    }
  }
  let bound = false;

  async function save() {
    const body = { floor: st.floor, rooms: st.rooms.map((r) => {
      const o = { id: r.id || undefined, name: r.name, pos_x_cm: r1(r.cx), pos_y_cm: r1(r.cy), turn: r.turn };
      if (!r.id || r.sized) { o.width_cm = r1(r.w); o.depth_cm = r1(r.d); }
      return o;
    }) };
    if (st.outlineChanged) body.outline = st.outline || [];
    try { await post("/api/ipam/buildings/" + st.bldg.id + "/plan", body); }
    catch (e) { toast(e.message); return; }
    toast("Floor plan saved.");
    close(true);
  }

  // forget an editor whose page was left without Save or Cancel (another tab, the List view)
  function drop() { st = null; }
  return { open, isOpen, cancel, drop };
})();
