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
  const doorCm = 91.44;   // a usual door, 3 ft: what a traced picture's scale is guessed from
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
    let x2 = o ? 0 : b.width_cm || st.extent.w, y2 = o ? 0 : b.depth_cm || st.extent.d;
    if (o) for (const [x, y] of o) { x2 = Math.max(x2, x); y2 = Math.max(y2, y); }
    for (const w of st.scan ? draftWalls().walls : st.walls) { x2 = Math.max(x2, w[0], w[2]); y2 = Math.max(y2, w[1], w[3]); }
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
    fitDoors(r);
  }

  // ---- doors ---------------------------------------------------------------------------------------------------------
  // A room's doors are in its own coordinates (x across from the left wall, y from the back wall to the front wall), so
  // they turn with the room. `at` is the door's centre along its wall: from the left end on the back / front walls, from
  // the back end on the left / right walls.
  const WALL = {
    back: (r) => ({ o: [0, 0], u: [1, 0], n: [0, 1], len: r.w }),
    front: (r) => ({ o: [0, r.d], u: [1, 0], n: [0, -1], len: r.w }),
    left: (r) => ({ o: [0, 0], u: [0, 1], n: [1, 0], len: r.d }),
    right: (r) => ({ o: [r.w, 0], u: [0, 1], n: [-1, 0], len: r.d }),
  };
  const WALL_NAME = { front: "front", back: "back", left: "left", right: "right" };
  const doorW = () => (lenUnits() === "imperial" ? 91.44 : 90);   // 3 ft / 90 cm
  const defaultDoors = (r) => [{ wall: "front", at: r.w / 2, width: Math.min(90, r.w * 0.5), swing: "in" }];   // as 3D draws a room with no doors saved
  function fitDoors(r) {   // keep every door on its wall after a resize
    for (const d of r.doors || []) { const L = WALL[d.wall](r).len; d.width = Math.min(d.width, L); d.at = Math.min(Math.max(d.at, d.width / 2), L - d.width / 2); }
  }
  // A door opens through both walls when rooms stand side by side: for each room, the gaps its neighbours' doors make in
  // its walls. rooms: [{id, cx, cy, w, d, turn, doors}] on one floor -> {id: [{wall, at, width, swing, shared}]}
  function sharedDoors(rooms) {
    const out = {}, NEAR = 30;   // walls this close (cm) are one wall
    for (const b of rooms) {
      out[b.id] = [];
      for (const a of rooms) {
        if (a === b) continue;
        for (const d of a.doors) {
          const g = WALL[d.wall](a), t = a.turn * Math.PI / 180, x = g.o[0] + g.u[0] * d.at - a.w / 2, y = g.o[1] + g.u[1] * d.at - a.d / 2;
          const q = toLocal(b, { x: a.cx + x * Math.cos(t) - y * Math.sin(t), y: a.cy + x * Math.sin(t) + y * Math.cos(t) });
          const across = (g.u[0] === 1) !== turned(a.turn);   // the door's wall runs left-right on the plan
          for (const w in WALL) {
            const h = WALL[w](b);
            if (((h.u[0] === 1) !== turned(b.turn)) !== across) continue;
            if (Math.abs((q.x - h.o[0]) * h.n[0] + (q.y - h.o[1]) * h.n[1]) > NEAR) continue;
            const c = (q.x - h.o[0]) * h.u[0] + (q.y - h.o[1]) * h.u[1], s = Math.max(0, c - d.width / 2), e = Math.min(h.len, c + d.width / 2);
            if (e - s > 10) out[b.id].push({ wall: w, at: (s + e) / 2, width: e - s, swing: "none", shared: true });
          }
        }
      }
    }
    return out;
  }
  // how far to shift so a dragged edge (one of `vals`) lines up with another room's edge within a few pixels, else null
  function stick(vals, axis, skip) {
    let best = null; const tol = 10 / st.view.s;
    for (const r of st.rooms) {
      if (r === skip) continue;
      const bb = boxOf(r);
      for (const e of axis === "x" ? [bb.x1, bb.x2] : [bb.y1, bb.y2]) for (const v of vals) if (Math.abs(e - v) <= tol && (best == null || Math.abs(e - v) < Math.abs(best))) best = e - v;
    }
    const i = axis === "x" ? 0 : 1;   // or with a drawn wall
    for (const w of st.walls) if (Math.abs(w[i] - w[i + 2]) < 1) for (const v of vals) if (Math.abs(w[i] - v) <= tol && (best == null || Math.abs(w[i] - v) < Math.abs(best))) best = w[i] - v;
    return best;
  }
  // the wall nearest a plan point, for wall-mounted equipment: the inside of the room it's in, else a wall close by
  function gearWall(p) {
    const tol = 40 / st.view.s; let best = null;
    for (const r of st.rooms) {
      const q = toLocal(r, p), inside = q.x >= 0 && q.y >= 0 && q.x <= r.w && q.y <= r.d, w = nearestWall(r, p, inside ? 1e9 : tol);
      if (!w || (best && (best.inside && !inside || best.inside === inside && best.off <= w.off))) continue;
      const g = WALL[w.wall](r), t = r.turn * Math.PI / 180, c = Math.cos(t), s = Math.sin(t), at = Math.min(Math.max(snap(w.at), 0), g.len), k = inside ? 1 : -1;   // outside the room: on the wall's other side
      const x = g.o[0] + g.u[0] * at - r.w / 2, y = g.o[1] + g.u[1] * at - r.d / 2;
      best = { inside, off: w.off, x: r.cx + x * c - y * s, y: r.cy + x * s + y * c, n: [k * (g.n[0] * c - g.n[1] * s), k * (g.n[0] * s + g.n[1] * c)] };
    }
    if (best) return best;
    const ed = nearestEdge(p, tol); if (!ed) return null;
    const e = edgeOf(ed.edge), x = e.a[0] + e.u[0] * ed.at, y = e.a[1] + e.u[1] * ed.at;
    let n = [-e.u[1], e.u[0]]; if ((p.x - x) * n[0] + (p.y - y) * n[1] < 0) n = [-n[0], -n[1]];
    return { x, y, n };
  }
  // the building's outside wall as a ring of corners: its outline, or its rectangle
  function ring() {
    if (st.outline) return st.outline;
    const b = st.bldg; return b.width_cm && b.depth_cm ? [[0, 0], [b.width_cm, 0], [b.width_cm, b.depth_cm], [0, b.depth_cm]] : null;
  }
  function edgeOf(i) { const R = ring(), a = R[i], b = R[(i + 1) % R.length], len = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1; return { a, b, len, u: [(b[0] - a[0]) / len, (b[1] - a[1]) / len] }; }
  function toLocal(r, p) {   // a plan point -> the room's own coordinates
    const t = -r.turn * Math.PI / 180, x = p.x - r.cx, y = p.y - r.cy;
    return { x: x * Math.cos(t) - y * Math.sin(t) + r.w / 2, y: x * Math.sin(t) + y * Math.cos(t) + r.d / 2 };
  }
  // the room wall nearest a plan point (within `tol` cm), or null
  function nearestWall(r, p, tol) {
    const q = toLocal(r, p); let best = null;
    for (const w of Object.keys(WALL)) {
      const g = WALL[w](r), along = (q.x - g.o[0]) * g.u[0] + (q.y - g.o[1]) * g.u[1], off = Math.abs((q.x - g.o[0]) * g.n[0] + (q.y - g.o[1]) * g.n[1]);
      if (along < -tol || along > g.len + tol) continue;
      if (off <= tol && (!best || off < best.off)) best = { wall: w, at: along, off };
    }
    return best;
  }
  function nearestEdge(p, tol) {
    const R = ring(); if (!R) return null; let best = null;
    R.forEach((_, i) => {
      const e = edgeOf(i), along = (p.x - e.a[0]) * e.u[0] + (p.y - e.a[1]) * e.u[1], off = Math.abs((p.x - e.a[0]) * -e.u[1] + (p.y - e.a[1]) * e.u[0]);
      if (along < 0 || along > e.len || off > tol) return;
      if (!best || off < best.off) best = { edge: i, at: along, off };
    });
    return best;
  }
  const selDoor = () => { const s = st.selDoor; if (!s || s.ent != null) return null; const r = st.rooms.find((x) => x.key === s.room); return r && r.doors[s.i] ? { r, d: r.doors[s.i] } : null; };
  const selEnt = () => (st.selDoor && st.selDoor.ent != null ? st.ents[st.selDoor.ent] || null : null);
  // the door in the wall (a gap) and its swing (leaf + arc), in the room's own coordinates
  function drawDoor(g, r, d, i, px, picked) {
    const w = WALL[d.wall](r), h0 = d.at - d.width / 2, P = (t) => [w.o[0] + w.u[0] * t, w.o[1] + w.u[1] * t];
    const A = P(h0), B = P(h0 + d.width);
    svg("path", { d: `M ${A[0]} ${A[1]} L ${B[0]} ${B[1]}`, class: "fp-door", "stroke-width": px(5) }, g);
    if (d.swing !== "none") {
      const s = d.swing === "out" ? -1 : 1, O = [A[0] + w.n[0] * s * d.width, A[1] + w.n[1] * s * d.width];
      const cross = (O[0] - A[0]) * (B[1] - A[1]) - (O[1] - A[1]) * (B[0] - A[0]);
      svg("path", { d: `M ${A[0]} ${A[1]} L ${O[0]} ${O[1]} A ${d.width} ${d.width} 0 0 ${cross > 0 ? 1 : 0} ${B[0]} ${B[1]}`, class: "fp-swing" + (picked ? " sel" : ""), "stroke-width": px(1.3) }, g);
    }
    if (st.tool === "doors") svg("path", { d: `M ${A[0]} ${A[1]} L ${B[0]} ${B[1]}`, class: "fp-door-hit" + (picked ? " sel" : ""), "data-door": r.key + ":" + i, "stroke-width": px(12) }, g);
  }
  function drawEntrance(S, e, i, px, picked) {
    const E = edgeOf(e.edge), h0 = e.at - e.width / 2, A = [E.a[0] + E.u[0] * h0, E.a[1] + E.u[1] * h0], B = [A[0] + E.u[0] * e.width, A[1] + E.u[1] * e.width];
    const m = [(A[0] + B[0]) / 2, (A[1] + B[1]) / 2], k = px(16);
    let n = [E.u[1], -E.u[0]]; if (inPoly(m[0] + n[0] * 5, m[1] + n[1] * 5, ring())) n = [-n[0], -n[1]];   // the arrow comes in from outside
    svg("path", { d: `M ${A[0]} ${A[1]} L ${B[0]} ${B[1]}`, class: "fp-ent", "stroke-width": px(6) }, S);
    svg("path", { d: `M ${m[0] + n[0] * k} ${m[1] + n[1] * k} L ${m[0]} ${m[1]} M ${m[0] + n[0] * k / 2 - E.u[0] * k / 3} ${m[1] + n[1] * k / 2 - E.u[1] * k / 3} L ${m[0]} ${m[1]} L ${m[0] + n[0] * k / 2 + E.u[0] * k / 3} ${m[1] + n[1] * k / 2 + E.u[1] * k / 3}`,
      class: "fp-ent-arrow" + (picked ? " sel" : ""), "stroke-width": px(2) }, S);
    if (st.tool === "doors") svg("path", { d: `M ${A[0]} ${A[1]} L ${B[0]} ${B[1]}`, class: "fp-door-hit" + (picked ? " sel" : ""), "data-ent": i, "stroke-width": px(14) }, S);
  }

  // ---- walls: drawn by hand, or traced from a picture of the plan (wallscan.js) ------------------------------------------
  // st.walls: [[x1, y1, x2, y2, "w" | "d" | "n", height?], ...] in cm (d = door, n = window; no height: as high as the
  // floor). st.picked: the ones selected (the same arrays). st.scan: a picture being traced, not
  // used yet: { found (from WallScan.scan), ring, k (cm per pixel), outline (use its shape?), measure }. st.img: the picture
  // behind the plan { url, w, h, k, x, y }. The picture stays in this browser: it's never sent to the server or saved.
  const KIND = { wall: "w", door: "d", window: "n" }, KIND_NAME = { w: "Wall", d: "Door", n: "Window" };
  const flatW = (w) => Math.abs(w[1] - w[3]) < 1, upW = (w) => Math.abs(w[0] - w[2]) < 1, lenW = (w) => Math.hypot(w[2] - w[0], w[3] - w[1]);
  function undoPoint() { st.wallsUndo.push(JSON.stringify(st.walls)); if (st.wallsUndo.length > 60) st.wallsUndo.shift(); st.wallsChanged = true; st.dirty = true; }
  function undoWalls() { const p = st.wallsUndo.pop(); if (!p) return; st.walls = JSON.parse(p); st.picked = []; st.wallsChanged = true; st.dirty = true; draw(); side(); }
  // the traced walls at the current scale, with the building's back-left corner where the plan has it
  function draftWalls() {
    const s = st.scan, seg = s.found.walls, R = s.outline && s.ring ? s.ring : seg.flatMap((w) => (w.o === "h" ? [[w.a, w.c], [w.b, w.c]] : [[w.c, w.a], [w.c, w.b]]));
    const px = Math.min(...R.map((p) => p[0])), py = Math.min(...R.map((p) => p[1])), o = st.outline && !s.outline ? st.outline : [[0, 0]];
    const x0 = Math.min(...o.map((p) => p[0])) - px * s.k, y0 = Math.min(...o.map((p) => p[1])) - py * s.k, X = (v) => r1(x0 + v * s.k), Y = (v) => r1(y0 + v * s.k);
    return { x: x0, y: y0, ring: s.ring && s.ring.map(([x, y]) => [Math.max(0, X(x)), Math.max(0, Y(y))]),
      walls: seg.map((w) => (w.o === "h" ? [X(w.a), Y(w.c), X(w.b), Y(w.c), KIND[w.kind]] : [X(w.c), Y(w.a), X(w.c), Y(w.b), KIND[w.kind]])) };
  }
  const spanOf = (s) => { const x = s.found.walls.flatMap((w) => (w.o === "h" ? [w.a, w.b] : [w.c])); return (s.ring ? s.ring.map((p) => p[0]) : x).reduce((m, v) => [Math.min(m[0], v), Math.max(m[1], v)], [Infinity, -Infinity]); };
  async function loadPicture(file) {
    if (!file) return;
    if (/pdf$/i.test(file.type) || /\.pdf$/i.test(file.name)) { toast("A PDF can't be read here - save the page as a picture (PNG or JPEG) first."); return; }
    if (file.size > 40e6) { toast("That picture is over 40 MB - save a smaller copy of it first."); return; }
    const mine = st; st.busy = true; side();
    try {
      let bmp; try { bmp = await createImageBitmap(file); } catch { throw new Error("That file isn't a picture this browser can open - use a PNG, JPEG or WebP."); }
      const k = Math.min(1, 2000 / Math.max(bmp.width, bmp.height)), c = document.createElement("canvas");   // what the detection is made for
      c.width = Math.max(1, Math.round(bmp.width * k)); c.height = Math.max(1, Math.round(bmp.height * k));
      const g = c.getContext("2d", { willReadFrequently: true }); g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height); g.imageSmoothingQuality = "high"; g.drawImage(bmp, 0, 0, c.width, c.height);
      await new Promise((ok) => setTimeout(ok, 30));   // let "Looking for walls" show first
      const found = WallScan.scan(g.getImageData(0, 0, c.width, c.height)); if (st !== mine) return;
      const url = c.toDataURL("image/jpeg", 0.85);
      if (!found.walls.length) { st.img = { url, w: c.width, h: c.height, k: (st.bldg.width_cm || 3000) / c.width, x: 0, y: 0 }; st.showImg = true; st.wallKind = "w"; toast("No walls found in that picture. It's behind the plan now, so you can draw them over it."); return; }
      const s = { found, outline: !st.outline, measure: null };
      s.ring = WallScan.outline(found.walls.map((w) => (w.o === "h" ? [w.a, w.c, w.b, w.c] : [w.c, w.a, w.c, w.b])), 6);
      if (!s.ring) s.outline = false;
      const [a, b] = spanOf(s), doors = found.walls.filter((w) => w.kind === "door").map((w) => w.b - w.a).sort((p, q) => p - q), R = ring();
      const have = R ? Math.max(...R.map((p) => p[0])) - Math.min(...R.map((p) => p[0])) : 0;
      if (have) { s.k = have / (b - a); s.from = "the building's width on record"; }
      else if (doors.length > 1) { s.k = doorCm / doors[doors.length >> 1]; s.from = "its doors, taken to be " + fmtLen(doorCm) + " wide"; }
      else { s.k = 3000 / (b - a); s.from = "nothing but a guess"; }
      st.scan = s; st.img = { url, w: c.width, h: c.height }; st.showImg = true; st.picked = []; st.wallKind = null; fit();
    } catch (e) { toast(e.message); } finally { if (st === mine) { st.busy = false; draw(); side(); } }
  }
  function useScan() {
    const s = st.scan, d = draftWalls();
    const W = Math.max(...d.walls.map((w) => Math.max(w[0], w[2]))), H = Math.max(...d.walls.map((w) => Math.max(w[1], w[3])));
    if (W > 100000 || H > 100000) { toast("That would make the building over 1 km long - check the scale."); return; }
    if (st.walls.length && !confirm("Replace the walls already drawn on this floor?")) return;
    undoPoint(); st.walls = d.walls; Object.assign(st.img, { k: s.k, x: d.x, y: d.y });
    if (s.outline && d.ring) {   // the building's shape, with an entrance at every outside door
      st.outline = d.ring; st.outlineChanged = true; st.entsChanged = true; st.ents = [];
      for (const w of d.walls) if (w[4] === "d" && lenW(w) >= 40) {
        const e = nearestEdge({ x: (w[0] + w[2]) / 2, y: (w[1] + w[3]) / 2 }, 15); if (!e) continue;
        const E = edgeOf(e.edge), along = (Math.abs(E.u[0]) > 0.7) === flatW(w), wd = Math.min(lenW(w), E.len);
        if (along && st.ents.length < 50) st.ents.push({ edge: e.edge, at: Math.min(Math.max(e.at, wd / 2), E.len - wd / 2), width: wd });
      }
    }
    st.scan = null; const moved = bringIn(); fit(); draw(); side();
    toast("Walls added. Save plan keeps them." + (moved.length ? " " + moved.join(", ") + (moved.length === 1 ? " was" : " were") + " outside the building, so check where " + (moved.length === 1 ? "it is" : "they are") + " now." : ""));
  }
  // rooms left outside a new outline go to the first free spot inside it (they can't be saved outside) -> their names
  function bringIn() {
    const R = ring(), out = []; if (!R) return out;
    const mx = Math.max(...R.map((p) => p[0])), my = Math.max(...R.map((p) => p[1])), step = Math.max(50, Math.max(mx, my) / 120);
    for (const r of st.rooms.filter(outside)) {
      const f = fpOf(r), others = st.rooms.filter((q) => q !== r).map(boxOf); let hit = null;
      for (let y = 20; y + f.d <= my && !hit; y += step) for (let x = 20; x + f.w <= mx && !hit; x += step) {
        if ([[0, 0], [1, 0], [0, 1], [1, 1], [0.5, 0.5]].every(([a, b]) => inPoly(x + a * f.w, y + b * f.d, R)) && !others.some((o) => x < o.x2 && x + f.w > o.x1 && y < o.y2 && y + f.d > o.y1)) hit = [x, y];
      }
      if (!hit) continue;
      const held = Fixtures.hold(st.gear.list, r, 5); r.cx = r1(hit[0] + f.w / 2); r.cy = r1(hit[1] + f.d / 2); Fixtures.carry(held, r); out.push(r.name);
    }
    return out;
  }
  // a door or window goes into the wall it was drawn on: the wall is cut open for it
  function putIn(n) {
    if (n[4] === "w") { st.walls.push(n); return n; }
    const i = flatW(n) ? 0 : upW(n) ? 1 : -1, tol = Math.max(25, 10 / st.view.s); if (i < 0) { st.walls.push(n); return n; }
    const c = n[1 - i], host = st.walls.filter((w) => (i ? upW(w) : flatW(w)) && Math.abs(w[1 - i] - c) <= tol && Math.min(w[i], w[i + 2]) < Math.max(n[i], n[i + 2]) && Math.max(w[i], w[i + 2]) > Math.min(n[i], n[i + 2]))
      .sort((p, q) => Math.abs(p[1 - i] - c) - Math.abs(q[1 - i] - c))[0];
    if (host) { n[1 - i] = n[3 - i] = host[1 - i]; if (host[5]) n[5] = host[5]; }
    const a = Math.min(n[i], n[i + 2]), b = Math.max(n[i], n[i + 2]), out = [];
    for (const w of st.walls) {
      const p = Math.min(w[i], w[i + 2]), q = Math.max(w[i], w[i + 2]);
      if (!host || !(i ? upW(w) : flatW(w)) || Math.abs(w[1 - i] - n[1 - i]) > 1 || q <= a || p >= b) { out.push(w); continue; }
      const part = (u, v) => { if (v - u > 2) { const x = [...w]; x[i] = u; x[i + 2] = v; out.push(x); } };
      part(p, a); part(b, q);
    }
    out.push(n); st.walls = out; return n;
  }
  // where a wall being drawn or pulled ends: level or upright when nearly so, on another wall's line when close, else on the grid
  function wallEnd(p, from, skip) {
    let x = p.x, y = p.y; const tol = 9 / st.view.s; let lock = null;
    if (from) { const dx = Math.abs(x - from[0]), dy = Math.abs(y - from[1]); if (dy < dx * 0.2) { y = from[1]; lock = "y"; } else if (dx < dy * 0.2) { x = from[0]; lock = "x"; } }
    const to = (v, i) => { let best = null; for (const w of st.walls) if (w !== skip) for (const e of [w[i], w[i + 2]]) if (Math.abs(e - v) <= tol && (best == null || Math.abs(e - v) < Math.abs(best - v))) best = e; return best == null ? snap(v) : best; };
    return [lock === "x" ? x : to(x, 0), lock === "y" ? y : to(y, 1)];
  }
  // a click inside a closed-in space with Draw room: that space as a room, with the doors in its walls
  function roomFrom(p) {
    const sp = st.walls.length ? WallScan.spaceAt(st.walls, p.x, p.y, 12) : null; if (!sp) return false;
    if (!sp.whole) { toast("That space isn't a plain rectangle - drag out the part you want as a room."); return true; }
    const [x1, y1, x2, y2] = sp.box; if (x2 - x1 < MIN || y2 - y1 < MIN || x1 < 0 || y1 < 0) return false;
    const r = newRoom(x1, y1, x2 - x1, y2 - y1), near = (a, b) => Math.abs(a - b) <= 12; r.doors = [];
    for (const w of st.walls) if (w[4] === "d" && lenW(w) >= 40 && r.doors.length < 20) {
      const mx = (w[0] + w[2]) / 2, my = (w[1] + w[3]) / 2, f = flatW(w);
      const wall = f && mx > x1 && mx < x2 ? (near(my, y1) ? "back" : near(my, y2) ? "front" : null) : !f && my > y1 && my < y2 ? (near(mx, x1) ? "left" : near(mx, x2) ? "right" : null) : null;
      if (wall) r.doors.push({ wall, at: f ? mx - x1 : my - y1, width: lenW(w), swing: "in" });
    }
    fitDoors(r); added(r); return true;
  }
  function newRoom(x, y, w, h) { st.newN++; return { id: null, key: "new" + st.newN, name: "Room " + (st.rooms.length + 1), cx: x + w / 2, cy: y + h / 2, w, d: h, turn: 0, sized: true, racks: [] }; }
  function added(r) {
    st.rooms.push(r); st.sel = r.key; st.tool = "move"; st.dirty = true; draw(); side();
    const n = st.side.querySelector('[data-fpf="name"]'); if (n) { n.focus(); n.select(); }
  }
  function drawPicture(S) {
    if (!st.img || !st.showImg) return;
    const d = st.scan ? { ...draftWalls(), k: st.scan.k } : st.img;
    if (!st.imgEl || st.imgEl.getAttribute("href") !== st.img.url) st.imgEl = svg("image", { href: st.img.url, class: "fp-img", preserveAspectRatio: "none" });   // kept, so moving about doesn't decode it again
    for (const [k, v] of [["x", d.x], ["y", d.y], ["width", st.img.w * d.k], ["height", st.img.h * d.k]]) st.imgEl.setAttribute(k, v);
    S.appendChild(st.imgEl);
  }
  function drawWallLines(S, px) {
    const list = st.scan ? draftWalls().walls : st.walls, edit = st.tool === "walls" && !st.scan, wide = Math.max(px(3.5), 12);
    if (st.scan && st.scan.outline) svg("polygon", { points: draftWalls().ring.map((p) => p.join(",")).join(" "), class: "fp-draft" }, S);
    list.forEach((w, i) => svg("path", { d: `M ${w[0]} ${w[1]} L ${w[2]} ${w[3]}`, class: "fp-w fp-w-" + w[4] + (edit && st.picked.includes(w) ? " sel" : ""), "stroke-width": wide }, S));
    if (edit) {
      list.forEach((w, i) => svg("path", { d: `M ${w[0]} ${w[1]} L ${w[2]} ${w[3]}`, class: "fp-w-hit", "data-wall": i, "stroke-width": Math.max(px(12), wide) }, S));
      list.forEach((w) => { if (w[5] && lenW(w) > px(46)) svg("text", { x: (w[0] + w[2]) / 2, y: (w[1] + w[3]) / 2 - px(7), class: "fp-size fp-w-high", "font-size": px(10), "stroke-width": px(3) }, S).textContent = fmtLen(w[5]) + " high"; });
      const L = st.lasso; if (L) svg("rect", { x: Math.min(L[0], L[2]), y: Math.min(L[1], L[3]), width: Math.abs(L[2] - L[0]), height: Math.abs(L[3] - L[1]), class: "fp-new", "stroke-width": px(1.5) }, S);
      const w = st.picked.length === 1 ? st.picked[0] : null;
      if (w) [0, 2].forEach((k) => svg("circle", { cx: w[k], cy: w[k + 1], r: px(6), class: "fp-pt", "data-wend": k, "stroke-width": px(1.5) }, S));
      if (st.newWall) { const n = st.newWall; svg("path", { d: `M ${n[0]} ${n[1]} L ${n[2]} ${n[3]}`, class: "fp-w fp-w-" + n[4] + " sel", "stroke-width": wide }, S);
        svg("text", { x: (n[0] + n[2]) / 2, y: (n[1] + n[3]) / 2 - px(9), class: "fp-size", "font-size": px(12) }, S).textContent = fmtLen(lenW(n)); }
    }
    const m = st.scan && st.scan.measure;
    if (m) { const d = draftWalls(), P = m.map(([x, y]) => [d.x + x * st.scan.k, d.y + y * st.scan.k]);
      if (P.length === 2) svg("path", { d: `M ${P[0].join(" ")} L ${P[1].join(" ")}`, class: "fp-trace", "stroke-width": px(2.5) }, S);
      P.forEach((p) => svg("circle", { cx: p[0], cy: p[1], r: px(5), class: "fp-pt sel", "stroke-width": px(1.5) }, S)); }
  }
  function wallSide(S) {
    const box = el("div", "l3-detail fp-card"), btn = (t, k, primary) => { const b = el("button", "btn tiny" + (primary ? " primary" : ""), t); b.type = "button"; b.dataset.fpwall = k; return b; };
    const acts = (...b) => { const a = el("div", "l3-acts"); b.forEach((x) => a.appendChild(x)); box.appendChild(a); };
    const count = (L) => [["w", "wall"], ["d", "door"], ["n", "window"]].map(([k, n]) => [L.filter((w) => w[4] === k).length, n]).filter(([c]) => c).map(([c, n]) => c + " " + n + (c === 1 ? "" : "s")).join(", ");
    S.appendChild(box);
    if (st.busy) { box.appendChild(el("h3", null, "Looking for walls…")); return; }
    const s = st.scan;
    if (s) {
      const d = draftWalls(), [a, b] = spanOf(s);
      box.appendChild(el("h3", null, "Walls found in your picture"));
      box.appendChild(el("p", "small", "Found " + count(d.walls) + ". Nothing is added until you pick Use these walls, and you can change every one after that."));
      box.appendChild(fieldRow("Width of the building, outside", lenInput("scanw", (b - a) * s.k)));
      box.appendChild(el("p", "muted small", s.from ? "The scale is worked out from " + s.from + ". Type the real width, or measure something you know." : "Scale set by you."));
      if (s.measure) {
        if (s.measure.length < 2) box.appendChild(el("p", "small", "Click one end of something whose length you know, then the other end."));
        else { const i = lenInput("scanm", Math.hypot(s.measure[1][0] - s.measure[0][0], s.measure[1][1] - s.measure[0][1]) * s.k); box.appendChild(fieldRow("Its real length", i)); }
        acts(btn("Stop measuring", "nomeasure"));
      } else acts(btn("Measure on the picture", "measure"));
      if (s.ring) {
        const l = el("label", "fp-check"), c = el("input"); c.type = "checkbox"; c.checked = s.outline; c.dataset.fpwallset = "outline"; l.appendChild(c);
        l.appendChild(document.createTextNode(" Use its shape as the building's outline")); box.appendChild(l);
        box.appendChild(el("p", "muted small", "The outline is the same on every floor" + (st.outline ? ", and this replaces the one it has" : "") + "."));
      }
      acts(btn("Use these walls", "use", true), btn("Discard", "discard"));
      return;
    }
    box.appendChild(el("h3", null, "Walls"));
    const seg = el("div", "seg-toggle");
    [[null, "Select"], ["w", "Wall"], ["d", "Door"], ["n", "Window"]].forEach(([k, t]) => { const b = btn(t, "kind:" + (k || "")); b.className = (st.wallKind || null) === k ? "on" : ""; seg.appendChild(b); });
    box.appendChild(seg);
    const W = st.picked, w = W.length === 1 ? W[0] : null;
    if (W.length) {
      box.appendChild(el("p", "small", w ? KIND_NAME[w[4]] + ", " + fmtLen(lenW(w)) + " long." : "Selected: " + count(W) + "."));
      const hs = [...new Set(W.map((x) => x[5] || 0))], hi = el("input"); hi.dataset.fpf = "wallh"; hi.value = hs.length === 1 && hs[0] ? lenValue(r1(hs[0])) : "";
      hi.placeholder = hs.length > 1 ? "Different heights" : "As high as the floor (" + fmtLen(st.bldg.storey_cm || 350) + ")"; box.appendChild(fieldRow("Height", hi));
      box.appendChild(el("p", "muted small", "Leave it empty for the building's floor height. Heights show in 3D with Full height picked."));
      box.appendChild(el("p", "small", "Make " + (w ? "it a:" : "them:")));
      acts(...["w", "d", "n"].filter((k) => W.some((x) => x[4] !== k)).map((k) => btn(KIND_NAME[k], "is:" + k)), btn("Remove", "del"));
    } else box.appendChild(el("p", "muted small", st.walls.length ? "On this floor: " + count(st.walls) + ". Click one to change it. Shift+click picks several, and Shift+drag picks everything in a box." : "No walls drawn on this floor yet."));
    if (st.walls.length && !st.wallKind) acts(btn("Select all", "all"), btn("Select inside walls", "inner"), ...(W.length ? [btn("Select none", "none")] : []));
    if (st.walls.length) box.appendChild(el("p", "muted small", "To make rooms of them, pick Draw room and click inside a closed space."));
    const pic = el("div", "fp-pic"); pic.appendChild(el("h3", null, "Draw them from a picture"));
    pic.appendChild(el("p", "muted small", "Pick a picture of the floor plan (PNG, JPEG or WebP) and TikManager finds its walls, doors and windows. The picture stays in your browser: it isn't uploaded or saved."));
    const f = el("input"); f.type = "file"; f.accept = "image/png,image/jpeg,image/webp"; f.hidden = true; f.dataset.fpwallset = "file"; pic.appendChild(f);
    box.appendChild(pic); acts(btn(st.img ? "Pick another picture" : "Pick a picture", "file", !st.walls.length), ...(st.img ? [btn(st.showImg ? "Hide the picture" : "Show the picture", "img")] : []));
    if (st.walls.length || st.wallsUndo.length) { const a = []; if (st.wallsUndo.length) a.push(btn("Undo", "undo")); if (st.walls.length) a.push(btn("Remove all walls", "clear")); acts(...a); }
  }
  function wallClick(t) {   // the side panel's buttons; true when it was one of them
    const k = t.dataset.fpwall; if (!k) return false;
    const s = st.scan;
    if (k === "file") { st.side.querySelector('[data-fpwallset="file"]').click(); return true; }
    if (k === "use") { useScan(); return true; }
    if (k === "discard") { st.scan = null; st.img = null; st.imgEl = null; fit(); }
    else if (k === "measure") s.measure = []; else if (k === "nomeasure") s.measure = null;
    else if (k === "img") st.showImg = !st.showImg;
    else if (k === "undo") { undoWalls(); return true; }
    else if (k === "clear") { undoPoint(); st.walls = []; st.picked = []; }
    else if (k === "del") { undoPoint(); dropPicked(); }
    else if (k === "none") st.picked = []; else if (k === "all") st.picked = [...st.walls];
    else if (k === "inner") { st.picked = st.walls.filter((w) => !onOutside(w)); if (!st.picked.length) toast("No walls inside the building on this floor."); }
    else if (k.startsWith("kind:")) { st.wallKind = k.slice(5) || null; st.picked = []; }
    else if (k.startsWith("is:")) { undoPoint(); st.picked.forEach((w) => { w[4] = k.slice(3); }); }
    draw(); side(); return true;
  }
  function dropPicked() { st.walls = st.walls.filter((w) => !st.picked.includes(w)); st.picked = []; }
  // is it part of the building's outside wall? (both ends on the same side of the outline, or - with none - at the plan's edge)
  function onOutside(w) {
    let R = st.outline;
    if (!R) { const x = st.walls.flatMap((q) => [q[0], q[2]]), y = st.walls.flatMap((q) => [q[1], q[3]]), a = Math.min(...x), b = Math.max(...x), c = Math.min(...y), d = Math.max(...y); R = [[a, c], [b, c], [b, d], [a, d]]; }
    return R.some((p, i) => { const q = R[(i + 1) % R.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1, u = [(q[0] - p[0]) / len, (q[1] - p[1]) / len];
      return [[w[0], w[1]], [w[2], w[3]]].every(([x, y]) => { const g = (x - p[0]) * u[0] + (y - p[1]) * u[1]; return Math.abs((y - p[1]) * u[0] - (x - p[0]) * u[1]) < 20 && g > -20 && g < len + 20; }); });
  }
  function wallDown(e, p, t, base) {
    const s = st.scan, pan = () => { st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; };
    if (s) {
      if (!s.measure || s.measure.length > 1) return pan();
      const d = draftWalls(); s.measure.push([(p.x - d.x) / s.k, (p.y - d.y) / s.k]); draw(); side();
      const i = st.side.querySelector('[data-fpf="scanm"]'); if (i) { e.preventDefault(); i.focus(); i.select(); }
      return;
    }
    if (t.dataset.wend != null) { undoPoint(); st.drag = { ...base, kind: "wend", k: +t.dataset.wend }; st.svg.setPointerCapture(e.pointerId); return; }
    if (st.wallKind) { const a = wallEnd(p); st.newWall = [...a, ...a, st.wallKind]; st.drag = { ...base, kind: "wnew" }; st.svg.setPointerCapture(e.pointerId); return; }
    const hit = t.dataset.wall != null ? st.walls[+t.dataset.wall] : null;
    if (e.shiftKey) {
      if (hit) st.picked = st.picked.includes(hit) ? st.picked.filter((w) => w !== hit) : st.picked.concat([hit]);
      st.lasso = [p.x, p.y, p.x, p.y]; st.drag = { ...base, kind: "lasso" }; st.svg.setPointerCapture(e.pointerId); draw(); return side();
    }
    st.picked = hit ? [hit] : []; pan(); draw(); side();
  }

  // ---- open / close ------------------------------------------------------------------------------------------------
  // opts: { host, side, bldg {id, name, width_cm, depth_cm, outline}, floor, floorLabel, extent {w, d},
  //         rooms [{id, name, cx, cy, w, d, turn, measured, minW, minD, racks: [{x1, y1, x2, y2, name}] (room coords)}],
  //         ghosts [{name, cx, cy, w, d, turn}], ghostLabel, onClose(saved) }
  function open(opts) {
    st = { ...opts, rooms: opts.rooms.map((r, i) => ({ ...r, key: "r" + (r.id || "n" + i) })), outline: opts.bldg.outline ? opts.bldg.outline.map((p) => [...p]) : null,
      outlineChanged: false, sel: null, selPt: null, selDoor: null, tool: "move", draw: null, drawPts: null, newN: 0, dirty: false, view: null, drag: null,
      walls: (opts.walls || []).map((w) => [...w]), wallsChanged: false, wallsUndo: [], picked: [], lasso: null, wallKind: null, newWall: null, scan: null, img: null, showImg: true,
      ents: (opts.bldg.entrances || []).map((e) => ({ ...e })), entsChanged: false };
    st.gear = Fixtures.tool(st, { draw, side, snap, wall: gearWall });
    for (const r of st.rooms) { r.doors = r.doors ? r.doors.map((d) => ({ ...d })) : defaultDoors(r); fitDoors(r); }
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
    if (ring() && !st.drawPts) st.ents.forEach((e, i) => { if (e.edge < ring().length) drawEntrance(S, e, i, px, st.selDoor?.ent === i); });

    drawPicture(S);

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
      for (const k of r.racks || []) svg("rect", { x: k.x1, y: k.y1, width: k.x2 - k.x1, height: k.y2 - k.y1, class: "fp-rack" }, g);
      const t = svg("text", { x: r.cx, y: r.cy - px(2), class: "fp-name", "font-size": px(13), "data-room": r.key }, S); t.textContent = r.name;
      const f = fpOf(r);
      if (f.w * s > 60 && f.d * s > 34) svg("text", { x: r.cx, y: r.cy + px(13), class: "fp-size", "font-size": px(10.5), "data-room": r.key }, S).textContent = fmtLen(r.w) + " × " + fmtLen(r.d);
    }
    drawWallLines(S, px);
    // doors last, so each opens through its neighbour's wall too
    const through = sharedDoors(st.rooms.map((r) => ({ ...r, id: r.key })));
    const onRoom = (r) => svg("g", { transform: `translate(${r.cx} ${r.cy}) rotate(${r.turn}) translate(${-r.w / 2} ${-r.d / 2})`, class: "fp-doors" }, S);
    for (const r of st.rooms) {
      const g = onRoom(r);
      through[r.key].forEach((d) => { const w = WALL[d.wall](r), a = d.at - d.width / 2, b = d.at + d.width / 2;
        svg("path", { d: `M ${w.o[0] + w.u[0] * a} ${w.o[1] + w.u[1] * a} L ${w.o[0] + w.u[0] * b} ${w.o[1] + w.u[1] * b}`, class: "fp-door", "stroke-width": px(5) }, g); });
    }
    for (const r of st.rooms) { const g = onRoom(r); r.doors.forEach((d, i) => drawDoor(g, r, d, i, px, st.selDoor?.room === r.key && st.selDoor.i === i)); }
    st.gear.draw(S, px);
    // the picked room's handles: corners and edge midpoints of its footprint
    const sr = st.tool === "move" && selRoom();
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
    st.hint.textContent = t === "walls" ? (st.scan ? (st.scan.measure ? "Click the two ends of something whose length you know" : "Blue: walls · orange: doors · light blue: windows · drag to pan · scroll to zoom")
        : st.wallKind ? "Drag from one end to the other · Esc to stop · Ctrl+Z to undo" : "Click a wall to change it · Shift+click or Shift+drag for several · pull its ends · Delete removes · Ctrl+Z to undo")
      : t === "gear" ? "Pick equipment, then click where it goes · drag to move it · R turns it 15° · Delete removes it"
      : t === "doors" ? "Click a room's wall to add a door, or the building's outside wall for an entrance · drag a door along the wall · Delete removes it"
      : t === "room" ? (st.walls.length ? "Click inside a closed space to make it a room, or drag out a rectangle · Esc to stop" : "Drag out a rectangle to draw a room · Esc to stop")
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
    [["move", "Move & resize"], ["walls", "Walls"], ["room", "Draw room"], ["doors", "Doors"], ["gear", "Equipment"], ["outline", "Building outline"]].forEach(([v, t]) => {
      const b = el("button", st.tool === v ? "on" : null, t); b.type = "button"; b.dataset.fptool = v; tools.appendChild(b);
    });
    hd.appendChild(tools);
    const clash = clashes(), out = st.rooms.filter(outside);
    const acts = el("div", "l3-acts");
    const save = el("button", "btn tiny primary", "Save plan"); save.type = "button"; save.dataset.fpsave = "1"; save.disabled = !!clash.size || !!out.length || !!st.drawPts || !!st.scan || !!st.busy;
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

    if (st.tool === "walls") wallSide(S);
    if (st.tool === "doors") {
      const box = el("div", "l3-detail fp-card"), sd = selDoor(), se = selEnt();
      if (sd) {
        box.appendChild(el("h3", null, "Door · " + sd.r.name));
        box.appendChild(el("p", "muted small", "On the " + WALL_NAME[sd.d.wall] + " wall, " + fmtLen(sd.d.at - sd.d.width / 2) + " from its " + (sd.d.wall === "left" || sd.d.wall === "right" ? "back" : "left") + " end."));
        box.appendChild(fieldRow("Width", lenInput("dw", sd.d.width)));
        const sw = el("div", "seg-toggle");
        [["in", "Opens in"], ["out", "Opens out"], ["none", "No swing"]].forEach(([v, t]) => { const b = el("button", sd.d.swing === v ? "on" : null, t); b.type = "button"; b.dataset.fpswing = v; sw.appendChild(b); });
        box.appendChild(sw);
      } else if (se) {
        box.appendChild(el("h3", null, "Building entrance"));
        box.appendChild(fieldRow("Width", lenInput("ew", se.width)));
      } else box.appendChild(el("p", "muted small", "Click a room's wall to add a door there, or the building's outside wall for an entrance. Click a door to change it; drag it along the wall (or round the corner) to move it."));
      if (sd || se) { const a = el("div", "l3-acts"), b = el("button", "btn tiny", "Remove"); b.type = "button"; b.dataset.fpdeldoor = "1"; a.appendChild(b); box.appendChild(a); }
      if (!ring()) box.appendChild(el("p", "muted small", "Give the building a size (Edit building) or draw its outline to add entrances."));
      S.appendChild(box);
    }
    if (st.tool === "gear") return st.gear.side(S);
    const r = st.tool === "move" && selRoom();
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
    const k = inp.dataset.fpf;
    if (k === "wallh") {
      const empty = !inp.value.trim(), v = empty ? null : parseLen(inp.value);
      if (!empty && (v == null || Number.isNaN(v) || v < 50 || v > 2000)) { toast("A wall is between " + fmtLen(50) + " and " + fmtLen(2000) + " high - try " + (lenUnits() === "imperial" ? "9'" : "2.7 m") + "."); return side(); }
      undoPoint(); st.picked.forEach((w) => { w.length = 5; if (!empty) w.push(v); }); draw(); return side();
    }
    if (k === "scanw" || k === "scanm") {
      const v = parseLen(inp.value), s = st.scan; if (!s) return;
      if (v == null || Number.isNaN(v) || v < 10) { toast("That isn't a length I can read - try " + (lenUnits() === "imperial" ? "64'" : "19.5 m") + "."); return side(); }
      const [a, b] = spanOf(s), m = s.measure, px = k === "scanw" ? b - a : Math.hypot(m[1][0] - m[0][0], m[1][1] - m[0][1]);
      if (px < 2) { toast("Those two points are the same spot - measure again."); s.measure = []; } else { s.k = v / px; s.from = null; s.measure = null; }
      fit(); draw(); return side();
    }
    if (k === "dw" || k === "ew") {
      const v = parseLen(inp.value), sd = selDoor(), se = selEnt();
      if (v == null || Number.isNaN(v) || v < 40) { toast("A door is at least 40 cm (16 in) wide."); return side(); }
      if (sd) { sd.d.width = v; fitDoors(sd.r); sd.r.doorsChanged = true; } else if (se) { se.width = Math.min(v, edgeOf(se.edge).len); st.entsChanged = true; }
      st.dirty = true; draw(); return side();
    }
    const r = selRoom(); if (!r) return;
    if (k === "name") { r.name = inp.value.trim() || r.name; st.dirty = true; draw(); return side(); }
    const held = Fixtures.hold(st.gear.list, r, 5), v = parseLen(inp.value);
    if (v == null || Number.isNaN(v) || v < 0) { toast("That isn't a length I can read - try " + (lenUnits() === "imperial" ? `12' 6"` : "3.5 m") + "."); return side(); }
    const bb = boxOf(r);
    if (k === "w" || k === "d") { r[k] = Math.max(MIN, v); r.sized = true; const f = fpOf(r); r.cx = bb.x1 + f.w / 2; r.cy = bb.y1 + f.d / 2; }
    else if (k === "x") r.cx = v + (bb.x2 - bb.x1) / 2;
    else r.cy = v + (bb.y2 - bb.y1) / 2;
    keepIn(r); if (k === "x" || k === "y") Fixtures.carry(held, r);
    st.dirty = true; draw(); side();
  }

  // ---- input ---------------------------------------------------------------------------------------------------------
  function removeDoor() {
    const sd = selDoor();
    if (sd) { sd.r.doors.splice(st.selDoor.i, 1); sd.r.doorsChanged = true; }
    else if (selEnt()) { st.ents.splice(st.selDoor.ent, 1); st.entsChanged = true; }
    else return;
    st.selDoor = null; st.dirty = true; draw(); side();
  }
  function setTool(t) {
    if (st.busy) return;
    if (st.scan && t !== "walls") { toast("Pick Use these walls or Discard first."); return; }
    st.picked = []; st.newWall = null; st.wallKind = null;
    st.tool = t; st.draw = null; st.drawPts = null; st.hover = null; st.selPt = null; st.selDoor = null;
    if (t === "outline" && !st.outline && !(st.bldg.width_cm && st.bldg.depth_cm)) st.drawPts = [];
    draw(); side();
  }
  function finishOutline() {
    const P = st.drawPts;
    if (!P || P.length < 3) { toast("An outline needs at least three corners."); return; }
    st.outline = P; st.outlineChanged = true; st.dirty = true; st.drawPts = null; st.hover = null;
    if (st.ents.length) { st.ents = []; st.entsChanged = true; toast("The building's entrances were removed with the old outline - add them again under Doors."); }
    draw(); side();
  }
  function turn(dir) {
    const r = selRoom(); if (!r) return;
    const held = Fixtures.hold(st.gear.list, r, 5);
    r.turn = ((r.turn + dir * 90) % 360 + 360) % 360; keepIn(r); Fixtures.carry(held, r); st.dirty = true; draw(); side();
  }
  function nudge(dx, dy) {
    const r = selRoom(); if (!r) return;
    const held = Fixtures.hold(st.gear.list, r, 5);
    r.cx += dx; r.cy += dy; keepIn(r); Fixtures.carry(held, r); st.dirty = true; draw(); side();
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
      if (st.gear.click(t) || wallClick(t)) return;
      if (t.dataset.fptool) return setTool(t.dataset.fptool);
      if (t.dataset.fpsave) return save();
      if (t.dataset.fpcancel) return cancel();
      if (t.dataset.fprot) return turn(+t.dataset.fprot);
      if (t.dataset.fpswing) { const sd = selDoor(); if (sd) { sd.d.swing = t.dataset.fpswing; sd.r.doorsChanged = true; st.dirty = true; draw(); side(); } return; }
      if (t.dataset.fpdeldoor) return removeDoor();
      if (t.dataset.fpdel) { st.rooms = st.rooms.filter((r) => r.key !== st.sel); st.sel = null; draw(); return side(); }
      if (t.dataset.fppick) { st.sel = t.dataset.fppick; if (st.scan) return; if (st.tool === "outline" || st.tool === "walls") st.tool = "move"; draw(); return side(); }
      const o = t.dataset.fpo;
      if (o === "draw") { st.drawPts = []; st.selPt = null; }
      else if (o === "stop") { st.drawPts = null; st.hover = null; }
      else if (o === "rect") { const b = st.bldg; st.outline = [[0, 0], [b.width_cm, 0], [b.width_cm, b.depth_cm], [0, b.depth_cm]]; st.outlineChanged = true; st.dirty = true; }
      else if (o === "clear") { if (!confirm("Go back to a plain rectangle? The building keeps its overall width and length.")) return; st.outline = null; st.outlineChanged = true; st.dirty = true; st.selPt = null; }
      if (o) { draw(); side(); }
    };
    sideEl.onchange = (e) => {
      const w = e.target.dataset.fpwallset;
      if (st && w === "file") { loadPicture(e.target.files[0]); return; }
      if (st && w === "outline") { st.scan.outline = e.target.checked; fit(); draw(); return side(); }
      if (st && !st.gear.change(e.target) && e.target.dataset.fpf) typed(e.target);
    };

    S.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      const p = toPlan(e.clientX, e.clientY), t = e.target;
      const base = { sx: e.clientX, sy: e.clientY, px: p.x, py: p.y, id: e.pointerId, moved: false };
      if (st.tool === "gear") {
        if (st.gear.down(e, p)) { S.setPointerCapture(e.pointerId); return; }
        st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; return;
      }
      if (st.tool === "walls") return wallDown(e, p, t, base);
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
          const mid = [snap((a[0] + b[0]) / 2), snap((a[1] + b[1]) / 2)], len1 = Math.hypot(mid[0] - a[0], mid[1] - a[1]);
          st.ents.forEach((en) => { if (en.edge > i) en.edge++; else if (en.edge === i && en.at > len1) { en.edge++; en.at -= len1; } });   // entrances keep their place
          st.outline.splice(i + 1, 0, mid);
          st.selPt = i + 1; st.outlineChanged = true; st.dirty = true;
          st.drag = { ...base, kind: "pt", i: i + 1 }; S.setPointerCapture(e.pointerId); draw(); return side();
        }
        if (t.dataset.pt != null) { st.selPt = +t.dataset.pt; st.drag = { ...base, kind: "pt", i: +t.dataset.pt }; S.setPointerCapture(e.pointerId); draw(); return side(); }
        st.selPt = null; st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; draw(); return side();
      }
      if (st.tool === "doors") {
        const tol = 12 / st.view.s;
        if (t.dataset.door) { const [rk, i] = t.dataset.door.split(":"); st.selDoor = { room: rk, i: +i }; st.drag = { ...base, kind: "door" }; S.setPointerCapture(e.pointerId); draw(); return side(); }
        if (t.dataset.ent != null) { st.selDoor = { ent: +t.dataset.ent }; st.drag = { ...base, kind: "ent" }; S.setPointerCapture(e.pointerId); draw(); return side(); }
        let hit = null;
        for (const r of st.rooms) { const w = nearestWall(r, p, tol); if (w && (!hit || w.off < hit.w.off)) hit = { r, w }; }
        if (hit) {   // a new door where the wall was clicked
          const r = hit.r, wd = Math.min(doorW(), WALL[hit.w.wall](r).len);
          r.doors.push({ wall: hit.w.wall, at: snap(hit.w.at), width: wd, swing: "in" }); fitDoors(r); r.doorsChanged = true;
          st.selDoor = { room: r.key, i: r.doors.length - 1 }; st.dirty = true; st.drag = { ...base, kind: "door" }; S.setPointerCapture(e.pointerId); draw(); return side();
        }
        const ed = nearestEdge(p, tol);
        if (ed) {
          const L = edgeOf(ed.edge).len, wd = Math.min(lenUnits() === "imperial" ? 182.88 : 180, L);
          st.ents.push({ edge: ed.edge, at: Math.min(Math.max(snap(ed.at), wd / 2), L - wd / 2), width: wd }); st.entsChanged = true;
          st.selDoor = { ent: st.ents.length - 1 }; st.dirty = true; st.drag = { ...base, kind: "ent" }; S.setPointerCapture(e.pointerId); draw(); return side();
        }
        st.selDoor = null; st.drag = { ...base, kind: "pan", vx: st.view.x, vy: st.view.y }; draw(); return side();
      }
      if (t.dataset.h) {   // resize from a handle
        const r = selRoom(), bb = boxOf(r);
        st.drag = { ...base, kind: "size", h: t.dataset.h, bb };
        S.setPointerCapture(e.pointerId); return;
      }
      const rk = t.closest("[data-room]")?.dataset.room;
      if (rk && st.tool === "move") {
        st.sel = rk; const r = selRoom();
        st.drag = { ...base, kind: "move", cx: r.cx, cy: r.cy, held: Fixtures.hold(st.gear.list, r, 5) };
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
      if (st.tool === "gear" && st.gear.move(e, p)) return;
      const d = st.drag; if (!d) return;
      if (!d.moved && Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 3) return;
      d.moved = true;
      const dx = p.x - d.px, dy = p.y - d.py;
      if (d.kind === "pan") { st.view.x = d.vx - (e.clientX - d.sx) / st.view.s; st.view.y = d.vy - (e.clientY - d.sy) / st.view.s; return draw(); }
      if (d.kind === "draw") { const to = (v, i) => { const s = stick([v], i); return s == null ? snap(v) : v + s; }; st.draw.x1 = Math.max(0, to(p.x, "x")); st.draw.y1 = Math.max(0, to(p.y, "y")); return draw(); }
      if (d.kind === "wnew") { const n = st.newWall; [n[2], n[3]] = wallEnd(p, n); return draw(); }
      if (d.kind === "lasso") { st.lasso[2] = p.x; st.lasso[3] = p.y; return draw(); }
      if (d.kind === "wend") { const w = st.picked[0]; if (!w) return; const o = d.k ? [w[0], w[1]] : [w[2], w[3]]; [w[d.k], w[d.k + 1]] = wallEnd(p, o, w); return draw(); }
      if (d.kind === "door") {   // slide along the wall, or round the corner onto the room's nearest wall
        const sd = selDoor(); if (!sd) return;
        const q = toLocal(sd.r, p), dist = { back: Math.abs(q.y), front: Math.abs(q.y - sd.r.d), left: Math.abs(q.x), right: Math.abs(q.x - sd.r.w) };
        const w = Object.keys(dist).reduce((a, b) => (dist[b] < dist[a] ? b : a)), g = WALL[w](sd.r);
        sd.d.wall = w; sd.d.width = Math.min(sd.d.width, g.len);
        sd.d.at = Math.min(Math.max(snap((q.x - g.o[0]) * g.u[0] + (q.y - g.o[1]) * g.u[1]), sd.d.width / 2), g.len - sd.d.width / 2);
        sd.r.doorsChanged = true; st.dirty = true; return draw();
      }
      if (d.kind === "ent") {
        const en = selEnt(); if (!en) return;
        const ed = nearestEdge(p, 1e9) || { edge: en.edge, at: en.at }, L = edgeOf(ed.edge).len;
        en.edge = ed.edge; en.width = Math.min(en.width, L); en.at = Math.min(Math.max(snap(ed.at), en.width / 2), L - en.width / 2);
        st.entsChanged = true; st.dirty = true; return draw();
      }
      if (d.kind === "pt") {
        st.outline[d.i] = [Math.max(0, snap(p.x)), Math.max(0, snap(p.y))]; st.outlineChanged = true; st.dirty = true;
        st.ents.forEach((en) => { const L = edgeOf(en.edge).len; en.width = Math.min(en.width, L); en.at = Math.min(Math.max(en.at, en.width / 2), L - en.width / 2); st.entsChanged = true; });
        return draw();
      }
      const r = selRoom(); if (!r) return;
      st.dirty = true;
      if (d.kind === "move") {   // snap the room's back-left corner to the grid
        const f = fpOf(r);
        r.cx = snap(d.cx + dx - f.w / 2) + f.w / 2; r.cy = snap(d.cy + dy - f.d / 2) + f.d / 2;
        const x = d.cx + dx, y = d.cy + dy, sx = stick([x - f.w / 2, x + f.w / 2], "x", r), sy = stick([y - f.d / 2, y + f.d / 2], "y", r);   // wall to wall with the next room
        if (sx != null) r.cx = x + sx;
        if (sy != null) r.cy = y + sy;
        keepIn(r); Fixtures.carry(d.held, r);
      } else {
        let { x1, y1, x2, y2 } = d.bb; const h = d.h, to = (v, axis) => { const s = stick([v], axis, r); return s == null ? snap(v) : v + s; };
        if (h.includes("w")) x1 = Math.min(to(x1 + dx, "x"), x2 - MIN); if (h.includes("e")) x2 = Math.max(to(x2 + dx, "x"), x1 + MIN);
        if (h.includes("n")) y1 = Math.min(to(y1 + dy, "y"), y2 - MIN); if (h.includes("s")) y2 = Math.max(to(y2 + dy, "y"), y1 + MIN);
        setFp(r, Math.max(0, x1), Math.max(0, y1), x2, y2); r.sized = true; fitDoors(r);
        // not smaller than its racks need (the room's own axes)
        const minW = Math.max(MIN, r.minW || 0), minD = Math.max(MIN, r.minD || 0);
        if (r.w < minW || r.d < minD) { r.w = Math.max(r.w, minW); r.d = Math.max(r.d, minD); }
      }
      draw();
    });
    S.addEventListener("pointerup", () => {
      if (!st) return;
      if (st.gear.up()) return side();
      const d = st.drag; st.drag = null;
      if (!d) return;
      if (d.kind === "lasso") {
        const [a, b, c, e] = st.lasso, x1 = Math.min(a, c), x2 = Math.max(a, c), y1 = Math.min(b, e), y2 = Math.max(b, e), m = 5; st.lasso = null;
        if (d.moved) st.picked = [...new Set(st.picked.concat(st.walls.filter((w) => [w[0], w[2]].every((v) => v >= x1 - m && v <= x2 + m) && [w[1], w[3]].every((v) => v >= y1 - m && v <= y2 + m))))];
        draw(); return side();
      }
      if (d.kind === "wnew") {
        const n = st.newWall; st.newWall = null;
        if (lenW(n) >= 10) { undoPoint(); st.picked = [putIn(n)]; }
        draw(); return side();
      }
      if (d.kind === "draw") {
        const a = st.draw; st.draw = null;
        if (!d.moved && roomFrom({ x: d.px, y: d.py })) return;
        const x1 = Math.min(a.x0, a.x1), y1 = Math.min(a.y0, a.y1), w = Math.abs(a.x1 - a.x0), h = Math.abs(a.y1 - a.y0);
        if (w >= MIN && h >= MIN) {
          const r = newRoom(x1, y1, w, h); r.doors = defaultDoors(r); added(r);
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
        if (st.tool === "gear" && st.gear.key(e)) { e.stopImmediatePropagation(); return; }
        if (e.key === "Escape") {
          e.stopImmediatePropagation();
          if (st.scan) { st.scan.measure = null; } else if (st.newWall) { st.newWall = null; st.drag = null; } else if (st.tool === "walls" && (st.wallKind || st.picked.length)) { st.wallKind = null; st.picked = []; }
          else if (st.drawPts) { st.drawPts = null; st.hover = null; } else if (st.selDoor) st.selDoor = null; else if (st.tool !== "move") st.tool = "move"; else st.sel = null;
          draw(); side(); return;
        }
        if (st.tool === "walls" && !st.scan) {
          if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") { e.preventDefault(); return undoWalls(); }
          if ((e.key === "Delete" || e.key === "Backspace") && st.picked.length) { e.preventDefault(); undoPoint(); dropPicked(); draw(); return side(); }
        }
        if (e.key === "Enter" && st.drawPts) { e.preventDefault(); return finishOutline(); }
        if ((e.key === "Delete" || e.key === "Backspace") && st.tool === "outline" && st.selPt != null && st.outline) {
          e.preventDefault();
          if (st.outline.length <= 3) { toast("An outline needs at least three corners."); return; }
          const k = st.selPt, n = st.outline.length, before = st.ents.length;   // entrances on the two sides that meet there go
          st.ents = st.ents.filter((en) => en.edge !== k && en.edge !== (k - 1 + n) % n).map((en) => ({ ...en, edge: en.edge > k ? en.edge - 1 : en.edge }));
          if (st.ents.length !== before || st.ents.some((en) => en.edge >= n - 1)) st.ents = st.ents.filter((en) => en.edge < n - 1);
          st.entsChanged = st.entsChanged || before !== st.ents.length || before > 0;
          st.outline.splice(k, 1); st.selPt = null; st.outlineChanged = true; st.dirty = true; draw(); side(); return;
        }
        if ((e.key === "Delete" || e.key === "Backspace") && st.tool === "doors" && st.selDoor) { e.preventDefault(); return removeDoor(); }
        if ((e.key === "Delete" || e.key === "Backspace") && st.tool === "move" && selRoom() && !selRoom().id) { e.preventDefault(); st.rooms = st.rooms.filter((r) => r.key !== st.sel); st.sel = null; draw(); side(); return; }
        const n = snapStep() * (e.shiftKey ? 10 : 1);
        const mv = { ArrowLeft: [-n, 0], ArrowRight: [n, 0], ArrowUp: [0, -n], ArrowDown: [0, n] }[e.key];
        if (st.tool !== "move") return;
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
      if (!r.id || r.doorsChanged || r.sized) o.doors = r.doors.map((d) => ({ wall: d.wall, at: r1(d.at), width: r1(d.width), swing: d.swing }));
      return o;
    }) };
    if (st.outlineChanged) body.outline = st.outline || [];
    if (st.entsChanged) body.entrances = st.ents.map((e) => ({ edge: e.edge, at: r1(e.at), width: r1(e.width) }));
    if (st.wallsChanged) body.walls = st.walls.map((w) => [r1(w[0]), r1(w[1]), r1(w[2]), r1(w[3]), w[4], ...(w[5] ? [r1(w[5])] : [])]);
    Object.assign(body, st.gear.body());
    try { await post("/api/ipam/buildings/" + st.bldg.id + "/plan", body); }
    catch (e) { toast(e.message); return; }
    toast("Floor plan saved.");
    close(true);
  }

  // forget an editor whose page was left without Save or Cancel (another tab, the List view)
  function drop() { st = null; }
  return { open, isOpen, cancel, drop, sharedDoors };
})();
