"use strict";
// IPAM > Locations: the 3D view. Location > Building > Room > Rack > device, drawn with CSS 3D transforms (no
// libraries, no canvas) so every block is a real element you can click. Loaded before ipam.js and uses its globals at
// call time (el, api, post, readonly, locNav, bldgCache, roomCache, locViewToggle, lenUnits, setLenUnits, fmtLen,
// toast). CSP: no inline styles in markup - sizes, positions and colours are set through element.style from here.
//
// Rooms and racks are drawn to scale from their measurements (cm): 1 px = 1 cm in the room view. A rack is built from
// its parts - cabinet panels, open-frame posts, a 2-post relay rack, or a wall-mount box hung at its height off the floor
// - with every placed device as its own box on the rails.
window.Loc3D = (function () {
  // Device colours and depths (cm) by IPAM device-type icon
  const TYPES = {
    router: ["#e2462f", 30], switch: ["#2f7cf6", 25], ap: ["#0e9f9a", 22], gateway: ["#8b5cf6", 30],
    firewall: ["#c2185b", 30], server: ["#5b6b82", 75], storage: ["#7c5a3a", 70], ups: ["#b5650b", 60],
    camera: ["#a16207", 30], printer: ["#64748b", 45], phone: ["#0891b2", 15], other: ["#8a96a8", 25],
  };
  const tcol = (u) => (TYPES[u.icon] || TYPES.other)[0];
  // a short name for the front of an unnamed item in 3D (the full one is in the tooltip and side panel)
  const shortItem = (it) => ({ patch: (it.ports ? it.ports + "-port " : "") + (it.media === "fiber" ? "fiber PP" : "PP"), kvm: (it.ports ? it.ports + "-port " : "") + "KVM",
    console: "KVM console", cable: "Cable mgr", shelf: "Shelf", drawer: "Drawer" })[it.kind] || it.label;
  const ITEM_DEPTH = { patch: 12, blank: 1, kvm: 28, console: 62, cable: 8, shelf: 50, drawer: 45 };   // cm, front to back
  const tdep = (u) => (TYPES[u.icon] || TYPES.other)[1];
  // things on a shelf: how tall they are (cm; a shelf with less room above squashes them), and gear's depth and look
  const SHELF_H = { switch: 3.5, router: 3.5, ap: 4, gateway: 4, firewall: 4, server: 16, storage: 18, ups: 14 };
  const GEAR_3D = { modem: [4.5, 15], ont: [4, 14, "pale"], ispgw: [5, 18], miniswitch: [3, 12], ata: [3, 11], converter: [2.6, 10], recorder: [5, 24], hub: [3, 12, "pale"],
    minipc: [5, 18], strip: [4, 5, "pale"], gear: [6, 15] };
  const ORG_COLORS = ["#2f7cf6", "#0e9f9a", "#8b5cf6", "#e8611a", "#2e9d5b", "#c2185b", "#0891b2", "#a16207"];
  const LEVELS = ["All locations", "Location", "Building", "Room", "Rack"];
  const U_CM = 4.445, RAIL_W = 48;          // one rack unit; the 19" mounting width (cm)
  const FORM_NAME = { four_post: "4-post", two_post: "2-post relay rack", wall: "Wall-mount" };
  const FACE_NAME = { 0: "front wall", 90: "left wall", 180: "back wall", 270: "right wall" };

  let data = [], links = [], path = [], selDev = null, selItem = null, orgColor = {};   // links: cables between placed devices   // selItem: a patch panel / blank ... picked in the rack view
  let root, left, stage, cam, world, side, crumbsBar, legend, tip, planHost = null;
  const view = { rx: 60, rz: -30, zoom: 1, panZ: 0, px: 0, py: 0 };   // px, py: the picture slid across the screen (px)
  let fitZoom = 1, labels = [], busy = false, bound = false;
  let gear = null;      // Equipment (room view): { room, W, D, H, o: the room on its floor plan, st, T: the shared tool, els }
  let arrange = null;   // Arrange racks (room view): { room, W, D, items: {rackId: {x, y, facing}}, sel, els: {rackId: group} }
  let tallWalls = false;   // a building's walls at their real height, or cut down low to see into the rooms (kept in this browser)
  try { tallWalls = localStorage.getItem("tm.ipam.walls") === "full"; } catch { /* private window */ }
  let floorSel = {};    // building id -> the floor its view shows (null / absent = all floors, stacked)

  // ---- data helpers ------------------------------------------------------------------------------------------
  const racksOf = (x) => x.buildings ? x.buildings.flatMap(racksOf) : x.rooms ? x.rooms.flatMap(racksOf) : x.racks ? x.racks : [];
  const unitsOf = (x) => x.units ? x.units : racksOf(x).flatMap((k) => k.units);
  const downOf = (x) => unitsOf(x).filter((u) => u.status === "down").length;
  const pct = (k) => (k.size_u ? Math.round(100 * k.used_u / k.size_u) : 0);
  const heat = (p) => (p >= 85 ? "hot" : p >= 65 ? "warm" : "");
  const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
  const uAt = (u) => (u.shelf_id ? "on the shelf at " : "") + uSpan(u);
  const uSpan = (u) => "U" + u.rack_u + (u.rack_height > 1 ? "–" + (u.rack_u + u.rack_height - 1) : "");
  const key = (kind, o) => kind + ":" + o.id;
  const measured = (r) => !!(r.width_cm && r.depth_cm);
  // where each placed device is: id -> {u, k (rack), r (room)}
  function placed() {
    const at = {};
    for (const l of data) for (const b of l.buildings) for (const r of b.rooms) for (const k of r.racks) for (const u of k.units) at[u.id] = { u, k, r, l };
    return at;
  }
  const LINK_MEDIA = { copper: "Copper", fiber: "Fiber", dac: "DAC / twinax", wireless: "Wireless" };
  const linksOf = (u) => links.filter((l) => l.a === u.id || l.b === u.id);
  function linkTip(l, at) {
    const end = (id, port) => { const p = at[id]; return p ? p.u.name + (port ? " " + port : "") : "?"; };
    return [end(l.a, l.a_port) + " ↔ " + end(l.b, l.b_port),
      [LINK_MEDIA[l.media] || "Copper", l.auto ? "found by neighbour discovery" : ""].filter(Boolean).join(" · "), l.notes || ""];
  }
  function rackKind(k) {
    const f = FORM_NAME[k.form] || FORM_NAME.four_post;
    return k.form === "two_post" ? f : f + " · " + (k.enclosed ? "enclosed" : "open frame");
  }
  // A rack's physical size (cm): footprint w x d and total height (frame included)
  function rackDims(k) {
    const body = k.size_u * U_CM + 8;
    if (k.form === "two_post") return { w: 52, d: 38, h: body };
    if (k.form === "wall") return { w: 60, d: k.enclosed ? 60 : 40, h: body };
    return { w: 60, d: k.enclosed ? 107 : 100, h: body + (k.enclosed ? 4 : 0) };
  }
  const turned = (f) => f === 90 || f === 270;
  const footprint = (k, f) => { const d = rackDims(k); return turned(f) ? { w: d.d, d: d.w } : { w: d.w, d: d.d }; };
  // Floors: 1, 2 ... above ground and -1, -2 ... basements (bottom to top)
  const levelsOf = (b) => { const o = []; for (let i = b.basements || 0; i >= 1; i--) o.push(-i); for (let i = 1; i <= (b.floors || 1); i++) o.push(i); return o; };
  const multiLevel = (b) => (b.floors || 1) > 1 || (b.basements || 0) > 0;
  const floorName = (b, n) => (n > 0 ? "Floor " + n : (b.basements || 0) <= 1 && n === -1 ? "Basement" : "Basement " + -n);
  const floorOf = (r) => r.floor || 1;
  const shownFloor = (b) => (multiLevel(b) ? (floorSel[b.id] ?? null) : 1);   // null: all floors
  // Doors: a room's own [{wall, at, width, swing}] (floorplan.js), or one door in the middle of its front wall
  const doorsOf = (r, W) => r.doors || [{ wall: "front", at: W / 2, width: Math.min(90, W * 0.5), swing: "in" }];
  // the solid stretches [from, to] of a wall `len` long, with gaps for the doors in it
  function wallRuns(len, gaps) {
    const g = gaps.map((d) => [Math.max(0, d.at - d.width / 2), Math.min(len, d.at + d.width / 2)]).sort((a, b) => a[0] - b[0]), out = [];
    let t = 0;
    for (const [a, b] of g) { if (a > t + 0.5) out.push([t, a]); t = Math.max(t, b); }
    if (len > t + 0.5) out.push([t, len]);
    return out;
  }
  function inPoly(x, y, pts) {
    let inside = false;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
      const [xi, yi] = pts[i], [xj, yj] = pts[j];
      if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) inside = !inside;
    }
    return inside;
  }
  // the building's outside wall as a ring of corners (cm): its outline, or its rectangle when measured
  const ringOf = (b) => b.outline || (b.width_cm && b.depth_cm ? [[0, 0], [b.width_cm, 0], [b.width_cm, b.depth_cm], [0, b.depth_cm]] : null);

  // ---- tiny CSS-3D scene kit. World axes: x right, y toward the viewer, z up ----------------------------------
  function face(cls, w, h, tf) {
    const f = el("div", "l3-face " + cls); f.style.width = w + "px"; f.style.height = h + "px"; f.style.transform = tf; return f;
  }
  // a box; `go` makes it clickable (drill in), `hid` links it to its side-panel row, `tip` is [title, line, ...]
  function box({ x, y, z = 0, w, d, h, cls = "", color, go, hid, tip: tp, sides = "tflrb", parent }) {
    const b = el("div", "l3-box " + cls + (go ? " go" : ""));
    b.style.transform = `translate3d(${x}px,${y}px,${z}px)`;
    if (color) b.style.setProperty("--c", color);
    const f = {};
    if (sides.includes("t")) b.appendChild(f.top = face("top", w, d, `translateZ(${h}px)`));
    if (sides.includes("f")) b.appendChild(f.front = face("front", w, h, `translate3d(0,${d}px,${h}px) rotateX(-90deg)`));
    if (sides.includes("b")) b.appendChild(f.back = face("back", w, h, `translate3d(${w}px,0,${h}px) rotateX(-90deg) rotateY(180deg)`));
    if (sides.includes("r")) b.appendChild(f.right = face("right", d, h, `translate3d(${w}px,${d}px,${h}px) rotateZ(-90deg) rotateX(-90deg)`));
    if (sides.includes("l")) b.appendChild(f.left = face("left", d, h, `translate3d(0,0,${h}px) rotateZ(90deg) rotateX(-90deg)`));
    if (go) b.dataset.go3 = go;
    if (hid) b.dataset.hid = hid;
    if (tp) b._tip = tp;
    (parent || world).appendChild(b); b.faces = f; return b;
  }
  // a group positioned by its centre (x, y), height z, turned by `rot` degrees about the vertical; children use local
  // coordinates from the group's back-left corner (w x d)
  function group(x, y, z, rot, w, d) { const g = el("div", "l3-grp"); placeGroup(g, x, y, z, rot, w, d); world.appendChild(g); return g; }
  function placeGroup(g, x, y, z, rot, w, d) { g.style.transform = `translate3d(${x}px,${y}px,${z}px) rotateZ(${rot}deg) translate3d(${-w / 2}px,${-d / 2}px,0)`; }
  function ground(x, y, w, d, cls = "") {
    const g = el("div", "l3-ground " + cls); g.style.width = w + "px"; g.style.height = d + "px";
    g.style.transform = `translate3d(${x}px,${y}px,0)`; world.appendChild(g); return g;
  }
  // a label that always faces the camera; `sub` is a list of strings or [text, "bad"|"warn"|"good"] parts
  function label(x, y, z, title, sub, hid, cls) {
    const l = el("div", "l3-lab" + (cls ? " " + cls : "")), card = el("div");
    card.appendChild(el("b", null, title));
    if (sub && sub.length) {
      const s = el("span");
      sub.forEach((p, i) => {
        if (i) s.appendChild(document.createTextNode(" · "));
        if (Array.isArray(p)) s.appendChild(el("span", "l3-st " + p[1], p[0])); else s.appendChild(document.createTextNode(p));
      });
      card.appendChild(s);
    }
    l.appendChild(card); l.pos = [x, y, z]; if (hid) l.dataset.hid = hid;
    world.appendChild(l); labels.push(l); return l;
  }
  function statusPart(x) {
    const down = downOf(x);
    return down ? [down + " down", "bad"] : unitsOf(x).some((u) => u.status === "up") ? ["all up", "good"] : null;
  }
  function applyCam() {
    const s = view.zoom * fitZoom;
    const w = stage.clientWidth / 2 * Math.max(1, view.zoom), h = stage.clientHeight / 2 * Math.max(1, view.zoom);   // never slid right out of sight
    view.px = Math.max(-w, Math.min(w, view.px)); view.py = Math.max(-h, Math.min(h, view.py));
    cam.style.transform = `translate(${view.px}px,${view.py}px) scale(${s}) rotateX(${view.rx}deg) rotateZ(${view.rz}deg) translateZ(${-view.panZ}px)`;
    for (const l of labels) l.style.transform = `translate3d(${l.pos[0]}px,${l.pos[1]}px,${l.pos[2]}px) rotateZ(${-view.rz}deg) rotateX(${-view.rx}deg) scale(${1 / s})`;
  }
  // Zoom by k keeping what's at (x, y) on the screen where it is; no point given: the middle of the view
  function zoomAt(k, x, y) {
    const r = stage.getBoundingClientRect(), z = Math.max(0.4, Math.min(8, view.zoom * k)), f = z / view.zoom;
    const cx = (x ?? r.left + r.width / 2) - r.left - cam.offsetLeft, cy = (y ?? r.top + r.height / 2) - r.top - cam.offsetTop;
    view.px = cx - (cx - view.px) * f; view.py = cy - (cy - view.py) * f; view.zoom = z; applyCam();
  }
  function slide(dx, dy) { view.px += dx; view.py += dy; applyCam(); }
  function props(k) {   // a device's or panel's properties (someone who can't edit has them on the card already)
    const [kind, id] = k.split(":"); if (!readonly && path[3]) openProps(kind, +id, path[3].id);
  }
  function showPicked() {   // zoomed in, and the thing picked in the list is elsewhere: bring it to the middle
    const b = view.zoom > 1.15 && world.querySelector(".l3-box.sel .l3-face.front"); if (!b) return;
    cam.classList.add("dragging"); const q = b.getBoundingClientRect(), r = stage.getBoundingClientRect(); cam.classList.remove("dragging");
    slide(r.left + r.width / 2 - q.left - q.width / 2, r.top + r.height / 2 - q.top - q.height / 2);
  }
  function grid(n, cell, gap, cols) {
    cols = cols || Math.max(1, Math.ceil(Math.sqrt(n))); const rows = Math.max(1, Math.ceil(n / cols));
    const W = cols * cell[0] + (cols - 1) * gap, D = rows * cell[1] + (rows - 1) * gap;
    return { W, D, at: (i) => ({ x: -W / 2 + (i % cols) * (cell[0] + gap), y: -D / 2 + Math.floor(i / cols) * (cell[1] + gap) }) };
  }

  // ---- a rack, from its parts --------------------------------------------------------------------------------
  // Draws rack k into parent `g` (local coords: back-left corner of its footprint, front at +y) at `sc` px per cm.
  // opts: { goKey (click target for the whole rack), detail (device names, U numbers, blanking plates), fill (top bar) }
  function drawRack(k, g, sc, opts = {}) {
    const dm = rackDims(k), w = dm.w, d = dm.d, units = k.size_u * U_CM;
    const B = (x, y, z, bw, bd, bh, cls, extra = {}) => box({ x: x * sc, y: y * sc, z: z * sc, w: bw * sc, d: bd * sc, h: bh * sc, cls, parent: g,
      go: opts.goKey, hid: opts.goKey, ...extra });
    const dx0 = (w - RAIL_W) / 2;
    let z0, yF, maxDep;
    const tp = opts.tip;
    if (k.form === "two_post") {               // two uprights on feet; gear hangs from the posts' faces
      B(0, 0, 0, 8, d, 3, "frame", { tip: tp }); B(w - 8, 0, 0, 8, d, 3, "frame", { tip: tp });
      B(dx0 - 6, d / 2 - 4, 0, 6, 8, dm.h, "frame post", { tip: tp }); B(dx0 + RAIL_W, d / 2 - 4, 0, 6, 8, dm.h, "frame post", { tip: tp });
      B(dx0 - 6, d / 2 - 4, dm.h - 4, RAIL_W + 12, 8, 4, "frame", { tip: tp });
      z0 = 4; yF = d / 2 + 4; maxDep = 60;
    } else if (k.enclosed) {                   // a cabinet: plinth (floor racks), sides, back, roof, front rails
      const plinth = k.form === "wall" ? 0 : 4;
      if (plinth) B(0, 0, 0, w, d, plinth, "frame", { tip: tp });
      B(0, 0, plinth, w, d, 2, "frame", { tip: tp });
      const roof = B(0, 0, dm.h - 3, w, d, 3, "frame roof", { tip: tp });
      B(0, 0, plinth, 2, d, dm.h - plinth, "frame panel", { tip: tp }); B(w - 2, 0, plinth, 2, d, dm.h - plinth, "frame panel", { tip: tp });
      B(2, 0, plinth, w - 4, 2, dm.h - plinth, "frame panel" + (opts.detail && k.form === "four_post" ? " glass" : ""), { tip: tp });   // back door: see-through up close, so rear gear shows
      z0 = plinth + 4; yF = d - (k.form === "wall" ? 4 : 8); maxDep = yF - 4;
      B(dx0 - 3, yF, z0, 3, 2, units, "frame rail", { tip: tp }); B(dx0 + RAIL_W, yF, z0, 3, 2, units, "frame rail", { tip: tp });
      if (opts.fill) {
        const p = pct(k), fill = el("div", "fill"), bar = el("i", heat(p)); bar.style.width = p + "%"; fill.appendChild(bar); roof.faces.top.appendChild(fill);
      }
    } else if (k.form === "wall") {            // an open wall bracket: a back plate, two front rails and arms
      B(0, 0, 0, w, 2, dm.h, "frame panel", { tip: tp });
      yF = d - 4; z0 = 4; maxDep = yF - 3;
      for (const x of [dx0 - 4, dx0 + RAIL_W]) {
        B(x, yF, 0, 4, 3, dm.h, "frame post", { tip: tp });
        B(x, 2, 0, 4, d - 4, 3, "frame", { tip: tp }); B(x, 2, dm.h - 3, 4, d - 4, 3, "frame", { tip: tp });
      }
    } else {                                   // an open 4-post frame: corner posts joined top and bottom
      yF = d - 8; z0 = 4; maxDep = yF - 6;
      for (const x of [dx0 - 4, dx0 + RAIL_W]) {
        for (const y of [6, yF]) B(x, y, 0, 4, 4, dm.h, "frame post", { tip: tp });
        B(x, 6, 0, 4, yF - 2, 3, "frame", { tip: tp }); B(x, 6, dm.h - 3, 4, yF - 2, 3, "frame", { tip: tp });
      }
      for (const y of [6, yF]) { B(dx0 - 4, y, 0, RAIL_W + 8, 4, 3, "frame", { tip: tp }); B(dx0 - 4, y, dm.h - 3, RAIL_W + 8, 4, 3, "frame", { tip: tp }); }
    }
    // the devices, each on its units
    const covered = new Set();   // units taken at the front (rear gear only counts when it's full depth)
    // gear on the rear rails (4-post racks) hangs from the back, its face toward the back of the rack
    const yR = k.form === "four_post" ? 8 : null, rear = (x) => yR != null && x.rack_face === "rear";
    // Things standing on shelves, side by side: "dev:id" / "item:id" -> where (left edge, front, floor) and how big
    const spots = {};
    for (const s of (k.items || []).filter((i) => i.kind === "shelf")) {
      const on = [...k.units.map((x) => ({ x, id: "dev:" + x.id, dev: true })), ...k.items.map((x) => ({ x, id: "item:" + x.id }))].filter((q) => q.x.shelf_id === s.id).sort((a, b) => a.x.shelf_pos - b.x.shelf_pos);
      const gap = Math.max(0, RAIL_W - 2 - on.reduce((n, q) => n + (q.x.shelf_w || 20), 0)) / (on.length + 1), room = s.rack_height * U_CM - 1.2, sd = Math.min(maxDep, ITEM_DEPTH.shelf);
      let x = 1 + gap;
      for (const q of on) {
        const w = q.x.shelf_w || 20, [h, dp] = q.dev ? [SHELF_H[q.x.icon] || 4, Math.min(tdep(q.x), 24)] : GEAR_3D[q.x.kind] || GEAR_3D.gear, d = Math.min(dp, sd - 2);
        // (seen from behind, a rear shelf's left end is on the right)
        spots[q.id] = { x: rear(s) ? dx0 + RAIL_W - x - w : dx0 + x, w, d, h: Math.min(h, room), y: rear(s) ? yR + 1.2 : yF - 1.2 - d, z: z0 + (s.rack_u - 1) * U_CM + 0.9, shelf: s.id };
        x += w + gap;
      }
    }
    for (const u of k.units) {
      const at = spots["dev:" + u.id];
      if (at) {   // no rack ears: standing on a shelf
        const hk = opts.detail ? key("dev", u) : opts.goKey;
        const b = B(at.x, at.y, at.z, at.w, at.d, at.h, "dev onshelf" + (opts.detail ? " full" : "") + (u.status ? " " + u.status : "") + (rear(u) ? " rear" : ""), { color: tcol(u), go: hk, hid: hk,
          tip: [u.name, [u.type, u.model].filter(Boolean).join(" · "), [k.name + " " + uAt(u) + (rear(u) ? " (rear)" : ""), u.management_ip, u.status === "down" ? "offline" : u.status === "up" ? "online" : ""].filter(Boolean).join(" · ")] });
        const fr = rear(u) ? b.faces.back : b.faces.front;
        if (opts.detail) fr.appendChild(el("span", "nm", u.name));
        if (u.status) fr.appendChild(el("span", "pled"));
        if (opts.detail && selDev && selDev.id === u.id) b.classList.add("sel");
        continue;
      }
      if (!rear(u) || u.full_depth) for (let i = u.rack_u; i < u.rack_u + u.rack_height; i++) covered.add(i);
      const dep = Math.min(maxDep, tdep(u)), hk = opts.detail ? key("dev", u) : opts.goKey;
      const b = B(dx0, rear(u) ? yR : yF - dep, z0 + (u.rack_u - 1) * U_CM + 0.15, RAIL_W, dep, u.rack_height * U_CM - 0.3, "dev" + (opts.detail ? " full" : "") + (u.status ? " " + u.status : "") + (rear(u) ? " rear" : ""),
        { color: tcol(u), go: hk, hid: hk,
          tip: [u.name, [u.type, u.model].filter(Boolean).join(" · "), [k.name + " " + uSpan(u) + (rear(u) ? " (rear)" : ""), u.management_ip, u.status === "down" ? "offline" : u.status === "up" ? "online" : ""].filter(Boolean).join(" · ")] });
      const fr = rear(u) ? b.faces.back : b.faces.front;
      if (opts.detail) {
        fr.appendChild(el("span", "nm", u.name));
        fr.appendChild(el("span", ["router", "switch", "firewall", "gateway"].includes(u.icon) ? "ports" : ["server", "storage"].includes(u.icon) ? "bays" + (u.rack_height > 1 ? " tall" : "") : u.icon === "ups" ? "grille" : "gap"));
      }
      if (u.status) fr.appendChild(el("span", "pled"));
      if (opts.detail && selDev && selDev.id === u.id) b.classList.add("sel");
    }
    // patch panels, blanking panels, KVM, monitors, cable managers, shelves - each drawn as what it is
    for (const it of k.items || []) {
      const at = spots["item:" + it.id];
      if (at) {   // a cable modem, ONT, small switch ... on a shelf
        const hk = opts.detail ? key("item", it) : opts.goKey;
        const b = B(at.x, at.y, at.z, at.w, at.d, at.h, "item gear" + ((GEAR_3D[it.kind] || [])[2] ? " pale" : "") + (rear(it) ? " rear" : ""), { go: hk, hid: hk, tip: [it.name || it.label, [it.name ? it.label : "", uAt(it)].filter(Boolean).join(" · ")] });
        if (opts.detail && U_CM * sc >= 11) (rear(it) ? b.faces.back : b.faces.front).appendChild(el("span", "nm", it.name || it.label));
        if (opts.detail && selItem && selItem.id === it.id) b.classList.add("sel");
        continue;
      }
      if (!rear(it) || it.full_depth) for (let i = it.rack_u; i < it.rack_u + it.rack_height; i++) covered.add(i);
      const dep = Math.min(maxDep, ITEM_DEPTH[it.kind] || 10), hk = opts.detail ? key("item", it) : opts.goKey, z = z0 + (it.rack_u - 1) * U_CM;
      const tp = [it.name || it.label, [it.name ? it.label : "", uSpan(it) + (rear(it) ? " (rear)" : "")].filter(Boolean).join(" · ")];
      if (it.kind === "shelf") {   // a tray: thin floor at the bottom of its units, a lip at the front (or back, on the rear rails)
        B(dx0, rear(it) ? yR : yF - dep, z + 0.2, RAIL_W, dep, 0.6, "item shelf", { go: hk, hid: hk, tip: tp });
        B(dx0, rear(it) ? yR : yF - 1, z + 0.2, RAIL_W, 1, Object.values(spots).some((q) => q.shelf === it.id) ? 0.9 : Math.min(3, it.rack_height * U_CM - 0.4), "item shelf", { go: hk, hid: hk, tip: tp });
        continue;
      }
      const b = B(dx0 - (it.kind === "cable" ? 2 : 0), rear(it) ? yR - (it.kind === "cable" ? 6 : 0) : yF - dep, z + 0.15, RAIL_W + (it.kind === "cable" ? 4 : 0), dep + (it.kind === "cable" ? 6 : 0),
        it.rack_height * U_CM - 0.3, "item " + it.kind + (it.vented ? " vented" : "") + (it.kind === "patch" && it.ports > 24 && it.rack_height === 1 ? " dense" : ""),
        { go: hk, hid: hk, tip: tp });
      if (rear(it)) b.classList.add("rear");
      if (opts.detail && U_CM * sc * it.rack_height >= 11 && it.kind !== "blank") (rear(it) ? b.faces.back : b.faces.front).appendChild(el("span", "nm", it.name || shortItem(it)));
      if (opts.detail && selItem && selItem.id === it.id) b.classList.add("sel");
    }
    if (opts.detail) {   // cables between devices in this rack: down the right-hand side, with a stub into each device
      // Each is its own loop from one device to the next: short ones nearest the rack, and two that pass each other get
      // lanes of their own, so they never look like one trunk. Plugs on a device are spread over its height for the same reason.
      const at = placed(), inRack = links.filter((l) => at[l.a]?.k === k && at[l.b]?.k === k), away = links.filter((l) => (at[l.a]?.k === k) !== (at[l.b]?.k === k) && at[l.a] && at[l.b]);
      const base = (u) => z0 + (u.rack_u - 1) * U_CM, plug = (l, u) => {   // the height of link l's plug on device u: upward cables leave from the top half
        const height = (q) => { const o = at[q.a === u.id ? q.b : q.a]; return o.k === k ? o.u.rack_u : 1000; };
        const mine = [...inRack, ...away].filter((q) => q.a === u.id || q.b === u.id).sort((p, q) => height(p) - height(q)), on = spots["dev:" + u.id];
        if (on) return on.z + on.h * (mine.indexOf(l) + 1) / (mine.length + 1) - 0.45;
        return base(u) + u.rack_height * U_CM * (mine.indexOf(l) + 1) / (mine.length + 1) - 0.45;
      };
      const lanes = [];
      // where a cable's plug sits, left to right: at the right-hand side, or on its own little box on a shelf
      const plugX = (u) => { const on = spots["dev:" + u.id]; return on ? on.x + on.w * 0.75 : dx0 + RAIL_W - 6; };
      const mates = (l) => { const a = spots["dev:" + l.a], b = spots["dev:" + l.b]; return a && b && a.shelf === b.shelf; };
      inRack.filter(mates).forEach((l, i) => {   // neighbours on one shelf: straight across
        const za = plug(l, at[l.a].u), zb = plug(l, at[l.b].u), xa = plugX(at[l.a].u), xb = plugX(at[l.b].u), y = yF + 0.6 + (i % 4) * 0.5;
        const ex = { go: null, hid: "link:" + links.indexOf(l), tip: linkTip(l, at) }, c = "cable " + (l.media || "copper") + (l.auto ? " auto" : "");
        B(Math.min(xa, xb), y, za, Math.abs(xa - xb) + 0.9, 0.9, 0.9, c, ex);
        if (Math.abs(za - zb) > 0.1) B(xb, y, Math.min(za, zb), 0.9, 0.9, Math.abs(za - zb) + 0.9, c, ex);
      });
      const runs = inRack.filter((l) => !mates(l)).map((l) => { const za = plug(l, at[l.a].u), zb = plug(l, at[l.b].u); return { l, za, zb, lo: Math.min(za, zb), hi: Math.max(za, zb) }; }).sort((p, q) => (p.hi - p.lo) - (q.hi - q.lo));
      runs.forEach((q) => { let n = 0; while ((lanes[n] = lanes[n] || []).some(([a, b]) => a < q.hi + 0.5 && b > q.lo - 0.5)) n++; lanes[n].push([q.lo, q.hi]); q.lane = n; });
      runs.forEach(({ l, za, zb, lo, lane }) => {
        const pa = plugX(at[l.a].u), pb = plugX(at[l.b].u);
        const x = dx0 + RAIL_W - 2 + Math.min(lane, 7) * 1.6, y = yF + 0.6 + Math.min(lane, 7) * 0.5;
        const ex = { go: null, hid: "link:" + links.indexOf(l), tip: linkTip(l, at) }, c = "cable " + (l.media || "copper") + (l.auto ? " auto" : "");
        B(x, y, lo, 0.9, 0.9, Math.abs(za - zb) + 0.9, c, ex);
        B(pa, y, za, x - pa + 0.9, 0.9, 0.9, c, ex);
        B(pb, y, zb, x - pb + 0.9, 0.9, 0.9, c, ex);
      });
      // cables to other racks: from the device up the right-hand side and out through the top
      const top = z0 + units + 6;
      away.forEach((l, i) => {
        const mine = at[l.a].k === k ? at[l.a] : at[l.b], far = mine === at[l.a] ? at[l.b] : at[l.a], z = plug(l, mine.u);
        const px = plugX(mine.u), x = dx0 + RAIL_W - 2 + (Math.min(lanes.length, 8) + 1 + (i % 4)) * 1.6, y = yF + 0.6 + (i % 4) * 0.5;
        const ex = { go: null, hid: "link:" + links.indexOf(l), tip: [...linkTip(l, at), "to " + far.k.name + (far.r !== mine.r ? " (" + far.r.name + ")" : "")] };
        const c = "cable " + (l.media || "copper") + (l.auto ? " auto" : "");
        B(x, y, z, 0.9, 0.9, top - z, c, ex);
        B(px, y, z, x - px + 0.9, 0.9, 0.9, c, ex);
      });
      for (let u = 1; u <= k.size_u; u++) if (!covered.has(u)) {   // free units: an open slot, so real blanking panels stand out
        const b = B(dx0, yF - 1, z0 + (u - 1) * U_CM, RAIL_W, 1, U_CM, "dev empty", { sides: "f", go: null, hid: null,
          tip: ["U" + u + " free", readonly ? "" : "Open the elevation to place a device, patch panel or blank here"] });
        if (U_CM * sc >= 11) b.faces.front.appendChild(el("span", "nm", "U" + u));
      }
      const strip = B(dx0 - 4, yF + 0.5, z0, 4, 0.5, units, "rail-nums", { sides: "f", go: null, hid: null });   // U numbers on the left rail
      const every = U_CM * sc < 11 ? 2 : 1;
      for (let u = 1; u <= k.size_u; u += every) {
        const t = el("div", "u", String(u)); t.style.bottom = ((u - 1) * U_CM * sc) + "px"; t.style.height = (U_CM * sc) + "px"; strip.faces.front.appendChild(t);
      }
    }
    return dm;
  }

  // ---- levels -------------------------------------------------------------------------------------------------
  const bldgSize = (b) => { const n = b.rooms.length; return { w: 120 + 40 * Math.min(n, 3), d: 90 + 20 * Math.min(n, 4),
    h: Math.max(40 + 22 * Math.min(Math.max(n, 1), 4), 24 + 30 * Math.min(b.floors || 1, 6)) }; };
  function sceneLocations() {
    if (!data.length) { ground(-300, -200, 600, 400); return { rx: 58, rz: -28, span: 760, empty: "No locations yet." }; }
    const g = grid(data.length, [300, 260], 70);
    ground(-g.W / 2 - 60, -g.D / 2 - 60, g.W + 120, g.D + 120);
    data.forEach((l, i) => {
      const p = g.at(i), k = key("loc", l);
      box({ x: p.x, y: p.y, w: 300, d: 260, h: 8, color: orgColor[l.org_id] || "#8a96a8", go: k, hid: k,
        tip: [l.name, [l.org, l.address].filter(Boolean).join(" · "), plural(l.buildings.length, "building") + " · " + plural(racksOf(l).length, "rack")] });
      const n = Math.max(1, l.buildings.length), gw = 300 / Math.min(n, 4);
      l.buildings.slice(0, 4).forEach((b, j) => {
        const fp = bldgSize(b), sc = Math.min(0.55, (gw - 24) / fp.w), w = fp.w * sc, d = fp.d * sc * 1.1;
        box({ x: p.x + j * gw + (gw - w) / 2, y: p.y + 130 - d / 2, z: 8, w, d, h: fp.h * 0.9, color: "#9aa7ba", cls: "bldg", go: k, hid: k });
      });
      label(p.x + 150, p.y + 130, 60, l.name, [plural(racksOf(l).length, "rack"), statusPart(l)].filter(Boolean), k);
    });
    return { rx: 58, rz: -28, span: Math.max(g.W, g.D) + 200 };
  }
  // ---- a location's site (a campus): every building to scale, where it stands, with the grounds around it ---------
  // A building's footprint: its outline, its measured rectangle, or - not measured - its floor plan's size (rooms laid out)
  function siteFoot(b) {
    if (b.outline) return { ring: b.outline, w: Math.max(...b.outline.map((p) => p[0])), d: Math.max(...b.outline.map((p) => p[1])), sized: true };
    if (b.width_cm && b.depth_cm) return { ring: ringOf(b), w: b.width_cm, d: b.depth_cm, sized: true };
    const L = bldgLayout(b), w = Math.max(L.W, 1200), d = Math.max(L.D, 900);
    return { ring: [[0, 0], [w, 0], [w, d], [0, d]], w, d, sized: false };
  }
  // where each building stands (cm, its centre): saved on the site plan, or - not placed yet - in a row below the others
  function siteLayout(l) {
    const items = l.buildings.map((b) => ({ b, ...siteFoot(b), cx: b.site_x_cm, cy: b.site_y_cm, turn: b.site_turn || 0, placed: b.site_x_cm != null }));
    const placed = items.filter((x) => x.placed), R = (x) => Math.hypot(x.w, x.d) / 2, pts = (l.site || []).flatMap((f) => f.pts);   // below everything drawn so far
    const lefts = placed.map((p) => p.cx - R(p)).concat(pts.map((p) => p[0])), bottoms = placed.map((p) => p.cy + R(p)).concat(pts.map((p) => p[1]));
    let x = lefts.length ? Math.min(...lefts) : 0;
    const y = bottoms.length ? Math.max(...bottoms) + 2500 : 0;
    for (const it of items) if (!it.placed) { it.cx = x + it.w / 2; it.cy = y + it.d / 2; x += it.w + 1500; }
    return items;
  }
  const footOn = (it) => {   // a footprint's corners on the site
    const c = Math.cos(it.turn * Math.PI / 180), s = Math.sin(it.turn * Math.PI / 180);
    return it.ring.map(([x, y]) => { const u = x - it.w / 2, v = y - it.d / 2; return [it.cx + u * c - v * s, it.cy + u * s + v * c]; });
  };
  const KIND_NAME = { lot: "Lot", fence: "Fence", lawn: "Lawn", parking: "Car park", plaza: "Plaza", water: "Water", trees: "Trees", road: "Road", path: "Path" };
  const SITE_COLOR = { lot: "#dbe6d1", fence: "#6d7683", lawn: "#9cc58a", parking: "#8c939e", plaza: "#d9d2c3", water: "#8fbfe0", trees: "#7fae73", road: "#5b6270", path: "#cfc6b4" };
  function subgroup(parent, x, y, z, rot, w, d) { const g = el("div", "l3-grp"); placeGroup(g, x, y, z, rot, w, d); parent.appendChild(g); return g; }
  function sceneLocation(l) {
    const outside = (l.fixtures || []).filter((f) => !f.building_id);
    if (!l.buildings.length && !(l.site || []).length && !outside.length) { ground(-260, -180, 520, 360); return { rx: 60, rz: -30, span: 700, empty: "No buildings at this location yet." }; }
    const items = siteLayout(l), feats = l.site || [];
    let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    const take = ([x, y]) => { x1 = Math.min(x1, x); y1 = Math.min(y1, y); x2 = Math.max(x2, x); y2 = Math.max(y2, y); };
    items.forEach((it) => footOn(it).forEach(take)); feats.forEach((f) => f.pts.forEach(take)); outside.forEach((f) => take([f.x_cm, f.y_cm]));
    const E = Math.max(x2 - x1, y2 - y1, 2000), bs = Math.min(0.4, 1100 / E), mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    const P = ([x, y]) => [(x - mx) * bs, (y - my) * bs];   // site cm -> scene px, centred
    const m = 120, gx = (x1 - mx) * bs - m, gy = (y1 - my) * bs - m, gw = (x2 - x1) * bs + 2 * m, gd = (y2 - y1) * bs + 2 * m;
    ground(gx, gy, gw, gd, "site");
    // grounds: areas, then roads and paths over them
    const isLine = (f) => f.kind === "road" || f.kind === "path" || f.kind === "fence";
    feats.filter((f) => !isLine(f)).sort((a, b) => (b.kind === "lot") - (a.kind === "lot")).forEach((f) => {
      const Q = f.pts.map(P), fx = Math.min(...Q.map((q) => q[0])), fy = Math.min(...Q.map((q) => q[1]));
      const w = Math.max(1, Math.max(...Q.map((q) => q[0])) - fx), d = Math.max(1, Math.max(...Q.map((q) => q[1])) - fy);
      const a = box({ x: fx, y: fy, z: f.kind === "lot" ? 0.2 : 0.6, w, d, h: 0.4, color: SITE_COLOR[f.kind], cls: "site-area", sides: "t", tip: f.name ? [f.name, KIND_NAME[f.kind]] : [KIND_NAME[f.kind]] });
      a.faces.top.style.clipPath = "polygon(" + Q.map(([x, y]) => (x - fx) + "px " + (y - fy) + "px").join(",") + ")";
      if (f.kind === "lot") Q.forEach((p, i) => {   // the property line
        const q = Q[(i + 1) % Q.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]);
        box({ x: 0, y: 0, w: len, d: 2.5, h: 1, color: "#c8442d", sides: "t", parent: group((p[0] + q[0]) / 2, (p[1] + q[1]) / 2, 0.8, Math.atan2(q[1] - p[1], q[0] - p[0]) * 180 / Math.PI, len, 2.5) });
      });
      if (f.kind === "trees") {   // a few trees, on a grid inside the area
        const step = Math.max(Math.sqrt(w * d / 30), 900 * bs), loc = f.pts.map(([x, y]) => [x, y]);
        for (let ty = fy + step / 2; ty < fy + d; ty += step) for (let tx = fx + step / 2; tx < fx + w; tx += step) {
          if (!inPoly(tx / bs + mx, ty / bs + my, loc)) continue;
          const r = Math.max(4, 350 * bs);
          box({ x: tx - r / 2, y: ty - r / 2, z: 1, w: r, d: r, h: Math.max(10, 900 * bs), color: "#5f8f55", cls: "tree" });
        }
      }
      if (f.name) label(fx + w / 2, fy + d / 2, 4, f.name, [], null, "dim flat");
    });
    feats.filter(isLine).forEach((f) => {
      const fence = f.kind === "fence", Q = f.pts.map(P), wd = fence ? 1.5 : Math.max(2, (f.width || 500) * bs);
      for (let i = 0; i + 1 < Q.length; i++) {
        const a = Q[i], b = Q[i + 1], len = Math.hypot(b[0] - a[0], b[1] - a[1]) + wd;   // overlapping at the joins
        const g = group((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, f.kind === "road" ? 1.2 : 1.6, Math.atan2(b[1] - a[1], b[0] - a[0]) * 180 / Math.PI, len, wd);
        box({ x: 0, y: 0, w: len, d: wd, h: fence ? Math.max(7, 180 * bs) : 0.5, color: SITE_COLOR[f.kind], cls: "site-" + f.kind, sides: fence ? "tfb" : "t", parent: g, tip: f.name ? [f.name, KIND_NAME[f.kind]] : [KIND_NAME[f.kind]] });
      }
      if (f.name && Q.length > 1) { const k = Math.floor((Q.length - 1) / 2), a = Q[k], b = Q[k + 1]; label((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 4, f.name, [], null, "dim flat"); }
    });
    if (!feats.length) {   // a road along the front, for scale
      box({ x: gx, y: (y2 - my) * bs + m * 0.45, w: gw, d: Math.max(8, 700 * bs), h: 1, color: "#4a5363", sides: "t" });
    }
    // buildings: as tall as their floors, turned the way they stand
    items.forEach((it) => {
      const b = it.b, k = key("bldg", b), w = it.w * bs, d = it.d * bs, h = Math.max(14, (b.floors || 1) * (b.storey_cm || 350) * bs);
      const [cx, cy] = P([it.cx, it.cy]), g = group(cx, cy, 0, it.turn, w, d);
      const tp = [b.name, b.address || "", plural(b.rooms.length, "room") + " · " + plural(racksOf(b).length, "rack") + ((b.floors || 1) > 1 ? " · " + plural(b.floors, "floor") : "")].filter(Boolean);
      if (!b.outline) box({ x: 0, y: 0, w, d, h, color: "#a9b4c5", cls: "bldg", go: k, hid: k, tip: tp, parent: g });
      else {   // an odd-shaped building: its roof cut to the outline, and a wall along every side
        const roof = box({ x: 0, y: 0, z: 0, w, d, h, color: "#a9b4c5", cls: "bldg", go: k, hid: k, tip: tp, sides: "t", parent: g });
        roof.faces.top.style.clipPath = "polygon(" + b.outline.map(([x, y]) => x * bs + "px " + y * bs + "px").join(",") + ")";
        b.outline.forEach((p, i) => {
          const q = b.outline[(i + 1) % b.outline.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]) * bs;
          const sg = subgroup(g, (p[0] + q[0]) / 2 * bs, (p[1] + q[1]) / 2 * bs, 0, Math.atan2(q[1] - p[1], q[0] - p[0]) * 180 / Math.PI, len, 1);
          box({ x: 0, y: 0, w: len, d: 1, h, color: "#a9b4c5", cls: "bldg", go: k, hid: k, tip: tp, sides: "fb", parent: sg });
        });
      }
      label(cx, cy, h + 26, b.name, [b.address || "", plural(b.rooms.length, "room"), plural(racksOf(b).length, "rack"), statusPart(b)].filter(Boolean), k);
    });
    outside.forEach((f) => { const [x, y] = P([f.x_cm, f.y_cm]); drawFixture(f, x, y, 0, bs); });
    return { rx: 58, rz: -28, span: Math.max(gw, gd) + 160 };
  }

  // ---- equipment outside racks (fixtures.js): to scale, but never too small to see or click -----------------------------
  let selFix = null;
  function drawFixture(f, px, py, z, bs, turn = f.turn) {
    const picked = gear ? f.key === gear.T.sel : selFix === f.id;
    const K = Fixtures.size(f), k = key("fix", f), min = bs < 0.2 ? 7 : bs < 0.8 ? 6 : 4, w = Math.max(K.w * bs, min), d = Math.max(K.d * bs, Math.min(min, w)), h = Math.max(K.h * bs, Math.min(min, w));
    const up = f.kind === "pole" || f.kind === "light_pole" ? 0 : f.z_cm * bs, g = group(px, py, z, turn, w, d); if (gear) g.dataset.fx = f.key;
    const P = { parent: g, go: k, hid: k };
    const ex = { ...P, tip: [Fixtures.title(f), [K.label, f.name && f.model, f.device ? f.device + (f.status ? (f.status === "up" ? " - online" : " - offline") : "") : "",
      Fixtures.MOUNTS[f.mount].toLowerCase() + (f.z_cm ? ", " + fmtLen(f.z_cm) + " up" : "")].filter(Boolean).join(" · "), f.notes || ""].filter(Boolean) };
    if (f.kind === "camera") {   // roughly what it sees, on the floor
      const R = 750 * bs, v = box({ x: w / 2 - R, y: d / 2, z: 2.5, w: 2 * R, d: R, h: 0.3, sides: "t", cls: "fixview", parent: g });
      v.faces.top.style.clipPath = "polygon(50% 0, 14.6% 70.7%, 30.9% 92.4%, 50% 100%, 69.1% 92.4%, 85.4% 70.7%)";
    }
    if (up > 6 && f.mount !== "ceiling") {   // its pole, or a thin line down the wall, so you can tell where it stands
      const pole = f.mount === "pole", t = pole ? Math.max(1.5, 12 * bs) : 1;
      box({ x: w / 2 - t / 2, y: pole ? d / 2 - t / 2 : 0, z: 0, w: t, d: t, h: up, color: pole ? "#59616d" : "#a9b4c5", cls: "fixstem", parent: g });
    }
    box({ x: 0, y: 0, z: up, w, d, h, color: f.status === "down" ? "#d92d20" : K.color, cls: "fixture" + (picked ? " sel" : ""), ...ex });
    if (gear) { const m = 9; box({ x: -m, y: -2, z: Math.max(0, up - m), w: w + 2 * m, d: d + 2 + m, h: h + 2 * m, cls: "fixhit", parent: g }); }   // easier to grab
    if (f.kind === "light_pole") box({ x: -w * 0.6, y: 0, z: h, w: w * 2.2, d: d * 1.6, h: Math.max(2, 15 * bs), color: "#ffd166", ...ex });
  }
  const fixturesOn = (l, b, f) => (l.fixtures || []).filter((x) => x.building_id === b.id && (f == null || x.floor === f));
  function fixturesIn(b, r) {   // a room's equipment, in the room's own coordinates (cm from its left / back wall)
    const L = bldgLayout(b), sp = L.spots[r.id], z = L.size[r.id], o = { cx: sp.x, cy: sp.y, w: z.w, d: z.d, turn: sp.turn || 0 };
    return Fixtures.hold(fixturesOn(path[0], b, floorOf(r)), o, 2).map((q) => ({ f: q.f, x: q.x + z.w / 2, y: q.y + z.d / 2, turn: q.a }));
  }
  function fixtureList(fx, none) {   // the side panel's Equipment section, with the picked one's details on top
    const pick = fx.find((f) => f.id === selFix);
    if (pick) {
      const K = Fixtures.size(pick), c = el("div", "l3-detail"); c.appendChild(el("h3", null, Fixtures.title(pick)));
      const add = (a, v) => { if (v) { const p = el("p", "small"); p.appendChild(el("span", "muted", a + ": ")); p.appendChild(document.createTextNode(v)); c.appendChild(p); } };
      add("Kind", K.label); add("Make / model", pick.model); add("Where", Fixtures.MOUNTS[pick.mount] + (pick.z_cm ? ", " + fmtLen(pick.z_cm) + " off the floor" : ""));
      add("IPAM device", pick.device); add("IP", pick.management_ip); add("Status", pick.status === "up" ? "Online" : pick.status === "down" ? "Offline" : ""); add("Notes", pick.notes);
      if (!readonly && path.length === 3 && measured(current())) { const a = el("div", "l3-acts"); a.appendChild(actBtn("Change or move", "l3gear", pick.id)); c.appendChild(a); }
      side.appendChild(c);
    }
    side.appendChild(el("div", "l3-sect", "Equipment" + (fx.length ? " · " + fx.length : "")));
    const list = el("div", "l3-list");
    if (!fx.length) list.appendChild(el("p", "muted small l3-none", none));
    fx.forEach((f) => {
      const K = Fixtures.kindOf(f), t = Fixtures.title(f);
      const it = row(key("fix", f), f.status === "down" ? "#d92d20" : K.color, t, [t === K.label ? "" : K.label, f.name && f.model, f.status === "down" ? "offline" : ""].filter(Boolean).join(" · ") || Fixtures.MOUNTS[f.mount]);
      if (f.id === selFix) it.classList.add("sel");
      list.appendChild(it);
    });
    side.appendChild(list);
  }
  // every room's doors on a floor, with the gaps its neighbours' doors make in its walls (floorplan.js)
  function floorDoors(b, f) {
    const L = bldgLayout(b), lv = levelsOf(b), out = {};
    const all = b.rooms.filter((r) => (lv.includes(floorOf(r)) ? floorOf(r) : 1) === f).map((r) => { const s = L.spots[r.id], z = L.size[r.id]; return { id: r.id, cx: s.x, cy: s.y, w: z.w, d: z.d, turn: s.turn || 0, doors: doorsOf(r, z.w) }; });
    const more = FloorPlan.sharedDoors(all);
    all.forEach((r) => { out[r.id] = r.doors.concat(more[r.id]); });
    return out;
  }

  // The walls drawn on a floor plan (or traced from a picture): [[x1, y1, x2, y2, "w" | "d" | "n"], ...] in cm
  const wallsOn = (b, f) => (b.walls && b.walls[f]) || [];
  // Where a room's own wall runs along a drawn one, only the drawn one shows (it has the doors and windows): gaps for
  // wallRuns, by room, on top of `doors` (from floorDoors).
  function openTo(b, f, doors) {
    const W = wallsOn(b, f); if (!W.length) return doors;
    const L = bldgLayout(b), out = {};
    for (const r of b.rooms) {
      if (!doors[r.id]) continue;
      const s = L.spots[r.id], z = L.size[r.id], t = (s.turn || 0) * Math.PI / 180, co = Math.round(Math.cos(t)), si = Math.round(Math.sin(t)), gaps = [];
      const at = (x, y) => { const p = x - s.x, q = y - s.y; return [p * co + q * si + z.w / 2, -p * si + q * co + z.d / 2]; };   // plan -> the room's own coordinates
      for (const [x1, y1, x2, y2] of W) {
        const p = at(x1, y1), q = at(x2, y2), flat = Math.abs(p[1] - q[1]) < 5, up = Math.abs(p[0] - q[0]) < 5; if (flat === up) continue;
        const i = flat ? 0 : 1, c = (p[1 - i] + q[1 - i]) / 2, a = Math.min(p[i], q[i]), e = Math.max(p[i], q[i]), len = flat ? z.w : z.d, far = flat ? z.d : z.w;
        if (e < 5 || a > len - 5) continue;
        const wall = Math.abs(c) <= 25 ? (flat ? "back" : "left") : Math.abs(c - far) <= 25 ? (flat ? "front" : "right") : null;
        if (wall) gaps.push({ wall, at: (a + e) / 2, width: e - a, swing: "none", shared: true, drawn: true });
      }
      out[r.id] = doors[r.id].concat(gaps);
    }
    return out;
  }
  // a full-height wall carries on above its doors: the bottom of that piece (scene px from the floor), or null for low walls
  const overDoor = (h, bs) => (tallWalls && h > 220 * bs ? 210 * bs : null);
  // the drawn walls of a floor in 3D: walls, windows as a sill with glass above it, a door as a strip on the floor
  // h: how high the floor's walls are drawn; at full height a wall with a height of its own has that (no higher than the
  // next floor, when there is one)
  function drawWalls(b, f, x0, y0, z, bs, floorH) {
    for (const [x1, y1, x2, y2, k, own] of wallsOn(b, f)) {
      const h = tallWalls && own ? (multiLevel(b) ? Math.min(own * bs, floorH) : own * bs) : floorH, top = overDoor(h, bs);
      const len = Math.hypot(x2 - x1, y2 - y1) * bs, t = 5, g = group(x0 + (x1 + x2) / 2 * bs, y0 + (y1 + y2) / 2 * bs, z, Math.atan2(y2 - y1, x2 - x1) * 180 / Math.PI, len, t);
      if (k === "d") { box({ x: 0, y: 0, z: 1, w: len, d: t, h: 1, color: "#d9892b", sides: "t", parent: g, tip: ["Door", fmtLen(Math.hypot(x2 - x1, y2 - y1)) + " wide"] });
        if (top) box({ x: 0, y: 0, z: top, w: len, d: t, h: h - top, color: "#7b8799", cls: "wall drawn", parent: g });
        continue; }
      const low = k === "n" ? (top ? 90 * bs : Math.min(h * 0.4, 90 * bs)) : h, high = top || h;   // a window from 90 cm up to the height of a door
      box({ x: 0, y: 0, w: len, d: t, h: low, color: "#7b8799", cls: "wall drawn", parent: g });
      if (k === "n" && top) box({ x: 0, y: 0, z: top, w: len, d: t, h: h - top, color: "#7b8799", cls: "wall drawn", parent: g });
      if (k === "n") box({ x: 0, y: t / 3, z: low, w: len, d: t / 3, h: high - low, color: "#6db3f2", cls: "wall glass drawn", parent: g });
    }
  }

  // Where each rack of a room stands (cm, from the left / back wall) - its saved spot, or an automatic one along the back
  // wall for racks not placed yet. Also the room's size: measured, or just big enough for an automatic row.
  function roomLayout(r) {
    const spots = {}; let x = 60, y = 30, rowD = 0;
    const W0 = measured(r) ? r.width_cm : Math.max(400, r.racks.reduce((s, k) => s + rackDims(k).w + 10, 0) + 160);
    for (const k of r.racks) {
      if (measured(r) && k.pos_x_cm != null) { spots[k.id] = { x: k.pos_x_cm, y: k.pos_y_cm, facing: k.facing || 0, placed: true }; continue; }
      const dm = rackDims(k);
      if (x + dm.w > W0 - 40 && x > 60) { x = 60; y += rowD + 120; rowD = 0; }
      spots[k.id] = { x: x + dm.w / 2, y: (k.form === "wall" ? 0 : y) + dm.d / 2, facing: 0, placed: false };
      x += dm.w + 10; rowD = Math.max(rowD, dm.d);
    }
    const D0 = measured(r) ? r.depth_cm : Math.max(350, y + rowD + 180);
    return { W: W0, D: D0, H: r.height_cm || 270, spots };
  }
  // Where each room of a building sits on its floor plan (cm, its centre from the building's left / back wall): its saved
  // spot, or - not placed yet - a row per floor below the placed ones. Also the plan's size: the building's, if measured,
  // or just big enough for its rooms (the same for every floor, so floors stack straight).
  function bldgLayout(b) {
    const M = 100, G = 80, spots = {}, size = {};
    let maxR = 0, maxB = 0;
    for (const r of b.rooms) { const lay = roomLayout(r); size[r.id] = { lay, w: lay.W, d: lay.D }; }
    for (const r of b.rooms) {
      if (r.pos_x_cm == null) continue;
      const t = r.turn || 0, fp = turned(t) ? { w: size[r.id].d, d: size[r.id].w } : size[r.id];
      spots[r.id] = { x: r.pos_x_cm, y: r.pos_y_cm, turn: t, placed: true };
      maxR = Math.max(maxR, r.pos_x_cm + fp.w / 2); maxB = Math.max(maxB, r.pos_y_cm + fp.d / 2);
    }
    for (const ws of Object.values(b.walls || {})) for (const [x1, y1, x2, y2] of ws) { maxR = Math.max(maxR, x1, x2); maxB = Math.max(maxB, y1, y2); }
    const lim = b.width_cm || Infinity, top = maxB ? maxB + G : M; let bottom = maxB;
    const levels = levelsOf(b);
    for (const f of levels) {
      let x = M, y = top, rowD = 0;
      for (const r of b.rooms) {
        if (r.pos_x_cm != null || (levels.includes(floorOf(r)) ? floorOf(r) : 1) !== f) continue;
        const sz = size[r.id];
        if (x + sz.w > lim - M && x > M) { x = M; y += rowD + G; rowD = 0; }
        spots[r.id] = { x: x + sz.w / 2, y: y + sz.d / 2, turn: 0, placed: false };
        x += sz.w + G; rowD = Math.max(rowD, sz.d); maxR = Math.max(maxR, x - G); bottom = Math.max(bottom, y + rowD);
      }
    }
    return { W: b.width_cm || maxR + M, D: b.depth_cm || bottom + M, spots, size };
  }
  // One room on a floor plan, drawn in its own group (so it can turn and be dragged): floor, walls with a door gap in the
  // front wall, its racks where they stand, and its name on the floor.
  function drawPlanRoom(r, lay, sp, px, py, z, bs, opts = {}) {
    const w = lay.W * bs, d = lay.D * bs, k = key("room", r), wh = opts.wallH || 30, go = opts.go ? k : null;
    const g = group(px, py, z, sp.turn || 0, w, d), P = { parent: g };
    box({ x: 0, y: 0, w, d, h: 2, color: "#d6dde7", go, hid: k, ...P,
      tip: [r.name, (measured(r) ? fmtLen(r.width_cm) + " × " + fmtLen(r.depth_cm) + " · " : "") + plural(r.racks.length, "rack") + " · " + plural(unitsOf(r).length, "device")] });
    const wall = (x, y, ww, dd, up = 0) => box({ x, y, z: 2 + up, w: ww, d: dd, h: wh - up, color: "#7b8799", cls: "wall", go, hid: k, ...P });
    const doors = opts.doors || doorsOf(r, lay.W), on = (wl) => doors.filter((x) => x.wall === wl);
    wallRuns(lay.W, on("back")).forEach(([a, b]) => wall(a * bs, 0, (b - a) * bs, 4));          // walls, with a gap for each door
    wallRuns(lay.W, on("front")).forEach(([a, b]) => wall(a * bs, d - 4, (b - a) * bs, 4));
    wallRuns(lay.D, on("left")).forEach(([a, b]) => wall(0, a * bs, 4, (b - a) * bs));
    wallRuns(lay.D, on("right")).forEach(([a, b]) => wall(w - 4, a * bs, 4, (b - a) * bs));
    const top = overDoor(wh, bs);
    if (top) doors.filter((x) => !x.drawn).forEach((x) => {   // the wall above each door
      const a = Math.max(0, x.at - x.width / 2) * bs, up = x.wall === "left" || x.wall === "right", b = Math.min(up ? lay.D : lay.W, x.at + x.width / 2) * bs;
      if (b - a < 1) return;
      if (up) wall(x.wall === "left" ? 0 : w - 4, a, 4, b - a, top); else wall(a, x.wall === "back" ? 0 : d - 4, b - a, 4, top);
    });
    r.racks.forEach((kk) => {
      const s = lay.spots[kk.id], fp = footprint(kk, s.facing), dm = rackDims(kk);
      box({ x: (s.x - fp.w / 2) * bs, y: (s.y - fp.d / 2) * bs, z: 2 + (kk.floor_gap_cm || 0) * bs, w: fp.w * bs, d: fp.d * bs, h: dm.h * bs, ...P,
        color: kk.form === "two_post" || !kk.enclosed ? "#59616d" : "#252b34", go, hid: k, tip: [kk.name, kk.size_u + "U · " + rackKind(kk) + " · " + pct(kk) + "% full"] });
    });
    const t = el("div", "l3-flr-name", r.name); t.style.width = w + "px"; t.style.transform = `translate3d(0,${d - 22}px,3px)`; g.appendChild(t);
    return g;
  }
  function sceneBuilding(b) {   // a floor plan (one floor), or every floor stacked: rooms drawn to scale with their racks
    if (!b.rooms.length && !ringOf(b) && !Object.keys(b.walls || {}).length) { ground(-240, -160, 480, 320); return { rx: 56, rz: -24, span: 640, empty: "No rooms in this building yet." }; }
    const bs = 0.4, L = bldgLayout(b), fsel = shownFloor(b), levels = levelsOf(b);
    const W = L.W * bs, D = L.D * bs, x0 = -W / 2, y0 = -D / 2;
    const shown = fsel == null ? levels : [fsel], storey = (b.storey_cm || 350) * bs;
    const full = Math.max(storey - 8, 30), wallH = tallWalls ? full : fsel == null ? 22 : 30;
    const shape = b.outline ? b.outline.map(([x, y]) => [x * bs, y * bs]) : null;
    shown.forEach((f, i) => {
      const z = fsel == null ? i * storey : 0, fk = "floor:" + f, rooms = b.rooms.filter((r) => (levels.includes(floorOf(r)) ? floorOf(r) : 1) === f);
      const slab = box({ x: x0, y: y0, z, w: W, d: D, h: 4, color: f < 0 ? "#aab4c3" : "#b9c3d1", cls: fsel == null ? "slab" : "", sides: shape ? "t" : "tflrb",
        go: fsel == null ? fk : null, hid: fsel == null ? fk : null, tip: fsel == null ? [floorName(b, f), plural(rooms.length, "room") + " · click to open this floor"] : null });
      if (shape) slab.faces.top.style.clipPath = "polygon(" + shape.map(([x, y]) => x + "px " + y + "px").join(",") + ")";   // an odd-shaped floor
      const R = ringOf(b), drawn = wallsOn(b, f).length > 0;
      if (fsel != null && R) {   // the outside walls, with a gap and a mat at each entrance: all round an outline, the back and left of a rectangle
        R.forEach((p, i) => {
          if (drawn) return;   // the walls drawn on the plan include the outside ones
          if (!shape && (i === 1 || i === 2)) return;   // a rectangle's right and front walls would hide its rooms
          const q = R[(i + 1) % R.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]) * bs, ang = Math.atan2(q[1] - p[1], q[0] - p[0]) * 180 / Math.PI;
          const ents = (b.entrances || []).filter((e) => e.edge === i).map((e) => ({ at: e.at * bs, width: e.width * bs }));
          const g = group(x0 + (p[0] + q[0]) / 2 * bs, y0 + (p[1] + q[1]) / 2 * bs, z + 4, ang, len, 6);
          wallRuns(len, ents).forEach(([a, c]) => box({ x: a, y: 0, w: c - a, d: 6, h: tallWalls ? full : shape ? 16 : 46, color: "#8d99ab", cls: "wall", parent: g }));
          const top = overDoor(full, bs); if (top) ents.forEach((e) => box({ x: e.at - e.width / 2, y: 0, z: top, w: e.width, d: 6, h: full - top, color: "#8d99ab", cls: "wall", parent: g }));
        });
        (b.entrances || []).forEach((e) => {
          if (e.edge >= R.length) return;
          const p = R[e.edge], q = R[(e.edge + 1) % R.length], len = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1, u = [(q[0] - p[0]) / len, (q[1] - p[1]) / len];
          const c = [p[0] + u[0] * e.at, p[1] + u[1] * e.at];
          let n = [u[1], -u[0]]; if (inPoly(c[0] + n[0] * 5, c[1] + n[1] * 5, R)) n = [-n[0], -n[1]];   // outward, whichever way the ring runs
          const g = group(x0 + (c[0] + n[0] * 60) * bs, y0 + (c[1] + n[1] * 60) * bs, z + 4, Math.atan2(u[1], u[0]) * 180 / Math.PI, e.width * bs, 120 * bs);
          box({ x: 0, y: 0, w: e.width * bs, d: 120 * bs, h: 1, cls: "doormat ent", sides: "t", parent: g, tip: ["Entrance", fmtLen(e.width) + " wide"] });
        });
      }
      if (fsel == null) label(x0 - (tallWalls ? 110 : 20), y0 + D * 0.6, z + 12, floorName(b, f), [plural(rooms.length, "room")], fk, "dim");
      const fd = openTo(b, f, floorDoors(b, f));
      drawWalls(b, f, x0, y0, z + 4, bs, wallH);
      fixturesOn(path[0], b, f).forEach((x) => drawFixture(x, x0 + x.x_cm * bs, y0 + x.y_cm * bs, z + 4, bs));
      rooms.forEach((r) => {
        const sp = L.spots[r.id], lay = L.size[r.id].lay;
        drawPlanRoom(r, lay, sp, x0 + sp.x * bs, y0 + sp.y * bs, z + 4, bs, { go: true, wallH: tallWalls && r.height_cm ? Math.min(r.height_cm * bs, full) : wallH, doors: fd[r.id] });
        if (fsel != null) label(x0 + sp.x * bs, y0 + sp.y * bs, tallWalls ? Math.max(140, full + 20) : 140, r.name, [measured(r) ? fmtLen(r.width_cm) + " × " + fmtLen(r.depth_cm) : null, plural(r.racks.length, "rack"), statusPart(r)].filter(Boolean), key("room", r));
      });
    });
    if (b.width_cm && fsel != null) { const up = tallWalls ? Math.max(full, ...wallsOn(b, fsel).map((w) => (w[5] || 0) * bs)) + 25 : 0; label(0, y0 + D + 30, up, fmtLen(b.width_cm), ["width"], null, "dim"); label(x0 + W + 40, 0, up, fmtLen(b.depth_cm), ["length"], null, "dim"); }
    const H = (shown.length - 1) * storey;
    view.panZ = H / 2;
    return fsel == null && shown.length > 1 ? { rx: 64, rz: -28, span: Math.max(W, D) * 1.2 + H + 200, top: "60%", persp: Math.max(1700, (Math.max(W, D) + H) * 2) + "px" } : { rx: 56, rz: -24, span: Math.max(W, D) * 1.12 + 120, persp: Math.max(1700, Math.max(W, D) * 2) + "px" };   // a big building seen from further off, or its near corner fills the view
  }

  function sceneRoom(r) {
    const lay = roomLayout(r), W = lay.W, D = lay.D, x0 = -W / 2, y0 = -D / 2;
    ground(x0, y0, W, D, "tiles");
    // back and left walls at ceiling height (behind everything from this camera), curbs for the front and right walls
    // (each with a gap for its doors; over a door in a full wall, the wall carries on above the door frame)
    const doors = floorDoors(path[1], levelsOf(path[1]).includes(floorOf(r)) ? floorOf(r) : 1)[r.id] || doorsOf(r, W), on = (wl) => doors.filter((x) => x.wall === wl), DH = Math.min(210, lay.H - 20), wc = { color: "#8d99ab", cls: "wall" };
    box({ x: x0 - 8, y: y0 - 8, w: 8, d: 8, h: lay.H, ...wc });
    wallRuns(W, on("back")).forEach(([a, b]) => box({ x: x0 + a, y: y0 - 8, w: b - a + (b >= W - 0.5 ? 8 : 0), d: 8, h: lay.H, ...wc }));
    on("back").forEach((x) => box({ x: x0 + x.at - x.width / 2, y: y0 - 8, z: DH, w: x.width, d: 8, h: lay.H - DH, ...wc }));
    wallRuns(D, on("left")).forEach(([a, b]) => box({ x: x0 - 8, y: y0 + a, w: 8, d: b - a + (b >= D - 0.5 ? 8 : 0), h: lay.H, ...wc }));
    on("left").forEach((x) => box({ x: x0 - 8, y: y0 + x.at - x.width / 2, z: DH, w: 8, d: x.width, h: lay.H - DH, ...wc }));
    wallRuns(W, on("front")).forEach(([a, b]) => box({ x: x0 + a, y: y0 + D, w: b - a + (b >= W - 0.5 ? 8 : 0), d: 8, h: 12, ...wc }));
    wallRuns(D, on("right")).forEach(([a, b]) => box({ x: x0 + W, y: y0 + a, w: 8, d: b - a, h: 12, ...wc }));
    doors.forEach((x) => {   // a door mat in each doorway, so a doorway in a low front / right wall still reads as a door
      const g = { back: [x0 + x.at - x.width / 2, y0 - 8, x.width, 8], front: [x0 + x.at - x.width / 2, y0 + D, x.width, 8],
        left: [x0 - 8, y0 + x.at - x.width / 2, 8, x.width], right: [x0 + W, y0 + x.at - x.width / 2, 8, x.width] }[x.wall];
      box({ x: g[0], y: g[1], w: g[2], d: g[3], h: 1, cls: "doormat", sides: "t", tip: ["Door", fmtLen(x.width) + " wide · " + x.wall + " wall" + (x.shared ? " · into the next room" : "")] });
    });
    if (gear) drawGear();
    else if (!arrange) fixturesIn(path[1], r).forEach((q) => drawFixture(q.f, x0 + q.x, y0 + q.y, 0, 1, q.turn));
    if (measured(r)) {
      label(0, y0 + D + 30, 0, fmtLen(W), ["width"], null, "dim");
      label(x0 + W + 40, 0, 0, fmtLen(D), ["length"], null, "dim");
    }
    if (arrange) arrange.els = {};
    let maxTop = 0;
    r.racks.forEach((k) => {
      const s = arrange ? arrange.items[k.id] : lay.spots[k.id], dm = rackDims(k), hk = key("rack", k), gap = k.floor_gap_cm || 0;
      const g = group(x0 + s.x, y0 + s.y, gap, s.facing, dm.w, dm.d);
      g.dataset.arr = k.id;
      if (k.form === "wall") box({ x: -10, y: -3, z: -gap, w: dm.w + 20, d: 3, h: gap + dm.h + 30, color: "#8d99ab", cls: "wall", parent: g });   // its patch of wall
      drawRack(k, g, 1, { goKey: hk, fill: true, tip: [k.name, `${k.size_u}U ${rackKind(k)} · ${k.used_u}U used (${pct(k)}%)`,
        [gap ? fmtLen(gap) + " off the floor" : "", lay.spots[k.id].placed ? "" : "not placed yet - Arrange racks to set its spot", downOf(k) ? downOf(k) + " down" : ""].filter(Boolean).join(" · ")] });
      if (arrange) { arrange.els[k.id] = g; if (arrange.sel === k.id) g.classList.add("picked"); }
      else label(x0 + s.x, y0 + s.y, gap + dm.h + 25, k.name, [k.size_u + "U", pct(k) + "%", downOf(k) ? [downOf(k) + " down", "bad"] : null].filter(Boolean), hk);
      maxTop = Math.max(maxTop, gap + dm.h);
    });
    if (arrange) markClashes();
    else {   // cables between racks in this room: up out of the roof, across at tray height (right angles), down into the other
      const at = placed(), trayZ = Math.min(lay.H - 15, maxTop + 35), trays = [];
      const spot = (k) => ({ x: x0 + lay.spots[k.id].x, y: y0 + lay.spots[k.id].y, z: (k.floor_gap_cm || 0) + rackDims(k).h });
      links.filter((l) => at[l.a]?.r === r && at[l.b]?.r === r && at[l.a].k !== at[l.b].k).forEach((l, i) => {
        const A = spot(at[l.a].k), Z = spot(at[l.b].k), o = ((i % 7) - 3) * 4, t = 3, zt = trayZ + (i % 3) * 3;
        const ex = { hid: "link:" + links.indexOf(l), tip: linkTip(l, at), cls: "cable " + (l.media || "copper") + (l.auto ? " auto" : "") };
        const seg = (x, y, z, w, d, h) => box({ x, y, z, w: Math.max(w, t), d: Math.max(d, t), h: Math.max(h, t), ...ex });
        const ax = A.x + o, ay = A.y + o, zx = Z.x + o, zy = Z.y + o;
        seg(ax, ay, A.z, t, t, zt - A.z);                                  // up from rack A
        seg(Math.min(ax, zx), ay, zt, Math.abs(zx - ax) + t, t, t);        // across (x)
        seg(zx, Math.min(ay, zy), zt, t, Math.abs(zy - ay) + t, t);        // across (y)
        if (Math.abs(zx - ax) > 1) trays.push([Math.min(A.x, Z.x) - 15, A.y - 15, Math.abs(Z.x - A.x) + 30, 30]);
        if (Math.abs(zy - ay) > 1) trays.push([Z.x - 15, Math.min(A.y, Z.y) - 15, 30, Math.abs(Z.y - A.y) + 30]);
        seg(zx, zy, Z.z, t, t, zt - Z.z);                                  // down into rack B
      });
      // the ladder tray the cables ride in (one per run; overlapping runs share it)
      const seen = new Set();
      trays.forEach(([x, y, w, d]) => { const kk = [x, y, w, d].map(Math.round).join(","); if (seen.has(kk)) return; seen.add(kk);
        box({ x, y, z: trayZ - 3, w, d, h: 2, cls: "tray", tip: ["Cable tray", "at " + fmtLen(trayZ) + " off the floor"] }); });
    }
    const sc = { rx: 62, rz: -22, span: Math.max(W, D, maxTop * 1.7) + 220, top: "62%" };
    if (arrange) Object.assign(sc, { rx: 38, rz: 0, span: Math.max(W, D) + 160, top: "55%" });
    if (!r.racks.length && !gear) sc.empty = "No racks in this room yet.";
    return sc;
  }

  function sceneRack(k) {
    const uh = Math.min(20, Math.max(8, 560 / k.size_u)), sc = uh / U_CM, dm = rackDims(k), gap = k.floor_gap_cm || 0;
    const W = dm.w * sc, D = dm.d * sc;
    ground(-W / 2 - 170, -D / 2 - 150, W + 340, D + 320, "tiles");
    if (k.form === "wall") box({ x: -W / 2 - 70, y: -D / 2 - 8, z: 0, w: W + 140, d: 8, h: (gap + dm.h + 40) * sc, color: "#8d99ab", cls: "wall" });
    const g = group(0, 0, gap * sc, 0, W, D);
    drawRack(k, g, sc, { detail: true });
    if (gap) label(W / 2 + 30, D / 2, gap * sc / 2, fmtLen(gap), ["off the floor"], null, "dim");
    label(0, D / 2, (gap + dm.h) * sc + 30, k.name, [k.size_u + "U", k.used_u + "U used", (k.size_u - k.used_u) + "U free"]);
    view.panZ = (gap + dm.h) * sc / 2;
    return { rx: 76, rz: -24, span: Math.max((gap + dm.h) * sc * 1.45, D + 220), top: "54%", persp: "3600px" };
  }

  // ---- Arrange racks (drag them on the room floor) -----------------------------------------------------------
  const snapStep = () => (lenUnits() === "imperial" ? 2.54 * 2 : 5);   // 2 in / 5 cm
  // ---- Equipment: put cameras, ONTs, panels ... in the room, right in 3D (the tool itself is fixtures.js) -----------------
  function roomOnPlan(b, r) { const L = bldgLayout(b), sp = L.spots[r.id], z = L.size[r.id]; return { cx: sp.x, cy: sp.y, w: z.w, d: z.d, turn: sp.turn || 0 }; }
  async function startGear(selId) {
    const r = current(), b = path[1]; if (gear || arrange || path.length !== 3 || !measured(r)) return;
    const devices = await deviceList(); if (current() !== r || gear || arrange) return;
    const lay = roomLayout(r), step = lenUnits() === "imperial" ? 2.54 : 5;
    // inside the tool everything is in the room's own coordinates: cm from its left and back walls
    const st = { tool: "gear", outdoors: false, dirty: false, devices, fixtures: fixturesIn(b, r).map((q) => ({ ...q.f, x_cm: q.x, y_cm: q.y, turn: Fixtures.norm(q.turn) })) };
    gear = { room: r, bldg: b, W: lay.W, D: lay.D, H: lay.H, o: roomOnPlan(b, r), st, els: [] };
    gear.T = Fixtures.tool(st, { draw: drawGear, side: renderSide, snap: (v) => Math.round(v / step) * step, where: "in the room", wall: gearWall,
      height: (k) => (k.mount === "ceiling" ? gear.H - k.h : Math.min(k.z, Math.max(0, gear.H - k.h))) });
    if (selId) gear.T.sel = "f" + selId;
    selFix = null; rerenderKeepView();
  }
  function stopGear(ask) {
    if (ask && gear.st.dirty && !confirm("Leave without saving the equipment?")) return;
    gear = null; side.onchange = null; rerenderKeepView();
  }
  function drawGear() {   // just the equipment, so dragging a piece doesn't rebuild the room
    gear.els.forEach((x) => x.remove());
    const n = world.children.length;
    gear.T.list.forEach((f) => drawFixture(f, f.x_cm - gear.W / 2, f.y_cm - gear.D / 2, 0, 1, f.turn));
    gear.els = [...world.children].slice(n);
  }
  // The line of sight through a point on the screen, in room coordinates: {o, d} (cm). Undoes the perspective and the camera.
  function sight(e) {
    const q = stage.getBoundingClientRect(), P = parseFloat(stage.style.perspective) || 1700, po = getComputedStyle(stage).perspectiveOrigin.split(" ").map(parseFloat);
    const inv = new DOMMatrix(cam.style.transform).inverse(), at = (x, y, z) => inv.transformPoint(new DOMPoint(x - cam.offsetLeft, y - cam.offsetTop, z));
    const a = at(po[0], po[1], P), b = at(e.clientX - q.left, e.clientY - q.top, 0);
    return { o: [a.x + gear.W / 2, a.y + gear.D / 2, a.z], d: [b.x - a.x, b.y - a.y, b.z - a.z] };
  }
  // Where a click lands for something mounted like this: the floor, the height it hangs at, or the wall behind the pointer
  function gearPoint(e, mount, z) {
    const { o, d } = sight(e), at = (t) => [0, 1, 2].map((i) => o[i] + d[i] * t), clamp = (v, m) => Math.min(Math.max(v, 0), m);
    const level = (h) => { const p = at((h - o[2]) / (d[2] || -1e-6)); return { x: clamp(p[0], gear.W), y: clamp(p[1], gear.D) }; };
    if (mount !== "wall") return level(mount === "ceiling" ? z : 0);
    // a wall: the one the line of sight leaves the room through
    const lim = [gear.W, gear.D, gear.H]; let t = Infinity, ax = 2;
    for (let i = 0; i < 3; i++) if (Math.abs(d[i]) > 1e-9) { const k = ((d[i] > 0 ? lim[i] : 0) - o[i]) / d[i]; if (k < t) { t = k; ax = i; } }
    const p = at(t), inside = p.every((v, i) => v >= -1 && v <= lim[i] + 1);
    if (ax === 2 || !inside) return level(0);
    return { x: clamp(p[0], gear.W), y: clamp(p[1], gear.D), z: p[2], wall: ax === 0 ? (d[0] > 0 ? "right" : "left") : d[1] > 0 ? "front" : "back" };
  }
  function gearWall(p, f) {   // the spot on the wall: the one clicked, or the nearest one to a click on the floor (its height stays)
    const K = Fixtures.size(f), W = gear.W, D = gear.D, dist = { back: p.y, front: D - p.y, left: p.x, right: W - p.x };
    const w = p.wall || Object.keys(dist).reduce((a, b) => (dist[b] < dist[a] ? b : a)), along = w === "back" || w === "front", half = Math.min(K.w / 2, (along ? W : D) / 2);
    const v = Math.min(Math.max(along ? p.x : p.y, half), (along ? W : D) - half);
    return { x: along ? v : w === "left" ? 0 : W, y: along ? (w === "back" ? 0 : D) : v, n: { back: [0, 1], front: [0, -1], left: [1, 0], right: [-1, 0] }[w],
      z: p.z == null ? null : Math.round(Math.min(Math.max(p.z - K.h / 2, 0), Math.max(0, gear.H - K.h))) };
  }
  function gearDown(e) {   // true: the tool took it (picked up or placed something); false: it's a turn of the view
    const T = gear.T, k = e.target.closest("[data-fx]")?.dataset.fx, f = k ? T.list.find((x) => x.key === k) : null, kd = T.pick && Fixtures.KINDS[T.pick];
    const mount = f ? f.mount : kd ? kd.mount : "floor", z = f ? f.z_cm : kd ? gear.H - kd.h : 0;
    return T.down(e, gearPoint(e, mount, z));
  }
  function gearMove(e) { const f = gear.T.list.find((x) => x.key === gear.T.sel); if (f) gear.T.move(e, gearPoint(e, f.mount, f.z_cm)); }
  function renderGearSide() {
    const hd = el("div", "l3-hd");
    hd.appendChild(el("div", "l3-kind", "Room · " + gear.room.name)); hd.appendChild(el("h2", null, "Equipment"));
    hd.appendChild(el("div", "l3-sub", "Drag a piece to move it: along a wall, or up and down it. R turns it, Delete removes it."));
    const acts = el("div", "l3-acts"); acts.appendChild(actBtn("Save equipment", "l3gearsave", "1", true)); acts.appendChild(actBtn("Cancel", "l3gearcancel", "1")); hd.appendChild(acts);
    side.appendChild(hd); gear.T.side(side);
    side.onchange = (e) => { if (gear) gear.T.change(e.target); };
  }
  async function saveGear() {
    const b = gear.bldg, o = gear.o, body = gear.T.body(), L = bldgLayout(b), fl = floorOf(gear.room);
    const moved = body.fixtures.map((f) => ({ ...f }));   // back to floor plan coordinates
    Fixtures.carry(moved.map((f) => ({ f, x: f.x_cm - gear.W / 2, y: f.y_cm - gear.D / 2, a: f.turn })), o);
    moved.forEach((f) => { f.x_cm = Math.round(f.x_cm * 10) / 10; f.y_cm = Math.round(f.y_cm * 10) / 10; delete f.changed; });
    const spots = b.rooms.filter((r) => r.pos_x_cm == null && floorOf(r) === fl).map((r) => ({ id: r.id, x: L.spots[r.id].x, y: L.spots[r.id].y }));
    if (moved.length || body.fixtures_removed.length) {
      try { await post("/api/ipam/buildings/" + b.id + "/equipment", { floor: fl, fixtures: moved, fixtures_removed: body.fixtures_removed, spots }); }
      catch (e) { toast(e.message); return; }
      toast("Equipment saved.");
    }
    const ids = path.map((p) => p.id), v = { ...view }; gear = null; side.onchange = null;
    await show(ids); Object.assign(view, v); applyCam();
  }

  function startArrange() {
    const r = current(), lay = roomLayout(r);
    arrange = { room: r, W: lay.W, D: lay.D, items: {}, sel: r.racks[0]?.id || null, els: {} };
    for (const k of r.racks) arrange.items[k.id] = { ...lay.spots[k.id] };
    for (const k of r.racks) if (k.form === "wall") snapToWall(k, arrange.items[k.id]);
    render();
  }
  function stopArrange() { arrange = null; render(); }
  // keep a rack inside the room; a wall-mount goes flat against its nearest wall, facing into the room
  function settle(k, it) {
    if (k.form === "wall") return snapToWall(k, it);
    const fp = footprint(k, it.facing);
    it.x = Math.min(Math.max(it.x, fp.w / 2), arrange.W - fp.w / 2); it.y = Math.min(Math.max(it.y, fp.d / 2), arrange.D - fp.d / 2);
  }
  function snapToWall(k, it) {
    const dist = { 0: it.y, 180: arrange.D - it.y, 270: it.x, 90: arrange.W - it.x };   // facing -> distance to the wall behind it
    it.facing = +Object.keys(dist).reduce((a, b) => (dist[b] < dist[a] ? b : a));
    const fp = footprint(k, it.facing);
    if (it.facing === 0) it.y = fp.d / 2; else if (it.facing === 180) it.y = arrange.D - fp.d / 2;
    else if (it.facing === 270) it.x = fp.w / 2; else it.x = arrange.W - fp.w / 2;
    it.x = Math.min(Math.max(it.x, fp.w / 2), arrange.W - fp.w / 2); it.y = Math.min(Math.max(it.y, fp.d / 2), arrange.D - fp.d / 2);
  }
  function moveGroup(k) {
    const it = arrange.items[k.id], dm = rackDims(k), g = arrange.els[k.id];
    if (g) placeGroup(g, -arrange.W / 2 + it.x, -arrange.D / 2 + it.y, k.floor_gap_cm || 0, it.facing, dm.w, dm.d);
  }
  function clashes() {   // racks whose footprints overlap (wall-mounts hung above floor racks don't count)
    const r = arrange.room.racks, out = new Set();
    const box2 = (k) => { const it = arrange.items[k.id], fp = footprint(k, it.facing), z0 = k.floor_gap_cm || 0;
      return { x1: it.x - fp.w / 2, x2: it.x + fp.w / 2, y1: it.y - fp.d / 2, y2: it.y + fp.d / 2, z1: z0, z2: z0 + rackDims(k).h }; };
    for (let i = 0; i < r.length; i++) for (let j = i + 1; j < r.length; j++) {
      const a = box2(r[i]), b = box2(r[j]);
      if (a.x1 < b.x2 - 0.5 && b.x1 < a.x2 - 0.5 && a.y1 < b.y2 - 0.5 && b.y1 < a.y2 - 0.5 && a.z1 < b.z2 && b.z1 < a.z2) { out.add(r[i].id); out.add(r[j].id); }
    }
    return out;
  }
  function markClashes() {
    const c = clashes();
    for (const [id, g] of Object.entries(arrange.els)) { g.classList.toggle("clash", c.has(+id)); g.classList.toggle("picked", +id === arrange.sel); }
    return c;
  }
  function arrangeChanged() { markClashes(); renderSide(); }
  function nudge(dx, dy) {
    const k = arrange.room.racks.find((x) => x.id === arrange.sel); if (!k) return;
    const it = arrange.items[k.id]; it.x += dx; it.y += dy; settle(k, it); moveGroup(k); arrangeChanged();
  }
  function rotateSel(dir) {
    const k = arrange.room.racks.find((x) => x.id === arrange.sel); if (!k || k.form === "wall") return;
    const it = arrange.items[k.id]; it.facing = ((it.facing + dir * 90) % 360 + 360) % 360; settle(k, it); moveGroup(k); arrangeChanged();
  }
  async function saveArrange() {
    if (clashes().size) { toast("Two racks overlap - move them apart first."); return; }
    const racks = arrange.room.racks.map((k) => { const it = arrange.items[k.id]; return { id: k.id, pos_x_cm: Math.round(it.x * 10) / 10, pos_y_cm: Math.round(it.y * 10) / 10, facing: it.facing }; });
    try { await post("/api/ipam/rooms/" + arrange.room.id + "/layout", { racks }); }
    catch (e) { toast(e.message); return; }
    const ids = path.map((p) => p.id); arrange = null; toast("Layout saved.");
    await show(ids);
  }

  // ---- the floor plan editor (floorplan.js): one floor of the building, top-down ---------------------------------
  async function deviceList() { try { return (await api("/api/ipam/devices")).devices || []; } catch { return []; } }   // for linking equipment to a device
  async function openPlan() {
    const b = current(), devices = await deviceList(); if (current() !== b || planHost) return;
    const f = shownFloor(b), L = bldgLayout(b), levels = levelsOf(b);
    const on = (r, fl) => (levels.includes(floorOf(r)) ? floorOf(r) : 1) === fl;
    const rooms = b.rooms.filter((r) => on(r, f)).map((r) => {
      const sp = L.spots[r.id], lay = L.size[r.id].lay, placedRacks = r.racks.filter((k) => k.pos_x_cm != null);
      return { id: r.id, name: r.name, cx: sp.x, cy: sp.y, w: lay.W, d: lay.D, turn: sp.turn || 0, measured: measured(r), doors: r.doors,
        minW: placedRacks.length ? Math.max(...placedRacks.map((k) => k.pos_x_cm)) : 0, minD: placedRacks.length ? Math.max(...placedRacks.map((k) => k.pos_y_cm)) : 0,
        racks: r.racks.map((k) => { const s = lay.spots[k.id], fp = footprint(k, s.facing); return { x1: s.x - fp.w / 2, y1: s.y - fp.d / 2, x2: s.x + fp.w / 2, y2: s.y + fp.d / 2 }; }) };
    });
    const below = levels[levels.indexOf(f) - 1];
    const ghosts = below == null ? [] : b.rooms.filter((r) => on(r, below)).map((r) => ({ name: r.name, cx: L.spots[r.id].x, cy: L.spots[r.id].y, w: L.size[r.id].w, d: L.size[r.id].d, turn: L.spots[r.id].turn || 0 }));
    stage.hidden = true; tip.hidden = true;
    planHost = el("div", "fp-host"); left.appendChild(planHost);
    crumbsBar.querySelector(".l3-lvl").textContent = "Floor plan"; crumbsBar.querySelector("[data-l3walls]")?.parentNode.remove();
    FloorPlan.open({ host: planHost, side, bldg: { id: b.id, name: b.name, width_cm: b.width_cm, depth_cm: b.depth_cm, storey_cm: b.storey_cm, outline: b.outline, entrances: b.entrances },
      walls: wallsOn(b, f), floor: f, floorLabel: multiLevel(b) ? floorName(b, f) : "", extent: { w: L.W, d: L.D }, rooms, ghosts, devices, fixtures: fixturesOn(path[0], b, f),
      ghostLabel: below == null ? "" : below < 0 ? "the " + floorName(b, below).toLowerCase() : floorName(b, below).toLowerCase(),
      onClose: (saved) => { planHost?.remove(); planHost = null; stage.hidden = false; side.onclick = null; side.onchange = null; if (saved) show(path.map((p) => p.id)); else render(); } });
  }
  // ---- the site plan editor (siteplan.js): the location's buildings and grounds, from above ----------------------
  async function openSite() {
    const l = current(), devices = await deviceList(); if (current() !== l || planHost) return;
    const items = siteLayout(l);
    stage.hidden = true; tip.hidden = true;
    planHost = el("div", "fp-host"); left.appendChild(planHost);
    crumbsBar.querySelector(".l3-lvl").textContent = "Site plan";
    SitePlan.open({ host: planHost, side, loc: { id: l.id, name: l.name, address: l.address, lat: l.site_lat, lon: l.site_lon }, site: l.site || [], devices, fixtures: (l.fixtures || []).filter((f) => !f.building_id),
      buildings: items.map((it) => ({ id: it.b.id, name: it.b.name, address: it.b.address, ring: it.ring, w: it.w, d: it.d, cx: it.cx, cy: it.cy, turn: it.turn, placed: it.placed, sized: it.sized })),
      onClose: (saved) => { planHost?.remove(); planHost = null; stage.hidden = false; side.onclick = null; side.onchange = null; if (saved) show(path.map((p) => p.id)); else render(); } });
  }
  // screen movement (px) -> room-floor movement (cm), from the camera's turn and tilt (perspective ignored)
  function screenToFloor(dx, dy) {
    const s = view.zoom * fitZoom, rz = view.rz * Math.PI / 180, cx = Math.cos(view.rx * Math.PI / 180) || 0.01;
    const a = dx / s, b = dy / (s * cx);
    return { x: a * Math.cos(rz) + b * Math.sin(rz), y: -a * Math.sin(rz) + b * Math.cos(rz) };
  }

  // ---- navigation ---------------------------------------------------------------------------------------------
  const current = () => path[path.length - 1] || null;
  function syncNav() {   // keep ipam.js's drill-down state in step, so its dialogs (+ Building, Edit room ...) act on this level
    const [l, b, r] = path, ref = (o) => (o ? { id: o.id, name: o.name } : null);
    locNav = { loc: l ? { id: l.id, name: l.name, address: l.address } : null, bldg: ref(b), room: ref(r) };
    bldgCache = l ? l.buildings.map((x) => ({ id: x.id, name: x.name, notes: x.notes, floors: x.floors, basements: x.basements, address: x.address,
      width_cm: x.width_cm, depth_cm: x.depth_cm, storey_cm: x.storey_cm, shaped: !!x.outline })) : [];
    roomCache = b ? b.rooms.map((x) => ({ id: x.id, name: x.name, notes: x.notes, width_cm: x.width_cm, depth_cm: x.depth_cm, height_cm: x.height_cm, floor: x.floor })) : [];
  }
  function find(kind, id) {
    for (const l of data) { if (kind === "loc" && l.id === id) return [l];
      for (const b of l.buildings) { if (kind === "bldg" && b.id === id) return [l, b];
        for (const r of b.rooms) { if (kind === "room" && r.id === id) return [l, b, r];
          for (const k of r.racks) { if (kind === "rack" && k.id === id) return [l, b, r, k];
            for (const u of k.units) if (kind === "dev" && u.id === id) return [l, b, r, k, u];
            for (const it of k.items || []) if (kind === "item" && it.id === id) return [l, b, r, k, it]; } } } }
    return null;
  }
  function go(newPath, instant) {
    if (busy) return;
    if (arrange && !confirmLeaveArrange()) return;
    if (gear) { if (gear.st.dirty && !confirm("Leave without saving the equipment?")) return; gear = null; side.onchange = null; }
    arrange = null;
    const deeper = newPath.length >= path.length;
    path = newPath; if (path.length < 4) { selDev = null; selItem = null; } syncNav();
    if (instant) return render();
    busy = true; world.classList.add(deeper ? "out" : "in");
    setTimeout(() => {
      render(); world.classList.remove("out", "in"); world.classList.add(deeper ? "in" : "out");
      requestAnimationFrame(() => requestAnimationFrame(() => { world.classList.remove("in", "out"); busy = false; }));
    }, 260);
  }
  function confirmLeaveArrange() { return confirm("Leave Arrange racks without saving the new layout?"); }
  function activate(k) {
    const [kind, id] = k.split(":");
    if (kind === "floor") { const b = current(); floorSel[b.id] = id === "all" ? null : +id; return go(path.slice(), true); }
    if (gear) return;
    if (kind === "fix") { selFix = selFix === +id ? null : +id; return rerenderKeepView(); }
    const p = find(kind, +id); if (!p) return;
    if (kind === "dev" || kind === "item") {
      if (kind === "dev") { selDev = p[4]; selItem = null; } else { selItem = p[4]; selDev = null; }
      if (current() !== p[3]) return go(p.slice(0, 4));
      const v = { ...view }; render(); Object.assign(view, v); applyCam(); return;
    }
    go(p);
  }
  function render() {
    world.textContent = ""; labels = []; view.panZ = 0;
    const c = current(), lvl = path.length;
    const sc = lvl === 0 ? sceneLocations() : lvl === 1 ? sceneLocation(c) : lvl === 2 ? sceneBuilding(c) : lvl === 3 ? sceneRoom(c) : sceneRack(c);
    view.rx = sc.rx; view.rz = sc.rz; view.zoom = 1; view.px = view.py = 0;
    fitZoom = Math.min(stage.clientWidth, stage.clientHeight * 1.25) / (sc.span * 1.05) || 1;
    stage.style.perspective = sc.persp || "1700px";
    cam.style.top = sc.top || "56%";
    root.classList.toggle("arranging", !!arrange); root.classList.toggle("gearing", !!gear);
    stage.querySelector(".l3-hint").textContent = gear ? "Pick a kind on the right, then click where it goes · drag a piece to move it · drag elsewhere to turn the view" : HINT;
    const empty = stage.querySelector(".l3-empty"); empty.textContent = sc.empty || ""; empty.hidden = !sc.empty;
    cam.classList.remove("quick"); applyCam(); renderCrumbs(); renderSide(); renderLegend();
  }
  function rerenderKeepView() { const v = { ...view }; render(); Object.assign(view, v); applyCam(); }

  // ---- chrome: breadcrumbs, legend, side panel ----------------------------------------------------------------
  function unitsToggle() {
    const seg = el("div", "seg-toggle l3-units");
    [["imperial", "ft"], ["metric", "m"]].forEach(([v, t]) => {
      const b = el("button", v === lenUnits() ? "on" : null, t); b.type = "button"; b.dataset.l3units = v;
      b.title = v === "imperial" ? "Show measurements in feet and inches" : "Show measurements in metres"; seg.appendChild(b);
    });
    return seg;
  }
  function wallsToggle() {
    const seg = el("div", "seg-toggle l3-units"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Wall height");
    [[false, "Low walls", "Cut the walls down to see into the rooms"], [true, "Full height", "Show the walls at the building's real floor height"]].forEach(([v, t, ti]) => {
      const b = el("button", v === tallWalls ? "on" : null, t); b.type = "button"; b.title = ti; b.dataset.l3walls = v ? "full" : "low"; seg.appendChild(b);
    });
    return seg;
  }
  function renderCrumbs() {
    crumbsBar.textContent = "";
    const add = (txt, idx, cur) => {
      if (idx > 0) crumbsBar.appendChild(el("span", "crumb-sep", "›"));
      if (cur) crumbsBar.appendChild(el("span", "crumb-cur", txt));
      else { const b = el("button", "crumb-link", txt); b.type = "button"; b.dataset.l3crumb = idx; crumbsBar.appendChild(b); }
    };
    add("Locations", 0, !path.length);
    path.forEach((p, i) => add(p.name, i + 1, i === path.length - 1));
    const c = current(), fl = path.length === 2 && multiLevel(c) && shownFloor(c) != null ? floorName(c, shownFloor(c)) : null;
    crumbsBar.appendChild(el("span", "l3-lvl", arrange ? "Arranging racks" : gear ? "Equipment" : fl || LEVELS[path.length] + " view"));
    if (path.length === 2 && !planHost) crumbsBar.appendChild(wallsToggle());
    crumbsBar.appendChild(unitsToggle());
    crumbsBar.appendChild(locViewToggle());
  }
  function renderLegend() {
    legend.textContent = "";
    let items = [];
    if (path.length >= 3) {
      const seen = new Map(); unitsOf(current()).forEach((u) => { if (!seen.has(u.icon)) seen.set(u.icon, [tcol(u), u.type || "Other"]); });
      items = [...seen.values()];
    } else if (!path.length) {
      const seen = new Map(); data.forEach((l) => { if (l.org_id && !seen.has(l.org_id)) seen.set(l.org_id, [orgColor[l.org_id], l.org]); });
      items = [...seen.values()];
    }
    legend.hidden = !items.length || !!arrange;
    items.forEach(([c, t]) => { const s = el("span"), i = el("i"); i.style.background = c; s.appendChild(i); s.appendChild(document.createTextNode(t)); legend.appendChild(s); });
  }
  function stat(v, l, cls) { const s = el("div", "l3-stat"); s.appendChild(el("b", cls || null, String(v))); s.appendChild(el("span", null, l)); return s; }
  function actBtn(text, attr, val, primary) { const b = el("button", "btn tiny" + (primary ? " primary" : ""), text); b.type = "button"; b.dataset[attr] = val == null ? "1" : val; return b; }
  function row(k, color, title, sub, right) {
    const it = el("div", "l3-item"); it.dataset.go3 = k; it.dataset.hid = k;
    const sw = el("span", "sw"); sw.style.background = color; it.appendChild(sw);
    const tx = el("span", "tx"); tx.appendChild(el("b", null, title)); tx.appendChild(el("span", null, sub)); it.appendChild(tx);
    it.appendChild(right || el("span", "chev", "›"));
    if ((selDev && k === key("dev", selDev)) || (selItem && k === key("item", selItem))) it.classList.add("sel");
    return it;
  }
  const pill = (s) => el("span", "l3-pill " + s, s === "up" ? "Online" : "Offline");
  function bar(p) { const b = el("span", "l3-bar"), i = el("i", heat(p)); i.style.width = p + "%"; b.appendChild(i); return b; }
  function renderSide() {
    side.textContent = "";
    if (arrange) return renderArrangeSide();
    if (gear) return renderGearSide();
    const c = current(), lvl = path.length;
    const hd = el("div", "l3-hd"), stats = el("div", "l3-stats"), acts = el("div", "l3-acts");
    const kind = (t) => hd.appendChild(el("div", "l3-kind", t));
    const sect = (t, btn) => { const s = el("div", "l3-sect", t); if (btn && !readonly) s.appendChild(btn); return s; };
    const list = el("div", "l3-list");
    side.appendChild(hd); side.appendChild(stats);
    if (lvl === 0) {
      kind("IPAM · Locations"); hd.appendChild(el("h2", null, "All locations"));
      hd.appendChild(el("div", "l3-sub", plural(data.length, "location")));
      const all = { buildings: data.flatMap((l) => l.buildings) };
      stats.appendChild(stat(racksOf(all).length, "Racks")); stats.appendChild(stat(unitsOf(all).length, "Devices"));
      stats.appendChild(stat(downOf(all), "Offline", downOf(all) ? "bad" : null));
      side.appendChild(sect("Locations", actBtn("+ Location", "newlocation")));
      data.forEach((l) => list.appendChild(row(key("loc", l), orgColor[l.org_id] || "#8a96a8", l.name,
        [l.org, plural(racksOf(l).length, "rack"), downOf(l) ? downOf(l) + " offline" : ""].filter(Boolean).join(" · "))));
    } else if (lvl === 1) {
      kind("Location"); hd.appendChild(el("h2", null, c.name));
      hd.appendChild(el("div", "l3-sub", [c.org, c.address].filter(Boolean).join(" · ")));
      if (!readonly) {
        acts.appendChild(actBtn("Edit location", "editlocation", c.id));
        const b = el("button", "btn tiny primary", "Site plan"); b.type = "button"; b.dataset.l3site = "1";
        b.title = "Place the buildings where they stand, turn them, and draw the grounds - lawns, car parks, roads and paths";
        acts.appendChild(b);
      }
      stats.appendChild(stat(c.buildings.length, "Buildings")); stats.appendChild(stat(racksOf(c).length, "Racks")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      side.appendChild(sect("Buildings", actBtn("+ Building", "newbuilding")));
      c.buildings.forEach((b) => list.appendChild(row(key("bldg", b), "#a9b4c5", b.name, [b.address || "", plural(b.rooms.length, "room"), plural(racksOf(b).length, "rack")].filter(Boolean).join(" · "))));
      if (c.site_lat != null) side.appendChild(el("p", "muted small l3-note", "Map shapes © OpenStreetMap contributors"));
      if (!readonly && c.buildings.length > 1 && c.buildings.some((b) => b.site_x_cm == null))
        side.appendChild(el("p", "muted small l3-note", "Some buildings haven't been placed yet - they're lined up in a row. Use Site plan to put them where they stand."));
    } else if (lvl === 2) {
      const ml = multiLevel(c), fsel = shownFloor(c), levels = levelsOf(c);
      const onFloor = (r, f) => (levels.includes(floorOf(r)) ? floorOf(r) : 1) === f;
      kind("Building · " + path[0].name); hd.appendChild(el("h2", null, c.name));
      hd.appendChild(el("div", "l3-sub", [ml ? plural(c.floors || 1, "floor") + (c.basements ? " + " + (c.basements > 1 ? c.basements + " basements" : "basement") : "") : "",
        c.width_cm && c.depth_cm ? fmtLen(c.width_cm) + " × " + fmtLen(c.depth_cm) : ""].filter(Boolean).join(" · ") || "One floor · size not set"));
      if (c.address) hd.appendChild(el("div", "l3-sub", c.address));
      if (!readonly) {
        acts.appendChild(actBtn("Edit building", "editbuilding", c.id));
        const b = el("button", "btn tiny primary", "Floor plan"); b.type = "button"; b.dataset.l3plan = "1";
        b.title = "Draw and arrange this floor's rooms, and the building's outline, on a top-down plan";
        if (fsel == null) { b.disabled = true; b.title = "Open one floor first (Floors, below)"; }
        acts.appendChild(b);
      }
      stats.appendChild(stat(c.rooms.length, "Rooms")); stats.appendChild(stat(racksOf(c).length, "Racks")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      const shownRooms = c.rooms.filter((r) => fsel == null || onFloor(r, fsel));
      if (!readonly && shownRooms.length > 1 && shownRooms.some((r) => r.pos_x_cm == null))
        side.appendChild(el("p", "muted small l3-note", "Some rooms haven't been placed yet - they're lined up in a row. " + (fsel == null ? "Open a floor and use" : "Use") + " Floor plan to put them where they are."));
      if (ml) {
        side.appendChild(sect("Floors"));
        const fl = el("div", "l3-list");
        const all = row("floor:all", "#b9c3d1", "All floors", "stacked, " + plural(levels.length, "level"));
        if (fsel == null) all.classList.add("sel");
        fl.appendChild(all);
        [...levels].reverse().forEach((f) => {
          const rs = c.rooms.filter((r) => onFloor(r, f));
          const it = row("floor:" + f, f < 0 ? "#aab4c3" : "#b9c3d1", floorName(c, f), plural(rs.length, "room") + " · " + plural(rs.reduce((n, r) => n + r.racks.length, 0), "rack"));
          if (fsel === f) it.classList.add("sel");
          fl.appendChild(it);
        });
        side.appendChild(fl);
      }
      side.appendChild(sect(ml && fsel != null ? "Rooms on " + floorName(c, fsel).toLowerCase() : "Rooms", actBtn("+ Room", "newroom")));
      c.rooms.filter((r) => fsel == null || onFloor(r, fsel)).forEach((r) => list.appendChild(row(key("room", r), "#d6dde7", r.name,
        [ml && fsel == null ? floorName(c, floorOf(r)) : "", measured(r) ? fmtLen(r.width_cm) + " × " + fmtLen(r.depth_cm) : "", plural(r.racks.length, "rack"), downOf(r) ? downOf(r) + " offline" : ""].filter(Boolean).join(" · "))));
    } else if (lvl === 3) {
      kind("Room · " + path[1].name + (multiLevel(path[1]) ? " · " + floorName(path[1], floorOf(c)) : "")); hd.appendChild(el("h2", null, c.name));
      hd.appendChild(el("div", "l3-sub", measured(c) ? fmtLen(c.width_cm) + " wide × " + fmtLen(c.depth_cm) + " long" + (c.height_cm ? " · " + fmtLen(c.height_cm) + " ceiling" : "")
        : "Size not set - the room is drawn just big enough for its racks."));
      if (!readonly) {
        acts.appendChild(actBtn("Edit room", "editroom", c.id));
        if (c.racks.length) {
          const b = el("button", "btn tiny primary", "Arrange racks"); b.type = "button"; b.dataset.l3arrange = "1";
          if (!measured(c)) { b.disabled = true; b.title = "Set the room's width and length first (Edit room)"; }
          acts.appendChild(b);
        }
        const eq = actBtn("+ Equipment", "l3gear", "new", true); eq.title = "Put cameras, access points, ONTs, wall panels and other things that aren't in a rack in this room";
        if (!measured(c)) { eq.disabled = true; eq.title = "Set the room's width and length first (Edit room)"; }
        acts.appendChild(eq);
      }
      const U = c.racks.reduce((s, k) => s + k.size_u, 0), used = c.racks.reduce((s, k) => s + k.used_u, 0);
      stats.appendChild(stat(c.racks.length, "Racks")); stats.appendChild(stat(used + "/" + U, "U used")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      if (!readonly && c.racks.length && !measured(c)) side.appendChild(el("p", "muted small l3-note", "To stand racks where they really are, give this room a width and length (Edit room), then use Arrange racks."));
      else if (!readonly && c.racks.some((k) => k.pos_x_cm == null)) side.appendChild(el("p", "muted small l3-note", "Some racks haven't been placed yet - they're lined up along the back wall. Use Arrange racks to put them where they stand."));
      side.appendChild(sect("Racks", actBtn("+ Rack", "newroomrack")));
      c.racks.forEach((k) => {
        const p = pct(k), r = el("span", "l3-right"); r.appendChild(bar(p)); r.appendChild(el("span", "small", p + "%"));
        list.appendChild(row(key("rack", k), k.form === "two_post" || !k.enclosed ? "#59616d" : "#252b34", k.name,
          k.size_u + "U " + rackKind(k) + (downOf(k) ? " · " + downOf(k) + " offline" : ""), r));
      });
    } else {
      kind("Rack · " + path[2].name); hd.appendChild(el("h2", null, c.name)); hd.appendChild(el("div", "l3-sub", path[0].name + " › " + path[1].name));
      hd.appendChild(el("div", "l3-sub", [rackKind(c), c.floor_gap_cm ? fmtLen(c.floor_gap_cm) + " off the floor" : "",
        c.pos_x_cm != null ? "front faces the " + FACE_NAME[c.facing || 0] : ""].filter(Boolean).join(" · ")));
      acts.appendChild(actBtn(readonly ? "Open elevation" : "Open elevation · place devices", "roomrack", c.id, true));
      if (!readonly) acts.appendChild(actBtn("Edit rack", "editrack", c.id));
      stats.appendChild(stat(c.size_u + "U", "Size")); stats.appendChild(stat(pct(c) + "%", "Filled")); stats.appendChild(stat((c.size_u - c.used_u) + "U", "Free"));
      if (selDev) side.appendChild(deviceCard(selDev));
      if (selItem) side.appendChild(itemCard(selItem));
      side.appendChild(sect("Devices, top to bottom"));
      if (!c.units.length) list.appendChild(el("p", "muted small l3-none", "Nothing placed in this rack yet."));
      c.units.forEach((u) => list.appendChild(row(key("dev", u), tcol(u), u.name,
        [uAt(u) + (u.rack_face === "rear" ? " rear" : ""), u.type, u.management_ip].filter(Boolean).join(" · "), u.status ? pill(u.status) : el("span"))));
      if ((c.items || []).length) {   // patch panels, blanks, KVM ...
        list.appendChild(el("div", "l3-sect l3-sect-in", "Panels & accessories"));
        c.items.forEach((it) => list.appendChild(row(key("item", it), "#59616d", it.name || it.label,
          [uAt(it) + (it.rack_face === "rear" ? " rear" : ""), it.name ? it.label : ""].filter(Boolean).join(" · "), el("span"))));
      }
    }
    if (lvl === 1 || lvl === 2) acts.appendChild(sheetButton(path[0].id, lvl === 2 ? c.id : null));
    if (acts.childNodes.length) hd.appendChild(acts);
    side.appendChild(list);
    if (lvl === 1) fixtureList((c.fixtures || []).filter((f) => !f.building_id), readonly ? "None outdoors." : "Cameras, gates, signs and other things outdoors - add them with Site plan.");
    if (lvl === 2) fixtureList(fixturesOn(path[0], c, shownFloor(c)), readonly ? "None." : "Access points, cameras, wall panels and other things that aren't in a rack - add them with Floor plan.");
    if (lvl === 3) fixtureList(fixturesIn(path[1], c).map((q) => q.f), readonly ? "None." : measured(c) ? "Nothing outside the racks here yet - add it with + Equipment." : "Give this room a width and length (Edit room), then add it with + Equipment.");
  }
  function renderArrangeSide() {
    const hd = el("div", "l3-hd"), r = arrange.room;
    hd.appendChild(el("div", "l3-kind", "Room · " + r.name)); hd.appendChild(el("h2", null, "Arrange racks"));
    hd.appendChild(el("div", "l3-sub", "Drag a rack to move it (snaps every " + (lenUnits() === "imperial" ? "2 in" : "5 cm") + "). Arrow keys nudge it, R turns it. "
      + "Wall-mount racks stay flat against the nearest wall."));
    const acts = el("div", "l3-acts");
    const save = el("button", "btn tiny primary", "Save layout"); save.type = "button"; save.dataset.l3save = "1";
    const cancel = el("button", "btn tiny", "Cancel"); cancel.type = "button"; cancel.dataset.l3cancel = "1";
    const clash = clashes(); save.disabled = !!clash.size;
    acts.appendChild(save); acts.appendChild(cancel); hd.appendChild(acts);
    side.appendChild(hd);
    if (clash.size) side.appendChild(el("p", "small l3-note bad", "Racks overlap (shown in red) - move them apart to save."));
    const k = r.racks.find((x) => x.id === arrange.sel);
    if (k) {
      const it = arrange.items[k.id], card = el("div", "l3-detail");
      card.appendChild(el("h3", null, k.name));
      const kv = el("dl", "l3-kv");
      const add = (a, b) => { kv.appendChild(el("dt", null, a)); kv.appendChild(el("dd", null, b)); };
      add("Type", k.size_u + "U " + rackKind(k));
      add("From left wall", fmtLen(it.x)); add("From back wall", fmtLen(it.y)); add("Front faces", "the " + FACE_NAME[it.facing]);
      if (k.floor_gap_cm) add("Off the floor", fmtLen(k.floor_gap_cm));
      card.appendChild(kv);
      if (k.form !== "wall") {
        const a = el("div", "l3-acts");
        [["⟲ Turn left", "-1"], ["Turn right ⟳", "1"]].forEach(([t, v]) => { const b = el("button", "btn tiny", t); b.type = "button"; b.dataset.l3rot = v; a.appendChild(b); });
        card.appendChild(a);
      }
      side.appendChild(card);
    }
    side.appendChild(el("div", "l3-sect", "Racks in this room"));
    const list = el("div", "l3-list");
    r.racks.forEach((x) => {
      const it = el("div", "l3-item" + (x.id === arrange.sel ? " sel" : "")); it.dataset.l3pick = x.id;
      const sw = el("span", "sw"); sw.style.background = clash.has(x.id) ? "var(--bad)" : "#252b34"; it.appendChild(sw);
      const tx = el("span", "tx"); tx.appendChild(el("b", null, x.name)); tx.appendChild(el("span", null, x.size_u + "U " + rackKind(x))); it.appendChild(tx);
      list.appendChild(it);
    });
    side.appendChild(list);
  }
  function itemCard(it) {   // a patch panel, blank ... picked in the rack view
    const card = el("div", "l3-detail"), h = el("h3"), sw = el("span", "sw");
    sw.style.background = "#59616d"; h.appendChild(sw); h.appendChild(document.createTextNode(it.name || it.label)); card.appendChild(h);
    const kv = el("dl", "l3-kv");
    const add = (k, v) => { if (!v) return; kv.appendChild(el("dt", null, k)); kv.appendChild(el("dd", null, v)); };
    add("Type", it.label); add("Position", it.shelf_id ? uAt(it) : uSpan(it) + " (" + it.rack_height + "U)" + (it.rack_face === "rear" ? " · rear rails" : ""));
    if (it.kind === "patch") add("Media", it.media === "fiber" ? "Fiber" : "Copper (RJ45)");
    card.appendChild(kv);
    if (!readonly) { const a = el("div", "l3-acts"); a.appendChild(actBtn("Properties", "l3props", key("item", it))); card.appendChild(a); }
    return card;
  }
  function deviceCard(u) {
    const card = el("div", "l3-detail"), h = el("h3"), sw = el("span", "sw");
    sw.style.background = tcol(u); h.appendChild(sw); h.appendChild(document.createTextNode(u.name));
    if (u.status) h.appendChild(pill(u.status));
    card.appendChild(h);
    const kv = el("dl", "l3-kv");
    const add = (k, v, mono) => { if (!v) return; kv.appendChild(el("dt", null, k)); kv.appendChild(el("dd", mono ? "mono" : null, v)); };
    add("Type", u.type || "Other"); add("Model", u.model); add("Position", u.shelf_id ? uAt(u) : uSpan(u) + " (" + u.rack_height + "U)" + (u.rack_face === "rear" ? " · rear rails" : ""));
    add("Mgmt IP", u.management_ip, true);
    add("Status", u.status ? (u.status === "up" ? "Online (managed router)" : "Offline (managed router)") : "Not linked to a managed router");
    card.appendChild(kv);
    const a = el("div", "l3-acts");
    if (u.device_id) { const link = el("a", "btn tiny", "Open router"); link.href = "/#router/" + u.device_id; a.appendChild(link); }
    if (!readonly) { a.appendChild(actBtn("Properties", "l3props", key("dev", u))); a.appendChild(actBtn("+ Link", "newlink", u.id)); }
    if (a.childNodes.length) card.appendChild(a);
    const mine = linksOf(u), at = placed();
    if (mine.length) {   // its cables: where each one goes
      card.appendChild(el("div", "l3-sect l3-sect-in", "Links"));
      const ul = el("div", "l3-links");
      mine.forEach((l) => {
        const far = l.a === u.id ? l.b : l.a, myPort = l.a === u.id ? l.a_port : l.b_port, farPort = l.a === u.id ? l.b_port : l.a_port, p = at[far];
        const row = el("div", "l3-link " + (l.media || "copper")); row.dataset.hid = "link:" + links.indexOf(l);
        row.appendChild(el("span", "sw"));
        const tx = el("span", "tx");
        tx.appendChild(el("b", null, (myPort ? myPort + " → " : "→ ") + (p ? p.u.name : "?") + (farPort ? " " + farPort : "")));
        tx.appendChild(el("span", null, [LINK_MEDIA[l.media] || "Copper", p ? (p.k.name + (p.r !== at[u.id]?.r ? " · " + p.r.name : "")) : "",
          l.auto ? "found automatically" : ""].filter(Boolean).join(" · ")));
        row.appendChild(tx);
        if (!readonly && !l.auto) {
          const ed = el("button", "btn tiny", "Edit"); ed.type = "button"; ed.dataset.editlink = l.id; row.appendChild(ed);
          const x = el("button", "btn tiny", "×"); x.type = "button"; x.dataset.dellink = l.id; x.title = "Remove this link"; row.appendChild(x);
        }
        if (!readonly && l.auto) { const x = el("button", "btn tiny", "Hide"); x.type = "button"; x.dataset.hidelink = l.a + "-" + l.b; x.title = "There's no cable straight between these two"; row.appendChild(x); }
        ul.appendChild(row);
      });
      card.appendChild(ul);
    }
    return card;
  }

  // ---- build the view + input ---------------------------------------------------------------------------------
  function hilite(hid, on) { root.querySelectorAll(`[data-hid="${CSS.escape(hid)}"]`).forEach((e) => e.classList.toggle("hi", on)); }
  function showTip(t, e) {
    tip.textContent = ""; tip.appendChild(el("b", null, t[0]));
    t.slice(1).filter(Boolean).forEach((line) => tip.appendChild(el("div", null, line)));
    tip.hidden = false; tip.style.left = (e.clientX + 14) + "px"; tip.style.top = (e.clientY + 14) + "px";
  }
  const HINT = "Drag to turn · scroll to zoom in where you point · right-drag or arrow keys to move · click to open, double-click a device for its properties · Esc to go up";
  function build(m) {
    m.textContent = "";
    root = el("div", "l3");
    left = el("div", "l3-left"); planHost = null;
    crumbsBar = el("div", "ipam-crumbs l3-crumbs");
    stage = el("div", "l3-stage"); cam = el("div", "l3-cam"); world = el("div", "l3-world"); cam.appendChild(world); stage.appendChild(cam);
    legend = el("div", "l3-legend");
    const empty = el("div", "l3-empty"); empty.hidden = true;
    const hint = el("div", "l3-hint", HINT);
    const hud = el("div", "l3-hud");
    [["▲", "Look higher (arrow key up)", "up"], ["▼", "Look lower (arrow key down)", "down"], ["+", "Zoom in", "in"], ["−", "Zoom out", "out"], ["⟲", "Rotate left", "rotl"], ["⟳", "Rotate right", "rotr"], ["Reset view", "Reset the camera", "reset"]].forEach(([t, ti, a]) => {
      const b = el("button", "btn tiny", t); b.type = "button"; b.title = ti; b.dataset.l3cam = a; hud.appendChild(b);
    });
    [legend, empty, hint, hud].forEach((x) => stage.appendChild(x));
    left.appendChild(crumbsBar); left.appendChild(stage);
    side = el("aside", "l3-side");
    root.appendChild(left); root.appendChild(side); m.appendChild(root);
    if (!tip) { tip = el("div", "l3-tip"); tip.hidden = true; document.body.appendChild(tip); }

    root.addEventListener("click", async (e) => {
      if (planHost) return;   // the floor plan editor handles its own clicks (Cancel leaves it)
      const c = e.target.closest("[data-l3crumb]"); if (c) return go(path.slice(0, +c.dataset.l3crumb));
      const cb = e.target.closest("[data-l3cam]");
      if (cb) {
        const a = cb.dataset.l3cam, n = stage.clientHeight / 4;
        if (a === "reset") rerenderReset(); else if (a === "in" || a === "out") zoomAt(a === "in" ? 1.35 : 1 / 1.35); else if (a === "up" || a === "down") slide(0, a === "up" ? n : -n);
        else { view.rz += a === "rotl" ? -45 : 45; applyCam(); }
        return;
      }
      const wl = e.target.closest("[data-l3walls]"); if (wl) { tallWalls = wl.dataset.l3walls === "full"; try { localStorage.setItem("tm.ipam.walls", wl.dataset.l3walls); } catch { /* private window */ } return rerenderKeepView(); }
      const un = e.target.closest("[data-l3units]"); if (un) { await setLenUnits(un.dataset.l3units); return rerenderKeepView(); }
      if (gear && side.contains(e.target)) {
        if (e.target.closest("[data-l3gearsave]")) return saveGear();
        if (e.target.closest("[data-l3gearcancel]")) return stopGear(true);
        const t = e.target.closest("button, .l3-item"); if (t) gear.T.click(t);
        return;
      }
      const gb = e.target.closest("[data-l3gear]"); if (gb) return startGear(gb.dataset.l3gear === "new" ? null : +gb.dataset.l3gear);
      const pr = e.target.closest("[data-l3props]"); if (pr) return props(pr.dataset.l3props);
      if (e.target.closest("[data-l3arrange]")) return startArrange();
      if (e.target.closest("[data-l3plan]")) return openPlan();
      if (e.target.closest("[data-l3site]")) return openSite();
      if (e.target.closest("[data-l3save]")) return saveArrange();
      if (e.target.closest("[data-l3cancel]")) return stopArrange();
      const rt = e.target.closest("[data-l3rot]"); if (rt) return rotateSel(+rt.dataset.l3rot);
      const pk = e.target.closest("[data-l3pick]"); if (pk) { arrange.sel = +pk.dataset.l3pick; return arrangeChanged(); }
      const it = e.target.closest(".l3-item[data-go3]"); if (it) { activate(it.dataset.go3); if (/^(dev|item):/.test(it.dataset.go3)) showPicked(); }
    });
    side.addEventListener("mouseover", (e) => { const it = e.target.closest(".l3-item"); if (it?.dataset.hid) hilite(it.dataset.hid, true); });
    side.addEventListener("mouseout", (e) => { const it = e.target.closest(".l3-item"); if (it?.dataset.hid) hilite(it.dataset.hid, false); });

    let drag = null, lastHi = null, lastPick = null;   // lastPick: what was clicked last and when (the click redraws it, so there's no dblclick to rely on)
    const touches = new Map();   // two fingers: pinch to zoom, move together to slide
    const spread = () => { const [a, b] = [...touches.values()]; return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, d: Math.hypot(a.x - b.x, a.y - b.y) || 1 }; };
    const lift = (e) => { touches.delete(e.pointerId); };
    stage.addEventListener("pointerup", lift); stage.addEventListener("pointercancel", (e) => { lift(e); drag = null; stage.classList.remove("drag"); cam.classList.remove("dragging"); });
    stage.addEventListener("contextmenu", (e) => e.preventDefault());   // the right button slides the view
    stage.addEventListener("pointerdown", (e) => {
      if (e.target.closest(".l3-hud")) return;
      if (e.pointerType === "touch") {
        if (e.isPrimary) touches.clear();
        touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (touches.size > 1) { gear?.T.up(); drag = { pinch: true, moved: true }; cam.classList.add("dragging"); tip.hidden = true; return; }
      }
      if (e.button === 1 || e.button === 2 || (e.button === 0 && e.shiftKey && !arrange)) {
        e.preventDefault(); drag = { slide: true, x: e.clientX, y: e.clientY, px: view.px, py: view.py, moved: false, id: e.pointerId }; return;
      }
      if (e.button !== 0 || e.target.closest(".l3-hud")) return;
      if (gear && gearDown(e)) { e.preventDefault(); document.activeElement?.blur?.(); drag = { gear: true, moved: true, id: e.pointerId }; stage.setPointerCapture(e.pointerId); tip.hidden = true; return; }
      const g = arrange && e.target.closest("[data-arr]");
      if (g) {   // Arrange: pick up this rack / room
        const k = arrange.room.racks.find((x) => x.id === +g.dataset.arr); if (!k) return;
        arrange.sel = k.id; const it = arrange.items[k.id];
        drag = { rack: k, x: e.clientX, y: e.clientY, ox: it.x, oy: it.y, moved: false, id: e.pointerId };
        markClashes(); renderSide(); return;
      }
      drag = { x: e.clientX, y: e.clientY, rx: view.rx, rz: view.rz, moved: false, id: e.pointerId };
    });
    stage.addEventListener("pointermove", (e) => {
      if (touches.has(e.pointerId)) {
        const was = touches.size === 2 && spread(); touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (was && drag?.pinch) { const now = spread(); view.px += now.x - was.x; view.py += now.y - was.y; zoomAt(now.d / was.d, now.x, now.y); }
      }
      if (drag?.pinch) return;
      if (drag?.gear) return gearMove(e);
      if (drag) {
        const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
        if (!drag.moved && Math.abs(dx) + Math.abs(dy) > 4) { drag.moved = true; stage.setPointerCapture(drag.id); stage.classList.add("drag"); cam.classList.add("dragging"); tip.hidden = true; }
        if (!drag.moved) return;
        if (drag.slide) { view.px = drag.px + dx; view.py = drag.py + dy; applyCam(); return; }
        if (drag.rack) {
          const f = screenToFloor(dx, dy), step = snapStep(), it = arrange.items[drag.rack.id];
          it.x = Math.round((drag.ox + f.x) / step) * step; it.y = Math.round((drag.oy + f.y) / step) * step;
          settle(drag.rack, it); moveGroup(drag.rack); markClashes();
          return;
        }
        view.rz = drag.rz + dx * 0.35; view.rx = Math.max(15, Math.min(88, drag.rx - dy * 0.3)); applyCam();
        return;
      }
      const t = e.target.closest(".l3-box");
      const hid = arrange ? null : t?.dataset.hid || null;
      if (hid !== lastHi) { if (lastHi) hilite(lastHi, false); if (hid) hilite(hid, true); lastHi = hid; }
      if (t && t._tip && !arrange) showTip(t._tip, e); else tip.hidden = true;
    });
    stage.addEventListener("pointerup", (e) => {
      if (drag?.pinch && touches.size) return;   // one finger still down: not a turn or a click
      const d = drag; drag = null; stage.classList.remove("drag"); cam.classList.remove("dragging");
      if (d && d.gear) { gear?.T.up(); if (gear) renderSide(); return; }
      if (d && d.rack) { renderSide(); return; }
      if (d && !d.moved && !d.slide && !arrange && !gear) { const t = e.target.closest("[data-go3]"); if (t) {
        const k = t.dataset.go3, twice = lastPick && lastPick.k === k && e.timeStamp - lastPick.at < 450; lastPick = { k, at: e.timeStamp }; tip.hidden = true;
        if (twice && /^(dev|item):/.test(k)) { lastPick = null; return props(k); }
        if (twice && k.startsWith("fix:") && path.length === 3 && !readonly) { lastPick = null; return startGear(+k.slice(4)); }
        activate(k);
      } }
    });
    stage.addEventListener("pointerleave", () => { tip.hidden = true; if (lastHi) { hilite(lastHi, false); lastHi = null; } });
    stage.addEventListener("wheel", (e) => { e.preventDefault(); cam.classList.add("quick"); zoomAt(Math.exp(-Math.max(-100, Math.min(100, e.deltaY * (e.deltaMode ? 30 : 1))) * 0.0014), e.clientX, e.clientY); }, { passive: false });

    if (!bound) {
      bound = true;
      document.addEventListener("keydown", (e) => {
        if (!root || !root.isConnected || planHost || document.getElementById("dlg")?.open) return;
        if (gear) {
          if (e.target.closest && e.target.closest("input, select, textarea")) return;
          if (gear.T.key(e)) return;
          if (e.key === "Escape") return stopGear(true);
        }
        if (arrange) {
          if (e.target.closest && e.target.closest("input, select, textarea")) return;
          const st = snapStep() * (e.shiftKey ? 6 : 1);
          const moves = { ArrowLeft: [-st, 0], ArrowRight: [st, 0], ArrowUp: [0, -st], ArrowDown: [0, st] };
          if (moves[e.key]) { e.preventDefault(); nudge(...moves[e.key]); }
          else if (e.key === "r" || e.key === "R") rotateSel(e.shiftKey ? -1 : 1);
          else if (e.key === "Escape") stopArrange();
          return;
        }
        const mv = { ArrowUp: [0, 60], ArrowDown: [0, -60], ArrowLeft: [60, 0], ArrowRight: [-60, 0] }[e.key];
        if (mv && !e.ctrlKey && !e.altKey && !e.metaKey && !e.target.closest?.("input, select, textarea")) { e.preventDefault(); cam.classList.add("quick"); return slide(...mv); }
        if (e.key !== "Escape") return;
        if (selDev || selItem) { selDev = null; selItem = null; rerenderKeepView(); }
        else if (path.length === 2 && multiLevel(current()) && shownFloor(current()) != null) { floorSel[current().id] = null; go(path.slice(), true); }
        else if (path.length) go(path.slice(0, -1));
      });
      window.addEventListener("resize", () => { if (root && root.isConnected) rerenderKeepView(); });
    }
  }
  function rerenderReset() { render(); }

  // Open the 3D view at a level: ids = [locationId, buildingId, roomId] (any prefix), or straight at a rack in that room
  // (openRackId - from a rack's elevation page). Refetches the tree each time, so it reflects whatever a dialog just saved.
  async function show(ids, openRackId) {
    const m = document.getElementById("main");
    m.classList.add("main-3d");
    m.textContent = ""; m.appendChild(el("p", "muted pad", "Loading…"));
    let r;
    try { r = await api("/api/ipam/locations/tree"); } catch (e) { m.textContent = e.message; return; }
    data = r.locations || []; links = r.links || [];
    orgColor = {}; [...new Set(data.map((l) => l.org_id).filter(Boolean))].sort((a, b) => a - b).forEach((id, i) => (orgColor[id] = ORG_COLORS[i % ORG_COLORS.length]));
    const kinds = ["loc", "bldg", "room"]; let p = [];
    for (let i = 0; i < (ids || []).length; i++) { const f = ids[i] && find(kinds[i], ids[i]); if (!f) break; p = f; }
    // Back from a rack's elevation, or after editing the rack: return to that rack (and device) rather than its room
    const rackId = openRackId || (path.length >= 4 && p.length === 3 ? path[3].id : null), devId = openRackId ? null : selDev?.id;
    build(m); path = []; selDev = null; selItem = null; arrange = null; gear = null;
    const rk = rackId ? find("rack", rackId) : null;
    if (rk && rk[2] === p[2]) { selDev = devId ? rk[3].units.find((u) => u.id === devId) || null : null; go(rk, true); }
    else go(p, true);
  }
  // Straight at one thing (a link in an alert): its level, with it picked. False when it isn't there.
  async function open(kind, id) {
    await show([]);
    if (kind === "fix") {
      const l = data.find((x) => x.fixtures.some((f) => f.id === id)), f = l?.fixtures.find((x) => x.id === id);
      if (!f) return false;
      const p = f.building_id ? find("bldg", f.building_id) : [l]; if (!p) return false;
      if (f.building_id) floorSel[f.building_id] = f.floor || 1;
      selFix = id; go(p, true); return true;
    }
    const p = find(kind, id); if (!p) return false;
    if (kind === "dev") selDev = p[4];
    go(p.slice(0, 4), true); return true;
  }
  // Leaving the 3D view (another tab, or the List view): forget the rack we were on so the next visit starts fresh.
  function leave() { document.getElementById("main").classList.remove("main-3d"); if (tip) tip.hidden = true; path = []; selDev = null; selItem = null; arrange = null; gear = null; planHost = null; FloorPlan.drop(); SitePlan.drop(); }
  // for ipam.js's link dialog: the placed devices (name, rack, client) and the links between them
  function devices() { const at = placed(); return Object.values(at).map((p) => ({ id: p.u.id, name: p.u.name, rack: p.k.name, room: p.r.name, org_id: p.l.org_id })); }
  function link(id) { return links.find((l) => l.id === id) || null; }
  function here() { return path.slice(0, 3).map((x) => x.id); }
  // the floor the building view shows (for + Room's default floor), or null
  function floor() { const b = path[1]; return b && path.length === 2 ? shownFloor(b) : null; }
  // the same layout and names for the printable sheets (sitesheet.js)
  const plan = { bldgLayout, siteLayout, footOn, floorDoors, wallsOn, openTo, levelsOf, multiLevel, floorName, floorOf, ringOf, footprint, wallRuns, rackKind, uSpan, LINK_MEDIA };
  return { plan, show, open, leave, devices, link, here, floor };
})();
