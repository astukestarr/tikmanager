"use strict";
// IPAM > Locations: the 3D view. Location > Building > Room > Rack > device, drawn with CSS 3D transforms (no
// libraries, no canvas) so every block is a real element you can click. Loaded before ipam.js and uses its globals at
// call time (el, api, readonly, locNav, bldgCache, roomCache, locViewToggle). CSP: no inline styles in markup - sizes,
// positions and colours are set through element.style from here.
window.Loc3D = (function () {
  // Device colours and depths (in the rack view) by IPAM device-type icon
  const TYPES = {
    router: ["#e2462f", 150], switch: ["#2f7cf6", 130], ap: ["#0e9f9a", 110], gateway: ["#8b5cf6", 150],
    firewall: ["#c2185b", 150], server: ["#5b6b82", 220], storage: ["#7c5a3a", 200], ups: ["#b5650b", 190],
    camera: ["#a16207", 100], printer: ["#64748b", 150], phone: ["#0891b2", 80], other: ["#8a96a8", 120],
  };
  const tcol = (u) => (TYPES[u.icon] || TYPES.other)[0];
  const tdep = (u) => (TYPES[u.icon] || TYPES.other)[1];
  const ORG_COLORS = ["#2f7cf6", "#0e9f9a", "#8b5cf6", "#e8611a", "#2e9d5b", "#c2185b", "#0891b2", "#a16207"];
  const LEVELS = ["All locations", "Location", "Building", "Room", "Rack"];

  let data = [], path = [], selDev = null, orgColor = {};
  let root, stage, cam, world, side, crumbsBar, legend, tip;
  const view = { rx: 60, rz: -30, zoom: 1, panZ: 0 };
  let fitZoom = 1, labels = [], busy = false, bound = false;

  // ---- data helpers ------------------------------------------------------------------------------------------
  const racksOf = (x) => x.buildings ? x.buildings.flatMap(racksOf) : x.rooms ? x.rooms.flatMap(racksOf) : x.racks ? x.racks : [];
  const unitsOf = (x) => x.units ? x.units : racksOf(x).flatMap((k) => k.units);
  const downOf = (x) => unitsOf(x).filter((u) => u.status === "down").length;
  const pct = (k) => (k.size_u ? Math.round(100 * k.used_u / k.size_u) : 0);
  const heat = (p) => (p >= 85 ? "hot" : p >= 65 ? "warm" : "");
  const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
  const uSpan = (u) => "U" + u.rack_u + (u.rack_height > 1 ? "–" + (u.rack_u + u.rack_height - 1) : "");
  const key = (kind, o) => kind + ":" + o.id;

  // ---- tiny CSS-3D scene kit. World axes: x right, y toward the viewer, z up ----------------------------------
  function face(cls, w, h, tf) {
    const f = el("div", "l3-face " + cls); f.style.width = w + "px"; f.style.height = h + "px"; f.style.transform = tf; return f;
  }
  // a box; `go` makes it clickable (drill in), `hid` links it to its side-panel row, `tip` is [title, line, ...]
  function box({ x, y, z = 0, w, d, h, cls = "", color, go, hid, tip: tp, sides = "tflrb" }) {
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
    world.appendChild(b); b.faces = f; return b;
  }
  function ground(x, y, w, d, cls = "") {
    const g = el("div", "l3-ground " + cls); g.style.width = w + "px"; g.style.height = d + "px";
    g.style.transform = `translate3d(${x}px,${y}px,0)`; world.appendChild(g); return g;
  }
  // a label that always faces the camera; `sub` is a list of strings or [text, "bad"|"warn"|"good"] parts
  function label(x, y, z, title, sub, hid) {
    const l = el("div", "l3-lab"), card = el("div");
    card.appendChild(el("b", null, title));
    if (sub && sub.length) {
      const s = el("span");
      sub.forEach((p, i) => {
        if (i) s.appendChild(document.createTextNode(" · "));
        if (Array.isArray(p)) { const t = el("span", "l3-st " + p[1], p[0]); s.appendChild(t); } else s.appendChild(document.createTextNode(p));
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
    cam.style.transform = `scale(${s}) rotateX(${view.rx}deg) rotateZ(${view.rz}deg) translateZ(${-view.panZ}px)`;
    for (const l of labels) l.style.transform = `translate3d(${l.pos[0]}px,${l.pos[1]}px,${l.pos[2]}px) rotateZ(${-view.rz}deg) rotateX(${-view.rx}deg) scale(${1 / s})`;
  }
  function grid(n, cell, gap, cols) {
    cols = cols || Math.max(1, Math.ceil(Math.sqrt(n))); const rows = Math.max(1, Math.ceil(n / cols));
    const W = cols * cell[0] + (cols - 1) * gap, D = rows * cell[1] + (rows - 1) * gap;
    return { W, D, at: (i) => ({ x: -W / 2 + (i % cols) * (cell[0] + gap), y: -D / 2 + Math.floor(i / cols) * (cell[1] + gap) }) };
  }
  const bldgSize = (b) => { const n = b.rooms.length; return { w: 120 + 40 * Math.min(n, 3), d: 90 + 20 * Math.min(n, 4), h: 40 + 22 * Math.min(Math.max(n, 1), 4) }; };

  // ---- levels -------------------------------------------------------------------------------------------------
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
  function sceneLocation(l) {
    if (!l.buildings.length) { ground(-260, -180, 520, 360); return { rx: 60, rz: -30, span: 700, empty: "No buildings at this location yet." }; }
    const fps = l.buildings.map(bldgSize);
    const W = fps.reduce((s, f) => s + f.w, 0) + 90 * (fps.length - 1), D = Math.max(...fps.map((f) => f.d));
    ground(-W / 2 - 110, -D / 2 - 120, W + 220, D + 240);
    box({ x: -W / 2 - 110, y: D / 2 + 70, w: W + 220, d: 50, h: 1, color: "#4a5363", sides: "t" });   // the road, for scale
    let x = -W / 2;
    l.buildings.forEach((b, i) => {
      const f = fps[i], k = key("bldg", b);
      box({ x, y: -f.d / 2, w: f.w, d: f.d, h: f.h, color: "#a9b4c5", cls: "bldg", go: k, hid: k,
        tip: [b.name, plural(b.rooms.length, "room") + " · " + plural(racksOf(b).length, "rack")] });
      label(x + f.w / 2, 0, f.h + 26, b.name, [plural(b.rooms.length, "room"), plural(racksOf(b).length, "rack"), statusPart(b)].filter(Boolean), k);
      x += f.w + 90;
    });
    return { rx: 60, rz: -30, span: Math.max(W, D) + 260 };
  }
  function sceneBuilding(b) {   // a floor plan: each room is a walled zone with its racks standing in it
    if (!b.rooms.length) { ground(-240, -160, 480, 320); return { rx: 56, rz: -24, span: 640, empty: "No rooms in this building yet." }; }
    const rooms = b.rooms.map((r) => ({ r, w: Math.max(170, 70 + r.racks.length * 52) }));
    const W = rooms.reduce((s, x) => s + x.w, 0) + 12 * (rooms.length - 1) + 40, D = 250, d = 170;
    box({ x: -W / 2, y: -D / 2, w: W, d: D, h: 4, color: "#b9c3d1" });
    box({ x: -W / 2, y: -D / 2, z: 4, w: W, d: 6, h: 46, color: "#8d99ab", cls: "wall" });
    box({ x: -W / 2, y: -D / 2, z: 4, w: 6, d: D, h: 46, color: "#8d99ab", cls: "wall" });
    let x = -W / 2 + 20;
    rooms.forEach(({ r, w }) => {
      const y = -D / 2 + 20, k = key("room", r);
      box({ x, y, z: 4, w, d, h: 2, color: "#d6dde7", go: k, hid: k, tip: [r.name, plural(r.racks.length, "rack") + " · " + plural(unitsOf(r).length, "device")] });
      box({ x, y, z: 6, w, d: 4, h: 30, color: "#7b8799", cls: "wall" });
      box({ x, y, z: 6, w: 4, d, h: 30, color: "#7b8799", cls: "wall" });
      box({ x: x + w - 4, y, z: 6, w: 4, d, h: 30, color: "#7b8799", cls: "wall" });
      box({ x, y: y + d - 4, z: 6, w: w * 0.35, d: 4, h: 30, color: "#7b8799", cls: "wall" });          // front wall with a door gap
      box({ x: x + w * 0.65, y: y + d - 4, z: 6, w: w * 0.35, d: 4, h: 30, color: "#7b8799", cls: "wall" });
      r.racks.forEach((kk, j) => box({ x: x + 30 + j * 52, y: y + 40, z: 6, w: 34, d: 50, h: Math.max(20, kk.size_u * 2.2), color: "#252b34",
        go: k, hid: k, tip: [kk.name, kk.size_u + "U · " + pct(kk) + "% full"] }));
      label(x + w / 2, y + d / 2, 140, r.name, [plural(r.racks.length, "rack"), statusPart(r)].filter(Boolean), k);
      x += w + 12;
    });
    return { rx: 56, rz: -24, span: Math.max(W, D) + 160 };
  }
  function cabinet(k, x, y, w, d, uh) {   // a rack in the room view: a dark cabinet with a mini elevation on its front
    const p = pct(k), hk = key("rack", k);
    const b = box({ x, y, w, d, h: k.size_u * uh + 10, cls: "cab", go: hk, hid: hk,
      tip: [k.name, `${k.size_u}U · ${k.used_u}U used (${p}%) · ${plural(k.units.length, "device")}`, downOf(k) ? downOf(k) + " down" : ""] });
    const f = b.faces.front;
    for (const u of k.units) {
      const s = el("div", "slot"); s.style.setProperty("--dc", tcol(u));
      s.style.bottom = (5 + (u.rack_u - 1) * uh) + "px"; s.style.height = Math.max(2, u.rack_height * uh - 1) + "px"; f.appendChild(s);
      if (u.status) { const led = el("div", "led" + (u.status === "down" ? " down" : "")); led.style.bottom = (5 + (u.rack_u - 1) * uh + u.rack_height * uh / 2 - 2) + "px"; f.appendChild(led); }
    }
    const fill = el("div", "fill"), bar = el("i", heat(p)); bar.style.width = p + "%"; fill.appendChild(bar); b.faces.top.appendChild(fill);
    return k.size_u * uh + 10;
  }
  function sceneRoom(r) {
    if (!r.racks.length) { ground(-220, -160, 440, 320, "tiles"); return { rx: 62, rz: -22, span: 600, empty: "No racks in this room yet." }; }
    const n = r.racks.length, perRow = Math.min(n, 6), rows = Math.ceil(n / perRow);
    const w = 64, d = 100, gap = 10, aisle = 110;
    const W = perRow * w + (perRow - 1) * gap, D = rows * d + (rows - 1) * aisle;
    ground(-W / 2 - 120, -D / 2 - 120, W + 240, D + 260, "tiles");
    box({ x: -W / 2 - 120, y: -D / 2 - 120, w: W + 240, d: 6, h: 40, color: "#8d99ab", cls: "wall" });
    box({ x: -W / 2 - 120, y: -D / 2 - 120, w: 6, d: D + 260, h: 40, color: "#8d99ab", cls: "wall" });
    let maxH = 0;
    r.racks.forEach((k, i) => {
      const x = -W / 2 + (i % perRow) * (w + gap), y = -D / 2 + Math.floor(i / perRow) * (d + aisle);
      const h = cabinet(k, x, y, w, d, 5); maxH = Math.max(maxH, h);
      label(x + w / 2, y + d / 2, h + 30, k.name, [k.size_u + "U", pct(k) + "%", downOf(k) ? [downOf(k) + " down", "bad"] : null].filter(Boolean), key("rack", k));
    });
    return { rx: 62, rz: -22, span: Math.max(W, D, 260, maxH * 1.8) + 280, top: "64%" };
  }
  function sceneRack(k) {
    const W = 220, D = 260, uh = Math.min(20, Math.max(8, 560 / k.size_u)), H = k.size_u * uh, base = 16, top = 12, railW = 18;
    const x0 = -W / 2, y0 = -D / 2, inW = W - 16 - 2 * railW;
    ground(-W / 2 - 160, -D / 2 - 140, W + 320, D + 300, "tiles");
    box({ x: x0, y: y0, w: W, d: D, h: base, cls: "frame" });                              // plinth
    box({ x: x0, y: y0, z: base + H, w: W, d: D, h: top, cls: "frame" });                  // roof
    box({ x: x0, y: y0, z: base, w: 8, d: D, h: H, cls: "frame" });                        // side panels
    box({ x: x0 + W - 8, y: y0, z: base, w: 8, d: D, h: H, cls: "frame" });
    box({ x: x0 + 8, y: y0, z: base, w: W - 16, d: 6, h: H, cls: "frame" });               // back panel
    const rail = box({ x: x0 + 8, y: y0 + D - 14, z: base, w: railW, d: 8, h: H, cls: "frame rail" });
    box({ x: x0 + W - 8 - railW, y: y0 + D - 14, z: base, w: railW, d: 8, h: H, cls: "frame rail" });
    const every = uh < 11 ? 2 : 1;
    for (let u = 1; u <= k.size_u; u += every) {
      const t = el("div", "u", String(u)); t.style.bottom = ((u - 1) * uh) + "px"; t.style.height = uh + "px"; rail.faces.front.appendChild(t);
    }
    const covered = new Set();
    for (const u of k.units) {
      for (let i = u.rack_u; i < u.rack_u + u.rack_height; i++) covered.add(i);
      const dep = Math.min(D - 20, tdep(u)), hk = key("dev", u);
      const b = box({ x: x0 + 8 + railW, y: y0 + D - 10 - dep, z: base + (u.rack_u - 1) * uh + 0.75, w: inW, d: dep, h: u.rack_height * uh - 1.5,
        color: tcol(u), cls: "dev" + (u.status ? " " + u.status : ""), go: hk, hid: hk,
        tip: [u.name, [u.type, u.model].filter(Boolean).join(" · "), [uSpan(u), u.management_ip, u.status === "down" ? "offline" : u.status === "up" ? "online" : ""].filter(Boolean).join(" · ")] });
      const fr = b.faces.front;
      fr.appendChild(el("span", "nm", u.name));
      fr.appendChild(el("span", ["router", "switch", "firewall", "gateway"].includes(u.icon) ? "ports" : "gap"));
      if (u.status) fr.appendChild(el("span", "pled"));
      if (selDev && selDev.id === u.id) b.classList.add("sel");
    }
    for (let u = 1; u <= k.size_u; u++) if (!covered.has(u)) {   // blanking plates on free units
      const b = box({ x: x0 + 8 + railW, y: y0 + D - 12, z: base + (u - 1) * uh, w: inW, d: 2, h: uh, cls: "dev blank", sides: "f",
        tip: ["U" + u + " free", readonly ? "" : "Open the elevation to place a device here"] });
      if (uh >= 11) b.faces.front.appendChild(el("span", "nm", "U" + u));
    }
    label(0, y0 + D, base + H + top + 30, k.name, [k.size_u + "U", k.used_u + "U used", (k.size_u - k.used_u) + "U free"]);
    view.panZ = (H + base) / 2;
    return { rx: 76, rz: -24, span: Math.max(H * 1.6, D + 200), top: "54%", persp: "3600px" };
  }

  // ---- navigation ---------------------------------------------------------------------------------------------
  const current = () => path[path.length - 1] || null;
  function syncNav() {   // keep ipam.js's drill-down state in step, so its dialogs (+ Building, Edit room ...) act on this level
    const [l, b, r] = path, ref = (o) => (o ? { id: o.id, name: o.name } : null);
    locNav = { loc: ref(l), bldg: ref(b), room: ref(r) };
    bldgCache = l ? l.buildings.map((x) => ({ id: x.id, name: x.name, notes: x.notes })) : [];
    roomCache = b ? b.rooms.map((x) => ({ id: x.id, name: x.name, notes: x.notes })) : [];
  }
  function find(kind, id) {
    for (const l of data) { if (kind === "loc" && l.id === id) return [l];
      for (const b of l.buildings) { if (kind === "bldg" && b.id === id) return [l, b];
        for (const r of b.rooms) { if (kind === "room" && r.id === id) return [l, b, r];
          for (const k of r.racks) { if (kind === "rack" && k.id === id) return [l, b, r, k];
            for (const u of k.units) if (kind === "dev" && u.id === id) return [l, b, r, k, u]; } } } }
    return null;
  }
  function go(newPath, instant) {
    if (busy) return;
    const deeper = newPath.length >= path.length;
    path = newPath; if (path.length < 4) selDev = null; syncNav();
    if (instant) return render();
    busy = true; world.classList.add(deeper ? "out" : "in");
    setTimeout(() => {
      render(); world.classList.remove("out", "in"); world.classList.add(deeper ? "in" : "out");
      requestAnimationFrame(() => requestAnimationFrame(() => { world.classList.remove("in", "out"); busy = false; }));
    }, 260);
  }
  function activate(k) {
    const [kind, id] = k.split(":"), p = find(kind, +id); if (!p) return;
    if (kind === "dev") {
      selDev = p[4];
      if (current() !== p[3]) return go(p.slice(0, 4));
      const v = { ...view }; render(); Object.assign(view, v); applyCam(); return;
    }
    go(p);
  }
  function render() {
    world.textContent = ""; labels = []; view.panZ = 0;
    const c = current(), lvl = path.length;
    const sc = lvl === 0 ? sceneLocations() : lvl === 1 ? sceneLocation(c) : lvl === 2 ? sceneBuilding(c) : lvl === 3 ? sceneRoom(c) : sceneRack(c);
    view.rx = sc.rx; view.rz = sc.rz; view.zoom = 1;
    fitZoom = Math.min(stage.clientWidth, stage.clientHeight * 1.25) / (sc.span * 1.05) || 1;
    stage.style.perspective = sc.persp || "1700px";
    cam.style.top = sc.top || "56%";
    const empty = stage.querySelector(".l3-empty"); empty.textContent = sc.empty || ""; empty.hidden = !sc.empty;
    applyCam(); renderCrumbs(); renderSide(); renderLegend();
  }

  // ---- chrome: breadcrumbs, legend, side panel ----------------------------------------------------------------
  function renderCrumbs() {
    crumbsBar.textContent = "";
    const add = (txt, idx, cur) => {
      if (idx > 0) crumbsBar.appendChild(el("span", "crumb-sep", "›"));
      if (cur) crumbsBar.appendChild(el("span", "crumb-cur", txt));
      else { const b = el("button", "crumb-link", txt); b.type = "button"; b.dataset.l3crumb = idx; crumbsBar.appendChild(b); }
    };
    add("Locations", 0, !path.length);
    path.forEach((p, i) => add(p.name, i + 1, i === path.length - 1));
    crumbsBar.appendChild(el("span", "l3-lvl", LEVELS[path.length] + " view"));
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
    legend.hidden = !items.length;
    items.forEach(([c, t]) => { const s = el("span"), i = el("i"); i.style.background = c; s.appendChild(i); s.appendChild(document.createTextNode(t)); legend.appendChild(s); });
  }
  function stat(v, l, cls) { const s = el("div", "l3-stat"); s.appendChild(el("b", cls || null, String(v))); s.appendChild(el("span", null, l)); return s; }
  function actBtn(text, attr, val, primary) { const b = el("button", "btn tiny" + (primary ? " primary" : ""), text); b.type = "button"; b.dataset[attr] = val == null ? "1" : val; return b; }
  function row(k, color, title, sub, right) {
    const it = el("div", "l3-item"); it.dataset.go3 = k; it.dataset.hid = k;
    const sw = el("span", "sw"); sw.style.background = color; it.appendChild(sw);
    const tx = el("span", "tx"); tx.appendChild(el("b", null, title)); tx.appendChild(el("span", null, sub)); it.appendChild(tx);
    it.appendChild(right || el("span", "chev", "›"));
    if (selDev && k === key("dev", selDev)) it.classList.add("sel");
    return it;
  }
  const pill = (s) => el("span", "l3-pill " + s, s === "up" ? "Online" : "Offline");
  function bar(p) { const b = el("span", "l3-bar"), i = el("i", heat(p)); i.style.width = p + "%"; b.appendChild(i); return b; }
  function renderSide() {
    side.textContent = "";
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
      if (!readonly) acts.appendChild(actBtn("Edit location", "editlocation", c.id));
      stats.appendChild(stat(c.buildings.length, "Buildings")); stats.appendChild(stat(racksOf(c).length, "Racks")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      side.appendChild(sect("Buildings", actBtn("+ Building", "newbuilding")));
      c.buildings.forEach((b) => list.appendChild(row(key("bldg", b), "#a9b4c5", b.name, plural(b.rooms.length, "room") + " · " + plural(racksOf(b).length, "rack"))));
    } else if (lvl === 2) {
      kind("Building · " + path[0].name); hd.appendChild(el("h2", null, c.name));
      if (!readonly) acts.appendChild(actBtn("Edit building", "editbuilding", c.id));
      stats.appendChild(stat(c.rooms.length, "Rooms")); stats.appendChild(stat(racksOf(c).length, "Racks")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      side.appendChild(sect("Rooms", actBtn("+ Room", "newroom")));
      c.rooms.forEach((r) => list.appendChild(row(key("room", r), "#d6dde7", r.name,
        [plural(r.racks.length, "rack"), plural(unitsOf(r).length, "device"), downOf(r) ? downOf(r) + " offline" : ""].filter(Boolean).join(" · "))));
    } else if (lvl === 3) {
      kind("Room · " + path[1].name); hd.appendChild(el("h2", null, c.name)); hd.appendChild(el("div", "l3-sub", path[0].name));
      if (!readonly) acts.appendChild(actBtn("Edit room", "editroom", c.id));
      const U = c.racks.reduce((s, k) => s + k.size_u, 0), used = c.racks.reduce((s, k) => s + k.used_u, 0);
      stats.appendChild(stat(c.racks.length, "Racks")); stats.appendChild(stat(used + "/" + U, "U used")); stats.appendChild(stat(unitsOf(c).length, "Devices"));
      side.appendChild(sect("Racks", actBtn("+ Rack", "newroomrack")));
      c.racks.forEach((k) => {
        const p = pct(k), r = el("span", "l3-right"); r.appendChild(bar(p)); r.appendChild(el("span", "small", p + "%"));
        list.appendChild(row(key("rack", k), "#252b34", k.name, k.size_u + "U · " + plural(k.units.length, "device") + (downOf(k) ? " · " + downOf(k) + " offline" : ""), r));
      });
    } else {
      kind("Rack · " + path[2].name); hd.appendChild(el("h2", null, c.name)); hd.appendChild(el("div", "l3-sub", path[0].name + " › " + path[1].name));
      acts.appendChild(actBtn(readonly ? "Open elevation" : "Open elevation · place devices", "roomrack", c.id, true));
      if (!readonly) acts.appendChild(actBtn("Edit rack", "editrack", c.id));
      stats.appendChild(stat(c.size_u + "U", "Size")); stats.appendChild(stat(pct(c) + "%", "Filled")); stats.appendChild(stat((c.size_u - c.used_u) + "U", "Free"));
      if (selDev) side.appendChild(deviceCard(selDev));
      side.appendChild(sect("Devices, top to bottom"));
      if (!c.units.length) list.appendChild(el("p", "muted small l3-none", "Nothing placed in this rack yet."));
      c.units.forEach((u) => list.appendChild(row(key("dev", u), tcol(u), u.name,
        [uSpan(u), u.type, u.management_ip].filter(Boolean).join(" · "), u.status ? pill(u.status) : el("span"))));
    }
    if (acts.childNodes.length) hd.appendChild(acts);
    side.appendChild(list);
  }
  function deviceCard(u) {
    const card = el("div", "l3-detail"), h = el("h3"), sw = el("span", "sw");
    sw.style.background = tcol(u); h.appendChild(sw); h.appendChild(document.createTextNode(u.name));
    if (u.status) h.appendChild(pill(u.status));
    card.appendChild(h);
    const kv = el("dl", "l3-kv");
    const add = (k, v, mono) => { if (!v) return; kv.appendChild(el("dt", null, k)); kv.appendChild(el("dd", mono ? "mono" : null, v)); };
    add("Type", u.type || "Other"); add("Model", u.model); add("Position", uSpan(u) + " (" + u.rack_height + "U)");
    add("Mgmt IP", u.management_ip, true);
    add("Status", u.status ? (u.status === "up" ? "Online (managed router)" : "Offline (managed router)") : "Not linked to a managed router");
    card.appendChild(kv);
    if (u.device_id) {
      const a = el("div", "l3-acts"), link = el("a", "btn tiny", "Open router"); link.href = "/#router/" + u.device_id; a.appendChild(link); card.appendChild(a);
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
  function build(m) {
    m.textContent = "";
    root = el("div", "l3");
    const left = el("div", "l3-left");
    crumbsBar = el("div", "ipam-crumbs l3-crumbs");
    stage = el("div", "l3-stage"); cam = el("div", "l3-cam"); world = el("div", "l3-world"); cam.appendChild(world); stage.appendChild(cam);
    legend = el("div", "l3-legend");
    const empty = el("div", "l3-empty"); empty.hidden = true;
    const hint = el("div", "l3-hint", "Drag to orbit · scroll to zoom · click to open · Esc to go up");
    const hud = el("div", "l3-hud");
    [["⟲", "Rotate left", "rotl"], ["⟳", "Rotate right", "rotr"], ["Reset view", "Reset the camera", "reset"]].forEach(([t, ti, a]) => {
      const b = el("button", "btn tiny", t); b.type = "button"; b.title = ti; b.dataset.l3cam = a; hud.appendChild(b);
    });
    [legend, empty, hint, hud].forEach((x) => stage.appendChild(x));
    left.appendChild(crumbsBar); left.appendChild(stage);
    side = el("aside", "l3-side");
    root.appendChild(left); root.appendChild(side); m.appendChild(root);
    if (!tip) { tip = el("div", "l3-tip"); tip.hidden = true; document.body.appendChild(tip); }

    root.addEventListener("click", (e) => {
      const c = e.target.closest("[data-l3crumb]"); if (c) return go(path.slice(0, +c.dataset.l3crumb));
      const cb = e.target.closest("[data-l3cam]");
      if (cb) { if (cb.dataset.l3cam === "reset") render(); else { view.rz += cb.dataset.l3cam === "rotl" ? -45 : 45; applyCam(); } return; }
      const it = e.target.closest(".l3-item[data-go3]"); if (it) activate(it.dataset.go3);
    });
    side.addEventListener("mouseover", (e) => { const it = e.target.closest(".l3-item"); if (it) hilite(it.dataset.hid, true); });
    side.addEventListener("mouseout", (e) => { const it = e.target.closest(".l3-item"); if (it) hilite(it.dataset.hid, false); });

    let drag = null, lastHi = null;
    stage.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 || e.target.closest(".l3-hud")) return;
      drag = { x: e.clientX, y: e.clientY, rx: view.rx, rz: view.rz, moved: false, id: e.pointerId };
    });
    stage.addEventListener("pointermove", (e) => {
      if (drag) {
        const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
        if (!drag.moved && Math.abs(dx) + Math.abs(dy) > 4) { drag.moved = true; stage.setPointerCapture(drag.id); stage.classList.add("drag"); cam.classList.add("dragging"); tip.hidden = true; }
        if (drag.moved) { view.rz = drag.rz + dx * 0.35; view.rx = Math.max(15, Math.min(88, drag.rx - dy * 0.3)); applyCam(); }
        return;
      }
      const t = e.target.closest(".l3-box");
      const hid = t?.dataset.hid || null;
      if (hid !== lastHi) { if (lastHi) hilite(lastHi, false); if (hid) hilite(hid, true); lastHi = hid; }
      if (t && t._tip) showTip(t._tip, e); else tip.hidden = true;
    });
    stage.addEventListener("pointerup", (e) => {
      const d = drag; drag = null; stage.classList.remove("drag"); cam.classList.remove("dragging");
      if (d && !d.moved) { const t = e.target.closest("[data-go3]"); if (t) { tip.hidden = true; activate(t.dataset.go3); } }
    });
    stage.addEventListener("pointerleave", () => { tip.hidden = true; if (lastHi) { hilite(lastHi, false); lastHi = null; } });
    stage.addEventListener("wheel", (e) => { e.preventDefault(); view.zoom = Math.max(0.4, Math.min(3.5, view.zoom * (e.deltaY < 0 ? 1.1 : 1 / 1.1))); applyCam(); }, { passive: false });

    if (!bound) {
      bound = true;
      document.addEventListener("keydown", (e) => {
        if (e.key !== "Escape" || !root || !root.isConnected || document.getElementById("dlg")?.open) return;
        if (selDev) { selDev = null; const v = { ...view }; render(); Object.assign(view, v); applyCam(); }
        else if (path.length) go(path.slice(0, -1));
      });
      window.addEventListener("resize", () => {
        if (!root || !root.isConnected) return;
        const v = { ...view }; render(); Object.assign(view, v); applyCam();
      });
    }
  }

  // Open the 3D view at a level: ids = [locationId, buildingId, roomId] (any prefix). Refetches the tree each time, so
  // it reflects whatever a dialog just saved.
  async function show(ids) {
    const m = document.getElementById("main");
    m.classList.add("main-3d");
    m.textContent = ""; m.appendChild(el("p", "muted pad", "Loading…"));
    let r;
    try { r = await api("/api/ipam/locations/tree"); } catch (e) { m.textContent = e.message; return; }
    data = r.locations || [];
    orgColor = {}; [...new Set(data.map((l) => l.org_id).filter(Boolean))].sort((a, b) => a - b).forEach((id, i) => (orgColor[id] = ORG_COLORS[i % ORG_COLORS.length]));
    const kinds = ["loc", "bldg", "room"]; let p = [];
    for (let i = 0; i < (ids || []).length; i++) { const f = ids[i] && find(kinds[i], ids[i]); if (!f) break; p = f; }
    // Back from a rack's elevation, or after editing the rack: return to that rack (and device) rather than its room
    const rackId = path.length >= 4 && p.length === 3 ? path[3].id : null, devId = selDev?.id;
    build(m); path = []; selDev = null;
    const rk = rackId ? find("rack", rackId) : null;
    if (rk && rk[2] === p[2]) { selDev = devId ? rk[3].units.find((u) => u.id === devId) || null : null; go(rk, true); }
    else go(p, true);
  }
  // Leaving the 3D view (another tab, or the List view): forget the rack we were on so the next visit starts fresh.
  function leave() { document.getElementById("main").classList.remove("main-3d"); if (tip) tip.hidden = true; path = []; selDev = null; }
  return { show, leave };
})();
