"use strict";
// IPAM > Locations: equipment that isn't in a rack - on a wall, a ceiling, a pole or the ground (cameras, ONTs, cable
// modems, alarm / fire / access panels, mini splits, gates, signs ...). The kinds, and the Equipment tool both plan editors
// share (floorplan.js indoors, siteplan.js outdoors): pick a kind, click the plan, drag it about. 3D drawing is in
// ipamscene.js. Uses ipam.js globals at call time (el, toast, fmtLen, lenValue, parseLen). CSP: geometry through attributes.
window.Fixtures = (function () {
  const NS = "http://www.w3.org/2000/svg";
  // kind: [label, letters on the plan, usual mount, width, depth, height, usual height off the floor (cm)]
  const G = {
    Network: { color: "#2b7de9", kinds: { ap: ["Access point", "AP", "ceiling", 20, 20, 5, 270], ont: ["Fiber ONT", "ONT", "wall", 20, 5, 20, 150], modem: ["Cable modem", "CM", "wall", 18, 6, 22, 150],
      router: ["Router / gateway", "RTR", "wall", 25, 6, 20, 150], switch: ["Switch", "SW", "wall", 30, 6, 20, 150], cell: ["Cell repeater / LTE", "CEL", "ceiling", 20, 20, 6, 270],
      antenna: ["Antenna / radio link", "ANT", "pole", 40, 30, 40, 600], jack: ["Network outlet", "RJ", "wall", 8, 3, 12, 40], splice: ["Splice / junction box", "SPL", "wall", 25, 10, 35, 150], ground: ["Ground bar", "GND", "wall", 30, 3, 8, 200], conduit: ["Conduit / cable entry", "CDT", "wall", 11, 11, 60, 210],
      cabinet: ["Wall cabinet", "CAB", "wall", 60, 45, 60, 140],
      phone: ["Phone", "TEL", "wall", 18, 8, 20, 130], printer: ["Printer", "PRN", "floor", 60, 60, 100, 0] } },
    "Cameras & security": { color: "#c8442d", kinds: { camera: ["Camera", "CAM", "wall", 10, 18, 10, 280], access_panel: ["Access control panel", "ACP", "wall", 35, 10, 40, 150], reader: ["Door reader", "RDR", "wall", 6, 3, 14, 120],
      lock: ["Door lock", "LCK", "wall", 8, 6, 20, 100], intercom: ["Intercom / doorbell", "INT", "wall", 10, 4, 22, 140], alarm_panel: ["Alarm panel", "ALM", "wall", 35, 10, 35, 160], keypad: ["Alarm keypad", "KEY", "wall", 14, 3, 14, 140],
      sensor: ["Motion / other sensor", "SNS", "wall", 8, 5, 10, 230], siren: ["Siren / chime", "SIR", "wall", 15, 6, 15, 250] } },
    "Fire & building": { color: "#b06c00", kinds: { fire_panel: ["Fire alarm panel", "FIR", "wall", 40, 12, 50, 150], smoke: ["Smoke detector", "SMK", "ceiling", 12, 12, 5, 270], pull: ["Fire pull station", "PUL", "wall", 12, 6, 12, 120],
      minisplit: ["Mini split (indoor)", "A/C", "wall", 85, 22, 30, 210], condenser: ["A/C outdoor unit", "ACU", "floor", 85, 35, 70, 10], thermostat: ["Thermostat", "TST", "wall", 10, 3, 10, 140],
      elec: ["Electrical panel", "ELP", "wall", 40, 12, 80, 120], power: ["UPS / battery / power supply", "PWR", "floor", 20, 35, 30, 0], outlet: ["Power outlet", "OUT", "wall", 8, 3, 12, 40], generator: ["Generator", "GEN", "floor", 180, 90, 120, 0] } },
    "Displays & sound": { color: "#7b4bc4", kinds: { display: ["Screen / display", "TV", "wall", 120, 8, 70, 150], speaker: ["Speaker", "SPK", "ceiling", 22, 22, 10, 270], light: ["Light", "LT", "ceiling", 60, 30, 6, 270] } },
    Outdoors: { color: "#2c8a57", kinds: { gate: ["Gate", "GAT", "floor", 600, 12, 180, 0], led_sign: ["LED / business sign", "SGN", "pole", 240, 25, 120, 300], pole: ["Pole", "PL", "floor", 15, 15, 600, 0],
      light_pole: ["Light pole", "LP", "floor", 20, 20, 700, 0], ev: ["EV charger", "EV", "floor", 35, 25, 140, 0], pedestal: ["Utility pedestal / box", "PED", "floor", 60, 40, 80, 0], handhole: ["Handhole / manhole", "HH", "floor", 75, 75, 2, 0] } },
    Other: { color: "#6b7688", kinds: { other: ["Something else", "•", "wall", 25, 10, 25, 150] } },
  };
  const KINDS = {};
  for (const g in G) for (const k in G[g].kinds) {
    const [label, short, mount, w, d, h, z] = G[g].kinds[k];
    KINDS[k] = { label, short, mount, w, d, h, z, color: G[g].color, group: g };
  }
  const kindOf = (f) => KINDS[f.kind] || KINDS.other;
  const title = (f) => f.name || f.model || kindOf(f).label;
  const size = (f) => ({ ...kindOf(f), w: f.width_cm || kindOf(f).w });
  const MOUNTS = { wall: "On a wall", ceiling: "On the ceiling", floor: "On the floor / ground", pole: "On a pole" };
  const r1 = (v) => Math.round(v * 10) / 10, rad = (a) => a * Math.PI / 180, norm = (a) => ((a % 360) + 360) % 360;
  function svg(tag, attrs, parent) { const e = document.createElementNS(NS, tag); for (const k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]); parent.appendChild(e); return e; }
  // the direction something faces: 0 = towards the front (down the plan), clockwise
  const facing = (n) => norm(Math.atan2(-n[0], n[1]) * 180 / Math.PI);

  // Things that stand with a room / building move with it: remember where they are in its own coordinates ...
  function hold(list, o, tol) {
    const t = -rad(o.turn), c = Math.cos(t), s = Math.sin(t);
    return list.map((f) => { const x = f.x_cm - o.cx, y = f.y_cm - o.cy; return { f, x: x * c - y * s, y: x * s + y * c, a: f.turn - o.turn }; })
      .filter((q) => Math.abs(q.x) <= o.w / 2 + tol && Math.abs(q.y) <= o.d / 2 + tol);
  }
  function carry(held, o) {   // ... and put them back once it has moved or turned
    const c = Math.cos(rad(o.turn)), s = Math.sin(rad(o.turn));
    for (const q of held) { q.f.x_cm = o.cx + q.x * c - q.y * s; q.f.y_cm = o.cy + q.x * s + q.y * c; q.f.turn = norm(q.a + o.turn); q.f.changed = true; }
  }

  // The Equipment tool of a plan editor. `st` is the editor's state; `hk`: {draw, side, snap(v), wall(p, f) -> {x, y, n, z?} | null,
  // where: "the plan", height(kind) -> its usual height here}
  function tool(st, hk) {
    let n = 0;
    const T = { list: (st.fixtures || []).map((f) => ({ ...f, key: "f" + f.id })), gone: [], sel: null, pick: null, drag: null, find: "" };
    const sel = () => T.list.find((f) => f.key === T.sel) || null;
    const touch = (f) => { f.changed = true; st.dirty = true; };
    function place(f, p) {   // put it at a plan point; wall things jump onto the nearest wall and face away from it
      const w = f.mount === "wall" ? hk.wall(p, f) : null;
      if (w) {
        const t = facing(w.n), off = size(f).d / 2;
        f.x_cm = w.x + w.n[0] * off; f.y_cm = w.y + w.n[1] * off;
        if (f._w == null || Math.abs(norm(t - f._w)) > 1) f.turn = t;   // a new wall: face out from it; same wall: keep the aim
        f._w = t;
        if (w.z != null) f.z_cm = w.z;   // clicked on the wall itself (3D): at that height
      } else { f.x_cm = hk.snap(p.x); f.y_cm = hk.snap(p.y); f._w = null; }
      touch(f);
    }
    T.draw = function (S, px) {
      const on = st.tool === "gear";
      for (const f of T.list) {
        const k = size(f), picked = on && f.key === T.sel, w = Math.max(k.w, px(13)), d = Math.max(k.d, px(13));
        const g = svg("g", { transform: `translate(${f.x_cm} ${f.y_cm})`, class: "fx" + (picked ? " sel" : "") + (on ? "" : " off"), "data-fx": f.key }, S);
        const c = svg("g", { transform: `rotate(${f.turn})` }, g);
        if (f.kind === "camera") svg("path", { d: "M 0 0 L -530 530 A 750 750 0 0 0 530 530 Z", class: "fx-view" }, c);   // roughly what it sees
        svg("rect", { x: -w / 2, y: -d / 2, width: w, height: d, rx: f.mount === "ceiling" ? w / 2 : px(2), fill: k.color, class: "fx-body", "stroke-width": px(picked ? 3 : 1) }, c);
        svg("path", { d: `M ${-px(4)} ${d / 2} L 0 ${d / 2 + px(5)} L ${px(4)} ${d / 2} Z`, fill: k.color }, c);   // which way it faces
        if (on) svg("rect", { x: -Math.max(w / 2, px(11)), y: -Math.max(d / 2, px(11)), width: Math.max(w, px(22)), height: Math.max(d, px(22)), class: "fx-hit" }, c);
        svg("text", { x: 0, y: -d / 2 - px(5), class: "fx-t", "font-size": px(9.5) }, g).textContent = picked && title(f) !== k.label ? title(f) : k.short;
      }
    };
    T.down = function (e, p) {
      const k = e.target.closest?.("[data-fx]")?.dataset.fx;
      if (k) { T.sel = k; T.pick = null; const f = sel(); T.drag = { ox: f.x_cm - p.x, oy: f.y_cm - p.y, sx: e.clientX, sy: e.clientY }; }
      else if (T.pick) {
        const kd = KINDS[T.pick], f = { id: null, key: "new" + (++n), kind: T.pick, name: "", model: "", mount: st.outdoors && kd.mount === "ceiling" ? "wall" : kd.mount, x_cm: p.x, y_cm: p.y, z_cm: hk.height ? hk.height(kd) : kd.z, turn: 0, notes: "" };
        T.list.push(f); place(f, p); T.sel = f.key;
        T.drag = { ox: 0, oy: 0, sx: e.clientX, sy: e.clientY };
        if (!e.shiftKey) T.pick = null;   // Shift: keep placing the same thing
      } else { if (T.sel) { T.sel = null; hk.draw(); hk.side(); } return false; }
      hk.draw(); hk.side(); return true;
    };
    T.move = function (e, p) {
      const d = T.drag, f = sel(); if (!d || !f) return false;
      if (!d.moved && Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 3) return true;
      d.moved = true; place(f, f.mount === "wall" ? p : { x: p.x + d.ox, y: p.y + d.oy }); hk.draw(); return true;
    };
    T.up = function () { const was = !!T.drag; T.drag = null; return was; };
    function turn(a) { const f = sel(); if (!f) return; f.turn = norm(a); touch(f); hk.draw(); hk.side(); }
    function remove() { const f = sel(); if (!f) return; if (f.id) T.gone.push(f.id); T.list = T.list.filter((x) => x !== f); T.sel = null; st.dirty = true; hk.draw(); hk.side(); }
    T.key = function (e) {
      const f = sel();
      if (e.key === "Escape") { if (T.pick) T.pick = null; else if (T.sel) T.sel = null; else return false; hk.draw(); hk.side(); return true; }
      if (!f) return false;
      if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); remove(); return true; }
      if (e.key === "r" || e.key === "R") { turn(f.turn + (e.shiftKey ? -15 : 15)); return true; }
      const s = e.shiftKey ? 50 : 5, mv = { ArrowLeft: [-s, 0], ArrowRight: [s, 0], ArrowUp: [0, -s], ArrowDown: [0, s] }[e.key];
      if (mv) { e.preventDefault(); f.x_cm += mv[0]; f.y_cm += mv[1]; touch(f); hk.draw(); return true; }
      return false;
    };
    const row = (label, input) => { const l = el("label", "field", label + " "); l.appendChild(input); return l; };
    const input = (k, v, ph) => { const i = el("input"); i.value = v ?? ""; i.dataset.fxf = k; if (ph) i.placeholder = ph; return i; };
    function select(k, opts, v) { const s = el("select"); s.dataset.fxf = k; opts.forEach(([val, t]) => { const o = el("option", null, t); o.value = val; if (String(val) === String(v ?? "")) o.selected = true; s.appendChild(o); }); return s; }
    const btn = (t, k, v) => { const b = el("button", "btn tiny", t); b.type = "button"; b.dataset[k] = v; return b; };
    T.side = function (S) {
      const f = sel();
      if (f) {
        const c = el("div", "l3-detail fp-card"), k = kindOf(f);
        c.appendChild(el("h3", null, k.label));
        c.appendChild(row("Name", input("name", f.name, "e.g. Front gate camera")));
        const m = input("model", f.model, "Pick or type any make"), dl = el("datalist"); dl.id = "fxModels"; m.setAttribute("list", "fxModels");
        (window.UiGear?.[f.kind] || []).forEach((x) => { const o = el("option"); o.value = x; dl.appendChild(o); });
        c.appendChild(row("Make / model", m)); c.appendChild(dl);
        const a = el("div", "fp-row"); a.appendChild(row("Mounted", select("mount", Object.entries(MOUNTS), f.mount))); a.appendChild(row("Height off floor", input("z_cm", lenValue(r1(f.z_cm))))); c.appendChild(a);
        const b = el("div", "fp-row"); b.appendChild(row("Faces (degrees)", input("turn", String(r1(f.turn))))); b.appendChild(row("Width", input("width_cm", lenValue(r1(size(f).w))))); c.appendChild(b);
        c.appendChild(row("Same as IPAM device", select("device_id", [["", "(not in the device list)"], ...(st.devices || []).map((d) => [d.id, d.name + (d.management_ip ? " · " + d.management_ip : "")])], f.device_id)));
        c.appendChild(row("Notes", input("notes", f.notes)));
        const acts = el("div", "l3-acts"); acts.append(btn("⟲ 15°", "fxturn", "-15"), btn("15° ⟳", "fxturn", "15"), btn("Turn around", "fxturn", "180"), btn("Duplicate", "fxdup", "1"), btn("Remove", "fxdel", "1"), btn("+ Add more equipment", "fxmore", "1"));
        c.appendChild(acts); S.appendChild(c);
      } else {
        const c = el("div", "l3-detail fp-card");
        c.appendChild(el("h3", null, T.pick ? (hk.where ? "Click " + hk.where : "Click the plan") + " to place: " + KINDS[T.pick].label : "Add equipment"));
        c.appendChild(el("p", "muted small", hk.where ? "Pick one, then click where it is: on a wall, at the height you want, or on the floor. Hold Shift to place several. To reach the other walls, turn the view first." : "Pick one, then click where it is. Wall-mounted things jump onto the nearest wall. Hold Shift to place several."));
        for (const g of st.outdoors ? ["Outdoors", ...Object.keys(G).filter((x) => x !== "Outdoors")] : Object.keys(G).filter((x) => x !== "Outdoors")) {
          c.appendChild(el("div", "fx-group", g));
          const w = el("div", "fx-kinds");
          for (const k in G[g].kinds) { const b = btn(KINDS[k].label, "fxpick", k); if (T.pick === k) b.classList.add("primary"); w.appendChild(b); }
          c.appendChild(w);
        }
        S.appendChild(c);
      }
      S.appendChild(el("div", "l3-sect", "Equipment here · " + T.list.length));
      const l = el("div", "l3-list");
      if (!T.list.length) l.appendChild(el("p", "muted small l3-none", "Nothing placed yet."));
      T.list.forEach((x) => {
        const it = el("div", "l3-item" + (x.key === T.sel ? " sel" : "")); it.dataset.fxsel = x.key;
        const sw = el("span", "sw"); sw.style.background = kindOf(x).color; it.appendChild(sw);
        const t = el("span", "tx"); t.appendChild(el("b", null, title(x))); t.appendChild(el("span", null, [title(x) === kindOf(x).label ? "" : kindOf(x).label, x.name && x.model].filter(Boolean).join(" · ") || MOUNTS[x.mount])); it.appendChild(t);
        l.appendChild(it);
      });
      S.appendChild(l);
    };
    T.click = function (t) {   // a button or row in the side panel; true when it was one of ours
      const d = t.dataset, f = sel();
      if (d.fxpick) { T.pick = T.pick === d.fxpick ? null : d.fxpick; T.sel = null; }
      else if (d.fxsel) { T.sel = d.fxsel; T.pick = null; }
      else if (d.fxmore) { T.sel = null; }
      else if (d.fxturn) { turn(f.turn + +d.fxturn); return true; }
      else if (d.fxdel) { remove(); return true; }
      else if (d.fxdup) { const q = { ...f, id: null, key: "new" + (++n), device_id: null, x_cm: f.x_cm + 60, y_cm: f.y_cm + 60, _w: null }; T.list.push(q); T.sel = q.key; touch(q); }
      else return false;
      hk.draw(); hk.side(); return true;
    };
    T.change = function (inp) {
      const k = inp.dataset.fxf, f = sel(); if (!k) return false; if (!f) return true;
      if (k === "z_cm" || k === "width_cm") {
        const v = parseLen(inp.value);
        if (v == null || Number.isNaN(v) || v < (k === "z_cm" ? 0 : 1)) { toast("That isn't a length I can read."); hk.side(); return true; }
        f[k] = v;
      } else if (k === "turn") { const v = parseFloat(inp.value); if (Number.isNaN(v)) { toast("Type the direction in degrees, e.g. 90."); hk.side(); return true; } f.turn = norm(v); }
      else if (k === "device_id") f.device_id = +inp.value || null;
      else f[k] = inp.value.trim();
      touch(f); hk.draw(); hk.side(); return true;
    };
    T.body = () => ({ fixtures: T.list.filter((f) => f.changed || !f.id).map((f) => ({ id: f.id || undefined, kind: f.kind, name: f.name, model: f.model, mount: f.mount, x_cm: r1(f.x_cm), y_cm: r1(f.y_cm), z_cm: r1(f.z_cm),
      turn: r1(f.turn), width_cm: f.width_cm || undefined, device_id: f.device_id || undefined, notes: f.notes })), fixtures_removed: T.gone });
    return T;
  }
  return { KINDS, MOUNTS, kindOf, title, size, tool, hold, carry, norm };
})();
