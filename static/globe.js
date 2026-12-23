"use strict";
// Diagnostics > Traceroute: a globe drawn on a <canvas> from the built-in data in /map/world.json (tools/build_world.py) -
// no pictures or scripts from other sites. Drag to turn, Ctrl + wheel / pinch / buttons to zoom, or let it fly the way.
//   const g = new Globe(el, { onSelect(stop) });   await Globe.load();   g.setPath(stops, legs); g.fit(); g.play();
// stops: [{ lat, lon, label, sub, level, approx, hops: [n, ...] }]   legs: [{ level, ms, approx }] (legs[i] joins stop i and i + 1)
// opts.tiles(z, x, y) -> a same-origin URL turns on street maps: zoomed in close, map squares (web-mercator tiles, served and
// cached by TikManager) are laid over the globe, down to street level.
(function () {
  const RAD = Math.PI / 180;
  const COLOR = { ok: "#4ade80", info: "#7dd3fc", warn: "#fbbf24", bad: "#ff5a52" };
  const CITY_ZOOM = [1.3, 2.2, 3.6, 5.5];      // city sizes (0 = biggest) get their names from these zooms on
  const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  let WORLD = null, loading = null;

  const vec = (lat, lon) => { const c = Math.cos(lat * RAD); return [c * Math.cos(lon * RAD), c * Math.sin(lon * RAD), Math.sin(lat * RAD)]; };
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const ease = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

  function decode(flat) {   // [x0, y0, dx, dy, ...] in 1/1000 degree -> unit vectors + the cap that holds them (to skip what's behind)
    const n = flat.length / 2, p = new Float32Array(n * 3), mid = [0, 0, 0];
    let x = 0, y = 0;
    for (let i = 0; i < n; i++) {
      x += flat[2 * i]; y += flat[2 * i + 1];
      const v = vec(y / 1000, x / 1000);
      p[3 * i] = v[0]; p[3 * i + 1] = v[1]; p[3 * i + 2] = v[2];
      mid[0] += v[0]; mid[1] += v[1]; mid[2] += v[2];
    }
    const len = Math.hypot(...mid) || 1, c = mid.map((m) => m / len);
    let min = 1;
    for (let i = 0; i < n; i++) min = Math.min(min, c[0] * p[3 * i] + c[1] * p[3 * i + 1] + c[2] * p[3 * i + 2]);
    return { p, n, c, reach: Math.sin(Math.acos(Math.max(-1, min))), wide: min < 0 };
  }

  // an earthy colour per country: ice near the poles, sand in the dry belts, greens elsewhere (slightly different side by side)
  function landColor(c, k) {
    const lat = Math.abs(c.y), dry = (c.x > -17 && c.x < 75 && c.y > 13 && c.y < 36) || (c.x > 112 && c.x < 155 && c.y < -18 && c.y > -33) || (c.x > 50 && c.x < 112 && c.y > 36 && c.y < 48);
    const v = (k * 7) % 5;
    if (lat > 68) return `hsl(200 ${18 + v}% ${80 + v}%)`;
    if (dry) return `hsl(${40 + v} ${33 + v}% ${50 + v}%)`;
    if (lat > 48) return `hsl(${128 + v * 3} ${20 + v}% ${32 + v}%)`;
    return `hsl(${104 + v * 4} ${28 + v}% ${33 + v * 1.4}%)`;
  }

  class Globe {
    static load() {
      loading ||= fetch("/map/world.json", { credentials: "same-origin" }).then((r) => { if (!r.ok) throw new Error("The world map data is missing."); return r.json(); }).then((w) => {
        WORLD = {
          land: w.countries.flatMap((c, k) => c.s.map((s) => ({ ...decode(s), color: landColor(c, k) }))),
          names: w.countries.filter((c) => c.r <= 4).map((c) => ({ n: c.n, v: vec(c.y, c.x), r: c.r })),
          lines: w.lines.map(decode),
          cities: w.cities.map(([n, x, y, t]) => ({ n, v: vec(y, x), t })).sort((a, b) => a.t - b.t),
        };
      }).catch((e) => { loading = null; throw e; });
      return loading;
    }

    constructor(el, opts = {}) {
      this.el = el; this.opts = opts;
      this.lat = 25; this.lon = -40; this.zoom = 1;
      this.stops = []; this.legs = []; this.sel = -1; this.t0 = performance.now(); this.hit = [];
      this.tiles = opts.tiles || null; this.tcache = new Map(); this.tbusy = 0;
      el.classList.add("globe");
      el.innerHTML = `<canvas tabindex="0" role="img"></canvas>
        <div class="globe-ctl"><button type="button" data-g="in" title="Zoom in" aria-label="Zoom in">+</button><button type="button" data-g="out" title="Zoom out" aria-label="Zoom out">−</button>
          <button type="button" data-g="fit">⤢</button></div>
        <div class="globe-cap" aria-live="polite" hidden></div>
        <div class="globe-attr" hidden>Map © <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors</div>`;
      this.cv = el.querySelector("canvas"); this.cx2 = this.cv.getContext("2d"); this.cap = el.querySelector(".globe-cap"); this.attr = el.querySelector(".globe-attr");
      this.cv.setAttribute("aria-label", opts.label || "Globe with the path of the traceroute. The table below has the same information.");
      const fit = el.querySelector("[data-g=fit]"); fit.title = opts.fitTitle || "Show the whole path"; fit.setAttribute("aria-label", fit.title);
      this._bind();
      this.ro = new ResizeObserver(() => this._size());
      this.wake();
    }

    // Starts drawing (again): the loop stops by itself once the canvas leaves the page, so a globe that's kept and put
    // back later (the dashboard's) calls this to come back to life.
    wake() {
      if (this.running) return;
      this.running = true; this.ro.observe(this.el); this._size(); this.dirty = true;
      const loop = () => {
        if (!this.cv.isConnected) { this.ro.disconnect(); this.running = false; return; }   // the page moved on
        if (this.dirty || this.fly || (this.legs.length && WORLD && !still())) this.draw();
        requestAnimationFrame(loop);
      };
      requestAnimationFrame(loop);
    }

    setPath(stops, legs) {
      this.stops = stops.map((s) => ({ ...s, v: vec(s.lat, s.lon) }));
      // a leg joins stop i to i + 1 (a path), or stops a and b when it says so (a star, as in the DNS Checker)
      this.legs = legs.map((l, i) => ({ ...l, pts: this._arc(this.stops[l.a ?? i].v, this.stops[l.b ?? i + 1].v) }));
      let t = 0;   // the moving packet takes its time where the network does: a slow stretch looks slow
      this.legs.forEach((l) => { l.from = t; t += Math.min(4200, Math.max(350, (l.ms || 0) * 22)); l.to = t; });
      this.loop = t + 900;
      if (this.sel >= stops.length) this.sel = -1;
      this.dirty = true;
    }

    _arc(a, b) {   // great circle, lifted off the ground in the middle
      const ang = Math.acos(Math.max(-1, Math.min(1, dot(a, b)))), n = Math.max(8, Math.ceil(ang / RAD / 1.5)), out = [], s = Math.sin(ang);
      for (let i = 0; i <= n; i++) {
        const t = i / n, h = 1 + Math.min(0.16, ang * 0.2) * Math.sin(Math.PI * t);
        const p = s < 1e-6 ? 1 - t : Math.sin((1 - t) * ang) / s, q = s < 1e-6 ? t : Math.sin(t * ang) / s;
        out.push([(a[0] * p + b[0] * q) * h, (a[1] * p + b[1] * q) * h, (a[2] * p + b[2] * q) * h]);
      }
      return out;
    }

    view() {   // the middle of the path, and the zoom that holds all of it
      const m = [0, 0, 0];
      if (!this.stops.length) return { lat: 25, lon: -40, zoom: 1 };
      this.stops.forEach((s) => { m[0] += s.v[0]; m[1] += s.v[1]; m[2] += s.v[2]; });
      const len = Math.hypot(...m) || 1, c = m.map((x) => x / len);
      const far = Math.max(...this.stops.map((s) => Math.acos(Math.max(-1, Math.min(1, dot(s.v, c))))));
      const lat = Math.max(-60, Math.min(60, Math.asin(c[2]) / RAD)), cap = this.tiles ? this.zoomFor(16, lat) : 7;   // with street maps, one place frames close
      return { lat, lon: Math.atan2(c[1], c[0]) / RAD, zoom: far > 1.2 ? 1 : Math.max(1, Math.min(cap, 0.8 / Math.sin(Math.max(this.tiles ? 2e-5 : 0.06, far)))) };
    }
    fit(quick) { const v = this.view(); return this.flyTo(v.lat, v.lon, v.zoom, quick ? 0 : 1200); }

    flyTo(lat, lon, zoom, ms = 1400) {
      this._land();
      if (!ms || still()) { this.lat = lat; this.lon = lon; this.zoom = zoom; this.dirty = true; return Promise.resolve(true); }
      const a = { lat: this.lat, lon: this.lon, zoom: this.zoom };
      const d = ((lon - a.lon + 540) % 360) - 180, far = Math.hypot(d, lat - a.lat);
      return new Promise((done) => { this.fly = { a, b: { lat, lon: a.lon + d, zoom }, dip: Math.min(0.55, far / 160), at: performance.now(), ms, done }; });
    }
    _land(ok = false) { const f = this.fly; this.fly = null; if (f) f.done(ok); }
    stop() { this.playing = 0; this._land(); this.caption(""); this.opts.onPlay?.(false); }

    async play() {   // along the path, stop by stop
      if (!this.stops.length) return;
      const run = this.playing = (this.seq = (this.seq || 0) + 1);
      this.opts.onPlay?.(true);
      for (let i = 0; i < this.stops.length; i++) {
        const s = this.stops[i];
        this.select(i, false);
        this.caption(s.label, s.sub);
        await this.flyTo(s.lat, s.lon, Math.max(2.6, Math.min(5, this.view().zoom * 1.6)), i ? 1900 : 1200);
        if (this.playing !== run) return;
        await new Promise((r) => setTimeout(r, 1300));
        if (this.playing !== run || !this.cv.isConnected) return;
      }
      this.caption(""); this.playing = 0; this.opts.onPlay?.(false);
      this.fit();
    }
    picture(title) {   // the globe as it is now, with a line saying what it shows: a PNG blob
      const k = this.k || 1, bar = 34, out = document.createElement("canvas"), c = out.getContext("2d");
      out.width = this.cv.width; out.height = this.cv.height + Math.round(bar * k);
      c.drawImage(this.cv, 0, 0);
      c.setTransform(k, 0, 0, k, 0, 0);
      c.fillStyle = "#0b1220"; c.fillRect(0, this.h, this.w, bar);
      c.fillStyle = "#e6edf7"; c.font = "600 13px system-ui, sans-serif"; c.textBaseline = "middle"; c.textAlign = "left";
      c.fillText(title, 12, this.h + bar / 2, this.w - 24);
      return new Promise((done) => out.toBlob(done, "image/png"));
    }
    caption(a, b) { this.cap.hidden = !a; this.cap.textContent = ""; if (a) { const x = document.createElement("b"); x.textContent = a; this.cap.append(x, b ? ` ${b}` : ""); } }

    select(i, fly = true) {
      this.sel = i; this.dirty = true;
      const s = this.stops[i];
      if (s && fly) { if (this.playing) this.stop(); this.flyTo(s.lat, s.lon, Math.max(this.zoom, 2.4)); }
    }

    _size() {
      const r = this.el.getBoundingClientRect(), k = Math.min(2, devicePixelRatio || 1);
      if (!r.width || !r.height) return;
      this.w = r.width; this.h = r.height; this.k = k;
      this.cv.width = Math.round(r.width * k); this.cv.height = Math.round(r.height * k);
      this.dirty = true;
    }

    _bind() {
      const pts = new Map();
      let moved = 0, pinch = 0;
      const zoomBy = (f) => { this.zoom = Math.max(0.8, Math.min(this.maxZoom(), this.zoom * f)); this.dirty = true; };
      const touch = () => { if (this.playing) this.stop(); else this._land(); };
      this.cv.addEventListener("pointerdown", (e) => { touch(); pts.set(e.pointerId, [e.clientX, e.clientY]); this.cv.setPointerCapture(e.pointerId); moved = 0; pinch = 0; });
      this.cv.addEventListener("pointermove", (e) => {
        const p = pts.get(e.pointerId);
        if (!p) { this.cv.style.cursor = this._at(e) >= 0 ? "pointer" : "grab"; return; }
        const dx = e.clientX - p[0], dy = e.clientY - p[1];
        pts.set(e.pointerId, [e.clientX, e.clientY]);
        if (pts.size === 2) {
          const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]);
          if (pinch) zoomBy(d / pinch);
          pinch = d; moved = 99;
          return;
        }
        moved += Math.abs(dx) + Math.abs(dy);
        const deg = 1 / (this._r() * RAD);
        this.lon -= dx * deg / Math.max(0.3, Math.cos(this.lat * RAD));
        this.lat = Math.max(-85, Math.min(85, this.lat + dy * deg));
        this.dirty = true;
      });
      const up = (e) => {
        if (pts.delete(e.pointerId) && moved < 5 && e.type === "pointerup") {
          const i = this._at(e);
          if (i >= 0) { this.select(i); this.opts.onSelect?.(this.stops[i]); }
        }
        pinch = 0;
      };
      this.cv.addEventListener("pointerup", up);
      this.cv.addEventListener("pointercancel", up);
      this.cv.addEventListener("wheel", (e) => {   // maps sit inside scrolling pages: a plain wheel scrolls the page; Ctrl / ⌘ + wheel (and trackpad pinch) zooms
        if (!e.ctrlKey && !e.metaKey) {
          let h = this.el.querySelector(".wheel-hint");
          if (!h) { h = document.createElement("div"); h.className = "wheel-hint"; h.textContent = `${/Mac/.test(navigator.platform) ? "⌘" : "Ctrl"} + scroll to zoom`; this.el.appendChild(h); }
          h.classList.add("show"); clearTimeout(this._hintT); this._hintT = setTimeout(() => h.classList.remove("show"), 1200);
          return;
        }
        e.preventDefault(); touch(); zoomBy(Math.exp(-Math.max(-80, Math.min(80, e.deltaY)) * 0.0028)); }, { passive: false });
      this.cv.addEventListener("keydown", (e) => {
        const step = 12 / this.zoom, m = { ArrowLeft: [0, -step], ArrowRight: [0, step], ArrowUp: [step, 0], ArrowDown: [-step, 0] }[e.key];
        if (m) { e.preventDefault(); touch(); this.lat = Math.max(-85, Math.min(85, this.lat + m[0])); this.lon += m[1]; this.dirty = true; }
        else if (e.key === "+" || e.key === "=") { touch(); zoomBy(1.3); } else if (e.key === "-") { touch(); zoomBy(1 / 1.3); }
      });
      this.el.querySelector(".globe-ctl").addEventListener("click", (e) => {
        const g = e.target.dataset.g;
        if (!g) return;
        touch();
        if (g === "fit") this.fit(); else this.flyTo(this.lat, this.lon, Math.max(0.8, Math.min(this.maxZoom(), this.zoom * (g === "in" ? 2 : 1 / 2))), 250);
      });
    }
    _at(e) {
      const r = this.cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
      let best = -1, d = 18;
      this.hit.forEach((h) => { const q = Math.hypot(h.x - x, h.y - y); if (q < d) { d = q; best = h.i; } });
      return best;
    }
    _r() { return Math.min(this.w, this.h) * 0.43 * this.zoom; }
    // the globe zoom at which street-map level z (0 = the whole world in one square, 19 = a house) is shown at its own size
    zoomFor(z, lat = this.lat) { return (2 ** z) * 256 / (2 * Math.PI * Math.max(0.05, Math.cos(lat * RAD))) / (Math.min(this.w || 600, this.h || 400) * 0.43); }
    maxZoom() { return this.tiles ? this.zoomFor(19.3) : 14; }

    draw() {
      if (!this.w) return;
      this.dirty = false;
      const now = performance.now();
      if (this.fly) {
        const f = this.fly, t = Math.min(1, (now - f.at) / f.ms), e = ease(t);
        this.lat = f.a.lat + (f.b.lat - f.a.lat) * e; this.lon = f.a.lon + (f.b.lon - f.a.lon) * e;
        this.zoom = Math.exp(Math.log(f.a.zoom) + (Math.log(f.b.zoom) - Math.log(f.a.zoom)) * e) * (1 - f.dip * Math.sin(Math.PI * e));   // rises a little on long hauls
        if (t >= 1) this._land(true);
      }
      const c = this.cx2, { w, h, k } = this, cx = w / 2, cy = h / 2, R = this._r();
      const sl = Math.sin(this.lon * RAD), cl = Math.cos(this.lon * RAD), sp = Math.sin(this.lat * RAD), cp = Math.cos(this.lat * RAD);
      const eye = [cp * cl, cp * sl, sp];
      const at = (v) => [cx + R * (-sl * v[0] + cl * v[1]), cy - R * (-sp * cl * v[0] - sp * sl * v[1] + cp * v[2]), eye[0] * v[0] + eye[1] * v[1] + eye[2] * v[2]];
      c.setTransform(k, 0, 0, k, 0, 0);
      c.fillStyle = "#05080f"; c.fillRect(0, 0, w, h);
      this._stars(c, w, h);
      // the air around it, then the sea
      let g = c.createRadialGradient(cx, cy, R * 0.98, cx, cy, R * 1.13);
      g.addColorStop(0, "rgba(96,165,250,.55)"); g.addColorStop(0.35, "rgba(96,165,250,.16)"); g.addColorStop(1, "rgba(96,165,250,0)");
      c.fillStyle = g; c.beginPath(); c.arc(cx, cy, R * 1.13, 0, 7); c.fill();
      g = c.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
      g.addColorStop(0, "#2d6ea3"); g.addColorStop(0.6, "#174a7c"); g.addColorStop(1, "#0a2547");
      c.fillStyle = g; c.beginPath(); c.arc(cx, cy, R, 0, 7); c.fill();
      if (!WORLD) { c.fillStyle = "#cbd5e1"; c.font = "13px system-ui, sans-serif"; c.textAlign = "center"; c.fillText("Loading the map…", cx, cy); return; }

      const trace = (s, close) => {   // points behind the edge slide along it, so a country half out of sight keeps its shape
        const p = s.p;
        let open = false;
        for (let i = 0; i < s.n; i++) {
          const a = p[3 * i], b = p[3 * i + 1], d = p[3 * i + 2];
          let x = -sl * a + cl * b, y = -sp * cl * a - sp * sl * b + cp * d;
          if (eye[0] * a + eye[1] * b + eye[2] * d < 0) {
            if (!close) { open = false; continue; }
            const q = Math.hypot(x, y) || 1; x /= q; y /= q;
          }
          if (open) c.lineTo(cx + R * x, cy - R * y); else { c.moveTo(cx + R * x, cy - R * y); open = true; }
        }
        if (close) c.closePath();
      };
      const seen = (s) => s.wide || dot(s.c, eye) > -s.reach;
      c.lineJoin = "round"; c.lineWidth = 0.7;
      c.strokeStyle = "rgba(255,255,255,.30)";
      for (const s of WORLD.land) if (seen(s)) { c.beginPath(); trace(s, true); c.fillStyle = s.color; c.fill(); c.stroke(); }
      if (this.zoom > 1.7) {
        c.strokeStyle = `rgba(255,255,255,${Math.min(0.28, (this.zoom - 1.7) * 0.2)})`; c.beginPath();
        for (const s of WORLD.lines) if (seen(s)) trace(s, false);
        c.stroke();
      }
      // light from the upper left, darker towards the far edge
      g = c.createRadialGradient(cx - R * 0.4, cy - R * 0.45, R * 0.2, cx - R * 0.1, cy - R * 0.1, R * 1.15);
      g.addColorStop(0, "rgba(255,255,255,.10)"); g.addColorStop(0.5, "rgba(0,0,0,0)"); g.addColorStop(1, "rgba(2,6,16,.62)");
      c.fillStyle = g; c.beginPath(); c.arc(cx, cy, R + 0.5, 0, 7); c.fill();
      const street = this.tiles ? this._tiles(c, at) : 0;   // 0..1: how far the street map has faded in

      const boxes = [];
      const free = (x, y, bw, bh) => { if (boxes.some((b) => x < b[0] + b[2] && x + bw > b[0] && y < b[1] + b[3] && y + bh > b[1])) return false; boxes.push([x, y, bw, bh]); return true; };
      const inside = (p) => p[2] > 0.12 && p[0] > -40 && p[0] < w + 40 && p[1] > 0 && p[1] < h;
      const marks = this.stops.map((s) => at(s.v));
      marks.forEach((p) => { if (p[2] > 0) boxes.push([p[0] - 13, p[1] - 13, 26, 26]); });
      this._path(c, at, now);
      this._marks(c, marks, w, boxes);
      c.textAlign = "center"; c.textBaseline = "middle"; c.lineWidth = 3; c.strokeStyle = "rgba(4,10,22,.75)";
      if (this.zoom > 1.5 && street < 0.6) for (const t of WORLD.cities) {
        if (this.zoom < CITY_ZOOM[t.t]) break;
        const p = at(t.v);
        if (!inside(p)) continue;
        c.font = `${t.t < 2 ? 12 : 11}px system-ui, sans-serif`;
        const bw = c.measureText(t.n).width;
        if (!free(p[0] - bw / 2 - 4, p[1] - 18, bw + 8, 20)) continue;
        c.fillStyle = "rgba(255,255,255,.8)"; c.beginPath(); c.arc(p[0], p[1], 1.7, 0, 7); c.fill();
        c.strokeText(t.n, p[0], p[1] - 10); c.fillStyle = "rgba(240,246,255,.86)"; c.fillText(t.n, p[0], p[1] - 10);
      }
      c.font = "600 11px system-ui, sans-serif";
      if (this.zoom < 5) for (const t of WORLD.names) {
        if (t.r > 1 + this.zoom) continue;
        const p = at(t.v), n = t.n.toUpperCase(), bw = c.measureText(n).width;
        if (!inside(p) || !free(p[0] - bw / 2, p[1] - 8, bw, 16)) continue;
        c.strokeText(n, p[0], p[1]); c.fillStyle = "rgba(226,236,250,.6)"; c.fillText(n, p[0], p[1]);
      }
    }

    // Street maps: the squares around the middle of the view, each drawn onto the globe through three of its projected
    // corners (close in, the globe is flat enough for that to be exact to the pixel). A square still loading is stood in for
    // by the closest bigger square already here, so zooming never flashes blank.
    _tiles(c, at) {
      const zf = Math.log2(this._r() * Math.cos(this.lat * RAD) * 2 * Math.PI / 256);
      const fade = Math.max(0, Math.min(1, zf - 5.5));
      this.attr.hidden = !fade;
      if (!fade) return 0;
      const z = Math.max(0, Math.min(19, Math.round(zf))), n = 2 ** z, k = this.k;
      const lonOf = (x) => x / n * 360 - 180, latOf = (y) => Math.atan(Math.sinh(Math.PI * (1 - 2 * y / n))) / RAD;
      const s = Math.sin(this.lat * RAD), fx = ((((this.lon + 180) / 360) % 1 + 1) % 1) * n;
      const fy = (0.5 - Math.log((1 + s) / (1 - s)) / (4 * Math.PI)) * n;
      const px = 256 * 2 ** (zf - z), rx = Math.ceil(this.w / 2 / px) + 1, ry = Math.ceil(this.h / 2 / px) + 1;
      c.save(); c.globalAlpha = fade;
      for (let j = Math.floor(fy) - ry; j <= Math.floor(fy) + ry; j++) {
        if (j < 0 || j >= n) continue;
        for (let i = Math.floor(fx) - rx; i <= Math.floor(fx) + rx; i++) {
          if (at(vec(latOf(j + 0.5), lonOf(i + 0.5)))[2] <= 0) continue;
          const t = this._tile(z, ((i % n) + n) % n, j);
          if (!t) continue;
          // further out the globe's curve shows inside one square, so it's drawn in pieces (each flat enough to be exact)
          const S = z <= 8 ? 8 : z <= 11 ? 4 : z <= 13 ? 2 : 1, D = 256 / S, cw = t.sw / S;
          for (let b = 0; b < S; b++) {
            const la = latOf(j + b / S), lb = latOf(j + (b + 1) / S);
            for (let a = 0; a < S; a++) {
              const p0 = at(vec(la, lonOf(i + a / S))), p1 = at(vec(la, lonOf(i + (a + 1) / S))), p2 = at(vec(lb, lonOf(i + a / S)));
              if (p0[2] <= 0) continue;
              c.setTransform(k * (p1[0] - p0[0]) / D, k * (p1[1] - p0[1]) / D, k * (p2[0] - p0[0]) / D, k * (p2[1] - p0[1]) / D, k * p0[0], k * p0[1]);
              c.drawImage(t.im, t.sx + a * cw, t.sy + b * cw, cw, cw, 0, 0, D + 0.6, D + 0.6);   // a hair over, so pieces meet without a seam
            }
          }
        }
      }
      c.restore();
      return fade;
    }
    _tile(z, x, y) {   // the picture for a square (loading it if need be), else the part of a bigger square that covers it
      const key = `${z}/${x}/${y}`;
      let e = this.tcache.get(key);
      if (!e && this.tbusy < 8) {
        e = { im: new Image(), ok: false };
        this.tbusy++;
        e.im.onload = () => { e.ok = true; this.tbusy--; this.dirty = true; };
        e.im.onerror = () => { e.bad = true; this.tbusy--; };
        e.im.src = this.tiles(z, x, y);
        this.tcache.set(key, e);
        if (this.tcache.size > 600) for (const [kk, v] of this.tcache) { if (v.ok || v.bad) { this.tcache.delete(kk); if (this.tcache.size <= 500) break; } }
      } else if (e) { this.tcache.delete(key); this.tcache.set(key, e); }   // recently used stays
      if (e && e.ok) return { im: e.im, sx: 0, sy: 0, sw: 256 };
      for (let d = 1; d <= 6 && d <= z; d++) {
        const p = this.tcache.get(`${z - d}/${x >> d}/${y >> d}`);
        if (p && p.ok) { const sw = 256 / 2 ** d; return { im: p.im, sx: (x - ((x >> d) << d)) * sw, sy: (y - ((y >> d) << d)) * sw, sw }; }
      }
      return null;
    }

    _stars(c, w, h) {
      c.fillStyle = "#fff";
      for (let i = 0; i < 130; i++) {   // the same sky every time
        const a = Math.sin(i * 127.1) * 43758.5453, b = Math.sin(i * 311.7) * 24634.6345;
        c.globalAlpha = 0.12 + 0.5 * Math.abs(Math.sin(i * 3.3));
        c.fillRect((a - Math.floor(a)) * w, (b - Math.floor(b)) * h, i % 9 ? 1 : 1.8, i % 9 ? 1 : 1.8);
      }
      c.globalAlpha = 1;
    }

    _path(c, at, now) {
      const r2 = (this._r()) ** 2, cx = this.w / 2, cy = this.h / 2;
      const shown = (p) => p[2] > 0 || (p[0] - cx) ** 2 + (p[1] - cy) ** 2 > r2;   // in front, or lifted above the edge
      c.lineCap = "round";
      for (const l of this.legs) {
        const pts = l.pts.map(at), col = COLOR[l.level] || COLOR.ok;
        for (const [lw, alpha] of [[8, 0.18], [2.6, 1]]) {
          c.lineWidth = lw; c.globalAlpha = alpha; c.strokeStyle = col;
          c.setLineDash(l.approx && lw < 4 ? [5, 6] : []);
          c.beginPath();
          let on = false;
          pts.forEach((p) => { if (!shown(p)) { on = false; return; } if (on) c.lineTo(p[0], p[1]); else { c.moveTo(p[0], p[1]); on = true; } });
          c.stroke();
        }
      }
      c.setLineDash([]); c.globalAlpha = 1;
      if (!this.legs.length || still()) return;
      const t = (now - this.t0) % this.loop, l = this.legs.find((x) => t >= x.from && t < x.to);
      if (!l) return;
      const f = (t - l.from) / (l.to - l.from) * (l.pts.length - 1), i = Math.floor(f), a = l.pts[i], b = l.pts[Math.min(i + 1, l.pts.length - 1)];
      const p = at(a.map((x, q) => x + (b[q] - x) * (f - i)));
      if (!shown(p)) return;
      c.fillStyle = "#fff"; c.shadowColor = COLOR[l.level] || COLOR.ok; c.shadowBlur = 14;
      c.beginPath(); c.arc(p[0], p[1], 4.5, 0, 7); c.fill(); c.shadowBlur = 0;
    }

    _marks(c, marks, w, boxes) {
      this.hit = [];
      c.textBaseline = "middle";
      const order = marks.map((_, i) => i).sort((a, b) => (a === this.sel) - (b === this.sel));   // the picked one on top
      for (const i of order) {
        const s = this.stops[i], [x, y, z] = marks[i];
        if (z <= 0) continue;
        this.hit.push({ i, x, y });
        const sel = i === this.sel, r = sel ? 13 : 10, col = COLOR[s.level] || COLOR.ok;
        c.globalAlpha = Math.min(1, 0.35 + z * 3);
        c.beginPath(); c.arc(x, y, r, 0, 7);
        c.fillStyle = s.approx ? "rgba(9,16,30,.85)" : col; c.fill();
        c.lineWidth = sel ? 3 : 2; c.strokeStyle = s.approx ? col : "#fff"; c.setLineDash(s.approx ? [3, 3] : []); c.stroke(); c.setLineDash([]);
        c.fillStyle = s.approx ? "#fff" : "#06101f"; c.font = `700 ${sel ? 12 : 10.5}px system-ui, sans-serif`; c.textAlign = "center";
        c.fillText(s.n, x, y + 0.5);
        c.font = "600 12px system-ui, sans-serif"; c.textAlign = "left";
        const t1 = s.label, t2 = s.sub || "", tw = Math.max(c.measureText(t1).width, c.measureText(t2).width) + 14;
        const right = x + r + 6 + tw < w, spots = right ? [[x + r + 6, y - 17], [x - r - 6 - tw, y - 17], [x - tw / 2, y + r + 5], [x - tw / 2, y - r - 39]] : [[x - r - 6 - tw, y - 17], [x - tw / 2, y + r + 5], [x - tw / 2, y - r - 39]];
        const at = spots.find(([a, b]) => a > 3 && a + tw < w - 3 && !boxes.some((q) => a < q[0] + q[2] && a + tw > q[0] && b < q[1] + q[3] && b + 34 > q[1])) || (sel ? spots[0] : null);
        if (at) {
          boxes.push([at[0], at[1], tw, 34]);
          c.fillStyle = "rgba(6,12,24,.82)"; c.beginPath(); c.roundRect(at[0], at[1], tw, 34, 7); c.fill();
          c.fillStyle = "#f1f5f9"; c.fillText(t1, at[0] + 7, at[1] + 11);
          c.fillStyle = s.level === "bad" || s.level === "warn" ? col : "#a8b6ca"; c.font = "11px system-ui, sans-serif"; c.fillText(t2, at[0] + 7, at[1] + 25);
        }
        c.globalAlpha = 1;
      }
    }
  }
  window.Globe = Globe;
})();
