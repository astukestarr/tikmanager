"use strict";
// Finds the walls, doors and windows in a picture of a floor plan, for the floor plan editor (floorplan.js). It runs
// entirely in the browser: a client's drawing is never sent anywhere, not even to TikManager. No library, no AI - it
// looks for what drawings have in common:
//   walls    long straight bars, left-right or up-down: solid, or two (or more) parallel lines close together
//   doors    a quarter circle that swings from a wall, with the door itself drawn along one side of it
//   windows  stretches of a wall with extra lines inside it (or thin lines bridging two solid walls)
// Furniture, machines, text and measurements are mostly single thin lines, or don't join on to the walls, so they're left
// out. The result is a draft for a person to check. Everything is in pixels of the picture given to scan().
window.WallScan = (function () {
  const MAXT = 26;   // the thickest wall (px, in a picture about 2000 px across)
  const median = (a) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[s.length >> 1] : 0; };

  // dark lines on a lighter background -> 1 / 0. Each pixel is compared with its surroundings, so a grey scan or a
  // photo with a shadow across it still works.
  function inkOf(grey, W, H) {
    const I = new Float64Array((W + 1) * (H + 1)), R = 30, out = new Uint8Array(W * H);
    for (let y = 0; y < H; y++) { let s = 0; for (let x = 0; x < W; x++) { s += grey[y * W + x]; I[(y + 1) * (W + 1) + x + 1] = I[y * (W + 1) + x + 1] + s; } }
    for (let y = 0; y < H; y++) {
      const y1 = Math.max(0, y - R), y2 = Math.min(H, y + R + 1);
      for (let x = 0; x < W; x++) {
        const x1 = Math.max(0, x - R), x2 = Math.min(W, x + R + 1);
        const m = (I[y2 * (W + 1) + x2] - I[y1 * (W + 1) + x2] - I[y2 * (W + 1) + x1] + I[y1 * (W + 1) + x1]) / ((x2 - x1) * (y2 - y1));
        if (grey[y * W + x] < m - 42) out[y * W + x] = 1;
      }
    }
    return out;
  }
  function flip(a, W, H) { const o = new a.constructor(W * H); for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) o[x * H + y] = a[y * W + x]; return o; }

  // only the ink that's part of a left-right line (at least `min` px long; it may drift up or down a pixel on the way)
  function lines(ink, W, H, min) {
    const out = new Uint8Array(W * H);
    for (let y = 0; y < H; y++) {
      let from = -1, last = -9;
      const end = () => { if (from >= 0 && last - from >= min) for (let x = from; x <= last; x++) if (ink[y * W + x]) out[y * W + x] = 1; };
      for (let x = 0; x < W; x++) {
        const i = y * W + x;
        if (!(ink[i] || (y && ink[i - W]) || (y < H - 1 && ink[i + W]))) continue;
        if (x - last > 2) { end(); from = x; }
        last = x;
      }
      end();
    }
    return out;
  }
  // the runs of line pixels down one column: [[top, bottom], ...]
  function runsDown(m, W, H, x) {
    const r = []; let a = -1;
    for (let y = 0; y <= H; y++) { const on = y < H && m[y * W + x]; if (on && a < 0) a = y; else if (!on && a >= 0) { r.push([a, y - 1]); a = -1; } }
    return r;
  }
  // how this drawing is made: how thick a plain line is, how far apart a wall's two lines are, and whether walls are solid
  function style(passes) {
    const thick = new Float64Array(MAXT + 2), gap = new Float64Array(MAXT + 2);
    for (const p of passes) for (let x = 0; x < p.W; x += 2) {
      const r = runsDown(p.mask, p.W, p.H, x);
      r.forEach(([a, b], i) => {
        if (b - a <= MAXT) thick[b - a + 1]++;
        if (i && a - r[i - 1][1] - 1 <= MAXT) gap[a - r[i - 1][1] - 1]++;
      });
    }
    let line = 1; for (let i = 1; i < 12; i++) if (thick[i] > thick[line]) line = i;
    const thin = thick.slice(1, line + 3).reduce((s, v) => s + v, 0), fat = thick.slice(Math.max(line + 3, 6)).reduce((s, v) => s + v, 0);
    const solid = line >= 6 || fat > thin * 0.25;
    if (line >= 6) line = 2;
    let half = gap.slice(2).reduce((s, v) => s + v, 0) / 2, g = 2;
    for (; g < MAXT && (half -= gap[g]) > 0; g++);
    return { line, solid, minT: solid ? Math.max(6, line + 3) : Math.max(4, line + 2), gap: Math.min(Math.max(g * 2, 7), 14) };
  }
  // bars across the picture: [{a, b (along), c (centre), t (thickness), solid, inside: how dark it is between its edges}]
  function bars(p, sty) {
    const open = [], done = [], { W, H, mask, grey } = p;
    for (let x = 0; x < W; x++) {
      const r = runsDown(mask, W, H, x), here = [];
      for (let i = 0; i < r.length; i++) {
        const top = r[i][0]; let bot = r[i][1], n = 1;
        while (i + 1 < r.length && r[i + 1][0] - bot - 1 <= sty.gap) { bot = r[++i][1]; n++; }
        const t = bot - top + 1; if (t < sty.minT || t > (sty.maxT || MAXT)) continue;
        let s = 0; for (let y = top + 2; y <= bot - 2; y++) s += 255 - grey[y * W + x];
        here.push({ c: (top + bot) / 2, t, n, dark: s / Math.max(1, t - 4) });
      }
      for (const h of here) {
        let best = null;
        for (const o of open) if (!o.hit && (!sty.solid || (o.ns[o.ns.length - 1] === 1) === (h.n === 1)) && Math.abs(o.c - h.c) <= 2.5 && Math.abs(o.t - h.t) <= 4 && (!best || Math.abs(o.c - h.c) < Math.abs(best.c - h.c))) best = o;
        if (!best) { best = { a: x, cs: [], ts: [], ns: [], inside: [] }; open.push(best); }
        best.hit = true; best.b = x; best.c = best.cs.length ? best.c * 0.7 + h.c * 0.3 : h.c; best.t = h.t;
        best.cs.push(h.c); best.ts.push(h.t); best.ns.push(h.n); best.inside[x - best.a] = h.dark;
      }
      for (let i = open.length - 1; i >= 0; i--) { const o = open[i]; if (!o.hit && x - o.b > 6) { done.push(o); open.splice(i, 1); } o.hit = false; }
    }
    return done.concat(open).filter((o) => o.b - o.a >= 14 && o.cs.length > (o.b - o.a) * 0.7)
      .map((o) => ({ a: o.a, b: o.b, c: median(o.cs), t: median(o.ts), solid: median(o.ns) === 1, inside: o.inside }));
  }
  // bars in one line with only a small break between them are one wall
  function join(list, gap) {
    const out = [];
    for (const w of [...list].sort((p, q) => p.a - q.a)) {
      const m = out.find((o) => Math.abs(o.c - w.c) <= 3.5 && w.a - o.b <= gap && w.a >= o.a);
      if (!m) { out.push({ ...w, inside: [...w.inside] }); continue; }
      w.inside.forEach((v, i) => { m.inside[w.a - m.a + i] = v; });
      const l1 = m.b - m.a, l2 = w.b - w.a;
      m.c = (m.c * l1 + w.c * l2) / (l1 + l2 || 1); m.t = l1 > l2 ? m.t : w.t; m.b = Math.max(m.b, w.b); m.solid = m.solid && w.solid;
    }
    return out;
  }
  // Inside walls drawn as one line. Only a line that's clearly heavier than the drawing's thin lines (grids, machines,
  // floor markings) and runs all the way from one wall to another counts.
  function partitions(P, sty) {
    const list = P.map((p) => {
      const strength = (w) => {
        const v = [];
        for (let x = w.a + 2; x < w.b; x += 3) { const c = []; for (let y = Math.max(0, Math.round(w.c) - 6); y <= Math.min(p.H - 1, Math.round(w.c) + 6); y++) c.push(p.grey[y * p.W + x]); const bg = Math.max(...c) - 18; v.push(c.reduce((s, k) => s + Math.max(0, bg - k), 0)); }
        return median(v);
      };
      return join(bars(p, { gap: 0, minT: 1, maxT: sty.line + 3 }), 12).filter((w) => w.b - w.a >= 40).map((w) => ({ ...w, p, s: strength(w) }));
    }).flat();
    if (sty.solid || !list.length) return;   // next to solid walls a single line is furniture
    const on = (w) => w.p.walls.some((q) => Math.abs(q.c - w.c) <= q.t / 2 + 2 && q.a < w.b - 10 && q.b > w.a + 10);
    const usual = median(list.filter(on).map((w) => w.s)); if (!usual) return;   // how heavy the lines of the walls found so far are
    let todo = list.filter((w) => w.s >= usual * 0.75 && !w.p.walls.some((q) => Math.abs(q.c - w.c) < MAXT * 0.6 && Math.min(q.b, w.b) - Math.max(q.a, w.a) > (w.b - w.a) * 0.5));
    for (let again = true; again;) {   // a partition can end at another partition
      again = false;
      todo = todo.filter((w) => {
        const cross = (w.p === P[0] ? P[1] : P[0]).walls.filter((q) => q.c >= w.a - 30 && q.c <= w.b + 30 && w.c >= q.a - 14 && w.c <= q.b + 14).map((q) => q.c);
        const a = Math.min(...cross), b = Math.max(...cross);   // (a door at the end of it leaves a gap; it may run on a little into what stands beyond)
        if (b - a < 40 || a - w.a > 32 || w.b - b > 32 || b - a < (w.b - w.a) * 0.7) return true;
        w.p.walls.push({ a: Math.max(w.a, a), b: Math.min(w.b, b), c: w.c, t: w.t, solid: false, inside: [] }); again = true; return false;
      });
    }
  }
  // stretches of a wall that are clearly darker inside than the rest of it: windows drawn as extra lines
  function windowsIn(w) {
    const n = w.b - w.a + 1, v = []; for (let i = 0; i < n; i++) v.push(w.inside[i] ?? -1);
    const known = v.filter((x) => x >= 0), base = [...known].sort((p, q) => p - q)[Math.floor(known.length * 0.35)] || 0, out = [];
    const s = v.map((_, i) => { const k = v.slice(Math.max(0, i - 3), i + 4).filter((x) => x >= 0); return k.length ? median(k) : 0; });
    let a = -1, off = 0;
    for (let i = 0; i <= n; i++) {
      const on = i < n && s[i] > base + 28;
      if (on) { if (a < 0) a = i; off = 0; } else if (a >= 0 && (++off > 4 || i === n)) { if (i - off - a >= 20) out.push([w.a + a, w.a + i - off]); a = -1; }
    }
    const len = out.reduce((t, [p, q]) => t + q - p, 0);
    return len > n * 0.6 ? [] : out;   // dark nearly all along: that's just how the wall is drawn
  }

  // Doors: try every spot along a wall as the hinge, both ways and both sides, at every likely size. `ink` is dark pixels
  // in the wall's own direction (along, across). Returns [{a, b, side, score}]
  function doorsOn(ink, W, H, w, reach) {
    const at = (x, y) => { x = Math.round(x); y = Math.round(y); return x > 0 && y > 0 && x < W - 1 && y < H - 1 && (ink[y * W + x] || ink[y * W + x - 1] || ink[y * W + x + 1] || ink[(y - 1) * W + x] || ink[(y + 1) * W + x]) ? 1 : 0; };
    const raw = (x, y) => { x = Math.round(x); y = Math.round(y); return x >= 0 && y >= 0 && x < W && y < H ? ink[y * W + x] : 0; };
    const N = 14, cs = [], sn = []; for (let i = 0; i < N; i++) { const t = (i + 1.5) / (N + 2) * Math.PI / 2; cs.push(Math.cos(t)); sn.push(Math.sin(t)); }
    const found = [];
    for (const side of [-1, 1]) for (let off = -Math.ceil(w.t / 2) - 1; off <= w.t / 2 + 1; off++) for (let h = Math.max(2, w.a - reach); h <= Math.min(W - 2, w.b + reach); h++) for (const dir of [-1, 1]) {
      const y0 = w.c + side * off;
      for (let r = 20; r <= 74; r += 1) {
        const end = h + dir * r; if (end < w.a - reach || end > w.b + reach) break;
        if (!(at(h + dir * r * cs[6], y0 + side * r * sn[6]) && at(h + dir * r * cs[3], y0 + side * r * sn[3]) && at(h + dir * r * cs[10], y0 + side * r * sn[10]))) continue;
        let arc = 0, near = 0, leaf = 0, k = 0, sharp = 0, line = 0;
        for (let i = 0; i < N; i++) {
          arc += at(h + dir * r * cs[i], y0 + side * r * sn[i]); line += raw(h + dir * r * cs[i], y0 + side * r * sn[i]);
          near += raw(h + dir * (r - 6) * cs[i], y0 + side * (r - 6) * sn[i]) + raw(h + dir * (r + 6) * cs[i], y0 + side * (r + 6) * sn[i]);
        }
        if (arc < N - 2 || near > N * 0.35 || line < N * 0.5) continue;   // one thin curve, not shading or text
        for (let d = w.t / 2 + 3; d < r - 2; d += 2) { k++; leaf += at(h, y0 + side * d); sharp += raw(h, y0 + side * d) * N * 2 / r; }   // the door itself, standing open
        leaf /= k || 1; if (leaf < 0.75) continue;
        found.push({ a: Math.min(h, end), b: Math.max(h, end), side, score: arc / N + leaf + (line + sharp) / N - near / N * 0.6 - Math.max(0, Math.abs(off) - w.t / 2 + 1) * 0.3 });
      }
    }
    const out = [];
    for (const d of found.sort((p, q) => q.score - p.score)) if (!out.some((o) => d.a < o.b - 3 && d.b > o.a + 3)) out.push(d);
    return out;
  }

  // Everything found, as [{o: "h" | "v", c, a, b, t, kind}] (c: where the line runs, a-b: from where to where)
  function scan(img) {
    const { width: W, height: H, data } = img, grey = new Uint8Array(W * H);
    for (let i = 0, j = 0; i < grey.length; i++, j += 4) { const k = data[j + 3] / 255; grey[i] = (0.3 * data[j] + 0.59 * data[j + 1] + 0.11 * data[j + 2]) * k + 255 * (1 - k); }
    const ink = inkOf(grey, W, H), P = [{ o: "h", W, H, ink, grey }, { o: "v", W: H, H: W, ink: flip(ink, W, H), grey: flip(grey, W, H) }];
    for (const p of P) p.mask = lines(p.ink, p.W, p.H, 22);
    const sty = style(P);
    let walls = [];
    for (const p of P) {
      let found = bars(p, sty);
      if (sty.solid) {   // solid walls: thin double lines in line with them, filling a break, are windows; the rest is furniture
        const sol = join(found.filter((w) => w.solid), 12), thin = found.filter((w) => !w.solid);
        p.walls = sol; p.win = [];
        for (const w of join(thin, 8)) {
          const L = sol.filter((s) => Math.abs(s.c - w.c) <= Math.max(5, s.t / 2));
          if (L.some((s) => Math.abs(s.b - w.a) < 14) && L.some((s) => Math.abs(s.a - w.b) < 14)) p.win.push(w);
        }
      } else {
        p.walls = join(found, 12);
        p.win = p.walls.flatMap((w) => windowsIn(w).map(([a, b]) => ({ a, b, c: w.c, t: w.t })));
      }
      p.walls = p.walls.filter((w) => w.b - w.a >= Math.max((W + H) * 0.008, w.t * 1.8)); p.raw = found;
    }
    partitions(P, sty);
    for (const p of P) {
      p.doors = [];
      for (const w of p.walls) if (w.b - w.a >= 24) for (const d of doorsOn(p.ink, p.W, p.H, w, 78)) {
        if (!p.doors.some((q) => Math.abs(q.c - w.c) < 14 && d.a < q.b - 3 && d.b > q.a + 3)) {
          const drawn = p.raw.reduce((s, q) => s + (Math.abs(q.c - w.c) <= 4 ? Math.max(0, Math.min(q.b, d.b) - Math.max(q.a, d.a)) : 0), 0) / (d.b - d.a);
          p.doors.push({ ...d, p, c: w.c, t: w.t, score: d.score - drawn * 0.5 });   // a wall usually stops at its door
        }
      }
    }
    // a door in a corner swings from one wall against the other: keep it in the wall that's open there
    const box = (d) => { const r = d.b - d.a, y = d.side < 0 ? [d.c - r, d.c] : [d.c, d.c + r]; return d.p.o === "h" ? [d.a, y[0], d.b, y[1]] : [y[0], d.a, y[1], d.b]; };
    const same = (p, q) => { const a = box(p), b = box(q), w = Math.min(a[2], b[2]) - Math.max(a[0], b[0]), h = Math.min(a[3], b[3]) - Math.max(a[1], b[1]); return w > 0 && h > 0 && w * h > 0.45 * Math.min((a[2] - a[0]) * (a[3] - a[1]), (b[2] - b[0]) * (b[3] - b[1])); };
    for (const d of P[0].doors) for (const q of P[1].doors) if (!d.gone && !q.gone && same(d, q)) (d.score < q.score ? d : q).gone = true;
    const usual = median(P.flatMap((p) => p.doors.filter((d) => !d.gone).map((d) => d.b - d.a)));   // doors in a building are much of a size
    for (const p of P) {
      p.doors = p.doors.filter((d) => !d.gone && d.b - d.a > usual * 0.65 && d.b - d.a < usual * 2);
      for (const w of p.walls) walls.push({ o: p.o, c: w.c, a: w.a, b: w.b, t: w.t, kind: "wall" });
      for (const w of p.win) walls.push({ o: p.o, c: w.c, a: w.a, b: w.b, t: w.t, kind: "window" });
      for (const w of p.doors) walls.push({ o: p.o, c: w.c, a: w.a, b: w.b, t: w.t, kind: "door" });
    }
    walls = tidy(walls, W, H);
    return { w: W, h: H, walls, style: sty };
  }

  // Put walls in line with each other, run their ends into the walls they meet, cut the doors and windows out of them, and
  // leave out what isn't joined to the building.
  function tidy(all, W, H) {
    const T = median(all.filter((w) => w.kind === "wall").map((w) => w.t)) || 6, near = Math.max(12, T * 2);
    for (const o of ["h", "v"]) {   // one position for walls (nearly) in line
      const L = all.filter((w) => w.o === o).sort((p, q) => p.c - q.c); let i = 0;
      while (i < L.length) {
        let j = i; while (j + 1 < L.length && L[j + 1].c - L[j].c <= Math.max(3, T * 0.7) && L[j + 1].c - L[i].c <= Math.max(6, T * 1.3)) j++;
        let s = 0, n = 0; for (let k = i; k <= j; k++) { const l = L[k].b - L[k].a; s += L[k].c * l; n += l; }
        for (let k = i; k <= j; k++) L[k].c = Math.round(s / (n || 1) * 2) / 2;
        i = j + 1;
      }
    }
    // full lines: walls, doors and windows in one line and touching, as one
    const spans = (o) => {
      const out = [];
      for (const w of all.filter((x) => x.o === o).sort((p, q) => p.c - q.c || p.a - q.a)) {
        let l = out[out.length - 1];
        if (l && l.c === w.c && w.a - l.b <= near * 1.5) { l.b = Math.max(l.b, w.b); } else out.push(l = { o, c: w.c, a: w.a, b: w.b, wall: 0, door: 0 });
        if (w.kind !== "window") l[w.kind] += w.b - w.a;
      }
      return out.filter((s) => s.wall);
    };
    let S = [...spans("h"), ...spans("v")];
    for (const s of S) for (const end of ["a", "b"]) {   // an end close to a crossing wall meets it (a long wall reaches further)
      let best = null; const near = Math.min(Math.max(12, T * 2, (s.b - s.a) * 0.15), (W + H) * 0.011);
      for (const q of S) if (q.o !== s.o && s.c >= q.a - near && s.c <= q.b + near && Math.abs(q.c - s[end]) <= near && (best == null || Math.abs(q.c - s[end]) < Math.abs(best - s[end]))) best = q.c;
      if (best != null) s[end] = best;
    }
    for (const s of S) for (const end of ["a", "b"]) {   // a wall doesn't end in a door that leads nowhere: stop at the wall before it
      if (S.some((q) => q.o !== s.o && Math.abs(q.c - s[end]) < 1 && s.c >= q.a - near && s.c <= q.b + near)) continue;
      const d = all.find((w) => w.kind === "door" && w.o === s.o && w.c === s.c && Math.abs(w[end] - s[end]) < 3); if (!d) continue;
      const q = S.find((x) => x.o !== s.o && x.c >= d.a - near && x.c <= d.b + near && s.c >= x.a - near && s.c <= x.b + near);
      if (q) { s[end] = q.c; s.door -= d.b - d.a; }
    }
    S = S.filter((s) => s.b - s.a >= 12 && s.wall >= (s.b - s.a - s.door) * 0.6);   // mostly seen, not mostly guessed
    // groups of walls that touch; small ones off on their own are furniture, labels or a legend
    const id = S.map((_, i) => i), root = (i) => { while (id[i] !== i) i = id[i]; return i; };
    for (let i = 0; i < S.length; i++) for (let j = i + 1; j < S.length; j++) {
      const p = S[i], q = S[j];
      const hit = p.o !== q.o ? p.c >= q.a - 4 && p.c <= q.b + 4 && q.c >= p.a - 4 && q.c <= p.b + 4 : Math.abs(p.c - q.c) < near && p.a < q.b + 4 && q.a < p.b + 4;
      if (hit) id[root(i)] = root(j);
    }
    const size = {}; S.forEach((s, i) => { const r = root(i); size[r] = (size[r] || 0) + s.b - s.a; });
    const most = Math.max(0, ...Object.values(size));
    S = S.filter((_, i) => size[root(i)] >= Math.max(most * 0.12, (W + H) * 0.04));
    // a short piece that only touches at one end is more often a label or a fitting than a wall
    const touches = (s, e) => S.some((q) => q !== s && q.o !== s.o && Math.abs(q.c - s[e]) < 1 && s.c >= q.a - 1 && s.c <= q.b + 1);
    S = S.filter((s) => s.b - s.a >= (W + H) * 0.024 || (touches(s, "a") && touches(s, "b")));
    const out = [];
    for (const s of S) {
      const holes = all.filter((w) => w.kind !== "wall" && w.o === s.o && w.c === s.c && w.b > s.a + 4 && w.a < s.b - 4)
        .sort((p, q) => (p.kind === q.kind ? p.a - q.a : p.kind === "door" ? -1 : 1)), keep = [];
      for (const h of holes) { const a = Math.max(h.a, s.a), b = Math.min(h.b, s.b); if (b - a > 10 && !keep.some((k) => a < k.b && b > k.a)) keep.push({ o: s.o, c: s.c, a, b, kind: h.kind }); }
      let t = s.a;
      for (const k of keep.sort((p, q) => p.a - q.a)) { if (k.a - t > 3) out.push({ o: s.o, c: s.c, a: t, b: k.a, kind: "wall" }); out.push(k); t = k.b; }
      if (s.b - t > 3) out.push({ o: s.o, c: s.c, a: t, b: s.b, kind: "wall" });
    }
    return out;
  }

  // The closed-in spaces a set of walls makes. segs: [[x1, y1, x2, y2, kind], ...], left-right and up-down only count.
  // The plan is cut into cells along every wall; cells with no wall between them belong together.
  function spaces(segs, tol) {
    const H = [], V = [];
    for (const [x1, y1, x2, y2] of segs) {
      if (Math.abs(y1 - y2) <= tol) H.push({ c: (y1 + y2) / 2, a: Math.min(x1, x2), b: Math.max(x1, x2) });
      else if (Math.abs(x1 - x2) <= tol) V.push({ c: (x1 + x2) / 2, a: Math.min(y1, y2), b: Math.max(y1, y2) });
    }
    const grid = (L, M) => { const v = [...L.map((w) => w.c), ...M.flatMap((w) => [w.a, w.b])].sort((a, b) => a - b), out = []; for (const x of v) if (!out.length || x - out[out.length - 1] > tol) out.push(x); return out; };
    const X = grid(V, H), Y = grid(H, V), nx = X.length - 1, ny = Y.length - 1;
    if (nx < 1 || ny < 1) return { regions: [], X, Y };
    const cover = (L, c, a, b) => { let n = 0; for (const w of L) if (Math.abs(w.c - c) <= tol) n += Math.max(0, Math.min(w.b, b) - Math.max(w.a, a)); return n >= (b - a) * 0.6; };
    const id = new Int32Array(nx * ny).fill(-1), regions = [];
    const wallL = [], wallT = [];   // is there a wall on the left / top side of cell (i, j)?
    for (let j = 0; j <= ny; j++) for (let i = 0; i <= nx; i++) {
      wallL[j * (nx + 1) + i] = j < ny && cover(V, X[i], Y[j], Y[j + 1]); wallT[j * (nx + 1) + i] = i < nx && cover(H, Y[j], X[i], X[i + 1]);
    }
    for (let s = 0; s < id.length; s++) {
      if (id[s] >= 0) continue;
      const n = regions.length, cells = [], todo = [s]; let outside = false; id[s] = n;
      while (todo.length) {
        const c = todo.pop(), i = c % nx, j = (c - i) / nx; cells.push(c);
        const step = (ii, jj, wall) => { if (wall) return; if (ii < 0 || jj < 0 || ii >= nx || jj >= ny) { outside = true; return; } const k = jj * nx + ii; if (id[k] < 0) { id[k] = n; todo.push(k); } };
        step(i - 1, j, wallL[j * (nx + 1) + i]); step(i + 1, j, wallL[j * (nx + 1) + i + 1]);
        step(i, j - 1, wallT[j * (nx + 1) + i]); step(i, j + 1, wallT[(j + 1) * (nx + 1) + i]);
      }
      regions.push({ cells, outside });
    }
    for (const r of regions) {
      r.box = [Infinity, Infinity, -Infinity, -Infinity]; r.area = 0;
      for (const c of r.cells) { const i = c % nx, j = (c - i) / nx; r.area += (X[i + 1] - X[i]) * (Y[j + 1] - Y[j]); r.box = [Math.min(r.box[0], X[i]), Math.min(r.box[1], Y[j]), Math.max(r.box[2], X[i + 1]), Math.max(r.box[3], Y[j + 1])]; }
    }
    return { regions, X, Y, id, nx, ny };
  }
  // the enclosed space round a point: {box, whole: is it (nearly) a plain rectangle}, or null when it's open to the outside
  function spaceAt(segs, x, y, tol) {
    const g = spaces(segs, tol); if (!g.id) return null;
    const i = g.X.findIndex((v, k) => k < g.nx && x >= v && x < g.X[k + 1]), j = g.Y.findIndex((v, k) => k < g.ny && y >= v && y < g.Y[k + 1]);
    if (i < 0 || j < 0) return null;
    const r = g.regions[g.id[j * g.nx + i]]; if (r.outside) return null;
    const [x1, y1, x2, y2] = r.box; return { box: r.box, whole: r.area >= (x2 - x1) * (y2 - y1) * 0.97 };
  }
  // the building's own shape: round everything that isn't open to the outside (its biggest piece) -> [[x, y], ...] or null
  // A gap with no wall in it (a loading door, a break in the drawing) would let the outside in, so gaps are closed, wider
  // ones only if it takes that to get most of the building.
  function outline(segs, tol) {
    const xs = segs.flatMap((s) => [s[0], s[2]]), ys = segs.flatMap((s) => [s[1], s[3]]); if (!segs.length) return null;
    const w = Math.max(...xs) - Math.min(...xs), h = Math.max(...ys) - Math.min(...ys); let best = null;
    for (const k of [0.01, 0.04, 0.1, 0.2]) {
      const S = [];
      for (const s of segs) { const flat = Math.abs(s[1] - s[3]) <= tol, i = flat ? 0 : 1; S.push({ flat, c: s[1 - i], a: Math.min(s[i], s[i + 2]), b: Math.max(s[i], s[i + 2]) }); }
      const add = [];
      for (const p of S) { let q = null; for (const o of S) if (o !== p && o.flat === p.flat && Math.abs(o.c - p.c) <= tol && o.b > p.b && (!q || o.a < q.a)) q = o; if (q && q.a > p.b && q.a - p.b <= Math.max(w, h) * k) add.push(p.flat ? [p.b, p.c, q.a, p.c] : [p.c, p.b, p.c, q.a]); }
      for (const p of S) for (const e of ["a", "b"]) {   // an end that stops short of the wall it's heading for
        let d = null; for (const o of S) if (o.flat !== p.flat && p.c >= o.a - tol && p.c <= o.b + tol) { const g = e === "a" ? p.a - o.c : o.c - p.b; if (g > -tol && (d == null || g < d)) d = g; }
        if (d > 0 && d <= Math.max(w, h) * k * 2) { const q = e === "a" ? [p.a - d, p.a] : [p.b, p.b + d]; add.push(p.flat ? [q[0], p.c, q[1], p.c] : [p.c, q[0], p.c, q[1]]); }
      }
      const ring = trace(segs.concat(add), tol); if (!ring) continue;
      const area = Math.abs(ring.reduce((s, [x, y], i) => { const [u, v] = ring[(i + 1) % ring.length]; return s + x * v - u * y; }, 0)) / 2;
      if (!best || area > best.area * 1.15) best = { area, ring };
      if (best.area > w * h * 0.6) break;
    }
    return best && best.ring;
  }
  function trace(segs, tol) {
    const g = spaces(segs, tol); if (!g.id) return null;
    const { X, Y, nx, ny } = g, inn = new Uint8Array(nx * ny), seen = new Uint8Array(nx * ny); let best = null, bestA = 0;
    g.regions.forEach((r) => { if (!r.outside) r.cells.forEach((c) => { inn[c] = 1; }); });
    const on = (i, j) => i >= 0 && j >= 0 && i < nx && j < ny && inn[j * nx + i];
    for (let s = 0; s < inn.length; s++) {
      if (!inn[s] || seen[s]) continue;
      const cells = [], todo = [s]; let area = 0; seen[s] = 1;
      while (todo.length) { const c = todo.pop(), i = c % nx, j = (c - i) / nx; cells.push(c); area += (X[i + 1] - X[i]) * (Y[j + 1] - Y[j]);
        for (const [p, q] of [[i - 1, j], [i + 1, j], [i, j - 1], [i, j + 1]]) if (on(p, q) && !seen[q * nx + p]) { seen[q * nx + p] = 1; todo.push(q * nx + p); } }
      if (area > bestA) { bestA = area; best = new Set(cells); }
    }
    if (!best) return null;
    const has = (i, j) => i >= 0 && j >= 0 && i < nx && j < ny && best.has(j * nx + i), next = new Map();
    const edge = (a, b) => { const k = a.join(); next.set(k, (next.get(k) || []).concat([b])); };
    for (const c of best) { const i = c % nx, j = (c - i) / nx;   // the sides with nothing beyond them, clockwise
      if (!has(i, j - 1)) edge([i, j], [i + 1, j]); if (!has(i + 1, j)) edge([i + 1, j], [i + 1, j + 1]);
      if (!has(i, j + 1)) edge([i + 1, j + 1], [i, j + 1]); if (!has(i - 1, j)) edge([i, j + 1], [i, j]); }
    let ring = null;
    while (next.size) {   // the longest loop is the outside (others are courtyards)
      const start = next.keys().next().value.split(",").map(Number), loop = [start]; let p = start;
      for (;;) { const k = p.join(), o = next.get(k); if (!o) break; const q = o.pop(); if (!o.length) next.delete(k); if (q[0] === start[0] && q[1] === start[1]) break; loop.push(q); p = q; }
      const pts = loop.map(([i, j]) => [X[i], Y[j]]), a = Math.abs(pts.reduce((s, [x, y], i) => { const [u, v] = pts[(i + 1) % pts.length]; return s + x * v - u * y; }, 0));
      if (!ring || a > ring.a) ring = { a, pts };
    }
    return ring.pts.filter((p, i, L) => { const a = L[(i + L.length - 1) % L.length], b = L[(i + 1) % L.length]; return !((a[0] === p[0] && b[0] === p[0]) || (a[1] === p[1] && b[1] === p[1])); });
  }

  return { scan, spaceAt, outline };
})();
