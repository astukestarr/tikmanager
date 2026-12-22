"use strict";
// The Locations globe - on My dashboard (a widget) and at the top of the IPAM dashboard. Every IPAM location with a place
// is a pin (red when a router there is offline); pick one to fly down to it, then Go inside its buildings in 3D. With street
// maps on (IPAM > Settings) it zooms all the way to the street, on map squares TikManager fetches and caches (maptiles.py).
//   const lg = new LocGlobe({ open(loc) });   lg.mount(placeholderElement, data from /api/ipam/globe);
// The globe is a canvas that keeps animating, so one LocGlobe is kept and moved into each new placeholder (pages repaint).
(function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const tileUrl = (z, x, y) => `/api/ipam/tiles/${z}/${x}/${y}.png`;
  const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

  class LocGlobe {
    constructor(opts = {}) {
      this.opts = opts; this.data = null;
      this.el = document.createElement("div"); this.el.className = "lg-wrap";
      this.el.innerHTML = `<div class="lg-globe"></div><div class="lg-panel"></div>`;
      this.globe = new Globe(this.el.querySelector(".lg-globe"), {
        label: "Globe with your client locations. Pick a pin to see what's there and open its buildings in 3D.",
        fitTitle: "Show every location",
        onSelect: (s) => { this.globe.flyTo(s.lat, s.lon, this.globe.tiles ? this.globe.zoomFor(15, s.lat) : Math.max(this.globe.zoom, 9), 1800); this.panel(s); },
      });
    }

    mount(host, x) {
      if (!host || !x) return;
      this.el.classList.remove("lg-dive");
      host.replaceWith(this.el);
      this.globe.tiles = x.tiles ? tileUrl : null;
      this.globe.wake();
      if (this.data === x) return;
      this.data = x;   // new data (first time, or the page reloaded it): pins, then frame them all
      const stops = x.locations.map((l, i) => ({ lat: l.lat, lon: l.lon, n: String(i + 1), label: l.name,
        sub: l.down ? `${l.down} offline` : l.client || `${l.buildings} building${l.buildings === 1 ? "" : "s"}`, level: l.down ? "bad" : "ok", loc: l }));
      Globe.load().then(() => { this.globe.setPath(stops, []); this.globe.fit(true); })
        .catch(() => { this.el.querySelector(".lg-globe").textContent = "The world map couldn't be loaded."; });
      this.panel(null);
    }

    panel(s) {
      const p = this.el.querySelector(".lg-panel");
      if (!s) {
        p.innerHTML = `<p class="muted small">Pick a pin to fly to it. Drag to move, scroll to zoom${this.globe.tiles ? " - all the way down to the street" : ""}.</p>`;
        return;
      }
      const l = s.loc, bits = [[l.buildings, "building"], [l.rooms, "room"], [l.racks, "rack"], [l.devices, "device"]].filter(([v]) => v).map(([v, w]) => `${v} ${w}${v === 1 ? "" : "s"}`);
      p.innerHTML = `<h3>${esc(l.name)}</h3>${l.client ? `<div class="small">${esc(l.client)}</div>` : ""}
        ${l.address ? `<div class="small muted">${esc(l.address)}</div>` : ""}
        <p class="small">${esc(bits.join(" · ") || "Nothing placed here yet")}</p>
        ${l.down ? `<p class="small"><span class="pill up-failed">${l.down} router${l.down === 1 ? "" : "s"} offline</span></p>` : ""}
        <a class="btn primary lg-go" href="/ipam#at/loc/${encodeURIComponent(l.id)}">${l.buildings ? "Go inside - 3D buildings" : "Open in 3D"}</a>
        ${this.globe.tiles ? `<button class="btn small" type="button" data-lgstreet>Street view</button>` : ""}
        <button class="btn ghost small" type="button" data-lgall>Back to all locations</button>`;
      p.querySelector("[data-lgall]").addEventListener("click", () => { this.globe.sel = -1; this.globe.fit(); this.panel(null); });
      p.querySelector("[data-lgstreet]")?.addEventListener("click", () => this.globe.flyTo(l.lat, l.lon, this.globe.zoomFor(18, l.lat), 1600));
      p.querySelector(".lg-go").addEventListener("click", (e) => {   // a last swoop down to the street, then the 3D view
        e.preventDefault();
        const go = () => (this.opts.open ? this.opts.open(l) : (location.href = `/ipam#at/loc/${encodeURIComponent(l.id)}`));
        if (still()) return go();
        this.el.classList.add("lg-dive");
        this.globe.flyTo(l.lat, l.lon, this.globe.tiles ? this.globe.zoomFor(18, l.lat) : 14, 900).then(go);
      });
    }
  }
  window.LocGlobe = LocGlobe;
})();
