"use strict";
// MODs: declarative look-and-feel packages (tokens + CSS + mode). Applied CSP-safely - tokens via CSSOM setProperty,
// the stylesheet served same-origin (/mods/<id>/style.css) so `style-src 'self'` is happy. A mod never carries code.
// Loaded in <head> so this browser's last mod paints before first frame; /api/mods then applies the saved choice.
// Also registers the service worker (PWA) and captures the install prompt.
(function () {
  // Installed-PWA detection: when TikManager runs as an installed app (standalone window), it's a dashboards-only app
  // (styles.css hides the management sidebar via :root[data-pwa]). Set this in <head> so the layout is right from the
  // first paint. The normal browser tab keeps the full app.
  try {
    const standalone = ["standalone", "fullscreen", "minimal-ui", "window-controls-overlay"]
      .some((m) => window.matchMedia("(display-mode: " + m + ")").matches) || navigator.standalone === true;
    if (standalone) document.documentElement.setAttribute("data-pwa", "");
  } catch (e) { /* matchMedia unavailable */ }

  const KEY = "tm-mod";
  let applied = [];   // token names currently set inline on <html>, so switching mods can clear them first

  function clearTokens() {
    const s = document.documentElement.style;
    applied.forEach((n) => s.removeProperty(n));
    applied = [];
  }
  function applyTokens(tokens) {
    clearTokens();
    const s = document.documentElement.style;
    Object.entries(tokens || {}).forEach(([k, v]) => {
      if (/^--[a-z0-9-]{1,48}$/i.test(k) && typeof v === "string" && v.length < 200 && !/[;{}<>]/.test(v)) {
        s.setProperty(k, v); applied.push(k);
      }
    });
  }
  function setModCss(id, on) {
    let link = document.getElementById("tm-mod-css");
    if (!on) { if (link) link.remove(); return; }
    const href = "/mods/" + encodeURIComponent(id) + "/style.css";
    if (!link) { link = document.createElement("link"); link.id = "tm-mod-css"; link.rel = "stylesheet"; document.head.appendChild(link); }
    if (link.getAttribute("href") !== href) link.setAttribute("href", href);
  }

  // --- layout templates: a mod may supply its own HTML frame (layout.html) with data-slot placeholders; we move the
  // app's LIVE regions (nav / topbar / main) into those slots, so the whole interface can be rearranged per theme. The
  // template is sanitized (allowlisted tags/attributes, no scripts, no handlers, no inline styles), so it carries no
  // code and importing one stays safe. We MOVE the real nodes (never clone), so all the app's behaviour is preserved.
  const regionEl = (slot) => slot === "nav" ? document.getElementById("nav")
    : slot === "main" ? document.getElementById("main")
    : slot === "topbar" ? document.querySelector(".top-sticky") : null;
  let layoutHomes = null, layoutOn = false;
  const LTAGS = new Set(["div", "span", "section", "header", "footer", "aside", "main", "nav", "ul", "ol", "li", "p",
    "h1", "h2", "h3", "h4", "h5", "h6", "b", "i", "em", "strong", "small", "br", "hr", "img", "svg", "path", "circle",
    "rect", "g", "line", "polyline", "polygon", "ellipse", "text", "figure", "figcaption"]);
  const LATTR = /^(class|role|data-slot|width|height|viewbox|preserveaspectratio|d|fill|stroke|stroke-width|stroke-linecap|stroke-linejoin|points|x|y|cx|cy|r|rx|ry|x1|y1|x2|y2|transform|opacity|alt)$/i;
  function sanitizeLayout(html) {
    const doc = new DOMParser().parseFromString(String(html || ""), "text/html");
    (function walk(node) {
      [...node.children].forEach((el) => {
        if (!LTAGS.has(el.tagName.toLowerCase())) { el.remove(); return; }
        [...el.attributes].forEach((a) => {
          const n = a.name.toLowerCase();
          if (n.startsWith("aria-")) return;
          if (!LATTR.test(n)) { el.removeAttribute(a.name); return; }
          if (el.tagName.toLowerCase() === "img" && n === "src" && !/^(\/mods\/|data:image\/)/i.test(a.value)) el.removeAttribute(a.name);
        });
        walk(el);
      });
    })(doc.body);
    return doc.body;
  }
  function clearLayout() {
    if (!layoutOn) return;
    ["main", "topbar", "nav"].forEach((slot) => {   // move the live regions back to where they started
      const el = regionEl(slot), home = layoutHomes && layoutHomes[slot];
      if (el && home) home.parent.insertBefore(el, home.next && home.next.parentNode === home.parent ? home.next : null);
    });
    document.getElementById("tm-mod-layout")?.remove();
    document.querySelector(".shell")?.classList.remove("tm-has-layout");
    layoutOn = false;
  }
  function applyLayout(bodyEl) {
    const shell = document.querySelector(".shell");
    if (!shell || !bodyEl || !bodyEl.querySelector("[data-slot]")) return;
    clearLayout();
    if (!layoutHomes) {   // remember the original structure once, for restore
      layoutHomes = {};
      ["nav", "topbar", "main"].forEach((slot) => { const el = regionEl(slot); if (el) layoutHomes[slot] = { parent: el.parentNode, next: el.nextSibling }; });
    }
    const tpl = document.createElement("div");
    tpl.id = "tm-mod-layout";
    while (bodyEl.firstChild) tpl.appendChild(bodyEl.firstChild);
    tpl.querySelectorAll("[data-slot]").forEach((s) => { const el = regionEl(s.getAttribute("data-slot")); if (el) s.appendChild(el); });
    shell.classList.add("tm-has-layout");
    shell.appendChild(tpl);
    layoutOn = true;
  }
  async function setLayout(id, on) {
    // In the installed app (dashboards-only PWA) the management sidebar is hidden, so a frame's nav slot would be empty
    // and its rail would look broken. There, apply the mod's colours and CSS but skip the layout frame.
    if (!on || document.documentElement.hasAttribute("data-pwa")) { clearLayout(); return; }
    try {
      const html = await fetch("/mods/" + encodeURIComponent(id) + "/layout.html").then((r) => (r.ok ? r.text() : ""));
      if (html) applyLayout(sanitizeLayout(html));
    } catch (e) { /* no layout available */ }
  }

  // Apply a full mod object (from /api/mods). Classic / empty = remove every override and fall back to the colour theme.
  function applyMod(mod) {
    const root = document.documentElement;
    if (!mod || !mod.id || mod.id === "classic") {
      clearTokens(); setModCss(null, false); clearLayout(); root.removeAttribute("data-mod");
      try { localStorage.setItem(KEY, JSON.stringify({ id: "classic" })); } catch (e) { /* private window */ }
      return;
    }
    root.dataset.mod = mod.id;
    applyTokens(mod.tokens);
    if (mod.mode === "light" || mod.mode === "dark") root.dataset.mode = mod.mode;
    setModCss(mod.id, !!mod.css);
    setLayout(mod.id, !!mod.layout);
    try { localStorage.setItem(KEY, JSON.stringify({ id: mod.id, tokens: mod.tokens || {}, mode: mod.mode || null, css: !!mod.css, layout: !!mod.layout })); } catch (e) { /* private window */ }
  }

  // Paint instantly from this browser's cached choice (before any network).
  try {
    const c = JSON.parse(localStorage.getItem(KEY) || "null");
    if (c && c.id && c.id !== "classic") {
      applyTokens(c.tokens); if (c.mode) document.documentElement.dataset.mode = c.mode;
      setModCss(c.id, !!c.css); document.documentElement.dataset.mod = c.id;
      if (c.layout) document.addEventListener("DOMContentLoaded", () => setLayout(c.id, true), { once: true });
    }
  } catch (e) { /* ignore */ }

  // Fetch the installed mods + the signed-in person's active one, then apply authoritatively. Returns the list.
  async function loadMods() {
    try {
      const d = await fetch("/api/mods").then((r) => r.json());
      window.TM_MODS = d.mods || [];
      window.TM_MOD_ACTIVE = d.active || "classic";
      const active = (d.mods || []).find((m) => m.id === d.active) || null;
      applyMod(active || { id: "classic" });
      return d;
    } catch (e) { return { mods: window.TM_MODS || [], active: "classic" }; }
  }

  window.applyMod = applyMod;
  window.loadMods = loadMods;

  // --- PWA: register the service worker and capture the install prompt for an "Install app" button ------------------
  if ("serviceWorker" in navigator) {
    // When a new version's worker takes over (an upgrade re-caches the shell), reload once so the page - the installed
    // app included, for every user - runs the new build instead of the cached old one. Ignore the first install
    // claiming this so-far uncontrolled page (no reload needed then).
    let refreshing = false;
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (refreshing || !hadController) return;
      refreshing = true;
      location.reload();
    });
    window.addEventListener("load", () => { navigator.serviceWorker.register("/sw.js").catch(() => { /* unsupported / blocked */ }); });
  }
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    window.TM_INSTALL = e;   // an Install button calls window.TM_INSTALL.prompt()
    document.dispatchEvent(new CustomEvent("tm-installable"));
  });
  window.addEventListener("appinstalled", () => { window.TM_INSTALL = null; document.dispatchEvent(new CustomEvent("tm-installed")); });
})();
