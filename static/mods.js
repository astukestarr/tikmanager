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

  // Apply a full mod object (from /api/mods). Classic / empty = remove every override and fall back to the colour theme.
  function applyMod(mod) {
    const root = document.documentElement;
    if (!mod || !mod.id || mod.id === "classic") {
      clearTokens(); setModCss(null, false); root.removeAttribute("data-mod");
      try { localStorage.setItem(KEY, JSON.stringify({ id: "classic" })); } catch (e) { /* private window */ }
      return;
    }
    root.dataset.mod = mod.id;
    applyTokens(mod.tokens);
    if (mod.mode === "light" || mod.mode === "dark") root.dataset.mode = mod.mode;
    setModCss(mod.id, !!mod.css);
    try { localStorage.setItem(KEY, JSON.stringify({ id: mod.id, tokens: mod.tokens || {}, mode: mod.mode || null, css: !!mod.css })); } catch (e) { /* private window */ }
  }

  // Paint instantly from this browser's cached choice (before any network).
  try {
    const c = JSON.parse(localStorage.getItem(KEY) || "null");
    if (c && c.id && c.id !== "classic") {
      applyTokens(c.tokens); if (c.mode) document.documentElement.dataset.mode = c.mode;
      setModCss(c.id, !!c.css); document.documentElement.dataset.mod = c.id;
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
    window.addEventListener("load", () => { navigator.serviceWorker.register("/sw.js").catch(() => { /* unsupported / blocked */ }); });
  }
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    window.TM_INSTALL = e;   // an Install button calls window.TM_INSTALL.prompt()
    document.dispatchEvent(new CustomEvent("tm-installable"));
  });
  window.addEventListener("appinstalled", () => { window.TM_INSTALL = null; document.dispatchEvent(new CustomEvent("tm-installed")); });
})();
