"use strict";
// TikManager service worker - makes the app installable (PWA) and fast/offline. The server serves this file with the
// running version appended (self.__V), so every upgrade is a new worker that re-caches the shell and drops the old one.
// Strategy: navigations + /api are network-first (fresh pages and live data), other same-origin GETs are cache-first
// (app.js/styles.css/mods are versioned by ?v= or are immutable assets, so caching them is safe).
const V = (self.__V || "1");
const CACHE = "tm-" + V;

self.addEventListener("install", (e) => {
  e.waitUntil((async () => {
    try { const c = await caches.open(CACHE); await c.addAll(["/", "/index.html"]); } catch (err) { /* offline at install */ }
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));   // drop old versions' caches
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  let url;
  try { url = new URL(req.url); } catch (err) { return; }
  if (url.origin !== location.origin) return;                         // only our own origin

  if (req.mode === "navigate") {                                      // HTML: fresh when online, shell when offline
    e.respondWith(fetch(req).catch(() => caches.match("/index.html").then((r) => r || caches.match("/"))));
    return;
  }
  if (url.pathname.startsWith("/api/")) {                             // live data: network-first, cache as a fallback
    e.respondWith(fetch(req).catch(() => caches.match(req)));
    return;
  }
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((res) => {   // static + /mods: cache-first
    if (res && res.ok && res.type === "basic") {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(req, copy)).catch(() => {});
    }
    return res;
  })));
});
