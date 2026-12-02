"""MikroTik's own documentation inside the Help Center.

help.mikrotik.com runs on Confluence, which exposes a read-only JSON REST API. We pull a *searchable index*
of RouterOS doc pages (title + link per space), cached in data/mikrotik_docs.json and refreshed on an admin
click or once a day, so the list stays in step with MikroTik's documentation. A page's body is fetched on
demand (Confluence `export_view`) and sanitised to a safe allow-list before it's shown, with images proxied
through TikManager so they load under the strict Content-Security-Policy. Nothing here needs an account.

Standard library only. The index is small (a few hundred pages across the spaces below), so a refresh is a
handful of API calls.
"""
import html
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from version import __version__

BASE = "https://help.mikrotik.com/docs"
HOST = "help.mikrotik.com"
# (space key, friendly name) - the RouterOS-relevant spaces of help.mikrotik.com
SPACES = [("ROS", "RouterOS"), ("RKB", "RouterOS knowledge base"), ("FS", "First Steps"),
          ("QG", "Quick Guides"), ("WEB", "General guides"), ("SWOS", "SwOS")]
UA = f"TikManager/{__version__} (documentation index; +https://help.mikrotik.com)"
REFRESH_EVERY = 24 * 3600        # a daily background refresh keeps the index current
PAGE_TTL = 3600                  # a fetched page body is reused for an hour
PER_PAGE = 200
MAX_PAGES = 30                   # safety cap: at most MAX_PAGES * PER_PAGE entries per space


class DocsError(ValueError):
    pass


# --- sanitising MikroTik's page HTML to a safe, CSP-friendly allow-list -----------------------------------
ALLOWED = {"p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "dl", "dt", "dd",
           "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "colgroup", "col",
           "pre", "code", "kbd", "samp", "var", "blockquote", "b", "strong", "i", "em", "u", "s",
           "sub", "sup", "a", "img", "span", "div", "figure", "figcaption", "section", "article"}
VOID = {"br", "hr", "img", "col"}
DROP = {"script", "style", "noscript", "iframe", "object", "embed", "svg", "form", "button", "input",
        "select", "textarea", "link", "meta", "head"}


def _abs(url, src=False):
    """Resolve a link/image URL from a MikroTik page to an absolute https URL (or '' to drop it)."""
    u = (url or "").strip()
    if not u or u.startswith(("javascript:", "data:")):
        return u if (src and u.startswith("data:")) else ""
    if not src and u.startswith("#"):   # in-page Confluence TOC anchor - dead once sanitised, so drop the link
        return ""
    full = urllib.parse.urljoin(BASE + "/", u)
    p = urllib.parse.urlparse(full)
    if p.scheme not in ("http", "https"):
        return ""
    if src and p.hostname != HOST:   # only proxy MikroTik's own images
        return ""
    if not src and "#" in full and full.split("#", 1)[0].rstrip("/") == BASE:
        return ""   # a TOC anchor that resolved to the docs root (its page context is lost) - drop it
    return full


class _Sanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip = 0   # depth inside a dropped element

    def handle_starttag(self, tag, attrs):
        if tag in DROP:
            self.skip += 1
            return
        if self.skip or tag not in ALLOWED:
            return   # unknown tag: drop the tag, keep its text/children
        a = dict(attrs)
        keep = []
        if tag == "a":
            href = _abs(a.get("href", ""))
            if href:
                keep += [("href", href), ("target", "_blank"), ("rel", "noopener noreferrer")]
        elif tag == "img":
            src = _abs(a.get("src", ""), src=True)
            if not src:
                return
            keep.append(("src", src if src.startswith("data:") else "/api/mikrotik-docs/img?u=" + urllib.parse.quote(src, safe="")))
            if a.get("alt"):
                keep.append(("alt", a["alt"][:300]))
        elif tag in ("td", "th"):
            for k in ("colspan", "rowspan"):
                if str(a.get(k, "")).isdigit():
                    keep.append((k, a[k]))
        attrstr = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in keep)
        self.out.append(f"<{tag}{attrstr}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag in DROP:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip or tag not in ALLOWED or tag in VOID:
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data))


def sanitize(raw):
    s = _Sanitizer()
    try:
        s.feed(str(raw or ""))
        s.close()
    except Exception:  # noqa: BLE001 - malformed markup: return what we parsed so far
        pass
    out = "".join(s.out)
    return re.sub(r"(\s*<p>\s*</p>\s*)+", "", out).strip()   # tidy empty paragraphs


class MikrotikDocs:
    def __init__(self, data_dir, enabled=None):
        self.file = Path(data_dir) / "mikrotik_docs.json"
        self.enabled = enabled or (lambda: True)
        self.lock = threading.Lock()
        self._pages = {}   # id -> {at, data} body cache
        self._state = self._load()

    def _load(self):
        try:
            d = json.loads(self.file.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("items"), list):
                return d
        except (OSError, ValueError):
            pass
        return {"fetched_at": None, "items": [], "spaces": [], "running": False}

    def _save(self):
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state), encoding="utf-8")
        tmp.replace(self.file)

    def _get(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read(8 * 1024 * 1024) or b"null")
        except urllib.error.HTTPError as e:
            raise DocsError(f"MikroTik docs returned {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            raise DocsError(f"Couldn't reach MikroTik docs: {getattr(e, 'reason', e)}") from None

    # --- index -------------------------------------------------------------------------------------------
    def refresh(self):
        with self.lock:
            if self._state.get("running"):
                raise DocsError("A refresh is already running.")
            self._state["running"] = True
        try:
            items = []
            for key, name in SPACES:
                start = 0
                for _ in range(MAX_PAGES):
                    d = self._get(f"{BASE}/rest/api/content?spaceKey={key}&type=page&limit={PER_PAGE}&start={start}")
                    for r in d.get("results", []):
                        link = (r.get("_links") or {}).get("webui") or ""
                        items.append({"id": str(r.get("id")), "title": (r.get("title") or "")[:200],
                                      "space": key, "spaceName": name, "url": BASE + link if link else BASE})
                    if not (d.get("_links") or {}).get("next"):
                        break
                    start += PER_PAGE
                    time.sleep(1)   # be polite to MikroTik's server
            items.sort(key=lambda x: (x["spaceName"].lower(), x["title"].lower()))
            self._state = {"fetched_at": time.time(), "items": items,
                           "spaces": sorted({i["spaceName"] for i in items}), "running": False}
            self._save()
            return self._state
        finally:
            self._state["running"] = False

    def index(self):
        return {"fetched_at": self._state.get("fetched_at"), "items": self._state.get("items", []),
                "spaces": self._state.get("spaces", []), "running": bool(self._state.get("running")),
                "home": BASE}

    def status(self):
        return {"fetched_at": self._state.get("fetched_at"), "count": len(self._state.get("items", [])),
                "running": bool(self._state.get("running")), "enabled": bool(self.enabled())}

    # --- one page's body ---------------------------------------------------------------------------------
    def page(self, pid):
        pid = re.sub(r"[^0-9]", "", str(pid))[:12]
        if not pid:
            raise DocsError("No page selected.")
        item = next((i for i in self._state.get("items", []) if i["id"] == pid), None)
        if not item:
            raise DocsError("That page isn't in the index - refresh the list.")
        hit = self._pages.get(pid)
        if hit and time.time() - hit["at"] < PAGE_TTL:
            return hit["data"]
        d = self._get(f"{BASE}/rest/api/content/{pid}?expand=body.export_view")
        raw = ((d.get("body") or {}).get("export_view") or {}).get("value", "")
        data = {"id": pid, "title": d.get("title") or item["title"], "space": item["spaceName"],
                "url": item["url"], "html": sanitize(raw)}
        self._pages[pid] = {"at": time.time(), "data": data}
        return data

    def image(self, url):
        """Fetch one image from help.mikrotik.com (CSP proxy). Returns (bytes, content_type)."""
        p = urllib.parse.urlparse(url or "")
        if p.scheme != "https" or p.hostname != HOST:
            raise DocsError("Only MikroTik documentation images are served here.")
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                ct = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if not ct.startswith("image/"):
                    raise DocsError("Not an image.")
                return r.read(8 * 1024 * 1024), ct
        except urllib.error.HTTPError as e:
            raise DocsError(f"Image returned {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise DocsError(f"Couldn't fetch image: {getattr(e, 'reason', e)}") from None

    # --- background daily refresh ------------------------------------------------------------------------
    def loop(self):
        time.sleep(90)
        while True:
            try:
                if self.enabled():
                    at = self._state.get("fetched_at")
                    if not at or time.time() - at > REFRESH_EVERY:
                        self.refresh()
            except Exception:  # noqa: BLE001 - never let the background refresh crash the thread
                pass
            time.sleep(3600)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="mikrotik-docs").start()
