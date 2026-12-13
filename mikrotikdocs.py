"""MikroTik's own documentation inside the Help Center.

manual.mikrotik.com publishes its whole table of contents as one text file (llms.txt: a line per page, under section
headings, in menu order). We keep that as a *searchable index*, cached in data/mikrotik_docs.json and refreshed on an
admin click or once a day. A page's body is fetched on demand and sanitised to a safe allow-list before it's shown, with
images proxied through TikManager so they load under the strict Content-Security-Policy. Nothing here needs an account.
(Until December 2026 the documentation lived on help.mikrotik.com, a Confluence site; an index from then is dropped.)

Standard library only. A refresh is a single request.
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

HOST = "manual.mikrotik.com"
BASE = f"https://{HOST}"
INDEX = BASE + "/llms.txt"
UA = f"TikManager/{__version__} (documentation index; +https://manual.mikrotik.com)"
REFRESH_EVERY = 24 * 3600        # a daily background refresh keeps the index current
PAGE_TTL = 3600                  # a fetched page body is reused for an hour
MAX_CACHED = 200                 # page bodies kept in memory
MIN_PAGES = 100                  # a shorter index means the file changed shape: keep the one we have
MAX_BYTES = 8 * 1024 * 1024


class DocsError(ValueError):
    pass


# --- sanitising MikroTik's page HTML to a safe, CSP-friendly allow-list -----------------------------------
ALLOWED = {"p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "dl", "dt", "dd",
           "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "colgroup", "col",
           "pre", "code", "kbd", "samp", "var", "blockquote", "b", "strong", "i", "em", "u", "s",
           "sub", "sup", "a", "img", "span", "div", "figure", "figcaption", "section", "article", "details", "summary"}
VOID = {"br", "hr", "img", "col"}
DROP = {"script", "style", "noscript", "iframe", "object", "svg", "form", "button",
        "select", "textarea", "head", "video", "audio", "nav", "header", "footer"}   # header: the page title, shown by the app
# (void elements such as input, link, meta and embed aren't in ALLOWED, so they go by themselves - they have no end tag to wait for)


def _abs(url, page=BASE + "/", src=False):
    """Resolve a link/image URL from a MikroTik page to an absolute https URL (or '' to drop it)."""
    u = (url or "").strip()
    if src and re.match(r"data:image/(png|jpeg|gif|webp);", u):
        return u
    if not u or u.startswith("#"):   # in-page anchors are dead once sanitised, so drop the link
        return ""
    try:
        full = urllib.parse.urljoin(page, u)
        p = urllib.parse.urlparse(full)
    except ValueError:
        return ""
    if p.scheme not in ("http", "https") or (src and (p.scheme != "https" or p.hostname != HOST)):   # only proxy MikroTik's own images
        return ""
    return full


def page_id(url):
    """"https://manual.mikrotik.com/docs/introduction/#x" (or .md) -> "docs/introduction", or "" for anything else."""
    p = urllib.parse.urlparse(url or "")
    if p.scheme != "https" or p.hostname != HOST:
        return ""
    s = re.sub(r"\.md$", "", p.path.strip("/"))
    return s if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,290}", s) else ""


class _Sanitizer(HTMLParser):
    """`known`: ids of pages in the index - links to them get data-mdpage, so they open here instead of on MikroTik's site."""
    def __init__(self, page=BASE + "/", known=()):
        super().__init__(convert_charrefs=True)
        self.out, self.page, self.known = [], page, known
        self.drop, self.depth = "", 0    # the dropped element we're inside of, and how often it's nested in itself
        self.pre = 0
        self.tabs, self.tab = [], False  # names of the tabs whose panels are still to come; are we inside the tab strip?

    def handle_starttag(self, tag, attrs):
        if self.drop:
            self.depth += tag == self.drop
            return
        if tag in DROP:
            self.drop, self.depth = tag, 1
            return
        a = {k: v or "" for k, v in attrs}
        if tag == "ul" and a.get("role") == "tablist":   # tabs need scripts: show the panels one after another, each under its name
            self.tabs, self.tab = [], True
            return
        if self.tab:
            if tag == "li":
                self.tabs.append("")
            return
        if a.get("role") == "tabpanel" and self.tabs:
            self.out.append(f"<h4>{html.escape(self.tabs.pop(0))}</h4>")
        if self.pre:   # code is a coloured span per word and a div + br per line: the text and the line breaks are enough
            self.pre += tag == "pre"
            if tag == "br":
                self.out.append("\n")
            return
        if tag not in ALLOWED:
            return   # unknown tag: drop the tag, keep its text/children
        keep = []
        if tag == "pre":
            self.pre = 1
        elif tag == "a":
            href = _abs(a.get("href", ""), self.page)
            if href:
                keep += [("href", href), ("target", "_blank"), ("rel", "noopener noreferrer")]
                if (pid := page_id(href)) in self.known:
                    keep.append(("data-mdpage", pid))
        elif tag == "img":
            src = _abs(a.get("src", ""), self.page, src=True)
            if not src:
                return
            keep.append(("src", src if src.startswith("data:") else "/api/mikrotik-docs/img?u=" + urllib.parse.quote(src, safe="")))
            keep.append(("loading", "lazy"))
            if a.get("alt"):
                keep.append(("alt", a["alt"][:300]))
        elif tag in ("td", "th"):
            for k in ("colspan", "rowspan"):
                if str(a.get(k, "")).isdigit():
                    keep.append((k, a[k]))
        attrstr = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in keep)
        self.out.append(f"<{tag}{attrstr}>")

    def handle_startendtag(self, tag, attrs):
        if tag not in DROP:   # <svg/>: nothing inside, and no end tag to wait for
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if self.drop:
            self.depth -= tag == self.drop
            if not self.depth:
                self.drop = ""
            return
        if self.tab:
            self.tab = tag != "ul"
            return
        if self.pre:
            self.pre -= tag == "pre"
            if self.pre:
                return
        if tag not in ALLOWED or tag in VOID:
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if self.drop:
            return
        data = data.replace("\u200b", "")
        if self.tab:
            if self.tabs:
                self.tabs[-1] += data
            return
        self.out.append(html.escape(data))


def sanitize(raw, page=BASE + "/", known=()):
    s = _Sanitizer(page, known)
    try:
        s.feed(str(raw or ""))
        s.close()
    except Exception:  # noqa: BLE001 - malformed markup: return what we parsed so far
        pass
    out = "".join(s.out)
    out = re.sub(r"</a>(?=<a [^>]*>(?!<(?:h\d|div|p|img)))", "</a>, ", out)   # links MikroTik keeps apart with styling only
    return re.sub(r"(\s*<p>\s*</p>\s*)+|<a></a>", "", out).strip()   # tidy empty paragraphs and dead anchors


def article(raw):
    """The documentation part of a page: without the site's menus, page header and footer."""
    m = re.search(r"""<div[^>]*class=["']?[^>"']*\btheme-doc-markdown\b[^>]*>""", raw)
    if not m:
        m = re.search(r"<article\b[^>]*>", raw)
    if not m:
        raise DocsError("This page can't be shown here - open it on MikroTik.")
    footer = re.search(r"<footer[^>]*theme-doc-footer", raw[m.end():])
    end = m.end() + footer.start() if footer else raw.rfind("</article>")   # the last one: overview pages have an article per card
    return raw[m.end():end] if end > 0 else raw[m.end():]


def parse_index(text):
    """llms.txt -> [{id, title, desc, spaceName, url}] in menu order."""
    items, space, sub, seen = [], "RouterOS", "", set()
    for line in text.splitlines():
        if m := re.match(r"(##|###)\s+(.+)", line):
            space, sub = (m[2].strip()[:80], "") if m[1] == "##" else (space, m[2].strip()[:80])
        elif m := re.match(r"\s*- \[(.+?)\]\((https://[^)\s]+)\)(?::\s*(.*))?", line):
            pid = page_id(m[2])
            if pid and pid not in seen:
                seen.add(pid)
                items.append({"id": pid, "title": m[1][:200], "desc": f"{sub} {m[3] or ''}".strip()[:300], "spaceName": space, "url": f"{BASE}/{pid}/"})
    return items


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
            if isinstance(d, dict) and isinstance(d.get("items"), list) and not any(str(i.get("id")).isdigit() for i in d["items"][:5]):
                return {**d, "running": False}   # (numbers as ids: an index of the old site, whose pages are gone)
        except (OSError, ValueError):
            pass
        return {"fetched_at": None, "items": [], "spaces": [], "running": False}

    def _save(self):
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state), encoding="utf-8")
        tmp.replace(self.file)

    def _get(self, url, limit=MAX_BYTES):
        """(bytes, content type) from MikroTik's documentation site."""
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                if urllib.parse.urlparse(r.geturl()).hostname != HOST:   # the site moved again
                    raise DocsError("MikroTik has moved this documentation - open it on their site.")
                return r.read(limit), (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        except urllib.error.HTTPError as e:
            raise DocsError(f"MikroTik docs returned {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise DocsError(f"Couldn't reach MikroTik docs: {getattr(e, 'reason', e)}") from None

    # --- index -------------------------------------------------------------------------------------------
    def refresh(self):
        with self.lock:
            if self._state.get("running"):
                raise DocsError("A refresh is already running.")
            self._state["running"] = True
        try:
            items = parse_index(self._get(INDEX)[0].decode("utf-8", "replace"))
            if len(items) < MIN_PAGES:
                raise DocsError("MikroTik's list of pages couldn't be read - its format may have changed. The list you have stays as it is.")
            self._state = {"fetched_at": time.time(), "items": items,
                           "spaces": list(dict.fromkeys(i["spaceName"] for i in items)), "running": False}
            self._save()
            return self._state
        except DocsError as e:
            self._state["error"] = str(e)
            raise
        finally:
            self._state["running"] = False

    def index(self):
        return {"fetched_at": self._state.get("fetched_at"), "items": self._state.get("items", []),
                "spaces": self._state.get("spaces", []), "running": bool(self._state.get("running")),
                "error": self._state.get("error") or "", "home": BASE}

    def status(self):
        return {"fetched_at": self._state.get("fetched_at"), "count": len(self._state.get("items", [])),
                "running": bool(self._state.get("running")), "enabled": bool(self.enabled())}

    # --- one page's body ---------------------------------------------------------------------------------
    def page(self, pid):
        items = self._state.get("items", [])
        item = next((i for i in items if i["id"] == pid), None)   # only pages in the index are ever fetched
        if not item:
            raise DocsError("That page isn't in the index - refresh the list.")
        hit = self._pages.get(pid)
        if hit and time.time() - hit["at"] < PAGE_TTL:
            return hit["data"]
        raw = self._get(item["url"])[0].decode("utf-8", "replace")
        data = {"id": pid, "title": item["title"], "space": item["spaceName"], "url": item["url"],
                "html": sanitize(article(raw), item["url"], {i["id"] for i in items})}
        while len(self._pages) >= MAX_CACHED:
            self._pages.pop(next(iter(self._pages), None), None)
        self._pages[pid] = {"at": time.time(), "data": data}
        return data

    def image(self, url):
        """Fetch one image from MikroTik's documentation (CSP proxy). Returns (bytes, content_type)."""
        p = urllib.parse.urlparse(url or "")
        if p.scheme != "https" or p.netloc != HOST:
            raise DocsError("Only MikroTik documentation images are served here.")
        data, ct = self._get(url)
        if not ct.startswith("image/"):
            raise DocsError("Not an image.")
        return data, ct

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
