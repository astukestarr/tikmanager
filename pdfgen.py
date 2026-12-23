"""A small PDF writer for TikManager's reports - standard library only (no pip packages on the server).

It draws one kind of document well: a branded title, rows of headline figures and tables that wrap their text, repeat
their header on each page and carry page numbers. The text uses the PDF standard fonts (Helvetica), which every
reader has, so nothing is embedded; characters those fonts can't show (outside Windows-1252) print as '?'.

A report is a dict:
    {"title", "subtitle", "company", "accent": "#rrggbb", "generated": "text",
     "sections": [{"title", "text"?, "kpis"?: [{"label", "value", "level"?}],
                   "columns"?: [{"label", "align"?: "right", "w"?: relative width}], "rows"?: [[cell, ...]],
                   "empty"?: "text when there are no rows"}]}
A cell is plain (str / number / None) or {"v": value, "level": "good" | "warn" | "bad"} for coloured text.
"""
import time
import zlib

# Glyph widths (1/1000 em) of Helvetica and Helvetica-Bold for ASCII 32..126, from Adobe's font metrics
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
         556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
         722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
         556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
         260, 334, 584]
_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
         556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833,
         722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611,
         556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
         280, 389, 584]
PAGE_SIZES = {"letter": (792, 612), "a4": (842, 595)}   # landscape, points
MARGIN = 36
PDF_MAX_ROWS = 1000   # a longer table belongs in the Excel file; a PDF is for reading
LEVEL_RGB = {"good": (0.07, 0.54, 0.32), "warn": (0.71, 0.40, 0.04), "bad": (0.77, 0.19, 0.17)}
INK, MUTED, RULE, ZEBRA, HEAD = (0.1, 0.12, 0.16), (0.42, 0.45, 0.5), (0.85, 0.87, 0.9), (0.965, 0.97, 0.98), (0.93, 0.94, 0.96)
SUBS = {"\u2192": "->", "\u2190": "<-", "\u2264": "<=", "\u2265": ">=", "\u2713": "yes", "\u2717": "no", "\u2212": "-", "\u00a0": " "}


def text_of(cell):
    v = cell.get("v") if isinstance(cell, dict) else cell
    if v is None:
        return ""
    if isinstance(v, float):
        return f"{v:,.2f}".rstrip("0").rstrip(".") if abs(v) < 1e15 else str(v)
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}"
    return str(v)


def level_of(cell):
    return cell.get("level") if isinstance(cell, dict) else None


def _enc(s):
    s = "".join(SUBS.get(ch, ch) for ch in str(s))
    return s.encode("cp1252", "replace")


def width(s, size, bold=False):
    table = _BOLD if bold else _HELV
    return sum(table[b - 32] if 32 <= b <= 126 else 556 for b in _enc(s)) * size / 1000


def _lit(s):
    b = _enc(s).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b" ").replace(b"\n", b" ")
    return b"(" + b + b")"


def _rgb(hexcol, default=(0.15, 0.39, 0.92)):
    try:
        h = hexcol.lstrip("#")
        return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    except (AttributeError, ValueError):
        return default


def wrap(s, size, maxw, bold=False, max_lines=4):
    """Split text into lines no wider than maxw (long words are cut); more than max_lines ends in '...'."""
    lines = []
    for para in str(s).split("\n"):
        cur = ""
        for word in para.split(" "):
            cand = (cur + " " + word) if cur else word
            if width(cand, size, bold) <= maxw:
                cur = cand
                continue
            if cur:
                lines.append(cur)
            while width(word, size, bold) > maxw and len(word) > 1:   # a word longer than the column
                cut = len(word)
                while cut > 1 and width(word[:cut], size, bold) > maxw:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            cur = word
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        last = lines[-1]
        while last and width(last + "...", size, bold) > maxw:
            last = last[:-1]
        lines[-1] = last + "..."
    return lines or [""]


class _Page:
    def __init__(self):
        self.ops = []

    def rect(self, x, y, w, h, rgb):
        self.ops.append(b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (*rgb, x, y, w, h))

    def line(self, x1, y1, x2, y2, rgb, lw=0.5):
        self.ops.append(b"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (*rgb, lw, x1, y1, x2, y2))

    def text(self, x, y, s, size, bold=False, rgb=INK):
        self.ops.append(b"BT /%s %.1f Tf %.3f %.3f %.3f rg %.2f %.2f Td " % (b"F2" if bold else b"F1", size, *rgb, x, y) + _lit(s) + b" Tj ET")


class Doc:
    def __init__(self, report, paper="letter"):
        self.r = report
        self.W, self.H = PAGE_SIZES.get(paper, PAGE_SIZES["letter"])
        self.accent = _rgb(report.get("accent"))
        self.pages = []
        self.y = 0
        self.new_page()

    # --- layout -----------------------------------------------------------------------------------------------------
    def new_page(self):
        p = _Page()
        self.pages.append(p)
        p.rect(0, self.H - 6, self.W, 6, self.accent)
        top = self.H - MARGIN
        p.text(MARGIN, top - 4, self.r.get("company") or "", 9, True, MUTED)
        gen = self.r.get("generated") or ""
        p.text(self.W - MARGIN - width(gen, 8), top - 4, gen, 8, False, MUTED)
        self.y = top - 18
        if len(self.pages) == 1:
            self.y -= 14
            p.text(MARGIN, self.y, self.r.get("title") or "Report", 20, True)
            self.y -= 18
            if self.r.get("subtitle"):
                p.text(MARGIN, self.y, self.r["subtitle"], 10.5, False, MUTED)
                self.y -= 10
            self.y -= 12
        return p

    @property
    def page(self):
        return self.pages[-1]

    def need(self, h):
        if self.y - h < MARGIN + 18:
            self.new_page()

    def heading(self, s):
        self.need(40)
        self.y -= 16
        self.page.text(MARGIN, self.y, s, 13, True)
        self.y -= 6
        self.page.line(MARGIN, self.y, self.W - MARGIN, self.y, RULE, 0.75)
        self.y -= 12

    def para(self, s, size=9.5, rgb=MUTED):
        for ln in wrap(s, size, self.W - 2 * MARGIN, max_lines=40):
            self.need(size + 4)
            self.y -= size + 2.5
            self.page.text(MARGIN, self.y, ln, size, False, rgb)
        self.y -= 6

    def kpis(self, items):
        per = min(6, max(1, len(items)))
        gap = 10
        bw = (self.W - 2 * MARGIN - gap * (per - 1)) / per
        for i in range(0, len(items), per):
            self.need(54)
            top = self.y
            for j, k in enumerate(items[i:i + per]):
                x = MARGIN + j * (bw + gap)
                self.page.rect(x, top - 46, bw, 46, ZEBRA)
                self.page.rect(x, top - 46, 3, 46, LEVEL_RGB.get(k.get("level"), self.accent))
                val = text_of(k.get("value"))
                size = 17
                while size > 9 and width(val, size, True) > bw - 16:
                    size -= 1
                self.page.text(x + 10, top - 24, val, size, True, LEVEL_RGB.get(k.get("level"), INK))
                self.page.text(x + 10, top - 38, wrap(k.get("label") or "", 8, bw - 14, max_lines=1)[0], 8, False, MUTED)
            self.y = top - 46 - 10
        self.y -= 4

    def table(self, columns, rows, empty=None):
        if not rows:
            self.para(empty or "Nothing to show for this period.")
            return
        size, pad = 8.5, 4
        avail = self.W - 2 * MARGIN
        n = len(columns)
        if all(c.get("w") for c in columns):
            tot = sum(c["w"] for c in columns)
            widths = [avail * c["w"] / tot for c in columns]
        else:   # size columns by their content: header and the longest of most cells, then fit to the page
            nat = []
            for i, c in enumerate(columns):
                ws = sorted(width(text_of(r[i]) if i < len(r) else "", size) for r in rows[:400])
                p90 = ws[int(len(ws) * 0.9)] if ws else 0
                nat.append(max(width(c["label"], size, True), min(p90, 260)) + 2 * pad + 2)
            scale = avail / sum(nat)
            if scale < 1:   # shrink wide columns first, keep narrow ones readable
                minw = [min(w, 46) for w in nat]
                spare = avail - sum(minw)
                extra = [w - m for w, m in zip(nat, minw)]
                widths = [m + (e * spare / sum(extra) if sum(extra) else 0) for m, e in zip(minw, extra)]
            else:
                widths = [w * scale for w in nat]
        xs = [MARGIN + sum(widths[:i]) for i in range(n)]

        def header():
            hl = [wrap(c["label"], size, widths[i] - 2 * pad, True, 2) for i, c in enumerate(columns)]
            h = max(len(x) for x in hl) * (size + 2) + 2 * pad
            self.need(h + 20)
            self.page.rect(MARGIN, self.y - h, avail, h, HEAD)
            for i, c in enumerate(columns):
                for k, ln in enumerate(hl[i]):
                    tx = xs[i] + pad if c.get("align") != "right" else xs[i] + widths[i] - pad - width(ln, size, True)
                    self.page.text(tx, self.y - pad - (k + 1) * (size + 2) + 2, ln, size, True)
            self.y -= h

        header()
        for ri, row in enumerate(rows):
            cells = [wrap(text_of(row[i]) if i < len(row) else "", size, widths[i] - 2 * pad) for i in range(n)]
            h = max(len(c) for c in cells) * (size + 2) + 2 * pad
            if self.y - h < MARGIN + 18:
                self.new_page()
                header()
            if ri % 2:
                self.page.rect(MARGIN, self.y - h, avail, h, ZEBRA)
            for i, c in enumerate(columns):
                lvl = level_of(row[i]) if i < len(row) else None
                for k, ln in enumerate(cells[i]):
                    tx = xs[i] + pad if c.get("align") != "right" else xs[i] + widths[i] - pad - width(ln, size)
                    self.page.text(tx, self.y - pad - (k + 1) * (size + 2) + 2, ln, size, bool(lvl), LEVEL_RGB.get(lvl, INK))
            self.y -= h
            self.page.line(MARGIN, self.y, MARGIN + avail, self.y, RULE, 0.4)
        self.y -= 14

    def build(self):
        for s in self.r.get("sections") or []:
            if s.get("title"):
                self.heading(s["title"])
            if s.get("text"):
                self.para(s["text"])
            if s.get("kpis"):
                self.kpis(s["kpis"])
            if s.get("columns"):
                rows = s.get("rows") or []
                self.table(s["columns"], rows[:PDF_MAX_ROWS], s.get("empty"))
                if len(rows) > PDF_MAX_ROWS:
                    self.para(f"The first {PDF_MAX_ROWS:,} of {len(rows):,} rows - the Excel or CSV file of this report has them all.")
        return self

    # --- output -----------------------------------------------------------------------------------------------------
    def render(self):
        total = len(self.pages)
        for i, p in enumerate(self.pages, 1):   # footers, now the page count is known
            p.line(MARGIN, MARGIN, self.W - MARGIN, MARGIN, RULE, 0.5)
            p.text(MARGIN, MARGIN - 12, self.r.get("title") or "", 7.5, False, MUTED)
            s = f"Page {i} of {total}"
            p.text(self.W - MARGIN - width(s, 7.5), MARGIN - 12, s, 7.5, False, MUTED)
        objs = []   # body of object n is objs[n-1]

        def add(body):
            objs.append(body)
            return len(objs)

        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        pages_id = add(None)   # filled in below
        kids = []
        for p in self.pages:
            data = zlib.compress(b"\n".join(p.ops))
            cid = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            kids.append(add(b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R "
                            b"/Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> >>" % (pages_id, self.W, self.H, cid, f1, f2)))
        objs[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))
        cat = add(b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
        info = add(b"<< /Title " + _lit(self.r.get("title") or "Report") + b" /Producer (TikManager) /CreationDate (D:"
                   + time.strftime("%Y%m%d%H%M%S").encode() + b") >>")
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for n, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, cat, info, xref)
        return bytes(out)


def render(report, paper="letter"):
    """The report as PDF bytes."""
    return Doc(report, paper).build().render()
