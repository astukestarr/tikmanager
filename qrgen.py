"""QR codes (ISO/IEC 18004), standard library only - for the printable guest Wi-Fi sign (guestnet.py).

Byte mode, error correction Q (25% of the code can be damaged - a printed sign gets scuffed) falling back to M when the
text is too long for Q, versions 1-40, the mask with the lowest penalty. Follows the well-known reference
implementation by Project Nayuki (MIT); checked against python-qrcode (identical modules) and the ZXing decoder.

  matrix(text)     -> list of rows of bools (True = dark), no quiet zone
  svg(text, ...)   -> an <svg> element (attributes only - no style - so it can go into a strict-CSP page)
  wifi(ssid, password) -> the "WIFI:" text phones understand (camera app: join the network)
"""

# per error correction level: (format bits, ECC codewords per block by version, number of blocks by version) - index 0 unused
_ECC = {
    "M": (0, [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
              28, 28, 28, 28, 28, 28, 28, 28, 28],
          [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38,
           40, 43, 45, 47, 49]),
    "Q": (3, [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30,
              30, 30, 30, 30, 30, 30, 30, 30, 30],
          [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51,
           53, 56, 59, 62, 65, 68]),
}


def _raw_modules(ver):
    """Modules available for data + ECC in a version (everything but the function patterns)."""
    n = (16 * ver + 128) * ver + 64
    if ver >= 2:
        a = ver // 7 + 2
        n -= (25 * a - 10) * a - 55
        if ver >= 7:
            n -= 36
    return n


def _data_codewords(ver, ecl):
    _, per, blocks = _ECC[ecl]
    return _raw_modules(ver) // 8 - per[ver] * blocks[ver]


def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    out = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            out[j] = _gf_mul(out[j], root)
            if j + 1 < degree:
                out[j] ^= out[j + 1]
        root = _gf_mul(root, 0x02)
    return out


def _rs_remainder(data, divisor):
    out = [0] * len(divisor)
    for b in data:
        factor = b ^ out.pop(0)
        out.append(0)
        for i, coef in enumerate(divisor):
            out[i] ^= _gf_mul(coef, factor)
    return out


def _align_positions(ver, size):
    if ver == 1:
        return []
    n = ver // 7 + 2
    step = 26 if ver == 32 else (ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    out = [6]
    pos = size - 7
    for _ in range(n - 1):
        out.insert(1, pos)
        pos -= step
    return out


class _Code:
    def __init__(self, ver, ecl, codewords, mask):
        self.ver, self.ecl = ver, ecl
        self.size = ver * 4 + 17
        self.m = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]
        self._function_patterns()
        self._draw(self._interleave(codewords))
        if mask is None:   # the mask with the lowest penalty
            best = None
            for k in range(8):
                self._mask(k)
                self._format(k)
                p = self._penalty()
                if best is None or p < best[0]:
                    best = (p, k)
                self._mask(k)   # XOR again = undo
            mask = best[1]
        self._mask(mask)
        self._format(mask)
        self.mask = mask

    def _set(self, x, y, dark):
        self.m[y][x] = dark
        self.fn[y][x] = True

    def _function_patterns(self):
        s = self.size
        for i in range(s):
            self._set(6, i, i % 2 == 0)
            self._set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (s - 4, 3), (3, s - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < s and 0 <= y < s:
                        self._set(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _align_positions(self.ver, s)
        last = len(pos) - 1
        for i, ax in enumerate(pos):
            for j, ay in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self._set(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self._format(0)   # reserves the format areas (redrawn with the real mask later)
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1 == 1
                a, b = s - 11 + i % 3, i // 3
                self._set(a, b, bit)
                self._set(b, a, bit)

    def _format(self, mask):
        data = _ECC[self.ecl][0] << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1
        s = self.size
        for i in range(6):
            self._set(8, i, bit(i))
        self._set(8, 7, bit(6))
        self._set(8, 8, bit(7))
        self._set(7, 8, bit(8))
        for i in range(9, 15):
            self._set(14 - i, 8, bit(i))
        for i in range(8):
            self._set(s - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self._set(8, s - 15 + i, bit(i))
        self._set(8, s - 8, True)   # the dark module

    def _interleave(self, data):
        _, per, nblocks = _ECC[self.ecl]
        nb, ecclen = nblocks[self.ver], per[self.ver]
        raw = _raw_modules(self.ver) // 8
        nshort = nb - raw % nb
        shortlen = raw // nb
        div = _rs_divisor(ecclen)
        blocks, k = [], 0
        for i in range(nb):
            dat = data[k:k + shortlen - ecclen + (0 if i < nshort else 1)]
            k += len(dat)
            ecc = _rs_remainder(dat, div)
            if i < nshort:
                dat = dat + [0]
            blocks.append(dat + ecc)
        out = []
        for i in range(len(blocks[0])):
            for j, blk in enumerate(blocks):
                if i != shortlen - ecclen or j >= nshort:
                    out.append(blk[i])
        return out

    def _draw(self, data):
        s, i = self.size, 0
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    up = ((right + 1) & 2) == 0
                    y = s - 1 - vert if up else vert
                    if not self.fn[y][x] and i < len(data) * 8:
                        self.m[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    MASKS = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0, lambda x, y: (x + y) % 3 == 0,
             lambda x, y: (x // 3 + y // 2) % 2 == 0, lambda x, y: x * y % 2 + x * y % 3 == 0,
             lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0, lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]

    def _mask(self, k):
        f = self.MASKS[k]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fn[y][x] and f(x, y):
                    self.m[y][x] = not self.m[y][x]

    def _penalty(self):
        s, m, p = self.size, self.m, 0
        lines = m + [[m[y][x] for y in range(s)] for x in range(s)]
        for line in lines:   # runs of 5+ of one colour; finder-like patterns
            run, prev = 0, None
            for v in line:
                if v == prev:
                    run += 1
                else:
                    if run >= 5:
                        p += run - 2
                    run, prev = 1, v
            if run >= 5:
                p += run - 2
            t = "".join("1" if v else "0" for v in line)
            p += 40 * (t.count("10111010000") + t.count("00001011101"))
        for y in range(s - 1):   # 2x2 blocks of one colour
            for x in range(s - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        dark = sum(v for row in m for v in row)
        total = s * s
        p += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
        return p


def encode(text, ecl=None, mask=None, min_version=1):
    """(version, ecl, mask, rows) for text, as UTF-8 bytes in byte mode."""
    data = text.encode("utf-8")
    for level in ([ecl] if ecl else ["Q", "M"]):
        for ver in range(min_version, 41):
            cap = _data_codewords(ver, level) * 8
            need = 4 + (8 if ver <= 9 else 16) + len(data) * 8
            if need <= cap:
                break
        else:
            continue
        bits = [0, 1, 0, 0] + [(len(data) >> i) & 1 for i in range((8 if ver <= 9 else 16) - 1, -1, -1)]
        for b in data:
            bits += [(b >> i) & 1 for i in range(7, -1, -1)]
        bits += [0] * min(4, cap - len(bits))
        bits += [0] * (-len(bits) % 8)
        words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
        pad = 0xEC
        while len(words) < cap // 8:
            words.append(pad)
            pad ^= 0xEC ^ 0x11
        c = _Code(ver, level, words, mask)
        return ver, level, c.mask, c.m
    raise ValueError("Too much text for a QR code.")


def matrix(text):
    return encode(text)[3]


def svg(text, px=8, quiet=4, title="QR code"):
    rows = matrix(text)
    n = len(rows) + 2 * quiet
    path = "".join(f"M{x + quiet} {y + quiet}h1v1h-1z" for y, row in enumerate(rows) for x, v in enumerate(row) if v)
    t = title.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="{n * px}" height="{n * px}" shape-rendering="crispEdges" '
            f'role="img" aria-label="{t}"><rect width="{n}" height="{n}" fill="#fff"/><path d="{path}" fill="#000"/></svg>')


def _wifi_escape(s):
    return "".join("\\" + c if c in '\\;,:"' else c for c in s)


def wifi(ssid, password=""):
    """The text phones' cameras read as "join this Wi-Fi" (open network when there's no password)."""
    if password:
        return f"WIFI:T:WPA;S:{_wifi_escape(ssid)};P:{_wifi_escape(password)};;"
    return f"WIFI:T:nopass;S:{_wifi_escape(ssid)};;"
