#!/usr/bin/env python3
"""Regenerate derived logo assets from assets/logo.webp (stdlib + macOS `sips` only).
  assets/logo-dark.png            wordmark recolored for light backgrounds (READMEs, docs)
  crates/app/assets/tray-*.rgba   64x64 raw RGBA menu-bar icons: ok = green dot, alert = red dot
  crates/app/assets/logo.png      the logo lockup shown in the window sidebar
"""
import os, struct, subprocess, tempfile, zlib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DARK = (17, 24, 39)


def read_png(path):
    d = open(path, "rb").read()
    pos, idat, w, h = 8, b"", 0, 0
    while pos < len(d):
        n, t = struct.unpack(">I4s", d[pos:pos + 8])
        c = d[pos + 8:pos + 8 + n]
        pos += 12 + n
        if t == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", c)
            assert (depth, ctype, interlace) == (8, 6, 0), "need 8-bit RGBA, non-interlaced"
        elif t == b"IDAT":
            idat += c
    raw, bpp, stride = zlib.decompress(idat), 4, w * 4
    rows, prev = [], bytearray(stride)
    for y in range(h):
        f, line = raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1: line[i] = (line[i] + a) & 255
            elif f == 2: line[i] = (line[i] + b) & 255
            elif f == 3: line[i] = (line[i] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line
    return w, h, rows


def write_png(path, w, h, rows):
    def chunk(t, c):
        return struct.pack(">I", len(c)) + t + c + struct.pack(">I", zlib.crc32(t + c))
    raw = b"".join(b"\0" + bytes(r) for r in rows)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def sips(*args):
    subprocess.run(["sips", *args], check=True, capture_output=True)


def is_gray(r, g, b):
    return max(r, g, b) - min(r, g, b) < 25


def is_green(r, g, b):
    return g > r + 40 and g > b + 40


tmp = tempfile.mkdtemp()
full = f"{tmp}/full.png"
sips("-s", "format", "png", f"{ROOT}/assets/logo.webp", "--out", full)
w, h, rows = read_png(full)

# --- wordmark for light backgrounds: light-gray letters -> dark, keep the green; trim to content
minx, miny, maxx, maxy = w, h, 0, 0
for y, row in enumerate(rows):
    for x in range(w):
        r, g, b, a = row[x * 4:x * 4 + 4]
        if a > 8:
            minx, maxx, miny, maxy = min(minx, x), max(maxx, x), min(miny, y), max(maxy, y)
            if is_gray(r, g, b):
                row[x * 4:x * 4 + 3] = bytes(DARK)
pad = 40
x0, y0, x1, y1 = max(minx - pad, 0), max(miny - pad, 0), min(maxx + pad, w - 1), min(maxy + pad, h - 1)
write_png(f"{ROOT}/assets/logo-dark.png", x1 - x0 + 1, y1 - y0 + 1, [r[x0 * 4:(x1 + 1) * 4] for r in rows[y0:y1 + 1]])

# --- tray icons: crop the S mark (left of the wordmark), put it on a dark rounded tile
w, h, rows = read_png(full)  # re-read: rows above were recolored in place
mark_right = minx + int((maxx - minx) * 0.2)  # mark occupies the left ~20% of the lockup
size = max(mark_right - minx, maxy - miny) + 20
cx, cy = (minx + mark_right) // 2, (miny + maxy) // 2
sips("-c", str(size), str(size), "--cropOffset", str(max(cy - size // 2, 0)), str(max(cx - size // 2, 0)), full, "--out", f"{tmp}/mark.png")
sips("-z", "52", "52", f"{tmp}/mark.png", "--out", f"{tmp}/m52.png")
mw, mh, mrows = read_png(f"{tmp}/m52.png")
N, R = 64, 14.0


def tile_alpha(x, y):  # rounded-rect coverage with ~1px antialiasing
    dx = max(abs(x + 0.5 - N / 2) - (N / 2 - R), 0)
    dy = max(abs(y + 0.5 - N / 2) - (N / 2 - R), 0)
    return max(0.0, min(1.0, R + 0.5 - (dx * dx + dy * dy) ** 0.5))


for name, recolor in (("ok", False), ("alert", True)):
    out = bytearray()
    for y in range(N):
        for x in range(N):
            ta = tile_alpha(x, y)
            r, g, b = DARK
            mx, my = x - (N - mw) // 2, y - (N - mh) // 2
            if 0 <= mx < mw and 0 <= my < mh:
                mr, mg, mb, ma = mrows[my][mx * 4:mx * 4 + 4]
                if recolor and is_green(mr, mg, mb):
                    mr, mg, mb = 239, 68, 68
                k = ma / 255
                r, g, b = (round(mr * k + r * (1 - k)), round(mg * k + g * (1 - k)), round(mb * k + b * (1 - k)))
            out += bytes((r, g, b, round(ta * 255)))
    os.makedirs(f"{ROOT}/crates/app/assets", exist_ok=True)
    open(f"{ROOT}/crates/app/assets/tray-{name}.rgba", "wb").write(out)
    write_png(f"{tmp}/preview-{name}.png", N, N, [out[i * N * 4:(i + 1) * N * 4] for i in range(N)])
# --- app sidebar logo: the full lockup (mark + wordmark), light letters, tight crop, 420px wide, no metadata
sips("-c", str(y1 - y0 + 1), str(x1 - x0 + 1), "--cropOffset", str(y0), str(x0), full, "--out", f"{tmp}/lockup.png")
sips("--resampleWidth", "420", f"{tmp}/lockup.png", "--out", f"{tmp}/lockup420.png")
lw, lh, lrows = read_png(f"{tmp}/lockup420.png")
write_png(f"{ROOT}/crates/app/assets/logo.png", lw, lh, lrows)
print("ok; previews in", tmp)
