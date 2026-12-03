"""Generates app/res/app.ico: a simple, crisp icon drawn procedurally (no third-party deps).

Usage: python -I tools/make_icon.py <output.ico>
"""
import math
import struct
import sys

NAVY = (22, 28, 48)
ORANGE = (240, 140, 30)
LIGHT = (255, 214, 150)
RED = (222, 54, 54)


def blend(dst, src, a):
    return tuple(int(d + (s - d) * a) for d, s in zip(dst, src[:3])) + (min(255, int(dst[3] + a * 255)),)


def render(size):
    px = [(0, 0, 0, 0)] * (size * size)
    cx = cy = (size - 1) / 2.0
    r = size / 2.0 - 1.0
    for y in range(size):
        for x in range(size):
            d = math.hypot(x - cx, y - cy)
            if d > r + 0.5:
                continue
            a = min(1.0, max(0.0, r + 0.5 - d))
            px[y * size + x] = blend((0, 0, 0, 0), NAVY, a)
    # magnifier ring
    ring_cx, ring_cy = cx - size * 0.09, cy - size * 0.11
    ring_r = size * 0.29
    thick = max(1.2, size * 0.10)
    for y in range(size):
        for x in range(size):
            d = math.hypot(x - ring_cx, y - ring_cy)
            t = abs(d - ring_r)
            if t < thick / 2 + 0.5:
                a = min(1.0, thick / 2 + 0.5 - t)
                # highlight on the upper-left arc
                ang = math.atan2(y - ring_cy, x - ring_cx)
                col = LIGHT if (math.radians(150) < ang < math.radians(300)) else ORANGE
                px[y * size + x] = blend(px[y * size + x], col, a)
    # handle
    hx, hy = ring_cx + ring_r * 0.72, ring_cy + ring_r * 0.72
    ex, ey = cx + size * 0.36, cy + size * 0.37
    seg = math.hypot(ex - hx, ey - hy)
    hw = thick * 0.62
    for y in range(size):
        for x in range(size):
            t = ((x - hx) * (ex - hx) + (y - hy) * (ey - hy)) / (seg * seg)
            t = min(1.0, max(0.0, t))
            d = math.hypot(x - (hx + (ex - hx) * t), y - (hy + (ey - hy) * t))
            if d < hw + 0.5:
                a = min(1.0, hw + 0.5 - d)
                px[y * size + x] = blend(px[y * size + x], ORANGE, a)
    # lens dot (the "target")
    for y in range(size):
        for x in range(size):
            d = math.hypot(x - ring_cx, y - ring_cy)
            if d < ring_r * 0.34 + 0.5:
                a = min(1.0, ring_r * 0.34 + 0.5 - d)
                px[y * size + x] = blend(px[y * size + x], RED, a)
    return px


def ico(images):
    out = bytearray(struct.pack('<HHH', 0, 1, len(images)))
    offset = 6 + 16 * len(images)
    bodies = []
    for size, px in images:
        # 32-bit DIB (bottom-up) + AND mask
        stride = ((size + 31) // 32) * 4
        mask = bytearray(stride * size)
        dib = bytearray(struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0))
        for y in range(size - 1, -1, -1):
            for x in range(size):
                b, g, r, a = px[y * size + x]
                dib += bytes((b, g, r, a))
                if a == 0:
                    mask[y * stride + x // 8] |= 0x80 >> (x % 8)
        body = bytes(dib) + bytes(mask)
        bodies.append(body)
        out += struct.pack('<BBBBHHII', size if size < 256 else 0, size if size < 256 else 0, 0, 0, 1, 32, len(body), offset)
        offset += len(body)
    for b in bodies:
        out += b
    return bytes(out)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: make_icon.py <output.ico>')
    with open(sys.argv[1], 'wb') as f:
        f.write(ico([(s, render(s)) for s in (16, 20, 24, 32, 40, 48, 64)]))
    print('wrote', sys.argv[1])
