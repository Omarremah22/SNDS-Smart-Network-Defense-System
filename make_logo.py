"""Draws the SNDS logo and app icon (run once; needs Pillow).
Outputs: assets/snds_logo.png (splash), assets/snds_logo_small.png (header),
         assets/snds.ico (window + exe icon)"""
import math
from PIL import Image, ImageDraw, ImageFilter

S = 2048                      # draw big, then shrink = smooth edges
TEAL = (45, 212, 191)
SKY = (56, 189, 248)
NAVY1 = (11, 18, 32)
NAVY2 = (22, 42, 72)


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(len(a)))


def gradient(size, c1, c2, diagonal=True):
    g = Image.new("RGB", (size, size))
    px = g.load()
    for y in range(size):
        for x in range(size):
            t = ((x + y) / (2 * size)) if diagonal else y / size
            px[x, y] = lerp(c1, c2, t)
    return g


def shield_points(cx, top, w, h, steps=60):
    """Shield outline: flat-ish top, curved sides meeting in a point."""
    pts = []
    half = w / 2
    # top edge with a small dip in the middle
    pts += [(cx - half, top + h * 0.10), (cx - half * 0.55, top + h * 0.03),
            (cx, top), (cx + half * 0.55, top + h * 0.03), (cx + half, top + h * 0.10)]
    # right side down to the point (quadratic curve)
    p0, p1, p2 = (cx + half, top + h * 0.10), (cx + half, top + h * 0.72), (cx, top + h)
    for i in range(1, steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
        pts.append((x, y))
    # left side back up (mirror)
    right = pts[5:]
    pts += [(2 * cx - x, y) for x, y in reversed(right[:-1])]
    return pts


def draw_logo(size=S, with_background=True):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    k = size / S

    if with_background:
        bg = gradient(size // 8, NAVY2, NAVY1).resize((size, size), Image.BICUBIC).convert("RGBA")
        mask = Image.new("L", (size, size), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=int(420 * k), fill=255)
        img.paste(bg, (0, 0), mask)

    cx = size / 2
    outer = shield_points(cx, 230 * k, 1300 * k, 1600 * k)
    inner = shield_points(cx, 340 * k, 1080 * k, 1360 * k)

    # soft glow behind the shield
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(glow).polygon(outer, fill=TEAL + (110,))
    glow = glow.filter(ImageFilter.GaussianBlur(70 * k))
    img.alpha_composite(glow)

    # shield ring with teal -> sky gradient
    ring_mask = Image.new("L", (size, size), 0)
    rd = ImageDraw.Draw(ring_mask)
    rd.polygon(outer, fill=255)
    rd.polygon(inner, fill=0)
    ring = gradient(size // 8, SKY, TEAL).resize((size, size), Image.BICUBIC).convert("RGBA")
    img.paste(ring, (0, 0), ring_mask)

    # dark inside of the shield
    inside = Image.new("L", (size, size), 0)
    ImageDraw.Draw(inside).polygon(inner, fill=255)
    img.paste(Image.new("RGBA", (size, size), NAVY1 + (255,)), (0, 0), inside)

    # network: center node + 5 outer nodes
    d = ImageDraw.Draw(img)
    center = (cx, 1010 * k)
    nodes = []
    for i in range(5):
        a = math.radians(-90 + i * 72)
        nodes.append((cx + math.cos(a) * 330 * k, 1010 * k + math.sin(a) * 330 * k))
    line_w = int(38 * k)
    for i, n in enumerate(nodes):
        d.line([center, n], fill=SKY + (255,), width=line_w)
        d.line([n, nodes[(i + 1) % 5]], fill=TEAL + (150,), width=int(24 * k))
    for n in nodes:
        r = 72 * k
        d.ellipse([n[0] - r, n[1] - r, n[0] + r, n[1] + r], fill=TEAL + (255,))
        r2 = 34 * k
        d.ellipse([n[0] - r2, n[1] - r2, n[0] + r2, n[1] + r2], fill=NAVY1 + (255,))
    r = 135 * k
    d.ellipse([center[0] - r, center[1] - r, center[0] + r, center[1] + r], fill=SKY + (255,))
    r = 70 * k
    d.ellipse([center[0] - r, center[1] - r, center[0] + r, center[1] + r], fill=(255, 255, 255, 255))
    return img


big = draw_logo()
big.resize((180, 180), Image.LANCZOS).save("assets/snds_logo.png")
big.resize((48, 48), Image.LANCZOS).save("assets/snds_logo_small.png")
big.resize((512, 512), Image.LANCZOS).save("assets/snds_logo_512.png")
big.resize((256, 256), Image.LANCZOS).save(
    "assets/snds.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("logo files written")
