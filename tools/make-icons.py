"""Regenerates icons/*.png and store/promo-small-440x280.png.  Usage: python3 tools/make-icons.py"""
import os
from PIL import Image, ImageDraw, ImageFilter

SS = 8  # supersampling factor, for clean edges
TEAL = (15, 139, 141, 255)
WHITE = (255, 255, 255, 255)
ROOT = os.path.join(os.path.dirname(__file__), '..')


def bezier(p0, p1, p2, n=28):
    out = []
    for i in range(n + 1):
        t = i / n
        out.append(((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
                    (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1]))
    return out


def shield(ox, oy, s):
    """Shield in a 96x96 box, placed at (ox, oy) and scaled by s."""
    pts = [(48, 0), (92, 13), (92, 44)]
    pts += bezier((92, 44), (90, 76), (48, 96))[1:]
    pts += bezier((48, 96), (6, 76), (4, 44))[1:]
    pts += [(4, 13)]
    return [(ox + x * s, oy + y * s) for x, y in pts]


def draw_shield(img, ox, oy, s, fill, check, glow):
    poly = shield(ox, oy, s)
    if glow:  # subtle white outer glow so the icon also reads on dark backgrounds
        layer = Image.new('RGBA', img.size, (0, 0, 0, 0))
        ImageDraw.Draw(layer).polygon(poly, fill=(255, 255, 255, 120), outline=(255, 255, 255, 120), width=max(1, int(3 * s)))
        img.alpha_composite(layer.filter(ImageFilter.GaussianBlur(1.6 * s)))
    d = ImageDraw.Draw(img)
    d.polygon(poly, fill=fill)
    pts = [(ox + x * s, oy + y * s) for x, y in [(27, 50), (42, 65), (70, 31)]]
    w = max(1, int(11 * s))
    d.line(pts, fill=check, width=w, joint='curve')
    for p in (pts[0], pts[-1]):
        r = w / 2
        d.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill=check)


def icon(size):
    pad = 16 if size == 128 else max(1, round(size * 0.06))  # 128px: 96px artwork + 16px padding per side
    big = Image.new('RGBA', (size * SS, size * SS), (0, 0, 0, 0))
    s = (size - 2 * pad) / 96 * SS
    draw_shield(big, pad * SS, pad * SS, s, TEAL, WHITE, glow=True)
    return big.resize((size, size), Image.LANCZOS)


def promo(w=440, h=280):
    bg = Image.new('RGBA', (w, h))
    px = bg.load()
    top, bottom = (18, 163, 165), (9, 98, 100)
    for y in range(h):
        t = y / (h - 1)
        c = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
        for x in range(w):
            px[x, y] = c
    big = bg.resize((w * SS, h * SS), Image.BILINEAR)
    art = 190  # shield height in output px
    s = art / 96 * SS
    draw_shield(big, (w * SS - 96 * s) / 2, (h * SS - 96 * s) / 2, s, WHITE, (9, 98, 100, 255), glow=False)
    return big.resize((w, h), Image.LANCZOS).convert('RGB')


os.makedirs(os.path.join(ROOT, 'icons'), exist_ok=True)
for n in (16, 32, 48, 128):
    icon(n).save(os.path.join(ROOT, 'icons', f'icon{n}.png'))
promo().save(os.path.join(ROOT, 'store', 'promo-small-440x280.png'))
print('wrote icons/ and store/promo-small-440x280.png')
