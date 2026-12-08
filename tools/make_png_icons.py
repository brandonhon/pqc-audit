#!/usr/bin/env python3
"""Render PQC Audit's app icon as PNGs and a Windows .ico into assets/icons/.

Draws the same shapes as app-icon.svg (see make_icons.py) with Pillow, so
no SVG renderer is needed. Each size is drawn 8x larger and scaled down
for smooth edges. Below 48 px the faint ring around the centre dot is
left out: it only blurs at that size.

    python3 tools/make_png_icons.py
"""
import os

from PIL import Image, ImageDraw

OUT = os.path.join(os.path.dirname(__file__), "..", "assets", "icons")
PNG_SIZES = [16, 32, 48, 64, 128, 180, 192, 256, 512]
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
SUPER = 8

# Same colors and 512-unit geometry as app_icon() in make_icons.py.
BG, DOTS, HOT = (0x15, 0x1B, 0x26), (0x87, 0x94, 0xFF), (0xE0, 0x43, 0x4A)
RADIUS, ORIGIN, SIZE = 112, 76, 360


def render(px):
    s = px * SUPER / 512  # units to supersampled pixels
    img = Image.new("RGBA", (px * SUPER,) * 2, (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, 512 * s - 1, 512 * s - 1], radius=RADIUS * s, fill=BG)
    step = SIZE / 3
    r = step * 0.34

    def circle(cx, cy, radius, **kw):
        d.ellipse([(cx - radius) * s, (cy - radius) * s, (cx + radius) * s, (cy + radius) * s], **kw)

    for row in range(3):
        for col in range(3):
            cx, cy = ORIGIN + step * (col + 0.5), ORIGIN + step * (row + 0.5)
            if row == col == 1:
                if px >= 48:  # the ring, at 35% opacity over the tile
                    ring = tuple(round(b + (h - b) * 0.35) for h, b in zip(HOT, BG))
                    circle(cx, cy, r * 1.75, outline=ring, width=max(1, round(r * 0.28 * s)))
                circle(cx, cy, r * 1.15, fill=HOT)
            else:
                circle(cx, cy, r, fill=DOTS)
    return img.resize((px, px), Image.LANCZOS)


def main():
    os.makedirs(os.path.join(OUT, "png"), exist_ok=True)
    for px in PNG_SIZES:
        render(px).save(os.path.join(OUT, "png", f"app-icon-{px}.png"), optimize=True)
    # Pillow writes each size into the .ico from the largest image given.
    images = [render(px) for px in ICO_SIZES]
    images[-1].save(os.path.join(OUT, "app.ico"), sizes=[(px, px) for px in ICO_SIZES],
                    append_images=images[:-1])


if __name__ == "__main__":
    main()
