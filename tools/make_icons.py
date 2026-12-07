#!/usr/bin/env python3
"""Generate PQC Audit's SVG icons into assets/icons/.

The wordmark is drawn from Source Sans 3 Bold (SIL Open Font License) as
paths, so the logos render the same without the font installed.

    python3 tools/make_icons.py [path/to/SourceSans3-Bold.ttf]
"""
import os
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

OUT = os.path.join(os.path.dirname(__file__), "..", "assets", "icons")
FONT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.local/share/fonts/source-sans-pro/SourceSans3-Bold.ttf")

# Brand colors: dark theme first, the light theme's stronger steps second.
DARK = {"bg": "#151B26", "dots": "#8794FF", "hot": "#E0434A", "ink": "#E6EAF0"}
LIGHT = {"bg": "#FFFFFF", "dots": "#3D4FD6", "hot": "#B3261E", "ink": "#1C2430"}
SEV_LIGHT = {"fix": "#B3261E", "review": "#D99100", "plan": "#3E63DD", "pass": "#2F8F4E"}
SEV_DARK = {"fix": "#E0434A", "review": "#C98F1C", "plan": "#6C84F2", "pass": "#2E9F63"}


def write(name, body):
    with open(os.path.join(OUT, name), "w") as f:
        f.write(body.strip() + "\n")


def lattice(x, y, size, dots, hot, ring=False):
    """The mark: a 3x3 lattice with the centre point found (red)."""
    step = size / 3
    r = step * 0.34
    out = []
    for row in range(3):
        for col in range(3):
            cx, cy = x + step * (col + 0.5), y + step * (row + 0.5)
            if row == col == 1:
                if ring:
                    out.append(f'<circle cx="{cx:g}" cy="{cy:g}" r="{r * 1.75:g}" fill="none" stroke="{hot}" stroke-opacity=".35" stroke-width="{r * 0.28:g}"/>')
                out.append(f'<circle cx="{cx:g}" cy="{cy:g}" r="{r * 1.15:g}" fill="{hot}"/>')
            else:
                out.append(f'<circle cx="{cx:g}" cy="{cy:g}" r="{r:g}" fill="{dots}"/>')
    return "\n  ".join(out)


def text_path(text, x, baseline, cap_height, tracking=-0.01):
    """Glyph outlines for text, scaled so capitals are cap_height tall."""
    font = TTFont(FONT)
    gs, cmap, hmtx = font.getGlyphSet(), font.getBestCmap(), font["hmtx"]
    scale = cap_height / font["OS/2"].sCapHeight
    upm = font["head"].unitsPerEm
    pen = SVGPathPen(gs)
    pos = 0.0
    for ch in text:
        name = cmap[ord(ch)]
        gs[name].draw(TransformPen(pen, (scale, 0, 0, -scale, x + pos * scale, baseline)))
        pos += hmtx[name][0] + tracking * upm
    return pen.getCommands(), pos * scale


def app_icon(theme, name):
    c = theme
    write(name, f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="PQC Audit">
  <rect width="512" height="512" rx="112" fill="{c["bg"]}"/>
  {lattice(76, 76, 360, c["dots"], c["hot"], ring=True)}
</svg>''')


def favicon():
    # One file for both browser themes: on a dark tab strip the tile is
    # lifted a step so it doesn't disappear.
    write("favicon.svg", f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <style>
    .tile {{ fill: {LIGHT["ink"]}; }} .dot {{ fill: {DARK["dots"]}; }} .hot {{ fill: {DARK["hot"]}; }}
    @media (prefers-color-scheme: dark) {{ .tile {{ fill: #2A3446; }} }}
  </style>
  <rect class="tile" width="32" height="32" rx="7"/>
  <g class="dot"><circle cx="8" cy="8" r="2.6"/><circle cx="16" cy="8" r="2.6"/><circle cx="24" cy="8" r="2.6"/><circle cx="8" cy="16" r="2.6"/><circle cx="24" cy="16" r="2.6"/><circle cx="8" cy="24" r="2.6"/><circle cx="16" cy="24" r="2.6"/><circle cx="24" cy="24" r="2.6"/></g>
  <circle class="hot" cx="16" cy="16" r="3.4"/>
</svg>''')


def mark():
    # For inline use on a page: the dots follow the text color.
    write("mark.svg", f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" role="img" aria-label="PQC Audit">
  <g fill="currentColor"><circle cx="4" cy="4" r="2.6"/><circle cx="12" cy="4" r="2.6"/><circle cx="20" cy="4" r="2.6"/><circle cx="4" cy="12" r="2.6"/><circle cx="20" cy="12" r="2.6"/><circle cx="4" cy="20" r="2.6"/><circle cx="12" cy="20" r="2.6"/><circle cx="20" cy="20" r="2.6"/></g>
  <circle cx="12" cy="12" r="3.1" fill="{DARK["hot"]}"/>
</svg>''')


def logos():
    height, mark_size, gap = 64, 64, 22
    cap = 36
    for theme, name in ((LIGHT, "logo.svg"), (DARK, "logo-on-dark.svg")):
        d, width = text_path("PQC Audit", mark_size + gap, height / 2 + cap / 2, cap)
        w = mark_size + gap + width + 4
        write(name, f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {height}" role="img" aria-label="PQC Audit">
  {lattice(0, 0, mark_size, theme["dots"], theme["hot"])}
  <path fill="{theme["ink"]}" d="{d}"/>
</svg>''')
    # Stacked, for square spaces such as a social card or an About box.
    for theme, name in ((LIGHT, "logo-stacked.svg"), (DARK, "logo-stacked-on-dark.svg")):
        cap = 44
        d, width = text_path("PQC Audit", 0, 0, cap)
        w = max(width, 160) + 40
        mx = (w - 160) / 2
        tx = (w - width) / 2
        d, _ = text_path("PQC Audit", tx, 160 + 36 + cap, cap)
        write(name, f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {160 + 36 + cap + 16}" role="img" aria-label="PQC Audit">
  {lattice(mx, 0, 160, theme["dots"], theme["hot"], ring=True)}
  <path fill="{theme["ink"]}" d="{d}"/>
</svg>''')


SEV_SHAPES = {
    "fix": ('<path d="M8 1.2 15.2 14.2H.8z" fill="{c}" stroke="{c}" stroke-width="1" stroke-linejoin="round"/>'
            '<path d="M8 5.6v4M8 12v.1" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round"/>', "Must fix"),
    "review": ('<path d="M8 .8 15.2 8 8 15.2.8 8z" fill="{c}" stroke="{c}" stroke-width="1" stroke-linejoin="round"/>'
               '<circle cx="8" cy="8" r="1.6" fill="#fff"/>', "Should review"),
    "plan": ('<circle cx="8" cy="8" r="7.2" fill="{c}"/>'
             '<path d="M8 4.3V8l2.6 1.6" fill="none" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/>', "Plan for later"),
    "pass": ('<circle cx="8" cy="8" r="7.2" fill="{c}"/>'
             '<path d="m4.9 8.2 2.1 2.1 4.1-4.4" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>', "Passed"),
}


def severity_icons():
    for sev, (shape, label) in SEV_SHAPES.items():
        for colors, suffix in ((SEV_LIGHT, ""), (SEV_DARK, "-on-dark")):
            write(f"severity-{sev}{suffix}.svg", f'''
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="{label}">
  {shape.format(c=colors[sev])}
</svg>''')


def main():
    os.makedirs(OUT, exist_ok=True)
    app_icon(DARK, "app-icon.svg")
    app_icon(LIGHT, "app-icon-light.svg")
    favicon()
    mark()
    logos()
    severity_icons()


if __name__ == "__main__":
    main()
