#!/usr/bin/env python3
"""Generate Fumbo app icon: lime F + magnifier on dark, multi-size .ico.
Free, PIL only. Outputs crates/fumbo/assets/fumbo.ico + fumbo.png (512)
and an icon sheet for visual check if a path arg is given."""
import pathlib, sys
from PIL import Image, ImageDraw

LIME = (195, 216, 9, 255)      # #C3D809
DARK = (34, 32, 34, 255)       # #222022
PANEL = (43, 40, 43, 255)

def draw(size):
    s = size * 4  # supersample
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = s * 0.03
    d.rounded_rectangle([m, m, s - m, s - m], radius=s * 0.20, fill=DARK,
                        outline=(61, 56, 61, 255), width=max(2, int(s * 0.012)))
    # Bold geometric F, left of centre so magnifier fits bottom-right.
    x0, y0 = s * 0.24, s * 0.20
    bar = s * 0.15
    d.rectangle([x0, y0, x0 + bar, s * 0.80], fill=LIME)                      # stem
    d.rectangle([x0, y0, s * 0.68, y0 + bar], fill=LIME)                      # top
    d.rectangle([x0, s * 0.43, s * 0.58, s * 0.43 + bar * 0.92], fill=LIME)  # mid
    # Magnifier: dark lens, lime ring + handle, bottom-right.
    cx, cy, r = s * 0.66, s * 0.66, s * 0.185
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=PANEL,
              outline=LIME, width=int(s * 0.065))
    hx, hy = cx + r * 0.72, cy + r * 0.72
    d.line([hx, hy, s * 0.885, s * 0.885], fill=LIME, width=int(s * 0.085))
    d.ellipse([s * 0.845, s * 0.845, s * 0.925, s * 0.925], fill=LIME)
    return img.resize((size, size), Image.LANCZOS)

root = pathlib.Path(__file__).resolve().parent.parent
assets = root / "crates/fumbo/assets"
assets.mkdir(parents=True, exist_ok=True)
sizes = [16, 24, 32, 48, 64, 128, 256]
base = draw(256)
base.save(assets / "fumbo.ico", format="ICO",
          sizes=[(n, n) for n in sizes])
draw(512).save(assets / "fumbo.png")
print("wrote", assets / "fumbo.ico", sizes)
if len(sys.argv) > 1:  # icon sheet on light + dark, actual sizes
    sheet = Image.new("RGB", (760, 340), (240, 240, 240))
    sd = ImageDraw.Draw(sheet)
    sd.rectangle([0, 170, 760, 340], fill=(34, 32, 34))
    for row, yy in enumerate([30, 200]):
        x = 30
        for n in [16, 24, 32, 48, 64, 128]:
            sheet.paste(draw(n), (x, yy + (128 - n) // 2), draw(n))
            x += n + 28
    sheet.save(sys.argv[1])
    print("sheet", sys.argv[1])
