"""Rebuild site/img/*.png from the committed screenshots. site/og.png is made by
scripts/brand.py. Needs Pillow (pip install pillow). Run from the repo root:
    python site/make-assets.py
Flat colour only; output is palette PNG to keep files small."""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "site"
SHOTS = ["pseudocode-dark", "listing-light", "graph-dark"]


def save(im, path, colors=128):
    im.convert("RGB").quantize(colors, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(path, optimize=True)


for name in SHOTS:
    im = Image.open(ROOT / "docs/screenshots" / f"{name}.png").convert("RGB")
    save(im.resize((1000, 625), Image.LANCZOS), OUT / "img" / f"{name}.png")
