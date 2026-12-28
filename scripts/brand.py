"""Regenerate every raster brand asset and the lockups from assets/brand/terrako-mark.svg.

    pip install pillow fonttools brotli numpy      (no network is used at run time)
    python scripts/brand.py                         (from the repo root)
    node scripts/brand.mjs                          (the SVG variants; run it first)

The mark is parsed from the SVG (tile and pixel cells), so editing the SVG and re-running this
script updates the icons. The wordmark "Terrako" is Source Serif 4
(semibold), taken from the bundled @fontsource-variable package in apps/desktop/node_modules
and turned into outlines: the lockups carry no font reference and nothing is fetched.

Writes:
  apps/desktop/build/{icon.ico,icon.png}
  packaging/flatpak/app.paranoia.Paranoia.png
  assets/brand/{lockup-light.{svg,png},lockup-dark.{svg,png},social-preview.png}
  site/og.png
Everything is flat colour (see docs/BRAND.md).
"""
import io
import re
import struct
import sys
import tempfile
from pathlib import Path

from fontTools.pens.basePen import BasePen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BRAND = ROOT / "assets/brand"
BUILD = ROOT / "apps/desktop/build"
FONT = ROOT / "apps/desktop/node_modules/@fontsource-variable/source-serif-4/files/source-serif-4-latin-wght-normal.woff2"
IVORY, GRAPHITE = "#FAF9F5", "#1F1E1D"
SCREENSHOT = ROOT / "docs/screenshots/pseudocode-dark.png"


# ---------------------------------------------------------------- the mark

def parse_mark(svg):
    """Read terrako-mark.svg: the dark tile and one path of pixel cells per colour (44 x 44 grid)."""
    rx, tile = re.search(r'<rect width="44" height="44" rx="([\d.]+)" fill="(#[0-9A-Fa-f]{6})"', svg).groups()
    layers = [
        (colour, [(int(c), int(r)) for c, r in re.findall(r"M(\d+)\.06 (\d+)\.06h", path)])
        for colour, path in re.findall(r'<path fill="(#[0-9A-Fa-f]{6})" d="([^"]+)"', svg)
    ]
    return {"rx": float(rx), "tile": tile, "layers": layers}


def hexrgb(h):
    return tuple(int(h[i : i + 2], 16) for i in (1, 3, 5))


MARK = parse_mark((BRAND / "terrako-mark.svg").read_text(encoding="utf8"))
HORIZON_ROW = 28


def render_mark(size):
    """RGBA render of the mark at size x size (supersampled, so edges are antialiased).

    From 128 px the drawing is exact. Below that the gaps between pixels would blur, so the cells
    are solid; up to 32 px the scatter is also left out, the horizon is two cells thick and the
    tile is cropped to the drawing (the same variant as the favicon).
    """
    small = size <= 32
    gap = 0.06 if size >= 128 else 0.0
    ss = 8 if size <= 256 else 4
    n = size * ss
    x0, span, rx = (2, 40, 9) if small else (0, 44, MARK["rx"])
    k = n / span
    img = Image.new("RGB", (n, n), hexrgb(MARK["tile"]))
    draw = ImageDraw.Draw(img)
    for colour, cells in MARK["layers"]:
        if small:
            cells = [c for c in cells if c[1] <= HORIZON_ROW] + [(c, r + 1) for c, r in cells if r == HORIZON_ROW]
        for c, r in cells:
            box = [round((c - x0 + gap) * k), round((r + gap) * k), round((c - x0 + 1 - gap) * k) - 1, round((r + 1 - gap) * k) - 1]
            draw.rectangle(box, fill=hexrgb(colour))
    alpha = Image.new("L", (n, n), 0)
    ImageDraw.Draw(alpha).rounded_rectangle([0, 0, n - 1, n - 1], radius=rx * k, fill=255)
    out = img.resize((size, size), Image.LANCZOS)
    out.putalpha(alpha.resize((size, size), Image.LANCZOS))
    return out


# ---------------------------------------------------------------- the wordmark

class Flatten(BasePen):
    """Glyph outline -> list of closed polygons (font units, y up)."""

    def __init__(self, glyphset):
        super().__init__(glyphset)
        self.contours, self.cur = [], []

    def _moveTo(self, p):
        self.cur = [p]

    def _lineTo(self, p):
        self.cur.append(p)

    def _curveToOne(self, a, b, c):
        p0 = self.cur[-1]
        for i in range(1, 17):
            t = i / 16
            u = 1 - t
            self.cur.append((u**3 * p0[0] + 3 * u * u * t * a[0] + 3 * u * t * t * b[0] + t**3 * c[0], u**3 * p0[1] + 3 * u * u * t * a[1] + 3 * u * t * t * b[1] + t**3 * c[1]))

    def _qCurveToOne(self, a, c):
        p0 = self.cur[-1]
        for i in range(1, 17):
            t = i / 16
            u = 1 - t
            self.cur.append((u * u * p0[0] + 2 * u * t * a[0] + t * t * c[0], u * u * p0[1] + 2 * u * t * a[1] + t * t * c[1]))

    def _closePath(self):
        if self.cur:
            self.contours.append(self.cur)
        self.cur = []

    _endPath = _closePath


def kern_pairs(font, glyph_names):
    """Horizontal pair kerning from GPOS 'kern' (PairPos formats 1 and 2), in font units."""
    gpos = font["GPOS"].table
    feats = [f for f in gpos.FeatureList.FeatureRecord if f.FeatureTag == "kern"]
    lookups = sorted({i for f in feats for i in f.Feature.LookupListIndex})
    out = {}
    for a, b in zip(glyph_names, glyph_names[1:]):
        val = 0
        for li in lookups:
            for st in gpos.LookupList.Lookup[li].SubTable:
                if st.LookupType == 9:
                    st = st.ExtSubTable
                if st.LookupType != 2 and getattr(st, "LookupType", 2) != 2:
                    continue
                cov = st.Coverage.glyphs
                if a not in cov:
                    continue
                if st.Format == 1:
                    for pvr in st.PairSet[cov.index(a)].PairValueRecord:
                        if pvr.SecondGlyph == b and pvr.Value1:
                            val += getattr(pvr.Value1, "XAdvance", 0) or 0
                elif st.Format == 2:
                    c1 = st.ClassDef1.classDefs.get(a, 0)
                    c2 = st.ClassDef2.classDefs.get(b, 0)
                    v = st.Class1Record[c1].Class2Record[c2].Value1
                    val += (getattr(v, "XAdvance", 0) or 0) if v else 0
                if val:
                    break
            if val:
                break
        out[(a, b)] = val
    return out


def wordmark_outline(text="Terrako", weight=600):
    """Return (polygons, width, ascent_cap) in font units; polygons are y-down, origin at baseline-left."""
    vf = TTFont(str(FONT))
    font = instancer.instantiateVariableFont(vf, {"wght": weight})
    gs, cmap = font.getGlyphSet(), font.getBestCmap()
    names = [cmap[ord(ch)] for ch in text]
    kern = kern_pairs(font, names)
    x, polys, placed = 0, [], []
    for i, nm in enumerate(names):
        placed.append((text[i], x))
        pen = Flatten(gs)
        gs[nm].draw(pen)
        polys += [[(px + x, -py) for px, py in c] for c in pen.contours]
        x += gs[nm].width + (kern.get((nm, names[i + 1]), 0) if i + 1 < len(names) else 0)
    cap = font["OS/2"].sCapHeight
    ttf = Path(tempfile.gettempdir()) / f"brand-source-serif-{weight}.ttf"
    font.save(str(ttf))
    return polys, x, cap, placed, ttf


def polys_to_path(polys, sx, tx, ty):
    return "".join("M" + "L".join(f"{tx + px * sx:.2f} {ty + py * sx:.2f}" for px, py in c) + "Z" for c in polys)


def raster_text(placed, ttf, size, sx, tx, baseline, ss=4):
    """Antialiased mask of the wordmark drawn by FreeType (handles the font's overlapping contours)."""
    from PIL import ImageFont

    w, h = size
    f = ImageFont.truetype(str(ttf), max(1, round(1000 * sx * ss)))
    mask = Image.new("L", (w * ss, h * ss), 0)
    d = ImageDraw.Draw(mask)
    for ch, x in placed:
        d.text(((tx + x * sx) * ss, baseline * ss), ch, font=f, fill=255, anchor="ls")
    return mask.resize(size, Image.LANCZOS)


# ---------------------------------------------------------------- containers

def png_bytes(im):
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


def write_ico(path, frames):
    """Windows icon: PNG frame for 256, 32-bit BMP (DIB + AND mask) for the smaller ones."""
    entries, blobs = [], []
    for sz, im in frames:
        if sz >= 256:
            data = png_bytes(im)
        else:
            rgba = im.convert("RGBA")
            px = rgba.load()
            rows = []
            for y in range(sz - 1, -1, -1):
                rows.append(b"".join(struct.pack("BBBB", px[x, y][2], px[x, y][1], px[x, y][0], px[x, y][3]) for x in range(sz)))
            mask_row = b"\x00" * (((sz + 31) // 32) * 4)
            data = struct.pack("<IiiHHIIiiII", 40, sz, sz * 2, 1, 32, 0, 0, 0, 0, 0, 0) + b"".join(rows) + mask_row * sz
        entries.append((0 if sz >= 256 else sz, len(data)))
        blobs.append(data)
    out = struct.pack("<HHH", 0, 1, len(frames))
    off = 6 + 16 * len(frames)
    for (d, ln), blob in zip(entries, blobs):
        out += struct.pack("<BBBBHHII", d, d, 0, 0, 1, 32, ln, off)
        off += ln
    path.write_bytes(out + b"".join(blobs))


# ---------------------------------------------------------------- lockups

def lockup(dark, w=991, h=300):
    polys, adv, cap, placed, ttf = wordmark_outline()
    ink = IVORY if dark else GRAPHITE
    tile = 200
    tx_tile, ty_tile = 40, (h - tile) // 2
    sx = (0.60 * tile) / cap  # cap height is 60% of the tile height
    tx = tx_tile + tile + 44
    ty = h / 2 + cap * sx / 2  # baseline
    path = polys_to_path(polys, sx, tx, ty)
    # tile as an inline group scaled from the 44 x 44 grid
    mark = (BRAND / "terrako-mark.svg").read_text(encoding="utf8")
    inner = re.search(r"<svg[^>]*>(.*)</svg>", mark, re.S).group(1).strip()
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Terrako">\n'
        f'<g transform="translate({tx_tile} {ty_tile}) scale({tile / 44:.5f})">{inner}</g>\n'
        f'<path d="{path}" fill="{ink}"/>\n</svg>\n'
    )
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    im.alpha_composite(render_mark(tile * 2).resize((tile, tile), Image.LANCZOS), (tx_tile, ty_tile))
    m = raster_text(placed, ttf, (w, h), sx, tx, ty)
    im.paste(Image.new("RGBA", (w, h), hexrgb(ink) + (255,)), (0, 0), m)
    return svg, im


def social_preview():
    w, h = 1280, 640
    im = Image.new("RGB", (w, h), hexrgb(IVORY))
    _, lk = lockup(False, 991, 300)
    lk = lk.resize((int(991 * 1.0), 300), Image.LANCZOS)
    im.paste(lk, ((w - 991) // 2, 120), lk)
    polys, adv, cap, placed, ttf = wordmark_outline("Local-first reverse engineering", 400)
    sx = 40 / cap * 0.7
    tw = adv * sx
    m = raster_text(placed, ttf, (w, h), sx, (w - tw) / 2, 470)
    im.paste(Image.new("RGB", (w, h), hexrgb("#57544C")), (0, 0), m)
    return im


def og_image():
    """Same layout as site/make-assets.py (lockup left, pseudocode screenshot right)."""
    og = Image.new("RGB", (1200, 630), hexrgb(IVORY))
    logo = Image.open(BRAND / "lockup-light.png").convert("RGBA")
    wd = 420
    logo = logo.resize((wd, round(logo.height * wd / logo.width)), Image.LANCZOS)
    og.paste(logo, (56, (630 - logo.height) // 2), logo)
    shot = Image.open(SCREENSHOT).convert("RGB").resize((640, 400), Image.LANCZOS)
    x, y = 504, 115
    og.paste(Image.new("RGB", (642, 402), hexrgb(GRAPHITE)), (x - 1, y - 1))
    og.paste(shot, (x, y))
    og.quantize(256, method=Image.Quantize.MAXCOVERAGE, dither=Image.Dither.NONE).save(ROOT / "site/og.png", optimize=True)


def main():
    if not FONT.exists():
        sys.exit(f"missing {FONT}: run npm ci in apps/desktop first")
    sizes = [16, 24, 32, 48, 64, 128, 256, 512]
    renders = {s: render_mark(s) for s in sizes}
    renders[512].save(BUILD / "icon.png", optimize=True)
    write_ico(BUILD / "icon.ico", [(s, renders[s]) for s in (16, 24, 32, 48, 64, 128, 256)])
    renders[512].save(ROOT / "packaging/flatpak/app.paranoia.Paranoia.png", optimize=True)
    for dark in (False, True):
        name = "dark" if dark else "light"
        svg, im = lockup(dark)
        (BRAND / f"lockup-{name}.svg").write_text(svg, encoding="utf8", newline="\n")
        im.save(BRAND / f"lockup-{name}.png", optimize=True)
    social_preview().save(BRAND / "social-preview.png", optimize=True)
    og_image()
    print("brand rasters written")


if __name__ == "__main__":
    main()
