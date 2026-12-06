"""Build the crest assets from the master PNG (needs Pillow; run once when the logo changes).

    python tools/make_assets.py "Fierce Eagle Cybersecurity Crest.png"

Writes:
  docs/assets/logo.png              full-size master (no spaces in the name)
  src/mihx01df/assets/crest-tui.png   crest on the workbench background (#0F1013)
  src/mihx01df/assets/crest-cli.png   crest on black, for the command line banner
  src/mihx01df/assets/eagle-tui.png   the eagle alone, for the sidebar
  src/mihx01df/assets/logo-web.png    for the HTML report

The crest is composited onto a solid background instead of being cut out: cutting out the
black left holes in the dark feather shading, which is what made the terminal art look speckled.
The terminal renders these with real graphics (Sixel / Kitty) where it can, half-blocks otherwise.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageEnhance, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "src" / "mihx01df" / "assets"
DOCS = ROOT / "docs" / "assets"
TUI_BG = (0x0F, 0x10, 0x13)  # workbench background #0F1013


def _trim(img: Image.Image) -> Image.Image:
    """Crop to the crest: everything brighter than near-black (or opaque, if there is alpha)."""
    gray = img.convert("L").point(lambda v: 255 if v > 18 else 0)
    if img.mode == "RGBA":
        alpha = img.split()[3].point(lambda a: 255 if a > 40 else 0)
        gray = Image.composite(gray, Image.new("L", img.size, 0), alpha)
    box = gray.getbbox()
    pad = 12
    return img.crop((max(0, box[0] - pad), max(0, box[1] - pad), min(img.width, box[2] + pad), min(img.height, box[3] + pad)))


def _soft_key(img: Image.Image) -> Image.Image:
    """Turn the painted black backdrop transparent with a soft ramp (luma 6..26), so dark
    feather shading survives and edges do not fringe."""
    img = img.convert("RGBA")
    luma = img.convert("L").point(lambda v: 0 if v <= 6 else 255 if v >= 26 else int((v - 6) * 255 / 20))
    img.putalpha(ImageChops.multiply(img.split()[3], luma))
    return img


def _on(img: Image.Image, bg: tuple[int, int, int], width: int) -> Image.Image:
    base = Image.new("RGBA", img.size, bg + (255,))
    base.alpha_composite(_soft_key(img))
    out = base.convert("RGB").resize((width, round(img.height * width / img.width)), Image.LANCZOS)
    out = out.filter(ImageFilter.UnsharpMask(radius=1.2, percent=90, threshold=2))
    return ImageEnhance.Contrast(out).enhance(1.08)


def main(src: str) -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    DOCS.mkdir(parents=True, exist_ok=True)
    master = _trim(Image.open(src).convert("RGBA"))
    shutil.copyfile(src, DOCS / "logo.png")
    for old in ASSETS.glob("*.ans"):
        old.unlink()
    _on(master, TUI_BG, 480).save(ASSETS / "crest-tui.png", optimize=True)
    _on(master, (0, 0, 0), 640).save(ASSETS / "crest-cli.png", optimize=True)
    _on(master, (0, 0, 0), 640).save(ASSETS / "logo-web.png", optimize=True)
    w, h = master.size
    eagle = master.crop((int(w * 0.31), 0, int(w * 0.69), int(h * 0.55)))
    _on(eagle, TUI_BG, 360).save(ASSETS / "eagle-tui.png", optimize=True)
    print("assets:", sorted(f"{p.name} {p.stat().st_size // 1024} KB" for p in ASSETS.iterdir()))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "Fierce Eagle Cybersecurity Crest.png"))
