"""The MIHx01 look, shared by the CLI and the workbench: palette, gradients and the crest.

Palette taken from the crest itself: neutral graphite surfaces (no blue cast), crest crimson for the
brand and for what is selected, gold for what you can act on and for ids, silver for structure,
green for "verified". Text is near-white and secondary text stays light enough to read.
"""

from __future__ import annotations

import os
from pathlib import Path

from rich.text import Text

ASSETS = Path(__file__).parent / "assets"

PALETTES = {
    # graphite with the crest's crimson / orange / gold: the default, and what the CLI always uses
    # azure and violet join the crest colours so each part of the workbench has its own clear hue
    "dark": {"BG": "#0E0F12", "SURFACE": "#16181D", "SURFACE2": "#1F2229", "EDGE": "#343842", "EDGE2": "#4A4F5A",
             "INK": "#F5F6F8", "INK2": "#E4E6EB", "DIM": "#A9AEBA", "DIM2": "#B9BDC8", "CRIMSON": "#FF3358",
             "GOLD": "#FFC233", "SILVER": "#D5D9E2", "GREEN": "#3EE88A", "ORANGE": "#FF7A1F",
             "AZURE": "#38C3FF", "VIOLET": "#B18CFF",
             "TRACK": "#2A2D35", "KNOB": "#5C6270", "SEL_INK": "#FFFFFF"},
    # paper: the same roles, darkened until every colour reads on white (WCAG AA for text)
    "light": {"BG": "#F3F4F6", "SURFACE": "#FFFFFF", "SURFACE2": "#E9EBEF", "EDGE": "#C9CDD5", "EDGE2": "#A3A9B4",
              "INK": "#15171C", "INK2": "#2A2E36", "DIM": "#555B68", "DIM2": "#4A505C", "CRIMSON": "#C8102E",
              "GOLD": "#8A5A00", "SILVER": "#3F4654", "GREEN": "#0F7A3A", "ORANGE": "#C2410C",
              "AZURE": "#0369A1", "VIOLET": "#6D28D9",
              "TRACK": "#DDE0E6", "KNOB": "#8A909B", "SEL_INK": "#15171C"},
}
MODE = "dark"
BG = SURFACE = SURFACE2 = EDGE = EDGE2 = INK = INK2 = DIM = DIM2 = CRIMSON = GOLD = SILVER = GREEN = ORANGE = ""
AZURE = VIOLET = ""
TRACK = KNOB = SEL_INK = AMBER = ""
BRAND_STOPS: tuple[str, ...] = ()
SEVERITY: dict[str, str] = {}


def use(mode: str) -> str:
    """Switch every colour in this module to the dark or light palette. Code that reads B.X at
    render time follows automatically; returns the mode now in use."""
    global MODE, AMBER, BRAND_STOPS
    mode = mode if mode in PALETTES else "dark"
    globals().update(PALETTES[mode])
    MODE, AMBER = mode, PALETTES[mode]["GOLD"]
    BRAND_STOPS = (CRIMSON, ORANGE, GOLD)
    SEVERITY.clear()
    SEVERITY.update({"critical": CRIMSON, "high": ORANGE, "medium": AMBER, "low": SILVER, "info": DIM})
    return mode


use("dark")


def _rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def blend(stops: tuple[str, ...], t: float) -> str:
    """Colour at position t (0..1) along a multi-stop gradient."""
    if len(stops) == 1:
        return stops[0]
    t = min(1.0, max(0.0, t)) * (len(stops) - 1)
    i = min(int(t), len(stops) - 2)
    f = t - i
    a, b = _rgb(stops[i]), _rgb(stops[i + 1])
    return "#{:02X}{:02X}{:02X}".format(*(round(x + (y - x) * f) for x, y in zip(a, b)))


def gradient(text: str, stops: tuple[str, ...] | None = None, bold: bool = True) -> Text:
    """Text whose letters run through the colour stops (the brand stops of the palette in use)."""
    stops = stops or BRAND_STOPS
    out = Text()
    n = max(1, len(text) - 1)
    for i, ch in enumerate(text):
        out.append(ch, style=("bold " if bold else "") + blend(stops, i / n))
    return out


def gradient_bar(width: int, stops: tuple[str, ...] | None = None, char: str = "━") -> Text:
    stops = stops or BRAND_STOPS
    return Text.assemble(*[(char, blend(stops, i / max(1, width - 1))) for i in range(width)])


def logo_enabled() -> bool:
    return not (os.environ.get("NO_COLOR") or os.environ.get("MIHX01_NO_LOGO"))


def crest_image(width: int, which: str = "cli"):
    """A Rich renderable of the crest: real pixels on terminals with Sixel or Kitty graphics,
    coloured half-blocks elsewhere. None when images are off or Pillow/textual-image are missing."""
    if not logo_enabled():
        return None
    try:
        from textual_image.renderable import Image as AutoImage
    except Exception:
        return None
    path = ASSETS / f"crest-{which}.png"
    return AutoImage(str(path), width=width) if path.exists() else None
