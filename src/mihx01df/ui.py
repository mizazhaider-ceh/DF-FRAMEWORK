"""Terminal presentation for mihx01 (Rich). Analysis modules never import this: they return data
or call a plain `log(str)`; only the CLI decides how things look."""

from __future__ import annotations

import os
import re
from contextlib import contextmanager
from typing import Iterable, Iterator

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (BarColumn, DownloadColumn, Progress, SpinnerColumn, TextColumn,
                           TimeRemainingColumn, TransferSpeedColumn)
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from . import AUTHOR, __version__
from . import brand as B

def theme() -> Theme:
    """The styles commands print with, in the palette now in use (the workbench can be light or dark)."""
    on = "#FFFFFF" if B.MODE == "light" else "#1A1208"  # text on a coloured badge
    return Theme({
        "brand": f"bold {B.CRIMSON}", "steel": f"bold {B.INK}", "accent": f"bold {B.GOLD}", "gold": f"bold {B.AMBER}",
        "violet": f"bold {B.SILVER}", "muted": B.DIM, "ok": f"bold {B.GREEN}", "bad": f"bold {B.CRIMSON}",
        "warn": f"bold {B.AMBER}", "id": f"bold {B.GOLD}", "tag": B.SILVER, "path": B.INK2, "hash": B.DIM2,
        "sev.critical": f"bold #FFFFFF on {B.CRIMSON}", "sev.high": f"bold {on} on {B.ORANGE}",
        "sev.medium": f"bold {on} on {B.AMBER}", "sev.low": f"bold {on} on {B.GOLD}",
        "sev.info": f"bold {B.INK} on {B.EDGE}",
        "conf.high": f"bold {B.GREEN}", "conf.medium": f"bold {B.AMBER}", "conf.low": B.DIM,
        "repr.number": f"bold {B.GOLD}",
    })


THEME = theme()


class _Redirectable:
    """A Console stand-in whose target can be swapped (the workbench captures command output this way)."""

    def __init__(self, target: Console):
        object.__setattr__(self, "_target", target)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_target"), name)


# NO_COLOR and non-terminals are respected by Rich; MIHX01_WIDTH pins the width (handy for docs/tests)
console = _Redirectable(Console(theme=THEME, highlight=False,
                                width=int(os.environ["MIHX01_WIDTH"]) if os.environ.get("MIHX01_WIDTH") else None))
err = _Redirectable(Console(theme=THEME, stderr=True, highlight=False))
progress_hook = None  # callable(label, done, total) set by the workbench


@contextmanager
def redirect(target: Console, on_progress=None) -> Iterator[None]:
    """Send everything printed by commands (normal and error output) to `target`."""
    global progress_hook
    old = (object.__getattribute__(console, "_target"), object.__getattribute__(err, "_target"), progress_hook)
    object.__setattr__(console, "_target", target)
    object.__setattr__(err, "_target", target)
    progress_hook = on_progress
    try:
        yield
    finally:
        object.__setattr__(console, "_target", old[0])
        object.__setattr__(err, "_target", old[1])
        progress_hook = old[2]

LOGO = r"""  __  __ ___ _   _      ___  _   ___  ___
 |  \/  |_ _| | | |_ __/ _ \/ | |   \| __|
 | |\/| || || |_| \ \ / | | | | | |) | _|
 |_|  |_|___|\___//_\_\\___/|_| |___/|_|"""


def banner() -> Group:
    """The crest (real image where the terminal supports it) over a gradient title."""
    width = console.size.width
    art = B.crest_image(min(width - 4, 46), "cli") if console.is_terminal else None
    title = Text.assemble(B.gradient("MIHx01 DF"), "   ", ("evidence", "steel"), (" → ", "brand"),
                          ("timeline", "steel"), (" → ", "violet"), ("findings", "steel"), (" → ", "accent"),
                          ("report", "steel"), (f"   v{__version__}", "muted"))
    rule = B.gradient_bar(min(width - 2, max(title.cell_len, 64)))
    by = Text(f"built by {AUTHOR}", style="muted")
    parts = [art] if art is not None else [Text("\n").join(B.gradient(line) for line in LOGO.splitlines())]
    return Group(*parts, rule, title, by)


def sev(s: str) -> Text:
    return Text(f" {s} ", style=f"sev.{s}")


def conf(c: str) -> Text:
    return Text(c, style=f"conf.{c}")


def table(*cols: str | tuple[str, dict], title: str | None = None) -> Table:
    t = Table(box=box.ROUNDED, header_style=f"bold {B.GOLD}", border_style=B.EDGE, title=title,
              title_justify="left", title_style=f"bold {B.INK}", expand=False, row_styles=["", f"on {B.SURFACE}"])
    for c in cols:
        name, kw = (c, {}) if isinstance(c, str) else c
        t.add_column(name, **kw)
    return t


def ok(msg: str) -> None:
    console.print(Text("✔ ", style="ok") + Text.from_markup(msg))


def warn(msg: str) -> None:
    console.print(Text("▲ ", style="warn") + Text(msg))


def fail(msg: str) -> None:
    err.print(Text("✘ ", style="bad") + Text(msg))


def info(msg: str) -> None:
    console.print(Text.from_markup(msg))


_TAG = re.compile(r"^\[([^\]]{1,40})\]\s?(.*)$", re.S)


def log(msg: str) -> None:
    """Logger handed to analysis modules: '[tag] text' becomes a styled tag; text is never parsed as markup."""
    m = _TAG.match(str(msg))
    if not m:
        console.print(Text(str(msg)))
        return
    tag, rest = m.groups()
    style = "warn" if tag in ("remnant", "warning") else "bad" if tag in ("hidden", "failed") else "tag"
    if " failed " in rest:
        style = "bad"
    console.print(Text.assemble((f"[{tag}] ", style), rest))


def finding_line(fid: str, severity: str, title: str) -> None:
    console.print(Text.assemble("  ", (fid, "id"), " ", sev(severity), " ", title))


def findings_table(findings: Iterable[dict], title: str | None = None) -> Table:
    t = table("ID", "SEVERITY", "CONF", ("SRC", {"justify": "right"}), ("ORIGIN", {"style": "muted"}),
              ("TITLE", {"overflow": "fold", "ratio": 1}), title=title)
    for f in findings:
        n = f["independent_sources"]
        t.add_row(Text(f["id"], style="id"), sev(f["severity"]), conf(f["confidence"]),
                  Text(str(n), style="ok" if n >= 3 else "warn" if n == 2 else "muted"),
                  f["origin"], Text(f["title"]))
    return t


@contextmanager
def hashing(label: str, total: int) -> Iterator:
    """Progress bar for reading big evidence; yields a callback(done, total)."""
    with Progress(SpinnerColumn(style="brand"), TextColumn("[bold]{task.description}"), BarColumn(),
                  DownloadColumn(), TransferSpeedColumn(), TimeRemainingColumn(),
                  console=object.__getattribute__(console, "_target"), transient=True) as p:
        task = p.add_task(escape(label), total=total or None)

        def update(done: int, tot: int) -> None:
            p.update(task, completed=done, total=tot or None)
            if progress_hook:
                progress_hook(label, done, tot)
        yield update


@contextmanager
def _status(msg: str) -> Iterator:
    if progress_hook:
        progress_hook(msg, 0, 0)
    with object.__getattribute__(console, "_target").status(Text(msg), spinner="dots", spinner_style="brand") as s:
        yield s


status = _status


def open_path(path) -> bool:
    """Open a file with the desktop's viewer (WSL: the Windows default app). True if a viewer was started."""
    import shutil
    import subprocess
    p = str(path)
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if shutil.which("wslview"):
        subprocess.Popen(["wslview", p], **quiet)
        return True
    if shutil.which("explorer.exe") and shutil.which("wslpath"):
        win = subprocess.run(["wslpath", "-w", p], capture_output=True, text=True).stdout.strip()
        subprocess.Popen(["explorer.exe", win], **quiet)
        return True
    for opener in ("xdg-open", "open"):
        if shutil.which(opener):
            subprocess.Popen([opener, p], **quiet)
            return True
    return False


def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)
