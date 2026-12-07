"""Run a mihx01 command (the real CLI) and stream its Rich output line by line."""

from __future__ import annotations

import io
from typing import Callable

from rich.console import Console

from .. import ui


class _LineSink(io.TextIOBase):
    def __init__(self, emit: Callable[[str], None]):
        self.emit, self.buf = emit, ""

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.emit(line)
        return len(s)

    def flush(self) -> None:
        if self.buf:
            self.emit(self.buf)
            self.buf = ""


def run_cli(argv: list[str], emit: Callable[[str], None],
            on_progress: Callable[[str, int, int], None] | None = None, width: int = 110) -> int:
    """Run `mihx01 <argv>` in-process. `emit` receives ANSI-styled lines. Returns the exit code."""
    from .. import cli
    sink = _LineSink(emit)
    con = Console(file=sink, theme=ui.theme(), color_system="truecolor", force_terminal=False,
                  force_interactive=False, width=max(60, width), highlight=False, soft_wrap=False)
    code = 0
    with ui.redirect(con, on_progress):
        try:
            rc = cli.main(argv)
            code = rc if isinstance(rc, int) else 0
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        except Exception as exc:  # usage errors and anything unexpected: show, never crash the workbench
            msg = exc.format_message() if hasattr(exc, "format_message") else f"{type(exc).__name__}: {exc}"
            con.print(f"[bad]✘ {msg}[/]")
            code = 2
    sink.flush()
    return code
