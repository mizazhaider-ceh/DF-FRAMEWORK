"""MIHx01 DF workbench (Textual): do everything the CLI does, from inside one screen."""

from __future__ import annotations

import os

import json
import shutil
import time
from functools import partial
from pathlib import Path

from rich.table import Table
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.command import Hit, Hits, Provider
from textual.containers import Center, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import (Button, ContentSwitcher, DataTable, Footer, Input, Label, OptionList, ProgressBar,
                             RichLog, Select, Static, TabbedContent, TabPane)
from textual.widgets.option_list import Option

from .. import AUTHOR, __version__
from ..core.case import SEVERITIES, Case, CaseError
from .. import brand as B
from ..ui import LOGO

# textual-image asks the terminal what it can draw (Sixel / Kitty graphics) when it is imported;
# that has to happen before Textual takes over stdin, so it is imported here, at module load.
try:
    from textual_image.renderable import Image as _AutoRenderable, SixelImage as _Sixel, TGPImage as _TGP
    from textual_image.widget import Image as CrestImage
    REAL_GRAPHICS = _AutoRenderable in (_Sixel, _TGP)  # real pixels, not half-blocks
except Exception:  # Pillow or textual-image missing: fall back to the text logo
    CrestImage, REAL_GRAPHICS = None, False
from . import introspect
from .jobs import run_cli
from .widgets import CONFIRM, GUIDE, SEV_STYLE, ActionForm, ConfirmScreen, PathField, sev_text

THEME_NAME = {"dark": "mihx01-eagle", "light": "mihx01-paper"}


def palette_vars(mode: str) -> dict[str, str]:
    """The tcss reads $bg, $ink, $crimson … from these variables."""
    p = B.PALETTES[mode]
    return {"bg": p["BG"], "surface": p["SURFACE"], "surface2": p["SURFACE2"], "edge": p["EDGE"], "edge2": p["EDGE2"],
                 "ink": p["INK"], "ink2": p["INK2"], "dim": p["DIM"], "dim2": p["DIM2"], "orange": p["ORANGE"],
                 "azure": p["AZURE"], "violet": p["VIOLET"],
                 "crimson": p["CRIMSON"], "gold": p["GOLD"], "silver": p["SILVER"], "green": p["GREEN"],
                 "track": p["TRACK"], "knob": p["KNOB"], "sel-ink": p["SEL_INK"],
                 # quiet scrollbars: a thin graphite (or grey) thumb that lights up gold while dragged
                 "scrollbar": p["EDGE"], "scrollbar-hover": p["DIM"], "scrollbar-active": p["GOLD"],
                 "scrollbar-background": p["BG"], "scrollbar-background-hover": p["BG"],
                 "scrollbar-background-active": p["BG"], "scrollbar-corner-color": p["BG"]}


def make_theme(mode: str) -> Theme:
    """The workbench theme for one palette."""
    p, variables = B.PALETTES[mode], palette_vars(mode)
    return Theme(name=THEME_NAME[mode], dark=mode == "dark",
                 primary=p["CRIMSON"], secondary=p["GOLD"], accent=p["GOLD"], warning=p["GOLD"], error=p["CRIMSON"],
                 success=p["GREEN"], foreground=p["INK"], background=p["BG"], surface=p["SURFACE"], panel=p["SURFACE2"],
                 variables=variables)


THEME = make_theme("dark")
# every menu group has its own hue, glyph and one-line purpose, so the sidebar reads at a glance
GROUP_STYLE = {"Start": ("★", "CRIMSON", "begin here"), "Acquire": ("⬇", "ORANGE", "bring evidence in"),
               "Case": ("◆", "GOLD", "integrity"), "Analyse": ("◈", "AZURE", "read the evidence"),
               "Reason": ("◉", "VIOLET", "make sense of it"), "Toolkit": ("✚", "GREEN", "hands-on tools"),
               "Tools": ("✦", "SILVER", "housekeeping")}


def nav_options() -> list[Option]:
    """The sidebar menu in the active palette (rebuilt on a theme switch)."""
    opts: list[Option] = []
    for group, items in NAV:
        icon, colour, purpose = GROUP_STYLE[group]
        c = getattr(B, colour)
        opts.append(Option(Text.assemble((f"{icon} ", f"bold {c}"), (group, f"bold {c}"), (f"  {purpose}", B.DIM)),
                           id=f"g-{group}", disabled=True))
        opts += [Option(Text.assemble(("▏ ", c), label), id=key) for key, label in items]
    return opts

NAV = [
    ("Start", [("overview", "Overview"), ("evidence", "Add evidence"), ("auto", "Auto-analyse")]),
    ("Acquire", [("acquire image", "Image a disk"), ("acquire folder", "Copy a folder"),
                 ("acquire memory", "Capture RAM"), ("live collect", "Live system"), ("acquire devices", "List disks")]),
    ("Case", [("custody", "Chain of custody")]),
    ("Analyse", [("disk analyze", "Disk image"), ("hidden scan", "Hidden data in files"),
                 ("usb link", "USB devices"), ("windows ingest", "Windows artifacts"), ("logs ingest", "Linux logs"),
                 ("browser ingest", "Browser history"), ("memory sweep", "Memory"), ("ioc search", "Indicators"),
                 ("hashset scan", "Hash sets"), ("yara scan", "YARA")]),
    ("Reason", [("findings", "Findings"), ("graph", "Findings graph"), ("timeline", "Timeline"), ("rules run", "Detection rules"),
                ("limitations", "Limitations"), ("report", "Report")]),
    ("Toolkit", [('tools carve', 'File carver'), ('tools decode', 'Decoder'), ('tools time', 'Timestamp decoder'), ('tools strings', 'Strings'), ('tools entropy', 'Entropy map'), ('tools hex', 'Hex viewer'), ('tools lnk', 'Shortcuts (LNK)'), ('tools recyclebin', 'Recycle Bin'), ('tools hashdir', 'Hash & compare'), ('tools fstimeline', 'Folder timeline')]),
    ("Tools", [("note", "Log a manual step"), ("doctor", "Tool check")]),
]
NAV_LABEL = {k: v for _, items in NAV for k, v in items}
TOOLKIT = next(items for g, items in NAV if g == "Toolkit")
NEXT_FOR_KIND = {"disk": "disk analyze", "memory": "memory sweep", "registry": "usb link", "logs": "logs ingest",
                 "browser": "browser ingest"}
RECENT = Path(os.environ.get("MIHX01_CONFIG_DIR") or Path.home() / ".config" / "mihx01") / "recent.json"


def settings_path() -> Path:
    return RECENT.parent / "settings.json"  # beside the recent-cases list (tests point RECENT elsewhere)


def load_settings() -> dict:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_setting(key: str, value) -> None:
    try:
        data = load_settings()
        data[key] = value
        settings_path().parent.mkdir(parents=True, exist_ok=True)
        settings_path().write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass  # a read-only home must not stop the workbench


def pid(key: str) -> str:
    return "p-" + key.replace(" ", "-")


def recent_cases() -> list[str]:
    try:
        return [p for p in json.loads(RECENT.read_text()) if (Path(p) / "case.db").exists()]
    except Exception:
        return []


def remember(root: Path) -> None:
    items = [str(root)] + [p for p in recent_cases() if p != str(root)]
    RECENT.parent.mkdir(parents=True, exist_ok=True)
    RECENT.write_text(json.dumps(items[:8]))


def is_case(p: Path) -> bool:
    return (p / "case.db").exists()


def open_in_browser(widget, path: Path | str) -> None:
    """Open a file with the desktop's viewer; if there is none, copy its path instead."""
    from ..ui import open_path
    path = str(path)
    if open_path(Path(path)):
        widget.notify(f"Opening {Path(path).name} in your browser")
        return
    widget.app.copy_to_clipboard(path)
    widget.notify(f"No viewer found; path copied: {path}", severity="warning")


def build_explorer(root: Path, view: str = "overview", out: Path | None = None) -> Path:
    from ..modules import explorer
    with Case(root) as c:
        return explorer.write(c, out, view=view)


def open_explorer(widget, root: Path, view: str = "overview") -> None:
    """Write reports/explorer.html from the case database and open it on one view."""
    try:
        out = build_explorer(root, view)
    except Exception as exc:  # never take the workbench down for a page that could not be written
        widget.notify(f"The Case Explorer could not be written: {exc}", severity="error")
        return
    open_in_browser(widget, out)


def density(stamps: list[str], width: int = 64) -> tuple[Text, str, str]:
    """A one-line bar chart of when events happened (▁ … █), over the busy part of the range."""
    from datetime import datetime, timezone
    ts = sorted(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() for s in stamps if s)
    if len(ts) < 2:
        return Text(""), "", ""
    keep, n = ts, len(ts)
    for _ in range(6):  # split off far-away clusters, as the Explorer does, while 75% of the events stay
        span = keep[-1] - keep[0]
        gaps = [(keep[i] - keep[i - 1], i) for i in range(1, len(keep))]
        g, i = max(gaps)
        if span <= 0 or g <= span * .5:
            break
        side = keep[:i] if i >= len(keep) - i else keep[i:]
        if len(side) < n * .75:
            break
        keep = side
    lo, hi = keep[0], keep[-1] if keep[-1] > keep[0] else keep[0] + 1
    bins = [0] * width
    for t in keep:
        bins[min(width - 1, int((t - lo) / (hi - lo) * width))] += 1
    mx, marks = max(bins), " ▁▂▃▄▅▆▇█"
    bar = Text()
    for b in bins:
        bar.append(marks[0 if not b else max(1, round(b / mx * 8))], B.ORANGE if b else B.EDGE)
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M")  # noqa: E731
    extra = f" · {n - len(keep)} event(s) far outside this range" if len(keep) < n else ""
    return bar, fmt(lo), fmt(hi) + extra


# ===================================================================== welcome
class WelcomeScreen(Screen):
    """Open an existing case or start a new one."""

    def compose(self) -> ComposeResult:
        with Vertical(id="welcome"):
            with Center():
                if CrestImage is not None and B.logo_enabled():
                    yield CrestImage(str(B.ASSETS / "crest-tui.png"), id="logo")
                else:
                    yield Static(Text("\n").join(B.gradient(x) for x in LOGO.splitlines()), id="logo-text")
            with Center():
                yield Static(B.gradient_bar(78), id="welcome-rule")
            with Center():
                yield Static(Text.assemble(B.gradient("MIHx01 DF"), ("   evidence → timeline → findings → report", B.INK),
                                           (f"   v{__version__}", B.DIM)), id="tagline")
            with Center():
                yield Static(Text(f"built by {AUTHOR}", style=B.DIM), id="byline")
            with Horizontal(id="welcome-cols"):
                with Vertical(classes="welcome-col"):
                    yield Static("Open a case", classes="section-title")
                    recent = recent_cases()
                    if recent:
                        yield OptionList(*[Option(p, id=p) for p in recent], id="recent")
                    else:
                        yield Static("No recent cases yet.", classes="hint")
                    yield PathField(False, want_dir=True, id="open-path")
                    yield Button("Open case", variant="primary", id="open")
                with Vertical(classes="welcome-col"):
                    yield Static("Start a new case", classes="section-title")
                    yield Label("Case name")
                    yield Input(placeholder="e.g. 2026-014 USB theft", id="new-name")
                    yield Label("Investigator")
                    yield Input(placeholder="Your name", id="new-investigator")
                    yield Label("Folder to create")
                    yield PathField(False, want_dir=True, id="new-path")
                    yield Label("Description")
                    yield Input(placeholder="Optional", id="new-description")
                    yield Button("Create case", variant="primary", id="create")
        yield Footer()

    @on(OptionList.OptionSelected, "#recent")
    def _recent(self, e: OptionList.OptionSelected) -> None:
        self.app.open_case(Path(e.option.id))

    @on(Button.Pressed, "#open")
    def _open(self) -> None:
        p = Path(self.query_one("#open-path", PathField).value or ".").expanduser()
        if is_case(p):
            self.app.open_case(p)
        else:
            self.notify(f"No case at {p}. Choose the folder that contains case.db.", severity="error")

    @on(Button.Pressed, "#create")
    def _create(self) -> None:
        name = self.query_one("#new-name", Input).value.strip()
        who = self.query_one("#new-investigator", Input).value.strip()
        folder = self.query_one("#new-path", PathField).value.strip()
        if not (name and who and folder):
            self.notify("Fill in the case name, investigator and folder", severity="error")
            return
        root = Path(folder).expanduser()
        if root.exists() and is_case(root):
            self.notify("That folder already holds a case; open it instead", severity="error")
            return
        if root.exists() and any(root.iterdir()):
            root = root / "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in name).strip("-")
        try:
            Case.create(root, name, who, self.query_one("#new-description", Input).value.strip()).close()
        except Exception as exc:
            self.notify(str(exc), severity="error", title="Could not create the case")
            return
        self.notify(f"Case created in {root}")
        self.app.open_case(root)


# ===================================================================== pages
class Page(VerticalScroll):
    def __init__(self, key: str, root: Path, **kw):
        super().__init__(id=pid(key), classes="page", **kw)
        self.key, self.root = key, root

    def heading(self, title: str, help_: str = "") -> ComposeResult:
        # "▍" crimson is an accent; the title inherits its colour from CSS so it follows the theme instantly
        yield Static(Text.assemble(("▍", B.CRIMSON), (title, "bold")), classes="page-title")
        if help_:
            yield Static(help_, classes="page-help")

    def reload(self) -> None:
        for form in self.query(ActionForm):
            form.reload_evidence()


class ActionPage(Page):
    def __init__(self, key: str, root: Path, action: introspect.Action, **kw):
        super().__init__(key, root, **kw)
        self.action = action

    def compose(self) -> ComposeResult:
        yield from self.heading(NAV_LABEL.get(self.key, self.action.title),
                                "" if self.key in GUIDE else self.action.title + " " + self.action.help)
        yield ActionForm(self.action, self.root, show_title=False)


START_STEPS = [("evidence", "1  Add evidence", "hash, copy, verify"),
               ("auto", "2  Auto-analyse", "finds what is hidden"),
               ("graph", "3  Open graph", "see what connects"),
               ("report", "4  Report", "write it up")]


class OverviewPage(Page):
    def compose(self) -> ComposeResult:
        yield Static(id="ov-head")
        yield Static(id="ov-start-title", classes="section-title")
        with Horizontal(id="ov-start"):
            for key, label, sub in START_STEPS:
                yield Button(f"{label}\n{sub}", id=f"start-{key.replace(' ', '-')}", classes="start-step", name=key)
        yield Static(id="ov-counts")
        yield Static("Findings by severity", classes="section-title")
        yield Static(id="ov-bar")
        yield Static("What needs attention", classes="section-title")
        t = DataTable(id="ov-top", cursor_type="row", zebra_stripes=False)
        t.add_columns("Finding", "Severity", "Sources", "Title")
        yield t
        yield Static("Next step", classes="section-title")
        yield Static(id="ov-next-text")
        with Horizontal(classes="buttons"):
            yield Button("", id="ov-next", variant="primary")
            yield Button("◈  Open Case Explorer", id="ov-explore",
                         tooltip="One page in your browser: graph, timeline, investigation path, evidence map, custody")

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        self.query_one("#ov-start-title", Static).update(Text.assemble(
            ("Start here", f"bold {B.INK}"), ("   new to this? follow the steps left to right", B.DIM)))
        with Case(self.root) as c:
            m = c.meta
            n = {t: c.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                 for t in ("evidence", "events", "findings", "hits")}
            fs = c.findings()
            evs = c.evidence()
        self.query_one("#ov-head", Static).update(Text.assemble(
            ("▍", B.CRIMSON), Text(m["name"], style=f"bold {B.INK}"), "\n", (m.get("description") or "", B.INK),
            ("\n" if m.get("description") else ""), (f"{m['investigator']}, opened {m['created_utc'][:10]}", B.DIM)))
        self.query_one("#ov-counts", Static).update(Text.assemble(
            *[x for label, key in (("evidence items", "evidence"), ("timeline events", "events"),
                                   ("findings", "findings"), ("indicator hits", "hits"))
              for x in ((f"{n[key]:,}", f"bold {B.GOLD}"), (f" {label}     ", B.DIM))]))
        counts = {s: sum(f["severity"] == s for f in fs) for s in reversed(SEVERITIES)}
        total = sum(counts.values())
        bar, legend = Text(), Text()
        if total:
            width = 60
            for s, k in counts.items():
                if k:
                    bar.append("█" * max(1, round(width * k / total)), SEV_STYLE[s].replace("bold ", ""))
                    legend.append_text(sev_text(s))
                    legend.append(f" {k}    ", B.DIM)
        else:
            bar.append("No findings yet.", B.DIM)
        self.query_one("#ov-bar", Static).update(Text.assemble(bar, "\n", legend))
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        t = self.query_one("#ov-top", DataTable)
        t.clear()
        for f in sorted(fs, key=lambda f: (-rank[f["severity"]], f["id"]))[:6]:
            title = f["title"] if len(f["title"]) <= 78 else f["title"][:77] + "…"
            t.add_row(Text(f["id"], f"bold {B.GOLD}"), sev_text(f["severity"]), str(f["independent_sources"]),
                      title, key=f["id"])
        t.display = bool(fs)
        target, text = self._next(evs, n, fs)
        self.query_one("#ov-next-text", Static).update(text)
        self.next_target = target
        self.query_one("#ov-next", Button).label = "Open " + NAV_LABEL.get(target, target).lower()

    def _next(self, evs, n, fs) -> tuple[str, str]:
        if not evs:
            return "evidence", "Register the first evidence item. It is hashed on intake and never modified."
        if not n["events"] and not fs:
            key = NEXT_FOR_KIND.get(evs[0].kind, "auto")
            return key, f"{evs[0].label} is registered but not analysed yet."
        if not any((self.root / "reports").glob("report-*.html")):
            return "report", f"{len(fs)} findings recorded. Review them, then generate the report."
        return "findings", "Review the findings and link the strongest ones to more sources."

    @on(Button.Pressed, "#ov-next")
    def _go(self) -> None:
        self.screen.show(self.next_target)

    @on(Button.Pressed, "#ov-explore")
    def _explore(self) -> None:
        open_explorer(self, self.root, "overview")

    @on(Button.Pressed, ".start-step")
    def _start(self, e: Button.Pressed) -> None:
        self.screen.show(e.button.name)

    @on(DataTable.RowSelected, "#ov-top")
    def _open_finding(self, e: DataTable.RowSelected) -> None:
        self.screen.show("findings", focus_finding=str(e.row_key.value))


class EvidencePage(Page):
    def __init__(self, key, root, acts, **kw):
        super().__init__(key, root, **kw)
        self.acts = acts

    def compose(self) -> ComposeResult:
        yield from self.heading("Evidence", "Originals are referenced in place and only ever read. "
                                            "Hashes are taken on intake; verify any time to prove nothing changed.")
        with TabbedContent():
            with TabPane("Registered", id="ev-tab-list"):
                t = DataTable(id="ev-table", cursor_type="row", zebra_stripes=True)
                t.add_columns("Id", "Kind", "Size", "Time zone", "SHA-256", "Label", "Integrity")
                yield t
                with Horizontal(classes="buttons"):
                    yield Button("Verify selected", id="ev-verify-one")
                    yield Button("Verify all", id="ev-verify-all", variant="primary")
            with TabPane("Add evidence", id="ev-tab-add"):
                yield ActionForm(introspect.find(self.acts, "evidence add"), self.root)

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        super().reload()
        t = self.query_one("#ev-table", DataTable)
        t.clear()
        with Case(self.root) as c:
            for e in c.evidence():
                orig = c.hashes(e.id)
                # latest re-verification value per algorithm (each algorithm row has its own timestamp)
                ver = {r["algo"]: (r["value"], r["computed_utc"]) for r in c.db.execute(
                    "SELECT algo, value, computed_utc FROM hashes h WHERE evidence_id=? AND role='verify' AND "
                    "computed_utc = (SELECT MAX(computed_utc) FROM hashes WHERE evidence_id=h.evidence_id "
                    "AND role='verify' AND algo=h.algo)", (e.id,))}
                if ver:
                    last = max(ts for _, ts in ver.values())
                    same = all(ver.get(a, (None,))[0] == v for a, v in orig.items() if a in ver)
                    integ = Text("✔ verified " + last[:16].replace("T", " "), B.GREEN) if same \
                        else Text("✘ changed since intake", f"bold {B.CRIMSON}")
                else:
                    integ = Text("hashed on intake", B.DIM)
                size = f"{e.size / 1024 ** 2:,.1f} MB" if e.size >= 1024 ** 2 else f"{e.size:,} B"
                t.add_row(Text(e.id, f"bold {B.GOLD}"), e.kind, size, e.source_tz,
                          Text(orig.get("sha256", "")[:16] + "…", B.SILVER), e.label, integ, key=e.id)

    @on(Button.Pressed, "#ev-verify-all")
    def _all(self) -> None:
        self.screen.run(["evidence", "verify", "--all"], "Verify all evidence")

    @on(Button.Pressed, "#ev-verify-one")
    def _one(self) -> None:
        t = self.query_one("#ev-table", DataTable)
        if not t.row_count:
            self.notify("No evidence registered yet", severity="warning")
            return
        eid = t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value
        self.screen.run(["evidence", "verify", eid], f"Verify {eid}")


class CustodyPage(Page):
    def compose(self) -> ComposeResult:
        yield from self.heading("Chain of custody", "Every action is appended to a hash chain. "
                                                    "Editing or deleting any entry breaks the chain from that point.")
        yield Static(id="cu-status")
        t = DataTable(id="cu-table", cursor_type="row", zebra_stripes=True)
        t.add_columns("#", "Time (UTC)", "Actor", "Action", "Evidence", "Entry hash")
        yield t
        with Horizontal(classes="buttons"):
            yield Button("Verify chain", id="cu-verify", variant="primary")
            yield Button("Re-verify all evidence", id="cu-ev")
            yield Button("◈  Open chain view", id="cu-explore", tooltip="The hash chain drawn entry by entry, in your browser")

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        t = self.query_one("#cu-table", DataTable)
        t.clear()
        with Case(self.root) as c:
            problems = c.verify_custody()
            rows = list(c.db.execute("SELECT seq, ts_utc, actor, action, evidence_id, entry_hash FROM custody "
                                     "ORDER BY seq DESC LIMIT 500"))
        self.query_one("#cu-status", Static).update(
            Text(f"✔ Intact. {len(rows)} most recent entries shown, newest first.", B.GREEN) if not problems else
            Text(f"✘ Broken: {'; '.join(problems[:3])}", f"bold {B.CRIMSON}"))
        for r in rows:
            t.add_row(str(r["seq"]), r["ts_utc"][:19].replace("T", " "), r["actor"], r["action"],
                      r["evidence_id"] or "", Text(r["entry_hash"][:20] + "…", B.SILVER))

    @on(Button.Pressed, "#cu-verify")
    def _verify(self) -> None:
        self.screen.run(["custody", "verify"], "Verify the chain of custody")

    @on(Button.Pressed, "#cu-ev")
    def _ev(self) -> None:
        self.screen.run(["evidence", "verify", "--all"], "Verify all evidence")

    @on(Button.Pressed, "#cu-explore")
    def _explore(self) -> None:
        open_explorer(self, self.root, "custody")


class FindingsPage(Page):
    def __init__(self, key, root, acts, **kw):
        super().__init__(key, root, **kw)
        self.acts = acts
        self.cache: dict[str, dict] = {}

    def compose(self) -> ComposeResult:
        yield from self.heading("Findings", "Conclusions with the artifacts behind them. "
                                            "Three or more independent sources support high confidence.")
        with TabbedContent():
            with TabPane("Review", id="fi-tab-review"):
                with Horizontal(classes="filters"):
                    yield Select([(s, s) for s in reversed(SEVERITIES)], prompt="Any severity", id="fi-sev")
                    yield Input(placeholder="Search titles and descriptions", id="fi-q")
                with Horizontal(id="fi-split"):
                    t = DataTable(id="fi-table", cursor_type="row", zebra_stripes=True)
                    t.add_columns("Id", "Severity", "Conf.", "Src", "Title")
                    yield t
                    with VerticalScroll(id="fi-detail"):
                        yield Static("Select a finding to see its evidence.", id="fi-body", classes="hint")
            with TabPane("Record a finding", id="fi-tab-add"):
                yield ActionForm(introspect.find(self.acts, "finding add"), self.root)

    def on_mount(self) -> None:
        self.reload()

    def reload(self, focus: str | None = None) -> None:
        with Case(self.root) as c:
            fs = c.findings()
        self.cache = {f["id"]: f for f in fs}
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        sel = self.query_one("#fi-sev", Select).value
        q = self.query_one("#fi-q", Input).value.strip().lower()
        t = self.query_one("#fi-table", DataTable)
        t.clear()
        for f in sorted(fs, key=lambda f: (-rank[f["severity"]], f["id"])):
            if isinstance(sel, str) and rank[f["severity"]] < rank[sel]:
                continue
            if q and q not in (f["title"] + " " + (f["description"] or "")).lower():
                continue
            n = f["independent_sources"]
            t.add_row(Text(f["id"], f"bold {B.GOLD}"), sev_text(f["severity"]), f["confidence"],
                      Text(str(n), B.GREEN if n >= 3 else B.GOLD if n == 2 else B.DIM), f["title"], key=f["id"])
        if focus and focus in self.cache:
            for i, row_key in enumerate(t.rows):
                if row_key.value == focus:
                    t.move_cursor(row=i)
            self._show(focus)

    @on(Select.Changed, "#fi-sev")
    @on(Input.Changed, "#fi-q")
    def _filter(self) -> None:
        self.reload()

    @on(DataTable.RowHighlighted, "#fi-table")
    def _hl(self, e: DataTable.RowHighlighted) -> None:
        if e.row_key is not None:
            self._show(str(e.row_key.value))

    def _show(self, fid: str) -> None:
        f = self.cache.get(fid)
        if not f:
            return
        links = Table(box=None, show_header=True, header_style=f"bold {B.DIM}", pad_edge=False, expand=True)
        links.add_column("Source", style=B.GOLD, no_wrap=True)
        links.add_column("Reference", overflow="fold")
        for lk in f["links"]:
            links.add_row(lk["source"] or lk["kind"], str(lk["ref"]))
        head = Text.assemble((f"{f['id']}  ", f"bold {B.GOLD}"), (f["title"], "bold"), "\n",
                             sev_text(f["severity"]), (f"   confidence {f['confidence']}", B.INK),
                             (f"   {f['independent_sources']} independent source(s)   from {f['origin']}", B.DIM),
                             "\n\n", (f["description"] or "", B.INK), "\n")
        from rich.console import Group
        body = self.query_one("#fi-body", Static)
        body.remove_class("hint")
        body.update(Group(head, links) if f["links"] else head)


class TimelinePage(Page):
    LIMIT = 1000

    def __init__(self, key, root, acts, **kw):
        super().__init__(key, root, **kw)
        self.acts = acts

    def compose(self) -> ComposeResult:
        yield from self.heading("Timeline", "Every source, one clock: all times are UTC. "
                                            "Filter by text and time, or pivot around a moment.")
        with TabbedContent():
            with TabPane("Browse", id="tl-tab-browse"):
                with Horizontal(classes="filters"):
                    yield Input(placeholder="Contains…", id="tl-q")
                    yield Input(placeholder="From (UTC)", id="tl-start")
                    yield Input(placeholder="Until (UTC)", id="tl-end")
                    yield Input(placeholder="Around (UTC)", id="tl-around")
                    yield Input("10", placeholder="± minutes", id="tl-min", type="number")
                    yield Button("Apply", id="tl-apply", variant="primary")
                    yield Button("Clear", id="tl-clear")
                    yield Button("◈  Visual", id="tl-visual", tooltip="Zoomable lanes per artifact, in your browser")
                yield Static(id="tl-density")
                yield Static(id="tl-summary", classes="hint")
                t = DataTable(id="tl-table", cursor_type="row", zebra_stripes=True)
                t.add_columns("Time (UTC)", "Artifact", "Action", "Subject", "Detail")
                yield t
            with TabPane("Export", id="tl-tab-export"):
                yield ActionForm(introspect.find(self.acts, "timeline export"), self.root)

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        from .. import timeline
        v = {k: self.query_one(f"#tl-{k}", Input).value.strip() for k in ("q", "start", "end", "around", "min")}
        try:
            with Case(self.root) as c:
                total = c.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                if v["around"]:
                    rows = timeline.around(c, v["around"], float(v["min"] or 10), v["q"] or None)
                else:
                    rows = c.events(v["start"] or None, v["end"] or None, v["q"] or None, self.LIMIT)
        except ValueError as exc:
            self.notify(str(exc), severity="error")
            return
        rows = list(rows)[: self.LIMIT]
        t = self.query_one("#tl-table", DataTable)
        t.clear()
        for r in rows:
            t.add_row(Text(r["ts_utc"][:23].replace("T", " "), B.DIM), Text(r["artifact"], B.GOLD),
                      r["action"] or "", str(r["subject"] or "")[:90], Text(str(r["detail"] or "")[:90], B.DIM))
        self.query_one("#tl-summary", Static).update(
            f"{len(rows):,} of {total:,} events shown" + (" (first 1,000)" if len(rows) == self.LIMIT else "")
            if total else "No timeline events yet. They come from Windows artifacts, Linux logs, browser history, "
                          "shortcuts, the disk timeline and live response: run one of those, then come back.")
        bar, start, end = density([r["ts_utc"] for r in rows], 64)
        self.query_one("#tl-density", Static).update(
            Text.assemble(("When  ", B.DIM), bar, "\n", (f"      {start} → {end}  (UTC)", B.DIM)) if start else "")
        t.display = bool(rows)

    @on(Button.Pressed, "#tl-apply")
    @on(Input.Submitted, ".filters Input")
    def _apply(self) -> None:
        self.reload()

    @on(Button.Pressed, "#tl-visual")
    def _visual(self) -> None:
        open_explorer(self, self.root, "timeline")

    @on(Button.Pressed, "#tl-clear")
    def _clear(self) -> None:
        for k in ("q", "start", "end", "around"):
            self.query_one(f"#tl-{k}", Input).value = ""
        self.reload()


class LimitationsPage(Page):
    def __init__(self, key, root, acts, **kw):
        super().__init__(key, root, **kw)
        self.acts = acts

    def compose(self) -> ComposeResult:
        yield from self.heading("Limitations", "What was not examined or could not be proven. "
                                               "They get their own section in the report.")
        yield Static(id="li-list")
        yield ActionForm(introspect.find(self.acts, "limitation add"), self.root, show_title=False)

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        with Case(self.root) as c:
            items = c.limitations()
        self.query_one("#li-list", Static).update(
            Text("\n").join([Text.assemble((f"{i}. ", B.DIM), t) for i, t in enumerate(items, 1)])
            if items else Text("None recorded yet.", B.DIM))


class ReportPage(Page):
    def __init__(self, key, root, acts, **kw):
        super().__init__(key, root, **kw)
        self.acts = acts

    def compose(self) -> ComposeResult:
        yield from self.heading("Report", "Markdown and a self-contained HTML page: evidence register, integrity, "
                                          "findings with their sources, timeline highlights, limitations and every "
                                          "command that was run.")
        yield ActionForm(introspect.find(self.acts, "report"), self.root, show_title=False)
        yield Static("Generated reports", classes="section-title")
        t = DataTable(id="re-table", cursor_type="row", zebra_stripes=True)
        t.add_columns("File", "Created", "Size")
        yield t
        with Horizontal(classes="buttons"):
            yield Button("Open selected", id="re-open")
            yield Button("Copy path", id="re-copy")

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        t = self.query_one("#re-table", DataTable)
        t.clear()
        files = sorted((self.root / "reports").glob("report-*.*"), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files:
            t.add_row(p.name, time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime)),
                      f"{p.stat().st_size / 1024:,.0f} KB", key=str(p))

    def _selected(self) -> str | None:
        t = self.query_one("#re-table", DataTable)
        if not t.row_count:
            self.notify("Generate a report first", severity="warning")
            return None
        return t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value

    @on(Button.Pressed, "#re-open")
    def _open(self) -> None:
        p = self._selected()
        if p:
            open_in_browser(self, p)

    @on(Button.Pressed, "#re-copy")
    def _copy(self) -> None:
        p = self._selected()
        if p:
            self.app.copy_to_clipboard(p)
            self.notify("Path copied")


class GraphPage(Page):
    """Findings graph: a tree here, and an interactive page in the browser."""

    def compose(self) -> ComposeResult:
        yield from self.heading("Findings graph", "Each evidence item with the findings that rest on it, worst first. "
                                                  "The interactive graph (in your browser) zooms, pans, searches and "
                                                  "filters, and shows what supports any node or link you click.")
        with Horizontal(classes="buttons"):
            yield Button("▶  Open interactive graph", id="gr-open", variant="primary")
            yield Button("Investigation path", id="gr-path", tooltip="Findings in the order the events behind them happened")
            yield Button("Evidence map", id="gr-map", tooltip="Evidence → what was read from it → findings")
            yield Button("Copy file path", id="gr-copy")
        yield Static(id="gr-stats", classes="hint")
        yield Static(id="gr-tree")

    def on_mount(self) -> None:
        self.reload()

    def _build(self):
        from ..modules import graph
        with Case(self.root) as c:
            g = graph.build(c)
        return graph, g, self.root / "reports" / "findings-graph.html"

    def reload(self) -> None:
        graph, g, out = self._build()
        self.path = out
        lines = graph.tree_lines(g)
        n_f = sum(1 for n in g["nodes"] if n["kind"] == "finding")
        self.query_one("#gr-stats", Static).update(
            f"{n_f} findings · {len(g['nodes']) - n_f} evidence items, artifacts and indicators · {len(g['edges'])} links")
        self.query_one("#gr-tree", Static).update(
            Text("\n").join(Text(t, style=c) for t, c in lines) if lines else
            Text("No findings yet. Run Auto-analyse or any analysis page first.", style=B.DIM))

    @on(Button.Pressed, "#gr-open")
    def _open(self) -> None:
        try:
            build_explorer(self.root, "graph", self.path)
        except Exception as exc:
            self.notify(f"The graph page could not be written: {exc}", severity="error")
            return
        open_in_browser(self, self.path)

    @on(Button.Pressed, "#gr-path")
    def _path(self) -> None:
        open_explorer(self, self.root, "path")

    @on(Button.Pressed, "#gr-map")
    def _map(self) -> None:
        open_explorer(self, self.root, "map")

    @on(Button.Pressed, "#gr-copy")
    def _copy(self) -> None:
        build_explorer(self.root, "graph", self.path)
        self.app.copy_to_clipboard(str(self.path))
        self.notify(f"Path copied: {self.path}")


class DoctorPage(Page):
    def compose(self) -> ComposeResult:
        yield from self.heading("Tool check", "External tools are used when present. "
                                              "Anything missing only disables the features that need it.")
        t = DataTable(id="dr-table", cursor_type="row", zebra_stripes=True)
        t.add_columns("Group", "Tool", "Status", "Where / how to get it")
        yield t

    def on_mount(self) -> None:
        self.reload()

    def reload(self) -> None:
        from ..cli import EXTRAS, TOOLS
        t = self.query_one("#dr-table", DataTable)
        t.clear()
        for grp, tools in TOOLS.items():
            for i, tool in enumerate(tools):
                p = shutil.which(tool)
                t.add_row(grp if i == 0 else "", tool, Text("✔ found", B.GREEN) if p else Text("missing", B.DIM),
                          p or "")
        for i, (mod, why, pkg) in enumerate(EXTRAS):
            try:
                __import__(mod)
                ok = True
            except ImportError:
                ok = False
            t.add_row("Python extras" if i == 0 else "", mod, Text("✔ found", B.GREEN) if ok else
                      Text("missing", B.DIM), why if ok else f"{why}: pip install {pkg}")


# ===================================================================== workbench
SIDEBAR_MIN, SIDEBAR_MAX, SIDEBAR_DEFAULT = 22, 60, 34


class Splitter(Static):
    """The bar between the menu and the page. Drag it to resize the menu; double-click to reset.
    (Keyboard: Ctrl+← / Ctrl+→ resize, Ctrl+B hides or shows the menu.)"""

    def __init__(self, **kw):
        super().__init__("", **kw)
        self._dragging = False

    def on_mouse_down(self, event: events.MouseDown) -> None:
        self._dragging = True
        self.capture_mouse()
        self.add_class("-dragging")
        event.stop()

    def on_mouse_move(self, event: events.MouseMove) -> None:
        if self._dragging and isinstance(self.screen, Workbench):
            self.screen.set_sidebar_width(event.screen_x, save=False)

    def on_mouse_up(self, event: events.MouseUp) -> None:
        if self._dragging:
            self._dragging = False
            self.release_mouse()
            self.remove_class("-dragging")
            if isinstance(self.screen, Workbench):
                save_setting("sidebar_width", self.screen.sidebar_width)

    def on_click(self, event: events.Click) -> None:
        if event.chain == 2 and isinstance(self.screen, Workbench):
            self.screen.set_sidebar_width(SIDEBAR_DEFAULT)


class Workbench(Screen):
    BINDINGS = [
        Binding("ctrl+b", "toggle_menu", "Menu"),
        Binding("ctrl+left", "menu_narrower", "Narrower menu", show=False),
        Binding("ctrl+right", "menu_wider", "Wider menu", show=False),
        Binding("ctrl+l", "toggle_log", "Activity"),
        Binding("f11", "max_log", "Full-screen activity", show=False),
        Binding("escape", "leave_log", "Back", show=False),
        Binding("ctrl+r", "refresh", "Refresh"),
        Binding("ctrl+o", "switch_case", "Switch case"),
        Binding("ctrl+q", "app.quit", "Quit", priority=True),
    ]

    def __init__(self, root: Path):
        super().__init__()
        self.root = root
        self.acts = introspect.actions()
        self.busy = False
        self._last_progress = 0.0
        self._nav_timer = None
        self._seal_timer = None
        self._dirty: set[str] = set()  # pages whose Rich content is stale after a theme switch
        self._recent: list[str] = []  # built pages, least recently used first
        saved = load_settings().get("sidebar_width", SIDEBAR_DEFAULT)
        self.sidebar_width = saved if isinstance(saved, int) else SIDEBAR_DEFAULT

    # ---------------------------------------------------------------- adjustable menu pane
    def set_sidebar_width(self, width: int, save: bool = True) -> int:
        """Resize the menu pane (clamped so the page always keeps room); remembered across sessions."""
        room = max(SIDEBAR_MIN, self.size.width - 50) if self.size.width else SIDEBAR_MAX
        width = max(SIDEBAR_MIN, min(SIDEBAR_MAX, room, int(width)))
        sidebar = self.query_one("#sidebar")
        sidebar.display = True
        self.query_one("#splitter").display = True
        sidebar.styles.width = width
        self.sidebar_width = width
        if save:
            save_setting("sidebar_width", width)
        return width

    @staticmethod
    def _wordmark() -> Text:
        return Text.assemble(B.gradient("MIHx01 DF"), ("\nforensic workbench", B.DIM))

    @staticmethod
    def _activity_keys() -> Text:
        return Text("↑↓ scroll · PgUp/PgDn · Home/End · F11 full screen · Esc close · Ctrl+L reopen", style=B.DIM)

    def action_menu_wider(self) -> None:
        self.set_sidebar_width(self.sidebar_width + 4)

    def action_menu_narrower(self) -> None:
        self.set_sidebar_width(self.sidebar_width - 4)

    def action_toggle_menu(self) -> None:
        """Ctrl+B: hide the menu to give the page the whole width, or bring it back."""
        sidebar = self.query_one("#sidebar")
        hide = bool(sidebar.display)
        sidebar.display = not hide
        self.query_one("#splitter").display = not hide
        if hide:
            if self.focused is None or sidebar in self.focused.ancestors_with_self:
                self.focus_next()  # move focus off the hidden menu onto the page
            self.notify("Menu hidden: Ctrl+B brings it back", timeout=2)
        else:
            self.query_one("#nav", OptionList).focus()

    def compose(self) -> ComposeResult:
        yield Static(id="seal")
        with Horizontal(id="body"):
            with Vertical(id="sidebar"):
                yield Static(self._wordmark(), id="wordmark")
                yield OptionList(*nav_options(), id="nav")
            yield Splitter(id="splitter")
            # pages are built the first time they are opened (see page()), not all up front: start-up only
            # loads the overview, and a theme switch restyles just the pages that exist
            with ContentSwitcher(id="pages", initial=pid("overview")):
                yield self._make_page("overview")
        with Vertical(id="activity"):
            with Horizontal(id="activity-head"):
                yield Static("Activity", id="activity-title")
                yield Static(self._activity_keys(), id="activity-keys")
                yield Button("✕ Close", id="activity-close")
                yield ProgressBar(id="activity-progress", show_eta=False)
            yield RichLog(id="log", markup=False, highlight=False, wrap=True, max_lines=4000)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#sidebar").styles.width = max(SIDEBAR_MIN, min(SIDEBAR_MAX, self.sidebar_width))
        self.refresh_seal()
        nav = self.query_one("#nav", OptionList)
        nav.highlighted = nav.get_option_index("overview")
        self.query_one("#activity-progress").display = False
        self.query_one("#log", RichLog).write(Text.assemble(
            ("Ready. ", B.GREEN), ("Every action here runs the same command as the CLI; the command is shown "
                                     "under each form and written to the custody log.", B.DIM)))

    # ---------------------------------------------------------------- pages (built on first visit)
    def _make_page(self, key: str) -> Page:
        plain = {"overview": OverviewPage, "custody": CustodyPage, "doctor": DoctorPage, "graph": GraphPage}
        with_actions = {"evidence": EvidencePage, "findings": FindingsPage, "timeline": TimelinePage,
                        "limitations": LimitationsPage, "report": ReportPage}
        if key in plain:
            return plain[key](key, self.root)
        if key in with_actions:
            return with_actions[key](key, self.root, self.acts)
        return ActionPage(key, self.root, introspect.find(self.acts, key))

    def page(self, key: str) -> tuple[Page, bool]:
        """The page for a menu key, building and mounting it the first time; returns (page, just_built)."""
        if key in self._recent:
            self._recent.remove(key)
        self._recent.append(key)
        switcher = self.query_one("#pages", ContentSwitcher)
        for child in switcher.children:
            if child.id == pid(key) and isinstance(child, Page):
                return child, False
        page = self._make_page(key)
        page.display = False  # the switcher reveals it; mount registers it at once, its data loads on mount
        switcher.mount(page)
        return page, True

    def _disposable(self, page: Page, current: str | None) -> bool:
        """A hidden page that can be dropped and rebuilt later with nothing lost."""
        if page.id in (current, pid("overview")) or self.busy:
            return False
        return not any(form.edited for form in page.query(ActionForm))

    def _trim(self) -> list:
        """Before a theme switch: drop the hidden pages that can be rebuilt, because Textual restyles every
        built widget. Returns the removals, for the caller to await."""
        if self._nav_timer:
            self._nav_timer.stop()
            self._nav_timer = None
        current = self.query_one("#pages", ContentSwitcher).current
        built = {p.id: p for p in self.query_one("#pages", ContentSwitcher).children if isinstance(p, Page)}
        removals = []
        for key in list(self._recent):
            page = built.get(pid(key))
            if page is not None and self._disposable(page, current):
                removals.append(page.remove())
                self._recent.remove(key)
                self._dirty.discard(pid(key))
        return removals

    # ---------------------------------------------------------------- navigation
    def show(self, key: str, focus_finding: str | None = None) -> None:
        if self._nav_timer:  # a pending arrow-key switch must not override an explicit jump
            self._nav_timer.stop()
            self._nav_timer = None
        page, built = self.page(key)
        self.query_one("#pages", ContentSwitcher).current = pid(key)
        nav = self.query_one("#nav", OptionList)
        try:
            nav.highlighted = nav.get_option_index(key)
        except Exception:
            pass
        self._dirty.discard(pid(key))  # an explicit show always reloads below
        if built or not page.is_mounted:  # it loads itself when mounted; only a finding to focus needs more
            if isinstance(page, FindingsPage) and focus_finding:
                page.call_after_refresh(page.reload, focus=focus_finding)
        elif isinstance(page, FindingsPage):
            page.reload(focus=focus_finding)
        else:
            page.reload()

    def current_key(self) -> str:
        current = self.query_one("#pages", ContentSwitcher).current or pid("overview")
        return next((k for _, items in NAV for k, _l in items if pid(k) == current), "overview")

    def repaint_theme(self) -> None:
        """After a light/dark switch: re-bake the Rich tables, bars and seal of the visible page now,
        and mark the rest to re-bake the next time they are shown (so the switch stays instant)."""
        self.refresh_seal()
        nav = self.query_one("#nav", OptionList)
        highlighted = nav.highlighted
        nav.clear_options()
        nav.add_options(nav_options())
        nav.highlighted = highlighted
        self.query_one("#wordmark", Static).update(self._wordmark())
        self.query_one("#activity-keys", Static).update(self._activity_keys())
        current = self.query_one("#pages", ContentSwitcher).current
        self._dirty = set()
        for page in self.query(Page):
            if isinstance(page, ActionPage):  # forms are CSS-styled: the theme variables already updated them
                continue
            if page.id == current:
                if page.is_mounted:
                    page.reload()
            elif page.id:
                self._dirty.add(page.id)
        # one imperative bit per form (the "$ command" preview) is Rich, not CSS: re-bake it cheaply
        for form in self.query(ActionForm):
            if form.is_mounted:
                form._preview()

    def _repaint_if_dirty(self, key: str) -> None:
        if pid(key) in self._dirty:
            self._dirty.discard(pid(key))
            page, _ = self.page(key)
            if page.is_mounted:
                page.reload()

    def _switch(self, key: str) -> None:
        self.page(key)  # build it on first visit
        self._repaint_if_dirty(key)
        switcher = self.query_one("#pages", ContentSwitcher)
        if switcher.current != pid(key):
            switcher.current = pid(key)

    @on(OptionList.OptionSelected, "#nav")
    def _nav_selected(self, e) -> None:
        if e.option.id and not e.option.id.startswith("g-"):
            if self._nav_timer:
                self._nav_timer.stop()
            self._switch(e.option.id)

    @on(OptionList.OptionHighlighted, "#nav")
    def _nav_highlighted(self, e) -> None:
        if not e.option.id or e.option.id.startswith("g-"):
            return
        if e.option_index != e.option_list.highlighted:  # a stale event: the highlight has moved on since
            return
        if self._nav_timer:
            self._nav_timer.stop()
            self._nav_timer = None
        key = e.option.id
        if self.query_one("#pages", ContentSwitcher).current == pid(key):
            return
        self._nav_timer = self.set_timer(0.18, lambda: self._switch(key))

    # ---------------------------------------------------------------- seal
    def on_resize(self, _event) -> None:
        if self._seal_timer:
            self._seal_timer.stop()
        self._seal_timer = self.set_timer(0.25, self.refresh_seal)

    def refresh_seal(self) -> None:
        seal = self.query_one("#seal", Static)
        try:
            with Case(self.root) as c:
                name = c.meta["name"]
                problems = c.verify_custody()
                entries = c.db.execute("SELECT COUNT(*) FROM custody").fetchone()[0]
                n_ev = c.db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        except CaseError as exc:
            seal.update(f"  {exc}")
            seal.add_class("broken")
            return
        width = max(40, self.size.width or 120)
        dark = "#0F1013" if B.MODE == "dark" else "#FFFFFF"  # text on the gold pill (bright gold / deep gold)
        pill = (" ● sealed ", f"bold {dark} on {B.GOLD}") if not problems else (" ✘ seal broken ", f"bold #FFFFFF on {B.CRIMSON}")
        left = Text.assemble(" ", pill, "  ", (name, "bold #FFFFFF"))
        right = Text(f"custody intact · {entries} entries   ·   {n_ev} evidence item(s)   ·   {self.root} "
                     if not problems else f"{len(problems)} custody problem(s): open Chain of custody ", style="#FFFFFF")
        pad = max(2, width - left.cell_len - right.cell_len)
        line = Text.assemble(left, " " * pad, right)
        # paint the bar: a crimson → violet → cyan gradient behind the text (solid crimson when broken)
        pill_end = 1 + len(pill[0])
        for i in range(line.cell_len):
            if 1 <= i < pill_end:
                continue
            bg = B.CRIMSON if problems else B.blend(("#8E1027", "#5A1A22", "#2A2C33"), i / max(1, width - 1))
            line.stylize(f"on {bg}", i, i + 1)
        seal.update(line)
        seal.set_class(bool(problems), "broken")

    # ---------------------------------------------------------------- jobs
    @on(ActionForm.Run)
    def _form_run(self, e: ActionForm.Run) -> None:
        title = NAV_LABEL.get(e.key) or {"evidence add": "Add evidence", "finding add": "Record a finding",
                                         "limitation add": "Add a limitation", "timeline export": "Export the timeline",
                                         "report": "Generate the report"}.get(e.key, e.key)
        argv = e.argv[2:] if e.argv[:1] == ["-C"] else e.argv
        if e.key in CONFIRM:  # live system or a whole device: say what will happen, then ask
            self.app.push_screen(ConfirmScreen(e.key, introspect.as_command(argv)),
                                 lambda ok: self.run(argv, title) if ok else self.notify("Not started"))
            return
        self.run(argv, title)

    def run(self, argv: list[str], title: str) -> None:
        if self.busy:
            self.notify("Another task is still running; it will finish first.", severity="warning")
            return
        self.busy = True
        self.query_one("#activity").add_class("open")
        log = self.query_one("#log", RichLog)
        log.can_focus = True
        log.focus()
        log.write(Text(""))
        log.write(Text.assemble(("$ ", B.DIM), (introspect.as_command(argv), f"bold {B.GOLD}")))
        self.query_one("#activity-title", Static).update(Text.assemble(("Running  ", f"bold {B.GOLD}"), title))
        bar = self.query_one("#activity-progress", ProgressBar)
        bar.display = True
        bar.update(total=None, progress=0)
        self._job(["-C", str(self.root)] + argv, title, max(60, (self.app.size.width or 120) - 6))

    @work(thread=True, exclusive=False)
    def _job(self, argv: list[str], title: str, width: int) -> None:
        log = self.query_one("#log", RichLog)
        emit = lambda line: self.app.call_from_thread(log.write, Text.from_ansi(line), expand=True)  # noqa: E731
        started = time.monotonic()
        code = run_cli(argv, emit, self._progress_from_thread, width)
        self.app.call_from_thread(self._done, title, code, time.monotonic() - started)

    def _progress_from_thread(self, label: str, done: int, total: int) -> None:
        now = time.monotonic()
        if total and done < total and now - self._last_progress < 0.15:
            return
        self._last_progress = now
        self.app.call_from_thread(self._progress, label, done, total)

    def _progress(self, label: str, done: int, total: int) -> None:
        self.query_one("#activity-title", Static).update(Text.assemble(("Running  ", f"bold {B.GOLD}"), label))
        self.query_one("#activity-progress", ProgressBar).update(total=total or None, progress=done)

    def _done(self, title: str, code: int, seconds: float) -> None:
        self.busy = False
        self.query_one("#activity-progress", ProgressBar).display = False
        ok = code == 0
        self.query_one("#activity-title", Static).update(Text.assemble(
            ("Done  " if ok else "Failed  ", f"bold {B.GREEN}" if ok else f"bold {B.CRIMSON}"), title, (f"  {seconds:.1f} s", B.DIM)))
        self.notify(f"{title}: {'finished' if ok else 'failed, see Activity'}", severity="information" if ok else "error")
        self.action_refresh()

    # ---------------------------------------------------------------- actions
    def action_toggle_log(self) -> None:
        act = self.query_one("#activity")
        act.toggle_class("open")
        if act.has_class("open"):
            self.query_one("#log", RichLog).focus()
        else:
            act.remove_class("max")
            self.query_one("#nav", OptionList).focus()

    def action_max_log(self) -> None:
        act = self.query_one("#activity")
        act.add_class("open")
        act.toggle_class("max")
        self.query_one("#log", RichLog).focus()

    def action_leave_log(self) -> None:
        """Esc: a full-screen panel goes back to normal size; an open panel closes (a running job keeps running)."""
        act = self.query_one("#activity")
        if act.has_class("max"):
            act.remove_class("max")
        elif act.has_class("open"):
            act.remove_class("open")
            self.query_one("#nav", OptionList).focus()

    @on(Button.Pressed, "#activity-close")
    def _close_log(self) -> None:
        act = self.query_one("#activity")
        act.remove_class("max")
        act.remove_class("open")
        self.query_one("#nav", OptionList).focus()

    def action_refresh(self) -> None:
        self.refresh_seal()
        for page in self.query(Page):
            if page.display and page.id == self.query_one("#pages", ContentSwitcher).current:
                page.reload()
            else:
                for form in page.query(ActionForm):
                    form.reload_evidence()

    def action_switch_case(self) -> None:
        self.app.push_screen(WelcomeScreen())


# ===================================================================== commands
class WorkbenchCommands(Provider):
    """Ctrl+P: jump to any page or command by typing part of its name."""

    def _workbench(self):
        """The screen the palette was opened over (not the palette itself)."""
        return self.screen if isinstance(self.screen, Workbench) else next(
            (s for s in reversed(self.app.screen_stack) if isinstance(s, Workbench)), None)

    async def search(self, query: str) -> Hits:
        screen = self._workbench()
        if screen is None:
            return
        matcher = self.matcher(query)
        for group, items in NAV:
            for key, label in items:
                text = f"{group}: {label}"
                score = matcher.match(text)
                if score > 0:
                    yield Hit(score, matcher.highlight(text), partial(screen.show, key), help=f"mihx01 {key}")

    async def discover(self) -> Hits:
        screen = self._workbench()
        if screen is None:
            return
        for group, items in NAV:
            for key, label in items:
                yield Hit(1, f"{group}: {label}", partial(screen.show, key))


# ===================================================================== app
class WorkbenchApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "MIHx01 DF"
    COMMANDS = App.COMMANDS | {WorkbenchCommands}
    BINDINGS = [Binding("ctrl+q", "quit", "Quit", priority=True),
                Binding("ctrl+t", "toggle_theme", "Light/dark")]

    def __init__(self, case: Path | None = None):
        super().__init__()
        self.initial_case = case
        # the stylesheet is parsed before on_mount, so the themes have to exist now
        for mode in ("dark", "light"):
            self.register_theme(make_theme(mode))
        mode = B.use(os.environ.get("MIHX01_THEME") or load_settings().get("theme", "dark"))
        self.theme = THEME_NAME[mode]

    def get_css_variables(self) -> dict[str, str]:
        # our variables stay defined whatever theme is picked (the command palette offers Textual's own)
        return {**super().get_css_variables(), **palette_vars(B.MODE)}

    def on_mount(self) -> None:
        if self.initial_case and is_case(self.initial_case):
            self.open_case(self.initial_case)
        else:
            self.push_screen(WelcomeScreen())

    async def action_toggle_theme(self) -> None:
        """Ctrl+T: dark ⇄ light. Remembered in settings.json next to the recent-cases list."""
        scr = self.screen
        if isinstance(scr, Workbench) and scr.busy:
            self.notify("A task is still running: switch the theme when it has finished.", severity="warning")
            return
        if isinstance(scr, Workbench):
            # Textual restyles every built widget on a theme change, so first drop the hidden pages that can be
            # rebuilt with nothing lost (forms you have typed into stay); they come back in the new palette
            for removal in scr._trim():
                await removal
        mode = B.use("light" if B.MODE == "dark" else "dark")
        self.theme = THEME_NAME[mode]  # instant: Textual re-applies every CSS variable in place
        save_setting("theme", mode)
        # most text is CSS-styled and already updated; only the Rich tables, bars and seal bake colours,
        # so re-render just those — the visible page now, the rest the next time they are shown
        if isinstance(scr, Workbench):
            scr.repaint_theme()
        elif isinstance(scr, WelcomeScreen):
            self.switch_screen(WelcomeScreen())

    def open_case(self, root: Path) -> None:
        root = root.resolve()
        try:
            Case(root).close()
        except CaseError as exc:
            self.notify(str(exc), severity="error")
            return
        remember(root)
        while len(self.screen_stack) > 1:
            self.pop_screen()
        self.push_screen(Workbench(root))


def run(case: str | None = None) -> None:
    WorkbenchApp(Path(case).expanduser() if case else None).run()
