"""Reusable workbench widgets: the generated action form, path fields and the file picker."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import (Button, DirectoryTree, Input, Label, Select, SelectionList, Static, Switch,
                             TextArea)

from .. import brand as B
from ..core.case import Case
from .introspect import Action, Field, as_command, build_argv

class _SevStyle(dict):
    """Severity → Rich style, read from the palette in use each time (dark or light)."""

    def __getitem__(self, s: str) -> str:
        return {"critical": f"bold {B.CRIMSON}", "high": B.ORANGE, "medium": B.GOLD, "low": B.SILVER, "info": B.DIM}[s]

    def get(self, s, default=None):
        try:
            return self[s]
        except KeyError:
            return default


SEV_STYLE = _SevStyle()

RUN_LABEL = {
    "disk analyze": "Analyze image", "hidden scan": "Scan files", "usb link": "Link devices",
    "windows ingest": "Ingest and detect", "logs ingest": "Ingest logs", "browser ingest": "Ingest history",
    "memory sweep": "Run sweep", "ioc search": "Search evidence", "hashset scan": "Match hashes",
    "yara scan": "Scan with YARA", "rules run": "Run rules", "report": "Generate report", "note": "Log step",
    "evidence add": "Add evidence", "finding add": "Record finding", "limitation add": "Add limitation",
    "timeline export": "Export timeline", "doctor": "Check tools",
}
# evidence pickers only offer matching evidence when the command is about one kind
EVIDENCE_KIND = {"disk analyze": "disk", "memory sweep": "memory"}
RUN_LABEL["auto"] = "Analyse now"
RUN_LABEL.update({
    "evidence add": "Add evidence", "acquire image": "Start imaging", "acquire folder": "Acquire folder",
    "acquire memory": "Capture memory", "acquire devices": "List disks", "live collect": "Collect now",
    "tools carve": "Carve files", "tools decode": "Decode", "tools time": "Decode time", "tools strings": "Find strings",
    "tools entropy": "Map entropy", "tools hex": "Show bytes", "tools lnk": "Parse shortcuts",
    "tools recyclebin": "Parse Recycle Bin", "tools hashdir": "Hash", "tools fstimeline": "Build timeline"})

# For beginners: what each page does, what it needs, what comes out. Shown as three cards on top of the form.
GUIDE = {
    "auto": ("Looks at any file and runs every check that fits it: real type, metadata, hidden and appended "
             "data, files inside files, steganography, scripts, strings, YARA. Carved content is examined too.",
             "Any file or folder: picture, document, archive, program, e-mail, script, log, database, network "
             "capture or disk image.",
             "A plain-language verdict with next steps, the carved hidden files, and (in a case) the evidence, "
             "timeline events and findings saved for you."),
    "evidence add": ("Registers a file as evidence and fingerprints it with MD5, SHA-1 and SHA-256.",
                     "The evidence file and what kind it is. Optionally the hash you received with it.",
                     "An evidence id (EV-0001…) that every other page uses. The original is never changed."),
    "disk analyze": ("Reads a whole disk image: partitions, hidden volumes in unallocated gaps, deleted files, "
                     "alternate data streams and file slack.",
                     "A disk image registered as evidence (raw .dd/.img or E01).",
                     "Findings for anything hidden or deleted, and every file time in the timeline."),
    "hidden scan": ("Checks files for data glued after their end, files hidden inside other files, and "
                    "steganography carriers.",
                    "One or more files or folders.",
                    "Each suspicious file with the exact offset, so the hidden part can be carved."),
    "usb link": ("Proves which USB storage devices were connected to a Windows PC, and when.",
                 "setupapi.dev.log and/or the SYSTEM hive (NTUSER.DAT adds which user saw the drive).",
                 "Device serials, first and last connection times and drive letters, in the timeline."),
    "windows ingest": ("Turns Windows artifacts (event logs, prefetch, Amcache, MFT, LNK, recycle bin) into one "
                       "timeline and runs detections on them.",
                       "The folder of CSV files made by Eric Zimmerman's tools (EvtxECmd, PECmd, MFTECmd…).",
                       "Timeline events and findings such as new admin accounts, cleared logs or attack tools."),
    "logs ingest": ("Reads Linux login logs: SSH logins and failures, sudo, new users and groups, cron.",
                    "auth.log, secure or syslog files (.gz is fine).",
                    "Timeline events; the detection rules then spot brute force and backdoor accounts."),
    "browser ingest": ("Reads browser history: visits, searches and downloads.",
                       "Chrome/Edge/Brave 'History' or Firefox 'places.sqlite'. Only a copy is opened.",
                       "Timeline events with the exact time of every download and search."),
    "memory sweep": ("Analyses a RAM capture with Volatility 3: processes, network connections, command lines.",
                     "A memory image registered as evidence, and Volatility 3 installed (see Tool check).",
                     "Findings such as disguised processes, encoded PowerShell and suspicious connections."),
    "ioc search": ("Searches every evidence item for indicators: IPs, domains, hashes, names or any text.",
                   "The indicators, typed here or from a file, and the evidence to search.",
                   "Every hit with its offset, and which evidence items share the same indicator."),
    "hashset scan": ("Compares file hashes with known-bad and known-good hash lists.",
                     "Hash set files, and the files or evidence to check.",
                     "Findings for known-bad files; known-good ones can be ignored safely."),
    "yara scan": ("Scans files with YARA rules: patterns that describe malware, tools or secrets.",
                  "A rule file or folder, and the files or evidence to scan (needs yara-python).",
                  "A finding for every rule that matches, with the matching offsets."),
    "rules run": ("Runs detection rules over the whole timeline, across every source at once.",
                  "Nothing: the built-in rules run unless you add your own JSON rules.",
                  "Findings for patterns like 'failed logins, then a success from the same address'."),
    "note": ("Records a step you did outside the tool (a photo, a tool on another machine) in the custody log.",
             "What you did, and the command if there was one.",
             "A hash-chained entry in the chain of custody, so the step is part of the record."),
    "report": ("Writes the final report.", "Nothing; everything recorded in the case is used.",
               "A Markdown and a self-contained HTML report: evidence, integrity, findings, timeline, every command."),
}


GUIDE.update({
    "evidence add": ("Step one of every case. Fingerprints the evidence (MD5, SHA-1, SHA-256), copies it into the case "
                     "and proves the copy identical; every analysis then works on the copy, never the original.",
                     "The evidence file and what kind it is. Optionally the hash you received with it. Switch on "
                     "'In place' only for evidence too big to copy.",
                     "An evidence id (EV-0001…) for every other page, a verified working copy, and a custody entry "
                     "with all hashes."),
    "acquire image": ("Makes a forensic image (raw .dd) of a disk, partition or file: one read, hashed while "
                      "writing, bad sectors zero-filled and logged, then re-read and proven identical.",
                      "The disk path (see 'List disks'): /dev/sdb on Linux, \\\\.\\PhysicalDrive1 on Windows. "
                      "Run as Administrator/root; use a write blocker for removed disks.",
                      "A verified image in the case, an acquisition log with all hashes, and an evidence id ready "
                      "for Disk image analysis."),
    "acquire folder": ("Copies a folder (a user profile, a USB stick, a share) into one container, hashing every "
                       "file on the way and keeping its original times.",
                       "The folder to acquire.",
                       "A ZIP container (stored, byte-identical), a manifest with every file's hashes and times, "
                       "and an evidence id. Auto-analyse can then go through it."),
    "acquire memory": ("Captures this computer's RAM with the standard tool for the system.",
                       "WinPmem (Windows) or AVML (Linux) on the PATH, and Administrator/root rights.",
                       "A memory image registered in the case, ready for the Memory page."),
    "acquire devices": ("Lists the disks this computer can see, with size and model.",
                        "Nothing. Run as Administrator/root to image one afterwards.",
                        "The device paths to paste into 'Image a disk'."),
    "live collect": ("Live response on this computer, Windows or Linux: processes, network connections, users, "
                     "persistence (Run keys, services, tasks, cron, systemd), history and key files, then detections.",
                     "Nothing to fill in. Run as Administrator/root to also copy event logs, registry hives and "
                     "Prefetch. Write to external media when this is the suspect machine.",
                     "A hashed collection (ZIP + manifest) in the case, timeline events, and findings for anything "
                     "suspicious (disguised system processes, temp-folder programs, reverse shells…)."),
    "tools carve": ("Recovers files from any image, dump or blob by their signatures, checking each file's "
                    "structure to its real end so broken hits are dropped.",
                    "A file or a case evidence item. Optionally which file types to look for.",
                    "The recovered files (named by offset), their hashes, and a report. Auto-analyse them next."),
    "tools decode": ("Peels layered encodings automatically: base64, hex, URL, ROT13, gzip, XOR and more, until "
                     "readable text, a flag or a real file appears.",
                     "The encoded text, or a file containing it.",
                     "Every decoding step shown in order, and the final result (optionally saved to a file)."),
    "tools time": ("Turns a mystery number into dates in every timestamp format (Unix, Windows FILETIME, Chrome, "
                   "Mac, Excel, FAT, GPS…), or a date into every encoding.",
                   "A number, hex value, UUID or date. Optionally your time zone.",
                   "The plausible readings first, each with what uses that format."),
    "tools strings": ("Finds readable text inside any file, ASCII and Windows UTF-16, with the byte offset of each.",
                      "A file or evidence item. Optionally only URLs, IPs, e-mails, paths, flags or base64.",
                      "A tagged list of strings with offsets, optionally a CSV of all of them."),
    "tools entropy": ("Shows which parts of a file are empty, text, code, compressed or encrypted, as a colour bar.",
                      "A file or evidence item.",
                      "A map of regions: encrypted or packed parts stand out in red."),
    "tools hex": ("Shows the raw bytes: offsets, hex and text side by side, and can jump to a pattern.",
                  "A file or evidence item. Optionally an offset, or text / hex:FFD8FF to find.",
                  "A coloured hex dump: zeros grey, text green, high bytes orange."),
    "tools lnk": ("Reads Windows shortcuts (Recent, Desktop, Start menu): what was opened, from which drive, when.",
                  "One or more .lnk files, or a folder of them.",
                  "Target path and times, volume serial and label, network share, and the name + MAC address of "
                  "the computer the shortcut was made on."),
    "tools recyclebin": ("Reads Windows Recycle Bin records ($I files).",
                         "A $I file or a $Recycle.Bin folder.",
                         "What was deleted, its original path and size, and when."),
    "tools hashdir": ("Hashes every file in a folder, or compares two folders file by file.",
                      "A folder, optionally a second folder to compare with.",
                      "A hash list (CSV for hash sets), or identical / changed / added / removed / moved files."),
    "tools fstimeline": ("Builds a timeline of a folder from file system times (modified, accessed, changed, born).",
                         "A folder, ideally a read-only mount of the evidence.",
                         "A MACB timeline in UTC, optionally added to the case timeline."),
})


def _ui_help(text: str) -> str:
    """CLI help mentions how to repeat options; in a form that is the field's job, so drop it."""
    text = re.sub(r"\s*\(repeatable(?: or comma list)?\)", "", text or "")
    text = re.sub(r"\(repeatable(?: or comma list)?;\s*", "(", text)
    return re.sub(r"\s+\.", ".", text).strip()


def sev_text(s: str) -> Text:
    return Text.assemble(("● ", SEV_STYLE.get(s, "")), (s, SEV_STYLE.get(s, "")))


# ------------------------------------------------------------------ confirmation
CONFIRM = {
    "acquire image": ("Image this device?",
                      ["Reads the whole source, sector by sector, and writes a raw image with MD5 / SHA-1 / SHA-256.",
                       "It only reads the source, but a large disk can take hours: keep the machine awake.",
                       "Reading a physical disk needs administrator / root rights. Use a write blocker for real evidence."]),
    "acquire memory": ("Capture this machine's memory?",
                       ["Runs a memory acquisition tool on THIS computer and hashes the dump.",
                        "Live acquisition changes the system a little (the tool itself runs in memory): "
                        "that is expected and is recorded in the custody log.",
                        "The dump is as large as the installed RAM: check free space on the output drive."]),
    "live collect": ("Collect from this running system?",
                     ["Reads processes, network connections, users, autoruns, logs and shell history from THIS computer.",
                      "Nothing is deleted or changed on purpose, but running any tool on a live system leaves traces: "
                      "each command is logged with its time so the report can account for it.",
                      "The output contains personal data (history, users, IPs): keep it with the case."]),
}


class ConfirmScreen(ModalScreen[bool]):
    """Ask before an action that touches a live system or a whole device. Enter confirms, Esc cancels."""

    BINDINGS = [("escape", "cancel", "Cancel"), ("enter", "confirm", "Start")]

    def __init__(self, key: str, command: str):
        super().__init__()
        self.key, self.command = key, command

    def compose(self) -> ComposeResult:
        title, points = CONFIRM[self.key]
        with Vertical(id="confirm"):
            yield Static(Text.assemble(("▲ ", f"bold {B.GOLD}"), (title, f"bold {B.INK}")), classes="confirm-title")
            from rich.table import Table
            grid = Table.grid(padding=(0, 1))
            grid.add_column(width=1, style=B.GOLD)
            grid.add_column(style=B.INK)
            for p in points:
                grid.add_row("•", p)
            yield Static(grid, classes="confirm-body")
            yield Static(Text.assemble(("$ ", B.DIM), (self.command, B.GOLD)), classes="command")
            with Horizontal(classes="buttons"):
                yield Button("Start", variant="primary", id="confirm-ok")
                yield Button("Cancel", id="confirm-cancel")

    def on_mount(self) -> None:
        self.query_one("#confirm-cancel", Button).focus()  # the safe choice has the focus

    @on(Button.Pressed, "#confirm-ok")
    def action_confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#confirm-cancel")
    def action_cancel(self) -> None:
        self.dismiss(False)


# ------------------------------------------------------------------ file picker
class FilePicker(ModalScreen[str | None]):
    """Browse the file system; returns the chosen path (file or folder) or None."""

    BINDINGS = [("escape", "cancel", "Cancel")]
    last_dir: Path = Path.home()

    def __init__(self, title: str, want_dir: bool = False, start: Path | None = None):
        super().__init__()
        self.title_text, self.want_dir = title, want_dir
        self.start = start if start and start.exists() else FilePicker.last_dir

    def compose(self) -> ComposeResult:
        with Vertical(id="picker"):
            yield Static(self.title_text, classes="picker-title")
            yield Input(str(self.start), id="picker-path", placeholder="Type a path and press Enter")
            with Horizontal(id="picker-places"):
                for label, p in (("Home", Path.home()), ("/mnt", Path("/mnt")), ("/media", Path("/media")),
                                 ("/tmp", Path("/tmp")), ("/", Path("/"))):
                    if p.exists():
                        yield Button(label, classes="place", name=str(p))
            yield DirectoryTree(str(self.start if self.start.is_dir() else self.start.parent), id="picker-tree")
            with Horizontal(classes="buttons"):
                yield Button("Choose", variant="primary", id="picker-ok")
                yield Button("Cancel", id="picker-cancel")

    def _go(self, p: Path) -> None:
        tree = self.query_one(DirectoryTree)
        tree.path = p if p.is_dir() else p.parent
        self.query_one("#picker-path", Input).value = str(p)

    @on(Button.Pressed, ".place")
    def _place(self, e: Button.Pressed) -> None:
        self._go(Path(e.button.name))

    @on(Input.Submitted, "#picker-path")
    def _typed(self, e: Input.Submitted) -> None:
        p = Path(e.value).expanduser()
        if p.is_dir():
            self._go(p)
        elif p.exists():
            self._choose(str(p))
        else:
            self.notify(f"{p} does not exist", severity="error")

    @on(DirectoryTree.FileSelected)
    def _file(self, e: DirectoryTree.FileSelected) -> None:
        self.query_one("#picker-path", Input).value = str(e.path)
        if not self.want_dir:
            self._choose(str(e.path))

    @on(DirectoryTree.DirectorySelected)
    def _dir(self, e: DirectoryTree.DirectorySelected) -> None:
        self.query_one("#picker-path", Input).value = str(e.path)

    @on(Button.Pressed, "#picker-ok")
    def _ok(self) -> None:
        value = self.query_one("#picker-path", Input).value.strip()
        if value and Path(value).expanduser().exists():
            self._choose(str(Path(value).expanduser()))
        else:
            self.notify("Choose an existing file or folder", severity="error")

    def _choose(self, value: str) -> None:
        p = Path(value)
        FilePicker.last_dir = p if p.is_dir() else p.parent
        self.dismiss(value)

    @on(Button.Pressed, "#picker-cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class PathField(Widget):
    """A path input (or a list of paths, one per line) with a Browse button."""

    def __init__(self, multiple: bool, want_dir: bool = False, value: str = "", **kw):
        super().__init__(**kw)
        self.multiple, self.want_dir, self.initial = multiple, want_dir, value

    def compose(self) -> ComposeResult:
        with Horizontal(classes="pathrow"):
            if self.multiple:
                yield TextArea(self.initial, classes="paths", show_line_numbers=False)
            else:
                yield Input(self.initial, placeholder="/path/to/folder" if self.want_dir else "/path/to/file",
                            classes="path")
            yield Button("Browse…", classes="browse")

    @on(Button.Pressed, ".browse")
    def _browse(self, e: Button.Pressed) -> None:
        e.stop()
        title = "Add a file or folder" if self.multiple else "Choose a file or folder"

        def done(value: str | None) -> None:
            if not value:
                return
            if self.multiple:
                ta = self.query_one(TextArea)
                lines = [ln for ln in ta.text.splitlines() if ln.strip()]
                if value not in lines:
                    ta.text = "\n".join(lines + [value])
            else:
                self.query_one(Input).value = value
        self.app.push_screen(FilePicker(title, self.want_dir), done)

    @property
    def value(self) -> Any:
        if self.multiple:
            return [ln.strip() for ln in self.query_one(TextArea).text.splitlines() if ln.strip()]
        return self.query_one(Input).value.strip()


# ------------------------------------------------------------------ action form
class ActionForm(VerticalScroll):
    """A form generated from one CLI command. Pressing the button posts ActionForm.Run."""

    class Run(Message):
        def __init__(self, argv: list[str], key: str):
            super().__init__()
            self.argv, self.key = argv, key

    def __init__(self, action: Action, case_root: Path, show_title: bool = True, **kw):
        super().__init__(classes="form", **kw)
        self.action, self.case_root, self.show_title = action, case_root, show_title
        self.inputs: dict[str, Widget] = {}

    # ---------------------------------------------------------------- build
    def compose(self) -> ComposeResult:
        if self.show_title:
            yield Static(self.action.title, classes="form-title")
            if self.action.help:
                yield Static(self.action.help, classes="form-help")
        guide = GUIDE.get(self.action.key)
        if guide:
            with Horizontal(classes="guide"):
                for (title, role), text in zip((("What it does", "does"), ("What you need", "need"),
                                                ("What you get", "get")), guide):
                    with Vertical(classes=f"guide-card gc-{role}"):
                        yield Static(title, classes="guide-card-title")
                        yield Static(text, classes="guide-card-body")
        required = [f for f in self.action.fields if f.required]
        optional = [f for f in self.action.fields if not f.required]
        if required:
            with Horizontal(classes="form-section"):
                yield Static("●", classes="sec-dot req")
                yield Static("Fill in", classes="sec-label")
            yield from self._fields(required)
        if optional:
            with Horizontal(classes="form-section"):
                yield Static("○", classes="sec-dot")
                yield Static("Options", classes="sec-label")
                yield Static("you can leave these as they are", classes="sec-note")
            yield from self._fields(optional)
        yield Static("Same command in a terminal", classes="command-label")
        yield Static("", classes="command")
        with Horizontal(classes="buttons"):
            yield Button("▶  " + RUN_LABEL.get(self.action.key, "Run"), variant="primary", classes="run")
            yield Button("Copy command", classes="copy")

    def _fields(self, fields: list[Field]) -> ComposeResult:
        for f in fields:
            w = self._widget(f)
            self.inputs[f.name] = w
            rail = "required" if f.required else "optional"
            if f.kind == "flag":  # on/off options read as one line: switch, state, name, what it does
                with Horizontal(classes=f"field flag {rail}"):
                    yield w
                    st = Static(classes="state", name=f.name)
                    self._set_state(st, bool(f.default))
                    yield st
                    yield Static(Text.assemble((f.label, "bold"), ("   " + _ui_help(f.help), "")), classes="flag-text")
                continue
            with Vertical(classes=f"field {rail}"):
                yield Label(Text.assemble((f.label, "bold"),
                                          ("  required" if f.required else "", f"bold {B.CRIMSON}")), classes="field-label")
                yield w
                hint = _ui_help(f.help)
                if f.multiple and f.kind != "evidence":
                    hint = (hint + " One per line, or use Browse.").strip()
                if hint:
                    yield Static(hint, classes="hint")

    @staticmethod
    def _set_state(st: Static, on: bool) -> None:
        # colours come from CSS (.state / .state.on), so the pill follows the theme with no re-render
        st.set_class(on, "on")
        st.update(" ON " if on else " OFF ")

    def _widget(self, f: Field) -> Widget:
        default = "" if f.default in (None, False) else str(f.default)
        if f.kind == "flag":
            return Switch(value=bool(f.default))
        if f.kind == "choice":
            if f.default in f.choices:
                return Select([(c, c) for c in f.choices], allow_blank=False, value=f.default)
            return Select([(c, c) for c in f.choices], allow_blank=True, prompt="Choose…")
        if f.kind == "path":
            return PathField(f.multiple, want_dir=f.name in ("symbols", "copy_to", "out"), value=default)
        if f.kind == "evidence":
            return SelectionList[str]() if f.multiple else Select([], prompt="Choose evidence…", allow_blank=True)
        if f.multiple:
            return TextArea("", show_line_numbers=False, classes="multi")
        kind = {"int": "integer", "float": "number"}.get(f.kind, "text")
        return Input(default, type=kind, placeholder=f.label)

    def on_mount(self) -> None:
        self.reload_evidence()
        self._preview()
        self._pristine = self.values()

    @property
    def edited(self) -> bool:
        """True once the person has changed anything: the workbench never discards such a form."""
        try:
            return self.values() != getattr(self, "_pristine", None)
        except Exception:
            return True  # when in doubt, keep it

    def reload_evidence(self) -> None:
        fields = [f for f in self.action.fields if f.kind == "evidence"]
        if not fields:
            return
        try:
            with Case(self.case_root) as c:
                evs = c.evidence()
        except Exception:
            evs = []
        want = EVIDENCE_KIND.get(self.action.key)
        preferred = [e for e in evs if e.kind == want] or evs
        options = [(f"{e.id}  {e.label}  ({e.kind})", e.id) for e in preferred]
        for f in fields:
            w = self.inputs[f.name]
            if isinstance(w, SelectionList):
                keep = set(w.selected)
                w.clear_options()
                w.add_options([(label, eid, eid in keep) for label, eid in options])
            elif isinstance(w, Select):
                current = w.value
                w.set_options(options)
                if current in {eid for _, eid in options}:
                    w.value = current
                elif len(options) == 1 and f.required:
                    w.value = options[0][1]

    # ---------------------------------------------------------------- values
    def values(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in self.action.fields:
            w = self.inputs[f.name]
            if isinstance(w, Switch):
                out[f.name] = w.value
            elif isinstance(w, Select):
                v = w.value
                out[f.name] = v if isinstance(v, str) else None
            elif isinstance(w, SelectionList):
                out[f.name] = list(w.selected)
            elif isinstance(w, PathField):
                out[f.name] = w.value
            elif isinstance(w, TextArea):
                out[f.name] = [ln for ln in w.text.splitlines() if ln.strip()]
            elif isinstance(w, Input):
                out[f.name] = w.value
        return out

    def set_value(self, name: str, value: Any) -> None:
        w = self.inputs.get(name)
        if isinstance(w, Input):
            w.value = str(value)
        elif isinstance(w, Select):
            w.value = value
        elif isinstance(w, PathField):
            if w.multiple:
                w.query_one(TextArea).text = "\n".join(value if isinstance(value, list) else [value])
            else:
                w.query_one(Input).value = str(value)
        elif isinstance(w, TextArea):
            w.text = "\n".join(value) if isinstance(value, list) else str(value)
        self._preview()

    def _argv(self) -> list[str]:
        return build_argv(self.action, self.values(), str(self.case_root))

    def _preview(self) -> None:
        cmd = self.query_one(".command", Static)
        try:
            cmd.update(Text.assemble(("$ ", B.DIM), as_command(self._argv())))
            cmd.remove_class("incomplete")
        except ValueError as exc:
            cmd.update(Text.assemble(("$ ", B.DIM), "mihx01 " + self.action.key, ("   " + str(exc), f"{B.DIM} italic")))
            cmd.add_class("incomplete")

    @on(Input.Changed)
    @on(Select.Changed)
    @on(Switch.Changed)
    @on(TextArea.Changed)
    @on(SelectionList.SelectedChanged)
    def _changed(self, event=None) -> None:
        if isinstance(event, Switch.Changed):
            name = next((n for n, w in self.inputs.items() if w is event.switch), None)
            for s in self.query(".state"):
                if s.name == name and isinstance(s, Static):
                    self._set_state(s, event.value)
        if self.is_mounted:
            self._preview()

    @on(Button.Pressed, ".run")
    def _run(self, e: Button.Pressed) -> None:
        e.stop()
        try:
            argv = self._argv()
        except ValueError as exc:
            self.notify(str(exc).capitalize(), severity="error", title="Not ready to run")
            return
        self.post_message(self.Run(argv, self.action.key))

    @on(Button.Pressed, ".copy")
    def _copy(self, e: Button.Pressed) -> None:
        e.stop()
        try:
            self.app.copy_to_clipboard(as_command(self._argv()))
            self.notify("Command copied to the clipboard")
        except ValueError as exc:
            self.notify(str(exc).capitalize(), severity="warning")
