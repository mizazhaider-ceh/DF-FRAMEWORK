"""mihx01: the MIHx01 DF command line (Typer + Rich).

Every command works on a case folder: -C/--case PATH, or $MIHX01_CASE, or the current directory.
"""

from __future__ import annotations

import json
import platform
import shutil
import sys
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Annotated, Iterator, Optional

import typer
from typer.core import TyperGroup
from rich import box
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import AUTHOR, __version__, ui
from .core.case import SEVERITIES, Case, CaseError, suggest_confidence
from .core.hashing import hash_file, sha256_bytes
from .core.runner import ToolMissing
from .ui import console

STATE: dict[str, Optional[str]] = {"case": None}

ORDER = ["ui", "acquire", "live", "auto", "case", "evidence", "custody", "disk", "hidden", "usb", "windows", "logs", "browser", "memory",
         "ioc", "hashset", "yara", "rules", "timeline", "finding", "graph", "explore", "limitation", "report", "tools", "note", "samples",
         "doctor"]


class _Ordered(TyperGroup):
    """Help lists commands (and so their panels) in workflow order, not registration order."""
    def list_commands(self, ctx):
        return sorted(self.commands, key=lambda n: ORDER.index(n) if n in ORDER else len(ORDER))


app = typer.Typer(
    cls=_Ordered, name="mihx01", no_args_is_help=True, rich_markup_mode="rich", add_completion=True,
    pretty_exceptions_enable=False, context_settings={"help_option_names": ["-h", "--help"]},
    help="[bold #00d7af]MIHx01 DF[/]  evidence → timeline → findings → report\n\n"
         "Every command works on a case folder: [cyan]-C PATH[/], [cyan]$MIHX01_CASE[/], or the current directory.",
    epilog=f"built by {AUTHOR}",
)

P_CASE, P_ANALYSIS, P_REASON, P_UTIL = "Case & evidence", "Analysis", "Reasoning & reporting", "Utilities"
P_START = "Start here"
P_TOOLKIT = "Toolkit"


def group(name: str, help_: str, panel: str) -> typer.Typer:
    g = typer.Typer(no_args_is_help=True, rich_markup_mode="rich", help=help_)
    app.add_typer(g, name=name, rich_help_panel=panel)
    return g


case_app = group("case", "Create a case or show its dashboard.", P_CASE)
evidence_app = group("evidence", "Register, list and re-verify evidence (originals are never modified).", P_CASE)
custody_app = group("custody", "Verify the hash-chained chain of custody.", P_CASE)
disk_app = group("disk", "Disk images: partitions, hidden volumes, deleted files, ADS, slack.", P_ANALYSIS)
hidden_app = group("hidden", "Hidden data inside files: appended data, embedded files, stego carriers.", P_ANALYSIS)
usb_app = group("usb", "USB device history from setupapi + registry hives.", P_ANALYSIS)
windows_app = group("windows", "Windows artifacts from EZ tools CSVs, with detections.", P_ANALYSIS)
logs_app = group("logs", "Linux auth.log / secure / syslog.", P_ANALYSIS)
browser_app = group("browser", "Chrome / Edge / Brave / Firefox history and downloads.", P_ANALYSIS)
memory_app = group("memory", "Memory images through Volatility 3, with analyzers.", P_ANALYSIS)
ioc_app = group("ioc", "Indicator search across evidence (ASCII + UTF-16LE), with correlation.", P_ANALYSIS)
hashset_app = group("hashset", "Known-bad / known-good hash sets.", P_ANALYSIS)
yara_app = group("yara", "YARA scanning of files, folders or evidence.", P_ANALYSIS)
rules_app = group("rules", "Detection rules (JSON) over the whole timeline.", P_REASON)
timeline_app = group("timeline", "Show, pivot and export the unified UTC timeline.", P_REASON)
finding_app = group("finding", "Record, list and inspect findings.", P_REASON)
limitation_app = group("limitation", "Limitations of the investigation (they go in the report).", P_REASON)
acquire_app = group("acquire", "Acquire evidence: image a disk, copy a folder, capture RAM (hashed and verified).", P_START)
live_app = group("live", "Live response on this computer (Windows or Linux), with detections.", P_START)
tools_app = group("tools", "Forensic toolkit: carver, decoder, timestamps, strings, entropy, hex, LNK, Recycle Bin, hashing, folder timeline.", P_TOOLKIT)


class Kind(str, Enum):
    disk = "disk"; memory = "memory"; registry = "registry"; logs = "logs"; browser = "browser"
    file = "file"; mobile = "mobile"; network = "network"; other = "other"


class Severity(str, Enum):
    info = "info"; low = "low"; medium = "medium"; high = "high"; critical = "critical"


class Confidence(str, Enum):
    low = "low"; medium = "medium"; high = "high"


class OS(str, Enum):
    windows = "windows"; linux = "linux"


class TlFormat(str, Enum):
    csv = "csv"; jsonl = "jsonl"; timesketch = "timesketch"; l2t = "l2t"


def _version(value: bool) -> None:
    if value:
        console.print(f"mihx01 {__version__}  [muted]built by {escape(AUTHOR)}[/]")
        raise typer.Exit()


@app.callback()
def _root(
    case: Annotated[Optional[str], typer.Option("-C", "--case", envvar="MIHX01_CASE", show_envvar=True,
                                                help="Case folder (default: current directory).")] = None,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True,
                                          help="Show the version and exit.")] = False,
) -> None:
    STATE["case"] = case


def _case() -> Case:
    return Case(STATE["case"] or ".")


def _split(values: Optional[list[str]]) -> list[str]:
    """Repeatable options also accept comma lists: --evidence EV-0001,EV-0002."""
    return [v.strip() for x in values or [] for v in x.split(",") if v.strip()]


@contextmanager
def _tracking(c: Case) -> Iterator[None]:
    """Show the findings an analysis command added, in one table at the end."""
    before = {f["id"] for f in c.findings()}
    yield
    new = [f for f in c.findings() if f["id"] not in before]
    if new:
        console.print(ui.findings_table(new, title=f"{len(new)} new finding(s)"))
    else:
        console.print("[muted]no new findings (anything already recorded is not duplicated)[/]")


# ===================================================================== case
@case_app.command("new")
def case_new(
    path: Annotated[Path, typer.Argument(help="Folder to create the case in.")],
    name: Annotated[str, typer.Option(help="Case name.")],
    investigator: Annotated[str, typer.Option(help="Who is investigating (goes in the custody log and report).")],
    description: Annotated[str, typer.Option(help="Short description.")] = "",
) -> None:
    """Create a case folder."""
    Case.create(path, name, investigator, description).close()
    root = path.resolve()
    console.print(ui.banner())
    ui.ok(f"case created: [path]{escape(str(root))}[/]")
    ui.info(f"[muted]next:[/]  export MIHX01_CASE={escape(str(root))}\n"
            f"       mihx01 evidence add <file> --kind disk")


@case_app.command("info")
def case_info() -> None:
    """Case dashboard: counts, findings by severity, custody status."""
    with _case() as c:
        m = c.meta
        n = {t: c.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
             for t in ("evidence", "events", "findings", "commands", "custody", "hits")}
        problems = c.verify_custody()
        sev_counts = {s: 0 for s in reversed(SEVERITIES)}
        for f in c.findings():
            sev_counts[f["severity"]] += 1
        grid = Table.grid(padding=(0, 3))
        grid.add_column(style="muted")
        grid.add_column()
        grid.add_row("investigator", Text(m["investigator"]))
        grid.add_row("created", m["created_utc"])
        if m.get("description"):
            grid.add_row("description", Text(m["description"]))
        grid.add_row("counts", "  ".join(f"[bold]{v:,}[/] {k}" for k, v in n.items()))
        grid.add_row("findings", Text("  ").join(
            [Text.assemble(ui.sev(s), f" {k}") for s, k in sev_counts.items() if k] or [Text("none yet", "muted")]))
        grid.add_row("custody", "[ok]✔ intact[/]" if not problems
                     else f"[bad]✘ {len(problems)} problem(s):[/] " + escape("; ".join(problems[:3])))
        console.print(Panel(grid, title=f"[brand]{escape(m['name'])}[/]", title_align="left",
                            border_style="brand", box=box.ROUNDED, expand=False))


# ================================================================= evidence
@evidence_app.command("add")
def evidence_add(
    paths: Annotated[list[Path], typer.Argument(help="Evidence file(s).")],
    kind: Annotated[Kind, typer.Option(help="What the evidence is.")],
    label: Annotated[Optional[str], typer.Option(help="Display name (default: file name).")] = None,
    notes: Annotated[Optional[str], typer.Option(help="Free-text notes.")] = None,
    expect: Annotated[Optional[list[str]], typer.Option(
        help="Hash supplied with the evidence, e.g. md5:C9B1... (repeatable). A mismatch refuses intake.")] = None,
    tz: Annotated[str, typer.Option(help="Time zone of the source system, e.g. Europe/Brussels.")] = "UTC",
    copy_to: Annotated[Optional[Path], typer.Option(help="Put the working copy in this folder instead of the case "
                                                         "(e.g. a bigger drive).")] = None,
    in_place: Annotated[bool, typer.Option("--in-place", help="No working copy: hash the original and analyse it where "
                                                              "it is (for very large evidence or read-only media).")] = False,
) -> None:
    """Fingerprint and register evidence. By default the original is copied into the case while being hashed
    (MD5 + SHA-1 + SHA-256), the copy is re-read and proven identical, and every analysis then uses the copy.
    The original is only ever read."""
    with _case() as c:
        for p in paths:
            size = p.stat().st_size if p.is_file() else 0
            with ui.hashing(f"hashing {p.name}", size) as cb:
                ev, warnings = c.add_evidence(p, kind.value, label, expect, tz, notes, copy_to, progress=cb,
                                              work_copy=not in_place)
            hs = c.hashes(ev.id)
            console.print(Text.assemble(("✔ ", "ok"), (ev.id, "id"), "  ", (ev.label, "bold"), "  ",
                                        (ui.human(ev.size), "muted")))
            console.print(Text.assemble("    md5    ", (hs["md5"], "hash")))
            console.print(Text.assemble("    sha256 ", (hs["sha256"], "hash")))
            if expect:
                ui.ok(f"    matches supplied hash(es): {escape(', '.join(expect))}")
            if ev.copy:
                ui.ok(f"    working copy proven identical; analysis uses it: [path]{escape(ev.copy)}[/]")
            else:
                ui.info("    [muted]working in place: the original is analysed directly (read-only)[/]")
            for w in warnings:
                ui.warn(w)


@evidence_app.command("list")
def evidence_list() -> None:
    """List registered evidence."""
    with _case() as c:
        t = ui.table("ID", "KIND", ("SIZE", {"justify": "right"}), "TZ", "SHA256", "WORKS ON",
                     ("LABEL", {"overflow": "fold"}))
        for e in c.evidence():
            t.add_row(Text(e.id, "id"), e.kind, ui.human(e.size), e.source_tz,
                      Text(c.hashes(e.id).get("sha256", "")[:16] + "…", "hash"),
                      Text("verified copy", "ok") if e.copy else Text("original", "warn"), Text(e.label))
        console.print(t)


@evidence_app.command("verify")
def evidence_verify(
    ids: Annotated[Optional[list[str]], typer.Argument(help="Evidence ids (default: all).")] = None,
    all_: Annotated[bool, typer.Option("--all", help="Verify every evidence item.")] = False,
    original: Annotated[bool, typer.Option("--original", help="Re-hash the originals instead of the working copies "
                                                              "(they must still be reachable).")] = False,
) -> None:
    """Re-hash evidence (the working copy, or the original with --original) and compare with intake."""
    with _case() as c:
        targets = c.evidence() if all_ or not ids else [c.get_evidence(i) for i in ids]
        bad = 0
        for e in targets:
            with ui.hashing(f"verifying {e.label}", e.size) as cb:
                good, diff = c.verify_evidence(e.id, progress=cb, original=original)
            what = "original" if original or e.in_place else "working copy"
            if good:
                ui.ok(f"[id]{e.id}[/] {escape(e.label)}: {what} matches the hashes taken at intake")
            else:
                bad += 1
                ui.fail(f"{e.id} {e.label}: CHANGED ({', '.join(diff)})")
        if bad:
            raise typer.Exit(1)


@custody_app.command("verify")
def custody_verify() -> None:
    """Verify every custody entry links to the previous one (edits and deletions are detected)."""
    with _case() as c:
        problems = c.verify_custody()
        n = c.db.execute("SELECT COUNT(*) FROM custody").fetchone()[0]
        if problems:
            ui.fail(f"custody chain BROKEN ({len(problems)} problem(s)):")
            for p in problems:
                console.print(Text("   - " + p, "bad"))
            raise typer.Exit(1)
        ui.ok(f"custody chain intact: [bold]{n}[/] entries, every hash links to the previous one")


# ===================================================================== disk
@disk_app.command("analyze")
def disk_analyze(
    evidence: Annotated[str, typer.Argument(help="Evidence id of a raw (dd) or E01 image.")],
    sector_size: Annotated[int, typer.Option(help="Bytes per sector.")] = 512,
    no_gap_scan: Annotated[bool, typer.Option("--no-gap-scan", help="Skip scanning unallocated gaps.")] = False,
    max_gap_scan_mb: Annotated[Optional[int], typer.Option(help="Limit the gap scan (MB).")] = None,
    no_slack: Annotated[bool, typer.Option("--no-slack", help="Skip file-slack extraction.")] = False,
    no_timeline: Annotated[bool, typer.Option("--no-timeline", help="Skip the fls MACB timeline.")] = False,
) -> None:
    """Partitions (MBR/EBR/GPT), hidden volumes in gaps, file systems, deleted files, ADS, slack, MACB timeline."""
    from .modules import disk
    with _case() as c, _tracking(c):
        disk.analyze(c, evidence, sector_size, not no_gap_scan,
                     max_gap_scan_mb * 1024 * 1024 if max_gap_scan_mb else None, not no_slack, not no_timeline,
                     log=ui.log)
        ui.info(f"[muted]full result:[/] [path]exports/disk-{escape(evidence)}.json[/]")


# =================================================================== hidden
@hidden_app.command("scan")
def hidden_scan(
    paths: Annotated[list[Path], typer.Argument(help="Files or folders.")],
    carriers: Annotated[bool, typer.Option(help="Also list steganography-capable files.")] = False,
) -> None:
    """Appended data after a file's logical end, embedded archives/executables, entropy, stego carriers."""
    from .modules import hidden
    with _case() as c, _tracking(c):
        with ui.status("walking file structures…"):
            reports = [r for p in paths for r in hidden.analyze_tree(p)]
        sus = [r for r in reports if r.suspicious or (carriers and r.stego_carrier)]
        for r in sus:
            console.print(Text(r.path, "path"))
            if r.trailing_bytes:
                console.print(Text.assemble("  ● ", (f"{r.trailing_bytes} bytes after the logical end", "bad"),
                                            f" ({r.trailing_type or 'unknown type'}, entropy {r.trailing_entropy})"))
            for e in r.embedded[:5]:
                hot = e["where"] == "after the logical end" or e["type"] in hidden.CONTAINER_TYPES
                console.print(Text.assemble("  ● ", (f"{e['type']} signature", "warn" if hot else "muted"),
                                            f" at offset {e['offset']} ({e['where']})"))
            if r.stego_carrier:
                console.print(Text("  ● steghide-capable format: try 'steghide info' with candidate passphrases", "muted"))
        out = c.root / "exports" / "hidden-scan.json"
        out.write_text(json.dumps([r.to_dict() for r in reports], indent=1), encoding="utf-8")
        appended = [r for r in reports if r.trailing_bytes]
        if appended:
            c.add_finding(f"Data appended after the logical end of {len(appended)} file(s)", "high", "high",
                          "Bytes after a file's format-defined end (JPEG EOI, PNG IEND, PDF %%EOF, ZIP EOCD) are invisible "
                          "to viewers and a common way to hide archives. " + "; ".join(
                              f"{Path(r.path).name}: {r.trailing_bytes} B ({r.trailing_type or '?'})" for r in appended[:8]),
                          links=[{"kind": "file", "ref": r.path, "source": "format-structure"} for r in appended],
                          origin="hidden")
        ui.info(f"[bold]{len(reports)}[/] file(s) checked, [bold]{len(sus)}[/] flagged  "
                f"[muted]details:[/] [path]{escape(str(out))}[/]")


# ====================================================================== usb
@usb_app.command("link")
def usb_link(
    setupapi: Annotated[Optional[Path], typer.Option(help="setupapi.dev.log (local time of the PC).")] = None,
    system: Annotated[Optional[Path], typer.Option(help="SYSTEM hive.")] = None,
    ntuser: Annotated[Optional[list[Path]], typer.Option(help="NTUSER.DAT hive(s) (repeatable).")] = None,
    tz: Annotated[str, typer.Option(help="PC time zone, e.g. Europe/Brussels.")] = "UTC",
    serial: Annotated[Optional[str], typer.Option(help="Only devices whose serial contains this.")] = None,
    search: Annotated[Optional[list[Path]], typer.Option(help="Extra files to search for each serial (repeatable).")] = None,
) -> None:
    """Link USB devices to a Windows PC: setupapi, USBSTOR (+install/arrival/removal), MountedDevices, MountPoints2."""
    from .modules import usb
    with _case() as c, _tracking(c):
        with ui.status("reading hives and logs…"):
            devices = usb.link(str(setupapi) if setupapi else None, str(system) if system else None,
                               [str(n) for n in ntuser or []], tz, serial)
            if search:
                for ser, dev in devices.items():
                    for f, n in usb.search_files([str(s) for s in search], ser).items():
                        dev.add(f"raw:{Path(f).name}", f"{n} occurrence(s)")
        events = []
        for ser, dev in devices.items():
            n = len(dev.sources)
            t = ui.table(("SOURCE", {"style": "tag", "no_wrap": True}), ("EVIDENCE", {"overflow": "fold"}))
            for src, details in dev.sources.items():
                for d in details[:4]:
                    t.add_row(src, Text(d))
                    if ": " in d and src.endswith("Properties"):
                        lbl, rest = d.split(": ", 1)
                        events.append({"ts_utc": rest.split(" ")[0], "artifact": "usb", "action": lbl,
                                       "subject": ser, "detail": f"{dev.vendor} {dev.product}"})
            if dev.first_install_utc:
                events.append({"ts_utc": dev.first_install_utc, "artifact": "usb", "action": "first install (setupapi)",
                               "subject": ser, "detail": f"{dev.vendor} {dev.product}"})
            console.print(Panel(t, title=f"[id]{escape(ser)}[/]  {escape(dev.vendor)} {escape(dev.product)}",
                                subtitle=f"first install [bold]{dev.first_install_utc or '?'}[/]  ·  "
                                         f"[{'ok' if n >= 3 else 'warn'}]{n} independent source(s)[/]",
                                title_align="left", subtitle_align="left", border_style="brand", box=box.ROUNDED))
            c.add_finding(f"USB device {ser} ({dev.vendor} {dev.product}) was connected to this PC",
                          "medium", suggest_confidence(n),
                          f"Serial {ser} appears in {n} independent source(s): {', '.join(dev.sources)}.",
                          links=[{"kind": "artifact", "ref": d, "source": s} for s, ds in dev.sources.items() for d in ds[:3]],
                          origin="usb")
        if events:
            c.add_events([e for e in events if e["ts_utc"][:4].isdigit()], "usb")
        ui.info(f"[bold]{len(devices)}[/] device(s)")


# ================================================================== windows
@windows_app.command("ingest")
def windows_ingest(
    paths: Annotated[list[Path], typer.Argument(help="EZ tools CSV files or folders of them.")],
    evidence: Annotated[Optional[str], typer.Option(help="Evidence id the CSVs were made from.")] = None,
    no_detect: Annotated[bool, typer.Option("--no-detect", help="Only ingest; skip detections.")] = False,
    all_mft: Annotated[bool, typer.Option("--all-mft", help="Keep Windows/Program Files entries from the MFT.")] = False,
) -> None:
    """Ingest EvtxECmd / PECmd / MFTECmd / LECmd / JLECmd / RBCmd / AppCompatCache / Amcache CSVs, then detect."""
    from .modules import windows
    with _case() as c, _tracking(c):
        files = [f for p in paths for f in (sorted(p.glob("*.csv")) if p.is_dir() else [p])]
        t = ui.table(("FILE", {"overflow": "fold"}), ("KIND", {"style": "tag"}), ("ROWS", {"justify": "right"}),
                     ("NEW EVENTS", {"justify": "right"}))
        ingested = []
        for f in files:
            with ui.status(f"parsing {f.name}…"):
                try:
                    ing = windows.ingest_csv(f, not all_mft)
                except ValueError as exc:
                    t.add_row(Text(f.name), Text("skipped", "muted"), "", Text(str(exc), "muted"))
                    continue
                digest = hash_file(f, ("sha256",)).digests["sha256"]
                c.log("artifact.ingest", evidence, {"file": str(f), "kind": ing.kind, "sha256": digest, "rows": ing.rows})
                n = c.add_events(ing.events, f"{ing.kind}:{f.name}", evidence)
            t.add_row(Text(f.name), ing.kind, f"{ing.rows:,}", f"{n:,}")
            ingested.append(ing)
        console.print(t)
        if not no_detect:
            with ui.status("running detections…"):
                detections = windows.detect(ingested)
            for d in detections:
                confidence = suggest_confidence(len(d.sources)) if d.rule == "dual-use-tool" else \
                    "medium" if d.rule == "timestomp" else "high"
                only = next(iter(d.sources)) if len(d.sources) == 1 else None
                links = [{"kind": "artifact", "ref": ev,
                          "source": only or (ev.split(":", 1)[0] if ev.split(":", 1)[0] in d.sources else None)}
                         for ev in d.evidence]
                c.add_finding(d.title, d.severity, confidence, d.description, links=links, origin=f"windows:{d.rule}")


# ===================================================================== logs
@logs_app.command("ingest")
def logs_ingest(
    paths: Annotated[list[Path], typer.Argument(help="auth.log / secure / syslog files (.gz ok).")],
    year: Annotated[Optional[int], typer.Option(help="Year for classic syslog lines (they carry none).")] = None,
    tz: Annotated[str, typer.Option(help="Time zone of the host.")] = "UTC",
    evidence: Annotated[Optional[str], typer.Option(help="Evidence id.")] = None,
    all_: Annotated[bool, typer.Option("--all", help="Also keep lines no pattern recognises.")] = False,
) -> None:
    """SSH logins/failures, sudo, user and group changes, password changes, cron, into the timeline."""
    from .modules import logs
    with _case() as c:
        t = ui.table(("FILE", {"overflow": "fold"}), ("EVENTS", {"justify": "right"}), ("NEW", {"justify": "right"}))
        for p in paths:
            ev = logs.parse(p, year, tz, all_)
            t.add_row(Text(str(p)), f"{len(ev):,}", f"{c.add_events(ev, f'log:{p.name}', evidence):,}")
        console.print(t)


# ================================================================== browser
@browser_app.command("ingest")
def browser_ingest(
    paths: Annotated[list[Path], typer.Argument(help="Chromium 'History' or Firefox 'places.sqlite'.")],
    evidence: Annotated[Optional[str], typer.Option(help="Evidence id.")] = None,
) -> None:
    """Visits, downloads and search terms (read from a temporary copy; the evidence DB is never opened for writing)."""
    from .modules import browser
    with _case() as c:
        t = ui.table(("FILE", {"overflow": "fold"}), ("EVENTS", {"justify": "right"}),
                     ("DOWNLOADS", {"justify": "right"}), ("NEW", {"justify": "right"}))
        for p in paths:
            ev = browser.parse(p)
            n = c.add_events(ev, f"browser:{p.name}", evidence)
            t.add_row(Text(str(p)), f"{len(ev):,}", str(sum(e["action"] == "downloaded" for e in ev)), f"{n:,}")
        console.print(t)


# =================================================================== memory
@memory_app.command("sweep")
def memory_sweep(
    evidence: Annotated[str, typer.Argument(help="Evidence id of the memory image.")],
    os_: Annotated[OS, typer.Option("--os", help="Operating system of the image.")],
    symbols: Annotated[Optional[Path], typer.Option(help="Symbol directory (Linux ISF from dwarf2json).")] = None,
    port: Annotated[Optional[list[int]], typer.Option(help="Port of interest (repeatable).")] = None,
    plugins: Annotated[Optional[list[str]], typer.Option(help="Run only these plugins (repeatable or comma list).")] = None,
) -> None:
    """Standard Volatility 3 sweep + analyzers: fake kernel threads, hidden/encoded PowerShell (decoded),
    secrets in environments, credentials in shell history, connections."""
    from .modules import memory
    with _case() as c, _tracking(c):
        with ui.status("running Volatility 3 plugins (minutes per GB)…"):
            memory.sweep(c, evidence, os_.value, str(symbols) if symbols else None, set(port or []),
                         _split(plugins) or None, log=ui.log)
        ui.info(f"[muted]raw plugin output:[/] [path]exports/memory-{escape(evidence)}.json[/]")


# ====================================================================== ioc
@ioc_app.command("search")
def ioc_search(
    indicator: Annotated[Optional[list[str]], typer.Option(help="Literal value (repeatable).")] = None,
    regex: Annotated[Optional[list[str]], typer.Option(help="Regular expression (repeatable).")] = None,
    builtin: Annotated[Optional[str], typer.Option(help="Comma list: ipv4,url,email,ps-encoded,ctf-flag,btc-bech32")] = None,
    indicator_file: Annotated[Optional[Path], typer.Option(help="One literal per line (# comments).")] = None,
    evidence: Annotated[Optional[list[str]], typer.Option(help="Evidence ids (repeatable or comma list; default all).")] = None,
    max_hits: Annotated[int, typer.Option(help="Stop after this many hits per evidence item.")] = 1000,
    max_mb: Annotated[Optional[int], typer.Option(help="Only read the first N MB of each item.")] = None,
    show: Annotated[int, typer.Option(help="Hits to print per evidence item.")] = 10,
) -> None:
    """Search evidence for indicators (ASCII + UTF-16LE). Values found in 2+ items are correlated into a finding."""
    from .modules import ioc
    indicators = [(x, "literal") for x in indicator or []] + [(x, "regex") for x in regex or []]
    indicators += [(x, "regex") for x in _split([builtin] if builtin else [])]
    if indicator_file:
        indicators += [(ln.strip(), "literal") for ln in indicator_file.read_text().splitlines()
                       if ln.strip() and not ln.startswith("#")]
    if not indicators:
        raise typer.BadParameter("give --indicator, --regex, --builtin or --indicator-file")
    with _case() as c, _tracking(c):
        evs = [c.get_evidence(e) for e in _split(evidence)] or c.evidence()
        by_ev = {}
        for ev in evs:
            with ui.status(f"searching {ev.label} ({ui.human(ev.size)})…"):
                hits = ioc.search_file(ev.path, indicators, max_hits, max_mb * 1024 * 1024 if max_mb else None)
            by_ev[ev.id] = hits
            with c.tx():
                c.db.executemany("INSERT INTO hits (indicator, kind, evidence_id, file, offset, encoding, context) "
                                 "VALUES (?, ?, ?, ?, ?, ?, ?)",
                                 [(h.indicator, h.kind, ev.id, h.file, h.offset, h.encoding, h.context) for h in hits])
            console.print(Text.assemble((ev.id, "id"), " ", (ev.label, "bold"), ": ",
                                        (f"{len(hits)} hit(s)", "warn" if hits else "muted")))
            for h in hits[:show]:
                console.print(Text.assemble("   @", (f"{h.offset:<12}", "muted"), f"{h.encoding:9}", (repr(h.match[:80]), "hash")))
        c.log("ioc.search", None, {"indicators": [i for i, _ in indicators], "evidence": list(by_ev),
                                   "hits": {k: len(v) for k, v in by_ev.items()}})
        for value, where in ioc.correlate(by_ev).items():
            console.print(Panel(Text(", ".join(f"{e} ({n} hits)" for e, n in where.items())),
                                title=f"[bad]shared indicator[/] {escape(repr(value[:80]))}", title_align="left",
                                border_style="red", expand=False))
            c.add_finding(f"Indicator {value[:60]!r} found in {len(where)} evidence items", "high",
                          suggest_confidence(len(where)),
                          "The same value appearing on separate devices links them: " +
                          ", ".join(f"{e}: {n} hit(s)" for e, n in where.items()),
                          links=[{"kind": "evidence", "ref": e, "source": e} for e in where], origin="ioc")


# ================================================================= hashsets
@hashset_app.command("scan")
def hashset_scan(
    paths: Annotated[Optional[list[Path]], typer.Argument(help="Files or folders to hash.")] = None,
    bad: Annotated[Optional[list[Path]], typer.Option(help="Known-bad hash set (repeatable).")] = None,
    good: Annotated[Optional[list[Path]], typer.Option(help="Known-good / NSRL set to filter (repeatable).")] = None,
) -> None:
    """Match files (and hashes already in the timeline, e.g. Amcache SHA-1) against hash sets."""
    from .modules import hashsets
    with _case() as c, _tracking(c):
        bad_sets = [hashsets.load(p) for p in bad or []]
        good_sets = [hashsets.load(p) for p in good or []]
        ui.info(f"loaded [bold]{sum(len(h.hashes) for h in bad_sets):,}[/] known-bad, "
                f"[bold]{sum(len(h.hashes) for h in good_sets):,}[/] known-good hashes")
        for target in paths or []:
            with ui.status(f"hashing {target}…"):
                r = hashsets.scan(target, bad_sets, good_sets)
            ui.info(f"[path]{escape(str(target))}[/]: {r['scanned']} hashed, {r['known_good']} known-good filtered, "
                    f"[{'bad' if r['known_bad'] else 'ok'}]{len(r['known_bad'])} known-bad[/]")
            for kb in r["known_bad"]:
                console.print(Text.assemble("   ", (kb["file"], "path"), f"  {kb['algo']}=", (kb["hash"], "hash"),
                                            f"  [{kb['set']}] {kb['label']}"))
            if r["known_bad"]:
                c.add_finding(f"{len(r['known_bad'])} file(s) match a known-bad hash set", "critical", "high",
                              "Exact hash match against: " + ", ".join(sorted({k['set'] for k in r['known_bad']})),
                              links=[{"kind": "file", "ref": k["file"], "source": f"hashset:{k['set']}"} for k in r["known_bad"]],
                              origin="hashset")
        ev_hits = hashsets.match_events(c.events(contains=""), bad_sets) if bad_sets else []
        for h in ev_hits:
            console.print(Text.assemble("   timeline: ", (str(h["subject"]), "path"), " ", (h["hash"], "hash"),
                                        f" [{h['set']}] {h['label']}"))
        if ev_hits:
            c.add_finding(f"{len(ev_hits)} hash(es) recorded in artifacts (e.g. Amcache) are known-bad", "critical", "high",
                          "; ".join(f"{h['subject']}" for h in ev_hits[:10]),
                          links=[{"kind": "event", "ref": h["event"], "source": "amcache"} for h in ev_hits], origin="hashset")


# ===================================================================== yara
@yara_app.command("scan")
def yara_scan(
    rules: Annotated[Path, typer.Option(help="YARA rule file.")],
    paths: Annotated[Optional[list[Path]], typer.Argument(help="Files or folders.")] = None,
    evidence: Annotated[Optional[list[str]], typer.Option(help="Evidence ids to scan whole (repeatable).")] = None,
) -> None:
    """Scan files, folders, carved output or whole evidence items with YARA rules."""
    from .modules import yarascan
    if not yarascan.available():
        raise ToolMissing("yara-python is not installed: pip install yara-python")
    with _case() as c, _tracking(c):
        compiled = yarascan.compile_rules(rules)
        targets = [str(p) for p in paths or []] + [c.get_evidence(e).path for e in _split(evidence)]
        all_hits = []
        for t in targets:
            with ui.status(f"scanning {t}…"):
                hits = yarascan.scan(compiled, t)
            for h in hits:
                if h.get("rule"):
                    all_hits.append(h)
                    console.print(Text.assemble((h["file"], "path"), "  ", (h["rule"], "bad"), f"  {h.get('tags', '')}"))
                else:
                    ui.warn(f"{h['file']}: {h.get('error', '')}")
        if all_hits:
            c.add_finding(f"YARA: {len(all_hits)} match(es) ({', '.join(sorted({h['rule'] for h in all_hits})[:6])})",
                          "high", "medium", f"Rules: {rules}",
                          links=[{"kind": "file", "ref": h["file"], "source": f"yara:{h['rule']}"} for h in all_hits[:100]],
                          origin="yara")


# ==================================================================== rules
@rules_app.command("run")
def rules_run(
    files: Annotated[Optional[list[Path]], typer.Argument(help="Rule files (default: the built-in set).")] = None,
) -> None:
    """Run JSON detection rules (single-event or 'A then B within N seconds') over the whole timeline."""
    from .modules import rules
    with _case() as c, _tracking(c):
        files = files or [Path(__file__).resolve().parent / "rules" / "default.json"]
        loaded = [r for f in files for r in rules.load_rules(f)]
        with ui.status(f"evaluating {len(loaded)} rule(s)…"):
            res = rules.evaluate(c, loaded)
        t = ui.table("RULE", "SEVERITY", ("MATCHES", {"justify": "right"}), ("TITLE", {"overflow": "fold"}))
        for r in res:
            t.add_row(Text(r["rule"], "tag"), ui.sev(r["severity"]), str(r["count"]), r["title"])
        console.print(t if res else Text("no rule matched", "muted"))
        ui.info(f"[bold]{len(loaded)}[/] rule(s) evaluated, [bold]{len(res)}[/] matched")


# ================================================================= timeline
@timeline_app.command("export")
def timeline_export(
    format_: Annotated[TlFormat, typer.Option("--format", help="csv, jsonl, timesketch (CSV) or l2t (Plaso l2tcsv).")] = TlFormat.csv,
    out: Annotated[Optional[Path], typer.Option(help="Output file (default: exports/).")] = None,
    start: Annotated[Optional[str], typer.Option(help="From (UTC ISO).")] = None,
    end: Annotated[Optional[str], typer.Option(help="Until (UTC ISO).")] = None,
    contains: Annotated[Optional[str], typer.Option(help="Text in subject/detail/action.")] = None,
) -> None:
    """Export the timeline."""
    from . import timeline
    with _case() as c:
        p = timeline.export(c, format_.value, out, start=start, end=end, contains=contains)
        ui.ok(f"[path]{escape(str(p))}[/]")


@timeline_app.command("show")
def timeline_show(
    start: Annotated[Optional[str], typer.Option(help="From (UTC ISO).")] = None,
    end: Annotated[Optional[str], typer.Option(help="Until (UTC ISO).")] = None,
    contains: Annotated[Optional[str], typer.Option(help="Text in subject/detail/action.")] = None,
    around: Annotated[Optional[str], typer.Option(help="Pivot: UTC time to centre on.")] = None,
    minutes: Annotated[float, typer.Option(help="Pivot window, +/- minutes.")] = 10,
    limit: Annotated[int, typer.Option(help="Maximum rows.")] = 200,
) -> None:
    """Print events: filter by time/text, or pivot around a moment ('what else happened then?')."""
    from . import timeline
    with _case() as c:
        rows = timeline.around(c, around, minutes, contains) if around else c.events(start, end, contains, limit)
        rows = list(rows)[:limit]
        t = ui.table(("TIME (UTC)", {"style": "muted", "no_wrap": True}), ("ARTIFACT", {"style": "tag", "no_wrap": True}),
                     ("ACTION", {"max_width": 28}), ("SUBJECT", {"overflow": "fold", "ratio": 2}),
                     ("DETAIL", {"overflow": "fold", "ratio": 2, "style": "muted"}))
        for r in rows:
            t.add_row(r["ts_utc"][:23].replace("T", " "), r["artifact"], Text(r["action"] or ""),
                      Text(str(r["subject"] or "")), Text(str(r["detail"] or "")))
        console.print(t)
        ui.info(f"[muted]{len(rows)} event(s)[/]")


@timeline_app.command("summary")
def timeline_summary() -> None:
    """Event counts per artifact and the time span covered."""
    from . import timeline
    with _case() as c:
        s = timeline.summary(c)
        t = ui.table(("ARTIFACT", {"style": "tag"}), ("EVENTS", {"justify": "right"}),
                     title=f"{s['events']:,} events  ·  {s['first'] or '-'}  →  {s['last'] or '-'}")
        for k, v in s["by_artifact"].items():
            t.add_row(k, f"{v:,}")
        console.print(t)


# ================================================================= findings
@finding_app.command("add")
def finding_add(
    title: Annotated[str, typer.Argument(help="What you concluded.")],
    severity: Annotated[Severity, typer.Option(help="Impact.")],
    confidence: Annotated[Confidence, typer.Option(help="How sure (3+ independent sources = high).")],
    description: Annotated[str, typer.Option(help="Reasoning.")] = "",
    link: Annotated[Optional[list[str]], typer.Option(
        help="Supporting artifact: kind:ref@source, e.g. event:123@Security.evtx (repeatable).")] = None,
) -> None:
    """Record an analyst finding with the artifacts that support it."""
    with _case() as c:
        links = []
        for spec in link or []:
            kind, _, rest = spec.partition(":")
            ref, _, source = rest.partition("@")
            links.append({"kind": kind, "ref": ref, "source": source or None})
        fid = c.add_finding(title, severity.value, confidence.value, description, links)
        n = len({x["source"] for x in links if x["source"]})
        suggested = suggest_confidence(n)
        ui.ok(f"[id]{fid}[/] recorded with [bold]{n}[/] independent source(s)")
        if suggested != confidence.value:
            ui.warn(f"triangulation suggests '{suggested}' confidence for {n} source(s); you chose '{confidence.value}'")


@finding_app.command("list")
def finding_list(
    min_severity: Annotated[Optional[Severity], typer.Option("--min", help="Only this severity and above.")] = None,
    origin: Annotated[Optional[str], typer.Option(help="Only findings whose origin contains this (e.g. windows, analyst).")] = None,
) -> None:
    """List findings (severity, confidence, independent sources, origin)."""
    with _case() as c:
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        fs = [f for f in c.findings()
              if (not min_severity or rank[f["severity"]] >= rank[min_severity.value])
              and (not origin or origin in f["origin"])]
        console.print(ui.findings_table(fs) if fs else Text("no findings", "muted"))


@finding_app.command("show")
def finding_show(fid: Annotated[str, typer.Argument(help="Finding id, e.g. F-003.")]) -> None:
    """One finding in full: description and every supporting link."""
    with _case() as c:
        f = next((x for x in c.findings() if x["id"] == fid.upper()), None)
        if not f:
            raise CaseError(f"unknown finding {fid}")
        head = Text.assemble(ui.sev(f["severity"]), "  confidence ", ui.conf(f["confidence"]),
                             f"  ·  {f['independent_sources']} independent source(s)  ·  origin {f['origin']}"
                             f"  ·  {f['created_utc']}")
        console.print(Panel(Text("\n").join([head, Text(""), Text(f["description"] or "")]),
                            title=f"[id]{f['id']}[/]  [bold]{escape(f['title'])}[/]",
                            title_align="left", border_style="brand", box=box.ROUNDED))
        if f["links"]:
            t = ui.table(("KIND", {"style": "muted"}), ("SOURCE", {"style": "tag"}), ("REFERENCE", {"overflow": "fold"}))
            for lk in f["links"]:
                t.add_row(lk["kind"], lk["source"] or "-", Text(str(lk["ref"])))
            console.print(t)


@limitation_app.command("add")
def limitation_add(text: Annotated[str, typer.Argument(help="What was not examined or could not be proven.")]) -> None:
    """Record a limitation."""
    with _case() as c:
        c.add_limitation(text)
        ui.ok("limitation recorded")


@limitation_app.command("list")
def limitation_list() -> None:
    """List limitations."""
    with _case() as c:
        for i, t in enumerate(c.limitations(), 1):
            console.print(Text.assemble((f"{i}. ", "muted"), t))


# ==================================================================== misc
@app.command("ui", rich_help_panel="Workbench")
def ui_cmd(
    path: Annotated[Optional[Path], typer.Argument(help="Case folder to open (default: -C / $MIHX01_CASE / pick one).")] = None,
) -> None:
    """Open the full-screen workbench: every command as a form, file browser, findings, timeline, custody."""
    from .tui.app import run
    target = path or (Path(STATE["case"]) if STATE["case"] else None)
    if target is None and (Path.cwd() / "case.db").exists():
        target = Path.cwd()
    run(str(target) if target else None)


@app.command("note", rich_help_panel=P_UTIL)
def note(
    label: Annotated[str, typer.Argument(help="Short name for the step.")],
    command: Annotated[Optional[str], typer.Option(help="The command you ran.")] = None,
    note_: Annotated[str, typer.Option("--note", help="What it showed.")] = "",
) -> None:
    """Record a step done outside mihx01 (e.g. EZ tools on the Windows host) so the report's appendix is complete."""
    from .core.runner import record_manual
    with _case() as c:
        cid = record_manual(c, label, command.split() if command else [], note_)
        ui.ok(f"recorded manual step #{cid}")


@app.command("report", rich_help_panel=P_REASON)
def report_cmd(
    format_: Annotated[str, typer.Option("--format", help="Comma list of md, html.")] = "md,html",
) -> None:
    """Generate the report (Markdown + self-contained HTML) and export the timeline CSV."""
    from . import report, timeline
    with _case() as c:
        with ui.status("building report…"):
            timeline.export(c, "csv")
            outs = report.generate(c, tuple(x.strip() for x in format_.split(",")))
        fs = c.findings()
        by = {s: sum(f["severity"] == s for f in fs) for s in reversed(SEVERITIES)}
        sev_line = Text("  ").join([Text.assemble(ui.sev(s), f" {n}") for s, n in by.items() if n] or [Text("no findings")])
        lines = Text("\n").join([Text.assemble(("✔ ", "ok"), (str(p), "path")) for p in outs] + [Text(""), sev_line])
        console.print(Panel(lines, title="[brand]report ready[/]", title_align="left", border_style="brand",
                            box=box.ROUNDED, expand=False))


TOOLS = {
    "Sleuth Kit": ["mmls", "fls", "icat", "fsstat", "istat"],
    "Carving / stego": ["scalpel", "foremost", "binwalk", "steghide", "photorec"],
    "Memory": ["vol", "vol3"],
    "E01": ["ewfmount", "ewfinfo", "ewfverify"],
    "Misc": ["strings", "xxd", "sqlite3", "exiftool"],
}
EXTRAS = (("regipy", "registry hives (USB linkage)", "regipy"), ("volatility3", "memory analysis", "volatility3"),
          ("yara", "YARA scanning", "yara-python"), ("pyewf", "E01 from Python", "libewf-python"))


@app.command("doctor", rich_help_panel=P_UTIL)
def doctor() -> None:
    """Check which external tools and Python extras are available."""
    console.print(ui.banner())
    ui.info(f"[muted]python {platform.python_version()} on {platform.system()} {platform.release()}[/]")
    t = ui.table("GROUP", "TOOL", "", ("PATH / HOW TO GET IT", {"style": "muted", "overflow": "fold"}))
    for grp, tools in TOOLS.items():
        for i, tool in enumerate(tools):
            p = shutil.which(tool)
            t.add_row(grp if i == 0 else "", tool, Text("✔", "ok") if p else Text("–", "muted"), p or "not found")
    for i, (mod, why, pkg) in enumerate(EXTRAS):
        try:
            __import__(mod)
            t.add_row("Python extras" if i == 0 else "", mod, Text("✔", "ok"), why)
        except ImportError:
            t.add_row("Python extras" if i == 0 else "", mod, Text("–", "muted"), f"{why}: pip install {pkg}")
    console.print(t)
    ui.info(f"[muted]self-test: sha256('mihx01') = {sha256_bytes(b'mihx01')[:16]}…[/]")


@app.command("samples", rich_help_panel=P_UTIL)
def samples_cmd(
    folder: Annotated[Path, typer.Argument(help="Folder to write the practice evidence to.")],
    case: Annotated[bool, typer.Option("--case", help="Also create a ready case in <folder>/case with the evidence registered.")] = False,
    investigator: Annotated[str, typer.Option(help="Investigator name for the practice case.")] = "Practice analyst",
    force: Annotated[bool, typer.Option("--force", help="Overwrite an earlier practice kit in the same folder.")] = False,
) -> None:
    """Generate a synthetic practice incident with something planted for every module."""
    from . import samples
    with ui.status("writing practice evidence…"):
        if case:
            case_dir = samples.practice_case(folder, investigator, force=force)
        else:
            samples.build(folder, force=force)
    t = ui.table("FOLDER", ("WHAT IS PLANTED", {"overflow": "fold"}))
    for name, what in (("disk/", "MBR + 2 FAT12 partitions, hidden volume in the gap, deleted file, slack text"),
                       ("files/", "PNG + appended ZIP, PDF + appended RAR, clean controls, fake dropper"),
                       ("windows/", "EZ tools CSVs: account abuse, tools, download→run, timestomp, log cleared"),
                       ("usb/", f"setupapi.dev.log for serial {samples.USB_SERIAL} (Europe/Brussels)"),
                       ("linux/", "auth.log: SSH brute force → success, backdoor user, cron"),
                       ("browser/", "Chrome History + Firefox places.sqlite"),
                       ("memory/", "RAM-like image with encoded PowerShell, C2 and the flag (ASCII + UTF-16)"),
                       ("hunting/", "indicators, known-bad/good hash sets, YARA rules, custom detection rules")):
        t.add_row(name, what)
    console.print(t)
    ui.ok(f"practice evidence in {Path(folder).expanduser()}")
    if case:
        ui.ok(f"practice case ready: mihx01 ui {case_dir}")
    else:
        ui.info("[muted]next:[/] mihx01 samples <folder> --case   or follow docs/GUIDE.md, section 'Practice case'")


# ===================================================================== auto
ICON = {"found": ("●", None), "clean": ("✔", "ok"), "info": ("ℹ", "muted"), "skipped": ("○", "muted"),
        "error": ("✘", "bad")}


def _auto_render(art, max_details: int = 8) -> None:
    from .brand import SEVERITY
    for a in art.walk():
        pad = "    " * a.depth
        head = Text.assemble(pad, ("▌ ", "brand"), (a.name, "bold"), "  ", (a.type or "unknown", "accent"),
                             (f"  {ui.human(a.size)}", "muted"))
        if a.depth:
            head.append(f"   ← {a.origin}", "violet")
        console.print()
        console.print(head)
        for c in a.checks:
            icon, style = ICON.get(c.status, ("·", "muted"))
            if c.status == "found":
                style = f"bold {SEVERITY.get(c.severity, '#FFFFFF')}"
            line = Text.assemble(pad, "  ", (icon + " ", style), (f"{c.name:<18}", "bold" if c.status == "found" else ""),
                                 (c.summary, style if c.status == "found" else "muted" if c.status != "info" else ""))
            if c.status == "found":
                line.append("  ")
                line.append_text(ui.sev(c.severity))
            console.print(line)
            show = c.details[:max_details] if (c.status == "found" or c.name in ("Metadata", "Identity")) else []
            for d in show:
                console.print(Text.assemble(pad, "      ", (d, "muted")), overflow="fold")
            if len(c.details) > len(show) and show:
                console.print(Text.assemble(pad, "      ", (f"… {len(c.details) - len(show)} more in the report", "muted")))
            if c.status == "found" and c.why:
                console.print(Text.assemble(pad, "      ", ("why it matters: ", "tag"), (c.why, "")), overflow="fold")


def _auto_deep(c: Case, art, eid: str) -> None:
    """Hand each recognised file to the case module that knows it best (timeline, disk analysis, rules)."""
    from .modules import browser, logs, rules
    events = 0
    for a in art.walk():
        try:
            if a.route == "disk" and a.depth == 0:
                from .modules import disk
                console.print(Text("\n▶ deep disk analysis (partitions, hidden volumes, deleted files, slack)", "accent"))
                with _tracking(c):
                    disk.analyze(c, eid, log=ui.log)
            elif a.route == "browser":
                events += c.add_events(browser.parse(a.path), f"browser:{a.name}", eid)
            elif a.route == "logs":
                events += c.add_events(logs.parse(a.path), f"log:{a.name}", eid)
            elif a.route == "memory" and a.depth == 0:
                ui.info("[muted]memory image registered: run the Memory page / mihx01 memory sweep (needs Volatility 3)[/]")
        except Exception as exc:  # a deep module failing must not lose what auto already found
            ui.warn(f"{a.name}: deep analysis failed: {exc}")
    if events:
        ui.ok(f"{events:,} event(s) added to the timeline; running the detection rules")
        loaded = rules.load_rules(Path(__file__).resolve().parent / "rules" / "default.json")
        with _tracking(c):
            rules.evaluate(c, loaded)


@app.command("auto", rich_help_panel=P_START)
def auto_cmd(
    paths: Annotated[list[Path], typer.Argument(help="File(s) or folder(s) to examine: any type (image, document, "
                                                     "archive, program, unknown).")],
    no_save: Annotated[bool, typer.Option("--no-save", help="Only look: do not register evidence or record findings "
                                                            "in the case.")] = False,
    out: Annotated[Optional[Path], typer.Option(help="Folder for carved/unpacked files and the report (default: the "
                                                     "case's exports/auto, or ./mihx01-auto outside a case).")] = None,
    yara: Annotated[Optional[Path], typer.Option(help="YARA rule file or folder to scan with (optional).")] = None,
) -> None:
    """Auto-analyse: detects what each file really is and runs every check that fits: metadata, hidden and
    appended data, embedded files (carved and examined too), steganography, strings, YARA. Explains the result."""
    from .modules import auto
    files: list[Path] = []
    for p in paths:
        p = p.expanduser()
        if not p.exists():
            raise FileNotFoundError(f"not found: {p}")
        files += [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())[:500]
    try:
        c: Case | None = _case()
    except CaseError:
        c = None
    try:
        for f in files:
            base = out or ((c.root / "exports" / "auto") if c else Path("mihx01-auto"))
            dest = base / auto._safe_name(f.name)
            eid = None
            target = f
            if c and not no_save:  # acquire first: fingerprint, verified copy, then examine the copy
                row = c.db.execute("SELECT id FROM evidence WHERE path = ?", (str(f.resolve()),)).fetchone()
                if row:
                    eid = row["id"]
                else:
                    kind = auto.guess_kind(f)
                    eid = c.add_evidence(f, kind, work_copy=True)[0].id
                    ui.ok(f"registered [id]{eid}[/] ({kind}); working on a verified copy")
                target = Path(c.get_evidence(eid).path)
            with ui.status(f"examining {f.name}…"):
                art = auto.examine(target, dest, yara, log=ui.log)
            _auto_render(art)
            head, steps = auto.verdict(art)
            found = art.found()
            body = Text.assemble((head + "\n", "bold"))
            for a, chk in found[:10]:
                body.append_text(Text.assemble("  ", ui.sev(chk.severity), " ", (chk.name, "bold"), f"  {chk.summary}",
                                               (f"  ({a.name})" if a.depth else "", "muted"), "\n"))
            if steps:
                body.append("\nWhat to do next\n", "bold")
                for i, s in enumerate(steps, 1):
                    body.append(f"  {i}. {s}\n")
            report = dest / "auto-report.json"
            report.write_text(json.dumps({"verdict": head, "next": steps, "result": art.to_dict()}, indent=1),
                              encoding="utf-8")
            body.append(f"\nCarved files and the full report: {dest}", "muted")
            console.print()
            console.print(Panel(body, title=f"[brand]Verdict[/]  {escape(f.name)}", title_align="left",
                                border_style="brand", box=box.ROUNDED))
            if c and not no_save and eid:
                _auto_deep(c, art, eid)
                found = art.found()
                added = []
                for a, chk in found:
                    links = [{"kind": "evidence", "ref": eid, "source": f"auto:{chk.name}"}]
                    if a.depth:
                        links.append({"kind": "file", "ref": a.path, "source": "auto:carved"})
                    fid = c.add_finding(f"{chk.name}: {chk.summary} ({a.name})", chk.severity,
                                        "high" if chk.severity in ("high", "critical") else "medium",
                                        (chk.why + " " if chk.why else "") + "; ".join(chk.details[:6]),
                                        links=links, origin="auto")
                    added.append(fid)
                c.log("auto.examine", eid, {"report": str(report), "found": len(found), "findings": added,
                                            "carved": sum(1 for _ in art.walk()) - 1})
                ui.ok(f"saved to the case: evidence [id]{eid}[/], {len(added)} finding(s)" if added
                      else f"saved to the case: evidence [id]{eid}[/], nothing to record")
            elif c is None and not no_save:
                ui.info("[muted]not inside a case, so nothing was recorded (use -C CASE to save findings)[/]")
    finally:
        if c:
            c.close()


# ==================================================================== graph
@app.command("graph", rich_help_panel=P_REASON)
def graph_cmd(
    open_: Annotated[bool, typer.Option("--open", help="Open the interactive graph in your browser.")] = False,
) -> None:
    """Findings graph: how findings, evidence, events and indicators connect (terminal tree + the Case Explorer)."""
    from .modules import explorer, graph
    with _case() as c:
        g = graph.build(c)
        out = explorer.write(c, c.root / "reports" / "findings-graph.html", view="graph")
    for text, colour in graph.tree_lines(g):
        console.print(Text(text, colour), overflow="ellipsis", no_wrap=True)
    n_f = sum(1 for n in g["nodes"] if n["kind"] == "finding")
    ui.ok(f"{n_f} finding(s), {len(g['nodes']) - n_f} connected item(s), {len(g['edges'])} link(s): "
          f"[path]{escape(str(out))}[/]")
    if open_:
        ui.info("opened in your browser" if ui.open_path(out) else "[muted]no browser opener found; open the file above[/]")
    else:
        ui.info("[muted]--open shows it in your browser: zoom, pan, search, filter, click anything for details[/]")


@app.command("explore", rich_help_panel=P_REASON)
def explore_cmd(
    view: Annotated[str, typer.Option("--view", help="Start on: overview, graph, timeline, path, map or custody.")] = "overview",
    open_: Annotated[bool, typer.Option("--open", help="Open the Case Explorer in your browser.")] = False,
) -> None:
    """Case Explorer: one offline HTML page with the overview, findings graph, timeline, investigation path,
    evidence map and chain of custody. Built from the case database; nothing invented. Dark and light theme."""
    from .modules import explorer
    if view not in explorer.VIEWS:
        raise typer.BadParameter(f"choose one of: {', '.join(explorer.VIEWS)}", param_hint="--view")
    with _case() as c:
        out = explorer.write(c, view=view)
        n_ev, n_f = len(c.evidence()), len(c.findings())
        n_t = c.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    ui.ok(f"Case Explorer: {n_ev} evidence, {n_f} finding(s), {n_t} event(s): [path]{escape(str(out))}[/]")
    if open_:
        ui.info("opened in your browser" if ui.open_path(out) else "[muted]no browser opener found; open the file above[/]")
    else:
        ui.info("[muted]add --open to show it in your browser[/]")


# ================================================================== acquire
class ImgKind(str, Enum):
    disk = "disk"; memory = "memory"; mobile = "mobile"; other = "other"


def _maybe_case() -> Case | None:
    try:
        return _case()
    except CaseError:
        return None


@acquire_app.command("devices")
def acquire_devices() -> None:
    """List the disks this computer can see (to pick one to image)."""
    from .modules import acquire
    devs = acquire.devices()
    t = ui.table("DEVICE", ("SIZE", {"justify": "right"}), "MODEL", "REMOVABLE")
    for d in devs:
        t.add_row(Text(d.path, "id"), ui.human(d.size), Text(d.model), "yes" if d.removable else "")
    console.print(t if devs else Text("no disks found (on Windows, run as Administrator)", "muted"))
    if not acquire.is_admin():
        ui.warn("not running as Administrator/root: imaging a physical disk will be refused by the system")


@acquire_app.command("image")
def acquire_image(
    source: Annotated[str, typer.Argument(help="What to image: a disk (/dev/sdb, \\\\.\\PhysicalDrive1), a partition, "
                                               "or a file.")],
    out: Annotated[Optional[Path], typer.Option(help="Image file to write (default: <case>/evidence/<name>.dd).")] = None,
    kind: Annotated[ImgKind, typer.Option(help="What the source is.")] = ImgKind.disk,
    label: Annotated[Optional[str], typer.Option(help="Display name in the case.")] = None,
    tz: Annotated[str, typer.Option(help="Time zone of the source system, e.g. Europe/Brussels.")] = "UTC",
    notes: Annotated[Optional[str], typer.Option(help="Free-text notes for the acquisition log.")] = None,
) -> None:
    """Make a forensic image (raw dd): one read of the source, MD5 + SHA-1 + SHA-256 while writing, unreadable
    sectors zero-filled and logged, then the image is re-read and proven identical, and registered in the case."""
    from .modules import acquire
    c = _maybe_case()
    try:
        name = acquire.safe_name(Path(source).name or source)
        img = out or ((c.root / "evidence" / f"{name}.dd") if c else Path(f"{name}.dd"))
        total = acquire.source_size(source)
        with ui.hashing(f"imaging {source}", total) as cb:
            r = acquire.image_device(source, img, cb, c.meta.get("investigator", "") if c else "", notes or "",
                                     log=ui.log)
        _show_hashes("source", r.hashes)
        _show_hashes("image ", r.image_hashes)
        if r.bad_sectors:
            ui.warn(f"{len(r.bad_sectors)} unreadable sector(s) were zero-filled (listed in {r.log})")
        if not r.verified:
            raise CaseError(f"the image does NOT match what was read from the source; see {r.log}")
        ui.ok(f"image verified: [path]{escape(r.image)}[/]  (acquisition log: {escape(r.log)})")
        if c:
            ev, _ = c.add_evidence(r.image, kind.value, label or name, [f"sha256:{r.hashes['sha256']}"], tz,
                                   notes, progress=None)
            c.log("acquire.image", ev.id, r.to_dict())
            ui.ok(f"registered as [id]{ev.id}[/]; next: mihx01 disk analyze {ev.id}")
    finally:
        if c:
            c.close()


@acquire_app.command("folder")
def acquire_folder(
    source: Annotated[Path, typer.Argument(help="Folder to acquire: a user profile, a mounted USB stick, a share…")],
    out: Annotated[Optional[Path], typer.Option(help="Container to write (default: <case>/evidence/<name>.zip).")] = None,
    label: Annotated[Optional[str], typer.Option(help="Display name in the case.")] = None,
    tz: Annotated[str, typer.Option(help="Time zone of the source system.")] = "UTC",
) -> None:
    """Logical acquisition: copy a folder into a ZIP container (stored, byte-identical) with a manifest of every
    file's hashes and original times; each entry is re-read and checked, then the container is registered."""
    from .modules import acquire
    c = _maybe_case()
    try:
        name = acquire.safe_name(source.resolve().name)
        box_ = out or ((c.root / "evidence" / f"{name}.zip") if c else Path(f"{name}.zip"))
        n = [0]

        def tick(_rel):
            n[0] += 1
            if n[0] % 200 == 0:
                ui.log(f"[acquire] {n[0]:,} files…")
        with ui.status(f"acquiring {source}…"):
            r = acquire.logical(source, box_, tick, log=ui.log)
        for s in r.skipped[:10]:
            ui.warn(f"skipped {s}")
        if not r.verified:
            raise CaseError(f"{len(r.mismatched)} file(s) differ in the container: {', '.join(r.mismatched[:5])}")
        ui.ok(f"{r.files:,} file(s), {ui.human(r.bytes)}, every file verified: [path]{escape(r.container)}[/]")
        ui.info(f"[muted]manifest with hashes and original times: {escape(r.manifest)}[/]")
        if c:
            ev, _ = c.add_evidence(r.container, "file", label or f"{name} (folder)", None, tz,
                                   f"logical acquisition of {r.source}")
            c.log("acquire.folder", ev.id, r.to_dict())
            ui.ok(f"registered as [id]{ev.id}[/]; next: mihx01 auto {r.container}")
    finally:
        if c:
            c.close()


@acquire_app.command("memory")
def acquire_memory(
    out: Annotated[Optional[Path], typer.Option(help="Where to write the memory image.")] = None,
) -> None:
    """Capture RAM with the standard tool for this system (WinPmem on Windows, AVML on Linux) when it is present."""
    from .modules import acquire
    c = _maybe_case()
    try:
        win = acquire.IS_WIN
        tool = next((shutil.which(t) for t in (("winpmem.exe", "winpmem_mini_x64.exe", "go-winpmem.exe") if win
                                                else ("avml",)) if shutil.which(t)), None)
        if not tool:
            raise ToolMissing("no memory capture tool found. " + (
                "Download WinPmem (github.com/Velocidex/WinPmem/releases), put it on PATH, run as Administrator."
                if win else "Install AVML (github.com/microsoft/avml/releases) and run as root."))
        dest = out or ((c.root / "evidence" / "memory.raw") if c else Path("memory.raw"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            raise FileExistsError(f"{dest} already exists")
        import subprocess
        argv = [tool, str(dest)] if not win or "go-" not in tool else [tool, "acquire", str(dest)]
        ui.info(f"running {escape(' '.join(argv))}")
        code = subprocess.run(argv).returncode
        if code != 0 or not dest.is_file():
            raise RuntimeError(f"{Path(tool).name} failed (exit {code})")
        ui.ok(f"memory captured: [path]{escape(str(dest))}[/] ({ui.human(dest.stat().st_size)})")
        if c:
            ev, _ = c.add_evidence(dest, "memory", "memory capture", None, "UTC", f"captured with {Path(tool).name}")
            ui.ok(f"registered as [id]{ev.id}[/]; next: mihx01 memory sweep {ev.id}")
    finally:
        if c:
            c.close()


def _show_hashes(label: str, hs: dict[str, str]) -> None:
    for a in ("md5", "sha1", "sha256"):
        if a in hs:
            console.print(Text.assemble(f"    {label} {a:<6} ", (hs[a], "hash")))


# ===================================================================== live
@live_app.command("collect")
def live_collect(
    out: Annotated[Optional[Path], typer.Option(help="Where to write the collection (default: <case>/evidence/live, "
                                                     "or ./mihx01-live). Use external media, not the suspect disk.")] = None,
    no_save: Annotated[bool, typer.Option("--no-save", help="Only collect: do not register it in the case.")] = False,
) -> None:
    """Live response on THIS computer (Windows or Linux): processes, network, users, persistence, history and key
    files, with detections. Run as Administrator/root to also copy event logs, registry hives and Prefetch."""
    from .modules import live
    c = _maybe_case()
    try:
        dest = out or ((c.root / "evidence" / "live") if c else Path("mihx01-live"))
        with ui.status("collecting live data (this takes a minute)…"):
            r = live.collect(dest, log=ui.log)
        t = ui.table("ARTIFACT", ("RECORDS", {"justify": "right"}))
        for k, v in r.artifacts.items():
            t.add_row(k, f"{v:,}")
        console.print(t)
        for e in r.errors:
            ui.warn(e)
        if r.hits:
            ht = ui.table("SEVERITY", "DETECTION", ("DETAIL", {"overflow": "fold", "style": "muted"}),
                          title=f"{len(r.hits)} detection(s)")
            for h in sorted(r.hits, key=lambda h: -SEVERITIES.index(h.severity))[:40]:
                ht.add_row(ui.sev(h.severity), Text(h.title), Text(h.detail[:160]))
            console.print(ht)
        else:
            ui.ok("no detections fired")
        ui.ok(f"collection: [path]{escape(r.archive or r.folder)}[/]")
        if c and not no_save:
            ev, _ = c.add_evidence(r.archive or Path(r.folder) / "MANIFEST.csv", "other", f"live response {r.host}",
                                   None, "UTC", f"live collection on {r.host} ({r.os}); admin={r.admin}")
            n = c.add_events(r.events, f"live:{r.host}", ev.id)
            fids = [c.add_finding(h.title, h.severity, "medium", f"{h.why} {h.detail}".strip(),
                                  [{"kind": "evidence", "ref": ev.id, "source": f"live:{h.artifact}"}], origin="live")
                    for h in r.hits]
            c.log("live.collect", ev.id, {**r.to_dict(), "hits": len(r.hits), "findings": fids})
            ui.ok(f"saved to the case: evidence [id]{ev.id}[/], {n:,} timeline event(s), {len(fids)} finding(s)")
    finally:
        if c:
            c.close()


# ================================================================== toolkit
def _src(source: Optional[Path], evidence: Optional[str]) -> Path:
    if evidence:
        with _case() as c:
            return Path(c.get_evidence(evidence).path)
    if source is None:
        raise ValueError("give a file, or --evidence EV-xxxx")
    p = source.expanduser()
    if not p.exists():
        raise FileNotFoundError(f"not found: {p}")
    return p


def _record(action: str, detail: dict, evidence: Optional[str] = None) -> None:
    c = _maybe_case()
    if c:
        with c:
            c.log(action, evidence, detail)


SrcArg = Annotated[Optional[Path], typer.Argument(help="File to work on (or pick case evidence below).")]
EvOpt = Annotated[Optional[str], typer.Option("--evidence", help="Case evidence id instead of a file.")]


@tools_app.command("carve")
def tools_carve(
    source: SrcArg = None, evidence: EvOpt = None,
    out: Annotated[Optional[Path], typer.Option(help="Folder for recovered files (default: case exports/carved).")] = None,
    type_: Annotated[Optional[list[str]], typer.Option("--type", help="Only these types (repeatable): bmp, elf, gif, jpeg, "
                                                                      "pdf, pe, png, riff, sqlite, zip, 7z.")] = None,
    nested: Annotated[bool, typer.Option("--nested", help="Also carve files inside files already carved.")] = False,
    max_files: Annotated[int, typer.Option(help="Stop after this many files.")] = 10000,
) -> None:
    """File carver: recovers files from any image, dump or blob by signature, validating each file's structure to
    its real end (so broken hits are dropped). Like foremost/scalpel, written from scratch."""
    from .modules.toolkit import carve
    src = _src(source, evidence)
    c = _maybe_case()
    dest = out or ((c.root / "exports" / "carved" / src.stem) if c else Path("mihx01-carved") / src.stem)
    if c:
        c.close()
    with ui.hashing(f"carving {src.name}", src.stat().st_size) as cb:
        found = carve.carve(src, dest, _split(type_) or None, nested, max_files, progress=cb, log=lambda m: None)
    t = ui.table(("OFFSET", {"style": "id"}), "TYPE", ("SIZE", {"justify": "right"}), ("SHA256", {"style": "hash"}),
                 ("FILE", {"overflow": "fold", "style": "muted"}), title=f"{len(found)} file(s) recovered")
    for f in found[:300]:
        t.add_row(f"0x{f.offset:x}", f.type, ui.human(f.size), f.sha256[:16] + "…", f.path)
    console.print(t)
    (dest / "carve-report.json").parent.mkdir(parents=True, exist_ok=True)
    (dest / "carve-report.json").write_text(json.dumps([f.to_dict() for f in found], indent=1), encoding="utf-8")
    _record("tools.carve", {"source": str(src), "out": str(dest), "files": len(found)}, evidence)
    ui.ok(f"recovered files in [path]{escape(str(dest))}[/]; examine them with: mihx01 auto {escape(str(dest))}")


@tools_app.command("decode")
def tools_decode(
    text: Annotated[Optional[str], typer.Argument(help="Encoded text (base64, hex, rot13, url-encoded… any mix).")] = None,
    file: Annotated[Optional[Path], typer.Option(help="Read the input from a file instead.")] = None,
    depth: Annotated[int, typer.Option(help="Maximum layers to peel.")] = 10,
    save: Annotated[Optional[Path], typer.Option(help="Write the decoded bytes to this file.")] = None,
) -> None:
    """Magic decoder: peels layered encodings (base64/32/85, hex, binary, URL, HTML, ROT13/47, reverse, UTF-16,
    gzip/zlib/bzip2/xz, XOR) until readable text, a flag or a real file appears. Shows every step."""
    from .modules.toolkit import decode
    data = file.expanduser().read_bytes() if file else (text or "").encode()
    if not data:
        raise ValueError("give some text or --file")
    result, steps = decode.magic(data, depth)
    if not steps:
        ui.info("nothing improved the input: it does not look encoded (or uses a key this tool does not guess)")
        return
    for i, s in enumerate(steps, 1):
        console.print(Text.assemble((f" {i:>2} ", "id"), (f"{s.op:<14}", "accent"), (s.preview, "")), overflow="fold")
    console.print(Panel(Text(decode.preview(result, 2000)), title="[brand]Result[/]", title_align="left",
                        border_style="brand", box=box.ROUNDED))
    if save:
        save.write_bytes(result)
        ui.ok(f"decoded bytes written to [path]{escape(str(save))}[/]")


@tools_app.command("time")
def tools_time(
    value: Annotated[str, typer.Argument(help="A number (1710408600, 133548822000000000, 0x65F2C618, 45365.5), a "
                                              "UUID, or a date (2026-03-14 09:30).")],
    tz: Annotated[str, typer.Option(help="Also show times in this zone, e.g. Europe/Brussels.")] = "UTC",
    all_: Annotated[bool, typer.Option("--all", help="Also show implausible readings (before 1995 or after 2040).")] = False,
) -> None:
    """Timestamp decoder: a number in every format (Unix s/ms/µs/ns, FILETIME, Chrome, Mac, HFS+, Excel, FAT,
    GPS, snowflakes, UUID v1), or a date in every encoding to search raw data for it."""
    from .modules.toolkit import timestamps
    readings, encodings = timestamps.decode(value)
    if encodings:
        t = ui.table("ENCODING", ("VALUE", {"style": "hash"}), title=f"{value} in every format")
        for k, v in encodings:
            t.add_row(k, v)
        console.print(t)
        return
    t = ui.table("FORMAT", "TIME", ("NOTE", {"style": "muted", "overflow": "fold"}), title=f"{value} read as…")
    shown = 0
    for r in readings:
        if r.plausible or all_:
            shown += 1
            t.add_row(Text(r.format, "bold" if r.plausible else "muted"), timestamps.local(r.value, tz), r.note)
    console.print(t if shown else Text("no plausible reading between 1995 and 2040 (use --all)", "muted"))


@tools_app.command("strings")
def tools_strings(
    source: SrcArg = None, evidence: EvOpt = None,
    min_len: Annotated[int, typer.Option("--min", help="Minimum length.")] = 6,
    encoding: Annotated[str, typer.Option(help="both, ascii or utf16.")] = "both",
    only: Annotated[Optional[list[str]], typer.Option(help="Only strings that look like: url, ip, email, path, flag, "
                                                           "base64 (repeatable).")] = None,
    grep: Annotated[Optional[str], typer.Option(help="Only strings matching this regular expression.")] = None,
    limit: Annotated[int, typer.Option(help="Show at most this many.")] = 300,
    csv_out: Annotated[Optional[Path], typer.Option("--csv", help="Also write all matches to a CSV.")] = None,
) -> None:
    """Strings with byte offsets (ASCII + UTF-16LE), tagged as URL / IP / e-mail / path / flag / base64, any size."""
    from .modules.toolkit import binview
    src = _src(source, evidence)
    rows = list(binview.strings(src, min_len, encoding, _split(only) or None, grep,
                                limit=max(limit, 100000 if csv_out else limit)))
    t = ui.table(("OFFSET", {"style": "id", "justify": "right"}), "ENC", "TAGS", ("TEXT", {"overflow": "fold"}),
                 title=f"{len(rows):,} string(s) in {src.name}")
    for r in rows[:limit]:
        t.add_row(f"0x{r.offset:x}", "u16" if r.encoding != "ascii" else "asc", Text(",".join(r.tags), "accent"),
                  Text(r.text[:200]))
    console.print(t)
    if csv_out:
        binview.write_strings_csv(rows, csv_out)
        ui.ok(f"{len(rows):,} string(s) written to [path]{escape(str(csv_out))}[/]")


@tools_app.command("entropy")
def tools_entropy(
    source: SrcArg = None, evidence: EvOpt = None,
    block: Annotated[int, typer.Option(help="Block size in bytes.")] = 65536,
) -> None:
    """Entropy map: shows which parts of a file or image are empty, text, code, compressed or encrypted."""
    from .modules.toolkit import binview
    from .brand import SEVERITY
    src = _src(source, evidence)
    blocks = binview.entropy_map(src, block)
    colour = {"empty / zeros": "#5A5F6B", "sparse / structured": "#A9AEBA", "text / code": "#4ADE80",
              "mixed / binary": "#FFC24B", "compressed": "#FF7A35", "encrypted / random": SEVERITY.get("critical", "red")}
    bar = Text()
    step = max(1, len(blocks) // 96)
    for i in range(0, len(blocks), step):
        e = max(x[1] for x in blocks[i:i + step])
        bar.append("█", colour[binview.classify(e)])
    console.print(Panel(bar, title=f"[brand]{escape(src.name)}[/]  {ui.human(src.stat().st_size)}, "
                                   f"{len(blocks):,} block(s) of {ui.human(block)}", title_align="left",
                        border_style="brand", box=box.ROUNDED))
    t = ui.table(("START", {"style": "id"}), ("END", {"style": "id"}), ("SIZE", {"justify": "right"}), "LOOKS LIKE",
                 ("ENTROPY", {"justify": "right"}))
    regs = binview.regions(blocks, block)
    for a, b, cls, e in regs[:80]:
        t.add_row(f"0x{a:x}", f"0x{b:x}", ui.human(b - a), Text(cls, colour[cls]), f"{e:.2f}")
    console.print(t)
    if len(regs) > 80:
        ui.info(f"[muted]… {len(regs) - 80} more region(s); use a bigger --block[/]")


@tools_app.command("hex")
def tools_hex(
    source: SrcArg = None, evidence: EvOpt = None,
    offset: Annotated[str, typer.Option(help="Where to start: 4096, 0x1000 or 1k.")] = "0",
    length: Annotated[int, typer.Option(help="How many bytes to show.")] = 512,
    find: Annotated[Optional[str], typer.Option(help="Find text (also as UTF-16) or hex:FFD8FF and jump to the first hit.")] = None,
) -> None:
    """Hex viewer: offsets, hex and text side by side, with colours for zeros, text and high bytes; can search."""
    from .modules.toolkit import binview
    src = _src(source, evidence)
    off = _parse_offset(offset)
    if find:
        hits = binview.find_all(src, find)
        if not hits:
            ui.info(f"{escape(find)!s} not found")
            return
        ui.ok(f"{len(hits)} hit(s): " + ", ".join(f"0x{h:x}" for h in hits[:20]))
        off = max(0, hits[0] - (hits[0] % 16) - 32)
    for o, row in binview.hexdump(src, off, length):
        line = Text(f"{o:010x}  ", "id")
        for i in range(16):
            if i < len(row):
                b = row[i]
                line.append(f"{b:02x} ", "#5A5F6B" if b == 0 else "#4ADE80" if 32 <= b < 127 else "#FF7A35" if b >= 128 else "#FFC24B")
            else:
                line.append("   ")
            if i == 7:
                line.append(" ")
        line.append(" │", "muted")
        line.append("".join(chr(b) if 32 <= b < 127 else "·" for b in row), "")
        console.print(line, no_wrap=True)


def _parse_offset(s: str) -> int:
    s = s.strip().lower()
    mult = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}.get(s[-1:], 1)
    if mult != 1:
        s = s[:-1]
    return int(s, 16 if s.startswith("0x") else 10) * mult


@tools_app.command("lnk")
def tools_lnk(
    paths: Annotated[list[Path], typer.Argument(help="Shortcut file(s) or a folder of them (Recent, Desktop…).")],
    save: Annotated[bool, typer.Option("--save", help="Add the target times to the case timeline.")] = False,
) -> None:
    """Windows shortcut parser: target path and times, size, drive type, volume serial and label, network share,
    arguments, and the computer name + MAC address of the machine the shortcut was made on."""
    from .modules.toolkit import winartifacts as wa
    files = [f for p in paths for f in ([p] if p.is_file() else sorted(p.rglob("*.lnk")))]
    parsed, evs = [], []
    for f in files:
        try:
            r = wa.parse_lnk(f)
        except (ValueError, OSError) as exc:
            ui.warn(f"{f.name}: {exc}")
            continue
        parsed.append(r)
        evs += wa.lnk_events(r)
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="muted")
        grid.add_column(overflow="fold")
        for k, v in (("target", r.target), ("arguments", r.arguments), ("working dir", r.working_dir),
                     ("created", r.created), ("modified", r.modified), ("accessed", r.accessed),
                     ("size", f"{r.target_size:,} bytes" if r.target_size else None),
                     ("drive", f"{r.drive_type}  serial {r.volume_serial}  label {r.volume_label or '-'}" if r.drive_type else None),
                     ("network", r.network_path), ("made on", r.machine_id), ("MAC", r.mac)):
            if v:
                grid.add_row(k, Text(str(v)))
        console.print(Panel(grid, title=f"[brand]{escape(f.name)}[/]", title_align="left", border_style="brand", box=box.ROUNDED))
    if save and evs:
        with _case() as c:
            n = c.add_events(evs, "lnk", None)
        ui.ok(f"{n} event(s) added to the timeline")
    ui.ok(f"{len(parsed)} shortcut(s) parsed")


@tools_app.command("recyclebin")
def tools_recyclebin(
    path: Annotated[Path, typer.Argument(help="A $I file or a $Recycle.Bin folder (from an image or a collection).")],
    save: Annotated[bool, typer.Option("--save", help="Add the deletions to the case timeline.")] = False,
) -> None:
    """Recycle Bin parser ($I files, Vista to Windows 11): original path, size and when it was deleted."""
    from .modules.toolkit import winartifacts as wa
    rows = []
    for f in wa.find_i_files(path):
        try:
            rows.append(wa.parse_i(f))
        except (ValueError, OSError) as exc:
            ui.warn(f"{f.name}: {exc}")
    t = ui.table("DELETED (UTC)", ("SIZE", {"justify": "right"}), ("ORIGINAL PATH", {"overflow": "fold"}), "$I FILE",
                 title=f"{len(rows)} deleted item(s)")
    for r in sorted(rows, key=lambda r: r.deleted or ""):
        t.add_row(r.deleted or "?", ui.human(r.size), Text(r.original), Text(Path(r.path).name, "muted"))
    console.print(t)
    if save and rows:
        with _case() as c:
            n = c.add_events(wa.recycle_events(rows), "recyclebin", None)
        ui.ok(f"{n} event(s) added to the timeline")


class Algo(str, Enum):
    md5 = "md5"; sha1 = "sha1"; sha256 = "sha256"; sha512 = "sha512"


@tools_app.command("hashdir")
def tools_hashdir(
    path: Annotated[Path, typer.Argument(help="Folder (or file) to hash.")],
    compare: Annotated[Optional[Path], typer.Option(help="Second folder: show identical, changed, added, removed and "
                                                         "moved files.")] = None,
    algo: Annotated[Algo, typer.Option(help="Hash algorithm.")] = Algo.sha256,
    csv_out: Annotated[Optional[Path], typer.Option("--csv", help="Write the hash list to a CSV.")] = None,
) -> None:
    """Hash every file in a folder (hash list / known-files set), or compare two folders file by file."""
    from .modules.toolkit import files as ft
    with ui.status(f"hashing {path}…"):
        a = ft.hash_tree(path, algo.value)
        b = ft.hash_tree(compare, algo.value) if compare else None
    if csv_out:
        ft.write_csv([(k, v[1], v[0]) for k, v in a.items()], ["path", "size", algo.value], csv_out)
        ui.ok(f"{len(a):,} hash(es) written to [path]{escape(str(csv_out))}[/]")
    if b is None:
        t = ui.table(("HASH", {"style": "hash"}), ("SIZE", {"justify": "right"}), ("FILE", {"overflow": "fold"}),
                     title=f"{len(a):,} file(s)")
        for k, (h, size) in list(a.items())[:500]:
            t.add_row(h, ui.human(size), k)
        console.print(t)
        return
    res = ft.compare(a, b)
    for key, label, style in (("changed", "changed", "bad"), ("only_a", f"only in {path}", "warn"),
                              ("only_b", f"only in {compare}", "warn"), ("moved", "moved / renamed", "accent")):
        for k in res[key][:200]:
            console.print(Text.assemble((f"{label}: ", style), k))
    ui.ok(f"{len(res['identical']):,} identical, {len(res['changed'])} changed, {len(res['only_a'])} removed, "
          f"{len(res['only_b'])} added, {len(res['moved'])} moved")


@tools_app.command("fstimeline")
def tools_fstimeline(
    path: Annotated[Path, typer.Argument(help="Folder to timeline (ideally a read-only mount of the evidence).")],
    csv_out: Annotated[Optional[Path], typer.Option("--csv", help="Write the timeline to a CSV.")] = None,
    save: Annotated[bool, typer.Option("--save", help="Add the times to the case timeline.")] = False,
    limit: Annotated[int, typer.Option(help="Show at most this many rows.")] = 200,
) -> None:
    """MACB timeline of a folder: modified, accessed, changed/created and born times of every file, in UTC."""
    from .modules.toolkit import files as ft
    stamps = ft.folder_timeline(path)
    rows = ft.macb(stamps)
    t = ui.table("UTC", "MACB", ("SIZE", {"justify": "right"}), ("PATH", {"overflow": "fold"}),
                 title=f"{len(rows):,} timestamp(s) for {path}")
    for ts, flags, p, size in rows[-limit:]:
        t.add_row(ts[:19].replace("T", " "), Text(flags, "accent"), ui.human(size), p)
    console.print(t)
    if csv_out:
        ft.write_csv(rows, ["ts_utc", "macb", "path", "size"], csv_out)
        ui.ok(f"written to [path]{escape(str(csv_out))}[/]")
    if save:
        evs = [{"ts_utc": s.ts_utc, "artifact": "filesystem", "action": s.action, "subject": s.path,
                "detail": f"{s.size:,} bytes"} for s in stamps]
        with _case() as c:
            n = c.add_events(evs, f"fstimeline:{path.name}", None)
        ui.ok(f"{n:,} event(s) added to the timeline")


# ==================================================================== entry
ERRORS = (CaseError, ToolMissing, FileNotFoundError, FileExistsError, NotADirectoryError, PermissionError,
          ValueError, RuntimeError, OSError)


def main(argv: list[str] | None = None):
    """Console entry point. With argv (tests, scripting) it runs without exiting the interpreter."""
    try:
        if argv is None:
            return app(prog_name="mihx01")
        return app(args=list(argv), prog_name="mihx01", standalone_mode=False)
    except ERRORS as exc:
        ui.fail(f"error: {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        ui.fail("interrupted")
        sys.exit(130)


if __name__ == "__main__":
    main()
