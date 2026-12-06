"""Regenerate docs/diagrams/*.svg (hand-drawn vector diagrams, no dependencies).

    python tools/make_diagrams.py

Each diagram carries its own dark ground and explicit colours so it reads the same in light and
dark GitHub themes. Text widths assume ~0.6 em per character; keep labels short.
"""

from __future__ import annotations

import re
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "docs" / "diagrams"
BG, PANEL, EDGE, INK, DIM = "#1E2227", "#262B32", "#353B44", "#D8DEE6", "#8B95A3"
BLUE, RED, AMB, GRN = "#6CC4FF", "#E5252F", "#E8B04B", "#7BD88F"
FONT = "font-family=\"'Segoe UI',Inter,Helvetica,Arial,sans-serif\""


def _sp(s: str) -> str:
    """Runs of spaces would collapse in SVG; keep them as en spaces (two typed spaces = one en space)."""
    return re.sub(r"  +", lambda m: " " * (len(m.group()) // 2), s)


def svg(w, h, body, title, desc):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" role="img" '
            f'aria-label="{title}" {FONT}>\n<title>{title}</title><desc>{desc}</desc>\n'
            f'<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{BLUE}"/></marker>'
            f'<marker id="m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{AMB}"/></marker></defs>\n'
            f'<rect width="{w}" height="{h}" rx="14" fill="{BG}"/>\n{body}\n</svg>\n')


def txt(x, y, s, size=12, color=DIM, anchor="start", weight="400"):
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" fill="{color}" font-size="{size}" '
            f'font-weight="{weight}">{_sp(s)}</text>')


def box(x, y, w, h, title, sub="", stroke=EDGE, tsz=13.5):
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{PANEL}" stroke="{stroke}" stroke-width="1.5"/>'
    if sub:
        out += txt(x + w / 2, y + h / 2 - 2, title, tsz, INK, "middle", "600")
        out += txt(x + w / 2, y + h / 2 + 16, sub, 11, DIM, "middle")
    else:
        out += txt(x + w / 2, y + h / 2 + 5, title, tsz, INK, "middle", "600")
    return out


def arrow(x1, y1, x2, y2, label="", lx=None, ly=None, mk="a"):
    out = f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{BLUE if mk == "a" else AMB}" stroke-width="1.8" marker-end="url(#{mk})"/>'
    if label:
        out += txt(lx if lx is not None else (x1 + x2) / 2, ly if ly is not None else (y1 + y2) / 2 - 6, label, 11, DIM, "middle")
    return out


def head(title, sub):
    return txt(30, 36, title, 17, INK, weight="700") + txt(30, 58, sub, 12, DIM)


def architecture():
    b = head("How MIHx01 DF is built", "Two front ends, one engine, one case folder, one custody log.")
    b += box(40, 84, 280, 62, "mihx01  (command line)", "Typer + Rich, scriptable", BLUE)
    b += box(390, 84, 280, 62, "mihx01 ui  (workbench)", "forms generated from the CLI", BLUE)
    b += arrow(180, 146, 180, 192) + arrow(530, 146, 400, 192, "runs the same commands", 560, 176)
    b += f'<rect x="40" y="194" width="630" height="66" rx="8" fill="{PANEL}" stroke="{AMB}" stroke-width="1.5"/>'
    b += txt(60, 220, "Case engine", 14, INK, weight="700")
    b += txt(60, 243, "SQLite case.db · evidence hashes · custody chain · UTC events", 11.5)
    b += arrow(355, 260, 355, 292)
    mods = [("disk", "images · slack"), ("hidden", "appended data"), ("windows", "EZ tools CSVs"), ("usb", "setupapi · hives"),
            ("logs", "auth.log · syslog"), ("browser", "Chrome · Firefox"), ("memory", "Volatility 3"), ("hunting", "ioc · yara · hashset")]
    for i, (n, s) in enumerate(mods):
        b += box(40 + (i % 4) * 160, 294 + (i // 4) * 64, 150, 56, n, s, tsz=12.5)
    b += arrow(355, 420, 355, 452)
    for i, (n, s) in enumerate([("Timeline", "one UTC table"), ("Findings", "sources + confidence"), ("Report", "Markdown + HTML")]):
        b += box(40 + i * 215, 454, 200, 56, n, s, GRN)
    b += txt(355, 540, "Originals are only ever read. Nothing here writes to evidence.", 11.5, AMB, "middle")
    return svg(710, 562, b, "Architecture", "The CLI and the workbench both call the case engine, which feeds the analysis modules and produces timeline, findings and report.")


def workflow():
    b = head("The investigation, step by step", "The same order every time. Commands are in the guide, clicks are in the workbench.")
    steps = [("1  Open case", "mihx01 case new"), ("2  Add evidence", "hashed on intake"), ("3  Analyse", "one per artefact"),
             ("4  Hunt", "indicators, YARA"), ("5  Correlate", "rules on timeline"), ("6  Conclude", "findings + limits"),
             ("7  Report", "md + html + proof")]
    for i, (t, s) in enumerate(steps):
        x = 30 + i * 134
        b += box(x, 100, 120, 78, t, s, BLUE if i in (2, 4) else EDGE, tsz=12)
        if i < 6:
            b += arrow(x + 120, 139, x + 134, 139)
    b += f'<rect x="30" y="214" width="924" height="70" rx="8" fill="none" stroke="{AMB}" stroke-width="1.5" stroke-dasharray="6 4"/>'
    b += txt(48, 242, "Throughout: the custody log records every step. The seal stays intact only if nothing was altered.", 12.5, AMB, weight="600")
    b += txt(48, 266, "Check any time with  mihx01 custody verify  and  mihx01 evidence verify --all.", 12, DIM)
    b += txt(30, 316, "Analysis is repeatable: running a module twice adds nothing new. Findings you write yourself are never merged.", 12, DIM)
    return svg(984, 340, b, "Workflow", "Seven steps from opening a case to the report, with the custody log running through all of them.")


def custody():
    b = head("Why the custody log cannot be edited quietly", "Each entry's hash covers the previous hash. Change one entry and every later link breaks.")
    for i in range(3):
        x = 40 + i * 270
        b += f'<rect x="{x}" y="86" width="220" height="150" rx="8" fill="{PANEL}" stroke="{EDGE}" stroke-width="1.5"/>'
        b += txt(x + 14, 110, f"Entry {i + 1}", 13, INK, weight="700") + txt(x + 14, 130, "time · action · evidence · detail", 10.5)
        b += f'<rect x="{x + 14}" y="142" width="192" height="30" rx="5" fill="{BG}" stroke="{EDGE}"/>'
        b += txt(x + 24, 162, "prev_hash: " + ("start (zeros)" if i == 0 else f"entry {i}'s hash"), 10.5)
        b += f'<rect x="{x + 14}" y="182" width="192" height="42" rx="5" fill="{BG}" stroke="{AMB}"/>'
        b += txt(x + 24, 199, "entry_hash", 10.5, AMB, weight="700") + txt(x + 24, 215, "SHA-256(prev_hash + this entry)", 10, AMB)
        if i < 2:
            b += (f'<path d="M{x + 206} 203 H{x + 244} V157 H{x + 268}" fill="none" stroke="{AMB}" stroke-width="1.8" '
                  f'marker-end="url(#m)"/>')
    b += txt(40, 272, "Two copies are kept, case.db and custody.jsonl. Verify recomputes every hash and compares both.", 12)
    b += f'<rect x="40" y="292" width="770" height="44" rx="8" fill="none" stroke="{RED}" stroke-width="1.5"/>'
    b += txt(56, 319, "Edit or delete a row  →  the chain breaks at that entry  →  the seal turns red.", 12.5, INK)
    return svg(850, 358, b, "Chain of custody", "Three linked custody entries, each hash covering the previous one.")


def evidence_map():
    b = head("What to run on what", "Find your artefact on the left, run the command in the middle, read the result on the right.")
    rows = [("Disk image (dd / E01)", "mihx01 disk analyze", "hidden volumes, deleted files, slack text, MACB events"),
            ("Any file or folder", "mihx01 hidden scan", "data after the logical end, embedded archives, stego"),
            ("Windows CSVs (EZ tools)", "mihx01 windows ingest", "events + detections: accounts, tools, timestomp"),
            ("setupapi.dev.log + hives", "mihx01 usb link", "one USB device story from several sources"),
            ("auth.log / secure / syslog", "mihx01 logs ingest", "SSH, sudo, user changes, cron as events"),
            ("Chrome / Firefox database", "mihx01 browser ingest", "visits, searches and downloads as events"),
            ("Memory image", "mihx01 memory sweep", "processes, network, injection, hidden PowerShell"),
            ("Any evidence, any bytes", "mihx01 ioc search", "indicators in ASCII + UTF-16, correlated"),
            ("Files vs known hashes", "mihx01 hashset scan", "known-bad hits, known-good filtered"),
            ("Files or evidence vs YARA", "mihx01 yara scan", "rule matches with offsets"),
            ("The whole timeline", "mihx01 rules run", "your own detections, incl. two-step sequences")]
    for i, (a, c, r) in enumerate(rows):
        y = 84 + i * 40
        b += box(30, y, 220, 32, a, "", tsz=12) + arrow(250, y + 16, 280, y + 16)
        b += f'<rect x="284" y="{y}" width="200" height="32" rx="8" fill="{PANEL}" stroke="{BLUE}" stroke-width="1.5"/>'
        b += txt(384, y + 21, c, 12.5, BLUE, "middle", "700") + arrow(484, y + 16, 514, y + 16) + txt(522, y + 21, r, 12, INK)
    return svg(980, 540, b, "What to run on what", "A map from each kind of artefact to the command that analyses it and the result it produces.")


def confidence():
    b = head("How confidence is decided", "Independent artefacts agreeing is what makes a conclusion strong, not how often one is repeated.")
    cols = [("1 source", "low", DIM, ["One artefact says so.", "Treat it as a lead."]),
            ("2 sources", "medium", AMB, ["Two unrelated artefacts", "agree."]),
            ("3 or more", "high", GRN, ["Three unrelated artefacts", "agree: report as established."])]
    for i, (h, c, col, lines) in enumerate(cols):
        x = 40 + i * 290
        b += f'<rect x="{x}" y="86" width="270" height="120" rx="8" fill="{PANEL}" stroke="{col}" stroke-width="1.8"/>'
        b += txt(x + 16, 112, h, 14, INK, weight="700") + txt(x + 16, 138, "confidence: " + c, 15, col, weight="700")
        b += txt(x + 16, 164, lines[0], 11.5) + txt(x + 16, 182, lines[1], 11.5)
    for k, line in enumerate(["Example: one USB stick seen in setupapi.dev.log, the SYSTEM hive, NTUSER.DAT,",
                              "a LNK file and MountPoints2 is five independent sources: high.",
                              "The same line copied into three reports is still one source."]):
        b += txt(40, 242 + k * 20, line, 12, INK)
    b += txt(40, 322, "You can set confidence yourself when you record a finding; say why in its description.", 12)
    return svg(900, 346, b, "Confidence", "One source is low, two is medium, three or more independent sources is high.")


def workbench():
    b = head("The workbench at a glance", "Open it with  mihx01 ui  or  mihx01 ui /path/to/case.")
    b += f'<rect x="30" y="78" width="800" height="360" rx="10" fill="{PANEL}" stroke="{EDGE}" stroke-width="1.5"/>'
    b += f'<rect x="30" y="78" width="800" height="26" rx="10" fill="{AMB}"/><rect x="30" y="92" width="800" height="12" fill="{AMB}"/>'
    b += txt(44, 96, "sealed   Kestrel Marine insider        custody intact, 62 entries        5 evidence items", 11.5, BG, weight="700")
    b += f'<rect x="30" y="104" width="170" height="334" fill="#232830"/>'
    items = [("Case", 1, INK), ("Overview", 0, DIM), ("Evidence", 0, DIM), ("Chain of custody", 0, DIM), ("Analyse", 1, INK),
             ("Disk image", 0, BLUE), ("Hidden data", 0, DIM), ("Windows artifacts", 0, DIM), ("Reason", 1, INK),
             ("Findings", 0, DIM), ("Timeline", 0, DIM), ("Report", 0, DIM)]
    for i, (t, grp, c) in enumerate(items):
        b += txt(44 if grp else 56, 130 + i * 22, t, 12, c, weight="700" if grp else "400")
    b += f'<rect x="222" y="118" width="3" height="16" fill="{RED}"/>' + txt(232, 131, "Disk image", 14, INK, weight="700")
    b += f'<rect x="222" y="148" width="580" height="22" rx="3" fill="{BG}" stroke="{EDGE}"/>' + txt(232, 163, "Evidence    EV-0001  usb-stick.dd (disk)", 11.5, INK)
    b += f'<rect x="222" y="182" width="580" height="22" rx="3" fill="{BG}" stroke="{EDGE}"/>' + txt(232, 197, "Sector size    512", 11.5, INK)
    b += f'<rect x="222" y="224" width="580" height="24" rx="3" fill="{BG}" stroke="{BLUE}"/>' + txt(232, 241, "$ mihx01 disk analyze EV-0001", 12, BLUE)
    b += f'<rect x="222" y="262" width="130" height="30" rx="5" fill="{BLUE}"/>' + txt(287, 282, "Analyse image", 12, BG, "middle", "700")
    b += f'<rect x="364" y="262" width="130" height="30" rx="5" fill="{EDGE}"/>' + txt(429, 282, "Copy command", 12, INK, "middle", "700")
    b += f'<rect x="30" y="332" width="800" height="106" fill="#20252b"/>'
    b += txt(44, 354, "Done    Disk image    3.1 s", 12, GRN, weight="700") + txt(44, 376, "[hidden] FAT12 at sector 6144 label='VAULT' -> F-001", 11.5, INK)
    b += txt(44, 396, "3 new finding(s)", 11.5)
    notes = [(98, "1  Custody seal", "amber = intact, red = broken", AMB), (190, "2  Navigation", "grouped by what you are doing", INK),
             (262, "3  Form", "every option of the command", BLUE), (306, "4  Command preview", "exactly what will run", BLUE),
             (372, "5  Activity drawer", "live output (Ctrl+L)", GRN)]
    for y, h, s, c in notes:
        b += txt(850, y, h, 12, c, weight="700") + txt(850, y + 17, s, 11)
    b += txt(30, 466, "Ctrl+P  jump to any page      Ctrl+O  switch case      Ctrl+R  refresh      Ctrl+Q  quit", 12)
    return svg(1110, 490, b, "Workbench layout", "Seal bar on top, navigation on the left, a generated form with a command preview, and an activity drawer at the bottom.")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in (("architecture", architecture), ("workflow", workflow), ("custody", custody),
                     ("evidence-map", evidence_map), ("confidence", confidence), ("workbench", workbench)):
        (OUT / f"{name}.svg").write_text(fn(), encoding="utf-8")
    print("wrote", sorted(p.name for p in OUT.iterdir()))
