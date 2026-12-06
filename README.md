<div align="center">

<img src="docs/assets/logo.png" alt="MIHx01 crest" width="420">

# MIHx01 DF

### Turn raw evidence into findings you can prove.

A digital forensics case engine for Linux, Kali and Windows.<br>
It hashes your evidence, reads it, builds one timeline, flags what matters and writes the report.

![Python](https://img.shields.io/badge/python-3.11%2B-FF3358?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Linux%20%7C%20Kali%20%7C%20Windows-FF7A1F?style=for-the-badge)
![Tests](https://img.shields.io/badge/tests-104-3EE88A?style=for-the-badge)
![Offline](https://img.shields.io/badge/works-offline-38C3FF?style=for-the-badge)

**[Try it](#try-it-in-two-minutes)** &nbsp;•&nbsp; **[See it](#see-the-whole-case)** &nbsp;•&nbsp; **[What it finds](#what-it-finds)** &nbsp;•&nbsp; **[Commands](#everyday-commands)** &nbsp;•&nbsp; **[Full guide](docs/GUIDE.md)**

<img src="docs/assets/demo.gif" alt="The MIHx01 DF workbench: overview, findings, timeline, disk analysis and the light theme" width="900">

</div>

## Try it in two minutes

You don't need any evidence. MIHx01 DF comes with a made-up crime to solve.

```bash
git clone https://github.com/mizazhaider-ceh/DF-FRAMEWORK.git
cd DF-FRAMEWORK
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

mihx01 samples ~/mihx01-practice --case    # build the practice case
mihx01 ui ~/mihx01-practice/case           # open it
```

> **The case: Kestrel Marine.** An employee creates a hidden admin account, copies ship designs to a USB stick with a secret volume, and wipes the security log. That same night, someone breaks into the file server.
>
> The [walkthrough](docs/GUIDE.md#8-practice-case-exact-steps-and-expected-results) gives every step and the result you should see. It is all synthetic and safe to run.

<details>
<summary><b>Installing on Windows, and optional extras</b></summary>

<br>

```powershell
py -3 -m venv .venv
.venv\Scripts\activate
pip install -e .
```

Run the terminal as Administrator for disk imaging and full live collection.

| Extra | Command | Adds |
|---|---|---|
| Registry | `pip install -e '.[registry]'` | USB history from registry hives |
| Memory | `pip install -e '.[memory]'` | Volatility 3 for RAM dumps |
| YARA | `pip install yara-python` | YARA scanning |
| Sleuth Kit | `sudo apt install sleuthkit` | Deleted files, slack and file-system timelines |

`mihx01 doctor` shows what you have and what is missing.

</details>

## Why MIHx01 DF

Forensic tools are good at finding things. The hard part is proving it: which copy you examined, whether it changed, whose clock the time came from, and what else backs it up.

| | |
|---|---|
| 🔒 **The original stays untouched** | Evidence is only ever read. Each item is hashed with MD5, SHA-1 and SHA-256, and copies are proven identical. |
| ⛓️ **A log that shows tampering** | Every action joins a SHA-256 hash chain. Change or delete one entry and the seal breaks. |
| 🕐 **One clock** | Everything is stored in UTC. Time zones are stated, never guessed. |
| 🎯 **Findings count their sources** | One artifact is a lead. Three independent ones make a strong case, and the confidence rating says which you have. |
| 📋 **Every step can be repeated** | The report lists each command that ran, when it ran, and the hash of its output. |

It works alongside the Sleuth Kit, Volatility and the Zimmerman tools, and brings their results into one case.

```mermaid
flowchart LR
    A["📥 Evidence<br/>hash and copy"] --> B["🔍 Analyse<br/>disk, memory, logs, files"]
    B --> C["🕐 Timeline<br/>one UTC clock"]
    C --> D["🎯 Findings<br/>with sources"]
    D --> E["📄 Report"]
    A & B & C & D & E -.-> F[("⛓️ Chain of custody")]
    style A fill:#FF3358,stroke:#FF3358,color:#fff
    style B fill:#C2410C,stroke:#FF7A1F,color:#fff
    style C fill:#8A5A00,stroke:#FFC233,color:#fff
    style D fill:#6D28D9,stroke:#B18CFF,color:#fff
    style E fill:#0F7A3A,stroke:#3EE88A,color:#fff
    style F fill:#16181D,stroke:#38C3FF,color:#fff
```

## See the whole case

`mihx01 explore --open` turns a case into one interactive page. It works offline, and everything on it comes from your case data.

<table>
<tr>
<td width="50%"><img src="docs/assets/explorer-graph.png" alt="Findings graph"><br><b>Findings graph</b><br>How findings, evidence and indicators connect.</td>
<td width="50%"><img src="docs/assets/explorer-timeline.png" alt="Timeline"><br><b>Timeline</b><br>Every event in order. Rings mark the ones behind a finding.</td>
</tr>
<tr>
<td><img src="docs/assets/explorer-path.png" alt="Investigation path"><br><b>Investigation path</b><br>What happened, step by step.</td>
<td><img src="docs/assets/explorer-overview.png" alt="Overview"><br><b>Overview</b><br>What needs attention, and whether the evidence still matches.</td>
</tr>
</table>

There is also an **evidence map** and a **chain of custody** view.

## The workbench

`mihx01 ui` runs the whole investigation without typing commands. Every command is a form that says what it does, what it needs and what you get, and shows the exact command before it runs.

| Key | Does | Key | Does |
|---|---|---|---|
| `Ctrl+P` | Jump to any page | `Ctrl+T` | Dark or light theme |
| `Ctrl+B` | Hide or show the menu | `Ctrl+←` `Ctrl+→` | Resize the menu |
| `Ctrl+L` | Show live output | `Ctrl+O` | Switch case |

Imaging a disk, capturing RAM and collecting from a live system always ask first.

## What it finds

| Where you look | What it catches |
|---|---|
| 💽 **Disks** | Hidden volumes, deleted files, text in slack space, damaged partition tables |
| 🕵️ **Files** | Data hidden after a file's end, files inside files, steganography, disguised archives |
| 🪟 **Windows** | New accounts made admin, lateral movement, hacking tools, backdated files, wiped logs |
| 🔌 **USB** | Which stick was plugged into which PC, and when |
| 🧠 **Memory** | Fake system processes, hidden PowerShell (decoded), leaked secrets |
| 🐧 **Linux** | SSH break-ins, new users, sudo use, suspicious cron jobs |
| 🌐 **Browsers** | History, downloads and searches from Chrome, Edge, Brave and Firefox |
| ⚡ **Live systems** | Processes, connections and persistence on a running computer |
| 🎣 **Everywhere** | Your indicators, hash sets, YARA rules and custom detections, matched across all evidence |

**Not sure where to start?** Point Auto-analyse at anything. It works out what each file is and runs every check that fits:

```bash
mihx01 auto suspicious-file.png
```

<details>
<summary><b>Every capability in detail</b></summary>

<br>

| Area | Capability |
|---|---|
| **Acquisition** | Step one of every case: the original is hashed (MD5 + SHA-1 + SHA-256) while it is copied into the case, the copy is re-read and **proven identical**, and every analysis then works on the copy (or on the original with `--in-place`). **Disk imaging** (dd with hashing, bad-sector handling, verification and an acquisition log), **logical folder acquisition** with a hash/time manifest, RAM capture via WinPmem/AVML. Windows and Linux. |
| **Live response** | `mihx01 live collect` on a running Windows or Linux computer, with nothing to install: processes (command lines, parents, start times, program hashes), connections per process, DNS/ARP, persistence (Run keys, services, tasks, WMI, cron, systemd, ld.so.preload, SSH keys), accounts, shell / PowerShell history, and as admin the event logs, registry hives and Prefetch. Detects disguised system processes, temp-folder programs, fake kernel threads, reverse shells and more. |
| **Toolkit** | Written from scratch: **file carver** with structure validation, **magic decoder** for layered encodings, **timestamp decoder** (12+ formats), strings with offsets, entropy map, hex viewer, **LNK parser** (volume serial, machine name, MAC), **Recycle Bin** parser, folder hashing and comparison, folder MACB timeline. |
| **Auto-analyse** | Give it **any file or folder**: it works out what each file really is and runs every check that fits. Metadata (EXIF/GPS, GIF/PNG/JPEG comments and text chunks, PDF info and active content, Office and ZIP), **hidden and appended data, files inside files (carved and examined too)**, steganography (pixel LSBs, zsteg/steghide when installed), scripts (encoded PowerShell decoded, download-and-run, reverse shells, persistence), e-mails (headers, Reply-To tricks, attachments examined), packet captures (DNS, web hosts, conversations), databases, gzip/bzip2/xz/tar/7z, programs (packers, injection APIs), **single-byte XOR and base64 disguises**, YARA. Disk images, logs and browser history are handed to their deep module automatically. Ends with a plain-language verdict and what to do next. |
| **Disk** | Pure-Python MBR / EBR chain / GPT parser, cross-checked against `mmls`. Detects destroyed MBRs, broken EBR chains, damaged GPT (falls back to the backup header). **Scans unallocated gaps for hidden volumes** (NTFS, FAT12/16/32, exFAT, ext2/3/4) missing from the partition table, and tells real hidden volumes apart from leftovers such as NTFS backup boot sectors. Lists deleted files and NTFS alternate data streams, builds a MACB timeline with `fls`, and **extracts file slack** looking for text. |
| **Hidden data in files** | Walks JPEG / PNG / PDF / ZIP / GIF structure to its real end and reports **appended data** (e.g. a RAR after `%%EOF`), embedded archives/executables, entropy, and steganography-capable carriers. |
| **Windows** | Ingests **EZ tools CSVs** (EvtxECmd, PECmd, MFTECmd, LECmd, JLECmd, RBCmd, AppCompatCacheParser, AmcacheParser), recognized by header. Detections: account created then **made admin within seconds**, admins removed, **explicit credentials to a remote host** (RDP/runas lateral movement), log clearing, **dual-use tools confirmed across Prefetch + Amcache + ShimCache**, and **timestomping** (backdated `$SI` with whole seconds, with installer/archive clusters separated out as software installs). |
| **USB history** | Links a device to a PC from **setupapi.dev.log, SYSTEM\USBSTOR (+ install / arrival / removal times), MountedDevices, NTUSER MountPoints2**, plus raw ASCII/UTF-16 search of any file. Each source counts toward confidence. |
| **Memory** | Volatility 3 sweep (Windows/Linux) with analyzers: processes **posing as kernel threads**, **hidden / encoded PowerShell (decoded)**, **secrets in process environments**, credentials in shell history, network connections. |
| **Linux logs** | auth.log / secure / syslog (classic and RFC 3339, .gz): SSH accepted/failed/invalid user, sudo, user/group creation, password changes, cron. Handles New Year rollover. |
| **Browsers** | Chrome / Edge / Brave / Firefox history, downloads and search terms, read from a temporary copy so the evidence database is never modified. |
| **Indicators** | Literal and regex search (ASCII + UTF-16LE) over any evidence, chunked for multi-GB images and RAM dumps. Built-in patterns: IPv4, URL, email, encoded PowerShell, BTC bech32, CTF flags. **Values that appear in more than one evidence item are correlated automatically.** |
| **Hash sets** | Known-bad (flag) and known-good / NSRL (filter) from plain lists, `sha256sum` output or CSV. Also checks hashes already in the timeline (e.g. Amcache SHA-1). |
| **YARA** | Scan files, folders, carved output or whole evidence items. |
| **Rules** | Your own detections in JSON: single-event or **sequence rules** ("A then B within N seconds, same user"), no code needed. |
| **Findings graph** | How findings, evidence, events and indicators connect: a tree in the terminal, and in the **Case Explorer** a force-directed graph you can drag, zoom, search, filter by kind and severity, fit, reset and open full screen — click any node or link to see the evidence behind it. |
| **Case Explorer** | One self-contained, offline HTML page (`mihx01 explore`), dark or light, built only from the case database — nothing invented. Six views: **Overview** (KPIs, severity, an events-over-time chart, evidence integrity), **Findings graph**, **Timeline** (one lane per artifact, zoom/pan, events a finding cites are ringed by severity), **Investigation path** (findings in the order the events behind them happened), **Evidence map** (evidence → what was read from it → findings) and **Chain of custody** (every entry re-verified, drawn as a hash chain). Keyboard-driven, responsive to phone width, with a details panel, tooltips and empty-state guidance. |
| **Report** | Markdown + a self-contained HTML page (dark/light toggle, filterable timeline, a link through to the Case Explorer): evidence register with hashes and integrity status, custody status, findings ranked by severity with their sources, timeline highlights, limitations, command appendix. |

</details>

## Everyday commands

```bash
# Start a case
mihx01 case new ~/cases/2026-001 --name "USB theft" --investigator "Your name"
export MIHX01_CASE=~/cases/2026-001

# Add evidence (hashed on the way in)
mihx01 evidence add usb.dd --kind disk

# Analyse
mihx01 disk analyze EV-0001
mihx01 windows ingest ./ez-output/
mihx01 ioc search --indicator 203.0.113.50
mihx01 rules run

# Prove it and write it up
mihx01 evidence verify --all
mihx01 custody verify
mihx01 report
```

The [command reference](docs/GUIDE.md#7-command-reference) covers them all, and every command has `--help`.

<details>
<summary><b>What the output looks like</b></summary>

<br>

From the practice case:

```
$ mihx01 disk analyze EV-0001
[layout] scheme=mbr partitions=2 tables=[0]
[gaps] 1 unallocated region(s) >= 1 MiB; scanning for volume boot records
[hidden] FAT12 at sector 6144 label='VAULT' -> F-001
[mmls] agrees with the Python parser (2 vs 2)
[p1] FAT12: 7 entries, 1 deleted, 0 ADS
[p1] slack text in 1 file(s) -> slack-EV-0001-p1.json

$ mihx01 hidden scan ./files
files/hull-render.png
  ● 181 bytes after the logical end (zip, entropy 4.633)
files/invoice-0314.pdf
  ● 614 bytes after the logical end (rar, entropy 3.57)
6 file(s) checked, 2 flagged

$ mihx01 custody verify
✔ custody chain intact: 67 entries, every hash links to the previous one
```

</details>

<details>
<summary><b>Write your own detections</b></summary>

<br>

Rules are plain JSON. This one says "a new service within five minutes of an admin logon":

```json
[
  {
    "id": "service-after-admin-logon",
    "title": "Service installed shortly after an admin logon",
    "severity": "high",
    "match": {"artifact": "evtx", "action": "^EventID 4672$"},
    "then":  {"match": {"artifact": "evtx", "action": "^EventID 7045$"}, "within_seconds": 300}
  }
]
```

Run it with `mihx01 rules run my-rules.json`. Every match becomes a finding linked to its events. See [writing rules](docs/GUIDE.md#9-writing-your-own-detection-rules).

</details>

## Know its limits

- **Detections are leads, not verdicts.** The analyst decides.
- It does not crack passwords.
- ShimCache and Amcache show that a file was present. Only Prefetch counts as a run.
- E01 images need the Sleuth Kit built with libewf, plus `pyewf` for the partition parser.

**Only examine systems and data you own or have permission to investigate.**

## Under the hood

<details>
<summary><b>Architecture</b></summary>

<br>

<p align="center"><img src="docs/diagrams/architecture.svg" alt="Architecture" width="620"></p>

```
src/mihx01df/
├── core/       the case: SQLite, custody chain, hashing, UTC time
├── modules/    one per kind of evidence, plus Auto-analyse and the Case Explorer
├── rules/      built-in detections
├── tui/        the workbench, with forms generated from the CLI
├── report.py   Markdown and HTML reports
└── cli.py      the mihx01 command
```

A case is a plain folder you can inspect yourself:

```
2026-001/
├── case.db         evidence, events, findings and custody (SQLite)
├── custody.jsonl   a second copy of the custody chain
├── logs/           raw output of every tool
├── exports/        timelines and analysis results
└── reports/        your reports and the Case Explorer
```

</details>

<details>
<summary><b>Testing</b></summary>

<br>

```bash
pip install -e '.[dev]' && pytest
```

104 tests run on synthetic data, so no evidence or network is needed. They cover:

- **Integrity:** editing or deleting a custody entry is detected, and copies match their originals.
- **Detections:** every planted clue in the practice case is found, and clean files are not flagged.
- **End to end:** the real command line works through a two-machine break-in.
- **Interface:** every page opens, every command has a form, and risky actions ask first.

</details>

**Next on the list:** more Linux artifacts (wtmp, systemd), macOS, SRUM and Windows Timeline.

Want to help? Read [CONTRIBUTING.md](CONTRIBUTING.md). Changes are in the [changelog](CHANGELOG.md).

---

<div align="center">

**Built by MIHx01 (Muhammad Izaz Haider)**

*Investigate. Correlate. Prove.*

</div>
