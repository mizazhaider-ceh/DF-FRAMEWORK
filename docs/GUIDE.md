<div align="center">

<img src="assets/logo.png" alt="MIHx01" width="420">

# MIHx01 DF: the complete guide

Built by **MIHx01 (Muhammad Izaz Haider)**

</div>

This guide takes you from installation to a finished, defensible report. It explains
what every command does, what it needs, what it finds and how far you can trust it. It
also walks through a complete practice case you can generate on your own machine.

**Contents**

1. [What MIHx01 DF is](#1-what-mihx01-df-is)
2. [Install](#2-install)
3. [Core ideas](#3-core-ideas): case, evidence, custody, timeline, findings
4. [How it is built](#4-how-it-is-built)
5. [The investigation workflow](#5-the-investigation-workflow)
6. [The workbench (`mihx01 ui`)](#6-the-workbench-mihx01-ui)
7. [Command reference](#7-command-reference)
8. [Practice case: exact steps and expected results](#8-practice-case-exact-steps-and-expected-results)
9. [Writing your own detection rules](#9-writing-your-own-detection-rules)
10. [Timeline exports and the report](#10-timeline-exports-and-the-report)
11. [Forensic soundness: what the tool guarantees and what it does not](#11-forensic-soundness)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. What MIHx01 DF is

A case engine for digital forensics. You register evidence, run analyses over it, and
the tool keeps everything in one case folder:

- the evidence register, with hashes taken on intake,
- every event from every artefact on a single UTC timeline,
- findings, each linked to the artefacts that support it,
- a hash-chained chain of custody that shows if anything was changed afterwards.

It does the analysis itself where that can be done reliably in Python (partition tables,
hidden volumes, appended data, Windows artefact CSVs, setupapi, Linux logs, browser
databases, indicators, hash sets). For deeper work it drives the standard tools: the
Sleuth Kit for file systems, Volatility 3 for memory and YARA for rules.

You can use it two ways, with the same results:

- **`mihx01`** on the command line, scriptable and reproducible.
- **`mihx01 ui`**, a full-screen workbench where every command is a form.

---

## 2. Install

**Linux (Kali, Ubuntu, Debian) or WSL** is recommended, because the Sleuth Kit and
Volatility are easiest there.

```bash
sudo apt install python3-venv sleuthkit          # sleuthkit: file systems, deleted files, slack
git clone <this repository> ~/DF-FRAMEWORK-MIHX01
cd ~/DF-FRAMEWORK-MIHX01
python3 -m venv .venv && . .venv/bin/activate
pip install -e .                                  # CLI + workbench (typer, rich, textual, pillow, textual-image)
pip install -e ".[registry]"                      # optional: SYSTEM / NTUSER hives for USB linkage
pip install yara-python                           # optional: YARA scanning
pip install volatility3                           # optional: memory analysis
mihx01 doctor                                       # shows what is available
```

**Windows 10/11** runs everything except what needs the Sleuth Kit or Volatility (deep file-system
work and memory analysis), and adds live response and disk imaging of Windows machines:

```powershell
py -3 -m venv .venv; .venv\Scripts\activate
pip install -e .                                  # also installs tzdata (Windows has no time-zone database)
mihx01 doctor
```

Open the terminal *as Administrator* for `mihx01 acquire image` of a physical disk and for the full
`mihx01 live collect` (event logs, registry hives, Prefetch). The whole test suite passes on both systems.

`mihx01 doctor` lists every external tool and optional Python package, with a tick if it is
found and the install hint if not. Nothing is required except Python 3.11+; each module
says clearly what it skipped and why.

---

## 3. Core ideas

### The case folder

```
my-case/
├── case.db          SQLite: evidence, hashes, events, findings, custody, commands
├── custody.jsonl    second copy of the custody chain (append-only)
├── exports/         JSON details of each analysis, timeline exports
├── reports/         report-<date>.md and report-<date>.html
├── evidence/        verified working copies (EV-0001/…), images, acquired folders, live collections
```

Every command needs to know the case. In order of priority, it uses `-C PATH`, then
`$MIHX01_CASE`, then the current directory.

```bash
export MIHX01_CASE=~/cases/2026-014     # set once per terminal, then just run commands
```

### Evidence is only ever read

`mihx01 evidence add` hashes the original (SHA-256, SHA-1 and MD5) while copying it into the
case, re-reads the copy and proves it identical; from then on every analysis reads the verified
copy and the original is never touched again. `--in-place` works on the original instead (for
evidence too big to copy). If you have hashes from the acquisition, pass them with `--expect md5:…`
(or sha1, sha256); a mismatch refuses intake. At any time, `mihx01 evidence verify --all` re-hashes
the working copies, and `--original` the originals, against the intake hashes.

### The chain of custody

Every action (case created, evidence added, analysis run, finding recorded, report
generated) becomes one custody entry. Each entry's hash includes the previous entry's
hash, so the entries form a chain.

<p align="center"><img src="diagrams/custody.svg" alt="Custody chain: each entry hash covers the previous one" width="760"></p>

`mihx01 custody verify` recomputes every hash and compares `case.db` with
`custody.jsonl`. If one row was edited or deleted, it names the entry where the chain
breaks. The workbench shows the same check as the seal bar across the top: amber when
intact, red when broken.

### One timeline, always UTC

Every module converts its timestamps to UTC before storing them, using the time zone
you gave the evidence (`--tz`, e.g. `Europe/Brussels`). Classic syslog lines have no
year, so `mihx01 logs ingest --year` supplies it, and the year rollover is handled.
Running the same analysis twice adds nothing: each event has a content key, so
duplicates are skipped.

### Findings and confidence

A finding is a conclusion with links to the artefacts behind it. Automated findings
come from modules and rules. You add your own with `mihx01 finding add`. The number of
**independent** sources sets the suggested confidence:

<p align="center"><img src="diagrams/confidence.svg" alt="1 source low, 2 medium, 3 or more high" width="780"></p>

### Limitations

`mihx01 limitation add "..."` records what you could not examine or prove: an encrypted
volume, a missing hive, a log that was cleared. Limitations go in the report, because a
report that hides its gaps is not defensible.

---

## 4. How it is built

<p align="center"><img src="diagrams/architecture.svg" alt="Architecture: two front ends, one case engine, analysis modules, outputs" width="640"></p>

- **`cli.py`** defines every command (Typer). The workbench reads the same definitions
  and builds a form for each one, so the two never drift apart.
- **`core/`** is the case engine: database, hashing, custody, the runner that records
  every external command with its exit code and output hash.
- **`modules/`** are the analyses. They return data and never print or touch the
  terminal, which is why they are easy to test.
- **`ui.py`** is the CLI's look (Rich); **`tui/`** is the workbench (Textual).

---

## 5. The investigation workflow

<p align="center"><img src="diagrams/workflow.svg" alt="Seven steps from open case to report" width="900"></p>

```bash
# 1  open a case
mihx01 case new ~/cases/2026-014 --name "2026-014 USB theft" --investigator "Your Name"
export MIHX01_CASE=~/cases/2026-014

# 2  acquire: hash, copy, prove the copy identical, work on the copy
mihx01 acquire image /dev/sdb                      # a disk (as root), or:
mihx01 evidence add /evidence/usb.dd --kind disk --expect md5:5d41402abc4b2a76b9719d911017c592
mihx01 evidence add /evidence/SYSTEM /evidence/NTUSER.DAT --kind registry --tz Europe/Brussels

# 3  analyse, one module per artefact (see the map in section 7)
mihx01 disk analyze EV-0001
mihx01 windows ingest /evidence/ez-output/

# 4  hunt across everything
mihx01 ioc search --indicator 203.0.113.50 --builtin ipv4,url

# 5  correlate over the whole timeline
mihx01 rules run

# 6  conclude
mihx01 finding add "Stick KSTN26031400F1 used on the suspect PC" --severity high --confidence high \
    --description "setupapi, SYSTEM, NTUSER and LNK agree" --link finding:F-005
mihx01 limitation add "BitLocker volume on p3 not examined (no recovery key)"

# 7  report
mihx01 custody verify && mihx01 evidence verify --all
mihx01 report
```

---

## 6. The workbench (`mihx01 ui`)

Every page with pictures and examples: [WORKBENCH.md](WORKBENCH.md).

```bash
mihx01 ui                     # pick a recent case, open one, or create one
mihx01 ui ~/cases/2026-014    # open a case directly
```

<p align="center"><img src="diagrams/workbench.svg" alt="Workbench layout with seal, navigation, form, command preview and activity drawer" width="900"></p>

| Page | What you do there |
|---|---|
| **Overview** | **Start here** (four steps for beginners), counts, findings by severity, what needs attention, and a suggested next step |
| **Auto-analyse** | Pick any file or folder and press *Analyse now*; the verdict streams into the activity panel and is saved to the case |
| **Evidence** | The register with an integrity column; verify one or all; add evidence with expected hashes, time zone and working copy |
| **Chain of custody** | The latest entries and a verify button |
| **Analyse pages** | One form per command, with every option. Required fields are marked; choices are drop-downs; evidence is picked from the case; files come from the built-in browser (Home, `/mnt`, `/media`, `/tmp`, `/`) |
| **Findings graph** | Evidence with the findings that rest on it; *Open interactive graph* opens the Case Explorer in your browser, and buttons go straight to the investigation path and the evidence map |
| **Findings** | Filter by severity or text; select a finding to see its description and every supporting source; record your own |
| **Timeline** | Filter by text and time range, or pivot ± N minutes around a moment; a density strip shows when events cluster; *Visual* opens the Explorer timeline; export |
| **Detection rules, Limitations, Report, Tool check** | Run rules, record limits, build and open the report, check tools |

The menu on the left is colour-coded by group. Drag the bar beside it to make it wider or narrower,
double-click the bar to reset it, or press **Ctrl+B** to hide it; the width is remembered.

Press **Ctrl+T** to switch between the dark and light theme; the choice is remembered, and anything you
have typed into a form is kept. Wait for a running task to finish before you switch. Anything that
touches a live system or a whole device — *Image a disk*, *Capture RAM*, *Live system* — asks first,
in a dialog that spells out what will happen and defaults to *Cancel*.

Every form starts with three cards (*What it does*, *What you need*, *What you get*), then the fields
you must fill in (crimson rail), then options you can leave alone. Switches show **ON/OFF**.
Every form shows the exact command it will run, with **Copy command**. A workbench
session is therefore as reproducible as a shell script, and it writes to the same
custody log.

| Key | Action |
|---|---|
| `Ctrl+P` | Command palette: type part of a page name to jump there |
| `Ctrl+L` | Show or hide the activity panel (live output, progress bar while hashing) |
| `↑↓` `PgUp/PgDn` `Home/End` | Scroll the activity panel (it takes focus when a run starts) |
| `F11` | Activity panel full screen (again to restore) |
| `Esc` | Close the activity panel (from full screen: back to normal size first); `Ctrl+L` reopens it. A running job keeps running |
| `Ctrl+T` | Dark or light theme |
| `Ctrl+B` | Hide or show the menu |
| `Ctrl+←` / `Ctrl+→` | Make the menu narrower or wider |
| `Ctrl+O` | Switch case |
| `Ctrl+R` | Refresh the current page |
| `Ctrl+Q` | Quit |
| `Tab` / `Shift+Tab` | Move between fields; the mouse works too |

The workbench runs in any terminal, including over SSH. The crest is drawn as a real image in
terminals with Sixel or Kitty graphics (Windows Terminal 1.22+, WezTerm, Kitty, iTerm2, foot,
recent Konsole); other terminals get a coloured half-block version. `MIHX01_NO_LOGO=1` hides it.

---

## 7. Command reference

<p align="center"><img src="diagrams/evidence-map.svg" alt="Which command to run on which artefact" width="920"></p>

Every command accepts `-C PATH` and `-h` for its own help.

### Step one: acquire (hash, copy, work on the copy)

Every case starts here. Nothing is analysed until it is fingerprinted.

**`mihx01 evidence add PATH... --kind K [--in-place] [--copy-to DIR] [--expect algo:hash]... [--tz] [--label] [--notes]`**
By default the original is read **once**: it is hashed (MD5, SHA-1, SHA-256) while being copied into
`<case>/evidence/<EV-id>/`. The copy is then re-read and its hashes compared. Only a copy proven identical
becomes the working copy, and every analysis from then on reads the copy. The copy is set read-only and
keeps the original's times. Before copying, free space is checked.

- `--in-place` skips the copy: the original is hashed and analysed where it is (read-only). Use it for
  evidence too large to copy, or already on write-protected media.
- `--copy-to DIR` puts the working copy on another drive instead of the case folder.
- `--expect md5:…` checks the hash you received with the evidence; a mismatch refuses intake and
  removes the partial copy.
- `mihx01 evidence list` shows, per item, whether the case **works on** a *verified copy* or the *original*.
- `mihx01 evidence verify --all` re-hashes the working copies; `--original` re-hashes the originals (when
  they are still reachable) to prove they were never changed either.

**`mihx01 acquire devices`**: the disks this computer sees (Linux `/sys/block`, Windows `Get-Disk`).

**`mihx01 acquire image SOURCE [--out FILE] [--kind disk] [--label] [--tz] [--notes]`**
A raw (dd) image of a disk (`/dev/sdb`, `\\.\PhysicalDrive1`), partition or file. One read of the source
with MD5 + SHA-1 + SHA-256 computed while writing; unreadable sectors are zero-filled and listed; the image
is re-read and must match. `<image>.log` records the examiner, host, times, bad sectors and both sets of
hashes. Inside a case the image is registered with the source hash as its *expected* hash.
Needs Administrator / root for physical disks; use a hardware write blocker for disks taken out of a machine.

**`mihx01 acquire folder SOURCE [--out FILE] [--label] [--tz]`**
Logical acquisition of a folder (a user profile, a mounted USB stick, a share) into a ZIP container
(stored, not compressed, so bytes stay identical) plus `<name>.manifest.csv` with every file's MD5, SHA-1,
SHA-256 and original modified / accessed / changed (created on Windows) / born times. Every entry is read
back from the container and checked. Files that cannot be read are listed, not silently skipped.

**`mihx01 acquire memory [--out FILE]`**: captures RAM with WinPmem (Windows) or AVML (Linux) when present.

### Live response: a running computer

**`mihx01 live collect [--out DIR] [--no-save]`**
Runs on Windows and Linux, standard library only (nothing is installed on the machine). In order of
volatility it collects:

| | Windows | Linux |
|---|---|---|
| System | OS, boot and install time, time zone, logged-on users | OS, kernel, boot time, `who` |
| Processes | PID, parent, command line, start time, program path and SHA-256 (CIM; `tasklist` fallback) | the same from `/proc`, plus deleted-from-disk programs |
| Network | TCP/UDP with owning process (`Get-NetTCPConnection`; `netstat` fallback), DNS cache, ARP, routes, shares | `/proc/net` mapped to processes, ARP, routes, mounts, kernel modules |
| Persistence | Run/RunOnce/Winlogon keys, services, scheduled tasks, WMI event consumers, startup folders | cron, systemd units, rc.local, ld.so.preload, shell start-up files, SSH authorized keys |
| Accounts | local users, Administrators members | `/etc/passwd`, sudo/wheel, `last` logons |
| History | PowerShell PSReadLine history of every user | bash/zsh/python history of every user |
| Files (as admin/root) | registry hives (SYSTEM, SOFTWARE, SAM, SECURITY), event logs (Security, System, PowerShell, Sysmon, RDP, Defender…), Prefetch, Recycle Bin | auth/secure/syslog, wtmp/btmp, passwd/group/sudoers, crontabs, hosts |

The output is one folder per run (`<host>-<UTC time>/`) with a JSON file per artifact, `collection-log.txt`
(every command, exit code, duration), `detections.json` and `MANIFEST.csv` (SHA-256 of every file), zipped.
Detections: system process names in the wrong folder or with the wrong parent, more than one lsass,
programs running from temp/public folders or deleted from disk, fake kernel threads, encoded or downloading
command lines, shells with a live network connection, persistence from temp folders, ld.so.preload, extra
UID 0 accounts, suspicious history. In a case, the ZIP becomes evidence, process starts / logons / boot go
into the timeline, and each detection becomes a finding. **Write to external media** when the computer is
the suspect machine, and run as Administrator / root for the full collection.

### Start here: Auto-analyse

**`mihx01 auto PATH... [--no-save] [--out DIR] [--yara RULES]`**
Give it any file or folder. For each file it identifies the real type from the bytes (and flags a name
that lies), hashes it, and runs every check that fits:

| It sees | It does |
|---|---|
| Pictures (JPEG, PNG, GIF, BMP, TIFF, WebP) | EXIF incl. GPS (with a map link), comments, text chunks, unknown chunks, appended data, pixel-LSB messages; `zsteg` / `steghide` (empty passphrase) when installed |
| Documents (PDF, Office, OLE) | author/creator/dates, JavaScript, auto-actions, launch commands, attached files, macros (`olevba` when installed) |
| Archives (ZIP, gzip, bzip2, xz, tar; 7z/rar/cab with `7z`) | lists, comments, encrypted entries, path traversal; unpacks and examines every member |
| E-mail (`.eml`) | headers and hops, Reply-To mismatch, every attachment examined |
| Scripts and text | encoded PowerShell (decoded), download-and-run, reverse shells, defence tampering, persistence; whole-file base64 decoded |
| Programs (PE, ELF, Mach-O) | packed sections, injection / keylogging / download / credential APIs |
| Network captures (pcap; pcapng with `tshark`) | packets, conversations, DNS names, web hosts |
| Databases (SQLite) | browser history recognised and summarised; other apps' tables and row counts |
| Unknown data | single-byte XOR brute force (all 255 keys), encrypted-looking data |
| Disk images, memory images, logs, browser history | handed to the deep module (disk analysis, timeline ingest) when saved to a case |

Anything carved or unpacked is examined the same way, up to three levels deep. Every carved file is
written to the output folder with its offset in the name (`party.0x98.zip`), so each result can be
reproduced by hand with `dd skip=<offset>`. Each run ends with a **verdict**: what was found, worst first,
why it matters, and what to do next.

Inside a case (the default when you use `-C` or the workbench) the file is registered as evidence of the
right kind, findings are recorded with links to the evidence and to carved files, logs and browser history
go into the timeline, the detection rules run, and a disk image gets the full disk analysis. `--no-save`
only looks. Outside a case nothing is recorded and the results go to `./mihx01-auto`.

```bash
mihx01 auto ~/mihx01-practice/auto                         # no case: just look
mihx01 -C ~/cases/2026-014 auto ~/evidence/party.gif     # in a case: look and record
```

### Case and evidence

| Command | What it does |
|---|---|
| `mihx01 case new PATH --name N --investigator I [--description D]` | Create a case folder |
| `mihx01 case info` | Dashboard: evidence, findings by severity, custody state |
| `mihx01 evidence add PATH... --kind K [--label] [--expect algo:hash]... [--tz] [--copy-to DIR] [--notes]` | Register and hash evidence. Kinds: disk, memory, registry, logs, browser, file, mobile, network, other |
| `mihx01 evidence list` | The register |
| `mihx01 evidence verify [IDS...] [--all]` | Re-hash and compare with intake |
| `mihx01 custody verify` | Recompute the custody chain |

### Analysis

**`mihx01 disk analyze EV [--sector-size 512] [--no-gap-scan] [--max-gap-scan-mb N] [--no-slack] [--no-timeline]`**
Raw (dd) or E01 images. Parses MBR (with EBR chains) and GPT in Python, then
cross-checks with `mmls`. Scans every unallocated gap of 1 MiB or more for boot
records of NTFS, exFAT, FAT12/16/32 and ext2/3/4. A complete volume that no partition
entry points to is a **hidden volume** (high). A boot record that claims more space than
the disk has is a **remnant** of an earlier file system (low). NTFS backup boot sectors
are recognised as such. With the Sleuth Kit it then lists every file system, reports
deleted files and NTFS alternate data streams, extracts **file slack** and flags
readable text in it, and adds the MACB timeline.

**`mihx01 hidden scan PATH... [--carriers]`**
Walks the structure of JPEG, PNG, GIF, PDF and ZIP (which includes Office documents) to
find the logical end, then reports what comes after it (with type and entropy). Embedded
signatures inside the carrier are reported but not flagged, because thumbnails inside
JPEGs are normal. Archives or executables, or anything after the logical end, are
flagged. Zero padding is ignored. `--carriers` also lists files that can carry
steganography.

**`mihx01 windows ingest PATH... [--evidence EV] [--no-detect] [--all-mft]`**
Takes CSV output from Eric Zimmerman's tools and recognises each file by its header:
EvtxECmd, PECmd (both outputs), MFTECmd, LECmd, JLECmd, RBCmd, AppCompatCacheParser
and AmcacheParser. Detections:

| Detection | Severity | Logic |
|---|---|---|
| Account created then made administrator | critical | 4720 followed by 4732 to S-1-5-32-544 within a minute, by a non-system account |
| Administrator removed | high | 4733 from Administrators |
| Explicit credentials to a remote server | high | 4648 to a non-local target |
| Security log cleared | critical | 1102 / 104 |
| Dual-use tool | medium to high | nmap, mimikatz, psexec, rclone, … across Prefetch, Amcache and ShimCache; three artefacts means high confidence |
| Timestomping | high | isolated files with $SI earlier than $FN and whole-second $SI; folders where many files share it are reported as installs instead |

MFT entries under Windows and Program Files are skipped unless you pass `--all-mft`.

**`mihx01 usb link [--setupapi F] [--system F] [--ntuser F]... [--tz] [--serial S] [--search F]...`**
Builds one story per USB device: first install from setupapi.dev.log (in the PC's local
time, converted to UTC), USBSTOR and MountedDevices from SYSTEM, MountPoints2 from each
NTUSER.DAT, and mentions of the serial in any extra file (ASCII and UTF-16). Each source
counts toward confidence. Hives need `pip install -e ".[registry]"`.

**`mihx01 logs ingest PATH... [--year Y] [--tz] [--evidence EV] [--all]`**
auth.log, secure and syslog (plain or .gz), classic and RFC 3339 formats. Recognises
SSH accepted, failed and invalid user; sudo; user and group changes; password changes;
sessions; cron. `--all` keeps unrecognised lines too.

**`mihx01 browser ingest PATH... [--evidence EV]`**
Chromium History (Chrome, Edge, Brave) and Firefox places.sqlite: visits with
transition type, downloads and search terms. The database is opened read-only from a
temporary copy, so a browser lock or WAL file does not matter.

**`mihx01 memory sweep EV --os windows|linux [--symbols DIR] [--port N]... [--plugins P,...]`**
Runs a set of Volatility 3 plugins and keeps their JSON in `exports/`. Analysers flag
kernel-thread masquerading on Linux, encoded or hidden PowerShell (decoded for you),
secrets in environment variables, credentials in shell history, and connections on the
ports you name. Needs `vol` on the PATH; Linux images need an ISF symbol file.

### Hunting

**`mihx01 ioc search [--indicator V]... [--regex R]... [--builtin LIST] [--indicator-file F] [--evidence EV]... [--max-hits] [--max-mb] [--show]`**
Streams every evidence item (or the ones you pick) in chunks, so even multi-GB images
work. Finds literals and regexes in ASCII and UTF-16LE, correctly across chunk
boundaries. Built-ins: `ipv4`, `url`, `email`, `ps-encoded`, `ctf-flag`, `btc-bech32`.
An indicator found in two or more evidence items becomes a correlation finding.

**`mihx01 hashset scan [PATHS...] --bad F... [--good F...]`**
Hash sets as plain lists, `sha256sum` output or CSV (NSRL RDS, MalwareBazaar). Known-good
files are filtered out; known-bad files are flagged. Hashes already in the timeline (for
example Amcache SHA-1) are checked too.

**`mihx01 yara scan --rules F|DIR [PATHS...] [--evidence EV]...`**
Needs `yara-python`. Scans files, folders or whole evidence items.

### Reasoning and reporting

| Command | What it does |
|---|---|
| `mihx01 rules run [FILES...]` | Run detection rules over the timeline (built-in set if no files) |
| `mihx01 timeline show [--start] [--end] [--contains] [--around T --minutes M] [--limit]` | Show events; `--around` pivots on a moment |
| `mihx01 timeline summary` | Events per artefact and the time span |
| `mihx01 timeline export [--format csv\|jsonl\|timesketch\|l2t] [--out] [filters]` | Export for other tools |
| `mihx01 finding add TITLE --severity S --confidence C [--description] [--link kind:ref]...` | Record a conclusion |
| `mihx01 finding list [--min S] [--origin O]` / `finding show F-001` | Review findings |
| `mihx01 limitation add TEXT` / `limitation list` | Record limits of the work |
| `mihx01 note LABEL [--command C] [--note N]` | Log a step done outside the tool |
| `mihx01 report [--format md,html]` | Build the report (the HTML links through to the Case Explorer) |
| `mihx01 graph [--open]` | Findings graph (writes the Case Explorer's graph view) |
| `mihx01 explore [--view V] [--open]` | Build the Case Explorer: one offline page with all six views |

**`mihx01 graph [--open]`**
The findings graph. Prints each evidence item with the findings that rest on it (worst first), and writes
`reports/findings-graph.html` — the Case Explorer opened on its graph view (see below). `--open` opens it in
your browser (on WSL, the Windows default browser).

**`mihx01 explore [--view overview|graph|timeline|path|map|custody] [--open]`**
The **Case Explorer**: one self-contained HTML page (`reports/explorer.html`) that works entirely offline and
is built only from the case database — every number, node, event time and custody verdict comes from a real
row, nothing is invented. A dark/light toggle (remembered in your browser), a details panel, search, filters,
zoom / pan / fit / reset / full screen, keyboard shortcuts (`/` search, `1`–`6` views, `f` fit, `0` reset,
`t` theme, `?` help), and empty-state guidance when a case has nothing yet. The six views:

- **Overview** — counts, findings by severity, an events-over-time chart, the integrity of each evidence item, limitations.
- **Findings graph** — a force-directed graph of findings and the evidence, timeline events, indicators and files that support them. Drag, scroll to zoom, search, filter by kind and by severity, fit, reset, full screen; click any node or link to see what it means and what backs it.
- **Timeline** — one lane per artifact on a single UTC clock, drag to pan, scroll to zoom, a density overview; events a finding cites are ringed in the finding's severity colour. Far-off events are set aside with a *show all time* button so the busy window stays readable.
- **Investigation path** — each finding placed at the time of the earliest event that supports it, top to bottom: the order things happened, not the order they were analysed. Findings with no timed event are listed apart, never given a made-up time.
- **Evidence map** — from each evidence item, through what was read from it (an artifact type or an analysis), to the findings it supports. Hover to trace a path.
- **Chain of custody** — every action as a hash chain, each entry re-verified when the page is built; a broken link is shown in red.

### Toolkit

Standalone tools, written from scratch, that work on any file or on case evidence (`--evidence EV-…`).

| Command | What it does |
|---|---|
| `mihx01 tools carve SRC [--type png --type zip…] [--nested] [--out DIR]` | File carver: JPEG, PNG, GIF, PDF, ZIP (and DOCX/XLSX/JAR/APK), 7z, SQLite, PE (EXE/DLL), ELF, BMP, WAV/AVI/WebP. Each hit is walked to its real end; broken hits are dropped. Files are named by offset. |
| `mihx01 tools decode TEXT \| --file F [--save OUT]` | Magic decoder: base64/32/85, hex, binary, decimal, URL, HTML entities, ROT13/47, reverse, UTF-16, gzip/zlib/bzip2/xz, single-byte XOR, in any order and depth. Shows each step. |
| `mihx01 tools time VALUE [--tz ZONE] [--all]` | A number as every timestamp format (Unix s/ms/µs/ns, FILETIME also as LE hex bytes, Chrome/WebKit, Mac/Cocoa, HFS+, Excel, FAT/DOS, GPS, snowflakes, UUID v1); a date as every encoding. |
| `mihx01 tools strings SRC [--min 6] [--only url…] [--grep RX] [--csv OUT]` | ASCII + UTF-16LE strings with offsets, tagged url / ip / email / path / flag / base64. |
| `mihx01 tools entropy SRC [--block N]` | Entropy colour bar and regions: empty, text, code, compressed, encrypted. |
| `mihx01 tools hex SRC [--offset 0x1000] [--length N] [--find TEXT \| hex:FFD8]` | Coloured hex view with search. |
| `mihx01 tools lnk PATH... [--save]` | Windows shortcuts: target, arguments, times, size, drive type, volume serial and label, network share, and the NetBIOS name and MAC of the machine that made the link. |
| `mihx01 tools recyclebin PATH [--save]` | `$I` files (Vista to 11): original path, size, deletion time. |
| `mihx01 tools hashdir DIR [--compare DIR2] [--algo sha256] [--csv OUT]` | Hash every file (a hash list for `mihx01 hashset`), or compare two folders: changed, added, removed, moved. |
| `mihx01 tools fstimeline DIR [--csv OUT] [--save]` | MACB timeline of a folder in UTC (use a read-only mount). |

`--save` adds the results to the case timeline. Every toolkit page in the workbench is under **Toolkit**.

### Utilities

| Command | What it does |
|---|---|
| `mihx01 samples DIR [--case] [--force]` | Generate the practice evidence (section 8) |
| `mihx01 doctor` | Check tools and optional packages |
| `mihx01 ui [PATH]` | Open the workbench |

---

## 8. Practice case: exact steps and expected results

`mihx01 samples` writes a small, fully synthetic incident with something planted for every
module. Everything is fictional and safe: IP addresses are from the documentation ranges
(RFC 5737), domains end in `.example`, and the "dropper" only looks like a program. The
files are the same every time, so the results below always hold.

**The story.** On 14 March 2026 an employee, `jdoe`, on workstation KM-WS042 creates a
hidden admin account, downloads an "updater" that is really a dropper, scans the network,
copies hull designs to a Kingston USB stick that has a hidden volume, and clears the
Security log. The same night someone brute-forces SSH on the Linux file server
KM-FILESRV01 and installs a backdoor account.

### Step 0. Generate the kit and the case

```bash
mihx01 samples ~/mihx01-practice --case
export MIHX01_CASE=~/mihx01-practice/case
P=~/mihx01-practice
mihx01 evidence list
```

Expected: five evidence items, already hashed.

| Id | Kind | File |
|---|---|---|
| EV-0001 | disk | `disk/usb-stick.dd` (8 MiB) |
| EV-0002 | memory | `memory/km-ws042.mem` (2 MiB) |
| EV-0003 | registry | `usb/setupapi.dev.log` (time zone Europe/Brussels) |
| EV-0004 | logs | `linux/auth.log` |
| EV-0005 | browser | `browser/chrome/History` |

*In the workbench:* `mihx01 ui ~/mihx01-practice/case`, then open **Evidence**.

### Step 1. The USB stick image

```bash
mihx01 disk analyze EV-0001
```

Expected:
```
[layout] scheme=mbr partitions=2 tables=[0]
[gaps] 1 unallocated region(s) >= 1 MiB; scanning for volume boot records
[hidden] FAT12 at sector 6144 label='VAULT' -> F-001
[mmls] agrees with the Python parser (2 vs 2)
[p1] FAT12: 7 entries, 1 deleted, 0 ADS
[p1] slack text in 1 file(s) -> slack-EV-0001-p1.json
```

- **F-001 high:** hidden FAT12 volume `VAULT` at sector 6144, not in the partition table.
- **F-002 medium:** one deleted file still listed in p1. `fls -d -o 2048` shows it as `_LANS.TXT`: FAT
  overwrites the first letter of a deleted name, so the original was `PLANS.TXT` (or similar).
- **F-003 high:** readable text in the slack of `README.TXT`: *vault code 4471 - meet at pier 9 …*

Check it by hand with the Sleuth Kit: `fls -o 6144 $P/disk/usb-stick.dd` lists
`EXFIL.TXT`, and `icat -o 6144 $P/disk/usb-stick.dd 4` prints it.

*In the workbench:* **Disk image**, Evidence = EV-0001, **Analyze image**.

### Step 2. Hidden data in files

```bash
mihx01 hidden scan $P/files
```

Expected: `6 file(s) checked, 2 flagged`. `hull-render.png` has a ZIP after its IEND
chunk, and `invoice-0314.pdf` has a RAR after `%%EOF`. **F-004 high.** The JPEG, the
clean PNG and the text file are not flagged; they are your controls.

### Step 3. Windows artefacts

```bash
mihx01 windows ingest $P/windows
```

Expected findings:

| Severity | Finding | Why |
|---|---|---|
| critical | New account `svc-backup` made administrator 1.2 s after creation | 4720 then 4732 |
| high | `KESTREL\jdoe` used explicit credentials (administrator) for KM-FILESRV01 | 4648 |
| critical | Security log cleared (1102) | |
| high | nmap seen in 3 execution artefacts | Prefetch, Amcache, ShimCache |
| high | rclone seen in 3 execution artefacts | |
| medium | mimikatz seen in 1 execution artefact | Prefetch only: a lead, not proof |
| high | 1 isolated file with backdated $SI | `hull-tender-q2.docx` was timestomped |

### Step 4. The USB device story

```bash
mihx01 usb link --setupapi $P/usb/setupapi.dev.log --tz Europe/Brussels \
              --search $P/usb/explorer-strings.bin --search $P/memory/km-ws042.mem
```

Expected: one device, Kingston DataTraveler 3.0, serial `KSTN26031400F1`, first installed
2026-03-14 11:08:29 local time, which is **10:08:29 UTC** (the earlier of the two
setupapi sections). The serial is also found in
the UTF-16 strings file and in the memory image, so the finding has **3 sources (high
confidence)**.

### Step 5. Linux logs and browsers

```bash
mihx01 logs ingest $P/linux/auth.log --year 2026 --evidence EV-0004
mihx01 browser ingest $P/browser/chrome/History $P/browser/firefox/places.sqlite --evidence EV-0005
```

Expected: 12 auth events (6 failed SSH logins from 203.0.113.50, then an accepted one,
the new user `sysupd`, sudo group, a tar of `/srv/designs`, a cron beacon). Chrome gives 7
events and 1 download, Firefox 1 event, including the search *how to bypass usb block*, and the download of
`updater.exe` from `update-check.example`.

### Step 6. Hunt across all evidence

```bash
mihx01 ioc search --indicator-file $P/hunting/indicators.txt --builtin ps-encoded,ctf-flag
```

Expected: hits in every evidence item, and four correlation findings:

| Indicator | Found in |
|---|---|
| `FLAG-31337` | the USB image (hidden volume and slack) and memory |
| `203.0.113.50` | USB image, memory, auth.log |
| `update-check.example` | USB image, memory, Chrome |
| `KSTN26031400F1` | memory, setupapi |

The memory hit for `ps-encoded` is the hidden PowerShell download cradle.

```bash
mihx01 hashset scan $P/files --bad $P/hunting/known-bad.txt --good $P/hunting/known-good.csv
mihx01 yara scan --rules $P/hunting/practice.yar $P/files --evidence EV-0002
```

Expected: `updater.exe` is **known-bad** (SHA-256 and SHA-1). Its SHA-1 is **also in the
Amcache record**, which links the file on disk to its execution. `logo.png` is filtered as
known-good. YARA: 4 matches (flag marker in a PNG and in memory, archive after image,
fake PE marker).

### Step 7. Correlate with rules

```bash
mihx01 rules run
mihx01 rules run $P/hunting/custom-rules.json
```

Expected from the built-in rules: security log cleared, service installed (4697),
failed then successful logon, **SSH failures then an accepted login from the same
source**, Linux user created, and **file downloaded then a program ran within 5
minutes** (the Zone.Identifier of `updater.exe` at 09:28:31, then its Prefetch at 09:29:02).
The two practice rules add *exfiltration tool ran, then the Security log was cleared*
(critical) and *new Linux user added to the sudo group*.

### Step 8. Review, conclude and report

```bash
mihx01 finding list --min high
mihx01 timeline show --around 2026-03-14T09:29:00 --minutes 5
mihx01 finding add "jdoe exfiltrated hull designs via a USB stick with a hidden volume" \
     --severity critical --confidence high \
     --description "Hidden VAULT volume (F-001), LNK to E:\\HULLV2.PNG, setupapi + memory serial, rclone + log clear" \
     --link finding:F-001 --link finding:F-013
mihx01 limitation add "Memory image is a synthetic excerpt; no Volatility analysis was possible"
mihx01 custody verify
mihx01 evidence verify --all
mihx01 report
```

Expected: about 28 findings, `custody chain intact`, every evidence item verified, and
`reports/report-<date>.html` with the crest, the findings with their sources, the timeline
summary, limitations and the full chain of custody.

---

### Step 9. Toolkit practice files

```bash
mihx01 tools carve  ~/mihx01-practice/toolkit/unallocated.bin    # JPEG, PNG, PDF, ZIP (the broken JPEG header is dropped)
mihx01 auto         ./mihx01-carved/unallocated                  # the ZIP holds pricing-2026.csv with FLAG-31337
mihx01 tools decode --file ~/mihx01-practice/toolkit/layered.txt # hex → base64 → gunzip → rot13: "rclone to 203.0.113.50 …"
mihx01 tools lnk    ~/mihx01-practice/toolkit/Recent             # rclone.exe on removable KINGSTON 4B53-2026, made on km-ws042
mihx01 tools recyclebin ~/mihx01-practice/toolkit/'$Recycle.Bin' # pricing-2026.xlsx deleted 22:14:05, rclone.exe 22:15:05
mihx01 tools time 1773524225                                   # 2026-03-14 21:37:05 UTC (each value in timestamps.txt is the same moment)
```

---

## 9. Writing your own detection rules

A rule file is a JSON list. Fields you can match: `artifact`, `action`, `subject`,
`detail`, `source`, `ref`. Values are case-insensitive regular expressions.

```json
[
  {
    "id": "service-then-run",
    "title": "Service installed, then its binary ran",
    "severity": "high",
    "match": {"action": "^EventID (7045|4697)$"},
    "then": {"match": {"artifact": "prefetch", "action": "executed"}, "within_seconds": 120},
    "same": ["subject"],
    "description": "A new service followed by execution is typical of PsExec-style remote execution."
  }
]
```

- **Single event:** only `match`.
- **Sequence:** `then` with its own `match` and `within_seconds`.
- **`same`:** fields that must be equal in both events. Use `field~regex` to compare only
  part of a field, for example `"detail~from (\\S+)"` compares the source address of two
  SSH lines whose ports differ.

Run with `mihx01 rules run my-rules.json`. A rule never fires twice for the same
finding, and every match links to the events behind it.

---

## 10. Timeline exports and the report

| Format | File | Use it with |
|---|---|---|
| `csv` | `exports/timeline.csv` | Spreadsheets, Timeline Explorer |
| `jsonl` | `exports/timeline.jsonl` | jq, scripts, SIEM import |
| `timesketch` | `exports/timeline-timesketch.csv` | Timesketch (`message`, `datetime`, `timestamp_desc`) |
| `l2t` | `exports/timeline-l2t.csv` | Plaso l2tcsv tools |

`mihx01 report` writes `reports/report-<date>.md` and a self-contained `reports/report-<date>.html` (no
external files, so it can be archived or emailed). It contains the case details, the
evidence with intake and latest verification hashes, findings by severity with their
sources and confidence, limitations, a timeline summary, the commands that were run, and
the custody chain with its verification result.

---

## 11. Forensic soundness

What the tool guarantees:

- Evidence files are opened read-only. Hashes are taken on intake and can be re-checked.
- Every external command is logged with its arguments, exit code and a hash of its output.
- The custody chain shows any later change to the case history.
- Every automated finding links to the artefacts it came from, so it can be checked.

What it cannot do for you:

- It cannot prove the acquisition was sound. Record that in the case description and
  with `--expect` hashes.
- A finding from one artefact is a lead. Look for independent confirmation before you
  report it as established.
- Parsers can be wrong. The disk module cross-checks its partition parser against
  `mmls`; do the same with a second tool for anything that matters.
- The case folder is not encrypted. Protect it like the evidence.

---

## 12. Troubleshooting

| Problem | Fix |
|---|---|
| `Sleuth Kit not installed: skipping file-system listing` | `sudo apt install sleuthkit` |
| `regipy is not installed` | `pip install -e ".[registry]"` |
| `yara-python is not installed` | `pip install yara-python` |
| `vol` not found | `pip install volatility3`; Linux images also need `--symbols` |
| `not a recognised EZ-tools CSV` | Pass the tool's CSV output unchanged; the header identifies it |
| Times are an hour off | Set `--tz` on the evidence or the ingest to the source system's zone |
| Syslog events in the wrong year | `mihx01 logs ingest --year YYYY` |
| Crest looks blocky | Your terminal has no Sixel/Kitty graphics; use Windows Terminal 1.22+, WezTerm or Kitty. `MIHX01_NO_LOGO=1` hides it |
| Workbench looks cramped | Make the terminal at least 120 × 36 |
| `custody: entry N … altered` | Something changed the case after the fact. Do not repair it: report it |

To regenerate the logo assets after changing the crest, run
`python tools/make_assets.py "path/to/crest.png"` (needs Pillow). To regenerate the
diagrams, run `python tools/make_diagrams.py`.
