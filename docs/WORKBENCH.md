# The workbench, page by page

Every page of `mihx01 ui`, with a picture, when to use it, what to do there, and a real example.

<p align="center"><img src="assets/demo.gif" alt="A tour of the DF-Framework workbench" width="860"></p>

**Follow along.** The examples use the practice case, which is entirely made up:

```bash
mihx01 samples ~/mihx01-practice --case
mihx01 ui ~/mihx01-practice/case
```

The pictures keep the practice files in `/tmp`, so your paths will look a little different. The result pictures start from a new case, so your finding numbers may differ too.

[Back to the README](../README.md) · [Case Explorer](CASE-EXPLORER.md) · [HTML report](HTML-REPORT.md) · [Complete guide](GUIDE.md)

## Contents

| Group | Pages |
|---|---|
| [**Start**](#start) | [Overview](#overview) · [Add evidence](#add-evidence) · [Auto-analyse](#auto-analyse) |
| [**Acquire**](#acquire) | [Image a disk](#image-a-disk) · [Copy a folder](#copy-a-folder) · [Capture RAM](#capture-ram) · [Live system](#live-system) · [List disks](#list-disks) |
| [**Case**](#case) | [Chain of custody](#chain-of-custody) |
| [**Analyse**](#analyse) | [Disk image](#disk-image) · [Hidden data in files](#hidden-data-in-files) · [USB devices](#usb-devices) · [Windows artifacts](#windows-artifacts) · [Linux logs](#linux-logs) · [Browser history](#browser-history) · [Memory](#memory) · [Indicators](#indicators) · [Hash sets](#hash-sets) · [YARA](#yara) |
| [**Reason**](#reason) | [Findings](#findings) · [Findings graph](#findings-graph) · [Timeline](#timeline) · [Detection rules](#detection-rules) · [Limitations](#limitations) · [Report](#report) |
| [**Toolkit**](#toolkit) | [File carver](#file-carver) · [Decoder](#decoder) · [Timestamp decoder](#timestamp-decoder) · [Strings](#strings) · [Entropy map](#entropy-map) · [Hex viewer](#hex-viewer) · [Shortcuts (LNK)](#shortcuts-lnk) · [Recycle Bin](#recycle-bin) · [Hash & compare](#hash--compare) · [Folder timeline](#folder-timeline) |
| [**Tools**](#tools) | [Log a manual step](#log-a-manual-step) · [Tool check](#tool-check) |
| [**Finding your way**](#finding-your-way) | Opening a case, menus, shortcuts and themes |

## Finding your way

### Open or start a case

Run `mihx01 ui`. Open a case on the left, or start a new one on the right.

<p align="center"><img src="screens/workbench/welcome.png" alt="Welcome screen: open a case or create a new one" width="860"></p>

### How every form works

1. Three cards tell you **what it does**, **what you need** and **what you get**.
2. Fill in the fields marked **required**. Everything else can stay as it is.
3. The exact command appears above the button. **Copy command** lets you reuse it in a terminal.
4. Press the red button and watch the output.

<p align="center"><img src="screens/workbench/hidden-scan.png" alt="A form with its three help cards, fields and command preview" width="860"></p>

### Choose files

Press **Browse** on any form. The buttons jump to common places.

<p align="center"><img src="screens/workbench/file-picker.png" alt="The file picker" width="860"></p>

### Watch the output

Results appear in the panel at the bottom. `F11` makes it full screen, `Esc` closes it and `Ctrl+L` brings it back.

<p align="center"><img src="screens/workbench/activity.png" alt="The activity panel showing evidence being verified" width="860"></p>

### Jump to any page

Press `Ctrl+P` and type part of a name.

<p align="center"><img src="screens/workbench/palette.png" alt="The command palette searching for time" width="860"></p>

### Risky actions ask first

Anything that touches a live machine or a whole disk explains itself first, with **Cancel** already selected.

<p align="center"><img src="screens/workbench/confirm.png" alt="Confirmation dialog before imaging a disk" width="860"></p>

### Light or dark

Press `Ctrl+T`. Your choice is remembered.

<p align="center"><img src="screens/workbench/light.png" alt="The workbench in its light theme" width="860"></p>

### Resize the menu

Drag the bar beside the menu, or use `Ctrl+←` and `Ctrl+→`. `Ctrl+B` hides it.

## Start

Begin here.

### Overview

**When to use it:** Every time you open a case. It tells you where you stand and what to do next.

<p align="center"><img src="screens/workbench/overview.png" alt="The Overview page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Follow the four **Start here** boxes from left to right.
2. Select a row under **What needs attention** to open that finding.
3. Press the button under **Next step**, or **Open Case Explorer** to see the case in your browser.

**What this shows:** The practice case holds 12 evidence items, 61 timeline events and 48 findings. Eight are critical, so those come first.

### Add evidence

**When to use it:** First, always. Nothing can be proven until the evidence is hashed.

<p align="center"><img src="screens/workbench/evidence.png" alt="The Add evidence page in the DF-Framework workbench" width="860"></p>

The **Add evidence** tab:

<p align="center"><img src="screens/workbench/evidence-tab2.png" alt="Add evidence: The Add evidence tab" width="860"></p>

**What to do**

1. Open the **Add evidence** tab, choose the file and say what kind it is.
2. If you were given a hash with the evidence, enter it. A mismatch is reported straight away.
3. Later, press **Verify all** to prove nothing has changed.

**What this shows:** Twelve items are registered. The tick in the last column means the item still matches the hashes taken on arrival.

### Auto-analyse

**When to use it:** When you have a file and no idea what it is. This is the best page to start with.

<p align="center"><img src="screens/workbench/auto.png" alt="The Auto-analyse page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Press **Browse** and pick a file or a whole folder.
2. Press **Analyse now**.
3. Read the **Verdict** box at the end, then follow **What to do next**.

**Example**

```bash
mihx01 auto ~/mihx01-practice/auto
```

<p align="center"><img src="screens/workbench/auto-result.png" alt="Result of Auto-analyse on the practice case" width="860"></p>

**What this shows:** Seven mystery files are examined. The verdict says `sunset.png` is hiding readable text in its pixels, and `traffic.pcap` shows a PC talking to a suspicious address.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | File(s) or folder(s) to examine: any type (image, document, archive, program, unknown). |
| **No save** | Only look: do not register evidence or record findings in the case. |
| **Out** | Folder for carved/unpacked files and the report (default: the case's exports/auto, or ./mihx01-auto outside a case). |
| **Yara** | YARA rule file or folder to scan with (optional). |

</details>

## Acquire

Bring evidence in without changing it.

### Image a disk

**When to use it:** When you have a disk or USB stick and need an exact copy to work on.

<p align="center"><img src="screens/workbench/acquire-image.png" alt="The Image a disk page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Find the disk's path on the **List disks** page.
2. Enter it as **Source**. For a real disk, run as root or Administrator and use a write blocker.
3. Press Run, read the warning, and press **Start**.

**Example**

```bash
mihx01 acquire image ~/mihx01-practice/disk/usb-stick.dd --label 'USB stick image'
```

<p align="center"><img src="screens/workbench/acquire-image-result.png" alt="Result of Image a disk on the practice case" width="860"></p>

**What this shows:** The source and image hashes are identical, so the copy is exact. It becomes a new evidence item, and the last line tells you what to run next.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** (required) | What to image: a disk (/dev/sdb, \\.\PhysicalDrive1), a partition, or a file. |
| **Out** | Image file to write (default: <case>/evidence/<name>.dd). |
| **Kind** | What the source is. |
| **Label** | Display name in the case. |
| **Time zone** | Time zone of the source system, e.g. Europe/Brussels. |
| **Notes** | Free-text notes for the acquisition log. |

</details>

### Copy a folder

**When to use it:** When you need only some files, such as a user profile or a shared folder, instead of a whole disk.

<p align="center"><img src="screens/workbench/acquire-folder.png" alt="The Copy a folder page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose the folder and give it a clear label.
2. Press Run.

**Example**

```bash
mihx01 acquire folder ~/mihx01-practice/files --label 'Suspect files'
```

<p align="center"><img src="screens/workbench/acquire-folder-result.png" alt="Result of Copy a folder on the practice case" width="860"></p>

**What this shows:** Six files go into one ZIP, each one hashed and checked. A manifest beside it keeps the hashes and original times.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** (required) | Folder to acquire: a user profile, a mounted USB stick, a share… |
| **Out** | Container to write (default: <case>/evidence/<name>.zip). |
| **Label** | Display name in the case. |
| **Time zone** | Time zone of the source system. |

</details>

### Capture RAM

**When to use it:** When the suspect computer is still on. RAM is lost at power-off, so capture it first.

<p align="center"><img src="screens/workbench/acquire-memory.png" alt="The Capture RAM page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Install WinPmem (Windows) or AVML (Linux) and run as Administrator or root.
2. Write the image to an external drive, not the suspect disk.
3. Confirm the warning to start.

**What this shows:** The form is ready to run. It asks for confirmation first, because it touches a live machine.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Out** | Where to write the memory image. |

</details>

### Live system

**When to use it:** When a computer is running and may be compromised, and you need answers before it is switched off.

<p align="center"><img src="screens/workbench/live-collect.png" alt="The Live system page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Set **Out** to an external drive.
2. Run as Administrator or root to include event logs, registry hives and Prefetch.
3. Confirm the warning to start.

**What this shows:** The form is ready to run. Nothing needs to be filled in.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Out** | Where to write the collection (default: <case>/evidence/live, or ./mihx01-live). Use external media, not the suspect disk. |
| **No save** | Only collect: do not register it in the case. |

</details>

### List disks

**When to use it:** Before **Image a disk**, to find the right device path.

<p align="center"><img src="screens/workbench/acquire-devices.png" alt="The List disks page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Press **List disks**.
2. Check the size and model carefully, then copy the path.

**Example**

```bash
mihx01 acquire devices
```

**What this shows:** There is nothing to fill in. Your disks are listed with their size and model.

## Case

Prove nothing was tampered with.

### Chain of custody

**When to use it:** Before you write the report, or whenever someone asks whether the record can be trusted.

<p align="center"><img src="screens/workbench/custody.png" alt="The Chain of custody page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Press **Verify chain** to check every entry.
2. Press **Re-verify all evidence** to hash every item again.

**What this shows:** Every action has a time, a person and a hash linked to the entry before it. Changing or deleting one breaks the chain.

## Analyse

Read the evidence and find what matters.

### Disk image

**When to use it:** When you have a disk or USB image.

<p align="center"><img src="screens/workbench/disk-analyze.png" alt="The Disk image page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Pick the image under **Evidence**.
2. Leave the options alone the first time, and press Run.

**Example**

```bash
mihx01 disk analyze EV-0001
```

<p align="center"><img src="screens/workbench/disk-analyze-result.png" alt="Result of Disk image on the practice case" width="860"></p>

**What this shows:** The stick has a hidden volume called `VAULT` that the partition table doesn't list, one deleted file, and text left in slack space. That makes three new findings.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Evidence** (required) | Evidence id of a raw (dd) or E01 image. |
| **Sector size** | Bytes per sector. |
| **No gap scan** | Skip scanning unallocated gaps. |
| **Max gap scan MB** | Limit the gap scan (MB). |
| **No slack** | Skip file-slack extraction. |
| **No timeline** | Skip the fls MACB timeline. |

</details>

### Hidden data in files

**When to use it:** When pictures or documents look normal but might be carrying something.

<p align="center"><img src="screens/workbench/hidden-scan.png" alt="The Hidden data in files page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose the files or folder.
2. Press Run, then use **Hex viewer** or **File carver** on anything flagged.

**Example**

```bash
mihx01 hidden scan ~/mihx01-practice/files
```

<p align="center"><img src="screens/workbench/hidden-scan-result.png" alt="Result of Hidden data in files on the practice case" width="860"></p>

**What this shows:** Two of six files are flagged: a picture with a ZIP glued to its end, and a PDF with a RAR.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | Files or folders. |
| **Carriers** | Also list steganography-capable files. |

</details>

### USB devices

**When to use it:** When you need to prove a USB stick was plugged into a particular PC.

<p align="center"><img src="screens/workbench/usb-link.png" alt="The USB devices page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Add `setupapi.dev.log` from `C:\Windows\INF`, and the PC's time zone.
2. Add registry hives if you have them.
3. Under **Search**, add other files that might mention the serial number.

**Example**

```bash
mihx01 usb link --setupapi ~/mihx01-practice/usb/setupapi.dev.log --tz Europe/Brussels --search ~/mihx01-practice/usb/explorer-strings.bin --search ~/mihx01-practice/memory/km-ws042.mem
```

<p align="center"><img src="screens/workbench/usb-link-result.png" alt="Result of USB devices on the practice case" width="860"></p>

**What this shows:** The Kingston stick's serial number turns up in three independent places, so confidence is high.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Setupapi** | setupapi.dev.log (local time of the PC). |
| **System** | SYSTEM hive. |
| **Ntuser** | NTUSER.DAT hive(s) (repeatable). |
| **Time zone** | PC time zone, e.g. Europe/Brussels. |
| **Serial** | Only devices whose serial contains this. |
| **Search** | Extra files to search for each serial (repeatable). |

</details>

### Windows artifacts

**When to use it:** When you are investigating a Windows PC.

<p align="center"><img src="screens/workbench/windows-ingest.png" alt="The Windows artifacts page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Run Eric Zimmerman's tools on the evidence to get CSV files.
2. Choose the folder of CSVs. Each file is recognised automatically.

**Example**

```bash
mihx01 windows ingest ~/mihx01-practice/windows
```

<p align="center"><img src="screens/workbench/windows-ingest-result.png" alt="Result of Windows artifacts on the practice case" width="860"></p>

**What this shows:** Seven files become timeline events and eight findings. Among them: a new account made admin within 1.2 seconds, hacking tools, and a wiped Security log.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | EZ tools CSV files or folders of them. |
| **Evidence** | Evidence id the CSVs were made from. |
| **No detect** | Only ingest; skip detections. |
| **All mft** | Keep Windows/Program Files entries from the MFT. |

</details>

### Linux logs

**When to use it:** When you are investigating a Linux server, especially after a break-in.

<p align="center"><img src="screens/workbench/logs-ingest.png" alt="The Linux logs page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose `auth.log`, `secure` or `syslog`.
2. Set the **Year**, because classic Linux logs don't record it.
3. Afterwards, run **Detection rules** to spot brute force.

**Example**

```bash
mihx01 logs ingest ~/mihx01-practice/linux/auth.log --year 2026 --evidence EV-0004
```

<p align="center"><img src="screens/workbench/logs-ingest-result.png" alt="Result of Linux logs on the practice case" width="860"></p>

**What this shows:** Twelve events are read and added to the timeline.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | auth.log / secure / syslog files (.gz ok). |
| **Year** | Year for classic syslog lines (they carry none). |
| **Time zone** | Time zone of the host. |
| **Evidence** | Evidence id. |
| **All** | Also keep lines no pattern recognises. |

</details>

### Browser history

**When to use it:** When you need to know which sites were visited or where a file came from.

<p align="center"><img src="screens/workbench/browser-ingest.png" alt="The Browser history page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose Chrome's `History` file or Firefox's `places.sqlite`.
2. Press Run. Only a copy is opened.

**Example**

```bash
mihx01 browser ingest ~/mihx01-practice/browser/chrome/History --evidence EV-0005
```

<p align="center"><img src="screens/workbench/browser-ingest-result.png" alt="Result of Browser history on the practice case" width="860"></p>

**What this shows:** Seven events are added, including one download.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | Chromium 'History' or Firefox 'places.sqlite'. |
| **Evidence** | Evidence id. |

</details>

### Memory

**When to use it:** When you have a RAM capture.

<p align="center"><img src="screens/workbench/memory-sweep.png" alt="The Memory page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Pick the memory image and its operating system.
2. Press Run. A large image takes several minutes.

**Example**

```bash
mihx01 memory sweep EV-0002 --os windows
```

**What this shows:** The form is filled in. It isn't run here because the practice image is only a small synthetic sample.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Evidence** (required) | Evidence id of the memory image. |
| **Operating system** (required) | Operating system of the image. |
| **Symbols** | Symbol directory (Linux ISF from dwarf2json). |
| **Port** | Port of interest (repeatable). |
| **Plugins** | Run only these plugins (repeatable or comma list). |

</details>

### Indicators

**When to use it:** When you know something bad, such as an address, domain or file name, and want to know where else it appears.

<p align="center"><img src="screens/workbench/ioc-search.png" alt="The Indicators page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Type one indicator per line, or choose a file of them.
2. Leave **Evidence** empty to search everything.

**Example**

```bash
mihx01 ioc search --indicator 203.0.113.50 --indicator FLAG-31337
```

<p align="center"><img src="screens/workbench/ioc-search-result.png" alt="Result of Indicators on the practice case" width="860"></p>

**What this shows:** The attacker's address is found on the USB stick, in memory, in the server log and inside a GIF. That links four separate pieces of evidence.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Indicator** | Literal value (repeatable). |
| **Regex** | Regular expression (repeatable). |
| **Builtin** | Comma list: ipv4,url,email,ps-encoded,ctf-flag,btc-bech32 |
| **Indicator file** | One literal per line (# comments). |
| **Evidence** | Evidence ids (repeatable or comma list; default all). |
| **Max hits** | Stop after this many hits per evidence item. |
| **Max MB** | Only read the first N MB of each item. |
| **Show** | Hits to print per evidence item. |

</details>

### Hash sets

**When to use it:** When you have a list of known malware hashes, or want to skip files known to be harmless.

<p align="center"><img src="screens/workbench/hashset-scan.png" alt="The Hash sets page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose the files, then your **Bad** and **Good** lists.
2. Press Run.

**Example**

```bash
mihx01 hashset scan ~/mihx01-practice/files --bad ~/mihx01-practice/hunting/known-bad.txt --good ~/mihx01-practice/hunting/known-good.csv
```

<p align="center"><img src="screens/workbench/hashset-scan-result.png" alt="Result of Hash sets on the practice case" width="860"></p>

**What this shows:** One harmless file is filtered out. `updater.exe` is known malware, and the timeline shows that same file on the suspect's PC.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** | Files or folders to hash. |
| **Bad** | Known-bad hash set (repeatable). |
| **Good** | Known-good / NSRL set to filter (repeatable). |

</details>

### YARA

**When to use it:** When you have YARA rules for a malware family or a secret.

<p align="center"><img src="screens/workbench/yara-scan.png" alt="The YARA page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a rule file.
2. Choose files to scan, or tick evidence items.

**Example**

```bash
mihx01 yara scan --rules ~/mihx01-practice/hunting/practice.yar ~/mihx01-practice/files
```

<p align="center"><img src="screens/workbench/yara-scan-result.png" alt="Result of YARA on the practice case" width="860"></p>

**What this shows:** Three rules match two files, recorded as one finding.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Rules** (required) | YARA rule file. |
| **Paths** | Files or folders. |
| **Evidence** | Evidence ids to scan whole (repeatable). |

</details>

## Reason

Put the pieces together and write it up.

### Findings

**When to use it:** To review everything found so far, and to record your own conclusions.

<p align="center"><img src="screens/workbench/findings.png" alt="The Findings page in the DF-Framework workbench" width="860"></p>

The **Record a finding** tab:

<p align="center"><img src="screens/workbench/findings-tab2.png" alt="Findings: The Record a finding tab" width="860"></p>

**What to do**

1. Filter by severity or type to search.
2. Select a finding to see the proof behind it.
3. Use **Record a finding** to add your own, with the artifacts that support it.

**What this shows:** The **Src** column counts independent sources. One is a lead; three make a strong case.

### Findings graph

**When to use it:** When you want to see how everything connects.

<p align="center"><img src="screens/workbench/graph.png" alt="The Findings graph page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Read the tree: each evidence item, with the findings that rest on it.
2. Press **Open interactive graph** for the [Case Explorer](CASE-EXPLORER.md).

**Example**

```bash
mihx01 graph
```

**What this shows:** The phishing e-mail alone supports six findings.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Open** | Open the interactive graph in your browser. |

</details>

### Timeline

**When to use it:** To work out what happened, and in what order.

<p align="center"><img src="screens/workbench/timeline.png" alt="The Timeline page in the DF-Framework workbench" width="860"></p>

The **Export** tab:

<p align="center"><img src="screens/workbench/timeline-tab2.png" alt="Timeline: The Export tab" width="860"></p>

**What to do**

1. Type in **Contains** to filter, or set **From** and **Until**.
2. Use **Around** to see what happened just before and after a moment.
3. Use the **Export** tab for CSV, Timesketch or Plaso.

**What this shows:** Six failed SSH logins are followed by an accepted one. That is the break-in.

### Detection rules

**When to use it:** After reading all the evidence. Rules look across every source at once.

<p align="center"><img src="screens/workbench/rules-run.png" alt="The Detection rules page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Leave **Files** empty for the built-in rules, or choose your own JSON rules.
2. Press Run.

**Example**

```bash
mihx01 rules run ~/mihx01-practice/hunting/custom-rules.json
```

<p align="center"><img src="screens/workbench/rules-run-result.png" alt="Result of Detection rules on the practice case" width="860"></p>

**What this shows:** Two custom rules match: a copy tool ran before the log was wiped, and a new Linux user was given admin rights.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Files** | Rule files (default: the built-in set). |

</details>

### Limitations

**When to use it:** Before you write the report. Saying what you didn't check makes the rest more believable.

<p align="center"><img src="screens/workbench/limitations.png" alt="The Limitations page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Type one limitation in plain words.
2. Press **Add limitation**.

**What this shows:** Two limitations are recorded. They get their own section in the report.

### Report

**When to use it:** When you are finished, or need to show progress.

<p align="center"><img src="screens/workbench/report.png" alt="The Report page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Press **Generate report**.
2. Select the HTML file and press **Open selected**.

**Example**

```bash
mihx01 report
```

<p align="center"><img src="screens/workbench/report-result.png" alt="Result of Report on the practice case" width="860"></p>

**What this shows:** A Markdown file and an HTML page are written. See [every part of the HTML report](HTML-REPORT.md).

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Format** | Comma list of md, html. |

</details>

## Toolkit

Small hands-on tools. They work on any file.

### File carver

**When to use it:** When files were deleted, or you have a blob of unknown data.

<p align="center"><img src="screens/workbench/tools-carve.png" alt="The File carver page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose the file, or an evidence item.
2. Press Run, then point **Auto-analyse** at the recovered files.

**Example**

```bash
mihx01 tools carve ~/mihx01-practice/toolkit/unallocated.bin
```

<p align="center"><img src="screens/workbench/tools-carve-result.png" alt="Result of File carver on the practice case" width="860"></p>

**What this shows:** A JPEG, a PNG, a PDF and a ZIP are recovered from unallocated space, each with its exact position.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** | File to work on (or pick case evidence below). |
| **Evidence** | Case evidence id instead of a file. |
| **Out** | Folder for recovered files (default: case exports/carved). |
| **Type** | Only these types (repeatable): bmp, elf, gif, jpeg, pdf, pe, png, riff, sqlite, zip, 7z. |
| **Nested** | Also carve files inside files already carved. |
| **Max files** | Stop after this many files. |

</details>

### Decoder

**When to use it:** When you find scrambled text.

<p align="center"><img src="screens/workbench/tools-decode.png" alt="The Decoder page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Paste the text, or choose a file.
2. Press **Decode**. You don't need to know the encoding.

**Example**

```bash
mihx01 tools decode --file ~/mihx01-practice/toolkit/layered.txt
```

<p align="center"><img src="screens/workbench/tools-decode-result.png" alt="Result of Decoder on the practice case" width="860"></p>

**What this shows:** Four layers are peeled off: hex, base64, gzip and ROT13. The hidden message is the attacker's plan.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Text** | Encoded text (base64, hex, rot13, url-encoded… any mix). |
| **File** | Read the input from a file instead. |
| **Depth** | Maximum layers to peel. |
| **Save** | Write the decoded bytes to this file. |

</details>

### Timestamp decoder

**When to use it:** When you find a long number that might be a date.

<p align="center"><img src="screens/workbench/tools-time.png" alt="The Timestamp decoder page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Paste the number.
2. Press **Decode time** and read the top line first.

**Example**

```bash
mihx01 tools time 134179978250000000
```

<p align="center"><img src="screens/workbench/tools-time-result.png" alt="Result of Timestamp decoder on the practice case" width="860"></p>

**What this shows:** As a Windows timestamp, the number means 14 March 2026 at 21:37:05 UTC.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Value** (required) | A number (1710408600, 133548822000000000, 0x65F2C618, 45365.5), a UUID, or a date (2026-03-14 09:30). |
| **Time zone** | Also show times in this zone, e.g. Europe/Brussels. |
| **All** | Also show implausible readings (before 1995 or after 2040). |

</details>

### Strings

**When to use it:** When you want to read the text inside any file.

<p align="center"><img src="screens/workbench/tools-strings.png" alt="The Strings page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a file.
2. To narrow it down, use **Only** (`url`, `ip`, `email`…) or **Grep**.

**Example**

```bash
mihx01 tools strings ~/mihx01-practice/auto/phish.eml
```

<p align="center"><img src="screens/workbench/tools-strings-result.png" alt="Result of Strings on the practice case" width="860"></p>

**What this shows:** The e-mail's addresses, link and encoded attachment are tagged, so the trick is easy to see.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** | File to work on (or pick case evidence below). |
| **Evidence** | Case evidence id instead of a file. |
| **Min len** | Minimum length. |
| **Encoding** | both, ascii or utf16. |
| **Only** | Only strings that look like: url, ip, email, path, flag, base64 (repeatable). |
| **Grep** | Only strings matching this regular expression. |
| **Limit** | Show at most this many. |
| **Csv out** | Also write all matches to a CSV. |

</details>

### Entropy map

**When to use it:** When you suspect part of a file is encrypted or compressed.

<p align="center"><img src="screens/workbench/tools-entropy.png" alt="The Entropy map page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a file. For a small one, set **Block** to 512.
2. Look for blocks with entropy near 8.

**Example**

```bash
mihx01 tools entropy ~/mihx01-practice/toolkit/unallocated.bin --block 512
```

<p align="center"><img src="screens/workbench/tools-entropy-result.png" alt="Result of Entropy map on the practice case" width="860"></p>

**What this shows:** One region scores 7.55, which means compressed data is sitting among the zeros.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** | File to work on (or pick case evidence below). |
| **Evidence** | Case evidence id instead of a file. |
| **Block** | Block size in bytes. |

</details>

### Hex viewer

**When to use it:** When you need to see the raw bytes.

<p align="center"><img src="screens/workbench/tools-hex.png" alt="The Hex viewer page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a file.
2. Enter an **Offset**, or use **Find** to jump to text or bytes.

**Example**

```bash
mihx01 tools hex ~/mihx01-practice/files/hull-render.png --length 96 --find hex:504B0304
```

<p align="center"><img src="screens/workbench/tools-hex-result.png" alt="Result of Hex viewer on the practice case" width="860"></p>

**What this shows:** Searching for a ZIP header (`504B0304`) inside a picture finds it right after the picture ends.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Source** | File to work on (or pick case evidence below). |
| **Evidence** | Case evidence id instead of a file. |
| **Offset** | Where to start: 4096, 0x1000 or 1k. |
| **Length** | How many bytes to show. |
| **Find** | Find text (also as UTF-16) or hex:FFD8FF and jump to the first hit. |

</details>

### Shortcuts (LNK)

**When to use it:** When you need to show a file was opened, even if it has since been deleted.

<p align="center"><img src="screens/workbench/tools-lnk.png" alt="The Shortcuts (LNK) page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose shortcuts, or a whole `Recent` folder.
2. Turn on **Save** to add the times to the case.

**Example**

```bash
mihx01 tools lnk ~/mihx01-practice/toolkit/Recent
```

<p align="center"><img src="screens/workbench/tools-lnk-result.png" alt="Result of Shortcuts (LNK) on the practice case" width="860"></p>

**What this shows:** Both shortcuts point to a removable drive, `E:`, and give its serial number and the PC's name.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Paths** (required) | Shortcut file(s) or a folder of them (Recent, Desktop…). |
| **Save** | Add the target times to the case timeline. |

</details>

### Recycle Bin

**When to use it:** When you need to know what was deleted and when.

<p align="center"><img src="screens/workbench/tools-recyclebin.png" alt="The Recycle Bin page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a `$Recycle.Bin` folder.
2. Turn on **Save** to add the deletions to the case.

**Example**

```bash
mihx01 tools recyclebin ~/mihx01-practice/toolkit/'$Recycle.Bin'
```

<p align="center"><img src="screens/workbench/tools-recyclebin-result.png" alt="Result of Recycle Bin on the practice case" width="860"></p>

**What this shows:** A price list and the copy tool `rclone.exe` were deleted one minute apart.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Path** (required) | A $I file or a $Recycle.Bin folder (from an image or a collection). |
| **Save** | Add the deletions to the case timeline. |

</details>

### Hash & compare

**When to use it:** When you need the hash of every file, or want to compare two folders.

<p align="center"><img src="screens/workbench/tools-hashdir.png" alt="The Hash & compare page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a folder.
2. To compare, choose a second one under **Compare**.

**Example**

```bash
mihx01 tools hashdir ~/mihx01-practice/files
```

<p align="center"><img src="screens/workbench/tools-hashdir-result.png" alt="Result of Hash & compare on the practice case" width="860"></p>

**What this shows:** Six files and their SHA-256 hashes, ready to save as CSV.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Path** (required) | Folder (or file) to hash. |
| **Compare** | Second folder: show identical, changed, added, removed and moved files. |
| **Algo** | Hash algorithm. |
| **Csv out** | Write the hash list to a CSV. |

</details>

### Folder timeline

**When to use it:** When you need to know when the files in a folder were created, changed and opened.

<p align="center"><img src="screens/workbench/tools-fstimeline.png" alt="The Folder timeline page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Choose a folder, ideally mounted read-only.
2. Turn on **Save** to add the times to the case.

**Example**

```bash
mihx01 tools fstimeline ~/mihx01-practice/files
```

<p align="center"><img src="screens/workbench/tools-fstimeline-result.png" alt="Result of Folder timeline on the practice case" width="860"></p>

**What this shows:** Each row is one moment. The letters say which time it is: modified, accessed, changed or born.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Path** (required) | Folder to timeline (ideally a read-only mount of the evidence). |
| **Csv out** | Write the timeline to a CSV. |
| **Save** | Add the times to the case timeline. |
| **Limit** | Show at most this many rows. |

</details>

## Tools

Housekeeping.

### Log a manual step

**When to use it:** When you do something outside the tool, such as taking a photo or running another program.

<p align="center"><img src="screens/workbench/note.png" alt="The Log a manual step page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Give the step a short name, and say what you saw.
2. Press **Log step**.

**Example**

```bash
mihx01 note 'Photographed the USB stick' --note 'Front and back, next to the evidence bag'
```

<p align="center"><img src="screens/workbench/note-result.png" alt="Result of Log a manual step on the practice case" width="860"></p>

**What this shows:** The photo is now part of the chain of custody.

<details>
<summary>Every option on this page</summary>

<br>

| Option | What it is for |
|---|---|
| **Label** (required) | Short name for the step. |
| **Command** | The command you ran. |
| **Note** | What it showed. |

</details>

### Tool check

**When to use it:** After installing, or when a feature says a tool is missing.

<p align="center"><img src="screens/workbench/doctor.png" alt="The Tool check page in the DF-Framework workbench" width="860"></p>

**What to do**

1. Read the **Status** column.
2. Install only what you need. A missing tool turns off just the features that use it.

**Example**

```bash
mihx01 doctor
```

**What this shows:** This computer has most tools. Anything missing is listed with how to get it.

---

[Back to the top](#the-workbench-page-by-page) · Next: [Case Explorer](CASE-EXPLORER.md)
