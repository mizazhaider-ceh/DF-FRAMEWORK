# Changelog

## Unreleased

- Illustrated guides to every workbench page, Case Explorer view and report section.
- The HTML report has section links, a severity bar and the full chain of custody.
- Fixed: squeezed and cut-off timeline columns in the HTML report.
- Fixed: unreadable command output and a missing heading in the light theme.
- Fixed: a stray scrollbar on the full-screen output panel, and boxes instead of icons in the file picker.

## 0.1.0

First release.

### Case engine
- Evidence intake with MD5, SHA-1 and SHA-256, proven working copies, and a hash-chained chain of custody.
- Acquisition (disk, folder, RAM) and live response for Windows and Linux.
- Analysis of disks, hidden data, USB history, Windows artifacts, Linux logs, browsers and memory, plus
  indicators, hash sets, YARA and JSON detection rules.
- Auto-analyse for any file or folder, and a toolkit (carver, decoder, timestamps, strings, hex and more).
- One UTC timeline, findings with confidence, and Markdown and HTML reports.

### Workbench (`mihx01 ui`)
- Every command as a form, with the exact command shown before it runs.
- Colour-coded menu in a pane you can resize or hide.
- Dark and light themes (`Ctrl+T`).
- A confirmation before anything that touches a live system or a whole device.
- Pages are built on first visit, so start-up loads only the overview.

### Case Explorer (`mihx01 explore`)
- One offline HTML page built only from the case database: overview, findings graph, timeline,
  investigation path, evidence map and chain of custody.
