# The Case Explorer, view by view

The Case Explorer turns a whole case into one interactive page. It is a single file that works offline, and it only shows what is in your case.

<p align="center"><img src="assets/explorer.gif" alt="A tour of the Case Explorer" width="860"></p>

## Open it

```bash
mihx01 explore --open
```

You can also press **Open Case Explorer** in the workbench or in the HTML report. The page is saved as `reports/explorer.html` in your case folder. Run the command again after new analysis to refresh it.

[Back to the README](../README.md) · [Workbench](WORKBENCH.md) · [HTML report](HTML-REPORT.md)

## Contents

1. [Overview](#overview)
2. [Findings graph](#findings-graph)
3. [Timeline](#timeline)
4. [Investigation path](#investigation-path)
5. [Evidence map](#evidence-map)
6. [Chain of custody](#chain-of-custody)
7. [See the proof behind anything](#see-the-proof-behind-anything)
8. [Light theme](#light-theme)
9. [Help and shortcuts](#help-and-shortcuts)

## Overview

Where the case stands: how much evidence there is, what is most serious, when things happened, and whether the evidence still matches.

<p align="center"><img src="screens/explorer/overview.png" alt="Case Explorer: Overview" width="860"></p>

**What to do**

1. Read **Needs attention first** from the top.
2. Click any number, bar or row to see what is behind it.

**In the practice case:** 28 of the 48 findings are critical or high, and most events fall in one busy morning.

## Findings graph

How everything connects. Circles are findings, coloured by severity. Blue squares are evidence, and purple diamonds are indicators.

<p align="center"><img src="screens/explorer/graph.png" alt="Case Explorer: Findings graph" width="860"></p>

**What to do**

1. Drag to move, scroll to zoom, and press **Fit** to see it all.
2. Click the chips along the top to hide what you don't need.
3. Click a circle to see its proof.

**In the practice case:** Indicators sit between several evidence items, so they show what links one machine to another.

## Timeline

Every event on one UTC clock, with a lane for each kind of artifact. A ring marks an event that a finding relies on.

<p align="center"><img src="screens/explorer/timeline.png" alt="Case Explorer: Timeline" width="860"></p>

**What to do**

1. Scroll to zoom in on a busy moment.
2. Filter by user, file or address.
3. Tick **cited by findings** to see only what matters.

**In the practice case:** The server break-in shows just after 02:00, and the insider's activity on the PC from 09:00.

## Investigation path

The story, in the order it happened. Each step is a finding placed at the time of its earliest event.

<p align="center"><img src="screens/explorer/path.png" alt="Case Explorer: Investigation path" width="860"></p>

**What to do**

1. Read it from top to bottom.
2. Use the severity buttons to keep only the serious steps.

**In the practice case:** It begins at 02:10 with six failed SSH logins followed by one that worked.

## Evidence map

Where each finding came from: evidence on the left, how it was read in the middle, findings on the right.

<p align="center"><img src="screens/explorer/map.png" alt="Case Explorer: Evidence map" width="860"></p>

**What to do**

1. Hover over any box to trace its path.
2. Click a box for details.

**In the practice case:** Use it to answer "how do you know that?"

Here, hovering over the server's log shows every finding it led to:

<p align="center"><img src="screens/explorer/map-trace.png" alt="Evidence map tracing one evidence item to its findings" width="860"></p>

## Chain of custody

Everything that was done to each item, and proof that the record wasn't altered.

<p align="center"><img src="screens/explorer/custody.png" alt="Case Explorer: Chain of custody" width="860"></p>

**What to do**

1. Check that the seal says **Intact**.
2. Search the entries, or filter by evidence item or action.

**In the practice case:** Every entry was checked again when the page was built.

## See the proof behind anything

Click a finding and a panel opens with its description, its sources and the events behind it.

<p align="center"><img src="screens/explorer/graph-details.png" alt="Details panel for a finding" width="860"></p>

Click an evidence item for its hashes, its integrity check and the findings that rest on it.

<p align="center"><img src="screens/explorer/evidence-details.png" alt="Details panel for an evidence item" width="860"></p>

## Light theme

Press the sun icon at the top right.

<p align="center"><img src="screens/explorer/graph-light.png" alt="Findings graph in the light theme" width="860"></p>

## Help and shortcuts

Press the **?** icon at any time.

<p align="center"><img src="screens/explorer/help.png" alt="Case Explorer help and keyboard shortcuts" width="860"></p>

| Key | Does |
|---|---|
| `1` to `6` | Switch view |
| `/` | Search |
| `+` `-` | Zoom |
| Arrow keys | Move around |
| `F` | Fit everything on screen |
| `Shift+F` | Full screen |

---

Next: [HTML report](HTML-REPORT.md)
