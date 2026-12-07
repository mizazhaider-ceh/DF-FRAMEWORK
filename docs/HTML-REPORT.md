# The HTML report, section by section

One file that explains the whole case. It opens in any browser, works offline, and can be printed or sent to someone who doesn't have DF-Framework.

<p align="center"><img src="assets/report.gif" alt="A tour of the HTML report" width="860"></p>

## Make one

```bash
mihx01 evidence verify --all    # prove the evidence hasn't changed
mihx01 report                   # write the report
```

The files are saved in your case folder as `reports/report-<date>.html` and `.md`. In the workbench, use the **Report** page.

[Back to the README](../README.md) · [Workbench](WORKBENCH.md) · [Case Explorer](CASE-EXPLORER.md)

## Contents

1. [Summary](#summary)
2. [Evidence register](#evidence-register)
3. [Findings](#findings)
4. [Timeline highlights](#timeline-highlights)
5. [Filter the timeline](#filter-the-timeline)
6. [Limitations](#limitations)
7. [Chain of custody](#chain-of-custody)
8. [Commands executed](#commands-executed)
9. [Light theme and printing](#light-theme-and-printing)

## Summary

The case name, who investigated it, and the four numbers a reader needs first. The bar shows how serious the findings are.

<p align="center"><img src="screens/report/top.png" alt="HTML report: Summary" width="860"></p>

**What to do:** Check that **Custody chain** says *Intact*. If it doesn't, stop and find out why before sharing the report.

**In the practice case:** Eight critical and 20 high findings, and an intact chain.

## Evidence register

Everything that was examined, with its MD5, SHA-1 and SHA-256 hashes.

<p align="center"><img src="screens/report/evidence.png" alt="HTML report: Evidence register" width="860"></p>

**What to do:** Look at **Integrity**. `MATCH` means the item is identical to the day it arrived. If it says *not re-verified*, run `mihx01 evidence verify --all` and make the report again.

**In the practice case:** All 12 items match.

## Findings

What was discovered, most serious first. Each card shows its severity, how confident the finding is, and how many independent sources support it.

<p align="center"><img src="screens/report/findings.png" alt="HTML report: Findings" width="860"></p>

**What to do:** Open **Supporting artifacts** on a card to see the exact records behind it.

**In the practice case:** An account called `svc-backup` was made administrator 1.2 seconds after it was created, backed by two records in the Security log.

## Timeline highlights

The key events in order, all in UTC. Hover over a time to see it in full.

<p align="center"><img src="screens/report/timeline.png" alt="HTML report: Timeline highlights" width="860"></p>

**What to do:** Read down the list to follow what happened. The full timeline is in `exports/timeline.csv`.

**In the practice case:** Failed SSH logins, then a successful one, then a new user.

## Filter the timeline

Type in the box to show only the rows you care about.

<p align="center"><img src="screens/report/filter.png" alt="HTML report: Filter the timeline" width="860"></p>

**What to do:** Try a user name, a file or an IP address.

**In the practice case:** Typing `jdoe` leaves only the suspect's activity.

## Limitations

What wasn't examined, or couldn't be proven.

<p align="center"><img src="screens/report/limitations.png" alt="HTML report: Limitations" width="860"></p>

**What to do:** Add these on the workbench's **Limitations** page before you make the report. If there are none, the report warns you in red.

**In the practice case:** Two limits are stated, so nobody assumes more than was checked.

## Chain of custody

Every action taken on the case: when, by whom, and on which item.

<p align="center"><img src="screens/report/custody.png" alt="HTML report: Chain of custody" width="860"></p>

**What to do:** Use it to answer "who handled this, and when?" Each entry's hash depends on the one before, so a missing or edited entry shows.

**In the practice case:** The chain is intact from the first entry to the last.

## Commands executed

Every outside tool that ran, with a hash of what it printed.

<p align="center"><img src="screens/report/commands.png" alt="HTML report: Commands executed" width="860"></p>

**What to do:** Another examiner can run the same commands and compare.

**In the practice case:** Seven Sleuth Kit commands were run on the USB image.

## Light theme and printing

**Theme** switches between dark and light. **Case Explorer** opens the interactive version. The links under the summary jump to each section.

<p align="center"><img src="screens/report/light.png" alt="HTML report in the light theme" width="860"></p>

To make a PDF, switch to light, press `Ctrl+P` and choose *Save as PDF*.

---

[Back to the README](../README.md)
