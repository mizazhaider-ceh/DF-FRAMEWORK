"""Report generator: Markdown and a self-contained HTML page.

The structure follows the lab reports: evidence register with hashes, integrity
status, findings ranked by severity with their independent sources, timeline
highlights, honest limitations, and the full command log as an appendix.
"""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path

from . import AUTHOR, __version__
from .core.case import Case, suggest_confidence
from .core.timeutil import iso, now_utc
from .timeline import summary

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _verify_status(case: Case, eid: str) -> str:
    rows = case.db.execute(
        "SELECT computed_utc, algo, value FROM hashes WHERE evidence_id = ? AND role = 'verify' ORDER BY computed_utc DESC",
        (eid,)).fetchall()
    if not rows:
        return "not re-verified since intake"
    last = rows[0]["computed_utc"]
    latest = {r["algo"]: r["value"] for r in rows if r["computed_utc"] == last}
    orig = case.hashes(eid)
    ok = all(orig.get(a) == v for a, v in latest.items())
    return f"{'MATCH' if ok else 'MISMATCH'} at {last}"


def collect(case: Case) -> dict:
    meta = case.meta
    evidence = []
    for ev in case.evidence():
        evidence.append({**ev.__dict__, "hashes": case.hashes(ev.id), "expected": case.hashes(ev.id, "expected"),
                         "copy": case.hashes(ev.id, "copy"), "verify": _verify_status(case, ev.id)})
    findings = sorted(case.findings(), key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["id"]))
    for f in findings:
        f["suggested_confidence"] = suggest_confidence(f["independent_sources"])
        f["overclaimed"] = (f["confidence"] == "high" and f["independent_sources"] < 2 and f["origin"] == "analyst")
    commands = [dict(r) for r in case.db.execute("SELECT * FROM commands ORDER BY id")]
    custody = case.verify_custody()
    custody_n = case.db.execute("SELECT COUNT(*) FROM custody").fetchone()[0]
    custody_log = [dict(r) for r in case.db.execute("SELECT seq, ts_utc, actor, action, evidence_id, entry_hash "
                                                    "FROM custody ORDER BY seq")]
    highlights = [dict(r) for r in case.db.execute(
        "SELECT * FROM events WHERE artifact NOT IN ('filesystem', 'mft') OR action LIKE '%deleted%' "
        "ORDER BY ts_utc LIMIT 400")]
    return {"meta": meta, "evidence": evidence, "findings": findings, "commands": commands,
            "custody_problems": custody, "custody_entries": custody_n, "custody_log": custody_log, "timeline": summary(case),
            "highlights": highlights, "limitations": case.limitations(), "generated": iso(now_utc()),
            "has_explorer": True}


# ------------------------------------------------------------------ markdown
def to_markdown(d: dict) -> str:
    m = d["meta"]
    L = [f"# {m.get('name', 'Case')}: Forensic Report", "",
         f"Investigator: **{m.get('investigator', '')}**  ",
         f"Case created: {m.get('created_utc', '')} · Report generated: {d['generated']} (all times UTC)", ""]
    if m.get("description"):
        L += [m["description"], ""]
    sev = {}
    for f in d["findings"]:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    L += ["## Summary", "",
          f"- Evidence items: {len(d['evidence'])}",
          f"- Findings: {len(d['findings'])} (" + ", ".join(f"{k}: {v}" for k, v in sorted(sev.items(), key=lambda x: SEV_ORDER[x[0]])) + ")",
          f"- Timeline events: {d['timeline']['events']} ({d['timeline']['first'] or '-'} to {d['timeline']['last'] or '-'})",
          f"- Custody chain: {d['custody_entries']} entries, "
          + ("**intact**" if not d["custody_problems"] else f"**{len(d['custody_problems'])} PROBLEM(S)**"), ""]

    L += ["## Evidence Register", "", "| ID | Item | Kind | Size (bytes) | Hashes at intake | Integrity |", "|---|---|---|---|---|---|"]
    for e in d["evidence"]:
        hs = "<br>".join(f"{a.upper()} `{v}`" for a, v in sorted(e["hashes"].items()))
        notes = []
        if e["expected"]:
            notes.append("matches the hash supplied with the evidence")
        if e["copy"]:
            notes.append("working copy proven identical" if e["copy"] == {a: e["hashes"][a] for a in e["copy"]} else "COPY DIFFERS")
        if e["writable"]:
            notes.append("was writable at intake")
        L.append(f"| {e['id']} | {e['label']}<br>`{e['path']}` | {e['kind']} | {e['size']:,} | {hs} | "
                 f"{e['verify']}{'; ' + '; '.join(notes) if notes else ''} |")
    L.append("")

    L += ["## Findings", ""]
    if not d["findings"]:
        L += ["No findings recorded.", ""]
    for f in d["findings"]:
        L += [f"### {f['id']} [{f['severity'].upper()}] {f['title']}", "",
              f"Confidence: **{f['confidence']}** · independent sources: {f['independent_sources']} · origin: {f['origin']}", ""]
        if f["overclaimed"]:
            L += [f"> Note: rated high with fewer than two independent sources (suggested: {f['suggested_confidence']}).", ""]
        if f["description"]:
            L += [f["description"], ""]
        if f["links"]:
            L += ["Supporting artifacts:", ""]
            for ln in f["links"][:25]:
                L.append(f"- {ln['kind']}: `{ln['ref']}`" + (f" ({ln['source']})" if ln["source"] else "")
                         + (f": {ln['note']}" if ln["note"] else ""))
            if len(f["links"]) > 25:
                L.append(f"- ... and {len(f['links']) - 25} more")
            L.append("")

    L += ["## Timeline", "", "Events by artifact: " + ", ".join(f"{k} {v}" for k, v in d["timeline"]["by_artifact"].items()), "",
          "Highlights (non-filesystem events and deletions, first 400; full timeline in exports/timeline.csv):", "",
          "| Time (UTC) | Artifact | Action | Subject | Detail |", "|---|---|---|---|---|"]
    for e in d["highlights"]:
        L.append(f"| {e['ts_utc']} | {e['artifact']} | {e['action']} | {_md(e['subject'])} | {_md(e['detail'])[:160]} |")
    L.append("")

    L += ["## Limitations", ""]
    L += [f"{i}. {t}" for i, t in enumerate(d["limitations"], 1)] or ["None recorded. State what was not examined before handing this in."]
    L.append("")
    if d["custody_problems"]:
        L += ["## Custody Chain Problems", ""] + [f"- {p}" for p in d["custody_problems"]] + [""]

    L += ["## Appendix: Commands Executed", "", "| # | Started (UTC) | Command | Exit | Output SHA-256 |", "|---|---|---|---|---|"]
    for c in d["commands"]:
        argv = " ".join(json.loads(c["argv"]))
        L.append(f"| {c['id']} | {c['started_utc']} | `{_md(argv)[:200]}` | {c['exit_code'] if c['exit_code'] is not None else 'manual'} | "
                 f"{(c['stdout_sha256'] or '')[:16]} |")
    L += ["", "---", f"Generated by MIHx01 DF v{__version__}, built by {AUTHOR}."]
    return "\n".join(L) + "\n"


def _md(s) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------------- html
CSS = ("header.top{display:flex;align-items:center;gap:20px;margin-bottom:8px}"
       "header.top .crest{height:84px;width:auto;background:#0d0f12;border-radius:10px;padding:6px}"
       "header.top .sp{flex:1}") + """
:root,[data-theme=dark]{--bg:#111216;--panel:#17191E;--panel2:#1E2026;--ink:#ECEDEF;--mute:#9A9FAB;--line:#2C2F37;
--accent:#FF7A35;--crit:#FF3D57;--high:#FF7A35;--med:#FFC24B;--low:#C9CCD3;--info:#8E94A3;--good:#3EE88A;color-scheme:dark}
[data-theme=light]{--bg:#ECEEF2;--panel:#FFFFFF;--panel2:#F6F7F9;--ink:#15171C;--mute:#555B67;--line:#D9DCE2;
--accent:#C2410C;--crit:#C81E3A;--high:#C2410C;--med:#A16207;--low:#4B5563;--info:#6B7280;--good:#0F7A3A;color-scheme:light}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
.tools{display:flex;gap:8px;align-items:center}
.btn{display:inline-flex;align-items:center;gap:6px;padding:6px 13px;border-radius:8px;border:1px solid var(--line);
background:var(--panel);color:var(--ink);cursor:pointer;text-decoration:none;font-size:13px;white-space:nowrap}
.btn:hover{border-color:var(--accent)}.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
h1{font-size:28px;margin:0 0 4px}h2{margin:40px 0 12px;font-size:20px;border-bottom:1px solid var(--line);padding-bottom:6px}
.mute{color:var(--mute)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}.card b{display:block;font-size:24px}
table{width:100%;border-collapse:collapse;font-size:13px;background:var(--panel)}th,td{border:1px solid var(--line);padding:6px 8px;vertical-align:top;text-align:left}
th{position:sticky;top:0;background:var(--panel)}code{font:12px ui-monospace,Consolas,monospace;word-break:break-all}.t{white-space:nowrap}#tl td:nth-child(n+4){overflow-wrap:anywhere}.t code{word-break:normal}
.f{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:8px;padding:12px 16px;margin:12px 0}
.f.critical{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}
.badge{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:99px;border:1px solid currentColor;margin-right:6px;text-transform:uppercase}
.critical .badge.s{color:var(--crit)}.high .badge.s{color:var(--high)}.medium .badge.s{color:var(--med)}.low .badge.s{color:var(--low)}
.ok{color:var(--good);font-weight:600}.bad{color:var(--crit);font-weight:600}
.scroll{max-height:520px;overflow:auto;border:1px solid var(--line);border-radius:8px}
input{width:100%;padding:8px 10px;margin:8px 0;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:6px}
nav.toc{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:4px;margin:0 -8px;padding:8px;background:var(--bg);border-bottom:1px solid var(--line)}
nav.toc a{padding:5px 12px;border-radius:8px;color:var(--mute);text-decoration:none;font-size:14px}
nav.toc a:hover,nav.toc a:focus-visible{background:var(--panel);color:var(--ink)}
section{scroll-margin-top:56px}section>h2:first-child{margin-top:32px}.lead{color:var(--mute);margin:-4px 0 12px}
.bar{display:flex;height:14px;border-radius:99px;overflow:hidden;margin:4px 0 8px}.bar i{display:block}
.key span{margin-right:16px;white-space:nowrap}.key i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
section{overflow-x:auto}@media(max-width:700px){header.top{flex-wrap:wrap}}
@media print{nav.toc,.tools,#q{display:none}.scroll{max-height:none;overflow:visible}.f{break-inside:avoid}}
footer{margin-top:48px;color:var(--mute);font-size:13px}
"""


def _logo_img() -> str:
    f = Path(__file__).parent / "assets" / "logo-web.png"
    if not f.exists():
        return ""
    b64 = base64.b64encode(f.read_bytes()).decode()
    return f"<img class='crest' alt='MIHx01' src='data:image/png;base64,{b64}'>"


def _short(ts) -> str:
    """2026-03-14T09:15:00.200000+00:00 -> 2026-03-14 09:15:00 (the full value stays in the cell's tooltip)."""
    return str(ts or "")[:19].replace("T", " ")


def to_html(d: dict) -> str:
    e = html.escape
    m = d["meta"]
    sev_counts = {s: sum(1 for f in d["findings"] if f["severity"] == s) for s in SEV_ORDER}
    cust_ok = not d["custody_problems"]
    explorer_link = ("<a class='btn' href='explorer.html' title='Interactive: graph, timeline, investigation path, "
                     "evidence map and chain of custody'>◈ Case Explorer</a>" if d.get("has_explorer") else "")
    parts = [f"<!DOCTYPE html><html lang='en' data-theme='dark'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>{e(m.get('name', 'Case'))}: Forensic Report</title><style>{CSS}</style></head><body><main>",
             f"<header class='top'>{_logo_img()}<div><h1>{e(m.get('name', 'Case'))}</h1><div class='mute'>Forensic report · investigator <b>{e(m.get('investigator', ''))}</b> · "
             f"generated {e(_short(d['generated']))} · all times UTC</div></div><div class='sp'></div>"
             f"<div class='tools'>{explorer_link}"
             f"<button class='btn' id='theme' onclick='tt()' title='Switch between dark and light'>◐ Theme</button></div></header>"]
    if m.get("description"):
        parts.append(f"<p>{e(m['description'])}</p>")
    parts.append("<div class='cards'>"
                 f"<div class='card'><span class='mute'>Evidence</span><b>{len(d['evidence'])}</b></div>"
                 f"<div class='card'><span class='mute'>Findings</span><b>{len(d['findings'])}</b>"
                 f"<span class='mute'>{sev_counts['critical']} critical · {sev_counts['high']} high</span></div>"
                 f"<div class='card'><span class='mute'>Timeline events</span><b>{d['timeline']['events']:,}</b></div>"
                 f"<div class='card'><span class='mute'>Custody chain</span><b class='{'ok' if cust_ok else 'bad'}'>"
                 f"{'Intact' if cust_ok else 'BROKEN'}</b><span class='mute'>{d['custody_entries']} entries</span></div></div>")
    colour = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info"}
    present = [(s, n) for s, n in sev_counts.items() if n]
    if present:
        parts.append("<div class='bar'>" + "".join(f"<i style='flex:{n};background:var(--{colour[s]})'></i>" for s, n in present)
                     + "</div><div class='key mute'>" + "".join(
                         f"<span><i style='background:var(--{colour[s]})'></i>{n} {s}</span>" for s, n in present) + "</div>")
    parts.append("<nav class='toc' aria-label='Report sections'>" + "".join(
        f"<a href='#{i}'>{t}</a>" for i, t in (("evidence", "Evidence"), ("findings", "Findings"), ("timeline", "Timeline"),
                                               ("limitations", "Limitations"), ("custody", "Chain of custody"),
                                               ("commands", "Commands"))) + "</nav>")

    parts.append("<section id='evidence'><h2>Evidence register</h2><p class='lead'>What was examined, and whether it still matches its original hashes.</p><table><tr><th>ID</th><th>Item</th><th>Kind</th><th>Size</th><th>Hashes at intake</th><th>Integrity</th></tr>")
    for ev in d["evidence"]:
        hs = "<br>".join(f"{a.upper()} <code>{e(v)}</code>" for a, v in sorted(ev["hashes"].items()))
        status = ev["verify"]
        cls = "ok" if status.startswith("MATCH") else ("bad" if "MISMATCH" in status else "mute")
        extra = " · matches supplied hash" if ev["expected"] else ""
        parts.append(f"<tr><td>{e(ev['id'])}</td><td>{e(ev['label'])}<br><code>{e(ev['path'])}</code></td><td>{e(ev['kind'])}</td>"
                     f"<td>{ev['size']:,}</td><td>{hs}</td><td class='{cls}'>{e(status)}{e(extra)}</td></tr>")
    parts.append("</table></section>")

    parts.append("<section id='findings'><h2>Findings</h2><p class='lead'>Most severe first. Open <i>Supporting artifacts</i> to see the proof.</p>")
    if not d["findings"]:
        parts.append("<p class='mute'>No findings recorded.</p>")
    for f in d["findings"]:
        links = "".join(f"<li>{e(ln['kind'])}: <code>{e(ln['ref'])}</code>{' (' + e(ln['source']) + ')' if ln['source'] else ''}"
                        f"{': ' + e(ln['note']) if ln['note'] else ''}</li>" for ln in f["links"][:25])
        more = f"<li class='mute'>and {len(f['links']) - 25} more</li>" if len(f["links"]) > 25 else ""
        warn = (f"<p class='mute'>Rated high with fewer than two independent sources (suggested: {f['suggested_confidence']}).</p>"
                if f["overclaimed"] else "")
        parts.append(f"<div class='f {e(f['severity'])}'><span class='badge s'>{e(f['severity'])}</span>"
                     f"<span class='badge'>confidence {e(f['confidence'])}</span><span class='badge'>{f['independent_sources']} source(s)</span>"
                     f"<h3 style='margin:8px 0'>{e(f['id'])} · {e(f['title'])}</h3>{warn}<p>{e(f['description'] or '')}</p>"
                     f"{'<details><summary>Supporting artifacts</summary><ul>' + links + more + '</ul></details>' if links else ''}</div>")

    parts.append("</section><section id='timeline'><h2>Timeline highlights</h2><p class='lead'>Non-filesystem events and deletions. Full timeline: exports/timeline.csv</p>"
                 "<input id='q' aria-label='Filter the timeline' placeholder='Filter the timeline: a user, file or address' oninput='flt()'><div class='scroll'><table id='tl'>"
                 "<tr><th>Time (UTC)</th><th>Artifact</th><th>Action</th><th>Subject</th><th>Detail</th></tr>")
    for ev in d["highlights"]:
        parts.append(f"<tr><td class='t'><code title='{e(ev['ts_utc'])}'>{e(_short(ev['ts_utc']))}</code></td><td>{e(ev['artifact'])}</td><td>{e(ev['action'])}</td>"
                     f"<td>{e(str(ev['subject'] or ''))}</td><td>{e(str(ev['detail'] or ''))[:200]}</td></tr>")
    parts.append("</table></div></section>")

    parts.append("<section id='limitations'><h2>Limitations</h2><p class='lead'>What was not examined, or could not be.</p><ol>" + "".join(f"<li>{e(t)}</li>" for t in d["limitations"]) + "</ol></section>"
                 if d["limitations"] else "<section id='limitations'><h2>Limitations</h2><p class='bad'>None recorded. State what was not examined.</p></section>")
    parts.append("<section id='custody'><h2>Chain of custody</h2>")
    if d["custody_problems"]:
        parts.append("<p class='bad'>The chain is broken:</p><ul>" + "".join(f"<li class='bad'>{e(p)}</li>" for p in d["custody_problems"]) + "</ul>")
    else:
        parts.append(f"<p class='ok'>Intact: all {d['custody_entries']} entries link to the one before.</p>")
    parts.append("<div class='scroll'><table><tr><th>#</th><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Evidence</th><th>Entry hash</th></tr>")
    for c in d["custody_log"]:
        parts.append(f"<tr><td>{c['seq']}</td><td class='t'><code title='{e(c['ts_utc'])}'>{e(_short(c['ts_utc']))}</code></td><td>{e(c['actor'] or '')}</td><td>{e(c['action'])}</td>"
                     f"<td>{e(c['evidence_id'] or '')}</td><td><code title='{e(c['entry_hash'])}'>{e(c['entry_hash'][:16])}</code></td></tr>")
    parts.append("</table></div></section>")

    parts.append("<section id='commands'><h2>Appendix: commands executed</h2><p class='lead'>Every external tool that ran, so the work can be repeated.</p><div class='scroll'><table><tr><th>#</th><th>Started (UTC)</th><th>Command</th><th>Exit</th><th>Output SHA-256</th></tr>")
    for c in d["commands"]:
        parts.append(f"<tr><td>{c['id']}</td><td class='t'><code>{e(_short(c['started_utc']))}</code></td><td><code>{e(' '.join(json.loads(c['argv'])))}</code></td>"
                     f"<td>{'' if c['exit_code'] is None else c['exit_code']}</td><td><code>{e((c['stdout_sha256'] or '')[:16])}</code></td></tr>")
    if not d["commands"]:
        parts.append("<tr><td colspan='5' class='mute'>None.</td></tr>")
    parts.append("</table></div></section>")
    parts.append(f"<footer>Generated by MIHx01 DF v{__version__} · built by {e(AUTHOR)}</footer></main>"
                 "<script>function flt(){const q=document.getElementById('q').value.toLowerCase();"
                 "for(const r of document.querySelectorAll('#tl tr:not(:first-child)'))r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}"
                 "function st(t){document.documentElement.dataset.theme=t;try{localStorage.setItem('mihx01-theme',t)}catch(e){}}"
                 "function tt(){st(document.documentElement.dataset.theme==='dark'?'light':'dark')}"
                 "(function(){let t;try{t=localStorage.getItem('mihx01-theme')}catch(e){}"
                 "st(t||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark'))})();</script>"
                 "</body></html>")
    return "".join(parts)


def generate(case: Case, formats: tuple[str, ...] = ("md", "html")) -> list[Path]:
    d = collect(case)
    if "html" in formats:  # the HTML report links to the Explorer; write it beside the report so the link resolves
        try:
            from .modules import explorer
            explorer.write(case, case.root / "reports" / "explorer.html")
        except Exception:
            d["has_explorer"] = False
    out = []
    stamp = d["generated"][:19].replace(":", "").replace("-", "")
    for fmt in formats:
        path = case.root / "reports" / f"report-{stamp}.{fmt}"
        path.write_text(to_markdown(d) if fmt == "md" else to_html(d), encoding="utf-8")
        out.append(path)
    case.log("report.generate", None, {"files": [str(p.name) for p in out]})
    return out
