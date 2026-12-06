"""The Case Explorer: one self-contained, offline HTML page built from the case database.

Views (all from real case data, nothing invented): Overview, Findings graph, Timeline,
Investigation path (findings ordered by the times of the events that support them), Evidence map
(evidence → what was read from it → findings) and Chain of custody (every entry re-verified here).
Dark and light themes, a shared details panel, search, filters, zoom / pan / fit / fullscreen.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from ..core.case import GENESIS, Case, _canonical
from ..core.hashing import sha256_bytes
from ..core.timeutil import iso, now_utc
from . import graph

TEMPLATE = Path(__file__).resolve().parent.parent / "assets" / "explorer.html"
MAX_EVENTS = 25000
MAX_HITS = 5000
VIEWS = ("overview", "graph", "timeline", "path", "map", "custody")


def _verify_status(case: Case, eid: str) -> dict:
    rows = case.db.execute("SELECT computed_utc, algo, value FROM hashes WHERE evidence_id = ? AND role = 'verify' "
                           "ORDER BY computed_utc DESC", (eid,)).fetchall()
    if not rows:
        return {"state": "unverified", "when": None}
    last = rows[0]["computed_utc"]
    latest = {r["algo"]: r["value"] for r in rows if r["computed_utc"] == last}
    orig = case.hashes(eid)
    ok = all(orig.get(a) == v for a, v in latest.items())
    return {"state": "match" if ok else "mismatch", "when": last}


def _custody(case: Case) -> dict:
    """Every entry with its own verdict: does it link to the previous one, is its content unchanged."""
    out, prev = [], GENESIS
    for i, r in enumerate(case.db.execute("SELECT * FROM custody ORDER BY seq"), start=1):
        detail = json.loads(r["detail"])
        entry = {"seq": r["seq"], "ts_utc": r["ts_utc"], "actor": r["actor"], "action": r["action"],
                 "evidence_id": r["evidence_id"], "detail": detail}
        expect = sha256_bytes(prev.encode() + _canonical(entry))
        out.append({**entry, "prev": r["prev_hash"], "hash": r["entry_hash"],
                    "link_ok": r["prev_hash"] == prev, "content_ok": r["entry_hash"] == expect, "seq_ok": r["seq"] == i})
        prev = r["entry_hash"]
    problems = case.verify_custody()
    return {"intact": not problems, "problems": problems, "entries": out}


def collect(case: Case) -> dict:
    meta = case.meta
    evidence = []
    for e in case.evidence():
        evidence.append({"id": e.id, "label": e.label, "kind": e.kind, "size": e.size, "added": e.added_utc,
                         "original": e.original or e.path, "copy": e.copy, "tz": e.source_tz, "notes": e.notes,
                         "writable": e.writable, "hashes": case.hashes(e.id), "copy_hashes": case.hashes(e.id, "copy"),
                         "expected": case.hashes(e.id, "expected"), "verify": _verify_status(case, e.id)})
    total_events = case.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    events = [{"id": r["id"], "ts": r["ts_utc"], "source": r["source"], "artifact": r["artifact"],
               "action": r["action"], "subject": r["subject"], "detail": r["detail"], "evidence": r["evidence_id"],
               "ref": r["ref"]} for r in case.db.execute("SELECT * FROM events ORDER BY ts_utc, id LIMIT ?",
                                                         (MAX_EVENTS,))]
    ev_ts = {e["id"]: e["ts"] for e in events}
    findings = []
    for f in case.findings():
        event_ids = [int(l["ref"]) for l in f["links"] if l["kind"] == "event" and str(l["ref"]).isdigit()]
        times = sorted(ev_ts[i] for i in event_ids if i in ev_ts)
        findings.append({"id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
                         "description": f["description"], "created": f["created_utc"], "origin": f["origin"],
                         "sources": f["independent_sources"], "links": f["links"], "events": event_ids,
                         "evidence": sorted({l["ref"] for l in f["links"] if l["kind"] == "evidence"}),
                         "first": times[0] if times else None, "last": times[-1] if times else None})
    total_hits = case.db.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    hits = [dict(r) for r in case.db.execute("SELECT indicator, kind, evidence_id, file, offset, encoding, context "
                                             "FROM hits ORDER BY indicator, evidence_id LIMIT ?", (MAX_HITS,))]
    commands = [dict(r) for r in case.db.execute(
        "SELECT id, label, argv, started_utc, ended_utc, exit_code, evidence_id, stdout_sha256 FROM commands ORDER BY id")]
    return {
        "case": {"name": meta.get("name", ""), "investigator": meta.get("investigator", ""),
                 "created": meta.get("created_utc", ""), "description": meta.get("description", ""),
                 "root": str(case.root), "generated": iso(now_utc())},
        "evidence": evidence, "findings": findings, "events": events, "events_total": total_events,
        "hits": hits, "hits_total": total_hits, "commands": commands, "limitations": case.limitations(),
        "custody": _custody(case), "graph": graph.build(case),
        "severity": dict(Counter(f["severity"] for f in findings)),
    }


def write(case: Case, out: str | Path | None = None, view: str = "overview") -> Path:
    out = Path(out) if out else case.root / "reports" / "explorer.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(collect(case), default=str, ensure_ascii=False).replace("</", "<\\/")
    page = (TEMPLATE.read_text(encoding="utf-8")
            .replace("__TITLE__", html.escape(case.meta.get("name", "case")))
            .replace("__VIEW__", view if view in VIEWS else "overview")
            .replace("/*__DATA__*/null", data))
    out.write_text(page, encoding="utf-8")
    return out
