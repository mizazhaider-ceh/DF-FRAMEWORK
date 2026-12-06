"""Timeline export and pivots over the case's events table (all UTC)."""

from __future__ import annotations

import csv
import json
import re
from datetime import timedelta
from pathlib import Path

from .core.case import Case
from .core.timeutil import iso, parse_ts

FIELDS = ["ts_utc", "source", "artifact", "action", "subject", "detail", "evidence_id", "ref"]


def export(case: Case, fmt: str = "csv", out: str | Path | None = None, **filters) -> Path:
    rows = case.events(**filters)
    name = {"timesketch": "timeline-timesketch.csv", "l2t": "timeline-l2t.csv"}.get(fmt, f"timeline.{fmt}")
    out = Path(out) if out else case.root / "exports" / name
    if fmt == "csv":
        with out.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(FIELDS)
            for r in rows:
                w.writerow([r[f] for f in FIELDS])
    elif fmt == "jsonl":
        with out.open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps({f: r[f] for f in FIELDS}) + "\n")
    elif fmt == "timesketch":
        # Timesketch CSV import: message, datetime, timestamp_desc are required; the rest become attributes.
        with out.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["message", "datetime", "timestamp_desc", "artifact", "source", "subject", "evidence_id", "ref"])
            for r in rows:
                msg = " | ".join(str(x) for x in (r["subject"], r["detail"]) if x)
                w.writerow([msg or r["action"], r["ts_utc"], r["action"], r["artifact"], r["source"],
                            r["subject"], r["evidence_id"], r["ref"]])
    elif fmt == "l2t":
        # log2timeline / Plaso l2tcsv layout (UTC), readable by tools that accept Plaso CSV.
        with out.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["date", "time", "timezone", "MACB", "source", "sourcetype", "type", "user", "host",
                        "short", "desc", "version", "filename", "inode", "notes", "format", "extra"])
            for r in rows:
                t = parse_ts(r["ts_utc"])
                macb = r["action"] if re.fullmatch(r"[MACB.]{4}", r["action"] or "") else "...."
                w.writerow([t.strftime("%m/%d/%Y"), t.strftime("%H:%M:%S"), "UTC", macb,
                            r["artifact"].split(":")[0].upper(), r["artifact"], r["action"], "-", "-",
                            (r["subject"] or "")[:200], r["detail"] or r["subject"] or "", 2,
                            r["source"], "-", r["evidence_id"] or "-", "mihx01", f"ref:{r['ref'] or '-'}"])
    else:
        raise ValueError("format must be csv, jsonl, timesketch or l2t")
    case.log("timeline.export", None, {"path": str(out), "rows": len(rows), "filters": filters})
    return out


def around(case: Case, ts: str, minutes: float = 10, contains: str | None = None):
    """Everything within +/- minutes of a moment: the 'what else happened then' pivot."""
    t = parse_ts(ts)
    if t is None:
        raise ValueError(f"cannot parse time {ts!r}")
    d = timedelta(minutes=minutes)
    return case.events(start=iso(t - d), end=iso(t + d), contains=contains)


def summary(case: Case) -> dict:
    db = case.db
    total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    by_artifact = dict(db.execute(
        "SELECT artifact, COUNT(*) FROM events GROUP BY artifact ORDER BY COUNT(*) DESC").fetchall())
    span = db.execute("SELECT MIN(ts_utc), MAX(ts_utc) FROM events").fetchone()
    return {"events": total, "by_artifact": by_artifact, "first": span[0], "last": span[1]}
