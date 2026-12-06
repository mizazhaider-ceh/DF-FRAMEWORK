"""The case: one folder, one SQLite database, one hash-chained custody log.

Layout of a case folder:
    case.db          all structured data (evidence, hashes, events, findings, commands)
    custody.jsonl    append-only mirror of the custody chain (tamper evident)
    logs/            raw stdout of every external tool run (hash recorded in case.db)
    exports/         parsed outputs and timelines
    reports/         generated reports

Evidence is never modified. By default intake makes a working copy inside the case
(evidence/<id>/), hashes the original while copying, re-reads the copy and proves it identical;
every analysis then runs on the copy. --in-place skips the copy and works on the original.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .hashing import DEFAULT_ALGOS, copy_hashed, hash_file, parse_expected, sha256_bytes
from .timeutil import iso, now_utc

SCHEMA_VERSION = 1
GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, label TEXT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL,
    size INTEGER NOT NULL, added_utc TEXT NOT NULL, writable INTEGER NOT NULL,
    source_tz TEXT NOT NULL DEFAULT 'UTC', notes TEXT
);
CREATE TABLE IF NOT EXISTS hashes (
    evidence_id TEXT NOT NULL REFERENCES evidence(id), role TEXT NOT NULL,
    algo TEXT NOT NULL, value TEXT NOT NULL, computed_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody (
    seq INTEGER PRIMARY KEY, ts_utc TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    evidence_id TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY, label TEXT NOT NULL, argv TEXT NOT NULL, cwd TEXT,
    started_utc TEXT NOT NULL, ended_utc TEXT, exit_code INTEGER,
    stdout_path TEXT, stdout_sha256 TEXT, stderr_tail TEXT, evidence_id TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts_utc TEXT NOT NULL, source TEXT NOT NULL, artifact TEXT NOT NULL,
    action TEXT NOT NULL, subject TEXT, detail TEXT, evidence_id TEXT, ref TEXT,
    key TEXT UNIQUE  -- content hash: re-ingesting the same artifact adds nothing
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts_utc);
CREATE TABLE IF NOT EXISTS hits (
    id INTEGER PRIMARY KEY, indicator TEXT NOT NULL, kind TEXT NOT NULL, evidence_id TEXT,
    file TEXT NOT NULL, offset INTEGER NOT NULL, encoding TEXT NOT NULL, context TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
    description TEXT, created_utc TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'analyst'
);
CREATE TABLE IF NOT EXISTS finding_links (
    finding_id TEXT NOT NULL REFERENCES findings(id), kind TEXT NOT NULL,
    ref TEXT NOT NULL, source TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS limitations (id INTEGER PRIMARY KEY, text TEXT NOT NULL);
"""
# added after schema 1; created on open, so older cases gain it too
WORKING_COPIES = """CREATE TABLE IF NOT EXISTS working_copies (
    evidence_id TEXT PRIMARY KEY REFERENCES evidence(id), path TEXT NOT NULL, made_utc TEXT NOT NULL)"""

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")


class CaseError(Exception):
    pass


@dataclass
class Evidence:
    id: str
    label: str
    path: str
    kind: str
    size: int
    added_utc: str
    writable: bool
    source_tz: str
    notes: str | None
    original: str = ""          # where the evidence came from
    copy: str | None = None     # the verified working copy (path above points here when there is one)

    @property
    def in_place(self) -> bool:
        return self.copy is None


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Case:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        db = self.root / "case.db"
        if not db.exists():
            raise CaseError(f"no case at {self.root} (case.db missing); run 'mihx01 case new' first")
        self.db = sqlite3.connect(db)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute(WORKING_COPIES)
        self.db.commit()

    # ------------------------------------------------------------------ setup
    @classmethod
    def create(cls, root: str | Path, name: str, investigator: str, description: str = "") -> "Case":
        root = Path(root)
        if (root / "case.db").exists():
            raise CaseError(f"a case already exists at {root}")
        for sub in ("logs", "exports", "reports"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(root / "case.db")
        con.executescript(SCHEMA)
        con.execute(WORKING_COPIES)
        meta = {
            "schema_version": str(SCHEMA_VERSION),
            "name": name,
            "investigator": investigator,
            "description": description,
            "created_utc": iso(now_utc()),
        }
        con.executemany("INSERT INTO meta VALUES (?, ?)", meta.items())
        con.commit()
        con.close()
        case = cls(root)
        case.log("case.create", detail={"name": name, "investigator": investigator})
        return case

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "Case":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self.db
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    @property
    def meta(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.db.execute("SELECT key, value FROM meta")}

    def set_meta(self, key: str, value: str) -> None:
        with self.tx():
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    # ---------------------------------------------------------------- custody
    def log(self, action: str, evidence_id: str | None = None, detail: dict | None = None) -> str:
        """Append one entry to the hash-chained custody log. Returns the entry hash."""
        actor = self.meta.get("investigator", "unknown")
        row = self.db.execute("SELECT seq, entry_hash FROM custody ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (row["seq"] + 1) if row else 1
        prev = row["entry_hash"] if row else GENESIS
        entry = {
            "seq": seq,
            "ts_utc": iso(now_utc()),
            "actor": actor,
            "action": action,
            "evidence_id": evidence_id,
            "detail": detail or {},
        }
        entry_hash = sha256_bytes(prev.encode() + _canonical(entry))
        with self.tx():
            self.db.execute(
                "INSERT INTO custody VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (seq, entry["ts_utc"], actor, action, evidence_id, json.dumps(entry["detail"], sort_keys=True),
                 prev, entry_hash),
            )
        with (self.root / "custody.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({**entry, "prev_hash": prev, "entry_hash": entry_hash}, sort_keys=True) + "\n")
        return entry_hash

    def verify_custody(self) -> list[str]:
        """Recompute the chain from case.db and compare with custody.jsonl. Returns problems."""
        problems: list[str] = []
        prev = GENESIS
        db_rows = list(self.db.execute("SELECT * FROM custody ORDER BY seq"))
        for i, r in enumerate(db_rows, start=1):
            if r["seq"] != i:
                problems.append(f"custody seq gap: expected {i}, found {r['seq']}")
            entry = {
                "seq": r["seq"], "ts_utc": r["ts_utc"], "actor": r["actor"], "action": r["action"],
                "evidence_id": r["evidence_id"], "detail": json.loads(r["detail"]),
            }
            expect = sha256_bytes(prev.encode() + _canonical(entry))
            if r["prev_hash"] != prev:
                problems.append(f"entry {r['seq']}: prev_hash does not link to entry {r['seq'] - 1}")
            if r["entry_hash"] != expect:
                problems.append(f"entry {r['seq']}: content was altered (hash mismatch)")
            prev = r["entry_hash"]
        jl = self.root / "custody.jsonl"
        mirror = [json.loads(line) for line in jl.read_text(encoding="utf-8").splitlines() if line.strip()] if jl.exists() else []
        if len(mirror) != len(db_rows):
            problems.append(f"custody.jsonl has {len(mirror)} entries, case.db has {len(db_rows)}")
        for m, r in zip(mirror, db_rows):
            if m.get("entry_hash") != r["entry_hash"]:
                problems.append(f"entry {r['seq']}: custody.jsonl and case.db disagree")
        return problems

    # --------------------------------------------------------------- evidence
    def _next_id(self, table: str, prefix: str, width: int = 4) -> str:
        n = self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] + 1
        while True:
            cand = f"{prefix}-{n:0{width}d}"
            if not self.db.execute(f"SELECT 1 FROM {table} WHERE id = ?", (cand,)).fetchone():
                return cand
            n += 1

    def add_evidence(
        self,
        path: str | Path,
        kind: str,
        label: str | None = None,
        expected: list[str] | None = None,
        source_tz: str = "UTC",
        notes: str | None = None,
        copy_to: str | Path | None = None,
        progress=None,
        work_copy: bool = False,
    ) -> tuple[Evidence, list[str]]:
        """Register an evidence file.

        work_copy=True (what the CLI and workbench do by default): copy the original into
        <case>/evidence/<id>/ while hashing it, re-read the copy, prove it identical, and analyse
        the copy from then on. copy_to=DIR does the same into a folder of your choice.
        Neither: hash the original and analyse it in place.
        Returns (evidence, warnings). Raises CaseError on a hash mismatch."""
        p = Path(path).resolve()
        if not p.is_file():
            raise CaseError(f"evidence file not found: {p}")
        if self.db.execute("SELECT id FROM evidence WHERE path = ?", (str(p),)).fetchone():
            raise CaseError(f"already registered: {p}")
        warnings: list[str] = []
        writable = os.access(p, os.W_OK)
        if writable:
            warnings.append(f"{p.name} is writable; set it read-only (chmod a-w / attrib +R) to protect it")

        algos = DEFAULT_ALGOS + tuple(
            a for a, _ in (parse_expected(e) for e in (expected or [])) if a not in DEFAULT_ALGOS)
        eid = self._next_id("evidence", "EV")
        dest: Path | None = None
        if copy_to is not None or work_copy:
            base = Path(copy_to) if copy_to is not None else self.root / "evidence" / eid
            dest = base / p.name if (base.is_dir() or copy_to is None) else base
            if dest.exists():
                raise CaseError(f"working copy target already exists: {dest}")
            need = p.stat().st_size
            free = shutil.disk_usage(dest.parent if dest.parent.exists() else self.root).free
            if need > free - 64 * 1024 * 1024:
                raise CaseError(f"not enough space for a working copy of {p.name} ({need:,} bytes, "
                                f"{free:,} free at {dest.parent}); free space, pick another folder with "
                                f"copy_to, or work in place")
            # one read of the original: hash it while writing the copy
            result = copy_hashed(p, dest, algos, progress)
        else:
            result = hash_file(p, algos, progress)
        mismatches = []
        for spec in expected or []:
            algo, value = parse_expected(spec)
            if not result.matches(algo, value):
                mismatches.append(f"{algo}: expected {value}, computed {result.digests.get(algo)}")
        if mismatches:
            self.log("evidence.hash_mismatch", detail={"path": str(p), "mismatches": mismatches})
            if dest is not None:
                _remove_copy(dest)
            raise CaseError("hash mismatch, evidence NOT registered:\n  " + "\n  ".join(mismatches))

        now = iso(now_utc())
        ev = Evidence(eid, label or p.name, str(p), kind, result.size, now, writable, source_tz, notes, str(p))
        with self.tx():
            self.db.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ev.id, ev.label, ev.path, ev.kind, ev.size, ev.added_utc, int(ev.writable), ev.source_tz, ev.notes),
            )
            for algo, value in result.digests.items():
                self.db.execute("INSERT INTO hashes VALUES (?, 'original', ?, ?, ?)", (eid, algo, value, now))
            for spec in expected or []:
                algo, value = parse_expected(spec)
                self.db.execute("INSERT INTO hashes VALUES (?, 'expected', ?, ?, ?)", (eid, algo, value, now))
        self.log("evidence.add", eid, {"path": str(p), "kind": kind, "size": result.size,
                                       "hashes": result.digests, "expected_verified": len(expected or [])})

        if dest is not None:
            copy = hash_file(dest, result.digests.keys(), progress)  # re-read: the proof
            same = copy.digests == result.digests
            with self.tx():
                for algo, value in copy.digests.items():
                    self.db.execute("INSERT INTO hashes VALUES (?, 'copy', ?, ?, ?)", (eid, algo, value, iso(now_utc())))
                if same:
                    self.db.execute("INSERT INTO working_copies VALUES (?, ?, ?)", (eid, str(dest.resolve()), iso(now_utc())))
            self.log("evidence.working_copy", eid, {"copy": str(dest.resolve()), "identical": same,
                                                    "sha256": copy.digests.get("sha256")})
            if not same:
                raise CaseError(f"working copy {dest} does NOT match the original; analysis stays on the original")
            ev.path, ev.copy = str(dest.resolve()), str(dest.resolve())
        return ev, warnings

    def evidence(self, eid: str | None = None) -> list[Evidence]:
        q = ("SELECT e.*, w.path AS copy FROM evidence e LEFT JOIN working_copies w ON w.evidence_id = e.id"
             + (" WHERE e.id = ?" if eid else "") + " ORDER BY e.id")
        rows = self.db.execute(q, (eid,) if eid else ())
        return [Evidence(r["id"], r["label"], r["copy"] or r["path"], r["kind"], r["size"], r["added_utc"],
                         bool(r["writable"]), r["source_tz"], r["notes"], r["path"], r["copy"]) for r in rows]

    def get_evidence(self, eid: str) -> Evidence:
        found = self.evidence(eid)
        if not found:
            raise CaseError(f"unknown evidence id {eid}")
        return found[0]

    def hashes(self, eid: str, role: str = "original") -> dict[str, str]:
        rows = self.db.execute("SELECT algo, value FROM hashes WHERE evidence_id = ? AND role = ?", (eid, role))
        return {r["algo"]: r["value"] for r in rows}

    def verify_evidence(self, eid: str, progress=None, original: bool = False) -> tuple[bool, dict[str, tuple[str, str]]]:
        """Re-hash what the analysis uses (the working copy, or the original when in place) and
        compare with the hashes taken at intake. original=True re-hashes the original instead."""
        ev = self.get_evidence(eid)
        recorded = self.hashes(eid)
        target = ev.original if original else ev.path
        if not Path(target).is_file():
            raise CaseError(f"{eid}: {target} is not reachable (unplugged or moved?)")
        now = hash_file(target, recorded.keys(), progress)
        diff = {a: (recorded[a], now.digests[a]) for a in recorded if recorded[a] != now.digests[a]}
        ok = not diff
        with self.tx():
            for algo, value in now.digests.items():
                self.db.execute("INSERT INTO hashes VALUES (?, 'verify', ?, ?, ?)", (eid, algo, value, iso(now_utc())))
        self.log("evidence.verify", eid, {"ok": ok, "changed": list(diff),
                                          "target": "original" if original or ev.in_place else "working copy"})
        return ok, diff

    # ----------------------------------------------------------------- events
    def add_events(self, events: list[dict], source: str, evidence_id: str | None = None) -> int:
        """Insert events; exact duplicates (same content from the same source) are skipped,
        so running an analysis twice never doubles the timeline. Returns the number added."""
        rows = []
        for e in events:
            if not e.get("ts_utc"):
                continue
            r = (e["ts_utc"], source, e["artifact"], e["action"], e.get("subject"), e.get("detail"),
                 e.get("evidence_id", evidence_id), e.get("ref"))
            rows.append(r + (sha256_bytes("\x1f".join("" if v is None else str(v) for v in r).encode())[:32],))
        before = self.db.total_changes
        with self.tx():
            self.db.executemany(
                "INSERT OR IGNORE INTO events (ts_utc, source, artifact, action, subject, detail, evidence_id, ref, key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        added = self.db.total_changes - before
        self.log("events.ingest", evidence_id, {"source": source, "count": added, "duplicates_skipped": len(rows) - added})
        return added

    def events(self, start: str | None = None, end: str | None = None, contains: str | None = None,
               limit: int | None = None) -> list[sqlite3.Row]:
        q, args = "SELECT * FROM events WHERE 1=1", []
        if start:
            q += " AND ts_utc >= ?"; args.append(start)
        if end:
            q += " AND ts_utc <= ?"; args.append(end)
        if contains:
            q += " AND (subject LIKE ? OR detail LIKE ? OR action LIKE ?)"
            args += [f"%{contains}%"] * 3
        q += " ORDER BY ts_utc, id"
        if limit:
            q += f" LIMIT {int(limit)}"
        return list(self.db.execute(q, args))

    # --------------------------------------------------------------- findings
    def add_finding(self, title: str, severity: str, confidence: str, description: str = "",
                    links: list[dict] | None = None, origin: str = "analyst") -> str:
        severity, confidence = severity.lower(), confidence.lower()
        if severity not in SEVERITIES:
            raise CaseError(f"severity must be one of {SEVERITIES}")
        if confidence not in CONFIDENCES:
            raise CaseError(f"confidence must be one of {CONFIDENCES}")
        if origin != "analyst":  # automated findings are idempotent: re-running a module does not duplicate them
            row = self.db.execute("SELECT id FROM findings WHERE title = ? AND origin = ?", (title, origin)).fetchone()
            if row:
                return row["id"]
        fid = self._next_id("findings", "F", 3)
        with self.tx():
            self.db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (fid, title, severity, confidence, description, iso(now_utc()), origin))
            for link in links or []:
                self.db.execute("INSERT INTO finding_links VALUES (?, ?, ?, ?, ?)",
                                (fid, link["kind"], str(link["ref"]), link.get("source"), link.get("note")))
        self.log("finding.add", None, {"id": fid, "title": title, "confidence": confidence, "links": len(links or [])})
        return fid

    def findings(self) -> list[dict]:
        out = []
        for f in self.db.execute("SELECT * FROM findings ORDER BY id"):
            links = [dict(r) for r in self.db.execute("SELECT * FROM finding_links WHERE finding_id = ?", (f["id"],))]
            sources = {l["source"] for l in links if l["source"]}
            out.append({**dict(f), "links": links, "independent_sources": len(sources)})
        return out

    def add_limitation(self, text: str) -> None:
        with self.tx():
            self.db.execute("INSERT INTO limitations (text) VALUES (?)", (text,))
        self.log("limitation.add", None, {"text": text})

    def limitations(self) -> list[str]:
        return [r["text"] for r in self.db.execute("SELECT text FROM limitations ORDER BY id")]


def suggest_confidence(independent_sources: int) -> str:
    """The triangulation rule from the labs: 3+ independent sources = high."""
    if independent_sources >= 3:
        return "high"
    if independent_sources == 2:
        return "medium"
    return "low"


def _remove_copy(dest: Path) -> None:
    try:
        os.chmod(dest, 0o644)
        dest.unlink()
        if not any(dest.parent.iterdir()):
            dest.parent.rmdir()
    except OSError:
        pass
