"""Run external forensic tools reproducibly.

Every run is recorded in case.db: argv, start/end time, exit code, and the SHA-256
of the saved stdout. That record becomes the report's command appendix, so the
"what did I run and what did it say" question is always answerable.
Commands are passed as argv lists, never through a shell.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .case import Case
from .hashing import hash_file
from .timeutil import iso, now_utc


class ToolMissing(Exception):
    pass


@dataclass
class Run:
    id: int
    argv: list[str]
    exit_code: int
    stdout_path: Path
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def text(self, errors: str = "replace") -> str:
        return self.stdout_path.read_text(encoding="utf-8", errors=errors)


def which(tool: str) -> str | None:
    return shutil.which(tool)


def require(tool: str) -> str:
    path = which(tool)
    if not path:
        raise ToolMissing(f"'{tool}' is not installed or not on PATH (see 'mihx01 doctor')")
    return path


def run(case: Case, argv: list[str], label: str, evidence_id: str | None = None,
        timeout: int | None = None, cwd: str | None = None) -> Run:
    require(argv[0])
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", label)[:60]
    started = iso(now_utc())
    with case.tx():
        cur = case.db.execute(
            "INSERT INTO commands (label, argv, cwd, started_utc, evidence_id) VALUES (?, ?, ?, ?, ?)",
            (label, json.dumps(argv), cwd, started, evidence_id))
        cid = cur.lastrowid
    out_path = case.root / "logs" / f"cmd-{cid:04d}-{safe}.out"
    try:
        with out_path.open("wb") as out:
            proc = subprocess.run(argv, stdout=out, stderr=subprocess.PIPE, timeout=timeout, cwd=cwd, check=False)
        code, stderr = proc.returncode, proc.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        code, stderr = -9, f"timeout after {timeout}s: {exc}"
    digest = hash_file(out_path, ("sha256",)).digests["sha256"]
    with case.tx():
        case.db.execute(
            "UPDATE commands SET ended_utc = ?, exit_code = ?, stdout_path = ?, stdout_sha256 = ?, stderr_tail = ? "
            "WHERE id = ?",
            (iso(now_utc()), code, str(out_path.relative_to(case.root)), digest, stderr[-2000:], cid))
    case.log("tool.run", evidence_id, {"command_id": cid, "argv": argv, "exit_code": code, "stdout_sha256": digest})
    return Run(cid, argv, code, out_path, stderr)


def record_manual(case: Case, label: str, argv: list[str], note: str = "") -> int:
    """Record a step done outside the engine (e.g. EZ tools run on the Windows host)."""
    now = iso(now_utc())
    with case.tx():
        cur = case.db.execute(
            "INSERT INTO commands (label, argv, started_utc, ended_utc, exit_code, stderr_tail) "
            "VALUES (?, ?, ?, ?, NULL, ?)", (label, json.dumps(argv), now, now, note))
    case.log("tool.manual", None, {"command_id": cur.lastrowid, "argv": argv, "note": note})
    return cur.lastrowid
