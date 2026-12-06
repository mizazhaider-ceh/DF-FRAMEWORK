"""Folder tools: hash a tree (and compare two trees), and a MACB timeline of a folder."""

from __future__ import annotations

import csv
import hashlib
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ...core.timeutil import iso

ALGOS = ("md5", "sha1", "sha256", "sha512")


def hash_tree(root: str | Path, algo: str = "sha256", progress: Callable[[str], None] | None = None) -> dict[str, tuple[str, int]]:
    """relative path -> (digest, size). A single file is hashed on its own."""
    if algo not in ALGOS:
        raise ValueError(f"algorithm must be one of {', '.join(ALGOS)}")
    r = Path(root)
    files = [r] if r.is_file() else sorted(x for x in r.rglob("*") if x.is_file())
    out = {}
    for f in files:
        h = hashlib.new(algo)
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        rel = f.name if r.is_file() else str(f.relative_to(r))
        out[rel] = (h.hexdigest(), f.stat().st_size)
        if progress:
            progress(rel)
    return out


def compare(a: dict[str, tuple[str, int]], b: dict[str, tuple[str, int]]) -> dict[str, list[str]]:
    """identical / changed / only_a / only_b, plus moved: same content under another name."""
    res = {"identical": [], "changed": [], "only_a": [], "only_b": [], "moved": []}
    for k in sorted(set(a) | set(b)):
        if k in a and k in b:
            res["identical" if a[k][0] == b[k][0] else "changed"].append(k)
        elif k in a:
            res["only_a"].append(k)
        else:
            res["only_b"].append(k)
    by_hash_b = {}
    for k in res["only_b"]:
        by_hash_b.setdefault(b[k][0], []).append(k)
    for k in list(res["only_a"]):
        if a[k][0] in by_hash_b:
            res["moved"].append(f"{k} → {by_hash_b[a[k][0]][0]}")
    return res


@dataclass
class Stamp:
    ts_utc: str
    action: str
    path: str
    size: int


def _utc(t: float) -> str:
    return iso(datetime.fromtimestamp(t, timezone.utc))


def folder_timeline(root: str | Path) -> list[Stamp]:
    """Modified / accessed / changed (or created on Windows) / born times of every file and folder.
    Run it on a read-only mount: copying files to examine them changes their times."""
    r = Path(root)
    out = []
    for dirpath, dirnames, filenames in os.walk(r):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            try:
                st = p.stat(follow_symlinks=False)
            except OSError:
                continue
            rel = str(p.relative_to(r)) + ("/" if p.is_dir() else "")
            ctime_label = "created" if os.name == "nt" else "metadata changed"
            out += [Stamp(_utc(st.st_mtime), "modified", rel, st.st_size),
                    Stamp(_utc(st.st_atime), "accessed", rel, st.st_size),
                    Stamp(_utc(st.st_ctime), ctime_label, rel, st.st_size)]
            birth = getattr(st, "st_birthtime", None)
            if birth:
                out.append(Stamp(_utc(birth), "born", rel, st.st_size))
    return sorted(out, key=lambda s: (s.ts_utc, s.path))


def macb(stamps: list[Stamp]) -> list[tuple[str, str, str, int]]:
    """Collapse identical times per path into M/A/C/B flags: (ts, flags, path, size)."""
    letter = {"modified": "m", "accessed": "a", "metadata changed": "c", "created": "b", "born": "b"}
    grouped: dict[tuple[str, str], set[str]] = {}
    sizes = {}
    for s in stamps:
        grouped.setdefault((s.ts_utc, s.path), set()).add(letter[s.action])
        sizes[s.path] = s.size
    return [(ts, "".join(c if c in f else "." for c in "macb"), p, sizes[p]) for (ts, p), f in sorted(grouped.items())]


def write_csv(rows: list[tuple], header: list[str], out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return out
