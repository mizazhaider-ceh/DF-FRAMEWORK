"""Hash sets: flag known-bad files, filter known-good ones.

Accepts plain lists (one hash per line, '#' comments), CSV files with md5/sha1/sha256
columns (NSRL RDS, MalwareBazaar exports), and 'hash  filename' lines (sha256sum output).
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from ..core.hashing import hash_file

_HEX = re.compile(r"\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


@dataclass
class HashSet:
    name: str
    hashes: dict[str, str]  # hash -> label

    def __contains__(self, h: str) -> bool:
        return h.lower() in self.hashes

    def label(self, h: str) -> str:
        return self.hashes.get(h.lower(), "")


def load(path: str | Path, name: str | None = None) -> HashSet:
    p = Path(path)
    hashes: dict[str, str] = {}
    with p.open(encoding="utf-8", errors="replace", newline="") as fh:
        head = fh.readline()
        fh.seek(0)
        if "," in head and re.search(r"(?i)md5|sha1|sha256|sha-1|sha-256", head):
            for row in csv.DictReader(fh):
                label = row.get("FileName") or row.get("file_name") or row.get("signature") or row.get("ProductName") or ""
                for k, v in row.items():
                    if k and re.fullmatch(r"(?i)\"?(md5|sha-?1|sha-?256)(_hash)?\"?", k.strip()) and v and _HEX.fullmatch(v.strip()):
                        hashes[v.strip().lower()] = label
        else:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = _HEX.search(line)
                if m:
                    rest = line[m.end():].strip(" *\t")
                    hashes[m.group(1).lower()] = rest
    return HashSet(name or p.stem, hashes)


def scan(root: str | Path, bad: list[HashSet], good: list[HashSet] | None = None,
         max_size: int = 2 * 1024 ** 3) -> dict:
    root = Path(root)
    files = [root] if root.is_file() else [x for x in root.rglob("*") if x.is_file()]
    result = {"scanned": 0, "known_good": 0, "known_bad": [], "skipped_large": 0}
    for f in files:
        if f.stat().st_size > max_size:
            result["skipped_large"] += 1
            continue
        r = hash_file(f)
        result["scanned"] += 1
        values = r.digests.values()
        if good and any(v in g for g in good for v in values):
            result["known_good"] += 1
            continue
        for hs in bad:
            for algo, v in r.digests.items():
                if v in hs:
                    result["known_bad"].append({"file": str(f), "algo": algo, "hash": v, "set": hs.name,
                                                "label": hs.label(v)})
    return result


def match_events(events, bad: list[HashSet]) -> list[dict]:
    """Hashes already recorded in the timeline (e.g. Amcache SHA1) against known-bad sets."""
    out = []
    for e in events:
        for h in _HEX.findall(str(e["detail"] or "")):
            for hs in bad:
                if h.lower() in hs:
                    out.append({"event": e["id"], "subject": e["subject"], "hash": h.lower(), "set": hs.name,
                                "label": hs.label(h)})
    return out
