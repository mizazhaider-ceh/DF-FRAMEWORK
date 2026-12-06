"""The Sleuth Kit: parsers for mmls / fls body output, and file-slack extraction."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone

from ..core.timeutil import iso

_MMLS = re.compile(r"^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$")


@dataclass
class MmlsRow:
    slot: str
    start: int
    end: int
    length: int
    desc: str

    @property
    def is_partition(self) -> bool:
        return bool(re.fullmatch(r"\d+:\d+", self.slot))


def parse_mmls(text: str) -> list[MmlsRow]:
    rows = []
    for line in text.splitlines():
        m = _MMLS.match(line)
        if m:
            rows.append(MmlsRow(m.group(2), int(m.group(3)), int(m.group(4)), int(m.group(5)), m.group(6).strip()))
    return rows


@dataclass
class BodyEntry:
    name: str
    inode: str
    mode: str
    size: int
    atime: int
    mtime: int
    ctime: int
    crtime: int

    @property
    def deleted(self) -> bool:
        return self.name.endswith("(deleted)") or "(deleted-realloc)" in self.name

    @property
    def is_dir(self) -> bool:
        return self.mode.startswith("d/")

    @property
    def is_ads(self) -> bool:
        # NTFS alternate data stream: 'file:stream' after the last path separator,
        # excluding NTFS metadata names like '$Secure:$SDS'
        leaf = self.name.rsplit("/", 1)[-1].replace(" (deleted)", "")
        return ":" in leaf and not leaf.startswith("$")

    @property
    def clean_name(self) -> str:
        return re.sub(r" \((deleted|deleted-realloc)\)$", "", self.name)


def parse_body(text: str) -> list[BodyEntry]:
    """fls -m output (mactime body v3): MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime"""
    out = []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) < 11:
            continue
        try:
            out.append(BodyEntry(parts[1], parts[2], parts[3], int(parts[6]), int(parts[7]),
                                 int(parts[8]), int(parts[9]), int(parts[10])))
        except ValueError:
            continue
    return out


def body_to_events(entries: list[BodyEntry], label: str) -> list[dict]:
    """MACB timestamps -> timeline events (one per distinct timestamp, MACB flags combined)."""
    events = []
    for e in entries:
        stamps: dict[int, str] = {}
        for flag, ts in (("m", e.mtime), ("a", e.atime), ("c", e.ctime), ("b", e.crtime)):
            if ts > 0:
                stamps[ts] = stamps.get(ts, "") + flag
        for ts, flags in stamps.items():
            macb = "".join(f if f in flags else "." for f in "macb")
            events.append({
                "ts_utc": iso(datetime.fromtimestamp(ts, timezone.utc)),
                "artifact": "filesystem",
                "action": f"{macb}{' deleted' if e.deleted else ''}",
                "subject": e.clean_name,
                "detail": f"{label} inode={e.inode} size={e.size} mode={e.mode}",
                "ref": f"{label}:{e.inode}",
            })
    return events


def extract_slack(image: str, offset: int, inode: str, size: int, fstype: str | None = None,
                  timeout: int = 60) -> bytes:
    """Bytes past the logical end of a file inside its last cluster (icat -s)."""
    argv = ["icat", "-s", "-o", str(offset)] + (["-f", fstype] if fstype else []) + [image, inode]
    proc = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        return b""
    return proc.stdout[size:]


_PRINTABLE = re.compile(rb"[\x20-\x7e\t\r\n]{6,}")
_PRINTABLE16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def interesting_strings(data: bytes, limit: int = 20) -> list[str]:
    out = [m.group().decode("ascii").strip() for m in _PRINTABLE.finditer(data)]
    out += [m.group().decode("utf-16-le").strip() for m in _PRINTABLE16.finditer(data)]
    return [s for s in out if s][:limit]
