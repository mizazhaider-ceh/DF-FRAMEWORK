"""Strings with offsets, block entropy maps, and a hex view: three ways to look at raw bytes."""

from __future__ import annotations

import csv
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from ..auto import RX, B64

CHUNK = 16 * 1024 * 1024
FILTERS = ("url", "ip", "email", "path", "flag", "base64")


# ------------------------------------------------------------------ strings
@dataclass
class Str:
    offset: int
    encoding: str
    text: str
    tags: list[str]


def _tag(s: bytes) -> list[str]:
    tags = [k for k, rx in RX.items() if rx.search(s)]
    if B64.search(s):
        tags.append("base64")
    return tags


def strings(path: str | Path, min_len: int = 6, encodings: str = "both", only: list[str] | None = None,
            grep: str | None = None, limit: int = 100000) -> Iterator[Str]:
    """ASCII and UTF-16LE strings with their byte offsets, read in chunks (any file size)."""
    asc = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    wide = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len)
    g = re.compile(grep.encode(), re.I) if grep else None
    n = 0
    seen_tail = 0
    with Path(path).open("rb") as fh:
        base = 0
        while True:
            buf = fh.read(CHUNK + 4096)
            if not buf:
                break
            hits = []
            if encodings in ("both", "ascii"):
                hits += [(m.start(), "ascii", m.group(0)) for m in asc.finditer(buf)]
            if encodings in ("both", "utf16"):
                hits += [(m.start(), "utf-16le", m.group(0).replace(b"\x00", b"")) for m in wide.finditer(buf)]
            for k, enc, s in sorted(hits):
                if base + k < seen_tail or k >= CHUNK and len(buf) > CHUNK:
                    continue  # already reported / belongs to the next chunk
                tags = _tag(s)
                if only and not set(only) & set(tags):
                    continue
                if g and not g.search(s):
                    continue
                yield Str(base + k, enc, s.decode("latin-1"), tags)
                n += 1
                if n >= limit:
                    return
            seen_tail = base + min(len(buf), CHUNK)
            if len(buf) <= CHUNK:
                break
            base += CHUNK
            fh.seek(base)


def write_strings_csv(rows: list[Str], out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["offset", "offset_hex", "encoding", "tags", "text"])
        for r in rows:
            w.writerow([r.offset, f"0x{r.offset:x}", r.encoding, ";".join(r.tags), r.text])
    return out


# ------------------------------------------------------------------ entropy
def _h(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def classify(e: float) -> str:
    return ("empty / zeros" if e < 0.5 else "sparse / structured" if e < 3.5 else "text / code" if e < 5.5
            else "mixed / binary" if e < 7.2 else "compressed" if e < 7.8 else "encrypted / random")


def entropy_map(path: str | Path, block: int = 65536, max_blocks: int = 200000) -> list[tuple[int, float]]:
    out = []
    with Path(path).open("rb") as fh:
        off = 0
        while len(out) < max_blocks:
            b = fh.read(block)
            if not b:
                break
            out.append((off, round(_h(b), 3)))
            off += len(b)
    return out


def regions(blocks: list[tuple[int, float]], block: int) -> list[tuple[int, int, str, float]]:
    """Merge neighbouring blocks of the same class: (start, end, class, mean entropy)."""
    out: list[list] = []
    for off, e in blocks:
        c = classify(e)
        if out and out[-1][2] == c and out[-1][1] == off:
            out[-1][1] = off + block
            out[-1][3].append(e)
        else:
            out.append([off, off + block, c, [e]])
    return [(a, b, c, round(sum(es) / len(es), 2)) for a, b, c, es in out]


# ------------------------------------------------------------------ hex view
def find_all(path: str | Path, pattern: str, limit: int = 50) -> list[int]:
    """Offsets of a text or hex pattern ('hex:FFD8FF' or plain text, also searched as UTF-16LE)."""
    if pattern.lower().startswith("hex:"):
        needles = [bytes.fromhex(pattern[4:].replace(" ", ""))]
    else:
        needles = [pattern.encode(), pattern.encode("utf-16-le")]
    hits: list[int] = []
    with Path(path).open("rb") as fh:
        base = 0
        while len(hits) < limit:
            buf = fh.read(CHUNK + 256)
            if not buf:
                break
            for nd in needles:
                k = buf.find(nd)
                while k != -1 and k < CHUNK and len(hits) < limit:
                    hits.append(base + k)
                    k = buf.find(nd, k + 1)
            if len(buf) <= CHUNK:
                break
            base += CHUNK
            fh.seek(base)
    return sorted(set(hits))[:limit]


def hexdump(path: str | Path, offset: int = 0, length: int = 512, width: int = 16) -> list[tuple[int, bytes]]:
    with Path(path).open("rb") as fh:
        fh.seek(offset)
        data = fh.read(length)
    return [(offset + i, data[i:i + width]) for i in range(0, len(data), width)]
