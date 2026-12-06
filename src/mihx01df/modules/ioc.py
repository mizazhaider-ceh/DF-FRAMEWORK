"""Indicator search across evidence: literal strings and regexes, ASCII and UTF-16LE.

The cross-evidence question ("does this serial / IP / flag / hash appear on more than
one machine?") is how a USB stick is linked to a PC, or two RAM dumps to each other.
This module answers it for any number of evidence files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

CHUNK = 16 * 1024 * 1024
OVERLAP = 4096

BUILTIN_PATTERNS = {
    "ipv4": r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])",
    "url": r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}",
    "email": r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}",
    "ps-encoded": r"(?i)-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}",
    "ctf-flag": r"\b(?:FLAG|FLG)[-{][A-Za-z0-9_-]{3,64}\}?",
    "btc-bech32": r"\bbc1[a-z0-9_]{20,90}\b",
}


@dataclass
class Hit:
    indicator: str
    kind: str
    file: str
    offset: int
    encoding: str
    match: str
    context: str


def _compile(indicator: str, kind: str) -> list[tuple[re.Pattern, str]]:
    if kind == "literal":
        lit = indicator.encode()
        u16 = indicator.encode("utf-16-le")
        return [(re.compile(re.escape(lit), re.I), "ascii"), (re.compile(re.escape(u16), re.I), "utf-16le")]
    pat = BUILTIN_PATTERNS.get(indicator, indicator)
    out = [(re.compile(pat.encode()), "ascii")]
    # UTF-16LE variant for simple patterns: interleave NULs between literal characters is not
    # possible in general, so decode-and-search is used instead (see _utf16_hits).
    return out


def _context(buf: bytes, start: int, end: int, enc: str) -> str:
    lo, hi = max(0, start - 48), min(len(buf), end + 48)
    raw = buf[lo:hi]
    text = raw.decode("utf-16-le", "replace") if enc == "utf-16le" else raw.decode("latin-1")
    return re.sub(r"[^\x20-\x7e]", ".", text)


def _chunks(path: Path, max_bytes: int | None) -> Iterator[tuple[int, bytes]]:
    size = path.stat().st_size
    limit = min(size, max_bytes) if max_bytes else size
    with path.open("rb") as fh:
        pos = 0
        while pos < limit:
            fh.seek(pos)
            buf = fh.read(min(CHUNK + OVERLAP, limit - pos))
            yield pos, buf
            pos += CHUNK


def search_file(path: str | Path, indicators: list[tuple[str, str]], max_hits: int = 1000,
                max_bytes: int | None = None, utf16_regex: bool = True) -> list[Hit]:
    """indicators: [(value, 'literal'|'regex')]; builtin regex names: ipv4, url, email, ..."""
    p = Path(path)
    compiled = [(ind, kind, pat, enc) for ind, kind in indicators for pat, enc in _compile(ind, kind)]
    hits: list[Hit] = []
    seen: set[tuple] = set()
    size = p.stat().st_size
    limit = min(size, max_bytes) if max_bytes else size
    for base, buf in _chunks(p, max_bytes):
        has_next = base + CHUNK < limit
        for ind, kind, pat, enc in compiled:
            for m in pat.finditer(buf):
                if m.start() >= CHUNK and has_next:
                    continue  # in the overlap: the next chunk will report it
                key = (ind, base + m.start(), enc)
                if key in seen:
                    continue
                seen.add(key)
                txt = m.group().decode("utf-16-le" if enc == "utf-16le" else "latin-1", "replace")
                hits.append(Hit(ind, kind, str(p), base + m.start(), enc, txt, _context(buf, m.start(), m.end(), enc)))
                if len(hits) >= max_hits:
                    return hits
        if utf16_regex:
            for ind, kind in indicators:
                if kind != "regex":
                    continue
                pat = re.compile(BUILTIN_PATTERNS.get(ind, ind))
                for align in (0, 1):
                    text = buf[align:].decode("utf-16-le", "ignore")
                    for m in pat.finditer(text):
                        off = base + align + 2 * m.start()
                        key = (ind, off, "utf-16le")
                        if key in seen or (2 * m.start() >= CHUNK and has_next):
                            continue
                        seen.add(key)
                        hits.append(Hit(ind, kind, str(p), off, "utf-16le", m.group(), m.group()[:200]))
                        if len(hits) >= max_hits:
                            return hits
    return hits


def correlate(hits_by_evidence: dict[str, list[Hit]]) -> dict[str, dict[str, int]]:
    """match value -> {evidence_id: count}, only for values seen in more than one evidence item."""
    table: dict[str, dict[str, int]] = {}
    for eid, hits in hits_by_evidence.items():
        for h in hits:
            key = h.match.strip().lower()
            table.setdefault(key, {}).setdefault(eid, 0)
            table[key][eid] += 1
    return {k: v for k, v in table.items() if len(v) > 1}
