"""Recursive 'magic' decoder: peels layered encodings until readable text or a known file appears.

Operations: base64 (standard and URL-safe), base32, base85/ascii85, hex, binary, decimal bytes,
URL percent-encoding, HTML entities, ROT13, ROT47, reverse, UTF-16LE, gzip/zlib/bzip2/xz, and
single-byte XOR (all 255 keys). A beam search tries chains of operations and keeps the result that
scores best as plain language (spaces, common words, flags) or as a real file.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import gzip
import html
import lzma
import re
import urllib.parse
import zlib
from dataclasses import dataclass

COMMON = (b" the ", b" and ", b" to ", b" of ", b" is ", b"flag", b"http", b"password", b"user", b"key",
          b"secret", b" you ", b" for ", b"admin", b"login", b"ctf", b" at ", b" in ", b"meet")
FLAG_RX = re.compile(rb"(?:flag|ctf|htb|thm|picoctf)\{[^}]{1,100}\}|FLAG-\w+", re.I)
MAX_IN = 4 * 1024 * 1024
RESHUFFLE = {"rot13", "rot47", "reverse"}


@dataclass
class Step:
    op: str
    preview: str


def _filetype(b: bytes) -> str | None:
    from ..auto import identify
    t = identify(b)
    return t if t and t != "text" else None


def score(b: bytes) -> float:
    """How much this looks like the final answer: readable language, a flag, or a real file."""
    if not b:
        return 0.0
    if FLAG_RX.search(b):
        return 2.0
    if _filetype(b) in ("png", "jpeg", "gif", "pdf", "zip", "rar", "7z", "pe", "elf", "sqlite", "ole"):
        return 1.5
    n = len(b)
    printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / n
    if printable < 0.85:
        return printable * 0.3
    low = b.lower()
    spaces = low.count(b" ") / n
    words = sum(1 for w in COMMON if w in b" " + low + b" ")
    vowels = sum(low.count(v) for v in b"aeiou") / n
    s = printable * 0.4 + (0.35 if 0.05 <= spaces <= 0.3 else 0) + min(0.6, words * 0.15) \
        + (0.15 if 0.2 <= vowels <= 0.5 else 0)
    if re.fullmatch(rb"[A-Za-z0-9+/=\s]+", b) and spaces < 0.02:  # still looks encoded
        s -= 0.3
    return round(s, 3)


def _rot13(b: bytes) -> bytes:
    return b.translate(bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                                       b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))


def _rot47(b: bytes) -> bytes:
    return bytes(33 + (c - 33 + 47) % 94 if 33 <= c <= 126 else c for c in b)


def candidates(b: bytes) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    s = b.strip()
    compact = re.sub(rb"\s+", b"", s)

    def attempt(name, fn):
        try:
            r = fn()
            if r and r != b:
                out.append((name, r))
        except Exception:
            pass

    is_binary = bool(re.fullmatch(rb"[01\s]+", s)) and len(compact) % 8 == 0 and len(compact) >= 8
    if is_binary:
        attempt("binary", lambda: int(compact, 2).to_bytes(len(compact) // 8, "big"))
    elif len(compact) >= 4 and re.fullmatch(rb"(?:0x)?(?:[0-9a-fA-F]{2}[\s:,\-]?)+", s):
        attempt("hex", lambda: bytes.fromhex(re.sub(rb"0x|[\s:,\-]", b"", s).decode()))
    if re.fullmatch(rb"(?:\d{1,3}[\s,]+){3,}\d{1,3}", s):
        attempt("decimal bytes", lambda: bytes(int(x) for x in re.split(rb"[\s,]+", s)))
    if len(compact) >= 8 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) % 4 == 0:
        attempt("base64", lambda: base64.b64decode(compact, validate=True))
    if len(compact) >= 8 and re.fullmatch(rb"[A-Za-z0-9_\-]+={0,2}", compact) and re.search(rb"[_\-]", compact):
        attempt("base64url", lambda: base64.urlsafe_b64decode(compact + b"=" * (-len(compact) % 4)))
    if len(compact) >= 8 and re.fullmatch(rb"[A-Z2-7]+=*", compact) and len(compact) % 8 == 0:
        attempt("base32", lambda: base64.b32decode(compact))
    if s.startswith(b"<~") and s.endswith(b"~>"):
        attempt("ascii85", lambda: base64.a85decode(s, adobe=True))
    elif len(compact) >= 10 and re.fullmatch(rb"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+", compact) and \
            not re.fullmatch(rb"[A-Za-z0-9+/=]+", compact):
        attempt("base85", lambda: base64.b85decode(compact))
    if re.search(rb"%[0-9A-Fa-f]{2}", s):
        attempt("url decode", lambda: urllib.parse.unquote_to_bytes(s))
    if re.search(rb"&(?:#\d+|#x[0-9a-fA-F]+|[a-z]+);", s):
        attempt("html entities", lambda: html.unescape(s.decode("utf-8", "replace")).encode())
    if len(b) >= 4 and b[1:2] == b"\x00" and b[3:4] == b"\x00":
        attempt("utf-16le", lambda: b.decode("utf-16-le").encode("utf-8"))
    if b[:2] == b"\x1f\x8b":
        attempt("gunzip", lambda: gzip.decompress(b))
    if b[:1] == b"\x78" and len(b) > 2 and (b[0] * 256 + b[1]) % 31 == 0:
        attempt("zlib inflate", lambda: zlib.decompress(b))
    if b[:3] == b"BZh":
        attempt("bunzip2", lambda: bz2.decompress(b))
    if b[:6] == b"\xfd7zXZ\x00":
        attempt("unxz", lambda: lzma.decompress(b))
    if re.search(rb"[A-Za-z]{4}", b):
        attempt("rot13", lambda: _rot13(b))
    if re.fullmatch(rb"[!-~\s]+", s) and len(s) >= 6:
        attempt("rot47", lambda: _rot47(b))
    if len(b) >= 6:
        attempt("reverse", lambda: b[::-1])
    head = b[:512]
    printable = sum(32 <= c < 127 for c in head) / max(1, len(head))
    # XOR'd text often stays mostly printable but loses its spaces: try it whenever the input is not language
    if len(b) >= 4 and not encoded_shape(b) and (
            printable < 0.75 or (head.count(b" ") / max(1, len(head)) < 0.02 and score(b) < 0.6)):
        best = max(range(1, 256), key=lambda k: score(bytes(c ^ k for c in b[:256])))
        out.append((f"xor 0x{best:02x}", bytes(c ^ best for c in b)))
    return out


ENCODED = re.compile(rb"\s*(?:(?:0x)?(?:[0-9a-fA-F]{2}[\s:,\-]?){4,}|[A-Za-z0-9+/\-_]{12,}={0,2}|[01\s]{16,}|"
                     rb"(?:%[0-9A-Fa-f]{2}.*){3,}|<~.+~>)\s*", re.S)
COMPRESSED = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")


def encoded_shape(b: bytes) -> bool:
    """Looks like another layer of encoding (worth peeling), not like the answer."""
    return b[:3].startswith(COMPRESSED) or (b[:1] == b"\x78" and len(b) > 2 and (b[0] * 256 + b[1]) % 31 == 0) \
        or bool(ENCODED.fullmatch(b[:4096]))


def promise(b: bytes) -> float:
    """How worth exploring a result is: its score, or a fixed bonus when it is itself an encoding."""
    return max(score(b), 1.0 if encoded_shape(b) else 0.0)


def preview(b: bytes, n: int = 120) -> str:
    t = _filetype(b)
    if t and score(b) >= 1.5:
        return f"<{t} file, {len(b):,} bytes>"
    s = b.decode("utf-8", "replace")
    s = "".join(ch if ch.isprintable() or ch in "\n\t" else "·" for ch in s).replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n - 1] + "…"


def magic(data: bytes, depth: int = 10, beam: int = 6) -> tuple[bytes, list[Step]]:
    """Best decoding chain found. Returns (result, steps). An empty chain means nothing improved it."""
    data = data[:MAX_IN]
    start = score(data)
    frontier = [(start, [], data)]
    best = (start, [], data)
    seen = {data}
    for _ in range(depth):
        nxt = []
        for _sc, chain, cur in frontier:
            for op, out in candidates(cur):
                # rot13 / rot47 / reverse reshuffle rather than decode: never two in a row
                if out in seen or (chain and chain[-1] in RESHUFFLE and op in RESHUFFLE):
                    continue
                seen.add(out)
                nxt.append((promise(out) - 0.02 * len(chain), score(out), chain + [op], out))
        if not nxt:
            break
        nxt.sort(key=lambda x: (-x[0], len(x[2])))
        frontier = [(pr, ch, o) for pr, _s, ch, o in nxt[:beam]]
        top = max(nxt, key=lambda x: (x[1], -len(x[2])))
        if top[1] > best[0] + 0.05:
            best = (top[1], top[2], top[3])
        if best[0] >= 2.0:  # a flag: done
            break
    _, chain, result = best
    # rebuild the previews along the chain
    steps, cur = [], data
    for op in chain:
        cur = next(o for name, o in candidates(cur) if name == op)
        steps.append(Step(op, preview(cur)))
    return result, steps
