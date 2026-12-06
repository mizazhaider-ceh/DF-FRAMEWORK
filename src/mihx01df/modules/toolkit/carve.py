"""Signature-based file carving with structure validation (foremost / scalpel style, from scratch).

Every header hit is checked by walking the format to its real end (JPEG markers, PNG chunks, GIF
blocks, ZIP end-of-central-directory, 7z next-header, SQLite page count, PE sections, ELF section
table, BMP/RIFF sizes, PDF %%EOF). A hit that does not validate is dropped, which keeps false
positives low. Works on any file: disk images, memory dumps, unallocated space, pcaps, blobs.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Callable

from .. import hidden

WINDOW = 32 * 1024 * 1024
OVERLAP = 64


@dataclass
class Carved:
    offset: int
    size: int
    type: str
    path: str
    sha256: str
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _read(fh: BinaryIO, off: int, n: int) -> bytes:
    fh.seek(off)
    return fh.read(n)


def _grow(fh, off, ender, sizes=(1 << 20, 8 << 20, 64 << 20)):
    """Read progressively more until the format's end is found."""
    for n in sizes:
        d = _read(fh, off, n)
        end = ender(d)
        if end:
            return end
        if len(d) < n:
            return None
    return None


def _gif_end(d: bytes) -> int | None:
    if len(d) < 13 or d[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    flags = d[10]
    i = 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    try:
        while i < len(d):
            b = d[i]
            if b == 0x3B:
                return i + 1
            if b == 0x2C:
                lf = d[i + 9]
                i += 10 + (3 * 2 ** ((lf & 7) + 1) if lf & 0x80 else 0) + 1
            elif b == 0x21:
                i += 2
            else:
                return None
            while d[i]:
                i += d[i] + 1
            i += 1
    except IndexError:
        return None
    return None


def _zip_end(d: bytes) -> int | None:
    k = d.find(b"PK\x05\x06", 30)
    if k == -1 or k + 22 > len(d):
        return None
    return k + 22 + struct.unpack_from("<H", d, k + 20)[0]


def _pdf_end(d: bytes) -> int | None:
    nxt = d.find(b"%PDF-", 5)
    region = d if nxt == -1 else d[:nxt]
    return hidden.end_of_pdf(region)


def _7z_end(d: bytes) -> int | None:
    if len(d) < 32:
        return None
    off, size = struct.unpack_from("<QQ", d, 12)
    end = 32 + off + size
    return end if 32 < end <= len(d) else None


def _sqlite_end(d: bytes) -> int | None:
    if len(d) < 100:
        return None
    page = struct.unpack_from(">H", d, 16)[0]
    page = 65536 if page == 1 else page
    count = struct.unpack_from(">I", d, 28)[0]
    if page < 512 or page & (page - 1) or not count:
        return None
    end = page * count
    return end if end <= len(d) else None


def _pe_end(d: bytes) -> int | None:
    try:
        off = struct.unpack_from("<I", d, 0x3C)[0]
        if off > 4096 or d[off:off + 4] != b"PE\x00\x00":
            return None
        nsec, opt = struct.unpack_from("<H", d, off + 6)[0], struct.unpack_from("<H", d, off + 20)[0]
        end = 0
        for s in range(nsec):
            o = off + 24 + opt + 40 * s
            size, ptr = struct.unpack_from("<II", d, o + 16)
            end = max(end, ptr + size)
        return end if 0 < end <= len(d) else None
    except struct.error:
        return None


def _elf_end(d: bytes) -> int | None:
    try:
        cls, endian = d[4], "<" if d[5] == 1 else ">"
        if cls == 2:
            shoff = struct.unpack_from(endian + "Q", d, 0x28)[0]
            shentsize, shnum = struct.unpack_from(endian + "HH", d, 0x3A)
        else:
            shoff = struct.unpack_from(endian + "I", d, 0x20)[0]
            shentsize, shnum = struct.unpack_from(endian + "HH", d, 0x2E)
        end = shoff + shentsize * shnum
        return end if 52 <= end <= len(d) else None
    except (struct.error, IndexError):
        return None


def _bmp_end(d: bytes) -> int | None:
    if len(d) < 54:
        return None
    size, res, hdr = struct.unpack_from("<I", d, 2)[0], struct.unpack_from("<I", d, 6)[0], struct.unpack_from("<I", d, 14)[0]
    return size if res == 0 and hdr in (12, 40, 52, 56, 108, 124) and 54 <= size <= len(d) else None


def _riff_end(d: bytes) -> int | None:
    if len(d) < 12 or d[8:12] not in (b"WAVE", b"AVI ", b"WEBP"):
        return None
    end = struct.unpack_from("<I", d, 4)[0] + 8
    return end if end <= len(d) else None


# (magic, type, extension, end finder)
SIGS: list[tuple[bytes, str, str, Callable[[bytes], int | None]]] = [
    (b"\xff\xd8\xff", "jpeg", "jpg", hidden.end_of_jpeg),
    (b"\x89PNG\r\n\x1a\n", "png", "png", hidden.end_of_png),
    (b"GIF89a", "gif", "gif", _gif_end), (b"GIF87a", "gif", "gif", _gif_end),
    (b"%PDF-", "pdf", "pdf", _pdf_end),
    (b"PK\x03\x04", "zip", "zip", _zip_end),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7z", _7z_end),
    (b"SQLite format 3\x00", "sqlite", "sqlite", _sqlite_end),
    (b"MZ", "pe", "exe", _pe_end),
    (b"\x7fELF", "elf", "elf", _elf_end),
    (b"BM", "bmp", "bmp", _bmp_end),
    (b"RIFF", "riff", "riff", _riff_end),
]
TYPES = sorted({t for _, t, _, _ in SIGS})


def _ext(t: str, data: bytes) -> str:
    if t == "zip":
        if b"[Content_Types].xml" in data[:4096]:
            return "docx" if b"word/" in data else "xlsx" if b"xl/" in data else "pptx" if b"ppt/" in data else "ooxml"
        if b"META-INF/MANIFEST.MF" in data[:4096]:
            return "jar"
        if b"AndroidManifest.xml" in data:
            return "apk"
    if t == "riff":
        return {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(data[8:12], "riff")
    if t == "pe":
        return "dll" if len(data) > 0x40 and (struct.unpack_from("<H", data, struct.unpack_from("<I", data, 0x3C)[0] + 22)[0] & 0x2000) else "exe"
    return next(e for _, tt, e, _ in SIGS if tt == t)


def carve(source: str | Path, out_dir: str | Path, types: list[str] | None = None, nested: bool = False,
          max_files: int = 10000, min_size: int = 24, progress: Callable[[int, int], None] | None = None,
          log: Callable[[str], None] = print) -> list[Carved]:
    src, out = Path(source), Path(out_dir)
    want = set(types or TYPES)
    unknown = want - set(TYPES)
    if unknown:
        raise ValueError(f"unknown type(s) {sorted(unknown)}; choose from {', '.join(TYPES)}")
    sigs = [s for s in SIGS if s[1] in want]
    total = src.stat().st_size
    found: list[Carved] = []
    taken: list[tuple[int, int]] = []
    with src.open("rb") as fh:
        pos = 0
        while pos < total and len(found) < max_files:
            win = _read(fh, pos, WINDOW + OVERLAP)
            hits = []
            for magic, t, ext, ender in sigs:
                k = win.find(magic)
                while k != -1 and k < WINDOW:
                    hits.append((pos + k, magic, t, ender))
                    k = win.find(magic, k + 1)
            for off, magic, t, ender in sorted(hits):
                if len(found) >= max_files:
                    break
                if not nested and any(a <= off < b for a, b in taken):
                    continue
                end = _grow(fh, off, ender)
                if not end or end < min_size:
                    continue
                data = _read(fh, off, end)
                ext = _ext(t, data)
                target = out / ext / f"{off:012x}.{ext}"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                c = Carved(off, len(data), ext, str(target), hashlib.sha256(data).hexdigest())
                found.append(c)
                taken.append((off, off + len(data)))
                log(f"[carve] {ext:<6} at 0x{off:x}  {len(data):,} bytes")
            pos += WINDOW
            if progress:
                progress(min(pos, total), total)
    return found
