"""File-level hidden-data checks: appended data, embedded files, entropy, stego carriers.

Catches, for example: a RAR appended to a PDF, a JPEG hidden
inside another JPEG/PNG, a steghide-capable carrier. It does not guess passphrases.
"""

from __future__ import annotations

import math
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path

SIGNATURES = {
    b"\xff\xd8\xff": "jpeg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"%PDF-": "pdf",
    b"PK\x03\x04": "zip",
    b"Rar!\x1a\x07": "rar",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"GIF8": "gif",
    b"\x7fELF": "elf",
    b"MZ": "pe",
    b"\x1f\x8b\x08": "gzip",
    b"SQLite format 3\x00": "sqlite",
    b"BM": "bmp",
    b"RIFF": "riff",
}
# Short or common magics give noise inside compressed data: only trust them at offset 0.
WEAK = {"pe", "bmp", "riff", "gzip"}
STEGHIDE_CARRIERS = {"jpeg", "bmp", "riff"}  # steghide: JPEG, BMP, WAV, AU
CONTAINER_TYPES = {"zip", "rar", "7z", "elf", "sqlite"}


def detect_type(data: bytes) -> str | None:
    for magic, name in SIGNATURES.items():
        if data.startswith(magic):
            return name
    return None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


# ---------------------------------------------------------- logical ends
def end_of_jpeg(d: bytes) -> int | None:
    """Walk JPEG segments; after SOS scan entropy-coded data for the real EOI."""
    if not d.startswith(b"\xff\xd8"):
        return None
    i = 2
    while i + 4 <= len(d):
        if d[i] != 0xFF:
            return None
        marker = d[i + 1]
        if marker == 0xD9:
            return i + 2
        if marker in (0x01,) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        seglen = struct.unpack_from(">H", d, i + 2)[0]
        if marker == 0xDA:  # start of scan: entropy-coded data follows
            j = i + 2 + seglen
            while j + 1 < len(d):
                if d[j] == 0xFF:
                    nxt = d[j + 1]
                    if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                        j += 1 if nxt == 0xFF else 2
                        continue
                    if nxt == 0xD9:
                        return j + 2
                    i = j  # another marker (progressive JPEG: next scan)
                    break
                j += 1
            else:
                return None
            continue
        i += 2 + seglen
    return None


def end_of_png(d: bytes) -> int | None:
    if not d.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    i = 8
    while i + 8 <= len(d):
        length = struct.unpack_from(">I", d, i)[0]
        ctype = d[i + 4:i + 8]
        i += 12 + length
        if ctype == b"IEND":
            return i
    return None


def end_of_pdf(d: bytes) -> int | None:
    k = d.rfind(b"%%EOF")
    if k == -1:
        return None
    k += 5
    while k < len(d) and d[k] in b"\r\n \t\x00":
        k += 1
    return k


def end_of_zip(d: bytes) -> int | None:
    k = d.rfind(b"PK\x05\x06")
    if k == -1 or k + 22 > len(d):
        return None
    comment = struct.unpack_from("<H", d, k + 20)[0]
    return k + 22 + comment


def end_of_gif(d: bytes) -> int | None:
    k = d.rfind(b"\x00\x3b")
    return k + 2 if k != -1 else None


ENDS = {"jpeg": end_of_jpeg, "png": end_of_png, "pdf": end_of_pdf, "zip": end_of_zip, "gif": end_of_gif}


# ------------------------------------------------------------- analysis
@dataclass
class FileReport:
    path: str
    size: int
    type: str | None
    entropy: float
    logical_end: int | None = None
    trailing_bytes: int = 0
    trailing_type: str | None = None
    trailing_entropy: float = 0.0
    embedded: list[dict] = field(default_factory=list)
    stego_carrier: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        """Appended data, anything after the logical end, or an archive/executable/database
        inside the carrier. Images inside images (thumbnails, C2PA previews) are normal."""
        return bool(self.trailing_bytes or any(
            e["where"] == "after the logical end" or e["type"] in CONTAINER_TYPES for e in self.embedded))

    def to_dict(self) -> dict:
        return {**asdict(self), "suspicious": self.suspicious}


def analyze_bytes(data: bytes, path: str = "<bytes>") -> FileReport:
    ftype = detect_type(data)
    rep = FileReport(path, len(data), ftype, round(entropy(data[:4 * 1024 * 1024]), 3))
    rep.stego_carrier = ftype in STEGHIDE_CARRIERS
    if ftype in ENDS:
        end = ENDS[ftype](data)
        rep.logical_end = end
        if end is None:
            rep.notes.append(f"{ftype} structure could not be walked to its end (truncated or malformed)")
        elif end < len(data):
            tail = data[end:]
            if tail.strip(b"\x00"):  # zero padding is normal
                rep.trailing_bytes = len(tail)
                rep.trailing_type = detect_type(tail)
                rep.trailing_entropy = round(entropy(tail[:1024 * 1024]), 3)
    # embedded signatures (beyond offset 0)
    for magic, name in SIGNATURES.items():
        if name in WEAK:
            continue
        start = 1
        while True:
            k = data.find(magic, start)
            if k == -1:
                break
            # a JPEG thumbnail inside EXIF is normal; report it but label it
            inside = rep.logical_end is None or k < rep.logical_end
            label = "inside the carrier (thumbnail/embedded image is often normal)" if inside else "after the logical end"
            if name == "jpeg" and ftype == "jpeg" and inside:
                label = "EXIF/thumbnail JPEG inside the image (usually normal)"
            rep.embedded.append({"offset": k, "type": name, "where": label})
            start = k + 1
            if len(rep.embedded) > 50:
                rep.notes.append("more than 50 embedded signatures; list truncated")
                break
    # thumbnails inside a JPEG are normal; do not let them alone mark the file suspicious
    if ftype == "jpeg":
        rep.embedded = [e for e in rep.embedded if not (e["type"] == "jpeg" and "usually normal" in e["where"])] or []
    return rep


def analyze_file(path: str | Path, max_bytes: int = 512 * 1024 * 1024) -> FileReport:
    p = Path(path)
    with p.open("rb") as fh:
        data = fh.read(max_bytes)
    rep = analyze_bytes(data, str(p))
    if p.stat().st_size > max_bytes:
        rep.notes.append(f"only the first {max_bytes} bytes were analysed")
    return rep


def analyze_tree(root: str | Path) -> list[FileReport]:
    root = Path(root)
    files = [root] if root.is_file() else sorted(x for x in root.rglob("*") if x.is_file())
    return [analyze_file(f) for f in files]
