"""Auto-analyse: give it any file, it works out what the file is and runs every check that fits.

For each file (and, recursively, for everything carved or unpacked out of it):

  identify     real type from the bytes, not the name; extension mismatch
  hashes       MD5, SHA-1, SHA-256
  metadata     EXIF/GPS, GIF/PNG/JPEG comments and text chunks, PDF info and active content,
               ZIP/Office listing and macros, PE/ELF headers, exiftool when installed
  hidden data  bytes after the logical end, embedded archives/executables, GIF/PNG structure tricks,
               non-standard chunks, high-entropy regions
  stego        LSB plane of PNG/BMP checked for text or files; zsteg / steghide (empty
               passphrase) when installed
  strings      URLs, IPs, e-mails, paths, flag-like tokens, base64 that decodes to text
  yara         when yara-python and a rule file/folder are available
  recurse      carved and unpacked content is examined the same way (depth-limited)

The original is only ever read. Everything carved is written under the output folder with its
offset in the name, so each result can be reproduced by hand (dd skip=<offset>).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from . import hidden

MAX_READ = 256 * 1024 * 1024
MAX_DEPTH = 3
MAX_CHILDREN = 40
MAX_UNPACK = 200 * 1024 * 1024

# extra magics on top of hidden.SIGNATURES (identification only)
MORE_MAGIC = [
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"regf", "registry-hive"), (b"ElfFile\x00", "evtx"),
    (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\xa1\xb2\xc3\xd4", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"\xcf\xfa\xed\xfe", "macho"), (b"\xfe\xed\xfa\xce", "macho"),
    (b"II*\x00", "tiff"), (b"MM\x00*", "tiff"), (b"OggS", "ogg"), (b"fLaC", "flac"), (b"ID3", "mp3"),
    (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"MSCF", "cab"), (b"wOFF", "woff"),
    (b"EVF\x09\x0d\x0a\xff\x00", "ewf"), (b"KDMV", "vmdk"), (b"conectix", "vhd"), (b"vhdxfile", "vhdx"),
]
EXT_TYPES = {
    "jpg": "jpeg", "jpeg": "jpeg", "png": "png", "gif": "gif", "pdf": "pdf", "zip": "zip", "rar": "rar",
    "7z": "7z", "exe": "pe", "dll": "pe", "sys": "pe", "elf": "elf", "gz": "gzip", "bmp": "bmp",
    "wav": "riff", "avi": "riff", "webp": "riff", "docx": "zip", "xlsx": "zip", "pptx": "zip", "jar": "zip",
    "apk": "zip", "odt": "zip", "sqlite": "sqlite", "db": "sqlite", "doc": "ole", "xls": "ole", "ppt": "ole",
    "msg": "ole", "tif": "tiff", "tiff": "tiff", "pcap": "pcap", "pcapng": "pcapng", "lnk": "lnk",
    "evtx": "evtx", "ogg": "ogg", "mp3": "mp3", "flac": "flac", "bz2": "bzip2", "xz": "xz", "cab": "cab",
}
# formats that are compressed/encrypted by design: high entropy there means nothing
COMPRESSED = {"jpeg", "png", "gif", "zip", "rar", "7z", "gzip", "bzip2", "xz", "cab", "pdf", "mp3", "ogg", "flac",
              "woff"}
PNG_STANDARD = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB",
                b"cICP", b"mDCv", b"cLLi", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT",
                b"eXIf", b"tIME", b"acTL", b"fcTL", b"fdAT", b"caBX", b"vpAg", b"orNT", b"iDOT"}
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

RX = {
    "url": re.compile(rb"\bhttps?://[\w.-]+(?::\d+)?(?:/[\w./%?&=+#~-]*)?", re.I),
    "ip": re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "email": re.compile(rb"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b"),
    "path": re.compile(rb"\b[A-Z]:\\(?:[\w .-]+\\)*[\w .-]+|(?<![\w/])/(?:home|etc|tmp|var|usr|root)/[\w./-]+", re.I),
    "flag": re.compile(rb"\b(?:flag|ctf|key|secret|password|passwd|pwd)[{:=\- ]\s*[\w{}!@#$%^&*.-]{3,80}", re.I),
}
B64 = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


# --------------------------------------------------------------------------- results
@dataclass
class Check:
    name: str                 # "Metadata", "Hidden data", ...
    status: str               # found | clean | info | skipped | error
    summary: str
    details: list[str] = field(default_factory=list)
    severity: str = "info"    # for status == found
    why: str = ""             # plain-language meaning, for beginners


@dataclass
class Artifact:
    path: str
    name: str
    size: int
    type: str | None
    depth: int
    origin: str = "original"  # how we got it: original | "appended at 0x..." | "unpacked from zip" ...
    route: str | None = None  # deep case module that should process it: disk | browser | logs | memory | ...
    hashes: dict[str, str] = field(default_factory=dict)
    checks: list[Check] = field(default_factory=list)
    children: list["Artifact"] = field(default_factory=list)

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def found(self) -> list[tuple["Artifact", Check]]:
        """Every positive result, worst first. The same strings show up in a carrier and in what was carved
        out of it; each distinct result is listed once, at the shallowest place it was seen."""
        out, seen = [], set()
        for a in self.walk():
            for c in a.checks:
                key = (c.name, tuple(c.details))
                if c.status == "found" and key not in seen:
                    seen.add(key)
                    out.append((a, c))
        return sorted(out, key=lambda x: -SEV_ORDER.get(x[1].severity, 0))

    def to_dict(self) -> dict:
        return asdict(self)


Log = Callable[[str], None]


# --------------------------------------------------------------------------- helpers
def identify(data: bytes) -> str | None:
    t = hidden.detect_type(data)
    if t == "riff" and data[8:12] == b"WEBP":
        return "webp"
    if t == "riff" and data[8:12] == b"WAVE":
        return "wav"
    if t:
        return t
    for magic, name in MORE_MAGIC:
        if data.startswith(magic):
            return name
    if data[4:8] == b"ftyp":
        return "mp4"
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "text"
    return None


def _entropy(b: bytes) -> float:
    return hidden.entropy(b)


def _printable(b: bytes) -> float:
    return sum(32 <= x < 127 or x in (9, 10, 13) for x in b) / max(1, len(b))


def _clip(s: str, n: int = 160) -> str:
    s = s.replace("\r", " ").replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n - 1] + "…"


def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.-]+", "_", name)[-120:] or "item"


def _tool(name: str, argv: list[str], timeout: int = 60) -> str | None:
    if not shutil.which(name):
        return None
    try:
        r = subprocess.run([name] + argv, capture_output=True, timeout=timeout)
        return (r.stdout + r.stderr).decode("utf-8", "replace")
    except Exception as exc:  # timeouts, permission problems
        return f"(failed: {exc})"


# --------------------------------------------------------------------------- metadata
def _gif(d: bytes) -> tuple[list[str], list[Check]]:
    """Walk the GIF block structure: frames, comments, application/plain-text extensions."""
    details, checks = [], []
    if len(d) < 13:
        return details, checks
    w, h, flags = struct.unpack_from("<HHB", d, 6)
    details.append(f"GIF{d[3:6].decode('ascii', 'replace')} {w}×{h}")
    i = 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    frames, comments, apps, plain = 0, [], [], []
    try:
        while i < len(d):
            b = d[i]
            if b == 0x3B:
                break
            if b == 0x2C:  # image descriptor
                frames += 1
                lflags = d[i + 9]
                i += 10 + (3 * 2 ** ((lflags & 7) + 1) if lflags & 0x80 else 0)
                i += 1  # LZW min code size
                while d[i]:
                    i += d[i] + 1
                i += 1
            elif b == 0x21:
                label = d[i + 1]
                i += 2
                blocks = []
                while d[i]:
                    blocks.append(d[i + 1:i + 1 + d[i]])
                    i += d[i] + 1
                i += 1
                payload = b"".join(blocks)
                if label == 0xFE:
                    comments.append(payload)
                elif label == 0xFF:
                    apps.append(payload)
                elif label == 0x01:
                    plain.append(payload)
            else:
                details.append(f"unexpected byte 0x{b:02x} at offset {i}: structure ends early")
                break
    except IndexError:
        details.append("GIF structure is truncated")
    details.append(f"{frames} frame(s)" + (" (animated)" if frames > 1 else ""))
    for c in comments:
        text = c.decode("utf-8", "replace")
        details.append(f"comment: {_clip(text)}")
    if comments:
        checks.append(Check("GIF comments", "found", f"{len(comments)} comment block(s) inside the GIF",
                            [_clip(c.decode('utf-8', 'replace'), 300) for c in comments],
                            "medium" if any(RX["flag"].search(c) or B64.search(c) for c in comments) else "low",
                            "GIF comment blocks are never shown by image viewers. People use them to hide notes, "
                            "keys or encoded text."))
    odd_apps = [a for a in apps if not a.startswith((b"NETSCAPE2.0", b"ANIMEXTS1.0", b"XMP DataXMP", b"ICCRGBG1012"))]
    if odd_apps:
        checks.append(Check("GIF extensions", "found", f"{len(odd_apps)} unusual application extension(s)",
                            [_clip(a[:11].decode('latin-1') + f" … {len(a)} bytes") for a in odd_apps], "medium",
                            "Application extensions can carry any data; only NETSCAPE (looping) and XMP are common."))
    if plain:
        checks.append(Check("GIF plain text", "found", f"{len(plain)} plain-text extension(s)",
                            [_clip(p[12:].decode('latin-1')) for p in plain], "medium",
                            "The plain-text extension is obsolete and almost never used legitimately."))
    return details, checks


def _png(d: bytes) -> tuple[list[str], list[Check]]:
    details, checks, odd, texts = [], [], [], []
    i = 8
    while i + 8 <= len(d):
        length = struct.unpack_from(">I", d, i)[0]
        ctype = d[i + 4:i + 8]
        body = d[i + 8:i + 8 + length]
        if ctype == b"IHDR" and len(body) >= 13:
            w, h, bit, colour = struct.unpack_from(">IIBB", body)
            details.append(f"PNG {w}×{h}, {bit}-bit, colour type {colour}")
        elif ctype == b"tEXt":
            k, _, v = body.partition(b"\x00")
            texts.append(f"{k.decode('latin-1')}: {v.decode('latin-1')}")
        elif ctype == b"zTXt":
            k, _, rest = body.partition(b"\x00")
            try:
                texts.append(f"{k.decode('latin-1')} (compressed): {zlib.decompress(rest[1:]).decode('latin-1')}")
            except Exception:
                texts.append(f"{k.decode('latin-1')} (compressed, unreadable)")
        elif ctype == b"iTXt":
            k, _, rest = body.partition(b"\x00")
            flag = rest[:1] == b"\x01"
            parts = rest[2:].split(b"\x00", 2)
            raw = parts[2] if len(parts) == 3 else b""
            try:
                raw = zlib.decompress(raw) if flag else raw
            except Exception:
                pass
            texts.append(f"{k.decode('latin-1')}: {raw.decode('utf-8', 'replace')}")
        elif ctype not in PNG_STANDARD:
            odd.append(f"{ctype.decode('latin-1', 'replace')} ({length} bytes) at offset {i}")
        i += 12 + length
        if ctype == b"IEND":
            break
    for t in texts:
        details.append("text: " + _clip(t))
    if texts and any(not t.split(":")[0] in ("Software", "Comment", "Creation Time", "XML:com.adobe.xmp",
                                              "date:create", "date:modify", "Raw profile type exif") for t in texts):
        checks.append(Check("PNG text", "found", f"{len(texts)} text chunk(s)", [_clip(t, 300) for t in texts],
                            "medium" if any(RX["flag"].search(t.encode()) for t in texts) else "low",
                            "PNG text chunks are invisible in viewers; unusual keys or long values deserve a look."))
    if odd:
        checks.append(Check("PNG chunks", "found", f"{len(odd)} non-standard chunk(s)", odd, "medium",
                            "Chunks a PNG decoder does not know are skipped silently, so they can hold hidden data."))
    return details, checks


def _jpeg(d: bytes) -> tuple[list[str], list[Check]]:
    details, comments, apps, i = [], [], [], 2
    while i + 4 <= len(d) and d[i] == 0xFF:
        m = d[i + 1]
        if m in (0xD9, 0xDA):
            break
        if 0xD0 <= m <= 0xD7 or m == 0x01:
            i += 2
            continue
        n = struct.unpack_from(">H", d, i + 2)[0]
        seg = d[i + 4:i + 2 + n]
        if m == 0xFE:
            comments.append(seg.decode("utf-8", "replace"))
        elif 0xE0 <= m <= 0xEF:
            ident = seg[:12].split(b"\x00")[0].decode("latin-1", "replace")
            apps.append(f"APP{m - 0xE0} {ident} ({n} bytes)")
        i += 2 + n
    details += apps
    checks = []
    if comments:
        details += [f"comment: {_clip(c)}" for c in comments]
        checks.append(Check("JPEG comments", "found", f"{len(comments)} comment segment(s)",
                            [_clip(c, 300) for c in comments],
                            "medium" if any(RX["flag"].search(c.encode()) for c in comments) else "low",
                            "JPEG comments are not displayed by viewers."))
    return details, checks


def _pillow(path: Path) -> tuple[list[str], list[Check]]:
    details, checks = [], []
    try:
        from PIL import ExifTags, Image
    except ImportError:
        return details, checks
    try:
        with Image.open(path) as im:
            details.append(f"{im.format} {im.width}×{im.height} {im.mode}"
                           + (f", {getattr(im, 'n_frames', 1)} frame(s)" if getattr(im, "n_frames", 1) > 1 else ""))
            exif = im.getexif()
            tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
            for k in ("Make", "Model", "Software", "Artist", "Copyright", "DateTime", "ImageDescription", "XPAuthor"):
                if k in tags:
                    details.append(f"EXIF {k}: {_clip(str(tags[k]))}")
            try:
                ifd = exif.get_ifd(0x8769)
                for k, v in ifd.items():
                    name = ExifTags.TAGS.get(k, str(k))
                    if name in ("DateTimeOriginal", "DateTimeDigitized", "UserComment", "BodySerialNumber",
                                "LensModel", "CameraOwnerName"):
                        details.append(f"EXIF {name}: {_clip(str(v))}")
            except Exception:
                pass
            try:
                gps = exif.get_ifd(0x8825)
            except Exception:
                gps = {}
            if gps:
                def deg(v):
                    try:
                        return float(v[0]) + float(v[1]) / 60 + float(v[2]) / 3600
                    except Exception:
                        return None
                lat, lon = deg(gps.get(2)), deg(gps.get(4))
                if lat is not None and lon is not None:
                    lat = -lat if gps.get(1) == "S" else lat
                    lon = -lon if gps.get(3) == "W" else lon
                    where = f"{lat:.6f}, {lon:.6f}  https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}"
                else:
                    where = "GPS tags present (incomplete)"
                checks.append(Check("Location", "found", "GPS position stored in the photo", [where], "medium",
                                    "The camera recorded where the picture was taken. This can place a device "
                                    "or person at a location; corroborate it with another source."))
            for k in ("comment", "Comment", "Description", "Author"):
                if im.info.get(k):
                    v = im.info[k]
                    details.append(f"{k}: {_clip(v.decode('utf-8', 'replace') if isinstance(v, bytes) else str(v))}")
    except Exception as exc:
        details.append(f"image could not be decoded: {exc}")
        checks.append(Check("Image decode", "found", "the image does not decode cleanly", [str(exc)], "low",
                            "A file that claims to be an image but does not decode may be damaged or disguised."))
    return details, checks


def _pdf(d: bytes) -> tuple[list[str], list[Check]]:
    details, checks = [], []
    for key in (b"Title", b"Author", b"Creator", b"Producer", b"CreationDate", b"ModDate", b"Subject"):
        m = re.search(rb"/" + key + rb"\s*\(([^)]{0,200})\)", d)
        if m:
            details.append(f"{key.decode()}: {_clip(m.group(1).decode('latin-1'))}")
    pages = len(re.findall(rb"/Type\s*/Page[^s]", d))
    details.append(f"{pages} page object(s), "
                   f"{d.count(b'%%EOF')} %%EOF marker(s) (more than one means incremental updates)")
    active = {name: len(re.findall(rx, d)) for name, rx in (("JavaScript", rb"/(?:JavaScript|JS)\b"),
                                                            ("OpenAction", rb"/OpenAction\b"), ("Launch", rb"/Launch\b"),
                                                            ("EmbeddedFile", rb"/EmbeddedFile\b"),
                                                            ("AcroForm", rb"/AcroForm\b"), ("URI", rb"/URI\b"))}
    hot = {k: v for k, v in active.items() if v and k in ("JavaScript", "OpenAction", "Launch", "EmbeddedFile")}
    if hot:
        checks.append(Check("PDF active content", "found", ", ".join(f"{k} ×{v}" for k, v in hot.items()),
                            [f"{k}: {v}" for k, v in active.items() if v],
                            "high" if "Launch" in hot or "JavaScript" in hot else "medium",
                            "JavaScript, automatic actions, launch commands and attached files are how malicious "
                            "PDFs run code or smuggle files."))
    if b"/Encrypt" in d:
        details.append("the PDF is encrypted")
    return details, checks


def _zip(path: Path, d: bytes) -> tuple[list[str], list[Check]]:
    details, checks = [], []
    try:
        z = zipfile.ZipFile(io.BytesIO(d))
    except Exception as exc:
        return [f"ZIP could not be opened: {exc}"], checks
    infos = z.infolist()
    names = [i.filename for i in infos]
    enc = [i.filename for i in infos if i.flag_bits & 1]
    details.append(f"{len(infos)} entr{'y' if len(infos) == 1 else 'ies'}, "
                   f"{sum(i.file_size for i in infos):,} bytes uncompressed")
    details += [f"  {i.filename}  ({i.file_size:,} B, {i.date_time[0]:04d}-{i.date_time[1]:02d}-{i.date_time[2]:02d})"
                for i in infos[:15]]
    if len(infos) > 15:
        details.append(f"  … {len(infos) - 15} more")
    if z.comment:
        checks.append(Check("Archive comment", "found", "the ZIP carries a comment",
                            [_clip(z.comment.decode("utf-8", "replace"), 300)], "low",
                            "ZIP comments are rarely used and not shown by most tools."))
    if enc:
        checks.append(Check("Encrypted entries", "found", f"{len(enc)} password-protected entr(y/ies)", enc[:10],
                            "medium", "Someone protected these files. The names are visible, the content is not; "
                            "look for the password elsewhere in the case."))
    if "docProps/core.xml" in names:
        core = z.read("docProps/core.xml").decode("utf-8", "replace")
        for tag in ("dc:creator", "cp:lastModifiedBy", "dcterms:created", "dcterms:modified", "dc:title"):
            m = re.search(rf"<{tag}[^>]*>([^<]*)</{tag}>", core)
            if m:
                details.append(f"Office {tag.split(':')[1]}: {_clip(m.group(1))}")
    macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
    if macros:
        checks.append(Check("Office macros", "found", "the document contains VBA macros", macros, "high",
                            "Macros are programs inside the document and a common malware delivery method."))
    bad = [n for n in names if n.startswith("/") or ".." in Path(n).parts]
    if bad:
        checks.append(Check("Path traversal", "found", "entries try to write outside the extraction folder",
                            bad[:10], "high", "A 'zip slip' archive can overwrite files when unpacked."))
    return details, checks


def _exe(t: str, d: bytes) -> list[str]:
    out = []
    try:
        if t == "pe":
            off = struct.unpack_from("<I", d, 0x3C)[0]
            if d[off:off + 4] == b"PE\x00\x00":
                machine, nsec, stamp = struct.unpack_from("<HHI", d, off + 4)
                chars = struct.unpack_from("<H", d, off + 22)[0]
                from datetime import datetime, timezone
                out.append(f"PE {'DLL' if chars & 0x2000 else 'executable'}, machine 0x{machine:04x}, {nsec} section(s)")
                out.append(f"compile time {datetime.fromtimestamp(stamp, timezone.utc):%Y-%m-%d %H:%M:%S} UTC "
                           "(can be forged)")
        elif t == "elf":
            out.append(f"ELF {'64' if d[4] == 2 else '32'}-bit, {'little' if d[5] == 1 else 'big'}-endian, "
                       f"type {struct.unpack_from('<H', d, 16)[0]}")
    except Exception:
        pass
    return out


# --------------------------------------------------------------------------- stego
def _lsb(path: Path, t: str) -> Check | None:
    if t not in ("png", "bmp"):
        return None
    try:
        from PIL import Image
        with Image.open(path) as im:
            im = im.convert("RGB")
            px = im.tobytes()[: 3 * 8 * 4096]
    except Exception:
        return None
    found = []
    for label, data in (("RGB", px), ("R", px[0::3]), ("G", px[1::3]), ("B", px[2::3])):
        bits = [b & 1 for b in data]
        for order in ("msb", "lsb"):
            out = bytearray()
            for k in range(0, len(bits) - 7, 8):
                byte = 0
                chunk = bits[k:k + 8] if order == "msb" else bits[k:k + 8][::-1]
                for bit in chunk:
                    byte = (byte << 1) | bit
                out.append(byte)
            head = bytes(out[:96])
            magic = identify(head) if head[:4] != b"\x00\x00\x00\x00" else None
            text = bytes(out[:400]).split(b"\x00")[0]  # a message usually ends with NUL or the pixels run out
            if magic and magic not in ("text", "bmp", "pe"):
                found.append(f"{label} LSB ({order} first) starts with a {magic} file signature")
            elif len(text.strip()) >= 8 and _printable(text[:96]) > 0.92:
                found.append(f"{label} LSB ({order} first) reads as text: {_clip(text.decode('latin-1'), 200)}")
    if found:
        return Check("Stego (LSB)", "found", "readable data in the least-significant bits of the pixels", found[:6],
                     "high", "Changing the lowest bit of each colour is invisible to the eye and the classic way "
                     "to hide a message in an image. Real photos do not produce readable text there.")
    return Check("Stego (LSB)", "clean", "no text or file signature in the pixel LSBs")


def _stego_tools(path: Path, t: str, out: Path) -> list[Check]:
    checks = []
    if t in ("png", "bmp"):
        res = _tool("zsteg", ["-a", "--limit", "256", str(path)], timeout=90)
        if res is None:
            checks.append(Check("zsteg", "skipped", "zsteg not installed (gem install zsteg) — optional"))
        else:
            hits = [ln.strip() for ln in res.splitlines() if re.search(r"text:|file:", ln) and "OpenPGP" not in ln]
            checks.append(Check("zsteg", "found" if hits else "clean",
                                f"{len(hits)} candidate payload(s)" if hits else "nothing readable found",
                                [_clip(h, 200) for h in hits[:8]], "high" if hits else "info",
                                "zsteg tries many bit planes and orders; 'text:' and 'file:' lines are payloads."))
    if t in ("jpeg", "bmp", "wav"):
        if not shutil.which("steghide"):
            checks.append(Check("steghide", "skipped", "steghide not installed (apt install steghide) — optional"))
        else:
            target = out / f"{_safe_name(path.name)}.steghide.bin"
            res = _tool("steghide", ["extract", "-sf", str(path), "-p", "", "-xf", str(target), "-f"], timeout=60) or ""
            if target.exists() and target.stat().st_size:
                checks.append(Check("steghide", "found", "steghide extracted data with an EMPTY passphrase",
                                    [f"saved to {target}"], "critical",
                                    "A steghide payload was embedded without a password."))
            else:
                checks.append(Check("steghide", "info", "no payload with an empty passphrase",
                                    [_clip(res.strip(), 160)] if res.strip() else [],
                                    why="Steghide may still hold data behind a passphrase; try passwords found "
                                        "elsewhere in the case (steghide extract -sf FILE -p PASS)."))
    return checks


# --------------------------------------------------------------------------- strings
def _strings(d: bytes) -> Check:
    sample = d[:32 * 1024 * 1024]
    ascii_ = re.findall(rb"[\x20-\x7e]{6,}", sample)
    utf16 = [m.replace(b"\x00", b"") for m in re.findall(rb"(?:[\x20-\x7e]\x00){6,}", sample)]
    blob = b"\n".join(ascii_ + utf16)
    hits: dict[str, list[str]] = {}
    for kind, rx in RX.items():
        vals = sorted({m.group(0).decode("latin-1") for m in rx.finditer(blob)})
        if kind == "ip":
            vals = [v for v in vals if not v.startswith(("0.", "255.")) and v.count(".") == 3]
        if vals:
            hits[kind] = vals[:15]
    decoded = []
    for m in B64.finditer(blob):
        try:
            raw = base64.b64decode(m.group(0) + b"=" * (-len(m.group(0)) % 4), validate=True)
        except Exception:
            continue
        if len(raw) >= 8 and _printable(raw) > 0.9:
            decoded.append(f"{_clip(m.group(0).decode(), 40)} → {_clip(raw.decode('latin-1'), 120)}")
        if len(decoded) >= 10:
            break
    if decoded:
        hits["base64"] = decoded
    details = [f"{k}: {', '.join(v[:6])}" + (f" (+{len(v) - 6})" if len(v) > 6 else "") for k, v in hits.items()]
    if not hits:
        return Check("Strings", "clean", f"{len(ascii_) + len(utf16):,} string(s), no URLs/IPs/e-mails/flags/base64")
    sev = "medium" if ("flag" in hits or "base64" in hits) else "low"
    return Check("Strings", "found", f"{sum(len(v) for v in hits.values())} interesting string(s): "
                 + ", ".join(hits), details, sev,
                 "Readable text inside the bytes: addresses, accounts, paths and encoded text often point to "
                 "what the file was used for or where it came from.")


def _entropy_regions(d: bytes, t: str | None) -> Check | None:
    if t in COMPRESSED or len(d) < 64 * 1024:
        return None
    block, hot = 64 * 1024, []
    for off in range(0, min(len(d), MAX_READ), block):
        e = _entropy(d[off:off + block])
        if e > 7.6:
            hot.append((off, e))
    if not hot:
        return Check("Entropy", "clean", "no encrypted-looking regions")
    runs, start, prev = [], hot[0][0], hot[0][0]
    for off, _ in hot[1:]:
        if off != prev + block:
            runs.append((start, prev + block))
            start = off
        prev = off
    runs.append((start, prev + block))
    return Check("Entropy", "found", f"{len(runs)} high-entropy region(s) in a {t or 'unknown'} file",
                 [f"0x{a:x}–0x{b:x} ({(b - a) // 1024} KiB)" for a, b in runs[:8]], "medium",
                 "Random-looking bytes in a format that is not compressed usually mean encrypted or packed data.")


# --------------------------------------------------------------------------- specialists
# Each specialist recognises one family of files, explains it, and may hand back extra files to examine
# (decompressed data, attachments, archive members, XOR-decoded content) plus a "route": the deep
# case module that should process it when the file is saved to a case.

SCRIPT_RX = [
    (re.compile(rb"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{20,})", re.I), "encoded PowerShell command", "high"),
    (re.compile(rb"\b(?:IEX|Invoke-Expression)\b", re.I), "runs code from a string (Invoke-Expression)", "high"),
    (re.compile(rb"DownloadString|DownloadFile|Invoke-WebRequest|Net\.WebClient|Start-BitsTransfer|bitsadmin\s+/transfer",
                re.I), "downloads from the internet", "medium"),
    (re.compile(rb"certutil(?:\.exe)?\s+-urlcache|mshta(?:\.exe)?\s+http|regsvr32[^\n]{0,40}/i:http|rundll32[^\n]{0,60}javascript",
                re.I), "living-off-the-land download/execute", "high"),
    (re.compile(rb"(?:curl|wget)[^\n|]{0,200}\|\s*(?:ba|z|da)?sh\b", re.I), "downloads and runs a shell script", "high"),
    (re.compile(rb"/dev/tcp/\d|nc(?:at)?\s+(?:-\w+\s+)*-e\s|bash\s+-i\s+>&|socat\s+exec", re.I), "reverse shell", "critical"),
    (re.compile(rb"FromBase64String|base64\s+-d|atob\(", re.I), "decodes base64 at run time", "medium"),
    (re.compile(rb"Set-MpPreference\s+-Disable|vssadmin\s+delete\s+shadows|wevtutil\s+cl|Clear-EventLog|bcdedit\s+/set",
                re.I), "disables defences or destroys evidence", "critical"),
    (re.compile(rb"\bcrontab\b|schtasks\s+/create|New-ScheduledTask|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                re.I), "sets up persistence", "high"),
]
API_RX = re.compile(rb"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetWindowsHookEx|"
                    rb"GetAsyncKeyState|URLDownloadToFile|InternetOpenUrl|WinExec|ShellExecute|CryptEncrypt|"
                    rb"IsDebuggerPresent|AdjustTokenPrivileges|LsaRetrievePrivateData|MiniDumpWriteDump|"
                    rb"LD_PRELOAD|/etc/shadow|ptrace|/bin/sh -c")


def _child(out: Path, name: str, data: bytes) -> Path:
    target = out / _safe_name(name)
    target.write_bytes(data)
    return target


def _disk_like(d: bytes) -> str | None:
    if len(d) < 1024:
        return None
    if d[512:520] == b"EFI PART":
        return "GPT disk image"
    if d[510:512] == b"\x55\xaa":
        if d[3:11] == b"NTFS    ":
            return "NTFS volume"
        if d[54:59] == b"FAT12" or d[54:59] == b"FAT16" or d[82:87] == b"FAT32":
            return "FAT volume"
        if any(d[446 + 16 * i + 4] for i in range(4)):
            return "MBR disk image"
    if len(d) > 1082 and d[1080:1082] == b"\x53\xef":
        return "ext2/3/4 volume"
    return None


def _pcap(d: bytes) -> Check:
    from collections import Counter
    from datetime import datetime, timezone
    le = d[:4] == b"\xd4\xc3\xb2\xa1"
    end = "<" if le else ">"
    link = struct.unpack_from(end + "I", d, 20)[0]
    i, n, conv, dns, hosts, first, last = 24, 0, Counter(), Counter(), Counter(), None, None
    while i + 16 <= len(d) and n < 200000:
        ts, _us, incl, _orig = struct.unpack_from(end + "IIII", d, i)
        pkt = d[i + 16:i + 16 + incl]
        i += 16 + incl
        n += 1
        first, last = first or ts, ts
        ip = pkt[14:] if link == 1 and pkt[12:14] == b"\x08\x00" else pkt if link in (101, 228) else b""
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl, proto = (ip[0] & 15) * 4, ip[9]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        seg = ip[ihl:]
        sport = dport = 0
        if proto in (6, 17) and len(seg) >= 4:
            sport, dport = struct.unpack_from(">HH", seg)
        conv[(src, dst, {6: "tcp", 17: "udp"}.get(proto, str(proto)), dport)] += 1
        if proto == 17 and 53 in (sport, dport) and len(seg) > 20:
            q, k = [], 20
            while k < len(seg) and seg[k] and len(q) < 20:
                q.append(seg[k + 1:k + 1 + seg[k]].decode("latin-1", "replace"))
                k += seg[k] + 1
            if q:
                dns[".".join(q)] += 1
        if proto == 6 and len(seg) > 20:
            m = re.search(rb"\r\nHost: ([^\r\n]+)", seg[(seg[12] >> 4) * 4:][:2048])
            if m:
                hosts[m.group(1).decode("latin-1")] += 1
    span = ""
    if first:
        span = (f"{datetime.fromtimestamp(first, timezone.utc):%Y-%m-%d %H:%M:%S} → "
                f"{datetime.fromtimestamp(last, timezone.utc):%Y-%m-%d %H:%M:%S} UTC")
    details = [f"{n:,} packets  {span}"]
    details += [f"{s} → {t} {p}/{dp}  ×{c}" for (s, t, p, dp), c in conv.most_common(8)]
    if dns:
        details.append("DNS: " + ", ".join(f"{k} ×{v}" for k, v in dns.most_common(10)))
    if hosts:
        details.append("HTTP hosts: " + ", ".join(f"{k} ×{v}" for k, v in hosts.most_common(10)))
    return Check("Network capture", "found" if (dns or hosts) else "info",
                 f"{n:,} packets, {len(conv)} conversation(s), {len(dns)} DNS name(s), {len(hosts)} web host(s)",
                 details, "low", "The capture shows who talked to whom; DNS names and web hosts are the quickest "
                                 "leads. Search the rest of the case for them (mihx01 ioc search).")


def _email(p: Path, d: bytes, out: Path) -> tuple[list[Check], list[tuple[Path, str]]]:
    import email
    from email import policy
    msg = email.message_from_bytes(d, policy=policy.default)
    details = [f"{h}: {_clip(str(msg[h]))}" for h in ("From", "To", "Subject", "Date", "Reply-To", "Return-Path",
                                                      "Message-ID", "X-Mailer") if msg[h]]
    hops = [_clip(str(r), 140) for r in msg.get_all("Received", [])]
    details += [f"hop {i + 1}: {h}" for i, h in enumerate(hops[:6])]
    kids, names = [], []
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            payload = part.get_payload(decode=True) or b""
            kids.append((_child(out, f"{p.stem}.attachment.{fn}", payload), f"attachment {fn}"))
            names.append(f"{fn} ({len(payload):,} B)")
    checks = [Check("E-mail", "info", f"from {msg['From'] or '?'}: {_clip(str(msg['Subject'] or ''), 80)}", details)]
    rt, fr = str(msg["Reply-To"] or ""), str(msg["From"] or "")
    if rt and fr and rt.split("@")[-1].strip("> ") != fr.split("@")[-1].strip("> "):
        checks.append(Check("Reply-To mismatch", "found", "replies go to a different domain than the sender",
                            [f"From: {fr}", f"Reply-To: {rt}"], "medium",
                            "A classic phishing sign: the message looks like it comes from one party, but answers "
                            "go somewhere else."))
    if names:
        checks.append(Check("Attachments", "found", f"{len(names)} attachment(s), each examined below", names, "low",
                            "Attachments are the usual way malware arrives by e-mail."))
    return checks, kids


def _xor(d: bytes) -> tuple[int, str, bytes] | None:
    head = d[:4096]
    if _printable(head[:512]) > 0.95:  # plain text is handled by the text specialist
        return None
    for key in range(1, 256):
        x = bytes(b ^ key for b in head)
        t = identify(x)
        if t == "pe" and b"This program" not in x[:512]:
            t = None  # "MZ" alone is too weak
        if t and t not in ("text", "bmp"):
            return key, t, bytes(b ^ key for b in d)
    for key in range(1, 256):
        x = bytes(b ^ key for b in head[:512])
        if _printable(x) > 0.97 and len(x.split()) > 10:
            return key, "text", bytes(b ^ key for b in d)
    return None


def specialists(p: Path, d: bytes, t: str | None, out: Path, log: Log) -> tuple[list[Check], list[tuple[Path, str]], str | None, str | None]:
    """Returns (checks, extra files to examine, route, better type name)."""
    checks: list[Check] = []
    kids: list[tuple[Path, str]] = []
    route, better = None, None

    if t in ("ewf", "vmdk", "vhd", "vhdx"):
        name = {"ewf": "E01 (EnCase) disk image", "vmdk": "VMware disk", "vhd": "Hyper-V disk", "vhdx": "Hyper-V disk"}[t]
        checks.append(Check("Disk image", "info", f"{name}: deep disk analysis will run when saved to a case"
                            if t == "ewf" else f"{name}: convert to raw (qemu-img convert -O raw) for disk analysis",
                            why="Partitions, hidden volumes, deleted files and slack need the disk module."))
        return checks, kids, ("disk" if t == "ewf" else "identify-only"), name
    disk = _disk_like(d) if t in (None, "text", "riff") or (t and d[510:512] == b"\x55\xaa") else None
    if disk:
        better, route = disk, "disk"
        from .partitions import parse_layout
        try:
            with p.open("rb") as fh:
                layout = parse_layout(fh, p.stat().st_size)
            parts = [f"{x.index}: {x.type_name} start {x.start} ({x.length * 512 // 1024 // 1024} MiB)"
                     for x in layout.partitions]
        except Exception as exc:
            parts = [f"partition table could not be read: {exc}"]
        checks.append(Check("Disk image", "info", f"{disk}: deep disk analysis will run when saved to a case",
                            parts, why="Partitions, hidden volumes in gaps, deleted files and slack need the disk "
                                       "module (mihx01 disk analyze)."))
        return checks, kids, route, better

    ext = p.suffix.lower()
    if t is None and ext in (".mem", ".vmem", ".dmp", ".lime", ".raw") and p.stat().st_size > 64 * 1024 * 1024:
        checks.append(Check("Memory image", "info", "looks like a memory capture",
                            ["run the Memory page (mihx01 memory sweep) — needs Volatility 3"],
                            why="Processes, network connections and command lines live in RAM, not on disk."))
        return checks, kids, "memory", "memory image"

    if t == "sqlite":
        from . import browser
        kind = browser.detect(p)
        if kind:
            from collections import Counter
            from urllib.parse import urlparse
            ev = browser.parse(p)
            acts = Counter(e["action"] for e in ev)
            domains = Counter(urlparse(str(e.get("subject") or "")).hostname for e in ev if e.get("subject"))
            downloads = [str(e.get("subject")) for e in ev if e["action"] == "downloaded"]
            risky = [x for x in downloads if re.search(r"\.(exe|dll|ps1|bat|scr|js|vbs|hta|msi|iso|zip|7z|rar)$", x, re.I)]
            details = [", ".join(f"{k} ×{v}" for k, v in acts.items())]
            details += ["top sites: " + ", ".join(f"{k} ×{v}" for k, v in domains.most_common(8) if k)]
            details += [f"download: {_clip(x, 140)}" for x in downloads[:8]]
            checks.append(Check("Browser history", "found" if risky else "info",
                                f"{kind} history: {len(ev):,} events, {len(downloads)} download(s)", details,
                                "medium" if risky else "info",
                                "Downloads of programs or archives are often the first step of an intrusion; "
                                "the time of the download anchors the timeline."))
            return checks, kids, "browser", f"{kind} browser history"
        try:
            from .browser import _open_copy, _tables
            con, tmp = _open_copy(p)
            try:
                tables = sorted(_tables(con))
                counts = []
                for tb in tables[:30]:
                    q = 'SELECT COUNT(*) FROM "' + tb.replace('"', '""') + '"'
                    counts.append(f"{tb}: {con.execute(q).fetchone()[0]:,} row(s)")
            finally:
                con.close()
                shutil.rmtree(tmp, ignore_errors=True)
            checks.append(Check("Database", "info", f"SQLite with {len(tables)} table(s)", counts,
                                why="App databases (chats, notes, caches) often hold user activity."))
        except Exception as exc:
            checks.append(Check("Database", "error", f"SQLite could not be read: {exc}"))

    if t == "text" or (t is None and _printable(d[:4096]) > 0.85):
        head = d[:65536]
        if re.match(rb"(?:Received|Return-Path|From|Delivered-To|MIME-Version|Message-ID):", head, re.I) and \
                re.search(rb"\n(?:Subject|From):", head, re.I):
            c2, k2 = _email(p, d, out)
            return checks + c2, k2, None, "e-mail message"
        from . import logs
        lines = head.decode("utf-8", "replace").splitlines()[:3000]
        hits = sum(1 for ln in lines if any(rx.search(ln) for rx, _ in logs.PATTERNS))
        if hits >= 3:
            from collections import Counter
            ev = logs.parse(p)
            acts = Counter(e["action"] for e in ev)
            fails = Counter(m.group(1) for e in ev if e["action"] in ("ssh failed", "ssh invalid user")
                            for m in [re.search(r"from (\S+)", str(e.get("detail") or ""))] if m)
            ok = Counter(m.group(1) for e in ev if e["action"] == "ssh accepted"
                         for m in [re.search(r"from (\S+)", str(e.get("detail") or ""))] if m)
            brute = [ip for ip, n in fails.items() if n >= 3 and ip in ok]
            details = [", ".join(f"{k} ×{v}" for k, v in acts.most_common())]
            details += [f"failed logins from {ip}: {n}" for ip, n in fails.most_common(5)]
            details += [f"successful login from {ip}: {n}" for ip, n in ok.most_common(5)]
            sev = "high" if brute or acts.get("user added") else "info"
            checks.append(Check("Linux log", "found" if sev != "info" else "info",
                                f"{len(ev):,} security event(s)" + (f"; brute force then success from {', '.join(brute)}"
                                                                    if brute else ""), details, sev,
                                "Repeated failures followed by a success from the same address usually means a "
                                "guessed password; new users and sudo use show what happened next."))
            return checks, kids, "logs", "Linux log"
        if head[:200].count(b",") >= 3 and re.search(rb"TimeCreated|EventId|SourceFilename|ExecutableName|LastWriteTime",
                                                      head[:2000]):
            checks.append(Check("Tool output", "info", "looks like an EZ tools CSV",
                                ["use the Windows artifacts page (mihx01 windows ingest)"],
                                why="Windows event logs, prefetch and registry exports become timeline events."))
        found = []
        for rx, what, sev in SCRIPT_RX:
            for m in list(rx.finditer(d[:8 * 1024 * 1024]))[:3]:
                snippet = _clip(m.group(0).decode("latin-1"), 60)
                if m.groups():
                    try:
                        dec = base64.b64decode(m.group(1) + b"=" * (-len(m.group(1)) % 4))
                        dec_s = dec.decode("utf-16-le") if dec[1:2] == b"\x00" else dec.decode("latin-1")
                        snippet = f"decodes to: {dec_s}   (from {snippet})"
                        kids.append((_child(out, f"{p.stem}.decoded.ps1", dec_s.encode()), "decoded PowerShell"))
                    except Exception:
                        pass
                found.append((sev, f"{what}: {_clip(snippet, 240)}"))
        if found:
            worst = max((s for s, _ in found), key=lambda s: SEV_ORDER[s])
            checks.append(Check("Script behaviour", "found", f"{len(found)} suspicious command pattern(s)",
                                [x for _, x in found], worst,
                                "These are the commands attackers use to download, hide, run and persist code."))
        stripped = re.sub(rb"\s+", b"", head)
        if len(stripped) >= 32 and len(stripped) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", stripped):
            try:
                raw = base64.b64decode(re.sub(rb"\s+", b"", d))
                kids.append((_child(out, f"{p.stem}.base64-decoded", raw), "whole file was base64"))
                checks.append(Check("Encoding", "found", "the whole file is base64; decoded and examined below",
                                    [f"{len(raw):,} bytes decoded, type {identify(raw) or 'unknown'}"], "medium",
                                    "Encoding a file as base64 hides its real type from simple filters."))
            except Exception:
                pass

    if t in ("gzip", "bzip2", "xz"):
        import bz2
        import gzip
        import lzma
        try:
            raw = {"gzip": gzip.decompress, "bzip2": bz2.decompress, "xz": lzma.decompress}[t](d)[:MAX_UNPACK]
            kids.append((_child(out, f"{p.stem}.decompressed", raw), f"decompressed {t}"))
            checks.append(Check("Compressed", "info", f"{t} data: {len(raw):,} bytes after decompression, examined below"))
        except Exception as exc:
            checks.append(Check("Compressed", "error", f"{t} data could not be decompressed: {exc}"))

    if len(d) > 262 and d[257:262] == b"ustar":
        import tarfile
        better = "tar archive"
        try:
            with tarfile.open(fileobj=io.BytesIO(d)) as tf:
                members = [m for m in tf.getmembers() if m.isfile()][:MAX_CHILDREN]
                for m in members:
                    data = tf.extractfile(m).read()
                    kids.append((_child(out, f"{p.stem}.tar.{m.name}", data), f"from tar: {m.name}"))
            checks.append(Check("Archive", "info", f"tar archive with {len(members)} file(s), each examined below",
                                [m.name for m in members[:15]]))
        except Exception as exc:
            checks.append(Check("Archive", "error", f"tar could not be read: {exc}"))

    if t in ("7z", "rar", "cab"):
        listing = _tool("7z", ["l", "-ba", str(p)], 60)
        if listing is None:
            checks.append(Check("Archive", "skipped", f"{t} archive: install 7-Zip (apt install 7zip) to list and unpack"))
        else:
            dest = out / f"{_safe_name(p.stem)}.unpacked"
            res = _tool("7z", ["x", "-y", "-p", f"-o{dest}", str(p)], 120) or ""
            files = [x for x in dest.rglob("*") if x.is_file()][:MAX_CHILDREN] if dest.exists() else []
            kids += [(x, f"unpacked from {p.name}") for x in files]
            enc = "Wrong password" in res or "encrypted" in res.lower()
            checks.append(Check("Archive", "found" if enc else "info",
                                f"{t} archive: {len(files)} file(s) unpacked" + ("; some are password-protected" if enc else ""),
                                [_clip(ln, 140) for ln in listing.splitlines()[:15]], "medium" if enc else "info",
                                "Look for the password elsewhere in the case." if enc else ""))

    if t in ("pe", "elf", "macho"):
        apis = sorted({m.group(0).decode("latin-1") for m in API_RX.finditer(d)})
        sections = []
        if t == "pe":
            try:
                off = struct.unpack_from("<I", d, 0x3C)[0]
                nsec, opt = struct.unpack_from("<H", d, off + 6)[0], struct.unpack_from("<H", d, off + 20)[0]
                for s in range(nsec):
                    o = off + 24 + opt + 40 * s
                    name = d[o:o + 8].rstrip(b"\x00").decode("latin-1")
                    size, ptr = struct.unpack_from("<II", d, o + 16)
                    sections.append((name, round(_entropy(d[ptr:ptr + size]), 2)))
            except Exception:
                pass
        packed = [n for n, e in sections if n.upper().startswith(("UPX", ".ASPACK", ".PETITE", "MPRESS")) or e > 7.2]
        details = [f"section {n}: entropy {e}" for n, e in sections[:10]] + ([f"APIs: {', '.join(apis)}"] if apis else [])
        injection = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= set(apis)
        if packed or apis:
            checks.append(Check("Program behaviour", "found",
                                ("packed/encrypted sections; " if packed else "") +
                                (f"{len(apis)} sensitive API/string(s)" if apis else ""), details,
                                "high" if injection or packed else "medium",
                                "Process injection, keylogging, downloading and credential APIs, or a packed body, "
                                "are typical of malware. Run it only in a sandbox."))
        else:
            checks.append(Check("Program", "info", f"{t} program, no packing or sensitive APIs seen", details))

    if t == "ole":
        if re.search(rb"Attribute VB_|_VBA_PROJECT|VBA\x00", d):
            res = _tool("olevba", ["--decode", str(p)], 90)
            checks.append(Check("Office macros", "found", "the document contains VBA macros",
                                [_clip(x, 160) for x in (res or "install oletools (pip install oletools) to read "
                                                               "the macro code").splitlines() if x.strip()][:15],
                                "high", "Macros are programs inside the document and a common malware delivery method."))
        else:
            checks.append(Check("Office document", "info", "legacy Office/OLE file without macros"))

    if t in ("pcap",):
        checks.append(_pcap(d))
        route = "network"
    if t == "pcapng":
        res = _tool("tshark", ["-r", str(p), "-q", "-z", "conv,ip"], 120)
        checks.append(Check("Network capture", "info" if res else "skipped",
                            "pcapng capture" + ("" if res else ": install tshark to summarise it"),
                            [ln for ln in (res or "").splitlines() if "<->" in ln][:12]))
        route = "network"
    if t == "evtx":
        checks.append(Check("Event log", "info", "Windows event log (.evtx)",
                            ["convert with EvtxECmd, then use the Windows artifacts page (mihx01 windows ingest)"]))
    if t == "registry-hive":
        checks.append(Check("Registry hive", "info", "Windows registry hive",
                            ["a SYSTEM hive feeds the USB devices page (mihx01 usb link --system)",
                             "RECmd/RegRipper give the full picture"]))
        route = "registry"
    if t == "lnk":
        checks.append(Check("Shortcut", "info", "Windows shortcut (.lnk): the strings below show its target",
                            why="LNK files prove a file or folder was opened, even after it was deleted."))

    if t is None and len(d) >= 64:
        x = _xor(d)
        if x:
            key, xt, raw = x
            kids.append((_child(out, f"{p.stem}.xor-0x{key:02x}.{xt}", raw), f"XOR key 0x{key:02x}"))
            checks.append(Check("XOR encoding", "found", f"single-byte XOR with key 0x{key:02x} reveals a {xt} file",
                                [f"decoded copy examined below"], "high",
                                "XOR with one byte is the simplest way to disguise a file; it hides it from signature "
                                "checks but not from a brute-force of all 255 keys."))
        elif _entropy(d[:1024 * 1024]) > 7.9:
            checks.append(Check("Unknown data", "found", "no known format and random-looking bytes",
                                [f"entropy {_entropy(d[:1024 * 1024]):.3f} bits/byte"], "medium",
                                "This is what encrypted data (a container, ransomware output, a key) looks like."))
    return checks, kids, route, better


# --------------------------------------------------------------------------- main
def examine(path: str | Path, out_dir: str | Path, yara_rules: str | Path | None = None, log: Log = print,
            depth: int = 0, origin: str = "original", _budget: list[int] | None = None) -> Artifact:
    p = Path(path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    budget = _budget if _budget is not None else [MAX_CHILDREN]
    with p.open("rb") as fh:
        d = fh.read(MAX_READ)
    t = identify(d)
    art = Artifact(str(p), p.name, p.stat().st_size, t, depth, origin)
    pad = "  " * depth
    log(f"[auto] {pad}examining {p.name} ({t or 'unknown type'}, {art.size:,} bytes)")

    # identify + hashes
    if art.size <= len(d):
        art.hashes = {a: hashlib.new(a, d).hexdigest() for a in ("md5", "sha1", "sha256")}
    else:  # only part of the file is in memory: hash the whole file from disk
        from ..core.hashing import hash_file
        art.hashes = dict(hash_file(p, ("md5", "sha1", "sha256")).digests)
    ext = p.suffix.lower().lstrip(".")
    claimed = EXT_TYPES.get(ext)
    id_details = [f"real type from the bytes: {t or 'unknown'}", f"name says: .{ext or '(none)'}",
                  f"sha256 {art.hashes['sha256']}"]
    if p.stat().st_size > MAX_READ:
        id_details.append(f"only the first {MAX_READ // 1024 // 1024} MiB were examined")
    if claimed and t and claimed != t and not (claimed == "riff" and t in ("wav", "webp")) and t != "text":
        art.checks.append(Check("Identity", "found", f"the name says .{ext} but the bytes are {t}", id_details, "medium",
                                "A renamed file is a simple way to hide what it is (for example an archive named .jpg)."))
    else:
        art.checks.append(Check("Identity", "info", f"{t or 'unknown'} file", id_details))

    # what kind of thing is this, and which specialist handles it
    spec_checks, spec_kids, art.route, better = specialists(p, d, t, out, log)
    if better:
        art.type = better
    if art.route == "identify-only":
        art.route = None
        art.checks += spec_checks
        return art
    if art.route in ("disk", "memory"):  # whole images: carving and LSB make no sense; the deep module takes over
        art.checks += spec_checks
        art.checks.append(_strings(d[:16 * 1024 * 1024]))
        return art

    # metadata
    meta, extra = [], []
    if t == "gif":
        a, b = _gif(d); meta += a; extra += b
    if t == "png":
        a, b = _png(d); meta += a; extra += b
    if t == "jpeg":
        a, b = _jpeg(d); meta += a; extra += b
    if t in ("jpeg", "png", "gif", "bmp", "tiff", "webp"):
        a, b = _pillow(p); meta += [x for x in a if x not in meta]; extra += b
    if t == "pdf":
        a, b = _pdf(d); meta += a; extra += b
    if t == "zip":
        a, b = _zip(p, d); meta += a; extra += b
    if t in ("pe", "elf"):
        meta += _exe(t, d)
    exif = _tool("exiftool", ["-j", "-G", "-a", "-u", str(p)], timeout=60)
    if exif and exif.lstrip().startswith("["):
        try:
            tags = json.loads(exif)[0]
            keep = {k: v for k, v in tags.items() if not k.startswith(("File:", "SourceFile", "ExifTool:"))
                    and not str(v).startswith("(Binary data")}
            meta.append(f"exiftool: {len(keep)} tag(s)")
            meta += [f"  {k}: {_clip(str(v), 100)}" for k, v in list(keep.items())[:25]]
        except Exception:
            pass
    art.checks.append(Check("Metadata", "info" if meta else "clean", f"{len(meta)} item(s)" if meta else "none found",
                            meta))
    art.checks += extra
    art.checks += spec_checks

    # hidden data
    rep = hidden.analyze_bytes(d, str(p))
    carve: list[tuple[int, int, str, str]] = []  # (start, end, type, why)
    if rep.trailing_bytes:
        start = rep.logical_end or 0
        art.checks.append(Check("Hidden data", "found",
                                f"{rep.trailing_bytes:,} bytes after the end of the {t} data"
                                + (f" (a {rep.trailing_type} file)" if rep.trailing_type else ""),
                                [f"logical end at offset {start} (0x{start:x}); file is {len(d):,} bytes",
                                 f"entropy of the extra bytes: {rep.trailing_entropy}",
                                 f"reproduce: dd if='{p.name}' bs=1 skip={start} of=tail.bin"], "high",
                                "Viewers stop at the format's end marker, so anything after it is invisible. "
                                "This is the most common way to hide a file inside a picture or document."))
        carve.append((start, len(d), rep.trailing_type or "bin", f"appended at 0x{start:x}"))
    sus = [e for e in rep.embedded if e["where"] == "after the logical end" or e["type"] in hidden.CONTAINER_TYPES]
    if rep.trailing_bytes:  # already reported (and carved) as appended data
        sus = [e for e in sus if e["offset"] < (rep.logical_end or 0)]
    for e in sus:
        if not any(a <= e["offset"] < b for a, b, _, _ in carve) and t != "zip":
            carve.append((e["offset"], len(d), e["type"], f"{e['type']} signature at 0x{e['offset']:x}"))
    if sus:
        art.checks.append(Check("Embedded files", "found", f"{len(sus)} archive/executable signature(s) inside",
                                [f"{e['type']} at offset {e['offset']} ({e['where']})" for e in sus[:10]],
                                "high", "Another file (archive, program, database) is stored inside this one."))
    if not rep.trailing_bytes and not sus:
        art.checks.append(Check("Hidden data", "clean",
                                "nothing after the logical end, no embedded archives or programs"
                                if t in hidden.ENDS else "no embedded archives or programs",
                                rep.notes))
    ent = _entropy_regions(d, t)
    if ent:
        art.checks.append(ent)

    # stego
    lsb = _lsb(p, t or "")
    if lsb:
        art.checks.append(lsb)
    art.checks += _stego_tools(p, t or "", out)

    # strings
    if t not in ("text",) or len(d) < 8 * 1024 * 1024:
        art.checks.append(_strings(d))

    # yara
    if yara_rules:
        from . import yarascan
        if not yarascan.available():
            art.checks.append(Check("YARA", "skipped", "yara-python not installed (pip install yara-python)"))
        else:
            try:
                matches = [m for m in yarascan.scan(yarascan.compile_rules(yara_rules), p) if m.get("rule")]
                art.checks.append(Check("YARA", "found" if matches else "clean",
                                        f"{len(matches)} rule match(es)" if matches else "no rule matched",
                                        [m["rule"] for m in matches], "high" if matches else "info",
                                        "A YARA rule describes known-bad or interesting content."))
            except Exception as exc:
                art.checks.append(Check("YARA", "error", f"rules could not be used: {exc}"))

    # recurse into carved and unpacked content
    if depth < MAX_DEPTH:
        stem = _safe_name(p.stem)
        for start, end, ctype, why in carve[:5]:
            if budget[0] <= 0:
                break
            piece = d[start:end]
            sub_end = hidden.ENDS.get(ctype, lambda _x: None)(piece)
            piece = piece[:sub_end] if sub_end and ctype != "bin" else piece
            target = out / f"{stem}.0x{start:x}.{ctype}"
            target.write_bytes(piece)
            budget[0] -= 1
            log(f"[auto] {pad}  carved {len(piece):,} bytes at 0x{start:x} → {target.name}")
            art.children.append(examine(target, out, yara_rules, log, depth + 1, why, budget))
        for kid, why in spec_kids:
            if budget[0] <= 0:
                break
            budget[0] -= 1
            art.children.append(examine(kid, out, yara_rules, log, depth + 1, why, budget))
        archive = [(0, d)] if t == "zip" else []  # carved archives are unpacked when they are examined
        for start, blob in archive:
            try:
                z = zipfile.ZipFile(io.BytesIO(blob))
            except Exception:
                continue
            dest = out / f"{stem}.unzipped"
            total = 0
            for info in z.infolist():
                if info.is_dir() or budget[0] <= 0 or info.flag_bits & 1:
                    continue
                if total + info.file_size > MAX_UNPACK:
                    log(f"[warning] {pad}  stopped unpacking: more than {MAX_UNPACK // 1024 // 1024} MiB")
                    break
                safe = dest / "/".join(_safe_name(x) for x in Path(info.filename).parts if x not in ("..", "/"))
                safe.parent.mkdir(parents=True, exist_ok=True)
                try:
                    safe.write_bytes(z.read(info))
                except Exception as exc:
                    log(f"[warning] {pad}  could not unpack {info.filename}: {exc}")
                    continue
                total += info.file_size
                budget[0] -= 1
                art.children.append(examine(safe, out, yara_rules, log, depth + 1,
                                            f"unpacked from {p.name}: {info.filename}", budget))
    return art


# --------------------------------------------------------------------------- verdict
NEXT = {
    "Hidden data": "Open the carved file listed under it; it is the hidden content.",
    "Embedded files": "Look at the carved pieces; archives were unpacked and examined too.",
    "Stego (LSB)": "Read the decoded text above; zsteg -a gives every bit-plane variant.",
    "steghide": "The extracted payload is in the output folder.",
    "Location": "Check the GPS position on the map link and compare with other evidence.",
    "Identity": "Treat the file as its real type, not its name.",
    "Encrypted entries": "Search the case for a password (strings, notes, browser history).",
    "PDF active content": "Do not open it outside a sandbox; extract the JavaScript (pdf-parser, peepdf).",
    "Office macros": "Extract and read the macro code (olevba) before anyone opens the document.",
    "Strings": "Search the other evidence for these addresses and names (mihx01 ioc search).",
    "Script behaviour": "Read the decoded commands: they say what was downloaded and where it ran. Search the "
                        "case for the addresses (Indicators page).",
    "Reply-To mismatch": "Treat the e-mail as phishing: check who replied, and whether the attachment was opened.",
    "Attachments": "Each attachment was examined below; act on its own findings.",
    "Linux log": "Open the Timeline around the successful login and check what the account did next.",
    "Browser history": "Check the downloads against the Timeline: what ran right after each one?",
    "Network capture": "Search the case for the DNS names and hosts (Indicators page).",
    "XOR encoding": "Open the decoded copy; the key shows deliberate hiding.",
    "Unknown data": "Look for a container or key elsewhere in the case (VeraCrypt, 7-Zip, GPG).",
    "Program behaviour": "Do not run it outside a sandbox; hash it and check the hash sets / VirusTotal.",
    "GIF comments": "Read the comment text; decode anything that looks encoded.",
    "PNG text": "Read the text chunks; unusual keys are often deliberate.",
    "PNG chunks": "Extract the unknown chunk bytes; they are skipped by every viewer.",
    "JPEG comments": "Read the comment text; decode anything that looks encoded.",
    "Archive comment": "Read the comment; it may hold a password or note.",
    "Path traversal": "Never unpack it normally; list it with 'unzip -l' only.",
    "Entropy": "Carve the high-entropy region and test it as an encrypted container.",
    "YARA": "Read the matching rule's description to see what it identifies.",
    "Archive": "Look for the archive password elsewhere in the case.",
    "Encoding": "The decoded copy was examined below.",
}


def verdict(root: Artifact) -> tuple[str, list[str]]:
    found = root.found()
    if not found:
        return ("Nothing hidden or suspicious was found by any check. That does not prove the file is clean; "
                "it means none of the automated techniques found anything.", [])
    worst = found[0][1].severity
    head = {"critical": "Hidden content was recovered.", "high": "This file is hiding something.",
            "medium": "There are things worth a closer look.", "low": "Mostly normal, with a few details to note.",
            "info": "Nothing alarming."}[worst]
    steps, seen = [], set()
    for _, c in found:
        tip = NEXT.get(c.name)
        if tip and tip not in seen:
            seen.add(tip)
            steps.append(tip)
    return head, steps


def guess_kind(p: Path) -> str:
    """Evidence kind for intake, from the bytes (cheap: no unpacking, no parsing beyond a peek)."""
    try:
        with p.open("rb") as fh:
            d = fh.read(1 << 20)
    except OSError:
        return "file"
    t = identify(d)
    if t in ("ewf", "vmdk", "vhd", "vhdx") or ((t in (None, "text", "riff") or d[510:512] == b"\x55\xaa")
                                               and _disk_like(d)):
        return "disk"
    if t is None and p.suffix.lower() in (".mem", ".vmem", ".dmp", ".lime", ".raw") and p.stat().st_size > 64 << 20:
        return "memory"
    if t == "regf":
        return "registry"
    if t in ("pcap", "pcapng"):
        return "network"
    if t == "sqlite":
        from . import browser
        try:
            if browser.detect(p):
                return "browser"
        except Exception:
            pass
    if t == "text":
        from . import logs
        lines = d.decode("utf-8", "replace").splitlines()[:3000]
        if sum(1 for ln in lines if any(rx.search(ln) for rx, _ in logs.PATTERNS)) >= 3:
            return "logs"
    return "file"
