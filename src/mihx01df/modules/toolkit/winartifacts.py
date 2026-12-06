"""Windows artifact parsers written from the specifications: shortcuts (.lnk) and Recycle Bin $I files.

LNK (MS-SHLLINK): target times, size and attributes, drive type, volume serial and label, local and
network paths, arguments, working directory, and from the tracker block the NetBIOS name of the
machine the link was made on plus the MAC address embedded in its file droid (a UUID v1).

$I files (Vista+): version 1 (fixed 520-byte path) and version 2 (Windows 10+, length-prefixed),
giving the original path, the size and the deletion time.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ...core.timeutil import filetime_to_utc, iso

DRIVE = {0: "unknown", 1: "no root dir", 2: "removable", 3: "fixed", 4: "network", 5: "CD-ROM", 6: "RAM disk"}
ATTR = {0x1: "readonly", 0x2: "hidden", 0x4: "system", 0x10: "directory", 0x20: "archive", 0x80: "normal",
        0x100: "temporary", 0x800: "compressed", 0x4000: "encrypted"}
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


@dataclass
class Lnk:
    path: str
    created: str | None = None
    accessed: str | None = None
    modified: str | None = None
    target_size: int = 0
    attributes: list[str] = field(default_factory=list)
    drive_type: str | None = None
    volume_serial: str | None = None
    volume_label: str | None = None
    local_path: str | None = None
    network_path: str | None = None
    name: str | None = None
    relative_path: str | None = None
    working_dir: str | None = None
    arguments: str | None = None
    icon: str | None = None
    machine_id: str | None = None
    mac: str | None = None

    @property
    def target(self) -> str:
        return self.local_path or self.network_path or self.relative_path or "?"

    def to_dict(self) -> dict:
        return {**asdict(self), "target": self.target}


def _ft(v: int) -> str | None:
    dt = filetime_to_utc(v) if v else None
    return iso(dt) if dt else None


def _cstr(d: bytes, off: int, wide: bool = False) -> str:
    if wide:
        end = off
        while end + 1 < len(d) and d[end:end + 2] != b"\x00\x00":
            end += 2
        return d[off:end].decode("utf-16-le", "replace")
    end = d.find(b"\x00", off)
    return d[off:end if end != -1 else len(d)].decode("cp1252", "replace")


def parse_lnk(path: str | Path) -> Lnk:
    p = Path(path)
    d = p.read_bytes()
    if len(d) < 0x4C or struct.unpack_from("<I", d, 0)[0] != 0x4C or d[4:20] != LNK_CLSID:
        raise ValueError(f"{p.name} is not a Windows shortcut (bad header)")
    flags, attrs = struct.unpack_from("<II", d, 20)
    ctime, atime, mtime = struct.unpack_from("<QQQ", d, 28)
    size = struct.unpack_from("<I", d, 52)[0]
    r = Lnk(str(p), _ft(ctime), _ft(atime), _ft(mtime), size, [n for b, n in ATTR.items() if attrs & b])
    i = 0x4C
    if flags & 0x1:  # LinkTargetIDList
        i += 2 + struct.unpack_from("<H", d, i)[0]
    if flags & 0x2:  # LinkInfo
        li = i
        li_size, li_hdr, li_flags, vol_off, base_off, net_off = struct.unpack_from("<IIIIII", d, li)
        uni_base = struct.unpack_from("<I", d, li + 28)[0] if li_hdr >= 0x24 else 0
        if li_flags & 0x1 and vol_off:
            v = li + vol_off
            _vsize, dtype, serial, label_off = struct.unpack_from("<IIII", d, v)
            r.drive_type = DRIVE.get(dtype, str(dtype))
            r.volume_serial = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"
            if label_off == 0x14:
                r.volume_label = _cstr(d, v + struct.unpack_from("<I", d, v + 16)[0], wide=True)
            else:
                r.volume_label = _cstr(d, v + label_off)
            r.local_path = _cstr(d, li + uni_base, wide=True) if uni_base else _cstr(d, li + base_off)
        if li_flags & 0x2 and net_off:
            n = li + net_off
            r.network_path = _cstr(d, n + struct.unpack_from("<I", d, n + 8)[0])
        i = li + li_size
    wide = bool(flags & 0x80)
    for bit, attr in ((0x4, "name"), (0x8, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"),
                      (0x40, "icon")):
        if flags & bit:
            count = struct.unpack_from("<H", d, i)[0]
            i += 2
            raw = d[i:i + count * (2 if wide else 1)]
            setattr(r, attr, raw.decode("utf-16-le" if wide else "cp1252", "replace"))
            i += count * (2 if wide else 1)
    while i + 8 <= len(d):  # extra data blocks
        bsize, sig = struct.unpack_from("<II", d, i)
        if bsize < 8:
            break
        if sig == 0xA0000003 and bsize >= 0x60:  # tracker data block
            r.machine_id = _cstr(d, i + 16)[:16]
            droid_file = d[i + 48:i + 64]
            try:
                u = uuid.UUID(bytes_le=droid_file)
                if u.version == 1:
                    r.mac = ":".join(f"{(u.node >> s) & 0xFF:02x}" for s in range(40, -1, -8))
            except ValueError:
                pass
        i += bsize
    return r


def lnk_events(r: Lnk) -> list[dict]:
    out = []
    for when, action in ((r.created, "target created"), (r.modified, "target modified"),
                         (r.accessed, "target accessed")):
        if when:
            out.append({"ts_utc": when, "artifact": "lnk", "action": action, "subject": r.target,
                        "detail": f"{Path(r.path).name}; volume {r.volume_serial or '?'} ({r.drive_type or '?'}); "
                                  f"machine {r.machine_id or '?'}", "ref": r.path})
    return out


# ------------------------------------------------------------------ recycle bin
@dataclass
class Deleted:
    path: str
    original: str
    size: int
    deleted: str | None
    version: int

    def to_dict(self) -> dict:
        return asdict(self)


def parse_i(path: str | Path) -> Deleted:
    p = Path(path)
    d = p.read_bytes()
    if len(d) < 28:
        raise ValueError(f"{p.name} is too short for a $I file")
    version, size, ft = struct.unpack_from("<QQQ", d, 0)
    if version == 1:
        name = d[24:24 + 520].decode("utf-16-le", "replace").split("\x00")[0]
    elif version == 2:
        n = struct.unpack_from("<I", d, 24)[0]
        name = d[28:28 + n * 2].decode("utf-16-le", "replace").rstrip("\x00")
    else:
        raise ValueError(f"{p.name}: unknown $I version {version}")
    return Deleted(str(p), name, size, _ft(ft), version)


def find_i_files(root: str | Path) -> list[Path]:
    r = Path(root)
    if r.is_file():
        return [r]
    return sorted(x for x in r.rglob("$I*") if x.is_file())


def recycle_events(rows: list[Deleted]) -> list[dict]:
    return [{"ts_utc": r.deleted, "artifact": "recyclebin", "action": "deleted", "subject": r.original,
             "detail": f"{r.size:,} bytes; {Path(r.path).name}", "ref": r.path} for r in rows if r.deleted]
