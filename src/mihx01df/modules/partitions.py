"""Pure-Python partition table parsing and hidden-volume detection.

Independent of the Sleuth Kit on purpose: when two independent parsers (this one
and mmls) agree, the partition layout is corroborated; when they disagree, that
is itself worth a look.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import asdict, dataclass, field
from typing import BinaryIO

SECTOR = 512
EXTENDED_TYPES = {0x05, 0x0F, 0x85}

MBR_TYPES = {
    0x00: "empty", 0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended", 0x06: "FAT16",
    0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA", 0x0F: "Extended LBA",
    0x82: "Linux swap", 0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM",
    0xEE: "GPT protective", 0xEF: "EFI system",
}
GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
}


@dataclass
class Partition:
    index: int
    scheme: str            # mbr-primary, mbr-logical, gpt
    start: int             # sector
    length: int            # sectors
    type_code: str
    type_name: str
    bootable: bool = False
    name: str = ""

    @property
    def end(self) -> int:
        return self.start + self.length - 1


@dataclass
class Layout:
    scheme: str                       # mbr, gpt, none
    disk_sectors: int
    sector_size: int = SECTOR
    disk_signature: str | None = None
    boot_signature_ok: bool = False
    boot_code_present: bool = False
    partitions: list[Partition] = field(default_factory=list)
    tables: list[int] = field(default_factory=list)  # sectors holding partition tables
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _read(fh: BinaryIO, sector: int, count: int = 1, ss: int = SECTOR) -> bytes:
    fh.seek(sector * ss)
    return fh.read(count * ss)


def _mbr_entries(sector: bytes) -> list[tuple[int, int, int, int]]:
    out = []
    for i in range(4):
        e = sector[446 + 16 * i: 462 + 16 * i]
        status, ptype = e[0], e[4]
        start, length = struct.unpack_from("<II", e, 8)
        out.append((status, ptype, start, length))
    return out


def parse_layout(fh: BinaryIO, disk_bytes: int, ss: int = SECTOR) -> Layout:
    disk_sectors = disk_bytes // ss
    mbr = _read(fh, 0, 1, ss)
    layout = Layout("none", disk_sectors, ss)
    if len(mbr) < 512:
        layout.warnings.append("image smaller than one sector")
        return layout
    layout.boot_signature_ok = mbr[510:512] == b"\x55\xaa"
    if not layout.boot_signature_ok:
        layout.warnings.append("no 55AA boot signature at offset 510: no valid MBR (wiped, destroyed, or a bare volume)")
        return layout
    entries = _mbr_entries(mbr)
    # A VBR (bare volume) also ends in 55AA; its 'entries' are boot code garbage.
    if mbr[3:11] in (b"NTFS    ", b"EXFAT   ") or mbr[0x36:0x3B] in (b"FAT12", b"FAT16") or mbr[0x52:0x57] == b"FAT32":
        layout.warnings.append("sector 0 is a volume boot record: the image is a bare file system, not a partitioned disk")
        return layout
    layout.scheme = "mbr"
    layout.tables.append(0)
    layout.disk_signature = f"0x{struct.unpack_from('<I', mbr, 0x1B8)[0]:08x}"
    layout.boot_code_present = any(mbr[:440])

    if any(p == 0xEE for _, p, _, _ in entries):
        return _parse_gpt(fh, layout, ss)

    idx = 0
    for slot, (status, ptype, start, length) in enumerate(entries):
        if ptype == 0 or length == 0:
            continue
        idx += 1
        if status not in (0x00, 0x80):
            layout.warnings.append(f"primary slot {slot}: invalid status byte 0x{status:02x}")
        layout.partitions.append(Partition(idx, "mbr-primary", start, length, f"0x{ptype:02x}",
                                           MBR_TYPES.get(ptype, "unknown"), status == 0x80))
        if ptype in EXTENDED_TYPES:
            idx = _walk_ebr(fh, layout, start, idx, ss)
    return layout


def _walk_ebr(fh: BinaryIO, layout: Layout, ext_start: int, idx: int, ss: int) -> int:
    ebr_sector, seen = ext_start, set()
    while ebr_sector and ebr_sector not in seen and ebr_sector < layout.disk_sectors:
        seen.add(ebr_sector)
        data = _read(fh, ebr_sector, 1, ss)
        if data[510:512] != b"\x55\xaa":
            layout.warnings.append(f"EBR at sector {ebr_sector} has no 55AA signature: chain broken")
            break
        layout.tables.append(ebr_sector)
        entries = _mbr_entries(data)
        _, ptype, rel, length = entries[0]
        if ptype and length:
            idx += 1
            layout.partitions.append(Partition(idx, "mbr-logical", ebr_sector + rel, length, f"0x{ptype:02x}",
                                               MBR_TYPES.get(ptype, "unknown")))
        _, ntype, nrel, nlen = entries[1]
        ebr_sector = ext_start + nrel if ntype in EXTENDED_TYPES and nlen else 0
    if ebr_sector in seen:
        layout.warnings.append(f"EBR chain loops back to sector {ebr_sector}")
    return idx


def _parse_gpt(fh: BinaryIO, layout: Layout, ss: int) -> Layout:
    layout.scheme = "gpt"
    hdr = _read(fh, 1, 1, ss)
    if hdr[:8] != b"EFI PART":
        layout.warnings.append("protective MBR present but primary GPT header missing; try the backup header at the last sector")
        hdr = _read(fh, layout.disk_sectors - 1, 1, ss)
        if hdr[:8] != b"EFI PART":
            layout.warnings.append("backup GPT header also missing")
            return layout
        layout.warnings.append("using BACKUP GPT header (primary is damaged)")
    entries_lba, count, esize = struct.unpack_from("<QII", hdr, 72)
    layout.disk_signature = str(uuid.UUID(bytes_le=hdr[56:72]))
    layout.tables.append(1)
    raw = _read(fh, entries_lba, (count * esize + ss - 1) // ss, ss)
    idx = 0
    for i in range(count):
        e = raw[i * esize:(i + 1) * esize]
        if len(e) < 128 or not any(e[:16]):
            continue
        tguid = str(uuid.UUID(bytes_le=e[:16]))
        first, last = struct.unpack_from("<QQ", e, 32)
        name = e[56:128].decode("utf-16-le", "ignore").rstrip("\x00")
        idx += 1
        layout.partitions.append(Partition(idx, "gpt", first, last - first + 1, tguid,
                                           GPT_TYPES.get(tguid, "unknown"), name=name))
    return layout


# ----------------------------------------------------------------- gaps
@dataclass
class Gap:
    start: int
    length: int

    @property
    def end(self) -> int:
        return self.start + self.length - 1


def find_gaps(layout: Layout, min_sectors: int = 2048) -> list[Gap]:
    """Unallocated regions of at least min_sectors (default 1 MiB), ignoring the
    containers (extended partitions) and the normal alignment gap before the first partition."""
    used = sorted((p.start, p.end) for p in layout.partitions
                  if not (p.scheme == "mbr-primary" and int(p.type_code, 16) in EXTENDED_TYPES))
    gaps, cursor = [], 1
    if layout.scheme == "gpt":
        cursor = 34
    for start, end in used:
        if start > cursor:
            gaps.append(Gap(cursor, start - cursor))
        cursor = max(cursor, end + 1)
    tail_end = layout.disk_sectors - (33 if layout.scheme == "gpt" else 0)
    if tail_end > cursor:
        gaps.append(Gap(cursor, tail_end - cursor))
    return [g for g in gaps if g.length >= min_sectors]


# ------------------------------------------------------- volume signatures
@dataclass
class VolumeHit:
    sector: int
    fs: str
    detail: str
    size_sectors: int = 0
    # volume: a complete file system fits here and nothing in the table points to it
    # backup-boot: NTFS keeps a copy of its boot sector in the volume's last sector
    # remnant: a boot record whose claimed size runs past the end of the disk
    kind: str = "volume"


def identify_volume(boot: bytes, sb: bytes | None = None, ss: int = SECTOR) -> tuple[str, str, int] | None:
    """Recognise a volume from its first sector (and, for ext, bytes 1024..2047).
    Returns (fs, detail, size in sectors)."""
    if len(boot) >= 512 and boot[510:512] == b"\x55\xaa":
        if boot[3:11] == b"NTFS    ":
            total = struct.unpack_from("<Q", boot, 0x28)[0] + 1  # +1: the backup boot sector
            return "NTFS", f"bytes/sector={struct.unpack_from('<H', boot, 11)[0]}", total
        if boot[3:11] == b"EXFAT   ":
            return "exFAT", "", struct.unpack_from("<Q", boot, 0x48)[0]
        small, large = struct.unpack_from("<H", boot, 0x13)[0], struct.unpack_from("<I", boot, 0x20)[0]
        if boot[0x52:0x57] == b"FAT32":
            label = boot[0x47:0x52].decode("ascii", "replace").strip()
            return "FAT32", f"label={label!r}", small or large
        if boot[0x36:0x3B] in (b"FAT12", b"FAT16"):
            label = boot[0x2B:0x36].decode("ascii", "replace").strip()
            return boot[0x36:0x3B].decode(), f"label={label!r}", small or large
    if sb and len(sb) >= 1024 and sb[56:58] == b"\x53\xef":
        inodes, blocks = struct.unpack_from("<II", sb, 0)
        log_bs = struct.unpack_from("<I", sb, 24)[0]
        if inodes and blocks and log_bs <= 6:
            label = sb[120:136].split(b"\x00")[0].decode("utf-8", "replace")
            bs = 1024 << log_bs
            return "ext2/3/4", f"block_size={bs} label={label!r}", blocks * bs // ss
    return None


def classify(hit: VolumeHit, disk_sectors: int) -> VolumeHit:
    if hit.size_sectors and hit.sector + hit.size_sectors > disk_sectors:
        if hit.fs == "NTFS":
            hit.kind = "backup-boot"
            hit.detail += (f"; backup boot sector of an NTFS volume of {hit.size_sectors} sectors that "
                           f"started at sector {hit.sector - hit.size_sectors + 1}")
        else:
            hit.kind = "remnant"
            hit.detail += f"; claims {hit.size_sectors} sectors, which runs past the end of the disk"
    return hit


def scan_gaps_for_volumes(fh: BinaryIO, gaps: list[Gap], ss: int = SECTOR,
                          max_bytes: int | None = None, chunk: int = 4 * 1024 * 1024) -> list[VolumeHit]:
    """Find file-system boot records inside unallocated space: partitions that
    exist on disk but are missing from the partition table."""
    hits: dict[int, VolumeHit] = {}
    needles = ((b"NTFS    ", 3), (b"EXFAT   ", 3), (b"FAT12", 0x36), (b"FAT16", 0x36), (b"FAT32", 0x52))
    budget = max_bytes
    for gap in gaps:
        pos, end = gap.start * ss, (gap.end + 1) * ss
        while pos < end:
            size = min(chunk, end - pos)
            if budget is not None:
                if budget <= 0:
                    return sorted(hits.values(), key=lambda h: h.sector)
                size = min(size, budget)
                budget -= size
            fh.seek(pos)
            buf = fh.read(size + 2048)  # overlap so a record straddling the edge is still seen
            for needle, off in needles:
                i = buf.find(needle)
                while i != -1:
                    if (i - off) % ss == 0 and i - off >= 0 and i - off < size:
                        _check(fh, (pos + i - off) // ss, ss, hits)
                    i = buf.find(needle, i + 1)
            i = buf.find(b"\x53\xef")
            while i != -1:
                start = i - 1080
                if start >= 0 and start % ss == 0 and start < size:
                    _check(fh, (pos + start) // ss, ss, hits)
                i = buf.find(b"\x53\xef", i + 1)
            pos += size
    return sorted(hits.values(), key=lambda h: h.sector)


def _check(fh: BinaryIO, sector: int, ss: int, hits: dict) -> None:
    if sector in hits:
        return
    fh.seek(sector * ss)
    boot = fh.read(2048)
    found = identify_volume(boot[:512], boot[1024:2048], ss)
    if found:
        fh.seek(0, 2)
        hits[sector] = classify(VolumeHit(sector, *found), fh.tell() // ss)
