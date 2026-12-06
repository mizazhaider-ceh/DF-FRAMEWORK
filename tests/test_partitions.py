import io
import struct
import uuid

from mihx01df.modules.partitions import (find_gaps, identify_volume, parse_layout,
                                       scan_gaps_for_volumes)

SS = 512


def mbr_entry(ptype, start, length, boot=False):
    return bytes([0x80 if boot else 0, 0, 0, 0, ptype, 0, 0, 0]) + struct.pack("<II", start, length)


def mbr(entries, disk_id=0xED27815C, code=b""):
    s = bytearray(512)
    s[: len(code)] = code
    struct.pack_into("<I", s, 0x1B8, disk_id)
    for i, e in enumerate(entries):
        s[446 + 16 * i: 462 + 16 * i] = e
    s[510:512] = b"\x55\xaa"
    return bytes(s)


def fat16_vbr(label=b"PART-HIDDEN"):
    s = bytearray(512)
    s[3:11] = b"MSDOS5.0"
    s[0x2B:0x36] = label.ljust(11)
    s[0x36:0x3E] = b"FAT16   "
    s[510:512] = b"\x55\xaa"
    return bytes(s)


def disk(sectors, writes):
    buf = bytearray(sectors * SS)
    for sector, data in writes:
        buf[sector * SS: sector * SS + len(data)] = data
    return io.BytesIO(bytes(buf))


def test_lab2_order_and_disk_signature():
    # sdb1 at 2048, sdb2 at 14000000, sdb3 at 12000000 (numbers != disk order)
    # scaled down by 1000 to keep the test image small
    entries = [mbr_entry(0x83, 2048, 8000), mbr_entry(0x83, 14000, 1000), mbr_entry(0x83, 12000, 2000)]
    fh = disk(20000, [(0, mbr(entries))])
    lay = parse_layout(fh, 20000 * SS)
    assert lay.scheme == "mbr" and lay.disk_signature == "0xed27815c"
    assert [p.start for p in lay.partitions] == [2048, 14000, 12000]
    assert [(g.start, g.length) for g in find_gaps(lay)] == [(15000, 5000)]
    assert [(g.start, g.length) for g in find_gaps(lay, min_sectors=1000)] == [
        (1, 2047), (10048, 1952), (15000, 5000)]


def test_ebr_chain_two_logicals():
    ext_start = 4096
    ebr1 = mbr([mbr_entry(0x83, 2048, 1000), mbr_entry(0x05, 4096, 3048)], disk_id=0)
    ebr2 = mbr([mbr_entry(0x83, 2048, 1000)], disk_id=0)
    m = mbr([mbr_entry(0x83, 2048, 2048), mbr_entry(0x0F, ext_start, 8192)])
    fh = disk(16384, [(0, m), (ext_start, ebr1), (ext_start + 4096, ebr2)])
    lay = parse_layout(fh, 16384 * SS)
    logicals = [p for p in lay.partitions if p.scheme == "mbr-logical"]
    assert [p.start for p in logicals] == [ext_start + 2048, ext_start + 4096 + 2048]
    assert lay.tables == [0, ext_start, ext_start + 4096]


def test_destroyed_mbr_is_reported():
    fh = disk(10, [(0, b"\x13" * 512)])
    lay = parse_layout(fh, 10 * SS)
    assert lay.scheme == "none" and "55AA" in lay.warnings[0]


def test_bare_volume_detected():
    fh = disk(10, [(0, fat16_vbr())])
    lay = parse_layout(fh, 10 * SS)
    assert lay.scheme == "none" and "bare file system" in lay.warnings[0]


def test_gpt_partitions():
    hdr = bytearray(512)
    hdr[:8] = b"EFI PART"
    hdr[56:72] = uuid.UUID("da0d7a11-a41d-4dd6-adc8-83b2e6319459").bytes_le
    struct.pack_into("<QII", hdr, 72, 2, 128, 128)
    entry = bytearray(128)
    entry[:16] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
    struct.pack_into("<QQ", entry, 32, 2048, 4095)
    entry[56:56 + 8] = "data".encode("utf-16-le")
    m = mbr([mbr_entry(0xEE, 1, 8191)], disk_id=0)
    fh = disk(8192, [(0, m), (1, bytes(hdr)), (2, bytes(entry))])
    lay = parse_layout(fh, 8192 * SS)
    assert lay.scheme == "gpt"
    assert lay.partitions[0].type_name == "Linux filesystem" and lay.partitions[0].name == "data"
    assert lay.partitions[0].length == 2048


def test_lab3_hidden_partition_found_in_gap():
    # a FAT16 volume after the last partition, with no partition table entry
    m = mbr([mbr_entry(0x0E, 128, 2000)])
    hidden_at = 6000 + 3  # deliberately not 2048-aligned
    fh = disk(12000, [(0, m), (hidden_at, fat16_vbr())])
    lay = parse_layout(fh, 12000 * SS)
    gaps = find_gaps(lay)
    hits = scan_gaps_for_volumes(fh, gaps, chunk=64 * 1024)
    assert [(h.sector, h.fs) for h in hits] == [(hidden_at, "FAT16")]
    assert "PART-HIDDEN" in hits[0].detail


def test_ext_superblock_recognised_in_gap():
    sb = bytearray(1024)
    struct.pack_into("<II", sb, 0, 8192, 1000)
    struct.pack_into("<I", sb, 24, 2)
    sb[56:58] = b"\x53\xef"
    m = mbr([mbr_entry(0x83, 2048, 2048)])
    at = 8000
    fh = disk(16000, [(0, m), (at + 2, bytes(sb))])
    hits = scan_gaps_for_volumes(fh, find_gaps(parse_layout(fh, 16000 * SS)))
    assert [(h.sector, h.fs) for h in hits] == [(at, "ext2/3/4")]
    assert "block_size=4096" in hits[0].detail


def test_ntfs_backup_boot_sector_is_not_a_hidden_volume():
    # the last sector holds an old NTFS backup boot sector
    vbr = bytearray(512)
    vbr[3:11] = b"NTFS    "
    struct.pack_into("<H", vbr, 11, 512)
    struct.pack_into("<Q", vbr, 0x28, 3999)  # volume of 4000 sectors incl. backup
    vbr[510:512] = b"\x55\xaa"
    m = mbr([mbr_entry(0x06, 1, 2000)])
    fh = disk(4000, [(0, m), (3999, bytes(vbr))])
    hits = scan_gaps_for_volumes(fh, find_gaps(parse_layout(fh, 4000 * SS), min_sectors=1))
    assert [(h.sector, h.kind) for h in hits] == [(3999, "backup-boot")]
    assert "started at sector 0" in hits[0].detail


def test_identify_volume_rejects_noise():
    assert identify_volume(b"\x00" * 512) is None
