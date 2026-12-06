"""Decode any number (or date) as every common timestamp format, and say which readings are plausible.

Number in → Unix s/ms/µs/ns, Windows FILETIME (also as little-endian hex bytes), Chrome/WebKit,
Mac/Cocoa, HFS+, Excel/OLE date, FAT/DOS date-time, GPS, Unix hex, Twitter/Discord snowflakes.
UUID v1 in → its embedded timestamp. Date in → the same moment in every format (for searching raw data).
"""

from __future__ import annotations

import re
import struct
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ...core.timeutil import get_zone, parse_ts

UTC = timezone.utc
E1601 = datetime(1601, 1, 1, tzinfo=UTC)
E1970 = datetime(1970, 1, 1, tzinfo=UTC)
E2001 = datetime(2001, 1, 1, tzinfo=UTC)
E1904 = datetime(1904, 1, 1, tzinfo=UTC)
E1899 = datetime(1899, 12, 30, tzinfo=UTC)
E1980GPS = datetime(1980, 1, 6, tzinfo=UTC)
GPS_LEAP = 18  # GPS runs ahead of UTC by 18 s since 2017
LOW, HIGH = datetime(1995, 1, 1, tzinfo=UTC), datetime(2040, 1, 1, tzinfo=UTC)


@dataclass
class Reading:
    format: str
    value: datetime | None
    note: str = ""

    @property
    def plausible(self) -> bool:
        return self.value is not None and LOW <= self.value <= HIGH


def _add(base: datetime, **kw) -> datetime | None:
    try:
        return base + timedelta(**kw)
    except (OverflowError, ValueError):
        return None


def _dos(v: int) -> datetime | None:
    """FAT date-time: high word = date, low word = time (also tried swapped)."""
    date, time = v >> 16, v & 0xFFFF
    try:
        return datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11, (time >> 5) & 63,
                        (time & 31) * 2, tzinfo=UTC)
    except ValueError:
        return None


def from_number(text: str) -> list[Reading]:
    s = text.strip().lower().replace("_", "")
    ints: list[tuple[int, str]] = []
    flt: float | None = None
    if re.fullmatch(r"-?\d+", s):
        ints.append((int(s), ""))
    elif re.fullmatch(r"-?\d+\.\d+", s):
        flt = float(s)
        ints.append((int(float(s)), "integer part"))
    if re.fullmatch(r"(0x)?[0-9a-f]+", s) and not re.fullmatch(r"\d+", s) or s.startswith("0x"):
        h = s[2:] if s.startswith("0x") else s
        ints.append((int(h, 16), "from hex"))
        if len(h) == 16:  # 8 raw bytes as seen in a hex editor: little-endian FILETIME
            ints.append((struct.unpack("<Q", bytes.fromhex(h))[0], "hex bytes, little-endian"))
        if len(h) == 8:
            ints.append((struct.unpack("<I", bytes.fromhex(h))[0], "hex bytes, little-endian"))
    out: list[Reading] = []
    for v, how in ints:
        sfx = f" ({how})" if how else ""
        out += [
            Reading("Unix seconds" + sfx, _add(E1970, seconds=v)),
            Reading("Unix milliseconds" + sfx, _add(E1970, milliseconds=v)),
            Reading("Unix microseconds" + sfx, _add(E1970, microseconds=v)),
            Reading("Unix nanoseconds" + sfx, _add(E1970, microseconds=v / 1000)),
            Reading("Windows FILETIME" + sfx, _add(E1601, microseconds=v / 10), "100 ns since 1601 (NTFS, registry, LNK)"),
            Reading("Chrome / WebKit" + sfx, _add(E1601, microseconds=v), "µs since 1601 (Chrome history, cookies)"),
            Reading("Mac / Cocoa" + sfx, _add(E2001, seconds=v), "s since 2001 (iOS, macOS, Safari)"),
            Reading("Mac / Cocoa ns" + sfx, _add(E2001, microseconds=v / 1000), "ns since 2001 (newer iOS databases)"),
            Reading("HFS+" + sfx, _add(E1904, seconds=v), "s since 1904"),
            Reading("GPS" + sfx, _add(E1980GPS, seconds=v - GPS_LEAP), "s since 1980-01-06, minus 18 leap seconds"),
            Reading("Twitter / X snowflake" + sfx, _add(E1970, milliseconds=(v >> 22) + 1288834974657)),
            Reading("Discord snowflake" + sfx, _add(E1970, milliseconds=(v >> 22) + 1420070400000)),
        ]
        if 0 <= v <= 0xFFFFFFFF:
            out.append(Reading("FAT / DOS date-time" + sfx, _dos(v), "date in the high word, time in the low word"))
            out.append(Reading("FAT / DOS (words swapped)" + sfx, _dos(((v & 0xFFFF) << 16) | (v >> 16))))
    if flt is not None:
        out.append(Reading("Excel / OLE date", _add(E1899, days=flt), "days since 1899-12-30"))
        out.append(Reading("Unix seconds (fractional)", _add(E1970, seconds=flt)))
        out.append(Reading("Mac / Cocoa (fractional)", _add(E2001, seconds=flt)))
    elif ints and 1 <= ints[0][0] <= 2958465:
        out.append(Reading("Excel / OLE date", _add(E1899, days=ints[0][0]), "days since 1899-12-30"))
    return out


def from_uuid(text: str) -> list[Reading]:
    try:
        u = uuid.UUID(text.strip())
    except ValueError:
        return []
    if u.version != 1:
        return [Reading(f"UUID version {u.version}", None, "only version 1 UUIDs carry a time")]
    return [Reading("UUID v1 time", _add(datetime(1582, 10, 15, tzinfo=UTC), microseconds=u.time / 10),
                    f"node (MAC) {u.node:012x}")]


def to_formats(dt: datetime) -> list[tuple[str, str]]:
    """The same moment in every encoding: useful to search raw data for it."""
    dt = dt.astimezone(UTC)
    unix = (dt - E1970).total_seconds()
    ft = int((dt - E1601).total_seconds() * 10_000_000)
    rows = [
        ("Unix seconds", f"{int(unix)}"), ("Unix milliseconds", f"{int(unix * 1000)}"),
        ("Unix hex (big-endian)", f"0x{int(unix):08x}"),
        ("Windows FILETIME", f"{ft}"), ("FILETIME hex bytes (LE)", struct.pack("<Q", ft).hex(" ")),
        ("Chrome / WebKit", f"{int((dt - E1601).total_seconds() * 1_000_000)}"),
        ("Mac / Cocoa", f"{(dt - E2001).total_seconds():.0f}"),
        ("HFS+", f"{(dt - E1904).total_seconds():.0f}"),
        ("Excel / OLE date", f"{(dt - E1899).total_seconds() / 86400:.6f}"),
        ("ISO 8601 UTC", dt.isoformat()),
    ]
    if 1980 <= dt.year <= 2107:
        date = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
        time = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
        rows.append(("FAT / DOS date-time", f"0x{(date << 16) | time:08x}"))
    return rows


def decode(text: str) -> tuple[list[Reading], list[tuple[str, str]]]:
    """Returns (readings of a number/UUID, encodings of a date). One of the two is empty."""
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text.strip()):
        return from_uuid(text), []
    if re.fullmatch(r"\s*-?(0x)?[0-9a-fA-F_]+(\.\d+)?\s*", text):
        return from_number(text), []
    dt = parse_ts(text, "UTC")
    if dt is None:
        raise ValueError(f"not a number, UUID or date: {text!r}")
    return [], to_formats(dt)


def local(dt: datetime | None, tz: str | None) -> str:
    if dt is None:
        return "out of range"
    s = dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    if tz and tz.upper() != "UTC":
        z = dt.astimezone(get_zone(tz))
        s += "   " + z.strftime("%Y-%m-%d %H:%M:%S %Z")
    return s
