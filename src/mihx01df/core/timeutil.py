"""Time handling. Every timestamp the engine stores is UTC, ISO 8601, with an explicit offset.

Forensic tools disagree on time zones: EZ tools print UTC, Explorer prints local
time, setupapi.dev.log prints the PC's local time with no zone at all. Parsing
always takes the source zone explicitly, so nothing is silently treated as UTC.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

UTC = timezone.utc

_FRACTION = re.compile(r"(\.\d+)")
_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M",
    "%Y-%m-%d %H:%M",
    "%d/%m/%Y %H:%M:%S",
)


def now_utc() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    """Render an aware datetime as UTC ISO 8601 with microseconds."""
    if dt.tzinfo is None:
        raise ValueError("refusing to render a naive datetime; give it a zone first")
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def get_zone(name: str | None):
    """Resolve 'UTC', 'Europe/Brussels', or a fixed offset like '+01:00'."""
    if name is None or name.upper() in ("UTC", "Z", "GMT"):
        return UTC
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", name)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"unknown time zone: {name}") from exc


def parse_ts(value: str, source_tz: str | None = "UTC", day_first: bool = False) -> datetime | None:
    """Parse a timestamp string from a tool and return it in UTC.

    - Values carrying their own offset ('Z', '+01:00') keep it; source_tz is ignored.
    - Naive values are interpreted in source_tz.
    - Fractions longer than 6 digits (EZ tools print 7) are truncated, not rounded.
    Returns None for empty or placeholder values.
    """
    if value is None:
        return None
    s = value.strip().strip('"')
    if not s or s in ("-", "0", "N/A", "null", "None"):
        return None

    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Split off the fraction ourselves: tools print 1-7 digits, Python wants <= 6.
    micro = 0
    frac = _FRACTION.search(s)
    if frac:
        micro = int((frac.group(1)[1:] + "000000")[:6])
        s = s[: frac.start()] + s[frac.end():]

    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = None
        formats = _FORMATS
        if day_first:
            formats = tuple(f for f in _FORMATS if f.startswith("%d")) + _FORMATS
        for fmt in formats:
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return None
    dt = dt.replace(microsecond=micro)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=get_zone(source_tz))
    return dt.astimezone(UTC)


def filetime_to_utc(ft: int) -> datetime | None:
    """Windows FILETIME (100 ns ticks since 1601-01-01) to UTC."""
    if not ft:
        return None
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ft // 10)
