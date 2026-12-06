"""Linux auth.log / secure / syslog -> timeline events.

Handles both classic syslog stamps ('Nov 18 14:32:44', no year, no zone: you give
both) and RFC 3339 stamps from modern rsyslog/journald exports.
"""

from __future__ import annotations

import gzip
import re
from datetime import datetime
from pathlib import Path

from ..core.timeutil import get_zone, iso, parse_ts

_CLASSIC = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<prog>[^:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_RFC3339 = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})) (?P<host>\S+) (?P<prog>[^:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")

PATTERNS = [
    (re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "ssh accepted"),
    (re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "ssh failed"),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"), "ssh invalid user"),
    (re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"), "sudo"),
    (re.compile(r"authentication failure;.*?user=(?P<user>\S*)"), "auth failure"),
    (re.compile(r"new user: name=(?P<user>[^,]+)"), "user added"),
    (re.compile(r"new group: name=(?P<user>[^,]+)"), "group added"),
    (re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"), "user added to group"),
    (re.compile(r"delete user '(?P<user>[^']+)'"), "user deleted"),
    (re.compile(r"password changed for (?P<user>\S+)"), "password changed"),
    (re.compile(r"session opened for user (?P<user>\S+?)(?:\(uid=\d+\))? by"), "session opened"),
    (re.compile(r"session closed for user (?P<user>\S+)"), "session closed"),
    (re.compile(r"(?:CRON|cron).*\((?P<user>\S+)\) CMD \((?P<cmd>.*)\)"), "cron"),
]


def _open(path: Path):
    return gzip.open(path, "rt", encoding="utf-8", errors="replace") if path.suffix == ".gz" \
        else path.open(encoding="utf-8", errors="replace")


def parse(path: str | Path, year: int | None = None, tz: str = "UTC", keep_unmatched: bool = False) -> list[dict]:
    """year/tz are needed for classic syslog lines, which carry neither."""
    p = Path(path)
    zone = get_zone(tz)
    year = year or datetime.now().year
    events = []
    prev_month = None
    with _open(p) as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            m = _RFC3339.match(line)
            if m:
                ts = parse_ts(m.group("ts"))
            else:
                m = _CLASSIC.match(line)
                if not m:
                    continue
                try:
                    naive = datetime.strptime(f"{year} {m.group('ts')}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    continue
                if prev_month and naive.month < prev_month and prev_month == 12:
                    year += 1  # log rolled over New Year
                    naive = naive.replace(year=year)
                prev_month = naive.month
                ts = naive.replace(tzinfo=zone)
            prog, msg = m.group("prog").strip(), m.group("msg")
            action, subject, detail = None, "", msg
            for pat, name in PATTERNS:
                pm = pat.search(msg)
                if pm:
                    g = pm.groupdict()
                    action, subject = name, g.get("user", "")
                    if g.get("ip"):
                        detail = f"from {g['ip']} port {g.get('port', '')} ({g.get('method', '')})"
                    elif g.get("cmd"):
                        detail = f"as {g.get('target', '')} cmd: {g['cmd']}".strip()
                    elif g.get("group"):
                        detail = f"group {g['group']}"
                    break
            if action is None and not keep_unmatched:
                continue
            events.append({"ts_utc": iso(ts), "artifact": "linux-auth" if action else "syslog",
                           "action": action or prog, "subject": subject, "detail": detail,
                           "ref": f"{p.name}:{n} {m.group('host')} {prog}[{m.group('pid') or ''}]"})
    return events
