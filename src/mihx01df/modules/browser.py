"""Browser history straight from the SQLite files (Chrome/Edge/Brave and Firefox).

The database is copied to a temp file and opened read-only, so the evidence file
(and its -wal journal) is never touched.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..core.timeutil import iso

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _webkit(us: int | None):
    if not us:
        return None
    try:
        return WEBKIT_EPOCH + timedelta(microseconds=int(us))
    except (OverflowError, ValueError):
        return None


def _unix_us(us: int | None):
    if not us:
        return None
    try:
        return datetime.fromtimestamp(int(us) / 1_000_000, timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None


def _open_copy(path: Path) -> tuple[sqlite3.Connection, Path]:
    tmp = Path(tempfile.mkdtemp(prefix="mihx01-sqlite-"))
    dst = tmp / path.name
    shutil.copy2(path, dst)
    for ext in ("-wal", "-shm", "-journal"):
        side = path.with_name(path.name + ext)
        if side.exists():
            shutil.copy2(side, tmp / side.name)
    con = sqlite3.connect(f"file:{dst}?mode=ro", uri=True)
    return con, tmp


def _tables(con) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def detect(path: str | Path) -> str | None:
    con, tmp = _open_copy(Path(path))
    try:
        t = _tables(con)
    except sqlite3.DatabaseError:
        return None
    finally:
        con.close()
        shutil.rmtree(tmp, ignore_errors=True)
    if {"urls", "visits"} <= t:
        return "chromium"
    if {"moz_places", "moz_historyvisits"} <= t:
        return "firefox"
    return None


def parse(path: str | Path) -> list[dict]:
    p = Path(path)
    kind = detect(p)
    if kind is None:
        raise ValueError(f"{p.name} is not a Chromium History or Firefox places.sqlite database")
    con, tmp = _open_copy(p)
    try:
        return _chromium(con, p) if kind == "chromium" else _firefox(con, p)
    finally:
        con.close()
        shutil.rmtree(tmp, ignore_errors=True)


def _chromium(con, p: Path) -> list[dict]:
    out = []
    for vt, url, title, trans in con.execute(
            "SELECT v.visit_time, u.url, u.title, v.transition FROM visits v JOIN urls u ON u.id = v.url"):
        ts = _webkit(vt)
        if ts:
            core = (trans or 0) & 0xFF
            how = {0: "link", 1: "typed", 2: "bookmark", 5: "typed-url-bar", 7: "form", 8: "reload"}.get(core, str(core))
            out.append({"ts_utc": iso(ts), "artifact": "browser:chromium", "action": f"visit ({how})",
                        "subject": url, "detail": title or "", "ref": p.name})
    if "downloads" in _tables(con):
        cols = {r[1] for r in con.execute("PRAGMA table_info(downloads)")}
        url_col = "tab_url" if "tab_url" in cols else "referrer"
        for st, target, size, src in con.execute(
                f"SELECT start_time, target_path, total_bytes, {url_col} FROM downloads"):
            ts = _webkit(st)
            if ts:
                out.append({"ts_utc": iso(ts), "artifact": "browser:chromium", "action": "downloaded",
                            "subject": target, "detail": f"{size} bytes from {src}", "ref": p.name})
    # Search terms typed into the omnibox, attached to the time of the matching visit
    for term, vt in _safe(con, "SELECT k.term, MIN(v.visit_time) FROM keyword_search_terms k "
                               "JOIN visits v ON v.url = k.url_id GROUP BY k.term, k.url_id"):
        ts = _webkit(vt)
        if ts:
            out.append({"ts_utc": iso(ts), "artifact": "browser:chromium", "action": "search",
                        "subject": term, "detail": "omnibox search term", "ref": p.name})
    return out


def _firefox(con, p: Path) -> list[dict]:
    out = []
    for vd, url, title, vtype in con.execute(
            "SELECT v.visit_date, pl.url, pl.title, v.visit_type FROM moz_historyvisits v "
            "JOIN moz_places pl ON pl.id = v.place_id"):
        ts = _unix_us(vd)
        if ts:
            how = {1: "link", 2: "typed", 3: "bookmark", 7: "download", 9: "reload"}.get(vtype, str(vtype))
            out.append({"ts_utc": iso(ts), "artifact": "browser:firefox", "action": f"visit ({how})",
                        "subject": url, "detail": title or "", "ref": p.name})
    for added, dest, url in _safe(con,
            "SELECT a.dateAdded, a.content, pl.url FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
            "JOIN moz_places pl ON pl.id = a.place_id WHERE n.name = 'downloads/destinationFileURI'"):
        ts = _unix_us(added)
        if ts:
            out.append({"ts_utc": iso(ts), "artifact": "browser:firefox", "action": "downloaded",
                        "subject": dest, "detail": f"from {url}", "ref": p.name})
    return out


def _safe(con, q):
    try:
        return list(con.execute(q))
    except sqlite3.DatabaseError:
        return []
