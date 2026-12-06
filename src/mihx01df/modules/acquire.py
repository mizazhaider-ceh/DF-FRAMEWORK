"""Acquisition: get evidence into a case the forensically sound way, on Windows and Linux.

devices()        list physical disks and their sizes (Linux /sys/block, Windows Get-Disk)
image_device()   raw (dd) image of a disk, partition or file: one read, MD5+SHA-1+SHA-256 while
                 writing, unreadable sectors zero-filled and logged, then the image is re-read and
                 proven identical. A text acquisition log sits next to the image.
logical()        a folder (a user profile, a mounted USB stick) into a ZIP container with a
                 manifest: every file hashed on the way in, its original times recorded, the
                 container re-read and each entry checked against the hash taken at the source.

Nothing here writes to the source. Imaging a physical disk needs administrator / root rights;
use a hardware write blocker for disks taken out of a machine.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import platform
import re
import stat
import subprocess
import sys
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..core.hashing import DEFAULT_ALGOS, hash_file
from ..core.timeutil import iso, now_utc

CHUNK = 4 * 1024 * 1024
SECTOR = 512
IS_WIN = os.name == "nt"


# ------------------------------------------------------------------ devices
@dataclass
class Device:
    path: str
    size: int
    model: str = ""
    removable: bool = False
    note: str = ""


def devices() -> list[Device]:
    if IS_WIN:
        return _devices_windows()
    out = []
    sysblock = Path("/sys/block")
    if sysblock.is_dir():
        for d in sorted(sysblock.iterdir()):
            if d.name.startswith(("loop", "ram", "zram", "dm-")):
                continue
            try:
                size = int((d / "size").read_text().strip()) * 512
            except (OSError, ValueError):
                continue
            model = ""
            for f in ("device/model", "device/name"):
                try:
                    model = (d / f).read_text().strip()
                    break
                except OSError:
                    pass
            rem = (d / "removable").read_text().strip() == "1" if (d / "removable").exists() else False
            out.append(Device(f"/dev/{d.name}", size, model, rem))
    return out


def _devices_windows() -> list[Device]:
    ps = ("Get-Disk | Select-Object Number,Size,FriendlyName,BusType | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=30)
        rows = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    rows = rows if isinstance(rows, list) else [rows]
    return [Device(rf"\\.\PhysicalDrive{x['Number']}", int(x.get("Size") or 0), x.get("FriendlyName") or "",
                   (x.get("BusType") or "") in ("USB", "SD", "MMC")) for x in rows]


def source_size(path: str) -> int:
    """Size of a file, partition or whole disk, on Linux and Windows."""
    p = Path(path)
    if p.is_file():
        return p.stat().st_size
    if IS_WIN and path.startswith("\\\\.\\"):
        return _win_device_size(path)
    with open(path, "rb") as fh:
        return fh.seek(0, os.SEEK_END)


def _win_device_size(path: str) -> int:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.CreateFileW(path, 0x80000000, 3, None, 3, 0, None)  # GENERIC_READ, share r/w, OPEN_EXISTING
    if h == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), f"cannot open {path}; run as Administrator")
    try:
        size = ctypes.c_longlong()
        ret = wintypes.DWORD()
        if not k32.DeviceIoControl(h, 0x7405C, None, 0, ctypes.byref(size), 8, ctypes.byref(ret), None):
            raise OSError(ctypes.get_last_error(), "IOCTL_DISK_GET_LENGTH_INFO failed")
        return size.value
    finally:
        k32.CloseHandle(h)


# ------------------------------------------------------------------ imaging
@dataclass
class ImageResult:
    source: str
    image: str
    size: int
    hashes: dict[str, str]
    image_hashes: dict[str, str]
    bad_sectors: list[int]
    started_utc: str
    ended_utc: str
    log: str

    @property
    def verified(self) -> bool:
        return self.hashes == self.image_hashes

    def to_dict(self) -> dict:
        return {**asdict(self), "verified": self.verified}


def image_device(source: str, image: str | Path, progress: Callable[[int, int], None] | None = None,
                 examiner: str = "", notes: str = "", log: Callable[[str], None] = print) -> ImageResult:
    """dd-style image with hashing, bad-sector handling and a verification pass."""
    img = Path(image)
    if img.exists():
        raise FileExistsError(f"{img} already exists; choose a new file name")
    img.parent.mkdir(parents=True, exist_ok=True)
    total = source_size(source)
    if total <= 0:
        raise ValueError(f"{source}: size unknown or zero")
    free = __import__("shutil").disk_usage(img.parent).free
    if total > free:
        raise OSError(f"not enough space at {img.parent}: need {total:,} bytes, {free:,} free")
    started = iso(now_utc())
    hashers = {a: hashlib.new(a) for a in DEFAULT_ALGOS}
    bad: list[int] = []
    done = 0
    log(f"[acquire] imaging {source} ({total:,} bytes) to {img}")
    with open(source, "rb", buffering=0) as fi, img.open("xb") as fo:
        while done < total:
            want = min(CHUNK, total - done)
            try:
                fi.seek(done)
                chunk = fi.read(want)
            except OSError:
                chunk = _read_sectors(fi, done, want, bad)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            fo.write(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    hashes = {a: h.hexdigest() for a, h in hashers.items()}
    log("[acquire] verifying: re-reading the image")
    image_hashes = hash_file(img, DEFAULT_ALGOS, progress).digests
    try:
        os.chmod(img, 0o444)
    except OSError:
        pass
    ended = iso(now_utc())
    res = ImageResult(source, str(img), done, hashes, image_hashes, bad, started, ended, str(img) + ".log")
    Path(res.log).write_text(_acq_log(res, examiner, notes), encoding="utf-8")
    return res


def _read_sectors(fh, off: int, want: int, bad: list[int]) -> bytes:
    """Fall back to sector-by-sector reads; unreadable sectors become zeros and are recorded."""
    buf = bytearray()
    for s in range(off, off + want, SECTOR):
        try:
            fh.seek(s)
            b = fh.read(SECTOR)
        except OSError:
            b = b""
        if len(b) < SECTOR:
            bad.append(s // SECTOR)
            b = b + b"\x00" * (SECTOR - len(b))
        buf += b
    return bytes(buf[:want])


def _acq_log(r: ImageResult, examiner: str, notes: str) -> str:
    lines = [
        "MIHx01 DF acquisition log",
        f"tool          mihx01 acquire image ({platform.system()} {platform.release()}, Python {platform.python_version()})",
        f"host          {platform.node()}",
        f"examiner      {examiner or '-'}",
        f"source        {r.source}",
        f"image         {r.image}",
        f"bytes         {r.size:,}",
        f"started UTC   {r.started_utc}",
        f"ended UTC     {r.ended_utc}",
        f"bad sectors   {len(r.bad_sectors)}" + (f" (zero-filled; first: {r.bad_sectors[:20]})" if r.bad_sectors else ""),
        "",
        "source hashes (taken while reading)",
        *[f"  {a:<7} {v}" for a, v in r.hashes.items()],
        "image hashes (image re-read after writing)",
        *[f"  {a:<7} {v}" for a, v in r.image_hashes.items()],
        f"verification  {'MATCH' if r.verified else 'MISMATCH'}",
    ]
    if notes:
        lines += ["", "notes", f"  {notes}"]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ logical
@dataclass
class LogicalResult:
    source: str
    container: str
    manifest: str
    files: int
    bytes: int
    skipped: list[str] = field(default_factory=list)
    mismatched: list[str] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return not self.mismatched

    def to_dict(self) -> dict:
        return {**asdict(self), "verified": self.verified}


def _utc(t: float) -> str:
    try:
        return iso(datetime.fromtimestamp(t, timezone.utc))
    except (OverflowError, OSError, ValueError):
        return ""


def logical(source: str | Path, container: str | Path, progress: Callable[[str], None] | None = None,
            log: Callable[[str], None] = print) -> LogicalResult:
    """Copy a folder into a ZIP (stored, not compressed: bytes stay byte-identical) plus a manifest.

    Each file is read once: hashed (MD5, SHA-1, SHA-256) while it is written into the container.
    The manifest keeps the original path, size, modified/accessed/changed (or created) times and mode.
    Afterwards every entry is read back from the container and its SHA-256 compared."""
    src, out = Path(source).resolve(), Path(container)
    if not src.is_dir():
        raise NotADirectoryError(f"{src} is not a folder; for a single file use 'mihx01 evidence add'")
    if out.exists():
        raise FileExistsError(f"{out} already exists")
    out.parent.mkdir(parents=True, exist_ok=True)
    manifest = out.with_suffix(".manifest.csv")
    rows, skipped = [], []
    total = 0
    with zipfile.ZipFile(out, "x", zipfile.ZIP_STORED, allowZip64=True) as z:
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            for name in sorted(filenames):
                f = Path(dirpath) / name
                rel = f.relative_to(src).as_posix()
                try:
                    st = f.stat(follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode):
                        skipped.append(f"{rel} (not a regular file)")
                        continue
                    hs = {a: hashlib.new(a) for a in DEFAULT_ALGOS}
                    zi = zipfile.ZipInfo(rel, date_time=_zipdate(st.st_mtime))
                    zi.compress_type = zipfile.ZIP_STORED
                    zi.external_attr = (st.st_mode & 0xFFFF) << 16
                    with f.open("rb") as fi, z.open(zi, "w", force_zip64=st.st_size > 2**31) as fo:
                        for chunk in iter(lambda: fi.read(CHUNK), b""):
                            for h in hs.values():
                                h.update(chunk)
                            fo.write(chunk)
                except (OSError, PermissionError) as exc:
                    skipped.append(f"{rel} ({exc.__class__.__name__}: {exc})")
                    continue
                total += st.st_size
                birth = getattr(st, "st_birthtime", None)
                rows.append({"path": rel, "size": st.st_size, **{a: h.hexdigest() for a, h in hs.items()},
                             "modified_utc": _utc(st.st_mtime), "accessed_utc": _utc(st.st_atime),
                             ("created_utc" if IS_WIN else "changed_utc"): _utc(st.st_ctime),
                             "born_utc": _utc(birth) if birth else "", "mode": oct(st.st_mode & 0o7777)})
                if progress:
                    progress(rel)
        z.writestr("MIHX01-MANIFEST.json", json.dumps({
            "source": str(src), "host": platform.node(), "os": f"{platform.system()} {platform.release()}",
            "acquired_utc": iso(now_utc()), "files": len(rows), "bytes": total, "skipped": skipped}, indent=2))
    keys = ["path", "size", "md5", "sha1", "sha256", "modified_utc", "accessed_utc",
            "created_utc" if IS_WIN else "changed_utc", "born_utc", "mode"]
    with manifest.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    log(f"[acquire] {len(rows)} file(s), {total:,} bytes; verifying the container")
    bad = []
    want = {r["path"]: r["sha256"] for r in rows}
    with zipfile.ZipFile(out) as z:
        for rel, digest in want.items():
            h = hashlib.sha256()
            with z.open(rel) as fh:
                for chunk in iter(lambda: fh.read(CHUNK), b""):
                    h.update(chunk)
            if h.hexdigest() != digest:
                bad.append(rel)
    try:
        os.chmod(out, 0o444)
    except OSError:
        pass
    return LogicalResult(str(src), str(out), str(manifest), len(rows), total, skipped, bad)


def _zipdate(t: float) -> tuple:
    d = datetime.fromtimestamp(max(t, 315532800), timezone.utc)  # zip cannot store dates before 1980
    return (d.year, d.month, d.day, d.hour, d.minute, d.second)


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_") or "source"


def is_admin() -> bool:
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0
