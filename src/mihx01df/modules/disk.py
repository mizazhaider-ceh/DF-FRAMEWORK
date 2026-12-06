"""Disk analysis pipeline: layout -> cross-check -> hidden volumes -> file systems -> slack.

Each step writes events and findings into the case; the full result is exported
as JSON to exports/disk-<EV>.json.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from ..core.case import Case
from ..core.runner import ToolMissing, run, which
from . import partitions as pt
from . import tsk

SLACK_MAX_FILES = 5000


class _EwfFile:
    """Minimal file-like wrapper around a pyewf handle (read/seek/tell)."""

    def __init__(self, segments: list[str]):
        import pyewf
        self.h = pyewf.handle()
        self.h.open(segments)
        self.size = self.h.get_media_size()

    def read(self, n: int = -1) -> bytes:
        return self.h.read(n if n >= 0 else self.size - self.h.get_offset())

    def seek(self, off: int, whence: int = 0) -> int:
        base = {0: 0, 1: self.h.get_offset(), 2: self.size}[whence]
        self.h.seek(base + off)
        return base + off

    def tell(self) -> int:
        return self.h.get_offset()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.h.close()


def open_image(path: str):
    """Return (file-like, media size in bytes). E01 sets need pyewf; returns (None, 0) without it."""
    p = Path(path)
    if p.suffix.lower() in (".e01", ".ex01", ".s01"):
        try:
            import pyewf
        except ImportError:
            return None, 0
        segs = pyewf.glob(str(p))
        f = _EwfFile(segs)
        return f, f.size
    return open(p, "rb"), p.stat().st_size


def analyze(case: Case, eid: str, sector_size: int = 512, scan_gaps: bool = True,
            max_gap_scan_bytes: int | None = None, slack: bool = True, timeline: bool = True,
            log=print) -> dict:
    ev = case.get_evidence(eid)
    image = ev.path
    result: dict = {"evidence": eid, "image": image, "volumes": [], "findings": []}

    # 1. partition layout, parsed in Python (raw images; E01 through pyewf when available)
    hidden: list[pt.VolumeHit] = []
    fh, media_size = open_image(image)
    if fh is None:
        log("[layout] E01 image and pyewf is not installed: relying on the Sleuth Kit (built with libewf) only")
        layout = pt.Layout("unknown", 0, sector_size, warnings=["E01 not readable from Python (install pyewf)"])
        result["layout"] = layout.to_dict()
    else:
        with fh:
            layout = pt.parse_layout(fh, media_size, sector_size)
            result["layout"] = layout.to_dict()
            log(f"[layout] scheme={layout.scheme} partitions={len(layout.partitions)} tables={layout.tables}")
            for w in layout.warnings:
                log(f"[layout] warning: {w}")
            # 2. hidden volumes in unallocated space
            if scan_gaps and layout.scheme in ("mbr", "gpt"):
                gaps = pt.find_gaps(layout)
                result["gaps"] = [asdict(g) for g in gaps]
                log(f"[gaps] {len(gaps)} unallocated region(s) >= 1 MiB; scanning for volume boot records")
                hidden = pt.scan_gaps_for_volumes(fh, gaps, sector_size, max_gap_scan_bytes)
                result["hidden_volumes"] = [asdict(h) for h in hidden]

    remnants = [h for h in hidden if h.kind != "volume"]
    hidden = [h for h in hidden if h.kind == "volume"]
    for h in remnants:
        fid = case.add_finding(
            f"Leftover {h.fs} boot record at sector {h.sector} ({h.kind})", "low", "medium",
            f"Not a usable volume: {h.detail}. It shows the media held an earlier {h.fs} file system "
            "(re-formatted or re-partitioned), which can matter for the device's history.",
            links=[{"kind": "artifact", "ref": f"{eid}@sector:{h.sector}", "source": "raw-disk-scan"}],
            origin="disk")
        result["findings"].append(fid)
        log(f"[remnant] {h.fs} {h.kind} at sector {h.sector} -> {fid}")
    for h in hidden:
        fid = case.add_finding(
            f"Hidden {h.fs} volume at sector {h.sector}, not in the partition table",
            "high", "high",
            f"A {h.fs} boot record ({h.detail}) sits in unallocated space at sector {h.sector} "
            f"(byte offset {h.sector * sector_size}). No partition table entry points to it, so "
            "fdisk/parted/mmls will not show it.",
            links=[{"kind": "artifact", "ref": f"{eid}@sector:{h.sector}", "source": "raw-disk-scan"}],
            origin="disk")
        result["findings"].append(fid)
        log(f"[hidden] {h.fs} at sector {h.sector} {h.detail} -> {fid}")

    # 3. cross-check with mmls
    if which("mmls"):
        r = run(case, ["mmls", image], f"mmls {eid}", eid)
        rows = [x for x in tsk.parse_mmls(r.text()) if x.is_partition]
        py = sorted((p.start, p.length) for p in layout.partitions
                    if not (p.scheme == "mbr-primary" and int(p.type_code, 16) in pt.EXTENDED_TYPES))
        sk = sorted((x.start, x.length) for x in rows)
        agree = py == sk
        result["mmls_agrees"] = agree
        log(f"[mmls] {'agrees with' if agree else 'DISAGREES with'} the Python parser ({len(sk)} vs {len(py)})")
        if not agree and layout.scheme != "none":
            result["mmls_rows"] = [asdict(x) for x in rows]
    else:
        log("[mmls] not installed; layout rests on one parser only")

    # 4. file systems: every partition, every hidden volume, or the whole image if bare
    volumes = [(p.start, f"p{p.index}") for p in layout.partitions
               if not (p.scheme == "mbr-primary" and int(p.type_code, 16) in pt.EXTENDED_TYPES)]
    volumes += [(h.sector, f"hidden@{h.sector}") for h in hidden]
    if layout.scheme == "none":
        volumes = [(0, "volume")]
    if not which("fls"):
        log("[fls] Sleuth Kit not installed: skipping file-system listing")
        _export(case, eid, result)
        return result

    for start, name in volumes:
        vol = _analyze_volume(case, eid, image, start, name, slack, timeline, log)
        result["volumes"].append(vol)
        result["findings"] += vol.pop("finding_ids", [])
    _export(case, eid, result)
    return result


def _analyze_volume(case: Case, eid: str, image: str, start: int, name: str,
                    slack: bool, timeline: bool, log) -> dict:
    vol: dict = {"name": name, "start_sector": start, "finding_ids": []}
    fs = run(case, ["fsstat", "-o", str(start), image], f"fsstat {eid} {name}", eid)
    if not fs.ok:
        vol["error"] = "no recognisable file system"
        log(f"[{name}] fsstat: no file system at sector {start}")
        return vol
    first = fs.text()
    m = next((ln.split(":", 1)[1].strip() for ln in first.splitlines() if ln.startswith("File System Type")), "?")
    vol["fs_type"] = m
    body = run(case, ["fls", "-r", "-m", "/", "-o", str(start), image], f"fls {eid} {name}", eid)
    entries = tsk.parse_body(body.text())
    deleted = [e for e in entries if e.deleted and not e.is_dir]
    ads = [e for e in entries if e.is_ads]
    vol.update(files=len(entries), deleted=[e.clean_name for e in deleted][:500],
               ads=[e.clean_name for e in ads][:500])
    log(f"[{name}] {m}: {len(entries)} entries, {len(deleted)} deleted, {len(ads)} ADS")

    if timeline and entries:
        n = case.add_events(tsk.body_to_events(entries, f"{eid}:{name}"), f"fls:{name}", eid)
        log(f"[{name}] {n} timeline events")
    if deleted:
        vol["finding_ids"].append(case.add_finding(
            f"{len(deleted)} deleted file(s) still listed in {name} ({m})", "medium", "high",
            "Directory entries survive deletion; recover with icat if the clusters/blocks were not reused. "
            "First entries: " + ", ".join(e.clean_name for e in deleted[:10]),
            links=[{"kind": "artifact", "ref": f"{eid}:{name}:{e.inode}", "source": "fls"} for e in deleted[:50]],
            origin="disk"))
    if ads:
        vol["finding_ids"].append(case.add_finding(
            f"{len(ads)} NTFS alternate data stream(s) in {name}", "medium", "high",
            "ADS hide data next to a file (e.g. Zone.Identifier records the download URL). "
            + ", ".join(e.clean_name for e in ads[:10]),
            links=[{"kind": "artifact", "ref": f"{eid}:{name}:{e.inode}", "source": "fls"} for e in ads[:50]],
            origin="disk"))

    if slack:
        found = []
        files = [e for e in entries if e.mode.startswith("r/") and e.size > 0 and not e.deleted and not e.is_ads]
        for e in files[:SLACK_MAX_FILES]:
            data = tsk.extract_slack(image, start, e.inode, e.size)
            strings = tsk.interesting_strings(data)
            if strings:
                found.append({"file": e.clean_name, "inode": e.inode, "slack_bytes": len(data), "strings": strings})
        vol["slack"] = found
        if len(files) > SLACK_MAX_FILES:
            log(f"[{name}] slack: checked the first {SLACK_MAX_FILES} of {len(files)} files")
        if found:
            out = case.root / "exports" / f"slack-{eid}-{name}.json"
            out.write_text(json.dumps(found, indent=2), encoding="utf-8")
            vol["finding_ids"].append(case.add_finding(
                f"Readable text in the file slack of {len(found)} file(s) in {name}", "high", "medium",
                "File slack holds bytes past a file's logical end. Text there was written on purpose or "
                "is a remnant of an earlier file. " + "; ".join(
                    f"{f['file']}: {f['strings'][0][:80]!r}" for f in found[:5]),
                links=[{"kind": "artifact", "ref": f"{eid}:{name}:{f['inode']}", "source": "icat -s"} for f in found],
                origin="disk"))
            log(f"[{name}] slack text in {len(found)} file(s) -> {out.name}")
    return vol


def _export(case: Case, eid: str, result: dict) -> None:
    out = case.root / "exports" / f"disk-{eid}.json"
    out.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
