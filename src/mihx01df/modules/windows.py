"""Windows artifacts: ingest Eric Zimmerman tool CSVs into the timeline, then detect.

The EZ tools (PECmd, EvtxECmd, MFTECmd, LECmd, JLECmd, RBCmd, AppCompatCacheParser,
AmcacheParser) already parse the binary formats well; this module normalises their
CSVs into one UTC timeline and runs detections over it.
The CSV type is recognised from its header, so file names do not matter.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ..core.timeutil import iso, parse_ts

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))

ADMINS_SID = "S-1-5-32-544"
SYSTEM_ACCOUNTS = re.compile(r"(\$|^-$|^SYSTEM$|LOCAL SERVICE|NETWORK SERVICE)", re.I)

DUAL_USE_TOOLS = {
    "nmap": "network scanner", "zenmap": "network scanner GUI", "npcap": "packet capture driver",
    "wireshark": "packet capture", "tshark": "packet capture", "ncat": "netcat (ncat)", "nc": "netcat",
    "nc64": "netcat", "psexec": "remote execution", "paexec": "remote execution",
    "mimikatz": "credential theft", "procdump": "memory dumping (LSASS)", "rubeus": "Kerberos abuse",
    "sharphound": "AD reconnaissance", "bloodhound": "AD reconnaissance", "adfind": "AD reconnaissance",
    "rclone": "exfiltration", "megasync": "exfiltration", "winscp": "file transfer", "filezilla": "file transfer",
    "anydesk": "remote access", "teamviewer": "remote access", "ngrok": "tunnelling", "plink": "tunnelling",
    "chisel": "tunnelling", "certutil": "LOLBin download/decode", "bitsadmin": "LOLBin download",
    "steghide": "steganography", "openstego": "steganography", "sdelete": "secure deletion",
    "ccleaner": "anti-forensics cleaner", "bleachbit": "anti-forensics cleaner", "eraser": "secure deletion",
    "timestomp": "timestamp manipulation", "vssadmin": "shadow copy manipulation",
    "wevtutil": "event log manipulation", "mstsc": "RDP client", "powershell": "scripting",
}
BUILTIN_TOOLS = {"certutil", "bitsadmin", "vssadmin", "wevtutil", "mstsc", "powershell"}


@dataclass
class Ingested:
    kind: str
    path: str
    rows: int
    events: list[dict]
    security: list[dict] = field(default_factory=list)   # parsed Security events for rules
    executions: list[tuple[str, str, str]] = field(default_factory=list)  # (exe, artifact, ts)
    mft_flags: list[dict] = field(default_factory=list)


def _detect_kind(header: list[str]) -> str | None:
    h = set(header)
    if {"EventId", "TimeCreated", "Payload"} <= h:
        return "evtx"
    if {"RunTime", "ExecutableName"} <= h:
        return "prefetch-timeline"
    if {"ExecutableName", "RunCount", "LastRun"} <= h:
        return "prefetch"
    if {"EntryNumber", "ParentPath", "FileName", "Created0x10"} <= h:
        return "mft"
    if {"AppId", "DestListVersion"} <= h or {"AppId", "Path", "CreationTime", "LastModified"} <= h:
        return "jumplist"
    if {"SourceFile", "TargetCreated", "LocalPath"} <= h:
        return "lnk"
    if {"FileName", "DeletedOn"} <= h:
        return "recyclebin"
    if {"CacheEntryPosition", "Path", "LastModifiedTimeUTC"} <= h:
        return "shimcache"
    if {"FileKeyLastWriteTimestamp", "FullPath"} <= h:
        return "amcache-files"
    if {"ApplicationName", "ProgramId", "FileKeyLastWriteTimestamp"} <= h:
        return "amcache-files"
    return None


def _exe_name(path: str) -> str:
    leaf = re.split(r"[\\/]", path.strip())[-1].lower()
    return re.sub(r"\.(exe|com|bat|ps1|msi)$", "", leaf)


def _ev(ts, artifact, action, subject, detail="", ref=None):
    if not ts:
        return None
    return {"ts_utc": iso(ts), "artifact": artifact, "action": action, "subject": subject,
            "detail": detail, "ref": ref}


def _payload_fields(payload: str) -> dict[str, str]:
    """EvtxECmd 'Payload' column: {"EventData":{"Data":[{"@Name":..,"#text":..}]}}"""
    try:
        data = json.loads(payload).get("EventData", {}).get("Data", [])
    except (ValueError, AttributeError):
        return {}
    if isinstance(data, dict):
        data = [data]
    return {d.get("@Name", ""): str(d.get("#text", "")) for d in data if isinstance(d, dict)}


def ingest_csv(path: str | Path, mft_user_paths_only: bool = True) -> Ingested:
    p = Path(path)
    with p.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        kind = _detect_kind(reader.fieldnames or [])
        if not kind:
            raise ValueError(f"{p.name}: not a recognised EZ-tools CSV (header: {(reader.fieldnames or [])[:6]})")
        out = Ingested(kind, str(p), 0, [])
        for row in reader:
            out.rows += 1
            _ROW[kind](row, out, mft_user_paths_only)
    out.events = [e for e in out.events if e]
    return out


def _evtx(r, out: Ingested, _):
    ts = parse_ts(r["TimeCreated"])
    f = _payload_fields(r.get("Payload", ""))
    eid = r["EventId"]
    out.security.append({"ts": ts, "id": eid, "user": r.get("UserName", ""), "f": f,
                         "remote": r.get("RemoteHost", ""), "computer": r.get("Computer", ""),
                         "record": r.get("EventRecordId", "")})
    subject = f.get("TargetUserName") or f.get("TargetSid") or r.get("UserName", "")
    detail = " | ".join(x for x in (r.get("MapDescription", ""), r.get("PayloadData1", ""),
                                    r.get("PayloadData2", ""), r.get("PayloadData3", "")) if x)
    out.events.append(_ev(ts, f"evtx:{r.get('Channel', '')}", f"EventID {eid}", subject, detail,
                          f"{Path(r.get('SourceFile', '')).name}#{r.get('EventRecordId', '')}"))


def _prefetch_timeline(r, out, _):
    ts = parse_ts(r["RunTime"])
    out.events.append(_ev(ts, "prefetch", "executed", r["ExecutableName"], Path(r.get("SourceFilename", "")).name))
    out.executions.append((_exe_name(r["ExecutableName"]), "prefetch", iso(ts) if ts else ""))


def _prefetch(r, out, _):
    exe = r.get("FullPath") or r["ExecutableName"]
    for col in ["LastRun"] + [f"PreviousRun{i}" for i in range(7)]:
        ts = parse_ts(r.get(col, ""))
        if ts:
            out.events.append(_ev(ts, "prefetch", "executed", exe, f"run count {r.get('RunCount')}"))
    last = parse_ts(r.get("LastRun", ""))
    out.executions.append((_exe_name(r["ExecutableName"]), "prefetch", iso(last) if last else ""))


# Files unpacked from AppX/MSIX/OneDrive packages keep whole-second build timestamps by design.
_PACKAGED = re.compile(r"\\AppData\\Local\\(Packages|Microsoft|Temp)\\|\\WindowsApps\\|\\WinSxS\\|\\OneDrive\\",
                       re.I)
_SYSTEM_DIRS = re.compile(r"^\.?\\?(Windows|Program Files|ProgramData|\$Extend|System Volume Information)", re.I)


def _mft(r, out, user_only):
    parent = r.get("ParentPath", "")
    name = f"{parent}\\{r.get('FileName', '')}"
    if user_only and _SYSTEM_DIRS.match(parent.lstrip(".\\")):
        return
    inuse = r.get("InUse", "True") == "True"
    state = "" if inuse else " (deleted record)"
    for col, act in (("Created0x10", "created"), ("LastModified0x10", "modified")):
        ts = parse_ts(r.get(col, ""))
        if ts:
            out.events.append(_ev(ts, "mft", act + state, name, f"entry {r['EntryNumber']} size {r.get('FileSize')}",
                                  f"MFT#{r['EntryNumber']}-{r.get('SequenceNumber')}"))
    # Classic timestomp signature: $SI earlier than $FN AND $SI with zeroed sub-seconds
    # (most tools set whole seconds). SI<FN alone is common after copies and installs.
    if (r.get("SI<FN") == "True" and r.get("uSecZeros") == "True" and parent not in (".", "")
            and not _SYSTEM_DIRS.match(parent.lstrip(".\\")) and not _PACKAGED.search(parent)):
        out.mft_flags.append({"file": name, "entry": r["EntryNumber"], "si_created": r.get("Created0x10"),
                              "fn_created": r.get("Created0x30"), "usec_zeros": r.get("uSecZeros") == "True"})
    if r.get("HasAds") == "True" and r.get("ZoneIdContents"):
        zone = r["ZoneIdContents"].replace("\r", " ").replace("\n", " ")
        ts = parse_ts(r.get("Created0x10", ""))
        out.events.append(_ev(ts, "mft", "downloaded (Zone.Identifier)", name, zone[:300]))


def _lnk(r, out, _):
    target = r.get("LocalPath") or r.get("TargetIDAbsolutePath") or r.get("NetworkPath") or ""
    out.events.append(_ev(parse_ts(r.get("SourceCreated", "")), "lnk", "first opened (lnk created)", target,
                          Path(r["SourceFile"]).name))
    out.events.append(_ev(parse_ts(r.get("SourceModified", "")), "lnk", "last opened (lnk modified)", target,
                          f"{Path(r['SourceFile']).name} size={r.get('FileSize')} machine={r.get('MachineID')}"))


def _jumplist(r, out, _):
    app = r.get("AppIdDescription") or r.get("AppId", "")
    target = r.get("Path") or r.get("LocalPath") or ""
    out.events.append(_ev(parse_ts(r.get("LastModified", "")), "jumplist", "last used", target, app))
    if _exe_name(app):
        pass


def _recycle(r, out, _):
    out.events.append(_ev(parse_ts(r.get("DeletedOn", "")), "recyclebin", "deleted to recycle bin",
                          r.get("FileName", ""), f"size {r.get('FileSize')} {Path(r.get('SourceName', '')).name}"))


def _shimcache(r, out, _):
    path = r.get("Path", "")
    ts = parse_ts(r.get("LastModifiedTimeUTC", ""))
    # ShimCache time is the file's last-modified time, NOT an execution time
    out.events.append(_ev(ts, "shimcache", "present (file mtime)", path,
                          f"position {r.get('CacheEntryPosition')} executed={r.get('Executed')}"))
    if path and "\\" in path:
        out.executions.append((_exe_name(path), "shimcache", ""))


def _amcache(r, out, _):
    path = r.get("FullPath", "")
    ts = parse_ts(r.get("FileKeyLastWriteTimestamp", ""))
    out.events.append(_ev(ts, "amcache", "file entry (key last write)", path, f"sha1 {r.get('SHA1', '')}"))
    if path:
        out.executions.append((_exe_name(path), "amcache", iso(ts) if ts else ""))


_ROW = {"evtx": _evtx, "prefetch-timeline": _prefetch_timeline, "prefetch": _prefetch, "mft": _mft,
        "lnk": _lnk, "jumplist": _jumplist, "recyclebin": _recycle, "shimcache": _shimcache,
        "amcache-files": _amcache}


# ================================================================ detections
@dataclass
class Detection:
    rule: str
    title: str
    severity: str
    sources: set[str]
    evidence: list[str]
    description: str


def detect(ingested: list[Ingested], window_seconds: int = 60) -> list[Detection]:
    sec = sorted((e for i in ingested for e in i.security if e["ts"]), key=lambda e: e["ts"])
    out: list[Detection] = []
    out += _rule_account_then_admin(sec, window_seconds)
    out += _rule_admin_removed(sec)
    out += _rule_remote_explicit_creds(sec)
    out += _rule_log_cleared(sec)
    out += _rule_dual_use_tools(ingested)
    out += _rule_timestomp(ingested)
    return out


def _actor(e) -> str:
    f = e["f"]
    if f.get("SubjectUserName"):
        return f"{f.get('SubjectDomainName', '')}\\{f['SubjectUserName']}".strip("\\")
    return re.sub(r"\s*\(S-1-.*\)$", "", e["user"])


def _rule_account_then_admin(sec, window):
    """An account created (4720) and added to Administrators (4732) within seconds."""
    out = []
    for c in (e for e in sec if e["id"] == "4720"):
        actor = _actor(c)
        if SYSTEM_ACCOUNTS.search(actor.split("\\")[-1]):
            continue
        new = c["f"].get("TargetUserName") or c["f"].get("SamAccountName") or "?"
        new_sid = c["f"].get("TargetSid", "")
        for a in sec:
            if a["id"] != "4732" or not (0 <= (a["ts"] - c["ts"]).total_seconds() <= window):
                continue
            if ADMINS_SID not in (a["f"].get("TargetSid", "") + a["f"].get("TargetUserName", "")) and \
                    "Administrators" not in a["f"].get("TargetUserName", ""):
                continue
            member = a["f"].get("MemberSid", "")
            if new_sid and member and member != new_sid and member != "-":
                continue
            delta = (a["ts"] - c["ts"]).total_seconds()
            out.append(Detection(
                "account-created-then-admin", f"New account '{new}' made administrator {delta:.1f}s after creation",
                "critical", {"Security.evtx"}, [f"4720 #{c['record']} {iso(c['ts'])}", f"4732 #{a['record']} {iso(a['ts'])}"],
                f"{actor} created '{new}' at {iso(c['ts'])} and it was added to Administrators at {iso(a['ts'])}. "
                "Creating an admin within seconds is a strong persistence/privilege signal. The log shows which "
                "account did it, not who sat at the keyboard."))
            break
    return out


def _rule_admin_removed(sec):
    out = []
    for e in sec:
        if e["id"] != "4733":
            continue
        group = e["f"].get("TargetSid", "") + e["f"].get("TargetUserName", "")
        actor = _actor(e)
        if (ADMINS_SID in group or "Administrators" in group) and not SYSTEM_ACCOUNTS.search(actor.split("\\")[-1]):
            out.append(Detection(
                "admin-removed", f"{actor} removed a member from Administrators", "high", {"Security.evtx"},
                [f"4733 #{e['record']} {iso(e['ts'])} member={e['f'].get('MemberSid', '?')}"],
                "Removing administrators can lock out defenders or hand control to a new account."))
    return out


def _rule_remote_explicit_creds(sec):
    out, seen = [], set()
    for e in sec:
        if e["id"] != "4648":
            continue
        server = e["f"].get("TargetServerName", "")
        if not server or server.lower() in ("localhost", "-", "127.0.0.1") or server.endswith("$"):
            continue
        key = (_actor(e), server, e["f"].get("TargetUserName", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(Detection(
            "explicit-creds-remote", f"{key[0]} used explicit credentials ({key[2]}) for remote server {server}",
            "high", {"Security.evtx"}, [f"4648 #{e['record']} {iso(e['ts'])} process={e['f'].get('ProcessName', '')}"],
            "Event 4648 to a non-local server is how RDP/runas to another machine shows up on the source host"
            ". Corroborate with Terminal Server Client keys, Jump Lists and the RDP bitmap cache."))
    return out


def _rule_log_cleared(sec):
    return [Detection("log-cleared", "Security log cleared (1102)", "critical", {"Security.evtx"},
                      [f"1102 #{e['record']} {iso(e['ts'])} by {_actor(e)}"],
                      "Clearing the Security log is a classic anti-forensics step.")
            for e in sec if e["id"] in ("1102", "104")]


def _rule_dual_use_tools(ingested):
    """Triangulation: the same tool seen in several independent execution artifacts."""
    seen: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for i in ingested:
        for exe, artifact, ts in i.executions:
            base = exe.split("-")[0]
            for tool in DUAL_USE_TOOLS:
                if base == tool or base.startswith(tool):
                    seen[tool][artifact].append(ts)
    out = []
    for tool, arts in seen.items():
        n = len(arts)
        builtin = tool in BUILTIN_TOOLS
        if builtin and "prefetch" not in arts:
            continue  # a built-in binary merely existing on disk says nothing
        severity = "medium" if builtin else ("high" if n >= 2 else "medium")
        kind = "built-in Windows tool, check the run times against the incident window" if builtin else DUAL_USE_TOOLS[tool]
        out.append(Detection(
            "dual-use-tool", f"{tool} ({kind}) seen in {n} execution artifact(s)",
            severity, set(arts),
            [f"{a}: {', '.join(sorted(set(t for t in ts if t))[-3:]) or 'no time'}" for a, ts in arts.items()],
            "Prefetch, Amcache and ShimCache are independent records; agreement across them is strong evidence "
            "the tool was present/run. ShimCache and Amcache alone do not prove execution."))
    return out


def _top_dir(path: str, depth: int = 6) -> str:
    return "\\".join(path.split("\\")[:depth])


def _rule_timestomp(ingested, cluster_size: int = 5):
    """$SI-created < $FN-created with whole-second $SI. Installers and archives do this to many
    files in one folder at once; a timestomped file is usually alone. So: cluster by folder,
    report clusters as software installs, and report the isolated files as timestomp candidates."""
    flags = [f for i in ingested for f in i.mft_flags]
    if not flags:
        return []
    by_dir: dict[str, list[dict]] = defaultdict(list)
    for f in flags:
        by_dir[_top_dir(f["file"])].append(f)
    isolated = [f for d, fs in by_dir.items() if len(fs) <= cluster_size for f in fs]
    clusters = {d: fs for d, fs in by_dir.items() if len(fs) > cluster_size}
    out = []
    if isolated:
        out.append(Detection(
            "timestomp", f"{len(isolated)} isolated file(s) with backdated $SI timestamps (possible timestomping)",
            "high", {"$MFT"}, [f"{f['file']} SI={f['si_created']} FN={f['fn_created']}" for f in isolated[:25]],
            "Timestomping tools change $STANDARD_INFORMATION (whole seconds) but not $FILE_NAME. These files are not "
            "part of a bulk install. Check each one: copies from archives can also cause this."))
    if clusters:
        rows = sorted(((min(f["fn_created"] for f in fs), d, len(fs)) for d, fs in clusters.items()))
        out.append(Detection(
            "software-install", f"{len(clusters)} folder(s) unpacked with preserved build timestamps (installs/archives)",
            "info", {"$MFT"}, [f"{ts} {d} ({n} files)" for ts, d, n in rows[-25:]],
            "Bulk $SI<$FN in one folder is the normal signature of an installer or archive extraction. The $FN "
            "time is when the files arrived on this disk, which dates the install."))
    return out
