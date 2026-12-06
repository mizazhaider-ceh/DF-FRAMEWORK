"""Live response: collect the volatile state and key artifacts of a running Windows or Linux system.

Standard library only (no installs on the suspect machine). Collects, in order of volatility:
system and clock, logged-on users, processes (with command lines, parents, start times and the
SHA-256 of each program), network connections mapped to processes, DNS cache, ARP and routes,
then persistence (Run keys, services, scheduled tasks, WMI subscriptions, startup folders;
cron, systemd units, rc.local, ld.so.preload, shell start-up files, SSH keys), accounts and
groups, shell / PowerShell history, and copies of key files (event logs and registry hives when
run as Administrator; auth logs, wtmp and config on Linux).

Everything lands in one folder: one JSON file per artifact, a collection log of every command run
and its exit code, and a manifest with the SHA-256 of every file. The folder is then zipped.
Detections run over the collected data: masquerading system processes, programs running from
temp folders or deleted from disk, fake kernel threads, encoded or downloading command lines,
shells with network connections, suspicious persistence, extra UID 0 accounts.

Run it from external media and write the output there, not to the suspect disk.
"""

from __future__ import annotations

import csv
import getpass
import hashlib
import json
import os
import platform
import re
import socket
import struct
import subprocess
import time
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from ..core.timeutil import iso, now_utc
from .acquire import is_admin
from .auto import SCRIPT_RX

IS_WIN = os.name == "nt"
MAX_HASH = 200 * 1024 * 1024
MAX_COPY = 512 * 1024 * 1024
TEMPISH = re.compile(r"[\\/](?:temp|tmp|appdata[\\/]local[\\/]temp|downloads|users[\\/]public|programdata|"
                     r"\$recycle\.bin|dev[\\/]shm|var[\\/]tmp)[\\/]", re.I)
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat", "cmd.exe", "powershell.exe",
          "pwsh.exe", "pwsh", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}
KTHREAD = r"(?:kworker|kthreadd|ksoftirqd|kswapd|kauditd|migration|watchdog|rcu_\w+|jbd2)\S*"
WIN_SYSTEM = {  # name -> (expected folder, expected parent or None)
    "svchost.exe": (r"c:\windows\system32", "services.exe"),
    "lsass.exe": (r"c:\windows\system32", "wininit.exe"),
    "services.exe": (r"c:\windows\system32", "wininit.exe"),
    "csrss.exe": (r"c:\windows\system32", None),
    "wininit.exe": (r"c:\windows\system32", None),
    "winlogon.exe": (r"c:\windows\system32", None),
    "smss.exe": (r"c:\windows\system32", "system"),
    "lsm.exe": (r"c:\windows\system32", "wininit.exe"),
    "spoolsv.exe": (r"c:\windows\system32", "services.exe"),
    "taskhostw.exe": (r"c:\windows\system32", None),
    "explorer.exe": (r"c:\windows", None),
}


@dataclass
class Hit:
    title: str
    severity: str
    detail: str
    artifact: str
    why: str = ""


@dataclass
class LiveResult:
    folder: str
    archive: str | None
    host: str
    os: str
    admin: bool
    started_utc: str
    ended_utc: str
    artifacts: dict[str, int] = field(default_factory=dict)  # name -> records
    errors: list[str] = field(default_factory=list)
    hits: list[Hit] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {**asdict(self), "hits": [asdict(h) for h in self.hits], "events": len(self.events)}


class Collector:
    def __init__(self, out: Path, log: Callable[[str], None]):
        self.out = out
        self.log = log
        self.errors: list[str] = []
        self.counts: dict[str, int] = {}
        self.data: dict[str, object] = {}
        self.cmdlog = (out / "collection-log.txt").open("a", encoding="utf-8")

    # -- helpers
    def run(self, argv: list[str], timeout: int = 60) -> str:
        t0 = time.time()
        try:
            r = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                               creationflags=0x08000000 if IS_WIN else 0)  # CREATE_NO_WINDOW
            out = r.stdout.decode("utf-8", "replace")
            code = r.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            out, code = "", f"failed: {exc.__class__.__name__}"
        self.cmdlog.write(f"{iso(now_utc())}  exit={code}  {time.time() - t0:5.1f}s  {' '.join(argv)[:300]}\n")
        return out

    def ps(self, script: str, timeout: int = 90):
        """Run PowerShell and parse JSON output (list, even for one object)."""
        out = self.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                        f"$ProgressPreference='SilentlyContinue'; {script} | ConvertTo-Json -Depth 3 -Compress"],
                       timeout)
        try:
            v = json.loads(out) if out.strip() else []
        except ValueError:
            return []
        return v if isinstance(v, list) else [v]

    def save(self, name: str, records) -> None:
        self.data[name] = records
        n = len(records) if isinstance(records, (list, dict)) else 1
        self.counts[name] = n
        (self.out / f"{name}.json").write_text(json.dumps(records, indent=1, default=str, ensure_ascii=False),
                                              encoding="utf-8")
        self.log(f"[live] {name:<16} {n:>6} record(s)")

    def step(self, name: str, fn) -> None:
        try:
            self.save(name, fn())
        except Exception as exc:  # one failed collector never stops the collection
            self.errors.append(f"{name}: {exc.__class__.__name__}: {exc}")
            self.log(f"[live] {name}: failed ({exc.__class__.__name__}: {exc})")

    def copy(self, src: Path, sub: str) -> None:
        try:
            if not src.is_file() or src.stat().st_size > MAX_COPY:
                return
            dst = self.out / "files" / sub / src.name
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists():
                dst = dst.with_name(f"{src.parent.name}_{src.name}")
            dst.write_bytes(src.read_bytes())
        except OSError as exc:
            self.errors.append(f"copy {src}: {exc}")


def _sha256(path: str | None, cache: dict) -> str:
    if not path:
        return ""
    if path in cache:
        return cache[path]
    h = ""
    try:
        p = Path(path)
        if p.is_file() and p.stat().st_size <= MAX_HASH:
            d = hashlib.sha256()
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    d.update(chunk)
            h = d.hexdigest()
    except OSError:
        pass
    cache[path] = h
    return h


# =================================================================== Linux
def _linux_boot() -> float:
    for line in Path("/proc/stat").read_text().splitlines():
        if line.startswith("btime"):
            return float(line.split()[1])
    return time.time() - float(Path("/proc/uptime").read_text().split()[0])


def _linux_processes() -> list[dict]:
    boot, tck, users = _linux_boot(), os.sysconf("SC_CLK_TCK"), _uid_names()
    cache: dict = {}
    out = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            stat = (d / "stat").read_text()
            name = stat[stat.index("(") + 1:stat.rindex(")")]
            rest = stat[stat.rindex(")") + 2:].split()
            ppid, start = int(rest[1]), int(rest[19])
            cmd = (d / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            uid = next((int(x.split()[1]) for x in (d / "status").read_text().splitlines() if x.startswith("Uid:")), -1)
        except (OSError, ValueError, IndexError):
            continue
        try:
            exe = os.readlink(d / "exe")
        except OSError:
            exe = ""
        try:
            cwd = os.readlink(d / "cwd")
        except OSError:
            cwd = ""
        deleted = exe.endswith(" (deleted)")
        out.append({"pid": int(d.name), "ppid": ppid, "name": name, "exe": exe, "cmdline": cmd, "cwd": cwd,
                    "user": users.get(uid, str(uid)), "uid": uid,
                    "started_utc": iso(datetime.fromtimestamp(boot + start / tck, timezone.utc)),
                    "exe_deleted": deleted,
                    "sha256": "" if deleted else _sha256(exe, cache)})
    return sorted(out, key=lambda p: p["pid"])


def _uid_names() -> dict[int, str]:
    out = {}
    try:
        for line in Path("/etc/passwd").read_text().splitlines():
            f = line.split(":")
            if len(f) >= 3 and f[2].isdigit():
                out[int(f[2])] = f[0]
    except OSError:
        pass
    return out


TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _hexaddr(s: str, v6: bool) -> tuple[str, int]:
    a, port = s.split(":")
    raw = bytes.fromhex(a)
    if v6:
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, raw)
    else:
        ip = socket.inet_ntoa(raw[::-1])
    return ip, int(port, 16)


def _linux_network(procs: list[dict]) -> list[dict]:
    inode_pid = {}
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                for fd in (d / "fd").iterdir():
                    t = os.readlink(fd)
                    if t.startswith("socket:["):
                        inode_pid[t[8:-1]] = int(d.name)
            except OSError:
                continue
    names = {p["pid"]: p["name"] for p in procs}
    out = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        f = Path("/proc/net") / proto
        if not f.exists():
            continue
        for line in f.read_text().splitlines()[1:]:
            c = line.split()
            if len(c) < 10:
                continue
            (lip, lp), (rip, rp) = _hexaddr(c[1], proto.endswith("6")), _hexaddr(c[2], proto.endswith("6"))
            pid = inode_pid.get(c[9])
            out.append({"proto": proto, "local": f"{lip}:{lp}", "remote": f"{rip}:{rp}",
                        "state": TCP_STATES.get(c[3], c[3]) if proto.startswith("tcp") else "",
                        "pid": pid, "process": names.get(pid, "")})
    return out


def _linux_persistence() -> list[dict]:
    out = []

    def add(kind, where, text):
        out.append({"kind": kind, "location": str(where), "entry": text.strip()[:2000]})

    for f in [Path("/etc/crontab"), *sorted(Path("/etc/cron.d").glob("*")),
              *sorted(Path("/var/spool/cron/crontabs").glob("*")), *sorted(Path("/var/spool/cron").glob("*"))]:
        try:
            if f.is_file():
                for line in f.read_text(errors="replace").splitlines():
                    if line.strip() and not line.lstrip().startswith("#") and not re.match(r"\s*\w+=", line):
                        add("cron", f, line)
        except OSError:
            pass
    for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
        for f in sorted(Path(d).glob("*.service")) if Path(d).is_dir() else []:
            try:
                if f.is_symlink() and d != "/etc/systemd/system":
                    continue
                txt = f.read_text(errors="replace")
            except OSError:
                continue
            for m in re.finditer(r"^Exec(?:Start|StartPre|StartPost)=(.+)$", txt, re.M):
                add("systemd" + (" (local)" if d == "/etc/systemd/system" else ""), f, m.group(1))
    for f in ("/etc/rc.local", "/etc/ld.so.preload"):
        try:
            if Path(f).is_file() and Path(f).read_text().strip():
                add("rc.local" if "rc" in f else "ld.so.preload", f, Path(f).read_text(errors="replace"))
        except OSError:
            pass
    for home in _homes():
        for rc in (".bashrc", ".profile", ".bash_profile", ".zshrc", ".bash_logout"):
            f = home / rc
            try:
                if f.is_file():
                    for line in f.read_text(errors="replace").splitlines():
                        if re.search(r"curl|wget|nc |ncat|/dev/tcp|base64|python -c|LD_PRELOAD|alias sudo", line):
                            add("shell start-up", f, line)
            except OSError:
                pass
        k = home / ".ssh" / "authorized_keys"
        try:
            if k.is_file():
                for line in k.read_text(errors="replace").splitlines():
                    if line.strip():
                        add("ssh authorized key", k, line[:60] + "…" + line[-40:])
        except OSError:
            pass
    return out


def _homes() -> list[Path]:
    hs = [Path("/root")] + (sorted(Path("/home").iterdir()) if Path("/home").is_dir() else [])
    return [h for h in hs if h.is_dir()]


def _linux_users() -> list[dict]:
    out = []
    groups = {}
    try:
        for line in Path("/etc/group").read_text().splitlines():
            f = line.split(":")
            if len(f) == 4:
                groups[f[0]] = [m for m in f[3].split(",") if m]
    except OSError:
        pass
    admins = set(groups.get("sudo", []) + groups.get("wheel", []) + groups.get("admin", []))
    for line in Path("/etc/passwd").read_text().splitlines():
        f = line.split(":")
        if len(f) < 7:
            continue
        out.append({"name": f[0], "uid": int(f[2]) if f[2].isdigit() else f[2], "gid": f[3], "home": f[5],
                    "shell": f[6], "login_shell": not re.search(r"nologin|false|sync|halt|shutdown", f[6]),
                    "admin": f[0] in admins or f[2] == "0"})
    return out


def _linux_history() -> list[dict]:
    out = []
    for home in _homes():
        for hf in (".bash_history", ".zsh_history", ".python_history", ".mysql_history"):
            f = home / hf
            try:
                if f.is_file():
                    for i, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
                        if line.strip():
                            out.append({"user": home.name, "file": str(f), "line": i, "command": line[:2000]})
            except OSError:
                pass
    return out


def _linux_logons(c: Collector) -> list[dict]:
    rows = []
    out = c.run(["last", "-F", "-w", "-n", "200"]) or c.run(["last", "-n", "200"])
    for line in out.splitlines():
        m = re.match(r"(\S+)\s+(\S+)\s+(\S*)\s+(\w{3} \w{3}\s+\d+ [\d:]+ \d{4})", line)
        if m and m.group(1) not in ("wtmp", "reboot"):
            try:
                ts = datetime.strptime(re.sub(r"\s+", " ", m.group(4)), "%a %b %d %H:%M:%S %Y").astimezone(timezone.utc)
            except ValueError:
                continue
            rows.append({"user": m.group(1), "tty": m.group(2), "from": m.group(3), "ts_utc": iso(ts)})
    return rows


def _collect_linux(c: Collector) -> None:
    boot = _linux_boot()
    c.step("system", lambda: {
        "hostname": platform.node(), "os": platform.platform(), "kernel": platform.release(),
        "boot_utc": iso(datetime.fromtimestamp(boot, timezone.utc)), "collected_utc": iso(now_utc()),
        "local_time": datetime.now().astimezone().isoformat(), "tz": time.tzname,
        "user": getpass.getuser(), "admin": is_admin()})
    c.step("logged_on", lambda: [ln for ln in c.run(["who", "-a"]).splitlines() if ln.strip()])
    c.step("processes", _linux_processes)
    c.step("network", lambda: _linux_network(c.data.get("processes", [])))
    c.step("arp", lambda: [ln.split() for ln in Path("/proc/net/arp").read_text().splitlines()[1:]])
    c.step("routes", lambda: [ln for ln in c.run(["ip", "route"]).splitlines()] or
           Path("/proc/net/route").read_text().splitlines())
    c.step("mounts", lambda: Path("/proc/mounts").read_text().splitlines())
    c.step("kernel_modules", lambda: [ln.split()[0] for ln in Path("/proc/modules").read_text().splitlines()])
    c.step("persistence", _linux_persistence)
    c.step("users", _linux_users)
    c.step("logons", lambda: _linux_logons(c))
    c.step("history", _linux_history)
    for f in ("/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/sudoers", "/etc/crontab",
              "/etc/ld.so.preload", "/etc/rc.local", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"):
        c.copy(Path(f), "etc" if f.startswith("/etc") else "log")
    for pat in ("auth.log*", "secure*", "syslog*", "messages*", "kern.log*", "audit/audit.log*"):
        for f in sorted(Path("/var/log").glob(pat))[:6]:
            c.copy(f, "log")
    for home in _homes():
        for hf in (".bash_history", ".zsh_history", ".ssh/authorized_keys", ".ssh/known_hosts"):
            c.copy(home / hf, f"home/{home.name}")
    for f in sorted(Path("/var/spool/cron/crontabs").glob("*")) if Path("/var/spool/cron/crontabs").is_dir() else []:
        c.copy(f, "cron")


# =================================================================== Windows
def _wmi_time(v) -> str:
    """CIM dates arrive as '/Date(1700000000000)/' or '20260314093000.000000+060'."""
    if not v:
        return ""
    s = str(v)
    try:
        m = re.search(r"/Date\((-?\d+)", s)
        if m:
            ms = int(m.group(1))
            if ms <= 0:  # "no time" placeholders; Windows refuses negative timestamps
                return ""
            return iso(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms))
        m = re.match(r"(\d{14})\.\d+([+-]\d{3})", s)
        if m:
            dt = datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(
                tzinfo=timezone(timedelta(minutes=int(m.group(2)))))
            return iso(dt)
    except (OverflowError, OSError, ValueError):
        return ""
    return s


def _win_processes(c: Collector) -> list[dict]:
    rows = c.ps("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,"
                "CommandLine,CreationDate,SessionId")
    cache: dict = {}
    out = [{"pid": r.get("ProcessId"), "ppid": r.get("ParentProcessId"), "name": r.get("Name") or "",
             "exe": r.get("ExecutablePath") or "", "cmdline": r.get("CommandLine") or "",
             "session": r.get("SessionId"), "started_utc": _wmi_time(r.get("CreationDate")),
             "sha256": _sha256(r.get("ExecutablePath"), cache)} for r in rows]
    if not out:  # PowerShell blocked: fall back to tasklist
        for row in csv.reader(c.run(["tasklist", "/fo", "csv", "/nh"]).splitlines()):
            if len(row) >= 2:
                out.append({"pid": int(row[1]) if row[1].isdigit() else row[1], "ppid": None, "name": row[0],
                            "exe": "", "cmdline": "", "started_utc": "", "sha256": ""})
    return out


def _win_network(c: Collector) -> list[dict]:
    names = {p["pid"]: p["name"] for p in c.data.get("processes", [])}
    out = []
    for proto, script in (("tcp", "Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,"
                                  "RemotePort,State,OwningProcess,CreationTime"),
                          ("udp", "Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess,CreationTime")):
        for r in c.ps(script):
            st = r.get("State")
            out.append({"proto": proto, "local": f"{r.get('LocalAddress')}:{r.get('LocalPort')}",
                        "remote": f"{r.get('RemoteAddress')}:{r.get('RemotePort')}" if proto == "tcp" else "",
                        "state": {2: "LISTEN", 5: "ESTABLISHED", 11: "TIME_WAIT", 8: "CLOSE_WAIT"}.get(st, str(st or "")),
                        "pid": r.get("OwningProcess"), "process": names.get(r.get("OwningProcess"), ""),
                        "created_utc": _wmi_time(r.get("CreationTime"))})
    if not out:
        for line in c.run(["netstat", "-ano"]).splitlines():
            f = line.split()
            if len(f) >= 4 and f[0] in ("TCP", "UDP"):
                pid = int(f[-1]) if f[-1].isdigit() else None
                out.append({"proto": f[0].lower(), "local": f[1], "remote": f[2] if f[0] == "TCP" else "",
                            "state": f[3] if f[0] == "TCP" else "", "pid": pid, "process": names.get(pid, "")})
    return out


def _win_run_keys() -> list[dict]:
    import winreg  # noqa: PLC0415 - Windows only
    out = []
    keys = [(winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")]
    paths = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
             r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
             r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
             r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"]
    for hive, hname in keys:
        for p in paths:
            try:
                with winreg.OpenKey(hive, p) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        if "Winlogon" in p and name not in ("Shell", "Userinit", "Taskman", "AppSetup"):
                            continue
                        out.append({"kind": "registry run key", "location": f"{hname}\\{p}", "name": name,
                                    "entry": str(val)})
            except OSError:
                continue
    return out


def _win_persistence(c: Collector) -> list[dict]:
    out = []
    try:
        out += _win_run_keys()
    except Exception as exc:
        c.errors.append(f"run keys: {exc}")
    for r in c.ps("Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,State,StartName"):
        out.append({"kind": "service", "location": r.get("Name"), "name": r.get("DisplayName"),
                    "entry": r.get("PathName") or "", "start": r.get("StartMode"), "state": r.get("State"),
                    "account": r.get("StartName")})
    for row in csv.DictReader(c.run(["schtasks", "/query", "/fo", "csv", "/v"], 120).splitlines()):
        name = row.get("TaskName") or ""
        if name and name != "TaskName":
            out.append({"kind": "scheduled task", "location": name, "name": row.get("Author") or "",
                        "entry": row.get("Task To Run") or "", "state": row.get("Status"),
                        "account": row.get("Run As User")})
    for r in c.ps("Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | "
                  "Select-Object Name,CommandLineTemplate,ScriptText,__CLASS"):
        out.append({"kind": "WMI event consumer", "location": r.get("__CLASS"), "name": r.get("Name"),
                    "entry": r.get("CommandLineTemplate") or r.get("ScriptText") or ""})
    for folder in (Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
                   Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"):
        if folder.is_dir():
            for f in folder.iterdir():
                if f.name.lower() != "desktop.ini":
                    out.append({"kind": "startup folder", "location": str(folder), "name": f.name, "entry": str(f)})
    return out


def _win_history() -> list[dict]:
    out = []
    users = Path(os.environ.get("SystemDrive", "C:") + "\\Users")
    for u in users.iterdir() if users.is_dir() else []:
        f = u / r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        try:
            if f.is_file():
                for i, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
                    if line.strip():
                        out.append({"user": u.name, "file": str(f), "line": i, "command": line[:2000]})
        except OSError:
            pass
    return out


def _collect_windows(c: Collector) -> None:
    admin = is_admin()
    osi = (c.ps("Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime,InstallDate")
           or [{}])[0]
    tz = (c.ps("Get-TimeZone | Select-Object Id,BaseUtcOffset") or [{}])[0]
    c.step("system", lambda: {
        "hostname": platform.node(), "os": osi.get("Caption") or platform.platform(), "version": osi.get("Version"),
        "boot_utc": _wmi_time(osi.get("LastBootUpTime")), "installed_utc": _wmi_time(osi.get("InstallDate")),
        "collected_utc": iso(now_utc()), "local_time": datetime.now().astimezone().isoformat(),
        "tz": tz.get("Id"), "user": getpass.getuser(), "admin": admin})
    c.step("logged_on", lambda: [ln for ln in c.run(["query", "user"]).splitlines() if ln.strip()])
    c.step("processes", lambda: _win_processes(c))
    c.step("network", lambda: _win_network(c))
    c.step("dns_cache", lambda: c.ps("Get-DnsClientCache | Select-Object Entry,Data,Type"))
    c.step("arp", lambda: c.ps("Get-NetNeighbor | Where-Object State -ne 'Unreachable' | "
                               "Select-Object IPAddress,LinkLayerAddress,State,InterfaceAlias"))
    c.step("routes", lambda: c.run(["route", "print"]).splitlines())
    c.step("shares", lambda: c.ps("Get-SmbShare | Select-Object Name,Path,Description"))
    c.step("persistence", lambda: _win_persistence(c))
    c.step("users", lambda: c.ps("Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,Description"))
    c.step("admins", lambda: c.ps("Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,ObjectClass,"
                                  "PrincipalSource"))
    c.step("history", _win_history)
    c.step("defender", lambda: c.ps("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
                                    "IsTamperProtected,AntivirusSignatureLastUpdated"))
    c.copy(Path(os.environ.get("SystemRoot", r"C:\Windows")) / r"System32\drivers\etc\hosts", "etc")
    for f in (Path(x) for x in [h.get("file") for h in c.data.get("history", [])]):
        c.copy(f, "powershell")
    if admin:
        files = c.out / "files"
        (files / "registry").mkdir(parents=True, exist_ok=True)
        (files / "evtx").mkdir(parents=True, exist_ok=True)
        for hive in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY"):
            c.run(["reg", "save", f"HKLM\\{hive}", str(files / "registry" / hive), "/y"], 180)
        for logname in ("Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
                        "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-TaskScheduler/Operational",
                        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                        "Microsoft-Windows-Windows Defender/Operational"):
            safe = logname.replace("/", "_").replace(" ", "_")
            c.run(["wevtutil", "epl", logname, str(files / "evtx" / f"{safe}.evtx")], 300)
        pf = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
        for f in sorted(pf.glob("*.pf"))[:1024] if pf.is_dir() else []:
            c.copy(f, "prefetch")
        rb = Path(os.environ.get("SystemDrive", "C:") + "\\$Recycle.Bin")
        for f in list(rb.rglob("$I*"))[:2000] if rb.is_dir() else []:
            c.copy(f, "recyclebin")
    else:
        c.errors.append("not Administrator: registry hives, event logs, Prefetch and Recycle Bin were not copied")


# =================================================================== detections
def _cmd_hits(text: str, artifact: str, who: str) -> list[Hit]:
    out = []
    b = text.encode("utf-8", "replace")
    for rx, what, sev in SCRIPT_RX:
        if rx.search(b):
            out.append(Hit(f"{who}: {what}", sev, text[:300], artifact,
                           "Command lines like this are how attackers download, hide or run their tools."))
    return out


def detect(data: dict) -> list[Hit]:
    hits: list[Hit] = []
    procs = data.get("processes") or []
    by_pid = {p.get("pid"): p for p in procs}
    for p in procs:
        name, exe, cmd = (p.get("name") or ""), (p.get("exe") or ""), (p.get("cmdline") or "")
        label = f"{name} (pid {p.get('pid')})"
        if exe and TEMPISH.search(exe):
                hits.append(Hit(f"Program running from a temporary or public folder: {label}", "high", exe,
                                "processes", "Real software is installed under Program Files or /usr; malware "
                                "often runs from temp, downloads or shared folders."))
        if p.get("exe_deleted"):
            hits.append(Hit(f"Program deleted from disk while still running: {label}", "high", exe, "processes",
                            "Attackers delete their tool after starting it. Recover it from memory or /proc/<pid>/exe now."))
        if re.fullmatch(KTHREAD, name) and exe:  # real kernel threads have no program file
            hits.append(Hit(f"Process named like a kernel thread but has a program on disk: {label}", "critical",
                            f"{exe}  {cmd}", "processes", "Kernel threads have no program file. This is a "
                            "classic disguise for a backdoor."))
        if cmd.startswith("[") and exe:
            hits.append(Hit(f"Command line disguised as a kernel thread: {label}", "critical", f"{exe}  {cmd}",
                            "processes", "Kernel threads have no program file; this process only pretends to be one."))
        low = name.lower()
        if low in WIN_SYSTEM and exe:
            folder, parent = WIN_SYSTEM[low]
            if os.path.dirname(exe.lower()) != folder:
                hits.append(Hit(f"System process name in the wrong folder: {label}", "critical", exe, "processes",
                                f"The real {name} lives in {folder}. A copy elsewhere is a disguise."))
            par = (by_pid.get(p.get("ppid")) or {}).get("name", "").lower()
            if parent and par and par != parent:
                hits.append(Hit(f"{name} started by an unexpected parent ({par}): pid {p.get('pid')}", "high",
                                f"parent pid {p.get('ppid')}", "processes",
                                f"The real {name} is always started by {parent}."))
        hits += _cmd_hits(cmd, "processes", label)
    if sum(1 for p in procs if (p.get("name") or "").lower() == "lsass.exe") > 1:
        hits.append(Hit("More than one lsass.exe running", "critical", "", "processes",
                        "There is only ever one real lsass.exe. Extra copies are used to steal credentials."))
    for c in data.get("network") or []:
        proc = (c.get("process") or "").lower()
        if c.get("state") == "ESTABLISHED" and proc in SHELLS:
            hits.append(Hit(f"A shell or script host has a live network connection: {c.get('process')} → "
                            f"{c.get('remote')}", "critical", f"pid {c.get('pid')}, local {c.get('local')}", "network",
                            "A command shell talking to another machine is how a reverse shell looks."))
    for e in data.get("persistence") or []:
        entry = str(e.get("entry") or "")
        where = f"{e.get('kind')} {e.get('location')}"
        if e.get("kind") == "ld.so.preload":
            hits.append(Hit("ld.so.preload is set: a library is injected into every program", "critical", entry,
                            "persistence", "This is how Linux userland rootkits hide files and processes."))
        if TEMPISH.search(entry):
            hits.append(Hit(f"Starts automatically from a temporary or public folder ({e.get('kind')})", "high",
                            f"{e.get('location')}: {entry[:200]}", "persistence",
                            "Programs that start on their own from temp folders are rarely legitimate."))
        hits += _cmd_hits(entry, "persistence", where)
    for u in data.get("users") or []:
        if u.get("uid") == 0 and u.get("name") != "root":
            hits.append(Hit(f"Second account with UID 0 (full root rights): {u.get('name')}", "critical",
                            f"shell {u.get('shell')}", "users", "Only root should have UID 0; a second one is a backdoor."))
    for h in data.get("history") or []:
        hits += _cmd_hits(h.get("command") or "", "history", f"history of {h.get('user')}")
    # one finding per (title, detail) pair
    seen, out = set(), []
    for h in hits:
        if (h.title, h.detail) not in seen:
            seen.add((h.title, h.detail))
            out.append(h)
    return out


def events(data: dict, host: str) -> list[dict]:
    out = []
    sysi = data.get("system") or {}
    if isinstance(sysi, dict) and sysi.get("boot_utc"):
        out.append({"ts_utc": sysi["boot_utc"], "artifact": "live", "action": "system boot", "subject": host,
                    "detail": sysi.get("os")})
    for p in data.get("processes") or []:
        if p.get("started_utc"):
            out.append({"ts_utc": p["started_utc"], "artifact": "live process", "action": "process started",
                        "subject": p.get("name"), "detail": f"pid {p.get('pid')} ppid {p.get('ppid')}: "
                                                            f"{(p.get('cmdline') or p.get('exe') or '')[:300]}"})
    for l in data.get("logons") or []:
        out.append({"ts_utc": l["ts_utc"], "artifact": "live logon", "action": "logon", "subject": l["user"],
                    "detail": f"{l.get('tty')} from {l.get('from') or 'local'}"})
    for c in data.get("network") or []:
        if c.get("created_utc"):
            out.append({"ts_utc": c["created_utc"], "artifact": "live network", "action": f"{c['proto']} {c['state']}",
                        "subject": c.get("process"), "detail": f"{c.get('local')} → {c.get('remote')}"})
    return out


# =================================================================== entry point
def collect(out_dir: str | Path, log: Callable[[str], None] = print, zip_it: bool = True,
            only: list[str] | None = None) -> LiveResult:
    """Collect into out_dir/<host>-<UTC time>/ and zip it. `only` limits to some artifacts (for tests)."""
    host = platform.node() or "host"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = Path(out_dir) / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', host)}-{stamp}"
    folder.mkdir(parents=True, exist_ok=False)
    started = iso(now_utc())
    log(f"[live] collecting from {host} ({platform.system()}) into {folder}")
    if not is_admin():
        log("[live] not running as Administrator/root: some artifacts will be missing (listed at the end)")
    c = Collector(folder, log)
    try:
        if only is not None:
            for name in only:
                fn = {"processes": _linux_processes if not IS_WIN else (lambda: _win_processes(c)),
                      "network": (lambda: _linux_network(c.data.get("processes", []))) if not IS_WIN
                      else (lambda: _win_network(c)),
                      "users": _linux_users if not IS_WIN else (lambda: c.ps("Get-LocalUser | Select-Object Name")),
                      "persistence": _linux_persistence if not IS_WIN else (lambda: _win_persistence(c)),
                      "history": _linux_history if not IS_WIN else _win_history}[name]
                c.step(name, fn)
        elif IS_WIN:
            _collect_windows(c)
        else:
            _collect_linux(c)
    finally:
        c.cmdlog.close()
    hits = detect(c.data)
    (folder / "detections.json").write_text(json.dumps([asdict(h) for h in hits], indent=1), encoding="utf-8")
    evs = events(c.data, host)
    # manifest: SHA-256 of every collected file
    rows = []
    for f in sorted(folder.rglob("*")):
        if f.is_file():
            rows.append((str(f.relative_to(folder)).replace("\\", "/"), f.stat().st_size,
                         hashlib.sha256(f.read_bytes()).hexdigest()))
    with (folder / "MANIFEST.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "size", "sha256"])
        w.writerows(rows)
    archive = None
    if zip_it:
        archive = str(folder) + ".zip"
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
            for f in sorted(folder.rglob("*")):
                if f.is_file():
                    z.write(f, f"{folder.name}/{f.relative_to(folder).as_posix()}")
    return LiveResult(str(folder), archive, host, f"{platform.system()} {platform.release()}", is_admin(),
                      started, iso(now_utc()), c.counts, c.errors, hits, evs)
