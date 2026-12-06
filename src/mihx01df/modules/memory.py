"""Memory forensics: a standard Volatility 3 sweep plus analyzers for its output.

Analyzers work on Volatility's JSON output, so they are testable without a dump:
  - kernel-thread masquerade (a user process named like [kworker/...])
  - encoded / hidden PowerShell, decoded
  - secrets in process environments (TOKEN, KEY, PASS, FLAG, C2...)
  - shell history entries carrying credentials
  - live network connections
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from ..core.case import Case
from ..core.runner import run

PLUGINS = {
    "windows": ["windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.envars",
                "windows.netscan", "windows.malfind"],
    "linux": ["linux.pslist", "linux.psaux", "linux.bash", "linux.envars", "linux.sockstat", "linux.malfind"],
}
SECRET_NAMES = re.compile(r"(TOKEN|SECRET|PASS|PWD|KEY|FLAG|C2|BEACON|EXFIL|STAGE|OPERATOR|API)", re.I)
BENIGN_ENV = re.compile(r"^(PATH|PATHEXT|PSModulePath|KEYTAB|XDG_.*|DBUS_.*|SSH_AUTH_SOCK|GPG_AGENT_INFO)$", re.I)
CRED_CMD = re.compile(r"(passw(or)?d\s*[=:]|--password|\s-p\s?\S+|sshpass|curl\s.*-u\s|net user \S+ \S+|"
                      r"mysql .*-p\S+|https?://[^/\s:]+:[^@\s]+@)", re.I)


def vol_command() -> list[str] | None:
    for exe in ("vol", "vol3", "volatility3"):
        if shutil.which(exe):
            return [exe]
    try:
        import volatility3  # noqa: F401
        return [sys.executable, "-m", "volatility3"]
    except ImportError:
        return None


def rows(vol_json: str | list) -> list[dict]:
    """Flatten Volatility JSON (tree rows with __children) into a list of dicts."""
    data = json.loads(vol_json) if isinstance(vol_json, str) else vol_json
    out = []

    def walk(items, depth=0):
        for r in items or []:
            kids = r.get("__children", [])
            out.append({**{k: v for k, v in r.items() if k != "__children"}, "_depth": depth})
            walk(kids, depth + 1)
    walk(data if isinstance(data, list) else [data])
    return out


def _get(r: dict, *names, default=None):
    for n in names:
        if n in r and r[n] not in (None, ""):
            return r[n]
    return default


@dataclass
class MemFinding:
    rule: str
    title: str
    severity: str
    detail: str
    pid: int | None = None


# ----------------------------------------------------------- analyzers
def masquerading_kernel_threads(pslist: list[dict], psaux: list[dict] | None = None) -> list[MemFinding]:
    """Real kernel threads are children of kthreadd (PID 2) and have no user memory.
    A process whose name/args look like [kworker/...] but whose parent is not 2 is masquerading."""
    out = []
    args = {int(_get(r, "PID", "Pid", default=-1)): str(_get(r, "ARGS", "Args", default="")) for r in psaux or []}
    for r in pslist:
        pid = int(_get(r, "PID", "Pid", default=-1))
        ppid = int(_get(r, "PPID", "PPid", default=-1))
        name = str(_get(r, "COMM", "Name", "ImageFileName", default=""))
        a = args.get(pid, "")
        looks_kernel = bool(re.match(r"^\[?(kworker|ksoftirqd|kthreadd|migration|rcu_|kswapd|watchdog)", name)
                            or re.fullmatch(r"\[[^\]]+\]", a.strip()))
        if looks_kernel and pid not in (2,) and ppid not in (0, 2):
            out.append(MemFinding(
                "kthread-masquerade", f"PID {pid} '{a or name}' poses as a kernel thread (PPID {ppid}, not kthreadd)",
                "critical", f"name={name} args={a!r} ppid={ppid}. Kernel threads descend from PID 2; this one does not, "
                "so it is a user process renamed to hide in ps output.", pid))
    return out


def decode_powershell(cmdline: str) -> str | None:
    m = re.search(r"(?i)\s-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", cmdline)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", "replace")
    except (ValueError, base64.binascii.Error):
        return None


def suspicious_powershell(cmdlines: list[dict]) -> list[MemFinding]:
    out = []
    for r in cmdlines:
        args = str(_get(r, "Args", "ARGS", default=""))
        if "powershell" not in args.lower() and "pwsh" not in args.lower():
            continue
        pid = int(_get(r, "PID", "Pid", default=-1))
        decoded = decode_powershell(args)
        hidden = bool(re.search(r"(?i)-w(indowstyle)?\s+h(idden)?\b", args))
        if decoded or hidden or re.search(r"(?i)-nop|-noni|bypass|iex|downloadstring", args):
            out.append(MemFinding(
                "powershell", f"PID {pid}: {'hidden ' if hidden else ''}PowerShell{' with encoded command' if decoded else ''}",
                "high", (f"decoded: {decoded[:600]!r}" if decoded else f"cmdline: {args[:600]!r}"), pid))
    return out


def env_secrets(envars: list[dict]) -> list[MemFinding]:
    by_pid: dict[int, list[str]] = {}
    for r in envars:
        var = str(_get(r, "Variable", "KEY", "Key", default=""))
        val = str(_get(r, "Value", "VALUE", default=""))
        if var and SECRET_NAMES.search(var) and not BENIGN_ENV.match(var) and val:
            pid = int(_get(r, "PID", "Pid", default=-1))
            by_pid.setdefault(pid, []).append(f"{var}={val}")
    return [MemFinding("env-secret", f"PID {pid}: {len(v)} sensitive environment variable(s)", "high",
                       "; ".join(v[:20]), pid) for pid, v in by_pid.items()]


def credential_history(bash: list[dict]) -> list[MemFinding]:
    out = []
    for r in bash:
        cmd = str(_get(r, "Command", "CMD", default=""))
        if CRED_CMD.search(cmd):
            out.append(MemFinding("history-credential", f"PID {_get(r, 'PID', default='?')}: credential in shell history",
                                  "high", f"{_get(r, 'CommandTime', default='')} {cmd[:300]}",
                                  int(_get(r, "PID", default=-1))))
    return out


def connections(net: list[dict], ports: set[int] | None = None) -> list[MemFinding]:
    out = []
    for r in net:
        state = str(_get(r, "State", "STATE", default=""))
        lport = int(_get(r, "LocalPort", "Source Port", default=0) or 0)
        fport = int(_get(r, "ForeignPort", "Destination Port", default=0) or 0)
        faddr = str(_get(r, "ForeignAddr", "Destination Addr", default=""))
        interesting = (ports and (lport in ports or fport in ports)) or \
            (state.upper() == "ESTABLISHED" and faddr not in ("", "0.0.0.0", "::", "127.0.0.1", "::1", "*"))
        if interesting or (state.upper() == "LISTEN" and ports and lport in ports):
            owner = _get(r, "Owner", "Process", default="?")
            out.append(MemFinding("connection", f"{owner} (PID {_get(r, 'PID', 'Pid', default='?')}) "
                                  f"{_get(r, 'LocalAddr', 'Source Addr', default='')}:{lport} -> {faddr}:{fport} {state}",
                                  "medium", json.dumps({k: v for k, v in r.items() if not k.startswith('_')})[:400]))
    return out


# --------------------------------------------------------------- sweep
def sweep(case: Case, eid: str, os_name: str, symbols: str | None = None, ports: set[int] | None = None,
          plugins: list[str] | None = None, log=print) -> list[MemFinding]:
    vol = vol_command()
    if not vol:
        raise RuntimeError("Volatility 3 is not installed: pip install 'mihx01df[memory]'")
    ev = case.get_evidence(eid)
    results: dict[str, list[dict]] = {}
    for plugin in plugins or PLUGINS[os_name]:
        argv = vol + ["-q", "-r", "json", "-f", ev.path] + (["-s", symbols] if symbols else []) + [plugin]
        r = run(case, argv, f"vol {plugin} {eid}", eid, timeout=3600)
        try:
            results[plugin] = rows(r.text())
            log(f"[{plugin}] {len(results[plugin])} rows")
        except ValueError:
            results[plugin] = []
            log(f"[{plugin}] failed (exit {r.exit_code}): {r.stderr.strip().splitlines()[-1:] or ''}")
    (case.root / "exports" / f"memory-{eid}.json").write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")

    p = os_name + "."
    findings = []
    findings += masquerading_kernel_threads(results.get(p + "pslist", []), results.get(p + "psaux"))
    findings += suspicious_powershell(results.get("windows.cmdline", []) + results.get("linux.psaux", []))
    findings += env_secrets(results.get(p + "envars", []))
    findings += credential_history(results.get("linux.bash", []))
    findings += connections(results.get("windows.netscan", []) + results.get("linux.sockstat", []), ports)
    for f in findings:
        case.add_finding(f.title, f.severity if f.severity != "critical" else "critical", "medium" if f.rule == "connection" else "high",
                         f.detail, links=[{"kind": "artifact", "ref": f"{eid}:pid:{f.pid}", "source": f"vol:{f.rule}"}],
                         origin="memory")
    return findings
