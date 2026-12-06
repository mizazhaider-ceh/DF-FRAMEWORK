"""End-to-end run of the mihx01 CLI on synthetic evidence: no real dumps, no Volatility needed.

A fake `vol` on PATH answers each plugin with crafted JSON describing a small two-machine
intrusion (Windows workstation beaconing to a Linux server). The two "RAM dumps" are small
files that share an indicator, so the cross-evidence correlation is exercised too.
"""

import base64
import json
import os
import stat
import sys

import pytest

from mihx01df import cli
from mihx01df.core.case import Case

if os.name == "nt":
    pytest.skip("fake vol script needs a POSIX shell", allow_module_level=True)

BEACON = "$c=New-Object Net.Sockets.TCPClient('10.9.9.151',4443);'BEACON FLAG-90001'"
ENC = base64.b64encode(BEACON.encode("utf-16-le")).decode()

PLUGIN_OUTPUT = {
    # ---- Windows workstation
    "windows.info": [{"Variable": "NtBuildLab", "Value": "26100.1.amd64fre"}],
    "windows.pslist": [{"PID": 4, "PPID": 0, "ImageFileName": "System", "__children": []},
                       {"PID": 5568, "PPID": 4120, "ImageFileName": "powershell.exe", "__children": []}],
    "windows.pstree": [],
    "windows.cmdline": [{"PID": 5568, "Process": "powershell.exe",
                         "Args": f"powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand {ENC}"},
                        {"PID": 900, "Process": "notepad.exe", "Args": "notepad.exe C:\\notes.txt"}],
    "windows.envars": [{"PID": 5568, "Variable": "PATH", "Value": "C:\\Windows"}],
    "windows.netscan": [{"PID": 5568, "Owner": "powershell.exe", "LocalAddr": "10.9.9.150", "LocalPort": 50112,
                         "ForeignAddr": "10.9.9.151", "ForeignPort": 4443, "State": "ESTABLISHED"},
                        {"PID": 700, "Owner": "svchost.exe", "LocalAddr": "0.0.0.0", "LocalPort": 135,
                         "ForeignAddr": "0.0.0.0", "ForeignPort": 0, "State": "LISTENING"}],
    "windows.malfind": [],
    # ---- Linux server
    "linux.pslist": [{"PID": 2, "PPID": 0, "COMM": "kthreadd", "__children": [
                         {"PID": 81, "PPID": 2, "COMM": "kworker/0:1", "__children": []}]},
                     {"PID": 1482, "PPID": 1, "COMM": "kworker/u8:7", "__children": []},
                     {"PID": 1500, "PPID": 1, "COMM": "ncat", "__children": []}],
    "linux.psaux": [{"PID": 81, "ARGS": "[kworker/0:1]"}, {"PID": 1482, "ARGS": "[kworker/u8:7]"},
                    {"PID": 1500, "ARGS": "ncat -lk 4443 -o /dev/shm/.beacon"}],
    "linux.bash": [{"PID": 1392, "CommandTime": "2025-11-20 10:00:01", "Command": "ls -la"},
                   {"PID": 1392, "CommandTime": "2025-11-20 10:00:09",
                    "Command": "curl -u svc_sync:Sup3rS3cret http://10.9.9.150:8080/status"}],
    "linux.envars": [{"PID": 1482, "KEY": "EXFIL_TOKEN", "VALUE": "FLAG-90002"},
                     {"PID": 1482, "KEY": "HOME", "VALUE": "/root"}],
    "linux.sockstat": [{"Pid": 1500, "Source Addr": "0.0.0.0", "Source Port": 4443, "Destination Addr": "0.0.0.0",
                        "Destination Port": 0, "State": "LISTEN"}],
    "linux.malfind": [],
}

FAKE_VOL = """#!{py}
import json, sys
out = json.load(open({data!r}))
plugin = sys.argv[-1]
if plugin not in out:
    sys.stderr.write("unknown plugin " + plugin)
    sys.exit(1)
print(json.dumps(out[plugin]))
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    data = tmp_path / "plugins.json"
    data.write_text(json.dumps(PLUGIN_OUTPUT))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    vol = bindir / "vol"
    vol.write_text(FAKE_VOL.format(py=sys.executable, data=str(data)))
    vol.chmod(vol.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    # two tiny "RAM dumps" that share the beacon flag (ASCII on one side, UTF-16LE on the other)
    ws = tmp_path / "workstation.raw"
    ws.write_bytes(os.urandom(4096) + "BEACON FLAG-90001".encode("utf-16-le") + os.urandom(4096))
    srv = tmp_path / "server.lime"
    srv.write_bytes(os.urandom(2048) + b"BEACON FLAG-90001 from 10.9.9.150\n" + os.urandom(2048))
    case = tmp_path / "case"
    return case, ws, srv


def mihx01(case, *args):
    cli.main(["-C", str(case), *args])


def test_two_machine_intrusion_end_to_end(env, capsys):
    case, ws, srv = env
    cli.main(["case", "new", str(case), "--name", "synthetic", "--investigator", "tester"])
    mihx01(case, "evidence", "add", str(ws), "--kind", "memory")
    mihx01(case, "evidence", "add", str(srv), "--kind", "memory")
    mihx01(case, "memory", "sweep", "EV-0001", "--os", "windows", "--port", "4443")
    mihx01(case, "memory", "sweep", "EV-0002", "--os", "linux", "--port", "4443")
    mihx01(case, "ioc", "search", "--indicator", "FLAG-90001")
    mihx01(case, "report")

    c = Case(case)
    titles = " || ".join(f["title"] + " :: " + (f["description"] or "") for f in c.findings())
    # Windows: hidden encoded PowerShell decoded to the beacon, and the 4443 connection
    assert "BEACON FLAG-90001" in titles and "hidden" in titles.lower()
    assert "10.9.9.151:4443" in titles
    assert "135" not in " ".join(f["title"] for f in c.findings() if "svchost" in f["title"])  # benign listener ignored
    # Linux: fake kernel worker (PID 1482, parent is not kthreadd), not the real one (PID 81)
    assert "1482" in titles and "PID 81" not in titles
    assert "EXFIL_TOKEN=FLAG-90002" in titles and "HOME=" not in titles
    assert "svc_sync:Sup3rS3cret" in titles and "ls -la" not in titles
    assert ":4443" in titles  # the listener
    # The same flag in both dumps links the machines
    shared = [f for f in c.findings() if f["origin"] == "ioc"]
    assert shared and shared[0]["independent_sources"] == 2
    # Raw plugin output was kept, every tool run is logged with an output hash, custody holds
    assert (case / "exports" / "memory-EV-0001.json").exists()
    assert all(r["stdout_sha256"] for r in c.db.execute("SELECT stdout_sha256 FROM commands"))
    assert not c.verify_custody()
    assert all(c.verify_evidence(e.id)[0] for e in c.evidence())
    reports = list((case / "reports").glob("report-*.html"))
    assert reports and "FLAG-90001" in reports[0].read_text(encoding="utf-8")
    # Re-running the sweep adds no duplicate findings
    n = len(c.findings())
    c.close()
    mihx01(case, "memory", "sweep", "EV-0001", "--os", "windows", "--port", "4443")
    with Case(case) as c2:
        assert len(c2.findings()) == n
