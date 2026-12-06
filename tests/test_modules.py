import base64
import json
import sqlite3

import pytest

from mihx01df.core.case import Case
from mihx01df.modules import browser, hashsets, ioc, logs, memory, rules, usb, windows


@pytest.fixture
def case(tmp_path):
    c = Case.create(tmp_path / "case", "T", "MIHx01")
    yield c
    c.close()


# ------------------------------------------------------------- windows
def payload(**kv):
    return json.dumps({"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in kv.items()]}})


EVTX_HEADER = "RecordNumber,EventRecordId,TimeCreated,EventId,Channel,UserName,RemoteHost,MapDescription,PayloadData1,PayloadData2,PayloadData3,SourceFile,Payload\n"


def evtx_row(rec, ts, eid, user, pl):
    return f'{rec},{rec},{ts},{eid},Security,{user},,,,,,Security.evtx,"{pl.replace(chr(34), chr(34) * 2)}"\n'


def test_account_created_then_admin_and_remote_creds(tmp_path):
    f = tmp_path / "sec.csv"
    f.write_text(EVTX_HEADER
                 + evtx_row(1, "2025-11-01 11:06:22.3915799", 4720, "PC\\alice",
                            payload(TargetUserName="evil", TargetSid="S-1-5-21-1-1003", SubjectUserName="alice", SubjectDomainName="PC"))
                 + evtx_row(2, "2025-11-01 11:06:22.5901040", 4732, "PC\\alice",
                            payload(TargetUserName="Administrators", TargetSid="S-1-5-32-544", MemberSid="S-1-5-21-1-1003",
                                    SubjectUserName="alice", SubjectDomainName="PC"))
                 + evtx_row(3, "2025-11-01 11:20:20.0", 4648, "PC\\evil",
                            payload(SubjectUserName="evil", SubjectDomainName="PC", TargetUserName="admin", TargetServerName="FILESRV"))
                 + evtx_row(4, "2025-11-01 11:21:00.0", 4648, "PC$",
                            payload(SubjectUserName="PC$", TargetServerName="localhost")),
                 encoding="utf-8-sig")
    ing = windows.ingest_csv(f)
    assert ing.kind == "evtx" and len(ing.events) == 4
    rules_hit = {d.rule: d for d in windows.detect([ing])}
    assert "evil" in rules_hit["account-created-then-admin"].title
    assert "FILESRV" in rules_hit["explicit-creds-remote"].title


def test_system_account_creation_is_not_flagged(tmp_path):
    f = tmp_path / "sec.csv"
    f.write_text(EVTX_HEADER
                 + evtx_row(1, "2025-09-09 13:54:42.3", 4720, "WORKGROUP\\PC$",
                            payload(TargetUserName="defaultuser0", SubjectUserName="PC$", SubjectDomainName="WORKGROUP"))
                 + evtx_row(2, "2025-09-09 13:54:42.4", 4732, "WORKGROUP\\PC$",
                            payload(TargetSid="S-1-5-32-544", SubjectUserName="PC$")), encoding="utf-8")
    assert not [d for d in windows.detect([windows.ingest_csv(f)]) if d.rule == "account-created-then-admin"]


def test_tool_triangulation_across_artifacts(tmp_path):
    pf = tmp_path / "pf.csv"
    pf.write_text("RunTime,ExecutableName,SourceFilename\n2025-11-01 11:16:25,\\VOLUME{x}\\TOOLS\\NMAP.EXE,NMAP.EXE-1.pf\n")
    am = tmp_path / "am.csv"
    am.write_text("ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,FullPath\nUnassociated,1,2025-11-01 11:16:24,abc,c:\\tools\\nmap.exe\n")
    d = [x for x in windows.detect([windows.ingest_csv(pf), windows.ingest_csv(am)]) if x.rule == "dual-use-tool"]
    assert d and d[0].sources == {"prefetch", "amcache"} and d[0].severity == "high"


def test_unknown_csv_rejected(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text("a,b\n1,2\n")
    with pytest.raises(ValueError):
        windows.ingest_csv(f)


# ------------------------------------------------------------------ usb
SETUPAPI = """>>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00\\ABC123DEF&0]
>>>  Section start 2025/11/18 14:32:45.083
     ump: something
<<<  Section end 2025/11/18 14:32:46.000
"""


def test_setupapi_first_install_in_local_time():
    d = usb.parse_setupapi(SETUPAPI, "Europe/Brussels")
    dev = d["ABC123DEF"]
    assert dev.vendor == "Kingston" and dev.first_install_utc == "2025-11-18T13:32:45.083000+00:00"


def test_serial_search_ascii_and_utf16(tmp_path):
    f = tmp_path / "hive"
    f.write_bytes(b"xxABC123DEFxx" + "abc123def".encode("utf-16-le"))
    assert usb.search_files([str(f)], "ABC123DEF") == {str(f): 2}


# ----------------------------------------------------------------- logs
def test_auth_log_parsing_and_year_rollover(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(
        "Dec 31 23:59:58 srv sshd[11]: Failed password for root from 10.0.0.9 port 4242 ssh2\n"
        "Jan  1 00:00:05 srv sshd[11]: Accepted password for root from 10.0.0.9 port 4243 ssh2\n"
        "Jan  1 00:01:00 srv sudo:    bob : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash\n"
        "Jan  1 00:02:00 srv useradd[99]: new user: name=backdoor, UID=1001, GID=1001\n"
        "2025-01-01T00:03:00.5+01:00 srv sshd[12]: Invalid user test from 10.0.0.8 port 1\n")
    ev = logs.parse(f, year=2024, tz="UTC")
    assert [e["action"] for e in ev] == ["ssh failed", "ssh accepted", "sudo", "user added", "ssh invalid user"]
    assert ev[0]["ts_utc"].startswith("2024-12-31") and ev[1]["ts_utc"].startswith("2025-01-01")
    assert ev[3]["subject"] == "backdoor" and ev[4]["ts_utc"] == "2024-12-31T23:03:00.500000+00:00"


# -------------------------------------------------------------- browser
def test_chrome_history_visits_and_downloads(tmp_path):
    db = tmp_path / "History"
    con = sqlite3.connect(db)
    con.executescript("""
      CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
      CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
      CREATE TABLE downloads(id INTEGER PRIMARY KEY, start_time INTEGER, target_path TEXT, total_bytes INTEGER, tab_url TEXT);
      INSERT INTO urls VALUES (1, 'https://example.com/x', 'X');
      INSERT INTO visits VALUES (1, 1, 13406428800000000, 1);
      INSERT INTO downloads VALUES (1, 13406428800000000, 'C:\\Users\\a\\Downloads\\tool.exe', 99, 'https://example.com/x');
    """)
    con.commit(); con.close()
    ev = browser.parse(db)
    acts = sorted(e["action"] for e in ev)
    assert acts == ["downloaded", "visit (typed)"]
    assert ev[0]["ts_utc"] == "2025-11-01T00:00:00.000000+00:00"


def test_firefox_places(tmp_path):
    db = tmp_path / "places.sqlite"
    con = sqlite3.connect(db)
    con.executescript("""
      CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
      CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
      INSERT INTO moz_places VALUES (1, 'https://example.org', 'Ex');
      INSERT INTO moz_historyvisits VALUES (1, 1, 1761995000000000, 2);
    """)
    con.commit(); con.close()
    ev = browser.parse(db)
    assert ev[0]["artifact"] == "browser:firefox" and ev[0]["action"] == "visit (typed)"


# ---------------------------------------------------------------- rules
def test_sequence_rule_with_same_field(case, tmp_path):
    case.add_events([
        {"ts_utc": "2025-01-01T00:00:00+00:00", "artifact": "linux-auth", "action": "ssh failed", "subject": "root", "detail": "from 1.2.3.4"},
        {"ts_utc": "2025-01-01T00:01:00+00:00", "artifact": "linux-auth", "action": "ssh accepted", "subject": "root", "detail": "from 1.2.3.4"},
        {"ts_utc": "2025-01-01T00:01:30+00:00", "artifact": "linux-auth", "action": "ssh accepted", "subject": "bob", "detail": "from 9.9.9.9"},
    ], "test")
    rf = tmp_path / "r.json"
    rf.write_text(json.dumps([{"id": "b", "title": "brute then accept", "severity": "high",
                               "match": {"action": "ssh failed"},
                               "then": {"match": {"action": "ssh accepted"}, "within_seconds": 600},
                               "same": ["detail"]}]))
    res = rules.evaluate(case, rules.load_rules(rf))
    assert res[0]["count"] == 1 and case.findings()[0]["origin"] == "rule:b"


def test_default_ssh_rule_matches_real_log_lines(case, tmp_path):
    """Failed and accepted lines come from different source ports; the rule compares the address."""
    log = tmp_path / "auth.log"
    log.write_text("Mar 14 02:10:01 srv sshd[1]: Failed password for root from 203.0.113.50 port 40001 ssh2\n"
                   "Mar 14 02:10:09 srv sshd[2]: Accepted password for root from 203.0.113.50 port 40002 ssh2\n"
                   "Mar 14 02:10:20 srv sshd[3]: Accepted password for bob from 198.51.100.7 port 5000 ssh2\n")
    case.add_events(logs.parse(log, year=2026, tz="UTC"), "auth.log")
    from pathlib import Path
    import mihx01df
    res = rules.evaluate(case, rules.load_rules(Path(mihx01df.__file__).parent / "rules" / "default.json"), record=False)
    ssh = [r for r in res if r["rule"] == "ssh-brute-then-accept"]
    assert ssh and ssh[0]["count"] == 1 and "203.0.113.50" in ssh[0]["examples"][0][1]["detail"]


def test_bad_rule_field_rejected(tmp_path):
    rf = tmp_path / "r.json"
    rf.write_text(json.dumps([{"id": "x", "title": "x", "match": {"nope": "a"}}]))
    with pytest.raises(ValueError):
        rules.load_rules(rf)


def test_default_rules_load():
    from pathlib import Path
    import mihx01df
    assert len(rules.load_rules(Path(mihx01df.__file__).parent / "rules" / "default.json")) >= 5


# ------------------------------------------------------------------ ioc
def test_ioc_literal_utf16_regex_and_chunk_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(ioc, "CHUNK", 64)
    monkeypatch.setattr(ioc, "OVERLAP", 32)
    a = tmp_path / "ws.raw"
    a.write_bytes(b"A" * 60 + b"FLAG-31337" + b"B" * 100 + "FLAG-31337".encode("utf-16-le"))
    b = tmp_path / "srv.lime"
    b.write_bytes(b"xx BEACON FLAG-31337 from 192.0.2.150 xx")
    hits_a = ioc.search_file(a, [("FLAG-31337", "literal")])
    assert sorted(h.encoding for h in hits_a) == ["ascii", "utf-16le"]
    assert len({h.offset for h in hits_a}) == 2  # boundary match not double counted
    hits_b = ioc.search_file(b, [("FLAG-31337", "literal"), ("ipv4", "regex")])
    assert any(h.match == "192.0.2.150" for h in hits_b)
    shared = ioc.correlate({"EV-1": hits_a, "EV-2": hits_b})
    assert "flag-31337" in shared and set(shared["flag-31337"]) == {"EV-1", "EV-2"}


# --------------------------------------------------------------- hashsets
def test_hashsets_bad_good_and_events(tmp_path):
    bad = tmp_path / "bad.txt"
    good = tmp_path / "good.csv"
    d = tmp_path / "files"
    d.mkdir()
    (d / "evil.bin").write_bytes(b"abc")
    (d / "ok.bin").write_bytes(b"hello")
    bad.write_text("# bad\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  evil-tool\n")
    good.write_text('"SHA-1","MD5","FileName"\n"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","5d41402abc4b2a76b9719d911017c592","hello.txt"\n')
    r = hashsets.scan(d, [hashsets.load(bad)], [hashsets.load(good)])
    assert r["known_good"] == 1 and r["known_bad"][0]["label"] == "evil-tool"
    ev = [{"id": 1, "subject": "c:\\x.exe", "detail": "sha1 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}]
    assert hashsets.match_events(ev, [hashsets.load(bad)])[0]["event"] == 1


# ---------------------------------------------------------------- memory
def test_vol_json_flatten_and_kthread_masquerade():
    pslist = memory.rows(json.dumps([
        {"PID": 2, "PPID": 0, "COMM": "kthreadd", "__children": [{"PID": 80, "PPID": 2, "COMM": "kworker/u8:1", "__children": []}]},
        {"PID": 1482, "PPID": 1, "COMM": "sleep", "__children": []}]))
    psaux = [{"PID": 1482, "ARGS": "[kworker/u8:9]"}, {"PID": 80, "ARGS": "[kworker/u8:1]"}]
    f = memory.masquerading_kernel_threads(pslist, psaux)
    assert [x.pid for x in f] == [1482] and f[0].severity == "critical"


def test_encoded_hidden_powershell_decoded():
    enc = base64.b64encode("Write-Output BEACON".encode("utf-16-le")).decode()
    f = memory.suspicious_powershell([{"PID": 5568, "Args": f"powershell.exe -w hidden -enc {enc}"}])
    assert f and "BEACON" in f[0].detail and "hidden" in f[0].title


def test_env_secrets_and_history_creds():
    env = memory.env_secrets([{"PID": 9, "Variable": "EXFIL_TOKEN", "Value": "FLAG-55871"},
                              {"PID": 9, "Variable": "PATH", "Value": "/bin"}])
    assert env and "EXFIL_TOKEN=FLAG-55871" in env[0].detail and "PATH" not in env[0].detail
    hist = memory.credential_history([{"PID": 1392, "Command": "mysql -u svc_sync -pS3cret db"}])
    assert hist


# ------------------------------------------------------------ idempotency
def test_rerunning_an_analysis_adds_nothing(case):
    ev = [{"ts_utc": "2025-01-01T00:00:00+00:00", "artifact": "x", "action": "a", "subject": None, "detail": "d"}]
    assert case.add_events(ev, "src") == 1
    assert case.add_events(ev, "src") == 0
    assert case.add_events(ev, "other-src") == 1  # same content from another source is independent
    f1 = case.add_finding("auto", "high", "high", origin="disk")
    assert case.add_finding("auto", "high", "high", origin="disk") == f1
    assert case.add_finding("auto", "high", "high") != f1  # analyst findings are never merged
    assert not case.verify_custody()


# --------------------------------------------------------------- exports
def test_timeline_exports_timesketch_and_l2t(case):
    import csv as _csv
    from mihx01df import timeline
    case.add_events([{"ts_utc": "2025-11-01T11:06:22.391579+00:00", "artifact": "mft", "action": "M...",
                      "subject": "C:/x.exe", "detail": "size 9"}], "MFT.csv")
    ts = list(_csv.DictReader(timeline.export(case, "timesketch").open(encoding="utf-8")))
    assert ts[0]["datetime"].startswith("2025-11-01T11:06:22") and ts[0]["timestamp_desc"] == "M..."
    l2t = list(_csv.DictReader(timeline.export(case, "l2t").open(encoding="utf-8")))
    assert (l2t[0]["date"], l2t[0]["time"], l2t[0]["MACB"], l2t[0]["timezone"]) == ("11/01/2025", "11:06:22", "M...", "UTC")


def test_sequence_rule_window_is_respected(case, tmp_path):
    case.add_events([
        {"ts_utc": "2025-01-01T00:00:00+00:00", "artifact": "a", "action": "first", "subject": "u", "detail": ""},
        {"ts_utc": "2025-01-01T00:20:00+00:00", "artifact": "a", "action": "second", "subject": "u", "detail": ""},
        {"ts_utc": "2025-01-01T01:00:00+00:00", "artifact": "a", "action": "first", "subject": "u", "detail": "x"},
        {"ts_utc": "2025-01-01T01:00:30+00:00", "artifact": "a", "action": "second", "subject": "u", "detail": "y"},
    ], "t")
    rf = tmp_path / "r.json"
    rf.write_text(json.dumps([{"id": "w", "title": "w", "match": {"action": "^first$"},
                               "then": {"match": {"action": "^second$"}, "within_seconds": 60}}]))
    assert rules.evaluate(case, rules.load_rules(rf), record=False)[0]["count"] == 1
