"""The Case Explorer is built only from the case database: every number, node and step traces to a row."""

import json
import re

import pytest
import typer

from mihx01df import cli
from mihx01df.core.case import Case
from mihx01df.modules import explorer, graph


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "case"
    Case.create(root, "Explorer test", "tester", "Two logons and a deleted tool").close()
    log = tmp_path / "auth.log"
    log.write_text("synthetic auth log\n")
    tool = tmp_path / "tool.bin"
    tool.write_bytes(b"MZ" + b"\0" * 64)
    with Case(root) as c:
        ev1, _ = c.add_evidence(log, "logs", work_copy=True)
        ev2, _ = c.add_evidence(tool, "file", work_copy=True)
        c.add_events([
            {"ts_utc": "2026-03-14T02:10:00Z", "artifact": "linux-auth", "action": "ssh failed", "subject": "root"},
            {"ts_utc": "2026-03-14T02:12:00Z", "artifact": "linux-auth", "action": "ssh accepted", "subject": "root"},
            {"ts_utc": "2026-03-14T09:20:00Z", "artifact": "prefetch", "action": "executed", "subject": "TOOL.EXE"},
            {"ts_utc": "2023-01-05T08:00:00Z", "artifact": "mft", "action": "created", "subject": "old.docx"},
        ], "test", ev1.id)
        ids = [r["id"] for r in c.db.execute("SELECT id FROM events ORDER BY ts_utc")]
        c.add_finding("Brute force then login", "high", "medium", "two events",
                      [{"kind": "event", "ref": ids[1], "source": "linux-auth"},
                       {"kind": "event", "ref": ids[2], "source": "linux-auth"}], origin="rule:test")
        c.add_finding("Tool executed", "critical", "low",
                      links=[{"kind": "event", "ref": ids[3], "source": "prefetch"},
                             {"kind": "evidence", "ref": ev2.id, "source": "hash"}], origin="windows:test")
        c.add_finding("Hidden data in a file", "medium", "low",
                      links=[{"kind": "evidence", "ref": ev2.id, "source": "auto:Hidden data"}], origin="auto")
        c.add_limitation("No memory image")
    return root


def page_data(html: str) -> dict:
    m = re.search(r"const D = (\{.*?\});\nconst START_VIEW", html, re.S)
    assert m, "embedded case data not found"
    return json.loads(m.group(1).replace("<\\/", "</"))


def test_collect_is_the_case_database(case):
    with Case(case) as c:
        d = explorer.collect(c)
        assert {e["id"] for e in d["evidence"]} == {e.id for e in c.evidence()}
        assert d["events_total"] == len(d["events"]) == 4
        assert {f["id"] for f in d["findings"]} == {f["id"] for f in c.findings()}
        assert d["severity"] == {"high": 1, "critical": 1, "medium": 1}
        assert d["custody"]["intact"] and len(d["custody"]["entries"]) == c.db.execute("SELECT COUNT(*) FROM custody").fetchone()[0]
        assert all(e["link_ok"] and e["content_ok"] for e in d["custody"]["entries"])
    by = {f["title"]: f for f in d["findings"]}
    # the investigation path places a finding at the time of the events that support it
    assert by["Brute force then login"]["first"].startswith("2026-03-14T02:10:00")
    assert by["Brute force then login"]["last"].startswith("2026-03-14T02:12:00")
    assert by["Tool executed"]["first"].startswith("2026-03-14T09:20:00")
    assert by["Hidden data in a file"]["first"] is None  # no timed event: listed apart, never given a made-up time
    ev = d["evidence"][0]
    assert ev["copy"] and ev["hashes"]["sha256"] == ev["copy_hashes"]["sha256"]  # works on a verified copy


def test_graph_links_findings_to_the_events_they_cite(case):
    with Case(case) as c:
        g = graph.build(c)
    kinds = {n["id"]: n["kind"] for n in g["nodes"]}
    events = [n for n in g["nodes"] if n["kind"] == "event"]
    assert len(events) == 3 and all(n["ts"] for n in events)  # only cited events, each with its real time
    assert any(kinds.get(e["source"]) == "finding" and kinds.get(e["target"]) == "event" for e in g["edges"])
    assert any(kinds.get(e["source"]) == "event" and kinds.get(e["target"]) == "evidence" and e["label"] == "recorded in"
               for e in g["edges"])


def test_explore_command_writes_one_offline_page(case):
    cli.main(["-C", str(case), "explore", "--view", "timeline"])
    html = (case / "reports" / "explorer.html").read_text(encoding="utf-8")
    assert 'const START_VIEW = "timeline"' in html
    assert "http://" not in html and "https://" not in html  # nothing loaded from the network
    assert "default-src 'none'" in html
    d = page_data(html)
    assert d["case"]["name"] == "Explorer test" and len(d["findings"]) == 3
    for view in explorer.VIEWS:
        assert f'id="v-{view}"' in html
    with pytest.raises(typer.BadParameter):
        cli.main(["-C", str(case), "explore", "--view", "nonsense"])


def test_case_text_cannot_break_out_of_the_page(case):
    with Case(case) as c:
        c.add_finding("</script><script>alert(1)</script>", "low", "low")
    out = None
    with Case(case) as c:
        out = explorer.write(c)
    html = out.read_text(encoding="utf-8")
    assert "</script><script>alert(1)" not in html
    assert any(f["title"].startswith("</script>") for f in page_data(html)["findings"])


def test_a_broken_custody_chain_is_shown_broken(case):
    with Case(case) as c:
        c.db.execute("UPDATE custody SET actor = 'mallory' WHERE seq = 2")
        c.db.commit()
        d = explorer.collect(c)
    assert not d["custody"]["intact"]
    bad = [e for e in d["custody"]["entries"] if not e["content_ok"]]
    assert [e["seq"] for e in bad] == [2]


def test_empty_case_still_builds(tmp_path):
    root = tmp_path / "empty"
    Case.create(root, "Empty", "tester").close()
    with Case(root) as c:
        out = explorer.write(c)
    d = page_data(out.read_text(encoding="utf-8"))
    assert d["evidence"] == [] and d["findings"] == [] and d["custody"]["intact"]
