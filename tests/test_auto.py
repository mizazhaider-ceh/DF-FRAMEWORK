"""Auto-analyse and the findings graph, on the synthetic practice kit."""

from pathlib import Path

import pytest

from mihx01df import cli, samples
from mihx01df.core.case import Case
from mihx01df.modules import auto, graph


@pytest.fixture(scope="module")
def kit(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("kit")
    samples.build(root, force=True)
    return root


def run(path: Path, tmp: Path) -> auto.Artifact:
    return auto.examine(path, tmp / path.name, log=lambda _m: None)


def found(art: auto.Artifact) -> dict[str, list[auto.Check]]:
    out: dict[str, list[auto.Check]] = {}
    for _a, c in art.found():
        out.setdefault(c.name, []).append(c)
    return out


def text_of(checks) -> str:
    return " ".join(" ".join(c.details) + " " + c.summary for c in checks)


def test_gif_comment_and_appended_zip(kit, tmp_path):
    art = run(kit / "auto" / "party.gif", tmp_path)
    f = found(art)
    assert "GIF comments" in f and "Hidden data" in f
    assert samples.FLAG in text_of(f["Strings"])  # the base64 in the comment is decoded
    names = [a.name for a in art.walk()]
    assert "meeting.txt" in names  # appended zip carved, unpacked, examined
    assert "Embedded files" not in f  # the appended zip is reported once, not twice


def test_png_lsb_message(kit, tmp_path):
    f = found(run(kit / "auto" / "sunset.png", tmp_path))
    assert "Stego (LSB)" in f and samples.FLAG in text_of(f["Stego (LSB)"])


def test_clean_png_has_no_lsb_false_positive(kit, tmp_path):
    f = found(run(kit / "files" / "logo.png", tmp_path))
    assert "Stego (LSB)" not in f and "Hidden data" not in f


def test_phishing_email(kit, tmp_path):
    art = run(kit / "auto" / "phish.eml", tmp_path)
    f = found(art)
    assert "Reply-To mismatch" in f and "Attachments" in f
    assert "DownloadString" in text_of(f["Script behaviour"])  # encoded PowerShell decoded from the zipped attachment
    assert art.type == "e-mail message"


def test_gzipped_reverse_shell(kit, tmp_path):
    f = found(run(kit / "auto" / "backup.sh.gz", tmp_path))
    assert f["Script behaviour"][0].severity == "critical"


def test_xor_hidden_zip(kit, tmp_path):
    art = run(kit / "auto" / "cache.dat", tmp_path)
    f = found(art)
    assert "XOR encoding" in f and "0x5a" in f["XOR encoding"][0].summary
    assert "keys.txt" in [a.name for a in art.walk()]


def test_pcap_and_base64(kit, tmp_path):
    f = found(run(kit / "auto" / "traffic.pcap", tmp_path))
    assert "update-check.example" in text_of(f["Network capture"])
    f = found(run(kit / "auto" / "notes.b64", tmp_path))
    assert "Encoding" in f


def test_routes_disk_and_logs(kit, tmp_path):
    disk = run(kit / "disk" / "usb-stick.dd", tmp_path)
    assert disk.route == "disk" and not disk.children
    log = run(kit / "linux" / "auth.log", tmp_path)
    assert log.route == "logs"
    assert samples.ATTACKER_IP in found(log)["Linux log"][0].summary


def test_auto_in_a_case_saves_routes_and_graphs(kit, tmp_path):
    case = tmp_path / "case"
    Case.create(case, "Auto", "Tester").close()
    cli.main(["-C", str(case), "auto", str(kit / "linux" / "auth.log"), str(kit / "auto" / "party.gif")])
    with Case(case) as c:
        kinds = {e.label: e.kind for e in c.evidence()}
        assert kinds == {"auth.log": "logs", "party.gif": "file"}
        assert c.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] >= 10  # log routed into the timeline
        titles = [f["title"] for f in c.findings()]
        assert any("Hidden data" in t for t in titles) and any(f["origin"].startswith("rule") for f in c.findings())
        assert not c.verify_custody()
        g = graph.build(c)
    ids = {n["id"] for n in g["nodes"]}
    assert {"EV-0001", "EV-0002"} <= ids and any(n["kind"] == "finding" for n in g["nodes"])
    assert g["edges"]
    cli.main(["-C", str(case), "graph"])
    html = (case / "reports" / "findings-graph.html").read_text(encoding="utf-8")
    assert "findings graph" in html and "EV-0002" in html


def test_auto_no_save_records_nothing(kit, tmp_path):
    case = tmp_path / "case"
    Case.create(case, "Auto", "Tester").close()
    cli.main(["-C", str(case), "auto", str(kit / "auto" / "sunset.png"), "--no-save"])
    with Case(case) as c:
        assert not c.evidence() and not c.findings()
    assert (case / "exports" / "auto" / "sunset.png" / "auto-report.json").exists()
