"""The practice kit: deterministic, safe, and every planted artefact is found by its module."""

import pytest

from mihx01df import samples
from mihx01df.cli import main
from mihx01df.core.case import Case
from mihx01df.modules import hidden
from mihx01df.modules import partitions as pt


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    root = tmp_path_factory.mktemp("practice")
    case_dir = samples.practice_case(root)
    return root, case_dir


def test_kit_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    samples.build(a)
    samples.build(b)
    assert (a / "disk/usb-stick.dd").read_bytes() == (b / "disk/usb-stick.dd").read_bytes()
    assert (a / "memory/km-ws042.mem").read_bytes() == (b / "memory/km-ws042.mem").read_bytes()


def test_refuses_to_overwrite_without_force(kit):
    root, _ = kit
    with pytest.raises(FileExistsError):
        samples.build(root)


def test_usb_image_has_two_partitions_and_a_hidden_volume(kit):
    root, _ = kit
    with open(root / "disk/usb-stick.dd", "rb") as fh:
        size = fh.seek(0, 2)
        layout = pt.parse_layout(fh, size, 512)
        assert layout.scheme == "mbr" and len(layout.partitions) == 2
        hits = pt.scan_gaps_for_volumes(fh, pt.find_gaps(layout), 512)
    assert [(h.sector, h.fs, h.kind) for h in hits] == [(6144, "FAT12", "volume")]


def test_hidden_scan_flags_exactly_the_two_carriers(kit):
    root, _ = kit
    flagged = {p.name for p in (root / "files").iterdir() if hidden.analyze_bytes(p.read_bytes(), str(p)).suspicious}
    assert flagged == {"hull-render.png", "invoice-0314.pdf"}


def test_cli_pipeline_over_the_kit_finds_the_planted_story(kit, monkeypatch, capsys):
    root, case_dir = kit
    for argv in (["windows", "ingest", str(root / "windows")],
                 ["logs", "ingest", str(root / "linux/auth.log"), "--year", "2026"],
                 ["browser", "ingest", str(root / "browser/chrome/History"), str(root / "browser/firefox/places.sqlite")],
                 ["ioc", "search", "--indicator-file", str(root / "hunting/indicators.txt")],
                 ["rules", "run"], ["rules", "run", str(root / "hunting/custom-rules.json")]):
        main(["-C", str(case_dir), *argv])
    with Case(case_dir) as c:
        titles = " | ".join(f["title"] for f in c.findings())
        assert not c.verify_custody()
    for needle in ("svc-backup", "Security log cleared", "rclone", "timestomp", "203.0.113.50", "SSH failures",
                   "Exfiltration tool ran", "New Linux user added to the sudo group"):
        assert needle in titles, needle
