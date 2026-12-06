import json
from datetime import datetime, timezone

import pytest

from mihx01df.core.case import Case, CaseError, suggest_confidence
from mihx01df.core.hashing import hash_file, parse_expected
from mihx01df.core.timeutil import filetime_to_utc, iso, parse_ts


# ------------------------------------------------------------------ time
def test_ez_tools_seven_digit_fraction_is_utc():
    dt = parse_ts("2025-11-01 11:06:22.3915799")
    assert iso(dt) == "2025-11-01T11:06:22.391579+00:00"


def test_naive_local_time_converted_with_zone():
    # setupapi.dev.log prints PC local time; Brussels in November is CET (UTC+1)
    dt = parse_ts("2025/11/18 14:32:44.512", "Europe/Brussels")
    assert iso(dt) == "2025-11-18T13:32:44.512000+00:00"


def test_explicit_offset_wins_over_source_zone():
    dt = parse_ts("2025-11-18T14:32:44+01:00", "UTC")
    assert dt == datetime(2025, 11, 18, 13, 32, 44, tzinfo=timezone.utc)


def test_fixed_offset_zone_and_placeholders():
    assert iso(parse_ts("2025-01-01 00:00:00", "+02:00")) == "2024-12-31T22:00:00.000000+00:00"
    assert parse_ts("") is None and parse_ts("-") is None and parse_ts("garbage") is None


def test_us_style_recycle_bin_date():
    assert iso(parse_ts("10/8/2025 12:17")) == "2025-10-08T12:17:00.000000+00:00"


def test_naive_render_is_refused():
    with pytest.raises(ValueError):
        iso(datetime(2025, 1, 1))


def test_filetime():
    assert filetime_to_utc(116444736000000000) == datetime(1970, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------- hashing
def test_hash_file_known_values(tmp_path):
    f = tmp_path / "e.bin"
    f.write_bytes(b"abc")
    r = hash_file(f)
    assert r.digests["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert r.digests["sha256"].startswith("ba7816bf")
    assert r.size == 3


def test_parse_expected_guesses_by_length():
    assert parse_expected("0123456789ABCDEF0123456789ABCDEF") == ("md5", "0123456789abcdef0123456789abcdef")
    assert parse_expected("sha1:ABCD")[0] == "sha1"
    with pytest.raises(ValueError):
        parse_expected("abc")


# ------------------------------------------------------------------ case
@pytest.fixture
def case(tmp_path):
    c = Case.create(tmp_path / "case", "Test", "MIHx01")
    yield c
    c.close()


def test_evidence_intake_and_verify(case, tmp_path):
    f = tmp_path / "usb.dd"
    f.write_bytes(b"\x00" * 4096)
    ev, _ = case.add_evidence(f, "disk", expected=["md5:620f0b67a91f7f74151bc5be745b7110"])
    assert ev.id == "EV-0001"
    ok, diff = case.verify_evidence(ev.id)
    assert ok and not diff
    f.write_bytes(b"\x01" * 4096)  # evidence altered after intake
    ok, diff = case.verify_evidence(ev.id)
    assert not ok and "sha256" in diff


def test_expected_hash_mismatch_refuses_intake(case, tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"data")
    with pytest.raises(CaseError, match="mismatch"):
        case.add_evidence(f, "file", expected=["md5:" + "0" * 32])
    assert case.evidence() == []


def test_working_copy_proven_identical(case, tmp_path):
    f = tmp_path / "img.raw"
    f.write_bytes(b"evidence")
    out = tmp_path / "work"
    out.mkdir()
    ev, _ = case.add_evidence(f, "disk", copy_to=out)
    assert case.hashes(ev.id, "copy") == case.hashes(ev.id, "original")


def test_duplicate_evidence_rejected(case, tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"1")
    case.add_evidence(f, "file")
    with pytest.raises(CaseError, match="already"):
        case.add_evidence(f, "file")


def test_custody_chain_detects_tampering(case, tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"1")
    case.add_evidence(f, "file")
    assert case.verify_custody() == []
    case.db.execute("UPDATE custody SET detail = ? WHERE seq = 2", (json.dumps({"path": "forged"}),))
    case.db.commit()
    problems = case.verify_custody()
    assert any("altered" in p for p in problems)


def test_custody_deletion_detected(case):
    case.log("note", detail={"x": 1})
    case.db.execute("DELETE FROM custody WHERE seq = 1")
    case.db.commit()
    assert case.verify_custody()


def test_findings_count_independent_sources(case):
    fid = case.add_finding("RDP to SERVER01", "high", "high", links=[
        {"kind": "event", "ref": 1, "source": "Security.evtx"},
        {"kind": "event", "ref": 2, "source": "Security.evtx"},
        {"kind": "artifact", "ref": "TSC key", "source": "NTUSER.DAT"},
    ])
    f = case.findings()[0]
    assert f["id"] == fid == "F-001" and f["independent_sources"] == 2
    assert suggest_confidence(2) == "medium" and suggest_confidence(4) == "high"
    with pytest.raises(CaseError):
        case.add_finding("x", "huge", "high")
