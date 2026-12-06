import struct
import zlib

from mihx01df.modules.hidden import analyze_bytes, end_of_jpeg, end_of_png, entropy


def png():
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b"")


def jpeg(body=b"\x12\x34\xff\x00\x56"):
    sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", 4) + b"JF" + sos + body + b"\xff\xd9"


def test_clean_png_has_no_trailing_data():
    r = analyze_bytes(png())
    assert r.type == "png" and r.logical_end == len(png()) and not r.suspicious


def test_rar_appended_to_pdf_is_found():
    # a PDF carrying a RAR v5 after %%EOF
    pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
    rar = b"Rar!\x1a\x07\x01\x00" + b"\x99" * 100
    r = analyze_bytes(pdf + rar)
    assert r.trailing_type == "rar" and r.trailing_bytes == len(rar)
    assert any(e["type"] == "rar" and e["where"] == "after the logical end" for e in r.embedded)


def test_jpeg_end_skips_stuffed_ff00_and_finds_real_eoi():
    j = jpeg()
    assert end_of_jpeg(j) == len(j)
    r = analyze_bytes(j + b"\xff\xd8\xff\xe0hidden-second-jpeg\xff\xd9")
    assert r.trailing_type == "jpeg" and r.stego_carrier


def test_zero_padding_is_not_suspicious():
    r = analyze_bytes(png() + b"\x00" * 64)
    assert not r.suspicious


def test_entropy_bounds():
    assert entropy(b"\x00" * 100) == 0.0
    assert 7.9 < entropy(bytes(range(256)) * 4) <= 8.0
    assert end_of_png(b"not a png") is None
