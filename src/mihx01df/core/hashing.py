"""Single-pass multi-algorithm hashing of evidence files."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

DEFAULT_ALGOS = ("md5", "sha1", "sha256")
CHUNK = 8 * 1024 * 1024


@dataclass(frozen=True)
class HashResult:
    path: str
    size: int
    digests: dict[str, str]

    def matches(self, algo: str, expected: str) -> bool:
        return self.digests.get(algo.lower(), "").lower() == expected.strip().lower()


def hash_file(
    path: str | Path,
    algos: Iterable[str] = DEFAULT_ALGOS,
    progress: Callable[[int, int], None] | None = None,
) -> HashResult:
    """Read the file once and feed every hash. Opens read-only; never writes."""
    p = Path(path)
    hashers = {a.lower(): hashlib.new(a.lower()) for a in algos}
    total = p.stat().st_size
    done = 0
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    return HashResult(str(p), done, {a: h.hexdigest() for a, h in hashers.items()})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_expected(spec: str) -> tuple[str, str]:
    """'sha256:abcd...' or a bare digest (algorithm guessed from length)."""
    if ":" in spec:
        algo, value = spec.split(":", 1)
        return algo.strip().lower(), value.strip().lower()
    value = spec.strip().lower()
    by_len = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
    if len(value) not in by_len:
        raise ValueError(f"cannot tell the hash algorithm of {spec!r}; use algo:value")
    return by_len[len(value)], value


def copy_hashed(
    src: str | Path,
    dst: str | Path,
    algos: Iterable[str] = DEFAULT_ALGOS,
    progress: Callable[[int, int], None] | None = None,
) -> HashResult:
    """Copy src to dst in one read of src, hashing while writing (dd + hash in one pass).
    The destination's own hashes must still be computed by re-reading it: that is the proof."""
    s, d = Path(src), Path(dst)
    d.parent.mkdir(parents=True, exist_ok=True)
    hashers = {a.lower(): hashlib.new(a.lower()) for a in algos}
    total = s.stat().st_size
    done = 0
    with s.open("rb") as fi, d.open("xb") as fo:
        while True:
            chunk = fi.read(CHUNK)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            fo.write(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
        fo.flush()
    try:
        import os
        import shutil
        shutil.copystat(s, d)  # keep the original's times on the copy
        os.chmod(d, 0o444)     # the copy is evidence too: read-only
    except OSError:
        pass
    return HashResult(str(s), done, {a: h.hexdigest() for a, h in hashers.items()})
