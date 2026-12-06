"""YARA scanning of files, folders, carved output, or whole images/dumps (optional: yara-python)."""

from __future__ import annotations

from pathlib import Path


def available() -> bool:
    try:
        import yara  # noqa: F401
        return True
    except ImportError:
        return False


def compile_rules(path: str | Path):
    import yara
    p = Path(path)
    if p.is_dir():
        files = {f.stem + str(i): str(f) for i, f in enumerate(sorted(p.rglob("*.yar*")))}
        if not files:
            raise ValueError(f"no .yar/.yara files in {p}")
        return yara.compile(filepaths=files)
    return yara.compile(filepath=str(p))


def scan(rules, target: str | Path, max_size: int = 4 * 1024 ** 3, timeout: int = 600) -> list[dict]:
    t = Path(target)
    files = [t] if t.is_file() else sorted(x for x in t.rglob("*") if x.is_file())
    out = []
    for f in files:
        if f.stat().st_size > max_size:
            continue
        try:
            matches = rules.match(str(f), timeout=timeout)
        except Exception as exc:  # yara.Error, timeouts
            out.append({"file": str(f), "rule": None, "error": str(exc)})
            continue
        for m in matches:
            strings = []
            for s in getattr(m, "strings", [])[:10]:
                inst = getattr(s, "instances", None)
                if inst:  # yara-python >= 4.3
                    strings += [{"id": s.identifier, "offset": i.offset} for i in inst[:5]]
                elif isinstance(s, tuple):
                    strings.append({"id": s[1], "offset": s[0]})
            out.append({"file": str(f), "rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta), "strings": strings})
    return out
