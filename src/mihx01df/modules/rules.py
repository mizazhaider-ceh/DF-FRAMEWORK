"""User-defined detection rules over the case timeline.

A rule file (JSON) holds a list of rules. Each rule matches events, and optionally
requires a second event within a time window (a sequence). No code change needed
to add a detection.

{
  "id": "new-service-installed",
  "title": "Service installed",
  "severity": "high",
  "match": {"action": "EventID 7045"},                # field -> regex (case-insensitive)
  "then": {"match": {"action": "EventID 4688", "detail": "sc\\.exe"}, "within_seconds": 120},
  "same": ["subject"],                                   # optional: fields that must be equal
  "description": "Why this matters"
}

"same" can also compare part of a field: "detail~from (\\S+)" compares the first regex group,
e.g. the source address of two SSH lines whose ports differ.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..core.case import Case

FIELDS = ("artifact", "action", "subject", "detail", "source", "ref")


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    match: dict[str, re.Pattern]
    then: dict[str, re.Pattern] | None = None
    within_seconds: float = 60
    same: list[str] = field(default_factory=list)
    description: str = ""


def _compile_match(m: dict) -> dict[str, re.Pattern]:
    bad = set(m) - set(FIELDS)
    if bad:
        raise ValueError(f"unknown match field(s) {bad}; allowed: {FIELDS}")
    return {k: re.compile(v, re.I) for k, v in m.items()}


def load_rules(path: str | Path) -> list[Rule]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    rules = []
    for r in raw if isinstance(raw, list) else raw.get("rules", []):
        then = r.get("then")
        for spec in r.get("same", []):
            name, _, rx = spec.partition("~")
            if name not in FIELDS:
                raise ValueError(f"rule {r.get('id')}: unknown 'same' field {name!r}; allowed: {FIELDS}")
            if rx:
                re.compile(rx)
        rules.append(Rule(r["id"], r["title"], r.get("severity", "medium"), _compile_match(r["match"]),
                          _compile_match(then["match"]) if then else None,
                          float(then.get("within_seconds", 60)) if then else 60,
                          r.get("same", []), r.get("description", "")))
    return rules


def _hit(pattern: dict[str, re.Pattern], ev) -> bool:
    return all(p.search(str(ev[k] or "")) for k, p in pattern.items())


def _same_value(ev, spec: str) -> str:
    name, _, rx = spec.partition("~")
    value = str(ev[name] or "")
    if not rx:
        return value
    m = re.search(rx, value, re.I)
    return (m.group(1) if m and m.groups() else m.group(0) if m else "")


def evaluate(case: Case, rules: list[Rule], record: bool = True, max_hits_per_rule: int = 200) -> list[dict]:
    events = case.events()
    results = []
    for rule in rules:
        firsts = [e for e in events if _hit(rule.match, e)]
        matches = []
        if rule.then is None:
            matches = [[e] for e in firsts]
        else:
            # Binary search into the time-sorted second events: O((n + m) log m), not O(n * m).
            seconds = sorted(((datetime.fromisoformat(e["ts_utc"]).timestamp(), e) for e in events
                              if _hit(rule.then, e)), key=lambda x: x[0])
            times = [t for t, _ in seconds]
            for a in firsts:
                ta = datetime.fromisoformat(a["ts_utc"]).timestamp()
                i = bisect_left(times, ta)
                while i < len(seconds) and times[i] - ta <= rule.within_seconds:
                    b = seconds[i][1]
                    if b["id"] != a["id"] and all(_same_value(a, f) == _same_value(b, f) for f in rule.same):
                        matches.append([a, b])
                        break
                    i += 1
        matches = matches[:max_hits_per_rule]
        if not matches:
            continue
        results.append({"rule": rule.id, "title": rule.title, "severity": rule.severity, "count": len(matches),
                        "examples": [[dict(e) for e in m] for m in matches[:5]]})
        if record:
            links = [{"kind": "event", "ref": e["id"], "source": e["artifact"]} for m in matches for e in m][:100]
            case.add_finding(f"{rule.title} ({len(matches)} match{'es' if len(matches) != 1 else ''})", rule.severity,
                             "medium", rule.description or f"Rule {rule.id} matched.", links=links, origin=f"rule:{rule.id}")
    return results
