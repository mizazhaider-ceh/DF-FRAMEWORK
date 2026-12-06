"""Turn the Typer CLI into form specifications, and form values back into argv.

The workbench never re-implements an analysis: every form is generated from the CLI's own
parameters and runs the same tested command. If an option is added to the CLI, it appears here.
"""

from __future__ import annotations

import shlex
import typing
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import typer

EVIDENCE_PARAMS = {"evidence", "ids"}


@dataclass
class Field:
    name: str
    label: str
    kind: str            # text | int | float | choice | flag | path | evidence
    help: str = ""
    required: bool = False
    multiple: bool = False
    default: Any = None
    choices: list[str] = field(default_factory=list)
    opt: str | None = None   # "--kind"; None for a positional argument

    @property
    def positional(self) -> bool:
        return self.opt is None


@dataclass
class Action:
    path: tuple[str, ...]          # ("disk", "analyze")
    title: str
    help: str
    panel: str
    fields: list[Field]

    @property
    def key(self) -> str:
        return " ".join(self.path)


def _unwrap(annotation):
    """Optional[list[Path]] -> (Path, multiple=True)."""
    multiple = False
    while True:
        origin = typing.get_origin(annotation)
        args = [a for a in typing.get_args(annotation) if a is not type(None)]
        if origin is typing.Union or (origin is not None and str(origin) == "<class 'types.UnionType'>"):
            annotation = args[0]
        elif origin in (list, tuple, set):
            multiple, annotation = True, args[0]
        else:
            return annotation, multiple


def _label(name: str) -> str:
    name = name.rstrip("_")
    special = {"tz": "Time zone", "ioc": "IOC", "os": "Operating system", "mb": "MB", "ids": "Evidence"}
    words = [special.get(w, w) for w in name.split("_")]
    text = " ".join(words)
    return text[:1].upper() + text[1:]


def _field(p) -> Field | None:
    if p.hidden or p.is_eager or p.name in ("help", "case"):
        return None
    ann = getattr(getattr(p, "type_descriptor", None), "annotation", str)
    base, multiple = _unwrap(ann)
    multiple = multiple or p.multiple or p.nargs == -1
    default = p.default.value if isinstance(p.default, Enum) else p.default
    if default is Ellipsis:
        default = None
    choices: list[str] = []
    if isinstance(base, type) and issubclass(base, Enum):
        kind, choices = "choice", [str(e.value) for e in base]
    elif base is bool:
        kind = "flag"
    elif base is int:
        kind = "int"
    elif base is float:
        kind = "float"
    elif base is Path:
        kind = "path"
    elif p.name in EVIDENCE_PARAMS:
        kind = "evidence"
    else:
        kind = "text"
    opt = None if p.param_type_name == "argument" else next((o for o in p.opts if o.startswith("--")), p.opts[0])
    return Field(p.name, _label(p.name), kind, p.help or "", bool(p.required), multiple, default, choices, opt)


def actions(app: typer.Typer | None = None) -> list[Action]:
    if app is None:
        from .. import cli
        app = cli.app
    root = typer.main.get_command(app)
    ctx = typer.Context(root)
    out: list[Action] = []

    def walk(cmd, path: tuple[str, ...], panel: str):
        sub = getattr(cmd, "commands", None)
        if sub:
            for name in cmd.list_commands(ctx) if hasattr(cmd, "list_commands") else sub:
                child = sub[name]
                walk(child, path + (name,), getattr(child, "rich_help_panel", None) or panel)
            return
        doc = (cmd.help or "").strip()
        first, _, rest = doc.partition("\n")
        fields = [f for f in (_field(p) for p in cmd.params) if f]
        out.append(Action(path, first.strip(), " ".join(rest.split()), panel, fields))

    walk(root, (), "")
    return [a for a in out if a.path[0] != "ui"]


def find(acts: list[Action], key: str) -> Action:
    for a in acts:
        if a.key == key:
            return a
    raise KeyError(key)


def _values(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    s = str(v).strip()
    return [s] if s else []


def build_argv(action: Action, values: dict[str, Any], case: str | None = None) -> list[str]:
    """Form values -> argv for cli.main. Raises ValueError naming any missing required field."""
    argv: list[str] = (["-C", case] if case else []) + list(action.path)
    missing = []
    for f in action.fields:
        v = values.get(f.name)
        if f.kind == "flag":
            if v:
                argv.append(f.opt)
            continue
        vals = _values(v) if f.multiple else _values(v)[:1]
        if not vals:
            if f.required:
                missing.append(f.label)
            continue
        if not f.multiple and not f.required and f.default is not None and vals[0] == str(f.default):
            continue  # unchanged default: keep the command short
        for x in vals:
            argv += [x] if f.positional else [f.opt, x]
    if missing:
        raise ValueError("fill in: " + ", ".join(missing))
    return argv


def as_command(argv: list[str]) -> str:
    """The equivalent shell command, shown under every form (without the -C case prefix)."""
    if argv[:1] == ["-C"]:
        argv = argv[2:]
    return "mihx01 " + shlex.join(argv)
