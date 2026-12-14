"""Shared checks for later-phase skeleton modules (skeleton workstream S-2). A skeleton has typed signatures and K5
record types but no behaviour: every operation must refuse with Unavailable, nothing under asmh/ may import it, and
its phase must not be enabled at runtime. When a phase opens, its stories replace the refusals and these tests are
retired for that module by the story's own reviewed change."""
from __future__ import annotations

import ast
import importlib
import inspect
import json
from pathlib import Path

import pytest

from asmh.core.api import RUNTIME_PHASE, Unavailable
from asmh.schemas import k5
from asmh.schemas.models_index import model_for

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "asmh" / "schemas" / "examples"
SKELETON_MARK = "SKELETON: every operation refuses"


def _public_functions(mod) -> set[str]:
    return {n for n, f in vars(mod).items()
            if inspect.isfunction(f) and f.__module__ == mod.__name__ and not n.startswith("_")}


def check_refuses(module_name: str, phase: int) -> None:
    mod = importlib.import_module(module_name)
    assert mod.PHASE == phase
    assert set(mod.OPERATIONS) == _public_functions(mod), "every public function is a declared skeleton operation"
    assert mod.OPERATIONS and mod.STORIES
    for op in mod.OPERATIONS:
        fn = getattr(mod, op)
        sig = inspect.signature(fn)
        args, kwargs = [], {}
        for p in sig.parameters.values():
            if p.default is not inspect.Parameter.empty:
                continue
            if p.kind is inspect.Parameter.KEYWORD_ONLY:
                kwargs[p.name] = None
            else:
                args.append(None)
        with pytest.raises(Unavailable) as exc:
            fn(*args, **kwargs)
        ext = exc.value.extensions
        assert ext["skeleton"] is True and ext["phase"] == phase and ext["operation"] == op
        assert ext["story"] in mod.STORIES
        assert exc.value.problem()["status"] == 503


def check_records(module_name: str) -> None:
    mod = importlib.import_module(module_name)
    schemas = k5()
    for key in mod.RECORDS:
        schemas.schema(key)                                    # exists in K5
        folder = EXAMPLES / key[: -len(".schema.json")]
        examples = sorted(folder.glob("valid-*.json"))
        assert examples, f"no baseline example for {key}"
        model = model_for(key)
        for ex in examples:
            rec = json.loads(ex.read_text(encoding="utf-8"))
            schemas.validate(key, rec)
            model.model_validate(rec)


def check_not_wired(skeleton_modules: list[str]) -> None:
    """No module under asmh/ other than skeleton modules (of any phase; marked SKELETON_MARK in their docstring)
    imports one of `skeleton_modules`."""
    skel = set(skeleton_modules)
    offenders = []
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        rel = f.relative_to(ROOT).with_suffix("").as_posix().replace("/", ".")
        if rel.endswith(".__init__"):
            rel = rel[: -len(".__init__")]
        tree = ast.parse(f.read_text(encoding="utf-8"))
        if rel in skel or SKELETON_MARK in (ast.get_docstring(tree) or ""):
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            offenders += [f"{rel} imports {n}" for n in names if n in skel]
    assert offenders == []


def check_phase_disabled(phase: int) -> None:
    assert RUNTIME_PHASE < phase, f"phase {phase} is enabled at runtime: replace its skeleton refusals first"
