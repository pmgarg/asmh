"""The qualification of the Pi runtime is bound to the adapter digest, and that digest to the text of CODE_FILES (asmh.adapters.pi.adapter).
A module that the runtime runs and the list leaves out could change under a valid qualification, so the list is compared with what the runtime
imports, followed from file to file, not with a second list written by hand."""
from __future__ import annotations

import ast
import importlib
import inspect
from pathlib import Path

import pytest

from asmh.adapters.pi import adapter as A

PARTS = ("asmh.adapters", "asmh.context")                          # the runtime's own code; core and schemas are not the adapter's


def _defined_in(module: str, name: str) -> str:
    """The module that holds the text of `name`, as `module` gives it out."""
    try:
        return importlib.import_module(f"{module}.{name}").__name__
    except ModuleNotFoundError:
        pass
    holder = importlib.import_module(module)
    found = getattr(getattr(holder, name), "__module__", None)
    if inspect.isroutine(getattr(holder, name)) or inspect.isclass(getattr(holder, name)):
        return str(found)
    for n in ast.parse(Path(str(holder.__file__)).read_text()).body:   # a constant: who gives it to an api module
        if isinstance(n, ast.ImportFrom) and n.module and any((a.asname or a.name) == name for a in n.names):
            return _defined_in(n.module, name)
    return module


def _run_by(start: str) -> set[str]:
    seen: set[str] = set()
    todo = [start]
    while todo:
        module = todo.pop()
        if module in seen or not module.startswith(PARTS):
            continue
        seen.add(module)
        for n in ast.walk(ast.parse(Path(str(importlib.import_module(module).__file__)).read_text())):
            if isinstance(n, ast.ImportFrom) and (n.module or "").startswith(PARTS):
                todo += [_defined_in(str(n.module), a.name) for a in n.names]
    return seen


def test_the_digest_covers_every_module_that_the_runtime_runs():
    needed = {str(Path(str(importlib.import_module(m).__file__)).relative_to(A.SRC)) for m in _run_by("asmh.adapters.pi.runtime")}
    assert {"adapters/proposal_tool.py", "context/run_context.py", "context/strategy.py", "context/repository_files.py"} <= needed
    assert not needed - set(A.CODE_FILES) and len(A.CODE_FILES) == len(set(A.CODE_FILES))
    assert not {str(p.relative_to(A.SRC)) for p in (A.SRC / "adapters/pi").glob("*.py") if p.name != "__init__.py"} - set(A.CODE_FILES)


@pytest.mark.parametrize("rel", A.CODE_FILES)
def test_a_change_in_any_of_them_changes_the_digest(rel, tmp_path, monkeypatch):
    for f in A.CODE_FILES:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_bytes((A.SRC / f).read_bytes())
    before = A.code_digest()
    monkeypatch.setattr(A, "SRC", tmp_path)
    assert A.code_digest() == before
    (tmp_path / rel).write_bytes((tmp_path / rel).read_bytes() + b"\n")
    assert A.code_digest() != before
