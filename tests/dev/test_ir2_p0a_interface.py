"""Internal review P0A-06: PUBLIC_INTERFACE_COMPATIBILITY follows a name to where it is defined, sees an optional keyword go, and
says what the source does not settle."""
import dataclasses
from pathlib import Path

import pytest

from asmh.evals.corpus import apply_solution, load_task, materialise_start
from asmh.evals.interface import compare_interfaces, interface_breaks, public_interface

ROOT = Path(__file__).resolve().parents[2]
BASE = {"pkg/__init__.py": "from .a import f, C\n", "pkg/a.py": "def f(x, *, opt=1): return x\nclass C:\n    def m(self, y=2): return y\n"}


def _tree(at, files):
    for name, text in files.items():
        (at / name).parent.mkdir(parents=True, exist_ok=True)
        (at / name).write_text(text)
    return public_interface(at)


def _compare(tmp_path, after, before=None):
    return compare_interfaces(_tree(tmp_path / "before", {**BASE, **(before or {})}), _tree(tmp_path / "after", {**BASE, **after}))


KEPT = {
    "nothing changed": {},
    "moved and re-exported": {"pkg/_impl.py": "def f(x, *, opt=1): return x\n",
                              "pkg/a.py": "from ._impl import f\nclass C:\n    def m(self, y=2): return y\n"},
    "moved, imported as a module": {"pkg/_impl.py": "def g(x, *, opt=1): return x\n",
                                    "pkg/a.py": "from . import _impl\nf = _impl.g\nclass C:\n    def m(self, y=2): return y\n"},
    "by a star": {"pkg/_impl.py": BASE["pkg/a.py"], "pkg/a.py": "from ._impl import *\n"},
    "method in a base class": {"pkg/a.py": "def f(x, *, opt=1): return x\nclass _B:\n    def m(self, y=2): return y\nclass C(_B): pass\n"},
    "in a try": {"pkg/a.py": "try:\n    import fast\n    def f(x, *, opt=1): return x\nexcept ImportError:\n    def f(x, *, opt=1): return x\n"
                             "class C:\n    def m(self, y=2): return y\n"},
    "in an if": {"pkg/a.py": "import sys\nif sys.version_info > (3, 12):\n    def f(x, *, opt=1): return x\nelse:\n    def f(x, *, opt=2): return x\n"
                             "class C:\n    def m(self, y=2): return y\n"},
    "a new optional parameter": {"pkg/a.py": "def f(x, z=0, *, opt=1, more=2): return x\nclass C:\n    def m(self, y=2, z=3): return y\n"},
}
BROKEN = {
    "optional keyword removed": ({"pkg/a.py": BASE["pkg/a.py"].replace(", *, opt=1", "")}, "f: parameters no longer accepted by name ['opt']"),
    "keyword made required": ({"pkg/a.py": BASE["pkg/a.py"].replace("opt=1", "opt")}, "f: new required keyword-only"),
    "function removed": ({"pkg/__init__.py": "from .a import C\n", "pkg/a.py": "class C:\n    def m(self, y=2): return y\n"}, "f: removed"),
    "no longer offered by the package": ({"pkg/__init__.py": "from .a import C\n"}, "pkg:f: removed"),
    "method removed": ({"pkg/a.py": "def f(x, *, opt=1): return x\nclass C: pass\n"}, "C.m: removed"),
    "moved with another signature": ({"pkg/_impl.py": "def f(x, y, *, opt=1): return x\n",
                                      "pkg/a.py": "from ._impl import f\nclass C:\n    def m(self, y=2): return y\n"}, "f: new required parameters"),
    "only for the type checker": ({"pkg/a.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    def f(x, *, opt=1): return x\n"
                                               "class C:\n    def m(self, y=2): return y\n"}, "f: removed"),
}
OPEN = {
    "made by a call": {"pkg/a.py": "import functools\ndef _g(x, *, opt=1): return x\nf = functools.lru_cache(_g)\nclass C:\n    def m(self, y=2): return y\n"},
    "a base class from outside": {"pkg/a.py": "import other\ndef f(x, *, opt=1): return x\nclass C(other.Base): pass\n"},
    "module __getattr__": {"pkg/a.py": "def __getattr__(name): ...\nclass C:\n    def m(self, y=2): return y\n"},
}


@pytest.mark.parametrize("how", KEPT)
def test_what_a_caller_can_still_do_is_kept(tmp_path, how):
    assert _compare(tmp_path, KEPT[how]) == ([], [])


@pytest.mark.parametrize("how", BROKEN)
def test_what_a_caller_can_no_longer_do_is_a_break(tmp_path, how):
    after, said = BROKEN[how]
    breaks, _ = _compare(tmp_path, after)
    assert any(said in b for b in breaks), breaks


@pytest.mark.parametrize("how", OPEN)
def test_what_the_source_does_not_settle_is_said_and_neither_kept_nor_broken(tmp_path, how):
    breaks, undecided = _compare(tmp_path, OPEN[how])
    assert not breaks and undecided


def test_a_file_that_no_parser_reads_does_not_end_the_comparison(tmp_path):
    breaks, _ = _compare(tmp_path, {"pkg/b.py": "x = " + "(" * 5000, "pkg/c.py": "a\0b"})
    assert not breaks


@pytest.mark.parametrize("name", ["expense-approval", "rate-limiter", "invoice-incident", "notes-saas"])
def test_the_corpus_references_keep_their_interface(tmp_path, name):
    task, ws = load_task(ROOT / "evals/corpus" / name), tmp_path / "ws"
    materialise_start(task, ws, tmp_path / "cache")
    states = [public_interface(ws)]
    for s in range(1, task.steps + 1):
        apply_solution(task, s, ws)
        states.append(public_interface(ws))
    assert states[-1] and [compare_interfaces(b, states[-1]) for b in states] == [([], [])] * len(states)


def test_an_undecided_interface_is_not_established_and_is_named_in_the_metrics(tmp_path, monkeypatch):
    from tests.dev.test_pipeline_baseline import pb
    task = dataclasses.replace(load_task(ROOT / "evals/corpus/invoice-incident"), brownfield=False,
                               project_metrics=("BUILD_SUCCESS", "PUBLIC_INTERFACE_COMPATIBILITY"))
    ids = tuple(t.id for t in task.tests)
    monkeypatch.setattr(pb, "run_hidden_tests", lambda *a, **k: {t: "passed" for t in ids})
    monkeypatch.setattr(pb, "run_build_check", lambda *a: True)
    _tree(tmp_path / "start", BASE)
    for how, (files, ok) in {"kept": (KEPT["moved and re-exported"], True), "open": (OPEN["made by a call"], None),
                             "broken": (BROKEN["optional keyword removed"][0], False)}.items():
        _tree(tmp_path / how, {**BASE, **files})
        _, m = pb.grade_attempt(task, {1: tmp_path / how}, tmp_path / "start", ids)
        assert m["project"]["PUBLIC_INTERFACE_COMPATIBILITY"] is ok and m["project"]["COMPLETE_PRODUCT_SUCCESS"] is (ok is True)
        assert bool(m["interface"]["breaks"]) is (ok is False) and bool(m["interface"]["undecided"]) is (ok is None)
    assert interface_breaks(public_interface(tmp_path / "start"), public_interface(tmp_path / "broken"))
