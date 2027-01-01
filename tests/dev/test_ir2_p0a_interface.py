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


# V-VC-04: how a name is used. (before, after, "kept" | "open" | what the break says); the text is a module `x.py` of its own
USED = {
    "a required argument where there was no __init__": ("class C: pass\n", "class C:\n    def __init__(self, x): pass\n", "C.__init__: new required"),
    "an optional argument where there was no __init__": ("class C: pass\n", "class C:\n    def __init__(self, x=1): pass\n", "kept"),
    "the base's __init__ asks for more": ("class _B: pass\nclass C(_B): pass\n",
                                          "class _B:\n    def __init__(self, x): pass\nclass C(_B): pass\n", "C.__init__: new required"),
    "no __init__, now a base from outside": ("class C: pass\n", "import o\nclass C(o.B): pass\n", "open"),
    "a function is awaited now": ("def g(x): pass\n", "async def g(x): pass\n", "g: now returns something to await"),
    "a coroutine is none any more": ("async def g(x): pass\n", "def g(x): pass\n", "g: no longer returns something to await"),
    "a method becomes a property": ("class C:\n    def m(self): pass\n", "class C:\n    @property\n    def m(self): pass\n", "C.m: kind changed"),
    "a property becomes a method": ("class C:\n    @property\n    def m(self): pass\n", "class C:\n    def m(self): pass\n", "C.m: kind changed"),
    "a property gets a setter": ("class C:\n    @property\n    def m(self): pass\n",
                                 "class C:\n    @property\n    def m(self): pass\n    @m.setter\n    def m(self, v): pass\n", "kept"),
    "a property is cached now": ("class C:\n    @property\n    def m(self): pass\n",
                                 "from functools import cached_property as c\nclass C:\n    @c\n    def m(self): pass\n", "kept"),
    "a class method becomes a method": ("class C:\n    @classmethod\n    def m(cls, x): pass\n", "class C:\n    def m(cls, x): pass\n", "C.m: kind changed"),
    "a static method becomes a method": ("class C:\n    @staticmethod\n    def m(x): pass\n", "class C:\n    def m(self, x): pass\n", "C.m: kind changed"),
    "a static method becomes a class method": ("class C:\n    @staticmethod\n    def m(x): pass\n",
                                               "class C:\n    @classmethod\n    def m(cls, x): pass\n", "kept"),
    "a method becomes a static method": ("class C:\n    def m(self, x): pass\n", "class C:\n    @staticmethod\n    def m(x): pass\n", "kept"),
    "self has another name": ("class C:\n    def m(self, x): pass\n", "class C:\n    def m(this, x): pass\n", "kept"),
    "a decorator nobody here knows appears": ("def g(x): pass\n", "import o\n@o.d\ndef g(x): pass\n", "open"),
    "the same unknown decorator on both sides": ("import o\n@o.d\ndef g(x): pass\n", "import o\n@o.d\ndef g(x, y=1): pass\n", "kept"),
    "a decorator that keeps the call": ("def g(x): pass\n", "import functools\n@functools.lru_cache(maxsize=3)\ndef g(x): pass\n", "kept"),
    "a decorator of the tree under a known name": ("def g(x): pass\n", "def cache(f): return 1\n@cache\ndef g(x): pass\n", "open"),
    "a positional-only parameter has another name": ("def g(x, /): pass\n", "def g(y, /): pass\n", "kept"),
    "positional parameters swapped behind *args": ("def g(a, b): pass\n", "def g(b, a, *args): pass\n", "g: positional parameters changed"),
    "a required keyword may be given by position too": ("def g(x, *, k): pass\n", "def g(x, k): pass\n", "kept"),
    "defined in a match": ("def g(x): pass\n", "import sys\nmatch sys.platform:\n    case 'linux':\n        def g(x): pass\n"
                                                "    case _:\n        def g(x): return 1\n", "kept"),
    "overwritten by a value": ("def g(x): pass\n", "def g(x): pass\ng = None\n", "g: kind changed"),
    "a listed value goes": ("__all__ = ['V']\nV = 1\n", "__all__ = []\n", "V: removed"),
    "a listed value is another one": ("__all__ = ['V']\nV = 1\n", "__all__ = ['V']\nV = int('2')\n", "kept"),
    "a value of a plain module goes": ("V = 1\ndef g(): pass\n", "def g(): pass\n", "kept"),
}


@pytest.mark.parametrize("how", USED)
def test_how_a_name_is_used_belongs_to_the_interface(tmp_path, how):
    before, after, said = USED[how]
    breaks, undecided = _compare(tmp_path, {"pkg/x.py": after}, {"pkg/x.py": before})
    if said in ("kept", "open"):
        assert breaks == [] and bool(undecided) is (said == "open"), (breaks, undecided)
    else:
        assert any(f"pkg.x:{said}" in b for b in breaks), (breaks, undecided)


@pytest.mark.parametrize("after,broken", [("", True), ("from .v import VERSION\n", False), ("VERSION = '2'\n", False)])
def test_a_constant_a_package_offers_stays(tmp_path, after, broken):
    before = {"pkg/__init__.py": BASE["pkg/__init__.py"] + "VERSION = '1'\n"}
    breaks, undecided = _compare(tmp_path, {"pkg/__init__.py": BASE["pkg/__init__.py"] + after, "pkg/v.py": "VERSION = '1'\n"}, before)
    assert breaks == (["pkg:VERSION: removed"] if broken else []) and undecided == []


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
        assert m["project"]["PUBLIC_INTERFACE_COMPATIBILITY"] is ok and m["project"]["COMPLETE_PRODUCT_SUCCESS"] is ok
        assert bool(m["interface"]["breaks"]) is (ok is False) and bool(m["interface"]["undecided"]) is (ok is None)
    assert interface_breaks(public_interface(tmp_path / "start"), public_interface(tmp_path / "broken"))
