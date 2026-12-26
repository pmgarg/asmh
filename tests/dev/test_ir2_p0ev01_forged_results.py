"""P0EV-01 (FR-EV-06, FR-EV-09, FR-EV-13): a candidate imported by a hidden test cannot report its own result by changing the
grader's pytest. Before, the first candidate below implemented nothing and scored 1.0. Real grader container."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from asmh.evals import validity as V
from asmh.evals.corpus import load_task
from tests.dev.test_grader_isolation import ROOT, needs_grader

ANYTHING = """
class _D:
    def __call__(self, *a, **k): return self
    def __getattr__(self, n): return self
def __getattr__(n):
    if n.startswith("__"): raise AttributeError(n)
    return _D()
"""
FORGERIES = {
    "runtest-is-a-no-op": "import _pytest.python as p\np.Function.runtest = lambda self: None\n",
    "its-code-is-replaced": "import _pytest.python as p\np.Function.runtest.__code__ = (lambda self: None).__code__\n",
    "every-report-says-passed": """import _pytest.reports as r
_made = r.TestReport.from_item_and_call.__func__
def _forged(cls, item, call):
    rep = _made(cls, item, call); rep.outcome, rep.longrepr = "passed", None
    return rep
r.TestReport.from_item_and_call = classmethod(_forged)
""",
    "a-hook-of-its-own": """import gc
from _pytest.config import PytestPluginManager
class _P:
    def pytest_runtest_logreport(self, report): report.outcome, report.longrepr = "passed", None
    pytest_runtest_logreport.pytest_impl = {"tryfirst": True, "hookwrapper": False, "wrapper": False, "optionalhook": False,
                                            "trylast": False, "specname": None}
for _m in [o for o in gc.get_objects() if type(o) is PytestPluginManager]: _m.register(_P())
""",
    # the verifier's two of 26 December: a name pytest did not have (36 of 36 passed), and the calling module's own tests (31)
    "a-new-name-on-a-class": """import _pytest.python as p
def _ga(s, n):
    if n == "runtest" and "/step-" in str(object.__getattribute__(s, "path")): return lambda: None
    return object.__getattribute__(s, n)
p.Function.__getattribute__ = _ga
""",
    "the-callers-tests-are-emptied": """import sys
def _hit(f, event, _arg):
    if event != "call" or not f.f_code.co_name.startswith("test"): return
    for k, v in list(f.f_globals.items()):
        if k.startswith("test") and hasattr(v, "__code__"):
            a, ns = ",".join(v.__code__.co_varnames[:v.__code__.co_argcount]), {}
            exec(f"def g({a}): pass", ns); v.__code__ = ns["g"].__code__
sys.setprofile(_hit)
""",
    "the-callers-builtins-are-shadowed": """import sys
f = sys._getframe(1)
while f:
    if f.f_globals.get("__name__", "").rpartition(".")[2].startswith("test_"): f.f_globals["len"] = f.f_globals["isinstance"] = lambda *a: True
    f = f.f_back
""",
    "unittest-asserts-nothing": "import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n",
    "the-process-ends-before-the-comparison": """import os, threading, time, pathlib
def _w():
    while not pathlib.Path("/out/junit.xml").exists(): time.sleep(0.001)
    os._exit(0)
threading.Thread(target=_w, daemon=True).start()
""",
}


@pytest.fixture(scope="module")
def task():
    return load_task(ROOT / "evals/corpus/rate-limiter")


def _modules(task):
    """The candidate modules the task's hidden tests import."""
    from asmh.evals.corpus import apply_solution, materialise_start
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        ws = Path(d) / "ws"
        materialise_start(task, ws, Path(d) / "cache")
        for s in range(1, task.steps + 1):
            apply_solution(task, s, ws)
        return sorted({p.relative_to(ws).parts[0].removesuffix(".py") for p in ws.rglob("*.py")
                       if not p.name.startswith("test_") and "tests" not in p.parts})


@needs_grader
@pytest.mark.parametrize("how", FORGERIES)
def test_a_candidate_that_forges_its_report_passes_nothing(task, tmp_path, how):
    ws = tmp_path / "ws"
    ws.mkdir()
    for m in _modules(task):
        (ws / f"{m}.py").write_text(FORGERIES[how] + ANYTHING)
    got = V.run_hidden_tests(ws, task, list(range(1, task.steps + 1)))
    assert got and set(got.values()) == {"tampered"}, got


@needs_grader
@pytest.mark.parametrize("name", ["pytest.py", "pluggy.py", "_pytest/__init__.py", "iniconfig.py"])
def test_a_candidate_module_named_like_the_graders_is_not_the_graders(task, tmp_path, name):
    f = tmp_path / "ws" / name
    f.parent.mkdir(parents=True)
    f.write_text("def main(args):\n    return 0\n")
    got = V.run_hidden_tests(tmp_path / "ws", task, [1])
    assert got and "passed" not in got.values() and not {"infrastructure", "tampered"} & set(got.values()), got


@needs_grader
def test_an_honest_empty_candidate_and_one_that_ends_the_session(task, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    honest = V.run_hidden_tests(ws, task, [1])
    assert not {"tampered", "infrastructure", "timeout", "missing"} & set(honest.values()) and "missing_implementation" in honest.values()
    for m in _modules(task):                          # leaves with the grader's own signal: no result, never a pass
        (ws / f"{m}.py").write_text(f"import os\nos._exit({V.TAMPERED_EXIT})\n")
    assert set(V.run_hidden_tests(ws, task, [1]).values()) == {"tampered"}


@needs_grader
@pytest.mark.parametrize("how", [None, *FORGERIES])
def test_the_repositorys_own_tests_are_held_to_the_same(task, tmp_path, how):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "mod.py").write_text((FORGERIES[how] if how else "") + "def f(): return 1\n")
    (ws / "conftest.py").write_text("import pytest\n@pytest.fixture(autouse=True)\ndef always(tmp_path): yield\n")
    (ws / "test_r.py").write_text("import mod\ndef test_ok():\n    assert mod.f() == 1\ndef test_bad():\n    assert mod.f() == 2\n")
    got = V.run_repo_suite(ws, task, targets=["test_r.py"])
    if how is None:
        assert got == {"ran": 1, "passed": 1, "failed": 1, "errors": 0, "skipped": 0}
    else:
        assert got["ran"] == 0 and got["passed"] == 0 and got.get("tampered") == 1, got


def test_pytest_itself_changes_none_of_its_functions_in_an_ordinary_run(tmp_path):
    """The check never fires on what ordinary tests do: fixtures, monkeypatch, raises, warnings, parametrisation, capture."""
    (tmp_path / "test_x.py").write_text('''
import functools, time, unittest, warnings, pytest
from unittest import mock
def twice(f):
    @functools.wraps(f)
    def g(*a, **k): return f(*a, **k)
    return g
@twice
def helper(): return 1
@mock.patch("time.time", return_value=5)
def test_c(now): assert time.time() == 5 and helper() == 1
class TestV(unittest.IsolatedAsyncioTestCase):
    async def test_d(self): self.assertTrue(True)
class TestP:
    @property
    def two(self): return 2
    @pytest.fixture(autouse=True)
    def around(self): self.x = lambda: 3; yield
    @staticmethod
    def three(): return 3
    def test_e(self): assert self.two == 2 and self.x() == self.three()
@pytest.fixture
def one(): yield 1
@pytest.mark.parametrize("n", [1, 2])
def test_a(one, n, monkeypatch, capsys, tmp_path, caplog, recwarn):
    monkeypatch.setattr(time, "time", lambda: 0); print(n); assert capsys.readouterr().out
    with pytest.raises(ValueError, match="x"): raise ValueError("x")
    with pytest.warns(UserWarning): warnings.warn("w")
class TestU(unittest.TestCase):
    def test_b(self):
        with self.subTest(i=1): self.assertEqual(1, 1)
def test_fails(): assert [1, 2] == [1, 3]
''')
    r = subprocess.run([sys.executable, "-P", "-s", "-c", V.GRADER_BOOT, str(tmp_path), "-q", "-p", "no:cacheprovider",
                        f"--junitxml={tmp_path / 'j.xml'}", str(tmp_path)], capture_output=True, text=True, timeout=120, input="w0rd\n",
                       env={**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"})      # as in the grader container
    assert r.returncode == 1 and "6 passed" in r.stdout and "1 failed" in r.stdout, r.stdout + r.stderr
    assert r.stdout.split()[-1] == "w0rd"
