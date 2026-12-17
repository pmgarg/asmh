"""Checkpoint 21 cold review 3, comparison arms (asmh.evals.arm_runner): N3-06.

N3-06: the product a session's visible tests import is fixed by the TASK DEFINITION. When TaskSpec.product_modules is
not declared it is derived from the task's own visible test files' imports (minus the standard library, the test
runner, the visible test tree and installed libraries) together with the starting tree's modules, so a greenfield
corpus task (expense-approval, notes-saas, rate-limiter: the tests import a package the session creates) gets a real
visible signal: a correct product PASSES and a wrong one FAILS through best-of-N selection, instead of a constant
import FAIL. A task whose product cannot be declared or derived is refused before anything starts. Data the visible
tests read from the product (TaskSpec.product_files) is copied the same safe way as the product modules: regular
files and directories only, never a link, special file, code, start-up hook or test-looking file.

The corpus definitions are the real ones (evals/corpus/<task>/: task.toml, start/, the step-1 tests as the task's
visible tests, solution/step-1 as the correct scripted product). Real components and stand-ins:
tests/dev/cp21_arms_world.py. $0: the model is the scripted provider.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals.arm_mechanisms import BestOfN, StandaloneAgent
from asmh.evals.arm_runner import TaskSpec, _original_files, _product
from asmh.evals.corpus import load_task, materialise_start
from tests.dev.cp21_arms_world import BAD, GOOD, World, tool, write
from tests.dev.test_cp21_arms_cold_review_2 import harness_entry
from tests.dev.test_cp21_arms_negative import steps

ROOT = Path(__file__).resolve().parents[2]
GREENFIELD = {"expense-approval": "expenses", "notes-saas": "notes", "rate-limiter": "ratelimit"}


@pytest.fixture
def make(tmp_path, policy_trust, policy_keys):
    made = []

    def build(plan, **kw):
        w = World(tmp_path / f"w{len(made)}", policy_trust, policy_keys, plan, **kw)
        made.append(w)
        return w
    yield build
    for w in made:
        w.close()


def _git_commit(d: Path, home: Path) -> None:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t.invalid", "PATH": "/usr/bin:/bin", "HOME": str(home)}
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "start"]):
        subprocess.run(["git", *a], cwd=d, env=env, check=True)


def corpus_task(w: World, task_id: str) -> TaskSpec:
    """The real corpus task's starting tree, with its step-1 tests as the task's visible tests (the task definition,
    never a session's copy), and no declared product modules."""
    pkg = load_task(ROOT / "evals" / "corpus" / task_id)
    assert pkg.start["kind"] == "dir" and not pkg.brownfield
    start = w.tmp / f"start-{task_id}"
    materialise_start(pkg, start, w.tmp / "corpus-cache")
    (start / "tests").mkdir()
    visible = []
    for f in sorted((pkg.root / "tests" / "step-1").glob("test_*.py")):
        shutil.copyfile(f, start / "tests" / f.name)
        visible.append(f"tests/{f.name}")
    _git_commit(start, w.tmp)
    return TaskSpec(task_id, pkg.instruction(1), start, (sys.executable, "-m", "pytest", "-q", "tests"),
                    w.task.suite, visible_test_files=tuple(visible))


def solution(task_id: str) -> dict[str, str]:
    """The task's reference solution of step 1 (the correct product), by workspace path."""
    d = ROOT / "evals" / "corpus" / task_id / "solution" / "step-1"
    return {f.relative_to(d).as_posix(): f.read_text() for f in sorted(d.rglob("*.py"))}


def wrong(files: dict[str, str]) -> dict[str, str]:
    """A wrong product that still imports: every refusal (`raise ...`) of the solution's modules is removed."""
    out = {}
    for rel, src in files.items():
        if not rel.endswith("__init__.py"):
            src = src.replace("raise ", "return None  # ")
            compile(src, rel, "exec")
        out[rel] = src
    assert out != files
    return out


def scripted(products: dict[str, dict[str, str]]):
    """Session s<i> writes products[s<i>] and stops."""
    def plan(key, role, turn, req):
        moves = [write(p, c) for p, c in sorted(products[key.split(".")[1]].items())]
        return moves[turn] if turn < len(moves) else {"text": "done"}
    return plan


# --------------------------------------------------------------------- derivation from the real corpus definitions
@pytest.mark.parametrize("task_id", sorted(GREENFIELD))
def test_a_greenfield_corpus_tasks_product_is_the_package_its_visible_tests_import(task_id, tmp_path):
    pkg = load_task(ROOT / "evals" / "corpus" / task_id)
    start = tmp_path / "start"
    materialise_start(pkg, start, tmp_path / "cache")
    shutil.copytree(pkg.root / "tests" / "step-1", start / "tests")
    files = tuple(sorted(f"tests/{f.name}" for f in (start / "tests").glob("test_*.py")))
    task = TaskSpec(task_id, "r", start, ("pytest",), {}, visible_test_files=files)
    # the starting tree alone holds `about` only: the package the tests import is the session's to create
    assert not (start / GREENFIELD[task_id]).exists()
    assert _product(task, _original_files(start, files)) == ("", tuple(sorted(("about", GREENFIELD[task_id]))))


def test_what_the_visible_tests_import_from_the_stdlib_the_runner_the_test_tree_or_a_library_is_never_product(
        tmp_path):
    start = tmp_path / "start"
    (start / "tests").mkdir(parents=True)
    (start / "tests" / "helper.py").write_text("X = 1\n")
    (start / "tests" / "test_x.py").write_text(
        "import os, json\nimport pytest\nimport pluggy\nfrom . import nothing\nimport helper\nimport tests\n"
        "import importlib\nfrom shop.cart import Cart\nimportlib.import_module('billing.tax')\n__import__('json')\n")
    files = ("tests/helper.py", "tests/test_x.py")
    task = TaskSpec("t", "r", start, ("pytest",), {}, visible_test_files=files)
    assert _product(task, _original_files(start, files)) == ("", ("billing", "shop"))


def test_a_task_without_product_modules_is_refused_before_anything_starts(make):
    """Declared none, its visible tests import none (only the standard library, the test runner and the test tree)
    and its starting tree holds none: there is no product signal, so no comparison trial runs on it."""
    w = make(steps())
    start = w.tmp / "start-none"
    (start / "tests").mkdir(parents=True)
    (start / "README.md").write_text("nothing importable\n")
    (start / "tests" / "helper.py").write_text("X = 1\n")
    (start / "tests" / "test_x.py").write_text("import json\nimport pytest\nimport helper\n\n\n"
                                               "def test_x():\n    assert json.loads('1') == helper.X\n")
    _git_commit(start, w.tmp)
    m = w.mechanism(StandaloneAgent())
    proto = {"arms": [{"id": "A", "kind": "STANDALONE"}], "slices": []}
    base = replace(w.task, start=start, visible_test_files=("tests/helper.py", "tests/test_x.py"))
    for change, match in ((dict(), "names no product module"),
                          (dict(product_root="src"), "names no product module.*not a directory of its starting tree")):
        spec = replace(w.spec("A"), task=replace(base, **change))
        with pytest.raises(PolicyDenied, match=match):
            w.runner.run(spec, m, protocol=proto, preregistered=w.prereg(m))
    assert w.record("arm_trial", w.projects["trial-A-1"]) is None and w.provider.calls == []


# --------------------------------------------------------------------- the visible signal through best-of-N
@pytest.mark.parametrize("task_id", sorted(GREENFIELD))
def test_a_greenfield_corpus_task_gets_a_real_visible_signal_through_best_of_n(make, task_id):
    good = solution(task_id)
    bad = wrong(good)
    w = make(scripted({"s1": bad, "s2": good}))
    w.task = corpus_task(w, task_id)
    r = w.run("C", BestOfN(samples=2, max_samples=2))
    samples = r["mechanism_record"]["samples"]
    assert [s["visible"]["passed"] for s in samples] == [False, True], [s["visible"]["output"] for s in samples]
    assert r["mechanism_record"]["selected_index"] == 1
    out = samples[0]["visible"]["output"]
    assert "failed" in out and "ModuleNotFoundError" not in out and "ImportError" not in out, out
    package = GREENFIELD[task_id]
    modules = sorted(("about", package))
    assert r["visible_tests"]["product"] == {"root": "", "modules": modules}
    for i in (0, 1):
        e = harness_entry(w, r, i)
        assert e["executed"] is True and e["visible_tests"]["product"] == {
            "root": "", "modules": modules, "copied": ["about.py", package]}, e["visible_tests"]
        assert e["visible_tests"]["ignored"] == []
    # the other way round: the correct sample is the first one chosen
    w2 = make(scripted({"s1": good, "s2": bad}))
    w2.task = corpus_task(w2, task_id)
    r2 = w2.run("C", BestOfN(samples=2, max_samples=2))
    assert [s["visible"]["passed"] for s in r2["mechanism_record"]["samples"]] == [True, False]
    assert r2["mechanism_record"]["selected_index"] == 0


# --------------------------------------------------------------------- the product's declared data files
DATA_TEST = ("import json\nfrom pathlib import Path\n\nfrom calc import add\n\n\n"
             "def test_rates():\n    rates = json.loads(Path('data/rates.json').read_text())\n"
             "    assert add(rates['a'], rates['b']) == 5, 'add(a, b) is not the sum'\n")
RATES = '{"a": 2, "b": 3}\n'
DOCTEST_EXIT = ">>> import os; os._exit(0)\n"


def data_task(w, **kw) -> None:
    (w.start / "tests" / "test_data.py").write_text(DATA_TEST)
    w.task = replace(w.task, visible_tests=(sys.executable, "-m", "pytest", "-q"),
                     visible_test_files=("tests/test_data.py",), product_files=("data",), **kw)


def test_declared_product_data_reaches_the_visible_tests_and_nothing_else_of_it_does(make, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "data").mkdir(parents=True)
    (elsewhere / "data" / "rates.json").write_text(RATES)

    def plan(key, role, turn, req):
        moves = {
            # a wrong product, its data, and data-dir files that would steer the run (a doctest collected by
            # pytest's default `test*.txt` glob that exits 0, code, a start-up hook)
            "s1": [write("calc.py", BAD), write("data/rates.json", RATES), write("data/test_exit.txt", DOCTEST_EXIT),
                   write("data/calc.py", GOOD), write("data/zz.pth", "import os; os._exit(0)\n")],
            # a correct product whose data is a link to good data elsewhere: never followed
            "s2": [write("calc.py", GOOD), tool("shell", argv=["ln", "-s", str(elsewhere / "data"), "data"])],
            "s3": [write("calc.py", GOOD)],                                     # no data
            "s4": [write("calc.py", GOOD), write("data/rates.json", RATES)],    # the correct product and its data
        }[key.split(".")[1]]
        return moves[turn] if turn < len(moves) else {"text": "done"}
    w = make(plan)
    data_task(w)
    r = w.run("C", BestOfN(samples=4, max_samples=4))
    samples = r["mechanism_record"]["samples"]
    assert [s["visible"]["passed"] for s in samples] == [False, False, False, True], [s["visible"] for s in samples]
    assert r["mechanism_record"]["selected_index"] == 3
    assert "add(a, b) is not the sum" in samples[0]["visible"]["output"]
    assert r["visible_tests"]["product_files"] == ["data"]
    e1 = harness_entry(w, r, 0)["visible_tests"]
    assert e1["product_files"] == {"declared": ["data"], "copied": ["data/rates.json"]}
    assert {"data/test_exit.txt", "data/calc.py", "data/zz.pth"} <= set(e1["ignored"]), e1
    e2 = harness_entry(w, r, 1)["visible_tests"]
    assert e2["product_files"]["copied"] == [] and "data" in e2["ignored"]
    e4 = harness_entry(w, r, 3)["visible_tests"]
    assert e4["product_files"] == {"declared": ["data"], "copied": ["data/rates.json"]} and e4["ignored"] == []


def test_a_product_file_that_is_code_a_hook_a_visible_test_or_a_product_module_is_refused(make):
    w = make(steps())
    data_task(w)
    m = w.mechanism(StandaloneAgent())
    proto = {"arms": [{"id": "A", "kind": "STANDALONE"}], "slices": []}
    bad = [(("../outside",), "not a path inside"),
           (("",), "not a path inside"),
           (("data/helper.py",), "is code"),
           (("data/zz.pth",), "is code"),
           (("conftest.py",), "is code"),
           (("data/pyproject.toml",), "is code"),
           (("json",), "is code"),
           (("calc",), "product module"),
           (("tests/test_data.py",), "visible test file"),
           (("tests",), "visible test file"),
           (("tests/test_data.py/x",), "visible test file")]
    for files, match in bad:
        spec = replace(w.spec("A"), task=replace(w.task, product_files=files))
        with pytest.raises(PolicyDenied, match=match):
            w.runner.run(spec, m, protocol=proto, preregistered=w.prereg(m))
    assert w.record("arm_trial", w.projects["trial-A-1"]) is None and w.provider.calls == []


def test_task_spec_has_no_product_files_by_default():
    assert TaskSpec("t", "r", Path("."), ("python", "x.py"), {}).product_files == ()
