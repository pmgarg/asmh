"""Findings of the internal review on phase 2's repository, trace and constraint code: each defect as it was found, with the real
fault beside it that must still be caught."""
import json

import pytest

from asmh.repo.api import build_index, discover, language_symbols
from asmh.sched import phase2_repo
from asmh.sched.integration.plane import VerificationPlane
from asmh.verify import behaviour as B
from asmh.verify import mutation as MU
from tests.dev.repo_fixture import git, make_repo
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_repo import VM, baseline, world  # noqa: F401

# ------------------------------------------------------------------------------------------------ P2B-05: other objects in a state test
USERS = {"id": "IF-USER", "kind": "STATE_MACHINE", "signature": {"transitions": ["ACTIVE -> SUSPENDED", "SUSPENDED -> ACTIVE", "SUSPENDED -> CLOSED"]}}
REACTIVATE = {"expected": {"state_changes": ["SUSPENDED -> ACTIVE"]}}


def seen(*rows, test="t"):
    return [{"n": n, "test": test, "method": m, "path": p, "status": 201 if m == "POST" and p.count("/") == 1 else 200, "sent": None,
             "body": {"id": i, "state": s}, "start_ms": float(n), "ms": 1.0, "whole": True} for n, (m, p, i, s) in enumerate(rows)]


def users(*changes):
    """POST /users makes a user, any other change is an operation on it."""
    known = set()
    return seen(*(("POST", f"/users/{i}/op" if i in known else (known.add(i), "/users")[1], i, s) for i, s in changes))


def transition(contract, exchanges):
    return B.judge(contract, exchanges)["checks"]["TRANSITION_SEQUENCE"]


@pytest.fixture(params=["with the machine", "a stored contract without it"])
def machine(request):
    """The contract as the verifier gets it, with the design's machine or without."""
    def of(contract, interface=USERS):
        ob = {"interfaces": [interface["id"]], "contract": contract}
        return B.with_machine(ob, [interface, {"id": "IF-X", "kind": "HTTP"}]) if request.param == "with the machine" else contract
    return of


def test_another_object_of_a_state_test_says_nothing(machine):
    bystander = users((1, "ACTIVE"), (2, "ACTIVE"), (1, "SUSPENDED"), (2, "SUSPENDED"), (1, "ACTIVE"), (2, "SUSPENDED"))
    assert transition(machine(REACTIVATE), bystander)["verdict"] == "PASS"
    assert transition(machine(REACTIVATE), users((2, "ACTIVE"), (2, "SUSPENDED"), (1, "ACTIVE"), (1, "SUSPENDED"), (1, "ACTIVE")))["verdict"] == "PASS"
    # a thing of another collection has states of its own, whatever the user's machine says
    invoice = seen(("POST", "/users", 1, "SUSPENDED"), ("POST", "/users/1/op", 1, "ACTIVE"),
                   ("POST", "/plans", 1, "ACTIVE"), ("POST", "/plans/1/op", 1, "CLOSED"), ("POST", "/plans/1/op", 1, "ACTIVE"), ("POST", "/plans/1/op", 1, "SUSPENDED"))
    assert transition(machine(REACTIVATE), invoice)["verdict"] == "PASS"


def test_a_reversed_or_skipped_change_still_fails(machine):
    order = {"id": "IF-O", "kind": "STATE_MACHINE", "signature": {"transitions": ["DRAFT -> SUBMITTED", "SUBMITTED -> APPROVED", "SUBMITTED -> DRAFT"]}}
    submit = {"expected": {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"]}}
    for wrong in (("DRAFT", "APPROVED", "SUBMITTED"), ("APPROVED", "SUBMITTED", "DRAFT"), ("SUBMITTED", "DRAFT", "APPROVED")):
        got = transition(machine(submit, order), users(*((1, s) for s in wrong)))
        assert got["verdict"] == "FAIL" and str(list(wrong)) in got["why"], got
    # no object shows the stated path: the order that was seen is the answer to the test's own operations
    assert transition(machine(REACTIVATE), users((1, "ACTIVE"), (1, "SUSPENDED")))["verdict"] == "FAIL"
    # a skipped state is no evidence of the path, as before
    assert transition(machine(submit, order), users((1, "DRAFT"), (1, "APPROVED")))["verdict"] == "UNKNOWN"


def test_a_transition_the_machine_does_not_have_fails_beside_an_object_that_is_right():
    contract = B.with_machine({"interfaces": ["IF-USER"], "contract": REACTIVATE}, [USERS])
    both = users((1, "SUSPENDED"), (1, "ACTIVE"), (2, "ACTIVE"), (2, "CLOSED"), (2, "SUSPENDED"))
    got = transition(contract, both)
    assert got["verdict"] == "FAIL" and "no ACTIVE -> CLOSED" in got["why"], got


def test_one_stated_path_does_not_answer_for_another(machine):
    ob = {"expected": {"state_changes": ["SUSPENDED -> ACTIVE", "SUSPENDED -> CLOSED"]}}
    shown = [(1, "SUSPENDED"), (1, "ACTIVE")]
    assert transition(machine(ob), users(*shown, (2, "CLOSED"), (2, "SUSPENDED")))["verdict"] == "FAIL"
    assert transition(machine(ob), users(*shown, (2, "ACTIVE"), (2, "SUSPENDED")))["verdict"] == "UNKNOWN"
    assert transition(machine(ob), users(*shown, (2, "ACTIVE"), (2, "SUSPENDED"), (2, "CLOSED")))["verdict"] == "PASS"


def test_the_machine_changes_no_stored_expectation():
    """The trace compares the digest an attempt was judged with to the one of the compiled obligation, which carries no transitions."""
    ob = {"interfaces": ["IF-USER"], "contract": REACTIVATE}
    contract = B.with_machine(ob, [USERS])
    assert contract["transitions"] == [["ACTIVE", "SUSPENDED"], ["SUSPENDED", "ACTIVE"], ["SUSPENDED", "CLOSED"]]
    assert B.judge(contract, None)["expectation"] == B.expectation_digest(REACTIVATE)
    assert B.with_machine({**ob, "interfaces": []}, [USERS]) == REACTIVATE                   # another obligation's machine is not its own


# ------------------------------------------------------------------------------------------------ P2A-04: one odd file of a repository
CI = ".github/workflows/ci.yml"


def tree(tmp_path, files, name="r"):
    d = tmp_path / name
    return d, make_repo(d, files)


def found(tmp_path, files, name="r"):
    d = discover(tree(tmp_path, files, name)[0])
    return {" ".join(c.argv) for c in d.commands}, d.problems


MATRIX = """on: push
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
    - run: python plan.py
  t:
    needs: plan
    runs-on: ubuntu-latest
    strategy: ${{ fromJSON(needs.plan.outputs.matrix) }}
    steps:
    - run: pytest -q tests
"""


def test_a_job_with_a_computed_matrix_is_read_and_named(tmp_path):
    cmds, problems = found(tmp_path, {"a.py": "x = 1\n", CI: MATRIX})
    assert "pytest -q tests" in cmds and [p for p in problems if "strategy is computed" in p and f"{CI}#jobs.t" in p], problems


GOOD = {"Makefile": "test:\n\tpytest\nbuild:\n\ttrue\n", "a.py": "x = 1\n"}


@pytest.mark.parametrize("path,body", [
    (CI, "- a\n"), (CI, "jobs:\n- a\n"), (CI, "jobs:\n  t: nothing\n"), (CI, "jobs:\n  t:\n    steps: nothing\n"), (CI, "jobs:\n  t:\n    steps: [x]\n"),
    (CI, "jobs:\n  t:\n    strategy: 3\n    steps: []\n"), (CI, "jobs:\n  t:\n    defaults: {run: x}\n"), (CI, "a: " + "[" * 3000 + "]" * 3000),
    (CI, 'jobs:\n  t:\n    steps:\n    - run: "pytest \\ud800"\n'),
    (".gitlab-ci.yml", "- a\n"), (".gitlab-ci.yml", "t:\n  script: {a: b}\n"),
    ("web/package.json", "[]"), ("web/package.json", '{"scripts": ["test"]}'), ("web/package.json", '{"scripts": {"test": ["jest"]}}'),
    ("web/package.json", '{"scripts": {"test": null}}'), ("web/package.json", "[" * 100_000),
    ("lib/pyproject.toml", "tool = 3\n"), ("lib/pyproject.toml", "project = [1]\n"), ("lib/Cargo.toml", "x = " + "[" * 3000)])
def test_an_odd_manifest_is_its_own_problem_and_takes_no_other_with_it(tmp_path, path, body):
    cmds, problems = found(tmp_path, {**GOOD, path: body})
    assert {"make -C . test", "make -C . build"} <= cmds and [p for p in problems if p.startswith(path)], problems
    json.dumps(problems, ensure_ascii=False).encode()


def test_one_odd_job_does_not_hide_the_others(tmp_path):
    body = "jobs:\n  odd: nothing\n  t:\n    runs-on: ubuntu-latest\n    steps:\n    - run: pytest -q tests\n"
    cmds, problems = found(tmp_path, {"a.py": "x = 1\n", CI: body})
    assert "pytest -q tests" in cmds and [p for p in problems if "#jobs.odd" in p]


def test_a_broken_pyproject_does_not_hide_the_commands_of_the_ci(tmp_path):
    cmds, problems = found(tmp_path, {"a.py": "x = 1\n", "pyproject.toml": "tool = 3\n", CI: MATRIX.replace("pytest -q tests", "uv run pytest")})
    assert "uv run pytest" in cmds and [p for p in problems if p.startswith("pyproject.toml")] and not [p for p in problems if "int" in p and CI in p]


@pytest.mark.parametrize("script", ["pytest -q tests", "|\n    pip list\n    pytest -q tests", "[pip list, pytest -q tests]", "[[pip list], [pytest -q tests]]"])
def test_a_gitlab_script_is_one_string_or_a_list(tmp_path, script):
    cmds, _ = found(tmp_path, {"a.py": "x = 1\n", ".gitlab-ci.yml": f"stages: [test]\nt:\n  script: {script}\n"})
    assert "pytest -q tests" in cmds


SUM = "x = " + " + ".join(["1"] * 3000) + "\n"


def test_a_generated_table_is_source_nobody_read_and_the_rest_is_indexed(tmp_path):
    d, c = tree(tmp_path, {"table.py": SUM, "a.py": "def f():\n    return 1\n", "tests/test_a.py": "from a import f\n\ndef test_f():\n    assert f() == 1\n",
                           "conf/k.json": '{"a\\ud800": 1}', "table.js": "const x = " + "+".join(["1"] * 20000) + "\n"})
    ix = build_index(d, c)
    assert "deeper" in ix.unparsed["table.py"] and "deeper" in ix.unparsed["table.js"] and "sym:a.py::f" in ix.symbols
    assert ix.coverage()["parsed"] == 2 and "Unicode" in ix.unparsed["conf/k.json"]
    json.loads(json.dumps(ix.to_record())), ix.digest()
    assert [r["name"] for r in language_symbols({"t.js": "const x = " + "+".join(["1"] * 20000), "u.js": "function g(a) { return a }"})] == ["g"]


def test_level_3_leaves_out_a_file_it_cannot_write_back():
    calc = "def add(a, b):\n    return a + b\n"
    both = MU.generate_mutants({"calc.py": calc, "table.py": SUM}, 6)
    assert both and {m.path for m in both} == {"calc.py"}
    assert [(m.operator, m.source) for m in both] == [(m.operator, m.source) for m in MU.generate_mutants({"calc.py": calc}, 6)]


class Repository:
    """The repository job of a plane, as :meth:`step` can end."""
    def __init__(self, end):
        self.end = end

    def step(self, _pid):
        if isinstance(self.end, Exception):
            raise self.end
        return self.end


@pytest.mark.parametrize("end,action", [(AttributeError("'str' object has no attribute 'get'\ud800"), "REPOSITORY_INDEX_ERROR"),
                                        ([{"action": "REPOSITORY_INDEXED"}], "REPOSITORY_INDEXED")])
def test_the_index_job_never_takes_the_verification_workers_turn(end, action):
    class Controller:
        def work(self, pid, *, build_job):
            return [{"task": "tsk_1", "action": "T12"}]
    plane = VerificationPlane("prj_x", None, None, Controller(), None, None, None, repository=Repository(end))
    got = plane.workers()["verification"]("prj_x")
    assert [a["action"] for a in got] == [action, "T12"]
    json.dumps(got, ensure_ascii=False).encode()


def test_an_index_that_fails_in_any_way_is_recorded_once_and_the_tasks_are_verified(world, monkeypatch):  # noqa: F811
    p, repo, c1, plane = world
    pl = plane(VM())
    baseline(p, repo, c1, 1)
    calls = []
    monkeypatch.setattr(phase2_repo, "discover", lambda *_a: calls.append(1) or {}["what no shape rule foresaw \udce9"])
    assert [a["action"] for a in pl.workers()["verification"](p.prj)] == ["REPOSITORY_INDEX_FAILED"]
    (rec,) = p.listing("record:repository_index")
    assert rec.data["status"] == "FAILED" and rec.data["reason"].startswith("KeyError")
    assert pl.workers()["verification"](p.prj) == [] and calls == [1]                        # not tried again on this baseline
    report, _comps, why = pl.repository.impact_of("tsk_1", c1, repo)
    assert report is None and "FAILED" in why                                                # full scope, never an empty analysis
    monkeypatch.undo()
    (repo / CI).parent.mkdir(parents=True)
    (repo / CI).write_text(MATRIX)
    (repo / "table.py").write_text(SUM)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "a dynamic matrix")
    baseline(p, repo, git(repo, "rev-parse", "HEAD"), 2)
    assert [a["action"] for a in pl.workers()["verification"](p.prj)] == ["REPOSITORY_INDEXED"]
