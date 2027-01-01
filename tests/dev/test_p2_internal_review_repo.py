"""Findings of the internal review on phase 2's repository, trace and constraint code: each defect as it was found, with the real
fault beside it that must still be caught."""
import json
import os
import subprocess
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.arch.api import read_pdf
from asmh.core.api import ValidationError, new_id, record_digest
from asmh.repo.api import build_index, diff_change, discover, language_symbols
from asmh.repo.coverage import changed_since
from asmh.repo.sources import UNKNOWN as UNKNOWN_SOURCE
from asmh.repo.sources import language
from asmh.req.constraint_graph import NOT_SHOWN, CheckEvidence, diff_evidence, run_checker
from asmh.sched import phase2_repo
from asmh.sched.integration.githost import TRAILER, GitHost
from asmh.sched.integration.plane import VerificationPlane
from asmh.sched.phase2 import Phase2
from asmh.sched.phase2_constraints import Change, ConstraintControl, derived, tree_texts
from asmh.sched.phase2_trace import SYMBOLS, TraceControl
from asmh.thread.trace_builder import python_symbols
from asmh.verify import behaviour as B
from asmh.verify import mutation as MU
from asmh.verify.service import ExecResult, ExecutorUnavailable
from tests.dev import test_integration_flow as IF
from tests.dev.pdf_fixture import classic, objects, pdf, show
from tests.dev.repo_fixture import git, make_repo
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_repo import VM, baseline, world  # noqa: F401
from tests.dev.test_verify_worker import pl  # noqa: F401


class Idle(VM):
    """An executor that runs nothing: these tests are about what the index and the impact analysis read, not about the commands."""
    def __init__(self):
        self.image, self.argv = "asmh-idle:t", []

    def identity(self):
        return {"image": self.image, "image_id": "sha256:" + "0" * 64, "isolation": self.label}

    def build(self, workspace, command, timeout_s, out=None):
        return ExecResult(0, False, None, "")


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
    assert got["verdict"] == "FAIL" and "no way CLOSED -> SUSPENDED" in got["why"], got


def test_a_state_of_another_object_that_nobody_looked_at_is_no_missing_transition():
    """User 2 went over REVIEW, whose answer had no body; a way the machine doesn't have at all still fails."""
    machine = {"id": "IF-USER", "kind": "STATE_MACHINE", "signature": {"transitions": ["ACTIVE -> REVIEW", "REVIEW -> SUSPENDED", "SUSPENDED -> ACTIVE", "SUSPENDED -> CLOSED"]}}
    contract = B.with_machine({"interfaces": ["IF-USER"], "contract": REACTIVATE}, [machine])
    right = ((1, "SUSPENDED"), (1, "ACTIVE"))
    assert transition(contract, users(*right, (2, "ACTIVE"), (2, "SUSPENDED")))["verdict"] == "PASS"
    assert transition(contract, users(*right, (2, "ACTIVE"), (2, "SUSPENDED"), (2, "CLOSED"), (2, "ACTIVE")))["verdict"] == "FAIL"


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
    pl = plane(Idle())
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


# ------------------------------------------------------------------------------------------------ P2A-07: bytes that are no UTF-8
LATIN = "# -*- coding: latin-1 -*-\n# caf\xe9\ndef hello():\n    return {}\n"
ODD = b"docs/caf\xe9.txt"


def commit(repo, message="m", **files):
    """The commit that writes ``files`` ({name: text}, Latin-1) with a Latin-1 ``message``."""
    for name, text in files.items():
        (repo / name).write_bytes(text.encode("latin-1"))
    git(repo, "add", "-A")
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-q", "-F", "-"],
                   input=message.encode("latin-1"), check=True)
    return git(repo, "rev-parse", "HEAD")


def ruled(evidence, name, kind, **params):
    """The verdict of one checker of the constraint graph."""
    return run_checker({"id": "CON-1", "version": 1, "check_kind": "RULE", "evidence_type": kind, "checker": {"name": name, "params": params}}, evidence)["verdict"]


def storable(value):
    json.dumps(value, ensure_ascii=False).encode()
    return value


def test_a_change_of_a_latin_1_file_is_read_line_by_line(world):  # noqa: F811
    p, repo, _c1, plane = world
    c = commit(repo, **{"legacy.py": LATIN.format(1)})
    ru = plane(Idle()).repository
    baseline(p, repo, c, 1)
    assert [a["action"] for a in ru.step(p.prj)] == ["REPOSITORY_INDEXED"]
    c2 = commit(repo, **{"legacy.py": LATIN.format(2) + "# na\xefve\n"})
    assert set(diff_change(repo, c, c2).lines) == {"legacy.py"}
    report, _comps, why = ru.impact_of("tsk_1", c2, repo)
    assert why is None and "legacy.py" in json.dumps(report["change"]), (why, report)
    storable(report)


def test_a_file_name_that_is_no_utf_8_has_one_storable_name_and_asks_for_the_full_suite(world):  # noqa: F811
    p, repo, _c1, plane = world
    (repo / "docs").mkdir()
    odd = repo / ODD.decode("utf-8", "surrogateescape")
    odd.write_text("one\n")
    c = commit(repo)
    ru = plane(Idle()).repository
    baseline(p, repo, c, 1)
    assert [a["action"] for a in ru.step(p.prj)] == ["REPOSITORY_INDEXED"]
    odd.write_text("two\n")
    c2 = commit(repo)
    name = "docs/caf\\xe9.txt"
    assert set(diff_change(repo, c, c2).lines) == {name} and changed_since(repo, c, c2) == {name} == set(diff_evidence(str(repo), c, c2))
    report, _comps, why = ru.impact_of("tsk_1", c2, repo)
    assert why is None and report["verification_scope"] == "FULL_SUITE", (why, report)
    storable([p.listing("record:impact_analysis")[0].data["status"], report, why, build_index(repo, c2).to_record()])
    assert ruled(CheckEvidence(changed=diff_evidence(str(repo), c, c2)), "path_filter", "DIFF", deny=["docs/*"]) == "FAIL"


def test_a_merge_is_found_by_its_trailer_beside_a_message_that_is_no_utf_8(tmp_path):
    repo = tmp_path / "r"
    make_repo(repo, {"a.py": "x = 1\n"})
    git(repo, "branch", "-M", "main")
    host = GitHost(repo)

    def onto(message):
        """A commit on main with exactly these bytes, as a program that writes its own objects leaves it (`git commit` would convert them)."""
        raw = subprocess.run(["git", "-C", str(repo), "cat-file", "commit", "HEAD"], capture_output=True, check=True).stdout
        lines = [ln for ln in raw.split(b"\n\n")[0].split(b"\n") if not ln.startswith(b"parent")]
        lines.insert(1, b"parent " + git(repo, "rev-parse", "HEAD").encode())
        sha = subprocess.run(["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin"], capture_output=True, check=True,
                             input=b"\n".join(lines) + b"\n\n" + message.encode("latin-1")).stdout.decode().strip()
        git(repo, "update-ref", "refs/heads/main", sha)
        return sha
    merged = onto(f"caf\xe9\n\n{TRAILER}: int_1\n")
    onto("na\xefve")
    assert host.merge_commit_for("main", "int_1") == merged and host.trailer(merged) == "int_1"
    assert host.merge_commit_for("main", "int_2") is None


@pytest.mark.parametrize("where", ["diff_change", "analyse", "k5"])
def test_whatever_the_analysis_raises_refuses_it_and_the_task_is_verified_in_full(world, monkeypatch, where):  # noqa: F811
    p, repo, c1, plane = world
    ru = plane(Idle()).repository
    baseline(p, repo, c1, 1)
    ru.step(p.prj)
    monkeypatch.setattr(phase2_repo, where, lambda *_a, **_k: b"\xe9".decode())
    report, comps, why = ru.impact_of(new_id("tsk"), c1, repo)
    assert (report, comps) == (None, {}) and "refused: UnicodeDecodeError" in why
    (rec,) = p.listing(f"record:{phase2_repo.IMPACT_RECORD}")
    assert rec.data["status"] == "REFUSED" and "UnicodeDecodeError" in rec.data["reason"]


@pytest.fixture
def two(pl, monkeypatch):  # noqa: F811
    """A verification worker with two requests of a build task, and what each turn's jobs were asked."""
    _, t = IF.to_implementation(pl.p)
    pl.p.tick()
    pl.to_verifying(t)
    (r,) = pl.vc.pending(pl.p.prj)
    monkeypatch.setattr(pl.vc, "pending", lambda _pid: [r, r])

    def turn(*ends):
        ends, asked = iter(ends), []

        def job(request):
            asked.append(request)
            end = next(ends)
            if isinstance(end, Exception):
                raise end
            return end
        try:
            return pl.vc.work(pl.p.prj, build_job=job), len(asked)
        except Exception as e:
            return e, len(asked)
    return turn


def test_a_task_whose_job_raises_does_not_take_the_next_ones_turn(two):
    got, asked = two(UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "invalid"), None)
    assert asked == 2 and [a["action"] for a in got] == ["ERROR", "WAITING"] and "UnicodeDecodeError" in got[0]["reason"]
    storable(got)
    got, asked = two(KeyError("\udce9"), None)
    assert asked == 2 and storable(got)[0]["action"] == "ERROR"


def test_an_outage_of_the_machine_is_still_the_rounds_error(two):
    """Not a fact of one task: the round reports it (asmh.evals.conductor), and no task is charged with it."""
    down = ExecutorUnavailable("no docker")
    assert two(down, None) == (down, 2)                   # raised once the other tasks had their turn (SW2-05)
    full = OSError(28, "No space left on device")
    assert two(full, None) == (full, 2)


# ------------------------------------------------------------------------------------------------ P2B-06: what a shell script ran
def said(script, name="command_presence", **params):
    argv = script if isinstance(script, list) else ["bash", "-lc", script]
    return ruled(CheckEvidence(commands=[{"seq": 1, "argv": argv}]), name, "TRAJECTORY", **params)


def ran(script, command):
    return said(script, command=command, present=True)


def banned(script, command):
    return said(script, command=command, present=False)


@pytest.mark.parametrize("script,want", [
    ("pytest -q", "PASS"), ("cd web && pytest", "PASS"), ("pytest || true", "PASS"), ("make; pytest", "PASS"), ("(cd web && pytest)", "PASS"),
    ("A=1 timeout -s KILL 60 pytest 2>&1 | tail -3", "PASS"), ("make &&\n  true\npytest", "PASS"), ("echo a#b; pytest", "PASS"),
    ("if [ -f x ]; then make; fi; pytest", "PASS"), ("true && pytest", "PASS"), ("python -X dev -m pytest", "PASS"),
    # a comment and quoted words are no commands
    ("echo ok # then run pytest", "FAIL"), ("# pytest\ntrue", "FAIL"), ("echo 'ok; pytest' \\; pytest", "FAIL"), ("command -v pytest", "FAIL"),
    # whether it ran, the log does not say
    ("false && pytest", "UNKNOWN"), ("make && pytest", "UNKNOWN"), ("true || pytest", "UNKNOWN"), ("if make; then pytest; fi", "UNKNOWN"),
    ("for t in a b; do pytest $t; done", "UNKNOWN"), ("t() { pytest; }", "UNKNOWN"), ("exit 0; pytest", "UNKNOWN"),
    ("set -e; make; pytest", "UNKNOWN"), ("case $1 in a) pytest;; esac", "UNKNOWN"), ("make && (cd web; pytest)", "UNKNOWN"),
    # what this reader cannot read proves nothing
    ("eval \"$x\"", "UNKNOWN"), ("echo 'open", "UNKNOWN"), ("sh <<E\npytest\nE", "UNKNOWN")])
def test_a_command_is_present_when_it_surely_ran(script, want):
    assert ran(script, "pytest") == want


@pytest.mark.parametrize("script", [
    "git -C sub push", "git -c push.default=current push origin", "git --git-dir=.git --work-tree . push", "git --git-dir .git --no-pager push", "/usr/bin/git -C a -C b push>log",
    "make && git push", "false && git push", "make || git push", "if make; then git push; fi", "p() { git push; }; p", "case $1 in a) git push;; esac",
    "sudo -u ci git push", "env -u HOME git -C a push", "env - git push", "env - -u X A=1 git push", "env -i git push", "echo $(git -C a push)", "echo \"`git push`\"", "echo a # b\ngit push", "x=1 git push", "nice -n 5 git push", "exit 0; git push"])
def test_a_forbidden_command_is_seen_however_it_is_written(script):
    assert banned(script, "git push") == "FAIL"
    assert banned(["git", "-C", "sub", "push"], "git push") == "FAIL"


@pytest.mark.parametrize("script,want", [
    ("git -C push status", "PASS"), ("git -c alias=push log", "PASS"), ("git log # git push", "PASS"), ("echo 'a && git push'", "PASS"), ("git commit -m 'x; git push'", "PASS"),
    ("echo $((1 + 2)) >git", "PASS"), ("git log > push", "PASS"),
    ("git -c alias.p=push p", "UNKNOWN"), ("echo $(cat x | sh)", "UNKNOWN"), ("$TOOL push", "UNKNOWN")])
def test_a_ban_is_kept_only_when_everything_was_read(script, want):
    assert banned(script, "git push") == want


@pytest.mark.parametrize("script", [
    "uv run pytest -q", "poetry run pytest", "coverage run -m pytest", "npx pytest", "xvfb-run -a pytest", "tox -e py -- pytest", "python -m coverage run -m pytest",
    "find . -name x -exec pytest {} +", "python -c 'import os; os.system(\"pytest -q\")'"])
def test_a_launcher_that_is_given_the_command_is_a_question_and_the_answer_names_the_call(script):
    assert ran(script, "pytest") == banned(script, "pytest") == "UNKNOWN"
    ev = CheckEvidence(commands=[{"seq": 1, "argv": ["bash", "-lc", script]}])
    why = run_checker({"id": "CON-1", "version": 1, "check_kind": "RULE", "evidence_type": "TRAJECTORY",
                       "checker": {"name": "command_presence", "params": {"command": "pytest"}}}, ev)["evidence"][0]
    assert why.startswith(NOT_SHOWN) and "seq 1" in why and "call 'pytest' itself" in why
    assert ran(script + "\npytest", "pytest") == "PASS"                                      # the way on


@pytest.mark.parametrize("script", [
    "find . -exec git push {} \\;", "flock f git -C a push", "trap 'git push' EXIT", "parallel git push", "alias g='git push'; g", "watch -n 5 'git push'",
    "npx -c 'git push'", "git grep --open-files-in-pager='git push' x", "rg --pre 'git push' x"])
def test_a_ban_is_not_kept_by_handing_the_command_to_somebody_else(script):
    assert banned(script, "git push") == "UNKNOWN"


@pytest.mark.parametrize("script,command", [
    ("pip install pytest", "pytest"), ("python -m pip install pytest", "pytest"), ("uv add --dev pytest", "pytest"), ("apt-get -y install curl", "curl"),
    ("which pytest", "pytest"), ("echo git push", "git push"), ("git commit -m 'never git push from here'", "git push"), ("rg 'git push' docs", "git push"),
    ("grep -rn 'git push' . | head", "git push"), ("cat pytest.ini tests/pytest.py", "pytest"), ("git stash push", "git push"), ("python tests/run_pytest.py", "pytest")])
def test_words_that_are_certainly_not_run_decide_the_rule(script, command):
    assert ran(script, command) == "FAIL" and banned(script, command) == "PASS"


def test_a_launcher_leaves_arguments_and_sequences_open():
    def arg(script, required=True):
        return said(script, "command_arg_check", command="pytest", arg="-x", required=required)
    assert arg("pytest -x; uv run pytest") == arg("pytest; uv run pytest -x", required=False) == "UNKNOWN"
    assert arg("pytest; uv run pytest -x") == "FAIL" and arg("pytest -x; pip install pytest") == "PASS"

    def order(script):
        return said(script, "action_sequence", sequence=["pytest", "git commit"])
    assert order("uv run pytest; git commit -m x") == "UNKNOWN" and order("pip install pytest; git commit -m x") == "FAIL"
    assert order("pytest; git commit -m x; uv run pytest") == "PASS"


def test_arguments_and_sequences_ask_for_runs_that_surely_happened():
    def arg(script, required=True):
        return said(script, "command_arg_check", command="git push", arg="--dry-run", required=required)
    assert arg("git -C a push --dry-run") == "PASS" and arg("make && git push --dry-run") == "UNKNOWN"
    assert arg("git -C a push") == arg("make && git push") == "FAIL" == arg("make && git push --dry-run", required=False)
    assert arg("git push # --dry-run") == "FAIL"

    def order(script):
        return said(script, "action_sequence", sequence=["make", "git commit"])
    assert order("make; git -C a commit -m x") == "PASS" and order("make && git commit -m x") == "UNKNOWN"
    assert order("git commit -m x; make") == order("make # git commit") == "FAIL"


# ------------------------------------------------------------------------------------------------ P2A-08: a doubt about one line of a PDF
WHITE, BLACK = b"1 g ", b"0 g "
FAR = "claims are kept for 10 years"
BULLET = b"<</Type/Font/Subtype/Type1/BaseFont/ZapfDingbats>>"
MARKED = {                                                   # what is drawn at and around the line at height 700 -> its doubt
    "painted over": show("limit 300") + b"40 690 200 30 re f " + BLACK,
    "painted over ": show("limit 300") + b"82 690 20 30 re f " + b"40 690 200 30 re f " + BLACK,
    "painted over  ": show("limit 300") + b"50 704 m 120 704 l S ",
    "a line through it": b"1 0 0 RG 50 704 m 120 704 l S " + show("limit 300"),
}


def two_fonts(content, second=BULLET):
    o = objects(content, more={6: second})
    o[3] = o[3].replace(b"/F1 5 0 R", b"/F1 5 0 R/F2 6 0 R")
    return classic(o)


def doubts(body, words):
    found, why = read_pdf(body).about(words)
    assert found, (words, read_pdf(body))
    return " ".join(why)


@pytest.mark.parametrize("why", MARKED)
@pytest.mark.parametrize("first", [True, False])
def test_a_doubt_about_some_letters_is_about_their_line_only(why, first):
    far = show(FAR, 50, 500)
    body = pdf(far + MARKED[why] + show("of a manager", 300) if first else MARKED[why] + show("of a manager", 300) + far)
    assert doubts(body, FAR) == ""
    assert why.strip() in doubts(body, "limit 300") and why.strip() in doubts(body, "of a manager")             # its line, wherever on it
    assert why.strip() in doubts(body, f"{FAR} limit 300" if first else f"300 of a manager {FAR}")              # a statement that runs through it
    assert not read_pdf(body).certain


def test_a_symbol_without_a_width_is_a_doubt_of_its_line_only():
    item = b"BT /F2 12 Tf 50 600 Td (l) Tj /F1 12 Tf ( one item) Tj 0 -40 Td (the next line) Tj ET "
    body = two_fonts(show("limit 500", 50, 700) + item + show("beside it", 300, 600) + show(FAR, 50, 500))
    assert doubts(body, "limit 500") == doubts(body, "the next line") == doubts(body, FAR) == ""
    assert "not known" in doubts(body, "one item") and "not known" in doubts(body, "beside it")


def test_what_follows_a_letter_without_a_width_stands_at_a_place_nobody_knows():
    # raised on its line, in another font and another text object of the same line matrix: still behind that letter
    raised = b"BT /F2 12 Tf 50 600 Td (l) Tj /F1 12 Tf 40 Ts (limit 500) Tj 0 Ts ET "
    assert "not known" in doubts(two_fonts(raised), "limit 500")
    # a line that runs up the page crosses the height of every other line
    upwards = b"BT /F2 12 Tf 0 1 -1 0 30 100 Tm (l) Tj /F1 12 Tf (and so on) Tj ET "
    assert "not known" in doubts(two_fonts(upwards + show(FAR, 50, 500)), FAR)


def test_marks_all_over_a_page_are_a_doubt_about_the_page():
    many = b"".join(show("x", 50, 20 + 2 * n, 4) + b"49 %d m 60 %d l S " % (21 + 2 * n, 21 + 2 * n) for n in range(320))
    assert "painted over" in doubts(pdf(many + show(FAR, 300, 750)), FAR)


def test_text_nobody_may_see_and_a_font_the_file_does_not_have_stay_doubts_of_the_page():
    far = show(FAR, 50, 500)
    assert "background" in doubts(pdf(far + WHITE + show("limit 300") + BLACK), FAR)
    assert "too small" in doubts(pdf(far + show("limit 300", 50, 700, 1)), FAR)
    assert "not known" in doubts(two_fonts(far + b"BT /F3 12 Tf 50 700 Td (limit 300) Tj ET "), FAR)


# ------------------------------------------------------------------------------------------------ follow-ups of P2B-05 and P2A-07
def test_the_jobs_judge_a_state_test_with_the_transitions_of_its_machine():
    from asmh.verify.build_jobs import stated_contracts
    kept = {"id": "OB-1", "tier": 2, "interfaces": ["IF-USER"], "contract": REACTIVATE}
    got = dict(stated_contracts({"test_obligations": [kept, {**kept, "id": "OB-2", "interfaces": []}], "interfaces": [USERS]}))
    assert got["OB-1"] == B.with_machine(kept, [USERS]) != REACTIVATE and got["OB-2"] == REACTIVATE


def test_every_reader_of_a_commit_message_reads_one_that_is_no_utf_8(tmp_path):
    from asmh.context import warmstart
    from asmh.core import checkpoints
    from asmh.req.api import commit_message
    from asmh.verify import service
    d = tmp_path / "latin"
    make_repo(d, {"a.txt": "one\n"})
    raw = subprocess.run(["git", "-C", str(d), "cat-file", "commit", "HEAD"], capture_output=True, check=True).stdout
    sha = subprocess.run(["git", "-C", str(d), "hash-object", "-t", "commit", "-w", "--stdin"], capture_output=True, check=True,
                         input=raw.split(b"\n\n")[0] + b"\n\n" + "caf\xe9 ge\xf6ffnet".encode("latin-1")).stdout.decode().strip()
    git(d, "update-ref", "HEAD", sha)
    want = "caf\\xe9 ge\\xf6ffnet"
    log = ("log", "-1", "--format=%B")
    assert commit_message(d, "HEAD").strip() == want
    assert checkpoints._git(d, *log).strip() == want
    assert service._git(d, *log).strip() == want
    assert warmstart._git(d, *log).strip() == want
    # asmh/adapters/workspaces.py reads an agent's repository through agent_repository now, which gives bytes: nothing there decodes a message


# ------------------------------------------------------------------------------------------------ equal faults: the trace and the phase 2 round
ODD_FILES = {"nul.py": "x = 1\0\n", "deep.py": "x = " + "+".join(["1"] * 60000) + "\n", "surrogate.py": "x = '\udce9'\n", "broken.py": "def (:\n"}


def test_an_odd_python_file_has_no_symbols_and_is_named_and_the_others_are_read():
    good, unread = {"a.py": "def f(x):\n    return x\n", "z.py": "class Z:\n    def g(self):\n        pass\n"}, {}
    rows = python_symbols({**good, **ODD_FILES}, "", unread)
    assert [r["id"] for r in rows] == ["a.py::f", "z.py::Z", "z.py::Z.g"] and rows == python_symbols(good, "")
    assert set(unread) == set(ODD_FILES) and all(storable(w) and w for w in unread.values())
    assert python_symbols({**good, **ODD_FILES}, "") == rows                       # who does not ask is not stopped either


def test_the_symbol_record_of_a_tree_names_the_file_nobody_read(world):  # noqa: F811
    p = world[0]
    ctl = TraceControl(p.cp)
    base = {"tree": "a" * 40, "commit": "b" * 40}
    ctl._symbols(p.prj, base, {"a.py": "def f():\n    pass\n", "deep.py": ODD_FILES["deep.py"]}, {"coverage": {}, "tests": {}, "attempt": None})
    rec = record(p, ctl)
    assert set(rec["symbols"]) == {"a.py::f"} and set(rec["unread"]) == {"deep.py"}
    ctl._symbols(p.prj, {**base, "tree": "c" * 40}, {"a.py": "x = 1\n"}, {"coverage": {}, "tests": {}, "attempt": None})
    assert "unread" not in record(p, ctl)


def test_a_file_name_that_is_no_utf_8_does_not_stop_the_trace(world, tmp_path):  # noqa: F811
    d = tmp_path / "tree"
    d.mkdir()
    for name, text in ((b"caf\xe9.py", "def f():\n    pass\n"), ("na\xefve.py".encode(), "def g():\n    pass\n")):
        with open(os.path.join(os.fsencode(d), name), "w") as f:
            f.write(text)
    files = tree_texts(d)
    assert set(files) == {"caf\\xe9.py", "na\xefve.py"}                            # the name git's listing gives (git_text)
    p = world[0]
    ctl = TraceControl(p.cp)
    ctl._symbols(p.prj, {"tree": "a" * 40, "commit": "b" * 40}, files, {"coverage": {}, "tests": {}, "attempt": None})
    assert set(record(p, ctl)["symbols"]) == {"caf\\xe9.py::f", "na\xefve.py::g"}


def record(p, ctl):
    with p.store.read() as u:
        return dict(u.projections.get(f"record:{SYMBOLS}", derived("art", SYMBOLS, p.prj)).data)


class Round(Phase2):
    """The phase 2 worker with two requests whose merge tree passed, one that did not and one that is merged. ``fails``: part -> error."""

    def __init__(self, **fails):
        def mr(i, status="AUTHORISED", outcome="PASS"):
            return SimpleNamespace(id=i, task=f"t-{i}", status=status, requested_commit="c", integration=SimpleNamespace(
                record={"outcome": outcome, "tree": f"tree-{i}"}))
        self.fails, self.turns = fails, []
        rows = [mr("mr-2"), mr("mr-1", "AWAITING_VERIFICATION"), mr("mr-3", outcome="FAIL"), mr("mr-4", "MERGED")]
        host = SimpleNamespace(export_tree=lambda tree, to: to)
        self._controllers = {"p": SimpleNamespace(host=host, project_requests=lambda: {m.id: m for m in rows})}
        self.constraints = SimpleNamespace(check=lambda pid, m, *a, **k: self.turn(f"constraints:{m.id}")[0])
        self.gates = SimpleNamespace(check=lambda pid, m, *a: self.turn(f"gates:{m.id}"), publish=None)
        self.counted = {}
        self.cp = SimpleNamespace(trace_maintainer=lambda: SimpleNamespace(step=lambda pid: self.turn("trace")), waits=SimpleNamespace(
            observe=lambda pid, key, why: self.counted.update({key: why}), clear=lambda pid, key: self.counted.pop(key, None)))
        self.package = SimpleNamespace(step=lambda pid: self.turn("package"))

    def files(self, host, tree):
        return {}

    def turn(self, name):
        self.turns.append(name)
        if name in self.fails:
            raise self.fails[name]
        return [{"action": name}]


ALL = ["constraints:mr-1", "gates:mr-1", "constraints:mr-2", "gates:mr-2", "trace", "package"]


def test_a_round_checks_every_request_then_the_trace_and_the_package():
    r = Round()
    assert [a["action"] for a in r.work("p")] == r.turns == ALL


@pytest.mark.parametrize("error, action", [(RecursionError("caf\udce9"), "ERROR"), (KeyError("x"), "ERROR"), (ValidationError("no such design"), "WAITING")])
@pytest.mark.parametrize("part, of", [("constraints:mr-1", {"merge_request": "mr-1", "task": "t-mr-1"}), ("gates:mr-1", {"merge_request": "mr-1", "task": "t-mr-1"}),
                                      ("trace", {"step": "trace"}), ("package", {"step": "package"})])
def test_what_one_request_or_step_raises_takes_no_others_turn(part, of, error, action):
    r = Round(**{part: error})
    out = r.work("p")
    (mine,) = [a for a in out if "reason" in a]
    assert mine == {**of, "action": action, "reason": mine["reason"]} and type(error).__name__ in mine["reason"] and storable(mine)
    others = [x for x in ALL if x != part and not (part.endswith("mr-1") and x.endswith("mr-1"))]
    assert [a["action"] for a in out if a is not mine and a["action"] in others] == others
    assert r.counted == ({f"phase2-step:{part}": f"the {part} step of the integrated product fails: {mine['reason']}"} if "step" in of else {})      # FR-03-4


@pytest.mark.parametrize("outage", [ExecutorUnavailable("no engine"), OSError("disk full"), subprocess.TimeoutExpired("git", 1)])
def test_an_outage_is_the_rounds_error_after_the_others_had_their_turn(outage):
    r = Round(**{"gates:mr-1": outage})
    with pytest.raises(type(outage)):
        r.work("p")
    assert r.turns == ALL


# ---------------------------------------------------------------- SW1-13: a common file that is no source stops no size count
@pytest.mark.parametrize("path", "prisma/schema.prisma Caddyfile crontab notes.org a.styl fixtures/sample.ics fixtures/mail.eml po/de.mo etc/hosts i18n/de.ftl "
                         "a.vtt track.gpx a.har a.drawio a.kml a.vcf a.srt a.rest a.timer a.desktop a.dist a.rng x.approved".split())
def test_a_common_file_that_holds_no_source_is_known_as_that(path):
    assert language(path, "key value\nother text\n") is None


def test_source_of_the_newly_known_kinds_is_counted_and_an_unknown_one_stays_unknown():
    assert [language(p, "a = 1\n") for p in ("docs/api.wsgi", "infra/main.tf", "x.hcl", "suite.robot")] == ["python", "hcl", "hcl", "robot"]
    assert language("a.zzz", "a = 1\n") == language("tool", "make\nclean\n") == UNKNOWN_SOURCE


def test_a_dictionary_is_data_and_a_script_of_bare_commands_is_not():
    words = "apple\nbread\ncat\ndoor\negg\nfish\ngoat\nhouse\nice\njam\n"
    assert language("data/words", words) is None
    assert language("data/words", "\n".join(reversed(words.split()))) == language("run", "build\nclean\ntest\n") == UNKNOWN_SOURCE


# ------------------------------------------------------------------------------------------------ final review: FR-04-2, FR-04-3
@pytest.mark.parametrize("bare", [True, False])
def test_the_products_attributes_do_not_make_a_change_smaller(tmp_path, bare):
    """FR-04-2 (FR-CN-03): with `* -diff` every changed file counted as one line."""
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path / "w"), "-c", "user.name=a", "-c", "user.email=a@b", *a], check=True, capture_output=True, text=True).stdout.strip()      # noqa: E731
    (tmp_path / "w").mkdir()
    git("init", "-q")
    heads = []
    for n in (1, 500):
        (tmp_path / "w/.gitattributes").write_text("* -diff\n*.py binary\n")
        (tmp_path / "w/a.py").write_text("".join(f"x{i} = {n}\n" for i in range(n)))
        git("add", "-A")
        git("commit", "-qm", "a")
        heads.append(git("rev-parse", "HEAD"))
    if bare:
        subprocess.run(["git", "clone", "-q", "--bare", str(tmp_path / "w"), str(tmp_path / "b")], check=True)
    got = diff_evidence(str(tmp_path / ("b" if bare else "w")), *heads)
    assert (got["a.py"]["added"], got["a.py"]["removed"]) == (500, 1)


@pytest.mark.parametrize("why,start,way_on", [(NOT_SHOWN + "seq 1: 'uv run pytest'", "UNREADABLE", "run a required command by itself"),
                                              ("no verifier test outcome", "UNVERIFIABLE", "")])
def test_what_the_tool_calls_do_not_show_goes_back_to_the_builder(monkeypatch, why, start, way_on):
    """FR-04-3: nobody but the builder can show it, and nobody was asked."""
    CHANGE = Change("t", "x", "c", "b")
    cons = [{"id": "CON-1", "version": 1, "priority": "MANDATORY"}]
    ev = {"strict_all_mandatory": "FAIL", "candidate": {"source_commit": "c"}, "results": [{"constraint": {"id": "CON-1", "version": 1}, "verdict": "UNVERIFIABLE", "evidence": [why]}]}
    rows = {"t": {"project_id": "P"}, "e": {"project_id": "P", "change": CHANGE._asdict(), "evaluation": ev, "digest": record_digest(ev), "set_digest": ConstraintControl._set_digest(cons),
                                                      "facts": {"calls": "what the runs did"}}}
    u = SimpleNamespace(projections=SimpleNamespace(get=lambda _k, i: SimpleNamespace(data=rows[i])))
    c = object.__new__(ConstraintControl)
    c.cp = SimpleNamespace(store=SimpleNamespace(read=lambda: nullcontext(u)))
    monkeypatch.setattr(ConstraintControl, "applicable", lambda *_a: cons)
    monkeypatch.setattr(ConstraintControl, "_evaluation_id", lambda *_a: "e")
    monkeypatch.setattr(ConstraintControl, "_facts", lambda *_a: {"calls": "what the runs did"})
    got = c.graph_of(CHANGE)
    assert got.startswith(start) and way_on in got
