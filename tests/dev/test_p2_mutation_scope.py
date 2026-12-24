"""Owner decision 8 of 2026-12-24 (FR-VR-05, LLD C13.4): on an EXISTING repository level 3 mutates the lines the task changed and the
code the impact report names, and the evidence records the scope.

What it trusts: baseline 0 as the integration controller recorded it (the repository existed before the project), the repository
indexer's index of the current baseline, and its impact analysis of exactly this change. No agent writes any of them. What the
own tests executed (the coverage map) is the word of the candidate's process: a false map can make an analysis COMPLETE, but the
changed lines are always in the scope. Probed: no analysis (absent), a scope without lines (empty), a scope of another commit
(older copy), an intake record somebody else wrote (altered), and the merge tree and the system run (alternate paths)."""
from __future__ import annotations

import copy
from dataclasses import replace

import pytest

from asmh.core.api import new_id
from asmh.repo.api import CoverageMap, analyse, build_index, diff_change, mutation_scope
from asmh.verify import mutation as MU
from asmh.verify.api import VerificationPlan
from asmh.verify.attempts import attempt_mutation
from asmh.verify.integration import verify_merge_tree
from asmh.verify.signed_evidence import _mutation_note
from tests.dev import test_integration_flow as IF
from tests.dev.repo_fixture import git, make_repo
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_phase2_repo import ICTL, VM, baseline, world  # noqa: F401
from tests.dev.test_verify_mutation import STRONG, WEAK, store_with
from tests.dev.test_verify_service import BUILDER, GOOD, needs_grader, plan
from tests.dev.test_verify_service import make_repo as verify_repo

WHO = {"principal": {"id": "asmh-repository-indexer", "kind": "service"}}
FILES = {"app/__init__.py": "",
         "app/base.py": "def low(a):\n    return a + 1\n\n\ndef other(a):\n    return a * 7\n",
         "app/user.py": "from app.base import low\n\n\ndef idle(a):\n    return a - 5\n\n\ndef high(a):\n    return low(a) * 3\n",
         "app/far.py": "def far(a):\n    return a * 9\n",
         "tests/test_user.py": "from app.user import high\n\n\ndef test_high():\n    assert high(1) == 6\n"}


def _change(root, path, text):
    base = git(root, "rev-parse", "HEAD")
    (root / path).write_text(text)
    git(root, "commit", "-qam", "change")
    return base, git(root, "rev-parse", "HEAD")


def _scope(tmp_path, covered=True, new=None):
    root = tmp_path / "r"
    base = make_repo(root, FILES)
    ix = build_index(root, base)
    cov = CoverageMap.from_executed({"tests/test_user.py::test_high": ["app/user.py::high", "app/base.py::low"]}, ix) if covered else None
    _b, head = _change(root, "app/base.py", new or "# one\n# two\n" + FILES["app/base.py"].replace("a + 1", "a + 2"))
    git(root, "checkout", "-q", "--detach", base)
    rep = analyse(ix, diff_change(root, base, head), project_id=new_id("prj"), produced_by=WHO, root=root, coverage=cov)
    git(root, "checkout", "-q", "--detach", head)
    return ix, root, rep, {f: (root / f).read_text() for f in FILES}, head


def test_the_scope_is_the_changed_lines_and_the_code_the_report_names(tmp_path):
    ix, root, rep, files, head = _scope(tmp_path)
    assert rep["completeness"] == "COMPLETE", rep["uncertainty"]
    s = mutation_scope(ix, root, rep)
    assert s["mode"] == "CHANGED_AND_IMPACTED" and s["head_commit"] == head
    ms, rec = MU.scoped_mutants(MU.generate_mutants, files, 100, s, head)
    hit = {(m.path, m.line) for m in ms}
    assert {("app/base.py", 4), ("app/user.py", 9)} <= hit                      # the change, shifted by its insertion; its caller
    assert not {p for p, _ in hit} & {"app/far.py", "tests/test_user.py"} and ("app/user.py", 5) not in hit
    assert ("app/base.py", 8) not in hit
    assert rec["mode"] == "CHANGED_AND_IMPACTED" and rec["impact_report_digest"].startswith("sha256:")
    assert {p for p, _ in {(m.path, m.line) for m in MU.generate_mutants(files, 100)}} >= {"app/far.py"}      # what it leaves out


def test_only_complete_information_about_exactly_this_change_narrows(tmp_path):
    ix, root, rep, files, head = _scope(tmp_path, covered=False)
    assert rep["completeness"] == "APPROXIMATE"
    s = mutation_scope(ix, root, rep)
    assert s["mode"] == "WHOLE_REPOSITORY" and "MISSING_COVERAGE" in s["reason"] and "lines" not in s
    everything = [(m.path, m.source) for m in MU.generate_mutants(files, 100)]
    good = {"mode": "CHANGED_AND_IMPACTED", "head_commit": head, "lines": {"app/base.py": [[4, 4]]}}
    assert len(MU.scoped_mutants(MU.generate_mutants, files, 100, good, head)[0]) < len(everything)
    for bad in (s, {**good, "head_commit": "0" * 40}, {**good, "lines": {}}, {**good, "lines": None}, {**good, "mode": "X"}, {},
                {**good, "lines": {"app/gone.py": None}}):
        ms, rec = MU.scoped_mutants(MU.generate_mutants, files, 100, bad, head)
        assert [(m.path, m.source) for m in ms] == everything and rec["mode"] == "WHOLE_REPOSITORY" and rec["reason"], bad
    ms, rec = MU.scoped_mutants(MU.generate_mutants, files, 100, None, head)              # a repository ASMH created
    assert [(m.path, m.source) for m in ms] == everything and rec is None
    done = dict(rep, completeness="COMPLETE", uncertainty=[])
    assert mutation_scope(ix, root, done)["mode"] == "CHANGED_AND_IMPACTED"
    for field, value in (("index_fresh", False), ("closure", {**rep["closure"], "fixpoint": False}),
                         ("closure", {**rep["closure"], "cost_limit_hit": True}),
                         ("change", {**rep["change"], "changed_files": ["app/far.py"]}),
                         ("change", {**rep["change"], "base_commit": head})):
        assert mutation_scope(ix, root, {**copy.deepcopy(done), field: value})["mode"] == "WHOLE_REPOSITORY", field


def test_cxx_mutants_stay_in_the_scope():
    src = "int a(int x) {\n  return x + 1;\n}\nint b(int x) {\n  return x * 2;\n}\n"
    got = MU.generate_cxx_mutants({"src/l.cpp": src, "src/m.cpp": src}, 50, {"src/l.cpp": [(4, 6)]})
    assert {(m.path, m.line) for m in got} == {("src/l.cpp", 5)}
    assert {m.path for m in MU.generate_cxx_mutants({"src/l.cpp": src, "src/m.cpp": src}, 50)} == {"src/l.cpp", "src/m.cpp"}


@needs_grader
def test_level_3_judges_the_scope_and_the_run_records_it(tmp_path):
    """The verifier itself: weak tests of the changed function still fail; code nobody changed no longer decides."""
    from asmh.verify.service import DockerExecutor, VerifierService
    far = "\n\ndef far(a, b):\n    return a * 9 + b * 8 - 7 if a > b and a > 3 else a - 11\n"
    repo, sha = verify_repo(tmp_path, GOOD + far)
    end = GOOD.count("\n")
    scope = {"mode": "CHANGED_AND_IMPACTED", "base_commit": "0" * 40, "head_commit": sha}

    def level3(bodies, name, s):
        (tmp_path / name).mkdir()
        r = VerifierService(DockerExecutor(), store_with(bodies), tmp_path / name).verify(
            repo=repo, commit=sha, plan=plan(security_relevant=True, mutation_scope=s), builder=BUILDER, candidate_run="run_a",
            verifying_run="run_v")
        return next(x for x in r.results if x.level == 3), r
    path = next(p for p in ("calc/__init__.py", "calc.py") if (repo / p).is_file())
    s = {**scope, "lines": {path: [[1, end]]}}
    ok, run = level3(STRONG, "a", s)
    assert ok.outcome == "PASS", ok
    m = attempt_mutation(run)
    assert m["scope"]["lines"] == {path: [[1, end]]} and m["killed"] and m["score"] >= m["threshold"]
    assert "CHANGED_AND_IMPACTED" in _mutation_note(run)
    weak, _ = level3(WEAK, "b", s)
    assert (weak.outcome, weak.failure_class) == ("FAIL", "MUTATION_SCORE_LOW"), weak
    whole, run = level3(STRONG, "c", {"mode": "WHOLE_REPOSITORY", "reason": "no impact analysis"})
    assert whole.outcome == "FAIL" and attempt_mutation(run)["scope"]["mode"] == "WHOLE_REPOSITORY"
    none, run = level3(STRONG, "d", None)
    assert none.outcome == "FAIL" and attempt_mutation(run) is None and _mutation_note(run) == ""


def _intake(p, repo, commit, intake, actor=ICTL, key="b0"):
    return p.eng.put_record("verified_baseline", new_id("art"),
                            {"commit": commit, "tree": git(repo, "rev-parse", f"{commit}^{{tree}}"), "sequence": 0, "verified_commit": commit,
                             "target_branch": "main", "evidence": [], "intake": intake}, project_id=p.prj, actor=actor, idempotency_key=key)


@pytest.mark.parametrize("intake,actor,existing", [
    ("BROWNFIELD_BASELINE_INDEX", ICTL, True), ("GREENFIELD_EMPTY_INITIAL_COMMIT", ICTL, False),
    (None, ICTL, False), ("BROWNFIELD_BASELINE_INDEX", IF.SVC, False)])
def test_only_an_accepted_intake_of_an_existing_repository_has_a_scope(world, intake, actor, existing):  # noqa: F811
    p, repo, c1, plane = world
    ru = plane(VM()).repository
    assert ru.existing_repository() is False and ru.mutation_scope("tsk_1", c1, repo) is None              # ABSENT
    _intake(p, repo, c1, intake, actor)
    assert ru.existing_repository() is existing
    (repo / "app/calc.py").write_text("def add(a, b):\n    return b + a\n")
    git(repo, "commit", "-qam", "candidate")
    c2 = git(repo, "rev-parse", "HEAD")
    plan_ = VerificationPlan("tsk_1", "IMPLEMENTATION", "HIGH", ("c",), ("true",))
    job = {"candidate": c2, "repo": repo, "plan": plan_}
    build, system = ru.build_job(lambda r: dict(job)), ru.system_job(lambda r: dict(job))
    req = {"subject": {"id": "tsk_1"}}
    if not existing:
        assert build(req)["plan"] is plan_ and system(req)["plan"] is plan_ and ru.mutation_scope("tsk_1", c2, repo) is None
        return
    s = build(req)["plan"].mutation_scope
    assert s["mode"] == "WHOLE_REPOSITORY" and "no index" in s["reason"]                                   # not indexed yet
    assert system(req)["plan"].mutation_scope["mode"] == "WHOLE_REPOSITORY"
    ru.step(p.prj)
    s = build(req)["plan"].mutation_scope
    assert s["mode"] == "WHOLE_REPOSITORY" and "MISSING_COVERAGE" in s["reason"] and s["head_commit"] == c2   # no coverage map yet


def _security_relevant(job):
    def wrapped(request):
        out = job(request)
        return out and {**out, "plan": replace(out["plan"], security_relevant=True, max_mutants=4)}
    return wrapped


@needs_grader
def test_composed_the_scope_reaches_the_evidence_of_the_task_and_of_the_merge_tree(flow):  # noqa: F811
    """The running plane: the build job it verifies and the merge tree its integration worker verifies each record what level 3
    mutated, in the attempt and in every signed record. The first change adds files the baseline's index does not hold: the whole repository."""
    f = flow()
    _intake(f.p, f.wc, git(f.wc, "rev-parse", "main"), "BROWNFIELD_BASELINE_INDEX")
    f.plane.repository.repo_of = lambda pid: f.host.repo
    f.plane.build_job = _security_relevant(f.plane.build_job)                 # selects level 3 without level 4's human review
    f.verify()
    worker = f.plane.worker
    job = _security_relevant(worker.job_of)(f.task)
    iv = verify_merge_tree(f.host, worker.verifier, project_id=f.p.prj, version=1, created_at=worker.clock(), merge_request=f.mr,
                           task_id=f.task, candidate=f.sha, target_branch="main", plan=job["plan"], builder=job["builder"],
                           candidate_run=job.get("candidate_run"), verifying_run=new_id("run"), expected=job["expected"],
                           mutation_scope_of=worker.mutation_scope_of, **worker._attest(f.plane.integration, job))
    assert iv.attempt_problem is None
    done = {a["subject"]["kind"]: a for a in f.rows("verification_attempt") if a["status"] == "EXECUTED"}
    assert set(done) == {"task", "merge_request"}
    for a in done.values():
        s = a["mutation"]["scope"]
        assert s["mode"] == "WHOLE_REPOSITORY" and "APPROXIMATE" in s["reason"] and s["head_commit"] == a["candidate"], a["mutation"]
        assert a["mutation"]["mutants"] and s["impact_report_digest"].startswith("sha256:")
    signed = [r for r in f.evidence.store(f.p.prj).all_evidence() if r.get("level") == 2]
    assert len(signed) >= 2 and all("level 3 mutation scope WHOLE_REPOSITORY" in r["result"]["details"] for r in signed)
