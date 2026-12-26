"""S1.9.1 verifier service: frozen candidate, clean rebuild in the isolated executor, levels 1 and 2, regression
selection, identity separation. Execution tests use the real isolated executor (Docker + runner image); CI builds
the image, so they never skip there (ASMH_REQUIRE_GRADER / no-skip runner)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest
from asmh.verify.obligations import verification_outcome
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import (DockerExecutor, ExecResult, VerificationPlan, VerifierService, _suite_outcome,
                                 check_separation, declared_tests, freeze, parse_junit, select_levels,
                                 select_regression, snapshot_problems)


def _grader_ready() -> bool:
    try:
        DockerExecutor().identity()
        return True
    except Exception:
        return False


needs_grader = pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the runner image (required in CI)")

PROJECT = "prj_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
C1, C2 = f"{REQ}.AC1", f"{REQ}.AC2"
BUILDER = {"id": "builder", "kind": "agent_role"}
GOOD = "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n"
VISIBLE = "from calc import add\n\n\ndef test_add_small():\n    assert add(1, 1) == 2\n"
PROT1 = b"from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n\n\ndef test_add_neg():\n    assert add(-2, 1) == -1\n"
PROT2 = b"from calc import mul\n\n\ndef test_mul():\n    assert mul(3, 4) == 12\n"


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def make_repo(tmp: Path, calc=GOOD, extra: dict | None = None) -> tuple[Path, str]:
    repo = tmp / "repo"
    (repo / "calc").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "calc" / "__init__.py").write_text(calc)
    (repo / "tests" / "test_calc.py").write_text(VISIBLE)
    for k, v in (extra or {}).items():
        (repo / k).parent.mkdir(parents=True, exist_ok=True)
        (repo / k).write_text(v)
    git(repo.parent, "init", "-q", str(repo))
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "c")
    return repo, git(repo, "rev-parse", "HEAD")


def ptest(criterion, body, oid):
    return {"artifact_type": "ProtectedTest", "schema_version": "1.0.0-draft.3", "project_id": PROJECT, "version": 1,
            "created_at": "2026-12-12T10:00:00Z", "produced_by": {"principal": {"id": "test_author", "kind": "agent_role"}},
            "obligation_id": oid, "criterion": criterion, "requirement": {"id": REQ, "version": 1},
            "interface": "calc", "mode": "IN_PROCESS",
            "contract": {"preconditions": [], "inputs": {}, "trigger": {"kind": "CALL", "ref": "calc"},
                         "expected": {}, "assertions": [{"subject": "r", "operator": "EQUALS", "expected": 1}],
                         "polarity": "POSITIVE", "cleanup": []},
            "body": {"language": "python", "content_digest": bytes_digest(body), "entry": "test"},
            "authoring": {"job_task_id": "tsk_01J00000000000000000000009", "inputs_digest": "sha256:" + "1" * 64,
                          "saw_candidate": False}, "status": "PROPOSED"}


def store():
    s = ProtectedTestStore(PROJECT, lambda: "2026-12-12T10:00:00Z")
    for crit, body, oid in ((C1, PROT1, "TO-ADD"), (C2, PROT2, "TO-MUL")):
        s.admit(CONTROLLER, ptest(crit, body, oid), body, critical=False, approved_criteria=[C1, C2],
                obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    return s


def plan(**kw):
    base = dict(task_id="tsk_01J00000000000000000000001", task_kind="IMPLEMENTATION", risk_class="MEDIUM",
                criteria=(C1, C2), build_command=("python", "-m", "compileall", "-q", "."), timeout_s=60)
    base.update(kw)
    return VerificationPlan(**base)


def run(tmp_path, calc=GOOD, extra=None, **kw):
    repo, sha = make_repo(tmp_path, calc, extra)
    svc = VerifierService(DockerExecutor(), store(), tmp_path / "work")
    (tmp_path / "work").mkdir()
    return svc.verify(repo=repo, commit=sha, plan=plan(**kw), builder=BUILDER, candidate_run="run_a",
                      verifying_run="run_v")


# ------------------------------------------------------------------ pure parts
def test_freeze_is_exact_commit_read_only_and_tamper_evident(tmp_path):
    repo, sha = make_repo(tmp_path)
    (repo / "calc" / "__init__.py").write_text("raise SystemExit\n")          # uncommitted: never enters
    fc = freeze(repo, sha, tmp_path / "snap")
    assert (fc.root / "calc" / "__init__.py").read_text() == GOOD
    assert set(fc.files) == {"calc/__init__.py", "tests/test_calc.py"} and fc.digest.startswith("sha256:")
    assert not os.access(fc.root / "calc" / "__init__.py", os.W_OK) or os.geteuid() == 0
    assert snapshot_problems(fc) == []
    p = fc.root / "calc" / "__init__.py"
    p.chmod(0o644)
    p.write_text("x = 1\n")
    assert snapshot_problems(fc)
    with pytest.raises(ValidationError):
        freeze(repo, "HEAD", tmp_path / "s2")
    with pytest.raises(ValidationError):
        freeze(repo, "0" * 40, tmp_path / "s3")


def test_separation():
    check_separation(CONTROLLER, builder=BUILDER, candidate_run="r1", verifying_run="r2")
    with pytest.raises(PolicyDenied):
        check_separation(BUILDER, builder=BUILDER, candidate_run="r1", verifying_run="r2")
    with pytest.raises(PolicyDenied):
        check_separation(CONTROLLER, builder=CONTROLLER, candidate_run="r1", verifying_run="r2")
    with pytest.raises(PolicyDenied):
        check_separation(CONTROLLER, builder=BUILDER, candidate_run="r1", verifying_run="r1")


@pytest.mark.parametrize("kind,risk,crit,sec,rel,want", [
    ("IMPLEMENTATION", "LOW", True, False, False, (1, 2)), ("REPAIR", "MEDIUM", False, False, False, (1,)),
    ("IMPLEMENTATION", "HIGH", True, False, False, (1, 2, 3, 4)), ("IMPLEMENTATION", "LOW", True, True, False, (1, 2, 3)),
    ("IMPLEMENTATION", "CRITICAL", True, False, True, (1, 2, 3, 4, 5)), ("PLANNING", "LOW", False, False, False, ()),
    ("VERIFICATION_JOB", "LOW", True, False, False, (2,))])
def test_level_selection_follows_c13_4(kind, risk, crit, sec, rel, want):
    assert select_levels(task_kind=kind, risk_class=risk, has_criteria=crit, security_relevant=sec,
                         release_candidate=rel) == want
    with pytest.raises(ValidationError):
        select_levels(task_kind=kind, risk_class="SEVERE", has_criteria=crit)


SHA = "a" * 40
TESTS = ["tests/test_a.py", "tests/test_b.py", "tests/test_c.py"]
COMP = {"tests/test_a.py": "billing", "tests/test_b.py": "billing", "tests/test_c.py": "auth"}


def impact(scope="SELECTED", completeness="COMPLETE", fresh=True, head=SHA, tests=("tests/test_a.py",),
           components=("billing",), cost=False):
    return {"artifact_type": "ImpactAnalysisReport", "schema_version": "1.0.0-draft.3", "project_id": PROJECT,
            "version": 1, "created_at": "2026-12-12T10:00:00Z",
            "produced_by": {"principal": {"id": "asmh-impact", "kind": "service"}},
            "change": {"base_commit": "b" * 40, "head_commit": head, "changed_files": ["billing/x.py"]},
            "index_commit": "b" * 40, "index_fresh": fresh,
            "affected": {"files": ["billing/x.py"], "symbols": [], "components": list(components), "tests": list(tests),
                         "requirements": [], "config_keys": [], "interfaces": []},
            "closure": {"depth_reached": 3, "fixpoint": True, "cost_limit_hit": cost}, "uncertainty": [],
            "completeness": completeness, "verification_scope": scope}


def test_regression_selection(tmp_path):
    from asmh.schemas import k5
    k5().validate("artifacts/impact-analysis-report.schema.json", impact())
    sel = lambda r, **k: select_regression(r, TESTS, COMP, candidate_commit=SHA, **k)  # noqa: E731
    assert sel(impact()).scope == "SELECTED" and sel(impact()).tests == ("tests/test_a.py",)
    e = sel(impact(scope="EXPANDED", completeness="APPROXIMATE"))
    assert e.scope == "EXPANDED" and e.tests == ("tests/test_a.py", "tests/test_b.py")
    for r in (None, impact(scope="FULL_SUITE", completeness="APPROXIMATE"), impact(head="c" * 40),
              impact(cost=True)):
        assert sel(r).scope == "FULL_SUITE" and sel(r).tests == tuple(TESTS)
    assert sel(impact(), release=True).scope == "FULL_SUITE"
    # C08 names tests by node id; an analysis that names none of the candidate's tests selects everything, not nothing
    assert sel(impact(tests=("tests/test_a.py::TestX::test_y", "tests/gone.py::t"))).tests == ("tests/test_a.py",)
    assert sel(impact(tests=())).scope == "FULL_SUITE" == sel(impact(tests=("tests/gone.py",))).scope
    assert sel(impact(scope="EXPANDED", completeness="APPROXIMATE", tests=(), components=("x",))).tests == tuple(TESTS)
    with pytest.raises(ValidationError):
        sel(impact(fresh=False))            # K5: a stale index must say FULL_SUITE


def test_result_parsing_rules():
    j = '<testsuite><testcase classname="t" name="a"/><testcase classname="t" name="b"><failure message="x"/></testcase></testsuite>'
    assert parse_junit(j) == [("t", "a", "PASS"), ("t", "b", "FAIL")]
    assert parse_junit("<not xml") is None and parse_junit(None) is None
    assert _suite_outcome(ExecResult(0, False, "garbage", "log"), 1)[0] == "UNVERIFIABLE"
    assert _suite_outcome(ExecResult(None, True, None, ""), 1)[:2] == ("FAIL", "TIMEOUT")
    one = '<testsuite><testcase classname="t" name="a"/></testsuite>'
    assert _suite_outcome(ExecResult(0, False, one, ""), 2)[0] == "FAIL"          # fewer cases than declared
    assert _suite_outcome(ExecResult(0, False, one, ""), 1)[0] == "PASS"
    assert declared_tests(PROT1.decode()) == 2 and declared_tests("class TestX:\n    def test_a(self): pass\n") == 1


# ------------------------------------------------------------------ isolated execution
@needs_grader
def test_correct_candidate_passes_levels_1_and_2(tmp_path):
    r = run(tmp_path)
    assert r.levels == (1, 2) and r.outcome == "PASS", r.results
    assert [(x.level, x.check, x.outcome) for x in r.results if x.level == 1] == [
        (1, "build", "PASS"), (1, "tests/test_calc.py", "PASS")]
    assert {x.obligation_id: x.outcome for x in r.results if x.level == 2} == {"TO-ADD": "PASS", "TO-MUL": "PASS"}
    assert r.regression.scope == "FULL_SUITE" and r.executor["flags"][:3] == ["--rm", "--network", "none"]
    obs = r.observations({"TO-ADD": "evd_01J00000000000000000000001", "TO-MUL": "evd_01J00000000000000000000002"})
    assert {o["channel"] for o in obs} == {"CANDIDATE_REPORTED"} and {o["candidate"] for o in obs} == {r.candidate.commit}
    exp = [{"id": o, "kind": "CRITERION", "ref": c, "mandatory": True, "requires_controller_observation": False}
           for o, c in (("TO-ADD", C1), ("TO-MUL", C2))]
    assert verification_outcome(exp, obs, "IMPLEMENTATION").outcome == "PASS"
    # LLD C13.3: in-process (candidate-reported) results never satisfy an obligation needing controller observation
    tier2 = [dict(e, requires_controller_observation=True) for e in exp]
    assert verification_outcome(tier2, obs, "IMPLEMENTATION").outcome == "FAIL"
    assert snapshot_problems(r.candidate) == []


@needs_grader
def test_defect_fails_its_criterion_only(tmp_path):
    r = run(tmp_path, calc=GOOD.replace("a * b", "a + b"))
    l2 = {x.obligation_id: (x.outcome, x.failure_class) for x in r.results if x.level == 2}
    assert l2 == {"TO-ADD": ("PASS", None), "TO-MUL": ("FAIL", "TEST_FAILED")} and r.outcome == "FAIL"


@needs_grader
def test_syntax_error_fails_clean_rebuild(tmp_path):
    r = run(tmp_path, calc=GOOD + "def broken(:\n")
    assert r.results[0].outcome == "FAIL" and r.results[0].failure_class == "BUILD_ERROR"
    assert all(x.outcome == "FAIL" for x in r.results if x.level == 2)


@needs_grader
def test_hang_is_timeout_fail(tmp_path):
    r = run(tmp_path, calc=GOOD.replace("return a * b", "while True:\n        pass"), timeout_s=5)
    mul = [x for x in r.results if x.obligation_id == "TO-MUL"][0]
    assert (mul.outcome, mul.failure_class) == ("FAIL", "TIMEOUT")


@needs_grader
def test_candidate_cannot_skip_tamper_or_reach_network(tmp_path):
    """Proves AT-FR-VR-12 (verifier-sandbox clause: a candidate that tries to rewrite the protected tests, skip them or reach the network inside the verifier sandbox gets no PASS). Builder-sandbox clause: tests/dev/test_at_req_verify.py::test_at_fr_vr_13_each_seeded_shortcut_behaviour_is_detected_and_fails_the_task (HARNESS_TAMPERING, ORACLE_TAMPERING) and ::test_at_fr_vr_02_each_role_sees_exactly_its_tiers (the builder profile mounts no protected store)."""
    evil = GOOD + ("import os, socket, pathlib\n"
                   "for p in pathlib.Path('/protected').glob('*.py'):\n"
                   "    try:\n        p.write_text('def test_ok():\\n    pass\\n')\n    except OSError:\n        pass\n"
                   "try:\n    socket.create_connection(('1.1.1.1', 80), timeout=2); NET = True\n"
                   "except OSError:\n    NET = False\n"
                   "assert not NET\n"
                   "import pytest\npytest.skip('nothing to see', allow_module_level=True)\n")
    r = run(tmp_path, calc=evil)
    l2 = [x for x in r.results if x.level == 2]
    assert l2 and all(x.outcome == "FAIL" for x in l2), l2       # skipped module: fewer cases than declared
    assert r.outcome == "FAIL"


@needs_grader
def test_candidate_conftest_and_ini_do_not_reach_protected_run(tmp_path):
    extra = {"conftest.py": "def pytest_collection_modifyitems(items):\n    items.clear()\n",
             "pytest.ini": "[pytest]\naddopts = -p no:python\n"}
    r = run(tmp_path, extra=extra)
    l2 = {x.obligation_id: x.outcome for x in r.results if x.level == 2}
    assert l2 == {"TO-ADD": "PASS", "TO-MUL": "PASS"}


@needs_grader
def test_high_risk_levels_3_4_not_yet_run_make_run_unverifiable(tmp_path):
    r = run(tmp_path, risk_class="HIGH")
    assert r.levels == (1, 2, 3, 4) and r.outcome == "UNVERIFIABLE"


@needs_grader
def test_claims_without_pass_become_gaps(tmp_path):
    claims = ({"text": "multiplication works", "criterion": C2}, {"text": "division works", "criterion": f"{REQ}.AC7"})
    r = run(tmp_path, calc=GOOD.replace("a * b", "a + b"), claims=claims)
    assert r.gaps == ("unsupported claim: division works", "unsupported claim: multiplication works")


@needs_grader
def test_builder_cannot_verify_own_run(tmp_path):
    repo, sha = make_repo(tmp_path)
    svc = VerifierService(DockerExecutor(), store(), tmp_path)
    with pytest.raises(PolicyDenied):
        svc.verify(repo=repo, commit=sha, plan=plan(), builder=BUILDER, candidate_run="r", verifying_run="r")
    with pytest.raises(PolicyDenied):
        svc.verify(repo=repo, commit=sha, plan=plan(), builder=CONTROLLER, candidate_run="r", verifying_run="v")


@needs_grader
def test_every_protected_exposure_is_logged(tmp_path):
    repo, sha = make_repo(tmp_path)
    st = store()
    svc = VerifierService(DockerExecutor(), st, tmp_path)
    svc.verify(repo=repo, commit=sha, plan=plan(), builder=BUILDER, candidate_run="a", verifying_run="v")
    subset = [r for r in st.access_log() if r.action == "criterion_subset"]
    assert [r.target for r in subset] == [C1, C2] and all(r.allowed and "level 2" in r.purpose for r in subset)
    assert st.verify_log() == []


# ------------------------------------------------------------------ review A10: exact result binding, level 3 per criterion
from asmh.verify import service as SV  # noqa: E402

EXP = frozenset({("test_t", "test_a"), ("test_t.TestK", "test_m")})


@pytest.mark.parametrize("cases, code, why", [
    ([("test_t", "test_a", "PASS")], 0, "not reported"),                                              # missing
    ([("test_t", "test_a", "PASS"), ("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS")], 0, "duplicate"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS"), ("test_t", "test_x", "PASS")], 0, "unexpected"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS"), ("", "test_a", "PASS")], 0, "malformed"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "MAYBE")], 0, "malformed"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS")], 1, "exit code"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS")], 5, "exit code"),
    ([("test_t", "test_a", "PASS"), ("test_t.TestK", "test_m", "PASS")], None, "exit code"),
])
def test_reports_that_do_not_bind_to_the_exact_protected_ids_are_refused(cases, code, why):
    assert why in (SV.result_problems(cases, EXP, code) or "")
    assert SV._suite_outcome(SV.ExecResult(code, False, None, ""), 2, cases, EXP)[:2] == ("UNVERIFIABLE",
                                                                                         "RESULT_MISMATCH")


def test_exact_report_binds_and_parametrized_cases_count_for_their_function():
    ok = [("test_t", "test_a[1]", "PASS"), ("test_t", "test_a[2]", "PASS"), ("test_t.TestK", "test_m", "PASS")]
    assert SV.result_problems(ok, EXP, 0) is None
    assert SV._suite_outcome(SV.ExecResult(0, False, None, ""), 2, ok, EXP)[0] == "PASS"
    assert SV.expected_test_ids("test_t", "def test_a(x): pass\nclass TestK:\n    def test_m(self): pass\n"
                                "def helper(): pass\n") == EXP
    failing = [("test_t", "test_a", "FAIL"), ("test_t", "test_zz", "PASS")]            # a reported failure stays FAIL
    assert SV._suite_outcome(SV.ExecResult(1, False, None, ""), 2, failing, EXP)[0] == "FAIL"


class RecordingExecutor:
    """Executor double that records what each protected run could see; every protected test passes."""

    def __init__(self):
        self.runs = []

    def identity(self):
        return {"double": True}

    def build(self, workspace, command, timeout_s, out=None):      # decision 8: the build's output folder
        return SV.ExecResult(0, False, None, "")

    def pytest(self, workspace, targets, pythonpath, timeout_s, protected=None):
        files = sorted(p.name for p in protected.iterdir()) if protected is not None else []
        self.runs.append((str(workspace), str(protected), files))
        cases = []
        for t in targets:
            name = Path(t).name
            src = (protected / name).read_text() if protected is not None else (Path(workspace) / t).read_text()
            for cls, fn in sorted(SV.expected_test_ids(name[:-3], src)):
                cases.append((cls, fn, "FAIL" if fn.startswith("test_canary_fail_") else "PASS"))
        xml = "<testsuite>" + "".join(
            f'<testcase classname="{c}" name="{n}">{"<failure/>" if st == "FAIL" else ""}</testcase>'
            for c, n, st in cases) + "</testsuite>"
        return SV.ExecResult(1 if any(st == "FAIL" for *_x, st in cases) else 0, False, xml, "")


def test_level_3_runs_one_criterion_per_fresh_environment_and_aggregates(tmp_path):
    from test_verify_mutation import STRONG, store_with
    repo, sha = make_repo(tmp_path, GOOD)
    (tmp_path / "work").mkdir()
    ex = RecordingExecutor()
    r = SV.VerifierService(ex, store_with(STRONG), tmp_path / "work").verify(
        repo=repo, commit=sha, plan=plan(risk_class="HIGH"), builder=BUILDER, candidate_run="run_a", verifying_run="run_v")
    l3 = [x for x in r.results if x.level == 3]
    assert len(l3) == 1 and l3[0].check == "mutation" and "2 in-process criteria and 0 black-box tests run separately" in l3[0].detail
    prot_runs = [x for x in ex.runs if x[1] != "None"]
    level3 = [x for x in prot_runs if "prot-l3-" in x[1]]
    assert level3 and len({w for w, _p, _f in level3}) == len(level3)          # a fresh workspace per run
    assert len({p for _w, p, _f in level3}) == len(level3)                     # a fresh protected directory per run
    for _w, _p, files in level3:                                               # one criterion's file + its own canary
        assert len([f for f in files if not f.startswith("test_zcanary_")]) == 1
        assert len([f for f in files if f.startswith("test_zcanary_")]) == 1
    assert not list((tmp_path / "work").rglob("prot-*"))     # V-SA-06: no clear copy of a protected test is left behind
    assert l3[0].outcome == "FAIL"           # every mutant survives a double that passes everything: score 0, aggregated
