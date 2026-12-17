"""Level 1 decides T12 (LLD C13.4: level 1 is deterministic for every IMPLEMENTATION/REPAIR task; C13.10 repair route).

Before: only the rebuild could fail a build task, and only through level 2 (a failed rebuild fails every protected
test). A candidate whose OWN regression-selected tests failed reached T12 PASS as soon as every protected test passed:
level 1 results named no obligation, so neither the obligation set, the signed evidence nor no_unresolved_gap saw them.

Now: every level 1 check that is not PASS is an unresolved gap of the run (T12 refused), the obligation set records the
checks the candidate FAILED (``own_test_failures``), and the failure route repairs them like a failing obligation: one
rule-label diagnosis (TEST_FAILED -> TEST_ASSERTION -> LOCAL_DEFECT / REPAIR), ``last_failure`` naming the own tests,
one sanitized defect report naming the task's criterion and the failing own test file (the builder's file, nothing
protected), then T13. The usual cap applies; an UNVERIFIABLE level 1 check stays a gap and ends the task (T10)."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.verify.failure_route import own_tests_failed
from asmh.verify.service import LEVEL_GAP_PREFIX, CheckResult, level_gaps, own_test_failures
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build
from tests.dev import test_verify_service as TVS
from tests.dev import test_verify_isolation as TVI
from tests.dev.test_verify_service import needs_grader

CRIT = "req_01J00000000000000000000001.AC1"
FAILING_OWN = "from calc import add\n\n\ndef test_add_small():\n    assert add(1, 1) == 3\n"


# ------------------------------------------------------------------ the rules (no executor)
def test_every_level_1_check_that_does_not_pass_is_a_gap_and_only_fail_or_error_routes_to_repair():
    rs = [CheckResult(1, "build", "PASS", None), CheckResult(1, "tests/test_a.py", "FAIL", "TEST_FAILED", "x"),
          CheckResult(1, "tests/test_b.py", "ERROR", "CRASH"), CheckResult(1, "tests/test_c.py", "UNVERIFIABLE",
                                                                             "UNPARSEABLE"),
          CheckResult(2, "h", "PASS", None, "", "TO-A", CRIT)]
    g = level_gaps(rs)
    assert g == (f"{LEVEL_GAP_PREFIX}level 1 tests/test_a.py FAIL TEST_FAILED",
                 f"{LEVEL_GAP_PREFIX}level 1 tests/test_b.py ERROR CRASH",
                 f"{LEVEL_GAP_PREFIX}level 1 tests/test_c.py UNVERIFIABLE UNPARSEABLE")
    own = own_test_failures(rs)
    assert [(f["check"], f["failure_class"]) for f in own] == [("tests/test_a.py", "TEST_FAILED"),
                                                               ("tests/test_b.py", "CRASH")]
    # the route reads only well-formed level 1 FAIL/ERROR entries of the controller's own record
    obs = {"own_test_failures": own + [{"level": 2, "check": "h", "outcome": "FAIL"},
                                       {"level": 1, "check": "t", "outcome": "UNVERIFIABLE"}, "junk"]}
    assert [f["check"] for f in own_tests_failed(obs)] == ["tests/test_a.py", "tests/test_b.py"]
    assert level_gaps([CheckResult(1, "build", "PASS", None), CheckResult(1, "tests/test_a.py", "PASS", None)]) == ()


# ------------------------------------------------------------------ end to end on the composed plane (Docker)
@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_passing_protected_tests_with_a_failing_own_test_never_reach_t12_and_go_to_repair(b, tmp_path):
    """The candidate serves the criterion correctly (the black-box protected test passes) but its own test fails.
    Before: T12 PASS. Now: T12 refused on the level 1 gap, the route diagnoses LOCAL_DEFECT and fires T13 with one
    defect report that names the failing own test."""
    b.repo, b.sha = TVS.make_repo(tmp_path / "own", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0},
                                                               "tests/test_calc.py": FAILING_OWN})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED", act
    assert act["route"]["action"] == "T13" and act["route"]["own_tests"] == ["tests/test_calc.py"], act
    assert act["route"]["failure_class"] == "LOCAL_DEFECT" and act["route"]["obligations"] == []
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE"
    d = thaw(b.p.proj("task", b.task).data)
    lf = d["last_failure"]
    assert lf["observed"] == ["TEST_FAILED"] and lf["own_tests"] == ["tests/test_calc.py"] and lf["obligations"] == []
    assert d["current_diagnosis"]["result"]["recovery_action"] == "REPAIR"
    (rep,) = d["defect_reports"]["reports"]
    with b.p.eng.store.read() as u:
        rec = thaw(u.projections.get("record:defect_report", rep["report_id"]).data)
    assert rec["criterion_ref"] == b.crit and rec["own_tests"] == ["tests/test_calc.py"]
    assert "tests/test_calc.py FAIL TEST_FAILED" in rec["observed_behaviour"]
    # the protected obligation itself passed on this candidate: only level 1 failed
    sup = d.get("obligation_set") or {}
    assert [o["outcome"] for o in sup.get("observed") or []] in ([], ["PASS"])


@needs_grader
def test_the_same_candidate_with_its_own_test_fixed_passes_t12(b, tmp_path):
    """Control: identical server and protected test, the own test is correct -> T12 PASS, no level 1 gap."""
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    obs = thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert obs["own_test_failures"] == [] and obs["gaps"] == []
