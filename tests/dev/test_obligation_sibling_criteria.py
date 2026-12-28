"""A's composed trial (cp58), E2E-04 and DEC28B-01: a protected test is filed under ONE criterion of its obligation. A sibling criterion the
obligation covers (``obligation_criteria``) needs a test of THIS obligation: with it the criterion and its claim are judged by the obligation's
tests on this candidate. Without it the criterion stays UNVERIFIABLE NOT_RUN, never PASS, also when another obligation has a test of the same
criterion."""
from __future__ import annotations

import pytest

from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_service import needs_grader

C1, C2 = TVS.C1, TVS.C2
C3 = f"{TVS.REQ}.AC3"
COVERS = (("TO-ADD", (C1, C3)), ("TO-MUL", (C2,)))


def _store(tested_by):
    s = ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-12T10:00:00Z")
    for crit, body, oid, cs in ((C1, TVS.PROT1, "TO-ADD", [C1, C3]), (C2, TVS.PROT2, "TO-MUL", [C2])):
        s.admit(CONTROLLER, TVS.ptest(crit, body, oid), body, critical=False, approved_criteria=[C1, C2, C3],
                obligation={"id": oid, "criteria": cs, "contract": {"polarity": "POSITIVE"}})
    if tested_by:                                  # the obligation that has a test of C3: TO-ADD itself, or one that another task verifies
        body = TVS.PROT1 + b"\n"
        s.admit(CONTROLLER, TVS.ptest(C3, body, tested_by), body, critical=False, approved_criteria=[C1, C2, C3],
                obligation={"id": tested_by, "criteria": [C1, C3] if tested_by == "TO-ADD" else [C3], "contract": {"polarity": "POSITIVE"}})
    return s


def _run(tmp_path, *, calc=TVS.GOOD, criteria=(C1, C2, C3), covers=COVERS, claims=(), tested_by="TO-ADD"):
    repo, sha = TVS.make_repo(tmp_path, calc)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), _store(tested_by), tmp_path / "work")
    return svc.verify(repo=repo, commit=sha, plan=TVS.plan(criteria=criteria, obligation_criteria=covers, claims=claims,
                                                              obligations=("TO-ADD", "TO-MUL")),
                      builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")


def _l2(run, crit):
    return [r for r in run.results if r.level == 2 and r.criterion == crit]


CLAIM = ({"text": "add handles negatives", "criterion": C3},)


@needs_grader
def test_a_sibling_criterion_with_a_test_of_its_obligation_passes_and_its_claim_is_supported(tmp_path):
    run = _run(tmp_path, claims=CLAIM)
    (r,) = _l2(run, C3)
    assert (r.outcome, r.obligation_id) == ("PASS", "TO-ADD") and "#" not in r.check, r
    assert run.gaps == () and run.outcome == "PASS"
    assert {r.criterion for r in run.results if r.obligation_id == "TO-ADD"} == {C1, C3}
    assert {o["obligation_id"] for o in run.observations({"TO-ADD": "evd_1", "TO-MUL": "evd_2"})} == {"TO-ADD", "TO-MUL"}


@needs_grader
@pytest.mark.parametrize("tested_by", [None, "TO-NEG", "TO-MUL"], ids=["nobody", "another task's obligation", "another obligation of this run"])
def test_a_sibling_criterion_without_a_test_of_its_obligation_is_not_run_whoever_else_tested_it(tmp_path, tested_by):
    covers = COVERS if tested_by != "TO-MUL" else (("TO-ADD", (C1, C3)), ("TO-MUL", (C2, C3)))
    run = _run(tmp_path, claims=CLAIM, covers=covers, tested_by=tested_by)
    (r,) = [r for r in _l2(run, C3) if r.obligation_id == "TO-ADD"]
    assert (r.outcome, r.failure_class, r.check) == ("UNVERIFIABLE", "NOT_RUN", f"TO-ADD#{C3}"), r
    assert run.gaps and run.outcome == "UNVERIFIABLE"


@needs_grader
def test_a_sibling_criterion_fails_with_its_obligation_and_its_claim_is_a_gap(tmp_path):
    run = _run(tmp_path, calc=TVS.GOOD.replace("a + b", "a - b"), claims=CLAIM)
    # the broken candidate also fails the builder's own tests: level 1 decides too (D batch 91, T12 -> REPAIR)
    assert {r.outcome for r in _l2(run, C3)} == {"FAIL"} and set(run.gaps) == {
        "unsupported claim: add handles negatives",
        "required verification level not passed: level 1 tests/test_calc.py FAIL TEST_FAILED"}


@needs_grader
def test_the_whole_obligation_is_run_for_a_sibling_even_when_its_first_criterion_is_not_in_the_plan(tmp_path):
    run = _run(tmp_path, criteria=(C3,), claims=CLAIM)
    assert [r.outcome for r in _l2(run, C3)] == ["PASS"] and run.gaps == ()
    assert {r.criterion for r in run.results if r.obligation_id == "TO-ADD"} == {C1, C3}


@needs_grader
def test_an_obligation_none_of_whose_tests_ran_is_not_shown_by_another_obligation_s_test(tmp_path):
    """The plan asks for C2 alone, which TO-MUL's test shows: TO-ADD covers it too, has a test of C1 only, and says so."""
    run = _run(tmp_path, criteria=(C2,), covers=(("TO-ADD", (C1, C2)), ("TO-MUL", (C2,))), tested_by=None)
    assert [(r.check, r.outcome) for r in _l2(run, C2) if r.obligation_id == "TO-ADD"] == [(f"TO-ADD#{C2}", "UNVERIFIABLE")]
    assert [r.outcome for r in _l2(run, C1)] == ["PASS"] and run.outcome == "UNVERIFIABLE"


@needs_grader
def test_without_a_covering_obligation_the_criterion_is_not_run_never_pass(tmp_path):
    for covers in ((), (("TO-MUL", (C2,)),)):
        run = _run(tmp_path / str(len(covers)), covers=covers, claims=CLAIM, tested_by="TO-NEG")
        (r,) = _l2(run, C3)
        assert (r.outcome, r.failure_class) == ("UNVERIFIABLE", "NOT_RUN") and run.gaps
        assert run.outcome == "UNVERIFIABLE"
