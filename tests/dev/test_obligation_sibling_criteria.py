"""A's composed trial (cp58): one protected test per obligation is filed under ONE of its criteria. A sibling criterion
the obligation covers (the criteria its evidence is signed for, ``obligation_criteria``) is judged at level 2 and in
the claim check by that obligation's tests on this candidate, the same rule the publisher signs "<ob>#<crit>" records
by; a criterion no expected obligation covers stays UNVERIFIABLE NOT_RUN, never PASS."""
from __future__ import annotations

from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_service import needs_grader

C1, C2 = TVS.C1, TVS.C2
C3 = f"{TVS.REQ}.AC3"
COVERS = (("TO-ADD", (C1, C3)), ("TO-MUL", (C2,)))


def _store():
    s = ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-12T10:00:00Z")
    for crit, body, oid, cs in ((C1, TVS.PROT1, "TO-ADD", [C1, C3]), (C2, TVS.PROT2, "TO-MUL", [C2])):
        s.admit(CONTROLLER, TVS.ptest(crit, body, oid), body, critical=False, approved_criteria=[C1, C2, C3],
                obligation={"id": oid, "criteria": cs, "contract": {"polarity": "POSITIVE"}})
    return s


def _run(tmp_path, *, calc=TVS.GOOD, criteria=(C1, C2, C3), covers=COVERS, claims=()):
    repo, sha = TVS.make_repo(tmp_path, calc)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), _store(), tmp_path / "work")
    return svc.verify(repo=repo, commit=sha, plan=TVS.plan(criteria=criteria, obligation_criteria=covers, claims=claims),
                      builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")


def _l2(run, crit):
    return [r for r in run.results if r.level == 2 and r.criterion == crit]


CLAIM = ({"text": "add handles negatives", "criterion": C3},)


@needs_grader
def test_a_sibling_criterion_passes_with_its_obligation_and_its_claim_is_supported(tmp_path):
    run = _run(tmp_path, claims=CLAIM)
    (r,) = _l2(run, C3)
    assert (r.check, r.outcome, r.obligation_id) == ("TO-ADD#" + C3, "PASS", None), r
    assert run.gaps == () and run.outcome == "PASS"
    # the obligation's own results stay filed under one criterion (the publisher's rule), one observation each
    assert {r.criterion for r in run.results if r.obligation_id == "TO-ADD"} == {C1}
    assert {o["obligation_id"] for o in run.observations({"TO-ADD": "evd_1", "TO-MUL": "evd_2"})} == {"TO-ADD", "TO-MUL"}


@needs_grader
def test_a_sibling_criterion_fails_with_its_obligation_and_its_claim_is_a_gap(tmp_path):
    run = _run(tmp_path, calc=TVS.GOOD.replace("a + b", "a - b"), claims=CLAIM)
    (r,) = _l2(run, C3)
    # the broken candidate also fails the builder's own tests: level 1 decides too (D batch 91, T12 -> REPAIR)
    assert r.outcome == "FAIL" and set(run.gaps) == {
        "unsupported claim: add handles negatives",
        "required verification level not passed: level 1 tests/test_calc.py FAIL TEST_FAILED"}


@needs_grader
def test_the_obligation_is_run_for_a_sibling_even_when_its_own_criterion_is_not_in_the_plan(tmp_path):
    run = _run(tmp_path, criteria=(C3,), claims=CLAIM)
    assert [r.outcome for r in _l2(run, C3)] == ["PASS"] and run.gaps == ()
    assert [r.criterion for r in run.results if r.obligation_id == "TO-ADD"] == [C1]


@needs_grader
def test_without_a_covering_obligation_the_criterion_is_not_run_never_pass(tmp_path):
    for covers in ((), (("TO-MUL", (C2,)),)):
        run = _run(tmp_path / str(len(covers)), covers=covers, claims=CLAIM)
        (r,) = _l2(run, C3)
        assert (r.outcome, r.failure_class) == ("UNVERIFIABLE", "NOT_RUN") and run.gaps
        assert run.outcome == "UNVERIFIABLE"
