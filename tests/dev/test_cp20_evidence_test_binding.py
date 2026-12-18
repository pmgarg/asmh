"""Checkpoint 20 review CP20-04 support (EXIT owns run_archive): authenticate test body -> attempt -> signed evidence.

Before: the signed evidence named its obligation, suite digest and attempt, but nothing recorded WHICH protected test
bodies the attempt ran, so EXIT inferred positive evidence at obligation level. Now every level 2 result carries the
digest of the test body it ran, the verification attempt (controller-written, hash-chained) records them per obligation
(``tests``), and asmh.verify.api.evidence_tests(engine, project, record) follows the chain from a verified evidence
record to the exact tests. Anything missing (an attempt from before this change, a record no attempt lists, a broken
chain) is reported as a problem: the binding is unconfirmed, never inferred."""
from __future__ import annotations

import pytest

from asmh.core.api import bytes_digest, thaw
from asmh.verify.api import attempt_tests, attempts_of, evidence_tests
from asmh.verify.attempts import finish_attempt, start_attempt
from asmh.verify.service import CheckResult
from tests.dev import test_verify_isolation as TVI
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def test_attempt_tests_lists_level_2_results_with_their_body_digest():
    class Run:
        results = (CheckResult(1, "build", "PASS", None),
                   CheckResult(2, "h2", "PASS", None, obligation_id="TO-B", test_digest="sha256:" + "2" * 64),
                   CheckResult(2, "h1", "FAIL", "TEST_FAILED", obligation_id="TO-A", test_digest="sha256:" + "1" * 64),
                   CheckResult(2, "TO-A#c", "PASS", None, obligation_id="TO-A"))        # aggregate: no body, not listed
    assert attempt_tests(Run()) == {
        "TO-A": [{"handle": "h1", "test_digest": "sha256:" + "1" * 64, "outcome": "FAIL"}],
        "TO-B": [{"handle": "h2", "test_digest": "sha256:" + "2" * 64, "outcome": "PASS"}]}


@needs_grader
def test_signed_evidence_resolves_to_the_exact_test_body_that_ran(b):
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    (a,) = [x for x in attempts_of(b.p.eng, b.p.prj) if x["status"] == "EXECUTED"]
    want = bytes_digest(TVI.BB_TEST)
    assert [t["test_digest"] for t in a["data"]["tests"]["TO-ADD"]] == [want]
    store = b.evidence.store(b.p.prj)
    eid = a["data"]["evidence_ids"]["TO-ADD"]
    rec = thaw(store.get(eid))
    got = evidence_tests(b.p.eng, b.p.prj, rec)
    assert got["problems"] == [] and got["attempt_id"] == a["id"] and got["obligation_id"] == "TO-ADD"
    assert got["tests"] == [{"handle": a["data"]["tests"]["TO-ADD"][0]["handle"], "test_digest": want,
                             "outcome": "PASS"}]
    assert got["suite"]["digest"] == b.store.suite_digest()
    # a record no attempt lists (another id) and a record bound to another obligation are unconfirmed
    assert evidence_tests(b.p.eng, b.p.prj, dict(rec, id="evd_01J00000000000000000000000"))["problems"]
    other = evidence_tests(b.p.eng, b.p.prj, dict(rec, obligation_id="TO-OTHER"))
    assert other["problems"] and other["tests"] == []


def test_an_attempt_without_recorded_tests_is_unconfirmed_never_inferred(b):
    aid = start_attempt(b.p.eng, b.p.prj, subject={"kind": "task", "id": b.task}, run_id=None, candidate="a" * 40,
                        clock=b.p.clock.iso)
    from asmh.verify.attempts import evidence_id_for
    eid = evidence_id_for(aid, "TO-ADD")
    finish_attempt(b.p.eng, b.p.prj, aid, "EXECUTED", clock=b.p.clock.iso, executor={"identity": "x"},
                   evidence_ids={"TO-ADD": eid}, outcome="PASS")                      # as before CP20-04
    rec = {"id": eid, "obligation_id": "TO-ADD", "subject": {"source_commit": "a" * 40},
           "environment_digest": None, "test_suite": {"suite_id": "protected", "digest": "sha256:" + "0" * 64}}
    got = evidence_tests(b.p.eng, b.p.prj, rec)
    assert got["attempt_id"] == aid and got["tests"] == []
    assert any("records no executed tests" in p for p in got["problems"])
