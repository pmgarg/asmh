"""Checkpoint 19 CP19-02: vacuity is verified only by running the test against controller null candidates that
implement no behaviour, with the test's disk expectation applied, and only an OK (or a valid INAPPLICABLE) result counts.
A disk expectation never exempts a test that passes regardless of the candidate. The review's negative cases:
no application response and no disk writes; incorrect functional output with correct disk state; constant or
irrelevant assertions; a vacuous test with a disk expectation; missing mandatory vacuity evidence."""
from __future__ import annotations

import pytest

from asmh.core.api import bytes_digest
from asmh.verify import test_analysis as TA
from asmh.verify.api import vacuity_verdict
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import DockerExecutor
from tests.dev import test_verify_service as TVS
from tests.dev.test_cr0022_disk_view import NONE_NEW, rec_with
from tests.dev.test_verify_service import needs_grader

DISK_ONLY = (b"import os, urllib.request, urllib.error\n\n\n"
             b"def test_no_persistence():\n"
             b"    try:\n"
             b"        urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=1&b=2', timeout=10)\n"
             b"    except urllib.error.HTTPError:\n"
             b"        pass\n"
             b"    assert os.environ['ASMH_TARGET']\n")                     # the controller judges the disk
STATUS_ONLY = (b"import os, urllib.request\n\n\n"
               b"def test_no_persistence():\n"
               b"    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=1&b=2', timeout=10)\n"
               b"    assert r.status == 200\n")                                # no check of the answer itself
IRRELEVANT = (b"import os\n\n\ndef test_add():\n    assert os.environ['ASMH_TARGET'].startswith('http')\n")
FUNCTIONAL = (b"import json, os, urllib.request\n\n\n"
              b"def test_no_persistence():\n"
              b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=1&b=2', timeout=10) as r:\n"
              b"        assert json.load(r)['sum'] == 3\n")


def _run(body, disk=NONE_NEW, tmp=None):
    return TA.null_candidate_runs(DockerExecutor(), rec_with(disk, body=body), body, port=8080, workdir=tmp)


@needs_grader
def test_no_application_response_and_no_disk_writes_is_detected(tmp_path):
    v = _run(DISK_ONLY, tmp=tmp_path)
    assert v["status"] == "VACUOUS" and set(v["passed_on"]) == set(TA.NULL_CANDIDATES), v
    ok, why = vacuity_verdict(rec_with(NONE_NEW, body=DISK_ONLY), dict(v, body_digest=bytes_digest(DISK_ONLY)),
                              DISK_ONLY)
    assert not ok and why.startswith("VACUOUS")               # a disk expectation is no exemption


@needs_grader
def test_incorrect_functional_output_with_correct_disk_state_is_detected(tmp_path):
    v = _run(STATUS_ONLY, tmp=tmp_path)
    assert v["status"] == "VACUOUS" and {"empty_answer", "empty_object", "empty_list"} <= set(v["passed_on"]), v


@needs_grader
def test_an_irrelevant_assertion_is_detected(tmp_path):
    v = _run(IRRELEVANT, disk=None, tmp=tmp_path)
    assert v["status"] == "VACUOUS", v


@needs_grader
def test_a_functional_no_persistence_test_is_not_vacuous(tmp_path):
    v = _run(FUNCTIONAL, tmp=tmp_path)
    assert v["status"] == "OK" and v["passed_on"] == [], v
    rec = rec_with(NONE_NEW, body=FUNCTIONAL)
    assert vacuity_verdict(rec, dict(v, body_digest=bytes_digest(FUNCTIONAL)), FUNCTIONAL) == (True, "")


@needs_grader
def test_a_created_file_expectation_fails_against_a_candidate_that_writes_nothing(tmp_path):
    created = dict(NONE_NEW, created=["data/*.json"])
    v = _run(DISK_ONLY, disk=created, tmp=tmp_path)
    assert v["status"] == "OK" and set(v["runs"].values()) == {"FAIL"}, v


@needs_grader
def test_in_process_tests_run_against_null_modules(tmp_path):
    good = TA.null_candidate_runs(DockerExecutor(), TVS.ptest(TVS.C1, TVS.PROT1, "TO-ADD"), TVS.PROT1, workdir=tmp_path)
    assert good["status"] == "OK" and set(good["runs"]) == set(TA.NULL_MODULES), good
    weak = b"from calc import add\n\n\ndef test_add():\n    want = 5\n    add(2, 3)\n    assert want == 5\n"   # irrelevant
    v = TA.null_candidate_runs(DockerExecutor(), TVS.ptest(TVS.C1, weak, "TO-ADD"), weak, workdir=tmp_path)
    assert v["status"] == "VACUOUS", v


# ------------------------------------------------------------------ the verdict (no Docker)
REC = rec_with(NONE_NEW, body=FUNCTIONAL)
OKV = {"version": TA.ANALYSIS_VERSION, "status": "OK", "passed_on": [], "runs": {}, "detail": "",
       "body_digest": bytes_digest(FUNCTIONAL)}


@pytest.mark.parametrize("vac,word", [
    (None, "NOT_RUN"), ({}, "NOT_RUN"),
    (dict(OKV, body_digest="sha256:" + "0" * 64), "NOT_RUN"),              # a result for another body
    (dict(OKV, version="cr0024-test-analysis/3"), "NOT_RUN"),              # an older analysis: re-run
    (dict(OKV, status="UNAVAILABLE", detail="no docker"), "UNAVAILABLE"),
    (dict(OKV, status="VACUOUS", passed_on=["empty_object"]), "VACUOUS"),
    (dict(OKV, status="INAPPLICABLE", detail="the IN_PROCESS test imports no candidate module"), "INAPPLICABLE"),
    (dict(OKV, status="NO_NULL_CANDIDATE"), "NOT_RUN"),
])
def test_missing_or_unverified_vacuity_evidence_never_passes(vac, word):
    ok, why = vacuity_verdict(REC, vac, FUNCTIONAL)
    assert not ok and why.startswith(word), why


def test_only_ok_or_a_valid_inapplicable_passes():
    assert vacuity_verdict(REC, OKV, FUNCTIONAL) == (True, "")
    inproc = TVS.ptest(TVS.C1, b"def test_x():\n    assert 1 + 1 == 2\n", "TO-ADD")
    v = dict(OKV, status="INAPPLICABLE", detail="the IN_PROCESS test imports no candidate module", body_digest=None)
    assert vacuity_verdict(inproc, v) == (True, "")


def test_the_store_records_the_result_and_answers_the_verdict(tmp_path):
    from tests.dev.test_cr0022_disk_view import admit, ob, store

    class Down:
        def blackbox(self, *a, **k):
            from asmh.verify.service import ExecutorUnavailable
            raise ExecutorUnavailable("no docker")
    s = store()
    h = admit(s, rec_with(NONE_NEW, body=FUNCTIONAL), ob(), body=FUNCTIONAL)
    assert s.vacuity_verified(h)[0] is False and s.vacuity_verified(h)[1].startswith("NOT_RUN")
    v = s.vacuity_check(CONTROLLER, h, Down())
    assert v["status"] == "UNAVAILABLE" and s.vacuity_verified(h)[1].startswith("UNAVAILABLE")


@pytest.mark.parametrize("result, why", [
    ({"service_not_ready": True, "junit": None}, "SERVICE_NOT_READY"), ({"junit": None}, "UNPARSEABLE_OUTPUT"), ({"junit": "<testsuite"}, "UNPARSEABLE_OUTPUT"),
    ({"junit": '<testsuite><testcase classname="other" name="test_a"/></testsuite>'}, "RESULT_MISMATCH")])
def test_a_null_run_without_a_result_is_no_failure_of_the_test(result, why, tmp_path):
    """A test must FAIL on the null candidates. A run that never happened, or whose report does not bind, shows no such failure."""
    from asmh.verify.service import ExecResult

    class NoResult:
        def blackbox(self, *a, **k):
            return ExecResult(exit_code=0, timed_out=False, log_tail="", **result)
    v = TA.null_candidate_runs(NoResult(), rec_with(NONE_NEW, body=FUNCTIONAL), FUNCTIONAL, port=8080, workdir=tmp_path)
    assert v["status"] == "UNAVAILABLE" and set(v["runs"].values()) == {f"UNAVAILABLE: {why}"}, v


def test_review_facts_name_the_test_mode_so_the_operator_rule_can_call_vacuity_verdict():
    """A's operator rule v6 calls vacuity_verdict(review_facts, vacuity): without the mode it had to assume BLACK_BOX,
    so a valid IN_PROCESS INAPPLICABLE result was refused."""
    from tests.dev.test_cr0022_disk_view import admit, ob, store
    s = store()
    h = admit(s, rec_with(NONE_NEW, body=FUNCTIONAL), ob(), body=FUNCTIONAL)
    f = s.review_facts(CONTROLLER, h, purpose="TEST_REVIEW")
    assert f["mode"] == "BLACK_BOX"
    v = dict(OKV, status="INAPPLICABLE", detail="the IN_PROCESS test imports no candidate module", body_digest=None)
    assert vacuity_verdict(f, v)[0] is False                    # a black-box test is never INAPPLICABLE
    assert vacuity_verdict(dict(f, mode="IN_PROCESS"), v) == (True, "")
