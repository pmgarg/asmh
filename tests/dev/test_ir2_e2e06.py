"""E2E-06: a dispute sets the run aside ONCE. When the reworked, reviewed test fails the same candidate too, the product is wrong: the
failure takes the normal route (defect report, T13, a third build), never another re-verification of the same candidate."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.verify import failure_route as FR
from asmh.verify.enforcement import DefectReportDesk
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run35_test_dispute import _candidate, _records, _retry, b  # noqa: F401
from tests.dev.test_verify_service import needs_grader

PASSING = b"import os\n\ndef test_reachable():\n    assert os.environ['ASMH_TARGET']\n"


def _rework(b, body):  # noqa: F811
    """The rework job's new test of the disputed obligation, admitted (its review is not this test's subject)."""
    rec = TVS.ptest(b.crit, body, "TO-ADD")
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1}, mode="BLACK_BOX", version=2)
    b.store.admit(CONTROLLER, rec, body, critical=False, approved_criteria=[b.crit],
                  obligation={"id": "TO-ADD", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})


def _disputed(b, tmp_path):  # noqa: F811
    b.design()
    _candidate(b, tmp_path, 1)
    b.vc.work(b.p.prj, build_job=b.jobs())
    _retry(b)
    _candidate(b, tmp_path, 2)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "TESTS_DISPUTED", act


@needs_grader
@pytest.mark.parametrize("body", [TVI.BB_TEST + b"# reworked\n", TVI.BB_TEST], ids=["reworked", "the same body again"])
def test_a_reworked_test_that_fails_the_same_candidate_is_a_defect_of_the_product(b, tmp_path, body):  # noqa: F811
    _disputed(b, tmp_path)
    _rework(b, body)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act                         # before the fix: TESTS_DISPUTED, for ever
    d = thaw(b.p.proj("task", b.task).data)
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE" and d["defect_reports"]["count"] == 2
    assert [x["disputed"] for x in d["superseded_obligation_sets"]] == [["TO-ADD"]]
    assert len(_records(b, FR.DISPUTE_RECORD)) == 1
    _retry(b)                                                           # the third build is verified like any other
    b.repo, b.sha = TVS.make_repo(tmp_path / "good", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act


@needs_grader
def test_a_reworked_test_the_candidate_passes_ends_the_dispute(b, tmp_path):  # noqa: F811
    _disputed(b, tmp_path)
    _rework(b, PASSING)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act


@needs_grader
def test_a_crash_between_the_dispute_and_the_set_aside_still_sets_the_run_aside_once(b, tmp_path, monkeypatch):  # noqa: F811
    b.design()
    _candidate(b, tmp_path, 1)
    b.vc.work(b.p.prj, build_job=b.jobs())
    _retry(b)
    _candidate(b, tmp_path, 2)
    real = FR._set_aside

    def crash(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(FR, "_set_aside", crash)
    with pytest.raises(KeyboardInterrupt):
        b.vc.work(b.p.prj, build_job=b.jobs())
    monkeypatch.setattr(FR, "_set_aside", real)
    assert len(_records(b, FR.DISPUTE_RECORD)) == 1
    out = FR.route_failed_verification(b.p.eng, b.task, desk=DefectReportDesk(b.p.eng, b.p.clock.iso),
                                       clock=b.p.clock.iso, store=b.store)
    assert out["action"] == "TESTS_DISPUTED" and thaw(b.p.proj("task", b.task).data)["obligation_set"] is None
