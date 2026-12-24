"""Checkpoint 31 cold review F8: the phase 1 part of AT-FR-VR-08 under CR-0051 cl.3 ("a diagnosis record is present
on every failed evidence record; low confidence yields UNKNOWN"), on the composed control plane. The accuracy clause is
deferred to phase 2 or later (CR-0051 cl.1) and is not tested here.

1. Every failed evidence record has its diagnosis: A's composed plane with the real verifier (Docker black-box test),
   B's signed evidence store and D's verification controller. The failing candidate's signed FAIL evidence makes the
   controller diagnose the failure (DiagnosisBook persisted on the task, bound to the failure: task, attempt,
   candidate and observed classes; a K5 diagnosis record for the rule labels) before it routes it (T13). The
   diagnosis of one failure is never the diagnosis of another: a different candidate's failure has none, and no
   repair is allowed for it.
2. Low confidence yields UNKNOWN: on the plane's persisted DiagnosisBook, a calibrated classifier label below the 0.7
   confidence threshold, or one whose confidence is not a finite number in [0, 1], gives UNKNOWN (DIAGNOSE), never the
   label's class; a confident one gives the class. (A NaN confidence is not persisted on the plane: the event log
   refuses a non-finite number, so that diagnosis write fails closed; not claimed here.)"""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, thaw
from asmh.verify.api import FailureFacts, repair_allowed
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import RUNTIME, VERIFIER, Platform, evidence, run_task, to_implementation, verify  # noqa: F401
from tests.dev.test_verification_failure_route import b, failing  # noqa: F401 (the composed Docker build fixture)
from tests.dev.test_verify_service import needs_grader

CLASSIFIER = {"id": "asmh-failure-classifier", "kind": "agent_role"}


@needs_grader
def test_at_fr_vr_08_every_failed_evidence_record_has_the_diagnosis_of_its_failure_on_the_composed_plane(b, tmp_path):  # noqa: F811
    b.design()
    failing(b, tmp_path)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["run_outcome"] == "FAIL", act
    store = b.evidence.store(b.p.prj)
    failed = [r for r in store.all_evidence() if (r.get("result") or {}).get("outcome") == "FAIL"]
    assert failed, "the failing candidate has signed FAIL evidence"
    d = thaw(b.p.proj("task", b.task).data)
    diag, last = d.get("current_diagnosis"), d["last_failure"]
    assert last["candidate"] == b.sha
    for r in failed:
        assert b.sha in str(r.get("subject")), r.get("subject")          # the failed record is about this candidate
    assert diag and diag["failure_key"] == last["key"]  # AT-FR-VR-08: POSITIVE every-failed-evidence-record-has-its-diagnosis
    assert diag["record"] and diag["record"]["task_id"] == b.task
    assert diag["record"]["recovery_class"] == diag["result"]["recovery_class"] == "LOCAL_DEFECT"
    # the diagnosis is bound to this failure: another candidate's failure has none, and nothing may repair it
    from asmh.verify.recovery import DiagnosisBook
    book = DiagnosisBook(project_id=b.p.prj, clock=b.p.clock.iso, engine=b.p.eng)
    other = FailureFacts(b.task, int(d.get("attempt", 0) or 0), "f" * 40, tuple(last["observed"]), last.get("run_id"))
    assert book.current_for(other) is None  # AT-FR-VR-08: NEGATIVE another-failure-has-no-diagnosis
    with pytest.raises(PolicyDenied, match="no diagnosis"):
        repair_allowed(book, other)


def _failed_on_the_plane(evidence):  # noqa: F811
    p = Platform(InMemoryStateStore(), evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    cand = "sha256:" + "c" * 64
    p.controller_record(impl, last_failure={"attempt": 0, "candidate": cand, "observed": ["UNCLASSIFIED"]})
    return p, FailureFacts(impl, 0, cand, ("UNCLASSIFIED",))


@pytest.mark.parametrize("confidence", [0.5, 0.69, 1.5, -0.1, "0.9"])
def test_at_fr_vr_08_low_or_malformed_confidence_yields_unknown_on_the_plane(evidence, confidence):  # noqa: F811
    p, facts = _failed_on_the_plane(evidence)
    d = p.book.record(facts, submitted=[{"label": "TEST_ASSERTION", "confidence": confidence, "evidence": ["junit:3"]}],
                      submitter=CLASSIFIER, classifier_calibrated=True)
    assert (d.recovery_class, d.action) == ("UNKNOWN", "DIAGNOSE")  # AT-FR-VR-08: POSITIVE low-confidence-yields-unknown
    stored = thaw(p.proj("task", facts.task_id).data)["current_diagnosis"]
    assert stored["failure_key"] == facts.key and stored["result"]["recovery_class"] == "UNKNOWN"


def test_at_fr_vr_08_a_confident_calibrated_label_is_not_unknown_on_the_plane(evidence):  # noqa: F811
    p, facts = _failed_on_the_plane(evidence)
    d = p.book.record(facts, submitted=[{"label": "TEST_ASSERTION", "confidence": 0.9, "evidence": ["junit:3"]}],
                      submitter=CLASSIFIER, classifier_calibrated=True)
    assert d.recovery_class == "LOCAL_DEFECT" and d.action == "REPAIR"  # AT-FR-VR-08: NEGATIVE confident-label-is-not-unknown
    assert d.record is not None and d.record["recovery_class"] == "LOCAL_DEFECT"
