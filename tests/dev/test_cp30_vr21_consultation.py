"""Checkpoint 30 wave 2, owner decision 7 (approved 2026-12-23; FR-VR-21, AT-FR-VR-21; LLD C03.5 row
REQUIREMENT_MISUNDERSTANDING: "Open consultation on the requirement | FAILED_RETRYABLE -> INVALIDATED; replan after
clarification").

AT-FR-VR-21: "Low-confidence diagnoses never produce REPAIR; a seeded requirement-misunderstanding failure is routed
to consultation, not to repeated repair." Before this checkpoint the composed plane replanned such a failure at once
(T16, no question to the owner). Now:

* the verification controller step ControlPlane.consult_before_replan opens a consultation on the task (a K5
  consultation-request record bound to the failure: ``recovery.key``) and requests the owner's ASK approval of the task,
  bound to the task's CURRENT binds (task basis, failure facts, attempt budget);
* K2 T16 (``replan_class`` as the plane composes it) holds while that consultation is not answered: no ASK GRANTED by an
  authorised human for exactly this consultation and the task's current binds; nothing retries the task meanwhile
  (T14 needs a retry diagnosis; the run-failure diagnosis leaves the replan classes to their own rule);
* the owner's GRANT of that ASK answers it (option 1, replan); T16 then replans (INVALIDATED + a PLANNING task). An
  answer choosing the hold option, a DENY or an expiry keeps the task held;
* other failure classes route as before (MISSING_INFORMATION replans at once).

TRUST ANCHOR: the ASK approval record of B's approval machine (state GRANTED only through A01: approver_authorised =
an owner or security_approver human of the trusted directory, separation of duties, binds current at grant time),
read at T16 in the guard's own transaction: kind ASK, subject this task, the consultation's own approval id, binds
digest equal to the task's CURRENT binds digest (B's task_binds: a newer failure, attempt budget or basis makes it
stale), unexpired, approver a human. The consultation record (task data written by C's RequirementsService) only says
WHICH approval answers WHICH failure; it is never the answer itself. Probes below: ABSENT, EMPTY, OLDER COPY, ALTERED
TOGETHER WITH ITS METADATA, ALTERNATE PATH (direct engine T16; an approval of another kind/subject)."""
from __future__ import annotations

import pytest

from asmh.core.api import Command, InMemoryStateStore, PolicyDenied, PreconditionFailed, thaw
from asmh.verify.api import FailureFacts, repair_allowed
from tests.dev import test_runflow as R
from tests.dev.test_at_recovery_cancel import _fail_run, _transitions, runplat  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (OWNER, RUNTIME, SVC, VERIFIER, Platform, evidence, run_task,  # noqa: F401
                                             to_implementation, verify)

RM = "REQUIREMENT_MISUNDERSTANDING"
REQ_SVC = {"id": "asmh-requirements", "kind": "service"}
CLASSIFIER = {"id": "asmh-failure-classifier", "kind": "agent_role"}


def _diagnose_and_tick(p, rounds=2):
    """The plane's recovery step WITHOUT the consultation step (what ran before decision 7): the controller's
    run-failure diagnosis and A's scheduler (past any backoff)."""
    for _ in range(rounds):
        p.cp.diagnose_run_failures(p.prj)
        p.clock.advance(days=1)
        p.cp.scheduler(p.prj).tick()


def _route(p, rounds=2):
    """The plane's recovery step as the trial conductor runs it each round: run-failure diagnosis, the recovery
    consultation step (decision 7), then A's scheduler."""
    out = []
    for _ in range(rounds):
        p.cp.diagnose_run_failures(p.prj)
        out.append(p.cp.consult_before_replan(p.prj))
        p.clock.advance(days=1)
        p.cp.scheduler(p.prj).tick()
    return out


def _consultations(p, task):
    return {cid: rec for cid, rec in (thaw(p.proj("task", task).data).get("consultations") or {}).items()
            if isinstance(rec, dict) and rec.get("recovery")}


def _t16(p, task):
    cur = p.proj("task", task)
    return p.eng.transition(Command("task", task, "T16", cur.version, SVC, f"t16-{cur.version}", p.prj))


def _seq_of(p, task, transition):
    return [e.seq for e in p.store.iter_events() if e.subject_id == task and e.transition_id == transition]


def test_at_fr_vr_21_a_seeded_requirement_misunderstanding_is_routed_to_consultation_not_repair(runplat):
    """Proves AT-FR-VR-21 (second clause) on the composed plane with C's real runtime path: the runtime's own K1 result
    reports a FAILED run of class REQUIREMENT_MISUNDERSTANDING (the seeded failure). The plane holds the task in
    FAILED_RETRYABLE: no replan (T16) and no retry/repair (T14) before the owner answers; the controller opens a
    consultation bound to the failure and asks the owner (ASK bound to the task); the answer (the owner's GRANT) lets
    T16 replan. Failing before (decision 7): the plane's first scheduler tick fired T16 (INVALIDATED) with no
    consultation."""
    p = runplat
    impl, run, _ = R.started(p)
    assert _fail_run(p, impl, run, RM)["status"] == "ACCEPTED"
    assert p.state("task", impl) == "FAILED_RETRYABLE"
    # ABSENT: no consultation opened yet -> T16 holds, nothing retries
    _diagnose_and_tick(p)
    trs = _transitions(p, impl)
    assert "T16" not in trs and p.state("task", impl) == "FAILED_RETRYABLE", (trs, p.state("task", impl))  # AT-FR-VR-21: NEGATIVE misunderstanding-never-replanned-without-consultation
    # the controller's consultation step opens one consultation and asks the owner
    _route(p)
    (cid, rec), = _consultations(p, impl).items()
    ref = thaw(p.proj("task", impl).data)["requirement_refs"][0]
    assert rec["status"] == "OPEN" and rec["requirement_ref"] == ref and rec["recovery"]["recovery_class"] == RM  # AT-FR-VR-21: POSITIVE misunderstanding-routed-to-consultation
    assert rec["run"] == run and len(rec["options"]) == 2 and rec["question"]
    ask = p.proj("approval", rec["approval"])
    assert ask.state == "REQUESTED" and ask.data["kind"] == "ASK" and thaw(ask.data["subject"]) == {"type": "task", "id": impl}
    assert ask.data["required_role"] == "owner"
    trs = _transitions(p, impl)
    assert not {"T14", "T16"} & set(trs) and int(thaw(p.proj("task", impl).data).get("attempt", 0)) == 0  # AT-FR-VR-21: NEGATIVE unanswered-consultation-holds-no-repeated-repair
    # idempotent: more rounds open nothing more and ask once
    _route(p)
    assert list(_consultations(p, impl)) == [cid]
    with p.store.read() as u:
        asks = [a.entity_id for a in u.projections.list("approval") if a.data.get("kind") == "ASK"
                and (a.data.get("subject") or {}).get("id") == impl]
    assert asks == [rec["approval"]]
    # ALTERNATE PATH: T16 fired straight at the engine is refused by the same guard
    with pytest.raises(PreconditionFailed):
        _t16(p, impl)
    # the owner answers (GRANT through B's approval service): replan
    p.grant(rec["approval"], OWNER)
    _route(p)
    assert p.state("task", impl) == "INVALIDATED" and "T16" in _transitions(p, impl)  # AT-FR-VR-21: POSITIVE answered-consultation-then-replan
    assert [t for t in p.tasks("PLANNING") if t.state != "SUCCEEDED"], "T16 creates the replanning task"
    assert "T14" not in _transitions(p, impl)
    opened = [e.seq for e in p.store.iter_events() if e.subject_id == impl and "recovery consultation" in
              str((thaw(e.payload) or {}).get("note"))]
    assert opened and opened[0] < _seq_of(p, impl, "T16")[0]          # the question came before the replan


def test_vr21_a_diagnosed_requirement_misunderstanding_waits_for_the_owner_too(evidence):  # noqa: F811
    """The diagnosed path: a verifier-observed failure whose current diagnosis is REQUIREMENT_MISUNDERSTANDING / REPLAN
    (a calibrated classifier's MISSING_CONTEXT label, LLD C13.10 table) is held the same way; the consultation is bound
    to that diagnosis's failure key. Failing before: the scheduler replanned at once."""
    p = Platform(InMemoryStateStore(), evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    cand = "sha256:" + "c" * 64
    p.controller_record(impl, last_failure={"attempt": 0, "candidate": cand, "observed": ["MISREAD_SPEC"]})
    facts = FailureFacts(impl, 0, cand, ("MISREAD_SPEC",))
    d = p.book.record(facts, submitted=[{"label": "MISSING_CONTEXT", "confidence": 0.9, "evidence": ["log:7"]}],
                      submitter=CLASSIFIER, classifier_calibrated=True)
    assert (d.recovery_class, d.action) == (RM, "REPLAN")
    for _ in range(2):
        p.clock.advance(days=1)
        p.cp.scheduler(p.prj).tick()
    assert p.state("task", impl) == "FAILED_RETRYABLE" and "T16" not in _transitions(p, impl)  # AT-FR-VR-21: NEGATIVE diagnosed-misunderstanding-held-until-consulted
    p.cp.consult_before_replan(p.prj)
    (cid, rec), = _consultations(p, impl).items()
    assert rec["recovery"]["failure_key"] == facts.key and rec["recovery"]["source"] == "diagnosis"
    p.clock.advance(days=1)
    p.cp.scheduler(p.prj).tick()
    assert p.state("task", impl) == "FAILED_RETRYABLE"
    p.grant(rec["approval"], OWNER)
    p.cp.scheduler(p.prj).tick()
    assert p.state("task", impl) == "INVALIDATED"


def test_vr21_trust_anchor_probes_older_copy_altered_with_metadata_empty_and_hold_answer(runplat):
    """The five trust-anchor probes against the T16 hold (each refuses the replan):
    EMPTY (the consultation names no approval), ALTERED TOGETHER WITH ITS METADATA (the record rewritten to name a
    GRANTED approval of another kind and subject: the requirement's SPEC approval), OLDER COPY (the record's failure key
    rolled back to an earlier failure; the GRANT made stale by a newer failure fact on the task), an answer through
    RequirementsService.answer alone (no GRANT: a principal dict is not the anchor), and the owner's HOLD answer (option
    2) even with the ASK granted. ABSENT and ALTERNATE PATH (direct engine T16) are in the first test."""
    p = runplat
    impl, run, _ = R.started(p)
    assert _fail_run(p, impl, run, RM)["status"] == "ACCEPTED"
    _route(p, rounds=1)
    (cid, rec), = _consultations(p, impl).items()

    def rewrite(**patch):
        cur = p.proj("task", impl)
        cons = thaw(cur.data)["consultations"]
        cons[cid] = {**cons[cid], **patch}
        p.eng.record_data("task", impl, {"consultations": cons}, expected_version=cur.version, project_id=p.prj,
                          actor=REQ_SVC, note="probe: consultation record rewritten")

    def refused():
        with pytest.raises(PreconditionFailed):
            _t16(p, impl)
        return p.state("task", impl) == "FAILED_RETRYABLE"

    # answered through the service only (no GRANT): held
    p.req.answer(impl, cid, choice=rec["options"][0], principal=OWNER)
    assert refused()  # AT-FR-VR-21: NEGATIVE service-answer-without-owner-grant-holds
    # ALTERED TOGETHER WITH ITS METADATA: point the record at a GRANTED approval of another kind and subject
    with p.store.read() as u:
        spec = [a.entity_id for a in u.projections.list("approval") if a.state == "GRANTED" and a.data.get("kind") == "SPEC"]
    assert spec
    rewrite(approval=spec[0])
    assert refused()
    # EMPTY: no approval named
    rewrite(approval="")
    assert refused()
    # restore and grant the real ASK
    rewrite(approval=rec["approval"], status="OPEN", answer=None)
    p.grant(rec["approval"], OWNER)
    # OLDER COPY (rollback): the record's failure key replaced by an earlier failure's key
    rewrite(recovery={**rec["recovery"], "key": "sha256:" + "0" * 64})
    assert refused()
    rewrite(recovery=rec["recovery"])
    # the owner's HOLD answer (option 2) keeps it held although the ASK is granted
    rewrite(status="ANSWERED", answer=rec["options"][1])
    assert refused()  # AT-FR-VR-21: NEGATIVE hold-answer-keeps-the-task-held
    rewrite(status="OPEN", answer=None)
    # OLDER COPY of the grant: a newer failure fact on the task makes the GRANT stale (task binds changed)
    p.controller_record(impl, last_failure_class="UNKNOWN")
    assert refused()  # AT-FR-VR-21: NEGATIVE stale-grant-of-an-earlier-task-state-holds
    # the controller's step asks again, bound to the task as it is now; the owner's new GRANT answers it
    _route(p, rounds=1)
    (_, again), = _consultations(p, impl).items()
    assert again["approval"] != rec["approval"] and rec["approval"] in again["asks"]
    p.grant(again["approval"], OWNER)
    _t16(p, impl)
    assert p.state("task", impl) == "INVALIDATED"


def test_vr21_other_replan_classes_are_unchanged(runplat):
    """Other failure classes route as before: a run-reported MISSING_INFORMATION replans at once (T16) and no
    consultation is opened by the recovery step."""
    p = runplat
    impl, run, _ = R.started(p)
    assert _fail_run(p, impl, run, "MISSING_INFORMATION")["status"] == "ACCEPTED"
    _route(p, rounds=1)
    assert p.state("task", impl) == "INVALIDATED" and not _consultations(p, impl)


@pytest.mark.parametrize("confidence, want", [(0.5, "UNKNOWN"), (0.69, "UNKNOWN"), (0.9, "LOCAL_DEFECT")])
def test_at_fr_vr_21_low_confidence_diagnoses_never_produce_repair_on_the_plane(evidence, confidence, want):  # noqa: F811
    """Proves AT-FR-VR-21 (first clause) on the composed plane: a verifier-observed failure with no rule label,
    diagnosed in the plane's persisted DiagnosisBook from a calibrated classifier label that would mean REPAIR
    (TEST_ASSERTION): below the 0.7 confidence threshold the diagnosis is UNKNOWN / DIAGNOSE, the plane's repair check
    refuses a repair ticket, and the scheduler's retry is a diagnostic re-run (T14 with the DIAGNOSE action); at 0.9 it
    is LOCAL_DEFECT / REPAIR and the repair is allowed."""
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
    facts = FailureFacts(impl, 0, cand, ("UNCLASSIFIED",))
    d = p.book.record(facts, submitted=[{"label": "TEST_ASSERTION", "confidence": confidence, "evidence": ["junit:3"]}],
                      submitter=CLASSIFIER, classifier_calibrated=True)
    assert d.recovery_class == want
    if want == "UNKNOWN":
        assert d.action == "DIAGNOSE" and p.book.current_for(facts).action != "REPAIR"  # AT-FR-VR-21: NEGATIVE low-confidence-never-repair
        with pytest.raises(PolicyDenied):
            repair_allowed(p.book, facts)
    else:
        assert d.action == "REPAIR"  # AT-FR-VR-21: POSITIVE confident-diagnosis-may-repair
        repair_allowed(p.book, facts)


# ------------------------------------------------------------------------------------------- K2 overlay CR-0042
OVERLAY = "CR-0042.k2-t16-consultation-before-replan.json"


def test_cr0042_overlay_narrows_only_the_t16_guard_text_and_fails_closed():
    """The runtime K2 overlay (asmh/core/overlays/) applies to the verbatim baseline copy: T16's guard text gains the
    consultation clause; its trigger, pre, effects and every other transition are unchanged. A stale `from`, an
    entry that would rewrite (not append to) a guard, or any other key is refused (ValueError)."""
    import copy
    import json
    from importlib import resources

    import yaml

    from asmh.core.statemachines import K2_OVERLAYS, apply_overlay, k2
    assert OVERLAY in K2_OVERLAYS
    raw = yaml.safe_load(resources.files("asmh.core").joinpath("contracts", "state-machines.yaml").read_text())
    ov = json.loads(resources.files("asmh.core").joinpath("overlays", OVERLAY).read_text())
    base = {t["id"]: t for t in raw["task"]["transitions"]}
    t16 = k2().transitions["T16"]
    assert t16.guard.startswith(base["T16"]["guard"] + "; ") and "consultation" in t16.guard
    assert t16.pre == ("replan_class",) and t16.trigger == base["T16"]["trigger"] and t16.to == "INVALIDATED"
    for bad in ({**ov["narrow_guard"][0], "from": "other text"}, {**ov["narrow_guard"][0], "append": "replaced"},
                {**ov["narrow_guard"][0], "append": "; "}):
        with pytest.raises(ValueError):
            apply_overlay(copy.deepcopy(raw), {**ov, "narrow_guard": [bad]}, name="probe")
    with pytest.raises(ValueError):
        apply_overlay(copy.deepcopy(raw), {**ov, "replace_pre": []}, name="probe")
