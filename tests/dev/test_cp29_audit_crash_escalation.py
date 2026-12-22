"""Checkpoint 29 (E04, checkpoint 28 re-review section FR-VR-13): a crash between the run result (R12/T06, the B2
result endpoint asmh.adapters.runflow EngineRunSink._result) and its trajectory monitor audit (EngineRunSink._audit)
leaves the builder task VERIFYING with an unaudited run. Since checkpoint 28 that is fail closed (T12 guard and merge
check ``trajectory_open`` refuse an unaudited run; the verification worker reports a counted WAIT). The reviewer's
requirement: prove the MANDATORY recovery / owner route on the composed plane, with a real store and a process
restart:

* the task stays fail closed across restarts (VERIFYING, no T12, no defect report, no T13/T10, no merge);
* the counted wait survives the restarts and reaches its bound, and the owner is escalated through the existing path
  (asmh.sched.waits.WaitBounds: project hold + ONE owner ESCALATION approval, in one transaction); from then on the
  task is HELD (nothing is run or decided for it);
* an owner decision resolves it per the existing design (no automatic re-audit: that is a proposed phase 2 CR): the
  owner cancels the task through the K4 cancel request (``cancel_requested``), which the plane's maintenance
  ``cancellation`` job turns into K2 T19 after D's VerificationController.stop (guard run_cancelled), and decides the
  escalation (GRANT or DENY) with the hold released through the K4 hold API.

Pre-fix (checkpoint 28 code): the escalation itself happened, but the owner's cancel never completed: the plane's
maintenance job composed the cancellation controller WITHOUT the verification controller's stop port
(``ControlPlane.maintenance`` -> ``self.cancellation(project_id, sandbox=...)``), so for a VERIFYING task
``verification_stop`` was never recorded and T19 stayed refused ("verification job not stopped by the verification
controller") on every tick: the escalated task could never be resolved by the owner (same for a project-wide
tasks.cancel_all, P17).

TRUST ANCHOR of the owner route: the task's ``verification_stop`` {by, run_id} (written only by the verification
controller's identity through VerificationController.stop; T19's guard run_cancelled checks it is the controller's
and for the CURRENT run), the task's ``cancel_requested`` (K4 cancel by an authenticated principal, or P17's effect),
the persistent wait record and its own ESCALATION approval (asmh.sched.waits trust anchors, unchanged).
"""
from __future__ import annotations

import pytest

from asmh.core.api import Command, PreconditionFailed, SqliteStateStore, new_id, thaw
from asmh.sched.integration.plane import verification_plane
from asmh.sched.waits import MAX_WAIT_S, WAIT_RECORD, wait_record_id
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp22d_env_currency import FakeExecutor
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_runflow import RunPlatform, _workspace, deliver, post, result, started
from tests.dev.test_verification_plane import _ports

MISSING = "no trajectory monitor audit"
OWNER = IF.OWNER


class ProcessCrash(BaseException):
    """The control-plane process dies (nothing after this line of the endpoint runs; nothing is caught)."""


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    (tmp_path / "ev").mkdir()
    e = IF.Evidence(producer, verifier, tmp_path / "ev")
    yield e
    e.close()


def _crash_after_the_result(tmp_path, clock, evidence):
    """Process 1: the real B2 result endpoint commits R12/T06 and the process dies before the monitor audit."""
    db = tmp_path / "cp.db"
    s = SqliteStateStore(db, clock=clock.dt)
    rp = RunPlatform(s, clock, _workspace(tmp_path), evidence=evidence)
    try:
        impl, run, _ = started(rp)
        deliver(rp, run, impl)

        def crash(*a, **kw):
            raise ProcessCrash("the process died between the run result and its audit")
        rp.cp.monitor.audit = crash
        with pytest.raises(ProcessCrash):
            post(rp, run, "result", result(impl))
        t = rp.proj("task", impl)
        assert t.state == "VERIFYING" and rp.state("execution_run", run) == "COMPLETED"
        assert not t.data.get("monitor_audit")
        return db, rp.prj, impl, run
    finally:
        rp.close()
        s.close()


class Process:
    """One process of the control plane over the same SQLite file: startup recovery, then the composed verification
    plane (production composition, asmh.sched.integration.plane.verification_plane) and the maintenance jobs."""

    def __init__(self, db, clock, evidence, prj, tmp_path, n):
        self.store = SqliteStateStore(db, clock=clock.dt)
        self.p = IF.Platform(self.store, clock, evidence=evidence)
        self.p.prj = prj
        out = self.p.cp.recovery().start()
        assert out.chain_ok and not out.read_only
        (tmp_path / f"proc{n}").mkdir()
        self.plane = verification_plane(self.p.cp, prj, **_ports(self.p, evidence, tmp_path / f"proc{n}",
                                                                 executor=FakeExecutor()))
        self.p.cp.run_sandbox = IF.Sandboxes()      # the trial composes C's sandbox manager here (adapters/trial.py)
        self.p.cp.dispatcher.drain()                 # the outbox of process 1 (verification.enqueue of T06)
        self.jobs = self.p.cp.maintenance(prj)

    def verification_round(self, impl):
        out = self.plane.workers()["verification"](self.p.prj)
        return [r for r in out if r.get("task") == impl]

    def close(self):
        self.store.close()


def _wait(p, impl):
    with p.store.read() as u:
        r = u.projections.get(f"record:{WAIT_RECORD}", wait_record_id(p.prj, f"task-verification:{impl}"))
    return None if r is None else thaw(r.data)


def _escalations(p, subject=WAIT_RECORD):
    """The project's owner ESCALATION approvals about ``subject`` (the persistent wait; "task": a T10/T15 escalation)."""
    with p.store.read() as u:
        return [a for a in u.projections.list("approval")
                if a.data.get("project_id") == p.prj and a.data.get("kind") == "ESCALATION"
                and (a.data.get("subject") or {}).get("type") == subject]


def _decided_anything(p, impl):
    """Every K2 transition and every controller decision on the task after T06: none may exist while it waits."""
    with p.store.read() as u:
        evs = [e for e in u.events.of_subject("task", impl)]
    tids = [e.transition_id for e in evs]
    after = tids[tids.index("T06") + 1:] if "T06" in tids else tids
    return [t for t in after if t in ("T12", "T13", "T10", "T19", "T07")]


def _held_task_untouched(q, impl):
    t = q.p.proj("task", impl)
    assert t.state == "VERIFYING" and not t.data.get("defect_reports") and _decided_anything(q.p, impl) == []
    assert not t.data.get("monitor_audit") and _escalations(q.p, "task") == []


def _merged(q):
    """Anything merged: a merge request MERGED, a verified baseline, or an external MERGE operation intent."""
    with q.store.read() as u:
        return ([r.entity_id for r in u.projections.list("record:merge_request") if r.data.get("status") == "MERGED"]
                + [r.entity_id for r in u.projections.list("record:verified_baseline")]
                + [i.entity_id for i in u.projections.list("side_effect_intent")
                   if "MERGE" in str(i.data.get("operation") or i.data.get("kind") or "")])


@pytest.mark.parametrize("decision", ["GRANT", "DENY"])
def test_an_audit_crash_stays_fail_closed_escalates_at_the_bound_and_the_owner_resolves_it(tmp_path, evidence,
                                                                                         decision):
    clock = IF.Clock()
    q = None
    try:
        db, prj, impl, run = _crash_after_the_result(tmp_path, clock, evidence)
        # ---- process 2: the verifier's job for the run is done (PASS obligation set on signed evidence): the only
        # missing piece is the trajectory audit that the crash lost
        q = Process(db, clock, evidence, prj, tmp_path, 2)
        IF.verify(q.p, impl, "PASS")
        obs = thaw(q.p.proj("task", impl).data["obligation_set"])
        q.p.controller_record(impl, obligation_set={**obs, "run_id": run})
        found = q.plane.checks.trajectory_open(impl)
        assert len(found) == 1 and MISSING in found[0] and run in found[0]
        for n in (1, 2):
            (res,) = q.verification_round(impl)
            assert res["action"] == "WAITING" and MISSING in res["reason"], res  # AT-FR-VR-13: NEGATIVE audit-crash-worker-counted-wait
            assert res["bound"]["action"] == "WAIT_COUNTED" and _wait(q.p, impl)["attempts"] == n
            clock.advance(seconds=60)
        _held_task_untouched(q, impl)
        q.close()
        # ---- process 3 (restart): the count continues from the committed record, never from zero
        q = Process(db, clock, evidence, prj, tmp_path, 3)
        (res,) = q.verification_round(impl)
        assert res["action"] == "WAITING" and _wait(q.p, impl)["attempts"] == 3, res
        assert _escalations(q.p) == [] and not q.p.proj("project", prj).data.get("on_hold")
        clock.advance(seconds=MAX_WAIT_S)                # the plane-clock bound of the same wait (since its first round)
        (res,) = q.verification_round(impl)
        assert res["action"] == "WAIT_ESCALATED", res  # AT-FR-VR-13: NEGATIVE audit-crash-wait-escalates-to-the-owner
        (esc,) = _escalations(q.p)
        w = _wait(q.p, impl)
        assert w["status"] == "ESCALATED" and w["escalation"]["approval"] == esc.entity_id and w["attempts"] == 4
        assert MISSING in w["escalation"]["reason"] and esc.state == "REQUESTED"
        assert thaw(esc.data["subject"]) == {"type": WAIT_RECORD, "id": wait_record_id(prj, f"task-verification:{impl}")}
        assert q.p.proj("project", prj).data.get("on_hold") is True
        # ---- process 4 (restart after the escalation): held, nothing run or decided, asked exactly once
        q.close()
        q = Process(db, clock, evidence, prj, tmp_path, 4)
        for _ in range(3):
            (res,) = q.verification_round(impl)
            assert res["action"] == "HELD", res
        _held_task_untouched(q, impl)
        assert len(_escalations(q.p)) == 1 and _wait(q.p, impl)["attempts"] == 4
        with pytest.raises(PreconditionFailed):      # T12 itself refuses the unaudited run (guard no_unresolved_gap)
            q.p.fire("task", impl, "T12", IF.VERIFIER)
        found = q.plane.checks.trajectory_open(impl)
        assert len(found) == 1 and MISSING in found[0]   # AT-FR-VR-13: NEGATIVE audit-crash-merge-check-open
        assert q.plane.workers()["integration"](q.p.prj) == []        # the integration worker: nothing to merge
        assert _merged(q) == [] and q.p.state("task", impl) == "VERIFYING"
        # ---- the owner's decision (existing design): cancel the task (K4 :cancel -> cancel_requested; the plane's
        # maintenance cancellation job stops D's verification job of the run, then K2 T19) and decide the escalation
        t = q.p.proj("task", impl)
        q.p.eng.record_data("task", impl, {"cancel_requested": True, "cancel_reason": "audit lost in a crash",
                                           "cancel_requested_by": OWNER}, expected_version=t.version,
                            project_id=q.p.prj, actor=OWNER, note="cancel requested (T19 follows cancel.confirmed)")
        assert "cancellation" in q.jobs.jobs
        q.jobs.run_due()
        q.p.cp.dispatcher.drain()
        t = q.p.proj("task", impl)
        assert t.state == "CANCELLED", (t.state, t.data.get("verification_stop"))  # AT-FR-VR-13: POSITIVE audit-crash-owner-cancel-resolves
        assert thaw(t.data["verification_stop"]) | {"stopped_at": None} == {"by": CONTROLLER["id"], "run_id": run,
                                                                             "stopped_at": None}
        assert q.p.state("execution_run", run) == "COMPLETED" and not t.data.get("defect_reports")
        if decision == "GRANT":
            q.p.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])
        else:
            q.p.approvals.deny(esc.entity_id, OWNER)
        pj = q.p.proj("project", prj)
        # the owner's K4 :release-hold (ApiApp.may_hold authorises the human's own request; composed with the API
        # app only): the service holder releases here, as in test_cp23_bounded_waits
        q.p.cp.lifecycle.release_hold(prj, actor=IF.SVC, expected_version=pj.version)
        # ---- afterwards: nothing more for the task, nothing merged, nobody asked again
        assert q.verification_round(impl) == []
        q.plane.workers()["integration"](q.p.prj)
        assert _merged(q) == [] and q.p.state("task", impl) == "CANCELLED"
        assert len(_escalations(q.p)) == 1 and not q.p.proj("project", q.p.prj).data.get("on_hold")
        key = f"task-verification:{impl}"
        if decision == "GRANT":
            assert q.p.cp.waits.released_decision(q.p.prj, key) == "GRANTED"
        else:
            assert [d["key"] for d in q.p.cp.waits.denied(q.p.prj)] == [key]
    finally:
        if q is not None:
            q.close()


def test_control_an_audited_run_on_the_same_composed_plane_is_never_held_by_the_monitor_wait(tmp_path, evidence):
    """Control: the same flow without the crash (the endpoint writes the controller's PASS audit). The worker does not
    wait for the monitor: it decides the run at once through the existing failure route (here T10: this test's
    synthetic evidence is not CURRENT under the composed plane's live versions), so the WAIT above is the missing
    audit's and nothing else's; no persistent-wait escalation is raised."""
    clock = IF.Clock()
    db = tmp_path / "cp.db"
    s = SqliteStateStore(db, clock=clock.dt)
    rp = RunPlatform(s, clock, _workspace(tmp_path), evidence=evidence)
    try:
        impl, run, _ = started(rp)
        deliver(rp, run, impl)
        assert post(rp, run, "result", result(impl)).body["status"] == "ACCEPTED"
        audit = thaw(rp.proj("task", impl).data["monitor_audit"])
        assert [(a["run_id"], a["outcome"]) for a in audit] == [(run, "PASS")]
        prj = rp.prj
    finally:
        rp.close()
        s.close()
    q = Process(db, clock, evidence, prj, tmp_path, 2)
    try:
        IF.verify(q.p, impl, "PASS")
        obs = thaw(q.p.proj("task", impl).data["obligation_set"])
        q.p.controller_record(impl, obligation_set={**obs, "run_id": run})
        assert q.plane.checks.trajectory_open(impl) == []
        (res,) = q.verification_round(impl)
        assert MISSING not in str(res.get("reason")) and not res.get("monitor"), res
        assert res["action"] == "T12_REFUSED" and res["route"]["action"] == "T10", res
        assert q.p.state("task", impl) == "FAILED_TERMINAL" and _escalations(q.p) == []
    finally:
        q.close()


STOP_PROBES = {
    "absent": lambda run, clock: None,
    "empty": lambda run, clock: {},
    "older_copy": lambda run, clock: {"by": CONTROLLER["id"], "run_id": new_id("run"), "stopped_at": clock.iso()},
    "alternate_identity": lambda run, clock: {"by": "someone-else", "run_id": run, "stopped_at": clock.iso()},
}


@pytest.mark.parametrize("probe", sorted(STOP_PROBES))
def test_trust_anchor_the_owner_cancel_of_the_held_task_needs_the_controllers_stop_of_the_current_run(
        tmp_path, evidence, probe):
    """Trust anchor of the owner route (K2 T19 guard run_cancelled, unchanged): ABSENT, EMPTY, OLDER COPY (a stop of
    another run) and ALTERNATE IDENTITY (a stop not by the verification controller) never cancel the VERIFYING task;
    the maintenance job without a stop it recorded itself would never end it either (pre-fix composition)."""
    clock = IF.Clock()
    db, prj, impl, run = _crash_after_the_result(tmp_path, clock, evidence)
    q = Process(db, clock, evidence, prj, tmp_path, 2)
    try:
        stop = STOP_PROBES[probe](run, clock)
        t = q.p.proj("task", impl)
        q.p.eng.record_data("task", impl, {"verification_stop": stop}, expected_version=t.version, project_id=prj,
                            actor=IF.SVC, note="probe")
        t = q.p.proj("task", impl)
        with pytest.raises(PreconditionFailed) as exc:
            q.p.eng.transition(Command("task", impl, "T19", t.version, IF.SVC, new_id("evt"), prj))
        assert "run_cancelled" in str(exc.value.extensions.get("failed")), exc.value.extensions
        assert q.p.state("task", impl) == "VERIFYING"
    finally:
        q.close()
