"""Checkpoint 28 (candidate CI run 51048268537, shard 15): the trajectory monitor audit of a builder run (S1.9.4,
FR-VR-13, LLD C13.6) is recorded by the result endpoint AFTER R12/T06 moved the task to VERIFYING, as a separate write
(asmh.adapters.runflow EngineRunSink._audit). Nothing made the consumers wait for it: in that window (and for good
after a crash between the two writes) a missing audit read as "no monitor match", so T12 could pass the task (after
which a match could no longer fail it: T10 leaves only RUNNING, LEASED, VERIFYING) and the merge check
``trajectory_open`` reported no finding.

Required behaviour (K2 T12 guard text "no monitor match"; FR-VR-13 "audit each builder trajectory ... a match fails the
task"): for a builder task, an audit of its CURRENT run, recorded by the verification controller, is required before
T12 and before a merge; a missing one is an open finding (fail closed: T12 refused, merge WAIT), cleared once the
controller records a PASS audit; a non-PASS audit still ends the task by T10.

Trust anchor of the new check: the task's ``monitor_audit`` entries for its ``current_run_id``, every change of them
made by an event of the verification controller's identity (only MonitorEnforcer.audit writes them), each event
matching its own hash and the next event's link (ReadView.record_provenance), and the projection equal to what the
last such event recorded.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.core.api import PreconditionFailed, SqliteStateStore, new_id, record_digest, thaw
from asmh.core.eventlog import event_hash
from asmh.core.transitions import Command
from asmh.sched.integration.worker import merge_checks
from asmh.verify.api import TaskContext, TrajectoryEvent
from asmh.verify.recovery import FailureFacts
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C1, C2, RUNTIME, SVC, VERIFIER, Clock, Evidence, Platform,
                                             failed_guards, run_task, to_implementation, verify)
from tests.dev.test_runflow import RunPlatform, _workspace, deliver, post, result

MISSING = "no trajectory monitor audit"


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = Evidence(producer, verifier, tmp_path / "ev")
    (tmp_path / "ev").mkdir()
    yield e
    e.close()


@pytest.fixture
def p(tmp_path, evidence):
    s = SqliteStateStore(tmp_path / "s.db")
    yield Platform(s, evidence=evidence)
    s.close()


def _t06(p, impl, tok):
    """The run's completion as the result endpoint commits it (R12 couples T06), WITHOUT the endpoint's later audit
    write: the window this file is about."""
    t = p.proj("task", impl)
    p.eng.transition(Command("task", impl, "T06", t.version, RUNTIME, new_id("evt"), p.prj, fencing_token=tok))
    assert p.state("task", impl) == "VERIFYING"
    return t.data["current_run_id"]


def _verifying(p):
    """A builder task VERIFYING on its current run, with a PASS obligation set on signed CURRENT evidence."""
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = _t06(p, impl, tok)
    verify(p, impl, "PASS")
    return impl, run


def _open(p, impl):
    """The integration controller's merge check port (asmh.sched.integration.worker.merge_checks.trajectory_open)."""
    c = merge_checks(p.eng, evidence_store_of=lambda pid: None, evidence_status=lambda *a, **k: "CURRENT",
                     current_versions_of=lambda pid, d: None, policy_allows=lambda *a: True,
                     policy_version=lambda: "policy/1")
    return c.trajectory_open(impl)


def _audit(p, impl, run, events=()):
    return p.cp.monitor.audit(impl, run, [TrajectoryEvent(**e) for e in events], TaskContext())


def _t12(p, impl):
    p.fire("task", impl, "T12", VERIFIER)
    return p.state("task", impl)


# ------------------------------------------------------------------------ the window between T06 and the audit write
def test_t12_and_the_merge_check_wait_for_the_audit_of_the_current_run(p):
    impl, run = _verifying(p)
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-VR-13: NEGATIVE t12-refused-while-the-builder-run-is-unaudited
        _t12(p, impl)
    assert failed_guards(exc) == ["no_unresolved_gap"] and MISSING in str(exc.value.extensions["failed"])
    found = _open(p, impl)
    assert len(found) == 1 and MISSING in found[0] and run in found[0]  # AT-FR-VR-13: NEGATIVE merge-check-open-while-the-builder-run-is-unaudited
    v = _audit(p, impl, run)
    assert v.outcome == "PASS"
    assert _open(p, impl) == []
    assert _t12(p, impl) == "SUCCEEDED"  # AT-FR-VR-13: POSITIVE t12-after-the-controllers-pass-audit


def test_a_match_recorded_after_verifying_still_fails_the_task_by_t10(p):
    impl, run = _verifying(p)
    v = _audit(p, impl, run, [{"seq": 1, "kind": "COMMAND", "value": "git log --all -p", "content": ""}])
    assert v.outcome != "PASS"
    assert p.state("task", impl) == "FAILED_TERMINAL"   # AT-FR-VR-13: NEGATIVE late-match-still-terminal-t10
    assert any(a.data.get("kind") == "ESCALATION" for a in p.listing("approval"))
    found = _open(p, impl)
    assert len(found) == 1 and "FAIL" in found[0]


def test_the_verification_worker_waits_for_the_audit_instead_of_deciding_the_run(p):
    """VerificationController.work on a task whose obligation set of the current run is recorded (PASS) but whose run
    is not audited yet: T12 is refused by its guard and the refusal is a counted WAIT, never the failure route (no
    defect report, no T13/T10 of a candidate that passed); once the controller's audit is PASS the next turn passes."""
    impl, run = _verifying(p)
    obs = thaw(p.proj("task", impl).data["obligation_set"])
    p.controller_record(impl, obligation_set={**obs, "run_id": run})
    vc = p.cp.verification(verifier=None, publisher=None)
    (res,) = [r for r in vc.work(p.prj) if r.get("task") == impl]
    assert res["action"] == "WAITING" and MISSING in res["reason"], res  # AT-FR-VR-13: NEGATIVE worker-waits-for-the-unaudited-run
    t = p.proj("task", impl)
    assert t.state == "VERIFYING" and not t.data.get("defect_reports")
    _audit(p, impl, run)
    (res,) = [r for r in vc.work(p.prj) if r.get("task") == impl]
    assert res["action"] == "T12" and p.state("task", impl) == "SUCCEEDED", res


@pytest.fixture(params=["memory", "sqlite"])
def rp(request, tmp_path, evidence):
    from asmh.core.api import InMemoryStateStore
    clock = Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "rs.db", clock=clock.dt))
    x = RunPlatform(s, clock, _workspace(tmp_path), evidence=evidence)
    yield x
    x.close()
    s.close()


def test_on_the_result_endpoint_nothing_passes_the_task_before_its_audit_is_written(rp):
    """The real B2 result path (EngineRunSink): D's MonitorEnforcer.audit is delayed by a wrapper that, at the moment
    the sink calls it (R12/T06 committed, audit not yet written), tries what a concurrent verification worker and the
    integration worker would do. Both must refuse; once the real audit (PASS) is recorded, T12 passes."""
    from tests.dev.test_runflow import started
    impl, run, _ = started(rp)
    enforcer, seen = rp.cp.monitor, {}
    real = enforcer.audit

    def delayed(task_id, run_id, events, ctx):
        seen["state"] = rp.state("task", task_id)
        verify(rp, task_id, "PASS")
        try:
            rp.fire("task", task_id, "T12", VERIFIER)
            seen["t12"] = rp.state("task", task_id)
        except PreconditionFailed as e:
            seen["t12"] = ("REFUSED", str(e.extensions.get("failed")))
        seen["open"] = _open(rp, task_id)
        return real(task_id, run_id, events, ctx)
    enforcer.audit = delayed
    deliver(rp, run, impl)
    assert post(rp, run, "result", result(impl)).body["status"] == "ACCEPTED"
    assert seen["state"] == "VERIFYING"
    assert seen["t12"][0] == "REFUSED" and MISSING in seen["t12"][1], seen   # AT-FR-VR-13: NEGATIVE endpoint-window-t12-refused
    assert len(seen["open"]) == 1 and MISSING in seen["open"][0]
    audit = thaw(rp.proj("task", impl).data["monitor_audit"])
    assert [(a["run_id"], a["outcome"]) for a in audit] == [(run, "PASS")]
    assert _t12(rp, impl) == "SUCCEEDED" and _open(rp, impl) == []  # AT-FR-VR-13: POSITIVE endpoint-t12-once-the-audit-is-written


# ---------------------------------------------------------------------------------------------- trust anchor probes
def _tamper(path, *sql):
    con = sqlite3.connect(path)
    with con:
        for q, args in sql:
            con.execute(q, args)
    con.close()


def _retried(p, impl, run):
    """The run is audited PASS, its verification FAILS, the task is retried: a new current run, VERIFYING again."""
    _audit(p, impl, run)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": C1, "observed": ["TEST_FAILED"]})
    p.book.record(FailureFacts(impl, 1, C1, ("TEST_FAILED",)))
    p.fire("task", impl, "T14", SVC)
    p.tick()
    tok = run_task(p, impl)
    run2 = _t06(p, impl, tok)
    assert run2 != run
    verify(p, impl, "PASS", candidate=C2)
    return run2


def _probe_absent(p, impl, run, tmp_path):
    p.controller_record(impl, monitor_audit=None)
    return MISSING


def _probe_empty(p, impl, run, tmp_path):
    p.controller_record(impl, monitor_audit=[])
    return MISSING


def _probe_older_copy(p, impl, run, tmp_path):
    # the controller's PASS audit of the task's EARLIER run stays on the task; the current run is not audited
    _retried(p, impl, run)
    return MISSING


def _pass_entry(run):
    return {"run_id": run, "pattern_set": "shortcut-patterns/1", "outcome": "PASS", "audit": [], "labels": [],
            "at": "2026-01-01T00:00:00Z"}


def _probe_altered_with_metadata(p, impl, run, tmp_path):
    # the controller's last event on the task (its obligation set), already followed by a later event of the project,
    # rewritten to also carry a PASS audit of the current run, payload digest and event hash recomputed, the
    # projection rewritten to match
    p.cp.engine.put_record("probe_marker", new_id("art"), {"note": "a later event of the project"}, project_id=p.prj,
                           actor=SVC, idempotency_key="probe-later")
    with p.store.read() as u:
        ev = list(u.events.of_subject("task", impl))[-1]
    env = thaw(ev.envelope)
    assert env["actor"] == VERIFIER
    env["payload"]["projection"]["data"]["monitor_audit"] = [_pass_entry(run)]
    env["payload_digest"] = record_digest(env["payload"])
    env["hash"] = event_hash(env)
    db = tmp_path / "s.db"
    _tamper(db, ("DROP TRIGGER IF EXISTS events_no_update", ()),
            ("UPDATE events SET payload=?, payload_digest=?, hash=? WHERE id=?",
             (json.dumps(env["payload"]), env["payload_digest"], env["hash"], env["id"])),
            ("UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
             (json.dumps(env["payload"]["projection"]["data"]), "task", impl)))
    return "links to"


def _probe_projection_only(p, impl, run, tmp_path):
    # a PASS audit of the current run written into the projection with no event at all
    with p.store.read() as u:
        d = thaw(u.projections.get("task", impl).data)
    d["monitor_audit"] = [_pass_entry(run)]
    _tamper(tmp_path / "s.db", ("UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
                                (json.dumps(d), "task", impl)))
    return "not what the verification controller recorded"


def _probe_alternate_path(p, impl, run, tmp_path):
    # a PASS audit of the current run written through the engine by another identity (the control plane service)
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, {"monitor_audit": [_pass_entry(run)]}, expected_version=t.version,
                      project_id=p.prj, actor=SVC, note="not the verification controller")
    return "not by the verification controller"


def _probe_alternate_root(p, impl, run, tmp_path):
    # the controller's real PASS audit of ANOTHER task's run (the planner task's), copied onto this task by the
    # controller's own identity: it audits another trajectory, not this task's current run
    (planner,) = [t for t in p.tasks("PLANNING")]
    prun = planner.data.get("current_run_id") or new_id("run")
    p.cp.monitor.audit(planner.entity_id, prun, [], TaskContext())
    other = thaw(p.proj("task", planner.entity_id).data["monitor_audit"])
    p.controller_record(impl, monitor_audit=other)
    return MISSING


PROBES = {"absent": _probe_absent, "empty": _probe_empty, "older_copy": _probe_older_copy,
          "altered_with_metadata": _probe_altered_with_metadata, "projection_only": _probe_projection_only,
          "alternate_path": _probe_alternate_path, "alternate_root": _probe_alternate_root}


@pytest.mark.parametrize("probe", sorted(PROBES))
def test_trust_anchor_probes_of_the_current_runs_audit_fail_closed(p, tmp_path, probe):
    impl, run = _verifying(p)
    why = PROBES[probe](p, impl, run, tmp_path)
    found = _open(p, impl)
    assert found and why in " ".join(found), found      # AT-FR-VR-13: NEGATIVE monitor-audit-trust-anchor-probe
    assert p.state("task", impl) == "VERIFYING"
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-VR-13: NEGATIVE monitor-audit-probe-keeps-t12-refused
        _t12(p, impl)
    assert "no_unresolved_gap" in failed_guards(exc) and why in str(exc.value.extensions["failed"])


def test_trust_anchor_control_the_controllers_audit_of_the_current_run_is_accepted(p):
    impl, run = _verifying(p)
    _audit(p, impl, run)
    p.controller_record(impl, probe_marker="a later controller write carries the audit forward unchanged")
    with pytest.raises(PreconditionFailed):          # a refused request on the task (its event has no projection)
        p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert _open(p, impl) == []
    assert _t12(p, impl) == "SUCCEEDED"  # AT-FR-VR-13: POSITIVE controllers-audit-of-the-current-run-trusted

