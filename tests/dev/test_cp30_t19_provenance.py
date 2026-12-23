"""Checkpoint 30 (E02/E04, checkpoint 29 re-review section 6 and Appendix A probe "T19 accepts asserted field alone"):
K2 T19's guard ``run_cancelled`` (asmh.sched.task_effects) cancelled a VERIFYING task on the task projection's
``verification_stop`` {by, run_id} field ALONE: any writer that put a field naming the verification controller and the
current run satisfied it; no provenance of the stop was consulted.

Required behaviour: the stop must be backed by the verification controller's OWN record of the stop of the CURRENT run
(the write VerificationController.stop makes once it observed the job end), read through the guard's view: the value
the projection holds was written (last changed) by a committed event of the controller's identity, that event matching
its own hash, payload digest and the next event's link, and naming the current run. A field inserted by any other
writer, the controller's stop of a stale run, an altered event, a projection-only value or a value carried forward by
an unrelated controller write never satisfies T19. A completed or late verification job never advances the task after
the owner's cancel (no T12, no T13 and no failure route once ``cancel_requested`` is on the task or the run's
verification was stopped; after T19 nothing).

TRUST ANCHOR of the new check: the committed events of the task (state store, hash-chained event log, written by the
engine), and among them the event that last changed ``verification_stop``, whose actor must be the verification
controller's service identity {id asmh-verification-controller, kind service} (only VerificationController.stop writes
it). Who can write it: any in-process holder of the engine can name that identity (named residual, E02 trusted-writer
class); a store-level writer that rewrites the LAST event of the project chain together with its hash is the signed
log anchor's to detect (CP22-03).
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.core.api import Command, Conflict, PreconditionFailed, SqliteStateStore, new_id, record_digest, thaw
from asmh.core.eventlog import event_hash
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C1, C2, OWNER, RUNTIME, SVC, VERIFIER, Evidence, Platform, Sandboxes,
                                             failed_guards, run_task, to_implementation, verify)
from asmh.verify.recovery import FailureFacts

IMPOSTOR = {"id": VERIFIER["id"], "kind": "human"}      # the controller's id under another principal kind


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    (tmp_path / "ev").mkdir()
    e = Evidence(producer, verifier, tmp_path / "ev")
    yield e
    e.close()


@pytest.fixture
def p(tmp_path, evidence):
    s = SqliteStateStore(tmp_path / "s.db")
    yield Platform(s, evidence=evidence)
    s.close()


def _verifying(p):
    """A builder task VERIFYING on its current run (the result endpoint's PASS trajectory audit recorded)."""
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    assert p.state("task", impl) == "VERIFYING"
    return impl, p.proj("task", impl).data["current_run_id"]


def _write(p, impl, actor, **data):
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, data, expected_version=t.version, project_id=p.prj, actor=actor, note="probe")


def _stop(run, at="2026-12-23T10:00:00.000Z"):
    return {"by": VERIFIER["id"], "run_id": run, "stopped_at": at}


def _t19(p, impl):
    t = p.proj("task", impl)
    return p.eng.transition(Command("task", impl, "T19", t.version, SVC, new_id("evt"), p.prj))


def _refused(p, impl):
    with pytest.raises(PreconditionFailed) as exc:
        _t19(p, impl)
    assert "run_cancelled" in failed_guards(exc)
    assert p.state("task", impl) == "VERIFYING"
    return str(exc.value.extensions["failed"])


def _tamper(path, *sql):
    con = sqlite3.connect(path)
    with con:
        for q, args in sql:
            con.execute(q, args)
    con.close()


def _stop_writers(p, impl):
    """(actor, value) of every committed event of the task that changed verification_stop, oldest first."""
    out, prev = [], object()
    with p.store.read() as u:
        for ev in u.events.of_subject("task", impl):
            after = thaw(ev.payload).get("projection")
            if not isinstance(after, dict):
                continue
            v = after["data"].get("verification_stop")
            if v != prev:
                out.append((thaw(ev.envelope["actor"]), v))
                prev = v
    return out


# ------------------------------------------------------------------ unauthorized insertion of a current-run stop
@pytest.mark.parametrize("writer", ["control-plane", "runtime", "owner", "impostor"])
def test_a_current_run_stop_inserted_by_another_writer_never_cancels_the_verifying_task(p, writer):
    actor = {"control-plane": SVC, "runtime": RUNTIME, "owner": OWNER, "impostor": IMPOSTOR}[writer]
    impl, run = _verifying(p)
    _write(p, impl, actor, verification_stop=_stop(run))       # exactly the field the controller would write
    why = _refused(p, impl)
    assert "not by the verification controller" in why, why
    assert p.state("execution_run", run) == "COMPLETED"


# ------------------------------------------------------------------ trust anchor probes
def _probe_absent(p, impl, run, tmp_path):
    return "not stopped by the verification controller"


def _probe_empty(p, impl, run, tmp_path):
    p.controller_record(impl, verification_stop={})
    return "not stopped by the verification controller"


def _probe_older_copy(p, impl, run, tmp_path):
    # the controller's own stop of this run, removed and then restored byte for byte by another writer (rollback)
    p.cp.verification(None, None).stop(impl)
    good = thaw(p.proj("task", impl).data["verification_stop"])
    _write(p, impl, SVC, verification_stop=None)
    _write(p, impl, SVC, verification_stop=good)
    return "not by the verification controller"


def _probe_stale_run(p, impl, run, tmp_path):
    # the controller's own stop record, but of a run that is not the task's current run
    p.controller_record(impl, verification_stop=_stop(new_id("run")))
    return "not the current run"


def _probe_foreign_writer(p, impl, run, tmp_path):
    # a foreign writer's field, then an unrelated write of the controller that carries it forward unchanged
    _write(p, impl, SVC, verification_stop=_stop(run))
    p.controller_record(impl, verification_errors={run: 1})
    return "not by the verification controller"


def _probe_altered_with_metadata(p, impl, run, tmp_path):
    # another writer's stop event, followed by a later event of the project, rewritten to name the controller as its
    # actor, payload digest and event hash recomputed
    _write(p, impl, SVC, verification_stop=_stop(run))
    p.cp.engine.put_record("probe_marker", new_id("art"), {"note": "a later event of the project"}, project_id=p.prj,
                           actor=SVC, idempotency_key="probe-later")
    with p.store.read() as u:
        ev = list(u.events.of_subject("task", impl))[-1]
    env = thaw(ev.envelope)
    assert env["actor"] == SVC
    env["actor"] = dict(VERIFIER)
    env["payload_digest"] = record_digest(env["payload"])
    env["hash"] = event_hash(env)
    _tamper(tmp_path / "s.db", ("DROP TRIGGER IF EXISTS events_no_update", ()),
            ("UPDATE events SET actor=?, payload_digest=?, hash=? WHERE id=?",
             (json.dumps(env["actor"]), env["payload_digest"], env["hash"], env["id"])))
    return "refused"


def _probe_projection_only(p, impl, run, tmp_path):
    # the stop written into the projection with no event at all (alternate path: around the engine)
    with p.store.read() as u:
        d = thaw(u.projections.get("task", impl).data)
    d["verification_stop"] = _stop(run)
    _tamper(tmp_path / "s.db", ("UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
                                (json.dumps(d), "task", impl)))
    return "refused"


def _probe_alternate_root(p, impl, run, tmp_path):
    # the controller's genuine stop of ANOTHER task's verification (the planning task), copied onto this task by
    # another writer
    (planner,) = [t for t in p.tasks("PLANNING")]
    p.controller_record(planner.entity_id, verification_stop=_stop(run))
    _write(p, impl, SVC, verification_stop=thaw(p.proj("task", planner.entity_id).data["verification_stop"]))
    return "not by the verification controller"


PROBES = {"absent": _probe_absent, "empty": _probe_empty, "older_copy": _probe_older_copy,
          "stale_run": _probe_stale_run, "foreign_writer": _probe_foreign_writer,
          "altered_with_metadata": _probe_altered_with_metadata, "projection_only": _probe_projection_only,
          "alternate_root": _probe_alternate_root}


@pytest.mark.parametrize("probe", sorted(PROBES))
def test_trust_anchor_probes_of_the_verification_stop_never_satisfy_t19(p, tmp_path, probe):
    impl, run = _verifying(p)
    expect = PROBES[probe](p, impl, run, tmp_path)
    why = _refused(p, impl)
    assert expect in why, why


# ------------------------------------------------------------------ the controller's observed stop is accepted
def test_the_controllers_observed_stop_of_the_current_run_satisfies_t19(p):
    impl, run = _verifying(p)
    rec = p.cp.verification(None, None).stop(impl)
    assert rec["by"] == VERIFIER["id"] and rec["run_id"] == run
    p.controller_record(impl, probe_marker="a later controller write carries the stop forward unchanged")
    _t19(p, impl)
    assert p.state("task", impl) == "CANCELLED"
    assert p.state("execution_run", run) == "COMPLETED"


def test_a_forged_stop_does_not_block_the_owners_cancel_the_controller_records_its_own(p):
    """The cancellation job does not take a forged stop for the controller's: it has the controller stop the job and
    record the stop itself (the forged value is not returned as "already stopped"), then T19 passes."""
    impl, run = _verifying(p)
    forged = _stop(run, at=p.clock.iso())                     # the very value the controller would record now
    _write(p, impl, SVC, verification_stop=forged)
    _write(p, impl, OWNER, cancel_requested=True, cancel_reason="owner request", cancel_requested_by=OWNER)
    cc = p.cp.cancellation(p.prj, sandbox=Sandboxes(), verification=p.cp.verification(None, None))
    assert cc.tick()["T19"] == [impl] and p.state("task", impl) == "CANCELLED"
    writers = _stop_writers(p, impl)
    assert writers[-1] == (VERIFIER, forged)
    assert writers[-2] == (VERIFIER, {**forged, "stopped_at": None})     # the controller had to change it to own it


# ------------------------------------------------------------------ a completed / late job after the owner's cancel
def _owner_cancel(p, impl):
    _write(p, impl, OWNER, cancel_requested=True, cancel_reason="owner request", cancel_requested_by=OWNER)


def test_a_completed_passing_job_cannot_pass_the_task_after_the_owners_cancel(p):
    impl, run = _verifying(p)
    verify(p, impl, "PASS")                                    # the job completed: PASS obligation set recorded
    _owner_cancel(p, impl)
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert "cancel" in str(exc.value.extensions["failed"])
    vc = p.cp.verification(None, None)
    obs = thaw(p.proj("task", impl).data["obligation_set"])
    p.controller_record(impl, obligation_set={**obs, "run_id": run})
    assert vc.settled_unfinished(p.prj) == [] and [r for r in vc.work(p.prj) if r.get("task") == impl] == []
    assert p.state("task", impl) == "VERIFYING"
    cc = p.cp.cancellation(p.prj, sandbox=Sandboxes(), verification=vc)
    assert cc.tick()["T19"] == [impl]
    assert p.state("task", impl) == "CANCELLED" and p.state("execution_run", run) == "COMPLETED"
    with pytest.raises(Conflict, match="not enabled from task.CANCELLED"):
        p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "CANCELLED"


def test_a_completed_failing_job_is_not_routed_after_the_owners_cancel(p):
    impl, run = _verifying(p)
    verify(p, impl, "FAIL")
    obs = thaw(p.proj("task", impl).data["obligation_set"])
    p.controller_record(impl, obligation_set={**obs, "run_id": run})     # the controller's set of the current run
    _owner_cancel(p, impl)
    vc = p.cp.verification(None, None)
    res = vc.route_failure(impl, "T12 refused")
    assert res["action"] == "NONE", res
    p.report_defect(impl)
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert "repairable_class" in failed_guards(exc)
    t = p.proj("task", impl)
    assert t.state == "VERIFYING" and t.data.get("last_failure") is None


def test_a_late_result_of_a_stopped_run_cannot_repair_the_task(p):
    impl, run = _verifying(p)
    p.cp.verification(None, None).stop(impl)
    verify(p, impl, "FAIL")                                    # a late, otherwise valid failing result
    p.report_defect(impl)
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert "repairable_class" in failed_guards(exc)
    _t19(p, impl)
    assert p.state("task", impl) == "CANCELLED"


def test_a_late_job_finishing_after_the_owners_cancel_records_nothing(tmp_path, evidence):
    """A verification job that completes (it never looks at the stop signal) after the owner's cancel request: its
    result is refused before anything is recorded on the task; the cancellation then stops and cancels the task."""
    import threading
    from types import SimpleNamespace
    from tests.dev.test_verify_flow import TVS

    gate, started = threading.Event(), threading.Event()

    class Completing:
        def verify(self, *, stop, **_kw):
            started.set()
            gate.wait(10)
            return SimpleNamespace(candidate=SimpleNamespace(commit="a" * 40, digest="sha256:" + "a" * 64), gaps=(),
                                   outcome="PASS", observations=lambda ids: [], results=(), levels=(1,),
                                   executor={"isolation": "TEST"})

    class Publisher:
        def publish(self, *a, **kw):
            return []
    s = SqliteStateStore(tmp_path / "late.db")
    q = Platform(s, evidence=evidence)
    try:
        impl, run = _verifying(q)
        vc = q.cp.verification(Completing(), Publisher())
        from asmh.verify.build_jobs import committed_task_expected
        expected = [{"id": o, "kind": "CRITERION", "ref": o, "mandatory": True, "requires_controller_observation": False}
                    for o in committed_task_expected(q.eng, impl)]
        out = {}

        def job():
            try:
                vc.verify_task(impl, candidate="a" * 40, repo=tmp_path, plan=TVS.plan(task_id=impl), builder=TVS.BUILDER,
                               candidate_run=run, verifying_run="run_v", expected=expected, requirement_versions={},
                               suite={"suite_id": "protected", "digest": "sha256:" + "3" * 64})
            except Exception as e:  # noqa: BLE001 - the test inspects what the job raised
                out["exc"] = e
        th = threading.Thread(target=job)
        th.start()
        assert started.wait(10), out
        _owner_cancel(q, impl)
        gate.set()
        th.join(10)
        t = q.proj("task", impl)
        assert "obligation_set" not in t.data, t.data.get("obligation_set")
        assert isinstance(out.get("exc"), Conflict) and "cancel" in str(out["exc"]), out
        cc = q.cp.cancellation(q.prj, sandbox=Sandboxes(), verification=vc)
        assert cc.tick()["T19"] == [impl] and q.state("task", impl) == "CANCELLED"
    finally:
        s.close()
