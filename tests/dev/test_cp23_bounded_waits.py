"""Checkpoint 23 B7 (reviewer prompt section B item 7; CR-DRAFT-D-system-verification-dead-end option A, no new K2
transition): no dead end, no unbounded silent wait, no unbounded deferred-effect retry.

* a NON-REPAIRABLE system FAIL (K2 has no transition: P11 is REPAIR-only) holds the project and raises ONE owner
  ESCALATION (never DONE, never a silent loop); UNVERIFIABLE gets ONE automatic re-run, then the same hold + escalation;
* a WAIT-class merge refusal (MergeNotReady) or any silent WAITING of a merge request is counted durably and bounded in
  rounds AND plane-clock time; at the bound the project is held and the owner escalated exactly once; the request is
  then never driven (no merge even when the condition clears by itself) until the owner releases it;
* a deferred (outbox) effect that keeps failing is parked after its bounded retries (C02.8) and that terminal
  disposition holds the project and escalates to the owner, also when the alert was lost in a crash (sweep);
* counts survive a restart (committed records, a second store/engine over the same SQLite file continues them);
  concurrent controllers never double-escalate (optimistic concurrency on the wait record; the hold and the ask commit
  in the same transaction as ESCALATED).

TRUST ANCHORS (owner standing rule). What the check trusts and who can write it:
* ``record:persistent_wait`` (deterministic id per project and key): written only through the control plane's
  TransitionEngine.put_record as the control-plane service, optimistic concurrency on its version, hash-chained events.
  Agents reach the engine only through proposals / K4, which expose no put_record. Not signed: an in-process writer
  with the engine is inside the trust boundary (residual, same as every controller record).
* the owner's ESCALATION approval: K2 approval machine, decided only by a human owner (A01/A02 guards), expiry by the
  clock service. A release counts only when the approval IS this wait's (kind, project, subject = the record, target,
  binds = the escalation digest).
* the project's ``on_hold``: set by the control plane in the escalating transaction; released by a service holder or
  the owner's K4 :release-hold (may_hold).
* bounds: module constants / constructor arguments, never read from the record judged.
Probes in this file: ABSENT (no record: not held, counting starts; absent approval never releases: asked again);
EMPTY (no reason/key refused); OLDER COPY (a stale writer at an older version is refused: Conflict, count kept);
ALTERED TOGETHER WITH ITS OWN METADATA (record re-pointed at another, GRANTED approval: not released, asked again);
ALTERNATE PATH (hold released while the ask is still open: still HELD; an agent may not release the hold; a second
store/engine over the same file sees the same count).
"""
from __future__ import annotations

import threading
from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import (Conflict, InMemoryStateStore, PolicyDenied, SqliteStateStore, TransitionEngine, new_id,
                           thaw)
from asmh.evals.conductor import completion_facts
from asmh.sched.integration.controller import MergeNotReady
from asmh.sched.integration.worker import IntegrationWorker
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_integration_flow as IF

SVC = {"id": "asmh-control-plane", "kind": "service"}
WAIT_RECORD = "persistent_wait"


def WaitBounds(*a, **kw):                     # imported at use, so the pre-fix run fails per test, not at collection
    from asmh.sched.waits import WaitBounds as W
    return W(*a, **kw)


def wait_record_id(*a):
    from asmh.sched.waits import wait_record_id as f
    return f(*a)
OWNER = {"id": "olivia", "kind": "human"}


def _place(p, state):
    pj = p.proj("project", p.prj)
    with p.store.transaction() as u:
        u.projections.put(replace(pj, state=state))


def _request(p, **extra):
    rid = new_id("art")
    p.clock.advance(seconds=1)
    p.eng.put_record("verification_request", rid, {"subject": {"machine": "project", "id": p.prj}, "transition_id": "P10",
                                                   "event_id": new_id("evt"), "scope": "system", "run_id": None,
                                                   "enqueued_at": p.clock.iso(), "by": CONTROLLER["id"], **extra},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=rid)
    return rid


def _system_record(p, request_id, outcome, classes=()):
    rid = new_id("art")
    p.clock.advance(seconds=1)
    p.eng.put_record("system_verification", rid, {
        "project_id": p.prj, "request_id": request_id, "by": CONTROLLER["id"], "candidate": "c" * 40,
        "outcome": outcome, "problems": ["gaps: ['L2']"] if outcome == "UNVERIFIABLE" else [],
        "failures": [{"level": 2, "obligation_id": "TO-ADD", "criterion": "x", "failure_class": c} for c in classes],
        "evidence": {}, "verified_at": p.clock.iso()}, project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=rid)
    return rid


def _escalations(p):
    with p.store.read() as u:
        return [a for a in u.projections.list("approval") if a.data.get("project_id") == p.prj
                and a.data.get("kind") == "ESCALATION"]


def _held(p):
    return bool(p.proj("project", p.prj).data.get("on_hold"))


def _latest_request(p):
    with p.store.read() as u:
        reqs = [(str(r.data.get("enqueued_at")), r.entity_id, thaw(r.data)) for r in
                u.projections.list("record:verification_request") if r.data.get("project_id") == p.prj]
    return max(reqs)


@pytest.fixture
def p():
    clk = IF.Clock()
    plat = IF.Platform(InMemoryStateStore(max_outbox_attempts=3, clock=clk.dt), clock=clk)
    IF.to_implementation(plat)
    _place(plat, "VERIFICATION")
    return plat


# ------------------------------------------------------------------------------------------- (a) system dead end
@pytest.mark.parametrize("classes", [["SANDBOX_ERROR"], ["POLICY_DENIED"], ["SOMETHING_NEW"], []])
def test_a_non_repairable_system_failure_holds_and_escalates_once_and_is_never_done(p, classes):
    rec = _system_record(p, _request(p), "FAIL", classes)
    act = p.cp.route_system_failure(p.prj)
    assert act["action"] == "SYSTEM_FAILURE_NOT_REPAIRABLE" and act["record"] == rec
    assert act["wait"] == "WAIT_ESCALATED" and act["escalation"]
    assert _held(p) and p.state("project", p.prj) == "VERIFICATION"         # no K2 transition fired
    (esc,) = _escalations(p)
    assert esc.entity_id == act["escalation"] and esc.state == "REQUESTED" and esc.data["required_role"] == "owner"
    wait = p.cp.waits.record(p.prj, f"system-failure:{rec}")
    assert wait["escalation"]["details"]["system_record"] == rec
    assert wait["escalation"]["details"]["candidate"] == "c" * 40
    assert wait["escalation"]["details"]["failure_classes"] == sorted(classes)
    for _ in range(3):                                                          # later rounds: held, not asked again
        again = p.cp.route_system_failure(p.prj)
        assert again["wait"] == "HELD" and again["escalation"] == esc.entity_id
    assert len(_escalations(p)) == 1
    facts = completion_facts(p.cp, p.prj)                                       # never DONE
    assert facts["no_open_approvals"] and facts["system_verification_of_baseline"]


def test_a_repairable_failure_still_fires_p11_and_escalates_nothing(p):
    _system_record(p, _request(p), "FAIL", ["TEST_FAILED"])
    assert p.cp.route_system_failure(p.prj)["action"] == "P11"
    assert p.state("project", p.prj) == "IMPLEMENTATION" and not _held(p) and not _escalations(p)


def test_unverifiable_is_rerun_once_then_held_and_escalated_once(p):
    first = _system_record(p, _request(p), "UNVERIFIABLE")
    act = p.cp.route_system_limitation(p.prj)
    assert act["action"] == "SYSTEM_RERUN" and act["record"] == first
    _enq, rerun, data = _latest_request(p)
    assert rerun == act["request"] and data["rerun_of"] == first
    assert p.cp.route_system_limitation(p.prj) is None                          # the re-run is pending: nothing
    assert p.cp.route_system_limitation(p.prj) is None and not _escalations(p)
    second = _system_record(p, rerun, "UNVERIFIABLE")                           # the re-run is UNVERIFIABLE too
    act = p.cp.route_system_limitation(p.prj)
    assert act["action"] == "SYSTEM_UNVERIFIABLE" and act["record"] == second and act["wait"] == "WAIT_ESCALATED"
    assert _held(p) and len(_escalations(p)) == 1 and p.state("project", p.prj) == "VERIFICATION"
    assert p.cp.route_system_limitation(p.prj)["wait"] == "HELD" and len(_escalations(p)) == 1
    assert _latest_request(p)[1] == rerun                                       # no third run by itself
    assert completion_facts(p.cp, p.prj)["no_open_approvals"]


def test_owner_grant_and_release_reruns_the_system_verification(p):
    rec = _system_record(p, _request(p), "FAIL", ["SANDBOX_ERROR"])
    esc = p.cp.route_system_failure(p.prj)["escalation"]
    apr = p.proj("approval", esc)
    # ALTERNATE PATH: the hold released while the ask is open: still held (no accidental progress)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    assert p.cp.route_system_failure(p.prj)["wait"] == "HELD"
    with pytest.raises(PolicyDenied):                                           # an agent may not touch the hold
        p.cp.lifecycle.hold(p.prj, "x", actor={"id": "builder-1", "kind": "agent_role"},
                            expected_version=p.proj("project", p.prj).version)
    p.approvals.grant(esc, OWNER, apr.data["binds_digest"])
    act = p.cp.route_system_failure(p.prj)
    assert act["wait"] == "OWNER_RELEASED"
    _e, req, data = _latest_request(p)
    assert req == act["request"] and data["rerun_of"] == rec
    assert p.cp.route_system_failure(p.prj) is None                             # the old FAIL is not current any more


# ------------------------------------------------------------------------------------------- (b) merge WAIT bounded
class FakeController:
    """Duck-typed integration controller: one AWAITING_VERIFICATION request whose authorisation is a WAIT-class
    refusal (MergeNotReady) until ``ready``; ``authorised`` counts the merges it would have authorised."""

    def __init__(self, engine):
        self.engine, self.ready, self.authorised = engine, False, 0
        rec = {"target_revision": "h" * 40, "outcome": "PASS", "tree": "t" * 40}
        self.mr = SimpleNamespace(status="AWAITING_VERIFICATION", task="tsk_x", fetched="f", target_branch="main",
                                  requested_commit="c" * 40,
                                  integration=SimpleNamespace(record=rec, commit="m" * 40, outcome="PASS", run_outcome="PASS"))
        self.checks = SimpleNamespace(task=lambda t: {"state": "SUCCEEDED"}, evidence=lambda t: [], obligations=lambda t: [])
        self.host = SimpleNamespace(head=lambda b: "h" * 40)

    def project_requests(self):
        return {"art_mr": self.mr}

    def superseded(self, mr_id):
        return None

    def unreconciled_intents(self, branch, mr_id):
        return 0

    def authorise(self, mr_id):
        if not self.ready:
            raise MergeNotReady("merge not authorised yet", issues=["J03_STALE: the target moved"])
        self.authorised += 1
        return "int_x"


def _worker(p, ctl, waits):
    return IntegrationWorker(lambda pid: ctl, None, job_of=lambda t: None, clock=p.clock.iso, waits=waits)


def test_a_wait_class_merge_refusal_is_bounded_escalates_once_and_never_progresses(p):
    waits = WaitBounds(p.eng, clock=p.clock.dt, max_rounds=3, max_wait_s=3600)
    ctl = FakeController(p.eng)
    w = _worker(p, ctl, waits)
    acts = [w.work(p.prj)[0]["action"] for _ in range(3)]
    assert acts == ["WAITING", "WAITING", "WAIT_ESCALATED"]
    assert _held(p) and len(_escalations(p)) == 1
    ctl.ready = True                                                            # the condition clears by itself
    for _ in range(3):
        assert w.work(p.prj)[0]["action"] == "HELD"
    assert ctl.authorised == 0 and len(_escalations(p)) == 1                    # no accidental merge


def test_the_wall_clock_bound_escalates_a_slow_wait(p):
    waits = WaitBounds(p.eng, clock=p.clock.dt, max_rounds=10_000, max_wait_s=60)
    w = _worker(p, FakeController(p.eng), waits)
    assert w.work(p.prj)[0]["action"] == "WAITING"
    p.clock.advance(seconds=30)
    assert w.work(p.prj)[0]["action"] == "WAITING"
    p.clock.advance(seconds=31)
    assert w.work(p.prj)[0]["action"] == "WAIT_ESCALATED" and len(_escalations(p)) == 1


def test_progress_clears_a_counting_wait(p):
    waits = WaitBounds(p.eng, clock=p.clock.dt, max_rounds=3, max_wait_s=3600)
    ctl = FakeController(p.eng)
    w = _worker(p, ctl, waits)
    w.work(p.prj), w.work(p.prj)
    ctl.ready = True
    assert w.work(p.prj)[0]["action"] == "AUTHORISED" and ctl.authorised == 1 and not _escalations(p)
    assert waits.record(p.prj, "merge:art_mr")["attempts"] == 0


def test_an_expired_ask_on_a_held_project_is_asked_again_never_silent(p):
    waits = WaitBounds(p.eng, clock=p.clock.dt, max_rounds=1, max_wait_s=3600)
    first = waits.observe(p.prj, "k", "missing input")
    assert first["action"] == "WAIT_ESCALATED"
    p.clock.advance(days=8)
    p.approvals.clock = p.clock.dt
    p.approvals.expire_due()
    assert p.proj("approval", first["escalation"]).state == "EXPIRED"
    again = waits.observe(p.prj, "k", "missing input")
    assert again["action"] == "ESCALATION_REASKED" and again["escalation"] != first["escalation"]
    assert [a.state for a in _escalations(p)].count("REQUESTED") == 1
    assert waits.observe(p.prj, "k", "missing input")["action"] == "HELD"


def test_trust_probes_absent_empty_older_copy_forgery(p):
    waits = WaitBounds(p.eng, clock=p.clock.dt, max_rounds=2, max_wait_s=3600)
    assert not waits.held(p.prj, "absent") and waits.record(p.prj, "absent") is None     # ABSENT
    with pytest.raises(ValueError):                                                      # EMPTY
        waits.observe(p.prj, "", "x")
    with pytest.raises(ValueError):
        waits.observe(p.prj, "k", " ")
    waits.observe(p.prj, "k", "r")
    rid = wait_record_id(p.prj, "k")
    old = p.proj(f"record:{WAIT_RECORD}", rid)
    waits.observe(p.prj, "k", "r")                                                       # ESCALATED (bound 2)
    with pytest.raises(Conflict):                                                        # OLDER COPY written back
        p.eng.put_record(WAIT_RECORD, rid, {**thaw(old.data)}, project_id=p.prj, actor=SVC,
                         idempotency_key="rollback", expected_version=old.version)
    assert waits.held(p.prj, "k")
    # CONSISTENT FORGERY: the record re-pointed at another wait's GRANTED escalation, digest and all
    other = waits.escalate(p.prj, "other", "terminal")
    apr = p.proj("approval", other["escalation"])
    p.approvals.grant(other["escalation"], OWNER, apr.data["binds_digest"])
    cur = p.proj(f"record:{WAIT_RECORD}", rid)
    forged = thaw(cur.data)
    forged["escalation"] = {**forged["escalation"], "approval": other["escalation"],
                            "digest": apr.data["binds"]["artifact_digests"][0]}
    p.eng.put_record(WAIT_RECORD, rid, forged, project_id=p.prj, actor=SVC, idempotency_key="forge",
                     expected_version=cur.version)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    assert waits.held(p.prj, "k")                                                         # not released
    # asked again instead (checkpoint 23 F-core-03: held() itself re-asks; before, only the next observe did)
    re = waits.record(p.prj, "k")["escalation"]
    assert re["approval"] != other["escalation"] and p.proj("approval", re["approval"]).state == "REQUESTED"
    assert waits.observe(p.prj, "k", "r")["action"] == "HELD"


# ------------------------------------------------------------------------------------------- deferred effects
def _failing_effect_row(p):
    """An outbox row of a real committed event whose handler always fails (fixture handler, not production)."""
    def boom(item):
        raise RuntimeError("target unreachable")
    p.cp.dispatcher._handlers["gate.evaluate"] = ("C14.evaluator", boom)
    p.eng.put_record("fixture_note", new_id("art"), {"n": 1}, project_id=p.prj, actor=SVC, idempotency_key="row",
                     then=lambda ctx: ctx.outbox("gate.evaluate", {"project_id": p.prj, "gate": "G"}))


def _drain_until_parked(p, rounds=6):
    for _ in range(rounds):
        p.cp.dispatcher.dispatch_once()
        p.clock.advance(seconds=600)


def test_a_failing_deferred_effect_is_parked_after_bounded_retries_and_escalated_once(p):
    _failing_effect_row(p)
    _drain_until_parked(p)
    with p.store.read() as u:
        (row,) = [i for i in u.outbox.items() if i.effect == "gate.evaluate"]
    assert row.state == "PARKED" and row.attempts == 3                          # bounded: max attempts, then parked
    assert _held(p) and len(_escalations(p)) == 1                               # owner notified, project held
    _drain_until_parked(p, 3)                                                    # a parked row is never retried
    with p.store.read() as u:
        assert [i.attempts for i in u.outbox.items() if i.effect == "gate.evaluate"] == [3]
    out = p.cp.escalate_parked_effects(p.prj)                                    # the sweep: no second ask
    assert [(o["action"], o["wait"]) for o in out] == [("PARKED_ESCALATED", "HELD")] and len(_escalations(p)) == 1
    wait = p.cp.waits.record(p.prj, f"outbox:{row.event_id}:gate.evaluate")
    assert wait["status"] == "ESCALATED" and wait["escalation"]["details"]["attempts"] == 3
    assert "target unreachable" in wait["escalation"]["details"]["last_error"]


def test_a_parked_effect_whose_alert_was_lost_is_escalated_by_the_sweep(p):
    p.cp.dispatcher._alert = lambda item: None                                   # crash between park and alert
    _failing_effect_row(p)
    _drain_until_parked(p)
    assert not _escalations(p) and not _held(p)
    jobs = p.cp.maintenance(p.prj)
    jobs.jobs["parked_effects"].fn()                                            # the periodic sweep (production job)
    assert _held(p) and len(_escalations(p)) == 1
    jobs.jobs["parked_effects"].fn()
    assert len(_escalations(p)) == 1


# ------------------------------------------------------------------------------------------- durability, concurrency
def test_a_restart_in_the_middle_keeps_the_count(tmp_path):
    plat = IF.Platform(SqliteStateStore(tmp_path / "s.db"))
    IF.to_implementation(plat)
    w1 = WaitBounds(plat.eng, clock=plat.clock.dt, max_rounds=3, max_wait_s=3600)
    assert [w1.observe(plat.prj, "k", "r")["action"] for _ in range(2)] == ["WAIT_COUNTED", "WAIT_COUNTED"]
    # restart: a new store object and engine over the same file (nothing kept in memory)
    eng2 = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    w2 = WaitBounds(eng2, clock=plat.clock.dt, max_rounds=3, max_wait_s=3600)
    assert w2.record(plat.prj, "k")["attempts"] == 2
    b = w2.observe(plat.prj, "k", "r")
    assert b["action"] == "WAIT_ESCALATED" and b["attempts"] == 3
    with eng2.store.read() as u:
        assert u.projections.get("project", plat.prj).data["on_hold"] is True
        assert [a.entity_id for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"] == \
            [b["escalation"]]


def test_concurrent_controllers_never_double_escalate(p):
    for key, prior in (("observe", 1), ("terminal", 0)):
        bounds = [WaitBounds(p.eng, clock=p.clock.dt, max_rounds=2, max_wait_s=3600) for _ in range(8)]
        for _ in range(prior):
            bounds[0].observe(p.prj, key, "r")
        barrier, results = threading.Barrier(len(bounds)), []

        def go(wb):
            barrier.wait()
            results.append((wb.observe if key == "observe" else wb.escalate)(p.prj, key, "r")["action"])
        ts = [threading.Thread(target=go, args=(wb,)) for wb in bounds]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert results.count("WAIT_ESCALATED") == 1 and results.count("HELD") == len(bounds) - 1, results
    with p.store.read() as u:
        esc = [a for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"]
        targets = sorted((a.data["scope"]["target"]) for a in esc)
    assert len(esc) == 2 and len(set(targets)) == 2


def test_concurrent_writers_on_two_sqlite_connections_escalate_once(tmp_path):
    plat = IF.Platform(SqliteStateStore(tmp_path / "c.db"))
    IF.to_implementation(plat)
    engines = [plat.eng] + [TransitionEngine(SqliteStateStore(tmp_path / "c.db"), guards={}, effects={})
                            for _ in range(3)]
    bounds = [WaitBounds(e, clock=plat.clock.dt, max_rounds=1, max_wait_s=3600) for e in engines]
    barrier, results = threading.Barrier(len(bounds)), []

    def go(wb):
        barrier.wait()
        results.append(wb.observe(plat.prj, "k", "r")["action"])
    ts = [threading.Thread(target=go, args=(wb,)) for wb in bounds]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count("WAIT_ESCALATED") == 1 and results.count("HELD") == 3, results
    with SqliteStateStore(tmp_path / "c.db").read() as u:
        assert len([a for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"]) == 1


def test_a_task_verification_that_keeps_waiting_is_bounded_and_then_not_run(p):
    """Equivalent defect (audit): the verification controller's WAITING (environment not re-pinned, no job inputs, an
    unavailable dependency) was reported every round for ever. Composed by the plane, it is a bounded wait too."""
    from asmh.verify.flow import VerificationController
    vc = VerificationController(p.eng, None, None, p.clock.iso,
                                waits=WaitBounds(p.eng, clock=p.clock.dt, max_rounds=2, max_wait_s=3600))
    wait = {"task": "tsk_x", "action": "WAITING", "reason": "the verification environment changed"}
    assert vc._bounded(p.prj, dict(wait))["action"] == "WAITING"
    assert vc._bounded(p.prj, dict(wait))["action"] == "WAIT_ESCALATED"
    assert _held(p) and len(_escalations(p)) == 1 and vc.waits.held(p.prj, "task-verification:tsk_x")
    vc.pending = lambda pid: [{"subject": {"id": "tsk_x"}}]                    # its request is still pending
    vc.recover = lambda pid: []
    vc.settled_unfinished = lambda pid: []
    out = vc.work(p.prj, build_job=lambda r: pytest.fail("a held verification must not run"))
    assert [o["action"] for o in out] == ["HELD"] and len(_escalations(p)) == 1
