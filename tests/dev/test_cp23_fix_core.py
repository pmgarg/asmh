"""Checkpoint 23 fix wave, area core: F-core-01, F-core-02, F-core-03 (+ N1), Fverify-05, Fcold-02.

F-core-01 (store-only cut of not-yet-anchored history): the first bootstrap recorded no store identity and the next
anchor came only from the nightly job, so a writer with access to the STORE ONLY could wipe it, swap in a foreign
store (which the next start then bound, generation 2, with no owner) or cut everything after the first conductor
round. Now: the bootstrap commits a genesis event into the empty store and binds it (first_event + a signed checkpoint)
in generation 1; ``anchor()`` never binds a store identity the inventory does not already hold (an inventory without
one and a store with events is refused: the owner's ``restore``); the head is anchored at every start, by the
``log_anchor`` maintenance job every heartbeat and by the conductor at every round (``ControlPlane.anchor_due``).

F-core-02 (alternate entry): ``ControlPlane.recovery()`` (no anchor) was the paid development runner's resume. Now a
plane that composes a log anchor refuses ``recovery()`` outside ``start``, the integration-flow trial resumes through
``cp.start`` and the KVM trial driver composes the anchor from its runner state (``trial_resume.log_anchor_of``).

F-core-03 / N1 / Fverify-05 (bounded waits): ``held()`` re-asks an ask that lapsed (EXPIRED/REVOKED/absent); a
``persistent_waits`` maintenance job re-asks every escalated wait whose ask lapsed; only the wait's OWN GRANTED
approval (and the project's hold released) releases it (an EXPIRED ask never does, whatever the shared hold); ERROR /
ROUTE_ERROR / refused-return rounds count toward the bound instead of clearing it.

Fcold-02 (parked deferred effect): the owner's decision of the parked row's escalation acts on the row once the hold
is released: GRANTED requeues it (attempts reset), DENIED discards it, both with a ``parked_effect_disposition``
record naming the approval, in the same transaction as the outbox change; the sweep never re-escalates a disposed row.

TRUST ANCHORS (owner standing rule).
* Log anchor: trusts the checkpoint MAC key (control-plane credential outside the store and every sandbox; for the
  development trial derived from the runner's trial-state key, outside the checkout and the state directory), the
  anchor file and its witness (written only by the control plane holding the key; the trial's witness lives beside the
  runner key, outside the state directory), and the genesis event the bootstrap bound (first_event, MACed in the
  inventory). The store file is NOT trusted: anyone with write access to it can change it.
  Probes: ABSENT (store wiped after bootstrap: refused), EMPTY (only the genesis kept, everything after cut: refused
  once anchored), OLDER COPY (tail cut back to an earlier anchor: refused), CONSISTENT FORGERY (a foreign store with
  its own valid chain and genesis put in place: refused, never rebound; an inventory without identity over a store
  with events: refused), ALTERNATE ROUTE (cp.recovery().start() on an anchored plane: refused; the trial resume goes
  through cp.start).
  Residual (open, stated): commits after the last anchor (at most one conductor round / one heartbeat, or the work of
  a process lost before its next round) can still be cut by a store-only writer; a writer of store + anchor + witness
  together can roll all three back (no external monotonic counter in Phase 1).
* Waits: trusts the committed wait record (control-plane service via the engine, optimistic concurrency), the
  approval's K2 state (A01/A02 human owner only, A03 expiry by the clock service) validated as THIS wait's own (kind,
  project, subject, target, binds digest), and the project's on_hold. Probes: ABSENT ask (re-asked), EXPIRED ask on a
  held project with no observe (held() and the sweep re-ask), EXPIRED ask after the shared hold was released for
  another wait (still held, re-asked: ALTERNATE ROUTE through the shared flag), concurrent held()/sweep (one re-ask).
* Parked rows: trusts the owner's decision on the row's own escalation (same validation) and the released hold; the
  outbox row itself is mutable store state (a store writer could flip it, same residual as above).
"""
from __future__ import annotations

import os
import sqlite3
import secrets
import threading

import pytest

from asmh.core.api import LogAnchor, PolicyDenied, SqliteStateStore, TransitionEngine, Unavailable, rebuild
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp23_bounded_waits import (OWNER, SVC, _drain_until_parked, _escalations, _failing_effect_row,  # noqa: F401
                                               _held, p)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

KEY = b"k" * 32


def _anchor(tmp_path, **kw):
    return LogAnchor(tmp_path / "anchor" / "a.json", KEY, witness=tmp_path / "witness" / "w.json", **kw)


def _db(tmp_path):
    path = tmp_path / "state" / "s.db"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    return path


def _truncate(path, keep_until=0):
    c = sqlite3.connect(path)
    c.execute("DROP TRIGGER IF EXISTS events_no_delete")
    c.execute("DELETE FROM events WHERE seq > ?", (keep_until,))
    c.commit()
    c.close()


def _rebuilt(path):
    s = SqliteStateStore(path)
    rebuild(s)
    s.close()


# ============================================================================================== F-core-01

def test_bootstrap_binds_the_store_identity_in_generation_one(tmp_path):
    """Pre-fix: the bootstrap wrote first_event None and no checkpoint (nothing bound the store)."""
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(_db(tmp_path))
    IF.Platform(s, log_anchor=anchor).cp.start()
    st = anchor.state()
    assert st.status == "VALID" and st.generation == 1
    assert st.doc["first_event"] is not None and st.doc["first_event"]["seq"] == 1
    assert len(st.checkpoints) == 1 and st.doc["init"]["op"] == "bootstrap"


def test_store_wiped_after_bootstrap_is_refused(tmp_path):
    """ABSENT probe. Pre-fix: `restart accepted ... read_only False events now 0` (the review's probe)."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    IF.to_implementation(p)
    s.close()
    _truncate(path, 0)
    _rebuilt(path)
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()


def test_foreign_store_is_refused_and_never_rebound(tmp_path):
    """CONSISTENT FORGERY probe. Pre-fix: `foreign store accepted: True ... generation: 2` (bound with no owner)."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    IF.to_implementation(p)
    s.close()
    before = anchor.state()
    other = tmp_path / "other.db"
    so = SqliteStateStore(other)
    IF.to_planning(IF.Platform(so))
    so.close()
    os.replace(other, path)
    for ext in ("-wal", "-shm"):
        if os.path.exists(str(other) + ext):
            os.replace(str(other) + ext, str(path) + ext)
        elif os.path.exists(str(path) + ext):
            os.remove(str(path) + ext)
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()
    after = anchor.state()
    assert after.generation == before.generation and after.doc["first_event"] == before.doc["first_event"]


def test_a_foreign_store_with_its_own_genesis_is_refused(tmp_path):
    """CONSISTENT FORGERY, stronger: the foreign store was itself bootstrapped by a plane with the SAME key and store
    id (another anchor), so its genesis is a valid record of the right type: its first event still differs."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    s.close()
    other_dir = tmp_path / "o"
    other_dir.mkdir()
    so = SqliteStateStore(_db(other_dir))
    IF.Platform(so, log_anchor=_anchor(other_dir)).cp.start()
    so.close()
    os.replace(_db(other_dir), path)
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()


def test_an_inventory_without_store_identity_never_binds_one_without_the_owner(tmp_path):
    """Pre-fix anchor() bound first_event from whatever store it saw. A (legacy / forged-by-cut) generation-1
    bootstrap without identity over a store with events is refused (owner's restore), never adopted silently."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    IF.to_planning(IF.Platform(s))
    anchor._commit(generation=1, prev=None, first_event=None, cps=[],
                   init={"op": "bootstrap", "by": "legacy", "at": "2026-01-01T00:00:00.000Z", "events": 0})
    with pytest.raises(Unavailable):
        anchor.anchor(s)
    assert anchor.state().doc["first_event"] is None and anchor.state().generation == 1
    s.close()
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), log_anchor=anchor).cp.start()


def test_a_crash_between_genesis_and_bootstrap_finishes_the_bootstrap(tmp_path):
    """The genesis event is committed, the process dies before the anchor is written: the next start finishes the
    bootstrap of that store (only a store holding nothing but this store id's genesis)."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    from asmh.core import log_anchor as LA

    def die(stage):
        if stage == "anchor-temp":
            raise RuntimeError("crash")
    LA._FAULT_HOOK = die
    try:
        with pytest.raises(RuntimeError):
            p.cp.start()
    finally:
        LA._FAULT_HOOK = None
    s.close()
    assert anchor.state().status == "ABSENT"
    s2 = SqliteStateStore(path)
    IF.Platform(s2, p.clock, log_anchor=anchor).cp.start()
    st = anchor.state()
    assert st.status == "VALID" and st.doc["first_event"]["seq"] == 1
    with s2.read() as u:
        assert u.events.last_seq() == 1                   # no second genesis


def test_conductor_cadence_tail_cut_after_the_first_round_is_detected(tmp_path):
    """OLDER COPY probe (the review's conductor cadence). Pre-fix: `anchored seq 83 head before cut 96 restart
    read_only False task gone True` (next anchor 24 h of plane clock later)."""
    from asmh.sched.api import PlannerAdmission
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    rid, planner = IF.to_planning(p)
    jobs = p.cp.maintenance(p.prj)
    jobs.run_due()
    with s.read() as u:
        anchored = u.events.last_seq()
    adm = PlannerAdmission(p.eng, p.leases)
    (impl,) = adm.submit(planner.entity_id, planner.data["lease_token"],
                         {"objectives": ["o1"], "add_tasks": [IF.build_item(rid, IF.BUDGET)], "remove_task_ids": []},
                         idempotency_key="g1")
    p.clock.advance(seconds=3600)
    jobs.run_due()                                         # round 2, one hour later
    s.close()
    _truncate(path, anchored)
    _rebuilt(path)
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()


def test_anchor_due_anchors_the_head_per_round_without_the_clock_moving(tmp_path):
    """The conductor's per-round anchor (ControlPlane.anchor_due) on a frozen plane clock: a cut of anything
    committed before the last round is refused."""
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    IF.to_planning(p)
    with s.read() as u:
        mid = u.events.last_seq()
    assert p.cp.anchor_due(force=True) >= 1
    held = max(c["seq"] for c in anchor.state().checkpoints)
    assert held == mid
    assert p.cp.anchor_due() == 0                          # nothing new: no new generation
    s.close()
    _truncate(path, mid - 2)
    _rebuilt(path)
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()


def test_the_conductor_anchors_the_head_every_round(tmp_path):
    from asmh.evals.conductor import Conductor
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    IF.to_planning(p)
    with s.read() as u:
        head = u.events.last_seq()

    class Nobody:
        def decide(self, *a, **k):
            return None
    c = Conductor(p.cp, p.prj, human=Nobody(), max_rounds=1, wait=lambda s: None)
    c.run()
    assert max(cp["seq"] for cp in anchor.state().checkpoints) >= head


# ============================================================================================== F-core-02

def test_recovery_outside_start_is_refused_on_an_anchored_plane(tmp_path):
    """ALTERNATE ROUTE. Pre-fix: `runner-style recovery: read_only False chain_ok True` on a truncated store."""
    from tests.dev.test_cp22_full_core import _truncate_tail
    path = _db(tmp_path)
    anchor = _anchor(tmp_path)
    s = SqliteStateStore(path)
    p = IF.Platform(s, log_anchor=anchor)
    p.cp.start()
    IF.to_implementation(p)
    anchor.anchor(s)
    with s.read() as u:
        head = u.events.last_seq()
    s.close()
    _truncate_tail(path, head - 3)
    _rebuilt(path)
    with pytest.raises(PolicyDenied):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.recovery().start()
    with pytest.raises(Unavailable):
        IF.Platform(SqliteStateStore(path), p.clock, log_anchor=anchor).cp.start()


def test_the_trial_resume_path_goes_through_controlplane_start():
    """The development trial's resume (tests/dev/test_integration_flow.py, driven by kvm_real_model_trial.py and
    the $0 drill) calls cp.start, never cp.recovery().start(), and accepts the runner's log anchor."""
    import inspect
    src = inspect.getsource(IF._trial_rest)
    assert ".recovery(" not in src and "p.cp.start(" in src
    assert "log_anchor" in inspect.signature(IF.trial).parameters


def test_the_trial_driver_composes_a_per_trial_anchor_from_runner_state(tmp_path, monkeypatch):
    from asmh.evals import trial_resume as TR
    keyf = tmp_path / "cfg" / "trial-state-key"
    keyf.parent.mkdir(mode=0o700)
    # the key in the format TR.runner_key makes and reads (hex text, newline-stripped): random RAW bytes made this test
    # fail ~4% of runs (a leading/trailing whitespace byte is stripped, "shorter than 32 bytes"), with or without load
    keyf.write_text(secrets.token_hex(32) + "\n")
    os.chmod(keyf, 0o600)
    assert len(TR.runner_key()) == 64
    monkeypatch.setenv(TR.KEY_ENV, str(keyf))
    state = tmp_path / "runs" / "r-1"
    state.mkdir(parents=True, mode=0o700)
    a = TR.log_anchor_of(state, "r-1")
    b = TR.log_anchor_of(state, "r-2")
    assert a.store_id != b.store_id and a.store_id != "asmh-control-plane"
    assert a.path.parent.resolve().is_relative_to(state.resolve())
    assert not a.witness.resolve().is_relative_to(state.resolve())      # the witness is not in the state dir
    assert a.key != TR.runner_key(state) and len(a.key) == 32           # a derived key, not the record's own
    # and the drill/driver passes it to the trial
    import inspect
    from tests.dev import kvm_real_model_trial as K
    assert "log_anchor_of" in inspect.getsource(K._run_generation)


# ============================================================================================== F-core-03 / N1 / Fverify-05

def _wb(p, **kw):
    from asmh.sched.waits import WaitBounds
    return WaitBounds(p.eng, clock=p.clock.dt, **kw)


def _requested(p):
    return [a.state for a in _escalations(p)].count("REQUESTED")


def _expire(p, days=8):
    p.clock.advance(days=days)
    p.approvals.clock = p.clock.dt
    p.approvals.expire_due()


def test_an_expired_escalation_is_reasked_on_the_held_only_paths(p):  # noqa: F811
    """Pre-fix (the review's probe): `after 50 held-only rounds: asks [(apr_..., 'EXPIRED')] on_hold True`."""
    w = _wb(p, max_rounds=2)
    w.observe(p.prj, "merge:mr_x", "WAIT-class refusal")
    w.observe(p.prj, "merge:mr_x", "WAIT-class refusal")
    assert _requested(p) == 1
    _expire(p)
    assert _requested(p) == 0
    for _ in range(5):
        assert w.held(p.prj, "merge:mr_x")
    assert _requested(p) == 1 and _held(p)                 # asked again once, never silent


def test_the_maintenance_sweep_reasks_a_lapsed_escalation(p):  # noqa: F811
    """No controller calls held() for the subject any more (e.g. its request is gone): the sweep re-asks."""
    w = _wb(p, max_rounds=1)
    w.observe(p.prj, "task-verification:tsk_gone", "missing inputs")
    _expire(p)
    jobs = p.cp.maintenance(p.prj)
    assert "persistent_waits" in jobs.jobs
    jobs.jobs["persistent_waits"].fn()
    assert _requested(p) == 1 and _held(p)
    jobs.jobs["persistent_waits"].fn()
    assert _requested(p) == 1                              # once per lapse


def test_a_lapsed_ask_after_an_unrelated_release_is_never_a_release(p):  # noqa: F811
    """Fverify-05. Pre-fix: `held(B): False released_decision(B): EXPIRED` (the worker drove B again)."""
    w = _wb(p, max_rounds=1, max_wait_s=3600)
    a = w.escalate(p.prj, "merge:A", "terminal A")
    b = w.observe(p.prj, "merge:B", "WAIT-class refusal B")
    apr = p.proj("approval", a["escalation"])
    p.approvals.grant(a["escalation"], OWNER, apr.data["binds_digest"])
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    assert not w.held(p.prj, "merge:A") and w.owner_granted(p.prj, "merge:A")
    assert w.held(p.prj, "merge:B")
    _expire(p)
    assert p.proj("approval", b["escalation"]).state == "EXPIRED"
    assert w.released_decision(p.prj, "merge:B") is None
    assert w.held(p.prj, "merge:B")                        # still held: re-asked, project held again
    assert _held(p) and _requested(p) == 1
    assert w.observe(p.prj, "merge:B", "x")["action"] == "HELD"


def test_a_denied_escalation_with_the_hold_released_stays_held_and_is_not_released(p):  # noqa: F811
    """Checkpoint 23 pass 2 P3-RV-07 changed the disposition: a released DENY is durable (held, never released, and no
    longer asked again by itself: the owner's no stands; only the owner re-opens it, tests/dev/test_cp23_fix2_review)."""
    w = _wb(p, max_rounds=1)
    b = w.observe(p.prj, "merge:B", "WAIT-class refusal B")
    p.approvals.deny(b["escalation"], OWNER)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    assert w.released_decision(p.prj, "merge:B") is None and not w.owner_granted(p.prj, "merge:B")
    assert w.held(p.prj, "merge:B") and not _held(p) and _requested(p) == 0
    assert [d["key"] for d in w.denied(p.prj)] == ["merge:B"]


def test_concurrent_held_calls_and_the_sweep_reask_exactly_once(tmp_path):
    plat = IF.Platform(SqliteStateStore(tmp_path / "c.db"))
    IF.to_implementation(plat)
    w0 = _wb(plat, max_rounds=1)
    w0.observe(plat.prj, "k", "r")
    plat.clock.advance(days=8)
    plat.approvals.clock = plat.clock.dt
    plat.approvals.expire_due()
    from asmh.sched.waits import WaitBounds
    engines = [plat.eng] + [TransitionEngine(SqliteStateStore(tmp_path / "c.db"), guards={}, effects={})
                            for _ in range(3)]
    bounds = [WaitBounds(e, clock=plat.clock.dt, max_rounds=1) for e in engines]
    barrier, results = threading.Barrier(len(bounds) + 1), []

    def go(wb):
        barrier.wait()
        results.append(wb.held(plat.prj, "k"))

    def sweep():
        barrier.wait()
        bounds[1].reask_lapsed()
    ts = [threading.Thread(target=go, args=(wb,)) for wb in bounds] + [threading.Thread(target=sweep)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results == [True] * len(bounds)
    with SqliteStateStore(tmp_path / "c.db").read() as u:
        esc = [a.state for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"]
    assert esc.count("REQUESTED") == 1 and esc.count("EXPIRED") == 1, esc


def test_error_rounds_do_not_reset_the_task_verification_count(p):  # noqa: F811
    """N1. Pre-fix: WAITING, ERROR, WAITING, ROUTE_ERROR ... cleared the count every other round (never escalated)."""
    from asmh.verify.flow import VerificationController
    vc = VerificationController(p.eng, None, None, p.clock.iso, waits=_wb(p, max_rounds=4, max_wait_s=10 ** 6))
    acts = [vc._bounded(p.prj, {"task": "tsk_x", "action": a, "reason": "r"})["action"]
            for a in ("WAITING", "ERROR", "WAITING", "ROUTE_ERROR")]
    assert acts[-1] == "WAIT_ESCALATED", acts


def test_error_rounds_do_not_reset_the_merge_count(p):  # noqa: F811
    from asmh.sched.integration.worker import IntegrationWorker
    wk = IntegrationWorker(lambda pid: None, None, job_of=lambda t: None, clock=p.clock.iso,
                           waits=_wb(p, max_rounds=3, max_wait_s=10 ** 6))
    acts = [wk._bounded(p.prj, "merge:m", {"merge_request": "m", "action": a, "reason": "r", **extra})["action"]
            for a, extra in (("WAITING", {}), ("REFUSED", {"return_error": "Conflict: x"}), ("INTENT_FAILED", {}))]
    assert acts[-1] == "WAIT_ESCALATED", acts


def test_a_held_settled_unfinished_task_is_not_completed(p):  # noqa: F811
    """Equivalent defect: the settled-unfinished loop of VerificationController.work ignored held()."""
    from asmh.verify.flow import VerificationController
    vc = VerificationController(p.eng, None, None, p.clock.iso, waits=_wb(p, max_rounds=1))
    vc.waits.escalate(p.prj, "task-verification:tsk_x", "terminal")
    vc.recover = lambda pid: []
    vc.pending = lambda pid: []
    vc.settled_unfinished = lambda pid: ["tsk_x"]
    vc.complete = lambda tid, **k: pytest.fail("a held verification must not be completed")
    assert [o["action"] for o in vc.work(p.prj)] == ["HELD"]


# ============================================================================================== Fcold-02

def _parked(p):
    with p.store.read() as u:
        return [(i.effect, i.state, i.attempts) for i in u.outbox.items() if i.effect == "gate.evaluate"]


def _dispositions(p):
    with p.store.read() as u:
        return [x.data for x in u.projections.list("record:parked_effect_disposition")]


def test_owner_grant_and_release_requeues_the_parked_effect(p):  # noqa: F811
    """Pre-fix (the review's probe): `held after sweep: True escalations: 2`, row still PARKED."""
    _failing_effect_row(p)
    _drain_until_parked(p)
    (esc,) = _escalations(p)
    p.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    jobs = p.cp.maintenance(p.prj)
    jobs.jobs["parked_effects"].fn()
    assert not _held(p) and len(_escalations(p)) == 1
    assert _parked(p) == [("gate.evaluate", "PENDING", 0)]
    (d,) = _dispositions(p)
    assert d["disposition"] == "REQUEUED" and d["approval"] == esc.entity_id
    jobs.jobs["parked_effects"].fn()
    assert len(_escalations(p)) == 1 and not _held(p)
    # it fails again: parked again, a NEW escalation (new generation), the project held again
    _drain_until_parked(p)
    assert _parked(p)[0][1] == "PARKED" and _held(p) and len(_escalations(p)) == 2


def test_owner_deny_and_release_discards_the_parked_effect(p):  # noqa: F811
    _failing_effect_row(p)
    _drain_until_parked(p)
    (esc,) = _escalations(p)
    p.approvals.deny(esc.entity_id, OWNER)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    p.cp.maintenance(p.prj).jobs["parked_effects"].fn()
    assert not _held(p) and len(_escalations(p)) == 1
    assert _parked(p) == [("gate.evaluate", "DISCARDED", 3)]
    (d,) = _dispositions(p)
    assert d["disposition"] == "DISCARDED" and d["approval"] == esc.entity_id
    _drain_until_parked(p)                                  # never performed again
    assert _parked(p) == [("gate.evaluate", "DISCARDED", 3)]


def test_a_parked_effect_is_not_disposed_while_held_or_undecided(p):  # noqa: F811
    _failing_effect_row(p)
    _drain_until_parked(p)
    (esc,) = _escalations(p)
    p.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])     # decided, hold NOT released
    p.cp.maintenance(p.prj).jobs["parked_effects"].fn()
    assert _parked(p)[0][1] == "PARKED" and _held(p) and not _dispositions(p)
    # an EXPIRED (undecided) ask released by someone else: re-asked, never requeued
    p2_esc = esc.entity_id
    assert p.proj("approval", p2_esc).state == "GRANTED"


def test_an_expired_parked_escalation_is_reasked_not_requeued(p):  # noqa: F811
    _failing_effect_row(p)
    _drain_until_parked(p)
    _expire(p)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    p.cp.maintenance(p.prj).jobs["parked_effects"].fn()
    assert _parked(p)[0][1] == "PARKED" and _held(p) and _requested(p) == 1 and not _dispositions(p)


# ============================================================================================== F-core-02, composed

@IF.needs_grader
@pytest.mark.parametrize("cut", [False, True])
def test_an_anchored_composed_trial_restarts_through_start_and_a_cut_store_is_refused(base_registry, tmp_path, cut,
                                                                                        producer, verifier):  # noqa: F811
    """The development trial path as the KVM driver composes it (F.trial(log_anchor=...)): the fresh trial's start
    bootstraps the anchor before anything is written; the conductor anchors every round; the resume goes through
    ControlPlane.start. A store-only cut of the last rounds' history (projections rebuilt to match) is refused on
    resume (pre-fix: the resume used cp.recovery().start(), which never reads the anchor)."""
    from tests.dev.test_cp22_full_core import _truncate_tail
    db, work = tmp_path / "trial.db", tmp_path / "w"
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    s1 = SqliteStateStore(db)
    p, rec, op, agents = IF.trial(s1, evidence=ev, rounds=5, work=work, merges=True, policy_registry=base_registry,
                                  persistent=True, log_anchor=_anchor(tmp_path))
    assert rec.outcome == "ROUND_LIMIT" and not rec.errors, (rec.outcome, rec.errors)
    st = _anchor(tmp_path).state()
    with s1.read() as u:
        head = u.events.last_seq()
    assert st.status == "VALID" and st.doc["first_event"]["seq"] == 1
    assert max(c["seq"] for c in st.checkpoints) == head              # the orderly end's head is signed
    carry = IF.carried(p, agents)
    ev.close()
    s1.close()
    del p, op, agents
    if cut:
        _truncate_tail(db, head - 3)
        _rebuilt(db)
    s2 = SqliteStateStore(db)
    ev2 = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        if cut:
            with pytest.raises(Unavailable):
                IF.trial(s2, evidence=ev2, rounds=60, work=work, merges=True, policy_registry=base_registry,
                         resume=carry, persistent=True, log_anchor=_anchor(tmp_path))
            return
        p, rec, op, agents = IF.trial(s2, evidence=ev2, rounds=60, work=work, merges=True,
                                      policy_registry=base_registry, resume=carry, persistent=True,
                                      log_anchor=_anchor(tmp_path))
        assert p.recovery.chain_ok and not p.recovery.read_only
        assert rec.outcome == "DONE" and not rec.errors, (rec.outcome, rec.errors, rec.blockers)
        assert _anchor(tmp_path).state().status == "VALID"
    finally:
        ev2.close()
        s2.close()
