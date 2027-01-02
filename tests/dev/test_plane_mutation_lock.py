"""Checkpoint 21 regression (CP19-01 drill, pi-runtime): the conductor and the run channels' request threads.

One process runs the conductor (each actor's turn on the main thread) and a Pi run's control channel (a request thread
per heartbeat, proposal and result) on ONE control plane. Two failures of the drill came from their interleaving:

1. The trial STALLED at round ~15 ("Conflict: stale entity version" from the operator): the evaluation operator decided
   a DRAFT requirement, recorded its PENDING submit and submitted it (several transactions), while the elicitation
   run's next requirement.draft (request thread) re-attached the set review to every draft in between; the submit's
   Q01 then ran on a stale version and the draft was never submitted.
2. The trial ran to WALL_LIMIT: the operator read a test's facts (running the null-candidate vacuity sandboxes for
   tens of seconds) inside a state-store read and inside the protected store, so a test author's protected_test.submit
   waited past its K1 delivery timeout and was delivered again; both deliveries ran, the test was admitted by one and
   REJECTED "already admitted" by the other, and the run's completion was refused for good (no ACCEPTED proposal).

The plane now has ONE mutation lock (asmh.sched.composition.PlaneLock): the run endpoints take it for every state-
changing request, the conductor for every actor turn, except the workers that run sandboxes, and a sandbox run inside a
turn (the vacuity run) is done with the lock released and outside the state and protected stores. These tests force
each interleaving deterministically."""
from __future__ import annotations

import threading
from contextlib import nullcontext

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, new_id, thaw
from asmh.evals.conductor import Conductor, TrialRecord
from asmh.sched.composition import PlaneLock, SerializedRunEndpoints, sandbox_worker
from tests.dev.test_integration_flow import (OPERATOR_DIRECTORY, RUN_KEYS, AllowAll, Platform, ProposalDecider,
                                             _b2_call, _eval_protocol, crit, run_task, to_requirements)

WAIT_S = 1.0          # how long a request thread is given to land inside a turn (it must not)


class _Nobody:
    def decide(self, approval):
        return None


class _NoLock:
    """The plane before the fix: nothing serializes the conductor and the request threads."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def held(self):
        return False

    def released(self):
        return nullcontext(False)


def _elicitation(serialized: bool, tmp_path):
    """An evaluation project in REQUIREMENTS with its ELICITATION run live on the channel (B2 run endpoints with the
    composed proposal pipeline), the operator under the protocol rule, and a draft-proposing channel client."""
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import EvaluationOperator, RuleCheck
    from tests.dev.k1_support import POLICY_BUNDLE
    store = SqliteStateStore(tmp_path / "plane.db")        # the drill's store
    proto, review = _eval_protocol(None)
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    if not serialized:
        p.cp.mutations = _NoLock()
        p.cp.budget.serial = nullcontext()
    elic = to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    tid = elic.entity_id
    tok = run_task(p, tid)
    run = p.proj("task", tid).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=tid, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))

    def draft(title):
        body = {"title": title, "statement": f"A manager can {title.lower()}.", "kind": "FUNCTIONAL",
                "priority": "MANDATORY", "acceptance_criteria": [crit()],
                "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}
        return _b2_call(p, b2, "proposals", run, bearer, {"task_id": tid, "proposal_id": new_id("prp"),
                                                          "kind": "requirement.draft",
                                                          "target": {"entity": "artifact"}, "body": body})
    op = EvaluationOperator(store, rc, operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    return p, b2, draft, op


def _in_thread(fn):
    out: list = []
    t = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    t.start()
    return t, out


@pytest.mark.parametrize("serialized", [True, False], ids=["plane-lock", "no-lock (before the fix)"])
def test_a_channel_proposal_never_lands_between_the_operators_decision_and_its_act(monkeypatch, serialized,
                                                                                    tmp_path):
    """Issue 1, forced: inside the operator's SPEC submit, after it read the draft and before its Q01, the elicitation
    run delivers its next requirement.draft on a request thread (which re-attaches the set review to every draft).
    With the plane lock the delivery waits for the end of the operator's turn: the draft is submitted and the proposal
    is accepted after it. Without it (the plane before the fix) the delivery lands inside the act and the operator's
    Q01 fails on a stale version. submit_spec has two such windows: a delivery between its read of the draft and the
    review put fails the put ("stale entity version", the drill's error); one between the put and Q01 (forced here)
    fails Q01's own optimistic check ("stale version"). The plane lock closes both."""
    from asmh.req import records
    p, b2, draft, op = _elicitation(serialized, tmp_path)
    # the lock must hold by itself: the operator's own wait for the end of the live run is switched off here
    monkeypatch.setattr(type(op), "_whole_set", staticmethod(lambda *a: True))
    first = draft("Approve expense")
    assert first.body["status"] == "ACCEPTED", first.body
    rid = first.body["committed"]["id"]
    real = records.spec_approval_request
    threads, blocked = [], []

    def racing(*a, **kw):                       # between the act's read of the draft and its Q01
        if not threads:
            t, out = _in_thread(lambda: draft("Reject expense"))
            t.join(WAIT_S)
            threads.append((t, out))
            blocked.append(t.is_alive())
        return real(*a, **kw)
    monkeypatch.setattr(records, "spec_approval_request", racing)
    c = Conductor(p.cp, p.prj, human=_Nobody(), workers={"operator": lambda pid: op.submit_specs(pid, p.cp.requirements)},
                  wait=lambda s: None)
    rec = TrialRecord(p.prj)
    c.round(rec)
    (t, out), = threads
    t.join(30)
    assert not t.is_alive() and out[0].body["status"] == "ACCEPTED", out
    if serialized:
        assert blocked == [True]                # the request thread waited for the conductor's turn
        assert rec.errors == [], rec.errors
        assert p.state("requirement", rid) == "PROPOSED"
        assert f"submitted SPEC of {rid}" in [a["action"] for a in rec.actions]
    else:                                       # the drill's failure, reproduced on the unserialized plane
        assert blocked == [False]
        assert [e["error"] for e in rec.errors] == ["Conflict: stale version"], rec.errors
        assert p.state("requirement", rid) == "DRAFT"


def test_an_operator_act_that_failed_is_decided_again_in_the_next_round(monkeypatch, tmp_path):
    """N06: an act whose effect did not happen stays PENDING and runs again. It was marked done before it ran, so after
    one refused submit the draft was never decided again in the process (the trial stalled)."""
    from asmh.req import records
    p, b2, draft, op = _elicitation(True, tmp_path)
    rid = draft("Approve expense").body["committed"]["id"]
    # paid run 51895543022: while the requirements run is live its set is not whole, so nothing is submitted
    assert op.submit_specs(p.prj, p.cp.requirements) == [] and p.state("requirement", rid) == "DRAFT"
    monkeypatch.setattr(type(op), "_whole_set", staticmethod(lambda *a: True))      # from here on: the failed act alone
    real, calls = records.spec_approval_request, []

    def refuse_once(*a, **kw):
        calls.append(1)
        if len(calls) == 1:
            from asmh.core.api import Conflict
            raise Conflict("stale entity version")
        return real(*a, **kw)
    monkeypatch.setattr(records, "spec_approval_request", refuse_once)
    from asmh.core.api import Conflict
    with pytest.raises(Conflict):
        op.submit_specs(p.prj, p.cp.requirements)
    assert p.state("requirement", rid) == "DRAFT"
    assert op.submit_specs(p.prj, p.cp.requirements) == [f"submitted SPEC of {rid}"]
    assert p.state("requirement", rid) == "PROPOSED"
    with p.store.read() as u:
        d = thaw(u.projections.get("record:operator_decision", rid).data)
    assert d["outcome"] == "SUBMIT"                     # the PENDING act was finalised, once


def test_two_deliveries_of_one_proposal_run_one_after_the_other_and_the_second_replays_the_first(monkeypatch,
                                                                                                   tmp_path):
    """Issue 2's mechanism, forced: the runtime delivers a proposal again (same idempotency key) while its first
    delivery is still being handled. The second waits on the plane lock, then replays the first's reply: the
    pipeline accepts the proposal once and both deliveries answer ACCEPTED."""
    p, b2, draft, op = _elicitation(True, tmp_path)
    assert isinstance(b2, SerializedRunEndpoints) and b2.mutations is p.cp.mutations
    first = draft("Approve expense")
    run = first and p.proj("task", p.task_of("ELICITATION").entity_id).data["current_run_id"]
    pipeline = b2._sink.pipeline
    real, entered, go, accepted = pipeline.accept, threading.Event(), threading.Event(), []

    def slow(run_view, proposal):
        accepted.append(proposal["proposal_id"])
        entered.set()
        go.wait(10)                                  # the first delivery is slow: the runtime's timeout fires
        return real(run_view, proposal)
    monkeypatch.setattr(pipeline, "accept", slow)
    t = p.proj("task", p.task_of("ELICITATION").entity_id)
    body = {"run_id": run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": "k-" + new_id("evt"), "task_id": t.entity_id, "proposal_id": new_id("prp"),
            "kind": "requirement.draft", "target": {"entity": "artifact"},
            "body": {"title": "Reject expense", "statement": "A manager can reject an expense.", "kind": "FUNCTIONAL",
                     "priority": "MANDATORY", "acceptance_criteria": [crit()],
                     "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                     "assumption_ids": []}}
    bearer = p.cp.run_identity(RUN_KEYS, "k1").issue(run_id=run, task_id=t.entity_id, project_id=p.prj,
                                                     fencing_token=t.data["lease_token"],
                                                     audience="control_plane_run_api").token

    def deliver():
        return b2.handle("proposals", run, token=bearer, idempotency_key=body["idempotency_key"], body=dict(body))
    t1, out1 = _in_thread(deliver)
    assert entered.wait(10)
    t2, out2 = _in_thread(deliver)                   # the redelivery
    t2.join(WAIT_S)
    assert t2.is_alive()                             # it waits for the first delivery
    go.set()
    t1.join(30)
    t2.join(30)
    assert accepted == [body["proposal_id"]]         # the pipeline ran once
    assert out1[0].status == out2[0].status == 202 and out1[0].body == out2[0].body
    assert out1[0].body["status"] == "ACCEPTED", out1[0].body


def test_permission_and_telemetry_never_wait_for_a_conductor_turn(tmp_path):
    """K1: a permission is decided in 250 ms (fail closed after); telemetry only appends. Neither takes the lock."""
    assert SerializedRunEndpoints.UNSERIALIZED == {"permission", "events"}
    p, b2, draft, op = _elicitation(True, tmp_path)
    seen = []
    b2.__class__.__mro__[1].handle  # noqa: B018 - C's RunEndpoints.handle is what runs
    with p.cp.mutations:                             # a conductor turn is running
        t, out = _in_thread(lambda: (seen.append(p.cp.mutations.held()),
                                     b2.handle("permission", "run_x", token=None, idempotency_key="k", body={})))
        t.join(5)
        assert not t.is_alive() and out[0][1].status == 401     # answered (unauthenticated) without waiting
    assert seen == [False]


def test_the_conductor_holds_the_lock_for_each_turn_but_not_for_a_sandbox_workers_turn():
    p = Platform(InMemoryStateStore())
    p.prj = "prj_" + "0" * 26
    held = {}

    def state(pid):
        held["state"] = p.cp.mutations.held()
        return []

    def sandbox(pid):
        held["sandbox"] = p.cp.mutations.held()
        # a run's channel changes the plane meanwhile: it gets the lock at once
        t, out = _in_thread(lambda: p.cp.mutations.acquire(timeout=5) and (p.cp.mutations.release() or True))
        t.join(5)
        held["channel_ran"] = out == [True]
        return []
    c = Conductor(p.cp, p.prj, human=_Nobody(), workers={"state": state, "sandbox": sandbox_worker(sandbox)},
                  wait=lambda s: None)
    c.round(TrialRecord(p.prj))
    assert held == {"state": True, "sandbox": False, "channel_ran": True}
    from asmh.sched.integration.plane import VerificationPlane
    ws = VerificationPlane("prj_x", *([None] * 6), worker=object()).workers()
    assert set(ws) == {"verification", "system", "integration"}
    assert all(getattr(f, "asmh_runs_sandboxes", False) for f in ws.values())    # the production plane's workers


def test_plane_lock_releases_only_an_outermost_hold_of_its_own_thread():
    lock = PlaneLock()
    with lock.released() as r:
        assert r is False                            # not held: nothing to release
    with lock:
        with lock.released() as r:
            assert r is True and not lock.held()
            t, out = _in_thread(lambda: lock.acquire(timeout=5) and (lock.release() or True))
            t.join(5)
            assert out == [True]                     # another thread got it meanwhile
        assert lock.held()
        with lock:                                   # a nested critical section is never split
            with lock.released() as r:
                assert r is False and lock.held()
    assert not lock.held()
    with pytest.raises(RuntimeError):
        lock.release()


def test_the_plane_lock_is_never_given_up_inside_a_store_call_of_its_own_thread(tmp_path):
    """Lock order is the plane lock, then a store's (a request thread takes them in that order). Giving the plane lock
    up inside an open state-store read or protected-store call, and taking it again while that store lock is held,
    would invert the order and deadlock against a request thread; released() refuses there."""
    from tests.dev import test_verify_protected_store as T
    p = Platform(SqliteStateStore(str(tmp_path / "s.db")), protected_root=tmp_path / "protected")
    lock = p.cp.mutations
    store = p.cp.protected_store_of(T.PROJECT)
    with lock:
        with p.store.read():
            with lock.released() as r:
                assert r is False and lock.held()
        with store._lock:                            # as inside a call on the project's protected store
            with lock.released() as r:
                assert r is False and lock.held()
        with lock.released() as r:                   # no store lock held: given up
            assert r is True
    assert not lock.held()


def test_the_vacuity_sandboxes_run_with_neither_the_plane_lock_nor_the_protected_store_held(tmp_path):
    """Issue 2's cause on the conductor side: the null candidates run in sandboxes for seconds each. The plane runs
    them between two store calls (D's vacuity_job / record_vacuity), with its mutation lock released, so the live runs'
    channels (and a test author's protected_test.submit on the same store) are answered meanwhile."""
    from asmh.verify.service import ExecutorUnavailable
    from tests.dev import test_verify_protected_store as T
    work = tmp_path / "w"
    work.mkdir()
    p = Platform(InMemoryStateStore(), protected_root=tmp_path / "w-protected", sandbox_roots=(work,))
    store = p.cp.protected_store_of(T.PROJECT)
    h = T.admit(store, T.ptest(mode="BLACK_BOX"), critical=True)
    seen = {}

    class Executor:                                  # the controller's sandbox executor
        def blackbox(self, *a, **kw):
            seen["plane_lock_held"] = p.cp.mutations.held()
            t, out = _in_thread(lambda: store.status(h))         # another thread uses the store meanwhile
            t.join(5)
            seen["store_free"] = bool(out)
            raise ExecutorUnavailable("no sandbox in this test")

        pytest = blackbox
    with p.cp.mutations:                             # inside a conductor turn
        p.cp._vacuity_run(store, h, Executor(), 8080)
        assert p.cp.mutations.held()
    assert seen == {"plane_lock_held": False, "store_free": True}
    facts = store.review_facts(T.CONTROLLER, h, purpose="t")
    assert facts["vacuity"]["status"] == "UNAVAILABLE" and facts["vacuity"]["body_digest"] == facts["body_digest"]
    assert [r.action for r in store.access_log()][-3:] == ["vacuity_check", "record_vacuity", "review_facts"]


def test_the_operator_reads_a_tests_facts_before_it_opens_the_state_store(tmp_path):
    """Issue 2's cause: the facts of a TEST_REVIEW may run the vacuity sandboxes; read inside the operator's
    store.read() they held the whole state store (every request thread of every live run) for their length."""
    from asmh.evals.operator import EvaluationOperator
    p, b2, draft, op = _elicitation(True, tmp_path)
    opened = []
    real_read = p.store.read

    def read():
        opened.append(True)
        cm = real_read()

        class Tracked:
            def __enter__(self):
                return cm.__enter__()

            def __exit__(self, *exc):
                opened.pop()
                return cm.__exit__(*exc)
        return Tracked()
    calls = []

    def facts(pid, handle, approval):
        calls.append(bool(opened))
        return None
    store = type("S", (), {"read": staticmethod(read)})()
    op2 = EvaluationOperator(store, op.rule_check, test_facts=facts, operator_allowed=p.cp.operator_allowed,
                             record=p.eng.put_record)
    a = {"id": new_id("apr"), "kind": "TEST_REVIEW", "required_role": "reviewer", "project_id": p.prj,
         "subject": {"type": "protected_test", "id": "t_0123456789ab"}, "binds_digest": "sha256:" + "0" * 64,
         "created_by": {"id": "asmh-verification-controller", "kind": "service"}}
    d = op2.decide(a)
    assert calls == [False]                          # read with no store context open
    assert d is not None and d.grant is False        # no admitted test: denied on its recorded checks
