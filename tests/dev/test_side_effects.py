"""S1.1.5: effect ownership, single outbox dispatcher, side-effect executor and reconciler. Duplicate-dispatch fault
injection performs each external operation at most once per intent (FR-CP-11, FR-CP-06; LLD C02.6, C02.7 step 7,
C02.8; INV-10, INV-13)."""
from __future__ import annotations

import multiprocessing as mp
import os
import subprocess
import sys
import textwrap
import threading

import pytest

from asmh.core.intents import (INTENT_GUARDS, IntentOwner, OutcomeUnknown, Reconciler, SideEffectExecutor,
                               intent_binds, intent_guards, recover_intents, resolve_mismatch, submit_intent)
from asmh.core.interfaces import Conflict, ValidationError, new_id
from asmh.core.outbox import OutboxDispatcher
from asmh.core.statemachines import k2
from asmh.core.store import OUTBOX_DONE, OUTBOX_PARKED, InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine
from tests.dev.k5_fixtures import k5_run, k5_task

K2 = k2()
PRJ = new_id("prj")
CTRL = {"id": "integration-controller", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


def guards(**over):
    g = {p: (lambda ctx: True) for p in PREDICATES}
    g.update(INTENT_GUARDS)
    g.update(over)
    return g


def effects():
    e = {n: (lambda ctx: None) for n in IN_TXN}
    e["intent.create"] = IntentOwner().effect
    return e


class CountingTarget:
    """External system double: counts performs in a file so several processes share the count."""

    def __init__(self, path, *, timeout=False, observed="PRESENT", crash_after_perform=False):
        self.path, self.timeout, self.observed, self.crash = str(path), timeout, observed, crash_after_perform

    def perform(self, intent, *, idempotency_key):
        with open(self.path, "a") as f:
            f.write(idempotency_key + "\n")
        if self.crash:
            os._exit(9)
        if self.timeout:
            raise OutcomeUnknown("timeout")
        return {"merge_commit": "abc123"}

    def observe(self, intent):
        return self.observed, {"seen": True}

    def count(self):
        return len(open(self.path).read().split()) if os.path.exists(self.path) else 0


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def setup(store, target, *, clock=None, kind="MERGE", **gover):
    clock = clock or Clock()
    g = guards(**gover)
    if "confirmed_absent" not in gover:
        g["confirmed_absent"] = intent_guards(clock=clock)["confirmed_absent"]
    eng = TransitionEngine(store, guards=g, effects=effects())
    d = OutboxDispatcher(store, clock=lambda: 1e12)
    d.register("intent.execute", "C02.side_effect_executor",
               SideEffectExecutor(eng, {kind: target}, clock=clock).handle)
    d.reconciler = Reconciler(eng, {kind: target}, clock=clock)
    d.clock = clock
    d.register("reconciler.enqueue", "C02.reconciler", d.reconciler.handle)
    return eng, d


def intent_state(store, intent_id):
    with store.read() as u:
        return u.projections.get("side_effect_intent", intent_id).state


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def submit(eng, target="repo:main", key="m1"):
    return submit_intent(eng, "MERGE", target, {"candidate": "c1"}, project_id=PRJ, actor=CTRL,
                         origin="merge-request:mr1", idempotency_key=key)


# ---------------------------------------------------------------------------------------------- ownership

def test_dispatcher_enforces_one_registered_owner_per_effect(store):
    d = OutboxDispatcher(store)
    with pytest.raises(ValidationError, match="owned by C02.side_effect_executor"):
        d.register("intent.execute", "C03.scheduler", lambda i: None)
    with pytest.raises(ValidationError, match="inside the transaction"):
        d.register("lease.grant", "C03.leases", lambda i: None)
    with pytest.raises(ValidationError, match="not in the K2 effect registry"):
        d.register("adapter.start", "C11.adapter_manager", lambda i: None)
    d.register("intent.execute", "C02.side_effect_executor", lambda i: None)
    with pytest.raises(Conflict, match="one owner"):
        d.register("intent.execute", "C02.side_effect_executor", lambda i: None)


def test_every_external_effect_goes_through_intent_execute():
    external = [e for e, v in K2.effect_registry.items() if v.get("external")]
    assert external == ["intent.execute"]
    for t in K2.transitions.values():
        assert "intent.execute" not in [x.split("(")[0] for x in t.effects], t.id     # never named in a transition


# ------------------------------------------------------------------------------------------- happy paths

def test_intent_is_performed_once_and_confirmed(store, tmp_path):
    target = CountingTarget(tmp_path / "calls")
    eng, d = setup(store, target)
    i = submit(eng)
    assert submit(eng) == i                               # replayed submit: same intent
    assert intent_state(store, i) == "INTENDED" and target.count() == 0      # nothing performed at record time
    d.drain()
    assert intent_state(store, i) == "CONFIRMED" and target.count() == 1
    with store.read() as u:
        assert {x.state for x in u.outbox.items()} == {OUTBOX_DONE}
        receipts = u.projections.get("side_effect_intent", i).data["receipts"]
    assert receipts[-1]["kind"] == "RESPONSE" and receipts[-1]["result"]["merge_commit"] == "abc123"


def test_second_intent_for_the_same_operation_is_refused_until_the_first_is_aborted(store, tmp_path):
    eng, d = setup(store, CountingTarget(tmp_path / "c"))
    i = submit(eng)
    with pytest.raises(Conflict, match="INV-13"):
        submit(eng, key="m2")
    assert submit(eng, target="repo:other", key="m3") != i


def test_policy_denial_at_claim_aborts_without_performing(store, tmp_path):
    target = CountingTarget(tmp_path / "c")
    eng, d = setup(store, target, policy_allow_current=lambda ctx: (False, "merge freeze"))
    i = submit(eng)
    d.drain()
    assert intent_state(store, i) == "ABORTED" and target.count() == 0


# ------------------------------------------------------------------------------- duplicate-dispatch faults

def test_repeated_dispatch_of_the_same_row_performs_once(store, tmp_path):
    target = CountingTarget(tmp_path / "c")
    eng, d = setup(store, target)
    i = submit(eng)
    with store.read() as u:
        item = u.outbox.items()[0]
    ex = SideEffectExecutor(eng, {"MERGE": target})
    for _ in range(5):
        ex.handle(item)                                   # the same row delivered five times
    d.drain()
    assert target.count() == 1 and intent_state(store, i) == "CONFIRMED"


def test_concurrent_dispatchers_in_threads_perform_once(tmp_path):
    path = tmp_path / "s.db"
    target = CountingTarget(tmp_path / "c")
    eng, _ = setup(SqliteStateStore(path), target)
    intents = [submit(eng, target=f"repo:t{n}", key=f"k{n}") for n in range(5)]
    barrier = threading.Barrier(4)

    def run():
        s = SqliteStateStore(path, verify_on_open=False)
        _, d = setup(s, target)
        barrier.wait()
        d.drain()
    ts = [threading.Thread(target=run) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(120)
    assert target.count() == 5
    s = SqliteStateStore(path)
    assert all(intent_state(s, i) == "CONFIRMED" for i in intents) and s.verify_chain().ok


def _proc(path, calls, q):
    try:
        s = SqliteStateStore(path, verify_on_open=False)
        _, d = setup(s, CountingTarget(calls))
        d.drain()
        q.put("ok")
    except Exception as exc:  # pragma: no cover - reported to the parent
        q.put(repr(exc))


def test_concurrent_dispatchers_in_processes_perform_once(tmp_path):
    path, calls = tmp_path / "s.db", tmp_path / "c"
    eng, _ = setup(SqliteStateStore(path), CountingTarget(calls))
    intents = [submit(eng, target=f"repo:t{n}", key=f"k{n}") for n in range(6)]
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    ps = [ctx.Process(target=_proc, args=(path, calls, q)) for _ in range(4)]
    for p in ps:
        p.start()
    for p in ps:
        p.join(180)
    assert sorted(q.get(timeout=5) for _ in ps) == ["ok"] * 4
    assert CountingTarget(calls).count() == 6
    s = SqliteStateStore(path)
    assert all(intent_state(s, i) == "CONFIRMED" for i in intents)


# ----------------------------------------------------------------------------------- unknown outcomes

@pytest.mark.parametrize("observed, final", [("PRESENT", "CONFIRMED"), ("DIFFERENT", "MISMATCH"),
                                             ("INDETERMINATE", "MISMATCH")])
def test_timeout_goes_to_unknown_and_the_reconciler_decides_without_performing(store, tmp_path, observed, final):
    target = CountingTarget(tmp_path / "c", timeout=True, observed=observed)
    eng, d = setup(store, target)
    i = submit(eng)
    d.drain()
    assert intent_state(store, i) == final and target.count() == 1


def test_absence_is_confirmed_only_after_the_settle_window_and_two_agreeing_lookups(store, tmp_path):
    """S1.16.2 (external-operations.yaml MERGE: KEY_LOOKUP, settle 120 s): an ABSENT observation inside the window
    leaves the intent UNKNOWN; after the window it takes two consecutive ABSENT observations to abort (I05)."""
    target = CountingTarget(tmp_path / "c", timeout=True, observed="ABSENT")
    eng, d = setup(store, target)
    i = submit(eng)
    d.drain()
    assert intent_state(store, i) == "UNKNOWN"                       # observed ABSENT at once: not settled
    d.clock.t += 60
    assert d.reconciler.reconcile_pending() == {i: "UNKNOWN"}
    d.clock.t += 61                                                  # window elapsed: first settled observation
    assert d.reconciler.reconcile_pending() == {i: "UNKNOWN"}
    assert d.reconciler.reconcile_pending() == {i: "ABORTED"}        # second agreeing observation
    assert target.count() == 1                                       # never performed again


def test_a_present_observation_between_absences_resets_nothing_and_confirms(store, tmp_path):
    target = CountingTarget(tmp_path / "c", timeout=True, observed="ABSENT")
    eng, d = setup(store, target)
    i = submit(eng)
    d.drain()
    d.clock.t += 500
    assert d.reconciler.reconcile_pending() == {i: "UNKNOWN"}
    target.observed = "PRESENT"                                      # the merge landed late
    assert d.reconciler.reconcile_pending() == {i: "CONFIRMED"}


def test_absence_on_a_target_without_lookup_is_never_confirmed(store, tmp_path):
    """MESSAGE has idempotency NONE: UNKNOWN never becomes ABORTED, it goes to MISMATCH (I09) for a human."""
    target = CountingTarget(tmp_path / "c", timeout=True, observed="ABSENT")
    eng, d = setup(store, target, kind="MESSAGE")
    i = submit_intent(eng, "MESSAGE", "chat:ops", {"text": "hi"}, project_id=PRJ, actor=CTRL, origin="ops:1",
                      idempotency_key="msg")
    d.drain()
    assert intent_state(store, i) == "MISMATCH"
    with store.read() as u:
        data = u.projections.get("side_effect_intent", i).data
    ok, why = intent_guards(clock=lambda: 1e12)["confirmed_absent"](_ctx(store, i, "I05"))
    last = data["receipts"][-1]
    assert not ok and "cannot be confirmed" in why
    assert last["observed"] == "INDETERMINATE" and last["detail"]["observed"] == "ABSENT"    # I09's own guard


def test_an_unknown_intent_blocks_a_new_claim_on_the_same_target(store, tmp_path):
    target = CountingTarget(tmp_path / "c", timeout=True, observed="ABSENT")
    eng, d = setup(store, target)
    first = submit(eng)
    d.drain()
    assert intent_state(store, first) == "UNKNOWN"
    second = submit_intent(eng, "MERGE", "repo:main", {"candidate": "c2"}, project_id=PRJ, actor=CTRL,
                           origin="merge-request:mr2", idempotency_key="m2")
    ok, why = INTENT_GUARDS["no_conflicting_intent"](_ctx(store, second, "I01"))
    assert not ok and first in why and "UNKNOWN" in why


def _ctx(store, intent_id, tid, actor=CTRL, **inputs):
    from asmh.core.transitions import GuardContext, ReadView
    cm = store.read()
    _OPEN.append(cm)
    view = ReadView(cm.__enter__())
    ent = view.projection("side_effect_intent", intent_id)
    return GuardContext(view, Command("side_effect_intent", intent_id, tid, ent.version, actor, "k", PRJ,
                                      guard_inputs=inputs), "side_effect_intent", ent, K2.transition(tid), None)


_OPEN: list = []


def test_a_mismatch_is_resolved_only_by_an_authenticated_owner_with_a_current_escalation(store, tmp_path):
    from asmh.policy.api import Directory
    directory = Directory({"olivia": {"kind": "human", "roles": ["owner"]},
                           "rita": {"kind": "human", "roles": ["reviewer"]}})
    granted = []

    def approval_ok(ctx, kind):                       # B's approval_current(ESCALATION) over intent_binds
        cur = intent_binds(ctx.view, ctx.entity.entity_id)
        return (kind == "ESCALATION" and cur in granted), "no GRANTED ESCALATION bound to the intent"
    target = CountingTarget(tmp_path / "c", timeout=True, observed="DIFFERENT")
    eng, d = setup(store, target, mismatch_resolution_recorded=intent_guards(
        approval_ok=approval_ok, directory=directory)["mismatch_resolution_recorded"])
    i = submit(eng)
    d.drain()
    assert intent_state(store, i) == "MISMATCH"
    from asmh.core.interfaces import PreconditionFailed
    with pytest.raises(PreconditionFailed):           # an owner, but no escalation granted yet
        resolve_mismatch(eng, i, observed="PRESENT", observation_ref="https://host/pr/1", by={"id": "olivia",
                                                                                             "kind": "human"})
    with store.read() as u:
        from asmh.core.transitions import ReadView
        granted.append(intent_binds(ReadView(u), i))
    with pytest.raises(PreconditionFailed):           # not an owner
        resolve_mismatch(eng, i, observed="PRESENT", observation_ref="https://host/pr/1", by={"id": "rita",
                                                                                             "kind": "human"})
    with store.read() as u:
        from asmh.core.transitions import ReadView
        granted.append(intent_binds(ReadView(u), i))  # the rejected attempt changed nothing the grant binds?
    resolve_mismatch(eng, i, observed="PRESENT", observation_ref="https://host/pr/1",
                     by={"id": "olivia", "kind": "human"})
    assert intent_state(store, i) == "RECONCILED"


CHILD = textwrap.dedent("""
    import sys
    sys.path.insert(0, {root!r})
    sys.path.insert(0, {tests!r})
    from test_side_effects import setup, CountingTarget
    from asmh.core.store import SqliteStateStore
    s = SqliteStateStore(sys.argv[1])
    _, d = setup(s, CountingTarget(sys.argv[2], crash_after_perform=True))
    d.drain()
""")


def test_crash_after_the_external_call_is_reconciled_not_repeated(tmp_path):
    path, calls = tmp_path / "s.db", tmp_path / "c"
    s = SqliteStateStore(path)
    eng, _ = setup(s, CountingTarget(calls))
    i = submit(eng)
    s.close()
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    script = tmp_path / "child.py"
    script.write_text(CHILD.format(root=root, tests=os.path.dirname(os.path.abspath(__file__))))
    assert subprocess.run([sys.executable, str(script), str(path), str(calls)], timeout=120).returncode == 9
    s2 = SqliteStateStore(path)
    target = CountingTarget(calls, observed="PRESENT")
    eng2, d2 = setup(s2, target)
    assert intent_state(s2, i) == "EXECUTING" and target.count() == 1
    d2.drain()                                            # a redelivered intent.execute must not perform again
    assert target.count() == 1 and intent_state(s2, i) == "EXECUTING"
    assert recover_intents(eng2) == [i]                   # LLD C02.7 step 7
    d2.drain()
    assert intent_state(s2, i) == "CONFIRMED" and target.count() == 1


# ------------------------------------------------------------------------------------ dispatcher failures

def test_failing_handler_is_retried_with_backoff_then_parked_and_alerted(tmp_path):
    s = InMemoryStateStore(max_outbox_attempts=3)
    alerts, now = [], [1000.0]
    d = OutboxDispatcher(s, clock=lambda: now[0], alert=alerts.append)
    d.register("scheduler.wake", "C03.scheduler", lambda item: (_ for _ in ()).throw(RuntimeError("down")))
    with s.transaction() as u:
        ev = u.events.append(__import__("asmh.core.eventlog", fromlist=["EventDraft"]).EventDraft(
            PRJ, "evidence.recorded", "artifact", new_id("art"), CTRL, {}))
        u.outbox.add(ev.id, "scheduler.wake", {}, next_at=0)
        u.outbox.add(ev.id, "gate.evaluate", {}, next_at=0)          # no owner in this process
    r = d.dispatch_once()
    assert (r.failed, r.unowned, r.parked) == (1, 1, 0)
    assert d.dispatch_once().failed == 0                             # backoff: not due yet
    for _ in range(2):
        now[0] += 10_000
        r = d.dispatch_once()
    with s.read() as u:
        wake = u.outbox.get(ev.id, "scheduler.wake")
        gate = u.outbox.get(ev.id, "gate.evaluate")
    assert wake.state == OUTBOX_PARKED and wake.attempts == 3 and "down" in wake.last_error
    assert len(alerts) == 1 and gate.state == "PENDING"              # never dropped


def test_outbox_effects_are_recorded_by_transitions_and_dispatched_after_commit(store, tmp_path):
    eng = TransitionEngine(store, guards=guards(), effects=effects())
    t, r = new_id("tsk"), new_id("run")
    eng.create("task", t, project_id=PRJ, actor=CTRL, idempotency_key="c", data=k5_task(**{"current_run_id": r}))
    eng.create("execution_run", r, project_id=PRJ, actor=CTRL, idempotency_key="c", data=k5_run(t, **{"task_id": t}))
    calls = []
    d = OutboxDispatcher(store, clock=lambda: 1e12)
    d.register("runtime.negotiate", "C11.adapter_manager", lambda item: calls.append(item.args["entity_id"]))
    eng.transition(Command("execution_run", r, "R01", 1, CTRL, "neg", PRJ))
    assert calls == []                                               # nothing performed inside the transaction
    d.drain()
    d.drain()
    assert calls == [r]


def test_intent_binds_use_only_the_approval_bind_keys_and_change_with_each_observation(store, tmp_path):
    """B's canonical_binds refuses unknown keys: the intent's binds are one artifact digest over its operation,
    state and receipts, so a later observation makes an earlier ESCALATION grant stale."""
    from asmh.core.transitions import ReadView
    from asmh.policy.api import canonical_binds
    target = CountingTarget(tmp_path / "c", timeout=True, observed="DIFFERENT")
    eng, d = setup(store, target)
    i = submit(eng)
    with store.read() as u:
        before = intent_binds(ReadView(u), i)
    assert canonical_binds(before) == before and set(before) == {"artifact_digests"}
    d.drain()
    with store.read() as u:
        after = intent_binds(ReadView(u), i)
    assert canonical_binds(after) == after and after != before
    with store.read() as u:
        assert intent_binds(ReadView(u), "sei_missing") is None
