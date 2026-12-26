"""Internal review CORE-04, CORE-05, CORE-06: a short failure leaves something that recovers in the same process.

CORE-04: a store write that fails after a side effect was claimed; CORE-05: witness writes of the log anchor that fail twice in a
row; CORE-06: a signed decision whose grant is refused once."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.core.api import SqliteStateStore
from asmh.core.interfaces import Conflict, PolicyDenied, Unavailable
from asmh.evals.conductor import Conductor
from tests.dev import test_side_effects as S
from tests.dev.test_cp23_anchor_inventory import _anchor, _lay, _more
from tests.dev.test_side_effects import store  # noqa: F401


# ------------------------------------------------------------------------------------------------ CORE-04
def _fail_once_at(eng, step: int) -> None:
    """One Unavailable at: 1 the attempt record (before the call), 2 the receipt (after it), 3 I02 (the confirmation)."""
    record, transition, seen = eng.record_data, eng.transition, {"n": 0, "failed": False}

    def record_data(*a, **k):
        seen["n"] += 1
        if seen["n"] == step and not seen["failed"]:
            seen["failed"] = True
            raise Unavailable("database is locked")
        return record(*a, **k)

    def fire(c):
        if step == 3 and c.transition_id == "I02" and not seen["failed"]:
            seen["failed"] = True
            raise Unavailable("database is locked")
        return transition(c)
    eng.record_data, eng.transition = record_data, fire


@pytest.mark.parametrize("step, observed, end", [(1, "ABSENT", "ABORTED"), (1, "PRESENT", "CONFIRMED"), (2, "PRESENT", "CONFIRMED"),
                                                 (3, "PRESENT", "CONFIRMED"), (2, "INDETERMINATE", "MISMATCH")])
def test_an_effect_whose_record_failed_is_decided_without_a_restart(store, tmp_path, step, observed, end):  # noqa: F811
    target, clock = S.CountingTarget(tmp_path / "calls", observed=observed), S.Clock(4e9)
    eng, d = S.setup(store, target, clock=clock)
    intent = S.submit(eng)
    _fail_once_at(eng, step)
    d._clock = clock
    for _ in range(6):
        clock.t += 600
        d.drain()
        d.reconciler.reconcile_pending()
    assert S.intent_state(store, intent) == end
    assert target.count() == (0 if step == 1 else 1)                    # never performed a second time


def test_an_intent_whose_dispatch_is_still_open_is_left_to_its_executor(store, tmp_path):  # noqa: F811
    """The negative control: while the external call runs its row is PENDING, and the reconciler does not touch the intent."""
    clock, seen = S.Clock(4e9), []

    class Slow(S.CountingTarget):
        def perform(self, intent, *, idempotency_key):
            d.reconciler.reconcile_pending()
            seen.append(S.intent_state(store, i))
            return super().perform(intent, idempotency_key=idempotency_key)
    eng, d = S.setup(store, Slow(tmp_path / "calls"), clock=clock)
    i = S.submit(eng)
    d.drain()
    assert seen == ["EXECUTING"] and S.intent_state(store, i) == "CONFIRMED"


# ------------------------------------------------------------------------------------------------ CORE-05
def _full(_doc):
    raise OSError(28, "No space left on device")


@pytest.mark.parametrize("failures", [1, 2, 5])
def test_the_anchor_survives_any_number_of_failed_witness_writes(tmp_path, failures):
    from tests.dev.test_integration_flow import Platform
    lay = _lay(tmp_path)
    s = SqliteStateStore(lay["db"])
    a = _anchor(lay)
    p = Platform(s, log_anchor=a)
    p.cp.start()
    _more(p)
    a.anchor(s)
    before, write = a.state().generation, a._write_witness
    for _ in range(failures):
        _more(p)
        a._write_witness = _full
        with pytest.raises(OSError):
            a.anchor(s)
        a._write_witness = write
        st = a.state()
        assert st.status == "VALID" and st.interrupted and st.generation == before + 1, st.problems
    a.anchor(s)
    st = a.state()
    assert st.status == "VALID" and not st.interrupted and st.generation == before + (1 if failures == 1 else 2)
    _more(p)                                                            # the store still takes work
    s.close()


def test_a_witness_two_generations_behind_is_still_refused(tmp_path):
    """The control the fix must not weaken: an older witness put back is a rollback, never caught up with."""
    from tests.dev.test_integration_flow import Platform
    lay = _lay(tmp_path)
    s = SqliteStateStore(lay["db"])
    a = _anchor(lay)
    p = Platform(s, log_anchor=a)
    p.cp.start()
    old = a.witness.read_bytes()
    for _ in range(2):
        _more(p)
        a.anchor(s)
    a.witness.write_bytes(old)
    _more(p)
    with pytest.raises(Unavailable, match="not the successor"):
        a.anchor(s)
    s.close()


# ------------------------------------------------------------------------------------------------ CORE-06
def _conductor(approvals, human, asks):
    c = Conductor.__new__(Conductor)
    c.cp, c.human, c._answered, c.project_id = NS(approvals=approvals), human, set(), "prj"
    c._review_gate_key = lambda a: ""
    c._held_for_requirement_review = lambda a: False
    c.open_approvals = lambda: list(asks.values())
    return c


@pytest.mark.parametrize("grant", [True, False])
def test_a_signed_decision_refused_once_is_taken_in_the_next_round_and_the_others_in_this_one(grant):
    asks = {i: {"id": i, "kind": "REVIEW", "binds_digest": "b", "subject": {}} for i in ("ap1", "ap2")}
    calls = []

    def decide(i, *_a, **_k):
        calls.append(i)
        if calls == ["ap1"]:
            raise Conflict("stale entity version")
        del asks[i]
    human = NS(reask_open=True, decide=lambda a: NS(grant=grant, principal={"id": "owner"}, acknowledged_assumptions=()))
    c = _conductor(NS(grant=decide, deny=decide), human, asks)
    word = "granted" if grant else "denied"
    first = c._answer_approvals()
    assert "refused: " in first[0] and first[1] == f"{word} ap2 by owner"
    assert c._answer_approvals() == [f"{word} ap1 by owner"] and calls == ["ap1", "ap2", "ap1"]


def test_an_operator_that_is_no_person_is_not_asked_the_same_thing_every_round():
    asks = {"ap1": {"id": "ap1", "kind": "REVIEW", "binds_digest": "b", "subject": {}}}
    calls = []

    def refuse(i, *_a, **_k):
        calls.append(i)
        raise PolicyDenied("not yours")
    c = _conductor(NS(grant=refuse), NS(decide=lambda a: NS(grant=True, principal={"id": "op"}, acknowledged_assumptions=())), asks)
    assert "refused" in c._answer_approvals()[0] and c._answer_approvals() == [] and calls == ["ap1"]


def test_a_requirement_review_refused_once_is_taken_again():
    asks = {"ap1": {"id": "ap1", "kind": "REVIEW", "binds_digest": "b", "subject": {"type": "requirement_review", "id": "rr1"}}}
    c = _conductor(NS(), NS(reask_open=True, decide=lambda a: NS(grant=True, principal={"id": "owner"}, signed={})), asks)
    said = iter(["left open ap1: refused: stale entity version", "granted ap1"])
    c._decide_requirement_review = lambda a, d: next(said)
    assert c._answer_approvals() == ["left open ap1: refused: stale entity version"]
    assert c._answer_approvals() == ["granted ap1"]
