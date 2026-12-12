"""S1.1.1 / S1.1.3 contract suite: the event log, projections, outbox and idempotency index behave the same on the
SQLite and the in-memory implementation of the state store repository interface (FR-CP-02, FR-CP-09, FR-CP-10,
FR-SM-09, NFR-AU-01)."""
from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.core.eventlog import EventDraft, event_hash, genesis_hash
from asmh.core.interfaces import Conflict, NotFound, ValidationError, canonical_json, new_id, record_digest
from asmh.core.store import (OUTBOX_DONE, OUTBOX_PARKED, OUTBOX_PENDING, DuplicateEvent, InMemoryStateStore,
                             SqliteStateStore, projection)
from asmh.schemas import k5

ACTOR = {"id": "control-plane", "kind": "service"}
T0 = datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc)


def deterministic(**kw):
    n = itertools.count(1)
    ticks = itertools.count()
    return dict(ids=lambda: new_id("evt", ms=1_800_000_000_000, rand=next(n).to_bytes(10, "big")),
                clock=lambda: T0 + timedelta(milliseconds=next(ticks)), **kw)


@pytest.fixture(params=["memory", "sqlite"])
def make_store(request, tmp_path):
    made = []

    def make(name="state.db", **kw):
        s = InMemoryStateStore(**kw) if request.param == "memory" else SqliteStateStore(tmp_path / name, **kw)
        made.append(s)
        return s
    yield make
    for s in made:
        s.close()


def draft(project, subject, *, key=None, payload=None, type_="task.transitioned", transition="T01", **kw):
    return EventDraft(project, type_, "task", subject, ACTOR, payload if payload is not None else {"to": "READY"},
                      idempotency_key=key, transition_id=transition if type_.endswith("transitioned") else None, **kw)


PRJ, PRJ2 = new_id("prj"), new_id("prj")
TSK, TSK2 = new_id("tsk"), new_id("tsk")


# ------------------------------------------------------------------------------------------------- event log

def test_events_are_valid_k5_envelopes_and_chain_from_project_genesis(make_store):
    s = make_store()
    with s.transaction() as u:
        a = u.events.append(draft(PRJ, TSK, key="k1", causation_id=TSK2, correlation_id="c", fencing_token=3,
                                  subject_version=2))
        b = u.events.append(draft(PRJ, TSK2, key="k1"))
    for e in (a, b):
        k5().validate("events/event.schema.json", e.as_dict())
        assert e.hash == event_hash(e.as_dict())
        assert e.envelope["payload_digest"] == record_digest(e.as_dict()["payload"])
    assert (a.seq, b.seq) == (1, 2)
    assert a.prev_hash == genesis_hash(PRJ) and b.prev_hash == a.hash
    report = s.verify_chain()
    assert report.ok and report.events == 2 and report.heads[PRJ] == (2, b.hash)


def test_each_project_has_its_own_chain(make_store):
    s = make_store()
    with s.transaction() as u:
        a1 = u.events.append(draft(PRJ, TSK))
        b1 = u.events.append(draft(PRJ2, TSK))
        a2 = u.events.append(draft(PRJ, TSK))
    assert b1.prev_hash == genesis_hash(PRJ2) and a2.prev_hash == a1.hash
    with s.read() as u:
        assert [e.seq for e in u.events.since(0, project_id=PRJ)] == [1, 3]
        assert u.events.head(PRJ2) == (2, b1.hash)
    assert s.verify_chain().ok


def test_duplicate_idempotency_key_is_detected_and_returns_the_original(make_store):
    s = make_store()
    with s.transaction() as u:
        first = u.events.append(draft(PRJ, TSK, key="cmd-1"))
    with pytest.raises(DuplicateEvent) as exc:
        with s.transaction() as u:
            u.events.append(draft(PRJ, TSK, key="cmd-1"))
    assert exc.value.existing == first and exc.value.status == 409
    with s.read() as u:
        assert u.events.find(TSK, "cmd-1") == first
        assert u.events.last_seq() == 1
        # the same key on another subject is a different command (unique index is (subject_id, key))
    with s.transaction() as u:
        assert u.events.append(draft(PRJ, TSK2, key="cmd-1")).seq == 2


def test_invalid_envelopes_are_refused_and_nothing_is_written(make_store):
    s = make_store()
    bad = [
        draft(PRJ, TSK, transition="X1"),                                    # pattern
        EventDraft(PRJ, "task.transitioned", "task", TSK, ACTOR, {}),       # transition_id required for *.transitioned
        EventDraft(PRJ, "not.a.type", "task", TSK, ACTOR, {}),
        EventDraft(PRJ, "evidence.recorded", "task", "not-an-id", ACTOR, {}),
        EventDraft(PRJ, "evidence.recorded", "task", TSK, {"id": "x", "kind": "root"}, {}),
        EventDraft(PRJ, "evidence.recorded", "task", TSK, ACTOR, {"x": float("nan")}),
        EventDraft("project-1", "evidence.recorded", "task", TSK, ACTOR, {}),
    ]
    for d in bad:
        with pytest.raises(ValidationError):
            with s.transaction() as u:
                u.events.append(d)
    with s.read() as u:
        assert u.events.last_seq() == 0


def test_rollback_discards_every_change_in_the_unit_of_work(make_store):
    s = make_store()
    with s.transaction() as u:
        keep = u.events.append(draft(PRJ, TSK, key="a"))
        u.projections.put(projection("task", TSK, "READY", 1, {"n": 1}, keep.seq))
        u.outbox.add(keep.id, "runtime.negotiate", {"run": 1})
        u.idempotency.put("cmd", "a", "sha256:" + "1" * 64, {"ok": True})
    before = _snapshot(s)
    with pytest.raises(RuntimeError):
        with s.transaction() as u:
            e = u.events.append(draft(PRJ, TSK, key="b"))
            u.events.append(draft(PRJ2, TSK2))
            u.projections.put(projection("task", TSK, "LEASED", 2, {"n": 2}, e.seq), expected_version=1)
            u.projections.put(projection("task", TSK2, "READY", 1))
            u.projections.clear()
            u.outbox.add(e.id, "runtime.start")
            u.outbox.mark_done(keep.id, "runtime.negotiate")
            u.idempotency.put("cmd", "b", "sha256:" + "2" * 64, {"ok": False})
            raise RuntimeError("crash inside the transaction")
    assert _snapshot(s) == before
    with s.transaction() as u:                                  # the chain continues from the committed head
        assert u.events.append(draft(PRJ, TSK, key="b")).prev_hash == keep.hash
    assert s.verify_chain().ok


def _snapshot(s):
    with s.read() as u:
        return (canonical_json([e.as_dict() for e in u.events.since(0)]), u.projections.digest(),
                [(i.event_id, i.effect, i.state, i.attempts) for i in u.outbox.items()],
                u.idempotency.get("cmd", "a"), u.idempotency.get("cmd", "b"))


def test_unit_of_work_cannot_be_used_after_the_block_or_for_writes_when_reading(make_store):
    s = make_store()
    with s.transaction() as u:
        pass
    with pytest.raises(Conflict):
        u.events.append(draft(PRJ, TSK))
    with s.read() as r:
        with pytest.raises(Conflict):
            r.events.append(draft(PRJ, TSK))
    with s.transaction():
        with pytest.raises(Conflict):
            with s.transaction():
                pass


def test_since_and_get(make_store):
    s = make_store()
    with s.transaction() as u:
        evs = [u.events.append(draft(PRJ, TSK)) for _ in range(5)]
    with s.read() as u:
        assert [e.seq for e in u.events.since(2)] == [3, 4, 5]
        assert [e.seq for e in u.events.since(0, limit=2)] == [1, 2]
        assert u.events.get(evs[3].id) == evs[3] and u.events.get(new_id("evt")) is None


def test_events_returned_are_immutable(make_store):
    s = make_store()
    with s.transaction() as u:
        e = u.events.append(draft(PRJ, TSK, payload={"list": [1, {"a": 2}]}))
    with pytest.raises((TypeError, AttributeError)):
        e.envelope["payload"]["list"][1]["a"] = 3
    d = e.as_dict()
    d["payload"]["list"].append(9)
    assert e.as_dict()["payload"]["list"] == [1, {"a": 2}]


# ------------------------------------------------------------------------------------------------ projections

def test_projection_versions_are_checked(make_store):
    s = make_store()
    with s.transaction() as u:
        u.projections.put(projection("task", TSK, "PENDING", 1), expected_version=0)
        with pytest.raises(Conflict):
            u.projections.put(projection("task", TSK, "READY", 2), expected_version=0)
        u.projections.put(projection("task", TSK, "READY", 2, {"deps": [TSK2]}, 7), expected_version=1)
    with s.read() as u:
        p = u.projections.get("task", TSK)
        assert (p.state, p.version, p.last_seq, p.as_dict()["data"]) == ("READY", 2, 7, {"deps": [TSK2]})
        assert u.projections.get("task", TSK2) is None
        assert [x.entity_id for x in u.projections.list("task")] == [TSK]
    with pytest.raises(ValidationError):
        projection("task", TSK, "READY", 0)


def test_projection_digest_is_implementation_independent(tmp_path):
    digests = []
    for s in (InMemoryStateStore(), SqliteStateStore(tmp_path / "d.db")):
        with s.transaction() as u:
            u.projections.put(projection("task", TSK2, "READY", 1, {"x": 1.5}))
            u.projections.put(projection("run", TSK, "RUNNING", 3, {"y": [1, 2]}, 4))
        with s.read() as u:
            digests.append(u.projections.digest())
    assert digests[0] == digests[1]


# ------------------------------------------------------------------------------------------------------ outbox

def test_outbox_add_is_idempotent_per_event_and_effect(make_store):
    s = make_store(**deterministic())
    with s.transaction() as u:
        e = u.events.append(draft(PRJ, TSK))
        a = u.outbox.add(e.id, "runtime.start", {"run": "r1"})
        assert u.outbox.add(e.id, "runtime.start", {"run": "r1"}) == a
        with pytest.raises(Conflict):
            u.outbox.add(e.id, "runtime.start", {"run": "r2"})
        u.outbox.add(e.id, "runtime.negotiate")
    with s.read() as u:
        assert [(i.effect, i.state) for i in u.outbox.items()] == [("runtime.start", OUTBOX_PENDING),
                                                                   ("runtime.negotiate", OUTBOX_PENDING)]


def test_outbox_due_order_retry_and_park_after_max_attempts(make_store):
    s = make_store(max_outbox_attempts=3, **deterministic())
    with s.transaction() as u:
        e = u.events.append(draft(PRJ, TSK))
        u.outbox.add(e.id, "a", next_at=10.0)
        u.outbox.add(e.id, "b", next_at=5.0)
        u.outbox.add(e.id, "c", next_at=5.0)
    with s.transaction() as u:
        assert [i.effect for i in u.outbox.due(10.0)] == ["b", "c", "a"]
        assert [i.effect for i in u.outbox.due(6.0)] == ["b", "c"]
        u.outbox.mark_done(e.id, "b")
        for n in range(1, 4):
            item = u.outbox.record_failure(e.id, "c", f"boom {n}", 100.0 + n)
        assert (item.attempts, item.state, item.last_error) == (3, OUTBOX_PARKED, "boom 3")
        with pytest.raises(Conflict):
            u.outbox.record_failure(e.id, "c", "again", 200.0)
        with pytest.raises(Conflict):
            u.outbox.mark_done(e.id, "c")                   # parked: never silently dropped or completed
        with pytest.raises(NotFound):
            u.outbox.mark_done(e.id, "zzz")
    with s.read() as u:
        assert [i.effect for i in u.outbox.due(1e12)] == ["a"]
        assert {i.effect: i.state for i in u.outbox.items()} == {"a": OUTBOX_PENDING, "b": OUTBOX_DONE,
                                                                  "c": OUTBOX_PARKED}


# ------------------------------------------------------------------------------------------------- idempotency

def test_idempotent_response_is_returned_and_key_reuse_is_a_conflict(make_store):
    s = make_store()
    d1, d2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    with s.transaction() as u:
        r = u.idempotency.put("transition", f"{TSK}:k", d1, {"result": {"state": "READY", "version": 2}})
        assert u.idempotency.put("transition", f"{TSK}:k", d1, {"anything": "else"}) == r   # replay: original
        with pytest.raises(Conflict):
            u.idempotency.put("transition", f"{TSK}:k", d2, {"result": {}})
    with s.read() as u:
        assert u.idempotency.get("transition", f"{TSK}:k").response["result"]["state"] == "READY"
        assert u.idempotency.get("transition", "other") is None


# ------------------------------------------------------------------------------------- differential property

ops = st.lists(st.tuples(st.sampled_from(["append", "append_key", "outbox", "project", "fail_txn"]),
                         st.integers(0, 2), st.integers(0, 3)), min_size=1, max_size=25)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(ops)
def test_sqlite_and_memory_stores_agree_on_any_operation_sequence(tmp_path_factory, seq):
    """The same operations with the same ids and clock give byte-identical chains, projections and outboxes."""
    projects = [new_id("prj", ms=1, rand=bytes([i]) * 10) for i in range(3)]
    subjects = [new_id("tsk", ms=1, rand=bytes([i + 9]) * 10) for i in range(4)]
    path = tmp_path_factory.mktemp("diff") / "s.db"
    results = []
    for s in (InMemoryStateStore(**deterministic()), SqliteStateStore(path, **deterministic())):
        for op, p, j in seq:
            try:
                with s.transaction() as u:
                    if op in ("append", "append_key", "fail_txn"):
                        e = u.events.append(draft(projects[p], subjects[j], key=f"k{j}" if op == "append_key" else None,
                                                  payload={"op": op, "p": p, "j": j, "f": j / 4}))
                        if op == "fail_txn":
                            u.outbox.add(e.id, "x")
                            raise RuntimeError
                    elif op == "outbox":
                        head = u.events.head(projects[p])
                        if head:
                            u.outbox.add(u.events.since(head[0] - 1, limit=1)[0].id, f"eff{j}", {"j": j})
                    else:
                        cur = u.projections.get("task", subjects[j])
                        u.projections.put(projection("task", subjects[j], f"S{p}", (cur.version + 1) if cur else 1,
                                                     {"p": p}), expected_version=cur.version if cur else 0)
            except (RuntimeError, DuplicateEvent):
                pass
        with s.read() as u:
            results.append((canonical_json([e.as_dict() for e in u.events.since(0)]), u.projections.digest(),
                            [(i.event_id, i.effect, i.args_digest, i.state, i.order) for i in u.outbox.items()]))
        assert s.verify_chain().ok
        s.close()
    assert results[0] == results[1]
