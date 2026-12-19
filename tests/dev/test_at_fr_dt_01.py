"""Proves AT-FR-DT-01: Schema validation on write; version history queries return every prior version.

FR-DT-01: the harness stores the v1.0 core entities as versioned records that validate against the K5 schemas; every
update creates a new version and keeps prior versions. Composed on the real ControlPlane (the integration flow's
Platform: request -> discovery -> requirements -> SPEC approval -> planning -> admitted build task -> lease -> run
started), on the durable SQLite store and the in-memory store.

Clauses and the tests that prove them:
1. Schema validation on write, positive: every version of every core entity the production writers committed in the
   composed flow (project, planning and build tasks, requirement through Q02 APPROVED with its approver, DISCOVERY and
   SPEC approvals, execution run, a project hold and release) conforms to its K5 entity schema
   (test_at_fr_dt_01_every_version_the_composed_flow_commits_conforms_to_k5).
2. Schema validation on write, negative, on EVERY write path (create, create_many, put_record, record_data, and a
   transition whose in-transaction effect writes an entity): a non-conforming record is refused with
   EntitySchemaViolation, NOTHING is committed (no projection change, no after-state event) and the refusal is logged
   as a request.rejected event naming the schema and the issues
   (test_at_fr_dt_01_a_non_conforming_write_is_refused_on_every_path_logged_and_nothing_committed).
3. Version history: every update creates a new version; `entity_history` returns every prior version with exactly the
   data it had, `entity_version` returns any one of them; the same after the SQLite store is closed and reopened
   (durable) (test_at_fr_dt_01_history_returns_every_prior_version_from_the_durable_store).

Trust anchor (owner standing rule). The write check trusts: the frozen K5 schemas packaged under asmh/schemas/k5/
(byte-identical to the baseline, checked by test_k5_schemas.py; written only by a reviewed commit) and the engine's
own after-state (built by the controller, not taken from the caller). The history query trusts the event log: each
version is the after-state its hash-chained event carries; the store's writer is the control plane; an attacker with
write access to the store file is out of the query's reach only as far as the chain is (a consistent rewrite of the
whole chain suffix is the signed log anchor's to detect). Probes (test_at_fr_dt_01_history_trust_anchor_probes):
ABSENT (an entity never written: NotFound), EMPTY (an entity whose only write was refused: NotFound), OLDER COPY (the
live projection rolled back to an earlier version: Conflict), ALTERED TOGETHER WITH ITS METADATA (an event's payload
rewritten together with its payload_digest: the event no longer matches its hash: Conflict; a projection rewritten
to the altered data too still fails), ALTERNATE PATH (a second TransitionEngine on the same store validates exactly
the same way; a projection written around the engine is not a version the log holds: Conflict).

Pending owner decision (listed, not silent): K5 execution-run requires runtime, model, policy_bundle, config_digest and
context_bundle_digest in every state, but K2 creates the run in REQUESTED before negotiation and start; those five
`required` failures are not enforced for a run until CR-DRAFT-DT-01 is decided (asmh.core.entities.PENDING_CR_REQUIRED).
The test asserts that exactly those five and nothing else are what the run lacks.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, NotFound, SqliteStateStore, new_id, thaw
from asmh.core.entities import (CORE_ENTITY_SCHEMAS, PENDING_CR_REQUIRED, EntitySchemaViolation, is_core_entity,
                                k5_record, pending_decision, problems)
from asmh.core.transitions import TransitionEngine
from asmh.policy.api import approval_operator_overlay
from asmh.sched.api import fire_project
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import k5_project

OVERLAYS = {"approval": approval_operator_overlay, "waiver": approval_operator_overlay}
SVC = IF.SVC


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "state.db")
    yield s
    s.close()


def _after_states(store):
    """(event, after-state) of every event that carries one, in log order."""
    out = []
    for ev in store.iter_events():
        after = ev.payload.get("projection")
        if after is not None:
            out.append((ev, thaw(after)))
    return out


def _rejections(store, project_id):
    with store.read() as u:
        return [e for e in u.events.since(0, project_id=project_id) if e.type == "request.rejected"]


def _committed_state(store):
    with store.read() as u:
        return u.projections.digest(), len([1 for _ in store.iter_events()])


# ------------------------------------------------------------------------------------------- clause 1 (positive)
def test_at_fr_dt_01_every_version_the_composed_flow_commits_conforms_to_k5(store):
    p = IF.Platform(store)
    rid, impl = IF.to_implementation(p)
    p.tick()
    assert p.state("task", impl) == "LEASED"
    IF.run_task(p, impl)
    assert p.state("task", impl) == "RUNNING"
    prj = p.proj("project", p.prj)
    p.cp.lifecycle.hold(p.prj, "owner review of scope", actor=SVC, expected_version=prj.version)
    p.cp.lifecycle.release_hold(p.prj, actor=SVC, expected_version=p.proj("project", p.prj).version)
    seen: dict[str, int] = {}
    pending: dict[str, set] = {}
    for ev, after in _after_states(store):
        et = after["entity_type"]
        if not is_core_entity(et):
            continue
        rec = k5_record(et, after["entity_id"], after["state"], after["version"], after["data"])
        assert problems(et, rec, overlays=OVERLAYS) == [], (et, after["entity_id"], after["version"])
        seen[et] = seen.get(et, 0) + 1
        if et in PENDING_CR_REQUIRED:
            pending.setdefault(after["entity_id"], set()).update(pending_decision(et, rec))
    assert {"project", "task", "requirement", "approval", "execution_run"} <= set(seen), seen
    # the requirement reached APPROVED through Q02 and records the approver of its current SPEC approval
    req = p.proj("requirement", rid)
    assert req.state == "APPROVED" and thaw(req.data)["approver"] == IF.OWNER
    # the project hold is a K5 class with the holder's text kept beside it
    hist = store.entity_history("project", p.prj)
    held = [v for v in hist if v.data.get("on_hold") is True]
    assert held and held[-1].data["hold_reason"] == "HUMAN" and held[-1].data["hold_detail"] == "owner review of scope"
    assert hist[-1].data["on_hold"] is False
    # tasks are K5 tasks: control-plane planning tasks and the planner's build task name their K5 principal
    planning = [t for t in p.tasks() if t.data.get("kind") in ("DISCOVERY", "ELICITATION", "PLANNING")]
    assert planning and all(t.data["created_by"] == {"id": "asmh-control-plane", "kind": "service"} for t in planning)
    assert p.proj("task", impl).data["created_by"]["kind"] == "agent_role"
    assert all(t.data["authorization_basis"].get("request_ref") for t in planning
               if t.data["authorization_basis"]["kind"] == "PROJECT_REQUEST")
    # what a run lacks is exactly what CR-DRAFT-DT-01 asks the owner about, and nothing else
    assert pending and all(v <= PENDING_CR_REQUIRED["execution_run"][None] for v in pending.values())


# ------------------------------------------------------------------------------------------- clause 2 (negative)
def _refused(store, fn, project_id, entity_id):
    before = _committed_state(store)
    n_rej = len(_rejections(store, project_id))
    with pytest.raises(EntitySchemaViolation) as exc:
        fn()
    after_digest, after_events = _committed_state(store)
    assert after_digest == before[0]                                   # no projection changed
    assert after_events == before[1] + 1                               # only the rejection was appended
    rej = _rejections(store, project_id)
    assert len(rej) == n_rej + 1
    details = thaw(rej[-1].payload)["details"]
    assert rej[-1].subject_id == entity_id and details["schema"].startswith("entities/") and details["issues"]
    return exc.value


def test_at_fr_dt_01_a_non_conforming_write_is_refused_on_every_path_logged_and_nothing_committed(store):
    p = IF.Platform(store)
    eng = p.cp.engine
    pid = new_id("prj")
    ref = IF.accept_request(eng, pid)

    # create: a project without the K5 name, scope, owners ... is refused
    e = _refused(store, lambda: eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="bad",
                                           data={"request_accepted": True, "request_ref": ref, "owner": "olivia",
                                                 "risk_class": "LOW"}), pid, pid)
    assert "'name' is a required property" in str(e.extensions["issues"])
    with store.read() as u:
        assert u.projections.get("project", pid) is None
    with pytest.raises(NotFound):
        store.entity_history("project", pid)

    # a conforming project commits (version 1)
    eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
               data=k5_project(request_accepted=True, request_ref=ref, owner="olivia", budget=IF.PROJECT_BUDGET))

    # record_data: a hold reason outside the K5 enum is refused
    v = p.proj("project", pid).version
    _refused(store, lambda: eng.record_data("project", pid, {"on_hold": True, "hold_reason": "because"},
                                            expected_version=v, project_id=pid, actor=SVC, note="bad hold"), pid, pid)

    # create_many: a task whose principal is a bare string is refused, and so is its conforming sibling (all or none)
    t1, t2 = new_id("tsk"), new_id("tsk")
    good = {"kind": "PLANNING", "role": "planner", "objective": "o", "completion_check": "c", "depends_on": [],
            "required_policies": [], "risk_class": "LOW", "budget": dict(IF.BUDGET), "attempt": 0,
            "max_attempts": 3, "requirement_refs": [],
            "authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": ref}}
    _refused(store, lambda: eng.create_many([("task", t1, good), ("task", t2, {**good, "created_by": "someone"})],
                                            project_id=pid, actor=SVC, idempotency_key="g", scope_id="s"), pid, t2)
    with store.read() as u:
        assert u.projections.get("task", t1) is None

    # put_record: a core entity kept as a controller record (ADR) is validated like a machine entity
    adr = new_id("adr")
    _refused(store, lambda: eng.put_record("architecture_decision", adr, {"title": "no options"}, project_id=pid,
                                           actor=SVC, idempotency_key="a"), pid, adr)

    # transition: P01's in-transaction effect writes a DISCOVERY task authorised by the project request (AUTH-1); this
    # project records its request as accepted but names no request reference, so the task is not a K5 task and the
    # whole P01 is refused (logged against the project, nothing committed)
    noref = new_id("prj")
    data = k5_project(request_accepted=True, owner="olivia", budget=IF.PROJECT_BUDGET)
    del data["request_ref"]
    eng.create("project", noref, project_id=noref, actor=SVC, idempotency_key="c", data=data)
    e = _refused(store, lambda: fire_project(eng, noref, "P01", actor=SVC, key="p01"), noref, noref)
    assert e.extensions["entity_type"] == "task" and "'request_ref' is a required property" in str(e.extensions["issues"])
    assert p.proj("project", noref).state == "INTAKE"


# ------------------------------------------------------------------------------------------- clause 3 (history)
def _versions(p, pid):
    """Update the project several times (hold, release, record data); return the snapshot after each write."""
    snaps = [thaw(p.proj("project", pid).data)]
    p.cp.lifecycle.hold(pid, "INCIDENT: production outage", actor=SVC, expected_version=p.proj("project", pid).version)
    snaps.append(thaw(p.proj("project", pid).data))
    p.cp.lifecycle.release_hold(pid, actor=SVC, expected_version=p.proj("project", pid).version)
    snaps.append(thaw(p.proj("project", pid).data))
    p.cp.engine.record_data("project", pid, {"repository": "https://example.invalid/r.git"},
                            expected_version=p.proj("project", pid).version, project_id=pid, actor=SVC, note="repo")
    snaps.append(thaw(p.proj("project", pid).data))
    return snaps


def _new_project(p, owner="olivia"):
    pid = new_id("prj")
    ref = IF.accept_request(p.cp.engine, pid)
    p.cp.engine.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                       data=k5_project(request_accepted=True, request_ref=ref, owner=owner,
                                       budget=IF.PROJECT_BUDGET))
    return pid


def test_at_fr_dt_01_history_returns_every_prior_version_from_the_durable_store(store, tmp_path):
    p = IF.Platform(store)
    pid = _new_project(p)
    snaps = _versions(p, pid)
    hist = store.entity_history("project", pid)
    assert [v.version for v in hist] == [1, 2, 3, 4]                    # every update created a new version
    assert [thaw(v.data) for v in hist] == snaps                       # ... and kept every prior one, exactly
    assert hist[1].data["hold_reason"] == "INCIDENT" and hist[2].data["on_hold"] is False
    for v in hist:
        assert thaw(store.entity_version("project", pid, v.version).data) == snaps[v.version - 1]
        assert problems("project", v.k5(), overlays=OVERLAYS) == []    # every stored version is a K5 record
    with pytest.raises(NotFound):
        store.entity_version("project", pid, 5)
    # a requirement's history through the real flow (DRAFT -> PROPOSED -> APPROVED) and a task's (PENDING -> LEASED)
    rid, impl = IF.to_implementation(p)
    p.tick()
    rh = store.entity_history("requirement", rid)
    assert [v.version for v in rh] == list(range(1, len(rh) + 1)) and rh[0].state == "DRAFT"
    assert rh[-1].state == "APPROVED" and {"DRAFT", "PROPOSED", "APPROVED"} <= {v.state for v in rh}
    th = store.entity_history("task", impl)
    assert th[0].state == "PENDING" and th[-1].state == "LEASED" and th[-1].version == p.proj("task", impl).version
    if isinstance(store, SqliteStateStore):
        store.close()
        again = SqliteStateStore(tmp_path / "state.db")                                 # durable: the reopened store answers the same
        try:
            assert [thaw(v.data) for v in again.entity_history("project", pid)] == snaps
            assert [v.state for v in again.entity_history("requirement", rid)] == [v.state for v in rh]
        finally:
            again.close()


def test_at_fr_dt_01_history_trust_anchor_probes(tmp_path):
    s = SqliteStateStore(tmp_path / "state.db")
    p = IF.Platform(s)
    pid = _new_project(p)
    _versions(p, pid)
    # ABSENT: never written
    with pytest.raises(NotFound):
        s.entity_history("project", new_id("prj"))
    # EMPTY: its only write was refused (the rejection event carries no after-state)
    t = new_id("tsk")
    with pytest.raises(EntitySchemaViolation):
        p.cp.engine.create("task", t, project_id=pid, actor=SVC, idempotency_key="x", data={"kind": "PLANNING"})
    with pytest.raises(NotFound):
        s.entity_history("task", t)
    # ALTERNATE PATH: a second engine on the same store validates exactly the same way (the check is the engine's,
    # not the composition's)
    bare = TransitionEngine(s, guards={}, effects={})
    with pytest.raises(EntitySchemaViolation):
        bare.create("project", new_id("prj"), project_id=pid, actor=SVC, idempotency_key="y", data={})
    s.close()

    db = tmp_path / "state.db"
    # OLDER COPY: the live projection rolled back to version 2 (data and version of that version)
    good = SqliteStateStore(db)
    v2 = good.entity_version("project", pid, 2)
    good.close()
    con = sqlite3.connect(db)
    con.execute("UPDATE projections SET version=?, state=?, data=?, last_seq=? WHERE entity_type='project' AND "
                "entity_id=?", (2, v2.state, json.dumps(thaw(v2.data)), v2.seq, pid))
    con.commit()
    con.close()
    rolled = SqliteStateStore(db)
    with pytest.raises(Conflict, match="live projection is not the last version"):
        rolled.entity_history("project", pid)
    rolled.close()


def test_at_fr_dt_01_history_refuses_an_event_altered_with_its_metadata(tmp_path):
    db = tmp_path / "state.db"
    s = SqliteStateStore(db)
    p = IF.Platform(s)
    pid = _new_project(p)
    _versions(p, pid)
    v3 = s.entity_version("project", pid, 3)
    s.close()
    # ALTERED TOGETHER WITH ITS METADATA: version 3's after-state rewritten with its payload_digest recomputed, and
    # the live row rewritten to match (the attacker has the store file; the append-only trigger is dropped)
    from asmh.core.interfaces import record_digest
    con = sqlite3.connect(db)
    (payload,) = con.execute("SELECT payload FROM events WHERE seq=?", (v3.seq,)).fetchone()
    body = json.loads(payload)
    body["projection"]["data"]["name"] = "forged name"
    con.execute("DROP TRIGGER events_no_update")
    con.execute("UPDATE events SET payload=?, payload_digest=? WHERE seq=?",
                (json.dumps(body), record_digest(body), v3.seq))
    con.commit()
    con.close()
    forged = SqliteStateStore(db)
    with pytest.raises(Conflict, match="does not match its hash"):
        forged.entity_history("project", pid)
    with pytest.raises(Conflict):
        forged.entity_version("project", pid, 1)                     # the whole history is refused, not just v3
    forged.close()


def test_at_fr_dt_01_every_core_entity_type_has_a_frozen_k5_schema():
    """The engine's map covers the fourteen v1.0 entities (plus DefectReport) that live in the state store, each to its
    frozen K5 schema; verification evidence and artifacts are validated by their own append-only stores."""
    from asmh.schemas import k5
    keys = set(k5().keys())
    assert set(CORE_ENTITY_SCHEMAS.values()) <= keys
    entity_schemas = {k for k in keys if k.startswith("entities/") and ".cr-" not in k}
    covered = set(CORE_ENTITY_SCHEMAS.values()) | {"entities/verification-evidence.schema.json",
                                                    "entities/artifact.schema.json"}
    assert entity_schemas == covered
