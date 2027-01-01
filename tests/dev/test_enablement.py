"""Owner review 2026-12-12 item 5 (R31): release, deploy and operations paths fail closed at RUNTIME, in the engine
every path writes through, not only by directory rules in CI."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from asmh.core.api import (DISABLED, RELEASE_INTENTS, RUNTIME_PHASE, Command, InMemoryStateStore, OutboxDispatcher,
                           PolicyDenied, TransitionEngine, new_id, refusal, submit_intent)
from asmh.core.store import OUTBOX_PARKED
from tests.dev.k5_fixtures import k5_entity, k5_task

ROOT = Path(__file__).resolve().parents[2]
SVC = {"id": "asmh-integration-controller", "kind": "service"}


def engine(phase=RUNTIME_PHASE):
    return TransitionEngine(InMemoryStateStore(), guards={}, effects={}, enabled_phase=phase)


def test_runtime_phase_is_two_and_every_capability_is_later():
    assert RUNTIME_PHASE == 2
    assert all(phase > RUNTIME_PHASE for phase, _ in DISABLED.values())
    kinds = set(__import__("yaml").safe_load((ROOT / "asmh/core/contracts/state-machines.yaml").read_text())
                ["side_effect_intent"]["kinds"])
    assert set(RELEASE_INTENTS) | {"MERGE", "TICKET", "MESSAGE"} == kinds


@pytest.mark.parametrize("kind", RELEASE_INTENTS)
def test_release_side_effects_are_refused_and_nothing_is_recorded(kind):
    eng, prj = engine(), new_id("prj")
    with pytest.raises(PolicyDenied, match="phase 4"):
        submit_intent(eng, kind, "prod", {"release": "r"}, project_id=prj, actor=SVC, origin="test",
                      idempotency_key="k")
    with eng.store.read() as u:
        assert u.projections.list("side_effect_intent") == [] and u.outbox.due(10**12) == []


def test_merge_and_tickets_stay_enabled():
    eng, prj = engine(), new_id("prj")
    submit_intent(eng, "MERGE", "main", {"candidate": "c"}, project_id=prj, actor=SVC, origin="test",
                  idempotency_key="k")
    submit_intent(eng, "TICKET", "tracker", {"t": 1}, project_id=prj, actor=SVC, origin="test", idempotency_key="k2")


def test_release_entities_cannot_exist_so_no_release_transition_can_fire():
    eng, prj = engine(), new_id("prj")
    with pytest.raises(PolicyDenied):
        eng.create("release", new_id("rel"), project_id=prj, actor=SVC, idempotency_key="k", data={})
    with pytest.raises(PolicyDenied):
        eng.create_many([("task", new_id("tsk"), k5_task()), ("release", new_id("rel"), {})], project_id=prj, actor=SVC,
                        idempotency_key="k", scope_id="s")
    with eng.store.read() as u:
        assert u.projections.list("task") == []                   # all or none


def test_later_phase_engine_allows_them_only_when_built_for_contract_tests():
    assert refusal("release", "DRAFT", {}, None, 4) is None
    assert refusal("task", "LEASED", {"kind": "OPERATIONS"}, "READY", 5)
    assert refusal("task", "LEASED", {"kind": "OPERATIONS"}, "READY", 6) is None
    assert refusal("project", "OPERATIONS", {}, "OPERATIONS", 6) is None
    assert refusal("task", "LEASED", {"kind": "IMPLEMENTATION"}, "READY", 1) is None


def test_no_product_module_raises_the_enabled_phase():
    offenders = []
    for f in (ROOT / "asmh").rglob("*.py"):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "enabled_phase" and not (
                    isinstance(node.value, ast.Name) and node.value.id in ("RUNTIME_PHASE", "enabled_phase")):
                offenders.append(f"{f.relative_to(ROOT)}:{node.lineno}")
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "RUNTIME_PHASE"
                                                    for t in node.targets) and f.name != "enablement.py":
                offenders.append(f"{f.relative_to(ROOT)}:{node.lineno}")
    assert offenders == []


# ------------------------------------------------------------------- mid-phase review A07: same-state writes, dispatch

@pytest.mark.parametrize("state", ["LEASED", "RUNNING", "VERIFYING", "SUSPENDED"])
def test_a_leased_task_cannot_be_turned_into_operations_by_a_same_state_update(state):
    eng, prj, t = engine(), new_id("prj"), new_id("tsk")
    eng.create("task", t, project_id=prj, actor=SVC, idempotency_key="k", data=k5_task(**{"kind": "IMPLEMENTATION"}))
    with eng.store.transaction() as u:                       # fixture: the task already holds a lease
        cur = u.projections.get("task", t)
        eng._write_entity(u, Command("task", t, "", 1, SVC, "", prj), "task", t, state, k5_entity("task", dict(cur.data), state), 1,
                          causation_id=None, note="fixture")
    with pytest.raises(PolicyDenied, match="phase 6"):
        eng.record_data("task", t, {"kind": "OPERATIONS"}, expected_version=2, project_id=prj, actor=SVC,
                        note="kind change")
    with eng.store.read() as u:
        assert u.projections.get("task", t).data["kind"] == "IMPLEMENTATION"


def test_a_project_already_in_a_later_phase_state_refuses_every_write():
    assert refusal("project", "OPERATIONS", {}, "OPERATIONS", 1) and refusal("project", "RELEASE", {}, "RELEASE", 1)


def test_dispatch_rechecks_the_subject_and_never_performs_a_refused_effect():
    """An outbox effect recorded while its subject was allowed is not performed once the subject is refused."""
    eng, prj, t = engine(), new_id("prj"), new_id("tsk")
    eng.create("task", t, project_id=prj, actor=SVC, idempotency_key="k", data=k5_task(**{"kind": "IMPLEMENTATION"}))
    with eng.store.transaction() as u:
        ev = u.events.since(0)[-1]
        u.outbox.add(ev.id, "verification.enqueue", {"machine": "task", "entity_id": t})
        cur = u.projections.get("task", t)
        u.projections.put(type(cur)(**{**cur.__dict__, "state": "RUNNING",
                                       "data": {**dict(cur.data), "kind": "OPERATIONS"}}))   # corrupted / bypassed
    performed = []
    d = OutboxDispatcher(eng.store, clock=lambda: 10**10, base_delay=0, max_delay=0)
    owner = d.k2.effect_registry["verification.enqueue"]["owner"]
    d.register("verification.enqueue", owner, performed.append)
    for _ in range(12):
        d.dispatch_once()
    with eng.store.read() as u:
        (item,) = u.outbox.items()
    assert performed == [] and item.state == OUTBOX_PARKED and "PolicyDenied" in (item.last_error or "")
