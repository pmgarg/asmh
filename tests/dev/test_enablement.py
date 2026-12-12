"""Owner review 2026-12-12 item 5 (R31): release, deploy and operations paths fail closed at RUNTIME, in the engine
every path writes through, not only by directory rules in CI."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from asmh.core.api import (DISABLED, RELEASE_INTENTS, RUNTIME_PHASE, InMemoryStateStore, PolicyDenied, TransitionEngine,
                           new_id, refusal, submit_intent)

ROOT = Path(__file__).resolve().parents[2]
SVC = {"id": "asmh-integration-controller", "kind": "service"}


def engine(phase=RUNTIME_PHASE):
    return TransitionEngine(InMemoryStateStore(), guards={}, effects={}, enabled_phase=phase)


def test_runtime_phase_is_one_and_every_capability_is_later():
    assert RUNTIME_PHASE == 1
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
        eng.create_many([("task", new_id("tsk"), {}), ("release", new_id("rel"), {})], project_id=prj, actor=SVC,
                        idempotency_key="k", scope_id="s")
    with eng.store.read() as u:
        assert u.projections.list("task") == []                   # all or none


def test_later_phase_engine_allows_them_only_when_built_for_contract_tests():
    assert refusal("release", "DRAFT", {}, None, 4) is None
    assert refusal("task", "LEASED", {"kind": "OPERATIONS"}, "READY", 5)
    assert refusal("task", "LEASED", {"kind": "OPERATIONS"}, "READY", 6) is None
    assert refusal("project", "OPERATIONS", {}, "OPERATIONS", 1) is None          # no state change: not refused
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
