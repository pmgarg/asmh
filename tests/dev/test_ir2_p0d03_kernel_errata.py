"""P0D-03 (CR-0099): in six guards the frozen reference kernel differs from the words of K2. The words decide and the product follows them.
This test names the six, so that nobody takes the kernel for the oracle there: it fails when the kernel changes, and when the product
does what the kernel does."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from asmh.gates.api import WaiverView, evaluate_gate
from asmh.sched.leases import EXPIRY_LIMIT, LeaseManager
from asmh.sched.scheduler import SchedulerGuards
from tests.dev.test_gate_evaluator import CAT, LATER, NOW, all_pass, ev, rec

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import kernel, predicates as P  # noqa: E402  (read-only executable specification)


def test_a_mandatory_item_that_cannot_be_verified_fails_the_gate(monkeypatch):
    """K2 G05: "a mandatory item FAIL or UNVERIFIABLE". The kernel gives neither G04 nor G05."""
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": [{"id": "m", "mandatory": True}]}, {"m": "UNVERIFIABLE"}))
    assert [bool(g(None, "gate", {}, None, {})[0]) for g in (P.gate_items_pass, P.gate_items_fail)] == [False, False]
    gate = "FUNCTIONALITY"
    items = all_pass(gate)
    assert evaluate_gate(CAT, rec(gate, items), NOW).state == "PASS"
    items[0] = ev(items[0].item, "UNVERIFIABLE", gate=gate)
    assert evaluate_gate(CAT, rec(gate, items), NOW).state == "FAIL"


def test_a_gate_that_misses_its_threshold_does_not_pass(monkeypatch):
    """K2 G04: "every mandatory item PASS and the weighted score of non-mandatory items >= threshold". The kernel knows no threshold: the gate
    passes there."""
    items = [{"id": "REQ-1", "mandatory": True}, {"id": "REQ-2", "mandatory": True}, {"id": "REQ-3", "mandatory": False}]
    found = {"REQ-1": "PASS", "REQ-2": "PASS", "REQ-3": "FAIL"}
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": items}, found))
    assert [bool(g(None, "gate", {}, None, {})[0]) for g in (P.gate_items_pass, P.gate_items_fail)] == [True, False]
    assert [(i.id, i.mandatory) for i in CAT.items_of("REQUIREMENTS")] == [(i["id"], i["mandatory"]) for i in items]
    assert evaluate_gate(CAT, rec("REQUIREMENTS", [ev(i, o) for i, o in found.items()]), NOW).state == "FAIL"


@pytest.mark.parametrize("second,waived", [("PASS", True), ("UNVERIFIABLE", False), ("FAIL", False)])
def test_a_waiver_for_one_item_carries_no_unverifiable_one_through(monkeypatch, second, waived):
    """K2 G06: "every failing item is waivable and covered by an ACTIVE waiver". The kernel counts FAIL only."""
    gate, (a, b) = next((g, w[:2]) for g in CAT.gates if len(w := [i.id for i in CAT.items_of(g) if i.waivable]) > 1)
    found = {**{i.id: "PASS" for i in CAT.items_of(gate)}, a: "FAIL", b: second}
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": [{"id": i} for i in found]}, found))
    k = NS(db={"waiver": {"w": {"state": "ACTIVE", "gate": gate, "items": [a]}}})
    assert bool(P.waivers_cover_failures(k, "gate", {"gate": gate}, None, {})[0]) == (second != "FAIL")
    w = WaiverView("apr_01J00000000000000000000009", gate, (a,), "ACTIVE", LATER, True)
    got = evaluate_gate(CAT, rec(gate, [ev(i, o, gate=gate) for i, o in found.items()], waivers=(w,)), NOW).state
    assert got == ("WAIVED" if waived else "FAIL")


def test_the_kernel_checks_an_experiment_budget_and_reserves_none():
    """FR-RS-08: "a separate experiment budget". Two tasks that may spend 18 are leased on 10. (Phase 1 leases no experiment; phase 2
    reserves the grant in the transaction of the lease.)"""
    k = NS(budget=10.0, clock=0, LEASE_TTL=60, obligation_set=lambda e: {"expected": []})
    for _ in range(2):
        task = {"budget": 1.0, "experiment_budget": 8.0}
        assert P.budget_reserved(k, "task", task, None, {})[0]
        kernel.Kernel.eff_lease_grant(k, "task", task, None, {})
    assert k.budget == 8.0


@pytest.mark.parametrize("expiries,restarts", [(0, True), (EXPIRY_LIMIT - 1, True), (EXPIRY_LIMIT, False)])
def test_a_lost_lease_is_counted_on_its_own(expiries, restarts):
    """K2 T05/T08: "lease-expiry count <= infra limit". The kernel refuses the first lost lease on the last attempt."""
    assert not P.lease_expiry_within_limit(None, "task", {"lease_expiries": expiries, "attempts": P.MAX_ATTEMPTS}, None, {})[0]
    task = NS(entity_id="t", state="RUNNING", data={"attempts": P.MAX_ATTEMPTS, "lease_expiries": expiries})
    said = LeaseManager._within_limit(NS(_task_of=lambda ctx: task, expiry_limit=EXPIRY_LIMIT), NS())
    assert (said is True) == restarts


def test_a_folder_inside_a_held_one_is_not_free():
    """FR-TG-03: one builder on a working tree. The kernel compares write scopes as exact strings."""
    held = {"id": "a", "state": "RUNNING", "write_scope": ["src"]}
    assert P.write_lease_free(NS(db={"task": {"a": held}}), "task", {"id": "b", "write_scope": ["src/a"]}, None, {})[0]
    builder = {"role": "builder", "workspace": "rw", "project_id": "p"}
    a = NS(entity_id="a", state="RUNNING", data={**builder, "write_scope": ["src"]})
    b = NS(entity_id="b", state="READY", data={**builder, "write_scope": ["src/a"]})
    ctx = NS(entity=b, view=NS(projections=lambda kind: [a, b]))
    ok, why = SchedulerGuards.write_lease_free(NS(_data=lambda ctx: ctx.entity.data), ctx)
    assert not ok and "held by a" in why
