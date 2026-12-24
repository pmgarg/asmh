"""Checkpoint 32 (phase 2 review R4B-4; S1.3.4, FR-POL-08): on a plane with B's policy engine the run admission
barrier is composed into the budget control (every real plane). BudgetExhausted is a PolicyDenied, and the barrier's
`except PolicyDenied` caught it first, so an exhausted run's task was never suspended, the owner was never told, and
after its lease ended the task was leased again with a whole new run budget. The exhausted branch now comes first."""
from __future__ import annotations

import pytest

from asmh.core.api import BudgetExhausted, Conflict, InMemoryStateStore
from asmh.sched.leases import lease_of
from asmh.sched.run_admission import RunAdmission
from tests.dev.test_integration_flow import (Clock, Platform, _policy_engine, _workspace, run_task,
                                             to_implementation)


def test_budget_exhaustion_suspends_the_run_on_a_plane_with_the_run_admission_barrier(base_registry, tmp_path):
    store = InMemoryStateStore()
    ws = _workspace(tmp_path)
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store), workspace_of=lambda run: ws)
    assert isinstance(p.cp.run_admission, RunAdmission) and p.cp.budget.admission is p.cp.run_admission
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    rid = p.cp.budget.reserve_or_suspend(run, {"tokens": 100, "cost_usd": 0.01}, purpose="model",
                                         idempotency_key="call-1")
    p.cp.budget.ledger.settle(rid, {"tokens": 90, "cost_usd": 0.009})
    p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "c" * 64)
    with pytest.raises(BudgetExhausted) as exc:
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    assert exc.value.extensions.get("suspended") is True, exc.value.extensions
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED" and lease_of(t.data).lease_id is None
    assert p.state("execution_run", run) == "SUSPENDED"
    with pytest.raises(Conflict):
        p.leases.lease_live(impl, tok)
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert len(esc) == 1 and esc[0].state == "REQUESTED"
    p.tick()
    assert p.state("task", impl) == "SUSPENDED"                     # never leased again with a fresh run budget
