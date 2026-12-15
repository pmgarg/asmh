"""A budget refusal suspends the task on a checkpoint the control plane takes itself (S1.3.4, S1.3.1; LLD C03.5:
BUDGET_EXHAUSTED -> SUSPENDED + owner escalation). Real-model run 9: a DESIGN run refused at its run-token cap had
no checkpoint, T07 was refused, and the task stayed RUNNING with nothing able to move it. Like the requirements
consultation, the budget suspension now checkpoints the run through the plane's run-checkpoint port first; when
nothing can be checkpointed it is still refused and the call stays refused (nothing is spent past the limit)."""
from __future__ import annotations

import pytest

from asmh.core.api import BudgetExhausted, Conflict
from tests.dev.test_integration_flow import (Platform, _workspace, lease_of, run_task, store,  # noqa: F401
                                             to_implementation)

DIGEST = "sha256:" + "c" * 64


def _running(store, tmp_path):  # noqa: F811
    ws = _workspace(tmp_path)
    p = Platform(store, workspace_of=lambda run: ws)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    rid = p.cp.budget.reserve_or_suspend(run, {"tokens": 100, "cost_usd": 0.01}, purpose="model",
                                         idempotency_key="call-1")
    p.cp.budget.ledger.settle(rid, {"tokens": 90, "cost_usd": 0.009})
    return p, impl, run, ws


def test_a_budget_refusal_checkpoints_the_run_then_suspends_and_escalates(store, tmp_path):  # noqa: F811
    p, impl, run, ws = _running(store, tmp_path)
    taken = []

    def port(run_id):
        taken.append(run_id)
        return p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=DIGEST, workspace=ws)
    p.cp.run_checkpoint = port
    with pytest.raises(BudgetExhausted) as exc:                       # the call itself is always refused
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    assert exc.value.extensions["suspended"] is True and taken == [run]
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED" and lease_of(t.data).lease_id is None
    assert p.state("execution_run", run) == "SUSPENDED"
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert len(esc) == 1 and esc[0].state == "REQUESTED"


def test_the_consultations_checkpoint_port_serves_the_budget_suspension_too(store, tmp_path):  # noqa: F811
    p, impl, run, ws = _running(store, tmp_path)
    p.cp.requirements.checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=DIGEST,
                                                                         workspace=ws)
    with pytest.raises(BudgetExhausted) as exc:
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    assert exc.value.extensions["suspended"] is True and p.state("task", impl) == "SUSPENDED"


@pytest.mark.parametrize("compose", ["none", "refusing"])
def test_without_a_checkpoint_the_suspension_is_refused_and_the_call_stays_refused(store, tmp_path, compose):  # noqa: F811
    p, impl, run, _ = _running(store, tmp_path)
    if compose == "refusing":
        def port(run_id):
            raise Conflict(f"run {run_id}: no checkpointable work tree")
        p.cp.run_checkpoint = port
    for i in (2, 3):
        with pytest.raises(BudgetExhausted) as exc:
            p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key=f"call-{i}")
        assert exc.value.extensions["suspended"] is False
        assert "checkpoint_current" in " ".join(exc.value.extensions["suspension_failed"])
    assert p.state("task", impl) == "RUNNING" and p.state("execution_run", run) == "RUNNING"
