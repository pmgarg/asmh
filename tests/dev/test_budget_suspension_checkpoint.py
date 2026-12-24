"""A budget refusal suspends the task on a checkpoint the control plane takes itself (S1.3.4, S1.3.1; LLD C03.5:
BUDGET_EXHAUSTED -> SUSPENDED + owner escalation). Real-model run 9: a DESIGN run refused at its run-token cap had
no checkpoint, T07 was refused, and the task stayed RUNNING with nothing able to move it. Like the requirements
consultation, the budget suspension now checkpoints the run through the plane's run-checkpoint port first; when
nothing can be checkpointed it is still refused and the call stays refused (nothing is spent past the limit)."""
from __future__ import annotations

import pytest

from asmh.core.api import BudgetExhausted, Conflict
from asmh.sched.api import LEASE_TTL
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
    asked = [w.data for w in p.listing("record:persistent_wait") if impl in str(w.data)]                       # the owner is told, once
    assert len(asked) == 1 and asked[0]["status"] == "ESCALATED" and "could not be suspended" in str(asked[0]["escalation"]), asked


def test_a_run_that_cannot_be_suspended_is_reaped_by_the_projects_maintenance_when_its_lease_runs_out(store, tmp_path):  # noqa: F811
    """LLD C03.3: the lease reaper is a periodic job of the project (not only startup recovery), so a run whose
    budget suspension was refused, or that ended with a result the plane refused, leaves RUNNING by R14 + T08 once
    its lease runs out instead of stalling the project (real-model run 9 stayed RUNNING until its wall limit)."""
    p, impl, run, _ = _running(store, tmp_path)
    with pytest.raises(BudgetExhausted):
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    jobs = p.cp.maintenance(p.prj)
    assert "lease_reap" in jobs.jobs
    jobs.run_due()
    assert p.state("task", impl) == "RUNNING"                         # the lease is still live: nothing reaped
    p.clock.advance(seconds=LEASE_TTL + 1)
    jobs.run_due()
    assert p.state("execution_run", run) == "EXPIRED" and p.state("task", impl) != "RUNNING"


def test_a_read_only_run_is_suspended_on_a_bundle_only_checkpoint(store, tmp_path):  # noqa: F811
    """C-SW-03: a run whose workspace is read-only changes no tree; its checkpoint is the context bundle alone, which
    satisfies checkpoint_current, so its budget refusal suspends it too. Nothing restores from it."""
    p, impl, run, _ = _running(store, tmp_path)
    p.cp.run_checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=DIGEST,
                                                                 bundle_only=True)
    with pytest.raises(BudgetExhausted) as exc:
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    assert exc.value.extensions["suspended"] is True and p.state("task", impl) == "SUSPENDED"
    (cp,) = [c for c in p.listing("record:checkpoint") if c.data.get("run_id") == run]
    assert cp.data["bundle_only"] is True and cp.data["workspace_commit"] is None
    with pytest.raises(Conflict):
        p.cp.checkpoints.restore(cp.data, tmp_path / "restore")


def test_a_bundle_only_checkpoint_never_carries_a_tree(store, tmp_path):  # noqa: F811
    from asmh.core.api import ValidationError
    p, impl, run, ws = _running(store, tmp_path)
    with pytest.raises(ValidationError):
        p.cp.checkpoints.write(run_id=run, context_bundle_digest=DIGEST, bundle_only=True, workspace=ws)
    with pytest.raises(ValidationError):
        p.cp.checkpoints.write(task_id=impl, context_bundle_digest=DIGEST, bundle_only=True)


def test_a_budget_suspension_is_not_resumed_until_the_refused_call_would_fit(store, tmp_path):  # noqa: F811
    """Real-model run 13: the resume guard (T11) asked only for the first-call floor (cost 0), while the gateway
    reserved a full call's maximum. The task resumed at once, the new run was refused again and escalated again:
    101 runs and 105 owner escalations in one trial. T07 now records the refused reservation and T11 waits until the
    accounts could take it again; one refusal is one suspension and one escalation, however often triggers run."""
    p, impl, run, ws = _running(store, tmp_path)
    p.cp.run_checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=DIGEST,
                                                                 workspace=ws)
    budget = p.proj("task", impl).data["budget"]
    need = {"tokens": budget["tokens"] * 2}                           # more than the task could ever reserve
    with pytest.raises(BudgetExhausted):
        p.cp.budget.reserve_or_suspend(run, need, purpose="model", idempotency_key="call-2")
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED" and t.data["suspension_need"]["tokens"] == need["tokens"]
    for _ in range(5):
        fired = [t for _, _, t in p.cp.triggers.advance(p.prj)]
        assert "T11" not in fired
        p.tick()
    assert p.state("task", impl) == "SUSPENDED"
    assert len([a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]) == 1
    assert len([r for r in p.listing("execution_run") if r.data.get("task_id") == impl]) == 1
