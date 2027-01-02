"""A stalled trial says why a READY task is never leased (real-model run 14): the conductor's stall report dry-runs
T03 for every READY task, as it dry-runs T01 for PENDING and BLOCKED ones. Run 14 stalled with its first
IMPLEMENTATION task READY and the report gave no reason."""
from __future__ import annotations

from asmh.evals.conductor import Conductor
from tests.dev.test_integration_flow import SVC, Platform, store, to_implementation  # noqa: F401


def test_a_stall_report_names_the_failed_lease_checks_of_a_ready_task(store):  # noqa: F811
    p = Platform(store)
    _, impl = to_implementation(p)
    prj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"budget": {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}},
                      expected_version=prj.version, project_id=p.prj, actor=SVC, note="test: no project budget")
    p.tick()
    assert p.state("task", impl) == "READY"                           # T01 passed, the lease (T03) is refused
    c = Conductor(p.cp, p.prj, human=object(), wait=lambda s: None)
    (b,) = [x for x in c.blockers() if x.get("task") == impl]
    assert b["state"] == "READY" and any(f.startswith("budget_reserved") for f in b["failed"]), b


def test_a_budget_stop_reports_which_budget_the_suspended_task_ran_out_of(store, tmp_path):  # noqa: F811
    """Real-model run 15 ended BUDGET_EXHAUSTED with its IMPLEMENTATION task SUSPENDED and no word of which budget."""
    from tests.dev.test_budget_suspension_checkpoint import DIGEST, _running
    import pytest
    from asmh.core.api import BudgetExhausted
    p, impl, run, ws = _running(store, tmp_path)
    p.cp.run_checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=DIGEST,
                                                                 workspace=ws)
    with pytest.raises(BudgetExhausted):
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    c = Conductor(p.cp, p.prj, human=object(), wait=lambda s: None)
    (b,) = [x for x in c.blockers() if x.get("task") == impl]
    assert b["state"] == "SUSPENDED" and b["reason"] == "BUDGET_EXHAUSTED" and b["need"]["tokens"] == 10**6
    assert b["budget"]["tokens"] < 10**6 and b["run_account"]["spent"]["tokens"] == 90


def test_an_actor_that_raises_every_round_is_said_once_when_it_first_happens(store, caplog):  # noqa: F811
    """Review 4 R4B-7: a launcher that raises was repeated round after round and nobody watching the run was told. The report
    still holds every round's error; a different error is said again. Trusts the exception the actor raised, nothing else."""
    from types import SimpleNamespace
    from asmh.core.api import Conflict
    from asmh.evals.conductor import TrialRecord
    p = Platform(store)
    says = ["no script for it", "no script for it", "another reason"]

    def launch_all(pid):
        raise Conflict(says[rec.rounds - 1])
    c = Conductor(p.cp, p.prj, human=object(), wait=lambda s: None, launcher=SimpleNamespace(launch_all=launch_all))
    rec = TrialRecord(p.prj)
    with caplog.at_level("WARNING", logger="asmh.evals.conductor"):
        for rec.rounds in (1, 2, 3):
            c.round(rec)
    said = [r.getMessage() for r in caplog.records if "launcher" in r.getMessage()]
    assert len(said) == 2 and "no script for it" in said[0] and "another reason" in said[1], said
    assert [e["round"] for e in rec.errors if e["actor"] == "launcher"] == [1, 2, 3]
