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
