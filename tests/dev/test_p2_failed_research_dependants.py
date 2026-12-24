"""Owner decision 11 (2026-12-24; FR-RS-11, S2.6.2; K2 T01/T03 `deps_succeeded`) on the composed phase 2 plane: a task that depends
on a FAILED_TERMINAL research task stays BLOCKED, also after the owner's risk acceptance; only a new plan without the dependency
releases the work."""
from __future__ import annotations

from asmh.sched.api import PlannerAdmission
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import PG_DOC
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import CONTRADICTING, failed, plane  # noqa: F401


def test_a_dependant_of_failed_research_stays_blocked_after_the_risk_acceptance_until_it_is_replanned(plane):  # noqa: F811
    f = plane()
    res, build = f.brownfield()
    f.step()
    run, tok = f.start(res)
    f.research.fetch(run, tok, PG_DOC)                                   # it left evidence, and then its run failed for good
    assert f.propose(res, run, tok, "research_evidence.add", f.evidence_body(run))["status"] == "ACCEPTED"
    r = IF._b2_call(f.p, f.b2, "result", run, f.bearer(res, run, tok), {
        "task_id": res, "status": "FAILED", "failure": {"class": "POLICY", "detail": "the run was refused"}, "changed_files": [],
        "artifacts": [], "local_tests": [], "proposal_ids": [], "final_message": "failed", "claims": [],
        "usage": {"tokens_in": 1, "tokens_out": 1, "cost_usd": 0.0, "wall_seconds": 1.0}})
    assert r.body["status"] == "ACCEPTED", r.body
    f.cp.dispatcher.drain()
    f.vc.work(f.prj)
    assert f.state(res) == "FAILED_TERMINAL"
    f.step()
    f.check_run(res, judge=CONTRADICTING)
    f.step()
    f.step()
    (risk,) = [a for a in f.p.listing("approval") if a.data.get("kind") == "RISK_ACCEPTANCE"]
    assert risk.state == "REQUESTED" and f.state(build) == "BLOCKED"
    f.p.grant(risk.entity_id, IF.OWNER)
    assert f.cp.research.resolution(f.prj, res)[0]                       # the project's research is resolved by the acceptance
    for _ in range(3):
        f.step()
    assert f.state(res) == "FAILED_TERMINAL" and f.state(build) == "BLOCKED"
    assert "deps_succeeded" in failed(f, build, "T01") or res in failed(f, build, "T01")
    # the planner's next graph: the same work without the dependency
    planner, old = f.p.task_of("PLANNING"), f.data(build)
    item = {**IF.build_item(old["requirement_refs"][0]["id"]), "client_ref": "impl-2", "depends_on": [], "budget": dict(IF.BUDGET)}
    (new,) = PlannerAdmission(f.p.eng, f.p.leases).submit(
        planner.entity_id, planner.data["lease_token"], {"objectives": ["o1"], "add_tasks": [item], "remove_task_ids": [build]},
        idempotency_key="g2")
    f.step()
    assert f.state(new) == "LEASED" and f.state(build) == "CANCELLED"
