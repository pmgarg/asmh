"""The greenfield pre-build flow (tests/dev/greenfield.py) with a real Pi container per stage and the scripted model:
discovery report, requirement draft + elicitation report, research plan, design compilation and task graph all arrive as proposals
from the runtime and are committed through A's ProposalPipeline; the project ends in PLANNING with an implementation
task admitted from the planner's task_graph.update."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, thaw
from tests.dev import greenfield as G
from tests.dev.test_integration_flow import ROOT, Clock, discovery_report
from tests.dev.test_pi_composed import BUDGET, pi_image  # noqa: F401 (fixture)
from tests.dev.test_req_proposals import draft_body, report

REQUEST = "Build an expense approval API: employees submit expenses, their manager approves or rejects them."


def propose(kind, body):
    return {"tools": [{"name": "propose", "input": {"kind": kind, "body": body}}]}


def design_body(project_id):
    c = json.loads((ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    c["project_id"] = project_id
    return {"compilation": c}


def feed(p, kind):
    """What the scripted model answers in each stage (the real model writes these from the task context)."""
    if kind == "DISCOVERY":
        rid = thaw(p.proj("project", p.prj).data)["request_ref"]["id"]
        r = discovery_report(p.prj)
        r["report"]["request_ref"] = {"artifact_id": rid, "digest": r["report"]["request_ref"]["digest"]}
        turns = [propose("discovery_report.submit", r)]
    elif kind == "ELICITATION":
        turns = [propose("requirement.draft", draft_body()), propose("elicitation_report.submit",
                                                                    {"report": report(p.prj)})]
    elif kind == "RESEARCH":
        plan = json.loads((ROOT / "asmh/schemas/examples/proposals/research-plan-update/valid-min.json").read_text())
        plan["plan"]["project_id"] = p.prj
        for i, r in enumerate(plan["plan"]["persistent_rubric"]):
            r["id"] = f"R{i + 1}"
        turns = [{"tools": [{"name": "shell", "input": {"command": "pwd; ls -A"}}]},
                 propose("research_plan.update", plan)]
    elif kind == "DESIGN":
        turns = [propose("design_compilation.submit", design_body(p.prj))]
    else:
        (req,) = G.requirements(p, "APPROVED")
        reg = p.cp.capabilities.register(p.prj)
        (obj,) = reg["_plan"]["selected"]
        turns = [propose("task_graph.update", {"objectives": [obj], "remove_task_ids": [], "add_tasks": [{
            "client_ref": "impl-1", "objective": obj, "completion_check": "approve endpoint tests pass",
            "kind": "IMPLEMENTATION", "role": "builder", "requirement_refs": [{"id": req.entity_id, "version": req.data["version"]}],
            "acceptance_criteria_refs": [f"{req.entity_id}.AC1"], "depends_on": [],
            "required_policies": ["egress_control"], "risk_class": "LOW", "budget": dict(BUDGET)}]})]
    p.model.script += turns + [{"text": f"{kind} done."}]


@pytest.fixture(params=["memory", "sqlite"])
def gp(request, tmp_path, pi_image):  # noqa: F811
    clock = Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "s.db", clock=clock.dt))
    p = G.platform(s, clock, tmp_path, [])
    yield p
    p.close()
    s.close()


def test_a_real_pi_runtime_takes_a_greenfield_request_to_planning_through_proposals(gp):
    p = gp
    rep = G.flow(p, REQUEST, before=feed, timeout=240)
    assert "stopped" not in rep, json.dumps(rep, indent=1, default=str)[:6000]
    assert [s["stage"] for s in rep["stages"]] == list(G.STAGES)
    for s in rep["stages"]:
        assert s["run_state"] == "COMPLETED" and s["task_state"] == "VERIFYING", s
        assert s["acks"] and all(a["status"] == "ACCEPTED" for a in s["acks"]), (s, p.model.tool_results()[-2:])
    assert [len(s["acks"]) for s in rep["stages"]] == [1, 2, 1, 1, 1]
    assert rep["k6_asked"] == ["discovery_report.submit", "requirement.draft", "elicitation_report.submit",
                               "research_plan.update", "design_compilation.submit", "task_graph.update"]
    research = next(s for s in rep["stages"] if s["stage"] == "RESEARCH")
    assert any("/task" in r and "context-bundle" in r for r in p.model.tool_results()), "research workdir"
    assert list(rep["requirements"].values()) == ["APPROVED"]
    impl = [t for t in rep["tasks"] if t["kind"] == "IMPLEMENTATION"]
    assert len(impl) == 1 and impl[0]["objective"].startswith("deliver CAP-1"), rep["tasks"]
    assert rep["project_state"] == "IMPLEMENTATION", rep["project_state"]       # P08 after the admitted graph
    # each stage's model saw its own deliverable in the bundle the RequestBuilder sent
    firsts = [r for r in p.model.requests if len(r.get("messages", [])) == 1]
    assert len(firsts) == 5 and research["run_state"] == "COMPLETED"
    for req, kind in zip(firsts, G.STAGES):
        text = json.dumps(req)
        assert f"for one {kind} task" in text and REQUEST.split(":")[0] in text
    assert "Deliver exactly one `task_graph.update`" in json.dumps(firsts[4])
    assert "deliver CAP-1" in json.dumps(firsts[4])                       # this cycle's objective was in its context
