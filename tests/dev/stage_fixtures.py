"""Deliverables that pass the stage-obligation table's submission checks (CR-0016 revision 2), for scripted runs in
tests: a research plan that passes LLD C09.2 plan_check (rules 1-4) and keeps derived fields at agent-settable
values. Shared by C's and A's test helpers."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def research_plan(project_id: str, question: str | None = None) -> dict:
    """The K5 research-plan artifact (not the proposal body): two subtasks, a SEARCH at depth 0 and the single
    SYNTHESIS at the last depth, unique rubric ids, every subtask addressing a declared unknown."""
    plan = json.loads((ROOT / "asmh/schemas/examples/artifacts/research-plan/valid-min.json").read_text())
    plan["project_id"] = project_id
    if question:
        plan["question"] = question
    for i, r in enumerate(plan["persistent_rubric"]):
        r["id"] = f"R{i + 1}"
    plan["unknowns"] = ["U1"]
    s1 = dict(plan["subtasks"][0], id="ST-1", depth=0, type="SEARCH", depends_on=[], addresses=["U1"])
    plan["subtasks"] = [s1, dict(s1, id="ST-2", depth=1, type="SYNTHESIS", depends_on=["ST-1"])]
    plan["outcome"] = "IN_PROGRESS"
    return plan


def research_plan_body(project_id: str, question: str | None = None) -> dict:
    return {"plan": research_plan(project_id, question)}
