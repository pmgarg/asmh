"""C06 proposal committers (asmh.req.proposals) on A's composed control plane: what an agent run's proposal commits
for requirement.draft / derive / clarify, discovery_report.submit, consultation.request, elicitation_report.submit
and constraint.add. A's ProposalPipeline (K5 envelope, run/lease/fencing, proposal-kinds, K6) sits in front of these
and is exercised by A's tests; here each committer is called with the context the pipeline passes."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import (
    NotFound,
    PolicyDenied,
    PreconditionFailed,
    ValidationError,
    new_id,
    thaw,
)
from asmh.req.api import is_brownfield, proposal_committers
from tests.dev.test_integration_flow import (
    OWNER,
    ROOT,
    SVC,
    Platform,
    _workspace,
    crit,
    discovery_report,
    fire_project,
    run_task,
    store,  # noqa: F401 (the memory/sqlite store fixture)
    to_requirements,
)
from tests.dev.test_requirements_composed import body as derive_body
from tests.dev.test_requirements_composed import design_task

SRC = [{"source_id": "request", "kind": "SECTION", "value": "2.1"}]


def report(project_id, **over):
    r = json.loads((ROOT / "asmh/schemas/examples/artifacts/elicitation-report/valid-min.json").read_text())
    r.update(project_id=project_id, assumptions=[], ambiguities=[], validation_outcome="READY_FOR_SPEC")
    r.update(over)
    return r


def draft_body(**over):
    b = {"title": "Approve expense", "statement": "A manager can approve a pending expense of a direct report.",
         "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()], "source_refs": SRC,
         "assumption_ids": []}
    b.update(over)
    return b


def ctx(p, task, kind, body, key=None, run_id=None):
    t = p.proj("task", task)
    return SimpleNamespace(proposal={"kind": kind}, run=SimpleNamespace(run_id=run_id or t.data.get("current_run_id")),
                           task={**thaw(t.data), "id": task, "state": t.state}, body=body,
                           idempotency_key=key or new_id("evt"))


@pytest.fixture
def p(store, tmp_path):
    ws = _workspace(tmp_path)                      # checkpoints locate the run's workspace (T07 needs one)
    plat = Platform(store, workspace_of=lambda run: ws)
    plat.c = proposal_committers(plat.req)
    return plat


def test_every_committer_returns_what_it_committed_and_kinds_match_proposal_kinds(p):
    import yaml
    kinds = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text())["kinds"]
    assert set(p.c) <= set(kinds)
    assert set(p.c) == {"requirement.draft", "requirement.derive", "requirement.clarify", "discovery_report.submit",
                        "consultation.request", "elicitation_report.submit", "constraint.add"}


def test_elicitation_report_then_a_draft_sourced_from_its_assumption(p):
    elic = to_requirements(p).entity_id
    asm = {"id": "ASM-4", "statement": "1,000 approvals per day", "basis": "AGENT_INFERENCE", "risk_if_wrong": "HIGH",
           "owner": "product owner", "validation_status": "UNVALIDATED", "affects": []}
    c = ctx(p, elic, "elicitation_report.submit", {"report": report(p.prj, assumptions=[asm])}, key="er1")
    out = p.c["elicitation_report.submit"](c)
    assert out["entity"] == "record:elicitation_report" and out["version"] == 1
    assert p.c["elicitation_report.submit"](c) == out                              # redelivered: same record
    with pytest.raises(PolicyDenied, match="another project"):
        p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit",
                                             {"report": report(new_id("prj"))}))
    d = ctx(p, elic, "requirement.draft", draft_body(source_refs=[], assumption_ids=["ASM-4"]), key="d1")
    r = p.c["requirement.draft"](d)
    assert r["entity"] == "requirement" and p.state("requirement", r["id"]) == "DRAFT"
    data = thaw(p.proj("requirement", r["id"]).data)
    assert data["assumption_ids"] == ["ASM-4"] and data["elicitation_report"]["artifact_id"] == out["id"]
    assert data["created_by"] == {"id": elic, "kind": "agent_role"}
    assert p.c["requirement.draft"](d)["id"] == r["id"]                            # no second requirement
    with pytest.raises(ValidationError, match="ASM-9 is not recorded"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(source_refs=[],
                                                                              assumption_ids=["ASM-9"])))


def test_draft_and_derive_keep_fr_rq_11_and_sr_14(p):
    parent, design = design_task(p)
    with pytest.raises(PolicyDenied):                                              # DESIGN cannot draft
        p.c["requirement.draft"](ctx(p, design["id"], "requirement.draft", draft_body()))
    crit_id = thaw(p.proj("requirement", parent).data)["criteria"][0]
    out = p.c["requirement.derive"](ctx(p, design["id"], "requirement.derive", derive_body(parent, [crit_id]),
                                        key="dv1"))
    child = thaw(p.proj("requirement", out["id"]).data)
    assert child["derived_from"]["requirement"]["id"] == parent if isinstance(child["derived_from"], dict) and \
        "requirement" in child["derived_from"] else parent in json.dumps(child["derived_from"])
    assert p.state("requirement", out["id"]) == "DRAFT"


def test_consultation_suspends_the_task_once_and_the_answer_clarifies_the_requirement(p):
    elic = to_requirements(p).entity_id
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body()))["id"]
    run_task(p, elic)
    p.cp.checkpoints.write(run_id=p.proj("task", elic).data["current_run_id"],
                           context_bundle_digest="sha256:" + "c" * 64)   # T07 needs a current checkpoint
    crit_id = thaw(p.proj("requirement", rid).data)["criteria"][0]
    q = {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
         "question": "Can a manager approve their own expense?", "options": ["no", "yes, below 50 EUR"],
         "blocking": True}
    c = ctx(p, elic, "consultation.request", q, key="q1")
    out = p.c["consultation.request"](c)
    assert out["entity"] == "task" and p.state("task", elic) == "SUSPENDED"
    cons = thaw(p.proj("task", elic).data)["consultations"]
    assert len(cons) == 1
    p.c["consultation.request"](c)                                                 # redelivered: still one
    assert len(thaw(p.proj("task", elic).data)["consultations"]) == 1
    (cid,) = cons
    p.req.answer(elic, cid, choice="no", principal=OWNER)
    cl = ctx(p, elic, "requirement.clarify", {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
                                              "consultation_id": cid, "clarification": "Self-approval is refused."},
             key="cl1")
    assert p.c["requirement.clarify"](cl)["id"] == rid
    assert thaw(p.proj("requirement", rid).data)["clarifications"][0]["answer"] == "no"
    assert p.c["requirement.clarify"](cl)["id"] == rid                             # redelivered: applied once
    assert len(thaw(p.proj("requirement", rid).data)["clarifications"]) == 1
    with pytest.raises(ValidationError, match="already used"):
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify", {**cl.body, "clarification": "again"}))


def test_discovery_is_judged_brownfield_from_committed_project_data(p):
    assert is_brownfield({}) and is_brownfield({"kind": "BROWNFIELD"})
    assert is_brownfield({"kind": "GREENFIELD", "repository": "https://example.invalid/r.git"})
    assert not is_brownfield({"kind": "GREENFIELD"})
    for kind, ok in (("BROWNFIELD", False), ("GREENFIELD", True)):
        p.prj = new_id("prj")
        p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                     data={"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                           "kind": kind, "budget": {"tokens": 10**7, "cost_usd": 100.0, "wall_seconds": 10**6}})
        fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
        p.tick()
        disc = [t for t in p.tasks("DISCOVERY") if t.data.get("project_id") == p.prj][0]
        rep = discovery_report(p.prj)
        rep["report"].pop("brownfield_baseline", None)          # the agent may not decide it is greenfield
        c = ctx(p, disc.entity_id, "discovery_report.submit", rep)
        if not ok:
            with pytest.raises(ValidationError, match="repository baseline index"):
                p.c["discovery_report.submit"](c)
            continue
        out = p.c["discovery_report.submit"](c)
        assert out["entity"] == "project" and thaw(p.proj("project", p.prj).data)["discovery_report_digest"]


def test_constraint_add_is_a_valid_k5_constraint_bound_to_the_task(p):
    elic = to_requirements(p).entity_id
    body = {"statement": "Never call the payment provider from tests.", "priority": "MANDATORY",
            "check_kind": "RULE", "checker": {"name": "command_presence", "params": {"forbidden": ["curl"]}},
            "evidence_type": "TRAJECTORY"}
    c = ctx(p, elic, "constraint.add", body, key="k1")
    out = p.c["constraint.add"](c)
    rec = thaw(p.proj("record:constraint", out["id"]).data)
    assert out["id"].startswith("con_") and rec["statement"] == body["statement"] and rec["project_id"] == p.prj
    assert rec["created_by"] == {"id": elic, "kind": "agent_role"} and rec["digest"].startswith("sha256:")
    assert p.c["constraint.add"](c) == out
    with pytest.raises(ValidationError):
        p.c["constraint.add"](ctx(p, elic, "constraint.add", {**body, "check_kind": "RULE", "checker": None}))
    with pytest.raises(ValidationError):
        p.c["constraint.add"](ctx(p, elic, "constraint.add", {"statement": "x"}))


def test_committers_refuse_a_task_outside_their_proposer_pairs(p):
    elic = to_requirements(p).entity_id
    t = ctx(p, elic, "constraint.add", {"statement": "x", "priority": "MANDATORY", "check_kind": "MANUAL",
                                        "evidence_type": "DIFF"})
    t.task = {**t.task, "role": "builder", "kind": "IMPLEMENTATION"}
    for kind in ("constraint.add", "elicitation_report.submit", "requirement.clarify"):
        with pytest.raises((PolicyDenied, ValidationError)):
            p.c[kind](SimpleNamespace(**{**vars(t), "proposal": {"kind": kind}}))
    with pytest.raises((NotFound, PreconditionFailed, ValidationError)):
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify",
                                       {"requirement_ref": {"id": new_id("req"), "version": 1},
                                        "consultation_id": new_id("evd"), "clarification": "x"}))
