"""S1.8.1 task context port (asmh.context TaskContext) on A's composed control plane: what the RequestBuilder's
context(run, task) puts in a run's bundle per task kind, from committed state only. The real Pi run that reads such a
bundle is in tests/dev/test_pi_proposals_composed.py."""
from __future__ import annotations

import json
import re

import pytest

from asmh.adapters.api import proposal_kinds_for
from asmh.context.api import CONSUMES, DELIVERABLES, BundleStore, TaskContext, objective_text
from asmh.core.api import NotFound, ValidationError, new_id, thaw
from asmh.core.interfaces import bytes_digest
from tests.dev.test_integration_flow import (SVC, Platform, approved_requirement, manual_design, store,  # noqa: F401
                                             to_design, to_requirements)
from tests.dev.test_runflow import MODEL

CONTRACT_KINDS = {k for r in ("planner", "builder", "research", "verifier") for t in DELIVERABLES
                  for k in proposal_kinds_for(r, t)}
PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}
REQUEST = "Build an expense approval API with an audit log."


@pytest.fixture
def p(store):
    plat = Platform(store)
    plat.bundles = BundleStore()
    plat.ctx = TaskContext(store, bundles=plat.bundles, model_of=lambda t: (MODEL, PROFILE_DOC),
                           gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for)
    return plat


def contents(p, task_proj, run="run_01ARZ3NDEKTSV4RRFFQ69G5FAV"):
    ref = p.ctx({"id": run}, {**thaw(task_proj.data), "id": task_proj.entity_id})
    blob = p.bundles.resolve(ref["ref"])
    assert bytes_digest(blob) == ref["digest"]                     # what the adapter's K1 start check verifies
    return json.loads(blob)


def with_request(p):
    rid = new_id("art")
    p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                              "status": "ACCEPTED", "text": REQUEST, "submitted_by": SVC},
                     project_id=p.prj, actor=SVC, idempotency_key="req")
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": {"id": rid, "version": 1}}, expected_version=proj.version,
                      project_id=p.prj, actor=SVC, note="test: accepted request")
    return rid


def test_every_task_kind_has_a_deliverable_naming_only_kinds_its_planner_or_builder_may_propose():
    assert set(CONSUMES) == set(DELIVERABLES)
    for kind, text in DELIVERABLES.items():
        named = set(re.findall(r"`([a-z_]+\.[a-z_]+)`", text)) & set(CONTRACT_KINDS)
        role = {"IMPLEMENTATION": "builder", "REPAIR": "builder", "RESEARCH": "research",
                "VERIFICATION_JOB": "verifier"}.get(kind, "planner")
        assert named <= set(proposal_kinds_for(role, kind)), (kind, named)
    t = {"kind": "PLANNING", "role": "planner", "objective": "Plan it", "completion_check": "graph admitted"}
    text = objective_text(t, proposal_kinds_for("planner", "PLANNING"))
    assert "Deliver exactly one `task_graph.update`" in text and "Objective: Plan it" in text
    assert "Kinds you may propose: task_graph.update, memory.propose, consultation.request." in text


def test_elicitation_bundle_has_objective_request_discovery_report_and_drafts_with_their_state(p):
    elic = to_requirements(p)
    with_request(p)
    rid, _ = approved_requirement(p, elic)                         # PROPOSED, awaiting the SPEC approval
    c = contents(p, p.proj("task", elic.entity_id))
    kinds = [i["kind"] for i in c["manifest"]["items"]]
    assert kinds[0] == "OBJECTIVE" and c["manifest"]["items"][0]["pinned"] is True
    assert c["manifest"]["role"] == "planner" and c["manifest"]["task_kind"] == "ELICITATION"
    obj = c["contents"]["objective"]
    assert "requirement.draft" in obj and "elicitation_report.submit" in obj and "Do not write code" in obj
    req = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert len(req) == 1 and REQUEST in req[0] and "[state: ACCEPTED]" in req[0] and "submitted_by" not in req[0]
    assert "Discovery report [state: recorded]" in c["contents"]["discovery-report"]
    (draft,) = [v for k, v in c["contents"].items() if k.startswith(f"requirement/{rid}@")]
    assert "[state: PROPOSED]" in draft                                 # a draft is never shown as approved


def test_design_and_planning_bundles_carry_only_approved_requirements_and_the_design(p):
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    to_design(p)                                                   # a new product: RESEARCH, then DESIGN
    p.tick()
    design = p.task_of("DESIGN")
    c = contents(p, design)
    assert "Deliver exactly one `design_compilation.submit`" in c["contents"]["objective"]
    assert any(k.startswith(f"requirement/{rid}@") and "[state: APPROVED]" in v for k, v in c["contents"].items())
    assert "discovery-report" in c["contents"]
    did = manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid]})
    c = contents(p, p.proj("task", design.entity_id))
    assert any(k.startswith(f"design_compilation/{did}@") for k in c["contents"])
    # an implementation task naming a requirement that is not in its project is refused, never silently empty
    t = {**thaw(design.data), "id": design.entity_id, "kind": "IMPLEMENTATION", "role": "builder",
         "requirement_refs": [{"id": new_id("req"), "version": 1}]}
    with pytest.raises(NotFound):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)
    t["requirement_refs"] = [{"id": rid, "version": 1}]
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    assert "discovery-report" not in blob["contents"]                    # implementation does not consume it
    assert any(k.startswith(f"requirement/{rid}@") for k in blob["contents"])
    assert "The harness commits your changes" in blob["contents"]["objective"]


def test_items_are_capped_and_secrets_never_enter_the_bundle(p):
    elic = to_requirements(p)
    rid = with_request(p)
    rec = p.proj("record:project_request", rid)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "text": "x" * 50000 + " sk-ant-" + "a" * 40},
                     project_id=p.prj, actor=SVC, idempotency_key="req2", expected_version=rec.version)
    p.ctx.max_chars = 1000
    c = contents(p, p.proj("task", elic.entity_id))
    (req,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert "sk-ant-" not in req and "[asmh: cut at 1000 of" in req          # the cut removed the key material
    p.ctx.max_chars = 100000
    c = contents(p, p.proj("task", elic.entity_id))
    assert not any(k.startswith("request/") for k in c["contents"])      # secret material: excluded (C12.1)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "text": "y" * 50000}, project_id=p.prj, actor=SVC,
                     idempotency_key="req3", expected_version=rec.version + 1)
    p.ctx.max_chars = 1000
    c = contents(p, p.proj("task", elic.entity_id))
    (req,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert len(req) < 1200 and "[asmh: cut at 1000 of" in req


def test_a_task_without_a_project_gets_no_bundle(p):
    with pytest.raises(ValidationError):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {"kind": "DISCOVERY", "role": "planner"})
    with pytest.raises(NotFound):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {"kind": "DISCOVERY", "role": "planner",
                                                         "project_id": new_id("prj")})
