"""Checkpoint 25 equivalent-defect search (validated-row audit, candidates/integration/cp25-validated-row-audit.md):
AT-FR-RQ-11 clause 1 "A requirement.draft from a DESIGN task is rejected" at the row's required COMPOSED level.

The mapped node tests/dev/test_requirements.py::test_design_task_cannot_submit_requirement_draft calls C's
RequirementService directly (component). Here the DESIGN task is leased by A's real scheduler on the composed plane and
its run posts requirement.draft through the plane's run API (C's B2 endpoints, B's run token, the proposal pipeline
over the production proposal-kind table): REJECTED, nothing committed; the same run's requirement.derive of the
approved parent is ACCEPTED (positive control: the route works, only the kind is refused)."""
from __future__ import annotations

from asmh.core.api import InMemoryStateStore, new_id, thaw
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (RUN_KEYS, Clock, Platform, ProposalDecider, _b2_call, _policy_engine,
                                             crit, run_task)
from tests.dev.test_requirements_composed import body as derive_body, design_task

WORK = "/work/repo"


def test_at_fr_rq_11_a_design_runs_requirement_draft_is_rejected_on_the_composed_run_api(base_registry):
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    parent, task = design_task(p)                                   # DESIGN task LEASED by the scheduler
    tid = task["id"]
    tok = run_task(p, tid)
    run = p.proj("task", tid).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                   "outputs_root": WORK + "/outputs"}),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))
    bearer = ids.issue(run_id=run, task_id=tid, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token

    def requirements():
        return {r.entity_id: (r.state, r.version) for r in p.listing("requirement")}

    before = requirements()
    draft = {"title": "Export expenses", "statement": "A manager can export approved expenses as CSV.",
             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}
    r = _b2_call(p, b2, "proposals", run, bearer, {"task_id": tid, "proposal_id": new_id("prp"),
                                                   "kind": "requirement.draft", "target": {"entity": "artifact"},
                                                   "body": draft})
    assert r.status == 202 and r.body["status"] == "REJECTED", r.body  # AT-FR-RQ-11: NEGATIVE design-run-requirement-draft-rejected
    assert "not permitted" in r.body["errors"][0]["message"], r.body
    assert requirements() == before                                  # nothing committed

    pc = thaw(p.proj("requirement", parent).data["criteria"])[0]
    r = _b2_call(p, b2, "proposals", run, bearer, {"task_id": tid, "proposal_id": new_id("prp"),
                                                   "kind": "requirement.derive", "target": {"entity": "artifact"},
                                                   "body": derive_body(parent, [pc])})
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body     # the control: derive is the DESIGN route
    after = requirements()
    (child,) = set(after) - set(before)
    assert after[child][0] == "DRAFT"
