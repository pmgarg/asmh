"""The original CP16-06 defect (a caller-supplied, here empty, collection is accepted as the
evaluation project's declaration, and an evaluation scan builds the context)."""
import pytest
from asmh.adapters.trial import record_context_scan
from asmh.context.api import BundleStore, TaskContext, declare_protected_inputs, plane_protected_of
from asmh.core.api import TRIAL_RUNNER, PolicyDenied, new_id
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from tests.dev.test_integration_flow import PROJECT_BUDGET, Platform, store  # noqa: F401
from tests.dev.test_runflow import MODEL
from tests.dev.k5_fixtures import k5_project


def test_an_evaluation_scan_refuses_a_caller_supplied_empty_collection(store):
    p = Platform(store)
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET, "evaluation": {"protocol_digest": "sha256:" + "1" * 64,
                                                                "trial_id": "T-1", "arm": "F", "slice": "SLICE-1"}}))
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-14T09:00:00Z")
    with pytest.raises(PolicyDenied):           # CP17-05: refused for an evaluation project at the declaration
        declare_protected_inputs(p.eng, p.prj, qa_reference=[], grader_material=[],
                                 actor={"id": "asmh-trial-conductor", "kind": "service"}, idempotency_key="k")
    ctx = TaskContext(p.store, bundles=BundleStore(), model_of=lambda t: (MODEL, {**MODEL, "data_class_permissions": [
        "SPEC", "SOURCE_CODE"]}), gateway_allows=lambda dc: True, proposal_kinds_of=lambda r, k: [],
        protected_of=plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=lambda pid: [],
                                        grader_material_of=lambda pid: [], require_declaration=True),
        scan_evidence=lambda r, scan: record_context_scan(p.eng, r, scan))
    with pytest.raises(PolicyDenied):
        ctx.build({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV", "project_id": p.prj},
                  {"id": new_id("tsk"), "project_id": p.prj, "objective": "b", "requirement_refs": [],
                   "kind": "IMPLEMENTATION", "role": "builder"})
