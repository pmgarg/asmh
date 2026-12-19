"""S1.17.4 (FR-VR-28, AT-FR-VR-28 part 1) on A's composed control plane: ControlPlane.subject_binds["requirement"] is
B's compose_binds(requirement_binds, D's threat_model.spec_binds_provider(profiles_of)), so for a Web/SaaS project the
SPEC approval that C's submit_spec requests (B's in-transaction approval.request effect) is refused without a current
reviewed threat model, binds the reviewed model's digest once there is one, and a project without the profile adds
nothing. Checkpoint Platform of tests/dev/test_integration_flow.py."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, thaw
from asmh.verify import threat_model as TM
from tests.dev import test_integration_flow as IF
from tests.dev.test_threat_model import ALICE, ROLES, SEC, WEB, model


def _draft(p):
    elic = p.task_of("ELICITATION")
    task = {**thaw(elic.data), "id": elic.entity_id}
    return p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                              "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [IF.crit()],
                              "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                              "assumption_ids": []}, idempotency_key="d1")


def _submit(p, rid, key):
    return p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key=key)


def test_a_web_saas_spec_approval_needs_a_current_reviewed_threat_model_on_the_composed_plane():
    """Proves AT-FR-VR-28 clause 1: Web/SaaS SPEC refused without a reviewed model."""
    p = IF.Platform(InMemoryStateStore(), profiles_of=lambda pid: WEB)
    IF.to_requirements(p)
    rid = _draft(p)
    with pytest.raises(PolicyDenied, match="threat model"):
        _submit(p, rid, "s1")                                      # no threat model: the SPEC request is refused
    assert p.state("requirement", rid) == "DRAFT"                  # the whole transaction rolled back
    with p.eng.store.read() as u:
        digest = TM.requirements_digest(ReadView(u), p.prj)
    reg = TM.ThreatModelRegistry(p.prj, p.clock.iso, human_roles=lambda i: ROLES.get(i, set()), engine=p.eng)
    sub = reg.submit(model(project_id=p.prj, requirements_digest=digest), ALICE)
    with pytest.raises(PolicyDenied, match="threat model"):
        _submit(p, rid, "s2")                                      # submitted but not reviewed: still refused
    r = reg.review(sub.id, SEC)
    assert _submit(p, rid, "s3") == "PROPOSED"
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    assert r.digest in p.approvals.record(apr)["binds"]["artifact_digests"]     # the SPEC grant binds the model


def test_a_project_without_the_profile_adds_no_threat_model_binding():
    p = IF.Platform(InMemoryStateStore())
    IF.to_requirements(p)
    rid = _draft(p)
    assert _submit(p, rid, "s1") == "PROPOSED"
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    with p.eng.store.read() as u:
        assert not [x for x in u.projections.list("record:threat_model")]
    assert p.approvals.record(apr)["state"] == "REQUESTED"
