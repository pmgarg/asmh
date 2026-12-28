"""CR-0112 (proposed), points 1 to 5 where the executor claims a deployment (I01): the proposed rules under synthetic keys, the real approval guard and
the release machine's own answer together. Handmade records; the whole way with real files is in test_release_pipeline.py and test_p36_path.py."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import InMemoryStateStore, record_digest
from asmh.core.transitions import GuardContext
from asmh.gates.api import binds_digest
from asmh.policy.api import PolicyEngine
from asmh.policy.approvals import ApprovalGuards
from asmh.sched.release_machine import ReleaseMachine

PROJECT, OTHER = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"
MINE, THEIRS = "rel_01J00000000000000000000001", "rel_01J00000000000000000000002"
NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)
SERVICE = {"principal": "asmh-release-controller", "kind": "service", "role": "release_controller"}
BINDS = {"artifact_digests": ["sha256:a"], "requirement_versions": [], "evidence_ids": ["evd_1"]}


def claim(registry, kind, target, *, approval=None, state="GRANTED", now=BINDS, revoked=(), subject=SERVICE):
    """policy_allow_current of one deploy intent of MINE. `approval`: changes to the record of the one approval there is; None: there is none."""
    record = {"kind": "RELEASE", "subject": {"type": "release", "id": MINE}, "binds": BINDS, "binds_digest": binds_digest(BINDS),
              "expires_at": (NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z")}
    grants = [] if approval is None else [NS(entity_id="apr_1", state=state, data={**record, **approval})]
    rows = {"release": {MINE: NS(entity_id=MINE, state="PRODUCTION_APPROVED", data={"project_id": PROJECT})}}
    view = NS(projection=lambda m, i: rows.get(m, {}).get(i), projections=lambda m: grants if m == "approval" else [])
    guards = ApprovalGuards(None, {"release": lambda _view, rid: now if rid == MINE else None}, clock=lambda: NOW, enabled_phase=6,
                            policy_engine=PolicyEngine(registry, InMemoryStateStore()), revoked_evidence=lambda: set(revoked),
                            decision_context=lambda _ctx: {
                                "subject": subject, "project": {"id": PROJECT, "profile": ["web_saas"], "risk_class": "MEDIUM", "lifecycle_state": "RELEASE"},
                                "budget": {"remaining_usd": 5}, "context": {"time": "2026-12-28T00:00:00Z"}, "data_classes": [],
                                "history": {"prior_denials_same_params": 0}})
    guards.deploy_covered = ReleaseMachine(NS(_approval_ok=lambda ctx, k: guards.approval_current(replace(ctx, arg=k)))).covered
    params = {"release_id": MINE}
    intent = NS(entity_id="int_1", state="INTENDED", data={"kind": kind, "target": target, "params": params, "params_digest": record_digest(params),
                                                           "origin": f"release:{MINE}", "project_id": PROJECT})
    ctx = GuardContext(**{**dict.fromkeys(GuardContext.__dataclass_fields__), "view": view, "machine": "side_effect_intent", "entity": intent,
                          "command": NS(project_id=PROJECT)})
    got = guards.policy_allow_current(ctx)
    return got if isinstance(got, tuple) else (got, "")


PRODUCTION, STAGING = f"production/{PROJECT}", f"staging/{PROJECT}"


@pytest.mark.parametrize("kind, target, approval", [("DEPLOY_STAGING", STAGING, "STAGING_DEPLOY"), ("DEPLOY_CANARY", PRODUCTION, "RELEASE"),
                                                    ("DEPLOY_FULL", PRODUCTION, "RELEASE")])
def test_the_owners_yes_for_this_release_and_this_stage_lets_it_through(phase4_registry, kind, target, approval):
    """AT-FR-RL-06"""
    assert claim(phase4_registry, kind, target, approval={"kind": approval})[0] is True


@pytest.mark.parametrize("change, more", [
    (None, {}), ({"kind": "STAGING_DEPLOY"}, {}), ({"subject": {"type": "release", "id": THEIRS}}, {}), ({"expires_at": "2026-12-27T00:00:00Z"}, {}),
    ({}, {"state": "REVOKED"}), ({}, {"state": "STALE"}), ({}, {"now": {**BINDS, "artifact_digests": ["sha256:b"]}}),
    ({}, {"now": {**BINDS, "evidence_ids": ["evd_2"]}}), ({}, {"revoked": ["evd_1"]})],
    ids=["none", "the one for staging", "of another release", "expired", "revoked", "stale", "other files", "newer evidence", "evidence taken back"])
def test_no_other_yes_reaches_production(phase4_registry, change, more):
    """AT-FR-RL-06, FR-POL-08: staging and production are two questions, and each answer holds for exactly this release, its files and its evidence."""
    ok, why = claim(phase4_registry, "DEPLOY_FULL", PRODUCTION, approval=change, **more)
    assert ok is False and "policy ASK" in why


def test_a_rollback_needs_no_person_but_the_policy_still_decides_it(phase4_registry, base_registry):
    """CR-0112 point 5: no fresh yes; another service, another project's place, or the bundle in force refuse it all the same."""
    assert claim(phase4_registry, "ROLLBACK", PRODUCTION)[0] is True
    for registry, target, subject in ((base_registry, PRODUCTION, SERVICE), (phase4_registry, f"production/{OTHER}", SERVICE),
                                      (phase4_registry, PRODUCTION, {**SERVICE, "principal": "asmh-integration-controller"})):
        ok, why = claim(registry, "ROLLBACK", target, subject=subject)
        assert ok is False and "policy DENY" in why
