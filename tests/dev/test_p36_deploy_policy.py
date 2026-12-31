"""CR-0112: who may deploy, as the policy decides it (K6 deploy; S4.2.1, AT-FR-RL-06; R31). The rules are the
bundle 1.2.0 with its two real signatures. The bundle in force for phase 2 denies every deploy, and the last test says so."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, record_digest
from asmh.policy.api import PolicyEngine

PROJECT = "prj_01J00000000000000000000001"
RELEASER = {"principal": "asmh-release-controller", "kind": "service", "role": "release_controller"}
PERSON = {"principal": "olivia", "kind": "human", "role": "owner"}
OTHER = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}


def decide(registry, subject, target):
    params = {"release_id": "rel_01J00000000000000000000001"}
    return PolicyEngine(registry, InMemoryStateStore()).recheck({
        "subject": subject, "project": {"id": PROJECT, "profile": ["web_saas"], "risk_class": "MEDIUM", "lifecycle_state": "RELEASE"},
        "budget": {"remaining_usd": 5}, "context": {"time": "2026-12-28T00:00:00Z"}, "data_classes": [], "history": {"prior_denials_same_params": 0},
        "action": {"type": "deploy", "target": target, "params": params, "params_digest": record_digest(params)}})


@pytest.mark.parametrize("target,kind", [(f"staging/{PROJECT}", "STAGING_DEPLOY"), (f"production/{PROJECT}", "RELEASE")])
def test_the_release_controller_deploys_only_with_the_approval_of_the_release(phase4_registry, target, kind):
    d = decide(phase4_registry, RELEASER, target)
    assert (d["decision"], d["ask"]["approval_kind"]) == ("ASK", kind)


@pytest.mark.parametrize("subject,target", [
    (PERSON, f"staging/{PROJECT}"), (OTHER, f"staging/{PROJECT}"), (RELEASER, "production/prj_01J00000000000000000000002"),
    (RELEASER, "production"), (RELEASER, f"elsewhere/{PROJECT}"), (RELEASER, f"production/{PROJECT}/more")])
def test_nobody_else_deploys_and_nothing_goes_elsewhere(phase4_registry, subject, target):
    assert decide(phase4_registry, subject, target)["decision"] == "DENY"


def test_the_bundle_in_force_denies_every_deploy(base_registry):
    d = decide(base_registry, RELEASER, f"staging/{PROJECT}")
    assert d["decision"] == "DENY" and d["reasons"] == ["deploy_disabled_r31_until_phase_4"]
