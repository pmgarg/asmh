"""Phase 2 workstream w3: the C09.1 depth selector (S2.3.1, AT-FR-RS-01, reviewer 3 case RX3-06) and the
research_experiment execution profile (S2.6.1, AT-FR-RS-08: CHK-12 isolation rules pass for the research profile)."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.research import api as R
from asmh.research import experiment as X

OWNER = {"id": "olga", "kind": "human"}
PAPER = {"id": "req_1", "source_refs": [{"source_id": "P", "kind": "EQUATION", "value": "eq. 3"}]}


@pytest.mark.parametrize("signals,level,rule", [
    (R.DepthSignals(approved_requirements=(PAPER,)), 3, "paper_based_requirement"),
    (R.DepthSignals(approved_requirements=({"id": "r", "novel_algorithm": True},)), 3, "novel_algorithm"),
    (R.DepthSignals(domain_profile="ml", numeric_claim_to_reproduce=True), 3, "numeric_reproduction"),
    (R.DepthSignals(domain_profile="web_saas", numeric_claim_to_reproduce=True), 0, "otherwise"),
    (R.DepthSignals(new_product=True), 2, "new_product"),
    (R.DepthSignals(dependencies_outside_stack=("kafka",)), 2, "dependency_outside_stack"),
    (R.DepthSignals(major_decision=True), 2, "major_decision"),
    (R.DepthSignals(feasibility_technical="RISKY"), 2, "feasibility"),
    (R.DepthSignals(feasibility_technical="UNKNOWN"), 2, "feasibility"),
    (R.DepthSignals(research_needed=("consistency model",)), 2, "feasibility"),
    (R.DepthSignals(touched_areas=("psycopg",)), 1, "unfamiliar_area"),
    (R.DepthSignals(touched_areas=("psycopg",), approved_stack=("Psycopg",)), 0, "otherwise"),
    (R.DepthSignals(touched_areas=("psycopg",), researched_areas=("psy-copg",)), 0, "otherwise"),
    (R.DepthSignals(), 0, "otherwise")])
def test_each_documented_trigger(signals, level, rule):
    d = R.select_depth(signals)
    assert (d.level, d.rule) == (level, rule)


def test_first_matching_rule_wins_and_novelty_is_recorded_only():
    d = R.select_depth(R.DepthSignals(approved_requirements=(PAPER,), new_product=True, touched_areas=("x",), novelty_score=0.0))
    assert d.level == 3 and d.novelty_score == 0.0
    low = R.select_depth(R.DepthSignals(novelty_score=1.0))
    assert low.level == 0                                                           # a judge score never decides
    with pytest.raises(ValidationError):
        R.select_depth(R.DepthSignals(novelty_score=7))


def test_override_raise_and_lower_rules():
    d = R.select_depth(R.DepthSignals(new_product=True))
    assert R.apply_override(d, 3, by=OWNER, roles=("owner",)).level == 3
    with pytest.raises(PolicyDenied):
        R.apply_override(d, 3, by={"id": "research:run-1", "kind": "agent_role"}, roles=("owner",))   # RX3-06
    with pytest.raises(PolicyDenied):
        R.apply_override(d, 3, by=OWNER, roles=("builder",))
    with pytest.raises(PolicyDenied, match="REVIEW"):
        R.apply_override(d, 0, by=OWNER, roles=("owner",))
    with pytest.raises(PolicyDenied, match="REVIEW"):
        R.apply_override(d, 0, by=OWNER, roles=("owner",), review_granted_for="sha256:other")
    low = R.apply_override(d, 0, by=OWNER, roles=("owner",), review_granted_for=d.signals_digest)
    assert low.level == 0 and low.lowered_with == d.signals_digest


def test_signals_digest_changes_with_inputs():
    a = R.select_depth(R.DepthSignals(touched_areas=("x",)))
    b = R.select_depth(R.DepthSignals(touched_areas=("x", "y")))
    assert a.signals_digest != b.signals_digest


# ---------------------------------------------------------------- research_experiment profile
GOOD = X.ExperimentPlan(task_id="tsk_1", mounts=(("scratch_workspace", "rw"), ("product_snapshot", "ro"), ("dataset_registry", "ro"),
                                                ("context_bundle", "ro")),
                        network="registry_proxy_only", identity="run-workload", routes=("control_plane_run_api", "egress_proxy"),
                        lifetime="per_task", experiment_budget_usd=2.0)


def test_profile_passes_chk12():
    assert X.iso_problems() == []
    assert X.check_experiment_plan(GOOD) == []


@pytest.mark.parametrize("change,needle", [
    (dict(mounts=GOOD.mounts + (("workspace", "rw"),)), "does not mount workspace"),
    (dict(mounts=(("scratch_workspace", "rw"), ("product_snapshot", "rw"))), "product_snapshot mounted rw"),
    (dict(mounts=GOOD.mounts + (("protected_test_store", "ro"),)), "protected store"),
    (dict(mounts=(("product_snapshot", "ro"),)), "scratch workspace"),
    (dict(network="egress_proxy"), "network"),
    (dict(identity="asmh-verification-controller"), "identity"),
    (dict(routes=GOOD.routes + ("signer",)), "routes"),
    (dict(lifetime="per_project"), "lifetime"),
    (dict(experiment_budget_usd=0), "separate positive experiment budget"),
    (dict(product_budget_shared=True), "separate positive experiment budget")])
def test_profile_violations(change, needle):
    from dataclasses import replace
    problems = X.check_experiment_plan(replace(GOOD, **change))
    assert any(needle in p for p in problems), problems


def test_iso_rules_catch_a_drifted_contract():
    tz = copy.deepcopy(X.trust_zones())
    p = next(x for x in tz["profiles"] if x["id"] == "research_experiment")
    p["routes"].append("signer")
    p["mounts"].append({"store": "workspace", "mode": "rw"})
    probs = X.iso_problems(tz)
    assert any("ISO-1" in e for e in probs)


def test_required_profile_and_dependency_scope():
    assert R.required_profile({"subtasks": [{"type": "SEARCH"}]}) == "research"
    assert R.required_profile({"subtasks": [{"type": "SEARCH"}, {"type": "SPIKE"}]}) == "research_experiment"
    assert R.experiment_dependency_scope_ok("SCRATCH", "scratch_workspace") == []
    assert len(R.experiment_dependency_scope_ok("PRODUCT", "workspace")) == 2
