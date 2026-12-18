"""S1.17.6 (FR-VR-29, AT-FR-VR-29 phase 1 part for Web/SaaS): risk-based test plan from the risk register, ISO/IEC 25010
NFRs with measurable acceptance, and the executable Web/SaaS profile whose mandatory checks FAIL when their environment is
unavailable (a missing E2E environment fails the gate, never skipped)."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import ValidationError
from asmh.gates.api import (ApplicabilityContext, GateRecords, ItemEvidence, apply_profiles, builtin_bundle_path,
                            evaluate_gate, read_bundle)
from asmh.verify import test_plan as TP

PID = "prj_01J00000000000000000000001"
NOW = "2026-12-12T10:00:00Z"
WEB = json.loads((builtin_bundle_path("web-saas") / "profile.json").read_text())
RISKS = [
    {"risk_key": "R-tenant-leak", "source": "THREAT_MODEL", "likelihood": "MEDIUM", "impact": "HIGH", "treatment": "MITIGATE",
     "residual": "MEDIUM"},
    {"risk_key": "R-lost-claim", "source": "REQUIREMENT", "likelihood": "LOW", "impact": "HIGH", "treatment": "MITIGATE",
     "residual": "LOW"},
    {"risk_key": "R-typo", "source": "REQUIREMENT", "likelihood": "LOW", "impact": "LOW", "treatment": "ACCEPT",
     "residual": "LOW"},
    {"risk_key": "R-outage", "source": "OPERATIONS", "likelihood": "HIGH", "impact": "HIGH", "treatment": "MITIGATE",
     "residual": "HIGH"},
]
NFRS = [{"id": "NFR-LAT", "characteristic": "PERFORMANCE_EFFICIENCY", "metric": "p95 submit latency", "comparator": "<=",
         "target": 300, "unit": "ms"},
        {"id": "NFR-A11Y", "characteristic": "INTERACTION_CAPABILITY", "metric": "WCAG 2.2 AA violations", "comparator": "<=",
         "target": 0, "unit": "count"}]
ENV_ALL = {"browser": True, "product_runtime": True, "load_generator": True}
ALL_PASS = {c: "PASS" for c in TP.WEB_SAAS_CHECK_ENV}


def plan():
    return TP.derive_test_plan(PID, RISKS, NFRS, WEB)


def test_risk_based_levels_techniques_and_exit_criteria():
    """Proves AT-FR-VR-29 (component): risk-based levels, techniques, exit criteria."""
    p = {o.ref: o for o in plan().obligations}
    assert TP.risk_priority(RISKS[0]) == "HIGH" and TP.risk_priority(RISKS[1]) == "MEDIUM" and TP.risk_priority(RISKS[2]) == "LOW"
    assert p["R-typo"].levels == ("unit",) and p["R-typo"].techniques == ("equivalence_partitioning",)
    assert p["R-lost-claim"].levels == ("unit", "contract", "integration") and "boundary_values" in p["R-lost-claim"].techniques
    assert p["R-tenant-leak"].levels == TP.TEST_LEVELS and "fuzzing" in p["R-tenant-leak"].techniques
    assert any("mutation" in e for e in p["R-tenant-leak"].exit_criteria)
    assert any("RISK_ACCEPTANCE" in e for e in p["R-outage"].exit_criteria)
    assert not any("RISK_ACCEPTANCE" in e for e in p["R-tenant-leak"].exit_criteria)
    assert plan().documentation[0] == "test_plan" and "test_completion_report" in plan().documentation


def test_nfrs_need_a_25010_characteristic_and_measurable_acceptance():
    """Proves AT-FR-VR-29 (component): NFR as 25010 characteristic."""
    p = {o.ref: o for o in plan().obligations}
    assert p["NFR-LAT"].exit_criteria == ("PERFORMANCE_EFFICIENCY: p95 submit latency <= 300 ms measured by the controller",)
    for bad in ({"characteristic": "SPEED"}, {"metric": ""}, {"comparator": "=="}, {"target": float("nan")},
                {"target": True}, {"target": "300"}, {"unit": None}):
        with pytest.raises(ValidationError):
            TP.derive_test_plan(PID, RISKS, [dict(NFRS[0], **bad)], WEB)


def test_inputs_are_checked_and_the_plan_goes_stale_when_they_change():
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, RISKS + [RISKS[0]], NFRS, WEB)                 # duplicate risk
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, [dict(RISKS[0], likelihood="VERY")], NFRS, WEB)
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, [], [], None)                                 # an empty plan covers nothing
    p = plan()
    assert TP.plan_current(p, RISKS, NFRS, WEB)
    assert not TP.plan_current(p, RISKS[:-1], NFRS, WEB)
    assert not TP.plan_current(p, RISKS, NFRS, dict(WEB, extra_checks=WEB["extra_checks"][:-1]))
    assert TP.derive_test_plan(PID, RISKS, NFRS, WEB).digest() == p.digest()   # deterministic


def test_profile_checks_must_match_the_executable_profile():
    """Proves AT-FR-VR-29 (component): Web/SaaS profile checks."""
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, RISKS, NFRS, dict(WEB, extra_checks=WEB["extra_checks"][:-1]))   # a check dropped
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, RISKS, NFRS, dict(WEB, extra_checks=WEB["extra_checks"] + ["vibes"]))
    with pytest.raises(ValidationError):
        TP.derive_test_plan(PID, RISKS, NFRS, dict(WEB, profile_id="cpp"))   # second profile is phase 2
    checks = {o.ref: o for o in plan().mandatory_checks()}
    assert set(checks) == set(WEB["extra_checks"]) and checks["browser-e2e"].environment == "browser"
    gate_items = {a["item"] for a in WEB["gate_additions"]}
    assert {o.gate_item for o in checks.values()} <= gate_items


# ------------------------------------------------------------------ missing environment fails, never skipped
def test_missing_e2e_environment_fails_the_check_and_the_gate():
    """Proves AT-FR-VR-29 (component): missing environment fails."""
    p = plan()
    no_browser = dict(ENV_ALL, browser=False)
    per = TP.profile_check_outcomes(p, no_browser, ALL_PASS)
    assert per["browser-e2e"] == ("FAIL", "ENVIRONMENT_UNAVAILABLE")
    assert per["accessibility-scan-wcag-2.2-aa"] == ("FAIL", "ENVIRONMENT_UNAVAILABLE")
    assert per["api-contract-tests"] == ("PASS", None)
    unreported = TP.profile_check_outcomes(p, {}, ALL_PASS)                   # environment not even reported
    assert all(v == ("FAIL", "ENVIRONMENT_UNAVAILABLE") for v in unreported.values())
    items = TP.profile_gate_evidence_outcomes(p, no_browser, ALL_PASS)
    assert items["WEB-FUN-1"] == "FAIL" and items["WEB-QLT-1"] == "FAIL" and items["WEB-SEC-2"] == "PASS"
    # the gate built from the real profile bundle: FAIL with the browser missing, PASS when everything ran
    eff = apply_profiles(_base_config(), [read_bundle(builtin_bundle_path("web-saas"))]).catalogue
    ctx = ApplicabilityContext("HIGH", {"CODE", "SCHEMA"}, compliance_regimes={"SOC2"}, deploy_targets={"staging"})

    def gate(outcomes):
        evs = tuple(ItemEvidence(f"evd_{n:03d}", "FUNCTIONALITY", i.id, outcomes.get(i.id, "PASS"), "CURRENT", True,
                                 "asmh-verification-controller") for n, i in enumerate(eff.items_of("FUNCTIONALITY")))
        return evaluate_gate(eff, GateRecords("FUNCTIONALITY", "PRE_STAGING_CHECKS", ctx, evs), NOW).state
    assert gate(TP.profile_gate_evidence_outcomes(p, no_browser, ALL_PASS)) == "FAIL"
    assert gate(TP.profile_gate_evidence_outcomes(p, ENV_ALL, ALL_PASS)) == "PASS"


def test_check_results_are_never_assumed():
    p = plan()
    per = TP.profile_check_outcomes(p, ENV_ALL, {"browser-e2e": "SKIPPED", "load-and-resilience": "FAIL",
                                                 "api-contract-tests": "pass", "multi-tenancy-isolation": None})
    assert per["browser-e2e"] == ("UNVERIFIABLE", "NO_RESULT") and per["api-contract-tests"][0] == "UNVERIFIABLE"
    assert per["load-and-resilience"] == ("FAIL", "CHECK_FAILED")
    assert per["asvs-derived-security-requirements"] == ("UNVERIFIABLE", "NO_RESULT")
    assert "NOT_" + "APPLICABLE" not in {v[0] for v in per.values()} and "SKIPPED" not in {v[0] for v in per.values()}
    items = TP.profile_gate_evidence_outcomes(p, ENV_ALL, {})
    assert set(items.values()) == {"UNVERIFIABLE"}


def _base_config():
    from tests.dev.test_config_and_capabilities import BASE
    return BASE
