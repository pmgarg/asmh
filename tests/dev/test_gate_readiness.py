"""S1.11.3 version-bound approvals and release readiness (FR-GT-05, FR-GT-06; AT-FR-GT-05, AT-FR-GT-06; LLD C14.3;
K3 section 7; K2 approval A04, waiver W05, release L03/L08)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import ValidationError
from asmh.gates.api import (GATE_STATES, ApplicabilityContext, CurrentVersions, ItemEvidence,
                            VersionChange, binding_problems, binds_digest, core_catalogue,
                            evaluate_release, production_readiness, stale_on_change, staging_readiness)
from asmh.gates.evaluator import RELEASE_ORDER

CAT = core_catalogue()
NOW = "2026-12-12T10:00:00Z"
REL = "rel_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
ART = "sha256:" + "a" * 64
EVD = "evd_01J00000000000000000000001"
POL = "sha256:" + "b" * 64
CUR = CurrentVersions({REQ: 2}, {ART}, {EVD}, POL)
CTX = ApplicabilityContext("MEDIUM", {"CODE"})          # COMPLIANCE, DATA, OPERATIONS not applicable


def approval(kind="STAGING_DEPLOY", state="GRANTED", target=REL, binds=None, rid="apr_01J00000000000000000000001",
             record_type="APPROVAL"):
    b = binds if binds is not None else {"requirement_versions": [{"id": REQ, "version": 2}], "artifact_digests": [ART],
                                         "evidence_ids": [EVD], "policy_bundle_digest": POL}
    r = {"id": rid, "version": 1, "project_id": "prj_01J00000000000000000000001", "data_class": "EVIDENCE_AUDIT",
         "created_at": "2026-12-12T09:00:00Z", "created_by": {"id": "u-req", "kind": "human"},
         "record_type": record_type, "kind": kind if record_type == "APPROVAL" else "WAIVER", "state": state,
         "scope": {"action": kind.lower(), "target": target}, "binds": b, "binds_digest": binds_digest(b),
         "required_role": "owner", "expires_at": "2026-12-30T00:00:00Z"}
    if state in ("GRANTED", "ACTIVE", "DENIED", "REVOKED"):
        r.update(approver={"id": "u-owner", "kind": "human"}, decided_at="2026-12-12T09:30:00Z")
    if record_type == "WAIVER":
        r["waiver"] = {"gate": "REGRESSION", "items": ["RGR-1"], "authority": "owner", "reason": "r",
                       "risk_accepted": "x", "compensating_controls": ["c"]}
    return r


def ev(item, gate=None, outcome="PASS", status="CURRENT"):
    g = gate or next(i.gate for i in CAT.items if i.id == item)
    return ItemEvidence(f"evd_{item.replace('-', '')}", g, item, outcome, status, True, "asmh-verification-controller")


def evals(release_state="PRE_STAGING_CHECKS", ctx=CTX, override=None):
    per = {g: {"evidence": [ev(i.id, g) for i in CAT.items_of(g)]} for g in CAT.gates}
    for g, kw in (override or {}).items():
        per[g] = kw
    return evaluate_release(CAT, release_state, ctx, per, NOW)


SCOPE = {"REQ-1/AC-1": ev("FUN-1")}


# ------------------------------------------------------------------------------------------------ FR-GT-05
def test_binds_digest_is_canonical():
    a = {"artifact_digests": [ART, "sha256:" + "c" * 64], "evidence_ids": [EVD]}
    b = {"evidence_ids": [EVD], "artifact_digests": ["sha256:" + "c" * 64, ART]}
    assert binds_digest(a) == binds_digest(b)
    with pytest.raises(ValidationError):
        binds_digest({"something_else": []})


@pytest.mark.parametrize("change,why", [
    (VersionChange(requirements={REQ: 3}), "requirement"),
    (VersionChange(artifacts_replaced={ART}), "artifact"),
    (VersionChange(evidence_not_current={EVD}), "evidence"),
    (VersionChange(policy_bundle_digest="sha256:" + "d" * 64), "policy"),
])
def test_changing_any_bound_version_marks_approvals_and_waivers_stale(change, why):
    """Proves AT-FR-GT-05 (component): a change of ANY bound version (requirement, artifact, evidence, policy) marks the bound approvals STALE (A04) and waivers (W05)."""
    recs = [approval(state="GRANTED"), approval(state="REQUESTED", rid="apr_01J00000000000000000000002"),
            approval(state="ACTIVE", record_type="WAIVER", rid="apr_01J00000000000000000000003"),
            approval(state="DENIED", rid="apr_01J00000000000000000000004"),
            approval(binds={"artifact_digests": ["sha256:" + "e" * 64]}, rid="apr_01J00000000000000000000005")]
    marks = stale_on_change(recs, change)
    assert [(m.record_id[-1], m.transition) for m in marks] == [("1", "A04"), ("2", "A04"), ("3", "W05")]
    assert all(why in m.reasons[0] for m in marks)


def test_unchanged_versions_mark_nothing_and_binding_problems_explain():
    assert stale_on_change([approval()], VersionChange(requirements={REQ: 2})) == []
    assert binding_problems(approval(), CUR) == []
    moved = CurrentVersions({REQ: 3}, set(), set(), "sha256:" + "f" * 64)
    assert len(binding_problems(approval(), moved)) == 4
    tampered = approval()
    tampered["binds"] = {**tampered["binds"], "artifact_digests": ["sha256:" + "9" * 64]}
    assert any("binds_digest" in p for p in binding_problems(tampered, CUR))


# ------------------------------------------------------------------------------------------------ FR-GT-06 staging
def test_staging_ready_only_with_gates_scope_and_authorisation():
    e = evals()
    assert staging_readiness(CAT, REL, e, required_scope=SCOPE, scope_evidence=SCOPE, current=CUR,  # AT-FR-GT-06: POSITIVE complete-pre-staging-combination-ready-for-staging
                             staging_approval=approval()).ready
    assert e["OPERATIONS"].state == "NOT_APPLICABLE"            # PRODUCTION gates never block staging


@pytest.mark.parametrize("state", [s for s in GATE_STATES if s not in ("PASS", "WAIVED", "NOT_APPLICABLE")])
@pytest.mark.parametrize("gate", [g for g, s in CAT.gates.items() if s["stage"] == "PRE_STAGING"
                                  and s["applicability"] == "always"])
def test_staging_refused_when_any_pre_staging_gate_is_not_passing(gate, state):
    """Proves AT-FR-GT-06: staging is refused when any applicable PRE_STAGING gate is PENDING, FAIL, BLOCKED or STALE."""
    kw = {"PENDING": {"evidence": []}, "FAIL": {"evidence": [ev(i.id, gate, "FAIL") for i in CAT.items_of(gate)]},
          "BLOCKED": {"blocked_inputs": ["x"]},
          "STALE": {"evidence": [ev(i.id, gate) for i in CAT.items_of(gate)], "stale_bindings": ["x"]}}[state]
    e = evals(override={gate: kw})
    assert e[gate].state == state
    r = staging_readiness(CAT, REL, e, required_scope=SCOPE, scope_evidence=SCOPE, current=CUR,
                          staging_approval=approval())
    assert not r.ready and any(gate in x for x in r.reasons)  # AT-FR-GT-06: NEGATIVE staging-refused-non-passing-pre-staging-gate


AUTH_CASES = {
    "no approval": dict(staging_approval=None),
    "stale approval": dict(staging_approval=approval(state="STALE")),
    "requested only": dict(staging_approval=approval(state="REQUESTED")),
    "revoked": dict(staging_approval=approval(state="REVOKED")),
    "wrong kind": dict(staging_approval=approval(kind="RELEASE")),
    "other release": dict(staging_approval=approval(target="rel_01J00000000000000000000009")),
    "bound requirement moved": dict(staging_approval=approval(binds={"requirement_versions": [{"id": REQ, "version": 1}]})),
    "policy DENY": dict(staging_policy_decision={"decision_id": "d1", "decision": "DENY", "reasons": ["no"],
                                                 "params_digest": POL, "bundle": {"version": "1", "digest": POL}},
                        expected_params_digest=POL),
    "ALLOW for other params": dict(staging_policy_decision={"decision_id": "d1", "decision": "ALLOW", "reasons": ["ok"],
                                                            "params_digest": ART, "bundle": {"version": "1", "digest": POL}},
                                   expected_params_digest=POL),
}


@pytest.mark.parametrize("case", sorted(AUTH_CASES))
def test_staging_refused_without_current_authorisation(case):
    """Proves AT-FR-GT-06: staging is refused without a current authorisation (no, stale, requested, revoked, wrong-kind, other-release or moved approval; policy DENY or ALLOW for other params)."""
    r = staging_readiness(CAT, REL, evals(), required_scope=SCOPE, scope_evidence=SCOPE, current=CUR,
                          **AUTH_CASES[case])
    assert not r.ready and any("staging authorisation" in x for x in r.reasons)  # AT-FR-GT-06: NEGATIVE staging-refused-without-current-authorisation


def test_staging_allowed_by_policy_allow_for_this_release():
    allow = {"decision_id": "d1", "decision": "ALLOW", "reasons": ["autonomy matrix"], "params_digest": POL,
             "bundle": {"version": "1", "digest": POL}}
    assert staging_readiness(CAT, REL, evals(), required_scope=SCOPE, scope_evidence=SCOPE, current=CUR,
                             staging_policy_decision=allow, expected_params_digest=POL).ready


@pytest.mark.parametrize("scope_ev", [{}, {"REQ-1/AC-1": ev("FUN-1", status="STALE")},
                                      {"REQ-1/AC-1": ev("FUN-1", outcome="FAIL")},
                                      {"REQ-1/AC-1": replace(ev("FUN-1"), signature_verified=False)}])
def test_staging_refused_without_current_scope_evidence(scope_ev):
    """Proves AT-FR-GT-06: staging is refused without current, passing, signed scope evidence."""
    r = staging_readiness(CAT, REL, evals(), required_scope=SCOPE, scope_evidence=scope_ev, current=CUR,
                          staging_approval=approval())
    assert not r.ready  # AT-FR-GT-06: NEGATIVE staging-refused-without-scope-evidence


# ------------------------------------------------------------------------------------------------ FR-GT-06 production
CTX_PROD = ApplicabilityContext("MEDIUM", {"CODE"}, deploy_targets={"staging", "production"})
L5 = [ItemEvidence("evd_01J000000000000000000000L5", "OPERATIONS", "OPS-1", "PASS", "CURRENT", True,
                   "asmh-verification-controller")]


def test_production_ready_only_with_all_gates_l5_evidence_and_current_release_approval():
    """Proves AT-FR-GT-06: production is refused with a missing, STALE or wrong-kind RELEASE approval, missing or STALE level 5 evidence, or a moved bound version."""
    e = evals("STAGING_VERIFIED", CTX_PROD)
    assert e["OPERATIONS"].state == "PASS"
    rel = approval(kind="RELEASE")
    assert production_readiness(CAT, REL, e, current=CUR, release_approval=rel, staging_level5_evidence=L5).ready  # AT-FR-GT-06: POSITIVE complete-combination-ready-for-production
    for bad in (dict(release_approval=None), dict(release_approval=approval(kind="RELEASE", state="STALE")),
                dict(release_approval=approval(kind="STAGING_DEPLOY")),
                dict(release_approval=rel, staging_level5_evidence=[]),
                dict(release_approval=rel, staging_level5_evidence=[replace(L5[0], status="STALE")])):
        kw = {"staging_level5_evidence": L5, **bad}
        assert not production_readiness(CAT, REL, e, current=CUR, **kw).ready, bad  # AT-FR-GT-06: NEGATIVE production-refused-without-current-release-approval-or-l5
    stale_cur = CurrentVersions({REQ: 3}, {ART}, {EVD}, POL)          # a bound requirement moved after approval
    assert not production_readiness(CAT, REL, e, current=stale_cur, release_approval=rel,  # AT-FR-GT-06: NEGATIVE production-refused-after-bound-version-moved
                                     staging_level5_evidence=L5).ready


def test_production_refused_when_a_production_gate_is_pending_or_failing():
    """Proves AT-FR-GT-06: production is refused when a PRODUCTION gate is PENDING or FAIL."""
    for kw in ({"evidence": []}, {"evidence": [ev(i.id, "OPERATIONS", "FAIL") for i in CAT.items_of("OPERATIONS")]}):
        e = evals("STAGING_VERIFIED", CTX_PROD, override={"OPERATIONS": kw})
        r = production_readiness(CAT, REL, e, current=CUR, release_approval=approval(kind="RELEASE"),
                                 staging_level5_evidence=L5)
        assert not r.ready and any("OPERATIONS" in x for x in r.reasons)  # AT-FR-GT-06: NEGATIVE production-refused-pending-or-failing-gate


def test_missing_gate_evaluation_is_not_ready():
    """Proves AT-FR-GT-06: a release with a gate never evaluated is refused."""
    e = dict(evals())
    del e["SECURITY"]
    assert not staging_readiness(CAT, REL, e, required_scope=SCOPE, scope_evidence=SCOPE, current=CUR,  # AT-FR-GT-06: NEGATIVE staging-refused-unevaluated-gate
                                 staging_approval=approval()).ready


def test_evidence_states_are_reachable_before_the_gate_is_required():
    """CHK-11 restated on the catalogue the evaluator uses: PRE_STAGING evidence exists before STAGING_AUTHORIZED
    (L03), PRODUCTION evidence before READY_FOR_PRODUCTION_APPROVAL (L08)."""
    need = {"PRE_STAGING": "STAGING_AUTHORIZED", "PRODUCTION": "READY_FOR_PRODUCTION_APPROVAL"}
    for g, spec in CAT.gates.items():
        first = min(RELEASE_ORDER.index(s) for s in spec["evidence_states"])
        assert first < RELEASE_ORDER.index(need[spec["stage"]]), g
