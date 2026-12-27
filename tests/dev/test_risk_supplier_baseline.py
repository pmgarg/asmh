"""S1.17.5 risk register, supplier qualification, configuration baselines (FR-POL-13; LLD C04.7).
AT-FR-POL-13: a HIGH residual risk without acceptance fails the gate; an unqualified supplier is refused.
SR-25 feasibility: semantic test (mandatory constraints filter before weighted scoring)."""
from __future__ import annotations

import pytest

from asmh.core.interfaces import NotFound, PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.policy.approvals import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine
from asmh.policy.risk import (ARCH_DIMENSIONS, BASELINE_ITEMS, QUALIFICATION_FIELDS, ConfigurationBaselines,
                              RiskRegister, SupplierRegister, risk_binds, select_architecture)
from asmh.security.admission import OrgContext, admit
from asmh.security.ai_governance import ModelInventory
from tests.dev.test_ai_governance import PROFILE
from tests.dev.test_dependency_admission import DOC, ORG, dep, facts

PRJ = new_id("prj")
OWNER = {"id": "olivia", "kind": "human"}
OTHER = {"id": "sam", "kind": "human"}
AGENT = {"id": "builder", "kind": "agent_role"}
CTRL = {"id": "asmh-design-controller", "kind": "service"}
AT = "2026-12-12T00:00:00.000Z"


class Clock:
    def __init__(self):
        self.t = "2026-12-12T10:00:00.000Z"

    def __call__(self):
        return self.t


DIRECTORY = Directory({"olivia": {"kind": "human", "roles": ["owner"]}, "sam": {"kind": "human", "roles": ["owner"]},
                       "rob": {"kind": "human", "roles": ["reviewer"]}, "builder": {"kind": "agent_role"}})


@pytest.fixture
def clock():
    return Clock()


def _dt(clock):
    from datetime import datetime
    return lambda: datetime.fromisoformat(clock().replace("Z", "+00:00"))


@pytest.fixture
def engine(clock):
    g = ApprovalGuards(DIRECTORY, {"risk": risk_binds}, clock=_dt(clock))
    return TransitionEngine(InMemoryStateStore(),
                            guards={**g.guards(), **{n: dispatch_by_machine(n, ps)
                                                     for n, ps in g.machine_scoped().items()}}, effects={})


@pytest.fixture
def approvals(engine, clock):
    return ApprovalService(engine, clock=_dt(clock))


def granted(risks, approvals, key="R-1", by=OWNER):
    """The risk owner's GRANTED RISK_ACCEPTANCE of what the register holds now."""
    rid = risks.request_acceptance(approvals, key, requested_by=CTRL)
    approvals.grant(rid, by, approvals.record(rid)["binds_digest"])
    return rid


REQS = "sha256:" + "1" * 64


@pytest.fixture
def risks(engine, clock):
    r = RiskRegister(engine, project_id=PRJ, now=clock, directory=DIRECTORY, requirements_of=lambda view, pid: REQS)
    r.register(risk_key="R-1", title="tenant data leak via shared cache", source="THREAT_MODEL", owner=OWNER,
               likelihood="MEDIUM", impact="HIGH", treatment="MITIGATE", controls=["per-tenant cache keys"],
               evidence=["evd_01J00000000000000000000001"], residual="HIGH", review_date="2027-01-31T00:00:00Z",
               actor=AGENT)
    r.register(risk_key="R-2", title="slow CSV export", source="REQUIREMENT", owner=OTHER, likelihood="LOW",
               impact="LOW", treatment="ACCEPT", residual="LOW", review_date="2027-01-31T00:00:00Z", actor=OWNER)
    r.assess(scope="the export service", requirements=REQS, outcome="RISKS_IDENTIFIED", owner=OWNER, review_date="2028-01-01T00:00:00Z", actor=OWNER)
    return r


# ------------------------------------------------------------------------------------------------------- risks
def test_at_fr_pol_13_high_residual_without_acceptance_fails_the_gate(risks, approvals):
    """Proves AT-FR-POL-13 (register gate item): HIGH residual unaccepted FAILs."""
    g = risks.gate_item()
    assert g["status"] == "FAIL" and g["unaccepted"] == ["R-1"]
    risks.accept("R-1", actor=OWNER, approval_ref=granted(risks, approvals), rationale="mitigated to cache "
                 "keys; residual accepted until review")
    assert risks.gate_item() == {"item": "risk_register.high_residual_accepted", "status": "PASS", "unaccepted": [],
                                 "registered": 2, "unassessed": ""}


def test_acceptance_is_human_and_by_the_owner_only(risks):
    for actor in (AGENT, CTRL, OTHER):
        with pytest.raises(PolicyDenied):
            risks.accept("R-1", actor=actor, approval_ref="apr_x", rationale="x")
    with pytest.raises(ValidationError):
        risks.accept("R-1", actor=OWNER, approval_ref="", rationale="x")
    with pytest.raises(NotFound):
        risks.accept("R-9", actor=OWNER, approval_ref="apr_x", rationale="x")
    assert risks.gate_item()["status"] == "FAIL"


def test_mitigation_cannot_drop_its_controls(risks):
    with pytest.raises(ValidationError, match="controls"):
        risks.update("R-1", actor=AGENT, controls=[])


def test_change_after_acceptance_and_review_date_invalidate(risks, clock, approvals):
    risks.accept("R-1", actor=OWNER, approval_ref=granted(risks, approvals), rationale="ok")
    risks.update("R-1", actor=AGENT, treatment="ACCEPT")
    assert risks.gate_item()["status"] == "FAIL"                           # assessed content changed
    risks.update("R-1", actor=AGENT, treatment="MITIGATE")
    assert risks.gate_item()["status"] == "PASS"                           # back to the exact accepted content
    clock.t = "2027-02-01T00:00:00.000Z"
    assert risks.gate_item()["status"] == "FAIL"                           # review date passed
    with pytest.raises(PolicyDenied, match="review date"):
        risks.accept("R-1", actor=OWNER, approval_ref="apr_y", rationale="again")
    risks.update("R-1", actor=OWNER, review_date="2027-06-30T00:00:00Z")
    risks.accept("R-1", actor=OWNER, approval_ref=granted(risks, approvals), rationale="reviewed")
    assert risks.gate_item()["status"] == "PASS"
    risks.update("R-1", actor=OWNER, owner=OTHER)                          # new owner must accept again
    assert risks.gate_item()["status"] == "FAIL"


def test_only_a_registered_responsible_human_lowers_a_risk_or_names_its_owner(risks, engine, clock):
    """EV2-04: an agent, a service, an unregistered name and a human without the role may raise a risk, never lower
    it or hand it to somebody who then accepts it."""
    for actor in (AGENT, CTRL, {"id": "mallory", "kind": "human"}, {"id": "rob", "kind": "human"},
                  {"id": "olivia", "kind": "agent_role"}, {"id": "builder", "kind": "human"}):
        for change in ({"residual": "LOW"}, {"residual": "MEDIUM"}, {"likelihood": "LOW"}, {"impact": "LOW"},
                       {"owner": OTHER}, {"owner": {"id": "mallory", "kind": "human"}}):
            with pytest.raises(PolicyDenied):
                risks.update("R-1", actor=actor, **change)
    risks.update("R-2", actor=AGENT, residual="HIGH")                      # raising it is anyone's
    assert risks.gate_item()["unaccepted"] == ["R-1", "R-2"]
    with pytest.raises(PolicyDenied, match="not a registered human"):
        risks.update("R-1", actor=OWNER, owner={"id": "mallory", "kind": "human"})
    with pytest.raises(PolicyDenied):                                      # no directory: nobody is recognised
        RiskRegister(engine, project_id=PRJ, now=clock).update("R-1", actor=OWNER, residual="LOW")
    risks.update("R-1", actor=OWNER, residual="LOW")
    risks.update("R-2", actor=OTHER, residual="LOW")
    assert risks.gate_item()["status"] == "PASS"
    risks.update("R-1", actor=AGENT, residual="HIGH")
    assert risks.gate_item()["unaccepted"] == ["R-1"]
    risks.update("R-1", actor=OWNER, residual="LOW")                       # the same change again takes effect again
    assert risks.gate_item()["status"] == "PASS"


def test_an_acceptance_needs_the_owners_granted_approval_of_this_assessment(risks, approvals, clock):
    """EV2-04: approval_ref ABSENT, not decided, denied, by another human, of another risk or of an older assessment is
    refused; a grant that is revoked later stops counting."""
    def refused(ref, why):
        with pytest.raises(PolicyDenied, match=why):
            risks.accept("R-1", actor=OWNER, approval_ref=ref, rationale="x")
    refused("anything", "does not exist")
    open_ = risks.request_acceptance(approvals, "R-1", requested_by=CTRL)
    refused(open_, "REQUESTED, not GRANTED")
    approvals.deny(open_, OWNER)
    refused(open_, "DENIED, not GRANTED")
    refused(granted(risks, approvals, by=OTHER), "not decided by the risk's owner")
    refused(granted(risks, approvals, "R-2", by=OTHER), "not a RISK_ACCEPTANCE of this risk")
    old = granted(risks, approvals)
    risks.update("R-1", actor=AGENT, controls=["per-tenant cache keys", "tenant id in every key"])
    refused(old, "another assessment")
    assert risks.gate_item()["status"] == "FAIL"
    good = granted(risks, approvals)
    risks.accept("R-1", actor=OWNER, approval_ref=good, rationale="ok")
    assert risks.gate_item()["status"] == "PASS"
    approvals.revoke(good, OWNER)
    assert risks.gate_item()["status"] == "FAIL"


def test_register_validation(risks, engine, clock):
    base = dict(title="t", source="RESEARCH", owner=OWNER, likelihood="LOW", impact="LOW", treatment="AVOID",
                residual="LOW", review_date="2027-01-01T00:00:00Z", actor=AGENT)
    for bad in ({"owner": AGENT}, {"source": "GUESS"}, {"residual": "CRITICAL"}, {"treatment": "IGNORE"},
                {"treatment": "MITIGATE"}, {"review_date": "soon"}):
        with pytest.raises(ValidationError):
            risks.register(risk_key="R-x", **{**base, **bad})
    with pytest.raises(PolicyDenied):
        risks.register(risk_key="R-1", **base)
    with pytest.raises(PolicyDenied):
        risks.register(risk_key="R-y", **{**base, "actor": {}})
    with pytest.raises(ValidationError):
        risks.update("R-2", actor=OWNER, acceptance={"by": OWNER})
    other = RiskRegister(engine, project_id=new_id("prj"), now=clock)
    assert other.entries() == [] and other.gate_item()["unassessed"] == "nobody assessed the risks of this project"
    assert [e["risk_key"] for e in risks.entries()] == ["R-1", "R-2"]


# --------------------------------------------------------------------------------------------------- suppliers
def qrec(identity):
    return {"identity": identity, "licence": "commercial API terms", "security_posture": "SOC 2 Type II",
            "sla": "99.9%", "data_terms": "no training on API data", "conformance_results": ["probe:sha256:" + "a" * 64]}


def test_at_fr_pol_13_unqualified_supplier_is_refused(engine):
    """Proves AT-FR-POL-13: an unqualified supplier is refused."""
    s = SupplierRegister(engine, project_id=PRJ)
    with pytest.raises(PolicyDenied, match="not qualified"):  # AT-FR-POL-13: NEGATIVE unqualified-supplier-refused
        s.require("MODEL", "api.anthropic.com")
    s.qualify(kind="MODEL", identity="api.anthropic.com", record=qrec("api.anthropic.com"), actor=OWNER, at=AT)
    s.require("MODEL", "api.anthropic.com")
    with pytest.raises(PolicyDenied):
        s.require("TOOL", "api.anthropic.com")                             # qualification is per kind
    s.revoke(kind="MODEL", identity="api.anthropic.com", reason="data terms changed", actor=OWNER, at=AT)
    with pytest.raises(PolicyDenied, match="REVOKED"):
        s.require("MODEL", "api.anthropic.com")


def test_supplier_qualification_needs_a_human_and_a_complete_record(engine):
    s = SupplierRegister(engine, project_id=PRJ)
    with pytest.raises(PolicyDenied):
        s.qualify(kind="TOOL", identity="opa", record=qrec("opa"), actor=AGENT, at=AT)
    for f in QUALIFICATION_FIELDS:
        with pytest.raises(ValidationError):
            s.qualify(kind="TOOL", identity="opa", record={**qrec("opa"), f: ""}, actor=OWNER, at=AT)
    with pytest.raises(ValidationError):
        s.qualify(kind="TOOL", identity="opa", record=qrec("cosign"), actor=OWNER, at=AT)
    with pytest.raises(ValidationError):
        s.qualify(kind="SAAS", identity="opa", record=qrec("opa"), actor=OWNER, at=AT)
    with pytest.raises(PolicyDenied):
        s.revoke(kind="TOOL", identity="opa", reason="x", actor=CTRL, at=AT)
    with pytest.raises(NotFound):
        s.revoke(kind="TOOL", identity="opa", reason="x", actor=OWNER, at=AT)
    assert not SupplierRegister(engine, project_id=new_id("prj")).qualified("TOOL", "opa")


def test_dependency_admission_refuses_an_unqualified_package_supplier(engine):
    s = SupplierRegister(engine, project_id=PRJ)
    org = OrgContext(**{**ORG.__dict__, "suppliers": s})
    a = admit(dep(), facts(), org, DOC)
    assert a.decision == "DENY" and a.rules == ("UNQUALIFIED_SUPPLIER",)
    s.qualify(kind="PACKAGE", identity="pypi:pypi-proxy", record=qrec("pypi:pypi-proxy"), actor=OWNER, at=AT)
    assert admit(dep(), facts(), org, DOC).decision == "ALLOW"


def test_model_inventory_refuses_a_model_from_an_unqualified_supplier(engine):
    s = SupplierRegister(engine, project_id=PRJ)
    inv = ModelInventory(engine, PROFILE, project_id=PRJ, suppliers=s)
    inv.inventory(provider="api.anthropic.com", model_id="claude-haiku-5-5", limitations=["text only"],
                  risk_classes=["LOW"], owner=OWNER, actor=OWNER)
    with pytest.raises(PolicyDenied, match="not qualified"):
        inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="v1", evidence=["p"],
                    actor=OWNER, at=AT)
    s.qualify(kind="MODEL", identity="api.anthropic.com", record=qrec("api.anthropic.com"), actor=OWNER, at=AT)
    inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="v1", evidence=["p"],
                actor=OWNER, at=AT)
    inv.require(provider="api.anthropic.com", model_id="claude-haiku-5-5", observed_version="v1", risk_class="LOW")
    s.revoke(kind="MODEL", identity="api.anthropic.com", reason="terms", actor=OWNER, at=AT)
    with pytest.raises(PolicyDenied, match="REVOKED"):
        inv.require(provider="api.anthropic.com", model_id="claude-haiku-5-5", observed_version="v1",
                    risk_class="LOW")


# --------------------------------------------------------------------------------------------------- baselines
ITEMS = {"code_commit": "a" * 40, "requirement_versions": {"req_01J00000000000000000000001": 3},
         "compilation": "sha256:" + "1" * 64, "dependency_lock": "sha256:" + "2" * 64,
         "policy_bundle_version": "1.0.0-phase1.2", "environment_definitions": {"runner": "sha256:" + "3" * 64},
         "tool_versions": {"opa": "1.4.2", "cosign": "2.5.0"}}


def test_baseline_covers_every_item_together(engine):
    b = ConfigurationBaselines(engine, project_id=PRJ)
    for k in BASELINE_ITEMS:
        with pytest.raises(ValidationError):
            b.record({x: v for x, v in ITEMS.items() if x != k}, actor=CTRL)
    with pytest.raises(ValidationError):
        b.record({**ITEMS, "notes": "x"}, actor=CTRL)
    with pytest.raises(PolicyDenied):
        b.record(ITEMS, actor=AGENT)
    assert b.current() is None


def test_any_item_change_creates_a_new_baseline_and_stales_bound_evidence(engine):
    b = ConfigurationBaselines(engine, project_id=PRJ)
    first = b.record(ITEMS, actor=CTRL)
    assert b.record(dict(ITEMS), actor=CTRL)["digest"] == first["digest"]     # identical: no new baseline
    evidence_bound_to = first["digest"]
    for k, v in (("dependency_lock", "sha256:" + "9" * 64), ("tool_versions", {"opa": "1.4.3", "cosign": "2.5.0"}),
                 ("requirement_versions", {"req_01J00000000000000000000001": 4})):
        prev = b.current()
        new = b.record({**prev["items"], k: v}, actor=CTRL)
        assert new["digest"] != prev["digest"] and new["supersedes"] == prev["digest"] and new["changed"] == [k]
        assert new["sequence"] == prev["sequence"] + 1
    assert not b.is_current(evidence_bound_to) and b.is_current(b.current()["digest"])
    assert b.get(evidence_bound_to)["items"] == ITEMS
    with pytest.raises(NotFound):
        b.get("sha256:" + "0" * 64)


# --------------------------------------------------------------------------------------------- SR-25 semantics
def alt(name, values, feasibility=(), evidence=True):
    return {"name": name, "feasibility": list(feasibility),
            "dimensions": [{"dimension": d, "value": values.get(d, 1.0), "evidence": ["e"] if evidence else []}
                           for d in ARCH_DIMENSIONS]}


def ok(cid):
    return {"constraint_id": cid, "mandatory": True, "verdict": "PASS", "evidence": ["chk_1"]}


def test_sr25_mandatory_feasibility_filters_before_weighted_scoring():
    """Proves AT-FR-POL-13: SR-25 feasibility semantic test."""
    cheap = alt("embedded", {"COST": 9.0}, [ok("SEC-1"), {"constraint_id": "RES-EU", "mandatory": True,
                                                            "verdict": "FAIL", "evidence": ["chk_2"]}])
    unknown = alt("serverless", {"COST": 8.0}, [ok("SEC-1"), {"constraint_id": "RES-EU", "mandatory": True,
                                                              "verdict": "UNKNOWN", "evidence": []}])
    claimed = alt("claimed", {"COST": 7.0}, [{"constraint_id": "RES-EU", "mandatory": True, "verdict": "PASS"}])
    plain = alt("postgres", {"COST": 2.0}, [ok("SEC-1"), ok("RES-EU"),
                                           {"constraint_id": "NICE", "mandatory": False, "verdict": "FAIL"}])
    sat = {"embedded": 1.0, "serverless": 1.0, "claimed": 1.0, "postgres": 1.0}
    r = select_architecture({"alternatives": [cheap, unknown, claimed, plain]}, sat)
    assert r["selected"] == "postgres" and r["eligible"] == ["postgres"]  # AT-FR-POL-13: POSITIVE sr25-only-the-feasible-alternative-is-ranked-and-selected
    assert set(r["ineligible"]) == {"embedded", "serverless", "claimed"}  # AT-FR-POL-13: NEGATIVE sr25-infeasible-alternatives-ineligible-whatever-their-score
    assert "without evidence" in r["ineligible"]["claimed"][0]


def test_sr25_coverage_ties_and_no_eligible():
    a, b = alt("a", {"COST": 5.0}), alt("b", {"COST": 5.0})
    assert select_architecture({"alternatives": [a, b]}, {"a": 1.0, "b": 1.0})["selected"] == "HUMAN_TIEBREAK"
    r = select_architecture({"alternatives": [a, b]}, {"a": 0.9, "b": 1.0})
    assert r["selected"] == "b" and "a" in r["ineligible"]
    lying = alt("c", {"REQUIREMENT_SATISFACTION": 1.0})
    assert select_architecture({"alternatives": [lying]}, {"c": 0.5})["selected"] == "NO_ELIGIBLE_ALTERNATIVE"
    partial = {"name": "d", "dimensions": [{"dimension": "COST", "value": 1.0, "evidence": ["e"]}]}
    no_ev = alt("e", {}, evidence=False)
    nan = alt("f", {"COST": float("nan")})
    r = select_architecture({"alternatives": [partial, no_ev, nan]}, {"d": 1.0, "e": 1.0, "f": 1.0})
    assert r["selected"] == "NO_ELIGIBLE_ALTERNATIVE" and set(r["ineligible"]) == {"d", "e", "f"}
    w = {d: 0 for d in ARCH_DIMENSIONS} | {"SECURITY": 1}
    r = select_architecture({"weights": w, "alternatives": [alt("x", {"SECURITY": 3.0, "COST": 0.0}),
                                                             alt("y", {"SECURITY": 2.0, "COST": 9.0})]},
                            {"x": 1.0, "y": 1.0})
    assert r["selected"] == "x"
    for bad in ({"VIBES": 1}, {"COST": -1}, {"COST": float("inf")}):
        with pytest.raises(ValidationError):
            select_architecture({"weights": bad, "alternatives": [a]}, {"a": 1.0})
