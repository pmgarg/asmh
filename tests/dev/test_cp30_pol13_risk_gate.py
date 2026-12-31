"""Checkpoint 30 worker D3, owner decision 5/6 list item 6 (FR-POL-13, AT-FR-POL-13 clause 1): "a HIGH residual risk
without acceptance fails the gate". The register's check (asmh.policy.risk) existed but no gate item of the approved
catalogue carried it. The gate-item overlay (runtime copy asmh/core/overlays/CR-0041.gate-high-residual-risk.json,
governance copy .../phase1-ws-a/cp30/CR-0041.gate-high-residual-risk.json) adds SECURITY item SEC-RSK-1 (mandatory,
non-waivable) decided by the controller check `risk_register.high_residual_accepted` over the project's committed risk
records; ControlPlane.gates() composes it into every project's gate service (whatever catalogue it is given) and the
pure evaluator decides it from the check result only (evidence and waivers never decide it).

TRUST ANCHORS (what the marked assertions trust):
* the risk records (`record:risk`, project-scoped) committed through the plane's TransitionEngine: written by
  asmh.policy.risk.RiskRegister (register/raise by an authenticated caller; lower only by a registered human; accept
  only by the risk's human owner through a GRANTED RISK_ACCEPTANCE approval);
  any in-process component holding the engine can also put_record (class-level residual of every controller record,
  named in the report, not corrected here);
* the overlay's runtime copy inside the package (written by a reviewed commit; its governance copy is byte-identical);
  the applier checks it names the frozen gates.yaml by sha256 and version and adds only the one known check item,
  mandatory and non-waivable.
Probes: ABSENT (no register: PASS by design; overlay file absent: catalogue refused), EMPTY (acceptance {} or an empty
overlay: FAIL / refused), OLDER COPY (an acceptance of an earlier assessment re-attached after a change: FAIL; an
overlay naming another gates.yaml: refused), ALTERED TOGETHER WITH ITS OWN METADATA (residual raised with the
acceptance's assessed digest recomputed but by a non-owner: FAIL; overlay item made waivable: refused), ALTERNATE
PATH/ROOT (another project's accepted risk, a catalogue passed explicitly to ControlPlane.gates, evidence naming the
item: none decides it)."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, new_id
from asmh.gates.api import ApplicabilityContext, GateInputs, core_catalogue
from asmh.policy.risk import _assessed, _key_id
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence

OWNER = {"id": "olivia", "kind": "human"}
OTHER = {"id": "rita", "kind": "human"}
AGENT = {"id": "builder-1", "kind": "agent_role"}
REVIEW = "2027-06-30T00:00:00Z"
ITEM = "SEC-RSK-1"


@pytest.fixture
def gate_evidence_store(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


def _sec_evidence(pid, item, outcome="PASS"):
    rec = gate_evidence(pid, item, outcome)
    rec["subject"]["gate_item"]["gate"] = "SECURITY"
    return rec


def _plane(ev, catalogue=None):
    """A project on the production ControlPlane (tests.dev.test_integration_flow.Platform -> ControlPlane) with D's
    gate service over B's signed evidence store, every frozen SECURITY item backed by CURRENT signed PASS evidence."""
    p = IF.Platform(InMemoryStateStore(), evidence=ev)
    IF.to_requirements(p)
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inputs = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                        required_artifacts=GART)
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs, evidence_store=ev.store(p.prj), catalogue=catalogue)
    for item in ("SEC-1", "SEC-2"):
        ev.store(p.prj).append_evidence(ev.producer.produce(_sec_evidence(p.prj, item)))
    risks = p.cp.risk_register(p.prj)
    risks.approvals = p.cp.approvals
    return p, svc, risks


def _requirements(risks):
    from asmh.core.api import ReadView
    with risks.engine.store.read() as u:
        return risks.requirements_of(ReadView(u), risks.project_id)


def _assess(register, **changes):
    """A registered human's assessment of the project's risks as the register holds them now (CR-0089)."""
    return register.assess(**{"scope": "the product and its deployment", "requirements": _requirements(register), "owner": OWNER, "actor": OWNER,
                           "outcome": "RISKS_IDENTIFIED" if register.entries() else "NO_RISK_IDENTIFIED", "review_date": REVIEW, **changes})


def _register(risks, key="R-1", residual="HIGH", owner=OWNER):
    e = risks.register(risk_key=key, title="session tokens leak through logs", source="THREAT_MODEL",
                       owner=owner, likelihood="MEDIUM", impact="HIGH", treatment="MITIGATE",
                       controls=["CTL-LOG-REDACT"], residual=residual, review_date=REVIEW, actor=AGENT)
    _assess(risks)
    return e


def _accept(risks, key="R-1", actor=OWNER):
    ref = risks.request_acceptance(risks.approvals, key, requested_by=AGENT)
    if actor["kind"] == "human":
        risks.approvals.grant(ref, OWNER, risks.approvals.record(ref)["binds_digest"])
    return risks.accept(key, actor=actor, approval_ref=ref,
                        rationale="redaction verified; residual accepted until review")


REL = "rel_01J00000000000000000000001"


def _gate(svc):
    return svc.current(REL, "SECURITY")


# ------------------------------------------------------------------ AT-FR-POL-13 clause 1 on the composed gate
def test_cp30_pol13_an_unaccepted_high_residual_risk_fails_the_composed_security_gate(gate_evidence_store):
    """Proves AT-FR-POL-13 clause 1 (negative): with every frozen SECURITY item backed by signed PASS evidence, the gate
    passes while the register holds no
    HIGH residual risk, and FAILS (SEC-RSK-1 failing, non-waivable) as soon as an unaccepted HIGH residual risk is
    registered. Before checkpoint 30 the gate had no such item and stayed PASS."""
    p, svc, risks = _plane(gate_evidence_store)
    ev = _gate(svc)                                                        # a register nobody assessed shows nothing (CR-0089)
    assert ev.state == "FAIL" and ev.failing_items == [ITEM] or ev.failing_items == (ITEM,), ev.reasons
    assert "nobody assessed the risks" in str(next(o.notes for o in ev.items if o.item == ITEM))
    _assess(risks)                                                         # assessed and empty: fine
    ev = _gate(svc)
    assert ev.state == "PASS" and "none was identified" in str(next(o.notes for o in ev.items if o.item == ITEM))
    _register(risks)
    ev = _gate(svc)
    assert ev.state == "FAIL" and ITEM in ev.failing_items, ev.reasons  # AT-FR-POL-13: NEGATIVE unaccepted-high-residual-risk-fails-the-composed-gate
    assert any("non-waivable" in r and ITEM in r for r in ev.reasons)
    assert svc.status(REL)["gates"]["SECURITY"]["state"] == "FAIL"   # recorded (G05)


def test_cp30_pol13_acceptance_by_the_risk_owner_passes_the_gate(gate_evidence_store):
    """Proves AT-FR-POL-13 clause 1 (positive): the risk owner's current acceptance makes SEC-RSK-1 PASS and the composed
    SECURITY gate passes."""
    p, svc, risks = _plane(gate_evidence_store)
    _register(risks)
    assert _gate(svc).state == "FAIL"
    _accept(risks)
    ev = _gate(svc)
    assert ev.state == "PASS" and ITEM not in ev.failing_items, ev.reasons  # AT-FR-POL-13: POSITIVE owner-accepted-high-residual-risk-passes-the-gate
    item = next(o for o in ev.items if o.item == ITEM)
    assert item.result == "PASS" and item.mandatory and not item.waivable


def test_cp30_pol13_acceptance_by_anyone_but_the_owner_fails_the_gate(gate_evidence_store):
    """Proves AT-FR-POL-13 clause 1 (negative): a non-owner, an agent or a service cannot accept (refused); a record
    whose acceptance names another human, with
    the assessed digest recomputed to match (ALTERED TOGETHER WITH ITS OWN METADATA), still fails the gate."""
    p, svc, risks = _plane(gate_evidence_store)
    _register(risks)
    for actor in (OTHER, AGENT, {"id": "asmh-design-controller", "kind": "service"}):
        with pytest.raises(PolicyDenied):
            _accept(risks, actor=actor)
    assert _gate(svc).state == "FAIL"
    e = risks.get("R-1")
    e["acceptance"] = {"by": dict(OTHER), "approval_ref": "apr_01J00000000000000000000009", "rationale": "not mine",
                       "at": p.clock.iso(), "assessed_digest": _assessed(e), "residual": "HIGH"}
    rid = _key_id(p.prj, "risk", "R-1")
    with p.eng.store.read() as u:
        ver = u.projections.get("record:risk", rid).version
    p.eng.put_record("risk", rid, e, project_id=p.prj, actor=OTHER, idempotency_key="forged", expected_version=ver)
    ev = _gate(svc)
    assert ev.state == "FAIL" and ITEM in ev.failing_items, ev.reasons  # AT-FR-POL-13: NEGATIVE acceptance-by-someone-else-fails-the-gate


def test_cp30_pol13_medium_residual_risk_does_not_affect_the_gate(gate_evidence_store):
    p, svc, risks = _plane(gate_evidence_store)
    _register(risks, "R-2", residual="MEDIUM")
    _register(risks, "R-3", residual="LOW")
    ev = _gate(svc)
    assert ev.state == "PASS"
    assert next(o for o in ev.items if o.item == ITEM).result == "PASS"
    _register(risks, "R-4", residual="HIGH")                               # the HIGH one alone decides
    assert _gate(svc).state == "FAIL"


def test_cp30_pol13_a_stale_acceptance_after_the_risk_changed_fails_the_gate(gate_evidence_store):
    """Proves AT-FR-POL-13 clause 1 (negative): an acceptance binds the assessed content: a later change (residual,
    controls, owner) makes it not current, and
    re-attaching the earlier acceptance to the changed record (OLDER COPY) does not revive it."""
    p, svc, risks = _plane(gate_evidence_store)
    _register(risks)
    _accept(risks)
    assert _gate(svc).state == "PASS"
    old = risks.get("R-1")["acceptance"]
    risks.update("R-1", actor=AGENT, controls=["CTL-LOG-REDACT", "CTL-TOKEN-ROTATE"], likelihood="HIGH")
    ev = _gate(svc)
    assert ev.state == "FAIL" and ITEM in ev.failing_items  # AT-FR-POL-13: NEGATIVE stale-acceptance-after-risk-change-fails-the-gate
    e = risks.get("R-1")
    e["acceptance"] = old                                                  # rollback of the acceptance only
    rid = _key_id(p.prj, "risk", "R-1")
    with p.eng.store.read() as u:
        ver = u.projections.get("record:risk", rid).version
    p.eng.put_record("risk", rid, e, project_id=p.prj, actor=OWNER, idempotency_key="rollback", expected_version=ver)
    assert _gate(svc).state == "FAIL"
    e = risks.get("R-1")
    e["acceptance"] = {}                                                   # EMPTY acceptance
    with p.eng.store.read() as u:
        ver = u.projections.get("record:risk", rid).version
    p.eng.put_record("risk", rid, e, project_id=p.prj, actor=OWNER, idempotency_key="empty", expected_version=ver)
    assert _gate(svc).state == "FAIL"
    _accept(risks)                                                         # the owner accepts the new assessment
    assert _gate(svc).state == "PASS"


def test_cp30_pol13_neither_evidence_nor_another_project_nor_a_given_catalogue_decides_the_item(gate_evidence_store):
    """ALTERNATE PATH/ROOT: signed PASS evidence naming SEC-RSK-1 is not read for it; another project's accepted risk
    does not count; a catalogue passed explicitly to ControlPlane.gates (the frozen core one) still carries the item."""
    ev_store = gate_evidence_store
    p, svc, risks = _plane(ev_store, catalogue=core_catalogue())
    assert ITEM in {i.id for i in svc.catalogue.items_of("SECURITY")}
    _register(risks)
    ev_store.store(p.prj).append_evidence(ev_store.producer.produce(_sec_evidence(p.prj, ITEM)))
    assert _gate(svc).state == "FAIL"
    other = p.cp.risk_register(new_id("prj"))
    other.approvals = p.cp.approvals
    _register(other)
    _accept(other)
    assert _gate(svc).state == "FAIL"


def test_an_assessment_counts_for_what_it_saw_until_its_review_date(gate_evidence_store):
    """CR-0089 (EV2-04): a risk registered later, other requirements, a passed review date or a record that cannot be read: not assessed."""
    p, svc, risks = _plane(gate_evidence_store)
    _assess(risks)
    assert _gate(svc).state == "PASS"
    risks.register(risk_key="R-9", title="t", source="OPERATIONS", owner=OWNER, likelihood="LOW", impact="LOW", treatment="ACCEPT",
                   residual="LOW", review_date=REVIEW, actor=AGENT)
    assert _gate(svc).state == "FAIL" and "['R-9']" in risks.gate_item()["unassessed"]
    _assess(risks)
    assert _gate(svc).state == "PASS"
    real, risks.requirements_of = risks.requirements_of, lambda view, pid: "sha256:" + "9" * 64
    assert "requirements changed" in risks.gate_item()["unassessed"]
    risks.requirements_of = None
    assert risks.gate_item()["status"] == "FAIL"
    risks.requirements_of, risks.now = real, lambda: REVIEW
    assert "past its review date" in risks.gate_item()["unassessed"]
    risks.now = p.clock.iso
    rid = _key_id(p.prj, "risk_assessment")
    for n, broken in enumerate(({}, {"project_id": p.prj}, {"project_id": p.prj, "outcome": "FINE"})):
        with p.eng.store.read() as u:
            ver = u.projections.get("record:risk_assessment", rid).version
        p.eng.put_record("risk_assessment", rid, {**broken, "project_id": p.prj}, project_id=p.prj, actor=OWNER, idempotency_key=f"b{n}",
                         expected_version=ver)
        assert _gate(svc).state == "FAIL" and "cannot be read" in risks.gate_item()["unassessed"]


def test_an_assessment_needs_a_registered_person_a_scope_and_an_outcome_that_fits(gate_evidence_store):
    p, svc, risks = _plane(gate_evidence_store)
    for who in (AGENT, {"id": "asmh-design-controller", "kind": "service"}, {"id": "mallory", "kind": "human"}, {"id": "olivia", "kind": "service"}):
        for change in ({"actor": who}, {"owner": who}):
            with pytest.raises(PolicyDenied):
                _assess(risks, **change)
    risk = {"risk_key": "R-1", "title": "t", "source": "THREAT_MODEL", "owner": OWNER, "likelihood": "LOW", "impact": "HIGH", "treatment": "ACCEPT",
            "controls": [], "evidence": [], "residual": "HIGH", "review_date": REVIEW}
    for change in ({"scope": " "}, {"outcome": "FINE"}, {"outcome": "RISKS_IDENTIFIED"}, {"requirements": "sha256:" + "0" * 64},
                   {"review_date": "2020-01-01T00:00:00Z"}, {"risks": [risk]}, {"outcome": "RISKS_IDENTIFIED", "risks": [risk, risk]},
                   {"outcome": "RISKS_IDENTIFIED", "risks": [{**risk, "residual": "none"}]}, {"outcome": "RISKS_IDENTIFIED", "risks": [{"risk_key": "R-1"}]}):
        with pytest.raises(ValidationError):
            _assess(risks, **change)
    assert risks.entries() == [] and _gate(svc).state == "FAIL"            # nothing refused left a trace
    done = _assess(risks, outcome="RISKS_IDENTIFIED", risks=[risk])
    assert done["risks"] == ["R-1"] and risks.gate_item()["unaccepted"] == ["R-1"] and _gate(svc).state == "FAIL"
    assert _assess(risks, outcome="RISKS_IDENTIFIED", risks=[risk])["risks"] == ["R-1"]               # the same again after a crash
    with pytest.raises(PolicyDenied, match="already registered"):
        _assess(risks, outcome="RISKS_IDENTIFIED", risks=[{**risk, "residual": "LOW"}])
    _accept(risks)
    assert _gate(svc).state == "PASS"


# ------------------------------------------------------------------ the gate-item overlay (trust anchor probes)
def test_cp30_pol13_the_gate_item_overlay_is_applied_only_as_approved():
    from asmh.gates.catalogue import (GATE_ITEM_OVERLAYS, apply_gate_item_overlay, read_gate_item_overlay,
                                      with_gate_item_overlays)
    assert GATE_ITEM_OVERLAYS == ("CR-0041.gate-high-residual-risk.json", "CR-0121.gate-product-validation.json")        # the second one counts from phase 3
    ov = read_gate_item_overlay(GATE_ITEM_OVERLAYS[0])
    core = core_catalogue()
    cat = apply_gate_item_overlay(core, ov)
    added = [i for i in cat.items if i.id == ITEM]
    assert len(added) == 1 and added[0].gate == "SECURITY" and added[0].mandatory and not added[0].waivable
    assert added[0].check == "risk_register.high_residual_accepted" and added[0].source == "overlay:CR-0041"
    assert set(core.items) < set(cat.items) and cat.digest != core.digest
    assert with_gate_item_overlays(cat) == cat                             # idempotent on a catalogue that has it
    bad = {
        "empty": {},
        "older base": {**ov, "base_sha256": "0" * 64},
        "other version": {**ov, "base_version": "1.0.0-draft.1"},
        "waivable": {**ov, "add_items": [{**ov["add_items"][0], "waivable": True}]},
        "optional": {**ov, "add_items": [{**ov["add_items"][0], "mandatory": False}]},
        "unknown check": {**ov, "add_items": [{**ov["add_items"][0], "check": "always_pass"}]},
        "clash": {**ov, "add_items": [{**ov["add_items"][0], "id": "SEC-1"}]},
        "unknown gate": {**ov, "add_items": [{**ov["add_items"][0], "gate": "NOPE"}]},
        "extra field": {**ov, "remove_items": ["SEC-1"]},
    }
    for why, b in bad.items():
        with pytest.raises(ValidationError):
            apply_gate_item_overlay(core, copy.deepcopy(b))
    changed = type(cat)(cat.version, cat.digest, cat.gates,
                        tuple(i if i.id != ITEM else type(i)(**{**i.__dict__, "waivable": True}) for i in cat.items))
    with pytest.raises(ValidationError):                                   # an altered copy of the item is refused
        with_gate_item_overlays(changed)


def test_cp30_pol13_an_absent_or_altered_overlay_file_refuses_the_catalogue(monkeypatch):
    from asmh.gates import catalogue as C
    monkeypatch.setitem(C.GATE_ITEM_OVERLAY_SHA256, C.GATE_ITEM_OVERLAYS[0], "0" * 64)   # altered bytes
    with pytest.raises(ValidationError, match="pinned"):
        C.with_gate_item_overlays(core_catalogue())
    monkeypatch.undo()
    monkeypatch.setattr(C, "GATE_ITEM_OVERLAYS", ("CR-0041.missing.json",))
    with pytest.raises((ValidationError, FileNotFoundError)):
        C.with_gate_item_overlays(core_catalogue())


def test_cp30_pol13_a_check_item_without_a_check_result_is_pending_and_evidence_never_decides_it():
    """The pure evaluator: no check result -> the mandatory item has no result (PENDING, fail closed); trusted PASS
    evidence naming a check item is ignored; a check result for an item that is not a check item is refused."""
    from asmh.gates.api import GateRecords, ItemEvidence, evaluate_gate
    from asmh.gates.catalogue import with_gate_item_overlays
    from asmh.gates.evaluator import CheckResult
    cat = with_gate_item_overlays(core_catalogue())
    ctx = ApplicabilityContext("MEDIUM", {"CODE"})
    evs = [ItemEvidence(f"evd_{i}", "SECURITY", i, "PASS", "CURRENT", True, "asmh-verification-controller")
           for i in ("SEC-1", "SEC-2", ITEM)]
    now = "2026-12-12T10:00:00Z"
    ev = evaluate_gate(cat, GateRecords("SECURITY", "PRE_STAGING_CHECKS", ctx, evidence=evs), now)
    assert ev.state == "PENDING" and ITEM in " ".join(ev.reasons)
    ok = evaluate_gate(cat, GateRecords("SECURITY", "PRE_STAGING_CHECKS", ctx, evidence=evs,
                                        checks=(CheckResult(ITEM, "PASS", "no HIGH residual risk"),)), now)
    assert ok.state == "PASS"
    bad = evaluate_gate(cat, GateRecords("SECURITY", "PRE_STAGING_CHECKS", ctx, evidence=evs,
                                         checks=(CheckResult(ITEM, "FAIL", "R-1 unaccepted"),)), now)
    assert bad.state == "FAIL" and bad.failing_items == (ITEM,)
    assert ok.inputs_digest != bad.inputs_digest                           # the check result is part of the replay
    with pytest.raises(ValidationError):
        evaluate_gate(cat, GateRecords("SECURITY", "PRE_STAGING_CHECKS", ctx, evidence=evs,
                                       checks=(CheckResult("SEC-1", "PASS", "x"),)), now)
    assert json.dumps(sorted(i.id for i in cat.items_of("SECURITY"))) == json.dumps(["SEC-1", "SEC-2", ITEM])
