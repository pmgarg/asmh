"""S1.11.2 non-waivable enforcement and waiver expiry (FR-GT-03, FR-GT-04; AT-FR-GT-03, AT-FR-GT-04; LLD C14.1,
C14.2; K3 section 6; K2 waiver W01 to W05, gate G06, G08)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import ValidationError
from asmh.gates.api import (NON_WAIVABLE_CLASSES, ApplicabilityContext, GateRecords, ItemEvidence, WaiverView,
                            check_catalogue_integrity, check_waiver_request, core_catalogue, due_expiries,
                            evaluate_gate, next_expiry, tighten_waivability, transition_for, validate_waiver_record)
from asmh.gates.catalogue import GateCatalogue
from tests.dev.config_fixture import NON_WAIVABLE

CAT = core_catalogue()
CTX = ApplicabilityContext("HIGH", {"CODE", "SCHEMA"}, compliance_regimes={"SOC2"}, deploy_targets={"staging"})
T0 = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
EXP = T0 + timedelta(days=3)
REL = "rel_01J00000000000000000000001"


def req(gate, items, **kw):
    r = {"release_id": REL, "gate": gate, "items": list(items), "authority": "release_manager",
         "reason": "flaky perf rig", "risk_accepted": "regression in p95 latency up to 5%",
         "compensating_controls": ["canary at 5% with p95 alert"], "expires_at": EXP.isoformat()}
    r.update(kw)
    return r


def ev(item, outcome):
    g = next(i.gate for i in CAT.items if i.id == item)
    return ItemEvidence(f"evd_{item.replace('-', '')}", g, item, outcome, "CURRENT", True, "asmh-verification-controller")


# ------------------------------------------------------------------------------------------------ FR-GT-03
NON_WAIVABLE_ITEMS = sorted(i.id for i in CAT.items if not i.waivable)


@pytest.mark.parametrize("item", NON_WAIVABLE_ITEMS)
def test_waiver_on_each_non_waivable_item_is_rejected(item):
    gate = next(i.gate for i in CAT.items if i.id == item)
    d = check_waiver_request(CAT, req(gate, [item]), T0)
    assert not d.accepted and d.transition == "W02" and any("non-waivable" in r for r in d.reasons)
    # mixed with a waivable item of the same gate: still refused as a whole
    waivable = [i.id for i in CAT.items_of(gate) if i.waivable]
    if waivable:
        assert not check_waiver_request(CAT, req(gate, [waivable[0], item]), T0).accepted


def test_k3_section6_classes_are_non_waivable_in_the_catalogue():
    assert check_catalogue_integrity(CAT) == []
    for cls, ids in NON_WAIVABLE_CLASSES.items():
        for i in ids:
            assert i in NON_WAIVABLE_ITEMS, (cls, i)


def test_catalogue_marking_a_k3_class_waivable_is_unsound():
    items = tuple(i if i.id != "SUP-1" else type(i)(**{**i.__dict__, "waivable": True}) for i in CAT.items)
    bad = GateCatalogue(CAT.version, CAT.digest, CAT.gates, items)
    assert any("SUP-1" in p for p in check_catalogue_integrity(bad))


def test_a_forged_active_waiver_on_a_non_waivable_item_never_waives():
    w = WaiverView("apr_01J00000000000000000000002", "SECURITY", ("SEC-1",), "ACTIVE", EXP.isoformat(), True)
    r = evaluate_gate(CAT, GateRecords("SECURITY", "PRE_STAGING_CHECKS", CTX, (ev("SEC-1", "FAIL"), ev("SEC-2", "PASS")),
                                       waivers=(w,)), T0)
    assert r.state == "FAIL" and any("non-waivable" in x for x in r.reasons)


def test_waivable_request_passes_rule_check_and_bad_fields_are_refused():
    assert check_waiver_request(CAT, req("REGRESSION", ["RGR-1"]), T0).accepted
    for bad in (dict(reason="   "), dict(risk_accepted=" "), dict(compensating_controls=[" "]),
                dict(expires_at=T0.isoformat()), dict(items=["RGR-1", "RGR-1"]), dict(items=["QLT-1"])):
        assert not check_waiver_request(CAT, req("REGRESSION", **{"items": ["RGR-1"], **bad}), T0).accepted, bad
    with pytest.raises(ValidationError):                       # schema: every FR-GT-04 field is required
        check_waiver_request(CAT, {k: v for k, v in req("REGRESSION", ["RGR-1"]).items() if k != "risk_accepted"}, T0)


def test_config_non_waivable_items_only_tighten():
    tight = tighten_waivability(CAT, NON_WAIVABLE + ["RGR-1"])
    assert not check_waiver_request(tight, req("REGRESSION", ["RGR-1"]), T0).accepted
    assert check_waiver_request(CAT, req("REGRESSION", ["RGR-1"]), T0).accepted
    assert tighten_waivability(CAT, NON_WAIVABLE).items == CAT.items          # baseline list changes nothing
    with pytest.raises(ValidationError):
        tighten_waivability(CAT, ["NOPE-1"])


# ------------------------------------------------------------------------------------------------ FR-GT-04
def _gate_at(now, waiver):
    return evaluate_gate(CAT, GateRecords("REGRESSION", "PRE_STAGING_CHECKS", CTX, (ev("RGR-1", "FAIL"),),
                                          waivers=(waiver,)), now)


def test_clock_advance_turns_waived_into_fail_at_expiry():
    w = WaiverView("apr_01J00000000000000000000003", "REGRESSION", ("RGR-1",), "ACTIVE", EXP.isoformat(), True)
    before = _gate_at(EXP - timedelta(seconds=1), w)
    assert before.state == "WAIVED" and before.waiver_ids == (w.waiver_id,)  # AT-FR-GT-04: POSITIVE waived-before-expiry
    assert transition_for("FAIL", before, "waiver.activated") == ("G06",)
    assert next_expiry([w]) == EXP.isoformat()
    assert due_expiries([w], EXP - timedelta(seconds=1)) == []
    # the job fires at expiry: W03, then re-evaluation gives FAIL by G08
    due = due_expiries([w], EXP)
    assert [(d.waiver_id, d.transition) for d in due] == [(w.waiver_id, "W03")]
    at = _gate_at(EXP, w)                           # even with the record still ACTIVE (job late), expiry is checked
    assert at.state == "FAIL" and transition_for("WAIVED", at, "waiver.expired") == ("G08",)  # AT-FR-GT-04: NEGATIVE waived-turns-fail-at-expiry
    expired = WaiverView(w.waiver_id, w.gate, w.items, "EXPIRED", w.expires_at, True)
    assert _gate_at(EXP + timedelta(hours=1), expired).state == "FAIL"


@pytest.mark.parametrize("state,binds_current", [("REVOKED", True), ("REQUESTED", True), ("DENIED", True),
                                                 ("STALE", True), ("ACTIVE", False)])
def test_only_an_active_current_unexpired_waiver_waives(state, binds_current):
    w = WaiverView("apr_01J00000000000000000000004", "REGRESSION", ("RGR-1",), state, EXP.isoformat(), binds_current)
    assert _gate_at(T0, w).state == "FAIL"


def test_waiver_for_another_gate_does_not_waive():
    w = WaiverView("apr_01J00000000000000000000005", "QUALITY", ("RGR-1",), "ACTIVE", EXP.isoformat(), True)
    assert _gate_at(T0, w).state == "FAIL"


def test_partial_cover_is_fail():
    w = WaiverView("apr_01J00000000000000000000006", "QUALITY", ("QLT-1",), "ACTIVE", EXP.isoformat(), True)
    r = evaluate_gate(CAT, GateRecords("QUALITY", "PRE_STAGING_CHECKS", CTX, (ev("QLT-1", "FAIL"), ev("QLT-2", "FAIL")),
                                       waivers=(w,)), T0)
    assert r.state == "FAIL" and "QLT-2" in r.failing_items      # threshold 0.8 missed: QLT-2 needs a waiver too


def test_waiver_record_schema_requires_fr_gt_04_fields():
    rec = {"id": "apr_01J00000000000000000000007", "version": 1, "project_id": "prj_01J00000000000000000000001",
           "data_class": "EVIDENCE_AUDIT", "created_at": T0.isoformat().replace("+00:00", "Z"),
           "created_by": {"id": "u-requester", "kind": "human"}, "record_type": "WAIVER", "kind": "WAIVER",
           "state": "ACTIVE", "scope": {"action": "gate.waive", "target": REL}, "binds": {},
           "binds_digest": "sha256:" + "0" * 64, "required_role": "release_manager",
           "approver": {"id": "u-approver", "kind": "human"}, "decided_at": T0.isoformat().replace("+00:00", "Z"),
           "expires_at": EXP.isoformat().replace("+00:00", "Z"),
           "waiver": {"gate": "REGRESSION", "items": ["RGR-1"], "authority": "release_manager", "reason": "r",
                      "risk_accepted": "x", "compensating_controls": ["c"]}}
    validate_waiver_record(rec)
    for k in ("authority", "reason", "risk_accepted", "compensating_controls"):
        bad = {**rec, "waiver": {kk: vv for kk, vv in rec["waiver"].items() if kk != k}}
        with pytest.raises(ValidationError):
            validate_waiver_record(bad)
    with pytest.raises(ValidationError):                       # an ACTIVE waiver needs a human approver
        validate_waiver_record({**rec, "approver": {"id": "builder", "kind": "agent_role"}})
