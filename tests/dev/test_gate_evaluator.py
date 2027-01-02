"""S1.11.1 gate catalogue, applicability rules and pure evaluator (FR-GT-01, FR-GT-02, FR-AD-02, FR-VR-17;
AT-FR-GT-01, AT-FR-GT-02; LLD C14.1, C14.2; K2 gate machine)."""
from __future__ import annotations

import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from hypothesis import given, settings, strategies as st

from asmh.core.api import ValidationError
from asmh.gates.api import (GATE_STATES, ApplicabilityContext, GateRecords, ItemEvidence, WaiverView, apply_profiles,
                            builtin_bundle_path, check_catalogue_integrity, check_catalogue_rules, core_catalogue,
                            evaluate_gate, evaluate_release, guard_facts, read_bundle, transition_for)
from asmh.gates.catalogue import GateCatalogue

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-12-12T10:00:00Z"
LATER = "2026-12-20T10:00:00Z"
CAT = core_catalogue()
CTX = ApplicabilityContext("MEDIUM", {"CODE"})
CTX_ALL = ApplicabilityContext("HIGH", {"CODE", "SCHEMA"}, compliance_regimes={"SOC2"}, deploy_targets={"staging"})


def ev(item, outcome="PASS", status="CURRENT", signed=True, verifier="asmh-verification-controller", n=0, gate=None):
    g = gate or next(i.gate for i in CAT.items if i.id == item)
    return ItemEvidence(f"evd_{item.replace('-', '')}{n:02d}", g, item, outcome, status, signed, verifier)


def all_pass(gate, cat=CAT):
    return [ev(i.id, gate=gate) for i in cat.items_of(gate)]


def rec(gate, evidence=(), state="PRE_STAGING_CHECKS", ctx=CTX, **kw):
    return GateRecords(gate, state, ctx, tuple(evidence), **kw)


# ------------------------------------------------------------------------------------------------ catalogue
def test_core_catalogue_is_the_baseline_and_sound():
    base = yaml.safe_load((ROOT / "design/baseline/05-contracts/gates.yaml").read_text())
    assert [g["id"] for g in base["gates"]] == list(CAT.gates)
    assert len(CAT.gates) == 10
    assert check_catalogue_integrity(CAT) == []
    check_catalogue_rules(dict(CAT.gates))


def test_unknown_applicability_text_is_refused():
    gates = dict(CAT.gates)
    g = dict(gates["DATA"])
    g["applicability"] = "only on Tuesdays"
    gates["DATA"] = g
    bad = GateCatalogue(CAT.version, "sha256:" + "1" * 64, gates, CAT.items)
    with pytest.raises(ValidationError):
        evaluate_gate(bad, rec("REQUIREMENTS", all_pass("REQUIREMENTS")), NOW)


# ------------------------------------------------------------------------------------------------ applicability
@pytest.mark.parametrize("gate,ctx,applies", [
    ("REQUIREMENTS", CTX, True),
    ("COMPLIANCE", CTX, False), ("COMPLIANCE", CTX_ALL, True),
    ("DATA", CTX, False), ("DATA", ApplicabilityContext("LOW", {"DATA_RETENTION"}), True),
    ("DATA", ApplicabilityContext("LOW", {"SCHEMA", "CODE"}), True),
    ("OPERATIONS", CTX, False), ("OPERATIONS", ApplicabilityContext("LOW", {"CODE"}, deploy_targets={"staging"}), True),
])
def test_applicability_table(gate, ctx, applies):
    r = evaluate_gate(CAT, rec(gate, ctx=ctx, state="STAGING_VERIFYING"), NOW)
    assert (r.state == "NOT_APPLICABLE") is (not applies)
    assert r.applicability.applies is applies
    assert r.applicability.rules_version == "gate-applicability/1" and r.applicability.rule_id.startswith("APP-")


def test_not_applicable_ignores_any_evidence_or_agent_claim():
    # evidence or waivers never make a gate NOT_APPLICABLE, and a FAIL never hides behind N/A
    r = evaluate_gate(CAT, rec("REQUIREMENTS", [ev("REQ-1", "FAIL")]), NOW)
    assert r.state != "NOT_APPLICABLE"


@pytest.mark.parametrize("bad", [
    dict(risk_class="UNKNOWN", change_types={"CODE"}),
    dict(risk_class="LOW", change_types=set()),
    dict(risk_class="LOW", change_types={"MAGIC"}),
    dict(risk_class="LOW", change_types="CODE"),
    dict(risk_class="LOW", change_types={"CODE"}, deploy_targets={""}),
])
def test_applicability_context_refuses_unknown_facts(bad):
    with pytest.raises(ValidationError):
        ApplicabilityContext(**bad)


def test_only_the_applicability_module_writes_not_applicable():
    """AT-FR-GT-02 build rule: run the CI check, and prove it fails on a planted writer."""
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/check_gate_state_writers.py"), str(ROOT)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_state_writer_check_catches_a_planted_writer(tmp_path):
    (tmp_path / "asmh/gates").mkdir(parents=True)
    (tmp_path / "asmh/gates/applicability.py").write_text('X = "NOT_APPLICABLE"\n')
    (tmp_path / "asmh/verify").mkdir(parents=True)
    (tmp_path / "asmh/verify/sneaky.py").write_text('"""NOT_APPLICABLE in a docstring is fine."""\n'
                                                     'def f(g):\n    g.state = "NOT_" "APPLICABLE"\n')
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/check_gate_state_writers.py"), str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "asmh/verify/sneaky.py:3" in r.stdout


# ------------------------------------------------------------------------------------------------ evaluation order
def test_pass_with_all_items_current_signed_pass():
    r = evaluate_gate(CAT, rec("FUNCTIONALITY", all_pass("FUNCTIONALITY")), NOW)
    assert r.state == "PASS" and r.transition == "G04" and r.mandatory_ok and r.weighted_score == 1.0
    assert guard_facts(r)["gate_items_pass"] and not guard_facts(r)["gate_items_fail"]


def test_production_gate_is_pending_before_staging_evidence_states():
    r = evaluate_gate(CAT, rec("OPERATIONS", all_pass("OPERATIONS"), state="PRE_STAGING_CHECKS",
                               ctx=CTX_ALL), NOW)
    assert r.state == "PENDING" and r.transition == "G03"
    r2 = evaluate_gate(CAT, rec("OPERATIONS", all_pass("OPERATIONS"), state="STAGING_VERIFYING", ctx=CTX_ALL), NOW)
    assert r2.state == "PASS"


def test_blocked_input_wins_over_evidence():
    r = evaluate_gate(CAT, rec("REQUIREMENTS", all_pass("REQUIREMENTS"), blocked_inputs=("trace report missing",)), NOW)
    assert r.state == "BLOCKED" and r.transition == "G02"


def test_stale_evidence_or_binding_makes_gate_stale():
    e = all_pass("SECURITY")
    e[0] = replace(e[0], status="STALE")
    assert evaluate_gate(CAT, rec("SECURITY", e), NOW).state == "STALE"
    r = evaluate_gate(CAT, rec("SECURITY", all_pass("SECURITY"), stale_bindings=("policy changed",)), NOW)
    assert r.state == "STALE" and r.transition == "G07"


def test_missing_mandatory_evidence_is_pending():
    r = evaluate_gate(CAT, rec("SECURITY", [ev("SEC-1")]), NOW)
    assert r.state == "PENDING" and "SEC-2" in r.reasons[0]


@pytest.mark.parametrize("bad", [
    dict(outcome="FAIL"), dict(outcome="ERROR"), dict(outcome="UNVERIFIABLE"), dict(status="REVOKED")])
def test_mandatory_fail_error_unverifiable_or_revoked_fails(bad):
    e = [ev("SEC-1", **bad), ev("SEC-2")]
    r = evaluate_gate(CAT, rec("SECURITY", e), NOW)
    assert r.state == "FAIL" and r.transition == "G05" and "SEC-1" in r.failing_items


@pytest.mark.parametrize("forged", [dict(signed=False), dict(verifier="builder-agent"), dict(verifier="asmh-build-service")])
def test_unsigned_or_untrusted_evidence_never_counts(forged):
    e = [ev("SEC-1", **forged), ev("SEC-2")]
    r = evaluate_gate(CAT, rec("SECURITY", e), NOW)
    assert r.state == "PENDING"


def test_a_fail_is_never_hidden_by_a_second_pass_record():
    e = [ev("SEC-1", "PASS", n=1), ev("SEC-1", "FAIL", n=2), ev("SEC-2")]
    assert evaluate_gate(CAT, rec("SECURITY", e), NOW).state == "FAIL"


def test_mandatory_items_are_never_averaged_and_threshold_applies_to_scored_items():
    # REQUIREMENTS threshold 0.8 with one scored item REQ-3: REQ-3 FAIL -> score 0 < 0.8 -> FAIL
    e = [ev("REQ-1"), ev("REQ-2"), ev("REQ-3", "FAIL")]
    r = evaluate_gate(CAT, rec("REQUIREMENTS", e), NOW)
    assert r.state == "FAIL" and r.mandatory_ok and r.weighted_score == 0.0 and r.failing_items == ("REQ-3",)
    # a missing scored item counts 0, but does not make the gate PENDING
    r2 = evaluate_gate(CAT, rec("REQUIREMENTS", [ev("REQ-1"), ev("REQ-2")]), NOW)
    assert r2.state == "FAIL" and r2.weighted_score == 0.0
    # a mandatory FAIL with a perfect scored part is still FAIL
    r3 = evaluate_gate(CAT, rec("REQUIREMENTS", [ev("REQ-1", "FAIL"), ev("REQ-2"), ev("REQ-3")]), NOW)
    assert r3.state == "FAIL" and r3.weighted_score == 1.0


def test_evidence_for_another_gate_is_refused():
    with pytest.raises(ValidationError):
        evaluate_gate(CAT, rec("SECURITY", [ev("SEC-1"), ev("SEC-2"), ev("REQ-1")]), NOW)


def test_profile_items_join_the_pass_rule():
    eff = apply_profiles(_base_config(), [read_bundle(builtin_bundle_path("web-saas"))])
    added = [i for i in eff.catalogue.items if i.source.startswith("profile:")]
    assert added, "web-saas profile adds gate items"
    g = added[0].gate
    base = [ev(i.id, gate=g) for i in eff.catalogue.items_of(g) if i.id != added[0].id]
    r = evaluate_gate(eff.catalogue, GateRecords(g, "PRE_STAGING_CHECKS", CTX_ALL, tuple(base)), NOW)
    assert r.state in ("PENDING", "FAIL")                       # the profile item is required
    r2 = evaluate_gate(eff.catalogue, GateRecords(g, "PRE_STAGING_CHECKS", CTX_ALL,
                                                  tuple(base) + (ev(added[0].id, gate=g),)), NOW)
    assert r2.state == "PASS"


def test_easy_additions_never_lift_a_gate_that_fails_without_them():
    """V-P0-02 (FR-AD-01): a profile only adds. Ten easy items made 0.909 of a FUNCTIONALITY gate that fails without them."""
    import dataclasses

    from asmh.gates.catalogue import GateItem

    def state(sources, failed, evidence_of=lambda i: True):
        cat = dataclasses.replace(CAT, items=CAT.items + tuple(GateItem("FUNCTIONALITY", f"{s}-{k}", "x", False, True, 1.0, f"profile:{s}@1")
                                                               for s, n in sources for k in range(n)))
        got = [ev(i.id, "FAIL" if i.id in failed else "PASS", gate="FUNCTIONALITY") for i in cat.items_of("FUNCTIONALITY") if i.check is None]
        return evaluate_gate(cat, rec("FUNCTIONALITY", got), NOW)
    assert state([], ()).state == "PASS" and state([], ("FUN-3",)).state == "FAIL"
    r = state([("A", 10)], ("FUN-3",))
    assert r.state == "FAIL" and "FUN-3" in r.failing_items and any("items of core alone" in x for x in r.reasons)
    # a second profile lifts the first one's failures as little
    assert state([("A", 2)], ("A-0", "A-1")).state == state([("A", 2), ("B", 40)], ("A-0", "A-1")).state == "FAIL"
    # V-QAA-04: in any order, and two that fail only together are lifted by no third
    assert state([("B", 40), ("A", 2)], ("A-0", "A-1")).state == state([("A", 30), ("B", 3)], ("B-0", "B-1")).state == state([("B", 3), ("A", 30)], ("B-0", "B-1")).state == "FAIL"
    two = [("A", 9), ("B", 9)]
    assert state(two[:1], ("A-0",)).state == state(two[1:], ("B-0",)).state == "PASS"
    assert state(two, ("A-0", "B-0")).state == state([("C", 40), *two], ("A-0", "B-0")).state == state([*two, ("C", 40)], ("A-0", "B-0")).state == "FAIL"
    # and an addition still counts, in both directions
    assert state([("A", 10)], ()).state == "PASS" and state([("A", 10)], ("A-0", "A-1", "A-2")).state == "FAIL"
    assert state([("A", 20)], ("A-0",)).state == "PASS"


def _base_config():
    from tests.dev.test_config_and_capabilities import BASE
    return BASE


# ------------------------------------------------------------------------------------------------ transitions
def test_transition_mapping_follows_k2_gate_machine():
    k2 = yaml.safe_load((ROOT / "asmh/core/contracts/state-machines.yaml").read_text())["gate"]
    edges = {t["id"]: (set(t["from"]), t["to"]) for t in k2["transitions"]}
    states = set(k2["states"])
    assert states == set(GATE_STATES)
    pass_ev = evaluate_gate(CAT, rec("REGRESSION", all_pass("REGRESSION")), NOW)
    fail_ev = evaluate_gate(CAT, rec("REGRESSION", [ev("RGR-1", "FAIL")]), NOW)
    w = WaiverView("apr_01J00000000000000000000001", "REGRESSION", ("RGR-1",), "ACTIVE", LATER, True)
    waived = evaluate_gate(CAT, rec("REGRESSION", [ev("RGR-1", "FAIL")], waivers=(w,)), NOW)
    stale = evaluate_gate(CAT, rec("REGRESSION", all_pass("REGRESSION"), stale_bindings=("x",)), NOW)
    for prev in sorted(states):
        for e_ in (pass_ev, fail_ev, waived, stale):
            path = transition_for(prev, e_)
            cur = prev
            for tid in path:                          # every step is a legal K2 edge
                frm, to = edges[tid]
                assert "*" in frm or cur in frm, (prev, e_.state, path)
                cur = to
            assert cur == e_.state or (not path and (prev == e_.state or e_.state == "STALE"))
    assert transition_for("WAIVED", fail_ev, "waiver.expired") == ("G08",)


# ------------------------------------------------------------------------------------------------ purity and replay
_items = [i for i in CAT.items]
_ev_st = st.lists(st.tuples(st.sampled_from(_items), st.sampled_from(["PASS", "FAIL", "ERROR", "UNVERIFIABLE"]),
                            st.sampled_from(["CURRENT", "CURRENT", "STALE", "REVOKED"]), st.booleans()),
                  max_size=12)


@settings(max_examples=200, deadline=None, derandomize=True)
@given(_ev_st, st.sampled_from(list(CAT.gates)), st.booleans())
def test_replay_gives_identical_states_and_order_does_not_matter(raw, gate, waive):
    evs = [ItemEvidence(f"evd_{k:026d}", i.gate, i.id, o, s, sig, "asmh-verification-controller")
           for k, (i, o, s, sig) in enumerate(raw) if i.gate == gate]
    ws = (WaiverView("apr_01J00000000000000000000009", gate, tuple(i.id for i in CAT.items_of(gate) if i.waivable)
                     or ("none",), "ACTIVE", LATER, True),) if waive else ()
    a = evaluate_gate(CAT, rec(gate, evs, state="STAGING_VERIFYING", ctx=CTX_ALL, waivers=ws), NOW)
    b = evaluate_gate(CAT, rec(gate, list(reversed(evs)), state="STAGING_VERIFYING", ctx=CTX_ALL, waivers=ws), NOW)
    assert a == b
    assert a.state in GATE_STATES
    if a.state == "PASS":                       # PASS only from CURRENT signed PASS on every mandatory item
        for it in CAT.items_of(gate):
            if it.mandatory:
                mine = [e for e in evs if e.item == it.id]
                assert mine and all(e.outcome == "PASS" and e.status == "CURRENT" for e in mine if e.signature_verified)
    if a.state == "WAIVED":
        assert all(i.waivable for i in CAT.items_of(gate) if i.id in a.failing_items)


def test_evaluate_release_covers_every_gate_and_is_deterministic():
    per = {g: {"evidence": all_pass(g)} for g in CAT.gates}
    a = evaluate_release(CAT, "STAGING_VERIFYING", CTX_ALL, per, NOW)
    b = evaluate_release(CAT, "STAGING_VERIFYING", CTX_ALL, per, NOW)
    assert set(a) == set(CAT.gates) and a == b
    assert all(r.state == "PASS" for r in a.values())
    assert [r.as_record()["state"] for r in a.values()] == ["PASS"] * 10
    with pytest.raises(ValidationError):
        evaluate_release(CAT, "STAGING_VERIFYING", CTX_ALL, {"NOPE": {}}, NOW)
