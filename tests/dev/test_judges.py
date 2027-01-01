"""S1.17.13 (FR-VR-31, AT-FR-VR-31): judge requalification and revocation. FA-J04-a to f, FA-J04-p and FA-J04-p2 on the runtime
registry, the review-round attacks that broke earlier versions (RV11 to RV19), persistence through the transition engine, and a
differential check of the SR-02 derivation and the canonical identity forms against the reference kernel."""
from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, SqliteStateStore, TransitionEngine, ValidationError, bytes_digest, new_id
from asmh.verify import judges as JG

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import canon as RC  # noqa: E402
from asmh_ref import semantic as RS  # noqa: E402

PID = new_id("prj")
QA = {"kind": "human", "id": "qa-1"}
OWNER = {"kind": "human", "id": "owner-1"}
ROLES = {"qa-1": {"qa"}, "owner-1": {"owner"}, "nobody": set()}
TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
JUDGE = {"model": {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"},
         "prompt_digest": "sha256:" + "a" * 64}


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 12, tzinfo=timezone.utc)

    def __call__(self):
        return self.t.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, **kw):
        self.t += timedelta(**kw)


def registry(engine=None, phase=JG.CALIBRATED_JUDGE_FROM_PHASE, clock=None):
    return JG.JudgeRegistry(PID, clock or Clock(), human_roles=lambda i: ROLES.get(i, set()), engine=engine,
                            enabled_phase=phase)


_n = [0]


def item_sets(R, tag, pos=80, neg=80, risk_class=None):
    """Fresh items labelled by two humans (QA positives, owner negatives)."""
    _n[0] += 1
    rc = {"risk_class": risk_class} if risk_class else {}
    mk = lambda who, lab, n: R.register_calibration_items(
        [dict({"id": f"{tag}-{lab[0]}{i}", "content_digest": bytes_digest(f"{tag}|{lab}|{i}|{_n[0]}".encode()), "label": lab}, **rc)
         for i in range(n)], who)
    return [mk(QA, "POSITIVE", pos), mk(OWNER, "NEGATIVE", neg)]


def calibrate(R, family="j04", fp=0, fn=0, n=80, judge=JUDGE, sets=None, **cs):
    sets = sets if sets is not None else item_sets(R, f"{family}-{_n[0]}", n, n)
    return R.calibrate(family, judge, {"tp": n - fn, "fn": fn, "fp": fp, "tn": n - fp, "abstain": 0}, dict(TH),
                       dict({"item_sets": sets}, **cs))


def refused(f):
    try:
        f()
    except (ValidationError, PolicyDenied):
        return True
    return False


# ---------------------------------------------------------------------------------------------------------- FA-J04
def test_fa_j04_a_p_b_c_d_lifecycle():
    """Proves AT-FR-VR-31: FA-J04-a, -b, -c, -d rejected and FA-J04-p accepted."""
    clk = Clock()
    R = registry(clock=clk)
    a1 = calibrate(R)
    assert R.calibrated("j04", JUDGE) and R.get(a1).status == "CALIBRATED"
    a2 = calibrate(R, fp=20, fn=20)                                            # J04-a: newer failing requalification
    assert R.get(a2).status == "NOT_CALIBRATED"
    assert R.qualification("j04", JUDGE) == (False, "current qualification is NOT_CALIBRATED")
    a3 = calibrate(R)                                                          # J04-p: fresh items registered after the failure
    assert R.calibrated("j04", JUDGE)
    R.revoke(a3, "regression detected in production sampling")                # J04-b
    assert R.qualification("j04", JUDGE) == (False, "current qualification is REVOKED")
    calibrate(R)                                                               # new set after the revocation
    assert R.calibrated("j04", JUDGE)
    changed = dict(JUDGE, prompt_digest="sha256:" + "9" * 64)                  # J04-c: changed configuration
    assert R.qualification("j04", changed) == (False, "no calibration for this judge configuration")
    clk.advance(days=91)                                                       # J04-d: expiry
    assert R.qualification("j04", JUDGE) == (False, "current qualification expired")


def test_fa_j04_e_f_p2_risk_class_breakdown():
    """Proves AT-FR-VR-31: FA-J04-e/f (risk subsets) rejected, -p2 accepted."""
    R = registry()
    calibrate(R)
    assert R.qualification("j04", JUDGE, "CRITICAL") == (False, "calibration has no CRITICAL risk-class breakdown")   # J04-e
    assert R.calibrated("j04", JUDGE, "LOW") and R.calibrated("j04", JUDGE, "MEDIUM")
    # J04-f: an unbacked one-item CRITICAL breakdown is refused at calibration (recorded INVALID_RUN) and never qualifies
    j_f = dict(JUDGE, prompt_digest="sha256:" + "f" * 64)
    assert refused(lambda: R.calibrate("j04f", j_f, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}, dict(TH),
                                       {"item_sets": item_sets(R, "fa-j04f"),
                                        "coverage_by_risk_class": {"CRITICAL": {"decided": 1, "abstain": 0,
                                                                                "confusion": {"tp": 1, "fn": 0, "fp": 0, "tn": 0}}}}))
    assert R.latest("j04f", j_f).status == "INVALID_RUN"
    assert not R.calibrated("j04f", j_f, "CRITICAL")
    # J04-p2: a CRITICAL subset backed by CRITICAL-tagged items that meets the thresholds qualifies
    j_g = dict(JUDGE, prompt_digest="sha256:" + "6" * 64)
    R.calibrate("j04g", j_g, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}, dict(TH),
                {"item_sets": item_sets(R, "fa-j04g", risk_class="CRITICAL"),
                 "coverage_by_risk_class": {"CRITICAL": {"decided": 160, "abstain": 0, "confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}}}})
    assert R.qualification("j04g", j_g, "CRITICAL") == (True, "")


def test_weak_high_subset_backed_by_items_does_not_qualify_high_jobs():
    """Proves AT-FR-VR-31: weak HIGH subset refused."""
    R = registry()
    sets = item_sets(R, "weak-high", 80, 80, risk_class=None) + item_sets(R, "high", 5, 5, risk_class="HIGH")
    R.calibrate("fam", JUDGE, {"tp": 85, "fn": 0, "fp": 0, "tn": 85, "abstain": 0}, dict(TH),
                {"item_sets": sets, "coverage_by_risk_class": {"HIGH": {"decided": 10, "abstain": 0, "confusion": {"tp": 5, "fn": 0, "fp": 0, "tn": 5}}}})
    assert R.calibrated("fam", JUDGE)
    ok, why = R.qualification("fam", JUDGE, "HIGH")
    assert not ok and "HIGH risk-class subset is NOT_CALIBRATED" in why


# ---------------------------------------------------------------------------------------------------------- review-round attacks
def test_rv12_rv13_old_data_or_re_registered_items_never_restore_authority():
    R = registry()
    sets = item_sets(R, "orig")
    a1 = calibrate(R, sets=sets)
    calibrate(R, fp=20, fn=20)
    # re-record the original passing calibration on the same item sets: stale and reused -> refused, failing state stays
    assert refused(lambda: calibrate(R, sets=sets))
    assert not R.calibrated("j04", JUDGE)
    # re-register the very same items (same content digests) in new sets: reused -> refused
    orig = [i for sid in sets for i in R.get(sid).record["items"]]
    s_pos = R.register_calibration_items([i for i in orig if i["label"] == "POSITIVE"], QA)
    s_neg = R.register_calibration_items([i for i in orig if i["label"] == "NEGATIVE"], OWNER)
    assert refused(lambda: calibrate(R, sets=[s_pos, s_neg]))
    assert not R.calibrated("j04", JUDGE)
    assert R.get(a1).status == "CALIBRATED"                                    # the old pass is kept for audit only


def test_rv11_revoked_set_is_refused_and_recorded():
    R = registry()
    sets = item_sets(R, "rv11")
    a = calibrate(R, sets=sets)
    R.revoke(a, "drift")
    assert refused(lambda: calibrate(R, sets=sets))
    assert R.latest("j04", JUDGE).status == "INVALID_RUN" and not R.calibrated("j04", JUDGE)


def test_rv18_failing_run_on_stale_items_is_recorded_and_suspends():
    R = registry()
    sets = item_sets(R, "rv18")
    calibrate(R, sets=sets)
    stale = item_sets(R, "rv18-stale")                     # registered BEFORE the failure below
    calibrate(R, fp=20, fn=20)
    calibrate(R)                                           # valid recalibration on fresh items
    assert R.calibrated("j04", JUDGE)
    rid = calibrate(R, fp=30, fn=30, sets=stale)           # failing result on stale items: recorded, not refused
    rec = R.get(rid)
    assert rec.status == "NOT_CALIBRATED" and rec.record["stale_items"]
    assert not R.calibrated("j04", JUDGE)


def test_rv19_failing_run_with_abstentions_is_recorded():
    R = registry()
    calibrate(R)
    sets = item_sets(R, "rv19")
    rid = R.calibrate("j04", JUDGE, {"tp": 40, "fn": 0, "fp": 0, "tn": 40, "abstain": 80}, dict(TH), {"item_sets": sets})
    assert R.get(rid).status == "NOT_CALIBRATED"
    assert R.qualification("j04", JUDGE) == (False, "current qualification is NOT_CALIBRATED")
    # decided counts that exceed the labels are refused (recorded INVALID_RUN)
    assert refused(lambda: R.calibrate("j04", JUDGE, {"tp": 90, "fn": 0, "fp": 0, "tn": 70, "abstain": 0}, dict(TH),
                                       {"item_sets": item_sets(R, "rv19b")}))
    assert R.latest("j04", JUDGE).status == "INVALID_RUN"


@pytest.mark.parametrize("v", [float("nan"), float("inf"), -1, 0, 1, 2, "0.99", None, True, [], {}])
def test_rv11_loosened_thresholds_never_calibrate_a_weak_judge(v):
    R = registry()
    th = {"min_kappa": v, "max_fpr": v, "max_fnr": v, "max_abstain_rate": v}
    try:
        rid = R.calibrate("j04", JUDGE, {"tp": 70, "fn": 10, "fp": 10, "tn": 70, "abstain": 0}, th, {"item_sets": item_sets(R, "loose")})
    except ValidationError:
        rid = R.latest("j04", JUDGE).id                                       # out-of-range data: recorded INVALID_RUN
    assert R.get(rid).status in ("NOT_CALIBRATED", "INVALID_RUN") and not R.calibrated("j04", JUDGE)
    if R.get(rid).status == "NOT_CALIBRATED":
        assert R.get(rid).record["thresholds"]["max_fpr"] <= JG.POLICY_MAX_ERR
    # the derivation itself never loosens: same counts, policy thresholds only
    assert JG.derive_calibration({"confusion": {"tp": 70, "fn": 10, "fp": 10, "tn": 70}, "thresholds": th,
                                  "calibration_set": {"labelled_by": ["a", "b"]}})["status"] == "NOT_CALIBRATED"


@pytest.mark.parametrize("respell", [
    {"model": {"provider": " Anthropic ", "model_id": "CLAUDE-HAIKU-5-5", "model_version": "v2026-10-01"}},
    {"model": {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026.10.1.0"}},
    {"prompt_digest": "SHA256-" + "A" * 64},
    {"prompt_digest": "a" * 64},
])
def test_rv16_a_failing_requalification_cannot_hide_under_a_respelled_identity(respell):
    R = registry()
    calibrate(R)
    other = dict(JUDGE, **respell)
    calibrate(R, fp=20, fn=20, judge=other)
    assert JG.judge_identity(other) == JG.judge_identity(JUDGE)
    assert not R.calibrated("j04", JUDGE)
    assert not R.calibrated(" J04 ", JUDGE)                                    # RV18-J04-b: family is canonical


def test_rv17_punctuation_in_model_names_is_significant():
    a = dict(JUDGE, model=dict(JUDGE["model"], model_id="Qwen2-57B"))
    b = dict(JUDGE, model=dict(JUDGE["model"], model_id="Qwen2.5-7B"))
    assert JG.judge_identity(a) != JG.judge_identity(b)


def test_labellers_must_be_registered_humans_with_a_labeller_role():
    R = registry()
    item = [{"id": "x", "content_digest": "sha256:" + "1" * 64, "label": "POSITIVE"}]
    with pytest.raises(PolicyDenied):
        R.register_calibration_items(item, {"kind": "agent_role", "id": "builder"})
    with pytest.raises(PolicyDenied):
        R.register_calibration_items(item, {"kind": "human", "id": "nobody"})
    with pytest.raises(ValidationError):
        R.register_calibration_items([dict(item[0], risk_class="EXTREME")], QA)
    with pytest.raises(ValidationError):
        R.register_calibration_items([dict(item[0], label="MAYBE")], QA)


def test_one_labeller_is_not_independent():
    R = registry()
    mk = lambda lab, n: R.register_calibration_items(
        [{"id": f"{lab}{i}", "content_digest": bytes_digest(f"one|{lab}|{i}".encode()), "label": lab} for i in range(n)], QA)
    assert refused(lambda: R.calibrate("j04", JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}, dict(TH),
                                       {"item_sets": [mk("POSITIVE", 80), mk("NEGATIVE", 80)]}))
    assert R.latest("j04", JUDGE).status == "INVALID_RUN" and not R.calibrated("j04", JUDGE)
    # the derivation alone also refuses one labeller (or the same person spelled twice)
    for lab in (["human:qa"], ["human:qa", "human:QA"]):
        d = JG.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "thresholds": {}, "calibration_set": {"labelled_by": lab}})
        assert d["status"] == "NOT_CALIBRATED" and not d["metrics"]["independent_labellers"]


def test_unknown_item_set_and_bad_validity_are_recorded_invalid_runs():
    R = registry()
    assert refused(lambda: R.calibrate("j04", JUDGE, {"tp": 1, "fn": 0, "fp": 0, "tn": 1, "abstain": 0}, dict(TH),
                                       {"item_sets": ["art-unknown"]}))
    assert R.latest("j04", JUDGE).status == "INVALID_RUN"
    assert refused(lambda: calibrate(R, valid_for=365) if False else R.calibrate(
        "j04", JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}, dict(TH), {"item_sets": item_sets(R, "vf")}, valid_for=365))
    assert R.latest("j04", JUDGE).record["invalid_reasons"][0].startswith("SR-02: calibration validity")


def test_a_call_that_cannot_name_a_judge_is_refused_without_a_record():
    R = registry()
    assert refused(lambda: R.calibrate("j04", {"model": "x"}, {}, {}, {}))
    assert refused(lambda: R.calibrate(None, JUDGE, {}, {}, {}))
    assert R.records() == ()


def test_revocation_authority():
    R = registry()
    a = calibrate(R)
    with pytest.raises(PolicyDenied):
        R.revoke(a, "x", {"kind": "agent_role", "id": "builder"})
    with pytest.raises(ValidationError):
        R.revoke(a, " ", QA)
    R.revoke(a, "sampling regression", QA)
    assert not R.calibrated("j04", JUDGE)


# ---------------------------------------------------------------------------------------------------------- phase and fallback
def test_before_phase_4_every_judge_routes_to_human_review():
    R = registry(phase=1)
    calibrate(R)
    ok, why = R.qualification("j04", JUDGE)
    assert not ok and "phase 4" in why and R.route("j04", JUDGE) == "HUMAN_REVIEW"
    assert JG.JudgeRegistry(PID, Clock()).enabled_phase == RUNTIME_PHASE < 4                  # the runtime default is the deployed phase


def test_capability_phase_matches_the_contract():
    caps = yaml.safe_load((ROOT / "design/baseline/05-contracts/capability-availability.yaml").read_text())
    entries = caps if isinstance(caps, list) else caps.get("capabilities", caps)
    cj = next(c for c in entries if isinstance(c, dict) and c.get("capability") == "calibrated_judge")
    assert cj["available_from_phase"] == JG.CALIBRATED_JUDGE_FROM_PHASE and cj["fallback"] == "HUMAN_REVIEW"


def test_policy_matches_the_reference():
    assert JG.POLICY == {k: RS.POLICY[k] for k in JG.POLICY}


# ---------------------------------------------------------------------------------------------------------- persistence
def test_records_persist_and_the_latest_still_decides_after_restart(tmp_path):
    clk = Clock()
    eng = TransitionEngine(SqliteStateStore(tmp_path / "j.db"), guards={}, effects={})
    R = registry(engine=eng, clock=clk)
    a = calibrate(R)
    R.revoke(a, "drift")
    eng2 = TransitionEngine(SqliteStateStore(tmp_path / "j.db"), guards={}, effects={})
    R2 = registry(engine=eng2, clock=clk)
    assert [r.kind for r in R2.records()] == ["item_set", "item_set", "report", "revocation"]
    assert R2.qualification("j04", JUDGE) == (False, "current qualification is REVOKED")
    sets = R2.records("report")[0].record["calibration_set"]["item_sets"]
    assert refused(lambda: calibrate(R2, sets=sets))                          # reuse is still detected after restart
    calibrate(R2)
    assert R2.calibrated("j04", JUDGE)


# ---------------------------------------------------------------------------------------------------------- differential
def test_derive_calibration_equals_the_reference_on_random_reports():
    rnd = random.Random(1204)
    for _ in range(600):
        c = {k: rnd.choice([0, 1, 2, 5, 40, 74, 75, 80, 120]) for k in ("tp", "fn", "fp", "tn")}
        c["abstain"] = rnd.choice([0, 0, 3, 30])
        th = {k: rnd.choice([None, 0.01, 0.05, 0.2, 0.9, float("nan")]) for k in ("max_fpr", "max_fnr", "max_abstain_rate")}
        th["min_kappa"] = rnd.choice([None, 0.3, 0.6, 0.9])
        th = {k: v for k, v in th.items() if v is not None}
        lab = rnd.choice([["human:qa", "human:owner"], ["human:qa"], ["human:qa", "human:QA"], ["a", "b", "c"]])
        cs = {"labelled_by": lab}
        if rnd.random() < 0.3:
            cs["negatives"] = c["fp"] + c["tn"] + rnd.choice([0, 1])
        if rnd.random() < 0.3:
            cs["coverage_by_risk_class"] = {"HIGH": {"decided": rnd.choice([1, 10]), "abstain": rnd.choice([0, 5])}}
        mine = JG.derive_calibration({"confusion": c, "thresholds": th, "calibration_set": cs})
        ref = RS.derive_calibration({"confusion": c, "thresholds": th, "calibration_set": cs, "valid_until": 1})
        assert mine["status"] == ref["status"] and mine["metrics"] == ref["metrics"] and mine["required_sizes"] == ref["required_sizes"]


def test_wilson_and_sizes_equal_the_reference():
    for k, n in ((0, 0), (0, 74), (3, 80), (80, 80)):
        assert JG.wilson_upper(k, n) == RS.wilson_upper(k, n)
    for b in (0.01, 0.05, 0.1, 0.2):
        assert JG.min_n_for_bound(b) == RS.min_n_for_bound(b)


@pytest.mark.parametrize("v", ["2026-12-01", "v2026-12-01", "2026.12.1.0", "V1.2.0", "1.2", "latest", "", None, "ｖ1.0"])
def test_canonical_forms_equal_the_reference(v):
    assert JG.model_version(v) == RC.model_version(v)
    hx = "c" * 64
    for d in ("sha256-" + hx, "SHA256:" + hx.upper(), "sha256_" + hx, hx, "md5:x", None):
        assert JG.digest_id(d) == RC.digest_id(d)
