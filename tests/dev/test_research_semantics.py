"""Phase 2 workstream w3 (S2.3.2, S2.6.2, S2.7.3, S2.7.10; SR-09, SR-12, SR-13, SR-16; AT-FR-RS-11, -13, -14, -15, -17):
the deterministic research semantics of asmh/research/semantics.py on the acceptance cases of the frozen baseline
(audit7 H03, H06, H07; final audit J05; negatives.failed_research) and differentially against the reference kernel
on generated inputs."""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

from asmh.research import api as R
from asmh.research import semantics as S

ROOT = Path(__file__).resolve().parents[2]


def _ref():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    from asmh_ref import semantic as RS          # noqa: PLC0415
    return RS


# ---------------------------------------------------------------- AT-FR-RS-13 (AU7-H03)
SRC3 = {"U1": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o1"},
        "U2": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o2"},
        "P1": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "origin_experiment": "o3"}}


def _sup(s):
    return {"source_id": s, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}


def _claim(pv, materiality="DECISIVE"):
    return {"id": "CLM-1", "materiality": materiality, "passage_verdicts": pv, "applicability": {"match": "MATCH"},
            "experimental_strength": {"grade": "MODERATE"}}


def test_h03n_two_unverified_sources_unsupported():
    assert S.derive_claim(_claim([_sup("U1"), _sup("U2")]), SRC3)["status"] == "UNSUPPORTED"


def test_h03n2_same_origin_counts_once():
    same = {"A": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o9"},
            "B": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o9"}}
    d = S.derive_claim(_claim([_sup("A"), _sup("B")]), same)
    assert d == {"status": "UNSUPPORTED", "independent_origins": 1}


def test_h03p_fresh_primary_supports():
    assert S.derive_claim(_claim([_sup("U1"), _sup("U2"), _sup("P1")]), SRC3)["status"] == "SUPPORTED"


def test_independence_by_publisher_and_host():
    srcs = {"A": {"quality": "SECONDARY", "origin_experiment": "o1", "identity": {"publisher": "ACME Labs"}},
            "B": {"quality": "SECONDARY", "origin_experiment": "o2", "identity": {"publisher": "acme  labs."}},
            "C": {"quality": "SECONDARY", "origin_experiment": "o3", "url_host": "docs.example.org"},
            "D": {"quality": "SECONDARY", "origin_experiment": "o4", "url_host": "docs.example.org"}}
    assert S.derive_claim(_claim([_sup("A"), _sup("B")]), srcs)["independent_origins"] == 1
    assert S.derive_claim(_claim([_sup("C"), _sup("D")]), srcs)["independent_origins"] == 1
    assert S.derive_claim(_claim([_sup("A"), _sup("C")]), srcs) == {"status": "SUPPORTED", "independent_origins": 2}


def test_contradicting_passage_contests():
    con = {"source_id": "P1", "side": "CONTRADICTING", "valid_quote": True, "entailment": "CONTRADICTS"}
    assert S.derive_claim(_claim([_sup("P1"), con]), SRC3)["status"] == "CONTESTED"
    assert S.derive_claim(_claim([con]), SRC3)["status"] == "CONTRADICTED"
    assert S.derive_claim(_claim([dict(_sup("P1"), valid_quote=False)]), SRC3)["status"] == "UNSUPPORTED"


def test_decisive_needs_applicability_and_strength():
    c = _claim([_sup("P1")])
    assert S.derive_claim(dict(c, applicability={"match": "UNKNOWN"}), SRC3)["status"] == "UNSUPPORTED"
    assert S.derive_claim(dict(c, experimental_strength={"grade": "NONE"}), SRC3)["status"] == "UNSUPPORTED"
    assert S.derive_claim(dict(c, materiality="CONTEXT", applicability={"match": "UNKNOWN"}), SRC3)["status"] == "SUPPORTED"


# ---------------------------------------------------------------- AT-FR-RS-14 (AU7-H06)
LED6 = {"claims": [{"id": "CLM-1", "status": "SUPPORTED", "materiality": "DECISIVE"},
                   {"id": "CLM-2", "status": "UNSUPPORTED", "materiality": "DECISIVE"}]}
GOOD6 = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"], "extraction_report_digest": "d1", "report_version_digest": "d1",
         "extracted_statements": [
             {"text": "X prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
             {"text": "Adopt X", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "RECOMMENDATION"},
             {"text": "X may need tuning", "material": True, "verdict": "LABELLED_CONTESTED", "kind": "UNCERTAINTY", "labelled": True}]}


def test_h06n_only_non_material_statements_fail():
    r1 = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"],
          "extracted_statements": [{"text": "X is popular", "material": False, "verdict": "SUPPORTED"}]}
    assert S.derive_report_audit(r1, LED6)["status"] == "FAIL"


def test_h06n2_only_labelled_contested_fails():
    r2 = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"], "extracted_statements": [
        {"text": "X may scale", "material": True, "verdict": "LABELLED_CONTESTED", "matched_claim": "CLM-1", "kind": "FACT"}]}
    assert S.derive_report_audit(r2, LED6)["status"] == "FAIL"


def test_h06n3_stale_extraction_fails_and_h06p_passes():
    assert S.derive_report_audit(GOOD6, LED6)["status"] == "PASS"
    assert S.derive_report_audit(dict(GOOD6, extraction_report_digest="d0"), LED6)["status"] == "FAIL"


def test_h06_unlabelled_hypothesis_and_wrong_recommendation_fail():
    bad = copy.deepcopy(GOOD6)
    bad["extracted_statements"][2]["labelled"] = False
    assert S.derive_report_audit(bad, LED6)["status"] == "FAIL"
    assert S.derive_report_audit(dict(GOOD6, recommendation="Adopt Y"), LED6)["status"] == "FAIL"
    assert S.sr13_report(dict(GOOD6, audit={"status": "PASS"}), LED6) == []
    assert S.sr13_report(dict(GOOD6, recommendation="Adopt Y", audit={"status": "PASS"}), LED6)


# ---------------------------------------------------------------- AT-FR-RS-15 (AU7-H07, semantic part)
PLAN7 = {"subtasks": [{"id": "ST-1", "type": "SPIKE", "status": "SUCCEEDED", "depends_on": []},
                      {"id": "ST-2", "type": "SPIKE", "status": "SUCCEEDED", "depends_on": []},
                      {"id": "ST-3", "type": "SEARCH", "status": "RUNNING", "depends_on": ["ST-2"]}]}


def test_h07n_one_replay_does_not_accept_another_spike():
    acc = S.accepted_subtasks(PLAN7, None, {"ST-1"})
    assert "ST-2" not in acc and "ST-1" in acc                                  # H07n refused, H07p accepted
    assert any("ST-3 ran although dependency ST-2" in e for e in S.sr09_research_plan(PLAN7, accepted=acc))


def test_h07n2_boolean_form_refused():
    assert S.accepted_subtasks(PLAN7, None, True) == set()


def test_spike_replay_consistency():
    rep = {"metrics": [{"name": "p95", "option": "pg", "value": 31.0}], "replay": {"rel_tol": 0.1, "metrics": [{"name": "p95", "option": "pg", "value": 32.5}]}}
    assert S.derive_spike(rep) == "REPLAYED_CONSISTENT"
    assert S.derive_spike(dict(rep, replay={"rel_tol": 0.5, "metrics": [{"name": "p95", "option": "pg", "value": 40.0}]})) == "REPLAY_FAILED"   # tolerance only tightens
    assert S.derive_spike(dict(rep, replay={"rel_tol": float("inf"), "metrics": rep["replay"]["metrics"]})) == "REPLAY_FAILED"
    assert S.derive_spike(dict(rep, replay={"rel_tol": 0.1, "metrics": rep["replay"]["metrics"] * 2})) == "REPLAY_FAILED"
    assert S.derive_spike({"metrics": rep["metrics"]}) == "CLAIMED"
    assert S.sr16_spike(dict(rep, status="REPLAYED_CONSISTENT")) == []


# ---------------------------------------------------------------- AT-FR-RS-17 (FA-J05 semantic part)
def _j05():
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}],
            "subtasks": [{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "type": "SEARCH", "status": "PRUNED", "depends_on": [], "addresses": ["U-LAT"]},
                         {"id": "ST-9", "question": "synthesis", "type": "SYNTHESIS", "status": "SUCCEEDED", "depends_on": [], "addresses": []}]}
    led = {"claims": [{"id": "CLM-1", "statement": "The algorithm is implemented in Python", "status": "SUPPORTED",
                       "materiality": "DECISIVE", "subtask_ids": ["ST-1"]}]}
    return plan, led


def test_j05_a_b_c_refused_and_p_accepted():
    plan, led = _j05()
    assert S.derive_outcome(plan, led, True) != "SUFFICIENT"                                   # J05-a pruned
    p2 = copy.deepcopy(plan)
    p2["subtasks"][0]["status"] = "SUCCEEDED"
    assert S.derive_outcome(p2, led, True) != "SUFFICIENT"                                     # J05-b no relevance
    l3 = copy.deepcopy(led)
    l3["claims"][0]["answers"] = [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(p2["subtasks"][0])}]
    assert S.derive_outcome(p2, l3, True) == "SUFFICIENT"                                      # J05-p
    p4 = copy.deepcopy(p2)
    p4["subtasks"][0]["question"] = "Does Postgres meet p95 < 10 ms?"
    assert S.derive_outcome(p4, l3, True) != "SUFFICIENT"                                      # J05-c changed question
    assert S.derive_outcome(p2, l3, False) != "SUFFICIENT"                                     # audit must pass
    assert S.derive_outcome(p2, l3, True, required_unknowns=["U-LAT", "U-SEC"]) != "SUFFICIENT"  # unknowns only grow


def test_answer_names_unknowns_when_subtask_addresses_several():
    node = {"id": "ST-1", "question": "q", "type": "SEARCH", "addresses": ["U1", "U2"]}
    c = {"answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node)}]}
    assert S.answered_unknowns(c, node) == []                                                  # RV11-J05-a
    c["answers"][0]["unknowns"] = ["U2", "U9"]
    assert S.answered_unknowns(c, node) == ["U2"]


# ---------------------------------------------------------------- AT-FR-RS-11 failed research, resolution table
def test_failed_node_blocks_dependants():
    plan = {"subtasks": [{"id": "ST-1", "type": "SEARCH", "status": "FAILED", "depends_on": []},
                         {"id": "ST-2", "type": "SPIKE", "status": "PENDING", "depends_on": ["ST-1"]}]}
    assert S.ready_frontier(plan) == []
    run = copy.deepcopy(plan)
    run["subtasks"][1]["status"] = "RUNNING"
    assert any("ST-2 ran although dependency ST-1 is FAILED" in e for e in S.sr09_research_plan(run))
    waived = copy.deepcopy(plan)
    waived["subtasks"][0].update(status="WAIVED", waiver={"approval": "apr_1"})
    assert S.ready_frontier(waived) == ["ST-2"]


@pytest.mark.parametrize("outcome,audit,kinds,ok", [
    ("SUFFICIENT", True, [], True), ("SUFFICIENT", False, [], False),
    ("INCONCLUSIVE", False, [], False), ("INCONCLUSIVE", False, ["RISK_ACCEPTANCE"], True),
    ("INCONCLUSIVE", False, ["REVIEW"], False), ("BUDGET_EXHAUSTED", False, ["RISK_ACCEPTANCE"], True),
    ("EXPERT_REVIEW_REQUIRED", False, ["REVIEW"], True), ("EXPERT_REVIEW_REQUIRED", False, ["RISK_ACCEPTANCE"], False),
    ("SOURCE_UNAVAILABLE", True, ["REVIEW", "RISK_ACCEPTANCE"], False), ("IN_PROGRESS", True, ["REVIEW"], False)])
def test_resolution_table(outcome, audit, kinds, ok):
    assert S.resolution(outcome, audit_pass=audit, approval_kinds_bound=kinds)[0] is ok


def test_outcome_derivation_order():
    plan = {"level": 2, "unknowns": ["U1"], "ephemeral_rubric": [], "subtasks": [{"id": "ST-1", "type": "SEARCH", "status": "PENDING", "depends_on": []}]}
    assert S.derive_outcome(plan) == "IN_PROGRESS"
    assert S.derive_outcome(plan, budget_exhausted=True) == "BUDGET_EXHAUSTED"
    assert S.derive_outcome(plan, source_unavailable=True) == "SOURCE_UNAVAILABLE"
    assert S.derive_outcome(dict(plan, level=3)) == "EXPERT_REVIEW_REQUIRED"
    done = copy.deepcopy(plan)
    done["subtasks"][0]["status"] = "SUCCEEDED"
    assert S.derive_outcome(done) == "INCONCLUSIVE"
    assert any("SUFFICIENT but derived" in e for e in S.sr09_research_plan(dict(done, outcome="SUFFICIENT")))


# ---------------------------------------------------------------- C09.2 plan_check, controller history
def _plan_shape():
    return {"unknowns": ["U1"], "persistent_rubric": [{"id": "R1"}], "scope": {"time_window": "2020-01-01..2026-12-01"},
            "subtasks": [{"id": "ST-1", "type": "SEARCH", "depth": 0, "depends_on": [], "addresses": ["U1"]},
                         {"id": "ST-2", "type": "SPIKE", "depth": 1, "depends_on": ["ST-1"], "addresses": ["R1"]},
                         {"id": "ST-3", "type": "SYNTHESIS", "depth": 2, "depends_on": ["ST-2"], "addresses": ["U1"]}]}


def test_plan_check_accepts_well_formed_plan():
    assert S.plan_check(_plan_shape()) == []


@pytest.mark.parametrize("mutate,needle", [
    (lambda p: p["subtasks"][1].update(depth=0), "same depth"),
    (lambda p: p["subtasks"][0].update(depends_on=["ST-2"]), "cycle"),
    (lambda p: p["subtasks"][2].update(type="INTEGRATE"), "exactly one SYNTHESIS"),
    (lambda p: p["subtasks"].append({"id": "ST-4", "type": "SEARCH", "depth": 3, "depends_on": ["ST-3"], "addresses": ["U1"]}), "last stage"),
    (lambda p: p["subtasks"][0].update(addresses=["U9"]), "rule 4"),
    (lambda p: p["subtasks"][1].update(depth=4), "exceeds"),
    (lambda p: p["scope"].update(time_window="last 2 years"), "relative"),
    (lambda p: p["subtasks"].append(dict(p["subtasks"][0])), "duplicate subtask id"),
    (lambda p: p["subtasks"][1].update(depends_on=["ST-7"]), "unknown subtask")])
def test_plan_check_rejects(mutate, needle):
    p = _plan_shape()
    mutate(p)
    assert any(needle in e for e in S.plan_check(p)), S.plan_check(p)


def test_history_ran_subtasks_immutable_and_unknowns_grow():
    p = _plan_shape()
    p["subtasks"][0]["status"] = "SUCCEEDED"
    for s in p["subtasks"][1:]:
        s["status"] = "PENDING"
    h = S.advance_history(p, {"ran": {}, "unknowns": []})
    assert S.plan_history_problems(p, h) == []
    reset = copy.deepcopy(p)
    reset["subtasks"][0].update(status="PENDING", question="a different question")           # RV9-H07-b
    assert any("has run" in e for e in S.plan_history_problems(reset, h))
    gone = copy.deepcopy(p)
    gone["unknowns"] = ["U-EASY"]
    assert any("unknowns only grow" in e for e in S.plan_history_problems(gone, h))


# ---------------------------------------------------------------- differential against the reference kernel
def _gen_plan(rng):
    n = rng.randint(1, 5)
    sts = []
    for i in range(1, n + 1):
        deps = sorted(rng.sample([f"ST-{j}" for j in range(1, i)], k=min(i - 1, rng.randint(0, 2))))
        sts.append({"id": f"ST-{i}", "question": rng.choice(["qa", "qb"]), "type": rng.choice(["SEARCH", "SPIKE", "READ", "SYNTHESIS"]),
                    "depends_on": deps, "addresses": rng.sample(["U1", "U2"], k=rng.randint(0, 2)),
                    "status": rng.choice(["PENDING", "RUNNING", "SUCCEEDED", "FAILED", "PRUNED", "WAIVED"])})
        if sts[-1]["status"] == "WAIVED" and rng.random() < 0.5:
            sts[-1]["waiver"] = {"approval": "apr"}
    refl = [{"outcomes": [{"action_id": s["id"], "result": rng.choice(["ACCEPTED", "REJECTED", "REVISED_ACCEPTED"])} for s in sts]}]
    return {"level": rng.choice([2, 2, 3]), "unknowns": rng.sample(["U1", "U2"], k=rng.randint(1, 2)), "subtasks": sts,
            "ephemeral_rubric": [{"gap_type": rng.choice(["NONE", "NONE", "COVERAGE_GAP"])}], "reflections": refl,
            "executions": [{"action_ids": [s["id"] for s in sts if rng.random() < 0.5]}],
            "outcome": rng.choice([None, "IN_PROGRESS", "SUFFICIENT"])}


def _gen_ledger(rng, plan, digest_fn):
    claims = []
    for i in range(rng.randint(0, 3)):
        sts = rng.sample([s["id"] for s in plan["subtasks"]], k=min(len(plan["subtasks"]), rng.randint(0, 2)))
        ans = []
        for st in sts:
            node = next(s for s in plan["subtasks"] if s["id"] == st)
            if rng.random() < 0.7:
                a = {"subtask_id": st, "subtask_digest": digest_fn(node) if rng.random() < 0.9 else "sha256:x"}
                if rng.random() < 0.5:
                    a["unknowns"] = rng.sample(["U1", "U2"], k=rng.randint(0, 2))
                ans.append(a)
        claims.append({"id": f"CLM-{i}", "status": rng.choice(["SUPPORTED", "CONTESTED", "PROPOSED"]),
                       "materiality": rng.choice(["DECISIVE", "SUPPORTING"]), "subtask_ids": sts, "answers": ans})
    return {"claims": claims}


def test_differential_sr09_and_outcome():
    RS = _ref()
    rng = random.Random(20261214)
    deviations = 0
    for _ in range(400):
        plan = _gen_plan(rng)
        seed = rng.random()
        led_mine = _gen_ledger(random.Random(seed), plan, S.subtask_spec_digest)
        led_ref = _gen_ledger(random.Random(seed), plan, RS.subtask_spec_digest)
        spikes = set(rng.sample([s["id"] for s in plan["subtasks"]], k=min(1, len(plan["subtasks"]))))
        audit = rng.choice([True, False, None])
        assert S.accepted_subtasks(plan, led_mine, spikes) == RS.accepted_subtasks(plan, led_ref, spikes)
        acc = S.accepted_subtasks(plan, led_mine, spikes)
        assert S.ready_frontier(plan, acc) == RS.ready_frontier(plan, acc)
        # DEV-RS-1 is the ONLY difference allowed, and it must occur exactly where it is specified: no pending subtask,
        # level 2 and a DECISIVE claim that is CONTESTED (expert review) or not SUPPORTED (never SUFFICIENT)
        ref, want = RS.derive_outcome(plan, led_ref, audit), None
        decisive = {c["status"] for c in led_ref["claims"] if c["materiality"] == "DECISIVE"}
        pending = any(s["status"] in ("PENDING", "RUNNING") and s["type"] != "SYNTHESIS" for s in plan["subtasks"])
        if plan["level"] == 2 and not pending and "CONTESTED" in decisive:
            want = "EXPERT_REVIEW_REQUIRED"
        elif ref == "SUFFICIENT" and decisive - {"SUPPORTED"}:
            want = "INCONCLUSIVE"
        deviations += want is not None and want != ref
        got = S.derive_outcome(plan, led_mine, audit)
        assert got == (want or ref)
        rest = dict(plan, outcome=None)
        assert S.sr09_research_plan(rest, led_mine, audit) == RS.sr09_research_plan(rest, led_ref, audit)
        extra = [f"SR-09: SUFFICIENT but derived {got}"] if plan["outcome"] == "SUFFICIENT" and got != "SUFFICIENT" else []
        assert S.sr09_research_plan(plan, led_mine, audit) == S.sr09_research_plan(rest, led_mine, audit) + extra
    assert deviations > 0


def test_contested_decisive_claim_beside_a_supported_one_is_never_sufficient():
    """FR-RS-06 (DEV-RS-1): the reference kernel answers SUFFICIENT here."""
    node = {"id": "ST-1", "question": "q", "type": "SEARCH", "status": "SUCCEEDED", "depends_on": [], "addresses": ["U1"]}
    plan = {"level": 2, "unknowns": ["U1"], "ephemeral_rubric": [{"gap_type": "NONE"}], "subtasks": [node]}
    c1 = {"id": "CLM-1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"],
          "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U1"]}]}
    assert S.derive_outcome(plan, {"claims": [c1]}, True) == "SUFFICIENT"
    for st, want in (("CONTESTED", "EXPERT_REVIEW_REQUIRED"), ("UNSUPPORTED", "INCONCLUSIVE"), ("PROPOSED", "INCONCLUSIVE")):
        for order in (1, -1):
            cl = [c1, {"id": "CLM-2", "status": st, "materiality": "DECISIVE", "subtask_ids": []}][::order]
            assert S.derive_outcome(plan, {"claims": cl}, True) == want
    assert S.derive_outcome(dict(plan, unknowns=[]), {"claims": [c1]}, True) == "INCONCLUSIVE"


def test_differential_claims_reports_spikes():
    RS = _ref()
    rng = random.Random(7)
    quals = ["PRIMARY_OFFICIAL", "PRIMARY_PREPRINT", "SECONDARY", "UNVERIFIED", "PRIMARY_SOURCE_CODE", "BLOG"]
    for _ in range(400):
        srcs = {f"S{i}": {"quality": rng.choice(quals), "fresh": rng.random() < 0.5, "origin_experiment": rng.choice(["o1", "o2", "o3", ""]),
                          "identity": {"publisher": rng.choice(["Acme", "acme", "Other Org", None]), "url": rng.choice(["https://a.example.org/x", "https://b.example.org/y", "http://A.example.org/z", ""])},
                          "catalog_org": rng.choice([None, "Acme"])} for i in range(4)}
        pv = [{"source_id": rng.choice(list(srcs)), "side": rng.choice(["SUPPORTING", "CONTRADICTING"]), "valid_quote": rng.random() < 0.8,
               "entailment": rng.choice(["SUPPORTS", "CONTRADICTS", "NEUTRAL"])} for _ in range(rng.randint(0, 4))]
        c = {"id": "CLM-1", "materiality": rng.choice(["DECISIVE", "CONTEXT"]), "passage_verdicts": pv,
             "applicability": {"match": rng.choice(["MATCH", "UNKNOWN"])}, "experimental_strength": {"grade": rng.choice(["MODERATE", "NONE"])}}
        # DEV-RS-3: a passage found contradicting contradicts, so the reference is asked with it on that side
        filed = dict(c, passage_verdicts=[dict(p, side="CONTRADICTING") if p["entailment"] == "CONTRADICTS" else p for p in pv])
        assert S.derive_claim(c, srcs) == RS.derive_claim(filed, srcs)
        led = {"claims": [{"id": f"CLM-{i}", "status": rng.choice(["SUPPORTED", "CONTESTED", "UNSUPPORTED"]),
                           "materiality": rng.choice(["DECISIVE", "SUPPORTING"])} for i in range(3)]}
        st = [{"text": rng.choice(["Adopt X", "X is fast", "maybe"]), "material": rng.random() < 0.7,
               "verdict": rng.choice(["SUPPORTED", "LABELLED_CONTESTED", "UNSUPPORTED"]), "matched_claim": f"CLM-{rng.randint(0, 3)}",
               "kind": rng.choice(["FACT", "RECOMMENDATION", "HYPOTHESIS"]), "labelled": rng.random() < 0.5} for _ in range(rng.randint(0, 3))]
        rep = {"recommendation": rng.choice(["Adopt X", ""]), "cited_claims": rng.sample([f"CLM-{i}" for i in range(3)], k=rng.randint(0, 2)),
               "extracted_statements": st}
        if rng.random() < 0.5:
            rep.update(extraction_report_digest=rng.choice(["d1", "d2"]), report_version_digest="d1")
        assert S.derive_report_audit(rep, led) == RS.derive_report_audit(rep, led)
        ms = [{"name": "m", "option": o, "value": rng.choice([1.0, 10.0, float("nan")])} for o in rng.sample(["a", "b"], k=rng.randint(1, 2))]
        spk = {"metrics": ms, "replay": {"rel_tol": rng.choice([0.05, 0.2, -1]),
                                         "metrics": [dict(m, value=(m["value"] * rng.choice([1.0, 1.04, 1.5]))) for m in ms]}}
        assert S.derive_spike(spk) == RS.derive_spike(spk)


def test_api_exports_semantics():
    assert R.derive_outcome is S.derive_outcome and R.resolution is S.resolution
