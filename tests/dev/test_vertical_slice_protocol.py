"""S0.5.2 (FR-EV-17): vertical-slice pre-registration rules, review binding and executable analysis plan."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.evals.api import (ProtocolReview, analyse, check_protocol, load_protocol, protocol_digest, run_authorised,
                            total_tasks)


def proto() -> dict:
    return copy.deepcopy(thaw(load_protocol()))


def approved(p: dict, reviewer: str = "Prateek") -> ProtocolReview:
    return ProtocolReview(protocol_digest(p), reviewer, "APPROVED", "2026-12-11T12:00:00Z",
                          tuple(o["id"] for o in p.get("open_items") or []))


def test_registered_protocol_satisfies_rules_and_is_awaiting_review():
    p = load_protocol()
    assert check_protocol(p) == []
    assert p["status"] == "DRAFT_FOR_REVIEW"
    assert protocol_digest(p).startswith("sha256:")


def test_loaded_protocol_is_immutable():
    p = load_protocol()
    with pytest.raises(TypeError):
        p["analysis"]["mmi"] = 0.0  # type: ignore[index]


@pytest.mark.parametrize("mutate, expect", [
    (lambda p: p["arms"].pop(1), "arm B"),
    (lambda p: p["arms"][2].update(matched_to="F"), "arm C must be matched to A"),
    (lambda p: p["analysis"].update(trials_per_arm_task=4), "trials_per_arm_task"),
    (lambda p: p["analysis"].update(trials_per_arm_task=True), "trials_per_arm_task"),
    (lambda p: p["analysis"].update(infrastructure_failure_score=None), "infrastructure_failure_score"),
    (lambda p: p["analysis"].update(correction="bonferroni"), "analysis.correction"),
    (lambda p: p["analysis"].update(mmi=0.01), "analysis.mmi"),
    (lambda p: p["analysis"].update(mmi=float("nan")), "analysis.mmi"),
    (lambda p: p["analysis"].update(report_losses=False), "report_losses"),
    (lambda p: p["analysis"].update(comparisons=["A", "B"]), "comparisons"),
    (lambda p: p["budget"].update(tolerance=0.2), "tolerance"),
    (lambda p: p["budget"]["includes"].remove("human_review_minutes"), "human_review_minutes"),
    (lambda p: p["governance"].update(same_mandatory_controls=False), "same_mandatory_controls"),
    (lambda p: p["endpoints"].pop(), "false_alarm_rate"),
    (lambda p: p["slices"][0].update(false_alarm_controls=[]), "false-alarm control"),
    (lambda p: p["slices"][1].update(seeded_defects=[]), "seeded-defect"),
    (lambda p: p["slices"][2].update(hidden_from_arms=False), "hidden"),
    (lambda p: p["slices"].pop(), "SLICE-3 missing"),
    (lambda p: p["slices"][1]["tasks"].append("S1-T1-build"), "unique"),
])
def test_every_rule_rejects_its_violation(mutate, expect):
    p = proto()
    mutate(p)
    problems = check_protocol(p)
    assert any(expect in x for x in problems), problems


@pytest.mark.parametrize("cap", ["sandbox", "protected_tests", "policy_floor", "secret_isolation", "nonexistent"])
def test_ablation_of_a_mandatory_control_is_refused(cap):
    p = proto()
    p["slices"][0]["ablations"] = [{"id": "F-bad", "disables": cap, "reason": "x"}]
    assert any("never ablated" in x for x in check_protocol(p))


def test_no_run_without_review():
    p = proto()
    with pytest.raises(PolicyDenied, match="not reviewed"):
        run_authorised(p, None, "SLICE-1")


def test_review_bound_to_digest_edit_voids_it():
    p = proto()
    r = approved(p)
    p["analysis"]["trials_per_arm_task"] = 6        # still valid, but a different protocol
    with pytest.raises(PolicyDenied, match="different protocol digest"):
        run_authorised(p, r, "SLICE-1")


def test_author_cannot_review_and_rejection_blocks():
    p = proto()
    with pytest.raises(PolicyDenied, match="author"):
        run_authorised(p, approved(p, reviewer="builder"), "SLICE-1")
    r = ProtocolReview(protocol_digest(p), "Prateek", "CHANGES_REQUESTED", "t", ())
    with pytest.raises(PolicyDenied, match="CHANGES_REQUESTED"):
        run_authorised(p, r, "SLICE-1")


def test_open_items_and_unselected_slices_block_runs():
    p = proto()
    r = ProtocolReview(protocol_digest(p), "Prateek", "APPROVED", "t", ("OI-1",))
    with pytest.raises(PolicyDenied, match="open items"):
        run_authorised(p, r, "SLICE-1")
    r = approved(p)
    run_authorised(p, r, "SLICE-1")                  # FIXED subject: allowed once everything is closed
    with pytest.raises(PolicyDenied, match="not selected"):
        run_authorised(p, r, "SLICE-2")


def test_invalid_protocol_cannot_be_authorised_even_with_review():
    p = proto()
    p["analysis"]["trials_per_arm_task"] = 1
    with pytest.raises(PolicyDenied, match="own rules"):
        run_authorised(p, approved(p), "SLICE-1")


def _scores(p, f_score=0.9, base=0.5, n=5, infra_fail_f=0, slices=None):
    tasks = [t for s in p["slices"] if slices is None or s["id"] in slices for t in s["tasks"]]
    out = {}
    for arm in ["F", "A", "B", "C", "D", "E"]:
        v = f_score if arm == "F" else base
        out[arm] = {t: [v] * n for t in tasks}
    for i in range(infra_fail_f):
        out["F"][tasks[0]][i] = None
    return out


def test_analysis_runs_and_is_descriptive_below_ten_tasks():
    p = proto()
    assert total_tasks(p) == 5
    res = analyse(p, _scores(p), reviewed=True)
    assert [r.baseline for r in res] == ["A", "B", "C", "D", "E"]
    assert all(r.qualification == "DESCRIPTIVE" and r.verdict == "NOT_QUALIFIED" for r in res)
    assert all(r.mmi == 0.03 for r in res)


def test_analysis_acceptance_with_enough_tasks_and_review_only():
    p = proto()
    p["slices"][0]["tasks"] = [f"S1-T{i}" for i in range(1, 7)]    # 6 + 3 + 1 = 10 tasks
    sc = _scores(p)
    assert all(r.verdict == "BETTER" for r in analyse(p, sc, reviewed=True))
    assert all(r.qualification == "DESCRIPTIVE" for r in analyse(p, sc, reviewed=False))
    # a win inside the noise band is no difference
    assert all(r.verdict == "NO_DIFFERENCE" for r in analyse(p, _scores(p, f_score=0.52), reviewed=True))


def test_infrastructure_failures_count_as_zero():
    p = proto()
    clean = analyse(p, _scores(p, slices=["SLICE-1"]), slice_ids=["SLICE-1"])
    failed = analyse(p, _scores(p, infra_fail_f=5, slices=["SLICE-1"]), slice_ids=["SLICE-1"])
    assert clean[0].mean_difference == pytest.approx(0.4)
    assert failed[0].mean_difference == pytest.approx(-0.5)


@pytest.mark.parametrize("break_it, match", [
    (lambda s: s["A"]["S1-T1-build"].pop(), "trials, protocol requires 5"),
    (lambda s: s.pop("E"), "no scores for arms"),
    (lambda s: s["B"].pop("S1-T1-build"), "exactly the registered tasks"),
    (lambda s: s["B"].update(extra=[1] * 5), "exactly the registered tasks"),
    (lambda s: s["C"]["S1-T1-build"].__setitem__(0, 1.5), r"\[0, 1\]"),
    (lambda s: s["C"]["S1-T1-build"].__setitem__(0, True), r"\[0, 1\]"),
])
def test_analysis_refuses_data_outside_the_plan(break_it, match):
    p = proto()
    s = _scores(p)
    break_it(s)
    with pytest.raises(ValidationError, match=match):
        analyse(p, s)
