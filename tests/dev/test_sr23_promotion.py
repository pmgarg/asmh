"""S0.4.3: SR-23 harness promotion check over a run_comparison report (asmh/evals/promotion.py)."""
import copy
import json
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.api import sr23_promotion
from asmh.evals.api import verify_report_digest

ROOT = Path(__file__).resolve().parents[2]
TASKS = [f"t{i:02d}" for i in range(12)]


def report(cand, baselines, *, purpose="ACCEPTANCE", status="COMPLETE", mmi=0.03, budgets=None, tasks=TASKS):
    budgets = budgets or {}
    cfgs = [{"id": "cand", "role": "CANDIDATE", "total_budget_usd": 10.0, "per_task": {t: cand(t) for t in tasks}}]
    for role, f in baselines.items():
        cfgs.append({"id": role.lower(), "role": role, "total_budget_usd": budgets.get(role, 10.0),
                     "per_task": {t: f(t) for t in tasks}})
    r = {"purpose": purpose, "status": status, "mmi": mmi, "tasks": list(TASKS), "configurations": cfgs}
    r["report_digest"] = record_digest(r)
    return r


def jitter(base):
    return lambda t: base + (0.02 if int(t[1:]) % 2 else -0.02)


THREE = {"BEST_OF_N": jitter(0.40), "SEQUENTIAL_REFINEMENT": jitter(0.45), "HARNESS_SCALING": jitter(0.42)}


def test_promotes_only_when_every_paired_bound_reaches_the_mmi():
    got = sr23_promotion(report(jitter(0.80), THREE), "cand")
    assert got["decision"] == "PROMOTE" and got["errors"] == [] and set(got["lower_bounds"]) == set(THREE)
    near = sr23_promotion(report(jitter(0.47), THREE), "cand")       # beats two, not sequential refinement
    assert near["decision"] == "REJECT" and any("SEQUENTIAL_REFINEMENT has lower bound" in e for e in near["errors"])


@pytest.mark.parametrize("mutate, reason", [
    (lambda b: b.pop("HARNESS_SCALING"), "baseline HARNESS_SCALING missing"),
    (lambda b: b.pop("BEST_OF_N"), "baseline BEST_OF_N missing"),
])
def test_all_three_matched_baselines_are_required(mutate, reason):
    b = dict(THREE)
    mutate(b)
    got = sr23_promotion(report(jitter(0.9), b), "cand")
    assert got["decision"] == "REJECT" and reason in " ".join(got["errors"])


def test_budget_must_match_within_five_percent():
    ok = sr23_promotion(report(jitter(0.9), THREE, budgets={"BEST_OF_N": 10.5}), "cand")
    bad = sr23_promotion(report(jitter(0.9), THREE, budgets={"BEST_OF_N": 9.4}), "cand")
    assert ok["decision"] == "PROMOTE"
    assert bad["decision"] == "REJECT" and "not within 5%" in " ".join(bad["errors"])


def test_descriptive_incomplete_tampered_or_too_few_tasks_never_promote():
    assert "only an ACCEPTANCE" in " ".join(sr23_promotion(report(jitter(.9), THREE, purpose="DESCRIPTIVE"),
                                                           "cand")["errors"])
    assert "not COMPLETE" in " ".join(sr23_promotion(report(jitter(.9), THREE, status="INVALID"), "cand")["errors"])
    few = report(jitter(.9), THREE, tasks=TASKS[:9])
    assert "at least 10" in " ".join(sr23_promotion(few, "cand")["errors"])
    r = report(jitter(.9), THREE)
    t = copy.deepcopy(r)
    t["configurations"][1]["per_task"]["t00"] = 0.0
    assert verify_report_digest(r) and not verify_report_digest(t)
    assert sr23_promotion(t, "cand") == {"rule": "SR-23", "decision": "REJECT", "lower_bounds": {}, "mmi": None,
                                        "errors": ["SR-23: report digest does not verify"]}


def test_policy_may_raise_the_mmi_but_not_lower_it():
    r = report(jitter(0.50), THREE, mmi=0.03)
    assert sr23_promotion(r, "cand")["decision"] == "PROMOTE"
    assert sr23_promotion(r, "cand", policy_mmi=0.2)["decision"] == "REJECT"
    hard = report(jitter(0.50), THREE, mmi=0.5)
    assert sr23_promotion(hard, "cand", policy_mmi=0.0)["mmi"] == 0.5


def test_mandatory_control_paths_come_from_changed_files():
    got = sr23_promotion(report(jitter(.9), THREE), "cand", changed_files=["asmh/security/gateway.py", "x.py"],
                         mandatory_paths={"asmh/security/gateway.py": "MC-BUDGET"})
    assert got["decision"] == "REJECT" and "MC-BUDGET" in got["errors"][0]


def test_the_cr0006_pipeline_baseline_report_verifies_and_cannot_promote():
    r = json.loads((ROOT / "candidates/cr-0006-baseline/report.json").read_text())
    assert verify_report_digest(r) and r["purpose"] == "DESCRIPTIVE"
    roles = {c["role"] for c in r["configurations"]}
    assert {"PLAIN_AGENT", "BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING"} <= roles
    assert len({c["total_budget_usd"] for c in r["configurations"]}) == 1          # matched budget
    got = sr23_promotion(r, "plain_agent")
    assert got["decision"] == "REJECT" and "only an ACCEPTANCE" in got["errors"][0]
