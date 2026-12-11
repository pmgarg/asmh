"""S0.3.4 (FR-EV-01 mandatory control, FR-EV-03) runner and S0.3.6 (FR-EV-04, FR-EV-07) exit reports.
Builder tests. The executor here is a deterministic test double: it stands for the agent trial executors of S0.3.5
(blocked on model access), so these tests verify the runner's protocol and refusals, not any agent's performance."""
import copy
import json
import pathlib
import subprocess
import sys

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.api import (ComparisonSpec, EvalConfiguration, TrialResult, check_exit_report, metric_catalogue,
                            phase_exit_passes, render_markdown, run_comparison)
from tests.dev.test_config_and_capabilities import BASE

ROOT = pathlib.Path(__file__).resolve().parents[2]
TASKS = tuple(f"task-{i:02d}" for i in range(12))


def cfg(id_, role, model="m-1", budget=60.0, **over):
    return EvalConfiguration(id_, role, model, budget, {**BASE, **over})


def spec(cfgs=None, **kw):
    cfgs = cfgs or (cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"),
                    cfg("seq", "SEQUENTIAL_REFINEMENT"))
    return ComparisonSpec("cmp-1", "asmh", tuple(cfgs), TASKS, **kw)


class Table:
    """Known per-(config, task) success probabilities realised deterministically per trial."""
    def __init__(self, rates, infra=(), spend=1.0):
        self.rates, self.infra, self.spend, self.calls = rates, set(infra), spend, []

    def run(self, c, task, trial, budget):
        self.calls.append((c.id, task, trial, budget))
        if (c.id, task, trial) in self.infra:
            return TrialResult(0.9, 0.2, "INFRA_FAILURE", "runner lost")
        p = self.rates[c.id]
        return TrialResult(1.0 if (trial / 5) <= p + 1e-9 else 0.0, self.spend)


RATES = {"asmh": 0.8, "plain": 0.4, "bon": 0.6, "seq": 0.6}


def test_report_has_n_means_intervals_paired_tests_and_matched_values():
    ex = Table(RATES, infra={("asmh", "task-00", 1)})
    rep = run_comparison(spec(), ex)
    assert len(ex.calls) == 4 * 12 * 5 and {c[3] for c in ex.calls} == {1.0}
    by = {c["id"]: c for c in rep["configurations"]}
    assert by["plain"]["mean"] == pytest.approx(0.4) and by["plain"]["n_trials"] == 60 and by["plain"]["n_tasks"] == 12
    assert by["asmh"]["infra_failures"] == 1
    assert by["asmh"]["mean"] == pytest.approx((0.8 * 11 + 0.6) / 12)        # infra failure counted as zero
    assert all(c["ci95"][0] <= c["mean"] <= c["ci95"][1] for c in rep["configurations"])
    assert {(x["baseline"], x["verdict"]) for x in rep["comparisons"]} == {("plain", "BETTER"), ("bon", "BETTER"),
                                                                          ("seq", "BETTER")}
    assert len({(c["model"], c["total_budget_usd"], c["mandatory_controls_digest"])
                for c in rep["configurations"]}) == 1
    md = render_markdown(rep)
    assert "95% interval" in md and "p (Holm)" in md and "| asmh | CANDIDATE | 12 | 60 |" in md
    json.dumps(rep)
    assert run_comparison(spec(), Table(RATES, infra={("asmh", "task-00", 1)}))["report_digest"] == rep["report_digest"]


@pytest.mark.parametrize("bad,match", [
    ((cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT", model="m-2"), cfg("bon", "BEST_OF_N"),
      cfg("seq", "SEQUENTIAL_REFINEMENT")), "model"),
    ((cfg("asmh", "CANDIDATE", budget=90.0), cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"),
      cfg("seq", "SEQUENTIAL_REFINEMENT")), "budget"),
    ((cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT", **{"identity.token_ttl": 300}), cfg("bon", "BEST_OF_N"),
      cfg("seq", "SEQUENTIAL_REFINEMENT")), "mandatory-control"),
    ((cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT"), cfg("seq", "SEQUENTIAL_REFINEMENT")), "BEST_OF_N"),
    ((cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N")), "SEQUENTIAL_REFINEMENT"),
])
def test_refuses_unmatched_comparison(bad, match):
    ex = Table(RATES)
    with pytest.raises(PolicyDenied) as e:
        run_comparison(spec(bad), ex)
    assert any(match in i for i in e.value.extensions["issues"]) and ex.calls == []


def test_refuses_missing_mandatory_control_and_few_trials():
    stripped = {k: v for k, v in BASE.items() if k != "sanitizer.enabled"}
    c = EvalConfiguration("plain", "PLAIN_AGENT", "m-1", 60.0, stripped)
    with pytest.raises(PolicyDenied):
        run_comparison(spec((cfg("asmh", "CANDIDATE"), c, cfg("bon", "BEST_OF_N"),
                             cfg("seq", "SEQUENTIAL_REFINEMENT"))), Table(RATES))
    with pytest.raises(PolicyDenied, match="5 trials"):
        run_comparison(spec(trials=4), Table(RATES))
    with pytest.raises(ValidationError):
        run_comparison(spec(cfgs=(cfg("asmh", "CANDIDATE"), cfg("asmh", "BEST_OF_N"))), Table(RATES))


def test_budget_cap_scores_zero_after_exhaustion():
    ex = Table(RATES, spend=2.0)            # every trial overspends 2x its share
    rep = run_comparison(spec(), ex)
    by = {c["id"]: c for c in rep["configurations"]}
    assert all(c["spend_usd"] <= 60.0 for c in rep["configurations"])
    assert by["asmh"]["budget_refusals"] == 30 and len(ex.calls) == 4 * 30


def test_runner_reproduces_known_reference_result():
    """Phase 0 functional criterion 'the runner reproduces a known reference result': a fixed table of outcomes
    gives hand-computed means and the exact sign-flip p-value."""
    rates = {"asmh": 1.0, "plain": 0.0, "bon": 0.0, "seq": 0.0}
    rep = run_comparison(spec(), Table(rates))
    by = {c["id"]: c for c in rep["configurations"]}
    assert by["asmh"]["mean"] == 1.0 and by["plain"]["mean"] == 0.0
    for x in rep["comparisons"]:
        assert x["p_value"] == pytest.approx(2 / 4096) and x["p_holm"] == pytest.approx(3 * 2 / 4096)
        assert x["mean_difference"] == 1.0 and x["verdict"] == "BETTER"


# ---------------------------------------------------------------- S0.3.6 metric catalogue and exit reports
def test_metric_catalogue_covers_c17_2_and_si01():
    cat = metric_catalogue()
    ids = {m["id"] for m in cat["metrics"]}
    assert {"business.cost_per_verified_project_usd", "cost.tokens_per_component", "cost.cache_efficiency",
            "cost.llm_invocations", "cost.retry_overhead", "agent.task_success",
            "multistep.cumulative_regression"} <= ids
    assert sum(m["category"] == "DELIVERY" and m["id"].startswith("delivery.d") or
               m["id"] in ("delivery.lead_time_for_changes", "delivery.change_failure_rate",
                           "delivery.failed_deployment_recovery_time") for m in cat["metrics"]) >= 5


def test_exit_templates_in_sync_and_have_three_sections():
    subprocess.run([sys.executable, str(ROOT / "tools/gen_exit_templates.py"), "--check"], check=True)
    for ph in range(9):
        t = json.loads((ROOT / f"governance/exit-reports/templates/phase-{ph}.json").read_text())
        assert all(t[s]["criterion"] for s in ("mandatory_acceptance", "functional_acceptance", "optimisation_target"))
        check_exit_report(t)
    t0 = json.loads((ROOT / "governance/exit-reports/templates/phase-0.json").read_text())
    assert "FR-EV-01" in {i["id"] for i in t0["mandatory_acceptance"]["items"]}


def _t0():
    return json.loads((ROOT / "governance/exit-reports/templates/phase-0.json").read_text())


@pytest.mark.parametrize("removable", ["sandbox.network_default_deny", "FR-EV-01", "SEC-1", "audit"])
def test_mandatory_control_cannot_be_listed_removable(removable):
    t = _t0()
    t["optimisation_target"]["removable_or_rework"] = [removable]
    with pytest.raises(PolicyDenied):
        check_exit_report(t)


def test_optimisable_capability_may_be_removable():
    t = _t0()
    t["optimisation_target"]["removable_or_rework"] = ["best_of_n", "context_strategy"]
    check_exit_report(t)


def test_missing_section_refused():
    t = _t0()
    del t["optimisation_target"]
    with pytest.raises(ValidationError):
        check_exit_report(t)
    t = _t0()
    t["mandatory_acceptance"]["waiver"] = "owner said ok"
    with pytest.raises(ValidationError):
        check_exit_report(t)


def _comp(md, lo, hi, claimed):
    return {"candidate": "asmh", "baseline": "bon", "mean_difference": md, "corrected_interval": [lo, hi],
            "p_value": 0.01, "p_holm": 0.03, "claimed": claimed}


def test_claimed_win_inside_noise_band_refused():
    t = _t0()
    t["optimisation_target"]["statistics"]["comparisons"] = [_comp(0.02, 0.005, 0.035, "BETTER")]
    with pytest.raises(PolicyDenied, match="refused") as e:
        check_exit_report(t)
    assert "support NO_DIFFERENCE" in e.value.extensions["issues"][0]
    t["optimisation_target"]["statistics"]["comparisons"] = [_comp(0.02, 0.005, 0.035, "NO_DIFFERENCE")]
    check_exit_report(t)
    t["optimisation_target"]["statistics"]["comparisons"] = [_comp(0.06, 0.01, 0.11, "BETTER")]
    check_exit_report(t)


def test_phase_exit_requires_mandatory_and_functional_pass():
    t = _t0()
    for s in ("mandatory_acceptance", "functional_acceptance"):
        t[s]["verdict"] = "PASS"
        for i in t[s]["items"]:
            i.update(verdict="PASS", evidence=["evidence/x"])
    assert phase_exit_passes(t)
    t2 = copy.deepcopy(t)
    t2["mandatory_acceptance"]["items"][0]["verdict"] = "UNVERIFIABLE"
    with pytest.raises(PolicyDenied):
        phase_exit_passes(t2)
    t3 = copy.deepcopy(t)
    t3["functional_acceptance"]["verdict"] = "UNVERIFIABLE"
    assert not phase_exit_passes(t3)
    t4 = copy.deepcopy(t)
    t4["optimisation_target"]["verdict"] = "FAIL"
    with pytest.raises(PolicyDenied, match="refused"):
        phase_exit_passes(t4)                               # FAIL needs statistics
    t4["optimisation_target"]["statistics"]["comparisons"] = [_comp(0.0, -0.02, 0.02, "NO_DIFFERENCE")]
    assert phase_exit_passes(t4)                            # optimisation failure does not block the phase exit
