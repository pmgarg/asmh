"""S0.3.4 (FR-EV-01 mandatory control, FR-EV-03) runner and S0.3.6 (FR-EV-04, FR-EV-07) exit reports.
Builder tests. The executor here is a deterministic test double: it stands for the agent trial executors of S0.3.5
(blocked on model access), so these tests verify the runner's protocol and refusals, not any agent's performance."""
import copy
import json
import pathlib

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.api import ComparisonSpec, EvalConfiguration, TrialResult, render_markdown, run_comparison
from tests.dev.test_config_and_capabilities import BASE

ROOT = pathlib.Path(__file__).resolve().parents[2]
TASKS = tuple(f"task-{i:02d}" for i in range(12))
ENV = "sha256:" + "e" * 64


def cfg(id_, role, model="m-1", budget=60.0, **over):
    return EvalConfiguration(id_, role, model, budget, {**BASE, **over})


def spec(cfgs=None, **kw):
    cfgs = cfgs or (cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"),
                    cfg("seq", "SEQUENTIAL_REFINEMENT"))
    kw.setdefault("environment_digest", ENV)
    return ComparisonSpec("cmp-1", "asmh", tuple(cfgs), TASKS, **kw)


class Table:
    """Known per-(config, task) success probabilities realised deterministically per trial."""
    def __init__(self, rates, infra=(), spend=1.0):
        self.rates, self.infra, self.spend, self.calls = rates, set(infra), spend, []

    def run(self, c, task, trial, budget):
        self.calls.append((c.id, task, trial, budget))
        if (c.id, task, trial) in self.infra:
            return TrialResult(0.9, 0.2, "INFRA_FAILURE", "runner lost", ENV)
        p = self.rates[c.id]
        return TrialResult(1.0 if (trial / 5) <= p + 1e-9 else 0.0, self.spend, environment_digest=ENV)


RATES = {"asmh": 0.8, "plain": 0.4, "bon": 0.6, "seq": 0.6}


def test_report_has_n_means_intervals_paired_tests_and_matched_values():
    ex = Table(RATES, infra={("asmh", "task-00", 1)})
    rep = run_comparison(spec(purpose="ACCEPTANCE"), ex)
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
    assert run_comparison(spec(purpose="ACCEPTANCE"), Table(RATES, infra={("asmh", "task-00", 1)}))["report_digest"] \
        == rep["report_digest"]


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


def test_exact_allocation_completes():
    rep = run_comparison(spec(), Table(RATES, spend=1.0))          # 60 USD / 60 trials = 1.0 reserved per trial
    assert rep["status"] == "COMPLETE" and all(c["spend_usd"] == pytest.approx(60.0) for c in rep["configurations"])


@pytest.mark.parametrize("spend", [2.10, 1.01, 2.0])
def test_overspend_invalidates_comparison(spend):
    ex = Table(RATES, spend=spend)
    rep = run_comparison(spec(), ex)
    assert rep["status"] == "INVALID" and rep["comparisons"] == []
    assert len(ex.calls) == 1                                       # stops at the first violation
    assert rep["budget_violations"][0]["configuration"] == "asmh"
    assert rep["configurations"][0]["spend_usd"] == pytest.approx(spend)   # actual spend preserved


class OneOversized(Table):
    def run(self, c, task, trial, budget):
        r = super().run(c, task, trial, budget)
        if (c.id, task, trial) == ("bon", "task-05", 3):
            return TrialResult(r.score, 45.0, environment_digest=ENV)
        return r


def test_single_oversized_trial_detected():
    rep = run_comparison(spec(), OneOversized(RATES, spend=0.5))
    assert rep["status"] == "INVALID"
    assert rep["budget_violations"][0] == {"configuration": "bon", "task": "task-05", "trial": 3,
                                           "reason": "spend 45.0 above reservation 1.0"}


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1.0, True, "1"])
def test_non_finite_or_invalid_spend_invalidates(bad):
    rep = run_comparison(spec(), Table(RATES, spend=bad))
    assert rep["status"] == "INVALID" and "invalid spend" in rep["budget_violations"][0]["reason"]


@pytest.mark.parametrize("budget", [0, -5, float("inf"), float("nan"), True, "60"])
def test_invalid_budget_values_refused(budget):
    with pytest.raises(ValidationError):
        cfg("asmh", "CANDIDATE", budget=budget)


def test_optimisation_spend_counts_in_matched_budget():
    cfgs = (EvalConfiguration("asmh", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=30.0),
            cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"), cfg("seq", "SEQUENTIAL_REFINEMENT"))
    ex = Table(RATES, spend=0.5)
    rep = run_comparison(spec(cfgs), ex)
    by = {c["id"]: c for c in rep["configurations"]}
    assert {c[3] for c in ex.calls if c[0] == "asmh"} == {0.5}     # (60 - 30) / 60 per trial
    assert by["asmh"]["spend_usd"] == pytest.approx(30.0 + 60 * 0.5)
    assert rep["status"] == "COMPLETE"
    with pytest.raises(ValidationError):
        EvalConfiguration("x", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=60.0)


def test_no_reservation_beyond_budget():
    cfgs = (EvalConfiguration("asmh", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=59.5),
            cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"), cfg("seq", "SEQUENTIAL_REFINEMENT"))
    rep = run_comparison(spec(cfgs), Table(RATES, spend=0.5 / 60))
    assert all(c["spend_usd"] <= 60.0 + 1e-9 for c in rep["configurations"])


# ---------------------------------------------------------------- IR01 in the runner
@pytest.mark.parametrize("key", ["sandbox.network_default_deny", "audit.event_chain"])
def test_identically_disabled_controls_refused(key):
    cfgs = tuple(cfg(i, r, **{key: False}) for i, r in (("asmh", "CANDIDATE"), ("plain", "PLAIN_AGENT"),
                                                         ("bon", "BEST_OF_N"), ("seq", "SEQUENTIAL_REFINEMENT")))
    ex = Table(RATES)
    with pytest.raises(PolicyDenied) as e:
        run_comparison(spec(cfgs), ex)
    assert ex.calls == [] and all(key in i for i in e.value.extensions["issues"])


def test_identically_missing_control_refused():
    stripped = {k: v for k, v in BASE.items() if k != "privacy.redaction"}
    cfgs = tuple(EvalConfiguration(i, r, "m-1", 60.0, stripped) for i, r in
                 (("asmh", "CANDIDATE"), ("plain", "PLAIN_AGENT"), ("bon", "BEST_OF_N"),
                  ("seq", "SEQUENTIAL_REFINEMENT")))
    with pytest.raises(PolicyDenied):
        run_comparison(spec(cfgs), Table(RATES))


# ---------------------------------------------------------------- IR04 in the runner
def test_spec_and_configs_immutable_and_detached():
    base = copy.deepcopy(BASE)
    c = EvalConfiguration("asmh", "CANDIDATE", "m-1", 60.0, base)
    d0 = c.config_digest()
    base["egress.allowlist_policy"].append("evil.example")
    assert c.config_digest() == d0
    with pytest.raises((TypeError, AttributeError)):
        c.config["egress.allowlist_policy"].append("x")
    tasks = list(TASKS)
    s = ComparisonSpec("x", "asmh", (c, cfg("bon", "BEST_OF_N"), cfg("seq", "SEQUENTIAL_REFINEMENT")), tasks)
    tasks.append("task-99")
    assert "task-99" not in s.tasks
    with pytest.raises(Exception):
        s.trials = 1


# ---------------------------------------------------------------- IR05 qualification
def test_one_task_comparison_is_not_qualified():
    one = ("task-00",)
    rates = {"asmh": 1.0, "plain": 0.0, "bon": 0.0, "seq": 0.0}
    rep = run_comparison(ComparisonSpec("c", "asmh", spec().configurations, one), Table(rates))
    assert all(x["verdict"] == "NOT_QUALIFIED" for x in rep["comparisons"])
    assert all(x["p_value"] == 1.0 for x in rep["comparisons"])
    with pytest.raises(PolicyDenied, match="paired tasks"):
        run_comparison(ComparisonSpec("c", "asmh", spec().configurations, one, purpose="ACCEPTANCE"), Table(rates))


def test_descriptive_never_claims():
    rep = run_comparison(spec(), Table(RATES))
    assert {x["verdict"] for x in rep["comparisons"]} == {"NOT_QUALIFIED"}


def test_runner_reproduces_known_reference_result():
    """Phase 0 functional criterion 'the runner reproduces a known reference result': a fixed table of outcomes
    gives hand-computed means and the exact sign-flip p-value."""
    rates = {"asmh": 1.0, "plain": 0.0, "bon": 0.0, "seq": 0.0}
    rep = run_comparison(spec(purpose="ACCEPTANCE"), Table(rates))
    by = {c["id"]: c for c in rep["configurations"]}
    assert by["asmh"]["mean"] == 1.0 and by["plain"]["mean"] == 0.0
    for x in rep["comparisons"]:
        assert x["p_value"] == pytest.approx(2 / 4096) and x["p_holm"] == pytest.approx(3 * 2 / 4096)
        assert x["mean_difference"] == 1.0 and x["verdict"] == "BETTER"




# S0.3.7: every trial must report running in the pre-registered benchmark environment
def test_acceptance_needs_environment_digest():
    with pytest.raises(PolicyDenied, match="environment digest"):
        run_comparison(spec(purpose="ACCEPTANCE", environment_digest=None), Table(RATES))


def test_trial_in_other_environment_invalidates_comparison():
    class Drift(Table):
        def run(self, c, task, trial, budget):
            r = super().run(c, task, trial, budget)
            if (c.id, task, trial) == ("plain", "task-03", 2):
                return TrialResult(r.score, r.spend_usd, r.status, r.detail, "sha256:" + "f" * 64)
            return r
    rep = run_comparison(spec(purpose="ACCEPTANCE"), Drift(RATES))
    assert rep["status"] == "INVALID" and rep["comparisons"] == []
    assert rep["environment_violations"][0]["configuration"] == "plain"


def test_environment_digest_recorded_and_bound_into_spec_digest():
    rep = run_comparison(spec(purpose="ACCEPTANCE"), Table(RATES))
    assert rep["status"] == "COMPLETE" and rep["environment_digest"] == ENV
    assert all(t["environment_digest"] == ENV for c in rep["configurations"] for t in c["trials"])
    assert spec(environment_digest="sha256:" + "1" * 64).digest() != spec().digest()
    with pytest.raises(ValidationError):
        run_comparison(spec(environment_digest="md5:x"), Table(RATES))
