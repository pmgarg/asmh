"""S0.3.4 (FR-EV-01 mandatory control, FR-EV-03) runner and S0.3.6 (FR-EV-04, FR-EV-07) exit reports.
Builder tests. The executor here is a deterministic test double: it stands for the agent trial executors of S0.3.5
(blocked on model access), so these tests verify the runner's protocol and refusals, not any agent's performance."""
import copy
import json
import pathlib

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.api import (GRADING, AdmissionAuthority, AdmissionVerifier, ComparisonSpec, EvalConfiguration,
                            ReviewerCredential, TrialResult, render_markdown, run_comparison)
from tests.dev.config_fixture import BASE

ROOT = pathlib.Path(__file__).resolve().parents[2]
TASKS = tuple(f"task-{i:02d}" for i in range(12))
ENV = "sha256:" + "e" * 64

# Fixture keys for builder tests only (real keys live with the services, never in the repository).
PUB_KEY, Z6_KEY, REV_KEY = b"p" * 32, b"z" * 32, b"r" * 32
SID = "SEALED-77"                       # synthetic sealed set id
VERIFIER = AdmissionVerifier({"asmh-evaluation-service": (PUB_KEY, "PUBLIC"), "asmh-eval-runner": (Z6_KEY, "Z6")},
                             {"independent-reviewer": REV_KEY})
PUBLIC = AdmissionAuthority("asmh-evaluation-service", PUB_KEY, "PUBLIC", VERIFIER)
Z6 = AdmissionAuthority("asmh-eval-runner", Z6_KEY, "Z6", VERIFIER)
REVIEWER = ReviewerCredential("independent-reviewer", REV_KEY)


def _tests_of(task):
    return (f"{task}::t1", f"{task}::t2")


def manifest(task, set_):
    a, b = _tests_of(task)
    return {"task_id": task, "set": set_, "steps": [{"step": 1, "fail_to_pass": [a], "pass_to_pass": [b]}]}


def admit(task, sealed=False):
    if sealed:
        return Z6.issue(set_id=SID, task_id=task, task_digest="sha256:" + "d" * 64, set_="SEALED", validity_status="VALID",
                        admitted_tests=_tests_of(task), manifest=manifest(task, "SEALED"),
                        attestation=REVIEWER.attest("sha256:" + "d" * 64, _tests_of(task)))
    return PUBLIC.issue(task_id=task, task_digest="sha256:" + "d" * 64, set_="TRAINING", validity_status="VALID",
                        admitted_tests=_tests_of(task), manifest=manifest(task, "TRAINING"))


def cspec(id_, cand, cfgs, tasks, purpose="DESCRIPTIVE", **kw):
    adm = tuple(admit(t, sealed=purpose == "ACCEPTANCE") for t in tasks)
    kw.setdefault("grading", GRADING)
    kw.setdefault("own_report", ())
    return ComparisonSpec(id_, cand, tuple(cfgs), tuple(tasks), purpose=purpose, admissions=adm, **kw)


def sealed_registry(tasks, tmp=None):
    """A fresh set registry holding `tasks` as the AVAILABLE synthetic sealed set SID (fixture keys)."""
    import tempfile
    from asmh.evals.sealed import EVALUATION_SERVICE, HmacAuthenticator, SetRegistry
    d = pathlib.Path(tmp or tempfile.mkdtemp())
    auth = HmacAuthenticator(b"e" * 32)
    cred = auth.issue(EVALUATION_SERVICE)
    reg = SetRegistry(d / "sets.sqlite", auth)
    reg.register(cred, SID, "SEALED", list(tasks))
    return reg, cred


def run(s, ex):
    if any(a.admission.set == "SEALED" for a in s.admissions):
        reg, cred = sealed_registry(s.tasks)
        return run_comparison(s, ex, VERIFIER, sets=reg, set_credential=cred)
    return run_comparison(s, ex, VERIFIER)


def cfg(id_, role, model="m-1", budget=60.0, **over):
    return EvalConfiguration(id_, role, model, budget, {**BASE, **over})


def spec(cfgs=None, **kw):
    cfgs = cfgs or (cfg("asmh", "CANDIDATE"), cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"),
                    cfg("seq", "SEQUENTIAL_REFINEMENT"))
    kw.setdefault("environment_digest", ENV)
    return cspec("cmp-1", "asmh", cfgs, TASKS, **kw)


class Table:
    """Known per-(config, task) success probabilities realised deterministically per trial."""
    def __init__(self, rates, infra=(), spend=1.0):
        self.rates, self.infra, self.spend, self.calls = rates, set(infra), spend, []

    def run(self, c, task, trial, budget, admitted):
        self.calls.append((c.id, task, trial, budget))
        if (c.id, task, trial) in self.infra:
            return TrialResult({t: "passed" for t in admitted}, 0.2, "INFRA_FAILURE", "runner lost", ENV, grading=GRADING)
        ok = (trial / 5) <= self.rates[c.id] + 1e-9
        return TrialResult({t: "passed" if ok else "failed" for t in admitted}, self.spend, environment_digest=ENV,
                           grading=GRADING)


RATES = {"asmh": 0.8, "plain": 0.4, "bon": 0.6, "seq": 0.6}


EQUAL = dict.fromkeys(("asmh", "plain", "bon", "seq"), 0.6)


def _verdicts(rates, infra=()):
    rep = run(spec(purpose="ACCEPTANCE"), Table(rates, infra=infra))
    return rep, {x["baseline"]: x["verdict"] for x in rep["comparisons"]}


def test_no_configuration_is_better_because_the_other_ones_trials_were_lost():
    """V-WAA-02: two equal configurations, one of five trials of the baseline lost in each task: it said BETTER, +0.20."""
    assert set(_verdicts(EQUAL)[1].values()) == {"NO_DIFFERENCE"}
    rep, said = _verdicts(EQUAL, {("plain", t, 1) for t in TASKS})
    assert said == {"plain": "NOT_ESTABLISHED", "bon": "NO_DIFFERENCE", "seq": "NO_DIFFERENCE"}
    (x,) = [x for x in rep["comparisons"] if x["baseline"] == "plain"]
    assert x["mean_difference"] > 0.1 and x["p_holm"] < 0.05                 # the zeros stay in the numbers (C17.3)
    assert "NOT_ESTABLISHED: the difference is claimed for neither side" in render_markdown(rep)
    # the other direction: the candidate lost them, and no baseline is better for it
    rep, said = _verdicts(EQUAL, {("asmh", t, 1) for t in TASKS})
    assert set(said.values()) == {"NOT_ESTABLISHED"}


def test_a_difference_that_lost_trials_cannot_explain_is_still_claimed():
    assert _verdicts({**EQUAL, "plain": 0.0}, {("plain", TASKS[0], 1)})[1]["plain"] == "BETTER"
    assert _verdicts({**EQUAL, "asmh": 0.0}, {("asmh", TASKS[0], 1)})[1]["plain"] == "WORSE"
    assert _verdicts({**EQUAL, "asmh": 1.0, "plain": 0.4}, {("asmh", t, 1) for t in TASKS})[1]["plain"] == "BETTER"   # its own losses only hurt it


METRICS = {"sequence": {"strict_sequence_success": True, "final_state_success": True, "recovered": False, "per_step_success_rate": 1.0,
                        "cumulative_regression_rate": 0.0, "cumulative_regression": []},
           "project": {"REQUIREMENT_COVERAGE": 1.0, "BUILD_SUCCESS": True, "PUBLIC_INTERFACE_COMPATIBILITY": None, "REPO_INTEGRATION": None,
                       "COMPLETE_PRODUCT_SUCCESS": True, "required_obligations": ["BUILD_SUCCESS"]}}


def test_the_report_names_the_tasks_where_best_of_n_had_nothing_to_choose_by():
    """V-P0-03: four corpus tasks have no visible test, so every sample scores 0 and the first is graded; the figure's name says more."""
    import dataclasses

    class Samples(Table):
        def run(self, c, task, trial, budget, admitted):
            seen = {"samples": 2, "visible_tests": 0 if task in TASKS[:2] else 3}
            return dataclasses.replace(super().run(c, task, trial, budget, admitted), metrics={
                **METRICS, **({"choice": seen} if c.id == "bon" else {})})
    rep = run(spec(), Samples(RATES))
    assert {c["id"]: c.get("no_choice") for c in rep["configurations"]} == {"asmh": None, "plain": None, "seq": None, "bon": list(TASKS[:2])}
    assert f"no visible test, so its first sample that ended was graded and the others bought nothing: {', '.join(TASKS[:2])}." in render_markdown(rep)
    assert "visible test" not in render_markdown(run(spec(), Table(RATES)))


def test_report_has_n_means_intervals_paired_tests_and_matched_values():
    ex = Table(RATES, infra={("asmh", "task-00", 1)})
    rep = run(spec(purpose="ACCEPTANCE"), ex)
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
    assert "1 of 60 trials of asmh were lost by the infrastructure and count 0 in its score" in md and "* task-00/trial-1: " in md
    assert "trials of plain" not in md
    json.dumps(rep)
    assert run(spec(purpose="ACCEPTANCE"), Table(RATES, infra={("asmh", "task-00", 1)}))["report_digest"] \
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
        run(spec(bad), ex)
    assert any(match in i for i in e.value.extensions["issues"]) and ex.calls == []


def test_refuses_missing_mandatory_control_and_few_trials():
    stripped = {k: v for k, v in BASE.items() if k != "sanitizer.enabled"}
    c = EvalConfiguration("plain", "PLAIN_AGENT", "m-1", 60.0, stripped)
    with pytest.raises(PolicyDenied):
        run(spec((cfg("asmh", "CANDIDATE"), c, cfg("bon", "BEST_OF_N"),
                             cfg("seq", "SEQUENTIAL_REFINEMENT"))), Table(RATES))
    with pytest.raises(PolicyDenied, match="5 trials"):
        run(spec(trials=4), Table(RATES))
    with pytest.raises(ValidationError):
        run(spec(cfgs=(cfg("asmh", "CANDIDATE"), cfg("asmh", "BEST_OF_N"))), Table(RATES))


def test_exact_allocation_completes():
    rep = run(spec(), Table(RATES, spend=1.0))          # 60 USD / 60 trials = 1.0 reserved per trial
    assert rep["status"] == "COMPLETE" and all(c["spend_usd"] == pytest.approx(60.0) for c in rep["configurations"])


@pytest.mark.parametrize("spend", [2.10, 1.01, 2.0])
def test_overspend_invalidates_comparison(spend):
    ex = Table(RATES, spend=spend)
    rep = run(spec(), ex)
    assert rep["status"] == "INVALID" and rep["comparisons"] == []
    assert len(ex.calls) == 1                                       # stops at the first violation
    assert rep["budget_violations"][0]["configuration"] == "asmh"
    assert rep["configurations"][0]["spend_usd"] == pytest.approx(spend)   # actual spend preserved


class OneOversized(Table):
    def run(self, c, task, trial, budget, admitted):
        r = super().run(c, task, trial, budget, admitted)
        if (c.id, task, trial) == ("bon", "task-05", 3):
            return TrialResult(r.outcomes, 45.0, environment_digest=ENV, grading=GRADING)
        return r


def test_single_oversized_trial_detected():
    rep = run(spec(), OneOversized(RATES, spend=0.5))
    assert rep["status"] == "INVALID"
    assert rep["budget_violations"][0] == {"configuration": "bon", "task": "task-05", "trial": 3,
                                           "reason": "spend 45.0 above reservation 1.0"}


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1.0, True, "1"])
def test_non_finite_or_invalid_spend_invalidates(bad):
    rep = run(spec(), Table(RATES, spend=bad))
    assert rep["status"] == "INVALID" and "invalid spend" in rep["budget_violations"][0]["reason"]


@pytest.mark.parametrize("budget", [0, -5, float("inf"), float("nan"), True, "60"])
def test_invalid_budget_values_refused(budget):
    with pytest.raises(ValidationError):
        cfg("asmh", "CANDIDATE", budget=budget)


def test_optimisation_spend_counts_in_matched_budget():
    cfgs = (EvalConfiguration("asmh", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=30.0),
            cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"), cfg("seq", "SEQUENTIAL_REFINEMENT"))
    ex = Table(RATES, spend=0.5)
    rep = run(spec(cfgs), ex)
    by = {c["id"]: c for c in rep["configurations"]}
    assert {c[3] for c in ex.calls if c[0] == "asmh"} == {0.5}     # (60 - 30) / 60 per trial
    assert by["asmh"]["spend_usd"] == pytest.approx(30.0 + 60 * 0.5)
    assert rep["status"] == "COMPLETE"
    with pytest.raises(ValidationError):
        EvalConfiguration("x", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=60.0)


def test_no_reservation_beyond_budget():
    cfgs = (EvalConfiguration("asmh", "CANDIDATE", "m-1", 60.0, BASE, optimisation_spend_usd=59.5),
            cfg("plain", "PLAIN_AGENT"), cfg("bon", "BEST_OF_N"), cfg("seq", "SEQUENTIAL_REFINEMENT"))
    rep = run(spec(cfgs), Table(RATES, spend=0.5 / 60))
    assert all(c["spend_usd"] <= 60.0 + 1e-9 for c in rep["configurations"])


# ---------------------------------------------------------------- IR01 in the runner
@pytest.mark.parametrize("key", ["sandbox.network_default_deny", "audit.event_chain"])
def test_identically_disabled_controls_refused(key):
    cfgs = tuple(cfg(i, r, **{key: False}) for i, r in (("asmh", "CANDIDATE"), ("plain", "PLAIN_AGENT"),
                                                         ("bon", "BEST_OF_N"), ("seq", "SEQUENTIAL_REFINEMENT")))
    ex = Table(RATES)
    with pytest.raises(PolicyDenied) as e:
        run(spec(cfgs), ex)
    assert ex.calls == [] and all(key in i for i in e.value.extensions["issues"])


def test_identically_missing_control_refused():
    stripped = {k: v for k, v in BASE.items() if k != "privacy.redaction"}
    cfgs = tuple(EvalConfiguration(i, r, "m-1", 60.0, stripped) for i, r in
                 (("asmh", "CANDIDATE"), ("plain", "PLAIN_AGENT"), ("bon", "BEST_OF_N"),
                  ("seq", "SEQUENTIAL_REFINEMENT")))
    with pytest.raises(PolicyDenied):
        run(spec(cfgs), Table(RATES))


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
    rep = run(cspec("c", "asmh", spec().configurations, one), Table(rates))
    assert all(x["verdict"] == "NOT_QUALIFIED" for x in rep["comparisons"])
    assert all(x["p_value"] == 1.0 for x in rep["comparisons"])
    with pytest.raises(PolicyDenied, match="paired tasks"):
        run(cspec("c", "asmh", spec().configurations, one, purpose="ACCEPTANCE"), Table(rates))


def test_descriptive_never_claims():
    rep = run(spec(), Table(RATES))
    assert {x["verdict"] for x in rep["comparisons"]} == {"NOT_QUALIFIED"}


def test_runner_reproduces_known_reference_result():
    """Phase 0 functional criterion 'the runner reproduces a known reference result': a fixed table of outcomes
    gives hand-computed means and the exact sign-flip p-value."""
    rates = {"asmh": 1.0, "plain": 0.0, "bon": 0.0, "seq": 0.0}
    rep = run(spec(purpose="ACCEPTANCE"), Table(rates))
    by = {c["id"]: c for c in rep["configurations"]}
    assert by["asmh"]["mean"] == 1.0 and by["plain"]["mean"] == 0.0
    for x in rep["comparisons"]:
        assert x["p_value"] == pytest.approx(2 / 4096) and x["p_holm"] == pytest.approx(3 * 2 / 4096)
        assert x["mean_difference"] == 1.0 and x["verdict"] == "BETTER"




# ---------------------------------------------------------------- review 03: authenticated, digest-bound admission
def test_no_verifier_or_missing_admission_refused():
    with pytest.raises(PolicyDenied, match="AdmissionVerifier"):
        run_comparison(spec(), Table(RATES))
    s = spec()
    short = ComparisonSpec(s.id, s.candidate, s.configurations, s.tasks, admissions=s.admissions[:-1])
    with pytest.raises(PolicyDenied, match="without a verified admission"):
        run(short, Table(RATES))


def test_forged_or_altered_admission_refused():
    import dataclasses
    s = spec()
    a0 = s.admissions[0]
    altered = dataclasses.replace(a0, admission=dataclasses.replace(a0.admission, admitted_tests=("task-00::t1",)))
    with pytest.raises(PolicyDenied, match="invalid signature"):
        run(dataclasses.replace(s, admissions=(altered, *s.admissions[1:])), Table(RATES))
    rogue = AdmissionAuthority("asmh-evaluation-service", b"x" * 32, "PUBLIC", VERIFIER)   # wrong key
    forged = rogue.issue(task_id="task-00", task_digest="sha256:" + "d" * 64, set_="TRAINING",
                         validity_status="VALID", admitted_tests=_tests_of("task-00"), manifest=manifest("task-00", "TRAINING"))
    with pytest.raises(PolicyDenied, match="invalid signature"):
        run(dataclasses.replace(s, admissions=(forged, *s.admissions[1:])), Table(RATES))


def test_public_issuer_cannot_admit_sealed_and_public_reviews_cannot_authorise_acceptance():
    with pytest.raises(PolicyDenied, match="SEALED"):
        PUBLIC.issue(task_id="t", task_digest="sha256:" + "d" * 64, set_="SEALED", validity_status="VALID",
                     admitted_tests=_tests_of("t"), manifest=manifest("t", "SEALED"))
    s = spec()                                                    # public TRAINING admissions
    acc = ComparisonSpec(s.id, s.candidate, s.configurations, s.tasks, purpose="ACCEPTANCE", admissions=s.admissions,
                         environment_digest=ENV, grading=GRADING, own_report=())
    with pytest.raises(PolicyDenied, match="ACCEPTANCE needs SEALED"):
        run(acc, Table(RATES))
    with pytest.raises(PolicyDenied, match="never count toward acceptance"):
        PUBLIC.issue(task_id="t", task_digest="sha256:" + "d" * 64, set_="PUBLIC_DEV", validity_status="VALID",
                     admitted_tests=_tests_of("t"), manifest=manifest("t", "PUBLIC_DEV"),
                     attestation=REVIEWER.attest("sha256:" + "d" * 64, _tests_of("t")))


def test_reviewer_must_be_authenticated_and_bound():
    with pytest.raises(PolicyDenied):
        ReviewerCredential("claude-builder", REV_KEY)
    impostor = ReviewerCredential("independent-reviewer", b"q" * 32)       # right name, wrong credential
    with pytest.raises(PolicyDenied, match="signature invalid"):
        Z6.issue(set_id=SID, task_id="t", task_digest="sha256:" + "d" * 64, set_="SEALED", validity_status="VALID",
                 admitted_tests=_tests_of("t"), manifest=manifest("t", "SEALED"),
                 attestation=impostor.attest("sha256:" + "d" * 64, _tests_of("t")))
    with pytest.raises(PolicyDenied, match="not bound"):
        Z6.issue(set_id=SID, task_id="t", task_digest="sha256:" + "e" * 64, set_="SEALED", validity_status="VALID",
                 admitted_tests=_tests_of("t"), manifest=manifest("t", "SEALED"),
                 attestation=REVIEWER.attest("sha256:" + "d" * 64, _tests_of("t")))
    unknown = ReviewerCredential("someone-else", REV_KEY)
    with pytest.raises(PolicyDenied, match="not an authenticated"):
        Z6.issue(set_id=SID, task_id="t", task_digest="sha256:" + "d" * 64, set_="SEALED", validity_status="VALID",
                 admitted_tests=_tests_of("t"), manifest=manifest("t", "SEALED"),
                 attestation=unknown.attest("sha256:" + "d" * 64, _tests_of("t")))


def test_admission_bound_to_manifest_and_validity():
    with pytest.raises(PolicyDenied, match="VALID"):
        PUBLIC.issue(task_id="t", task_digest="sha256:" + "d" * 64, set_="TRAINING", validity_status="INVALID",
                     admitted_tests=_tests_of("t"), manifest=manifest("t", "TRAINING"))
    with pytest.raises(PolicyDenied, match="differ from the manifest"):
        PUBLIC.issue(task_id="t", task_digest="sha256:" + "d" * 64, set_="TRAINING", validity_status="VALID",
                     admitted_tests=("t::t1",), manifest=manifest("t", "TRAINING"))


class Subset(Table):
    """An executor that grades only a convenient subset (or adds its own tests): never accepted as success."""
    def __init__(self, rates, mode):
        super().__init__(rates)
        self.mode = mode

    def run(self, c, task, trial, budget, admitted):
        r = super().run(c, task, trial, budget, admitted)
        out = dict(r.outcomes)
        if self.mode == "subset":
            out.pop(admitted[0])
        else:
            out["extra::t9"] = "passed"
        return TrialResult(out, r.spend_usd, grading=GRADING)


@pytest.mark.parametrize("mode", ["subset", "extra"])
def test_executor_cannot_define_success_with_its_own_test_set(mode):
    rep = run(spec(), Subset(RATES, mode))
    assert rep["status"] == "INVALID" and "task evidence violation" in rep["budget_violations"][0]["reason"]


def test_executor_receives_exactly_the_admitted_tests_and_report_records_admissions():
    seen = []

    class Spy(Table):
        def run(self, c, task, trial, budget, admitted):
            seen.append((task, admitted))
            return super().run(c, task, trial, budget, admitted)

    rep = run(spec(), Spy(RATES))
    assert all(adm == tuple(sorted(_tests_of(t))) for t, adm in seen)
    assert rep["admissions"]["task-00"]["issuer_zone"] == "PUBLIC" and rep["admissions"]["task-00"]["set"] == "TRAINING"


# ---------------------------------------------------------------- review 04: sealed single use in the run path
def _acc():
    return spec(purpose="ACCEPTANCE")


def test_sealed_comparison_reserves_and_retires_the_set(tmp_path):
    reg, cred = sealed_registry(TASKS, tmp_path)
    rep = run_comparison(_acc(), Table(RATES), VERIFIER, sets=reg, set_credential=cred)
    e = reg.get(SID)
    assert e.state == "RETIRED" and e.used_by["outcome"] == "COMPLETED"
    assert e.used_by["report_digest"] == rep["report_digest"] == rep["sealed_use"]["report_digest"]
    assert e.used_by["comparison_id"] == _acc().id and reg.audit() == []
    with pytest.raises(PolicyDenied, match="consumed once"):              # a second final run is refused
        run_comparison(_acc(), Table(RATES), VERIFIER, sets=reg, set_credential=cred)


def test_sealed_comparison_needs_the_registry(tmp_path):
    with pytest.raises(PolicyDenied, match="set registry"):
        run_comparison(_acc(), Table(RATES), VERIFIER)
    reg, _ = sealed_registry(TASKS, tmp_path)
    with pytest.raises(PolicyDenied, match="set registry"):
        run_comparison(_acc(), Table(RATES), VERIFIER, sets=reg, set_credential="")


def test_descriptive_run_on_sealed_tasks_also_consumes_the_set(tmp_path):
    reg, cred = sealed_registry(TASKS, tmp_path)
    s = _acc()
    desc = ComparisonSpec(s.id, s.candidate, s.configurations, s.tasks, purpose="DESCRIPTIVE", admissions=s.admissions,
                          grading=GRADING)
    run_comparison(desc, Table(RATES), VERIFIER, sets=reg, set_credential=cred)
    assert reg.get(SID).state == "RETIRED"


def test_sealed_subset_and_mixing_refused_without_consuming(tmp_path):
    reg, cred = sealed_registry(TASKS + ("task-extra",), tmp_path)
    with pytest.raises(PolicyDenied, match="all and only"):
        run_comparison(_acc(), Table(RATES), VERIFIER, sets=reg, set_credential=cred)
    assert reg.get(SID).state == "AVAILABLE"                              # refused before reserving
    s = _acc()
    mixed = ComparisonSpec(s.id, s.candidate, s.configurations, s.tasks + ("task-pub",), purpose="DESCRIPTIVE",
                           admissions=s.admissions + (admit("task-pub"),))
    with pytest.raises(PolicyDenied, match="exactly one sealed set"):
        run_comparison(mixed, Table(RATES), VERIFIER, sets=reg, set_credential=cred)


class Crashing(Table):
    def run(self, c, task, trial, budget, admitted):
        if task == "task-03":
            raise RuntimeError("executor crashed")
        return super().run(c, task, trial, budget, admitted)


def test_failed_sealed_run_retires_the_set_as_aborted(tmp_path):
    reg, cred = sealed_registry(TASKS, tmp_path)
    with pytest.raises(RuntimeError):
        run_comparison(_acc(), Crashing(RATES), VERIFIER, sets=reg, set_credential=cred)
    e = reg.get(SID)
    assert e.state == "RETIRED" and e.used_by["outcome"] == "ABORTED" and "crashed" in e.used_by["reason"]
    with pytest.raises(PolicyDenied, match="consumed once"):
        run_comparison(_acc(), Table(RATES), VERIFIER, sets=reg, set_credential=cred)


def test_sealed_admission_needs_its_set_id():
    with pytest.raises(PolicyDenied, match="names its registered set"):
        Z6.issue(task_id="t", task_digest="sha256:" + "d" * 64, set_="SEALED", validity_status="VALID",
                 admitted_tests=_tests_of("t"), manifest=manifest("t", "SEALED"))


# S0.3.7: every trial must report running in the pre-registered benchmark environment
def test_acceptance_needs_environment_digest():
    with pytest.raises(PolicyDenied, match="environment digest"):
        run(spec(purpose="ACCEPTANCE", environment_digest=None), Table(RATES))


def test_trial_in_other_environment_invalidates_comparison():
    class Drift(Table):
        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            if (c.id, task, trial) == ("plain", "task-03", 2):
                return TrialResult(r.outcomes, r.spend_usd, r.status, r.detail, "sha256:" + "f" * 64, grading=GRADING)
            return r
    rep = run(spec(purpose="ACCEPTANCE"), Drift(RATES))
    assert rep["status"] == "INVALID" and rep["comparisons"] == []
    assert rep["environment_violations"][0]["configuration"] == "plain"


def test_environment_digest_recorded_and_bound_into_spec_digest():
    rep = run(spec(purpose="ACCEPTANCE"), Table(RATES))
    assert rep["status"] == "COMPLETE" and rep["environment_digest"] == ENV
    assert all(t["environment_digest"] == ENV for c in rep["configurations"] for t in c["trials"])
    assert spec(environment_digest="sha256:" + "1" * 64).digest() != spec().digest()
    with pytest.raises(ValidationError):
        run(spec(environment_digest="md5:x"), Table(RATES))


# ---------------------------------------------------------------- parallel trials (owner request 2026-12-12)
class SlowTable(Table):
    """Thread-safe Table whose trials take a random short time, so completion order differs from start order."""
    def __init__(self, *a, overspend=None, raise_at=None, **kw):
        import threading
        super().__init__(*a, **kw)
        self.lock, self.live, self.peak = threading.Lock(), 0, 0
        self.overspend, self.raise_at = overspend, raise_at

    def run(self, c, task, trial, budget, admitted):
        import random
        import time
        with self.lock:
            self.live += 1
            self.peak = max(self.peak, self.live)
        try:
            time.sleep(random.uniform(0, 0.004))
            if (c.id, task, trial) == self.raise_at:
                with self.lock:
                    self.started_at_raise = len(self.calls)
                raise RuntimeError("provider key found in guest output")
            tr = super().run(c, task, trial, budget, admitted)
            if (c.id, task, trial) == self.overspend:
                tr = TrialResult(tr.outcomes, budget * 3, tr.status, tr.detail, tr.environment_digest, grading=GRADING)
                with self.lock:
                    self.started_at_overspend_return = len(self.calls)
            return tr
        finally:
            with self.lock:
                self.live -= 1


@pytest.mark.parametrize("parallel", [2, 3, 8])
def test_parallel_trials_give_the_serial_report(parallel):
    serial = run_comparison(spec(), Table(RATES, infra={("asmh", "task-00", 1)}), VERIFIER)
    ex = SlowTable(RATES, infra={("asmh", "task-00", 1)})
    par = run_comparison(spec(), ex, VERIFIER, parallel=parallel)
    assert 1 < ex.peak <= parallel and len(ex.calls) == 4 * 12 * 5
    assert par.pop("parallel_trials") == parallel
    par.pop("report_digest"), serial.pop("report_digest")
    assert par == serial                                   # same trials, same order, same numbers


def test_parallel_overspend_stops_new_trials_and_records_running_ones():
    ex = SlowTable(RATES, overspend=("asmh", "task-01", 2))
    rep = run_comparison(spec(), ex, VERIFIER, parallel=3)
    assert rep["status"] == "INVALID" and any("above reservation" in v["reason"] for v in rep["budget_violations"])
    started = len(ex.calls)
    # Trials already running when the violating trial returns finish and are recorded; once the runner has seen the
    # violation nothing new starts. The runner sees it at its next wake-up, so at most parallel - 1 more trials can
    # start between the return and that wake-up (each freed slot is refilled once before the stop check).
    assert started < 4 * 12 * 5 and started <= ex.started_at_overspend_return + 3 - 1
    recorded = sum(c["n_trials"] for c in rep["configurations"])
    assert recorded == started                               # every started trial is reported with its spend
    assert sum(c["spend_usd"] for c in rep["configurations"]) == pytest.approx(started - 1 + 3)


def test_parallel_executor_error_is_raised_after_running_trials_finish():
    ex = SlowTable(RATES, raise_at=("asmh", "task-00", 3))
    with pytest.raises(RuntimeError, match="provider key"):
        run_comparison(spec(), ex, VERIFIER, parallel=3)
    assert ex.live == 0 and len(ex.calls) <= ex.started_at_raise + 3 - 1     # see the overspend test


def test_parallel_reservations_never_exceed_the_matched_budget():
    # budget for exactly 60 trials at 1.0 each; every trial spends its whole allocation
    ex = SlowTable(RATES, spend=1.0)
    rep = run_comparison(spec(), ex, VERIFIER, parallel=8)
    assert all(c["spend_usd"] <= c["total_budget_usd"] + 1e-9 for c in rep["configurations"])
    assert rep["status"] == "COMPLETE"


@pytest.mark.parametrize("bad", [0, 9, True, 2.0])
def test_parallel_bound(bad):
    with pytest.raises(ValidationError):
        run_comparison(spec(), Table(RATES), VERIFIER, parallel=bad)


# ---------------------------------------------------------------- P0EV-01 (owner decision 31): how a result was graded
def test_an_acceptance_comparison_needs_the_separated_grading_and_every_trial_says_it():
    with pytest.raises(PolicyDenied, match="needs grading SEPARATE_PROCESS"):
        run(spec(purpose="ACCEPTANCE", grading=None), Table(RATES))
    with pytest.raises(ValidationError, match="unknown grading method"):
        run(spec(grading="MY_OWN/1"), Table(RATES))

    class Beside(Table):
        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            return TrialResult(r.outcomes, r.spend_usd, environment_digest=ENV) if (task, trial) == ("task-03", 2) else r
    rep = run(spec(purpose="ACCEPTANCE"), Beside(RATES))
    assert rep["status"] == "INVALID" and rep["comparisons"] == [] and "graded by None" in rep["budget_violations"][0]["reason"]
    good = run(spec(purpose="ACCEPTANCE"), Table(RATES))
    assert good["status"] == "COMPLETE" and good["grading"] == GRADING and "QUARANTINED" not in render_markdown(good)
    assert spec(grading=None).digest() != spec().digest()


@pytest.mark.parametrize("own, why", [(None, "nobody measured"), (("task-00::test_x",), "task-00::test_x")])
def test_a_separate_process_alone_qualifies_no_score(own, why):
    """External review of 28 December, CR-0097: what rests only on the candidate's own report is not established."""
    from asmh.evals.api import grading_problem, sr23_promotion
    from asmh.evals.protocol import require_separated_grader
    from asmh.router.api import check_routing_change
    from tests.dev.test_router import table
    with pytest.raises(PolicyDenied, match=why):
        run(spec(purpose="ACCEPTANCE", own_report=own), Table(RATES))
    rep = run(spec(own_report=own), Table(RATES))                       # a descriptive report may be made, and says so
    assert why in grading_problem(rep) and "QUARANTINED scores" in render_markdown(rep) and any(why in e for e in sr23_promotion(rep, "asmh")["errors"])
    new = copy.deepcopy(table())
    new["entries"]["IMPLEMENTATION"]["model_version"] = "2026-12-01"
    new["eval_report_ref"] = rep["report_digest"]
    assert any("own report" in e for e in check_routing_change(table(), new, reports=lambda r: rep, verify_report=lambda r: True))
    grader = type("G", (), {"grading": GRADING, **({} if own is None else {"own_report": own})})()
    with pytest.raises(PolicyDenied, match="own report"):
        require_separated_grader(grader)
    assert spec(own_report=own).digest() != spec().digest() and grading_problem(run(spec(), Table(RATES))) is None


@pytest.mark.parametrize("path", ["candidates/cr-0006-baseline/report.json", "candidates/review-05/regrade-report.json",
                                  "candidates/review-05/multistep-report.json"])
def test_the_scores_of_phase_0_are_quarantined(path):
    """Their digests still verify, they are shown as descriptive, and no way of reading them makes them decide something."""
    from asmh.evals.api import grading_problem, sr23_promotion, verify_report_digest
    from asmh.router.api import check_routing_change
    from tests.dev.test_router import table
    rep = json.loads((ROOT / path).read_text())
    assert verify_report_digest(rep) and "quarantined" in grading_problem(rep) and "QUARANTINED scores" in render_markdown(rep)
    assert any("quarantined" in e for e in sr23_promotion(rep, "plain_agent")["errors"])
    old = table()
    new = copy.deepcopy(old)
    new["entries"]["IMPLEMENTATION"]["model_version"] = "2026-12-01"
    new["eval_report_ref"] = rep["report_digest"]
    assert any("descriptive only" in e for e in check_routing_change(old, new, reports=lambda r: rep, verify_report=verify_report_digest))
    relabelled = {**rep, "grading": GRADING}                         # the label is under the digest: it cannot be added afterwards
    assert not verify_report_digest(relabelled)
    assert (ROOT / path).parent.joinpath("QUARANTINE.md").is_file()
