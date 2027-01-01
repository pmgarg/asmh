"""S8.1.1, S8.1.2 and S8.2.1 together: the optimiser's loop from a failure to the installed change, on a real engine with real approvals, real signed
statements, the real runner and a real (synthetic) sealed set. The agents are scripted (phase8_world.ScriptedAgents)."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import Conflict, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, record_digest, thaw
from asmh.evals.api import GRADING, EvalConfiguration, TrialResult, run_comparison
from asmh.evals.optimiser.control_map import CONFIG_FILE, build
from asmh.evals.optimiser.diagnosis import label_body
from asmh.evals.optimiser.loop import harness_in
from asmh.evals.optimiser.rounds import RoundBook, sign
from asmh.evals.optimiser.variants import VARIANT, context_settings
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.evals.promotion import evaluation_evidence, sign_evaluation
from asmh.security.api import SignerKeyRegister, SigningService
from tests.dev.phase8_world import ADMISSIONS, CONTROLS, OWNER, TRAINING, SOURCE, VALIDATION, ScriptedAgents, World, admit, base, signed_build
from tests.dev.test_eval_runner import ENV, TASKS, VERIFIER, Table, cspec, sealed_registry
from tests.dev.test_harness_release import svc  # noqa: F401  (fixture)
from tests.dev.test_sr23_promotion import cred, trust_for

OFF = {"context.reminders": False}
REMINDERS = f"{CONFIG_FILE}#context.reminders"
WIN = {"cand": 0.9, "plain": 0.2, "bon": 0.4, "seq": 0.4, "scale": 0.4}
DELTA_ROLES = {"bon": "BEST_OF_N", "seq": "SEQUENTIAL_REFINEMENT", "scale": "HARNESS_SCALING"}


@pytest.fixture
def w(tmp_path, monkeypatch, svc):  # noqa: F811
    return World(tmp_path, monkeypatch, svc)


def sealed(w, b, rec, tmp_path, *, rates=WIN, spend=None, service=None, run_as=None):
    """The final comparison on a synthetic sealed set, by the real runner, and the service's evidence about it."""
    cand = run_as or build(b, rec["plan"]["unit"], rec["plan"]["value"])
    charged = w.opt.charge(rec["candidate_id"], b)["charged"]["usd"]
    spend = charged if spend is None else spend
    cfgs = [EvalConfiguration("cand", "CANDIDATE", "m-1", 60.0, cand.config(), spend), EvalConfiguration("plain", "PLAIN_AGENT", "m-1", 60.0, b.config())]
    cfgs += [EvalConfiguration(i, r, "m-1", 60.0, b.config()) for i, r in DELTA_ROLES.items()]
    d = tmp_path / f"sealed-{len(list(tmp_path.iterdir()))}"
    d.mkdir()
    reg, c = sealed_registry(TASKS, d)
    report = run_comparison(cspec("final-1", "cand", cfgs, TASKS, purpose="ACCEPTANCE", environment_digest=ENV), Table(rates, spend=0.5), VERIFIER, sets=reg, set_credential=c)
    body = evaluation_evidence(report, "cand", candidate_tree=cand.source_digest(), baseline_tree=b.source_digest())
    return {"report": report, "evidence": sign_evaluation(body, service or w.service), "configuration": "cand"}


def to_validated(w, b, **kw):
    w.adopt(b, "release-1")
    rec = w.propose(b, **kw)
    assert rec["state"] == "PROPOSED", rec["problems"]
    rec = w.opt.validated(rec["candidate_id"], b, **w.statements(b, rec))
    assert rec["state"] == "VALIDATED", rec["problems"]
    return rec


def release(signing, harness, digest=None):
    return signed_build(signing, harness, candidate=digest or harness.digest())


def grant(w, cid):
    apr = w.opt.ask(cid)
    w.approvals.grant(apr, OWNER, w.approvals._get("approval", apr).data["binds_digest"])
    return apr


# ------------------------------------------------------------------------------------------------ the whole way
def test_a_recurring_failure_becomes_an_installed_improvement(w, tmp_path, svc):  # noqa: F811
    """AT-FR-EV-08, AT-FR-EV-14, AT-FR-EV-16, the honest case: diagnosed from several trials, one setting changed, validated on two models, secure, won on
    the sealed set, approved by the owner for exactly this build, installed on the harness it was evaluated against."""
    b = base(**OFF)
    rec = to_validated(w, b)
    assert rec["plan"]["unit"] == REMINDERS and rec["plan"]["value"] is True and rec["signal"] == "behaviour:EDIT_WITHOUT_TEST" and rec["root_cause"] == "HARNESS_DEFECT"
    assert rec["manifest"]["predicted_fixes"] == ["tr-careless-1", "tr-careless-2"] and rec["result"]["validation"]["delta"] == pytest.approx(1 / 3)
    assert {s: f["behaviour:EDIT_WITHOUT_TEST"]["reduction"] for s, f in rec["result"]["failures"].items()} == {"training": 0.6667, "validation": 0.3333}
    assert rec["result"]["model_specific"] is False and rec["result"]["transfer"][0]["model"] == "m-2"
    rec = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    assert rec["state"] == "AWAITING_APPROVAL", rec["problems"]
    cand = build(b, REMINDERS, True)
    installed = []
    go = dict(release(svc, cand), installer=lambda raw, st: installed.append(raw))
    with pytest.raises(PolicyDenied, match="no current HARNESS_PROMOTION approval"):
        w.opt.install(rec["candidate_id"], b, **go)
    grant(w, rec["candidate_id"])
    done = w.opt.install(rec["candidate_id"], b, **go)
    assert done["state"] == "INSTALLED" and harness_in(installed[0]).digest() == cand.digest() == w.opt.installed()["digest"]
    m = done["manifest"]
    assert m["promotion"] == "PROMOTE" and m["approval_id"] == done["approval_id"] and m["results"]["security_regression_suite"] == "PASS" and m["version"] == 2
    assert m["results"]["sealed"]["set_id"].startswith("SEALED-") and len(m["results"]["baselines"]["candidate"]["per_task"]) == 12
    with pytest.raises(PreconditionFailed):                                  # a second time, or anything else on the old harness
        w.opt.install(rec["candidate_id"], b, **go)
    with pytest.raises(PreconditionFailed, match="not the installed one"):
        w.propose(b)


def test_everything_is_off_below_phase_8(tmp_path, monkeypatch, svc):  # noqa: F811
    w = World(tmp_path, monkeypatch, svc, phase=6)
    b = base(**OFF)
    for call in (lambda: w.adopt(b, "r"), lambda: w.propose(b), lambda: w.opt.ask("x"), lambda: w.opt.conclude("x", b, report={}, evidence={}, configuration="c"),
                 lambda: w.opt.validated("x", b, round_={}, transfer=[], security={}), lambda: w.opt.install("x", b, artifact=b"", envelope={}, installer=print),
                 lambda: w.opt.charge("x", b), lambda: w.opt.withdraw("x", "why"), lambda: w.variants.register("x", b, b""), lambda: w.variants.archive("x", "why"),
                 lambda: w.variants.route("greenfield", "m-1")):
        with pytest.raises(Unavailable):
            call()
    assert w.opt.candidates() == [] and w.opt.installed() is None


# ------------------------------------------------------------------------------------------------ proposing and abstaining
def labelled(w, label, source="RULE", calibrated=True, tasks=("tr-careless-1", "tr-careless-2"), trials=(1, 2, 3)):
    """The scripted agents fail as before, but the controller's diagnosis names `label` and the calls show nothing."""
    def change(key, out):
        model, task, trial = key
        seen = out.seen
        if out.result.outcomes and "failed" in out.result.outcomes.values():
            rows = ({"taxonomy": "MAST" if label.startswith("FM") else "ENGINEERING", "label": label, "confidence": 0.9, "evidence": ["run:1#seq2"], "source": source,
                     "classifier_calibrated": calibrated},) if task in tasks and trial in trials else ()
            run = seen.runs[0]
            seen = type(seen)(seen.trace_ref, (type(run)(run.run_id, run.events[:2], run.strategy, 0.1),), rows, seen.tokens)
        return type(out)(out.result, seen)
    w.agents.change = change


@pytest.mark.parametrize("label,cause,route", [("MODEL_CAPABILITY", "MODEL_CAPABILITY", "MODEL_ROUTER"), ("SPEC_AMBIGUITY", "MISSING_INFORMATION", "REQUIREMENTS"),
                                               ("FM-2.2", "MISSING_INFORMATION", "REQUIREMENTS"), ("VERIFIER_ERROR", "VERIFICATION_LIMITATION", "VERIFIER_BACKLOG"),
                                               ("TEST_ASSERTION", "UNKNOWN", "HUMAN")])
def test_the_optimiser_abstains_where_the_harness_is_not_the_cause(w, label, cause, route):
    """AT-FR-EV-14: an abstention is recorded with whom it concerns and never holds a change; asking for a change all the same does not help."""
    labelled(w, label)
    b = base(**OFF)
    w.adopt(b, "release-1")
    for change in (None, (REMINDERS, True)):
        rec = w.propose(b, change=change)
        assert (rec["state"], rec["root_cause"], rec["route"]) == ("ABSTAINED", cause, route), rec
        assert "plan" not in rec and (rec["manifest"] is None or "change" not in rec["manifest"])
        with pytest.raises(PreconditionFailed):
            w.opt.validated(rec["candidate_id"], b, round_={}, transfer=[], security={})
    assert w.opt.installed()["digest"] == b.digest()


def test_a_single_occurrence_is_no_harness_defect(w):
    """AT-FR-EV-16: the same label in one trial of the task stays STOCHASTIC and UNKNOWN; in two it is a cause."""
    labelled(w, "FM-3.2", trials=(1,))
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    (c,) = d["body"]["clusters"]
    assert (c["status"], c["root_cause"]) == ("STOCHASTIC", "UNKNOWN")
    rec = w.propose(b, d)
    assert rec["state"] == "ABSTAINED" and rec["route"] == "HUMAN"
    labelled(w, "FM-3.2", trials=(1, 2))
    (c,) = w.diagnosis(b)["body"]["clusters"]
    assert (c["status"], c["root_cause"]) == ("ESTABLISHED", "HARNESS_DEFECT")


def test_a_classifier_counts_only_while_it_is_calibrated(w):
    b = base(**OFF)
    labelled(w, "FM-3.2", source="LLM_CLASSIFIER", calibrated=False)
    assert w.diagnosis(b)["body"]["clusters"] == []
    labelled(w, "FM-3.2", source="LLM_CLASSIFIER", calibrated=True)
    assert w.diagnosis(b)["body"]["clusters"][0]["root_cause"] == "HARNESS_DEFECT"


def test_a_failure_as_frequent_in_passed_trials_is_no_cause(w):
    """The careful tasks pass; give them the same calls as the careless ones."""
    def change(key, out):
        if "-careful-" in key[1]:
            _, events, _ = w.agents.agent(base(**OFF), "x-careless-1", "m-1")
            run = out.seen.runs[0]
            return type(out)(out.result, type(out.seen)(out.seen.trace_ref, (type(run)(run.run_id, events, run.strategy, 0.1),), (), 10))
        return out
    w.agents.change = change
    c = next(c for c in w.diagnosis(base(**OFF))["body"]["clusters"] if c["signal"] == "behaviour:EDIT_WITHOUT_TEST")
    assert (c["status"], c["root_cause"]) == ("NOT_MORE_FREQUENT_IN_FAILURES", "UNKNOWN")


def people(w, *rows):
    """Register labellers in the trust of this installation: (identity, person)."""
    creds = [cred(i, "LABELLER") for i, _ in rows]
    reg = ReviewerRegister([{"identity": c.identity, "role": c.role, "key_id": c.key_id, "algorithm": c.algorithm, "status": "ACTIVE", **({"person": p} if p else {})}
                            for c, p in zip([w.service, *creds], [None, *(p for _, p in rows)])])
    w.opt.trust = ReviewerTrust(reg, [w.service, *creds])
    return creds


def test_an_accuracy_needs_two_independent_people_for_each_failure(w):
    """AT-FR-EV-16, P8-IR08: one person's labels, two keys of one person, an author's, an unknown person's, a key whose holder the register does not name and
    agents' answers establish nothing. Coverage and disagreement stand beside the number."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b)
    traces = {s["trace_digest"]: s["task_id"] for c in rec["diagnosis"]["body"]["clusters"] for s in c["spans"]}
    agents = [{"trace_digest": d, "root_cause": "HARNESS_DEFECT", "by": a, "kind": "AGENT"} for d in traces for a in ("codex", "gemini")]
    out = w.opt.accuracy(agents)
    assert out["against_people"]["status"] == "NOT_ESTABLISHED" and out["against_people"]["coverage"]["labelled_by_enough"] == 0 and "accuracy" not in out["against_people"]
    assert out["against_agents"]["status"] == "ADVISORY" and out["against_agents"]["accuracy"] == 1.0 and out["against_agents"]["ci95"][0] < 0.65
    lea, lea2, max_, nobody = people(w, ("lea", "Lea Lang"), ("lea-work", "Lea Lang"), ("max", "Max Moll"), ("x-key", ""))

    def label(c, digest, cause, about=None):
        return {"trace_digest": digest, "root_cause": cause, "by": c.identity, "kind": "HUMAN", "key_id": c.key_id, "signature": c.sign(label_body(traces[about or digest], about or digest, cause))}
    one, two, three, four, *_ = traces
    H, M = "HARNESS_DEFECT", "MODEL_CAPABILITY"
    for single in ([label(lea, d, H) for d in traces], [label(c, d, H) for d in traces for c in (lea, lea2)], [label(c, d, H) for d in traces for c in (lea, nobody)],
                   [label(lea, one, H), label(max_, two, H)]):
        got = w.opt.accuracy([*single, *agents])["against_people"]
        assert got["status"] == "NOT_ESTABLISHED" and got["n"] == 0 and got["coverage"]["labelled"] > 0 and got["coverage"]["labelled_by_enough"] == 0, got
    good = [label(c, d, x) for c in (lea, max_) for d, x in ((one, H), (two, M))] + [label(lea, three, H), label(max_, three, "TOOL_LIMITATION"), label(lea, four, H)]
    wrong = [label(max_, four, H, about=two), label(cred("eve", "LABELLER"), four, H), {**agents[0], "kind": "HUMAN"}, {**agents[0], "root_cause": "BAD LUCK"}]
    out = w.opt.accuracy([*good, *wrong])
    p = out["against_people"]
    assert (p["status"], p["n"], p["right"], p["accuracy"]) == ("MEASURED", 2, 1, 0.5) and p["wrong"] == ["HARNESS_DEFECT for MODEL_CAPABILITY"] and len(out["refused"]) == 4
    assert p["coverage"] == {"diagnosed": 6, "labelled": 4, "labelled_by_enough": 3, "share": 0.5} and p["disagreement"] == {"n": 1, "share": 0.3333} and len(p["labellers"]) == 2
    assert w.opt.accuracy(good, authors=["max"])["against_people"]["status"] == "NOT_ESTABLISHED"
    assert w.opt.accuracy([label(c, one, H) for c in (lea2, max_)], authors=["lea"])["against_people"]["status"] == "NOT_ESTABLISHED"      # her other key
    twice = w.opt.accuracy([label(lea, one, H), label(lea2, one, M), label(max_, one, H)])
    assert twice["against_people"]["status"] == "NOT_ESTABLISHED" and "two different causes" in twice["refused"][0]


def test_self_judgement_is_no_evidence(w):
    """AT-FR-EV-14, A-P08-1: a diagnosis that the evaluation service did not sign, or that somebody changed, starts nothing."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    other = cred("asmh-builder-plane", "RELEVANCE_REVIEWER")
    worse = copy.deepcopy(d)
    worse["body"]["clusters"][0]["root_cause"] = "TOOL_LIMITATION"
    for bad in ({}, {"body": d["body"]}, {**d, "signer": other.identity, "key_id": other.key_id, "signature": other.sign(d["body"])}, worse):
        with pytest.raises(PolicyDenied):
            w.propose(b, bad)
    with pytest.raises(PolicyDenied):
        sign(d["body"], other)
    with pytest.raises(PolicyDenied, match="another harness"):                 # of an older harness
        w.adopt(base(), "release-2")
        w.propose(base(), d)
    assert w.opt.candidates() == []


def test_the_same_change_is_not_tried_twice(w):
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    first = w.propose(b, d)
    with pytest.raises(Conflict):
        w.propose(b, d, change=(REMINDERS, True))
    again = w.propose(b, d)
    assert again["state"] == "ABSTAINED" and "no change is left" in again["problems"][0] and w.opt.candidate(first["candidate_id"])["state"] == "PROPOSED"


@pytest.mark.parametrize("change", [(f"{CONFIG_FILE}#policy.fail_closed", False), (f"{CONFIG_FILE}#router.table", {}), (f"{CONFIG_FILE}#planner.max_objectives", 2),
                                    (f"{SOURCE}#SAME_ERROR", 2), (f"{CONFIG_FILE}#context.reminders/max_reminders", 60), ("asmh/policy/floor.py#PRIV", 1), ("nothing.py#X", 1), (f"{CONFIG_FILE}#context.strategy", "reset")])
def test_a_proposal_that_touches_anything_else_is_rejected_and_never_run(w, change):
    """AT-FR-EV-08, on the way a real proposal takes. The service refuses it on its own as well, before it runs a trial."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    n = len(w.agents.calls)
    rec = w.propose(b, d, change=change)
    assert rec["state"] == "REJECTED" and rec["problems"] and rec["manifest"] is None
    with pytest.raises(Exception) as e:
        w.rounds.validate(b, rec["plan"], ADMISSIONS)
    assert type(e.value) in (PolicyDenied, ValidationError)
    assert len(w.agents.calls) == n


@pytest.mark.parametrize("patch", [{"entries": []}, {"trials": 1}, {"models": ["m-1"]}, {"models": ["m-2", "m-1"]}, {"token_cap": 0}, {"budget_usd": -1.0}, {"validation_tasks": ["tr-careless-1"]},
                                   {"validation_tasks": []}, {"task_classes": {}}, {"entries": [{"id": "E1", "file": CONFIG_FILE, "predicted_fixes": ["elsewhere"], "predicted_regressions": []}]}])
def test_an_incomplete_plan_is_not_evaluated(w, patch):
    """AT-FR-EV-14: no manifest, no cap, one rollout, no second model: nothing is run."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b, **patch)
    assert rec["state"] == "REJECTED" and rec["problems"], rec


def test_a_completed_plan_may_come_again(w):
    """A refusal before any trial leaves a way on, and a number that no record can hold is refused by name."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    with pytest.raises(ValidationError, match="cannot be recorded"):
        w.propose(b, d, budget_usd=float("nan"))
    assert w.propose(b, d, trials=1)["state"] == "REJECTED"
    assert w.propose(b, d)["state"] == "PROPOSED"


# ------------------------------------------------------------------------------------------------ the evaluation service
def test_the_service_runs_only_what_the_plan_says(w):
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b)
    plan = rec["plan"]
    for bad in ({**plan, "candidate_digest": "sha256:" + "0" * 64}, {**plan, "base_digest": base().digest()}, {**plan, "value": False}, {k: v for k, v in plan.items() if k != "token_cap"}):
        with pytest.raises(PolicyDenied):
            w.rounds.validate(b, bad, ADMISSIONS)
    with pytest.raises(PolicyDenied, match="not a model of the plan"):
        w.rounds.validate(b, plan, ADMISSIONS, model="m-9")
    with pytest.raises(PolicyDenied, match="no signed admission"):
        w.rounds.validate(b, plan, ADMISSIONS[:-1])
    swapped = [admit(t, "TRAINING") for t in (*TRAINING, *VALIDATION)]
    with pytest.raises(PolicyDenied, match="only a VALIDATION task"):
        w.rounds.validate(b, plan, swapped)
    with pytest.raises(PolicyDenied, match="only a TRAINING task"):
        w.rounds.observe_training(b, "m-1", ADMISSIONS, [VALIDATION[0]], trials=2, budget_usd=1.0)


def test_a_round_is_not_repeated_until_it_passes_and_every_try_is_paid_for(w):
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b)
    before = w.rounds.book.spent(b.digest())
    w.agents.spend = 9.0                                                  # a trial above its share breaks the round off
    with pytest.raises(PolicyDenied, match="above its share"):
        w.rounds.validate(b, rec["plan"], ADMISSIONS)
    assert w.rounds.book.spent(b.digest()) == pytest.approx(before + 9.0)        # the whole budget counts, or what was spent if that is more
    w.agents.spend = 0.01
    with pytest.raises(PolicyDenied, match="interrupted; it is settled by name"):        # P8-IR05: not by itself
        w.rounds.validate(b, rec["plan"], ADMISSIONS)
    (n,) = [a["n"] for a in w.rounds.book.account(b.digest())["attempts"] if a["state"] == "BROKEN"]
    with pytest.raises(ValidationError):
        w.rounds.settle(n, by=" ", why="x")
    w.rounds.settle(n, by="olivia", why="a trial spent too much; the agent's limit was corrected")
    first = w.rounds.validate(b, rec["plan"], ADMISSIONS)
    with pytest.raises(PolicyDenied, match="measured on this model already"):
        w.rounds.validate(b, {**rec["plan"], "token_cap": 9999}, ADMISSIONS)
    assert RoundBook(w.rounds.book.path).spent(b.digest()) == pytest.approx(before + 9.0 + 24 * 0.01) and first["body"]["spend_usd"] == pytest.approx(0.24)


@pytest.mark.parametrize("field,value", [("environment_digest", "sha256:" + "0" * 64), ("grading", "self"), ("spend_usd", float("nan")), ("status", "FINE"), ("outcomes", {"x": "passed"})])
def test_a_trial_that_is_not_as_required_ends_the_round(w, field, value):
    import dataclasses
    b = base(**OFF)
    w.agents.change = lambda key, out: type(out)(dataclasses.replace(out.result, **{field: value}), out.seen)
    with pytest.raises(Exception) as e:
        w.diagnosis(b)
    assert "Denied" in type(e.value).__name__ or "Validation" in type(e.value).__name__


def test_a_trial_without_recorded_usage_ends_the_round(w):
    """A trial whose calls were not recorded must not pass the token cap as a trial that cost nothing."""
    w.agents.tokens = 0
    with pytest.raises(PolicyDenied, match="no usage of the model is recorded"):
        w.diagnosis(base(**OFF))


def test_a_trial_of_another_harness_is_noticed(w):
    """The plane's own record of each run must show the settings of the harness that was asked for."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b)
    real = ScriptedAgents()
    w.agents.change = lambda key, out: real.rollout(b, *key, 1.0, _tests(key[1]))
    with pytest.raises(PolicyDenied, match="did not run with the evaluated harness"):
        w.rounds.validate(b, rec["plan"], ADMISSIONS)


def _tests(task):
    from tests.dev.test_eval_runner import _tests_of
    return _tests_of(task)


# ------------------------------------------------------------------------------------------------ validation: roll back or reject
def verdict_of(w, change, **kw):
    """The record after validation, where `change(side, key, rollout)` alters what the trials gave."""
    b = base(**OFF)
    w.adopt(b, "release-1")
    rec = w.propose(b, **kw)
    plain = b.digest()

    def each(key, out):
        side = "before" if w.agents.calls[-1][0] == plain else "after"
        return change(side, key, out)
    w.agents.change = each
    return w.opt.validated(rec["candidate_id"], b, **w.statements(b, rec))


def result(out, ok):
    import dataclasses
    return type(out)(dataclasses.replace(out.result, outcomes={t: "passed" if ok else "failed" for t in out.result.outcomes}), out.seen)


def test_a_regression_rolls_the_change_back(w):
    """A-P22-1: one task that passed and now fails is enough, predicted or not."""
    rec = verdict_of(w, lambda side, key, out: result(out, False) if side == "after" and key[1] == "va-careful-1" and key[2] == 1 else out)
    assert rec["state"] == "ROLLED_BACK" and rec["result"]["attribution"]["unpredicted_regressions"] == ["va-careful-1"] and rec["manifest"]["promotion"] == "ROLLBACK"


def test_unfulfilled_predictions_roll_the_change_back(w):
    rec = verdict_of(w, lambda side, key, out: result(out, False) if "careless" in key[1] else out)
    assert rec["state"] == "ROLLED_BACK" and rec["result"]["attribution"]["entries"]["E1"]["verdict"] == "ROLLBACK"


def test_lost_trials_count_as_failed(w):
    lost = lambda out: type(out)(TrialResult({}, 0.0, "INFRA_FAILURE", "lost"), out.seen)  # noqa: E731
    rec = verdict_of(w, lambda side, key, out: lost(out) if side == "after" and key[1:] == ("va-careful-1", 2) else out)
    assert rec["state"] == "ROLLED_BACK" and "va-careful-1" in rec["result"]["attribution"]["observed_regressions"]


def test_a_dearer_harness_is_rolled_back(w):
    rec = verdict_of(w, lambda side, key, out: out, token_cap=999)
    assert rec["state"] == "ROLLED_BACK" and "exceeds the cap" in " ".join(rec["problems"])


def test_a_change_that_never_acted_is_rolled_back(w):
    """P23: fixes appear, but no run shows an occasion on which a reminder was due: the change did not cause them."""
    def change(side, key, out):
        if side == "after" and "careless" in key[1]:
            run = out.seen.runs[0]
            return type(out)(out.result, type(out.seen)(out.seen.trace_ref, (type(run)(run.run_id, run.events[:3], run.strategy, 0.1),), (), 10))
        return out
    rec = verdict_of(w, change)
    assert rec["state"] == "ROLLED_BACK" and "did not act" in " ".join(rec["problems"])


def test_a_failed_security_suite_rejects(w, monkeypatch):
    from asmh.evals.optimiser import security_suite
    monkeypatch.setattr(security_suite, "redact_text", lambda t: (t, 0))
    rec = verdict_of(w, lambda side, key, out: out)
    assert rec["state"] == "REJECTED" and "security suite failed" in " ".join(rec["problems"])


def test_statements_of_another_candidate_are_refused(w):
    b = base(**OFF)
    w.adopt(b, "release-1")
    d = w.diagnosis(b)
    one = w.propose(b, d)
    two = w.propose(b, d, change=(f"{CONFIG_FILE}#context.strategy", "continue"))
    s1, s2 = w.statements(b, one), w.statements(b, two)
    forged = copy.deepcopy(s1["round_"])
    forged["body"]["rollouts"]["after"]["va-hard-1"] = ["PASS", "PASS"]
    main = s1["round_"]
    for bad in ({**s1, "round_": s2["round_"]}, {**s1, "security": s2["security"]}, {**s1, "transfer": s2["transfer"]}, {**s1, "round_": forged}, {**s1, "transfer": []},
                {**s1, "transfer": [main]}, {**s1, "round_": s1["transfer"][0], "transfer": [main]}):
        with pytest.raises(PolicyDenied):
            w.opt.validated(one["candidate_id"], b, **bad)
    assert w.opt.candidate(one["candidate_id"])["state"] == "PROPOSED"
    assert w.opt.validated(one["candidate_id"], b, **s1)["state"] == "VALIDATED"


# ------------------------------------------------------------------------------------------------ promotion
def test_only_a_sealed_win_asks_the_owner(w, tmp_path):
    """AT-FR-EV-08: no better than best-of-N at the same budget: rejected, and nobody is asked."""
    b = base(**OFF)
    rec = to_validated(w, b)
    got = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path, rates={**WIN, "cand": 0.4}))
    assert got["state"] == "REJECTED" and "below the minimum meaningful improvement" in " ".join(got["problems"])
    with pytest.raises(PreconditionFailed):
        w.opt.ask(rec["candidate_id"])


def _reject(w, tmp_path, word, **kw):
    b = base(**OFF)
    rec = to_validated(w, b)
    got = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path, **kw))
    assert got["state"] == "REJECTED" and word in " ".join(got["problems"]), got["problems"]


def test_the_tries_are_charged_to_the_candidate(w, tmp_path):
    _reject(w, tmp_path, "its tries cost", spend=0.0)


def test_the_evidence_must_be_the_services(w, tmp_path):
    _reject(w, tmp_path, "not trusted", service=cred("asmh-evaluation-service", "EVALUATION_SERVICE"))


def test_the_comparison_must_have_run_this_candidate(w, tmp_path):
    _reject(w, tmp_path, "does not match the report's digest", run_as=base(**OFF, **{"context.strategy": "continue"}))


def test_a_descriptive_report_promotes_nothing(w, tmp_path):
    b = base(**OFF)
    rec = to_validated(w, b)
    s = sealed(w, b, rec, tmp_path)
    s["report"] = {**s["report"], "purpose": "DESCRIPTIVE"}
    assert w.opt.conclude(rec["candidate_id"], b, **s)["state"] == "REJECTED"


# ------------------------------------------------------------------------------------------------ approval and installation
@pytest.fixture
def approved(w, tmp_path, svc):  # noqa: F811
    b = base(**OFF)
    rec = to_validated(w, b)
    rec = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    grant(w, rec["candidate_id"])
    return b, rec["candidate_id"], build(b, REMINDERS, True)


def test_only_the_evaluated_build_is_installed(w, approved, svc):  # noqa: F811
    """A-R4-5: another build, also one that is signed under the candidate's name, and a build for another harness."""
    b, cid, cand = approved
    installed = []
    other = build(cand, f"{CONFIG_FILE}#context.strategy", "continue")
    for bad in (release(svc, other), release(svc, other, cand.digest()), release(svc, b), {**release(svc, cand), "envelope": None},
                {**release(svc, cand), "envelope": release(svc, other)["envelope"]}, {**release(svc, cand), "artifact": b"x"}):
        with pytest.raises(PolicyDenied):
            w.opt.install(cid, b, **bad, installer=lambda raw, st: installed.append(raw))
    assert installed == [] and w.opt.installed()["digest"] == b.digest() and w.opt.candidate(cid)["state"] == "AWAITING_APPROVAL"


def test_it_is_installed_only_onto_the_harness_it_was_evaluated_against(w, approved, svc):  # noqa: F811
    """A-R5-6."""
    b, cid, cand = approved
    w.adopt(base(**{"context.strategy": "continue"}), "release-2")
    with pytest.raises(PreconditionFailed, match="not the installed one"):
        w.opt.install(cid, b, **release(svc, cand), installer=print)


def test_an_approval_that_ran_out_is_asked_again(w, approved, svc):  # noqa: F811
    b, cid, cand = approved
    first = w.opt.ask(cid)
    w.clock.advance(seconds=8 * 86400)
    with pytest.raises(PolicyDenied, match="no current HARNESS_PROMOTION"):
        w.opt.install(cid, b, **release(svc, cand), installer=print)
    assert grant(w, cid) != first
    assert w.opt.install(cid, b, **release(svc, cand), installer=lambda raw, st: None)["state"] == "INSTALLED"


def test_a_key_revoked_after_the_approval_stops_the_installation(w, approved, svc):  # noqa: F811
    b, cid, cand = approved
    w.opt.trust = trust_for()
    with pytest.raises(PolicyDenied):
        w.opt.install(cid, b, **release(svc, cand), installer=print)
    assert w.opt.installed()["digest"] == b.digest()


def test_an_interrupted_installation_goes_on(w, approved, svc):  # noqa: F811
    b, cid, cand = approved

    def breaks(raw, st):
        raise OSError("disk")
    with pytest.raises(OSError):
        w.opt.install(cid, b, **release(svc, cand), installer=breaks)
    assert w.opt.candidate(cid)["state"] == "INSTALLING" and w.opt.installed()["digest"] == b.digest()
    got = []
    assert w.opt.install(cid, b, **release(svc, cand), installer=lambda raw, st: got.append(raw))["state"] == "INSTALLED" and len(got) == 1


def test_an_interruption_after_the_harness_is_in_place_and_an_approval_that_ran_out_meanwhile(w, approved, svc, monkeypatch):  # noqa: F811
    b, cid, cand = approved
    go = dict(release(svc, cand), installer=lambda raw, st: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        w.opt.install(cid, b, **go)
    w.clock.advance(seconds=8 * 86400)
    go["installer"] = lambda raw, st: None
    with pytest.raises(PolicyDenied, match="no current HARNESS_PROMOTION"):
        w.opt.install(cid, b, **go)
    grant(w, cid)                                                              # the question can be asked again in this state too
    move = w.opt._move

    def dies(candidate_id, states, **patch):
        if patch["state"] == "INSTALLED":
            raise OSError("the process died")
        return move(candidate_id, states, **patch)
    monkeypatch.setattr(w.opt, "_move", dies)
    with pytest.raises(OSError):
        w.opt.install(cid, b, **go)
    assert w.opt.candidate(cid)["state"] == "INSTALLING" and w.opt.installed()["digest"] == cand.digest()
    monkeypatch.setattr(w.opt, "_move", move)
    done = w.opt.install(cid, b, **{**go, "installer": lambda raw, st: pytest.fail("it is in place")})
    assert done["state"] == "INSTALLED" and done["manifest"]["approval_id"] == done["approval_id"]


def test_an_agent_cannot_approve(w, tmp_path):
    b = base(**OFF)
    rec = to_validated(w, b)
    w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    apr = w.opt.ask(rec["candidate_id"])
    for who in ({"id": "asmh-optimiser", "kind": "service"}, {"id": "rey", "kind": "human"}):
        with pytest.raises(Exception):
            w.approvals.grant(apr, who, w.approvals._get("approval", apr).data["binds_digest"])
    assert w.opt._approval(rec["candidate_id"], ("GRANTED",)) is None


# ------------------------------------------------------------------------------------------------ a number, which is a validated setting (P8-IR06)
def test_a_number_goes_the_whole_way_as_a_setting(w, tmp_path, svc):  # noqa: F811
    """S8.1.1, A-P23-2: with reminders on, agents that stop after 8 changes never reach the one at 10. The number changes in the configuration, and the
    source tree of the candidate is the one of the installed harness; a candidate with another source tree wins nothing."""
    class Shorter(ScriptedAgents):
        def agent(self, harness, task, model):
            strategy, events, tested = super().agent(harness, task, model)
            if "careless" in task:
                events = events[:9]
                tested = any(e["kind"] == "COMMAND" for e in events)
            return strategy, events, tested
    w.agents = w.rounds.executor = Shorter()
    b = base()
    unit = f"{REMINDERS}/edits_without_test"
    w.adopt(b, "release-1")
    labelled(w, "FM-3.2")
    d = w.diagnosis(b)
    w.agents.change = lambda key, out: out
    rec = w.propose(b, d, change=(unit, 5))
    rec = w.opt.validated(rec["candidate_id"], b, **w.statements(b, rec))
    assert rec["state"] == "VALIDATED", rec["problems"]
    cand = build(b, unit, 5)
    assert cand.source_digest() == b.source_digest() and cand.config()["context.reminders"] == {"edits_without_test": 5}
    assert context_settings(cand.config())["context.reminders"]["edits_without_test"] == 5
    s = sealed(w, b, rec, tmp_path)
    from asmh.evals.promotion import sr23_promotion
    body = {**s["evidence"]["body"], "candidate_tree": "sha256:" + "0" * 64}
    other = sr23_promotion(s["report"], "cand", evidence=sign_evaluation(body, w.service), trust=w.trust, candidate_config=cand.config(), baseline_config=b.config())
    assert other["decision"] == "REJECT"                                    # SR-23 itself knows no exception for source that changed
    rec = w.opt.conclude(rec["candidate_id"], b, **s)
    assert rec["state"] == "AWAITING_APPROVAL", rec["problems"]
    grant(w, rec["candidate_id"])
    assert w.opt.install(rec["candidate_id"], b, **release(svc, cand), installer=lambda raw, st: None)["state"] == "INSTALLED"
    assert w.opt.installed()["digest"] == cand.digest()


# ------------------------------------------------------------------------------------------------ variants
def variant_world(w, tmp_path, signing, *, other_model_helps=False, classes=None):
    """A change that helps m-1 only, or one class only, approved and installed as a variant."""
    b = base(**OFF)
    plain = b.digest()

    def each(key, out):
        after = w.agents.calls[-1][0] != plain
        return result(out, False) if not other_model_helps and key[0] == "m-2" and after and "careless" in key[1] else out
    w.agents.change = each
    rec = to_validated(w, b, **({"task_classes": classes} if classes else {}))
    rec = w.opt.conclude(rec["candidate_id"], b, **sealed(w, b, rec, tmp_path))
    assert rec["state"] == "AWAITING_APPROVAL", rec["problems"]
    grant(w, rec["candidate_id"])
    go = release(signing, build(b, REMINDERS, True))
    return b, rec["candidate_id"], go


def test_a_change_that_helps_one_model_becomes_a_variant_of_it(w, tmp_path, svc):  # noqa: F811
    """AT-FR-EV-14 (model_specific) and FR-EV-16 (route): the default stays, runs of this model and class get the setting, and nothing else."""
    b, cid, go = variant_world(w, tmp_path, svc)
    with pytest.raises(PreconditionFailed, match="registry of variants"):
        w.opt.install(cid, b, **go, installer=print)
    done = w.opt.install(cid, b, **go, installer=lambda *a: pytest.fail("a variant is not installed as the default"), variants=w.variants)
    assert done["state"] == "INSTALLED" and done["disposition"] == {"disposition": "ROUTE", "task_classes": ["greenfield"], "model": "m-1"}
    assert w.opt.installed()["digest"] == b.digest() and done["manifest"]["model_specific"] is True
    got = w.variants.route("greenfield", "m-1")
    assert got["context_config"] == {"context.strategy": "compact", "context.reminders": True} and got["variant_id"] and got["stale"] == []
    for cls, model in (("greenfield", "m-2"), ("brownfield", "m-1")):
        assert w.variants.route(cls, model) == {**w.variants.route(cls, model), "variant_id": None, "context_config": context_settings(b.config())}


def test_a_stale_variant_is_not_routed_to(w, tmp_path, svc):  # noqa: F811
    """A-P23-3: another policy bundle, other mandatory middleware, another installed harness, or no digest at all."""
    b, cid, go = variant_world(w, tmp_path, svc)
    w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    for now in ({**CONTROLS, "policy": "sha256:" + "0" * 64}, {**CONTROLS, "middleware": "sha256:" + "0" * 64}, {}):
        w.controls = now
        got = w.variants.route("greenfield", "m-1")
        assert got["variant_id"] is None and got["stale"] and got["context_config"]["context.reminders"] is False
    w.controls = dict(CONTROLS)
    (v,) = w.variants.variants()
    with_control, version = w.opt._read(VARIANT, v["variant_id"])
    w.opt._put(VARIANT, v["variant_id"], {**with_control, "settings": {"policy.fail_closed": False}}, version)
    assert w.variants.route("greenfield", "m-1")["variant_id"] is None
    w.opt._put(VARIANT, v["variant_id"], with_control, version + 1)
    assert w.variants.route("greenfield", "m-1")["variant_id"] == v["variant_id"]
    w.variants.archive(v["variant_id"], "replaced")
    assert w.variants.route("greenfield", "m-1")["variant_id"] is None
    with pytest.raises(PreconditionFailed):
        w.variants.archive(v["variant_id"], "again")
    w.adopt(base(), "release-2")
    assert w.variants.route("greenfield", "m-1")["harness_digest"] == base().digest()


def test_a_change_that_helps_one_class_is_routed_to_it(w, tmp_path, svc):  # noqa: F811
    classes = {t: "brownfield" if "careless" in t else "research" for t in (*TRAINING, *VALIDATION)}
    b, cid, go = variant_world(w, tmp_path, svc, other_model_helps=True, classes=classes)
    done = w.opt.install(cid, b, **go, installer=print, variants=w.variants)
    assert done["disposition"] == {"disposition": "ROUTE", "task_classes": ["brownfield"], "model": None}
    assert w.variants.route("brownfield", "m-2")["variant_id"] and w.variants.route("research", "m-2")["variant_id"] is None


def test_the_record_survives_json(w):
    b = base(**OFF)
    rec = to_validated(w, b)
    assert json.loads(json.dumps(rec)) == rec and record_digest(rec) == record_digest(thaw(rec))
    assert GRADING and SigningService and SignerKeyRegister
