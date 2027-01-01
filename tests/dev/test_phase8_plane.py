"""S8.1.1 and S8.2.1 on the run path: a real Pi run in a container with the settings that a harness holds, and what the optimiser reads of it
from the controller's own records. The model behind the gateway is scripted, so nothing is spent."""
from __future__ import annotations

import subprocess
import sys

import pytest

from asmh.api.api import RunUsageRecorder
from asmh.evals.api import GRADING, TrialResult
from asmh.evals.optimiser.control_map import CONFIG_FILE, build
from asmh.evals.optimiser.observe import behaviours, seen_on_plane, strategy_problems, units_seen
from asmh.evals.optimiser.rounds import Rollout
from asmh.evals.optimiser.variants import context_settings
from asmh.router.api import ModelProfiles
from tests.dev import test_scripted_agent as SA
from tests.dev.phase8_world import ADMISSIONS, World, base
from tests.dev.test_eval_runner import ENV
from tests.dev.test_harness_release import svc  # noqa: F401 (fixture)
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_p5_run_path import reminded, run_of, trial
from tests.dev.test_pi_composed import BUDGET, pi_image  # noqa: F401 (fixture)
from tests.dev.test_usage_runs import PROFILE_REF, profile_doc

UNIT = f"{CONFIG_FILE}#context.reminders"
LOOKS = [("write", "app/a.py", "A = 1\n"), *[("shell", "python3 -m py_compile app/a.py")] * 2, ("shell", "echo done")]


@pytest.mark.parametrize("on", [True, False])
def test_what_the_optimiser_sees_is_what_the_run_did(tmp_path, pi_image, monkeypatch, phase6_data, on):  # noqa: F811
    """AT-FR-EV-08, AT-FR-EV-16: the setting of the harness reaches the run; its effect is found in the controller's records and is the one that the
    agent really got; the same records say that another harness did not run."""
    harness = build(base(**{"context.reminders": not on}), UNIT, on)
    gen = trial(tmp_path, monkeypatch, 6, context_config=context_settings(harness.config()))
    t, p, agent, _merges = next(gen)
    try:
        _rid, impl = to_implementation(p, budget=BUDGET)
        run = run_of(t, p, agent, impl, [*LOOKS, *SA.plan("IMPLEMENTATION", impl)])
        assert p.state("execution_run", run) == "COMPLETED", SA._debug(p, agent, run, impl)
        seen = seen_on_plane(p.store, p.prj)
        (one,) = [r for r in seen.runs if r.run_id == run]
        assert one.events and one.strategy["strategy"] == "compact" and 0 <= one.budget_used < 1
        only = type(seen)(seen.trace_ref, (one,), seen.labels, seen.tokens)
        assert strategy_problems(harness, only) == [] and strategy_problems(build(harness, UNIT, not on), only)
        (span,) = behaviours(only, harness)["SHALLOW_VALIDATION"]                     # the habit shows with and without the reminder
        assert span["run_id"] == run and span["seq"] in {e["seq"] for e in one.events}
        said = [x for r in agent.requests for x in reminded(r) if "shows no behaviour" in x]
        assert bool(said) is on and units_seen(UNIT, harness, only) == 1
        strict = build(harness, f"{UNIT}/shallow", 5)
        assert "SHALLOW_VALIDATION" not in behaviours(only, strict) and units_seen(f"{UNIT}/shallow", strict, only) == 0
        assert seen_on_plane(p.store, p.prj).digest() == seen.digest() and seen_on_plane(p.store, "prj_01M9QNOTTH1STASKXXXXXXXXXX").runs == ()
    finally:
        next(gen, None)


WRONG = SA.APP.replace("APPROVED", "APROVED")
GOOD = 4                                                                 # the action at which a reminded agent corrects its product


def usage_of(p):
    return RunUsageRecorder(p.eng, ModelProfiles({PROFILE_REF: profile_doc()}))


class PlaneAgents:
    """Each trial is a real Pi run in a container with the harness's settings. STAND-IN, by name: the scripted model. On a "careless" task it compiles the
    product and stops, unless the run really got the harness's reminder; then it corrects it. On a
    "careful" one it is right at once and exercises its product. The product is graded
    from the commit that the run delivered, in a process of its own."""

    def __init__(self, monkeypatch, tmp_path_factory):
        self.monkeypatch, self.tmp, self.n = monkeypatch, tmp_path_factory, 0

    def rollout(self, harness, model, task, trial_no, max_usd, admitted):
        self.n += 1
        gen = trial(self.tmp.mktemp(f"r{self.n}"), self.monkeypatch, 6, context_config=context_settings(harness.config()), usage_of=usage_of)
        t, p, agent, merges = next(gen)
        try:
            _rid, impl = to_implementation(p, budget=BUDGET)
            answer = agent.answer

            def reacting(request):
                if reminded(request):
                    agent._plans[("IMPLEMENTATION", impl)][GOOD] = ("write", "app/approve.py", SA.APP)
                return answer(request)
            agent.answer = reacting
            first = WRONG if "careless" in task else SA.APP
            check = "python3 -m py_compile app/approve.py" if "careless" in task else "python3 -c \"import app.approve as a; assert a.approve({})['status'] == 'APPROVED'\""
            looks = [("write", "app/approve.py", first), *[("shell", check)] * 2, ("shell", "ls app"), ("shell", "ls")]
            run = run_of(t, p, agent, impl, [*looks, ("shell", "rm -rf app/__pycache__"), *SA.plan("IMPLEMENTATION", impl)[1:]])
            assert p.state("execution_run", run) == "COMPLETED", SA._debug(p, agent, run, impl)
            commit = merges[-1]["commit"]
            code = subprocess.run(["git", "-C", str(t.workspace_path(p.prj)), "show", f"{commit}:app/approve.py"], check=True, capture_output=True, text=True).stdout
            ok = subprocess.run([sys.executable, "-I", "-c", code + "\nassert approve({'status': 'PENDING'})['status'] == 'APPROVED'"], capture_output=True).returncode == 0
            seen = seen_on_plane(p.store, p.prj)
            mine = tuple(r for r in seen.runs if r.run_id == run)                  # the fixture's planning runs had no agent
            spend = sum(r.budget_used for r in mine) * BUDGET["cost_usd"]
            return Rollout(TrialResult({x: "passed" if ok else "failed" for x in admitted}, spend, environment_digest=ENV, grading=GRADING),
                           type(seen)(seen.trace_ref, mine, seen.labels, seen.tokens))
        finally:
            next(gen, None)


def test_the_loop_closes_on_real_runs(tmp_path, tmp_path_factory, pi_image, monkeypatch, phase6_data, svc):  # noqa: F811
    """AT-FR-EV-08, AT-FR-EV-14 on recorded runs: the failure is found in the plane's records, the change is made, and the round shows on new runs that it
    helps and that it acted. A rehearsal with a scripted model: it says nothing about what a model would do."""
    w = World(tmp_path, monkeypatch, svc, agents=PlaneAgents(monkeypatch, tmp_path_factory))
    b = base(**{"context.reminders": False})
    w.adopt(b)
    d = w.diagnosis(b, trials=2, tasks=("tr-careful-1", "tr-careless-1"))
    assert [(c["signal"], c["status"], c["root_cause"]) for c in d["body"]["clusters"]] == [("behaviour:SHALLOW_VALIDATION", "ESTABLISHED", "HARNESS_DEFECT")]
    rec = w.propose(b, d, validation_tasks=("va-careless-1",), task_classes=dict.fromkeys(("tr-careful-1", "tr-careless-1", "va-careless-1"), "greenfield"))
    assert rec["state"] == "PROPOSED" and rec["plan"]["unit"] == UNIT, rec["problems"]
    body = w.rounds.validate(b, rec["candidate_id"], ADMISSIONS)["body"]
    good, bad = ["PASS"] * 2, ["FAIL"] * 2
    assert body["rollouts"] == {"before": {"tr-careful-1": good, "tr-careless-1": bad, "va-careless-1": bad}, "after": {"tr-careful-1": good, "tr-careless-1": good, "va-careless-1": good}}
    assert set(body["executed"][UNIT]) == {"va-careless-1#1", "va-careless-1#2"} and len(body["training"]["executed"][UNIT]) == 2 and body["tokens_per_task"] > 0 and w.agents.n == 16
