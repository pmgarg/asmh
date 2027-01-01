"""S5.1.2 (FR-MR-02) and S5.1.5 (FR-CX-04) on the run path: the plane is composed by PiTrial.bind at enabled phase 5, and the runs are real
Pi runs in containers. The model behind the gateway is scripted, so nothing is spent.

What is not the product's own here: the scripted model, the platform's stand-in guards (tests/dev/test_scripted_agent.py), and that the two
failures of the first test are written with the controller's DiagnosisBook instead of two failed verifications."""
from __future__ import annotations

import dataclasses
import json
from functools import partial

import pytest

from asmh.adapters.api import context_strategy_of
from asmh.adapters.pi.runtime import Runtime
from asmh.core.api import ReadView, new_id, thaw
from asmh.core.interfaces import ValidationError
from asmh.router.api import ModelProfiles
from asmh.security.gateway import Price
from asmh.verify.recovery import DiagnosisBook, FailureFacts
from tests.dev import test_integration_flow as IF
from tests.dev import test_scripted_agent as SA
from tests.dev.test_integration_flow import scripted_profile, to_implementation
from tests.dev.test_p5_parallel_builders import baseline
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import MODEL, PROFILE, AllowAll

PLAIN, ABLE = "claude-plain-5", "claude-able-5"              # the fallback list: the first lacks what the task needs
OPTIONAL = {"context.strategy": "continue", "context.reminders": True, "context.error_recovery_hints": True}


def trial(tmp_path, monkeypatch, phase, **kw):
    monkeypatch.setattr(SA, "TrialPlatform", partial(SA.TrialPlatform, enabled_phase=phase))
    if phase >= 3:                                       # what phase 3 asks of a discovery report, as tests/dev/path_world.py says it
        report = IF.discovery_report
        monkeypatch.setattr(IF, "discovery_report", lambda prj: {"report": {
            **report(prj)["report"], "scope": {"in": ["approve expenses"], "out": ["payments"], "mvp": ["approve expenses"]}, "assumptions": [],
            "open_questions": [], "feasibility": {"technical": "FEASIBLE", "research_needed": [], "notes": "one small service"}}})
    return SA._trial(tmp_path, lambda store: AllowAll(), **kw)


def run_of(t, p, agent, task_id, actions):
    agent.plan = lambda kind, tid: actions if kind == "IMPLEMENTATION" else []
    p.tick()
    run = p.proj("task", task_id).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED", "REJECTED"), timeout=180), SA._debug(p, agent, run, task_id)
    return run


# ------------------------------------------------------------------------------------------------ model escalation
def routing(monkeypatch, declared=None):
    refs = {MODEL["model_id"]: PROFILE, PLAIN: new_id("art"), ABLE: new_id("art")}
    doc = lambda mid: {**scripted_profile(), "model_id": mid, "structured_output": mid != PLAIN}                       # noqa: E731
    profiles = ModelProfiles({ref: doc(mid) for mid, ref in refs.items()})
    first, *rest = ({"provider": MODEL["provider"], "model_id": mid, "model_version": MODEL["model_version"],
                     "model_profile": {"ref": ref, "digest": profiles.digest(ref)}, "params": {}} for mid, ref in refs.items())
    table = {"entries": {"IMPLEMENTATION": {**first, "alternatives": rest}}, "eval_report_ref": "sha256:" + "0" * 64,
             "data_class_providers": {"SOURCE_CODE": [MODEL["provider"]]}}
    monkeypatch.setattr(SA, "ROUTE", dataclasses.replace(SA.ROUTE, gateway=dataclasses.replace(
        SA.ROUTE.gateway, prices={**SA.ROUTE.gateway.prices, PLAIN: Price(1.0, 5.0), ABLE: Price(1.0, 5.0)})))
    bound = SA.PiTrial
    monkeypatch.setattr(SA, "PiTrial", lambda **kw: bound(**{**kw, "model_profiles": declared or list(refs.values())}))
    return {"profiles": profiles, "routing": {"table": table, "data_classes_of": lambda task: ["SOURCE_CODE"], "accepted": table,
                                              "reports": lambda ref: None, "verify_report": lambda r: False,
                                              "served": lambda prov, mid: mid in refs}}


@pytest.mark.parametrize("phase, model, escalation", [(5, ABLE, "ESCALATED_1"), (2, MODEL["model_id"], None)])
def test_a_task_that_failed_twice_runs_on_the_next_model_that_fits(tmp_path, pi_image, monkeypatch, phase6_data, phase, model, escalation):  # noqa: F811
    """AT-FR-MR-02."""
    gen = trial(tmp_path, monkeypatch, phase, **routing(monkeypatch))
    t, p, agent, _merges = next(gen)
    try:
        _rid, impl = to_implementation(p, budget=BUDGET)
        p.eng.record_data("task", impl, {"required_model_features": ["STRUCTURED_OUTPUT"]}, expected_version=p.proj("task", impl).version,
                          project_id=p.prj, actor={"id": "asmh-planner-test", "kind": "service"}, note="test: the task's model needs")
        book = DiagnosisBook(project_id=p.prj, clock=lambda: "2026-12-12T10:00:00.000Z", engine=p.eng)
        for n in (1, 2):
            book.record(FailureFacts(impl, n, f"{n}" * 40, ("TEST_FAILED",), new_id("run")))
        run = run_of(t, p, agent, impl, SA.plan("IMPLEMENTATION", impl))
        assert p.state("execution_run", run) == "COMPLETED", SA._debug(p, agent, run, impl)
        assert {r["model"] for r in agent.requests} == {model}                       # what the provider was asked for, in every call
        route = thaw(p.proj("record:run_route", run).data)
        assert thaw(p.proj("execution_run", run).data)["model"]["model_id"] == route["model"]["model_id"] == model
        assert route.get("escalation") == escalation
    finally:
        next(gen, None)


def test_a_fallback_model_the_runtime_does_not_know_is_refused_when_the_plane_is_composed(tmp_path, pi_image, monkeypatch):  # noqa: F811
    """AT-FR-MR-02 (NEGATIVE)."""
    with pytest.raises(ValidationError, match="profiles the runtime does not declare"):
        next(trial(tmp_path, monkeypatch, 5, **routing(monkeypatch, declared=[PROFILE])))


# ------------------------------------------------------------------------------------------------ optional context strategies
def reminded(request):
    """The harness's texts of a request, and whether each stands outside every tool result."""
    return [b["text"] for m in request["messages"] if isinstance(m["content"], list) for b in m["content"]
            if b.get("type") == "text" and "[asmh reminder" in b["text"]]


def test_a_run_is_reminded_when_the_configuration_says_so(tmp_path, pi_image, monkeypatch, phase6_data):  # noqa: F811
    """AT-FR-CX-04."""
    gen = trial(tmp_path, monkeypatch, 5, context_config=OPTIONAL)
    t, p, agent, _merges = next(gen)
    try:
        assert t.context.hints_version == "1"
        _rid, impl = to_implementation(p, budget=BUDGET)
        fails = [("shell", f"echo 'ValueError: row {n} is empty' >&2; exit 1") for n in (1, 2, 3)]
        run = run_of(t, p, agent, impl, [*fails, *SA.plan("IMPLEMENTATION", impl)])
        assert p.state("execution_run", run) == "COMPLETED", SA._debug(p, agent, run, impl)
        said = [reminded(r) for r in agent.requests]
        assert said[:3] == [[], [], []] and len(said[3]) == 1 and "The same error came back 3 times" in said[3][0]
        assert all(s == said[3] for s in said[3:])                                   # once, and where it was said it stays
        assert not any("asmh reminder" in x for x in agent.tool_results(impl))
        with p.store.read() as u:                                                    # what a comparison tells the runs apart by
            rec = context_strategy_of(ReadView(u), run)
        assert rec["optional"] == {"reminders": True, "error_recovery_hints": True, "hints_version": "1"}
        told = json.loads((t.adapter._runs_root / run / "config.json").read_text())["run_budget"]
        assert {k: told[k] for k in BUDGET} == BUDGET
    finally:
        next(gen, None)


def test_the_plane_knows_how_the_runtime_keeps_builders_apart(tmp_path, pi_image, monkeypatch, phase6_data):  # noqa: F811
    """AT-FR-TG-04."""
    gen = trial(tmp_path, monkeypatch, 5)
    t, p, *_ = next(gen)
    try:
        _rid, impl = to_implementation(p, budget=BUDGET)
        with p.store.read() as u:
            assert p.cp.worker_isolation(ReadView(u), u.projections.get("task", impl)) is None        # one shared clone before a baseline
        baseline(p)
        with p.store.read() as u:
            said = p.cp.worker_isolation(ReadView(u), u.projections.get("task", impl))
        assert said == {"worktree": f"inc/{impl}", "network": "none", "database": f"sandbox of {impl}"}
        assert t.verified_starts(p.prj) and t.adapter.network == "none"                                # which is where the runtime starts it
    finally:
        next(gen, None)
    (tmp_path / "2").mkdir()
    gen = trial(tmp_path / "2", monkeypatch, 2)
    assert next(gen)[1].cp.worker_isolation is None
    next(gen, None)


def test_no_plane_before_phase_5_takes_an_optional_strategy(tmp_path, pi_image, monkeypatch):  # noqa: F811
    """AT-FR-CX-04 (NEGATIVE)."""
    with pytest.raises(ValidationError, match="available from phase 5"):
        next(trial(tmp_path, monkeypatch, 2, context_config=OPTIONAL))
    gen = trial(tmp_path / "off", monkeypatch, 5)
    (tmp_path / "off").mkdir()
    t, *_ = next(gen)
    assert t.context.hints_version is None and t.adapter.phase == 5                   # phase 5 alone switches nothing on
    next(gen, None)


def runtime(tmp_path, answers, optional=True, **cfg):
    r = Runtime({"run_id": new_id("run"), "task_id": new_id("tsk"), "project_id": new_id("prj"), "lease_id": "lease-1",
                 "fencing_token": 1, "workspace": str(tmp_path), "control_sock": str(tmp_path / "none.sock"), "token": "t", "model_id": "m",
                 "context_strategy": {"optional": {"reminders": True}} if optional else {}, **cfg})
    r._tool = lambda name, args: dict(answers.pop(0))
    return r


def test_the_runtime_says_what_the_policy_refused_and_what_was_spent(tmp_path):                                          # A-P22-2
    ok, no = {"isError": False, "text": "", "ran": True}, {"isError": True, "text": "[asmh: policy DENY: x]", "denied": True}
    other = {"isError": True, "text": "[asmh: policy REQUIRE_APPROVAL: x]", "denied": False}
    r = runtime(tmp_path, [no, other, no, ok])
    first, second, third, last = (r.tool("shell", {"command": f"c {i}"}) for i in range(4))
    assert not any("reminders" in x for x in (first, second, last)) and "denied" not in third and "ran" not in last
    (text,) = third["reminders"]
    assert "The policy refused several of your calls" in text
    call = {"input_tokens": 10_000, "output_tokens": 11_000, "cache_read_tokens": 0, "cache_write_tokens": 0, "start": 0.0, "end": 1.0, "asked": 1, "status": 200}
    budget = {"tokens": 1_000_000, "cost_usd": 0.1, "wall_seconds": 60, "pricing": {"input_per_mtok": 1, "output_per_mtok": 3}}
    r = runtime(tmp_path, [ok, ok, ok], run_budget=budget)
    r.model_call(call)                                                                    # 0.043 of 0.10
    assert "reminders" not in r.tool("view", {"path": "a"})
    r.model_call(call)
    assert "80%" in r.tool("view", {"path": "a"})["reminders"][0] and "reminders" not in r.tool("view", {"path": "a"})
    early = runtime(tmp_path, [ok], run_budget=budget, context_strategy={"optional": {"reminders": {"edits_without_test": 10, "shallow": 2, "budget": 0.5}}})
    early.model_call(call), early.model_call(call)
    assert "50%" in early.tool("view", {"path": "a"})["reminders"][0]
    off = runtime(tmp_path, [no, no, no], optional=False, run_budget=budget)
    off.model_call(call), off.model_call(call), off.model_call(call)
    assert not any("reminders" in off.tool("shell", {"command": f"c {i}"}) for i in range(3))
