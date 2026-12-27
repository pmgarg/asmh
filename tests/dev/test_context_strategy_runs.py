"""S1.8.2 (FR-CX-02, AT-FR-CX-02) on the production run path: the context strategy comes from configuration, the Pi
runtime applies it to the run (Pi's own compaction stays off), and it is recorded per run (record:run_context_strategy)
before the run starts. A strategy the runtime cannot apply refuses the start; Pi configuration shipped in the
workspace (a repository's `.pi/`) is never merged over the harness settings: the run is refused."""
from __future__ import annotations

import json
import subprocess

import pytest

from asmh.adapters.api import context_strategy_of
from asmh.adapters.pi.adapter import DEFAULT_CONTEXT_CONFIG, PI_STRATEGIES, context_strategy
from asmh.adapters.pi.runtime import PI_RETRY, pi_settings, workspace_pi_config
from asmh.adapters.sdk import LaunchRefused
from asmh.core.api import ReadView, thaw
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import AllowAll
from tests.dev.test_scripted_agent import _debug, _trial


def test_the_strategy_comes_from_configuration_and_says_how_pi_applies_it():
    rec = context_strategy(DEFAULT_CONTEXT_CONFIG, model_id="m", task_kind="IMPLEMENTATION")
    assert rec["strategy"] == "compact" and rec["source"] == "default" and rec["runtime"] == "pi"
    assert pi_settings(rec) == {"compaction": {"enabled": False}, "retry": PI_RETRY} and "C12.2 staged" in rec["mechanism"]
    cfg = {"context.strategy": {"default": "compact", "per_task_kind": {"DISCOVERY": "continue"}}}
    rec = context_strategy(cfg, model_id="m", task_kind="DISCOVERY")
    assert rec["strategy"] == "continue" and rec["source"] == "per_task_kind:DISCOVERY"
    assert pi_settings(rec) == {"compaction": {"enabled": False}, "retry": PI_RETRY}
    with pytest.raises(LaunchRefused, match="CONTEXT_STRATEGY_UNSUPPORTED"):
        context_strategy({"context.strategy": "summarise"}, model_id="m", task_kind="IMPLEMENTATION")
    assert set(PI_STRATEGIES) == {"continue", "compact", "reset"}      # applied by the harness on the run (test_run_context.py)
    with pytest.raises(SystemExit):
        pi_settings({})                                    # the runtime never falls back to Pi's own default


def test_workspace_pi_configuration_is_found(tmp_path):
    assert workspace_pi_config(tmp_path) == []
    (tmp_path / ".pi").mkdir()
    (tmp_path / ".pi" / "settings.json").write_text("{}")
    assert workspace_pi_config(tmp_path) == [".pi/settings.json"]
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / ".pi").symlink_to(tmp_path / ".pi")
    assert workspace_pi_config(tmp_path / "other") == [".pi"]


@pytest.fixture
def continue_trial(tmp_path, pi_image):  # noqa: F811
    yield from _trial(tmp_path, lambda store: AllowAll(), context_config={"context.strategy": "continue"})


def _launch(t, p, agent, plan):
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: plan(task_id) if kind == "IMPLEMENTATION" else []
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=180), \
        _debug(p, agent, run, impl)
    return impl, run


def test_a_run_records_and_applies_the_configured_strategy(continue_trial):
    t, p, agent, merges = continue_trial
    impl, run = _launch(t, p, agent, lambda task_id: [
        ("shell", "cat /tmp/asmh-pi/settings.json"),
        ("commit", "probe"),
        ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main", "commit": "{{commit}}"}),
        ("text", "done")])
    assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)
    with p.store.read() as u:
        rec = context_strategy_of(ReadView(u), run)
    assert rec is not None and rec["strategy"] == "continue" and rec["source"] == "default", rec
    assert rec["digest"] and rec["pi_settings"] == {"compaction": {"enabled": False}}
    seen = agent.tool_results(impl)[0]                      # what Pi was configured with, read inside the sandbox
    assert json.loads(seen.split("\n[exit code")[0]) == {"compaction": {"enabled": False}, "retry": PI_RETRY}, seen


def test_a_repository_shipping_pi_configuration_is_refused_before_pi_runs(continue_trial):
    t, p, agent, merges = continue_trial
    seed = t.bare.parent / "seed"
    (seed / ".pi").mkdir()
    (seed / ".pi" / "settings.json").write_text(json.dumps({"compaction": {"enabled": True}, "packages": ["x"]}))
    g = ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@x.invalid"]
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", "ship a pi config"], check=True)
    subprocess.run(g + ["push", "-q", "origin", "HEAD:main"], check=True, capture_output=True)
    impl, run = _launch(t, p, agent, lambda task_id: [("text", "done")])
    assert p.state("execution_run", run) == "FAILED"
    with p.store.read() as u:
        res = thaw(u.projections.get("record:run_result", run).data)["result"]
    assert res["failure"]["class"] == "POLICY" and ".pi/settings.json" in res["failure"]["detail"], res
    assert agent.requests == []                              # Pi never started: no model call was made


def test_a_strategy_the_runtime_cannot_apply_refuses_the_start(tmp_path, pi_image):  # noqa: F811
    for t, p, agent, merges in _trial(tmp_path, lambda store: AllowAll(), context_config={"context.strategy": "summarise"}):
        rid, impl = to_implementation(p, budget=BUDGET)
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        t.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", run) != "RUNNING" and agent.requests == []  # AT-FR-CX-02: NEGATIVE strategy-the-runtime-cannot-apply-refuses-the-start
        with p.store.read() as u:
            assert context_strategy_of(ReadView(u), run) is None              # nothing recorded for a refused start
