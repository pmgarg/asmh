"""Checkpoint 30 evidence lane L3b (E06): AT-FR-CX-02 on the production run path with a real Pi runtime container
(tests/dev/test_scripted_agent.py `_trial`: PiTrial bound to the composed ControlPlane, the scripted local model
server; no model provider is contacted).

What the check trusts, and who can write it: the context strategy comes from the deployment's configuration
(`context_config`, the trial's binding) and is recorded by the plane (record:run_context_strategy, written in the
start transaction by the run path, never by the run); the offload file is written by the K1 shim inside the sandbox
into the run's workspace, and the preview the model sees is what the scripted model server received back."""
from __future__ import annotations

import json

import pytest

from asmh.adapters.api import context_strategy_of
from asmh.adapters.pi.runtime import PI_RETRY
from asmh.core.api import ReadView
from tests.dev.test_context_strategy_runs import _launch
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_runflow import AllowAll
from tests.dev.test_scripted_agent import _trial

BIG = "yes asmh-offload-line | head -n 4000"


@pytest.mark.parametrize("configured, strategy, compaction", [(None, "compact", False), ("reset", "reset", False),
                                                              ("continue", "continue", False)])
def test_at_fr_cx_02_the_configured_strategy_is_applied_and_recorded_and_large_tool_output_is_offloaded(
        tmp_path, pi_image, configured, strategy, compaction):  # noqa: F811
    """Proves AT-FR-CX-02 on the composed plane with a real Pi run: the context strategy switches with configuration
    (no configuration: the default `compact`; `context.strategy: continue`: `continue`), the run records the strategy
    it started with (record:run_context_strategy) and Pi inside the sandbox was configured with exactly that
    strategy's settings; a tool output above the size threshold reaches the model as a capped preview that names the
    workspace file holding the full output, while a small output is returned whole."""
    config = {} if configured is None else {"context_config": {"context.strategy": configured}}
    for t, p, agent, merges in _trial(tmp_path, lambda store: AllowAll(), **config):
        impl, run = _launch(t, p, agent, lambda task_id: [
            ("shell", "cat /tmp/asmh-pi/settings.json"),
            ("shell", BIG),
            ("shell", "echo small-output"),
            ("commit", "probe"),
            ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main",
                                     "commit": "{{commit}}"}),
            ("text", "done")])
        assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)
        with p.store.read() as u:
            rec = context_strategy_of(ReadView(u), run)
        seen = agent.tool_results(impl)
        assert rec is not None and rec["strategy"] == strategy and \
            rec["pi_settings"] == {"compaction": {"enabled": compaction}} and \
            json.loads(seen[0].split("\n[exit code")[0]) == {"compaction": {"enabled": compaction}, "retry": PI_RETRY}, (rec, seen[0])  # AT-FR-CX-02: POSITIVE configured-strategy-applied-and-recorded-on-the-run
        big = seen[1]
        assert "full output in .asmh/outputs/" in big and len(big) < 4000 and \
            big.count("asmh-offload-line") < 4000, big[:2000]  # AT-FR-CX-02: POSITIVE large-output-offloaded-to-a-file-by-path
        assert "small-output" in seen[2] and "full output in" not in seen[2]  # AT-FR-CX-02: NEGATIVE small-output-is-not-offloaded
