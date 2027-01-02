"""What the runtime writes for itself beside an agent's work (FR-EV-11, FR-RT-05, LLD C12.3): a long output of a run whose workspace is
read-only, the loop detector's view of those files, and the names of the spans. Found by phase 2 while it built FR-CX-02 (660eb9bb); the
faults were phase 1's. Trust anchors: K1's closed list of span names; the workspace mode of the run's own configuration."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from asmh.adapters.pi import runtime as R
from asmh.adapters.shim import PREVIEW_CHARS, Shim, ShimConfig, validate_message
from asmh.api.telemetry import REQUIRED, RUNTIME_SPANS
from asmh.context.api import LoopDetector, WorkState
from asmh.core.interfaces import new_id


def test_a_long_output_of_a_read_only_run_goes_to_its_outputs(tmp_path, monkeypatch):
    """the full text went to the read-only workspace, so the command failed and its output was lost."""
    ro, outputs = tmp_path / "ro", tmp_path / "out"
    ro.mkdir()
    monkeypatch.setattr(R, "OUTPUTS", outputs)
    base = {"run_id": "r", "task_id": "t", "project_id": "p", "lease_id": "l", "fencing_token": 1, "workspace": str(ro), "token": "x",
            "control_sock": str(tmp_path / "s"), "output_cap_tokens": 10}
    for cfg, named in (({"workspace_mode": "ro", "outputs": True}, "outputs/.asmh/outputs/1.txt"),
                       ({"workspace_mode": "ro"}, f"{outputs}/.asmh/outputs/1.txt")):
        rt = R.Runtime({**base, **cfg})
        got = rt.shim.run_command(["sh", "-c", "seq 1 900"])
        assert got.offloaded_to == named and f"full output in {named}" in got.output and got.output.startswith("1\n2\n")
        assert (outputs / ".asmh/outputs/1.txt").read_text().endswith("\n900\n") and not list(ro.iterdir())
        in_shell = f"{outputs}/.asmh/outputs/1.txt"                             # V-YA-02: each tool is told the name it can open
        assert in_shell in got.output and rt.shim.run_command(["tail", "-n", "1", in_shell]).output == "900\n"
        if cfg.get("outputs"):
            assert rt.read_text(named).endswith("\n900\n") and "file tools; in the shell" in got.output
        else:
            assert "the file tools do not" in got.output
            with pytest.raises(Exception, match="(?i)workspace|outside|path"):
                rt.read_text(named)
    rw = R.Runtime({**base, "workspace_mode": "rw"})
    assert rw.shim.run_command(["sh", "-c", "seq 1 900"]).offloaded_to == ".asmh/outputs/1.txt" and (ro / ".asmh/outputs/1.txt").exists()


def test_a_repeated_command_with_a_long_output_is_still_a_loop(tmp_path):
    """each long output was a new file, and so a new state of the work, and the loop was never seen."""
    shim = Shim(ShimConfig(run_id="r", task_id="t", project_id="p", lease_id="l", fencing_token=1, workspace=tmp_path, output_cap_tokens=10),
                lambda *a: (204, None), stop_runtime=lambda: None)
    loop, state = LoopDetector(), WorkState(tmp_path)
    seen = []
    for _ in range(4):
        seen.append(loop.observe_tool_call("shell", {"command": "seq 1 900"}, state.digest()).action)
        assert len(shim.run_command(["sh", "-c", "seq 1 900"]).output) < PREVIEW_CHARS + 200
    assert seen == ["CONTINUE", "CONTINUE", "WARN", "SUSPEND"]


def test_every_span_the_runtime_makes_has_a_name_the_contract_knows(tmp_path):
    """a batch with an unknown name is refused whole; a run with a second completion attempt lost its model calls."""
    source = Path(R.__file__).read_text(encoding="utf-8")
    made_ = [c.args[0] for c in ast.walk(ast.parse(source)) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "span"]
    assert len(made_) > 5 and all(isinstance(a, ast.Constant) and a.value in RUNTIME_SPANS for a in made_), [ast.unparse(a) for a in made_]
    rt = R.Runtime({"run_id": new_id("run"), "task_id": "t", "project_id": "p", "lease_id": "l", "fencing_token": 1, "workspace": str(tmp_path), "token": "x",
                    "control_sock": str(tmp_path / "s"), "output_cap_tokens": 10, "workspace_mode": "rw"})
    sent = []
    rt.shim.emit = lambda batch: sent.append(batch) or validate_message("runtime/telemetry-batch", {**rt.shim._header(), "spans": batch}, what="batch")
    rt.shim.submit_result = lambda **_k: None
    rt._t_run = rt._t_warm = 0.0
    for attempt in (0, 1):
        rt._submit("FAILED", {"class": "UNKNOWN", "detail": "x"}, {}, attempt)
    rt.flush_spans()
    names = [x["name"] for b in sent for x in b]
    assert names == ["asmh.error", "asmh.run", "asmh.error", "asmh.tool"] and rt.telemetry_errors == 0
    assert all(set(REQUIRED[x["name"]]) <= set(x["attributes"]) for b in sent for x in b)
