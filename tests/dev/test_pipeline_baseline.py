"""CR-0006 pipeline baseline wiring (builder tests; no KVM, no model, no spend). The VM session is replaced by a
fake that applies the task's reference solution (or nothing) step by step and writes the same per-step snapshots
the guest job writes; everything after it (snapshot extraction, host-side hidden-test grading, best-of-N selection
on visible feedback, run_comparison with the pre-registered environment digest) is the real code."""
import importlib.util
import json
import shutil
import subprocess
import sys

import pytest

from asmh.evals.corpus import apply_solution, load_task
from asmh.security.gateway import Price

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("pipeline_baseline", ROOT / "tools/pipeline_baseline.py")
pb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pb)
TASK = "rate-limiter"                  # own code (no docker needed for grading)
ENV = "sha256:" + "e" * 64

pytestmark = pytest.mark.skipif(not shutil.which("mkfs.ext4") or not shutil.which("debugfs"),
                                reason="needs e2fsprogs")


def fake_session(solve_roles):
    def session(artefacts, rootfs, out, slot, seed, gateway, timeout_s, workspace_size="2G"):
        task = load_task(ROOT / "evals/corpus" / TASK)
        solve = out.parent.parent.parent.name in solve_roles
        for s in range(1, task.steps + 1):
            if solve:
                apply_solution(task, s, seed / "task")
            snap = seed / ".asmh/snap" / f"step-{s}"
            shutil.copytree(seed / "task", snap)
        (seed / ".asmh/out/stdout").write_text(f"visible_passed={3 if solve else 0}\n")
        ws = out / "workspace.ext4"
        ws.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(ws), "256M"], check=True)
        return {"workspace": ws, "environment_digest": ENV, "host_ip": "172.31.2.1",
                "vm": {"exit": 0, "timed_out": False, "seconds": 0.1}}
    return session


def test_pipeline_grades_on_the_host_and_reports_with_the_registered_environment(tmp_path, real_policy_register):
    spec_, verifier = pb.build_spec([TASK], "m-small", 1.0, 5, "api.anthropic.com", ENV)
    ex = pb.VmExecutor(tmp_path, tmp_path, tmp_path / "out", "m-small", Price(1.0, 5.0), "anthropic",
                       tmp_path / "cache", session=fake_session({"best_of_n", "sequential_refinement"}))
    rep = pb.run_comparison(spec_, ex, verifier)
    assert rep["status"] == "COMPLETE" and rep["environment_digest"] == ENV
    score = {c["id"]: c["mean"] for c in rep["configurations"]}
    assert score["best_of_n"] == 1.0 and score["sequential_refinement"] == 1.0
    assert score["plain_agent"] == 0.0 and score["harness_scaling"] == 0.0


def test_job_scripts_never_see_hidden_tests_or_keys():
    for role in pb.ROLES:
        js = pb.job_script(role, "m", 3, ".")
        assert "_asmh_hidden" not in js and "sk-" not in js and "< /dev/null" in js
    m = json.loads(pb._pi_models("172.31.2.1", "m"))["providers"]["asmh-gateway"]
    assert m["baseUrl"] == "http://172.31.2.1:18080" and "sk-" not in m["apiKey"]


def test_plan_refuses_a_budget_too_small_for_one_worst_case_call(capsys):
    assert pb.main(["plan", "--tasks", TASK, "--model", "m", "--budget-usd", "0.2", "--price", "0.5", "2.5"]) == 1
    assert pb.main(["plan", "--tasks", TASK, "--model", "m", "--budget-usd", "5", "--price", "0.5", "2.5"]) == 0


def test_calibration_measures_one_plain_sample_per_task_and_estimates_the_cap(tmp_path, capsys):
    from types import SimpleNamespace
    ex = pb.VmExecutor(tmp_path, tmp_path, tmp_path / "out", "m-small", Price(1.0, 5.0), "anthropic",
                       tmp_path / "cache", session=fake_session(set()))
    a = SimpleNamespace(tasks=[TASK], trials=5, model="m-small", budget_usd=0.5, out=tmp_path / "out")
    assert pb.calibrate(a, Price(1.0, 5.0), ex) == 0
    got = json.loads((tmp_path / "out" / "calibration.json").read_text())
    assert got["rows"][0]["task"] == TASK and got["rows"][0]["calls"] == 0 and got["rows"][0]["spend_usd"] == 0
    assert got["estimated_baseline_usd"] == 0 and got["trials"] == 5
    assert sum(pb.COST_FACTORS.values()) == 1 + pb.N_SAMPLES + 2 * (1 + pb.ROUNDS)
