"""CR-0006 pipeline baseline wiring (builder tests; no KVM, no model, no spend). The VM session is replaced by a
fake that applies the task's reference solution (or nothing) step by step and writes the same per-step snapshots
the guest job writes; everything after it (snapshot extraction, host-side hidden-test grading, best-of-N selection
on visible feedback, run_comparison with the pre-registered environment digest) is the real code."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys

import pytest

from asmh.evals.corpus import apply_solution, load_task
from asmh.security.gateway import Price
from test_grader_isolation import _grader_ready

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("pipeline_baseline", ROOT / "tools/pipeline_baseline.py")
pb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pb)
TASK = "rate-limiter"                  # own code (no docker needed for grading)
ENV = "sha256:" + "e" * 64

pytestmark = pytest.mark.skipif(not shutil.which("mkfs.ext4") or not shutil.which("debugfs"),
                                reason="needs e2fsprogs")
needs_grader = pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the runner image (required in CI eval-corpus)")


def fake_session(solve_roles, break_roles=(), seen=None):
    """Stands in for one per-step microVM: applies the reference solution of THIS step (or nothing) to the seeded
    workspace; roles in `break_roles` also break step 1's module at the last step (a cumulative regression)."""
    def session(artefacts, rootfs, out, slot, seed, gateway, timeout_s, workspace_size="2G"):
        task = load_task(ROOT / "evals/corpus" / TASK)
        role = out.parent.parent.parent.parent.name
        step = int(out.name.split("-")[1])
        if seen is not None:
            seen.append({"step": step, "files": sorted(p.relative_to(seed).as_posix()
                                                        for p in (seed / ".asmh").rglob("*") if p.is_file())})
        if role in solve_roles or role in break_roles:
            apply_solution(task, step, seed / "task")
        if role in break_roles and step == task.steps:
            (seed / "task" / "ratelimit" / "bucket.py").write_text("def broken():\n    pass\n")
        (seed / ".asmh/out/stdout").write_text("step_done=1\n")
        out.mkdir(parents=True, exist_ok=True)
        ws = out / "workspace.ext4"
        ws.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(ws), "256M"], check=True)
        return {"workspace": ws, "environment_digest": ENV, "host_ip": "172.31.2.1",
                "vm": {"exit": 0, "timed_out": False, "seconds": 0.1}}
    return session


@needs_grader
def test_per_step_sessions_cumulative_replay_and_project_metrics(tmp_path, real_policy_register):
    seen = []
    ex = pb.VmExecutor(tmp_path, tmp_path, tmp_path / "out", "m-small", Price(1.0, 5.0), "anthropic",
                       tmp_path / "cache", session=fake_session({"best_of_n", "sequential_refinement"},
                                                                {"harness_scaling"}, seen))
    env = pb.environment_digest(ENV, ex.grader)
    spec_, verifier = pb.build_spec([TASK], "m-small", 1.0, 5, "api.anthropic.com", env)
    rep = pb.run_comparison(spec_, ex, verifier)
    assert rep["status"] == "COMPLETE" and rep["environment_digest"] == env
    cfg = {c["id"]: c for c in rep["configurations"]}
    assert cfg["best_of_n"]["mean"] == 1.0 and cfg["sequential_refinement"]["mean"] == 1.0
    assert cfg["plain_agent"]["mean"] == 0.0
    # a step-3 break of step-1 behaviour scores 0 (it scored 1 before review 05) and is reported as a regression
    hs = cfg["harness_scaling"]
    assert hs["mean"] == 0.0 and hs["metrics_summary"]["trials_with_regression"] == 5
    assert hs["metrics_summary"]["strict_sequence_success_rate"] == 0.0
    ok = cfg["sequential_refinement"]["metrics_summary"]
    assert ok["strict_sequence_success_rate"] == 1.0 and ok["BUILD_SUCCESS"]["rate"] == 1.0
    assert ok["COMPLETE_PRODUCT_SUCCESS"]["rate"] == 1.0 and ok["PUBLIC_INTERFACE_COMPATIBILITY"]["rate"] == 1.0
    t = cfg["sequential_refinement"]["trials"][0]
    assert set(t["outcomes"]) == set(json.loads((ROOT / "evals/registry/registry.json").read_text())["tasks"][
        [x["task_id"] for x in json.loads((ROOT / "evals/registry/registry.json").read_text())["tasks"]].index(TASK)
    ]["admitted_tests"])
    assert sorted(t["metrics"]["snapshot_digests"]) == ["1", "2", "3"]
    # the guest saw one instruction per step and no snapshots, no future steps
    assert {tuple(x["files"]) for x in seen} == {(".asmh/env", ".asmh/job", ".asmh/step.md", ".asmh/timeout")}
    assert sorted({x["step"] for x in seen}) == [1, 2, 3]


def test_job_scripts_never_see_hidden_tests_or_keys():
    for role in pb.ROLES:
        js = pb.job_script(role, "m", ".")
        assert "_asmh_hidden" not in js and "sk-" not in js and "< /dev/null" in js
        assert "snap" not in js and "step-" not in js and "/workspace/.asmh/step.md" in js
    m = json.loads(pb._pi_models("172.31.2.1", "m"))["providers"]["asmh-gateway"]
    assert m["baseUrl"] == "http://172.31.2.1:18080" and "sk-" not in m["apiKey"]


def test_plan_refuses_a_budget_too_small_for_one_worst_case_call(capsys):
    assert pb.main(["plan", "--tasks", TASK, "--model", "m", "--budget-usd", "0.2", "--price", "0.5", "2.5"]) == 1
    assert pb.main(["plan", "--tasks", TASK, "--model", "m", "--budget-usd", "5", "--price", "0.5", "2.5"]) == 0


@needs_grader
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


@needs_grader
def test_regrade_reuses_retained_single_step_attempts_only_with_provenance(tmp_path, real_policy_register):
    """Review 05: retained attempts of an earlier run are re-graded in the isolated grader without model calls;
    each is bound to the earlier report by its host-written usage log; a mismatch is refused, never re-scored."""
    from types import SimpleNamespace
    from asmh.evals.corpus import materialise_start
    from asmh.evals.runner import GRADING, TrialResult
    T = "invoice-incident"
    run_dir = tmp_path / "old"
    task = load_task(ROOT / "evals/corpus" / T)

    class OldRun:
        def run(self, c, task_id, trial, budget, admitted):
            d = run_dir / c.id / task_id / f"trial-{trial}" / "sample-1"
            seed = tmp_path / "seed" / c.id / str(trial)
            materialise_start(task, seed / "task", tmp_path / "cache")
            if c.id != "plain_agent":
                apply_solution(task, 1, seed / "task")
            d.mkdir(parents=True)
            subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(d / "workspace.ext4"), "64M"], check=True)
            n = 2 if c.id == "harness_scaling" and trial == 1 else 1        # tampered log for one trial
            (d / "usage.jsonl").write_text("".join(json.dumps({"charged_usd": 0.001}) + "\n" for _ in range(n)))
            det = json.dumps({"samples": [{"calls": 1, "spend": 0.001, "visible_passed": 0}]})
            return TrialResult({t: "passed" for t in admitted}, 0.001, "OK", det, ENV, grading=GRADING)

    spec_, verifier = pb.build_spec([T], "m-small", 1.0, 5, "api.anthropic.com", ENV)
    old = pb.run_comparison(spec_, OldRun(), verifier)
    old["pipeline_baseline"] = {"upstream": "anthropic"}
    (tmp_path / "old.json").write_text(json.dumps(old))
    a = SimpleNamespace(run_dir=run_dir, report=tmp_path / "old.json", out=tmp_path / "re", cache=tmp_path / "cache",
                        parallel=2)
    assert pb.regrade(a) == 0
    rep = json.loads((tmp_path / "re" / "report.json").read_text())
    cfg = {c["id"]: c for c in rep["configurations"]}
    assert cfg["plain_agent"]["mean"] == 0.0 and cfg["best_of_n"]["mean"] == 1.0     # old report said 1.0 for all
    assert cfg["harness_scaling"]["infra_failures"] == 1 and cfg["harness_scaling"]["mean"] == 0.8
    assert rep["pipeline_baseline"]["no_model_spend"] and rep["pipeline_baseline"]["regrade_of"]["report_digest"] \
        == old["report_digest"]
    assert all(t["reserved_usd"] == old["configurations"][0]["trials"][0]["reserved_usd"]
               for c in rep["configurations"] for t in c["trials"])


@needs_grader
def test_parallel_trials_hold_distinct_slots_and_match_the_serial_report(tmp_path, real_policy_register):
    """Owner request 2026-12-12: up to N trials at once. No two running VM sessions share a network slot, and the
    report equals the serial one (apart from the recorded degree of parallelism)."""
    import threading
    import time
    lock, live, used, clash = threading.Lock(), set(), set(), []
    inner = fake_session({"best_of_n", "sequential_refinement"}, {"harness_scaling"})

    def session(artefacts, rootfs, out, slot, *rest, **kw):
        with lock:
            clash.extend([slot] if slot in live else [])
            live.add(slot)
            used.add(slot)
        try:
            time.sleep(0.05)
            return inner(artefacts, rootfs, out, slot, *rest, **kw)
        finally:
            with lock:
                live.discard(slot)

    reports = []
    for par, out in ((1, "serial"), (3, "parallel")):
        ex = pb.VmExecutor(tmp_path, tmp_path, tmp_path / out, "m-small", Price(1.0, 5.0), "anthropic",
                           tmp_path / "cache", session=session, parallel=par)
        spec_, verifier = pb.build_spec([TASK], "m-small", 1.0, 5, "api.anthropic.com",
                                        pb.environment_digest(ENV, ex.grader))
        reports.append(pb.run_comparison(spec_, ex, verifier, parallel=par))
    serial, par = reports
    assert not clash and used == {2, 3, 4}
    assert par.pop("parallel_trials") == 3
    for r in (serial, par):
        r.pop("report_digest"), r.pop("spec_digest"), r.pop("admissions")     # fresh ephemeral admission keys
    assert par == serial
