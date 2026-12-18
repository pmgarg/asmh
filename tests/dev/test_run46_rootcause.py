"""Real-model run 46 (Actions 50059217015, commit 4e27c73): NO_PROGRESS in RESEARCH after 421 rounds. DISCOVERY and
ELICITATION succeeded; four RESEARCH runs followed one another about 365 s apart (one lease TTL of plane time) and
none of them made a model call, a heartbeat, a tool call or a K1 result; the fourth stayed RUNNING, idle 905 s.

Root cause: the Pi runtime handed Pi its whole first prompt (the task's context bundle) as ONE command-line argument
(`pi ... -p <prompt>`). Linux refuses a single argv string of 131,072 bytes or more (MAX_ARG_STRLEN, E2BIG). The
RESEARCH bundle carries every APPROVED requirement as a context item (about 7.5 KB each); run 46's specification had
18 approved requirements with 45 criteria (run 45: 19 criteria), so the research prompt passed the limit, the
runtime's Popen raised OSError (Argument list too long) before Pi existed, and the runtime died without telling the
control plane anything. The run stayed RUNNING until its lease expired (no heartbeat ever renewed it), the reaper
restarted it (T08) three times into the same failure, and at the LLD C03.3 expiry limit the reaper could not end the
fourth run at all: T08 is refused at the limit and T10 needs the INFRA_LIMIT class, which the reaper never reported.

The tests below reproduce each link at zero model cost:

1. a prompt over the kernel's per-argument limit reaches Pi whole (it goes on Pi's stdin, never in argv);
2. a Pi that cannot be started ends the run FAILED with a reason instead of a silent runtime death;
3. composed, with a real Pi container: a run whose context bundle is over the limit reaches the (scripted) model and
   completes;
4. composed: the reaper's expiry at the infra limit fails the task terminally (T10, INFRA_LIMIT) instead of leaving
   the run RUNNING for good.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from datetime import timedelta
from pathlib import Path

from asmh.core.api import bytes_digest
from asmh.sched.leases import EXPIRY_LIMIT, lease_of
from tests.dev.test_integration_flow import Clock, Platform, run_task, store, to_implementation  # noqa: F401
from tests.dev.test_pi_composed import BUDGET, DELIVER, PiPlatform, pi_image, wait_for  # noqa: F401

MAX_ARG_STRLEN = 131072          # Linux: 32 pages; one argv string must be shorter (run 46's research prompt was not)
BIG = MAX_ARG_STRLEN + 40000


def _runtime(tmp_path: Path, prompt: str):
    from asmh.adapters.pi.runtime import Runtime
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return Runtime({"run_id": "run_01J0000000000000000000RUN", "task_id": "tsk_01J0000000000000000000TSK",
                    "project_id": "prj_01J0000000000000000000PRJ", "lease_id": "tsk#1", "fencing_token": 1,
                    "control_sock": str(tmp_path / "control.sock"), "token": "t", "model_id": "scripted",
                    "prompt": prompt, "workspace": str(ws), "tools": ["view"]})


def _fake_pi(tmp_path: Path) -> dict:
    """A `pi` on PATH that records what it was given: its argv and its stdin."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    out = tmp_path / "pi-got.json"
    exe = bindir / "pi"
    exe.write_text(f"#!{sys.executable}\nimport json, sys\n"
                   f"json.dump({{'argv': sys.argv[1:], 'stdin': sys.stdin.read()}}, open({str(out)!r}, 'w'))\n")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return {"PATH": f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}", "out": out}


def test_a_prompt_over_the_kernel_argument_limit_reaches_pi_whole(tmp_path):
    prompt = "You are the research for one RESEARCH task (tsk_x).\n\n" + "## requirement\n" + "r" * BIG
    rt = _runtime(tmp_path, prompt)
    fake = _fake_pi(tmp_path)
    out, timed_out = rt._run_pi({"PATH": fake["PATH"]}, 60)          # run 46: OSError E2BIG, Pi never started
    assert not timed_out and rt.pi.returncode == 0, out
    got = json.loads(fake["out"].read_text())
    assert got["stdin"] == prompt                                    # the whole prompt, byte for byte
    assert all(len(a.encode()) < 4096 for a in got["argv"]), [len(a) for a in got["argv"]]
    assert got["argv"][-1] == "-p" and "--continue" not in got["argv"]
    # a refused completion continues the same session with the feedback, on stdin as well
    rt._run_pi({"PATH": fake["PATH"]}, 60, feedback="The harness refused to complete this task (1 of 2): x")
    got = json.loads(fake["out"].read_text())
    assert got["stdin"] == "The harness refused to complete this task (1 of 2): x"
    assert got["argv"][-2:] == ["--continue", "-p"]


def test_a_pi_that_cannot_be_started_ends_the_run_failed_with_the_reason(tmp_path):
    """Run 46's runtime died on the OSError and the plane learnt nothing until the lease expired. Any Pi start
    failure now ends the run with a K1 FAILED result naming it (class ENVIRONMENT: retryable, diagnosable)."""
    rt = _runtime(tmp_path, "You are the research for one RESEARCH task (tsk_x).")
    out, timed_out = rt._run_pi({"PATH": str(tmp_path / "no-pi-here")}, 60)
    assert not timed_out and b"could not be started" in out, out
    status, failure, body = rt._outcome(False, {}, 0.0, out.decode())
    assert status == "FAILED" and failure["class"] == "ENVIRONMENT", (status, failure)
    assert "could not be started" in failure["detail"] and body["commit"] is None


def test_a_real_pi_run_whose_context_bundle_is_over_the_argument_limit_reaches_the_model(tmp_path, pi_image,  # noqa: F811
                                                                                       monkeypatch):
    """Composed, real Pi container, scripted model (zero model cost): the context bundle (the research prompt of run
    46 was ~140 KB) is over MAX_ARG_STRLEN. Before the fix the runtime died before Pi started: no model request, no
    result, the task stayed RUNNING. Now the model receives the whole prompt and the build task reaches VERIFYING."""
    objective = "Fix calc.py so add() adds. " + "Context line of an approved requirement. " * (BIG // 41)
    bundle = json.dumps({"manifest": {}, "contents": {"objective": objective}}).encode()
    assert len(bundle) > MAX_ARG_STRLEN

    class Bundles:
        @staticmethod
        def resolve(ref):
            return bundle
    script = [{"tools": [{"name": "view", "input": {"path": "calc.py"}}]},
              {"tools": [{"name": "edit", "input": {"path": "calc.py", "old": "return a - b", "new": "return a + b"}}]},
              *DELIVER, {"text": "Fixed add()."}]
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as F
    # each call reserves its whole body (~45K tokens here) plus the output bound: the default 100K-token project
    # budget of the plane fixture would refuse the second call, which is not what this test is about
    monkeypatch.setattr(F, "PROJECT_BUDGET", {**F.PROJECT_BUDGET, "tokens": 4_000_000})
    clock = Clock()
    p = PiPlatform(InMemoryStateStore(clock=clock.dt), clock, tmp_path, script, bundles=Bundles,
                   context=lambda plat: (lambda r, t: {"ref": "bundle/pi", "digest": bytes_digest(bundle)}))
    try:
        _, impl = to_implementation(p, budget=BUDGET)
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        p.tokens["wl-" + run] = run
        p.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", run) == "RUNNING"
        wait_for(lambda: p.state("task", impl) == "VERIFYING" or not p.adapter.alive(run))
        assert p.model.requests, "the runtime never started Pi: no model request (run 46)"
        first = next(m for m in p.model.requests[0]["messages"] if m["role"] == "user")
        text = first["content"] if isinstance(first["content"], str) else \
            "".join(c.get("text", "") for c in first["content"] if isinstance(c, dict))
        assert objective.strip() in text                             # the whole bundle reached the model
        assert wait_for(lambda: p.state("task", impl) == "VERIFYING", timeout=60), p.state("task", impl)
        assert (p.wt / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
    finally:
        p.close()


def test_the_reaper_fails_the_task_at_the_lease_expiry_limit_on_the_composed_plane(store):  # noqa: F811
    """LLD C03.3 / K2 T10 (infra.limit): run 46's fourth RESEARCH run outlived its lease after three expiry restarts,
    and the composed reaper could not end it (T08 refused at the limit; T10's terminal_condition reads the failure
    class, which the reaper did not report), so the task stayed RUNNING and the trial idled to NO_PROGRESS."""
    p = Platform(store)
    _, impl = to_implementation(p)
    for n in range(EXPIRY_LIMIT + 1):
        p.tick()
        assert p.state("task", impl) == "LEASED", (n, p.state("task", impl))
        run = p.proj("task", impl).data["current_run_id"]
        run_task(p, impl)
        assert p.state("task", impl) == "RUNNING"
        p.clock.at += timedelta(seconds=p.cp.lease_ttl + 1)          # no heartbeat renewed the lease
        assert p.cp.leases.reap(p.prj) == [impl]
        assert p.state("execution_run", run) == "EXPIRED"
        if n < EXPIRY_LIMIT:
            assert p.state("task", impl) == "READY" and lease_of(p.proj("task", impl).data).expiries == n + 1
            p.clock.at += timedelta(hours=1)                          # any retry backoff has elapsed
    assert p.state("task", impl) == "FAILED_TERMINAL"


def test_a_refused_live_run_checkpoint_says_why_in_the_conductor_round(store, tmp_path):  # noqa: F811
    """Run 46's report showed "checkpoints: CHECKPOINT_REFUSED <run> interval" every round and never the reason
    (the run's lease had expired). The conductor's line now carries the refusal reason."""
    from asmh.evals.conductor import Conductor, TrialRecord
    from tests.dev.test_cp19_live_run_checkpoints import CTX, _running

    class NoJobs:                       # the reaper would end the run first; this round is about the refusal line
        @staticmethod
        def run_due():
            return {}
    repo = tmp_path / "ws"
    repo.mkdir()
    p, impl, run = _running(store, repo)
    p.cp.run_checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=CTX,
                                                                workspace=repo)
    p.clock.at += timedelta(hours=2)                                     # the lease ran out (FR-CP-15)
    c = Conductor(p.cp, p.prj, human=object(), jobs=NoJobs(), wait=lambda s: None)
    rec = TrialRecord(p.prj)
    c.round(rec)
    (line,) = [a["action"] for a in rec.actions if a["actor"] == "checkpoints"]
    assert line.startswith(f"CHECKPOINT_REFUSED {run} first") and "LEASE_EXPIRED" in line, line
