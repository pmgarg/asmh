"""A build run that ends badly in a VM is started again and succeeds, on the composed plane with the real Pi runtime.

The run's engine here is a container that works on a copy of the run's work tree, and whose end brings the copy back through a real ext4
image and the real copy back of ``asmh.security.agent_vm``: what a microVM does with the tree, where no KVM is (kvm_eval_trial.py has the
same build in a real microVM). Before, no run could be started again once the plane had written its checkpoint (KVM trial 53127998446)."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

from asmh.adapters.container import compat
from asmh.adapters.sdk import LaunchRefused
from asmh.core.api import thaw
from asmh.security import agent_vm as av
from tests.dev.test_integration_flow import OWNER, to_implementation
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import AllowAll
from tests.dev.test_scripted_agent import APP, _debug, _trial, plan


class CopyBackEngine:
    """The container engine, with a microVM's handling of the work tree."""

    def __init__(self, root: Path):
        self.root, self._ends = root, {}

    def __getattr__(self, name):
        return getattr(compat, name)

    def start_detached(self, name, image, argv, flags):
        flags = list(flags)
        at = next((i for i, f in enumerate(flags) if f.endswith(":/workspace:rw")), None)
        if at is None:
            return compat.start_detached(name, image, argv, flags)
        host, d = Path(flags[at].split(":")[0]), Path(tempfile.mkdtemp(dir=self.root))
        subprocess.run(["cp", "-a", str(host), str(d / "drive")], check=True)
        flags[at] = f"{d / 'drive'}:/workspace:rw"
        ok, err = compat.start_detached(name, image, argv, flags)

        def end():
            while compat.running(name):
                time.sleep(0.2)
            av.make_drive(d / "ws.ext4", d / "drive")
            av._copy_back(d / "ws.ext4", host, d / "out")
            shutil.rmtree(d, ignore_errors=True)
        if ok:
            self._ends[name] = threading.Thread(target=end, daemon=True)
            self._ends[name].start()
        return ok, err

    def running(self, name):
        return compat.running(name) or (name in self._ends and self._ends[name].is_alive())

    def destroy(self, name, *, reason):
        """As the microVM's: a run that ends by itself gets the time to, and its tree is back when this returns."""
        t0 = time.monotonic()
        while compat.running(name) and time.monotonic() - t0 < 10:
            time.sleep(0.2)
        compat.stop(name, 0)
        if name in self._ends:
            self._ends[name].join(60)
            assert not self._ends[name].is_alive()
        compat.remove(name)


@pytest.fixture
def vm_trial(tmp_path, pi_image):  # noqa: F811
    (tmp_path / "drives").mkdir()
    yield from _trial(tmp_path, lambda store: AllowAll(), pi_kw={"runtime": CopyBackEngine(tmp_path / "drives")})


def next_run(p, impl, before, rounds=6):
    """The plane's own recovery, as the conductor runs it each round, until the task has another run."""
    for _ in range(rounds):
        p.cp.diagnose_run_failures(p.prj)
        p.clock.advance(seconds=1000)                            # past the backoff (at most 15 minutes)
        p.cp.triggers.advance(p.prj)
        p.cp.scheduler(p.prj).tick()
        run = p.proj("task", impl).data.get("current_run_id")
        if run and run != before:
            return run
    raise AssertionError((p.state("task", impl), p.state("execution_run", before), thaw(p.proj("task", impl).data).get("current_diagnosis")))


def first_run(t, p, agent, steps, timeout=150):
    """The task's first run: its checkpoint is written while it works, then it takes ``steps`` and ends. -> (task, run, its checkpoint)"""
    _, impl = to_implementation(p, budget=BUDGET)
    go = threading.Event()
    agent.plan = lambda kind, task_id: (go.wait(timeout), steps)[1]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert p.state("execution_run", run) == "RUNNING", _debug(p, agent, run, impl)
    assert [(a["action"], a["run"], a["seq"]) for a in p.cp.checkpoint_live_runs(p.prj)] == [("CHECKPOINT", run, 1)]
    go.set()
    return impl, run


def succeeds(t, p, agent, merges, impl, run, timeout=150):
    """The run boots on the checkpoint's tree, does the work and its merge request is accepted."""
    agent._plans.clear()
    agent.plan = lambda kind, task_id: [("shell", "ls; cat app/approve.py 2>&1")] + plan(kind, task_id)
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=timeout), _debug(p, agent, run, impl)
    assert p.state("execution_run", run) == "COMPLETED" and p.state("task", impl) == "VERIFYING", _debug(p, agent, run, impl)
    assert len(merges) == 1 and not [x for x in agent.tool_results(impl) if "half done" in x], agent.tool_results(impl)
    assert wait_for(lambda: not t.adapter.alive(run), timeout=60)
    ws = t.run_workspace_path(run)
    at = subprocess.run(["git", "-C", str(ws), "show", f"{merges[0]['commit']}:app/approve.py"], capture_output=True, text=True, check=True)
    assert at.stdout == APP


BAD = [("write", "app/approve.py", "half done\n"), ("commit", "half"), ("write", "left.txt", "half done\n"), ("text", "I stop here.")]


def a_failed_build_run_is_started_again(trial, refused, timeout=150):
    t, p, agent, merges = trial
    impl, run = first_run(t, p, agent, BAD, timeout)             # it asks for no merge: its result is refused
    assert wait_for(lambda: p.state("execution_run", run) == "FAILED", timeout=timeout), _debug(p, agent, run, impl)
    again = next_run(p, impl, run)
    d = p.proj("execution_run", again).data
    assert (d["mode"], d["restart_of"], d["checkpoint_seq"]) == ("RESTART", run, 1)
    if refused:
        launch = t.adapter._launch

        def no(request, bundle):
            t.adapter._launch = launch
            raise LaunchRefused("the host had no memory for it")
        t.adapter._launch = no
        t.launcher.launch(again)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", again) == "FAILED"
        run, again = again, next_run(p, impl, again)
        assert p.proj("execution_run", again).data["restart_of"] == run
    succeeds(t, p, agent, merges, impl, again, timeout)


@pytest.mark.parametrize("refused", [False, True], ids=["at once", "after a refused start"])
def test_a_build_run_that_failed_after_its_checkpoint_is_started_again_and_succeeds(vm_trial, refused):
    a_failed_build_run_is_started_again(vm_trial, refused)


def test_a_suspended_build_run_is_started_again_from_its_checkpoint_and_succeeds(vm_trial):
    """The loop monitor suspends it (T07) on its checkpoint; the adapter resumes no session, so after the owner's answer it restarts."""
    t, p, agent, merges = vm_trial
    impl, run = first_run(t, p, agent, [("write", "app/approve.py", "half done\n")] + [("shell", "echo same")] * 5 + [("text", "done")])
    assert wait_for(lambda: p.state("task", impl) == "SUSPENDED", timeout=150), _debug(p, agent, run, impl)
    seq = p.proj("execution_run", run).data["checkpoint_seq"]
    p.cp.dispatcher.drain()
    p.grant(p.proj("task", impl).data["pending_escalation_approval"], OWNER)
    again = next_run(p, impl, run)
    d = p.proj("execution_run", again).data
    assert (d["mode"], d["restart_of"], d["checkpoint_seq"]) == ("RESTART", run, seq) and seq >= 1
    assert p.state("execution_run", run) == "SUPERSEDED"
    p.cp.dispatcher.drain()
    assert wait_for(lambda: not t.adapter.alive(run), timeout=60)
    succeeds(t, p, agent, merges, impl, again)
