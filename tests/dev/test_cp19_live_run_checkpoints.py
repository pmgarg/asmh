"""CP19-07 (S1.3.1, FR-CP-04, LLD C02.4): "The control plane shall create a checkpoint at every task state change
and at configurable intervals during RUNNING". Before this, a RUN checkpoint was written only just before a
suspension (consultation, budget, loop monitor), so a run that crashed mid-way restarted from its start. Now the
composed plane checkpoints every live run of a RUNNING task: once the task is RUNNING, again whenever the task
changes, and every `checkpoint_every_s` of plane time; the trial and production conductors call it each round as
bookkeeping (never progress)."""
from __future__ import annotations

import subprocess
from datetime import timedelta

import pytest

from tests.dev.test_integration_flow import Platform, run_task, store, to_implementation  # noqa: F401

CTX = "sha256:" + "c" * 64


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "ws"
    r.mkdir()
    for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@example.invalid"], ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(r), *a], check=True)
    (r / "app.py").write_text("print(1)\n")
    subprocess.run(["git", "-C", str(r), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(r), "commit", "-qm", "base"], check=True)
    return r


def _running(store, repo):  # noqa: F811
    p = Platform(store)
    rid, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    # the plane's run-checkpoint port (C's run_checkpointer writes the same record from the run's start bundle and
    # host work tree; here the work tree is the fixture's repository)
    p.cp.run_checkpoint = lambda run_id: p.cp.checkpoints.write(run_id=run_id, context_bundle_digest=CTX,
                                                                 workspace=repo)
    return p, impl, p.proj("task", impl).data["current_run_id"]


def test_a_running_run_is_checkpointed_on_entry_on_change_and_at_the_interval(store, repo):  # noqa: F811
    p, impl, run = _running(store, repo)
    assert [(a["action"], a["why"], a["seq"]) for a in p.cp.checkpoint_live_runs(p.prj)] == [("CHECKPOINT", "first", 1)]
    assert p.cp.checkpoint_live_runs(p.prj) == []                       # nothing changed, interval not reached
    assert p.proj("execution_run", run).data["checkpoint_seq"] == 1     # a restart would start from it (A01)
    p.cp.checkpoint_every_s = 60.0                                      # configurable; within the lease
    p.clock.at += timedelta(seconds=60)
    (repo / "app.py").write_text("print(2)\n")
    assert [(a["why"], a["seq"]) for a in p.cp.checkpoint_live_runs(p.prj)] == [("interval", 2)]
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, {"note": "changed"}, expected_version=t.version, project_id=p.prj,
                      actor={"id": "asmh-scheduler", "kind": "service"}, note="test: the task changes")
    assert [(a["why"], a["seq"]) for a in p.cp.checkpoint_live_runs(p.prj)] == [("task_changed", 3)]


def test_a_refused_checkpoint_is_reported_and_nothing_is_written(store, repo):  # noqa: F811
    p, impl, run = _running(store, repo)
    p.clock.at += timedelta(hours=2)                                     # the lease ran out (FR-CP-15)
    (out,) = p.cp.checkpoint_live_runs(p.prj)
    assert out["action"] == "CHECKPOINT_REFUSED" and "LEASE_EXPIRED" in out["reason"]
    assert not [c for c in p.listing("record:checkpoint") if c.data.get("key") == run]


def test_without_a_checkpoint_port_nothing_is_checkpointed(store, repo):  # noqa: F811
    p = Platform(store)
    rid, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    assert p.cp.run_checkpoint is None and p.cp.checkpoint_live_runs(p.prj) == []
