"""KVM trial 52210891591 (Dec 28 2026): the plane was stopped while a DISCOVERY run was busy in its microVM. The stop kills the VM, as
FR-RT-06 asks, its isolation record ended FAILED, and the whole trial then read "isolation not shown": no trial that was ever
stopped, or that missed one cancel deadline, could be shown to be isolated. Whether a run ended in order and whether it was
isolated are two questions. The runtime now records that it killed the VM itself and what the check of everything read-only found
after it. Only that answers for a missing guest exit: a VM that crashed, was killed by anyone else, was altered, never ended its
boot (DEC28-20: the guest itself says on its status drive that it has started, for this very run) or whose harvest failed is still not shown to have been isolated, and no killed run's result counts."""
from __future__ import annotations

import json
import os
import signal
import time

import pytest

from asmh.evals import results
from asmh.security import agent_vm as av
from asmh.security.api import IsolationRecorder, execution_isolation_problems, isolation_problems, killed_by_the_plane
from tests.dev import test_observed_controls as OC
from tests.dev.test_agent_vm import exited, lifecycle_runtime, wait_done, wait_record

world = OC.world
KILLED = {"status": "FAILED", "destroyed": av.TRIAL_STOPPED, "read_only_unchanged": True, "guest_ready": True,
          "firecracker_exit": -signal.SIGKILL, "exit_code": None}


def of_trial(data):
    return results._agent_run_isolation({"data": data, "by_manager": True})


def started(tmp_path, monkeypatch, mode="hang"):
    eng, rid, rt, root, flags = lifecycle_runtime(tmp_path, monkeypatch, mode)
    name = av.name_for(rid)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    t0 = time.monotonic()
    while not any("booted" in c.read_text() for c in root.glob(f"{name}-*/console.log")) and time.monotonic() - t0 < 30:
        time.sleep(0.05)
    return IsolationRecorder(eng), rid, rt, name


@pytest.mark.parametrize("end, why", [(lambda rt, n: rt.destroy(n, reason=av.TRIAL_STOPPED), av.TRIAL_STOPPED),
                                      (lambda rt, n: rt.destroy(n, reason="cancel.timeout"), "cancel.timeout"),
                                      (lambda rt, n: rt.destroy(n, reason="execution_run.R05"), "execution_run.R05"),
                                      (lambda rt, n: rt.stop(n, 0), "stopped"), (lambda rt, n: rt.remove(n), "removed")])
def test_a_vm_the_plane_killed_is_failed_and_still_shown_isolated(tmp_path, monkeypatch, end, why):
    rec, rid, rt, name = started(tmp_path, monkeypatch)
    end(rt, name)
    data, ver = wait_record(rec, rid, "FAILED")
    assert ver == 2 and data["status"] == "FAILED" and data["exit_code"] is None and data["destroyed"] == why
    assert isolation_problems(data) == ["status FAILED is not EXITED"]           # it did not end in order, as before
    assert execution_isolation_problems(data) == [] and of_trial(data) == "MICROVM"


def test_a_vm_killed_by_anyone_else_is_not_shown_isolated(tmp_path, monkeypatch):
    rec, rid, rt, name = started(tmp_path, monkeypatch)
    os.kill(rt.vmm_pid(name), signal.SIGKILL)                                    # same signal, not the plane's
    wait_done(rt, name)
    data, _ = wait_record(rec, rid, "FAILED")
    rt.destroy(name, reason=av.TRIAL_STOPPED)                                    # the plane's destroy comes too late to explain it
    assert "destroyed" not in data and rec.current(rid)[0] == data
    assert execution_isolation_problems(data) and of_trial(data) == "UNAUTHENTICATED:isolation record status FAILED"


@pytest.mark.parametrize("mode", ["boots", "other"])
def test_a_vm_killed_before_its_guest_had_started_is_not_shown_isolated(tmp_path, monkeypatch, mode):
    """DEC28-20: the kill explains the missing exit only of a guest that ran. `other`: what is said there belongs to another run."""
    rec, rid, rt, name = started(tmp_path, monkeypatch, mode)
    rt.destroy(name, reason=av.TRIAL_STOPPED)
    data, _ = rec.current(rid)
    assert data["status"] == "FAILED" and data["read_only_unchanged"] is True and data["guest_ready"] is False
    assert not killed_by_the_plane(data) and execution_isolation_problems(data) == ["status FAILED is not EXITED"]
    assert of_trial(data) == "UNAUTHENTICATED:isolation record status FAILED"


def test_a_record_that_says_nothing_of_the_guest_is_not_shown_isolated():
    old = {k: v for k, v in {**exited(), **KILLED}.items() if k != "guest_ready"}        # from before DEC28-20
    assert not killed_by_the_plane(old) and execution_isolation_problems(old)


def test_a_killed_run_is_never_a_result(tmp_path, monkeypatch):
    rec, rid, rt, name = started(tmp_path, monkeypatch)
    vm = rt._vms[name]
    rt.destroy(name, reason=av.TRIAL_STOPPED)
    assert vm.state == "failed" and vm.exit_code is None and "never a result" in vm.error and rec.current(rid)[0]["exit_code"] is None


def test_the_guest_says_that_it_started_where_the_runs_user_cannot(tmp_path, monkeypatch):
    """The real guest init: written, given to root and on disk before the run's command starts."""
    import hashlib

    from asmh.security.guest import agent_init
    synced, owned = [], []
    monkeypatch.setattr(agent_init.os, "sync", lambda: synced.append((tmp_path / "ready").read_text()))
    monkeypatch.setattr(agent_init.os, "chown", lambda *a: owned.append(a))
    agent_init.say_ready(b"spec", str(tmp_path))
    assert synced == [hashlib.sha256(b"spec").hexdigest()] and owned == [(str(tmp_path), 0, 0)]       # on disk before it returns
    assert tmp_path.stat().st_mode & 0o777 == 0o700
    source = av.INIT_SRC.read_text(encoding="utf-8")
    assert source.index("    say_ready(raw)") < source.index("proc = subprocess.Popen(spec[")


def test_a_killed_vm_whose_rootfs_changed_is_tampered(tmp_path, monkeypatch):
    rec, rid, rt, name = started(tmp_path, monkeypatch)
    with open(rt._vms[name].rootfs, "ab") as f:
        f.write(b"changed while it ran")
    rt.destroy(name, reason=av.TRIAL_STOPPED)
    data, _ = rec.current(rid)
    assert data["status"] == "TAMPERED" and data["read_only_unchanged"] is False
    assert execution_isolation_problems(data) and of_trial(data).startswith("UNAUTHENTICATED")


def test_a_killed_vm_whose_check_failed_is_not_shown_isolated(tmp_path, monkeypatch):
    rec, rid, rt, name = started(tmp_path, monkeypatch)

    def broken(*a):
        raise OSError("the status drive cannot be read")
    monkeypatch.setattr(av, "_debugfs_cat", broken)
    rt.destroy(name, reason=av.TRIAL_STOPPED)
    data, _ = rec.current(rid)
    assert data["status"] == "FAILED" and data["read_only_unchanged"] is False and execution_isolation_problems(data)


@pytest.mark.parametrize("change", [{"status": "BOOTING"}, {"status": "TAMPERED"}, {"destroyed": None}, {"read_only_unchanged": False},
                                    {"read_only_unchanged": "yes"}, {"guest_ready": False}, {"guest_ready": None}, {"guest_ready": "yes"},
                                    {"firecracker_exit": 0}, {"firecracker_exit": None}, {"exit_code": 0},
                                    {"isolation_class": "CONTAINER_NOT_MICROVM"}, {"kernel": {"sha256": "sha256:" + "0" * 64}},
                                    {"rootfs": {"sha256": "sha256:" + "9" * 64}}])
def test_the_kill_explains_only_the_missing_exit(change):
    good = json.loads(json.dumps({**exited(), **KILLED}))
    assert killed_by_the_plane(good) and execution_isolation_problems(good) == []
    assert execution_isolation_problems({**good, **change})


def test_a_killed_vm_with_a_network_device_is_not_isolated():
    r = {**exited(), **KILLED}
    r["vm"] = {**r["vm"], "network": "tap0"}
    r["identity_digest"] = av.identity_digest(r)
    assert execution_isolation_problems(r) == ["agent VM had a network device"]


def test_a_stopped_run_does_not_take_the_controls_of_a_trial_away(world):
    """The signed record of a qualified trial reads the same rule: its sandbox control was in force in the run the stop cut off."""
    eng, pol, _ = world
    rid = OC.a_run(eng)
    OC.decide(pol, rid)
    rec = IsolationRecorder(eng)
    cut = {**OC.exited(("/srv/runs/r1/ws",)), **KILLED}
    rec.write(rid, cut)
    assert {"sandbox", "secret_isolation"} <= set(OC.obs(eng, [rid])["controls"])
    rec.write(rid, {**cut, "destroyed": None})
    assert "sandbox" not in OC.obs(eng, [rid])["controls"]
