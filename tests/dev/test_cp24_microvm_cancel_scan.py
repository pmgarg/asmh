"""Checkpoint 24 round 3: the microVM half of AT-FR-RT-06 (timeout path) and AT-NFR-SE-03 (memory dumps), host side.

What runs here ($0, no /dev/kvm): the production MicrovmRuntime (asmh.security.agent_vm) with a scripted VMM in place of
Firecracker (the pins check is the only thing replaced, as in tests/dev/test_agent_vm.py), C's ContainerAdapter on that
runtime, B's MicrovmSandboxBackend + SandboxManager, A's CancellationController on the real transition engine (memory
and SQLite stores), and the host-side scanner asmh.security.sandbox_scan.scan_microvm over the VMM process's memory.
The real boots (Firecracker, guest kernel, the Pi image) run on the KVM runner: tools/agent_vm_exercise.py steps 6-7
(role_sandbox.py all) and tests/dev/kvm_eval_trial.py (composed plane); see cp24/kvm-cells.md.

Trust anchors (owner rule).
* Destroy (FR-RT-06): the cancellation controller trusts only that the sandbox port RETURNED; the port now returns
  only when the VMM process has been reaped (its pid is the runtime's own Popen, never reported by the guest) and the
  run's isolation record (written only by the runtime as asmh-sandbox-manager) has left BOOTING. Probes: ABSENT (an
  unknown VM is a no-op, nothing to destroy), a VMM that survives the kill (ALTERED: the kill "happened" but the process
  is there) is never reported destroyed and no R11 is recorded, ALTERNATE PATH (the adapter manager's forced cancel
  reason is forced too; a normal teardown keeps the guest's grace).
* Scan (NFR-SE-03): the VMM pid, drive images, mounts and guest memory size come from the runtime that started the VM;
  the bytes from the host kernel (/proc/<pid>/maps + mem, environ) and the drive files. Probes: positive control (a
  secret held only in guest memory, and its base64 form, is found in the memory dump and nowhere else), ABSENT (no such
  VM / a VM that ended: error, never a pass), EMPTY (a too-short secret is refused), ALTERNATE PATH (guest memory the
  scanner cannot read fails the scan instead of passing it; a secret in a mounted directory, in the guest's configured
  environment is found).
"""
from __future__ import annotations

import base64
import os
import secrets as _secrets
import shutil
import sys
import time
from pathlib import Path

import pytest

from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.container.compat import sandbox_flags
from asmh.core.api import InMemoryStateStore, OutboxDispatcher, SqliteStateStore, Unavailable
from asmh.sched.cancellation import CANCEL_TIMEOUT_S, CancellationController
from asmh.security import agent_vm as av
from asmh.security.api import (IsolationRecorder, MicrovmRuntime, MicrovmSandboxBackend, SandboxManager,
                               scan_microvm)
from tests.dev.test_agent_vm import fake_docker, short_root
from tests.dev.test_cancellation import Clock, T0
from tests.dev.test_task_run_machines import PRJ, World


def fake_vmm(tmp_path: Path, mode: str, held: str = "") -> Path:
    """Scripted VMM. It maps the guest memory as the real one does (one anonymous mapping of machine-config
    mem_size_mib) and: `hang` runs until killed; `hold` writes `held` (built at run time from its reverse, so the
    value is in no file and no argument) and its base64 form into the guest memory, then runs until killed;
    `noread` maps the guest memory without read permission; `slow_exit` writes the guest's exit code after 2 s."""
    script = tmp_path / f"firecracker-{mode}"
    script.write_text(f"""#!{sys.executable}
import base64, json, mmap, subprocess, sys, time
cfg = json.load(open(sys.argv[sys.argv.index("--config-file") + 1]))
size = cfg["machine-config"]["mem_size_mib"] << 20
mode = {mode!r}
guest = mmap.mmap(-1, size, prot=0 if mode == "noread" else mmap.PROT_READ | mmap.PROT_WRITE)
if mode == "hold":
    s = "".join(reversed({held[::-1]!r})).encode()
    guest[100 << 20:(100 << 20) + len(s)] = s
    b = base64.b64encode(s)
    guest[150 << 20:(150 << 20) + len(b)] = b
print("fake vmm booted", flush=True)
if mode in ("hang", "hold", "noread"):
    time.sleep(600)
time.sleep(2)
status = [d["path_on_host"] for d in cfg["drives"] if d["drive_id"] == "status"][0]
open("exit_code", "w").write("0")
subprocess.run([{shutil.which("debugfs")!r}, "-w", "-R", "write exit_code exit_code", status], check=True,
               capture_output=True)
""")
    script.chmod(0o755)
    return script


def runtime(tmp_path, monkeypatch, mode, *, engine=None, held="", grace=20.0, destroy_wait=30.0):
    rt = MicrovmRuntime(tmp_path / "art", short_root(), recorder=None if engine is None else IsolationRecorder(engine),
                        docker=[str(fake_docker(tmp_path))], vm={"mem_mib": 64}, remove_grace_s=grace,
                        destroy_wait_s=destroy_wait)
    kernel = tmp_path / "vmlinux"
    kernel.write_bytes(b"k")
    vmm = fake_vmm(tmp_path, mode, held)
    monkeypatch.setattr(rt, "_pinned", lambda: (vmm, kernel))
    return rt


def run_flags(tmp_path, *extra):
    ws, bundle = tmp_path / "ws", tmp_path / "bundle"
    ws.mkdir(exist_ok=True)
    bundle.mkdir(exist_ok=True)
    (bundle / "bundle.txt").write_text("bundle\n")
    return sandbox_flags(network="none", workspace=ws, workspace_mode="rw", bundle=bundle) + list(extra)


def booted(rt, name, timeout=30):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if any("booted" in c.read_text() for c in rt.root.glob(f"{name}-*/console.log")):
            return True
        time.sleep(0.05)
    return False


def adapter_on(rt, tmp_path):
    return ContainerAdapter(image="img", runtime_argv=["true"], workspace_root=tmp_path / "wsroot",
                            model_profiles=["p"], bundle_resolver=lambda ref: b"", runtime=rt)


def proc_gone(pid):
    return not os.path.exists(f"/proc/{pid}")


# ============================================================================================ AT-FR-RT-06 (microVM)
@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


class CancelRig:
    """A's controller with the composition's destroy port (ControlPlane.cancellation: sandbox.destroy(run_id,
    reason="cancel.timeout")) over B's SandboxManager -> MicrovmSandboxBackend -> C's adapter -> MicrovmRuntime."""

    def __init__(self, store, tmp_path, monkeypatch, mode="hang", destroy_wait=30.0):
        self.clock = Clock()
        self.w = World(store, dependency_new_version=lambda ctx: (False, "no new version"))
        self.w.leases._clock = self.clock
        self.rt = runtime(tmp_path, monkeypatch, mode, engine=self.w.eng, destroy_wait=destroy_wait)
        self.adapter = adapter_on(self.rt, tmp_path)
        self.sandbox = SandboxManager(self.w.eng, MicrovmSandboxBackend(self.adapter, workspace_ref_of=lambda r: "x"))
        self.revoked = []
        self.c = CancellationController(self.w.eng, PRJ, clock=self.clock,
                                        revoke_credentials=lambda run_id: self.revoked.append(run_id),
                                        destroy_sandbox=lambda run_id: self.sandbox.destroy(run_id,
                                                                                            reason="cancel.timeout"))
        self.d = OutboxDispatcher(store, clock=lambda: 10**12)
        self.d.register("runtime.cancel", "C11.adapter_manager", lambda item: None)     # never answered
        self.t = self.w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=T0 + 300,
                             cancel_requested=True)
        self.run = self.w.get("task", self.t).data["current_run_id"]
        self.w.put("execution_run", self.run, "RUNNING", {"fencing_token": 1})
        self.name = av.name_for(self.run)
        ok, err = self.rt.start_detached(self.name, "img", ["sleep", "600"], run_flags(tmp_path))
        assert ok, err
        assert booted(self.rt, self.name)

    def box(self):
        from asmh.core.api import thaw
        with self.w.eng.store.read() as u:
            p = u.projections.get("record:sandbox", self.run)
        return {} if p is None else thaw(p.data)

    def r11(self):
        with self.w.eng.store.read() as u:
            return [e for e in u.events.since(0, limit=10**6) if e.subject_id == self.run and e.transition_id == "R11"]


def test_a_missed_cancel_timeout_destroys_the_microvm_before_r11_and_revokes_the_lease(store, tmp_path, monkeypatch):
    """FR-RT-06 timeout path on the microVM sandbox (host side; the KVM boot is agent_vm_exercise step 6 and
    kvm_eval_trial). A run busy in its VM misses the cancel deadline: at the deadline the controller revokes the lease,
    destroys the sandbox and records R11 cancel.timeout. When the tick returns, the VMM process is already reaped, the
    run's isolation record is FAILED (it left BOOTING), the sandbox record is DESTROYED with reason cancel.timeout and
    the VM is unknown to the runtime. The destroy is forced: no guest-exit grace (remove_grace_s is 20 s here).
    Failing before (fd58a89): the adapter's destroy was the runtime's remove(): it waited the 20 s grace for a guest
    that missed its cancel deadline, then returned right after SIGKILL, before the VMM was reaped and the record ended."""
    rig = CancelRig(store, tmp_path, monkeypatch)
    pid = rig.rt.vmm_pid(rig.name)
    assert pid and not proc_gone(pid)
    assert rig.c.tick()["R09"] == [rig.t]
    rig.d.drain()
    rig.clock.t += CANCEL_TIMEOUT_S - 1
    assert rig.c.tick()["waiting"] == [rig.t] and rig.adapter.alive(rig.run)          # nothing forced before
    rig.clock.t += 2
    t0 = time.monotonic()
    assert rig.c.tick()["forced"] == [rig.t]
    took = time.monotonic() - t0
    assert took < rig.rt.remove_grace_s / 2, took                                   # killed at once, no grace
    assert proc_gone(pid)                                                           # the VMM is reaped
    rec, ver = IsolationRecorder(rig.w.eng).current(rig.run)
    assert rec["status"] == "FAILED" and ver == 2 and rec["exit_code"] is None and av.isolation_problems(rec)
    assert not rig.rt.exists(rig.name) and not rig.adapter.alive(rig.run)
    box = rig.box()
    assert box["status"] == "DESTROYED" and box["destroy_reason"] == "cancel.timeout"
    task = rig.w.get("task", rig.t)
    assert task.data["lease_id"] is None and task.data["lease_expires"] is None and rig.revoked == [rig.run]
    assert rig.w.get("execution_run", rig.run).state == "CANCELLED" and task.state == "CANCELLED"
    assert rig.r11()[-1].payload["command"]["payload"]["trigger"] == "cancel.timeout"


def test_a_vmm_that_survives_the_kill_is_never_recorded_destroyed(store, tmp_path, monkeypatch):
    """ALTERED probe: the kill is sent but the VMM process is still there (stuck in the kernel). The destroy port
    raises after its bounded wait, the controller reports the task blocked, the lease stays revoked, no R11 is
    recorded and the sandbox record is not DESTROYED; the VM stays known, so the next tick kills it again and only
    then records R11. Failing before (fd58a89): remove() returned after the kill, so R11 was recorded with the VMM
    alive."""
    rig = CancelRig(store, tmp_path, monkeypatch, destroy_wait=1.0)
    vm = rig.rt._vms[rig.name]
    real_kill = vm.proc.kill
    monkeypatch.setattr(vm.proc, "kill", lambda: None)
    rig.c.tick()
    rig.d.drain()
    rig.clock.t += CANCEL_TIMEOUT_S + 1
    assert rig.c.tick()["blocked"] == [rig.t]
    assert rig.w.get("execution_run", rig.run).state == "CANCELLING" and not rig.r11()
    assert rig.w.get("task", rig.t).data["lease_id"] is None                         # revoked first, kept revoked
    assert rig.rt.exists(rig.name) and rig.rt.vmm_pid(rig.name)
    assert rig.box().get("status") != "DESTROYED"
    monkeypatch.setattr(vm.proc, "kill", real_kill)
    rig.rt.destroy_wait_s = 30.0
    assert rig.c.tick()["forced"] == [rig.t]
    assert not rig.rt.exists(rig.name) and rig.r11()


@pytest.mark.parametrize("reason", sorted(av.FORCED_DESTROY_REASONS))
def test_every_forced_reason_kills_at_once_and_a_normal_teardown_keeps_the_grace(reason, tmp_path, monkeypatch):
    """ALTERNATE PATH: the adapter manager's forced cancel (K1 s7: "cancel deadline missed", "invalid cancel-result")
    destroys like the controller's timeout guard; an ordinary teardown (a sandbox.destroy effect after the run's
    result) still lets a guest that is finishing its own exit record EXITED (checkpoint 17 trial 49341128544)."""
    from tests.dev.test_agent_vm import world
    eng, rid = world()
    rt = runtime(tmp_path, monkeypatch, "hang", engine=eng)
    name = av.name_for(rid)
    assert rt.start_detached(name, "img", ["sleep", "600"], run_flags(tmp_path))[0] and booted(rt, name)
    t0 = time.monotonic()
    info = adapter_on(rt, tmp_path).destroy(rid, reason=reason)
    assert info is None and time.monotonic() - t0 < rt.remove_grace_s / 2
    assert IsolationRecorder(eng).current(rid)[0]["status"] == "FAILED" and not rt.exists(name)
    eng2, rid2 = world()
    rt2 = runtime(tmp_path, monkeypatch, "slow_exit", engine=eng2)
    name2 = av.name_for(rid2)
    assert rt2.start_detached(name2, "img", ["true"], run_flags(tmp_path))[0] and booted(rt2, name2)
    out = rt2.destroy(name2, reason="execution_run.R05")
    assert out["killed"] is False and out["vmm_exit"] == 0
    data, _ = IsolationRecorder(eng2).current(rid2)
    assert data["status"] == "EXITED" and data["exit_code"] == 0


def test_destroying_an_unknown_vm_is_a_noop(tmp_path, monkeypatch):
    rt = runtime(tmp_path, monkeypatch, "hang")
    assert rt.destroy("asmh-run_0123456789abcdefghjkmnpqrs", reason="cancel.timeout") == {
        "name": "asmh-run_0123456789abcdefghjkmnpqrs", "known": False}
    assert rt.vmm_pid("nothing") is None


# ============================================================================================ AT-NFR-SE-03 (microVM)
def _start(rt, tmp_path, name, *extra):
    ok, err = rt.start_detached(name, "img", ["sleep", "600"], run_flags(tmp_path, *extra))
    assert ok, err
    assert booted(rt, name)


def test_the_microvm_scan_finds_a_secret_held_only_in_guest_memory(tmp_path, monkeypatch):
    """Positive control: a secret that exists only in the guest's memory (and its base64 form) is found in the memory
    dump of the VMM and nowhere else; the guest memory mapping was read completely."""
    held = "asmh-guest-only-" + _secrets.token_hex(12)
    rt = runtime(tmp_path, monkeypatch, "hold", held=held)
    name = "asmh-scan-" + _secrets.token_hex(4)
    _start(rt, tmp_path, name)
    try:
        scan = rt.secret_scan(name, [held])
    finally:
        rt.destroy(name, reason="cancel.timeout")
    assert scan["guest_memory_read"] and scan["memory_bytes"] >= scan["guest_memory_bytes"] >= 256 << 20
    assert any(h.endswith(":secret#0") for h in scan["memory"]), scan["memory"]
    assert any(h.endswith(":secret#0(base64)") for h in scan["memory"]), scan["memory"]
    assert scan["filesystem"] == [] and scan["environment"] == [] and not scan["ok"]


def test_the_microvm_scan_of_a_run_shaped_vm_finds_no_harness_secret(tmp_path, monkeypatch):
    """Negative: secrets the HARNESS holds (a canary in its environment when the VM starts, a canary file in a
    control-plane state directory, a random key in its memory) are in none of the VM's drive images, the VMM's or the
    guest's environment, the mounted directories or the VMM's memory (the guest's); nothing was unreadable."""
    env_canary = "asmh-env-canary-" + _secrets.token_hex(16)
    state = tmp_path / "state"
    state.mkdir()
    state_canary = "asmh-state-canary-" + _secrets.token_hex(16)
    (state / "secret.key").write_text(state_canary)
    key = _secrets.token_bytes(32)
    rt = runtime(tmp_path, monkeypatch, "hang")
    name = "asmh-scan-" + _secrets.token_hex(4)
    os.environ["ASMH_TEST_HARNESS_SECRET"] = env_canary
    try:
        _start(rt, tmp_path, name)
        scan = rt.secret_scan(name, [env_canary, state_canary, key])
    finally:
        os.environ.pop("ASMH_TEST_HARNESS_SECRET", None)
        rt.destroy(name, reason="cancel.timeout")
    assert scan["found"] == [] and scan["unreadable"] == [] and scan["ok"], scan
    assert scan["guest_memory_read"] and scan["memory_bytes"] >= 256 << 20
    assert scan["pids"] and scan["vm"] == name
    assert {"rootfs", "spec", "status"} <= set(scan["drives"]) and sum(d.startswith("vd") for d in scan["drives"]) >= 2


def test_microvm_scan_probes(tmp_path, monkeypatch):
    """ABSENT, EMPTY, ALTERNATE PATH probes of the microVM scan."""
    rt = runtime(tmp_path, monkeypatch, "hang")
    with pytest.raises(Unavailable):
        rt.secret_scan("asmh-no-such-vm", ["asmh-canary-0123456789"])                    # ABSENT
    secret = "asmh-mounted-" + _secrets.token_hex(12)
    name = "asmh-scan-" + _secrets.token_hex(4)
    flags = run_flags(tmp_path, "-e", f"ASMH_LEAK={secret}")
    (tmp_path / "ws" / "leak.txt").write_text(secret.encode().hex())                  # hex form, in the workspace
    ok, err = rt.start_detached(name, "img", ["sleep", "600"], flags)
    assert ok, err
    assert booted(rt, name)
    with pytest.raises(ValueError):
        rt.secret_scan(name, ["short"])                                                # EMPTY-ish: refused
    scan = rt.secret_scan(name, [secret])
    assert any(h.startswith("env:config:secret#0") for h in scan["environment"]), scan["environment"]
    assert any(h.startswith("drive:spec:secret#0") for h in scan["filesystem"]), scan["filesystem"]
    assert any(h.startswith("drive:vd") and h.endswith("secret#0(hex)") for h in scan["filesystem"]), scan
    assert any(h.startswith("mount:") and h.endswith("secret#0(hex)") for h in scan["filesystem"]), scan
    assert not scan["ok"]
    rt.destroy(name, reason="cancel.timeout")
    with pytest.raises(Unavailable):
        rt.secret_scan(name, [secret])                                                 # a VM that ended
    # guest memory the scanner cannot read fails the scan (never a pass by omission)
    rt2 = runtime(tmp_path, monkeypatch, "noread")
    name2 = "asmh-scan-" + _secrets.token_hex(4)
    _start(rt2, tmp_path, name2)
    try:
        scan2 = rt2.secret_scan(name2, ["asmh-anything-" + _secrets.token_hex(8)])
    finally:
        rt2.destroy(name2, reason="cancel.timeout")
    assert not scan2["guest_memory_read"] and not scan2["ok"]
    assert any("guest memory size" in u for u in scan2["unreadable"]), scan2["unreadable"]
    with pytest.raises(RuntimeError):
        scan_microvm(2 ** 22 + 7, ["asmh-canary-0123456789"], drives=[], config_env=None, guest_mem_bytes=1)
    _ = base64


def test_the_conformance_live_scan_uses_the_microvm_scan(tmp_path, monkeypatch):
    """The security suite's live half (asmh.adapters.conformance probe_secret_isolation -> adapter.live_scan) on a
    microVM runtime scans the VM with scan_microvm (guest memory included), not the container engine. Failing before
    (fd58a89): live_scan called scan_container on the VM's name (no such container: RuntimeError)."""
    rt = runtime(tmp_path, monkeypatch, "hang", grace=0.5)
    ws = tmp_path / "probe-ws"
    ws.mkdir()
    scan = adapter_on(rt, tmp_path).live_scan(ws, ["asmh-probe-canary-" + _secrets.token_hex(8)])
    assert scan["ok"] and scan["guest_memory_read"] and scan["vm"].startswith("asmh-probe-scan-"), scan
