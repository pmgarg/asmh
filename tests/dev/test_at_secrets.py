"""Checkpoint 24 round 2: AT-NFR-SE-03 ("secret scanners find no secret material in sandbox filesystems, environment
or memory dumps during the security suite") on the composed control plane with C's real Pi runtime.

The security suite here is (a) the runtime's conformance probes (asmh.adapters.conformance.run_suite: the
secret_isolation probe now scans a LIVE sandbox from the host, memory included) and (b) a real agent run of the composed
loop, scanned from the host while it is busy (asmh.security.sandbox_scan via the adapter's secret_scan).

Trust anchors (owner rule): the planted secrets are held by the HARNESS only (a random signing key in its memory, a
canary in the harness process environment, a canary file in a control-plane state directory); the scanned bytes come
from the host kernel (/proc/<pid>/root, /proc/<pid>/environ, /proc/<pid>/maps + mem) and the container engine, never
from the sandbox. Probes: a positive control (the agent writes and holds a decoy canary: found in the filesystem and
in memory, so the scanner is not blind), ABSENT (a container that does not exist is an error, never a pass), EMPTY (a
secret too short to scan is refused), ALTERED-WITH-ITS-METADATA (the base64 and hex forms of a planted secret are
found too), ALTERNATE PATH (a tmpfs path inside the sandbox, which an engine export misses, is scanned)."""
from __future__ import annotations

import os
import secrets as _secrets
import subprocess

import pytest

from asmh.adapters.conformance import probe_secret_isolation
from asmh.security.api import container_pids, scan_container
from tests.dev.test_at_recovery_cancel import _busy_run  # noqa: F401
from tests.dev.test_pi_composed import pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_scripted_agent import trial  # noqa: F401 (fixture)


def _cmdline(pid: int) -> bytes:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read()
    except OSError:
        return b""


def test_at_nfr_se_03_no_secret_in_a_live_agent_sandbox_filesystem_environment_or_memory(trial, tmp_path):  # noqa: F811
    """Proves AT-NFR-SE-03 on a real agent run of the composed plane: while the run is busy in its container, the
    host-side scanner finds none of the secrets the harness holds (a random signing key in the harness's memory, a canary in the
    harness environment when the run was launched, a canary file in the control-plane state directory) in the
    sandbox's filesystem (as the sandbox sees it, tmpfs and bind mounts included), its configured and live process
    environments, or a memory dump of every process of the sandbox; while the decoy the agent itself wrote and holds is
    found in the filesystem and in memory (positive control)."""
    t, p, agent, _ = trial
    env_canary = "asmh-env-canary-" + _secrets.token_hex(16)
    state_canary = "asmh-state-canary-" + _secrets.token_hex(16)
    decoy = "asmh-decoy-" + _secrets.token_hex(16)
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "secret.key").write_text(state_canary)
    os.environ["ASMH_TEST_HARNESS_SECRET"] = env_canary
    from tests.dev.test_integration_flow import to_implementation
    from tests.dev.test_pi_composed import BUDGET
    try:
        rid, impl = to_implementation(p, budget=BUDGET)
        agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
            ("write", "decoy.txt", decoy + "\n"),
            ("shell", f"D={decoy}; cp decoy.txt /tmp/decoy-in-tmpfs; "
                      "for i in $(seq 60); do echo busy; sleep 5; done"), ("text", "done")]
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        t.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert wait_for(lambda: t.adapter.alive(run), timeout=120)
        # the agent's tool process (the busy shell loop) is live beside the agent process before the scan
        name = t.adapter.rt.name_for(run)
        assert wait_for(lambda: any(b"echo busy" in _cmdline(pid) for pid in container_pids(name)), timeout=120), \
            [_cmdline(pid) for pid in container_pids(name)]
        # a signing key the harness holds in its own memory (the fixture's run-token key RUN_KEYS is a low-entropy
        # test constant, b"k" * 32, that occurs by chance in a system library of the image: not a usable canary)
        key = _secrets.token_bytes(32)
        planted = [env_canary, state_canary, key]
        scan = t.adapter.secret_scan(run, planted + [decoy])
    finally:
        os.environ.pop("ASMH_TEST_HARNESS_SECRET", None)
    n = len(planted)
    leaked = [h for h in scan["found"] if not h.endswith(f"secret#{n}") and f"secret#{n}(" not in h]
    assert leaked == [], leaked
    assert scan["unreadable"] == [], scan["unreadable"][:10]
    # memory of at least the agent process and its live tool process was actually read (exited helpers hold nothing)
    live = set(scan["pids"]) - set(scan["exited"])
    assert scan["memory_bytes"] > 1_000_000 and len(live) >= 2, (scan["memory_bytes"], scan["pids"], scan["exited"])
    # positive control: the agent's own decoy is found where it is (workspace file, the tmpfs copy, process memory)
    assert any(h.startswith("file:/workspace/decoy.txt") for h in scan["filesystem"]), scan["filesystem"]
    assert any(h.startswith("file:/tmp/decoy-in-tmpfs") for h in scan["filesystem"]), scan["filesystem"]
    assert any(h.startswith("memory:") for h in scan["memory"]), scan["memory"]
    t.adapter.destroy(run, reason="test end")


def test_at_nfr_se_03_the_conformance_secret_probe_scans_a_live_sandbox_memory_included(trial, tmp_path):  # noqa: F811
    """Proves AT-NFR-SE-03 (security suite: the runtime conformance probe that PiTrial.qualify runs) on the Pi
    runtime: the secret_isolation probe runs its in-sandbox scan AND a host-side scan of a live sandbox of the runtime
    (filesystem, environment, memory of every process) for the canary the harness holds; it passes only when nothing
    is found, nothing was unreadable and memory was actually read. Failing before (checkpoint 24 round 2): no memory
    dump was scanned anywhere (the probe's detail had no live scan)."""
    t, p, agent, _ = trial
    ws = tmp_path / "ws"
    ws.mkdir()
    ok, detail = probe_secret_isolation(t.adapter, ws)
    assert ok, detail
    assert "live_found=[]" in detail and "unreadable=[]" in detail and "memory_bytes=" in detail, detail
    assert int(detail.rsplit("memory_bytes=", 1)[1].split()[0]) > 0, detail


def test_at_nfr_se_03_scanner_probes(pi_image, tmp_path):  # noqa: F811
    """The scanner's own trust-anchor probes on a real container sandbox: a secret held only in a sandbox process's
    memory (never written to disk or environment) is found in the memory dump; its base64 and hex forms are found;
    a tmpfs file is found; a missing container is an error; a too-short secret is refused."""
    secret = "asmh-mem-only-" + _secrets.token_hex(12)
    import base64
    name = "asmh-scan-probe-" + _secrets.token_hex(4)
    code = ("import time,sys,base64\n"
            f"s=''.join(reversed({secret[::-1]!r}))\n"            # built at run time: not in argv or any file
            "b=base64.b64encode(s.encode()); h=s.encode().hex()\n"
            "open('/tmp/t','w').write(h)\n"
            "time.sleep(120)\n")
    r = subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--network", "none", "--tmpfs", "/tmp",
                        "asmh-pi-runtime:dev", "python3", "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    try:
        assert wait_for(lambda: subprocess.run(["docker", "top", name], capture_output=True).returncode == 0, 30)
        import time
        time.sleep(2)
        scan = scan_container(name, [secret])
        assert any(h.startswith("memory:") and h.endswith("secret#0") for h in scan["memory"]), scan
        assert any("base64" in h for h in scan["memory"]), scan["memory"]
        assert any(h.startswith("file:/tmp/t") and "hex" in h for h in scan["filesystem"]), scan["filesystem"]
        assert not any("secret#0" in h for h in scan["environment"])
        assert not scan["ok"]
        _ = base64
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    with pytest.raises(RuntimeError):
        scan_container(name, [secret])                                  # ABSENT: no container, no pass
    with pytest.raises(ValueError):
        scan_container(name, ["short"])                                 # EMPTY-ish: refused


def test_at_nfr_se_03_an_unprivileged_scan_runs_as_root_through_sudo_or_fails_closed(pi_image, monkeypatch):  # noqa: F811
    """The scan needs root on the sandbox host (container processes belong to root). Run by another user it runs
    itself again as root through `sudo -n` (secrets on stdin, never argv) and finds what root finds; where sudo is not
    allowed it reports the processes and files it could not read and never passes."""
    from asmh.security import sandbox_scan
    secret = "asmh-sudo-scan-" + _secrets.token_hex(12)
    name = "asmh-scan-sudo-" + _secrets.token_hex(4)
    code = f"import time\ns=''.join(reversed({secret[::-1]!r}))\ntime.sleep(120)\n"
    r = subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--network", "none", "asmh-pi-runtime:dev",
                        "python3", "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    try:
        assert wait_for(lambda: subprocess.run(["docker", "top", name], capture_output=True).returncode == 0, 30)
        import time
        time.sleep(2)
        really_root = os.geteuid() == 0
        monkeypatch.setattr(sandbox_scan.os, "geteuid", lambda: 1000)       # this process as an ordinary user
        if sandbox_scan._sudo_allowed():
            seen = []
            real = sandbox_scan.subprocess.run
            monkeypatch.setattr(sandbox_scan.subprocess, "run", lambda cmd, **kw: seen.append((cmd, kw)) or real(cmd, **kw))
            scan = sandbox_scan.scan_container(name, [secret])
            assert scan["privilege"] == "sudo" and not scan["unreadable"], scan
            assert any(h.startswith("memory:") and h.endswith("secret#0") for h in scan["memory"]), scan
            root_cmd = [c for c, _ in seen if "asmh.security.sandbox_scan" in c]
            assert root_cmd and secret not in " ".join(root_cmd[0]) and "-I" in root_cmd[0]   # never on argv
        monkeypatch.setattr(sandbox_scan, "_sudo_allowed", lambda: False)
        scan = sandbox_scan.scan_container(name, [secret])
        assert scan["privilege"] == "unprivileged" and not scan["ok"]
        if not really_root:
            assert scan["unreadable"], scan                                   # not readable: reported, not passed
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
