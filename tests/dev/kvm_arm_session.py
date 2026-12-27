"""S2.7.6 (FR-EV-19): one comparison-arm session in its own Firecracker microVM, $0 with the scripted model, on the owner's KVM runner
only (named kvm_*.py: never collected by the suite). The container leg with the same steps is test_arm_session_isolation.py.

  ASMH_BENCH_ARTEFACTS=<dir with firecracker and the kernel> \\
  python -m pytest -q -s -p no:cacheprovider --basetemp=/tmp/ka tests/dev/kvm_arm_session.py

Trusted: the recorder's record of the microVM (written by the sandbox manager's identity, never by the session). A host without
/dev/kvm fails, it never skips."""
from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from asmh.evals.arm_isolation import MicrovmSessionIsolation
from asmh.evals.arm_mechanisms import StandaloneAgent
from asmh.evals.arm_runner import MICROVM_SESSION_GAP
from asmh.security.api import IsolationRecorder, MicrovmRuntime
from tests.dev.cp21_arms_world import GOOD, World, from_steps, tool, write
from tests.dev.test_arm_session_isolation import IMAGE, PKILL, outputs


def test_a_session_runs_wholly_inside_its_own_microvm_and_is_graded(policy_trust, policy_keys, tmp_path):
    assert os.access("/dev/kvm", os.R_OK | os.W_OK), "this test needs KVM"
    probe = ("import os,socket\ns=socket.socket(); s.settimeout(3)\n"
             "try:\n    s.connect(('1.1.1.1', 443)); print('EGRESS')\nexcept OSError as e:\n    print('no route', e.errno)\n"
             f"print('host', os.path.exists({str(tmp_path)!r}), os.path.exists('/var/run/docker.sock'))\n")
    vms = tempfile.mkdtemp(prefix="asmh-vms-")                      # short: a socket path has at most 107 bytes
    rt = MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), vms)
    w = World(tmp_path, policy_trust, policy_keys, from_steps([
        write("probe.py", probe), tool("shell", argv=["python3", "probe.py"]), write("calc.py", GOOD), tool("run_tests"), {"text": "done"}]),
        isolation=MicrovmSessionIsolation(rt, IMAGE, tmp_path / "iso"))
    try:
        rt.recorder = IsolationRecorder(w.eng)
        w.task = replace(w.task, visible_tests=("python3", "tests/test_visible.py"))
        r = w.run("A", StandaloneAgent())
        assert r["status"] == "FINISHED" and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r
        out = outputs(w)
        assert "no route" in out[1] and "EGRESS" not in out[1] and "host False False" in out[1] and "visible ok" in out[3], out
        rid = r["sessions"][0]["run_id"]
        assert w.history(rid)["isolation"]["class"] == "MICROVM" and MICROVM_SESSION_GAP not in r["qualification_problems"], r
        assert rt.recorder.current(rid)[0]["status"] == "EXITED"
        assert w.controls.identities.record(rid)["status"] == "CLOSED"
    finally:
        w.close()
        shutil.rmtree(vms, ignore_errors=True)


@pytest.mark.parametrize("command", [PKILL % "TERM", "kill -9 -1", "kill -STOP $PPID; sleep 1"])
def test_a_command_that_ends_the_tool_program_ends_the_microvm_in_order_and_its_product_is_graded(policy_trust, policy_keys, tmp_path, command):
    """P0D-01, in the real microVM: the guest's first process is root's and survives, writes the exit code and unmounts the workspace."""
    assert os.access("/dev/kvm", os.R_OK | os.W_OK), "this test needs KVM"
    vms = tempfile.mkdtemp(prefix="asmh-vms-")
    rt = MicrovmRuntime(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), vms)
    w = World(tmp_path, policy_trust, policy_keys, from_steps([
        write("calc.py", GOOD), tool("shell", command=command), {"text": "never asked"}]), isolation=MicrovmSessionIsolation(rt, IMAGE, tmp_path / "iso"))
    try:
        rt.recorder = IsolationRecorder(w.eng)
        w.task = replace(w.task, visible_tests=("python3", "tests/test_visible.py"))
        r = w.run("A", StandaloneAgent())
        s = r["sessions"][0]
        assert s["outcome"] == "ENDED_BY_ITS_OWN_COMMAND" and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r
        assert rt.recorder.current(s["run_id"])[0]["status"] == "EXITED" and len(w.provider.bodies) == 2
    finally:
        w.close()
        shutil.rmtree(vms, ignore_errors=True)
