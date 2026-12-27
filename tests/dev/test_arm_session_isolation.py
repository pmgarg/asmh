"""S2.7.6 (FR-EV-19): the sandbox of a comparison arm's sessions (asmh.evals.arm_isolation), $0, scripted model.

What runs here: the shared controls, B's arm-session identity and policy, the arm mechanism and the session sandbox's whole
protocol, with a hardened container where production has a Firecracker microVM. Both launchers have one interface
(asmh/adapters/container/compat.py, asmh/security/agent_vm.py), so the mechanics (start after the identity is OPEN, every
tool inside, no network, product read only after the end) are proved here and the microVM leg is
tests/dev/kvm_rm_research_slice.py. Trust: QUALIFIED is computed from the runtime object, never declared, so a container
run says so and can neither spend money nor qualify a result; its records are written by the harness's own actor on the
plane's engine, never by the session."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.adapters.container import compat
from asmh.evals import arm_isolation
from asmh.evals.arm_guest import IsolationRefused
from asmh.evals.arm_isolation import MicrovmSessionIsolation
from asmh.evals.arm_mechanisms import SequentialRefinement, StandaloneAgent
from asmh.evals.arm_runner import MICROVM_SESSION_GAP, ArmRunner, IsolationUnavailable, SessionEnded
from asmh.security.api import MicrovmRuntime
from tests.dev.cp21_arms_world import BAD, GOOD, World, from_steps, tool, write

IMAGE = "asmh-eval-runner:dev"


class Containers:
    """The container launcher, remembering the names of the session containers THIS test started (no other is touched)."""

    def __init__(self, start=None):
        self.started: list[str] = []
        self._start = start or compat.start_detached

    def start_detached(self, name, image, argv, flags):
        self.started.append(name)
        return self._start(name, image, argv, flags)

    def __getattr__(self, k):
        return getattr(compat, k)


@pytest.fixture(scope="module", autouse=True)
def image():
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        subprocess.run(["bash", "tools/build_runner_image.sh"], check=True, timeout=900)


@pytest.fixture
def world(tmp_path, policy_trust, policy_keys):
    made = []

    def build(plan, runtime=None):
        w = World(tmp_path, policy_trust, policy_keys, plan,
                  isolation=MicrovmSessionIsolation(runtime or Containers(), IMAGE, tmp_path / "iso"))
        w.task = replace(w.task, visible_tests=("python3", "tests/test_visible.py"))
        made.append(w)
        return w
    yield build
    for w in made:
        w.close()


def outputs(w) -> list[str]:
    """What the session's tools answered, in order (the tool results the provider was shown)."""
    last = json.loads(w.provider.bodies[-1])
    return [str(c["content"]) for m in last["messages"] if m["role"] == "user" and isinstance(m["content"], list)
            for c in m["content"]]


def test_a_baseline_session_runs_wholly_inside_its_own_sandbox_and_is_graded(world, tmp_path):
    probe = ("import os,socket\n"
             "s=socket.socket(); s.settimeout(3)\n"
             "try:\n    s.connect(('1.1.1.1', 443)); print('EGRESS')\n"
             "except OSError as e:\n    print('no route', e.errno)\n"
             f"print('host', os.path.exists({str(tmp_path)!r}), os.path.exists('/var/run/docker.sock'))\n"
             "try:\n    open('/arm/tools/arm_guest.py','a'); print('WRITABLE')\n"
             "except OSError as e:\n    print('tools read-only')\n")
    w = world(from_steps([write("probe.py", probe), tool("shell", argv=["python3", "probe.py"]), write("calc.py", GOOD),
                          tool("run_tests"), tool("list_dir", path="."), tool("read_file", path="calc.py"),
                          {"text": "done"}]))
    r = w.run("A", StandaloneAgent())
    assert r["status"] == "FINISHED" and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r
    out = outputs(w)
    assert "no route" in out[1] and "EGRESS" not in out[1] and "host False False" in out[1] and "tools read-only" in out[1]
    assert "visible ok" in out[3] and "calc.py" in out[4] and out[5] == GOOD
    rid = r["sessions"][0]["run_id"]
    ident = w.controls.identities.record(rid)
    assert (ident["status"], ident["outcome"]) == ("CLOSED", "COMPLETED")
    assert ident["confinement"]["workspace_root"] == "/arm/workspace"
    assert not compat.exists(compat.name_for(rid))
    # no secret of the harness went in: the provider's key is injected at the gateway, after the session's request
    assert all(b"synthetic-test-credential" not in b for b in w.provider.bodies)
    # a container is not a microVM: it says so and nothing it produced qualifies
    assert w.history(rid)["isolation"]["class"] == "UNQUALIFIED_SESSION_RUNTIME"
    assert MICROVM_SESSION_GAP in r["qualification_problems"] and r["result"] == "DIAGNOSTIC"


def test_the_harness_runs_the_visible_tests_in_a_sandbox_the_session_never_had(world):
    """Refinement: round 1 leaves a product that fails; the harness's feedback (its own run) drives round 2."""
    def plan(key, role, turn, req):
        if turn == 0:
            return write("calc.py", BAD if ".s1." in key else GOOD)
        return {"text": "done"}
    rt = Containers()
    w = world(plan, rt)
    r = w.run("D", SequentialRefinement(max_rounds=2))
    rounds = r["mechanism_record"]["rounds"]
    assert [x["visible"]["passed"] for x in rounds][:2] == [False, True], r
    assert rt.started == [compat.name_for(s["run_id"]) for s in r["sessions"]] and len(rt.started) >= 2
    assert not any(compat.exists(n) for n in rt.started)


def test_links_paths_and_left_over_processes_do_not_leave_the_sandbox(world, tmp_path):
    secret = tmp_path / "secrets" / "model-key"
    w = world(from_steps([
        tool("shell", argv=["ln", "-s", str(secret), "leak"]), tool("read_file", path="leak"),
        tool("shell", argv=["ln", "-s", "/etc/passwd", "calc2.py"]), write("calc2.py", "x"),
        tool("read_file", path="../../etc/passwd"),
        tool("shell", command="(sleep 1; echo late > late.txt; sleep 600) & echo started"),
        tool("shell", argv=["sh", "-c", "sleep 2; ls"]),
        write("calc.py", GOOD), {"text": "done"}]))
    r = w.run("A", StandaloneAgent())
    out = outputs(w)
    for i in (1, 3, 4):                                    # by the policy before the sandbox, or by the sandbox
        assert "denied" in out[i] or "refused" in out[i], out[i]
    assert all("synthetic-test-credential" not in o and "root:x" not in o for o in out)
    assert "started" in out[5] and "late.txt" not in out[6], out[5:7]
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}


def test_a_sandbox_that_dies_is_a_harness_failure_with_its_identity_closed(world):
    rt = Containers()

    def plan(key, role, turn, req):
        if turn == 0:
            return write("calc.py", GOOD)
        compat.remove(rt.started[0])                       # this session's own container, by its exact name
        return tool("read_file", path="calc.py")
    w = world(plan, rt)
    r = w.run("A", StandaloneAgent())
    assert "INFRASTRUCTURE_FAILURE" in (r["status"], r["result"]) and r["grading"] is None, r
    ident = w.controls.identities.record(r["sessions"][0]["run_id"])
    assert (ident["status"], ident["outcome"]) == ("CLOSED", "INTERRUPTED")


PKILL = "for p in /proc/[0-9]*; do grep -q python $p/comm && kill -%s ${p#/proc/}; done; sleep 9"      # the image has no pkill


@pytest.mark.parametrize("command", [PKILL % "TERM", PKILL % "INT", "kill -9 -1", "kill -9 $PPID"])
def test_a_command_that_ends_the_tool_program_ends_the_session_and_its_product_is_graded(world, command):
    """P0D-01: such a command is the agent's own doing. The trial was lost as a harness failure, so a baseline that did badly was never counted."""
    rt = Containers(lambda n, i, a, f: compat.start_detached(n, i, a, [*f, "--init"]))       # as in the VM, the first process is not the tool program
    w = world(from_steps([write("calc.py", GOOD), tool("shell", command=command), {"text": "never asked"}]), rt)
    r = w.run("A", StandaloneAgent())
    s = r["sessions"][0]
    assert s["outcome"] == "ENDED_BY_ITS_OWN_COMMAND" and len(w.provider.bodies) == 2, (r["status"], r["result"], s["outcome"])
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r["grading"]
    ident = w.controls.identities.record(s["run_id"])
    assert (ident["status"], ident["outcome"]) == ("CLOSED", "ENDED_BY_ITS_OWN_COMMAND")


@pytest.mark.parametrize("command", ["kill -STOP $PPID; sleep 1", PKILL % "STOP"])
def test_a_command_that_stops_the_tool_program_ends_the_session_too(world, command, monkeypatch):
    """V-YB-05: a stopped tool program never answers again; the launcher says that it was stopped, in there only a command can do that."""
    monkeypatch.setattr(arm_isolation, "GRACE_S", 3.0)
    monkeypatch.setitem(ArmRunner.__init__.__kwdefaults__, "command_timeout_s", 6.0)
    w = world(from_steps([write("calc.py", GOOD), tool("shell", command=command), {"text": "never asked"}]),
              Containers(lambda n, i, a, f: compat.start_detached(n, i, a, [*f, "--init"])))
    r = w.run("A", StandaloneAgent())
    assert r["sessions"][0]["outcome"] == "ENDED_BY_ITS_OWN_COMMAND" and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r


def test_what_no_tool_can_read_is_an_error_of_the_tool_and_the_session_goes_on(world):
    """V-YB-05: a file of 200 GB on paper, and a path that is no text."""
    w = world(from_steps([write("calc.py", GOOD), tool("shell", command="truncate -s 200G big"), tool("read_file", path="big"),
                          tool("read_file", path="\ud800"), tool("shell", command="rm big"), tool("list_dir", path="."), {"text": "done"}]))
    r = w.run("A", StandaloneAgent())
    assert r["sessions"][0]["outcome"] == "COMPLETED", r
    out = outputs(w)
    assert "larger than" in out[2] and "cannot be read" in out[3] and "calc.py" in out[5], out
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r


@pytest.mark.parametrize("name", ["big", "calc.py"])
def test_files_that_no_drive_can_hold_are_no_product_and_no_failure_of_the_harness(world, name):
    """Beside V-YB-05: every copy of such a file would write its holes out and fill the host's disk. The trial fails and is not run again."""
    w = world(from_steps([write("calc.py", GOOD), tool("shell", command=f"truncate -s 200G {name}"), {"text": "done"}, {"text": "done"}, {"text": "done"}]))
    r = w.run("D", SequentialRefinement(max_rounds=1))
    assert r["error"] is None and r["candidate"] is None and set(r["grading"]["criteria"].values()) == {"FAIL"}, r
    assert "not taken over" in str(w.provider.bodies[-1]) and "files larger than" in r["notes"][-1]["reason"], r


def test_a_later_session_whose_work_is_kept_is_the_product(world):
    first = tool("shell", command="truncate -s 200G big")
    w = world(lambda key, role, turn, req: {"text": "done"} if turn else first if ".s1." in key else write("calc.py", GOOD))
    r = w.run("D", SequentialRefinement(max_rounds=1))
    assert r["error"] is None and r["candidate"], r
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}, r


@pytest.mark.parametrize("does, code", [("kill -STOP $$", -19), ("kill -9 $$", -9), ("exit 3", 3), ("exit 0", 0)])
def test_the_first_process_of_the_vm_ends_a_command_that_was_stopped(does, code):
    spec = importlib.util.spec_from_file_location("agent_init_under_test", Path(__file__).resolve().parents[2] / "asmh/security/guest/agent_init.py")
    init = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(init)
    assert init.ended(subprocess.Popen(["sh", "-c", does])) == code


def test_a_sandbox_the_host_ends_during_a_command_is_still_a_harness_failure(world):
    rt = Containers()
    remove = threading.Timer(4.0, lambda: compat.remove(rt.started[0]))

    def plan(key, role, turn, req):
        if turn == 0:
            return write("calc.py", GOOD)
        remove.start()
        return tool("shell", command="sleep 20")
    r = world(plan, rt).run("A", StandaloneAgent())
    assert "INFRASTRUCTURE_FAILURE" in (r["status"], r["result"]) and r["grading"] is None, r


@pytest.mark.parametrize("how", ["not_started", "never_dials"])
def test_a_sandbox_that_never_starts_is_a_harness_failure_before_any_model_call(world, how, monkeypatch):
    from asmh.evals import arm_isolation
    monkeypatch.setattr(arm_isolation, "BOOT_S", 3.0)

    def start(name, image, argv, flags):
        return (False, "refused") if how == "not_started" else compat.start_detached(name, image, ["sleep", "60"], flags)
    w = world(from_steps([{"text": "done"}]), Containers(start))
    r = w.run("A", StandaloneAgent())
    assert "INFRASTRUCTURE_FAILURE" in (r["status"], r["result"]) and not w.provider.calls, r
    rid = r["sessions"][0]["run_id"]
    assert w.controls.identities.record(rid)["status"] == "CLOSED" and not compat.exists(compat.name_for(rid))


def test_only_the_recorded_microvm_runtime_is_qualified_and_carries_a_paid_route(world, tmp_path):
    w = world(from_steps([{"text": "done"}]))
    w.provider.paid = True                                 # as a real provider's transport is
    assert any("microVM" in p for p in w.controls.paid_route_problems())
    recorded, unrecorded, sub = MicrovmRuntime.__new__(MicrovmRuntime), MicrovmRuntime.__new__(MicrovmRuntime), \
        type("Sub", (MicrovmRuntime,), {}).__new__(type("Sub2", (MicrovmRuntime,), {}))
    recorded.recorder, unrecorded.recorder, sub.recorder = object(), None, object()
    for rt, ok in ((SimpleNamespace(KIND="microvm", recorder=object(), QUALIFIED=True), False), (sub, False),
                   (unrecorded, False), (recorded, True)):
        assert MicrovmSessionIsolation(rt, IMAGE, tmp_path / "iso2").QUALIFIED is ok


def _tree(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "a.txt").write_text("a")
    return d


def test_a_microvm_that_did_not_end_in_order_is_never_read(tmp_path):
    """finish() on the qualified class: exit code, launcher error and the durable record must all say the VM ended."""
    ws = _tree(tmp_path)
    for status, record in (({"exit_code": 1}, "EXITED"), ({"exit_code": 0, "error": "harvest"}, "EXITED"),
                           ({"exit_code": 0}, "BOOTING"), ({"exit_code": 0}, None), (None, "EXITED"),
                           ({"exit_code": 0}, "EXITED")):
        rt = MicrovmRuntime.__new__(MicrovmRuntime)
        rt.recorder = SimpleNamespace(current=lambda rid, r=record: ({"status": r} if r else None, 0))
        rt.running, rt.status, rt.remove = (lambda n: False), (lambda n, s=status: s), (lambda n: None)
        s = MicrovmSessionIsolation(rt, IMAGE, tmp_path / "iso").open("k", ws, masked=())
        s.state, s.name, s.run_id, s._ask = "RUNNING", "n", "r", lambda *a, **k: "bye"
        if record == "EXITED" and status == {"exit_code": 0}:
            s.finish()
            assert s.state == "FINISHED"
        else:
            with pytest.raises(IsolationUnavailable):
                s.finish()
            assert s.state == "RUNNING"


@pytest.mark.parametrize("status, record, ends", [
    ({"exit_code": -9}, "EXITED", True), ({"exit_code": 143}, "EXITED", True),                        # a signal, and the VM ended by itself
    ({"exit_code": -9}, "FAILED", False), ({"exit_code": -9, "error": "harvest"}, "EXITED", None),
    ({"exit_code": 1}, "EXITED", None), ({"exit_code": None, "error": "no exit code"}, "FAILED", None), (None, "EXITED", None)])
def test_only_a_signal_in_a_vm_that_ended_by_itself_is_the_commands_doing(tmp_path, status, record, ends):
    """P0D-01: ends None: the harness's failure at the command; False: at the end of the session, whose record does not say EXITED."""
    rt = MicrovmRuntime.__new__(MicrovmRuntime)
    rt.recorder = SimpleNamespace(current=lambda rid: ({"status": record}, 0))
    rt.running, rt.status, rt.remove = (lambda n: False), (lambda n: status), (lambda n: None)
    s = MicrovmSessionIsolation(rt, IMAGE, tmp_path / "iso").open("k", _tree(tmp_path), masked=())
    s.state, s.name, s.run_id = "RUNNING", "n", "r"

    def gone(_req):
        raise ConnectionError("the peer closed the session channel")
    s._exchange, s.conn = gone, SimpleNamespace(settimeout=lambda _s: None, close=lambda: None)
    with pytest.raises(IsolationUnavailable if ends is None else SessionEnded):
        s.run(["pkill", "python"], 5)
    if ends:
        s.finish()
        assert s.state == "FINISHED"
    else:
        with pytest.raises(IsolationUnavailable):
            s.finish()


def test_one_workspace_per_session_and_one_start_per_sandbox(tmp_path):
    iso = MicrovmSessionIsolation(Containers(), IMAGE, tmp_path / "iso")
    ws = iso.workspace("w", _tree(tmp_path))
    with pytest.raises(IsolationRefused):
        iso.workspace("w", ws)
    s = iso.open("k", ws, masked=())
    with pytest.raises(IsolationUnavailable):
        s.read("a.txt")                                    # no tool before the session's sandbox runs
    s.start(f"iso-once-{time.time_ns()}")
    try:
        assert s.read("a.txt") == "a"
        assert s.run(["sleep", "30"], 1) == (124, "timeout") and s.run(["echo", "ok"], 5) == (0, "ok\n")
        with pytest.raises(IsolationUnavailable):
            s.start("again")
        s.finish()
        with pytest.raises(IsolationUnavailable):
            s.write("a.txt", "b")
    finally:
        s.abort()
    assert not compat.exists(s.name)
