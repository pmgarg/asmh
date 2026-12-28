"""K1 shim tests (S1.6.1; K1 s2, s5, s8; FR-RT-07, FR-RT-11 shim part; LLD C12.2 offloading). The shim talks to the
real `RunEndpoints` over an in-process transport, so header stamping, idempotent retries, fencing and fail-closed
permission are exercised end to end; tool commands run as real process groups."""
import sys
import time
from pathlib import Path

import pytest

from asmh.adapters import shim as SHIM
from asmh.adapters.api import RunEndpoints, RunRevoked, Shim, ShimConfig
from asmh.core.api import InMemoryStateStore
from asmh.core.interfaces import Conflict, new_id
from tests.dev.k1_support import ARTIFACT_BODY, COMMIT, Clock, Decider, Runs, Sink

USAGE = {"tokens_in": 10, "tokens_out": 5, "cost_usd": 0.0, "wall_seconds": 1.0}


class Wire:
    """In-process transport to RunEndpoints; can drop or duplicate deliveries."""

    def __init__(self, ep, token, *, drop_first=0, duplicate=False, down=False):
        self.ep, self.token, self.drop, self.duplicate, self.down = ep, token, drop_first, duplicate, down
        self.sent = []

    def __call__(self, endpoint, key, body, timeout_s):
        self.sent.append((endpoint, key))
        if self.down:
            raise OSError("connection refused")
        if self.drop > 0:
            self.drop -= 1
            self.ep.handle(endpoint, body["run_id"], token=self.token, idempotency_key=key, body=dict(body))
            raise TimeoutError("response lost")            # delivered, but the shim did not see the answer
        r = self.ep.handle(endpoint, body["run_id"], token=self.token, idempotency_key=key, body=dict(body))
        if self.duplicate:
            r = self.ep.handle(endpoint, body["run_id"], token=self.token, idempotency_key=key, body=dict(body))
        return r.status, r.body


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    runs = Runs(clock)
    v = runs.add()
    sink = Sink()
    ep = RunEndpoints(store=InMemoryStateStore(), runs=runs, sink=sink, policy=Decider(), clock=clock)
    stopped = []
    cfg = ShimConfig(run_id=v.run_id, task_id=v.task_id, project_id=v.project_id, lease_id=v.lease_id,
                     fencing_token=v.fencing_token, workspace=tmp_path, idle_s=60, absolute_s=600,
                     output_cap_tokens=50)

    def make(**wire_kw):
        return Shim(cfg, Wire(ep, f"tok-{v.run_id}", **wire_kw), stop_runtime=lambda: stopped.append(True))
    yield {"clock": clock, "runs": runs, "v": v, "sink": sink, "ep": ep, "stopped": stopped, "make": make,
           "cfg": cfg, "tmp": tmp_path}
    ep.close()


def test_full_run_path_heartbeat_permission_proposal_result(env):
    shim = env["make"]()
    assert shim.heartbeat("started") == "OK"
    assert Shim.allowed(shim.request_permission("shell", {"cmd": "pytest -q"}))
    ack = shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    assert ack["status"] == "ACCEPTED"
    (env["tmp"] / "app.py").write_text("print('hi')\n")
    art = shim.artifact("app.py", "text/x-python")
    assert art["bytes"] == 12 and art["digest"].startswith("sha256:")
    res = shim.submit_result(status="COMPLETED", commit=COMMIT, final_message="ok", usage=USAGE, changed_files=["app.py"],
                             artifacts=[art])
    assert res == {"run_id": env["v"].run_id, "status": "ACCEPTED"}
    assert env["sink"].kinds() == ["heartbeat", "proposal", "result"]


def test_lost_responses_are_retried_with_the_same_key_and_take_effect_once(env):
    shim = env["make"](drop_first=2)
    ack = shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    assert ack["status"] == "ACCEPTED"
    keys = {k for _, k in shim._send.sent}
    assert len(shim._send.sent) == 3 and len(keys) == 1
    assert env["sink"].kinds() == ["proposal"]


def test_revoked_heartbeat_stops_the_runtime_and_all_further_requests(env):
    import dataclasses
    env["runs"].views[env["v"].run_id] = dataclasses.replace(env["v"], revoked=True)
    shim = env["make"]()
    assert shim.heartbeat() == "REVOKED"
    assert env["stopped"] == [True] and shim.stopped == "LEASE_REVOKED"
    with pytest.raises(RunRevoked):
        shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    with pytest.raises(RunRevoked):
        shim.run_command(["true"])


def test_two_failed_heartbeats_stop_the_runtime(env):
    shim = env["make"](down=True)
    assert shim.heartbeat() == "FAILED"
    assert env["stopped"] == []
    assert shim.heartbeat() == "STOPPED"
    assert env["stopped"] == [True]


def test_stale_fencing_token_409_stops_the_shim(env):
    import dataclasses
    env["runs"].views[env["v"].run_id] = dataclasses.replace(env["v"], fencing_token=2)
    shim = env["make"]()
    with pytest.raises(RunRevoked):
        shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    assert env["stopped"] == [True]
    assert env["sink"].kinds() == ["stale"]


def test_permission_fails_closed_when_the_control_plane_is_unreachable(env):
    shim = env["make"](down=True)
    d = shim.request_permission("shell", {"cmd": "rm -rf /"})
    assert d["decision"] == "DENY" and not Shim.allowed(d)


def test_shim_never_sends_a_schema_invalid_message(env):
    shim = env["make"]()
    from asmh.core.interfaces import ValidationError
    with pytest.raises(ValidationError):
        shim.submit_result(status="COMPLETED", final_message="no commit", usage=USAGE)   # COMPLETED needs commit
    assert shim._send.sent == []


def test_result_naming_an_unsubmitted_proposal_is_rejected(env):
    shim = env["make"]()
    shim.proposal_ids.append("prp_01JF0000000000000000000000")
    ack = shim.submit_result(status="FAILED", final_message="x", usage=USAGE,
                             failure={"class": "LOCAL_DEFECT", "detail": "x"})
    assert ack["status"] == "REJECTED" and "result" not in env["sink"].kinds()


# ----------------------------------------------------------------------------------- tool execution (FR-RT-11)

def test_idle_timeout_kills_the_process_group_including_grandchildren(env):
    """Proves AT-FR-RT-11 (hung command, shim run_command used by the Pi runtime): killed at the idle timeout with its whole process group, well within the absolute limit."""
    shim = env["make"]()
    code = ("import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print('started', flush=True)\ntime.sleep(60)\n")
    t0 = time.monotonic()
    out = shim.run_command([sys.executable, "-c", code], idle_s=0.5, absolute_s=30)
    assert out.killed == "IDLE_TIMEOUT" and out.exit_code is None  # AT-FR-RT-11: NEGATIVE hung-command-killed-at-idle-timeout
    assert time.monotonic() - t0 < 10
    assert "started" in out.output and "killed after idle timeout" in out.output


def test_absolute_timeout_kills_a_chatty_command(env):
    """Proves AT-FR-RT-11 (absolute timeout): a command that keeps producing output is killed at the absolute timeout."""
    shim = env["make"]()
    code = "import time\nwhile True:\n    print('tick', flush=True)\n    time.sleep(0.05)\n"
    out = shim.run_command([sys.executable, "-c", code], idle_s=5, absolute_s=0.6)
    assert out.killed == "ABSOLUTE_TIMEOUT"  # AT-FR-RT-11: NEGATIVE chatty-command-killed-at-absolute-timeout


def test_processes_left_behind_by_a_finished_command_are_killed(env):
    shim = env["make"]()
    code = ("import subprocess, sys\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdout=subprocess.DEVNULL,"
            " stderr=subprocess.DEVNULL)\nprint(p.pid)\n")
    out = shim.run_command([sys.executable, "-c", code])
    assert out.exit_code == 0 and out.killed is None
    child = int(out.output.strip())
    time.sleep(0.2)
    assert not Path(f"/proc/{child}").exists() or "Z" in Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1][:3]


def test_output_above_the_cap_is_offloaded_with_a_preview(env):
    """Proves AT-FR-RT-11 (large output): the context receives a capped preview plus the workspace file path, and the file holds the full output."""
    shim = env["make"]()
    out = shim.run_command([sys.executable, "-c", "print('x' * 5000)"])
    assert out.offloaded_to == ".asmh/outputs/1.txt"
    full = (env["tmp"] / out.offloaded_to).read_text()
    assert full.startswith("x" * 5000)
    assert len(out.output) < 700 and "full output in .asmh/outputs/1.txt" in out.output  # AT-FR-RT-11: POSITIVE large-output-capped-preview-with-file-path
    small = shim.run_command([sys.executable, "-c", "print('ok')"])
    assert small.output == "ok\n" and small.offloaded_to is None


def test_a_command_that_prints_without_end_is_stopped_and_held_in_memory_up_to_the_limit_only(env):
    """FR-13-2: a menu that reads the end of its input for ever filled the sandbox's memory, and the kernel ended the run."""
    import tracemalloc
    shim = env["make"]()
    tracemalloc.start()
    try:
        out = shim.run_command(["sh", "-c", "while :; do printf 'Choose 1-3: \\303\\251\\n%.0s' $(seq 2000); done"], absolute_s=60)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert out.killed == "OUTPUT_LIMIT" and out.exit_code is None and out.output_bytes > SHIM.MAX_OUTPUT_BYTES
    assert peak < 3 * SHIM.MAX_OUTPUT_BYTES and out.duration_s < 50
    assert out.output.startswith("Choose 1-3: \u00e9\n") and "killed after output limit" in out.output and len(out.output) < 1000
    full = env["tmp"] / out.offloaded_to
    assert SHIM.MAX_OUTPUT_BYTES <= full.stat().st_size < SHIM.MAX_OUTPUT_BYTES + 1000
    assert full.read_text(encoding="utf-8").endswith("process group terminated]")


def test_a_command_that_reads_the_whole_workspace_does_not_read_its_own_output(env):
    """V-F3-1: `grep -rn X .` found the lines that it had just printed in its own output file, printed them again and was stopped at 16 MB."""
    shim = env["make"]()
    assert shim.run_command([sys.executable, "-c", "print('y' * 5000)"]).offloaded_to == ".asmh/outputs/1.txt"
    out = shim.run_command(["sh", "-c", "head -c 200000 /dev/zero | tr '\\0' x; sleep 0.5; ls .asmh/outputs; cat .asmh/outputs/*"])
    assert out.killed is None and out.exit_code == 0 and out.offloaded_to == ".asmh/outputs/2.txt"
    assert (env["tmp"] / out.offloaded_to).read_text() == "x" * 200_000 + "1.txt\n" + "y" * 5000 + "\n"


def test_a_command_that_ended_with_too_much_output_is_told_so_too(env, monkeypatch):
    monkeypatch.setattr(SHIM, "MAX_OUTPUT_BYTES", 20_000)
    out = env["make"]().run_command([sys.executable, "-c", "print('x' * 60_000)"])
    assert out.killed == "OUTPUT_LIMIT" and "output limit" in out.output


def test_output_of_any_bytes_is_shown_whole_up_to_the_cap_in_characters(env):
    shim = env["make"]()
    out = shim.run_command([sys.executable, "-c", "import sys; sys.stdout.buffer.write('\u00e9'.encode() * 150 + b'\\xff\\r\\n')"])
    assert out.output == "\u00e9" * 150 + "\ufffd\r\n" and out.offloaded_to is None and out.output_bytes == 303


def test_empty_output_gets_an_explicit_message(env):
    shim = env["make"]()
    assert shim.run_command(["true"]).output == "[asmh: the command produced no output]"


# ------------------------------------------------- A's real-Pi drill: a duplicate delivery never kills the run
def proposal(shim, key, pid):
    body = shim._header(key)
    body.update({"proposal_id": pid, "task_id": shim.cfg.task_id, "kind": "artifact.register",
                 "target": {"entity": "artifact"}, "body": dict(ARTIFACT_BODY)})
    return body


class SlowOnceSink(Sink):
    """A proposal effect that takes time and refuses a second admission of the same proposal (as an append-only
    store does), like the engine-backed sink the drill hit."""

    def __init__(self, delay=0.4):
        super().__init__()
        self.delay = delay

    def prepare(self, endpoint, run, body):
        """Like EngineRunSink: the engine write runs BEFORE the endpoint's own transaction (it opens its own), so
        two concurrent deliveries both reach it unless the endpoint serializes them."""
        import time as _t
        if endpoint != "proposals":
            return None
        if body["proposal_id"] in self.proposals.get(run.run_id, set()):
            raise Conflict(f"proposal {body['proposal_id']} already admitted (append-only)")
        self.proposals.setdefault(run.run_id, set()).add(body["proposal_id"])
        _t.sleep(self.delay)
        self.calls.append(("proposal", run.run_id, body["proposal_id"]))
        return {"proposal_id": body["proposal_id"], "status": "ACCEPTED",
                "committed": {"entity": "artifact", "id": new_id("art"), "version": 1}}


def test_a_duplicate_delivery_sent_while_the_first_is_applied_replays_its_ack(env):
    """The shim re-sends a delivery after its timeout while the control plane is still applying the first one. The
    duplicate waits and gets the first ack (idempotent): it is never refused as a 409 the shim reads as a lost lease."""
    import threading as _th
    sink = SlowOnceSink()
    ep = RunEndpoints(store=InMemoryStateStore(), runs=env["runs"], sink=sink, policy=Decider(), clock=env["clock"])
    v = env["v"]
    shim = Shim(env["cfg"], Wire(ep, f"tok-{v.run_id}"), stop_runtime=lambda: env["stopped"].append(True))
    body = proposal(shim, "dup-key-000000001", new_id("prp"))
    got = []

    def deliver():
        got.append(ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key="dup-key-000000001", body=dict(body)))
    ts = [_th.Thread(target=deliver) for _ in range(3)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert [r.status for r in got] == [202, 202, 202], [r.body for r in got]
    assert got[0].body == got[1].body == got[2].body and got[0].body["status"] == "ACCEPTED"
    assert sink.kinds() == ["proposal"]                                       # applied once
    ep.close()


def test_a_409_that_is_not_a_lost_lease_fails_that_delivery_only(env):
    """Only a 409 naming a lease reason (or none, fail safe) stops the shim; a state conflict or a reused key refuses
    that one delivery and the run goes on."""
    from asmh.adapters.shim import DeliveryFailed
    from asmh.adapters.sdk import LEASE_REASONS, lease_lost
    assert all(lease_lost(409, {"reason": r}) for r in LEASE_REASONS)
    assert lease_lost(409, {"title": "Conflict"}) and lease_lost(409, None)       # no reason: fail safe
    assert not lease_lost(409, {"reason": "IDEMPOTENCY_KEY_REUSED"}) and not lease_lost(409, {"reason": "STATE_CONFLICT"})
    assert not lease_lost(200, {"reason": "LEASE_REVOKED"})

    class Answer:
        def __init__(self, reason):
            self.reason, self.sent = reason, []

        def __call__(self, endpoint, key, body, timeout_s):
            self.sent.append(endpoint)
            return 409, {"status": 409, "title": "Conflict", "reason": self.reason}
    shim = Shim(env["cfg"], Answer("STATE_CONFLICT"), stop_runtime=lambda: env["stopped"].append(True))
    with pytest.raises(DeliveryFailed):
        shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    assert env["stopped"] == [] and shim._stopped is None
    shim = Shim(env["cfg"], Answer("LEASE_EXPIRED"), stop_runtime=lambda: env["stopped"].append(True))
    with pytest.raises(RunRevoked):
        shim.propose("artifact.register", {"entity": "artifact"}, dict(ARTIFACT_BODY))
    assert env["stopped"] == [True]


def test_an_effect_conflict_is_named_state_conflict_and_a_completed_duplicate_replays(env):
    """A conflict raised by an endpoint's effect carries reason STATE_CONFLICT (never mistaken for a lost lease); a
    duplicate that finds the first delivery stored replays it even when its own effect would conflict."""
    sink = SlowOnceSink(delay=0)
    ep = RunEndpoints(store=InMemoryStateStore(), runs=env["runs"], sink=sink, policy=Decider(), clock=env["clock"])
    v = env["v"]
    shim = Shim(env["cfg"], Wire(ep, f"tok-{v.run_id}"), stop_runtime=lambda: env["stopped"].append(True))
    pid = new_id("prp")
    send = lambda key: ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=key,  # noqa: E731
                                 body=proposal(shim, key, pid))
    a = send("first-key-0000001")
    r = send("second-key-000001")                               # the same proposal under another key: the effect refuses it
    assert a.status == 202 and r.status == 409 and r.body["reason"] == "STATE_CONFLICT"
    assert "already admitted" in r.body["detail"]
    assert send("first-key-0000001") == a and sink.kinds() == ["proposal"]                  # the first key still replays
    assert env["stopped"] == []
    ep.close()
