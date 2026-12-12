"""K1 shim tests (S1.6.1; K1 s2, s5, s8; FR-RT-07, FR-RT-11 shim part; LLD C12.2 offloading). The shim talks to the
real `RunEndpoints` over an in-process transport, so header stamping, idempotent retries, fencing and fail-closed
permission are exercised end to end; tool commands run as real process groups."""
import sys
import time
from pathlib import Path

import pytest

from asmh.adapters.api import RunEndpoints, RunRevoked, Shim, ShimConfig
from asmh.core.api import InMemoryStateStore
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
    shim = env["make"]()
    code = ("import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print('started', flush=True)\ntime.sleep(60)\n")
    t0 = time.monotonic()
    out = shim.run_command([sys.executable, "-c", code], idle_s=0.5, absolute_s=30)
    assert out.killed == "IDLE_TIMEOUT" and out.exit_code is None
    assert time.monotonic() - t0 < 10
    assert "started" in out.output and "killed after idle timeout" in out.output


def test_absolute_timeout_kills_a_chatty_command(env):
    shim = env["make"]()
    code = "import time\nwhile True:\n    print('tick', flush=True)\n    time.sleep(0.05)\n"
    out = shim.run_command([sys.executable, "-c", code], idle_s=5, absolute_s=0.6)
    assert out.killed == "ABSOLUTE_TIMEOUT"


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
    shim = env["make"]()
    out = shim.run_command([sys.executable, "-c", "print('x' * 5000)"])
    assert out.offloaded_to == ".asmh/outputs/1.txt"
    full = (env["tmp"] / out.offloaded_to).read_text()
    assert full.startswith("x" * 5000)
    assert len(out.output) < 700 and "full output in .asmh/outputs/1.txt" in out.output
    small = shim.run_command([sys.executable, "-c", "print('ok')"])
    assert small.output == "ok\n" and small.offloaded_to is None


def test_empty_output_gets_an_explicit_message(env):
    shim = env["make"]()
    assert shim.run_command(["true"]).output == "[asmh: the command produced no output]"
