"""Test fixtures for the K1 contract tests (S1.6.1, S1.6.6). Builder test code only: nothing here is a production
adapter or counts toward an acceptance criterion by itself.

`ProcessAdapter` is a K1 adapter whose 'runtime' is a real child process (a Python loop), so start, cancel and
process-group termination are exercised for real. The first production adapter (Pi) is story S1.6.2.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from asmh.adapters.api import (AdapterBase, CancelDeadlineMissed, LaunchRefused, ResumeImpossible, RunView,
                               start_idempotency_key)
from asmh.core.interfaces import bytes_digest, new_id, record_digest

NOW = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
BUNDLE = b'{"objective":"add a /health endpoint"}'
BUNDLE_DIGEST = bytes_digest(BUNDLE)
POLICY_BUNDLE = {"version": "1.0.0", "digest": "sha256:" + "ab" * 32}
COMMIT = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "cd" * 32
ARTIFACT_BODY = {"kind": "SOURCE_COMMIT", "path": "app.py", "digest": DIGEST, "media_type": "text/x-python", "bytes": 10}


def ts(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


class Clock:
    def __init__(self, t: datetime = NOW):
        self.t = t

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t = self.t + timedelta(seconds=seconds)


def declaration(**over: Any) -> dict[str, Any]:
    d = {"runtime": {"name": "proc-loop", "version": "1.0"},
         "adapter": {"name": "process-adapter", "version": "0.1", "digest": "sha256:" + "11" * 32},
         "transport": "jsonl_rpc",
         "capabilities": ["tool_policy_hook", "resume", "cancel", "telemetry"],
         "tools": ["read_file", "edit_file", "search", "shell", "task_list"],
         "sandbox_types": ["process"], "policy_hooks": ["pre_tool", "permission_request"],
         "lifecycle_hooks": [{"hook": "before_tool_call", "mode": "BLOCKING", "may_mutate": False}],
         "middleware_contract_versions": ["1.0"], "resume": "session", "telemetry": "jsonl",
         "model_profiles": ["art_01JF0000000000000000000000"], "subagents": {"supported": False, "inherit_policy": True},
         "max_context_tokens": 200000}
    d.update(over)
    return d


def start_request(run_id: str, task_id: str, token: int = 1, *, clock: Clock, mode: str = "START",
                  kind: str = "IMPLEMENTATION", **over: Any) -> dict[str, Any]:
    r = {"task_id": task_id, "run_id": run_id, "idempotency_key": start_idempotency_key(run_id, token), "mode": mode,
         "lease": {"lease_id": "lse-1", "fencing_token": token, "expires_at": ts(clock() + timedelta(minutes=15))},
         "role": "builder", "task_kind": kind, "context_bundle": {"ref": "bundle/1", "digest": BUNDLE_DIGEST},
         "credentials_handle": "cred-handle-1", "tool_allowlist": ["read_file", "edit_file", "shell"],
         "policy_bundle": POLICY_BUNDLE,
         "model": {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"},
         "model_profile": "art_01JF0000000000000000000000", "budget": {"tokens": 100000, "cost_usd": 1.0,
                                                                      "wall_seconds": 600},
         "workspace": {"ref": "wt/1", "mode": "ro" if kind in ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING")
                       else "rw"},
         "limits": {"cmd_idle_s": 60, "cmd_abs_s": 600, "output_cap_tokens": 2000, "subagent_depth": 1,
                    "subagent_concurrency": 2}}
    if mode == "RESTART":
        r["checkpoint"] = {"seq": 7, "workspace_commit": COMMIT, "context_bundle_digest": BUNDLE_DIGEST}
    r.update(over)
    return r


LOOP = "import time\nwhile True:\n    time.sleep(0.05)\n"
STUBBORN = ("import signal, sys, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nprint('ready', flush=True)\n"
            "while True:\n    time.sleep(0.05)\n")


class ProcessAdapter(AdapterBase):
    """Each run is a real child process group (the 'runtime'); a grandchild is spawned to check group kill."""

    def __init__(self, *, clock: Clock, decl: dict[str, Any] | None = None, stubborn: bool = False,
                 cancel_grace_s: float = 2.0, bundles: Mapping[str, bytes] | None = None):
        store = dict(bundles or {"bundle/1": BUNDLE})
        super().__init__(bundle_resolver=lambda ref: store[ref], clock=clock)
        self._decl = decl or declaration()
        self.stubborn = stubborn
        self.cancel_grace_s = cancel_grace_s
        self.procs: dict[str, subprocess.Popen] = {}
        self.launches = 0
        self.sessions: set[str] = set()
        self._plock = threading.Lock()

    def _declaration(self) -> dict[str, Any]:
        return self._decl

    def _launch(self, request: Mapping[str, Any], bundle: bytes) -> None:
        if request["credentials_handle"] == "refuse-me":
            raise LaunchRefused("credentials handle not issued")
        code = STUBBORN if self.stubborn else LOOP
        # parent shell spawns a grandchild in the same group, so cancel must kill the whole group
        p = subprocess.Popen([sys.executable, "-c",
                              f"import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', {code!r}])\n{code}"],
                             start_new_session=True, stdout=subprocess.PIPE if self.stubborn else None)
        if self.stubborn:
            p.stdout.readline()          # SIGTERM is ignored from here on
        with self._plock:
            self.launches += 1
            self.procs[request["run_id"]] = p
            self.sessions.add(request["run_id"])

    def _resume(self, request: Mapping[str, Any]) -> None:
        if request["checkpoint"]["adapter_resume_token"] != f"session:{request['run_id']}":
            raise ResumeImpossible("SESSION_TOKEN_UNKNOWN")
        if request["run_id"] not in self.sessions:
            raise ResumeImpossible("SESSION_GONE")

    def _cancel(self, request: Mapping[str, Any], timeout_s: float) -> str | None:
        p = self.procs.get(request["run_id"])
        if p is None:
            return None
        os.killpg(p.pid, signal.SIGTERM)
        deadline = time.monotonic() + min(timeout_s, self.cancel_grace_s)
        while time.monotonic() < deadline:
            if p.poll() is not None and not group_alive(p.pid):
                return f"partial/{request['run_id']}"
            time.sleep(0.02)
        raise CancelDeadlineMissed("runtime ignored SIGTERM")

    def kill_all(self) -> None:
        for p in self.procs.values():
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()


def group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # zombies still count for killpg(0); check /proc for live (non-zombie) members
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[2]) == pgid and fields[0] != "Z":
            return True
    return False


# --------------------------------------------------------------------------------------------- control-plane ports

class Runs:
    """RunDirectory + ManagedRuns test double backed by a dict (committed state is core's job, WS-A)."""

    def __init__(self, clock: Clock):
        self.clock = clock
        self.views: dict[str, RunView] = {}
        self.tokens: dict[str, str] = {}
        self.adapter: dict[str, str] = {}
        self.requests: dict[tuple[str, str], dict[str, Any]] = {}
        self.recorded: list[tuple[str, str, dict[str, Any], int]] = []
        self._lock = threading.Lock()

    def add(self, *, token: int = 1, revoked: bool = False, adapter: str = "proc") -> RunView:
        run_id, task_id = new_id("run"), new_id("tsk")
        v = RunView(run_id=run_id, task_id=task_id, project_id=new_id("prj"), lease_id="lse-1", fencing_token=token,
                    expires_at=self.clock() + timedelta(minutes=15), revoked=revoked, policy_bundle=POLICY_BUNDLE)
        self.views[run_id] = v
        self.tokens[f"tok-{run_id}"] = run_id
        self.adapter[run_id] = adapter
        return v

    # RunDirectory
    def authenticate(self, token: str) -> str | None:
        return self.tokens.get(token)

    def view(self, run_id: str) -> RunView | None:
        return self.views.get(run_id)

    # ManagedRuns
    def fencing_token(self, run_id: str) -> int | None:
        v = self.views.get(run_id)
        return v.fencing_token if v else None

    def adapter_id(self, run_id: str) -> str:
        return self.adapter[run_id]

    def build_request(self, run_id: str, op: str, *, idempotency_key: str | None) -> dict[str, Any]:
        r = dict(self.requests[(run_id, op)])
        if idempotency_key is not None:
            r["idempotency_key"] = idempotency_key
        return r

    def record(self, run_id: str, trigger: str, payload: Mapping[str, Any], *, fencing_token: int) -> None:
        with self._lock:
            self.recorded.append((run_id, trigger, dict(payload), fencing_token))


class Sandbox:
    def __init__(self, adapter: ProcessAdapter | None = None):
        self.destroyed: list[tuple[str, str]] = []
        self.adapter = adapter

    def destroy(self, run_id: str, *, reason: str) -> None:
        self.destroyed.append((run_id, reason))
        if self.adapter and run_id in self.adapter.procs:
            p = self.adapter.procs[run_id]
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()


class Sink:
    def __init__(self):
        self.calls: list[tuple[str, str, Any]] = []
        self.proposals: dict[str, set[str]] = {}

    def heartbeat(self, uow, run, msg):
        self.calls.append(("heartbeat", run.run_id, msg["idempotency_key"]))

    def telemetry(self, uow, run, batch):
        self.calls.append(("telemetry", run.run_id, len(batch["spans"])))

    def proposal(self, uow, run, proposal):
        self.calls.append(("proposal", run.run_id, proposal["proposal_id"]))
        self.proposals.setdefault(run.run_id, set()).add(proposal["proposal_id"])
        return {"proposal_id": proposal["proposal_id"], "status": "ACCEPTED",
                "committed": {"entity": "artifact", "id": new_id("art"), "version": 1}}

    def result(self, uow, run, result):
        unknown = set(result["proposal_ids"]) - self.proposals.get(run.run_id, set())
        if unknown:
            return {"run_id": run.run_id, "status": "REJECTED", "errors": [f"unknown proposal {p}" for p in unknown]}
        self.calls.append(("result", run.run_id, result["status"]))
        return {"run_id": run.run_id, "status": "ACCEPTED"}

    def output_invalid(self, uow, run, endpoint, issues):
        self.calls.append(("output_invalid", run.run_id, len(issues)))

    def stale_request(self, uow, run, endpoint, presented, reason):
        self.calls.append(("stale", run.run_id, (endpoint, reason)))

    def kinds(self) -> list[str]:
        return [c[0] for c in self.calls]


class Decider:
    def __init__(self, *, delay: float = 0.0, verdict: str = "ALLOW", broken: bool = False, other_digest=False):
        self.delay, self.verdict, self.broken, self.other_digest = delay, verdict, broken, other_digest

    def decide(self, run, request):
        if self.delay:
            time.sleep(self.delay)
        if self.broken:
            return {"decision": "ALLOW"}
        return {"decision_id": "dec-1", "decision": self.verdict, "reasons": ["rule tool.allow"],
                "params_digest": DIGEST if self.other_digest else request["params_digest"],
                "bundle": dict(run.policy_bundle)}


def header(v: RunView, key: str | None = None) -> dict[str, Any]:
    return {"run_id": v.run_id, "lease_id": v.lease_id, "fencing_token": v.fencing_token,
            "idempotency_key": key or f"{v.run_id}:{new_id('evt')}"}


def run_result(v: RunView, **over: Any) -> dict[str, Any]:
    r = header(v, f"{v.run_id}:result")
    r.update({"task_id": v.task_id, "status": "COMPLETED", "commit": COMMIT, "changed_files": ["app.py"],
              "artifacts": [{"path": "app.py", "digest": DIGEST, "bytes": 10, "media_type": "text/x-python"}],
              "local_tests": [{"command": "pytest -q", "passed": 3, "failed": 0, "skipped": 0, "report_digest": DIGEST}],
              "proposal_ids": [], "final_message": "done", "claims": ["all tests pass"],
              "usage": {"tokens_in": 100, "tokens_out": 20, "cost_usd": 0.001, "wall_seconds": 3.5}})
    r.update(over)
    return r


def permission(v: RunView, params: Mapping[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    p = dict(params or {"cmd": "pytest -q"})
    r = header(v)
    r.update({"tool": "shell", "params": p, "params_digest": record_digest(p)})
    r.update(over)
    return r
