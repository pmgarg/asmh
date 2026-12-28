"""K1 shim, agent side, runs inside the microVM next to the runtime (S1.6.1; K1 s2, s5, s8, s9; LLD C11.2, C12.2).

The shim is the runtime's only route to the control plane, and only through the five B2 run endpoints. It:

* stamps every message with the shim header `run_id, lease_id, fencing_token, idempotency_key` and validates it
  against its K5 schema before sending, so it never sends a message the control plane must reject for shape;
* retries a request with the SAME idempotency key (at-least-once delivery, exactly-once effect on the server);
* sends a heartbeat every 30 s; on REVOKED, a 409 naming a lease reason (sdk.LEASE_REASONS), or two failed heartbeats in a row it stops the runtime and then
  refuses every further request (K1 s5, A-LLD-01); a paused worker that wakes up therefore cannot act;
* asks for tool permission with a 250 ms deadline and treats anything but a schema-valid ALLOW or MODIFY for the
  same params digest as DENY (fail closed, K1 s2). Checkpoint 29 (cold review P1-1): the 250 ms are the permission
  OPERATION's, counted from its first send: a re-send of the same key happens only inside them, every attempt and
  back-off is bounded by what is left, and an answer that arrives after them is not acted on (local DENY);
* runs tool commands with idle and absolute timeouts in their own process group and kills the group on timeout;
  output above the cap is written to `.asmh/outputs/<n>.txt` and replaced by a 500-character preview (FR-RT-11,
  LLD C12.2);
* builds the run result with SHA-256 digests of the declared artifacts (FR-RT-07).

The shim holds no authoritative state. It is enforcement in depth only: filesystem, network, credential and process
controls are enforced by the microVM, egress proxy and broker (K1 s10, FR-RT-10).
"""
from __future__ import annotations

import codecs
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE
from asmh.core.interfaces import ValidationError, bytes_digest, new_id, record_digest
from asmh.adapters.sdk import (HEARTBEAT_INTERVAL_S, OP_BY_ENDPOINT, lease_lost, PERMISSION_TIMEOUT_S, message_issues, proposal_message_issues,
                               rfc3339,
                               utcnow, validate_message)

# transport(endpoint, idempotency_key, body, timeout_s) -> (HTTP status, JSON body or None); raises OSError/TimeoutError
Transport = Callable[[str, str, Mapping[str, Any], float], "tuple[int, dict[str, Any] | None]"]

DEFAULT_IDLE_S = 60
DEFAULT_ABSOLUTE_S = 600
DEFAULT_OUTPUT_CAP_TOKENS = 2000
PREVIEW_CHARS = 500
MAX_OUTPUT_BYTES = 16 << 20   # of one command: more ends it (FR-13-2); a program that prints without end filled the sandbox's memory
CHARS_PER_TOKEN = 4          # conservative estimate used only for the cap; provider counts are used for budgets


class RunRevoked(Exception):
    """The shim stopped: lease revoked, fencing token stale, or heartbeats failed. No further request is sent."""


class DeliveryFailed(Exception):
    def __init__(self, endpoint: str, status: int | None, body: Any):
        super().__init__(f"{endpoint}: delivery failed (status {status})")
        self.endpoint, self.status, self.body = endpoint, status, body


@dataclass(frozen=True)
class ShimConfig:
    run_id: str
    task_id: str
    project_id: str
    lease_id: str
    fencing_token: int
    workspace: Path
    idle_s: int = DEFAULT_IDLE_S
    absolute_s: int = DEFAULT_ABSOLUTE_S
    output_cap_tokens: int = DEFAULT_OUTPUT_CAP_TOKENS
    request_timeout_s: float = 5.0
    retries: int = 3
    files_root: Path | None = None   # where the harness's own files (.asmh/) go when the workspace is read-only
    files_prefix: str = ""           # how the model's file tools name that place
    files_shell: str = ""            # how its shell names it, where that is another name (a read-only run's outputs)
    phase: int = RUNTIME_PHASE       # the phase the plane is enabled at: which proposal kinds there are (CR-0150)


@dataclass(frozen=True)
class ToolOutcome:
    argv: tuple[str, ...]
    exit_code: int | None
    killed: str | None               # None, "IDLE_TIMEOUT", "ABSOLUTE_TIMEOUT" or "OUTPUT_LIMIT"
    output: str                      # what goes into the model context (full text or preview)
    offloaded_to: str | None         # path, as the model names it, of the full output when it was above the cap
    output_bytes: int
    duration_s: float


class Shim:
    def __init__(self, config: ShimConfig, transport: Transport, *, stop_runtime: Callable[[], None]):
        self.cfg = config
        self._send = transport
        self._stop_runtime = stop_runtime
        self._lock = threading.Lock()
        self._stopped: str | None = None
        self._failed_heartbeats = 0
        self._offload_n = 0
        self._hb_thread: threading.Thread | None = None
        self._hb_stop = threading.Event()
        self.proposal_ids: list[str] = []

    # --------------------------------------------------------------------------------------------------- state
    @property
    def stopped(self) -> str | None:
        return self._stopped

    def _stop(self, reason: str) -> None:
        with self._lock:
            if self._stopped is not None:
                return
            self._stopped = reason
        self._hb_stop.set()
        self._stop_runtime()

    def _header(self, key: str | None = None) -> dict[str, Any]:
        return {"run_id": self.cfg.run_id, "lease_id": self.cfg.lease_id, "fencing_token": self.cfg.fencing_token,
                "idempotency_key": key or f"{self.cfg.run_id}:{new_id('evt')}"}

    # ---------------------------------------------------------------------------------------------- transport
    def _post(self, endpoint: str, body: dict[str, Any], *, timeout_s: float | None = None,
              window_end: float | None = None) -> tuple[int, Any]:
        """Deliver `body` (at-least-once, the SAME idempotency key on every attempt). `window_end` (a monotonic instant,
        checkpoint 29 cold review P1-1): the operation's own deadline; no attempt starts after it, each attempt's
        timeout and each back-off are bounded by the time left, so no re-send outlives the operation's window."""
        if self._stopped is not None:
            raise RunRevoked(self._stopped)
        op = OP_BY_ENDPOINT[endpoint]
        if endpoint == "proposals":                       # CR-0013 planning members (workstream A's overlay)
            issues = proposal_message_issues(op.request, body, phase=self.cfg.phase)
            if issues:
                raise ValidationError(f"shim {endpoint} message fails {op.request}", issues=issues)
        else:
            validate_message(op.request, body, what=f"shim {endpoint} message")
        last: tuple[int | None, Any] = (None, None)
        for attempt in range(self.cfg.retries):
            timeout = timeout_s or self.cfg.request_timeout_s
            if window_end is not None:
                left = window_end - time.monotonic()
                if left <= 0:
                    break                          # the operation's window has passed: no further delivery
                timeout = min(timeout, left)
            try:
                status, resp = self._send(endpoint, body["idempotency_key"], body, timeout)
            except (OSError, TimeoutError) as e:
                last = (None, str(e))
                self._back_off(attempt, window_end)
                continue
            if lease_lost(status, resp):
                self._stop("STALE_OR_REVOKED_LEASE")
                raise RunRevoked("control plane rejected the lease (409)")
            if status == 409:          # this delivery only (a reused key, a state conflict): the run goes on
                raise DeliveryFailed(endpoint, status, resp)
            if status >= 500:
                last = (status, resp)
                self._back_off(attempt, window_end)
                continue
            return status, resp
        raise DeliveryFailed(endpoint, last[0], last[1])

    @staticmethod
    def _back_off(attempt: int, window_end: float | None) -> None:
        pause = min(0.05 * (2 ** attempt), 1.0)
        if window_end is not None:
            pause = min(pause, max(0.0, window_end - time.monotonic()))
        time.sleep(pause)

    # ---------------------------------------------------------------------------------------------- heartbeat
    def heartbeat(self, progress: str | None = None) -> str:
        body = self._header()
        body["ts"] = rfc3339(utcnow())
        if progress:
            body["progress"] = progress[:500]
        try:
            status, ack = self._post("heartbeat", body)
        except DeliveryFailed:
            return self._heartbeat_failed()
        if status != 200 or ack is None or message_issues("runtime/heartbeat-ack", ack):
            return self._heartbeat_failed()
        if ack["status"] == "REVOKED":
            self._stop("LEASE_REVOKED")
            return "REVOKED"
        self._failed_heartbeats = 0
        return "OK"

    def _heartbeat_failed(self) -> str:
        self._failed_heartbeats += 1
        if self._failed_heartbeats >= 2:
            self._stop("HEARTBEAT_FAILED_TWICE")
            return "STOPPED"
        return "FAILED"

    def start_heartbeats(self, interval_s: float = HEARTBEAT_INTERVAL_S) -> None:
        def loop():
            while not self._hb_stop.wait(interval_s):
                try:
                    self.heartbeat()
                except RunRevoked:
                    return
        self._hb_thread = threading.Thread(target=loop, name="asmh-shim-heartbeat", daemon=True)
        self._hb_thread.start()

    def stop_heartbeats(self) -> None:
        self._hb_stop.set()
        if self._hb_thread is not None:
            self._hb_thread.join(timeout=5)

    # --------------------------------------------------------------------------------------------- permission
    def request_permission(self, tool: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """Return the K6 decision, or a local DENY when the control plane does not answer validly in 250 ms.

        Checkpoint 28 cold review D3: this K1 timeout (PERMISSION_TIMEOUT_S, 250 ms) is the outer bound. The control
        plane's own window (PERMISSION_DECISION_WINDOW_S, from its receipt of the request) plus its settlement bound
        (PERMISSION_SETTLE_WAIT_S) is shorter by PERMISSION_TRANSPORT_MARGIN_S, so a decision the server answers at
        its edge reaches this call before the local fail-closed DENY; whatever arrives later is not waited for.

        Checkpoint 29 (cold review P1-1; K1 s2 "permission: 250 ms, fail closed"): the 250 ms are the OPERATION's,
        counted from its first send, not each delivery attempt's. A delivery that failed at once (5xx, a refused
        connection) is re-sent with the same idempotency key only inside them, with the time left as its timeout; and
        an answer that arrives after them, also a schema-valid ALLOW (a transport that did not enforce its timeout, a
        re-send answered from the server's reply cache), is NOT acted on: local DENY NO_DECISION_FAIL_CLOSED. Was:
        every attempt had its own 250 ms, so a re-send after a late 503 was answered ALLOW ~0.47 s after the first
        send and the runtime acted on it."""
        params = dict(params)
        pd = record_digest(params)
        body = self._header()
        body.update({"tool": tool, "params": params, "params_digest": pd})
        window_end = time.monotonic() + PERMISSION_TIMEOUT_S
        try:
            status, decision = self._post("permission", body, timeout_s=PERMISSION_TIMEOUT_S, window_end=window_end)
        except DeliveryFailed:
            return {"decision": "DENY", "reasons": ["NO_DECISION_FAIL_CLOSED"], "params_digest": pd}
        if time.monotonic() > window_end:                # answered after the operation's window: not acted on
            return {"decision": "DENY", "reasons": ["NO_DECISION_FAIL_CLOSED"], "params_digest": pd}
        if (status != 200 or not isinstance(decision, dict) or message_issues("policy/decision", decision)
                or decision.get("params_digest") != pd):
            return {"decision": "DENY", "reasons": ["INVALID_DECISION_FAIL_CLOSED"], "params_digest": pd}
        return decision

    @staticmethod
    def allowed(decision: Mapping[str, Any]) -> bool:
        return decision.get("decision") in ("ALLOW", "MODIFY")

    # -------------------------------------------------------------------------------------- proposals, events
    def propose(self, kind: str, target: Mapping[str, Any], body: Mapping[str, Any], *,
                rationale: str | None = None, proposal_id: str | None = None,
                idempotency_key: str | None = None) -> dict[str, Any]:
        msg = self._header(idempotency_key)
        msg.update({"proposal_id": proposal_id or new_id("prp"), "task_id": self.cfg.task_id, "kind": kind,
                    "target": dict(target), "body": dict(body)})
        if rationale:
            msg["rationale"] = rationale[:4000]
        status, ack = self._post("proposals", msg)
        if status != 202 or not isinstance(ack, dict) or message_issues("runtime/proposal-ack", ack):
            raise DeliveryFailed("proposals", status, ack)
        if ack["status"] in ("ACCEPTED", "DUPLICATE"):
            self.proposal_ids.append(msg["proposal_id"])
        return ack

    def span_attributes(self, **extra: Any) -> dict[str, Any]:
        return {"asmh.project_id": self.cfg.project_id, "asmh.task_id": self.cfg.task_id,
                "asmh.run_id": self.cfg.run_id, **extra}

    def emit(self, spans: Sequence[Mapping[str, Any]]) -> None:
        msg = self._header()
        msg["spans"] = [dict(s) for s in spans]
        status, body = self._post("events", msg)
        if status != 204:
            raise DeliveryFailed("events", status, body)

    # ------------------------------------------------------------------------------------------------- tools
    def run_command(self, argv: Sequence[str], *, cwd: Path | None = None, idle_s: float | None = None,
                    absolute_s: float | None = None, env: Mapping[str, str] | None = None) -> ToolOutcome:
        """Run one tool command in its own process group with idle and absolute timeouts and an output limit (FR-RT-11)."""
        if self._stopped is not None:
            raise RunRevoked(self._stopped)
        idle = float(idle_s if idle_s is not None else self.cfg.idle_s)
        absolute = float(absolute_s if absolute_s is not None else self.cfg.absolute_s)
        t0 = time.monotonic()
        proc = subprocess.Popen(list(argv), cwd=str(cwd or self.cfg.workspace), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True,
                                env=dict(env) if env is not None else None)
        output = _Output(self.cfg.output_cap_tokens * CHARS_PER_TOKEN, self._offload_path)
        last_output = [time.monotonic()]

        def reader():
            assert proc.stdout is not None
            while True:
                b = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(65536)
                if not b:
                    return
                output.add(b)
                last_output[0] = time.monotonic()

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        killed = None
        while proc.poll() is None:
            now = time.monotonic()
            if now - t0 >= absolute:
                killed = "ABSOLUTE_TIMEOUT"
            elif now - last_output[0] >= idle:
                killed = "IDLE_TIMEOUT"
            elif output.size > MAX_OUTPUT_BYTES:
                killed = "OUTPUT_LIMIT"
            if killed:
                _kill_group(proc)
                break
            time.sleep(0.02)
        proc.wait()
        _kill_group(proc)            # nothing the command started outlives the tool call
        t.join(timeout=2)
        note = ""
        if output.size > MAX_OUTPUT_BYTES:           # also of a command that ended by itself: what came later is not kept
            killed = "OUTPUT_LIMIT"
            note = (f"\n[asmh: command killed after output limit: it printed more than {MAX_OUTPUT_BYTES >> 20} MB, of which the first are "
                    "kept; process group terminated]")
        elif killed:
            note = f"\n[asmh: command killed after {killed.lower().replace('_', ' ')}; process group terminated]"
        shown, offloaded = self._cap_output(*output.end(note), note)
        return ToolOutcome(tuple(argv), None if killed else proc.returncode, killed, shown, offloaded, output.size,
                           time.monotonic() - t0)

    def _offload_path(self) -> Path:
        with self._lock:
            self._offload_n += 1
            n = self._offload_n
        path = (self.cfg.files_root or self.cfg.workspace) / f".asmh/outputs/{n}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _cap_output(self, text: str, chars: int, path: Path | None, note: str) -> tuple[str, str | None]:
        """What the model reads of an output of `chars` characters: `text` when it is all of it, else its beginning and the name of
        the file that has it."""
        if not chars:
            return "[asmh: the command produced no output]", None
        if path is None:
            return text, None
        rel = f".asmh/outputs/{path.name}"
        preview, name = text[:PREVIEW_CHARS] + note, self.cfg.files_prefix + rel
        shell = self.cfg.files_shell + rel if self.cfg.files_shell else ""       # V-YA-02: each tool by the name it can open
        where = name if not shell else f"{name} (the shell reads it, the file tools do not)" if shell == name else \
            f"{name} (that name is for the file tools; in the shell it is {shell})"
        return (f"{preview}\n[asmh: output of {chars} characters exceeds the cap; full output in {where}]", name)

    # ------------------------------------------------------------------------------------------------ result
    def upload_output(self, name: str, data: bytes, *, max_bytes: int = 1 << 20) -> dict[str, Any]:
        """A content-addressed run output (CR-0014: a run without a writable workspace, e.g. a test author, hands
        files to the control side only this way). Not a K1 endpoint: the adapter's own channel on the run's control
        socket, authenticated with the run token, stores the bytes outside the sandbox under their digest."""
        if self._stopped is not None:
            raise RunRevoked(self._stopped)
        if len(data) > max_bytes:
            raise ValidationError(f"run output {name} is larger than {max_bytes} bytes")
        import base64
        body = {**self._header(f"{self.cfg.run_id}:out:{bytes_digest(data)}"), "name": name,
                "content_b64": base64.b64encode(data).decode()}
        status, resp = self._send("outputs", body["idempotency_key"], body, self.cfg.request_timeout_s)
        if lease_lost(status, resp):
            self._stop("STALE_OR_REVOKED_LEASE")
            raise RunRevoked("control plane rejected the lease (409)")
        if status != 200 or not isinstance(resp, Mapping) or resp.get("digest") != bytes_digest(data):
            raise DeliveryFailed("outputs", status, resp)
        return {"path": f"outputs/{name}", "digest": resp["digest"], "bytes": len(data),
                "media_type": "application/octet-stream"}

    def fetch_source(self, url: str, first: int = 0, *, timeout_s: float = 60.0) -> dict[str, Any]:
        """One web source for a research run (FR-RS-04), through the control plane's research broker: {text} is the
        broker's untrusted-data envelope, {refused} why there is none. Not a K1 endpoint: the adapter's own channel on the
        run's control socket, authenticated with the run token, as `upload_output`. The sandbox has no network."""
        if self._stopped is not None:
            raise RunRevoked(self._stopped)
        body = {**self._header(), "url": url, "first": first}
        try:
            status, resp = self._send("sources", body["idempotency_key"], body, timeout_s)
        except (OSError, TimeoutError) as e:
            raise DeliveryFailed("sources", None, str(e)) from e
        if lease_lost(status, resp):
            self._stop("STALE_OR_REVOKED_LEASE")
            raise RunRevoked("control plane rejected the lease (409)")
        if isinstance(resp, Mapping) and status == 200 and isinstance(resp.get("text"), str):
            return {"text": resp["text"]}
        if isinstance(resp, Mapping) and status in (400, 403, 404, 409, 503) and isinstance(resp.get("title"), str):
            return {"refused": resp["title"]}
        raise DeliveryFailed("sources", status, resp)

    def artifact(self, rel_path: str, media_type: str) -> dict[str, Any]:
        data = (self.cfg.workspace / rel_path).read_bytes()
        return {"path": rel_path, "digest": bytes_digest(data), "bytes": len(data), "media_type": media_type}

    def submit_result(self, *, status: str, final_message: str, usage: Mapping[str, Any],
                      commit: str | None = None, changed_files: Sequence[str] = (),
                      artifacts: Sequence[Mapping[str, Any]] = (), local_tests: Sequence[Mapping[str, Any]] = (),
                      claims: Sequence[str] = (), failure: Mapping[str, str] | None = None,
                      idempotency_key: str | None = None) -> dict[str, Any]:
        msg = self._header(idempotency_key or f"{self.cfg.run_id}:result")
        msg.update({"task_id": self.cfg.task_id, "status": status, "changed_files": list(changed_files),
                    "artifacts": [dict(a) for a in artifacts], "local_tests": [dict(t) for t in local_tests],
                    "proposal_ids": list(self.proposal_ids), "final_message": final_message[:20000],
                    "claims": list(claims), "usage": dict(usage)})
        if commit is not None:
            msg["commit"] = commit
        if failure is not None:
            msg["failure"] = dict(failure)
        status_code, ack = self._post("result", msg, timeout_s=30.0)
        if status_code != 202 or not isinstance(ack, dict) or message_issues("runtime/result-ack", ack):
            raise DeliveryFailed("result", status_code, ack)
        if ack.get("status") != "REJECTED":          # a refused completion keeps the run alive (completion gate)
            self.stop_heartbeats()
        return ack


class _Output:
    """A command's output: at most MAX_OUTPUT_BYTES of it in memory while the command runs, and above `cap` characters in the file that
    `path()` names once it has ended (FR-13-2). Not before: the file lies in the workspace, and a command that searches the workspace
    would read its own output, print it again and never end (V-F3-1)."""

    def __init__(self, cap: int, path: Callable[[], Path]):
        self.size = 0                                # bytes that came, also those that are not kept
        self._cap, self._path = cap, path
        self._kept, self._ended, self._lock = bytearray(), False, threading.Lock()

    def add(self, data: bytes) -> None:
        with self._lock:
            if not self._ended:
                self._kept += data[:max(0, MAX_OUTPUT_BYTES - self.size)]
            self.size += len(data)

    def end(self, note: str) -> tuple[str, int, Path | None]:
        """(the beginning of the text, or all of it; its characters; the file that has it, if one does), `note` included. What a
        process that got away still prints is left out."""
        with self._lock:
            self._ended = True
            kept, self._kept = self._kept, bytearray()
        text, chars = "", 0
        for part in self._parts(kept, note):
            chars += len(part)
            text += part[:max(0, self._cap + 1 - len(text))]
        if chars <= self._cap:
            return text, chars, None
        path = self._path()
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.writelines(self._parts(kept, note))
        return text, chars, path

    @staticmethod
    def _parts(kept: bytearray, note: str) -> Iterator[str]:
        """As text piece by piece: 16 MB of bytes can be 64 MB as one text."""
        decode = codecs.getincrementaldecoder("utf-8")("replace").decode
        for i in range(0, len(kept), 1 << 16):
            yield decode(bytes(kept[i:i + (1 << 16)]))
        yield decode(b"", True) + note


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
