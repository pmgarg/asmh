"""Loop detector and stuck caps (S1.8.3; FR-CX-03; LLD C12.3; P22 App C, P26 R18).

Fingerprint = sha256(tool name || canonical JSON of the arguments) over a sliding window of the last 20 calls.
The third identical fingerprint in the window queues a warning that is injected at the START of the next model turn
(warnings appended to tool output are ignored by models, P22 App C); the fourth suspends the run with reason
LOOP_DETECTED. A new change to a file is progress (CR-0075, review finding RUN-08): the identical calls before it that
change no file (a test command, a view) no longer count, so edit, test, edit, test ... is not a loop. The same change made
again is no progress, and identical changes are counted like any other call. A shell command that writes files (`sed -i`) is
a change the first time the run gives it; after that it is a command like any other. Also suspended: 3 consecutive malformed model
responses (MALFORMED_RESPONSES) and a run whose wall clock exceeds its cap (WALL_CLOCK_CAP). The detector is deterministic
code; no model call decides a loop.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.interfaces import AsmhError, canonical_json, new_id

WINDOW = 20
WARN_AT = 3
SUSPEND_AT = 4
MAX_MALFORMED = 3
FILE_CHANGES = frozenset({"write", "edit", "write_file", "edit_file"})     # the runtime's names and the registered ones
_SHELL_WRITE = re.compile(
    r"\b(?:sed|perl)\s(?:[^|;&\n]*\s)?-(?:\w*i|-in-place)|\b(?:patch|tee|cp|mv|rm|ln|install|touch)\s"
    r"|\bgit\s+(?:apply|am|checkout|restore|revert|reset|cherry-pick|mv|rm|stash)\b"
    r"|(?<![\d&>=-])>{1,2}\s*(?!/dev/)[\w./~$\"']"
    r"|write_text|write_bytes|writeFile|open\([^)]*,\s*(?:mode\s*=\s*)?['\"][wax+]")


@dataclass(frozen=True)
class LoopVerdict:
    action: str                 # CONTINUE | WARN | SUSPEND
    reason: str | None = None
    fingerprint: str | None = None
    count: int = 0


def shell_write(args: Mapping[str, Any]) -> bool:
    """The call is a shell command that writes files: as the runtime names it (`command`) or as the control plane sees it (`argv`)."""
    argv = args.get("argv")
    command = args.get("command") if argv is None else argv[-1] if isinstance(argv, (list, tuple)) and argv else None
    return isinstance(command, str) and _SHELL_WRITE.search(command) is not None


def fingerprint(tool: str, args: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(tool.encode() + b"\x00" + canonical_json(dict(args))).hexdigest()


class LoopDetector:
    def __init__(self, *, window: int = WINDOW, wall_clock_cap_s: float | None = None,
                 clock: Callable[[], float] = time.monotonic):
        if window < SUSPEND_AT:
            raise ValueError("window must hold at least four calls")
        self._window: deque[str] = deque(maxlen=window)
        self._clock = clock
        self._t0 = clock()
        self._cap = wall_clock_cap_s
        self._malformed = 0
        self._pending: list[str] = []
        self._warned: set[str] = set()
        self._changes: set[str] = set()              # the fingerprints seen that change a file
        self._shell_writes: set[str] = set()         # the shell commands seen that write files
        self.suspended: LoopVerdict | None = None

    def _suspend(self, v: LoopVerdict) -> LoopVerdict:
        self.suspended = v
        return v

    def observe_tool_call(self, tool: str, args: Mapping[str, Any]) -> LoopVerdict:
        if self.suspended:
            return self.suspended
        wall = self.check_wall_clock()
        if wall.action == "SUSPEND":
            return wall
        fp = fingerprint(tool, args)
        by_tool, by_shell = tool in FILE_CHANGES, tool not in FILE_CHANGES and shell_write(args)
        if (by_tool and fp not in self._window) or (by_shell and fp not in self._shell_writes):
            self._window = deque((x for x in self._window if x in self._changes), maxlen=self._window.maxlen)
            self._warned &= self._changes
        if by_tool:
            self._changes.add(fp)
        elif by_shell:
            self._shell_writes.add(fp)
        self._window.append(fp)
        n = Counter(self._window)[fp]
        if n >= SUSPEND_AT:
            return self._suspend(LoopVerdict("SUSPEND", "LOOP_DETECTED", fp, n))
        if n == WARN_AT and fp not in self._warned:
            self._warned.add(fp)
            self._pending.append(f"[asmh reminder] You have called {tool} with identical arguments {n} times in the "
                                 f"last {self._window.maxlen} calls without progress. Change approach; a fourth "
                                 f"identical call suspends the run.")
            return LoopVerdict("WARN", "REPEATED_CALL", fp, n)
        return LoopVerdict("CONTINUE", None, fp, n)

    def observe_model_response(self, *, well_formed: bool) -> LoopVerdict:
        if self.suspended:
            return self.suspended
        self._malformed = 0 if well_formed else self._malformed + 1
        if self._malformed >= MAX_MALFORMED:
            return self._suspend(LoopVerdict("SUSPEND", "MALFORMED_RESPONSES", None, self._malformed))
        return LoopVerdict("CONTINUE")

    def check_wall_clock(self) -> LoopVerdict:
        if self._cap is not None and self._clock() - self._t0 > self._cap:
            return self._suspend(LoopVerdict("SUSPEND", "WALL_CLOCK_CAP"))
        return LoopVerdict("CONTINUE")

    def turn_preamble(self) -> list[str]:
        """Reminders to inject at the start of the next model turn; each is delivered once."""
        out, self._pending = self._pending, []
        return out


# ----------------------------------------------------------------------------------- control-plane monitor
LOOP_ACTOR = {"id": "asmh-loop-monitor", "kind": "service"}
WARNING_RECORD = "loop_warning"


class RunLoopMonitor:
    """The control plane's own loop detection on the B2 permission path (every tool call of a run passes there),
    so the runtime cannot hide a loop: one detector per run, the same thresholds as the runtime-side detector.

    * third identical call: a durable `record:loop_warning` (one hash-chained event + projection) naming the run,
      task, fingerprint and count;
    * fourth: the task's K2 T07 (trigger suspend.requested, reason loop.detected) under the task's CURRENT lease
      token, coupling R05 (run SUSPENDED); T07's own effects release the lease and open the escalation. T07 needs a
      checkpoint at the current task version (checkpoint_current): the `checkpoint(run_id)` port (A's
      CheckpointStore.write) is called first. If the engine refuses T07 the refusal is in the event log
      (request.rejected) and the call is still denied.
    Malformed-response and wall-clock caps stay runtime-side (the control plane does not see model turns)."""

    def __init__(self, engine: Any, *, window: int = WINDOW, ids: Callable[[], str] | None = None,
                 checkpoint: Callable[[str], Any] | None = None):
        self.engine, self._window, self._checkpoint = engine, window, checkpoint
        self._ids = ids or (lambda: new_id("evt"))
        self._detectors: dict[str, LoopDetector] = {}
        self._lock = threading.Lock()

    def observe(self, *, run_id: str, task_id: str, project_id: str, tool: str,
                params: Mapping[str, Any]) -> LoopVerdict:
        """`verdict` then `record` (the verdict's durable effects) in the calling thread."""
        v = self.verdict(run_id=run_id, tool=tool, params=params)
        self.record(v, run_id=run_id, task_id=task_id, project_id=project_id, tool=tool)
        return v

    def verdict(self, *, run_id: str, tool: str, params: Mapping[str, Any]) -> LoopVerdict:
        """The loop verdict of one call from the run's in-memory detector only (no store access: the K1 250 ms
        permission decision is taken from it; cold review 4 N4-05). Detector updates are atomic across threads."""
        with self._lock:
            d = self._detectors.setdefault(run_id, LoopDetector(window=self._window))
            return d.observe_tool_call(tool, params)

    def record(self, v: LoopVerdict, *, run_id: str, task_id: str, project_id: str, tool: str) -> None:
        """The durable effects of a verdict: the WARN record, or the checkpoint and T07 of a LOOP_DETECTED suspension
        (several transactions: the composition runs this serialized with the control plane's other mutations)."""
        if v.action == "WARN":
            self.engine.put_record(WARNING_RECORD, self._ids(),
                                   {"run_id": run_id, "task_id": task_id, "tool": tool, "fingerprint": v.fingerprint,
                                    "count": v.count, "reason": v.reason, "injected": "next_turn_start"},
                                   project_id=project_id, actor=LOOP_ACTOR,
                                   idempotency_key=f"loop-warn:{run_id}:{v.fingerprint}")
        elif v.action == "SUSPEND" and v.reason == "LOOP_DETECTED":
            self._suspend(run_id, task_id, project_id, v)

    def _suspend(self, run_id: str, task_id: str, project_id: str, v: LoopVerdict) -> None:
        from asmh.core.api import Command     # control-plane only: the runtime image imports this module without it
        with self.engine.store.read() as u:
            task = u.projections.get("task", task_id)
        if task is None or task.state != "RUNNING" or task.data.get("current_run_id") != run_id:
            return                                     # the run no longer holds the task: nothing to suspend
        try:
            if self._checkpoint is not None:
                self._checkpoint(run_id)
                with self.engine.store.read() as u:
                    task = u.projections.get("task", task_id)
            self.engine.transition(Command("task", task_id, "T07", task.version, LOOP_ACTOR,
                                           f"loop-suspend:{run_id}:{v.fingerprint}", project_id,
                                           guard_inputs={"suspend_reason": "loop.detected"},
                                           payload={"trigger": "suspend.requested", "reason": "LOOP_DETECTED",
                                                    "fingerprint": v.fingerprint, "count": v.count, "run_id": run_id},
                                           fencing_token=task.data.get("lease_token")))
        except AsmhError:
            pass                                       # logged by the engine (request.rejected); the call is denied
