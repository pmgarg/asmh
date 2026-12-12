"""Loop detector and stuck caps (S1.8.3; FR-CX-03; LLD C12.3; P22 App C, P26 R18).

Fingerprint = sha256(tool name || canonical JSON of the arguments) over a sliding window of the last 20 calls.
The third identical fingerprint in the window queues a warning that is injected at the START of the next model turn
(warnings appended to tool output are ignored by models, P22 App C); the fourth suspends the run with reason
LOOP_DETECTED. Also suspended: 3 consecutive malformed model responses (MALFORMED_RESPONSES) and a run whose wall
clock exceeds its cap (WALL_CLOCK_CAP). The detector is deterministic code; no model call decides a loop.
"""
from __future__ import annotations

import hashlib
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.interfaces import canonical_json

WINDOW = 20
WARN_AT = 3
SUSPEND_AT = 4
MAX_MALFORMED = 3


@dataclass(frozen=True)
class LoopVerdict:
    action: str                 # CONTINUE | WARN | SUSPEND
    reason: str | None = None
    fingerprint: str | None = None
    count: int = 0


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
