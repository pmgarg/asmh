"""Public calls of the phase 5 parallel work (S5.1.1, S5.1.4, S5.4.3; FR-TG-04, FR-TG-09, FR-TG-14; LLD C03.7, C03.12).

PHASE 5 SKELETON: every operation refuses until its story's code replaces the body. The callers are the scheduler's guard
(`SchedulerGuards.write_lease_free`), the composition root and the proposal pipeline; nothing else decides who works beside whom.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE
from asmh.sched._skeleton import refuse

PHASE = 5
MAX_WORKERS = 2                # LLD C03.7: default 2 (TBC)

# (view, task projection) -> {"worktree": ref, "network": class, "database": where} of the worker the task would get; None: it is not
# known to be apart from the others, so it works alone
Isolation = Callable[[Any, Any], Mapping[str, str] | None]


class ParallelWriters:
    """The scheduler's question, asked inside the lease transaction (T03, `write_lease_free`): may `task` get a write lease beside
    `writers`, the build tasks that hold one now? One object per plane."""

    def __init__(self, *, isolation: Isolation, max_workers: int = MAX_WORKERS, enabled_phase: int = RUNTIME_PHASE):
        self.isolation, self.max_workers, self.enabled_phase = isolation, max_workers, enabled_phase

    def __call__(self, view: Any, task: Any, writers: Sequence[Any]) -> tuple[bool, str]:
        """(True, "") or (False, why). Reads committed state through `view` only and writes nothing. Below phase 5: always refused, the
        one-writer rule (FR-TG-03) as it is."""
        refuse(__name__, "ParallelWriters", "S5.1.4", PHASE)


def container_isolation(runtime: Any) -> Isolation:
    """The `isolation` port over the composed agent runtime (asmh.adapters.trial.PiTrial): its own checkout per task and the sandbox's
    network class."""
    refuse(__name__, "container_isolation", "S5.1.1", PHASE)


def coordination_committers(engine: Any, *, clock: Callable[[], Any], enabled_phase: int = RUNTIME_PHASE) -> dict[str, Callable[..., Any]]:
    """{"coordination_notice.submit": committer} for the proposal pipeline (S5.4.3; rests on CR-0150)."""
    refuse(__name__, "coordination_committers", "S5.4.3", PHASE)


__all__ = ["Isolation", "MAX_WORKERS", "ParallelWriters", "container_isolation", "coordination_committers"]
