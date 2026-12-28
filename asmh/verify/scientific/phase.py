"""The phase gate of level 3 research (paper-to-code and scientific replay): refuse, by name, below runtime phase 5."""
from __future__ import annotations

from asmh.core.api import Unavailable

PHASE = 5


def require_phase(phase: int, operation: str, story: str) -> None:
    """`phase` is the runtime phase the service was composed with (asmh/core/enablement.py RUNTIME_PHASE; only a contract test passes another)."""
    if phase < PHASE:
        raise Unavailable(f"{operation} ({story}) is phase {PHASE} work: phase {PHASE} is not enabled (runtime phase {phase})",
                          operation=operation, story=story, phase=PHASE)
