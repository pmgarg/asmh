"""Fail-closed refusal for later-phase modules of this package (skeleton workstream S-2).

`refuse` is the body of a skeleton operation: final signature and record types, no behaviour, always raises
`Unavailable` (503, fail closed). `gate` guards an operation whose trusted rules are already ported: it refuses
exactly like a skeleton while the runtime phase (asmh/core/enablement.py RUNTIME_PHASE, raised only by a reviewed
change) is below the operation's phase. Later-phase modules are imported by nothing under asmh/ and exported by no
api.py; they count toward no acceptance criterion until their stories are accepted.
"""
from __future__ import annotations

from typing import NoReturn

from asmh.core.api import RUNTIME_PHASE, Unavailable


def refuse(module: str, operation: str, story: str, phase: int) -> NoReturn:
    raise Unavailable(f"{module}.{operation} ({story}) is phase {phase} work and refuses: phase {phase} is not "
                      f"enabled (runtime phase {RUNTIME_PHASE})", operation=operation, story=story,
                      phase=phase, skeleton=True)


def gate(module: str, operation: str, story: str, phase: int) -> None:
    if RUNTIME_PHASE < phase:
        refuse(module, operation, story, phase)
