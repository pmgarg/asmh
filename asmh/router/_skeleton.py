"""Fail-closed refusal for later-phase skeleton modules of this package (skeleton workstream S-2, 2026-12-14).

A skeleton operation has its final signature and record types but no behaviour: it always raises `Unavailable`
(503, fail closed) and never returns, so no caller can treat it as a pass. Skeleton modules are imported by nothing
under asmh/ and exported by no api.py; they count toward no acceptance criterion (AGENTS.md: a tracked stub).
"""
from __future__ import annotations

from typing import NoReturn

from asmh.core.api import Unavailable


def refuse(module: str, operation: str, story: str, phase: int) -> NoReturn:
    raise Unavailable(f"{module}.{operation} ({story}) is a phase {phase} skeleton and refuses: phase {phase} is not "
                      f"authorised and the operation is not implemented", operation=operation, story=story,
                      phase=phase, skeleton=True)
