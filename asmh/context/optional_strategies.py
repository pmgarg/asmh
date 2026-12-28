"""Optional context strategies: dual memory, error-recovery hints, event-driven reminders (S5.1.5; LLD C12.4; FR-CX-04;
P04 §2.3, §3.2, App K; P22 App C).

PHASE 5 SKELETON: every operation refuses (asmh/context/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Each strategy sits under the optimisable key `context.strategy` and is off until an evaluation on the validation set
shows it helps. Dual memory: episodic summary regenerated every N turns (20, TBC) from the full event history (never
from the previous summary) plus the last K turns verbatim (8, TBC); C20 memory read through the bundle builder within
10% of the window (TBC). Hints: versioned texts keyed by the deterministic C13.10 diagnosis label, never chosen by the
agent, logged with hint id. Reminders: injected at the start of the next model turn (never into tool output);
objective, criteria and constraints re-pinned after each compaction; deduplicated and capped per run. All are
system-authored, marked as such and never written into durable memory.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.context._skeleton import refuse
from asmh.schemas.models.artifacts.diagnosis_schema import Diagnosis

PHASE = 5
STORIES = ("S5.1.5",)
RECORDS = ("artifacts/diagnosis.schema.json",)
OPERATIONS = ("dual_memory_bundle", "recovery_hint", "reminders")


def dual_memory_bundle(run_events: Sequence[Mapping[str, Any]], *, every_n: int = 20,
                       keep_k: int = 8) -> Mapping[str, Any]:
    """Return {episodic_summary, working_memory} for the next turn of a long run."""
    refuse(__name__, "dual_memory_bundle", "S5.1.5", PHASE)


def recovery_hint(diagnosis: Diagnosis, *, hints_version: str) -> Mapping[str, Any] | None:
    """Return the versioned hint for the diagnosed error class, or None."""
    refuse(__name__, "recovery_hint", "S5.1.5", PHASE)


def reminders(run_events: Sequence[Mapping[str, Any]], *, already_sent: Sequence[str]) -> list[Mapping[str, Any]]:
    """Return the deduplicated, capped reminders due at the start of the next model turn."""
    refuse(__name__, "reminders", "S5.1.5", PHASE)
