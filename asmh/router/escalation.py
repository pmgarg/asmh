"""Model escalation on repeated failure (S5.1.2; LLD C05.1 phase 5 paragraph, C05.2; FR-MR-02).

PHASE 5 SKELETON: every operation refuses (asmh/router/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

After 2 consecutive failures of the same recovery class (C13.10 label; TBC), pick the next entry of the task type's
fallback list that the task's data-class provider allowlist and model needs (C05.2) allow. Never a disallowed
provider (AT-FR-MR-02). No branching on provider names outside adapters/ and security/gateway/ (C05.2 CI rule).
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.router._skeleton import refuse

PHASE = 5
STORIES = ("S5.1.2",)
RECORDS = ("artifacts/model-profile.schema.json",)
OPERATIONS = ("escalate",)


def escalate(table: Mapping[str, Any], *, task_type: str, data_classes: Sequence[str],
             failures: Sequence[Mapping[str, Any]], current: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return the next pinned route after repeated same-class failures; refuse when no allowed entry remains."""
    refuse(__name__, "escalate", "S5.1.2", PHASE)
