"""Runtime enablement of later-phase capabilities (owner review 2026-12-12 item 5; risk R31).

Directory rules in CI are not enough: every state change goes through `TransitionEngine._write_entity`, and this
module is consulted there, so the API, the scheduler, planner proposals, lifecycle effects and side-effect intents all
fail closed in the same way. Until the phase that delivers each capability's mandatory controls (and closes its R31
obligations) is authorised and implemented, the engine refuses:

* any release entity (C15, phase 4);
* side-effect intents that release, deploy, roll back or publish (C15, phase 4);
* moving a project into RELEASE (phase 4) or OPERATIONS (C16, phase 6);
* leasing an OPERATIONS task (incident and maintenance work, C16, phase 6); such tasks may be recorded but never run.

`RUNTIME_PHASE` is raised only by a reviewed code change when a phase is authorised. A TransitionEngine built with a
higher `enabled_phase` exists only for contract tests of later-phase machines; no module under asmh/ may pass it
(checked by tests/dev/test_enablement.py).
"""
from __future__ import annotations

from typing import Any, Mapping

RUNTIME_PHASE = 1
RELEASE_INTENTS = ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "PUBLISH")
DISABLED = {                       # capability -> (phase that enables it, what it is)
    "release": (4, "release entities (C15)"),
    "release_intent": (4, "release, deploy, rollback and publish side effects (C15)"),
    "project_release": (4, "project state RELEASE"),
    "project_operations": (6, "project state OPERATIONS (C16)"),
    "operations_lease": (6, "running OPERATIONS tasks (incidents, maintenance; C16)"),
}


def refusal(entity_type: str, state: str, data: Mapping[str, Any], previous_state: str | None,
            enabled_phase: int = RUNTIME_PHASE) -> str | None:
    """The reason this write is refused at `enabled_phase`, or None."""
    def off(cap: str) -> str | None:
        phase, what = DISABLED[cap]
        return None if enabled_phase >= phase else f"{what} is disabled until phase {phase} (R31; runtime phase " \
                                                     f"{enabled_phase})"
    if entity_type == "release":
        return off("release")
    if entity_type == "side_effect_intent" and data.get("kind") in RELEASE_INTENTS:
        return off("release_intent")
    if entity_type == "project" and state != previous_state:
        if state == "RELEASE":
            return off("project_release")
        if state == "OPERATIONS":
            return off("project_operations")
    if entity_type == "task" and data.get("kind") == "OPERATIONS" and state in ("LEASED", "RUNNING") \
            and state != previous_state:
        return off("operations_lease")
    return None
