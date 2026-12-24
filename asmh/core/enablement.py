"""Runtime enablement of later-phase capabilities (owner review 2026-12-12 item 5; risk R31).

Directory rules in CI are not enough: every state change goes through `TransitionEngine._write_entity`, and this
module is consulted there, so the API, the scheduler, planner proposals, lifecycle effects and side-effect intents all
fail closed in the same way. Until the phase that delivers each capability's mandatory controls (and closes its R31
obligations) is authorised and implemented, the engine refuses:

* any release entity (C15, phase 4);
* side-effect intents that release, deploy, roll back or publish (C15, phase 4);
* moving a project into RELEASE (phase 4) or OPERATIONS (C16, phase 6);
* leasing an OPERATIONS task (incident and maintenance work, C16, phase 6); such tasks may be recorded but never run.

The OutboxDispatcher re-checks the subject of every outbox effect before performing it (`subject_refusal`), so an
effect recorded earlier is never performed for a subject that is now refused.
`RUNTIME_PHASE` is raised only by a reviewed code change when a phase is authorised. A TransitionEngine built with a
higher `enabled_phase` exists only for contract tests of later-phase machines; no module under asmh/ may pass it
(checked by tests/dev/test_enablement.py).
"""
from __future__ import annotations

from typing import Any, Mapping

RUNTIME_PHASE = 2          # CR-0047: phase 2 enabled by the owner, on the phase 2 branch until phase 1 is accepted
OPERATIONS_RUN_STATES = ("LEASED", "RUNNING", "VERIFYING", "SUSPENDED")   # an OPERATIONS task holding or past a lease
RELEASE_INTENTS = ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "PUBLISH")
DISABLED = {                       # capability -> (phase that enables it, what it is)
    "release": (4, "release entities (C15)"),
    "release_intent": (4, "release, deploy, rollback and publish side effects (C15)"),
    "project_release": (4, "project state RELEASE"),
    "project_operations": (6, "project state OPERATIONS (C16)"),
    "operations_lease": (6, "running OPERATIONS tasks (incidents, maintenance; C16)"),
}


def refusal(entity_type: str, state: str, data: Mapping[str, Any], previous_state: str | None,
            enabled_phase: int = RUNTIME_PHASE, previous: Mapping[str, Any] | None = None,
            entity_id: str | None = None) -> str | None:
    """The reason this write is refused at `enabled_phase`, or None. `previous`: the entity's data as committed before
    this write (None: a new entity, or unknown: the data rule then treats every class it names as admitted now).
    `entity_id`: the entity written (the data rule's K2 transition scope admits exactly its own entity)."""
    def off(cap: str) -> str | None:
        phase, what = DISABLED[cap]
        return None if enabled_phase >= phase else f"{what} is disabled until phase {phase} (R31; runtime phase " \
                                                     f"{enabled_phase})"
    if entity_type == "release":
        return off("release")
    if entity_type == "side_effect_intent" and data.get("kind") in RELEASE_INTENTS:
        return off("release_intent")
    # Every write is checked, not only state changes (mid-phase review A07): a same-state update (record_data, an
    # effect's put_entity) can neither keep a project in RELEASE/OPERATIONS nor turn a leased task into OPERATIONS.
    if entity_type == "project":
        if state == "RELEASE":
            return off("project_release")
        if state == "OPERATIONS":
            return off("project_operations")
    if entity_type == "task" and data.get("kind") == "OPERATIONS" and state in OPERATIONS_RUN_STATES:
        return off("operations_lease")
    # checkpoint 27 CP26-02 (CR-0025): the phase's data-admission profile, on every write (no task records a refused
    # class; a project's data admission is written once, with an admitted provenance)
    from asmh.core.data_admission import data_refusal
    return data_refusal(entity_type, data, previous_state, enabled_phase, previous=previous, entity_id=entity_id)


def subject_refusal(entity_type: str | None, entity: Any, enabled_phase: int = RUNTIME_PHASE) -> str | None:
    """Re-check an existing entity as it is NOW (before an outbox effect is performed for it): the reason it may not
    be acted on at `enabled_phase`, or None. `entity` is a projection (state, data) or None."""
    if not entity_type or entity is None:
        return None
    # the entity as committed: nothing is written, so it adds no data class (checkpoint 28 cold review D1)
    return refusal(entity_type, entity.state, entity.data, entity.state, enabled_phase, previous=entity.data)
