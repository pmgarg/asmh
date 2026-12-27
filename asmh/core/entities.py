"""K5 core entities on write and their version history (S1.12.1; FR-DT-01; LLD-0.2, LLD-0.5, C02.2, C18.1; K5 entities/).

FR-DT-01: the harness stores the v1.0 core entities as versioned records that validate against the K5 schemas; every
update creates a new version and keeps prior versions.

* **Validation on write.** Every write of a core entity goes through the transition engine (`TransitionEngine.
  _write_entity` and `_apply`, the only writers of projections). Before the event is appended, the engine maps the
  after-state to its K5 record (`k5_record`) and validates it against the entity's K5 schema (`problems`: the frozen
  schema, or the owner-approved overlay derived from it for execution runs, approvals and waivers). A
  record that does not conform is refused with `EntitySchemaViolation` (400): the transaction rolls back (nothing is
  committed) and the refusal is logged as a `request.rejected` event in a separate transaction.
* **The K5 record of a projection.** A projection is `(entity_type, entity_id, state, version, data)`. Its K5 record is
  the K5 properties of `data` plus the header the store owns: `id` is the entity id, `version` the entity version (the
  committed-change counter of LLD-0.2; a requirement's K5 `version` is its content version, see asmh.req.records) and
  the lifecycle state (`state`, or `lifecycle_state` for a project) is the projection state. Keys of `data` that are
  not K5 properties are the controller's bookkeeping (lease tokens, run links, escalation generations, ...); they are
  never part of the K5 record and are listed in no schema, so a K5 field written under another name is NOT accepted
  through them: the K5 record then lacks the required field and the write is refused.
* **Approved overlays.** An owner-approved change request that derives a schema from a frozen one (e.g. CR-0012 for
  an approval decided by the evaluation operator) is applied by the module that owns it, registered on the engine as
  an overlay for that entity type; an overlay answers None for a record it does not cover (the frozen schema then
  decides).
* **Version history.** `StateStore.entity_history(entity_type, entity_id)` and `StateStore.entity_version(...)` read
  every committed version of an entity from the durable store (the hash-chained event log, where each version's
  after-state is recorded), for the in-memory and the SQLite store alike. The history is complete or refused: versions
  must run 1..n without a gap or a repeat, and the last one must be the live projection.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Callable, Mapping

from asmh.core.frozen import FrozenDict, thaw
from asmh.core.interfaces import ValidationError

# K5 entities/ (design/baseline/05-contracts/K5-schemas.md "Entities (v1.0 data model, unchanged)") by the entity type
# their projection has in the state store: K2 machines by machine name, the entities without a K2 lifecycle as
# controller records (`record:<type>`, TransitionEngine.put_record). Verification evidence and artifacts live in their
# own append-only stores (asmh.thread), which validate them on write (K3 section 2, LLD C18.1).
CORE_ENTITY_SCHEMAS: Mapping[str, str] = {
    "project": "entities/project.schema.json",
    "task": "entities/task.schema.json",
    "execution_run": "entities/execution-run.schema.json",
    "requirement": "entities/requirement.schema.json",
    "approval": "entities/approval.schema.json",
    "waiver": "entities/approval.schema.json",
    "release": "entities/release.schema.json",
    "record:architecture_decision": "entities/architecture-decision.schema.json",
    "record:component": "entities/component.schema.json",
    "record:constraint": "entities/constraint.schema.json",
    "record:defect_report": "entities/defect-report.schema.json",
    "record:deployment": "entities/deployment.schema.json",
    "record:incident": "entities/incident.schema.json",
    "record:organization_policy": "entities/organization-policy.schema.json",
    "record:research_evidence": "entities/research-evidence.schema.json",
}

# The K5 data class a new core entity records when the writer names none and no data-class policy is composed (the
# same classes as the plane's policy, asmh.security data_protection MACHINE_CLASSES, NFR-PR-01).
DEFAULT_DATA_CLASS: Mapping[str, str] = {"project": "SPEC", "task": "SPEC", "requirement": "SPEC",
                                         "execution_run": "EVIDENCE_AUDIT", "approval": "EVIDENCE_AUDIT",
                                         "waiver": "EVIDENCE_AUDIT", "release": "EVIDENCE_AUDIT"}

# The K5 property that carries the projection's lifecycle state, per K2 machine.
STATE_FIELD: Mapping[str, str] = {"project": "lifecycle_state"}

# Owner decision 4 (2026-12-23; the drafted fix cp24-CR-DRAFT-DT-01 item 1 option A plus item 2, CR record CR-0039 on
# the governance branch): the K5 patch-overlay set asmh/core/overlays/CR-0039.k5-required-when.json, applied by the
# schema loader (asmh.schemas.overlays.k5_with_overlays), replaces the checkpoint 24 interim (PENDING_CR_REQUIRED: five
# run fields and a DENIED waiver's approver left unenforced). The engine validates these entity types against the
# derived schema, never against the frozen one:
# 1. execution_run: runtime, model, policy_bundle, config_digest and context_bundle_digest are required once the run
#    has started (RUNNING, SUSPENDED, RESUMING, COMPLETED: reachable only through R04, the runtime's start
#    acknowledgement), not in REQUESTED/NEGOTIATING/STARTING/REJECTED or a CANCELLED/EXPIRED run that never started.
#    The control plane's R04 state recorder records them (ControlPlane._run_start_fields).
# 2. approval / waiver (one K5 table): a waiver DENIED by the fixed rule (K2 W02 rule.non_waivable) records
#    `denial_rule` (enum [non_waivable]) and decided_at instead of a human approver; a rule never stands beside an
#    approver, on an approval or in another state.
ENTITY_OVERLAY_SCHEMAS: Mapping[str, str] = {
    "execution_run": "entities/execution-run.cr-0039.schema.json",
    "approval": "entities/approval.cr-0039.schema.json",
    "waiver": "entities/approval.cr-0039.schema.json",
}
ENTITY_OVERLAY_DECISION = "owner decision 4 (2026-12-23), CR-0039"

Overlay = Callable[[str, Mapping[str, Any]], "list[str] | None"]


class EntitySchemaViolation(ValidationError):
    """A core-entity write whose K5 record does not conform to its K5 schema (FR-DT-01). Nothing is committed."""


def _schemas():
    # K5 schema registry with the owner-approved overlays (the shared `schemas` package, LLD-0.1): the frozen schemas
    # unchanged under their own keys, each derived schema under its overlay key
    from asmh.schemas.overlays import k5_with_overlays
    return k5_with_overlays()


def schema_key(entity_type: str) -> str:
    """The K5 schema an entity type's records are validated against: its approved overlay, else its frozen schema."""
    return ENTITY_OVERLAY_SCHEMAS.get(entity_type) or CORE_ENTITY_SCHEMAS[entity_type]


@lru_cache(maxsize=None)
def k5_properties(entity_type: str) -> frozenset[str]:
    return frozenset(_schemas().schema(schema_key(entity_type))["properties"])


def is_core_entity(entity_type: str) -> bool:
    return entity_type in CORE_ENTITY_SCHEMAS


def _nested_k5(entity_type: str, rec: dict[str, Any]) -> dict[str, Any]:
    """K5 sub-records whose controller data carries extra bookkeeping keys, reduced to their K5 properties (the
    requirement's `derived_from`, as asmh.req.records.entity_view always did)."""
    if entity_type == "requirement" and isinstance(rec.get("derived_from"), Mapping):
        df = _schemas().schema(CORE_ENTITY_SCHEMAS["requirement"])["properties"]["derived_from"]["properties"]
        rec["derived_from"] = {k: v for k, v in rec["derived_from"].items() if k in df}
    return rec


def k5_record(entity_type: str, entity_id: str, state: str, version: int, data: Mapping[str, Any]) -> dict[str, Any]:
    """The K5 record of a core-entity projection (see the module doc)."""
    if not is_core_entity(entity_type):
        raise ValidationError(f"{entity_type!r} is not a K5 core entity")
    props = k5_properties(entity_type)
    d = thaw(data) if isinstance(data, (FrozenDict, Mapping)) else {}
    rec = {k: d[k] for k in props if k in d}
    if entity_type.startswith("record:"):
        # a controller record IS the K5 record its writer built (its own id, version and state fields)
        rec.setdefault("id", entity_id)
        rec.setdefault("version", version)
        return _nested_k5(entity_type, rec)
    rec["id"] = entity_id
    if not (entity_type == "requirement" and "version" in d):
        rec["version"] = version
    field = STATE_FIELD.get(entity_type, "state")
    if field in props:
        rec[field] = state
    return _nested_k5(entity_type, rec)


def problems(entity_type: str, record: Mapping[str, Any], *, overlays: Mapping[str, Overlay] | None = None
             ) -> list[str]:
    """K5 violations of `record` (a K5 record of `entity_type`); empty = conforms. An approved overlay registered for
    the entity type decides a record it covers."""
    ov = (overlays or {}).get(entity_type)
    if ov is not None:
        found = ov(entity_type, record)
        if found is not None:
            return list(found)
    return [f"{i.pointer or '/'}: {i.message}" for i in _schemas().issues(schema_key(entity_type), dict(record))]


def check_write(entity_type: str, entity_id: str, state: str, version: int, data: Mapping[str, Any], *,
                overlays: Mapping[str, Overlay] | None = None) -> None:
    """Refuse (EntitySchemaViolation) a core-entity write whose K5 record does not conform. Other types pass."""
    if not is_core_entity(entity_type):
        return
    rec = k5_record(entity_type, entity_id, state, version, data)
    found = problems(entity_type, rec, overlays=overlays)
    if found:
        raise EntitySchemaViolation(
            f"{entity_type} {entity_id} v{version} does not conform to K5 {schema_key(entity_type)} "
            f"({len(found)} issue(s): {'; '.join(found[:3])}): nothing committed (FR-DT-01)", entity_type=entity_type, entity_id=entity_id,
            version=version, schema=schema_key(entity_type), issues=found[:20])


@dataclass(frozen=True)
class EntityVersion:
    """One committed version of an entity, as the event log recorded it."""
    entity_type: str
    entity_id: str
    version: int
    state: str
    data: FrozenDict
    seq: int
    event_id: str
    event_type: str
    ts: str
    actor: FrozenDict

    def as_dict(self) -> dict[str, Any]:
        return {"entity_type": self.entity_type, "entity_id": self.entity_id, "version": self.version,
                "state": self.state, "data": thaw(self.data), "seq": self.seq, "event_id": self.event_id,
                "event_type": self.event_type, "ts": self.ts, "actor": thaw(self.actor)}

    def k5(self) -> dict[str, Any]:
        """This version's K5 record (core entities only)."""
        return k5_record(self.entity_type, self.entity_id, self.state, self.version, self.data)


__all__ = ["CORE_ENTITY_SCHEMAS", "DEFAULT_DATA_CLASS", "ENTITY_OVERLAY_DECISION", "ENTITY_OVERLAY_SCHEMAS",
           "EntitySchemaViolation", "EntityVersion", "STATE_FIELD", "check_write", "is_core_entity", "k5_properties",
           "k5_record", "problems", "schema_key"]
