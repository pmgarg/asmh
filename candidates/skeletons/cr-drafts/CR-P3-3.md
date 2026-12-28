# CR-P3-3 - Knowledge lifecycle fields and kinds (DRAFT for owner review)

* Story S3.3.1 (FR-KN-03); LLD C20.1: eight kinds (DECISION, CONVENTION, LESSON, PATTERN, ANTI_PATTERN,
  FAILED_APPROACH, COMPATIBILITY, DOMAIN_FACT), evidence reference, freshness date, status PROPOSED, VERIFIED,
  SUPERSEDED, RETIRED; superseded never edited; stale entries not served.

## Gap
`proposals/memory-propose.schema.json` allows entry_kind DECISION, CONVENTION, LESSON only and has no evidence,
freshness, status, bound versions or supersedes. C20.1 gives no default freshness window.

## Proposed change (recommended)
1. Overlay extending `entry_kind` to the eight C20.1 kinds and adding optional `bound_versions` (name@version, for
   COMPATIBILITY) and `supersedes` (entry id of the same project) to the proposal body.
2. Status, evidence_ref, fresh_until and history are NOT proposal fields: the control plane sets them on commit and on
   promotion (`record:knowledge_entry`), so an agent can never claim VERIFIED or extend freshness.
3. Freshness window: a knowledge-policy value (recommend 180 days; optimisable capability, tighten-only is not needed
   because staleness only reduces what is served).
4. Promotion bases: VERIFIED_RUN (PASS evidence of this project), ACCEPTED_ADR, HUMAN_APPROVAL; promoter is a human or
   the control plane, never an agent role.

Groundwork (not wired): `asmh.knowledge.lifecycle` over B's ProjectMemory; it validates proposals against the K5 schema
in force, so the overlay switches the new kinds on without code change.

## Impact
Overlay + models (A); B's ProjectMemory unchanged (it already delegates schema checks to K5); C's context builder reads
`serve()` instead of the raw memory read once phase 3 starts.
