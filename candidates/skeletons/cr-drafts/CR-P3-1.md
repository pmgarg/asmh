# CR-P3-1 - Stakeholder map in the discovery report (DRAFT for owner review)

* Story S3.2.1 (FR-RQ-05); LLD C06.7 "Stakeholder map in the discovery report: classes (end user, administrator,
  support, security, operations, compliance, integrators) with concerns, each marked CONSULTED, SIMULATED or
  NOT_APPLICABLE with a reason". Phase 1 for the map and the review job, phase 3 for simulated personas.

## Gap
`artifacts/discovery-report.schema.json` (schema_version 1.0.0-draft.3) has `stakeholders[]` = {id, role, interest,
influence, contact_ref} and `additionalProperties: false`. There is no place for the class, the mark or the reason, so
the C06.7 rule "a simulated persona never satisfies a CONSULTED mark" cannot be recorded or checked on the approved
report.

## Proposed change (recommended)
K5 overlay on the discovery report (new schema_version), adding optional `stakeholder_map[]`:
`{class: enum(7 classes), concerns: [string], mark: CONSULTED|SIMULATED|NOT_APPLICABLE, reason: string (required unless
CONSULTED), consultation_ref: id (required for CONSULTED; a consultation record answered by a human)}`.
Required from phase 3 for new reports (phase 1 and 2 reports stay valid). Check implemented as
`asmh.discovery.report.stakeholder_map_problems` (groundwork, not wired).

## Alternatives
* A separate typed record bound to the report digest: two records and two digests for one approval; rejected as more
  moving parts.
* Leave it out: C06.7 stays unverifiable; not acceptable for phase 3 exit.

## Impact
Schema overlay + generated models (A), C's intake accepts the new version, DISCOVERY approval shows the map. No state
machine change.
