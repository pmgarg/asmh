# Phase 1, workstream D, batch 18: threat model on the CR-0008 K5 schema (S1.17.4)

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-18`, on integration head 25e3db2
(checkpoint 5, contains batch 17 d2f98fe) merged with `governance/phase1-controls` ef246ad. No PR.

CR-0008 (owner approval 2026-12-12 19:52 UTC) makes the threat model a typed K5 artifact. The approved schema text is
`governance/change-requests/CR-0008.threat-model.schema.json` (design/ stays frozen).

| Change | Tests |
|---|---|
| `asmh/verify/contracts/threat-model.cr-0008.schema.json`: byte-identical packaged copy; `threat_model_problems` validates against it (its `../common.schema.json` refs resolve through the frozen K5 registry, K5 date-time/uri formats checked). The module's own `THREAT_MODEL_SCHEMA` is removed | `test_threat_model.py::test_packaged_schema_is_the_approved_cr_0008_text` (byte comparison with the governance file), `::test_the_k5_envelope_is_enforced` (artifact_type, schema_version, created_at format, produced_by, project_id, missing field, extra field) |
| `ThreatModelRegistry.submit`: `produced_by.principal` must be the submitter; a submitted model may not carry `review` (the registry records the review with role and separation-of-duties checks) | `::test_submitter_must_be_the_author_and_cannot_self_review` |

Records stay `record:threat_model`; the record digest (what SPEC approval binds) is now over the typed artifact.
Callers that build threat models must add the envelope (artifact_type ThreatModel, schema_version
1.0.0-draft.6+CR-0008, created_at, produced_by.principal = submitter).

## Checks run

* Full shared suite: 6,992 passed, 0 failures, 0 skipped (Docker runs included).
* Also merged: batch 17 a0d626c (defect-cap lifecycle test checks leakage with `leaks()`, not `str(rep)`).
