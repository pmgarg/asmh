# Phase 1, workstream D, batch 21: verified baseline record for warm start; gate provider deferral

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-21`, on batch 20 d6d0c6a (= ref
`phase1/ws-d-cp8`). No PR.

## record:verified_baseline (S1.17.1, for C's S1.17.8 / FR-CX-05)

`IntegrationController(..., baseline=BaselineSources(config_digest, capability_register_digest, build_artifacts))`:
after `reconcile` finds MATCH (the merge is on the protected branch with the tested tree), `record_baseline` writes one
`record:verified_baseline` per merge as the integration controller (id from the MERGE intent ULID; a repeated reconcile
writes nothing new): project_id, `commit` (merge commit at the head of the target branch), `tree` (the integration-verified
merge tree), `verified_commit` (the candidate the signed gate evidence binds), target_branch, merge_request, intent,
config_digest, build_artifacts {ref: digest}, evidence (the binding's evidence ids), integration digest,
capability_register_digest, `sequence` (latest wins). `latest_verified_baseline(engine, project_id)` reads it.
No baseline before reconcile, none on MISMATCH, none without BaselineSources (composition decides).

Reader note for C: the evidence binds `verified_commit`, not the merge commit, so check evidence against
`verified_commit` and the checked-out commit's tree against `tree`.

Test: `test_integration_controller.py::test_reconciled_merge_records_the_projects_verified_baseline_once`.
S1.17.1 back to IMPLEMENTED until this commit's CI is recorded.

## Gate inputs provider (S1.11.2 / S1.11.3)

Agreed with A (2026-12-13): the release-state inputs provider reads the release entity, runtime-disabled in phase 1
(enablement, R31), so it is deferred to phase 4; the composed gate path is exercised by
`tests/dev/test_gates_composed.py` with test-supplied inputs. Ledger items carry `exercised` + `deferred`.
