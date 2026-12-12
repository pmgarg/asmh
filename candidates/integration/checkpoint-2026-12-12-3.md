# Integration checkpoint 3 (2026-12-12, ~14:45 UTC) - builder evidence, NOT acceptance

Composition (base origin/governance/phase1-controls, workstream stack tops merged, then origin/main; no code conflicts):

| Input | Commit |
|---|---|
| base governance/phase1-controls | de4ba78 |
| A phase1/ws-a-core (MaintenanceJobs) | 014c538 |
| B phase1/ws-b-policy (batch 06-07 incl. privacy, restore, admission) | d653bff |
| C phase1/ws-c-api (C1-C7, API/CLI/OTel) | 9131ecc |
| D phase1/ws-d-batch-13 (verify, gates, integration controller, product validation, threat model) | ea7a1d9 |
| main (phase 0 incl. IR21, Ed25519, parallel trials) | 0713dac |

Result on the composed tree (`ASMH_REQUIRE_GRADER=1`, Docker grader + Pi image built locally): 6,574 tests.
First full run: 6,488 passed; 86 failed/errored only because the container's Docker daemon had stopped. With Docker
restarted the 14 affected files were re-run: 360 passed, 2 real failures (below), both fixed by their owners and
re-run green (`test_gate_evaluator.py`, `test_phase_plan.py`, `test_integration_flow.py`: 82 passed). Phase plan
check PASS, lint-imports PASS. Flow `tests/dev/test_integration_flow.py`: 23 tests over real A+B+C+D components.

## Findings this checkpoint

| # | Seam | Owner | Status |
|---|---|---|---|
| 1 | B and C both had `tests/dev/test_telemetry.py` (compose conflict) | B | fixed d653bff (renamed to test_telemetry_redaction.py); path_owners updated gov 86fac76 |
| 2 | D's FR-GT-02 checker flagged B's `NA = "NOT_APPLICABLE"` in asmh/security/admission.py (publisher-attestation fact, compared only) | D | fixed ea7a1d9: narrow reasoned OTHER_MEANINGS entry (general comparison exemption refused: it would let a module return the state) |
| 3 | `test_candidate_ready_needs_full_traceability` assumed S1.2.4 had no recorded candidate | A | fixed de4ba78 |

## Next checkpoint
D wiring batch on this commit: IntegrationController/MergeAdapter/VerifierService in the flow, B EvidenceProducer and
SourceProvenanceLog/guarded_update, MaintenanceJobs (B restore_drill + approvals expire_due, D waiver_expiry), C API
composition root, SPEC acknowledgements, D integration_pending items. Stand-ins left in the flow: see FLOW_STANDINS.
