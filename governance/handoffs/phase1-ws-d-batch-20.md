# Phase 1, workstream D, batch 20: S1.9.1 verification end to end on the composed control plane

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-20` = batch 19 (14004e4, on main 25d8301) +
this batch. No PR.

`tests/dev/test_verify_composed.py` (new, D-owned): A's `ControlPlane.verification()` builds D's VerificationController
over the real `VerifierService` + isolated `DockerExecutor`; B's synthetic-key SigningService, EvidenceProducer and the
project-scoped EvidenceStore hold the evidence; the protected test is BLACK_BOX (candidate service on a per-run
internal network, driven by the controller's driver container), so the evidence is CONTROLLER_OBSERVED.

| Test | Shows |
|---|---|
| `test_s1_9_1_composed_verification_produces_t12_from_signed_current_evidence` | verify_task records the obligation set as the controller after signed evidence is appended; composed T12 (B's evidence_current_signed + D's obligation guards) moves the task to SUCCEEDED |
| `test_s1_9_1_composed_failing_candidate_is_refused_t12_and_goes_t13_with_a_defect_report` | FAIL evidence: T12 refused (mandatory_obligations_pass); T13 refused until cp.defects delivers the report, then FAILED_RETRYABLE |
| `test_s1_9_1_composed_revoked_evidence_never_satisfies_t12` | a revocation in B's store after recording: T12 refused (evidence_current_signed) |
| `test_s1_9_1_composed_stop_lets_t19_cancel_and_refuses_later_results` | T19 refused until the controller's stop is recorded; a result for the stopped run is refused; T19 -> CANCELLED |

Ledger: S1.9.1 IN_PROGRESS -> IMPLEMENTED (COMPONENT; the B signing, minimal-flow and T12-producer integration items
exercised; open: C passes project_id to order_review through the composed ReviewJobService, A's cancel path calls
stop before T19). S1.9.5 RECOVERY_GUARDS item exercised (composed T14/T15; S1.9.5 stays IN_PROGRESS for the owner's
AT-FR-VR-08 accuracy threshold).

## Addendum: K5 failure classes in replan routing (S1.9.5)

`asmh/verify/recovery.py` REPLAN_FAILURE_CLASSES now also holds the K5 failureClass names of the LLD C03.5 rows that
end INVALIDATED + replan (REQUIREMENT_MISUNDERSTANDING, MISSING_INFORMATION; ARCHITECTURAL_LIMIT and
INCOMPATIBLE_DEPENDENCY were already shared), so an undiagnosed K5 run-result failure routes to T16 through replan_class
(found by C/A, same fix as ws-a-core 956df11). Test: `test_verify_recovery.py::test_k5_failure_classes_of_c03_5_replan_rows_route_to_t16_without_a_diagnosis`.
