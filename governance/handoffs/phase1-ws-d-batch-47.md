# Phase 1 workstream D, batch 47: checkpoint 18 corrections (CP18-07, policy 9.1 D part, owner point 8)

Branch `phase1/ws-d-batch-47` on main 869f81d. Frozen ref `phase1/ws-d-cp25`. Builder evidence, not acceptance.

## CP18-07: evidence bound to the exact verification attempt

| Field | Content |
|---|---|
| Finding | Two attempts with the same candidate, obligation and environment had interchangeable evidence: nothing in the signed record named the attempt. A missing source commit was not refused at the attempt. |
| Contract | K5 entities/verification-evidence has no attempt field (additionalProperties false). No CR: the binding uses the record `id` (prefix_ULID, opaque) and `obligation_id`, both signed. |
| Fix | `asmh/verify/attempts.py:52` `evidence_id_for(attempt_id, obligation_id)` = `evd_` + attempt ULID time part + first 80 bits of SHA-256("asmh-verification-evidence/1" \| attempt \| obligation) in Crockford base32. `EvidencePublisher.records/publish(attempt_id=)` gives every record that id; `VerificationController._execute` and `SystemVerification.verify` pass their attempt. One record per attempt and obligation (B's store refuses a second record with the same id). `_problems` (l.~165) flags an EXECUTED attempt whose evidence ids are not derived from it; `start_attempt` (l.92) refuses a candidate that is not a full 40-hex commit and `_problems` flags such a STARTED record. `evidence_attempt_problems(record, attempt)` (l.63) is the reader check: derived id, source commit == attempt candidate, environment digest == attempt's, listed by the attempt under that obligation. Exported from asmh.verify.api with `evidence_id_for`. |
| Tests | tests/dev/test_evidence_attempt_binding.py (6): two attempts of one task on the SAME commit (fixed git dates) and executor publish different evidence ids; each record passes for its own attempt and is refused for the other (swap both ways); an attempt claiming another attempt's evidence has problems; missing/short/upper-case candidates refused and a forged STARTED record flagged; another source commit, a missing source commit, another environment, no obligation all refused; a second publish of one attempt refused. |
| Kept | Duplicate-claim checks and executor validation (A's resolver), the Firecracker executor unchanged. Evidence published without an attempt (only direct publisher calls in tests) gets a random id and binds no attempt. |
| Affects A | `use` is now mandatory on QA register entries and attestation bodies, and attempt evidence ids are derived. Five A-owned test files need the patch at /mnt/project-files/sdlc-harness/impl/ws-d/batch-47-a-owned-tests.patch (test_qa_preattestation_signed, test_qa_signers, test_criteria_coverage: use=QUALIFIED; test_integration_flow:2184/2201-2203: use=DEVELOPMENT for the synthetic QA key; test_verification_history:224 assertion -> 'not bound to this attempt (CP18-07)'). Verified: with the patch, those files pass (34 + 29 trial tests). |

## Policy 9.1, D part: dependency-bearing build, verification and merge with B's composed controller

tests/dev/test_dependency_build_merge_composed.py (6, real parts: the plane's `ControlPlane.dependency_controller` and
`dependency_check_of` (B), D's VerifierService on the isolated Docker executor with `dependencies=controller.install`,
D's IntegrationController on a real Git host with A's engine/outbox/executor/reconciler): an admitted dependency is
installed by the controller, the product's own test imports it, the exact merge tree (with asmh.deps.json) is merged and
reconciled; without the installer the same candidate fails; a revoked admission fails verification; an admission
revoked after authorisation aborts the MERGE at I01; requirements.txt in the merge tree is refused; a build that tries
pip itself fails (executor `--network none`). Not yet: the trial plane composition (A) and B's KVM scenario
(tests/dev/kvm_dep_mediation.py, B) with evidence signed by the deployed signer.

## Owner point 8: QA credential use

| Field | Content |
|---|---|
| Requirement | "Synthetic QA credentials are technically restricted to development execution and cannot produce qualified evidence." (owner, 2026-12-15 01:41 UTC, relayed by A) |
| Fix | `asmh/verify/qa_signers.py`: `USES` (l.58); register entries need `use` QUALIFIED or DEVELOPMENT (l.103, no default); `register_entry(..., use=)`, `attestation_body(..., use=)` and CLI `prepare --use`; `verify_attestation(att, register, *, require_use=None)` (l.233-236): a key signs only bodies of its own use, and `require_use="QUALIFIED"` refuses DEVELOPMENT. `asmh/verify/manifest.py`: `register_preattested(require_use=)`; records store `attestation_use` and `attestation_key` (plain human path: UNSIGNED, None); `manifest_attestation(engine, pid)` (l.560) -> {use, key, digest, id, manifest_version} of the active manifest from committed state, UNSIGNED unless the stored attestation carries the same use and key. `asmh/verify/product_loop.py:157`: a project whose evaluation data has `registration` (the register-bound trial) requires QUALIFIED. |
| Tests | tests/dev/test_qa_signer_use.py (5): entry without use refused; DEVELOPMENT key on a QUALIFIED body and QUALIFIED key on a DEVELOPMENT body refused; DEVELOPMENT body under require_use QUALIFIED refused; registered trial refuses DEVELOPMENT and records QUALIFIED; development trial records DEVELOPMENT; plain path and a record claiming a use it does not carry read UNSIGNED. Existing D QA tests updated for the required `use`. |
| Affects A | tests/dev/test_integration_flow.py:2184 and :2202 call `register_entry` without `use` (10 trial tests fail until A adds `use="DEVELOPMENT"` there). The real QA register file needs `use` on each entry (owner). |

## CP18-08 evidence readiness (D)

See the report to A (production-path tests per CANDIDATE_READY story, open integration items). Stories changed here
(S1.9.1, S1.9.7, S1.17.1, S1.18.1) are IMPLEMENTED until CI of the exact commit.
