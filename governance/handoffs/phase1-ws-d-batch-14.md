# Phase 1, workstream D, batch 14: A-B-D wiring on integration checkpoint 3

Status: wiring batch, builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-14`, based on checkpoint 3
(`phase1/ws-exit-integration` @ 7b5a129: gov de4ba78, A 014c538, B d653bff, C 9131ecc, D ea7a1d9, main 0713dac).
No PR (2026-12-12 process change). Story states are unchanged; the ledger's `integration_pending` items that this batch
wires now carry a `wired` entry (branch, code, tests). Every item keeps its `exercise` requirement: it is exercised in
the A-B-C-D integration checkpoint before phase 1 exit.

## What is wired

| Ledger item | Story | Implementation | Tests (evidence) |
|---|---|---|---|
| Signed per-criterion verification evidence (B EvidenceProducer + EvidenceStore) | S1.9.1 | `asmh/verify/signed_evidence.py` `EvidencePublisher`: one K5 verification-evidence record per obligation (worst level 2 result), signed as asmh-verification-controller, appended to B's store; returns obligation -> evidence id for `VerificationRun.observations` | `tests/dev/test_signed_evidence.py`: real verifier run (Docker) publishes records the store accepts; profile -> channel; STALE on a new requirement version; fail closed without a current requirement version or a scoped criterion id |
| Canaries for in-process results (LLD C13.3 CANARY_AND_COUNT) | S1.9.1 | `asmh/verify/service.py`: each in-process level 2 run gets a fresh-nonce canary file (one test must pass, one must fail); a missing or wrong canary makes the result UNVERIFIABLE (CANARY_MISMATCH); a failing protected test is FAIL whatever the canaries say | `tests/dev/test_signed_evidence.py::test_canaries_decide_whether_an_in_process_pass_counts`; the existing verifier, isolation and validation suites |
| Rubric citations from B's evidence store | S1.9.8 | `StoreHeldEvidence`: `evd_` references resolve only through the store (re-verified, status derived now); trace links and job inputs stay controller-held | `tests/dev/test_signed_evidence.py` (cite, wrong digest, unknown id, revoked, tampered row, failing evidence); STR-11 probe in `tests/dev/test_registers.py` |
| Waiver expiry job (A MaintenanceJobs) + `gate.evaluate` outbox owner | S1.11.2 | `asmh/gates/service.py` `GateService`: `expire_waivers` (W03 with B's command key `W03:<version>`, so B's `expire_due` and this job never double-expire), `register_jobs`, `handle` for `gate.evaluate` registered as C14.evaluator; gates evaluated from B's evidence store and the engine's waiver projections | `tests/dev/test_gate_service.py` (11): PASS from signed evidence with G04 recorded; PENDING; revoked -> FAIL; STALE + earlier candidates ignored; full waiver lifecycle W01 -> G06, job W03 -> G08 through the dispatcher; revoke -> G08; changed binds; non-waivable never waived; idempotent redelivery; fail-closed inputs; K2 edge rules |
| Shared approval binds | S1.11.3 | `asmh/gates/approvals.py` imports B's `binds_digest`; D's copy removed | `test_gate_readiness.py`, `test_approvals.py` |
| Source provenance on every protected-branch merge | S1.17.1 | `asmh/sched/integration/githost.py`: `SourceTrack` (B's SourceProvenanceLog + ProtectedBranchGuard); `MergeAdapter(host, source=...)` records provenance (gate evidence = the merge binding's evidence ids) and moves the branch only via `guarded_update`; a retry reuses the record. The controller's actor is now B's identity `asmh-integration-controller` | `tests/dev/test_integration_controller.py` (24): merge positive checks the record and the guard; adapter refuses without a source track; no gate evidence -> branch unmoved; update without controller provenance refused; a builder cannot write provenance |
| SPEC binds in canonical form | S1.17.4 | `threat_model.spec_binds` returns `{"artifact_digests": [digest]}` | `test_threat_model.py::test_spec_binds_compose_with_the_shared_canonical_binds` |

New `integration_pending` items for A (composition root): register `GateService` with the outbox dispatcher and
MaintenanceJobs and give it its inputs provider (S1.11.2); build `MergeAdapter` with `SourceTrack.for_host` (S1.17.1).

## Notes for the reviewer

* Where gate state lives. K5 keeps a gate's state inside its subject (`release.gates[]`) and LLD-0.2 has no id prefix
  for a gate, so a gate cannot be an engine entity of its own (an event needs a K5 id). `GateService` stores the gates of
  one subject as one controller record `record:gate_status` keyed by the subject id (merge request `art_` now, release
  `rel_` from phase 4), with the K2 gate transitions of each change in the record. The events are `entity.versioned`, not
  `gate.state_changed`. If the owner wants gate entities in the gate machine, that needs an id prefix: a change request.
* Waivers stay unauthorised until C14: the waiver lifecycle tests enable W01 only as a contract test, as B's tests do.
* The broken-verifier model in `test_verifier_validation.py` now keeps the canaries' real outcomes, so it still models a
  bug only verifier validation can catch (a report without canaries is now UNVERIFIABLE by itself).
* New trusted readers registered (S1.17.14): `gates.service:StoreEvidence`, `verify.signed_evidence:StoreHeldEvidence`.

## Checks run

* New and touched suites: `test_gate_service.py` 11, `test_signed_evidence.py` 8, `test_integration_controller.py` 24,
  verifier service, isolation and validation 73, `test_registers.py` 51, rubrics, threat model, gate readiness, approvals.
* Full shared suite (`tools/run_tests.py`): 6,589 passed, 0 failures; its 9 skips were A's `test_reviewer_ed25519.py`
  (ssh-keygen missing in this container); after installing OpenSSH those 9 passed, so 6,598 tests, 0 failures, 0 skips.
  pyflakes clean on D's code, import contract kept, gate state writers PASS, plan check PASS, protected paths unchanged.
