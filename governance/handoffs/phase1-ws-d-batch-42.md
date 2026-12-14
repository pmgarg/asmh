# Phase 1 workstream D, batch 42: checkpoint 16 review CP16-01 (producer side), complete verification history

Branch `phase1/ws-d-batch-42` on main af97e7a. Frozen ref `phase1/ws-d-cp24`. Builder evidence, not acceptance.

## CP16-01 (section 8 fields)

| Field | Content |
|---|---|
| Finding ID | CP16-01 (P0), producer side (A owns the resolver in asmh/evals/results.py) |
| Root cause | `VerificationController.verify_task` (af97e7a flow.py:188-238) kept one mutable `task.verification_job` and overwrote it on every re-verification; a stopped, late-refused, raised or crashed execution left no own record; `SystemVerification.verify` recorded only successful runs. History could only be read from current projections. |
| Normative reference | NFR-SE-01; FR-VR-16; FR-EV-17; S1.9.7; S1.15.2; review CP16-01 "enumerate every applicable historical verification execution from authoritative committed records ... distinguish an attempt that never executed from an attempt that executed without evidence" |
| Implementation | `asmh/verify/attempts.py` (new): `start_attempt` l.37, `finish_attempt` l.48, `_problems` l.87, `attempts_of` l.117 (reads the hash-chained EVENT LOG, not projections), `job_attempt_problems` l.138, `recover_attempts` l.161. `asmh/verify/flow.py`: verify_task l.~200-234 (job slot, STARTED before the verifier call, NOT_EXECUTED only if the job record fails before the call), `_execute` l.236 (ABORTED on any exception/stop/late refusal with executor + evidence ids when known; EXECUTED before the task write), `recover` l.275, `work()` calls `recover` first. `asmh/verify/system.py`: verify l.112 (STARTED/ABORTED/EXECUTED), `recover` l.142, `work()` calls it. `asmh/verify/api.py` exports `attempts_of`, `job_attempt_problems`. task.verification_job and obligation_set carry `attempt_id`; record:system_verification carries `attempt_id`. |
| Record shape | `record:verification_attempt`, id `art_<ULID>` per attempt, actor asmh-verification-controller. v1 STARTED {subject {kind task|system_request, id}, run_id, candidate, started_at}. v2 (exactly one, put with expected_version=1): EXECUTED {executor, environment_digest = record_digest(executor), isolation = executor.isolation, evidence_ids, outcome, finished_at} / ABORTED {reason, finished_at [, executor, environment_digest, isolation, evidence_ids]} / NOT_EXECUTED {reason, finished_at}. `attempts_of` returns every version with its event actor and `problems` (versions not [1] or [1,2], non-controller actor, first not STARTED, terminal changed subject/run/candidate, EXECUTED without executor/evidence dict/outcome, environment digest or isolation not matching the recorded identity). |
| Production call path | ControlPlane.verification() -> VerificationController.work(pid) -> recover + verify_task -> verifier -> EvidencePublisher -> finish EXECUTED -> task record; SystemVerification.work(pid) likewise. A's resolver: attempts_of(engine, pid) + signed evidence (evidence_ids -> B's EvidenceStore; predicate environment_digest must equal the attempt's) + isolation_of. |
| Positive tests | tests/dev/test_verification_attempts.py: container attempt then MICROVM-labelled attempt both EXECUTED, distinct ids, isolations [CONTAINER_NOT_MICROVM, MICROVM], evidence ids, controller actor, job names the latest attempt (real Docker verifier, B's signed evidence). |
| Negative tests | same file: verifier raised mid-run -> ABORTED (not missing); failure before the verifier call -> NOT_EXECUTED and verifier never called; stopped job -> ABORTED; rewriting a terminal attempt -> Conflict "immutable"; duplicate id create -> Conflict; a forged third version by another actor with a wrong environment digest -> problems; a fabricated EXECUTED-first record -> "not STARTED"; an EXECUTED isolation that is not the identity's -> problem; job naming another task's attempt or a missing attempt -> flagged; terminal facts required. |
| Recovery tests | STARTED attempt from a crashed controller -> ABORTED by a restarted controller's recover (reason "recovery"), idempotent; retries are new attempts (3 distinct ids); recover never aborts an attempt this controller is running. |
| Detects the original defect | The 9 tests run against af97e7a (scratch worktree, same file): 9 failed (KeyError 'attempt_id' for the container-then-microVM history, no attempts_of / job_attempt_problems / recover / asmh.verify.attempts). On this branch: 9 passed. |
| Execution evidence | Local: test_verification_attempts 9/9; verify flow/system/lifecycle/composed/worker + structural + registers 193 passed; integration_flow, project_capabilities, build_jobs, merge_path_integrated, trial/result tests 292 passed. KVM is not affected (executor unchanged). CI: pending on the pushed commit. |
| Candidate | phase1/ws-d-cp24 (commit in the report to A) |
| Limitations | An attempt whose evidence was published but whose terminal write crashed is ABORTED without evidence_ids; the evidence itself is in B's store, so the resolver must also enumerate the store (A plans to). ABORTED covers "verifier called, may have launched": D cannot prove a non-launch inside the verifier, so it never claims NOT_EXECUTED there. The `isolation` string on task.verification_job is still not authenticated by itself. Product validation sessions (S1.18.x) are not attempts and still run on the Docker product sandbox. |
| Builder disposition | Correction submitted (producer side); closure needs A's resolver and the reviewer. |

## Section 7 sweep, workstream D lane (asmh/verify, asmh/gates, asmh/sched/integration, verification_jobs)

1. Caller data as authority: qualification (signed typed record, cp21), QA pre-attestation (SSH-signed, cp14), criteria
   coverage from the signed body only (cp18). Open: task.verification_job.isolation is an unauthenticated copy (readers
   must use signed evidence + isolation_of; stated in environments.py).
2. Projections instead of history: fixed here for verification executions. Gate state (record:gate_status) is latest
   only, with history in the event log; integration baselines are append-only records (latest_verified_baseline).
3. Mutable authenticated records: verify_typed_record returns copies; no D type returns a frozen dataclass holding
   mutable authenticated data (checked qualification, typed_records, environments, attempts).
4. Signatures without semantics: qualification_problems checks status, version, isolation, executor identity, suite
   kind and approved digest after the signature.
5. Missing context -> ALLOW: registers STR-11..13 AST scan (tests/dev/test_registers.py) covers verify/gates/sched/
   integration; merge_checks defaults fail closed; qa_signers default refuses; verification_executor never downgrades
   a configured microVM.
6. Alternate paths: `qualification.run_suite` runs the verifier outside the controller (no attempts; its result is
   only usable through sign_result + qualification_problems). Product validation runs in the Docker product sandbox,
   not a microVM (open gap, S1.18.x).
7. Crash windows: STARTED before the verifier call; recover() on every work pass; evidence-before-EXECUTED window
   (limitation above). Integration side effects use A's intents (unreconciled_intents binding, cp17).
8. Declared vs observed: isolation comes from the host executor plan with booted artefacts re-hashed (cp23); in-process
   evidence is CANDIDATE_REPORTED, only black-box evidence is CONTROLLER_OBSERVED.
9. Fixtures in production paths: none found. Test doubles (LabelledExecutor, FakeFirecrackerVsock, BlockingVerifier,
   synthetic suites) live in tests/dev only; PUBLIC_DEV suites never qualify.
10. Traceability: ledger entries per story with code refs, acceptance tests, handoffs.

Disconnected / placeholder / drift in the lane: S1.18.x product validation on Docker (not microVM); S1.18.3 browser
image needs A's CI build step; S1.9.6 level 4 (semantic judge) routes to HUMAN_REVIEW until phase 4 (calibrated_judge);
gates G01-G06 are realised as record:gate_status (LLD-0.2 has no gate id prefix; no CR raised).

## Story status for the register

- S1.9.5 IN_PROGRESS: AT-FR-VR-08 recovery accuracy threshold was never set in phase 0 (owner decision); recovery
  guards and bounded UNKNOWN re-diagnosis implemented and exercised.
- S1.9.6 IN_PROGRESS: level 3 mutation testing enforced; level 4 needs the phase 4 calibrated judge (HUMAN_REVIEW now).
- S1.9.7 IMPLEMENTED: microVM executor ran on KVM (49205593910, 49205594014 on a7c2d94; CP15-08 cells 49213937830 on
  ebaa5a8; checkpoint 16 49221149155 on c8edf41); this batch adds the attempt history; exact-commit CI to record.
- S1.9.9 IN_PROGRESS: signed qualification + isolation enforced; the owner-run Z6 held-out suite under MICROVM is the
  missing evidence (owner material, never given to the builder).
