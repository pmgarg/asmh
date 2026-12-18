# Full phase 1 review: area `verify` (workstream D: asmh/verify, asmh/gates, asmh/sched/integration)

Reviewer: independent cold read of the checkpoint 22 candidate, `/tmp/w22-full` at `078be72` (read-only; `git status` is clean after the probes).
Probes: `/tmp/w22-full-probe/verify/` (with a `conftest.py` that re-exports `tests/dev/conftest.py`).
Run with: `cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-full-bt-verify /tmp/w22-full-probe/verify/`. Result: `8 passed in 13.68s`. Each probe asserts the defect, so a pass means the defect is present.

I followed the production path from `asmh/sched/integration/plane.py:verification_plane` on A's `ControlPlane`. That is how `QualifiedTrialRunner` composes it (`asmh/evals/production.py:292`). From there I checked:

- `VerificationController` (T12)
- `build_jobs`, `VerifierService`, `EvidencePublisher`
- `SystemVerification` (P10/P11/P12 readers)
- `merge_checks`, `IntegrationController`, `IntegrationWorker`, and the MERGE intent through A's `SideEffectExecutor` (I01)
- `ProductValidation.merge_check`
- `product_qualification`

I did not re-report the known items, or CP21-02's text-heuristic residual (C1-04).

## 1. Stories and requirements checked

| Story / req | Verdict | One line |
|---|---|---|
| S1.9.1 FR-VR-01/05/07/14/15 verifier service, frozen candidate, clean rebuild, L1/L2 | DEFECT | The composition, attempts, separation, late-result refusal and A08 re-resolution of evidence in the T12 guards are OK. But level 2 runs tests that are not usable for a PASS (Fverify-03). |
| S1.9.2 FR-VR-02/04/06/12 protected store, access log, critical-test review | DEFECT | The hash-chained, purpose-bound access log is OK. A critical test without a granted TEST_REVIEW still decides a PASS (Fverify-03, FR-VR-06). |
| S1.9.3 FR-VR-03/04 sanitizer and cap | OK (code) | Only product-side facts go into the report, which degrades to minimal when in doubt. The cap is persisted with an optimistic version. I did not run it against the eval suite. |
| S1.9.4 FR-VR-13 trajectory monitor | OK (code) / CANNOT TELL | Every completed builder run is audited (`asmh/adapters/runflow.py:546`). Speculation: a run that ends without a result is never audited. I did not probe the seven seeded behaviours. |
| S1.9.5 FR-VR-08 failure routing | OK (code) | T13/T10/REVERIFY routing follows the controller's own record. See Fverify-05 for the merge-tree path. |
| S1.9.6 FR-VR-05 L3/L4 | OK (code) | The mutation threshold comes from the policy floor. L4 falls back to a human review and is never a PASS by default. |
| S1.9.7 FR-VR-16 Z3 controller, isolation | CANNOT TELL | Covered by MICROVM_SESSION_GAP (known). |
| S1.9.8 FR-VR-17 rubrics | NOT COMPOSED | `rubric_score.submit` exists only when `scorer_of`/`judge_job_of` are supplied; production supplies neither. It is release-bound. |
| S1.9.9 FR-VR-19 validation suite | CANNOT TELL | Not reviewed. |
| S1.9.10 FR-VR-21 diagnosis | OK | Agents cannot submit RULE labels (`canonical_labels`). UNKNOWN leads only to DIAGNOSE or ESCALATE, never REPAIR. |
| S1.11.1 FR-GT-01/02 catalogue and pure evaluator | OK (component) | NOT_APPLICABLE comes only from the rule, and inputs are digested. `GateService` is not composed in production: `cp.gates` has no caller. |
| S1.11.2 FR-GT-03/04 non-waivable, expiry | OK (component) | W01 is disabled in phase 1. |
| S1.11.3 FR-GT-05/06 version-bound approvals, readiness | DEFECT (release-bound) | An approval whose binds are empty never goes stale (Fverify-06). |
| S1.16.3 FR-VR-22 VERIFICATION_JOB, ISO-5 | OK (code) | AUTH-4 is enforced at admission and in `order_verification_job`. Note: `authored_by.saw_candidate` is derived from the static profile, not from the observed mounts. |
| S1.16.4 FR-VR-23 expected obligations | OK | Missing obligations fail T12 and the merge. The expected set is the one recorded at verification time. |
| S1.17.1 FR-TG-12 integration controller, authorise, I01 | DEFECT | Refusal at I01 (Fverify-02a) and a crash between the intent and the AUTHORISED record (Fverify-02b) both leave a dead AUTHORISED request. |
| S1.17.4 FR-VR-28 threat model | CANNOT TELL | Not reviewed. |
| S1.17.6 FR-VR-29 test plan, Web/SaaS profile | CANNOT TELL | Not reviewed. |
| S1.17.12 FR-TG-15 exact merge tree | DEFECT (minor) | The J03 binding, moved-target handling and reconcile are OK. A verifier-side gap on the merge tree is treated as a candidate failure (Fverify-05). |
| S1.17.13 FR-VR-31 judge requalification and revocation | DEFECT (phase-gated) | A revocation is not seen by another registry instance (Fverify-04). |
| S1.17.14 FR-SM-16 registers | CANNOT TELL | Not reviewed. |
| S1.18.1 / S1.18.2 / S1.18.3 product runtime, sandbox, journeys | CANNOT TELL | Not probed (infrastructure). |
| S1.18.4 FR-VR-37 product validation as a blocking item | OK (merge path, code) | `merge_check` needs a CURRENT PASS MERGE_CANDIDATE session of the exact tree. The APV gate items are release-bound. |
| K2 P10/P11/P12 system verification | DEFECT | The P12 reader is not bound to the current integrated candidate or to the current request (Fverify-01). P11 is correct. |
| CR-0022 disk view | OK (code) | `disk.judge` never passes when in doubt. |
| CP20-02 product qualification | OK (code) | Bound to the latest baseline's commit, the latest system record of that commit, and per-criterion current PASS evidence. |

## 2. Findings

### Fverify-01 (P2): the P12 reader accepts system evidence of an older integrated candidate
- **Requirement:** K2 P12 `system_evidence_current`: "system-level verification evidence for the release scope is PASS and CURRENT". The integrated candidate is the latest `record:verified_baseline` (system.py module doc).
- **Code:** `asmh/verify/system.py:333` (`system_evidence` reads `_latest` with no check against the request or baseline) and `:315` (`system_versions` sets `source_commit=rec["candidate"]`).
- **What is wrong:** currency is judged against the record's own candidate. So:
  - a newer verified baseline (another merge commit) does not make the record stale;
  - a newer P10 system request does not make it stale either.

  `system_failure` (P11) already drops records of an older request; the P12 reader does not. The latest PASS therefore satisfies P12 for a product that was never system-verified. Reachable paths:
  - VERIFICATION → P09 → … → P10 again, where P12 is evaluated before the system worker serves the new request;
  - P14 (RELEASE → VERIFICATION), which has no `verification.enqueue`.

  In phase 1, EXIT's `completion_facts.system_verification_of_baseline` (`asmh/evals/conductor.py`) separately compares the record's candidate with the baseline commit. That compensates for the trial outcome, but not for the K2 guard.
- **Probe:** `test_fverify_p12_stale_candidate.py`. Output: `system job now verifies candidate ae70bb0d… ; latest record verified 5c6c0199…` / `P12 reader outcomes: ['PASS']`.
- **Fix:** in `system_evidence` (and `system_versions`), require that:
  - `rec["request_id"]` is the project's latest project-subject request;
  - `rec["candidate"]` equals `integrated_baseline(view, pid)[0]` (and the tree matches).

  Otherwise return a non-PASS outcome such as `NOT_CURRENT_CANDIDATE`.

### Fverify-02 (P2): a MERGE intent refused at I01 leaves its merge request AUTHORISED for ever; a crash in `authorise` causes the same dead end
- **Requirement:** FR-TG-12 / S1.17.1. The controller doc says the I01 recheck "stops the merge". C03.13 / K2 I08.
- **Code:** `asmh/sched/integration/controller.py:463` (an AUTHORISED request is refused with Conflict), `:477` (`submit_intent` is committed with the `intent.execute` outbox row) before `:481` (`_put(mr, "authorised")`). `asmh/sched/integration/worker.py:403` (`_settle` only reports `INTENT_ABORTED`).
- **What is wrong:**
  - **(a) Documented path.** Anything the I01 recheck catches (retired evidence, a policy change, a moved head) gives I08 → ABORTED, which is correct. But the request stays AUTHORISED. Nothing re-authorises it, sends it back to planning (T20) or escalates. The worker reports `INTENT_ABORTED` every round, the task stays SUCCEEDED and unmerged, and P10 never holds. The project stalls silently.
  - **(b) Crash window.** If the process crashes between `submit_intent` and the AUTHORISED record, recovery's dispatcher drain claims the intent. The recheck refuses it ("not an authorised merge request"), so I08 aborts it. On the next round, `authorise` recomputes the identical binding, so the idempotency key is the same and `submit_intent` returns the ABORTED intent. The request becomes AUTHORISED on a dead intent, although nothing about the candidate changed.
- **Probe:** `test_fverify_merge_aborted_intent_stuck.py` (2 tests). Output:
  - (a): `merge_decision now: []` / 3 worker rounds, each `'action': 'INTENT_ABORTED'`; `authorise` raises Conflict; `main` never moves.
  - (b): `intents after recovery drain: [(int_…, 'ABORTED')]` / `request: AUTHORISED int_…(same)` / next rounds `INTENT_ABORTED`.
- **Fix:**
  - Record the request AUTHORISED (with the binding) in the same transaction as `submit_intent`, or record it before the intent with a recheck that accepts the pending state.
  - When a request's intent is ABORTED (or MISMATCH has been resolved), move the request back to AWAITING_VERIFICATION with a fresh idempotency key (for example, include an authorisation attempt counter in the key). Bound this, then escalate.

### Fverify-03 (P1): a protected test that is not usable for a PASS still decides level 2 and T12; FR-VR-06 is violated
- **Requirement:** FR-VR-06: "For requirements marked critical, a human shall review the protected acceptance tests themselves before they can be used for a PASS". `usable_for_pass` encodes this rule, but only P07 and `obligation_status` read it.
- **Code:**
  - `asmh/verify/protected_store.py:489-500`: `criterion_subset`/`blackbox_subset` filter only `disputed`, not stale, PROPOSED or unreviewed critical tests.
  - `asmh/verify/service.py:1103`: `handles` are empty in production, because `build_jobs` and `system_jobs` pass no `protected_handles`.
  - `asmh/verify/build_jobs.py:201`: the readiness wait applies to tier-2 obligations only.
- **What is wrong:** a tier-1 obligation whose only test is a critical test still PROPOSED is run at level 2. The test may be awaiting its human TEST_REVIEW, the review may have been DENIED, or the test may have been made STALE. Its PASS is signed and T12 succeeds. The same unfiltered subsets feed:
  - level 3;
  - the merge-tree J03 run;
  - system verification, which has no readiness check at any tier.

  A DENIED test also still fails correct candidates and drives repair loops.
- **Probe:** `test_fverify_unreviewed_test_decides_t12.py`. Output: `test status: PROPOSED usable_for_pass: False readiness: {'TO-ADD': False}` / `worker: {'action': 'T12', 'run_outcome': 'PASS'}` / `observed: [('TO-ADD', 'PASS', 'CONTROLLER_OBSERVED')]`.
- **Fix:** select level 2/3 tests with `usable_for_pass` inside the store's subset methods, or pass the usable handles from `build_jobs`/`system_jobs`. An obligation with no usable test is NOT_RUN/undecided (REVERIFY), never PASS.

### Fverify-04 (P3, phase-gated): a judge revocation is not seen by another `JudgeRegistry` instance
- **Requirement:** FR-VR-31 / S1.17.13: "revocation removes PASS authority at once".
- **Code:** `asmh/verify/judges.py:243` (the log is loaded once in `__post_init__`); `:287`/`:459` (`latest` and `qualification` read the in-memory `_log`).
- **What is wrong:** an instance composed earlier keeps CALIBRATED authority after another instance (another process or composition) revoked it on the same store. The `seq` numbering also comes from each instance's own copy.
- **Probe:** `test_fverify_judge_revocation_not_seen.py`. Output: `other instance after the revocation: (True, '')`.
- **Fix:** re-read the records (or compare the store's version) in `qualification`/`latest`, and allocate `seq` under the store transaction.
- **Impact:** none before phase 4. `qualification` refuses below `CALIBRATED_JUDGE_FROM_PHASE`.

### Fverify-05 (P3): on the merge tree, a verifier-side gap is classified as a candidate failure
- **Requirement:** FR-TG-15 / S1.17.12, with the N3-07/N4-03 rule that only reasons inherent to the candidate are PLAN.
- **Code:** `asmh/verify/integration.py:63` (any non-pass becomes outcome "FAIL") and `:104` (FAIL becomes J03_FAILED). `asmh/sched/integration/controller.py:146` (`J03_FAILED: PLAN`).
- **What is wrong:** each of the following makes `merge_tree_passes` False:
  - an UNVERIFIABLE obligation observation (for example CR-0022 `DISK_UNOBSERVED`, or a NOT_RUN result);
  - a level-1 ERROR/TIMEOUT.

  The record is then written as FAIL, which leads to J03_FAILED → PLAN → REFUSED, and T20 invalidates the SUCCEEDED task. That consumes one of the 2 integration returns and then escalates. At T12 the same observation is "not a defect of the candidate" (`undecided_obligations` leads to REVERIFY).
- **Probe:** `test_fverify_j03_unverifiable_is_plan.py`. Output: `J03: J03_FAILED -> PLAN`, with `undecided_obligations(...) == ['TO-1']` for the same observation at T12.
- **Fix:** record `UNVERIFIABLE`/`ERROR` as the integration outcome when no result FAILED, and class them WAIT (bounded re-integration), as T12 does.

### Fverify-06 (P3, release-bound, new angle on S1.11.3): an approval that binds nothing never goes stale
- **Requirement:** FR-GT-05/06 (stale approvals block readiness).
- **Code:** `asmh/gates/approvals.py:46` (`binding_problems` iterates only the bind lists that are present) and `:118`. The K5 `approval.binds` schema has `required: []`.
- **What is wrong:** a GRANTED RELEASE approval with `binds: {}` is current against any versions, so `production_readiness` is `ready=True` after the requirements, artifacts, evidence and policy have all changed.
- **Probe:** `test_fverify_release_approval_binds_nothing.py`. Output: `approval_current: []` / `Readiness(stage='PRODUCTION', ready=True, reasons=())`.
- **Fix:** refuse a RELEASE or STAGING_DEPLOY approval that does not bind the release's artifact digest(s) and evidence.
- **Impact:** none in phase 1; not composed before phase 4.

### Code-evident, not probed (P3)
- **Fverify-07: environment currency is self-referential.**
  - **Code:** `plane.py:139/165`, which passes no `environment_digest_of` to `verification_versions`, `system_evidence` or `product_qualification`. The environment comes from the job's own recorded digest (`build_jobs.py:85`), or the record's own digest (`system.py:315`).
  - **Effect:** a change of the verifier image or executor never makes evidence STALE, contrary to the K3 environment binding.
  - **Fix:** compose the executor identity as `environment_digest_of`.
- **Fverify-08: crash window in `IntegrationWorker._refused`.**
  - **Code:** `worker.py:386` (T20) is committed before `:389` (the `integration_return` record that the bound counts).
  - **Effect:** a crash in between returns the task to planning without counting the return (`:374` then exits early because the task is no longer SUCCEEDED), so MAX_INTEGRATION_RETURNS can be exceeded by one per crash.
  - **Fix:** write the record and T20 in one transaction, or write the record first.

## 3. Notes
- No memory content was used. No network or model calls were made. Held-out and fixture material was not opened.
- Every probe uses the repository's own builder fixtures (`tests/dev/test_verify_system.py`, `test_verify_build_jobs.py`, `test_integration_controller.py`, `test_judges.py`, `test_gate_readiness.py`). They run against the real engine, Git host and Docker verifier where the fixture uses them.
