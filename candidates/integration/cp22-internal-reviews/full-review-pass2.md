# Checkpoint 22 full phase 1 review, second pass (cold re-check of the fixes)

Reviewer: independent cold reviewer, second pass. Worktree `/tmp/w22-pass2` (detached at 0ef9fc6, read only; `git status`
clean). Fix diff: `git diff 078be72 0ef9fc6` (65 files; 7 fix commits and 6 merges). Probes live in
`/tmp/w22-pass2-probe/`:
- `orig/<area>/`: the first pass probes, copied unchanged and re-run against 0ef9fc6. Each one asserts that its defect
  is present, so a FAILED probe means the defect no longer shows. I read each failure reason to make sure it is the
  defect assertion and not breakage. Logs are in `orig-<area>.log`.
- `v/`: new pass 2 variant probes (`test_v_core.py`, `test_v_anchor.py`, `test_v_lease.py`).

Run command: `cd /tmp/w22-pass2 && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-pass2-probe/bt-<x> <probe> -s`.

I did not run any paid model, make any network call, read `~/.config/asmh`, or open held-out or fixture-injection material.

## 1. Summary counts

There are 41 first pass findings. 5 went to the owner as CR drafts (F-runtime-02, F-runtime-03, FEVALS-05, Fpolicy-05,
Fverify-07). That leaves **36 fixed findings, all assessed**:

| Verdict | Count | Findings |
|---|---|---|
| CLOSED | 33 | all others |
| PARTIAL | 3 | Fcore-01 (a missing anchor file is treated as "no checkpoints yet"), Fcore-06 (STR-08 fails again at the integration head because of a new unregistered site added by the Fpolicy-02 fix, see N-02), FEVALS-04 (the fix is a workflow patch outside the tree; it is not applied and cannot be checked from the repository) |
| NOT FIXED | 0 | |

- **New defects introduced or exposed by the fixes:** 2.
  - N-02 (P3, regression): STR-08 fails at 0ef9fc6.
  - N-01 (P3): a missing log anchor is read as a fresh start.
  - Plus 2 notes that are not findings.
- **Hand-resolved merges** (`composition.py` `maintenance()` and `core/api.py` `__all__`): correct. Every branch's
  jobs and exports are present. Details in section 3.
- **Weakened tests:** none substantively weakened. One test changes the scope of its state-digest equality
  (STR-01..03 ignore `request.rejected` events). It is justified and the replacement assertions are tight. See
  section 4.
- **Regression:** see section 5. The 95 new cp22 tests pass. The other batches are listed with their results.

## 2. Per-finding verdicts

Notation used below:
- "orig" is the first pass probe re-run on 0ef9fc6.
- "variant" is a pass 2 probe or code path check.
- "builder test" is the new test in `tests/dev/test_cp22_full_*.py`. Those tests pass (section 5).

| Finding | Verdict | Evidence (orig / variant) |
|---|---|---|
| Fcore-01 log truncation | **PARTIAL** | Orig: recovery now goes read-only (`RecoveryOutcome(chain_ok=True, read_only=True ... 'ahead of the log: task/tsk_…')`). Variant: if the truncated tail's projections are rebuilt and the anchor file is deleted, start() accepts the cut log and re-anchors it. See N-01. |
| Fcore-02 recovery not on start path | CLOSED | Orig probe still "passes" because it never calls start(); that is expected. Variant `v/test_v_core.py::test_start_settles_orphan_on_restart`: after a crash with a $0.05 reservation, `cp.start()` books it (`spent cost_usd 0.05, reserved 0, open []`, `trial_state model_usd 0.05`). `QualifiedTrialRunner.run` calls `_recovered` before the lock, and `_finish` refuses open reservations. `recovery_problems()` names a missing anchor or a store that was not audited. Note: no non-test code composes `QualifiedTrialRunner` or `log_anchor`; the deployment root must pass both. |
| Fcore-03 last-good not bound | CLOSED | Orig: `Conflict: … verified candidate … is not in run …'s workspace: no last-good is tagged rather than another tree (fail closed)`. There is no fallback to other runs. |
| Fcore-04 admission not idempotent | CLOSED | Orig: `'replayed' == 'refused'` and the pipeline retry answers ACCEPTED with the same 2 tasks. `test_planner_admission` still refuses the same key for a different graph. |
| Fcore-05 lease checks not at commit | CLOSED | Orig (graph commit): `Conflict: lease expired`. The orig heartbeat probe hooks `lease_live`, which renew no longer calls. Adapted variant `v/test_v_lease.py`: time moves after the early check, and the commit-time check refuses (`renew refused at commit: lease expired`). |
| Fcore-06 STR-08 | **PARTIAL (regressed)** | The three reported sites are registered. But at 0ef9fc6 STR-08 fails again: `{'unregistered': ['asmh/policy/approvals.py::stale_candidates'], 'stale': []}`. That site is new, from the Fpolicy-02 fix (7d53bca), and the merge brought the two branches together without re-running STR-08. See N-02. |
| Fcore-07 placement opt-in | CLOSED | Orig: `PolicyDenied: event log is reachable by a non-control-plane identity`. Without roots, `recovery_problems()` refuses a qualified trial. |
| Fpolicy-01 ASK not grantable | CLOSED | Orig: `policy_scope` is now in `subject_binds`. Builder tests grant a dep.add ASK and a run ASK end to end on the composed plane. |
| Fpolicy-02 pending ASK never STALE | CLOSED | Orig: the old request is now `STALE` and a new REQUESTED one exists. The `scope_outcome` key is the current binds digest. Activation is announced through `registry.observe`, and the `policy_version` and `approval_restale` jobs repeat it. |
| Fpolicy-03 rejection limit / per-object index | CLOSED | Both orig tests fail on the defect assertion. `derived_deny` logs its own DENY. `_catch_up` folds the durable log in `decide` and again inside the logging transaction (retry_after_deny across engine objects). |
| Fpolicy-04 shredding / proof after delete | CLOSED | Orig (a): `wrapped data key not found on disk`, because secure_delete is on and there is no WAL. Orig (b): the proof is produced on the next run. Code: the PENDING intent is committed first (autocommit) and the KMS destroy is idempotent. Note: KMS key snapshots (`Kms.backup`) are in the same file as the KEK for 7 days by design, and `LifecycleJob.run` rotates them. |
| Fpolicy-06 gateway redaction | CLOSED | Both orig tests fail on the defect assertion (tool_use input and thinking are redacted, and the telemetry patterns are applied). |
| Fpolicy-07 caller-supplied gateway terms | CLOSED (code + builder test) | `_run_model_terms` takes the stricter of the committed and caller risk classes, adds the task's `data_classes`, and refuses when the project has no risk class. A run that is not in state keeps the caller's terms; the run budget refuses its calls. |
| Fpolicy-08 drill proves only state | CLOSED (code + builder test) | `restored_sample_problems` decrypts restored samples. The KMS gap is noted in the manifest. |
| Fpolicy-09 identity hardening | CLOSED (builder test) | Run token claims are checked against the committed run, task and project. The `current_run_id` default is dropped. |
| F-runtime-01 spec/submit bypass | CLOSED | Orig: `400 BLOCKING ambiguity open: ['AMB-1']` (memory and sqlite). |
| F-runtime-04 consultation crash | CLOSED | Orig: T07 itself now records the consultation. A `consultation_ask` maintenance job requests a missing ASK. |
| F-runtime-05 bundles in memory | CLOSED | The orig probe builds its own `BundleStore()` with no directory, so its pass shows nothing. Code: `PiTrial` uses `BundleStore(directory=…)` and refs are digest-derived (`bundle/<digest>`), so refs cannot collide across restarts. Files are served only if digest-equal. |
| F-runtime-06 K4 idempotency | CLOSED | Orig: one project after a restart (`Idempotent-Replay: true`), and one project under concurrency. |
| F-runtime-07 bundle profile | CLOSED (code + builder test) | `context_model_port` uses the routed model's pinned profile. |
| (F-runtime-03, CR draft, partial fix) | n/a, checked | Orig: the run is FAILED with OUTPUT_INVALID and `request.rejected` events are written. Variant (code): R13 carries `fencing_token`, and a malformed result is acted on only when `_lease_problem` is None, so a stale holder cannot fail the current run. |
| Fverify-01 P12 stale candidate | CLOSED | Orig: `['NOT_CURRENT_REQUEST', 'NOT_CURRENT_CANDIDATE', 'PASS']`. The old PASS no longer stands alone. |
| Fverify-02 aborted MERGE intent | CLOSED | Both orig tests fail on the defect assertion: the request is not left AUTHORISED, and a new intent id is used after the crash. Bounded by `MAX_ABORTED_INTENTS`, then an incident (builder test). |
| Fverify-03 unusable test decides T12 | CLOSED | Orig: no observation is recorded (`obligation_set.observed` is None), so no T12 PASS. `criterion_subset`/`blackbox_subset` filter on `usable_for_pass` (ACCEPTED, not stale, not disputed, reviewed if critical). There is only one implementation; `PersistentProtectedTestStore` inherits it. |
| Fverify-04 judge revocation | CLOSED | Orig: `(False, '… is REVOKED')`. |
| Fverify-05 J03 verifier gap = PLAN | CLOSED | Orig: `J03_UNDECIDED / WAIT`. Bounded by `MAX_J03_RUNS` (builder test). |
| Fverify-06 approval binds nothing | CLOSED | Orig: `RELEASE approval … binds no artifact digest`, `… no evidence`. |
| Fverify-08 integration-return crash window | CLOSED (builder test) | The record is written before T20, and an interrupted T20 is finished next round and counted once. |
| FEVALS-01 git archive / .gitattributes | CLOSED | Both orig tests fail on the defect assertion: `store.py` is in the packet, and `requirements.txt` is in the githost export. `asmh/verify/service.py` freeze also uses `tree_archive`, and the CLI re-verifies the tree. Remaining `checkout-index` users (`core/checkpoints.py:359` workspace restore, `evals/corpus.py:277`) are not review or verification exports. Noted only. |
| FEVALS-02 ablation correction | CLOSED | The orig structural assert (per-ablation `compare_paired`) is gone. `compare_family` runs Holm over 5 + 3 comparisons, and the protocol states the family. |
| FEVALS-03 /var/tmp state root | CLOSED | Orig: `TrialStateError … group- or world-writable (mode 0o777) … nothing adopted`. |
| FEVALS-04 push jobs on paid runner | **PARTIAL** | Fixed only as `FEVALS-04-workflows.patch` (outside the tree). The orig static probe still passes on 0ef9fc6. The patch covers all 5 push-triggered self-hosted workflows: the push trigger is removed from kvm-bench-env, and `asmh-free` is added to the other four. The 3 paid workflows are dispatch-only. The fix only works if the paid runner does NOT carry `asmh-free`, and that cannot be seen from the repository. Owner action needed. |
| Fe2e-01 ending outcome re-run | CLOSED | Orig: `'STALLED' is None` fails, so the outcome is kept. `production.py` forces `keep_ending_outcomes=True` (a caller cannot turn it off). The keep is bound to the head the reason was decided on; a Conflict re-decides within the round limits. |
| Fe2e-02 lock order | CLOSED | Orig: `no lock order violation observed`. |
| Fe2e-03 infra-limit class | CLOSED | Orig: `last_failure_class = INFRASTRUCTURE`, and the conductor classifies `INFRASTRUCTURE_FAILURE` (memory and sqlite). |
| Fe2e-04 executor outage | CLOSED | The orig probe "passes" only because it asserts `calls`. Its output shows `NO RAISE: outcome INFRASTRUCTURE_FAILURE … 'infrastructure': True`. The limits record outcome is None there because that harness's conductor is not `keep_ending_outcomes`; on the production runner it is kept. |
| Fe2e-05 profiles fail-open | CLOSED | Orig: `PolicyDenied: SPEC approval needs a current reviewed threat model`. The default reads the committed `profile_ids`; an unknown project or a malformed list is refused. |

## 3. New defects and merge check

### N-01 (P3, Fcore-01 class "missing evidence treated as success"): a deleted log-anchor file is read as "no checkpoints yet", so truncation plus rebuild plus anchor deletion is accepted and the cut head is re-anchored

- **Where:**
  - `asmh/core/log_anchor.py:43-44` (`checkpoints()`: `FileNotFoundError` returns `[]`).
  - `asmh/sched/composition.py:1068-1077` (`start()` anchors the verified heads after recovery).
- **What is wrong:** when the anchor file is missing, start() cannot tell a first start from a lost anchor. Someone
  with write access to the control plane's files can do all of the following:
  1. cut the tail;
  2. rebuild the projections, which hides the divergence the fix added;
  3. delete the anchor file.

  start() then verifies nothing, reports `read_only=False`, and signs the shortened head. A second effect: read-only
  status is held only in memory. When the anchor file is present, the cut store is refused (read-only). Reopening
  after the anchor file is removed clears that state.

  This is the same residual the CP21-03 archive inventory accepted ("wiping both looks like first bootstrap"). LLD
  C02.1 asks for the checkpoint to be shipped to the evidence store (B's, separate), not to a sibling file.
- **Probe:** `/tmp/w22-pass2-probe/v/test_v_anchor.py`:
  ```
  anchored: [('SK3AKP', 62), ('SK3AKP', 71)] head 74
  head after cut: 68
  control (anchor file present): refused, read_only True
  start after cut + anchor removed: True False re-anchored: [68]
  ```
- **Suggested fix:**
  - Keep the anchor (or a MAC'd witness of its latest seq) in B's evidence store or another location outside the
    state directory.
  - Treat "no anchor file, but the store has events" as `BOOTSTRAP_UNCONFIRMED`: refuse until the owner confirms.
  - Persist the read-only reason in the store's meta table.

### N-02 (P3, regression introduced by the fixes; FR-SM-15 / S1.17.11): the structural conformance suite fails at the integration head

- **Where:**
  - `asmh/policy/approvals.py:355-380`: `ApprovalGuards.stale_candidates` (new in 7d53bca, Fpolicy-02) reads
    `GRANTED` (live approvals: GRANTED or REQUESTED).
  - It is not classified in `asmh/core/claims.py` `GRANTED_USES`.
- **What is wrong:** `tests/dev/test_structural_conformance.py::test_str08_every_use_of_granted_is_registered` fails
  on 0ef9fc6. The same class Fcore-06 reported (a new gating site the registry does not know) came back through the
  policy branch. The core branch's STR-08 fix was made without it, and the integration merge did not re-run the suite.
  From the code, the site only selects candidates for A04 (B's guard decides again), so it is NON_AUTHORITY. The build
  gate still fails.
- **Probe:**
  ```
  cd /tmp/w22-pass2 && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-pass2-probe/bt-reg-str tests/dev/test_structural_conformance.py -x
  ```
  Output:
  ```
  E AssertionError: {'unregistered': ['asmh/policy/approvals.py::stale_candidates'], 'stale': []}
  1 failed, 109 passed
  ```
  The rest of the suite (STR-08 deselected) passes: 114 passed.
- **Fix:**
  - Register `asmh/policy/approvals.py::stale_candidates` as NON_AUTHORITY, giving the reason (candidate selection
    for A04; the guard decides).
  - Run STR-08 after every integration merge.

### Notes (not findings)

- **Merge resolution:** `ControlPlane.maintenance()` at 0ef9fc6 registers every job from both sides:
  - lease_reap, approval_expiry, approval_restale, policy_version, consultation_ask, intent_reconcile, gate jobs;
  - data_lifecycle/kms_backup/backup with a drill default;
  - restore_drill, log_anchor, projection_consistency.

  `core/api.py` `__all__` holds both the core names (AHEAD_OF_LOG, IDEMPOTENCY_SCOPE, ProjectionDivergence,
  projection_divergence, ANCHOR_FORMAT, LogAnchor) and the gittree names. Variant
  `v/test_v_core.py::test_consistency_job_on_ordinary_history[memory|sqlite]` runs `maintenance(...).run_due()` after a
  composed implementation run. All jobs RAN, the projection divergence was `0 behind, () ahead`, and the store stayed
  writable. So the new weekly consistency job and start() do not false-positive on ordinary composed history.
- `PolicyBundleRegistry.observe` keeps a strong reference to every ControlPlane composed over a shared registry, and
  each one announces on activation. The announcements are idempotent per (project, digest), so this is a leak only.

## 4. Pre-existing test files modified by the diff (weakening check)

| File | Change | Weakened? |
|---|---|---|
| tests/dev/test_structural_conformance.py | `state_digest` ignores `request.rejected` events (now logged per F-runtime-03). STR-02 `result` allows exactly one R13 OUTPUT_INVALID on its own run and task (`_only_output_invalid`), then uses a fresh store. | Scope narrowed but justified. Every other event, the projections and the outbox are still compared. The end check of the header mismatch is still "no effect". Not weakened in substance. |
| tests/dev/test_planner_admission.py | The same key and same request now replay (it used to assert the Fcore-04 defect). Added: same key with a different graph is still refused, and there is no new task. | No (strengthened). |
| tests/dev/test_integration_worker.py, test_merge_path_integrated.py | `INTENT_ABORTED`/`AUTHORISED` is replaced by `REAUTHORISE` then `WAITING`, or a new intent on the moved head. Main is still unmoved where it was. | No (it now asserts the corrected behaviour). |
| tests/dev/test_production_runner.py | Plane stub gets `start=`/`recovery_problems=lambda: []`, and `_end` stub signature changes. `FINAL_OUTCOMES` → `KEPT_OUTCOMES` in the durable-end fixture. | The assertions are not weakened. The runner tests no longer exercise real recovery (stubbed); `test_cp22_full_core.py` covers it on a real plane. |
| tests/dev/test_run37_system_verification.py | Adds a `verified_baseline` record so the reader's record is the integrated candidate. | No (fixture follows Fverify-01). |
| tests/dev/test_verify_system.py | Expected outcomes now include `NOT_CURRENT_CANDIDATE`. | No (stricter). |
| tests/dev/test_source_review.py | The CLI fixture builds a real git tree and packet through `tree_archive`. | No. |
| tests/dev/test_cp21_source_review_files.py | The torn-export injection moves from `subprocess.run` to `SR._write_export`. The same assertions remain. | No. |

## 5. Regression results

Batches were run on 0ef9fc6 (logs in `/tmp/w22-pass2-probe/reg/`):

- **new:** all 6 `test_cp22_full_*.py` files: **95 passed** in 150 s.
- **modified:** the 9 pre-existing test files the diff changed: see the addendum below.
- **core / policy / rv / ev:** state store, transitions, leases, crash recovery, checkpoints, scheduler, proposals,
  kernel conformance, combined machines, k2 tables, run46, conductor maintenance and lease blockers, approvals, policy
  engine, privacy, restore drills, model routes, identity tools, cp22 approval atomicity, threat model composed,
  policy floor runs, requirements, runflow, api authz, context manager, integration controller, judges, gate
  readiness, verify build jobs, protected store persistent and readiness, trial results, run-archive replay, cp22
  archive inventory, execution identity, aggregate budget, route-all-needs, trial runtime. See the addendum below.

The first pass probes re-run as follows:

| Area | Result |
|---|---|
| core | 7 failed (defect gone), 1 "passed" (orphan probe never calls start; see variant) |
| policy | 8/8 failed (defect gone) |
| runtime | 12 failed (defect gone). The 8 passes are rq13 (CR draft, unchanged), the bundle probe's own in-memory store, the assumption-ack negative control, and 2 `after_completion` observations. |
| verify | 7 failed (defect gone), 1 positive control passed |
| evals | 4 failed (defect gone), 1 static workflow probe passed (patch not applied) |
| e2e | 5 failed (defect gone), 1 passed (assert-only, output shows the fix) |

## Addendum: regression batch results (final)

Each run was capped at 10 minutes. Another session's pytest was running on the same 4-core machine, so two batches
hit the cap. They had no failures before the cap, and I re-ran their files in smaller batches.

| Batch | Files | Result |
|---|---|---|
| new | 6 `test_cp22_full_*.py` | **95 passed** (150 s) |
| modified, part 1 | test_structural_conformance.py | **1 FAILED (STR-08, N-02)**, 114 passed with STR-08 deselected |
| modified, part 2 | test_planner_admission, test_verify_system, test_run37_system_verification, test_source_review, test_cp21_source_review_files | **97 passed** (493 s) |
| modified, part 3 | test_integration_worker, test_merge_path_integrated, test_production_runner | **67 passed** |
| core | state_store, transitions, leases, crash_recovery, checkpoints, scheduler, proposals, kernel_conformance, combined_machines, k2_tables, run46_rootcause, conductor_maintenance, conductor_lease_blockers | **1664 passed** (183 s) |
| policy | approvals, policy_engine, privacy, restore_drill(+composed), model_routes, identity_tools, cp22_approval_atomicity, threat_model_composed, policy_floor_runs | **372 passed** (243 s) |
| rv | requirements(+composed), runflow, api_authz, context_manager, integration_controller, judges, gate_readiness, verify_build_jobs, protected_store_persistent, protected_readiness | **504 passed** (74 s) |
| ev | trial_results, run_archive_replay, cp22_archive_inventory, cp22_execution_identity, cp22_aggregate_budget, cp22_route_all_needs, trial_runtime | **hit the 10 minute cap after 134 passed, 0 failed**. Not completed. |

The only regression found is STR-08 (N-02). The ev batch is incomplete: the tail of the cp22 aggregate budget,
route-all-needs and trial runtime files was not reached.

Memory: no memory content was used, and nothing new was learned about the user.
