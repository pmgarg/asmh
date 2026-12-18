# Checkpoint 22 full review: area `core` (workstream A, asmh/core and asmh/sched)

Reviewer: independent area reviewer. Worktree `/tmp/w22-full` at 078be72 (read only). Probes are in
`/tmp/w22-full-probe/core/`. Run them with:
`cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-full-bt-core /tmp/w22-full-probe/core/ -s`
Result: 8 passed in 6 s. Each probe asserts that the defect is present.

Scope: asmh/core and asmh/sched. Out of scope: asmh/sched/integration and the verification wiring in
composition.py. I followed the production path from `ControlPlane.__post_init__` and from
`asmh/evals/production.py` (`QualifiedTrialRunner`, "the exclusive production path"). The sources were the SRS, LLD
C02/C03, K2 state-machines.yaml with guard-predicates.yaml, and the reference kernel predicates
(design/baseline/tools/asmh_ref/predicates.py).

Existing suites that I ran on the candidate: test_state_store, transitions, leases, scheduler, planner_admission,
budget_ledger, crash_recovery, checkpoints, cancellation, project_lifecycle, invalidation_fanout, proposals,
control_predicates and project_capabilities gave 457 passed. test_kernel_conformance, combined_machines and k2_tables
passed. **test_structural_conformance has one failure (STR-08, see Fcore-06).**

## 1. Stories and requirements checked

| Story | Requirement | Verdict | Note |
|---|---|---|---|
| S1.1.1 hash-chained log, idempotency index | FR-CP-02/09, FR-SM-09, NFR-AU-01 | DEFECT | The chain links and the duplicate index work. Truncation and end-to-end rewrite are not detectable in production, and recovery quietly adopts the truncated history (Fcore-01). |
| S1.1.2 atomic transition, projections, outbox | FR-CP-01/02, FR-SM-01/03 | OK with note | One transaction for events, projections, outbox and idempotency. Guards are evaluated in the transaction. ValidationError refusals (for example a data_patch clash) are not logged as `request.rejected` (P3 note only). |
| S1.1.3 SQLite and in-memory repositories | FR-CP-10 | OK | Both implementations pass the shared suite. I found no behavioural divergence. |
| S1.1.4 log outside sandboxes | FR-CP-03 | DEFECT (P3) | The placement audit is opt-in, and ControlPlane never audits its own store (Fcore-07). |
| S1.1.5 effect registry, single dispatcher | FR-CP-11 | OK | One owner per effect. Claim-before-call (I01) gives at-most-once execution per intent. |
| S1.2.1 task/run machines with guards | FR-SM-01/02/04/06 | OK | Kernel conformance and K2 table tests pass. |
| S1.2.2 leases, fencing, heartbeats, reaper | FR-SM-08, NFR-RE-02 | DEFECT (P3) | Renewal is checked in one read and written in another, so an expired lease can be renewed (Fcore-05). |
| S1.2.3 scheduler, one-writer rule, guards | FR-TG-02/03/05, FR-RQ-03 | OK | T01/T02/T03 guards are re-evaluated in the lease transaction. write_lease_free works per tree. |
| S1.2.4 planner proposals: DAG, bounded objectives, links | FR-TG-01/06 | DEFECT | A retried proposal is not idempotent, so a crash between commit and ack leaves a committed graph that is answered REJECTED (Fcore-04). The lease is not checked in the commit step (Fcore-05). There is no explicit task-count bound for "oversized" (CANNOT TELL: nothing in SRS/LLD defines one). |
| S1.2.5 invalidation fan-out, replanning | FR-SM-07 | OK | One transaction, T20/A04/W05 through guards, deduplicated PLANNING task. |
| S1.2.6 cancellation, revocation at timeout | FR-SM-05 | OK | The forced path revokes the lease, credentials and sandbox before R11. A port failure retries. |
| S1.2.7 AUTH-1..AUTH-3 | FR-TG-07 | OK | Admission and task_authorized agree. VERIFICATION_JOB and control-plane kinds are refused from planners. |
| S1.2.8 project lifecycle, allowed kinds, hold | FR-CP-12 | OK | The kind table comes from K2. Hold is an attribute and the API chains it to the human. |
| S1.2.9 couplings in one transaction, CHK-02 | FR-SM-10 | OK | test_combined_machines passes. |
| S1.2.10 capability register, stall rule | FR-TG-08 | OK with note | The stall rule causes a hold and an escalation. The planner may declare DESCOPED without approval, as the kernel allows. P10 also needs the trace report, so I raise no finding. |
| S1.3.1 checkpoints, last-good tagging | FR-CP-04, FR-VR-09 | DEFECT | last-good is not bound to the verified candidate and can be a FAILED attempt's workspace (Fcore-03). |
| S1.3.2 recovery manager, crash suite | FR-CP-05, NFR-RE-01 | DEFECT | The RecoveryManager is composed only in tests. The production runner resumes without it, and orphaned budget reservations disappear from trial spend (Fcore-02). |
| S1.3.3 intents and reconciler | FR-CP-06 | OK (code) | A crash after I01 leaves EXECUTING. Recovery moves it to I03 only if recovery runs (see Fcore-02). |
| S1.3.4 budget ledger, suspend on exhaustion | FR-CP-07/08 | OK in process; DEFECT across restart | See Fcore-02. |
| S1.3.5 resume versus restart | FR-SM-11 | OK | Only a SUSPENDED and resumable run is resumed. EXPIRED, FAILED and SUPERSEDED runs RESTART with restart_of. |
| S1.16.1 94 guard predicates in the effect transaction | FR-SM-12 | OK | Every predicate has one owner or fails closed (no production stand-ins). |
| S1.16.2 external-operation intents | FR-CP-14 | OK (code) | Settle windows, confirmable absence and I09 escalation match external-operations.yaml. |
| S1.16.5 kernel as oracle | FR-SM-13 | OK | test_kernel_conformance passes (106 transitions). |
| S1.16.6 SR-24 admission | FR-TG-10 | OK | build_task_errors requires the derived plan and capability criteria. |
| S1.17.2 lease expiry on every worker action | FR-CP-15 | DEFECT (P3) | Planner admission and renewal check expiry in a read before the committing transaction (Fcore-05). The run endpoint (C) checks it separately. |
| S1.17.11 structural conformance suite in CI | FR-SM-15 | DEFECT | STR-08 fails on the candidate (Fcore-06). |
| K1 message limits | (area brief) | CANNOT TELL | asmh/core and asmh/sched hold no K1 size limit. The only body limit is asmh/api/http.py MAX_BODY (C's area). |

## 2. Findings

### Fcore-01 (P2): truncation and end-to-end rewrite of the event log go undetected, and recovery rolls state back without warning
- Requirement: NFR-AU-01, FR-CP-02, LLD C02.1 ("A nightly job verifies the chain and ships a signed checkpoint (seq, hash) to the evidence store, so truncation is detectable") and C02.3 (weekly rebuild-hash consistency check).
- Where:
  - asmh/core/eventlog.py: `sign_checkpoint` exists but has no production caller.
  - asmh/core/store.py:659/707: `verify_on_open` runs with `checkpoints=()`.
  - asmh/sched/composition.py:1401-1417: `maintenance` registers no chain-verification job and no rebuild-hash consistency job.
  - asmh/core/transitions.py:630-647: `recover` counts live projections that have no event ("ahead of the log") as merely stale and calls `rebuild`.
- What is wrong: with no signed checkpoint ever produced, a hash chain cut at its tail still verifies. Projections that are AHEAD of the log cannot happen in normal operation, because events and projections commit in one transaction. They are evidence of truncation, but `recover()` treats them as routine and rebuilds, which deletes committed state with `chain_ok=True`.
- Probe: `test_probe_log_truncation.py`. The probe drops the append-only trigger, deletes the last 3 events of 62 and reopens. Output:
  `read_only after open: False` / `recovery: True False True 2` / `events 62 -> 59` / `impl task before: PENDING 1 after: None` (an admitted IMPLEMENTATION task vanished).
- Fix:
  - Compose a periodic chain-verification job that signs `(project, seq, hash)` checkpoints with the control-plane key and stores them outside the state file (B's evidence store). Pass them to `SqliteStateStore(...)` and `recover(...)` at start.
  - In `recover`, treat a projection whose `last_seq` exceeds the log head, or one with no event, as divergence: enter read-only and alert, and do not rebuild.
  - Register the weekly rebuild-hash comparison.

### Fcore-02 (P2): the recovery manager is not on any production start path, so orphaned reservations stay RESERVED and drop out of the trial's reported spend
- Requirement: FR-CP-05, S1.3.2 steps 7-8, FR-CP-07 (C02.5), and the matched-spend accounting the results module relies on.
- Where:
  - `RecoveryManager.start`, `BudgetLedger.settle_orphans` and `recover_intents` have no caller under asmh/ or tools/ apart from their own modules. They are called only by test compositions: tests/dev/test_integration_flow.py:3582 and the kvm drivers.
  - asmh/evals/production.py:232-290: `QualifiedTrialRunner.run` resumes an interrupted trial (CP18-04) on the plane it is given and goes straight to `Conductor.run()` at :279/:283.
  - asmh/evals/results.py:1141/1165: `trial_state` reports `model_usd` from the project account's `spent` and `recovered_usd` from SETTLED+recovered reservations. A reservation still RESERVED is neither.
- What is wrong: a gateway call that dies with the process leaves its reservation RESERVED (billed or not, unknown). On the production resume nothing books it, so the signed execution under-reports model spend. The arm comparison is cost-matched. Separately (from code, not probed): an intent left EXECUTING by the crash stays EXECUTING. The maintenance job reconciles only UNKNOWN intents. `no_conflicting_intent` (I01) then refuses every later intent on the same target, for example every later MERGE to main, and `no_unreconciled_dependent_intent` blocks dependants.
- Probe: `test_probe_orphan_reservation.py`. It reserves $0.05, crashes and reopens on a plane with no recovery. Output:
  `spent {'cost_usd': 0 ...} reserved {'cost_usd': 0.05 ...} open: ['art_…']` / `trial_state model_usd 0.0 recovered_usd 0` / `callers: [recovery.py, composition.py, intents.py, budget.py]`.
- Fix: make recovery part of plane start-up in production code. Either `ControlPlane` exposes `start()`, and `QualifiedTrialRunner.run` calls `cp.recovery(...).start()` before the conductor on every (re)start and refuses on `read_only`, or the runner refuses a plane whose recovery has not run in this process. Also add an assertion in `trial_state` that no reservation of the project is still RESERVED.

### Fcore-03 (P2): the last-good checkpoint is not bound to the verified candidate and can be a failed attempt's workspace
- Requirement: FR-VR-09 ("restore the last checkpoint whose evidence was all PASS"), LLD C02.4 and FR-CP-04 ("checkpoint ... at each task transition").
- Where:
  - asmh/core/checkpoints.py:263-266 (`tag_last_good`): it picks the latest RUN checkpoint of the current run, falls back to ANY run's checkpoint of the task (`... or cands`), and never compares it with the verified candidate.
  - asmh/sched/composition.py:1561-1603: checkpoints are taken only while RUNNING (interval or task change). None is taken at T06, so the final committed work is usually newer than the latest checkpoint.
  - asmh/sched/task_effects.py `_last_good_after_regression` then restarts a REGRESSION repair from that record.
- Probe: `test_probe_last_good.py`. Attempt 1 writes "BROKEN" and is checkpointed, then FAILS verification. Attempt 2 writes the fixed code, is verified PASS and goes through T12 without its own checkpoint. Output:
  `run1 (failed) run_…ZZG run2 (verified) run_…S64 last_good run: run_…ZZG` / `restored last-good app.py: BROKEN attempt 1`.
- Fix:
  - Take a RUN checkpoint at T06 (the run's final tree) and record the candidate commit it contains.
  - In `tag_last_good`, tag only a checkpoint of the task's current run whose tree equals the verified candidate (obligation_set.candidate / verification_job.candidate), with no fallback to other runs. If none exists, refuse and alert rather than tag something else.

### Fcore-04 (P2): a planner proposal committed just before a crash is answered REJECTED on retry; admission is not idempotent
- Requirement: FR-SM-09 (same key returns the original response), FR-TG-01, LLD C02.9. Defect class: crash window between durable writes.
- Where:
  - asmh/sched/admission.py:281 mints fresh task ids (`new_id("tsk")`) on every call. They are part of `create_many`'s request digest (asmh/core/transitions.py:277), so the idempotent replay can never match.
  - The production sink commits the proposal (asmh/adapters/runflow.py:458, `pipeline.accept`) and records the ack in a later transaction (:463).
  - A retry after a crash between the two re-runs the pipeline.
- Probe: `test_probe_admission_replay.py`. The same proposal id and key are sent twice through `ProposalPipeline` with A's committer. Output:
  `first: ACCEPTED created: 2 retry: REJECTED ['Conflict: idempotency key already used for a different request']`.
  At the admission level, the identical retry is re-planned against its own commit and refused with `Rejected CR-0019 …`.
- Effect: the run is told its committed graph failed. A re-plan under a new key duplicates the tasks.
- Fix: derive task ids deterministically from (planner task, idempotency key, client_ref), or check the create_many idempotency record before `_plan` and return the stored task ids. Alternatively, write the ACK record in the same transaction as the commit.

### Fcore-05 (P3): FR-CP-15 lease checks are not in the committing step (planner admission, heartbeat renewal)
- Requirement: FR-CP-15 and LLD C03.11 ("in the same step as the fencing-token check"; renewal "only from the current token holder before expiry").
- Where:
  - asmh/sched/admission.py:228 checks `lease_live` in its own read, `_plan` reads, and `create_many` at :235 commits with no lease check.
  - asmh/sched/leases.py:142-147: `renew` checks in one read and writes `lease_expires` through `record_data` in another transaction, against a version read separately.
  - asmh/sched/proposals.py `_admit` checks only token equality, never expiry. The design committers check nothing. Expiry is left to C's endpoint, read before the K6 decision and the commit.
- Probe: `test_probe_lease_same_step.py` (time moves between check and commit, as slow planning reads or the K6 call would do). Output:
  `now - lease_expires = 0.5 task committed: tsk_… PENDING`, and `renewed at 4.999 s after expiry; new expiry in 300.0 s` (an expired lease resurrected).
- Fix: check lease liveness and token inside the committing transaction, the way `Checkpoints.write` already does in `link()`. For admission, do it through a `then=`-style check in `create_many`. For renewal, do it in one transaction that re-reads the task.

### Fcore-06 (P3): the structural conformance suite fails on the candidate (STR-08)
- Requirement: S1.17.11 / FR-SM-15 ("Every STR test passes against the durable engine"; an unregistered gating site fails the build).
- Where: tests/dev/test_structural_conformance.py::test_str08_every_use_of_granted_is_registered.
- Output: `{'unregistered': ['asmh/evals/test_review_packet.py::_binding', 'asmh/evals/test_review_packet.py::_unattributed', 'asmh/verify/judged_review.py::reopen_undecidable']}`. These sites were added by the CP21-01/C1-10/C1-11 commits (11a507a, 9897afd).
- Fix: classify the three sites in GRANTED_USES (AUTHORITY/NON_AUTHORITY with the reason). Before that, check whether `_unattributed` and `reopen_undecidable` gate anything. Also confirm that CI runs this suite on integration candidates.

### Fcore-07 (P3): the event-log placement guard is opt-in (fail-open default)
- Requirement: FR-CP-03 / S1.1.4.
- Where: asmh/core/store.py:666/704 audits only when `sandbox_roots`, `sandbox_uids` or `sandbox_gids` are passed. `ControlPlane` is told `sandbox_roots` (it uses them for the protected store, composition.py:1557) but never audits its own state store. The dev trial driver opens `SqliteStateStore(state/"trial.db")` with none.
- Probe: `test_probe_store_placement.py`. A store inside a sandbox root with mode 0666 is accepted by `ControlPlane(..., sandbox_roots=(root,))` and written to. The audit would have reported `['store is inside (or contains) a sandbox or workspace root', 'group or world writable (mode 0o666)']`.
- Fix: in `ControlPlane.__post_init__`, call `require_safe_store(store.path, sandbox_roots=self.sandbox_roots, …)` for a SqliteStateStore, and refuse an empty roots list in production.

## 3. Notes (not findings)
- Unverified concern: a VERIFYING builder keeps a live lease, because T06 has no `lease.release`, the same as the kernel. `LeaseManager.lease(run_id)` (B's LeaseView port) therefore keeps a COMPLETED run's token and broker injections valid until TTL expiry, while `write_lease_free` already lets another builder lease the tree. Worth checking with B.
- `TransitionEngine.transition` logs rejections only for Conflict, PreconditionFailed, NotFound and PolicyDenied. ValidationError refusals are not recorded as `request.rejected` (FR-SM-01 "rejected and logged").
- Planner-declared DESCOPED capabilities need no approval. This matches the kernel; P10 also requires the trace report.
- Nothing in this report comes from memory.
