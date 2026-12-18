# Full phase 1 review: area e2e (composition root, production runner, lifecycle, cross-cutting)

Candidate: `/tmp/w22-full` (checkpoint 22 integration, HEAD `078be72`). I read the code cold against the SRS, HLD, LLD and K2.
I did not rely on commit messages or candidate reports. Every probe is under `/tmp/w22-full-probe/e2e/`, and each output is saved beside its probe as `<probe>.out`.
Command: `cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-full-bt-e2e <probe> -s`.
The probe folder's `conftest.py` re-exports the builder fixtures from `tests/dev/conftest.py`, including the private autouse lock-order checker.
All probes are zero-network and zero-spend, and use synthetic keys only.

## 1. Requirements and stories checked

| Requirement / story | What was checked on the production path | Verdict |
|---|---|---|
| FR-CP-11 / A08 composition rules (one owner per guard and effect; unowned means refused; no stand-ins) | `ControlPlane.__post_init__` | OK |
| FR-CP-01/02 run requests on committed state | `SerializedRunEndpoints`: every state-changing endpoint is serialized; `permission`/`events` are not, and their state changes are deferred | OK (read; no defect found) |
| PlaneLock / deferred effects (N4-05) | `defer` and `_apply_deferred` ordering; applier thread; re-entrancy | OK (read). Deferred changes live in memory only: a crash loses a pending loop warning or T07. Speculative, not probed. |
| Documented lock order: plane -> state store -> protected store (N4-06) | qualification packet build on a persistent protected store | **DEFECT (Fe2e-02)** |
| FR-CP-05 / S1.3.x crash recovery of the composed plane | `RecoveryManager`, the lease reaper, the cp19 two-process drill (read) | OK (read; covered by builder drills) |
| FR-CP-15 / LLD C03.3 lease failures and the infrastructure limit | reaper T08/T10 at `EXPIRY_LIMIT`, then the conductor's disposition | **DEFECT (Fe2e-03)** |
| Infrastructure failures of the plane (conductor E09 classification) | an executor outage inside the verification worker | **DEFECT (Fe2e-04)** |
| E09/E10 conductor outcomes; CP15-05 completion snapshot | `completion_facts`, `_end`, `_nothing_after` | OK. Minor: the system verification record is chosen by `verified_at` only (second resolution, stable sort); D's `_latest` also breaks ties by id. Not probed. |
| CP18-04 / CP19-06 production runner resume at every boundary | `QualifiedTrialRunner.run` with non-final conductor outcomes | **DEFECT (Fe2e-01)** |
| Human waits across restarts (approvals, source review, test review) | durable limits, `wait_open_at` charging, the `reask_open` ports, the cp19 drill | OK (read); a WAITING trial stays open and keeps its committed deadline |
| Bounded rework (T14 attempts, T08 expiries, stage rework, P11 cycles) | committed counters; P11 single use per record; FR-TG-08 convergence hold | OK (read) |
| FR-VR-28 / S1.17.4 threat model before SPEC approval; K6 project profile | `ControlPlane.profiles_of` default | **DEFECT (Fe2e-05)** |
| Fail-closed defaults of the other environment ports (`revoked_evidence`, `current_versions_of`, `brownfield_verified`, `system_evidence`, `retirement_evidence`, `review_jobs`, `policy_engine`) | composition | OK (each refuses when absent) |
| Separate processes on the persistent stores | SQLite state store: `BEGIN IMMEDIATE`, re-read in each transaction. Protected store: second writer detected on write only; the `_PURE` reads come from memory. | CANNOT TELL. HLD DD-01 deploys one process. Stale pure reads (`usable_for_pass`, `review_binding_problems`) across processes are possible in principle; not probed. |

## 2. Findings

### Fe2e-01 (P2): a registered trial that ended STALLED, BUDGET_EXHAUSTED, INFRASTRUCTURE_FAILURE or NO_PROGRESS is re-run, not recovered, after a crash before signing

- **Requirement:** CP18-04 (resume as the same trial; the outcome is kept, never re-run); FR-EV-17 / LLD C17.3.
- **Where:**
  - `asmh/evals/conductor.py:100`: `FINAL_OUTCOMES` holds only DONE, EXIT_STATE, ROUND_LIMIT, WALL_LIMIT and AUTHORITY_WITHDRAWN.
  - `asmh/evals/conductor.py:518`: `_end` persists the outcome only for those.
  - `asmh/evals/production.py:283-288`: any other outcome goes straight to `_finish`, which signs and commits the execution record.
- **What is wrong:** These outcomes are not written to `record:trial_limits`. If the runner dies between `conductor.run()` returning and the execution record commit (grading, signing, `put_record`), the next `run()` starts the conductor again with no kept outcome. The trial then plays more rounds, launches more agent runs (spend), and can sign a different outcome.
  - A crash in that window therefore gives a trial a second chance at a result. This is a selection effect on benchmark outcomes.
  - The production module's own comment says BUDGET_EXHAUSTED "stays final for a registered trial". It is not persisted.
- **Probe:** `/tmp/w22-full-probe/e2e/test_p1_nonfinal_outcome_rerun.py`. It uses the builder's own World and crash-injection harness.
  ```
  after crash: limits record outcome = None rounds = 1 launches = 0
  after resume: signed outcome = DONE rounds = 2 launches = 1
  ```
  - Process 1's conductor ended STALLED. The crash was injected at `_grade`.
  - The resumed runner played round 2, launched agents, and signed DONE.
- **Fix:**
  1. Persist every terminal conductor outcome (all but AWAITING_HUMAN) in the limits record at `_end`, with the same `_nothing_after` snapshot binding.
  2. In `run()`, sign the kept outcome when one exists, and never re-enter the loop.

### Fe2e-02 (P3): the qualification packet build reads the state store inside a protected store call, which inverts the documented lock order

- **Requirement:** N4-06 lock order (plane lock -> state store -> protected store; `composition.py` `PlaneLock` docstring); S1.15.x qualification path (CP19-05).
- **Where:** the call chain is
  1. `asmh/evals/test_review_packet.py:194` `store.record_qualification_evidence(...)` (protected store lock held);
  2. D's `evidence_problems` callback (`protected_store.py:~626`);
  3. `product_evidence_check`;
  4. `QualificationTestReview.product`, `test_review_packet.py:522`: `with self.cp.store.read()`.
- **What is wrong:** The packet build takes the state store lock while holding the protected store lock. The composition's own rule forbids this, and `OperatorDecision` was added specifically to avoid this inversion.
  - With the suite's debug checker on (conftest), the composed qualification path with D's persistent store (`protected_root`, the deployment's store) records two LockOrderViolations.
  - The violation is swallowed as "product unreadable". The packet is refused, no TEST_REVIEW is requested, and the trial ends STALLED instead of AWAITING_HUMAN.
  - No builder test composes `persistent=True` together with `test_review`, so the gap was never seen.
  - In production (checker off) the inversion is live. No concurrent state-then-protected acquirer was demonstrated (the conductor is single-threaded), so no deadlock is shown.
- **Probe:** `/tmp/w22-full-probe/e2e/test_p2_packet_lock_order.py`. It is `test_cp19_qualification_test_review`'s trial with `persistent=True`.
  ```
  outcome STALLED errors []
  violations ['lock order violated (plane lock -> state store -> protected store): the state store was read or written inside a protected store call', ... x2]
  ```
  Without the checker, the same trial ends AWAITING_HUMAN. Instrumented `product()` calls show `protected_held: True, state_lock_owned: False`.
- **Fix:** Resolve the product qualification and the evidence verdicts before the store call, and pass the protected store a pure callback over that snapshot. Add a composed test with `persistent=True` and `test_review`.

### Fe2e-03 (P2): a task failed at the lease-expiry infrastructure limit is classified AWAITING_HUMAN, not INFRASTRUCTURE_FAILURE

- **Requirement:** LLD C03.3 (infra limit); conductor E09 classification (INFRASTRUCTURE_FAILURE); FR-EV infrastructure-failure handling of trials.
- **Where:**
  - `asmh/sched/leases.py:191`: the reaper passes `INFRA_LIMIT` only as a T10 guard input.
  - `asmh/evals/conductor.py:60,541`: the conductor reads only `task.data.last_failure_class`, which nothing sets to `INFRA_LIMIT`. Only `failure_route.py:330` and `run_failures.py:89` write that key. `"INFRA_LIMIT"` in `INFRA_FAILURES` is dead.
  - D's route also sends ENVIRONMENT diagnoses to T10 INFRA_LIMIT (`failure_route.py:336`) with `last_failure_class = "ENVIRONMENT"`, which is not in `INFRA_FAILURES`.
- **What is wrong:** T10's `escalation.create` opens an ESCALATION approval, so `no_progress_reason` returns AWAITING_HUMAN.
  - A registered trial therefore goes WAITING and, past its committed deadline, WALL_LIMIT. That is a final, graded failure of the arm under test, instead of an infrastructure failure of the runner.
  - This is the run-46 class (a runtime that never starts) misattributed.
- **Probe:** `/tmp/w22-full-probe/e2e/test_p3_infra_limit_misclassified.py`. It is the composed reaper sequence from `test_run46_rootcause.py`, on memory and SQLite stores.
  ```
  task FAILED_TERMINAL last_failure_class = None | INFRA_FAILURES ['INFRASTRUCTURE', 'INFRA_LIMIT', 'SANDBOX_OR_INFRA']
  conductor classifies: AWAITING_HUMAN | pending: ['ESCALATION']
  ```
- **Fix:**
  1. Record the reported class with T10. Either write `last_failure_class` from guard inputs in T10, or have the reaper record it.
  2. Add ENVIRONMENT to the conductor's set.
  3. Check infrastructure classes before AWAITING_HUMAN (already the order).

### Fe2e-04 (P2): an outage of the verification executor aborts the conductor and the production runner instead of being classified

- **Requirement:** conductor E09 (INFRASTRUCTURE_FAILURE); disposition of infrastructure failures; CP19-07 production verification plane.
- **Where:**
  - `asmh/verify/service.py:260`: `ExecutorUnavailable(RuntimeError)` is not an AsmhError. The executor also uses bare `subprocess.run(..., check=True)` at `:390-413`.
  - `asmh/verify/flow.py:467-469`: `VerificationController.work` catches only AsmhError kinds.
  - `asmh/evals/conductor.py:637`: `_turn_body` catches only AsmhError.
- **What is wrong:** When the Docker daemon or microVM executor is unavailable during a build verification, the exception propagates through the plane worker and out of `Conductor.run()`.
  - No outcome is recorded (the limits outcome is None, and the round stays open).
  - `QualifiedTrialRunner.run()` raises. The trial stays open and every resume meets the same failure.
  - The attempt is correctly recorded ABORTED and no false result is produced, but the trial is neither classified nor disposed of.
- **Probe:** `/tmp/w22-full-probe/e2e/test_p5_executor_unavailable_kills_trial.py`. It is the composed scripted trial with merges, with `DockerExecutor.build` raising `ExecutorUnavailable`.
  ```
  Conductor.run() raised: ExecutorUnavailable docker: Cannot connect to the Docker daemon (simulated outage) | executor calls: 1
  limits record outcome: [None]
  ```
- **Fix:**
  1. Make `ExecutorUnavailable` (and `subprocess` / `OSError` from executors) an `Unavailable`, or map it in the plane workers.
  2. Have the conductor record a non-Asmh exception of a worker turn as an infrastructure error for the round, so the trial ends INFRASTRUCTURE_FAILURE.

### Fe2e-05 (P2): `ControlPlane.profiles_of` defaults to "no profile" and ignores the project's committed `profile_ids`, so a Web/SaaS SPEC is approved with no threat model

- **Requirement:** FR-VR-28 / S1.17.4 (threat model before SPEC approval); K6 input `project.profile`; composition rule "absent port = fail closed".
- **Where:**
  - `asmh/sched/composition.py:539`: `profiles_of = lambda _pid: ()`. It is used at `:601` (SPEC binds) and `:1202` (every K6 decision context).
  - `asmh/api/server.py:262`: K4 `POST /v1/projects` stores the body, and `ProjectCreate` requires `profile_ids`.
  - No packaged or trial composition passes `profiles_of`. Only `test_threat_model_composed.py` does.
- **What is wrong:** A project committed with `profile_ids ["web-saas"]` is treated as having no profile.
  - D's `spec_binds` adds nothing, so the SPEC approval is requested without any threat model.
  - Every K6 decision the plane builds (I01 re-decision, run permissions, dependency PEP) states `project.profile = []`, so profile-scoped policy rules never apply.
- **Probe:** `/tmp/w22-full-probe/e2e/test_p4_profiles_default_fail_open.py`.
  ```
  SPEC submit: PROPOSED | threat models: 0 | K6 project.profile: []
  ```
  With `profiles_of=lambda pid: WEB` the same submit is refused (`test_threat_model_composed.py`).
- **Fix:**
  1. Derive the default `profiles_of` from committed `project.profile_ids`.
  2. Refuse (fail closed) when a project's profile is unknown.

## 3. Not demonstrated / limits

- **Lost deferred effects:** a crash loses the PlaneLock deferred queue (a loop warning or T07 suspension decided but not yet applied). After a restart the in-memory loop detector also starts from zero. Not probed.
- **Cross-process protected store:** pure reads come from the memory of a stale process. This only applies to a two-process deployment, which DD-01 does not use.
