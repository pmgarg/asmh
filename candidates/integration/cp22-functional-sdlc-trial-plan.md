# Checkpoint 22: plan for a fresh development FUNCTIONAL_SDLC trial with a real provider (PLAN ONLY, NOT DISPATCHED)

Source: checkpoint 22 correction prompt, section "Following a successful independent correction review (separate
authorization only)". This is a plan, not a request and not an authorization. Nothing here is dispatched, reserved or
signed. It may be dispatched only after **both**: (1) the independent checkpoint 22 re-review accepts the correction
candidate, and (2) the owner explicitly authorises this run and adds its reservations to the governance ledger.

What this plan is not: not a qualified trial; not an A-E arm comparison; no comparative or superiority claim; not a
protocol v3 approval; not Phase 1 acceptance or exit. A TEST_DOUBLE DONE or a DEVELOPMENT QA stand-in is not real-model
or qualified success. Runs 45 and 46 are not resumed (their kept state predates the keyed record format) and are not
reinterpreted as positive archives.

## 1. Product intent and task

- Task: the stable public development task already used by every composed trial, `TRIAL_REQUEST` in
  `tests/dev/test_integration_flow.py` (line 3318; the driver's `DEFAULT_REQUEST_VARIANT = "full"`): a Python
  standard-library HTTP service, `server.py` on port 8080 or `$PORT`, `GET /add?a=&b=` -> 200 `{"sum": a+b}`, 400 on a
  missing or non-integer parameter, `GET /health` 200 once ready; packaging `build.sh` -> `dist/product.tar.gz` and
  `install.sh ARTIFACT TARGET`; no other endpoints, no persistence, no authentication. It is public development
  content, not held-out; no held-out task, hidden scoring input or qualification secret is used.
- Intended product outcome: an independently verified, merged, system-verified, product-validated running service,
  reviewed by a person at the human gates, with the project reaching DONE.

## 2. Candidate and preflight (all at USD 0, before any reservation is consumed)

1. Fresh clean candidate: the exact commit and tree the checkpoint 22 re-review accepted (no later change), checked out
   clean on the `asmh-paid` runner; `uv sync` (frozen).
2. Execution identity: `tools/execution_gate.py` (python -I, fresh pycache prefix) after `uv sync` and again just
   before the paid step (governance 77a7b2f); the paid module's own gate at import (CP21-04). Any untracked/ignored
   executable input, planted bytecode, loader variable or interpreter change refuses the run before any model call.
3. Strict scale preflight on the real Pi runtime: `tools/scale_preflight.py --strict` with the dispatch's model and the
   generation's allowance (credential- and provider-call-free): stdin prompt/feedback path at stress scale, E2BIG
   prevention, failure/lease/reaper disposition, bounded progress. Any finding stops the run.
4. Exact-head CI and KVM ($0) green on the candidate, recorded with URLs (checkpoint 22 report section 4).
5. Replay: `tools/replay_checks.py` against the runner's archive inventory (CP21-03); its head printed in the log.

## 3. Governance, reservation, caller and purpose

- Ledger read from `governance/phase1-controls` (never the checkout). Current state on 77a7b2f: cap USD 69.70,
  committed USD 60.342171, remaining USD 9.357829, no open reservation. These are facts, not an allowance.
- Proposed reservations (owner decides names and amounts; each added by the owner on the governance ref):
  - base: `reservation:exit-cp22-functional-sdlc-trial-47`, purpose `trial`, workstream A, proposed USD 6.00 (fits the
    remaining cap; at most USD 10 per run);
  - continuation: `reservation:exit-cp22-functional-sdlc-trial-47-resume-1`, consumed once by a distinct process after
    the human wait; cumulative spend of base + continuations stays within what the base trial has left (one aggregate
    account per reservation, CP21-05; numbered single-use continuations, CP20-05/06).
- Caller: `.github/workflows/real-model-trial.yml` (workflow_dispatch only, `asmh-paid` runner), test
  `tests/dev/kvm_real_model_trial.py`, purpose `trial`; the gate `tools/model_budget.py check --reservation --purpose
  trial` and the gateway apply the same rules (`asmh/security/reservation_rules.py`).
- Known trust limits carried into the run: N2-06 (dispatched-ref code), governance branch not branch-protected, no
  OWNER_APPROVER key (so a lost process is charged its full allowance; no reconciliation can be signed).

## 4. Model provenance

Model chosen by the owner at dispatch from the workflow's choices; recorded in the keyed trial identity record with the
harness commit/tree, interpreter/venv digests, runtime images and verification environment; a change between
generations is refused. Every call is logged by the gateway (model id, usage, charge against the reservation
account); the report lists calls per stage and cumulative spend.

## 5. Expected stages, exits and evidence

| Step | Expected observation | Evidence kept |
|---|---|---|
| DISCOVERY, ELICITATION, RESEARCH, DESIGN | each stage task SUCCEEDED with its K5 deliverable accepted by the completion gate; DESIGN compilation accepted, P07 with no capability gap (routes cover all needs, CP21-02) | event log, stage deliverables, run report |
| TEST_AUTHORING + TEST_REVIEW | protected tests authored; vacuity verified; at least one test DENIED by review leads to bounded reauthoring (negative test reauthoring) | approvals with attribution (CP21-01), reauthoring tasks |
| IMPLEMENTATION | build task(s) pass independent verification in microVMs (D's executor); a failed attempt triggers bounded repair, never unbounded retry | verification jobs, attempts, obligation evidence |
| Human wait | the run pauses AWAITING_HUMAN at the source review / qualification-style review; the process ends orderly (suspension recorded), state kept with its keyed identity | identity record, suspension event |
| Human decision | the person reviews and signs with a key registered in the governance reviewer register; nothing is signed by the builder | signed decision file, its binding |
| Continuation | a new Actions run (distinct process) on `-resume-1`; identity gate passes on the exact tree; the signed decision is applied exactly once | continuation record, consumed reservation |
| Merge, system verification, product validation | merge onto the baseline; system verification PASS on the merged product; install journey and product validation PASS on the running service | merge record, system record, product validation |
| P10 / DONE | complete product qualification over every covered criterion (no latest-task slice); project DONE | trace report, final state |
| Failure handling | any lease expiry or infrastructure fault ends in the reaper's bounded disposition (FAILED ENVIRONMENT / RESTART), never a silent stall | lease/reaper events |
| Archive | format-4 sealed archive committed to the runner inventory (CP21-03); replay over it at $0 | inventory head, replay output |
| Spend | cumulative charges per generation recorded in the ledger by the owner after the run; aggregate account never exceeds the reservation | ledger entries, account file |

## 6. How each CP17-01 / CP18-01 criterion would be observed

| Criterion | Observation in this run |
|---|---|
| CP17-01 provider-backed functional SDLC completion | the project reaches DONE with every stage's output produced by the real model, the product independently verified, merged, system-verified and product-validated |
| CP18-01 real stage outputs | stage deliverables come from provider calls (gateway log), not scripts |
| CP18-01 bounded correction / retry / rework | at least one rework or repair is triggered and terminates within its bound (counts in the report) |
| CP18-01 denied-test reauthoring | a TEST_REVIEW denial produces a reauthored protected test that is reviewed again |
| CP18-01 human wait / resume | orderly AWAITING_HUMAN suspension, the person's real signed decision, a genuine signed continuation in a distinct process on a new numbered reservation |
| CP18-01 infrastructure / lease failure disposition | observed if it occurs; otherwise covered only by the zero-cost preflight and KVM liveness rows (stated as not observed in the real run) |

If a criterion is not observed, the report says NOT OBSERVED; it is never inferred from a scripted run.

## 7. Stop conditions

Stop and report (no retry without a new owner authorization) on: any gate refusal (identity, reservation, preflight);
reservation account exhausted; NO_PROGRESS; a stall past the unattended human-wait bound; any security refusal. A
partial run is DIAGNOSTIC, not success.
