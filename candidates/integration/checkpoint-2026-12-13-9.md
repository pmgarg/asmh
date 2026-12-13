# Integration checkpoint 9 (2026-12-13, ~08:15 UTC): builder evidence, NOT acceptance

Composition: branch `phase1/ws-exit-integration`, base = main 3f78622 (checkpoint 8, PR 43), plus the owners' tips.
No code conflicts; the ledger was merged mechanically; plan rule 7 holds (other owners' files byte-identical to
their frozen phase1/ws-<x>-cp9 refs).

| Input | Commit |
|---|---|
| base main (checkpoint 8, PR 43) | 3f78622 |
| A phase1/ws-a-core = ws-a-cp9 (batch 26: S1.16.6 SR-24 risk-sensitive priority selection, CANDIDATE_READY on CI 49083492522) | cb43233 |
| B phase1/ws-b-policy (judge path through D's TestInterfaceGateway; S1.4.4/5.1/5.2 CANDIDATE_READY, CI 49082553161, KVM 49082553179) | 63236f4 |
| C phase1/ws-c-cp9b (batch 14 increment workspaces on the runtime path; 15a Pi smoke schema fix; 15b CR-0010 warm start) | 4ab335a |
| D phase1/ws-d-cp9 + ws-d-batch-23 (CR-0010 record_intake_baseline; S1.18.2 B item exercised) | 28fe67c, 2f649b5 |
| governance/phase1-controls (CR-0010 APPROVED; model-spend: smoke 1 and 2 settled, smoke 3 reserved) | 0194992 |

## Result

* Changed and affected suites on the composed head (20 files: integration flow, structural conformance, composed
  kill drill, crash recovery, planner admission, SR-24, capabilities, runflow, verify composed/flow/lifecycle,
  requirements composed, gates composed, intake baseline, warm start): 617 passed before the last two fixes (both
  re-run green: structural conformance 115 passed, CR-0010 and increment tests 6 passed). Locally the Pi image
  build could not reach npm (5 errors in test_pi_composed) and 3 suites skip without the grader/runner image; the
  PR's CI runs everything through `tools/run_tests.py`, which refuses any skip or xfail.
* Import contract kept, phase plan check PASS, accounting lint PASS, protected paths unchanged.

## What this checkpoint adds

* **CR-0010 baseline 0 (owner card 2026-12-13 07:34 UTC).** A project's first increment starts from the
  owner-accepted intake commit. D's `IntegrationController.record_intake_baseline` writes the sequence-0
  record:verified_baseline from the project's GRANTED DISCOVERY approval (greenfield: empty initial commit;
  brownfield: the report's repo commit). The composition adds:
  * `ControlPlane.approval_problems(rec)`: B's currency at use time (stored record, GRANTED, unexpired,
    binds digest = the subject's current digest, no revoked bound evidence);
  * `intake_baseline(controller, approval_id)`;
  * `intake_approval_current(pid)`, the port C's warm start calls instead of evidence for baseline 0;
  * `capability_register_digest(pid)` for BaselineSources;
  * `increment_workspace` passes sequence and basis; `increment_workspaces(repo=, root=)` gives C's
    IncrementWorkspaces.
* **SR-24 (S1.16.6, FR-TG-10).** The control plane derives each planning cycle's priorities (reference kernel as
  the oracle). No IMPLEMENTATION or REPAIR task is admitted before a planning cycle, or outside the derived
  priorities or the selected capability's criteria. The capability register now gets its evidence from B's signed
  store by default (before this, a composed plane with a register could not pass T12).
* **Structural conformance**: both new GRANTED readers (A approval_problems, D record_intake_baseline) are
  registered as AUTHORITY uses.

## Composed tests added (tests/dev/test_integration_flow.py)

* test_a_regressed_capability_is_planned_before_new_growth: T12 VERIFIED from B's store, STALE -> REGRESSED, repair
  selected first, GROWTH label on the regressed capability refused.
* test_baseline_0_is_the_owner_accepted_intake_commit_judged_by_b_cr_0010: D writes baseline 0 from the owner's real
  DISCOVERY approval; C's warm start builds the first increment from it through A's port; another commit or
  approval is refused; once the owner's approval expires the same call is refused with nothing checked out.

## Ledger (of 105)

85 CANDIDATE_READY, 9 IMPLEMENTED, 5 IN_PROGRESS, 6 NOT_STARTED, 0 ACCEPTED.

## Open

* S1.6.2 real-model Pi smoke. Smoke 1 failed with HTTP 400: C's edit-tool schema used the draft-07 tuple form.
  Smoke 2 fixed the calc bug in 3 model calls, but D's monitor correctly flagged the builder reading its context
  bundle under /asmh/ (the harness's own path); C moved the bundle to /task/context-bundle (43551cd). Smoke 3 has a
  USD 0.05 reservation. Spend so far is USD 0.005527 of 75.
* C closes the S1.17.8 integration_pending item with the baseline-0 test once this merges.
* A next: S1.16.5 (reference kernel as conformance oracle), S1.16.1, S1.16.2.
