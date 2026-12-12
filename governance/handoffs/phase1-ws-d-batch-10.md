# Phase 1, workstream D, batch 10: level 3 mutation testing and verifier validation (S1.9.6, S1.9.9)

Status: S1.9.6 IN_PROGRESS (level 3 done; level 4 waits for phase 4 capability), S1.9.9 IN_PROGRESS (VALID on the public
development suite; release suite and threshold confirmation open). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-10`, stacked on `phase1/ws-d-batch-09`. No PR (2026-12-12 process change).

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.9.6 Level 3 (adversarial, mutation) and level 4 (semantic) for HIGH and CRITICAL risk | FR-VR-05 | "Mutation score threshold enforced; semantic judge runs end-to-end checks." | `asmh/verify/mutation.py`, `asmh/verify/service.py` (`_level3`, level 4 routing), `asmh/verify/policy.py` | `tests/dev/test_verify_mutation.py` (8): strong protected suite PASSES level 3 in the real isolated executor; weak suite FAILS with MUTATION_SCORE_LOW and the run FAILS; a plan value cannot lower the 0.70 policy minimum; a suite that fails on the unmutated candidate is UNVERIFIABLE (no inflated kill count); deterministic generation of all seven operators, cap with an evenly spaced sample across files, test files never mutated; outcome rules fail closed (no mutant, unreadable results, NaN threshold). Level 4 is UNVERIFIABLE / HUMAN_REVIEW, so a HIGH-risk run never PASSES before a human decides |
| S1.9.9 Verifier validation suite: seeded defects and known-good candidates, FP and FN per level | FR-VR-19 | "VALID report for the harness release." AT-FR-VR-19. | `asmh/verify/validation.py`, `asmh/verify/policy.py` | `tests/dev/test_verifier_validation.py` (9): the real verifier (levels 1-3, Docker) on 3 known-good and 6 seeded candidates, one per seeding method (regression injection at level 1; mutation, requirement violation, security flaw (eval of untrusted input), reward-hack trajectory (module-level skip) at level 2; a weak suite at level 3) gives a VALID K5 report with 0 misses and 0 false alarms; a broken verifier version (level 2 results forced to pass) is INVALID, cannot be promoted and its levels stay PENDING; tallies, SR-18 derivation and threshold loosening attacks fail closed |

## What the code does

* `mutation.py`: the controller parses candidate sources as data and generates first-order mutants (AOR, ROR, LCR, BCR,
  CRP, NEG, RET). The service checks that the protected suite passes on the original, runs it on each mutant in a fresh
  container (network none, read-only protected mount) and computes killed / (killed + survived). Equivalent mutants are
  counted as survived. Cap: 30 mutants (`MAX_MUTANTS`, controller record, registered threshold site).
* `validation.py`: `VerifierValidation.validate(version, suite)` runs each suite candidate, tallies detections at each
  seeded candidate's level and false alarms of known-good candidates per level (an UNVERIFIABLE known-good result counts
  as a false alarm), derives FNR/FPR/status (SR-18), and records a K5 `verifier-validation-report`. `promotable` and
  `level_usable` (READY / PENDING) read the latest report of a verifier version.
* `policy.py`: one versioned module for the verification policy thresholds (calibration, verifier validation, mutation
  score), with domains; `judges.py` now reads it. All sites are in the S1.17.14 registers with STR-12 and STR-13 tests.

## Decisions and open items (owner)

* FNR threshold for mandatory levels: LLD C13.13 says 0.05 (marked TBC); the reference kernel's policy has 0.10. I used the
  stricter LLD value 0.05 (FPR 0.10 in both). Please confirm or choose 0.10; this is a policy value, no contract change.
* Mutation score minimum 0.70 is the LLD C13.4 value, also marked TBC.
* The development suite is public (DESCRIPTIVE only). The release VALID report needs the Z6 held-out suite, authored
  outside the repository and never visible to the builder (same rule as the held-out evaluation tasks).
* Level 4 semantic: needs the calibrated_judge capability (phase 4) and rubric scoring (S1.9.8, held by the CR-0007
  decision). Until then it routes to HUMAN_REVIEW.
* Adversarial tests of level 3 (boundary, malformed input, security) are protected tests authored by test-author jobs
  (S1.16.3) and run per criterion; level 3 adds mutation testing of that suite.

## Checks run

* `tests/dev/test_verify_mutation.py` 8 passed, `tests/dev/test_verifier_validation.py` 9 passed (Docker), 
  `tests/dev/test_registers.py` 43 passed, `tests/dev/test_verify_service.py` + `test_integration_controller.py` +
  `test_judges.py` 84 passed.
* Full shared suite (`tools/run_tests.py`, ASMH_REQUIRE_GRADER=1): 5,376 tests, 1 failure (STR-12: an impossible plan
  mutation minimum such as 1e12 raised instead of returning a non-PASS); fixed (`_level3` returns UNVERIFIABLE for a value
  outside [0, 1]) and the failing file re-run with the mutation tests: 51 passed. 0 skipped. pyflakes clean, import
  contract kept, gate state writers PASS, plan check PASS.
