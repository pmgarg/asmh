# Phase 1, workstream D, batch 12: evidence-grounded rubric scoring (S1.9.8) and owner directions of 2026-12-12

Status: S1.9.8 IMPLEMENTED (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-12`, stacked on
`phase1/ws-d-batch-11`. No PR (2026-12-12 process change).

## Story

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.9.8 Verification rubrics, evidence-cited scores and mandatory-item gate pass rules | FR-VR-17 | "Evidence-less scores rejected; one failed mandatory item fails the gate." AT-FR-VR-17. | `asmh/verify/rubrics.py` (RubricScorer, HeldEvidence, derive), gate rule in `asmh/gates/evaluator.py` (batch 1), prohibition coverage in `asmh/verify/manifest.py` (batch 7) | `tests/dev/test_rubrics.py` (35): a positive score without evidence is refused by the K5 schema and recorded REJECTED; one failing mandatory item gives FAIL with weighted score 1.0, and a gate whose mandatory item takes that outcome FAILS; UNVERIFIABLE mandatory is FAIL; only PASS items count and FAIL / UNVERIFIABLE / unscored / reset items stay in the denominator; ties take the lower band; unusable rubrics (no mandatory item, no PASS band, duplicates, bad bands, empty, threshold outside [0, 1]) refused; claimed item verdicts or aggregates that disagree with the scores refused (SR-07); fabricated, re-digested, unsigned, stale, other-subject, failing-but-scored-passing and kind-mismatched citations reset the item (rule 1, AT3-04, rounds 5-6); the job fixes the rubric family (RV20-J04-a); before phase 4 every score waits for a human with the qa/reviewer/owner role who is not involved, and a human cannot pass what the evidence fails; revoked or HIGH-risk-uncovered judges give HUMAN_REVIEW; records persist through the transition engine; derivation equals the reference `derive_rubric` on 400 random rubrics |

## Owner directions applied (2026-12-12 12:55-13:09 UTC)

* CR-0007 option 1 (binary PASS weighting, all optional items in the denominator, explicit PASS band, mandatory items
  pass on their own). The change against LLD C13.7 / FR-VR-17 is recorded in CR-0007 on `governance/cr-0007`.
* Verifier validation thresholds stay FNR 5% (mandatory levels), FPR 10%, mutation 0.70. Fix in
  `asmh/verify/validation.py`: each level now reports its own measured FPR (before, a level after a failing one was
  reported as 1.0); empty seeded or known-good sets never qualify (test
  `test_per_level_counts_and_rates_are_reported_and_empty_sets_never_qualify`).
* UNKNOWN re-diagnosis is bounded: `MAX_UNKNOWN_DIAGNOSES = 2` per task, consecutive or not, then ESCALATE; the count is
  persisted on the task and survives a restart (`asmh/verify/recovery.py`, tests in `test_verify_recovery.py` and
  `test_verify_recovery_persist.py`). The earlier behaviour (a known diagnosis in between reset the count) is gone.
* Pending A-B-D integration items are recorded in the ledger as `integration_pending` on S1.9.1, S1.9.5, S1.9.8,
  S1.11.2, S1.11.3, S1.17.1 and S1.18.3, each to be exercised in the integration checkpoint before phase 1 exit.

## Open items

* `HeldEvidence` is filled by the controller in memory in phase 1 tests; the checkpoint-2 batch backs it with WS-B's
  evidence store (listed in `integration_pending`).
* Judged scoring can derive PASS only from phase 4 (calibrated_judge); until then HUMAN_REVIEW.

## Checks run

* Full shared suite (`tools/run_tests.py`): 5,459 passed, 0 failures, 0 skipped. pyflakes clean, import contract kept, gate state writers PASS, plan check PASS, protected paths unchanged.
