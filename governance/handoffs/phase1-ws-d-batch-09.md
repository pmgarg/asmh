# Phase 1, workstream D, batch 9: judge requalification and revocation, provenance/threshold/comparator registers (S1.17.13, S1.17.14)

Status: S1.17.13 IMPLEMENTED; S1.17.14 IMPLEMENTED. Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-09`, stacked on `phase1/ws-d-batch-08`. No PR (2026-12-12 process change).

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.17.13 Judge requalification and revocation (final audit J04) | FR-VR-31 | "A failed requalification or revocation removes PASS authority at once; FA-J04 cases pass." AT-FR-VR-31: FA-J04-a to e rejected (pass then failed requalification, expiry, revocation, weak HIGH subset, changed configuration); FA-J04-p accepted. | `asmh/verify/judges.py` | `tests/dev/test_judges.py` (43): FA-J04-a, b, c, d, e, f, p, p2 on the runtime registry; weak HIGH subset backed by tagged items; the review-round attacks RV11 (revoked set, loosened thresholds incl. NaN/inf/strings/0/negative), RV12/RV13 (old data and re-registered items never restore authority), RV16 (respelled version/digest identity), RV17 (punctuation significant), RV18 (failing run on stale items is recorded and suspends; family canonical), RV19 (abstentions); labeller and revoker authority; INVALID_RUN recording; persistence through the transition engine (restart keeps "latest decides" and reuse detection); phase gate (fallback HUMAN_REVIEW before phase 4, constant checked against capability-availability.yaml); differential: `derive_calibration` equals the reference `semantic.derive_calibration` on 600 random reports, Wilson bound / sample sizes / canonical version and digest forms equal the reference |
| S1.17.14 Provenance, threshold and comparator registers with class-level tests (final audit J07) | FR-SM-16 | "STR-11 to STR-13 pass on the runtime build; a new gating site without a register entry fails review." AT-FR-SM-16. | `asmh/verify/registers.py`; fail-closed fixes in `asmh/verify/oracles.py`, `asmh/verify/journeys.py` | `tests/dev/test_registers.py` (38): STR-11 (product evidence store, manifest attestations, judge item sets and revocation refuse other origins), STR-12 (every POLICY threshold attacked with 14 loosening values, directly and through `derive_calibration`), STR-13 (one probe per registered comparator, 32 sites; the test fails if a comparator has no probe), completeness (AST scan of asmh/verify, asmh/gates, asmh/sched/integration: every function that can return a positive decision literal is registered or listed as not a decision with a reason; a planted site is caught), every register entry resolves to real code |

## What the code does

* `JudgeRegistry` (C13.9, C13.22): human-registered calibration item sets (qa, reviewer or owner role from the trusted role
  store; K5 `calibration-item-set`), controller calibration reports (K5 `judge-calibration-report`, metrics and status derived
  by SR-02), revocations, and `qualification(family, judge, risk_class)`: the newest report or revocation of
  (canonical family, judge identity) decides; expired, NOT_CALIBRATED, INVALID_RUN and REVOKED give no authority; HIGH and
  CRITICAL jobs need their class's breakdown, backed by tagged items, to derive CALIBRATED on its own counts.
  Persisted as `record:calibration_item_set`, `record:judge_calibration`, `record:judge_revocation` through A's `put_record`.
* `registers.py` lists the runtime stores, threshold sites and comparator sites in workstream D's packages, in the reference
  register's form.

## Deviations and decisions (no contract change)

* Revocation storage: the K5 judge-calibration-report `status` enum has no REVOKED value (the reference stores a REVOKED
  report). A revocation is its own controller record that takes part in the same "latest record decides" order; the
  behaviour equals the reference (FA-J04-b).
* Stricter than the reference, all fail-closed: thresholds outside their domain (an error-rate bound <= 0, a rate > 1, an
  unknown key) are recorded INVALID_RUN (the reference divides by zero on 0); item sets labelled by fewer than two people
  are INVALID_RUN (K5 `labelled_by` minItems 2; the reference records NOT_CALIBRATED); labellers need a qa, reviewer or
  owner role (the reference accepts any registered human: RV13-J04-b, INFO, closed here).
* Prompt digests are stored in canonical form before K5 validation, so a respelled digest is recorded under its real key.
* STR-13 found five fail-open sites in batch 7/8 code, now fixed: `oracles._expected_output` passed when the oracle had no
  expected value; `oracles._same` / `journeys.values_kept` treated NaN as equal to NaN; `oracles.resource_verdict` read a
  NaN measurement as within the limit; `oracles.execution_score` gave a score above 1 with negative weights. The reference
  differential test for `oracles.evaluate` now allows a difference only where ours is UNVERIFIABLE for one of these reasons.
* APV-2 ("no open mandatory defect") is PASS for a subject with no tickets, as in the reference; the STR-13 probe checks that
  APV-1 and APV-3 (the session items) are never PASS for an unknown subject.

## Open items

* The calibrated-judge capability is phase 4 (capability-availability.yaml): in phase 1 every qualification is refused and
  judged items route to HUMAN_REVIEW. Rubric scoring itself (S1.9.8) waits for the owner's decision on CR-0007.
* Register scope: the scan and registers cover workstream D's packages. Sites in other packages (for example the SR-23
  minimum improvement in asmh/evals/promotion.py) belong in their owners' registers in the same form.
* `verify.recovery:classifier_accuracy.threshold` is registered as OWNER_PENDING (AT-FR-VR-08 threshold, batch 4 handoff).

## Checks run

* `tests/dev/test_judges.py` 43 passed, `tests/dev/test_registers.py` 38 passed, product runtime/journeys/validation
  non-Docker tests passed after the fail-closed fixes.
* Full shared suite (`tools/run_tests.py`, ASMH_REQUIRE_GRADER=1, Docker up): 5,354 passed, 0 skipped, 0 failed. pyflakes clean;
  import contract kept (`lint-imports`); `tools/check_gate_state_writers.py` PASS; `tools/check_phase_plan.py` PASS.
