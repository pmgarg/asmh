# Phase 2 workstream w4, batch 2: nine seeded-defect acceptance on a real product (S2.8.4 part 1)

Builder evidence only, not reviewed, not accepted; ledger unchanged. Branch `claude/project-thread-gk4m0y` with main
(checkpoint 18, 869f81d) merged in.

## Changes
* `asmh/verify/explorer_job.py`: the W4-D1 workaround is removed (D now parses whole bodies and fails closed on oversize pages),
  so rendered pages count as evidence again, as in every other view.
* `tests/dev/test_apv_seeded_acceptance.py` (17 cases): FR-EV-21 on the production path (ProductValidationService, real build,
  Docker product sandbox, real ledger dependency, headless-browser and API adapters):
  - all nine seeded defects (cannot start, dead control, FE/BE mismatch, no persistence, state lost on restart, crash in a journey,
    mock hiding an integration failure, packaged release differs, regression after integration) are FAIL at the stage that must
    catch them (INCREMENT, RELEASE_CANDIDATE, MERGE_CANDIDATE), each while the product's own unit tests pass (5 of 5), each with
    routed tickets, regression test ids and reproduction, and an evidence digest that re-derives from the stored bundle;
  - positive controls: correct product PASS at RELEASE_CANDIDATE (APV-1 PASS); clean merge tree PASS and merge authorised;
  - the five exploratory cases are found by the product_explorer job alone; the clean product has no finding.
* `candidates/phase2-w4/apv-seeded-acceptance.json`: the archive of that run (per case: stage, subject, unit test results,
  verdict, reasons, tickets, binding, evidence digest and re-derivation, screenshot digests, observation counts).

## Result (2026-12-15, this container)
    ASMH_REQUIRE_GRADER=1 ASMH_APV_ARCHIVE=candidates/phase2-w4/apv-seeded-acceptance.json uv run pytest -q tests/dev/test_apv_seeded_acceptance.py
    -> 17 passed in 711 s
    explorer and replay real tests after the workaround removal -> 10 passed

## Still open for S2.8.4
* Human review of the archive (AT-FR-EV-21 requires it; the archive is not that review).
* Part 2: the thin research-to-code slice (S2.7.6) ending in a product validation session. It needs w1 (design compiler), w3
  (research) and a real model run.
* The archive holds digests, not the evidence bundles; a reviewer re-runs the suite to get the bundles (they include screenshots).

## Request to D (phase 1 owner of asmh/verify), unchanged from batch 1
1. Run `ExplorationJob` adaptive stage in `journeys.validate` / `ProductValidationService` after the existing sweep (same act,
   confirmed findings merged into `exploration.findings`, `model_usage` recorded).
2. Use `regression_scenarios.replay` outcomes for the session's `regressions` of replayable classes.
3. Export `ExplorationJob`, `job_inputs`, `RegressionSuite`, `replay`, `route_work_item` from `asmh/verify/api.py`.
