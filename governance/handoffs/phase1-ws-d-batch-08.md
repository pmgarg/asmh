# Phase 1, workstream D, batch 8: journeys, exploration, sessions, defect tickets and APV gate items (S1.18.3, S1.18.4)

Status: S1.18.4 IMPLEMENTED; S1.18.3 IN_PROGRESS (screenshots, see below). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-08`, stacked on `phase1/ws-d-batch-07`. No PR (2026-12-12 process change).

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.18.3 Requirement-derived user journeys through UI and API adapters with bound runtime evidence | FR-VR-33, FR-VR-35 | "Seeded defects 'dead control', 'FE/BE mismatch', 'no persistence', 'state lost on restart' and 'crash in a journey' are caught by journeys on the real product; evidence bundle (screenshots, trajectory, logs, API responses, DB diff) bound to artifact, environment, configuration, manifest and requirement versions." AT-FR-VR-33, AT-FR-VR-35. | `asmh/verify/journeys.py`, `asmh/verify/product_validation.py`, `asmh/verify/product_runtime.py` (named operations, pages, form controls, store reads) | `tests/dev/test_product_validation.py`: the five seeded defects on the real sample product, each caught by the journey (JOURNEY_FAILED) and by exploration (CONTROL_NO_EFFECT, INTERFACE_MISMATCH, NOT_PERSISTED / STATE_LOST_ON_RESTART, STATE_LOST_ON_RESTART, CRASH / SERVER_ERROR) while the product's unit tests pass; the correct product passes a full RELEASE_CANDIDATE session; K5 session bound to artifact, environment, configuration, manifest and requirements; evidence bundle with every API response, page observation, store read, log lines and the observed sandbox separation. `tests/dev/test_product_journeys.py`: journeys, model, explorer, verdict, defects and regression checks equal the reference kernel on 241 generated faulty products and 10 seeded simulated faults |
| S1.18.4 Product validation at increment and release candidate as blocking gate items (APV-1, APV-2, APV-3) | FR-VR-37 | "The FUNCTIONALITY gate item APV-1 blocks a release with FUN-1 PASS and a failing session; the six assurance kinds are reported separately in the release evidence." AT-FR-VR-37 (phase 1 part). | `asmh/verify/product_validation.py` | same file: APV-1/APV-2 FAIL with FUN-1, FUN-2, FUN-3 PASS -> the FUNCTIONALITY gate (D1 evaluator, core catalogue) FAILS; correct product -> PASS; stale manifest, requirements or environment -> UNVERIFIABLE; merge check needs a CURRENT PASS MERGE_CANDIDATE session of the exact tree (K04: no manifest blocks); six assurance kinds side by side; STAGING / PRODUCTION_HEALTH refused while deployment is disabled (R31) |

## What the code does

* `journeys.py` ports the reference's expected-state model, journeys, explorer, verdict, defect derivation and regression checks
  over `act()`. The same code runs on the reference simulated products (differential tests) and on the real product.
* The product adapter now calls operations by name through their HTTP binding (`interfaces.api[].http`), reduces answers to
  the model's protocol (ids as strings, nothing else passed on), renders pages and their forms (HTML parser: controls,
  fields, the operation the form's action calls, displayed record ids), submits a control the way its page does (a form
  without an action issues no request), and reads the durable store read-only (`environment.store`, SQLite `mode=ro`).
* `ProductValidationService.validate(snapshot, stage, requirements, environment=...)`: lifecycle, journeys, checks and
  exploration in a fresh sandbox; development build at RELEASE_CANDIDATE, candidate alone at MERGE_CANDIDATE; regression
  replay of open defects (not re-checked -> UNVERIFIABLE); K5 `product-validation-session` and `defect-ticket` records;
  evidence bundle and session in the product evidence store (agents refused, logged). Tickets have a stable defect key,
  join recurrences on other builds, record verified fixes, and close only on a later PASS of the same subject with a QA,
  reviewer or owner decision.
* `apv_items`, `product_evidence_current` (RV14-APV-a) and `merge_check` (the integration controller's
  `product_validation` merge check, RV12-APV-d) re-derive from current sessions and open tickets.

## Open items

* Screenshots: there is no real browser in the runner image, so the evidence bundle holds page observations (controls and
  displayed records), not screenshots. S1.18.3 stays IN_PROGRESS until a BROWSER adapter with a headless browser is added
  to the runner image (CI image change: workstream A).
* Gate evidence: APV outcomes must reach the gate as signed evidence through workstream B's EvidenceProducer (same
  wiring as S1.9.1) once A and B are on main. `merge_check` is ready to be passed as the integration controller's
  `product_validation` check.
* APV-3 / STAGING sessions cannot run in phase 1: no CONFIRMED staging deployment can exist (deployment disabled).

## Checks run

* `tests/dev/test_product_validation.py` 27 passed (6 real-product Docker sessions), `tests/dev/test_product_journeys.py` 14 passed,
  `tests/dev/test_product_runtime.py` 48 passed. Full suite below.
