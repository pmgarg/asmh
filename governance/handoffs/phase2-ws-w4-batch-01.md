# Phase 2 workstream w4, batch 1: product validation (S2.8.1, S2.8.2, S2.8.3)

Builder evidence only. Not reviewed, not accepted; the ledger is unchanged (phase 2 stories stay NOT_STARTED in the phase 1
plan check until A composes phase 2). Base: main af97e7a. New files only; no phase 1 module changed.

## Stories, code and tests

| Story | Requirement | Code | Tests |
|---|---|---|---|
| S2.8.1 exploratory validation job | FR-VR-34, FR-VR-35; LLD C13.23, C13.24 item 3; AT-FR-VR-34 (APV-10, APV-11, APV-11p) | `asmh/verify/explorer_job.py` | `tests/dev/test_explorer_job.py` (34) |
| S2.8.2 merge-tree validation on a real repository | FR-VR-37; AT-FR-VR-37 (APV-09, APV-09n, APV-09p) | phase 1 `ProductValidationService` (unchanged) | `tests/dev/test_merge_tree_regression.py` (4) |
| S2.8.3 regression scenarios, review, routing | FR-VR-38; AT-FR-VR-38 (APV-21..23, K-09) | `asmh/verify/regression_scenarios.py` | `tests/dev/test_regression_scenarios.py` (16) |

**S2.8.1.** `product_explorer` job: inputs are only the declared surfaces (`job_inputs`; journeys, checks, expected values,
examples, defect lists, tests, source, agent context are refused by name at any depth); a controller `Recorder` hash-chains every
action and observation; stage `sweep` is the phase 1 deterministic `Explorer`, stage `adaptive` asks a policy for the next action
from observations (`FrontierPolicy`: follow-ups to acknowledged writes and boundary inputs; `ModelPolicy`: Messages API through a
`ModelGateway.handle`-shaped callable, cacheable system prefix, bounded prompt, call cap, usage recorded, two unusable answers ->
deterministic fallback, budget exhaustion -> INCOMPLETE). Every finding is a hypothesis until `confirm` re-derives it from the
recorded trajectory with its generic oracle; unconfirmed hypotheses are never defects.
Real product (Docker product sandbox, exploration alone, no journeys): dead control, FE/BE mismatch, no persistence, state lost on
restart, crash in a journey, and a sixth seeded defect (non-ASCII input crashes the handler) that only the adaptive stage finds;
the clean product has no finding and completes.

**S2.8.2.** Real git repository: branch a (store connection attribute renamed) and branch b (per-payer summary on the home page
through the old attribute) touch disjoint files, merge without conflict, unit tests pass on a, b and the merge tree, and each branch
passes a full product validation session alone. The MERGE_CANDIDATE session of the exact merge tree is FAIL with
REGRESSION_AFTER_INTEGRATION and the merge check refuses; without a session it refuses too; a clean branch c merge tree passes and
the merge check returns its session.

**S2.8.3.** `scenario_from_ticket` derives an executable scenario from the ticket's recorded reproduction (public actions only,
digest-sealed); `replay` answers RECURRED / NOT_RECURRED / NOT_CHECKED (removed surface or refused write is NOT_CHECKED, never
fixed; clicks re-fill the control's current fields); `RegressionSuite` admits a scenario to the protected test store only after a
QA/reviewer/owner human review that binds a criterion and a GRANTED TEST_REVIEW; SPEC_GAP review -> triage -> requirement
clarification; `route_work_item` maps each route to one owner. Real product: INTERFACE_MISMATCH, STATE_LOST_ON_RESTART and the
non-ASCII SERVER_ERROR tickets recur on the defective build and do not recur on the fixed build.

## Commands and results (2026-12-14, this container, Docker 29.9.3, runner and browser images built locally)

    ASMH_REQUIRE_GRADER=1 uv run pytest -q tests/dev/test_explorer_job.py tests/dev/test_regression_scenarios.py tests/dev/test_merge_tree_regression.py
    -> 54 passed (real-product parts ~14 min)
    uv run lint-imports -> 1 kept, 0 broken; pyflakes on new files -> clean; tools/check_phase_plan.py -> PASS

## Defect found in a phase 1 module (owner D) — W4-D1

`asmh/verify/product_runtime.py` `_HTTP` keeps only `text[:4000]` and `_page`/`_render` parse that truncated text. A rendered page
longer than 4,000 characters silently loses rows and controls, so the expected-state model sees records "missing" (false
NOT_PERSISTED / VIEW_MISMATCH) or controls missing (false CONTROL_NO_EFFECT, hidden surfaces). Reproduced with the clean sample
product after a 2,048-character payer. Fix in every place: parse the full body, keep the 4,000 cap only for recorded text, and
flag truncation as an observation failure. Until then `explorer_job` does not use page rows as evidence of absence (`_page_view`).

## Integration asks (A composes; D owns asmh/verify)

1. Wire `ExplorationJob` into `journeys.validate` / `ProductValidationService` in place of the bare `Explorer`, recording
   `model_usage`; export `ExplorationJob`, `job_inputs`, `RegressionSuite`, `replay`, `route_work_item` from `asmh/verify/api.py`.
2. Use `replay` outcomes for the session's `regressions` of replayable classes (closes LLD C13.23 residual "not a replay").
3. Route `route_work_item` output to the scheduler (repair ticket / architect / research / clarification queues).
4. Paid run (A's reservation): `ModelPolicy` with Haiku 5.5 on the real sample product, 6 variants + clean, max 12 calls each,
   estimated well under USD 1 in total. Question it answers: does a model policy find the boundary defect and add no false alarm.

## Limitations

- No real-model run yet; the model policy is tested through a recorded-answer gateway only.
- Exploration defects have no criterion; a reviewer binds one (or SPEC_GAP). If the owner reads FR-VR-38 differently, this needs a
  focused CR.
- The sample product is the phase 1 expense app; S2.8.4 (nine seeded defects plus the research-to-code slice) waits for S2.7.6.
