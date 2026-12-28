# Quarantined scores (P0EV-01, owner decision 31, 27 December 2026)

Every score of phase 0 is descriptive only. The grader of phase 0 ran the hidden tests in the process of the candidate, so a
candidate could write its own result (FR-VR-01, FR-VR-15, FR-VR-16). There is no sign that one did; the scores cannot show it.

This holds for:

| Report | What |
|---|---|
| `candidates/cr-0006-baseline/report.json` | CR-0006 baseline, run 48878798478 |
| `candidates/review-05/regrade-report.json` | regrade of its single-step tasks, run 48933278735 |
| `candidates/review-05/multistep-report.json` | multi-step tasks, run 48933288088 |
| `candidates/phase0-exit/fr-ev-04-reconciliation.json` | the metrics recovered from these three |

They may be read as history. They decide nothing: no acceptance, no promotion, no routing change, no comparison with a later
measurement. The code refuses them, because their reports do not name the separated grading (`asmh.evals.runner.grading_problem`).
The files are unchanged, and their digests still verify.

What replaces them is the remeasurement S1.15.2 with the separated grader (`asmh/evals/separate_grader.py`).

## A second reason (DEC28-17, external review of 28 December 2026)

The scores have a second fault, which the separated grader does not cure: in each of the 11 tasks the hidden tests that made them let wrong
products pass (FR-EV-09). The review named `notes-saas` and `rate-limiter`; a search in the other nine tasks found the same. For example, nothing
checked that a tenant without notes leaves the list, that an expense is approved only once, that an amount is not rounded before the tax, or that
histogram bins may differ in width. The tests have only become stricter, so a success may have been counted too often and never too seldom. How
often is not known.

So these scores, and the comparisons between the four configurations in the same reports, are quarantined for this reason as well:

`candidates/cr-0006-baseline/report.json` (run 48878798478):

| Task | plain agent | best of N | refinement | harness |
|---|---|---|---|---|
| boltons-strutils-releases | 0.8 | 0.0 | 0.8 | 0.0 |
| colorama-truecolor | 1.0 | 1.0 | 1.0 | 1.0 |
| expense-approval | 1.0 | 1.0 | 1.0 | 1.0 |
| invoice-incident | 1.0 | 1.0 | 1.0 | 1.0 |
| isodate-stdlib-tz | 1.0 | 1.0 | 1.0 | 1.0 |
| itsdangerous-key-rotation | 1.0 | 1.0 | 1.0 | 1.0 |
| md-table-injection | 1.0 | 1.0 | 1.0 | 1.0 |
| more-itertools-histogram | 1.0 | 0.0 | 1.0 | 0.8 |
| notes-saas | 1.0 | 0.8 | 1.0 | 1.0 |
| rate-limiter | 0.8 | 0.4 | 0.8 | 0.0 |
| tenacity-backoff-incident | 0.0 | 0.0 | 0.0 | 0.0 |
| mean | 0.873 | 0.655 | 0.873 | 0.709 |

`candidates/review-05/regrade-report.json` (run 48933278735):

| Task | plain agent | best of N | refinement | harness |
|---|---|---|---|---|
| colorama-truecolor | 1.0 | 1.0 | 1.0 | 1.0 |
| invoice-incident | 1.0 | 1.0 | 1.0 | 1.0 |
| isodate-stdlib-tz | 1.0 | 1.0 | 1.0 | 1.0 |
| itsdangerous-key-rotation | 1.0 | 1.0 | 1.0 | 1.0 |
| md-table-injection | 1.0 | 1.0 | 1.0 | 1.0 |
| more-itertools-histogram | 1.0 | 0.0 | 1.0 | 0.8 |
| tenacity-backoff-incident | 0.0 | 0.0 | 0.0 | 0.0 |
| mean | 0.857 | 0.714 | 0.857 | 0.829 |

`candidates/review-05/multistep-report.json` (run 48933288088):

| Task | plain agent | best of N | refinement | harness |
|---|---|---|---|---|
| boltons-strutils-releases | 1.0 | 0.6 | 1.0 | 0.6 |
| expense-approval | 1.0 | 1.0 | 1.0 | 1.0 |
| notes-saas | 0.8 | 1.0 | 0.8 | 0.8 |
| rate-limiter | 0.8 | 0.8 | 0.8 | 0.8 |
| mean | 0.9 | 0.85 | 0.9 | 0.8 |

In `candidates/phase0-exit/fr-ev-04-reconciliation.json` the same holds for every figure that rests on hidden tests: `agent.task_success`,
`agent.recovery_rate`, `business.cost_per_verified_project_usd`, `cost.pareto_frontier`, `multistep.per_step_success`,
`multistep.whole_sequence_success`, `multistep.cumulative_regression`, `product.hidden_acceptance_pass_rate`, `product.regression_rate`,
`project.complete_product_success` and `project.requirement_coverage`. Figures that hold only tokens, spend or time are not affected.

The corrected tasks have new digests (CR-0101), so no later result can be compared with these. The reports are unchanged and their digests still
verify. The acceptance of phase 0 of 12 December 2026 and its signed records stay as they are.
