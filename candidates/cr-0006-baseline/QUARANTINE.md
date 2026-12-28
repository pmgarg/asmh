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

## A second reason for two tasks (DEC28-17, external review of 28 December 2026)

The scores of `notes-saas` and `rate-limiter` have a second fault, which the separated grader does not cure: the tests that made
them let wrong products pass (FR-EV-09, FR-VR-02). Nothing in the tests checked, for example, that a tenant without notes leaves the list, that
a refused delete is not written down as a delete, that titles of two words are compared without case, or that `tokens` cannot be set.
The tests have only become stricter, so a success may have been counted too often and never too seldom. How often is not known.

These scores are quarantined for this reason as well:

| Report | Task | plain agent | best of N | refinement | harness |
|---|---|---|---|---|---|
| `candidates/cr-0006-baseline/report.json`, run 48878798478 | notes-saas | 1.0 | 0.8 | 1.0 | 1.0 |
| the same | rate-limiter | 0.8 | 0.4 | 0.8 | 0.0 |
| the same | mean of all 11 tasks, which contains both | 0.873 | 0.655 | 0.873 | 0.709 |
| `candidates/review-05/multistep-report.json`, run 48933288088 | notes-saas | 0.8 | 1.0 | 0.8 | 0.8 |
| the same | rate-limiter | 0.8 | 0.8 | 0.8 | 0.8 |
| the same | mean of its 4 tasks, which contains both | 0.9 | 0.85 | 0.9 | 0.8 |

So are the comparisons between the four configurations in these two reports, and every figure under `R1` or `R3` in
`candidates/phase0-exit/fr-ev-04-reconciliation.json` that rests on hidden tests: `agent.task_success`, `agent.recovery_rate`,
`business.cost_per_verified_project_usd`, `cost.pareto_frontier`, `multistep.per_step_success`, `multistep.whole_sequence_success`,
`multistep.cumulative_regression`, `product.hidden_acceptance_pass_rate`, `product.regression_rate`,
`project.complete_product_success` and `project.requirement_coverage`.

Not affected by this second reason: `candidates/review-05/regrade-report.json`, which has neither task, the scores of the other nine
tasks, and all figures of tokens, cost and time.

The scores were made with the tasks `sha256:58d58737…36fb` (notes-saas) and `sha256:0cb2fe77…730d` (rate-limiter). The corrected tasks have
new digests (CR-0101), so no later result can be compared with these. The reports are unchanged and their digests still verify. The
acceptance of phase 0 of 12 December 2026 and its signed records stay as they are.
