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
