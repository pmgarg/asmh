# Quarantined scores (P0EV-01, owner decision 31, 27 December 2026)

`fr-ev-04.md` and `fr-ev-04-reconciliation.json` in this folder show scores, such as `agent.task_success` 0.87. They are
descriptive only: they come from the phase 0 grader, which ran the hidden tests in the process of the candidate, so a candidate
could write its own result (FR-VR-01, FR-VR-15, FR-VR-16). There is no sign that one did; the scores cannot show it.

They may be read as history. They decide nothing: no acceptance, no promotion, no routing change, no comparison with a later
measurement. Token, cost and time figures were read by the host and are not affected.

The files are unchanged, and their digests still verify. The full list of the reports concerned is in
[candidates/cr-0006-baseline/QUARANTINE.md](../cr-0006-baseline/QUARANTINE.md). What replaces the scores is the remeasurement
S1.15.2 with the separated grader (`asmh/evals/separate_grader.py`).

Since 28 December 2026 the figures that contain the tasks `notes-saas` and `rate-limiter` are quarantined for a second reason: their
hidden tests let wrong products pass (DEC28-17). The same list names each of them. The acceptance of phase 0 stays as it is.
