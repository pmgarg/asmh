# WS-A batch 35: evaluation projects are unforgeable (CR-0012, owner condition C1)

Branch `phase1/ws-a-core`. Story S1.1.2 (engine). CR-0012 (APPROVED 2026-12-13 10:21 UTC, owner conditions 10:22 UTC).

`asmh/core/evaluation.py` `evaluation_refusal(entity_type, previous, data, actor)`, checked by the TransitionEngine
at every project write (`_write_entity`: create, create_many, record_data, effect patches; and `transition`), in
the committing transaction, next to the phase enablement refusal:

* `evaluation` may be present only when the project is created, and only by `TRIAL_RUNNER`
  ({"id": "asmh-trial-runner", "kind": "service"}); a human, another service, the evaluation operator or an agent
  is refused (PolicyDenied);
* fixed shape: exactly protocol_digest (sha256:<64 hex>), trial_id, arm;
* no later write may add, change or remove it.

Exported from asmh.core.api: TRIAL_RUNNER, EVALUATION_KEYS, evaluation_of, evaluation_refusal,
evaluation_shape_problems. B's operator guards (CR-0012 item 6) rely on it: a project's evaluation data is the
creation data. Whether the protocol digest is owner-approved and carries the current operator rule is EXIT's port
(asmh.evals), not the engine's.

Tests: `tests/dev/test_evaluation_projects.py` (37, memory and SQLite): forged creators, bad shapes, a normal
project can never become an evaluation project, no change/removal by record_data, an effect patch or a transition.
