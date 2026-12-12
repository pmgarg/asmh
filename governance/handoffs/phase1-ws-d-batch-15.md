# Phase 1, workstream D, batch 15: verification controller in the task flow (checkpoint 4)

Status: wiring batch, builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-15`, based on integration
checkpoint 4 (`phase1/ws-exit-integration` @ d460295). No PR. Story states unchanged; new `integration_pending` items on
S1.9.1 carry `wired` entries and keep their `exercise` requirement.

## What is added

| Item | Story | Implementation | Tests (evidence) |
|---|---|---|---|
| Review jobs for C's JobPort | S1.9.1 / S1.16.3 | `asmh/verify/flow.py` `ReviewJobService.order_review(subject, rubric_family=, project_id=None)`: a VERIFICATION_JOB task (REQUIREMENT_REVIEW, semantic_judge profile) ordered and created by the verification controller, once per (subject, family); unknown family refused; unknown project refused (Unavailable) | `tests/dev/test_verify_flow.py` |
| T12 producer | S1.9.1 | `VerificationController.verify_task`: verifier run -> signed evidence per obligation appended to B's store FIRST -> `obligation_set` recorded on the task by the controller (by, candidate, expected, observed with evidence ids, gaps). The T12 guard `evidence_current_signed` is B's (`asmh.thread.api.evidence_guards`); D does not offer a second one | `test_verify_flow.py` (real Docker runs, PASS and FAIL candidates): written by the controller identity; every observation resolves in the store with the same outcome, channel and candidate and is CURRENT; plan for another task refused |
| SPEC threat-model binds for B's `compose_binds` | S1.17.4 | `threat_model.spec_binds_provider(profiles_of)`: (view, requirement id) -> threat-model binds of the requirement's project; `requirements_digest(view, project)` over every live requirement (id, version, asmh.req spec_binding); `ThreatModelRegistry.from_view` reads the records inside the transaction | `test_threat_model.py::test_spec_binds_provider_computes_the_project_requirements_digest_from_the_view`: refuses without a reviewed model, binds its digest once reviewed, stale after a requirement change, {} without the profile, None for an unknown requirement |

## Correction found while wiring

`VerificationRun.observations` (batch 5) labelled every result CONTROLLER_OBSERVED. LLD C13.3 says results produced in
the candidate's process are CANDIDATE_REPORTED and never satisfy an obligation that requires controller observation. It
now reports the channel by execution profile and carries the candidate commit. Consequence for the flow: a tier 2
obligation (`requires_controller_observation`, set by `expected_obligations` for tier 2 tests) is satisfied only by
black-box (controller-observed) protected tests. `test_verify_service.py` was updated to assert both sides.

## Open for other workstreams (ledger)

* A: compose `VerificationController` in ControlPlane with B's `evidence_guards`, and `compose_binds(requirement_binds,
  spec_binds_provider(profiles_of))` for the requirement subject; `review_jobs=ReviewJobService(engine, clock, budget)`.
* C: `RequirementsService` orders the scope review before it creates the requirement, so the job service cannot find the
  project from the subject; pass `project_id=task["project_id"]` to `order_review`.

## Checks run

* `test_verify_flow.py` 5, `test_threat_model.py` 23, `test_verify_service.py`, `test_signed_evidence.py`, `test_registers.py` 51.
* Full shared suite (`tools/run_tests.py`): 6,686 passed, 0 failures, 0 skipped. pyflakes clean, import contract kept,
  gate state writers PASS, plan check PASS, protected paths unchanged.
