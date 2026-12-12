# Phase 1, workstream C, batch 5: requirements (S1.7.1-S1.7.5, S1.16.9, S1.17.7)

Status: S1.7.1, S1.7.3, S1.7.4, S1.16.9, S1.17.7 CANDIDATE_READY; S1.7.2 and S1.7.5 IN_PROGRESS (integration with the
WS-A scheduler and the WS-B approvals guard pending, see below). Builder handoff, no self-acceptance. Branch
`phase1/ws-c-requirements`, stacked on `phase1/ws-c-router`. Changes only `asmh/req/` plus shared `tests/` and
`governance/`.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence (`tests/dev/test_requirements.py`) |
|---|---|---|---|
| S1.7.1 Elicitation, spec drafting, criterion linter, automated review rounds (FR-RQ-01, 02, 07) | Criteria have IDs and pass the linter; review report attached. | `linter.py`, `records.requirement_draft`, `review.review_rounds` | linter tests (6 rejections, acceptance, duplicates), `test_draft_gets_stable_criterion_ids_and_lint_results`, `test_review_rounds_refine_at_most_three_times_and_recompute_verdicts` (output validates as the K5 report `review`), `test_lint_errors_and_missing_review_block_submit` |
| S1.7.2 Spec sign-off bound to requirement versions (FR-RQ-03) | Build tasks blocked until approval. | `records.spec_binding`, `spec_approval_request`, `spec_grant_problems`, `new_version`; Q01 via the engine | `test_draft_submit_and_approve_binds_the_version`, `test_build_tasks_reference_only_approved_versions`. The block itself is the WS-A AUTH-2 guard (scheduler), aligned to this data shape on 2026-12-12; the end-to-end test needs that change in the base. |
| S1.7.3 Structured consultation (FR-RQ-06) | Consultation suspends the run and records the answer against the requirement. | `intake.consultation_record`, `answer_consultation`; `RequirementsService.consult/answer/clarify` | `test_consultation_suspends_and_the_answer_is_recorded_against_the_requirement` (T07 through the real engine), `test_clarification_on_an_approved_requirement_is_a_pending_change`, `test_consultation_must_cite_a_current_requirement` |
| S1.7.4 Elicitation report, assumptions, ambiguity severity, acknowledgement at SPEC (FR-RQ-08) | Unsourced values rejected; BLOCKING ambiguity blocks submit. | `records.sourcing_problems`, `blocking_open`, `unvalidated_assumptions`, guard `no_blocking_ambiguity` | `test_unsourced_values_are_rejected`, `test_blocking_ambiguity_blocks_submit` (service check and the Q01 guard), `test_grant_must_acknowledge_unvalidated_assumptions_on_mandatory_requirements` |
| S1.7.5 Minimal discovery report and DISCOVERY approval (FR-RQ-10) | Project reaches REQUIREMENTS only after the approval. | `intake.discovery_problems`, `discovery_submission`; `RequirementsService.submit_discovery` | `test_minimal_discovery_report_checks`, `test_project_reaches_requirements_only_after_discovery_approval` (P02 refused while the approval guard refuses; the real `approval_current(DISCOVERY)` is WS-B) |
| S1.16.9 requirement.derive split from requirement.draft; behaviour-adding children to SPEC (FR-RQ-11) | A DESIGN task cannot submit requirement.draft; a behaviour-adding child needs a SPEC approval. | `records.check_proposer` (proposal-kinds.yaml), `requirement_derive` (SR-14), `record_scope_review`; guards `parent_approved_current`, `derivation_within_parent_scope` | `test_proposal_kind_rules_fr_rq_11`, `test_design_task_cannot_submit_requirement_draft`, `test_behaviour_adding_child_needs_spec_approval`, `test_child_within_scope_waits_for_independent_review_then_q06`, `test_child_within_scope_confirmed_by_qa_reaches_approved`, `test_sr14_matches_the_reference_kernel` (differential, 25 cases) |
| S1.17.7 Stakeholder map and independent requirement review job (FR-RQ-13) | Ambiguous or unverifiable requirement blocks SPEC. | `review.stakeholder_map_problems`, `quality_items`, `apply_quality_review`; `RequirementsService.apply_quality_review` | `test_stakeholder_map`, `test_simulated_answers_are_not_stakeholder_statements`, `test_ambiguous_or_unverifiable_requirement_blocks_spec` |

## Behaviour

* **Linter.** Each criterion needs Given, When and Then; a vague quantifier ("fast", "user-friendly", ...) needs a
  number in the same clause; Then must name an observable outcome (weasel phrases like "works correctly" fail).
  Duplicates are flagged. IDs are `<req-id>.AC<n>` (K5 criterionId).
* **Drafts.** Only planner roles in ELICITATION or DISCOVERY tasks may draft; DESIGN tasks only derive
  (proposal-kinds.yaml, read from the packaged contract). A draft needs a source locator or an assumption record,
  and each assumption id must exist in the linked report. Criterion ids, lint errors and the blocking-ambiguity
  flag are computed by the controller, never taken from the proposal. A changed requirement is a new entity
  (`version` = old + 1, `supersedes` = old id) that goes through Q01 and SPEC approval like any other.
* **Sign-off.** Q01 is refused while criteria fail the linter, no automated review is attached, a BLOCKING
  ambiguity is open, or the independent review found defects. The Q01 command carries the SPEC approval request:
  subject version, the digest it binds (content and clarifications, not the projection counter, as in the
  reference kernel) and the UNVALIDATED assumptions on a MANDATORY requirement. `spec_grant_problems` refuses a
  grant for other content or without every acknowledgement (for the WS-B grant path).
* **Derivation (SR-14).** The parent must be the APPROVED, current, non-stale version. A child with a criterion that
  has no parent criterion adds behaviour and needs Q01 and SPEC approval. A child that appears to add none stays
  DRAFT and a REQUIREMENT_REVIEW job (rubric family derivation_scope) is ordered; only a PASS from a calibrated judge
  or a human QA/owner decision lets Q06 fire; anything else routes the child to Q01.
* **Consultation.** A consultation must cite the current requirement version and one of its criteria. It is
  recorded on the task, an ASK approval is requested, and a blocking one suspends the task with T07 (reason
  CONSULTATION). Only a human answers, with an offered option. The answer is applied once through
  `requirement.clarify`: on DRAFT/PROPOSED it is a clarification (the SPEC binding changes); on APPROVED it is a
  pending change, which the `change_needed` guard (P06) reads.
* **Discovery.** The minimal report validates against K5, journeys name known personas, seeds name known journeys
  and metrics, and a brownfield report must reference the baseline index. It is accepted only in INTAKE/DISCOVERY
  and the DISCOVERY approval binds its digest.
* **Independent review (29148).** The job scores each requirement on necessary, unambiguous, complete, singular,
  feasible, verifiable, correct, conforming, and the set on complete and consistent. A missing item is never a
  pass, the author cannot be the reviewer, and any FAIL or UNVERIFIABLE becomes a quality defect that blocks Q01.
  The stakeholder map lists every class as CONSULTED, SIMULATED or NOT_APPLICABLE with a reason; CONSULTED needs a
  real stakeholder who answered; a simulated persona's answer is never a stakeholder statement.

Research fidelity: P14 §3.1-§3.3, §4.5-§4.6 (rounds of at most 10 questions in the report schema, at most 3 review
rounds, assumptions and ambiguities), P03 §4.1 (requirements as entities), P13/ISO 29148 characteristics.

## Checks (local, 2026-12-12)

* `pytest tests/dev/test_requirements.py`: 45 passed (engine tests on memory and SQLite stores). Full regression
  `tools/run_tests.py`: 4,942 passed, 0 failed, 0 skipped (6 min 21 s). lint-imports kept;
  pyflakes clean.

## Integration points and limits

* Stand-ins in the tests, named as such: the approvals port and the in-transaction `approval.request` handler
  (WS-B owns both and the `approval_current` predicate), and the verification-job port (WS-D creates
  REQUIREMENT_REVIEW jobs and derives item verdicts by SR-07). Predicates owned by other workstreams are allow-all
  in these tests; the C06 predicates are real (`REQUIREMENT_GUARDS`: criteria_linted, no_blocking_ambiguity,
  parent_approved_current, derivation_within_parent_scope, change_needed), for WS-A to register.
* The elicitation report passed to `submit_spec` must be the record resolved from its artifact reference (WS-B
  artifact store); the service refuses to submit a requirement with a linked report when none is supplied.
* Design gap, recorded not patched: K5 has no schema for the stakeholder map (discovery-report `stakeholders` has
  no status field). The map is validated in `asmh/req/review.py`; a CR for a K5 field is the clean fix.
* Generating `spec/requirements/*.md` files from entities (C06.1) and the always-loaded project rule file belong
  with the repository workspace work (C08/C11 workspaces), not this batch.
