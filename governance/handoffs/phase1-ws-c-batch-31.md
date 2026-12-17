# Phase 1 workstream C, batch 31: the run sees the specification review's findings on each draft

On batch 30 (`3c4815f`, frozen `phase1/ws-c-cp15f`). Finding from A's real-model run 7 (CI 49410515320, PR 55
comment): ELICITATION completed with 6 ACCEPTED drafts, then the automated spec review (asmh.req.review.check_set,
FR-RQ-07) failed `testability`, and the run never saw the findings (computed after it). Same class as run 6: a
deterministic check the agent cannot see. Also: 7 constraint.add refused (`source_refs`, checker names outside the
K5 enum) and 4 drafts cited assumptions no earlier report recorded. No story changes state.

## Choice: option (a), refuse at draft time

`requirement.draft` (asmh/req/proposals.py, new `draft_review_problems`) runs the same check_set over the project's
DRAFT set (as attach_review does) with and without the new draft. The findings that the draft adds are: its own
criterion lint, a vague statement, a NON_FUNCTIONAL draft without quality_characteristic/target, and a conflict with
the drafts already there (same title; same Given/When with another Then). If there are any, the draft is refused, the
REJECTED ack lists them and nothing is recorded. Q01 already requires criteria_linted, so such a draft could never be
submitted, and refusing it early lets the run fix it in place. Findings about the elicitation report (open
ambiguities, conflicts, unanswered questions) stay with the report. A redelivered draft is excluded from its own
comparison. Human/API drafts (`RequirementsService.draft`) are unchanged. Option (b) was not chosen: it needs an ack
field the K1 proposal-ack schema has no place for.

## Instruction (TaskContext.DELIVERABLES["ELICITATION"])

States the review rules (Given/When/Then each present; an observable Then; no vague word without a number;
NON_FUNCTIONAL needs `quality_characteristic` and `target`; no shared title or Given/When with another Then). It also
says that an ASM-n must be recorded in an earlier `elicitation_report.submit` of the task before a draft cites it,
and that the review fails on OPEN BLOCKING/MAJOR ambiguities, OPEN conflicts or UNANSWERED questions. For
constraint.add it says to use only the schema's fields (no `source_refs`) and lists the K5 entity's `checker.name`
enum (the proposal body schema does not carry it; a test keeps the list equal to the enum), with MANUAL for a check
no checker covers.

## Tests

* test_req_proposals.py: a new refusal test (no observable Then, empty Then, vague, NON_FUNCTIONAL, same Given/When
  with another Then; a clean draft and its redelivery pass). The review-attachment test now records its failing
  second draft through the service path.
* test_task_context.py: an instruction test.
* On A's ws-exit-realmodel d8a7f34 merged with this branch: test_integration_flow, trial_runtime, pi_greenfield,
  pi_proposals_composed, req_proposals, task_context and requirements_composed all pass (302).
