# CR draft S2-01 - `coordination.notice` has no K5 carrier (DRAFT, for owner decision)

* Drafted 2026-12-15 by skeleton workstream S-2 while preparing phase 5 (open item OI-5.1 of
  candidates/skeletons/phase5/build-plan.md). Status: **DRAFT**. Not filed under governance/change-requests (a
  protected path): workstream A or the owner gives it a CR number and files it on a governance branch. Phase 5 is not
  authorised; nothing depends on this CR before then.

## Finding

* LLD C03.12 (draft.4, audit H13): parallel workers coordinate through versioned control-plane records
  `coordination.notice {kind BLOCKER | INTERFACE_CHANGE_REQUEST | DEPENDENCY_READY | CLARIFICATION | CANCELLATION |
  HANDOFF, from_task, subject (interface id@version or task), body, needs_ack_from[]}`.
* Backlog S5.4.3 (FR-TG-14) acceptance: "A JSON Schema for the coordination.notice record (LLD C03.12) is written
  first and checked by the validator (draft.6 gap; none exists yet)."
* K5 has no `coordination-notice` schema and proposal-kinds.yaml has no kind a worker could use to submit one
  (workers change state only through proposals, C02.9). So S5.4.3 cannot start without a contract addition.

## Proposed change (recommended)

A K5 overlay (CR-0005/CR-0013 pattern; the frozen baseline is not edited):

1. Typed record [CR-DRAFT-S2-01.coordination-notice.schema.json](CR-DRAFT-S2-01.coordination-notice.schema.json)
   (Artifact `TYPED_RECORD`, LLD-0.5) with exactly the C03.12 fields, plus control-plane-derived `acks`,
   `routed_proposal_id` and `status` (OPEN, ACKNOWLEDGED, ROUTED, SUPERSEDED, CLOSED; agents may write only OPEN,
   SR-00). The subject is either an interface id@version or a task, never both; INTERFACE_CHANGE_REQUEST must name an
   interface; CANCELLATION, HANDOFF and DEPENDENCY_READY must name a task.
2. Proposal kind `coordination_notice.submit` with body
   [CR-DRAFT-S2-01.coordination-notice-submit.schema.json](CR-DRAFT-S2-01.coordination-notice-submit.schema.json):
   roles `builder`, task kinds `IMPLEMENTATION`, `REPAIR`; commits "Artifact TYPED_RECORD coordination-notice in OPEN;
   `from_task` is the submitting run's task". No new semantic rule.
3. Control-plane handling stays as C03.12 already says: an INTERFACE_CHANGE_REQUEST never changes the interface; the
   control plane raises an `interface_contract.update` proposal for the design owner (planner, DESIGN) and records
   it as `routed_proposal_id`; if accepted, I@v+1 invalidates tasks built on I@v (T20, C03.4). CANCELLATION and
   HANDOFF go through the scheduler (re-lease with a checkpoint).

## Alternative

No agent-submittable record: the scheduler alone writes notices (for example from run results). Rejected as
recommended: BLOCKER, CLARIFICATION and INTERFACE_CHANGE_REQUEST originate with a worker, and C03.12 makes the
record, not chat, the only channel.

## Not changed

K2 (no new states; T20 invalidation already exists), the interface-contract schema, SR rules, every other proposal
body. No new component or agent.

## Validation done for the draft

Both schemas pass Draft 2020-12 `check_schema` and resolve against the K5 registry; a sample
INTERFACE_CHANGE_REQUEST validates and a TASK subject on it is rejected. When approved: add the overlay to
asmh/schemas/overlays, the kind to the proposal pipeline, and valid/invalid examples for the validator.
