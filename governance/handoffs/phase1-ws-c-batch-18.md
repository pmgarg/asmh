# Phase 1 workstream C, batch 18: C06 committers for agent proposals (C02.9 owner commits)

Branch `phase1/ws-c-batch-18` (on `phase1/ws-c-batch-17` b6b56f4, frozen ref `phase1/ws-c-cp12`). Stories S1.7.1,
S1.7.3, S1.7.5, S1.16.9 (code in `asmh/req/proposals.py`, `asmh/req/service.py`). IMPLEMENTED until CI is recorded.

## For A's ProposalPipeline (asmh/sched/proposals.py, ws-a-core 3914164)

`asmh.req.api.proposal_committers(requirements_service) -> {kind: committer}`; committer(ctx) ->
{"entity", "id", "version"}; ctx: .proposal, .run (RunView, `run_id` used), .task (data + "id", "state"), .body,
.idempotency_key. AsmhErrors propagate (REJECTED ack). Kinds:

| kind | commits | returns |
|---|---|---|
| requirement.draft | Requirement DRAFT; sourcing against the project's `record:elicitation_report`s; the latest one of this task is linked as `elicitation_report` {artifact_id, digest} | requirement |
| requirement.derive | child Requirement DRAFT (SR-14; derivation_scope review ordered when within scope) | requirement |
| requirement.clarify | the requirement, from an answered, unused consultation of this task; redelivery applies once | requirement |
| discovery_report.submit | discovery report on the project + DISCOVERY approval request; brownfield from committed project data (`kind` BROWNFIELD or a `repository`; anything but GREENFIELD without a repository counts as brownfield) | project |
| consultation.request | consultation + ASK approval; blocking -> T07 (CONSULTATION) | task |
| elicitation_report.submit | `record:elicitation_report` (TYPED_RECORD elicitation-report, report digest, task, run) | record |
| constraint.add | `record:constraint`, a K5 entities/constraint (schema-checked; `applies_to` = the task's requirement refs when not given) | record |

Each committer re-checks its proposer pair (proposal-kinds.yaml) and body schema and project scoping. Ids of what it
creates come from (kind, run id, idempotency key) (`stable_id`), so a redelivered proposal commits nothing twice.

## Service changes

* `RequirementsService.draft/derive(..., req_id=None)` and `consult(..., consultation_id=None)` (deterministic ids;
  a known consultation id returns without recording again).
* `consult` now suspends (T07) BEFORE recording the consultation on the task: recording first bumped the task
  version, so the run's checkpoint was "behind the task" and T07's `checkpoint_current` refused every blocking
  consultation on the composed plane. Known limit: a crash between T07 and the record leaves the task SUSPENDED
  with no consultation (fail closed; the owner sees a suspended task).

## Tests

`tests/dev/test_req_proposals.py` (14, memory + sqlite) on A's Platform with B's approvals, calling each committer
with the pipeline's context: draft sourced from a submitted elicitation report, FR-RQ-11 and SR-14, blocking
consultation suspends once and the answer clarifies once, brownfield judged from project data, constraint is a valid
K5 constraint, refused proposer pairs. The pipeline in front (envelope, fencing, K6) is A's and is exercised by A's
composed tests once ControlPlane.proposal_pipeline() composes these.
