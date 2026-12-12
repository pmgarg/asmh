# Phase 1, workstream A, batch 6: project lifecycle (S1.2.8); scheduler aligned with K5 reference forms

Branch `phase1/ws-a-core` (PR 18). Builder handoff; no self-acceptance.

| Story | Acceptance (backlog / FR-CP-12) | State | Evidence |
|---|---|---|---|
| S1.2.8 Project lifecycle machine, allowed task kinds per state, hold attribute (FR-CP-12) | All P transitions tested; scheduler respects allowed kinds and hold. FR-CP-12: every P01-P18 exercised; the scheduler refuses READY for a kind the state does not allow and leases nothing on hold. | CANDIDATE_READY | `asmh/sched/project.py`; `tests/dev/test_project_lifecycle.py` (35 cases x 2 stores) |
| S1.2.7 (continued) | | IN_PROGRESS | AUTH-3 and AUTH-4 tightened (below); proposal refusal still comes with S1.2.5 |
| S1.2.3 (amended) | | CANDIDATE_READY | K5 reference forms (below); mutation check re-run: 9 of 9 seeded guard bugs killed |

## S1.2.8 behaviour

* C03-owned P predicates over controller projections of the same project only: `request_accepted` (boolean True plus
  owner and risk class), `requirement_approved` (an APPROVED requirement), `increment_tasks_succeeded` (an IMPLEMENTATION
  task SUCCEEDED and no IMPLEMENTATION/REPAIR task unfinished), `release_deployed`, `release_not_deployed`. All other P
  predicates belong to C04 (approvals, owner identity), C06 (`change_needed`), C07/C08 (design compilation), C09
  (research depth) and C14 (evidence); they are stubbed in these tests and fail closed when unregistered (tested on P07).
* Effects: `planning_task.create(<kind>)` creates a PENDING task created by `asmh-control-plane` with the authorisation
  basis the kind needs (PROJECT_REQUEST for pre-specification kinds; DESIGN gets every APPROVED, non-stale requirement
  as K5 versionRefs; OPERATIONS gets a MAINTENANCE basis with a maintenance-item id and the project as affected
  component, as the reference kernel does). `tasks.cancel_all` (P17) marks unfinished tasks `cancel_requested` in the
  same transaction; the scheduler then fires T18 (guard `no_live_lease`, now registered by the lease manager). Tasks
  with a live lease are cancelled through the run (R09, T19), which is S1.2.6.
* Hold: `hold` / `release_hold` record `on_hold` and `hold_reason` as events on the project (not a state). Only the
  control-plane services may place or lift a hold here; owner holds go through C04 authorisation (B), so a human
  actor is refused, including one using a service id. A hold needs a reason.
* Every P transition is fired from every one of its source states with its C03 facts present, checking the target
  state and the planning task kinds created; created tasks are then authorised and leased by the scheduler.

## Scheduler changes in this batch

* K5 forms (agreed with workstream C, who writes requirements): `requirement_refs` are versionRef objects
  `{id, version}`; `acceptance_criteria_refs` are criterion ids `req_<ULID>.AC<n>`, whose requirement must be one of
  the referenced ids and whose id must be in that requirement's `data.criteria`. String refs are refused.
* AUTH-4 now also needs basis ASSURANCE_ORDER and role verifier (as the reference kernel and K2 text).
* AUTH-3 accepts `requirement_refs` or `affected_components`: the K2 text asks for requirement refs of the affected
  components, but P17's retirement task can be created before any requirement exists; the reference kernel records the
  project as the affected component of the retirement maintenance item. This is my reading, flagged for review.
* Mutation check of `project.py`: 7 seeded bugs (non-boolean acceptance, unapproved requirement, unfinished repair
  ignored, any release counts, cancel of finished tasks, other projects' facts, human posing as service) all killed.
