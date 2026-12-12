# Phase 1, workstream A, batch 7: planner proposals (S1.2.4); task kinds and authorisation complete (S1.2.7)

Branch `phase1/ws-a-core` (PR 18). Builder handoff; no self-acceptance.

| Story | Acceptance (backlog) | State | Evidence |
|---|---|---|---|
| S1.2.4 Planner proposals: DAG validation, bounded objectives, requirement links (FR-TG-01, FR-TG-06) | Cyclic, untraced or oversized plans rejected. | CANDIDATE_READY | `asmh/sched/admission.py`; `tests/dev/test_planner_admission.py` (20 cases x 2 stores + Kahn vs DFS property) |
| S1.2.7 Task kinds and AUTH-1..3 (FR-TG-07) | New project runs DISCOVERY and ELICITATION; unauthorised kinds and proposals refused. | CANDIDATE_READY | lease guards (batches 5, 6) + proposal refusal here |

## Behaviour (LLD C03.1, C02.9; proposal-kinds.yaml)

`PlannerAdmission.submit(task_id, token, body)` checks, then commits every new task in ONE transaction
(`TransitionEngine.create_many`, new, all or none, idempotent per planner task and key):
fencing (live lease, current token); (role, task kind) listed for `task_graph.update`; K5 body schema (unknown fields
refused); at most `max_objectives` (default 3, can only be lowered) distinct objectives, each task names one and has a
non-empty completion check; VERIFICATION_JOB refused (AUTH-4), OPERATIONS/DISCOVERY/PLANNING refused (control-plane
only), role follows kind; specification-bound tasks link APPROVED, current, non-stale versions of this project and
IMPLEMENTATION/REPAIR criteria of those versions; pre-specification tasks need the accepted request; unique client
refs, no dangling dependency (unknown, other project, cancelled or invalidated), no cycle over new plus live tasks
(Kahn); removals only of unstarted tasks of this project that no kept task depends on (recorded as cancel requests,
the scheduler fires T18). Incident repairs (`repairs_incident`) are refused until phase 6 (R31).

Not here: SR-24 (build objectives must be the planning cycle's derived priorities) comes with the capability register
and planning cycle (C03.6).

Mutation check: 11 seeded admission bugs (objective bound, cycle check, dangling deps, requirement version, criteria
membership, removal state, removal dependants, proposal-kinds table, fencing, request acceptance, role) all killed.
