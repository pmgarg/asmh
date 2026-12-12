# Phase 1, workstream A, batch 5: scheduler (S1.2.3) with AUTH rules (S1.2.7, part) and kind table (S1.2.8, part)

Branch `phase1/ws-a-core` (PR 18). Builder handoff; no self-acceptance.

| Story | Acceptance (backlog) | State | Evidence |
|---|---|---|---|
| S1.2.3 Scheduler with one-writer rule, dependency and approval guards (FR-TG-02, FR-TG-03, FR-TG-05, FR-RQ-03) | Property tests never lease a guarded task. | CANDIDATE_READY | `asmh/sched/scheduler.py`; `tests/dev/test_scheduler.py` (7 unit cases + Hypothesis property, 300 examples) |
| S1.2.7 Task kinds and AUTH-1..3 (FR-TG-07) | New project runs DISCOVERY and ELICITATION; unauthorised kinds and proposals refused. | IN_PROGRESS | Lease guards for AUTH-1..4 done and tested; refusal of unauthorised task-graph proposals comes with planner admission (S1.2.5). |
| S1.2.8 Project lifecycle, allowed kinds per state, hold (FR-CP-12) | All P transitions tested; scheduler respects allowed kinds and hold. | IN_PROGRESS | Scheduler half done (allowed kinds from K2 `task_kinds`, hold); P transitions and their guards are next. |

## Behaviour (LLD C03.1, C03.2)

* The scheduler never writes state itself and never calls an adapter. `tick()` asks the transition engine for T01
  (PENDING/BLOCKED to READY), T02 (to BLOCKED when a task loses readiness) and T03 (lease). Every guard is evaluated
  again inside the lease transaction (TOCTOU rule, LLD C02.13); `engine.check()` is a new dry run so a task that is
  simply not ready does not log a rejection every tick.
* Lease order: priority, then longest dependency chain (critical path), then id.
* Guards registered by C03 (all read controller-owned projections, never the command):
  `deps_succeeded`; `task_authorized` (AUTH-1 pre-specification kinds need an accepted project request, a planner or
  research role and a read-only workspace; AUTH-2 specification-bound kinds need APPROVED, current, non-stale
  requirement versions, and IMPLEMENTATION/REPAIR need acceptance criteria that exist in those versions; AUTH-3
  OPERATIONS needs an INCIDENT or MAINTENANCE item; AUTH-4 verification jobs must be ordered by the verification
  controller); `project_allows_kind`; `project_not_on_hold`; `no_unreconciled_dependent_intent` (INV-11: INTENDED,
  EXECUTING, UNKNOWN or MISMATCH intents of a dependency block); `write_lease_free` (one builder read-write lease per
  project tree, FR-TG-03); `not_ready` for T02.

## Test strength

The property test draws project state, requirement approval/version/staleness, tasks (kinds, dependencies, criteria,
trees) and random mutations interleaved with ticks. An independent oracle, written from the rules above and evaluated
on the snapshot taken before each tick, must allow every lease the scheduler made, and after each tick there is at
most one builder writer per tree. Mutation check: 8 seeded guard bugs (stale ignored, live intent states narrowed,
dependency state ignored, writer states narrowed, criteria not checked, request acceptance ignored, kind table
ignored, version not checked) are each killed by the file.

## Also in this batch

* `tests/dev/test_transitions.py::test_fencing_token_must_match_the_current_lease` was failing on e7baf79 (reported by
  workstream B): its fixture wrote the old `fencing_token` field; since batch 4 the lease token is `lease_token`. The
  fixture now writes `lease_token`; the engine was right.

## Not in this batch

* `runtime_negotiable`, `capability_available` and `budget_reserved` (other T03 predicates) are owned by workstream C
  and the budget story; tests stub them as true. The reaper and waiver-expiry slots in the loop come with S1.2.4/S1.2.8.
* CI: PR 18's lane check fails because the batch 1 CI wiring (`.github/workflows/ci.yml`) has no phase 1 owner;
  waiting on the owner's choice (A owns CI, or a separate CI PR).
