# WS-A batch 11: retry backoff and invalidation fan-out (builder handoff, NOT acceptance)

Stories S1.2.1 (FR-SM-04 backoff part) and S1.2.5 (FR-SM-07, FR-GT-05) IMPLEMENTED. Base: main 8586a21 (checkpoint 4).

## Retry backoff (S1.2.1, LLD C03.5)

`Scheduler.tick()` gained a recovery pass for FAILED_RETRYABLE tasks (C03 owns recovery routing):

* T16 (`replan_class`) and T15 (`attempts_exhausted`) fire at once when their guards hold (D's diagnosis decides);
* otherwise T14 (trigger `backoff.elapsed`) fires only after `min(2^attempt x 30 s, 15 min)` with full jitter, a delay
  drawn uniformly from [0, cap]. The first tick that sees the failure records `retry_backoff` {attempt, delay_s,
  not_before} on the task (an event), so a restarted or second scheduler keeps the same wait; `attempt.increment`
  (T14) and `attempt.reset` (T17) clear it. T14's own guards still decide (attempts_remaining, recovery_allows_retry).
* `Scheduler(engine, project_id, clock=, rng=)`; the composition root passes the platform clock.

Tests `tests/dev/test_retry_backoff.py` (7). Mutations: half jitter fails 1, no wait fails 4.

## Invalidation fan-out (S1.2.5, LLD C03.4)

Engine (S1.1.2 extension, `asmh/core/transitions.py`):

* `EffectContext.transition(machine, id, transition_id, guard_inputs=, if_enabled=)`: an in-transaction effect moves
  another entity by its own K2 transition (guards, couples, effects) in the SAME transaction, events caused by the
  effect's event (the reference kernel's nested `fire`). Without `if_enabled` a failing guard aborts everything.
  Nesting is bounded (8).
* `put_record(..., then=fn)`: `fn` runs in the record's transaction (put entities, fire transitions; no patch).

`asmh/sched/replanner.py` `Replanner` (owner C03.replanner):

* `invalidation.fan_out` (Q04, Q05, P06; P06 derives the changed requirements as C's change_needed does and fails
  closed when there is none);
* `new_version(engine, project_id=, node={type, id, version}, ...)` for the four dependency types without a K2
  machine (DECISION, COMMIT, POLICY, TEST): `record:dependency_version` plus the fan-out in one transaction; one
  announcement per version (replay idempotent, a second key is a Conflict);
* affected tasks: direct references (requirement_refs, depends_on, component_refs, interface_refs, and the planner's
  typed `dependency_refs`), trace-graph reach (injected `impact` provider), then dependants of invalidated tasks,
  transitively. Each moves by T20, guarded by the task branch of `dependency_new_version` (machine-scoped: the trigger
  fact `changed` meets the task's dependencies);
* approvals (GRANTED, REQUESTED) and waivers (REQUESTED, ACTIVE) are offered A04 / W05; B's guard decides;
* evidence and trace-link status are derived by B from the versions in force; other owners' in-transaction marks
  plug in as `marks`;
* `planning_task.create` now finds the project of a task transition (it used the task id as the project before) and
  opens ONE unstarted PLANNING task per project for a fan-out.

Tests `tests/dev/test_invalidation_fanout.py` (14) and 3 engine tests in `tests/dev/test_transitions.py` (x2 stores).
Mutations: no transitive dependants fails 1, no approvals fails 1, no planning dedupe fails 1, typed refs ignored
fails 5, empty trigger fact fails 11.

## Composition (checkpoint 5)

* `Replanner(impact=B TraceGraph.impact adapter, marks=[D gate mark])`: `.effects()` and the task branch of
  `.machine_scoped()["dependency_new_version"]` beside B's approval/waiver branches.
* Owed by others (ledger `integration_pending` of S1.2.5): B's `evidence.mark_stale` (T20 refuses to commit without
  it), B's impact provider, D's gate STALE mark.
