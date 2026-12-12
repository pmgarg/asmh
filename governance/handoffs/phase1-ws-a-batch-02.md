# Phase 1, workstream A, batch 2: atomic transition function (S1.1.2)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-a-core` (PR 18), on top of batch 1.

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.1.2 Atomic transition function and projections; outbox (FR-CP-01, FR-CP-02, FR-SM-01, FR-SM-03) | Crash between append and projection is recovered; illegal transitions rejected. | `asmh/core/transitions.py` (`TransitionEngine`, `rebuild`, `recover`, `pair_consistent`) | `tests/dev/test_transitions.py` (39 tests, each on SQLite and in memory where a store is used) |

## Behaviour (LLD C02.2, C02.3, C02.7 steps 1-2)

* One store transaction per command: idempotency lookup, K2 plan, source state, expected version (primary), guards
  through a registry (unregistered predicate = fail closed), fencing token against the entity's current lease token,
  event append, projection write, `in_txn` effects through registered owners, `outbox` effects recorded only.
* Coupling (INV-17), as in the reference kernel `Kernel.fire`: after each applied transition, every coupled machine
  whose entity is in a `from` state of a coupled transition takes the first one whose guards hold; otherwise the
  transaction commits only if INV-01..06 still hold for the task-run pair, else it aborts. Coupled events carry the
  primary event as `causation_id`.
* Every projection change is an event carrying the entity's full after-state, including changes made by effects
  (`EffectContext.patch`, `put_entity`), so `rebuild()` reproduces the projections from the log alone.
* A refused command (illegal transition, stale version or fencing token, failed guard, coupling violation, reused
  idempotency key) changes nothing and is then logged as a `request.rejected` event (FR-SM-01).
* Replaying a committed command with the same key returns the stored response without new events (FR-SM-09).
* An `in_txn` effect without a registered owner refuses the commit (`Unavailable`); an effect handler for an
  unknown or outbox effect is refused at construction (INV-10).
* `recover()` verifies the chain (read-only on failure) and rebuilds projections that are behind the log.

## Checks

* `tests/dev/test_transitions.py`: 39 passed. Includes a subprocess that dies inside the transaction after the event
  append (inside an effect): on restart nothing was committed, recovery is clean and the command can be retried; and
  a Hypothesis random walk over enabled task and run transitions with every guard true, asserting INV-01..06 after
  every step and rebuild = live digest. Mutation check (not committed): replacing `pair_consistent` with `True` in the
  engine makes the walk fail (`RUNNING`/`REQUESTED` after T04), so the property has teeth.

## Not in this batch

* The 94 production guard predicates (S1.16.1) and the in-transaction effect owners (leases, runs, approvals,
  intents: E1.2, E1.3, E1.16) register into this engine later; until then any transition that needs them fails
  closed.
* Authentication of human-only triggers (reference `_authenticate`) belongs to the API and policy layer (C04, K4).
* The outbox dispatcher and side-effect executor (S1.1.5) and log separation from sandboxes (S1.1.4).
* A transition whose effect patches the subject writes two events (the transition and an `entity.versioned` patch),
  so the subject's version rises by 2; callers use the version returned in the result.
