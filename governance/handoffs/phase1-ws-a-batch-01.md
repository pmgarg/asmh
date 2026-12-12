# Phase 1, workstream A, batch 1: event log and state store (S1.1.1, S1.1.3)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-a-core`, stacked on
`phase0/parallel-trials` (PR 17). Phase 1 start authorised by the owner on 2026-12-12 07:58 UTC (decision card
"Start phase 1 now"), with phase 0 closing in parallel; phase 0 is NOT accepted and this batch does not change that.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.1.1 Hash-chained append-only event log with idempotency index (FR-CP-02, FR-CP-09, FR-SM-09, NFR-AU-01) | Tamper and duplicate tests pass. | `asmh/core/eventlog.py`, event table in `asmh/core/store.py` | `tests/dev/test_event_log_integrity.py`, `tests/dev/test_state_store.py` |
| S1.1.3 Repository interfaces with SQLite and in-memory implementations (FR-CP-10) | Suite passes on both implementations. | `StateStore`, `UnitOfWork` and four repository protocols; `SqliteStateStore`, `InMemoryStateStore` | `tests/dev/test_state_store.py` (every test runs on both; Hypothesis differential test) |

## What the code does (LLD C02.1, C02.3 storage, C02.7 step 1, C02.8 failure rows)

* Every event is a K5 `events/event.schema.json` envelope, schema-checked before it is stored; an invalid envelope
  (bad transition id, missing `transition_id` on a `*.transitioned` event, unknown type, bad id, bad principal,
  non-finite number) is refused and nothing is written.
* `hash = sha256(prev_hash || RFC 8785 canonical(event without hash))`. One chain per project; genesis `prev_hash` =
  `sha256:` digest of the UTF-8 project ID. `seq` is global and strictly increasing; `payload_digest` is checked.
* Duplicate detection on `(subject_id, idempotency_key)` (unique index in SQLite, same rule in memory). A duplicate
  raises `DuplicateEvent` carrying the original event, so the transition layer (S1.1.2) can return the original
  response. A separate idempotency repository stores `(scope, key, request_digest, response)`: a replay returns the
  stored response, the same key with a different request digest is a `Conflict`.
* `with store.transaction() as uow:` is all or nothing across events, projections, outbox and idempotency records
  (SQLite `BEGIN IMMEDIATE`; in memory an undo log). Units of work cannot be used after their block, read units
  refuse writes, nested transactions are refused.
* SQLite: WAL, `synchronous=FULL`, `events` UPDATE/DELETE and idempotency UPDATE blocked by triggers; busy retried
  with jitter 5 times then `Unavailable` (503); disk full puts the store in read-only mode (fail closed); chain
  verification at open, and on failure read-only mode (reads still work).
* Truncation and end-to-end rewrites still link, so `sign_checkpoint` (HMAC-SHA256, key at least 32 bytes, held by
  the control plane outside the store and every sandbox) anchors `(project_id, seq, hash)`; `verify_chain` and the
  store open check against signed checkpoints.
* Outbox storage (C02.8 table, primary key `(event_id, effect)`): idempotent add (different args = Conflict), due
  order `(next_at, insertion)`, retry bookkeeping, park after 10 attempts (configurable), parked items can never be
  marked done. Projections: versioned upsert with optimistic `expected_version`, implementation-independent digest.

## Checks run (local, 2026-12-12)

* `pytest tests/dev/test_state_store.py tests/dev/test_event_log_integrity.py`: 48 passed (each contract test on both
  implementations; 40-example differential property; 10 single-edit tamper attacks; checkpoint-only detection of
  rewrite and truncation; SQLite trigger and open-time detection; crash before commit, crash after commit and three
  SIGKILLs during continuous appends; four concurrent writer processes, 160 events, one valid chain; disk full).
  The concurrency and SIGKILL tests were repeated 5 times: 5/5 green.
* Full suite, lint-imports, pyflakes: see the commit message of this batch and the CI run on the branch.

## Not in this batch (explicitly)

* The nightly job that verifies the chain and ships the signed checkpoint to the evidence store (C02.1 last bullet):
  the signing and verification functions exist; scheduling and the evidence-store write belong with the recovery
  manager and evidence store work (E1.1 S1.1.2 recovery path, E1.4). Until then a tail truncation is detectable only
  when a checkpoint is supplied.
* The transition function, couplings, projections rebuild, outbox dispatcher and side-effect executor (S1.1.2,
  S1.1.5) and the sandbox/identity separation of the log (S1.1.4) are the next batches.

## Limits a reviewer should check

* The SQLite triggers are a guard against mistakes, not a security boundary: an actor with write access to the file
  can drop them. Detection then relies on chain verification and, for truncation or a full rewrite, on a signed
  checkpoint whose key that actor does not hold (S1.1.4 must keep sandbox identities away from both).
* `InMemoryStateStore` is single-process (tests, simulations); `SqliteStateStore` supports several processes on one
  file. Chain verification at open is O(events).
* The hash input uses the `sha256:<hex>` text of `prev_hash` (ASCII), not raw digest bytes; this is an interpretation
  of "prev_hash ||" in LLD C02.1, recorded here so any later implementation (PostgreSQL, S7.1.1) hashes identically.
