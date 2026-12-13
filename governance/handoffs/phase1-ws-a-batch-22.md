# Workstream A batch 22: S1.17.11 structural conformance suite STR-01..10 (builder handoff, not acceptance)

Branch phase1/ws-a-core. FR-SM-15, AT-FR-SM-15, LLD C02.23. Status IN_PROGRESS (see open items).

* `asmh/core/claims.py`: agent-claim register (type 3) and GRANTED-use register (type 4) of the durable plane.
  `agent_claim_fields()` enumerates, from the packaged K5 schemas, every status-like or identity-bearing property
  of what an agent writes (the five K1 runtime requests and every proposal kind; names = the reference kernel's
  CLAIM_NAMES/IDENTITY_NAMES plus run/task/lease/fencing identities, plus run-result failure.class which decides
  T09/T10). 98 fields: 21 registered one by one (runtime requests, task_graph.update), the rest NOT_ADMITTED
  (proposal kinds the phase-1 run sink rejects; a test checks the sink really rejects them).
* `tests/dev/test_structural_conformance.py` against the real boundary (B's ApiAuthorizer + C's ApiApp for K4,
  C's RunEndpoints over A's engine for the RUNTIME class), memory and SQLite; "no effect" = event count/last id,
  projections digest, outbox unchanged:
  STR-01 classification from the packaged OpenAPI (runtime class == the five B2 endpoints == tag runtime; four
  mutations of the document fail the build); STR-02 every required field of every B2 request, wrong type or
  absent, plus an undeclared member and a header/body idempotency mismatch; STR-03 bool/float/string/None/stale/
  future tokens, another lease id, no/forged/other-run bearer, exactly-at-expiry, revoked lease, for all five
  endpoints, with a positive control; STR-04 every K4 GET; STR-05 every human operation with no bearer, a forged
  one, a run bearer, a human without a project role; STR-06 Hypothesis spelling variants of run and project ids,
  record digest key-order independence, egress canonical hosts; STR-07 claim register complete, names include the
  reference oracle, OPEN entries pinned, an added `verified` field is detected; STR-08 every GRANTED reader in
  asmh/ registered, AUTHORITY readers compare a binding; STR-09 task binding moves with generation and basis, and
  the composed approval_current digest changes with the escalation; STR-10 Hypothesis sequences (60 examples, up
  to 25 steps) of runtime calls with adversarial tokens, clock jumps, reaper runs and re-leases: the chain
  verifies, projections rebuild to the live digest, and nothing is accepted outside the current lease.

Findings (reported to owners):
* C: a float fencing token (1.0 for token 1) passes the B2 gate on all five endpoints (== comparison; JSON Schema
  counts 1.0 as an integer). Kept as a strict xfail naming the defect; remove the marker when C's fix lands.
* D: `asmh/verify/protected_store.py::record_review` accepts a GRANTED TEST_REVIEW without comparing its binding
  (relies on the caller). Registered OPEN in GRANTED_USES.
* A/D: `task_graph.update add_tasks[].risk_class` is planner-declared and read by no phase-1 guard (only bound into
  task_binds); registered OPEN until the gate inputs provider derives risk from the change.

Open before CANDIDATE_READY: C's float-token fix (xfail removed), the two OPEN entries resolved or accepted by the
owner as stated gaps, CI of the candidate commit.
