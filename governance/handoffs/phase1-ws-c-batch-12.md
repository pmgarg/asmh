# Phase 1 workstream C, batch 12: a real Pi run on the composed control plane

Branch `phase1/ws-c-flow` on main 25d8301 (checkpoint 6). Stories S1.6.2 and S1.16.7 (now INTEGRATED, status
IMPLEMENTED until the CI run is recorded); S1.14.2 gains an integrated test, but its pending item stays open
(see below). The builder never marks anything ACCEPTED.

## What changed

* `RequestBuilder(middleware=...)` (asmh/adapters/runflow.py): an optional port that returns the task's bound
  middleware manifest reference `{artifact_id, digest}`. It goes into the K1 start request as `middleware_manifest`.
  Pi refuses any start without one (SR-22), so the composed path needs it.
* tests/dev/test_pi_composed.py (memory + SQLite, Docker): `PiPlatform` is the test_runflow composition with the real
  `PiAdapter` as the only runtime. Its control.sock serves the composed B2 endpoints; its model.sock serves
  `ControlPlane.model_gateway_for(...)` (B's RoutedGateway on A's BudgetControl). The only double is the scripted
  model. Probe evidence is a ProbeLedger fixture.
  1. The build task is leased by T03, which uses C's runtime_negotiable over the Pi declaration. Then R01, the outbox
     runtime.negotiate / runtime.start, and the Pi container start. Pi makes the edit with its harness tools under
     permission decisions. Its result goes through EngineRunSink (R12 + T06, run_result_valid against the current
     lease), and the task ends VERIFYING. All 3 model calls were reserved and settled on the run's budget account
     (45 tokens spent, none left reserved). The controller's trajectory record holds the 2 tool calls, and D's
     MonitorEnforcer audited the run as PASS. Spans reached the collector through the composed telemetry endpoint as
     one complete trace tree.
  2. With a run budget below one call's bound, the model never sees a request (429 at the gateway), nothing is
     spent, and the workspace is unchanged. Pi exits without a result, and the run stays RUNNING until the lease
     expires. This is a known gap: the adapter does not yet report a runtime that exits without a result.

## Still open

* S1.14.2: the collector is attached in the test composition (`EngineRunSink(telemetry=Collector)`), not by A's
  ControlPlane. It closes when A composes the collector.
* S1.6.3: subagent probe (no runtime with subagents).

## Heartbeat renewal through the run API (A's request for S1.17.2, FR-CP-15)

* `EngineRunSink(renew=...)`: the composition passes `cp.leases.renew`. A heartbeat renews the task's lease in
  `prepare("heartbeat")`, outside the endpoint transaction. The heartbeat-ack's `expires_at` is the RENEWED expiry.
  A refusal from the lease manager answers 409 with reason LEASE_EXPIRED or STALE_FENCING_TOKEN. A replayed heartbeat
  (same idempotency key and body) gets the stored reply and does not renew again. Without the port, a heartbeat
  renews nothing (as before).
* `RunEndpoints` calls `prepare` for heartbeats too (asmh/adapters/endpoints.py).
* Tests (tests/dev/test_runflow.py, memory + SQLite, on the composed control plane):
  * a heartbeat at exp-1 renews, and a proposal at old exp+5 is accepted;
  * a heartbeat at exp is refused with 409 LEASE_EXPIRED and renews nothing;
  * an old token is refused with 409 STALE_FENCING_TOKEN;
  * a replay renews once;
  * a manager refusal is a 409, never an OK.
  S1.6.1 is re-candidated under this batch.

## S1.7.3 derived requirements on the composed platform (B's real approvals)

tests/dev/test_requirements_composed.py (memory + SQLite) runs on A's integration Platform, where the DESIGN task
derives children of the approved parent:
* A child that adds behaviour: Q06 is refused by C's guard. Q01 records B's SPEC approval. The product owner's grant
  is refused, and Q02 is refused until the owner grants. After the owner's grant, the child is APPROVED.
* A child within scope: the derivation-scope review is ordered, Q06 is refused until the review is recorded, and
  the recorded review gives APPROVED.
S1.7.3 is now INTEGRATED.

## Addendum: failure classes of Pi runs (S1.6.2)

* The Pi runtime reports a failed run's K5 recovery class (LLD C03.5) from the error type the model gateway returned:
  budget_exhausted → BUDGET_EXHAUSTED, gateway_refused → POLICY, gateway_upstream_error → INFRASTRUCTURE.
  Anything else stays UNKNOWN (asmh/adapters/pi/runtime.py `gateway_failure_class`). The composed budget test
  asserts BUDGET_EXHAUSTED.
* tests/dev/test_runflow.py::test_failed_result_goes_through_r13_with_the_reported_failure_class now posts a
  K5-valid FAILED result. Before, it used a class outside the enum and never reached R13.
* Found, workstream A's to fix (reported): A's T09/T10 failure-class guards use verification class names, not the
  K5 recovery classes. Every K5-valid FAILED result is therefore refused at R13, and the task waits for lease
  expiry. Until A fixes this, the test accepts either outcome; it becomes strict after A's fix.

## Addendum 2: strict failure routing and a type-checked fencing token (S1.6.1)

* A's routing fix (ws-a-core 956df11, merged here) maps K5 recovery classes on R13. The failed-result test is now
  strict: INFRASTRUCTURE gives FAILED_RETRYABLE, POLICY gives FAILED_TERMINAL, LOCAL_DEFECT and UNKNOWN give
  FAILED_RETRYABLE. BUDGET_EXHAUSTED is refused on R13 (C03.5 suspends it; R13 + T07 is A's CR candidate).
* STR-03 finding from A's conformance suite: a float fencing token (1.0) passed the B2 gate, because JSON Schema
  2020-12 counts 1.0 as an integer and 1.0 == 1 is true in Python. `asmh.adapters.sdk.same_token` now requires
  real ints. It is used at the B2 gate (`_header_current`), in run_result_valid, in the adapter manager (effect
  token, start/resume request and start-ack tokens) and in the run-wiring race check. A token of 1.0 or True is
  STALE_FENCING_TOKEN (409) or a schema refusal (400) on all five endpoints, with no effect
  (tests/dev/test_runflow.py::test_a_non_integer_fencing_token_is_stale_on_every_run_endpoint, 20 cases).

## Addendum 3: effects for ended runs (A's composed crash drill)

`EngineRuns.fencing_token` now returns None for an unknown run or a run in a K2 terminal state. An effect queued
for an ended run (for example runtime.start left in the outbox by a crash, after which the lease expired and the
run is EXPIRED) is STALE_DROPped, not retried until it parks. A CANCELLING run keeps its token, so runtime.cancel
is still delivered (tests/dev/test_runflow.py::test_an_effect_for_an_ended_run_is_dropped_not_retried).

Regression: full suite on this branch (with ws-a-core 66b61ee merged): 7,441 passed. The only 10 failures were A's
strict STR-03 xfail cases turning XPASS, which shows the float-token fix works. A removes the marker. After the
last wiring change, the affected files (k1 wiring and conformance, runflow, integration flow, composed Pi) were
rerun: 165 passed.
