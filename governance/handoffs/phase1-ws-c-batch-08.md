# Phase 1 workstream C, batch 8: runtime path on the composed control plane

Branch `phase1/ws-c-flow`, based on integration checkpoint 4 (`phase1/ws-exit-integration` d460295).
Story: S1.6.1 (integration of the adapter manager into the build loop). Status IMPLEMENTED until the CI run is
recorded; never self-accepted.

## What is new

`asmh/adapters/runflow.py`:

* `RuntimeCatalogue(adapters, probes, clock=)` with `select(task_data) -> Selection(runtime, reason)`: K1 s3 local
  negotiation for the T03 lease guard. Runtimes in the task's `rejected_runtimes` are skipped. Probe-filtered
  capabilities (7-day freshness) must cover `required_policies`. The model profile must be served when the task
  names one. An SR-22 check applies to the task's middleware manifest when it has one. The result is deterministic,
  ordered by runtime name.
* `RuntimeGuards(catalogue).guards()` provides the three K2 predicates C owns:
  * `runtime_negotiable` (T03);
  * `run_result_valid` (R12, T06): the result is schema-valid against K5 runtime/run-result, COMPLETED, and for
    this run and task. It carries the task's CURRENT lease token, and the command carries that token too;
  * `proposals_settled` (T06): every `proposal_ids` entry has a settled `record:proposal_ack` for this run.
* `RunLauncher(engine, catalogue)` fires R01 for REQUESTED runs. If a run does not yet carry `runtime`, the
  launcher records the catalogue's selection first; with no selection it fails closed.
* `EngineRunDirectory` and `EngineRunSink` put the B2 endpoints on committed state:
  * the lease is the task's current lease;
  * results apply as R12 (couples T06) or R13 (with the reported failure class as guard input). The endpoint's
    idempotency key is used as the engine command key, so a result applies exactly once;
  * proposals go through a `ProposalPipeline` (C02.9). Without one, every proposal is REJECTED (fail closed),
    and each acknowledgement is recorded with `put_record("proposal_ack", ...)`.
* `RequestBuilder` builds K1 negotiate, start, resume and cancel requests from committed state. Context, credentials,
  policy bundle, model route and workspace come in through ports.

`asmh/adapters/endpoints.py`: a sink may now offer `prepare(endpoint, run, body)`. It runs before the endpoint's
own transaction (the engine opens its own, and nested transactions are refused), and its acknowledgement is what
the endpoint stores.

## Evidence

`tests/dev/test_runflow.py` (19 tests, in-memory and SQLite) runs on A's `ControlPlane` with the real guards of
A, B, C and D. A build task goes from request to RUNNING through T03 (C's `runtime_negotiable`), RunLauncher, R01,
the outbox `runtime.negotiate`, the probe-filtered adapter manager, R03, the outbox `runtime.start`, a real child
process runtime, the start-ack, and R04 + T04. Then it goes through the B2 proposals and result endpoints to R12 +
T06 (VERIFYING). There are also negative tests: an unsettled proposal, a stale token, direct R12 with a stale or
invalid result, no runtime covering egress_control (T03 refuses the lease), and rejected runtimes or an unserved
profile.

## For workstream A (composition root, A's lane)

1. In `ControlPlane.__post_init__` add `("C", RuntimeGuards(catalogue).guards())` to `parts`. The catalogue comes
   from the composition: the registered adapters and the conformance ProbeLedger.
2. Set `execution_run.runtime` in `run.create_or_resume` from `catalogue.select(task.data).runtime`. It is the same
   pure selection T03 just checked, in the same transaction, and the K5 execution-run schema requires `runtime`.
   Until then RunLauncher records it before R01.
3. Compose `AdapterManager(adapters=catalogue.adapters, runs=EngineRuns(..., request_builder=RequestBuilder(...)),
   probes=ledger)` and call `register_runtime_effects(cp.dispatcher, manager, store)`. Serve the B2 endpoints with
   `RunEndpoints(runs=EngineRunDirectory(...), sink=EngineRunSink(engine, pipeline=<C02.9 when it exists>))`.
4. The flow then no longer fires R01, R03, T04 or R12 by hand. Use `RunLauncher.launch(run)` and
   `dispatcher.drain()`.

## Follow-up: review job port carries the project (for D's ReviewJobService)

`RequirementsService.derive` now calls `jobs.order_review(subject, rubric_family=..., project_id=task["project_id"])`.
The scope review is ordered before the requirement exists, so D's service cannot look the project up and refuses
(Unavailable) without it. Composition test doubles (`_NoReviewJobs` in asmh/sched/composition.py and `Jobs` in
tests/dev/test_integration_flow.py, A's lane) need the `project_id` keyword too.
