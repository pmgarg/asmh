# Phase 1 workstream C, batch 11: the Pi model channel is the run's budgeted gateway

Branch `phase1/ws-c-flow` (on batch 10, e2ae9f3). Story S1.6.2 (with S1.3.4 / S1.5.4 ports; FR-CP-07 is exercised but
belongs to S1.3.4 in the backlog, so it is not listed on S1.6.2). Status IMPLEMENTED
until the CI run on the pushed commit is recorded. Never ACCEPTED by the builder.

## Request (workstream A)

"The Pi model channel should reserve before each call: BudgetControl.reserve_or_suspend(run_id, maximum,
purpose="model", idempotency_key=...), settle from the actual usage, release when the call is not made;
BudgetExhausted means the call is refused and the task is suspended for budget."

## What changed

* B's `RoutedGateway` (asmh/security/model_routes.py) already does exactly this per run when it is built with
  `run_budget=` and `run_id=`: bound the call (request bytes + provider overhead + max_tokens, dearest tier),
  reserve, forward, settle from the reported usage (the whole maximum when usage is unknown), release when the
  gateway refused before forwarding, 429 `budget_exhausted` on BudgetExhausted. A second budget gate in the adapter
  would have duplicated that logic and reserved every call twice, so C did not write one.
* `asmh/adapters/pi/model_channel.py`: `serve_model_channel(sock, handler)` serves the run's gateway on the run's
  `model.sock` (whole-body relay, chunked requests read, 8 MB request cap, a gateway exception is a 403 refusal and
  nothing is forwarded). `unix_transport(sock)` is a gateway Transport to a model server on a Unix socket.
* `PiAdapter(model_gateway_for=...)` is now REQUIRED and is the only model path: per run the adapter calls
  `model_gateway_for(start_request)` and serves the returned gateway's `handle` on model.sock. A missing port refuses
  construction; a port that returns no gateway refuses the start (fail closed). The old `model_upstream` relay
  (direct Unix mount or TCP relay to a gateway process, which never reserved in the run's name) is removed.

## Composition (workstream A, asmh/sched/composition.py)

```python
PiAdapter(..., model_gateway_for=lambda req: RoutedGateway(ledger_run, RunRequirements(data_classes_of(req)),
          routes, aggregate_ledger, transports, run_budget=cp.budget, run_id=req["run_id"],
          inventory=..., risk_class=...))
```

Recorded as an `integration_pending` item on S1.6.2.

## Tests

* tests/dev/test_pi_adapter.py (real Pi container, B's real RoutedGateway, scripted model double, recording run
  budget): end-to-end run reserves and settles all 6 calls in the run's name (15 tokens each from the reported
  usage, the reservation above it); exhausted budget: no request reaches the model and the run does not complete;
  no model path without the gateway port; a start whose gateway is missing is refused.
* tests/dev/test_runflow.py::test_model_channel_reserves_on_the_control_planes_budget_before_any_call: on the
  composed control plane (memory + SQLite), model.sock -> RoutedGateway -> A's BudgetControl: the 1,000-token task
  budget cannot take the call's bound, so 429 and nothing forwarded; without a checkpoint the task stays RUNNING and
  retries stay refused; with a checkpoint the refusal suspends the task (T07, run R05).
* The settle path on A's real ledger is B's tests/dev/test_gateway_run_budget.py.

## Candidate record

Commit 3090d84f40d9cac5e2668ee299657ef56745c222 (batch 11 + gov bc4828d), CI run
https://github.com/pmgarg/asmh/actions/runs/49025574509 green. Recorded on S1.6.1, S1.6.2, S1.8.3, S1.17.8, S1.7.2,
S1.7.5 (CANDIDATE_READY, never ACCEPTED by the builder). Full local regression on c9fb2df: 6,987 passed, 0 skipped
(1 failure was test_formal's TLA+ pin, fixed by gov bc4828d, merged here).
