# Phase 1, workstream B, batch 5b: model gateway routing, redaction and aggregate budget binding (S1.5.4)

Status: see the ledger (IMPLEMENTED until the candidate commit's CI run is green, then CANDIDATE_READY; builder
handoff, no self-acceptance). Branch `phase1/ws-b-policy`.

## Traceability

| Story | Requirements | Acceptance (backlog) | Implementation | Tests |
|---|---|---|---|---|
| S1.5.4 Model gateway: provider per data class, private-model route, redaction, budget reservation | NFR-SE-05, NFR-PR-06, FR-MR-01 | Disallowed data classes blocked; private route works. | `asmh/security/model_routes.py` (`RoutedGateway`, `ModelRoute`, `choose_route`, `redact_request`, `aggregate_cover`) over the phase 0 `asmh/security/gateway.py` (reservation before forwarding, pinned upstream, credential injection, usage records) | `tests/dev/test_model_routes.py` |

## What the code does

* The control plane builds one `RoutedGateway` per run with the run's data classes. The first route whose allowed
  classes, residency, no-training and retention terms fit is chosen; SECRET never reaches any model; CUSTOMER_DATA
  only a route that names it (the private route). A route's price table is its pinned model list (FR-MR-01: other
  model ids are refused); the routing table per task type and recording the model on the ExecutionRun belong to the
  router (workstream C, S1.6.5).
* Secret-shaped strings and e-mail addresses in prompt text are redacted before forwarding; the cost bound uses the
  redacted body.
* Owner review item 7: the run's inner budget must be covered by an OPEN entry for this run in
  `governance/budget/model-spend.json` (reserved_usd >= budget, actual not yet recorded); the cap arithmetic across
  entries stays in `tools/model_budget.py` (workstream A). Per-request worst-case reservation within the run budget
  is unchanged from phase 0.

## Limits

* Redaction is pattern-based (secrets, e-mail); the full privacy redaction pipeline is S1.13.3 (batch 6).
* Residency and terms are route configuration supplied by the owner; no provider contract is verified here.
