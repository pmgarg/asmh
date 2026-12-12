# Phase 1, workstream C, batch 4: model router, model profiles, usage records (S1.6.5, S1.6.8, S1.14.4)

Status: CANDIDATE_READY (builder handoff, no self-acceptance). Branch `phase1/ws-c-router`, stacked on
`phase1/ws-c-context`. Changes only `asmh/router/`, `asmh/api/`, `asmh/adapters/` (negotiation now reads the model
profile) plus shared `tests/` and `governance/`.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.6.5 Model routing table with pinned versions and eval-report reference (FR-MR-01, FR-MR-03) | Routing change without an eval report is rejected. | `asmh/router/routing.py` | `tests/dev/test_router.py` (route, pins, data-class refusal, judge family diversity, routing-change checks) |
| S1.6.8 Model profiles and profile-aware negotiation; provider logic only in adapters and gateway (FR-MR-04) | Mismatched-feature routing refused; no provider branching in the control plane. | `asmh/router/profiles.py`; `conformance.negotiate(profile=)`; `AdapterManager(profiles=)` | `test_mismatched_feature_routing_is_refused_at_negotiation`, `test_profile_gaps` (4 features), `test_no_control_plane_module_branches_on_a_provider_name` (AST check over all of `asmh/` except adapters and security) |
| S1.14.4 Usage records with token-type and input-position breakdown; per-component cost report (FR-EV-11) | Usage reconciles with the ledger within 1%. | `asmh/api/usage.py` | `test_usage_reconciles_with_the_ledger_within_one_percent`, `test_reconcile_against_the_gateway_budget_ledger`, `test_cost_report_per_component_and_position`, `test_pareto_frontier` |

## Behaviour

* **Routing.** The table maps task type to an entry with provider, model id, an exact model version (`latest` and
  other floating tags are refused), the model profile pinned by ref and digest, and optional alternatives. A route
  is refused (PolicyDenied) when no entry's provider is allowed for every data class of the task. Verifier and
  judge roles prefer an allowed entry from a different model family than the builder and record the diversity
  (`DIFFERENT_FAMILY` or `SAME_FAMILY_NO_ALLOWED_ALTERNATIVE`, A-P26-3). `RouteDecision.run_fields()` is what the
  ExecutionRun records (model id and version, profile ref).
* **Routing change.** Any change of model, version or profile digest needs a new `eval_report_ref` that resolves to
  a report whose digest verifies, whose status is COMPLETE, with at least 5 trials per task, and which evaluated
  every new model. A reused or missing reference is rejected with the reason.
* **Profiles.** Profiles validate against K5 `artifacts/model-profile` and are pinned by digest. `profile_gaps`
  matches task needs (images, structured output, reasoning control, parallel tool calls, long context, and the rest
  of the profile features) to the profile. Negotiation now rejects a run when the routed profile lacks a needed
  feature, and when the profile cannot be resolved (fail closed).
* **Usage.** One K5 usage record per call: the model comes from the profile and the cost from its pricing
  (reasoning billed at the output price), never from the caller. The input breakdown by position must add up to the
  reported input; unattributed tokens go to `other`. `reconcile` compares records with the budget ledger per
  account (PROJECT, EVALUATION, OPTIMISATION) within 1%; a missing ledger figure, unrecorded ledger spend, or a call
  counted twice is a failure. `cost_report` gives cost per component, role, purpose and account and the input share
  per prompt position; `pareto_frontier` gives the cost-success frontier.

## Checks (local, 2026-12-12)

* `pytest tests/dev/test_router.py`: 28 passed; K1 suites (170 with router) re-run after the negotiation change. Full
  regression `tools/run_tests.py`: 4,897 passed, 0 failed, 0 skipped (6 min 34 s). lint-imports kept;
  pyflakes clean.

## Integration points and limits

* Writing `run_fields()` onto every new ExecutionRun is the scheduler's run creation (workstream A, S1.2.x); the
  router gives the values, A records them.
* FR-MR-03 also asks for a reviewed configuration change; the approval record is workstream B's (approvals). This
  batch enforces the evaluation-report half.
* FR-MR-02 (escalation after repeated failures) is phase 5 (S5.1.2), not this batch.
* The gateway (workstream B, phase 0 `asmh/security/gateway.py`) is where usage records are emitted per call; the
  gateway's settled spend is the ledger `reconcile` compares with. The core budget ledger (C02.5) is workstream A.

## Also in this batch

* Conformance cancel probe cleanup: `run_suite(..., destroy=)` / `probe_cancel(..., destroy=)` now destroy a probe
  run still alive after the probe, whatever the outcome. Found because a failed cancel probe in an earlier local run
  left two containers running; the failure is still recorded, only the sandbox is removed.
