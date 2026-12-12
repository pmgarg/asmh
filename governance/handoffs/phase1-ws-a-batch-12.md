# WS-A batch 12: capability register and convergence; run runtime (builder handoff, NOT acceptance)

Story S1.2.10 (FR-TG-08) IMPLEMENTED; S1.2.1 extended. Base: ws-a-core a589ece (batch 11).

## Capability register and convergence (S1.2.10, LLD C03.6)

`asmh/sched/convergence.py` `ProjectCapabilities` (owner C03.convergence of `capability_register.update`):

* one controller record per project, `record:capability_register` keyed by the project id, K5-validated
  (artifacts/capability-register.schema.json) on every write; internal bookkeeping keys start with `_`;
* `define()`: the planner's admitted list (ids CAP-n, requirement versionRefs, importance, preserve, DESCOPED). A
  declared status other than DESCOPED is refused (SR-17: statuses are derived);
* status, evidence ids and reopened_count change only on evidence events: T12's in-transaction
  `capability_register.update`, and `on_evidence()` (no event when nothing derives differently). Derivation as
  asmh_ref semantic.derive_capability over the criteria of the capability's requirement versions that are still
  APPROVED at that version, from an injected `criterion_results` (B's signed evidence store, CURRENT only). No
  source wired: T12 refuses to commit (Unavailable);
* `close_cycle()`: verified/regressed deltas computed from statuses since the previous cycle, at most 3 objectives,
  then the LLD convergence rule (k = 3, f = 0.25 of project budget.cost_usd). STALLED: `hold(project, 
  CONVERGENCE_STALLED)` and `escalate(project, {register summary, last k cycles})`, both injected; unwired fails closed.

Tests `tests/dev/test_project_capabilities.py` (9). Mutations: declared status accepted fails 1, no reopen count fails
1, no k rule fails 2, any-PASS verifies fails 1, version ignored fails 1.

## Run runtime (S1.2.1, C's ask)

`TaskRunEffects(runtime_for=)`: a new run records `runtime` from the injected K1 local negotiation (C's
`RuntimeCatalogue.select(task_data).runtime`); None fails the lease transaction closed. Test in
`tests/dev/test_task_run_machines.py`.

## Composition (checkpoint 5)

`ProjectCapabilities(engine, criterion_results=B adapter, hold=ProjectLifecycle.hold as CONTROL_PLANE,
escalate=ApprovalService.request(kind=ESCALATION, subject=("project", id)))`, `.effects()`;
`TaskRunEffects(runtime_for=lambda d: catalogue.select(d).runtime)`.
