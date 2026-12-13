# Integration checkpoint 8 (2026-12-13, ~07:10 UTC): builder evidence, NOT acceptance

Composition: branch `phase1/ws-exit-integration`, base = main 17a3cbb (checkpoint 7, PR 42), plus the owners' tips.
No code conflicts; the ledger was merged mechanically; plan rule 7 holds (other owners' files byte-identical to
their tips, frozen as phase1/ws-<x>-cp8 refs where an owner moves on).

| Input | Commit |
|---|---|
| base main (checkpoint 7, PR 42) | 17a3cbb |
| A phase1/ws-a-core (batches 24-25: task risk class restrict-only; S1.17.11 complete in code; drill composes every owner where the plane offers it) | 7fdf186 |
| B phase1/ws-b-policy (run_effects: SandboxManager, RunCredentials with restart restore) | bab7e6d |
| C phase1/ws-c-flow (batch 13: merge-commit warm start with verified_commit/tree; ContainerSandboxBackend; tools/pi_smoke.py) | 006799e |
| D phase1/ws-d-batch-21 (record:verified_baseline at reconcile MATCH; verification.enqueue owner; S1.11.2/3 release-state provider deferred to phase 4) | 9d0ad6e |
| governance/phase1-controls (pi-smoke.yml dispatch-only workflow; USD 0.05 reservation for C's real-model smoke) | 44c708a |

## Result

* Changed and affected suites on the composed head (integration flow, structural conformance, composed kill drill,
  verify composed, runflow, integration controller, context manager, run effects, planner admission): **420 passed**.
* Import contract kept, phase plan check PASS, accounting lint PASS, protected paths unchanged.
* The full suite runs in the PR's CI through `tools/run_tests.py` (which refuses any skip or xfail); the local
  container restarted twice during long runs today, so CI is the full validation of this exact tree.

## What this checkpoint adds (composition root asmh/sched/composition.py)

* **Every K2 outbox effect now has its owner in the composed plane.**
  * `ControlPlane.credentials(broker)`: B's RunCredentials for `credentials.revoke` (C19.broker). At the cancel
    timeout the broker is told once the lease is gone. A restarted broker re-applies every durable revocation.
  * `ControlPlane.verification(...)` registers D's controller for `verification.enqueue` (C13.controller).
  * `ControlPlane.sandboxes(backend, state_dirs=)`: B's SandboxManager for `sandbox.create` / `sandbox.destroy`
    (C19.sandbox_manager) over a runtime backend (C's ContainerSandboxBackend); the plane's state directories are
    required, so no sandbox plan can mount them (S1.1.4).
* **Warm start (S1.17.8).** `ControlPlane.start_increment(pid, baseline, ...)` over the project's own evidence store
  and versions in force; `ControlPlane.increment_workspace(task_id, ...)` = C's RequestBuilder workspace port: the
  latest record:verified_baseline, accepted only if written once by the integration controller.
* **Telemetry (S1.14.2).** C's Collector as the run endpoints' telemetry sink, composed test.
* **Restrict-only agent claims (S1.17.11).** A task's risk class is max(planner-declared, project); D's record_review
  compares its binding; C's type-exact fencing tokens. CLAIM_CONTROLS and GRANTED_USES have no OPEN entry left.
* **Composed kill -9 drill**: no unowned outbox effect; every EXPIRED run has record:credential_revocation; a
  restarted broker refuses each revoked run; no sandbox stays ACTIVE for an ended run (mutation-checked).

## Composed tests added (tests/dev/test_integration_flow.py)

expired run credentials revoked through the outbox; live-lease revocation refused; cancel timeout revokes broker
credentials; verification.enqueue owned once composed; sandbox lifecycle through the outbox; state-dir sandbox never
created; telemetry only through the authenticated run API; warm start from the project's verified baseline;
increment workspace only from the integration controller's baseline.

## Ledger (of 105)

72 CANDIDATE_READY, 21 IMPLEMENTED, 5 IN_PROGRESS, 7 NOT_STARTED, 0 ACCEPTED. Stories whose code changed since their
candidate commit are back to IMPLEMENTED until CI on their new commit is recorded.

## Open

* C: wire RequestBuilder(workspace=) to `cp.increment_workspace`; the first increment (before any merge) has no
  baseline yet and is refused (an owner-provided initial commit would come from project data).
* C: S1.6.2 real-model Pi smoke: dispatch `pi-smoke.yml` on this head with ledger_run
  `reservation:s1.6.2-pi-smoke-1` (USD 0.05, under the USD 75 cap), then record the actual spend.
* D: gate inputs provider over the release entity is a phase 4 dependency (release runtime-disabled, R31).
* A: CI records for the stories moved back to IMPLEMENTED; R13 with BUDGET_EXHAUSTED / VERIFICATION_LIMITATION is
  refused (fail closed) and stays a CR candidate.
