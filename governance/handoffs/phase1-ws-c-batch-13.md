# Phase 1 workstream C, batch 13: container backend for B's C19 sandbox manager

Branch `phase1/ws-c-flow` (on c1546d2 + ws-b-policy 84ec8c7). Story S1.6.4 (with B's S1.5.1). Status IMPLEMENTED
until the CI run is recorded. The builder never marks anything ACCEPTED.

## Split (agreed with B, 2026-12-13)

K2 gives `sandbox.create` / `sandbox.destroy` to C19.sandbox_manager, which is B's `SandboxManager(engine, backend)`.
B decides the policy: the profile comes from the task role, `plan_vm` builds the plan, and `record:sandbox` is
written per run. C supplies the backend for the container runtimes.

* `asmh/adapters/container/sandbox.py` `ContainerSandboxBackend(adapter, workspace_ref_of=)`:
  * `host_paths` returns exactly the profile's stores as the adapter mounts them: the workspace is the task's
    worktree, and the context bundle is the run's bundle file. Any other store is refused (the container adapter
    cannot mount it).
  * `create` checks that the adapter can enforce the plan. Container network `none` enforces every class: there is no
    interface, and model and control traffic go only through the run's Unix sockets. Any other network enforces only
    `none`. The plan's drives must be the adapter's paths. It returns `{kind: container, adapter_digest, paths,
    network_enforced}`.
  * `destroy` calls the adapter's destroy.
* `ContainerAdapter(sandbox_plan=...)`: the composition passes B's `asmh.security.api.sandbox_plan(engine, run_id)`.
  At start (`plan_mount_problems`):
  * No record yet: `SandboxNotReady` (a Conflict), so the dispatcher retries runtime.start. This is needed because
    R03 queues sandbox.create and runtime.start as separate rows with no order between them.
  * The start is refused (`SANDBOX_PLAN_MISMATCH`) when the record is not ACTIVE, the backend kind is not container,
    the enforced network is not the container's current network (or not `none` and not the plan's class), or any
    store, mode or host path differs from the mounts the adapter would create.
  * Pi's extra mounts (the asmh source read-only, the run's socket directory, its config file) are adapter
    infrastructure, not trust-zone stores, and are not part of the plan.

## Tests

* tests/dev/test_container_sandbox.py: the builder plan matches; a start before the plan is a retryable Conflict;
  seven kinds of difference each refuse the start; a planner plan mounts the workspace read-only; profiles the
  container cannot mount or enforce are refused.
* tests/dev/test_pi_composed.py: the composed Pi run now uses B's SandboxManager with C's backend. It is the adapter
  manager's SandboxPort, and its handlers are on the plane's outbox. The run's `sandbox_plan` is ACTIVE, profile
  builder, stores {workspace: rw, context_bundle: ro}, with the worktree path, and the container starts only on it.

## For workstream A (composition)

Pass `ContainerAdapter/PiAdapter(sandbox_plan=lambda run: sandbox_plan(cp.engine, run))`, and
`AdapterManager(sandbox=SandboxManager(cp.engine, ContainerSandboxBackend(adapter, workspace_ref_of=...)))`. Register
`sandbox_effects(manager)` on `cp.dispatcher`. Without `sandbox_plan`, the adapter starts with no plan check (component
tests only).

## S1.17.8: warm start from D's merge-commit baseline

D's `record:verified_baseline` (ws-d-batch-21) names the protected branch's MERGE commit and its
integration-verified tree. The signed gate evidence binds the candidate (`verified_commit`).
* `VerifiedBaseline` now has optional `verified_commit` and `tree` fields. The evidence is checked against
  `verified_commit` (default: `commit`). The checkout is `commit`, and its `HEAD^{tree}` must equal `tree`. On a
  mismatch the worktree is removed and the start is refused. A merge-commit baseline (`verified_commit` != `commit`)
  without `tree` is refused (fail closed). Warm-starting from the candidate instead would drop concurrent work on main.
* The digest covers the two fields when they are set (unchanged otherwise).
* Tests (tests/dev/test_context_manager.py): a real merge of the verified candidate next to a concurrent change on
  main starts with both changes and the verified tree. Four refusals: no tree, another tree, evidence checked
  against the merge commit, malformed verified_commit. Nothing is left checked out.
For A: `cp.increment_workspace` maps the record as `VerifiedBaseline(commit=rec.commit, verified_commit=
rec.verified_commit, tree=rec.tree, ...)`.

## Real-model Pi smoke (S1.6.2), ready for the runner

`tools/pi_smoke.py --budget-usd X` runs the composition from tests/dev/test_pi_composed.py, but against the real
provider instead of the scripted model. B's RoutedGateway is on route api.anthropic.com, the model is pinned, the
key is read on the runner from ~/.config/asmh/anthropic-api-key, and the aggregate-ledger entry for the Actions run
must exist. The report is JSON (task/run state, calc.py fixed, model calls, charged USD, the run account and D's
audit). Exit 0 only when the task is VERIFYING within budget. The budget is capped at USD 1 for a smoke.
Local dry run with an invalid key, a temporary ledger entry and the real host: the full path ran, the provider
answered 401, the run FAILED, the task went FAILED_RETRYABLE (A's K5 routing, live), and the gateway booked the
call's maximum because no usage was reported. No real spend.
For workstream A: add the ledger entry and a workflow_dispatch job on the self-hosted runner that runs
`tools/model_budget.py check --usd 0.05` and then `tools/pi_smoke.py --budget-usd 0.05` (Pi image built by
tools/build_pi_image.sh).
