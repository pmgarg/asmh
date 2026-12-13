# Phase 1 workstream C, batch 14: increment workspaces on the runtime path

Branch `phase1/ws-c-flow`, on checkpoint 8 (`phase1/ws-exit-integration` 1a0d9d5; frozen ref `phase1/ws-c-cp8` =
006799e). Stories S1.17.8 (now INTEGRATED) and S1.14.2 (now INTEGRATED). Both stay IMPLEMENTED until this batch's
CI run is recorded. The builder never marks anything ACCEPTED.

Also in this batch: the CI run of 006799e (https://github.com/pmgarg/asmh/actions/runs/49077751284, success) is
recorded for batches 12 and 13, so S1.6.1, S1.6.2, S1.6.4, S1.7.3 and S1.16.7 are CANDIDATE_READY at 006799e.

## What changed

* `asmh/adapters/workspaces.py` `IncrementWorkspaces(engine, increment, *, repo, root)` is RequestBuilder's
  `workspace(task) -> {ref, mode}` port on the composed plane, with `increment = ControlPlane.increment_workspace`:
  * first start of a task: A's port checks the project's latest `record:verified_baseline` (written once by the
    integration controller), re-verifies its signed evidence in B's store and checks the merge commit out with the
    verified tree into a staging directory; C writes `record:increment_workspace` (ref, staging name, mode,
    baseline digest, workspace commit, evidence ids) and renames the staging directory to `<root>/inc/<task id>`;
  * later starts of the same task (retry, redelivered start) reuse the workspace only while it is still a git
    repository whose history contains the recorded baseline commit. A vanished or rewritten workspace is refused
    and never silently checked out again. A crash between the record and the rename is finished by the next start;
  * no verified baseline, a baseline from another writer, or evidence that no longer verifies: PreconditionFailed
    from A's port, so runtime.start is refused (retried, then parked) and nothing is launched or checked out;
  * mount mode is the trust-zone profile's (B's role matrix): builder rw, planner ro. A role whose profile has no
    workspace mount gets PolicyDenied;
  * a staging directory left by a crash before the record is ours by name and removed. A directory at a task's ref
    with no record is refused and left untouched;
  * `ref_for_run(run_id)` gives `ContainerSandboxBackend(workspace_ref_of=...)` the same ref, so B's C19 plan mounts
    exactly the worktree that the K1 start names (the container adapter's SANDBOX_PLAN_MISMATCH check refuses
    anything else; the composed Pi test caught a composition-order slip through that check).
* `asmh/context/warmstart.py` `checkout_baseline` now makes a self-contained checkout (`git init` + `git fetch
  <repo> <commit>` + detached checkout: own object store, no remote, no alternates) instead of a linked
  `git worktree`. The workspace is mounted into the sandbox on its own; a linked worktree's git directory lives in
  the project repository, so the runtime's commit failed inside the container (found by the composed Pi test), and
  mounting that directory would have exposed the whole repository store to the untrusted builder. Failure after
  the directory is created removes it. A's `increment_workspace` / `start_increment` contract is unchanged.
* `RequestBuilder` passes the task data plus its `id` to the workspace port (the other ports are unchanged).
* Exported through `asmh.adapters.api`: `IncrementWorkspaces`, `workspace_mode`.

## Composition for A (ControlPlane)

```python
ws = IncrementWorkspaces(cp.engine, cp.increment_workspace, repo=<project repo>, root=<adapter workspace_root>)
RequestBuilder(..., workspace=ws)
ContainerSandboxBackend(adapter, workspace_ref_of=ws.ref_for_run)
```

`root` must be the adapter's `workspace_root` (the K1 ref is resolved against it).

## Open point (owner/A)

The first increment of a project has no verified baseline, so a build task cannot start (fail closed, as required:
no fresh-checkout fallback). Something must provide the initial baseline: either the integration controller records
the owner-provided initial commit as `record:verified_baseline` after verifying it, or an approved bootstrap
record. This is A/D's call; C only consumes the record.

## Tests

* `tests/dev/test_increment_workspace.py` (12, memory + sqlite, real process runtime on A's ControlPlane with B's
  evidence store): start in the baseline worktree; no baseline refuses the start with nothing checked out; a
  forged writer refuses the start; reuse only while descending from the baseline (rewritten or removed workspace
  refused); crash before the record and between record and rename recovered, foreign directory refused and kept;
  the workspace is self-contained; mount modes.
* `tests/dev/test_pi_composed.py::test_a_real_pi_run_edits_the_increment_worktree_of_the_verified_baseline`: a real
  Pi container (scripted model double only) edits and commits in the increment workspace on top of the verified
  commit; B's sandbox plan mounts the same path; the repository branch is untouched.
* Integrated evidence also cites A's
  `test_increment_workspace_warm_starts_only_from_the_integration_controllers_baseline`,
  `test_new_increment_starts_from_the_project_verified_baseline_through_the_composed_plane` and (S1.14.2)
  `test_runtime_telemetry_reaches_the_collector_only_through_the_authenticated_run_api`.
