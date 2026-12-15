# Phase 2 workstream w2 (P2-2), batch 4: w2 checks composed into the control plane (composition patches for A)

Branch `phase2/ws-w2-compose` = `phase1/ws-exit-realmodel` ba8def6 (contains main 869f81d) + `phase2/ws-w2-arch`
87177a8 (batches 1-3, merged cleanly) + this batch. Builder evidence, not acceptance; the ledger is untouched. Phase 2
is not authorised before phase 1 acceptance, so **every new ControlPlane field defaults to phase 1 behaviour**: with
nothing composed, no existing flow changes (tested).

Requested by A: "composition patches for trajectory_gate into T12/merge authorization and planning_refusals, with
composed tests on ws-exit-realmodel helpers". This batch edits owners' files; each edit is small and listed below so
the owner can take it, change it or drop it.

## S2.7.2 (SR-26, LLD C06.6): trajectory constraints block T12 and merge authorisation
* `asmh/core/transitions.py` (A, core): `ReadView.events_since(after_seq, *, project_id)` returns the project's
  committed event envelopes, frozen, in the caller's transaction. Guards needed full payloads; the existing
  `event_subjects_since` gives only subjects. Read-only, no new write path.
* `asmh/req/trajectory.py` (w2 file, C's package): `trajectory_gate(..., run_ids=)` (all attempts of a task) and
  `task_trajectory_reasons(view, task_id, *, production_hosts, registered=())`: the controller's own events, the tool
  calls of every run of the task (an abandoned attempt's production call still counts), cleared only by result
  digests in `binds.artifact_digests` of GRANTED REVIEW approvals whose subject is the task. Exported in
  `asmh/req/api.py` (C) with `trajectory_gate`.
* `asmh/sched/composition.py` (A): new ports `production_hosts_of(project)` and `trajectory_constraints_of(project)`
  (both None by default). `_trajectory(view, task)` is [] when neither is composed; a malformed registered constraint
  gives a fail-closed reason. T12's `mandatory_obligations_pass` refuses with `trajectory: ...` reasons;
  `ControlPlane.trajectory_of(task)` is the merge path's port.
* `asmh/sched/integration/worker.py` (D, merge path owned with A): `merge_checks(..., platform_trajectory_of=)`
  appends those reasons to `trajectory_open` (the controller's authorisation and its I01 recheck already refuse on a
  non-empty `trajectory_open`). Composers pass `platform_trajectory_of=plane.trajectory_of`.

## S2.2.4 (FR-AC-04): design first in planner admission
* `asmh/sched/admission.py` (A): check 10, an optional `design_first(view, project, task) -> reasons` port, applied to
  IMPLEMENTATION tasks only; `planner_committers(..., design_first=)` in `asmh/sched/proposals.py` passes it through.
* `asmh/sched/composition.py` (A): `design_first: bool = False`. When True, `_design_first` runs w2's
  `planning_refusals` (exported in `asmh/arch/api.py`, C) over the current design record. The independent coverage
  check is the controller's own SR-01 `derive_coverage` of that exact compilation, with P07's
  alternatives rule, never the compiler's or planner's claim.

## Finding for A (equivalent defect, phase 1)
P07's `design_coverage_complete` never compares the compilation's `requirement_versions` with the APPROVED
requirement versions, so a design compiled for an older requirement version passes P07. The phase 1 fixture design
(`tests/dev/test_integration_flow.py::compilation`) keeps the K5 example's placeholder `requirement_versions`, and
check 10 refuses it ("compilation is for version None, current approved version is 1"). The test reproduces this. If
A agrees, P07 should apply the same comparison (`asmh.arch.design_first.compilation_problems`).

## Not done here (owners)
* A REVIEW can clear a MANDATORY trajectory FAIL only if the task's binds carry the result digest. Today B's binds
  for subject `task` (A's `task_binds`) hold only the task-binding digest, so a trajectory FAIL cannot be reviewed
  away. That fails closed. Who adds the open trajectory digests to the task binds (or a `trajectory_evaluation`
  subject) is for A and B.
* Where the production hosts come from: the environment registry (phase 4 release/ops), so no composer sets
  `production_hosts_of` yet. Registered trajectory constraints come from `ConstraintRegister` (batch 1) once C/w1
  give the K5 home.
* `constraint_graph_of` through `ConstraintRegister.gate` is not composed. The requirement `prohibitions` are text,
  not registered constraints; composing it would turn today's UNEVALUATED refusal into a pass for projects with no
  registered constraints. A CR candidate if the owner wants it.
* Turning `design_first` on by default, and `production_hosts_of` for trial compositions, is A's decision once
  phase 2 is authorised.

## Evidence
* `tests/dev/test_p2_composed.py`: 13 tests (memory and SQLite stores) on the test_integration_flow helpers.
  * T12 is refused and the merge `trajectory_open` names PLAT-NO-PROD-ACCESS after an admitted call to a production
    host. A DENY decision and another task's run do not count. T12 passes without such calls and when the port is
    absent (phase 1 unchanged).
  * A malformed constraint fails closed.
  * A GRANTED REVIEW bound to the digest clears the FAIL; a merely requested one does not. The envelopes are
    read-only.
  * Design first refuses the stale fixture design and an undeclared interface, admits the covered task, and is off
    by default.
* lint-imports: 1 contract kept. pyflakes: clean on the changed files. `tools/check_phase_plan.py`: PASS.
* Regression `-k "admission or merge or worker or p2_ or trajectory or design_stage or proposals or composition or
  transitions or capabilit or planner or integration_flow"`: 1,605 passed, 0 failed.
  * 698 tests skipped because this container has no Docker daemon. CI runs them.
  * 12 Pi/scripted-agent tests errored at setup for the same reason (no Docker daemon). Their files are unchanged.
