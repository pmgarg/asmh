# Phase 1 workstream C, batch 22: request_ref as a K5 artifactRef, discovery binding, consultation checkpoint

Branch `phase1/ws-c-batch-22` (on main `ea72ca5`). Three issues A found in real-model dev run 2 (KVM run
49362802931). Extends S1.7.3 (consultation), S1.7.5 (discovery/intake), S1.8.1 (task context) and S1.14.1 (API);
ledger candidates stay at their recorded commits until this batch's CI is recorded. No story moves state here.

## 1. `project.request_ref` is the K5 artifactRef `{artifact_id, digest}`

* `asmh.req.api.request_ref_for(record_id, data)` / `request_ref_of(projection)`: `{artifact_id, digest}` with
  `digest = record_digest(data as stored)` (put_record adds `project_id` to the data).
* `POST .../requests/{id}/accept` (asmh/api/server.py) writes `request_ref_of(accepted record)`, not `{id, version}`.
* `TaskContext._request` reads `artifact_id`, shows the request only while `accepted_request_problem` is None, and
  titles it `Accepted project request (cite as request_ref {"artifact_id": ..., "digest": ...})`.

## 2. A discovery report must cite the project's current ACCEPTED request (fail closed)

* `accepted_request_problem(project_id, project_data, record)`: the ref is exactly `{artifact_id, digest}`, the
  record exists, is this project's, is `ACCEPTED`, and its digest still matches (changed after acceptance ->
  refused).
* `RequirementsService.submit_discovery` refuses (`PolicyDenied`) unless that holds, then
  `intake.discovery_submission(..., accepted_request=)` refuses a report whose `request_ref` is not exactly it
  (`ValidationError`); with no verified request it refuses (`PolicyDenied`). Nothing is recorded and no DISCOVERY
  approval is requested on a refusal.
* Equivalent-defect search: in K5 only `discovery-report` cites the project request (`request_ref` in
  `entities/project`, `entities/task` and `artifacts/discovery-report`). `task.request_ref` of verification jobs is D's
  job-order reference (asmh/verify/jobs.py, flow.py), not the project request; left to D.

## 3. A blocking consultation checkpoints the run before T07 (guard unchanged)

* `RequestBuilder(started=)`: told every start request built. `asmh.adapters.api.record_run_context(engine)` keeps
  `record:run_context <run id>` = the context bundle `{ref, digest}` the run starts on (idempotency key differs from
  the run's: same event-log subject).
* `asmh.adapters.api.run_checkpointer(engine, write, *, workspace_path_of)` -> `checkpoint(run_id)`: A's
  `Checkpoints.write(run_id=, context_bundle_digest=<recorded start bundle>, workspace=<run work tree>)`. No recorded
  bundle or no work tree -> `Conflict` (fail closed; T07 then refuses as before).
* `RequirementsService(checkpoint=)`: `consult` calls it just before T07 when the consultation is blocking and the
  run is the task's current run. Without the port nothing is checkpointed and `checkpoint_current` refuses T07 (tested).
* `PiTrial.bind` wires both (`started=record_run_context`, `cp.requirements.checkpoint = run_checkpointer(...)` until
  A composes the port); `PiTrial.run_workspace_path(run_id)` = `<root>/<ref>` for a Git work tree; a store-profile
  run (research / test_author: read-only input store) has none, so its blocking consultation is still refused.
  Open: C-SW-03, a checkpoint for store-profile runs needs a decision (no Git tree to snapshot).

## For A

* Compose `RequirementsService(checkpoint=run_checkpointer(engine, cp.checkpoints.write, workspace_path_of=...))`
  and `RequestBuilder(started=record_run_context(engine))` in the ControlPlane.
* `tests/dev/test_integration_flow.py` (A's) must bind a request: `to_requirements` creates an ACCEPTED
  `record:project_request` and sets `request_ref`; `discovery_report(pid)` cites it. Ready patch:
  `/mnt/project-files/sdlc-harness/impl/phase1-ws-c/batch-22-test_integration_flow.patch` (deterministic request id
  per project, so `discovery_report(pid)` stays pure). Until it is applied, every composed test through
  `to_requirements` fails at discovery (by design). C's local run used the patch (see section Tests).

## Tests

* test_requirements: discovery cites the accepted request; placeholder digest, other artifact, old shape, changed
  record, SUBMITTED, other project, no ref and legacy ref refused; `discovery_submission` fails closed.
* test_task_context: cite line, request hidden when changed/not ACCEPTED/legacy ref/other project.
* test_runflow: no port -> T07 refused with checkpoint_current; port -> RUN checkpoint on the start bundle, then
  SUSPENDED; no work tree / no start bundle -> Conflict, task stays RUNNING.
* test_api_cli: accept writes the artifactRef. Fixtures moved to the K5 shape: greenfield.py, test_pi_trial,
  test_pi_proposals_composed, test_pi_greenfield, test_req_proposals.
