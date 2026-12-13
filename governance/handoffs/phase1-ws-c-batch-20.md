# Phase 1 workstream C, batch 20: CR-0013 at the run endpoint, attached requirement review, PiTrial, durable run result

Branch `phase1/ws-c-batch-20` (batch 19 `fbcf901` + main `af397b7` + ws-a-cp13b `cb036b2`),
frozen ref `phase1/ws-c-cp14`. Four asks from A (exit owner). Extends S1.6.1 / S1.6.2 / S1.6.6 (runtime, Pi, shim),
S1.7.1 / S1.7.3 (requirements review and submit) and S1.8.1; their ledger candidates stay at the recorded commits
until this batch's CI is recorded.

## 1. CR-0013 planning members at the run endpoint and in the shim (A ask a)

* `asmh.adapters.sdk.proposal_message_issues(schema, message)`: for `task_graph.update` carrying the CR-0013 planning
  members (`capabilities`, `planning_cycle`) the envelope is checked against K5 without those members, and the
  members against A's overlay `asmh/sched/contracts/task-graph-update.cr-0013.schema.json` (issues keyword
  `cr-0013`). Any other proposal: plain K5 `message_issues`. Self-contained: it does not import `asmh.sched`
  (whose api pulls `cryptography`, absent from the Pi sandbox image); a test checks it agrees with A's
  `split_planning_proposal` on accepted and refused bodies.
* B2 proposals endpoint and `Shim.propose` use it; the shim refuses locally (`ValidationError` with issues, the Pi
  tool answers `NOT_SENT`). `proposal_tool.body_schema(kind)` offers the overlay to the model (`frozen=True` gives
  plain K5).
* Tests `tests/dev/test_cr0013_endpoint.py`: capabilities + planning_cycle accepted at the endpoint;
  `capabilities[0].status = VERIFIED` refused there and in the shim.

## 2. Automated requirement review attached; spec submit on it (A ask b, CR-0012 amendment 1)

`asmh/req/service.py`:

* `attach_review(project_id, *, report=None)` runs C's deterministic FR-RQ-07 review (`review_rounds`) over the
  project's DRAFT requirements and attaches `{review, review_set, review_binding}` (binding = the content's
  `spec_binding`) as a data event. Nothing is submitted. The draft and elicitation committers call it.
* `attached_review(req_id)` returns the review only while its binding equals the CURRENT content's binding, else None.
* `submit_attached_spec(req_id, *, actor, idempotency_key)`: Q01 with the attached review and the linked elicitation
  report (resolved by reference, digest checked); the Q01 command records `actor`. A human actor is authorised by
  the API (B's ApiAuthorizer); a service principal only where the port `operator_allowed(project_id)` is True
  (`RequirementService(..., operator_allowed=...)`, default False -> PolicyDenied). No review on the current
  version -> ValidationError.
* `POST .../spec/submit` (asmh/api/server.py) reads `attached_review`.
* Tests (tests/dev/test_req_proposals.py): the review is attached to every draft and the submit reads it; owner and
  operator submit on the attached review of the current version; a changed requirement has no current review; a
  production project (operator_allowed False) refuses the operator actor.

For A: compose `operator_allowed` from the evaluation-project check A already uses (CR-0012 amendment 2,
`asmh.core.evaluation`).

## 3. PiTrial: real Pi runs on a ControlPlane (A ask c, for asmh/evals/conductor.py)

`asmh.adapters.api.PiTrial(root, model_profiles, *, image, canaries, run_timeout_s, clock, probe=True)` builds the Pi
adapter (bundle resolver = its BundleStore), runs the real conformance probes and the RuntimeCatalogue.
`control_plane_kwargs()` -> `runtime_for`, `runtime_guards` for the ControlPlane constructor. `bind(cp, *,
model_gateway_for, run_identity, policy, policy_bundle, model, profile_document, gateway_allows, state_dirs,
pipeline=None, telemetry=None, loop_monitor=None, credentials=None, tools=None, workspace=None)` composes B2 run
endpoints, the container sandbox backend, TaskContext, RequestBuilder, runtime path and RunLauncher on `cp`.
`launch_all(project_id) -> [run ids]` fires R01 for every REQUESTED run of the project and drains the dispatcher.
`close()` kills live runs. It is the only driver; tools/pi_smoke.py is unchanged (no second flow).
Test `tests/dev/test_pi_trial.py`: a real Pi planner (scripted model double behind B's gateway), launched by
`launch_all` on a CheckpointControlPlane built with the trial's kwargs, commits `discovery_report.submit` through
A's ProposalPipeline.

## 4. Durable K1 run result (A ask d, for D's build_jobs `run_result_of` port)

`EngineRunSink._result`, before R12/R13: `put_record("run_result", <run id>, {run_id, task_id, project_id, result
(the K1 result as received), outcome: "RECEIVED", transition})` and `record_data` on the run with `result_ref = <run
id>`, so the R12/R13 after-state carries it (the command payload names it too). After the transition the record is
marked `ACCEPTED` or `REFUSED` (with the errors). A run already past R12/R13 keeps its accepted record.

`asmh.adapters.api.run_result_of(view, task_data, run_id)` returns the recorded result only when the run names the
record, the record is for that run and task, its outcome is not REFUSED, and the run is in the state the result's
status leads to (COMPLETED / FAILED). So a refused R12, or a crash between the record and R12, is never read as
accepted. Tests in tests/dev/test_runflow.py (memory + sqlite): accepted COMPLETED, refused then corrected, FAILED
via R13, received without transition.

For A/D: `build_jobs(..., run_result_of=asmh.adapters.api.run_result_of)`.

## Known gaps (not closed here)

* RESEARCH runs through PiTrial are refused at start: B's role matrix gives the research role no workspace, while
  K5 start-request requires mode `ro` for RESEARCH. Needs B (matrix) or A (contract reading).
* PiTrial does not run the cancel probe, so `cancel` is absent from the probed capabilities.
* K6 `proposal.commit` in the composed tests is A's stand-in decision function.
* S1.6.3 subagent probe still blocked (no runtime with subagents).

## Checks

Affected files: test_runflow 82, test_pi_composed + test_pi_adapter + test_pi_proposals_composed + test_k1_shim +
test_requirements + test_req_proposals + test_proposal_tool + test_cr0013_endpoint + test_task_context + test_api_*
277, test_pi_trial 1, test_pi_greenfield + test_task_context 11, all passed. lint-imports kept;
check_phase_plan PASS.

Full regression with ws-a-core `1f882ca` merged in (local, not pushed): 7,909 passed, 1 failed, 0 skipped (27 min).
The one failure is `test_structural_conformance::test_str08_every_use_of_granted_is_registered`: A's batch 37b
registers `asmh/verify/test_jobs.py::bind_reviews`, which is on D's branch, not in A + C alone; it passes once D's
batch is composed. So this branch stays on cp13b; there the structural, evaluation, scheduler and lifecycle files
pass (234), and every C file above passes.

## cp14b: Q01 runs as the requirements service; the submitter is recorded separately (A, 11:46 UTC)

`submit_attached_spec` and `POST .../spec/submit` no longer make the submitting principal the Q01 command actor:
B's approval.request records the command actor as the SPEC approval's requester, and separation of duties then
refused that principal as approver, which deadlocked single-owner projects and the evaluation operator. Q01 runs as
`asmh-requirements` again; `submit_spec(..., submitted_by=)` records the submitter as requirement data
`spec_submitted_by` and Q01 payload `submitted_by`. operator_allowed unchanged. Test
`test_whoever_submits_the_spec_can_still_grant_it` (owner submits and the same owner grants -> APPROVED; the operator
submits on an evaluation project and the owner grants -> APPROVED); it fails with the old actor.

## cp14c: ScriptedAgent for PiTrial; the builder workspace is a clone of the project repository

* `asmh.adapters.api.ScriptedAgent(sock_path, plan)` (asmh/adapters/scripted_agent.py): a model-free agent on the
  run's model socket (the provider behind B's routed gateway). Only the model is scripted; the Pi runtime, sandbox,
  probes, B2 endpoints, C's three run guards and the pipeline are real. `plan(task_kind, task_id)` -> actions:
  ("write", path, content), ("shell", cmd) -> {{shell}}, ("commit", message) -> {{commit}}, (kind, target, body)
  -> `propose` with {{...}} expanded, ("text", final). Turn n = number of assistant messages, so runs are
  independent. The Pi prompt now names the task id: "for one <KIND> task (<task id>)".
* `PiTrial.bind(..., repo_of=pid -> repo)`: the project workspace is a clone of that repository.
  `PiTrial.workspace_path(pid)`: the sandbox never pushes (no network, no repository mount); the integration side
  fetches the candidate commit from that path.
* Test tests/dev/test_scripted_agent.py: a builder run on the real path writes a file, commits it, proposes
  merge.request naming {{commit}}; the run reaches COMPLETED and the task VERIFYING with no stand-in among C's guards;
  run_result_of gives the same commit; the bare repository fetches it.
