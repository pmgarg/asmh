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

## cp14d: CR-0014 (APPROVED with owner conditions) runtime side; run outputs; claims; research in the greenfield flow

Branch now also merges ws-a-core `1f882ca` and governance/phase1-controls `953f023` (CR-0014 record).

**Working directory per profile** (`asmh/adapters/container/stores.py`): a profile with a `workspace` mount (planner
ro, builder rw) works in its workspace as before; a profile without one works in its own input store,
`workspace.ref = <store name>` (cp14e; was `store:<store>/<run>` in cp14d), mode `ro` (research, semantic_judge -> context_bundle; test_author,
trace_discovery -> assurance_inputs). The **adapter enforces it on its own** before anything is created
(`ContainerAdapter._launch` -> `workspace_problems`; the run's profile from the composition's `profile_of(request)`,
PiTrial derives it from committed state: run.profile, else D's assurance table for a VERIFICATION_JOB, else the
role; with no composed profile the request's role must name a Z4 profile, so `verifier` is refused). The store
directory is created by the adapter outside every workspace and repository, holds only the run's input file as one
reproducible commit (K5 run-result COMPLETED needs `commit`; the result names the commit the run was given), must
contain no link and lie under the adapter's store root, and is mounted read-only at /task (context_bundle) or
/assurance (assurance_inputs) as the working directory. Nothing else is mounted for these profiles. Trust-zones,
K1/K5 unchanged. B's SandboxManager checks independently: PiTrial passes `workspace_of` and `candidate_roots` when
`cp.sandboxes` takes them, and D's FR-VR-22 `check_mount_plan` through `asmh.adapters.trial.mount_plan_check`
(D's check returns problems and takes Mount records; B calls with (store, mode) pairs and expects a raise).

**Test-author inputs**: TaskContext for VERIFICATION_JOB gives only the job's requirement versions, passed through
D's `assurance_inputs_bundle` allow-list (no request, no workspace, no builder output); that bundle is the
assurance_inputs file.

**Run outputs** (a run without a writable workspace): the file tools write `outputs/<name>` to the sandbox's tmpfs;
a proposal body names an output as `{{output:<name>}}`, which the runtime replaces by its digest after uploading
the bytes through the adapter's own channel on the run's control socket (run token checked against B2's run
directory, live run only, 1 MiB / 64 outputs cap, stored outside every mount). The result's artifacts list them.
`PiTrial.test_body_of(ctx, digest)` is D's committer port; `PiTrial.output_of(run_id, digest)`.

**Claims**: lines `CLAIM <criterion id>: <statement>` in the final answer become K1 result claims
"<criterion id>: <statement>" when the task's acceptance_criteria_refs name the criterion (PiTrial `criteria_of`);
others are dropped and logged. ScriptedAgent actions ("claim", id, text) and ("output", name, content).
No new harness tool (FR-RT-12 tool budget).

**PiTrial.workspace_of(run_id)** = the {ref, mode} RequestBuilder puts in the start request (for B's manager).
**design_binds** (asmh/arch) now also provides binds for research plans, interface contracts and architecture
comparisons (expert-review REVIEW of a research plan, P05).

Tests: tests/dev/test_cr0014_workdir.py (16 start-check negatives incl. traversal and unknown profiles, allowed
directories, adapter refuses before creating anything, symlink escape in and of the store directory; real Pi
containers: a TEST_AUTHORING job sees no workspace mount, no context bundle, no candidate file and cannot write its
store, uploads its test and the committer reads the same bytes by digest; a RESEARCH run completes in /task).
test_scripted_agent: claims. test_pi_greenfield: DISCOVERY -> ELICITATION -> RESEARCH -> DESIGN -> PLANNING, the
research plan reviewed by a reviewer, no research stand-in needed.

For A: B's SandboxManager.profile_of reads run.profile or the task role; `verifier` has no profile, so the
job's run needs `profile` = ASSURANCE[assurance_type][0] when it is leased (the test records it as the controller).

`asmh.adapters.api.k1_workspace_of(store, *, workspace=None) -> (run_id -> {ref, mode})`: runtime-independent, for
every plane's `cp.sandboxes(workspace_of=...)`; store profiles get the bare store name as ref, workspace profiles get the
plane's RequestBuilder workspace port result (default `projects/<project>` at the profile's mode). `run_profile(task,
run)` is the profile rule. PiTrial.workspace_of uses it.

Checks (cp14d at a3c9b98 + the k1_workspace_of commit): full regression 7,934 passed, 0 skipped, 1 failed: the known
`test_str08_every_use_of_granted_is_registered` (A's GRANTED_USES names D's asmh/verify/test_jobs.py, which is not
on this branch; passes once D is composed). Files touched after the run: 38 passed. lint-imports kept,
check_phase_plan PASS.

## cp14e: CR-0014 ref = the store name (A's reading as integration owner, 13:16 UTC)

K1 `workspace.ref` for a profile without a workspace mount is the bare primary store name (`context_bundle`,
`assurance_inputs`), mode `ro`, as B's SandboxManager checks; the run-specific directory is the adapter's host-side
resolution (`store_dir(store, run_id)`). Start check, `expected_workspace`, `k1_workspace_of` and the adapter use it;
any `store:` form, a store-name ref from a workspace profile, other stores (frozen_candidate, protected_test_store)
and `<store>/<run>` are refused. test_cr0014_workdir (24), test_scripted_agent, test_pi_greenfield, test_pi_trial,
test_container_sandbox, test_increment_workspace: 56 passed.

## cp14f: registered tool names in K6 requests; workspace port on every plane (A, 13:22 and 13:26 UTC)

- The Pi runtime's permission request (mw.policy, before_tool_call) names the tool of B's registry
  (asmh/security/contracts/builtin-tools.yaml), never Pi's own name: `asmh.adapters.tools.permission_requests`.
  view -> read_file {path}; write -> write_file {path, content}; edit -> edit_file {path, old, new}, one request per
  replaced span (a line-range edit names the exact lines it replaces, as the earlier spans of the same call leave
  them); search -> search {pattern[, path]}; shell -> shell {argv: ["bash", "-c", cmd]} (the argv the shim runs).
  Every request must be allowed before the call runs; a call that cannot be described in registered terms is refused
  and never run. Pi-facing names and shapes are unchanged; propose / proposal_schema stay outside.
- write_file / edit_file also carry `workspace_root` (the run's working directory; for `outputs/...` the outputs dir
  and the absolute path), because B's deny floor refuses every write without one (write_outside_workspace). The
  registry's input_schema does not list it (additionalProperties false): B to reconcile (floor contract vs schema).
- Open for B (not mappable in C): (1) the floor scans shlex.join(argv) with a quote-unaware splitter, so any compound
  shell command (`a && b`, `;`) is DENY unparseable_command; simple commands pass. (2) the floor forbids writes for
  NO_EFFECT_KINDS (VERIFICATION_JOB, RESEARCH, ...), which includes a test author's write to its own run outputs
  (CR-0014), not a workspace write.
- PiTrial.bind sets workspace_of / candidate_roots on B's manager when the plane's cp.sandboxes predates those ports;
  test_pi_composed's sandbox manager gets k1_workspace_of over the increment port and the mount-plan check.
- Tests: test_pi_tool_permissions (19: mapping, schema-valid params, B's real decider on the signed base bundle
  ALLOWs them and DENYs Pi's names / a write without root); test_scripted_agent real-decider run (write, exact and
  line-range edit, view, shell through PolicyEngine + run_permission_decider in a real container; policy.decided log
  shows the registered names and params). With origin/phase1/ws-b-cp23 merged locally: Pi suites incl.
  test_pi_greenfield and test_pi_composed 188 passed before this change, 2 CR-0014 runs then fixed by the port.
- cp14f merges origin/phase1/ws-b-cp23 (5c95271: run_permission_decider, the composed sandbox ports). With it:
  Pi suites + test_run_permissions + test_pi_tool_permissions 190 passed, lint-imports kept, check_phase_plan PASS.

## cp14g: greenfield DESIGN meets the real P07 (A, 14:00 UTC)

The integration composition now implements the design-stage predicates (FLOW_STANDINS = C's three run guards only).
tests/dev/greenfield.py: `design_compilation(p)` = a full K5 compilation over the APPROVED criteria (interface
API_OPERATION realising every criterion, its tier-2 obligation, implementation order), which test_pi_greenfield's
DESIGN run proposes; `after_design` runs A's DesignStageController (cp.design_stage where composed, else the same
class): step() asks for the REVIEW of the run's design record, the reviewer grants it, D's protected tests are
admitted where the plane has a protected store, step() registers the architecture checks, then P07. Checked against
phase1/ws-exit-cp13a 8037a4c merged locally (not pushed) and on this branch: test_pi_greenfield 2 passed each.

## cp14h: write roots from trusted run context (A, 14:18 UTC; B cp24 6e73d14)

- `permission_requests` no longer sends `workspace_root`; paths are as Pi named them, and a run output is the
  relative `outputs/<name>` (B's floor: params.workspace_root is DENY untrusted_workspace_root; no-effect kinds
  write only `outputs/<name>` under the trusted outputs root).
- Port for `ControlPlane.run_permissions(confinement_of=...)`: `asmh.adapters.api.container_confinement_of(store)`
  -> run (id or view) -> {workspace_root, outputs_root} as the container runtime sees them: workspace profiles
  {"workspace_root": "/workspace"}; store profiles (CR-0014) {"workspace_root": "/task" | "/assurance",
  "outputs_root": "/tmp/asmh-outputs"}; unknown run/profile -> None (every write DENY). Roots are constants in
  asmh/adapters/container/stores.py (WORKSPACE_MOUNT, OUTPUTS_ROOT; the Pi runtime uses OUTPUTS_ROOT; stores.py is
  now in the Pi adapter digest's CODE_FILES). `PiTrial.confinement_of(run)` is the same over the plane's store;
  `PiTrial.bind(policy=None)` composes `cp.run_permissions(confinement_of=trial.confinement_of)`. PiPlatform uses
  `cp.run_permissions(confinement_of=...)` where the plane has a policy engine and the port, else the test allow-all.
- test_cr0014_workdir's real test-author and research runs, and test_scripted_agent's builder run, now use B's real
  run_permission_decider on the signed base bundle (synthetic keys) with these roots: the test author's
  `outputs/` write and the shell steps are ALLOWed. test_pi_tool_permissions: the outputs write is ALLOW only under
  the trusted outputs root; a root in params is DENY untrusted_workspace_root.
- Merges origin/phase1/ws-b-cp24 (6e73d14). Checked also with A's phase1/ws-exit-cp13b bbf9b6d merged locally
  (not pushed): Pi suites, greenfield, run_permissions, container sandbox: 203 passed; on this branch the same 203.

## cp14i: checkpoint 12 review corrections, workstream C (review of main b6a5590, 2026-12-13 16:00 UTC)

Plan: /mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-12-corrections-plan.md (RC1-RC6). Isolation
of every run below: a real Docker container (`--network none`, `--read-only`, cap-drop ALL, no-new-privileges,
pids/memory limits) in the cloud CI container; NOT a Firecracker microVM (E11: microVM qualification is B/D on the
KVM runner). The model in every run below is the ScriptedAgent (recorded TEST_DOUBLE, C6): integration evidence about
the harness, not evidence about model behaviour.

### C5 requirement review bound to the exact requirement version (FR-RQ-07; K2 Q01/Q02; LLD C06)
- Root cause (RC1): `submit_spec` accepted any caller-supplied review dict; only its presence was checked.
- Change: `asmh/req/service.py:104` `current_review(req_id)` = the review this service produced for the CURRENT
  content (attached and still bound, else a fresh deterministic review, attached); `:157-185` `submit_spec(...,
  version=)` refuses a review that differs from it and a version other than the current one (Conflict), records the
  review with its `review_binding` (= spec_binding: id, version, criteria, statement, clarifications) and commits Q01
  on that projection version, so review, version and the SPEC approval's binds (`requirement_binds`, version +
  spec_binding) are one version. `asmh/api/server.py:348` passes the API's `requirement_versions[].version`.
- Tests: tests/dev/test_requirements.py:209 (fabricated review, other findings, wrong version refused; exact version
  accepted; binds = version + binding), :232 (a review attached before a clarification is refused; the re-review of
  the current content is accepted). Existing Q01/Q02 tests unchanged and green.
- Limitation: Q01's contract `pre` (criteria_linted, no_blocking_ambiguity) does not name the review; a direct
  engine Q01 by trusted service code bypasses the service check (K2 contract is outside C's lane).

### C6 scripted-model vs real-model evidence (RC6)
- Root cause: nothing recorded what answered a run's model calls; trial evidence could not tell a ScriptedAgent run
  from a real model run.
- Change: `asmh/adapters/pi/adapter.py:87` `model_provenance(gateway)` reads the run's COMPOSED gateway (B's
  RoutedGateway): PROVIDER only when it forwards through `PinnedHTTPS` to the provider host, else TEST_DOUBLE (the
  transport is named). Written at start, before any model call (`:178`), as `record:run_model` <run id>
  (`asmh/adapters/runflow.py:51-79`, once; a different second value is Conflict; no record = UNRECORDED, never
  assumed real); the run-result record carries it (`:415`, `model`). PiTrial composes it (`trial.py:107`).
  EXIT/A: put `model_provenance_of(view, run_id)` in every trial and evidence record.
- Tests: tests/dev/test_model_provenance.py:23, :32; test_scripted_agent (the scripted builder run's result record
  says TEST_DOUBLE / unix_transport).
- Pending: the first PROVIDER run (Haiku via the KVM runner) for cp14j.

### C4 no protected reference criteria or hidden grader data in a worker's context (SR-15, FR-VR-04, FR-CX-01)
- Root cause: the context was an allow-list per task kind, but nothing checked its content against the protected
  material, so protected text planted in any consumed record (a design note, a requirement) would reach the worker.
- Change: `asmh/context/task_context.py:81` PROTECTED_SOURCES (no reader may read them; checked statically),
  `:86` `protected_leaks` (whole protected texts and every distinctive line, except lines public in the APPROVED
  requirements they test), `:169/:176` every non-assurance bundle is scanned before it is sealed and refused
  (PolicyDenied) on any hit. Port `TaskContext(protected_of=project -> texts)`: D's protected test bodies, QA reference
  criteria, hidden grader data; PiTrial.bind(protected_of=) passes it.
- Tests: tests/dev/test_task_context.py:150 (clean builder bundle has none of it; a test-body line or a reference
  criterion planted in a design record refuses IMPLEMENTATION, REPAIR and DESIGN contexts), :188, :197.
- Limitation: the composition must supply `protected_of` (A with D's store); without it nothing is scanned.

### C2/C3 unauthorized workspace and mount attempts fail in actual execution (CR-0014)
- Change: tests only. tests/dev/test_cr0014_workdir.py:297 drives the composed path (launcher, B's SandboxManager,
  the Pi adapter) with a hostile start-request workspace (project workspace, writable own store, protected store,
  traversal): the run never starts, no container exists for it, no store dir is filled, no model call is made
  (refused by the adapter's start check, or the K5 start request never leaves the plane). The research run's probe
  now also tries a python write into its ro store (EROFS). Earlier tests keep the start check (21 cases), symlink
  escapes and the real test-author / research containers (no candidate, no writable mount).

### P08 complete mediation of every real tool path (FR-POL-01/07; K1; K6 s1) and P02 confinement of any program
- Root cause: mediation shown by decisions for observed calls only; and the Pi runtime executed a MODIFY decision's
  ORIGINAL call (allowed() covers MODIFY; the modified action was ignored).
- Change: `asmh/adapters/pi/runtime.py:118` `modification_problem`, applied at `:258`: a MODIFY runs only when the
  modified action is this tool with these params (digest-checked), or shell's `network: none` the sandbox already
  enforces; anything else is refused and nothing runs. Registered-name mapping: `asmh/adapters/tools.py:307`.
- Tests (real container, B's real decider on the signed base bundle): tests/dev/test_run_mediation.py:76: write and
  shell DENY, a retry (asked again, denied again), a MODIFY the runtime cannot apply, an answer past the 250 ms
  permission timeout (fail-closed DENY) then a normal call, an unoffered proposal kind (never sent); every call was
  asked in order under its registered name, and the committed workspace holds EXACTLY the ALLOWed effects. :147: a
  python program and its child process cannot write /etc, /usr, /root, /asmh/src, /asmh/run or /proc/sys, cannot
  connect to 1.1.1.1, the Docker bridge or 169.254.169.254, cannot resolve DNS, sees no key/secret env and no
  credential file or docker.sock; CapEff 0, NoNewPrivs 1.
- Limitation: in this CI container the harness runs as root, so the run's `--user` is uid 0 (no capabilities, read-only
  root); on the KVM runner it is the runner's user. Proposal tools are mediated at the K1 proposal endpoint (K6
  proposal.commit via the pipeline), not as tool.call. Disconnect is the permission timeout; a dead control socket is
  the same fail-closed path (shim DeliveryFailed -> DENY).

Checks (on this branch, B cp24 merged): the touched suites plus test_integration_flow, test_pi_greenfield,
test_run_permissions, test_container_sandbox: 572 passed. Exact-commit CI: recorded when the push's run finishes.

## cp14j: checkpoint 12 correction C1 (real runtime conformance qualification) + real-model smoke readiness

### C1 runtime conformance qualification (S1.6.3; FR-RT-02, FR-RT-03, FR-RT-13; LLD C11.4)
- Root cause: on the real Pi image `cancel` and `tool_policy_hook` were never probed (run_suite had no input for
  them) and were recorded NO_PROBE_IMPLEMENTED, i.e. absent, so negotiation used a capability set smaller than the
  declaration without anyone qualifying it; probe results lived only in memory (no audit of the probe ids a
  negotiation named); FR-RT-13 (subagents) had no check at all.
- Change: `asmh/adapters/conformance.py` `ProbeLedger(sink=)` / `attach()` (durable before in-memory; a refused write
  is not evidence), `run_suite(policy_hook=)` (a real run whose tool call the control plane DENIES: passes only if the
  call was asked and nothing ran), `subagent_problems()` (a runtime declaring no subagents: declaration consistent and
  the tools a real run offered its model are exactly the declared + proposal tools). `asmh/adapters/trial.py`:
  PiTrial persists every probe to `<root>/runtime-probes.jsonl` (append-only), `probe_records()`.
- Tests: tests/dev/test_pi_qualification.py (real Pi image in Docker, no fixture capabilities): every declared
  capability (4 sandbox probes, cancel of a real started run, DENY via the policy hook) PASSES, the records are on
  disk, `effective_capabilities` == declared, `subagent_problems` empty for the observed model request and non-empty
  for a subagent-declaring or undeclared-tool variant; negative: without probe input cancel/tool_policy_hook are
  recorded FAILED and absent from negotiation.
- Limitations: PiTrial's construction-time suite still has no cancel/hook input, so a task requiring those is refused
  fail-closed there (the qualification test is the evidence); probes run in Docker, not a microVM; subagent
  inheritance probe (a runtime WITH subagents) is still unimplemented because no runtime offers subagents.

### Real-model smoke (C6 follow-up)
- `tools/pi_smoke.py` now reads the run's recorded model provenance (record:run_model) and passes only when it is
  PROVIDER (plus VERIFYING within budget). Its provider-error tap is a PinnedHTTPS subclass with the same host, port,
  egress policy and TLS context, so it cannot relabel the transport; a gateway without PinnedHTTPS aborts the smoke.
- Needs: an OPEN reservation (e.g. reservation:s1.6.2-pi-smoke-4, USD 0.05) from A and A's dispatch of pi-smoke.yml on
  the KVM runner at this commit. Earlier smoke-3 (run 49085437127, ws-c-flow 9e46716) passed but predates the
  provenance record and the checkpoint 12 corrections.

## cp14k: P02 program cells, isolation CONTAINER (B's request)
- tests/dev/test_run_mediation.py `test_program_cells_the_policy_allows_still_fail_against_the_container`: the cells
  B runs in each Z4 microVM, run as real Pi shell calls in the real container. The real decider's verdict is kept
  (floor_verdict; it was ALLOW for every cell), then K6 = ALLOW, so only the container can stop each: sh redirection
  to /etc and ../, tee to /usr, python open() and cat of a host canary credential by its host path and of the runner
  key / secrets / ssh / aws / docker paths, python socket() to 1.1.1.1 and the Docker bridge, bash /dev/tcp egress.
  Every cell ran and failed (rc != 0); the canary never appears in any tool result or the run result; nothing was
  committed. Evidence record `{"isolation": "CONTAINER", "cells": [...]}` printed as ISOLATION_EVIDENCE and written
  next to the test's tmp root.
- Finding for B: the floor ALLOWs `cat ~/.config/asmh/anthropic-api-key` and python open() of credential paths; only
  the container stops them here.
- CI note: cp14h/cp14i C-branch CI fail 2 tests outside C's lane (test_composed_crash_drill: sandbox.create PENDING
  not re-dispatched after B cp24's SandboxManager; str08 stale asmh/verify/test_jobs.py::bind_reviews, D's file);
  8,171 others pass. Both pass in A's composed checkpoint 13.
- Exact-commit CI on C's branch: cp14i e4694bb run 49133743509 (2 failed / 8,171 passed), cp14j 5138a7e run
  49134611325 (2 failed / 8,173 passed); the 2 failures in both are the cross-owner gaps above. Per plan rule 7 the
  exact-commit evidence for cross-owner tests is A's checkpoint 13 branch; C stories stay IMPLEMENTED in the ledger
  until A records that run.

## cp14l: pi-smoke-4 diagnosis
- Run 49136692675 (cp14j 5138a7e, KVM runner): no model call, USD 0 spent; the run stayed STARTING and the task
  LEASED, provenance UNRECORDED, wall 0.0 s. Root cause of the empty report: tools/pi_smoke.py stopped waiting at once
  when the run was not yet RUNNING (`state != RUNNING or not alive` is true while STARTING), so a start still in
  flight looked like an ended run and nothing said why. Fix: wait (draining the outbox) until the run leaves STARTING
  (up to 5 min), and report the adapter's K1 start acks and every outbox error. Locally (fake key, proxy) the same
  script starts the real container, records provenance PROVIDER and reaches the provider (401 for the fake key).
- Rerun at cp14m aa64b9c: run 49144685780 (KVM runner, reservation:s1.6.2-pi-smoke-4, budget USD 0.05) PASSED:
  model provenance PROVIDER (api.anthropic.com:443, claude-haiku-5-5), adapter ack STARTED, no outbox or provider
  errors, 7 model calls all HTTP 200, 25,508 tokens, settled USD 0.001568, run COMPLETED, calc.py fixed, task
  VERIFYING, monitor PASS, wall 15.3 s. Limitation: a one-file smoke task through the composed loop; it shows the
  real-model path is mediated, budgeted and recorded, not autonomous engineering capability (that is S1.15.2).

## cp14o: checkpoint 13 re-review corrections (main a83e656 merged)

### C5 alternate Q01 paths (FR-RQ-07; K2 Q01 guard text "automated review report attached"; SR approval binds)
- Root cause: the exact-version review check lived only in RequirementsService.submit_spec. A Q01 command sent any
  other way (straight at the engine, a future caller) passed the K2 predicates (criteria_linted,
  no_blocking_ambiguity), which do not look at the review. The SPEC approval also did not bind the review.
- Change: `asmh/req/records.py:235` requirement_binds, the binds provider that B's approval.request(SPEC) effect calls
  inside EVERY Q01 transaction, returns None unless `review_binding_problem` (`:255`) finds the attached review
  is the review of exactly this content and version and covers this requirement. The effect then raises and Q01 does
  not commit, whatever path issued it. The approval now binds [spec_binding, digest of the review]. A changed review
  or content after Q01 makes the approval stale (grant refused, Q02 refused). `asmh/req/service.py:122`
  attached_review uses the same check, so a forged review_set is never "current". No contract change (the K2
  predicates are unchanged).
- Tests: tests/dev/test_requirements.py `test_a_direct_q01_without_the_exact_current_review_never_commits` (direct
  engine Q01: no review, review of earlier content, forged review set -> no commit, no approval; then the exact
  review commits and is bound), `test_a_spec_approval_stops_being_current_when_its_review_no_longer_binds`,
  `test_every_service_path_to_q01_refuses_a_review_of_other_content` (owner/API, evaluation operator, submit_spec).
- Limitation: the provider checks the binding and the set membership; it does not recompute the deterministic review
  (a set review depends on the other drafts and the report at review time).

### C4 protected-source isolation required (SR-15, FR-VR-04)
- Root cause: TaskContext scanned only when a protected_of port was supplied. No composition supplied one, so in
  the real plane nothing was scanned. Request text counted as "public", so protected text in it was not flagged.
- Change: `asmh/context/task_context.py:207` no port -> PolicyDenied for every worker kind (all but
  VERIFICATION_JOB). `:114` plane_protected_of reads D's real tier-2 store (criterion and black-box subsets of every
  criterion of the project's requirements, as the verification controller, purpose CONTEXT_LEAK_SCAN, logged) plus
  composition extras. `:215` public = APPROVED requirement items only. `asmh/adapters/trial.py:152` PiTrial composes
  it from cp.protected_store_of by default.
- Tests: tests/dev/test_task_context.py `test_no_worker_context_is_built_without_the_protected_source_port`,
  `test_the_planes_protected_store_bodies_are_what_every_worker_context_is_checked_against` (real
  ProtectedTestStore, access log, all 6 worker kinds refused for a planted body line in the request).
- Limitation: QA reference criteria and hidden grader material enter only through `extra_of` (the composition
  that holds them must pass it). The scan is textual (whole text, or lines of 24+ characters).

### C1 runtime conformance in the real composition (FR-RT-02/03/13, C11.4)
- Change: `asmh/adapters/trial.py:90` PiTrial.qualify(policy_hook=, cancel_probe=) runs the suite into the trial's
  durable ledger, the one the plane's RuntimeCatalogue negotiates with. `asmh/adapters/conformance.py:383`
  run_suite(cancel_probe=). `:82` ProbeLedger.latest: at equal times, the newest record wins (a construction-time
  FAILED record no longer shadows a later PASS).
- Test: tests/dev/test_pi_composed_qualification.py, one real composed run (A's plane, B's SandboxManager and real
  decider on the signed base bundle, C's launcher, manager and Pi adapter). `sudo touch` is asked as shell and
  DENIED by B's floor, the model is told, and nothing ran. The run is then cancelled by R09 -> runtime.cancel ->
  adapter -> R11: CANCELLED, no container. All 6 declared capabilities PASS, and effective == declared.
- Status: S1.6.3 is back to IN_PROGRESS. The FR-RT-13 subagent inheritance probe is still unimplemented because no
  runtime has subagents. The model is the scripted double (TEST_DOUBLE).

## cp14p: checkpoint 14 re-review corrections (main e408590)

### C4 complete protected-input inventory, fail closed on incomplete composition (SR-15, FR-VR-04)
- Root cause: QA reference criteria and grader material were an optional `extra_of`. A project without a protected
  store was read as "nothing protected". So an incomplete source composition scanned less and still built the
  context.
- Change: `asmh/context/task_context.py:116` PROTECTED_INPUTS = protected_tests, qa_reference_criteria and
  grader_material. `:119` ProtectedSources: each source is a required argument (`plane_protected_of(...,
  qa_reference_of=, grader_material_of=)`), and a composition that holds none passes a source answering []. These
  each refuse every worker context: a source not composed, no protected store for the project, or a source answering
  None. `:260` the scan reads the inventory once and records `last_scan` (count and digest per source).
  `asmh/adapters/trial.py` PiTrial.bind takes qa_reference_of / grader_material_of. Without them, contexts are
  refused.
- Tests: tests/dev/test_task_context.py `test_an_incomplete_protected_input_inventory_refuses_every_worker_context`
  (5 incomplete compositions x 6 worker kinds refused; QA reference and grader text planted in the request are
  refused; inventory recorded) and the C4 tests from cp14o (a project without its store is now refused).
- Limitation: the composition supplies the QA reference and grader sources (EXIT/A know the held-out material); C
  cannot discover them. The scan is textual.

### C1 complete applicable runtime conformance (FR-RT-02/03/13, S1.6.7, C11.4)
- Root cause: composed qualification was available but optional. A plane could start runs on a runtime never
  qualified in its composition. Tool behaviour and the no-subagent check were not part of it.
- Change: `asmh/adapters/trial.py:96` qualify(policy_hook, cancel_probe, offered_tools) covers every declared
  capability (sandbox probes, the composed DENY hook, composed R09 cancel), tool behaviour (python, shell) and
  FR-RT-13 (declares no subagents, and the tools the composed run offered its model are only the declared and
  proposal tools). It writes runtime-qualification.json. `:134` qualification_problem: no report, incomplete,
  another adapter or version, or older than 7 days. `:223` every R01 of the trial (launcher.launch, launch_all) is
  refused until the report is complete; `require_qualification` defaults to True.
  `asmh/adapters/runflow.py:266` recovery leaves such a run REQUESTED.
- Tests: tests/dev/test_pi_composed_qualification.py: the full qualification (before it, launch and launch_all are
  refused and the run stays REQUESTED; after it, 6 capabilities + 2 tool behaviours pass and the report is complete)
  and `test_an_incomplete_composed_qualification_starts_no_run`. Dev fixtures that do not test conformance pass
  require_qualification=False, with a comment.
- Status: S1.6.3 is IMPLEMENTED (CANDIDATE_READY after the commit and CI are recorded). Subagent inheritance applies
  only to a runtime declaring subagents (none does). The probes use the scripted model.

### P08 every tool path (FR-POL-01/07)
- Inventory of the runtime's paths:
  - the harness tools (one K6 request per registered action; MODIFY only as decided, cp14i);
  - propose (a K1 proposal decided by the pipeline as proposal.commit);
  - proposal_schema (answers from the run's own config, no effect);
  - model calls (B's routed gateway only).
  Pi runs with --no-builtin-tools.
- New test: tests/dev/test_run_mediation.py:242 `test_a_tool_the_run_was_not_offered_never_runs_and_is_never_asked`.
  The model calls Pi built-in names (bash, read, ls, grep, find), B's registered names (write_file, edit_file,
  run_tests) and a subagent tool (task). None is asked of the plane and none runs (committed workspace and run result
  show only the offered writes), and the model is told. `asmh/adapters/scripted_agent.py` gains a ("tool", name,
  input) action.
- Limitation: C's dev harness decides proposals with a stand-in. The production pipeline is
  `proposal_pipeline(decide=engine.decide)` (B).

## cp14q: checkpoint 15 corrections (C side of CP15-01, runtime qualification boundary, protected inventory)
Base: main 753c38b (PR 50). Frozen ref phase1/ws-c-cp14q. The exact-candidate CI is recorded below once it has run.

### CP15-01 agent runs of an evaluation trial in a microVM (C side; with B)
- Root cause: the adapter always started its sandbox with the container CLI (compat), and PiTrial always composed
  ContainerSandboxBackend. Nothing let an evaluation trial require microVM isolation, or refuse a container.
- Change:
  - `asmh/adapters/container/adapter.py:44`: the sandbox launcher is a seam, `runtime=`, with the interface agreed
    with B (name_for, start_detached, exists, running, stop, remove, run_once, KIND). The default is compat
    (KIND "container"); B's asmh.security.agent_vm.MicrovmRuntime has KIND "microvm". Any other kind is refused.
  - The kind is part of the adapter digest (`:66`, and Pi `asmh/adapters/pi/adapter.py:133`), so a container
    qualification never qualifies a microVM, and the reverse. sandbox_types is declared from the kind.
  - `asmh/adapters/container/sandbox.py:88`: the start refuses a C19 plan made for the other backend kind.
    `:41`: ContainerSandboxBackend refuses a microVM adapter. `:71`: its description carries isolation_class
    CONTAINER_NOT_MICROVM, which B's manager records.
  - `asmh/adapters/trial.py:99`: PiTrial(runtime=, sandbox_backend=, evaluation=). With evaluation=True, these are
    refused (PolicyDenied): a container runtime, a missing backend, ContainerSandboxBackend (also checked again in
    bind, `:248`), require_qualification=False, and a caller-supplied protected_of.
- Tests: tests/dev/test_runtime_boundary.py
  - `test_the_compat_launcher_is_a_container_and_a_microvm_launcher_declares_a_microvm`
  - `test_a_plan_made_for_the_other_kind_of_backend_never_starts`
  - `test_an_evaluation_trial_refuses_container_isolation`
- Limitation: B's MicrovmRuntime and MicrovmSandboxBackend are not on a pushed ref yet. Wiring them into PiTrial is
  a constructor argument, and the end-to-end microVM agent run needs the KVM runner (A dispatches). Until then, no
  evaluation trial can be composed at all: it is refused, not degraded.

### Current runtime qualification at the production execution boundary (C1, FR-RT-02)
- Root cause: qualification was enforced only by PiTrial's wrapper around launcher.launch and launch_all. T03, a
  RunLauncher used directly, recovery, or a runtime.start fired after R01 did not check it.
- Change:
  - `asmh/adapters/runflow.py:111`: RuntimeCatalogue(qualification_of=). `select` (`:134`) never offers a runtime
    with a problem, so T03 (runtime_negotiable) does not lease the task and R01 cannot select it.
  - `:254`: R01 re-checks a runtime the run chose earlier, and raises PolicyDenied.
  - `asmh/adapters/manager.py:90`: the adapter manager's runtime.start and runtime.resume (the only effects that
    make a runtime run) refuse an unqualified runtime. They record runtime.error (class POLICY, so R13 sets FAILED)
    and never call the adapter, whoever fired R01 or R07.
  - PiTrial sets both ports (`asmh/adapters/trial.py:191`, `:275`).
- Tests: tests/dev/test_runtime_boundary.py on the composed plane, in memory and SQLite:
  - `test_an_unqualified_runtime_is_never_selected_so_t03_holds_the_task`: the task stays READY with no run, and is
    leased once qualified.
  - `test_r01_refuses_a_runtime_chosen_earlier_that_is_no_longer_qualified`: recovery leaves the run REQUESTED, with
    0 launches.
  - `test_the_adapter_manager_never_starts_an_unqualified_runtime_whoever_fired_r01`: 0 launches, run FAILED, and
    the reason is in the event log.
- For A: cp.runtime_path builds the AdapterManager. Pass `qualification_of` there (or keep PiTrial setting it), so
  that a composition without PiTrial also holds the boundary.

### Protected-input inventory bound to the project's actual material and to durable run evidence (C4)
- Root cause: protected tests were read only for criteria named by current requirements. QA reference and grader
  material were whatever lists the caller passed, and the scan left no durable record per run.
- Change in `asmh/context/task_context.py`:
  - `:190`: every protected test of D's store is read. Where the store has D's stale-inclusive
    `inventory(CONTROLLER, purpose)` read (ws-d-cp23b) that is used, else the controller manifest. Each body is
    read with read_body and must match its file_digest.
  - `:217`: declare_protected_inputs(engine, project, qa_reference=, grader_material=) writes
    record:protected_inputs, the project's durable declaration (count and digest per source, never the material).
  - `:183`: the material a scan reads must equal that declaration, and an evaluation trial (require_declaration)
    refuses a project without one.
  - `:315` with `asmh/adapters/trial.py:72`: each run's scan is kept as record:context_scan <run>, holding the
    per-source digests, the store's suite digest, the manifest test count and the declaration version. If that
    record fails, the context is refused.
- Tests: tests/dev/test_task_context.py
  `test_the_inventory_is_bound_to_the_projects_actual_protected_material_and_recorded_per_run`. It covers:
  - a test under a criterion no requirement names is still scanned (read_body logged);
  - no declaration in an evaluation trial is refused;
  - the declared material builds and is recorded once;
  - three kinds of swapped material are refused;
  - a recorded declaration binds even when not required;
  - a failing evidence write refuses the context.
  It passes against both the current store and D's ws-d-cp23b store.
- Limitation: the QA reference and grader material are held outside the repository (held-out). The evaluation
  composition (A/EXIT) must call declare_protected_inputs from the slice's material. C never sees that material.

### Checks
- Locally passing: tests/dev/test_runtime_boundary.py, test_runflow.py and test_container_sandbox.py (102);
  test_task_context.py (21); the Pi, sandbox and K1 suites (175, real Docker: test_pi_*, test_scripted_agent,
  test_cr0014_workdir, test_run_mediation, test_k1_conformance, test_sandbox_*, test_role_sandbox).
- lint-imports: kept. check_phase_plan: PASS.

### cp14r: CP15-01 with B's real microVM classes (merges phase1/ws-b-policy a658bbd)
- `asmh/adapters/container/adapter.py`: `adapter.runtime` names the launcher, because B's MicrovmSandboxBackend checks
  `adapter.runtime.KIND`. A launcher without engine_version (MicrovmRuntime, which pins Firecracker and the kernel
  itself) no longer asks Docker for a version.
- Test: tests/dev/test_runtime_boundary.py `test_an_evaluation_trial_composes_with_bs_real_microvm_runtime_and_backend`.
  - PiTrial(runtime=MicrovmRuntime, sandbox_backend=MicrovmSandboxBackend, evaluation=True) composes.
  - B's backend description (kind microvm, isolation_class MICROVM) passes the adapter's own plan-kind check, and a
    container adapter refuses it.
  - B's backend refuses a container adapter.
- Locally passing: test_runtime_boundary, test_container_sandbox, test_pi_trial and test_k1_conformance (45); the Pi,
  sandbox, context and runflow suites (255). lint-imports kept, plan check PASS.
- Limitation: the Firecracker boot of the Pi image is B's KVM exercise (tools/agent_vm_exercise.py). A real
  evaluation agent run in a microVM on the candidate still needs A's KVM dispatch.
- Exact-candidate CI: cp14q 199e11f, run https://github.com/pmgarg/asmh/actions/runs/49215506938, success (every job
  green). S1.6.3 is recorded CANDIDATE_READY at 199e11f; not ACCEPTED.
- B's KVM evidence for the agent microVM (B's thread): runs 49224290913 (c2654c6) and 49220467116 (e249e4d). The Pi
  image boots under MicrovmRuntime with C's flags, all 15 guest cells pass, and record:run_isolation reaches EXITED
  with isolation_problems empty. B's ref is phase1/ws-b-cp30 = 642a716.

### cp14t: a RESTART run after a failed first start never started (A's KVM trial 49230355924)
- Root cause: RequestBuilder sent `mode: RESTART` without the K1 `checkpoint` that start-request.schema.json requires
  for RESTART. A run restarted after a failure at start has checkpoint_seq 0 (nothing was checkpointed), so no
  checkpoint exists. runtime.start failed validation and was retried indefinitely.
- Change in `asmh/adapters/runflow.py`:
  - A RESTART with checkpoint_seq 0 is sent as a START from the task's starting point. The run keeps `restart_of`.
  - A RESTART from seq > 0 carries {seq, workspace_commit, context_bundle_digest} from the restarted run's RUN
    checkpoint record (record:checkpoint). It starts on the bundle that checkpoint recorded, found with
    RequestBuilder(checkpoint_context=) = BundleStore.find in PiTrial.
  - A missing checkpoint record or bundle refuses (Conflict, fail closed).
- Tests in tests/dev/test_runtime_boundary.py:
  - `test_a_restart_after_a_failed_first_start_starts_with_a_k1_valid_request`, memory and SQLite. It reproduces the
    KVM case (first start refused, T03 restart, schema-valid START, then RUNNING), and fails on the previous code
    with "'checkpoint' is a required property".
  - `test_a_restart_from_a_recorded_checkpoint_names_it_and_its_bundle_or_refuses`.
- Checks: 206 tests across the runflow, K1, Pi trial, context and boundary suites pass. lint-imports kept, plan check PASS.

### cp14u: short microVM runs root in the composed test
- B's cp31 MicrovmRuntime refuses a runs root whose worst-case vsock socket path exceeds 107 bytes. The test
  `test_an_evaluation_trial_composes_with_bs_real_microvm_runtime_and_backend` now uses tempfile.mkdtemp(prefix=
  "asmh-vms-") (removed at the end). test_runtime_boundary.py passes 14/14, both on this branch and with B's cp31
  agent_vm.py.
