# Phase 1 workstream C, batch 32: one stage-obligation table for every agent task kind (CP18-01, C items)

On batch 31 (`ff9fa39`, frozen `phase1/ws-c-cp15g`) merged with main `869f81d` (checkpoint 18, PR 55). Checkpoint 18
review finding CP18-01 (P0, agent correction lifecycle): the completion gate and the instructions were written per
finding (DISCOVERY, then ELICITATION, ...) and DESIGN had no completion obligation. This batch fixes the class: C items
1.1-1.4 and 1.7 of `impl/phase1-review/checkpoint-18-corrections-plan.md`. A owns 1.5/1.6 (rework tasks, MAX_REWORK,
escalation) and the CR text. CR-0016 (original, amendment 1, revision 2) is APPROVED by the owner (01:37 UTC Dec 15)
and implemented as normative. No story changes state.

## 1.1 The table (`asmh/adapters/stages.py`, exported by `asmh.adapters.api`)

`STAGE_OBLIGATIONS` has one `StageObligation` row per agent task kind (K2 task kinds; VERIFICATION_JOB per K5
assurance type, `stage_key(task)` = `VERIFICATION_JOB/<assurance_type>`). Columns: deliverables (proposal kinds),
exact completion condition, deterministic submission checks, feedback point, rework trigger, escalation, independent
decision. `table_rows()` prints it.

| Kind | Deliverable | Completion | Checks at submit |
|---|---|---|---|
| DISCOVERY | discovery_report.submit | ACCEPTED in this run | k5_body, derived_fields, discovery_intake |
| ELICITATION | elicitation_report.submit | ACCEPTED in this run AND the DRAFT set has no draft-level spec-review finding | k5_body, derived_fields, draft_review, report_review, constraint_entity |
| RESEARCH | research_plan.update | ACCEPTED in this run | k5_body, derived_fields, research_plan (LLD C09.2 plan_check) |
| DESIGN | design_compilation.submit | ACCEPTED in this run | k5_body, derived_fields, design_coverage (derive_coverage) |
| PLANNING | task_graph.update | ACCEPTED in this run | k5_body, planner_admission |
| IMPLEMENTATION, REPAIR | merge.request | ACCEPTED in this run | k5_body, merge_request |
| VERIFICATION_JOB/TEST_AUTHORING | protected_test.submit | ACCEPTED in this run | k5_body, protected_test |
| VERIFICATION_JOB/SEMANTIC_JUDGE, REQUIREMENT_REVIEW | rubric_score.submit | ACCEPTED in this run | k5_body, rubric_score |
| VERIFICATION_JOB/CLAIM_CHECK | claim_verdict.submit | ACCEPTED in this run | k5_body, claim_verdict |
| VERIFICATION_JOB/TRACE_DISCOVERY | trace_link.discover | ACCEPTED in this run | k5_body, trace_link |
| OPERATIONS | none | refused (enabled from phase 6, R31) | - |

* `completion_problem(view, task, run_id)` is the gate (`mw.completion_gate` in `run_result_valid`, R12/T06). A kind
  with no row, or a disabled row, is REFUSED (never passed). A deliverable counts only if ACCEPTED in this run.
  `COMPLETION_DELIVERABLES` in runflow is now derived from the table (no second list).
* Builder and verification kinds keep their existing obligations (CR-0016 rev 2): the gate now enforces them, so a
  builder run completes only after an ACCEPTED merge.request and a test author only after an ACCEPTED
  protected_test.submit.
* RESEARCH (agreed with A): in phase 1 the gate is `research_plan.update`. `research_report.submit` is the C09 pipeline,
  composed from phase 2; the row's notes say so.
* The rework/escalation columns state A's mechanism (MAX_REWORK = 2 then ESCALATED; N = 2 refused completions ->
  OUTPUT_INVALID). Kinds with no independent reopening decision (PLANNING, builders, jobs) say so explicitly.

## 1.2 Instructions from the table

`TaskContext` appends `instruction_lines(task)` to the objective: the completion condition, the checks applied at
submit (agent-facing text per check, `CHECK_TEXT`) and the independent decision that follows. The per-kind DELIVERABLES
text now states the research plan rules (DAG; same-depth nodes independent; depth <= 3; exactly one SYNTHESIS node,
last; every node addresses a declared unknown or rubric id) and the design coverage rules plus the derived status
values the agent may set (`x-asmh-derived` `agent_may_set`).

## 1.3 In-run deterministic findings for every deliverable

`EngineRunSink._proposal` runs `submission_findings(view, task, kind, body)` before `pipeline.accept` for agent
runs. Findings give a REJECTED ack listing them (at most 20); nothing is committed; the model sees them as the tool
result. Human/API submissions are unchanged. Checks:

* `derived_fields`: fields annotated `x-asmh-derived` may only carry the values the schema allows the agent.
* `research_plan`: project match, duplicate/unknown ids, cycles, rules 1-4 above, duplicate rubric ids, addresses
  only declared unknowns or rubric ids.
* `design_coverage`: `asmh.sched.api.derive_coverage` over the approved criteria with alternatives treated as
  approved (P07 stays strict at the gate); every gap is a finding.
* `draft_review` / `report_review`: the spec-review findings a draft or a report adds to the DRAFT set.
* `constraint_entity`: checker names from the K5 constraint entity enum.

## 1.4 DESIGN gate, RESEARCH operation, and ELICITATION rework

* DESIGN completes only with an ACCEPTED design_compilation.submit of the run (was: no obligation).
* DRAFT revision (A's question): `requirement.draft` with the title of an agent-made, non-derived DRAFT of the project
  REVISES that draft in place (`asmh.req.api.revisable_draft`, `RequirementsService.revise_draft`): same id, every
  draft check applied, the set re-reviewed, history kept as data events; dropping optional fields is refused. A
  PROPOSED or APPROVED requirement is never revised this way (the same title then drafts a new requirement). The
  ELICITATION instruction says exactly this.
* SPEC_REVIEW_FAILED rework context: an ELICITATION task whose reason is `{type SPEC_REVIEW_FAILED, record
  <project>, digest, findings}` gets a pinned DEFECT_REPORT `rework/spec-review/<digest tail>` with the verdicts, the
  findings, the drafts named in them and how to revise, only if `asmh.sched.api.spec_review_failure(view, pid)`
  recomputed from committed state gives the same digest. Without that export the item is not shown (fail closed).

## Equivalent-defect search (found while composing the builder deliverable)

The run trajectory (`runflow.trajectory_event`, audited by D's MonitorEnforcer) still used the harness tool names,
but since batch cp14f Pi's K6 requests name B's registered tools. So `read_file` was recorded as an opaque COMMAND
(not FILE_READ), and a `shell {argv: [bash, -c, cmd]}` request was recorded with an EMPTY command: the monitor could
not see what a shell ran. Now registered and harness names are both mapped and the command text comes from argv
(test_runflow `test_the_trajectory_records_pi_s_registered_tool_requests_as_what_they_do`; the composed Pi test
asserts FILE_READ / FILE_WRITE / the git command).

## 1.7 Tests

* `tests/dev/test_stage_obligations.py` (48): every K2 kind and assurance type has a row; for every row the gate
  refuses no deliverable, a rejected one, one from another run and other kinds; unknown/disabled kinds refused;
  deliverables are offered contract kinds; every check exists; instructions are generated from the row; RESEARCH
  completes on the plan only; ELICITATION needs a clean draft set; plan-check cases; derived fields; checkers.
* `test_cr0014_workdir.py::test_a_research_run_completes_in_its_read_only_context_store`: on the real Pi runtime
  path, a research plan without SYNTHESIS gets a REJECTED ack with the finding, nothing is committed, and the
  corrected plan completes the run.
* `test_req_proposals.py`: revise path (same id, re-reviewed; PROPOSED never revised).
* `test_task_context.py`: SPEC_REVIEW_FAILED context verified against the recomputed failure (copy of A's
  cp18d function); wrong digest, project or type, or no export: not shown.
* Builder fixtures now deliver: test_runflow composes a merge.request-only stand-in pipeline and delivers before
  COMPLETED; the scripted builder and the composed Pi builder (scripted model `fill_sha`) commit and propose
  merge.request; test committers return K5 ids (`mr-...`/`pt-...` were silently REJECTED before).
* `tests/dev/stage_fixtures.py`: a research plan that passes plan_check (valid-min examples do not).

## Asks for A

1. Export `spec_review_failure` in `asmh.sched.api` (C reads it with getattr; until then no SPEC_REVIEW_FAILED context).
2. In A-owned helpers (`test_integration_flow._research_plan` and any research plan sent through proposals) use
   `tests.dev.stage_fixtures.research_plan_body`; valid-min plans have no SYNTHESIS node and are now refused.
3. Builder / test-author scripts in A's trials must deliver merge.request / protected_test.submit (ACCEPTED, with K5
   ids) or the run is refused at completion. `tests/dev/test_composed_crash_drill.py::drive` (A's) needs
   `deliver(p, run, impl)` from test_runflow before its result post.

## Full suite on this branch (with A's test_integration_flow research-plan helper patched locally, not committed)

9,274 passed, 10 failed for environment reasons (browser adapter image build: pip SSL inside docker build in this
container; product_browser/product_validation) and test_composed_crash_drill (A's, ask 3). run_mediation fixed after
the run (4 passed).

## Follow-up (cp16d): SPEC_DENIED rework context

A's cp18f opens a bounded ELICITATION rework task when SPEC approvals are DENIED (Q03 back to DRAFT), reason
`{type SPEC_DENIED, record <project>, digest, version, findings {<requirement id>: {approval, checks}}}`. TaskContext
verifies it by recomputing `asmh.sched.api.spec_denial(view, pid)` (same digest; no export -> not shown) and pins
`rework/spec-denied/<digest tail>`: each denied requirement with its title, approval and the recorded failed checks
(or "no reasons" for a human denial), the same-title `requirement.draft` revision, and a new
`elicitation_report.submit`. Test: test_task_context
`test_a_spec_denial_rework_context_is_verified_by_recomputation_and_names_each_denied_requirement`; also checked
once locally against A's real `spec_denial` on ws-a-cp18f (deny, Q03, recompute, rendered).

## Follow-up (cp16f): S1.8.2 and S1.14.4 on the production path, C05.2 profile store

* S1.8.2: PiAdapter(context_config=) selects the run's strategy with asmh.context.api.select_strategy (default
  `{"context.strategy": "compact"}` = Pi's behaviour before), refuses a strategy Pi cannot apply (`reset`) at start,
  writes Pi's global settings (compaction on/off) and records `record:run_context_strategy` before the run starts
  (PiTrial wires `on_context_strategy`). Found while doing it: Pi 0.73 merges `<cwd>/.pi/settings.json` over the
  harness settings, so a repository or a run could reconfigure the runtime (compaction, retry, package resolution).
  The runtime now refuses to start Pi while the workspace has a `.pi` (FAILED, class POLICY).
* S1.14.4: `asmh.api.api.RunUsageRecorder(engine, profiles)` gets the gateway's records of every call it forwarded
  (PiAdapter `on_model_calls`; PiTrial.bind(usage=)) and writes one K5 `record:usage_record` per answered call with
  reported usage, priced from the profile. `reconcile_run(view, run)` compares with the ledger's settled model spend
  (record:budget_reservation, purpose model). Unpriceable calls are listed in `gaps`, never recorded at zero.
* C05.2: `asmh.router.api.ModelProfiles({ref: K5 profile})` (validated, digest-pinned, one profile per model;
  `store(ref)` = AdapterManager `profiles=`; `for_model(model_id)` for pricing). `gateway_pricing(price)` turns B's
  gateway Price into K5 pricing so the two costs agree.
* Tests: tests/dev/test_context_strategy_runs.py (5), tests/dev/test_usage_runs.py (3); 399 related tests pass.

## Follow-up (cp16g): TEST_AUTHORING rework context, profile store on the runtime path, cache-read factor

* CR-0016 rev 2 on D's protected-test path (D ws-d-cp27 5b9ff14): `REWORK_RECORDS["VERIFICATION_JOB/TEST_AUTHORING"]`
  (approval kind TEST_REVIEW). The reason `{type REVIEW_DENIED, id, record <test handle>, digest <body digest>,
  requirement, findings}` is shown only when the approval is a DENIED TEST_REVIEW of the project, subject
  `protected_test/<handle>`, binding that digest (artifact_digests) and requirement (requirement_versions), AND D's
  `record:test_rework` named by `test_order.rework.record` agrees (handle, approval, digest, task, attempt). The pinned
  item names the denial, obligation, requirement and the record's findings; never the test body. The protected-leak
  scan now also runs on a verification job's rework items (a finding quoting protected material refuses the context;
  no protected-source port refuses it too). Test: test_task_context
  `test_a_test_review_rework_context_shows_the_verified_denial_and_never_the_test`. Checked once against D's real
  flow (ws-d-cp27 merged locally: submit, deny, bind_reviews -> real rework task -> context): composed test kept at
  /mnt/project-files/sdlc-harness/impl/phase1-ws-c/cp16g-composed-test_test_review_rework_context.py for A.
* S1.6.8: `PiTrial.bind(profiles=ModelProfiles)` passes the store to A's `runtime_path(profiles=)` (ws-a-cp18h) and,
  without a usage port, records usage with `RunUsageRecorder(cp.engine, profiles)`. A plane whose runtime_path has
  no `profiles` refuses the composition (never drops the store). A's finding: with a store composed, an unknown
  profile ref now fails LONG_CONTEXT for any context minimum (`negotiate(profile_store=True)`), so a run is
  rejected unless its pinned profile has the window. Limitation: with NO store composed the minimum is still checked
  only against the adapter's declared window (failing closed there rejected 103 existing runs in planes that have no
  store yet); A's planes should always compose one. Tests: test_k1_conformance
  `test_a_composed_profile_store_refuses_an_unknown_profile_for_any_context_minimum`, test_usage_runs
  `test_the_trial_composes_the_profile_store_into_negotiation_and_prices_usage_from_it` (positive branch checked
  locally on ws-a-cp18h: real run COMPLETED, usage reconciles; with the K5 example's context_window 1 the same run was
  REJECTED at negotiation).
* `gateway_pricing` reads B's `Price.cache_read_factor` (0.1 when absent). tools/pi_smoke.py prices Sonnet/Opus 5.5
  (2/10, 4/20 as A's harness) with cache-read factor 0.05, refusing them on a gateway Price without that field.

## Follow-up (cp16h): identifier fields (real-model run 9) and bundle-only checkpoints (C-SW-03)

* Run 9: the DESIGN run's five `adr.draft` proposals put free text in `options[].evidence_claims`. Root cause: the
  adr.draft BODY schema (what `proposal_schema` shows the run) has no pattern there, the committed ArchitectureDecision
  has `^CLM-[0-9]+$`, so the rule was never stated and the commit-time K5 refusal named no allowed id. Class fix,
  `asmh/adapters/id_refs.py`:
  - `id_paths(kind)`: every patterned string field of the body schema, made as strict as the committed schema
    (`COMMITTED_SCHEMAS`). Equivalent-defect search over all 28 proposal kinds (test re-derives it from the schemas):
    adr.draft evidence_claims is the only body field looser than its committed record.
  - `id_findings` = new stage check `id_refs` on EVERY enabled row (before the pipeline): claims (project claim ledgers)
    and acceptance criteria (project requirements) must exist; requirement refs (`requirement_ref/id`,
    `requirement/id`, `parent/id`) must be project requirements; `project_id`/`run_id`/`task_id` must be this
    project/run/task; definition ids (RN-, IF-, TO-, ST-, ASM-) and other patterns are checked by form. Each refusal
    names the allowed ids, or says there are none and the field must be omitted or left empty.
  - `id_reference_text` = pinned context item `id-references` for each run: every id field of its offered kinds, the
    ids it may cite now (or "none: omit the field"), and the run's own project/run/task ids.
  - Found by the check: `produced_by` (run/task) was never checked by any committer, so a proposal could record any
    provenance; and greenfield.design_compilation used the K5 example's placeholder node requirement id (dangling,
    not caught by coverage). Test fixtures now take produced_by from the context like a model (`as_this_run`).
  - Tests: tests/dev/test_id_refs.py (9), test_task_context (DESIGN context item).
* C-SW-03 decision: a bundle-only RUN checkpoint is legitimate ONLY for a run whose K1 workspace is read-only (store
  profiles, read-only planner runs): it changes no tree, its durable output is its committed proposals and the run
  outputs bound into them by digest. `run_checkpointer(workspace_mode_of=)` writes `write(..., workspace=None,
  bundle_only=True)` for such runs; a RESTART from it is a plain START on a freshly built context (cp14t seq-0
  semantics, so a consultation answer or accepted proposal reaches it). A writable run without a tree, an unknown
  mode, or a writer without `bundle_only` stays fail closed. Needs A: `Checkpoints.write(bundle_only=True)` for RUN
  scope records `workspace_commit: None, bundle_only: True` (no snapshot). PiTrial.bind sets `cp.run_checkpoint`.

## Follow-up (cp16i): run 10 ELICITATION FAILED after its work was accepted

* Evidence (run 49459259955 report): the ELICITATION run's result was FAILED with no error, after its drafts and two
  elicitation_report.submit were ACCEPTED, and the SPEC grants then came from those drafts.
* Root cause: the evaluation operator submits the SPEC (Q01, DRAFT -> PROPOSED) as soon as the elicitation report is
  ACCEPTED, while the run is still running. The completion gate's `draft_set_clean` read only DRAFT requirements, so
  it found "no DRAFT requirement" and refused completion. The model resent the report (the second accepted report),
  was refused again, and after N=2 refusals the run FAILED (OUTPUT_INVALID, FAILED_RETRYABLE). Reproduced on
  committed state: test_req_proposals `test_an_elicitation_run_whose_spec_was_submitted_mid_run_may_complete` fails
  without the fix with exactly that refusal.
* Fix: requirements that left DRAFT through Q01 (PROPOSED/APPROVED) passed the review Q01 requires, so the gate
  judges the set as it is now: DRAFTs left are checked against the submitted ones; none left but submitted = clean.
* Equivalent defects (same class: the reviews read only DRAFT while the set can move mid-run): the in-run
  requirement.draft review (stage check and committer) and the report review ignored submitted requirements, so a
  new draft duplicating or conflicting with a PROPOSED requirement was accepted. Both now review against
  `asmh.req.api.review_sets` (drafts + submitted, entity ids as finding names) via `added_findings`. A same-title
  draft after PROPOSED is now refused as a duplicate (it is changed by clarification or a new version), not
  recorded as a second requirement. The committer checks who may draft before reviewing.

## Follow-up (cp16j): run 11, test authors could not hand back their test files

Finding (A, run 11): all 12 TEST_AUTHORING jobs failed; 22 `protected_test.submit` were REJECTED by D's committer
("the run's output has no test body with the submitted content digest"). The agents wrote `/tmp/t/test_x.py` and typed
a sha256 they computed themselves.

Root cause (C): the test author's context never said how a run hands a file back (CR-0014 run outputs: `write_file`
at `outputs/<name>`, then `{{output:<name>}}` in the field), and the job's context did not contain the obligation or
the interface it was ordered to test at all (the AUTH-4 allow-list admits TEST_OBLIGATION and INTERFACE_CONTRACT, but
C never built those inputs from D's `test_order`). Nothing refused a typed digest before the committer did, so the
agent learnt of it only in the REJECTED ack.

Correction:
- `asmh/context/task_context.py`: for a TEST_AUTHORING job with `test_order`, the obligation (`test-obligation/<id>`)
  and every interface it names (`interface/<id>`) come from the ordered `record:design_compilation`, only when the
  project matches and `design_record_digest` equals the order's `design_digest`; they enter the allow-listed assurance
  inputs with their digests. A pinned item `test-authoring` states the delivery rule and this job's exact values
  (obligation id, criteria, requirement {id, version}, interfaces, mode, contract rules, `authoring.job_task_id`,
  `authoring.inputs_digest` = digest of the allowed inputs, `saw_candidate: false`, status PROPOSED).
- `asmh/adapters/proposal_tool.py`: `OUTPUT_FIELDS` (kind -> fields that must be a run output digest),
  `output_howto`, `output_field_problems`; the Pi runtime refuses (NOT_SENT, with the how-to) a value in such a field
  that is not the digest of a file this run uploaded, before anything is sent.
- `asmh/adapters/id_refs.py`: `test.obligation_id` must be the job's ordered obligation; `authoring.job_task_id` must
  be the job's own task.

Equivalent-defect search: every committer that reads run outputs. Only D's `protected_test_submit`
(`test_body_of` -> adapter `output_of`) does; rubric, spike and artifact digests in other kinds refer to stored
evidence, not run uploads, so `OUTPUT_FIELDS` has one row and a test pins it.

Tests: test_task_context (obligation/interface/how-to with exact values; a changed design digest gives no
obligation item), test_proposal_tool, test_id_refs, test_cr0014_workdir (real Pi image: a typed digest is refused in
run with the how-to, then the placeholder step is ACCEPTED). 352 related tests pass. Limitation: the model can still
write a wrong test; that is TEST_REVIEW's job.

## Follow-up (cp16k): run 12, DESIGN drafted ADRs no later step could accept

Finding (A, run 49504066819): 9/9 TEST_AUTHORING jobs succeeded on cp16j; the flow then stalled at P07 on two
PROPOSED ADRs that cite no research claim (phase 1 has no claim-ledger producer). A's committer now refuses them in
run (ws-a-cp18m 9bcda3e, design_stage.adr_submission_problems).

Root cause in C's lane: the instruction never stated SR-04, and C's own id hint (cp16h, `id-references`) told the
agent, for `adr.draft options[].evidence_claims[]` with no claims in the project, to "omit the field or leave the list
empty", which reads as permission to draft an ADR with no claim. Same class as cp15e: state every rule the run is
judged by before it submits.

Correction: `asmh.context.api.ADR_RULE` (two or more distinct options, choice among them, evidence_refs to stored
artifact versions, options cite `CLM-<n>` claims from this project's ledgers; no claim -> no ADR, record the design in
the design compilation) is appended to every kind text that offers `adr.draft` (DESIGN and RESEARCH; a test pins the
set). The claim id class's empty-set hint now says an ADR needs a claim, so with none do not submit one.

Equivalent search: kinds offered to an agent whose committer accepts but whose downstream acceptance needs a producer
phase 1 lacks. Offered kinds are already contract ∩ composed committers (cp15d); among them only adr.draft depends on
a missing producer (claim ledger). research_report.submit / claim_verdict.submit are not offered in phase 1.

## Follow-up (cp16l): run 14, a planned task asked for a policy no composed runtime serves

Finding (A, run 49532711231, first run past PLANNING): the first admitted IMPLEMENTATION task stayed READY and was
never leased. Leading hypothesis (A): T03 runtime_negotiable could not match its required_policies.

Root cause in C's lane: the planner's `project-parameters` item offered a static policy list (including
`telemetry`), while T03 (`RuntimeCatalogue.select`) leases only on one qualified runtime whose PROBE-FILTERED
capabilities cover all of a task's required_policies. The composed Pi runtime serves egress_control,
secret_isolation, fs_confinement, subprocess_containment, cancel and tool_policy_hook.

Correction: `RuntimeCatalogue.served_policies()` (runtime -> probe-filtered capabilities, qualified runtimes only:
the exact set `select` matches). `TaskContext(policies_served=)` offers `required_policies_allowed` (their union ∩ the
K5 enum `TASK_POLICIES`), `policies_by_runtime`, and the rule that one runtime must serve every policy of a task
(empty when none needed). With no catalogue composed the planner is told to require none. PiTrial.bind passes its
catalogue. Tests: served sets are selectable, an unprobed capability is not served, an unqualified runtime serves
nothing; TASK_POLICIES equals the K5 enum; the real Pi trial's planner offer is selectable.

Equivalent search over planner fields that T03 or the lease checks: of add_tasks' fields only required_policies
depends on the composed runtimes (model_profile is not plannable); budget/risk_class come from the recorded project
parameters (A's admission check 9 covers budget). No other static allowed list in C's context items.

## Follow-up (cp16m): run 15, the planner budgeted a task with no cost evidence

Finding (A, run 49542550040): the first IMPLEMENTATION task was leased and ran (a first), then was suspended
BUDGET_EXHAUSTED on its own task budget, chosen by the planner, after USD 1.08 of the project's 4.

Root cause in C's lane: the planner's `project-parameters` item gave the project budget and the planning task's
budget, but no evidence of what an agent run costs here (an agentic run resends its context on every call; runs 9/10
showed ~400K+ tokens for one Sonnet DESIGN run).

Correction: `project-parameters` also carries `observed_run_spend_by_task_kind` (from the budget ledger's own
`record:budget_account` run accounts of this project: runs, runs_ended, max and total of spent + reserved per
tokens/cost_usd/wall_seconds), `project_budget_remaining` (project account limit - spent - reserved) and a rule: a
task budget is what one run may spend, size it from the observed spend, keep the sum within the remaining budget.
Read-only over the ledger; nothing estimated or invented.

Equivalent search: the other planner field A's lease reads is required_policies (cp16l). risk_class comes from the
project's recorded risk class. No other planned value has a runtime-observed cost.
Limitation: before any run has an account (first planning of a project), only the project budget is evidence.

## Follow-up (cp16n): run 16, interface contracts that differ from the accepted compilation

Finding (A, run 49555651867): stall at P07 (interface_reviews_resolved). Five `interface_contract.update` came after
the accepted compilation; four differed from the compilation's own interface objects, so each needed a REVIEW nothing
requests. A refuses such contracts in run (ws-a-cp18p 5284425).

C correction (same class as cp15e/cp16k: state the rule before submit): `asmh.context.task_context.INTERFACE_RULE` in
the DESIGN text: send each contract only after `design_compilation.submit` is ACCEPTED, `contract.interface` copied
exactly from the compilation's interface object; change an interface by a revised compilation first.
Equivalent search: DESIGN is the only kind offered `interface_contract.update` (test pins it).

## Follow-up (cp16o): run 18, proposal refusals invisible outside the sandbox

Finding (A, run 49580153320): DESIGN spent 2.66M tokens / USD 2.26 with no design_compilation ack at all (every
attempt, if any, NOT_SENT inside the VM), so the reason could not be seen.

Correction: `asmh/adapters/pi/runtime.py` proposal_tool puts on each `propose` span `asmh.tool.proposal_kind`,
`asmh.tool.proposal_status` (NOT_SENT | REJECTED | ACCEPTED | NOT_DELIVERED | ...) and, unless ACCEPTED,
`asmh.tool.refusal` = kind + the first 600 chars of the already-redacted tool result (canaries redacted as before).
Test: test_pi_adapter proposal test reads the spans through the real Collector.

INTERFACE_RULE review: the K5 interface-contract `interface` schema and the design-compilation `interfaces[]` item
schema are identical, so "copy exactly" is always satisfiable and does not constrain the compilation's shape. Open
hypotheses for the missing compilation (to confirm from run 19 spans): repeated K5 NOT_SENT on the large compilation
body, or `body` sent as a JSON string ("body must be a JSON object").

## Follow-up (cp16p): a body or target sent as a JSON string (A asked: hypothesis b)

Pi validates tool arguments against the TypeBox schema BEFORE the harness tool runs and has no string -> object
coercion, so a `propose` whose `body` the model serialised as a JSON string was refused by Pi itself and left no
harness trace. `asmh_extension.ts` now accepts `body` and `target` as object OR string; `proposal_tool.object_from_string`
parses a string that decodes to an object (anything else stays as sent and is refused as before), for every kind; the
span records `asmh.tool.body_was_string` / `asmh.tool.target_was_string`. The control plane re-validates everything.
Test: test_pi_adapter (string body ACCEPTED with the flag, a non-object string NOT_SENT).
Remaining blind spot: any other Pi-side argument validation failure (any tool) still never reaches the harness spans.

## Follow-up (cp16q): run 19, a retried build task must see its defect reports

Finding (A, run 49591548941): the first IMPLEMENTATION task stalled in VERIFYING; D's ws-d-cp31 6a5b8b8 now routes a
failed verification to a sanitized defect report + T13, so T14 re-leases the task.

Correction: `TaskContext(delivered_reports=)` port ((view, task id) -> delivered K5 defect reports; D's
asmh.verify.api.delivered_reports). For IMPLEMENTATION/REPAIR tasks with delivered reports of this project and task, a
pinned DEFECT_REPORT item `defects/<last report>` lists each report (no, attempt, criterion, requirement version,
failure class, error class, interface, observed behaviour when present), the failing criteria with their own
given/when/then text, and states that the protected tests are not visible. The leak scan covers it (every item of a
build task is scanned). PiTrial.bind wires D's reader when asmh.verify.api has it (absent on C's branch: none shown).
Test: undelivered, another task's and another project's reports are not shown; no reader -> nothing.

## Follow-up (cp16r): runs 17/18/20, every DESIGN call cut at 8192 output tokens

Finding (A, from the cp16o refusal spans): every DESIGN model call returned exactly 8192 output tokens, so the
design_compilation tool-call JSON was truncated and NOT_SENT for missing trailing fields. Pi's models.json used a
fixed maxTokens 8192 / contextWindow 200000; nothing set them from the run's model profile.

Correction (owner via A: no adapter cap, the budget bounds spend):
- `PiAdapter(model_profile_of=)` -> `model_limits`: max_tokens = the pinned profile's max_output_tokens,
  context_window = its context_window. No port, or a profile without both positive integer limits, refuses the start
  (MODEL_PROFILE_UNRESOLVED). No default remains in the runtime (models.json reads cfg["max_tokens"]).
- Pi's own request builder caps max_tokens at min(model maxTokens, 32000) (pi-ai simple-options.js); the extension's
  `before_provider_request` hook sets max_tokens = ASMH_MAX_TOKENS (the profile's) on every request.
- B's gateway refuses any request above its route's `GatewayConfig.max_output_tokens` (default 64000). The adapter
  lowers max_tokens to it only when lower and records both (`profile_max_output_tokens`, `gateway_max_output_tokens`);
  asking more would fail every call. For Sonnet 5.5's 128000 the route must set max_output_tokens=128000 (A/B).
- PiTrial wires the profile store (else the profile document).
- ModelTap records `stop_reason`; every gen_ai.client span carries `asmh.stop_reason`, `asmh.max_tokens` and
  `asmh.profile_max_output_tokens`; a max_tokens stop is logged to stderr.
Tests: limits unit test (128000, 4096, gateway floor, refusals), real Pi image: requests carry the limit, spans carry
the stop reason (a scripted max_tokens stop).

## Follow-up (cp16s): run 22, a task budget that cannot hold one worst-case model call

Finding (A, run 49612264317): DESIGN, PLANNING and 9 protected tests passed; the first IMPLEMENTATION task (USD 0.80)
was suspended before its second call: one call's worst-case reservation (48K input + 64,000 output = USD 0.76) did
not fit after USD 0.06 spent.

Correction: `project-parameters` carries `model_call_reservation`: the gateway's own reservations in this project
(record:budget_reservation `maximum`, purpose model) per task kind (calls, largest tokens and cost_usd) and the
largest overall, the gateway's reservation formula, and the planning profile's output limit and prices; with no call
yet, `largest` is the floor (4096 + max_output_tokens at the profile's prices). `task_budget_rule` now says: each task
budget >= expected spend of its kind + at least one model_call_reservation, in tokens and cost_usd; the gateway
refuses any call whose reservation does not fit. A adds the matching admission check.

## Follow-up (cp16t): run 24, the builder was never told how verification runs its product

Finding (A, run 49628190052): the first build task failed verification 4x on all obligations (FAILED_TERMINAL); the
builder's server bound 127.0.0.1 while D's verifier starts it in another container and reaches it at
http://candidate:8080.

Correction: `TaskContext(verification_environment=)` port (task -> the verifier's product mapping: service_command,
service_port, host, workspace, read_only, user); `PiTrial.bind(verification_environment=)` passes it. Every
IMPLEMENTATION/REPAIR run gets a pinned CONSTRAINTS item `verification-environment`: start command, workspace mounted
read-only, non-root, read-only root fs, /tmp writable, no PORT variable, reached from another host at
http://<host>:<port>, so listen on 0.0.0.0 (never only 127.0.0.1/localhost), write nothing under the workspace.
Environment facts only, never test content. A mapping missing a needed fact refuses the context (no half statement);
no port -> no item. Other kinds never get it.

## Follow-up (cp16u): run 25, test authors were never told how a black-box test reaches the service

Finding (A, run 49640615635): the service was reachable (cp16t) but verification failed 3x (TEST_FAILED, CRASH) while
the builder's own checks were correct. Mirror of run 24: D's driver runs the test in a separate container and names
the service only through ASMH_TARGET (and ASMH_TARGET_HOST/PORT); nothing told the test author.

Correction: `TaskContext(test_environment=)` port (task -> D's driver mapping: runner, target_env, host_env, port_env,
libraries) passed through `PiTrial.bind(test_environment=)`. Every TEST_AUTHORING job gets a pinned CONSTRAINTS item
`test-environment`: separate driver container, no candidate code, read-only fs (/tmp writable), no network except the
service; reach it ONLY via os.environ[target_env] (or host/port vars), never localhost/127.0.0.1/a fixed port/PORT;
the service is already up; standard library only unless stated; a non-2xx response is asserted as data (catch
urllib.error.HTTPError, read .code/.read()), an uncaught exception is a CRASH. A mapping without runner/target_env
refuses the context; no port -> no item.

## Follow-up (cp16v): CR-0018 (APPROVED 2026-12-15 22:17 UTC), C's part: DESIGN text

`asmh.context.task_context.CLI_CRITERION_RULE` is in the DESIGN deliverable text: protected tests (tier 2) reach only
what the running service exposes over its network interface; a packaging/build/install criterion is realised only by
CLI_COMMAND interfaces the service does not serve, with a tier 1 test obligation and no protected test (product
validation runs the declared command); a network-served criterion declared CLI_COMMAND is refused. The SR-01 sentence
now names the tier-1 exception. C's in-run design_coverage check calls A's derive_coverage, so it follows A's CR-0018
change with no C edit. TEST_AUTHORING: no change (D routes; no job is ordered for such a criterion).

## Follow-up (cp16x): run 29, builders committed on main and named main as the source branch

Finding (A, run 49712859007): every stage through PLANNING passed and the server build task passed verification, but
both builders committed on `main` and sent merge.request with source_branch == target_branch == main; the integration
controller refuses that when it brings the candidate in. Nothing in a build run's context named a branch rule.

Correction: every IMPLEMENTATION/REPAIR run gets a pinned CONSTRAINTS item `merge-request-rule` with this run's exact
values: never check out/create/reset/commit to `main`; commit with the exact command (`COMMIT_COMMAND`, which carries a
git identity: the sandbox has none); then merge.request with commit = `git rev-parse HEAD`, source_branch =
`task/<task id>/<run id>` (`merge_source_branch`), target_branch = `main`. The source branch is unique per run because
GitHost.fetch_commit creates it at exactly the commit and refuses an existing branch at another commit, so a retry
cannot reuse an earlier attempt's name. Matching in-run refusal of source == target: D (asked by A).

## Follow-up (cp16y): the planner sees integration refusals (D batch 58)

A build task whose candidate the integration controller refused after SUCCEEDED carries
`integration_refusal` {merge_request, reasons} and is invalidated (T20), opening a PLANNING task. CONSUMES["PLANNING"]
now includes `integration_refusals`: a pinned DEFECT_REPORT item `integration-refusals` listing each such task of the
project (id, state, objective, requirement refs, merge request id, reasons capped at 10 x 500 chars), never candidate
code; the leak scan covers it.

## Follow-up (cp16z): CR-0019 (APPROVED 2026-12-16 07:19 UTC), C's part: PLANNING text

`asmh.context.task_context.FIRST_INCREMENT_RULE` is in the PLANNING deliverable text: while the project has no merged
increment and the design has a runtime interface, exactly one IMPLEMENTATION task carries every acceptance criterion
(service, build and install together) and every other IMPLEMENTATION task depends on it; never split service and
packaging into separate first tasks. `project-parameters` carries `first_increment` (true while the project has no
record:verified_baseline), so the planner knows whether the rule applies. A enforces it at admission (5207b69).

## cp17a: CR-0020 launch settings, C's text (2026-12-16)

- Ask (A, owner-approved CR-0020 option 1): the DESIGN run declares startup settings; TEST_AUTHORING tests request
  them; builders read them from the environment. Field names are D's final batch 66 names (relay 12:29 UTC):
  compilation `configuration[]` {name, channel ENV, type, pattern/enum/range, default XOR required, criteria,
  interfaces, sensitive false}, obligation `launch_settings`, protected-test `launch.settings` (string values).
- Change: `asmh/context/task_context.py` LAUNCH_FIELDS (one table for D's names), RESERVED_LAUNCH_NAMES (D's
  reserved classes in words), STARTUP_SETTINGS_RULE (pinned DESIGN item `startup-settings`), TEST_LAUNCH_RULE (added
  to the test-environment item), BUILDER_LAUNCH_RULE (added to the verification-environment item).
  TaskContext(launch_configuration=False) and PiTrial.bind(launch_configuration=) gate all three: until D's
  overlay and per-configuration launches are composed, no agent is told to write fields K5 would refuse.
- A: pass `launch_configuration=True` to PiTrial.bind (or TaskContext) once D batch 66 is composed.
- Tests: test_task_context (57/57) incl. not-composed => no text, composed => each rule, and the reserved-name texts
  against asmh.verify.api RESERVED_LAUNCH_* when present. pi_greenfield + stage_obligations 52/52.
- Equivalent search: every stage whose output a launch setting touches: DESIGN (declares), PLANNING (no field;
  tasks carry obligations already), TEST_AUTHORING (requests), IMPLEMENTATION/REPAIR (reads). TEST_REVIEW and
  research have no launch input. The verifier capability-gap review asked by the owner is D's/A's (verifier lane).

## cp17b: TEST_DISPUTED rework context (D cp44, run 35) (2026-12-16)

- Ask (D): the test-authoring rework context showed only REVIEW_DENIED reasons; D cp44 101f999 orders one rework
  TEST_AUTHORING job with reason TEST_DISPUTED after a protected test fails TEST_FAILED on 2 distinct candidates.
- Change: `TaskContext._test_dispute_rework` (asmh/context/task_context.py). Shown only when D's
  record:test_dispute (TEST_DISPUTE_RECORD = D's DISPUTE_RECORD) of this project is DISPUTED for the task's
  obligation, names the reason's handle and body digest, and D's record:test_rework (test_order.rework) names that
  dispute, handle, digest, this task and attempt. Item rework/<dispute>: dispute, obligation, requirement, count of
  distinct candidates, criteria, and the rule to author a new test passing in the verification environment. Never
  the test body, candidate commits or runs. The leak scan covers it like every rework item.
- Tests: test_task_context 59/59 incl. the new dispute test (each mismatched field, other task/attempt/obligation,
  dispute no longer DISPUTED => no item; no candidates/runs in text).
- Equivalent search: reasons that open TEST_AUTHORING jobs are REVIEW_DENIED (cp16g) and TEST_DISPUTED (now); no
  other reason type is produced by D's test_jobs at cp44.
- Note for D: cp44's dispute objective says "no per-test environment variables"; with CR-0020 composed a test may
  request declared launch settings. D's text should say so when the launch overlay is on.

## cp17c: reserved launch names synced with D cp45 (2026-12-16)

- A composed D cp45 daf49c3: asmh.verify.api.RESERVED_LAUNCH_NAMES gained OLDPWD, TERM, TZ and the prefixes gained
  SSL_, REQUESTS_CA, CURL_CA, GIT_, PIP_. C's RESERVED_LAUNCH_NAMES text now names every one (checked against D's
  asmh/verify/launch.py at cp45: no name, prefix or marker missing). The sync test now requires every D name
  literally (no proxy shortcut). test_task_context 59/59.

## cp17d: request coverage check, gated off pending a CR (run 37) (2026-12-16)

- Finding (A, run 37 49835531835): the request's "(or $PORT when set)" reached no criterion and the spec was
  approved. There was no request-to-specification check (FR-RQ-08 checks only requirement -> source).
- Change: new `asmh/req/coverage.py`: request_statements (S1..Sn), statement_values (explicit tokens),
  coverage_findings and project_findings over committed state. The findings are completeness findings in
  RequirementsService.attach_review (`_with_request_coverage`) and in the ELICITATION completion gate
  (stages._draft_set_clean, which now also checks a set with only submitted requirements). TaskContext gives the
  ELICITATION agent a pinned `request-statements` item (REQUEST_COVERAGE_RULE + numbered statements, digests, values).
  Everything is gated by `asmh.req.coverage.REQUEST_COVERAGE = False` until the owner approves the CR. Draft:
  /mnt/project-files/sdlc-harness/impl/phase1-ws-c/CR-request-coverage-draft.md.
- Exclusions: an assumption covers a statement or value only if a SPEC approval must acknowledge it (CONFIRMED, or
  UNVALIDATED with `affects` naming a MANDATORY requirement).
- Tests: tests/dev/test_request_coverage.py (8): run 37 shape refused, cited statement missing a value refused,
  uncited refused, assumption only with acknowledgement, stale/unknown citations, composed gate + attached review +
  context with the flag on and off. Related suites: request_coverage + task_context + stage_obligations +
  pi_greenfield + test_req_* 213/213. Local test_integration_flow (A's stale copy) shows the same 4 failures with and
  without this change.
- Equivalent search: other places a stage output can drop an upstream input silently:
  - discovery -> request: the DISCOVERY approval is human.
  - specification -> design: SR-01 coverage, strict at P07.
  - design -> tests: test obligations per criterion (D).
  - request -> specification: this change.
  So this was the only unchecked edge.
- cp17e: cp17d (a361f76) broke lint-imports: asmh.context imported asmh.req.coverage directly. That ref was pushed
  because my push loop did not stop on the lint exit code. Fixed: context uses asmh.req.api (accepted_request_text,
  request_coverage_enabled, statements_text). lint-imports 0. Do not compose cp17d.

## cp17f: CR-0021 revision 2, request-to-specification coverage ON (2026-12-16)

- Ask: the owner approved CR-0021 with ten conditions (16:17 UTC). Revision 2 is at gov 9c2ea63. A: build it on
  cp17e, without composing cp17d, and turn the flag on in the frozen ref.
- Change (`asmh/req/coverage.py`, REQUEST_COVERAGE = True):
  - Atomic parts Sn.a.. are split at value-bearing clauses, negated list items, and condition, default and
    exception markers. Each part's facets are its values (number + unit, $VAR case-sensitive, code, quoted, paths,
    relative paths, files, methods), whether it is conditional, and its polarity.
  - Findings: MISSING, CHANGED_VALUE, REVERSED, CONTRADICTION, STALE_CITATION, UNRESOLVED.
  - An assumption never covers a part.
  - An ambiguity or conflict naming a part blocks until the owner grants a record:request_resolution ASK approval,
    bound to the part digest and the request digest. The binds provider is `request_resolution_binds`.
    `resolutions_of` reads it; its `current` port takes B's ApprovalGuards.owner_resolution_current, set with
    asmh.req.api.compose_resolution_reader. EXCLUDE gives EXCLUDED_BY_OWNER; CLARIFY still needs a requirement.
  - The report goes in review["coverage"].
  - Wiring:
    - RequirementsService.attach_review: completeness/consistency FAIL, plus the resolution requests (once per record).
    - records.spec_submit_problems: Q01 is refused while the coverage verdict is not PASS.
    - records.requirement_binds: adds record_digest(coverage), and returns None when report_stale (request,
      requirements or resolutions changed) or when the pass is on and the review lacks a report.
    - stages._draft_set_clean: in-run gate.
    - TaskContext: `request-statements` item (REQUEST_COVERAGE_RULE + parts with digests and facets), not pinned
      (the secret scan drops it like the request item).
- Tests: tests/dev/test_request_coverage.py 22/22 (the owner's list: dropped, changed value/unit, reversed,
  incomplete compound, misleading matches (non-citing, opposite polarity, assumption only), contradiction, stale
  citation/report/resolution, OPEN/agent-resolved entry, operator/agent/pending/denied/mismatched grants, composed
  gate + review + Q01 + binds + context + resolution request once).
- Composed check (worktree on ws-exit-realmodel d980d29 + this branch): C suites pass. A's and B's fixtures need
  /mnt/project-files/sdlc-harness/impl/phase1-ws-c/cr0021-a-fixtures.patch:
  - cite "S1" instead of "2.x";
  - submit_spec with p.req.current_review(rid) instead of the static REVIEW;
  - the trial ELICITATION script covers every TRIAL_REQUEST part (7 drafts).
  With it, 13 trial-conductor tests still stall at P07 because A's compilation fixture expects the one expense
  criterion. That is A's fixture work.
- Not in C: B's owner-only grant check (ws-b-policy 8cd5eaa). In A's composition:
  - map subject type request_resolution to projection record:request_resolution in ControlPlane._project_of;
  - binds provider request_resolution_binds;
  - compose_resolution_reader;
  - CR-0016 routing check.
- cp17g: A found STR-08 refuses asmh/req/coverage.py::_owner_granted, an unregistered GRANTED reader that was also
  weaker than B's (no owner role, no expiry). Removed. resolutions_of now fails closed: with no composed reader
  (B's ApprovalGuards.owner_resolution_current via compose_resolution_reader) no resolution counts, and the
  UNRESOLVED finding says "no owner resolution reader composed". New test:
  test_with_no_composed_reader_or_a_reader_that_refuses_no_resolution_counts.
  - test_request_coverage 18/18;
  - the operator/agent/pending/denied grant cases moved to B's reader tests;
  - test_structural_conformance -k str08 passes. The rest of that file fails the same way with or without this
    change (C branch without A's code).

## cp17h: CR-0020 fields reach the control plane from the sandbox (run 37 / run 39)

- Root cause (run 37, DESIGN run run_01M9ZRSDAHYCPWNK0BB755T9ZX): the shim's frozen K5 check
  (`asmh.adapters.sdk.proposal_message_issues`, used by the shim and the run endpoint) refused every
  `design_compilation.submit` that declared `configuration` (NOT_SENT, "'configuration' was unexpected"), so D's
  overlay and A's committers never saw it. Same defect class for obligation `launch_settings` and protected-test `launch`.
- Fix: `sdk.set_aside_launch` removes exactly the fields A's `ProposalPipeline._admit` sets aside; the frozen envelope
  is checked without them, plus D's overlay (`asmh.verify.api.schema_errors`) where it can be imported (run endpoint,
  host). In the Pi sandbox `asmh.verify.api` is not importable (no `cryptography`), so there only the frozen envelope
  runs and the endpoint + committers check the fields. Any other unknown field is still refused.
- Equivalent-defect search: the agent-visible `proposal_schema` (proposal_tool.body_schema) also showed the frozen
  artifacts; `REF_OVERLAYS` now substitutes D's overlay for referenced design-compilation / protected-test schemas
  (run configs are built on the host). `check_call` only checks shapes (no schema); CR-0013 path unchanged.
- Tests: tests/dev/test_cr0020_envelope.py (6, C branch). Composed pin to A's `_admit` + D's real overlay:
  /mnt/project-files/sdlc-harness/impl/phase1-ws-c/cp17h-composed-test_cr0020_envelope_composed.py (passes on
  ws-exit-realmodel c853cb6 + C).
- Known, not from this change: test_task_context (22) fails on C and on the composed branch because A's
  test_integration_flow.approved_requirement still submits the static REVIEW (CR-0021 fixture patch
  cr0021-a-fixtures.patch not applied yet); identical before and after this change.

## cp17i: request-coverage tests independent of the composed resolution reader

- A (composing cp17h): `test_with_no_composed_reader_or_a_reader_that_refuses_no_resolution_counts` asserted the
  module port `asmh.req.coverage.RESOLUTION_CURRENT` is None, but an earlier ControlPlane test had composed it.
- Equivalent search: with a reader composed before the module, `test_composed_owner_resolution_is_requested_once...`
  failed the same way. Fix: an autouse fixture in tests/dev/test_request_coverage.py sets the port to None via
  monkeypatch for every test; tests that need a reader set it via monkeypatch (restored after). Verified with a reader
  composed before the module runs: 18/18.

## cp17j: wrong-typed untrusted fields are K1 issues, never a crash (STR-02 on realmodel-8)

- A: STR-02 sends `kind` as a list; cp17h's `kind in LAUNCH_OVERLAY_OF` raised TypeError in the run endpoint.
- Fix: proposal_message_issues treats a non-string kind as no kind (the frozen schema reports it).
- Sweep of sdk.py, endpoints.py, proposal_tool.py, pi/runtime.py for untrusted values used as keys/set members:
  proposal_tool.schema_key (non-string -> ValidationError), output_howto / output_field_problems (agent-typed kind;
  a list/object output value is "not the digest of a file", was unhashable in `v not in uploaded`). endpoints.py and
  AdapterBase negotiate/start index untrusted bodies only after their K5 check; check_call uses list membership.
- Tests: tests/dev/test_cr0020_envelope.py +6 (kind list/object/int/null/bool at shim check and endpoint -> 400;
  agent-typed values in the in-run checks). Composed on realmodel-8 0698293: STR-02 10/10, envelope tests 52/52.

## cp17k: request coverage of the APPROVED specification (run 41)

- Run 41 (49893759862): ELICITATION drafted 9 requirements covering the request; the operator submitted and
  approved 2 (install.sh; scope); P03 fired on "at least one requirement APPROVED" and DESIGN/PLANNING/build ran on
  them, dropping HTTP 400, GET /health, $PORT and build.sh.
- (1) Why it passed: coverage (project_report) reads DRAFT+PROPOSED+APPROVED. That is right for what it gates (the
  ELICITATION agent's drafted set, and the pre-Q01 automated review that every draft carries: if drafts did not
  count, no first draft could ever PASS and Q01 would deadlock), but nothing gated the APPROVED set: P03/P04's
  requirement_approved (A) only needs one APPROVED requirement.
- (2) Why the 2 passed completeness: their review was the set review over all 9 drafts (complete). The other 7 stayed
  open because A's operator decides once per (requirement, review_binding digest); review_binding binds the
  requirement content, not the review, so drafts reviewed FAIL early (set incomplete) were never re-decided when the
  re-reviewed set PASSed. Only the 2 drafts revised late (v9, v12) got a new key. Owner: A (asmh/evals/operator.py
  submit_specs key should include the attached review's digest).
- (3) C: asmh.req.api.approved_request_coverage_findings(view, pid) / approved_request_coverage_report: coverage over
  APPROVED requirements only; a part only open drafts carry is MISSING and names them ("only requirements not yet
  APPROVED carry it: ..."); owner EXCLUDE resolutions count; no accepted request = UNRESOLVED (fail closed); pass off
  = []. A wires it into requirement_approved (P03/P04: the spec gate, so DESIGN cannot start on a subset) and P07 /
  the design committer.
- Tests: test_request_coverage.py +3 (run 41 subset negative; owner exclusion; fail closed/off), 21/21.
  test_req_proposals (2) and test_task_context fail before and after: A's test_integration_flow static REVIEW
  (cr0021-a-fixtures.patch).

## cp17l: long streaming model calls get headers and keep-alive pings (run 42 DESIGN stall)

- Run 42 (49908080832): the 4 calls at s=171-212 (73k cache write, research_plan.update) belong to the RESEARCH run;
  the DESIGN run (run_01MA0DE62YQ8ZXVGNG80VX79X8) completed no model call in 15 minutes.
- Hypothesis (code-confirmed path, not observed directly): asmh/adapters/pi/model_channel.serve_model_channel relays
  the gateway's response whole, and B's gateway returns only after the upstream stream completes, so Pi's client sees
  no response headers for the whole generation. Pi's Anthropic SDK (DEFAULT_TIMEOUT 600 s, cleared only when fetch
  resolves on headers; maxRetries 2) aborts a call that generates for more than 10 minutes and retries it; the
  adapter's per-run gateway lock queues the retry behind the still-running upstream call. A large DESIGN response
  (compilation + contracts for 23 criteria, max_tokens 64k) can exceed 10 minutes at Sonnet speed. No span: ModelTap
  and the gateway record a call only when it completes; an aborted one leaves nothing.
- Fix: a streaming request (`"stream": true`) still unanswered after HEAD_WAIT_S=20 s gets 200 text/event-stream
  chunked headers at once and an SSE `ping` every PING_S=15 s (skipped by pi-ai's parser and the SDK), then the
  gateway's event stream as is, or one SSE `error` event {type, message, status} when the gateway answered anything
  else (pi-ai raises it). Faster answers, refusals (budget/policy answer immediately) and non-streaming calls keep
  their exact status and bytes. A client gone mid-wait does not break the channel; the gateway still settles.
- Not fixed here: true token streaming through B's gateway (B's Transport returns whole bodies), which would also
  make in-flight progress visible.
- Tests: tests/dev/test_model_channel_keepalive.py (8). Pi/scripted/runflow failures are the pre-existing static
  REVIEW fixture (same before and after).

## cp17m: CR-0022 (controller view of the candidate's disk), C part

- Owner approved CR-0022 02:17 UTC Dec 17 (gov ec8e3b1). D's names: protected test (BLACK_BOX) optional `disk`
  {scope "working_directory", start "empty"|"candidate", created/changed/removed [glob], allow_other (default false)}.
- sdk.set_aside_launch now also sets aside the test's `disk` (TEST_OVERLAY_FIELDS = launch, disk); the frozen
  envelope is checked without it and the test against D's protected-test overlay where importable (as cp17h).
  A's _admit must strip `disk` too: the composed pin test gained a disk case
  (/mnt/project-files/sdlc-harness/impl/phase1-ws-c/cp17m-composed-test_cr0020_envelope_composed.py; it fails on
  realmodel db96723 until A's _admit strips `disk`).
- TEST_AUTHORING: TEST_DISK_RULE in the pinned test-environment item, gated by TaskContext/PiTrial.bind
  (candidate_disk=True) once D's overlay and controller observation are composed: a contract with
  expected.side_effects needs a `disk` stating exactly the criterion's file effect; "no files" shape given; the test
  never asserts files itself; refused at submit without it.
- tests/dev/greenfield.design_compilation: the tier-2 obligation's trigger is {"kind": "CALL", "ref": "IF-APPROVE"}
  (the K5 example's EVENT has no black-box route in D's capability register).
- Composed note for A: on realmodel db96723 + C, test_cr0020_design_configuration (4) fail with cp17k's fail-closed
  "no accepted request" from approved_request_coverage_findings: those fixtures have no accepted request. Same
  before and after cp17m.

## cp17n: TEST_DISK_RULE states CR-0022 owner conditions 1 and 2

- Owner conditions (gov 247b45a): the disk check proves only the final working-directory state after shutdown,
  compared with the start; never "nothing was written" during the run, never attempted writes, nothing outside the
  working directory. TEST_DISK_RULE says so and tells the test author to report (not submit a test claiming) a
  criterion about transient/attempted writes or other paths. Test pins the wording.

## cp17o: CR-0023, phase 1 refuses constraint.add in run

- Owner 02:35 UTC Dec 17 (gov CR-0023): nothing evaluates record:constraint before merge in phase 1.
- asmh.req.records.CONSTRAINT_EVALUATORS (empty in phase 1; (check_kind, checker) pairs a later phase registers with
  its evaluator) and constraint_refusal(body); the constraint.add committer raises ValidationError (ack REJECTED,
  author-fixable) naming both forms: an acceptance criterion (protected test / product journey) or a requirement
  `prohibitions` entry (owner source review, CR-0017). Exported from asmh.req.api.
- Stage check constraint_entity returns the same refusal first (in-run findings and generated instruction);
  ELICITATION text no longer offers constraint.add and says to write rules as criteria or prohibitions.
- Tests: test_stage_obligations (every check kind refused, lift per registered evaluator only), test_req_proposals
  (refused, nothing recorded; recording path kept under a registered evaluator), test_task_context text.
  test_req_proposals fr_rq_11 (2) fail before and after (A's static REVIEW fixture).

## cp17p: CR-0024 C part, one semantic-preserving rewrite of a refused constraint, escalation, criterion facets

- New asmh/req/constraints.py. A refused constraint.add is kept as record:refused_constraint (REFUSED; statement,
  body, proposal/task/run), id = the id it would have had; the refusal names it and how to cite it
  ({source_id "refused-constraint", kind SECTION, value <id>}).
- requirement.draft citing it = the one rewrite: CR-0021 facet comparison (semantic_findings: the constraint
  statement as a one-paragraph request, every part cited, the draft's criteria/prohibitions/target as carriers);
  MISSING / CHANGED_VALUE / REVERSED refuses the draft (nothing recorded) and sets ESCALATED with the findings;
  accepted -> REWRITTEN (rewritten_as). Escalated: never rewritten again. Rewritten: another requirement citing it is
  refused ("rewritten once"); revising the same draft is re-checked and a revision that loses it is refused (the
  accepted rewrite stays). Unknown/foreign citation refused.
- ELICITATION completion (draft_set_clean) refuses while a refused constraint is still REFUSED.
- Ports for A: asmh.req.api.refused_constraints / refused_constraint_escalations (owner queue) / rewrites_of(view,
  requirement_id) (route its obligations with D's obligation_route) and RequirementsService.
  escalate_refused_constraint(record_id, reason, by=) (idempotent; reason required; never deletes or weakens).
- CR-0024 C3: asmh.req.api.criterion_facets(criterion | text) -> {values, then_values, negative, conditional,
  polarity [ERROR|REFUSAL|LIMIT|NEGATED]} (the CR-0021 extractor; polarity from the Then).
- Tests: tests/dev/test_cr0024_constraint_rewrite.py (11). Composed on realmodel + C: 146 passed (cr0024, proposals,
  req_proposals, stage_obligations).

## cp17q: checkpoint 19 CP19-07 (S1.6.5, S1.6.8) and the context-strategy arm identity (Dec 17)

Reconciliation against SRS FR-MR-01/03/04, LLD C05.1/C05.2, K1 s3, K5 execution-run, RTM:

| Story | Register note | Class | Result |
|---|---|---|---|
| S1.6.5 | routing table not consulted on the composed path | actual missing mandatory integration (FR-MR-01/03 are phase 1 Must) | closed in C's lane; A's trial helpers must bind `routing=` |
| S1.6.8 | runtime_path builds AdapterManager without profiles= | stale note (A 3c3caa9 + C cp16g compose the store) | composed negative + positive tests added |

S1.6.5 production call path (C):
- `asmh.router.api.RoutedModels(table, data_classes_of=, profiles=, served=)`: the run path's `model` port. At composition every pinned profile must be in the C05.2 store with the same digest and model, and every routed model must be served by the composed gateway, else ValidationError.
- `PiTrial.bind(routing={table, data_classes_of, accepted, reports, verify_report, served})`: exclusive with `model=`. It feeds RequestBuilder, TaskContext and RunLauncher.
- `RunLauncher(routed=)`: writes K5 `model` and `model_profile {artifact_id, digest}` on the ExecutionRun before R01 (LLD C05.1, AT-FR-MR-01).
- `asmh.adapters.api.routing_gate` (RequestBuilder `started`, chained before record_run_context): a table that differs from record:model_routing <project> (or, for a project's first run, from the deployed `accepted` table) must pass `check_routing_change` (report reference, digest verified, COMPLETE, >= 5 repeated runs, each newly pinned model evaluated), else the start is refused with no model call. The start request and the run's R01 route must equal the decision. Then record:model_routing (with `previous`) and record:run_route <run> are written.

Tests: tests/dev/test_model_routing.py (13, memory + sqlite), test_scripted_agent.py routed run COMPLETED on the real Pi image with model on the ExecutionRun and a TEXT-only profile REJECTED at K1 negotiation for an IMAGES task (no runtime started). Related suites: 148 passed on a composed worktree (realmodel + C); the Pi suites passed 238 before the scripted-agent addition.

Context strategy (for A's F-minus-context-strategy arm): `PiTrial(context_config=...)`. Keys: `context.strategy` = "compact" (default, Pi auto-compaction on) | "continue" (auto-compaction off) | {default, per_model, per_task_kind}; "reset" is refused (CONTEXT_STRATEGY_UNSUPPORTED). `context.compaction_thresholds` and `context.output_cap_tokens` are recorded but Pi 0.73 does not apply the thresholds. The adapter digest does not cover context_config, so the new `asmh.adapters.api.context_config_identity(config, task_kinds=, model_ids=)` gives the arm's identity {config, digest, strategies per model/kind}; each run's record:run_context_strategy digest must match its entry.

Limitations: A's trial helpers still bind a fixed `model=`; until they bind `routing=`, real runs do not consult the table. A refused start leaves the run STARTING (the existing start-build refusal path).

## cp17r: scripted agent carries a propose's ack between turns (A's ask for B's section 9 scenario, Dec 17)

- asmh/adapters/scripted_agent.py: after a propose action its tool result is {{ack}}; when it is (or holds) a JSON object, {{ack:<field>}} gives a field, nested fields dotted ({{ack:committed.id}}), non-strings as compact JSON. The latest propose wins; same expansion as {{shell}}.
- The ack the runtime returns is the pipeline's {proposal_id, status, committed {entity, id, version}} (or REJECTED with errors).
- Tests: test_scripted_agent unit (preamble line, nested, latest wins, non-JSON) and a real Pi run that writes {{ack:status}}/{{ack:committed.id}} into its workspace and reads them back (ACCEPTED, the committer's id).
- Based on cp17q, without the local S1.5.5 commit (waits on B's ToolRegistry export).

## cp17s: a SUPERSEDED or WITHDRAWN requirement binds no approval (B's FR-GT-05 ask, Dec 17)

- asmh/req/records.py requirement_binds returns None when the requirement is SUPERSEDED or WITHDRAWN (NOT_CURRENT). With B's A04 re-check, v1's SPEC approval goes STALE after Q04, although v1's own content never changes (a new version is a new entity).
- Test: test_requirements::test_a_superseded_version_binds_no_approval_so_its_spec_approval_goes_stale (v1 still binds while v2 is a DRAFT; after v2 approval + Q04 it binds None; v2 binds version 2).
- Consumers checked: test_requirements, test_req_proposals, test_request_coverage, test_threat_model, test_integration_flow, test_cr0024: 399 passed on realmodel + C (13 skips are runner-image tests, unrelated).

## cp17t: a pending successor replaces its predecessor in the coverage set (B's FR-GT-05 follow-up, Dec 17)

- Defect (B's composed test): v2's request-coverage report was taken while v1 was still APPROVED, so Q04 (v1 -> SUPERSEDED) changed the judged set and v2's own SPEC approval went STALE at the same Q04. The owner would have to approve every new version twice.
- asmh/req/coverage.py project_requirements leaves out a version that a live (DRAFT/PROPOSED/APPROVED) successor supersedes, so the judged set is the spec as it will be after Q04. approved_report passes replaced_by=("APPROVED",), so a merely drafted v2 does not remove an approved v1 from the approved-set gate (P03/P04/P07). A WITHDRAWN successor replaces nothing.
- Test: test_request_coverage::test_a_pending_successor_replaces_its_predecessor_in_the_judged_set_so_its_report_survives_q04. Requirement and integration suites: 476 passed on realmodel + C.

## cp17v: every plane routes model calls through the routing table (checkpoint 20, A's zero-cost check, Dec 17)

Search on phase1/ws-exit-integration 29f0e14 for planes binding a fixed model: A's helpers already bind routing=. C's still did: tests/dev/test_runflow.RunPlatform (and so test_pi_composed.PiPlatform and tools/pi_smoke.py, a real-model path), test_scripted_agent._trial, test_cr0014_workdir, test_pi_trial.
- RunPlatform always composes RoutedModels + routing_gate (default tests/dev/test_runflow.pinned_routing: one pin per K5 task kind, accepted as deployed); its RunLauncher always writes the routed model on the ExecutionRun. The scripted-agent, CR-0014 and Pi-trial planes bind routing=pinned_routing(served=<gateway prices>).
- PiTrial(evaluation=True).bind refuses model= (PolicyDenied): an evaluation trial cannot bypass the table.
- The only fixed model port left is a RequestBuilder unit test (test_runtime_boundary, restart checkpoint), not a plane.
- Tests on 29f0e14 + this change: 176 + 234 passed (runtime, Pi, scripted, crash drill, production runner, recovery, greenfield, context strategy, trial results).

## cp17w: run 46 root cause (A) and the two follow-ups (Dec 17)

- First commit: A's patch cp21-run46-pi-runtime-stdin applied byte-identical. Pi's first prompt and the completion feedback go to Pi on stdin; argv carries only flags (Linux refuses one argument >= 128 KiB, E2BIG; run 46's RESEARCH bundle was ~142 KB). A Pi that cannot start ends the run FAILED class ENVIRONMENT with the reason.
- Follow-up 1 (equivalent defect: any other crash also died silently until lease expiry): Runtime.run wraps the whole run; any exception in the runtime submits FAILED class INFRASTRUCTURE "runtime crashed: <type>: <msg> at <file:line>" (key <run>:result:crash), kills Pi, stops heartbeats; exit 2 if not deliverable.
- Follow-up 2: task_context._json thaws committed data before json.dumps and renders compact JSON. Before, default=str turned every FrozenDict record into Python `FrozenDict({...})` text: bigger prompts, and not the JSON shape the agent must send back.
- Tests: test_pi_adapter (prompt never in argv at 200 KB; crash -> FAILED INFRASTRUCTURE; undeliverable -> 2), test_task_context (item bodies parse as JSON, no FrozenDict text in any bundle the contents() helper builds; 3 text assertions updated to compact JSON). Suites on ws-exit-integration 29f0e14 + this: 158 (Pi, context, scripted, greenfield, CR-0014, context strategy, coverage) and 345 (integration flow, trial runtime, stage obligations, CR-0020, CR-0024, rework) passed.

## cp17x: A's cp21 scale preflight (silent cut-offs at scale)

A's $0 scale preflight (real Pi container, scripted model, 32 approved requirements x 3 criteria, 12 KB request)
found silent cut-offs in C code. Fixed by root cause, with A's patches as the base:

- Context (asmh/context/task_context.py). Root cause: one 12,000-character per-item cap sized for a small record,
  applied to every item, while every capped item (committed records, finding lists, id lists) grows with the project.
  Equivalent-defect search: every `_cap` site is such an item (request, request statements, discovery and
  elicitation reports, requirements, design records, research plan, defects, every rework item, id references,
  integration refusals, project parameters, capability register, test-authoring rule). So there is now ONE cap,
  `LARGE_ITEM_CHARS` = 200,000 (inside the gateway's 2 MB request limit), not A's two caps with the small one still
  cutting most of these. `max_large_item_chars` / `max_large_chars` (A's names) set the same cap.
- Requirement items show only the request parts their own carriers cite (`requirement_view`). A's patch matched
  `str(criterion)` and the requirement id, but the coverage report cites a criterion by its id
  (`acceptance_criteria[].id`), a prohibition by its id and a target as `<id>.target`, so most cited parts were
  dropped. Now `asmh.req.api.carrier_refs` (the report's own `_carriers`) decides.
- Defect item lists every failing criterion id first (A).
- Adapters (A's patch, unchanged): Pi's context window is capped at the gateway's `max_request_bytes // 5` (both
  inputs recorded in the run config); the model channel closes the connection after a 413 (no hidden 414); a run whose
  last observed model call failed ends FAILED (413/403 POLICY, 429 BUDGET_EXHAUSTED, 5xx INFRASTRUCTURE, else
  UNKNOWN), never COMPLETED "(no output)". Its runtime test lives in tests/dev/test_pi_adapter.py (A's
  test_run46_rootcause.py is A's file), plus a test that a later answered call clears an earlier refusal.
- tests/dev/test_runflow.py: the loop-monitor test counted T07 events by substring "T07" in the whole envelope, which
  a random ULID can contain (flaky, 1 in ~8); it now reads payload.command.transition_id.

Limitations: the 5 bytes/token bound is an estimate (heavily escaped JSON can run higher; the request is then
refused loudly by the gateway and the run ends FAILED POLICY, no longer silently). With the context strategy
"continue" (F-minus) Pi never compacts, so a long run ends FAILED POLICY at the gateway limit, by design. There is no
whole-bundle size check against the gateway limit in TaskContext.

Tests (composed on ws-exit-integration c13ece8 + cp17w): test_task_context, test_request_coverage,
test_model_channel_keepalive, test_pi_adapter, test_scripted_agent, test_runflow, test_requirements 290 passed;
test_pi_composed, test_k1_conformance/wiring/shim, test_trial_runtime 55 passed.
## cp17y: S1.5.5 tools admitted by registry digest at launch (B's CP19-07 ask, Dec 17)

- asmh/adapters/tools.py: REGISTERED_DEFINITIONS (C's copy of the five registered definitions its Pi tools are exposed as; equal to builtin-tools.yaml, test-pinned), REGISTERED_AS (view/write/edit/search/shell -> read_file/write_file/edit_file/search/shell), definition_digest, admit_tools(registry, offered).
- PiAdapter(tool_registry=) / _admit_tools: first step of _prepare_run; any PolicyDenied (missing, not ACTIVE, digest mismatch, no registered definition) is LaunchRefused TOOL_NOT_ADMITTED before any container or model call. Default registry = asmh.security.api.ToolRegistry.packaged(); when B's api does not export it, every launch is refused (fail closed). Admissions are kept per run (adapter.tool_admissions).
- Tests: tests/dev/test_tool_admission.py (11), test_scripted_agent (admissions on the completed run; mismatched shell pin never starts).
- B's export is pushed (phase1/ws-b-cp43 5e876dd). propose/proposal_schema stay unregistered by B's decision (registering them changes the bundle digest); they are the harness's own tools and are not admitted against the registry.

## cp17z: the model tap records a call before Pi sees its last byte (A's strict scale preflight, Dec 17)

- asmh/adapters/pi/channel.py `_pipe`: the tap observes each chunk BEFORE it is passed on (A's patch wf6, applied as
  is). Before, Pi could read a refused call's last byte, exit 0 and be judged by failed_last_call() before the tap
  recorded that call: an intermittent silent COMPLETED (1 in 4 under load). Equivalent-defect search: `_pipe` is the
  only place the in-sandbox channel forwards and taps; the host model_channel does not tap.
- Test: test_model_channel_keepalive slow-observer test (fails without the fix). Composed on integration c13ece8 +
  B cp43 + C cp17y: keepalive, pi_adapter, pi_composed, tool_admission 64 passed.

## cp17aa: a duplicate delivery replays the first ack; only a lost lease stops the run (A's real-Pi drill, Dec 18)

- Root cause: the shim re-sends a delivery with the same idempotency key after its 5 s timeout. The endpoint's
  engine write (`prepare`, EngineRunSink) runs before the endpoint's own transaction, so the re-send reached it while
  the first delivery was still being applied; its refusal ("already admitted") became Conflict -> HTTP 409, and the
  shim read every 409 as a lost lease (exit 3, no result).
- asmh/adapters/endpoints.py: deliveries of one (run, endpoint, idempotency key) are applied one at a time; a
  duplicate waits and replays the stored answer. A Conflict from an effect whose key was stored meanwhile replays the
  stored answer; any other effect Conflict carries reason STATE_CONFLICT.
- asmh/adapters/sdk.py LEASE_REASONS + lease_lost(status, problem); shim.py stops only on a 409 naming a lease reason
  (or none, fail safe for an older control plane). Other 409s (IDEMPOTENCY_KEY_REUSED, STATE_CONFLICT) fail that
  delivery only (DeliveryFailed; the Pi propose tool reports NOT_DELIVERED and the agent may resend).
- Tests (test_k1_shim): three concurrent deliveries of one key all get the first ack and the effect runs once (fails
  without the per-key lock: [409, 409, 202]); 409 reasons; an effect conflict is STATE_CONFLICT and the first key
  still replays. Composed on A's ws-exit-cp21-wip 0dbc4a1: K1, CR-0013/0020 endpoint, runflow, Pi, scripted agent,
  structural conformance, trial runtime: 386 passed.
- Limitation: the per-key lock is in-process (one control plane process, as composed); across processes the
  stored-answer replay after a Conflict covers a duplicate that lost the race once the first has committed.

## cp17ab: loop effects off the permission path (A's cold review 4 N4-05) and the loop monitor on the production Pi path (Dec 18)

- A's patch applied verbatim (asmh/adapters/runflow.py, asmh/context/loop.py, tests/dev/test_pi_adapter.py):
  RunLoopMonitor.observe = verdict() (in-memory, thread-safe) + record() (warning, or checkpoint + T07);
  LoopCheckedDecider(effects=) returns the decision from the verdict and hands the trajectory write and record() to
  the port (A passes PlaneLock.defer). Without the port, behaviour is unchanged.
- A's worker found (pre-existing): no production code passed loop_monitor=, so the Pi path composed no
  LoopCheckedDecider, had no control-plane loop detection (S1.8.3) and recorded no run trajectory for D's
  MonitorEnforcer audit. PiTrial.bind now composes RunLoopMonitor(cp.engine, checkpoint=<the trial's run
  checkpoint port>) by default; loop_monitor=False is the only opt-out. Test: test_scripted_agent real run repeating
  one shell call: record:loop_warning (count 3), task SUSPENDED via T07, trajectory has every call.
- B cp45 treats an undeclared transport as paid: the scripted-model transports in C's tests (test_scripted_agent,
  test_pi_trial, test_pi_composed, test_cr0014_workdir, test_model_provenance) are wrapped in ScriptedTransport.
- Composed on A's ws-exit-cp21-wip 34c94fd: scripted_agent, model_provenance, pi_adapter, pi_composed, pi_trial,
  cr0014_workdir, runflow, k1_shim, k1_wiring, trial_runtime, tool_admission: 212 passed.
