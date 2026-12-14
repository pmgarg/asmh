# Phase 1 workstream C, batch 25: CP17-01, mw.completion_gate

Branch `phase1/ws-c-batch-25` = batch 24 (`9fd0c8e`, frozen `phase1/ws-c-cp14z`) plus this batch. Checkpoint 17
re-review CP17-01 (P0). Implemented on A's instruction (2026-12-14 20:06 UTC) with N = 2 as a named, configurable
constant; A puts N and the failure class to the owner as a focused CR. No story changes state.

## Root cause

The frozen `mw.completion_gate` (middleware-baseline.yaml: before_completion, mandatory, BLOCKING, control plane;
LLD C6 and FR-RT-16: "a run may only report completion with a run result that names its obligations") was
implemented only as the run-result schema. Nothing refused a COMPLETED result from a pre-specification run that never
had its deliverable accepted, so real-model run 49356314941 settled DISCOVERY without a discovery report and the flow
stalled. Equivalent-defect search: the same hole existed for ELICITATION, RESEARCH and PLANNING runs (all deliver
through a proposal); builder/verification runs already have their own obligations (merge request, test submit).

## Changes

* `asmh/adapters/runflow.py`: `COMPLETION_GATE`, `COMPLETION_DELIVERABLES` {DISCOVERY: discovery_report.submit,
  ELICITATION: elicitation_report.submit, RESEARCH: research_plan.update or research_report.submit, PLANNING:
  task_graph.update} and `completion_gate_problem(view, task, run_id)`. `RuntimeGuards.run_result_valid` (R12 / T06)
  refuses a COMPLETED result unless a `record:proposal_ack` of that run, of a deliverable kind, is ACCEPTED. It reads
  committed acks only (never the result's claims). The refusal names the missing deliverable. Exported in
  `asmh.adapters.api`.
* `asmh/adapters/shim.py`: a REJECTED result ack no longer stops heartbeats (the run is still alive and may resubmit).
* `asmh/adapters/pi/runtime.py`: Pi keeps its session (`--session-dir /tmp/asmh-pi/sessions`, inside the sandbox).
  On a completion-gate refusal the runtime continues the same session (`--continue -p <feedback>`) with the refusal
  text and the instruction to deliver through `proposal_schema` / `propose`, then resubmits under a new idempotency
  key (`<run>:result:<attempt>`).
  * **N = `COMPLETION_GATE_REFUSALS = 2`**, configurable per run by the start config key `completion_gate_refusals`.
  * After N refusals the run reports **FAILED** with failure class **`OUTPUT_INVALID`**
    (`COMPLETION_GATE_FAILURE_CLASS`), detail "completion refused N times by the completion gate: ...". It is the
    closest existing K5 class (the run's output does not satisfy its result obligations). It is in K5_RETRYABLE, so
    R13 -> T09 FAILED_RETRYABLE, then T14 retries and T15 escalates, unchanged as frozen. No new class, state or
    transition. Default is fail-closed: nothing completes without the deliverable.

## Tests (tests/dev)

* `test_pi_proposals_composed.py`: real Pi image, real guards and pipeline, scripted model:
  * a DISCOVERY run that stops without its report is refused, gets the feedback, delivers it and COMPLETES;
  * a run that never delivers FAILS after exactly 2 refusals (2 continued model sessions), class OUTPUT_INVALID in
    `record:run_result`, task FAILED_RETRYABLE.
* `test_cr0014_workdir.py`: the research run now proposes its `research_plan.update` (its committer returns a K5 id).
* Run on A's `phase1/ws-exit-realmodel` b07be1e + this branch: pi_adapter, pi_composed, pi_greenfield, runflow,
  k1_shim, scripted_agent, req_proposals, pi_composed_qualification, pi_proposals_composed, cr0014: 190 passed.

## For A (cross-owner, rule 7)

* `tests/dev/test_integration_flow.py` `TRIAL_SCRIPT["ELICITATION"]` proposes only `requirement.draft`, so
  `test_trial_runtime` now stalls with ELICITATION FAILED_RETRYABLE. It must also propose `elicitation_report.submit`
  (as `test_pi_greenfield` does). Any other A script whose DISCOVERY/ELICITATION/RESEARCH/PLANNING run delivers
  nothing will fail the same way, which is the intended behaviour.
* Owner CR: N and the failure class (above).
