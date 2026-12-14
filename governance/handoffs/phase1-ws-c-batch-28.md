# Phase 1 workstream C, batch 28: offer and name only proposal kinds a phase 1 owner commits

On batch 27 (`5401adc`, frozen `phase1/ws-c-cp15c`). Finding from A's real-model run 5 (Haiku, CI 49390736470):
TaskContext told the RESEARCH run to "add evidence with `research_evidence.add`". No phase 1 owner commits that kind,
so the pipeline refused it ("no committer is composed in this phase (fail closed)") and the run submitted nothing
more. No story changes state.

## Root cause and equivalent defects

The instructions (TaskContext.DELIVERABLES) and the kinds offered to a run (proposal tools, Pi prompt, the context's
"Kinds you may propose") came from the K-contract (proposal-kinds.yaml) only, not from what the composed pipeline
commits. Search: of the kinds DELIVERABLES names, only `research_evidence.add` has no phase 1 committer. The offered
lists for RESEARCH also carried `research_evidence.add` and `research_report.submit`, which nobody commits.

## Changes

* `asmh/adapters/proposal_tool.py`: `kinds_for(role, task_kind, composed=None)` / `proposal_config(..., composed=)`
  keep only kinds in `composed` when given.
* `PiAdapter(composed_kinds=)`: a `() -> kinds` port; the run's proposal kinds, schemas and the default prompt use it.
* `PiTrial.bind(..., pipeline=)`: composed = `pipeline.committers` keys (no pipeline: nothing is offered, as nothing
  could be committed). The adapter and TaskContext's `proposal_kinds_of` both use it. No new port for A: it is the
  pipeline A already passes.
* `TaskContext.DELIVERABLES["RESEARCH"]`: deliver and keep the plan with `research_plan.update`, `adr.draft` for a
  settled decision, "use only the proposal kinds listed below". The completion gate for RESEARCH is unchanged
  (research_plan.update or research_report.submit).

## Tests

`tests/dev/test_task_context.py`: every contract kind DELIVERABLES names has a committer among A's planner and
design committers and C's and B's; only composed kinds are offered and named. On A's realmodel helpers (a3e995b
test_integration_flow / test_trial_runtime, local only) plus this branch: task_context, pi_adapter, pi_composed,
pi_greenfield, pi_proposals_composed, pi_composed_qualification, cr0014, scripted_agent, runtime_boundary,
agent_run_launch 176 passed; runflow, k1_shim, req_proposals 119 passed; trial_runtime passed.
