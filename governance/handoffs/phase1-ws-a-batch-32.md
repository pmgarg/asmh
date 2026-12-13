# WS-A batch 32: proposal validation pipeline (C02.9)

Branch `phase1/ws-a-core`. Stories: S1.1.2 (FR-CP-01; back to IMPLEMENTED until the CI run of this commit is
recorded). Requirement links: FR-CP-01, FR-RT-14 (the run endpoint side is C's S1.6.6), A-PRN-1, K6 section 7.

## Why

C's run endpoint (`EngineRunSink`) hands every agent proposal to a `ProposalPipeline`; with none composed every
proposal is REJECTED. So no agent run could submit a discovery report, requirement draft, task graph or design
record, and a real end-to-end run (phase 1 functional acceptance, exit run R1) was impossible. This batch adds the
pipeline the LLD specifies in C02.9.

## What

`asmh/sched/proposals.py`

* `ProposalPipeline(store, committers=, decide=, clock=, profiles_of=, budget_of=)` with
  `accept(run, proposal) -> K1 proposal-ack`. Checks in order, each refusal a REJECTED ack that commits nothing:
  K5 `events/proposal` (envelope and the body of its kind); run id, task id, lease id and fencing token equal the
  run's; the run is live and is the task's current run; the task's CURRENT lease token is the proposal's token;
  the (role, task kind) pair, assurance type and profiles listed in proposal-kinds.yaml; a composed committer for
  the kind (none = refused, never a no-op ACCEPTED); a K6 `proposal.commit` decision that is ALLOW (DENY, ASK, an
  exception or an unusable answer refuse); the owner committer's own checks (its AsmhError, with the failed guards,
  is the rejection).
* A's committers: `planner_committers(engine, leases)` (`task_graph.update` through PlannerAdmission) and
  `design_committers(engine, clock)` (`research_plan.update`, `interface_contract.update`, `adr.draft` stored
  PROPOSED, `design_compilation.submit` as ONE versioned `record:design_compilation` per project). Records name the
  proposing run as an `agent_role` principal and decide nothing by themselves: a research plan still needs a GRANTED
  REVIEW bound to its digest, an ADR is accepted only by `accept_adr`, and the design compiler capability is
  available only with a GRANTED REVIEW bound to the current design record (MANUAL_DESIGN_RECORD fallback).

## Tests

`tests/dev/test_proposals.py` (38 cases, memory and SQLite): accepted graph with a K5-valid K6 input; schema-invalid
envelope or body; foreign run, task, lease or token; revoked or dead run and superseded lease token; unlisted
(role, task kind); kind without a committer; DENY / ASK / unreachable decision point / malformed decision; owner
semantic refusal (cycle); committer without a reference; committers only for listed kinds; design compilation
versioned under one id with the run as author; ADR stored PROPOSED; research plan only from a research run.

## For the composition root (checkpoint 12)

`ControlPlane.proposal_pipeline(decide=...)` will bind A's committers plus the owners' ones: C
(`requirement.draft`, `requirement.derive`, `requirement.clarify`, `discovery_report.submit`,
`consultation.request`: RequirementsService already checks the proposer), D (`protected_test.submit`,
`merge.request`), B (`memory.propose`, `trace_link.propose`). The pipeline is passed to C's
`EngineRunSink(pipeline=...)`.

## Limitations

Kinds without a committer stay refused. The K6 input carries no data classes yet (empty list) and
`prior_denials_same_params` 0; B's policy engine keeps its own per-run denial index.
