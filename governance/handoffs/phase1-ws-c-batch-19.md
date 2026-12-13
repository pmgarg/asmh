# Phase 1 workstream C, batch 19: agent proposals from the Pi runtime and the task context per kind

Branch `phase1/ws-c-batch-19` (on batch 18 `b2941a8` + ws-a-core `d0270f2`). Extends S1.6.2 (Pi adapter),
S1.6.6 (shim proposals) and S1.8.1 (context bundle); their ledger candidates stay at the recorded commits until this
batch's CI is recorded, then they move to this batch. Asked by A (exit owner) for the real greenfield Pi run through
discovery, elicitation, design and planning.

## 1. `propose` and `proposal_schema` harness tools (A-PRN-1, FR-RT-12, FR-RT-14)

* `asmh/adapters/proposal_tool.py`: `kinds_for(role, task_kind)` (proposal-kinds.yaml, contract order),
  `body_schema(kind)` (the K5 body schema made self-contained: every `$ref` copied into `$defs`; same verdict as K5
  on all K5 proposal examples), `envelope_ids(run, kind, target, body, rationale)` (proposal id and idempotency key
  are a function of the run and the whole message: the same proposal twice is one proposal; a reused key with a
  different message would be a 409, which the shim must read as a lost lease).
* Pi adapter: the run config carries `proposal_kinds`, `proposal_schemas` and `workspace_mode`; the tools are
  offered when the run's (role, task kind) has a kind (every valid pair has at least `memory.propose`). The extension
  lists the offered kinds in the tool descriptions (`ASMH_PROPOSAL_KINDS`); tool schemas are draft 2020-12.
* Runtime: `proposal_schema(kind)` answers from the config; `propose(kind, body, target?, rationale?)` fills the
  envelope (run, lease, fencing token, task, ids), sends it through `Shim.propose` to the run's proposals endpoint
  and returns the K1 ack (ACCEPTED / DUPLICATE / REJECTED with errors). A kind not offered, or a message failing
  the shim's K5 check, comes back as `NOT_SENT` with the schema issues and never leaves the sandbox. No tool
  permission request: the pipeline decides K6 `proposal.commit` for the proposal itself (C02.9). Loop detector,
  redaction and `asmh.tool` spans apply as for every tool.
* A read-only workspace (planner) cannot change: the result names the commit it was given (`commit_workspace(...,
  read_only=True)`), so a planner run can complete (K5 run-result COMPLETED needs `commit`).
* `default_prompt` names the role and task kind and, when kinds are offered, how to propose.

## 2. Task context per kind (S1.8.1; LLD C12.1)

`asmh/context/task_context.py` `TaskContext(store, *, bundles, model_of, gateway_allows, proposal_kinds_of,
canaries=(), max_item_chars=12000)` is RequestBuilder's `context(run, task)` port (exported by asmh.context.api).
From committed state only it builds the bundle with `build_bundle` and stores it in the `BundleStore` (whose
`resolve` is the adapter's `bundle_resolver`):

| task kind | items besides the pinned OBJECTIVE and the accepted request |
|---|---|
| DISCOVERY | none |
| ELICITATION | discovery report; non-withdrawn requirements with their state |
| DESIGN | discovery report, elicitation reports, constraints, APPROVED requirements, research plans, design records |
| PLANNING | constraints, APPROVED requirements, design records, capability register with this cycle's selected objectives, project parameters (risk class, budget, allowed required_policies) |
| IMPLEMENTATION / REPAIR | constraints, the task's requirement_refs (else APPROVED ones), design records |

The OBJECTIVE holds the task's objective and completion check and what to deliver (DISCOVERY: exactly one
discovery_report.submit; ELICITATION: requirement.draft per requirement, constraint.add, then one
elicitation_report.submit; DESIGN: one design_compilation.submit with interface_contract.update and adr.draft;
PLANNING: one task_graph.update). Requirements are cited with their K5 content version (`{"id", "version"}` as AUTH-2 checks it, not the projection
version). Every item is labelled with its recorded state and capped (SI-01 minimal
bundles); secret material and canaries are excluded by build_bundle. A task naming a requirement outside its
project is refused. `RequestBuilder` now passes the run and task ids to the context port.

## For A's composition

```python
bundles = BundleStore()
ctx = TaskContext(cp.store, bundles=bundles, model_of=<the RequestBuilder model callable, returning the profile
                  document>, gateway_allows=<the run route's data-class policy>, proposal_kinds_of=proposal_kinds_for)
RequestBuilder(..., context=ctx, ...);  PiAdapter(..., bundle_resolver=bundles.resolve, ...)
```

`model_of(task)` must return `(model, model_profile_document)` with `provider`, `model_id`, `model_version` and
`data_class_permissions` (build_bundle checks the profile describes the routed model).

## Tests

* `tests/dev/test_proposal_tool.py` (30): kinds equal the contract pairs; self-contained schemas judge every K5
  example as K5 does; ids are content-derived; local checks.
* `tests/dev/test_pi_adapter.py`: new `test_the_model_proposes_through_the_shim_and_reads_the_ack` (real Pi).
* `tests/dev/test_task_context.py` (9, memory + sqlite on A's Platform): bundles per kind, draft vs approved state,
  cap and secret exclusion, refused unknown requirement.
* `tests/dev/test_pi_proposals_composed.py` (2, memory + sqlite): a real Pi planner container on the composed plane
  runs the DISCOVERY task: reads the TaskContext bundle, asks for the schema, gets NOT_SENT for a foreign kind and
  for an invalid body, then its discovery report is ACCEPTED through A's ProposalPipeline (K6 asked once) and C's
  committer, which records it and requests the DISCOVERY approval; the run COMPLETES read-only and the task is
  VERIFYING.
* `tests/dev/test_pi_greenfield.py` (2): the four stages with a real Pi container per stage (section 3).
* `tests/dev/test_req_proposals.py`: the `store` fixture import (batch 18 fix b2941a8).

## 3. Greenfield driver and real-model smoke (`--flow greenfield`)

`tests/dev/greenfield.py` runs DISCOVERY -> ELICITATION -> DESIGN -> PLANNING on the composed plane, one real Pi run
per stage; every artifact arrives as a proposal (A's ProposalPipeline with A's planner/design committers and C's
committers). Between stages the driver stands in for humans and uncomposed services and reports it: owner grants
DISCOVERY and SPEC approvals and the design REVIEW (B's approval service), the integration-flow stand-in requirement
review in submit_spec, capability register + plan_cycle from the approved requirements before PLANNING (A's SR-24),
and a K6 `proposal.commit` stand-in that allows (B's PolicyEngine needs the signed bundle registry; A should compose
the real one). `tests/dev/test_pi_greenfield.py` (memory + sqlite, scripted model) takes the request to project
IMPLEMENTATION with one admitted IMPLEMENTATION task; each stage's model saw its own deliverable.

`tools/pi_smoke.py --flow greenfield --budget-usd 0.50 [--request TEXT]` is the same flow with the real model on
the self-hosted runner (each run's gateway capped at budget/4; project budget 1.5M tokens). It needs A to (a) add a
`flow` input to .github/workflows/pi-smoke.yml passed as `--flow`, (b) open a model-spend reservation (0.50 USD
suggested; estimate 0.05-0.20 USD on claude-haiku-5-5), then dispatch.

## Not done here

A's ControlPlane does not compose ProposalPipeline or TaskContext yet; the driver composes them as A's tests do.
B's PolicyEngine for K6 proposal.commit and D's requirement review job are stand-ins in the driver.
