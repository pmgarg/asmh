# WS-A batch 33: condition-triggered transitions (TriggerRouter)

Branch `phase1/ws-a-core`. Story S1.2.8 (FR-CP-12; back to IMPLEMENTED until this commit's CI is recorded), with
FR-CP-01 and FR-SM-01.

## Why

Every composed test fired P02, Q02, P03, P05 and P07 by hand ("trigger step: approval granted"). Nothing in the
control plane fired them, so a real run would stop after each human approval. These transitions have a CONDITION
trigger in K2 (discovery.approved, spec.approved, research.concluded, design.compiled, increment.complete, a SPEC
approval granted or denied, a resolved suspension).

## What

`asmh/sched/triggers.py` `TriggerRouter(engine).advance(project_id) -> [(machine, id, transition)]`:

* polls only P02, P03/P04, P05, P07, P10 (project), Q02/Q03 (requirement), T11/T22 (task);
* each candidate is dry-run with `TransitionEngine.check` first (no write, no rejection logged), then fired with
  an idempotency key `trigger:<transition>:<entity>:<version>`; guards run again inside the transaction;
* Q03 has no K2 guard, so it fires only when the requirement's pending SPEC approval is DENIED;
* event triggers stay with their sources: P06 (change_needed reads a standing SUPERSEDED requirement), P08
  (research_required stays true for a new product: P05/P08 would loop), P09 and P11 (read the triggering report);
* a cycle guard refuses any firing that returns an entity to a state it already left in the same advance;
* human acts (P16, P17, Q05, T17, I07, approvals) and the release path are never fired here.

Composition (checkpoint 12): `ControlPlane.triggers`.

## Tests

`tests/dev/test_triggers.py` (12): table consistency with K2, event triggers never polled, Q03 only on DENIED,
order by guards, other projects untouched, lost race skipped, cycle guard, idempotency keys.
`tests/dev/test_integration_flow.py::test_the_trigger_router_moves_the_project_from_discovery_to_implementation_with_no_hand_fired_step`
(checkpoint 12): real guards, P02 -> Q02 + P03 -> P05 -> P07, nothing fired between acts. It found the P05/P08 loop
that the first version had.
