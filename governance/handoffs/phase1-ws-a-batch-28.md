# Workstream A batch 28: control-plane guard predicates, part 1 of S1.16.1

Branch phase1/ws-a-core, on batch 27 (4b522e1). Requirement FR-SM-12 (S1.16.1: all K2 guard predicates
implemented and evaluated in the committing transaction, INV-16). Semantics ported from the predicates that the
reference kernel's guard-predicates.yaml names.

## Why

A production ControlPlane (integration branch, checkpoint 9) registers 47 of the 102 predicates in
guard-predicates.yaml. The other 55 fail closed with "no implementation registered". Test stand-ins cover only some
of them, and only in tests. This batch implements the 12 that read control-plane state.

## What changed

* `asmh/sched/predicates.py` (new) `ControlPredicates(directory=, approval_ok=, brownfield_verified=,
  system_evidence=, runtime_manifest=, retirement_evidence=)`. Ports that are not composed fail closed.
  * owner_action (P17, Q05): authenticated human (`session`), registered, owner role.
  * suspension_resolved (T11, T22), decided by the recorded suspension reason:
    * BUDGET_EXHAUSTED: headroom for a new run's first call;
    * CONSULTATION or ASK: a current GRANTED ASK approval of the task;
    * any other reason: a human resume by owner or operator;
    * an unrecorded reason is refused.
  * new_version_approved (Q04): an APPROVED requirement supersedes this one.
  * research_required and no_research_required (P03, P04, P08): `research_depth`, the C09.1 selector. It reads
    controller records only. The discovery report counts only while its DISCOVERY approval is current. A brownfield
    baseline counts only when the repository index confirms it. Otherwise the result is level 2, which means more
    research, never less.
  * redesign_needed (P09) and system_verification_failed (P11): trigger facts accepted only from a service identity.
  * change_request_accepted (P15): `record:change_request` of this project, accepted by an owner.
  * system_evidence_current and runtime_manifest_current (P12), retirement_complete (P18): read through ports.
* `ProjectCapabilities.guards()`: capabilities_verified (P10) re-derives every capability by SR-17 from the
  current evidence inside the transaction. It never trusts the stored status alone.
* `TransitionEngine`: T07 records `suspension_reason` (K5 task field) from the primary command's payload.
* Budget (follow-up commit): a resumed run (R06) keeps its own account, so a budget suspension is resolved only when
  the project and that run's account, under the task's current budget, can take a first call
  (`asmh.core.api.budget_resume_headroom`). An open account's limits now follow the current task or project budget,
  which is how `budget.raised` takes effect.

## Results

* tests/dev/test_control_predicates.py: 20 passed.
* Kernel conformance, structural, capability, SR-24, budget, transitions and enablement suites: 267 passed.

## Next (integration branch, checkpoint 10)

* ControlPlane composes ControlPredicates with these ports:
  * B Directory and approval_current;
  * system evidence from B's store;
  * D's RuntimeManifestRegistry;
  * retirement evidence.
* Compose C's all_runtimes_rejected (ws-c-cp10 925b80a).
* Add a coverage test over guard-predicates.yaml that names an owner or a recorded reason for every predicate.
* Remove the stand-ins this batch replaces.
