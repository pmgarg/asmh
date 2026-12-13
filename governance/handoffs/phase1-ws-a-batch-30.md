# Workstream A batch 30: research and design-stage guard predicates (S1.16.1 part 2)

Branch phase1/ws-a-core, on batch 29b (3926868) with main 07a903a merged. Requirement FR-SM-12. Contracts: K2 P05,
P07; SR-01, SR-04, SR-08, SR-15, SR-25; LLD C09.10, C10; capability-availability.yaml fallbacks EXPERT_REVIEW_ROUTE
and MANUAL_DESIGN_RECORD. Reference: design/baseline/tools/asmh_ref/predicates.py and semantic.py.

## What changed

* `asmh/sched/design_stage.py`, `DesignStagePredicates(clock=, protected_readiness=, phase=)`:
  * research_resolved (P05): at least one record:research_plan (K5 research-plan); EVERY plan needs a GRANTED,
    unexpired REVIEW approval binding its current content digest (expert-review route). Once research_level2 is
    available and the C09 pipeline is not composed, it refuses.
  * adrs_accepted (P05, P07): every record:architecture_decision has a controller acceptance (record:adr_acceptance)
    bound to its current digest AND passes SR-04 again at evaluation (claims, evidence refs, risk acceptance).
    ADRs are submitted PROPOSED only (`submit_adr`); `accept_adr` is the controller operation (A13). Claim statuses
    count only from a claim ledger an expert REVIEWED (SR-12 derivation is not composed before its phase).
  * interface_reviews_resolved (P07): a record:interface_contract that redefines an interface of the current design
    compilation needs a REVIEW bound to the contract unless the definition is identical. Without the C10.5
    comparator every other change is UNDECIDED (stricter than the full comparator, never weaker).
  * design_coverage_complete (P07): SR-01 re-derived from the current manual design record (its content must be a
    K5 design-compilation) against the project's APPROVED, non-stale criteria. `derive_coverage` is ported from the
    reference without behaviour change.
  * arch_checks_registered (P07): `register_arch_checks` (controller) records the C10.8 checks bound to the current
    design record digest; a new design record needs them registered again.
  * protected_suite_ready (P07): every tier-2 obligation of the current compilation must be usable in D's protected
    test store (port `protected_readiness(project_id, obligation_ids)`, D's `obligation_readiness`, ws-d-cp11
    a71effe). No store composed = refused.
  * architecture_selected (P07): LOW passes; MEDIUM+ needs the LATEST record:architecture_comparison that assessed
    the current compilation to select it when re-derived with B's select_architecture (satisfaction recomputed per
    alternative from its own stored compilation; incomplete coverage ineligible) and an architect's GRANTED REVIEW
    of the comparison.
  * `artifact_binds(view, id)`: binds provider (B's bind keys) for research plans, claim ledgers, ADRs, interface
    contracts and comparisons; the composition chains it with C's design_binds.
  * `put_artifact` validates each artifact against its K5 schema and its project.
* `asmh/sched/schema_compat.py`: the reference's sound schema comparator (J01), ported verbatim, for data-flow
  compatibility in SR-01.
* `asmh/core/claims.py`: `design_stage.py::granted_on` registered as an AUTHORITY reader of GRANTED (STR-08).

## Tests (tests/dev/test_design_stage.py, 12)

Differential: SR-01 coverage over 300 mutated compilations x 4 criteria sets x 2 modes, and the schema comparator
over 15x15 schema pairs in both directions, equal to the reference. Predicates on a real store's ReadView: expert
review per plan (other digest, expired, other kind, not granted, edited plan all refuse), phase fail-closed, K5
validation, ADR acceptance (submitted ACCEPTED refused, unreviewed ledger refused, revoked review re-checked, edited
ADR, risk acceptance at level 2, unstored evidence ref), coverage from the record (non-K5 content, lost tier-2
obligation, no approved criteria), arch checks per record, protected readiness (tier 2 only, no store, missing id),
interface redefinition, architecture selection re-derived (higher score wins, review needed, new criterion ->
NO_ELIGIBLE_ALTERNATIVE).

## Limitations

* Feasibility verdicts and the architecture basis are read from the reviewed comparison; re-derivation from
  constraint evaluations (J02) arrives with the design compiler (phase 2).
* Composition (ControlPlane ports, subject_binds["artifact"] chaining, flow through P05/P07 without stand-ins) is
  on the integration branch at the next checkpoint.
* trace_report_complete (P10): B's guard is ready; A still owes the trace node-version resolver.

## Batch 31: trace node versions (P10)

`asmh/sched/trace_nodes.py` `trace_node_versions(view, project_id, *, extra=None)` gives B's `trace_guards(current_of)`
and `TraceGraph(engine, current)` the current version of each trace node from the guard's own view: REQUIREMENT and
CRITERION (requirement data version), INTERFACE and TEST_OBLIGATION (digest of the definition in the current design
compilation), DECISION (ADR record version), COMMIT (named by a verified baseline), TASK/RUN (identity); TEST,
EVIDENCE and others only through the `extra` port. Tests: tests/dev/test_trace_nodes.py (2).
