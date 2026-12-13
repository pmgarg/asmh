# Phase 1, workstream D, batch 24: K2 guard predicates no_unresolved_gap and candidate_current (for A's S1.16.1)

Status: builder handoff. Branch `phase1/ws-d-batch-24` on batch 23 2f649b5 (= ref phase1/ws-d-cp9b). No PR.

`asmh.verify.api.task_verification_guards(*, evidence_store_of, current_versions_of, evidence_status)` returns:

* `no_unresolved_gap` (T12): false while the controller's obligation set carries run gaps, or any CURRENT evidence
  record it cites for the frozen candidate has non-empty `result.gaps`; no obligation set, no store or an unreadable
  record = false.
* `candidate_current` (T22): the task is SUSPENDED from VERIFYING, the controller started its verification job for
  the current run (`verification_job` {by, run_id, candidate, started_at}, now recorded by `verify_task` before the
  run), and that candidate is still the source commit in force.

Gate machine guards G01-G06 (gate_not_applicable, gate_input_blocked, gate_evidence_incomplete, gate_items_pass,
gate_items_fail, waivers_cover_failures): unreachable by design in phase 1. Gate state is recorded as
`record:gate_status` by GateService (batch 14), because LLD-0.2 has no gate id prefix and a K2 gate entity cannot be
created without a CR; the same decisions are made by asmh.gates evaluator (G03-G06 semantics) and recorded with their
K2 transition ids. Waivers (G06/W01) are also unauthorised until C14.

Tests: `tests/dev/test_verify_guards.py` (test_no_unresolved_gap_*, test_candidate_current_for_t22_*) (real Docker
verifier and B's signed store on A's composed plane). test_structural_conformance STR-08 currently lists
record_intake_baseline as unregistered on this base: A registered it on the checkpoint 9 integration branch.
