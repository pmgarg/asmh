# Integration checkpoint 4 (2026-12-12, ~18:40 UTC) - builder evidence, NOT acceptance

Composition (`tools/integration_checkpoint.py compose`, base origin/governance/phase1-controls, workstream stack tops,
then origin/main; no code conflicts, ledger merged mechanically), plus the approved CR-0007 text:

| Input | Commit |
|---|---|
| base governance/phase1-controls | de4ba78 |
| A phase1/ws-a-core (batch 10: task/run effects and guards; core.api exports k2) | e99ad30 |
| B phase1/ws-b-policy (all 27 B stories at least IMPLEMENTED; 26 CANDIDATE_READY) | 035a743 |
| C phase1/ws-c-api (C1-C7 incl. API composition root build_api) | c66f3f6 |
| D phase1/ws-d-batch-14 (A-B-D wiring: GateService, signed evidence, MergeAdapter + SourceTrack) | e0a6eac |
| main (phase 0 formally closed, PR 38) | 05d5783 |
| governance/cr-0007 (CR-0007 APPROVED, option 1) | 0f561ec |

Result on the composed tree (`ASMH_REQUIRE_GRADER=1`, Docker grader and Pi images built locally, OpenSSH present):
**6,680 passed, 0 failed, 0 skipped** (14 min). Import contract kept, phase plan check PASS, pyflakes clean on the new
files.

## New at this checkpoint

* `asmh/sched/composition.py` `ControlPlane`: the ONE composition root (A, integration owner). It wires A (leases,
  scheduler guards, project lifecycle, task/run effects and guards, maintenance jobs, merge adapter over B's source
  track), B (approval guards, machine-scoped dispatch, approval/escalation effects, ApprovalService), C (requirement
  guards, RequirementsService, capability register, K4 API via build_api) and D (obligation and recovery guards over
  the persisted DiagnosisBook, GateService on the outbox dispatcher with its waiver-expiry job). One owner per guard
  (refused otherwise); what no owner implements is left out, so the engine refuses those transitions (fail closed);
  stand-ins exist only for the checkpoint and tests and can never replace an owned implementation.
* `tests/dev/test_integration_flow.py` now runs on the production composition root (35 tests): request to leased build
  task, expired approvals (now also through the maintenance job), lease fencing, failure recovery with independent
  verification, policy escalation, budget suspension, crash recovery on SQLite, production composition fails closed,
  stand-ins cannot shadow owners, gate evaluation without a gate service fails closed, merge adapter built with the
  source track, the K4 API on the same composition.
* Stand-ins the flow still uses (15 guards, 1 effect): adrs_accepted, arch_checks_registered, architecture_selected,
  budget_reserved, checkpoint_current, defect_cap_not_reached, design_coverage_complete, evidence_current_signed,
  interface_reviews_resolved, no_research_required, no_unresolved_gap, proposals_settled, protected_suite_ready,
  run_result_valid, runtime_negotiable; capability_register.update. Down from 18 at checkpoint 3 (A now owns
  attempts_remaining, repairable_class, terminal_condition and the run creation effect).
* Unowned overall: 59 predicates (most are phase 2-6 release/research/design guards) and 7 in-transaction effects
  (capability_register.update, evidence.mark_stale, gate.invalidate_evidence, incident.create, intent.create,
  invalidation.fan_out, release.freeze_digest).

## Still open for the phase 1 flow (owners)

| Item | Owner |
|---|---|
| budget_reserved (S1.3.4), checkpoint_current (S1.3.1), capability_register.update (S1.2.10), invalidation.fan_out (S1.2.5), T14 backoff timing | A |
| evidence_current_signed from B's evidence store; D's VerifierService (verify_candidate) and review jobs in the flow | B + D |
| runtime_negotiable, run_result_valid, proposals_settled through C's adapter manager in the flow (R01/R03 still fired directly) | C |
| threat_model.spec_binds into SPEC approval binds (S1.17.4) | B + D |
