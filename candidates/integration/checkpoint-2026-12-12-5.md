# Integration checkpoint 5 (2026-12-12, ~20:35 UTC) - builder evidence, NOT acceptance

This checkpoint answers the independent mid-phase review of main 8586a21 (2026-12-12 19:08 UTC). It contains
findings A01-A11 and B01-B13, plus CR-0008 and CR-0009, which the owner approved by decision card at 19:52 UTC.

Composition: branch `phase1/ws-exit-integration`, checkpoint 4 = main 8586a21 plus the owners' tips. No code
conflicts. The ledger was merged mechanically, and plan rule 7 holds (other owners' files are byte-identical to their
tips).

| Input | Commit |
|---|---|
| base main (checkpoint 4, PR 39) | 8586a21 |
| governance/phase1-controls (rule 8 / B13, path owners, CR-0008 and CR-0009 APPROVED, CR-0008 approved schema text) | ef246ad |
| A phase1/ws-a-core (batches 13-16: A01, A02, A03, A07; S1.3.4 budget; S1.3.1 checkpoints; S1.3.2 recovery) | a9fa91c |
| B phase1/ws-b-policy (A06 waiver authority, A11 evidence store, gateway budget reservations) | 2935f70 |
| C phase1/ws-c-flow (runflow on the checkpoint plane, loop monitor checkpoint before T07, B05, B12; relaunch_requested for recovery; trajectory record audited by D's MonitorEnforcer) | e2ae9f3 |
| D phase1/ws-d-batch-17 (A04 gate state changes and revocation, A08 resolved observations, A09, A10, S1.9.3, S1.9.4) | d2f98fe |

Result on the composed tree (`ASMH_REQUIRE_GRADER=1`, Docker grader and Pi images built locally, OpenSSH present):
**6,989 passed, 0 failed, 0 skipped** (15.5 min) on 2df9711 (C at 1b3db20). C's e2ae9f3 was merged after that run. It changes only asmh/adapters/runflow.py, asmh/adapters/api.py and test_runflow.py. Every test module importing asmh.adapters was re-run afterwards (274 passed), as were the integration flow, verify lifecycle and runflow modules (133 passed). The PR's CI validates the exact merged tree. The import contract is kept, the phase plan check passes (rule 8 scope counts below), and the
protected paths are unchanged apart from governance files on the governance branch.

## Review findings closed in this checkpoint (owner, where)

| Finding | Fix | Evidence |
|---|---|---|
| A01 restart vs resume | RESTART with restart_of and checkpoint_seq after EXPIRED, FAILED, SUPERSEDED or an unresumable SUSPENDED run; a fresh START otherwise (A 518e91a) | test_task_run_machines.py restart tests; crash-recovery tests |
| A02 T19 cancellation | run_cancelled needs a CANCELLED run, or REQUESTED/NEGOTIATING (R16 couples); CANCELLING is refused. From VERIFYING it needs the verification controller's recorded stop of THIS run, and late results never satisfy T12 (A bc235ea, D VerificationController.stop) | test_task_run_machines.py, test_integration_flow.py::test_stopped_verification_refuses_late_results |
| A03 escalation binds | the engine stamps escalation generation; task_binds digest covers task, generation, basis, failure and attempt budget (A eb4996f) | test_task_binds.py (26), integration reopen test |
| A04 gate state | gate.state_changed per change, one snapshot per evaluation, revocation turns gates STALE, connected to B's on_revocation in ControlPlane.gates (D) | test_gate_service.py |
| A06 waivers | only signed owner authorization over trusted C14 records; production ControlPlane can never enable waivers (B, A) | test_integration_flow.py::test_production_never_enables_waivers |
| A07 runtime fail-closed | enablement checks every write; OutboxDispatcher re-checks the subject at dispatch and parks refused items (A 5984456) | test_enablement.py |
| A08 stand-ins and obligation guards | production ControlPlane takes no stand-ins (TypeError); a duplicate registration is refused; only the test-only CheckpointControlPlane in tests/ has stand-ins. T12 obligation guards re-resolve every observation in B's signed store (D resolved_observations) | test_integration_flow.py production and AST tests; forged evidence now fails evidence_current_signed, mandatory_obligations_pass and obligations_complete |
| A09, A10 | D batch 17 (see governance/handoffs/phase1-ws-d-batch-17.md) | D tests |
| A11 evidence store | project-scoped EvidenceStore, trust policy by predicateType, revocation listeners (B c9beeb3) | B, D tests |
| B05 loop guard | durable loop warning; the 4th call writes a checkpoint, then T07 + R05, and is denied (C) | test_runflow.py, C loop tests |
| B12 warm start | reads B's signed store (CURRENT, PASS, same project and commit), fresh git worktree (C) | C tests |
| B13 evidence scope | plan rule 8: COMPONENT or INTEGRATED; INTEGRATED needs integrated_tests and no open integration_pending item; ACCEPTED needs a scope (gov 715e04e) | test_phase_plan.py |
| S1.5.7, S1.10.2 (P0) | ledger limitations recorded; signer authorizes by predicateType (B) | B tests |
| CR-0008 | threat model as a typed K5 artifact. The approved schema text is governance/change-requests/CR-0008.threat-model.schema.json (gov ef246ad); design/ stays frozen for every phase 1 branch. D packages it and validates record:threat_model with it (S1.17.4, next D batch) | (pending D) |
| CR-0009 | APPROVED; reference-kernel alignment is the next A batch. The kernel lives under the frozen design/baseline/tools, so the change is an overlay, followed by a re-run of the reference suites | (pending) |

## New A components on the composed plane

* **Budget (S1.3.4).** budget_reserved is real at T03, and projects and planning tasks carry budgets. B's gateway
  reserves every model call, then settles or releases it. When a budget is exhausted the task is suspended (T07)
  with an escalation. Without a current checkpoint the call is still refused and the refusal names the failing
  guard.
* **Checkpoints (S1.3.1).** Git shadow refs plus record:checkpoint, the real checkpoint_current guard, and
  tag_last_good on T12 through the outbox.
* **Recovery manager (S1.3.2).** `ControlPlane.recovery()` covers all seven LLD C02.7 steps. The A suite runs 60
  kill -9 drills (20 seeded points for each of 3 run types). Results: zero divergence between live projections and
  the log rebuild; every acknowledged event survives (RPO 0); recovery takes at most 0.15 s; no task is still LEASED
  or RUNNING one lease TTL later; the end state matches the reference; a MERGE is never performed twice. The suite
  kills 4 of 4 mutations. The integrated test expires a crashed lease through every owner's real guards and
  RESTARTs from the checkpoint.

## Stand-ins the integrated flow still uses (test-only CheckpointControlPlane)

There are 12 guards, down from 15 at checkpoint 4. B's evidence_current_signed, A's budget_reserved and
checkpoint_current, and D's defect_cap_not_reached are now real:

- adrs_accepted
- arch_checks_registered
- architecture_selected
- design_coverage_complete
- interface_reviews_resolved
- new_version_approved
- no_research_required
- no_unresolved_gap
- proposals_settled
- protected_suite_ready
- run_result_valid
- runtime_negotiable

C's test_runflow.py exercises the last three with C's real implementations on the same checkpoint plane. Overall, 55
predicates and 4 in-transaction effects have no owner yet. They are mostly phase 2-6 release, research and design
guards, and the engine refuses those transitions (fail closed).

None of these stand-ins is demonstrated end to end. The phase 1 exit needs them owned or recorded as out of scope.

## Still open (owners)

| Item | Owner |
|---|---|
| record:threat_model validated against the CR-0008 schema (S1.17.4) | D |
| CR-0009 reference-kernel overlay and suite re-run; kill drill against the full composed plane | A |
| Candidate commit and green push CI recorded for the stories that went back to IMPLEMENTED | each owner |

Evidence scope (rule 8) on this tree: COMPONENT 40, INTEGRATED 2, UNSCOPED 10 among the CANDIDATE_READY/ACCEPTED stories; most review-touched stories are back to IMPLEMENTED until their push CI is recorded.
