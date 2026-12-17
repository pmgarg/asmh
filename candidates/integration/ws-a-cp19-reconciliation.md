# CP19-07: A and EXIT story reconciliation (checkpoint 20)

Each open A/EXIT story from the checkpoint 19 review, checked against the frozen SRS, LLD, K2, RTM and approved CRs.
Classes: MISSING_INTEGRATION (a mandatory behaviour had no production call path), MISSING_EVIDENCE (the code is
composed but no composed test shows it), STALE_NOTE (the ledger item was already done), LATER_SCOPE (approved later
phase; none here). The ledger (governance/implementation-ledger.json) and the traceability register are updated.

| Story | Item | Class | Resolution |
|---|---|---|---|
| S1.2.10 FR-TG-08 | B criterion_results at the composition root | STALE_NOTE | ControlPlane._store_criterion_results is the default; composed test test_a_regressed_capability_is_planned_before_new_growth |
| S1.2.10 FR-TG-08 | convergence evaluated each planning cycle | MISSING_INTEGRATION, fixed | Nothing in production called close_cycle. plan_cycle now closes the open cycle with ControlPlane._cycle_facts (open defects from delivered defect reports of live tasks, spend since the last closed cycle from the project budget account); refused without facts. tests/dev/test_cp19_convergence_cycles.py (4 tests; 3 cycles without gain hold the project with an ESCALATION) |
| S1.3.1 FR-CP-04 | RUN checkpoints at task changes and intervals during RUNNING | MISSING_INTEGRATION, fixed | A RUN checkpoint was written only before a suspension. ControlPlane.checkpoint_live_runs (each conductor round, bookkeeping not progress): on entry to RUNNING, when the task changed, every checkpoint_every_s (default 300 s). Refusals reported. tests/dev/test_cp19_live_run_checkpoints.py (3 tests) |
| S1.3.1 FR-VR-09 | regression restores last-good and blocks dependants | MISSING_INTEGRATION, fixed | A REGRESSION repair started fresh on the regressed tree. run.create_or_resume now RESTARTs from record:last_good; dependants stay unleasable until it succeeds. tests/dev/test_checkpoints.py (3 tests). Limitation: engine-level test, not yet in a composed trial |
| S1.3.1 | D VERIFICATION checkpoints | MISSING_INTEGRATION (D), fixed | D cp72: the verification controller writes a VERIFICATION checkpoint after every worker turn, composed through verification_plane; tests/dev/test_cp19_verification_checkpoints.py (T07 from VERIFYING no longer refused) |
| S1.3.2 | relaunch, sandbox create/destroy, ended-run fencing token | STALE_NOTE | All composed: test_composed_kill_9_drill_recovers_without_divergence, test_sandbox_lifecycle_is_owned_by_b_manager_through_the_outbox |
| S1.2.5 | D gate STALE mark | STALE_NOTE | Replanner(marks=(stale_mark,)) composed; tests/dev/test_gates_stale_composed.py |
| S1.2.5 | approval/waiver A04/W05 with real binds | MISSING_EVIDENCE (B, with C) | Root cause (B): a superseding requirement version is a new entity, so the v1 SPEC approval's binds digest never changes, and A04 treated a provider returning None as an unknown subject. B's fix (A04/W05 mark STALE when the subject's provider can no longer bind it) and C's (requirement_binds returns None for SUPERSEDED/WITHDRAWN) are in progress; B then adds the composed test |
| S1.9.6 | production runner composes the plane (semantic review) | MISSING_INTEGRATION, fixed | QualifiedTrialRunner(verification_plane_of=) composes D's verification_plane for the trial project; caller stand-ins for verification/system/integration refused. tests/dev/test_production_runner.py (3 new tests) |
| S1.6.5 | A's trial helpers bind the routing table | MISSING_INTEGRATION, fixed | PiRuntime.bind(routing=trial_routing(...)) replaces model=; tests/dev/test_trial_runtime.py asserts record:run_route for every run on one record:model_routing table |
| S1.17.3, S1.17.5 | model inventory and supplier register on the model path | MISSING_INTEGRATION, partly fixed | ControlPlane.model_inventory_problems(); the production runner refuses a qualified trial whose gateways lack ModelInventory or its supplier register. Remaining: the governance profile and model qualification are human acts, so no inventory is composed yet (development trials run without) |
| S1.16.5 | kernel conformance | component evidence is the right kind | The engine-vs-reference-kernel oracle is an engine property; every composed test runs the same TransitionEngine. No change |
| S1.15.2, S1.17.9 | baseline re-measurement, vertical slice 1 vs baselines | open, EXIT | Qualified benchmark execution. Needs comparison arms A-E and F-minus composed (CP18-03, EXIT, in progress), protocol v3 owner approval and a benchmark budget decision. D's web-app verifier suite (S1.9.9) is the S1.17.9 grader infrastructure |

Readiness after this pass (tools/traceability_register.py): COMPOSED_EVIDENCED 51, OPEN_INTEGRATION 29,
EXECUTION_EVIDENCED 19, COMPONENT_ONLY 4, NO_EVIDENCE 2. EXECUTION_EVIDENCED is 3 lower than the checkpoint 19 register because that register was last regenerated at
458ef31, before B's candidate updates 7bf5a98 (cp40) and 17a1c51 (cp41) replaced the S1.4.3, S1.10.2 and S1.12.2
candidates. The new candidates list no KVM runs, and the older runs (49220467116, 49224290913, 49346991908,
49349016214) were on earlier commits, so they no longer evidence the current candidate. B's CP19-07 commits are not
on origin yet (waiting on an owner push approval).
