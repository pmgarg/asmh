# WS-A batch 34: design-stage controller and the phase 1 exit coverage map

Branch `phase1/ws-a-core`. Stories: S1.16.1 (still IN_PROGRESS), S1.15.1 (EXIT tool; story stays NOT_STARTED until
the exit runs), with S1.1.2 (submitted_by stamp in the design committer).

## Design-stage controller (S1.16.1)

`asmh/sched/design_stage.py` `DesignStageController(engine, approvals, clock).step(project_id)`, idempotent, run
after each loop step. Phase 1 has two human-review fallbacks (EXPERT_REVIEW_ROUTE before phase 5,
MANUAL_DESIGN_RECORD before phase 2); with agent-drafted records the controller:

* requests ONE REVIEW (role reviewer) per current research plan and for the current design record whose current
  digest has no live REQUESTED/GRANTED review (an expired one is re-requested), with idempotency key
  `review:<artifact>:<digest>`; the record's controller-stamped `submitted_by` goes into `authors`, so separation of
  duties keeps its author from reviewing it;
* accepts PROPOSED ADRs whose SR-04 check passes (accept_adr);
* registers the architecture checks for the current design record once a GRANTED REVIEW binds its digest.

It decides nothing a guard decides: P05/P07 still evaluate research_resolved, design_coverage_complete, etc.
`put_artifact` and the design_compilation committer now stamp `submitted_by` (the actor) on the record; the review
lookup `_reviews` is registered in claims.py GRANTED_USES as NON_AUTHORITY (STR-08).

Composed test (checkpoint 12): `test_agent_design_records_reach_implementation_only_through_an_independent_review`.

## Exit coverage map (S1.15.1 preparation)

`tools/phase1_exit.py coverage [--root DIR] [--json OUT] [--markdown OUT]`: for each of the 94 mandatory and 41
functional items of templates/phase-1.json, the phase 1 stories carrying it, their status, candidate commit and CI
run, and whether each named acceptance test exists. Readiness READY / PENDING / GAP only, never a verdict (verdicts
come from signed exit evidence and the independent reviewer, as in phase 0). On the checkpoint 12 draft:
mandatory READY 67, PENDING 27, GAP 0; functional READY 27, PENDING 14, GAP 0.
Tests: `tests/dev/test_phase1_exit.py`.
