# Workstream A batch 26: SR-24 risk-sensitive priority selection (S1.16.6)

Branch phase1/ws-a-core, based on main 3f78622 (checkpoint 8). Requirements FR-TG-10 (AT-FR-TG-10); LLD C03.6;
semantic-rules.yaml SR-24; reviewer cases AT3-05 and RX2-A8.

## What changed

* `asmh/sched/planning.py` (new): `derive_priorities` (port of reference `semantic.derive_priorities`: derived
  class REPAIR / INVESTIGATION / declared, budget_fit 0 never selected, rank by class then weighted score, at most 3,
  growth slot after 3 repair-only cycles), `repair_streak(cycles)` (derived from the register's cycle mix, never
  supplied), candidate checks (fail closed), `build_task_errors` and `capability_criteria` for admission.
* `ProjectCapabilities.plan_cycle(project_id, candidates, *, actor, idempotency_key)`: stores the K5 register
  `planning` block (controller-computed scores and `selected`, policy {weights_digest, repair_streak,
  growth_floor}); refuses a declared class that differs from the derived one. `close_cycle` records the selected
  classes as the cycle mix when none is given.
* `PlannerAdmission` rule 8: IMPLEMENTATION and REPAIR tasks need a planning cycle (AT3-05), a derived priority as
  objective, and criteria of the selected capability or of an APPROVED requirement superseding one of its
  requirements (RX2-A8). DESIGN/ELICITATION/RESEARCH work needs no plan.
* `ControlPlane`: default `criterion_results` composed from B's EvidenceStore (CURRENT, CONTROLLER_OBSERVED,
  scope CRITERION evidence about the requirement version in force); no store = Unavailable (fail closed). Before
  this, a project with a capability register could never pass the T12 capability_register.update effect in the
  production composition.

## Who must adapt

* Any flow that adds IMPLEMENTATION or REPAIR tasks must first define the capability register and run
  `cp.capabilities.plan_cycle(...)`. tests/dev/test_integration_flow.py `to_implementation` does this (CAP-1, one
  GROWTH candidate), so C and D tests built on the shared Platform keep working (539 composed tests pass).
* The planner agent proposes candidates; the control plane derives the selection. No new proposal kind (K5 has
  none for candidates): the composition passes the planner's candidates to plan_cycle.

## Tests

tests/dev/test_sr24_planning.py (21: reference-kernel oracle on 400 generated sets, change scenario, RX2-A8,
growth floor, derived streak, admission AT3-05/A8/supersede), tests/dev/test_integration_flow.py
::test_a_regressed_capability_is_planned_before_new_growth (composed: T12 VERIFIED from B's signed store, STALE ->
REGRESSED, repair selected first). S1.16.6 IMPLEMENTED until CI of the pushed commit is recorded.
