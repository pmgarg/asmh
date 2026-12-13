# WS-A batch 24: task risk class is restrict-only (S1.17.11)

Branch phase1/ws-a-core, on 5dd5a07 (batch 23).

## What changed
* asmh/sched/admission.py: `RISK_ORDER` (K5 common riskClass, pinned by a test) and `effective_risk(declared,
  project)`. PlannerAdmission stores `max(declared, project.data.risk_class)` on every admitted task. The planner can
  raise a task's risk (deeper verification in D's select_levels, stricter gate applicability, stricter model routes),
  never lower it below the owner-assessed project class. A project whose risk class is missing or unknown admits no
  task (fail closed, listed with the other rejection reasons; nothing committed).
* asmh/core/claims.py: `proposals/task-graph-update.add_tasks[].risk_class` moves from OPEN to RESTRICTS_ONLY.
  CLAIM_CONTROLS has no OPEN field left; tests/dev/test_structural_conformance.py pins that.

## Tests
* tests/dev/test_planner_admission.py: test_risk_enum_matches_k5, test_a_planner_can_raise_a_task_risk_class_but_never_lower_it_below_the_project
  (6 cases x 2 stores), test_a_project_without_a_known_risk_class_admits_no_task.
* Mutation: storing the declared class again fails the LOW-under-HIGH/MEDIUM/CRITICAL cases.

## Ledger
* S1.2.4 and S1.2.7 back to IMPLEMENTED (admission.py changed since their candidate commit).
* S1.17.11 stays IN_PROGRESS: still open are C's float fencing token (STR-03 strict xfail) and the GRANTED_USES flip
  of D's record_review, which needs D 48b00ab on main (done on the checkpoint 8 composition).
