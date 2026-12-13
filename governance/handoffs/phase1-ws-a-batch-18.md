# Workstream A batch 18: S1.2.9 cross-machine couplings (builder handoff, not acceptance)

Branch phase1/ws-a-core.

## S1.2.9 (FR-SM-10, AT-FR-SM-10; LLD C02.11)

* CHK-02 on the contracts runs in CI (`contract-validator` job, tools/run_contract_validator.py, zero violations).
* `tests/dev/test_combined_machines.py` drives the DURABLE TransitionEngine with the same product graph
  (`product()` of the frozen validator over the packaged K2 model): every model edge (task x run x
  suspended_from: 49 reachable states, 149 edges) is reproduced by firing one primary on the engine (either side of a coupled pair, as at
  run time), the commit holds both transitions or neither, and no committed state violates INV-01..07.
  Run transitions that the model never fires alone are refused or leave a consistent pair.
* Fault injection: cancel during an external operation (intent continues, dependant stays BLOCKED, INV-11),
  invalidation of an active task (R09 couples, task INVALIDATED at once, late R12 refused), verification
  suspension (T07 keeps the COMPLETED run, T11 refused, T22 resumes), no compliant runtime (T21 FAILED_TERMINAL,
  escalation, dependants BLOCKED), a failing in-transaction effect of the partner (neither machine changes, one
  request.rejected event). Memory + SQLite.

## Engine fix found by the check (asmh/core/transitions.py)

Partner choice was the first K2 `couples` entry whose from-state and guards matched. For a task-primary T10 or T20
whose run never started (NEGOTIATING), that coupled R14 (trigger lease.expired) and marked the run EXPIRED. Now a
partner whose K2 trigger names the primary (`task.T10`, `task.T20` on R09/R16) is preferred; K2 order decides among
equals. Result: R16 CANCELLED (INV-12), R09 CANCELLING for started runs. R13/R14 still couple T05/T08/T10 when the
run is the primary. Test `test_a_task_primary_couples_the_run_transition_its_trigger_names` (16 cases; the old
engine fails 2).
