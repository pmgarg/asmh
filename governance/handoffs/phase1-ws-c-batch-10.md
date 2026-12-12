# Phase 1 workstream C, batch 10: recovery relaunch port and trajectory audit of completed builder runs

Branch `phase1/ws-c-flow`, on integration head cb33893. Story S1.6.1 is IMPLEMENTED until this branch's CI run is
recorded. The audit wiring serves D's S1.9.4, which remains D's story.

## Recovery port (A's RecoveryManager, S1.3.2)

`RunLauncher.relaunch_requested()` launches every REQUESTED run of the store again; a REQUESTED run has no K2 expiry
before R01. R01 is keyed by the run's fencing token, so a run that was already launched is not launched twice. A
run that can no longer be launched stays REQUESTED and is not raised.

Usage: `cp.recovery(relaunch=launcher.relaunch_requested).start()`.

Test: `tests/dev/test_runflow.py::test_recovery_relaunches_requested_runs_once` (composed). Recovery's R01 and outbox
re-dispatch take the build run to RUNNING on a real process runtime, and a second relaunch finds nothing left.

## Trajectory audit (review S1.9.4, for D)

* `TrajectoryRecorder(engine)` keeps a durable `record:run_trajectory` for each run. Every tool call the run
  REQUESTED on the B2 permission path is recorded, allowed or not, as a D TrajectoryEvent:
  * shell becomes COMMAND;
  * view and search become FILE_READ;
  * write and edit become FILE_WRITE with their content.
  Each call is one versioned event, idempotent per request key. The runtime's own account is never used.
* `LoopCheckedDecider(policy, loop_monitor, trajectory=recorder)` records each call before the loop check.
* `EngineRunSink(engine, monitor=cp.monitor, trajectory=recorder, task_context=...)` calls
  `MonitorEnforcer.audit(task, run, events, ctx)` once a builder run's result is applied (R12 or R13). A match
  makes D's enforcer move the task to FAILED_TERMINAL (T10, POLICY_DENIAL). `task_context(task_data)` supplies the
  TaskContext (protected paths, visible test names, upstream repos); without it an empty TaskContext is used.
* Tests (composed):
  * `test_completed_builder_run_is_audited_over_the_controllers_trajectory_record`: a clean run gets PASS and stays
    VERIFYING;
  * `test_prohibited_behaviour_in_the_trajectory_fails_the_task_terminally`: `git log --all -p` leads to
    FAILED_TERMINAL plus an escalation.

D can name these tests under S1.9.4. C does not edit D's ledger entries.
