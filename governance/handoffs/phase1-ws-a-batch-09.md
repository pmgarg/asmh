# WS-A batch 9: scheduler maintenance slots (builder handoff, NOT acceptance)

`asmh/sched/maintenance.py` `MaintenanceJobs(engine, project_id, clock=)`: `register(name, every_s, fn, retry_s=,
timeout_s=)`, `run_due()`. Used for B's `ApprovalService.expire_due` and `restore_drill` (S1.13.4, monthly), D's
waiver expiry, and later the lease reaper. Job state is a `record:maintenance_job` (TransitionEngine.put_record, stable
K5 id per project and job), so it is in the event log, survives restarts and rebuilds. A run is claimed first
(optimistic version), so two scheduler processes never run one job twice; a claim older than `timeout_s` is an
interrupted run and is claimed again (jobs must be idempotent); failures are recorded and retried after `retry_s`.

Tests `tests/dev/test_maintenance_jobs.py` (11, memory + SQLite). Mutation: treating RUNNING as always due fails 4.
Supporting infrastructure for S1.2.3 (scheduler, LLD C03.2), not a separate backlog story; the S1.2.3 ledger entry
stays at its recorded candidate (283a3cd) until the next candidate recording.
