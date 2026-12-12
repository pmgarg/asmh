# WS-A batch 10: task and run machine effects (builder handoff, NOT acceptance)

Story S1.2.1 (FR-SM-01, FR-SM-02, FR-SM-04, FR-SM-06) IMPLEMENTED; S1.3.5 (FR-SM-11) IN_PROGRESS.

`asmh/sched/task_effects.py` `TaskRunEffects` owns the K2 in-transaction effects registered to C03.scheduler, which had
no owner before (the engine refused to commit T03, T10, T14, T15, T17, T18, T19, T21 and R10 without a test stand-in):

* `run.create_or_resume` (T03): a REQUESTED run carrying `task_id`, K5 `task_ref`, `mode` and `fencing_token` = the
  lease token that `lease.grant` set in the same transaction. A SUSPENDED current run is resumed only when resumable
  (R06 couples, run RESUMING, token updated); otherwise a RESTART run with `restart_of` is created and R08 supersedes
  the old run in the same transaction. A task whose current run is still live cannot be leased.
* `run.create_restart` (R10): RESTART run under the same lease token, only for the task's current run.
* `attempt.increment` (T14), `attempt.reset` (T17, also resets `lease_expiries`, as asmh_ref).
* `dependants.block`: direct and transitive PENDING/READY dependants in the same project become BLOCKED with
  `blocked_by` (FR-SM-06); running dependants and other projects are untouched; the scheduler's T01 unblocks.
* `runtime.exclude_if_rejected` (T05 coupled from R02): the rejected run's runtime goes into K5 `rejected_runtimes`;
  a rejected run that names no runtime fails closed.
* Guards `resume_supported` / `resume_not_supported` (R06 / R08) follow the LLD guard text: adapter declared
  `resume: session` AND an `adapter_resume_token`. Deviation from asmh_ref, which defaults to resumable: here a run
  without both restarts from its checkpoint instead of resuming (fail safe).

Task guards owned by C03 that had no implementation: `attempts_remaining` (T14; K5 `attempt` < `max_attempts`,
default 3), `suspended_from(STATE)` (T11/T22), `run_cancelled` (T19; a finished run counts as nothing to cancel:
asmh_ref accepts only a missing run, which leaves T19 from VERIFYING unreachable because INV-01..06 require the
COMPLETED run there), and the TRIGGER_FACT guards `retryable_class` (T09), `repairable_class` (T13),
`terminal_condition` (T10), which read the failure class the trigger reported (command guard inputs; asmh_ref sets).

Tests `tests/dev/test_task_run_machines.py` (53, memory + SQLite): all 144 task state pairs (AT-FR-SM-01: listed
transitions commit in some INV-01..06-consistent world with guards holding; every other pair is refused and a
`request.rejected` event is logged); run machine illegal edges (AT-FR-SM-02); run creation, resume, restart and refusal;
attempt limit (AT-FR-SM-04 part; routing by failure class is D's S1.9.5); every FAILED_TERMINAL cause (T10 x3, T15,
T21) escalates and blocks dependants (AT-FR-SM-06); runtime exclusion; rebuild equals live. Mutations: non-transitive
blocking fails 10, always-resumable fails 8, no exclusion fails 2.

Open: T14 backoff timing (LLD C03.4: min(2^attempt x 30 s, 15 min), full jitter) in the scheduler; restart from a
checkpoint needs S1.3.1. Composition: the integration composition root registers `TaskRunEffects().effects()` and
`.guards()` (replaces the flow test's `create_run` stand-in).
