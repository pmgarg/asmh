# Workstream A batch 15: checkpoints with shadow Git refs and last-good tagging (S1.3.1); S1.3.5 restart source

Branch phase1/ws-a-core. Requirements FR-CP-04, FR-VR-09 (S1.3.1), FR-SM-11 (S1.3.5); LLD C02.4. Status IMPLEMENTED
(component evidence, `evidence_scope` COMPONENT); not CANDIDATE_READY until the push CI run of the commit is recorded.

* `asmh/core/checkpoints.py` Checkpoints:
  * `write(run_id=..)` snapshots the run's Git work tree (tracked, modified, untracked; ignored files excepted) to
    `refs/asmh/checkpoints/<run>/<seq>` through a private index; HEAD, branches, the real index and the work tree are
    untouched. Records `record:checkpoint` {seq, workspace_commit, workspace_snapshot_digest (sha256 over the sorted
    path/mode/blob listing), context_bundle_digest, budget_snapshot, event_seq, task_version, run_version,
    adapter_resume_token?} and advances the run's `checkpoint_seq` in the same transaction.
  * `write(task_id=.., verification={completed_levels, evidence_ids})`: the VERIFICATION checkpoint of a VERIFYING task.
  * K2 guard `checkpoint_current` (T07): the latest checkpoint of the current run (RUNNING) or of the verification
    job (VERIFYING) carries the current task and run versions.
  * `tag_last_good(task)` (outbox effect checkpoint.tag_last_good, T12): SUCCEEDED tasks only; the latest RUN
    checkpoint becomes `refs/asmh/last-good/<task>` and `record:last_good`; idempotent.
  * `restore(checkpoint, into)`: only into an empty directory; refused unless the restored files' digest equals the
    recorded one (symlinks and executable bits included).
* S1.3.5: with A01 (batch 13) RESTART runs now start from a real checkpoint_seq; status IMPLEMENTED.

Tests: tests/dev/test_checkpoints.py (16, both stores). Mutations: no version check fails 2, `add -u` (untracked
files lost) fails 8, no restore digest check fails 2.

Integration pending (ledger): compose checkpoint_current and the tag_last_good handler; the runtime path writes RUN
checkpoints at each task transition and every N tool calls; D writes VERIFICATION checkpoints; the FR-VR-09
regression path (restore last-good, block dependants).
