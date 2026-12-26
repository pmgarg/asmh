# Backups and restore on the runner (NFR-PR-07)

What is kept, on the backup volume of the data-protection file (`backups_root`):

* a full backup every day (`backup-...`): the trial's state store with its event log, the protected data, all evidence,
  artifacts and protected tests. Seven are kept per trial store.
* `shipped/<log>.sqlite`: every event of a trial's log, copied within a fraction of a second after it is committed.

The keys are not there. They are at the KMS custodian (`kms_custody_root`), encrypted with the custodian key.

## The standing job

While a trial runs, it does its own backups, drill and retention. For finished and idle trials the timer below does it.
It skips a trial that is running. Both volumes must be open (`tools/setup_data_protection.md`).

`~/.config/systemd/user/asmh-data-protection.service`

```ini
[Service]
Type=oneshot
EnvironmentFile=%h/actions-runner/.env
WorkingDirectory=%h/actions-runner/_work/asmh/asmh
ExecStart=/usr/bin/env python3 tools/data_protection_job.py run
```

`~/.config/systemd/user/asmh-data-protection.timer`

```ini
[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload && systemctl --user enable --now asmh-data-protection.timer
loginctl enable-linger "$USER"          # so it also runs while you are not logged in
systemctl --user status asmh-data-protection.service     # failed = a store was refused or a job failed; the reason is there
```

Hourly is only how often it looks. A backup is still made once a day and the restore drill once a month.
A retention deletion needs the signing service of the lifecycle manager (`--signer DIR`); without it the job
`data_lifecycle` fails when something is due for deletion, and nothing is deleted.

## Restore after a loss

1. Stop the runner service. Nothing may write to the stores while you restore.
2. Open the backup and custody volumes, and set `ASMH_DATA_PROTECTION_CONFIG`.
3. `python3 tools/data_protection_job.py backups` lists the backups. `log` tells the trials apart. Take the last one of
   the log you need.
4. `python3 tools/data_protection_job.py restore --backup backup-... --to /srv/asmh/data/restored`. The target must be
   empty and on an encrypted volume. The command checks every file, the event chain, and that the content opens with the
   custodian's keys. If anything does not verify it says so and ends with 1: do not use the result, take the backup before.
5. Look at `restore.json` in the target: `events_shipped` events after the backup are included, and `newest_event` is
   the last moment that was saved. Evidence made after the backup is not in it. The gates that need it say so, and the
   verification has to run again.
6. Move the old directories aside (do not delete them), and put the restored ones in their place:

| Restored | Goes to |
|---|---|
| `state.db` | `<state root>/<trial>/trial.db` (remove a `trial.db-wal` and `trial.db-shm` of the old store) |
| `data/` | `data_root` |
| `trees/evidence/` | `evidence_root` |
| `trees/artifacts/` | `artifacts_root` |
| `trees/protected_tests/` | the trial's protected test directory |

7. The trial's signed log anchor (`<trial>/log-anchor`, and its witness beside the runner key) is not in the backup,
   on purpose: whoever can write the backups must not be able to make an older log look current. If the anchor is
   still there and is not ahead of the restored log, the trial starts. Otherwise the plane stays read-only until the owner
   signs a LOG_ANCHOR_RECOVERY authorization for exactly this store. A development trial accepts none: begin a new trial.
8. Start the runner service, then `python3 tools/data_protection_job.py run` once, and check that it ends with 0.
