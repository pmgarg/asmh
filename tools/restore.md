# Backups and restore on the runner (NFR-PR-07)

What is kept, on the backup volume of the data-protection file (`backups_root`):

* a full backup every day (`backup-...`): the trial's state store with its event log, the protected data, all evidence,
  artifacts and protected tests. Seven are kept per trial store.
* `shipped/<log>.sqlite`: every event of a trial's log, copied within a fraction of a second after it is committed.

The keys are not there. They are at the KMS custodian (`kms_custody_root`), encrypted with the custodian key.

## The recovery copy of the keys

Two keys on the custody volume open everything: `kms-wrapping.key` (the project keys in the KMS file) and `kms-custodian.key` (the
KMS copies). If that volume is lost without a copy of them, all content is lost. A paid or qualified trial is refused until you
have made a copy, tried it, and signed that you did. Do this once, and again after one of the keys changes.

1. Have one trial without provider calls run on the deployment, so that there is a backup to restore.
2. On the runner, in the checkout, with `ASMH_DATA_PROTECTION_CONFIG` set:
   `.venv/bin/python tools/data_protection_job.py recovery-copy --to ~/asmh-exchange/asmh-recovery.json`. It asks for a new
   passphrase of at least 16 characters. The file must not be on the two volumes. Windows opens the folder (`mkdir -p -m 700
   ~/asmh-exchange`) as `\\wsl.localhost\Ubuntu\home\YOU\asmh-exchange`, also when `/mnt/c` is switched off (`tools/setup_zones.md`).
3. Try it: `.venv/bin/python tools/data_protection_job.py recovery-demo --copy ~/asmh-exchange/asmh-recovery.json`. This restores
   the newest backup with the keys from the copy alone, deletes the result again, and writes `key-recovery.json` beside the
   data-protection file.
4. Move the copy away from this machine, for example to a USB stick in a safe place. Keep the passphrase in your password manager,
   not with the copy. Delete the file on the runner.
5. On your own machine, with `key-recovery.json` copied there, sign it (the command is in one line):
   `python tools/reviewer_cli.py owner-operation --capability KEY_RECOVERY --operation attest --project OPERATIONS_PROJECT
   --status key-recovery.json --target kept="USB stick, safe at home" --ref REF --credential-file PATH --out key-recovery.signed.json`
6. Put `key-recovery.signed.json` beside the data-protection file on the runner.

The copy holds the two wrapping keys only, no project key. A project that was shredded, and content that was deleted at the end of
its period, stay gone.

### The custody volume is lost

1. Stop the runner service. Set the custody volume up again: move the broken container file away and run
   `sudo tools/setup_data_protection.sh setup --user RUNNER`. It makes the volume and stops, because the keys are missing.
2. `.venv/bin/python tools/data_protection_job.py recover-keys --copy FILE` writes the two keys. A key that is there is never replaced.
3. Run `setup` again, then `tools/setup_data_protection.sh verify`.
4. Start the runner service and run `.venv/bin/python tools/data_protection_job.py run --signer-zone /srv/asmh/custody/signer`. It makes a new
   signing key; the old proofs of deletion stay bound in the logs, but their signature can no longer be checked. The KMS copies on the lost volume are
   gone; this makes new ones from the KMS file on the data volume.

If both volumes are lost (they are files on the same disk), the backups are lost too, and the recovery copy alone brings nothing
back. A copy of the backups and of the KMS copies on another machine is not part of this setup.

## The standing job

While a trial runs, it does its own backups, drill and retention, and the timer below skips it. For the others the timer does:

* a finished trial: backup, drill, retention, and the owner's signed files.
* a trial that waits for a person: only a copy of its store, when something is new. Nothing is written into it, because it may be
  resumed. Signed files for it and records past their period are named; the unit then ends as failed until the trial goes on.

Both volumes must be open (`tools/setup_data_protection.md`); while one is closed the job touches nothing and ends as failed.

The job has a checkout of its own, at a commit that you choose. Never use the runner's checkout (`actions-runner/_work/...`): every
workflow run replaces it, so the timer would run whatever was dispatched last.

```bash
git clone https://github.com/pmgarg/asmh.git ~/asmh-data-protection
cd ~/asmh-data-protection
git checkout --detach COMMIT            # a commit of main that has decisions 9 and 10 (the job here)
uv sync --frozen                        # makes .venv, which the unit uses
.venv/bin/python tools/fetch_policy_tools.py    # cosign, which the signing service uses, by its pinned digest
```

After a later change of the data protection is merged, run the last two commands again with the new commit (`git fetch` first). Do
this before trials of that commit run: an older job may not know what the newer trial wrote.

`~/.config/systemd/user/asmh-data-protection.service`

```ini
[Service]
Type=oneshot
EnvironmentFile=%h/actions-runner/.env
WorkingDirectory=%h/asmh-data-protection
ExecStart=%h/asmh-data-protection/.venv/bin/python tools/data_protection_job.py run --signer-zone /srv/asmh/custody/signer
```

`--signer-zone` names a directory on the custody volume (`/srv/asmh/custody` unless you gave `setup` another `--base`). The job starts its
signing service there and ends it again; the first run makes the directory and the key. Without this option nothing is ever deleted.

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
The job `data_lifecycle` deletes what is at the end of its retention period: the content, its key in the KMS file, and that key in
every KMS copy at the custodian. An older backup that is restored afterwards does not open the deleted content.

* A period begins with the day (UTC) something was written, and the content of a day goes during the last day of the period, never
  later while the timer runs. If the machine was off, or a volume was closed, it goes with the first run after that.
* A signed legal hold keeps it. The job applies every hold file in `owner-operations/` first. While one of them cannot be applied, for
  example because its hours are over or it is only partly copied, nothing is deleted and the job says which file it is: sign it again or take it away.
* A trial that waits for you, was stopped or was killed is treated the same: what is past its period is deleted, also when nobody ever
  resumes it. A resume still works afterwards, without the deleted content. The job then says that the archive has a new entry: sign a new
  archive checkpoint before you resume that trial.
* All periods count by this computer's clock, and only while it is synchronised with a time server. `timedatectl` must say
  "System clock synchronized: yes"; if not, `sudo timedatectl set-ntp true`. Without it nothing is deleted, and the job fails and says so.
* The specification and the audit records of a project stay while the project is in use, also past their period. The job says so
  (`kept_because_in_use`). This is no failure.
* Each deletion ends with a signed proof. Once the signer runs as a service of its own (`tools/setup_zones.md`), take `--signer-zone ...` out
  of the timer's command: the job then uses that service. If the signing service does not start, nothing is deleted; the backups, drills and
  checks still run, and the job ends with a failure that says why.

## Restore after a loss

The commands run in `~/asmh-data-protection` (above).

1. Stop the runner service. Nothing may write to the stores while you restore.
2. Open the backup and custody volumes, and set `ASMH_DATA_PROTECTION_CONFIG`.
3. `.venv/bin/python tools/data_protection_job.py backups` lists the backups. `log` tells the trials apart. Take the last one of
   the log you need.
4. `.venv/bin/python tools/data_protection_job.py restore --backup backup-... --to /srv/asmh/data/restored`. The target must be
   empty and on an encrypted volume. The command checks every file, the event chain, and that the state, the newest evidence and
   artifacts open with the custodian's keys. If anything does not verify it says so and ends with 1: take the backup before. Lines
   that begin with `PROBLEM` name evidence or artifacts that are missing or do not open, while the rest is whole.
5. Look at `restore.json` in the target: `events_shipped` events after the backup are included, and `newest_event` is
   the last moment that was saved. Evidence made after the backup is not in it. The gates that need it say so, and the
   verification has to run again.
6. Move the old directories aside (delete them in step 9), and put the restored ones in their place. They are readable for the
   runner user only (0700, files 0600); keep it so, or the protected tests are refused:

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
8. Start the runner service, then `.venv/bin/python tools/data_protection_job.py run --signer-zone /srv/asmh/custody/signer` once. It ends with 0 when the restored trial's
   directory still has its `trial-identity.json`.
9. When that worked, delete the old directories, the old `data_root` with its `kms.sqlite` before all others. That file still holds the
   content keys, and no later deletion reaches it: with it, content could be opened after its proof of deletion was signed.

After the loss of the whole disk it does not: a trial's directory also holds `trial-identity.json` and the product repository
(`w/product.git`), and neither is in the backup. The log, the evidence, the artifacts and the protected tests are back and can be
read, but that trial cannot go on, and the job names its store as refused. Move the restored store out of the state root (keep it)
and begin a new trial.

A restore drill on a long log (some thousand events) takes 15 to 30 seconds, and a write beside it can wait a few seconds.
