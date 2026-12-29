# Backups and restore on the runner (NFR-PR-07)

What is kept, on the backup volume of the data-protection file (`backups_root`):

* a full backup every day (`backup-...`): the trial's state store with its event log, the protected data, all evidence,
  artifacts and protected tests. Seven are kept per trial store.
* `shipped/<log>.sqlite`: every event of a trial's log, copied within a fraction of a second after it is committed.

The keys are not there. They are at the KMS custodian (`kms_custody_root`), encrypted with the custodian key.

What the signer, the broker and the verification controller keep is not there either, because the runner's user cannot read it. It is only in
the backup that you take away (next section).

## Before a paid run: the copy of the keys, and the backup away from the computer

**This section is your choice; no run waits for it (CR-0106).** The report of each run says in one line whether a recovery was tried and when. Without it,
what is on the computer (trials, evidence, signing keys) is lost with its disk.

Two keys on the custody volume open everything: `kms-wrapping.key` (the project keys in the KMS file) and `kms-custodian.key` (the
KMS copies). Both volumes are files on one disk. Only this brings them back after its loss:

* the custody volume opens with a passphrase of its own (`setup` checks it), which you know and which is not stored on the computer;
* the runner's user never had the two keys: they are made for the signer's user, whose service uses them for the runner
  (`tools/setup_zones.md`, section 4, which comes before step 2);
* you have a copy of the two keys away from the computer;
* you have a backup away from the computer, not older than seven days;
* you restored a trial from these two things alone, and signed that you did.

The second holds for every protected and paid run in any case. Do the rest once, and the steps from 3 on again when the backup is older than
seven days. The commands need `sudo`, because the
keys are the signer's. `$JOB` in this guide is the tool in root's own copy of the code (`tools/setup_zones.md`, section 2); set it once in the
terminal:

```bash
cd / && JOB="/opt/asmh-zones/venv/bin/python -I -B /opt/asmh-zones/src/tools/data_protection_job.py"
```

**Where you type a passphrase.** Only in root's own terminal. Open it from Windows, in PowerShell: `wsl -d Ubuntu -u root`. A program of the runner's
user can read what is typed in that user's own terminal, with `sudo` too, so the commands that ask for a passphrase refuse it there. In root's terminal the
commands of this guide work as they stand. Type the passphrase; do not copy it, because Remote Desktop may share the clipboard. Keep it in your password manager on
another device, never beside the backup.

Never run a command with `sudo` from another checkout, also not from the runner's: every program of the runner's user can change a file there,
and with your next command it would be root and have the keys. The tools refuse that. Which two files the keys are, root takes from
`/etc/asmh/zones.json`; when the data-protection file names others, the tool stops and says so. Give the data-protection file with `--config`, with its
whole path. As soon as the tool has read the two keys it goes on as the runner's user, so that user must be able to write to the drive.

1. Have one trial without provider calls run on the deployment, so that there is a backup with evidence to restore.
2. The copy of the keys: `sudo $JOB recovery-copy --config CONFIG --to /mnt/usb/asmh-recovery.json`. It
   asks for a new passphrase of at least 16 characters. The file must not be on the two volumes. Keep the passphrase in your password
   manager, not with the copy.
3. The backup, onto a drive that you take away (or to your Mac, see below, which does steps 2 to 7 in one go): `sudo $JOB away-backup --config CONFIG --to /mnt/usb`. It
   makes one sealed file with the newest backup of every trial and removes the older ones of this deployment there. Once `tools/setup_zones.md`
   was done, the file also holds what the three services keep, so make it after that setup, and while no trial and no daily job runs: the
   services may run, but when they write meanwhile the command says so and makes nothing. Its answer counts their files; a file it does not
   know is named under `not_in_it`.
4. Try both: `sudo $JOB recovery-demo --config CONFIG --copy /mnt/usb/asmh-recovery.json
   --away /mnt/usb/asmh-away-backup-....bin` (in one line). It restores a trial with its evidence from the two files alone, opens the
   ledgers, protected tests, signature log and books of the three services from them, deletes the results again, and writes
   `key-recovery.json` beside the data-protection file.
5. Take the drive away from the computer. Keep the copy of the keys and the backup in two places if you can: together they open everything
   for somebody who also has the passphrase.
6. On your own machine, with `key-recovery.json` copied there, sign it (the command is in one line):
   `python tools/reviewer_cli.py owner-operation --capability KEY_RECOVERY --operation attest --project OPERATIONS_PROJECT
   --status key-recovery.json --target kept="USB stick, safe at home" --target backup_kept="USB drive, at the office"
   --target custody_passphrase=own --target older_backups=destroyed --ref REF --credential-file PATH --out key-recovery.signed.json`
   `older_backups=destroyed` says that every backup from before this one is destroyed, and every copy of it, wherever it was. The command of step 3
   removed only what lay on that drive. When one may still exist, say `older_backups=kept`.
7. Put `key-recovery.signed.json` beside the data-protection file on the runner.

WSL: a drive letter of Windows is no place for step 2 to 4 unless you mount that drive (`sudo mkdir -p /mnt/usb && sudo mount -t drvfs E: /mnt/usb`).
On Linux a drive with a Linux file system may belong to root: then make a directory for the runner's user on it and use that.
`C:` is the same disk as the two volumes: the command cannot see that, so do not use it.
Another drive of the same computer does not count either.

### The Mac keeps them

Another computer of yours may keep the copy of the keys and the backup when all of this holds: its disk is encrypted (FileVault), it shares no folder
with this computer, this computer has no login to it, and the passphrase is not kept there beside the files. Then this replaces steps 2 to 7, also every later time.
The daily job and the runner are stopped meanwhile, the three services run.

1. **Windows, on this computer:** PowerShell "as administrator" (not the Ubuntu window). In one line:

   ```powershell
   & ([scriptblock]::Create((wsl -d Ubuntu -u root cat /opt/asmh-zones/src/tools/recovery_transfer.ps1 | Out-String)))
   ```

   For a later backup, when the Mac has the copy of the keys already, put ` -Later` at the end of the line. Remote Desktop closes once so that it shares neither a folder nor the
   clipboard; connect again. Then it asks for the passphrase, makes the files and shows a command, a fingerprint and a password.
2. **Mac, Terminal**, with the code at the same commit in `~/asmh-sign`: the command that Windows shows. Answer `yes` only when the fingerprint is the same on both,
   type the password, and later answer its questions and sign.
3. In between Windows asks for the passphrase of the copy once more, for the try-out. Wait there for `ALL DONE` and `CLOSED`.

What it does (`tools/recovery_transfer.py`): OpenSSH, opened by the Mac, with a key and a password for this one time and an account that sees one folder and has no
shell. Windows lets only the Mac's address through. The files lie on this computer in memory only. Both sides compare the digests, and what is tried is what came back from the
Mac. At its end, also when you break it off, the server, the account, the folder and the way through Windows are taken away. Folders of the Mac
stay unshared with Remote Desktop for good (a policy of Windows, `fDisableCdm`). The clipboard is shared again at your next connection.

If this computer was switched off in the middle, start it once more: it takes away what was left first.

**Why seven days, and what a deletion waits for.** The backup holds the keys of the content as it was. What is deleted later on the computer could
still be opened with it. So no signed proof of a deletion is written while such a backup may exist. The job then says `proofs_waiting`, with the names of
the backups: the content is gone from this computer, and nobody says yet that it is gone everywhere. When you make the next backup, destroy
the older ones and every copy of them, and sign `older_backups=destroyed`; the next run of the job writes the proofs. A backup that is older than
seven days and that a proof waits for is a failure of the data protection check until you do. When you stop making new ones, make a last one,
sign for the older ones, and destroy the last one after seven days too. Backups made before 28 December 2026 are in no list: destroy all of them when you
make the first one with this version.

The copy of the keys holds the two wrapping keys only, no project key.

### Keys from before the services

Until 27 December 2026 the setup made the two keys as the runner's user. Such keys are not used any more: `tools/setup_zones.md`, section 4,
makes new ones for the signer's user, with no trial and no daily job running, and puts every project key and every key copy under them. A copy of the old keys
opens none of that. So make the copy of the keys, the backup, the try-out and the signature again afterwards, and then delete every old
copy and every old backup. Until the new copy exists, the custody volume is the only place of the new keys: make it at once.

### The custody volume is lost

1. Stop the runner service. Set the custody volume up again: move the broken container file away and run
   `sudo /opt/asmh-zones/src/tools/setup_data_protection.sh setup --user RUNNER`. It makes the volume and says that the keys are missing.
2. `sudo $JOB recover-keys --config CONFIG --copy FILE` writes the two keys, as files of the signer's user. A key that is there is
   never replaced. Do not run `setup_zones.py wrapping-keys` before this: new keys would open nothing (it refuses while it sees the KMS file).
   When the answer says that the keys are files of the runner's user, the copy is from before `wrapping-keys`: that user had these keys once, so
   they are not used as they are. After the loss of the whole disk put the KMS copies back first (the last section below, steps 2 and 3).
   Then run `wrapping-keys`, which makes new keys and puts everything under them, and make a new copy of the keys and a new backup.
3. The signer's records, the broker's books and the controller's `seal.key` were on that volume too: put them back as the next section says,
   then name the two keys (`tools/setup_zones.md`, section 4). Then `tools/setup_data_protection.sh verify`.
4. Start the runner service and run `.venv/bin/python tools/data_protection_job.py run --signer-zone /srv/asmh/custody/signer`. It makes a new
   signing key; the old proofs of deletion stay bound in the logs, but their signature can no longer be checked. The KMS copies on the lost volume are
   gone; this makes new ones from the KMS file on the data volume.

### What the signer, the broker and the verification controller keep is lost

For the loss of one service's directory, of a volume, or of the disk. You need the copy of the keys and the newest backup from the drive.

1. Stop the runner service and the three services: `sudo python3 /opt/asmh-zones/src/tools/setup_zones.py stop`. After the loss of the whole disk
   do `tools/setup_zones.md`, sections 1 and 2, first (`install`), and do not start the services yet.
2. A directory that is there but damaged: move it away as a whole, for example
   `sudo mv /srv/asmh/custody/asmh-signer /srv/asmh/custody/asmh-signer.old`. The next command never replaces what is there.
3. Look into the provider's console: what was spent since the backup was made? Then, with that number of US dollars for `N` (0 for nothing):
   `sudo $JOB restore-services --config CONFIG --copy KEYS --away BACKUP --spent-since N`. What was deleted since the backup does not come back: the command
   takes it from the records of the verification controller's service. When these are lost too, or older than the backup, it stops and asks for the statement that
   you sign (the section below); one statement counts for this command and for `unpack-away`. Protected tests that are past their retention period do not come back, unless
   the statement names a legal hold on their project. Each service that has nothing gets its files
   back; the others are named as not touched. It says how many files came back and how many new signing keys were made. When it is cut off,
   run it again; until it is through, that service does not start. A trial that had a paid session open when the backup was made has `N` counted for its
   own budget too, because that session may have spent it; when nothing is left of it then, begin a new trial under a new reservation.
4. `install` again with the same `N` and `M` as before (`tools/setup_zones.md`, section 2), which makes the rest: directories, images. Then the provider's
   key, when the broker's directory was lost (section 3), the two wrapping keys (section 4) when the custody volume was, and `start` and `check`.
5. The restored files do not know what you ordered after the backup was made. The destruction or revocation of a project's keys is carried out
   there again by the next daily job of the trial whose log has it: start the job once by hand. Until then the data protection check names the
   project. When the order is older than 30 days, sign it once more. Give again yourself: the reinstatement of a project's keys, which the check
   names too, because your old order is not in force any more; a revocation of evidence (all three with `tools/reviewer_cli.py
   owner-operation`); a key or a reservation that you revoked with `setup_zones.py revoke`, when `/etc/asmh/zones.json` was lost or is older; a project's retirement; a revoked signing key when the answer says that the register's public copy is
   "not there", and a suite or a QA decision (`tools/setup_zones.md`, section 5).
6. Make a new backup, try it and sign ("Before a paid run", from step 3). When all works, delete what you moved away.

**What does not come back.** The signer's private keys are in no backup, on purpose: they never leave the signer. The command makes a new key for
each one that was in use. What the old ones signed can still be checked, because the register with their public halves comes back. What the services
wrote after the backup is gone, up to seven days: protected tests, outcomes, signatures. A trial that worked in that time, or that was
interrupted when the signer's keys were lost, may be refused when it goes on; then begin a new one.

### The whole disk is lost

You need the copy of the keys and the newest backup from the drive. The loss of the data volume alone is the same, because the daily backups lie on
it: then the two keys are still there, and of step 1 only `setup` is needed.

1. Set the computer up again (`tools/setup_data_protection.md`), with `--operations-project` as in the old data-protection file. Its id is also
   in the first line of the backup file. Then `tools/setup_zones.md`, sections 1 and 2 (`install`), without starting the services, because the
   keys come back as the signer's; then step 2 of "The custody volume is lost". Not section 4 yet.
2. `sudo $JOB unpack-away --config CONFIG --copy KEYS --away BACKUP --to /srv/asmh/data/away` unpacks the
   drive's file onto the data volume, for the runner's user. **What you deleted after that backup must not come back**, and after the loss of the disk only
   you know it. So the command stops, shows the backup's digest and asks for the statement that you sign (the next section); then run it again with
   `--reconciliation FILE`. The answer lists what it left out. Sign those orders once more when the trials are back, because their log does not know them.
3. Move `away/backups/*` into `backups_root` and `away/kms/*` into `kms_custody_root`, and delete `away`. Then go on with "Restore after a loss" below.
4. Put back what the three services keep (the section before this one).

What was written after that backup is gone, so the loss of the disk or of the data volume can cost up to seven days. The loss of the custody volume
costs nothing of the trials' stores; of what the services kept there it costs the same up to seven days.

### The statement that you sign

A restoration first establishes what was deleted, revoked or put under a legal hold until now. The verification controller's service keeps that in records of its own,
which the runner's user cannot write. They count only when they are the last ones and were there, without a gap, before the backup was made. That the computer's other key
records name the backup is not enough: an older copy of them does too. When the service's records do not count, nothing is restored, and the refused command shows what to sign, with the
project and the digest of the backup filled in. **On your own machine**, in one line:

`python tools/reviewer_cli.py owner-operation --capability KEY_RECOVERY --operation reconcile --project OPERATIONS_PROJECT --target backup=sha256:DIGEST
--target deleted=none --target revoked=none --target held=none --ref REF --credential-file PATH --out reconciliation.signed.json`

Instead of `none` name the project ids, with a comma between them: `deleted`, the projects you ordered to be crypto-shredded; `revoked`, those whose keys you revoked; `held`, those
under a legal hold of yours. Look into your own files with signed operations, not only into your memory. It counts for this one backup and for 24 hours. Then the same command again
with `--reconciliation reconciliation.signed.json`.

**Sign it also when nobody asks, after you put the whole computer or both volumes back from an image** (a copy of the virtual disk, `wsl --import`, a restore point): then all records are
equally old, agree with each other, and no program can see it.

## The standing job

While a trial runs, it does its own backups, drill and retention, and the timer below skips it. For the others the timer does:

* a finished trial: backup, drill, retention, and the owner's signed files.
* a trial that waits for a person, was stopped or was killed: a copy of its store when something is new, retention, and your signed legal
  holds and releases. Its store is written to only for these. Your other signed files for it wait and are named; the unit then ends as
  failed until the trial goes on.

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
* A signed legal hold keeps it. Your signature counts for at most 24 hours, so the next run after you put the file into
  `owner-operations/` applies it, also for a trial that waits and long before anything is deleted; a release too. While one of them cannot be applied, for
  example because its hours are over or it is only partly copied, nothing is deleted and the job says which file it is: sign it again or take it away.
* A trial that waits for you, was stopped or was killed is treated the same: what is past its period is deleted, also when nobody ever
  resumes it. A resume still works afterwards, without the deleted content. The job then says that the archive has a new entry: sign a new
  archive checkpoint before you resume that trial. A hold or a release that was applied to such a trial needs the same.
* All periods count by this computer's clock, and only while it is synchronised (next section). Without that nothing is deleted, every run
  fails and says so, and a paid trial does not start. What a trial without provider calls writes meanwhile has no date that counts: its
  period begins with the first run that finds the clock right (`undated_content`, no failure).
* Using a project does not make a period longer: its specification, its audit records and its protected tests end too, a year (or what the file says) after
  the day on which they were written, also while a trial works with them. The job names them 30 days before (`ends_soon`). If you need them longer, sign a legal hold
  on that class or project before that day; QA can register a protected test again.
* Each deletion ends with a signed proof, once no copy of the key can exist any more: see "Why seven days" above (`proofs_waiting`). Once the signer runs as a service of its own (`tools/setup_zones.md`), take `--signer-zone ...` out
  of the timer's command: the job then uses that service. If the signing service does not start, nothing is deleted; the backups, drills and
  checks still run, and the job ends with a failure that says why.
* The verification controller keeps protected tests, product copies and outcomes in a store of its own. Once it is set up
  (`tools/setup_zones.md`), the job asks it to end the same periods there and binds its receipt in the signed proof. If that service does not
  run, no key is destroyed, the job fails and says so; the next run does it. The service writes each deletion down before the key is destroyed. The service ends nothing before the period is over by its own clock.

## The clock

`timedatectl` must say "System clock synchronized: yes". `tools/setup_data_protection.sh verify` asks the same.

* Linux: `sudo timedatectl set-ntp true`, then look again after a minute.
* WSL2: that command changes nothing, because WSL sets the clock itself, from the clock of Windows. When it says "no", in this order, with a
  look at `timedatectl` after each:
  1. in Windows PowerShell `wsl --update`, then `wsl --shutdown`; start Ubuntu again and open the volumes;
  2. in `%UserProfile%\.wslconfig` take out a line `guiApplications=false`; a kernel of your own (`kernel=`) needs `CONFIG_PTP_1588_CLOCK`;
     `wsl --shutdown` again;
  3. `sudo apt install chrony`, set `SYNC_IN_CONTAINER="yes"` in `/etc/default/chrony`, `sudo systemctl restart chrony`.

On WSL2 with steps 1 and 2 "synchronised" means "the same as Windows": keep "Set time automatically" on in Windows. A computer that slept may
show an old time for a moment after it wakes up; a running trial notices the correction and counts what it wrote before from then on.

## Restore after a loss

The commands run in `~/asmh-data-protection` (above).

1. Stop the runner service. Nothing may write to the stores while you restore.
2. Open the backup and custody volumes, and set `ASMH_DATA_PROTECTION_CONFIG`.
3. `.venv/bin/python tools/data_protection_job.py backups` lists the backups. `log` tells the trials apart. Take the last one of
   the log you need.
4. `sudo $JOB restore --config CONFIG --backup backup-... --to /srv/asmh/data/restored`. The target must be
   empty and on an encrypted volume. The command checks every file, the event chain, and that the state, the newest evidence and
   artifacts open with the custodian's keys. (`sudo` because the keys are the signer's; the result belongs to the runner's user.) What was deleted, or is past its retention period now, does not
   come back: `restore.json` names it (`left_out`, `ended`). A legal hold keeps its content. When the service's records do not cover this backup, the command asks for
   "The statement that you sign" (above). The command needs a synchronised clock ("The clock"). If anything does not verify it says so and ends with 1: take the backup before. Lines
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
