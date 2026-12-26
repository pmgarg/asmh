# Setup A: encrypted volumes on the runner (NFR-PR-01..04, NFR-PR-07)

Owner decision list 2026-12-23, "Setup A (owner runs)". You run this on the runner **pmgarg** (WSL2, Ubuntu 24.04).
The builder wrote the script and never runs it, never sees a passphrase and never touches the key it creates.

## What it makes

| Volume | Container file (LUKS2, file-backed) | Mounted at | Holds |
|---|---|---|---|
| 1 `asmh-data` | `/var/lib/asmh-volumes/asmh-data.luks` (20G) | `/srv/asmh/data` | data, backups, drills, evidence, artifacts, logs, tmp, run-state |
| 2 `asmh-custody` | `/var/lib/asmh-volumes/asmh-custody.luks` (64M) | `/srv/asmh/custody` | `kms/` (the KMS custodian target) and `kms-custodian.key` (32 random bytes, 0600) |

It also writes the data-protection file `~RUNNER/.config/asmh/data-protection.json` (0600, owned by the runner user,
outside the checkout), in the format `asmh-data-protection-deployment/1` that `asmh/evals/deployment.py` reads
(`data_protection_config_problems`): `operations_project`, `data_root`, `backups_root`, `drills_root`, `evidence_root`,
`artifacts_root`, `logs_dir`, `temp_dir`, `kms_custody_root`, `kms_custodian_key_file`. Every directory is 0700 and
owned by the runner user. The custody volume is a separate dm-crypt device, as the plane requires for the KMS key
backup (`ControlPlane.compose_data_protection` refuses a custodian target inside the data, backups or drills).

## Passphrases

`cryptsetup` itself asks for each passphrase on the terminal (not echoed). The script has no option that takes a
passphrase or a key and refuses any argument that looks like one; it refuses to run `setup` or `open` without an
interactive terminal. Use two **different** passphrases and keep them in your password manager, the custody one
separately: losing it loses the KMS key backup; losing both loses every backup.

## Steps

```bash
cd ~/actions-runner/_work/asmh/asmh          # or any checkout of pmgarg/asmh on the runner
uname -r                                     # the script checks dm-crypt itself and stops with a message if absent
sudo tools/setup_data_protection.sh selftest                       # optional: dm-crypt end to end on a throwaway
                                             # 32M container (type any throwaway passphrase); deleted after
sudo tools/setup_data_protection.sh setup --dry-run --user RUNNER   # shows every step, changes nothing
sudo tools/setup_data_protection.sh setup --user RUNNER             # type YES and each passphrase when asked
```

Then, in the runner service's environment (the GitHub runner's `.env` file in its install directory, or the profile
of the runner user), and restart the runner service:

```
ASMH_DATA_PROTECTION_CONFIG=/home/RUNNER/.config/asmh/data-protection.json
ASMH_RUN_STATE_ROOT=/srv/asmh/data/run-state
TMPDIR=/srv/asmh/data/tmp
```

Check, as the runner user (no root; uses the repo's own loader and the kernel's dm device tree):

```bash
tools/setup_data_protection.sh verify
```

`VERIFY PASS` is required. After every reboot or `wsl --shutdown` the volumes are locked again:
`sudo tools/setup_data_protection.sh open --user RUNNER` (asks both passphrases). `close` unmounts and locks them.

Running `setup` again is safe: existing containers, file systems, mounts, the key and the operations project are
kept; an existing file that is not a LUKS container stops the script.

## Standing maintenance

Backups, key backups, retention, the restore drill and the protection check have to run also when no trial runs. One
command does what is due and ends; a timer of the runner user calls it (no daemon, no root):

```bash
python -m asmh.evals.data_protection_ops run         # JSON report; exit 1 when a job failed or something is wrong
python -m asmh.evals.data_protection_ops list        # the backups on disk
```

Example, hourly, with cron (`crontab -e` of the runner user; the two variables as in the runner's `.env`):

```
17 * * * * cd /path/to/asmh && ASMH_DATA_PROTECTION_CONFIG=... ASMH_RUN_STATE_ROOT=... .venv/bin/python -m asmh.evals.data_protection_ops run >> ~/asmh-data-protection.log 2>&1
```

While a process of the harness runs, each committed event is also copied to `<backups_root>/event-log` within a moment
(NFR-PR-07: RPO 60 s for the event log, 24 h for files). The report names `separate_volume: false` when `backups_root` is on
the same volume as the live data: such a backup does not survive the loss of that volume. Put `backups_root` on another disk.

## Restore

```bash
python -m asmh.evals.data_protection_ops restore --to /srv/asmh/data/restore-1     # newest backup; --backup NAME for another
```

It restores the state stores up to the last shipped event, the evidence, the artifacts and the keys into the NEW directory,
proves them, and prints `put_back`: where each part belongs. It never overwrites live files. With `ok: true`: stop the
runner, move the old files aside, move the parts to the printed places, start the runner. Keep the restore directory on an
encrypted volume (it holds the project keys) and delete it when done.

## Retention periods

Optional key of the deployment file: `"retention_days": {"*": {"PROMPT_TRACE": 90}, "prj_...": {"PROMPT_TRACE": 30}}` (whole
days, per data class, for one project or for all; without it the built-in defaults of `asmh/security/privacy.py` apply). Today
the periods are applied to the protected record store only. The state store, artifacts, evidence and logs have no expiry yet
(review finding SEC-01, a change request); every report names them under `retention_not_enforced`.

## Legal holds and project keys

A legal hold, its release, and the revocation, reinstatement or shred of a project's key are done only on the owner's signed
authorization. Once: the owner's public key is registered with role `owner` in `governance/policies/policy-signers.json`
(`tools/policy_sign.md`, section 1; today that register holds no owner key), and the deployment file gets
`"policy_signer_register": "/home/RUNNER/.config/asmh/policy-signers.json"`, a copy of that file from the protected
governance ref, outside every checkout. Then, each time:

```bash
# on the runner: what is to be signed (--state trial-NAME for a kept trial's project; default: the operations plane)
python -m asmh.evals.data_protection_ops owner-request --operation hold --project prj_... --scope class:SPEC --reason "case 7" > request.json
# on the owner's own machine: shows it, asks for the phrase, signs (valid at most 24 hours, single use)
python3 tools/policy_sign.py authorize-data --request request.json --principal NAME --decision-ref REF --key ~/asmh-keys/cosign.key --out signed.json
# on the runner
python -m asmh.evals.data_protection_ops owner-apply --authorization signed.json
```

Operations: `hold`, `release_hold` (with `--scope`: a protected record's id or `class:<DATA_CLASS>`), `revoke`, `reinstate`,
`shred`. A hold covers the protected store on every plane of the deployment; it is released on the plane that placed it. A shred
also needs the lifecycle manager's signing service for its deletion proof, which this command does not compose yet: it refuses.

## If dm-crypt is missing (WSL2)

The script prints the kernel (`uname -r`) and stops before changing anything when the kernel has no dm-crypt, no
device-mapper control device or no loop devices. Try `wsl --update` and `wsl --shutdown` in Windows PowerShell; if the
WSL2 kernel still lacks it, use a WSL2 kernel built with `CONFIG_DM_CRYPT` and `CONFIG_BLK_DEV_LOOP` (`kernel=` in
`%UserProfile%\.wslconfig`), or another host. A directory that is not on dm-crypt never counts as encrypted.

## What stays open after this

The rows NFR-PR-01..04 and NFR-PR-07 stay BLOCKED on OWNER until the volumes exist, `verify` passes on pmgarg and a run
composes data protection from this file; whole-state rollback still needs the external-anchor CR (known item K1).
