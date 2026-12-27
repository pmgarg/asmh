# Setup A: encrypted volumes on the runner (NFR-PR-01..04, NFR-PR-07)

Owner decision list 2026-12-23, "Setup A (owner runs)". You run this on the computer that runs the paid trials,
**DESKTOP-OTPPC3L** (WSL2, Ubuntu 24.04).
The builder wrote the script and never runs it, never sees a passphrase and never touches the key it creates.

## What it makes

| Volume | Container file (LUKS2, file-backed) | Mounted at | Holds |
|---|---|---|---|
| 1 `asmh-data` | `/var/lib/asmh-volumes/asmh-data.luks` (20G) | `/srv/asmh/data` | data, backups, drills, evidence, artifacts, logs, tmp, run-state |
| 2 `asmh-custody` | `/var/lib/asmh-volumes/asmh-custody.luks` (64M) | `/srv/asmh/custody` | `kms/` (the KMS custodian target) and two keys (32 random bytes each, 0600): `kms-custodian.key` seals the KMS copies, `kms-wrapping.key` wraps the project keys in the KMS file on volume 1 |

It also writes the data-protection file `~RUNNER/.config/asmh/data-protection.json` (0600, owned by the runner user,
outside the checkout), in the format `asmh-data-protection-deployment/1` that `asmh/evals/deployment.py` reads
(`data_protection_config_problems`): `operations_project`, `data_root`, `backups_root`, `drills_root`, `evidence_root`,
`artifacts_root`, `logs_dir`, `temp_dir`, `kms_custody_root`, `kms_custodian_key_file`,
`kms_master_key_file`. What you add yourself, such as `retention_days`, stays when `setup` runs again. Every directory is 0700 and
owned by the runner user, except the tops of the two volumes: they are root's (1771), because the services keep directories of their own
there, the signer and the broker on the custody volume, the verification controller on the data volume (`tools/setup_zones.md`).
The custody volume is a separate dm-crypt device, as the plane requires for the KMS key backup
(`ControlPlane.compose_data_protection` refuses a custodian target inside the data, backups or drills).

## Passphrases

`cryptsetup` itself asks for each passphrase on the terminal (not echoed). The script has no option that takes a
passphrase or a key and refuses any argument that looks like one; it refuses to run `setup` or `open` without an
interactive terminal. Use two **different** passphrases and keep them in your password manager, the custody one
separately. Without the custody volume no content opens any more, also not from a backup: the wrapping key is only there and in
your recovery copy. So make the recovery copy right after the setup (`tools/restore.md`, "The recovery copy of the keys").

A deployment that was set up before 27 December 2026 has no `kms-wrapping.key`. Run `setup` once more: it keeps the volumes and the
custodian key, makes the missing key and adds it to the file. The next trial wraps the existing project keys with it.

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

## If dm-crypt is missing (WSL2)

The script prints the kernel (`uname -r`) and stops before changing anything when the kernel has no dm-crypt, no
device-mapper control device or no loop devices. Try `wsl --update` and `wsl --shutdown` in Windows PowerShell; if the
WSL2 kernel still lacks it, use a WSL2 kernel built with `CONFIG_DM_CRYPT` and `CONFIG_BLK_DEV_LOOP` (`kernel=` in
`%UserProfile%\.wslconfig`), or another host. A directory that is not on dm-crypt never counts as encrypted.

## What stays open after this

The rows NFR-PR-01..04 and NFR-PR-07 stay BLOCKED on OWNER until the volumes exist, `verify` passes there and a run
composes data protection from this file; whole-state rollback still needs the external-anchor CR (known item K1).
