# Setup A: encrypted volumes on the runner (NFR-PR-01..04, NFR-PR-07)

Owner decision list 2026-12-23, "Setup A (owner runs)". You run this on the computer that runs the paid trials,
**DESKTOP-OTPPC3L** (WSL2, Ubuntu 24.04).
The builder wrote the script and never runs it and never sees a passphrase. The script makes no key.

## What it makes

| Volume | Container file (LUKS2, file-backed) | Mounted at | Holds |
|---|---|---|---|
| 1 `asmh-data` | `/var/lib/asmh-volumes/asmh-data.luks` (20G) | `/srv/asmh/data` | data, backups, drills, evidence, artifacts, logs, tmp, run-state |
| 2 `asmh-custody` | `/var/lib/asmh-volumes/asmh-custody.luks` (64M) | `/srv/asmh/custody` | `kms/` (the KMS custodian target) and two keys (32 random bytes each, 0600, the signer's user's), which `tools/setup_zones.md`, section 4, makes: `kms-custodian.key` seals the KMS copies, `kms-wrapping.key` wraps the project keys in the KMS file on volume 1 |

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
interactive terminal, and in a terminal of the runner's user, with `sudo` too, because every program of that user could read what you type there. Open root's own from
Windows PowerShell: `wsl -d Ubuntu -u root`. Use two **different** passphrases and keep them in your password manager, the custody one
separately. Without the custody volume no content opens any more, also not from a backup: the wrapping key is only there and in
your recovery copy. So make the recovery copy right after the two keys are made (`tools/setup_zones.md`, section 4).

A deployment that was set up before 27 December 2026 has keys of the runner's user, or no `kms-wrapping.key`. Run `setup` once more: it keeps
the volumes and the keys and adds the missing name to the data-protection file. `tools/setup_zones.md`, section 4, then makes new keys and puts what was under the old
ones under them.

## Steps

Take the script from root's own copy, never from a checkout of the runner's user: every program of that user can change a file there, and
would be root with your next `sudo`. The script refuses a copy that is not root's. `tools/setup_zones.md` uses the same copy later.
What the script makes in the runner's folders it makes as the runner's user.

```bash
sudo git clone https://github.com/pmgarg/asmh /opt/asmh-zones/src        # once: root's own copy of the code
sudo git -C /opt/asmh-zones/src checkout --detach COMMIT
sudo chmod -R go-w /opt/asmh-zones
uname -r                                     # the script checks dm-crypt itself and stops with a message if absent
sudo /opt/asmh-zones/src/tools/setup_data_protection.sh selftest                       # optional: dm-crypt end to end on a throwaway
                                             # 32M container (type any throwaway passphrase); deleted after
sudo /opt/asmh-zones/src/tools/setup_data_protection.sh setup --dry-run --user RUNNER   # shows every step, changes nothing
sudo /opt/asmh-zones/src/tools/setup_data_protection.sh setup --user RUNNER             # in root's own terminal (wsl -d Ubuntu -u root): type YES and each passphrase when asked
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
/opt/asmh-zones/src/tools/setup_data_protection.sh verify --python CHECKOUT/.venv/bin/python
```

`CHECKOUT` is any checkout of the runner's user with its environment; without `--python` it needs `/opt/asmh-zones/venv`, which
`tools/setup_zones.md` makes. `selftest` takes the same option, and runs that Python as the runner's user.

`VERIFY PASS` is required; the lines with `NEXT` say what is still to do, first of all the two keys. After every reboot or `wsl --shutdown` the volumes are locked again:
in root's own terminal `/opt/asmh-zones/src/tools/setup_data_protection.sh open --user RUNNER` (asks both passphrases; it starts the runner's own Docker again, which cannot see a volume that was
mounted after it). `close` unmounts and locks them.

Running `setup` again is safe: existing containers, file systems, mounts, keys and the operations project are
kept; an existing file that is not a LUKS container stops the script, and so does a `data-protection.json` that cannot be read (correct it
by hand: it holds the operations project). A `setup` that was broken off before a volume was finished (a mistyped passphrase, Ctrl-C) is
simply run again: the unfinished container `NAME.luks.new` was never used and is made again. No command makes a file system on a volume
that exists: when none can be read on it, the script stops and says how to repair it.

## If dm-crypt is missing (WSL2)

The script prints the kernel (`uname -r`) and stops before changing anything when the kernel has no dm-crypt, no
device-mapper control device or no loop devices. Try `wsl --update` and `wsl --shutdown` in Windows PowerShell; if the
WSL2 kernel still lacks it, use a WSL2 kernel built with `CONFIG_DM_CRYPT` and `CONFIG_BLK_DEV_LOOP` (`kernel=` in
`%UserProfile%\.wslconfig`), or another host. A directory that is not on dm-crypt never counts as encrypted.

## What stays open after this

The rows NFR-PR-01..04 and NFR-PR-07 stay BLOCKED on OWNER until the volumes exist, `verify` passes there and a run
composes data protection from this file; whole-state rollback still needs the external-anchor CR (known item K1).
