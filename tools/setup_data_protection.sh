#!/usr/bin/env bash
# Setup A (owner decision list 2026-12-23; NFR-PR-01..04, NFR-PR-07): the runner's encrypted volumes and the
# data-protection deployment file that $ASMH_DATA_PROTECTION_CONFIG names (format asmh-data-protection-deployment/1,
# read by asmh/evals/deployment.py data_protection_config_problems). The OWNER runs this on the runner; the builder
# never runs it and never sees a passphrase or a key. Read tools/setup_data_protection.md first.
#
# Run every command that needs root from root's own copy of the code, never from a checkout of the runner's user: who can change
# this file would be root at your next command (V-YBB-01). The script refuses to run as root from a tree that is not root's.
#   sudo git clone https://github.com/pmgarg/asmh /opt/asmh-zones/src      (once; then checkout --detach COMMIT)
#
#   sudo /opt/asmh-zones/src/tools/setup_data_protection.sh setup  [options]
#                                                           create (if absent), unlock and mount both volumes, make the
#                                                           directories, write the config file; it makes no key
#   sudo .../setup_data_protection.sh open     [options]   after a reboot: unlock and mount both volumes
#   sudo .../setup_data_protection.sh close    [options]   unmount and lock both volumes
#   sudo .../setup_data_protection.sh selftest [options]   try dm-crypt end to end on a THROWAWAY 32M container in a
#                                                           temp folder (type any throwaway passphrase; deleted after)
#        .../setup_data_protection.sh verify   [options]   as the runner user: check everything with the repo's own
#                                                           loader and encryption check (no root, changes nothing)
#        .../setup_data_protection.sh print-config [options]   print the config file it would write (no root)
#
# Options (all have defaults):
#   --base DIR                 mount points DIR/data (volume 1) and DIR/custody (volume 2)   [/srv/asmh]
#   --containers DIR           where the two LUKS2 container files live                     [/var/lib/asmh-volumes]
#   --data-size SIZE           size of volume 1 (data, backups, drills, evidence, ...)      [20G]
#   --custody-size SIZE        size of volume 2 (KMS custodian target, two keys)             [64M]
#   --user NAME                the OS user the runner service runs as                       [$SUDO_USER]
#   --config PATH              the data-protection file      [~USER/.config/asmh/data-protection.json]
#   --operations-project ID    prj_<ULID> of the operations project  [kept from an existing config, else new]
#   --python PATH              interpreter for verify, print-config and selftest; never run as root
#                              [REPO/.venv/bin/python, else /opt/asmh-zones/venv/bin/python, else python3]
#   --dry-run                  print every privileged step instead of doing it (no root, no passphrase, no change)
#
# setup and open ask for passphrases, so they work only in root's own terminal, opened from Windows with `wsl -d Ubuntu -u root`; in a
# terminal of the runner's user, with sudo too, a program of that user could read them. There give --user NAME.
#
# Passphrases: cryptsetup itself asks for each volume's passphrase on the terminal (never echoed). There is no option
# that takes a passphrase or a key, and an argument that looks like one is refused. Nothing here logs a passphrase.
# Idempotent: an existing LUKS container, an open mapping, a mounted volume, a file system, the two keys and the
# operations project are kept; an existing file that is NOT a LUKS container is never touched (the script stops).
set -euo pipefail
set +x                                     # never trace: no command line or variable is ever echoed by the shell
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FORMAT="asmh-data-protection-deployment/1"
DATA_NAME="asmh-data"
CUSTODY_NAME="asmh-custody"
KEY_BYTES=32
FOREIGN=('(' '!' -uid 0 -o '!' -type l -perm /022 '!' -perm -1000 ')')

BASE="/srv/asmh"
CONTAINERS="/var/lib/asmh-volumes"
DATA_SIZE="20G"
CUSTODY_SIZE="64M"
RUN_USER="${SUDO_USER:-$(id -un)}"
CONFIG=""
OPS_PROJECT=""
PYTHON=""
DRY_RUN=0
CMD=""

die() { echo "setup_data_protection: $*" >&2; exit 1; }
refuse() { echo "setup_data_protection: REFUSED: $*" >&2; exit 2; }
say() { echo "== $*"; }

usage() { sed -n '2,41p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# ------------------------------------------------------------------------------------------- arguments
refuse_secret_arg() {
  # never print the argument itself: it may be the passphrase
  refuse "a passphrase or key is never given on the command line (cryptsetup asks for it on the terminal); nothing done"
}

need_value() { [ "$#" -ge 2 ] && [ -n "$2" ] || refuse "option $1 needs a value"; }

parse_args() {
  [ "$#" -ge 1 ] || { usage; exit 2; }
  for a in "$@"; do                         # first pass: no secret-looking argument anywhere, whatever its position
    case "$a" in
      -p|-P|--pass*|--pwd*|--secret*|--key|--key=*|--key-file*|--keyfile*|--master-key*|--volume-key*) refuse_secret_arg ;;
    esac
  done
  CMD="$1"; shift
  case "$CMD" in
    setup|open|close|selftest|verify|print-config) ;;
    -h|--help|help) usage; exit 0 ;;
    *) refuse "unknown command '$CMD' (setup, open, close, selftest, verify, print-config)" ;;
  esac
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base) need_value "$@"; BASE="$2"; shift 2 ;;
      --containers) need_value "$@"; CONTAINERS="$2"; shift 2 ;;
      --data-size) need_value "$@"; DATA_SIZE="$2"; shift 2 ;;
      --custody-size) need_value "$@"; CUSTODY_SIZE="$2"; shift 2 ;;
      --user) need_value "$@"; RUN_USER="$2"; shift 2 ;;
      --config) need_value "$@"; CONFIG="$2"; shift 2 ;;
      --operations-project) need_value "$@"; OPS_PROJECT="$2"; shift 2 ;;
      --python) need_value "$@"; PYTHON="$2"; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) refuse "unknown option '${1%%=*}'" ;;
    esac
  done
  case "$BASE" in /*) ;; *) refuse "--base must be an absolute path" ;; esac
  case "$CONTAINERS" in /*) ;; *) refuse "--containers must be an absolute path" ;; esac
  [[ "$DATA_SIZE" =~ ^[0-9]+[KMGT]?$ ]] || refuse "--data-size must look like 20G"
  [[ "$CUSTODY_SIZE" =~ ^[0-9]+[KMGT]?$ ]] || refuse "--custody-size must look like 64M"
  [[ "$RUN_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || refuse "--user must be a plain user name"
  [ "$RUN_USER" != "root" ] || refuse "the runner service user must not be root (give --user NAME)"
  if [ -n "$OPS_PROJECT" ]; then valid_project "$OPS_PROJECT" || refuse "--operations-project must be prj_<26-char ULID>"; fi
  if [ -z "$CONFIG" ]; then
    local home
    home="$(getent passwd "$RUN_USER" | cut -d: -f6 || true)"
    [ -n "$home" ] || home="/home/$RUN_USER"
    CONFIG="$home/.config/asmh/data-protection.json"
  fi
  case "$CONFIG" in /*) ;; *) refuse "--config must be an absolute path" ;; esac
  case "$CONFIG/" in "$REPO_ROOT"/*) refuse "--config must lie outside the checkout ($REPO_ROOT)" ;; esac
  case "$BASE/" in "$REPO_ROOT"/*) refuse "--base must lie outside the checkout ($REPO_ROOT)" ;; esac
  if [ -z "$PYTHON" ]; then
    PYTHON="python3"
    local at
    for at in "$REPO_ROOT/../venv/bin/python" "$REPO_ROOT/.venv/bin/python"; do [ ! -x "$at" ] || PYTHON="$at"; done
  fi
}

valid_project() { [[ "$1" =~ ^prj_[0-7][0-9A-HJKMNP-TV-Z]{25}$ ]]; }

# ------------------------------------------------------------------------------------------- layout
DATA_MNT() { echo "$BASE/data"; }
CUSTODY_MNT() { echo "$BASE/custody"; }
DATA_DIRS=(data backups drills evidence artifacts logs tmp run-state)
# the custodian key seals the KMS copies here; the wrapping key wraps the project keys in the KMS file on the data volume
KEY_NAMES=(kms-custodian.key kms-wrapping.key)

as_runner() {                               # root writes and runs nothing that the runner's user could have prepared: that user does it
  if [ "$(id -u)" = 0 ] && [ "$DRY_RUN" = 0 ] && [ "$CMD" != print-config ]; then runuser -u "$RUN_USER" -- "$@"; else "$@"; fi
}

run() {                                     # a privileged step: printed in dry-run, run otherwise
  if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi
}

# ------------------------------------------------------------------------------------------- checks
check_dm_crypt() {
  local kr cfg=""
  kr="$(uname -r)"
  say "kernel $kr"
  case "$kr" in *[Mm]icrosoft*|*WSL*) say "WSL2 kernel detected" ;; esac
  if [ -d /sys/module/dm_crypt ]; then
    :
  elif command -v dmsetup >/dev/null 2>&1 && dmsetup targets 2>/dev/null | grep -qw crypt; then
    :
  else
    if [ -r /proc/config.gz ]; then cfg="$(zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_DM_CRYPT=' || true)"
    elif [ -r "/boot/config-$kr" ]; then cfg="$(grep -E '^CONFIG_DM_CRYPT=' "/boot/config-$kr" || true)"; fi
    case "$cfg" in
      CONFIG_DM_CRYPT=y) ;;
      CONFIG_DM_CRYPT=m)
        if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] modprobe dm_crypt"
        else modprobe dm_crypt 2>/dev/null || true; fi
        [ "$DRY_RUN" = 1 ] || [ -d /sys/module/dm_crypt ] || no_dm_crypt "$kr" "dm_crypt is a module that did not load" ;;
      *) no_dm_crypt "$kr" "no dm_crypt module loaded and CONFIG_DM_CRYPT is not set (or the kernel config is not readable)" ;;
    esac
  fi
  [ -e /dev/mapper/control ] || no_dm_crypt "$kr" "no device-mapper control device (/dev/mapper/control)"
  [ -e /dev/loop-control ] || no_dm_crypt "$kr" "no loop device support (/dev/loop-control): a file-backed volume needs it"
  if [ "${DM_MISSING:-0}" = 1 ]; then echo "[dry-run] dm-crypt NOT available: a real setup stops here"
  else say "dm-crypt available"; fi
}

no_dm_crypt() {
  local msg="this kernel ($1) cannot provide dm-crypt: $2. Nothing was changed.
  On WSL2: run 'wsl --update' in Windows PowerShell and restart WSL ('wsl --shutdown'); if the kernel still has no
  dm-crypt, use a WSL2 kernel built with CONFIG_DM_CRYPT and CONFIG_BLK_DEV_LOOP (kernel= in %UserProfile%\\.wslconfig),
  or run the runner on a host whose kernel has dm-crypt. The data-protection check reads the kernel's dm device tree:
  a directory that is not on dm-crypt never counts as encrypted."
  if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] WARNING: $msg"; DM_MISSING=1; else die "$msg"; fi
}

need_tools() {
  local missing=()
  for t in cryptsetup mkfs.ext4 blkid findmnt mountpoint fallocate getent install runuser; do
    command -v "$t" >/dev/null 2>&1 || missing+=("$t")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] WARNING: missing ${missing[*]} (sudo apt-get install cryptsetup e2fsprogs util-linux)"
    else die "missing ${missing[*]}: sudo apt-get install cryptsetup e2fsprogs util-linux"; fi
  fi
}

need_root() {
  [ "$DRY_RUN" = 1 ] && return
  [ "$(id -u)" = 0 ] || refuse "$CMD needs root: sudo /opt/asmh-zones/src/tools/setup_data_protection.sh $CMD ... (root's own copy of the code)"
  local bad
  bad="$(foreign_path)"
  [ -z "$bad" ] || refuse "this copy of the code is not root's alone ($bad), so whoever can change it would be root now. Take root's own:
  sudo git clone https://github.com/pmgarg/asmh /opt/asmh-zones/src, checkout --detach COMMIT, and run it from there"
}

foreign_path() {                            # the first path of this checkout, or above it, that somebody other than root could change
  local at="$REPO_ROOT"
  while [ "$at" != / ]; do at="$(dirname "$at")"; echo "$at"; done | xargs -d '\n' -I{} find {} -maxdepth 0 "${FOREIGN[@]}" -print -quit
  find "$REPO_ROOT" "${FOREIGN[@]}" -print -quit
}

need_tty() {
  [ "$DRY_RUN" = 1 ] || [ -t 0 ] || refuse "$CMD needs an interactive terminal: cryptsetup asks for the passphrase there (it is never read from a pipe, a file or an argument); nothing done"
}

need_own_terminal() {                       # CR-0087 clause 3: a program of the runner's user could read what is typed in that user's terminal
  [ "$DRY_RUN" = 0 ] || return 0
  local why="" pid="$PPID"
  [ "$(stat -Lc %u /dev/fd/0)" = 0 ] || why="this terminal belongs to user $(stat -Lc %U /dev/fd/0)"
  [ "${SUDO_UID:-0}" = 0 ] || why="this command was started with sudo by another user"
  while [ -z "$why" ] && [ "$pid" -gt 1 ]; do
    [ -z "$(awk '$1 == "Uid:" && $2 $3 $4 $5 != "0000"' "/proc/$pid/status")" ] || why="it was opened from a program of another user"
    pid="$(awk '$1 == "PPid:" {print $2}' "/proc/$pid/status")"
  done
  [ -z "$why" ] || refuse "no passphrase is asked for here: $why, and every program of that user could read what you type. Open root's own terminal
  from Windows (wsl -d Ubuntu -u root) and give the command there, with --user $RUN_USER"
}

need_user() {
  id -u "$RUN_USER" >/dev/null 2>&1 || { [ "$DRY_RUN" = 1 ] && echo "[dry-run] WARNING: no user $RUN_USER"; } \
    || refuse "no OS user '$RUN_USER' (give --user NAME: the runner service user)"
}

# ------------------------------------------------------------------------------------------- volumes
create_volume() {                           # create_volume NAME FILE SIZE
  local name="$1" file="$2" size="$3" new="$2.new"
  if [ -e "$file" ]; then
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] keep existing $file (must be a LUKS container)"; return; fi
    if ! cryptsetup isLuks "$file"; then
      ! cmp -s -n 16777216 "$file" /dev/zero || die "$file is empty: an earlier setup was broken off before its passphrase was set, so it holds nothing.
  Remove it and run setup again: sudo rm $file"
      die "$file exists but is not a LUKS container: refusing to touch it"
    fi
    say "$name: LUKS2 container $file exists (kept)"
    return
  fi
  # the container gets its name last, so one with that name always has a file system: nothing ever makes one on it again (FR-17-1)
  if [ -e "$new" ]; then
    say "$name: an earlier setup was broken off: its unfinished container $new, never used, is made again"
    [ ! -e "/dev/mapper/$name" ] || run cryptsetup close "$name"
    run rm -f "$new"
  elif [ "$DRY_RUN" = 0 ] && [ -e "/dev/mapper/$name" ]; then
    die "/dev/mapper/$name is open, but its container $file is not there: nothing done; look what it belongs to (sudo cryptsetup status $name)"
  fi
  say "$name: creating a $size LUKS2 container $file; cryptsetup asks you to type YES, then the passphrase twice, then once more to unlock it"
  run install -d -m 0700 -o root -g root "$CONTAINERS"
  run fallocate -l "$size" "$new"
  run chmod 0600 "$new"
  run cryptsetup luksFormat --type luks2 --verify-passphrase "$new" || die "$name: no passphrase was set, so there is no container yet: run setup again"
  run cryptsetup open --type luks2 "$new" "$name" || die "$name: not unlocked, so the container is not finished: run setup again; it makes a new one"
  run mkfs.ext4 -q -L "$name" "/dev/mapper/$name"
  run mv -T "$new" "$file"
}

open_volume() {                             # open_volume NAME FILE MOUNTPOINT
  local name="$1" file="$2" mnt="$3"
  if [ -e "/dev/mapper/$name" ]; then
    say "$name: already unlocked"
  else
    say "$name: unlocking (type this volume's passphrase)"
    run cryptsetup open --type luks2 "$file" "$name"
  fi
  if [ "$DRY_RUN" = 0 ] && ! blkid -s TYPE -o value "/dev/mapper/$name" >/dev/null 2>&1; then
    die "$name is unlocked, but no file system can be read on /dev/mapper/$name. Nothing was changed, and nothing makes a new one: your data may be there.
  Copy $file first, then repair it with a backup superblock: sudo e2fsck -b 32768 /dev/mapper/$name
  If that fails (a volume below 128 MB, such as the custody volume, has no backup superblock): tools/restore.md. Only if an earlier setup was broken off here and the volume was never used: sudo mkfs.ext4 -L $name /dev/mapper/$name"
  fi
  run install -d -m 0755 -o root -g root "$BASE"      # traversable: the mount points below are not listable
  run install -d -m 0700 "$mnt"
  if [ "$DRY_RUN" = 0 ] && mountpoint -q "$mnt"; then
    say "$name: mounted at $mnt"
  else
    run mount -o nodev,nosuid "/dev/mapper/$name" "$mnt"
    MOUNTED=1
  fi
  local g
  g="$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"
  # the custody volume also holds the signer's and the broker's own directories, the data volume the verification controller's
  # (tools/setup_zones.md): the root of each is root's and sticky, so the runner user still makes and replaces its own files there but
  # cannot move theirs away; others may pass through, not list it; every directory in it is open to its owner alone
  run chown "root:$g" "$mnt"
  run chmod 1771 "$mnt"
}

docker_sees_them() {                        # a Docker without root rights that was started before a volume was mounted never sees it (29 December 2026:
  [ "${MOUNTED:-0}" = 1 ] || return 0       # every agent start was refused), and it starts with the machine: so it is started again
  if [ "$DRY_RUN" = 1 ]; then run systemctl --user -M "$RUN_USER@" restart docker.service; return 0; fi
  systemctl --user -M "$RUN_USER@" is-active --quiet docker.service 2>/dev/null || return 0
  systemctl --user -M "$RUN_USER@" restart docker.service \
    || die "the volumes are open, but the Docker of $RUN_USER was not started again and cannot see them: systemctl --user -M $RUN_USER@ restart docker.service"
  say "the Docker of $RUN_USER was started again and sees the volumes"
}

own_passphrase() {                          # who can open the data must not be able to open its keys (owner choice A, condition 1)
  local data="$CONTAINERS/$DATA_NAME.luks" custody="$CONTAINERS/$CUSTODY_NAME.luks"
  say "each volume has a passphrase of its own: type the DATA volume's passphrase"
  run cryptsetup open --test-passphrase --tries 1 --type luks2 "$data" || refuse "that is not the data volume's passphrase; run setup again"
  say "type the same passphrase once more; it must NOT open the custody volume ('No key available' is right here)"
  if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] cryptsetup open --test-passphrase --tries 1 --type luks2 $custody   (must fail)"
  elif cryptsetup open --test-passphrase --tries 1 --type luks2 "$custody"; then
    refuse "the data volume's passphrase opens the custody volume too: give it another one (sudo cryptsetup luksChangeKey $custody)"
  fi
}

close_volume() {                            # close_volume NAME MOUNTPOINT
  local name="$1" mnt="$2"
  if [ "$DRY_RUN" = 1 ] || mountpoint -q "$mnt"; then run umount "$mnt"; fi
  if [ "$DRY_RUN" = 1 ] || [ -e "/dev/mapper/$name" ]; then run cryptsetup close "$name"; fi
}

make_dirs() {
  # the tops of the volumes are open to the runner's group, so what lies there may be a link that the runner made
  for d in "${DATA_DIRS[@]}"; do run as_runner install -d -m 0700 "$(DATA_MNT)/$d"; done
  run as_runner install -d -m 0700 "$(CUSTODY_MNT)/kms"
  local key name                            # no key is made here: tools/setup_zones.py makes both as the signer's, so the runner never has them
  for name in "${KEY_NAMES[@]}"; do
    key="$(CUSTODY_MNT)/$name"
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] make no key: 'setup_zones.py wrapping-keys' makes $key for the signer's user"
    elif [ -L "$key" ]; then die "$key is a link, not a key: look who made it"
    elif [ -e "$key" ]; then
      [ "$(stat -c %s "$key")" = "$KEY_BYTES" ] || die "$key exists but is not $KEY_BYTES bytes: never overwritten; check it"
      say "key $key exists (kept)"
    elif lost_key; then say "$key is missing, and the deployment has used it. Put it back from your recovery copy
   (tools/restore.md, 'The custody volume is lost'). In a deployment from before 27 December 2026, which never had kms-wrapping.key,
   'setup_zones.py wrapping-keys' makes it"
    else say "no key $key yet: 'setup_zones.py wrapping-keys' makes it (tools/setup_zones.md, section 4)"
    fi
  done
}

lost_key() {                                # a KMS file is there, so the keys were in use
  [ -e "$(DATA_MNT)/data/kms.sqlite" ]
}

# ------------------------------------------------------------------------------------------- the config file
config_json() {                             # config_json OPS_PROJECT -> the file's content on stdout (no secret in it)
  local m="$BASE"
  as_runner "$PYTHON" -I -B -c '
import json, os, sys
fmt, ops, data, custody, old = sys.argv[1:6]
kept = json.load(open(old, encoding="utf-8")) if os.path.lexists(old) else {}          # what you added yourself stays, e.g. retention_days
doc = {**kept, "format": fmt, "operations_project": ops,
       "data_root": data + "/data", "backups_root": data + "/backups", "drills_root": data + "/drills",
       "evidence_root": data + "/evidence", "artifacts_root": data + "/artifacts", "logs_dir": data + "/logs",
       "temp_dir": data + "/tmp", "kms_custody_root": custody + "/kms",
       "kms_custodian_key_file": custody + "/kms-custodian.key",
       "kms_master_key_file": custody + "/kms-wrapping.key"}
print(json.dumps(doc, indent=1, sort_keys=True))
' "$FORMAT" "$1" "$m/data" "$m/custody" "$CONFIG"
}

existing_project() {                        # the operations project of an existing config file; fails when the file is there and is none
  as_runner "$PYTHON" -I -B -c '
import json, os, sys
at, fmt = sys.argv[1:]
if not os.path.lexists(at):
    sys.exit()
try:
    doc = json.load(open(at, encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != fmt or not isinstance(doc.get("operations_project"), str):
        raise ValueError(f"no {fmt} with an operations_project")
except (OSError, ValueError) as e:
    sys.exit(f"{at} is there but cannot be used: {e}")
print(doc["operations_project"])
' "$CONFIG" "$FORMAT"
}

new_project() {
  # as asmh.core.interfaces.ids makes one (a ULID), without the packages of the repo: at the first setup nothing is installed yet
  as_runner "$PYTHON" -I -B -c '
import secrets, time
n = int(time.time() * 1000) << 80 | secrets.randbits(80)
print("prj_" + "".join("0123456789ABCDEFGHJKMNPQRSTVWXYZ"[n >> 5 * i & 31] for i in range(25, -1, -1)))'
}

resolve_project() {
  local have
  have="$(existing_project)" || refuse "nothing was changed: correct $CONFIG by hand (it holds the operations project and what you added), or put it back from a copy"
  if [ -n "$have" ]; then
    valid_project "$have" || refuse "$CONFIG names no valid operations project ('$have'): nothing was changed; correct it by hand"
    [ -z "$OPS_PROJECT" ] || [ "$OPS_PROJECT" = "$have" ] \
      || refuse "the existing config names operations project $have; --operations-project differs (keep one)"
    OPS_PROJECT="$have"
  elif [ -z "$OPS_PROJECT" ]; then
    OPS_PROJECT="$(new_project)"
  fi
  valid_project "$OPS_PROJECT" || die "could not make an operations project id"
}

write_config() {
  local dir
  dir="$(dirname "$CONFIG")"
  run as_runner mkdir -p "$dir"                     # as the runner user: every new parent is the user's own
  run as_runner chmod 0700 "$dir"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] write $CONFIG (0600, owner $RUN_USER):"
    config_json "$OPS_PROJECT"
    return
  fi
  local text
  text="$(config_json "$OPS_PROJECT")"
  # shellcheck disable=SC2016
  as_runner sh -c 'umask 077; tmp="$(mktemp "$1/.data-protection.XXXXXX")" && printf "%s\n" "$3" > "$tmp" && chmod 0600 "$tmp" || exit 1
    if [ -f "$2" ] && cmp -s "$tmp" "$2"; then rm -f "$tmp"; chmod 0600 "$2"; echo "== config $2 unchanged"
    else mv -f "$tmp" "$2" && echo "== config written: $2"; fi' sh "$dir" "$CONFIG" "$text"
}

# ------------------------------------------------------------------------------------------- verify (no root)
verify() {
  [ -e "$CONFIG" ] || die "no config file at $CONFIG (run setup first, or give --config)"
  "$PYTHON" -I -B - "$CONFIG" "$REPO_ROOT" <<'PY'
import os, stat, sys
cfg, repo = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo)
from asmh.evals.deployment import KEY_FILE, MASTER_KEY_FILE, PATH_KEYS, data_protection_config_problems
from asmh.security.data_protection import encryption_status

KEYS = (KEY_FILE, MASTER_KEY_FILE)
doc, problems = data_protection_config_problems(cfg, checkout=repo, key_files="away")
paths = {n: doc[n] for n in KEYS if doc and isinstance(doc.get(n), str)}
theirs = {n for n, p in paths.items() if os.path.exists(p) and os.stat(p).st_uid != os.getuid()}
unmade = len(paths) == 2 and not any(map(os.path.lexists, paths.values())) and not os.path.exists(os.path.join(str(doc.get("data_root")), "kms.sqlite"))
if not theirs and not unmade:               # files of the runner itself, or lost ones
    doc, problems = data_protection_config_problems(cfg, checkout=repo)
st = os.stat(cfg)
if st.st_mode & 0o077:
    problems.append(f"config {cfg} is readable or writable by others (mode {oct(st.st_mode & 0o777)}): 0600")
if st.st_uid != os.getuid():
    problems.append(f"config {cfg} belongs to uid {st.st_uid}, not this user ({os.getuid()}): run verify as the "
                    "runner service user")
devices = {}
if doc:
    for k in [*PATH_KEYS, *KEYS]:
        p = doc.get(k)
        if not isinstance(p, str):
            continue
        if k not in KEYS and not os.path.isdir(p):
            problems.append(f"{k} ({p}) is not a directory")
            continue
        if os.path.exists(p) and os.stat(p).st_uid != os.getuid() and k not in theirs:
            problems.append(f"{k} ({p}) does not belong to this user")
        if k not in KEYS and os.path.isdir(p) and os.stat(p).st_mode & 0o077:
            problems.append(f"{k} ({p}) is open to group or others (0700)")
        e = encryption_status(p)
        devices[k] = e.get("device")
        if not e["encrypted"]:
            problems.append(f"{k} ({p}): not encrypted: {e['reason']}")
        else:
            print(f"ok  {k:24} {p}  [{e['mechanism']} on {e['device']} at {e['mount']}]")
    data_devs = {devices.get(k) for k in PATH_KEYS if k != "kms_custody_root"} - {None}
    for k in ("kms_custody_root", *KEYS):
        if devices.get(k) is not None and devices[k] in data_devs:
            problems.append(f"{k} is on the same device ({devices[k]}) as the protected data: it must be on "
                            "the SEPARATE custody volume")
from asmh.security.api import clock_problem
problems += filter(None, [clock_problem()])        # what is written is dated by this clock, and its retention period ends by it
for p in problems:
    print(f"FAIL {p}")
if unmade or not theirs:
    print("NEXT the two wrapping keys are not the signer's: tools/setup_zones.py wrapping-keys makes them (tools/setup_zones.md, section 4). "
          "Until then no paid or qualified trial starts")
if not problems:
    from asmh.evals.key_recovery import DEMONSTRATION_FILE, ATTESTATION_FILE
    for name in (DEMONSTRATION_FILE, ATTESTATION_FILE):
        if not os.path.isfile(os.path.join(os.path.dirname(cfg), name)):
            print(f"NEXT no {name} beside the config: no run waits for it, but what a loss of this disk takes cannot be brought back "
                  "until the recovery copy of the keys is made, tried and signed (tools/restore.md)")
print("VERIFY " + ("PASS" if not problems else f"FAIL ({len(problems)} problem(s))"))
sys.exit(0 if not problems else 1)
PY
}

# ------------------------------------------------------------------------------------------- selftest
# A throwaway LUKS2 container (32M) in a fresh temp folder: format, unlock, make a file system, mount, write and read
# back a file, check with the repo's own encryption check that the mount is on dm-crypt, then unmount, lock and delete
# everything (also on failure or Ctrl-C). cryptsetup asks for a passphrase on the terminal: type any throwaway one; it
# protects nothing and the container is deleted. Touches neither the real volumes nor the config file.
selftest() {
  local dir name file mnt
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] mktemp -d /tmp/asmh-selftest.XXXXXX"
    echo "[dry-run] fallocate -l 32M DIR/selftest.luks && cryptsetup luksFormat --type luks2 --verify-passphrase DIR/selftest.luks"
    echo "[dry-run] cryptsetup open --type luks2 DIR/selftest.luks asmh-selftest-PID && mkfs.ext4 -q && mount -o nodev,nosuid"
    echo "[dry-run] write and read back a file; repo encryption check of the mount; umount; cryptsetup close; delete DIR"
    return
  fi
  dir="$(mktemp -d /tmp/asmh-selftest.XXXXXX)"; chmod 0711 "$dir"; name="asmh-selftest-$$"; file="$dir/selftest.luks"; mnt="$dir/mnt"
  # shellcheck disable=SC2064
  trap "mountpoint -q '$mnt' && umount '$mnt'; [ -e '/dev/mapper/$name' ] && cryptsetup close '$name'; rm -rf -- '$dir'" EXIT
  say "selftest: throwaway container $file (type YES, then ANY throwaway passphrase twice, then once more to unlock)"
  fallocate -l 32M "$file" && chmod 0600 "$file"
  cryptsetup luksFormat --type luks2 --verify-passphrase "$file" || die "selftest: luksFormat failed"
  cryptsetup open --type luks2 "$file" "$name" || die "selftest: unlock failed"
  mkfs.ext4 -q "/dev/mapper/$name" || die "selftest: mkfs failed"
  install -d -m 0700 "$mnt"
  mount -o nodev,nosuid "/dev/mapper/$name" "$mnt" || die "selftest: mount failed"
  head -c 4096 /dev/urandom > "$mnt/probe"
  cmp -s "$mnt/probe" <(cat "$mnt/probe") || die "selftest: write/read back failed"
  as_runner "$PYTHON" -I -B -c "import rfc8785" 2>/dev/null || die "selftest: dm-crypt itself worked, but the repo's encryption check needs a
  Python with its packages: give the one of a checkout, --python CHECKOUT/.venv/bin/python (it runs as $RUN_USER, not as root)"
  if as_runner "$PYTHON" -I -B -c "import sys
sys.path.insert(0, sys.argv[2])
from asmh.security.data_protection import encryption_status
e = encryption_status(sys.argv[1]); print(e); sys.exit(0 if e['encrypted'] else 1)" "$mnt" "$REPO_ROOT"; then
    say "SELFTEST PASS: dm-crypt works on this kernel ($(uname -r)); the throwaway container is deleted now"
  else
    die "SELFTEST FAIL: the repo's encryption check does not see the mount as dm-crypt"
  fi
}

# ------------------------------------------------------------------------------------------- commands
next_steps() {
  cat <<EOF

Next (as described in tools/setup_data_protection.md):
  1. In the runner service's environment (e.g. the GitHub runner's .env file, or ~$RUN_USER/.profile):
       ASMH_DATA_PROTECTION_CONFIG=$CONFIG
       ASMH_RUN_STATE_ROOT=$(DATA_MNT)/run-state
       TMPDIR=$(DATA_MNT)/tmp
  2. As $RUN_USER:  $REPO_ROOT/tools/setup_data_protection.sh verify --config $CONFIG
  3. The signer's service and the two keys, which it alone has: tools/setup_zones.md, sections 2 to 4
  4. If you want one: the recovery copy of the keys, tried and signed (tools/restore.md, "Before a paid run")
  5. After every reboot of the runner (WSL2 included), in root's own terminal:  /opt/asmh-zones/src/tools/setup_data_protection.sh open --user $RUN_USER
EOF
}

main() {
  parse_args "$@"
  case "$CMD" in
    print-config)
      resolve_project
      config_json "$OPS_PROJECT" ;;
    verify)
      verify ;;
    setup)
      need_tty; need_root; need_own_terminal; need_user; need_tools; check_dm_crypt
      [ "$DRY_RUN" = 0 ] || say "DRY RUN: nothing is changed, no passphrase is asked"
      resolve_project
      create_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$DATA_SIZE"
      create_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$CUSTODY_SIZE"
      open_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$(DATA_MNT)"
      open_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$(CUSTODY_MNT)"
      docker_sees_them
      own_passphrase
      make_dirs
      write_config
      next_steps ;;
    open)
      need_tty; need_root; need_own_terminal; need_user; need_tools; check_dm_crypt
      for v in "$DATA_NAME" "$CUSTODY_NAME"; do
        [ "$DRY_RUN" = 1 ] || [ -e "$CONTAINERS/$v.luks" ] || die "no container $CONTAINERS/$v.luks: run setup first"
      done
      open_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$(DATA_MNT)"
      open_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$(CUSTODY_MNT)"
      docker_sees_them ;;
    selftest)
      need_tty; need_root; need_user; need_tools; check_dm_crypt
      selftest ;;
    close)
      need_root
      close_volume "$CUSTODY_NAME" "$(CUSTODY_MNT)"
      close_volume "$DATA_NAME" "$(DATA_MNT)" ;;
  esac
}

main "$@"
