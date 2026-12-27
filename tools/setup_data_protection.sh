#!/usr/bin/env bash
# Setup A (owner decision list 2026-12-23; NFR-PR-01..04, NFR-PR-07): the runner's encrypted volumes and the
# data-protection deployment file that $ASMH_DATA_PROTECTION_CONFIG names (format asmh-data-protection-deployment/1,
# read by asmh/evals/deployment.py data_protection_config_problems). The OWNER runs this on the runner; the builder
# never runs it and never sees a passphrase or a key. Read tools/setup_data_protection.md first.
#
#   sudo tools/setup_data_protection.sh setup  [options]   create (if absent), unlock and mount both volumes, make the
#                                                           directories and the two keys, write the config file
#   sudo tools/setup_data_protection.sh open   [options]   after a reboot: unlock and mount both volumes
#   sudo tools/setup_data_protection.sh close  [options]   unmount and lock both volumes
#   sudo tools/setup_data_protection.sh selftest [options] try dm-crypt end to end on a THROWAWAY 32M container in a
#                                                           temp folder (type any throwaway passphrase; deleted after)
#        tools/setup_data_protection.sh verify [options]   as the runner user: check everything with the repo's own
#                                                           loader and encryption check (no root, changes nothing)
#        tools/setup_data_protection.sh print-config [options]   print the config file it would write (no root)
#
# Options (all have defaults):
#   --base DIR                 mount points DIR/data (volume 1) and DIR/custody (volume 2)   [/srv/asmh]
#   --containers DIR           where the two LUKS2 container files live                     [/var/lib/asmh-volumes]
#   --data-size SIZE           size of volume 1 (data, backups, drills, evidence, ...)      [20G]
#   --custody-size SIZE        size of volume 2 (KMS custodian target, two keys)             [64M]
#   --user NAME                the OS user the runner service runs as                       [$SUDO_USER]
#   --config PATH              the data-protection file      [~USER/.config/asmh/data-protection.json]
#   --operations-project ID    prj_<ULID> of the operations project  [kept from an existing config, else new]
#   --python PATH              interpreter for verify/print-config   [REPO/.venv/bin/python, else python3]
#   --dry-run                  print every privileged step instead of doing it (no root, no passphrase, no change)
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

usage() { sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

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
    if [ -x "$REPO_ROOT/.venv/bin/python" ]; then PYTHON="$REPO_ROOT/.venv/bin/python"; else PYTHON="python3"; fi
  fi
}

valid_project() { [[ "$1" =~ ^prj_[0-7][0-9A-HJKMNP-TV-Z]{25}$ ]]; }

# ------------------------------------------------------------------------------------------- layout
DATA_MNT() { echo "$BASE/data"; }
CUSTODY_MNT() { echo "$BASE/custody"; }
DATA_DIRS=(data backups drills evidence artifacts logs tmp run-state)
# the custodian key seals the KMS copies here; the wrapping key wraps the project keys in the KMS file on the data volume
KEY_NAMES=(kms-custodian.key kms-wrapping.key)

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
  [ "$DRY_RUN" = 1 ] || [ "$(id -u)" = 0 ] || refuse "$CMD needs root: sudo $0 $CMD ..."
}

need_tty() {
  [ "$DRY_RUN" = 1 ] || [ -t 0 ] || refuse "$CMD needs an interactive terminal: cryptsetup asks for the passphrase there (it is never read from a pipe, a file or an argument); nothing done"
}

need_user() {
  id -u "$RUN_USER" >/dev/null 2>&1 || { [ "$DRY_RUN" = 1 ] && echo "[dry-run] WARNING: no user $RUN_USER"; } \
    || refuse "no OS user '$RUN_USER' (give --user NAME: the runner service user)"
}

# ------------------------------------------------------------------------------------------- volumes
create_volume() {                           # create_volume NAME FILE SIZE
  local name="$1" file="$2" size="$3"
  if [ -e "$file" ]; then
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] keep existing $file (must be a LUKS container)"; return; fi
    cryptsetup isLuks "$file" || die "$file exists but is not a LUKS container: refusing to touch it"
    say "$name: LUKS2 container $file exists (kept)"
    return
  fi
  say "$name: creating a $size LUKS2 container $file; cryptsetup asks you to type YES, then the passphrase twice"
  run install -d -m 0700 -o root -g root "$CONTAINERS"
  run fallocate -l "$size" "$file"
  run chmod 0600 "$file"
  run cryptsetup luksFormat --type luks2 --verify-passphrase "$file"
}

open_volume() {                             # open_volume NAME FILE MOUNTPOINT
  local name="$1" file="$2" mnt="$3"
  if [ -e "/dev/mapper/$name" ]; then
    say "$name: already unlocked"
  else
    say "$name: unlocking (type this volume's passphrase)"
    run cryptsetup open --type luks2 "$file" "$name"
  fi
  if [ "$DRY_RUN" = 1 ] || ! blkid -s TYPE -o value "/dev/mapper/$name" >/dev/null 2>&1; then
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] mkfs.ext4 -q -L $name /dev/mapper/$name   (only if it has no file system)"
    else run mkfs.ext4 -q -L "$name" "/dev/mapper/$name"; fi
  fi
  run install -d -m 0755 -o root -g root "$BASE"      # traversable: the mount points below are not listable
  run install -d -m 0700 "$mnt"
  if [ "$DRY_RUN" = 0 ] && mountpoint -q "$mnt"; then
    say "$name: mounted at $mnt"
  else
    run mount -o nodev,nosuid "/dev/mapper/$name" "$mnt"
  fi
  local g
  g="$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"
  # the custody volume also holds the signer's and the broker's own directories, the data volume the verification controller's
  # (tools/setup_zones.md): the root of each is root's and sticky, so the runner user still makes and replaces its own files there but
  # cannot move theirs away; others may pass through, not list it; every directory in it is open to its owner alone
  run chown "root:$g" "$mnt"
  run chmod 1771 "$mnt"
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
  local g
  g="$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"
  for d in "${DATA_DIRS[@]}"; do run install -d -m 0700 -o "$RUN_USER" -g "$g" "$(DATA_MNT)/$d"; done
  run install -d -m 0700 -o "$RUN_USER" -g "$g" "$(CUSTODY_MNT)/kms"
  local key name
  for name in "${KEY_NAMES[@]}"; do
    key="$(CUSTODY_MNT)/$name"
    local kept=0
    if [ "$DRY_RUN" = 0 ] && [ -e "$key" ]; then
      [ "$(stat -c %s "$key")" = "$KEY_BYTES" ] || die "$key exists but is not $KEY_BYTES bytes: never overwritten; check it"
      say "key $key exists (kept)"
      kept=1
    elif [ "$DRY_RUN" = 0 ] && lost_key "$name"; then
      die "$key is missing, and the deployment has used it: a new key would open nothing. Put it back from your recovery copy
  (tools/restore.md, 'The custody volume is lost'), then run setup again"
    else
      # 32 random bytes from the kernel; written under umask 077 and never shown
      run sh -c "umask 077 && head -c $KEY_BYTES /dev/urandom > '$key.new' && mv -n '$key.new' '$key'"
    fi
    # a key that is there stays its owner's: the signer's user once tools/setup_zones.md gave it the keys, never the runner's again
    [ "$kept" = 1 ] || run chown "$RUN_USER:$g" "$key"
    run chmod 0600 "$key"
  done
}

lost_key() {                                # lost_key NAME: the config names this key and a KMS file is there, so it was in use
  [ -r "$CONFIG" ] && grep -q "/$1\"" "$CONFIG" && [ -e "$(DATA_MNT)/data/kms.sqlite" ]
}

# ------------------------------------------------------------------------------------------- the config file
config_json() {                             # config_json OPS_PROJECT -> the file's content on stdout (no secret in it)
  local m="$BASE"
  "$PYTHON" -c '
import json, os, sys
fmt, ops, data, custody, old = sys.argv[1:6]
try:                                          # what you added yourself stays, e.g. retention_days
    kept = json.load(open(old, encoding="utf-8"))
except (OSError, ValueError):
    kept = {}
doc = {**(kept if isinstance(kept, dict) else {}), "format": fmt, "operations_project": ops,
       "data_root": data + "/data", "backups_root": data + "/backups", "drills_root": data + "/drills",
       "evidence_root": data + "/evidence", "artifacts_root": data + "/artifacts", "logs_dir": data + "/logs",
       "temp_dir": data + "/tmp", "kms_custody_root": custody + "/kms",
       "kms_custodian_key_file": custody + "/kms-custodian.key",
       "kms_master_key_file": custody + "/kms-wrapping.key"}
print(json.dumps(doc, indent=1, sort_keys=True))
' "$FORMAT" "$1" "$m/data" "$m/custody" "$CONFIG"
}

existing_project() {                        # the operations project of an existing config file, if valid
  [ -r "$CONFIG" ] || return 0
  "$PYTHON" -c '
import json, sys
try:
    v = json.load(open(sys.argv[1], encoding="utf-8")).get("operations_project")
except Exception:
    v = None
print(v if isinstance(v, str) else "")
' "$CONFIG"
}

new_project() {
  PYTHONPATH="$REPO_ROOT" "$PYTHON" -c 'from asmh.core.interfaces.ids import new_id; print(new_id("prj"))'
}

resolve_project() {
  local have
  have="$(existing_project || true)"
  if [ -n "$have" ] && valid_project "$have"; then
    [ -z "$OPS_PROJECT" ] || [ "$OPS_PROJECT" = "$have" ] \
      || refuse "the existing config names operations project $have; --operations-project differs (keep one)"
    OPS_PROJECT="$have"
  elif [ -z "$OPS_PROJECT" ]; then
    OPS_PROJECT="$(new_project)"
  fi
  valid_project "$OPS_PROJECT" || die "could not make an operations project id"
}

write_config() {
  local g dir tmp
  g="$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"
  dir="$(dirname "$CONFIG")"
  run runuser -u "$RUN_USER" -- mkdir -p "$dir"     # as the runner user: every new parent is the user's own
  run chmod 0700 "$dir"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] write $CONFIG (0600, owner $RUN_USER):"
    config_json "$OPS_PROJECT"
    return
  fi
  tmp="$(mktemp "$dir/.data-protection.XXXXXX")"
  config_json "$OPS_PROJECT" > "$tmp"
  chmod 0600 "$tmp"
  chown "$RUN_USER:$g" "$tmp"
  if [ -e "$CONFIG" ] && cmp -s "$tmp" "$CONFIG"; then
    rm -f "$tmp"; say "config $CONFIG unchanged"
  else
    mv -f "$tmp" "$CONFIG"; say "config written: $CONFIG"
  fi
  chmod 0600 "$CONFIG"
  chown "$RUN_USER:$g" "$CONFIG"
}

# ------------------------------------------------------------------------------------------- verify (no root)
verify() {
  [ -e "$CONFIG" ] || die "no config file at $CONFIG (run setup first, or give --config)"
  "$PYTHON" - "$CONFIG" "$REPO_ROOT" <<'PY'
import os, stat, sys
cfg, repo = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo)
from asmh.evals.deployment import KEY_FILE, MASTER_KEY_FILE, PATH_KEYS, data_protection_config_problems
from asmh.security.data_protection import encryption_status

KEYS = (KEY_FILE, MASTER_KEY_FILE)
doc, problems = data_protection_config_problems(cfg, checkout=repo, key_files="away")
theirs = {n for n in KEYS if doc and isinstance(doc.get(n), str) and os.path.exists(doc[n]) and os.stat(doc[n]).st_uid != os.getuid()}
if not theirs:                              # before tools/setup_zones.md the runner holds the keys itself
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
if not problems:
    from asmh.evals.key_recovery import DEMONSTRATION_FILE, ATTESTATION_FILE
    for name in (DEMONSTRATION_FILE, ATTESTATION_FILE):
        if not os.path.isfile(os.path.join(os.path.dirname(cfg), name)):
            print(f"NEXT no {name} beside the config: a paid or qualified trial is refused until the recovery copy of the keys is "
                  "made, tried and signed (tools/restore.md)")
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
  dir="$(mktemp -d /tmp/asmh-selftest.XXXXXX)"; name="asmh-selftest-$$"; file="$dir/selftest.luks"; mnt="$dir/mnt"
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
  if [ -n "$PYTHON" ] && PYTHONPATH="$REPO_ROOT" "$PYTHON" -c "import sys
from asmh.security.data_protection import encryption_status
e = encryption_status(sys.argv[1]); print(e); sys.exit(0 if e['encrypted'] else 1)" "$mnt"; then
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
  2. As $RUN_USER:  tools/setup_data_protection.sh verify --config $CONFIG
  3. Make the recovery copy of the keys, try it and sign it: tools/restore.md, "The recovery copy of the keys"
  4. After every reboot of the runner (WSL2 included):  sudo tools/setup_data_protection.sh open --user $RUN_USER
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
      need_tty; need_root; need_user; need_tools; check_dm_crypt
      [ "$DRY_RUN" = 0 ] || say "DRY RUN: nothing is changed, no passphrase is asked"
      resolve_project
      create_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$DATA_SIZE"
      create_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$CUSTODY_SIZE"
      open_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$(DATA_MNT)"
      open_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$(CUSTODY_MNT)"
      own_passphrase
      make_dirs
      write_config
      next_steps ;;
    open)
      need_tty; need_root; need_user; need_tools; check_dm_crypt
      for v in "$DATA_NAME" "$CUSTODY_NAME"; do
        [ "$DRY_RUN" = 1 ] || [ -e "$CONTAINERS/$v.luks" ] || die "no container $CONTAINERS/$v.luks: run setup first"
      done
      open_volume "$DATA_NAME" "$CONTAINERS/$DATA_NAME.luks" "$(DATA_MNT)"
      open_volume "$CUSTODY_NAME" "$CONTAINERS/$CUSTODY_NAME.luks" "$(CUSTODY_MNT)" ;;
    selftest)
      need_tty; need_root; need_tools; check_dm_crypt
      selftest ;;
    close)
      need_root
      close_volume "$CUSTODY_NAME" "$(CUSTODY_MNT)"
      close_volume "$DATA_NAME" "$(DATA_MNT)" ;;
  esac
}

main "$@"
