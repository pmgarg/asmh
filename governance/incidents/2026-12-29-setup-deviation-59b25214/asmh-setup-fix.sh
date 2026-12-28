#!/bin/bash
# Two corrections to the installation of commit 59b25214 on the paid computer, and their start-up tests. Root runs it, from its own copy.
#   install             write the corrections
#   break               arrange that the closing fails at the next start (for the test only)
#   broken              after that start: nothing protected may have started; takes the arrangement away again
#   check [runner-off]  after a normal start, with the volumes open: everything is closed, started and checked
set -euo pipefail
trap 'echo "NOT DONE ($0 ${WHAT:-}): stopped at line $LINENO. Send me all lines above."' ERR
stop() { echo "STOP: $*"; exit 1; }
WHAT=${1:-}; cd /; umask 022
[ "$(id -u)" = 0 ] || stop "root runs this"
[ "$(hostname)" = DESKTOP-OTPPC3L ] || stop "this is not DESKTOP-OTPPC3L"
SRC=/opt/asmh-zones/src/tools; U=/etc/systemd/system; V=asmh-verification-controller; C=/srv/asmh/custody/$V
DOOR=asmh-no-windows.service; TEST=$U/$DOOR.d/99-fails-on-purpose.conf; PROGRAM=/usr/local/lib/asmh/hostname.exe
ME=$(python3 -I -c 'import json, pwd; print(pwd.getpwuid(json.load(open("/etc/asmh/zones.json"))["runner_uid"]).pw_name)')
HOME_OF_ME=$(getent passwd "$ME" | cut -d: -f6)
RUNNER=$(cat "$HOME_OF_ME/actions-runner/.service")
[ -f "$U/$RUNNER" ] && [ -f $U/$V.service ] || stop "the runner's service or the protected services are not installed"
MANAGERS="user@$(id -u "$ME").service user@$(id -u $V).service"              # the runner's and the controller's Docker and timers live here
SERVICES="asmh-signer.service asmh-broker.service $V.service"

windows_program() {                                                         # what the kernel says when the runner's user starts it
  runuser -u "$ME" -- timeout 20 python3 -I - "$PROGRAM" <<'PY'
import subprocess, sys
try:
    done = subprocess.run([sys.argv[1]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    print("STARTED, exit", done.returncode, "said", " ".join(done.stdout.split())[:200])
except OSError as e:
    print("REFUSED", e.errno, e.strerror)
PY
}

wait_for_start() {
  local i state=""
  for i in $(seq 90); do
    state=$(systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) return 0 ;; esac
    sleep 1
  done
  stop "the start of Linux does not end ($state)"
}

case "$WHAT" in
install)
  # 1. The verification service may write into its own folder on the custody volume; its key there stays read-only.
  install -d -m 755 $U/$V.service.d
  cat > $U/$V.service.d/10-deletion-records.conf <<CONF
[Service]
ReadWritePaths=$C
ReadOnlyPaths=$C/seal.key
CONF
  # 2. No way from Linux to Windows programs. WSL opens it at every start, whatever /etc/wsl.conf says.
  cat > /usr/local/sbin/asmh-no-windows <<'PROG'
#!/bin/sh
set -eu
T=$(mktemp -d /run/asmh-no-windows.XXXXXX)
mount -t binfmt_misc none "$T"        # the kernel's own switch; WSL lays a stand-in over the usual one
trap 'umount "$T" && rmdir "$T"' EXIT
echo 0 > "$T/status"                  # nothing runs this way any more, also nothing that is registered later
for f in "$T"/WSLInterop*; do [ ! -e "$f" ] || echo -1 > "$f"; done
# looked at while it is still mounted
[ "$(cat "$T/status")" = disabled ] || { echo "the switch is still on" >&2; exit 1; }
for f in "$T"/WSLInterop*; do [ ! -e "$f" ] || { echo "$f is still registered" >&2; exit 1; }; done
echo "closed: switch off, no WSLInterop entry"
PROG
  chown root:root /usr/local/sbin/asmh-no-windows; chmod 755 /usr/local/sbin/asmh-no-windows
  cat > $U/$DOOR <<'UNIT'
[Unit]
Description=ASMH: no way from Linux to Windows programs
DefaultDependencies=no
After=local-fs.target systemd-binfmt.service
Before=sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/asmh-no-windows

[Install]
WantedBy=sysinit.target
UNIT
  # 3. Whatever relies on the closed way starts only after it, and not at all if it fails.
  for s in "$RUNNER" $SERVICES user@.service; do
    install -d -m 755 "$U/$s.d"
    printf '[Unit]\nRequires=%s\nAfter=%s\n' $DOOR $DOOR > "$U/$s.d/20-no-windows.conf"
  done
  rm -f $TEST
  systemctl daemon-reload
  systemctl enable --quiet $DOOR
  echo "INSTALL DONE" ;;

break)
  # a real Windows program for the test: Windows' own hostname.exe, copied by the PowerShell block
  F=$HOME_OF_ME/hostname.exe
  if [ -f "$F" ]; then install -D -o root -g root -m 755 "$F" $PROGRAM; rm "$F"; fi
  [ -f $PROGRAM ] || stop "hostname.exe was not copied"
  python3 -I - $PROGRAM <<'PY' || stop "hostname.exe is not a Windows program"
import struct, sys
b = open(sys.argv[1], "rb").read(); at = struct.unpack_from("<I", b, 0x3c)[0]
sys.exit(not (b[:2] == b"MZ" and b[at:at + 4] == b"PE\0\0"))
PY
  sha256sum $PROGRAM
  python3 $SRC/setup_zones.py stop > /dev/null || true
  systemctl stop "$RUNNER"
  $SRC/setup_data_protection.sh close > /dev/null 2>&1 || true               # a volume that is still busy ends with the restart
  install -d -m 755 $U/$DOOR.d
  printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > $TEST
  systemctl daemon-reload; sync
  echo "BREAK DONE: the next start must refuse" ;;

broken)
  trap 'rm -f $TEST; systemctl daemon-reload' EXIT
  [ -f $TEST ] || stop "nothing was arranged"
  wait_for_start
  BAD=0
  [ "$(systemctl is-failed $DOOR || true)" = failed ] && echo "ok   the closing failed, as arranged" || { echo "BAD  the closing did not fail"; BAD=1; }
  echo "info with the way open, the Windows program: $(windows_program || true)"
  for s in "$RUNNER" "user@$(id -u "$ME").service"; do                       # these start by themselves
    [ "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$s")" = 0 ] && echo "ok   did not start by itself: $s" || { echo "BAD  started by itself: $s"; BAD=1; }
  done
  for s in "$RUNNER" $SERVICES $MANAGERS; do
    SAID=$(systemctl start "$s" 2>&1) && { echo "BAD  can be started: $s"; BAD=1; continue; }
    A=$(systemctl is-active "$s" || true)
    case "$A:$SAID" in inactive:*"dependency job"*) echo "ok   refused on demand: $s" ;; *) echo "BAD  $s is $A: $SAID"; BAD=1 ;; esac
  done
  [ $BAD = 0 ] || stop "a protected service starts although the way to Windows is open"
  echo "BROKEN DONE: nothing started" ;;

check)
  mountpoint -q /srv/asmh/custody && mountpoint -q /srv/asmh/data || stop "the volumes are closed: first the line that opens them"
  [ ! -e $TEST ] || stop "the test arrangement is still there"
  wait_for_start
  [ "$(systemctl is-active $DOOR || true)" = active ] || { journalctl -b -u $DOOR --no-pager -n 10; stop "the way to Windows programs was not closed at this start"; }
  journalctl -b -u $DOOR --no-pager -o cat | grep "closed:"
  for f in /proc/sys/fs/binfmt_misc/WSLInterop*; do
    [ ! -e "$f" ] || { echo "note: $f was registered again after that; it has no effect and is removed again"; /usr/local/sbin/asmh-no-windows; break; }
  done
  for s in "$RUNNER" $SERVICES $MANAGERS; do
    for p in Requires After; do
      systemctl show -p $p --value "$s" | tr ' ' '\n' | grep -qx $DOOR || stop "$s has no $p on $DOOR"
    done
  done
  echo "the runner, the services and both Docker managers require the closing"
  echo "runner after this start: $(systemctl is-active "$RUNNER" || true)"
  [ "${2:-}" != runner-off ] || systemctl stop "$RUNNER"
  X=$(windows_program); echo "Windows' own hostname.exe: $X"
  [ "${X#REFUSED 8 }" != "$X" ] || stop "Linux still hands Windows programs on"
  python3 $SRC/setup_zones.py start
  for s in asmh-signer asmh-broker $V; do
    for i in $(seq 120); do [ ! -S /run/$s/sessions.sock ] || break; sleep 1; done
    [ -S /run/$s/sessions.sock ] || { journalctl -b -u $s --no-pager -n 30; stop "$s does not answer"; }
  done
  N=$(systemctl show -p NRestarts --value $V); sleep 15
  [ "$(systemctl is-active $V)" = active ] && [ "$(systemctl show -p NRestarts --value $V)" = "$N" ] || { journalctl -b -u $V --no-pager -n 30; stop "$V starts again and again"; }
  systemctl show -p ReadWritePaths -p ReadOnlyPaths $V
  python3 $SRC/setup_zones.py check
  echo "STEP 5 DONE ($(sha256sum "$0" | cut -c1-64))" ;;

*) stop "install, break, broken or check" ;;
esac
