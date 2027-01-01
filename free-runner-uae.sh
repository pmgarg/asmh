#!/bin/bash
# On the UAE computer, in Ubuntu: a separate Linux user "asmh-free" with its own Docker and its own GitHub runner, for the USD 0 microVM
# tests while pmgarg is away. It gets no key, no store and no password-free sudo except the test network helper.
# usage: bash free-runner-uae.sh install | stop | start | check
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
ME="${USER:-$(id -un)}"; F=asmh-free; H=/home/$F; R=$H/actions-runner; UNIT=asmh-free-runner.service; RULE=/etc/sudoers.d/asmh-free-net
SRC=/opt/asmh-zones/src; NET=/usr/local/sbin/asmh-bench-net; DOOR=asmh-no-windows.service; URL=https://github.com/pmgarg/asmh
PAID=/home/$ME:/home/$ME/.config/asmh:/home/$ME/asmh-private:/srv/asmh/data:/srv/asmh/custody:/var/lib/asmh-heldout
OLD=/home/asmh-paid:/home/asmh-paid/.config/asmh:/home/asmh-paid/.config/asmh/anthropic-api-key
stop() { echo "STOP: $*"; exit 1; }
[ "$(hostname)" = "${ASMH_HOST:-DESKTOP-OTPPC3L}" ] && [ "$(id -u)" != 0 ] || stop "run it in Ubuntu on DESKTOP-OTPPC3L, as your own user"
cd /; sudo -v
as() { local u; u=$(id -u $F); sudo runuser -u $F -- env -i -C $H HOME=$H USER=$F LOGNAME=$F LANG=C.UTF-8 PATH=$H/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  XDG_RUNTIME_DIR=/run/user/$u DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$u/bus "$@"; }
rule() { echo "$F ALL=(root) NOPASSWD: $NET" | sudo tee $RULE.new > /dev/null; sudo chmod 0440 $RULE.new; sudo visudo -cqf $RULE.new; sudo mv $RULE.new $RULE; }

way() { if [ -d /run/WSL ]; then sudo chgrp "$ME" /run/WSL; sudo chmod 0750 /run/WSL; fi; }          # the sockets that start Windows programs: not for the new user

check() {
  echo "== what the new user can reach"
  sudo cat $SRC/tools/runner_separation_canary.py | as ASMH_PAID_STATE_PATHS="$PAID" python3 -I -B -
  local s said
  for s in /run/asmh-signer/sessions.sock /run/asmh-broker/sessions.sock /run/asmh-verification-controller/sessions.sock \
           /run/docker.sock /run/containerd/containerd.sock /run/user/$(id -u)/docker.sock $(sudo find /run/WSL -type s 2> /dev/null || true); do
    [ -z "$(as python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_UNIX)
try: s.connect(sys.argv[1]); print("REACHED")
except OSError: pass' "$s")" ] || stop "the new user reaches $s"
  done; echo "signer, broker, verification service, other Docker sockets and the way to Windows programs: not reachable"
  systemctl is-active -q $DOOR || stop "$DOOR is not active: the way to Windows programs is open"
  # Windows folders: every mount of a Windows disk, and everything under /mnt. WSL's own read-only graphics drivers are the one exception
  said=$(as python3 -I -c 'import os
bad = []
for line in open("/proc/self/mounts"):
    dev, at, kind, opts = line.split()[:4]
    at = at.encode().decode("unicode_escape")
    if kind in ("9p", "drvfs", "virtiofs", "v9fs") and not (at.startswith("/usr/lib/wsl/") and "ro" in opts.split(",")):
        bad.append(at)
for top in ("/mnt", "/mnt/asmh-c"):
    for name in (os.listdir(top) if os.access(top, os.R_OK | os.X_OK) else []):
        at = os.path.join(top, name)
        if any(os.path.lexists(os.path.join(at, x)) for x in ("Windows", "Users", "windows", "users", "Program Files")):
            bad.append(at)
def open_(p):
    try: os.listdir(p); return True
    except OSError: return False
print("\n".join(sorted({b for b in bad if open_(b)})))')
  [ -z "$said" ] || stop "the new user can open Windows folders: $said"
  echo "Windows folders: none can be opened"
  ! id -nG $F | tr ' ' '\n' | grep -Eqx 'sudo|docker|disk|shadow|kmem|lxd|adm|root' || stop "the new user is in a group it must not be in: $(id -nG $F)"
  said=$(sudo -l -U $F | grep -c NOPASSWD || true); sudo -l -U $F | grep -F NOPASSWD | grep -vF "(root) NOPASSWD: $NET" && stop "sudo allows more than the network helper"
  [ "$said" = "${1:-1}" ] || stop "sudo has $said lines for the new user"
  as python3 -I -c 'import os; os.close(os.open("/dev/kvm", os.O_RDWR))'; echo "microVMs: allowed"
  echo "groups: $(id -nG $F)"
}

case "${1:-}" in
install)
  ! pgrep -f Runner.Worker > /dev/null || stop "a run is active"
  [ "$(df --output=avail -BG / | tail -1 | tr -dc 0-9)" -ge "${ASMH_MIN_GB:-40}" ] || stop "less than 40 GB free: $(df -h / | tail -1)"
  sudo test -f $SRC/tools/runner_separation_canary.py || stop "the installed version was not found"
  echo "== 1 of 4: the user"
  id $F > /dev/null 2>&1 || sudo adduser --quiet --disabled-password --gecos "" $F
  sudo chmod 0700 $H; sudo usermod -aG kvm $F
  grep -q "^$F:" /etc/subuid && grep -q "^$F:" /etc/subgid || stop "the new user has no subordinate ids"
  sudo cmp -s $SRC/tools/host/asmh-bench-net $NET || sudo install -o root -g root -m 0755 $SRC/tools/host/asmh-bench-net $NET
  rule; way
  echo "== 2 of 4: its own Docker"
  sudo loginctl enable-linger $F
  for i in $(seq 30); do sudo test -S /run/user/$(id -u $F)/bus && break; sleep 1; done
  as docker info > /dev/null 2>&1 || { as dockerd-rootless-setuptool.sh install > /tmp/asmh-free-docker.txt 2>&1 || { tail -15 /tmp/asmh-free-docker.txt; false; }; }
  for i in $(seq 30); do as docker info > /dev/null 2>&1 && break; sleep 1; done
  as docker info --format '{{.SecurityOptions}}' | grep -q name=rootless
  LIM=$(as docker info --format '{{.MemoryLimit}} {{.PidsLimit}} {{.CPUCfsQuota}}'); [ "$LIM" = "true true true" ] || stop "Docker limits: $LIM"
  echo "== 3 of 4: its own runner"
  if ! sudo test -f $R/.runner; then
    sudo rm -rf $R; sudo -u $F mkdir -m 0700 $R          # only this script's own, unfinished folder
    tar -C ~/actions-runner -chf - bin externals config.sh env.sh run.sh $(cd ~/actions-runner; ls run-helper.sh.template safe_sleep.sh 2> /dev/null || true) | sudo -u $F tar -C $R --no-same-owner -xf -
    echo "Open $URL/settings/actions/runners/new?arch=x64&os=linux in the browser. In the line ./config.sh, copy only the word after --token."
    read -rsp "Paste it here (it stays hidden), then Enter: " TOKEN < /dev/tty; echo
    as ACTIONS_RUNNER_INPUT_TOKEN="$TOKEN" bash -c "cd $R && ./config.sh --unattended --url $URL --name uae-free --labels kvm,asmh-free --replace" | grep -v '^$' | tail -4
    unset TOKEN
  fi
  sudo tee /etc/systemd/system/$UNIT > /dev/null <<U
[Unit]
Description=GitHub runner of the user $F (USD 0 tests only)
After=network-online.target user@$(id -u $F).service $DOOR
Requires=$DOOR
Wants=network-online.target

[Service]
ExecStartPre=+/bin/sh -c '[ ! -d /run/WSL ] || { chgrp $ME /run/WSL && chmod 0750 /run/WSL; }'
User=$F
WorkingDirectory=$R
Environment=PATH=$H/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$R/run.sh
Restart=always
RestartSec=10
KillMode=mixed
KillSignal=SIGINT
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
U
  echo "== 4 of 4: checks"; check 1
  sudo systemctl daemon-reload
  if [ -n "${NO_START:-}" ]; then echo "test runner: registered, still off"
  else sudo systemctl enable -q $UNIT; sudo systemctl restart $UNIT; sleep 8; echo "test runner: $(systemctl is-active $UNIT)"; fi
  echo "FREE RUNNER READY. Now put this line, whole, into $URL/settings/variables/actions/ASMH_PAID_STATE_PATHS (field Value), then Update variable:"
  echo "$OLD:$PAID" ;;
stop)
  ! pgrep -u $F -f Runner.Worker > /dev/null || stop "a test is running there"
  sudo systemctl disable -q --now $UNIT; sudo rm -f $RULE; as systemctl --user stop docker.service docker.socket 2> /dev/null || as systemctl --user stop docker.service
  ! pgrep -u $F -f 'Runner.Listener|firecracker' > /dev/null || stop "something of the test user still runs"
  echo "FREE RUNNER OFF: the computer belongs to the free run or the USD 10 run alone" ;;
start)
  ! pgrep -u "$ME" -f Runner.Worker > /dev/null || stop "a run of the trial runner is active"
  rule; way; as systemctl --user start docker.service; check 1; sudo systemctl enable -q --now $UNIT; sleep 8; echo "test runner: $(systemctl is-active $UNIT)" ;;
check) check "$([ -f $RULE ] 2>/dev/null && echo 1 || { sudo test -f $RULE && echo 1 || echo 0; })" ;;
*) echo "usage: bash free-runner-uae.sh install | stop | start | check"; exit 2 ;;
esac
