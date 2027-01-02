# On the UAE computer, in Ubuntu: the whole morning in one block. It asks for your password, then it goes on alone:
# 1 the separate test user with its runner, 2 a look whether the verifier check is there, 3 the new version, 4 the test runner on, then it waits for the free run's rounds.
# usage: bash morning-uae.sh          (it can be started again: finished steps are not repeated)
set -Eeuo pipefail
trap 'echo "MORNING NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; [ ${#C} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
cd /; sudo -v
while sleep 50; do sudo -n -v 2> /dev/null || true; done & KEEP=$!; trap 'kill $KEEP 2> /dev/null || true' EXIT
say() { echo; echo "######## $(TZ=Asia/Kolkata date +%H:%M) India: $*"; }
DONE=~/asmh-exchange/morning-${C:0:8}; mkdir -p "$DONE"
for f in user variable; do if [ -e ~/asmh-exchange/morning-c972f9ad/$f ]; then touch "$DONE/$f"; fi; done       # the test user of this morning stays
mountpoint -q /srv/asmh/data && mountpoint -q /srv/asmh/custody || { echo "STOP: the volumes are closed. Tell me"; exit 1; }
say "1 of 4: the separate test user"
if [ ! -e "$DONE/user" ]; then NO_START=1 bash "$HERE/free-runner-uae.sh" install; touch "$DONE/user"; fi
if [ ! -e "$DONE/variable" ]; then
  read -rp "When you have changed the variable on GitHub, press Enter here. After that you are not needed for about 1 hour. " _ < /dev/tty; touch "$DONE/variable"
fi
if pgrep -u asmh-free -f Runner.Worker > /dev/null; then
  echo "the sandbox test of this version is running: I wait until it has ended (about 25 minutes from its start), then I go on alone"
  while pgrep -u asmh-free -f Runner.Worker > /dev/null; do sleep 5; done
fi
if systemctl is-active -q asmh-free-runner.service; then bash "$HERE/free-runner-uae.sh" stop; fi
say "2 of 4: the verifier check of 1 January"
. <(grep '^V=' "$HERE/verifier-result-mac.sh")
if grep -qs "$V" ~/asmh-exchange/heldout-aggregate.json; then echo "valid and still right for this version: not repeated"
else echo "STOP: its result is not on this computer. Tell me"; exit 1; fi
say "3 of 4: the new version, about 3 minutes"
if [ ! -e "$DONE/install" ]; then NO_ROUNDS=1 bash "$HERE/uae-install.sh"; touch "$DONE/install"; fi
say "4 of 4: the test runner on"
bash "$HERE/free-runner-uae.sh" start
say "MORNING DONE. Leave this window open. The rounds of the free run come here."
kill $KEEP 2> /dev/null || true; trap - EXIT
exec bash "$HERE/rounds-uae.sh" free
