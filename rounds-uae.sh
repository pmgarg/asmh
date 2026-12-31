# On the UAE computer, in Ubuntu: the signing rounds. usage: bash rounds-uae.sh free|e07
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
case "${1:-free}" in free) RES=reservation:exit-cp33-protected-3 ;; e07) RES=reservation:exit-cp31-e07-1 ;; *) echo "free or e07"; exit 1 ;; esac
mountpoint -q /srv/asmh/data || { echo "STOP: the volumes are closed. Tell me"; exit 1; }
command -v uv > /dev/null || { echo "STOP: uv is not installed. Tell me"; exit 1; }
mkdir -p ~/asmh-exchange
if [ "${1:-free}" = e07 ]; then                                            # the signed result of the verifier check, where the run looks for it
  [ -s ~/asmh-exchange/heldout-result.json ] || { echo "STOP: heldout-result.json is not in asmh-exchange. Tell me"; exit 1; }
  mkdir -p -m 700 ~/asmh-private; install -m 600 ~/asmh-exchange/heldout-result.json ~/asmh-private/heldout-result.json; echo "the verifier's result is in its place"
fi
cd ~ && exec python3 "$HERE/rounds-uae.py" "${1:-free}" "$RES" c3c4fc25890792c0a800388ebd4b2c321dc36b52
