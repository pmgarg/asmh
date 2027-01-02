# On the UAE computer, in Ubuntu: the signing rounds. usage: bash rounds-uae.sh free|e07
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; [ ${#T} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
case "${1:-free}" in free) RES=$RES_FREE ;; e07) RES=$RES_E07 ;; *) echo "free or e07"; exit 1 ;; esac
mountpoint -q /srv/asmh/data || { echo "STOP: the volumes are closed. Tell me"; exit 1; }
command -v uv > /dev/null || { echo "STOP: uv is not installed. Tell me"; exit 1; }
mkdir -p ~/asmh-exchange
V=$(grep -m1 '^V=' "$HERE/verifier-result-mac.sh" | cut -d= -f2)            # the signed result of the verifier check, where the run looks for it
if grep -qs "$V" ~/asmh-exchange/heldout-result.json; then
  mkdir -p -m 700 ~/asmh-private; install -m 600 ~/asmh-exchange/heldout-result.json ~/asmh-private/heldout-result.json; echo "the verifier's result is in its place"
else echo "STOP: today's heldout-result.json is not in asmh-exchange. Tell me"; exit 1; fi
cd ~ && exec python3 "$HERE/rounds-uae.py" "${1:-free}" "$RES" "$T"
