# On the Mac: the signing rounds. usage: bash rounds-mac.sh free|e07
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; W=~/asmh-sign-p2; [ ${#T} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
[ -d $W ] || git clone -q https://github.com/pmgarg/asmh $W
cd $W; git fetch -q origin; git fetch -q origin $T; git checkout -q --detach $T
exec python3 "$HERE/rounds-mac.py" "${1:-free}"
