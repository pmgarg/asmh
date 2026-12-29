# On the Mac: the signing rounds. usage: bash rounds-mac.sh free|e07
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
C=c3c4fc25890792c0a800388ebd4b2c321dc36b52; T=~/asmh-sign-p2; HERE="$(cd "$(dirname "$0")" && pwd)"
[ -d $T ] || git clone -q https://github.com/pmgarg/asmh $T
cd $T; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C
exec python3 "$HERE/rounds-mac.py" "${1:-free}"
