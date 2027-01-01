# On the Mac: both signatures of the frozen version, one after the other (hidden suite, short free run), then the signing window. usage: bash mac-1.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; V=asmh-verifier@sha256:e4fda2ec96a2e584d6abf67b0d529f45b794a8d4c63b2eec717664599a91470d
DONE="$(grep -ls "$V" ~/Downloads/asmh-suite-*/heldout-approval.signed.json ~/Downloads/heldout-approval.signed.json 2>/dev/null | tail -1 || true)"
if [ -z "$DONE" ]; then bash "$HERE/suite-mac.sh"; DONE="$(grep -ls "$V" ~/Downloads/asmh-suite-*/heldout-approval.signed.json | tail -1)"; fi
[ -f "$DONE" ]; cp "$DONE" ~/Downloads/suite-4.signed.json
echo; echo "1 of 2 SIGNED: the hidden suite. File in Downloads: suite-4.signed.json"; echo
exec bash "$HERE/free-mac.sh"
