# On the UAE computer: puts today's signed verifier result in its place (an older file of the same name steps aside), then asks the gate. usage: bash verifier-status-uae.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; V=asmh-verifier@sha256:e9cd5b0e5a5a7b7ff468176dd5d2df4aff073f10868f82d88fdd1075fba31d3f
cd ~/asmh-exchange/; F=heldout-result.json; NEW=
for f in heldout-result*.json; do if [ -f "$f" ] && grep -q "$V" "$f" && grep -q signature "$f"; then NEW=$f; fi; done
if [ -f $F ] && ! grep -q "$V" $F; then mv $F "earlier-heldout-$(date +%H%M%S).json"; echo "the old file of 31 December stepped aside"; fi
if [ -z "$NEW" ]; then echo "NOW COPY: TeamViewer, heldout-result.json from the Mac's Downloads to this computer's Downloads. Then run this same line again."; exit 0; fi
[ "$NEW" = $F ] || { mv "$NEW" $F; echo "found as $NEW"; }
exec bash "$HERE/verifier-check-uae.sh" status
