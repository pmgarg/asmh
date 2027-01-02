# On the Mac: the owner's signature for the short free run (USD 0, no model) on the frozen version, then the signing window. usage: bash free-mac.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; K=~/.asmh-owner/owner-approver.cred; OUT=~/Downloads/protocol-free-8.signed.json
[ ${#C} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
[ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
if ! { [ -f "$OUT" ] && grep -q "$C" "$OUT"; }; then
  cd ~/asmh-sign; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C
  if [ -f "$OUT" ]; then mv "$OUT" "$OUT.old-$(date +%H%M%S)"; fi
  python3 tools/reviewer_cli.py protocol-review --decision APPROVED --decision-ref "phase 1 protected free run on the corrected version" --credential-file "$K" --out "$OUT" \
    --scope "$RES_FREE,usd=1.00,program=tests/dev/kvm_real_protected_e05.py,model=none,request=full"
fi
mkdir -p ~/Downloads/earlier-runs; for n in 8; do for w in sign answers; do if [ -f ~/Downloads/free-$w-$n.json ]; then mv ~/Downloads/free-$w-$n.json ~/Downloads/earlier-runs/stopped-run-$w-$n.json; fi; done; done
echo; echo "SIGNED. Upload this file from Downloads here now: protocol-free-8.signed.json"; echo
exec bash "$HERE/rounds-mac.sh" free
