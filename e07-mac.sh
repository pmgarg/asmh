# On the Mac: the owner's signature for the USD 10 run on its final version, then the signing rounds. usage: bash e07-mac.sh [sign]   (sign: only the signature)
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; K=~/.asmh-owner/owner-approver.cred; OUT=~/Downloads/protocol-e07-3.signed.json
[ ${#C} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
[ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
if ! { [ -f "$OUT" ] && grep -q "$C" "$OUT"; }; then
  read -r -p "This signature allows ONE run of version ${C:0:8} with claude-sonnet-5-5 for at most USD 10. Type GO FOR E07: " A
  [ "$A" = "GO FOR E07" ] || { echo "STOP: nothing was signed"; exit 1; }
  cd ~/asmh-sign; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C
  if [ -f "$OUT" ]; then mv "$OUT" "$OUT.old-$(date +%H%M%S)"; fi
  python3 tools/reviewer_cli.py protocol-review --decision APPROVED --decision-ref "owner's go for the second attempt of E07, USD 10" --credential-file "$K" --out "$OUT" \
    --scope "$RES_E07,usd=10,program=tests/dev/kvm_real_e07_trial.py,model=claude-sonnet-5-5,request=full"
fi
echo; echo "SIGNED. Upload this file from Downloads here now: protocol-e07-3.signed.json"; echo
[ "${1:-}" != sign ] || exit 0
exec bash "$HERE/rounds-mac.sh" e07
