# On the Mac: the owner's signature for the short free run (USD 0, no model) on the frozen version, then the signing window. usage: bash free-mac.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; K=~/.asmh-owner/owner-approver.cred; OUT=~/Downloads/protocol-free-7.signed.json
[ ${#C} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
[ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
if ! { [ -f "$OUT" ] && grep -q "$C" "$OUT"; }; then
  cd ~/asmh-sign; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C
  if [ -f "$OUT" ]; then mv "$OUT" "$OUT.old-$(date +%H%M%S)"; fi
  python3 tools/reviewer_cli.py protocol-review --decision APPROVED --decision-ref "phase 1 protected free run on the corrected version" --credential-file "$K" --out "$OUT" \
    --scope "$RES_FREE,usd=1.00,program=tests/dev/kvm_real_protected_e05.py,model=none,request=full"
fi
echo "signed: the free run"
bash "$HERE/e07-mac.sh" sign                                                # the USD 10 run's signature too; the run itself still waits for the reviewer and the owner's word
echo; echo "BOTH SIGNED. Upload these two files from Downloads here now: protocol-free-7.signed.json and protocol-e07-4.signed.json"; echo
exec bash "$HERE/rounds-mac.sh" free
