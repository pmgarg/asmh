# On the Mac: the owner's signature for the USD 10 run (E07) and two correcting lines in the access list. Only after the reviewer's GO.
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
C=2a6588d8cb833b31465fd522fe088bdf83989238; K=~/.asmh-owner/owner-approver.cred; D=~/Downloads; L=$D/held_out_list.py; OUT=$D/protocol-e07.signed.json
[ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
[ "$(shasum -a 256 "$L" 2> /dev/null | cut -c1-64)" = f10c7bb2c97cdcf1bba408a81580c0ef70678641757fbf9c5e13bdb5378cb3ed ] || { echo "STOP: held_out_list.py is not in Downloads or was changed"; exit 1; }
read -r -p "This signature allows ONE run of the final version with claude-sonnet-5-5 for at most USD 10. Type GO FOR E07: " A
[ "$A" = "GO FOR E07" ] || { echo "STOP: nothing was signed"; exit 1; }
cd ~/asmh-sign; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C
if [ -f "$OUT" ]; then mv "$OUT" "$OUT.old-$(date +%H%M%S)"; fi
echo; echo "=== 1 of 2: the USD 10 run ==="
python3 tools/reviewer_cli.py protocol-review --decision APPROVED --decision-ref "owner's go for E07, USD 10" --credential-file "$K" --out "$OUT" \
  --scope "reservation:exit-cp31-e07-1,usd=10,program=tests/dev/kvm_real_e07_trial.py,model=claude-sonnet-5-5,request=full"
echo; echo "=== 2 of 2: the list of the held-out files, two corrections ==="
T=$(python3 -c "from datetime import *; print(datetime(2026,12,31,9,22,tzinfo=timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M'))")
LIST=${ASMH_HELD_OUT_LIST:-~/.asmh-owner/held-out-access}/list.jsonl
fix() {                                                                     # LINE MATERIAL TIME WHY
  grep -q "\"action\":\"correction of line $1\"" "$LIST" || printf '%s\n' "$2" 7 "correction of line $1" "$3" Prateek DESKTOP-OTPPC3L "$4" yes | python3 "$L" add | grep -o 'LINE [0-9]* WRITTEN'
}
fix 10 1 "$T" "line 10 shows 10:31 UTC, when it was written; the check started at 09:22 UTC"
fix 11 4 unknown "line 11 shows 10:31 UTC, when it was written; the raw result was written at the end of the check, about 10:27 UTC"
grep '"action":"correction of line 10"' "$LIST" | grep -q '"when":"2026-12-31T09:22Z"' || { echo "STOP: the time of the correction is wrong. Do not sign, tell me"; exit 1; }
python3 "$L" sign
cp "$LIST" "$LIST.sig" "$D/"
echo; echo "E07 SIGNED. Upload these three files from Downloads here: protocol-e07.signed.json, list.jsonl and list.jsonl.sig."
