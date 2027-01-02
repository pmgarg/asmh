# On the Mac: sign the counts of the verifier check (FR-VR-19) and write what happened into the access list.
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
. "$(cd "$(dirname "$0")" && pwd)/version.env"; K=~/.asmh-owner/owner-approver.cred; D=~/Downloads; L=$D/held_out_list.py
[ -s $D/heldout-aggregate.json ] || { echo "STOP: heldout-aggregate.json is not in Downloads"; exit 1; }
A=$(ls -t $D/asmh-suite-*/heldout-approval.signed.json 2> /dev/null | head -1); [ -n "$A" ] || { echo "STOP: your approval of the hidden suite was not found in Downloads"; exit 1; }
V=asmh-verifier@sha256:e9cd5b0e5a5a7b7ff468176dd5d2df4aff073f10868f82d88fdd1075fba31d3f
grep -q "$V" $D/heldout-aggregate.json || { echo "STOP: heldout-aggregate.json in Downloads is an older one. Copy the new one with TeamViewer first"; exit 1; }
grep -q "$V" "$A" || A=$(grep -ls "$V" $D/asmh-suite-*/heldout-approval.signed.json $D/heldout-approval*.signed.json $D/suite-4.signed.json 2> /dev/null | tail -1 || true); [ -n "$A" ]
if [ -f $D/heldout-result.json ]; then
  if grep -q "$V" $D/heldout-result.json; then echo "the verifier result is signed already"; exit 0; fi
  mv $D/heldout-result.json $D/heldout-result.old-$(date +%H%M%S).json
fi
[ -f "$L" ] || { echo "STOP: $L is not there"; exit 1; }
cd ~/asmh-sign; git fetch -q origin $C; git checkout -q --detach $C
python3 tools/reviewer_cli.py heldout-result --aggregate $D/heldout-aggregate.json --approval "$A" --credential-file $K --out $D/heldout-result.json
T="2027-01-01 23:18"                                                        # the line "started" of the check, India time
add() { printf '%s\n' "$1" $2 "$T" "Prateek, program asmh.verify.qualification run" DESKTOP-OTPPC3L "$3" yes | python3 "$L" add | grep -o 'LINE [0-9]* WRITTEN'; }
add 1 4 "the verifier check FR-VR-19"
add 4 "7 written" "raw result of the verifier check FR-VR-19, stays in the folder of the verification service"
python3 "$L" show; python3 "$L" sign
echo "RESULT SIGNED. TeamViewer: copy heldout-result.json from Downloads to the UAE computer's Downloads. Send me list.jsonl and list.jsonl.sig."
