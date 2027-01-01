# On the Mac, 1 January evening: every signature beside the rounds, one after the other. What is done already is skipped, so the line can be given again.
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"; . "$HERE/checkpoint.env"; D=~/Downloads
[ "$COMMIT" = "$C" ]
echo "1 of 3: the USD 10 run"; bash "$HERE/e07-mac.sh" sign
echo "2 of 3: the archive, so that the USD 10 run can go on after a stop"
if [ -f $D/checkpoint-$GENERATION.signed.json ]; then echo "signed already"; else bash "$HERE/checkpoint-mac.sh"; fi
echo "3 of 3: the verifier result"; bash "$HERE/verifier-result-mac.sh"
echo; echo "ALL THREE DONE. Upload here: protocol-e07-3.signed.json, checkpoint-$GENERATION.signed.json, list.jsonl, list.jsonl.sig"
echo "Copy with TeamViewer to the UAE computer's Downloads: heldout-result.json"
