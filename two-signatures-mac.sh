# On the Mac, in a second Terminal window beside the rounds: the verifier's result and the USD 10 run. What is done already is skipped. usage: bash two-signatures-mac.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "1 of 2: the verifier's result"; bash "$HERE/verifier-result-mac.sh"
echo "2 of 2: the USD 10 run"; bash "$HERE/e07-mac.sh" sign
echo; echo "BOTH DONE. Upload here: protocol-e07-3.signed.json, list.jsonl, list.jsonl.sig"
echo "Copy with TeamViewer to the UAE computer's Downloads: heldout-result.json"
