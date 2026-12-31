# On the Mac: one signature under the archive's present end, so that a run may go on. The request lies beside this file. usage: bash checkpoint-mac.sh
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/checkpoint.env"      # COMMIT GENERATION MAX_TAIL REASON REF
K=~/.asmh-owner/owner-approver.cred; [ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
cd ~/asmh-sign; git fetch -q origin; git fetch -q origin "$COMMIT"; git checkout -q --detach "$COMMIT"
W=$(mktemp -d); G=origin/governance/phase1-controls:governance
git fetch -q origin +refs/heads/governance/phase1-controls:refs/remotes/origin/governance/phase1-controls
git show $G/archive-chain-checkpoints.json > "$W/checkpoints.json"; git show $G/reviewers/register.json > "$W/register.json"
OUT=~/Downloads/checkpoint-$GENERATION.signed.json
python3 tools/reviewer_cli.py archive-checkpoint --request "$HERE/checkpoint-request.json" --generation "$GENERATION" --max-tail "$MAX_TAIL" --reason "$REASON" --ref "$REF" \
  --checkpoints "$W/checkpoints.json" --register "$W/register.json" --credential-file "$K" --out "$OUT"
echo "CHECKPOINT SIGNED. Upload this file here: $OUT"
