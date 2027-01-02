# FR-VR-19 on the UAE computer: the verifier check with the hidden suite, USD 0. Only counts leave the service's folder.
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
C=asmh-verification-controller; S=/srv/asmh/data/$C; H=/var/lib/asmh-heldout; X=~/asmh-exchange
as() { sudo runuser -u $C -g $C -G kvm -- env -i -C $S PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=$S TMPDIR=$S/tmp /opt/asmh-zones/venv/bin/python -I -B -m "$@"; }
VM=(--microvm-artefacts $S/vm --microvm-rootfs $S/vm/rootfs.ext4)
cd /; sudo -v
while sleep 50; do sudo -n -v 2> /dev/null || true; done & KEEP=$!; trap 'kill $KEEP 2> /dev/null || true' EXIT      # the password is asked once, not again after a long check
if pgrep -u "$USER" -f Runner.Worker > /dev/null; then
  echo "A run is going on. The check begins by itself when it has ended. Leave this window open."
  while pgrep -u "$USER" -f Runner.Worker > /dev/null; do sleep 5; done
fi
case "${1:-run}" in
run)
  SUITE=$(sudo find $H/zip -name suite.json -not -path '*__MACOSX*' -printf '%h\n'); [ "$(echo "$SUITE" | grep -c .)" = 1 ] || { echo "STOP: the unpacked hidden suite was not found"; exit 1; }
  ! sudo test -e $H/raw.json || { echo "STOP: there is a result already. Tell me"; exit 1; }
  echo "started $(TZ=Asia/Kolkata date "+%Y-%m-%d %H:%M") (time in India)"
  as asmh.verify.qualification run --suite "$SUITE" "${VM[@]}" --out $H/raw.json || echo "(the check says it is not valid; I look at the counts)"
  as asmh.evals.heldout_approval aggregate --raw $H/raw.json --out $H/aggregate.json
  sudo cat $H/aggregate.json > $X/heldout-aggregate.json
  echo "CHECK RUN DONE. Send me this:"; cat $X/heldout-aggregate.json ;;
status)
  SUM=summary-$(date +%Y%m%d-%H%M%S).json                                 # a file of its own for every question: the gate never writes over an earlier one
  [ -s $X/heldout-result.json ] || { echo "STOP: heldout-result.json is not in asmh-exchange"; exit 1; }
  sudo git -C /opt/asmh-zones/src fetch -q origin
  for f in heldout-suite-approvals reviewers/register; do sudo git -C /opt/asmh-zones/src show origin/governance/phase1-controls:governance/$f.json | sudo tee $H/$(basename $f).json > /dev/null; done
  sudo install -o $C -g $C -m 600 $X/heldout-result.json $H/result.json
  as asmh.evals.heldout_approval status --result $H/result.json --approvals $H/heldout-suite-approvals.json --register $H/register.json "${VM[@]}" --summary $H/$SUM || echo "(not in force)"
  sudo test -s $H/$SUM || { echo "STOP: the gate wrote no summary this time; no older one is shown. Send me the lines above"; exit 1; }
  sudo cat $H/$SUM | tee $X/heldout-summary.json; echo; echo "STATUS DONE. Send me the lines above." ;;
esac
