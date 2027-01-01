# On the UAE computer, in Ubuntu: installs the frozen version, checks it, then waits for the short free run's signature. usage: bash uae-install.sh
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
[ ${#C} = 40 ] && [ ${#T} = 40 ] || { echo "STOP: the version is not set yet. Tell me"; exit 1; }
SRC=/opt/asmh-zones/src; Z=$SRC/tools/setup_zones.py; OUT=~/asmh-exchange/heldout-request.json
V=asmh-verification-controller; S=/srv/asmh/data/$V; H=/var/lib/asmh-heldout; PYI="/opt/asmh-zones/venv/bin/python -I -B"
cd /; sudo -v
mountpoint -q /srv/asmh/data && mountpoint -q /srv/asmh/custody || { echo "STOP: the volumes are closed. Tell me"; exit 1; }
! pgrep -u "$USER" -f Runner.Worker > /dev/null || { echo "STOP: a run is active. Tell me"; exit 1; }
U=$(sudo cat ~/actions-runner/.service); sudo systemctl stop "$U"
echo "== 1 of 4: the new version"
sudo git -C $SRC fetch -q origin; sudo git -C $SRC fetch -q origin $C; sudo git -C $SRC checkout -q --detach $C; sudo chmod -R go-w /opt/asmh-zones
echo "== 2 of 4: install (up to 25 minutes, long pauses are normal)"
sudo python3 $Z install --runner "$USER" --total-usd 16 --max-run-usd 10
echo "== 3 of 4: start and check"
sudo python3 $Z start
for s in asmh-signer asmh-broker $V; do
  for i in $(seq 120); do ! sudo test -S /run/$s/sessions.sock || break; sleep 1; done
  sudo test -S /run/$s/sessions.sock || { sudo journalctl -b -u $s --no-pager -n 30; echo "STOP: $s does not answer"; exit 1; }
done
sudo python3 $Z check
echo "== 4 of 4: the request for the hidden suite"
SUITE=$(sudo find $H/zip -name suite.json -not -path '*__MACOSX*' -printf '%h\n'); [ "$(echo "$SUITE" | grep -c .)" = 1 ] || { echo "STOP: the unpacked hidden suite was not found"; exit 1; }
for f in raw aggregate result summary; do                                     # the records of the earlier version's check stay, under their own name
  if sudo test -e $H/$f.json && ! sudo test -e $H/before-${C:0:8}-$f.json; then sudo mv -n $H/$f.json $H/before-${C:0:8}-$f.json; fi
done
if sudo test -e $H/request.json; then sudo rm $H/request.json; fi
sudo runuser -u $V -g $V -G kvm -- env -i -C $S PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=$S TMPDIR=$S/tmp $PYI -m asmh.evals.heldout_approval request --suite "$SUITE" --microvm-artefacts $S/vm --microvm-rootfs $S/vm/rootfs.ext4 --out $H/request.json
sudo cat $H/request.json > "$OUT"
GOT=$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True).encode()).hexdigest())' "$OUT")
sudo systemctl start "$U"; sleep 5; echo "runner: $(systemctl is-active "$U")"
[ "$GOT" = "$GOT_WANTED" ] || { echo "STOP: your signature for the hidden suite does not fit this version. Send me this:"; cat "$OUT"; exit 1; }
echo "INSTALLED AND CHECKED: $C"
[ -z "${NO_ROUNDS:-}" ] || exit 0
exec bash "$HERE/rounds-uae.sh" free
