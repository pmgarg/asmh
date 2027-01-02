# On the UAE computer, in a SECOND Ubuntu window: the proof of the free run's stop and resume. usage: bash stop-proof-uae.sh before|compare
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/version.env"
S=$(printf %s "$RES_FREE" | sha256sum | cut -c1-6); STATE=/srv/asmh/data/run-state/$S; X=~/asmh-exchange/rounds-$S
[ -f "$STATE/trial.db" ] || { echo "STOP: the run's state is not there. Tell me"; exit 1; }
mkdir -p -m 700 "$X"
case "${1:-}" in
  before) until python3 - "$STATE/trial-identity.json" <<'P'
import json, sys; sys.exit(json.load(open(sys.argv[1])).get("status") == "RUNNING")
P
          do echo "$(date +%H:%M:%S) the run is still ending; waiting"; sleep 15; done
          python3 - "$STATE/trial-identity.json" "$X/first-run" <<'P'
# the source reviews lie in the folder the trial kept from its earlier part: the signing window looks there
import json, pathlib, sys
d = ((json.load(open(sys.argv[1])).get("carried") or {}).get("source_review_dir") or "")
if d: pathlib.Path(sys.argv[2]).write_text(pathlib.Path(d).name.removeprefix("run-")); print("source reviews:", pathlib.Path(d).name)
P
          python3 "$HERE/stop-proof.py" before "$STATE" "$X/stop-1"; echo "SAVED. Send me all lines above" ;;
  compare) python3 "$HERE/stop-proof.py" compare "$STATE" "$X/stop-1"; echo "DONE. Send me all lines above" ;;
  *) echo "before or compare"; exit 1 ;;
esac
