# Sign the policy bundle 1.2.0-phase4.0 (CR-0112), each signer on their own computer (macOS or Linux), in a fresh clone:
#   bash tests/dev/owner_sign_policy.sh prateek           the author: writes ~/Downloads/policy-1.2.0-signed-by-prateek.json, for Neha
#   bash tests/dev/owner_sign_policy.sh neha              the approver: needs that file in ~/Downloads; writes ~/Downloads/policy-1.2.0-signed-by-both.json
# The key ($KEY, else ~/asmh-keys/cosign.key) and its password stay on this computer; both files hold signatures only. It signs exactly the reviewed digest or nothing.
set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send all lines above."' ERR
WHO="${1:-}"; KEY="${KEY:-$HOME/asmh-keys/cosign.key}"; TO="${TO:-$HOME/Downloads}"; REGISTER="${REGISTER:-governance/policies/policy-signers.json}"
REVIEWED=sha256:20cc7d6c8520a36fb156e2154bed3471035095ea95a7ba18e370a489d2b4ef57
FIRST="$TO/policy-1.2.0-signed-by-prateek.json"; BOTH="$TO/policy-1.2.0-signed-by-both.json"
stop() { echo "STOP: $1"; exit 1; }
cd "$(dirname "$0")/../.."
case "$WHO" in prateek|neha) ;; *) stop "say who signs: prateek or neha";; esac
[ -f "$KEY" ] || stop "no key at $KEY. If yours lies elsewhere: KEY=/path/to/cosign.key bash tests/dev/owner_sign_policy.sh $WHO"
[ -f "$(dirname "$KEY")/cosign.pub" ] || stop "cosign.pub must lie beside $KEY"
[ "$WHO" = prateek ] || [ -f "$FIRST" ] || stop "put the file that Prateek sent you here: $FIRST"
echo "Preparing the signing tools (once, one to three minutes) ..."
mkdir -p .signing; UV="$(command -v uv || true)"
if [ -z "$UV" ]; then [ -x .signing/bin/uv ] || { python3 -m venv .signing; .signing/bin/pip install -q --disable-pip-version-check uv; }; UV=.signing/bin/uv; fi
run() { "$UV" run -q --frozen --no-dev python "$@"; }
run tools/fetch_policy_tools.py > /dev/null
B=.signing/bundle; rm -rf "$B"; cp -R tests/dev/data/proposed-policy-1.2.0 "$B"
IS="$(sh tools/bundle_digest.sh "$B")"; echo "policy file: $IS"
[ "$IS" = "$REVIEWED" ] || stop "this is not the reviewed policy file"
run - "$REGISTER" "$(dirname "$KEY")/cosign.pub" "$WHO" <<'PY' || stop "the key at $KEY is not the one registered for $WHO"
import json
import sys
from pathlib import Path

from asmh.security.api import key_id

register, pub, who = sys.argv[1:]
mine = [s for s in json.loads(Path(register).read_text())["signers"] if s["keyid"] == key_id(Path(pub).read_text("ascii"))]
sys.exit(0 if [s["principal"] for s in mine] == [who] else 1)
PY
if [ "$WHO" = prateek ]; then
  run tools/policy_sign.py sign --bundle "$B" --as author --principal prateek --reviewer neha --decision-ref "CR-0110 CR-0112 CR-0120 CR-0150" --key "$KEY"
  cp "$B/signatures/bundle.dsse.json" "$FIRST"; echo; echo "DONE. Send this file to Neha: $FIRST"
else
  mkdir -p "$B/signatures"; cp "$FIRST" "$B/signatures/bundle.dsse.json"
  run tools/policy_sign.py cosign-review --bundle "$B" --principal neha --register "$REGISTER" --key "$KEY"
  run tools/policy_sign.py verify --bundle "$B" --register "$REGISTER"
  cp "$B/signatures/bundle.dsse.json" "$BOTH"; echo; echo "DONE. Send this file to Prateek: $BOTH"
fi
