#!/usr/bin/env bash
# Print a CR-0006 baseline report into the job log: a short per-configuration summary, then the whole report.json
# (gzip + base64, between markers, with its SHA-256) so it can be recovered from the log byte for byte.
set -euo pipefail
f="$1"
[ -f "$f" ] || { echo "no report at $f"; exit 1; }
python3 -I - "$f" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print(json.dumps({"status": r.get("status"), "environment_digest": r.get("environment_digest"),
                  "configurations": [{k: c.get(k) for k in ("id", "role", "mean", "ci95", "per_task", "spend_usd",
                                                             "total_budget_usd", "budget_refusals", "infra_failures",
                                                             "n_trials", "metrics_summary")} for c in r.get("configurations", [])]},
                 indent=1, default=str))
PY
echo "REPORT_SHA256 $(sha256sum "$f" | cut -d' ' -f1)"
echo "-----BEGIN ASMH BASELINE REPORT-----"
gzip -9c "$f" | base64 -w 1000
echo "-----END ASMH BASELINE REPORT-----"
