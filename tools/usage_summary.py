#!/usr/bin/env python3
"""Token and cache metrics of a retained CR-0006 run, read from the host-written gateway usage logs (FR-EV-04
reconciliation; no model call). Each sample of each trial left <run>/<config>/<task>/trial-<k>/sample-<n>/usage.jsonl,
one record per gateway request (asmh.security.gateway.UsageRecord). Every sample is cross-checked against the run's
report.json (call count and charged spend must match the trial record), so the summary is bound to that report;
a mismatch is listed, never silently included, and so is a trial whose record does not name its samples (P0A-01).

  usage_summary.py --run-dir DIR --run-id ID --source R1 --out usage.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def summarise(run_dir: Path, report: dict) -> dict:
    confs: dict[str, dict] = {}
    problems: list[str] = []
    for c in report["configurations"]:
        agg = {f: 0 for f in FIELDS} | {"requests": 0, "refused": 0, "charged_usd": 0.0, "usage_missing": 0}
        for t in c["trials"]:
            at = f"{c['id']}/{t['task']}/trial-{t['trial']}"
            try:
                samples = json.loads(t.get("detail") or "")["samples"]
            except (ValueError, KeyError, TypeError):
                samples = []
                if t.get("status") != "BUDGET_EXHAUSTED":      # that one never started
                    problems.append(f"{at}: the report does not name its samples ({t.get('status')}, spend {t.get('spend_usd')})")
            for p in sorted((run_dir / at).glob("sample-*/usage.jsonl")):
                if p.parent.name not in {f"sample-{n}" for n in range(1, len(samples) + 1)}:
                    problems.append(f"{at}/{p.parent.name}: a usage log the report does not name")
            for n, s in enumerate(samples, start=1):
                log = run_dir / c["id"] / t["task"] / f"trial-{t['trial']}" / f"sample-{n}" / "usage.jsonl"
                if not log.exists():
                    problems.append(f"{c['id']}/{t['task']}/trial-{t['trial']}/sample-{n}: no usage log")
                    continue
                recs = []
                for x in log.read_text().splitlines():
                    try:
                        recs.append(json.loads(x))
                    except ValueError:
                        problems.append(f"{at}/sample-{n}: a line of the usage log is cut off")
                charged = sum(r.get("charged_usd", 0.0) for r in recs)
                served = [r for r in recs if not r.get("refused")]
                if len(recs) != s.get("calls") and len(served) != s.get("calls"):
                    problems.append(f"{c['id']}/{t['task']}/trial-{t['trial']}/sample-{n}: {len(recs)} records, "
                                    f"report says {s.get('calls')} calls")
                if abs(charged - (-1.0 if s.get("spend") is None else s["spend"])) > 1e-9:
                    problems.append(f"{c['id']}/{t['task']}/trial-{t['trial']}/sample-{n}: charged {charged}, "
                                    f"report says {s.get('spend')}")
                for r in recs:
                    agg["requests"] += 1
                    agg["refused"] += bool(r.get("refused"))
                    agg["usage_missing"] += (not r.get("refused")) and not r.get("usage_reported", False)
                    agg["charged_usd"] += r.get("charged_usd", 0.0)
                    for f in FIELDS:
                        agg[f] += int(r.get(f, 0) or 0)
        inp = agg["input_tokens"] + agg["cache_creation_input_tokens"] + agg["cache_read_input_tokens"]
        confs[c["id"]] = {"tokens": {"agent_runtime": {f: agg[f] for f in FIELDS}},
                          "cache_efficiency": round(agg["cache_read_input_tokens"] / inp, 6) if inp else None,
                          "requests": agg["requests"], "refused": agg["refused"],
                          "usage_missing": agg["usage_missing"], "charged_usd": round(agg["charged_usd"], 9)}
    return {"configurations": confs, "problems": problems}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    rep_path = a.run_dir / "report.json"
    report = json.loads(rep_path.read_text())
    out = {"source": a.source, "run": a.run_id, "report_digest": report.get("report_digest"),
           "report_file_sha256": hashlib.sha256(rep_path.read_bytes()).hexdigest(), **summarise(a.run_dir, report)}
    out["digest"] = "sha256:" + hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()
    text = json.dumps(out, indent=1, sort_keys=True)
    if a.out:
        a.out.write_text(text + "\n")
    print(text)
    return 1 if out["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
