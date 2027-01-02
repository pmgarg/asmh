#!/usr/bin/env python3
"""Phase exit evidence bound to the exact candidate (review 05 IR21). The builder may run `observe` (it only reads
public job records); `sign` and `decide` run on the owner's evaluation account with the INDEPENDENT_VERIFIER
credential, which the builder never holds. No command accepts a key.

  phase0_evidence.py observe --commit SHA [--runner-run ID ...] --out OBS.json
        read the commit's tree and every CI check run at that exact commit (plus named runner runs and their
        head commit) from the GitHub API; record what was observed, nothing judged
  phase0_evidence.py prepare --obligation ID --outcome PASS|FAIL --observations OBS.json --signer ID --key-id KID
        --rationale TEXT --out RECORD.json
        an unsigned evidence record for one exit obligation, bound to git:<commit>:<tree>
  phase0_evidence.py sign --credential-file PATH --record RECORD.json --out SIGNED.json
        show the record, the owner types the confirmation phrase, the verifier's key signs it
  phase0_evidence.py decide --exit-report REPORT.json --observations OBS.json --register REGISTER.json
        --credential-file PATH --evidence-dir DIR
        phase_exit_decision with the signed-evidence resolver for the exact candidate (never an acceptance: that
        stays the owner's); exit code 0 only when the decision is CRITERIA_MET, 1 for any other decision
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, ValidationError  # noqa: E402
from asmh.evals.exit_report import phase_exit_decision  # noqa: E402
from asmh.evals.reviewers import (ReviewerRegister, ReviewerTrust, SignedEvidenceResolver,  # noqa: E402
                                  candidate_ref, load_credential, prepare_evidence, sign_evidence)

sys.path.insert(0, str(ROOT / "tools"))
from check_repo_controls import REQUIRED_CHECKS  # noqa: E402

REPO = "pmgarg/asmh"


def _gh(path: str) -> dict:
    return json.loads(subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True).stdout)


def observe(commit: str, runner_runs: list[str]) -> dict:
    c = _gh(f"repos/{REPO}/commits/{commit}")
    obs = []
    page = 1
    while True:
        cr = _gh(f"repos/{REPO}/commits/{commit}/check-runs?per_page=100&page={page}")
        for r in cr["check_runs"]:
            obs.append({"kind": "ci_check_run", "name": r["name"], "head_sha": r["head_sha"], "status": r["status"],
                        "conclusion": r["conclusion"], "url": r["html_url"], "completed_at": r["completed_at"]})
        if len(cr["check_runs"]) < 100:
            break
        page += 1
    for rid in runner_runs:
        r = _gh(f"repos/{REPO}/actions/runs/{rid}")
        obs.append({"kind": "runner_run", "id": rid, "name": r["name"], "head_sha": r["head_sha"],
                    "conclusion": r["conclusion"], "url": r["html_url"], "event": r["event"]})
    return {"commit": c["sha"], "tree": c["commit"]["tree"]["sha"], "candidate": candidate_ref(
        c["sha"], c["commit"]["tree"]["sha"]), "observations": obs,
        "all_ci_green_at_this_commit": all_ci_green(c["sha"], obs)}


def all_ci_green(commit: str, obs: list[dict]) -> bool:
    """SW4-04: every required check (check_repo_controls.REQUIRED_CHECKS, by exact name) succeeded at this commit, no
    other check run failed, and every named runner run succeeded. A skipped or absent required check is not green."""
    green = {o["name"] for o in obs if o["kind"] == "ci_check_run" and o["head_sha"] == commit
             and o["conclusion"] == "success"}
    return set(REQUIRED_CHECKS) <= green and all(
        o["conclusion"] == "success" or (o["kind"] == "ci_check_run" and o["conclusion"] == "skipped") for o in obs)


def _tty_confirm(summary: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("signing needs an interactive terminal: the owner must type the confirmation phrase")
    sys.stderr.write(summary)
    return input("> ")


def main(argv=None, confirm=_tty_confirm) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("observe")
    p.add_argument("--commit", required=True)
    p.add_argument("--runner-run", action="append", default=[])
    p.add_argument("--out", required=True)
    p = sub.add_parser("prepare")
    for a in ("--obligation", "--observations", "--signer", "--key-id", "--rationale", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--outcome", required=True, choices=("PASS", "FAIL"))
    p = sub.add_parser("sign")
    for a in ("--credential-file", "--record", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("decide")
    for a in ("--exit-report", "--observations", "--register", "--credential-file", "--evidence-dir"):
        p.add_argument(a, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "observe":
            out = observe(a.commit, a.runner_run)
        elif a.cmd == "prepare":
            obs = json.loads(Path(a.observations).read_text())
            out = prepare_evidence(ref=f"evidence:{a.obligation}:{obs['commit'][:12]}", obligation_id=a.obligation,
                                   candidate=obs["candidate"], outcome=a.outcome, observations=obs["observations"],
                                   verifier={"identity": a.signer, "role": "INDEPENDENT_VERIFIER",
                                             "key_id": a.key_id}, rationale=a.rationale)
        elif a.cmd == "sign":
            out = sign_evidence(json.loads(Path(a.record).read_text()), load_credential(Path(a.credential_file)),
                                confirm)
        else:
            obs = json.loads(Path(a.observations).read_text())
            trust = ReviewerTrust(ReviewerRegister.load(Path(a.register)), [load_credential(Path(a.credential_file))])
            recs = [json.loads(f.read_text()) for f in sorted(Path(a.evidence_dir).glob("*.json"))]
            out = phase_exit_decision(json.loads(Path(a.exit_report).read_text()), obs["candidate"],
                                      SignedEvidenceResolver(trust, recs))
    except (PolicyDenied, ValidationError, subprocess.CalledProcessError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    text = json.dumps(out, indent=1, sort_keys=True, default=str)
    if getattr(a, "out", None):
        with open(a.out, "x", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)
    return 1 if a.cmd == "decide" and out["status"] != "CRITERIA_MET" else 0    # P0EV-07


if __name__ == "__main__":
    sys.exit(main())
