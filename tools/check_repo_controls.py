#!/usr/bin/env python3
"""IR07: report the repository host's REAL enforcement state, never infer it from CODEOWNERS or workflow files.

Usage: check_repo_controls.py <owner/repo> [--branch main] [--json out.json]
Queries the GitHub REST API (via `gh api`) for branch protection and rulesets on the protected branch. Each control
is ENFORCED only when the host reports it; anything the host refuses to report or does not have is NOT_ENFORCED or
UNVERIFIABLE. Exit 0 only when every required control is ENFORCED. Required controls (AGENTS.md role separation,
FR-IN-01 as applied to this repository):
  pr_required, code_owner_review, min_one_approval, dismiss_stale, required_checks (all CI jobs, strict = checks run
  on the up-to-date integrated head), enforce_admins, no_force_push, no_deletion.
"""
import argparse
import json
import subprocess
import sys

REQUIRED_CHECKS = ("baseline-integrity", "python", "eval-corpus", "formal", "ajv-differential", "contract-validator",
                   "contract-validator-full")


def gh(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    try:
        body = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        body = {"message": p.stdout.strip() or p.stderr.strip()}
    return p.returncode == 0, body


def evaluate(prot):
    """Map a branch-protection API body to control states; absent or false settings are NOT_ENFORCED."""
    rv = prot.get("required_pull_request_reviews") or {}
    rc = prot.get("required_status_checks") or {}
    ctx = set(rc.get("contexts") or []) | {c.get("context") for c in rc.get("checks") or []}

    def val(b):
        return "ENFORCED" if b else "NOT_ENFORCED"
    return dict(
        pr_required=val(bool(rv)),
        code_owner_review=val(rv.get("require_code_owner_reviews") is True),
        min_one_approval=val((rv.get("required_approving_review_count") or 0) >= 1),
        dismiss_stale=val(rv.get("dismiss_stale_reviews") is True),
        required_checks=val(rc.get("strict") is True and all(any(str(c).startswith(r) for c in ctx)
                                                              for r in REQUIRED_CHECKS)),
        enforce_admins=val((prot.get("enforce_admins") or {}).get("enabled") is True),
        no_force_push=val(not (prot.get("allow_force_pushes") or {}).get("enabled", False)),
        no_deletion=val(not (prot.get("allow_deletions") or {}).get("enabled", False)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--json")
    a = ap.parse_args()
    controls = {k: "UNVERIFIABLE" for k in ("pr_required", "code_owner_review", "min_one_approval", "dismiss_stale",
                                             "required_checks", "enforce_admins", "no_force_push", "no_deletion")}
    ok, prot = gh(f"repos/{a.repo}/branches/{a.branch}/protection")
    rs_ok, rulesets = gh(f"repos/{a.repo}/rules/branches/{a.branch}")
    notes = []
    if ok:
        controls.update(evaluate(prot))
    elif prot.get("message") == "Branch not protected":
        controls.update({k: "NOT_ENFORCED" for k in controls})   # host answered: nothing configured
        notes.append("branch protection: host reports the branch is not protected")
    else:
        notes.append(f"branch protection: host refused ({prot.get('message', '')[:160]})")
    if not rs_ok:
        notes.append(f"rulesets: host refused ({rulesets.get('message', '')[:160]})")
    elif not ok and rulesets:
        notes.append("rulesets present but not evaluated control by control; reported UNVERIFIABLE")
    status = "ENFORCED" if all(v == "ENFORCED" for v in controls.values()) else "NOT_ENFORCED_OR_UNVERIFIABLE"
    out = {"repo": a.repo, "branch": a.branch, "status": status, "controls": controls, "notes": notes,
           "reviewer_separation": "UNVERIFIABLE: needs at least one reviewer account other than the builder's, "
                                  "with code-owner review required (host reports collaborators only to admins)"}
    txt = json.dumps(out, indent=1)
    print(txt)
    if a.json:
        open(a.json, "w").write(txt + "\n")
    sys.exit(0 if status == "ENFORCED" else 1)


if __name__ == "__main__":
    main()
