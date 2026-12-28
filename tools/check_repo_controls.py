#!/usr/bin/env python3
"""IR07: report the repository host's REAL enforcement state, never infer it from CODEOWNERS or workflow files.

Usage: check_repo_controls.py <owner/repo> [--branch main] [--json out.json]
Queries the GitHub API (via `gh api`) for branch protection and rulesets on the protected branch. Each control has one
of three answers (DEC28-11): ENFORCED, the host says so in so many words; NOT_ENFORCED, the host says otherwise;
UNVERIFIABLE, the host did not report the setting. A setting that is missing from an answer is never taken for one that
is on. Exit 0 only when every required control is ENFORCED. Required controls (AGENTS.md role separation, FR-IN-01 as
applied to this repository):
  pr_required, code_owner_review, min_one_approval, dismiss_stale, required_checks (all CI jobs, strict = checks run
  on the up-to-date integrated head), enforce_admins, no_force_push, no_deletion, no_bypass (nobody is named who may
  merge without the pull request rules or force-push past the protection).
"""
import argparse
import json
import subprocess
import sys

REQUIRED_CHECKS = ("baseline-integrity", "python", "eval-corpus", "formal", "ajv-differential", "contract-validator",
                   *(f"contract-validator-full ({i})" for i in range(8)))   # exact context names, every shard (P0EV-05)


def gh(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    try:
        body = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        body = {"message": p.stdout.strip() or p.stderr.strip()}
    return p.returncode == 0, body


CONTROLS = ("pr_required", "code_owner_review", "min_one_approval", "dismiss_stale", "required_checks", "enforce_admins",
            "no_force_push", "no_deletion", "no_bypass")
BYPASS = """query($owner: String!, $name: String!, $ref: String!) { repository(owner: $owner, name: $name) { ref(qualifiedName: $ref) {
  branchProtectionRule { bypassPullRequestAllowances(first: 1) { totalCount } bypassForcePushAllowances(first: 1) { totalCount } } } } }"""


def said(value, want):
    """The three answers for one setting: `want` says whether the reported value is the restriction."""
    if value is None:
        return "UNVERIFIABLE"
    return "ENFORCED" if want(value) else "NOT_ENFORCED"


def switch(prot, key):
    """A setting the host reports as {"enabled": true | false}; anything else is no report."""
    v = prot.get(key)
    v = v.get("enabled") if isinstance(v, dict) else None
    return v if isinstance(v, bool) else None


def evaluate(prot, rule=None):
    """Map a branch-protection API body, and what the host says of its bypass lists (`rule`, bypass_rule), to control states. A
    pull request or status check rule that is not set is missing from the host's answer as a whole, so it is NOT_ENFORCED;
    every other missing setting is UNVERIFIABLE."""
    rv, rc = prot.get("required_pull_request_reviews"), prot.get("required_status_checks")

    def review(key, kind, want):
        if not isinstance(rv, dict):
            return "NOT_ENFORCED"
        return said(rv.get(key) if type(rv.get(key)) is kind else None, want)

    def on(v):
        return v is True

    def off(v):
        return v is False
    if isinstance(rc, dict):
        ctx = set(rc.get("contexts") or []) | {c.get("context") for c in rc.get("checks") or []}
        reported = isinstance(rc.get("strict"), bool) and ("contexts" in rc or "checks" in rc)
        checks = said(rc if reported else None, lambda v: v["strict"] is True and set(REQUIRED_CHECKS) <= ctx)
    else:
        checks = "NOT_ENFORCED"
    return dict(
        pr_required="ENFORCED" if isinstance(rv, dict) else "NOT_ENFORCED",
        code_owner_review=review("require_code_owner_reviews", bool, on),
        min_one_approval=review("required_approving_review_count", int, lambda n: n >= 1),
        dismiss_stale=review("dismiss_stale_reviews", bool, on),
        required_checks=checks,
        enforce_admins=said(switch(prot, "enforce_admins"), on),
        no_force_push=said(switch(prot, "allow_force_pushes"), off),
        no_deletion=said(switch(prot, "allow_deletions"), off),
        no_bypass=bypass(rv, rule))


def bypass(rv, rule):
    """Who may pass the rules by. The branch protection answer names them when there are any and says nothing when there are
    none, so only the counts of `rule` prove that there are none."""
    named = (rv or {}).get("bypass_pull_request_allowances") if isinstance(rv, dict) else None
    counts = [((rule or {}).get(k) or {}).get("totalCount") for k in ("bypassPullRequestAllowances", "bypassForcePushAllowances")]
    if (isinstance(named, dict) and any(named.values())) or any(type(n) is int and n > 0 for n in counts):
        return "NOT_ENFORCED"
    return "ENFORCED" if all(type(n) is int for n in counts) else "UNVERIFIABLE"


def bypass_rule(repo, branch):
    """(the branch's protection rule with the lengths of its bypass lists, or None; why not). The REST answer has no such count."""
    owner, _, name = repo.partition("/")
    p = subprocess.run(["gh", "api", "graphql", "-f", f"query={BYPASS}", "-f", f"owner={owner}", "-f", f"name={name}",
                        "-f", f"ref=refs/heads/{branch}"], capture_output=True, text=True)
    try:
        rule = json.loads(p.stdout)["data"]["repository"]["ref"]["branchProtectionRule"]
    except (ValueError, KeyError, TypeError):
        return None, (p.stderr.strip() or p.stdout.strip())[:160]
    return (rule, "") if isinstance(rule, dict) and p.returncode == 0 else (None, "the host names no rule for the branch")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--json")
    a = ap.parse_args()
    controls = dict.fromkeys(CONTROLS, "UNVERIFIABLE")
    ok, prot = gh(f"repos/{a.repo}/branches/{a.branch}/protection")
    rs_ok, rulesets = gh(f"repos/{a.repo}/rules/branches/{a.branch}")
    notes = []
    if ok:
        rule, why = bypass_rule(a.repo, a.branch)
        if rule is None:
            notes.append(f"bypass lists: not reported ({why})")
        controls.update(evaluate(prot, rule))
    elif prot.get("message") == "Branch not protected":
        controls.update({k: "NOT_ENFORCED" for k in controls})   # host answered: nothing configured
        notes.append("branch protection: host reports the branch is not protected")
    else:
        notes.append(f"branch protection: host refused ({prot.get('message', '')[:160]})")
    if not rs_ok:
        notes.append(f"rulesets: host refused ({rulesets.get('message', '')[:160]})")
    elif rulesets:
        notes.append("rulesets present; they can only add to branch protection and nothing here is counted from them, so "
                     "their bypass lists change no answer above")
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
