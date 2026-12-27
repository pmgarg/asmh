#!/usr/bin/env python3
"""Fail a change that touches paths the implementation role may not modify (AGENTS.md; bootstrap step 3).

Usage: check_protected_paths.py <base: refs/remotes/origin/... or a commit id> <head-ref>. Protected: the frozen baseline and its lock, the approved overlays, the
implementation kit, protected acceptance tests, evidence, the owner's and reviewers' governance records and the tools that check
them (P0C-08: the same paths as `protected_paths` of governance/plans/phase1-workstreams.json, a test compares the two).

A protected file may change in two ways only, both visible on the host (P0C-02, P0C-08; before, an environment variable that no
workflow set was named as the approval, so an approved change could never pass):
* the change goes INTO the governance line: there the owner reviews and merges it, and this check lists what changes;
* anywhere else the file is exactly, mode included, as the owner merged it on that line. A proposal on another branch, whatever
  its name, does not count, and a deletion never does.
It is defence in depth, not the control itself: only host branch protection with code-owner review can enforce it, and whether
that is in force is reported by tools/check_repo_controls.py (IR07), not assumed. tools/verify_baseline.py refuses a changed
baseline on every branch, the governance line too.
"""
import os
import subprocess
import sys

# where the owner merges approved governance changes. The full name: git takes a TAG called origin/governance/... before the branch (V-VB-02)
GOVERNANCE_LINE = "refs/remotes/origin/governance/phase1-controls"
PROTECTED = ("design/baseline/", "design/baseline.lock.json", "design/overlays/", "implementation/", "acceptance/", "evidence/",
             ".github/", "asmh/core/contracts/approved-policies.json",
             "governance/plans/", "governance/change-requests/", "governance/policies/", "governance/reviewers/",
             "governance/reviews/", "governance/standing-instructions.md", "governance/exit-reports/", "governance/phase-exits/",
             "governance/budget/", "governance/interpreter-pin.txt", "governance/heldout-suite-approvals.json",
             "governance/acceptance-suites.json", "governance/archive-chain-checkpoints.json",
             "tools/check_phase_plan.py", "tools/check_protected_paths.py", "tools/check_governance_record.py",
             "tools/check_repo_controls.py", "tools/check_gate_state_writers.py", "tools/check_bundle_digest.sh",
             "tools/verify_baseline.py", "tools/run_contract_validator.py", "tools/run_formal.py", "tools/formal_conformance.py",
             "tools/ajv_check/", "tools/run_tests.py", "tests/dev/scenario_hits.py", "tools/requirement_execution.py",
             "tools/requirement_verdict.py", "tools/requirement_map.py", "tools/requirement_checklist.py")


def files(ref, paths):
    """{path: "mode blob"} of the given paths at `ref`; None when git cannot read it."""
    r = subprocess.run(["git", "--literal-pathspecs", "ls-tree", "-r", "-z", "--full-tree", ref, "--", *paths], capture_output=True)
    if r.returncode:
        return None
    return {ln.split("\t", 1)[1]: " ".join(ln.split()[0:3:2]) for ln in os.fsdecode(r.stdout).split("\0") if "\t" in ln}


def main(base, head):
    if base.startswith("origin/"):
        print(f"protected paths: the base {base!r} is no full name (refs/remotes/{base}): a tag of the same name could stand for it")
        return 1
    # P0EV-03: --no-renames lists a moved file under its old name too (a protected test moved out is a removal), and -z
    # gives every name unquoted (a non-ASCII name is otherwise printed in quotes and matches no prefix)
    out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"], capture_output=True,
                         check=True).stdout
    hits = [p for p in (os.fsdecode(x) for x in out.split(b"\0") if x) if p.startswith(PROTECTED)]
    if not hits:
        print("protected paths: unchanged")
        return 0
    into_line = base == GOVERNANCE_LINE
    line, here = files(GOVERNANCE_LINE, hits) or {}, files(head, hits) or {}
    bad = [p for p in hits if not into_line and (p not in here or here[p] != line.get(p))]
    for p in hits:
        what = "FOR THE OWNER TO REVIEW IN THIS PULL REQUEST" if into_line else "PROTECTED PATH CHANGED" if p in bad \
            else "as the owner merged it on the governance line"
        print(f"{what}:", p.encode("utf-8", "backslashreplace").decode("utf-8"))
    print("protected paths:", f"{len(bad)} changed otherwise than on {GOVERNANCE_LINE}" if bad else "changed as described above")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
