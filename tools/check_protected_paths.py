#!/usr/bin/env python3
"""Fail a change that touches paths the implementation role may not modify (AGENTS.md; bootstrap step 3).

Usage: check_protected_paths.py <base-ref> <head-ref>. Protected: the frozen baseline and its lock, the implementation
kit, protected acceptance tests, evidence, and owner/reviewer governance records. Changes there need the owning role's
approval through CODEOWNERS on a separate PR; this check makes the restriction visible in CI as well. It is defence in
depth, not the control itself: only host branch protection with code-owner review can enforce it, and whether
that is in force is reported by tools/check_repo_controls.py (IR07), not assumed.

P0C-08: the owner's decisions reach a branch from the merged governance line, so a change that makes a protected file exactly
the line's own copy is an approved one. No variable or label can approve a change here.
"""
import subprocess
import sys

PROTECTED = ("design/baseline/", "design/baseline.lock.json", "implementation/", "acceptance/", "evidence/",
             "governance/approvals/", "governance/verdicts/",
             # signed and owner records
             "governance/phase-exits/", "governance/interpreter-pin.txt", "governance/heldout-suite-approvals.json",
             "governance/acceptance-suites.json", "governance/archive-chain-checkpoints.json", "governance/reviewers/")
LINE = "origin/governance/phase1-controls"      # where the owner's approved changes are merged


def approved(path: bytes, head: str) -> bool:
    """Whether the file at `head` is the governance line's own copy (a deletion, or no line to compare with: never)."""
    blobs = [subprocess.run([b"git", b"rev-parse", b"--verify", b"-q", ref.encode() + b":" + path], capture_output=True).stdout.strip()
             for ref in (head, LINE)]
    return bool(blobs[0]) and blobs[0] == blobs[1]


base, head = sys.argv[1], sys.argv[2]
# P0EV-03: --no-renames lists a moved file under its old name too (a protected test moved out is a removal), and -z
# gives every name unquoted (a non-ASCII name is otherwise printed in quotes and matches no prefix)
out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"], capture_output=True,
                     check=True).stdout
hits = [x for x in out.split(b"\0") if x.startswith(tuple(p.encode() for p in PROTECTED))]
bad = [x for x in hits if not approved(x, head)]
for x in bad:
    print("PROTECTED PATH CHANGED:", x.decode("utf-8", "backslashreplace"))
if bad and base.removeprefix("origin/").startswith("governance/"):
    print("into a governance branch: these are the owner's to review there (the governance-record check needs that approval)")
elif bad:
    sys.exit(1)
else:
    print("protected paths:", f"{len(hits)} as on the merged governance line" if hits else "unchanged")
