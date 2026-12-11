#!/usr/bin/env python3
"""Fail a change that touches paths the implementation role may not modify (AGENTS.md; bootstrap step 3).

Usage: check_protected_paths.py <base-ref> <head-ref>. Protected: the frozen baseline and its lock, the implementation
kit, protected acceptance tests, evidence, and owner/reviewer governance records. Changes there need the owning role's
approval through CODEOWNERS on a separate PR; this check makes the restriction visible in CI as well. It is defence in
depth, not the control itself: branch protection and CODEOWNERS enforce it with real permissions.
"""
import subprocess
import sys

PROTECTED = ("design/baseline/", "design/baseline.lock.json", "implementation/", "acceptance/", "evidence/",
             "governance/approvals/", "governance/verdicts/")
ALLOW_LABEL_ENV = "ASMH_PROTECTED_CHANGE_APPROVED"   # set only by the reviewer-owned workflow, never by builders

base, head = sys.argv[1], sys.argv[2]
out = subprocess.run(["git", "diff", "--name-only", f"{base}...{head}"], capture_output=True, text=True, check=True).stdout
hits = [p for p in out.splitlines() if p.startswith(PROTECTED)]
for p in hits:
    print("PROTECTED PATH CHANGED:", p)
import os
if hits and os.environ.get(ALLOW_LABEL_ENV) != "1":
    sys.exit(1)
print("protected paths:", "changed with approval" if hits else "unchanged")
