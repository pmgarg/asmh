#!/usr/bin/env python3
"""Run the developer and acceptance tests and fail if any test was skipped, xfailed or xpassed (AGENTS.md: an
unapproved skip never counts). Writes a JUnit report to the path in $ASMH_JUNIT (default test-results.xml)."""
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

junit = os.environ.get("ASMH_JUNIT", "test-results.xml")
r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}", *sys.argv[1:]])
root = ET.parse(junit).getroot()
suites = [root] if root.tag == "testsuite" else list(root)
tests = sum(int(s.get("tests", 0)) for s in suites)
skipped = sum(int(s.get("skipped", 0)) for s in suites)
failures = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
print(f"tests={tests} failures={failures} skipped_or_xfail={skipped}")
if skipped:
    print("FAIL: skipped or xfail tests are not allowed")
    sys.exit(1)
sys.exit(r.returncode or (1 if tests == 0 else 0))
