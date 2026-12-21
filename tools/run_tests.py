#!/usr/bin/env python3
"""Run the developer and acceptance tests and fail if any test was skipped, xfailed or xpassed (AGENTS.md: an
unapproved skip never counts). Writes a JUnit report to the path in $ASMH_JUNIT (default test-results.xml).

`--shard I/N` runs shard I (0-based) of N. The test FILES under the pytest testpaths are split into N disjoint sets by
a deterministic greedy balance on tools/test_timings.json (seconds per file, refreshed from the shards' JUnit reports
with `--update-timings REPORT...`; a file without a timing weighs by its number of test functions). Every shard runs
the same skip/xfail check, and the N shards together run every collected file exactly once (`--shard-plan N` prints
the partition; tests/dev/test_run_tests_shards.py checks the cover). Whole files stay together, so module fixtures and
in-file test order are unchanged.

The JUnit report carries its provenance (testsuite properties asmh.commit, asmh.tree, asmh.dirty and, in GitHub Actions,
the run id and sha), taken before the run; tools/requirement_execution.py binds per-node results to it (CP23-01). Each
testcase also carries the node's scenario-hit record (tests/dev/scenario_hits.py, CP25-03: which marked assertions and
composition roots executed), copied to <report>.scenario-hits.json next to the report."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import requirement_execution as RE  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TIMINGS = ROOT / "tools" / "test_timings.json"
TESTPATHS = ("tests/dev", "acceptance")


def test_files() -> list[str]:
    """Every file pytest collects by default (testpaths, python_files test_*.py), repository-relative."""
    out = []
    for tp in TESTPATHS:
        base = ROOT / tp
        if base.is_dir():
            out += [p.relative_to(ROOT).as_posix() for p in base.rglob("test_*.py")]
    return sorted(out)


def weights(files: list[str]) -> dict[str, float]:
    known = json.loads(TIMINGS.read_text()) if TIMINGS.is_file() else {}
    w = {}
    for f in files:
        if f in known:
            w[f] = float(known[f])
        else:
            n = len(re.findall(r"^\s*(?:async\s+)?def test_", (ROOT / f).read_text(encoding="utf-8"), re.M))
            w[f] = 1.0 + 0.5 * n
    return w


def plan(n: int) -> list[list[str]]:
    """Longest-processing-time greedy: the heaviest file first, onto the least-loaded shard (ties by index)."""
    files = test_files()
    w = weights(files)
    shards: list[list[str]] = [[] for _ in range(n)]
    load = [0.0] * n
    for f in sorted(files, key=lambda f: (-w[f], f)):
        i = min(range(n), key=lambda k: (load[k], k))
        shards[i].append(f)
        load[i] += w[f]
    return [sorted(s) for s in shards]


def update_timings(reports: list[str]) -> dict[str, float]:
    """Seconds per test file from JUnit reports (testcase classname tests.dev.test_x[.Class] -> tests/dev/test_x.py)."""
    known = json.loads(TIMINGS.read_text()) if TIMINGS.is_file() else {}
    files = set(test_files())
    seen: dict[str, float] = {}
    for rep in reports:
        for tc in ET.parse(rep).getroot().iter("testcase"):
            parts = (tc.get("classname") or "").split(".")
            for k in range(len(parts), 0, -1):
                f = "/".join(parts[:k]) + ".py"
                if f in files:
                    seen[f] = seen.get(f, 0.0) + float(tc.get("time") or 0.0)
                    break
    known.update({f: round(t, 1) for f, t in seen.items()})
    out = {f: known[f] for f in sorted(known) if f in files}
    TIMINGS.write_text(json.dumps(out, indent=1) + "\n")
    return out


def scenario_hits_path(junit: str) -> str:
    """test-results-N.xml -> test-results-N.scenario-hits.json (next to the report; the CI artifact may carry it)."""
    p = Path(junit)
    return str(p.with_name((p.name[:-4] if p.name.endswith(".xml") else p.name) + ".scenario-hits.json"))


def main(argv: list[str]) -> int:
    args = list(argv)
    if args[:1] == ["--shard-plan"]:
        print(json.dumps(plan(int(args[1])), indent=1))
        return 0
    if args[:1] == ["--update-timings"]:
        print(f"{len(update_timings(args[1:]))} file timings in {TIMINGS.relative_to(ROOT)}")
        return 0
    selected: list[str] = []
    if args[:1] == ["--shard"]:
        i, n = (int(x) for x in args[1].split("/"))
        if not (n >= 1 and 0 <= i < n):
            print(f"bad shard {args[1]!r}")
            return 2
        selected, args = plan(n)[i], args[2:]
        if not selected:
            print(f"shard {i}/{n} has no test files")
            return 1
        print(f"shard {i}/{n}: {len(selected)} test files")
    junit = os.environ.get("ASMH_JUNIT", "test-results.xml")
    hits = scenario_hits_path(junit)
    prov = RE.provenance(ROOT)          # the commit/tree under test, taken before the run (CP23-01 execution evidence)
    # CP25-03: tests/dev/scenario_hits.py records, per node, which marked assertions and composition roots executed
    # (a testcase property of the report, and a copy next to it); tools/requirement_checklist.py requires it
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}",
                        "-p", "tests.dev.scenario_hits", f"--asmh-scenario-hits={hits}", *selected, *args],
                       env={**os.environ, "PYTHONPATH": os.pathsep.join(
                           x for x in (str(ROOT), os.environ.get("PYTHONPATH")) if x)})
    if Path(junit).is_file():
        RE.embed(Path(junit), prov)
    root = ET.parse(junit).getroot()
    suites = [root] if root.tag == "testsuite" else list(root)
    tests = sum(int(s.get("tests", 0)) for s in suites)
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    failures = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    print(f"tests={tests} failures={failures} skipped_or_xfail={skipped}")
    if skipped:
        print("FAIL: skipped or xfail tests are not allowed")
        return 1
    return r.returncode or (1 if tests == 0 else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
