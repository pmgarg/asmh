#!/usr/bin/env python3
"""S0.1.5 / S0.4.1 / S0.4.2 CI entry point for the cross-contract validator (NFR-MT-01, FR-CP-13, FR-SM-13).

Runs the frozen baseline's validator (design/baseline/tools/validate_contracts.py, unmodified) on a scratch copy of
the baseline, because the validator and its Hypothesis tests write caches and the baseline directory is immutable.
Before running, it checks the baseline's release manifest so the validator runs on the exact frozen package.

  --checks CHK-00,...,CHK-12   run only these checks and the negative tests that target them (default: all)
  --negatives NT-G20c,...      run only the named negative tests, whatever check they target (an acceptance test
                               names its own); without it, the negative tests of the selected checks
  --shard I/N                  run negative tests with index % N == I (checks run only in shard 0); the union of all
                               N shards is the complete run (CI runs them as a matrix to stay inside job time limits)
  --json/--md                  write the validator's own report
Exit 0 only if every selected check passes and every selected negative test is detected.
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "design", "baseline")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--checks", default="")
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--negatives", default="")
    ap.add_argument("--json")
    ap.add_argument("--md")
    a = ap.parse_args()
    # resolve report paths before the runner changes directory to the scratch copy (they were lost in CI otherwise)
    a.json = os.path.abspath(a.json) if a.json else None
    a.md = os.path.abspath(a.md) if a.md else None
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "verify_baseline.py")], capture_output=True, text=True)
    if r.returncode:
        print(r.stdout + r.stderr)
        print("baseline integrity check failed; validator not run")
        return 2
    # The validator's property and stateful tests are derandomized Hypothesis runs: which examples are generated depends on
    # the library versions. The baseline's 157/157 result was produced with the versions in its release manifest, so the
    # validator only runs with exactly those versions (a different Hypothesis missed NT-S09 in CI on 2026-12-11).
    import importlib.metadata as md
    import platform
    tools = json.load(open(os.path.join(BASELINE, "release-manifest.json")))["tools"]
    dist = {"yaml": "PyYAML", "jsonschema": "jsonschema", "hypothesis": "hypothesis"}
    wrong = {m: (md.version(d), tools[m]) for m, d in dist.items() if md.version(d) != tools[m]}
    if wrong:
        print("validator tool versions differ from the baseline release manifest (installed, required):", wrong)
        return 2
    if platform.python_version() != tools["python"]:
        print(f"note: Python {platform.python_version()} (baseline run used {tools['python']}); module versions match")
    scratch = tempfile.mkdtemp(prefix="asmh-validate-")
    pkg = os.path.join(scratch, "baseline")
    shutil.copytree(BASELINE, pkg, ignore=shutil.ignore_patterns("*.pdf", "__pycache__"))
    spec = importlib.util.spec_from_file_location("validate_contracts", os.path.join(pkg, "tools", "validate_contracts.py"))
    V = importlib.util.module_from_spec(spec)
    sys.modules["validate_contracts"] = V
    sys.path.insert(0, os.path.join(pkg, "tools"))
    os.chdir(os.path.join(pkg, "tools"))
    spec.loader.exec_module(V)
    sel = [c.strip() for c in a.checks.split(",") if c.strip()]
    full_neg = V.NEG
    if sel:
        unknown = set(sel) - {c[0] for c in V.CHECKS}
        if unknown:
            print("unknown checks:", sorted(unknown)); return 2
        V.CHECKS[:] = [c for c in V.CHECKS if c[0] in sel]
        V.NEG = lambda: [n for n in full_neg() if n[2] in sel]
    nsel = [n.strip() for n in a.negatives.split(",") if n.strip()]
    if nsel:                    # named negative tests, whichever check they target (that check is run in fast mode)
        known = {n[0] for n in full_neg()}
        if set(nsel) - known:
            print("unknown negative tests:", sorted(set(nsel) - known)); return 2
        V.NEG = lambda: [n for n in full_neg() if n[0] in nsel]
    si, sn = (int(x) for x in a.shard.split("/"))
    if not (sn >= 1 and 0 <= si < sn):
        print("bad --shard"); return 2
    if sn > 1:
        if si != 0:
            V.CHECKS[:] = []
        neg_src = V.NEG
        V.NEG = lambda: [n for k, n in enumerate(neg_src()) if k % sn == si]
    t0 = time.monotonic()
    res = V.run(pkg)
    res["selected_checks"] = sel or "ALL"
    res["shard"] = a.shard
    res["seconds"] = int(time.monotonic() - t0)
    if a.json:
        json.dump(res, open(a.json, "w"), indent=1)
    if a.md:
        open(a.md, "w").write(V.report_md(res))
    for c in res["checks"]:
        print(f"{c['id']} {c['name']:<40} {c['status']}" + (f"  ({len(c['errors'])} errors)" if c["errors"] else ""))
        for e in c["errors"][:8]:
            print("    -", e)
    nd = sum(n["detected"] for n in res["negative_tests"])
    print(f"negative tests detected: {nd} / {len(res['negative_tests'])}")
    for n in res["negative_tests"]:
        if not n["detected"]:
            print("    NOT DETECTED:", n["id"], n["mutation"], n["first_error"])
    shutil.rmtree(scratch, ignore_errors=True)
    print("VALIDATOR:", "PASS" if res["ok"] else "FAIL", f"({res['seconds']} s)")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
