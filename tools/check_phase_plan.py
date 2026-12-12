#!/usr/bin/env python3
"""Phase workstream plan check (owner request 2026-12-12: run phase 1 in parallel workstreams "with no miss").

Fails (exit 1) when:
 1. a backlog story of the planned phase is missing from the plan, listed for an unknown workstream, or the plan lists
    a story the backlog does not have (every story has exactly one owner);
 2. a story of the planned phase is CANDIDATE_READY or ACCEPTED in the ledger without an existing test file and an
    existing handoff in its evidence, or its candidate branch is not a branch of its own workstream;
 3. a story of a phase that is not authorised has left NOT_STARTED, or risk R31 is no longer OPEN without treatment
    evidence and an owner decision (release, deploy and operations stay disabled until phases 4 and 6);
 4. with --changed (PR mode): a workstream branch changes a path outside its own packages, the shared paths and the
    extra paths of its own stories, or any branch changes a forbidden path or a path disabled until a later phase.

Usage: check_phase_plan.py [--plan governance/plans/phase1-workstreams.json] [--branch NAME --changed BASE HEAD]
Standard library only; run with python3 -I.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKLOG = ROOT / "design/baseline/06-backlog.md"
LEDGER = ROOT / "governance/implementation-ledger.json"
DONE = ("CANDIDATE_READY", "ACCEPTED")


def backlog_stories(phase: int | None = None) -> dict[str, int]:
    out = {}
    for line in BACKLOG.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| (S(\d+)\.\d+\.\d+) \|", line)
        if m and (phase is None or int(m.group(2)) == phase):
            out[m.group(1)] = int(m.group(2))
    return out


def check_plan(plan: dict, ledger: dict) -> list[str]:
    errors: list[str] = []
    phase = plan["phase"]
    expected = backlog_stories(phase)
    stories, wss = plan["stories"], plan["workstreams"]
    for s in sorted(set(expected) - set(stories)):
        errors.append(f"{s}: phase {phase} backlog story has no owning workstream")
    for s in sorted(set(stories) - set(expected)):
        errors.append(f"{s}: planned but not a phase {phase} backlog story")
    for s, v in sorted(stories.items()):
        if v.get("ws") not in wss:
            errors.append(f"{s}: unknown workstream {v.get('ws')!r}")
    owned: dict[str, str] = {}
    for w, spec in wss.items():
        for p in spec["packages"]:
            if p in owned:
                errors.append(f"package {p} owned by both {owned[p]} and {w}")
            owned[p] = w

    led = ledger["stories"]
    for s in sorted(expected):
        e = led.get(s, {})
        if e.get("status") not in DONE:
            continue
        ev = e.get("evidence") or []
        tests = [x for x in ev if x.startswith("tests/") and (ROOT / x).exists()]
        handoff = (e.get("candidate") or {}).get("handoff")
        if not tests:
            errors.append(f"{s}: {e['status']} without an existing test file in its evidence")
        if not handoff or not (ROOT / handoff).is_file():
            errors.append(f"{s}: {e['status']} without an existing handoff file")
        w = stories.get(s, {}).get("ws", "?")
        branch = (e.get("candidate") or {}).get("branch", "")
        if not branch.startswith(f"phase{phase}/ws-{w.lower()}-"):
            errors.append(f"{s}: candidate branch {branch!r} is not a workstream {w} branch (phase{phase}/ws-{w.lower()}-*)")

    authorised = set(plan["authorised_phases"])
    for s, ph in sorted(backlog_stories().items()):
        if ph not in authorised and led.get(s, {}).get("status", "NOT_STARTED") != "NOT_STARTED":
            errors.append(f"{s}: phase {ph} is not authorised but the story is {led[s]['status']}")
    r31 = ledger["risks"].get("R31", {})
    if r31.get("status") != "OPEN" and not (r31.get("treatment_evidence") and r31.get("owner_decision")):
        errors.append("R31 left OPEN without treatment evidence and an owner decision")
    return errors


def _under(path: str, prefix: str) -> bool:
    return path == prefix.rstrip("/") or path.startswith(prefix) if prefix.endswith("/") else path.startswith(prefix)


def check_changes(plan: dict, branch: str, files: list[str]) -> list[str]:
    errors: list[str] = []
    phase = plan["phase"]
    for f in files:
        for p, why in plan.get("forbidden_paths", {}).items():
            if _under(f, p):
                errors.append(f"{f}: forbidden path ({why})")
        for p, ph in plan.get("disabled_until_phase", {}).items():
            if _under(f, p) and phase < ph:
                errors.append(f"{f}: disabled until phase {ph} ({plan.get('disabled_note', '')})")
    m = re.match(rf"^phase{phase}/ws-([a-z]+)-", branch)
    if not m:
        return errors                                   # not a workstream branch: only the global rules apply
    w = m.group(1).upper()
    if w not in plan["workstreams"]:
        return errors + [f"branch {branch}: unknown workstream {w}"]
    allowed = list(plan["workstreams"][w]["packages"]) + list(plan["shared_paths"])
    allowed += [p for v in plan["stories"].values() if v["ws"] == w for p in v.get("extra_paths", [])]
    owners = {p: o for o, spec in plan["workstreams"].items() for p in spec["packages"]}
    for f in files:
        if any(_under(f, p) for p in allowed):
            continue
        owner = next((o for p, o in owners.items() if _under(f, p)), None)
        errors.append(f"{f}: outside workstream {w}" + (f" (owned by workstream {owner}; ask that workstream)"
                                                         if owner else " (no phase 1 owner; amend the plan first)"))
    return errors


def changed_files(base: str, head: str) -> list[str]:
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...{head}"], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout
    return [x for x in out.splitlines() if x]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", default="governance/plans/phase1-workstreams.json")
    ap.add_argument("--branch", default="")
    ap.add_argument("--changed", nargs=2, metavar=("BASE", "HEAD"))
    a = ap.parse_args(argv)
    plan = json.loads((ROOT / a.plan).read_text(encoding="utf-8"))
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    errors = check_plan(plan, ledger)
    if a.changed:
        errors += check_changes(plan, a.branch, changed_files(*a.changed))
    counts: dict[str, int] = {}
    for v in plan["stories"].values():
        counts[v["ws"]] = counts.get(v["ws"], 0) + 1
    done = sum(ledger["stories"].get(s, {}).get("status") in DONE for s in plan["stories"])
    print(f"phase {plan['phase']} plan: {len(plan['stories'])} stories, owners {dict(sorted(counts.items()))}, "
          f"candidate-ready or accepted {done}")
    for e in errors:
        print("FAIL:", e)
    print("PHASE PLAN CHECK:", "FAIL" if errors else "PASS")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
