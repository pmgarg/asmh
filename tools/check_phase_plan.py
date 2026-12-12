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
    extra paths of its own stories, or any branch changes a forbidden path or a path disabled until a later phase;
 5. (owner review 2026-12-12) a phase branch whose name is not a recognised workstream or governance branch; a workstream
    branch that changes a protected path (plan, CI, policies, acceptance, risk decisions), another workstream's owned
    file, or an existing shared file it does not own; a workstream branch whose ledger change touches another
    workstream's stories, acceptance or independent-review fields, risks or phase reviews (no self-acceptance); a
    governance branch that changes product code;
 6. a CANDIDATE_READY or ACCEPTED story without full traceability: its backlog requirement ids, acceptance tests that
    exist (path::test), code refs that exist, the candidate commit (full SHA) and the CI run of that commit.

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
STATES = ("NOT_STARTED", "IN_PROGRESS", "IMPLEMENTED", "CANDIDATE_READY", "ACCEPTED", "BLOCKED", "DEFERRED")
SHA = re.compile(r"^[0-9a-f]{40}$")
CI_RUN = re.compile(r"^https://github\.com/[^/]+/[^/]+/actions/runs/\d+(/job/\d+)?$")


def backlog_stories(phase: int | None = None) -> dict[str, int]:
    out = {}
    for line in BACKLOG.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| (S(\d+)\.\d+\.\d+) \|", line)
        if m and (phase is None or int(m.group(2)) == phase):
            out[m.group(1)] = int(m.group(2))
    return out


def backlog_requirements() -> dict[str, list[str]]:
    """Story -> requirement ids (fourth column of the backlog story table)."""
    out = {}
    for line in BACKLOG.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and re.match(r"^S\d+\.\d+\.\d+$", cells[0]):
            out[cells[0]] = sorted(x.strip() for x in cells[3].split(",") if re.match(r"^[A-Z]", x.strip()))
    return out


def _test_exists(node: str) -> bool:
    path, sep, name = str(node).partition("::")
    f = ROOT / path
    if not sep or not path.startswith("tests/") or not f.is_file():
        return False
    return re.search(rf"^\s*def {re.escape(name.split('[')[0])}\(", f.read_text(encoding="utf-8"), re.M) is not None


def traceability_errors(s: str, e: dict, reqs: list[str]) -> list[str]:
    errs = []
    c = e.get("candidate") or {}
    if sorted(e.get("requirements") or []) != reqs:
        errs.append(f"{s}: requirements {sorted(e.get('requirements') or [])} differ from the backlog {reqs}")
    tests = e.get("acceptance_tests") or []
    if not tests:
        errs.append(f"{s}: no acceptance_tests (path::test_name)")
    errs += [f"{s}: acceptance test {t} does not exist" for t in tests if not _test_exists(t)]
    code = e.get("code_refs") or []
    if not code:
        errs.append(f"{s}: no code_refs")
    errs += [f"{s}: code ref {x} does not exist" for x in code if not (ROOT / x).exists()]
    if not SHA.match(str(c.get("commit", ""))):
        errs.append(f"{s}: candidate.commit is not a full commit SHA")
    if not CI_RUN.match(str(c.get("ci_run", ""))):
        errs.append(f"{s}: candidate.ci_run is not a GitHub Actions run URL")
    extra = c.get("extra_runs", [])
    if not isinstance(extra, list) or any(not CI_RUN.match(str(x)) for x in extra):
        errs.append(f"{s}: candidate.extra_runs must list GitHub Actions run URLs (e.g. the KVM run)")
    return errs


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
    breqs = backlog_requirements()
    for s in sorted(expected):
        e = led.get(s, {})
        if e.get("status", "NOT_STARTED") not in STATES:
            errors.append(f"{s}: unknown status {e.get('status')!r} (states: {', '.join(STATES)})")
        if e.get("status") in DONE:
            errors += traceability_errors(s, e, breqs.get(s, []))
        if e.get("status") not in DONE + ("IMPLEMENTED",):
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


def _git_json(rev: str, path: str):
    r = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=ROOT, capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 else {}


def ledger_errors(plan: dict, w: str, before: dict, after: dict) -> list[str]:
    """Review item 4: a workstream changes only its own stories; nobody accepts on a workstream branch."""
    errs = []
    for group in ("risks", "phase_reviews", "baseline"):
        if before.get(group) != after.get(group):
            errs.append(f"ledger: {group} changed on a workstream branch (governance/* branch and owner decision only)")
    owner = {s: v["ws"] for s, v in plan["stories"].items()}
    for group in ("stories", "requirements", "research_cards"):
        b, a = before.get(group, {}), after.get(group, {})
        for k in sorted(set(b) | set(a)):
            if b.get(k) == a.get(k):
                continue
            if group == "stories" and owner.get(k) != w:
                errs.append(f"ledger: story {k} belongs to workstream {owner.get(k, 'none')}, not {w}")
            if (a.get(k) or {}).get("status") == "ACCEPTED" and (b.get(k) or {}).get("status") != "ACCEPTED":
                errs.append(f"ledger: {k} set ACCEPTED on a workstream branch (no self-acceptance)")
            if (a.get(k) or {}).get("independent_review") != (b.get(k) or {}).get("independent_review"):
                errs.append(f"ledger: {k} independent_review changed on a workstream branch")
    return errs


def _owner_of(plan: dict, f: str) -> str | None:
    m = re.match(r"^governance/handoffs/phase\d+-ws-([a-z]+)-", f)
    if m:
        return m.group(1).upper()
    if f in plan.get("path_owners", {}):
        return plan["path_owners"][f]
    for o, paths in plan.get("owned_files", {}).items():
        if any(_under(f, p) for p in paths):
            return o
    return None


def check_changes(plan: dict, branch: str, files, base: str | None = None, head: str | None = None) -> list[str]:
    errors: list[str] = []
    phase = plan["phase"]
    changes = [(x, "M") if isinstance(x, str) else x for x in files]           # (path, git status letter)
    for f, _ in changes:
        for p, why in plan.get("forbidden_paths", {}).items():
            if _under(f, p):
                errors.append(f"{f}: forbidden path ({why})")
        for p, ph in plan.get("disabled_until_phase", {}).items():
            if _under(f, p) and phase < ph:
                errors.append(f"{f}: disabled until phase {ph} ({plan.get('disabled_note', '')})")
    pats = plan.get("branch_patterns", {})
    if pats and re.match(pats["governance"], branch):
        code = [f for f, _ in changes if f.startswith("asmh/") and not any(_under(f, p) for p in plan["protected_paths"])]
        return errors + [f"{f}: product code on a governance branch (use the owning workstream branch)" for f in code]
    m = re.match(rf"^phase{phase}/ws-([a-z]+)-", branch)
    if branch.startswith(f"phase{phase}/") and (not m or (pats and not re.match(pats["workstream"], branch))):
        return errors + [f"branch {branch}: not a recognised phase {phase} workstream branch (phase{phase}/ws-<x>-<topic>)"]
    if not m:
        return errors                                   # not a phase branch: only the global rules apply
    w = m.group(1).upper()
    if w not in plan["workstreams"]:
        return errors + [f"branch {branch}: unknown workstream {w}"]
    own = list(plan["workstreams"][w]["packages"]) + list(plan.get("owned_files", {}).get(w, []))
    own += [p for v in plan["stories"].values() if v["ws"] == w for p in v.get("extra_paths", [])]
    owners = {p: o for o, spec in plan["workstreams"].items() for p in spec["packages"]}
    for f, st in changes:
        if any(_under(f, p) for p in plan.get("protected_paths", [])):
            errors.append(f"{f}: protected path (plan, CI, policies, acceptance or risk decisions); use a governance/* "
                          f"branch for the owner to review")
            continue
        if any(_under(f, p) for p in own):
            continue
        fo = _owner_of(plan, f)
        if any(_under(f, p) for p in plan["shared_paths"]):
            if st.startswith("A") or fo == w or f in ("governance/implementation-ledger.json", "governance/PROGRESS.md"):
                continue
            errors.append(f"{f}: shared file owned by workstream {fo or plan.get('integration_owner', 'A')}; ask that "
                          f"workstream (only new files may be added freely)")
            continue
        owner = fo or next((o for p, o in owners.items() if _under(f, p)), None)
        errors.append(f"{f}: outside workstream {w}" + (f" (owned by workstream {owner}; ask that workstream)"
                                                         if owner else " (no phase 1 owner; amend the plan first)"))
    if base and head and any(f == "governance/implementation-ledger.json" for f, _ in changes):
        errors += ledger_errors(plan, w, _git_json(base, "governance/implementation-ledger.json"),
                                _git_json(head, "governance/implementation-ledger.json"))
    return errors


def changed_files(base: str, head: str) -> list[tuple[str, str]]:
    out = subprocess.run(["git", "diff", "--name-status", "--no-renames", f"{base}...{head}"], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout
    return [(x.split("\t", 1)[1], x.split("\t", 1)[0]) for x in out.splitlines() if x]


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
        base = subprocess.run(["git", "merge-base", *a.changed], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        errors += check_changes(plan, a.branch, changed_files(*a.changed), base or a.changed[0], a.changed[1])
    counts: dict[str, int] = {}
    for v in plan["stories"].values():
        counts[v["ws"]] = counts.get(v["ws"], 0) + 1
    states: dict[str, int] = {}
    for s in plan["stories"]:
        st = ledger["stories"].get(s, {}).get("status", "NOT_STARTED")
        states[st] = states.get(st, 0) + 1
    print(f"phase {plan['phase']} plan: {len(plan['stories'])} stories, owners {dict(sorted(counts.items()))}, "
          f"states {dict(sorted(states.items()))}")
    for e in errors:
        print("FAIL:", e)
    print("PHASE PLAN CHECK:", "FAIL" if errors else "PASS")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
