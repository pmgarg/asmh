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
    extra paths of its own stories, or any branch changes a forbidden path (one the plan names as protected is judged by
    rules 5 and 5b) or a path disabled until a later phase;
 5. (owner review 2026-12-12) a phase branch whose name is not a recognised workstream or governance branch; a workstream
    branch that changes a protected path (plan, CI, policies, acceptance, risk decisions), another workstream's owned
    file, or an existing shared file it does not own; a workstream branch whose ledger change touches another
    workstream's stories, acceptance or independent-review fields, risks or phase reviews (no self-acceptance); a
    governance branch that changes product code;
 5b. (SW4-06) any other branch (claude/*, phase0/*, ...) that changes a protected path, unless the file is exactly as on
    the merged governance line (governance/phase1-controls) or the change goes into a governance/* branch, where the owner
    reviews it. A proposal on another governance/* branch does not count until it is merged there (P0C-02);
 6. a CANDIDATE_READY or ACCEPTED story without full traceability: its backlog requirement ids, acceptance tests that
    exist (path::test), code refs that exist, the candidate commit (full SHA) and the CI run of that commit;
 7. (integration checkpoint, owner review 2026-12-12 items 2 and 4) the integration branch (plan `integration_branch`)
    carries a file of another owner whose content is not exactly that file on a branch of its owner (a workstream's
    phase1/ws-<x>-* tips; the merged governance line for protected paths), or a ledger entry that no owner branch holds (a story
    entry must equal its owner's; a requirement may not be more advanced than on any branch, and is never ACCEPTED or
    independently reviewed there; risks, phase reviews and baseline only as on main or the governance line). Files of
    the integration owner and of EXIT are authored on the integration branch itself.
 8. (mid-phase review 2026-12-12, B13) evidence scope: a story's `evidence_scope`, when given, is COMPONENT (the
    component's own tests) or INTEGRATED (exercised through the composed control plane). INTEGRATED needs
    `integrated_tests` (path::test that exist) and no open `integration_pending` item. An ACCEPTED story needs an
    evidence scope: INTEGRATED, or COMPONENT with a `component_scope_rationale` the owner reviews. A passing component
    test never stands for a criterion that depends on a persisted transition, authenticated evidence, a real external
    effect or a protected runtime. CANDIDATE_READY stories without a scope are counted (reported, not yet failing).

 9. (internal review P0EV-08) with --every-phase: a phase the owner authorised has no plan, so nothing of rules 1 to 8 is
    checked for it; or a story is NOT_STARTED in the ledger although code under asmh/ names it. Without --every-phase
    both are printed (NOT CHECKED, LEDGER BEHIND) and do not fail: the plan and the ledger are the owner's to merge.

Every governance/plans/phase<N>-workstreams.json is checked; --plan checks that one alone. In PR mode the plan of the
branch's own phase (phase<N>/...) gives the lanes, else the first one.

Usage: check_phase_plan.py [--every-phase] [--plan FILE] [--branch NAME --changed BASE HEAD]
Standard library only; run with python3 -I.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKLOG = ROOT / "design/baseline/06-backlog.md"
LEDGER = ROOT / "governance/implementation-ledger.json"
PLANS = ROOT / "governance/plans"
DONE = ("CANDIDATE_READY", "ACCEPTED")
SCOPES = ("COMPONENT", "INTEGRATED")
STATES = ("NOT_STARTED", "IN_PROGRESS", "IMPLEMENTED", "CANDIDATE_READY", "ACCEPTED", "BLOCKED", "DEFERRED")
SHA = re.compile(r"^[0-9a-f]{40}\Z")
CI_RUN = re.compile(r"^https://github\.com/[^/]+/[^/]+/actions/runs/\d+(/job/\d+)?\Z")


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


def open_integration_items(e: dict) -> list:
    pend = e.get("integration_pending") or []
    if isinstance(pend, dict):
        pend = list(pend.values())
    return [x for x in pend if not (isinstance(x, dict) and x.get("exercised"))]


def scope_errors(s: str, e: dict) -> list[str]:
    """Rule 8 (review B13): component-level versus integrated evidence."""
    errs, scope = [], e.get("evidence_scope")
    if scope is not None and scope not in SCOPES:
        errs.append(f"{s}: evidence_scope {scope!r} is not one of {', '.join(SCOPES)}")
    if scope == "INTEGRATED":
        tests = e.get("integrated_tests") or []
        if not tests:
            errs.append(f"{s}: evidence_scope INTEGRATED without integrated_tests (path::test)")
        errs += [f"{s}: integrated test {t} does not exist" for t in tests if not _test_exists(t)]
        if open_integration_items(e):
            errs.append(f"{s}: evidence_scope INTEGRATED with open integration_pending items")
    if e.get("status") == "ACCEPTED":
        if scope is None:
            errs.append(f"{s}: ACCEPTED without an evidence_scope (COMPONENT or INTEGRATED)")
        elif scope == "COMPONENT" and not str(e.get("component_scope_rationale") or "").strip():
            errs.append(f"{s}: ACCEPTED on COMPONENT evidence without a component_scope_rationale")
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
        errors += scope_errors(s, e)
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
        own = plan.get("branch_patterns", {}).get("candidate")          # a phase built on another branch than workstream lanes
        if own and re.match(own, branch):
            continue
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


def named_in_code(phase: int, root: Path | None = None) -> dict[str, str]:
    """{story: the first file under asmh/ that names it} for the stories of a phase."""
    out: dict[str, str] = {}
    for f in sorted(((root or ROOT) / "asmh").rglob("*.py")):
        for s in re.findall(rf"\bS{phase}\.\d+\.\d+\b", f.read_text(encoding="utf-8")):
            out.setdefault(s, str(f.relative_to(root or ROOT)))
    return out


def started_errors(phase: int, ledger: dict, named: dict[str, str]) -> list[str]:
    """Rule 9: the ledger never says NOT_STARTED of a story whose code is in the tree."""
    return [f"{s}: NOT_STARTED in the ledger, but {f} names it" for s, f in sorted(named.items())
            if s in backlog_stories(phase) and ledger["stories"].get(s, {}).get("status", "NOT_STARTED") == "NOT_STARTED"]


def phase_plans(folder: Path | None = None) -> dict[int, dict]:
    out = {}
    for f in sorted((folder or PLANS).glob("phase*-workstreams.json")):
        plan = json.loads(f.read_text(encoding="utf-8"))
        if f.name != f"phase{plan['phase']}-workstreams.json":
            raise SystemExit(f"{f.name}: the plan inside is of phase {plan['phase']}")
        out[plan["phase"]] = plan
    return out


def unplanned_phases(plans: dict[int, dict]) -> list[int]:
    """The authorised phases nothing checks (phase 0 closed before there were workstream plans)."""
    return sorted({ph for p in plans.values() for ph in p["authorised_phases"] if ph > 0} - set(plans))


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
    m = re.match(r"^governance/handoffs/phase\d+-ws-([a-z0-9]+)-", f)
    if m and (m.group(1).upper() in plan["workstreams"] or m.group(1).isalpha()):
        return m.group(1).upper()
    if f in plan.get("path_owners", {}):
        return plan["path_owners"][f]
    for o, paths in plan.get("owned_files", {}).items():
        if any(_under(f, p) for p in paths):
            return o
    return None


def _trees(pattern_refs: list[str]) -> dict[str, dict[str, str]]:
    """ref -> {path: "mode blob"} for every given ref (one ls-tree per ref). The mode counts: a script made executable, or a
    file turned into a link, is a change (V-IA-06)."""
    out = {}
    for ref in pattern_refs:
        r = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", ref], cwd=ROOT, capture_output=True)
        if r.returncode == 0:
            out[ref] = {ln.split("\t", 1)[1]: " ".join(ln.split()[0:3:2]) for ln in os.fsdecode(r.stdout).split("\0") if "\t" in ln}
    return out


ORIGIN = "refs/remotes/origin/"                             # full names only: git takes a TAG called origin/... before the branch (V-VB-02)
GOVERNANCE_LINE = ORIGIN + "governance/phase1-controls"     # where approved governance changes are merged


def _origin_refs(prefixes: tuple[str, ...]) -> list[str]:
    r = subprocess.run(["git", "for-each-ref", "--format=%(refname)", *[ORIGIN + p for p in prefixes]],
                       cwd=ROOT, capture_output=True, text=True)
    return [x for x in r.stdout.split() if x]


def file_owners(plan: dict, f: str) -> set[str]:
    """{"GOV"} for protected paths; else every owner that may write the file (specific owner from handoff name,
    path_owners or owned_files, the owners of story extra paths covering it, the package owner); empty for an unowned
    shared path."""
    if any(_under(f, p) for p in plan.get("protected_paths", [])):
        return {"GOV"}
    out = set()
    o = _owner_of(plan, f)
    if o:
        out.add(o)
    out |= {v["ws"] for v in plan["stories"].values() if any(_under(f, p) for p in v.get("extra_paths", []))}
    out |= {o for o, spec in plan["workstreams"].items() if any(_under(f, p) for p in spec["packages"])}
    return out


def integration_errors(plan: dict, changes, base: str | None, head: str | None) -> list[str]:
    ws_refs = [r for r in _origin_refs(("phase1/",)) if r != f"{ORIGIN}{plan.get('integration_branch')}"]
    gov_refs = [r for r in _origin_refs(("governance/",)) if r == GOVERNANCE_LINE]         # P0C-02: merged, not proposed
    if not ws_refs:
        return ["integration: no workstream branch tips are available to compare with (fail closed; fetch them)"]
    trees = _trees(ws_refs + gov_refs + ([head] if head else []))
    here = trees.get(head, {}) if head else {}
    authors = {plan.get("integration_owner", "A"), "EXIT"}
    if plan.get("integration_writes_all"):                # owner decision 2026-12-18: one thread owns all code
        authors |= set(plan["workstreams"])

    def refs_of(owners):
        if owners == {"GOV"}:
            return gov_refs
        if not owners:
            return ws_refs + gov_refs
        return [r for r in ws_refs if any(re.match(rf"^{ORIGIN}phase\d+/ws-{o.lower()}-", r) for o in owners)] + gov_refs

    errors = []
    for f, st in changes:
        if f in ("governance/implementation-ledger.json", "governance/PROGRESS.md"):
            continue                                       # ledger checked entry by entry; PROGRESS is a union
        owners = file_owners(plan, f)
        if owners and owners <= authors:
            continue
        blob = here.get(f)                                 # None: deleted here
        if not any(trees.get(r, {}).get(f) == blob for r in refs_of(owners)):
            who = "protected" if owners == {"GOV"} else f"workstream {'/'.join(sorted(owners)) or 'shared'}"
            errors.append(f"integration: {f} ({who}) differs from every branch of its owner; change it there and "
                          f"compose again")
    if base and head and any(f == "governance/implementation-ledger.json" for f, _ in changes):
        errors += integration_ledger_errors(plan, _git_json(base, LEDGER_PATH), _git_json(head, LEDGER_PATH),
                                            {r: _git_json(r, LEDGER_PATH) for r in ws_refs + gov_refs}, authors)
    return errors


def integration_ledger_errors(plan, before, after, by_ref, authors) -> list[str]:
    errs = []
    gov = [v for r, v in by_ref.items() if r.startswith(ORIGIN + "governance/")]
    for group in ("risks", "phase_reviews", "baseline"):
        if after.get(group) != before.get(group) and not any(v.get(group) == after.get(group) for v in gov):
            errs.append(f"integration ledger: {group} differs from the merged governance line")
    owner = {s: v["ws"] for s, v in plan["stories"].items()}
    rank = {s: i for i, s in enumerate(("NOT_STARTED", "BLOCKED", "DEFERRED", "IN_PROGRESS", "IMPLEMENTED",
                                        "CANDIDATE_READY", "ACCEPTED"))}
    for group in ("stories", "requirements", "research_cards"):
        b, a = before.get(group, {}), after.get(group, {})
        for k in sorted(set(b) | set(a)):
            if b.get(k) == a.get(k):
                continue
            new = a.get(k) or {}
            if new.get("status") == "ACCEPTED" and (b.get(k) or {}).get("status") != "ACCEPTED":
                errs.append(f"integration ledger: {k} set ACCEPTED (no acceptance on an integration branch)")
            if new.get("independent_review") != (b.get(k) or {}).get("independent_review"):
                errs.append(f"integration ledger: {k} independent_review changed")
            if group == "requirements":
                top = max((rank.get((v.get(group, {}).get(k) or {}).get("status"), 0) for v in by_ref.values()),
                          default=0)
                if rank.get(new.get("status"), 0) > top:
                    errs.append(f"integration ledger: requirement {k} more advanced than on any branch")
                continue
            w = owner.get(k)
            if group == "stories" and w in authors:
                continue
            refs = [r for r in by_ref if w is None or r.startswith(ORIGIN + "governance/")
                    or re.match(rf"^{ORIGIN}phase\d+/ws-{(w or '').lower()}-", r)]
            if not any((by_ref[r].get(group, {}).get(k)) == a.get(k) for r in refs):
                errs.append(f"integration ledger: {group} {k} is not the entry of any branch of its owner {w}")
    return errs


LEDGER_PATH = "governance/implementation-ledger.json"


def _blob(ref: str, path: str) -> str | None:
    r = subprocess.run(["git", "rev-parse", "--verify", "-q", f"{ref}:{path}"], cwd=ROOT, capture_output=True, text=True)
    return r.stdout.strip() or None if r.returncode == 0 else None


def _verbatim_addition(plan: dict, f: str, status: str, prefix: str, head: str | None) -> bool:
    """A NEW file under a verbatim-copy directory is allowed only when it is byte-identical (same git blob) to the
    file of the same name in one of the plan's baseline source directories at the same commit. Edits, deletions and
    renames stay forbidden: the copies are never changed, only added from the frozen baseline."""
    sources = plan.get("verbatim_copies", {}).get(prefix)
    if not sources or not status.startswith("A") or not head:
        return False
    mine = _blob(head, f)
    name = f[len(prefix):]
    return mine is not None and any(_blob(head, src + name) == mine for src in sources)


def protected_copy_errors(plan: dict, changes, head: str | None) -> list[str]:
    """Rule 5b (SW4-06): on a branch in no lane, a protected path is exactly as on the merged governance line (GOVERNANCE_LINE).
    P0C-02: no other governance/* branch counts. Anybody who can push a branch can push one of that name, so a file there is a
    proposal; the owner's decision is its merge into the line, which is protected on GitHub. V-IA-06: an old copy is none either."""
    hit = [f for f, _ in changes if any(_under(f, p) for p in plan.get("protected_paths", []))]
    if not hit:
        return []
    line = _trees([GOVERNANCE_LINE]).get(GOVERNANCE_LINE, {})
    here = _trees([head]).get(head, {}) if head else {}
    return [f"{f}: protected path (plan, CI, policies, acceptance or risk decisions) that differs from the governance line "
            f"{GOVERNANCE_LINE}; change it on a governance/* branch, which the owner reviews and merges into that line first"
            for f in hit if here.get(f) is None or here[f] != line.get(f)]                          # a deletion never


def check_changes(plan: dict, branch: str, files, base: str | None = None, head: str | None = None,
                  target: str = "") -> list[str]:
    """`target`: the branch the change goes to. Into the governance line, and only there (V-VE-05), the owner reviews the protected
    paths in that pull request, so rule 5b does not apply."""
    into_line = ORIGIN + target == GOVERNANCE_LINE
    errors: list[str] = []
    phase = plan["phase"]
    changes = [(x, "M") if isinstance(x, str) else x for x in files]           # (path, git status letter)
    for f, st in changes:
        for p, why in plan.get("forbidden_paths", {}).items():
            # a file the plan names as protected inside such a directory (approved-policies.json: no baseline copy, the owner's record)
            # goes the way of every protected path: changed on the governance line, elsewhere exactly as merged there
            if _under(f, p) and f not in plan.get("protected_paths", []) and not _verbatim_addition(plan, f, st, p, head):
                errors.append(f"{f}: forbidden path ({why})")
        for p, ph in plan.get("disabled_until_phase", {}).items():
            if _under(f, p) and phase < ph:
                errors.append(f"{f}: disabled until phase {ph} ({plan.get('disabled_note', '')})")
    pats = plan.get("branch_patterns", {})
    if plan.get("integration_branch") and branch == plan["integration_branch"]:
        return errors + integration_errors(plan, changes, base, head)
    if pats and re.match(pats["governance"], branch):
        code = [f for f, _ in changes if f.startswith("asmh/") and not any(_under(f, p) for p in plan["protected_paths"])]
        errors += [f"{f}: product code on a governance branch (use the owning workstream branch)" for f in code]
        # P0C-02: a governance/* branch is a proposal for the governance line; into another branch it brings what was merged there
        return errors if not target or into_line else errors + protected_copy_errors(plan, changes, head)
    m = re.match(rf"^phase{phase}/ws-([a-z0-9]+)-", branch)
    if branch.startswith(f"phase{phase}/") and (not m or (pats and not re.match(pats["workstream"], branch))):
        return errors + [f"branch {branch}: not a recognised phase {phase} workstream branch (phase{phase}/ws-<x>-<topic>)"]
    if not m:                                           # not a phase branch: the global rules and rule 5b
        if into_line:
            return errors
        return errors + protected_copy_errors(plan, changes, head)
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
    # -z: names unquoted, whatever characters they hold (P0EV-03, SW4-06); fields alternate status, path
    out = subprocess.run(["git", "diff", "--name-status", "--no-renames", "-z", f"{base}...{head}"], cwd=ROOT,
                         check=True, capture_output=True).stdout
    f = [os.fsdecode(x) for x in out.split(b"\0")[:-1]]
    return list(zip(f[1::2], f[0::2], strict=True))


def report(plan: dict, ledger: dict) -> None:
    counts: dict[str, int] = {}
    for v in plan["stories"].values():
        counts[v["ws"]] = counts.get(v["ws"], 0) + 1
    states: dict[str, int] = {}
    for s in plan["stories"]:
        st = ledger["stories"].get(s, {}).get("status", "NOT_STARTED")
        states[st] = states.get(st, 0) + 1
    print(f"phase {plan['phase']} plan: {len(plan['stories'])} stories, owners {dict(sorted(counts.items()))}, "
          f"states {dict(sorted(states.items()))}")
    scopes: dict[str, int] = {}
    for s in plan["stories"]:
        e = ledger["stories"].get(s, {})
        if e.get("status") in DONE:
            k = e.get("evidence_scope") or "UNSCOPED"
            scopes[k] = scopes.get(k, 0) + 1
    print(f"evidence scope of candidate/accepted stories (rule 8): {dict(sorted(scopes.items()))}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", help="check this plan alone (default: every plan of governance/plans)")
    ap.add_argument("--every-phase", action="store_true", help="fail when an authorised phase has no plan")
    ap.add_argument("--branch", default="")
    ap.add_argument("--changed", nargs=2, metavar=("BASE", "HEAD"))
    a = ap.parse_args(argv)
    if a.plan:
        plan = json.loads((ROOT / a.plan).read_text(encoding="utf-8"))
        plans = {plan["phase"]: plan}
    else:
        plans = phase_plans()
    if not plans:
        print("FAIL: no phase plan to check")
        return 1
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    errors: list[str] = []
    for phase, plan in sorted(plans.items()):
        errors += check_plan(plan, ledger)
        report(plan, ledger)
    unplanned = unplanned_phases(plans) if a.every_phase or not a.plan else []
    gaps = [("NOT CHECKED", f"phase {n} is authorised and has no plan (governance/plans/phase{n}-workstreams.json): its {len(backlog_stories(n))} "
                            "stories have no owner, status or evidence check") for n in unplanned]
    gaps += [("LEDGER BEHIND", why) for n in sorted({*plans, *unplanned}) for why in started_errors(n, ledger, named_in_code(n))]
    if a.every_phase:
        errors += [why for _kind, why in gaps]
    else:
        print("".join(f"{kind}: {why}\n" for kind, why in gaps), end="")
    if a.changed and a.changed[0].startswith("origin/"):
        print(f"FAIL: the base {a.changed[0]!r} is no full name (refs/remotes/{a.changed[0]}): a tag of the same name could stand for it")
        return 1
    if a.changed:
        m = re.match(r"^phase(\d+)/", a.branch)
        plan = plans.get(int(m.group(1)) if m else 0) or plans[min(plans)]
        base = subprocess.run(["git", "merge-base", *a.changed], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        errors += check_changes(plan, a.branch, changed_files(*a.changed), base or a.changed[0], a.changed[1],
                                target=a.changed[0].removeprefix(ORIGIN))
    for e in dict.fromkeys(errors):
        print("FAIL:", e)
    print("PHASE PLAN CHECK:", "FAIL" if errors else "PASS")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
