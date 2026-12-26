#!/usr/bin/env python3
"""Phase 1 exit coverage map (S1.15.1; FR-EV-01, FR-EV-07). Workstream EXIT.

  python tools/phase1_exit.py coverage [--json OUT] [--markdown OUT]
        [--heldout-result FILE --approvals FILE --register FILE --microvm-artefacts DIR --microvm-rootfs FILE]

For every mandatory item (MC requirement) and functional item of governance/exit-reports/templates/phase-1.json it
lists what the repository offers as evidence: the phase 1 stories that carry the requirement (ledger), their status
and candidate (commit + CI run), the acceptance tests they name and whether each named test exists in the tree, and
the RTM acceptance-test id. It assigns a READINESS, never a verdict:

  READY    every phase 1 story carrying the item is CANDIDATE_READY or ACCEPTED with a recorded commit and CI run,
           and at least one named acceptance test exists;
  PENDING  stories exist but at least one is not yet candidate-ready, or names no existing test;
  GAP      no phase 1 story carries the item.

FR-VR-19 (the qualified verifier, EV2-08) is READY only when the owner's signed result on the held-out suite is in force for
exactly this verifier (asmh.evals.heldout_approval; the files as for its `status` command). Not asked, or not in force: PENDING,
with every reason in the packet.

PASS / FAIL verdicts come only from the signed exit evidence and the independent reviewer (phase 0 process:
tools/phase0_evidence.py observe / prepare / sign / decide); this tool never marks anything PASS."""
from __future__ import annotations

import argparse
import ast
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "governance/exit-reports/templates/phase-1.json"
LEDGER = ROOT / "governance/implementation-ledger.json"
RTM = ROOT / "design/baseline/07-rtm.csv"
READY_STATES = ("CANDIDATE_READY", "ACCEPTED")


def _tests_in(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return set()
    return {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name.startswith("test_")}


def test_exists(ref: str, root: Path = ROOT, _cache: dict = {}) -> bool:  # noqa: B006 - per-process cache
    path, _, name = ref.partition("::")
    name = name.split("[", 1)[0]
    if not name:
        return (root / path).is_file()
    key = str(root / path)
    if key not in _cache:
        _cache[key] = _tests_in(root / path)
    return name in _cache[key]


NOT_ASKED = {"in_force": False, "problems": ["not asked: give --heldout-result, --approvals, --register and the microVM"]}


def coverage(root: Path = ROOT, qualification: dict | None = None) -> dict:
    """`qualification`: what asmh.evals.heldout_approval says of the verifier ({in_force, problems}); None = not asked."""
    qualification = qualification or NOT_ASKED
    template = json.loads((root / TEMPLATE.relative_to(ROOT)).read_text())
    ledger = json.loads((root / LEDGER.relative_to(ROOT)).read_text())
    with open(root / RTM.relative_to(ROOT), newline="", encoding="utf-8") as f:
        rtm = {r["req_id"]: r for r in csv.DictReader(f)}
    stories = {sid: s for sid, s in ledger["stories"].items() if sid.startswith("S1.")}
    out: dict = {"template": str(TEMPLATE.relative_to(ROOT)), "sections": {}}
    for section in ("mandatory_acceptance", "functional_acceptance"):
        rows = []
        for item in template[section]["items"]:
            rid = item["id"]
            carrying = sorted(sid for sid, s in stories.items() if rid in (s.get("requirements") or ()))
            srows, ready = [], bool(carrying)
            for sid in carrying:
                s = stories[sid]
                cand = s.get("candidate") or {}
                tests = list(s.get("acceptance_tests") or ())
                existing = [t for t in tests if test_exists(t, root)]
                ok = (s.get("status") in READY_STATES and bool(cand.get("commit")) and bool(cand.get("ci_run"))
                      and bool(existing))
                ready = ready and ok
                srows.append({"story": sid, "status": s.get("status"), "commit": cand.get("commit"),
                              "ci_run": cand.get("ci_run"), "evidence_scope": s.get("evidence_scope"),
                              "acceptance_tests": len(tests), "existing_tests": len(existing),
                              "missing_tests": [t for t in tests if t not in existing],
                              "limitations": list(s.get("limitations") or ())})
            r = rtm.get(rid, {})
            extra = {}
            if rid == "FR-VR-19":
                ready, extra = ready and qualification["in_force"] is True, {"qualification": dict(qualification)}
            rows.append({"id": rid, "readiness": "GAP" if not carrying else ("READY" if ready else "PENDING"), **extra,
                         "requirement_status": (ledger["requirements"].get(rid) or {}).get("status"),
                         "rtm_test_id": r.get("test_id"), "rtm_stories": r.get("stories"), "stories": srows})
        counts = {k: sum(1 for r in rows if r["readiness"] == k) for k in ("READY", "PENDING", "GAP")}
        out["sections"][section] = {"counts": counts, "items": rows}
    return out


def markdown(cov: dict) -> str:
    lines = ["# Phase 1 exit coverage (readiness, not verdicts)", ""]
    for section, data in cov["sections"].items():
        c = data["counts"]
        lines += [f"## {section.replace('_', ' ')}", "",
                  f"READY {c['READY']}, PENDING {c['PENDING']}, GAP {c['GAP']} of {len(data['items'])}", "",
                  "| Item | Readiness | Stories (status) | Tests existing / named |", "| --- | --- | --- | --- |"]
        for r in data["items"]:
            st = ", ".join(f"{s['story']} ({s['status']})" for s in r["stories"]) or "none"
            te = ", ".join(f"{s['existing_tests']}/{s['acceptance_tests']}" for s in r["stories"]) or "-"
            lines.append(f"| {r['id']} | {r['readiness']} | {st} | {te} |")
        lines += ["", *(f"{r['id']}: verifier qualification "
                        + ("in force" if r["qualification"]["in_force"] else "NOT in force: " + "; ".join(r["qualification"]["problems"]))
                        for r in data["items"] if "qualification" in r)]
        lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("coverage")
    c.add_argument("--json")
    c.add_argument("--markdown")
    c.add_argument("--root", default=str(ROOT), help="repository tree to read (default: this checkout)")
    held = ("heldout_result", "approvals", "register", "microvm_artefacts", "microvm_rootfs")
    for name in held:
        c.add_argument("--" + name.replace("_", "-"))
    a = ap.parse_args(argv)
    given = [getattr(a, n) for n in held]
    if any(given) and not all(given):
        ap.error("the verifier's qualification needs all of " + ", ".join("--" + n.replace("_", "-") for n in held))
    qualification = None
    if all(given):
        sys.path.insert(0, str(ROOT))
        from asmh.core.api import AsmhError
        from asmh.evals.heldout_approval import protected_status
        try:
            qualification = protected_status(*given)
        except AsmhError as e:
            qualification = {"in_force": False, "problems": [str(e)]}
    cov = coverage(Path(a.root), qualification)
    if a.json:
        Path(a.json).write_text(json.dumps(cov, indent=1, ensure_ascii=False) + "\n")
    if a.markdown:
        Path(a.markdown).write_text(markdown(cov) + "\n")
    for section, data in cov["sections"].items():
        print(section, json.dumps(data["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
