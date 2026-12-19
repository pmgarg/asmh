#!/usr/bin/env python3
"""Per-requirement checklist of one phase (owner standing rule 2026-12-18 19:04 UTC: every requirement of the phase,
mapped to code and a proving test, status reported as counts - done / partial / missing - never a plain "complete").

Sources (nothing inferred from CI being green):
  design/baseline/07-rtm.csv                                  the frozen RTM: requirement id, MC flag, phase, stories
  candidates/integration/phase1-traceability-register.json    per story: class, evidence readiness, code, tests, holds

Status of a requirement (BUILDER view; only the independent reviewer closes anything, no row means ACCEPTED):
  DONE     every phase story it maps to is CANDIDATE_READY with composed or execution evidence AND its RTM acceptance
           test id (AT-...) is named by at least one test or register entry (an AT nobody maps is not shown proven)
  PARTIAL  at least one of its stories has code and tests, but not all of them are DONE
  MISSING  no phase story in the register, or none of its stories has code and tests
  An AT counts as mapped only when a file under tests/ names it (code comments and registers do not prove anything).
  A requirement listed in phase1-requirement-open.json (per-AT pass: AT named but not fully proven) is at most PARTIAL
  and shows what it is blocked on (CODE, KVM, OWNER, CR, PHASE, REVIEW).
  DEFERRED its only open stories are moved to milestone B1 by the phase 1 scope CR (draft until the owner approves it)

  python tools/requirement_checklist.py [--phase 1] [--out candidates/integration/phase1-requirement-checklist]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RTM = ROOT / "design/baseline/07-rtm.csv"
REGISTER = ROOT / "candidates/integration/phase1-traceability-register.json"
OPEN = ROOT / "candidates/integration/phase1-requirement-open.json"
READY = ("COMPOSED_EVIDENCED", "EXECUTION_EVIDENCED")
DEFERRED_STORIES = {"S1.15.2"}          # cp23-CR-DRAFT-phase1-scope.md section 2.2 (the comparison half of S1.15.1 too)


def story_status(row: dict) -> str:
    if row.get("class") == "CANDIDATE_READY" and row.get("evidence_readiness") in READY:
        return "DONE"
    if row.get("implementation") and row.get("tests"):
        return "PARTIAL"
    return "MISSING"


def mapped_acceptance_tests() -> set[str]:
    """AT ids named anywhere in the tests, the code or the integration registers (the mapping a reader can follow)."""
    r = subprocess.run(["git", "-C", str(ROOT), "grep", "-hoE", r"AT-[A-Z]+-[A-Z0-9]+-[0-9]+[a-z]?", "--", "tests"],
                       capture_output=True, text=True)
    return set(re.findall(r"AT-[A-Z]+-[A-Z0-9]+-[0-9]+[a-z]?", r.stdout))


def checklist(phase: str = "1") -> list[dict]:
    mapped = mapped_acceptance_tests()
    held = json.loads(OPEN.read_text(encoding="utf-8"))["rows"] if OPEN.exists() else {}
    reg = {r["story"]: r for r in json.loads(REGISTER.read_text(encoding="utf-8"))["rows"]}
    out = []
    for req in csv.DictReader(RTM.open(encoding="utf-8")):
        if req["phase"].strip() != phase:
            continue
        stories = [s for s in req["stories"].split() if s.startswith(f"S{phase}.")]
        known = [s for s in stories if s in reg]
        per = {s: story_status(reg[s]) for s in known}
        open_ = [s for s, st in per.items() if st != "DONE"]
        if not known:
            status = "MISSING"
        elif not open_ and all(a in mapped for a in req["test_id"].split()):
            status = "DONE"
        elif not open_:
            status = "PARTIAL"                  # every story is ready, but its acceptance test is not mapped
        elif all(s in DEFERRED_STORIES for s in open_):
            status = "DEFERRED"
        elif any(st != "MISSING" for st in per.values()):
            status = "PARTIAL"
        else:
            status = "MISSING"
        if req["req_id"] in held and status == "DONE":
            status = "PARTIAL"
        reasons = sorted({reason for s in open_ for reason in (reg[s].get("class_reasons") or [])})
        unmapped = [a for a in req["test_id"].split() if a not in mapped]
        if unmapped:
            reasons.insert(0, f"acceptance test {' '.join(unmapped)} is not mapped to any test")
        blocked = held.get(req["req_id"], {}).get("blocked_on") or ("CODE" if status != "DONE" else "")
        if req["req_id"] in held:
            reasons.insert(0, f"per-AT pass: {held[req['req_id']]['reason']}")
        out.append({"requirement": req["req_id"], "mc": req["mc"], "text": req["requirement"], "stories": stories,
                    "story_status": per, "unregistered_stories": [s for s in stories if s not in reg],
                    "status": status, "blocked_on": blocked, "open_reasons": reasons, "acceptance_tests": req["test_id"].split(), "unmapped_acceptance_tests": unmapped,
                    "tests": sorted({t for s in known for t in reg[s].get("tests") or []})})
    return out


def render(rows: list[dict], phase: str) -> str:
    c = Counter(r["status"] for r in rows)
    mc = Counter(r["status"] for r in rows if r["mc"] == "Yes")
    un = sum(1 for r in rows if r["unmapped_acceptance_tests"])
    lines = [f"# Phase {phase} requirement checklist (builder view, generated by tools/requirement_checklist.py)", "",
             f"{len(rows)} phase {phase} requirements in the frozen RTM: DONE {c['DONE']}, PARTIAL {c['PARTIAL']}, "
             f"MISSING {c['MISSING']}, DEFERRED {c['DEFERRED']}.",
             f"Mandatory-control (MC = Yes) requirements: {sum(mc.values())}: DONE {mc['DONE']}, PARTIAL {mc['PARTIAL']}, "
             f"MISSING {mc['MISSING']}, DEFERRED {mc['DEFERRED']}.",
             f"Requirements whose frozen acceptance test (AT id) no test names: {un}. Each is at most PARTIAL until a test "
             "states which AT it proves.", "",
             "Not-DONE rows by what they are blocked on: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(
                 r["blocked_on"] for r in rows if r["status"] != "DONE").items())) + ". Only OWNER, CR, PHASE and REVIEW rows wait on "
             "someone else; CODE and KVM rows are builder work.", "",
             "DONE means built, composed and tested on the candidate (builder claim awaiting independent review), never "
             "ACCEPTED. DEFERRED depends on the owner approving cp23-CR-DRAFT-phase1-scope.md.", ""]
    for status in ("MISSING", "PARTIAL", "DEFERRED", "DONE"):
        sel = [r for r in rows if r["status"] == status]
        if not sel:
            continue
        lines += [f"## {status} ({len(sel)})", "", "| Requirement | MC | Blocked on | Stories (status) | Why not done |", "|---|---|---|---|---|"]
        for r in sel:
            st = ", ".join(f"{s} {r['story_status'].get(s, 'NOT IN REGISTER')}" for s in r["stories"]) or "no phase story"
            why = "; ".join(r["open_reasons"])[:400].replace("|", "/") or ("-" if status == "DONE" else "see stories")
            lines.append(f"| {r['requirement']} | {r['mc']} | {r['blocked_on'] or '-'} | {st} | {why} |")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", default="1")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    rows = checklist(a.phase)
    out = Path(a.out) if a.out else ROOT / f"candidates/integration/phase{a.phase}-requirement-checklist"
    out.with_suffix(".json").write_text(json.dumps({"phase": a.phase, "rows": rows}, indent=1) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(render(rows, a.phase) + "\n", encoding="utf-8")
    c = Counter(r["status"] for r in rows)
    print(f"{len(rows)} requirements: " + ", ".join(f"{k} {c[k]}" for k in ("DONE", "PARTIAL", "MISSING", "DEFERRED")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
