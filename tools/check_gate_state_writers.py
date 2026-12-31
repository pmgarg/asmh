#!/usr/bin/env python3
"""FR-GT-02 / AT-FR-GT-02 build check: only the applicability evaluator may produce the gate state NOT_APPLICABLE.

Scans every module under asmh/ for the string constant "NOT_APPLICABLE" (the AST, so comments and docstrings do not
count). It is allowed only in asmh/gates/applicability.py (which defines it) and in the listed modules where the same
word names something other than a gate state; every other occurrence fails the build. Run by
tests/dev/test_gate_evaluator.py in CI. Builder interpretation: the acceptance text asks for an import-linter rule;
import-linter checks imports, not values, so this is an AST rule run in the same CI job (governance/handoffs/
phase1-ws-d-batch-01.md).

Usage: check_gate_state_writers.py [ROOT]     (exit 1 on a violation). Standard library only; run with python3 -I.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

WORD = "NOT_APPLICABLE"
OWNER = "asmh/gates/applicability.py"
OTHER_MEANINGS = {
    "asmh/discovery/report.py": "mark of a stakeholder class of a discovery report (C06.7), not a gate state",
    "asmh/evals/exit_report.py": "exit-report obligation action (S0.3.6), not a gate state",
    "asmh/ops/resilience.py": "recovery point of a product that keeps nothing (CR-0133), not a gate state",
    "asmh/req/review.py": "stakeholder-map entry status (workstream C, S1.7.x), not a gate state",
    "asmh/router/routing.py": "verifier model-diversity marker (workstream C, router), not a gate state",
    "asmh/security/admission.py": "dependency fact value for publisher attestation (workstream B, S1.19.x admission); "
                                  "read and compared only, never a gate state",
}
# Adding an entry is a reviewed change: each names the other meaning. A module that evaluates or stores gates must
# use asmh.gates.api, which takes the state from the applicability module.
GENERATED_PREFIXES = ("asmh/schemas/models/",)   # K5 enums generated from the baseline schemas


def violations(root: Path) -> list[str]:
    out = []
    for p in sorted((root / "asmh").rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if rel == OWNER or rel in OTHER_MEANINGS or rel.startswith(GENERATED_PREFIXES):
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
        doc_nodes = {id(n.body[0].value) for n in ast.walk(tree)
                     if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body
                     and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and WORD in n.value and id(n) not in doc_nodes:
                out.append(f"{rel}:{n.lineno}: writes {WORD!r}; only {OWNER} may produce it (FR-GT-02)")
    return out


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0]) if args else Path(__file__).resolve().parent.parent
    v = violations(root)
    for x in v:
        print("FAIL:", x)
    print("GATE STATE WRITERS:", "FAIL" if v else "PASS")
    return 1 if v else 0


if __name__ == "__main__":
    sys.exit(main())
