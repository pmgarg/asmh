#!/usr/bin/env python3
"""S0.5.3 (FR-VR-30): model-to-kernel conformance. For every fault the independent TLA+ models find (run_formal.py),
re-run the mapped reference-kernel regression cases from the frozen baseline and require that each REJECTS the fault.
A case listed in known_open must still be reported as accepting the fault (an open risk); if it starts rejecting, the
map must be updated, so the script fails in both directions.

  formal_conformance.py [--json out.json]
"""
import argparse
import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "design/baseline"
MAP = ROOT / "asmh/verify/formal/conformance.json"


def case_rejects(row):
    if "pass" in row:
        return bool(row["pass"])
    return row.get("bypass") is False


def evaluate(cmap, rows):
    """Pure check, separated for tests: rows = {case_id: row}."""
    out, problems = {}, []
    for fault, cases in cmap["faults"].items():
        res = []
        for c in cases:
            row = rows.get(c)
            if row is None:
                problems.append(f"{fault}: case {c} not found in the kernel suites")
                res.append({"case": c, "status": "MISSING"})
                continue
            rej = case_rejects(row)
            open_ = c in cmap.get("known_open", {})
            status = "REJECTS" if rej else ("OPEN (known)" if open_ else "ACCEPTS")
            if not rej and not open_:
                problems.append(f"{fault}: kernel case {c} accepts the fault the model checker found")
            if rej and open_:
                problems.append(f"{fault}: {c} is listed as known open but now rejects: update the map and the risk")
            res.append({"case": c, "status": status, "title": row.get("case", "")[:160]})
        out[fault] = res
    return out, problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args()
    cmap = json.loads(MAP.read_text())
    sys.path.insert(0, str(BASE / "tools"))
    sys.dont_write_bytecode = True
    rows = {}
    for mod, fn in cmap["suites"].items():
        r = getattr(importlib.import_module("asmh_ref." + mod), fn)(str(BASE))
        for row in (r if isinstance(r, list) else r.get("results", [])):
            rows[row["id"]] = row
    neg = importlib.import_module("asmh_ref.negatives")
    cases = {}
    for cid, (fn, label) in cmap.get("negative_checks", {}).items():
        if fn not in cases:
            cases[fn] = getattr(neg, fn)(str(BASE))
        chk = next((c for c in cases[fn].checks if c["check"] == label), None)
        if chk is not None:
            rows[cid] = {"id": cid, "pass": chk["pass"], "case": f"negatives.{fn}: {label}"}
    out, problems = evaluate(cmap, rows)
    for fault, res in out.items():
        print(f"{fault:28} " + ", ".join(f"{x['case']}={x['status']}" for x in res))
    if a.json:
        Path(a.json).write_text(json.dumps({"faults": out, "problems": problems}, indent=1) + "\n")
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    main()
