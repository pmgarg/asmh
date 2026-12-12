#!/usr/bin/env python3
"""Aggregate model budget (owner review 2026-12-12 item 7): one cap across all workstreams and runners.

  model_budget.py status                       print cap, committed spend and reservations, remaining
  model_budget.py check --usd X [--run URL]    exit 1 unless X fits in what remains (spent + open reservations + X
                                               <= cap); the runner workflow calls it before any paid step
  model_budget.py lint                         ledger well-formed (used in CI)

An entry is {run, purpose, workstream, reserved_usd, usd (actual, null while running)}. Entries are added on a
governance/* branch: the reservation before dispatch, the actual spend after the report is recovered. Open
reservations count in full, so two runs cannot both fit in the same remainder. Standard library only; python3 -I.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LEDGER = Path(__file__).resolve().parent.parent / "governance/budget/model-spend.json"


def load(path: Path = LEDGER) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def committed(d: dict) -> float:
    """Actual spend where known, otherwise the full reservation."""
    return round(sum(e["usd"] if e.get("usd") is not None else e["reserved_usd"] for e in d["entries"]), 6)


def lint(d: dict) -> list[str]:
    errs = []
    if not isinstance(d.get("cap_usd"), (int, float)) or d["cap_usd"] <= 0 or not d.get("cap_decision"):
        errs.append("cap_usd must be positive and carry the owner's decision")
    runs = set()
    for i, e in enumerate(d.get("entries", [])):
        for k in ("run", "purpose", "workstream", "reserved_usd"):
            if k not in e:
                errs.append(f"entry {i}: missing {k}")
        if e.get("run") in runs:
            errs.append(f"entry {i}: run {e.get('run')} listed twice")
        runs.add(e.get("run"))
        if e.get("usd") is not None and e["usd"] > e.get("reserved_usd", 0) + 1e-9:
            errs.append(f"entry {i}: actual spend {e['usd']} exceeds its reservation {e.get('reserved_usd')}")
    if committed(d) > d.get("cap_usd", 0) + 1e-9:
        errs.append(f"committed {committed(d)} exceeds the cap {d.get('cap_usd')}")
    return errs


def check(d: dict, usd: float) -> tuple[bool, str]:
    if not (usd > 0):
        return False, "a paid run needs a positive budget"
    remaining = round(d["cap_usd"] - committed(d), 6)
    ok = usd <= remaining + 1e-9 and not lint(d)
    return ok, f"cap {d['cap_usd']}, committed {committed(d)}, remaining {remaining}, requested {usd}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["status", "check", "lint"])
    ap.add_argument("--usd", type=float)
    ap.add_argument("--ledger", default=str(LEDGER))
    a = ap.parse_args(argv)
    d = load(Path(a.ledger))
    if a.cmd == "lint":
        errs = lint(d)
        for e in errs:
            print("FAIL:", e)
        print("MODEL BUDGET LEDGER:", "FAIL" if errs else "PASS")
        return 1 if errs else 0
    if a.cmd == "status":
        print(json.dumps({"cap_usd": d["cap_usd"], "committed_usd": committed(d),
                          "remaining_usd": round(d["cap_usd"] - committed(d), 6), "entries": len(d["entries"])}))
        return 0
    ok, msg = check(d, a.usd if a.usd is not None else 0.0)
    print(("AGGREGATE BUDGET OK: " if ok else "AGGREGATE BUDGET REFUSED: ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
