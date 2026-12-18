#!/usr/bin/env python3
"""Aggregate model budget (owner review 2026-12-12 item 7): one cap across all workstreams and runners.

  model_budget.py status                       print cap, committed spend and reservations, remaining
  model_budget.py check --usd X                exit 1 unless X fits in what remains (spent + open reservations + X
                                               <= cap); unbound form, kept for the smoke and benchmark workflows
  model_budget.py check --reservation RUN --usd X --ledger PATH [--purpose trial|smoke|benchmark]
                                               the reservation-bound gate (checkpoint 20 re-review CP20-06, cold
                                               review cp21 P1-1..P1-3): binds the dispatch to its exact authorized
                                               reservation of the given purpose (default trial, the real-model trial
                                               workflow's own). --ledger is REQUIRED here: the authoritative ledger is
                                               the protected governance ref's copy the workflow fetched
                                               (ASMH_MODEL_LEDGER), never the dispatched checkout's file
  model_budget.py allowance --reservation RUN --ledger PATH [--purpose trial|smoke|benchmark]
                                               print the aggregate amount the reservation authorises (the largest
                                               --usd `check --reservation` admits; reservation_rules.allowance). B's
                                               gateway makes it the limit of the reservation's one runtime account,
                                               shared by every route, client and gateway of the claiming process
                                               (checkpoint 22 CP21-05)
  model_budget.py lint                         ledger well-formed (used in CI)
  --ledger PATH                                read another ledger; status/lint/unbound check default to
                                               governance/budget/model-spend.json in this checkout

An entry is {run, purpose, workstream, reserved_usd, usd (actual, null while running)}. Entries are added on a
governance/* branch: the reservation before dispatch, the actual spend after the report is recovered. Open
reservations count in full, so two runs cannot both fit in the same remainder. Standard library only; python3 -I.

The rules (purposes, single use, numbered continuations `<base>-resume-<N>`, the cap counting the run's own
reservation once) have ONE implementation, asmh/security/reservation_rules.py, which B's RoutedGateway applies before
every paid call as well; read its docstring. This tool imports it by putting the repository root on sys.path
explicitly (python3 -I does not), and only it: the module is pure standard library.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asmh.security import reservation_rules as R  # noqa: E402  (after the explicit sys.path entry)

LEDGER = ROOT / "governance/budget/model-spend.json"
MAX_RUN_USD = R.MAX_RUN_USD     # per-run maximum, owner message 2026-12-15 14:02 UTC
EPS = R.EPS
committed = R.committed
lint = R.lint
check = R.check_unbound


def load(path: Path = LEDGER) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def check_reservation(d: dict, run: str, usd: float, purpose: str | R.Purpose = "trial") -> tuple[bool, str]:
    """The reservation-bound gate: X bound to the exact OPEN reservation RUN of `purpose` (asmh/security/
    reservation_rules.py, the same function the gateway applies). The refusal message carries the rule's code."""
    p = R.PURPOSES.get(purpose) if isinstance(purpose, str) else purpose
    v = R.evaluate(d, run, usd, p)
    return v.ok, (v.reason if v.ok else f"[{v.code}] {v.reason}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["status", "check", "lint", "allowance"])
    ap.add_argument("--usd", type=float)
    ap.add_argument("--reservation", help="check: the OPEN ledger reservation (its run field) this run spends under")
    ap.add_argument("--purpose", choices=sorted(R.PURPOSES), default=None,
                    help="check --reservation: the kind of paid run (default trial)")
    ap.add_argument("--ledger", default=None, help="ledger file (required with --reservation)")
    a = ap.parse_args(argv)
    if a.cmd == "allowance" and a.reservation is None:
        print("AGGREGATE BUDGET REFUSED: allowance needs --reservation")
        return 1
    if a.reservation is not None and not a.ledger:
        print("AGGREGATE BUDGET REFUSED: [LEDGER] check --reservation needs --ledger: the governance ref's ledger "
              "(ASMH_MODEL_LEDGER), never the dispatched checkout's copy")
        return 1
    if a.purpose is not None and a.reservation is None:
        print("AGGREGATE BUDGET REFUSED: --purpose applies only to check/allowance --reservation")
        return 1
    try:
        d = load(Path(a.ledger) if a.ledger else LEDGER)
    except (OSError, ValueError) as e:
        print(f"AGGREGATE BUDGET REFUSED: [LEDGER] the ledger cannot be read: {type(e).__name__}")
        return 1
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
    if a.cmd == "allowance":
        v, amount = R.allowance(d, a.reservation, R.PURPOSES[a.purpose or "trial"])
        print(f"AGGREGATE ALLOWANCE OK: {a.reservation} {amount!r}" if v.ok
              else f"AGGREGATE BUDGET REFUSED: [{v.code}] {v.reason}")
        return 0 if v.ok else 1
    if a.reservation is not None:
        ok, msg = check_reservation(d, a.reservation, a.usd if a.usd is not None else 0.0, a.purpose or "trial")
    else:
        ok, msg = check(d, a.usd if a.usd is not None else 0.0)
    print(("AGGREGATE BUDGET OK: " if ok else "AGGREGATE BUDGET REFUSED: ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
