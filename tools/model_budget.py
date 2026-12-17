#!/usr/bin/env python3
"""Aggregate model budget (owner review 2026-12-12 item 7): one cap across all workstreams and runners.

  model_budget.py status                       print cap, committed spend and reservations, remaining
  model_budget.py check --usd X                exit 1 unless X fits in what remains (spent + open reservations + X
                                               <= cap); unbound form, kept for the smoke and benchmark workflows
  model_budget.py check --reservation RUN --usd X
                                               the real-model trial gate (checkpoint 20 re-review CP20-06): binds the
                                               dispatch to its exact authorized reservation, see below
  model_budget.py lint                         ledger well-formed (used in CI)
  --ledger PATH                                read another ledger (tests); default governance/budget/model-spend.json

An entry is {run, purpose, workstream, reserved_usd, usd (actual, null while running)}. Entries are added on a
governance/* branch: the reservation before dispatch, the actual spend after the report is recovered. Open
reservations count in full, so two runs cannot both fit in the same remainder. Standard library only; python3 -I.

Reservation-bound check (check --reservation RUN --usd X) refuses unless ALL hold:
  * the ledger lints clean (which also refuses duplicate run ids anywhere in it);
  * exactly one entry has run == RUN, compared exactly (no prefix or case folding);
  * that entry is OPEN: its usd is null. A reservation with recorded spend is closed and never reused (single use);
  * it is a real-model trial reservation: workstream A or EXIT and its purpose names workflow real-model-trial.yml;
  * 0 < X <= its reserved_usd and X <= MAX_RUN_USD (USD 10, owner message 2026-12-15 14:02 UTC);
  * the cap holds with the reservation counted ONCE, as itself: committed(ledger) already counts the open
    reservation at reserved_usd, so the check is committed(ledger) - reserved_usd + X <= cap (never + X on top).
Continuation (resume): a RUN ending in "-resume" continues the trial reserved under BASE = RUN without "-resume".
  * BASE must exist exactly once, be a real-model trial reservation as above, and be CLOSED (usd recorded): the
    original run has ended and its actual spend is on the ledger before a continuation may spend anything;
  * BASE must not itself be a resume (one continuation per trial; "-resume-resume" is refused), and since run ids
    are unique there is at most one "-resume" reservation per trial, which is single use like any other;
  * the trial's spend is cumulative and never reset: BASE.usd + X <= min(BASE.reserved_usd, MAX_RUN_USD), i.e. the
    continuation may spend only what the owner authorised for the original trial and it has not already spent.
    The resume reservation's own reserved_usd must also fit that remainder, so the ledger never holds more for
    the trial than was authorised for it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LEDGER = Path(__file__).resolve().parent.parent / "governance/budget/model-spend.json"
MAX_RUN_USD = 10.0              # per-run maximum, owner message 2026-12-15 14:02 UTC
TRIAL_WORKFLOW = "real-model-trial.yml"
TRIAL_WORKSTREAMS = ("A", "EXIT")
RESUME_SUFFIX = "-resume"
EPS = 1e-9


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


def _is_trial(e: dict) -> bool:
    return e.get("workstream") in TRIAL_WORKSTREAMS and TRIAL_WORKFLOW in str(e.get("purpose", ""))


def _one(d: dict, run: str) -> tuple[dict | None, str]:
    found = [e for e in d.get("entries", []) if e.get("run") == run]
    if not found:
        return None, f"reservation {run!r} is not in the ledger"
    if len(found) > 1:
        return None, f"reservation {run!r} is listed {len(found)} times"
    return found[0], ""


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and x == x and x not in (float("inf"), float("-inf"))


def check_reservation(d: dict, run: str, usd: float) -> tuple[bool, str]:
    """The real-model trial gate: X bound to the exact OPEN reservation RUN (rules in the module docstring)."""
    if not isinstance(run, str) or not run.strip():
        return False, "a reservation run id is required"
    if not (_num(usd) and usd > 0):
        return False, "a paid run needs a positive budget"
    errs = lint(d)
    if errs:
        return False, "ledger does not lint: " + "; ".join(errs)
    e, why = _one(d, run)
    if e is None:
        return False, why
    if e.get("usd") is not None:
        return False, f"reservation {run!r} is closed (actual spend {e['usd']} recorded); a reservation is single use"
    if not _is_trial(e):
        return False, (f"reservation {run!r} is not a real-model trial reservation (workstream in {TRIAL_WORKSTREAMS} and "
                       f"purpose naming workflow {TRIAL_WORKFLOW} required)")
    reserved = e.get("reserved_usd")
    if not (_num(reserved) and reserved > 0):
        return False, f"reservation {run!r} has no positive reserved_usd"
    if usd > reserved + EPS:
        return False, f"requested {usd} exceeds reservation {run!r} ({reserved})"
    if usd > MAX_RUN_USD + EPS:
        return False, f"requested {usd} exceeds the per-run maximum {MAX_RUN_USD}"
    note = ""
    if run.endswith(RESUME_SUFFIX):
        base_run = run[: -len(RESUME_SUFFIX)]
        if base_run.endswith(RESUME_SUFFIX):
            return False, f"reservation {run!r} resumes a resume; one continuation per trial"
        base, why = _one(d, base_run)
        if base is None:
            return False, f"resume {run!r}: base {why}"
        if base.get("usd") is None:
            return False, f"resume {run!r}: base reservation {base_run!r} is still open (its actual spend is not recorded)"
        if not _is_trial(base):
            return False, f"resume {run!r}: base reservation {base_run!r} is not a real-model trial reservation"
        authorised = min(base["reserved_usd"], MAX_RUN_USD)
        left = round(authorised - base["usd"], 6)
        if reserved > left + EPS:
            return False, (f"resume {run!r} reserves {reserved} but trial {base_run!r} has only {left} of its authorised "
                           f"{authorised} left (spent {base['usd']})")
        if usd > left + EPS:
            return False, (f"resume {run!r}: requested {usd} plus the trial's spend {base['usd']} exceeds its authorised "
                           f"{authorised}")
        note = f", continues {base_run} (spent {base['usd']} of {authorised})"
    others = round(committed(d) - reserved, 6)
    if others + usd > d["cap_usd"] + EPS:
        return False, f"cap {d['cap_usd']}, committed without {run} {others}, requested {usd}: over the cap"
    return True, (f"reservation {run} (reserved {reserved}), cap {d['cap_usd']}, committed without it {others}, "
                  f"requested {usd}, remaining after {round(d['cap_usd'] - others - usd, 6)}{note}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["status", "check", "lint"])
    ap.add_argument("--usd", type=float)
    ap.add_argument("--reservation", help="check: the OPEN ledger reservation (its run field) this run spends under")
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
    if a.reservation is not None:
        ok, msg = check_reservation(d, a.reservation, a.usd if a.usd is not None else 0.0)
    else:
        ok, msg = check(d, a.usd if a.usd is not None else 0.0)
    print(("AGGREGATE BUDGET OK: " if ok else "AGGREGATE BUDGET REFUSED: ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
