#!/usr/bin/env python3
"""The generation's allowance, USD 0 (checkpoint 21 cold review 2 N2-14): what the real-model trial process dispatched
on a reservation may spend, from the trial's KEPT identity record on this runner, printed as one number on stdout.

  trial_allowance.py --reservation RUN --budget USD [--whole] [--state-dir DIR | --state-root DIR]

A first generation (RUN is the trial's base reservation) may spend its dispatch budget. A continuation
(`<base>-resume-<N>`) may spend min(dispatch budget, original trial budget - cumulative spend), counting the whole
allowance of a lost process (asmh.evals.trial_resume.generation_allowance: the same record checks a resume runs, before
anything is loaded). The real-model trial workflow runs this before any paid step and hands the amount to the
reservation gate (tools/model_budget.py check --reservation ... --usd), to the strict scale preflight and to the trial
itself as its dispatch budget, so all three see the amount the process can actually spend, never the dispatch input.
`--whole` prints the budget of the whole trial instead, after the same checks (V-P1B-05): a task's share, which the strict
scale preflight measures, is a share of that budget in every generation.

The state directory is the trial's (asmh.evals.trial_resume.state_dir_of: <root>/<6-character digest of the base
reservation>, root $ASMH_RUN_STATE_ROOT, default /var/tmp/asmh-rs) unless --state-dir names it. Reads the identity
record under the runner's trial-state key; writes nothing in the state directory; spends nothing. A refusal is printed
on stderr (exit 1) and stdout stays empty, so `ALLOWANCE="$(...)"` never captures a non-number.
"""
from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asmh.evals import trial_resume as TR  # noqa: E402  (after the explicit sys.path entry)
from asmh.security.api import RESERVATION_TRIAL  # noqa: E402


def allowance(reservation: str, budget: str, state_dir: str | None = None, state_root: str | None = None, *, whole: bool = False) -> float:
    try:
        usd = float(budget)
    except ValueError:
        raise TR.TrialStateError(f"--budget {budget!r} is not a number") from None
    if not (math.isfinite(usd) and 0 < usd <= RESERVATION_TRIAL.max_run_usd):
        raise TR.TrialStateError(f"--budget must be > 0 and <= USD {RESERVATION_TRIAL.max_run_usd} (the per-run "
                                 "maximum of a real-model trial)")
    state = Path(state_dir) if state_dir else TR.state_dir_of(reservation, state_root)
    rest = TR.generation_allowance(state, reservation_id=reservation, dispatch_budget_usd=usd)
    return TR.whole_budget(state, reservation_id=reservation, dispatch_budget_usd=usd) if whole else rest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--reservation", required=True, help="the dispatched reservation (<base> or <base>-resume-<N>)")
    ap.add_argument("--budget", required=True, help="the dispatch budget (USD)")
    ap.add_argument("--whole", action="store_true", help="print the whole trial's budget, not what this generation may spend")
    where = ap.add_mutually_exclusive_group()
    where.add_argument("--state-dir", help="the trial's state directory (default: derived from the reservation)")
    where.add_argument("--state-root", help="the root of the trials' state directories (default "
                                            f"${TR.STATE_ROOT_ENV} or {TR.DEFAULT_STATE_ROOT})")
    a = ap.parse_args(argv)
    try:
        usd = allowance(a.reservation, a.budget, a.state_dir, a.state_root, whole=a.whole)
    except TR.TrialStateError as exc:
        print(f"TRIAL ALLOWANCE REFUSED: {exc}", file=sys.stderr)
        return 1
    print(repr(usd))
    return 0


if __name__ == "__main__":
    sys.exit(main())
