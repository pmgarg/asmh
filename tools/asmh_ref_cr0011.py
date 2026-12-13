#!/usr/bin/env python3
"""CR-0011 (APPROVED 2026-12-13 08:19 UTC): the reference kernel's coupled-partner choice follows the K2 partner triggers,
WITHOUT editing the frozen baseline (design/baseline/tools/asmh_ref; approved changes are overlays, as CR-0009).

The kernel applies, for each coupled machine, the first transition of the primary's `couples` list that is enabled
from the partner's state and whose guards hold. K2 also names, in a partner transition's trigger, the primary
transitions that drive it (R16: `cancel.request | task.T10 | task.T20`). `align(K)` reorders every `couples` list
of a kernel instance so that partners whose trigger names the primary come first, keeping K2 order among equals,
which is the durable engine's rule (asmh/core/transitions.py, S1.2.9). The only coupled choice this changes is
T10 on a NEGOTIATING run: R16 (CANCELLED) instead of R14 (EXPIRED, trigger lease.expired).

`applied()` aligns every Kernel constructed inside the with-block, on top of the CR-0009 overlay (both approved
overlays together form the conformance oracle). `python tools/asmh_ref_cr0011.py diff [suite ...]` runs the reference
suites with CR-0009 only and with CR-0009 + CR-0011 (one process per suite and mode) and prints changed verdicts.
"""
from __future__ import annotations

import contextlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import asmh_ref_cr0009 as CR9  # noqa: E402

BASELINE = CR9.BASELINE
SUITES = CR9.SUITES


def _named(trigger: object, primary: str) -> bool:
    return primary in (a.strip() for a in str(trigger or "").split("|"))


def align(K) -> list[tuple[str, list[str], list[str]]]:
    """Reorder the couples lists of kernel instance K in place; returns (transition, before, after) for each change."""
    changed = []
    for m, table in K.T.items():
        for tid, t in table.items():
            cs = list(t.get("couples") or [])
            if len(cs) < 2:
                continue
            primary = f"{m}.{tid}"
            new = sorted(cs, key=lambda c: not _named(K.T[K.machine_of(c)][c].get("trigger"), primary))
            if new != cs:
                t["couples"] = new
                changed.append((tid, cs, new))
    return changed


@contextlib.contextmanager
def applied():
    kernel, _ = CR9._ref()
    init = kernel.Kernel.__init__

    def __init__(self, *a, **kw):
        init(self, *a, **kw)
        align(self)
    with CR9.applied():
        kernel.Kernel.__init__ = __init__
        try:
            yield
        finally:
            kernel.Kernel.__init__ = init


def _child(suite: str, overlay: bool) -> None:
    with (applied() if overlay else CR9.applied()):
        try:
            v = CR9._verdicts(suite)
        except Exception as exc:                                          # noqa: BLE001
            v = {"__error__": f"{type(exc).__name__}: {exc}"[:300]}
    print(json.dumps(v))


def _run(suite: str, overlay: bool) -> dict:
    p = subprocess.run([sys.executable, str(Path(__file__).resolve()), "child", suite, "1" if overlay else "0"],
                       capture_output=True, text=True, cwd=str(BASELINE / "tools"), timeout=1800)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"__error__": p.stderr[-300:]}


def diff(suites: list[str]) -> dict:
    jobs = [(s, o) for s in suites for o in (False, True)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        got = dict(zip(jobs, pool.map(lambda j: _run(*j), jobs)))
    report = {}
    for s in suites:
        before, after = got[(s, False)], got[(s, True)]
        changed = {k: [before.get(k), after.get(k)] for k in sorted(set(before) | set(after))
                   if before.get(k) != after.get(k)}
        report[s] = {"cases": len(after), "changed": changed}
    return report


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        _child(sys.argv[2], sys.argv[3] == "1")
    elif sys.argv[1:2] == ["diff"]:
        print(json.dumps(diff(sys.argv[2:] or SUITES), indent=1))
    else:
        sys.exit(__doc__)
