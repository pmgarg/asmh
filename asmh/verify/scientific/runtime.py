"""Runtime validation of a paper-to-code candidate (S5.2.3; LLD C09.12: INSTALL, IMPORT, ENTRY_POINTS, SMOKE, BENCHMARK).

The verification controller runs the checks the frozen contract's plan asks for, on the clean package, in the isolated executor. They say whether
the candidate works at all; whether its numbers are the paper's is only ever said by the clean replay (replay.py). An executor that is not there
is no result: ExecutorUnavailable passes through.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, bytes_digest, workdirs
from asmh.verify.scientific.numeric import frozen_targets
from asmh.verify.scientific.package import Clean, Dataset, clean_package, run_once, shown
from asmh.verify.scientific.phase import require_phase
from asmh.verify.scientific.rules import finite

STORY = "S5.2.3"
SMOKE_SEED = 1
_INSTALL = """
import re, sys
from importlib import metadata
bad = []
for d in sys.argv[1:]:
    try:
        metadata.version(re.split(r"[^A-Za-z0-9._-]", d.strip(), maxsplit=1)[0])
    except metadata.PackageNotFoundError:
        bad.append(d)
sys.exit("not in the image: " + ", ".join(bad) if bad else 0)
"""
_IMPORT = """
import subprocess, sys
one = "import runpy, sys, os; p = sys.argv[1]; sys.path[:0] = [os.path.dirname(p) or '.', '.', 'src']; runpy.run_path(p, run_name='asmh_import')"
bad = 0
for p in sys.argv[1:]:
    r = subprocess.run([sys.executable, "-c", one, p], capture_output=True, text=True, timeout=120)
    if r.returncode:
        bad = 1
        print("cannot import " + p + ": " + r.stderr[-600:])
sys.exit(bad)
"""


def validate_runtime(root: Path, files: Mapping[str, str], *, contract: Mapping[str, Any], executor: Any, timeout_s: int = 600,
                     datasets: Sequence[Dataset] = (), phase: int = RUNTIME_PHASE) -> list[dict[str, Any]]:
    """[{check, outcome, log_digest, files, detail}] for each check of the plan. `files`: the candidate's files that the failure names."""
    require_phase(phase, "validate_runtime", STORY)
    targets = frozen_targets(contract)
    plan = contract["validation_plan"]
    out = []
    with workdirs.held("runtime") as work:
        if any(d.path is None for d in datasets):
            datasets = ()
        pkg = clean_package(root, files, contract, work / "ws", datasets)
        for check in dict.fromkeys(plan["runtime_checks"]):
            ok, log = _check(check, pkg, contract, targets, executor, timeout_s, work / f"out-{check}")
            row = {"check": check, "outcome": "PASS" if ok else "FAIL", "log_digest": bytes_digest(log.encode(errors="replace")), "files": [], "detail": ""}
            if not ok:
                row |= {"files": sorted(p for p in pkg.kept if p in log), "detail": log[-1500:]}
            out.append(row)
    return out


def _check(check: str, pkg: Clean, contract: Mapping[str, Any], targets: Mapping[str, Any], executor: Any, timeout_s: int, out: Path) -> tuple[bool, str]:
    arch, command = contract["architecture"], contract["validation_plan"]["replay_command"]
    if check == "INSTALL":
        r = executor.build(pkg.root, ["python3", "-c", _INSTALL, *map(str, arch["dependencies"])], timeout_s, out)
        return r.exit_code == 0 and not r.timed_out, r.log_tail
    if check == "IMPORT":
        mods = [p for p in sorted(pkg.kept) if p.endswith(".py") and p not in arch["entry_points"]]
        r = executor.build(pkg.root, ["python3", "-c", _IMPORT, *mods], timeout_s, out)
        return r.exit_code == 0 and not r.timed_out, r.log_tail
    if check == "ENTRY_POINTS":
        why = []
        for e in arch["entry_points"]:
            p = e.split("::")[0]
            if p not in pkg.kept:
                why.append(f"{p} is not in the candidate")
            elif p.endswith(".py"):
                try:
                    ast.parse((pkg.root / p).read_bytes())
                except (SyntaxError, ValueError, RecursionError) as e2:
                    why.append(f"{p} is no Python: {e2}")
        return not why, "; ".join(why)
    if check in ("SMOKE", "BENCHMARK"):
        run = run_once(executor, pkg, command, seed=SMOKE_SEED, timeout_s=timeout_s, out=out, smoke=check == "SMOKE")
        why = [] if run.ok else ["the run took too long" if run.timed_out else f"exit code {run.exit_code}"]
        if run.ok and not run.files:
            why.append("the run wrote no output the replay reads")
        if check == "BENCHMARK":
            why += [f"{m}: {s.problem or 'no finite value'}" for m in sorted(targets) if not finite((s := shown(m, run)).value)]
        return not why, "; ".join([*why, *run.problems, run.log_tail]) if why else run.log_tail
    return False, f"{check} is not a check this controller knows"
