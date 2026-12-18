#!/usr/bin/env python3
"""Paid-step launcher (checkpoint 22 re-review CP22-02): run a tracked script or module of this checkout in an
interpreter whose environment's start-up code never ran.

  .venv/bin/python -I -S -X pycache_prefix=... tools/trusted_run.py [--wheels DIR] tools/pi_smoke.py ARGS...
  .venv/bin/python -I -S -X pycache_prefix=... tools/trusted_run.py [--wheels DIR] -m pytest ARGS...

It refuses unless started ``-I -S`` (tools/execution_gate.startup_problem), adopts the interpreter's venv as
sys.prefix, verifies the execution identity in-process (asmh.evals.execution_identity.require_trusted: the checkout
against its commit, the environment byte for byte against the uv.lock's hash-pinned wheels), and only then appends
the environment's site directories to sys.path WITHOUT processing any ``.pth`` file or importing
``sitecustomize``/``usercustomize`` (the checkout's editable install is its root, already first on sys.path). The
target must be a tracked file of the checkout (a script) or a module name: no alternate runner script from elsewhere.
The target's own entry point checks again before anything paid is composed (the paid boundary), so a change made
between this launch's check and that one is refused too.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import execution_gate as gate  # noqa: E402
from asmh.evals import trusted_manifest as TM  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    args, err = gate.parse_store(list(sys.argv[1:] if argv is None else argv))
    if err or not args:
        print(f"refused: {err or 'no target script or -m module'}", file=sys.stderr)
        return 2
    why = gate.startup_problem()
    if why:
        print(f"refused: {why}", file=sys.stderr)
        return 1
    TM.adopt_venv()
    from asmh.evals import execution_identity as EI
    if args[0] == "-m":
        if len(args) < 2:
            print("refused: -m needs a module", file=sys.stderr)
            return 2
        target, module = args[1], True
        rest = args[2:]
    else:
        target, module, rest = args[0], False, args[1:]
        p = Path(target).resolve()
        rel = p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else None
        if rel is None or rel not in EI.tracked_paths(ROOT):
            print(f"refused: {target} is not a tracked file of the checkout (an alternate runner)", file=sys.stderr)
            return 1
    try:
        EI.require_trusted(ROOT)
    except EI.ExecutionIdentityError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    EI.isolate_bytecode()          # from here on no __pycache__ of the checkout or the environment is read
    sys.path.remove(str(ROOT / "tools"))
    for site in EI._site_dirs():
        if str(site) not in sys.path:
            sys.path.append(str(site))
    if module:
        sys.argv = [target, *rest]
        runpy.run_module(target, run_name="__main__", alter_sys=True)
    else:
        sys.argv = [str(Path(target).resolve()), *rest]
        runpy.run_path(str(Path(target).resolve()), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
