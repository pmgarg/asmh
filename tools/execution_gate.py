#!/usr/bin/env python3
"""USD 0 gate (checkpoint 21 re-review CP21-04; checkpoint 22 re-review CP22-02): refuse a paid or qualification run
whose process has no trustworthy execution identity. Prints the identity (JSON) and exits 0 only when this checkout
is a clean immutable checkout (its content hashes to the commit's tree; no untracked or ignored input, planted
bytecode or code in an output location) run by an interpreter that loads nothing outside it and whose environment
is, byte for byte, the hash-pinned wheels the tracked uv.lock names (asmh.evals.execution_identity.require_trusted,
asmh.evals.trusted_manifest); exit 1 with the reasons on stderr otherwise.

CP22-02: the gate must not run code of the environment it checks. It refuses to run unless the interpreter is in
isolated mode WITHOUT the site module (``-I -S``): no ``.pth`` file, ``sitecustomize``/``usercustomize`` or user
site of the checked environment is processed before the check, and nothing of the environment is importable (this
gate and asmh.evals.execution_identity/trusted_manifest use the standard library only). The environment of the
interpreter (its ``pyvenv.cfg``) is adopted as sys.prefix without adding its site directories to sys.path. Run the
environment's interpreter DIRECTLY (not through ``uv run``, which may sync or start other code first), with a fresh
bytecode cache:

  .venv/bin/python -I -S -X pycache_prefix="$RUNNER_TEMP/pyc-gate-$GITHUB_RUN_ID" tools/execution_gate.py \\
      --wheels "$HOME/.cache/asmh-wheels"

``fetch`` fills the wheel store from the lock's URLs, storing only bytes that hash to the lock's values (the store is
content-addressed and verified on every read, so it is not itself trusted):

  .venv/bin/python -I -S tools/execution_gate.py fetch --wheels "$HOME/.cache/asmh-wheels"

The paid step then runs under tools/trusted_run.py (same ``-I -S`` start, the check again in-process, then the
environment's site directories added to sys.path WITHOUT processing their .pth files) and its entry point checks
again before anything paid is composed (require_trusted).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asmh.evals import trusted_manifest as TM  # noqa: E402


def startup_problem() -> str | None:
    """Why this interpreter may already have run code of the environment it is about to check."""
    if not (sys.flags.isolated and sys.flags.no_site):
        return ("the gate must start isolated and without the site module (python -I -S): otherwise the checked "
                "environment's .pth/sitecustomize start-up code runs before the check")
    return None


def parse_store(args: list[str]) -> tuple[list[str], str | None]:
    """(remaining args, error): consumes ``--wheels DIR`` into $ASMH_WHEEL_STORE for this process."""
    if "--wheels" not in args:
        return args, None
    i = args.index("--wheels")
    if i + 1 >= len(args) or not args[i + 1]:
        return args, "--wheels needs a directory"
    os.environ[TM.STORE_ENV] = str(Path(args[i + 1]).resolve())
    return args[:i] + args[i + 2:], None


def main(argv: list[str] | None = None) -> int:
    args, err = parse_store(list(sys.argv[1:] if argv is None else argv))
    if err:
        print(f"refused: {err}", file=sys.stderr)
        return 2
    why = startup_problem()
    if why:
        print(f"refused: {why}", file=sys.stderr)
        return 1
    TM.adopt_venv()
    if args[:1] == ["fetch"]:
        problems = TM.fetch(ROOT, TM.default_store())
        for p in problems:
            print(f"fetch: {p}", file=sys.stderr)
        return 1 if problems else 0
    if args:
        print(f"refused: unknown arguments {args}", file=sys.stderr)
        return 2
    from asmh.evals.execution_identity import ExecutionIdentityError, require_trusted
    try:
        harness, interpreter = require_trusted(ROOT)
    except ExecutionIdentityError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"harness": harness, "interpreter": interpreter}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
