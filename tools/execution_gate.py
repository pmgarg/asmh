#!/usr/bin/env python3
"""USD 0 gate (checkpoint 21 re-review CP21-04): refuse a paid or qualification run whose process has no trustworthy
execution identity. Prints the identity (JSON) and exits 0 only when this checkout is a clean immutable checkout (its
content hashes to the commit's tree; no untracked or ignored input, planted bytecode or code in an output location)
run by an interpreter that loads nothing outside it (asmh.evals.execution_identity.require_trusted); exit 1 with the
reasons on stderr otherwise.

Run it in isolated mode with a fresh bytecode cache, so that the gate itself reads no bytecode and no path the
checkout or the environment could plant (a workflow step before anything else of the checkout runs, and again just
before the paid step):

  uv run --frozen python -I -X pycache_prefix="$RUNNER_TEMP/pyc-gate-$GITHUB_RUN_ID" tools/execution_gate.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asmh.evals.execution_identity import ExecutionIdentityError, require_trusted  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    try:
        harness, interpreter = require_trusted(ROOT)
    except ExecutionIdentityError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"harness": harness, "interpreter": interpreter}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
