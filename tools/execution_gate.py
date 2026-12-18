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

  .venv/bin/python -I -S -B -X pycache_prefix="$(mktemp -d)" tools/execution_gate.py fetch --wheels "$HOME/.cache/asmh-wheels"

(cp23 fix wave 2, P2-EVALS-01: whatever the command line, after the pin check the process sets -B and a fresh private
pycache_prefix before importing anything else: ``fresh_bytecode``.)

The paid step then runs under tools/trusted_run.py (same ``-I -S`` start, the check again in-process, then the
environment's site directories added to sys.path WITHOUT processing their .pth files) and its entry point checks
again before anything paid is composed (require_trusted).

CP23 full review F-EVALS-02: the interpreter and standard library this gate runs in are checked against the reviewed
pin ``governance/interpreter-pin.txt`` (asmh.evals.interpreter_pin.check_running) FIRST, with built-in modules only
(``sys``, ``posix``, ``_sha2``), before any other module is imported: a planted standard-library module (the
reviewer's ``json/__init__.py`` line) is refused before it can run. This module therefore imports nothing at module
level but ``sys``/``posix`` and the built-ins-only pin module. Bootstrap limit: the start-up modules the interpreter
ran before this file (``encodings``, ``codecs``, ``io``, ``abc``) and the executable itself cannot be excluded from
inside; the root of trust is the protected workflow step ``sh tools/verify_interpreter_pin.sh PYTHON``, which checks
the interpreter's bytes against the committed pin with coreutils before Python is started at all.
"""
import posix
import sys

_HERE = __file__ if __file__.startswith("/") else posix.getcwd() + "/" + __file__
_ROOT = _HERE.rsplit("/", 2)[0]
sys.path.insert(0, _ROOT)

from asmh.evals import interpreter_pin as IP  # noqa: E402  (built-ins only)

ROOT_STR = IP.realpath(_ROOT)


def bootstrap_problem() -> str | None:
    """Why this interpreter is not the pinned one (asmh.evals.interpreter_pin.check_running), checked before any
    module beyond the built-ins is imported. Non-existent sys.path entries are removed so nothing created there later
    is imported."""
    problems, _entry = IP.check_running(ROOT_STR, skip_paths=[_ROOT, ROOT_STR, _ROOT + "/tools", ROOT_STR + "/tools"],
                                        prune=True)
    if problems:
        return "the interpreter is not the pinned, reviewed one: " + "; ".join(problems[:8])
    return None


def fresh_bytecode() -> str:
    """cp23 fix wave 2 (P2-EVALS-01): after the pin check and before any other import, for this process and every
    Python process it starts: never write bytecode (-B) and read bytecode only from a FRESH private cache directory,
    so no ``__pycache__`` file of the interpreter, the environment or the checkout is ever loaded (``fetch`` and the
    gate alike, whatever -X pycache_prefix was given). Built-ins only."""
    base = (posix.environ.get(b"TMPDIR") or b"/tmp").decode("utf-8", "surrogateescape")
    d = base.rstrip("/") + "/asmh-pyc-" + posix.urandom(12).hex()
    posix.mkdir(d, 0o700)
    sys.dont_write_bytecode = True
    sys.pycache_prefix = d
    posix.putenv(b"PYTHONPYCACHEPREFIX", d.encode("utf-8", "surrogateescape"))
    posix.putenv(b"PYTHONDONTWRITEBYTECODE", b"1")
    return d


def startup_problem() -> str | None:
    """Why this interpreter may already have run code of the environment it is about to check."""
    if not (sys.flags.isolated and sys.flags.no_site):
        return ("the gate must start isolated and without the site module (python -I -S): otherwise the checked "
                "environment's .pth/sitecustomize start-up code runs before the check")
    return None


def parse_store(args: list[str]) -> tuple[list[str], str | None]:
    """(remaining args, error): consumes ``--wheels DIR`` into $ASMH_WHEEL_STORE for this process (call it after
    startup_problem and bootstrap_problem: it imports from the standard library)."""
    import os
    from pathlib import Path
    from asmh.evals import trusted_manifest as TM
    if "--wheels" not in args:
        return args, None
    i = args.index("--wheels")
    if i + 1 >= len(args) or not args[i + 1]:
        return args, "--wheels needs a directory"
    os.environ[TM.STORE_ENV] = str(Path(args[i + 1]).resolve())
    return args[:i] + args[i + 2:], None


def main(argv: list[str] | None = None) -> int:
    why = startup_problem() or bootstrap_problem()      # before ANY module beyond the built-ins is imported
    if why:
        print(f"refused: {why}", file=sys.stderr)
        return 1
    fresh_bytecode()                                    # P2-EVALS-01: no unpinned (or pinned) .pyc is loaded
    import json
    from pathlib import Path
    from asmh.evals import trusted_manifest as TM
    ROOT = Path(ROOT_STR)
    args, err = parse_store(list(sys.argv[1:] if argv is None else argv))
    if err:
        print(f"refused: {err}", file=sys.stderr)
        return 2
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
