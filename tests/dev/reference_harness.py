"""The controller's reference servers and a protected test, in this process: no container, a few milliseconds a run. For tables of tests only;
the way through the sandboxes is tested in test_reference_run.py too."""
from __future__ import annotations

import ast
import contextlib
import io
import os
import threading
import traceback
from typing import Any, Mapping
from unittest import mock

from asmh.req.api import output_capacities
from asmh.verify import reference_run as R

LIST = "HTTP 200 and the list has at most 20 notes"


def _skipped(f: Any, module: Any) -> bool:
    """What pytest does with skip, skipif(True) and xfail(run=False)."""
    marks = [getattr(m, "mark", m) for m in [*getattr(f, "pytestmark", ()), *([module] if module else ())]]
    return any(m.name == "skip" or m.name == "skipif" and m.args[0] or m.kwargs.get("run") is False for m in marks)


def run_test(source: str, env: Mapping[str, str]) -> tuple[str, str]:
    """PASS or FAIL and where: each test function of the file is called, as pytest does it for functions without fixtures."""
    code: dict[str, Any] = {"__name__": "test_null"}
    try:
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
            exec(compile(source, "test_null.py", "exec"), code)
            found = [f for k, f in code.items() if k.startswith("test") and callable(f) and not _skipped(f, code.get("pytestmark"))]
            for f in found:
                f()
        return ("PASS", "") if found else ("FAIL", "")
    except BaseException as e:  # noqa: BLE001 - whatever ends a test fails it
        lines = [f.lineno for f in traceback.extract_tb(e.__traceback__) if f.filename == "test_null.py"]
        return "FAIL", f"line {lines[-1]} ({type(e).__name__})" if lines else ""


def against(source: str):
    def run(_name: str, config: Mapping[str, Any]) -> tuple[str, set[str], str]:
        told = io.StringIO()
        code: dict[str, Any] = {"__name__": "reference", "print": lambda *a, **_k: told.write(" ".join(map(str, a)) + "\n")}
        exec(R.server_source({**config, "nonce": "n"}), code)
        server = code["Server"](("127.0.0.1", 0), code["H"])
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.005}, daemon=True).start()
        try:
            port = str(server.server_address[1])
            outcome, at = run_test(source, {"ASMH_TARGET": f"http://127.0.0.1:{port}", "ASMH_TARGET_HOST": "127.0.0.1", "ASMH_TARGET_PORT": port})
        finally:
            server.shutdown()
            server.server_close()
        return outcome, {x.split()[1] for x in told.getvalue().splitlines()}, at
    return run


def bounds(source: str, then: str = LIST, about: str = "") -> list[dict[str, Any]]:
    return R.reference_runs(output_capacities(then, about), ast.parse(source), against(source))[0]


def answer(source: str, then: str = LIST) -> str:
    found = {b["status"] for b in bounds(source, then)}
    return next(x for x in (R.BLIND, R.OPEN, R.SEES) if x in found)


__all__ = ["LIST", "against", "answer", "bounds", "run_test"]
