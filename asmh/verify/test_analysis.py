"""CR-0024 (APPROVED 2026-12-17 02:37 UTC): deterministic analysis of a protected test for the automated (development-run)
TEST_REVIEW. No model call. Results only: no test body leaves the controller through these facts.

Checks (owner conditions 3, 4, 5; A's reading in governance/change-requests/CR-0024.md):

* ``assertion`` - every test function has at least one assertion on something it did not write itself (``assert`` on an
  expression that is not a constant, ``pytest.raises``, or a ``self.assert*`` call); ``assert True`` or a comparison of
  two constants is not one. A test function with none is a missing assertion.
* ``operation`` - the body names an operation of the obligation's interfaces: an HTTP path (its fixed prefix before the
  first ``{``), a CLI command word, or a function name, as a string literal or identifier.
* ``values`` - every explicit value of the criterion (C's CR-0021 facet extractor supplies them; numbers, quoted strings,
  status codes, setting names) appears in the body, its launch settings or its disk expectation. Not checked (``ok``
  None) when no values are supplied; A decides what that means.
* ``negative_case`` - for a criterion whose polarity is a refusal, error or limit, the body asserts an error: a 4xx/5xx
  status number compared in an assertion, ``pytest.raises``, or an ``HTTPError`` handled. Not applicable otherwise.
* ``route`` - the capability register accepts this test for the obligation (capabilities.route_problem_for_test).

Vacuity (condition 4, mutation where applicable): :func:`null_candidate_runs` runs a BLACK_BOX test through the
controller's own executor against NULL candidates written by the controller (one that refuses every call with 404, one
that fails every call with 500, one that answers every call 200 with an empty body), each on the port the test would be
launched on. A test that PASSES against any of them passes regardless of the candidate's behaviour: ``vacuous``. A
null candidate cannot be built for an IN_PROCESS test (it imports the candidate's own modules): ``status``
NOT_APPLICABLE, never a pass. The candidate's recorded mutants (asmh/verify/mutation.py, level 3) exist only once a
candidate does, so they are not part of the review-time check.
"""
from __future__ import annotations

import ast
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping

ANALYSIS_VERSION = "cr0024-test-analysis/1"
NEGATIVE_POLARITIES = frozenset({"REFUSAL", "ERROR", "LIMIT", "NEGATIVE", "REJECT", "DENY"})
NULL_CANDIDATES = {"refuses_every_call": (404, b'{"error": "not found"}'),
                   "fails_every_call": (500, b'{"error": "internal"}'),
                   "empty_answer": (200, b"")}
NULL_SERVER = '''import http.server, sys
CODE, BODY = %(code)d, %(body)r
class H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self.send_response(CODE); self.send_header("Content-Length", str(len(BODY))); self.end_headers()
        self.wfile.write(BODY)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _any
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
'''


def _test_functions(tree: ast.Module) -> list[ast.FunctionDef]:
    out = []
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test"):
            out.append(n)
        elif isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
            out += [b for b in n.body if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and b.name.startswith("test")]
    return out


def _constant(e: ast.AST) -> bool:
    """An expression with no name, attribute, subscript or call: it cannot depend on the candidate."""
    return not any(isinstance(x, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) for x in ast.walk(e))


def _real_assertions(fn: ast.AST) -> list[ast.AST]:
    out = []
    for x in ast.walk(fn):
        if isinstance(x, ast.Assert) and not _constant(x.test):
            out.append(x)
        elif isinstance(x, ast.Call):
            f = x.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if name == "raises" or (name.startswith("assert") and isinstance(f, ast.Attribute)):
                out.append(x)
    return out


def _literals(tree: ast.AST) -> str:
    """Every string literal and identifier of the body, newline-joined (what the body can name)."""
    parts = []
    for x in ast.walk(tree):
        if isinstance(x, ast.Constant) and isinstance(x.value, (str, int, float)):
            parts.append(str(x.value))
        elif isinstance(x, ast.Name):
            parts.append(x.id)
        elif isinstance(x, ast.Attribute):
            parts.append(x.attr)
    return "\n".join(parts)


def operation_names(obligation: Mapping, compilation: Mapping | None) -> list[str]:
    """What naming the obligation's interface operations looks like in a test body: the HTTP paths the design names (the
    same reader as obligations.served_over_network, so a served interface is never "unnameable"), CLI command words,
    function names; an interface with none of these is named by its name's last word."""
    from asmh.verify.obligations import http_paths
    want = set(obligation.get("interfaces") or ())
    names = []
    for i in (compilation or {}).get("interfaces") or ():
        if not isinstance(i, Mapping) or not (i.get("id") in want or i.get("name") in want):
            continue
        sig = i.get("signature") if isinstance(i.get("signature"), Mapping) else {}
        own = list(http_paths(i))
        argv = sig.get("argv")
        argv = argv.split() if isinstance(argv, str) else argv
        if isinstance(argv, list) and argv:
            own += [str(a).rsplit("/", 1)[-1] for a in argv if isinstance(a, str) and a and not a.startswith("-")][:2]
        if isinstance(sig.get("function"), str) and sig["function"]:
            own.append(sig["function"])
        if not own and isinstance(i.get("name"), str) and i["name"].split():
            own.append(i["name"].split()[-1])
        names += own
    return [n for n in dict.fromkeys(names) if n]


def _negative(tree: ast.AST) -> bool:
    for fn in _test_functions(tree):
        for a in _real_assertions(fn):
            if isinstance(a, ast.Call):
                f = a.func
                if (f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")) == "raises":
                    return True
            for x in ast.walk(a):
                if isinstance(x, ast.Constant) and isinstance(x.value, int) and 400 <= x.value <= 599:
                    return True
        for x in ast.walk(fn):
            if isinstance(x, ast.ExceptHandler) and x.type is not None and "HTTPError" in ast.unparse(x.type):
                return True
    return False


def analyse(record: Mapping, body: bytes, obligation: Mapping, compilation: Mapping | None = None, *,
            values: Iterable[str] | None = None, polarity: str | None = None) -> dict:
    """The deterministic CR-0024 checks of one protected test (results only). ``ok`` is True only when every applicable
    check passed; a check that cannot be applied says why and is never counted as passed."""
    from asmh.verify.capabilities import route_problem_for_test
    checks: dict[str, dict] = {}
    try:
        tree = ast.parse(body.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError, ValueError) as e:
        return {"version": ANALYSIS_VERSION, "ok": False,
                "checks": {"parse": {"ok": False, "detail": f"the test body does not parse ({type(e).__name__})"}}}
    fns = _test_functions(tree)
    missing = [f.name for f in fns if not _real_assertions(f)]
    checks["assertion"] = {"ok": bool(fns) and not missing,
                           "detail": "no test function" if not fns else
                           f"test functions without an assertion on observed output: {missing}" if missing else ""}
    text = _literals(tree)
    ops = operation_names(obligation, compilation)
    named = [o for o in ops if o in text]
    checks["operation"] = {"ok": bool(named),
                           "detail": "" if named else f"the body names none of the obligation's operations {ops}"
                           if ops else "the obligation names no design interface operation (cannot be checked)"}
    if values is None:
        checks["values"] = {"ok": None, "detail": "no criterion values supplied"}
    else:
        extra = " ".join(str(v) for v in (dict((record.get("launch") or {}).get("settings") or {})).values())
        extra += " " + " ".join(str(g) for c in ("created", "changed", "removed")
                                for g in ((record.get("disk") or {}).get(c) or []))
        hay = body.decode("utf-8", "replace") + "\n" + extra
        miss = [str(v) for v in values if str(v) and str(v) not in hay]
        checks["values"] = {"ok": not miss, "detail": f"criterion values not in the test: {miss}" if miss else ""}
    if polarity is not None and str(polarity).upper() in NEGATIVE_POLARITIES:
        neg = _negative(tree)
        checks["negative_case"] = {"ok": neg, "detail": "" if neg else
                                   f"criterion polarity {polarity}: no assertion of an error or refusal"}
    else:
        checks["negative_case"] = {"ok": None, "detail": "not applicable"}
    why = route_problem_for_test(record, obligation, compilation or {})
    checks["route"] = {"ok": why is None, "detail": why or ""}
    applicable = [c["ok"] for c in checks.values() if c["ok"] is not None]
    return {"version": ANALYSIS_VERSION, "ok": bool(applicable) and all(applicable), "checks": checks}


def null_candidate_runs(executor: Any, record: Mapping, body: bytes, *, port: int, timeout_s: int = 60,
                        launch_env: Mapping[str, str] | None = None, workdir: Path | None = None) -> dict:
    """Run a BLACK_BOX test against the controller's NULL candidates (see the module doc) through ``executor``.
    ``{"status": "OK" | "VACUOUS" | "NOT_APPLICABLE" | "UNAVAILABLE", "passed_on": [...], "runs": {name: outcome}}``.
    UNAVAILABLE (the executor could not run one) and NOT_APPLICABLE are never a pass of the vacuity check."""
    from asmh.verify.service import ExecutorUnavailable, declared_tests, _suite_outcome, expected_test_ids
    if record.get("mode") != "BLACK_BOX":
        return {"version": ANALYSIS_VERSION, "status": "NOT_APPLICABLE", "passed_on": [], "runs": {},
                "detail": "an IN_PROCESS test imports the candidate's own modules; no null candidate is defined"}
    base = Path(tempfile.mkdtemp(prefix="asmh-null-", dir=workdir))
    runs, passed = {}, []
    try:
        prot = base / "prot"
        prot.mkdir()
        (prot / "test_null.py").write_bytes(body)
        for p in (prot, *prot.iterdir()):
            p.chmod(0o555 if p.is_dir() else 0o444)
        src = body.decode("utf-8", "replace")
        for name, (code, payload) in NULL_CANDIDATES.items():
            ws = base / name
            ws.mkdir()
            (ws / "null_server.py").write_text(NULL_SERVER % {"code": code, "body": payload})
            ws.chmod(0o755)
            try:
                res = executor.blackbox(ws, ["python", "-I", "/ws/null_server.py", str(int(port))], int(port), prot,
                                        ["/protected/test_null.py"], int(timeout_s),
                                        **({"launch_env": dict(launch_env)} if launch_env else {}))
            except (ExecutorUnavailable, OSError) as e:
                runs[name] = f"UNAVAILABLE: {type(e).__name__}"
                continue
            o, _cls, _d = _suite_outcome(res, declared_tests(src), expected=expected_test_ids("test_null", src)
                                         or frozenset())
            runs[name] = o
            if o == "PASS":
                passed.append(name)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    status = "VACUOUS" if passed else "UNAVAILABLE" if any(str(v).startswith("UNAVAILABLE") for v in runs.values()) \
        else "OK"
    return {"version": ANALYSIS_VERSION, "status": status, "passed_on": passed, "runs": runs,
            "detail": f"the test PASSES against null candidates {passed}: it passes regardless of the candidate's "
                      "behaviour" if passed else ""}


__all__ = ["ANALYSIS_VERSION", "NEGATIVE_POLARITIES", "NULL_CANDIDATES", "analyse", "null_candidate_runs",
           "operation_names"]
