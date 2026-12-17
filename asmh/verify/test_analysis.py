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
NO_NULL_CANDIDATE, never a pass. The candidate's recorded mutants (asmh/verify/mutation.py, level 3) exist only once a
candidate does, so they are not part of the review-time check.
"""
from __future__ import annotations

import ast
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping

ANALYSIS_VERSION = "cr0024-test-analysis/3"   # /2 run 44 path patterns, helpers, value/refusal forms; /3 bound helper args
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


def _helpers(tree: ast.Module) -> dict[str, ast.AST]:
    """Same-module helpers a test can assert through: module-level functions and methods of Test* classes (called as
    ``name(...)`` or ``self.name(...)``) that are not themselves tests."""
    out: dict[str, ast.AST] = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("test"):
            out[n.name] = n
        elif isinstance(n, ast.ClassDef):
            for b in n.body:
                if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and not b.name.startswith("test"):
                    out.setdefault(b.name, b)
    return out


def _constant(e: ast.AST) -> bool:
    """An expression with no name, attribute, subscript or call: it cannot depend on the candidate."""
    return not any(isinstance(x, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) for x in ast.walk(e))


def _call_name(f: ast.AST) -> str:
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _direct_assertions(fn: ast.AST) -> list[ast.AST]:
    """Checks written in ``fn`` itself: ``assert`` on a non-constant expression, ``pytest.raises``, ``self.assert*``,
    ``pytest.fail``/``self.fail`` and ``raise AssertionError`` (both only inside a condition, i.e. a check)."""
    out = []
    for x in ast.walk(fn):
        if isinstance(x, ast.Assert) and not _constant(x.test):
            out.append(x)
        elif isinstance(x, ast.Call):
            name = _call_name(x.func)
            if name == "raises" or (name.startswith("assert") and isinstance(x.func, ast.Attribute)):
                out.append(x)
        elif isinstance(x, ast.If) and not _constant(x.test):
            for y in ast.walk(x):
                if (isinstance(y, ast.Call) and _call_name(y.func) == "fail") or (
                        isinstance(y, ast.Raise) and y.exc is not None and "AssertionError" in ast.unparse(y.exc)):
                    out.append(x.test)              # the checked condition is the assertion
                    break
    return out


def _bind_value(e: ast.AST, outer: Mapping[str, Any]) -> Any:
    """The constant an argument expression carries (literals, tuples of them, HTTPStatus members, -n, bound names)."""
    if isinstance(e, ast.Constant):
        return e.value
    if isinstance(e, ast.Name) and e.id in outer:
        return outer[e.id]
    if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
        vs = [_bind_value(x, outer) for x in e.elts]
        return tuple(vs) if vs and all(v is not None for v in vs) else None
    if isinstance(e, ast.Attribute) and e.attr.isupper():
        from http import HTTPStatus
        try:
            return int(HTTPStatus[e.attr])
        except KeyError:
            return None
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub) and isinstance(e.operand, ast.Constant) \
            and isinstance(e.operand.value, (int, float)):
        return -e.operand.value
    return None


def _bind(h: ast.AST, call: ast.Call, outer: Mapping[str, Any]) -> dict[str, Any]:
    """Constant values a helper call gives the helper's parameters (positional, keyword, defaults), propagating the
    caller's own bound parameters: what a parametrised helper actually compares (run 44 follow-up)."""
    if not isinstance(h, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    a = h.args
    params = [x.arg for x in a.posonlyargs + a.args]
    if params and params[0] in ("self", "cls") and isinstance(call.func, ast.Attribute):
        params = params[1:]

    def val(e: ast.AST) -> Any:
        return _bind_value(e, outer)
    out: dict[str, Any] = {}
    defs = a.defaults
    for name, d in zip(params[len(params) - len(defs):] if defs else [], defs):
        if val(d) is not None:
            out[name] = val(d)
    for x in a.kwonlyargs:
        d = a.kw_defaults[a.kwonlyargs.index(x)]
        if d is not None and val(d) is not None:
            out[x.arg] = val(d)
    for name, e in zip(params, call.args):
        v = val(e)
        if v is not None:
            out[name] = v
        else:
            out.pop(name, None)
    for k in call.keywords:
        if k.arg is not None:
            v = val(k.value)
            if v is not None:
                out[k.arg] = v
            else:
                out.pop(k.arg, None)
    return out


def _checks(fn: ast.AST, helpers: Mapping[str, ast.AST] | None = None, bound: Mapping[str, Any] | None = None,
            _seen: frozenset = frozenset()) -> list[tuple[ast.AST, dict]]:
    """Every check a test makes with the constants bound to the names it uses: its own checks, and those of the
    same-module helpers it calls (functions, self./cls. methods), followed transitively, each with the constant
    arguments of that call bound to the helper's parameters."""
    b = dict(bound or {})
    for x in ast.walk(fn):                         # local ``name = <constant>`` (e.g. code = 400) the checks may use
        if isinstance(x, ast.Assign) and isinstance(x.value, (ast.Constant, ast.Tuple)):
            v = _bind_value(x.value, b)
            for t in x.targets:
                if isinstance(t, ast.Name) and v is not None:
                    b.setdefault(t.id, v)
    out = [(c, b) for c in _direct_assertions(fn)]
    for x in ast.walk(fn):
        if isinstance(x, ast.Call) and helpers:
            f = x.func
            name = f.id if isinstance(f, ast.Name) else f.attr if (
                isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls")) else ""
            h = helpers.get(name)
            if h is not None and name not in _seen:
                out += _checks(h, helpers, _bind(h, x, b), _seen | {name})
    return out


def _real_assertions(fn: ast.AST, helpers: Mapping[str, ast.AST] | None = None) -> list[ast.AST]:
    """The checks a test makes, its own and those of the same-module helpers it calls (run 44: tests that assert
    through ``def _check(a, b, want): assert ...``), followed transitively; a helper with only constant asserts
    contributes none."""
    return [c for c, _b in _checks(fn, helpers)]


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


_PATHISH = re.compile(r"(?:https?://[^/\s]+)?(/[^\s?#\"'{}]*)")


def _body_paths(tree: ast.AST) -> set[str]:
    """Concrete request paths the body writes in string literals (f-string parts included), query dropped; a literal
    that is a relative path of two or more segments ("files/x", for urljoin) counts as that path under the root; a bare
    word does not (it may be a JSON key)."""
    out: set[str] = set()
    for x in ast.walk(tree):
        if isinstance(x, ast.Constant) and isinstance(x.value, str):
            v = x.value.strip()
            for m in _PATHISH.finditer(v):
                out.add(m.group(1).rstrip("/") or "/")
            if v and re.fullmatch(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+/?(?:\?.*)?", v) and not v[0].isdigit():
                out.add("/" + v.split("?", 1)[0].rstrip("/"))
    return out


def _path_covered(prefix: str, paths: set[str]) -> bool:
    """``prefix`` is a design path with its pattern segments cut (obligations.http_paths): it is named by any concrete
    path equal to it or under it; "/" (a catch-all such as "/*") by any path at all."""
    if prefix == "/":
        return bool(paths)
    return any(p == prefix or p.startswith(prefix + "/") for p in paths)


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


_ERROR_WORDS = ("error", "invalid", "refus", "reject", "denied", "forbidden", "not found", "unauthori", "bad request",
                "too large", "limit", "exceed")


def _int_consts(tree: ast.Module) -> dict[str, int]:
    """Module-level ``NAME = <int>`` constants (a test may name its expected status ``BAD = 400``)."""
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, int):
            out.update({t.id: n.value.value for t in n.targets if isinstance(t, ast.Name)})
    return out


def _error_check(a: ast.AST, consts: Mapping[str, Any]) -> bool:
    """``consts``: module int constants and the constants bound to helper parameters (by name)."""
    if isinstance(a, ast.Call) and _call_name(a.func) == "raises":
        return True
    for x in ast.walk(a):
        if isinstance(x, ast.Constant) and isinstance(x.value, int) and not isinstance(x.value, bool) \
                and 400 <= x.value <= 599:
            return True                                      # an HTTP error status compared or listed
        v = consts.get(x.id) if isinstance(x, ast.Name) else None
        if any(isinstance(n, int) and not isinstance(n, bool) and 400 <= n <= 599
               for n in (v if isinstance(v, tuple) else (v,))):
            return True                                      # through a module constant or a bound parameter
        if isinstance(x, ast.Attribute) and x.attr.isupper():
            try:
                from http import HTTPStatus
                if HTTPStatus[x.attr] >= 400:
                    return True                              # HTTPStatus.BAD_REQUEST and the like
            except KeyError:
                pass
        if isinstance(x, ast.Compare):
            sides = [x.left, *x.comparators]
            if any(isinstance(o, (ast.In, ast.Eq)) for o in x.ops) and any(
                    any(w in t.lower() for w in _ERROR_WORDS) for t in
                    [n.value if isinstance(n, ast.Constant) else consts.get(n.id) if isinstance(n, ast.Name) else None
                     for n in sides] if isinstance(t, str)):
                return True                                  # an error message or code word asserted present
            if any(isinstance(n, (ast.Name, ast.Attribute)) and (getattr(n, "attr", None) or getattr(n, "id", ""))
                   in ("returncode", "exit_code", "exitcode") for n in sides) and \
                    any(isinstance(o, (ast.NotEq, ast.Gt, ast.GtE)) for o in x.ops):
                return True                                  # a CLI refusal: non-zero exit status
    return False


def _negative(tree: ast.Module) -> bool:
    """Whether some test asserts an error or refusal: ``pytest.raises``/``fail``, an error status (4xx/5xx literal, a
    module constant or an HTTPStatus member), a non-zero exit status, an error word asserted present (``in``/``==``),
    or a handled ``HTTPError``/``CalledProcessError``; through same-module helpers too. A positive check such as
    ``assert "error" not in body`` or ``status >= 200`` is not one."""
    helpers, consts = _helpers(tree), _int_consts(tree)
    for fn in _test_functions(tree):
        if any(_error_check(a, {**consts, **b}) for a, b in _checks(fn, helpers)):
            return True
        for x in ast.walk(fn):
            if isinstance(x, ast.ExceptHandler) and x.type is not None and \
                    any(w in ast.unparse(x.type) for w in ("HTTPError", "CalledProcessError")):
                return True
    return False


_NUM = re.compile(r"-?\d+(?:[.,_]\d+)*")


def _value_present(v: str, raw: str, tree: ast.Module) -> bool:
    """An explicit criterion value is in the test if its text is (case-insensitive, without surrounding quotes), or
    every number in it is a numeric literal of the test (``10_000`` and ``10000.0`` carry "10,000" and "10000")."""
    t = v.strip().strip("'\"")
    if not t:
        return True
    if t.lower() in raw.lower():
        return True
    nums = [n for n in _NUM.findall(t)]
    if not nums:
        return False
    have = {float(x.value) for x in ast.walk(tree) if isinstance(x, ast.Constant)
            and isinstance(x.value, (int, float)) and not isinstance(x.value, bool)}
    have |= {float(m.replace("_", "")) for x in ast.walk(tree) if isinstance(x, ast.Constant)
             and isinstance(x.value, str) for m in re.findall(r"-?\d+(?:\.\d+)?", x.value)}
    try:
        return all(float(n.replace(",", "").replace("_", "")) in have for n in nums)
    except ValueError:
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
    helpers = _helpers(tree)
    missing = [f.name for f in fns if not _real_assertions(f, helpers)]
    checks["assertion"] = {"ok": bool(fns) and not missing,
                           "detail": "no test function" if not fns else
                           f"test functions without an assertion on observed output: {missing}" if missing else ""}
    text = _literals(tree)
    ops = operation_names(obligation, compilation)
    paths = _body_paths(tree)
    uses_target = any(n in text for n in ("ASMH_TARGET", "ASMH_TARGET_PORT"))
    named = [o for o in ops if (_path_covered(o, paths) or (o == "/" and uses_target)) if o.startswith("/")] + \
        [o for o in ops if not o.startswith("/") and o in text]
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
        miss = [str(v) for v in values if not _value_present(str(v), hay, tree)]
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
    ``{"status": "OK" | "VACUOUS" | "NO_NULL_CANDIDATE" | "UNAVAILABLE", "passed_on": [...], "runs": {name: outcome}}``.
    UNAVAILABLE (the executor could not run one) and NO_NULL_CANDIDATE are never a pass of the vacuity check."""
    from asmh.verify.service import ExecutorUnavailable, declared_tests, _suite_outcome, expected_test_ids
    if record.get("mode") != "BLACK_BOX":
        return {"version": ANALYSIS_VERSION, "status": "NO_NULL_CANDIDATE", "passed_on": [], "runs": {},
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
