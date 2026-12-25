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

Vacuity (condition 4; checkpoint 19 CP19-02): :func:`null_candidate_runs` runs the test through the controller's own
executor against NULL candidates the controller writes, which implement no behaviour at all:

* BLACK_BOX: servers on the port the test is launched on that answer every call 404, 500, 200 with an empty body,
  200 ``{}`` and 200 ``[]``, and write nothing. The test's own launch settings and disk expectation (CR-0020/CR-0022)
  apply exactly as at level 2, so a disk-only test (e.g. "no new file") PASSES against a server that does nothing
  and is VACUOUS: a disk expectation never stands in for the functional behaviour.
* IN_PROCESS: the modules the test imports that are not the standard library or pytest are replaced by null modules
  whose every name is a function that returns None, returns 0, or raises; the test runs in the trusted in-process
  runner with canaries, as at level 2.

``status``: OK (every null candidate made the test fail), VACUOUS (it PASSED against at least one: it passes regardless
of the candidate), UNAVAILABLE (a null run could not be executed), INAPPLICABLE (no null candidate can be defined, with
the reason: an IN_PROCESS test that imports no candidate module). :func:`vacuity_verdict` adds NOT_RUN for a test with
no recorded result and is the one rule for whether vacuity is verified: only OK passes; INAPPLICABLE passes only for the
reasons listed in ``VALID_INAPPLICABLE``. The candidate's recorded mutants (asmh/verify/mutation.py, level 3) exist only
once a candidate does: they apply at level 3 of every verification, not at review time.
"""
from __future__ import annotations

import ast
import re
import shutil
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import bytes_digest
from asmh.core.api import workdirs
from asmh.verify.testhost_tests import analyse_checks, is_testhost, null_library_runs

ANALYSIS_VERSION = "cr0024-test-analysis/4"   # /2 run 44 forms; /3 bound helper args; /4 CP19-02 vacuity
NEGATIVE_POLARITIES = frozenset({"REFUSAL", "ERROR", "LIMIT", "NEGATIVE", "REJECT", "DENY"})
NULL_CANDIDATES = {"refuses_every_call": (404, b'{"error": "not found"}'),
                   "fails_every_call": (500, b'{"error": "internal"}'),
                   "empty_answer": (200, b""),
                   "empty_object": (200, b"{}"),
                   "empty_list": (200, b"[]")}
NULL_MODULES = {"returns_none": "None", "returns_zero": "0", "raises": None}
NULL_MODULE = '''"""ASMH controller null candidate module (CR-0024 vacuity): every name is a function that does nothing."""
class _Null:
    def __call__(self, *a, **k):
        %(act)s
    def __getattr__(self, name):
        return _Null()
def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    return _Null()
'''
# S2.4.4: what a product that speaks no protocol does with a TCP connection (added for a test that opens one itself)
NULL_PROTOCOLS = {"closes_every_connection": None, "answers_an_empty_line": b"\n"}
NULL_TCP_SERVER = '''import socketserver, sys
ANSWER = %(answer)r
class H(socketserver.BaseRequestHandler):
    def handle(self):
        if ANSWER is not None:
            self.request.recv(65536); self.request.sendall(ANSWER)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
'''
VACUITY_STATUSES = ("OK", "VACUOUS", "UNAVAILABLE", "INAPPLICABLE", "NOT_RUN")
VALID_INAPPLICABLE = ("imports no candidate module",)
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
    from asmh.verify.capabilities import protocol_served
    from asmh.verify.obligations import http_paths
    want = set(obligation.get("interfaces") or ())
    names = []
    for i in (compilation or {}).get("interfaces") or ():
        if not isinstance(i, Mapping) or not (i.get("id") in want or i.get("name") in want):
            continue
        sig = i.get("signature") if isinstance(i.get("signature"), Mapping) else {}
        own = list(http_paths(i))
        if protocol_served(i, compilation or {}):               # S2.4.4: the wire messages the test must name
            own += [str(sig.get("message"))] if i.get("kind") == "PROTOCOL_MESSAGE" else \
                [str(t["on"]) for t in sig["transitions"]]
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


def numbers_in(text: str) -> list[float]:
    """The numbers written in a criterion value ("10,000" is 10000)."""
    out = []
    for n in _NUM.findall(text):
        try:
            out.append(float(n.replace(",", "").replace("_", "")))
        except ValueError:                       # a version ("1.2.3") or a date is no number
            return []
    return out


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
            criteria_texts: Mapping, values: Iterable[str] | None = None, polarity: str | None = None,
            phase: int = 1, timing: Any = None) -> dict:
    """The deterministic CR-0024 checks of one protected test (results only). ``ok`` is True only when every applicable
    check passed; a check that cannot be applied says why and is never counted as passed. ``criteria_texts`` (required,
    cold review 4 N4-04): the approved criteria's given/when/then, routed with as at every other gate."""
    checks: dict[str, dict] = {}
    if is_testhost(record):                     # S2.7.4: the body is data, judged by its own reader
        checks = analyse_checks(body, obligation, compilation, values=values,
                                negative=polarity is not None and str(polarity).upper() in NEGATIVE_POLARITIES)
        return _with_route(checks, record, obligation, compilation, criteria_texts, phase, timing)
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
    return _with_route(checks, record, obligation, compilation, criteria_texts, phase, timing)


def _with_route(checks: dict[str, dict], record: Mapping, obligation: Mapping, compilation: Mapping | None,
                criteria_texts: Mapping, phase: int, timing: Any = None) -> dict:
    from asmh.verify.capabilities import route_problem_for_test
    why = route_problem_for_test(record, obligation, compilation or {}, criteria_texts=criteria_texts, phase=phase, timing=timing)
    checks["route"] = {"ok": why is None, "detail": why or ""}
    applicable = [c["ok"] for c in checks.values() if c["ok"] is not None]
    return {"version": ANALYSIS_VERSION, "ok": bool(applicable) and all(applicable), "checks": checks}


def candidate_modules(body: bytes) -> list[str]:
    """The modules an IN_PROCESS test imports that the candidate must provide: neither the standard library nor pytest
    (top-level names, dotted submodules kept)."""
    import sys
    try:
        tree = ast.parse(body.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return []
    mods: set[str] = set()
    for x in ast.walk(tree):
        if isinstance(x, ast.Import):
            mods |= {a.name for a in x.names}
        elif isinstance(x, ast.ImportFrom) and x.module and not x.level:
            mods.add(x.module)
            mods |= {f"{x.module}.{a.name}" for a in x.names if a.name != "*"}  # may be submodules: stubs cover both
    skip = set(sys.stdlib_module_names) | {"pytest", "_pytest", "hypothesis", "__future__"}
    return sorted(m for m in mods if m.split(".")[0] not in skip)


def _write_null_modules(ws: Path, mods: Iterable[str], act: str | None) -> None:
    src = NULL_MODULE % {"act": "raise RuntimeError('null candidate')" if act is None else f"return {act}"}
    for m in mods:
        parts = m.split(".")
        d = ws
        for k, part in enumerate(parts):
            if not part.isidentifier():
                break
            d = d / part
            d.mkdir(exist_ok=True)
            (d / "__init__.py").write_text(src)


def _judge_disk(record: Mapping, res: Any, body: bytes, o: str) -> str:
    """The test's disk expectation over a null run, as level 2 judges it: a violation FAILs, an unobserved listing
    makes a PASS UNVERIFIABLE (never PASS)."""
    from asmh.verify import disk as DISK
    disk = record.get("disk")
    if disk is None:
        return o
    lst = getattr(res, "disk_listing", None) or {}
    if lst.get("error") or not lst:
        dv = "UNVERIFIABLE"
    else:
        dv, _why, _obs = DISK.judge(disk, lst.get("start"), lst.get("end"), source=lst.get("source"),
                                    test_digest=bytes_digest(body))
    if dv == "FAIL":
        return "FAIL"
    if dv == "UNVERIFIABLE" and o == "PASS":
        return "UNVERIFIABLE"
    return o


def _opens_connection(body: bytes) -> bool:
    """Whether the test opens a TCP connection itself (a name ``socket``, ``create_connection`` or ``open_connection``)."""
    try:
        tree = ast.parse(body.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return False
    names = {getattr(x, "id", None) or getattr(x, "attr", None) for x in ast.walk(tree)
             if isinstance(x, (ast.Name, ast.Attribute))}
    return bool(names & {"socket", "create_connection", "open_connection"})


def null_candidate_runs(executor: Any, record: Mapping, body: bytes, *, port: int = 8080, timeout_s: int = 60,
                        launch_env: Mapping[str, str] | None = None, workdir: Path | None = None,
                        pythonpath: Iterable[str] = (".",)) -> dict:
    """Run the test against the controller's NULL candidates (module doc) through ``executor``:
    ``{"version", "status": OK | VACUOUS | UNAVAILABLE | INAPPLICABLE, "passed_on": [...], "runs": {name: outcome},
    "detail"}``. UNAVAILABLE and INAPPLICABLE are never an OK."""
    from asmh.verify.service import (ExecutorUnavailable, _canary_outcome, _suite_outcome, canary_source,
                                     declared_tests, expected_test_ids)
    import secrets
    if is_testhost(record):
        return null_library_runs(body)
    black = record.get("mode") == "BLACK_BOX"
    mods = [] if black else candidate_modules(body)
    if not black and not mods:
        return {"version": ANALYSIS_VERSION, "status": "INAPPLICABLE", "passed_on": [], "runs": {},
                "detail": "the IN_PROCESS test imports no candidate module"}
    base = Path(workdirs.make("null", dir=workdir))
    runs: dict[str, str] = {}
    passed: list[str] = []
    try:
        prot = base / "prot"
        prot.mkdir()
        (prot / "test_null.py").write_bytes(body)
        nonce = secrets.token_hex(8)
        if not black:
            (prot / f"test_zcanary_{nonce}.py").write_bytes(canary_source(nonce))
        for p in (prot, *prot.iterdir()):
            p.chmod(0o555 if p.is_dir() else 0o444)
        src = body.decode("utf-8", "replace")
        expected = expected_test_ids("test_null", src) or frozenset()
        variants: dict[str, Any] = dict(NULL_CANDIDATES if black else NULL_MODULES)
        if black and _opens_connection(body):
            variants.update(NULL_PROTOCOLS)
        for name, spec in variants.items():
            ws = base / name
            ws.mkdir()
            try:
                if black:
                    if name in NULL_PROTOCOLS:
                        (ws / "null_server.py").write_text(NULL_TCP_SERVER % {"answer": spec})
                    else:
                        code, payload = spec
                        (ws / "null_server.py").write_text(NULL_SERVER % {"code": code, "body": payload})
                    for p in (ws, *ws.iterdir()):
                        p.chmod(0o755)
                    kw: dict[str, Any] = {"launch_env": dict(launch_env)} if launch_env else {}
                    if record.get("disk") is not None:
                        kw["disk"] = dict(record["disk"])
                    res = executor.blackbox(ws, ["python", "-I", "/ws/null_server.py", str(int(port))], int(port), prot,
                                            ["/protected/test_null.py"], int(timeout_s), **kw)
                    o, _c, _d = _suite_outcome(res, declared_tests(src), expected=expected)
                    o = _judge_disk(record, res, body, o)
                else:
                    _write_null_modules(ws, mods, spec)
                    for p in ws.rglob("*"):
                        p.chmod(0o755 if p.is_dir() else 0o644)
                    res = executor.pytest(ws, ["/protected/test_null.py", f"/protected/test_zcanary_{nonce}.py"],
                                          list(pythonpath), int(timeout_s), protected=prot)
                    o, _c, _d = _canary_outcome(res, declared_tests(src), nonce, expected)
            except (ExecutorUnavailable, OSError) as e:
                runs[name] = f"UNAVAILABLE: {type(e).__name__}"
                continue
            runs[name] = o
            if o == "PASS":
                passed.append(name)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    unavailable = [k for k, v in runs.items() if str(v).startswith("UNAVAILABLE")]
    status = "VACUOUS" if passed else "UNAVAILABLE" if unavailable or not runs else "OK"
    return {"version": ANALYSIS_VERSION, "status": status, "passed_on": passed, "runs": runs,
            "detail": f"the test PASSES against null candidates {passed}: it passes regardless of the candidate's "
                      "behaviour" if passed else f"null runs {unavailable} could not be executed" if unavailable else ""}


def vacuity_verdict(record: Mapping, vacuity: Mapping | None, body: bytes | None = None) -> tuple[bool, str]:
    """CP19-02: whether a protected test's vacuity is VERIFIED (the operator's and the qualification packet's one rule).
    ``vacuity`` is what the store recorded (``review_facts()["vacuity"]``) or None. NOT_RUN (nothing recorded, or a
    result for another body), UNAVAILABLE and VACUOUS are refusals whatever the test's disk expectation; INAPPLICABLE
    only for the reasons in ``VALID_INAPPLICABLE`` and only for an IN_PROCESS test; OK passes. A result of an older
    analysis version than this one is NOT_RUN (re-run it)."""
    if not vacuity:
        return False, "NOT_RUN: no vacuity result is recorded for this test"
    if body is not None and vacuity.get("body_digest") not in (None, bytes_digest(body)):
        return False, "NOT_RUN: the recorded vacuity result is for another test body"
    if vacuity.get("version") != ANALYSIS_VERSION:
        return False, f"NOT_RUN: vacuity result of {vacuity.get('version')!r}, current is {ANALYSIS_VERSION}"
    st = vacuity.get("status")
    if st == "OK":
        return True, ""
    if st == "INAPPLICABLE":
        ok = record.get("mode") != "BLACK_BOX" and any(r in str(vacuity.get("detail", "")) for r in VALID_INAPPLICABLE)
        return (True, "") if ok else (False, f"INAPPLICABLE is not a valid reason here: {vacuity.get('detail')}")
    if st == "VACUOUS":
        return False, f"VACUOUS: {vacuity.get('detail')}"
    if st == "UNAVAILABLE":
        return False, f"UNAVAILABLE: {vacuity.get('detail') or 'the null runs could not be executed'}"
    return False, f"NOT_RUN: unknown vacuity status {st!r}"


__all__ = ["ANALYSIS_VERSION", "NEGATIVE_POLARITIES", "NULL_CANDIDATES", "NULL_MODULES", "VACUITY_STATUSES",
           "VALID_INAPPLICABLE", "analyse", "candidate_modules", "null_candidate_runs", "operation_names",
           "vacuity_verdict"]
