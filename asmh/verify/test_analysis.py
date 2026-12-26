"""CR-0024 (APPROVED 2026-12-17 02:37 UTC): deterministic analysis of a protected test for the automated (development-run)
TEST_REVIEW. No model call. Results only: no test body leaves the controller through these facts.

Checks (owner conditions 3, 4, 5; A's reading in governance/change-requests/CR-0024.md):

* ``assertion`` - every test function has at least one assertion on something it did not write itself (``assert`` on an
  expression that is not a constant, ``pytest.raises``, or a ``self.assert*`` call); ``assert True`` or a comparison of
  two constants is not one. A test function with none is a missing assertion.
* ``operation`` - the body names an operation of the obligation's interfaces: an HTTP path (its fixed prefix before the
  first ``{``), a CLI command word, or a function name, as a string literal or identifier.
* ``values`` - every explicit value of the criterion (C's CR-0021 facet extractor supplies them; numbers, quoted strings,
  status codes, setting names) reaches an assertion on the candidate's answer, or is in the launch settings or the disk
  expectation. The way is followed in the parsed tree (:class:`_Flow`): through names, tables of cases, parametrised
  arguments, fixtures and same-module helpers. A comment, a docstring, a name, an unused literal or a literal compared
  with another literal is not one; a value that is only sent to the candidate counts for a path and an HTTP method (the
  request whose answer is asserted), never for an expected value. A path with a placeholder ("/notes/<id>") is matched by
  its fixed parts. Not checked (``ok`` None) when no values are supplied; A decides what that means.
* ``negative_case`` - for a criterion whose polarity is a refusal or error, the body asserts an error: the status the Then
  names (``==`` or ``in``), any 4xx/5xx when it names none, ``pytest.raises``, a non-zero exit status or an error word. A
  condition that only excludes something (``!= 500``) is not one. Not applicable otherwise: a bound ("at most 20") is a value.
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

ANALYSIS_VERSION = "cr0024-test-analysis/6"   # /2 run 44 forms; /3 bound helper args; /4 CP19-02 vacuity; /5 E2E-01; /6 SW1-01
NEGATIVE_POLARITIES = frozenset({"REFUSAL", "ERROR", "NEGATIVE", "REJECT", "DENY"})     # no LIMIT: SW1-01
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
            if any(_fails(y) for st in x.body for y in ast.walk(st)):       # it must not hold: ``assert not (...)``
                out.append(ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=x.test), x.test))
            elif any(_fails(y) for st in x.orelse for y in ast.walk(st)):
                out.append(x.test)
    return out


def _fails(y: ast.AST) -> bool:
    return (isinstance(y, ast.Call) and _call_name(y.func) == "fail") or (
        isinstance(y, ast.Raise) and y.exc is not None and "AssertionError" in ast.unparse(y.exc)) or (
        isinstance(y, ast.Assert) and isinstance(y.test, ast.Constant) and not y.test.value)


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
            if h is not None and name not in _seen and len(_seen) < 8:       # deeper calls are not followed (fail closed)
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


class _Cases(tuple):
    """The values a name takes one after another (a parametrised argument, a loop over a table): each is a case of its own."""


def _alternatives(e: ast.AST, consts: Mapping[str, Any]) -> tuple[list, bool] | None:
    """(the constants ``e`` can be, whether each is a case of its own), or None when only the run knows it."""
    v = consts.get(e.id) if isinstance(e, ast.Name) else _bind_value(e, consts)
    if v is None:
        return None
    return (list(v), isinstance(v, _Cases)) if isinstance(v, tuple) else ([v], False)


def _error_status(v: Any, named: frozenset[str]) -> bool:
    if isinstance(v, str) and re.fullmatch(r"\d{3}", v):
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or not 400 <= v <= 599:
        return False
    return not named or str(v) in named or f"{v // 100}xx" in named


def _error_check(a: ast.AST, consts: Mapping[str, Any], named: frozenset[str] = frozenset(), holds: bool = True) -> bool:
    """Whether the check ``a`` can only pass on an error or refusal (SW1-01). ``consts``: module int constants and the
    constants bound to helper parameters (by name); ``named``: the statuses the criterion's Then names: then one of them must
    be compared (``==``, ``in``), and nothing else stands for it; ``holds`` False: the condition must be false."""
    go = lambda x, h=holds: _error_check(x, consts, named, h)                                      # noqa: E731
    if isinstance(a, ast.Assert):
        return go(a.test)
    if isinstance(a, ast.UnaryOp) and isinstance(a.op, ast.Not):
        return go(a.operand, not holds)
    if isinstance(a, ast.BoolOp):                    # every part must hold: one is enough; one of the parts: each must be one
        return (any if isinstance(a.op, ast.And) is holds else all)([go(v) for v in a.values])
    if isinstance(a, ast.Call):
        name = _call_name(a.func)
        if name.startswith(("raises", "assertRaises")):
            return not named and holds
        op = {"assertEqual": ast.Eq, "assertEquals": ast.Eq, "assertIn": ast.In, "assertGreaterEqual": ast.GtE,
              "assertGreater": ast.Gt, "assertNotEqual": ast.NotEq, "assertNotIn": ast.NotIn}.get(name)
        if op is not None and len(a.args) >= 2:
            return go(ast.Compare(left=a.args[0], ops=[op()], comparators=[a.args[1]]))
        if name in ("assertTrue", "assertFalse") and a.args:
            return go(a.args[0], holds is (name == "assertTrue"))
        return False
    if not isinstance(a, ast.Compare):
        return False
    sides = [a.left, *a.comparators]
    return any(_error_compare(l, o, r, consts, named, holds) for l, o, r in zip(sides, a.ops, sides[1:])) if holds else \
        len(a.ops) == 1 and _error_compare(sides[0], a.ops[0], sides[1], consts, named, holds)


_FLIP = {ast.NotEq: ast.Eq, ast.NotIn: ast.In, ast.IsNot: ast.Is, ast.Lt: ast.GtE, ast.LtE: ast.Gt, ast.Gt: ast.LtE,
         ast.GtE: ast.Lt, ast.Eq: ast.NotEq, ast.In: ast.NotIn, ast.Is: ast.IsNot}
_SWAP = {ast.Lt: ast.Gt, ast.LtE: ast.GtE, ast.Gt: ast.Lt, ast.GtE: ast.LtE}


def _error_compare(left: ast.AST, op: ast.AST, right: ast.AST, consts: Mapping[str, Any], named: frozenset[str],
                   holds: bool) -> bool:
    kind = type(op) if holds else _FLIP.get(type(op))
    vals = _alternatives(right, consts)
    observed = left
    if vals is None or (kind is not ast.In and _alternatives(left, consts) is not None):
        vals, observed, kind = _alternatives(left, consts), right, kind if kind is ast.In else _SWAP.get(kind, kind)
    if vals is None:
        return False
    items, cases = vals
    exits = (getattr(observed, "attr", None) or getattr(observed, "id", "")) in ("returncode", "exit_code", "exitcode")
    whole = any if cases else all
    if kind in (ast.Eq, ast.Is, ast.In):
        if items and whole(_error_status(v, named) for v in items):
            return True                              # an HTTP error status compared or listed
        if named:
            return False
        if exits and items and whole(isinstance(v, int) and v != 0 for v in items):
            return True
        hundreds = ast.unparse(observed).replace(" ", "").endswith("//100")
        if hundreds and items and whole(v in (4, 5) for v in items):
            return True                              # status // 100 == 4
        return any(isinstance(v, str) and any(w in v.lower() for w in _ERROR_WORDS) for v in items)     # an error word present
    if named:
        return False
    if kind in (ast.Gt, ast.GtE):
        return all(isinstance(v, int) and not isinstance(v, bool) and (399 <= v <= 599 and (kind is ast.Gt or v >= 400)
                                                                      or exits and v in ((0,) if kind is ast.Gt else (1,))) for v in items)
    return kind is ast.NotEq and exits and items == [0]              # a CLI refusal: non-zero exit status


def _cases_of(fn: ast.AST, consts: Mapping[str, Any]) -> dict[str, _Cases]:
    """The constants each parametrised argument and loop variable of a test takes."""
    out: dict[str, _Cases] = {}

    def take(names: list[str], table: ast.AST) -> None:
        rows = table.elts if isinstance(table, (ast.List, ast.Tuple, ast.Set)) else []
        rows = [r.args[0] if isinstance(r, ast.Call) and _call_name(r.func) == "param" and len(names) == 1 and r.args else
                ast.Tuple(elts=r.args) if isinstance(r, ast.Call) and _call_name(r.func) == "param" else r for r in rows]
        for k, n in enumerate(names):
            cells = rows if len(names) == 1 else [r.elts[k] for r in rows if isinstance(r, (ast.Tuple, ast.List)) and k < len(r.elts)]
            vs = [v for v in (_bind_value(c, consts) for c in cells) if v is not None and not isinstance(v, tuple)]
            if vs:
                out[n] = _Cases(vs)
    for d in getattr(fn, "decorator_list", ()):
        if isinstance(d, ast.Call) and _call_name(d.func) == "parametrize" and len(d.args) >= 2:
            n = d.args[0]
            take([x.strip() for x in n.value.split(",")] if isinstance(n, ast.Constant) and isinstance(n.value, str) else
                 [str(x.value) for x in getattr(n, "elts", ()) if isinstance(x, ast.Constant)], d.args[1])
    for x in ast.walk(fn):
        if isinstance(x, (ast.For, ast.AsyncFor)):
            t = x.target
            take([t.id] if isinstance(t, ast.Name) else [getattr(e, "id", "") for e in getattr(t, "elts", ())], x.iter)
    return out


def _negative(tree: ast.Module, named: Iterable[str] = ()) -> bool:
    """Whether some test asserts an error or refusal (_error_check), through same-module helpers too, or lets the call only end
    in a handled ``HTTPError``/``CalledProcessError`` (its success is a failure of the test). ``named``: see _error_check."""
    helpers, consts, named = _helpers(tree), _int_consts(tree), frozenset(named)
    for fn in _test_functions(tree):
        own = {**consts, **_cases_of(fn, consts)}
        if any(_error_check(a, {**own, **b}, named) for a, b in _checks(fn, helpers, own)):
            return True
        for x in ast.walk(fn) if not named else ():
            if isinstance(x, ast.Try) and any(h.type is not None and any(w in ast.unparse(h.type) for w in ("HTTPError", "CalledProcessError"))
                                              for h in x.handlers) and any(_fails(y) for st in [*x.body, *x.orelse] for y in ast.walk(st)):
                return True
    return False


# ---------------------------------------------------------------- the values that reach an assertion (E2E-01, E2E-02)
_PURE_MODULES = frozenset({"json", "math", "decimal", "datetime", "re", "string", "itertools", "functools", "operator", "collections",
                           "statistics", "fractions", "copy", "ast", "csv", "base64", "binascii", "hashlib", "hmac", "uuid", "textwrap",
                           "html", "urllib.parse", "pytest", "unittest", "typing", "random", "http", "struct", "calendar",
                           "zoneinfo", "types", "dataclasses", "enum", "contextlib"})
_FILE_MODULES = frozenset({"os", "pathlib", "tarfile", "zipfile", "shutil", "glob", "io"})      # what they name is what is observed
_READS = frozenset({"get", "keys", "items", "values", "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "startswith",
                    "endswith", "lower", "upper", "casefold", "count", "index", "find", "replace", "decode", "encode", "format", "join",
                    "read", "json", "getheader", "get_all", "pop", "copy", "group", "groups", "partition", "rpartition", "isdigit",
                    "get_content_type", "info", "getcode", "removeprefix", "removesuffix", "title", "text"})
_ADDS = frozenset({"append", "add", "update", "extend", "insert", "setdefault"})
_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_UNKNOWN = "\x00"                                                   # the part of a string that is known only at run time


class _Scope:
    """The names of one function call (or of the module): name -> [(expression, index path, scope it is read in, mode)]."""

    def __init__(self, node: ast.AST | None, parent: "_Scope | None", depth: int = 0):
        self.parent, self.depth, self.defs, self.caught = parent, depth, {}, set()
        if node is not None:
            self._collect(node)

    def add(self, name: str, expr: ast.AST, idx: tuple = (), scope: "_Scope | None" = None, mode: str = "") -> None:
        self.defs.setdefault(name, []).append((expr, idx, scope or self, mode))

    def bind(self, target: ast.AST, expr: ast.AST, idx: tuple = (), scope: "_Scope | None" = None) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for n, t in enumerate(target.elts):
                star = isinstance(t, ast.Starred)
                self.bind(t.value if star else t, expr, idx if star else (*idx, n), scope)
        elif isinstance(target, ast.Name):
            self.add(target.id, expr, idx, scope)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in ("self", "cls"):
            self.add(f".{target.attr}", expr, idx, scope)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):          # expected["f"] = 212.0
            base = target.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name):
                self.add(base.id, expr, idx, scope)
                if isinstance(target, ast.Subscript):
                    self.add(base.id, target.slice, (), scope)

    def _collect(self, node: ast.AST) -> None:
        for x in _own_nodes(node):
            if isinstance(x, ast.Assign):
                for t in x.targets:
                    self.bind(t, x.value)
            elif isinstance(x, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and x.value is not None:
                self.bind(x.target, x.value)
            elif isinstance(x, (ast.For, ast.AsyncFor, ast.comprehension)):
                self.bind(x.target, x.iter, (None,))                      # None: any element of the iterable
            elif isinstance(x, ast.withitem) and x.optional_vars is not None:
                self.bind(x.optional_vars, x.context_expr)
            elif isinstance(x, (ast.With, ast.AsyncWith)):                # with raises(...) as e: <the call>
                for i in x.items:
                    if isinstance(i.optional_vars, ast.Name) and isinstance(i.context_expr, ast.Call) \
                            and _call_name(i.context_expr.func).startswith(("raises", "assertRaises")):
                        for e in _calls_in(x.body):
                            self.add(i.optional_vars.id, e)
            elif isinstance(x, ast.Try):
                for h in x.handlers:
                    if h.name:
                        self.caught.add(h.name)                           # what the call raised: an observation of it
                        for e in _calls_in(x.body):
                            self.add(h.name, e)
            elif isinstance(x, ast.Expr) and isinstance(x.value, ast.Call) and isinstance(x.value.func, ast.Attribute):
                base = x.value.func.value
                if isinstance(base, ast.Name):                            # seen.append(v); conn.request("GET", "/notes")
                    for a in [*x.value.args, *(k.value for k in x.value.keywords)]:
                        self.add(base.id, a, mode="" if x.value.func.attr in _ADDS else "sent")

    def find(self, name: str) -> tuple["_Scope", list] | None:
        s: _Scope | None = self
        while s is not None:
            if name in s.defs or name in s.caught:
                return s, s.defs.get(name, [])
            s = s.parent
        return None


def _own_nodes(node: ast.AST) -> Iterable[ast.AST]:
    """The nodes of a function (or module) body without those of the functions and classes defined in it."""
    todo = list(ast.iter_child_nodes(node))
    while todo:
        x = todo.pop()
        yield x
        if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            todo += list(ast.iter_child_nodes(x))


def _calls_in(body: Iterable[ast.AST]) -> list[ast.Call]:
    return [x for st in body for x in ast.walk(st) if isinstance(x, ast.Call)]


class _Flow:
    """Follows every assertion of a test file back to what it is made of. ``observed``: the literals the asserted
    expressions compare with the candidate's answer; ``sent``: those that only went into the calls whose answer they
    assert. An asserted part that depends on no answer at all (``212.0 == x`` with ``x = 212.0``) gives nothing."""
    BUDGET = 60000                                                         # steps; when they are spent, values are not found

    def __init__(self, tree: ast.Module, negated_ok: bool):
        self.tree, self.negated_ok, self.steps = tree, negated_ok, 0
        self.helpers, self.module = _helpers(tree), _Scope(tree, None)
        self.imports: dict[str, str] = {}
        self.scopes: list[_Scope] = []
        for x in ast.walk(tree):
            if isinstance(x, ast.Import):
                self.imports.update({a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0] for a in x.names})
            elif isinstance(x, ast.ImportFrom):
                self.imports.update({a.asname or a.name: f"{x.module or ''}.{a.name}" for a in x.names})
        self.observed: set[Any] = set()
        self.sent: set[Any] = set()
        for cls in [None, *(n for n in tree.body if isinstance(n, ast.ClassDef))]:
            base = self.module if cls is None else _Scope(None, self.module)
            if cls is not None:
                own = _Scope(cls, None)
                base.defs.update({f".{k}": [(e, i, self.module, m) for e, i, _s, m in v] for k, v in own.defs.items()})
                for f in cls.body:
                    if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and not f.name.startswith("test"):
                        for k, v in _Scope(f, base).defs.items():          # self.base = ... in setUp
                            if k.startswith("."):
                                base.defs.setdefault(k, []).extend(v)
            for f in (tree if cls is None else cls).body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name.startswith("test"):
                    sc = _Scope(f, base)
                    self._parameters(f, sc, cls)
                    self._assertions(f, sc, frozenset())

    # ---- names a test gets from outside its body
    def _parameters(self, f: ast.AST, sc: _Scope, cls: ast.AST | None) -> None:
        for d in [*f.decorator_list, *(cls.decorator_list if cls is not None else ())]:
            if isinstance(d, ast.Call) and _call_name(d.func) == "parametrize" and len(d.args) >= 2:
                n = d.args[0]
                names = [x.strip() for x in n.value.split(",")] if isinstance(n, ast.Constant) and isinstance(n.value, str) else \
                    [x.value for x in getattr(n, "elts", ()) if isinstance(x, ast.Constant)]
                for k, name in enumerate(names):
                    sc.add(str(name), d.args[1], (None,) if len(names) == 1 else (None, k), self.module)
        for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs:
            h = self.helpers.get(a.arg)
            if h is not None and a.arg not in sc.defs:                     # a fixture of the same module
                for e in self._returns(h):
                    self.scopes.append(_Scope(h, self.module, 1))
                    sc.add(a.arg, e, (), self.scopes[-1])

    @staticmethod
    def _returns(h: ast.AST) -> list[ast.AST]:
        return [x.value for x in _own_nodes(h) if isinstance(x, (ast.Return, ast.Yield)) and x.value is not None]

    def _call_scope(self, h: ast.AST, call: ast.Call, sc: _Scope) -> _Scope:
        """The scope of one call of a same-module helper: its body's names, its parameters bound to the call's arguments."""
        self.steps += 20
        inner = _Scope(h, self.module, sc.depth + 1)
        self.scopes.append(inner)                                           # kept: ``seen`` names scopes by id
        s: _Scope | None = sc                                               # self.x is the same object's in the helper
        while s is not None:
            for k, v in s.defs.items():
                if k.startswith("."):
                    inner.defs.setdefault(k, v)
            s = s.parent
        a = h.args
        params = [x.arg for x in a.posonlyargs + a.args]
        if params and params[0] in ("self", "cls") and isinstance(call.func, ast.Attribute):
            params = params[1:]
        given = {**dict(zip(params, call.args)), **{k.arg: k.value for k in call.keywords if k.arg}}
        defaults = {**dict(zip(params[len(params) - len(a.defaults):] if a.defaults else [], a.defaults)),
                    **{x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}}
        for name in {*params, *(x.arg for x in a.kwonlyargs)}:
            if name in given:
                inner.add(name, given[name], (), sc)
            elif name in defaults:
                inner.add(name, defaults[name], (), self.module)
        rest = [*call.args[len(params):], *(k.value for k in call.keywords if k.arg and k.arg not in params)]
        for extra in (a.vararg, a.kwarg):
            for e in rest if extra is not None else ():
                inner.add(extra.arg, e, (), sc)
        return inner

    def _helper(self, call: ast.Call) -> ast.AST | None:
        f = call.func
        own = isinstance(f, ast.Name) or isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls")
        return self.helpers.get(_call_name(f)) if own else None

    # ---- assertions
    def _assertions(self, fn: ast.AST, sc: _Scope, seen: frozenset) -> None:
        for x in _own_nodes(fn) if self.steps <= self.BUDGET else ():
            if isinstance(x, ast.Assert):
                self._check(x.test, sc, True)
            elif isinstance(x, ast.If) and any(
                    isinstance(y, ast.Call) and _call_name(y.func) == "fail" or isinstance(y, ast.Raise) and y.exc is not None
                    and "AssertionError" in ast.unparse(y.exc) for st in x.body for y in ast.walk(st)):
                self._check(x.test, sc, False)
            elif isinstance(x, (ast.With, ast.AsyncWith)):
                for i in x.items:
                    if isinstance(i.context_expr, ast.Call) and _call_name(i.context_expr.func).startswith(("raises", "assertRaises")):
                        self._commit([(i.context_expr, "")] + [(e, "sent") for e in _calls_in(x.body)], sc, True)
            elif isinstance(x, ast.Call):
                name, h = _call_name(x.func), self._helper(x)
                if h is not None and name not in seen and len(seen) < 8:
                    self._assertions(h, self._call_scope(h, x, sc), seen | {name})
                elif name.startswith("assert") and isinstance(x.func, ast.Attribute) and h is None:
                    one = name in ("assertTrue", "assertFalse", "assertIsNone", "assertIsNotNone")
                    args = x.args[:1] if one else x.args[:2]                # the rest is the message
                    if one:
                        self._check(args[0], sc, name == "assertTrue") if args else None
                    elif not name.startswith("assertNot") or self.negated_ok:
                        self._commit([(a, "") for a in args], sc)

    def _check(self, e: ast.AST, sc: _Scope, holds: bool) -> None:
        """One asserted condition, part by part: ``holds`` False when the test fails if it is true."""
        if isinstance(e, ast.BoolOp):
            for v in e.values:
                self._check(v, sc, holds)
        elif isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            self._check(e.operand, sc, not holds)
        else:
            differs = isinstance(e, ast.Compare) and all(isinstance(o, (ast.NotEq, ast.NotIn, ast.IsNot)) for o in e.ops)
            if differs is not holds or self.negated_ok or isinstance(e, ast.Compare) and not any(
                    isinstance(o, (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)) for o in e.ops):
                self._commit([(e, "")], sc)                                 # "is not 212.0" does not assert 212.0

    def _commit(self, parts: Iterable[tuple[ast.AST, str]], sc: _Scope, answered: bool = False) -> None:
        self.answered, self.got, self.seen = answered, {"": set(), "sent": set()}, set()
        for e, mode in parts:
            self._follow(e, sc, (), mode)
        if self.answered:
            self.observed |= self.got[""]
            self.sent |= self.got["sent"]

    # ---- the flow
    def _root(self, f: ast.AST) -> str:
        """The imported thing a call's function belongs to ("urllib.request.urlopen"), or ""."""
        names = []
        while isinstance(f, ast.Attribute):
            names.append(f.attr)
            f = f.value
        if isinstance(f, ast.Name) and f.id in self.imports:
            return ".".join([self.imports[f.id], *reversed(names)])
        return ""

    def _text(self, e: ast.AST, sc: _Scope, deep: int = 0) -> str | None:
        """A string expression as text with ``_UNKNOWN`` for what only the run knows: f"/notes/{note['id']}"."""
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, str) else e.value.decode("utf-8", "replace") if isinstance(e.value, bytes) else str(e.value)
        if isinstance(e, ast.JoinedStr):
            return "".join(self._text(v.value if isinstance(v, ast.FormattedValue) else v, sc, deep + 1) or _UNKNOWN for v in e.values)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            left, right = self._text(e.left, sc, deep + 1), self._text(e.right, sc, deep + 1)
            return None if left is None and right is None else (left or _UNKNOWN) + (right or _UNKNOWN)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod) and isinstance(e.left, ast.Constant) and isinstance(e.left.value, str):
            return re.sub(r"%[\w.]", _UNKNOWN, e.left.value)
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format" and \
                isinstance(e.func.value, ast.Constant):
            return re.sub(r"\{[^{}]*\}", _UNKNOWN, str(e.func.value.value))
        if isinstance(e, ast.Name) and deep < 8:
            hit = sc.find(e.id)
            if hit is not None and len(hit[1]) == 1 and not hit[1][0][1]:
                return self._text(hit[1][0][0], hit[1][0][2], deep + 1)
        return None

    def _emit(self, v: Any, mode: str) -> None:
        self.got[mode].add(v if isinstance(v, (str, int, float, bool)) or v is None else str(v))

    def _follow(self, e: ast.AST, sc: _Scope, idx: tuple, mode: str) -> None:
        key = (id(e), id(sc), idx, mode)
        self.steps += 1
        if key in self.seen or self.steps > self.BUDGET or sc.depth > 8:
            return
        self.seen.add(key)
        go = lambda x, m=mode, i=(): self._follow(x, sc, i, m)                                       # noqa: E731
        if isinstance(e, ast.Constant):
            self._emit(e.value.decode("utf-8", "replace") if isinstance(e.value, bytes) else e.value, mode)
        elif isinstance(e, ast.Name):
            hit = sc.find(e.id)
            if hit is not None:
                self.answered |= e.id in hit[0].caught
                for x, i, s, m in hit[1]:
                    self._follow(x, s, (*i, *idx), m or mode)
            elif e.id in self.imports:
                self.answered |= self._candidate(self.imports[e.id])
            elif e.id not in self.helpers and e.id not in _BUILTINS and e.id not in ("self", "cls"):
                self.answered = True                                        # a fixture of the runner (capsys, tmp_path)
        elif isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            if idx and idx[0] is not None and idx[0] < len(e.elts) and not any(isinstance(x, ast.Starred) for x in e.elts):
                go(e.elts[idx[0]], i=idx[1:])
            else:
                for x in e.elts:
                    go(x, i=idx[1:])
        elif isinstance(e, ast.Dict):
            for x in [*e.keys, *e.values]:
                if x is not None:
                    go(x)
        elif isinstance(e, (ast.JoinedStr, ast.BinOp)):
            text = self._text(e, sc)
            if text is not None:
                self._emit(text, mode)
            for x in ast.iter_child_nodes(e):
                go(x.value if isinstance(x, ast.FormattedValue) else x)
        elif isinstance(e, ast.Attribute):
            status = _bind_value(e, {})
            if status is not None:
                self._emit(status, mode)                                    # HTTPStatus.NOT_FOUND
            elif isinstance(e.value, ast.Name) and e.value.id in ("self", "cls"):
                hit = sc.find(f".{e.attr}")
                for x, i, s, m in hit[1] if hit is not None else ():
                    self._follow(x, s, (*i, *idx), m or mode)
            else:
                go(e.value)
        elif isinstance(e, ast.Subscript):
            go(e.value)
            if not (isinstance(e.slice, ast.Constant) and isinstance(e.slice.value, int)):
                go(e.slice)                                                 # b["f"]: the key is part of what is read
        elif isinstance(e, ast.Call):
            self._follow_call(e, sc, idx, mode)
        elif isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            go(e.elt, i=idx[1:])
            for g in e.generators:
                for x in g.ifs:
                    go(x)
        else:
            for x in ast.iter_child_nodes(e):
                go(x)

    def _candidate(self, root: str) -> bool:
        import sys
        return bool(root) and root.split(".")[0] not in sys.stdlib_module_names and root.split(".")[0] not in ("pytest", "hypothesis")

    def _follow_call(self, e: ast.Call, sc: _Scope, idx: tuple, mode: str) -> None:
        go = lambda x, m: self._follow(x, sc, (), m)                                                 # noqa: E731
        h, name, root = self._helper(e), _call_name(e.func), self._root(e.func)
        kws = [(k.arg, k.value) for k in e.keywords]
        if h is not None and (sc.depth >= 8 or self.steps > self.BUDGET):
            return
        if h is not None:                                                   # a helper of the test: what it returns
            inner = self._call_scope(h, e, sc)
            for x in self._returns(h):
                self._follow(x, inner, idx, mode)
            return
        args_mode = mode
        if root:
            pure = any(root == m or root.startswith(m + ".") for m in _PURE_MODULES) and not root.startswith(("http.client", "http.server"))
            if not pure:
                self.answered = True                                        # a request, a process, a file, the clock, the candidate
                args_mode = mode if root.split(".")[0] in _FILE_MODULES else "sent"
        elif isinstance(e.func, ast.Attribute):
            first = self._text(e.args[0], sc) if e.args else None
            if name not in _READS or name == "get" and first is not None and "/" in first:
                before, self.answered = self.answered, False                # svc.add(2, 3), client.get("/notes")
                go(e.func.value, mode)
                args_mode = "sent" if self.answered else mode
                self.answered = self.answered or before
            else:
                go(e.func.value, mode)
        elif isinstance(e.func, ast.Name) and sc.find(e.func.id) is not None:
            go(e.func, mode)
        elif name == "open":
            self.answered = True
        if args_mode == "sent":
            method = next((v for k, v in kws if k == "method"), None)
            if name in _VERBS:
                self._emit(name.upper(), "sent")
            elif name in ("urlopen", "Request") and method is None and e.args and self._text(e.args[0], sc) is not None:
                has_body = len(e.args) > 1 or any(k == "data" for k, _v in kws)
                self._emit("POST" if has_body else "GET", "sent")
        for a in e.args:
            go(a.value if isinstance(a, ast.Starred) else a, args_mode)
        for k, v in kws:
            if name == "timeout" or k == "timeout":
                go(v, mode)                                                 # the call fails when the answer takes longer
            elif not (name == "approx" or k in ("id", "ids", "msg", "ndigits")):
                go(v, args_mode)
                if name == "dict" and k:
                    self._emit(k, args_mode)


_BUILTINS = frozenset(dir(__import__("builtins")))
_NUM = re.compile(r"-?\d+(?:[.,_]\d+)*")
_UNIT_FACTORS = {"ms": (1, 0.001), "s": (1, 1000), "min": (1, 60, 60000), "h": (1, 60, 3600), "days": (1, 24, 86400),
                 "kb": (1, 1000, 1024), "mb": (1, 1000 ** 2, 1024 ** 2), "gb": (1, 1000 ** 3, 1024 ** 3), "%": (1, 0.01)}
_SEGMENT = re.compile(r"<[A-Za-z_][\w .-]*>|\{[A-Za-z_]\w*\}|(?<=/):[A-Za-z_]\w*")


def _numbers(literals: Iterable[Any]) -> set[float]:
    """The numbers of a set of literals: the numeric ones, and those written in a string ("212.0" in '{"f": 212.0}')."""
    out = set()
    for v in literals:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out.add(float(v))
        elif isinstance(v, str):
            out |= {float(m.replace("_", "")) for m in re.findall(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w]|\.\d)", v)}
    return out


def numbers_in(text: str) -> list[float]:
    """The numbers written in a criterion value ("10,000" is 10000)."""
    out = []
    for n in _NUM.findall(text):
        try:
            out.append(float(n.replace(",", "").replace("_", "")))
        except ValueError:                       # a version ("1.2.3") or a date is no number
            return []
    return out


def _json_carried(v: Any, flow: _Flow) -> bool:
    if isinstance(v, dict):
        return all(_value_present(str(k), flow) and _json_carried(x, flow) for k, x in v.items())
    if isinstance(v, list):
        return all(_json_carried(x, flow) for x in v)
    return v is None or isinstance(v, bool) or _value_present(str(v), flow)     # ``assert b["ok"]`` states true


def _names_text(t: str, texts: Iterable[str]) -> bool:
    """``t`` stands in one of the texts as itself, not as a piece of a longer word or number: "5" is not in "8085", "Ann" not
    in "Annex" (SW1-18). ``_`` separates words: "total" is in "grand_total"."""
    left, right = ("(?<![A-Za-z0-9])" if t[:1].isalnum() else ""), ("(?![A-Za-z0-9])" if t[-1:].isalnum() else "")
    rx = re.compile(left + re.escape(t) + right, re.IGNORECASE)
    return any(rx.search(x) for x in texts)


def _value_present(v: str, flow: _Flow, extra: str = "", settings: Iterable[str] = ()) -> bool:
    """Whether an explicit criterion value reaches an assertion of the test: as a literal of what is compared with the
    answer (case-insensitive text, or an equal number: ``10_000`` and ``10000.0`` carry "10,000", 0.2 seconds "200 ms");
    a path or an HTTP method also as the request whose answer is asserted; or in the launch settings or the disk
    expectation (``extra``). A JSON body key by key."""
    import json as _json
    t = v.strip().strip("'\"")
    if not t or extra and (_names_text(t, [extra]) if not re.fullmatch(r"-?\d+(?:\.\d+)?", t) else float(t) in _numbers([extra])):
        return True
    if t.startswith("$") and t[1:] in {*settings, *(x for x in flow.observed | flow.sent if isinstance(x, str))}:
        return True
    if t[:1] in "{[":
        try:
            return _json_carried(_json.loads(t), flow)
        except ValueError:
            pass
    called = re.fullmatch(r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?:\s+(/\S*))?", t)
    texts = [x for x in flow.observed if isinstance(x, str)]
    if called or t.startswith("/"):
        texts += [x for x in flow.sent if isinstance(x, str)]
        path = (called.group(2) if called else t) or ""
        pattern, pos = "", 0
        for m in _SEGMENT.finditer(path):
            pattern += re.escape(path[pos:m.start()]) + r"[^/\s?#]+"
            pos = m.end()
        pattern += re.escape(path[pos:].rstrip("/") if len(path) > 1 else path[pos:])
        return (not called or called.group(1) in texts) and (
            not path or any(re.search(pattern + r"/?(?![\w/-])", x, re.IGNORECASE) for x in texts))
    unit = re.fullmatch(r"(-?\d+(?:[.,_]\d+)*)(?:\s*([A-Za-z%]+))?", t)
    if unit:
        n = float(unit.group(1).replace(",", "").replace("_", ""))
        have = _numbers(flow.observed)
        return any(abs(n * f - h) < 1e-9 for f in _UNIT_FACTORS.get((unit.group(2) or "").lower(), (1,)) for h in have)
    if _names_text(t, texts):
        return True
    nums = _NUM.findall(t)
    return bool(nums) and all(float(x.replace(",", "").replace("_", "")) in _numbers(flow.observed) for x in nums)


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
        then = str((dict(criteria_texts or {}).get(record.get("criterion")) or {}).get("then") or "")
        flow = _Flow(tree, bool(re.search(r"\b(?:no|not|never|none|nothing|without|other than|different|\w+n['’]t)\b", then, re.I)))
        names = [str(k) for k in ((record.get("launch") or {}).get("settings") or {})]
        miss = [str(v) for v in values if not _value_present(str(v), flow, extra, names)]
        checks["values"] = {"ok": not miss, "detail": f"criterion values not in the test: {miss}: assert each of them on the "
                            "candidate's answer (a comment or an unused literal does not count)" if miss else ""}
    if polarity is not None and str(polarity).upper() in NEGATIVE_POLARITIES:
        from asmh.req.api import named_statuses
        crit = dict(criteria_texts or {}).get(record.get("criterion"))
        named = [n for n in named_statuses(crit.get("then") if isinstance(crit, Mapping) else "") if n[0] in "45"]
        neg = _negative(tree, named)
        checks["negative_case"] = {"ok": neg, "detail": "" if neg else
                                   f"criterion polarity {polarity}: no assertion of an error or refusal"
                                   + (f" (the status {' or '.join(named)}, compared with == or in)" if named else "")}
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
