"""CR-0024 (APPROVED 2026-12-17 02:37 UTC): deterministic analysis of a protected test for the automated (development-run)
TEST_REVIEW. No model call. Results only: no test body leaves the controller through these facts.

Checks (owner conditions 3, 4, 5; A's reading in governance/change-requests/CR-0024.md):

* ``assertion`` - every test function has at least one assertion on something it did not write itself (``assert`` on an
  expression that is not a constant, ``pytest.raises``, or a ``self.assert*`` call); ``assert True`` or a comparison of
  two constants is not one. A test function with none is a missing assertion.
* ``operation`` - the body names an operation of the obligation's interfaces: an HTTP path (its fixed prefix before the
  first ``{``; also the path the criterion's own When requests), a CLI command word, or a function name, as a string literal or identifier.
* ``values`` - every explicit value of the criterion (C's CR-0021 facet extractor supplies them; numbers, quoted strings,
  status codes, setting names) reaches an assertion on the candidate's answer, or is in the launch settings or the disk
  expectation. The way is followed in the parsed tree (asmh/verify/test_values.py): through names, tables of cases,
  parametrised arguments, fixtures, functions and classes of the file. A comment, a docstring, a name, an unused literal or a literal compared
  with another literal is not one; a value that is only sent to the candidate counts for a path and an HTTP method (the
  request whose answer is asserted), never for an expected value. A path with a placeholder ("/notes/<id>") is matched by
  its fixed parts. Not checked (``ok`` None) when no values are supplied; A decides what that means.
* ``request`` - the explicit values of the request the When states (its query and its JSON body) are literals of the body.
* ``negative_case`` - for a criterion whose polarity is a refusal or error, the body asserts an error: the status the Then
  names (``==`` or ``in``), any 4xx/5xx when it names none, ``pytest.raises``, a non-zero exit status or an error word. A
  condition that only excludes something (``!= 500``) is not one. Not applicable otherwise.
* ``capacity`` - not decided here: ``capacities`` of the result lists the bounds that the criterion puts on an output ("the list has at
  most 20 notes"; asmh/req/constraints.output_capacities), and the vacuity run below tries the test on servers with and without them (for a
  test that is data each bound is a question: testhost_tests.bounds_asked). It
  demands no refusal: a refused input has its ``negative_case``.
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

* For a criterion with such a bound, also the controller's reference servers with and without it (asmh/verify/reference_run.py): a test
  that passes without the bound is VACUOUS, and what the servers cannot tell is a question in ``review``.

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
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import bytes_digest
from asmh.core.api import workdirs
from asmh.verify.reference_run import BLIND, OPEN, reference_runs, server_source
from asmh.verify.testhost_tests import analyse_checks, bounds_asked, is_testhost, null_library_runs
from asmh.verify.test_values import QUESTION, Flow, call_name, carried, constant_of, other_request, tests_of, value_present

ANALYSIS_VERSION = "cr0024-test-analysis/25"   # /4 CP19-02 vacuity; /5 E2E-01; /6 SW1-01; /7 V-PB-01, V-PB-04; /8 capacity; /9 V-SAA-01, -02; /11 V-UA-04; /12 V-UA-06, V-TB-03; /13 V-VA-02, V-VE-01, -02; /14 V-WA-01, -04; /15 V-XB-01, -02, -05; /16, /17 V-ZD-01; /18 V-XAA-01; /19 a run without a result; /20 V-SAA-06, -08; /21 V-QAA-01; /22 V-QBA-01, -02, -05; /23 V-TCA-03, -04; /24 V-WBC-01, -05; /25 FR-08-2
NEGATIVE_POLARITIES = frozenset({"REFUSAL", "ERROR", "NEGATIVE", "REJECT", "DENY"})     # no LIMIT: its check is `capacity`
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
    return [f for f, _cls in tests_of(tree)]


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


def _direct_assertions(fn: ast.AST) -> list[ast.AST]:
    """Checks written in ``fn`` itself: ``assert`` on a non-constant expression, ``pytest.raises``, ``self.assert*``,
    ``pytest.fail``/``self.fail`` and ``raise AssertionError`` (both only inside a condition, i.e. a check)."""
    out = []
    for x in ast.walk(fn):
        if isinstance(x, ast.Assert) and not _constant(x.test):
            out.append(x)
        elif isinstance(x, ast.Call):
            name = call_name(x.func)
            if name == "raises" or (name.startswith("assert") and isinstance(x.func, ast.Attribute)):
                out.append(x)
        elif isinstance(x, ast.If) and not _constant(x.test):
            if any(_fails(y) for st in x.body for y in ast.walk(st)):       # it must not hold: ``assert not (...)``
                out.append(ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=x.test), x.test))
            elif any(_fails(y) for st in x.orelse for y in ast.walk(st)):
                out.append(x.test)
    return out


def _fails(y: ast.AST) -> bool:
    return (isinstance(y, ast.Call) and call_name(y.func) == "fail") or (
        isinstance(y, ast.Raise) and y.exc is not None and "AssertionError" in ast.unparse(y.exc)) or (
        isinstance(y, ast.Assert) and isinstance(y.test, ast.Constant) and not y.test.value)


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
        return constant_of(e, outer)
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
            v = constant_of(x.value, b)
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
    v = consts.get(e.id) if isinstance(e, ast.Name) else constant_of(e, consts)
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
        name = call_name(a.func)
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
        rows = [r.args[0] if isinstance(r, ast.Call) and call_name(r.func) == "param" and len(names) == 1 and r.args else
                ast.Tuple(elts=r.args) if isinstance(r, ast.Call) and call_name(r.func) == "param" else r for r in rows]
        for k, n in enumerate(names):
            cells = rows if len(names) == 1 else [r.elts[k] for r in rows if isinstance(r, (ast.Tuple, ast.List)) and k < len(r.elts)]
            vs = [v for v in (constant_of(c, consts) for c in cells) if v is not None and not isinstance(v, tuple)]
            if vs:
                out[n] = _Cases(vs)
    for d in getattr(fn, "decorator_list", ()):
        if isinstance(d, ast.Call) and call_name(d.func) == "parametrize" and len(d.args) >= 2:
            n = d.args[0]
            take([x.strip() for x in n.value.split(",")] if isinstance(n, ast.Constant) and isinstance(n.value, str) else
                 [str(x.value) for x in getattr(n, "elts", ()) if isinstance(x, ast.Constant)], d.args[1])
    for x in ast.walk(fn):
        if isinstance(x, (ast.For, ast.AsyncFor)):
            t = x.target
            take([t.id] if isinstance(t, ast.Name) else [getattr(e, "id", "") for e in getattr(t, "elts", ())], x.iter)
    return out


def _class_ends(named: Iterable[str]) -> list[str]:
    """The ends a test of "any 4xx status" compares with (400 <= s <= 499; s < 500 and s // 100 == 4 say the same). 599 is no
    end: no status is above it."""
    ks = sorted(int(n[0]) for n in named if n.endswith("xx"))
    return [f"{ks[0]}00", *([f"{ks[-1]}99"] if ks[-1] < 5 else [])] if ks else []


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


_NEGATED = re.compile(r"\b(?:no|not|never|none|nothing|without|other than|different|\w+n['’]t)\b", re.I)
_BOUND = re.compile(r"\b(?:at (?:most|least)|(?:more|less|fewer|greater|longer|shorter|larger|smaller|higher|lower|faster|slower|older|newer|later|"
                    r"earlier) than|within|under|over|below|above|up to|between|maximum|minimum|max|min|exceeds?|before|after|limit|range|or (?:higher|above|more|greater))\b|[<>≤≥]"
                    r"|(?<![\w.-])\d[\d.,]*\s*(?:to|through|until|[-–—])\s*\d|\b[1-5]xx\b", re.I)      # "400 to 499", "4xx"


_NUM = r"(?<![\w.-])(-?\d+(?:\.\d+)?)(?![\w-]|\.\d)"
_INCLUSIVE = re.compile(rf"\bbetween\s+{_NUM}\s+and\s+{_NUM}|\bat\s+(?:most|least)\s+{_NUM}|(?<![\w.-])(-?\d+(?:\.\d+)?)\s*(?:to|through|[-–—])\s*{_NUM}"
                        rf"|{_NUM}\s+or\s+(?:higher|above|more|greater|lower|below|less|fewer)\b|[≤≥]\s*{_NUM}", re.I)
_EXCLUSIVE = re.compile(rf"\b(?:more|less|fewer|greater|longer|shorter|larger|smaller|higher|lower)\s+than\s+{_NUM}|\b(?:under|over|below|above|exceeds?)\s+{_NUM}"
                        rf"|[<>]\s*{_NUM}|\bexclusive\b", re.I)


def _inclusive_limits(text: str, ends: Iterable[str]) -> set[float]:
    """The limits a criterion states that a right answer may have itself: "400 to 499", "at most 5", "any 4xx status". None that it also
    states as excluded ("at least 8, never more than 8 ...": the reader of the test decides)."""
    if (out := {float(x) for m in _EXCLUSIVE.finditer(text) for x in m.groups() if x}) or "exclusive" in text.lower():
        return set() if "exclusive" in text.lower() else {float(x) for m in _INCLUSIVE.finditer(text) for x in m.groups() if x} - out
    return {float(x) for m in _INCLUSIVE.finditer(text) for x in m.groups() if x} | {float(e) for e in ends}


_ORDERED = re.compile(r"\bin\s+(?:this|that|the\s+(?:same|given|stated|listed)|alphabetical|ascending|descending|reverse|chronological|numeric(?:al)?|creation|"
                      r"insertion)\b[^.;]{0,30}\border\b|\b(?:sorted|ordered)\s+(?:by|alphabetically|ascending|descending|from)\b|"
                      r"\b(?:newest|oldest|latest|earliest|largest|smallest|highest|lowest|most recent)\s+(?:\w+\s+)?first\b", re.I)


def _constants(tree: ast.Module) -> set:
    """Every literal of the body but docstrings, other texts that stand alone and the messages of assertions (V-SAA-03). A
    minus belongs to its number (V-SAA-05)."""
    alone = {id(x.value) for x in ast.walk(tree) if isinstance(x, ast.Expr) and isinstance(x.value, ast.Constant)}
    alone |= {id(y) for x in ast.walk(tree) if isinstance(x, ast.Assert) and x.msg is not None for y in ast.walk(x.msg)}
    minus = [x for x in ast.walk(tree) if isinstance(x, ast.UnaryOp) and isinstance(constant_of(x, {}), (int, float)) and id(x.operand) not in alone]
    alone |= {id(x.operand) for x in minus}
    out = {x.value for x in ast.walk(tree) if isinstance(x, ast.Constant) and id(x) not in alone and isinstance(x.value, (str, int, float))}
    out |= {x.value.decode("utf-8", "replace") for x in ast.walk(tree) if isinstance(x, ast.Constant) and isinstance(x.value, bytes)}
    out |= {constant_of(x, {}) for x in minus}
    return out | {k.arg for x in ast.walk(tree) if isinstance(x, ast.Call) for k in x.keywords if k.arg}


_STATED = re.compile(r"(?<![\w?&/])([A-Za-z_][\w.-]*)\s*(?:=|\bset\s+to\b|\bequal\s+to\b)\s*(-?\d+(?:\.\d+)?|\"[^\"]+\")(?=\s*(?:$|[.,;)](?:\s|$)|(?:and|then|to|on|in|for)\b))")


def _requests(when: str) -> list[list[tuple[str, tuple[str, ...]]]]:
    """The explicit parts of every request a When states: its query, its JSON body, and "c set to -300". Each is a list of
    (name of the field or "", the ways to write the value: decoded, and as it stands in the query). Placeholders are none.
    LIMIT: a value that prose only describes ("an empty text", "twenty degrees") is left to the reviewer of the test."""
    import json
    from urllib.parse import unquote_plus
    out: list[list[tuple[str, tuple[str, ...]]]] = []

    def leaves(v: Any, name: str, into: list) -> None:
        for k, x in v.items() if isinstance(v, dict) else ((name, y) for y in v) if isinstance(v, list) else ():
            leaves(x, str(k), into) if isinstance(x, (dict, list)) else \
                into.append((str(k), (str(x),))) if x is not None and not isinstance(x, bool) else None
    for m in re.finditer(r"/[^\s?\"']*\?([^\s\"',;]+)", when):
        pairs = [p.partition("=") for p in m.group(1).rstrip(".)").split("&")]
        out.append([(unquote_plus(k), tuple(dict.fromkeys((unquote_plus(v), v)))) for k, _e, v in pairs if v])
    dec, pos = json.JSONDecoder(), 0
    while (m := re.compile(r"[{\[]").search(when, pos)) is not None:
        try:
            v, pos = dec.raw_decode(when, m.start())
            out.append([])
            leaves(v, "", out[-1])
        except ValueError:
            pos = m.end()
        except RecursionError:                                    # nested thousands deep: no request that a test could send
            break
    out.append([(m.group(1), (m.group(2).strip('"'),)) for m in _STATED.finditer(when)])
    real = [[(k, v) for k, v in r if (v[0].strip() or k and v[0] == "") and not re.search(r"[<{…]|\.\.\.", v[0])] for r in out]
    return [r for r in real if r]


def request_values(when: str) -> list[str]:
    """The explicit values of the requests a When states (see _requests)."""
    return list(dict.fromkeys(v[0] for r in _requests(when) for _k, v in r if v[0]))


def _paired(tree: ast.Module, field: str) -> list | None:
    """The literal values that the file gives a field of a request, or None when it can get another one in a way that is not read
    here (a variable, a table of cases, a JSON text). A value that a later line of the same block replaces does not count."""
    keys: set[int] = set()
    pairs: list[tuple[ast.AST, ast.AST]] = []
    for x in ast.walk(tree):
        if isinstance(x, ast.Dict):
            found = [(k, v) for k, v in zip(x.keys, x.values) if isinstance(k, ast.Constant) and k.value == field]
        elif isinstance(x, ast.Assign) and len(x.targets) == 1 and isinstance(x.targets[0], ast.Subscript):
            k = x.targets[0].slice
            found = [(k, x.value)] if isinstance(k, ast.Constant) and k.value == field else []
        elif isinstance(x, ast.Subscript) and isinstance(x.ctx, ast.Load) and isinstance(x.slice, ast.Constant):
            keys |= {id(x.slice)} if x.slice.value == field else set()      # answer["amount"]: it is read, not sent
            continue
        elif isinstance(x, ast.keyword) and x.arg == field or isinstance(x, (ast.arg, ast.Name)) and field in (getattr(x, "arg", ""), getattr(x, "id", "")) \
                or isinstance(x, ast.AnnAssign) and call_name(x.target) == field:
            return None
        else:
            continue
        keys |= {id(k) for k, _v in found}
        pairs += found
    for c in ast.walk(tree):
        if isinstance(c, ast.Constant) and id(c) not in keys:
            said = c.value.decode("utf-8", "replace") if isinstance(c.value, bytes) else c.value
            if said == field or isinstance(said, str) and re.fullmatch(r"\w+(?:[\s,]+\w+)*", said) and field in re.split(r"[\s,]+", said) \
                    or isinstance(said, str) and re.search(rf"[\"']{re.escape(field)}[\"']|\b{re.escape(field)}=", said):
                return None
    gone: set[int] = set()
    for block in (b for x in ast.walk(tree) for b in (getattr(x, "body", None), getattr(x, "orelse", None)) if isinstance(b, list)):
        for n, st in enumerate(block):                                      # body = {"amount": -5}; body["amount"] = 5
            if isinstance(st, ast.Assign) and isinstance(st.targets[0], ast.Name) and isinstance(st.value, ast.Dict):
                for later in block[n + 1:]:
                    to = later.targets[0] if isinstance(later, ast.Assign) else None
                    put = later.value if isinstance(later, ast.Expr) and isinstance(later.value, ast.Call) and call_name(later.value.func) == "update" else None
                    into = to.value if isinstance(to, ast.Subscript) else put.func.value if put is not None and isinstance(put.func, ast.Attribute) else None
                    if not (isinstance(into, ast.Name) and into.id == st.targets[0].id):
                        break
                    if any(isinstance(k, ast.Constant) and k.value == field for k in (
                            [to.slice] if put is None else [k for a in put.args if isinstance(a, ast.Dict) for k in a.keys])):
                        gone |= {id(v) for k, v in pairs if any(v is y for y in st.value.values)}
    out = []
    for _k, v in pairs:
        try:
            out += [ast.literal_eval(v)] if id(v) not in gone else []
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
    return out


def _unsent(when: str, tree: ast.Module, flow: Flow, extra: str) -> list[str]:
    """The explicit values of the When that the test does not send. V-SAA-03: when the test asserts the answer of the When's
    own operation, that call has to carry them; a value in another call, another field or a message is not sent (V-UA-06: nor one under
    another name when the file writes only other values for this field). When it
    asserts something else (POST a note, then assert what GET shows), any call of the file may carry them. Of several requests
    of one When ("sends A and then B"), the asserted call carries one and the others may stand anywhere."""
    from urllib.parse import unquote_plus

    def lacks(request: list, have: set, names: set) -> list[str]:
        have = have | {unquote_plus(x) for x in have if isinstance(x, str) and re.search(r"%[0-9A-Fa-f]{2}|\+", x)}
        out = []
        for field, forms in request:
            if field and (given := _paired(tree, field)) is not None and not (forms[0] and carried(forms[0], [extra])) and not any(
                    str(g) == forms[0] or forms[0] and carried(forms[0], {g} if isinstance(g, (str, int, float)) else {str(g)}) for g in given):
                out.append(f"{field}={forms[0]}")                           # V-UA-06: the field gets another value, or is not sent at all
                continue
            if not forms[0]:
                continue
            there = any(carried(x, have) for x in forms)
            if carried(forms[0], [extra]) or there and (not field or carried(field, names)):
                continue
            out.append(f"{field}={forms[0]}" if there else forms[0])
        return out
    requests = _requests(when)
    fields = {n for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for b in c.body for n in (
        [call_name(b.target)] if isinstance(b, ast.AnnAssign) else [a.arg for a in b.args.args] if isinstance(b, ast.FunctionDef) and b.name == "__init__" else ())}
    anywhere = _constants(tree) | flow.sent | flow.observed
    asked = re.search(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[^\s?\"',;]*", when)
    missing = [v for r in requests for v in lacks(r, anywhere, anywhere | fields)]
    if not missing and asked and value_present(asked.group(0).rstrip(".)"), flow):
        sent = flow.sent | flow.observed            # observed: the file cannot always tell an argument from what is compared
        by_request = [lacks(r, sent, sent | anywhere | fields) for r in requests]
        if by_request and all(by_request):
            missing = min(by_request, key=len)
    return list(dict.fromkeys(missing))


_QUESTION = QUESTION


def _for_the_review(missing: Iterable[str], tree: ast.Module, flow: Flow) -> str:
    """What the review of the test has to answer for values that the file states but whose assertion is made in a way that is not
    followed (Flow.unread), or "". Nothing of the sort for a value the file does not state, nor beside a comparison known to
    let a wrong answer pass."""
    missing = [str(v) for v in missing]
    if not missing or not flow.unread or flow.loose:
        return ""
    stated = _constants(tree)
    if not all(carried(v, stated) or any(v in s for s in stated if isinstance(s, str)) for v in missing):
        return ""
    return (f"{_QUESTION}: {', '.join(flow.unread[:3])}: does the test fail there when the answer lacks "
            f"{missing}?")


_FILES_ON_DISK = re.compile(r"\bfiles?\b(?=[^.;]*\b(?:director\w*|folder|disk|created|written|changed|removed)\b)|\b(?:director\w*|folder|disk|creates?|writes?|created|"
                            r"written|changed|removed)\b[^.;]*\bfiles?\b", re.I)
_REQUEST = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[`\"']?(/[^\s`\"',;]*)|(?<![\w/.:?=&-])[`\"']?(/[^\s`\"',;]*)")


def explicit_requests(when: str) -> list[tuple[str, str, Any]]:
    """The requests a When writes out, each once: (method, path with its query, JSON body or None). A further path without a method
    ("GET /fib?n=x, /fib?n= and /fib") has the method before it when it is about the same resource. LIMIT: a request that prose
    describes ("GET /fib with an empty n", "GET /convert with c set to -300"), or that has a placeholder, is none: the reviewer of the test decides."""
    import json
    found = list(_REQUEST.finditer(when))
    out: list[tuple[str, str, Any]] = []
    method = first = ""
    for m, after in zip(found, [*found[1:], None]):
        target = (m.group(2) or m.group(3)).rstrip(".):")
        if m.group(1):
            method, first = m.group(1), re.split(r"[/?]", target)[1]
        elif not method or re.split(r"[/?]", target)[1] != first:
            continue
        body, rest = None, when[m.end():after.start() if after else len(when)]
        if re.search(r"[<{]|\.\.\.|…|/:[A-Za-z_]", target):
            continue
        if (at := re.search(r"[{\[]", rest)) is not None:
            try:
                body = json.JSONDecoder().raw_decode(when, m.end() + at.start())[0]
            except ValueError:
                pass
        if body is None and "?" not in target and re.search(r"\b(?:with|without|where|whose|using|carrying|set to)\b|\w=", rest):
            continue
        if (method, target, body) not in out:
            out.append((method, target, body))
    return out


class _Written:
    """What a test body writes for its requests: literals that are whole, those that something is added to, and the values put in."""

    def __init__(self, tree: ast.Module, kept: Any, sent: Iterable = (), sent_bodies: Iterable = ()):
        self.sent, self.sent_bodies = [x for x in sent if isinstance(x, str)], list(sent_bodies)
        parent = {id(c): x for x in ast.walk(tree) for c in ast.iter_child_nodes(x)}
        self.whole: set[str] = set()
        self.parts: set[str] = set()
        self.values: set = set()
        self.names = {n.lower() for x in ast.walk(tree) for n in (getattr(x, "id", None), getattr(x, "attr", None), getattr(x, "name", None), getattr(x, "arg", None))
                      if isinstance(n, str)}
        nodes = list(ast.walk(tree))
        self.no_fields = any(isinstance(x, ast.Dict) and not x.keys or isinstance(x, ast.Call) and call_name(x.func) == "dict" and not x.args and not x.keywords
                             for x in nodes)
        self.no_items = any(isinstance(x, ast.List) and not x.elts for x in nodes)
        lost = {id(y) for x in nodes if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id in ("abs", "len", "bool", "hash", "type")
                for a in x.args for y in ast.walk(a)}                       # abs(-4) sends 4
        nodes = [x for x in nodes if id(x) not in lost]
        minus = {id(x.operand): x for x in nodes if isinstance(x, ast.UnaryOp) and isinstance(constant_of(x, {}), (int, float))}      # -5 is one value
        self.values |= {v for x in minus.values() if kept(v := constant_of(x, {}))}
        self.values |= {k.arg for x in nodes if isinstance(x, ast.Call) for k in x.keywords if k.arg and kept(k.arg)}       # get("/fib", n=5)
        for x in nodes:
            if not isinstance(x, ast.Constant) or id(x) in minus or isinstance(up := parent.get(id(x)), (ast.Expr, ast.Compare, ast.BoolOp, ast.arguments)) \
                    or x.value is None and (isinstance(up, (ast.IfExp, ast.Return)) or isinstance(parent.get(id(up)), ast.Return)) or isinstance(up, ast.Assert) and up.msg is x:
                continue
            v = x.value.decode("utf-8", "replace") if isinstance(x.value, bytes) else x.value
            if not kept(v):
                continue
            self.values.add((type(v).__name__, v) if isinstance(v, bool) or v is None else v)
            if not isinstance(v, str):
                continue
            node, cut = x, False
            while isinstance(up := parent.get(id(node)), (ast.JoinedStr, ast.BinOp, ast.FormattedValue, ast.IfExp)):
                cut |= isinstance(up, ast.JoinedStr) and up.values[-1] is not node or isinstance(up, ast.BinOp) and up.left is node
                node = up
            if isinstance(up, ast.Attribute) and up.attr == "format" or isinstance(up, ast.Call) and any(k.arg == "params" for k in up.keywords):
                cut = True
            (self.parts if cut else self.whole).add(v)
        self.templates = [t for x in nodes if isinstance(x, ast.JoinedStr) or isinstance(x, ast.BinOp) and isinstance(x.op, (ast.Add, ast.Mod))
                          or isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr == "format"
                          if not isinstance(parent.get(id(x)), (ast.BinOp, ast.JoinedStr, ast.FormattedValue)) and any(t := _segments(x))]
        self.bare_target = _sends_the_bare_target(nodes)
        # {"email": "", "age": 7} written out: the body as a whole; not when the test makes or changes such a body from parts
        self.bodies, self.made = [], any(isinstance(x, ast.Subscript) and isinstance(x.ctx, ast.Store) or isinstance(x, ast.Dict) and None in x.keys
                                         or isinstance(x, ast.Attribute) and x.attr in ("update", "setdefault", "pop")
                                         or isinstance(x, ast.Call) and call_name(x.func) == "dict" or isinstance(x, ast.BinOp) and isinstance(x.op, ast.BitOr)
                                         for x in nodes)
        self.open = self.made
        for x in (x for x in nodes if isinstance(x, ast.Dict) and x.keys):
            try:
                self.bodies.append(ast.literal_eval(x))
            except (ValueError, TypeError, SyntaxError):
                self.made |= True

    def has(self, text: str) -> bool:
        from urllib.parse import unquote_plus
        return any(t in self.values or re.fullmatch(r"-?\d+(?:\.\d+)?", t) and carried(t, [v for v in self.values if not isinstance(v, tuple)])
                   for t in {text, unquote_plus(text)})

    def sends(self, method: str, target: str, body: Any) -> bool:
        return self._method(method, body) and self._target(target) and self._body(body)

    def _method(self, method: str, body: Any) -> bool:
        word = re.compile(rf"(?:^|_){method.lower()}(?:_|$)")
        return method == "GET" or method in {str(v).upper() for v in self.values if not isinstance(v, tuple)} or any(word.search(n) for n in self.names) \
            or method == "POST" and "data" in self.names

    def _target(self, target: str) -> bool:
        from urllib.parse import parse_qsl
        path, _q, query = target.partition("?")
        if len(asked := parse_qsl(query, keep_blank_values=True)) > 1 and self._other_values(path, asked):
            return False
        if target == "/" and (self.bare_target or "" in self.whole):                         # urlopen(os.environ["ASMH_TARGET"])
            return True
        for t in self.templates:                                                             # f"/add?a={a}&b={c}", "/area?" + w + "h=2"
            for parts in ([t] if t[0] is not None else [t, t[1:]]):                          # what stands first can be the address of the service
                m = re.fullmatch("".join("(.*?)" if x is None else re.escape(x) for x in parts), target, re.S)
                if m and any(x and re.search(r"[/?]", x) for x in parts) and all(map(self.has, m.groups())):
                    return True
        said = lambda q: sorted((k, f"{float(v):g}" if re.fullmatch(r"-?\d+\.\d+", v) else v) for k, v in parse_qsl(q, keep_blank_values=True))   # -300.0 is -300    # noqa: E731
        pairs = said(query)
        ends = lambda v, t: v == t or v.endswith(t) and "?" not in v[:-len(t)] and re.fullmatch(r"(?:https?://[^/]*)?", v[:-len(t)]) is not None      # noqa: E731
        added = lambda vs: vs | {path + v for v in vs if v.startswith("?") and self.has(path)}             # self.base + "?n=x"    # noqa: E731
        whole, parts = added(self.whole), added(self.parts)
        for v in whole:
            p, _s, q = v.strip().partition("?")
            if ends(p, path) and said(q) == pairs and (pairs or not q):
                return True
            if v.strip() == path.lstrip("/") and not pairs and self._joins:                   # urljoin(BASE, "fib")
                return True
        for v in {re.split(r"%[sdr]|%\(|\{", v)[0] for v in parts | whole}:         # "/fib?n=%s", "/fib?" + urlencode({...})
            p, sep, q = v.partition("?")
            if ends(p, path) and (q == "" or query.startswith(q)):
                left = query[len(q):] if sep else query
                asked = [t for pair in left.split("&") if pair for t in (pair.split("=", 1) if "=" in pair else [pair])] if left else [""]
                if (v in parts or bool(left) or v not in whole) and (all(map(self.has, asked)) or left and (self.has(left) or not sep and self.has("?" + left))):
                    return True
            elif path.startswith(at := re.sub(r"^https?://[^/]*", "", p)) and at.endswith("/") and not sep and self.has(path[len(at):]) and not query:
                return True                                                                  # "/items/%s" % name
        return False

    def _other_values(self, path: str, asked: list[tuple[str, str]]) -> bool:
        """V-WA-04: the test's text says every query it sends to this path in full, and none of them has these values in these fields:
        ``add(2, -4)`` for a=-4&b=2, ``params.pop("a")``."""
        from urllib.parse import parse_qsl
        said = [t.split("?", 1)[1] for t in self.sent if "?" in t and re.sub(r"^(?:\x00|https?://[^/]*)", "", t.split("?", 1)[0]) == path]
        names, want = sorted(k for k, _v in asked), {k: _said(_value_of(v)) for k, v in asked}
        full = [parse_qsl(q, keep_blank_values=True) for q in said if q and "\x00" not in q]
        if not any(sorted(k for k, _v in q) == names for q in full):
            return any(before == want and want not in after for before, after in ((
                {k: str(v) for k, v in _said(b).items()}, [{k: str(v) for k, v in _said(x).items()} for x in a]) for b, a in self.changed))
        return all(q and "\x00" not in q for q in said) and not any(
            {k: _said(_value_of(v)) for k, v in q} == want for q in full) and not any(isinstance(b, dict) and _said(b) == want for b in self.sent_bodies)

    def _another_body(self, body: dict) -> bool:
        """The same for a body: every one with these fields is known in full, and none has these values in them."""
        same = [b for b in (*self.sent_bodies, *self.bodies) if set(b) == set(body)]
        if any(_said(b) == _said(body) and _said(body) not in [_said(x) for x in after] for b, after in self.changed):
            return True
        return bool(same) and all(isinstance(b, dict) for b in same) and not any(_said(b) == _said(body) for b in same) and not self.open

    @property
    def _joins(self) -> bool:
        return "urljoin" in self.names

    def _body(self, body: Any) -> bool:
        """A body with values is looked at field by field in _unsent; here only what that leaves out: {}, "", null, true."""
        import json
        if body is None:
            return True
        for v in self.whole:
            try:
                if v[:1] in "{[" and json.loads(v) == body:
                    return True
            except ValueError:
                pass
        if isinstance(body, dict) and body and self._another_body(body):
            return False
        if body in ({}, []):
            return self.no_fields if body == {} else self.no_items
        if isinstance(body, dict) and not self.made and any(isinstance(b, dict) and set(b) == set(body) for b in self.bodies):
            return any(_said(b) == _said(body) for b in self.bodies)

        def leaves(v: Any) -> Any:
            for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
                yield from leaves(x) if isinstance(x, (dict, list)) and x else (x,)
        return all((type(v).__name__, v) in self.values if isinstance(v, bool) or v is None else (self.no_fields if v == {} else self.no_items) if v in ({}, [])
                   else self.has(str(v)) for v in leaves(body))


def _value_of(text: str) -> Any:
    return float(text) if re.fullmatch(r"-?\d+(?:\.\d+)?", text) else text


def _changed_bodies(tree: ast.Module) -> list[tuple[dict, list[dict]]]:
    """The dictionaries that a function writes out, gives a name and then changes, one statement after the other, with what they are
    where they are used: ``body = {"a": -4, "b": 2}; body.update(a=4); send(body)``. Whatever is not plain is left out."""
    out = []
    for f in (f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))):
        held: dict[str, tuple[dict, dict, list, bool]] = {}
        for st in f.body:
            t = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else None
            call = st.value if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) else None
            on = call.func.value if call is not None else t.value if isinstance(t, ast.Subscript) else st.targets[0].value if isinstance(st, ast.Delete) \
                and isinstance(st.targets[0], ast.Subscript) else None
            name = on.id if isinstance(on, ast.Name) else None
            try:
                if isinstance(t, ast.Name) and isinstance(st.value, ast.Dict):
                    first = ast.literal_eval(st.value)
                    held[t.id] = (dict(first), first, [], False)
                    out.append((held[t.id][0], held[t.id][2]))
                    continue
                if name in held:
                    first, now, uses, _c = held[name]
                    if isinstance(t, ast.Subscript):
                        now[ast.literal_eval(t.slice)] = ast.literal_eval(st.value)
                    elif isinstance(st, ast.Delete):
                        now.pop(ast.literal_eval(st.targets[0].slice), None)
                    elif call.func.attr == "pop":
                        now.pop(ast.literal_eval(call.args[0]), None)
                    elif call.func.attr == "update":
                        for a in call.args:
                            now.update(ast.literal_eval(a))
                        now.update({k.arg: ast.literal_eval(k.value) for k in call.keywords})
                    else:
                        raise ValueError(call.func.attr)
                    continue
            except (ValueError, TypeError, SyntaxError, IndexError):
                pass
            for n in {n.id for n in ast.walk(st) if isinstance(n, ast.Name)} & set(held):
                held[n][2].append(dict(held[n][1]))
                if n == name or n == getattr(t, "id", None):
                    held[n][2].append(dict(held[n][0]))                     # changed in a way that is not read: nothing is said of it
                    del held[n]
    return [(first, uses) for first, uses in out if uses and any(u != first for u in uses)]


def _said(v: Any) -> Any:
    """A JSON value as the checks compare it: true is no 1, and a number is its text (whether the test may send "5" is the review's)."""
    if isinstance(v, dict):
        return {str(k): _said(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_said(x) for x in v]
    return v if v is None or isinstance(v, bool) else f"{v:g}" if isinstance(v, float) else str(v)


def _segments(node: ast.AST) -> list[str | None]:
    """A text that is put together, in its order: what the test writes, and None for what it fills in."""
    if isinstance(node, ast.Constant):
        return [node.value.decode("utf-8", "replace") if isinstance(node.value, bytes) else node.value if isinstance(node.value, str) else None]
    form = r"%(?:\(\w*\))?[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]" if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) else \
        r"\{[^{}]*\}" if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" else None
    text = getattr(node, "left", None) if isinstance(node, ast.BinOp) else node.func.value if form else None
    if form and isinstance(text, ast.Constant) and isinstance(text.value, str):                # "/add?a={}&b={}".format(a, b), "/add?a=%d" % a
        pieces = [x for t in re.split(form, text.value) for x in (None, t)][1:]
        return [x for x in pieces if x != ""]
    parts = node.values if isinstance(node, ast.JoinedStr) else [node.left, node.right] if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) else None
    out: list[str | None] = []
    for x in (y for p in parts for y in _segments(p)) if parts is not None else [None]:
        if out and isinstance(out[-1], str) and isinstance(x, str):
            out[-1] += x
        else:
            out.append(x)
    return out


def _sends_the_bare_target(nodes: list[ast.AST]) -> bool:
    """Whether a call gets the address of the service with nothing after it: urlopen(BASE), Request(os.environ["ASMH_TARGET"])."""
    def is_target(x: ast.AST) -> bool:
        while isinstance(x, ast.JoinedStr) and len(x.values) == 1 or isinstance(x, ast.FormattedValue):
            x = x.values[0] if isinstance(x, ast.JoinedStr) else x.value
        return isinstance(x, (ast.Name, ast.Attribute)) and getattr(x, "id", getattr(x, "attr", None)) in named or not isinstance(x, (ast.Name, ast.Attribute, ast.Constant)) \
            and not isinstance(x, (ast.BinOp, ast.JoinedStr)) and any(isinstance(y, ast.Constant) and y.value == "ASMH_TARGET" for y in ast.walk(x)) \
            and not any(isinstance(y, (ast.BinOp, ast.JoinedStr)) for y in ast.walk(x))
    named: set = set()
    named = {getattr(t, "id", getattr(t, "attr", None)) for x in nodes if isinstance(x, ast.Assign) and is_target(x.value) for t in x.targets}
    return any(is_target(a) for x in nodes if isinstance(x, ast.Call) and call_name(x.func).split(".")[-1] not in ("getenv", "get", "urljoin", "urlsplit", "urlparse")
               or isinstance(x, ast.Call) and call_name(x.func) == "requests.get" for a in (*x.args, *(k.value for k in x.keywords)))


def _loops_cut_short(tree: ast.Module) -> list[str]:
    """V-TB-03: a loop over requests that does not reach the answer of each: it leaves some out, stops early, or only what the last turn
    left behind is asserted. A loop over range() waits for something, and what it asks is one request."""
    def own(body: list, kind: Any, before: tuple = ()) -> Any:                 # (statement, the statements before it in the loop)
        for i, x in enumerate(body):
            so_far = (*before, *body[:i])
            if isinstance(x, kind):
                yield x, so_far
            if not isinstance(x, (ast.For, ast.AsyncFor, ast.While, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for name in ("body", "orelse", "finalbody"):
                    yield from own(getattr(x, name, []), kind, so_far)
                for h in getattr(x, "handlers", []):
                    yield from own(h.body, kind, so_far)

    def names(nodes: Any, ctx: Any) -> set[str]:
        return {y.id for x in nodes for y in ast.walk(x) if isinstance(y, ast.Name) and isinstance(y.ctx, ctx)}

    asserts = lambda nodes: any(isinstance(y, ast.Assert) for x in nodes for y in ast.walk(x))                                       # noqa: E731
    out, whole = [], False
    for f in (f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))):
        for loop in (x for x in ast.walk(f) if isinstance(x, ast.For)):
            if any(isinstance(y, ast.Call) and call_name(y.func) in ("range", "count", "itertools.count") for y in ast.walk(loop.iter)):
                continue
            if not any(isinstance(y, ast.Call) and names([y], ast.Load) & names([loop.target], ast.Store) for x in loop.body for y in ast.walk(x)):
                continue                                                        # asks nothing with what it loops over
            line, known = f"the loop in line {loop.lineno}", len(out)
            if isinstance(loop.iter, ast.Subscript) and isinstance(loop.iter.slice, ast.Slice):
                out.append(f"{line} takes only a part of its list")
            if any(True for _ in own(loop.body, ast.Break)):
                out.append(f"{line} ends before its last request (break)")
            if any(not asserts(before) for _x, before in own(loop.body, ast.Continue)):
                out.append(f"{line} leaves requests out (continue)")
            left = names([x.targets[0] for x in loop.body if isinstance(x, ast.Assign) and any(isinstance(y, ast.Call) for y in ast.walk(x.value))], ast.Store) \
                - names(loop.body, ast.Load)
            after = [x for x in ast.walk(f) if isinstance(x, ast.Assert) and x.lineno > (loop.end_lineno or loop.lineno)]
            if left and not asserts(loop.body) and any(left & names([a.test], ast.Load) for a in after):
                out.append(f"after {line} only the answer to its last request is asserted")
            whole |= len(out) == known
    return [] if whole else out                                                 # another loop does it: one that waits first, say


def _requests_not_sent(when: str, then: str, tree: ast.Module, flow: Flow) -> list[str]:
    """V-TB-03: of the requests a When writes out, those the test does not send. When the Then speaks of every answer, a request that
    stands in the file but goes into no call whose answer is asserted is not enough."""
    asked = explicit_requests(when)
    if not asked:
        return []
    import json
    kept = _constants(tree)
    if re.search(r"\b(?:every|each|all|both)\b", then, re.I):
        kept &= flow.sent | flow.observed
    w = _Written(tree, lambda v: v is None or isinstance(v, bool) or v == "" or v in kept, flow.sent | flow.requests, flow.bodies)
    w.changed = _changed_bodies(tree)
    w.values |= {v for v in flow.sent if isinstance(v, (int, float)) and not isinstance(v, bool)}          # -3 * 100
    return [f"{m} {t}" + ("" if b is None else f" with the body {json.dumps(b)}") for m, t, b in asked if not w.sends(m, t, b)]


def analyse(record: Mapping, body: bytes, obligation: Mapping, compilation: Mapping | None = None, *,
            criteria_texts: Mapping, values: Iterable[str] | None = None, polarity: str | None = None,
            phase: int = 1, timing: Any = None) -> dict:
    """The deterministic CR-0024 checks of one protected test (results only). ``ok`` is True only when every applicable
    check passed; a check that cannot be applied says why and is never counted as passed. ``criteria_texts`` (required,
    cold review 4 N4-04): the approved criteria's given/when/then, routed with as at every other gate."""
    checks: dict[str, dict] = {}
    from asmh.req.api import named_statuses, output_capacities
    crit = dict(criteria_texts or {}).get(record.get("criterion"))
    crit = crit if isinstance(crit, Mapping) else {}
    then = str(crit.get("then") or "")
    caps = output_capacities(then, " ".join(str(v) for v in crit.values()))
    if is_testhost(record):                     # S2.7.4: the body is data, judged by its own reader
        checks = analyse_checks(body, obligation, compilation, values=values,
                                negative=polarity is not None and str(polarity).upper() in NEGATIVE_POLARITIES, then=then)
        return _with_route(checks, record, obligation, compilation, criteria_texts, phase, timing, caps)
    try:
        tree = ast.parse(body.decode("utf-8"))
        ast.unparse(tree)                                         # a number of more than 4,300 digits (0xfff...) cannot be written out
    except (SyntaxError, UnicodeDecodeError, ValueError) as e:
        return {"version": ANALYSIS_VERSION, "ok": False,
                "checks": {"parse": {"ok": False, "detail": f"the test body does not parse ({type(e).__name__})"}}}
    fns = _test_functions(tree)
    helpers = _helpers(tree)
    states = [n for n in named_statuses(then, " ".join(str(v) for v in crit.values())) if n[0] in "45"]
    ends = [e for e in _class_ends(states) if str(int(e) + 1) not in map(str, values or ())]      # "below 500" states 499
    flow = Flow(tree, helpers, negated=bool(_NEGATED.search(then)), bounded=bool(_BOUND.search(then)),
                choice=bool(re.search(r"\b(?:or|either|one of|any of)\b", then, re.I)), wanted=[*map(str, values or ()), *ends],
                ordered=bool(_ORDERED.search(then)), given=str(crit.get("given") or ""), inclusive=_inclusive_limits(then, ends),
                any_case=bool(re.search(r"\bcase\b|capital|upper|lower", " ".join(str(v) for v in crit.values()), re.I)))
    missing = [f.name for f in fns if f.name not in flow.checked and not _real_assertions(f, helpers)]
    checks["assertion"] = {"ok": bool(fns) and not missing,
                           "detail": "no test function" if not fns else
                           f"test functions without an assertion on observed output: {missing}" if missing else ""}
    text = _literals(tree)
    ops = operation_names(obligation, compilation)
    # a criterion about a path the product does not serve ("GET /time ... 404") names its operation itself
    ops += [p for p in dict.fromkeys(re.findall(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s?#<{\"'`,;]*)", str(crit.get("when") or "")))
            if p not in ops]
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
        disk = record.get("disk") or {}
        if disk.get("start") == "empty" and _FILES_ON_DISK.search(then):   # "contains 0 files": the controller counts them, not the body
            extra += f" {len(disk.get('created') or ())}"
        names = [str(k) for k in ((record.get("launch") or {}).get("settings") or {})]
        miss = [str(v) for v in values if not value_present(str(v), flow, extra, names)]
        if ends:
            miss = [v for v in miss if v != "599"]                          # no status is above it
        if ends and not _negative(tree, states):                             # any status of a class: both of its ends, or one of it
            miss += [v for v in ends if v not in miss and not value_present(v, flow)]
        hint = f"; not followed: {', '.join(flow.unfollowed[:3])}: call the function by its name, or assert in the test itself" \
            if miss and flow.unfollowed else ""
        hint += f"; {'; '.join(flow.loose[:3])}" if miss and flow.loose else ""
        # V-UA-06: what the file asserts through a shape nobody can follow is no proof that it asserts nothing: the review decides
        unread = _for_the_review(miss, tree, flow)
        miss = [] if unread else miss
        elsewhere = other_request(then, " ".join(str(crit.get(k) or "") for k in ("given", "when")), flow)
        checks["values"] = {"ok": not miss and not elsewhere, "detail": f"the test asserts that status for another request: {elsewhere}: send it with the id "
                            "the test got when it created the entry, and assert its status" if elsewhere and not miss else f"criterion values not in the test: {miss}: assert each of them, equal, on the "
                            "candidate's answer in every run of the test (a comment, an unused literal, one side of an `or`, one of several "
                            f"allowed values, a check in a branch that depends on the answer or whose failure is caught do not count){hint}"
                            if miss else unread}
        sent = _unsent(str(crit.get("when") or ""), tree, flow, extra)
        left = _requests_not_sent(str(crit.get("when") or ""), then, tree, flow)
        many = len(explicit_requests(str(crit.get("when") or ""))) > 1 and re.search(r"\b(?:every|each|all|both|any|none|no)\b", then, re.I)
        cut = _loops_cut_short(tree) if many and not sent and not left else []
        checks["request"] = {"ok": not sent and not left and not cut, "detail": f"the When's request values are not in the request whose answer the test asserts: {sent}: send the "
                             "request the criterion states, with these fields and values" if sent else
                             f"requests of the When that the test does not send: {left}: send each of them as the criterion writes it, and assert its answer" if left else
                             f"not the answer to every request of the When is asserted: {'; '.join(cut)}: assert each answer inside the loop" if cut else ""}
    if polarity is not None and str(polarity).upper() in NEGATIVE_POLARITIES:
        # what the values check followed counts too, however the test writes it: (s, b) == (400, {...}), a client class, all(...)
        followed = {str(v) for v in flow.observed if type(v) is int and _error_status(v, frozenset(states))}
        neg = bool(followed) or _negative(tree, states)
        unread = "" if neg else _for_the_review(states, tree, flow)
        neg = neg or bool(unread)
        checks["negative_case"] = {"ok": neg, "detail": unread if neg else
                                   f"criterion polarity {polarity}: no assertion of an error or refusal"
                                   + (f" (the status {' or '.join(states)}, compared with == or in)" if states else "")}
    else:
        checks["negative_case"] = {"ok": None, "detail": "not applicable"}
    return _with_route(checks, record, obligation, compilation, criteria_texts, phase, timing, caps)


def _with_route(checks: dict[str, dict], record: Mapping, obligation: Mapping, compilation: Mapping | None,
                criteria_texts: Mapping, phase: int, timing: Any, caps: list) -> dict:
    from asmh.verify.capabilities import route_problem_for_test
    checks["capacity"] = {"ok": None, "detail": "not applicable" if not caps else "decided by running the test (null_candidate_runs)"}
    why = route_problem_for_test(record, obligation, compilation or {}, criteria_texts=criteria_texts, phase=phase, timing=timing)
    checks["route"] = {"ok": why is None, "detail": why or ""}
    applicable = [c["ok"] for c in checks.values() if c["ok"] is not None]
    # V-WA-01: a check that passed with a question passed only for a person who answers it; a rule must send the test back
    open_ = [f"{k}: {c['detail']}" for k, c in checks.items() if c["ok"] and str(c["detail"]).startswith(_QUESTION)]
    return {"version": ANALYSIS_VERSION, "ok": bool(applicable) and all(applicable), "checks": checks, "review": open_, "capacities": caps}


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
                        pythonpath: Iterable[str] = (".",), capacities: Iterable[Mapping] = ()) -> dict:
    """Run the test against the controller's NULL candidates (module doc) through ``executor``:
    ``{"version", "status": OK | VACUOUS | UNAVAILABLE | INAPPLICABLE, "passed_on": [...], "runs": {name: outcome},
    "detail"}``. UNAVAILABLE and INAPPLICABLE are never an OK. ``capacities``: the bounds the criterion puts on an output (the
    analysis' ``capacities``); the test is then also run against the reference servers (asmh/verify/reference_run.py), and the result
    has ``bounds``, one entry each, and ``review``, the questions that are left for a person."""
    from asmh.verify.service import (ExecutorUnavailable, _canary_outcome, _suite_outcome, canary_source,
                                     declared_tests, expected_test_ids)
    import secrets
    if is_testhost(record):
        return _with_bounds(null_library_runs(body), [dict(c) for c in capacities], body)
    black = record.get("mode") == "BLACK_BOX"
    mods = [] if black else candidate_modules(body)
    caps = [dict(c) for c in capacities]
    bounds: dict[str, Any] = _bounds(caps, None, None) if not black else {"capacities": caps} if caps else {}
    if not black and not mods:
        return {"version": ANALYSIS_VERSION, "status": "INAPPLICABLE", "passed_on": [], "runs": {},
                "detail": "the IN_PROCESS test imports no candidate module", **_bounds(caps, None, None)}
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
            runs[name] = o = _ran(o, _c)
            if o == "PASS":
                passed.append(name)
        if caps and black and not passed and not any(str(v).startswith("UNAVAILABLE") for v in runs.values()):
            nonce = secrets.token_hex(8)

            def against(name: str, config: Mapping[str, Any]) -> tuple[str, set[str], str]:
                ws = base / f"reference-{len(list(base.iterdir()))}"
                ws.mkdir()
                (ws / "reference_server.py").write_text(server_source({**config, "nonce": nonce}), encoding="utf-8")
                for p in (ws, *ws.iterdir()):
                    p.chmod(0o755)
                res = executor.blackbox(ws, ["python", "-I", "/ws/reference_server.py", str(int(port))], int(port), prot, ["/protected/test_null.py"],
                                        int(timeout_s), **({"launch_env": dict(launch_env)} if launch_env else {}))
                o, _c, _d = _suite_outcome(res, declared_tests(src), expected=expected)
                stops = re.findall(r"test_null\.py:(\d+): (\w+)", res.junit or "")
                return "TIMEOUT" if _c == "TIMEOUT" else _ran(o, _c), set(re.findall(rf"{nonce} ([A-Z0-9]+)", res.log_tail)), "line {} ({})".format(*stops[-1]) if stops else ""
            try:
                bounds = _bounds(caps, ast.parse(src), against)
            except (ExecutorUnavailable, OSError) as e:
                runs["reference"] = f"UNAVAILABLE: {type(e).__name__}"
            else:
                passed += [f"server_without_the_bound ({b['text']})" for b in bounds["bounds"] if b["status"] == BLIND]
    finally:
        workdirs.remove_tree(base)
    unavailable = [k for k, v in runs.items() if str(v).startswith("UNAVAILABLE")]
    status = "VACUOUS" if passed else "UNAVAILABLE" if unavailable or not runs else "OK"
    return {"version": ANALYSIS_VERSION, "status": status, "passed_on": passed, "runs": runs,
            **bounds,
            "detail": "; ".join(b["detail"] for b in bounds.get("bounds", ()) if b["status"] == BLIND) or
                      f"the test PASSES against null candidates {passed}: it passes regardless of the candidate's "
                      "behaviour" if passed else f"null runs {unavailable} gave no result" if unavailable else ""}


def _ran(outcome: str, code: str | None) -> str:
    """PASS and FAIL are what a test says of a candidate of the controller. Anything else (its server never came up, a report that does
    not bind, a disk nobody could look at) says nothing: UNAVAILABLE, never the failure that a test must show there."""
    return outcome if outcome in ("PASS", "FAIL") and code != "SERVICE_NOT_READY" else f"UNAVAILABLE: {code or outcome}"


def _with_bounds(result: dict, caps: list[dict], body: bytes) -> dict:
    """The same for a test that is data: no server of ours speaks its library or command, so each bound is a question."""
    if not caps or result["status"] == "UNAVAILABLE":
        return result
    return {**result, **_bounds(caps, None, None, bounds_asked(body, caps))}


def _bounds(caps: list[dict], tree: ast.Module | None, run: Any, read: list[dict] | None = None) -> dict[str, Any]:
    """What a result says of the bounds of the criterion: {} when it has none, so that a result is as it always was."""
    if not caps:
        return {}
    bounds, runs = reference_runs(caps, tree, run) if read is None else (read, {})
    return {"capacities": caps, "bounds": bounds, "reference_runs": runs,
            "review": [f"capacity: {_QUESTION}: {b['detail']}" for b in bounds if b["status"] == OPEN]}


def vacuity_verdict(record: Mapping, vacuity: Mapping | None, body: bytes | None = None, *,
                    analysis: Mapping | None = None) -> tuple[bool, str]:
    """CP19-02: whether a protected test's vacuity is VERIFIED (the operator's and the qualification packet's one rule).
    ``vacuity`` is what the store recorded (``review_facts()["vacuity"]``) or None. NOT_RUN (nothing recorded, or a
    result for another body), UNAVAILABLE and VACUOUS are refusals whatever the test's disk expectation; INAPPLICABLE
    only for the reasons in ``VALID_INAPPLICABLE`` and only for an IN_PROCESS test; OK passes. A result of an older
    analysis version than this one is NOT_RUN (re-run it). ``analysis``: the recorded analysis; a result that was not run for the
    bounds it found in the criterion is NOT_RUN."""
    if not vacuity:
        return False, "NOT_RUN: no vacuity result is recorded for this test"
    if body is not None and vacuity.get("body_digest") not in (None, bytes_digest(body)):
        return False, "NOT_RUN: the recorded vacuity result is for another test body"
    if vacuity.get("version") != ANALYSIS_VERSION:
        return False, f"NOT_RUN: vacuity result of {vacuity.get('version')!r}, current is {ANALYSIS_VERSION}"
    if list(vacuity.get("capacities") or ()) != list((analysis or {}).get("capacities") or vacuity.get("capacities") or ()):
        return False, "NOT_RUN: the recorded vacuity result is not for the bounds of this criterion"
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
