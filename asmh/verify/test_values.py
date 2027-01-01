"""Which explicit values of a criterion a protected test really asserts (CR-0024 ``values``; E2E-01, E2E-02, V-PB-01, V-PB-04).

:class:`Flow` follows every assertion of a parsed test file back to what it is made of, the way Python would run it: through
names, tables of cases, parametrised arguments, fixtures (also those that return a function), functions (of the module, of a
class of the file, nested, lambdas), objects of classes of the file, and globals. Nothing is executed and no model is asked.

A value counts when the test FAILS on an answer without it. So these give nothing: a comment or a name; an unused literal or one
compared with another literal; its type, its length or the key it stands under; one branch of an ``or``; one of several members of ``in (...)``, unless the criterion itself allows one of
several; an ordering (``>=``) or a wide tolerance, unless the criterion states a bound; the default of a ``get`` and other literals
that stand in for a missing answer; code that never runs; a check that runs only when the answer already is as expected; a check
whose failure is caught (unless a loop of attempts lets the last one through); an expected value the test took from the answer; a
skipped test. A shape that cannot be followed is named in ``unfollowed``, a comparison that lets a wrong answer pass in ``loose``, so
that the author is told what to write differently."""
from __future__ import annotations

import ast
import itertools
import math
import re
from typing import Any, Iterable, Mapping

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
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
QUESTION = "not read, for the review of the test"                    # how the detail of a check starts that leaves something to a person
_UNKNOWN = "\x00"                                                   # the part of a string that is known only at run time
_BUILTINS = frozenset(dir(__import__("builtins")))
_CASES = ("lower", "upper", "casefold", "title", "capitalize", "swapcase")
_KEYS, _VALUES = "keys", "values"                                    # of an index path: only this part of a dictionary
_NOTED = ("guard", "loop")                                           # why a list was filled, not what is in it
_CATCHES_FAILURE = frozenset({"AssertionError", "Exception", "BaseException"})
_SKIPS = frozenset({"skip", "skipif", "xfail", "skipIf", "skipUnless", "expectedFailure"})
_FLIP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is,
         ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt}
Credit = tuple[frozenset, frozenset]                                 # (values compared with the answer, values only sent)
NOTHING: Credit = (frozenset(), frozenset())


def call_name(f: ast.AST) -> str:
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def constant_of(e: ast.AST, outer: Mapping[str, Any]) -> Any:
    """The constant an expression carries (literals, tuples of them, HTTPStatus members, -n, bound names), or None."""
    if isinstance(e, ast.Constant):
        return e.value
    if isinstance(e, ast.Name) and e.id in outer:
        return outer[e.id]
    if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
        vs = [constant_of(x, outer) for x in e.elts]
        return tuple(vs) if vs and all(v is not None for v in vs) else None
    if isinstance(e, ast.Attribute) and e.attr == "value" and isinstance(e.value, ast.Attribute) and e.value.attr.isupper():
        return constant_of(e.value, outer)                                  # HTTPStatus.NOT_FOUND.value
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


def together(credits: Iterable[Credit]) -> Credit:
    """Every one of these checks must hold."""
    a: set = set()
    b: set = set()
    for x, y in credits:
        a |= x
        b |= y
    return frozenset(a), frozenset(b)


def either(credits: Iterable[Credit]) -> Credit:
    """One of these is enough: only what each of them checks is sure."""
    cs = list(credits)
    return (frozenset.intersection(*(c[0] for c in cs)), frozenset.intersection(*(c[1] for c in cs))) if cs else NOTHING


def _fails(st: ast.AST) -> bool:
    """A statement that always fails the test."""
    if isinstance(st, ast.Raise):
        return True
    if isinstance(st, ast.Assert):
        return isinstance(st.test, ast.Constant) and not st.test.value
    return isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and call_name(st.value.func) == "fail"


def _failing(body: Iterable[ast.AST]) -> bool:
    return any(_fails(st) for st in body)


def _small(e: ast.AST, env: Mapping[str, int]) -> int | None:
    """A whole number made of constants, names (also ``self.tries``) of ``env`` and + and -, or None."""
    if isinstance(e, ast.Constant):
        return e.value if type(e.value) is int else None
    if isinstance(e, (ast.Name, ast.Attribute)):
        return env.get(ast.unparse(e))
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Sub)):
        a, b = _small(e.left, env), _small(e.right, env)
        return None if a is None or b is None else a + b if isinstance(e.op, ast.Add) else a - b
    return None


def _on_the_last(loop: ast.AST, test: ast.AST) -> bool:
    """``if n == tries - 1`` in ``for n in range(tries)``: true on the last round (V-UA-06: ``n == 3`` of range(3) never is). Names
    other than the loop's stand for any number: both sides must agree for two of them."""
    it = getattr(loop, "iter", None)
    if not (isinstance(it, ast.Call) and call_name(it.func) == "range" and 0 < len(it.args) < 3 and isinstance(loop.target, ast.Name)
            and isinstance(test, ast.Compare) and len(test.ops) == 1):
        return False
    names = {ast.unparse(n) for e in (*it.args, test) for n in ast.walk(e) if isinstance(n, (ast.Name, ast.Attribute))} - {loop.target.id}
    for some in (7, 12):
        env = dict.fromkeys(names, some)
        end = _small(it.args[-1], env)
        if end is None:
            return False
        a, b = (_small(x, {**env, loop.target.id: end - 1}) for x in (test.left, test.comparators[0]))
        if a is None or b is None or not {ast.Eq: a == b, ast.GtE: a >= b, ast.Gt: a > b, ast.LtE: a <= b, ast.Lt: a < b}.get(type(test.ops[0]), False):
            return False
    return True


def _kept_failure(test: ast.AST, loop: ast.AST, t: ast.Try, before: Iterable[ast.stmt], between: Iterable[ast.stmt] = ()) -> bool:
    """Whether a condition after the loop is true when no attempt passed: ``last``, ``last is not None`` (each handler keeps the
    error in it and nothing else sets it), ``not ok`` (False before the loop, True only after the checks of the ``try``)."""
    def puts(body: Iterable[ast.AST], name: str) -> list[ast.AST]:
        out = []
        for x in (x for st in body for x in [st, *_own_nodes(st)] if isinstance(x, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))):
            for g in x.targets if isinstance(x, ast.Assign) else [x.target]:
                each = zip(g.elts, x.value.elts) if isinstance(g, ast.Tuple) and isinstance(x.value, ast.Tuple) and len(g.elts) == len(x.value.elts) \
                    else [(g, x.value)]                                     # ok, last = False, None
                out += [v for t, v in each if any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(t))]
        return out + [x for st in body for x in [st, *_own_nodes(st)] if isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
                      and x.func.attr in _ADDS and ast.unparse(x.func.value) == name]      # errors.append(e)
    off = False
    while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test, off = test.operand, not off
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.comparators[0], ast.Constant):
        c, op = test.comparators[0].value, type(test.ops[0])
        if c is None or c is False:
            off ^= op in (ast.Is, ast.Eq)
        elif c is not True or op not in (ast.Is, ast.Eq, ast.IsNot, ast.NotEq):
            return False
        else:
            off ^= op in (ast.IsNot, ast.NotEq)
        test = test.left
    if not isinstance(test, ast.Name) or puts(between, test.id):
        return False
    here = puts([loop], test.id)
    if off:
        first = puts(before, test.id)
        good = puts([*t.body[1:], *t.orelse], test.id)
        return bool(first) and isinstance(first[-1], ast.Constant) and not first[-1].value and len(here) == len(good) > 0
    kept = [puts(h.body, test.id) for h in t.handlers]
    return all(k and not (isinstance(k[-1], ast.Constant) and not k[-1].value) for k in kept) and len(here) == sum(map(len, kept))


def _attempt(loop: ast.AST, after: Iterable[ast.stmt], before: Iterable[ast.stmt] = ()) -> ast.Try | None:
    """V-SAA-01: the ``try`` of a loop of attempts that ends only when its body passed whole, or fails the test: ``for _ in
    range(5): try: return check() except AssertionError as e: last = e`` then ``raise last``; or the last attempt raises."""
    if len(tries := [x for x in loop.body if isinstance(x, ast.Try)]) != 1:
        return None
    t = tries[0]
    rest = [*t.orelse, *loop.body[loop.body.index(t) + 1:]]

    def leaves(body: Iterable[ast.stmt]) -> bool:                           # it goes on out of the loop, without a failure
        return any(isinstance(x, (ast.Return, ast.Break)) for st in body for x in [st, *_own_nodes(st)])
    if any(leaves(h.body) for h in t.handlers) or leaves(t.finalbody) or leaves(loop.body[:loop.body.index(t)]):
        return None
    if leaves(rest) and any(not _fails(h.body[-1]) and not isinstance(h.body[-1], ast.Continue) for h in t.handlers) and not leaves(t.orelse):
        return None                                                         # a caught failure reaches the return after the try
    direct = [*t.body, *t.orelse, *(rest if not leaves(t.body) else ())]
    if not any(isinstance(x, (ast.Return, ast.Break)) for x in direct):
        return None                                                         # nothing says that the first pass ends it
    endless = isinstance(loop, ast.While) and isinstance(loop.test, ast.Constant) and bool(loop.test.value)
    breaks = any(isinstance(x, ast.Break) for x in direct)
    last = any(isinstance(x, ast.If) and _failing(x.body) and _on_the_last(loop, x.test) for h in t.handlers for x in h.body)
    ends = next((st for st in after if not isinstance(st, (ast.Assign, ast.Expr)) or _fails(st)), None)
    between = [*itertools.takewhile(lambda st: st is not ends, after)]
    kept = isinstance(ends, ast.If) and _failing(ends.body) and _kept_failure(ends.test, loop, t, before, between) or isinstance(ends, ast.Assert) \
        and _kept_failure(ast.UnaryOp(ast.Not(), ends.test), loop, t, before, between)
    spent = _failing(loop.orelse) or kept or not breaks and (ends is not None and _fails(ends) or last)
    return t if endless or spent or breaks and last and isinstance(loop, (ast.For, ast.AsyncFor)) else None


def _collected(cls: ast.ClassDef, method: ast.AST) -> bool:
    """Whether a method fails on what another method of its class collected in ``self``: ``assert not self.errors``."""
    asked = {n.attr for x in _own_nodes(method) if isinstance(x, (ast.Assert, ast.If)) and (isinstance(x, ast.Assert) or _failing(x.body))
             for n in ast.walk(x.test) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"}
    return any(isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in _ADDS and isinstance(x.func.value, ast.Attribute)
               and x.func.value.attr in asked                               # self.bad += a != b, self.ok = self.ok and a == b
               or m.name != "__init__" and isinstance(x, (ast.Assign, ast.AugAssign)) and any(
                   isinstance(t, ast.Attribute) and t.attr in asked for t in (x.targets if isinstance(x, ast.Assign) else [x.target])) for m in cls.body if isinstance(m, _FUNCTIONS) and m is not method for x in _own_nodes(m))


def _own_nodes(node: ast.AST) -> Iterable[ast.AST]:
    """The nodes of a function (or module) body without those of the functions and classes defined in it."""
    todo = list(ast.iter_child_nodes(node))
    while todo:
        x = todo.pop()
        yield x
        if not isinstance(x, (*_FUNCTIONS, ast.ClassDef)):
            todo += list(ast.iter_child_nodes(x))


def tests_of(tree: ast.Module) -> list[tuple[ast.AST, ast.ClassDef | None]]:
    """The tests pytest collects from a file, with their class: ``test*`` of the module, of ``Test*`` classes and of every
    ``unittest.TestCase`` class, whatever its name."""
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}

    def case(c: ast.ClassDef, deep: int = 0) -> bool:
        return any(call_name(b).endswith("TestCase") or deep < 5 and call_name(b) in classes and classes[call_name(b)] is not c
                   and case(classes[call_name(b)], deep + 1) for b in c.bases)
    out = []
    for n in tree.body:
        if isinstance(n, _FUNCTIONS) and n.name.startswith("test"):
            out.append((n, None))
        elif isinstance(n, ast.ClassDef) and (n.name.startswith("Test") or case(n)):
            out += [(b, n) for b in n.body if isinstance(b, _FUNCTIONS) and b.name.startswith("test")]
    return out


def _names(h: ast.AST) -> set[str]:
    a = h.args
    return {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x is not None}


def _calls_in(body: Iterable[ast.AST]) -> list[ast.Call]:
    return [x for st in body for x in ast.walk(st) if isinstance(x, ast.Call)]


def _marks(f: ast.AST) -> set[str]:
    return {call_name(d.func if isinstance(d, ast.Call) else d) for d in getattr(f, "decorator_list", ())}


def _fixture_params(h: ast.AST) -> ast.AST | None:
    for d in getattr(h, "decorator_list", ()):
        for k in d.keywords if isinstance(d, ast.Call) and call_name(d.func) == "fixture" else ():
            if k.arg == "params":
                return k.value
    return None


def _any(p: ast.AST) -> bool:
    """A pattern of a ``match`` that everything has: ``_``, ``other``, ``(status, body)``."""
    return isinstance(p, ast.MatchAs) and (p.pattern is None or _any(p.pattern)) or isinstance(p, ast.MatchSequence) and all(
        isinstance(x, ast.MatchStar) or _any(x) for x in p.patterns)


def _shows_order(c: ast.Compare) -> bool:
    """``texts.index("apple") < texts.index("pear")``, ``texts == sorted(texts)``."""
    if len(c.ops) != 1:
        return False
    a, b = c.left, c.comparators[0]
    if isinstance(c.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
        return all(isinstance(x, ast.Call) and call_name(x.func) in ("index", "find") for x in (a, b))
    return isinstance(c.ops[0], ast.Eq) and any(isinstance(y, ast.Call) and call_name(y.func) in ("sorted", "list") and y.args
                                                and ast.unparse(x) in ast.unparse(y.args[0]) for x, y in ((a, b), (b, a)))


def _turned(st: ast.AST) -> set[str]:
    """The lists that a statement puts into another order: ``t.reverse()``, ``t = t[::-1]``, ``t = list(reversed(t))``."""
    if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) and isinstance(st.value.func.value, ast.Name):
        return {st.value.func.value.id} if st.value.func.attr in ("reverse", "sort") else set()
    if not isinstance(st, ast.Assign) or not any(_other_order(x) for x in ast.walk(st.value)):
        return set()
    return {t.id for t in st.targets if isinstance(t, ast.Name)}


def _other_order(x: ast.AST) -> bool:
    return isinstance(x, ast.Call) and call_name(x.func) in ("reversed", "sorted") or isinstance(x, ast.Slice) and ast.unparse(x).endswith(":-1")


class Scope:
    """The names of one function call (or of the module): name -> [(expression, index path, scope it is read in, mode)]."""

    def __init__(self, node: ast.AST | None, parent: "Scope | None", depth: int = 0):
        self.parent, self.depth, self.defs, self.caught = parent, depth, {}, set()
        self.sets: dict[str, list[tuple[int, int]]] = {}                  # name -> lines of the statements that always set it anew
        self.loops: list[tuple[int, int]] = []
        self.updates: dict[str, list[tuple[ast.AST, Scope]]] = {}         # name -> what was written over its entries
        self.placed: dict[tuple[int, int], int] = {}                      # what a called function put here: the line of the call
        self.apart: set[str] = set()                                      # lists that only a thread fills: its failure is not raised
        self.sorted: set[str] = set()                                     # lists the test puts in order itself
        self.slots: dict[int, ast.AST] = {}                               # {key: value} of name[key] = value -> the value
        if node is not None:
            self._collect(node)
            self._always(getattr(node, "body", ()))
            for name in self.defs:
                self._listed(name)

    def _listed(self, name: str) -> None:
        """``out = [None] * 3; out[i] = answer``: an entry of a list, not of a dictionary with the key i."""
        rows = self.defs[name]
        if any(isinstance(e, (ast.List, ast.ListComp)) or isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mult)
               and isinstance(e.left, ast.List) for e, i, _s, m in rows if not i and not m):
            for n, (e, i, s, m) in enumerate(rows):
                if id(e) in self.slots:
                    rows[n] = (self.slots[id(e)], i, s, m)
                    self.placed[(id(rows[n][0]), id(s))] = self.placed.get((id(e), id(s)), 0)

    def add(self, name: str, expr: ast.AST, idx: tuple = (), scope: "Scope | None" = None, mode: str = "") -> None:
        self.defs.setdefault(name, []).append((expr, idx, scope or self, mode))

    def bind(self, target: ast.AST, expr: ast.AST, idx: tuple = (), scope: "Scope | None" = None) -> None:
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
                if isinstance(target, ast.Subscript) and not idx and not (
                        isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, int)):
                    entry = ast.copy_location(ast.Dict([target.slice], [expr]), expr)
                    self.slots[id(entry)] = expr
                    self.add(base.id, entry, (), scope)
                    self.updates.setdefault(base.id, []).append((ast.Dict([target.slice], [expr]), scope or self))
                    return
                self.add(base.id, expr, idx, scope)
                if isinstance(target, ast.Subscript):
                    self.add(base.id, target.slice, (), scope)

    def _always(self, body: Any) -> None:
        for st in body if isinstance(body, list) else ():
            if isinstance(st, (ast.With, ast.AsyncWith)):
                self._always(st.body)
            elif isinstance(st, ast.Assign) or isinstance(st, ast.AnnAssign) and st.value is not None:
                for t in (t for x in (st.targets if isinstance(st, ast.Assign) else [st.target]) for t in getattr(x, "elts", [x])):
                    if isinstance(t, ast.Name):
                        self.sets.setdefault(t.id, []).append((st.lineno, st.end_lineno or st.lineno))

    def reaching(self, name: str, use: ast.AST) -> list:
        """The definitions of a name of this scope that can hold where ``use`` stands in it: none that a later statement
        always replaces, and none that comes after the use (unless a loop goes back)."""
        line = getattr(use, "lineno", 0)
        first = max((a for a, b in self.sets.get(name, ()) if b < line), default=0)

        def holds(e: ast.AST, s: "Scope") -> bool:
            at = getattr(e, "lineno", 0) if s is self else self.placed.get((id(e), id(s)), 0)
            return at >= first and (at <= line or any(a <= line <= b and a <= at <= b for a, b in self.loops))
        return [d for d in self.defs.get(name, ()) if holds(d[0], d[2])] if line else self.defs.get(name, [])

    def _collect(self, node: ast.AST) -> None:
        for x in _own_nodes(node):
            if isinstance(x, (ast.For, ast.AsyncFor, ast.While)):
                self.loops.append((x.lineno, x.end_lineno or x.lineno))
            if isinstance(x, (*_FUNCTIONS, ast.ClassDef)):
                self.add(x.name, x)
            elif isinstance(x, ast.Assign):
                for t in x.targets:
                    self.bind(t, x.value)
            elif isinstance(x, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and x.value is not None:
                self.bind(x.target, x.value)
            elif isinstance(x, (ast.For, ast.AsyncFor, ast.comprehension)):
                self.bind(x.target, x.iter, (None,))                      # None: any element of the iterable
                self._filled(getattr(x, "body", ()), x.iter, "loop")
            elif isinstance(x, ast.If):
                self._filled(x.body, x.test, "guard")
                self.sorted |= {n.id for n in ast.walk(x.test) if isinstance(n, ast.Name)} & {
                    n for st in (*x.body, *x.orelse) for n in _turned(st)}  # if texts[0] != "apple": texts.reverse()
            elif isinstance(x, ast.Match):                                  # case (200, body): what a name of a pattern holds
                for n in (n for c in x.cases for n in ast.walk(c.pattern)):
                    if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                        self.add(n.name, x.subject)
            elif isinstance(x, ast.withitem) and x.optional_vars is not None:
                self.bind(x.optional_vars, x.context_expr)
            elif isinstance(x, (ast.With, ast.AsyncWith)):                # with raises(...) as e: <the call>
                for i in x.items:
                    if isinstance(i.optional_vars, ast.Name) and isinstance(i.context_expr, ast.Call) \
                            and call_name(i.context_expr.func).startswith(("raises", "assertRaises")):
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
                if isinstance(base, ast.Name) and x.value.func.attr == "sort":
                    self.sorted.add(base.id)
                if isinstance(base, ast.Name):                            # seen.append(v); conn.request("GET", "/notes")
                    if x.value.func.attr == "setdefault" and len(x.value.args) == 2:      # answer.setdefault("f", 212.0)
                        self.updates.setdefault(base.id, []).append((ast.copy_location(ast.Dict(x.value.args[:1], x.value.args[1:]), x), self))
                    if x.value.func.attr == "update":                     # want.update(answer); want.update(id=answer["id"])
                        named = [k for k in x.value.keywords if k.arg]
                        put = [*x.value.args, *([ast.copy_location(ast.Dict([ast.Constant(k.arg) for k in named], [k.value for k in named]), x)]
                                                if named else [])]
                        self.updates.setdefault(base.id, []).extend((a, self) for a in put)
                        for a in put:
                            self.add(base.id, a)
                        continue
                    for a in [*x.value.args, *(k.value for k in x.value.keywords)]:
                        self.add(base.id, a, mode="" if x.value.func.attr in _ADDS else "sent")

    def _filled(self, body: Iterable[ast.AST], why: ast.AST, mode: str) -> None:
        """errors.append(...) or errors += [...] under a condition or in a loop: remember which."""
        for st in body:
            if isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                self.add(st.target.id, why, mode=mode)
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) \
                    and isinstance(st.value.func.value, ast.Name) and st.value.func.attr in _ADDS:
                self.add(st.value.func.value.id, why, mode=mode)

    def find(self, name: str) -> tuple["Scope", list] | None:
        s: Scope | None = self
        while s is not None:
            if name in s.defs or name in s.caught:
                return s, s.defs.get(name, [])
            s = s.parent
        return None

    def fields(self) -> dict[str, list]:
        """The attributes of ``self`` seen from here."""
        out: dict[str, list] = {}
        s: Scope | None = self
        while s is not None:
            for k, v in s.defs.items():
                if k.startswith("."):
                    out.setdefault(k, v)
            s = s.parent
        return out


class Flow:
    """See the module text. ``observed``: the literals the test compares with the candidate's answer; ``sent``: those that only
    went into the calls whose answer it asserts. ``negated``/``bounded``: the criterion states what must not be there, or a
    limit; ``choice``: it allows one of several values; ``wanted``: the criterion's own values; ``inclusive``: those of its limits that a right
    answer may have itself ("400 to 499"), so that a test which excludes them refuses a right product."""
    BUDGET = 60000                                                         # steps; when they are spent, values are not found

    def __init__(self, tree: ast.Module, helpers: Mapping[str, ast.AST], *, negated: bool = False, bounded: bool = False,
                 choice: bool = False, wanted: Iterable[str] = (), ordered: bool = False, given: str = "", inclusive: Iterable[float] = (),
                 any_case: bool = False):
        self.any_case = any_case                                            # the criterion speaks of upper or lower case itself
        self.helpers, self.negated, self.bounded, self.choice, self.steps = helpers, negated, bounded, choice, 0
        self.wanted = {str(v).strip().strip("'\"").lower() for v in wanted}
        self.wanted_numbers, self.inclusive = numbers(self.wanted), {float(n) for n in inclusive}
        self.stated_order = ordered
        self.ordered = ordered and not any(_shows_order(x) for x in ast.walk(tree) if isinstance(x, ast.Compare))      # stated, and not shown yet
        self.given = {v for v in self.wanted if _names_text(v, [given])}    # its values that the Given made: they go in with a request
        self.printed = [str(c.value) for x in ast.walk(tree) if isinstance(x, ast.Call) and call_name(x.func) in ("print", "write", "echo")
                        for c in ast.walk(x) if isinstance(c, ast.Constant)]
        self.answers: list[tuple[frozenset, frozenset]] = []                # per comparison: the values, and the request they answer
        self.module = Scope(tree, None)
        self.imports: dict[str, str] = {}
        self.unfollowed: list[str] = []
        self.unread: list[str] = []                                         # those of them that can fail the test: the review reads them
        self.checked: set[str] = set()                                      # test functions with a check on an answer
        self._kept: dict[tuple, Any] = {}                                   # scopes are named by id: kept, and made once
        self.answered, self.got, self.seen = False, {"": set(), "sent": set()}, set()
        self._asking: set[tuple[int, int]] = set()
        self.counted: set[str] = set()                                      # what the file asserts the length of
        self.somewhere: list[Credit] = []                                  # found somewhere in the answer, where the criterion states an order
        self.loose: list[str] = []                                          # comparisons that would let a wrong value pass
        self.bodies: list[dict | frozenset] = []                            # what goes into requests: whole, or only the names of its fields
        self.requests: set = set()                                          # what goes into calls, whether or not their answer is asserted
        for x in ast.walk(tree):
            if isinstance(x, ast.Import):
                self.imports.update({a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0] for a in x.names})
            elif isinstance(x, ast.ImportFrom):
                self.imports.update({a.asname or a.name: f"{x.module or ''}.{a.name}" for a in x.names})
        self.methods = {b.name for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for b in c.body if isinstance(b, _FUNCTIONS)}
        self.failing = {b.name for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for b in c.body if isinstance(b, _FUNCTIONS) and any(
            isinstance(x, (ast.Assert, ast.Raise)) or isinstance(x, ast.Expr) and _fails(x) or isinstance(x, ast.Call) and call_name(x.func).startswith("assert")
            for x in _own_nodes(b))}
        for f in ast.walk(tree):                                            # global ANSWER, set in setup_module or a fixture
            if isinstance(f, _FUNCTIONS):
                names = {n for x in _own_nodes(f) if isinstance(x, ast.Global) for n in x.names}
                for n, defs in (Scope(f, self.module).defs.items() if names else ()):
                    if n in names:
                        self.module.defs.setdefault(n, []).extend(defs)
        marked = [x.value for x in tree.body if isinstance(x, ast.Assign) and any(call_name(t) == "pytestmark" for t in x.targets)]
        credits = []
        objects: dict[str, Scope] = {}
        for f, cls in tests_of(tree):
            if any(self._skips(d) for d in [*f.decorator_list, *(cls.decorator_list if cls is not None else ()), *marked]):
                continue                                                    # it may not run, or its failure is expected
            sc = Scope(f, self.module if cls is None else objects.setdefault(cls.name, self._test_object(cls)))
            if self._parameters(f, sc, cls):
                continue                                                    # every case of it is marked so
            self._poured(f, sc)
            self._running, before = f.name, self.steps
            credits.append(self._block(f.body, sc, frozenset(), set())[0])
            self.steps = max(before, self.steps - self.BUDGET // 4)
        self.observed, self.sent = together(credits)
        apart = {v for c in self.somewhere for v in c[0] if isinstance(v, str) and v.strip().lower() in self.wanted}
        if len(apart) > 1 and not any(len(apart & c[0]) > 1 and not any(c is x for x in self.somewhere) for c in self.answers):     # "apple" in text and "pear" in text
            self.loose.append("each value is looked for somewhere in the answer, but the criterion states their order: compare the list as it came")
            self.observed -= apart

    def _skips(self, mark: ast.AST, deep: int = 0) -> bool:
        """Whether a mark, written out or kept in a variable, lets a test not run or fail."""
        return any(isinstance(x, (ast.Attribute, ast.Name)) and call_name(x) in _SKIPS or isinstance(x, ast.Name) and deep < 4 and any(
            not isinstance(d, (*_FUNCTIONS, ast.ClassDef)) and self._skips(d, deep + 1) for d, *_rest in self.module.defs.get(x.id, ()))
            for x in ast.walk(mark))

    def _cases(self, table: ast.AST) -> list[ast.AST] | None:
        """The cases of a literal table that count, each as its values: ``pytest.param(...)`` without a mark that lets it fail."""
        if isinstance(table, ast.Name) and len(defs := self.module.defs.get(table.id, ())) == 1:
            table = defs[0][0]
        if not isinstance(table, (ast.List, ast.Tuple)):
            return None
        out = []
        for x in table.elts:
            if isinstance(x, ast.Call) and call_name(x.func) == "param":
                if any(k.arg == "marks" and self._skips(k.value) for k in x.keywords):
                    continue
                x = x.args[0] if len(x.args) == 1 else ast.copy_location(ast.Tuple(list(x.args), ast.Load()), x)
            out.append(x)
        return out

    def _test_object(self, cls: ast.ClassDef) -> Scope:
        base = Scope(None, self.module)
        base.defs.update({f".{k}": [(e, i, self.module, m) for e, i, _s, m in v] for k, v in Scope(cls, None).defs.items()})
        for f in cls.body:
            if isinstance(f, _FUNCTIONS) and not f.name.startswith("test"):
                for k, v in Scope(f, base).defs.items():                    # self.base = ... in setUp
                    if k.startswith("."):
                        base.defs.setdefault(k, []).extend(v)
        return base

    # ---- names a test gets from outside its body
    def _parameters(self, f: ast.AST, sc: Scope, cls: ast.AST | None, seen: frozenset = frozenset()) -> bool:
        """Binds them; True when no case of a table is left that counts."""
        none = False
        for d in [*f.decorator_list, *(cls.decorator_list if cls is not None else ())]:
            if isinstance(d, ast.Call) and call_name(d.func) == "parametrize" and len(d.args) >= 2:
                n = d.args[0]
                names = [x.strip() for x in n.value.split(",")] if isinstance(n, ast.Constant) and isinstance(n.value, str) else \
                    [x.value for x in getattr(n, "elts", ()) if isinstance(x, ast.Constant)]
                cases = self._cases(d.args[1])
                none |= cases == [] and bool(getattr(d.args[1], "elts", True))
                table = d.args[1] if cases is None else ast.copy_location(ast.List(cases, ast.Load()), d.args[1])
                for k, name in enumerate(names):
                    sc.add(str(name), table, (None,) if len(names) == 1 else (None, k), self.module)
        for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs:
            h = self.helpers.get(a.arg)
            if h is None or a.arg in sc.defs or a.arg in seen or not isinstance(h, _FUNCTIONS):
                continue
            own = self._keep(("fixture", id(h)), lambda h=h: Scope(h, self.module, 1))    # a fixture of the same module
            if "request" not in own.defs:
                params = _fixture_params(h)
                own.defs["request"] = [(params, (None,), self.module, "")] if params is not None else []
                self._parameters(h, own, None, seen | {a.arg})
            for e in self._returns(h):
                sc.add(a.arg, e, (), own)
        return none

    def _keep(self, key: tuple, make) -> Any:
        if key not in self._kept:
            self._kept[key] = None                                          # asked again while it is made: not known
            self._kept[key] = make()
        return self._kept[key]

    @staticmethod
    def _returns(h: ast.AST) -> list[ast.AST]:
        if isinstance(h, ast.Lambda):
            return [h.body]
        return [x.value for x in _own_nodes(h) if isinstance(x, (ast.Return, ast.Yield)) and x.value is not None]

    # ---- which function a call runs
    def _defs(self, e: ast.AST, sc: Scope) -> list:
        """The definitions of a plain name or of an attribute of ``self``."""
        name = f".{e.attr}" if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) and e.value.id in ("self", "cls") else None
        hit = self._look(e, sc) if isinstance(e, ast.Name) else sc.find(name) if name is not None else None
        return [d for d in hit[1] if not d[3]] if hit is not None else []

    @staticmethod
    def _look(e: ast.Name, sc: Scope) -> tuple[Scope, list] | None:
        hit = sc.find(e.id)
        return hit if hit is None or hit[0] is not sc else (sc, sc.reaching(e.id, e))

    def _callable(self, f: ast.AST, sc: Scope, deep: int = 0) -> tuple[ast.AST, Scope, Scope | None] | None:
        """(function or lambda of this file, the scope it was made in, the object it belongs to), or None."""
        if deep > 8:
            return None
        if isinstance(f, (*_FUNCTIONS, ast.Lambda)):
            return f, sc, None
        for x, i, s, _m in self._defs(f, sc):
            if not i and (got := self._callable(x, s, deep + 1)) is not None:
                return got
        if isinstance(f, ast.Call) and self._root(f.func) == "functools.partial" and f.args:
            return self._keep(("partial", id(f)), lambda: self._partial(f)), sc, None
        if not isinstance(f, ast.Attribute) and (it := self._object(f, sc, deep + 1)) is not None \
                and (h := self._method(it[0], "__call__")) is not None:
            return h, self.module, it[1]
        if isinstance(f, ast.Call):                                         # make_client()("/x")
            made = self._callable(f.func, sc, deep + 1)
            if made is not None:
                inner = self._call_scope(made, f, sc)
                for r in self._returns(made[0]):
                    if (got := self._callable(r, inner, deep + 1)) is not None:
                        return got
        elif isinstance(f, ast.Attribute):
            if isinstance(f.value, ast.Name) and f.value.id in ("self", "cls"):
                h = self.helpers.get(f.attr)
                return (h, self.module, None) if h is not None else None
            it = self._object(f.value, sc, deep + 1)
            if it is None and (cls := self._class(f.value, sc)) is not None:   # Api.convert(100): @staticmethod, @classmethod
                it = cls, self._keep(("class", id(cls)), lambda: self._class_fields(cls)) or Scope(None, self.module)
            h = self._method(it[0], f.attr) if it is not None else None
            if h is not None:
                return h, self.module, it[1]
        return None

    @staticmethod
    def _partial(f: ast.Call) -> ast.Lambda:
        """``partial(call, "GET")`` as the function it is: ``lambda *a, **k: call("GET", *a, **k)``."""
        load = ast.Load()
        body = ast.Call(f.args[0], [*f.args[1:], ast.Starred(ast.Name("_more", load), load)], [*f.keywords, ast.keyword(None, ast.Name("_named", load))])
        made = ast.Lambda(ast.arguments([], [], ast.arg("_more"), [], [], ast.arg("_named"), []), body)
        return ast.fix_missing_locations(ast.copy_location(made, f))

    def _class(self, f: ast.AST, sc: Scope) -> ast.ClassDef | None:
        return next((x for x, i, _s, _m in self._defs(f, sc) if not i and isinstance(x, ast.ClassDef)), None)

    def _method(self, cls: ast.ClassDef, name: str, deep: int = 0) -> ast.AST | None:
        for b in cls.body:
            if isinstance(b, _FUNCTIONS) and b.name == name:
                return b
        for b in cls.bases if deep < 5 else ():
            up = self._class(b, self.module)
            if up is not None and (got := self._method(up, name, deep + 1)) is not None:
                return got
        return None

    def _object(self, e: ast.AST, sc: Scope, deep: int = 0) -> tuple[ast.ClassDef, Scope] | None:
        """(class of this file, attributes) of the object an expression is, or None."""
        if deep > 8:
            return None
        for x, i, s, _m in self._defs(e, sc):
            if not i and (got := self._object(x, s, deep + 1)) is not None:
                return got
        if isinstance(e, ast.Call):
            cls = self._class(e.func, sc)
            if cls is not None:
                fields = self._keep(("object", id(e), id(sc)), lambda: self._fields(cls, e, sc))
                return (cls, fields) if fields is not None else None
            it = self._object(e.func.value, sc, deep + 1) if isinstance(e.func, ast.Attribute) else None
            if it is not None and (h := self._method(it[0], e.func.attr)) is not None and any(
                    isinstance(r, ast.Name) and r.id == "self" for r in self._returns(h)):
                return it                                                   # expect(answer).status(200).field("f", 212.0)
            made = self._callable(e.func, sc, deep + 1)
            if made is not None:
                inner = self._call_scope(made, e, sc)
                for r in self._returns(made[0]):
                    if (got := self._object(r, inner, deep + 1)) is not None:
                        return got
        return None

    def _class_fields(self, cls: ast.ClassDef, depth: int = 0) -> Scope:
        out = Scope(None, self.module, depth)
        for k, v in Scope(cls, None).defs.items():
            out.defs[f".{k}"] = [(e, i, self.module, m) for e, i, _s, m in v if not isinstance(e, _FUNCTIONS)]
        return out

    def _fields(self, cls: ast.ClassDef, call: ast.Call, sc: Scope) -> Scope:
        out = self._class_fields(cls, sc.depth + 1)
        init = self._method(cls, "__init__")
        if init is not None:
            made = self._call_scope((init, self.module, out), call, sc)
            out.defs.update({k: v for k, v in made.defs.items() if k.startswith(".") and v})
        for m in cls.body:                                                  # self.token = ... in login()
            if isinstance(m, _FUNCTIONS) and m is not init:
                own = Scope(m, out, sc.depth + 1)
                for a in m.args.posonlyargs + m.args.args + m.args.kwonlyargs:
                    own.defs.setdefault(a.arg, [])
                self._keep(("method", id(m), id(out)), lambda own=own: own)
                for k, v in own.defs.items():
                    if k.startswith("."):
                        out.defs.setdefault(k, []).extend(v)
        return out

    def _call_scope(self, target: tuple[ast.AST, Scope, Scope | None], call: ast.Call, sc: Scope) -> Scope:
        """The scope of one call of a function of the file: its body's names, its parameters bound to the call's arguments."""
        h, where, it = target
        return self._keep(("call", id(h), id(call), id(sc), id(it)), lambda: self._bound(h, where, it, call, sc)) or Scope(None, where, 9)

    def _bound(self, h: ast.AST, where: Scope, it: Scope | None, call: ast.Call, sc: Scope) -> Scope:
        self.steps += 20
        inner = Scope(h, where, sc.depth + 1)
        for k, v in (it if it is not None else sc).fields().items():        # self.x is the same object's in the method
            inner.defs.setdefault(k, v)
        a = h.args
        params = [x.arg for x in a.posonlyargs + a.args]
        if params and params[0] in ("self", "cls") and (isinstance(call.func, ast.Attribute) or it is not None):
            inner.defs.setdefault(params[0], [])
            params = params[1:]
        given: dict[str, tuple[ast.AST, tuple]] = {}
        for n, e in enumerate(call.args):
            if isinstance(e, ast.Starred):                                  # check(*case)
                given.update({p: (e.value, (k,)) for k, p in enumerate(params[n:])})
                break
            if n < len(params):
                given[params[n]] = (e, ())
        given.update({k.arg: (k.value, ()) for k in call.keywords if k.arg})
        defaults = {**dict(zip(params[len(params) - len(a.defaults):] if a.defaults else [], a.defaults)),
                    **{x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}}
        spread = [k.value for k in call.keywords if k.arg is None]          # check(**case)
        for name in dict.fromkeys([*params, *(x.arg for x in a.kwonlyargs)]):
            if name in given:
                inner.add(name, given[name][0], given[name][1], sc)
            elif spread:
                inner.add(name, spread[0], (), sc)
            elif name in defaults:
                inner.add(name, defaults[name], (), where)
            else:
                inner.defs.setdefault(name, [])
        named = {*params, *(x.arg for x in a.kwonlyargs)}
        more = [k for k in call.keywords if k.arg not in named]
        if a.vararg is not None:
            inner.add(a.vararg.arg, ast.copy_location(ast.Tuple(list(call.args[len(params):]), ast.Load()), call), (), sc)
        if a.kwarg is not None:                                             # check(answer, f=212.0): {"f": 212.0}
            keys = [ast.Constant(k.arg) if k.arg else None for k in more]
            inner.add(a.kwarg.arg, ast.copy_location(ast.Dict(keys, [k.value for k in more]), call), (), sc)
        self._poured(h, inner)
        return inner

    def _poured(self, h: ast.AST, sc: Scope) -> None:
        """What a function called here puts into a list or dictionary of this scope, by its name or through a parameter:
        ``def go(): out.append(post(body))`` with ``go()``, ``Thread(target=go)`` or ``pool.submit(go)``."""
        if sc.depth > 4 or isinstance(h, ast.Lambda):
            return
        for call in (x for x in _own_nodes(h) if isinstance(x, ast.Call)):
            name, args = call_name(call.func), {k.arg: k.value for k in call.keywords if k.arg}
            run, given = call.func, call
            if name in ("Thread", "Process") and "target" in args or name == "Timer" and (len(call.args) > 1 or "function" in args):
                run = args.get("target") or args.get("function") or call.args[1]
                put = args.get("args") or (call.args[2] if name == "Timer" and len(call.args) > 2 else None)
            elif name in ("submit", "run_in_executor", "map", "to_thread", "starmap") and call.args:
                first = 1 if name == "run_in_executor" else 0
                run = call.args[first] if len(call.args) > first else run
                put = ast.Tuple([ast.Subscript(a, ast.Name("_each"), ast.Load()) if name.endswith("map") else a
                                 for a in call.args[first + 1:]], ast.Load())
            else:
                put = None
            target = self._callable(run, sc) if isinstance(run, ast.Name) else None
            if target is None or target[0] is h or isinstance(target[0], ast.Lambda) or not self._writes(target[0]):
                continue
            if run is not call.func:
                kw = args.get("kwargs")
                more = [ast.keyword(k.value, v) for k, v in zip(kw.keys, kw.values) if isinstance(k, ast.Constant)] \
                    if isinstance(kw, ast.Dict) else [k for k in call.keywords if name == "submit"]
                given = self._keep(("poured", id(call)), lambda run=run, put=put, more=more: ast.copy_location(
                    ast.Call(run, list(put.elts) if isinstance(put, (ast.Tuple, ast.List)) else [], more), call))
            inner = self._call_scope(target, given, sc)
            for n in self._writes(target[0]):
                at = inner.defs.get(n, ())
                held = next((e for e, i, s, _m in at if s is sc and not i and isinstance(e, ast.Name)), None) if n in _names(target[0]) else None
                to = held.id if held is not None else n if n not in _names(target[0]) else None
                hit = sc.find(to) if to is not None else None
                if hit is None:
                    continue
                for e, i, s, m in at:
                    if e is not held:
                        hit[0].add(to, e, i, s, m)
                        hit[0].placed[(id(e), id(s))] = call.lineno if hit[0] is sc else 0
                        hit[0].slots |= {k: v for k, v in inner.slots.items() if k == id(e)}
                hit[0]._listed(to)
                hit[0].updates.setdefault(to, []).extend(inner.updates.get(n, ()))
                if run is not call.func and any(isinstance(e, (ast.List, ast.Dict)) and not (getattr(e, "elts", None) or getattr(e, "keys", None))
                                                for e, *_ in hit[1]):
                    hit[0].apart.add(to)

    def _writes(self, h: ast.AST) -> list[str]:
        """The names of lists, dictionaries and outer variables that a function changes in its own body."""
        def made() -> list[str]:
            outer = {n for x in _own_nodes(h) if isinstance(x, (ast.Nonlocal, ast.Global)) for n in x.names}
            local = {x.id for x in _own_nodes(h) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)} - outer
            out = {n for n in outer}
            for x in _own_nodes(h):
                at = x.func.value if isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in _ADDS else \
                    x.value if isinstance(x, ast.Subscript) and isinstance(x.ctx, ast.Store) else None
                while isinstance(at, ast.Subscript):
                    at = at.value
                if isinstance(at, ast.Name):
                    out.add(at.id)
            return sorted(out - local)
        return self._keep(("writes", id(h)), made)

    # ---- statements: what is sure when the test passes
    def _block(self, body: list[ast.stmt], sc: Scope, seen: frozenset, known: set[str]) -> tuple[Credit, str]:
        """(what these statements check, how they end: "" they go on, "loop" break or continue, "all" the function ends).
        ``known``: the conditions the function has asserted so far."""
        out: list[Credit] = []
        self.counted |= {ast.unparse(x.args[0]) for st in body for x in ([st.test, *_own_nodes(st.test)] if isinstance(st, ast.Assert) else ())
                         if isinstance(x, ast.Call) and call_name(x.func) == "len" and len(x.args) == 1}
        for n, st in enumerate(body):
            if self.steps > self.BUDGET:
                break
            c, end = self._statement(st, sc, seen, known, body[n + 1:], body[:n])
            out.append(c)
            if _fails(st):                                                  # while ...: if got == want: return; fail("too late")
                left = [x.test for p in body[:n] for x in [p, *_own_nodes(p)] if isinstance(x, ast.If)
                        and any(isinstance(y, ast.Return) for y in x.body)]
                out.append(either([self._check(t, sc, True) for t in left]))
            if end:
                return together(out), end
        return together(out), ""

    def _statement(self, st: ast.stmt, sc: Scope, seen: frozenset, known: set[str], after: Iterable[ast.stmt] = (),
                   before: Iterable[ast.stmt] = ()) -> tuple[Credit, str]:
        if isinstance(st, ast.Assert):
            known.add(ast.unparse(st.test))
            return together([self._called([st.test], sc, seen), self._check(st.test, sc, True)]), "all" if _fails(st) else ""
        if isinstance(st, ast.If):
            c, end = self._if(st, sc, seen, known)
            return together([self._called([st.test], sc, seen), c]), end
        if isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
            if isinstance(st, ast.While) and isinstance(st.test, ast.Constant) and not st.test.value:
                return self._block(st.orelse, sc, seen, known)
            if isinstance(st, (ast.For, ast.AsyncFor)) and self._may_be_empty(st.iter, sc, known):
                return self._block(st.orelse, sc, seen, known)
            c, end = self._block(st.body, sc, seen, set(known))
            tried = _attempt(st, after, before)
            if tried is not None:                                           # it ends only with a pass of the whole body, or a failure
                full = self._block([*tried.body, *tried.orelse], sc, seen, set(known))[0]
                c = together([c, full])
            elif isinstance(st, ast.While) and isinstance(st.test, ast.Constant):     # while True: if ready(got): return got; ... raise
                ways = [x.test if isinstance(x, ast.If) and any(isinstance(y, (ast.Return, ast.Break)) for y in x.body) else None
                        for x in _own_nodes(st) if isinstance(x, (ast.If, ast.Return, ast.Break))
                        and (not isinstance(x, ast.If) or any(isinstance(y, (ast.Return, ast.Break)) for y in x.body))
                        and not any(x in z.body for z in _own_nodes(st) if isinstance(z, ast.If))]
                if ways and None not in ways:
                    c = together([c, either([self._check(t, sc, True) for t in ways])])
            out = [self._called([st.test if isinstance(st, ast.While) else st.iter], sc, seen), c]
            if _failing(st.orelse):                                         # for ...: if got == want: break; else: fail(...)
                out.append(either([self._check(x.test, sc, True) for x in _own_nodes(st) if isinstance(x, ast.If)
                                   and any(isinstance(y, (ast.Break, ast.Return)) for y in x.body)]))
            else:
                out.append(self._block(st.orelse, sc, seen, known)[0])
            return together(out), end if end == "all" else ""
        if isinstance(st, (ast.With, ast.AsyncWith)):
            out = [self._called([i.context_expr for i in st.items], sc, seen)]
            c, end = self._block(st.body, sc, seen, known)
            for i in st.items:
                e = i.context_expr
                name = call_name(e.func) if isinstance(e, ast.Call) else ""
                if name.startswith(("raises", "assertRaises")):
                    out.append(self._commit([(e, "")] + [(x, "sent") for x in _calls_in(st.body)], sc, True))
                    end = ""
                elif name == "suppress" and any(call_name(a) in _CATCHES_FAILURE for a in e.args):
                    return together(out), ""
                elif (end_of := self._exit(i, e, sc)) is not None:      # with Soft() as soft: ...; its __exit__ asserts soft.errors
                    out.append(self._called([end_of], sc, seen))
                if self._swallows(e, sc) and not name.startswith(("raises", "assertRaises")):
                    self._loosely(st, "this context manager catches the failed check")
                    return together(out), ""
            return together([*out, c]), end
        if isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            return self._try(st, sc, seen, known)
        if isinstance(st, ast.Match):
            rest = [c for c in st.cases if c.guard is None and _any(c.pattern)]
            sure = bool(rest) and _failing(rest[-1].body)                   # case _: fail("unexpected answer")
            ways = [together([self._block(c.body, sc, seen, set(known))[0], *([self._pattern(st.subject, c.pattern, sc)] if sure else []),
                              *([self._check(c.guard, sc, True)] if c.guard is not None else [])])
                    for c in st.cases if not (sure and _failing(c.body))]
            return together([self._called([st.subject], sc, seen), either(ways)]), ""
        if isinstance(st, (*_FUNCTIONS, ast.ClassDef)):
            return NOTHING, ""
        if isinstance(st, (ast.Break, ast.Continue)):
            return NOTHING, "loop"
        ends = isinstance(st, (ast.Return, ast.Raise)) or _fails(st) or isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) \
            and call_name(st.value.func) in ("skip", "skipTest", "xfail", "exit", "_exit", "importorskip")
        if isinstance(st, (ast.Expr, ast.Assign)) and isinstance(st.value, ast.Call):
            self._sends(st.value, sc)
        out = [self._called([st], sc, seen)]
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            out.append(self._unittest(st.value, sc))
        return together(out), "all" if ends else ""

    def _exit(self, i: ast.withitem, e: ast.AST, sc: Scope) -> ast.Call | None:
        it = self._object(e, sc)
        end = self._method(it[0], "__exit__") if it is not None else None
        if end is None:
            return None
        if _collected(it[0], end):                                          # what its methods collected is not followed
            self._unread(e, f"{it[0].name}.__exit__")
            self.checked.add(self._running)
        return self._keep(("exit", id(i)), lambda: ast.fix_missing_locations(ast.copy_location(
            ast.Call(ast.Attribute(i.optional_vars if isinstance(i.optional_vars, ast.Name) else e, "__exit__", ast.Load()), [], []), i.context_expr)))

    def _swallows(self, e: ast.AST, sc: Scope) -> bool:
        """A context manager of the file that catches a failed check of its block."""
        made = self._callable(e.func, sc) if isinstance(e, ast.Call) else None
        for t in _own_nodes(made[0]) if made is not None else ():
            if isinstance(t, ast.Try) and any(isinstance(x, ast.Yield) for st in t.body for x in ast.walk(st)) and any(
                    not _failing(h.body) and (h.type is None or any(call_name(k) in _CATCHES_FAILURE for k in getattr(h.type, "elts", [h.type])))
                    for h in t.handlers):
                return True
        it = self._object(e, sc)
        end = self._method(it[0], "__exit__") if it is not None else None
        return end is not None and any(not (isinstance(r, ast.Constant) and not r.value) for r in self._returns(end))

    def _pattern(self, subject: ast.AST, p: ast.AST, sc: Scope) -> Credit:
        """What is sure when the subject of a ``match`` has this pattern."""
        if isinstance(p, ast.MatchValue):
            return self._commit([(subject, ""), (p.value, "")], sc)
        if isinstance(p, ast.MatchOr):
            return either([self._pattern(subject, x, sc) for x in p.patterns])
        if isinstance(p, ast.MatchMapping):
            return together([*(self._commit([(subject, ""), (k, "")], sc) for k in p.keys), *(self._pattern(subject, x, sc) for x in p.patterns)])
        if isinstance(p, ast.MatchSequence):
            return together(self._pattern(subject, x, sc) for x in p.patterns)
        if isinstance(p, ast.MatchClass):
            return together(self._pattern(subject, x, sc) for x in [*p.patterns, *p.kwd_patterns])
        return self._pattern(subject, p.pattern, sc) if isinstance(p, ast.MatchAs) and p.pattern is not None else NOTHING

    def _may_be_empty(self, e: ast.AST, sc: Scope, known: Iterable[str] = ()) -> bool:
        """A loop over nothing, or over the part of the answer that a condition picks, when nothing says that there is one."""
        for x, i, s, _m in self._defs(e, sc) or [(e, (), sc, "")]:
            if i:
                continue
            if isinstance(x, ast.BinOp) and isinstance(x.op, ast.BitAnd) and self._answers(x, s):      # want.keys() & answer.keys()
                self._loosely(x, "a loop over what both have checks nothing that is missing")
                return True
            if isinstance(x, ast.Call) and call_name(x.func) == "zip" and self._cut_short(x, s):
                return True
            if isinstance(x, (ast.List, ast.Tuple)) and not x.elts and x is e or isinstance(x, ast.Call) and call_name(x.func) == "range" \
                    and len(x.args) == 1 and self._number(x.args[0], s) == 0:
                return True
            if (isinstance(x, (ast.ListComp, ast.GeneratorExp)) and any(g.ifs for g in x.generators)
                    or isinstance(x, ast.Call) and call_name(x.func) == "filter") and self._answers(x, s):
                name = e.id if isinstance(e, ast.Name) else None
                return name is None or not any(re.search(rf"\b{name}\b", k) for k in known)
        for n in (n for n in ast.walk(e) if isinstance(n, ast.Name)):
            if self._incomplete(n, sc, known):
                return True
        return False

    def _incomplete(self, e: ast.AST, sc: Scope, known: Iterable[str] = ()) -> bool:
        """A list that threads fill, looked at entry by entry: a request that failed in its thread is just not in it."""
        hit = sc.find(e.id) if isinstance(e, ast.Name) else None
        if hit is None or e.id not in hit[0].apart or any(re.search(rf"(?<!\w){e.id}(?!\w)", k) for k in (*known, *self.counted)):
            return False
        self._loosely(e, f"a request that fails in its thread is missing from {e.id}: assert its length too")
        return True

    def _cut_short(self, call: ast.Call, sc: Scope) -> bool:
        """zip(answer, want) ends with the shorter one: an answer without the last entry passes, unless its length is asserted."""
        if any(k.arg == "strict" for k in call.keywords) or not any(not self._answers(a, sc) for a in call.args):
            return False
        for a in (a for a in call.args if self._answers(a, sc)):
            names = {ast.unparse(a), *(n.id for n in ast.walk(a) if isinstance(n, ast.Name))}
            if not any(re.search(rf"(?<!\w){re.escape(n)}(?!\w)", c) for n in names for c in self.counted):
                self._loosely(call, "zip() stops at the shorter one: assert the length too, or compare the whole lists")
                return True
        return False

    def _loosely(self, at: ast.AST, why: str) -> None:
        text = f"line {getattr(at, 'lineno', 0)}: {why}"
        if text not in self.loose:
            self.loose.append(text)

    def _never(self, test: ast.AST, sc: Scope, holds: bool = True) -> bool:
        """Whether a condition on the cases of a table is never true (or, not ``holds``, never false): ``if c == 0`` with no such case."""
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return False
        sides = [[v] if (v := constant_of(e, {})) is not None else
                 [constant_of(x, {}) for d, i, s, m in self._defs(e, sc) if not m for x, _s in self._elements(d, i, s)]
                 for e in (test.left, test.comparators[0])]
        if any(v is None for side in sides for v in side) or not all(sides):
            return False
        op = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b,
              ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}.get(type(test.ops[0]))
        try:
            return op is not None and not any(bool(op(a, b)) is holds for a in sides[0] for b in sides[1])
        except TypeError:
            return False

    def _if(self, st: ast.If, sc: Scope, seen: frozenset, known: set[str]) -> tuple[Credit, str]:
        never = isinstance(st.test, ast.Constant) and not st.test.value
        always = isinstance(st.test, ast.Constant) and bool(st.test.value)
        if not (never or always) and not self._answers(st.test, sc):
            never, always = self._never(st.test, sc), self._never(st.test, sc, False)
        if never or always:
            return self._block(st.body if always else st.orelse, sc, seen, known)
        if _failing(st.body):                                               # it must not hold
            c, end = self._block(st.orelse, sc, seen, known)
            return together([self._check(st.test, sc, False), c]), end
        if _failing(st.orelse):
            known.add(ast.unparse(st.test))
            c, end = self._block(st.body, sc, seen, known)
            return together([self._check(st.test, sc, True), c]), end
        a, end_a = self._block(st.body, sc, seen, set(known))
        b, end_b = self._block(st.orelse, sc, seen, set(known))
        if ast.unparse(st.test) in known:
            return a, end_a
        if not self._answers(st.test, sc):                                  # a parameter or a case decides, not the candidate
            return together([a, b]), end_a if end_a and end_a == end_b else ""
        return either([a, b]), end_a or end_b                               # the rest runs for some answers only

    def _try(self, st: ast.Try, sc: Scope, seen: frozenset, known: set[str]) -> tuple[Credit, str]:
        c, end = self._block(st.body, sc, seen, set(known))
        after, end_after = self._block(st.orelse, sc, seen, set(known))
        last = self._block(st.finalbody, sc, seen, known)[0]
        if any(isinstance(x, ast.Return) for f in st.finalbody for x in [f, *_own_nodes(f)]):
            return last, "all"                                              # a return here drops the failure
        going = [h for h in st.handlers if not _failing(h.body) and not self._again(h, sc)]    # their path goes on, or passes
        caught = [self._block(h.body, sc, seen, set(known)) for h in going]
        for h in going:
            types = [h.type] if not isinstance(h.type, ast.Tuple) else h.type.elts
            if h.type is None or any(call_name(t) in _CATCHES_FAILURE for t in types):
                if c != NOTHING:
                    self._loosely(st, "a check whose AssertionError is caught fails nothing: let the last attempt raise it")
                c = NOTHING                                                 # a failed check in the body fails nothing
        if _failing(st.body) or _failing(st.orelse):                        # try: call(); fail("accepted")
            return together([either([k for k, _e in caught]), last]), ""
        paths = [together([c, after]), *(k for k, _e in caught)]
        ends = [end or end_after, *(e for _k, e in caught)]
        return together([either(paths), last]), ends[0] if all(e == ends[0] for e in ends) else ""

    def _again(self, h: ast.ExceptHandler, sc: Scope) -> bool:
        """``except AssertionError: if left == 0: raise; return eventually(check, left - 1)``: the function asks again until it raises."""
        end = h.body[-1]
        call = end.value if isinstance(end, ast.Return) else None
        made = self._callable(call.func, sc) if isinstance(call, ast.Call) else None
        if made is None or isinstance(made[0], ast.Lambda) or h not in list(_own_nodes(made[0])):
            return False
        a = made[0].args
        params = [x.arg for x in a.posonlyargs + a.args]
        steps = {p: 1 if isinstance(e.op, ast.Add) else -1 for p, e in [*zip(params, call.args), *((k.arg, k.value) for k in call.keywords)]
                 if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Sub)) and isinstance(e.left, ast.Name) and e.left.id == p
                 and isinstance(e.right, ast.Constant) and e.right.value == 1}
        for x in h.body:
            if isinstance(x, ast.If) and _failing(x.body):
                t = x.test
                if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Name) and steps.get(t.operand.id) == -1:
                    return True
                if isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.left, ast.Name) and isinstance(t.ops[0], (
                        {-1: (ast.Eq, ast.LtE, ast.Lt), 1: (ast.Eq, ast.GtE, ast.Gt)}.get(steps.get(t.left.id, 0), ()))):
                    return True
        return False

    def _called(self, parts: Iterable[ast.AST], sc: Scope, seen: frozenset) -> Credit:
        """What the functions of the file check that these expressions call."""
        out = []
        for x in (x for p in parts for x in [p, *_own_nodes(p)] if isinstance(x, ast.Call)):
            name = call_name(x.func)
            if name == "check_returncode" or self._root(x.func).startswith("subprocess.") and (name in ("check_output", "check_call") or any(
                    k.arg == "check" and isinstance(k.value, ast.Constant) and k.value.value is True for k in x.keywords)):
                out.append((frozenset({0}), frozenset()))                   # it raises for any other exit code
                self.checked.add(self._running)
            target = self._callable(x.func, sc) if sc.depth < 8 and self.steps <= self.BUDGET else None
            if target is None:
                self._note(x, sc)
            elif id(target[0]) not in seen and isinstance(target[0], ast.Lambda) and target[0].args.vararg is not None and target[0].args.vararg.arg == "_more":
                out.append(self._called([target[0].body], self._call_scope(target, x, sc), seen | {id(target[0])}))       # a partial(check, ...)
            elif id(target[0]) not in seen and not isinstance(target[0], ast.Lambda):
                got = self._block(target[0].body, self._call_scope(target, x, sc), seen | {id(target[0])}, set())[0]
                out.append(got)
                if got == NOTHING and isinstance(x.func, ast.Attribute) and (it := self._object(x.func.value, sc)) is not None and _collected(it[0], target[0]):
                    self._unread(x, f"{it[0].name}.{x.func.attr}")          # checks.same(got, want) ... checks.verify()
                    self.checked.add(self._running)
        return together(out)

    def _note(self, x: ast.Call, sc: Scope) -> None:
        f = x.func
        if isinstance(f, ast.Attribute) and f.attr in self.methods - _READS and not self._root(f) and self._class(f.value, sc) is None:
            text = f"{ast.unparse(f)[:60]}() in line {x.lineno}"
            if text not in self.unfollowed:
                self.unfollowed.append(text)
                self.unread += [text] if f.attr in self.failing else []

    # ---- conditions
    def _unittest(self, x: ast.Call, sc: Scope) -> Credit:
        name = call_name(x.func)
        if not (name.startswith("assert") and isinstance(x.func, ast.Attribute)) or self._callable(x.func, sc) is not None or not x.args:
            return NOTHING
        one = {"assertTrue": True, "assertFalse": False}.get(name)
        if one is not None:
            return self._check(x.args[0], sc, one)
        op = {"assertIn": ast.In, "assertNotIn": ast.NotIn, "assertGreater": ast.Gt, "assertGreaterEqual": ast.GtE, "assertLess": ast.Lt,
              "assertLessEqual": ast.LtE, "assertNotEqual": ast.NotEq, "assertIsNot": ast.IsNot}.get(name)
        if op is not None and len(x.args) >= 2:
            return self._compare(x.args[0], op, x.args[1], sc)
        if name.startswith("assertNot") and not self.negated:
            return NOTHING
        if name == "assertAlmostEqual":
            given = {**dict(zip(("places", "msg", "delta"), x.args[2:])), **{k.arg: k.value for k in x.keywords}}
            places = self._number(given["places"], sc) if "places" in given else None
            limit = given.get("delta") or (ast.copy_location(ast.Constant(0.5 * 10.0 ** -places), x) if isinstance(places, int) and abs(places) < 30 else None)
            if limit is not None and not self._tight(x.args[1:2] if self._answers(x.args[0], sc) else x.args[:1], [(limit, "")], sc):
                return NOTHING
        if name in ("assertEqual", "assertEquals", "assertDictEqual", "assertListEqual", "assertTupleEqual", "assertSequenceEqual", "assertMultiLineEqual"):
            return self._compare(x.args[0], ast.Eq, x.args[1], sc) if len(x.args) > 1 else NOTHING
        if name in ("assertCountEqual", "assertSetEqual") and self.ordered:
            return NOTHING
        return self._commit([(a, "") for a in (x.args[:1] if name in ("assertIsNone", "assertIsNotNone") else x.args[:2])], sc)

    def _check(self, e: ast.AST, sc: Scope, holds: bool, deep: int = 0) -> Credit:
        """What is sure when ``e`` is true (``holds``) or false."""
        if deep > 12 or self.steps > self.BUDGET or isinstance(e, (ast.Constant, ast.Tuple, ast.Lambda)) \
                or isinstance(e, (ast.List, ast.Set, ast.Dict)) and holds:
            return NOTHING                                                  # assert (a == b, "text"), assert [a == b]: always true
        again = lambda x, h=holds, s=sc: self._check(x, s, h, deep + 1)                              # noqa: E731
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            return again(e.operand, not holds)
        if isinstance(e, ast.NamedExpr):
            return again(e.value)
        if not holds and call_name(e) in ("returncode", "rc", "exit_code", "exitcode", "code") and self._answers(e, sc):
            return self._compare(e, ast.Eq, ast.copy_location(ast.Constant(0), e), sc, deep + 1)       # assert not p.returncode
        if isinstance(e, ast.BoolOp):
            parts = [again(v) for v in e.values]
            if isinstance(e.op, ast.And) is holds:
                return together(parts)
            same = {ast.unparse(v.left) for v in e.values if isinstance(v, ast.Compare) and len(v.ops) == 1 and isinstance(v.ops[0], ast.Eq)
                    and self._is_wanted(v.comparators[0], sc)}
            whole = self.choice and holds and len(same) == 1 and all(isinstance(v, ast.Compare) and self._is_wanted(v.comparators[0], sc) for v in e.values)
            return together(parts) if whole else either(parts)
        if isinstance(e, ast.IfExp):
            return either([again(e.body), again(e.orelse)])
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.BitAnd) and self._answers(e, sc):       # want.items() & answer.items()
            self._loosely(e, "one common entry is enough here: compare the whole, or use <=")
            self._commit([(e, "")], sc)
            return NOTHING
        if isinstance(e, ast.Compare):
            sides = [e.left, *e.comparators]
            pairs = list(zip(sides, e.ops, sides[1:]))
            if not holds and len(pairs) > 1:
                return NOTHING
            return together(self._compare(a, type(o) if holds else _FLIP[type(o)], b, sc, deep) for a, o, b in pairs)
        if isinstance(e, ast.Call):
            return self._check_call(e, sc, holds, deep)
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.DictComp)) and not holds:                       # not [m for ok, m in checks if not ok]
            return together(again(x, False) for g in e.generators for x in g.ifs)
        if isinstance(e, ast.Name) or self._defs(e, sc):
            if self._callable(e, sc) is not None:
                return NOTHING                                              # the function itself, not what it returns
            hit = self._look(e, sc) if isinstance(e, ast.Name) else None
            entries = hit[1] if hit is not None else self._defs(e, sc)
            guards = [(x, s) for x, _i, s, m in entries if m == "guard"]
            if guards and not holds:                                        # errors.append(..) under a condition; not errors
                return together(again(x, False, s) for x, s in guards)
            each = [p for x, i, s, m in entries if not m for p in self._elements(x, i, s)]
            looped = any(i for _x, i, _s, _m in entries)
            each = [(x, s) for x, s in each if not (isinstance(x, ast.Constant) and bool(x.value) is not holds)]
            if each and not guards and all(isinstance(x, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call, ast.Name, ast.ListComp, ast.SetComp,
                                                              ast.DictComp, ast.Constant))
                                           for x, _s in each):
                return (together if looped else either)([again(x, holds, s) for x, s in each])
        return self._commit([(e, "")], sc) if holds or self.negated else NOTHING

    def _elements(self, e: ast.AST, idx: tuple, sc: Scope) -> list[tuple[ast.AST, Scope]]:
        """The expressions an index path picks out of a literal table, or the expression itself."""
        if not idx:
            return [(e, sc)]
        if isinstance(e, ast.Name) and (defs := self._defs(e, sc)):
            return [p for x, i, s, _m in defs for p in self._elements(x, (*i, *idx), s)]
        if isinstance(e, (ast.Tuple, ast.List)) and not any(isinstance(x, ast.Starred) for x in e.elts):
            picked = e.elts if idx[0] is None else e.elts[idx[0]:idx[0] + 1]
            return [p for x in picked for p in self._elements(x, idx[1:], sc)]
        return [(e, sc)]

    def _check_call(self, e: ast.Call, sc: Scope, holds: bool, deep: int) -> Credit:
        name = call_name(e.func)
        if name in ("all", "any") and isinstance(e.func, ast.Name) and len(e.args) == 1:
            items = e.args[0]
            if isinstance(items, (ast.GeneratorExp, ast.ListComp)):
                if any(g.ifs for g in items.generators) and self._answers(items, sc):
                    return NOTHING                                          # perhaps none is left to be checked
                if (name == "all") is holds and any(self._incomplete(n, sc) for n in ast.walk(items.generators[0].iter)):
                    return NOTHING
                members = self._members(items.generators[0].iter, sc) if (name == "all") is not holds else None
                if members and not isinstance(items.generators[0].iter, ast.Dict) and not all(self._answers(m, sc) for m in members) \
                        and self._answers(items.generators[0].iter, sc):
                    self._loosely(e, "one of the values it looks through is the test's own")            # any(x == 212.0 for x in (answer["f"], 212.0))
                    return NOTHING
                if (name == "all") is holds or self._answers(items.generators[0].iter, sc):
                    return self._check(items.elt, sc, holds, deep + 1)
                return NOTHING
            parts = [p for x, i, s, m in self._defs(items, sc) for p in self._elements(x, (*i, None), s)] or self._elements(items, (None,), sc)
            return (together if (name == "all") is holds else either)([self._check(x, s, holds, deep + 1) for x, s in parts])
        if name == "bool" and len(e.args) == 1:
            return self._check(e.args[0], sc, holds, deep + 1)
        if name == "isinstance":
            return self._commit([(a, "") for a in e.args[:1]], sc)
        target = self._callable(e.func, sc) if sc.depth < 8 else None
        if target is None:
            if name == "isclose" and not self._tight(e.args[:2], [(k.value, "rel" if k.arg == "rel_tol" else "") for k in e.keywords], sc):
                return NOTHING
            tells = self._pattern_tells(e, sc) if holds and not self.negated else None
            if tells is False:
                self._loosely(e, "the pattern matches a wrong answer too")
                self.checked.add(self._running)
                return NOTHING
            if tells is None and (ways := self._alternatives(e, sc)):                         # re.search(r"212\\.0|\\d+", text): each way counts for itself
                credits = [self._commit([(x, "")], sc) for x in ways]
                if self.choice:
                    return together(credits) if holds or self.negated else NOTHING
                if holds and either(credits) != together(credits):
                    self._loosely(e, "another branch of the pattern matches a wrong answer")
                return either(credits) if holds else together(credits) if self.negated else NOTHING
            return self._commit([(e, "")], sc) if holds or self.negated else NOTHING
        h, inner = target[0], self._call_scope(target, e, sc)
        if isinstance(h, ast.Lambda):
            return self._check(h.body, inner, holds, deep + 1)
        paths: list[Credit] = []
        left, ended = self._ways(h.body, inner, holds, deep + 1, NOTHING, paths)
        if not ended and not holds:
            paths.append(left)                                              # it ends without a return: None
        return either(paths)

    def _pattern_tells(self, e: ast.Call, sc: Scope) -> bool | None:
        """Whether a literal pattern that matches a value of the criterion refuses the value with another first character, and an empty
        text; None when no value stands alone in it, or when it could take long to try."""
        name = self._root(e.func)
        pattern = self._literal(e.args[0], sc) if name in ("re.search", "re.match", "re.fullmatch", "re.findall") and e.args else None
        if not isinstance(pattern, str) or len(pattern) > 200 or re.search(r"\)\s*[*+{]|\{\s*\d{3}", pattern) or len(re.findall(r"[*+{]", pattern)) > 6:
            return None
        try:
            run = getattr(re.compile(pattern), name[3:])
            fits = [v for v in self.wanted if 1 < len(v) <= 16 and run(v)]
            wrong = [(str((int(v[0]) + 1) % 10) if v[0].isdecimal() else "x" if v[0] != "x" else "y") + v[1:] for v in fits]
            return None if not fits else not any(run(w) for w in ["", *wrong])
        except (re.error, ValueError, OverflowError, RecursionError):
            return None

    def _alternatives(self, e: ast.Call, sc: Scope) -> list[ast.AST]:
        """The call once for each top-level branch of its literal pattern; [] when there is one way only."""
        at = 0 if self._root(e.func) in ("re.search", "re.match", "re.fullmatch", "re.findall") else None
        pattern = self._literal(e.args[at], sc) if at is not None and e.args else None
        if not isinstance(pattern, str) or "|" not in pattern:
            return []
        parts, deep, start, k = [], 0, 0, 0
        while k < len(pattern):
            c = pattern[k]
            if c == "\\":
                k += 1
            elif c == "[":
                k = max(pattern.find("]", k + 2), k)
            elif c in "()":
                deep += 1 if c == "(" else -1
            elif c == "|" and not deep:
                parts.append(pattern[start:k])
                start = k + 1
            k += 1
        parts.append(pattern[start:])
        return self._keep(("branches", id(e)), lambda: [ast.fix_missing_locations(ast.copy_location(
            ast.Call(e.func, [ast.Constant(p), *e.args[1:]], e.keywords), e)) for p in parts]) if len(parts) > 1 else []

    def _ways(self, body: Iterable[ast.stmt], sc: Scope, holds: bool, deep: int, sure: Credit, out: list[Credit]) -> tuple[Credit, bool]:
        """Into ``out``: what is sure on each way through a function that returns something true (``holds``) or false. Returns
        what is sure after these statements, and whether they always leave the function."""
        def plus(e: ast.AST, h: bool) -> Credit:
            return together([sure, self._check(e, sc, h, deep + 1)])
        for st in body:
            if isinstance(st, ast.Return):
                v = st.value
                known = False if v is None else bool(v.value) if isinstance(v, ast.Constant) else True if isinstance(v, ast.JoinedStr) and any(
                    isinstance(x, ast.Constant) and x.value for x in v.values) else None
                if known is None:
                    out.append(plus(v, holds))
                elif known is holds:
                    out.append(sure)
                return sure, True
            if isinstance(st, ast.Raise) or _fails(st):
                return sure, True
            if isinstance(st, ast.Assert):
                sure = plus(st.test, True)
            elif isinstance(st, ast.If):
                yes, end_yes = self._ways(st.body, sc, holds, deep, plus(st.test, True), out)
                no, end_no = self._ways(st.orelse, sc, holds, deep, plus(st.test, False), out)
                if end_yes and end_no:
                    return sure, True
                sure = no if end_yes else yes if end_no else either([yes, no])
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                after, _end = self._ways(st.body, sc, holds, deep, sure, out)
                sure = sure if isinstance(st, ast.While) or self._may_be_empty(st.iter, sc) else after
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                sure, end = self._ways(st.body, sc, holds, deep, sure, out)
                if end:
                    return sure, True
            elif isinstance(st, ast.Try):
                ways = [self._ways([*st.body, *st.orelse], sc, holds, deep, sure, out)]
                ways += [self._ways(h.body, sc, holds, deep, sure, out) for h in st.handlers]
                going = [c for c, end in ways if not end]
                if not going:
                    return sure, True
                sure = either(going)
        return sure, False

    def _compare(self, a: ast.AST, op: type, b: ast.AST, sc: Scope, deep: int = 0) -> Credit:
        both = [(a, ""), (b, "")]
        if op in (ast.Eq, ast.Is):
            if (why := self._half(a, b, sc)):
                self._loosely(a, why)
                return NOTHING
            for x, y in ((a, b), (b, a)):
                if (eq := self._own_equal(x, y, sc)) is not None:
                    return eq
            if self.ordered and self._without_order(a, b, sc):
                self._loosely(a, "sorted(), min(), max() or a set hides the order the criterion states: compare the answer as it came")
                return NOTHING
            out = [self._commit(both, sc)]
            over = self._overwritten(a, sc) | self._overwritten(b, sc) | self._put_there(a, b, sc) | self._put_there(b, a, sc)
            if over:
                self._loosely(a, "the expected value was taken from the answer itself")
                out = [(out[0][0] - over, out[0][1])]
            elif self.given and self._answers(a, sc) and self._answers(b, sc):  # [n["text"] for n in answer] == [apple["text"], pear["text"]]
                out.append((frozenset(v for v in out[0][1] if str(v).strip().lower() in self.given), frozenset()))
            for x, y in ((a, b), (b, a)) if self.bounded else ():           # s // 100 == 4: from 400 to 499
                if isinstance(x, ast.BinOp) and isinstance(x.op, ast.FloorDiv) and self._number(x.right, sc) == 100 and (n := self._number(y, sc)):
                    out += [self._compare(x.left, ast.GtE, ast.Constant(100 * n), sc, deep + 1),
                            self._compare(x.left, ast.LtE, ast.Constant(100 * n + 99), sc, deep + 1)]
            for x, y in ((a, b), (b, a)):
                if any(ast.unparse(d) == ast.unparse(y) or (v := self._literal(d, sc)) is not None and v == self._literal(y, sc) for d in self._stand_ins(x, sc)):
                    self._loosely(x, "the expected value stands in where the answer has another one")
                    return NOTHING                                          # answer.get("f", 212.0) == 212.0
                if isinstance(y, ast.Constant) and isinstance(y.value, bool):
                    return self._check(x, sc, y.value, deep + 1)            # same(b, want) is True
                if isinstance(y, ast.Constant) and y.value is None and isinstance(x, ast.Call) and self._callable(x.func, sc) is not None:
                    out.append(self._check(x, sc, False, deep + 1))         # problem(...) is None
                empty = isinstance(y, (ast.List, ast.Tuple, ast.Set)) and not y.elts or isinstance(y, ast.Dict) and not y.keys
                if empty and (isinstance(x, (ast.Name, ast.ListComp, ast.SetComp, ast.DictComp)) or isinstance(x, ast.Call) and self._callable(x.func, sc) is not None):
                    out.append(self._check(x, sc, False, deep + 1))         # errors == []
                elif isinstance(y, ast.Constant) and y.value == 0 and isinstance(x, ast.Call) and call_name(x.func) == "len" and x.args:
                    out.append(self._check(x.args[0], sc, False, deep + 1))
            for x in (a, b):
                if isinstance(x, ast.Call) and call_name(x.func) == "approx" and not self._tight(
                        x.args[:1], [*((a, "rel" if n == 0 else "") for n, a in enumerate(x.args[1:])), *((k.value, k.arg) for k in x.keywords if k.arg in ("abs", "rel"))], sc):
                    return NOTHING
            return together(out)
        if op is ast.In:
            if self.bounded and isinstance(b, ast.Call) and call_name(b.func) == "range" and 0 < len(b.args) < 3:
                lo, hi = ([None, *b.args] if len(b.args) == 1 else b.args)      # s in range(400, 500)
                return together([self._compare(a, ast.Lt, hi, sc, deep + 1), *([] if lo is None else [self._compare(a, ast.GtE, lo, sc, deep + 1)])])
            if isinstance(b, (ast.List, ast.Tuple, ast.Set)) and self._answers(b, sc):                     # 212.0 in [answer["f"], 212.0]
                return either([self._compare(a, ast.Eq, m, sc, deep + 1) for m in b.elts])
            if (said := self._text(b, sc)) is not None and (value := self._text(a, sc)) is not None and any(
                    value in part for part in said.split(_UNKNOWN)):
                self._loosely(a, "the text it is looked for in holds it already")
                return NOTHING                                              # "212.0" in f"{out} (want 212.0)"
            if self._answers(b, sc):
                got = self._commit(both, sc)
                if self.ordered and not any(isinstance(n, ast.Subscript) and isinstance(self._number(n.slice, sc), int) for n in self._made_of(b, sc)):
                    self.somewhere.append(got)
                if any(isinstance(n, ast.Attribute) and n.attr == "readouterr" for n in self._made_of(b, sc)):
                    got = frozenset(v for v in got[0] if not any(str(v) in p for p in self.printed)), got[1]
                return got
            members = self._members(b, sc)
            if members is not None and (len(members) == 1 or self.choice and members and all(self._is_wanted(m, sc) for m in members)):
                return self._commit(both, sc)
            return NOTHING                                                  # one of several, or of an unknown number
        if op in (ast.NotEq, ast.NotIn, ast.IsNot):
            return self._commit(both, sc) if self.negated else NOTHING      # "is not 212.0" does not assert 212.0
        part = a if op in (ast.LtE, ast.Lt) else b                         # {"f": 212.0}.items() <= answer.items()
        if self.bounded or isinstance(part, ast.Set) or isinstance(part, ast.Call) and call_name(part.func) in ("items", "keys", "set"):
            return self._same_limit(self._commit(both, sc), a, op, b, sc) if self.bounded else self._commit(both, sc)
        for x, limit in ((a, b), (b, a)):                                   # abs(got - 212.0) < 0.01
            if isinstance(x, ast.Call) and call_name(x.func) in ("abs", "fabs") and self._tight(x.args, [(limit, "")], sc):
                return self._commit([(x, "")], sc)
        if self.stated_order and all(isinstance(x, ast.Call) and call_name(x.func) == "index" for x in (a, b)):
            return self._commit(both, sc)                                   # texts.index("apple") < texts.index("pear"): both are in it
        self._commit(both, sc)                                              # an assertion, but not of a value
        return NOTHING

    def _same_limit(self, got: Credit, a: ast.AST, op: type, b: ast.AST, sc: Scope) -> Credit:
        """A bound on a whole number says the same as the bound beside it: "at most 499" is ``< 500``, "at least 400" ``> 399``."""
        n, other = self._number(b, sc), {ast.Lt: -1, ast.GtE: -1, ast.LtE: 1, ast.Gt: 1}[op]
        if n is None:
            n, other = self._number(a, sc), -other
        if n is not None and op in (ast.Lt, ast.Gt) and float(n) in self.inclusive:      # 400 < s: a right 400 fails
            self._loosely(a, f"< and > leave out {n:g} itself, which the criterion allows: compare with <= or >=")
            return frozenset(v for v in got[0] if not carried(f"{n:g}", {v})), got[1]
        if got == NOTHING or not isinstance(n, int) or float(n) in self.wanted_numbers or float(n + other) not in self.wanted_numbers:
            return got
        return got[0] | {n + other}, got[1]

    def _half(self, a: ast.AST, b: ast.AST, sc: Scope) -> str:
        """Both sides lose what tells the value from a wrong one: ``bool(answer) == bool(212.0)``, ``text[0] == "212.0"[0]``."""
        for want in (x for x in (a, b) if not self._answers(x, sc)):
            if isinstance(want, ast.Call) and isinstance(want.func, ast.Name) and want.func.id in ("bool", "type") and want.args:
                return f"{want.func.id}() of the expected value is the same for many wrong ones: compare the value itself"
            if isinstance(want, ast.Subscript) and (isinstance(want.slice, ast.Slice) or isinstance(self._number(want.slice, sc), int)) \
                    and isinstance(self._literal(want.value, sc), str):
                return "only a part of the expected text is compared: compare the whole text"
            if isinstance(want, ast.Call) and isinstance(want.func, ast.Attribute) and isinstance(self._literal(want.func.value, sc), str) and (
                    want.func.attr in ("replace", "translate", "partition", "rpartition", "count", *_CASES) or want.func.attr in (
                    "strip", "lstrip", "rstrip") and want.args and str(self._literal(want.args[0], sc)).strip()):
                return f"{want.func.attr}() of the expected text is the same for other texts: compare the whole text as it came"
            got = b if want is a else a
            if not self.any_case and isinstance(got, ast.Call) and isinstance(got.func, ast.Attribute) and got.func.attr in _CASES and self._is_wanted(want, sc) \
                    and isinstance(self._literal(want, sc), str) and not any("header" in str(getattr(n, "attr", getattr(n, "id", ""))) for n in self._made_of(got, sc)):
                return f"{got.func.attr}() lets the text pass in another case: compare it as it came"
        return ""

    def _literal(self, e: ast.AST, sc: Scope) -> Any:
        """The constant a name or an expression is, or None."""
        defs = self._defs(e, sc) if isinstance(e, ast.Name) else []
        return self._literal(defs[0][0], defs[0][2]) if len(defs) == 1 and not defs[0][1] and defs[0][0] is not e else constant_of(e, {})

    def _own_equal(self, x: ast.AST, y: ast.AST, sc: Scope) -> Credit | None:
        """``Near(212.0) == answer`` with a class of the file that has its own ``__eq__``: what that method makes sure."""
        it = self._object(x, sc)
        if it is None or self._method(it[0], "__eq__") is None:
            return None
        takes = [a.arg for a in self._method(it[0], "__eq__").args.args][-1:]
        if not any(isinstance(n, ast.Name) and n.id in takes for r in self._returns(self._method(it[0], "__eq__")) for n in ast.walk(r)) \
                and not any(isinstance(n, ast.Assert) for n in _own_nodes(self._method(it[0], "__eq__"))):
            self._loosely(x, f"{it[0].name}.__eq__ does not say what it compared")
            return NOTHING
        call = self._keep(("eq", id(x), id(y)), lambda: ast.fix_missing_locations(ast.copy_location(
            ast.Call(ast.Attribute(x, "__eq__", ast.Load()), [y], []), x)))
        if self._keep(("within", id(call), id(sc)), lambda: True) and (got := self._check_call(call, sc, True, 3)) != NOTHING:
            return got
        self.checked.add(self._running)
        self._unread(call, f"{it[0].name}.__eq__")
        return NOTHING

    def _unread(self, at: ast.AST, what: str) -> None:
        text = f"{what}() in line {getattr(at, 'lineno', 0)}"
        if text not in self.unfollowed:
            self.unfollowed.append(text)
            self.unread.append(text)

    def _made_of(self, e: ast.AST, sc: Scope, deep: int = 0) -> Iterable[ast.AST]:
        """The nodes of an expression and of what its names stand for."""
        for n in ast.walk(e):
            yield n
            if isinstance(n, ast.Name) and deep < 4:
                for x, _i, s, _m in self._defs(n, sc):
                    if x is not e and not isinstance(x, (*_FUNCTIONS, ast.ClassDef)):
                        yield from self._made_of(x, s, deep + 1)

    def _without_order(self, a: ast.AST, b: ast.AST, sc: Scope) -> bool:
        """Every side that holds the answer is sorted by the test or a set, so any order passes; ``x == sorted(x)`` does show it."""
        def bare(e: ast.AST, s: Scope, deep: int = 0) -> bool:
            if isinstance(e, ast.Name) and deep < 5 and len(d := self._defs(e, s)) == 1 and d[0][1] and isinstance(d[0][0], (ast.Tuple, ast.List)):
                got = self._elements(*d[0][:3])                             # first, last = min(texts), max(texts)
                return len(got) == 1 and got[0][0] is not d[0][0] and bare(*got[0], deep + 1)
            if isinstance(e, ast.Name) and deep < 5 and len(d := self._defs(e, s)) == 1 and (not d[0][1] or isinstance(d[0][0], ast.Call) and bare(
                    d[0][0], d[0][2], deep + 1)):
                if (hit := s.find(e.id)) is not None and e.id in hit[0].sorted:
                    return True
                return bare(d[0][0], d[0][2], deep + 1)
            if isinstance(e, ast.Name) and (hit := s.find(e.id)) is not None and e.id in hit[0].sorted:
                return True                                                 # rows.sort(key=...) before the comparison
            if isinstance(e, (ast.ListComp, ast.GeneratorExp)) and len(e.generators) == 1 and deep < 5:
                return bare(e.generators[0].iter, s, deep + 1)
            if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id in ("list", "tuple", "map") and e.args and deep < 5:
                return bare(e.args[-1], s, deep + 1)
            if isinstance(e, ast.IfExp):                                    # t if t[0] == "apple" else t[::-1]
                return self._answers(e.test, s) and any(_other_order(x) for x in ast.walk(e))
            return isinstance(e, ast.SetComp) or isinstance(e, ast.Set) or isinstance(e, ast.Call) and (
                isinstance(e.func, ast.Name) and e.func.id in ("sorted", "set", "frozenset", "Counter", "min", "max")
                or call_name(e.func) in ("nsmallest", "nlargest"))
        held = [e for e in (a, b) if self._answers(e, sc)]
        return bool(held) and all(bare(e, sc) for e in held)

    def _overwritten(self, e: ast.AST, sc: Scope) -> set:
        """The literals of an expected value that the test replaced by the answer before it compares: ``want.update(answer)``,
        ``want["f"] = answer["f"]``."""
        while isinstance(e, (ast.Subscript, ast.Attribute)):
            e = e.value
        hit = sc.find(e.id) if isinstance(e, ast.Name) else None
        out: set = set()
        for put, s in hit[0].updates.get(e.id, ()) if hit is not None else ():
            if not self._answers(put, s) and any(self._answers(x, at) for x, i, at, m in hit[1] if x is not put and not isinstance(x, ast.Dict)):
                out |= self._commit([(put, "")], s, True)[0]                # answer.update(want): then the answer holds what was put there
            named = isinstance(put, ast.Dict) and all(k is not None for k in put.keys)
            keys = [ast.unparse(k) for k, v in zip(put.keys, put.values) if self._answers(v, s)] if named else None
            if keys == [] or keys is None and not self._answers(put, s):
                continue
            for x, i, at, m in hit[1]:
                if isinstance(x, ast.Dict) and not i and not m:
                    for k, v in zip(x.keys, x.values):
                        if k is not None and (keys is None or ast.unparse(k) in keys) and not self._answers(v, at):
                            got = self._commit([(v, ""), *([(k, "")] if keys is None else [])], at, True)
                            out |= got[0]
        return out

    def _entries_put(self, e: ast.AST, sc: Scope, deep: int = 0) -> list[tuple[ast.AST, ast.AST]]:
        """The entries that the test itself puts beside those of the answer: ``{**answer, "qty": 2}``, ``answer | {...}``,
        ``ChainMap({...}, answer)``, ``dict(answer, qty=2)``."""
        defs = self._defs(e, sc)
        if len(defs) == 1 and not defs[0][1] and deep < 5 and defs[0][0] is not e:
            return self._entries_put(defs[0][0], defs[0][2], deep + 1)
        parts: list[ast.AST] = []
        out: list[tuple[ast.AST, ast.AST]] = []
        if isinstance(e, ast.Dict):
            parts, out = [v for k, v in zip(e.keys, e.values) if k is None], [(k, v) for k, v in zip(e.keys, e.values) if k is not None]
        elif isinstance(e, ast.BinOp) and isinstance(e.op, ast.BitOr):
            parts = [e.left, e.right]
        elif isinstance(e, ast.Call) and call_name(e.func) in ("ChainMap", "dict"):
            parts = [*e.args, *(k.value for k in e.keywords if k.arg is None)]
            out = [(ast.Constant(k.arg), k.value) for k in e.keywords if k.arg]
        if not any(self._answers(p, sc) for p in parts):
            return []                                                       # nothing of the answer is under them
        return [(k, v) for k, v in [*out, *(x for p in parts for x in self._literal_entries(p, sc, deep + 1))] if not self._answers(v, sc)]

    def _literal_entries(self, e: ast.AST, sc: Scope, deep: int) -> list[tuple[ast.AST, ast.AST]]:
        defs = self._defs(e, sc)
        if len(defs) == 1 and not defs[0][1] and deep < 5 and defs[0][0] is not e:
            return self._literal_entries(defs[0][0], defs[0][2], deep + 1)
        return [(k, v) for k, v in zip(e.keys, e.values) if k is not None] if isinstance(e, ast.Dict) and None not in e.keys else self._entries_put(e, sc, deep + 1)

    def _put_there(self, got: ast.AST, want: ast.AST, sc: Scope) -> set:
        """What a whole answer is compared with although the test put it there: ``{**answer, "qty": 2} == {"text": "milk", "qty": 2}``."""
        if self._answers(want, sc) or not (held := self._entries_put(got, sc)):
            return set()
        mine = {ast.unparse(k) for k, _v in held}
        other = {repr(self._literal(v, sc)) for k, v in self._literal_entries(want, sc, 0) if ast.unparse(k) not in mine}
        return {v for _k, x in held if (v := self._literal(x, sc)) is not None and repr(v) not in other}

    def _stand_ins(self, e: ast.AST, sc: Scope) -> list[ast.AST]:
        """The literals an expression is worth when the answer does not have what is read."""
        if isinstance(e, ast.Subscript) and (held := self._entries_put(e.value, sc)):      # {**answer, "qty": 2}["qty"]
            return [v for k, v in held if ast.unparse(k) == ast.unparse(e.slice)]
        defs = self._defs(e, sc)
        if len(defs) == 1 and not defs[0][1]:
            return self._stand_ins(defs[0][0], defs[0][2]) if defs[0][0] is not e and not isinstance(defs[0][0], ast.Name) else []
        if isinstance(e, ast.IfExp):                                        # got if got == want else want
            return [x for x in (e.body, e.orelse) if not self._answers(x, sc)]
        picked = e.values if isinstance(e, ast.BoolOp) else e.args[1:] if isinstance(e, ast.Call) and call_name(e.func) in ("get", "pop", "setdefault") else []
        if isinstance(e, ast.Call) and call_name(e.func) == "get" and isinstance(e.func, ast.Attribute) and e.args:
            picked = [*picked, *(v for k, v in self._entries_put(e.func.value, sc) if ast.unparse(k) == ast.unparse(e.args[0]))]
        return [x for x in picked if isinstance(x, (ast.Constant, ast.UnaryOp, ast.Dict, ast.List))]

    def _members(self, e: ast.AST, sc: Scope, deep: int = 0) -> list[ast.AST] | None:
        if isinstance(e, (ast.Tuple, ast.List, ast.Set)) and not any(isinstance(x, ast.Starred) for x in e.elts):
            return list(e.elts)
        if isinstance(e, ast.Dict) and all(k is not None for k in e.keys):
            return list(e.keys)
        if isinstance(e, ast.Call) and call_name(e.func) in ("set", "frozenset", "tuple", "list") and len(e.args) == 1:
            return self._members(e.args[0], sc, deep + 1)
        defs = self._defs(e, sc)
        return self._members(defs[0][0], defs[0][2], deep + 1) if len(defs) == 1 and not defs[0][1] and deep < 5 else None

    def _is_wanted(self, e: ast.AST, sc: Scope) -> bool:
        v = self._number(e, sc)
        if v is None:
            v = constant_of(e, {})
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v) in self.wanted_numbers
        return isinstance(v, str) and v.strip().lower() in self.wanted

    def _tight(self, of: Iterable[ast.AST], limits: Iterable[ast.AST], sc: Scope) -> bool:
        """A tolerance that still tells the value from a wrong one: about 1 in 400 of it, a cent for a small one (V-SAA-02: 10 %
        let 230 pass for 212). A tolerance the criterion states itself is right."""
        of = list(of)
        near = [abs(v) for v in numbers(together([self._commit([(x, "")], sc, True) for x in of])[0]) if v]
        size = min(near, default=1.0)
        ls = [abs(v) * (size if rel else 1) for v, rel in ((self._number(x, sc), k == "rel") for x, k in limits) if v is not None
              and abs(v) not in self.wanted_numbers]
        if max(ls, default=0) <= max(0.0025 * size, 0.011):
            return True
        for x in of:
            self._loosely(x, f"a tolerance of {max(ls):g} lets a wrong value pass: name the value the criterion states, with a tolerance for rounding only")
        return False

    def _answers(self, e: ast.AST, sc: Scope) -> bool:
        """Whether an expression depends on the candidate's answer."""
        key = (id(e), id(sc))
        if key in self._asking:                                             # last = last or answer: asked while it is found out
            return False
        self._asking.add(key)
        held = self.answered, self.got, self.seen
        self.answered, self.got, self.seen = False, {"": set(), "sent": set()}, set()
        self._follow(e, sc, (), "")
        out = self.answered
        self.answered, self.got, self.seen = held
        self._asking.discard(key)
        return out

    def _commit(self, parts: Iterable[tuple[ast.AST, str]], sc: Scope, answered: bool = False) -> Credit:
        held = self.answered, self.got, self.seen
        self.answered, self.got, self.seen = answered, {"": set(), "sent": set()}, set()
        for e, mode in parts:
            self._follow(e, sc, (), mode)
        out = NOTHING
        if self.answered:
            self.checked.add(self._running)
            out = frozenset(self.got[""]), frozenset(self.got["sent"])
            self.answers.append(out)
        self.answered, self.got, self.seen = held
        return out

    def _sends(self, call: ast.Call, sc: Scope) -> None:
        """What a statement sends whose answer nothing may ever look at: the first of two requests of a When."""
        held = self.answered, self.got, self.seen
        self.answered, self.got, self.seen = False, {"": set(), "sent": set()}, set()
        self._follow(call, sc, (), "")
        self.requests |= self.got["sent"]
        self.answered, self.got, self.seen = held

    # ---- the flow of one expression
    def _root(self, f: ast.AST) -> str:
        """The imported thing a call's function belongs to ("urllib.request.urlopen"), or ""."""
        names = []
        while isinstance(f, ast.Attribute):
            names.append(f.attr)
            f = f.value
        if isinstance(f, ast.Name) and f.id in self.imports:
            return ".".join([self.imports[f.id], *reversed(names)])
        return ""

    def _number(self, e: ast.AST, sc: Scope, deep: int = 0) -> int | float | None:
        """The number an expression of literals is worth: 100 * 9 / 5 + 32."""
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, (int, float)) and not isinstance(e.value, bool) else None
        if deep > 8:
            return None
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, (ast.USub, ast.UAdd)):
            v = self._number(e.operand, sc, deep + 1)
            return None if v is None else -v if isinstance(e.op, ast.USub) else v
        if isinstance(e, ast.BinOp):
            a, b = self._number(e.left, sc, deep + 1), self._number(e.right, sc, deep + 1)
            if a is None or b is None:
                return None
            try:
                return {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Div: lambda: a / b,
                        ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b,
                        ast.Pow: lambda: a ** b if abs(a) < 1e4 and abs(b) < 16 else None}.get(type(e.op), lambda: None)()
            except (ArithmeticError, ValueError):
                return None
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id == "abs" and len(e.args) == 1:
            return None if (v := self._number(e.args[0], sc, deep + 1)) is None else abs(v)
        defs = self._defs(e, sc)
        return self._number(defs[0][0], defs[0][2], deep + 1) if len(defs) == 1 and not defs[0][1] else None

    def _text(self, e: ast.AST, sc: Scope, deep: int = 0) -> str | None:
        """A string expression as text with ``_UNKNOWN`` for what only the run knows: f"/notes/{note['id']}"."""
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, str) else e.value.decode("utf-8", "replace") if isinstance(e.value, bytes) else str(e.value)
        if isinstance(e, ast.UnaryOp) or isinstance(e, ast.Call) and call_name(e.func) == "abs":       # f"/add?a={-4}"
            return None if (n := self._number(e, sc)) is None else str(n)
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
        if deep < 8:
            defs = self._defs(e, sc)
            if len(defs) == 1 and not defs[0][1]:
                return self._text(defs[0][0], defs[0][2], deep + 1)
        return None

    def _emit(self, v: Any, mode: str) -> None:
        self.got[mode].add(v if isinstance(v, (str, int, float, bool)) or v is None else str(v))

    def _entries(self, entries: Iterable[tuple], idx: tuple, mode: str) -> None:
        for x, i, s, m in entries:
            if m not in _NOTED:
                self._follow(x, s, (*i, *idx), m or mode)

    def _follow(self, e: ast.AST, sc: Scope, idx: tuple, mode: str) -> None:
        key = (id(e), id(sc), idx, mode)
        self.steps += 1
        if key in self.seen or self.steps > self.BUDGET or sc.depth > 8:
            return
        self.seen.add(key)
        go = lambda x, m=mode, i=(): self._follow(x, sc, i, m)                                       # noqa: E731
        if isinstance(e, ast.Constant):
            self._emit(e.value.decode("utf-8", "replace") if isinstance(e.value, bytes) else e.value, mode)
        elif isinstance(e, (*_FUNCTIONS, ast.ClassDef)):
            return                                                          # a function that is not called here
        elif isinstance(e, ast.Name):
            hit = self._look(e, sc)
            if hit is not None:
                self.answered |= e.id in hit[0].caught
                self._entries(hit[1], idx, mode)
            elif e.id in self.imports:
                self.answered |= self._candidate(self.imports[e.id])
            elif e.id not in self.helpers and e.id not in _BUILTINS and e.id not in ("self", "cls"):
                self.answered = True                                        # a fixture of the runner (capsys, tmp_path)
        elif isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            if idx and isinstance(idx[0], int) and idx[0] < len(e.elts) and not any(isinstance(x, ast.Starred) for x in e.elts):
                go(e.elts[idx[0]], i=idx[1:])
            else:
                for x in e.elts:
                    go(x, i=idx[1:])
        elif isinstance(e, ast.Dict):                                       # V-SAA-02: read as keys (for k in d, set(d)), its values are not
            part = idx[0] if idx else ""
            if mode == "sent" and not idx and None not in e.keys:
                self._sent_body(e, sc)
            last = max((n for n, k in enumerate(e.keys) if k is None and self._answers(e.values[n], sc)), default=0)
            for k, x in list(zip(e.keys, e.values))[last:]:                 # {**want, **answer}: the answer stands over what is before it
                if k is None:
                    go(x, i=(_VALUES, *idx[1:]) if part == _VALUES else (_KEYS,) if idx else ())
                    continue
                if part != _VALUES:
                    go(k)
                if part in ("", _VALUES):
                    go(x, i=idx[1:])
        elif isinstance(e, ast.DictComp) and idx:
            go(e.value if idx[0] == _VALUES else e.key, i=idx[1:])
        elif isinstance(e, ast.Compare) and not any(self._answers(x, sc) for x in (e.left, *e.comparators)):    # 212.0 > 0: true or false, not the value
            return
        elif isinstance(e, (ast.JoinedStr, ast.BinOp, ast.UnaryOp)):       # -5 is one number, not a minus and 5 (V-SAA-05)
            worth = self._number(e, sc)
            if worth is not None:
                self._emit(worth, mode)
                return
            if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mult) and 0 in (self._number(e.left, sc), self._number(e.right, sc)):
                self._emit(0, mode)                                         # whatever the answer was
                return
            text = self._text(e, sc)
            if text is not None:
                self._emit(text, mode)
            for x in ast.iter_child_nodes(e):
                go(x.value if isinstance(x, ast.FormattedValue) else x)
        elif isinstance(e, ast.Attribute):
            self._attribute(e, sc, idx, mode)
        elif isinstance(e, ast.Subscript):
            mine = {v for pair in self._entries_put(e.value, sc) for x in pair if (v := self._literal(x, sc)) is not None}
            mine -= self.got[mode] if mine else set()
            go(e.value)
            self.got[mode] -= mine                                          # ChainMap({"qty": 2}, answer)["text"] says nothing of qty
            if not (isinstance(e.slice, ast.Constant) and isinstance(e.slice.value, int)):
                go(e.slice)                                                 # b["f"]: the key is part of what is read
        elif isinstance(e, ast.Call):
            self._follow_call(e, sc, idx, mode)
        elif isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            go(e.elt, i=idx[1:])
            for g in e.generators:
                for x in g.ifs:
                    go(x)
        elif isinstance(e, ast.BoolOp) or isinstance(e, ast.IfExp) and self._answers(e.test, sc):
            for x in e.values if isinstance(e, ast.BoolOp) else (e.body, e.orelse):
                if self._answers(x, sc):                                    # (answer or 212.0): the literal stands in for it
                    go(x)
        elif isinstance(e, ast.Lambda):                                     # key=lambda n: n["created_at"]
            own = self._keep(("lambda", id(e), id(sc)), lambda: Scope(None, sc, sc.depth + 1))
            for a in e.args.posonlyargs + e.args.args + e.args.kwonlyargs:
                own.defs.setdefault(a.arg, [])
            self._follow(e.body, own, idx, mode)
        else:
            for x in ast.iter_child_nodes(e):
                go(x)

    def _sent_body(self, e: ast.Dict, sc: Scope) -> None:
        """The fields a request carries, with their values where the test's own text says them all."""
        keys = [self._literal(k, sc) for k in e.keys]
        values = [n if (n := self._number(v, sc)) is not None else self._literal(v, sc) for v in e.values]
        whole = all(v is not None or isinstance(x, ast.Constant) for v, x in zip(values, e.values))
        self.bodies.append(dict(zip(keys, values)) if whole and all(isinstance(k, str) for k in keys) else frozenset(map(str, keys)))

    def _attribute(self, e: ast.Attribute, sc: Scope, idx: tuple, mode: str) -> None:
        status = constant_of(e, {})
        if status is not None:
            self._emit(status, mode)                                        # HTTPStatus.NOT_FOUND
            return
        if isinstance(e.value, ast.Name) and e.value.id in ("self", "cls"):
            hit = sc.find(f".{e.attr}")
            self._entries(hit[1] if hit is not None else (), idx, mode)
            return
        it = self._object(e.value, sc)
        if it is not None:                                                  # an object of a class of the file
            fields = it[1].defs.get(f".{e.attr}")
            if fields:
                self._entries(fields, idx, mode)
                return
            h = self._method(it[0], e.attr)
            if h is not None:                                               # a property
                inner = self._call_scope((h, self.module, it[1]), ast.copy_location(ast.Call(e, [], []), e), sc)
                for x in self._returns(h):
                    self._follow(x, inner, idx, mode)
                return
        if e.attr == "args" and any(isinstance(n, ast.Call) and self._root(n.func).startswith("subprocess.") for n in self._made_of(e.value, sc)):
            return                                                          # the command line, not what the program did
        self._follow(e.value, sc, (), mode)

    def _candidate(self, root: str) -> bool:
        import sys
        return bool(root) and root.split(".")[0] not in sys.stdlib_module_names and root.split(".")[0] not in ("pytest", "hypothesis")

    def _count(self, e: ast.AST, sc: Scope, mode: str) -> None:
        """len(made): how many there are, when the test itself made them."""
        for x, i, s, m in ([(e, (), sc, "")] if not isinstance(e, ast.Name) else (self._look(e, sc) or (None, ()))[1]):
            if m == "loop" or isinstance(x, (ast.ListComp, ast.GeneratorExp)):
                x = x if m == "loop" else x.generators[0].iter
                if isinstance(x, ast.Call) and call_name(x.func) == "range" and len(x.args) == 1:
                    n = self._number(x.args[0], s)
                    if n is not None:
                        self._emit(n, mode)
                    continue
            if isinstance(x, (ast.List, ast.Tuple, ast.Set)) and x.elts and not i and m in ("", "loop"):
                self._emit(len(x.elts), mode)
        if not isinstance(e, ast.Constant) and self._answers(e, sc):        # len(str(want)) says nothing of what want is
            self._follow(e, sc, (), mode)

    def _follow_call(self, e: ast.Call, sc: Scope, idx: tuple, mode: str) -> None:
        go = lambda x, m: self._follow(x, sc, (), m)                                                 # noqa: E731
        name, root = call_name(e.func), self._root(e.func)
        kws = [(k.arg, k.value) for k in e.keywords]
        if sc.depth >= 8 or self.steps > self.BUDGET:
            return
        if name == "abs" and (worth := self._number(e, sc)) is not None:   # abs(-4) is 4
            self._emit(worth, mode)
            return
        cls = self._class(e.func, sc)
        for n, f in enumerate([x for x in cls.body if isinstance(x, ast.AnnAssign)] if cls is not None and self._method(cls, "__init__") is None else ()):
            if f.value is not None and n >= len(e.args) and getattr(f.target, "id", "") not in [k for k, _v in kws]:
                self._follow(f.value, self.module, idx, mode)               # a field of a data class that the call leaves at its default
        target = self._callable(e.func, sc)
        if target is not None:                                              # a function of the test: what it returns
            inner = self._call_scope(target, e, sc)
            for x in self._returns(target[0]):
                self._follow(x, inner, idx, mode)
            return
        if name == "len" and isinstance(e.func, ast.Name) and len(e.args) == 1:
            self._count(e.args[0], sc, mode)
            return
        if name in ("max", "min") and len(e.args) > 1 and len({self._answers(a, sc) for a in e.args}) > 1:
            return                                                          # max(answer, 212.0) can be the literal
        if name == "round" and len(e.args) > 1 and (self._number(e.args[1], sc) or 0) < 0:
            return
        if name in ("type", "hasattr", "callable") and isinstance(e.func, ast.Name):  # its type, not the value
            self.answered = self.answered or any(self._answers(a, sc) for a in e.args)
            return
        part = {"keys": (_KEYS, *idx[1:]), "values": (_VALUES, *idx[1:]), "items": {0: (_KEYS, *idx[2:]), 1: (_VALUES, *idx[2:])}.get(
            idx[1] if len(idx) > 1 else None, ())}.get(name) if isinstance(e.func, ast.Attribute) and not e.args else None
        if part is not None:                                                # want.keys() are not its values
            if not root and self._object(e.func.value, sc) is None:
                self._follow(e.func.value, sc, part, mode)
                return
        if name in ("list", "tuple", "set", "frozenset", "sorted", "reversed", "iter") and isinstance(e.func, ast.Name) and e.args:
            self._follow(e.args[0].value if isinstance(e.args[0], ast.Starred) else e.args[0], sc, (None, *idx[1:]), mode)
            for k, v in kws:
                if k == "key":
                    go(v, mode)
            return
        if name == "dict" and isinstance(e.func, ast.Name) and idx:         # dict(f=212.0) read as keys or as values
            for a in e.args:
                self._follow(a, sc, idx, mode)
            for k, v in kws:
                if k and idx[0] != _VALUES:
                    self._emit(k, mode)
                if k is None or idx[0] == _VALUES:
                    self._follow(v, sc, idx, mode)
            return
        args_mode = mode
        if root:
            pure = any(root == m or root.startswith(m + ".") for m in _PURE_MODULES) and not root.startswith(("http.client", "http.server"))
            if not pure:
                self.answered = True                                        # a request, a process, a file, the clock, the candidate
                args_mode = mode if root.split(".")[0] in _FILE_MODULES else "sent"
        elif isinstance(e.func, ast.Attribute):
            self._note(e, sc)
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
        stand_in = 1 if name in ("get", "pop", "getheader") else 2 if name in ("getattr", "next") else 99
        given = e.args[:stand_in] if len(e.args) > stand_in and self._answers(e.args[0] if stand_in == 2 else e.func, sc) else e.args
        for a in given:                                                     # answer.get("f", 212.0): not the default
            go(a.value if isinstance(a, ast.Starred) else a, args_mode)
        for k, v in kws:
            if name == "timeout" or k == "timeout":
                go(v, mode)                                                 # the call fails when the answer takes longer
            elif not (name in ("approx", "isclose") or k in ("id", "ids", "msg", "ndigits")):
                go(v, args_mode)
                if name == "dict" and k:
                    self._emit(k, args_mode)


# ---------------------------------------------------------------------------------------- a value among the literals
_NUM = re.compile(r"-?\d+(?:[.,_]\d+)*")
_UNIT_FACTORS = {"ms": (1, 0.001), "s": (1, 1000), "min": (1, 60, 60000), "h": (1, 60, 3600), "days": (1, 24, 86400),
                 "kb": (1, 1000, 1024), "mb": (1, 1000 ** 2, 1024 ** 2), "gb": (1, 1000 ** 3, 1024 ** 3), "%": (1, 0.01)}
_SEGMENT = re.compile(r"<[A-Za-z_][\w .-]*>|\{[A-Za-z_]\w*\}|(?<=/):[A-Za-z_]\w*")


def numbers(literals: Iterable[Any]) -> set[float]:
    """The numbers of a set of literals: the numeric ones, and those written in a string ("212.0" in '{"f": 212.0}')."""
    out = set()
    for v in literals:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out.add(float(v) if abs(v) < 1e308 else -math.inf if v < 0 else math.inf)      # 10**400 is no float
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


def carried(t: str, literals: Iterable[Any]) -> bool:
    """Whether a value is among literals, as text of its own or as an equal number."""
    literals = list(literals)
    if re.fullmatch(r"-?\d+(?:\.\d+)?", t):
        return float(t) in numbers(literals)
    return _names_text(t, [str(x) for x in literals])


def _json_carried(v: Any, flow: Flow) -> bool:
    if isinstance(v, dict):
        return all(value_present(str(k), flow) and _json_carried(x, flow) for k, x in v.items())
    if isinstance(v, list):
        return all(_json_carried(x, flow) for x in v)
    return v is None or isinstance(v, bool) or value_present(str(v), flow)     # ``assert b["ok"]`` states true


_ONE_NUMBER = re.compile(r"-?(?:\d{1,3}(?:,\d{3})+|\d+(?:_\d+)*)(?:\.\d+)?")


def _number(text: str) -> float | None:
    """The number a text is, or None when it is none: a version ("1.2.3"), an address, a date, a list ("1,2,3"), "1.234,50" (FR-08-1).
    A comma separates thousands only before groups of three digits (FR-08-3)."""
    return float(text.replace(",", "").replace("_", "")) if _ONE_NUMBER.fullmatch(text) else None


def _stands_whole(t: str, texts: Iterable[str]) -> bool:
    """``t``, which begins or ends with a number, stands in one of the texts and not as a piece of a longer one: "1.2.3" is not in
    "1.2.3.4" or "11.2.3", "1,234.50" not in "-1,234.50"."""
    rx = re.compile(r"(?<![\w.,])(?<!(?<!\w)-)" + re.escape(t) + r"(?![\w]|[.,]\d)", re.IGNORECASE)
    return any(rx.search(x) for x in texts)


def _names_text(t: str, texts: Iterable[str]) -> bool:
    """``t`` stands in one of the texts as itself, not as a piece of a longer word or number: "5" is not in "8085", "Ann" not
    in "Annex" (SW1-18). ``_`` separates words: "total" is in "grand_total"."""
    left, right = ("(?<![A-Za-z0-9])" if t[:1].isalnum() else ""), ("(?![A-Za-z0-9])" if t[-1:].isalnum() else "")
    rx = re.compile(left + re.escape(t) + right, re.IGNORECASE)
    return any(rx.search(x) for x in texts)


_ANSWERS = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(/\S*(?:<[^>]+>|\{[^}]+\})\S*)\s+(?:then\s+)?(?:answers?|returns?|gives?|responds?(?:\s+with)?|is)\s+"
                      r"(?:with\s+)?(?:an?\s+)?(?:HTTP\s+)?(?:status\s+)?(\d{3})\b", re.I)


def other_request(then: str, given: str, flow: Flow) -> list[str]:
    """V-SAA-02: "a following GET /notes/<id> answers HTTP 404", where the 404 the test asserts answers only other requests: another
    method, or an id written into the test although the criterion speaks of the one that was created."""
    out = []
    for method, path, status in _ANSWERS.findall(then) if re.search(r"\b(?:creat|POST\b|exist|store|add)", given, re.I) else ():
        cs = [sent for seen, sent in flow.answers if float(status) in numbers(seen) and any(isinstance(x, str) and "/" in x for x in sent)]
        pattern = "".join(re.escape(p) if n % 2 == 0 else "[^/?#]*" + _UNKNOWN + "[^/?#]*" for n, p in enumerate(re.split(r"(<[^>]+>|\{[^}]+\})", path)))
        if cs and not any(method.upper() in {str(x) for x in sent} and any(re.search(pattern, str(x)) for x in sent) for sent in cs):
            out.append(f"{method} {path} answers {status}")
    return out


def value_present(v: str, flow: Flow, extra: str = "", settings: Iterable[str] = ()) -> bool:
    """Whether an explicit criterion value reaches an assertion of the test: as a literal of what is compared with the
    answer (case-insensitive text, or an equal number: ``10_000`` and ``10000.0`` carry "10,000", 0.2 seconds "200 ms");
    a path or an HTTP method also as the request whose answer is asserted; or in the launch settings or the disk
    expectation (``extra``). A JSON body key by key."""
    import json as _json
    t = v.strip().strip("'\"")
    if not t or extra and carried(t, [extra]):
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
        n = _number(unit.group(1))
        if _stands_whole(t, texts) or n is None:
            return _stands_whole(t, texts)
        have = numbers(flow.observed)
        return any(abs(n * f - h) < 1e-9 for f in _UNIT_FACTORS.get((unit.group(2) or "").lower(), (1,)) for h in have)
    if _names_text(t, texts):
        return True
    nums = [_number(x) for x in _NUM.findall(t)]
    return bool(nums) and None not in nums and set(nums) <= numbers(flow.observed)
