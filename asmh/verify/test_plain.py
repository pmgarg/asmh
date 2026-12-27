"""Reads a test that is written plainly: which requests it sends, how often, and what it asserts of their answers.

For asmh/verify/test_capacity.py (SW1-01, V-ZD-01). It knows a small set of statements and calls and raises :class:`Unclear` at the first
thing outside it, so what it does return is what the test does. It is no interpreter: a loop is read once and counted, no value larger
than ``MAX_TEXT`` is made, and nothing of the test is run or computed beyond sums, products and joined texts of constants (V-ZD-06).

What it reads: assignments, asserts, ``with urlopen(...)``, ``for x in range(n)`` or over a list whose length the file states (never one
in another), and helper functions of the file. Requests are urllib, requests and httpx calls and ``subprocess.run`` with a
list. What it trusts: the text of the test, whose author can make it unclear and so a question, and nothing else."""
from __future__ import annotations

import ast
import builtins
import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_TEXT, MAX_STEPS, MAX_DEPTH = 1_000_000, 50_000, 5
MAX_INT = 10**15
_INF = float("inf")
_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
_UNKNOWN_CALLS = frozenset({"os.environ.get", "os.getenv", "uuid.uuid4", "time.time", "time.time_ns", "time.monotonic", "secrets.token_hex", "os.getpid"})
_PURE = frozenset({"len", "str", "int", "float", "repr", "list", "tuple", "sorted", "set", "sum", "any", "all", "max", "min", "dict", "enumerate",
                   "isinstance", "bool", "abs", "round", "zip", "frozenset", "type"})
_SEND_ONLY = frozenset({"timeout", "capture_output", "text", "check", "encoding", "stdout", "stderr"})


class Unclear(Exception):
    """The test does something this module does not read."""

    def __init__(self, node: ast.AST | None, why: str = ""):
        text = ""
        if node is not None:
            try:
                text = " ".join(ast.unparse(node).split())[:80]
            except (RecursionError, ValueError):
                text = type(node).__name__
        super().__init__(f"line {getattr(node, 'lineno', '?')}, {why or 'not a plain statement'}: {text}" if node is not None else why)


@dataclass(frozen=True)
class Sym:
    """A value the file does not state. ``loop``: another one in every round. ``most``: its longest text."""
    name: str
    loop: bool = False
    most: float = _INF


@dataclass(frozen=True)
class Mix:
    """A text of known and unknown parts."""
    parts: tuple

    @property
    def loop(self) -> bool:
        return any(getattr(p, "loop", False) for p in self.parts)


@dataclass(eq=False)
class Req:
    """One request form. ``count``: how often it is sent; ``ok``: every time a 2xx (an exit code 0) is asserted."""
    kind: str                       # http | cli
    method: str
    target: Any                     # the address, or the list of the command's words
    body: Any = None
    others: dict = field(default_factory=dict)
    count: int = 1
    looped: bool = False
    round: int = 0                  # which loop of the test sends it
    direct: bool = True             # that loop stands in the test function itself
    ok: bool = False
    node: ast.AST | None = None


@dataclass(frozen=True)
class Answer:
    """What came back for a request, or a part of it."""
    req: Req
    part: str = "response"          # response | status | data
    path: str = ""


@dataclass(frozen=True)
class Encoded:
    """A dict or list as JSON or as a form."""
    value: Any


@dataclass(frozen=True)
class _Ref:
    """An imported or built-in name."""
    name: str


@dataclass(frozen=True)
class _Request:
    url: Any
    method: Any
    body: Any
    headers: Any


@dataclass
class Bound:
    """An assert on the answers of ``reqs`` that compares with the constants ``values``."""
    reqs: tuple[Req, ...]
    values: tuple
    looped: bool


def _join(parts: list[Any]) -> Any:
    out: list[Any] = []
    for p in parts:
        for q in p.parts if isinstance(p, Mix) else (p,):
            if isinstance(q, (int, float)) and not isinstance(q, bool):
                q = str(q)
            if isinstance(q, str) and out and isinstance(out[-1], str):
                out[-1] += q
            elif q != "":
                out.append(q)
    if sum(len(x) for x in out if isinstance(x, str)) > MAX_TEXT:
        raise Unclear(None, "a text that is too long to read")
    return "" if not out else out[0] if len(out) == 1 and isinstance(out[0], str) else Mix(tuple(out))


def answers(v: Any, deep: int = 0) -> list[Answer]:
    """Every answer a value is made of."""
    if isinstance(v, Answer):
        return [v]
    if deep > 8:
        return []
    if isinstance(v, Mix):
        return [a for p in v.parts for a in answers(p, deep + 1)]
    if isinstance(v, Encoded):
        return answers(v.value, deep + 1)
    if isinstance(v, dict):
        return [a for x in v.values() for a in answers(x, deep + 1)]
    if isinstance(v, (list, tuple)):
        return [a for x in v[:200] for a in answers(x, deep + 1)]
    return []


def _stated(v: Any) -> bool:
    """Whether the file states if the value is true: a constant, or a list, dict or body whose length is known."""
    return isinstance(v, (dict, list, tuple, str, int, float, range, type(None), Encoded))


def looped(v: Any) -> bool:
    """Whether a value differs from round to round."""
    if isinstance(v, dict):
        return any(looped(x) for x in v.values())
    if isinstance(v, (list, tuple)):
        return any(looped(x) for x in v[:200])
    return looped(v.value) if isinstance(v, Encoded) else bool(getattr(v, "loop", False))


class Plain:
    """The test functions of a file, each read on its own. ``extra``: why the file does more than its test functions say, or "".
    ``unread``: a value of the file that is not plain; it matters where a test uses it, and for what the file does in all."""

    def __init__(self, tree: ast.Module):
        self.extra = self.unread = ""
        self.names: dict[str, Any] = {}
        self.tests: list[ast.FunctionDef] = []
        self.values: dict[str, Any] = {}
        self.steps = 0
        bound: dict[str, int] = {}
        brought: dict[str, _Ref] = {}
        for node in tree.body:
            for one in _single(node):                         # "import urllib.request, urllib.error" binds one name to one module, twice
                new = _imports(one) if isinstance(one, (ast.Import, ast.ImportFrom)) else {}
                for x in _bindings(one):
                    bound[x] = bound.get(x, 0) + (x not in new or brought.get(x) != new[x])
                brought |= new
        for n in ast.walk(tree):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                for x in n.names:
                    bound[x] = 2
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.names.update({k: v for k, v in _imports(node).items() if bound[k] == 1})
                if any(a.name == "*" for a in node.names):
                    self._more(node, "names from another module")
            elif isinstance(node, ast.FunctionDef):
                if bound[node.name] != 1:
                    self._more(node, "a name that is bound twice")
                elif node.name.startswith("test"):
                    self.tests.append(node)
                else:
                    self.names[node.name] = node
                    if node.decorator_list or re.match(r"(setup|teardown|pytest_)", node.name):
                        self._more(node, "a fixture or set-up")
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                x = node.targets[0].id
                if bound[x] == 1:
                    self.names[x] = node.value
                if x in ("pytestmark", "__test__"):
                    self._more(node, "a mark of the whole file")
                elif any(isinstance(n, ast.Call) for n in ast.walk(node.value)):
                    try:
                        self._name(node.value, x)
                    except Unclear as e:
                        self.unread = self.unread or str(e)
            elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
                self._more(node, "a statement of the file outside its test functions")

    def _more(self, node: ast.AST | None, why: str) -> None:
        self.extra = self.extra or str(Unclear(node, why))

    def _name(self, at: ast.AST, name: str) -> Any:
        if name not in self.values:
            node = self.names[name]
            if isinstance(node, (_Ref, ast.FunctionDef)):
                return node
            self.values[name] = Sym(name)                    # a constant that needs itself
            run = _Run(self)
            self.values[name] = run.value(node, {})
            if run.events:
                raise Unclear(at, "a request outside a test function")
        return self.values[name]

    def read(self, test: ast.FunctionDef) -> list[Any]:
        """The requests (:class:`Req`) and the compared answers (:class:`Bound`) of one test function, in their order."""
        run = _Run(self)
        if test.decorator_list:
            raise Unclear(test.decorator_list[0], "a mark or decorator")
        a = test.args
        env: dict[str, Any] = {x.arg: Sym(f"fixture {x.arg}") for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]}
        if a.defaults or a.vararg or a.kwarg:
            raise Unclear(test, "arguments with defaults")
        try:
            run.block(test.body, env, 0)
        except RecursionError:
            raise Unclear(test, "too deeply nested") from None
        return run.events


def _bindings(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [(a.asname or a.name).split(".")[0] if isinstance(node, ast.Import) else a.asname or a.name for a in node.names]
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            out.append(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.ClassDef)):
            out.append(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out += _bindings(n)
    return out


def _single(node: ast.stmt) -> list[ast.stmt]:
    """An import of several modules as one import each; any other statement as it is."""
    if isinstance(node, ast.Import):
        return [ast.Import([a]) for a in node.names]
    if isinstance(node, ast.ImportFrom):
        return [ast.ImportFrom(node.module, [a], node.level) for a in node.names]
    return [node]


def _imports(node: ast.Import | ast.ImportFrom) -> dict[str, _Ref]:
    if isinstance(node, ast.Import):
        return {(a.asname or a.name.split(".")[0]): _Ref(a.name if a.asname else a.name.split(".")[0]) for a in node.names}
    return {a.asname or a.name: _Ref(f"{node.module}.{a.name}") for a in node.names if a.name != "*" and not node.level}


class _Run:
    def __init__(self, file: Plain):
        self.file, self.events = file, []
        self.loop: int | None = None                         # how often the present loop runs
        self.loops, self.direct = 0, True
        self.fresh = 0

    # ---------------------------------------------------------------------------------------------- statements
    def block(self, body: list[ast.stmt], env: dict[str, Any], deep: int) -> tuple[bool, Any]:
        """(whether it returned, what). ``deep``: 0 in the test function, more in helpers."""
        maybe: list[Any] = []
        was: dict[Req, bool] = {}                             # what was asserted before the function may have returned
        for s in body:
            self.file.steps += 1
            if self.file.steps > MAX_STEPS:
                raise Unclear(s, "too long to read")
            if isinstance(s, ast.If):
                got = self._if(s, env, deep, maybe)
                was = was or ({e: e.ok for e in self._sent()} if maybe else {})
            elif isinstance(s, ast.Return):
                if deep == 0:
                    raise Unclear(s, "the test may end here")
                got = True, None if s.value is None else self.value(s.value, env)
            else:
                got = self._statement(s, env, deep)
            if maybe and len(self._sent()) != len(was):
                raise Unclear(s, "a request that is sent only sometimes")
            if got[0]:
                for e, ok in was.items():
                    e.ok = ok
                for m in maybe:
                    self._same(s, m, got[1])
                return got
        if maybe:
            raise Unclear(body[-1], "a function that returns only sometimes")
        return False, None

    def _sent(self) -> list[Req]:
        return [e for e in self.events if isinstance(e, Req)]

    def _same(self, at: ast.AST, one: Any, two: Any) -> None:
        """Two ways to return: the status of the answer stands in the same place."""
        def status(v: Any) -> Any:
            if isinstance(v, (tuple, list)):
                return [status(x) for x in v]
            return v if isinstance(v, Answer) and v.part in ("status", "response") else isinstance(v, int) and not isinstance(v, bool)
        if status(one) != status(two):
            raise Unclear(at, "two different ways to return")

    def _if(self, s: ast.If, env: dict[str, Any], deep: int, maybe: list[Any]) -> tuple[bool, Any]:
        test = self.value(s.test, env)
        if _stated(test):
            return self.block(s.body if test else s.orelse, env, deep)
        if s.orelse or deep == 0:
            raise Unclear(s, "a condition the file does not decide")
        if all(isinstance(x, ast.Raise) for x in s.body):
            return False, None                                # it only makes the test fail
        before = len(self.events)
        done, got = self.block(s.body, dict(env), deep)
        if not done or len(self.events) != before:
            raise Unclear(s, "a condition the file does not decide")
        maybe.append(got)
        return False, None

    def _statement(self, s: ast.stmt, env: dict[str, Any], deep: int) -> tuple[bool, Any]:
        if isinstance(s, ast.Expr):
            self.value(s.value, env)
        elif isinstance(s, ast.Pass):
            pass
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            env.update(_imports(s))
        elif isinstance(s, (ast.Assign, ast.AnnAssign)):
            targets = s.targets if isinstance(s, ast.Assign) else [s.target]
            if s.value is not None:
                v = self.value(s.value, env)
                for t in targets:
                    self._bind(t, v, env)
        elif isinstance(s, ast.Assert):
            self._assert(s.test, env)
        elif isinstance(s, ast.With):
            for item in s.items:
                v = self.value(item.context_expr, env)
                if not (isinstance(v, Answer) and v.part == "response"):
                    raise Unclear(s)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, v, env)
            return self.block(s.body, env, deep)
        elif isinstance(s, ast.Try):
            return self._try(s, env, deep)
        elif isinstance(s, ast.For):
            self._for(s, env, deep)
        else:
            raise Unclear(s)
        return False, None

    def _try(self, s: ast.Try, env: dict[str, Any], deep: int) -> tuple[bool, Any]:
        """A helper that gives back the status of a refusal instead of raising it."""
        if deep == 0 or s.orelse or s.finalbody:
            raise Unclear(s)
        before = len(self.events)
        done, got = self.block(s.body, env, deep)
        sent = [e for e in self.events[before:] if isinstance(e, Req)]
        for h in s.handlers:
            if not (isinstance(h.type, (ast.Name, ast.Attribute)) and ast.unparse(h.type).endswith("HTTPError")) or len(sent) != 1:
                raise Unclear(s)
            if len(h.body) == 1 and isinstance(h.body[0], ast.Raise):
                continue
            inner = dict(env)
            if h.name:
                inner[h.name] = Answer(sent[0])
            kept = len(self.events)
            back, other = self.block(h.body, inner, deep)
            if not done or not back or len(self.events) != kept:
                raise Unclear(s)
            self._same(h, other, got)
            sent[0].ok = False                                # what the body asserted may have been caught here
        return done, got

    def _for(self, s: ast.For, env: dict[str, Any], deep: int) -> None:
        if s.orelse or self.loop is not None:
            raise Unclear(s, "a loop inside a loop")
        over = self.value(s.iter, env)
        if not isinstance(over, (list, tuple, range)):
            raise Unclear(s, "a loop whose length the file does not state")
        for x in _bindings(s):
            env.pop(x, None)                                  # nothing is carried from round to round
        self._bind(s.target, self._each(over), env)
        self.loop, self.loops, self.direct = len(over), self.loops + 1, deep == 0
        if self.block(s.body, env, deep)[0]:
            raise Unclear(s, "a loop that ends early")
        self.loop = None
        for x in _bindings(s):
            env[x] = Sym(f"after the loop {x}")

    def _each(self, over: Any) -> Any:
        """One element for all: what they have in common, else a value of the loop."""
        self.fresh += 1
        if over and all(isinstance(x, tuple) and len(x) == len(over[0]) for x in over[:1000]):
            return tuple(self._each([x[i] for x in over[:1000]]) for i in range(len(over[0])))
        if over and isinstance(over[0], dict):
            if any(not isinstance(x, dict) or x.keys() != over[0].keys() for x in over):
                raise Unclear(None, "a loop over different things")
            return {k: self._each([x[k] for x in over]) for k in over[0]}
        first = over[0] if over else None
        if over and not isinstance(over, range) and all(type(x) is type(first) and x == first for x in over):
            return first
        most = 12 if isinstance(over, range) else max((len(x) if isinstance(x, str) else 12 if isinstance(x, int) else _INF for x in over), default=0)
        return Sym(f"loop {self.fresh}", loop=True, most=most)

    def _bind(self, t: ast.expr, v: Any, env: dict[str, Any]) -> None:
        if isinstance(t, ast.Name):
            env[t.id] = v
        elif isinstance(t, (ast.Tuple, ast.List)):
            if isinstance(v, Answer):
                for i, x in enumerate(t.elts):
                    self._bind(x, Answer(v.req, "data", f"{v.path}[{i}]"), env)
            elif isinstance(v, (tuple, list)) and len(v) == len(t.elts) and not any(isinstance(x, ast.Starred) for x in t.elts):
                for x, y in zip(t.elts, v):
                    self._bind(x, y, env)
            else:
                raise Unclear(t)
        elif isinstance(t, ast.Subscript) and isinstance(d := self.value(t.value, env), dict) and isinstance(k := self.value(t.slice, env), str):
            if self.loop is not None:
                raise Unclear(t)
            d[k] = v
        else:
            raise Unclear(t)

    # ---------------------------------------------------------------------------------------------- asserts
    def _assert(self, test: ast.expr, env: dict[str, Any]) -> None:
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            for x in test.values:
                self._assert(x, env)
            return
        if not isinstance(test, ast.Compare):
            v = self.value(test, env)
            if isinstance(v, Answer) and v.part == "status" and v.path == "ok":
                v.req.ok = True
            return
        sides = [self.value(x, env) for x in (test.left, *test.comparators)]
        ops = [type(o) for o in test.ops]
        status = [v for v in sides if isinstance(v, Answer) and v.part == "status" and not v.path]
        if len(status) == 1 and self._success(status[0], sides, ops):
            status[0].req.ok = True
        reqs = tuple(dict.fromkeys(a.req for v in sides for a in answers(v) if a.part != "status"))
        if reqs and len(ops) == 1 and ops[0] in (ast.Eq, ast.LtE, ast.Lt, ast.GtE, ast.Gt):
            self.events.append(Bound(reqs, tuple(v for v in sides if isinstance(v, (int, float, str)) and not isinstance(v, bool)), self.loop is not None))

    @staticmethod
    def _success(s: Answer, sides: list[Any], ops: list[type]) -> bool:
        def good(v: Any) -> bool:
            return isinstance(v, int) and not isinstance(v, bool) and (v == 0 if s.req.kind == "cli" else 200 <= v < 300)
        if ops == [ast.Eq]:
            return good(sides[1] if sides[0] == s else sides[0])
        if ops == [ast.In] and sides[0] == s:
            return isinstance(sides[1], (tuple, list)) and bool(sides[1]) and all(map(good, sides[1]))
        return ops == [ast.LtE, ast.Lt] and sides[1] == s and good(sides[0]) and isinstance(sides[2], int) and sides[2] <= 300

    # ---------------------------------------------------------------------------------------------- expressions
    def value(self, e: ast.expr, env: dict[str, Any], deep: int = 0) -> Any:
        self.file.steps += 1
        if self.file.steps > MAX_STEPS:
            raise Unclear(e, "too long to read")
        read = getattr(self, "e_" + type(e).__name__, None)
        if read is None:
            raise Unclear(e)
        return read(e, env)

    def e_Constant(self, e: ast.Constant, env: dict) -> Any:
        return e.value.decode("latin-1") if isinstance(e.value, bytes) else e.value

    def e_Name(self, e: ast.Name, env: dict) -> Any:
        if e.id in env:
            return env[e.id]
        if e.id in self.file.names:
            return self.file._name(e, e.id)
        if hasattr(builtins, e.id):
            return _Ref(e.id)
        raise Unclear(e, "a name the file does not state plainly")

    def e_Tuple(self, e: ast.Tuple, env: dict) -> Any:
        return tuple(self._elements(e, env))

    def e_List(self, e: ast.List, env: dict) -> Any:
        return self._elements(e, env)

    e_Set = e_List

    def _elements(self, e: Any, env: dict) -> list[Any]:
        out: list[Any] = []
        for x in e.elts:
            if isinstance(x, ast.Starred):
                v = self.value(x.value, env)
                if not isinstance(v, (list, tuple)):
                    raise Unclear(x)
                out += v
            else:
                out.append(self.value(x, env))
        return out

    def e_Dict(self, e: ast.Dict, env: dict) -> Any:
        out: dict[str, Any] = {}
        for k, x in zip(e.keys, e.values):
            v = self.value(x, env)
            if k is None:
                if not isinstance(v, dict):
                    raise Unclear(x)
                out.update(v)
                continue
            name = self.value(k, env)
            if not isinstance(name, str):
                raise Unclear(k)
            out[name] = v
        return out

    def e_JoinedStr(self, e: ast.JoinedStr, env: dict) -> Any:
        parts: list[Any] = []
        for x in e.values:
            if isinstance(x, ast.FormattedValue):
                v = self.value(x.value, env)
                parts.append(Sym(f"{v}", looped(v)) if x.format_spec is not None or not isinstance(v, (str, int, float, Sym, Mix, Answer)) else v)
            else:
                parts.append(self.value(x, env))
        return _join(parts)

    def e_BinOp(self, e: ast.BinOp, env: dict) -> Any:
        a, b, op = self.value(e.left, env), self.value(e.right, env), type(e.op)
        if answers(a) or answers(b):
            found = (answers(a) or answers(b))[0]
            return _join([a, b]) if op is ast.Add and isinstance(a, (str, Mix, Sym)) else Answer(found.req, "data", ast.dump(e))
        texts = (str, Mix, Sym)
        if op is ast.Add and (isinstance(a, (str, Mix)) or isinstance(b, (str, Mix))) and isinstance(a, texts) and isinstance(b, texts):
            return _join([a, b])
        if op is ast.Mod and isinstance(a, str):
            given = b if isinstance(b, tuple) else (b,)
            pieces = re.split(r"%[sdr]", a)
            if len(pieces) == len(given) + 1 and "%" not in "".join(pieces):
                return _join([x for pair in zip(pieces, [*given, ""]) for x in pair])
            raise Unclear(e)
        if op is ast.Mult and isinstance(a, int) and isinstance(b, str):
            a, b = b, a
        if op is ast.Mult and isinstance(a, str) and isinstance(b, int):
            if len(a) * b > MAX_TEXT:
                raise Unclear(e, "a text that is too long to read")
            return a * b
        numbers = [x for x in (a, b) if isinstance(x, (int, float)) and not isinstance(x, bool)]
        if len(numbers) == 2:
            if op in (ast.FloorDiv, ast.Mod, ast.Div) and not b or op not in (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod, ast.Div):
                raise Unclear(e)
            got = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b,
                   ast.Div: lambda: a / b}[op]()
            if abs(got) > MAX_INT:
                raise Unclear(e, "a number that is too large")
            return got
        if numbers and op in (ast.Add, ast.Sub) and any(isinstance(x, Sym) for x in (a, b)):
            s = a if isinstance(a, Sym) else b
            return Sym(f"{s.name} {ast.dump(e)}", s.loop, s.most)
        raise Unclear(e, "a value that is not plain")

    def e_UnaryOp(self, e: ast.UnaryOp, env: dict) -> Any:
        v = self.value(e.operand, env)
        if isinstance(e.op, ast.USub) and isinstance(v, (int, float)):
            return -v
        if isinstance(e.op, ast.Not):
            return not v if isinstance(v, (bool, str, int, dict, list, type(None))) else self._derived(e, [v])
        raise Unclear(e)

    def _derived(self, e: ast.AST, of: list[Any]) -> Any:
        """Something made of answers; anything else is not plain."""
        found = [a for v in of for a in answers(v)]
        if found:
            return Answer(found[0].req, "data", ast.dump(e))
        raise Unclear(e, "a value that is not plain")

    def e_Compare(self, e: ast.Compare, env: dict) -> Any:
        sides = [self.value(x, env) for x in (e.left, *e.comparators)]
        if len(e.ops) == 1 and isinstance(e.ops[0], (ast.Eq, ast.NotEq)) and all(isinstance(x, (str, int)) for x in sides):
            return (sides[0] == sides[1]) == isinstance(e.ops[0], ast.Eq)
        if len(e.ops) == 1 and isinstance(e.ops[0], ast.In) and isinstance(sides[0], str) and isinstance(sides[1], (tuple, list)):
            return sides[0] in sides[1]
        if len(e.ops) == 1 and isinstance(e.ops[0], (ast.Is, ast.IsNot)) and sides[1] is None and not isinstance(sides[0], (Sym, Answer)):
            return (sides[0] is None) == isinstance(e.ops[0], ast.Is)
        return self._derived(e, sides)

    def e_BoolOp(self, e: ast.BoolOp, env: dict) -> Any:
        got = [self.value(x, env) for x in e.values]
        while len(got) > 1 and _stated(got[0]):               # `headers or {}`: a value the file states decides
            if bool(got[0]) == isinstance(e.op, ast.Or):
                return got[0]
            got.pop(0)
        return got[0] if len(got) == 1 else self._derived(e, got)

    def e_IfExp(self, e: ast.IfExp, env: dict) -> Any:
        test = self.value(e.test, env)
        if _stated(test):
            return self.value(e.body if test else e.orelse, env)
        return self._derived(e, [self.value(e.body, env), self.value(e.orelse, env), test])

    def e_Subscript(self, e: ast.Subscript, env: dict) -> Any:
        v = self.value(e.value, env)
        if isinstance(v, _Ref) and v.name == "os.environ":
            return Sym(ast.dump(e))
        if isinstance(v, Answer):
            if v.part == "status":
                raise Unclear(e)
            return Answer(v.req, "data", f"{v.path}[{ast.dump(e.slice)}]")
        k = None if isinstance(e.slice, ast.Slice) else self.value(e.slice, env)
        if isinstance(v, dict) and isinstance(k, str) and k in v or isinstance(v, (list, tuple)) and isinstance(k, int) and -len(v) <= k < len(v):
            return v[k]
        raise Unclear(e)

    def e_Attribute(self, e: ast.Attribute, env: dict) -> Any:
        v = self.value(e.value, env)
        if isinstance(v, _Ref):
            return Sym("sys.executable") if (name := f"{v.name}.{e.attr}") == "sys.executable" else _Ref(name)
        if isinstance(v, Answer):
            if v.part == "response" and e.attr in ("status", "status_code", "code", "returncode"):
                return Answer(v.req, "status")
            if v.part == "response" and e.attr == "ok":
                return Answer(v.req, "status", "ok")
            return Answer(v.req, "data", f"{v.path}.{e.attr}")
        if isinstance(v, Sym) and v.name.startswith("uuid ") and e.attr == "hex":
            return v
        raise Unclear(e)

    def _comprehension(self, e: Any, env: dict) -> Any:
        g = e.generators[0]
        over = self.value(g.iter, env)
        inner = dict(env)
        before = len(self.events)
        if isinstance(over, Answer):
            self._bind(g.target, Answer(over.req, "data", f"{over.path} each"), inner)
        elif isinstance(over, (list, tuple, range)) and len(over) <= MAX_TEXT and not g.ifs:
            self._bind(g.target, self._each(over), inner)
        else:
            raise Unclear(e)
        if len(e.generators) != 1 or g.is_async:
            raise Unclear(e)
        made = [self.value(x, inner) for x in (*g.ifs, e.elt)]
        if len(self.events) != before:
            raise Unclear(e, "requests in a comprehension")
        return Answer(over.req, "data", ast.dump(e)) if isinstance(over, Answer) else [made[-1]] * len(over)

    e_ListComp = e_GeneratorExp = e_SetComp = _comprehension

    # ---------------------------------------------------------------------------------------------- calls
    def e_Call(self, e: ast.Call, env: dict) -> Any:
        if isinstance(e.func, ast.Attribute):
            on = self.value(e.func.value, env)
            if not isinstance(on, _Ref):
                return self._method(e, on, e.func.attr, env)
        f = self.value(e.func, env)
        args: list[Any] = []
        for x in e.args:
            if isinstance(x, ast.Starred):
                v = self.value(x.value, env)
                if not isinstance(v, (list, tuple)):
                    raise Unclear(e)
                args += v
            else:
                args.append(self.value(x, env))
        given: dict[str, Any] = {}
        for k in e.keywords:
            v = self.value(k.value, env)
            if k.arg is None:
                if not isinstance(v, dict):
                    raise Unclear(e)
                given.update(v)
            else:
                given[k.arg] = v
        if isinstance(f, ast.FunctionDef):
            return self._helper(e, f, args, given, env)
        if not isinstance(f, _Ref):
            raise Unclear(e)
        return self._known(e, f.name, args, given)

    def _helper(self, e: ast.Call, f: ast.FunctionDef, args: list[Any], given: dict[str, Any], env: dict) -> Any:
        a = f.args
        deep = env.get("\0deep", 0) + 1
        if f.decorator_list or deep > MAX_DEPTH or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(f)):
            raise Unclear(e, "a helper that is not plain")
        names = [x.arg for x in (*a.posonlyargs, *a.args)]
        inner: dict[str, Any] = {}
        for x, d in zip(names[len(names) - len(a.defaults):], a.defaults):
            inner[x] = self.value(d, {})
        for x, d in zip(a.kwonlyargs, a.kw_defaults):
            if d is not None:
                inner[x.arg] = self.value(d, {})
        inner.update(zip(names, args))
        if len(args) > len(names):
            if a.vararg is None:
                raise Unclear(e)
        if a.vararg is not None:
            inner[a.vararg.arg] = tuple(args[len(names):])
        known = {*names, *(x.arg for x in a.kwonlyargs)}
        rest = {k: v for k, v in given.items() if k not in known}
        inner.update({k: v for k, v in given.items() if k in known})
        if rest and a.kwarg is None or not known <= inner.keys():
            raise Unclear(e)
        if a.kwarg is not None:
            inner[a.kwarg.arg] = rest
        inner["\0deep"] = deep
        try:
            return self.block(f.body, inner, deep)[1]
        except Unclear as x:
            raise x if "line" in str(x) else Unclear(e, str(x)) from None

    def _method(self, e: ast.Call, on: Any, name: str, env: dict) -> Any:
        args = [self.value(x, env) for x in e.args]
        given = [self.value(k.value, env) for k in e.keywords]
        if isinstance(on, Answer):
            if on.part == "response" and name == "getcode":
                return Answer(on.req, "status")
            if on.part == "response" and name == "raise_for_status":
                on.req.ok = True
                return on
            return Answer(on.req, "data", f"{on.path}.{name}{ast.dump(e)}")
        if isinstance(on, list) and name in ("append", "add", "extend") and len(args) == 1:
            for scope in (env, self.file.values):
                for k in [k for k, v in scope.items() if v is on]:
                    scope[k] = Answer(answers(args[0])[0].req, "data", k) if answers(args[0]) else Sym(f"list {k}")
            return None
        if isinstance(on, (str, Mix, Encoded, Sym)) and name in ("encode", "decode"):
            return on
        if isinstance(on, (str, Sym)) and name in ("strip", "rstrip", "lstrip", "lower", "upper") and all(isinstance(x, str) for x in args):
            return getattr(on, name)(*args) if isinstance(on, str) else on
        if isinstance(on, dict) and name == "get" and isinstance(args[0], str):
            return on.get(args[0], args[1] if len(args) > 1 else None)
        if isinstance(on, str) and name == "format" and not given:
            pieces = on.split("{}")
            if len(pieces) == len(args) + 1 and "{" not in "".join(pieces):
                return _join([x for pair in zip(pieces, [*args, ""]) for x in pair])
        if isinstance(on, str) and name == "join" and len(args) == 1 and isinstance(args[0], (list, tuple)) and len(args[0]) * (len(on) + 1) <= MAX_TEXT:
            return _join([x for y in args[0] for x in (on, y)][1:])
        if isinstance(on, (str, Mix)) and name in ("join", "count", "startswith") and any(map(answers, args)):
            return self._derived(e, args)
        raise Unclear(e)

    def _known(self, e: ast.Call, name: str, args: list[Any], given: dict[str, Any]) -> Any:
        one = args[0] if args else None
        if name == "range":
            if given or not args or any(not isinstance(x, int) for x in args) or len(args) > 3 or len(args) == 3 and not args[2]:
                raise Unclear(e, "a range whose numbers the file does not state")
            return range(*args)
        if name in ("print", "time.sleep"):
            return None
        if name == "json.dumps" and args:
            return Encoded(one)
        if name in ("urllib.parse.urlencode",) and isinstance(one, dict):
            return Encoded(one)
        if name in ("urllib.parse.quote", "urllib.parse.quote_plus") and args:
            return one
        if name == "json.loads" and isinstance(one, Encoded):
            return one.value
        if name in _UNKNOWN_CALLS:
            self.fresh += 1
            return Sym(f"uuid {self.fresh}" if name.startswith("uuid") else f"{ast.dump(e)}", loop=self.loop is not None and "environ" not in name and name != "os.getenv",
                       most=36 if name.startswith("uuid") else _INF)
        if name == "urllib.request.Request":
            of = dict(zip(("url", "data", "headers"), args)) | given
            if not of.keys() <= {"url", "data", "headers", "method"} or "url" not in of:
                raise Unclear(e)
            return _Request(of["url"], of.get("method") or ("GET" if of.get("data") is None else "POST"), of.get("data"), of.get("headers"))
        if name == "urllib.request.urlopen":
            of = dict(zip(("url", "data"), args)) | given
            r = of.pop("url", None)
            if of.keys() - {"data", "timeout"}:
                raise Unclear(e)
            if isinstance(r, _Request):
                if of.get("data") is not None:
                    raise Unclear(e)
                return self._send(e, "http", r.method, r.url, r.body, {"headers": r.headers})
            return self._send(e, "http", "GET" if of.get("data") is None else "POST", r, of.get("data"), {"headers": None})
        module, _dot, verb = name.rpartition(".")
        if module in ("requests", "httpx") and verb in (*_VERBS, "request"):
            if verb == "request":
                method, args = one, args[1:]
            else:
                method = verb
            if len(args) != 1 or "data" in given and "json" in given or not isinstance(method, str):
                raise Unclear(e)
            body = given.pop("json", None)
            body = given.pop("data", None) if body is None else body
            return self._send(e, "http", method, args[0], body, given)
        if name == "subprocess.run":
            if len(args) != 1 or not isinstance(one, (list, tuple)):
                raise Unclear(e)
            check = given.get("check") is True
            got = self._send(e, "cli", "RUN", list(one), None, given)
            got.req.ok = check
            return got
        if name in _PURE:
            if any(map(answers, args)):
                return self._derived(e, args)
            if name in ("int", "float") and isinstance(one, Sym):
                return one
            if name == "len" and isinstance(one, (str, list, tuple, dict, range)):
                return len(one)
            if name == "str" and isinstance(one, (str, int, float, Sym, Mix)):
                return str(one) if isinstance(one, (int, float)) else one
            if name == "list" and isinstance(one, (list, tuple, range)):
                return list(one) if not isinstance(one, range) else one
            if name == "enumerate" and isinstance(one, (list, tuple, range)) and len(one) <= 10_000 and not given and len(args) == 1:
                return list(enumerate(one))
            if name == "dict" and not args:
                return dict(given)
        elif any(map(answers, args)) and name in ("json.loads", "re.findall", "re.search", "re.match"):
            return self._derived(e, args)
        raise Unclear(e, "a call this check does not read")

    def _send(self, e: ast.Call, kind: str, method: Any, target: Any, body: Any, others: dict[str, Any]) -> Answer:
        if not isinstance(method, str) or not isinstance(target, (str, Mix, Sym, list)):
            raise Unclear(e, "a request whose address the file does not state")
        kept = {k: v for k, v in others.items() if k not in _SEND_ONLY and v is not None}
        if isinstance(kept.get("headers"), dict):
            kept["headers"] = {k.lower(): v for k, v in kept["headers"].items() if k.lower() not in ("content-type", "accept", "content-length")}
            if not kept["headers"]:
                del kept["headers"]
        r = Req(kind, method.upper(), target, body.value if isinstance(body, Encoded) else body, kept,
                count=1 if self.loop is None else self.loop, looped=self.loop is not None, round=self.loops, direct=self.direct, node=e)
        self.events.append(r)
        return Answer(r)


def loaded(text: str) -> Any:
    """A request body written as a JSON text, or the text."""
    try:
        return json.loads(text) if text[:1] in ("{", "[") and len(text) < MAX_TEXT else text
    except (ValueError, RecursionError):
        return text


__all__ = ["Answer", "Bound", "Encoded", "Mix", "Plain", "Req", "Sym", "Unclear", "answers", "loaded", "looped"]
