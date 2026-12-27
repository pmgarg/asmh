"""SW1-01 (owner, Dec 27 2026): the test of an output capacity ("the list has at most 20 notes") creates what would exceed it.

"An output capacity need not invent a rejection response, but the boundary and conditions that would otherwise exceed it must
be tested." The bound itself is a value of the Then, so the ``values`` check demands it on the candidate's answer. This module
reads, in the parsed test, whether the test makes MORE than the bound: more things (calls in loops, lists, repeated calls), a
longer text, or a larger number. Which bounds are capacities is asmh/req/constraints.output_capacities, from the approved
criterion; the test's author writes neither the criterion nor this check.

It reads amounts the file states: constants, arithmetic on them, names, parametrised arguments and the arguments of its own
functions. It does not run the test, so a file can state an amount it does not use for the criterion (a list of 25 for another
purpose): that is the reviewer's question, as are products whose output no input makes larger."""
from __future__ import annotations

import ast
import re
from typing import Any, Iterable, Mapping

from asmh.verify.test_values import call_name

_MAX = 10 ** 12
_DEPTH = 8
# calls that make nothing: they read the answer, wait, or work on values in the test
_READS = re.compile(r"_*(?:get|read|fetch|list|load|show|check|assert|expect|wait|sleep|find|parse|decode)(?:_|\d|[A-Z]|$)")
_PURE = frozenset({"len", "str", "int", "float", "bool", "range", "sorted", "set", "tuple", "dict", "isinstance", "all", "any", "sum",
                   "min", "max", "print", "enumerate", "zip", "map", "filter", "repr", "loads", "json", "dumps", "encode", "strip",
                   "split", "splitlines", "join", "format", "items", "keys", "values", "getenv", "Path", "startswith", "endswith",
                   "raises", "fixture", "parametrize", "abs", "round", "reversed", "next", "iter", "type", "getattr", "hasattr"})
_NOT_AMOUNTS = frozenset({"timeout", "port", "status", "status_code", "code", "returncode", "retries", "deadline", "delay", "interval"})
_NOT_AMOUNT_CALLS = ("connection", "connect", "sleep", "getenv", "environ", "wait")


_SENDS = re.compile(r"_*(?:post|put|patch|create|make|import|upload|submit|send|seed|fill)(?:_|\d|[A-Z]|$)")
_MAPS = frozenset({"map", "imap", "imap_unordered", "starmap"})                 # f(x) for each x: map(f, xs), pool.map(f, xs)
_WRITES = re.compile(r"_*(?:post|put|patch|create|insert|add|append|save|store|write|import|upload|send|submit)(?:_|\d|[A-Z]|$)")


def _called(c: ast.Call) -> str:
    return call_name(c.func)


def _own(name: Any) -> bool:
    return isinstance(name, ast.Name)


class _Reader:
    def __init__(self, tree: ast.Module) -> None:
        self.unread: list[str] = []                      # repetitions round a call that makes something, which the file does not state
        self.parent = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        self.nodes = list(ast.walk(tree))
        self.defs = {n.name: n for n in self.nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.calls: dict[str, list[ast.Call]] = {}
        for n in self.nodes:
            if isinstance(n, ast.Call):
                self.calls.setdefault(_called(n), []).append(n)
        self.set_to: dict[tuple[Any, str], list[ast.AST]] = {}
        for n in self.nodes:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, ast.AnnAssign) and n.value else []
            for t in targets:
                pairs = zip(t.elts, n.value.elts) if isinstance(t, (ast.Tuple, ast.List)) and isinstance(n.value, (ast.Tuple, ast.List)) \
                    and len(t.elts) == len(n.value.elts) else [(t, n.value)]
                for one, value in pairs:
                    if isinstance(one, ast.Name):
                        self.set_to.setdefault((self.function(n), one.id), []).append(value)
                    elif isinstance(one, ast.Attribute):                 # self.total = 25
                        self.set_to.setdefault((None, one.attr), []).append(value)
        # a fixture that hands out its own function: who calls the fixture's name calls that function
        self.also: dict[str, set[str]] = {}
        for n in self.nodes:
            if isinstance(n, (ast.Return, ast.Yield)) and isinstance(n.value, ast.Name) and n.value.id in self.defs \
                    and self.function(self.defs[n.value.id]) is self.function(n) is not None:
                self.also.setdefault(n.value.id, set()).add(self.function(n).name)
        self.loops: dict[str, list[tuple[Any, ast.AST]]] = {}
        for n in self.nodes:
            if isinstance(n, (ast.For, ast.comprehension)):
                for t in ast.walk(n.target):
                    if isinstance(t, ast.Name) and isinstance(n.target, (ast.Name, ast.Tuple)):
                        self.loops.setdefault(t.id, []).append((n.target, n.iter))

    def function(self, n: ast.AST) -> Any:
        while (n := self.parent.get(n)) is not None:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return n
        return None

    def calls_of(self, fn: Any) -> list[ast.Call]:
        """The calls of a function of the file, by its name or by the name of the fixture that hands it out."""
        return [c for n in (fn.name, *sorted(self.also.get(fn.name, ()))) for c in self.calls.get(n, ())]

    def bound_to(self, name: ast.Name) -> list[ast.AST]:
        """What a name can hold, in the file: its assignments, else what its own function is called or parametrised with."""
        fn = self.function(name)
        got = list(self.set_to.get((fn, name.id), ()))
        if fn is not None and not got:
            args = [*fn.args.posonlyargs, *fn.args.args]
            names = [a.arg for a in args]
            if name.id in names or name.id in [a.arg for a in fn.args.kwonlyargs]:
                i = names.index(name.id) if name.id in names else None
                method = isinstance(self.parent.get(fn), ast.ClassDef) and not any(getattr(d, "id", "") == "staticmethod" for d in fn.decorator_list)
                for c in self.calls_of(fn):
                    shift = 1 if method else 0
                    if i is not None and i - shift < len(c.args) and i - shift >= 0:
                        got.append(c.args[i - shift])
                    got += [k.value for k in c.keywords if k.arg == name.id]
                if i is not None and len(args) - i <= len(fn.args.defaults):
                    got.append(fn.args.defaults[i - len(args)])
                got += [d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if a.arg == name.id and d is not None]
                got += self._parametrised(fn, name.id)
        got += self._looped(name)
        return got or (list(self.set_to.get((None, name.id), ())) if fn is not None else [])

    def _looped(self, name: ast.Name) -> list[ast.AST]:
        """What a loop over a table written in the file gives the name."""
        out: list[ast.AST] = []
        for target, it in self.loops.get(name.id, ()):
            for _ in range(3):
                if isinstance(it, ast.Name) and it.id != name.id:
                    it = next(iter(self.set_to.get((self.function(it), it.id)) or self.set_to.get((None, it.id)) or ()), None)
            for row in getattr(it, "elts", ()):
                if isinstance(target, ast.Name):
                    out.append(row)
                elif isinstance(row, (ast.Tuple, ast.List)):
                    out += [v for t, v in zip(target.elts, row.elts) if isinstance(t, ast.Name) and t.id == name.id]
        return out

    @staticmethod
    def _parametrised(fn: Any, arg: str) -> list[ast.AST]:
        out: list[ast.AST] = []
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and _called(d).endswith("parametrize") and len(d.args) >= 2):
                continue
            first = d.args[0]
            names = [x.strip() for x in first.value.split(",")] if isinstance(first, ast.Constant) and isinstance(first.value, str) \
                else [e.value for e in getattr(first, "elts", ()) if isinstance(e, ast.Constant)]
            if arg in names and isinstance(d.args[1], (ast.List, ast.Tuple)):
                i = names.index(arg)
                for row in d.args[1].elts:
                    if len(names) == 1:
                        out.append(row)
                    elif isinstance(row, (ast.Tuple, ast.List)) and i < len(row.elts):
                        out.append(row.elts[i])
        return out

    def number(self, n: Any, depth: int = 0) -> float:
        """The largest number an expression can be, 0 when the file does not say."""
        if depth > _DEPTH or n is None:
            return 0
        if isinstance(n, ast.Constant):
            return min(n.value, _MAX) if type(n.value) in (int, float) else 0
        if isinstance(n, ast.Name):
            return max((self.number(v, depth + 1) for v in self.bound_to(n)), default=0)
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            return max((self.number(v, depth + 1) for v in self._part(n)), default=0)
        if isinstance(n, ast.BinOp):
            a, b = self.number(n.left, depth + 1), self.number(n.right, depth + 1)
            if isinstance(n.op, ast.Add):
                return min(a + b, _MAX)
            if isinstance(n.op, ast.Sub):
                return max(a - b, 0)
            if isinstance(n.op, ast.Mult):
                return min(a * b, _MAX)
            if isinstance(n.op, (ast.Div, ast.FloorDiv)) and b:
                return a / b if isinstance(n.op, ast.Div) else a // b
            if isinstance(n.op, ast.Pow) and 0 < b <= 40 and a <= 1024:
                return min(a ** b, _MAX)
        if isinstance(n, ast.Call):
            name = _called(n)
            if name == "len" and n.args:
                return self.size(n.args[0], depth + 1)
            if name in ("int", "float", "max", "min", "Decimal", "round"):
                return max((self.number(a, depth + 1) for a in n.args), default=0)
        return 0

    def size(self, n: Any, depth: int = 0) -> float:
        """The largest number of elements (or characters) a sequence expression can have, 0 when the file does not say."""
        if depth > _DEPTH or n is None:
            return 0
        if isinstance(n, ast.Constant):
            return len(n.value) if isinstance(n.value, (str, bytes)) else 0
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return sum(self.size(e.value, depth + 1) if isinstance(e, ast.Starred) else 1 for e in n.elts)
        if isinstance(n, ast.Name):
            return max((self.size(v, depth + 1) for v in self.bound_to(n)), default=0)
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            return max((self.size(v, depth + 1) for v in self._part(n)), default=0)
        if isinstance(n, ast.JoinedStr):
            return sum(self.size(v.value if isinstance(v, ast.FormattedValue) else v, depth + 1) for v in n.values)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult):
            return min(max(self.size(n.left, depth + 1) * self.number(n.right, depth + 1),
                           self.size(n.right, depth + 1) * self.number(n.left, depth + 1)), _MAX)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return self.size(n.left, depth + 1) + self.size(n.right, depth + 1)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            total: float = 1
            for g in n.generators:
                total *= self.size(g.iter, depth + 1)
            return min(total, _MAX)
        if isinstance(n, ast.Call):
            name = _called(n)
            if name == "range" and n.args:
                v = [self.number(a, depth + 1) for a in n.args]
                return v[0] if len(v) == 1 else max(v[1] - v[0], 0) / (v[2] if len(v) > 2 and v[2] else 1)
            if name in ("list", "tuple", "set", "sorted", "enumerate", "reversed", "str", "bytes", "zip", "encode", "join", "chain"):
                parts = [*n.args, *([n.func.value] if name == "encode" and isinstance(n.func, ast.Attribute) else [])]
                return max((self.size(a, depth + 1) for a in parts), default=0)
            if name in _MAPS:
                return max((self.size(a, depth + 1) for a in n.args[1:]), default=0)
            if name == "islice" and len(n.args) > 1:
                return max(self.number(n.args[-1 if len(n.args) == 2 else 2], depth + 1) - (self.number(n.args[1], depth + 1) if len(n.args) > 2 else 0), 0)
            if name in self.defs:                               # what the file's own function returns or yields
                fn = self.defs[name]
                mine = [x for x in ast.walk(fn) if isinstance(x, (ast.Return, ast.Yield)) and self.function(x) is fn]
                yields = sum(self._loops(x, fn) for x in mine if isinstance(x, ast.Yield))
                return min(max([yields, *(self.size(x.value, depth + 1) for x in mine if isinstance(x, ast.Return))]), _MAX)
        return 0

    def _part(self, n: ast.AST) -> list[ast.AST]:
        """What ``self.TOTAL``, ``Limits.TOTAL`` or ``CONFIG["total"]`` holds, where the file says it."""
        if isinstance(n, ast.Attribute):
            return list(self.set_to.get((None, n.attr), ())) if _own(n.value) else []
        key = getattr(n.slice, "value", None)
        tables = self.bound_to(n.value) if _own(n.value) else []
        return [v for t in tables if isinstance(t, ast.Dict) for k, v in zip(t.keys, t.values) if isinstance(k, ast.Constant) and k.value == key]

    def _loops(self, n: ast.AST, end: ast.AST | None) -> float:
        """How often the loops between a node and ``end`` run it."""
        total, child, up = 1.0, n, self.parent.get(n)
        while up is not None and up is not end:
            total *= self._rounds(up, child)
            child, up = up, self.parent.get(up)
        return min(total, _MAX)

    def _rounds(self, up: ast.AST, child: ast.AST) -> float:
        if isinstance(up, (ast.For, ast.AsyncFor)) and child is not up.iter and child not in up.orelse and not self._waits(up):
            return self._read(self.size(up.iter) or self._left_at(up), up.iter)
        if isinstance(up, ast.While) and child in up.body and not self._waits(up):
            return self._read(max(self._until(up.test), self._left_at(up)), up.test)
        if isinstance(up, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)) and not isinstance(child, ast.comprehension):
            return self._read(self.size(up), up.generators[0].iter)
        if isinstance(up, ast.Lambda) and isinstance(call := self.parent.get(up), ast.Call) and _called(call) in _MAPS:
            return self._read(self.size(call), call.args[-1])
        return 1

    def _read(self, n: float, what: ast.AST) -> float:
        if not n and not (isinstance(what, (ast.List, ast.Tuple)) and not what.elts):
            self.unread.append(ast.unparse(what)[:60])
        return max(n, 1)

    def _left_at(self, loop: ast.AST) -> float:
        """``for i in itertools.count(): if i > 25: break``."""
        return max((self.number(t.comparators[0]) + isinstance(t.ops[0], ast.Gt) for x in loop.body if isinstance(x, ast.If)
                    and any(isinstance(b, ast.Break) for b in x.body) for t in [x.test] if isinstance(t, ast.Compare)), default=0)

    def writes(self, fn: Any) -> bool:
        """Whether a function of the file sends or makes something itself, whatever its name says ("load_notes")."""
        return any(_method(c) in ("POST", "PUT", "PATCH") or not _method(c) and _WRITES.match(_called(c)) for c in ast.walk(fn) if isinstance(c, ast.Call))

    def times(self, n: ast.AST, depth: int = 0) -> float:
        """How often the file runs a node: the loops around it and the calls of its own function. A loop left by ``break`` or
        ``return`` that sleeps or catches waits for the candidate and counts once."""
        fn, before = self.function(n), len(self.unread)
        total = self._loops(n, fn)
        if fn is not None and depth < 4 and not fn.name.startswith("test"):
            made: dict[tuple, float] = {}
            callers = [c for c in self.calls_of(fn) if self.function(c) is not fn]
            # handed over: map(fn, rows), pool.submit(fn, row), Thread(target=fn)
            given = [c for n in self.nodes if isinstance(n, ast.Name) and n.id == fn.name for c in [self.parent.get(n)]
                     if isinstance(c, ast.keyword) or isinstance(c, ast.Call) and n in c.args]
            given = [self.parent[c] if isinstance(c, ast.keyword) else c for c in given]
            for c in given:
                made[("given", _called(c))] = made.get(("given", _called(c)), 0) + self.times(c, depth + 1) * (max(self.size(c), 1) if _called(c) in _MAPS else 1)
            total *= max((self.number(a.left) for c in self.calls_of(fn) if self.function(c) is fn for a in c.args
                          if isinstance(a, ast.BinOp) and isinstance(a.op, ast.Sub) and _own(a.left)), default=1) or 1        # fill(n - 1)
            writes = self.writes(fn)
            for c in callers:
                if not _says_read(c, by_name=not writes):                       # calls of another shape do another thing: add(title) and add(), read
                    k = (len(c.args), tuple(sorted(str(x.arg) for x in c.keywords)), _method(c))
                    made[k] = made.get(k, 0) + self.times(c, depth + 1)
            total *= max(made.values(), default=0 if callers or given or self._never_run(fn) else 1)
        if not total:
            del self.unread[before:]                       # never run: what it would repeat says nothing
        return min(total, _MAX)

    def _never_run(self, fn: Any) -> bool:
        """A function nothing in the file names: not called, not passed on, no fixture (decorated) and no setup of pytest or unittest."""
        return not fn.decorator_list and not fn.name.lower().startswith(("setup", "test", "do_", "__")) and not any(
            (isinstance(n, ast.Name) and n.id == fn.name) or (isinstance(n, ast.Attribute) and n.attr == fn.name) for n in self.nodes)

    def _until(self, test: ast.AST) -> float:
        return max((self.number(x) + (1 if isinstance(op, (ast.LtE, ast.GtE)) else 0) for c in ast.walk(test) if isinstance(c, ast.Compare)
                    for op, x in [*zip(c.ops, c.comparators), (c.ops[0], c.left)]), default=0)

    @staticmethod
    def _waits(loop: ast.AST) -> bool:
        """Not one that is left only when the candidate refuses (``except HTTPError: break``)."""
        inner = [x for b in loop.body for x in ast.walk(b)]
        refused = {id(x) for h in inner if isinstance(h, ast.ExceptHandler) for x in ast.walk(h)}
        return any(isinstance(x, (ast.Break, ast.Return)) and id(x) not in refused for x in inner) and any(
            isinstance(x, ast.Try) or (isinstance(x, ast.Call) and _called(x).endswith("sleep")) for x in inner)

    def compared(self, n: ast.AST) -> bool:
        """Whether a node only says what is expected: a side of a comparison, a message of an assert, a docstring, a decorator's names."""
        child, up = n, self.parent.get(n)
        while up is not None and not isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module, ast.ClassDef)):
            if isinstance(up, ast.Compare) or (isinstance(up, ast.Assert) and child is up.msg) or isinstance(up, ast.Expr) and child is n \
                    and isinstance(n, ast.Constant):
                return True
            if isinstance(up, ast.Call) and up is not n:
                if _called(up) in ("print", "skip", "fail", "sleep"):
                    return True
                return False if child is not up.func else self.compared(up)
            child, up = up, self.parent.get(up)
        return False


def _method(c: ast.Call) -> str:
    said = [a.value for a in [*c.args, *(k.value for k in c.keywords)] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
    return next((v for v in said if v in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")), "")


def _says_read(c: ast.Call, by_name: bool = True) -> bool:
    return by_name and bool(_READS.match(_called(c))) or _method(c) in ("GET", "HEAD", "OPTIONS", "DELETE")


def _makes(c: ast.Call) -> bool:
    name = _called(c)
    return bool(name) and name not in _PURE and not _says_read(c)


def _things(r: _Reader) -> float:
    made: dict[str, float] = {}
    unread: list[str] = []
    for name, calls in r.calls.items():
        for c in calls:
            if _makes(c) and name not in r.defs:                       # a function of the file counts by the calls in it
                r.unread = []
                n = r.times(c)
                made[name] = made.get(name, 0) + n
                if n and (_method(c) in ("POST", "PUT", "PATCH") or _SENDS.match(name) or name in ("Request", "urlopen", "request", "run", "Popen")):
                    unread += r.unread
    r.unread = unread
    best = max(made.values(), default=0)
    for c in (c for calls in r.calls.values() for c in calls if _makes(c) and not r.compared(c)):       # post("/bulk", list(rows(25)))
        best = max([best, *(r.size(a) for a in [*c.args, *(k.value for k in c.keywords)] if isinstance(a, ast.Call) and
                            (_called(a) in ("list", "tuple", "sorted") or _called(a) in r.defs))])
    for n in r.nodes:
        if isinstance(n, (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp)) and not r.compared(n):
            up = r.parent.get(n)
            if not (isinstance(up, ast.Call) and _called(up).endswith("parametrize")):
                best = max(best, r.size(n))
        elif isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult) and r.size(n) and not r.compared(n):
            best = max(best, r.number(n.right), r.number(n.left))      # "note\\n" * 25
        elif isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and not r.compared(n):
            best = max(best, len(n.value.splitlines()))
    return best


def _length(r: _Reader) -> float:
    best = 0.0
    for n in r.nodes:
        if isinstance(n, (ast.Constant, ast.JoinedStr, ast.BinOp)) and not r.compared(n) and (s := r.size(n)):
            best = max(best, s * r.times(n))
        elif isinstance(n, ast.Call) and _called(n).endswith("join") and n.args and not r.compared(n):
            best = max(best, r.size(n.args[0]))
    return best


def _amount(r: _Reader) -> float:
    """The largest number the test sends: one, the product of the numbers of one object (price and quantity), or what one call sends
    in all its repetitions."""
    best = 0.0
    sent: dict[str, float] = {}
    for calls in r.calls.values():
        for c in calls:
            if not (_called(c) in ("Request", "urlopen", "get") or _makes(c)) or any(w in ast.unparse(c.func).lower() for w in _NOT_AMOUNT_CALLS) \
                    or r.compared(c):
                continue
            top = 0.0
            for a in [*c.args, *(k.value for k in c.keywords if k.arg not in _NOT_AMOUNTS)]:
                top = max(top, _number_in(r, a))
            best = max(best, top)
            key = f"{_called(c)} {_method(c)} {len(c.args)}"
            sent[key] = sent.get(key, 0) + top * r.times(c)
    return max(best, *sent.values(), 0)


def _number_in(r: _Reader, e: ast.AST, depth: int = 0) -> float:
    if depth > _DEPTH or isinstance(e, ast.Call) and _makes(e):         # an inner call counts for itself
        return 0
    if isinstance(e, ast.Constant) and isinstance(e.value, str):
        text = re.sub(r"\w+://[^/\s]*", " ", e.value)
        return max((float(x) for x in re.findall(r"(?<![\w.])\d{1,15}(?:\.\d{1,9})?(?![\w.])", text)), default=0)
    if isinstance(e, ast.Dict):
        found = [_number_in(r, v, depth + 1) for v in e.values]
        product = 1.0
        for v in found:
            product *= v or 1
        return min(product, _MAX) if any(found) else 0
    if isinstance(e, ast.Name):
        return max(r.number(e), max((_number_in(r, v, depth + 1) for v in r.bound_to(e) if not isinstance(v, ast.Name)), default=0))
    return max(r.number(e), max((_number_in(r, x, depth + 1) for x in ast.iter_child_nodes(e)), default=0))


def not_exceeded(tree: ast.Module, capacities: Iterable[Mapping[str, Any]], unread: list[str] | None = None) -> list[str]:
    """The capacities (output_capacities) whose excess the test does not create, each said as what to add. How many things a test
    makes may stand where the file does not say it ("for t in titles()" of another module): such a test is not sent back for it;
    ``unread`` receives what could not be read, for the review of the test."""
    caps = list(capacities)
    if not caps:
        return []
    r = _Reader(tree)
    things = _things(r)
    repeats = list(r.unread)                              # of what makes something; the two readings below repeat other calls too
    return not_exceeded_by({"THINGS": things, "SIZE": _length(r), "AMOUNT": _amount(r)}, caps, repeats, unread)


def not_exceeded_by(made_of: Mapping[str, float], capacities: Iterable[Mapping[str, Any]], repeats: Iterable[str] = (),
                    unread: list[str] | None = None) -> list[str]:
    """The same for a test whose amounts are known: the most things, the longest text and the largest number it sends, and the
    ``repeats`` whose number the test does not state."""
    repeats = list(dict.fromkeys(repeats))
    out = []
    for c in capacities:
        limit, strict = c["limit"], bool(c.get("strict"))
        if c["kind"] == "THINGS":
            made, what = made_of["THINGS"], f"create {limit if strict else limit + 1} or more of them (in a loop, for example)"
        elif c["kind"] == "SIZE":
            made, what = made_of["SIZE"], f"send a text of {'at least' if strict else 'more than'} {limit}"
        else:
            made = max(made_of["AMOUNT"], made_of["THINGS"])
            what = f"send numbers whose result would be {'at least' if strict else 'more than'} {limit}"
        if not (made >= limit if strict else made > limit):
            if c["kind"] == "THINGS" and repeats:
                if unread is not None:
                    unread += [f"\"{c['text']}\": how often \"{u}\" repeats" for u in repeats]
                continue
            out.append(f"\"{c['text']}\": {what}, then assert the bound on the answer")
    return out


__all__ = ["not_exceeded", "not_exceeded_by"]
