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
import itertools
import math
import re
import sys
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
_LETTERS = {"ascii_letters": 52, "ascii_lowercase": 26, "ascii_uppercase": 26, "digits": 10, "hexdigits": 22, "octdigits": 8, "punctuation": 32,
            "whitespace": 6, "printable": 100}
_FILLS = frozenset({"ljust", "rjust", "center", "zfill"})
_TEXTS = _FILLS | {"join", "format", "token_hex", "token_urlsafe"}
_KNOWN_SMALL = frozenset({"uuid4", "uuid1", "hex", "time", "time_ns", "monotonic", "perf_counter", "getpid", "now", "today", "utcnow", "date", "datetime",
                          "timedelta", "isoformat", "strftime", "choice", "Decimal", "Fraction", "b64encode", "quote", "upper", "lower", "title", "replace", "Request"})
_WRITES = re.compile(r"_*(?:post|put|patch|create|insert|add|append|save|store|write|import|upload|send|submit)(?:_|\d|[A-Z]|$)")


def _called(c: ast.Call) -> str:
    return call_name(c.func)


def _own(name: Any) -> bool:
    return isinstance(name, ast.Name)


def _fixture(fn: Any) -> bool:
    return any(_called(d) == "fixture" if isinstance(d, ast.Call) else call_name(d) == "fixture" for d in fn.decorator_list)


def _rows(it: ast.AST) -> list[ast.AST]:
    return list(it.elts) if isinstance(it, (ast.List, ast.Tuple)) and not any(isinstance(e, ast.Starred) for e in it.elts) else []


class _Reader:
    def __init__(self, tree: ast.Module) -> None:
        self.imports = {a.asname or a.name.split(".")[0]: (n.module if isinstance(n, ast.ImportFrom) else a.name) or "."
                        for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        self.row: dict[ast.AST, ast.AST] = {}             # the row of a table that a loop is followed for
        self.at: dict[Any, ast.Call] = {}                 # the call of a function that is being followed: its arguments, not another call's
        self.unread: list[str] = []                      # repetitions round a call that makes something, which the file does not state
        self._in: dict[ast.AST, Any] = {}                 # node -> the function it stands in
        self._waiting: dict[ast.AST, bool] = {}
        self._ran: dict[tuple, tuple[dict[Any, float], list[str]]] = {}      # place -> how often, and what could not be read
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
        self.loop_at: dict[ast.AST, ast.AST] = {}         # the target of a loop -> the loop
        for n in self.nodes:
            if isinstance(n, (ast.For, ast.comprehension)):
                self.loop_at[n.target] = n
                for t in ast.walk(n.target):
                    if isinstance(t, ast.Name) and isinstance(n.target, (ast.Name, ast.Tuple)):
                        self.loops.setdefault(t.id, []).append((n.target, n.iter))

    def function(self, n: ast.AST) -> Any:
        if n not in self._in:                              # asked again for every way that leads to a call
            up = n
            while (up := self.parent.get(up)) is not None and not isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pass
            self._in[n] = up
        return self._in[n]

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
                shift = 1 if self._method_of_class(fn) else 0
                for c in [self.at[fn]] if fn in self.at else self.calls_of(fn):
                    if i is not None and i - shift < len(c.args) and i - shift >= 0:
                        got.append(c.args[i - shift])
                    got += [k.value for k in c.keywords if k.arg == name.id]
                if got and fn in self.at:                                # fill(5): not the default as well
                    return got
                if i is not None and len(args) - i <= len(fn.args.defaults):
                    got.append(fn.args.defaults[i - len(args)])
                got += [d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if a.arg == name.id and d is not None]
                got += self._parametrised(fn, name.id)
                if not got and (made := self.defs.get(name.id)) is not None and _fixture(made):              # what the fixture of that name hands out
                    got += [x.value for x in ast.walk(made) if isinstance(x, (ast.Return, ast.Yield)) and x.value is not None and self.function(x) is made]
        got += self._looped(name)
        return got or (list(self.set_to.get((None, name.id), ())) if fn is not None else [])

    def _method_of_class(self, fn: Any) -> bool:
        return isinstance(self.parent.get(fn), ast.ClassDef) and not any(getattr(d, "id", "") == "staticmethod" for d in fn.decorator_list)

    def _fits(self, fn: Any, c: ast.Call) -> bool:
        """Whether a call gives a function what it needs: ``fill(15)`` and ``fill(5, prefix="b")`` are the same work."""
        a = fn.args
        names = [x.arg for x in [*a.posonlyargs, *a.args]][1 if self._method_of_class(fn) else 0:]
        given = {*names[:len(c.args)], *(k.arg for k in c.keywords)}
        needed = {*names[:max(len(names) - len(a.defaults), 0)], *(x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None)}
        return needed <= given and (len(c.args) <= len(names) or a.vararg is not None) and (
            a.kwarg is not None or {k.arg for k in c.keywords} <= {*names, *(x.arg for x in a.kwonlyargs)})

    def _looped(self, name: ast.Name) -> list[ast.AST]:
        """What a loop over a table written in the file gives the name."""
        out: list[ast.AST] = []
        for target, it in self.loops.get(name.id, ()):
            for _ in range(3):
                if isinstance(it, ast.Name) and it.id != name.id:
                    it = next(iter(self.set_to.get((self.function(it), it.id)) or self.set_to.get((None, it.id)) or ()), None)
            here = self.loop_at.get(target)
            for row in [self.row[here]] if here in self.row else getattr(it, "elts", ()):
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
        if isinstance(n, ast.Name) and self.imports.get(n.id) == "string" and n.id in _LETTERS:
            return _LETTERS[n.id]
        if isinstance(n, ast.Name):
            return max((self.size(v, depth + 1) for v in self.bound_to(n)), default=0)
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
            whole, end, start = self.size(n.value, depth + 1), self.number(n.slice.upper, depth + 1), self.number(n.slice.lower, depth + 1)
            return max((min(whole, end) if end else whole) - start, 0)
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            return max((self.size(v, depth + 1) for v in self._part(n)), default=0) or (
                _LETTERS.get(n.attr, 0) if isinstance(n, ast.Attribute) and _own(n.value) and self.imports.get(n.value.id) == "string" else 0)
        if isinstance(n, ast.JoinedStr):
            return sum(max(self.size(v.value, depth + 1), _width(v.format_spec)) if isinstance(v, ast.FormattedValue) else self.size(v, depth + 1) for v in n.values)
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
            if name in _FILLS and n.args and isinstance(n.func, ast.Attribute):
                return max(self.number(n.args[0], depth + 1), self.size(n.func.value, depth + 1))
            if name in ("choices", "sample"):
                return self.number(next((k.value for k in n.keywords if k.arg == "k"), n.args[1] if name == "sample" and len(n.args) > 1 else None), depth + 1)
            if name in ("token_hex", "token_urlsafe"):
                return (2 if name == "token_hex" else 1) * (self.number(n.args[0], depth + 1) if n.args else 32)
            if name == "format" and isinstance(n.func, ast.Attribute):
                return self.size(n.func.value, depth + 1) + sum(self.size(a, depth + 1) for a in [*n.args, *(k.value for k in n.keywords)]) \
                    + _width(n.func.value)
            if name == "join" and n.args and isinstance(n.func, ast.Attribute):
                many = self.size(n.args[0], depth + 1)
                return min(many * self._each(n.args[0], many, depth + 1) + max(many - 1, 0) * self.size(n.func.value, depth + 1), _MAX)
            if name in ("list", "tuple", "set", "sorted", "enumerate", "reversed", "str", "bytes", "zip", "encode", "decode", "join", "chain"):
                parts = [*n.args, *([n.func.value] if name in ("encode", "decode") and isinstance(n.func, ast.Attribute) else [])]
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

    def _each(self, n: ast.AST, many: float, depth: int) -> float:
        """How long the pieces of a join are: 1 when the file does not say, the digits of ``str(i)`` over a range."""
        if isinstance(n, ast.Name) and len(b := self.bound_to(n)) == 1 and depth < _DEPTH:
            return self._each(b[0], many, depth + 1)
        if isinstance(n, (ast.List, ast.Tuple)) and n.elts:
            return max(sum(self.size(e, depth + 1) for e in n.elts) / len(n.elts), 1)
        if not isinstance(n, (ast.ListComp, ast.GeneratorExp)):
            return 1
        if isinstance(n.elt, ast.Call) and _called(n.elt) == "str" and many:
            k = int(min(many, 10 ** 4))
            return sum(len(str(i)) for i in range(k)) / k
        return max(self.size(n.elt, depth + 1), 1)

    def unknown(self, e: Any, depth: int = 0) -> list[str]:
        """What a value that is sent is made of and the file does not say: a name from another module, a call that is not known here."""
        if depth > _DEPTH or e is None or isinstance(e, ast.Constant):
            return []
        root = e
        while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
            root = root.func if isinstance(root, ast.Call) else root.value
        module = self.imports.get(root.id, "") if isinstance(root, ast.Name) else ""
        foreign = bool(module) and module.split(".")[0] not in sys.stdlib_module_names
        if isinstance(e, ast.Name):
            return [e.id] if foreign else [u for v in self.bound_to(e) for u in self.unknown(v, depth + 1)] or [
                u for _t, it in self.loops.get(e.id, ()) for u in self.unknown(it, depth + 1)]
        if isinstance(e, ast.Attribute):
            return [ast.unparse(e)[:60]] if foreign else [u for v in self._part(e) for u in self.unknown(v, depth + 1)]
        if isinstance(e, ast.Subscript):
            return [ast.unparse(e)[:60]] if foreign else [u for v in self._part(e) for u in self.unknown(v, depth + 1)] or (
                self.unknown(e.value, depth + 1) if isinstance(e.slice, ast.Slice) or isinstance(e.value, (ast.Call, ast.Subscript)) else [])
        if isinstance(e, ast.Call):
            name = _called(e)
            if name in self.defs:                                   # what a function of the file returns, when it asks the candidate nothing
                fn = self.defs[name]
                return [] if self.writes(fn) or any(_method(c) or _called(c) in ("urlopen", "run", "Popen") for c in ast.walk(fn) if isinstance(c, ast.Call)) else [
                    u for x in ast.walk(fn) if isinstance(x, (ast.Return, ast.Yield)) and self.function(x) is fn for u in self.unknown(x.value, depth + 1)]
            if _method(e) or _SENDS.match(name) or name in ("get", "json", "loads", "urlopen", "getenv"):
                return []                                                # an answer of the candidate, or of the runner
            inside = [u for a in [*e.args, *(k.value for k in e.keywords), *([e.func.value] if isinstance(e.func, ast.Attribute) else [])]
                      for u in self.unknown(a, depth + 1)]
            known = name in _PURE or name in _KNOWN_SMALL or self.size(e) or self.number(e)
            return inside if known else inside or [ast.unparse(e)[:60]]
        return [u for x in ast.iter_child_nodes(e) for u in self.unknown(x, depth + 1)]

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
        if up in self.row:
            return 1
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

    def times(self, n: ast.AST) -> float:
        """How often the file runs a node, in the test that runs it most."""
        return max(self.runs(n).values(), default=0)

    def _together(self, chain: tuple) -> float:
        """How often a chain of calls runs its innermost node. A loop over a table in the file is followed row by row:
        ``for k in (15, 5): fill(k)`` makes 20."""
        tables = []
        for n, fn, _more in chain:
            child, up = n, self.parent.get(n)
            while up is not None and up is not fn:
                rows = _rows(up.iter) if isinstance(up, ast.For) and child in up.body else []
                if 1 < len(rows) <= 50 and up not in self.row and not self._waits(up) and up not in [t for t, _r in tables]:
                    tables.append((up, rows))
                child, up = up, self.parent.get(up)
        while tables and math.prod(len(rows) for _t, rows in tables) > 200:
            tables.pop()
        total = 0.0
        for choice in itertools.product(*(rows for _t, rows in tables)):
            self.row = {**self.row, **{t: row for (t, _r), row in zip(tables, choice)}}
            total += math.prod(self._loops(n, fn) * more() for n, fn, more in chain)
        for t, _rows_ in tables:
            self.row.pop(t, None)
        return min(total, _MAX)

    def runs(self, n: ast.AST, inner: tuple = ()) -> dict[Any, float]:
        """How often each test of the file runs a node: the loops around it and the calls of its own function, added up call by call
        (``fill(15); fill(5)`` is 20). A loop left by ``break`` or ``return`` that sleeps or catches waits for the candidate and counts
        once. What is no test's own (a module, a set-up method) counts for every test."""
        if inner or self.row or self.at:
            return self._runs(n, inner)
        if (at := self._place(n)) not in self._ran:          # eight calls in a row run equally often: one is followed
            before = len(self.unread)
            self._ran[at] = self._runs(n, inner), self.unread[before:]
            del self.unread[before:]
        ran, unread = self._ran[at]
        self.unread += unread
        return dict(ran)

    def _place(self, n: ast.AST) -> tuple:
        """What decides how often a node runs, whichever node it is: its function and the loops between them, with the part it stands in."""
        fn, child, up, loops = self.function(n), n, self.parent.get(n), []
        while up is not None and up is not fn:
            if isinstance(up, (ast.For, ast.AsyncFor)):
                loops.append((up, "iter" if child is up.iter else "orelse" if child in up.orelse else "body" if child in up.body else "target"))
            elif isinstance(up, ast.While):
                loops.append((up, child in up.body))
            elif isinstance(up, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                loops.append((up, isinstance(child, ast.comprehension)))
            elif isinstance(up, ast.Lambda):
                loops.append((up, ""))
            child, up = up, self.parent.get(up)
        return (fn, *loops)

    def _runs(self, n: ast.AST, inner: tuple) -> dict[Any, float]:
        fn, before = self.function(n), len(self.unread)
        if fn is None or len(inner) >= 4 or fn.name.startswith("test"):
            return {fn if fn is not None and fn.name.startswith("test") else None: self._together((*inner, (n, fn, lambda: 1)))}
        calls = self.calls_of(fn)
        def again() -> float:                                          # fill(n - 1)
            return max((self.number(a.left) for c in calls if self.function(c) is fn for a in c.args
                        if isinstance(a, ast.BinOp) and isinstance(a.op, ast.Sub) and _own(a.left)), default=1) or 1
        callers = [c for c in calls if self.function(c) is not fn]
        # handed over: map(fn, rows), pool.submit(fn, row), Thread(target=fn)
        given = [c for x in self.nodes if isinstance(x, ast.Name) and x.id == fn.name for c in [self.parent.get(x)]
                 if isinstance(c, ast.keyword) or isinstance(c, ast.Call) and x in c.args]
        given = [self.parent[c] if isinstance(c, ast.keyword) else c for c in given]
        made: dict[Any, dict[Any, float]] = {}                         # kind of call -> test -> how often

        def add(kind: Any, c: ast.AST, more: Any) -> None:
            for test, k in self.runs(c, (*inner, (n, fn, more))).items():
                into = made.setdefault(kind, {})
                into[test] = min(into.get(test, 0) + k, _MAX)
        for c in given:
            add(("given", _called(c)), c, lambda c=c: again() * (max(self.size(c), 1) if _called(c) in _MAPS else 1))
        writes = self.writes(fn)
        for c in callers:
            if not _says_read(c, by_name=not writes):                   # calls of another shape do another thing: add(title) and add(), read
                outer = self.at.get(fn)
                self.at[fn] = c
                kind = (_method(c), *(() if self._fits(fn, c) else (len(c.args), tuple(sorted(str(x.arg) for x in c.keywords)))))
                add(kind, c, again)
                if outer is None:
                    del self.at[fn]
                else:
                    self.at[fn] = outer
        if not made and not callers and not given and not self._never_run(fn):
            made[""] = {test: self._together((*inner, (n, fn, again))) for test in self._users(fn)}
        out: dict[Any, float] = {}
        for kind in made.values():
            for test, k in kind.items():
                out[test] = max(out.get(test, 0), k + (kind.get(None, 0) if test is not None else 0))
        if not any(out.values()):
            del self.unread[before:]                       # never run: what it would repeat says nothing
        return out

    def _users(self, fn: Any) -> list[Any]:
        """The tests that a fixture runs for; [None], every one, for a set-up method or one that all get."""
        if not _fixture(fn) or any(isinstance(d, ast.Call) and any(k.arg == "autouse" for k in d.keywords) for d in fn.decorator_list):
            return [None]
        names, asked = {fn.name}, 0
        while len(names) != asked:                         # a fixture of a fixture
            asked = len(names)
            names |= {f.name for f in self.defs.values() if _fixture(f) and names & {a.arg for a in ast.walk(f.args) if isinstance(a, ast.arg)}}
        tests = [f for f in self.nodes if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name.startswith("test") and (
            names & {a.arg for a in ast.walk(f.args) if isinstance(a, ast.arg)}
            or any(isinstance(x, ast.Constant) and x.value in names for d in f.decorator_list for x in ast.walk(d)))]
        return tests or [None]

    def _never_run(self, fn: Any) -> bool:
        """A function nothing in the file names: not called, not passed on, no fixture (decorated) and no setup of pytest or unittest."""
        return not fn.decorator_list and not fn.name.lower().startswith(("setup", "test", "do_", "__")) and not any(
            (isinstance(n, ast.Name) and n.id == fn.name) or (isinstance(n, ast.Attribute) and n.attr == fn.name) for n in self.nodes)

    def _until(self, test: ast.AST) -> float:
        return max((self.number(x) + (1 if isinstance(op, (ast.LtE, ast.GtE)) else 0) for c in ast.walk(test) if isinstance(c, ast.Compare)
                    for op, x in [*zip(c.ops, c.comparators), (c.ops[0], c.left)]), default=0)

    def _waits(self, loop: ast.AST) -> bool:
        if loop not in self._waiting:
            self._waiting[loop] = self._is_a_wait(loop)
        return self._waiting[loop]

    @staticmethod
    def _is_a_wait(loop: ast.AST) -> bool:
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


def _width(spec: ast.AST | None) -> float:
    """The width a format asks for: ``f"{a:x<100}"``, ``"{:>90}".format(a)``."""
    text = "".join(str(c.value) for c in ast.walk(spec) if isinstance(c, ast.Constant)) if spec is not None else ""
    return max((float(x) for x in re.findall(r"(?:^|[<>^=:])0?(\d{1,6})(?=[a-z}]|$)", text)), default=0)


def _sent(r: _Reader) -> list[str]:
    """What the requests of the test send and the file does not say how long or how large it is."""
    out = [u for calls in r.calls.values() for c in calls if _method(c) in ("POST", "PUT", "PATCH") or _SENDS.match(_called(c)) or _called(c) in ("Request", "urlopen", "run")
           for a in [*c.args, *(k.value for k in c.keywords)] for u in r.unknown(a)]
    return list(dict.fromkeys(out))


def _method(c: ast.Call) -> str:
    said = [a.value for a in [*c.args, *(k.value for k in c.keywords)] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
    return next((v for v in said if v in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")), "")


def _says_read(c: ast.Call, by_name: bool = True) -> bool:
    return by_name and bool(_READS.match(_called(c))) or _method(c) in ("GET", "HEAD", "OPTIONS", "DELETE")


def _makes(c: ast.Call) -> bool:
    name = _called(c)
    return bool(name) and name not in _PURE and not _says_read(c)


def _things(r: _Reader) -> float:
    made: dict[str, dict[Any, float]] = {}                           # name of the call -> test -> how often: each test by itself
    unread: list[str] = []
    for name, calls in r.calls.items():
        for c in calls:
            if _makes(c) and name not in r.defs:                       # a function of the file counts by the calls in it
                r.unread = []
                n = r.runs(c)
                for test, k in n.items():
                    made.setdefault(name, {})[test] = made.get(name, {}).get(test, 0) + k
                if any(n.values()) and (_method(c) in ("POST", "PUT", "PATCH") or _SENDS.match(name) or name in ("Request", "urlopen", "request", "run", "Popen")):
                    unread += r.unread
    r.unread = unread
    best = max((k + (by.get(None, 0) if test is not None else 0) for by in made.values() for test, k in by.items()), default=0)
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
        up = r.parent.get(n)
        if isinstance(up, ast.Subscript) and isinstance(up.slice, ast.Slice) and n is up.value:
            continue                                                        # ("x" * 300)[:60]
        if (isinstance(n, (ast.Constant, ast.JoinedStr, ast.BinOp)) or isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice)) \
                and not r.compared(n) and (s := r.size(n)):
            best = max(best, s * r.times(n))
        elif isinstance(n, ast.Call) and _called(n) in _TEXTS and not r.compared(n):
            best = max(best, r.size(n))
    return best


def _amount(r: _Reader) -> float:
    """The largest number the test sends: one, the product of the numbers of one object (price and quantity), or what one call sends
    in all its repetitions."""
    best = 0.0
    sent: dict[tuple, float] = {}
    for calls in r.calls.values():
        for c in calls:
            if not (_called(c) in ("Request", "urlopen", "get") or _makes(c)) or any(w in ast.unparse(c.func).lower() for w in _NOT_AMOUNT_CALLS) \
                    or r.compared(c):
                continue
            top = 0.0
            for a in [*c.args, *(k.value for k in c.keywords if k.arg not in _NOT_AMOUNTS)]:
                top = max(top, _number_in(r, a))
            best = max(best, top)
            for test, k in (r.runs(c) if top else {}).items():
                key = (_called(c), _method(c), len(c.args), test)
                sent[key] = sent.get(key, 0) + top * k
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
    makes, how long a text or how large a number it sends may stand where the file does not say it ("for t in titles()" of another
    module, an imported LONG_TITLE): such a test is not sent back for it;
    ``unread`` receives what could not be read, for the review of the test."""
    caps = list(capacities)
    if not caps:
        return []
    r = _Reader(tree)
    made_of, kinds = {"THINGS": _things(r)}, {c["kind"] for c in caps}
    repeats = list(r.unread)                              # of what makes something; the two readings below repeat other calls too
    if "SIZE" in kinds:
        made_of["SIZE"] = _length(r)
    if kinds - {"THINGS", "SIZE"}:
        made_of["AMOUNT"] = _amount(r)
    return not_exceeded_by(made_of, caps, repeats, _sent(r), unread)


def not_exceeded_by(made_of: Mapping[str, float], capacities: Iterable[Mapping[str, Any]], repeats: Iterable[str] = (),
                    sent: Iterable[str] = (), unread: list[str] | None = None) -> list[str]:
    """The same for a test whose amounts are known: the most things, the longest text and the largest number it sends, and the
    ``repeats`` whose number, and what is ``sent`` whose length or size, the test does not state."""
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
            said = "how often \"{}\" repeats" if c["kind"] == "THINGS" else "how long \"{}\" is" if c["kind"] == "SIZE" else "how large \"{}\" is"
            if open_ := list(dict.fromkeys(repeats if c["kind"] == "THINGS" else sent)):
                if unread is not None:
                    unread += [f"\"{c['text']}\": " + said.format(u) for u in open_]
                continue
            out.append(f"\"{c['text']}\": {what}, then assert the bound on the answer")
    return out


__all__ = ["not_exceeded", "not_exceeded_by"]
