"""A formula in the prose of a design, as a function of the input list: "the result equals sum(xs) / len(xs)" (asmh.arch.design_facts).

`replace(texts)` answers (texts, formulas): each formula that can be read is taken out of the text and a word that is in no sentence,
`FORMULA_<n>`, stands for it; `formulas[n]` is (the function that calculates it, its text). What a word already says is given back as that word ("sum(xs)" is "sum"),
so that "sum(xs) divided by the number of values" is read by the rules for words.

Read: numbers, + - * / // % **, comparisons, `a if c else b`, an index or a slice, a comprehension over the list, and calls of FUNCTIONS, with or without
a module before them, or as methods and attributes of the list. The names are the list's own (LISTS), its length (`n`, `len(xs)`, `|xs|`) and the
sorted list, where the text says which name that is (`s = sorted(xs)`) or the name does (`sorted_xs`). ANY OTHER NAME ENDS THE READING: the
formula is left as it stands and shows nothing.

TRUST: text the designer wrote. It is parsed and walked here, never executed; its length, its powers and its steps are bounded."""
from __future__ import annotations

import ast
import math
import re
import statistics
import warnings
from typing import Any, Callable, Mapping, Sequence

LISTS = {"xs", "x", "values", "numbers", "data", "samples", "vals", "nums", "arr", "input", "inputs"}
LENGTHS = {"n", "N"}
_SORTED = re.compile(r"sorted_?\w*|ordered_?\w*|\w+_sorted", re.I)
_MODULES = {"statistics", "math", "np", "numpy", "std"}
MAX_FORMULA, MAX_STEPS, MAX_TRIES = 160, 2000, 3000
Row = Sequence[float]
Formula = tuple[Callable[[Row], float], str]


def _single(f: Callable[..., Any]) -> Callable[..., Any]:
    """f over a list, or over two or more numbers."""
    return lambda *a: f(a[0] if len(a) == 1 and isinstance(a[0], (list, tuple)) else a)


FUNCTIONS: dict[str, Callable[..., Any]] = {
    **{k: _single(statistics.fmean) for k in ("mean", "fmean", "average", "avg")}, **{k: _single(sum) for k in ("sum", "fsum", "total")},
    "median": _single(statistics.median), "median_low": _single(statistics.median_low), "median_high": _single(statistics.median_high),
    "mode": _single(statistics.mode), "min": _single(min), "max": _single(max), "sorted": lambda x: sorted(x), "sort": lambda x: sorted(x),
    "reversed": lambda x: list(reversed(x)), "list": lambda x: list(x), "len": lambda x: len(x), "length": lambda x: len(x), "size": lambda x: len(x),
    "count": lambda x: len(x), "abs": abs, "fabs": abs, "float": lambda x: float(x), "int": lambda x: int(x), "round": lambda x: round(x),
    "floor": math.floor, "ceil": math.ceil, "sqrt": math.sqrt, "prod": _single(math.prod), "product": _single(math.prod), "pvariance": _single(statistics.pvariance),
    "variance": _single(statistics.variance), "pstdev": _single(statistics.pstdev), "stdev": _single(statistics.stdev)}
_METHODS = {"sum", "mean", "median", "min", "max", "size", "length", "count", "sorted"}
_AS_WORD = {"sum": "sum", "fsum": "sum", "mean": "mean", "fmean": "mean", "average": "mean", "avg": "mean", "median": "median", "median_low": "lower of the two middle values",
            "median_high": "upper of the two middle values", "mode": "mode", "min": "minimum", "max": "maximum", "len": "n", "length": "n", "size": "n", "count": "n", "sorted": "xs"}
_OPS: dict[type, Callable[[Any, Any], Any]] = {
    ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b, ast.Div: lambda a, b: a / b, ast.FloorDiv: lambda a, b: a // b,
    ast.Mod: lambda a, b: a % b, ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b,
    ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b}


class Unread(Exception):
    """This text is no formula this module reads."""


class _Eval:
    def __init__(self, xs: Row, names: Mapping[str, str]) -> None:
        self.xs, self.names, self.local, self.steps = [float(x) for x in xs], names, {}, 0

    def number(self, n: ast.AST) -> float:
        v = self.of(n)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise Unread("no number")
        return v

    def of(self, n: ast.AST) -> Any:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Unread("too long")
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.Name):
            return self.name(n.id)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)):
            return -self.number(n.operand) if isinstance(n.op, ast.USub) else self.number(n.operand)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return not self.of(n.operand)
        if isinstance(n, ast.BinOp):
            a, b = self.number(n.left), self.number(n.right)
            if isinstance(n.op, ast.Pow) and abs(b) <= 4 and abs(a) < 1e6:
                return a ** b
            if type(n.op) in _OPS:
                return _OPS[type(n.op)](a, b)
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in _OPS:
            return _OPS[type(n.ops[0])](self.number(n.left), self.number(n.comparators[0]))
        if isinstance(n, ast.IfExp):
            return self.of(n.body if self.of(n.test) else n.orelse)
        if isinstance(n, (ast.List, ast.Tuple)):
            return [self.number(e) for e in n.elts]
        if isinstance(n, (ast.GeneratorExp, ast.ListComp)) and len(n.generators) == 1 and isinstance(n.generators[0].target, ast.Name) and n.generators[0].target.id not in self.local:
            return self.each(n.elt, n.generators[0])
        if isinstance(n, ast.Subscript):
            return self.item(self.items(n.value), n.slice)
        if isinstance(n, ast.Call) and not n.keywords:
            return self.call(n)
        if isinstance(n, ast.Attribute) and n.attr in ("size", "length"):
            return len(self.items(n.value))
        raise Unread(type(n).__name__)

    def name(self, name: str) -> Any:
        if name in self.local:
            return self.local[name]
        kind = self.names.get(name) or ("sorted" if _SORTED.fullmatch(name) and name != "sorted" else "list" if name in LISTS else "length" if name in LENGTHS else "")
        if not kind:
            raise Unread(name)
        return {"sorted": sorted(self.xs), "list": self.xs, "length": len(self.xs)}[kind]

    def items(self, n: ast.AST) -> list:
        v = self.of(n)
        if not isinstance(v, list):
            raise Unread("no list")
        return v

    def each(self, elt: ast.AST, over: ast.comprehension) -> list:
        name, out = over.target.id, []                       # type: ignore[attr-defined]
        for x in self.items(over.iter):
            self.local[name] = x
            if all(self.of(c) for c in over.ifs):
                out.append(self.number(elt))
        self.local.pop(name, None)
        return out

    def item(self, xs: list, at: ast.AST) -> Any:
        if isinstance(at, ast.Slice):
            return xs[slice(*(None if p is None else self.whole(p) for p in (at.lower, at.upper, at.step)))]
        return xs[self.whole(at)]

    def whole(self, n: ast.AST) -> int:
        v = self.number(n)
        if v != int(v):                                      # (n - 1) / 2 of an even n is no place in the list
            raise IndexError(v)
        return int(v)

    def call(self, n: ast.Call) -> Any:
        f = n.func
        if isinstance(f, ast.Attribute):
            if not (isinstance(f.value, ast.Name) and f.value.id in _MODULES):
                if f.attr in _METHODS and not n.args:
                    return FUNCTIONS[f.attr](self.items(f.value))
                raise Unread(f.attr)
            name = f.attr
        else:
            name = f.id if isinstance(f, ast.Name) else ""
        if name not in FUNCTIONS or not n.args or any(isinstance(a, ast.Starred) for a in n.args):
            raise Unread(name)
        try:
            return FUNCTIONS[name](*(self.of(a) for a in n.args))
        except TypeError as e:
            raise Unread(str(e)) from e


def _parsed(text: str) -> ast.AST | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _plain_call(tree: ast.AST, names: Mapping[str, str]) -> str | None:
    """The word for a call that only names a function of the whole list."""
    f, args = (tree.func, tree.args) if isinstance(tree, ast.Call) and not tree.keywords else (None, [])
    if isinstance(f, ast.Attribute) and not args or isinstance(tree, ast.Attribute):
        whole = f if f is not None else tree
        inner, name = whole.value, whole.attr if whole.attr in _METHODS else ""                                                        # type: ignore[attr-defined]
    else:
        inner, name = args[0] if len(args) == 1 else None, f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
    if isinstance(inner, ast.Name) and (inner.id in LISTS or names.get(inner.id) in ("list", "sorted") or _SORTED.fullmatch(inner.id)):
        return _AS_WORD.get(name)
    return None


def _function(tree: ast.AST, names: Mapping[str, str]) -> Callable[[Row], float] | None:
    def f(xs: Row) -> float:
        try:
            return float(_Eval(xs, names).number(tree))
        except (IndexError, ZeroDivisionError, OverflowError, ValueError, statistics.StatisticsError):
            return math.nan
        except (Unread, RecursionError, TypeError):
            return math.nan
    try:                                                     # read as a whole: every name and every branch
        for xs in ([1.0, 2.0, 10.0], [3.0, 1.0], [5.0], [4.0, 1.0, 2.0, 10.0]):
            try:
                _Eval(xs, names).number(tree)
            except (IndexError, ZeroDivisionError, OverflowError, ValueError, statistics.StatisticsError):
                continue
    except (Unread, RecursionError, TypeError):
        return None
    return f


_SUM = re.compile(r"(?:\u03a3|\u2211)\s*(?:_?\{?i(?:\s*=\s*[01])?\}?\s*)?(?:\(\s*(\w+?)(?:_i|\[i\]|i)?\s*\)|(\w+?)(?:_i|\[i\]|i)?(?!\w))")
_START, _END = re.compile(r"(?<![\w.])[\w(\[-]"), re.compile(r"[\w)\]](?!\w)")
_CODE = re.compile(r"\w\s?[(\[]\s*\w|\w\.(?:size|length|sum|mean)\b|\)\s*/|/\s*\(")
_LET = re.compile(r"\b(\w+)\s*(?::=|=|\bbe\b|\bis\b|\bdenotes?\b|\bfor\b)\s*(?:the\s+)?(?:sorted\(\s*(\w+)\s*\)|sorted (?:list|copy|input|array|values)\b|(\w+) (?:sorted|in ascending order|in sorted order)\b)", re.I)


def names_of(text: str) -> dict[str, str]:
    """The names the text itself gives the sorted list."""
    return {m.group(1): "sorted" for m in _LET.finditer(text) if (m.group(2) or m.group(3) or "xs") in LISTS and m.group(1) not in LISTS | LENGTHS | {"it", "result", "what", "and"}}


def replace(texts: Sequence[str]) -> tuple[list[str], list[Formula]]:
    """See the module docstring."""
    found: list[Formula] = []
    names = names_of(" ; ".join(texts))
    out = [_replaced(t, names, found) for t in texts]

    def middle(m: re.Match) -> str:                          # "the mean of s[n//2 - 1] and s[n//2]"
        (f, a), (g, b) = found[int(m.group(1))], found[int(m.group(2))]
        found.append((lambda xs: (f(xs) + g(xs)) / 2, f"the mean of {a} and {b}"))
        return f"FORMULA_{len(found) - 1}"
    return [_NEAR.sub(r" is \1", _MEAN_OF.sub(middle, t)) for t in out], found


_MEAN_OF = re.compile(r"\b(?:(?:arithmetic )?mean|average|midpoint|half (?:of )?the sum) (?:of|between)\s+(?:the (?:two )?(?:\w+ )?(?:elements|values|numbers|entries)\s+)?FORMULA_(\d+)\s+and\s+FORMULA_(\d+)", re.I)
_NEAR = re.compile(r"(?:\||\bf?abs\()\s*\w+\s+-\s+(FORMULA_\d+|mean|median)\s*[|)]\s*(?:<=?|\u2264|is (?:at most|below|under|less than))\s*(?:the |a )?(?:1(?:\.0)?e-?\d+|10(?:\^|\*\*)\s?-\d+|0\.0{3,}\d+"
                   r"|tol\w*|eps\w*|(?:declared |stated |given )?tolerance)\b", re.I)                                          # |result - the mean| <= 1e-12


def _replaced(text: str, names: Mapping[str, str], found: list[Formula]) -> str:
    text = _SUM.sub(lambda m: f"sum({'xs' if (m.group(1) or m.group(2)) in LISTS else m.group(1) or m.group(2)})", text)
    text = re.sub(r"\|\s*(\w+)\s*\|", lambda m: f"len({m.group(1)})", text).replace("\u00d7", "*").replace("\u00f7", "/").replace("\u230a", "floor(").replace("\u230b", ")")
    text = re.sub(rf"\b(?:len|length|size)\(\s*(?:{'|'.join(LISTS)})\s*\)|\b(?:{'|'.join(LISTS)})\.(?:size|length)\b(?:\(\))?", "n", text)
    if not _CODE.search(text):
        return text
    out, at, tries = [], 0, 0
    text = re.sub(r"(?<=[)\]])\s+divided by\s+(?=[\w(])", " / ", re.sub(_LET, lambda m: " " if m.group(1) in names else m.group(), text))
    while at < len(text):
        inside = at > 0 and (text[at - 1].isalnum() or text[at - 1] in "_.") or text[at] == "-" and re.search(r"[\w)\]]\s*$", text[:at])
        m = None if inside else _START.match(text, at)       # a minus between two things starts no formula
        got = None
        if m and tries < MAX_TRIES:
            for e in sorted((x.end() for x in _END.finditer(text, at, at + MAX_FORMULA)), reverse=True):
                part = text[at:e]
                if part.count("(") != part.count(")") or part.count("[") != part.count("]") or not re.search(r"[(\[.]", part):
                    continue
                tries += 1
                tree = _parsed(part)
                if tree is None or not any(isinstance(x, (ast.Call, ast.Subscript, ast.Attribute)) for x in ast.walk(tree)):
                    continue
                if word := _plain_call(tree, names):
                    got = (e, word)
                elif f := _function(tree, names):
                    found.append((f, part.strip()))
                    got = (e, f"FORMULA_{len(found) - 1}")
                if got:
                    break
        if got:
            out.append(f" {got[1]} ")
            at = got[0]
        else:
            out.append(text[at])
            at += 1
    return "".join(out)


__all__ = ["Formula", "names_of", "replace"]
