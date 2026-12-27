"""What a protected test sends to the candidate, followed statement by statement on the parsed file (SW1-01, V-XB-01, V-XB-02).

The test is not run: nothing of it reaches the network, a process, a file or the interpreter's own names. Its statements are followed
with the values the file states. A value it does not state is an :class:`Unknown`: an answer of the candidate, the environment, the clock,
a name of another module. Whatever follows from an Unknown (a branch, how often a loop goes round) is followed too, as something that MAY
happen. So each thing sent is either certain, with its values, or a possibility with the text that decides it, and nothing in between:
the caller (test_capacity.py) lets only certain things prove anything.

Only the functions named in ``_REAL`` and the methods in ``_METHODS`` are carried out, on values of bounded size; ``_STEPS`` bounds the
work. The author of the file can make it unreadable, which is a question for the review, but cannot make an uncertain thing certain."""
from __future__ import annotations

import ast
import base64
import builtins
import collections
import copy
import csv
import datetime
import decimal
import fractions
import io
import itertools
import json
import math
import operator
import re
import shlex
import string
import sys
import textwrap
import urllib.parse
import uuid
from typing import Any, Callable, Iterable, Iterator

from asmh.verify.test_values import tests_of

_STEPS, _RUN = 600_000, 150_000       # nodes followed for one file and for one run of a test
_BIG = 200_000                        # characters or entries a value may have; a larger one is known by its size only
_FRAMES = 60


class _Unsure(Exception):
    """An Unknown was used where a value is needed."""


class Enough(Exception):
    """The caller has its answer."""


class TooLong(Exception):
    """More work than the bound."""


class _Leave(Exception):
    def __init__(self, value: Any = None):
        self.value = value


class _Return(_Leave):
    pass


class _Break(_Leave):
    pass


class _Continue(_Leave):
    pass


class _Raise(_Leave):
    pass


def _no(*_a: Any, **_k: Any) -> Any:
    raise _Unsure()


class _Opaque:
    """Nothing carried out may look into it: every use as a value says that it is not known."""
    __slots__ = ()
    __str__ = __repr__ = __format__ = __bool__ = __len__ = __iter__ = __getitem__ = __contains__ = __index__ = __int__ = __float__ = _no
    __lt__ = __le__ = __gt__ = __ge__ = __add__ = __radd__ = __mul__ = __rmul__ = __hash__ = _no           # type: ignore[assignment]

    def __eq__(self, other: Any) -> bool:
        raise _Unsure()


class Unknown(_Opaque):
    """A value the file does not state. ``kind``: ANSWER (of the candidate), RUNNER (environment, clock, a small thing of the runner) or
    FILE (what the review has to look up: another module, a data file, a form that is not followed). ``least``: the size or number it has
    at least. ``parts``: a text of which only some pieces are known. ``value``: what a serialised text holds, or the entries that are known.
    ``either``: the values of which it is one."""
    __slots__ = ("why", "kind", "least", "parts", "value", "either")

    def __init__(self, why: str, kind: str = "FILE", least: float = 0, parts: tuple = (), value: Any = None, either: tuple = ()):
        self.why, self.kind, self.least, self.parts, self.value, self.either = why, kind, least, parts, value, either


class _Ext(_Opaque):
    """Something of another module, by its dotted name."""
    __slots__ = ("path", "foreign")

    def __init__(self, path: str, foreign: bool):
        self.path, self.foreign = path, foreign


class _Method(_Opaque):
    __slots__ = ("of", "name")

    def __init__(self, of: Any, name: str):
        self.of, self.name = of, name


class _Func(_Opaque):
    __slots__ = ("node", "frame", "me", "defaults", "cls")

    def __init__(self, node: Any, frame: "_Frame", defaults: dict, me: Any = None, cls: Any = None):
        self.node, self.frame, self.defaults, self.me, self.cls = node, frame, defaults, me, cls


class _Partial(_Opaque):
    __slots__ = ("func", "args", "kwargs")

    def __init__(self, func: Any, args: list, kwargs: dict):
        self.func, self.args, self.kwargs = func, args, kwargs


class _Class(_Opaque):
    __slots__ = ("node", "frame", "bases", "attrs")

    def __init__(self, node: ast.ClassDef, frame: "_Frame", bases: list, attrs: dict):
        self.node, self.frame, self.bases, self.attrs = node, frame, bases, attrs

    def look(self, name: str) -> Any:
        if name in self.attrs:
            return self.attrs[name]
        for b in self.bases:
            if isinstance(b, _Class) and (got := b.look(name)) is not _NOTHING:
                return got
        return _NOTHING


class _Thing(_Opaque):
    """An object of a class of the file, or a request, a client, a process: ``kind`` says which."""
    __slots__ = ("kind", "cls", "attrs")

    def __init__(self, kind: str, cls: Any = None, attrs: dict | None = None):
        self.kind, self.cls, self.attrs = kind, cls, attrs if attrs is not None else {}


_NOTHING = object()


class _Frame:
    def __init__(self, parent: "_Frame | None" = None, func: Any = None):
        self.vars: dict[str, Any] = {}
        self.parent, self.func = parent, func
        self.outer: set[str] = set()                   # global and nonlocal names
        self.yields: list[Any] = []
        self.left = False                              # may have returned already
        self.values: list[Any] = []                    # what it may have returned
        self.stopped = 0                               # may have left this round of the loop (1) or the loop (2)
        self.open = False                              # may yield more
        self.sure = 0                                  # how many conditions were open when the function was called


class Named(_Opaque):
    """The name of the function that was called, in front of what it was given."""
    __slots__ = ("name",)

    def __init__(self, name: str):
        self.name = name


class Sent:
    """One thing the test gives the candidate. ``certain``: on every way through the test; else ``why`` says what decides it. ``most``: how
    often it may be given; a function of another module with a number in it may do its work that often."""
    __slots__ = ("name", "method", "path", "payload", "certain", "most", "why")

    def __init__(self, name: str, method: str, path: Any, payload: list, certain: bool, most: float, why: str):
        self.name, self.method, self.path, self.payload = name, method, path, payload
        self.certain, self.most, self.why = certain, most, why


# calls that give the candidate nothing, and those that only ask it for something
_SILENT = frozenset("""assert expect raises fail skip xfail wait sleep close stop kill terminate poll print log info debug warn warning settimeout setenv
    delenv chdir mkdir makedirs unlink rmtree flush connect accept start join setup teardown new launch quit enter exit header headers set addcleanup addfinalizer
    addheader addheaders subtest""".split())
_ASKS = frozenset("""get read fetch list load show check find parse decode is has recv goto reload locator query count inner text content screenshot status cookie
    cookies head options search view""".split())
_CLEARS = frozenset("delete remove rm clear reset drop purge".split())
_WRITES = frozenset("""post put patch create insert add append save store write import upload send submit make register push enqueue record place click dblclick
    press tap""".split())


def _is(name: str, words: frozenset[str]) -> bool:
    """Whether a function's name is, or begins with, one of these words: ``add_note``, ``addNote``, ``add``, and not ``address``."""
    first = re.match(r"_*([A-Z]?[a-z]+|[A-Z]+)", name)
    return first is not None and first.group(1).lower() in words or name.replace("_", "").lower() in words


_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_PLAIN = frozenset({"write", "writelines", "write_text", "write_bytes", "send", "sendall", "sendto", "execute", "executemany", "executescript"})
_MAPS = frozenset({"map", "imap", "imap_unordered", "starmap"})                    # f(x) for each x: ex.map(f, xs)
_HANDS_ON = frozenset({"submit", "apply", "apply_async", "run_in_executor", "to_thread", "start_new_thread", "call_soon"})
_AWAITS = frozenset({"run", "create_task", "ensure_future", "wait_for", "gather", "shield", "run_until_complete", "closing", "nullcontext"})

_REAL: dict[str, Callable] = {f"builtins.{f.__name__}": f for f in (
    len, str, int, float, bool, range, sorted, set, frozenset, tuple, dict, list, all, any, sum, min, max, enumerate, zip, reversed, abs, round, iter, next, bytes,
    bytearray, chr, ord, hex, bin, oct, divmod, repr, ascii)} | {
    f"math.{n}": getattr(math, n) for n in ("ceil", "floor", "sqrt", "prod", "trunc", "log", "log2", "log10", "isclose", "gcd")} | {
    f"itertools.{n}": getattr(itertools, n) for n in ("count", "cycle", "repeat", "chain", "islice", "product", "zip_longest", "accumulate", "combinations", "permutations")} | {
    f"operator.{n}": getattr(operator, n) for n in ("add", "mul", "sub")} | {
    f"urllib.parse.{n}": getattr(urllib.parse, n) for n in ("quote", "quote_plus", "unquote", "urlencode", "urljoin")} | {
    f"base64.{n}": getattr(base64, n) for n in ("b64encode", "urlsafe_b64encode", "b32encode", "b16encode")} | {
    f"collections.{n}": getattr(collections, n) for n in ("Counter", "OrderedDict", "deque")} | {
    f"datetime.{n}": getattr(datetime, n) for n in ("date", "datetime", "timedelta", "time")} | {
    "itertools.chain.from_iterable": itertools.chain.from_iterable, "json.dumps": json.dumps, "json.loads": json.loads, "textwrap.dedent": textwrap.dedent,
    "textwrap.fill": textwrap.fill, "textwrap.indent": textwrap.indent, "textwrap.shorten": textwrap.shorten, "decimal.Decimal": decimal.Decimal,
    "fractions.Fraction": fractions.Fraction, "copy.copy": copy.copy, "copy.deepcopy": copy.deepcopy, "io.StringIO": io.StringIO, "io.BytesIO": io.BytesIO,
    "csv.writer": csv.writer, "csv.DictWriter": csv.DictWriter, "re.escape": re.escape, "string.capwords": string.capwords}
_LAZY = {"itertools.count", "itertools.cycle", "itertools.repeat", "itertools.chain", "itertools.islice", "builtins.zip", "builtins.enumerate", "builtins.range",
         "builtins.iter", "builtins.next", "itertools.accumulate", "itertools.zip_longest", "itertools.chain.from_iterable"}
_OWN = (str, int, float, bool, bytes, bytearray, list, tuple, dict, set, frozenset, range, type(None), decimal.Decimal, fractions.Fraction, collections.deque,
        collections.Counter, datetime.date, datetime.time, datetime.timedelta, io.StringIO, io.BytesIO, uuid.UUID, type(csv.writer(io.StringIO())), csv.DictWriter,
        type({}.keys()), type({}.values()), type({}.items()), complex)
_METHODS = frozenset({
    "upper", "lower", "title", "capitalize", "casefold", "swapcase", "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "partition", "rpartition", "join",
    "replace", "removeprefix", "removesuffix", "ljust", "rjust", "center", "zfill", "encode", "decode", "hex", "startswith", "endswith", "find", "index", "count",
    "isdigit", "isalpha", "isalnum", "islower", "isupper", "format", "format_map", "keys", "values", "items", "get", "copy", "pop", "popleft", "popitem", "append",
    "appendleft", "extend", "insert", "remove", "discard", "clear", "update", "setdefault", "add", "union", "difference", "intersection", "sort", "reverse", "fromkeys",
    "write", "writelines", "writerow", "writerows", "writeheader", "getvalue", "read", "seek", "isoformat", "strftime", "total_seconds", "date", "time",
    "most_common", "elements", "rotate", "quantize", "bit_length", "is_integer", "as_integer_ratio", "tolist", "truncate", "tell"})
_CHANGES = frozenset({"append", "appendleft", "extend", "insert", "remove", "discard", "clear", "update", "setdefault", "add", "sort", "reverse", "pop", "popleft", "popitem",
                      "write", "writelines", "writerow", "writerows", "writeheader", "seek", "rotate", "truncate"})
_BINARY: dict[type, Callable] = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
                                 ast.Mod: operator.mod, ast.Pow: operator.pow, ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
                                 ast.LShift: operator.lshift, ast.RShift: operator.rshift}
_COMPARED: dict[type, Callable] = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
                                   ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b, ast.Is: operator.is_, ast.IsNot: operator.is_not}
_TAKES = frozenset({"list", "tuple", "set", "frozenset", "dict", "sorted", "sum", "min", "max", "all", "deque", "Counter", "OrderedDict", "gather", "run", "wait",
                    "as_completed"})             # what goes through all of an iterator given to it
_LETTERS = {n: getattr(string, n) for n in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits", "punctuation", "whitespace",
                                            "printable")}
_SAMPLE_ID = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
_BUILTINS = frozenset(dir(builtins))
_TOO_BIG = (TooLong, Enough)
_TEXT_KEPT = frozenset({"encode", "decode", "upper", "lower", "title", "capitalize", "casefold", "swapcase", "as_posix", "resolve", "absolute", "isoformat"})
_NO_CONTENT = frozenset({"headers", "timeout", "auth", "cookies", "verify", "cwd", "env", "check", "capture_output", "text", "encoding", "stdout", "stderr", "stdin",
                         "shell", "catch_exceptions", "allow_redirects", "follow_redirects", "chunksize", "bufsize", "start_new_session", "preexec_fn", "method"})


def text_of(v: Any) -> str:
    """The text a value has in a path or a message; a piece that is not known is a \\0."""
    if isinstance(v, Unknown):
        return "".join(p if isinstance(p, str) else "\0" for p in v.parts) if v.parts else "\0"
    if isinstance(v, (bytes, bytearray)):
        return v.decode("utf-8", "replace")
    try:
        return str(v)[:_BIG]
    except _Unsure:                                    # it is not known, or something in it is not
        return "\0"


def size_of(v: Any) -> float:
    if isinstance(v, Unknown):
        return v.least
    try:
        return len(v)
    except (TypeError, _Unsure, OverflowError):
        return 0


def _number(v: Any) -> bool:
    return isinstance(v, (int, float, decimal.Decimal, fractions.Fraction)) and not isinstance(v, bool)


def _kind(values: Iterable[Any]) -> str:
    """What an operation on these is: one for the review when any of them is, else an answer when one is."""
    kinds = {v.kind for v in values if isinstance(v, Unknown)}
    return "FILE" if "FILE" in kinds or not kinds else "ANSWER" if "ANSWER" in kinds else "RUNNER"


def _src(e: ast.AST | None) -> str:
    try:
        return ast.unparse(e)[:60] if e is not None else ""
    except (RecursionError, ValueError):
        return ""


def _deco(d: ast.AST) -> str:
    return _src(d.func if isinstance(d, ast.Call) else d)


def _known(v: Any, deep: int = 0) -> bool:
    """Whether a value holds nothing unknown."""
    if isinstance(v, _Opaque):
        return False
    if isinstance(v, (list, tuple, set, frozenset, collections.deque)):
        return deep < 20 and all(_known(x, deep + 1) for x in itertools.islice(v, 2000))
    if isinstance(v, dict):
        return deep < 20 and all(_known(x, deep + 1) for x in itertools.islice(v.values(), 2000))
    return True


def _line(c: "_Class | None", deep: int = 0) -> list["_Class"]:
    """A class with the classes of the file it is made from."""
    return [c, *(k for b in c.bases if isinstance(b, _Class) and deep < 20 for k in _line(b, deep + 1))] if c is not None else []


def _wants(f: _Func, bound: bool = False) -> list[str]:
    """The arguments a fixture or a test asks pytest for."""
    a = f.node.args
    names = [x.arg for x in (*a.posonlyargs, *a.args)][1 if bound or f.cls is not None else 0:]
    return [n for n in (*names, *(x.arg for x in a.kwonlyargs)) if n not in f.defaults]


def _holds(v: Any, kind: str, deep: int = 0) -> bool:
    if isinstance(v, Unknown):
        return v.kind == kind
    if isinstance(v, (list, tuple, dict)):
        return deep < 5 and any(_holds(x, kind, deep + 1) for x in itertools.islice(v.values() if isinstance(v, dict) else v, 200))
    return False


def _foreign(module: str) -> bool:
    """A module that is neither the standard library's nor pytest's: the test's own helpers, or the candidate."""
    return module.split(".")[0] not in sys.stdlib_module_names | {"pytest", "_pytest"}


def _fails(body: list[ast.stmt]) -> bool:
    """A branch that ends the test as failed or skipped."""
    st = body[-1] if body else None
    return isinstance(st, ast.Raise) or isinstance(st, ast.Assert) and isinstance(st.test, ast.Constant) and not st.test.value or (
        isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _deco(st.value).rsplit(".", 1)[-1] in ("fail", "skip", "exit", "skipTest", "xfail"))


class Follower:
    def __init__(self, tree: ast.Module, note: Callable[[list[Sent]], None] = lambda _s: None):
        """``note`` is given from time to time what the test has sent so far; it raises :class:`Enough` when it needs no more."""
        self.tree, self.note = tree, note
        self.steps = 0
        self.cut = False                               # not every row of the parameters was followed
        self.generators: dict[Any, bool] = {}
        self.whole: set[int] = set()                   # calls and expressions whose rounds are all taken: list(map(f, xs))
        self._start()

    def _start(self) -> None:
        # refused: inside pytest.raises, where a request is meant to fail; lazy: in a generator that may not be used up
        self.maybe = self.refused = self.lazy = 0
        self.times: float = 1                          # how often what is followed as a possibility may happen
        self.until = self.steps + _RUN
        self.stack: list[tuple] = []                   # the functions of the file that are being followed, with what they were given
        self.reasons: list[str] = []
        self.sent: list[Sent] = []
        self.changed: dict[int, Any] = {}              # objects that may have been changed, or in a way that is not followed
        self.handed: dict[str, Any] = {}               # what the fixtures gave
        self.kept: dict[Any, Any] = {}                 # functools.cache
        self.derived: dict[Any, tuple] = {}            # the same part of the same unknown is the same unknown
        self.files: dict[Any, list] = {}               # what the test wrote into a file, by its path

    def step(self, n: int = 1) -> None:
        self.steps += n
        if self.steps > min(_STEPS, self.until):
            raise TooLong()

    # ------------------------------------------------------------------------------------------------ the runs of the file
    def runs(self) -> Iterator[list[Sent]]:
        """What each test sends, for every row of its parameters: with the module, its fixtures and its set-up before it."""
        for fn, cls in tests_of(self.tree):
            decorators = [*fn.decorator_list, *(cls.decorator_list if cls is not None else [])]
            if any(_deco(d).rsplit(".", 1)[-1] == "skip" for d in decorators):
                continue
            row, rows = 0, 1
            while row < rows:
                self._start()
                try:
                    top = _Frame()
                    self.block(self.tree.body, top)
                    table = self._parameters(decorators, top)
                    rows = min(len(table), 60)
                    self.cut = self.cut or len(table) > rows
                    if row < rows:
                        self._test(fn, cls, table[row], top)
                except _Leave:
                    pass
                except (RecursionError, TooLong, _Unsure):
                    self.cut = True
                    if self.steps > _STEPS:
                        yield self.sent
                        return
                yield self.sent
                row += 1

    def _parameters(self, decorators: Iterable[ast.AST], top: _Frame) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = [{}]
        for d in decorators:
            if not (isinstance(d, ast.Call) and _deco(d).endswith("parametrize") and len(d.args) >= 2):
                continue
            names = self.value(self.ev(d.args[0], top), d)
            names = [x.strip() for x in names.split(",") if x.strip()] if isinstance(names, str) else list(names) if isinstance(names, (list, tuple)) else []
            got, more = self.items(self.ev(d.args[1], top), d.args[1])
            if more:
                got = [*got, Unknown(_src(d.args[1]))]
            new = []
            for r in rows[:60]:
                for x in got:
                    x = x.attrs["args"] if isinstance(x, _Thing) and x.kind == "param" else [x] if len(names) == 1 else x
                    cells = self.items(x, d)[0] if not isinstance(x, Unknown) else []
                    new.append({**r, **{n: cells[i] if i < len(cells) else Unknown(n) for i, n in enumerate(names)}})
            rows = new
        return rows

    def _test(self, fn: Any, cls: Any, row: dict[str, Any], top: _Frame) -> None:
        klass = top.vars.get(cls.name) if cls is not None else None
        klass = klass if isinstance(klass, _Class) else None
        me = _Thing("object", klass) if klass is not None else None
        fixtures: dict[str, tuple[_Func, bool]] = {}
        for where in (top.vars, *(k.attrs for k in reversed(_line(klass)))):
            for name, f in list(where.items()):
                for d in f.node.decorator_list if isinstance(f, _Func) and not isinstance(f.node, ast.Lambda) else ():
                    if _deco(d).rsplit(".", 1)[-1] == "fixture":
                        said = {k.arg: k.value for k in d.keywords} if isinstance(d, ast.Call) else {}
                        name = said["name"].value if isinstance(said.get("name"), ast.Constant) else name
                        fixtures[name] = (f, isinstance(said.get("autouse"), ast.Constant) and bool(said["autouse"].value))

        def give(name: str, deep: int = 0) -> Any:
            if name in row and name not in fixtures:
                return row[name]
            if name not in self.handed:
                if name == "request":
                    return _Thing("asked", attrs={"param": Unknown("request.param")})
                if name not in fixtures or deep > 10:
                    return Unknown(name, "RUNNER" if name in ("tmp_path", "tmpdir", "tmp_path_factory", "monkeypatch", "capsys", "capfd", "caplog", "recwarn") else "FILE")
                f = fixtures[name][0]
                wants = {a: give(a, deep + 1) for a in _wants(f)}
                if "request" in wants:
                    wants["request"] = _Thing("asked", attrs={"param": row.get(name, Unknown("request.param"))})
                self.whole.add(id(f.node))
                got = self.call(f if f.cls is None else _Func(f.node, f.frame, f.defaults, me, f.cls), [], wants, f.node)
                if self._yields(f.node):
                    got = got[0] if isinstance(got, list) and got else got.value[0] if isinstance(got, Unknown) and got.value else None
                self.handed[name] = got
            return self.handed[name]

        def prepare(where: dict | _Class | None, names: Iterable[str], on: Any) -> None:
            for name in names:
                f = where.look(name) if isinstance(where, _Class) else (where or {}).get(name)
                if isinstance(f, _Func):
                    self.call(_Func(f.node, f.frame, f.defaults, on, f.cls), [], {a: Unknown(a, "RUNNER") for a in _wants(f, on is not None)[:1]}, f.node)
        prepare(top.vars, ("setUpModule", "setup_module"), None)
        prepare(klass, ("setUpClass", "setup_class"), klass)
        for name, (_f, always) in fixtures.items():
            if always:
                give(name)
        for d in [*fn.decorator_list, *(cls.decorator_list if cls is not None else [])]:
            if isinstance(d, ast.Call) and _deco(d).endswith("usefixtures"):
                for a in d.args:
                    if isinstance(a, ast.Constant):
                        give(str(a.value))
        me_or_module = (klass, ("setup_method", "setUp", "asyncSetUp"), me) if klass is not None else (top.vars, ("setup_function",), None)
        prepare(*me_or_module)
        f = klass.look(fn.name) if klass is not None else top.vars.get(fn.name)
        if isinstance(f, _Func):
            f = _Func(f.node, f.frame, f.defaults, me, f.cls)
            self.call(f, [], {a: give(a) for a in _wants(f, me is not None)}, fn)

    # ------------------------------------------------------------------------------------------------ what may happen
    def perhaps(self, ways: list[Callable[[], Any]], why: str, fr: _Frame, times: float = 1) -> list[Any]:
        """Follow each of the ways as something that may happen, all from the same state; afterwards a name holds what it has on every
        way, or an Unknown. One way: it, or nothing. Returns how each way ended (a value, or how it left)."""
        chain = []
        f: _Frame | None = fr
        while f is not None:
            chain.append((f, dict(f.vars)))
            f = f.parent
        ends, after = [], []
        self.maybe += 1
        self.reasons.append(why)
        outer, self.times = self.times, self.times * times
        try:
            for do in ways:
                for f, before in chain:
                    f.vars = dict(before)
                try:
                    ends.append(do())
                except _Leave as e:
                    ends.append(e)
                after.append([f.vars for f, _b in chain])
        finally:
            self.maybe -= 1
            self.reasons.pop()
            self.times = outer
        # a way that failed the test leaves no state behind
        stay = [a for a, e in zip(after, ends) if not isinstance(e, _Raise)]
        if len(ways) == 1 or not stay:
            stay.append([b for _f, b in chain])
        for i, (f, _before) in enumerate(chain):
            names = {n: None for a in stay for n in a[i]}
            f.vars = {n: self.joined([a[i][n] for a in stay if n in a[i]], why) for n in names}
        return ends

    def joined(self, values: list[Any], why: str) -> Any:
        first = values[0]
        if all(v is first for v in values[1:]):
            return first
        try:
            if all(type(v) is type(first) and v == first for v in values[1:]):
                return first
        except (_Unsure, RecursionError):
            pass
        flat = [w for v in values for w in (v.either if isinstance(v, Unknown) and v.either else (v,))]
        if any(isinstance(v, _Opaque) and not isinstance(v, Unknown) for v in flat):
            return Unknown(why)
        if any(isinstance(v, Unknown) for v in flat):
            return Unknown(why, _kind(flat), min(v.least if isinstance(v, Unknown) else v if _number(v) else size_of(v) for v in flat))
        if all(_number(v) for v in flat):
            return Unknown(why, least=float(min(flat)), either=tuple(flat[:50]))
        return Unknown(why, least=min(size_of(v) for v in flat), either=tuple(flat[:50])) if len(flat) <= 50 else Unknown(why)

    def _ended(self, ends: list[Any], falls: bool, fr: _Frame) -> None:
        """The ways of one statement have ended: go on, when one of them does."""
        left = [e for e in ends if isinstance(e, _Leave) and not isinstance(e, _Raise)]
        if not left:
            if ends and not falls and all(isinstance(e, _Raise) for e in ends):
                raise ends[0]
            return
        falls = falls or any(not isinstance(e, _Leave) for e in ends)
        for e in left:
            if isinstance(e, _Return):
                fr.values.append(e.value)
        if not falls:
            raise next((e for e in left if not isinstance(e, _Return)), left[0])
        for e in left:
            if isinstance(e, _Return):
                fr.left = True
            else:
                fr.stopped = max(fr.stopped, 2 if isinstance(e, _Break) else 1)

    # ------------------------------------------------------------------------------------------------ statements
    def block(self, body: list[ast.stmt], fr: _Frame) -> None:
        for st in body:
            if fr.left or fr.stopped:
                (end,) = self.perhaps([lambda st=st: self.run(st, fr)], self.reasons[-1] if self.reasons else _src(st), fr)
                if isinstance(end, _Leave):
                    raise end
            else:
                self.run(st, fr)

    def run(self, st: ast.stmt, fr: _Frame) -> None:
        self.step()
        do = getattr(self, f"s_{type(st).__name__}", None)
        if do is not None:
            do(st, fr)

    def s_Expr(self, st: ast.Expr, fr: _Frame) -> None:
        self.ev(st.value, fr)

    def s_Assign(self, st: ast.Assign, fr: _Frame) -> None:
        v = self.ev(st.value, fr)
        for t in st.targets:
            self.bind(t, v, fr)

    def s_AnnAssign(self, st: ast.AnnAssign, fr: _Frame) -> None:
        if st.value is not None:
            self.bind(st.target, self.ev(st.value, fr), fr)

    def s_AugAssign(self, st: ast.AugAssign, fr: _Frame) -> None:
        now, more = self.ev(st.target, fr), self.ev(st.value, fr)
        if isinstance(now, list) and isinstance(st.op, ast.Add):
            self.apply(_Method(now, "extend"), [more], {}, st, fr)
        else:
            self.bind(st.target, self.binary(type(st.op), now, more, st), fr)

    def s_Delete(self, st: ast.Delete, fr: _Frame) -> None:
        for t in st.targets:
            if isinstance(t, ast.Subscript):
                obj, key = self.value(self.ev(t.value, fr), t), self.ev(t.slice, fr)
                try:
                    if self.maybe or isinstance(obj, _Opaque):
                        raise _Unsure()
                    del obj[key]
                except Exception:                           # noqa: BLE001 - whatever it is, the object is not known any more
                    self.changed[id(obj)] = obj

    def s_Return(self, st: ast.Return, fr: _Frame) -> None:
        raise _Return(self.ev(st.value, fr) if st.value is not None else None)

    def s_Break(self, st: ast.Break, fr: _Frame) -> None:
        raise _Break()

    def s_Continue(self, st: ast.Continue, fr: _Frame) -> None:
        raise _Continue()

    def s_Raise(self, st: ast.Raise, fr: _Frame) -> None:
        if st.exc is not None:
            self.ev(st.exc, fr)
        raise _Raise()

    def s_Assert(self, st: ast.Assert, fr: _Frame) -> None:
        if self.truth(self.ev(st.test, fr)) is False:
            raise _Raise()

    def s_Global(self, st: ast.Global | ast.Nonlocal, fr: _Frame) -> None:
        fr.outer.update(st.names)

    s_Nonlocal = s_Global

    def s_Import(self, st: ast.Import, fr: _Frame) -> None:
        for a in st.names:
            fr.vars[a.asname or a.name.split(".")[0]] = _Ext(a.name if a.asname else a.name.split(".")[0], _foreign(a.name))

    def s_ImportFrom(self, st: ast.ImportFrom, fr: _Frame) -> None:
        for a in st.names:
            if a.name != "*":
                fr.vars[a.asname or a.name] = _Ext(f"{st.module or ''}.{a.name}", bool(st.level) or _foreign(st.module or ""))

    def s_FunctionDef(self, st: ast.FunctionDef, fr: _Frame) -> None:
        f: Any = self._function(st, fr)
        for d in reversed(st.decorator_list):
            if isinstance(d, ast.Call) and _deco(d).rsplit(".", 1)[-1] in ("fixture", "parametrize", "usefixtures", "mark"):
                continue
            by = self.ev(d, fr) if not isinstance(d, ast.Call) or isinstance(self.ev(d.func, fr), _Func) else None
            if isinstance(by, _Func):                       # a decorator of the file; one of another module changes nothing here
                f = self.apply(by, [f], {}, d, fr)
        fr.vars[st.name] = f

    s_AsyncFunctionDef = s_FunctionDef

    def _function(self, node: Any, fr: _Frame) -> _Func:
        a = node.args
        names = [x.arg for x in (*a.posonlyargs, *a.args)]
        defaults = {n: self.ev(d, fr) for n, d in zip(names[len(names) - len(a.defaults):], a.defaults)}
        defaults |= {x.arg: self.ev(d, fr) for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}
        return _Func(node, fr, defaults)

    def s_ClassDef(self, st: ast.ClassDef, fr: _Frame) -> None:
        inner = _Frame(fr)
        klass = _Class(st, fr, [self.ev(b, fr) for b in st.bases], inner.vars)
        self.block(st.body, inner)
        klass.attrs = inner.vars
        for f in inner.vars.values():
            if isinstance(f, _Func):
                f.frame, f.cls = fr if f.frame is inner else f.frame, klass
        fr.vars[st.name] = klass

    def s_If(self, st: ast.If, fr: _Frame) -> None:
        test = self.ev(st.test, fr)
        on = self.truth(test)
        if on is None and _fails(st.body):
            on = False
        elif on is None and st.orelse and _fails(st.orelse):
            on = True
        if on is not None:
            return self.block(st.body if on else st.orelse, fr)
        ways = [lambda: self.block(st.body, fr), *([lambda: self.block(st.orelse, fr)] if st.orelse else [])]
        self._ended(self.perhaps(ways, _src(st.test), fr), not st.orelse, fr)

    def s_Match(self, st: ast.Match, fr: _Frame) -> None:
        self.ev(st.subject, fr)
        self._ended(self.perhaps([lambda c=c: self.block(c.body, fr) for c in st.cases], _src(st.subject), fr), True, fr)

    def s_Try(self, st: ast.Try, fr: _Frame) -> None:
        """A handler runs when the candidate refuses, or cannot be reached yet: what it sends may be sent. That it leaves a loop or the
        function then is no reason to doubt what follows: the test did ask."""
        end: _Leave | None = None
        try:
            self.block(st.body, fr)
        except _Leave as e:
            end = e
        if isinstance(end, _Raise) and st.handlers:
            end = None
            try:
                self.block(st.handlers[0].body, fr)
            except _Leave as e:
                end = e
        else:
            for h in st.handlers:
                def handle(h: ast.ExceptHandler = h) -> None:
                    if h.name:
                        fr.vars[h.name] = Unknown(h.name, "ANSWER")
                    stopped, left = fr.stopped, fr.left
                    try:
                        self.block(h.body, fr)
                    finally:
                        fr.stopped, fr.left = stopped, left
                (left,) = self.perhaps([handle], _src(h.type) or "an error", fr)
                if isinstance(left, _Return):
                    fr.values.append(left.value)
        try:
            if end is None:
                self.block(st.orelse, fr)
        finally:
            self.block(st.finalbody, fr)
        if end is not None:
            raise end

    s_TryStar = s_Try

    def s_With(self, st: ast.With, fr: _Frame) -> None:
        opened, refused = [], 0
        for item in st.items:
            cm = self.ev(item.context_expr, fr)
            got = cm
            if isinstance(cm, _Thing) and cm.kind == "raises":
                refused += 1
                got = Unknown(_src(item.context_expr), "ANSWER")
            elif isinstance(cm, _Thing) and cm.kind == "cm":
                got = cm.attrs["value"]
            elif isinstance(cm, _Thing) and cm.cls is not None and isinstance(enter := self.attribute(cm, "__enter__", st), _Func):
                got = self.call(enter, [], {}, st)
                opened.append(cm)
            elif isinstance(cm, _Thing) and cm.cls is not None and isinstance(enter := self.attribute(cm, "__aenter__", st), _Func):
                got = self.call(enter, [], {}, st)
            if item.optional_vars is not None:
                self.bind(item.optional_vars, got, fr)
        self.refused += refused
        try:
            self.block(st.body, fr)
        except _Raise:
            if not refused:
                raise
        finally:
            self.refused -= refused
        for cm in opened:
            if isinstance(leave := self.attribute(cm, "__exit__", st), _Func):
                self.call(leave, [None, None, None], {}, st)

    s_AsyncWith = s_With

    # ------------------------------------------------------------------------------------------------ loops
    def s_For(self, st: ast.For, fr: _Frame) -> None:
        if not any(isinstance(x, (ast.Break, ast.Return)) for b in st.body for x in ast.walk(b)):
            self.whole.add(id(st.iter))
        it = self.ev(st.iter, fr)
        got, more = self.items(it, st.iter)
        rest = Unknown(it.why if isinstance(it, Unknown) else _src(st.iter), it.kind if isinstance(it, Unknown) else "FILE")
        self._rounds([lambda v=v: self.bind(st.target, v, fr) for v in got], (lambda: self.bind(st.target, rest, fr)) if more else None, st, _src(st.iter), fr,
                     max(map(size_of, it.either)) - len(got) if isinstance(it, Unknown) and it.either and not any(isinstance(x, _Opaque) for x in it.either) else math.inf)

    s_AsyncFor = s_For

    def _rounds(self, known: Iterable[Callable[[], Any]], more: Callable[[], Any] | None, st: Any, why: str, fr: _Frame, times: float = math.inf) -> None:
        before, fr.stopped = fr.stopped, 0

        def one(start: Callable[[], Any]) -> None:
            start()
            self.block(st.body, fr)
        try:
            for start in known:
                if fr.stopped == 2 or fr.left:                       # it may be over already: some further rounds, how many is not known
                    more, times = start, math.inf
                    break
                fr.stopped = 0
                try:
                    one(start)
                except _Continue:
                    pass
            if more is not None:
                stopped, fr.stopped = fr.stopped, 0
                (end,) = self.perhaps([lambda: one(more)], why, fr, times=times)
                if isinstance(end, _Return):
                    fr.values.append(end.value)
                    fr.left = True
                fr.stopped = stopped
        except _Break:
            return
        finally:
            fr.stopped = before
        self.block(st.orelse, fr)

    def s_While(self, st: ast.While, fr: _Frame) -> None:
        state: dict[str, Any] = {"more": False}

        def rounds() -> Iterator[Callable[[], Any]]:
            for n in range(20_000):
                test = self.ev(st.test, fr)
                on = self.truth(test)
                if on is False:
                    return
                if on is None:
                    # "while time.time() < end": the first round is sure, for the others the candidate or the clock decides
                    if n == 0 and isinstance(test, Unknown) and test.kind == "RUNNER":
                        yield lambda: None
                    break
                if n > 300 and isinstance(st.test, ast.Constant):     # "while True" that nothing known ends
                    break
                yield lambda: None
            state["more"] = True

        def more() -> None:
            if not state["more"]:
                raise _Continue()
        self._rounds(rounds(), more, st, _src(st.test), fr)

    def items(self, v: Any, e: ast.AST | None) -> tuple[list[Any], bool]:
        """The entries a value surely has, in order, and whether it may have more."""
        v = self.value(v, e)
        if isinstance(v, Unknown):
            if v.either and all(not isinstance(x, _Opaque) for x in v.either):
                low, more = self.items(min(v.either, key=lambda x: -1 if _number(x) else size_of(x)), e)
                return low, more or len({size_of(x) for x in v.either}) > 1
            known = list(v.value)[:20_000] if isinstance(v.value, (list, tuple)) else []
            if not known:
                known = [Unknown(v.why, v.kind)] * int(min(max(v.least, 0), 20_000))
            self.step(len(known) // 10)
            return known, True
        if isinstance(v, _Opaque) or v is None or _number(v) or isinstance(v, bool):
            return [], isinstance(v, _Opaque)
        try:
            got = list(itertools.islice(iter(v), 20_001))
        except (_Unsure, TypeError, ValueError, RuntimeError, OverflowError):
            return [], True
        self.step(len(got) // 10)
        return got[:20_000], len(got) > 20_000

    # ------------------------------------------------------------------------------------------------ names
    def find(self, name: str, fr: _Frame) -> _Frame | None:
        f: _Frame | None = fr
        while f is not None:
            if name in f.vars:
                return f
            f = f.parent
        return None

    def bind(self, t: ast.AST, v: Any, fr: _Frame) -> None:
        if isinstance(t, ast.Name):
            into = (self.find(t.id, fr.parent) if fr.parent is not None else None) or fr if t.id in fr.outer else fr
            into.vars[t.id] = v
        elif isinstance(t, ast.Starred):
            self.bind(t.value, v, fr)
        elif isinstance(t, (ast.Tuple, ast.List)):
            got, more = self.items(v, t)
            star = next((i for i, x in enumerate(t.elts) if isinstance(x, ast.Starred)), None)
            u = self.value(v, t)
            rest = Unknown(u.why, u.kind) if isinstance(u, Unknown) else Unknown(_src(t))
            if star is None:
                for i, x in enumerate(t.elts):
                    self.bind(x, got[i] if i < len(got) else rest, fr)
            else:
                after = len(t.elts) - star - 1
                sure = not more and len(got) >= star + after
                for i, x in enumerate(t.elts):
                    self.bind(x, rest if not sure else got[star:len(got) - after] if i == star else got[i] if i < star else got[i - len(t.elts)], fr)
        elif isinstance(t, ast.Attribute):
            obj = self.ev(t.value, fr)
            if isinstance(obj, (_Thing, _Class)):
                obj.attrs[t.attr] = self.joined([obj.attrs[t.attr], v], _src(t)) if self.maybe and t.attr in obj.attrs else v
        elif isinstance(t, ast.Subscript):
            obj, key = self.value(self.ev(t.value, fr), t), self.ev(t.slice, fr)
            if isinstance(obj, _Opaque):
                return
            try:
                if self.maybe or len(obj) > _BIG:
                    raise _Unsure()
                obj[key] = v
            except Exception:                               # noqa: BLE001 - whatever it is, the object is not known any more
                self.changed[id(obj)] = obj

    # ------------------------------------------------------------------------------------------------ expressions
    def ev(self, e: ast.AST, fr: _Frame) -> Any:
        self.step()
        do = getattr(self, f"e_{type(e).__name__}", None)
        v = do(e, fr) if do is not None else Unknown(_src(e))
        if id(v) in self.changed and self.changed[id(v)] is v:
            return Unknown(_src(e))
        return v

    def value(self, v: Any, e: ast.AST | None) -> Any:
        """What stands for a value where one is used: a name of another module, an attribute of an answer."""
        if isinstance(v, _Ext):
            return Unknown(v.path.rsplit(".", 1)[-1], "FILE" if v.foreign else "RUNNER")
        if isinstance(v, _Method):
            of = v.of
            return Unknown(_src(e), of.kind if isinstance(of, Unknown) else "FILE")
        return v

    def truth(self, v: Any) -> bool | None:
        v = self.value(v, None)
        if isinstance(v, Unknown):
            if v.either and len({self.truth(x) for x in v.either}) == 1:
                return self.truth(v.either[0])
            return None
        if isinstance(v, _Opaque):
            return True
        try:
            return bool(v)
        except Exception:                                   # noqa: BLE001
            return None

    def e_Constant(self, e: ast.Constant, fr: _Frame) -> Any:
        return e.value

    def e_Name(self, e: ast.Name, fr: _Frame) -> Any:
        if (f := self.find(e.id, fr)) is not None:
            return f.vars[e.id]
        if e.id == "__name__":
            return "test_module"
        if e.id == "__file__":
            return Unknown(e.id, "RUNNER")
        return _Ext(f"builtins.{e.id}", False) if e.id in _BUILTINS else Unknown(e.id)

    def e_JoinedStr(self, e: ast.JoinedStr, fr: _Frame) -> Any:
        parts = []
        for x in e.values:
            if isinstance(x, ast.Constant):
                parts.append(str(x.value))
                continue
            v = self.value(self.ev(x.value, fr), x.value)                              # type: ignore[attr-defined]
            spec = self.ev(x.format_spec, fr) if x.format_spec is not None else ""     # type: ignore[attr-defined]
            parts.append(self._formatted(v, spec if isinstance(spec, str) else None, x))
        return self.text(parts, e)

    def _formatted(self, v: Any, spec: str | None, e: ast.AST) -> Any:
        wide = max((float(x) for x in re.findall(r"(?:^|[<>^=+ -])0?(\d+)", spec or "")), default=0)
        if spec is not None and _known(v) and not isinstance(v, _Opaque) and wide <= _BIG and not re.search(r"\.\d{6,}", spec):
            try:
                self.step(int(self.weight(v)) // 50)
                return format(v, spec)
            except _TOO_BIG:
                raise
            except Exception:                               # noqa: BLE001
                return Unknown(_src(e), least=wide)
        if isinstance(v, Unknown) and not spec:
            return v
        return Unknown(_src(e), v.kind if isinstance(v, Unknown) else "FILE", max(wide, size_of(v)))

    def text(self, parts: Iterable[Any], e: ast.AST | None) -> Any:
        flat: list[Any] = []
        for p in parts:
            for x in p.parts if isinstance(p, Unknown) and p.parts else (p,):
                x = x.decode("latin-1") if isinstance(x, (bytes, bytearray)) else x
                if isinstance(x, str) and flat and isinstance(flat[-1], str) and len(flat[-1]) + len(x) <= _BIG:
                    flat[-1] += x
                else:
                    flat.append(x)
        if not flat:
            return ""
        if len(flat) == 1 and isinstance(flat[0], str):
            return flat[0]
        return Unknown(_src(e), _kind(x for x in flat if isinstance(x, Unknown)) if any(isinstance(x, Unknown) for x in flat) else "RUNNER",
                       sum(size_of(x) for x in flat), parts=tuple(flat[:200]))

    def e_List(self, e: ast.List | ast.Tuple | ast.Set, fr: _Frame) -> Any:
        out: list[Any] = []
        rest = None
        for x in e.elts:
            if isinstance(x, ast.Starred):
                self.whole.add(id(x.value))
                got, more = self.items(v := self.ev(x.value, fr), x.value)
                out += got
                rest = (v if isinstance(v, Unknown) else Unknown(_src(x.value))) if more else rest
            else:
                out.append(self.ev(x, fr))
        if rest is not None:
            return Unknown(rest.why, rest.kind, len(out), value=out)
        if isinstance(e, ast.Tuple):
            return tuple(out)
        if isinstance(e, ast.Set):
            try:
                return set(out)
            except (_Unsure, TypeError):
                return Unknown(_src(e), least=1)
        return out

    e_Tuple = e_Set = e_List

    def e_Dict(self, e: ast.Dict, fr: _Frame) -> Any:
        out: dict[Any, Any] = {}
        for k, x in zip(e.keys, e.values):
            v = self.ev(x, fr)
            if k is not None:
                key = self.value(self.ev(k, fr), k)
                try:
                    out[key] = v
                except (_Unsure, TypeError):
                    out[f"\0{_src(k)}"] = v
            elif isinstance(v, dict):
                out |= v
            else:
                out[f"\0{_src(x)}"] = self.value(v, x)
        return out

    def _comprehension(self, e: Any, fr: _Frame, take: Callable[[_Frame], None]) -> str:
        """Follow the rounds of a comprehension; the text that decides how many there are, or ""."""
        open_ = [""]

        def rounds(i: int, f: _Frame) -> None:
            if i == len(e.generators):
                return take(f)
            g = e.generators[i]
            if not isinstance(e, ast.GeneratorExp) or id(e) in self.whole:
                self.whole.add(id(g.iter))
            it = self.ev(g.iter, f)
            got, more = self.items(it, g.iter)

            def one(v: Any) -> None:
                self.bind(g.target, v, f)
                for c in g.ifs:
                    on = self.truth(self.ev(c, f))
                    if on is False:
                        return
                    if on is None:
                        open_[0] = _src(c)
                        self.perhaps([lambda: rounds(i + 1, f)], _src(c), f)
                        return
                rounds(i + 1, f)
            for v in got:
                one(v)
            if more:
                u = it if isinstance(it, Unknown) else Unknown(_src(g.iter))
                open_[0] = u.why
                self.perhaps([lambda: one(Unknown(u.why, u.kind))], u.why, f, times=math.inf)
        rounds(0, _Frame(fr, fr.func))
        return open_[0]

    def e_GeneratorExp(self, e: ast.GeneratorExp, fr: _Frame) -> Any:
        lazy = id(e) not in self.whole
        self.lazy += lazy
        try:
            return self.e_ListComp(e, fr)
        finally:
            self.lazy -= lazy

    def e_ListComp(self, e: Any, fr: _Frame) -> Any:
        out: list[Any] = []
        depth = self.maybe

        def take(f: _Frame) -> None:
            v = self.ev(e.elt, f)
            if self.maybe == depth:
                out.append(v)
        if why := self._comprehension(e, fr, take):
            return Unknown(why, least=len(out), value=out)
        if isinstance(e, ast.SetComp):
            try:
                return set(out)
            except (_Unsure, TypeError):
                return Unknown(_src(e), least=min(len(out), 1))
        return out

    e_SetComp = e_ListComp

    def e_DictComp(self, e: ast.DictComp, fr: _Frame) -> Any:
        out: dict[Any, Any] = {}
        depth, bad = self.maybe, []

        def take(f: _Frame) -> None:
            k, v = self.value(self.ev(e.key, f), e.key), self.ev(e.value, f)
            if self.maybe == depth:
                try:
                    out[k] = v
                except (_Unsure, TypeError):
                    bad.append(k)
        why = self._comprehension(e, fr, take)
        return Unknown(why or _src(e), least=len(out)) if why or bad else out

    def e_NamedExpr(self, e: ast.NamedExpr, fr: _Frame) -> Any:
        v = self.ev(e.value, fr)
        while fr.parent is not None and fr.parent.func is fr.func and fr.func is not None:
            fr = fr.parent
        self.bind(e.target, v, fr)
        return v

    def e_Await(self, e: ast.Await, fr: _Frame) -> Any:
        return self.ev(e.value, fr)

    def e_Starred(self, e: ast.Starred, fr: _Frame) -> Any:
        return self.ev(e.value, fr)

    def e_Yield(self, e: ast.Yield, fr: _Frame) -> Any:
        v = self.ev(e.value, fr) if e.value is not None else None
        while fr.parent is not None and fr.parent.func is fr.func:
            fr = fr.parent
        if self.maybe > fr.sure or fr.left:
            fr.open = True
            fr.values.append(v)
        else:
            fr.yields.append(v)
            if len(fr.yields) > 20_000:
                fr.open = True
                raise _Return()
        return Unknown(_src(e), "RUNNER")

    def e_YieldFrom(self, e: ast.YieldFrom, fr: _Frame) -> Any:
        self.whole.add(id(e.value))
        got, more = self.items(self.ev(e.value, fr), e.value)
        if self.maybe > fr.sure or fr.left:
            fr.open = True
        else:
            fr.yields += got
            fr.open = fr.open or more
        return Unknown(_src(e), "RUNNER")

    def e_Lambda(self, e: ast.Lambda, fr: _Frame) -> Any:
        return self._function(e, fr)

    def e_IfExp(self, e: ast.IfExp, fr: _Frame) -> Any:
        on = self.truth(self.ev(e.test, fr))
        if on is not None:
            return self.ev(e.body if on else e.orelse, fr)
        ends = self.perhaps([lambda: self.ev(e.body, fr), lambda: self.ev(e.orelse, fr)], _src(e.test), fr)
        got = [v for v in ends if not isinstance(v, _Leave)]
        return self.joined(got, _src(e)) if got else Unknown(_src(e))

    def e_BoolOp(self, e: ast.BoolOp, fr: _Frame) -> Any:
        ends = isinstance(e.op, ast.Or)                      # what ends it early
        v: Any = None
        for i, x in enumerate(e.values):
            v = self.ev(x, fr)
            on = self.truth(v)
            if on is None:
                rest = ast.BoolOp(e.op, e.values[i + 1:]) if len(e.values) - i > 2 else e.values[i + 1] if i + 1 < len(e.values) else None
                got = [w for w in self.perhaps([lambda: self.ev(rest, fr)], _src(x), fr) if not isinstance(w, _Leave)] if rest is not None else []
                u = self.value(v, x)
                got = [self.value(w, e) for w in got]
                return Unknown(_src(e), _kind([w for w in (u, *got) if isinstance(w, Unknown)]))
            if on is ends:
                return v
        return v

    def e_UnaryOp(self, e: ast.UnaryOp, fr: _Frame) -> Any:
        v = self.value(self.ev(e.operand, fr), e.operand)
        if isinstance(e.op, ast.Not):
            on = self.truth(v)
            return Unknown(_src(e), v.kind if isinstance(v, Unknown) else "FILE") if on is None else not on
        if _number(v) or isinstance(v, bool):
            return -v if isinstance(e.op, ast.USub) else +v if isinstance(e.op, ast.UAdd) else ~v if isinstance(v, int) else Unknown(_src(e))
        return Unknown(_src(e), v.kind if isinstance(v, Unknown) else "FILE")

    def e_Compare(self, e: ast.Compare, fr: _Frame) -> Any:
        values = [self.value(self.ev(x, fr), x) for x in (e.left, *e.comparators)]
        out: Any = True
        for a, op, b in zip(values, e.ops, values[1:]):
            if isinstance(a, Unknown) or isinstance(b, Unknown):
                out = Unknown(_src(e), _kind([a, b]))
                continue
            try:
                self.step(int(self.weight(a) + self.weight(b)) // 50)
                if not _COMPARED[type(op)](a, b):
                    return False
            except _TOO_BIG:
                raise
            except Exception:                               # noqa: BLE001
                out = Unknown(_src(e), "ANSWER" if any(_holds(x, "ANSWER") for x in (a, b)) else "FILE")
        return out

    def e_BinOp(self, e: ast.BinOp, fr: _Frame) -> Any:
        return self.binary(type(e.op), self.ev(e.left, fr), self.ev(e.right, fr), e)

    def binary(self, op: type, a: Any, b: Any, e: ast.AST) -> Any:
        a, b = self.value(a, e), self.value(b, e)
        for x, y, first in ((a, b, True), (b, a, False)):
            if isinstance(x, Unknown) and x.either and not isinstance(y, _Opaque) and len(x.either) <= 8:
                return self.joined([self.binary(op, w, y, e) if first else self.binary(op, y, w, e) for w in x.either], x.why)
        if not isinstance(a, _Opaque) and not isinstance(b, _Opaque) and (_known(a) and _known(b) or op in (ast.Add, ast.Mult) and not isinstance(a, str)):
            return self._reckoned(op, a, b, e)
        texts = [x for x in (a, b) if isinstance(x, (str, bytes)) or isinstance(x, Unknown) and x.parts]
        if op is ast.Add and texts:
            return self.text([a, b], e)
        if op is ast.Mod and isinstance(a, str):
            given, _more = self.items(b, e) if isinstance(b, tuple) else ([b], False)
            pieces = re.split(r"%[-+ 0#]*\d*(?:\.\d+)?[a-zA-Z]", a)
            if len(pieces) == len(given) + 1:
                return self.text([p for pair in itertools.zip_longest(pieces, [x if isinstance(x, Unknown) else text_of(x) for x in given], fillvalue="") for p in pair], e)
            return Unknown(_src(e), least=len("".join(pieces)))
        kind = _kind([x for x in (a, b) if isinstance(x, Unknown)])
        low = [x.least if isinstance(x, Unknown) else float(x) if _number(x) else size_of(x) for x in (a, b)]
        least = 0.0
        if min(low) >= 0 and op is ast.Add:
            least = low[0] + low[1]
        elif min(low) >= 0 and op is ast.Mult:
            least = low[0] * low[1]
        elif op is ast.Sub and _number(b):
            least = low[0] - low[1]
        elif op in (ast.Div, ast.FloorDiv) and _number(b) and b > 0:
            least = low[0] / low[1] if op is ast.Div else low[0] // low[1]
        why = next((x.why for x in (a, b) if isinstance(x, Unknown) and x.kind == kind), _src(e))
        return Unknown(why, kind, least)

    def _reckoned(self, op: type, a: Any, b: Any, e: ast.AST) -> Any:
        if op is ast.Mult and (isinstance(a, (str, bytes, list, tuple)) or isinstance(b, (str, bytes, list, tuple))):
            many, n = (a, b) if not _number(a) and not isinstance(a, bool) else (b, a)
            if not isinstance(n, int):
                return Unknown(_src(e))
            if size_of(many) * max(n, 0) > _BIG:
                return Unknown(_src(e), "RUNNER", size_of(many) * n)
        elif op is ast.Add and size_of(a) + size_of(b) > _BIG:
            return Unknown(_src(e), "RUNNER", size_of(a) + size_of(b))
        elif op is ast.Mod and isinstance(a, str) and re.search(r"\*|\d{6,}", a):
            return Unknown(_src(e))
        elif op in (ast.Pow, ast.LShift) and _number(a) and _number(b) and (abs(b) > 64 or abs(a) > 1e9):
            try:
                return Unknown(_src(e), "RUNNER", min(float(a) ** float(b), 1e300)) if op is ast.Pow and a > 1 and b > 0 else Unknown(_src(e))
            except (OverflowError, ValueError):
                return Unknown(_src(e), "RUNNER", 1e300)
        try:
            self.step(int(self.weight(a) + self.weight(b)) // 50 if not (_number(a) and _number(b)) else 0)
            return self.bounded(_BINARY[op](a, b), e)
        except _TOO_BIG:
            raise
        except Exception:                                   # noqa: BLE001 - a KeyError (@), a TypeError, a division by zero
            return Unknown(_src(e))

    def bounded(self, v: Any, e: ast.AST | None) -> Any:
        """A value that following may go on with: larger ones are known by their size."""
        if isinstance(v, int) and not isinstance(v, bool) and abs(v) > 10 ** 300 or isinstance(v, decimal.Decimal) and (
                not v.is_finite() or abs(v.adjusted()) > 300) or isinstance(v, fractions.Fraction) and max(abs(v.numerator), v.denominator) > 10 ** 300:
            return Unknown(_src(e), "RUNNER", 1e300 if v > 1 else 0)
        if isinstance(v, (str, bytes, list, tuple, dict, set)) and len(v) > _BIG:
            return Unknown(_src(e), "RUNNER", len(v))
        return v

    def weight(self, v: Any, deep: int = 0) -> float:
        """How much there is in a value, entries of entries too; a very large number when it is not worth counting."""
        if isinstance(v, (str, bytes, bytearray)):
            return len(v)
        if isinstance(v, range):
            return len(v) if v.step and abs(v.stop - v.start) < 10 ** 15 else 10 ** 15
        if isinstance(v, (list, tuple, set, frozenset, dict, collections.deque)):
            total: float = len(v)
            if deep > 20 or total > 2 * _BIG:
                return 10.0 ** 15
            for x in v.values() if isinstance(v, dict) else v:
                if not _number(x):
                    total += self.weight(x, deep + 1)
                    if total > 4 * _BIG:
                        return 10.0 ** 15
            return total
        return 1

    def e_Subscript(self, e: ast.Subscript, fr: _Frame) -> Any:
        raw = self.ev(e.value, fr)
        if isinstance(raw, _Ext) and raw.path == "os.environ":
            return Unknown(_src(e), "RUNNER")
        obj = self.value(raw, e.value)
        if isinstance(e.slice, ast.Slice):
            ends = [None if x is None else self.value(self.ev(x, fr), x) for x in (e.slice.lower, e.slice.upper, e.slice.step)]
            if isinstance(obj, Unknown):
                if isinstance(ends[1], int) and 0 <= ends[1] <= _BIG and ends[2] is None and (ends[0] is None or isinstance(ends[0], int)):
                    n = ends[1] - max(ends[0] or 0, 0)
                    low = max(min(obj.least, ends[1]) - max(ends[0] or 0, 0), 0)
                    return Unknown(obj.why, obj.kind, low, either=("x" * int(low), "x" * max(n, 0)) if n >= 0 else ())
                return Unknown(obj.why, obj.kind, max(obj.least - ends[0], 0) if ends[1] is None and isinstance(ends[0], int) and ends[0] >= 0 else 0)
            key: Any = slice(*ends) if not any(isinstance(x, _Opaque) for x in ends) else Unknown(_src(e.slice))
        else:
            key = self.value(self.ev(e.slice, fr), e.slice)
        if isinstance(obj, Unknown):
            return self.part(obj, ("[]", key), Unknown(_src(e) if obj.kind == "FILE" else obj.why, obj.kind))
        if isinstance(obj, _Thing) and isinstance(get := self.attribute(obj, "__getitem__", e), _Func):
            return self.call(get, [key], {}, e)
        if isinstance(obj, _Class) and isinstance(key, str):
            return self.attribute(obj, key, e)
        if isinstance(obj, _Opaque):
            return Unknown(_src(e))
        if isinstance(key, Unknown):
            held = list(obj.values()) if isinstance(obj, dict) else list(obj) if isinstance(obj, (list, tuple)) else []
            return self.joined(held, _src(e)) if 0 < len(held) <= 50 else Unknown(_src(e))
        try:
            return obj[key]
        except Exception:                                   # noqa: BLE001
            return Unknown(_src(e))

    def e_Attribute(self, e: ast.Attribute, fr: _Frame) -> Any:
        return self.attribute(self.ev(e.value, fr), e.attr, e)

    def attribute(self, obj: Any, name: str, e: ast.AST) -> Any:
        if isinstance(obj, _Ext):
            if obj.path == "string" and name in _LETTERS:
                return _LETTERS[name]
            return _Ext(f"{obj.path}.{name}", obj.foreign)
        if isinstance(obj, _Thing) and obj.kind == "super":
            for b in obj.attrs["bases"]:
                if isinstance(b, _Class) and (got := b.look(name)) is not _NOTHING:
                    return _Func(got.node, got.frame, got.defaults, obj.attrs["me"], got.cls) if isinstance(got, _Func) else got
            return _Ext(f"self.{name}", False)
        if isinstance(obj, _Thing):
            if name in obj.attrs:
                got = obj.attrs[name]
                return Unknown(_src(e)) if id(got) in self.changed else got
            got = obj.cls.look(name) if obj.cls is not None else _NOTHING
            if isinstance(got, _Func):
                kinds = {_deco(d).rsplit(".", 1)[-1] for d in getattr(got.node, "decorator_list", ())}
                if kinds & {"property", "cached_property"}:
                    return self.call(_Func(got.node, got.frame, got.defaults, obj, got.cls), [], {}, e)
                return got if "staticmethod" in kinds else _Func(got.node, got.frame, got.defaults, obj.cls if "classmethod" in kinds else obj, got.cls)
            if got is not _NOTHING:
                return got
            if obj.kind in ("file", "rows", "thread"):
                return _Method(obj, name)
            return _Ext(f"self.{name}", True) if obj.cls is not None else Unknown(_src(e), "RUNNER" if obj.kind in ("request", "asked") else "ANSWER")
        if isinstance(obj, _Class):
            got = obj.look(name)
            if isinstance(got, _Func):
                kinds = {_deco(d).rsplit(".", 1)[-1] for d in getattr(got.node, "decorator_list", ())}
                return _Func(got.node, got.frame, got.defaults, obj, got.cls) if "classmethod" in kinds else got
            return Unknown(_src(e)) if got is _NOTHING else got
        if isinstance(obj, uuid.UUID) and name == "hex" or isinstance(obj, datetime.timedelta) and name in ("days", "seconds"):
            return getattr(obj, name)
        if isinstance(obj, _Method):
            obj = self.part(obj.of, obj.name, self.value(obj, e))
        return _Method(obj, name)

    def part(self, of: Any, key: Any, new: Any) -> Any:
        """``new``, or what the same part of the same unknown was before."""
        try:
            return self.derived.setdefault((id(of), key), (of, new))[1]
        except (_Unsure, TypeError):
            return new

    # ------------------------------------------------------------------------------------------------ calls
    def e_Call(self, e: ast.Call, fr: _Frame) -> Any:
        if isinstance(e.func, ast.Name) and e.func.id == "super":
            f: _Frame | None = fr
            while f is not None and getattr(f.func, "cls", None) is None:
                f = f.parent
            if f is not None:
                return _Thing("super", attrs={"bases": f.func.cls.bases, "me": f.func.me})
        func = self.ev(e.func, fr)
        if isinstance(func, _Ext) and func.path.rsplit(".", 1)[-1] in _TAKES or isinstance(func, _Method) and func.name in ("join", "extend", "update", "executemany"):
            self.whole |= {id(a) for a in e.args}
        args: list[Any] = []
        for a in e.args:
            if isinstance(a, ast.Starred):
                self.whole.add(id(a.value))
                got, more = self.items(v := self.ev(a.value, fr), a.value)
                args += got
                if more:
                    args.append(Unknown(v.why if isinstance(v, Unknown) else _src(a.value)))
            else:
                args.append(self.ev(a, fr))
        kwargs: dict[str, Any] = {}
        for k in e.keywords:
            v = self.ev(k.value, fr)
            if k.arg is not None:
                kwargs[k.arg] = v
            elif isinstance(v, dict):
                kwargs |= {str(n): x for n, x in v.items()}
            else:
                kwargs[f"\0{_src(k.value)}"] = self.value(v, k.value)
        return self.apply(func, args, kwargs, e, fr)

    def apply(self, f: Any, args: list[Any], kwargs: dict[str, Any], e: ast.AST, fr: _Frame | None) -> Any:
        if isinstance(f, _Partial):
            return self.apply(f.func, [*f.args, *args], {**f.kwargs, **kwargs}, e, fr)
        if isinstance(f, _Func):
            return self.call(f, args, kwargs, e)
        if isinstance(f, _Class):
            return self._made(f, args, kwargs, e)
        if isinstance(f, _Thing) and f.cls is not None and isinstance(do := self.attribute(f, "__call__", e), _Func):
            return self.call(do, args, kwargs, e)
        if isinstance(f, _Ext):
            return self.outside(f.path, f.foreign, args, kwargs, e)
        if isinstance(f, _Method):
            if isinstance(f.of, Unknown):
                return self._on_unknown(f.of, f.name, args, kwargs, e)
            return self._method(f.of, f.name, args, kwargs, e)
        if isinstance(f, _Thing) and f.kind == "wrap":           # functools.cache(f), a decorator given as a value
            return args[0] if args else Unknown(_src(e))
        if isinstance(f, Unknown) and f.kind == "FILE":
            return self.outside(f.why, True, args, kwargs, e)
        return Unknown(_src(e), f.kind if isinstance(f, Unknown) else "FILE")

    # ------------------------------------------------------------------------------------------------ what other modules do
    def send(self, name: str, method: str, path: Any, payload: Iterable[Any], most: float = 1, why: str = "", sure: bool = True) -> None:
        """Note a thing given to the candidate. ``sure``: apart from the conditions it stands under."""
        given = []
        for v in payload:
            given.append(self.settled(v))
            given += self._of_files(v)
        sure = sure and not (self.maybe or self.refused or self.lazy)
        if not why:
            why = self.reasons[-1] if self.reasons else name
        self.sent.append(Sent(name, method, path, given, sure, most * self.times, why))
        if (n := len(self.sent)) >= 8 and n & (n - 1) == 0:
            self.note(self.sent)

    def settled(self, v: Any, deep: int = 0) -> Any:
        """A value as it is given on: an Unknown for each name of another module in it, nothing for a function."""
        if isinstance(v, (_Ext, _Method)):
            return self.value(v, None)
        if isinstance(v, _Thing) and v.kind == "object" and deep < 10:              # an object of a class of the file: what it holds
            return {k: self.settled(x, deep + 1) for k, x in v.attrs.items()}
        if isinstance(v, _Opaque) and not isinstance(v, (Unknown, Named)):
            return None
        if isinstance(v, dict) and deep < 10:
            return {k: self.settled(x, deep + 1) for k, x in v.items()} if any(isinstance(x, (_Opaque, dict, list, tuple)) for x in v.values()) else v
        if isinstance(v, (list, tuple)) and deep < 10 and any(isinstance(x, (_Opaque, dict, list, tuple)) for x in v):
            return [self.settled(x, deep + 1) for x in v]
        return v if deep < 10 or _known(v) else Unknown("a deeply nested value")

    def _of_files(self, v: Any, deep: int = 0) -> list[Any]:
        """What the test wrote into the files that a value names."""
        if isinstance(v, _Thing) and v.kind == "file":
            return list(self.files.get(v.attrs["key"], ()))
        if isinstance(v, (dict, list, tuple)):
            return [x for w in itertools.islice(v.values() if isinstance(v, dict) else v, 50) for x in self._of_files(w, deep + 1)] if deep < 4 else []
        return list(self.files.get(self._key(v), ())) if isinstance(v, (str, Unknown)) and self.files else []

    def _key(self, path: Any) -> Any:
        if isinstance(path, Unknown):
            text = text_of(path)
            return text if text.strip("\0/") else id(path)
        return text_of(path)

    def _write(self, key: Any, value: Any) -> None:
        if self.maybe:
            value = Unknown(self.reasons[-1], least=0)
        now = self.files.setdefault(key, [])
        now.append(self.text([now.pop(), value], None) if now and size_of(value) < _BIG else value)

    def outside(self, path: str, foreign: bool, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        """A call of something of another module."""
        name = path.rsplit(".", 1)[-1]
        if name in ("raises", "assertRaises", "assertRaisesRegex", "warns"):
            return _Thing("raises") if not (len(args) > 1 and isinstance(args[1], (_Func, _Partial))) else Unknown(_src(e), "ANSWER")
        if name in ("fail", "skip", "skipTest", "xfail") and (path.startswith(("pytest.", "self.", "unittest."))) or path in ("sys.exit", "os._exit"):
            raise _Raise()
        if foreign or path.startswith("self."):
            return self._give(name, None, args, kwargs, e, path)
        if path in _REAL:
            return self._carried_out(path, args, kwargs, e)
        do = getattr(self, "x_" + path.replace(".", "_"), None)
        if do is not None:
            return do(args, kwargs, e)
        module = path.split(".", 1)[0]
        if module in ("random", "secrets") or path == "os.urandom":
            return self._sample(name, args, kwargs, e)
        if module == "subprocess" or path in ("os.system", "os.popen", "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell"):
            return self._process(name, args, kwargs, e)
        if module in ("asyncio", "concurrent", "threading", "_thread", "multiprocessing") and (got := self._handed_on(name, args, kwargs, e)) is not _NOTHING:
            return got
        if module in ("asyncio", "contextlib") and name in _AWAITS:
            return args if name == "gather" else args[0] if args else Unknown(_src(e), "RUNNER")
        if path in ("json.load", "csv.reader", "csv.DictReader", "builtins.input", "functools.reduce", "tomllib.load", "tomllib.loads", "importlib.import_module"):
            known = [a for a in args if isinstance(a, Unknown)]
            return Unknown(known[0].why if known and known[0].kind != "FILE" else _src(e), _kind(known))
        if module == "socket" or path.startswith(("http.client.", "sqlite3.")) or module in ("os", "time", "sys", "platform", "tempfile", "threading", "queue"):
            return Unknown(_src(e), "RUNNER")
        kinds = [a for a in (*args, *kwargs.values()) if isinstance(a, Unknown)]
        return Unknown(kinds[0].why if len(kinds) == 1 else _src(e), _kind(kinds) if kinds else "RUNNER", 0)

    def x_urllib_request_Request(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        given = dict(zip(("url", "data", "headers", "origin", "unverifiable", "method"), args)) | kwargs
        return _Thing("request", attrs={"url": given.get("url", ""), "data": given.get("data"), "method": given.get("method")})

    def x_urllib_request_urlopen(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        given = dict(zip(("url", "data"), args)) | kwargs
        to, data, method = given.get("url", ""), given.get("data"), None
        if isinstance(to, _Thing) and to.kind == "request":
            data, method, to = to.attrs["data"] if data is None else data, to.attrs["method"], to.attrs["url"]
        if method is None:
            method = "GET" if data is None else "POST"
        self.send("http", text_of(method).upper(), to, [data] if data is not None else [])
        return Unknown(_src(e), "ANSWER")

    def x_builtins_map(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        lazy = id(e) not in self.whole
        self.lazy += lazy
        try:
            return self._mapped(args[0], args[1:], e) if args else []
        finally:
            self.lazy -= lazy

    def _mapped(self, f: Any, over: list[Any], e: ast.AST, star: bool = False) -> Any:
        tables = [self.items(x, e) for x in over]
        got = [self.apply(f, list(self.items(row[0], e)[0]) if star else list(row), {}, e, None) for row in zip(*(t[0] for t in tables))]
        if not any(more for _t, more in tables):
            return got
        u = next((x for x in over if isinstance(x, Unknown)), Unknown(_src(e)))
        self.perhaps([lambda: self.apply(f, [Unknown(u.why, u.kind) for _ in over], {}, e, None)], u.why, _Frame(), times=math.inf)
        return Unknown(u.why, u.kind, len(got), value=got)

    def x_builtins_filter(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        got, more = self.items(args[-1], e) if args else ([], False)
        out = []
        for x in got:
            on = self.truth(self.apply(args[0], [x], {}, e, None) if args[0] is not None else x)
            more = more or on is None
            out += [x] if on else []
        return Unknown(_src(e), least=len(out), value=out) if more else out

    def x_builtins_getattr(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return self.attribute(args[0], args[1], e) if len(args) > 1 and isinstance(args[1], str) else Unknown(_src(e))

    def x_builtins_setattr(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> None:
        if len(args) == 3 and isinstance(args[0], (_Thing, _Class)):
            args[0].attrs[text_of(args[1])] = args[2] if not self.maybe else Unknown(_src(e))

    def x_builtins_open(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        given = dict(zip(("file", "mode"), args)) | kwargs
        key, mode = self._key(given.get("file")), given.get("mode", "r")
        if isinstance(mode, str) and mode[:1] in ("w", "x"):
            self.files.pop(key, None)
        return _Thing("file", attrs={"key": key, "of": given.get("file")})

    x_io_open = x_builtins_open

    def x_functools_partial(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return _Partial(args[0], args[1:], kwargs) if args else Unknown(_src(e))

    def x_functools_cache(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return args[0] if args else _Thing("wrap")

    x_functools_lru_cache = x_functools_wraps = x_functools_cache

    def x_pytest_param(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return _Thing("param", attrs={"args": args})

    def x_pathlib_Path(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        if len(args) == 1 and isinstance(args[0], Unknown):
            return args[0]
        return Unknown(_src(e), "RUNNER", parts=tuple(p for a in args for p in ("/", a))[1:])

    x_pathlib_PurePath = x_pathlib_Path

    def x_json_dump(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> None:
        if len(args) > 1 and isinstance(args[1], _Thing) and args[1].kind == "file":
            self._write(args[1].attrs["key"], self._carried_out("json.dumps", args[:1], {}, e))

    def x_threading_Thread(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        given = dict(zip(("group", "target", "name", "args", "kwargs"), args)) | kwargs
        return _Thing("thread", attrs={"\0target": given.get("target"), "\0args": given.get("args", ()), "\0kwargs": given.get("kwargs") or {}})

    x_multiprocessing_Process = x_threading_Thread

    def x_threading_Timer(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return self.x_threading_Thread([None, args[1] if len(args) > 1 else kwargs.get("function"), None, args[2] if len(args) > 2 else ()], {}, e)

    def x_uuid_uuid4(self, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        return _SAMPLE_ID

    x_uuid_uuid1 = x_uuid_uuid4

    def _sample(self, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        """A random value: one of those it can be, and never larger or longer than it surely is."""
        first = args[0] if args else None
        n = kwargs.get("k", args[-1] if len(args) > 1 else None) if name in ("choices", "sample") else first
        if name in ("randint", "randrange", "uniform") and args:
            low, high = (first, args[1]) if len(args) > 1 else (0, first)
            return Unknown(_src(e), "RUNNER", float(low), either=(low, high)) if _number(low) and _number(high) else Unknown(_src(e))
        if name in ("choice", "choices", "sample") and args:
            seq, more = self.items(first, e)
            if more or not seq:
                return Unknown(first.why if isinstance(first, Unknown) else _src(e))
            one = seq[0] if all(isinstance(x, str) and len(x) == len(seq[0]) for x in seq if isinstance(seq[0], str)) and isinstance(seq[0], str) else self.joined(seq, _src(e))
            if name == "choice":
                return one
            n = 1 if n is None and name == "choices" else n
            return [one] * n if isinstance(n, int) and 0 <= n <= _BIG // 10 else Unknown(n.why if isinstance(n, Unknown) else _src(e), least=size_of(n))
        if name in ("token_hex", "token_urlsafe", "token_bytes", "randbytes", "urandom"):
            n = 32 if n is None else n
            if not isinstance(n, int) or not 0 <= n <= _BIG // 4:
                return Unknown(n.why if isinstance(n, Unknown) else _src(e), least=n.least if isinstance(n, Unknown) else 0)
            return "a" * (2 * n if name == "token_hex" else math.ceil(4 * n / 3)) if name in ("token_hex", "token_urlsafe") else b"\xaa" * n
        if name == "shuffle" and isinstance(first, list):
            return None
        return Unknown(f"random.{name}", "RUNNER")

    def _process(self, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        given = args[0] if args else kwargs.get("args", kwargs.get("cmd", ""))
        if name == "create_subprocess_exec":
            given = args
        if isinstance(given, str):
            try:
                given = shlex.split(given)
            except ValueError:
                given = given.split()
        words, more = self.items(given, e)
        if more:
            words = [*words, given if isinstance(given, Unknown) else Unknown(_src(e))]
        out, skip = [], False
        for i, w in enumerate(words):
            before = words[i - 1] if i else None
            if i == 0 or isinstance(before, str) and before in ("-c", "-m") or isinstance(w, str) and (w in ("-c", "-m") or w.endswith((".py", ".sh"))):
                continue                                          # the program, not what it is given
            out.append(w)
        what = next((w for w in out if isinstance(w, str) and re.fullmatch(r"[A-Za-z][\w-]*", w)), "")
        method = "DELETE" if _is(what, _CLEARS) else "GET" if _is(what, _ASKS) else "RUN"
        self.send("run", method, what, [*out, *(kwargs[k] for k in ("input",) if kwargs.get(k) is not None)])
        return Unknown(_src(e), "RUNNER" if name in ("Popen", "popen") else "ANSWER")

    def _handed_on(self, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        """What a pool or an event loop does with a function given to it."""
        if name in _MAPS and args:
            return self._mapped(args[0], args[1:2] if name != "map" or len(args) == 2 else [a for a in args[1:] if not _number(a)], e, star=name == "starmap")
        if name in _HANDS_ON and args:
            f, rest = args[0], args[1:]
            if name == "run_in_executor":
                f, rest = rest[0] if rest else None, rest[1:]
            elif name in ("apply", "apply_async", "start_new_thread"):
                rest = self.items(rest[0], e)[0] if rest else []
            if isinstance(f, (_Func, _Partial, _Class, _Method, _Ext)):
                return self.apply(f, rest, {k: v for k, v in kwargs.items() if k != "timeout"}, e, None)
        return _NOTHING

    def _give(self, name: str, of: Any, args: list[Any], kwargs: dict[str, Any], e: ast.AST, path: str = "") -> Any:
        """A call of something nobody here can look into: a client, the candidate itself, a helper of another module."""
        if name in ("invoke", "run_cli") and args:                # a runner of a command line: the program first
            return self._process(name, [args[1]] if len(args) > 1 else [kwargs.get("args", "")], {k: v for k, v in kwargs.items() if k == "input"}, e)
        values = [*args, *(v for k, v in kwargs.items() if k not in _NO_CONTENT)]
        method = name.upper() if name.lower() in _VERBS else next((v for v in (*args, kwargs.get("method")) if isinstance(v, str) and v.lower() in _VERBS and v.isupper()), "")
        if method:
            rest = [v for v in values if not (isinstance(v, str) and v == method)]
            to = kwargs.get("url", kwargs.get("path"))
            if to is None:
                to = next((v for v in rest if isinstance(v, str) and "/" in v or isinstance(v, Unknown) and ("/" in text_of(v))), rest[0] if rest else "")
            self.send("http", method, to, [v for v in rest if v is not to])
            return Unknown(_src(e), "ANSWER")
        if (got := self._handed_on(name, args, kwargs, e)) is not _NOTHING:
            return got
        if name in _PLAIN:
            sql = text_of(args[0]).strip() if args and name.startswith("execute") else ""
            if sql:
                verb = sql.split(None, 1)[0].upper()
                table = re.match(r"(?is)(?:insert\s+(?:or\s+\w+\s+)?into|replace\s+into|delete\s+from)\s+[\"\[`]?(\w+)", sql)
                rows = [list(self.value(a, e)) if isinstance(a, (list, range)) else a for a in args[1:]]
                if name != "executemany":                            # the values of one row, not a list of rows
                    rows = [tuple(self.items(a, e)[0]) if isinstance(a, (list, tuple)) else a for a in rows]
                self.send("sql", {"INSERT": "INSERT", "REPLACE": "INSERT", "DELETE": "DELETE"}.get(verb, "GET"), table.group(1).lower() if table else "", rows)
                return Unknown(_src(e), "ANSWER")
            self.send("write", "RAW", of if of is not None else path, args)
            return None
        if name in ("communicate", "getoutput"):
            self.send("run", "RAW", of if of is not None else path, [*args, *kwargs.values()])
            return Unknown(_src(e), "ANSWER")
        if isinstance(of, Unknown) and of.kind != "FILE" or _is(name, _SILENT):
            return Unknown(_src(e) if isinstance(of, Unknown) and of.kind == "FILE" else of.why if isinstance(of, Unknown) else _src(e), of.kind if isinstance(of, Unknown) else "FILE")
        # the function of another module may do its work as often as a number given to it says: seed(25)
        times = max((float(v) for v in values if _number(v)), default=1) if of is None and not _is(name, _ASKS) else 1
        self.send("call", "DELETE" if _is(name, _CLEARS) else "GET" if _is(name, _ASKS) else "CALL" if _is(name, _WRITES) else "MAY",
                  of if of is not None else path, [Named(name), *values], max(times, 1), _src(e) if times > 1 else "")
        return Unknown(_src(e))

    def _on_unknown(self, of: Unknown, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        if name in _TEXT_KEPT and (of.parts or of.value is not None or of.least or not args):
            return of
        if name in ("strip", "lstrip", "rstrip", "removeprefix", "removesuffix"):
            return Unknown(of.why, of.kind, 0, of.parts, of.value)
        if name in ("ljust", "rjust", "center", "zfill") and args and _number(args[0]):
            return Unknown(of.why, of.kind, max(of.least, float(args[0])))
        if name in ("write_text", "write_bytes") and args:
            self.files.pop(self._key(of), None)
            self._write(self._key(of), args[0])
            return None
        if name in ("read_text", "read_bytes") and of.kind == "RUNNER":
            held = self.files.get(self._key(of))
            return held[0] if held else Unknown(_src(e))
        if name == "open" and of.kind == "RUNNER":
            return self.x_builtins_open([of, *args], kwargs, e)
        if name == "joinpath" and of.kind == "RUNNER":
            return self.text([of, *(p for a in args for p in ("/", a))], e)
        if of.why.startswith("random.") and name in ("choice", "choices", "sample", "randint", "randrange", "uniform", "randbytes", "shuffle"):
            return self._sample(name, args, kwargs, e)
        if name in ("items", "keys", "values", "copy") and not args and of.value is None:
            return Unknown(of.why, of.kind, of.least)
        if name in ("append", "add", "extend", "update", "insert", "pop", "get", "count", "index", "split", "splitlines", "startswith", "endswith", "replace",
                    "format", "find") and (of.parts or of.least or of.value is not None or of.either or name in ("split", "splitlines", "startswith", "endswith")):
            return Unknown(of.why, of.kind, of.least if name in ("append", "add", "extend", "insert") else 0)
        got = self._give(name, of, args, kwargs, e)
        same = not args and not kwargs or _is(name, _ASKS) and _known(args) and _known(kwargs) and self.weight([args, kwargs]) < 1000
        return self.part(of, ("()", name, repr(args), repr(kwargs)) if same else None, got) if same and isinstance(got, Unknown) else got

    def _method(self, of: Any, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        """A method of a value the file states."""
        if isinstance(of, _Thing):
            return self._on_thing(of, name, args, kwargs, e)
        if isinstance(of, _Opaque) or name not in _METHODS or not isinstance(of, _OWN):
            return Unknown(_src(e), "RUNNER" if isinstance(of, (datetime.date, datetime.timedelta, uuid.UUID)) else "FILE")
        if id(of) in self.changed:
            return Unknown(_src(e))
        if name == "join" and args:
            got, more = self.items(args[0], e)
            parts = [p for x in got for p in (of, x)][1:]
            v = self.text([x for x in parts if not _known(x) or isinstance(x, (str, bytes))], e) if not all(isinstance(x, type(of)) for x in parts) else of.join(got) if (
                self.weight(got) + size_of(of) * len(got) <= _BIG) else Unknown(_src(e), "RUNNER", self.weight(got))
            if more:
                u = args[0] if isinstance(args[0], Unknown) else Unknown(_src(e))
                return Unknown(u.why, u.kind, size_of(v))
            return v
        if name == "format" and isinstance(of, str):
            return self._format(of, args, kwargs, e)
        given = [*args, *kwargs.values()]
        if any(_number(a) and abs(a) > _BIG for a in given) and name in ("ljust", "rjust", "center", "zfill"):
            return Unknown(_src(e), "RUNNER", float(args[0]))
        if name == "replace" and isinstance(of, (str, bytes)) and (len(args) < 2 or (len(of) + 1) * (1 + size_of(args[1])) > 50 * _BIG):
            return Unknown(_src(e))
        if any(isinstance(a, _Func) for a in given):                  # rows.sort(key=...): in an order that is not followed
            if name in _CHANGES:
                self.changed[id(of)] = of
            return Unknown(_src(e), least=size_of(of))
        if name in _CHANGES and (self.maybe or size_of(of) > _BIG):
            self.changed[id(of)] = of
            return Unknown(_src(e))
        if name in ("extend", "update", "writerows", "writelines", "union", "fromkeys") and args and not isinstance(args[0], (dict, _Opaque)):
            got, more = self.items(args[0], e)
            if more:
                self.changed[id(of)] = of
                return Unknown(_src(e))
            args = [got, *args[1:]]
        if name in ("append", "appendleft", "insert", "add", "extend", "update", "setdefault", "get", "pop", "copy", "values", "items", "keys", "clear", "remove", "index",
                    "count", "popleft", "reverse", "fromkeys") or all(_known(a) for a in given):
            try:
                self.step((int(self.weight(of)) + sum(int(self.weight(a)) for a in given)) // 50 if name not in ("append", "add", "get", "write") else 0)
                got = getattr(of, name)(*args, **kwargs)
                if isinstance(got, (type({}.keys()), type({}.values()), type({}.items()), itertools.chain)):
                    return list(got)
                return self.bounded(got, e)
            except _TOO_BIG:
                raise
            except Exception:                               # noqa: BLE001 - whatever it is, the result is not known
                pass
        if name in _CHANGES:
            self.changed[id(of)] = of
        return Unknown(next((a.why for a in given if isinstance(a, Unknown)), _src(e)), _kind([a for a in given if isinstance(a, Unknown)]))

    def _format(self, of: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        parts: list[Any] = []
        try:
            n = itertools.count()
            for text, field, spec, _conv in string.Formatter().parse(of):
                parts.append(text)
                if field is not None:
                    v = args[int(field) if field else next(n)] if not field or field.isdigit() else kwargs[field]
                    parts.append(self._formatted(self.value(v, e), spec if "{" not in (spec or "") else None, e))
        except (ValueError, LookupError):
            return Unknown(_src(e), least=0)
        return self.text(parts, e)

    def _on_thing(self, of: _Thing, name: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        if of.kind == "thread" and name in ("start", "run"):
            self.apply(of.attrs["\0target"], self.items(of.attrs["\0args"], e)[0], dict(of.attrs["\0kwargs"]), e, None)
            return None
        if of.kind == "file" and name in ("write", "writelines"):
            got = self.items(args[0], e)[0] if name == "writelines" and args else args
            for v in got:
                self._write(of.attrs["key"], v)
            return None
        if of.kind == "rows" and name in ("writerow", "writerows", "writeheader"):
            sink, writer = of.attrs["\0sink"], of.attrs["\0writer"]
            before = len(sink.getvalue())
            got, more = self.items(args[0], e) if name == "writerows" and args else (args, False)
            try:
                for row in got:
                    writer.writerow(row)
                if name == "writeheader":
                    writer.writeheader()
            except Exception:                              # noqa: BLE001 - a row with something unknown in it is a row
                sink.write("\0\n" * (len(got) - sink.getvalue()[before:].count("\n")))
            self._write(of.attrs["\0file"].attrs["key"], sink.getvalue()[before:])
            if more:
                self._write(of.attrs["\0file"].attrs["key"], Unknown(_src(e)))
            return None
        if of.kind == "file" and name.startswith("read"):
            held = self.files.get(of.attrs["key"])
            path = of.attrs["of"]
            return held[0] if held and name == "read" else Unknown(_src(e), "FILE" if not isinstance(path, Unknown) or path.parts else path.kind)
        return Unknown(_src(e), "RUNNER")

    def _carried_out(self, path: str, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        """A function of ``_REAL``, on values of a bounded size."""
        name = path.rsplit(".", 1)[-1]
        args = [self.value(a, e) for a in args]
        values = [*args, *kwargs.values()]
        for i, a in enumerate(args):                       # one of a few values: one of a few results
            if isinstance(a, Unknown) and a.either and len(a.either) <= 8 and not any(isinstance(x, _Opaque) for x in a.either):
                got = [self._carried_out(path, [*args[:i], x, *args[i + 1:]], kwargs, e) for x in a.either]
                got = [list(x) if hasattr(x, "__next__") or isinstance(x, range) and len(x) < 1000 else x for x in got] if name in ("range",) else got
                v = self.joined(got, a.why)
                return Unknown(a.why, a.kind, v.least, either=v.either) if isinstance(v, Unknown) else v
        if path in ("csv.writer", "csv.DictWriter") and args and isinstance(args[0], _Thing):
            sink = io.StringIO()
            made = _REAL[path](sink, *args[1:], **kwargs)
            return _Thing("rows", attrs={"\0file": args[0], "\0sink": sink, "\0writer": made})
        first = args[0] if args else None
        if name == "str" and isinstance(first, Unknown):
            return first
        if name == "dumps":
            if args and _known(first) and self.weight(first) <= _BIG:
                try:
                    return json.dumps(first)
                except Exception:                          # noqa: BLE001 - default=str and the like: what it holds is what matters
                    pass
            first = self.settled(first)
            u = first if isinstance(first, Unknown) else None
            return Unknown(u.why if u is not None else _src(e), u.kind if u is not None else "FILE", self._least(first), value=u.value if u is not None and u.value is not None else first)
        if name == "loads" and isinstance(first, Unknown) and first.value is not None:
            return first.value
        unknown = [v for v in values if isinstance(v, Unknown)]
        if unknown:
            u = next((v for v in unknown if v.kind == "FILE"), unknown[0])
            if name in ("list", "tuple", "sorted", "reversed", "iter", "deque", "enumerate") and isinstance(first, Unknown):
                got = first.value if isinstance(first.value, (list, tuple)) else None
                if got is not None and name in ("list", "tuple", "iter", "deque", "sorted"):
                    return Unknown(u.why, u.kind, u.least, value=list(got) if name != "sorted" else None)
                return Unknown(u.why, u.kind, u.least)
            if name == "zip":
                sizes = [self.items(v, e) for v in args]
                known = [n for n, more in sizes if not more]
                return Unknown(u.why, u.kind, min((len(n) for n, _m in sizes), default=0)) if not known or min(map(len, known)) > min(len(n) for n, _m in sizes) else [
                    tuple(r) for r in zip(*(n for n, _m in sizes))]
            if name == "islice" and len(args) == 2 and isinstance(args[1], int) and isinstance(first, Unknown) and first.least >= args[1]:
                return self.items(first, e)[0][:args[1]]
            least = u.least if name in ("len", "int", "float", "Decimal", "Fraction", "ceil", "floor", "trunc", "abs", "round") and u is first and len(args) == 1 else 0
            if name == "range" and len(args) == 1 or name == "repeat" and len(args) == 2:
                least = max(args[-1].least, 0) if isinstance(args[-1], Unknown) else 0
            if name == "max" and len(args) > 1:
                least = max(v.least if isinstance(v, Unknown) else float(v) if _number(v) else 0 for v in args)
            if name == "min" and len(args) > 1:
                least = min(v.least if isinstance(v, Unknown) else float(v) if _number(v) else 0 for v in args)
            return Unknown(u.why, u.kind, least)
        if any(isinstance(v, (_Func, _Partial, _Method, _Ext, _Thing, _Class)) for v in values):
            if isinstance(first, (list, tuple)) and name in ("sorted",):
                return Unknown(_src(e), "FILE", len(first))
            return Unknown(_src(e))
        if name in ("islice", "product", "combinations", "permutations", "bytes", "bytearray", "repeat") and any(
                _number(v) and abs(v) > (1000 if name in ("product", "combinations", "permutations") else _BIG) for v in values):
            return Unknown(_src(e), "RUNNER", float(first) if name.startswith("byte") else 0)
        if path not in _LAZY:
            whole = []
            for a in args:
                if hasattr(a, "__next__"):
                    a, more = self.items(a, e)
                    if more:
                        return Unknown(_src(e), least=len(a) if name in ("list", "tuple", "len") else 0)
                whole.append(a)
            args = whole
            if name in ("list", "tuple", "sorted", "set", "frozenset", "sum") and args and size_of(args[0]) > _BIG or sum(self.weight(a) for a in args) > 5 * _BIG and name not in (
                    "len", "min", "max", "bool"):
                return Unknown(_src(e), "RUNNER", size_of(args[0]))
            if not all(_known(a) for a in args) and name not in ("list", "tuple", "dict", "len", "reversed", "copy", "OrderedDict", "deque", "any", "all"):
                return Unknown(_src(e), _kind([]), min(size_of(args[0]), 1) if name in ("set", "frozenset") else size_of(args[0]) if name == "sorted" else 0)
        try:
            self.step(sum(int(self.weight(a)) for a in args if not hasattr(a, "__next__")) // 50)
            return self.bounded(_REAL[path](*args, **kwargs), e)
        except _TOO_BIG:
            raise
        except Exception:                                  # noqa: BLE001 - whatever it is, the result is not known
            return Unknown(_src(e))

    def _least(self, v: Any, deep: int = 0) -> float:
        if isinstance(v, dict):
            return sum(self._least(x, deep + 1) for x in v.values()) if deep < 10 else 0
        if isinstance(v, (list, tuple)):
            return sum(self._least(x, deep + 1) for x in v) if deep < 10 else 0
        return size_of(v) if isinstance(v, (str, Unknown)) else 0

    def _made(self, c: _Class, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        me = _Thing("object", c)
        init = c.look("__init__")
        if isinstance(init, _Func):
            self.call(_Func(init.node, init.frame, init.defaults, me, init.cls), args, kwargs, e)
        else:                                                # a data class, a named tuple
            names = [s.target.id for k in _line(c) for s in k.node.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
            me.attrs |= dict(zip(names, args)) | kwargs
        return me

    def _yields(self, node: Any) -> bool:
        if node not in self.generators:
            todo, found = list(node.body) if isinstance(node.body, list) else [], False
            while todo and not found:
                x = todo.pop()
                found = isinstance(x, (ast.Yield, ast.YieldFrom))
                if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    todo += ast.iter_child_nodes(x)
            self.generators[node] = found
        return self.generators[node]

    def call(self, f: _Func, args: list[Any], kwargs: dict[str, Any], e: ast.AST) -> Any:
        node = f.node
        same = (id(node), repr(args) if _known(args) else None, repr(kwargs) if _known(kwargs) else None)
        if len(self.stack) >= _FRAMES:
            if None not in same and self.stack.count(same) > 9:           # it calls itself with the same values: the test does not end
                raise _Raise()
            raise TooLong()
        kinds = {_deco(d).rsplit(".", 1)[-1] for d in getattr(node, "decorator_list", ())}
        key = None
        if kinds & {"cache", "lru_cache", "cached_property"}:
            key = (*same, id(f.me))
            if key in self.kept:
                return self.kept[key]
        func = _Func(f.node, f.frame, f.defaults, f.me, f.cls)
        fr = _Frame(f.frame, func)
        a = node.args
        given = [f.me, *args] if f.me is not None else list(args)
        names = [x.arg for x in (*a.posonlyargs, *a.args)]
        fr.vars.update({x.arg: Unknown(x.arg) for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)} | f.defaults | dict(zip(names, given)))
        fr.vars.update({k: v for k, v in kwargs.items() if k in fr.vars})
        if a.vararg is not None:
            fr.vars[a.vararg.arg] = tuple(given[len(names):])
        if a.kwarg is not None:
            fr.vars[a.kwarg.arg] = {k: v for k, v in kwargs.items() if k not in names and k not in [x.arg for x in a.kwonlyargs]}
        generator = self._yields(node)
        value: Any = None
        self.stack.append(same)
        fr.sure = self.maybe
        lazy = generator and not kinds & {"contextmanager", "asynccontextmanager"} and id(e) not in self.whole
        self.lazy += lazy
        try:
            if isinstance(node, ast.Lambda):
                value = self.ev(node.body, fr)
            else:
                self.block(node.body, fr)
        except _Return as r:
            value = r.value
        finally:
            self.stack.pop()
            self.lazy -= lazy
        if generator:
            value = Unknown(getattr(node, "name", ""), least=len(fr.yields), value=fr.yields) if fr.open else fr.yields
            if kinds & {"contextmanager", "asynccontextmanager"}:
                return _Thing("cm", attrs={"value": fr.yields[0] if fr.yields else None})
        elif fr.values:
            value = self.joined([value, *fr.values], _src(e))
        if key is not None:
            self.kept[key] = value
        return value


__all__ = ["Enough", "Follower", "Named", "Sent", "Unknown", "size_of", "text_of"]
