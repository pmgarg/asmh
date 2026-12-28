"""Which HTTP status numbers (200, 404, 422 ...) a protected test holds as a status and nothing else (V-SDD-04, V-UC-07, V-ZC-02, V-WAA-04; FR-VR-15).

Nearly every web test holds them, so a person who writes "answers 404" tells nothing of a test. But `total == 500` is a value like any other.
A number of the HTTP standard is common only when EVERY place that holds it is compared with a status, handed over as one or bound to one: to
a name that is itself used for nothing but a comparison with a status counts too. A Python test is read
as Python and the compared elements are paired; anything else (JavaScript, shell, a fragment) goes by patterns that take only what stands
directly against a status. What is not recognised is no status, so the words are withheld: the safe side, and the person can say it otherwise.

The text is read, never run. Whoever writes the test decides what it says; only the test's author reads more into it than is there."""
from __future__ import annotations

import ast
import re
import warnings
from http import HTTPStatus
from typing import Iterator

COMMON = frozenset(str(int(s)) for s in HTTPStatus)
_NAMED = re.compile(r"(?:(?:expected|want|wanted|got|actual|http|response|resp|res)_?)*status(?:_?code)?|(?:http|response|resp|res)_?code|get_?status(?:_?code)?", re.I)
# whose `.code` is an HTTP status: an answer, or an error that was caught
_ANSWERS = frozenset("r rec rr resp res response answer reply w e ex exc err error value exception".split())
_METHODS = frozenset("get post put patch delete head options request open urlopen fetch".split())
_TAKES_ONE = re.compile(r"\w*status(?:_?codes?)?|abort|HTTP\w*", re.I)
_SAME = frozenset("equal_to is_ equals equal eq eql toBe toEqual toStrictEqual".split())
# whose request answers with (status, body): a test's own helper or a client, not any object with a method of that name
_CLIENTS = re.compile(r"self|cls|c|\w*client|api|http|app|server|session|agent|web|browser|urllib3?|requests|httpx", re.I)
_ADDRESS = re.compile(r"/|https?://")
_GO_SAME = frozenset("Equal NotEqual EqualValues".split())
_LINE = re.compile(r"HTTP/\d(?:\.\d)?\s+\d{3}(?!\w)")


# ------------------------------------------------------------------ Python, by its syntax tree
def _last_name(f: ast.expr) -> str:
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _is_request(e: ast.AST) -> bool:
    """A call that sends a request: a method of that name, or any function, given an address."""
    return isinstance(e, ast.Call) and any(
        isinstance(a, ast.Constant) and isinstance(a.value, str) and _ADDRESS.match(a.value) for a in e.args)


def _answers_with_status(e: ast.AST) -> bool:
    if isinstance(e, ast.Await):
        e = e.value
    return _is_request(e) and (not isinstance(e.func, ast.Attribute) or bool(_CLIENTS.fullmatch(_last_name(e.func.value))))


def _in_chain(e: ast.AST) -> Iterator[ast.AST]:
    """`request(app).get("/x").send(b)`: each call of the chain."""
    while isinstance(e, (ast.Call, ast.Attribute, ast.Await)):
        yield e
        e = e.func if isinstance(e, ast.Call) else e.value


class _Reader(ast.NodeVisitor):
    def __init__(self, tree: ast.AST):
        self.found: list[ast.Constant] = []
        self.meant: set[str] = set()              # names that hold a status and nothing else, in the scope that is read
        self.tables: dict[str, ast.AST] = {}      # a list of cases with a name of its own, used once
        # `code, body = get("/x")`: a plain name that an answer was taken apart into
        self.codes = {t.elts[0].id for n in ast.walk(tree) if isinstance(n, ast.Assign) and _is_request(n.value) for t in n.targets
                      if isinstance(t, (ast.Tuple, ast.List)) and t.elts and isinstance(t.elts[0], ast.Name)}
        self.tree = tree
        self._scope(tree)
        self.visit(tree)

    def _scope(self, scope: ast.AST) -> tuple[set[str], dict[str, ast.AST]]:
        """What the names of ``scope`` mean, by every place that uses them there."""
        before, self.meant, used, status, bound, given = (self.meant, self.tables), set(self.meant), {}, {}, {}, {}
        for n in ast.walk(scope):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                used[n.id] = used.get(n.id, 0) + 1
            elif isinstance(n, (ast.Name, ast.arg)):
                name = n.id if isinstance(n, ast.Name) else n.arg
                given[name] = given.get(name, 0) + 1
            elif isinstance(n, ast.Compare) and len(n.comparators) == 1:
                for a, b in ((n.left, n.comparators[0]), (n.comparators[0], n.left)):
                    if isinstance(b, ast.Name) and self._status(a):
                        status[b.id] = status.get(b.id, 0) + 1
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                bound.setdefault(n.targets[0].id, []).append(n.value)
        self.meant |= {x for x, k in status.items() if k == used[x]}
        bound = {x: vs for x, vs in bound.items() if len(vs) == given[x]}               # no parameter and no loop gives it another value
        self.meant |= {x for x, vs in bound.items() if all(self._status(v) for v in vs)}
        self.tables = {**self.tables, **{x: vs[0] for x, vs in bound.items() if len(vs) == 1 and used.get(x) == 1}}
        return before

    def visit_FunctionDef(self, n: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        before = self._scope(n)
        self.generic_visit(n)
        self.meant, self.tables = before

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_For(self, n: ast.For) -> None:
        self._rows(n.target, n.iter)
        self.generic_visit(n)

    def _status(self, e: ast.AST) -> bool:
        if isinstance(e, ast.Await):
            return self._status(e.value)
        if isinstance(e, ast.Name):
            return bool(_NAMED.fullmatch(e.id)) or e.id == "code" and e.id in self.codes or e.id in self.meant
        if isinstance(e, ast.Attribute):
            return bool(_NAMED.fullmatch(e.attr)) or e.attr in ("code", "Code") and _last_name(e.value) in _ANSWERS
        if isinstance(e, ast.Subscript):
            return isinstance(e.slice, ast.Constant) and self._named(e.slice.value)
        if isinstance(e, ast.Call):
            name = _last_name(e.func)
            return name == "getcode" or name in ("int", "str") and len(e.args) == 1 and self._status(e.args[0]) \
                or name == "get" and bool(e.args) and isinstance(e.args[0], ast.Constant) and self._named(e.args[0].value) \
                or not e.args and isinstance(e.func, ast.Attribute) and self._status(e.func)
        return False

    @staticmethod
    def _named(x: object) -> bool:
        return isinstance(x, str) and bool(_NAMED.fullmatch(x))

    @staticmethod
    def _numbers(e: ast.AST) -> list[ast.Constant] | None:
        """The number(s) that `e` is: one, or a list of nothing else."""
        if isinstance(e, ast.Call) and _last_name(e.func) in _SAME and len(e.args) == 1:
            e = e.args[0]
        es = e.elts if isinstance(e, (ast.Tuple, ast.List, ast.Set)) else [e]
        ok = es and all(isinstance(x, ast.Constant) and not isinstance(x.value, bool) and isinstance(x.value, (int, str)) and
                        str(x.value).isdigit() for x in es)
        return list(es) if ok else None

    def _pair(self, a: ast.AST, b: ast.AST) -> None:
        for x, y in ((a, b), (b, a)):
            if self._status(x) and (ns := self._numbers(y)):
                self.found += ns
            if isinstance(x, (ast.Tuple, ast.List)) and x.elts and _answers_with_status(y):
                self.found += self._numbers(x.elts[0]) or []                        # get("/x") == (404, "no")
        if isinstance(a, (ast.Tuple, ast.List)) and isinstance(b, (ast.Tuple, ast.List)) and len(a.elts) == len(b.elts) \
                and not any(isinstance(x, ast.Starred) for x in (*a.elts, *b.elts)):
            for x, y in zip(a.elts, b.elts):
                self._pair(x, y)

    def visit_Compare(self, n: ast.Compare) -> None:
        sides = [n.left, *n.comparators]
        for a, op, b in zip(sides, n.ops, sides[1:]):
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(a, ast.Tuple) and isinstance(b, (ast.Tuple, ast.List, ast.Set)):
                for row in b.elts:
                    self._pair(a, row)
            else:
                self._pair(a, b)
        self.generic_visit(n)

    def visit_Dict(self, n: ast.Dict) -> None:
        for k, v in zip(n.keys, n.values):
            if self._named(k.value if isinstance(k, ast.Constant) else k.id if isinstance(k, ast.Name) else None):       # {status: 404} in JavaScript
                self.found += self._numbers(v) or []
        self.generic_visit(n)

    def visit_Assign(self, n: ast.Assign) -> None:                               # NOT_FOUND = 404, compared with a status only
        for t in n.targets:
            self._pair(t, n.value)
        self.generic_visit(n)

    def visit_Call(self, n: ast.Call) -> None:
        name, args = _last_name(n.func), n.args
        for k in n.keywords:
            if self._named(k.arg):
                self.found += self._numbers(k.value) or []
            if k.arg == "match" and name == "raises" and args and _last_name(args[0]).startswith("HTTP"):
                self.found += self._numbers(k.value) or []
        if name == "parametrize" and len(args) > 1:
            self._rows(args[0], args[1])
        elif name in _GO_SAME and len(args) >= 2:                                       # require.Equal(t, 404, w.Code)
            first = 1 if isinstance(args[0], ast.Name) and args[0].id == "t" and len(args) > 2 else 0
            self._pair(args[first], args[first + 1])
        elif name == "toHaveProperty" and len(args) == 2 and isinstance(args[0], ast.Constant) and self._named(args[0].value):
            self.found += self._numbers(args[1]) or []
        elif name.lower().startswith("assert") and len(args) >= 2 and not _TAKES_ONE.fullmatch(name):
            self._pair(args[0], args[1])
        elif _TAKES_ONE.fullmatch(name):
            given = [ns for a in args if (ns := self._numbers(a))]
            if len(given) == 1:
                self.found += given[0]
        elif isinstance(n.func, ast.Attribute) and (len(args) == 1 or name == "expect" and args) and (ns := self._numbers(args[0])):
            on = n.func.value
            while isinstance(on, ast.Attribute) and on.attr in ("to", "be"):              # expect(res.status).to.be.equal(404)
                on = on.value
            said = isinstance(on, ast.Call) and _last_name(on.func) == "expect" and len(on.args) == 1 and self._status(on.args[0])
            sent = name == "expect" and any(_is_request(c) and _last_name(c.func) in _METHODS for c in _in_chain(on))      # supertest
            if name in _SAME and said or sent:
                self.found += ns
        self.generic_visit(n)

    def _rows(self, names: ast.AST, rows: ast.AST) -> None:
        if isinstance(names, ast.Constant) and isinstance(names.value, str):
            of = [x.strip() for x in names.value.split(",")]
        elif isinstance(names, (ast.Tuple, ast.List)):
            of = [x.value if isinstance(x, ast.Constant) else x.id if isinstance(x, ast.Name) else "" for x in names.elts]
        else:
            return
        if isinstance(names, ast.Name):
            return
        rows = self.tables.get(rows.id, rows) if isinstance(rows, ast.Name) else rows
        for row in rows.elts if isinstance(rows, (ast.Tuple, ast.List)) else ():
            if isinstance(row, ast.Call) and _last_name(row.func) == "param":
                cells = row.args
            else:
                cells = row.elts if len(of) > 1 and isinstance(row, (ast.Tuple, ast.List)) else [row]
            if len(cells) == len(of):
                for x, cell in zip(of, cells):
                    if self._named(x) or x in self.meant:
                        self.found += self._numbers(cell) or []


def _without_python(text: str) -> str | None:
    """``text`` without its status numbers, None when it is no Python."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            found = _Reader(ast.parse(text)).found
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    lines = [x.encode() for x in re.split(r"(?<=\n)", text)]                        # the tree counts bytes, and only "\n" ends its lines here
    for c in {(c.lineno, c.col_offset, c.end_col_offset) for c in found if c.lineno == c.end_lineno}:
        n, a, b = c
        lines[n - 1] = lines[n - 1][:a] + b" " * (b - a) + lines[n - 1][b:]
    return b"".join(lines).decode()


# ------------------------------------------------------------------ everything else, by patterns
_STATUS = (r"(?:(?<![A-Za-z0-9_])(?:(?:http|response|resp|res|expected|want|wanted|got|exp)_?)?"
           r"(?:status(?:_?code)?|(?:http|response)_?code)(?![A-Za-z0-9_])"
           r"|\b(?:r|rec|rr|resp|res|response|w|e|ex|exc|err|error)\.code\b|\$\{?code\b|\bgetStatus(?:Code)?\b)")
_NUMBER = r"""['"]?(?<![\w.])\d{3}(?![\w.])['"]?"""
_LIST = rf"""(?:[(\[{{]\s*{_NUMBER}(?:\s*,\s*{_NUMBER})*(?:\s*,)?\s*[)\]}}]|{_NUMBER})"""
_OPERATOR = r"(?:[=!<>]=?=?|:|-eq|-ne|(?:not\s+)?in\b|is\b(?:\s+not\b)?)"
_ASSERT = r"(?:\b(?:assert|require)\w*(?:\.\w+)?|\bt\.(?:is|not|equal|deepEqual)|\bis\.Equal)\(\s*(?:t\s*,\s*)?"
_PATTERNS = [re.compile(p, re.I) for p in (
    rf"""{_STATUS}(?:['"}}]*\]?|\(\))\s*{_OPERATOR}\s*(?P<n>{_LIST})(?!\s*,\s*[^\s,;:(){{}}\[\]]*{_STATUS})""",      # status === 200, "status": 404
    rf"""\bexpect\(\s*[\w.$]*{_STATUS}(?:\(\))?\s*\)(?:\s*\.(?:not|to|be))*\s*\.(?:to[A-Z]\w*|equals?|eq|eql)\(\s*(?P<n>{_LIST})\s*\)""",
    rf"""(?P<n>{_NUMBER})\s*[=!]==?\s*[\w.$]*{_STATUS}(?:\(\))?""",                                 # 200 === r.status
    rf"""\.toHaveProperty\(\s*['"]{_STATUS}['"]\s*,\s*(?P<n>{_NUMBER})\s*\)""",
    rf"""\bwant\w*\s*:=\s*[\w.]*{_STATUS}(?:\(\))?\s*,\s*(?P<n>{_NUMBER})\s*;""",                                       # got, want := rec.Code, 404;
    rf"""%\{{http_code\}}[^\n;|)]{{0,300}}\)["']?\s*(?:==?|!=|-eq|-ne)\s*(?P<n>{_NUMBER})""",          # curl -w '%{{http_code}}'
    rf"""{_ASSERT}[\w.$]*{_STATUS}(?:\(\))?\s*,\s*(?P<n>{_LIST})\s*[,)]""",                                   # assertEquals(r.status, 404
    rf"""{_ASSERT}(?P<n>{_LIST})\s*,\s*[\w.$]*{_STATUS}(?:\(\))?\s*[,)]""",
    rf"""(?:(?<!\w)\w*status(?:_?codes?)?|(?<![A-Za-z0-9])(?:abort|HTTP(?:(?!_HTTP)\w)*))\(\s*(?:[\w.]+\s*,\s*)?(?P<n>{_LIST})\s*[,)]""",    # assertStatus(r, 404)
    r"""\.(?:get|post|put|patch|delete|head|options)\(\s*['"`][^;]{0,400}?\)\s*\.expect\(\s*(?P<n>\d{3})\s*[,)]""")]    # supertest


def _without_patterns(text: str) -> str:
    out = list(text)                                              # in place: a copy for each number is quadratic (FR-13-7)
    for p in _PATTERNS:
        for m in p.finditer(text):
            a, b = m.span("n")
            out[a:b] = " " * (b - a)
    return "".join(out)


def common_numbers(text: str) -> frozenset[str]:
    """The numbers of COMMON that say nothing of the test ``text``: it holds each of them, if at all, only as a status."""
    if not any(n in text for n in COMMON):
        return COMMON
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\f", " ")
    rest = _without_python(text)
    rest = _LINE.sub(" ", _without_patterns(text) if rest is None else rest)
    return COMMON - set(re.findall(r"\d+(?:\.\d+)+|\w+", rest))


__all__ = ["COMMON", "common_numbers"]
