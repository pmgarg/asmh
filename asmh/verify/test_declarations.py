"""Where a C++ test is declared (CR-0080, DEC28-22): read from the code of the files, never from a name that stands somewhere in them.

A declaration is one of the forms below, with its body, outside every comment, literal, macro definition, function, class and conditional region:

* GoogleTest: ``TEST``, ``TEST_F``, ``TEST_P``, ``TYPED_TEST``, ``TYPED_TEST_P (Suite, Name) {``; the report says ``Suite`` and ``Name``;
* Catch2 and doctest: ``TEST_CASE("name"[, "tags"]) {`` and ``TEST_CASE_METHOD(Fixture, "name"[, "tags"]) {``;
* Boost.Test: ``BOOST_AUTO_TEST_CASE(name) {`` and ``BOOST_FIXTURE_TEST_CASE(name, Fixture) {`` inside the named suite the report says.

:func:`declared` answers only what is certain and says why it cannot otherwise: a test that a macro of the project makes, one that two places declare,
one in an ``#if``, one that CTest or a script names. Nobody can allow such a test to be skipped. Which files are read at all is asked of the same
text that is then read (:func:`_plain`, DEC28B-04): a name or a ``#define`` written over several lines is one. What it does not show: that the file is compiled into the suite.
The report of the suite is the candidate's own word, as all of level 1. Standard library only, because a person runs it on their own machine."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Callable, Iterable

from asmh.core.api import ValidationError, bytes_digest

SUITE_AND_NAME = frozenset({"TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P"})
TITLE_AT = {"TEST_CASE": 0, "TEST_CASE_METHOD": 1}                    # which argument is the title; after it at most the tags
NAME_FIRST = {"BOOST_AUTO_TEST_CASE": 1, "BOOST_FIXTURE_TEST_CASE": 2}     # how many arguments; the first is the name
FORMS = SUITE_AND_NAME | set(TITLE_AT) | set(NAME_FIRST)
CODE = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".tpp", ".inc", ".def", ".cu", ".ixx", ".cppm")
PROSE = (".md", ".markdown", ".rst", ".adoc", ".html", ".htm")       # no compiler reads them
BOOST_SUITES = frozenset({"BOOST_AUTO_TEST_SUITE", "BOOST_FIXTURE_TEST_SUITE"})
NOT_A_MACRO = frozenset({"if", "for", "while", "switch", "catch", "noexcept", "requires", "decltype", "alignas", "throw"})
KEYS = ("form", "line", "text", "source_digest", "macros")

_TOKEN = re.compile(r"""(?P<space>[^\S\n]+|//[^\n]*|/\*.*?\*/)|(?P<nl>\n)
    |(?P<lit>(?:u8|[uUL])?R"(?P<d>[^()\\\s"]{0,16})\(.*?\)(?P=d)"|(?:u8|[uUL])?"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])+')
    |(?P<num>\.?\d(?:[eEpP][+-]|[\w.]|'\w)*)|(?P<word>[^\W\d]\w*)|(?P<p><%|%>|%:|.)""", re.S | re.X)
_JOIN = re.compile(r"\\[^\S\n]*\n")                        # a backslash at the end of a line joins the next one to it
_TRIGRAPH = re.compile(r"\?\?[=/'()!<>-]")
_DIGRAPH = {"<%": "{", "%>": "}", "%:": "#"}


@dataclass(frozen=True)
class Call:
    """A ``WORD(arguments) {`` that no type stands before: what a macro that declares something looks like."""
    word: str
    args: tuple[tuple[str, ...], ...]
    line: int
    why: str | None                                       # why it declares nothing certain where it stands
    inside: bool                                          # in a function or a class
    suites: tuple[str, ...]                               # the Boost.Test suites around it
    source: str = ""                                      # from the word to the brace that ends its body


@dataclass
class Read:
    calls: list[Call] = field(default_factory=list)
    macros: set[str] = field(default_factory=set)         # names the file defines or removes
    pasted: set[str] = field(default_factory=set)         # words of its macros that write a known form
    problem: str | None = None


def _split(tokens: list[str]) -> tuple[tuple[str, ...], ...]:
    out, depth = [[]], 0
    for t in tokens:
        depth += (t in "([{") - (t in ")]}") if len(t) == 1 else 0
        if t == "," and not depth:
            out.append([])
        else:
            out[-1].append(t)
    return tuple(tuple(a) for a in out)


def _call(stmt: list[tuple[str, int, int]]) -> tuple[str, tuple[tuple[str, ...], ...], int, int] | None:
    """(word, arguments, line, place) of the ``WORD(...)`` that ends a statement."""
    if len(stmt) < 3 or stmt[-1][0] != ")":
        return None
    depth = 0
    for i in range(len(stmt) - 1, 0, -1):
        depth += (stmt[i][0] == ")") - (stmt[i][0] == "(")
        if not depth:
            word, line, start = stmt[i - 1]
            # before it stands nothing, or another macro call without a semicolon: BOOST_AUTO_TEST_SUITE(gpu)
            if not re.fullmatch(r"[^\W\d]\w*", word) or word in NOT_A_MACRO or i > 1 and stmt[i - 2][0] != ")":
                return None
            return word, _split([t for t, *_at in stmt[i + 1:-1]]), line, start
    return None


def _opens(stmt: list[tuple[str, int, int]]) -> bool:
    """Whether the brace after ``stmt`` opens a namespace or an extern "C" block: a test may stand in it."""
    words = [t for t, *_at in stmt]
    if words[:1] == ["inline"]:
        words = words[1:]
    return words[:1] == ["namespace"] and all(re.fullmatch(r"[^\W\d]\w*|::?", w) for w in words) or words in (["extern", '"C"'], ["extern", '"C++"'])


@lru_cache(maxsize=512)
def _plain(content: bytes) -> tuple[str, tuple[int, ...], str | None]:
    """(the text with its continued lines joined, where they were joined, why compilers may read another text): what every question about a
    file's code is asked of."""
    raw = content.decode("utf-8", "replace").removeprefix("\ufeff").replace("\r\n", "\n")
    odd = ("it holds a NUL character" if "\0" in raw else "it holds a carriage return that ends no line" if "\r" in raw else
           "it holds a trigraph" if _TRIGRAPH.search(raw) else None)
    parts, cuts, at, size = [], [], 0, 0
    for m in _JOIN.finditer(raw := raw.replace("\r", "\n").replace("??/", "\\") if odd else raw):
        parts.append(raw[at:m.start()])
        size, at = size + m.start() - at, m.end()
        cuts.append(size)
    return "".join([*parts, raw[at:]]), tuple(cuts), odd


@lru_cache(maxsize=512)
def read(content: bytes) -> Read:
    text, cuts, odd = _plain(content)
    out = Read(problem=odd)
    if odd:
        return out
    lines, stmt, open_, groups = 1, [], [], []            # open_: (whether a test may stand in it, its call) of each brace around; groups: braces at every #if
    suites: list[str] = []
    paren, fresh, at, cut = 0, True, 0, 0

    def fail(why: str) -> Read:
        out.problem = why
        return out
    while at < len(text):
        m = _TOKEN.match(text, at)
        assert m is not None                              # the last form takes any character
        while cut < len(cuts) and cuts[cut] <= at:
            lines, cut = lines + 1, cut + 1
        start, at, kind, t = at, m.end(), m.lastgroup if m.lastgroup != "d" else "lit", m.group()
        here, lines = lines, lines + t.count("\n")
        if kind == "nl":
            fresh = True
            continue
        if kind == "space":
            continue
        t = _DIGRAPH.get(t, t)
        if kind == "lit" and re.match(r"(?:u8|[uUL])?R", t) and any(start < c < at for c in cuts):
            return fail(f"line {here}: a raw text is continued over a line end, which is a part of it")
        if fresh and t == "#":                            # a directive: to the end of its line, a comment in it may hold more lines
            words = []
            while at < len(text) and (m := _TOKEN.match(text, at)) and m.lastgroup != "nl":
                lines, at = lines + m.group().count("\n"), m.end()
                if m.lastgroup != "space":
                    words.append(m.group())
            what, rest = (words[0], words[1:]) if words else ("", [])
            if what in ("define", "undef") and rest:
                out.macros.add(rest[0])
                out.pasted |= set(rest[1:]) if FORMS & set(rest[1:]) else set()
            elif what in ("if", "ifdef", "ifndef"):
                groups.append(len(open_))
            elif what in ("elif", "else", "elifdef", "elifndef", "endif"):
                if not groups or groups[-1] != len(open_):
                    return fail(f"line {here}: the braces differ between the parts of an #if")
                if what == "endif":
                    groups.pop()
            continue
        fresh = False
        if kind == "p" and (t in ('"', "'") or t == "/" and text[at:at + 1] == "*"):
            return fail(f"line {here}: a text or a comment has no end")
        if t == "{":
            call = None if paren else _call(stmt)
            if call:
                inside = not all(ok for ok, _c in open_)
                out.calls.append(Call(*call[:3], "stands inside a function or a class" if inside else "stands in an #if" if groups else None, inside, tuple(suites)))
            open_.append((not paren and _opens(stmt), (len(out.calls) - 1, call[3]) if call else None))
            stmt = [] if not paren else stmt
        elif t == "}":
            if not open_:
                return fail(f"line {here}: a brace closes that was not opened")
            _ok, ends = open_.pop()
            if ends:
                out.calls[ends[0]] = replace(out.calls[ends[0]], source=text[ends[1]:at])
            stmt = [] if not paren else stmt
        elif t == ";" and not paren:
            stmt = []
        else:
            paren = max(0, paren + (t == "(") - (t == ")"))
            stmt.append((t, here, start))
            if t == ")" and not paren and (call := _call(stmt)) and (call[0] in BOOST_SUITES or call[0] == "BOOST_AUTO_TEST_SUITE_END"):
                if groups or not suites and call[0] not in BOOST_SUITES:
                    return fail(f"line {here}: {call[0]} stands in an #if or ends no suite")
                suites = suites[:-1] if call[0] not in BOOST_SUITES else [*suites, "".join(call[1][0])]
    return out if not open_ and not groups else fail("a brace or an #if has no end")


def _parts(name: str) -> list[str]:
    return [p for p in re.split(r"::|\.|/", name) if p.strip() and not p.strip().isdigit()]


def _literal(arg: tuple[str, ...]) -> str | None:
    """The text of one plain string literal; None for anything a reader would have to work out."""
    return arg[0][1:-1] if len(arg) == 1 and arg[0][:1] == '"' and "\\" not in arg[0] else None


def _declares(c: Call, name: str) -> bool:
    """Whether the call declares the test ``name`` (the full name without its parameters) in one of the known forms."""
    said = _parts(name)
    if c.word in SUITE_AND_NAME:
        return len(c.args) == 2 and all(len(a) == 1 for a in c.args) and said[-2:] == [c.args[0][0], c.args[1][0]]
    if c.word in TITLE_AT:
        at = TITLE_AT[c.word]
        title = _literal(c.args[at]) if at < len(c.args) <= at + 2 else None
        if not title or not name.endswith("::" + title):
            return False
        return not at or _parts(name[:-len("::" + title)])[-1:] == ["".join(c.args[0])]        # Catch2 reports the fixture as the class
    return len(c.args) == NAME_FIRST.get(c.word, 0) and bool(c.suites) and said[-1 - len(c.suites):] == [*c.suites, "".join(c.args[0])]


def _may(c: Call, own: str) -> bool:
    """Whether a call that is no known declaration of the test could be one: it takes the test's own name as an argument."""
    return any(own in ((_literal(a),) if _literal(a) is not None else a) for a in c.args)


def _defines(path: str, content: bytes, names: set[str]) -> bool:
    """Whether a file defines or removes a macro of one of the names, or may do so: one that cannot be read to its end, and a build file that hands a
    definition to the compiler (``-DNAME=..``, ``target_compile_definitions``), count too."""
    text = _plain(content)[0]
    if not any(n in text for n in names):
        return False
    one = f"(?:{'|'.join(map(re.escape, sorted(names)))})"
    if not path.lower().endswith(CODE) and re.search(
            rf"[-/][DU]\s*[\"']?{one}\b|\b{one}(?:\([^()\n]*\))?=|(?i:defin|macro)\w*[^)\]}}]*?\b{one}\b", text):
        return True
    if not re.search(r"define|undef", text):
        return False
    got = read(content)
    return bool(names & got.macros or got.problem or re.search(
        rf"(?:#|%:)(?:\s|/\*.*?\*/)*(?:define|undef)(?:[^\S\n]|/\*.*?\*/)+{one}\b", text, re.S))


def declared(name: str, own: str, files: Iterable[str], content: Callable[[str], bytes | None]) -> dict:
    """{file, *KEYS} of the one declaration of the test ``name`` (without its parameters; ``own``: the case's own name) among the
    regular ``files`` of a version. ``macros``: {file: digest} of the files that define or remove a macro of a name the declaration is written with, for
    such a macro can make another test of it. Raises ValidationError with the reason where there is not exactly one, or it is not certain."""
    paths = [p for p in sorted(set(files)) if not p.lower().endswith(PROSE)]
    found, others, unread = [], [], []
    for p in paths:
        data = content(p)
        if data is None or own not in _plain(data)[0]:
            continue
        got = read(data)
        mine = [c for c in got.calls if _declares(c, name)]
        found += [(p, c) for c in mine]
        others += [f"{p}:{c.line} {c.word}" for c in got.calls if c not in mine and not c.inside and c.word not in FORMS and _may(c, own)]
        others += [f"{p}: a macro that writes {own}"] if own in got.pasted or f'"{own}"' in got.pasted else []
        unread += [f"{p}: {got.problem}"] if got.problem and any(f in _plain(data)[0] for f in FORMS) else []
    where = [f"{p}:{c.line}" for p, c in found]
    others += [u for u in unread if len(found) == 1 and not u.startswith(f"{found[0][0]}: ")]
    if not found:
        raise ValidationError(f"no file declares the test {name!r} in a form that is known ({', '.join(sorted(FORMS))})"
                              + (f"; not certain: {(others + unread)[:3]}" if others or unread else ""))
    if len(found) > 1 or others:
        raise ValidationError(f"more than one place may declare the test {name!r}: {(where + others)[:5]}")
    (p, c), = found
    if why := next((u for u in unread if u.startswith(f"{p}: ")), None) or (f"{where[0]} {c.why}" if c.why else None):
        raise ValidationError(f"the declaration of the test {name!r} is not certain: {why}")
    names = {c.word, *(w for a in c.args for w in a if re.fullmatch(r"[^\W\d]\w*", w))}
    macros = {q: bytes_digest(data) for q in paths if (data := content(q)) is not None and _defines(q, data, names)}
    if p in macros:
        raise ValidationError(f"{p} itself defines a macro of a name in {c.word}: what the declaration makes is not certain")
    return {"file": p, "line": c.line, "form": c.word, "text": f"{c.word}({', '.join(''.join(a) for a in c.args)})",
            "source_digest": bytes_digest(c.source.encode()), "macros": macros}


__all__ = ["FORMS", "KEYS", "declared", "read"]
