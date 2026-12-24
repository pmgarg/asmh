"""C08.1 for C and C++: the parts of a file the grammar cannot read because they are preprocessor text, not the language.

The grammar sees a file before its macros are expanded. An unexpanded attribute macro in front of a declaration, a statement macro
without a semicolon or a conditional inside an expression is then a syntax error, and most headers of a macro-heavy library (238 of
449 files of simdjson v3.9.4) counted as unparsed. `views` gives the same text, byte for byte in place, with such text set aside:

* macros the repository itself defines as nothing but attributes and specifiers (`#define X __attribute__((..))`), and string
  macros beside a string literal, are blanked; a macro for `if constexpr` reads as `if`; a macro call that stands as a statement of
  its own keeps its arguments;
* one view per branch of the conditionals (`#if A / #elif B / #else`: view k keeps branch k, or the last one there is), so every
  line of code is in at least one view and no view holds two branches of one conditional.

The caller accepts the views only when EVERY one parses without an error; else the file stays unparsed, with the lines. What was set
aside is returned by name and line, so the index keeps the reference to the macro."""
from __future__ import annotations

import re
from typing import Iterable, Mapping

_DEFINE = re.compile(rb"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([^)\n]*\))?((?:[^\n\\]|\\\r?\n|\\.)*)", re.M)
_COMMENT = re.compile(rb"/\*.*?\*/|//[^\n]*", re.S)
_PARENS = rb"\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\)"
_ATTRIBUTES = re.compile(rb"(?:\s|(?:inline|static|constexpr|consteval|noexcept|explicit|const|volatile|virtual|friend|extern|"
                         rb"__inline(?:__)?|__forceinline|__restrict\w*|__extension__|__cdecl|__stdcall)\b|"
                         rb"(?:__declspec|__pragma|_Pragma|__attribute__|alignas|noexcept)\s*" + _PARENS + rb"|\[\[[^\]]*\]\])*")
_TOKEN = re.compile(rb'//[^\n]*|/\*.*?\*/|R"([^()\s\\]{0,16})\(.*?\)\1"|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|'
                    rb'^[ \t]*#(?:[^\n\\]|\\\r?\n|\\.)*|[A-Za-z_]\w*', re.M | re.S)
_DIRECTIVE = re.compile(rb"[ \t]*#[ \t]*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b")
_FORMAT = re.compile(rb"PRI[diouxX]\w{1,8}")
_STRINGS = re.compile(rb'(?:\s|"(?:[^"\\\n]|\\.)*")+')
_NAMES = re.compile(rb"([A-Za-z_]\w*)\s*(?:" + _PARENS + rb")?\s*")
MAX_VIEWS = 24


def macros(sources: Iterable[bytes]) -> dict[bytes, set[str]]:
    """{macro name: kinds} over the repository's own #define lines: CALL (it takes arguments), ATTRIBUTE (nothing but attributes and
    specifiers, or other such macros), IF (`if constexpr` where the compiler has it), STRING (string literals). A name with an
    attribute-only definition in one configuration counts as one: its other definitions are the same thing for another compiler."""
    out: dict[bytes, set[str]] = {}
    bodies: list[tuple[bytes, bytes]] = []
    for src in sources:
        for m in _DEFINE.finditer(src) if b"define" in src else ():
            body = _COMMENT.sub(b"", re.sub(rb"\\\r?\n", b" ", m[3])).strip()
            kinds = out.setdefault(m[1], set())
            if m[2]:
                kinds.add("CALL")
            if _ATTRIBUTES.fullmatch(body):
                kinds.add("ATTRIBUTE")
            elif re.fullmatch(rb"if(\s+constexpr)?", body):
                kinds.add("IF")
            elif _STRINGS.fullmatch(body):
                kinds.add("STRING")
            else:
                bodies.append((m[1], body))
    grown = True
    while grown:                                  # a macro of attribute macros
        grown = False
        for name, body in bodies:
            words = [w[1] for w in _NAMES.finditer(body)]
            if "ATTRIBUTE" not in out[name] and words and not _NAMES.sub(b"", body) \
                    and all("ATTRIBUTE" in out.get(w, ()) for w in words):
                out[name].add("ATTRIBUTE")
                grown = True
    return out


def _blank(buf: bytearray, a: int, b: int) -> None:
    for j in range(a, b):
        if buf[j] not in b"\r\n":
            buf[j] = 32


def _close(src: bytes, i: int) -> int:
    """The end of the parenthesis that opens at or after ``i`` (strings and comments skipped); ``i`` when none opens there."""
    k = i
    while src[k:k + 1] in (b" ", b"\t"):
        k += 1
    if src[k:k + 1] != b"(":
        return i
    n = 0
    for m in re.compile(_TOKEN.pattern + rb"|[()]", re.M | re.S).finditer(src, k):
        n += (m[0] == b"(") - (m[0] == b")")
        if n == 0:
            return m.end()
    return i


def _views(src: bytes) -> list[bytearray]:
    """One copy per branch number, directives of conditionals blanked, the other branches blanked."""
    lines, pos = [], 0
    for m in _TOKEN.finditer(src):
        if (d := _DIRECTIVE.match(m[0])) and m[0].lstrip()[:1] == b"#":
            lines.append((m.start(), m.end(), d[1].decode()))
    stack: list[list[tuple[int, int]]] = []
    blocks: list[list[tuple[int, int]]] = []
    for a, b, word in lines:
        if word.startswith("if"):
            stack.append([(b, b)])
        elif stack:
            stack[-1][-1] = (stack[-1][-1][0], a)
            if word == "endif":
                blocks.append(stack.pop())
            else:
                stack[-1].append((b, b))
    if stack:                                     # a conditional that is not closed: nothing is known about its branches
        return []
    n = max((len(x) for x in blocks), default=1)
    if n > MAX_VIEWS:
        return []
    out = []
    for k in range(n):
        v = bytearray(src)
        for a, b, _w in lines:
            _blank(v, a, b)
        for branches in blocks:
            for j, (a, b) in enumerate(branches):
                if j != min(k, len(branches) - 1):
                    _blank(v, a, b)
        out.append(v)
    return out


def views(src: bytes, known: Mapping[bytes, set[str]]) -> tuple[list[bytes], list[tuple[str, int]]]:
    """(the views, [(macro set aside, line)]); no views when the conditionals cannot be told apart."""
    out, aside = _views(src), []
    ends_statement = re.compile(rb"[ \t]*(?://[^\n]*)?\r?\n")
    for m in _TOKEN.finditer(src):
        name = m[0]
        kinds = known.get(name) or ()
        fmt = _FORMAT.fullmatch(name) is not None
        if not kinds and not fmt:
            continue
        end = m.end()
        beside = src[:m.start()].rstrip()[-1:] == b'"' or src[end:end + 200].lstrip()[:1] == b'"'
        if "IF" in kinds and "ATTRIBUTE" not in kinds:
            for v in out:
                if v[m.start():end].strip():      # not in a branch this view leaves out
                    v[m.start():end] = b"if".ljust(end - m.start())
        elif "ATTRIBUTE" in kinds or (fmt or "STRING" in kinds) and beside:
            if "CALL" in kinds:
                end = _close(src, end)
            for v in out:
                _blank(v, m.start(), end)
        elif "CALL" in kinds and not src[src.rfind(b"\n", 0, m.start()) + 1:m.start()].strip() \
                and (end := _close(src, end)) > m.end() and ends_statement.match(src, end):
            open_ = src.index(b"(", m.end())
            for v in out:                         # `CHECK( a, b )` alone on its line -> `       a, b ;`
                if v[end - 1:end] == b")":
                    _blank(v, m.start(), open_ + 1)
                    v[end - 1:end] = b";"
        else:
            continue
        aside.append((name.decode(), src.count(b"\n", 0, m.start()) + 1))
    return [bytes(v) for v in out], aside
