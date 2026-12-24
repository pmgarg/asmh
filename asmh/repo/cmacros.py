"""C08.1 for C and C++: the parts of a file the grammar cannot read because they are preprocessor text, not the language.

The grammar sees a file before its macros are expanded. An unexpanded attribute macro in front of a declaration, a statement macro
without a semicolon or a conditional inside an expression is then a syntax error, and most headers of a macro-heavy library (238 of
449 files of simdjson v3.9.4) counted as unparsed. `views` gives the same text, byte for byte in place, with such text set aside:

* macros the repository itself defines as nothing but attributes and specifiers (`#define X __attribute__((..))`), and string
  macros beside a string literal, are blanked; a macro for `if constexpr` reads as `if`; a macro call that stands as a statement of
  its own keeps its arguments;
* one view per branch of the conditionals (`#if A / #elif B / #else`: view k keeps branch k, or the last one there is), so every
  line of code is in at least one view and no view holds two branches of one conditional;
* valid text the Tree-sitter C++ grammar has no rule for is replaced, in its own bytes, by an equivalent it has one for (the rules
  below): the vector keyword of GCC and Clang, `= delete` and `= default` outside the class (an empty body), the base of an unnamed
  enumeration, a braced default argument, a macro that stands for a type, and macro arguments that are no expression;
* `name(..) {` inside a function body: no call is followed by a block, so `name` is a macro of a header outside the repository
  (`yyjson_arr_foreach`) and the block its body. `not_outside` says for which names that is not so: a function of the repository, or
  a name without the prefix of a library whose header some file includes (a misspelt keyword). The caller refuses those files.

Nothing here repairs an error: a missing parenthesis, a stray word or an unclosed brace stays one in every view.

The caller accepts the views only when EVERY one parses without an error; else the file stays unparsed, with the lines. What was set
aside is returned by name and line, so the index keeps the reference to the macro."""
from __future__ import annotations

import posixpath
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
_INCLUDE = re.compile(rb'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)
_NAMES = re.compile(rb"([A-Za-z_]\w*)\s*(?:" + _PARENS + rb")?\s*")
_BUILTIN = rb"(?:unsigned|signed|char|short|int|long|float|double|bool|void|wchar_t|char8_t|char16_t|char32_t)"
_VECTOR = re.compile(rb"\b__vector\b(?:\s+__bool\b)?(?=\s+" + _BUILTIN + rb"\b)")
_NO_BODY = re.compile(rb"\)\s*(?:(?:const|volatile)\b\s*)*&{0,2}\s*(?:noexcept\b\s*(?:" + _PARENS + rb")?\s*)?(=\s*(?:delete|default)\s*;)")
_ENUM_BASE = re.compile(rb"\benum\s*(:\s*(\w[\w:]*(?:\s+\w+)*)\s*)(?=\{)")
_BRACED_DEFAULT = re.compile(rb"=\s*(\{([^{};]*)\})(?=\s*[,)])")
_TYPE_BODY = re.compile(rb"typename\s[^(){};]+")
_TYPE_ARGUMENT = re.compile(rb"(?:const\s+)?" + _BUILTIN + rb"(?:\s+" + _BUILTIN + rb")*(?:\s*[*&])*")
_NO_EXPRESSION = re.compile(rb"\.\s*[A-Za-z_]|\[[^\[\]]*\]\s*$")
_BLOCK_CALL = re.compile(rb"([A-Za-z_]\w*)[ \t]*" + _PARENS + rb"([ \t]+)(?=\{)")
_NOT_A_BODY = re.compile(rb"\b(?:class|struct|union|enum|namespace|extern)\b")
_CONTROL = frozenset({b"if", b"for", b"while", b"switch", b"catch", b"constexpr", b"requires", b"return", b"sizeof", b"decltype", b"noexcept",
                      b"alignas", b"__attribute__", b"new", b"delete", b"throw", b"co_await", b"co_return", b"co_yield"})
MAX_VIEWS = 24


def macros(sources: Iterable[bytes]) -> dict[bytes, set[str]]:
    """{macro name: kinds} over the repository's own #define lines: CALL (it takes arguments), ATTRIBUTE (nothing but attributes and
    specifiers, or other such macros), IF (`if constexpr` where the compiler has it), STRING (string literals), TYPE (`typename ..`). A name with an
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
            elif _TYPE_BODY.fullmatch(body):
                kinds.add("TYPE")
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


def not_outside(names: Iterable[str], sources: Mapping[str, bytes], tracked: Iterable[str]) -> set[str]:
    """Which of ``names`` are NOT shown to be macros of a library outside the repository (``sources``: its C and C++ files by path):
    some source declares or defines a function of that name, or no source includes a header `<prefix>.h` or `<prefix>/..` that is not
    in the repository beside the file including it, for a prefix the name starts with (`yyjson_` of `yyjson_arr_foreach`)."""
    todo, out, files, libraries = {n.encode() for n in names}, set(), set(tracked), set()
    if not todo:
        return out
    pat = re.compile(rb"([A-Za-z_]\w*|[>*&])\s*(?<!\w)(" + b"|".join(sorted(map(re.escape, todo))) + rb")\s*" + _PARENS)
    for path, src in sources.items():
        if any(n in src for n in todo):
            out |= {m[2].decode() for m in pat.finditer(_code(src)) if m[1] not in _CONTROL | {b"else", b"do", b"case", b"goto"}}
        for m in _INCLUDE.finditer(src):
            target = m[1].decode("utf-8", "replace")
            if posixpath.normpath(posixpath.join(posixpath.dirname(path), target)) not in files:
                libraries.add(target.split("/")[0].split(".")[0].lower())
    return out | {n.decode() for n in todo if not any(n.decode().lower().startswith(x + "_") for x in libraries if x)}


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
    lines = []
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


def _code(src: bytes) -> bytes:
    """``src`` with comments and directives blank and every literal filled with quotes, so that a rule sees code only."""
    out = bytearray(src)
    for m in _TOKEN.finditer(src):
        if m[0][:2] in (b"//", b"/*") or m[0].lstrip()[:1] == b"#":
            _blank(out, m.start(), m.end())
        elif m[0][:1] in (b'"', b"'") or m[0][:2] == b'R"':
            for j in range(m.start(), m.end()):
                if out[j] not in b"\r\n":
                    out[j] = 34
    return bytes(out)


def _arguments(code: bytes, open_: int, end: int) -> list[tuple[int, int]]:
    """The spans of the arguments between the parenthesis at ``open_`` and the one that ends at ``end``."""
    cuts, depth = [open_], 0
    for j in range(open_ + 1, end - 1):
        depth += (code[j] in b"([{") - (code[j] in b")]}")
        if code[j] == 44 and depth == 0:
            cuts.append(j)
    return [(a + 1, b) for a, b in zip(cuts, [*cuts[1:], end - 1])]


def _body_calls(code: bytes) -> list[tuple[bytes, int, int]]:
    """[(name, its offset, offset of the space before the block)] of each `name(..) {` that is a statement of a function body."""
    found = [(m, m[1]) for m in _BLOCK_CALL.finditer(code) if m[1] not in _CONTROL
             and code[:m.start()].rstrip()[-1:] in (b";", b"{", b"}", b":")] if b"{" in code else []
    if not found:
        return []
    out, stack, at, head = [], [], 0, 0                    # stack: whether each open brace belongs to a function body
    for m, name in found:
        for j in range(at, m.start()):
            c = code[j]
            if c == 123:
                opener = code[head:j]
                stack.append(b")" in opener and not _NOT_A_BODY.search(opener) or bool(stack) and stack[-1]
                             and not _NOT_A_BODY.search(opener))
            elif c == 125 and stack:
                stack.pop()
            if c in b"{};":
                head = j + 1
        at = m.start()
        if stack and stack[-1]:
            out.append((name, m.start(1), m.start(2)))
    return out


def views(src: bytes, known: Mapping[bytes, set[str]]) -> tuple[list[bytes], list[tuple[str, int]], list[tuple[str, int]], set[str]]:
    """(the views, [(macro set aside, line)], [(type set aside, line)], macros assumed to be defined outside the repository); no
    views when the conditionals cannot be told apart."""
    out, aside, types, foreign = _views(src), [], [], set()
    if not out:
        return [], [], [], set()
    code = _code(src)

    def put(a: int, text: bytes) -> None:
        for v in out:
            if v[a:a + len(text)].strip():        # not in a branch this view leaves out
                v[a:a + len(text)] = text

    def line(at: int) -> int:
        return src.count(b"\n", 0, at) + 1
    if b"__vector" not in known:
        for m in _VECTOR.finditer(code):                            # `__vector unsigned char` -> `         unsigned char`
            for v in out:
                _blank(v, m.start(), m.end())
    for m in _NO_BODY.finditer(code):                               # `X<T>::get() & noexcept = delete;` -> `.. noexcept {}`
        for v in out:
            if v[m.start(1):m.start(1) + 1] == b"=":
                _blank(v, *m.span(1))
                v[m.start(1):m.start(1) + 2] = b"{}"
    for m in _ENUM_BASE.finditer(code):                             # `enum : size_type {`
        types += [(w.decode(), line(m.start())) for w in re.findall(rb"\w+", m[2]) if not re.fullmatch(_BUILTIN, w)]
        for v in out:
            _blank(v, *m.span(1))
    for m in _BRACED_DEFAULT.finditer(code):                        # `T x = {}` -> `T x = 0 `, `T x = {a, b}` -> `T x = (a, b)`
        put(m.start(1), b"(" if m[2].strip() else b"0")
        put(m.end(1) - 1, b")" if m[2].strip() else b" ")
    for name, start, gap in _body_calls(code):
        if "CALL" in known.get(name, ()) or name not in known:
            aside.append((name.decode(), line(start)))
            foreign |= {name.decode()} - {n.decode() for n in known}
            for v in out:
                if v[start:start + len(name)] == name:
                    v[gap:gap + 1] = b";"
    ends_statement = re.compile(rb"[ \t]*(?://[^\n]*)?\r?\n")
    for m in _TOKEN.finditer(src):
        name = m[0]
        kinds = known.get(name) or ()
        fmt = _FORMAT.fullmatch(name) is not None
        if not kinds and not fmt:
            continue
        end = m.end()
        beside = src[:m.start()].rstrip()[-1:] == b'"' or src[end:end + 200].lstrip()[:1] == b'"'
        close = _close(src, end) if "CALL" in kinds and "ATTRIBUTE" not in kinds else end
        if close > end and src[close - 1:close] == b")":
            open_ = src.index(b"(", end)
            if "TYPE" in kinds:                                     # `VIEW_I(CharT, Traits) rhs` -> `VIEW_I<CharT, Traits> rhs`
                put(open_, b"<")
                put(close - 1, b">")
                continue
            for a, b in _arguments(code, open_, close):
                lead = a + len(code[a:b]) - len(code[a:b].lstrip())
                arg = code[a:b].strip()
                if _TYPE_ARGUMENT.fullmatch(arg):                   # `CAST_ERROR(x, bool, E)` -> `CAST_ERROR(x, 0   , E)`
                    put(lead, b"0".ljust(len(arg)))
                elif a > open_ + 1 and _NO_EXPRESSION.match(arg):    # `CASE(1, .at(x))` -> `CASE(1  .at(x))`
                    put(a - 1, b" ")
        if "IF" in kinds and "ATTRIBUTE" not in kinds:
            put(m.start(), b"if".ljust(end - m.start()))
        elif "ATTRIBUTE" in kinds or (fmt or "STRING" in kinds) and beside:
            if "CALL" in kinds:
                end = _close(src, end)
            for v in out:
                _blank(v, m.start(), end)
        elif "CALL" in kinds and not src[src.rfind(b"\n", 0, m.start()) + 1:m.start()].strip() \
                and close > m.end() and ends_statement.match(src, close):
            open_ = src.index(b"(", m.end())
            for v in out:                         # `CHECK( a, b )` alone on its line -> `       a, b ;`
                if v[close - 1:close] == b")":
                    _blank(v, m.start(), open_ + 1)
                    v[close - 1:close] = b";"
        else:
            continue
        aside.append((name.decode(), line(m.start())))
    return [bytes(v) for v in out], aside, types, foreign
