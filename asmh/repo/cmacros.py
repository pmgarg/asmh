"""C08.1 for C and C++: the parts of a file the grammar cannot read because they are preprocessor text, not the language.

The grammar sees a file before its macros are expanded. An unexpanded attribute macro in front of a declaration, a statement macro
without a semicolon or a conditional inside an expression is then a syntax error, and most headers of a macro-heavy library (238 of
449 files of simdjson v3.9.4) counted as unparsed. `views` gives the same text, byte for byte in place, with such text set aside:

* macros the repository itself defines as nothing but attributes and specifiers (`#define X __attribute__((..))`), and string
  macros beside a string literal, are blanked; a macro for `if constexpr` reads as `if`; the call of a macro whose own text ends a
  statement (`#define X(a) f(a);`) needs no semicolon after it and keeps its arguments;
* one view per branch of the conditionals (`#if A / #elif B / #else`: view k keeps branch k, or the last one there is), so every
  line of code is in at least one view and no view holds two branches of one conditional;
* valid text the Tree-sitter C++ grammar has no rule for is replaced, in its own bytes, by an equivalent it has one for (the rules
  below): the vector keyword of GCC and Clang, `= delete` and `= default` outside the class (an empty body), the base of an unnamed
  enumeration, a braced default argument, a macro that stands for a type, and macro arguments that are no expression;
* `name(..) {` inside a function body: no call is followed by a block, so `name` is a macro of the repository whose text ends with
  the head of a loop or a branch, or a macro of a header outside the repository (`yyjson_arr_foreach`), and the block its body.
  `not_outside` says for which names that is not so: a function of the repository, or a name without the prefix of a library whose
  header some file includes (a misspelt keyword). The caller refuses those files.

Not read is the configuration that leaves out every branch of an `#if` without `#else`.

A missing parenthesis, a stray word or an unclosed brace stays an error in every view. But a view is no compiler: without expanding a
macro nobody can tell whether it may stand where it stands (`return x API + 1` reads as `return x + 1`). Such a step can hide an error,
so it is returned as REPAIRED, by line, and the index records the file as read by a repairing step: change impact is never COMPLETE
for it. The branches of conditionals, the vector keyword, the empty bodies, the enumeration bases, the braced default arguments, `if
constexpr` and string macros beside a literal are equivalent text and are not marked.

No step moves a line: `_put` is the only function that writes into a view, it never writes over CR or LF, and `views` gives nothing
(the file counts as not parsed) when the length or one line end of a view is not the source's.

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
_INTEGER = rb"(?:(?:unsigned|signed|short|long|int|char|bool|wchar_t|char8_t|char16_t|char32_t)\b\s*)+"
_ENUM_BASE = re.compile(rb"\benum\s*(:\s*(" + _INTEGER + rb"|(?:typename\s+)?(?:::\s*)?\w+(?:\s*::\s*\w+)*)\s*)(?=\{)")
_BRACED_DEFAULT = re.compile(rb"=\s*(\{([^{};]*)\})(?=\s*[,)])")
_NO_VALUE = re.compile(rb"\b(?:return|if|else|for|while|do|switch|case|default|break|continue|goto|try|catch|throw|class|struct|union|enum|"
                       rb"namespace|template|typename|typedef|using|public|private|protected|operator|static|extern|inline|friend|virtual)\b")
_TYPE_BODY = re.compile(rb"typename\s[^(){};]+")
_TYPE_ARGUMENT = re.compile(rb"(?:const\s+)?" + _BUILTIN + rb"(?:\s+" + _BUILTIN + rb")*(?:\s*[*&])*")
_NO_EXPRESSION = re.compile(rb"\.\s*[A-Za-z_]|\[[^\[\]]*\]\s*$")
_BLOCK_CALL = re.compile(rb"([A-Za-z_]\w*)[ \t]*" + _PARENS + rb"([ \t]+)(?=\{)")
_HEAD = rb"(?:(?:for|if|if\s+constexpr|while|switch)\s*" + _PARENS + rb"|else\b|do\b|try\b)"
_OPENS_BLOCK = re.compile(rb"(?:^|[;{}])\s*(?:" + _HEAD + rb"\s*)+$")        # a macro's text that ends with the head of a block
_NO_STATEMENT = re.compile(rb"\b(?:class|struct|union|enum)\b[^()]*$|(?<![=!<>])=(?!=)|\[")
_LAST_CALL = re.compile(rb"(?:^|[;{})])\s*([A-Za-z_]\w*)\s*(?:" + _PARENS + rb")?\s*$")
_BEFORE_STATEMENT = re.compile(rb"(?:[;{}:)]|\b(?:else|do))$")                # `)`: `if (x)`, or a macro that ends a statement
_NOT_A_BODY = re.compile(rb"\b(?:class|struct|union|enum|namespace|extern)\b")
_CONTROL = frozenset({b"if", b"for", b"while", b"switch", b"catch", b"constexpr", b"requires", b"return", b"sizeof", b"decltype", b"noexcept",
                      b"alignas", b"__attribute__", b"new", b"delete", b"throw", b"co_await", b"co_return", b"co_yield"})
MAX_VIEWS = 24
_LINE_ENDS = bytes(c if c in b"\r\n" else 0 for c in range(256))


def macros(sources: Iterable[bytes]) -> dict[bytes, set[str]]:
    """{macro name: kinds} over the repository's own #define lines: CALL (it takes arguments), ATTRIBUTE (nothing but attributes and
    specifiers, or other such macros), IF (`if constexpr` where the compiler has it), STRING (string literals), TYPE (`typename ..`),
    STATEMENT (its text ends a statement: `;`, a block, or the call of such a macro), BLOCK (its text ends with the head of a loop or a
    branch). A name with an attribute-only definition in one configuration counts as one: its other definitions are the same thing for
    another compiler."""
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
                if m[2] and _ends_statement(body):
                    kinds.add("STATEMENT")
                if m[2] and _OPENS_BLOCK.search(body):
                    kinds.add("BLOCK")
    grown = True
    while grown:                                  # a macro of attribute macros
        grown = False
        for name, body in bodies:
            words = [w[1] for w in _NAMES.finditer(body)]
            if "ATTRIBUTE" not in out[name] and words and not _NAMES.sub(b"", body) \
                    and all("ATTRIBUTE" in out.get(w, ()) for w in words):
                out[name].add("ATTRIBUTE")
                grown = True
            last = _LAST_CALL.search(body)
            for kind in ("STATEMENT", "BLOCK") if last and "CALL" in out[name] else ():
                if kind not in out[name] and out.get(last[1], set()) & {kind, *(("ATTRIBUTE",) if kind == "STATEMENT" else ())}:
                    out[name].add(kind)
                    grown = True
    return out


def _ends_statement(body: bytes) -> bool:
    """A macro text after which no semicolon is missing: it ends with one, or with the block of a statement or a function (never
    with that of a type, an initialiser or a lambda)."""
    if body[-1:] == b";":
        return True
    depth, at = 0, len(body)
    for at in range(len(body) - 1, -1, -1) if body[-1:] == b"}" else ():
        depth += (body[at] == 125) - (body[at] == 123)
        if depth == 0:
            return not _NO_STATEMENT.search(re.split(rb"[;{}]", body[:at])[-1])
    return False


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


def _put(buf: bytearray, a: int, text: bytes) -> None:
    """The only write into a view: ``text`` over the bytes from ``a``, line ends left where they are."""
    for j, c in enumerate(text, a):
        if buf[j] not in b"\r\n":
            buf[j] = c


def _blank(buf: bytearray, a: int, b: int) -> None:
    _put(buf, a, b" " * (b - a))


def _lines(buf: bytes | bytearray) -> bytes:
    """The line ends of ``buf`` at their offsets, everything else zero."""
    return bytes(buf).translate(_LINE_ENDS)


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
            _put(out, m.start(), b'"' * (m.end() - m.start()))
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
             and _BEFORE_STATEMENT.search(code[max(0, m.start() - 400):m.start()].rstrip())] if b"{" in code else []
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


def views(src: bytes, known: Mapping[bytes, set[str]]
          ) -> tuple[list[bytes], list[tuple[str, int]], list[tuple[str, int]], set[str], list[tuple[str, int]]]:
    """(the views, [(macro set aside, line)], [(type set aside, line)], macros assumed to be defined outside the repository,
    [(repairing step, line)]); no views when the conditionals cannot be told apart, or when a step moved a line."""
    out, aside, types, foreign, repaired = _views(src), [], [], set(), []
    if not out:
        return [], [], [], set(), []
    code = _code(src)

    def line(at: int) -> int:
        return src.count(b"\n", 0, at) + 1

    def put(a: int, text: bytes, repair: str | None = None) -> None:
        for v in out:
            if v[a:a + len(text)].strip():        # not in a branch this view leaves out
                _put(v, a, text)
        if repair:
            repaired.append((repair, line(a)))
    if b"__vector" not in known:
        for m in _VECTOR.finditer(code):                            # `__vector unsigned char` -> `         unsigned char`
            put(m.start(), b" " * len(m[0]))
    for m in _NO_BODY.finditer(code):                               # `X<T>::get() & noexcept = delete;` -> `.. noexcept {       }`
        put(m.start(1), b"{" + b" " * (len(m[1]) - 2) + b"}")
    for m in _ENUM_BASE.finditer(code):                             # `enum : size_type {`
        types += [(w.decode(), line(m.start())) for w in re.findall(rb"\w+", m[2]) if not re.fullmatch(_BUILTIN + rb"|typename", w)]
        put(m.start(1), b" " * len(m[1]))
    for m in _BRACED_DEFAULT.finditer(code):                        # `T x = {}` -> `T x = 0 `, `T x = {a, b}` -> `T x = (a, b)`
        if not _NO_VALUE.search(m[2]):
            put(m.start(1), b"(" if m[2].strip() else b"0")
            put(m.end(1) - 1, b")" if m[2].strip() else b" ")
    for name, start, gap in _body_calls(code):
        if "BLOCK" in known.get(name, ()) or name not in known:
            aside.append((name.decode(), line(start)))
            foreign |= {name.decode()} - {n.decode() for n in known}
            repaired.append((f"block after {name.decode()}", line(start)))
            for v in out:
                if v[start:start + len(name)] == name:
                    _put(v, gap, b";")
    ends_statement = re.compile(rb"[ \t]*(?://[^\n]*)?\r?\n")
    for m in _TOKEN.finditer(src):
        name = m[0]
        kinds = known.get(name) or ()
        fmt = _FORMAT.fullmatch(name) is not None
        if not kinds and not fmt:
            continue
        end, called = m.end(), name.decode()
        beside = src[:m.start()].rstrip()[-1:] == b'"' or src[end:end + 200].lstrip()[:1] == b'"'
        close = _close(src, end) if "CALL" in kinds and "ATTRIBUTE" not in kinds else end
        if close > end and src[close - 1:close] == b")":
            open_ = src.index(b"(", end)
            if "TYPE" in kinds:                                     # `VIEW_I(CharT, Traits) rhs` -> `VIEW_I<CharT, Traits> rhs`
                put(open_, b"<", f"type macro {called}")
                put(close - 1, b">")
                continue
            for a, b in _arguments(code, open_, close):
                lead = a + len(code[a:b]) - len(code[a:b].lstrip())
                arg = code[a:b].strip()
                if _TYPE_ARGUMENT.fullmatch(arg):                   # `CAST_ERROR(x, bool, E)` -> `CAST_ERROR(x, 0   , E)`
                    put(lead, b"0".ljust(len(arg)), f"argument of {called}")
                elif a > open_ + 1 and _NO_EXPRESSION.match(arg):    # `CASE(1, .at(x))` -> `CASE(1  .at(x))`
                    put(a - 1, b" ", f"argument of {called}")
        if "IF" in kinds and "ATTRIBUTE" not in kinds:
            put(m.start(), b"if".ljust(end - m.start()))
        elif "ATTRIBUTE" in kinds or (fmt or "STRING" in kinds) and beside:
            if "CALL" in kinds:
                end = _close(src, end)
            put(m.start(), b" " * (end - m.start()), f"attribute macro {called}" if "ATTRIBUTE" in kinds else None)
        elif "STATEMENT" in kinds and not src[src.rfind(b"\n", 0, m.start()) + 1:m.start()].strip() \
                and close > m.end() and ends_statement.match(src, close) and code[:m.start()].rstrip()[-1:] in b";{}:)>":
            open_ = src.index(b"(", m.end())
            repaired.append((f"statement macro {called}", line(m.start())))
            for v in out:                         # `CHECK( a, b )` alone on its line -> `       a, b ;`
                if v[close - 1:close] == b")":
                    _blank(v, m.start(), open_ + 1)
                    _put(v, close - 1, b";")
        else:
            continue
        aside.append((called, line(m.start())))
    if any(_lines(v) != _lines(src) for v in out):
        return [], [], [], set(), []
    return [bytes(v) for v in out], aside, types, foreign, repaired
