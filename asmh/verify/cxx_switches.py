"""What a C or C++ source text says to switch a mandatory check of the C++ profile off (review 4, CV2, FV2; CR-0056 item 4a).

The compiler's command line, which :mod:`asmh.verify.cxx_profile` proves from the debug information, does not show switches that stand in
the source: ``__attribute__((no_sanitize("address")))``, ``#pragma GCC diagnostic ignored "-Wuse-after-free"``, code that only the
uninstrumented build compiles (``#ifdef __SANITIZE_ADDRESS__``). :func:`switches` finds them, and every use of a macro that is made of one.
A candidate may not add any. One that already stood in the repository the owner accepted at intake, in the same file and on a line with
the same text, is allowed and named in the result, so that a person sees it.

This is one more reason to refuse beside :mod:`asmh.verify.cxx_compiled`, which decides by what the compiler saw. It also reads what the
checked build does not compile. The text is read in the compiler's order (:func:`_views`): lines are spliced first, with nothing in between, then a tokenizer finds the
comments, strings and raw strings. Where the language mode decides the reading (raw strings, digit separators, trigraphs), only what is a
comment in EVERY reading is left out: what cannot be read for certain counts as code. The same holds for an ``#include`` whose name a macro
makes (every file of the tree may then be source) and for a word that macro arguments can be pasted to (:func:`_pasted`).

Every file but prose is read, also build files: they can define a macro. LIMITS, each of which needs a candidate that hides the switch on
purpose: a word that a build step or a CMake variable puts together, and source that a build step writes; a paste by a lowercase macro of a
system header; and a product that finds out at run time that it is watched by any other sign than the names below (it can compute such a name,
walk its environment, measure time). No reading of the text can decide that last one."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Callable, Iterable, Iterator, Mapping

_PROSE = (".md", ".txt", ".rst", ".adoc", ".html", ".htm", ".svg", ".json", ".xml", ".yml", ".yaml")
_SOURCE = re.compile(r"\.(?:c|cc|cpp|cxx|c\+\+|cp|h|hh|hpp|hxx|h\+\+|hp|inc|inl|ipp|ixx|tcc|tpp|txx|cppm|def|i|ii)$", re.I)
_G = r"(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*"                     # what may stand between two tokens
_SANITIZER = re.compile(
    r"no_?sanitize|no_address_safety_analysis|disable_sanitizer|\b__(?:asan|lsan|tsan|ubsan|sanitizer)_\w+|\b__SANITIZE_\w+"
    r"|\b(?:address|thread|leak|undefined_behavior|memory|hwaddress)_sanitizer\b|\bAnnotate(?:Ignore|BenignRace)\w*"
    r"|\bANNOTATE_(?:IGNORE|BENIGN)\w*"
    # what only the check's own container shows a running product: its option variables, its libraries, its report folder
    r"|(?:ASAN|LSAN|TSAN|UBSAN)_OPTIONS|\blib(?:asan|lsan|tsan|ubsan)\b|\"/san\b|/proc/[^/\s\"]+/(?:maps|smaps|map_files|environ)\b|-finput-charset")
_ATTRIBUTE = re.compile(r"\w*(?:no_?sanitize|no_address_safety|disable_sanitizer|optimize|optnone)")       # what is a switch only as an attribute
_DIAGNOSTIC = re.compile(rf"\bdiagnostic{_G},?{_G}(?:ignored|warning)\b(?P<what>[^\n]*)")
_HEADER = re.compile(rf"\bGCC{_G}system_header\b|^\s*#\s*(?:line\s+)?\d+\s+\"[^\"\n]*\"(?:\s+[1-4])*\s+3\b|-isystem\b|-idirafter\b|\bC(?:PLUS)?_INCLUDE_PATH\b"
                     r"|include_directories\s*\([^)]*\bSYSTEM\b|SYSTEM_INCLUDE_DIRECTORIES\b|\badd_library\s*\([^)]*\bIMPORTED\b|\bSYSTEM\s+(?:ON|TRUE|YES|1)\b|-finput-charset"
                     rf"|\bGCC{_G}optimize\b|\b__?optimize__?{_G}\(|\boptimize{_G}\({_G}\"|\boptnone\b|\b__OPTIMIZE(?:_SIZE)?__\b|\b__NO_INLINE__\b", re.M)
_WARNING = re.compile(r"-W([a-z][a-z0-9+-]*)")
_DEFINE = re.compile(rf"^{_G}#{_G}define{_G}(\w+)(\([^)]*\))?([^\n]*)", re.M)
_WORD = re.compile(r"[A-Za-z_]\w*")
_STRING = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
_CALL = re.compile(rf"\b([A-Za-z_]\w*){_G}\(")
_PARENS = re.compile(rf"/\*.*?\*/|{_STRING}|\){_G}\(|[()]", re.S)
_PIECE = re.compile(r"\w+")
_MADE_INCLUDE = re.compile(rf"^{_G}#{_G}(?:include|include_next|import){_G}[A-Za-z_]", re.M)
_MADE_PRAGMA = re.compile(rf"\b_Pragma{_G}\({_G}[^\"\s/]")
_LONE = re.compile(rf"\bdiagnostic\b(?!{_G},?{_G}(?:push|pop|error|ignored|warning)\b)")
# the words a paste may not make, by their beginning
_SAN_WORDS = ("no_sanitize", "nosanitize", "no_address_safety", "disable_sanitizer", "__SANITIZE_", "__asan_", "__lsan_", "__tsan_", "__ubsan_",
              "__sanitizer_", "address_sanitizer", "thread_sanitizer", "leak_sanitizer", "undefined_behavior_sanitizer", "ASAN_OPTIONS", "UBSAN_OPTIONS",
              "TSAN_OPTIONS", "LSAN_OPTIONS")
_STATIC_WORDS = ("diagnostic", "ignored", "system_header", "optimize", "optnone")
_TRIGRAPHS = {"??=": "#", "??/": "\\", "??'": "^", "??(": "[", "??)": "]", "??!": "|", "??<": "{", "??>": "}", "??-": "~"}
_SPLICE = re.compile(r"\\[ \t\f\v\r]*\n")
_RAW = re.compile(r'(?:u8|[uUL])?R"([^\s()\\"]{0,16})\(')
_TOKENS = {sep: re.compile(r"(?P<comment>//[^\n]*|/\*.*?\*/)|" + (r"\.?\d(?:'?[\w.]|(?<=[eEpP])[+-])*|" if sep else "") + r"[A-Za-z_]\w*|" + _STRING, re.S)
           for sep in (True, False)}
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]+)|u\{?([0-9a-fA-F]{2,8})\}?|U([0-9a-fA-F]{8})|([0-7]{1,3}))")


def _comments(src: str, text: str, cuts: list[int], raw: bool, sep: bool) -> set[tuple[int, int]]:
    """The comments of ``text`` (``src`` with its lines spliced), as spans, in one reading: raw strings and digit separators or not. A raw
    string ends where ``src`` says so: the compiler takes the splicing back inside it. ``cuts``: pairs (place in text, characters cut there)."""
    at, total, before = [c for c, _n in cuts], 0, [0]
    for _c, n in cuts:
        total += n
        before.append(total)
    ends = [c + b for c, b in zip(at, before)]                # where each cut starts in src
    out, pos, token = set(), 0, _TOKENS[sep]
    while (m := token.search(text, pos)) is not None:
        pos = m.end()
        if m["comment"]:
            out.add(m.span())
        elif raw and m[0][0] in "uULR" and (r := _RAW.match(text, m.start())) is not None:
            start = r.end() + before[bisect_right(at, r.end())]
            close = src.find(f'){r[1]}"', start)
            if close < 0:
                break                                          # never closed: nothing after it is a comment for certain
            close += len(r[1]) + 2
            pos = max(r.end(), close - before[bisect_right(ends, close - 1)])
    return out


def _readings(text: str) -> Iterator[str]:
    yield text
    if "??" in text:
        yield re.sub(r"\?\?[=/'()!<>-]", lambda m: _TRIGRAPHS[m[0]], text)


def _printable(m: re.Match) -> str:
    n = int(m[1] or m[2] or m[3] or "0", 16) if not m[4] else int(m[4], 8)
    return chr(n) if 32 < n < 127 and n not in (34, 92) else m[0]


def _views(path: str, text: str) -> list[str]:
    """What the compiler can see in a file, with its line structure: the spliced text without its certain comments, and the same once more
    with pasted tokens and neighbouring string literals joined and escapes read. A build file has no C comments: all its text counts."""
    out = []
    for src in _readings(text.replace("\r\n", "\n").replace("\0", " ")):
        cuts, parts, end, n = [], [], 0, 0
        for m in _SPLICE.finditer(src):
            parts.append(src[end:m.start()])
            n += m.start() - end
            cuts.append((n, m.end() - m.start()))
            end = m.end()
        one = "".join([*parts, src[end:]])
        if _SOURCE.search(path):
            raws, seps = (True, False) if _RAW.search(one) else (True,), (True, False) if re.search(r"\d'\w", one) else (True,)
            spans = set.intersection(*(_comments(src, one, cuts, r, s) for r in raws for s in seps))
            parts, end = [], 0
            for a, b in sorted(spans):
                parts += [one[end:a], " ", "\n" * one.count("\n", a, b)]
                end = b
            one = "".join([*parts, one[end:]])
        one = one.replace("%:", "#")
        out.append(one)
        joined = re.sub(rf"{_G}##{_G}", "", one) if "##" in one else one
        joined = re.sub(rf'(?<!\\)"{_G}(?:u8|[uUL])?"(?=[^"\n]*")', "", joined)
        joined = _ESCAPE.sub(_printable, joined) if "\\" in joined else joined
        if joined != one:
            out.append(joined)
    return out


def _silences(what: str, defects: Iterable[str]) -> bool:
    """Whether a diagnostic pragma touches a warning of the check: one of ``defects``, a group of them, or one that is not spelled out."""
    named = _WARNING.findall(what)
    return not named or any(w in defects or w in ("all", "extra", "error") or w.startswith("analyzer") for w in named)


class _Text:
    """One view of one file: its lines, and the line text of a place in it."""

    def __init__(self, path: str, text: str):
        self.path, self.text = path, text
        self.rows = [" ".join(x.replace('\\"', '"').split()) for x in text.split("\n")]
        self.starts = [0, *(m.end() for m in re.finditer("\n", text))]

    def line(self, a: int, b: int) -> tuple[str, str]:
        return self.path, " ".join(x for x in self.rows[bisect_right(self.starts, a) - 1:bisect_right(self.starts, max(a, b - 1))] if x)


@lru_cache(maxsize=2048)
def _read(path: str, text: str) -> tuple[_Text, ...]:
    """The views of one file; the four checks read the same two trees."""
    return tuple(_Text(path, v) for v in _views(path, text))


def _arguments(t: _Text, named: Callable[[str], bool]) -> Iterator[tuple[str, int, int]]:
    """(name, from, to) of the argument lists of the macros ``named``, with those that follow at once: ``PICK(J)(a, b)``."""
    done = 0
    for m in _CALL.finditer(t.text):
        if m.start() < done or not named(m[1]):
            continue
        depth, end = 1, 0
        for x in _PARENS.finditer(t.text, m.end()):
            depth += 1 if x[0] == "(" else -1 if x[0] == ")" else 0
            if depth == 0:
                end = x.end()
                break
        done = end or m.end()
        end = end or min(len(t.text), m.end() + 5000)          # never closed, as this reads it: what follows may still belong to it
        yield m[1], m.end(), end


def _meant(t: _Text, m: re.Match) -> bool:
    """Whether a word that is a switch only as an attribute stands in one, in a macro or in a build file: a function or variable may be
    called so too. What the compiler made of it decides in any case (:mod:`asmh.verify.cxx_compiled`)."""
    if _ATTRIBUTE.match(m[0]) is None or not (_SOURCE.search(t.path) or t.path.lower().endswith(_PROSE) and not t.path.lower().endswith("cmakelists.txt")):
        return True
    start = max(t.text.rfind(c, 0, m.start()) for c in ";{}") + 1
    line = t.text.rfind("\n", 0, m.start()) + 1
    return re.search(r"attribute|\[\s*\[|<:\s*<:|declspec", t.text[start:m.start()]) is not None or \
        re.match(rf"{_G}#{_G}(?:define|pragma)\b", t.text[line:]) is not None


class _Paste:
    """Which of ``words`` the pieces of one macro use can be pasted to."""

    def __init__(self, words: Iterable[str]):
        self.words, self.known = tuple(words), {}

    def _steps(self, p: str) -> frozenset[tuple[int, int, int]]:
        """(word, from, to): where in a word ``p`` can stand; its end may run past the word's, for the words are beginnings."""
        if p not in self.known:
            out = set()
            for n, w in enumerate(self.words):
                out |= {(n, i, min(i + len(p), len(w))) for i in range(len(w)) if w.startswith(p, i) or (i and p.startswith(w[i:]))}
                q = p.lstrip("_")
                if q != p and q and not w.startswith("_") and w.startswith(q):
                    out.add((n, 0, len(q)))
            self.known[p] = frozenset(out)
        return self.known[p]

    def used(self, pieces: Iterable[str]) -> set[str]:
        """The pieces that take part in making a word of at least two of them."""
        steps = [(p, s) for p in set(pieces) for s in self._steps(p)]
        out: set[str] = set()
        for n in {s[0] for _p, s in steps if s[1] == 0}:
            w = len(self.words[n])
            mine = sorted((i, j, p) for p, (m, i, j) in steps if m == n and (i, j) != (0, w))
            first, last = {0}, {w}
            for i, j, _p in mine:
                first |= {j} if i in first else set()
            for i, j, _p in sorted(mine, key=lambda x: -x[1]):
                last |= {i} if j in last else set()
            out |= {p for i, j, p in mine if i in first and j in last}
        return out


def _pasted(read: list[_Text], defines: Iterable[tuple[str, str]], words: Iterable[str]) -> Iterator[tuple[_Text, int, int]]:
    """Every token in the arguments of a macro, or in a macro's body, that can be pasted to others there so that one of ``words`` comes out.
    Only the compiler knows what is pasted in which order, so what can be made counts: from the tokens that stand there and those of every
    macro they name, if one of these pastes. A macro the tree does not define may paste too (``__CONCAT``): it is known by its name in
    capitals or with two leading underscores."""
    bodies: dict[str, set[str]] = {}
    pastes: set[str] = set()
    for name, body in defines:
        bodies.setdefault(name, set()).update(_PIECE.findall(body))
        if "##" in body:
            pastes.add(name)
    reach: dict[str, tuple[set[str], bool]] = {}

    def closure(name: str) -> tuple[set[str], bool]:
        if name not in reach:
            seen, todo = {name}, [name]
            while todo:
                for w in bodies.get(todo.pop(), ()):
                    if w not in seen:
                        seen.add(w)
                        todo += [w] if w in bodies else []
            reach[name] = seen, bool(seen & pastes)
        return reach[name]
    @lru_cache(maxsize=None)
    def relevant(p: str) -> bool:
        return bool(paste._steps(p)) or (p in bodies and any(paste._steps(x) for x in closure(p)[0]))
    outside = re.compile(r"(?:[A-Z][A-Z0-9_]+|__(?!attribute(?:__)?$)\w+)$")
    paste = _Paste(words)
    for t in read:
        spans = [(m[1], *m.span(3)) for m in _DEFINE.finditer(t.text)] + list(_arguments(t, lambda n: n in bodies or outside.match(n) is not None))
        for name, a, b in spans:
            here = [(x.start(), x.end(), x[0]) for x in _PIECE.finditer(t.text, a, b)]
            if not any(relevant(p) for _a, _b, p in here):
                continue
            names = {name, *(p for _a, _b, p in here)}
            pieces, joins = {p for _a, _b, p in here}, False
            for n in names:
                if n in bodies:
                    more, does = closure(n)
                    pieces |= more
                    joins |= does
                else:
                    joins |= outside.match(n) is not None and re.search(rf"\b{n}{_G}\(", t.text[max(0, a - len(n) - 80):b]) is not None
            if joins:
                used = paste.used(pieces)
                yield from ((t, x, y) for x, y, p in here if p in used or (p in bodies and used & closure(p)[0]))


def switches(files: Mapping[str, str], *, static: bool, defects: Iterable[str] = ()) -> Counter:
    """{(path, line text): how often} of every line that can switch the check off: a static analysis (``static``, by the names of its
    ``defects``) or a sanitizer. ``files``: path -> text."""
    read = {p: _read(p, t) for p, t in files.items()}
    prose = {p for p in read if p.lower().endswith(_PROSE) and p.rsplit("/", 1)[-1].lower() != "cmakelists.txt"}
    code = [t for p, views in read.items() if p not in prose for t in views]
    if prose and not any(_MADE_INCLUDE.search(t.text) for t in code):          # else each of them may be source
        names = {n for n in {p.rsplit("/", 1)[-1] for p in prose} if any(n in t.text for t in code)}
        read = {p: v for p, v in read.items() if p not in prose or p.rsplit("/", 1)[-1] in names}
    texts_ = [t for views in read.values() for t in views]
    defines = [(m[1], m[3]) for t in texts_ for m in _DEFINE.finditer(t.text)]

    def direct(text: str) -> bool:
        if not static:
            return _SANITIZER.search(text) is not None
        return _HEADER.search(text) is not None or any(_silences(m["what"], defects) for m in _DIAGNOSTIC.finditer(text))
    pasted: dict[int, list[tuple[int, int]]] = {}
    for t, a, b in _pasted(texts_, defines, _STATIC_WORDS if static else _SAN_WORDS):
        pasted.setdefault(id(t), []).append((a, b))
    # name -> whether only its argument says which warning it silences
    macros: dict[str, bool] = {m[1]: False for t in texts_ if id(t) in pasted for m in _DEFINE.finditer(t.text)
                               if any(m.start(3) <= a < m.end(3) for a, _b in pasted[id(t)])}

    def uses(line: str) -> bool:
        return any(w in macros and (not macros[w] or _silences(line, defects)) for w in _WORD.findall(line))
    grown = True
    while grown:
        grown = False
        for name, body in defines:
            by_argument = static and _WARNING.search(body) is None and _HEADER.search(body) is None
            if macros.get(name, True) and (direct(body) or uses(body)) and macros.get(name) is not by_argument:
                macros[name], grown = by_argument, True
    out: Counter = Counter()
    made = static and any(_MADE_PRAGMA.search(body) for _n, body in defines)
    for views in read.values():
        file: Counter = Counter()
        for t in views:
            spans = list(pasted.get(id(t), ()))
            if static:
                spans += [m.span() for m in _HEADER.finditer(t.text) if _meant(t, m)]
                spans += [m.span() for m in _DIAGNOSTIC.finditer(t.text) if _silences(m["what"], defects)]
                spans += [m.span() for m in _LONE.finditer(t.text)] if made else \
                    [m.span() for x in re.finditer(rf"^{_G}#{_G}(?:pragma|define)[^\n]*|_Pragma[^\n]*", t.text, re.M) for m in _LONE.finditer(t.text, *x.span())]
            else:
                spans += [m.span() for m in _SANITIZER.finditer(t.text) if _meant(t, m)]
            rows = {(bisect_right(t.starts, a), bisect_right(t.starts, max(a, b - 1))): t.line(a, b) for a, b in spans}
            if macros:
                rows |= {(i, i): (t.path, x) for i, x in enumerate(t.rows, 1) if (i, i) not in rows and uses(x)}
            file |= Counter(rows.values())
        out += file
    return out


def texts(root: Path, paths: Iterable[str]) -> dict[str, str]:
    """The files of a frozen tree as text. A link counts by its target's path. A binary file counts when it can be source: by its name, or
    because a text of the tree names it."""
    out, binary = {}, {}
    for p in paths:
        f = Path(root) / p
        if f.is_symlink() or not f.is_file():
            continue
        data = f.read_bytes()
        (binary if b"\0" in data[:8192] and not _SOURCE.search(p) else out)[p] = data
    whole = {p: d.decode("utf-8", "replace") for p, d in out.items()}
    for p, d in binary.items():
        name = p.rsplit("/", 1)[-1]
        if any(name in t for q, t in whole.items() if not q.lower().endswith(_PROSE)):
            whole[p] = d.decode("utf-8", "replace")
    return whole


__all__ = ["switches", "texts"]
