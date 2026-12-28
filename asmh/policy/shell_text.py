"""A reader of shell command text for the deny floor (FR-POL-09): what a command line EXECUTES, apart from the words it
only carries.

`parse(text)` splits a command line the way a POSIX shell (plus bash's `<(..)`, `<<<`, `$'..'`, `|&`) does: quotes,
comments and here-documents are read as such, so an apostrophe in a comment or in a here-document's text is no
unbalanced quote, and a `|` in a quoted message is no pipe. The result is one `Command` per simple command, with its
words, redirections, here-document bodies, whether a pipe feeds it, and the bodies of the command and process
substitutions inside it. Text that cannot be read (an open quote, substitution or brace) raises ValueError: the caller
refuses it. Nothing is expanded: `$X` stays as written.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_OPS = ("&&", "||", ";;", "|&", ";", "&", "|", "(", ")")
_REDIRECTS = ("<<-", "<<<", "<<", "<>", "<&", ">>", ">|", ">&", "&>>", "&>", "<", ">")
KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time", "case",
                      "esac", "function"})
CLOSERS = frozenset({"}", "done", "fi", "esac"})


class Word(str):
    """A word with quotes removed; `subs` are the bodies of the substitutions in it (kept in the text as written)."""
    subs: tuple[str, ...]

    def __new__(cls, text: str, subs: tuple[str, ...] = ()):
        w = super().__new__(cls, text)
        w.subs = subs
        return w


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    reads: list[Word] = field(default_factory=list)          # `< file`
    writes: list[Word] = field(default_factory=list)         # `> file`, `>> file`
    stdin: list[Word] = field(default_factory=list)          # here-document bodies and here-strings
    piped: bool = False                                     # its input is an earlier command's output
    after_group: bool = False                               # ... of a whole `( .. )`, `{ .. }` or loop
    pipes_on: bool = False                                  # its own output goes into a pipe

    @property
    def subs(self) -> list[str]:
        return [b for w in (*self.words, *self.reads, *self.writes, *self.stdin) for b in w.subs]


def _single(s: str, i: int) -> int:
    j = s.find("'", i)
    if j < 0:
        raise ValueError("open quote")
    return j


def _ansi_c(s: str, i: int) -> int:
    while i < len(s) and s[i] != "'":
        i += 2 if s[i] == "\\" else 1
    if i >= len(s):
        raise ValueError("open quote")
    return i


def _backtick(s: str, i: int) -> int:
    while i < len(s) and s[i] != "`":
        i += 2 if s[i] == "\\" else 1
    if i >= len(s):
        raise ValueError("open backtick")
    return i


def _double(s: str, i: int, subs: list[str]) -> int:
    """Index of the closing `"` of a double-quoted text starting at i; its substitutions are collected."""
    while i < len(s) and s[i] != '"':
        i = i + 2 if s[i] == "\\" else _expansion(s, i, subs) or i + 1
    if i >= len(s):
        raise ValueError("open quote")
    return i


def _expansion(s: str, i: int, subs: list[str]) -> int | None:
    """End of the `$(..)`, `$((..))`, `${..}` or backtick expansion at i (None when there is none)."""
    if s[i] == "`":
        j = _backtick(s, i + 1)
        subs.append(re.sub(r"\\([`\\$])", r"\1", s[i + 1:j]))
        return j + 1
    if s.startswith("$(", i):
        inner: list[str] = []
        j = _close(s, i + 2, ")", inner)
        if s.startswith("$((", i) and s[j - 1] == ")":       # arithmetic: only the substitutions in it run
            subs.extend(inner)
        else:
            subs.append(s[i + 2:j])
        return j + 1
    if s.startswith("${", i):
        return _close(s, i + 2, "}", subs) + 1
    return None


_HEREDOC = re.compile(r"(?<!<)<<(?!<)(-)?[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|([^\s;&|()<>'\"]+))")


def _doc_end(s: str, i: int, stop: str, tabs: bool) -> tuple[str, int]:
    """(text of the here-document starting at i, index after its closing line)."""
    body = []
    while i < len(s):
        j = s.find("\n", i)
        j = len(s) if j < 0 else j
        line, i = s[i:j], j + 1
        if (line.lstrip("\t") if tabs else line) == stop:
            return "\n".join(body), min(i, len(s))
        body.append(line)
    return "\n".join(body), len(s)


def _close(s: str, i: int, end: str, subs: list[str]) -> int:
    """Index of the bracket that closes the one opened just before i, past quotes, comments and nested brackets."""
    start = {")": "(", "}": "{"}[end]
    depth, at_word = 1, True
    docs: list[tuple[str, bool]] = []                        # here-documents opened inside `$( .. )`
    while i < len(s):
        c = s[i]
        if c == "\\":
            i, at_word = i + 2, False
            continue
        if end == ")" and (m := _HEREDOC.match(s, i)):
            docs.append((m[2] or m[3] or m[4].replace("\\", ""), bool(m[1])))
            i, at_word = m.end(), False
            continue
        if c == "\n" and docs:
            i += 1
            for stop, tabs in docs:
                i = _doc_end(s, i, stop, tabs)[1]
            docs, at_word = [], True
            continue
        if c == "#" and at_word and end == ")":
            i = s.find("\n", i)
            if i < 0:
                break
            continue
        if c == "'":
            i, at_word = _single(s, i + 1) + 1, False
            continue
        if c == '"':
            i, at_word = _double(s, i + 1, subs) + 1, False
            continue
        j = _expansion(s, i, subs)
        if j:
            i, at_word = j, False
            continue
        if c == start:
            depth += 1
        elif c == end:
            depth -= 1
            if depth == 0:
                return i
        at_word = c in " \t\n;&|("
        i += 1
    raise ValueError("open bracket")


def parse(s: str) -> list[Command]:
    out: list[Command] = []
    cur, target = Command(), None                            # target: the list the next word goes to (redirection)
    buf: list[str] | None = None
    subs: list[str] = []
    quoted = False
    docs: list[tuple[Command, str, bool, bool]] = []         # pending here-documents
    last = ""                                                # the last operator read

    def add(text: str) -> None:                              # in place: a copy for each character is quadratic (FR-13-7)
        nonlocal buf
        if buf is None:
            buf = []
        buf.append(text)

    def word() -> None:
        nonlocal buf, subs, target, quoted
        if buf is None:
            return
        w = Word("".join(buf), tuple(subs))
        if target == "heredoc" or target == "heredoc-":
            docs.append((cur, str(w), target == "heredoc-", quoted))
        elif target is not None:
            if not (target is cur.reads or target is cur.writes) or not re.fullmatch(r"&?(\d+-?|-)", w):
                target.append(w)
        else:
            cur.words.append(w)
        buf, subs, target, quoted = None, [], None, False

    def end(op: str) -> None:
        nonlocal cur, last
        word()
        empty = not (cur.words or cur.reads or cur.writes or cur.stdin or any(d[0] is cur for d in docs))
        pipe = op in ("|", "|&")
        if empty and not pipe:                               # `| (`, `|` + newline: the pipe feeds what follows
            last = op if op != "\n" else last
            return
        nxt = Command(piped=pipe, after_group=pipe and (last == ")" and empty or
                                                         bool(cur.words) and cur.words[0] in CLOSERS))
        if not empty:
            cur.pipes_on = pipe
            out.append(cur)
        cur, last = nxt, op

    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            if s.startswith("\\\n", i):
                i += 2
                continue
            if i + 1 >= n:
                raise ValueError("no character after the backslash")
            add(s[i + 1])
            quoted, i = True, i + 2
        elif c == "'":
            j = _single(s, i + 1)
            add(s[i + 1:j])
            quoted, i = True, j + 1
        elif s.startswith("$'", i):
            j = _ansi_c(s, i + 2)
            raw = s[i + 2:j]
            try:
                raw = raw.encode("latin-1", "backslashreplace").decode("unicode_escape")
            except UnicodeDecodeError as e:
                raise ValueError("unreadable $'..' text") from e
            add(raw)
            quoted, i = True, j + 1
        elif c == '"' or s.startswith('$"', i):
            i += 1 if c == '"' else 2
            j = _double(s, i, subs)
            add(re.sub(r"\\([\\\"$`]|\n)", lambda m: "" if m.group(1) == "\n" else m.group(1), s[i:j]))
            quoted, i = True, j + 1
        elif s.startswith(("<(", ">("), i):
            inner: list[str] = []
            j = _close(s, i + 2, ")", inner)
            subs.append(s[i + 2:j])
            add(s[i:j + 1])
            i = j + 1
        elif c in "$`" and (j := _expansion(s, i, subs)):
            add(s[i:j])
            i = j
        elif c in "<>" or s.startswith("&>", i):
            op = next(x for x in _REDIRECTS if s.startswith(x, i))
            if buf is not None and "".join(buf).isdigit():   # the descriptor of `2>`
                buf = None
            word()
            i += len(op)
            if op in ("<<", "<<-"):
                target = "heredoc-" if op == "<<-" else "heredoc"
            else:
                target = cur.stdin if op == "<<<" else cur.reads if op in ("<", "<&", "<>") else cur.writes
        elif c == "#" and buf is None:
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif c == "\n":
            end("\n")
            i += 1
            for cmd, stop, tabs, raw in docs:
                text, i = _doc_end(s, i, stop, tabs)
                found: list[str] = []
                k = 0
                while not raw and k < len(text):             # an unquoted delimiter: substitutions in the text run
                    k = k + 2 if text[k] == "\\" else _expansion(text, k, found) or k + 1
                cmd.stdin.append(Word(text, tuple(found)))
            docs = []
        elif c in " \t\r":
            word()
            i += 1
        elif c in ";&|()":
            op = next(x for x in _OPS if s.startswith(x, i))
            end(op)
            i += len(op)
        else:
            add(c)
            i += 1
    end("")
    if docs:                                                 # a here-document whose text never starts
        raise ValueError("here-document without text")
    return out
