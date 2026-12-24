"""What a C or C++ source text says to switch a mandatory check of the C++ profile off (review 4, CV2; CR-0056 item 4a).

The compiler's command line, which :mod:`asmh.verify.cxx_profile` proves from the debug information, does not show switches that stand in
the source: ``__attribute__((no_sanitize("address")))``, ``#pragma GCC diagnostic ignored "-Wuse-after-free"``, code that only the
uninstrumented build compiles (``#ifdef __SANITIZE_ADDRESS__``). :func:`switches` finds them, and every use of a macro that is made of one.
A candidate may not add any. One that already stood in the repository the owner accepted at intake, in the same file and on a line with
the same text, is allowed and named in the result, so that a person sees it.

Read as text: every file but prose, also build files (they can define a macro). Not found: a name a macro pastes together from its
arguments, and source a build step writes. Both need a candidate that hides the switch on purpose."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Iterable, Mapping

_PROSE = (".md", ".rst", ".adoc", ".html", ".htm", ".svg", ".json", ".xml", ".yml", ".yaml")
_SANITIZER = re.compile(
    r"no_?sanitize|\b_*sanitize_(?:address|thread|undefined|memory|leak|coverage)\b|no_address_safety_analysis|disable_sanitizer|\b__(?:asan|lsan|tsan|ubsan|sanitizer)_\w+|\b__SANITIZE_\w+"
    r"|\b(?:address|thread|leak|undefined_behavior|memory|hwaddress)_sanitizer\b|\bAnnotate(?:Ignore|BenignRace)\w*"
    r"|\bANNOTATE_(?:IGNORE|BENIGN)\w*")
_DIAGNOSTIC = re.compile(r"\bdiagnostic\s+(?:ignored|warning)\b(?P<what>.*)")
_HEADER = re.compile(r"\bGCC\s+system_header\b|^\s*#\s*(?:line\s+)?\d+\s+\"[^\"]*\"(?:\s+[1-4])*\s+3\b|-isystem\b|\binclude_directories\s*\([^)]*\bSYSTEM\b"
                     r"|\bGCC\s+optimize\b|\b__?optimize__?\s*\(|\boptimize\s*\(\s*\"|\boptnone\b")
_WARNING = re.compile(r"-W([a-z][a-z0-9+-]*)")
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)(.*)$", re.S)
_WORD = re.compile(r"[A-Za-z_]\w*")


def _lines(text: str) -> list[str]:
    """Logical lines without comments, with pasted tokens and neighbouring string literals joined."""
    text = re.sub(r"\\\r?\n", " ", text)
    text = re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/',
                  lambda m: m[0] if m[0][0] in "\"'" else " " + "\n" * m[0].count("\n"), text, flags=re.S)
    text = re.sub(r"[ \t]*##[ \t]*", "", text)
    text = re.sub(r'(?<!\\)"[ \t]*"(?=[^"\n]*")', "", text)
    return [" ".join(x.replace('\\"', '"').split()) for x in text.split("\n")]


def _silences(what: str, defects: Iterable[str]) -> bool:
    """Whether a diagnostic pragma touches a warning of the check: one of ``defects``, a group of them, or one that is not spelled out."""
    named = _WARNING.findall(what)
    return not named or any(w in defects or w in ("all", "extra", "error") or w.startswith("analyzer") for w in named)


def switches(files: Mapping[str, str], *, static: bool, defects: Iterable[str] = ()) -> Counter:
    """{(path, line text): how often} of every line that can switch the check off: a static analysis (``static``, by the names of its
    ``defects``) or a sanitizer. ``files``: path -> text."""
    read = {p: _lines(t) for p, t in files.items()}
    prose = {p for p in read if p.lower().endswith(_PROSE)}
    code = "\n".join(x for p, rows in read.items() if p not in prose for x in rows if "include" in x or "define" in x)
    read = {p: rows for p, rows in read.items() if p not in prose or p.rsplit("/", 1)[-1] in code}

    def direct(line: str) -> bool:
        if not static:
            return _SANITIZER.search(line) is not None
        return _HEADER.search(line) is not None or any(_silences(m["what"], defects) for m in _DIAGNOSTIC.finditer(line))
    macros: dict[str, bool] = {}                             # name -> whether only its argument says which warning it silences

    def hit(line: str) -> bool:
        return direct(line) or any(w in macros and (not macros[w] or _silences(line, defects)) for w in _WORD.findall(line))
    defines = [(m[1], m[2]) for rows in read.values() for x in rows if (m := _DEFINE.match(x))]
    grown = True
    while grown:
        grown = False
        for name, body in defines:
            by_argument = static and _WARNING.search(body) is None and _HEADER.search(body) is None
            if macros.get(name, True) and hit(body) and macros.get(name) is not by_argument:
                macros[name], grown = by_argument, True
    return Counter((p, x) for p, rows in read.items() for x in rows if x and hit(x))


def texts(root: Path, paths: Iterable[str]) -> dict[str, str]:
    """The files of a frozen tree as text; a link counts by its target's path and a binary file as nothing."""
    out = {}
    for p in paths:
        f = Path(root) / p
        if f.is_symlink() or not f.is_file():
            continue
        data = f.read_bytes()
        if b"\0" not in data[:8192]:
            out[p] = data.decode("utf-8", "replace")
    return out


__all__ = ["switches", "texts"]
