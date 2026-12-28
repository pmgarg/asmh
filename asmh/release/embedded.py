"""Programs that stand inside another file of a release (SEC-1, CR-0132 point 5). `inside(kind, name, data)` takes them out, so that the analyser of
their language reads them as it reads a file; what nobody here can take out or read is said in `open`, and an open scan is no PASS.

Taken out: the scripts, event handlers and script addresses of markup that a Python program holds as text; the event handlers of a page; a Python
program that a Python program starts from a text. Open: a program or an archive under the name of a data file; a document or a picture that can run something; a
recipe (makefile, dockerfile); a script that a package manager runs by itself; a program of any language inside a shell script or inside a
command of the runtime manifest; a data base script that starts something."""
from __future__ import annotations

import ast
import json
import re
import zipfile
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Mapping, Sequence

# how a file begins that a computer runs, or that holds other files
PROGRAMS = (b"\x7fELF", b"MZ", b"\0asm", b"dex\n", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"!<arch>\n")
ARCHIVES = (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x04\x22\x4d\x18")
RECIPES = re.compile(r"(makefile|gnumakefile|dockerfile|containerfile)(\..*)?|.*\.(mk|dockerfile)", re.I)
RUNS_PDF = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|AA|EmbeddedFiles?|RichMedia|XFA|ObjStm|Encrypt)\b")
RUNS_SVG = re.compile(rb"<\s*(\w+:)?(script|foreignObject|handler)\b|\son\w+\s*=|javascript\s*:|<!ENTITY", re.I)
RUNS_SQL = re.compile(rb"\b(load_extension|xp_cmdshell|sys_exec|dblink)\b|\bprogram\s+'|\blanguage\s+\W?(plpython|plperl|pltcl|c\b)|\binto\s+(out|dump)file\b", re.I)
BY_ITSELF = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")          # npm runs them when it installs
SPEAKS = r"(?:python|pypy|node|deno|bun|perl|ruby|php|lua|Rscript|osascript|pwsh|bash|dash|zsh|ksh|busybox|sh)[\d.]*"
INTERPRETER = re.compile(rf"(?:.*/)?{SPEAKS}")
TAKES_TEXT = re.compile(r"-[A-Za-z]*[ceEpr]|--(?:eval|print|command)(?:=.*)?|eval|-")
# in a shell script: an interpreter with a program as its argument, or one that reads its program from what stands before or after it
IN_SHELL = (re.compile(rf"(?:^|[\s;|&(`'\"/]){SPEAKS}(?:\s+-[\w=-]+){{0,6}}\s+(?:-[A-Za-z]*[ceEpr]|--eval|--command|-)(?=\s|$|[=;'\"])"),
            re.compile(rf"\|\s*(?:sudo\s+|exec\s+|env\s+)?(?:\S{{0,200}}/)?{SPEAKS}\s*(?:-\w*\s*)?(?:$|[;|&)])"),
            re.compile(rf"(?:^|[\s;|&(/]){SPEAKS}[^|;&\n]{{0,400}}<<"), re.compile(r"(?:^|[\s;|&(`])eval(?=\s)"), re.compile(r"\bsystem\s*\("))
MARKUP = re.compile(r"<\s*script\b|<[a-z][^<>]{0,2000}\son[a-z]+\s*=|javascript\s*:", re.I)
DEPTH = 4                                      # programs inside programs
HOLE = "0"                                     # where a program puts a value into its text


class _Page(HTMLParser):
    """The programs of a piece of markup, each with its line."""

    def __init__(self, scripts: bool):
        super().__init__(convert_charrefs=True)
        self.scripts, self.found, self.odd, self._in = scripts, list[str](), list[str](), None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for k, v in attrs:
            if k.startswith("on") and v:
                self.found.append(f"function on(event) {{\n{v}\n}}\n")
            elif k == "srcdoc":
                self.odd.append("a page inside an attribute (srcdoc)")
            elif self.scripts and v and re.match(r"\s*javascript\s*:", v, re.I):
                self.found.append(f"function on(event) {{\n{v.partition(':')[2]}\n}}\n")
        if tag == "script" and self.scripts:
            kind = (dict(attrs).get("type") or "").lower()
            self._in = [] if not kind or "javascript" in kind or kind in ("module", "text/babel") else None

    handle_startendtag = handle_starttag

    def handle_data(self, data: str) -> None:
        if self._in is not None:
            self._in.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in is not None:
            self.found.append("".join(self._in))
            self._in = None


def _markup(text: str, *, scripts: bool) -> tuple[list[str], list[str]]:
    page = _Page(scripts)
    page.feed(text)
    page.close()
    if page._in is not None:
        page.odd.append("a script that does not end")
    return page.found, page.odd


def _texts(tree: ast.AST) -> Iterator[tuple[int, str]]:
    """(line, text) of every text in a Python program; one with values in it stands with `HOLE` in their places."""
    inner = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in ast.walk(n) if v is not n}
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            yield n.lineno, "".join(str(v.value) if isinstance(v, ast.Constant) else HOLE for v in n.values)
        elif isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and id(n) not in inner:
            yield n.lineno, n.value if isinstance(n.value, str) else n.value.decode("utf-8", "replace")


def _started(tree: ast.AST) -> Iterator[tuple[int, str, ast.expr | None]]:
    """(line, interpreter, its program) of every command in a Python program that hands an interpreter a program as text."""
    for n in ast.walk(tree):
        words = n.elts if isinstance(n, (ast.List, ast.Tuple)) else n.args if isinstance(n, ast.Call) else ()
        for i, (who, how) in enumerate(zip(words, words[1:])):
            said = who.value if isinstance(who, ast.Constant) else "python" if isinstance(who, ast.Attribute) and who.attr == "executable" else None
            if isinstance(said, str) and INTERPRETER.fullmatch(said):
                rest = words[i + 1:]
                at = next((k for k, w in enumerate(rest) if isinstance(w, ast.Constant) and isinstance(w.value, str) and TAKES_TEXT.fullmatch(w.value)), None)
                if at is not None and all(isinstance(w, ast.Constant) and str(w.value).startswith("-") for w in rest[:at]):
                    yield n.lineno, said, rest[at + 1] if at + 1 < len(rest) else None


def _python(data: bytes) -> tuple[list[tuple[str, str, str]], list[str]]:
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], []                                           # the analyser of Python says that it cannot read the file
    parts, open_ = [], []
    for line, text in _texts(tree):
        if MARKUP.search(text):
            found, odd = _markup(text, scripts=True)
            parts += [("script", ".js", f) for f in found]
            open_ += [f"line {line}: {o}" for o in odd]
    for line, who, program in _started(tree):
        if "python" in who and isinstance(program, ast.Constant) and isinstance(program.value, str):
            parts.append(("python", ".py", program.value))
        else:
            open_.append(f"line {line}: a program for {who} inside a text")
    return parts, open_


def _shell(data: bytes) -> list[str]:
    text = data.decode("utf-8", "replace").replace("\\\n", " ")
    lines = [(n, x) for n, x in enumerate(text.splitlines(), 1) if not x.lstrip().startswith("#")]
    return [f"line {n}: a program inside the script" for n, x in lines if any(p.search(x[:20_000]) for p in IN_SHELL) or len(x) > 20_000]


def _data(path: Path, name: str, data: bytes) -> list[str]:
    low, suffix = PurePosixPath(name).name.lower(), path.suffix.lower()
    if data.startswith(PROGRAMS):
        return ["a program under the name of a data file"]
    if data.startswith(ARCHIVES) or data[257:262] == b"ustar" or zipfile.is_zipfile(path):
        return ["an archive under the name of a data file"]
    if RECIPES.fullmatch(low):
        return ["a recipe that runs commands"]
    if suffix == ".pdf" and RUNS_PDF.search(data):
        return ["a document that can run something, or that hides what it holds"]
    if suffix == ".svg" and RUNS_SVG.search(data):
        return ["a picture that runs something"]
    if suffix == ".sql" and RUNS_SQL.search(data):
        return ["a data base script that starts something"]
    if low == "package.json":
        try:
            scripts = json.loads(data).get("scripts") or {}
            own = sorted(k for k in BY_ITSELF if scripts.get(k))
        except (ValueError, AttributeError, RecursionError):
            return ["it says nothing that can be read"]
        return [f"a package manager runs its {', '.join(own)} by itself"] if own else []
    return []


def inside(kind: str, path: Path, name: str, data: bytes) -> tuple[list[tuple[str, str, bytes]], list[str]]:
    """([(kind, suffix, program)] to analyse as files of their own, what stays without an answer) of one file of the release."""
    if kind == "python":
        parts, open_ = _python(data)
        return [(k, s, t.encode("utf-8", "replace")) for k, s, t in parts], open_
    if kind == "script" and path.suffix.lower() in (".html", ".htm"):
        parts, open_ = _markup(data.decode("utf-8", "replace"), scripts=False)                   # the analyser reads the scripts of a page itself
        return [("script", ".js", t.encode("utf-8", "replace")) for t in parts], open_
    if kind == "shell":
        return [], _shell(data)
    return [], _data(path, name, data) if kind == "data" else []


def unfolded(kind: str, path: Path, name: str, data: bytes) -> tuple[list[tuple[str, str, bytes]], list[str]]:
    """`inside`, and the programs inside those programs."""
    parts, open_ = inside(kind, path, name, data)
    at, layer = 0, len(parts)
    for _deeper in range(DEPTH):
        for language, ending, program in parts[at:layer]:
            more, unread = inside(language, Path("x" + ending), name, program)
            parts += more
            open_ += unread
        at, layer = layer, len(parts)
    if at < layer:
        open_.append("programs inside programs, deeper than anybody here looks")
    return parts, open_


def commands(runtime: Mapping[str, Any]) -> list[str]:
    """What the runtime manifest itself starts with a program inside a command."""
    out = []
    for what in ("build", "startup"):
        words: Sequence[str] = [str(w) for w in (runtime.get(what) or {}).get("command") or []]
        if any(INTERPRETER.fullmatch(a) and TAKES_TEXT.fullmatch(b) for i, a in enumerate(words) for b in words[i + 1:i + 6]):
            out.append(f"the {what} command holds a program of its own")
    return out


__all__ = ["commands", "inside", "unfolded"]
