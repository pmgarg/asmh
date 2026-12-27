"""The forms in which a candidate brings in outside code that are no package manifest the merge check knew (FR-RL-01; review 4, finding D-8).

:func:`new_outside_code` compares two trees, what the candidate started from and the candidate itself, and names every NEW OR CHANGED

* submodule: a gitlink (another repository's commit) or a line of ``.gitmodules``;
* manifest under a name written in another case (``Package.json``: read as package.json on a file system that ignores case), and the
  dependency, lock and package source files of ecosystems and tools the older list left out (:data:`MORE_FILES`, a folder of requirement
  lists);
* file of any name that such a declaration reads its dependencies from (:func:`_read_by_manifests`): the ``dynamic`` tables of a
  pyproject.toml, ``file:`` in a setup.cfg, a data file a setup.py names, ``-r`` and ``-c`` in a list or in a build file that calls pip;
* download of a CMake build: the FetchContent, ExternalProject, CPM, Hunter and Conan commands, ``file(DOWNLOAD)``, a build step that runs a
  downloader (also when the command stands in variables the tree sets, or is given to a function that runs it), ``cmake_language`` (it can run any of them), a call of a function or macro of the tree whose body does one of these, that
  body, and every statement that sets a variable one of them reads. CMake code in an argument (``install(CODE)``) or in a file that the
  build writes counts like code of the tree, and is refused when it cannot be taken apart.

What was there before and is the same is neither new nor changed, so a repository that downloads its test data keeps doing so and its
other CMake code can be changed. Whoever may merge it has no other rule to apply: any finding refuses the merge (fail closed), a CMake file
the reader cannot take apart included.

NOT detected: a download inside a script or program that the build runs (a setup.py, a build backend of the tree, a Makefile, a
Dockerfile and a CI file are programs too; of the last ones only ``pip -r`` is read), a command whose name CMake computes, an address in a
data file, a condition around a download that was already there, a variable set from outside the tree (the command line, the environment, the
output of a program), and outside code that was copied into the tree as source or as an archive. In every
verification run nothing of this can be fetched, because the sandboxes have no network and install admitted packages only: what is missed here
can reach who builds the merged repository later, never the verified product.

Time: every search is linear in the text, because the plane does nothing else while it runs (FR-11-3): no pattern looks for two words with
anything between them. The first word is found once, and the second from there on.

Trust: both trees are read from the control plane's repository by commit id. Every byte of them is the candidate's: data, only parsed."""
from __future__ import annotations

import configparser
import posixpath
import re
import tomllib
from collections import Counter, defaultdict
from itertools import product
from typing import Any, Callable, Iterable, Mapping, NamedTuple

from asmh.security.dep_controller import DEPS_FILE, FOREIGN_MANIFESTS, FOREIGN_RE, npm_file

GITLINK, LINK = "160000", "120000"
MAX_FILE = 1 << 20
MORE_FILES = frozenset({
    "package.swift", "package.resolved", "cartfile", "cartfile.resolved", "podfile.lock", "workspace", "workspace.bazel", "workspace.bzlmod",
    "module.bazel", "module.bazel.lock", "flake.nix", "flake.lock", "build.sbt", "settings.gradle", "settings.gradle.kts", "gradle.lockfile",
    "libs.versions.toml", "directory.packages.props", "directory.build.props", "nuget.config", "packages.lock.json", "paket.dependencies",
    "paket.lock", "rebar.config", "rebar.lock", "mix.lock", "pubspec.lock", "stack.yaml", "stack.yaml.lock", "cabal.project", "project.clj",
    "deps.edn", "go.work", "go.work.sum", "gems.rb", "gems.locked", "bower.json", "shard.yml", "shard.lock", "dub.json", "dub.sdl",
    "build.zig.zon", "vcpkg-configuration.json", "conan.lock", "pixi.toml", "pixi.lock", "uv.toml", "pip.conf", "pip.ini", "pylock.toml",
    "ivy.xml", "maven_install.json", "package.yaml", "package.yml", "package.json5", "xmake.lua"})
_LIST = r"(^|/)(requirements?|constraints?)(/([^/]+/)*[^/]+|[^/]*)\.(txt|in|pip|lock)\Z|[-_.](requirements?|constraints?)\.(txt|in|pip|lock)\Z"
_MORE_RE = re.compile(_LIST + r"|\.(gradle|gradle\.kts|bzl)\Z|\.(gemspec|podspec|wrap)\Z|(^|/)\.cargo/config(\.toml)?\Z|(^|/)\.mvn/(settings|extensions|maven)[^/]*\Z")
_READ = frozenset(FOREIGN_MANIFESTS) | {"pyproject.toml", DEPS_FILE}        # the names the controller and the diff check read
_OLD = frozenset(x.lower() for x in _READ)

_DOWNLOADS = re.compile(r"fetchcontent_\w+|externalproject_\w+|externaldata_\w+|cpm(add|find|declare)package|hunter_\w+|conan_\w+|vcpkg_\w+"
                        r"|cmake_language|ctest_update")
_RUNS = frozenset({"execute_process", "exec_program", "add_custom_command", "add_custom_target", "install", "add_test"})
_TOOL = re.compile(r"(?<![-\w])(curl|wget|aria2c|svn|hg|scp|rsync|invoke-webrequest|iwr|bitsadmin|certutil)\b"
                   r"|\b(urllib|urlretrieve|urlopen|downloadfile|downloadstring|requests\.get|http\.client)\b", re.I)
# a tool -> its command words that fetch, anywhere after it
_TOOL_WITH = ((re.compile(r"\bgit\w*\W", re.I), re.compile(r"\b(clone|fetch|pull|submodule|remote)\b", re.I)),
              (re.compile(r"(?<![-\w])(pip3?|pipx|uv|npm|npx|yarn|pnpm|cargo|go|gem|conan|vcpkg|apt|apt-get|brew)\b", re.I),
               re.compile(r"\b(install|add|get|download|sync|fetch|ci)\b", re.I)))
_URL = re.compile(r"\b(https?|ftp|git|ssh)://|\bgit@")
_SETS = frozenset({"set", "option", "cmake_dependent_option", "list", "string", "math", "foreach", "file", "get_filename_component", "separate_arguments",
                   "execute_process", "unset", "cmake_path", "cmake_parse_arguments", "find_program", "get_property", "load_cache"})
_REF = re.compile(r"\$(?:ENV|CACHE)?\{([\w.+/-]+)\}")
_TOKEN = re.compile(r"""\#\[(?P<c>=*)\[.*?\](?P=c)\] | \#[^\n]* | \[(?P<b>=*)\[.*?\](?P=b)\] | "(?:[^"\\]|\\.)*" | [()] | (?:[^\s()"\#\\]|\\.)+ | \s+""",
                    re.S | re.X)


_OPENS = re.compile(r"\#?\[(=*)\[")
_ESCAPE = re.compile(r"\\(.)", re.S)
_CODE = re.compile(r"\bfile\s*\(\s*[\"\[=]*DOWNLOAD\b|\b(" + _DOWNLOADS.pattern + r")\s*\(", re.I)      # CMake code in what a command prints
_NO_VALUE = frozenset({"file", "execute_process", "get_property", "load_cache", "math", "unset"})        # they set what is not in their arguments
_KEY = re.compile(r'"(\w+)"(?=\s*:\s*(?:(\{)|"([^"]+)"))')             # a key of a preset, and its text or the start of its object
_KEY_VALUE = re.compile(r'"value"\s*:\s*"([^"]+)"')
_FIRST = 9                                  # a name after so many arguments is given what all from there on say, not what follows it alone (a list of files is long)
VARIANTS = 32                               # so many texts of one argument are told apart; with more, all its parts are looked at together
_BY_PIP = re.compile(r"\s(?:-r|-c|--requirement|--constraint)[\s=]*[\"']?([^\s\"',;&|\]]+)|(\bpip3?\b)|\n")       # each in its line: _pip_lists
_IN_LIST = re.compile(r"^[^\S\n]*(?:-\s+)?[\"']?(?:--requirement|--constraint|-r|-c)[\s=]*[\"']?([^\s\"',#]+)", re.M)
_DATA_NAME = re.compile(r"[\"']([^\"'\n]*\.(?:txt|in|pip|lock|json|toml|ya?ml|cfg|ini))[\"']")


def _fetches(text: str) -> bool:
    """Whether a command runs a downloader."""
    return bool(_TOOL.search(text)) or any((m := tool.search(text)) and verb.search(text, m.end()) for tool, verb in _TOOL_WITH)


def _loads(name: str) -> bool:
    """Whether a CMake variable or property of this name holds files that are run as CMake code."""
    kind, _, rest = name.partition("_")
    return name in ("TEST_INCLUDE_FILE", "TEST_INCLUDE_FILES") or kind in ("CMAKE", "CPACK", "CTEST") and re.fullmatch(r"\w*", rest) is not None and (
        "INCLUDE" in rest or rest.endswith(("TOOLCHAIN_FILE", "_SCRIPT", "_SCRIPTS", "CONFIG_FILE")))


def _preset_files(body: str) -> list[str]:
    """What a presets file gives as a toolchain or an included file: the text of the key, or the "value" of its object."""
    out, end, value = [], 0, _KEY_VALUE.search(body)
    for m in _KEY.finditer(body):
        if m[1] != "toolchainFile" and not (m[1].startswith("CMAKE_") and ("INCLUDE" in m[1] or m[1].endswith("TOOLCHAIN_FILE"))):
            continue
        if m[3]:
            out.append(m[3])
            continue
        at = m.start(2)
        if end < at:                                     # both only ever move on, so the file is read once
            end = body.find("}", at) % (len(body) + 1)
        while value and value.start() < at:
            value = _KEY_VALUE.search(body, value.end())
        if value and value.start() < end:
            out.append(value[1])
    return out


def _pip_lists(text: str) -> Iterable[str]:
    """The files that a line gives to pip with -r or -c."""
    pip = False
    for m in _BY_PIP.finditer(text):
        if m[1] and pip:
            yield m[1]
        pip = bool(m[2] or m[1] and re.search(r"\bpip3?\b", m[1])) or pip and "\n" not in m[0]


class Entry(NamedTuple):
    mode: str
    oid: str


class _Call(NamedTuple):
    name: str                                # lower case, as CMake reads it
    args: tuple[str, ...]
    path: str

    @property
    def text(self) -> str:
        return f"{self.name}({' '.join(self.args)})"


def _calls(text: str, path: str) -> list[_Call]:
    """The command calls of a CMake file. ValueError: it cannot be taken apart."""
    out, at, depth, name, args, word = [], 0, 0, "", [], ""
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m is None:
            raise ValueError(f"unexpected {text[at:at + 20]!r}")
        t, at = m.group(), m.end()
        if (o := _OPENS.match(t)) and not (len(t) > len(o[0]) and t.endswith(f"]{o[1]}]")):         # an error of CMake too, and once is enough
            raise ValueError(f"{o[0]!r} is never closed")
        if t[0] == "#" or t.isspace():
            continue
        if depth == 0:
            if t == "(" and re.fullmatch(r"[A-Za-z_]\w*", word):
                depth, name, args, word = 1, word.lower(), [], ""
            elif word or t in "()":
                raise ValueError(f"no command call at {(word or t)[:40]!r}")
            else:
                word = t
            continue
        depth += (t == "(") - (t == ")")
        if depth == 0:
            out.append(_Call(name, tuple(args), path))
        else:
            args.append(t)
    if depth or word:
        raise ValueError("it ends inside a command call")
    return out


def _bare(arg: str) -> str:
    """What an argument says: without its quotes (a line may be continued inside them) or its brackets."""
    if m := re.fullmatch(r"\[(=*)\[\n?(.*)\]\1\]", arg, re.S):
        return m[2]
    return arg[1:-1].replace("\\\n", "") if len(arg) > 1 and arg[0] == arg[-1] == '"' else arg


def _value(arg: str) -> str:
    """The text a command gets for an argument. Nothing is an escape in brackets."""
    return _bare(arg) if arg.startswith("[") else _ESCAPE.sub(lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m[1], m[1]), _bare(arg))


def _variable(arg: str) -> str:
    return re.sub(r"\A(?:ENV|CACHE)\{(.*)\}\Z", r"\1", _bare(arg))


def _base(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _is_cmake(path: str) -> bool:
    n = path.rsplit("/", 1)[-1].lower()
    return n.startswith("cmakelists.txt") or n.endswith((".cmake", ".cmake.in"))


class _TooMuch(Exception):
    """The texts of an argument grow without bound."""


class _Tree:
    """The CMake code of one tree."""

    def __init__(self, files: Mapping[str, Entry], read: Callable[[Iterable[str]], Mapping[str, bytes]]) -> None:
        self.calls: list[_Call] = []
        self.unread: dict[str, str] = {}
        self.presets: list[str] = []
        self.inner: dict[int, list[_Call]] = {}         # id of a call -> the calls in the CMake code it holds or writes
        self.unclear: set[int] = set()                  # ids of the calls whose CMake code cannot be taken apart
        self.setters: dict[str, list[str]] = {}
        self.known: dict[str, list[str]] = {}
        todo, seen = {p for p in files if _is_cmake(p)}, set()
        if not todo:
            return
        presets = sorted(p for p in files if _base(p).lower() in ("cmakepresets.json", "cmakeuserpresets.json"))
        loaded = set()
        for body in self._text(presets, files, read).values():
            self.presets += [x.strip() for x in body.splitlines()]
            loaded |= {_base(x) for x in _preset_files(body)}
        while todo:                          # a file of any name can be loaded
            for path, body in self._text(sorted(todo), files, read).items():
                try:
                    self.calls += _calls(body, path)
                except ValueError as e:
                    self.unread[path] = str(e)
            seen |= todo
            self.calls.sort(key=lambda c: c.path)
            self._take_apart(loaded)
            loaded |= self._loaded(loaded)
            todo = {p for p in files if _base(p) in loaded} - seen
        self._take_apart(loaded)

    def _text(self, paths: Iterable[str], files: Mapping[str, Entry], read: Callable) -> dict[str, str]:
        regular = [p for p in paths if files[p].mode not in (LINK, GITLINK)]
        self.unread |= {p: "it is a link" for p in paths if p not in regular}
        got = read({files[p].oid for p in regular})
        out = {}
        for p in regular:
            data = got[files[p].oid]
            if len(data) > MAX_FILE:
                self.unread[p] = "it is too large"
            else:
                out[p] = data.decode("utf-8", "replace")
        return out

    # ---- what the variables of an argument can say
    def _parts(self, calls: Iterable[_Call]) -> Iterable[_Call]:
        for c in calls:
            yield c
            yield from self._parts(self.inner.get(id(c), ()))

    def _variables(self) -> None:
        """variable -> the texts that the statements of the tree give it, each alone and all of them put together"""
        single: dict[str, list[str]] = defaultdict(list)
        for c in self._parts(self.calls):
            if c.name in _SETS - _NO_VALUE:
                names, values = [_variable(a) for a in c.args], [_value(a) for a in c.args]
                names = names[:1] if c.name in ("set", "option", "foreach", "find_program") else names
                for i, v in enumerate(names[:_FIRST]):
                    if re.fullmatch(r"[\w.+/-]+", v):
                        rest = values[i + 1:]
                        single[v] += [" ".join(rest), "".join(rest), *(rest if c.name in ("foreach", "list") else ())]
                late = [" ".join(values[_FIRST:]), "".join(values[_FIRST:])]
                for v in dict.fromkeys(names[_FIRST:]):
                    if re.fullmatch(r"[\w.+/-]+", v):
                        single[v] += late
        self.known = {}
        self.setters = {v: list(dict.fromkeys([*x, "".join(x[1::2]), " ".join(x[::2])])) if len(x) > 2 else list(dict.fromkeys(x))
                        for v, x in single.items()}

    def _of(self, v: str) -> list[str]:
        if v not in self.known:
            self.known[v] = [""]                         # a variable that reads itself: its other texts are in the list too
            try:
                self.known[v] = self.texts_of(self.setters[v])
            except RecursionError:                       # variables that name each other, a thousand deep
                raise _TooMuch from None
        return self.known[v]

    def texts_of(self, texts: Iterable[str]) -> list[str]:
        """The texts with every variable the tree sets replaced by what it can say. _TooMuch: no end of them."""
        out: dict[str, None] = {}
        for text in texts:
            if text.count("${") > 2000:
                raise _TooMuch
            refs = [v for v in dict.fromkeys(_REF.findall(text)) if v in self.setters]
            ways = [self._of(v) for v in refs]
            n = 1
            for w in ways:
                n *= len(w)
            if n > VARIANTS or n * len(text) > MAX_FILE:
                ways = [[" ".join(w)] for w in ways]
            for pick in product(*ways):
                say = dict(zip(refs, pick))
                if len(text) + sum(text.count("{" + v + "}") * len(x) for v, x in say.items()) > MAX_FILE:
                    raise _TooMuch
                out[_REF.sub(lambda m: say.get(m[1], m[0]), text)] = None
        if len(out) > VARIANTS:
            whole = " ".join(out)
            if len(whole) > MAX_FILE:
                raise _TooMuch
            return [whole]
        return list(out)

    # ---- CMake code in arguments and in files the build writes
    def _take_apart(self, loaded: set[str]) -> None:
        self.inner, self.unclear = {}, set()
        self._variables()
        for _again in range(2):                          # what such code sets can stand in other such code
            self.inner, self.unclear = {}, set()
            level = self.calls
            for _depth in range(4):
                level = self._open(level, loaded)
            self.unclear |= {id(c) for c in level if self._held([c])}
            self._variables()

    @staticmethod
    def _held(calls: Iterable[_Call]) -> dict[tuple[str, str], list[tuple[_Call, str]]]:
        """(path, target) -> the calls that write CMake code there, and what; code that is run at once has a target of its own"""
        out: dict[tuple[str, str], list[tuple[_Call, str]]] = defaultdict(list)
        for n, c in enumerate(calls):
            says = [_value(a) for a in c.args]
            if c.name == "install":
                for i in (i for i, x in enumerate(says[:-1]) if x.upper() == "CODE"):
                    out[c.path, f"\0{n}.{i}"].append((c, says[i + 1]))
            elif c.name == "file" and says:
                mode = says[0].upper()
                if mode in ("WRITE", "APPEND", "TOUCH") and len(says) > 2:
                    out["", says[1]].append((c, "".join(says[2:])))
                elif mode in ("GENERATE", "CONFIGURE") and "OUTPUT" in says[:-1] and "CONTENT" in says[:-1]:
                    out["", says[says.index("OUTPUT") + 1]].append((c, says[says.index("CONTENT") + 1]))
        return out

    def _open(self, calls: list[_Call], loaded: set[str]) -> list[_Call]:
        got: list[_Call] = []
        for (_path, target), pieces in self._held(calls).items():
            try:
                names = {_base(x) for x in self.texts_of([target])}
                texts = self.texts_of(["".join(x for _c, x in pieces)])
            except _TooMuch:
                self.unclear |= {id(c) for c, _x in pieces}
                continue
            if not (target[:1] == "\0" or any(map(_is_cmake, names)) or names & loaded):
                if any(map(_CODE.search, texts)):
                    self.unclear |= {id(c) for c, _x in pieces}
                continue
            found, bad = [], []
            for x in texts:
                try:
                    found += _calls(x, pieces[0][0].path)
                except ValueError:
                    bad.append(x)
            if len(bad) == len(texts) or any(map(_CODE.search, bad)):
                self.unclear |= {id(c) for c, _x in pieces}
            for c, _x in pieces:
                self.inner[id(c)] = self.inner.get(id(c), []) + found
            got += found
        return got

    def _loaded(self, loaded: set[str]) -> set[str]:
        """The names of the files that are run as CMake code although their name does not say so."""
        out: set[str] = set()

        def add(args: Iterable[str]) -> None:
            try:
                out.update(_base(y) for x in self.texts_of(map(_value, args)) for y in re.split(r"[;\s]+", x))
            except _TooMuch:
                pass                                     # such a text is no name; the command that uses it is judged by itself
        for c in self._parts(self.calls):
            says = [_value(a) for a in c.args]
            if c.name == "include":
                add(c.args[:1])
            elif c.name == "configure_file" or c.name == "file" and says[:1] and says[0].upper() in ("RENAME", "COPY_FILE", "GENERATE", "CONFIGURE"):
                if any(_is_cmake(x) or _base(x) in loaded for x in says):
                    add(c.args)
            for i, x in enumerate(says):
                if x == "-P" or x == "SCRIPT" and c.name == "install":
                    add(c.args[i + 1:i + 2])
                elif _loads(x):
                    add(c.args[i + 1:])
                    break                                # what follows is in it
        return out - {""}

    # ---- what fetches
    def downloads(self) -> tuple[list[_Call], set[str]]:
        """(the commands that fetch, the calls of functions that do and the bodies of those functions; the variables they read)"""
        bodies: dict[str, list[_Call]] = {}
        params: dict[str, set[str]] = {}
        loose: list[_Call] = []

        def sort(calls: Iterable[_Call], out: list[_Call]) -> None:
            inside: list[str] = []
            for c in calls:
                if c.name in ("function", "macro") and c.args:
                    inside.append(_value(c.args[0]).lower())
                    params.setdefault(inside[-1], set()).update(map(_bare, c.args[1:]))
                (bodies.setdefault(inside[-1], []) if inside else out).append(c)
                if c.name in ("endfunction", "endmacro") and inside:
                    inside.pop()
        sort(self.calls, loose)
        for code in self.inner.values():
            sort(code, [])
        # function -> whether an address given to it can reach a command it runs (a test or an install step may be told one)
        runs: dict[str, bool] = {n: n not in ("add_test", "install") for n in _RUNS}
        givers: dict[str, set[str]] = defaultdict(set)              # command -> the functions that give it something of theirs
        for n, b in bodies.items():
            for c in b:
                if _REF.search(c.text):
                    givers[c.name].add(n)
        todo = list(runs)
        while todo:                          # each function comes up once, or twice when an address turns out to reach it
            name = todo.pop()
            for n in givers.get(name, ()):
                if runs.get(n) is None or runs[name] and not runs[n]:
                    runs[n] = runs.get(n, False) or runs[name]
                    todo.append(n)
        fetching: set[str] = set()
        alone: dict[int, bool] = {}

        def by_itself(c: _Call) -> bool:
            if _DOWNLOADS.fullmatch(c.name) or id(c) in self.unclear or \
                    c.name == "file" and c.args and (_value(c.args[0]).upper() == "DOWNLOAD" or "$" in c.args[0]):
                return True
            if c.name not in runs:
                return False
            try:
                texts = self.texts_of([" ".join(map(_value, c.args))])
            except _TooMuch:
                return True
            return any(_fetches(x) or _CODE.search(x) or runs[c.name] and _URL.search(x) for x in texts)

        def fetches(c: _Call) -> bool:
            if id(c) not in alone:
                alone[id(c)] = by_itself(c)
            return alone[id(c)] or c.name in fetching or any(map(fetches, self.inner.get(id(c), ())))
        callers: dict[str, set[str]] = defaultdict(set)
        for n, b in bodies.items():
            for c in self._parts(b):
                callers[c.name].add(n)
        todo = [n for n, b in bodies.items() if any(map(fetches, b))]
        while todo:
            if (n := todo.pop()) not in fetching:
                fetching.add(n)
                todo += callers.get(n, ())
        found = [c for c in loose if fetches(c)] + [c for n in sorted(fetching) for c in bodies[n]]
        read = {v for c in loose if fetches(c) for a in c.args for v in _REF.findall(a)} | \
            {v for n in fetching for c in bodies[n] for a in c.args for v in _REF.findall(a) if v not in params[n]}
        return found, read

    def settings(self, found: list[_Call], read: set[str]) -> list[str]:
        """The other statements that set a variable of ``read``, or one that such a statement reads, in order."""
        mine, read = {id(c) for c in found}, set(read)
        got: dict[int, str] = {}
        sets = [(i, c, {_variable(a) for x in self._parts([c]) if x.name in _SETS for a in x.args}) for i, c in enumerate(self.calls)
                if id(c) not in mine]
        by: dict[str, list[tuple[int, _Call]]] = defaultdict(list)
        for i, c, names in sets:
            for v in names:
                by[v].append((i, c))
        todo = list(read)
        while todo:                          # a variable set from another variable
            for i, c in by.pop(todo.pop(), ()):
                if i not in got:
                    got[i] = c.text
                    more = {v for a in c.args for v in _REF.findall(a)} - read
                    read |= more
                    todo += more
        return [x for _i, x in sorted(got.items())] + [x for x in self.presets if not read.isdisjoint(x.split('"')[1:-1]) or "FETCHCONTENT_" in x]


def _strings(x: Any, key: str = "") -> Iterable[tuple[str, str]]:
    """(the keys that lead there, the string) of every string in a parsed document"""
    if isinstance(x, str):
        yield key, x
    for k, v in x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ():
        yield from _strings(v, f"{key}.{k}")


def _names_in(kind: str, text: str) -> Iterable[str]:
    """The files that a dependency declaration reads dependencies from. ``kind``: its name in lower case."""
    if kind == "pyproject.toml":
        try:
            doc = tomllib.loads(text)
        except ValueError:
            return                                       # no tool can read it either; when it is changed it is named itself
        for key, x in _strings(doc.get("tool")):
            if re.search(r"depend|require", key, re.I):
                yield from (x, *re.split(r"[,\s]+", x))
    elif kind == "setup.cfg":
        cfg = configparser.RawConfigParser(strict=False, allow_no_value=True)
        try:
            cfg.read_string(text)
        except configparser.Error:
            return
        for sec in cfg.sections():
            for key, x in cfg.items(sec):
                if x and "file:" in x and re.search(r"require", f"{sec}.{key}", re.I):
                    yield from re.split(r"[,\s]+", x.replace("file:", " "))
    elif kind == "setup.py":
        yield from (x for x in _DATA_NAME.findall(text) if not re.match(r"(readme|license|changelog|changes|news|authors|version)\b", _base(x), re.I))
    elif kind == "list":
        yield from _IN_LIST.findall(text)
    if kind != "list":
        yield from _pip_lists(text)
        if re.match(r"(environment|conda|tox)", kind):
            yield from _IN_LIST.findall(text)


_PIP_FILES = re.compile(r"(docker|container|make|just)file\b.*|.*\.(dockerfile|mk)|(environment|conda)[^/]*\.ya?ml|tox\.ini|noxfile\.py|\.readthedocs\.ya?ml"
                        r"|pyproject\.toml|setup\.(cfg|py)")


def _read_by_manifests(files: Mapping[str, Entry], read: Callable[[Iterable[str]], Mapping[str, bytes]]) -> dict[str, str]:
    """{file: the declaration that takes dependencies from it}, over any number of steps and through links"""
    lower = {p.lower(): p for p in files}
    todo = {p: "list" if re.search(_LIST, p.lower()) else _base(p).lower() for p in files
            if re.search(_LIST, p.lower()) or _PIP_FILES.fullmatch(_base(p).lower())}
    out: dict[str, str] = {}
    seen: set[str] = set()
    while todo:
        seen |= set(todo)
        got = read({files[p].oid for p in todo if files[p].mode != GITLINK})
        more: dict[str, str] = {}
        for p, kind in todo.items():
            if files[p].mode == GITLINK:
                continue
            text = got[files[p].oid][:MAX_FILE].decode("utf-8", "replace")
            link = files[p].mode == LINK
            for name in (text,) if link else _names_in(kind, text):
                # a tool looks beside the declaration or where it was started: at the top of the tree
                for where in (posixpath.dirname(p), ""):
                    q = lower.get(posixpath.normpath(posixpath.join(where, name.strip())).lower())
                    if q and q != p:
                        out.setdefault(q, p)
                        if q not in seen:
                            more[q] = kind if link else "list"
        todo = more
    return out


def new_outside_code(before: Mapping[str, Entry], after: Mapping[str, Entry], read: Callable[[Iterable[str]], Mapping[str, bytes]]) -> list[str]:
    """Why the tree ``after`` brings in outside code that ``before`` did not (module doc). ``read(object ids)`` -> their bytes."""
    out = []
    changed = sorted(p for p, e in after.items() if before.get(p) != e)
    lists = _read_by_manifests(after, read) if changed else {}
    for p in changed:
        name = p.rsplit("/", 1)[-1]
        if after[p].mode == GITLINK:
            out.append(f"{p}: a submodule (commit {after[p].oid[:12]} of another repository) that is new or changed")
        elif name.lower() == ".gitmodules":
            old = _lines(read, before.get(p))
            if after[p].mode == LINK or _lines(read, after[p]) - old:
                out.append(f"{p}: names a submodule that is new or changed")
        elif name.lower() in _OLD and name not in _READ or FOREIGN_RE.search(name.lower()) and not FOREIGN_RE.search(name):
            out.append(f"{p}: a dependency manifest under a name in another case")
        elif name.lower() in MORE_FILES or _MORE_RE.search(p.lower()) or npm_file(p) and name not in FOREIGN_MANIFESTS:
            out.append(f"{p}: declares dependencies, or where they come from, for a tool the controller does not mediate")
        elif name not in _READ and not FOREIGN_RE.search(name) and p in lists:
            out.append(f"{p}: {lists[p]} takes dependencies from it")
    if not changed and len(after) == len(before):
        return out
    old, new = _Tree(before, read), _Tree(after, read)
    out += [f"{p}: a CMake file that cannot be read ({why})" for p, why in sorted(new.unread.items()) if before.get(p) != after[p]]
    (was, _), (now, reads) = old.downloads(), new.downloads()
    left = Counter(c.text for c in was)
    for c in now:
        if left[c.text]:
            left[c.text] -= 1
        else:
            out.append(f"{c.path}: a download of the build that is new or changed: {c.text[:160]}")
    first, second = (t.settings(d, reads) for t, d in ((old, was), (new, now)))
    if now and first != second:
        one, two = set(first), set(second)
        diff = [x for x in second if x not in one] + [x for x in first if x not in two] + ["the order of its statements"]
        out.append(f"what a download of the CMake build reads is set in another way: {diff[0][:160]}")
    return out


def candidate_outside_code(host: Any, target: str, candidate: str) -> list[str]:
    """:func:`new_outside_code` of what ``candidate`` changed since its merge base with ``target`` (what a merge would bring in)."""
    def files(commit: str) -> dict[str, Entry]:
        return {p: Entry(*e) for p, e in host.entries(commit).items()}
    return new_outside_code(files(host.merge_base(target, candidate)), files(candidate), host.blobs)


def _lines(read: Callable, e: Entry | None) -> set[str]:
    if e is None or e.mode in (LINK, GITLINK):
        return set()
    return {x.strip() for x in read({e.oid})[e.oid].decode("utf-8", "replace").splitlines()} - {""}


__all__ = ["Entry", "MORE_FILES", "candidate_outside_code", "new_outside_code"]
