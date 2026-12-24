"""The forms in which a candidate brings in outside code that are no package manifest the merge check knew (FR-RL-01; review 4, finding D-8).

:func:`new_outside_code` compares two trees, what the candidate started from and the candidate itself, and names every NEW OR CHANGED

* submodule: a gitlink (another repository's commit) or a line of ``.gitmodules``;
* manifest under a name written in another case (``Package.json``: read as package.json on a file system that ignores case), and the
  dependency, lock and package source files of ecosystems and tools the older list left out (:data:`MORE_FILES`);
* download of a CMake build: the FetchContent, ExternalProject, CPM, Hunter and Conan commands, ``file(DOWNLOAD)``, a build step that runs a
  downloader, ``cmake_language`` (it can run any of them), a call of a function or macro of the tree whose body does one of these, that
  body, and every statement that sets a variable one of them reads.

What was there before and is the same is neither new nor changed, so a repository that downloads its test data keeps doing so and its
other CMake code can be changed. Whoever may merge it has no other rule to apply: any finding refuses the merge (fail closed), a CMake file
the reader cannot take apart included.

NOT detected: a download inside a script or program that the build runs, a command whose name CMake computes, an address in a data
file, a condition around a download that was already there, and a variable set from outside the tree (the command line, the environment). In every verification run nothing of this can be
fetched, because the sandboxes have no network and install admitted packages only: what is missed here can reach who builds the merged
repository later, never the verified product.

Trust: both trees are read from the control plane's repository by commit id. Every byte of them is the candidate's: data, only parsed."""
from __future__ import annotations

import re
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
    "ivy.xml", "maven_install.json"})
_MORE_RE = re.compile(r"\.(gemspec|podspec|wrap)\Z|(^|/)\.cargo/config(\.toml)?\Z|(^|/)\.mvn/(settings|extensions|maven)[^/]*\Z")
_READ = frozenset(FOREIGN_MANIFESTS) | {"pyproject.toml", DEPS_FILE}        # the names the controller and the diff check read
_OLD = frozenset(x.lower() for x in _READ)

_DOWNLOADS = re.compile(r"fetchcontent_\w+|externalproject_\w+|externaldata_\w+|cpm(add|find|declare)package|hunter_\w+|conan_\w+|vcpkg_\w+"
                        r"|cmake_language")
_RUNS = frozenset({"execute_process", "exec_program", "add_custom_command", "add_custom_target", "install", "add_test"})
_TOOL = re.compile(r"(?<![-\w])(curl|wget|aria2c|svn|hg)\b|\bgit\w*\W.*\b(clone|fetch|pull|submodule|remote)\b"
                   r"|(?<![-\w])(pip3?|pipx|uv|npm|npx|yarn|pnpm|cargo|go|gem|conan|vcpkg|apt|apt-get|brew)\b.*\b(install|add|get|download|sync|fetch|ci)\b", re.I | re.S)
_URL = re.compile(r"\b(https?|ftp|git|ssh)://|\bgit@")
_SETS = frozenset({"set", "option", "cmake_dependent_option", "list", "string", "math", "foreach", "file", "get_filename_component", "separate_arguments",
                   "execute_process", "unset", "cmake_path", "cmake_parse_arguments", "find_program", "get_property", "load_cache"})
_REF = re.compile(r"\$(?:ENV|CACHE)?\{([\w.+/-]+)\}")
_TOKEN = re.compile(r"""\#\[(?P<c>=*)\[.*?\](?P=c)\] | \#[^\n]* | \[(?P<b>=*)\[.*?\](?P=b)\] | "(?:[^"\\]|\\.)*" | [()] | (?:[^\s()"\#\\]|\\.)+ | \s+""",
                    re.S | re.X)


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
    return arg[1:-1] if len(arg) > 1 and arg[0] == arg[-1] == '"' else arg


def _is_cmake(path: str) -> bool:
    n = path.rsplit("/", 1)[-1].lower()
    return n.startswith("cmakelists.txt") or n.endswith((".cmake", ".cmake.in"))


class _Tree:
    """The CMake code of one tree."""

    def __init__(self, files: Mapping[str, Entry], read: Callable[[Iterable[str]], Mapping[str, bytes]]) -> None:
        self.calls: list[_Call] = []
        self.unread: dict[str, str] = {}
        self.presets: list[str] = []
        todo, seen = {p for p in files if _is_cmake(p)}, set()
        if not todo:
            return
        presets = sorted(p for p in files if p.rsplit("/", 1)[-1].lower() in ("cmakepresets.json", "cmakeuserpresets.json"))
        for body in self._text(presets, files, read).values():
            self.presets += [x.strip() for x in body.splitlines()]
        while todo:                          # include() takes a file of any name
            for path, body in self._text(sorted(todo), files, read).items():
                try:
                    self.calls += _calls(body, path)
                except ValueError as e:
                    self.unread[path] = str(e)
            seen |= todo
            names = {_bare(c.args[0]).rsplit("/", 1)[-1] for c in self.calls if c.name == "include" and c.args}
            todo = {p for p in files if p.rsplit("/", 1)[-1] in names} - seen
        self.calls.sort(key=lambda c: c.path)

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

    def downloads(self) -> tuple[list[_Call], set[str]]:
        """(the commands that fetch, the calls of functions that do and the bodies of those functions; the variables they read)"""
        bodies: dict[str, list[_Call]] = {}
        params: dict[str, set[str]] = {}
        loose: list[_Call] = []
        inside: list[str] = []
        for c in self.calls:
            if c.name in ("function", "macro") and c.args:
                inside.append(_bare(c.args[0]).lower())
                params.setdefault(inside[-1], set()).update(map(_bare, c.args[1:]))
            if inside:
                bodies.setdefault(inside[-1], []).append(c)
            else:
                loose.append(c)
            if c.name in ("endfunction", "endmacro") and inside:
                inside.pop()
        fetching: set[str] = set()

        def fetches(c: _Call) -> bool:
            return bool(c.name in fetching or _DOWNLOADS.fullmatch(c.name)
                        or c.name == "file" and c.args and (_bare(c.args[0]).upper() == "DOWNLOAD" or "$" in c.args[0])
                        or c.name in _RUNS and _TOOL.search(" ".join(map(_bare, c.args)))
                        or c.name in _RUNS - {"add_test", "install"} and _URL.search(" ".join(c.args)))
        while new := {n for n, b in bodies.items() if n not in fetching and any(map(fetches, b))}:
            fetching |= new
        found = [c for c in loose if fetches(c)] + [c for n in sorted(fetching) for c in bodies[n]]
        read = {v for c in loose if fetches(c) for a in c.args for v in _REF.findall(a)} | \
            {v for n in fetching for c in bodies[n] for a in c.args for v in _REF.findall(a) if v not in params[n]}
        return found, read

    def settings(self, found: list[_Call], read: set[str]) -> list[str]:
        """The other statements that set a variable of ``read``, or one that such a statement reads, in order."""
        mine, read = {id(c) for c in found}, set(read)
        got: dict[int, str] = {}
        grew = True
        while grew:                          # a variable set from another variable
            grew = False
            for i, c in enumerate(self.calls):
                if i not in got and id(c) not in mine and c.name in _SETS and not read.isdisjoint(map(_bare, c.args)):
                    got[i], grew = c.text, True
                    read |= {v for a in c.args for v in _REF.findall(a)}
        return [x for _i, x in sorted(got.items())] + [x for x in self.presets if any(f'"{v}"' in x for v in read) or "FETCHCONTENT_" in x]


def new_outside_code(before: Mapping[str, Entry], after: Mapping[str, Entry], read: Callable[[Iterable[str]], Mapping[str, bytes]]) -> list[str]:
    """Why the tree ``after`` brings in outside code that ``before`` did not (module doc). ``read(object ids)`` -> their bytes."""
    out = []
    changed = sorted(p for p, e in after.items() if before.get(p) != e)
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
    if not changed and len(after) == len(before):
        return out
    old, new = _Tree(before, read), _Tree(after, read)
    out += [f"{p}: a CMake file that cannot be read ({why})" for p, why in sorted(new.unread.items()) if before.get(p) != after[p]]
    (was, _), (now, reads) = old.downloads(), new.downloads()
    left = [c.text for c in was]
    for c in now:
        if c.text in left:
            left.remove(c.text)
        else:
            out.append(f"{c.path}: a download of the build that is new or changed: {c.text[:160]}")
    first, second = (t.settings(d, reads) for t, d in ((old, was), (new, now)))
    if now and first != second:
        diff = [x for x in second if x not in first] + [x for x in first if x not in second] + ["the order of its statements"]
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
