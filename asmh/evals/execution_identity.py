"""Execution identity of a harness process: what actually runs, not only what HEAD names (checkpoint 21 re-review
CP21-04, parent CP20-05).

A persistent development trial, the real-model smoke and the qualification producer bind their evidence to the
harness commit and tree. ``git status --untracked-files=no`` (the checkpoint 20 identity) saw only tracked files: an
untracked or ignored Python file, ``.pth``, ``sitecustomize``, ``conftest.py``, extension module, planted bytecode or
config could be imported or loaded while the identity still named a clean commit. Here the identity is the checkout
AS IT IS ON DISK and the interpreter that runs it:

* checkout (``checkout_identity``): the HEAD commit object is hashed to its id (a replaced or edited object is
  refused), its tree is listed and EVERY listed path is hashed from the working tree as git hashes it (content, mode,
  symlink target), and the tree object is recomputed from those hashes: ``dirty`` is True unless the working tree
  hashes to exactly the commit's tree (an index trick such as ``--assume-unchanged`` or ``--skip-worktree``, a clean
  filter or an fsmonitor hook cannot hide a change: git's index and status are never consulted). Then the whole
  directory is walked (not ``git ls-files --others``, which ``.git/info/exclude`` could blind): every file that is not
  a tracked path is an UNEXPECTED input, whether untracked or ignored, except (a) the running interpreter's own
  environment when it lies in the checkout (``.venv``: bound by the interpreter identity instead), (b) ``__pycache__``
  bytecode of a tracked source that either compiles to exactly its code (plain, optimised or pytest
  assertion-rewritten) or that the loader would never read (a stale header: it compiles the source instead) and
  (c) the explicitly permitted OUTPUT locations ``PERMITTED_OUTPUTS``, which must hold no executable or importable
  file (code suffixes, config names, executable bit, symlink) and are never importable (dot-named or data files) and
  never on ``sys.path`` (checked by the interpreter identity);
* interpreter (``interpreter_identity``): the real executable and its SHA-256, the version and bytecode tag, a digest
  of the environment prefix (a venv: its whole tree but bytecode caches; ``pyvenv.cfg``, ``.pth`` files and every
  installed distribution included) and of the standard library; and its UNEXPECTED inputs: a ``sys.path`` entry
  outside the checkout's tracked directories, the environment's site directories and the standard library (an
  editable install of another checkout, ``PYTHONPATH``, a user site, an output directory), a loaded module whose file
  is not a tracked checkout path, the environment or the standard library (or is sourceless bytecode), loaded
  bytecode that is not exactly its source's code, and set loader variables (``LOADER_ENV``: ``LD_PRELOAD``,
  ``PYTHONSTARTUP``, ``PYTEST_ADDOPTS``, ``PYTEST_PLUGINS``, and since cold review 1 C1-03 ``PYTHONPATH``,
  ``PYTHONPYCACHEPREFIX``...: read from os.environ, so an isolated-mode check still refuses what later steps honour);
  and (cold review 1 C1-07) the environment VERIFIED at start, not only digested (``environment_problems``): every
  file of its site directories is a file of an installed distribution of the checkout's uv.lock whose RECORD lists it
  with that hash, or bytecode of such a source, or the reviewed venv seeder; the only start-up files accepted are this
  checkout's editable-install ``.pth`` and the seeder's; since checkpoint 23 (CP22-02) every such file must ALSO be,
  byte for byte, a file of the wheel the uv.lock pins by SHA-256 (asmh.evals.trusted_manifest: the expected manifest
  comes from the hash-verified wheel archive, never from the RECORD of the environment being checked; a missing
  file, a second distribution and anything of the venv prefix outside its documented footprint are refused), and
  the workflow gate runs ``-I -S`` (tools/execution_gate.py) so none of the environment's start-up code runs first;
* the interpreter against its REVIEWED PIN (CP23 full review F-EVALS-02; ``_pin_problems``,
  asmh.evals.interpreter_pin): the real executable must be one ``governance/interpreter-pin.txt`` (protected,
  owner-reviewed, produced from the release archive or Debian package database) names, with that version, bytecode
  tag and base prefix, the standard library inside the pinned roots and the installation byte for byte the pinned
  manifest. ``executable_sha256``/``stdlib_sha256`` are the interpreter's own measurement, recorded for resume
  comparison only: before, they were required only to be non-empty, so an interpreter vouched for itself. The
  workflow gate checks the pin with built-ins before any other import (tools/execution_gate.py) and the workflow step
  ``tools/verify_interpreter_pin.sh`` before Python starts (the root of trust: see interpreter_pin's bootstrap limit);
* trust (``problems``): an identity is trustworthy only when the checkout is clean (``dirty`` False) and both
  UNEXPECTED lists are empty, the interpreter carries a pin verdict, and no runtime value is null.
  ``asmh.evals.trial_resume`` refuses to begin or resume a trial without it (the kept record's identity and this
  process's), before any carried state is loaded or any model is called; the paid entry points check it before they compose anything paid (``require_trusted``) and then send
  every later import's bytecode to a fresh private cache (``isolate_bytecode``), so a ``__pycache__`` file planted
  after the check is never read.

Development evidence plumbing only: it decides nothing about qualification.
"""
from __future__ import annotations

import ast
import base64
import csv
import fnmatch
import hashlib
import importlib.util
import marshal
import os
import re
import stat
import subprocess
import sys
import sysconfig
import tempfile
import types
from pathlib import Path
from typing import Any, Iterable, Mapping

EXECUTION_FORMAT = "asmh-execution-identity/1"
INTERPRETER_FORMAT = "asmh-interpreter-identity/1"
# the only untracked locations a trusted checkout may hold (relative to its root; fnmatch on the whole path): data a
# test run writes. Never importable (dot-named directories, data files) and checked to hold no code
PERMITTED_OUTPUTS = (".pytest_cache", ".hypothesis", ".import_linter_cache", ".mypy_cache", ".ruff_cache",
                     "test-results.xml", "validator*.json", "validator*.md")
CODE_SUFFIXES = frozenset({".py", ".pyc", ".pyo", ".pyd", ".pyw", ".pyz", ".pyi", ".so", ".dylib", ".pth", ".whl",
                           ".egg", ".zip", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ini", ".cfg", ".toml", ".egg-link"})
CODE_NAMES = frozenset({"conftest.py", "sitecustomize.py", "usercustomize.py", "pytest.ini", "tox.ini", "setup.cfg",
                        "pyproject.toml", "__init__.py", "pyvenv.cfg"})
# loader and test-runner variables that load code or configuration from outside the identity, or change which code
# runs. Checked in os.environ even when the check itself runs isolated (-I ignores them, the later steps of a workflow
# without -I do not; cold review 1 C1-03): PYTHONPATH (a sitecustomize or a shadowing module), PYTHONPYCACHEPREFIX
# (bytecode read from elsewhere; only this process's own isolate_bytecode cache is accepted), PYTHONBREAKPOINT and
# PYTHONWARNINGS (import a module by name), PYTHONOPTIMIZE (strips assertions, reads other bytecode). Variables that
# only REMOVE an input (PYTHONSAFEPATH, PYTHONNOUSERSITE, PYTHONDONTWRITEBYTECODE) are not refused.
LOADER_ENV = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE",
              "PYTHONEXECUTABLE", "PYTHONINSPECT", "PYTHONPLATLIBDIR", "PYTEST_ADDOPTS", "PYTEST_PLUGINS",
              "PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONBREAKPOINT", "PYTHONOPTIMIZE", "PYTHONWARNINGS")
# start-up hooks the site module imports from a site directory: never accepted there, whatever a RECORD lists
STARTUP_HOOKS = frozenset({"sitecustomize", "usercustomize"})
# the virtual-environment seeder uv writes into every venv's site-packages (not a distribution: no RECORD). Its
# `.pth` must be exactly the import line and its module one of these digests (uv 0.11.x); another uv version's
# seeder is refused until its digest is reviewed and added here (fail closed)
VENV_SEEDER_PTH = ("_virtualenv.pth", b"import _virtualenv")
VENV_SEEDER_SHA256 = {"_virtualenv.py": frozenset({
    "sha256:cfb3db86aaa53bb62b5ff764970bec2d71c9228590a0ebec57f6ec926cc0bf1a"})}
_GIT_ENV_DROP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT")
_MAX_LISTED = 40
_HEX = frozenset("0123456789abcdef")
_VERIFIED: tuple[dict, dict] | None = None      # this process's identity once require_trusted accepted it
_ISOLATED: str | None = None                    # this process's own private bytecode cache (isolate_bytecode)


class ExecutionIdentityError(RuntimeError):
    """The execution identity cannot be established (not a git checkout, a HEAD object that does not hash to its
    id, an unreadable file)."""


# ------------------------------------------------------------------------------------------------ git, hashed
def _git(repo: Path, *args: str) -> bytes:
    """git plumbing with no hook, fsmonitor, replace object or caller redirection; its answers are verified by
    hashing, never trusted as they are."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_DROP}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", str(repo),
                               *args], capture_output=True, check=True, timeout=120, env=env).stdout
    except (subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired) as exc:
        detail = getattr(exc, "stderr", b"") or b""
        raise ExecutionIdentityError(f"git {args[0]} failed in {repo}: {detail.decode(errors='replace')[:300] or exc}"
                                     ) from None


def _obj(algo, kind: bytes, body: bytes) -> bytes:
    return algo(kind + b" " + str(len(body)).encode() + b"\0" + body).digest()


def _tree_hash(algo, node: Mapping[str, Any]) -> bytes:
    items = []
    for name, v in node.items():
        raw = name.encode("utf-8", "surrogateescape")
        if isinstance(v, dict):
            items.append((raw + b"/", b"40000", raw, _tree_hash(algo, v)))
        else:
            items.append((raw, v[0].encode(), raw, v[1]))
    items.sort(key=lambda t: t[0])
    return _obj(algo, b"tree", b"".join(mode + b" " + name + b"\0" + digest for _, mode, name, digest in items))


def _listing(repo: Path) -> tuple[str, str, Any, dict[str, tuple[str, str]]]:
    """(commit, tree, hash algorithm, {path: (mode, object id)}) of HEAD; the commit object must hash to its id."""
    fmt = _git(repo, "rev-parse", "--show-object-format").decode().strip() or "sha1"
    algo = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}.get(fmt)
    if algo is None:
        raise ExecutionIdentityError(f"unknown git object format {fmt!r}")
    commit = _git(repo, "rev-parse", "--verify", "-q", "HEAD^{commit}").decode().strip()
    raw = _git(repo, "cat-file", "commit", commit)
    if _obj(algo, b"commit", raw).hex() != commit:
        raise ExecutionIdentityError(f"the HEAD commit object of {repo} does not hash to its id {commit}")
    first = raw.split(b"\n", 1)[0]
    if not first.startswith(b"tree "):
        raise ExecutionIdentityError("the HEAD commit object names no tree")
    tree = first[5:].decode().strip()
    entries: dict[str, tuple[str, str]] = {}
    for rec in _git(repo, "ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, _kind, oid = meta.decode().split(" ")
        entries[path.decode("utf-8", "surrogateescape")] = (mode, oid)
    return commit, tree, algo, entries


def _work_tree(repo: Path, algo, entries: Mapping[str, tuple[str, str]]) -> tuple[str, list[str], list[str]]:
    """The tree id the working tree hashes to over HEAD's paths, the paths that differ, and the unverifiable ones."""
    root: dict = {}
    modified: list[str] = []
    unverifiable: list[str] = []
    for path, (mode, oid) in entries.items():
        p = repo / path
        if mode == "160000":                 # a submodule: its content is another repository's, never verified here
            unverifiable.append(f"{path}: submodule (gitlink) content is not verified")
            digest, wmode = bytes.fromhex(oid), mode
        else:
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                modified.append(path)
                continue
            if stat.S_ISLNK(st.st_mode):
                data, wmode = os.fsencode(os.readlink(p)), "120000"
            elif stat.S_ISREG(st.st_mode):
                data, wmode = p.read_bytes(), "100755" if st.st_mode & stat.S_IXUSR else "100644"
            else:
                modified.append(path)
                continue
            digest = _obj(algo, b"blob", data)
            if wmode != mode or digest.hex() != oid:
                modified.append(path)
        node = root
        *dirs, name = path.split("/")
        for d in dirs:
            node = node.setdefault(d, {})
        node[name] = (wmode, digest)
    return _tree_hash(algo, root).hex(), sorted(modified), unverifiable


# ------------------------------------------------------------------------------------------------ bytecode
def _pytest_tag() -> str | None:
    try:
        from _pytest.assertion.rewrite import PYTEST_TAG
    except Exception:                    # no pytest in this interpreter: no rewritten bytecode is ever read
        return None
    return PYTEST_TAG


def _expected_code(src: Path, kind: str) -> types.CodeType:
    source = src.read_bytes()
    if kind == "pytest":
        from _pytest.assertion.rewrite import rewrite_asserts
        tree = ast.parse(source, filename=str(src))
        rewrite_asserts(tree, source, str(src), None)
        return compile(tree, str(src), "exec", dont_inherit=True)
    return compile(source, str(src), "exec", dont_inherit=True, optimize=int(kind))


def _never_read(data: bytes, src: Path, kind: str) -> bool:
    """True when the import system (or pytest's rewriting loader) would refuse this bytecode for `src` and compile
    the source instead: another magic number, or a timestamp header (mtime, size) or checked source hash that does
    not match the source (a stale cache). An unchecked hash-based file is always read."""
    if len(data) < 16 or data[:4] != importlib.util.MAGIC_NUMBER:
        return True
    flags = int.from_bytes(data[4:8], "little")
    st = os.stat(src)
    if flags == 0:
        return (int.from_bytes(data[8:12], "little") != (int(st.st_mtime) & 0xFFFFFFFF)
                or int.from_bytes(data[12:16], "little") != (st.st_size & 0xFFFFFFFF))
    if kind == "pytest":
        return True                          # pytest reads timestamp headers only
    if flags & 0b10:                         # checked hash-based
        return data[8:16] != importlib.util.source_hash(Path(src).read_bytes())
    return flags != 0b01                     # unchecked hash-based: read; unknown flags: refused by the loader


def bytecode_matches(pyc: Path, src: Path, kind: str, cache: dict | None = None) -> bool:
    """True when the bytecode file `pyc` cannot change what runs for its source `src` (`kind`: "0", "1" or "2",
    the optimisation level, or "pytest", pytest's assertion rewrite): either the loader would never read it (a
    stale cache: it compiles the source instead), or it holds exactly the code the source compiles to (code
    equality: instructions, constants, names, line table, nested code)."""
    key = (str(pyc), str(src), kind)
    if cache is not None and key in cache:
        return cache[key]
    ok = False
    try:
        data = Path(pyc).read_bytes()
        if _never_read(data, Path(src), kind):
            ok = True
        else:
            code = marshal.loads(data[16:])
            ok = isinstance(code, types.CodeType) and code == _expected_code(Path(src), kind)
    except (OSError, ValueError, EOFError, TypeError, SyntaxError, ImportError):
        ok = False
    if cache is not None:
        cache[key] = ok
    return ok


def _pyc_source(name: str) -> tuple[str, str] | None:
    """(source stem, kind) of a bytecode file name this interpreter (or its pytest) would read; None otherwise."""
    if not name.endswith(".pyc"):
        return None
    base = name[:-4]
    tag = sys.implementation.cache_tag
    ptag = _pytest_tag()
    if ptag and base.endswith("." + ptag):
        return base[:-len(ptag) - 1], "pytest"
    for level in ("1", "2"):
        if base.endswith(f".{tag}.opt-{level}"):
            return base[:-len(f".{tag}.opt-{level}")], level
    if base.endswith("." + tag):
        return base[:-len(tag) - 1], "0"
    return None


# ------------------------------------------------------------------------------------------------ the checkout
def _code_like(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o111:
        return True
    return path.name in CODE_NAMES or "".join(path.suffixes[-1:]).lower() in CODE_SUFFIXES \
        or path.name.endswith(".egg-link")


def _permitted(rel: str) -> bool:
    first = rel.split("/", 1)[0]
    return any(fnmatch.fnmatchcase(rel, pat) or fnmatch.fnmatchcase(first, pat) for pat in PERMITTED_OUTPUTS)


def _files_under(d: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(d):
        dirnames.sort()
        for name in sorted(filenames) + [x for x in dirnames if os.path.islink(os.path.join(dirpath, x))]:
            yield Path(dirpath) / name


def _scan(repo: Path, entries: Mapping[str, Any], runtime_prefix: Path | None, cache: dict) -> list[str]:
    """Every input in the checkout that is not a tracked path: untracked, ignored, planted bytecode, code in an
    output location. Sorted; empty for a clean immutable checkout."""
    tracked = set(entries)
    dirs = {""}
    for path in tracked:
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        rel = os.path.relpath(dirpath, repo)
        rel = "" if rel == "." else rel.replace(os.sep, "/")
        dirnames.sort()
        for d in list(dirnames):
            drel = f"{rel}/{d}" if rel else d
            full = Path(dirpath) / d
            if drel in dirs and not os.path.islink(full):
                continue
            dirnames.remove(d)
            if drel in tracked:                                    # a tracked symlink (hashed above)
                continue
            if rel == "" and d == ".git":
                continue
            if os.path.islink(full):
                out.append(f"{drel}: untracked symlink")
            elif runtime_prefix is not None and full.resolve() == runtime_prefix:
                continue                                           # the interpreter's environment: bound there
            elif d == "__pycache__" and rel in dirs:
                out += _bytecode_dir(repo, full, drel, rel, tracked, cache)
            elif _permitted(drel):
                out += [f"{f.relative_to(repo).as_posix()}: executable or importable file in a permitted output "
                        "location" for f in _files_under(full) if _code_like(f)]
            else:
                out += [f"{f.relative_to(repo).as_posix()}: untracked or ignored input" for f in _files_under(full)]
        for f in sorted(filenames):
            frel = f"{rel}/{f}" if rel else f
            if frel in tracked or (rel == "" and f == ".git"):
                continue
            if _permitted(frel):
                if _code_like(Path(dirpath) / f):
                    out.append(f"{frel}: executable or importable file in a permitted output location")
            else:
                out.append(f"{frel}: untracked or ignored input")
    return sorted(out)


def _bytecode_dir(repo: Path, full: Path, drel: str, parent: str, tracked: set, cache: dict) -> list[str]:
    out = []
    for f in _files_under(full):
        frel = f.relative_to(repo).as_posix()
        parsed = _pyc_source(f.name) if f.parent == full and not os.path.islink(f) else None
        if parsed is None:
            out.append(f"{frel}: not bytecode this interpreter reads from a tracked source")
            continue
        stem, kind = parsed
        src = f"{parent}/{stem}.py" if parent else f"{stem}.py"
        if src not in tracked:
            out.append(f"{frel}: bytecode without a tracked source")
        elif not bytecode_matches(f, repo / src, kind, cache):
            out.append(f"{frel}: bytecode that is not its tracked source's code")
    return out


def _limited(items: list[str]) -> list[str]:
    return items if len(items) <= _MAX_LISTED else items[:_MAX_LISTED] + [f"... and {len(items) - _MAX_LISTED} more"]


def _runtime_prefix() -> Path:
    return Path(sys.prefix).resolve()


def checkout_identity(repo: str | os.PathLike, *, runtime_prefix: str | os.PathLike | None = None,
                      _cache: dict | None = None) -> dict:
    """{commit, tree, dirty, execution: {format, unexpected}} of the checkout at `repo` (its top level). `dirty`:
    the working tree does not hash to the commit's tree. `unexpected`: every other input found in the checkout
    (sorted; empty when it is a clean immutable checkout). `runtime_prefix` (default: this interpreter's sys.prefix)
    is skipped when it lies in the checkout: the interpreter identity binds it."""
    repo = Path(repo).resolve()
    top = Path(_git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if top != repo:
        raise ExecutionIdentityError(f"{repo} is not the top level of its git work tree ({top})")
    commit, tree, algo, entries = _listing(repo)
    computed, modified, unverifiable = _work_tree(repo, algo, entries)
    prefix = Path(runtime_prefix).resolve() if runtime_prefix is not None else _runtime_prefix()
    unexpected = unverifiable + _scan(repo, entries, prefix, {} if _cache is None else _cache)
    unexpected += [f"{p}: tracked file differs from the commit" for p in modified]
    return {"commit": commit, "tree": tree, "dirty": computed != tree,
            "execution": {"format": EXECUTION_FORMAT, "unexpected": _limited(sorted(unexpected))}}


def tracked_paths(repo: str | os.PathLike) -> set[str]:
    return set(_listing(Path(repo).resolve())[3])


# ------------------------------------------------------------------------------------------------ the interpreter
def file_sha256(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def tree_digest(root: str | os.PathLike, *, skip: Iterable[str | os.PathLike] = (), follow_links: bool = False) -> str:
    """SHA-256 over every file of `root` (relative path, kind, executable bit, content or link target), bytecode
    caches excluded (bytecode is verified against its source when it is loaded, and never read after
    isolate_bytecode). `skip`: directories left out (each bound separately). `follow_links`: a link to a regular
    file is bound by its target's content too (the standard library: Debian/Ubuntu link `sitecustomize.py` to
    /etc, which runs at every start-up)."""
    root = Path(root)
    skipped = {Path(s).resolve() for s in skip}
    h = hashlib.sha256()
    if not root.exists():
        return "sha256:absent"
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__"
                             and (Path(dirpath) / d).resolve() not in skipped)
        for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix().encode("utf-8", "surrogateescape")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                target = b""
                if follow_links and os.path.isfile(p):
                    target = b" " + file_sha256(Path(os.path.realpath(p))).encode()
                h.update(b"L " + rel + b"\0" + os.fsencode(os.readlink(p)) + target + b"\n")
            elif stat.S_ISREG(st.st_mode):
                h.update(b"F " + rel + (b" x" if st.st_mode & 0o111 else b" -") + b"\0"
                         + file_sha256(p).encode() + b"\n")
    return "sha256:" + h.hexdigest()


def _real(p: str) -> Path:
    return Path(os.path.realpath(p))


def _inside(p: Path, root: Path) -> bool:
    return p == root or root in p.parents


def _stdlib_link(f: str, stdlib: list[Path]) -> bool:
    """A module file that is a symbolic link placed in the standard library directory itself (Debian/Ubuntu's
    `sitecustomize.py` -> /etc/python3.X/): the link and its target's content are bound by stdlib_sha256
    (tree_digest follow_links), so the module is the installation's, not an unexpected input."""
    lexical = _real(os.path.dirname(os.path.abspath(f))) / os.path.basename(f)
    return os.path.islink(lexical) and os.path.isfile(lexical) and any(lexical.parent == s for s in stdlib)


def _base_paths() -> dict:
    """The base installation's paths (in a venv sysconfig's platstdlib is the venv's own lib directory)."""
    return sysconfig.get_paths(vars={"base": sys.base_prefix, "platbase": sys.base_exec_prefix,
                                     "installed_base": sys.base_prefix, "installed_platbase": sys.base_exec_prefix})


def _stdlib_dirs() -> list[Path]:
    paths = _base_paths()
    return sorted({_real(paths["stdlib"]), _real(paths["platstdlib"])})


def _lib_dynload() -> Path:
    return _real(os.path.join(_base_paths()["platstdlib"], "lib-dynload"))


def _site_dirs() -> list[Path]:
    paths = sysconfig.get_paths()
    return sorted({_real(paths["purelib"]), _real(paths["platlib"])})


# ------------------------------------------------------------------------------------------------ the environment
def _norm_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _locked_packages(repo: Path) -> dict[str, frozenset[str]] | None:
    """{normalised name: locked versions} of the checkout's uv.lock (a tracked file, so bound by the checkout's
    identity); None when it is missing or unreadable."""
    try:
        import tomllib
        data = tomllib.loads((repo / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    out: dict[str, set[str]] = {}
    for pkg in data.get("package") or []:
        if isinstance(pkg, Mapping) and isinstance(pkg.get("name"), str):
            out.setdefault(_norm_dist(pkg["name"]), set()).add(str(pkg.get("version")))
    return {k: frozenset(v) for k, v in out.items()}


def _hash_file(p: Path, algo: str, hashes: dict) -> bytes:
    key = (str(p), algo)
    if key not in hashes:
        h = hashlib.new(algo)
        with open(p, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        hashes[key] = h.digest()
    return hashes[key]


def _recorded(site: Path, label: str, locked: Mapping[str, frozenset[str]], out: list[str]
              ) -> dict[str, tuple[str, str] | None]:
    """{path relative to `site`: (hash algorithm, urlsafe base64 digest) or None (listed without a hash)} over the
    RECORD of every installed distribution of `site`; each distribution must be a package of the uv.lock."""
    recorded: dict[str, tuple[str, str] | None] = {}
    for di in sorted(site.glob("*.dist-info")):
        m = re.match(r"^(.+?)-([^-]+)\.dist-info$", di.name)
        if m is None or di.is_symlink() or not di.is_dir():
            out.append(f"{label}/{di.name}: not an installed distribution's metadata directory")
            continue
        if m.group(2) not in locked.get(_norm_dist(m.group(1)), ()):
            out.append(f"{label}/{di.name}: distribution {m.group(1)} {m.group(2)} is not a package of the checkout's "
                       "uv.lock at that version")
        try:
            rows = list(csv.reader((di / "RECORD").read_text(encoding="utf-8").splitlines()))
        except (OSError, UnicodeDecodeError, csv.Error):
            out.append(f"{label}/{di.name}: the distribution has no readable RECORD")
            continue
        for row in rows:
            if not row or not row[0]:
                continue
            rel = os.path.relpath(os.path.normpath(os.path.join(site, row[0])), site).replace(os.sep, "/")
            if rel.startswith("../") or rel == "..":
                continue                              # outside the site directory (a script in bin/)
            algo, _, digest = (row[1] if len(row) > 1 else "").partition("=")
            recorded[rel] = (algo, digest) if algo else recorded.get(rel)
    return recorded


def _pth_problem(p: Path, rel: str, repo: Path, site: Path) -> str | None:
    """Why a start-up `.pth` file of a site directory is not accepted: only this checkout's editable install (every
    line a path that is the checkout's root) and the venv seeder's exact import line are."""
    try:
        data = p.read_bytes()
    except OSError:
        return "an unreadable .pth start-up file"
    if rel == VENV_SEEDER_PTH[0] and data.strip() == VENV_SEEDER_PTH[1]:
        return None
    lines = [x.strip() for x in data.decode("utf-8", "replace").splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    if lines and all(not x.startswith(("import ", "import\t")) and _real(os.path.join(site, x)) == repo
                     for x in lines):
        return None
    return ".pth start-up file (run at every interpreter start) that is neither this checkout's editable install " \
           "nor the venv seeder's"


def environment_problems(repo: str | os.PathLike, site_dirs: Iterable[str | os.PathLike] | None = None, *,
                         prefix: str | os.PathLike | None = None, wheel_store: str | os.PathLike | None = None,
                         markers: Mapping[str, str] | None = None, selection: Mapping | None = None,
                         _cache: dict | None = None, _hashes: dict | None = None) -> list[str]:
    """Cold review 1 C1-07: why the environment's site directories (default: this interpreter's) are not exactly
    the installed distributions of the checkout's uv.lock: checked at START, against the lock (tracked, so bound by
    the checkout identity) and each distribution's RECORD, not only digested. Every file must be one a RECORD lists
    with that hash (a distribution that is not a uv.lock package at its locked version is refused), or bytecode that
    is exactly its installed source's code (or that the loader never reads: its source is gone), or the venv seeder
    (``_virtualenv``, reviewed digests only). Start-up files are never accepted on a RECORD's word alone: a
    ``sitecustomize``/``usercustomize`` and any ``.pth`` other than this checkout's editable install and the seeder's
    are refused. Files a RECORD lists that are absent are not (nothing runs from a missing file). Sorted; empty when
    the environment is exactly the locked installation.

    Checkpoint 22 re-review CP22-02: a RECORD is the installed distribution's OWN claim, in the same writable
    directory as its code (editing a module and its RECORD row passed). Every site-directory file (and bytecode's
    source) must now also be a file of the hash-pinned wheel the tracked uv.lock names for that distribution, byte
    for byte, read from the content-addressed, verify-on-read wheel store (asmh.evals.trusted_manifest; default
    ``$ASMH_WHEEL_STORE`` or ``~/.cache/asmh-wheels``); a missing wheel file is refused, and (with `prefix`, default
    this interpreter's venv when `site_dirs` is None) every file of the venv outside the site directories must be
    in the documented footprint or a verified distribution's generated script/data. The RECORD checks are kept.

    Checkpoint 23 independent review CP23-02: only the distributions PRESENT were checked, so a whole distribution
    deleted together with its dist-info (or an absent site directory) passed. The installation must now be exactly
    the closure the tracked uv.lock selects for this interpreter's platform and `uv sync --frozen`'s groups/extras
    (trusted_manifest.selected_closure; `markers`/`selection` name another platform or selection), derived from the
    lock and pyproject.toml, never from installed metadata: every selected distribution installed at its locked
    version, nothing else installed, every site directory present (inside the venv `prefix`, its own among them)."""
    from asmh.evals import trusted_manifest as TM
    repo = Path(repo).resolve()
    cache = {} if _cache is None else _cache
    hashes = {} if _hashes is None else _hashes
    out: list[str] = []
    locked = _locked_packages(repo)
    if locked is None:
        out.append("environment: the checkout has no readable uv.lock to verify the installed distributions against")
        locked = {}
    if site_dirs is None:
        site_dirs = _site_dirs()
        if prefix is None and _real(sys.prefix) != _real(sys.base_prefix):
            prefix = sys.prefix
    sites = [Path(x) for x in site_dirs]
    manifest_out, covered = TM.venv_problems(repo, sites, prefix=prefix, store=wheel_store, hashes={},
                                             markers=markers, selection=selection)
    out += manifest_out
    for site in sites:
        if not site.is_dir():
            continue
        label = f"environment {site.name}"
        recorded = _recorded(site, label, locked, out)
        for dirpath, dirnames, filenames in os.walk(site):
            dirnames.sort()
            reld = os.path.relpath(dirpath, site)
            reld = "" if reld == "." else reld.replace(os.sep, "/")
            for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                rel = f"{reld}/{name}" if reld else name
                why = _site_file_problem(Path(dirpath) / name, rel, reld, name, repo, site, recorded, cache, hashes,
                                         covered)
                if why:
                    out.append(f"{label}/{rel}: {why}")
    return sorted(out)


def _site_file_problem(p: Path, rel: str, reld: str, name: str, repo: Path, site: Path,
                       recorded: Mapping[str, tuple[str, str] | None], cache: dict, hashes: dict,
                       covered: set | frozenset = frozenset()) -> str | None:
    why = _site_file_record_problem(p, rel, reld, name, repo, site, recorded, cache, hashes, covered)
    if why is not None or (str(site), rel) in covered or rel in VENV_SEEDER_SHA256:
        return why
    if (not reld and name.endswith(".pth")) or reld.split("/")[-1] == "__pycache__":
        return None                                   # accepted start-up file or verified bytecode (above)
    return "not a file of the hash-pinned wheel the uv.lock names for its distribution (a RECORD is never trusted)"


def _site_file_record_problem(p: Path, rel: str, reld: str, name: str, repo: Path, site: Path,
                              recorded: Mapping[str, tuple[str, str] | None], cache: dict, hashes: dict,
                              covered: set | frozenset) -> str | None:
    if rel.split("/", 1)[0].split(".", 1)[0] in STARTUP_HOOKS:
        return "interpreter start-up hook (the site module imports it at every start)"
    if os.path.islink(p) and not os.path.isfile(p):
        return "a link to a directory or to nothing"
    if not reld and name.endswith(".pth"):
        return _pth_problem(p, rel, repo, site)
    if rel in VENV_SEEDER_SHA256:
        if "sha256:" + _hash_file(p, "sha256", hashes).hex() in VENV_SEEDER_SHA256[rel]:
            return None
        return "venv seeder that is not a reviewed version (VENV_SEEDER_SHA256)"
    if rel in recorded and recorded[rel] is not None:
        algo, digest = recorded[rel]
        if algo not in hashlib.algorithms_guaranteed:
            return f"listed in its distribution's RECORD with an unknown hash {algo!r}"
        got = base64.urlsafe_b64encode(_hash_file(p, algo, hashes)).rstrip(b"=").decode()
        return None if got == digest.rstrip("=") else "differs from its distribution's RECORD"
    if rel in recorded and reld.endswith(".dist-info") and "/" not in reld and name.startswith("RECORD"):
        return None                                   # the RECORD itself (and its signatures) carry no hash
    parsed = _pyc_source(name) if reld.split("/")[-1] == "__pycache__" else None
    if parsed is not None:
        parent = reld.rsplit("/", 1)[0] if "/" in reld else ""
        src = f"{parent}/{parsed[0]}.py" if parent else f"{parsed[0]}.py"
        if not (site / src).exists():
            return None                               # never read: __pycache__ bytecode is used only with its source
        if not (recorded.get(src) is not None or src in VENV_SEEDER_SHA256):
            return "bytecode of a source that is not an installed file"
        if src not in VENV_SEEDER_SHA256 and (str(site), src) not in covered:
            return "bytecode of a source that is not a file of a hash-pinned wheel"
        return None if bytecode_matches(p, site / src, parsed[1], cache) else \
            "bytecode that is not its installed source's code"
    if rel in recorded:
        return "listed in its distribution's RECORD without a hash"
    if reld.split("/")[-1] == "__pycache__" and re.search(r"-pytest-[^/]+\.pyc$", name):
        return "pytest assertion-rewritten bytecode this check cannot verify without importing pytest from the " \
               "environment (-S gate): refused; gated steps read bytecode only from their own fresh cache"
    return "not a file of any installed distribution (no RECORD lists it)"


def interpreter_identity(repo: str | os.PathLike, *, sys_path: Iterable[str] | None = None,
                         modules: Mapping[str, Any] | None = None, environ: Mapping[str, str] | None = None,
                         cwd: str | os.PathLike | None = None, _cache: dict | None = None,
                         _tracked: set[str] | None = None,
                         environment_site_dirs: Iterable[str | os.PathLike] | None = None) -> dict:
    """What runs the checkout at `repo`: the interpreter's executable, version, environment and standard library
    (digests), and every UNEXPECTED input it has loaded or would load (see the module docstring), the environment's
    site directories verified against the uv.lock and their RECORDs (environment_problems). Defaults: this
    process's sys.path, sys.modules, os.environ, working directory and site directories."""
    repo = Path(repo).resolve()
    sys_path = list(sys.path if sys_path is None else sys_path)
    modules = dict(sys.modules if modules is None else modules)
    environ = os.environ if environ is None else environ
    cwd = Path(os.getcwd() if cwd is None else cwd)
    cache = {} if _cache is None else _cache
    tracked = tracked_paths(repo) if _tracked is None else _tracked
    tracked_dirs = {""}
    for path in tracked:
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            tracked_dirs.add("/".join(parts[:i]))
    prefix, base = _real(sys.prefix), _real(sys.base_prefix)
    stdlib, site = _stdlib_dirs(), _site_dirs()
    zipped = _real(os.path.join(sys.base_prefix, "lib", f"python{sys.version_info[0]}{sys.version_info[1]}.zip"))
    unexpected: list[str] = []

    venv_prefix = prefix if prefix != base else None      # a venv is bound whole by environment_sha256 below

    for entry in sys_path:
        p = (cwd / entry) if not os.path.isabs(entry or "") else Path(entry)
        p = _real(str(p))
        if p in site:
            continue                                       # the environment's own site directories (even in .venv)
        if venv_prefix is not None and _inside(p, venv_prefix):
            unexpected.append(f"sys.path {entry}: inside the environment but not one of its site directories "
                              "(verified by environment_problems)")
            continue
        if _inside(p, repo):
            rel = p.relative_to(repo).as_posix() if p != repo else ""
            if rel not in tracked_dirs:
                unexpected.append(f"sys.path {entry or '(cwd)'}: not a tracked directory of the checkout")
        elif not (p in site or p == zipped or p in stdlib or p == _lib_dynload()):
            unexpected.append(f"sys.path {entry}: outside the checkout, the environment's site directories and the "
                              "standard library")

    for name in sorted(modules):
        m = modules[name]
        f = getattr(m, "__file__", None)
        if not isinstance(f, str) or not f:
            continue
        p = _real(f)
        if p.suffix in (".pyc", ".pyo"):
            unexpected.append(f"module {name}: loaded from bytecode with no source ({p})")
            continue
        if venv_prefix is not None and _inside(p, venv_prefix):
            pass                                           # inside the venv: bound by environment_sha256
        elif _inside(p, repo):
            rel = p.relative_to(repo).as_posix()
            if rel not in tracked:
                unexpected.append(f"module {name}: loaded from {rel}, not a tracked file of the checkout")
                continue
        elif not (_inside(p, prefix) or any(_inside(p, s) for s in stdlib) or _stdlib_link(f, stdlib)):
            unexpected.append(f"module {name}: loaded from {p}, outside the checkout, the environment and the "
                              "standard library")
            continue
        if p.suffix == ".py":
            unexpected += _loaded_bytecode(name, m, p, cache)

    for k in LOADER_ENV:
        v = environ.get(k)
        if v and not (k == "PYTHONPYCACHEPREFIX" and _ISOLATED is not None and v == _ISOLATED):
            unexpected.append(f"${k} is set ({v[:200]}): it loads code or configuration from outside the identity, "
                              "or changes which code runs, in this or any later process without -I")

    unexpected += environment_problems(repo, site if environment_site_dirs is None else environment_site_dirs,
                                       prefix=venv_prefix if environment_site_dirs is None else None, _cache=cache)

    pin = _pin_problems(repo, stdlib)
    unexpected += pin[0]

    exe = _real(sys.executable)
    venv = prefix != base
    return {"format": INTERPRETER_FORMAT, "pin": pin[1], "implementation": sys.implementation.cache_tag,
            "version": sys.version.split()[0], "magic": importlib.util.MAGIC_NUMBER.hex(),
            "executable": str(exe), "executable_sha256": file_sha256(exe) if exe.is_file() else None,
            "prefix": str(prefix),
            "environment_sha256": tree_digest(prefix) if venv else
            "sha256:" + hashlib.sha256("\n".join(tree_digest(s) for s in site).encode()).hexdigest(),
            "base_prefix": str(base),
            "stdlib_sha256": "sha256:" + hashlib.sha256("\n".join(
                tree_digest(s, skip=[*site, _real(_base_paths()["purelib"]), _real(_base_paths()["platlib"])],
                            follow_links=True)
                for s in stdlib).encode()).hexdigest(),
            "unexpected": _limited(sorted(set(unexpected)))}


def _pin_problems(repo: Path, stdlib: list[Path]) -> tuple[list[str], dict]:
    """CP23 full review F-EVALS-02: (problems, {label, manifest_sha256}) of THIS interpreter against the checkout's
    reviewed pin governance/interpreter-pin.txt (asmh.evals.interpreter_pin): its real executable must be pinned,
    its version, bytecode tag and base prefix the entry's, its standard-library directories inside the entry's roots
    and the installation byte for byte the pinned manifest. The interpreter's own measurement (executable_sha256,
    stdlib_sha256 below) is recorded for resume comparison but never trusted on its own."""
    from asmh.evals import interpreter_pin as IP
    problems, entry = IP.check_running(str(repo), executable=sys.executable)
    out = [f"interpreter pin: {p}" for p in problems]
    if entry is not None:
        if sys.version.split()[0] != entry["version"]:
            out.append(f"interpreter pin: version {sys.version.split()[0]} is not the pinned {entry['version']}")
        if sys.implementation.cache_tag != entry["cache_tag"]:
            out.append(f"interpreter pin: bytecode tag {sys.implementation.cache_tag} is not the pinned "
                       f"{entry['cache_tag']}")
        if str(_real(sys.base_prefix)) != entry["base_prefix"]:
            out.append(f"interpreter pin: base prefix {_real(sys.base_prefix)} is not the pinned "
                       f"{entry['base_prefix']}")
        for d in [*stdlib, _lib_dynload()]:
            if d.exists() and not any(IP.inside(str(d), r) for r in entry["root"]):
                out.append(f"interpreter pin: standard-library directory {d} is outside the pinned roots")
    return out, {"label": entry["label"] if entry and not out else "",
                 "manifest_sha256": entry["manifest_sha256"] if entry and not out else ""}


def _loaded_bytecode(name: str, m: Any, src: Path, cache: dict) -> list[str]:
    """The bytecode files a loaded source module may have been read from, each verified against its source."""
    out = []
    cands: list[tuple[Path, str]] = []
    cached = getattr(m, "__cached__", None)
    if isinstance(cached, str) and cached:
        parsed = _pyc_source(Path(cached).name)
        cands.append((Path(cached), parsed[1] if parsed else "0"))
    loader = getattr(getattr(m, "__spec__", None), "loader", None)
    ptag = _pytest_tag()
    if ptag and type(loader).__name__ == "AssertionRewritingHook":
        pyc = src.parent / "__pycache__" / f"{src.stem}.{ptag}.pyc"
        if sys.pycache_prefix:
            pyc = Path(sys.pycache_prefix + str(src.parent)) / f"{src.stem}.{ptag}.pyc"
        cands.append((pyc, "pytest"))
    for pyc, kind in cands:
        if pyc.is_file() and not bytecode_matches(pyc, src, kind, cache):
            out.append(f"module {name}: its bytecode {pyc} is not its source's code")
    return out


# ------------------------------------------------------------------------------------------------ trust
def _nulls(v: Any, path: str) -> list[str]:
    if v is None:
        return [path]
    if isinstance(v, Mapping):
        return [n for k, x in v.items() for n in _nulls(x, f"{path}.{k}")]
    if isinstance(v, (list, tuple)):
        return [n for i, x in enumerate(v) for n in _nulls(x, f"{path}[{i}]")]
    return []


def _hexid(v: Any) -> bool:
    return isinstance(v, str) and len(v) in (40, 64) and set(v) <= _HEX


def problems(identity: Mapping[str, Any]) -> list[str]:
    """Why an environment ({harness, runtime, ...}, as a trial records it) is not a trustworthy execution identity;
    empty when it is: a commit and tree, a clean checkout with no unexpected input, an interpreter identity with no
    unexpected input, and no null runtime value."""
    out: list[str] = []
    h = identity.get("harness") if isinstance(identity, Mapping) else None
    if not isinstance(h, Mapping):
        return ["no harness identity"]
    if not (_hexid(h.get("commit")) and _hexid(h.get("tree"))):
        out.append("the harness commit and tree are not object ids")
    if h.get("dirty") is not False:
        out.append("the checkout's tracked files differ from its commit (dirty)")
    ex = h.get("execution")
    if not isinstance(ex, Mapping) or ex.get("format") != EXECUTION_FORMAT or not isinstance(ex.get("unexpected"), list):
        out.append(f"no {EXECUTION_FORMAT} execution identity of the checkout (untracked and ignored inputs "
                   "unchecked)")
    elif ex["unexpected"]:
        out.append(f"the checkout holds inputs outside its identity: {'; '.join(map(str, ex['unexpected'][:8]))}")
    r = identity.get("runtime")
    if not isinstance(r, Mapping):
        return out + ["no runtime identity"]
    it = r.get("interpreter")
    if not isinstance(it, Mapping) or it.get("format") != INTERPRETER_FORMAT or not isinstance(it.get("unexpected"), list):
        out.append(f"no {INTERPRETER_FORMAT} interpreter identity (the Python executable, environment and loaded "
                   "code unbound)")
    else:
        for k in ("executable", "executable_sha256", "version", "prefix", "environment_sha256", "stdlib_sha256"):
            if not (isinstance(it.get(k), str) and it[k]):
                out.append(f"the interpreter identity has no {k}")
        pin = it.get("pin")
        if not (isinstance(pin, Mapping) and isinstance(pin.get("label"), str) and pin["label"]
                and isinstance(pin.get("manifest_sha256"), str) and len(pin["manifest_sha256"]) == 64):
            out.append("the interpreter is not verified against the reviewed interpreter pin "
                       "(governance/interpreter-pin.txt; CP23 F-EVALS-02): its executable and standard library "
                       "would vouch for themselves")
        if it["unexpected"]:
            out.append(f"the interpreter loads inputs outside its identity: "
                       f"{'; '.join(map(str, it['unexpected'][:8]))}")
    nulls = _nulls(dict(r), "runtime")
    if nulls:
        out.append(f"null runtime identity: {', '.join(nulls[:8])}")
    return out


def measure(repo: str | os.PathLike) -> tuple[dict, dict]:
    """(checkout identity, interpreter identity) of this process running the checkout at `repo`."""
    cache: dict = {}
    harness = checkout_identity(repo, _cache=cache)
    return harness, interpreter_identity(repo, _cache=cache)


def require_trusted(repo: str | os.PathLike) -> tuple[dict, dict]:
    """measure(repo), or ExecutionIdentityError naming every reason it is not trustworthy. The paid entry points
    call this before they compose anything paid."""
    global _VERIFIED
    harness, interpreter = measure(repo)
    why = problems({"harness": harness, "runtime": {"interpreter": interpreter}})
    if why:
        raise ExecutionIdentityError("this process has no trustworthy execution identity: " + "; ".join(why))
    _VERIFIED = (harness, interpreter)
    return harness, interpreter


def verified_identity() -> tuple[dict, dict] | None:
    """(checkout identity, interpreter identity) this process was verified on by require_trusted, or None: a paid
    composition (tools/bench_env.benchmark_gateway) refuses a process that never passed the check (cold review 1
    C1-02: whatever entry point drove it)."""
    return _VERIFIED


def _owned_tempdir(what: str) -> Path:
    """asmh.core.workdirs.make for this module, which must stay standard-library only (tools/execution_gate.py imports
    it before any dependency is trusted, under -I -S, so it cannot import asmh.core.api): the same name, with the owner
    process (pid and start time, hex) in it, and the same removal when this process exits. The data-protection check
    (asmh.core.workdirs.leftovers) then knows it as the working directory of a running process."""
    import atexit
    import shutil
    try:
        stat = Path(f"/proc/{os.getpid()}/stat").read_text()
        start = int(stat[stat.rindex(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        start = 0
    d = Path(tempfile.mkdtemp(prefix=f"asmh-{what}-p{os.getpid():x}s{start:x}-"))
    pid = os.getpid()
    atexit.register(lambda: os.getpid() == pid and shutil.rmtree(d, ignore_errors=True))
    return d


def isolate_bytecode() -> Path:
    """After the identity check: every later import of this process (and of the Python processes it starts) reads
    and writes bytecode only in a fresh private cache, so no ``__pycache__`` file in the checkout, the environment or
    the standard library is read from now on."""
    global _ISOLATED
    d = _owned_tempdir("pyc")
    os.chmod(d, 0o700)
    sys.pycache_prefix = str(d)
    sys.dont_write_bytecode = True                  # cp23 fix wave 2 (P2-EVALS-01): -B for this process ...
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"     # ... and the Python processes it starts
    os.environ["PYTHONPYCACHEPREFIX"] = _ISOLATED = str(d)
    return d


__all__ = ["CODE_NAMES", "CODE_SUFFIXES", "EXECUTION_FORMAT", "INTERPRETER_FORMAT", "LOADER_ENV",
           "PERMITTED_OUTPUTS", "STARTUP_HOOKS", "VENV_SEEDER_PTH", "VENV_SEEDER_SHA256", "ExecutionIdentityError",
           "bytecode_matches", "checkout_identity", "environment_problems", "file_sha256", "interpreter_identity",
           "isolate_bytecode", "measure", "problems", "require_trusted", "tracked_paths", "tree_digest",
           "verified_identity"]
