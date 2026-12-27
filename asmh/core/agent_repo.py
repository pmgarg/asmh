"""Git on a repository an agent wrote (P0A-04): its objects and references, never its settings.

A run's work tree is the agent's, its ``.git`` directory included. Git reads commands to run from there: ``core.fsmonitor``, the clean and
smudge programs of a filter that ``.gitattributes`` names, hooks, an upload program or a remote helper of a partial clone. A command line
that switches some of them off leaves the ones nobody thought of. So the controller never opens that directory as a repository. It makes
one of its own for the time of the call: its configuration, exclusions and (missing) hooks are the controller's, and only the objects, the
references, the reflogs and the index are the agent's.

A ``.git`` that is a link or a file, links inside it where Git writes, and objects borrowed from another place are refused: such a
repository reads or writes outside the run's tree. The agent's own ``info/exclude`` and ``info/attributes`` do not count either: what
they hide would be hidden from the controller only."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Mapping

from asmh.core import workdirs
from asmh.core.gittree import TreeRefused
from asmh.core.handback import open_to_owner

ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_ALLOW_PROTOCOL": "file"}
_CONFIG = """[core]
\tbare = false
\thooksPath = /dev/null
\tfsmonitor = false
\tuntrackedCache = false
\tsplitIndex = false
\tcommitGraph = false
\trepositoryformatversion = {version}
[gc]
\tauto = 0
[maintenance]
\tauto = false
[submodule]
\trecurse = false
[diff]
\tignoreSubmodules = dirty
"""
_EXCLUDED = ".asmh/\n"                    # the harness's own files in a run's work tree
_AS_THEY_ARE = "* -text -ident -filter -working-tree-encoding\n"
_HEAD = re.compile(rb"(?:ref: refs/[^\x00-\x20\x7f~^:?*\[\\]+|[0-9a-f]{40}|[0-9a-f]{64})\n?\Z")


def _kind(path: Path) -> int | None:
    try:
        return stat.S_IFMT(os.lstat(path).st_mode)
    except FileNotFoundError:
        return None


def _no_links(root: Path, deep: bool) -> None:
    for at, dirs, files in os.walk(root):
        for n in (*dirs, *files):
            if os.path.islink(os.path.join(at, n)):
                raise TreeRefused(f"the run's repository has a link in .git/{root.name}: {n}")
        if not deep:
            return


class AgentRepository:
    """The controller's own view of the repository of a work tree. ``dir`` is a Git directory another ``git`` may read or fetch from."""

    def __init__(self, tree: Path, own: Path, bare: bool):
        self.tree, self.dir = tree, own
        self._env = {**ENV, "GIT_DIR": str(own), **({} if bare else {"GIT_WORK_TREE": str(tree)})}

    def run(self, *args: str, env: Mapping[str, str] | None = None, input: bytes | None = None, timeout: float = 120
            ) -> subprocess.CompletedProcess:
        """``git *args`` in the work tree (bytes in and out); the caller judges the return code."""
        return subprocess.run(["git", *args], cwd=self.tree, input=input, capture_output=True, timeout=timeout,
                              env={**(env or {}), **self._env})


def _object_format(config: Path) -> str:
    if _kind(config) != stat.S_IFREG:
        return "sha1"
    r = subprocess.run(["git", "config", "--file", str(config), "--no-includes", "--get", "extensions.objectformat"], capture_output=True,
                       timeout=60, env=ENV, cwd="/")
    return "sha256" if r.returncode == 0 and r.stdout.strip().lower() == b"sha256" else "sha1"


@contextmanager
def agent_repository(tree: Path | str) -> Iterator[AgentRepository]:
    """The repository of the work tree ``tree`` (or the bare one that ``tree`` is) for the calls of this block; :class:`TreeRefused` when it is
    none that can be used."""
    tree = Path(os.path.abspath(tree))
    git = tree / ".git"
    bare = _kind(git) is None and _kind(tree / "HEAD") == stat.S_IFREG
    if bare:
        git = tree
    if _kind(git) != stat.S_IFDIR:
        raise TreeRefused(f"{tree.name} is no Git work tree with a repository of its own")
    for name in ("objects", "refs"):
        if _kind(git / name) != stat.S_IFDIR:
            raise TreeRefused(f"the run's repository has no directory .git/{name}")
    _no_links(git / "refs", deep=True)
    _no_links(git / "objects", deep=False)
    alternates = git / "objects" / "info" / "alternates"
    if _kind(git / "objects" / "info") not in (None, stat.S_IFDIR) or _kind(alternates) is not None and os.lstat(alternates).st_size:
        raise TreeRefused("the run's repository borrows its objects from another one")
    head = git / "HEAD"
    if _kind(head) != stat.S_IFREG or os.lstat(head).st_size > 4096 or not _HEAD.fullmatch(text := head.read_bytes()):
        raise TreeRefused("the run's repository has no readable HEAD")
    own = workdirs.make("repo")
    try:
        (own / "HEAD").write_bytes(text)
        fmt = _object_format(git / "config")
        (own / "config").write_text(_CONFIG.format(version=1) + "[extensions]\n\tobjectFormat = sha256\n" if fmt == "sha256" else
                                    _CONFIG.format(version=0))
        (own / "info").mkdir()
        (own / "info" / "exclude").write_text(_EXCLUDED)
        for name in ("objects", "refs"):
            (own / name).symlink_to(git / name)
        if _kind(git / "logs") == stat.S_IFDIR:
            _no_links(git / "logs", deep=True)
            (own / "logs").symlink_to(git / "logs")
        if _kind(git / "index") not in (None, stat.S_IFREG):
            raise TreeRefused("the index of the run's repository is no file")
        (own / "index").symlink_to(git / "index")
        for f in [git / "packed-refs", git / "shallow", *git.glob("sharedindex.*")]:
            if _kind(f) == stat.S_IFREG:
                (own / f.name).symlink_to(f)
        yield AgentRepository(tree, own, bare)
    finally:
        workdirs.release(own)


def copy_product(tree: Path, dest: Path) -> None:
    """Every regular file and link of a work tree an agent wrote, as it is, without any ``.git`` (nested ones too). What is neither (a pipe, a
    socket) is no part of a product. Links are copied, never followed. What the agent closed against its own user is opened first; a folder
    that cannot be read is an error, never a product with a part missing (V-YDD-03)."""
    def unread(e: OSError) -> None:
        raise e
    open_to_owner(tree)
    for at, dirs, files in os.walk(tree, onerror=unread):
        to = dest / os.path.relpath(at, tree)
        to.mkdir(exist_ok=True)
        links = [d for d in dirs if os.path.islink(os.path.join(at, d))]
        dirs[:] = [d for d in dirs if d not in links and d.lower() != ".git"]
        for n in (*files, *links):
            src, kind = Path(at, n), _kind(Path(at, n))
            if n.lower() == ".git" or kind == stat.S_IFLNK and n.lower().startswith(".gitmodules"):      # no tree can hold either
                continue
            if kind == stat.S_IFLNK:
                (to / n).symlink_to(os.readlink(src))
            elif kind == stat.S_IFREG:
                shutil.copy2(src, to / n, follow_symlinks=False)


def commit_product(store: Path, tree: Path, message: str, ident: tuple[str, str]) -> str:
    """A commit in the bare repository ``store`` (the controller's) with every file of the product in ``tree``, exactly as it is: no
    attribute, no ``.gitignore`` and no setting of the tree changes it or leaves a file out. Returns the commit id."""
    env = {**ENV, "GIT_AUTHOR_NAME": ident[0], "GIT_AUTHOR_EMAIL": ident[1], "GIT_COMMITTER_NAME": ident[0], "GIT_COMMITTER_EMAIL": ident[1]}
    with workdirs.held("product") as d:
        work = d / "tree"
        copy_product(Path(tree), work)
        env.update(GIT_DIR=str(store), GIT_WORK_TREE=str(work), GIT_INDEX_FILE=str(d / "index"))

        def git(*args: str) -> str:
            r = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.protectNTFS=false", "-c", "core.protectHFS=false", *args],
                               cwd=work, env=env, capture_output=True, timeout=600)
            if r.returncode != 0:
                raise OSError(f"the product was not stored: git {args[0]}: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
            return r.stdout.decode().strip()
        (Path(store) / "info").mkdir(exist_ok=True)
        (Path(store) / "info" / "attributes").write_text(_AS_THEY_ARE)       # stronger than any .gitattributes of the tree
        git("add", "-A", "-f", ".")
        return git("commit-tree", git("write-tree"), "-m", message)


__all__ = ["AgentRepository", "agent_repository", "commit_product", "copy_product"]
