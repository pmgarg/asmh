"""Git objects of a repository somebody else writes, each checked against its id (review finding V-XE-01).

An agent owns the object database of its run. Git checks no hash when it reads a loose object, and it takes a commit's parents and tree
from ``objects/info/commit-graph`` when there is one. So whoever compares two commits there and asks git for the difference compares
what the agent put there. :class:`GitObjects` reads the raw objects, hashes each one, and follows parents and trees only through what
was hashed: with a trusted commit id, everything it answers is that commit's. Anything missing or altered is a
:class:`~asmh.core.gittree.TreeRefused`; a git that does not run is :class:`Unavailable`."""
from __future__ import annotations

import heapq
import subprocess
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from asmh.core.gittree import _ENV, TreeRefused, _algo, _git, _obj
from asmh.core.interfaces.errors import Unavailable, ValidationError

_LINK, _DIR = "160000", "40000"          # as they stand in a tree object


class Commit(NamedTuple):
    tree: str
    parents: tuple[str, ...]
    at: int


class GitObjects:
    def __init__(self, repo: Path | str):
        self.repo = Path(repo)
        self._commits: dict[str, Commit] = {}
        try:
            self._p = subprocess.Popen(["git", "-c", "core.fsmonitor=false", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_ENV)
        except OSError as e:
            raise Unavailable(f"git cat-file does not run: {e}") from None

    def __enter__(self) -> "GitObjects":
        return self

    def __exit__(self, *_a: Any) -> None:
        self._p.kill()
        self._p.communicate()

    def resolve(self, rev: str) -> str:
        """The object id a name stands for here. A full id is itself: git is not asked."""
        try:
            _algo(rev)
            return rev
        except ValidationError:
            return _git(self.repo, "rev-parse", "--verify", "-q", "--end-of-options", f"{rev}^{{}}").decode().strip()

    def read(self, oid: str) -> tuple[str, bytes]:
        """(kind, content) of an object, hashed."""
        algo = _algo(oid)
        try:
            self._p.stdin.write(oid.encode() + b"\n")
            self._p.stdin.flush()
            head = self._p.stdout.readline().decode(errors="replace").split()
            body = self._p.stdout.read(int(head[2]) + 1)[:-1] if len(head) == 3 and head[0] == oid and head[2].isdigit() else None
        except OSError as e:
            raise Unavailable(f"git cat-file stopped: {e}") from None
        if body is None or len(body) != int(head[2]) or _obj(algo, head[1].encode(), body).hex() != oid:
            raise TreeRefused(f"the object {oid} of the run's repository is missing or altered: its content is not the one of its id")
        return head[1], body

    def _of_kind(self, oid: str, kind: str) -> bytes:
        got, body = self.read(oid)
        if got != kind:
            raise TreeRefused(f"the object {oid} of the run's repository is a {got}, not a {kind}")
        return body

    def commit(self, oid: str) -> Commit:
        if oid not in self._commits:
            head = [line.split(b" ") for line in self._of_kind(oid, "commit").split(b"\n\n", 1)[0].split(b"\n")]
            when = next((f[-2] for f in head if f[0] == b"committer" and len(f) > 2), b"0")
            self._commits[oid] = Commit(next(f[1] for f in head if f[0] == b"tree").decode(),
                                        tuple(f[1].decode() for f in head if f[0] == b"parent"), int(when) if when.isdigit() else 0)
        return self._commits[oid]

    def tree_of(self, oid: str) -> str:
        """The tree of a commit or tree id."""
        return oid if self.read(oid)[0] == "tree" else self.commit(oid).tree

    def _history(self, oid: str) -> Iterator[str]:
        """The commit and all before it, the newest date first."""
        seen, todo = {oid}, [(-self.commit(oid).at, oid)]
        while todo:
            _at, c = heapq.heappop(todo)
            yield c
            for p in self.commit(c).parents:
                if p not in seen:
                    seen.add(p)
                    heapq.heappush(todo, (-self.commit(p).at, p))

    def fork(self, base: str, oid: str) -> str | None:
        """The commit where the history of ``oid`` left the one of ``base``: ``base`` itself where it is part of it; None: they share none."""
        if base in self._history(oid):
            return base
        before = set(self._history(base))
        return next((c for c in self._history(oid) if c in before), None)

    def entries(self, tree: str) -> dict[bytes, tuple[str, str]]:
        """name -> (mode, id) of one directory."""
        body, n, out = self._of_kind(tree, "tree"), len(tree) // 2, {}
        while body:
            meta, _, rest = body.partition(b"\0")
            mode, _, name = meta.partition(b" ")
            if not name or len(rest) < n or name in out:
                raise TreeRefused(f"the directory {tree} of the run's repository is no valid git tree")
            out[name], body = (mode.decode(errors="replace").lstrip("0"), rest[:n].hex()), rest[n:]
        return out

    def files(self, tree: str | None, other: str | None = None, at: bytes = b"") -> Iterator[tuple[bytes, str, str]]:
        """(path, mode, id) of every file in ``tree`` that is not the same in ``other``."""
        if tree is None or tree == other:
            return
        there = self.entries(other) if other is not None else {}
        for name, (mode, oid) in self.entries(tree).items():
            was = there.get(name)
            if mode == _DIR:
                yield from self.files(oid, was[1] if was is not None and was[0] == _DIR else None, at + name + b"/")
            elif was != (mode, oid):
                yield at + name, mode, oid

    def text(self, mode: str, oid: str) -> str:
        """The content as text; "" for a submodule and for a binary file."""
        body = b"" if mode == _LINK else self._of_kind(oid, "blob")
        return "" if b"\0" in body else body.decode("utf-8", "surrogateescape")


__all__ = ["Commit", "GitObjects"]
