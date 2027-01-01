"""What the protected governance branch says now (phase 7; CR-0191, the platform grant).

:class:`GovernanceHead` reads files of the branch for a plane. Each use asks the host of the branch which commit is its head, over TLS, and reads the
files out of exactly that commit: git checks that they belong to it. An answer counts for :data:`KEPT_S` seconds, so that one request asks once.

The head must also be the last one this plane saw, or come after it in the history of the branch. A branch that was put back to an older state is
refused, and so is an answer nobody confirmed: `Unavailable`, and whoever asked gives no permission.

Trusted, and who can write it: the branch (the owners', by reviewed changes) and TLS to its host. `state` is the plane's own folder with the copy of
the branch and the last head seen: who empties it takes the second check away and not the first."""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable, Iterable

from asmh.core.api import Unavailable
from asmh.security.register_source import _git, head

KEPT_S = 5.0
SEEN = "refs/asmh/seen"


class GovernanceHead:
    def __init__(self, url: str, ref: str, state: Path, files: Iterable[str], *, clock: Callable[[], float] = time.monotonic):
        self.url, self.ref, self.state, self.files, self.clock = url, ref, Path(state), tuple(files), clock
        self._lock, self._kept = threading.Lock(), None                            # (when, commit, {file: text})

    def __call__(self) -> dict[str, str | None]:
        """{file: its text at the head now; None: the branch has no such file}."""
        with self._lock:
            kept, self._kept = self._kept, None                                    # whatever goes wrong now, no copy is left that nobody confirmed
            at = self.clock()
            if kept is None or not 0 <= at - kept[0] <= KEPT_S:
                commit = head(self.url, self.ref)
                kept = (at, commit, kept[2] if kept is not None and kept[1] == commit else self._read(commit))
            self._kept = kept
            return dict(kept[2])

    def _read(self, commit: str) -> dict[str, str | None]:
        repo = ("-C", str(self.state))
        if not (self.state / "HEAD").is_file():
            self.state.mkdir(parents=True, exist_ok=True)
            _git("init", "-q", "--bare", str(self.state))
        _git(*repo, "fetch", "-q", "--no-tags", "--", self.url, commit)
        seen = _git(*repo, "for-each-ref", "--format=%(objectname)", SEEN).strip()
        if seen and seen != commit and _git(*repo, "rev-list", "--max-count=1", seen, f"^{commit}").strip():
            raise Unavailable(f"the head of {self.ref} is {commit[:12]}, which does not come after {seen[:12]}, seen here before: the branch was put back")
        out = {}
        for f in self.files:
            there = _git(*repo, "ls-tree", "--name-only", commit, "--", f).strip()
            out[f] = _git(*repo, "show", f"{commit}:{f}") if there else None
        _git(*repo, "update-ref", SEEN, commit)
        return out


__all__ = ["GovernanceHead", "KEPT_S"]
