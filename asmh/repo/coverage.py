"""C08.2 coverage maps: per-test line and symbol coverage from the last full test run, stored with its commit.

A map is evidence about ONE commit. For a file changed after that commit the map is stale (C08.2), and impact
analysis reports MISSING_COVERAGE for it instead of trusting old lines.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, record_digest
from asmh.repo.sources import git_text

MAP_FORMAT = "asmh-coverage-map/1"
_COMMIT = re.compile(r"^[0-9a-f]{40}\Z")


@dataclass
class CoverageMap:
    commit: str
    tests: dict[str, dict[str, list[int]]] = field(default_factory=dict)    # test id -> file -> covered lines
    complete_run: bool = True          # produced by a full test run (C08.2); a partial run is never authoritative
    opaque: set[str] = field(default_factory=set)    # tests that ran code the map cannot see (another process): always selected

    def __post_init__(self) -> None:
        if not _COMMIT.match(self.commit):
            raise ValidationError("a coverage map binds a full 40-hex commit id")

    def to_record(self) -> dict[str, Any]:
        return {"format": MAP_FORMAT, "commit": self.commit, "complete_run": self.complete_run,
                **({"opaque": sorted(self.opaque)} if self.opaque else {}),
                "tests": {t: {f: sorted(set(ls)) for f, ls in sorted(fs.items())} for t, fs in sorted(self.tests.items())}}

    def digest(self) -> str:
        return record_digest(self.to_record())

    @classmethod
    def from_record(cls, rec: Mapping[str, Any]) -> "CoverageMap":
        if rec.get("format") != MAP_FORMAT:
            raise ValidationError(f"not a {MAP_FORMAT} record")
        return cls(rec["commit"], {t: {f: list(ls) for f, ls in fs.items()} for t, fs in rec["tests"].items()},
                   bool(rec["complete_run"]), set(rec.get("opaque") or ()))

    @classmethod
    def from_executed(cls, executed: Mapping[str, Iterable[str]] | None, index: Any) -> "CoverageMap | None":
        """The map of the indexed commit from {own test: definitions it executed} (``path::qualname``, "*" for another
        process), each definition counting with its indexed lines. None: nothing was recorded. The run is complete only
        when every test of the index is one the record knows and every definition it names is found in the index."""
        if not executed:
            return None
        defs: dict[str, list[Any]] = {}
        for s in index.symbols.values():
            defs.setdefault(f"{s.file}::{s.qualname.split('#')[0]}", []).append(s)
        tests: dict[str, dict[str, list[int]]] = {}
        opaque, complete = set(), True
        for t, ids in executed.items():
            path, _, qual = t.partition("::")
            tid = f"{path}::{qual.replace('.', '::')}"
            files = tests.setdefault(tid, {})
            for i in ids:
                if i == "*":
                    opaque.add(tid)
                    continue
                f, _, q = i.partition("::")
                while f"{f}::{q}" not in defs and "." in q:      # a function the index does not name: the one around it
                    q = q.rpartition(".")[0]
                if f"{f}::{q}" not in defs:
                    complete = False
                for s in defs.get(f"{f}::{q}", ()):
                    files.setdefault(f, []).extend(range(s.start, s.end + 1))
        for t, node in index.tests.items():
            f = index.files.get(index.file_of(node)) or {}
            if t not in tests and not (f.get("lang") == "python" and node.startswith("file:")):
                complete = False                                  # a test that did not run, or that no recorder watches
        return cls(index.commit, tests, complete, opaque)

    @classmethod
    def from_coverage_py(cls, report: Mapping[str, Any], commit: str, *, root_prefix: str = "") -> "CoverageMap":
        """A coverage.py JSON report produced with dynamic contexts per test (`--cov-context=test` or
        `dynamic_context = test_function`, `coverage json --show-contexts`). Context names are pytest node ids,
        optionally suffixed with `|run`, `|setup` or `|teardown`; setup and teardown count for the test."""
        files = report.get("files")
        if not isinstance(files, dict):
            raise ValidationError("not a coverage.py JSON report")
        tests: dict[str, dict[str, list[int]]] = {}
        for path, data in files.items():
            ctxs = data.get("contexts")
            if ctxs is None:
                raise ValidationError("the coverage report has no per-test contexts (run with --show-contexts)")
            rel = path[len(root_prefix):] if root_prefix and path.startswith(root_prefix) else path
            for line, names in ctxs.items():
                for n in names:
                    if not n:
                        continue              # the empty context: module import time, not attributable to one test
                    t = n.split("|", 1)[0]
                    tests.setdefault(t, {}).setdefault(rel, []).append(int(line))
        return cls(commit, tests)

    def tests_covering(self, file: str, lines: Iterable[int] | None) -> set[str]:
        ls = None if lines is None else set(lines)
        return {t for t, fs in self.tests.items() if file in fs and (ls is None or ls & set(fs[file]))}

    def covered_files(self) -> set[str]:
        return {f for fs in self.tests.values() for f in fs}


def changed_since(root: str | Path, since: str, until: str) -> set[str] | None:
    """Files changed between two commits, or None if `since` is unknown to the repository (the map cannot be
    placed in history, so every file is stale)."""
    r = subprocess.run(["git", "-C", str(root), "diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", since, until],
                       capture_output=True)
    if r.returncode != 0:
        return None
    return set(git_text(r.stdout).split("\0")) - {""}


__all__ = ["MAP_FORMAT", "CoverageMap", "changed_since"]
