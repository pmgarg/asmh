"""C08.3 conservative change-impact analysis (FR-RU-02), producing a K5 `impact-analysis-report`.

```
seeds     = changed files + definitions containing changed lines + keys of changed configuration files
affected  = reverse closure of seeds over the index edges, to a FIXPOINT (no depth limit)
uncertain = dynamic sites that may reach affected code, generated code without known inputs, external interfaces,
            configuration keys with no static reader, unparsed files mentioning affected names, affected C and C++ files read
            only after a macro was set aside (the index's ``repaired``: an error may be hidden there), a stale index,
            missing or stale coverage
completeness = COMPLETE iff nothing is uncertain and the fixpoint was reached within the cost limit
scope     = SELECTED if COMPLETE; EXPANDED (all tests of every affected component and of every consumer of an
            affected external interface) if APPROXIMATE; FULL_SUITE on a stale index, a hit cost limit or a
            safety-critical component
```

A changed path the base index does not hold (an added file, the new name of a rename, a submodule) has no node, so no
edge can show who it reaches: it may shadow a module, be loaded by a test runner, or hold a test nobody selected. It is
always uncertain (STALE_INDEX kind: the index is partial for it), never dropped. A path `_added_file_scope` can bound
(a new test module, a new module inside an indexed Python package that no sibling name collides with) expands to its
component, every file naming it and itself; every other one needs the FULL_SUITE. The same holds for a changed or
deleted file whose readers the graph cannot see: build, dependency and test-runner configuration (`BUILD_CONTROL`) is
FULL_SUITE, any other non-source, non-configuration file is uncertain and followed by textual mention. An analysis of
a change that selects no test of a repository that has tests is never reported as sufficient: the scope is FULL_SUITE.

Precision choices that cannot lose a dependent: a member access depends on every definition of that name; a changed
line outside any definition makes the whole file a seed (module-level code runs on import), and members are found by
their callers. One edge kind is not followed upward: `contains`. A file or type is not affected because one of
its definitions is (the definition's own dependents are followed instead, and member calls resolve by name to every
definition); a change to module-level or type-level lines seeds the file or type itself.
"""
from __future__ import annotations

import re
import subprocess
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, record_digest
from asmh.repo.coverage import CoverageMap, changed_since
from asmh.repo.index import HUB_PREFIXES, TEST_FILE, RepoIndex
from asmh.repo.sources import git_text, tree_file

COST_LIMIT = 200_000            # graph steps (LLD C08.3, TBC)
SCHEMA = "artifacts/impact-analysis-report.schema.json"
COMPONENT_ROOTS = ("src", "packages", "apps", "services", "libs", "lib", "cmd", "internal", "modules", "components",
                   "crates", "pkg")
# Files that decide how everything is built, installed or tested: no edge shows what they reach.
BUILD_CONTROL = re.compile(
    r"(^|/)(conftest\.py|pyproject\.toml|setup\.(py|cfg)|tox\.ini|pytest\.ini|\.?coveragerc|MANIFEST\.in|Pipfile(\.lock)?|"
    r"[^/]*requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|uv\.lock|poetry\.lock|noxfile\.py|environment\.ya?ml|"
    r"package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-(lock|workspace)\.yaml|\.npmrc|\.yarnrc[^/]*|"
    r"tsconfig[^/]*\.json|babel\.config\.[^/]*|\.babelrc[^/]*|(jest|vitest|vite|webpack|rollup|playwright|karma)[^/]*\.config\.[^/]*|"
    r"Cargo\.(toml|lock)|build\.rs|rust-toolchain[^/]*|go\.(mod|sum|work)|pom\.xml|build\.gradle(\.kts)?|"
    r"settings\.gradle(\.kts)?|gradle\.properties|CMakeLists\.txt|[^/]*\.cmake|CMakePresets\.json|meson\.build|BUILD(\.bazel)?|"
    r"WORKSPACE|(GNU)?[Mm]akefile|[^/]*\.mk|configure(\.ac)?|Dockerfile[^/]*|docker-compose[^/]*|compose\.ya?ml|"
    r"\.gitmodules|\.gitattributes|\.python-version|\.nvmrc|\.tool-versions|[^/]*\.pth)$|(^|/)\.github/|(^|/)\.gitlab-ci")
CHANGED_AND_IMPACTED, WHOLE_REPOSITORY = "CHANGED_AND_IMPACTED", "WHOLE_REPOSITORY"
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class Change:
    base_commit: str
    head_commit: str
    lines: dict[str, set[int] | None] = field(default_factory=dict)   # path -> changed base lines; None = whole file

    @property
    def changed_files(self) -> list[str]:
        return sorted(self.lines)


def _diff_hunks(root: str | Path, base: str, head: str) -> tuple[str, str, dict[str, list[tuple[int, int, int, int]] | None]]:
    """(base commit, head commit, {path: [(base line, count, head line, count)]}); None: the whole file changed."""
    def git(*a: str) -> str:
        r = subprocess.run(["git", "-C", str(root), *a], capture_output=True)
        if r.returncode != 0:
            raise ValidationError(f"git {' '.join(a)}: {git_text(r.stderr).strip()[:200]}")
        return git_text(r.stdout)
    b = git("rev-parse", "--verify", f"{base}^{{commit}}").strip()
    h = git("rev-parse", "--verify", f"{head}^{{commit}}").strip()
    out: dict[str, list[tuple[int, int, int, int]] | None] = {}
    # the names come NUL-separated from git: a quoted or odd path (non-ASCII, a space, " b/") is never lost by parsing
    names = {n for n in git("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", b, h).split("\0") if n}
    cur: str | None = None
    for line in git("-c", "core.quotePath=false", "diff", "-U0", "--no-renames", "--no-color", "--no-ext-diff",
                    "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", b, h).split("\n"):
        if line.startswith("diff --git "):
            rest = line[len("diff --git "):]            # without renames both sides name the same path
            half = rest[2:(len(rest) - 1) // 2]
            cur = half if rest == f"a/{half} b/{half}" and half in names else None
            if cur is not None:
                out.setdefault(cur, [])
        elif line.startswith("Binary files") and cur is not None:
            out[cur] = None
        elif cur is not None and out[cur] is not None and (m := _HUNK.match(line)):
            a, n, c, k = (int(m.group(i) if m.group(i) is not None else 1) for i in (1, 2, 3, 4))
            out[cur].append((a, n, c, k))
    # no hunk (a mode-only change), or hunks that could not be attributed: the whole file changed
    return b, h, {p: out.get(p) or None for p in names | set(out)}


def _span(at: int, count: int) -> Iterable[int]:
    return range(at, at + count) if count else (max(at, 1), at + 1)      # no line on this side: the lines around the place


def diff_change(root: str | Path, base: str, head: str) -> Change:
    """The change between two commits with the changed lines in BASE coordinates (an insertion counts against the
    lines around it)."""
    b, h, hunks = _diff_hunks(root, base, head)
    return Change(b, h, {p: None if hs is None else {x for a, n, _c, _k in hs for x in _span(a, n)} for p, hs in hunks.items()})


# What an entry of the report's ``uncertainty`` says about WHICH CODE the change may reach, for :func:`mutation_scope`.
_OWN_FILE = frozenset({"DYNAMIC_DISPATCH", "FUNCTION_POINTER", "REFLECTION", "MACRO_OR_TEMPLATE", "GENERATED_CODE", "UNPARSED_FILE",
                       "EXTERNAL_INTERFACE", "IPC_OR_PROTOCOL"})
_TESTS_ONLY = "MISSING_COVERAGE"       # `analyse` reads coverage after the closure, to select tests: it says nothing about reach


def _uncertain_files(index: RepoIndex, entry: Mapping[str, str]) -> set[str] | None:
    """The indexed files an uncertainty of :func:`analyse` adds, as a whole, to the mutation scope; None: its location cannot be
    placed. A dynamic, generated, templated, unparsed or external place: its file (its callers are in the closure). A changed
    path without a node, or configuration without a known reader: its component, as the report's own expansion says, unless
    the path is one :func:`_added_file_scope` bounds, whose dependents (every file naming it) the closure holds."""
    kind, at = entry["kind"], entry["location"]
    if kind == _TESTS_ONLY:
        return set()
    if kind in _OWN_FILE:
        if f"if:{at}" in index.interfaces:
            f = index.file_of(f"if:{at}")            # a table or topic has no file of its own; its consumers are in the closure
            return {f} & set(index.files)
        f = next((x for x in (at, at.rpartition(":")[0]) if x in index.files), None)
        return None if f is None else {f}
    if kind not in ("STALE_INDEX", "CONFIG_WIRING"):
        return None
    path = at if at in index.files else at.split("#", 1)[0]
    if kind == "STALE_INDEX" and _added_file_scope(path, index) == "BOUNDED":
        return set()
    comp = component_of(path, index)
    return {f for f in index.files if component_of(f, index) == comp}


def mutation_scope(index: RepoIndex, root: str | Path, report: Mapping[str, Any]) -> dict[str, Any]:
    """Owner decision 8 of 2026-12-24: what level 3 mutates in a change to an existing repository, in HEAD coordinates: the changed
    lines (all of an added file), and the code ``report`` (the impact analysis of exactly this change) names: each affected
    symbol's lines, and the whole of an affected file of which no symbol is named. ``root`` holds both commits.

    An APPROXIMATE report is used too, and only ever WIDENS that: every uncertainty it names adds the code it may stand for
    (:func:`_uncertain_files`), and a file of which every definition is affected is taken whole. The scope says that it is
    APPROXIMATE and lists every uncertainty with the files it added, so no reader takes it for a complete one.

    ``changed`` holds the changed lines alone, in every scope: level 3 draws from them first (asmh.verify.mutation).

    WHOLE_REPOSITORY, with the reason, when the report is not usable: a stale index, no fixpoint, the cost limit, another
    change than the repository holds, or an uncertainty that names no place the index knows."""
    change = report["change"]
    out: dict[str, Any] = {"base_commit": change["base_commit"], "head_commit": change["head_commit"],
                           "impact_report_digest": record_digest(dict(report)), "completeness": report["completeness"]}
    end, unsure = report["closure"], list(report["uncertainty"])
    b, h, hunks = _diff_hunks(root, change["base_commit"], change["head_commit"])
    own = {p: None if hs is None else [[min(s), max(s)] for _a, _n, c, k in hs if (s := _span(c, k))] for p, hs in hunks.items()}
    out["changed"] = {p: None if v is None else [list(x) for x in v] for p, v in sorted(own.items())}

    def whole(why: str) -> dict[str, Any]:
        return {**out, "mode": WHOLE_REPOSITORY, "reason": why}
    if not report["index_fresh"] or not end["fixpoint"] or end["cost_limit_hit"]:
        return whole(f"the impact analysis is not usable: index fresh {report['index_fresh']}, fixpoint {end['fixpoint']}, "
                     f"cost limit hit {end['cost_limit_hit']}")
    if report["completeness"] != "COMPLETE" and not unsure:
        return whole(f"the impact analysis is {report['completeness']} and names no uncertainty")
    if index.commit != change["base_commit"]:
        return whole("the index is of another commit than the change's base")
    if (b, h) != (change["base_commit"], change["head_commit"]) or sorted(hunks) != sorted(change["changed_files"]):
        return whole("the impact analysis names another change than the repository holds")
    lines: dict[str, list[list[int]] | None] = own

    def moved(path: str, line: int) -> int:
        return line + sum(k - n for a, n, _c, k in hunks.get(path) or () if (a + n - 1 if n else a) < line)
    ids = {"sym:" + s for s in report["affected"]["symbols"]}
    if ids - set(index.symbols):
        return whole("the impact analysis names definitions the index does not hold")
    named = [index.symbols[i] for i in sorted(ids)]
    for s in named:
        if lines.setdefault(s.file, []) is not None:
            lines[s.file].append([moved(s.file, s.start), moved(s.file, s.end)])
    for f in set(report["affected"]["files"]) - {s.file for s in named} - set(hunks):
        lines[f] = None
    if unsure:
        for f in {s.file for s in named}:
            if set(index.symbols_at(f, None)) <= ids:
                lines[f] = None                  # affected as a file, or as good as: its module-level lines too
        out["uncertainty"] = []
        for u in unsure:
            added = _uncertain_files(index, u)
            if added is None:
                return whole(f"the impact analysis is {report['completeness']}: {u['kind']} at {u['location']} names no indexed place")
            lines.update(dict.fromkeys(added))
            out["uncertainty"].append({"kind": u["kind"], "location": u["location"], "widened_to": sorted(added)})
    return {**out, "mode": CHANGED_AND_IMPACTED, "lines": {p: None if v is None else sorted(v) for p, v in sorted(lines.items())}}


def _module_name(path: str) -> str:
    """The name other files use for `path`: its stem, or its directory for a package or index file."""
    parts = path.split("/")
    stem = parts[-1].split(".", 1)[0]
    return parts[-2] if stem in ("__init__", "index", "mod", "main") and len(parts) > 1 else stem


def _added_file_scope(path: str, index: RepoIndex) -> str:
    """BOUNDED when the reach of a path the index does not hold can be over-approximated by its component plus every
    file naming it; else FULL_SUITE. Only two cases are bounded, both Python: a new test module, and a new module in a
    directory that is already an indexed package (its import name is qualified by the package, so it cannot shadow a
    top-level or installed module) with no sibling module or package of the same name."""
    parts = path.split("/")
    if not path.endswith(".py") or "\\" in path or BUILD_CONTROL.search(path) or parts[-1] in ("__init__.py", "__main__.py"):
        return "FULL_SUITE"
    if any(f == path or f.startswith(path + "/") for f in index.files):
        return "FULL_SUITE"
    d, stem = "/".join(parts[:-1]), parts[-1][:-3]
    pre = d + "/" if d else ""
    if any(f.startswith(f"{pre}{stem}/") or f.startswith(f"{pre}{stem}.") for f in index.files):
        return "FULL_SUITE"                                   # shadows, or is shadowed by, a sibling
    if TEST_FILE.search(path) and (parts[-1].startswith("test_") or parts[-1].endswith("_test.py")):
        return "BOUNDED"
    return "BOUNDED" if d and f"{d}/__init__.py" in index.files and not TEST_FILE.search(path) else "FULL_SUITE"


def component_of(path: str, index: RepoIndex | None = None) -> str:
    parts = path.split("/")
    if len(parts) == 1:
        return "."
    if parts[0] in COMPONENT_ROOTS and len(parts) > 2:
        return "/".join(parts[:2])
    if index is not None and f"{parts[0]}/__init__.py" in index.files and len(parts) > 2:
        return "/".join(parts[:2])
    return parts[0] if len(parts) == 2 or parts[0] not in COMPONENT_ROOTS else "/".join(parts[:2])


def analyse(index: RepoIndex, change: Change, *, project_id: str, version: int = 1,
            produced_by: Mapping[str, Any], coverage: CoverageMap | None = None,
            trace: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
            trace_unknown: Mapping[str, str] | None = None,
            safety_critical: Iterable[str] = (), cost_limit: int = COST_LIMIT,
            root: str | Path | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The impact-analysis-report for `change` against `index` (which should be the index of the base commit).

    trace: requirement id -> {"implemented_by": [paths or index nodes], "verified_by": [test ids]} (C18 trace edges).
    trace_unknown: path or index node ("*": any) -> why the trace cannot say which requirement it serves: an affected one is
    MISSING_COVERAGE, as the tests linked to its requirement are not known.
    safety_critical: component prefixes marked safety-critical (scope FULL_SUITE when affected); "*" marks every one.
    """
    rootp = Path(root) if root is not None else index.root
    rev = index.reverse()
    uncertainty: list[dict[str, str]] = []

    def uncertain(kind: str, location: str, expansion: str) -> None:
        u = {"kind": kind, "location": location, "expansion": expansion}
        if u not in uncertainty:
            uncertainty.append(u)

    # ---------------------------------------------------------------- freshness
    fresh = index.commit == change.base_commit
    if not fresh and rootp is not None:
        moved = changed_since(rootp, index.commit, change.base_commit)
        fresh = moved is not None and not moved
    if not fresh:
        uncertain("STALE_INDEX", f"index {index.commit[:12]} vs base {change.base_commit[:12]}",
                  "full regression suite")

    # ---------------------------------------------------------------- seeds
    seeds: set[str] = set()
    module_level: set[str] = set()
    full_suite: list[str] = []            # changed paths whose reach nothing here can bound
    unread: set[str] = set()              # changed paths followed by textual mention of their name
    for path, lines in change.lines.items():
        for p, f in index.files.items():                         # what a link leads to is also what stands at the link's own path
            if f.get("link") and (path == f["link"] or path.startswith(f["link"] + "/") or f["link"] == "."):
                seeds.update((f"file:{p}", *index.symbols_at(p, None)))
                module_level.add(f"file:{p}")
                unread.add(p)
                uncertain("CONFIG_WIRING", p, f"a link to {f['link']}: itself, its component's tests and every file naming it")
        if path not in index.files:
            bounded = _added_file_scope(path, index) == "BOUNDED"
            uncertain("STALE_INDEX", path, "not in the base index: " + (
                "itself, its component's tests and every file naming it" if bounded else "full regression suite"))
            if not bounded:
                full_suite.append(path)
            seeds.add(f"file:{path}")
            module_level.add(f"file:{path}")
            unread.add(path)
            continue
        if BUILD_CONTROL.search(path):
            full_suite.append(path)
            uncertain("CONFIG_WIRING", path, "build, dependency or test-runner configuration: full regression suite")
        elif "\\" in path:                    # a byte that is no UTF-8, escaped (asmh.repo.sources.git_text)
            full_suite.append(path)
            uncertain("CONFIG_WIRING", path, "who names a file with such a name cannot be found: full regression suite")
        elif index.files[path]["role"] == "other" or index.files[path]["role"] == "config" and (
                path in index.unparsed or not any(k["file"] == path for k in index.config_keys.values())):
            unread.add(path)
            uncertain("CONFIG_WIRING", path, "readers of this file are not in the index: every file naming it and its "
                                             "component's tests")
        syms = index.innermost_symbols(path, lines)
        seeds.update(syms)
        defined = [index.symbols[x] for x in index.symbols_at(path, None)]
        if lines is None or not defined or any(not any(d.start <= ln <= d.end for d in defined) for ln in lines):
            module_level.add(f"file:{path}")        # module-level code, a non-source file or an unknown extent
            seeds.add(f"file:{path}")
        if index.files[path]["role"] == "config":
            seeds.update(n for n, k in index.config_keys.items() if k["file"] == path)

    # ---------------------------------------------------------------- closure to a fixpoint
    affected: set[str] = set()
    depth: dict[str, int] = {}
    steps = 0
    cost_hit = False
    queue: deque[str] = deque()

    def push(node: str, d: int) -> None:
        if node not in affected:
            affected.add(node)
            depth[node] = d
            queue.append(node)

    for s in sorted(seeds):
        push(s, 0)

    dyn_by_kind: dict[str, list[dict[str, Any]]] = {}
    for site in index.dynamic:
        dyn_by_kind.setdefault(site["kind"], []).append(site)
    expanded_dynamic: set[str] = set()

    def drain() -> None:
        nonlocal steps, cost_hit
        while queue:
            n = queue.popleft()
            for src, kind in rev.get(n, ()):
                steps += 1
                if steps > cost_limit:
                    cost_hit = True
                    queue.clear()
                    return
                if kind == "contains":
                    continue            # a container is not affected by a member's body (see module docstring)
                push(src, depth[n] + 1)

    drain()
    # Dynamic sites may call affected definitions without any edge: expand to every such site, then re-close.
    while not cost_hit:
        callable_affected = any(a.startswith("sym:") and index.symbols.get(a) is not None
                                and index.symbols[a].kind in ("FUNCTION", "METHOD", "CLASS", "IMPL") for a in affected)
        if not callable_affected:
            break
        before = len(affected)
        near = _near_files(index, affected)
        for kind in ("DYNAMIC_DISPATCH", "FUNCTION_POINTER", "REFLECTION"):
            for site in dyn_by_kind.get(kind, ()):
                key = f"{site['file']}:{site['line']}:{kind}"
                if key in expanded_dynamic:
                    continue
                if not _may_reach(site, kind, affected, index, near):
                    continue
                expanded_dynamic.add(key)
                uncertain(kind, f"{site['file']}:{site['line']}",
                          f"dynamic call site '{site['detail']}' treated as a caller of the affected code")
                push(site["node"], max(depth.values(), default=0) + 1)
        drain()
        if len(affected) == before:
            break
    fixpoint = not cost_hit

    # ---------------------------------------------------------------- uncertainty of affected nodes
    for site in dyn_by_kind.get("MACRO_OR_TEMPLATE", ()):
        if site["node"] in affected:
            uncertain("MACRO_OR_TEMPLATE", f"{site['file']}:{site['line']}",
                      f"every user of {site['detail']} (call edges) and the files including it")
    for site in dyn_by_kind.get("GENERATED_CODE", ()):
        if site["node"] in affected or index.file_of(site["node"]) in change.lines:
            uncertain("GENERATED_CODE", site["file"], "generator unknown: every consumer of the generated file")
    for n in sorted(affected):
        f = index.file_of(n)
        if n.startswith("file:") and f and index.files.get(f, {}).get("generated"):
            for q in index.files[f].get("generator_inputs", []):
                push(f"file:{q}", depth[n] + 1)
        if n in index.interfaces:
            meta = index.interfaces[n]
            if meta["kind"] in ("TOPIC", "PROTOCOL_MESSAGE"):
                uncertain("IPC_OR_PROTOCOL", n[3:], "all known consumers in the index; consumers outside the "
                                                     "repository are unknown")
            if meta.get("external"):
                uncertain("EXTERNAL_INTERFACE", n[3:], "all known consumers in the index and their tests")
        if n.startswith("cfg:") and not any(not s.startswith(HUB_PREFIXES) or rev.get(s)
                                            for s, k in rev.get(n, ()) if k in ("reads_config", "resolves")):
            uncertain("CONFIG_WIRING", n[4:], "no static reader found: tests of the component owning the file")
        if f and f in index.unparsed and index.files.get(f, {}).get("role") in ("source", "unsupported_source"):
            uncertain("UNPARSED_FILE", f, "whole file treated as affected; tests of its component")
    drain()
    # A changed path with no node or no edges in the index: every file that names it depends on it.
    for path in sorted(unread):
        leaf = path.rsplit("/", 1)[-1]
        wanted = {_module_name(path), leaf} if path.endswith(".py") else {leaf}
        pat = re.compile(r"(?<![\w-])(" + "|".join(sorted(map(re.escape, wanted))) + r")(?![\w-])")
        for f in sorted(index.files):
            if f == path or index.files[f]["role"] == "other":
                continue
            try:
                txt = tree_file(rootp, f).read_text("utf-8", "replace") if rootp is not None else None
            except OSError:
                txt = None
            if txt is None:                                    # cannot be read here: nobody is excluded
                if path not in full_suite:
                    full_suite.append(path)
                break
            if pat.search(txt):
                push(f"file:{f}", 1)
                for x in index.symbols_at(f, None):
                    push(x, 1)
    drain()
    # Unparsed source files may reference affected definitions invisibly: a textual mention adds them.
    names = {index.symbols[a].name for a in affected if a in index.symbols and len(index.symbols[a].name) >= 3}
    if names and rootp is not None:
        pat = re.compile(r"\b(" + "|".join(sorted(map(re.escape, names))) + r")\b")
        for f in sorted(index.unparsed):
            if index.files.get(f, {}).get("role") not in ("source", "unsupported_source"):
                continue
            try:
                txt = tree_file(rootp, f).read_text("utf-8", "replace")
            except OSError:
                txt = ""
            if pat.search(txt) or not txt:
                push(f"file:{f}", 1)
                uncertain("UNPARSED_FILE", f, "mentions an affected name; treated as a dependent")
        drain()

    # ---------------------------------------------------------------- tests
    affected_files = {index.file_of(n) for n in affected} - {None}
    for f in sorted(affected_files & set(index.repaired)):
        uncertain("MACRO_OR_TEMPLATE", f, f"parsed only with macros set aside ({index.repaired[f]}): tests of its component"[:400])
    tests: set[str] = set()
    for t, node in index.tests.items():
        tf = index.file_of(node)
        if node in affected or f"file:{tf}" in affected:
            tests.add(t)
    if coverage is not None:
        moved = changed_since(rootp, coverage.commit, change.base_commit) if rootp is not None else None
        if not coverage.complete_run:
            uncertain("MISSING_COVERAGE", f"coverage map {coverage.commit[:12]}", "map is from a partial run")
        tests |= coverage.opaque
        if not coverage.covered_files() & set(index.files):
            moved = None                # the map names no file of this repository: it is not evidence about it
        for f in sorted(affected_files):
            if f not in index.files or index.files[f]["role"] != "source" or index.files[f].get("test"):
                continue
            if moved is None or f in moved:
                uncertain("MISSING_COVERAGE", f, "coverage map stale for this file: tests of its component")
                continue
            lines: set[int] = set()
            whole = False
            for n in affected:
                if n in index.symbols and index.symbols[n].file == f:
                    lines.update(range(index.symbols[n].start, index.symbols[n].end + 1))
                elif n == f"file:{f}" and n in module_level:
                    whole = True
            if f in change.lines:
                cl = change.lines[f]
                whole = whole or cl is None
                lines.update(cl or ())
            tests |= coverage.tests_covering(f, None if whole else lines)
            blind = [index.symbols[s] for s in seeds if s in index.symbols and index.symbols[s].file == f
                     and index.symbols[s].kind in ("FUNCTION", "METHOD")]
            if f not in coverage.covered_files():
                uncertain("MISSING_COVERAGE", f, "no test of the coverage map executes this file: tests of its component")
            elif blind := sorted(s.qualname for s in blind if not coverage.tests_covering(f, range(s.start, s.end + 1))):
                uncertain("MISSING_COVERAGE", f, f"no test executes the changed {blind[:5]}: tests of its component")
    else:
        for f in sorted(affected_files):
            if index.files.get(f, {}).get("role") == "source" and not index.files[f].get("test"):
                uncertain("MISSING_COVERAGE", f, "no coverage map: tests of its component")
    requirements: set[str] = set()
    linked: set[str] = set()

    def touched(node: str) -> bool:              # a symbol counts with its whole file: a member's change names no container
        return node in affected_files or node in affected or node.partition("::")[0] in affected_files
    for req, links in (trace or {}).items():
        if any(map(touched, links.get("implemented_by", ()))):
            requirements.add(req)
            linked.update(links.get("verified_by", ()))
    tests |= linked
    for node, reason in sorted((trace_unknown or {}).items()):
        if node == "*" or touched(node):
            uncertain("MISSING_COVERAGE", "trace links" if node == "*" else node, f"{reason}: tests of its component"[:300])

    # ---------------------------------------------------------------- completeness and scope
    complete = not uncertainty and fixpoint
    components = sorted({component_of(f, index) for f in affected_files})
    critical = [c for c in components if any(s == "*" or c == s or c.startswith(s.rstrip("/") + "/") for s in safety_critical)]
    added_tests = {p for p in change.lines if p not in index.files and TEST_FILE.search(p)
                   and not BUILD_CONTROL.search(p) and p.rsplit("/", 1)[-1] != "__init__.py"}
    # a test module the change adds is in no index: it is selected by its path (level 1 runs it if the candidate has it)
    if not fresh or full_suite or cost_hit or critical:
        scope = "FULL_SUITE"
        tests = set(index.tests) | linked
    elif complete:
        scope = "SELECTED"
    else:
        scope = "EXPANDED"
        tests |= _component_tests(index, rev, components, affected)
    if change.lines and index.tests and not (tests | added_tests):
        scope, tests, complete = "FULL_SUITE", set(index.tests) | linked, False      # nothing selected is not a verification
        if not uncertainty:
            uncertain("MISSING_COVERAGE", change.changed_files[0], "no test reaches the change: full regression suite")
    tests |= added_tests
    report = {
        "artifact_type": "ImpactAnalysisReport", "schema_version": "1.0.0-draft.3", "project_id": project_id,
        "version": version, "created_at": _ts(now), "produced_by": dict(produced_by),
        "change": {"base_commit": change.base_commit, "head_commit": change.head_commit,
                   "changed_files": change.changed_files},
        "index_commit": index.commit, "index_fresh": fresh,
        "affected": {
            "files": sorted(affected_files),
            "symbols": sorted(n[4:] for n in affected if n in index.symbols),
            "components": components,
            "tests": sorted(tests),
            "requirements": sorted(requirements),
            "config_keys": sorted(n[4:] for n in affected if n.startswith("cfg:")),
            "interfaces": sorted(n[3:] for n in affected if n in index.interfaces),
        },
        "closure": {"depth_reached": max(depth.values(), default=0), "fixpoint": fixpoint, "cost_limit_hit": cost_hit},
        "uncertainty": uncertainty,
        "completeness": "COMPLETE" if complete else "APPROXIMATE",
        "verification_scope": scope,
    }
    return report


def _near_files(index: RepoIndex, affected: set[str]) -> set[str]:
    """Files that can hold a reference to an affected definition: files containing one, and files importing those
    (an object or callable reaches a dynamic site through a module that can name it)."""
    own = {index.symbols[a].file for a in affected if a in index.symbols}
    own |= {index.file_of(a) for a in affected if a.startswith("file:")}
    near = set(own)
    for src, dst, kind in index.edges:
        if kind == "imports" and dst[5:] in own:
            near.add(src[5:])
    return near


def _may_reach(site: Mapping[str, Any], kind: str, affected: set[str], index: RepoIndex, near: set[str]) -> bool:
    """A dynamic site may call an affected definition when it is in a file that can reference that definition (see
    `_near_files`) and the definition is reachable dynamically: referenced as a value or by name (function-pointer
    tables, registries, callbacks), or, for reflection and dispatch through a subscript, any affected method or
    function of the same language. A site anywhere else is still reported once its file becomes near."""
    if site["file"] not in near:
        return False
    lang = index.files.get(site["file"], {}).get("lang")
    for a in affected:
        s = index.symbols.get(a)
        if s is None or s.lang != lang or s.kind not in ("FUNCTION", "METHOD", "CLASS", "IMPL"):
            continue
        if kind == "REFLECTION":
            return True
        if any(k in ("references", "resolves") for _, k in _rev_cache(index).get(a, ())):
            return True
        if kind == "DYNAMIC_DISPATCH" and s.kind == "METHOD":
            return True
    return False


def _rev_cache(index: RepoIndex) -> dict[str, list[tuple[str, str]]]:
    """The reverse edges of THIS index object, kept on it (a cache keyed by id() could answer for a freed index)."""
    rev = getattr(index, "_reverse_edges", None)
    if rev is None:
        rev = index._reverse_edges = index.reverse()
    return rev


def _component_tests(index: RepoIndex, rev: Mapping[str, list[tuple[str, str]]], components: Sequence[str],
                     affected: set[str]) -> set[str]:
    """All tests of the affected components: tests inside them and tests that reach any of their nodes (reverse
    closure from every node of the component, which includes the consumers of its external interfaces)."""
    comp = set(components)
    start = [n for n in list(index.symbols) + [f"file:{f}" for f in index.files] + list(index.interfaces)
             if (index.file_of(n) and component_of(index.file_of(n), index) in comp)]
    seen = set(start) | affected
    q = deque(seen)
    while q:
        n = q.popleft()
        for src, _ in rev.get(n, ()):
            if src not in seen:
                seen.add(src)
                q.append(src)
    out = set()
    for t, node in index.tests.items():
        f = index.file_of(node)
        if node in seen or f"file:{f}" in seen or (f and component_of(f, index) in comp):
            out.add(t)
    return out


def _ts(now: datetime | None) -> str:
    n = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return n.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n.microsecond // 1000:03d}Z"


__all__ = ["BUILD_CONTROL", "COST_LIMIT", "SCHEMA", "Change", "analyse", "component_of", "diff_change"]
