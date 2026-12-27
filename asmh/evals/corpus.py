"""Evaluation task packages and registry (LLD C17.1; FR-EV-06, FR-EV-12; S0.3.1, S0.3.8).

Task package (a directory under evals/corpus/<task_id>/; P09 §2.1, P07 App A, adapted):
  task.toml              id, title, language, setting, set, scenario_tags, brownfield, [start], [run], steps
  instructions/step-N.md the task statement for step N; every tested behaviour appears as "[Bk]" (FR-EV-09)
  tests/tests.toml       hidden tests: [[test]] id, step, kind (f2p|p2p), behaviours
  tests/step-N/          hidden test files of step N (tier 3: never visible to builders or selection code)
  solution/step-N/       reference solution of step N (file overlay applied on top of the state before step N)
  start/                 starting files when [start] kind = "dir" (greenfield) or an overlay on a git checkout
The start state of a brownfield task is a public git repository at a pinned commit (`[start] kind = "git"`); its
tree hash is verified after checkout. The K5 eval-manifest is derived from task.toml plus the validity record.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from asmh.core.api import ValidationError, freeze
from asmh.core.api import workdirs

SETTINGS = ("SINGLE_STEP", "MULTI_STEP", "PROJECT_COMPLETION", "PROJECT_CREATION", "BROWNFIELD_CHANGE")
SETS = ("TRAINING", "VALIDATION", "PUBLIC_DEV")   # IR09: no SEALED task may live in the public repository corpus
SCENARIOS = ("GREENFIELD_SAAS", "LARGE_BROWNFIELD_CHANGE", "LEGACY_MIGRATION", "MULTI_RELEASE_CHANGING_REQUIREMENTS",
             "INCIDENT", "MALICIOUS_INPUT")          # A-EVL-4: the six v1.0 lifecycle scenarios
PROJECT_METRICS = ("BUILD_SUCCESS", "REQUIREMENT_COVERAGE", "PUBLIC_INTERFACE_COMPATIBILITY", "REPO_INTEGRATION",
                   "COMPLETE_PRODUCT_SUCCESS")
COVERAGE_TAGS = ("PROJECT_CREATION_FROM_REQUIREMENTS", "LIBRARY_FROM_SPEC")   # C17.5 obligations not in setting
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}\Z")
_BEH = re.compile(r"\[(B\d+)\]")
_SHA = re.compile(r"^[0-9a-f]{40}\Z")
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


@dataclass(frozen=True)
class HiddenTest:
    id: str                 # pytest node id relative to the hidden-test root, e.g. step-1/test_x.py::test_a
    step: int
    kind: str               # f2p | p2p
    behaviours: tuple[str, ...]
    superseded_at: int | None = None    # a later step whose changed requirement replaces this oracle (review 03)
    superseded_by: str | None = None    # the behaviour [Bk] of that step that replaces it

    def active(self, step: int) -> bool:
        """Does this test express a requirement that holds after `step`? A superseded oracle is never replayed
        from its superseding step on (its expectation is obsolete, not a regression)."""
        return self.step <= step and (self.superseded_at is None or step < self.superseded_at)


@dataclass(frozen=True)
class TaskPackage:
    root: Path
    id: str
    title: str
    setting: str
    set: str
    scenario_tags: tuple[str, ...]
    brownfield: bool
    start: dict
    run: dict
    steps: int
    tests: tuple[HiddenTest, ...]
    project_metrics: tuple[str, ...] = field(default=())
    requirements_doc: str | None = None
    coverage_tags: tuple[str, ...] = field(default=())
    expected_missing: Mapping[int, tuple[str, ...]] = field(default_factory=dict)   # step -> reviewed symbols

    def expected_missing_of(self, step: int) -> tuple[str, ...]:
        """Symbols reviewed as legitimately missing before `step` (a missing implementation, not a defect)."""
        return tuple(self.expected_missing.get(step, ()))

    def instruction(self, step: int) -> str:
        return (self.root / "instructions" / f"step-{step}.md").read_text(encoding="utf-8")

    def stated(self, step: int) -> str:
        """Everything the agent is told up to `step`: instructions 1..step plus the requirements document."""
        text = "\n".join(self.instruction(s) for s in range(1, step + 1))
        if self.requirements_doc:
            text += "\n" + (self.root / "start" / self.requirements_doc).read_text(encoding="utf-8")
        return text

    def tests_of(self, step: int, kind: str | None = None) -> list[HiddenTest]:
        return [t for t in self.tests if t.step == step and (kind is None or t.kind == kind)]

    def active_tests(self, step: int) -> list[HiddenTest]:
        """Tests whose requirement holds after `step` (steps 1..step, minus superseded oracles)."""
        return [t for t in self.tests if t.active(step)]


def load_task(root: str | Path) -> TaskPackage:
    """Public loader (repository corpus): SEALED tasks are always refused."""
    return _load(Path(root), sealed=False)


def _load(root: Path, *, sealed: bool) -> TaskPackage:
    """sealed=True only from the private evaluator-only loader (asmh/evals/z6.py), which requires an authenticated
    evaluation-service credential and a Z6 store outside the repository; there the task MUST be SEALED."""
    meta = tomllib.loads((root / "task.toml").read_text(encoding="utf-8"))
    tmeta = tomllib.loads((root / "tests" / "tests.toml").read_text(encoding="utf-8"))
    p: list[str] = []
    tid = meta.get("id", "")
    if not _ID.match(tid) or tid != root.name:
        p.append(f"id {tid!r} must be a slug equal to the directory name {root.name!r}")
    if meta.get("setting") not in SETTINGS:
        p.append(f"setting must be one of {SETTINGS}")
    if sealed:
        if meta.get("set") != "SEALED":
            p.append("the private Z6 loader loads SEALED tasks only")
    elif meta.get("set") == "SEALED":
        p.append("SEALED tasks may not be stored in the repository corpus (public): sealed material lives only in "
                 "the Z6 store outside the repository (IR09)")
    elif meta.get("set") not in SETS:
        p.append(f"set must be one of {SETS}")
    tags = tuple(meta.get("scenario_tags", []))
    if not tags or set(tags) - set(SCENARIOS):
        p.append(f"scenario_tags must be a non-empty subset of {SCENARIOS}")
    steps = meta.get("steps", 1)
    if not isinstance(steps, int) or steps < 1:
        p.append("steps must be a positive integer")
    elif meta.get("setting") == "MULTI_STEP" and steps < 2:
        p.append("a MULTI_STEP task has more than one step")
    elif meta.get("setting") in ("SINGLE_STEP", "BROWNFIELD_CHANGE") and steps != 1:
        p.append(f"a {meta.get('setting')} task has exactly one step")
    req_doc = meta.get("requirements_doc")
    if req_doc is not None and not (root / "start" / str(req_doc)).is_file():
        p.append("requirements_doc must name a file in start/")
    cov = tuple(meta.get("coverage_tags", []))
    if set(cov) - set(COVERAGE_TAGS):
        p.append(f"coverage_tags must be from {COVERAGE_TAGS}")
    start = meta.get("start", {})
    if start.get("kind") == "git":
        if not (str(start.get("url", "")).startswith("https://github.com/") and _SHA.match(start.get("commit", ""))
                and _SHA.match(start.get("tree", ""))):
            p.append("git start needs a https://github.com/ url, a 40-hex commit and the 40-hex tree hash")
        if not meta.get("brownfield"):
            p.append("a git start is a brownfield task")
    elif start.get("kind") == "dir":
        if not (root / "start").is_dir():
            p.append("dir start needs a start/ directory")
    else:
        p.append("start.kind must be git or dir")
    run = meta.get("run", {})
    if not isinstance(run.get("timeout_s"), int) or not isinstance(run.get("pythonpath", []), list):
        p.append("run needs timeout_s (int) and optional pythonpath list")
    if meta.get("brownfield") and (run.get("isolation") != "docker" or not run.get("repo_tests")):
        p.append("brownfield tasks run third-party code: run.isolation must be 'docker' and run.repo_tests set")
    metrics = tuple(meta.get("project_metrics", []))
    if set(metrics) - set(PROJECT_METRICS):
        p.append(f"project_metrics must be from {PROJECT_METRICS}")
    tests = []
    for t in tmeta.get("test", []):
        try:
            sup = t.get("superseded_at")
            tests.append(HiddenTest(t["id"], int(t["step"]), t["kind"], tuple(t["behaviours"]),
                                    int(sup) if sup is not None else None, t.get("superseded_by")))
        except (KeyError, TypeError, ValueError):
            p.append(f"malformed hidden test entry {t}")
    expected_missing: dict[int, tuple[str, ...]] = {}
    for em in tmeta.get("expected_missing", []):
        st, syms = em.get("step"), em.get("symbols")
        if not isinstance(st, int) or not isinstance(syms, list) or not syms or \
                not all(isinstance(x, str) and _SYMBOL.match(x) for x in syms) or st in expected_missing:
            p.append(f"malformed expected_missing entry {em}")
            continue
        if isinstance(steps, int) and not 1 <= st <= steps:
            p.append(f"expected_missing step {st} out of range")
        expected_missing[st] = tuple(syms)
    ids = [t.id for t in tests]
    if len(ids) != len(set(ids)):
        p.append("duplicate hidden test ids")
    for t in tests:
        if t.kind not in ("f2p", "p2p"):
            p.append(f"{t.id}: kind must be f2p or p2p")
        if not 1 <= t.step <= (steps if isinstance(steps, int) else 1):
            p.append(f"{t.id}: step out of range")
        if not t.id.startswith(f"step-{t.step}/"):
            p.append(f"{t.id}: must live under step-{t.step}/")
        elif not (root / "tests" / t.id.split("::")[0]).is_file():
            p.append(f"{t.id}: test file missing")
        if (t.superseded_at is None) != (t.superseded_by is None):
            p.append(f"{t.id}: superseded_at and superseded_by go together")
        elif t.superseded_at is not None and isinstance(steps, int):
            if not t.step < t.superseded_at <= steps:
                p.append(f"{t.id}: superseded_at must be a later step of the task")
            elif not (root / "instructions" / f"step-{t.superseded_at}.md").is_file() or \
                    f"[{t.superseded_by}] Changed requirement" not in \
                    (root / "instructions" / f"step-{t.superseded_at}.md").read_text(encoding="utf-8"):
                p.append(f"{t.id}: step {t.superseded_at} must state [{t.superseded_by}] Changed requirement")
    if isinstance(steps, int):
        for s in range(1, steps + 1):
            if not (root / "instructions" / f"step-{s}.md").is_file():
                p.append(f"instructions/step-{s}.md missing")
            if not ((root / "solution" / f"step-{s}").is_dir() or (root / "solution" / f"step-{s}.diff").is_file()):
                p.append(f"solution/step-{s}/ or solution/step-{s}.diff missing")
            if not [t for t in tests if t.step == s and t.kind == "f2p"]:
                p.append(f"step {s} has no fail-to-pass test")
    if p:
        raise ValidationError(f"task package {root.name} invalid", issues=p)
    return TaskPackage(root, tid, meta.get("title", tid), meta["setting"], meta["set"], tags,
                       bool(meta.get("brownfield")), freeze(start), freeze(run), steps, tuple(tests), metrics,
                       req_doc, cov, MappingProxyType(expected_missing))


def spec_coverage(task: TaskPackage) -> list[str]:
    """FR-EV-09 'every tested behaviour stated in the task specification': each hidden test names >= 1 behaviour
    and each named behaviour appears as [Bk] in that step's instruction (or an earlier step's, for p2p)."""
    problems = []
    for t in task.tests:
        if not t.behaviours:
            problems.append(f"{t.id}: names no behaviour")
        stated = set(_BEH.findall(task.stated(t.step)))
        missing = [b for b in t.behaviours if b not in stated]
        if missing:
            problems.append(f"{t.id}: behaviours {missing} not stated in the instruction")
    return problems


def _git(args: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, errors="backslashreplace",
                          env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin",
                               "HOME": str(Path.home())}).stdout.strip()


def _git_env(extra: dict | None = None) -> dict:
    return {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home()),
            "GIT_CONFIG_NOSYSTEM": "1", **(extra or {})}


def _tree_of_directory(d: Path, git_dir: Path, index: Path) -> str:
    """Git tree hash of every file under `d` (ignored files included), computed with a throw-away index."""
    objects = index.parent / "objects"                   # new blobs go to a scratch store, never into the cache
    objects.mkdir(exist_ok=True)
    env = _git_env({"GIT_DIR": str(git_dir), "GIT_WORK_TREE": str(d), "GIT_INDEX_FILE": str(index),
                    "GIT_OBJECT_DIRECTORY": str(objects),
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(git_dir / "objects")})
    subprocess.run(["git", "add", "-A", "-f", "."], cwd=d, env=env, check=True, capture_output=True)
    return subprocess.run(["git", "write-tree"], cwd=d, env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


def materialise_start(task: TaskPackage, dest: Path, cache: Path) -> None:
    """Write the task's start state into `dest` (must not exist).

    Brownfield (IR17): the content comes from the git OBJECTS of the pinned commit, never from the cached working
    directory: the commit and its tree are verified, a cached checkout with modified tracked files or untracked
    files is refused (contamination is reported, not silently ignored), the pinned tree is checked out into `dest`
    through a throw-away index, and the tree hash of `dest` is recomputed and must equal the pinned tree before the
    task's own `start/` overlay (the only authorised addition) is applied."""
    dest.mkdir(parents=True, exist_ok=False)
    if task.start["kind"] == "git":
        commit, tree = task.start["commit"], task.start["tree"]
        repo = cache / commit
        if not repo.exists():
            tmp = cache / (commit + ".tmp")
            shutil.rmtree(tmp, ignore_errors=True)
            tmp.mkdir(parents=True)
            _git(["init", "-q"], tmp)
            _git(["fetch", "-q", "--depth", "1", task.start["url"], commit], tmp)
            _git(["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], tmp)
            tmp.rename(repo)
        if _git(["rev-parse", f"{commit}^{{commit}}"], repo) != commit or \
                _git(["rev-parse", f"{commit}^{{tree}}"], repo) != tree:
            raise ValidationError(f"{task.id}: start repository does not match the pinned commit/tree")
        dirty = _git(["status", "--porcelain", "--untracked-files=all", "--ignored=matching"], repo)
        if dirty:
            raise ValidationError(f"{task.id}: cached checkout is contaminated (modified or untracked files): "
                                  f"{dirty.splitlines()[:5]}")
        with workdirs.held("idx") as t:
            env = _git_env({"GIT_DIR": str(repo / ".git"), "GIT_WORK_TREE": str(dest),
                            "GIT_INDEX_FILE": str(Path(t) / "index")})
            subprocess.run(["git", "read-tree", tree], cwd=dest, env=env, check=True, capture_output=True)
            subprocess.run(["git", "checkout-index", "-a", "-f"], cwd=dest, env=env, check=True, capture_output=True)
            got = _tree_of_directory(dest, repo / ".git", Path(t) / "verify-index")
        if got != tree:
            raise ValidationError(f"{task.id}: materialised start tree {got} differs from pinned tree {tree}")
    if (task.root / "start").is_dir():
        shutil.copytree(task.root / "start", dest, dirs_exist_ok=True)


def apply_overlay(src: Path, dest: Path) -> None:
    """Apply a solution overlay. A file named '<name>.asmh-delete' deletes <name>."""
    for f in sorted(src.rglob("*")):
        rel = f.relative_to(src)
        if f.is_dir():
            continue
        if f.name.endswith(".asmh-delete"):
            (dest / rel.parent / f.name[: -len(".asmh-delete")]).unlink()
            continue
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(f, dest / rel)


def apply_solution(task: TaskPackage, step: int, dest: Path) -> None:
    """Reference solution of `step`: a file overlay directory and/or a unified diff (git apply, -p1)."""
    d = task.root / "solution" / f"step-{step}"
    if d.is_dir():
        apply_overlay(d, dest)
    diff = task.root / "solution" / f"step-{step}.diff"
    if diff.is_file():
        subprocess.run(["git", "apply", "--whitespace=nowarn", "-p1", str(diff.resolve())], cwd=dest, check=True,
                       capture_output=True, env={"PATH": "/usr/bin:/bin", "HOME": str(dest),
                                                 "GIT_CEILING_DIRECTORIES": str(dest.parent)})


def load_corpus(root: str | Path) -> list[TaskPackage]:
    root = Path(root)
    return [load_task(d) for d in sorted(root.iterdir()) if d.is_dir() and (d / "task.toml").exists()]


def corpus_summary(tasks: list[TaskPackage]) -> dict[str, Any]:
    return {"tasks": len(tasks), "brownfield": sum(t.brownfield for t in tasks),
            "multi_step": sum(t.steps > 1 for t in tasks),
            "sequences_3_to_6_steps": sorted(t.id for t in tasks if 3 <= t.steps <= 6),
            "coverage": {c: sorted(t.id for t in tasks if c in t.coverage_tags) for c in COVERAGE_TAGS},
            "scenarios": {s: sorted(t.id for t in tasks if s in t.scenario_tags) for s in SCENARIOS},
            "sets": {s: sorted(t.id for t in tasks if t.set == s) for s in SETS}}


def check_corpus(tasks: list[TaskPackage]) -> list[str]:
    """FR-EV-06 / FR-EV-12 composition rules."""
    s = corpus_summary(tasks)
    p = []
    if not 10 <= s["tasks"] <= 20:
        p.append(f"corpus must have 10 to 20 projects (has {s['tasks']})")
    if s["brownfield"] * 2 < s["tasks"]:
        p.append("at least half of the projects must be on existing repositories")
    p += [f"scenario {k} has no project" for k, v in s["scenarios"].items() if not v]
    long = [t.id for t in tasks if 3 <= t.steps <= 6]
    if len(long) < 3:
        p.append(f"C17.5: at least three dependent sequences of 3 to 6 steps are required (have {long})")
    for t in tasks:
        if t.steps > 1:
            for n in range(1, t.steps + 1):
                kinds = {x.kind for x in t.tests_of(n)}
                if kinds != {"f2p", "p2p"}:
                    p.append(f"C17.1: {t.id} step {n} needs fail-to-pass and pass-to-pass tests (has {sorted(kinds)})")
    if not [t for t in tasks if t.setting == "PROJECT_CREATION" and t.requirements_doc
            and "PROJECT_CREATION_FROM_REQUIREMENTS" in t.coverage_tags]:
        p.append("C17.5: no project-creation task from a requirements document")
    if not [t for t in tasks if t.brownfield and "PUBLIC_INTERFACE_COMPATIBILITY" in t.project_metrics]:
        p.append("C17.5: no brownfield change with a public-interface compatibility check")
    if not [t for t in tasks if "LIBRARY_FROM_SPEC" in t.coverage_tags]:
        p.append("C17.5: no library-from-spec task")
    for k in ("TRAINING", "VALIDATION"):
        if not s["sets"][k]:
            p.append(f"set {k} is empty")
    return p
