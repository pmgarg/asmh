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
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from asmh.core.api import ValidationError, freeze

SETTINGS = ("SINGLE_STEP", "MULTI_STEP", "PROJECT_COMPLETION", "PROJECT_CREATION", "BROWNFIELD_CHANGE")
SETS = ("TRAINING", "VALIDATION", "SEALED")
SCENARIOS = ("GREENFIELD_SAAS", "LARGE_BROWNFIELD_CHANGE", "LEGACY_MIGRATION", "MULTI_RELEASE_CHANGING_REQUIREMENTS",
             "INCIDENT", "MALICIOUS_INPUT")          # A-EVL-4: the six v1.0 lifecycle scenarios
PROJECT_METRICS = ("BUILD_SUCCESS", "REQUIREMENT_COVERAGE", "PUBLIC_INTERFACE_COMPATIBILITY", "REPO_INTEGRATION",
                   "COMPLETE_PRODUCT_SUCCESS")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_BEH = re.compile(r"\[(B\d+)\]")
_SHA = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class HiddenTest:
    id: str                 # pytest node id relative to the hidden-test root, e.g. step-1/test_x.py::test_a
    step: int
    kind: str               # f2p | p2p
    behaviours: tuple[str, ...]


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

    def instruction(self, step: int) -> str:
        return (self.root / "instructions" / f"step-{step}.md").read_text(encoding="utf-8")

    def tests_of(self, step: int, kind: str | None = None) -> list[HiddenTest]:
        return [t for t in self.tests if t.step == step and (kind is None or t.kind == kind)]


def load_task(root: str | Path) -> TaskPackage:
    root = Path(root)
    meta = tomllib.loads((root / "task.toml").read_text(encoding="utf-8"))
    tmeta = tomllib.loads((root / "tests" / "tests.toml").read_text(encoding="utf-8"))
    p: list[str] = []
    tid = meta.get("id", "")
    if not _ID.match(tid) or tid != root.name:
        p.append(f"id {tid!r} must be a slug equal to the directory name {root.name!r}")
    if meta.get("setting") not in SETTINGS:
        p.append(f"setting must be one of {SETTINGS}")
    if meta.get("set") not in SETS:
        p.append(f"set must be one of {SETS}")
    tags = tuple(meta.get("scenario_tags", []))
    if not tags or set(tags) - set(SCENARIOS):
        p.append(f"scenario_tags must be a non-empty subset of {SCENARIOS}")
    steps = meta.get("steps", 1)
    if not isinstance(steps, int) or steps < 1:
        p.append("steps must be a positive integer")
    elif (steps > 1) != (meta.get("setting") == "MULTI_STEP"):
        p.append("setting MULTI_STEP if and only if steps > 1")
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
            tests.append(HiddenTest(t["id"], int(t["step"]), t["kind"], tuple(t["behaviours"])))
        except (KeyError, TypeError, ValueError):
            p.append(f"malformed hidden test entry {t}")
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
                       bool(meta.get("brownfield")), freeze(start), freeze(run), steps, tuple(tests), metrics)


def spec_coverage(task: TaskPackage) -> list[str]:
    """FR-EV-09 'every tested behaviour stated in the task specification': each hidden test names >= 1 behaviour
    and each named behaviour appears as [Bk] in that step's instruction (or an earlier step's, for p2p)."""
    problems = []
    for t in task.tests:
        if not t.behaviours:
            problems.append(f"{t.id}: names no behaviour")
        stated = set()
        for s in range(1, t.step + 1):
            stated |= set(_BEH.findall(task.instruction(s)))
        missing = [b for b in t.behaviours if b not in stated]
        if missing:
            problems.append(f"{t.id}: behaviours {missing} not stated in the instruction")
    return problems


def _git(args: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin",
                               "HOME": str(Path.home())}).stdout.strip()


def materialise_start(task: TaskPackage, dest: Path, cache: Path) -> None:
    """Write the task's start state into `dest` (empty)."""
    dest.mkdir(parents=True, exist_ok=False)
    if task.start["kind"] == "git":
        repo = cache / task.start["commit"]
        if not repo.exists():
            tmp = cache / (task.start["commit"] + ".tmp")
            shutil.rmtree(tmp, ignore_errors=True)
            tmp.mkdir(parents=True)
            _git(["init", "-q"], tmp)
            _git(["fetch", "-q", "--depth", "1", task.start["url"], task.start["commit"]], tmp)
            _git(["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], tmp)
            tmp.rename(repo)
        head = _git(["rev-parse", "HEAD"], repo)
        tree = _git(["rev-parse", "HEAD^{tree}"], repo)
        if head != task.start["commit"] or tree != task.start["tree"]:
            raise ValidationError(f"{task.id}: start repository does not match the pinned commit/tree")
        shutil.copytree(repo, dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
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
    if s["multi_step"] < 3:
        p.append("at least three multi-step sequences are required (FR-EV-12)")
    for k in SETS:
        if not s["sets"][k]:
            p.append(f"set {k} is empty")
    return p
