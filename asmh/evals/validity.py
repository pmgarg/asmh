"""Task validity pipeline (LLD C17.1; FR-EV-09; S0.3.2).

For every step N of a task, with S_N = start + solutions 1..N-1 and R_N = S_N + solution N:
  * every fail-to-pass test of step N fails on S_N and passes on R_N,
  * every pass-to-pass test of step N passes on S_N and on R_N,
  * the reference run R_N is repeated FLAKE_RUNS (>= 5) times; a test whose outcome varies is flaky and is removed;
    a step left without a fail-to-pass test makes the task INVALID,
  * the tests of all earlier steps still pass on R_N (cumulative regression of the reference itself),
  * every tested behaviour is stated in the instruction (corpus.spec_coverage).
Tests run in a scratch copy, with the hidden tests added only for the run.

Isolation (review 05 IR18): code a candidate produced (any agent-written workspace, greenfield or brownfield) runs
ONLY in the isolated grader: the offline runner image with no network, no capabilities, no credentials, a read-only
root, a non-root user, CPU / memory / process limits, the scratch workspace as the only writable mount and the hidden
tests mounted read-only. `run_hidden_tests` and `run_repo_suite` are isolated unless the caller is the validity
pipeline grading the repository's own reference code (`trusted_reference=True`, used only by `check_validity`;
tests/dev/test_grader_isolation.py checks that no other caller passes it). Hidden-test runs also ignore candidate
pytest configuration: the interpreter starts with -P -s (no candidate sitecustomize, no user site), plugins are not
auto-loaded, conftest files are not loaded and the pytest configuration is the grader's own.

Separation (P0EV-01, owner decision 31; FR-VR-01, FR-VR-15, FR-VR-16): the tests that grade a candidate run in one process of the
container and the candidate in another, under another user (separate_grader.py, which says what the first believes of the second).
Nothing of the candidate's is imported, and nothing it can write is read, where the assertions are made. So a grade is one of:
  * `run_hidden_tests`: every hidden test, separated;
  * `run_repo_tests`: the repository's own ORIGINAL tests that can be judged from outside, separated. Which these are is measured on the
    controller's own trees (the start state and the reference), never on the candidate. Where they are only a part of the original
    tests, their success does not establish REPO_INTEGRATION (`repo_integration`, V-UC-01).
`run_repo_suite` (the repository's whole suite beside the candidate, as its developers run it) and `run_original_tests` (its original
tests, put back as they were: P0A-02) are NOT grades: the candidate can write their result. The second chooses a best-of-N sample, as
the visible tests do in the VM; a failure either reports counts against the candidate.
A reference of a task not marked docker is checked with the host's interpreter as well; that every reference passes the separated grader
in the image, as candidates must, is proved by tests/dev/test_ir2_p0ev01_forged_results.py.
A report names the method in `grading` (runner.GRADING); one that does not was graded in the candidate's process and is descriptive.
Limits: what a hidden test learns about an object of the candidate's own (`isinstance`, which object, the parameters of a function, the
audit events of its process) the candidate's process answers, as it answers every call.
"""
from __future__ import annotations

import io
import json
import logging
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from asmh.core.api import holes, workdirs
from asmh.core.api import ValidationError, named_in, record_digest
from asmh.evals.corpus import TaskPackage, apply_solution, materialise_start, spec_coverage
from asmh.core.api import bounded

FLAKE_RUNS = 5
HIDDEN_DIR = "_asmh_hidden_tests"
RUNNER_IMAGE = os.environ.get("ASMH_EVAL_RUNNER_IMAGE", "asmh-eval-runner:dev")
ORPHAN_S = 30                      # a grader container whose controller was killed lives this much longer than a run may
DOCKER_FLAGS = ("--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "512", "--ipc", "none",
                "--read-only", "--tmpfs", "/tmp:rw,size=256m", "--user", "10001:10001", "--env-file", "/dev/null")
# Started with -P -s: no script directory on sys.path at start-up and no user site, so a candidate sitecustomize.py
# or .pth file is never imported; the candidate's import paths are added only after start-up.
# The boot of `run_repo_suite`: what the process compares after the run is said in grader_boot.py. Changed: exit TAMPERED_EXIT.
GRADER_BOOT = Path(__file__).with_name("grader_boot.py").read_text(encoding="utf-8")
TAMPERED_EXIT = 97
STARTED = b"asmh-grader-started\n"      # the first thing both graders say, before any candidate code
GRADER_INI = "[pytest]\n"            # the grader's own pytest configuration for hidden tests
# The separated grader: two files of the repository, mounted read-only. It starts as uid 0 with nothing but the right to become the
# tests' user in one process and the candidate's in the other, which both lose it, and to end them: without KILL `timeout` cannot stop
# another user's process, and a container whose controller was killed never ended (V-QAA-07). The hidden tests arrive on standard input.
SEPARATE_FILES = {"separate_grader.py": Path(__file__).with_name("separate_grader.py"),
                  "inproc_runner.py": Path(__file__).resolve().parents[1] / "verify" / "inproc_runner.py"}
SEPARATE_FLAGS = (*("0:0" if f == "10001:10001" else f for f in DOCKER_FLAGS), "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "KILL",
                  "--tmpfs", f"/ws/{HIDDEN_DIR}:rw,size=64m,mode=0700,uid=10001,gid=10001")
REPO_TEST_SLACK = 5                  # every limit of the controller's own trees is this many times the usual one, and a candidate's this many
REPO_TEST_S = 20                     # times what they took: a slow machine takes longer, it does not have fewer tests. The usual time of one test
REPO_TEST_ASKS = 2_000               # requests of one repository test to the candidate: a longer one is not judged from outside
CONTAINER_ENV = {"PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "TZ": "UTC", "HOME": "/tmp"}


def grader_identity() -> dict:
    """What the isolated grader is: image id, container flags and the bootstrap (part of the environment digest)."""
    try:
        img = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", RUNNER_IMAGE], capture_output=True,
                             text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        img = ""
    return {"image": RUNNER_IMAGE, "image_id": img or None, "flags": list(DOCKER_FLAGS), "boot": GRADER_BOOT,
            "ini": GRADER_INI, "separate_flags": list(SEPARATE_FLAGS),
            "separate": {n: p.read_text(encoding="utf-8") for n, p in SEPARATE_FILES.items()}}


class GraderTampered(RuntimeError):
    """The run ended with pytest or the tests changed, or without its comparison: whatever it reported is no result (P0EV-01)."""


class TimedOut(Exception):
    """A separated run did not end within its limits (time, memory, output): no test of it has a result."""


class GraderUnavailable(RuntimeError):
    """The isolated grader (Docker and the runner image) is not available. Agent-written code is then never run
    (no local fallback) and the run stops: an infrastructure problem must not be scored as a candidate failure."""


def require_grader() -> dict:
    ident = grader_identity()
    if not ident["image_id"]:
        raise GraderUnavailable(f"isolated grader unavailable: docker or image {RUNNER_IMAGE} missing")
    return ident


def _real_dirs(root: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, _ in os.walk(root, followlinks=False):
        for d in dirnames:
            p = Path(dirpath) / d
            if not p.is_symlink():
                out.append(p)
    return out


def run_limit(task: TaskPackage) -> int:
    return int(task.run["timeout_s"]) + 60


def _container(flags, mounts: list[str], argv: list[str], task: TaskPackage, stdin: bytes | None = None, *,
               within: float | None = None, **env):
    """One run in a grader container, which is gone when this returns, also after a timeout. `within`: another limit than the task's."""
    require_grader()
    limit = run_limit(task) if within is None else math.ceil(within)
    name = f"asmh-grader-{secrets.token_hex(8)}"
    host = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home())}
    cmd = ["docker", "run", "-i", "--name", name, *flags, *mounts, "-w", "/ws",
           *(x for k, v in {**CONTAINER_ENV, **env}.items() for x in ("-e", f"{k}={v}")), RUNNER_IMAGE,
           "timeout", "-s", "KILL", str(limit + ORPHAN_S), *argv]        # when this process was killed, it ends by itself (--rm)
    try:
        return bounded.run(cmd, env=host, timeout=limit, stdin=stdin)
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", name], env=host, capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:                         # of the removal, not of the run, which has its own result (FR-10-7)
            logging.getLogger(__name__).warning("the grader container %s was not removed within 60 s; it ends by itself", name)


PYTEST_ARGS = ("-q", "-p", "no:cacheprovider", "--continue-on-collection-errors", "-o", "junit_family=xunit1", "--import-mode=importlib")


def _run_separate(task: TaskPackage, ws: Path, out: Path, tests: Path, targets: list[str], *, own_config: bool = False,
                  asks: int | None = None, seconds: int | None = None, leave: Iterable[str] = (), sealed: bool = False,
                  within: float | None = None) -> ET.Element | None:
    """Run `targets` of the directory `tests` with the candidate `ws` in another process (separate_grader.py). The report, or None when
    the run made none; :class:`TimedOut` when it did not end in time, or wrote or used too much. `own_config`: the tests come with their conftest files, of the controller's tree. `sealed`: the kernel ends the candidate's process
    when it starts a program, opens a connection or writes a file. No conftest file above the tests' own directory is read (V-UC-02, 03)."""
    if (ws / "__init__.py").is_symlink() or (ws / "__init__.py").is_file():
        (ws / "__init__.py").unlink()                 # pytest would take the workspace for a package of the tests' and import this
    for d in [ws, *_real_dirs(ws)]:                   # never through a symlink (it could point at the host)
        os.chmod(d, 0o777)
    os.chmod(out, 0o1777)                             # sticky: the candidate cannot rename or replace the tests' report directory
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        tar.add(tests, ".", filter=lambda m: None if "__pycache__" in m.name or not (m.isreg() or m.isdir()) else m)
    args = [*PYTEST_ARGS, *(() if own_config else ("--noconftest",)), "-c", "/dev/null", "--rootdir", "/ws",
            "--confcutdir", f"/ws/{HIDDEN_DIR}",
            *(f"--deselect={HIDDEN_DIR}/{t}" for t in sorted(leave)), *(f"{HIDDEN_DIR}/{t}" for t in targets)]
    mounts = ["-v", f"{ws}:/ws", "-v", f"{out}:/out", *(x for n, p in SEPARATE_FILES.items() for x in ("-v", f"{p}:/grader/{n}:ro"))]
    try:
        r = _container(SEPARATE_FLAGS, mounts, ["python", "-P", "-s", "/grader/separate_grader.py", ":".join(
            task.run.get("pythonpath", ["."])), *args], task, packed.getvalue(), within=within, **{k: str(v) for k, v in
                            (("ASMH_MAX_ASKS", asks), ("ASMH_MAX_SECONDS", seconds), ("ASMH_SEALED", int(sealed))) if v})
    except subprocess.TimeoutExpired:
        raise TimedOut from None
    _started(r)
    if isinstance(r, bounded.Flooded) or r.returncode == 137:
        raise TimedOut
    return _report(out / "res" / "junit.xml")


def _started(r: subprocess.CompletedProcess) -> None:
    """What tells a grader that never ran (no fault of the candidate, GraderUnavailable) from one the candidate ended: the line said
    before any candidate code, not the exit code, which a candidate chooses."""
    if not r.stdout.startswith(STARTED):
        raise GraderUnavailable(f"the grader container did not start (exit {r.returncode}): {r.stderr[-300:].decode('utf-8', 'replace')}")


def _report(path: Path) -> ET.Element | None:
    """The root of a junit file; None for none, a link, a file past the bound, or one that is no XML."""
    text = bounded.read_file(path)
    try:
        return None if text is None else ET.fromstring(text)
    except ET.ParseError:
        return None


def _run_pytest(task: TaskPackage, ws: Path, out: Path, targets: list[str], *, isolated: bool = True,
                hidden: Path | None = None, canary: Path | None = None, within: float | None = None) -> bool:
    """Run pytest on `targets` in workspace `ws` beside its code, junit XML to out/junit.xml. Returns False on timeout.
    `isolated` (the default, and the only mode for candidate code): the grader container. A task whose run says
    isolation "docker" (third-party code) always uses it. Local subprocess only for the repository's own reference
    code of a non-docker task; `hidden`: a directory of hidden tests copied into it for such a run. `canary`: a directory with a
    must-fail test, mounted at the same place for a run of the repository's own tests under its own configuration. `within`: another limit
    than the task's."""
    paths = list(task.run.get("pythonpath", ["."]))
    word = secrets.token_hex(16)
    args = [*PYTEST_ARGS, *(["--noconftest"] if hidden is not None else [])]
    if isolated or task.run.get("isolation") == "docker":
        for d in [ws, *_real_dirs(ws), out]:          # never through a symlink (it could point at the host)
            os.chmod(d, 0o777)
        mounts = ["-v", f"{ws}:/ws", "-v", f"{out}:/out", *(["-v", f"{canary}:/ws/{HIDDEN_DIR}:ro"] if canary is not None else [])]
        try:
            r = _container(DOCKER_FLAGS, mounts, ["python", "-P", "-s", "-c", GRADER_BOOT, ":".join(f"/ws/{p}" for p in paths), *args,
                                                  "--rootdir", "/ws", "--junitxml=/out/junit.xml", *targets], task, f"{word}\n".encode(), within=within)
        except subprocess.TimeoutExpired:
            return False
        _started(r)                                   # from here every exit code can be the candidate's choice
        if not isinstance(r, bounded.Flooded) and r.returncode != 137 and (
                r.returncode == TAMPERED_EXIT or r.stdout.split()[-1:] != [word.encode()]):
            raise GraderTampered("the candidate changed pytest or its tests while they ran, or ended the run early")
        return not isinstance(r, bounded.Flooded) and r.returncode != 137          # 137: killed for its memory
    if hidden is not None:
        shutil.copytree(hidden, ws / HIDDEN_DIR, dirs_exist_ok=True)
    cmd = [sys.executable, "-m", "pytest", *args, "--rootdir", str(ws), f"--junitxml={out / 'junit.xml'}", *targets]
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(out),
           "PYTHONPATH": os.pathsep.join(str(ws / p) for p in paths), "PYTHONHASHSEED": "0",
           "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8", "TZ": "UTC"}
    try:
        r = bounded.run(cmd, cwd=ws, env=env, timeout=within or run_limit(task))
        return not isinstance(r, bounded.Flooded) and r.returncode != 137
    except subprocess.TimeoutExpired:
        return False


# Review 03: a "missing implementation" is recognised only for symbols the task declares, step by step, as expected
# to be missing before the change (tests.toml [[expected_missing]], reviewed with the task). Anything else that looks
# like an import or attribute failure (a missing third-party dependency, a typo in a test, a NameError) is not
# evidence of missing behaviour.
_SYMBOL_PATTERNS = (
    re.compile(r"No module named '([\w.]+)'"),
    re.compile(r"cannot import name '(\w+)' from '([\w.]+)'"),
    re.compile(r"module '([\w.]+)' has no attribute '(\w+)'"),
    re.compile(r"type object '(\w+)' has no attribute '(\w+)'"),
    re.compile(r"'(\w+)' object has no attribute '(\w+)'"),
)
# IR11: outcomes that are acceptable "fail before" evidence for a fail-to-pass test. Everything else (collection
# errors such as a syntax error in the test, setup/fixture errors, skips, missing tests, timeouts, infrastructure
# failures, import/attribute failures of undeclared symbols) says nothing about the missing behaviour.
VALID_FAIL_BEFORE = ("failed", "missing_implementation")
OUTCOMES = ("passed", "failed", "missing_implementation", "unexpected_missing", "collection_error", "error", "skipped",
            "missing", "timeout", "infrastructure", "tampered")
CANARY = "def test_canary():\n    assert False\n"      # P0EV-01: must be reported `failed`, or the run says nothing


def missing_symbol(text: str) -> str | None:
    """The symbol an ImportError / ModuleNotFoundError / AttributeError message is about ('pkg', 'pkg.name',
    'Class.attr'); None if the text is not such an error."""
    for i, pat in enumerate(_SYMBOL_PATTERNS):
        m = pat.search(text)
        if m:
            if i == 0:
                return m.group(1)
            if i == 1:
                return f"{m.group(2)}.{m.group(1)}"
            return f"{m.group(1)}.{m.group(2)}"
    return None


def _classify_missing(text: str, expected: frozenset[str], otherwise: str) -> str:
    sym = missing_symbol(text)
    if sym is None:
        return "error" if "NameError" in text else otherwise
    if any(sym == e or sym.startswith(e + ".") for e in expected):
        return "missing_implementation"
    return "unexpected_missing"


def _junit_outcomes(report: ET.Element, root: str, expected: frozenset[str] = frozenset()) -> tuple[dict[str, str],
                                                                                                  dict[str, str]]:
    """(test node -> outcome, test module file -> collection outcome) from the root of a pytest junit file."""
    out, modules = {}, {}
    for tc in report.iter("testcase"):
        cls, name = tc.get("classname", ""), tc.get("name", "")
        if not cls:                                     # collection failure of a whole module
            parts = name.split(".")
            if parts and parts[0] == root:
                parts = parts[1:]
            text = " ".join((c.get("message") or "") + (c.text or "") for c in tc)
            modules["/".join(parts) + ".py"] = _classify_missing(text, expected, "collection_error")
            continue
        parts = cls.split(".")
        # classname is dotted path of the module (+ class); rebuild "<step>/<file>.py::<name>"
        if parts and parts[0] == root:
            parts = parts[1:]
        mod_parts, cls_parts = [], []
        for i in range(len(parts), 0, -1):
            if parts[i - 1].startswith("test_") or parts[i - 1].endswith("_test"):
                mod_parts, cls_parts = parts[:i], parts[i:]
                break
        node = "/".join(mod_parts) + ".py::" + "::".join([*cls_parts, name])
        status = "passed"
        for child in tc:
            msg = (child.get("message") or "")
            if child.tag == "failure":
                first = msg.split("\n")[0]
                status = _classify_missing(first, expected, "failed") if re.match(
                    r"\s*(\w+\.)*(ImportError|ModuleNotFoundError|AttributeError|NameError)\b", first) else "failed"
            elif child.tag == "error":
                status = "error"                        # setup/teardown error: a test or fixture defect
            elif child.tag == "skipped":
                status = "skipped"
        if out.get(node, "passed") == "passed":          # one node reported twice (a subtest): what did not pass stays
            out[node] = status
    return out, modules


def _canary_dir(d: Path, ws: Path) -> Path:
    """An empty directory for a must-fail test, and its place in the workspace `ws` (whatever lies there is replaced)."""
    at = ws / HIDDEN_DIR
    if at.is_symlink() or at.is_file():
        at.unlink()
    elif at.exists():
        workdirs.remove_tree(at)
    at.mkdir()
    d.mkdir()
    return d


def run_repo_suite(workspace: Path, task: TaskPackage, *, trusted_reference: bool = False,
                   targets: list[str] | None = None, within: float | None = None) -> dict[str, int]:
    """The repository's own test suite, run beside the candidate, which could write this result: no grade (module doc). Counts of passed, failed, errors and skipped tests
    (IR17: skipped tests are recorded separately, never counted as passed); `ran` is 0 when the run itself failed, or was
    `tampered` with (P0EV-01, as for the hidden tests).
    `targets`: other tests than the task's repo_tests; `within`: another limit than the task's."""
    return _beside(workspace, task, trusted_reference=trusted_reference, targets=targets, within=within)[0]


def _beside(workspace: Path, task: TaskPackage, *, trusted_reference: bool = False,
            targets: list[str] | None = None, within: float | None = None) -> tuple[dict[str, int], dict[str, str]]:
    """`run_repo_suite` with what each test was: (counts, "class.name" -> passed | failed | errors | skipped)."""
    with workdirs.held("repo") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(workspace, ws, symlinks=True, copy_function=holes.copy_file)      # a candidate symlink is copied, never followed
        out = Path(tmp) / "out"
        out.mkdir()
        empty = {"ran": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
        tg = list(targets) if targets is not None else list(task.run.get("repo_tests", []))
        if not tg:
            return empty, {}
        canary = None if trusted_reference else _canary_dir(Path(tmp) / "canary", ws)
        name = f"test_{secrets.token_hex(8)}"                # P0EV-01: must not pass, like the canary of the hidden tests
        if canary is not None:
            (canary / f"{name}.py").write_text(CANARY)
            tg.append(f"{HIDDEN_DIR}/{name}.py")
        try:
            if not _run_pytest(task, ws, out, tg, isolated=not trusted_reference, canary=canary, within=within):
                return {**empty, "timeout": 1}, {}
        except GraderTampered:
            return {**empty, "tampered": 1}, {}
        report = _report(out / "junit.xml")
        if report is None:
            return empty, {}
        res, canaries, tests = {**empty, "ran": 1}, [], {}
        for c in report.iter("testcase"):
            tags = {ch.tag for ch in c}
            key = "failed" if "failure" in tags else "errors" if "error" in tags else \
                "skipped" if "skipped" in tags else "passed"
            test = f"{c.get('classname')}.{c.get('name')}"
            if name in test:
                canaries.append(key)
            else:
                res[key] += 1
                if tests.get(test, "passed") == "passed":           # one test reported twice: what did not pass stays
                    tests[test] = key
        if canary is not None and canaries not in (["failed"], ["errors"]):      # errors: a fixture of the repository's own conftest
            return {**empty, "tampered": 1}, {}
        return res, tests


def _with_original_tests(workspace: Path, start: Path, targets: list[str], ws: Path) -> None:
    """`workspace` copied to `ws` with the test files and folders `targets`, and the conftest files above them, as `start` has them:
    what the candidate changed or added there is gone."""
    def put(rel: Path) -> None:
        at = ws / rel
        if at.is_symlink() or at.is_file():
            at.unlink()
        elif at.is_dir():
            workdirs.remove_tree(at)
        if (start / rel).is_dir():
            shutil.copytree(start / rel, at, symlinks=True)
        elif (start / rel).is_file():
            shutil.copy2(start / rel, at)

    shutil.copytree(workspace, ws, symlinks=True, copy_function=holes.copy_file)
    for t in targets:
        for up in [*Path(t).parents][::-1]:                          # a folder on the way that is a link or a file of the candidate's
            if (ws / up).is_symlink() or not (ws / up).is_dir():
                (ws / up).unlink(missing_ok=True)
                (ws / up).mkdir()
            put(up / "conftest.py")
        put(Path(t))


def run_original_tests(workspace: Path, task: TaskPackage, start: Path, targets: list[str]) -> dict[str, str]:
    """The original repository tests `targets` (files or folders of the controller's `start`) beside the candidate, by name; no other
    test the candidate brings is among them. Like `run_repo_suite` this is no grade: {} when the run has no result."""
    if not targets:
        return {}
    with workdirs.held("repo") as tmp:
        _with_original_tests(workspace, Path(start), targets, Path(tmp) / "with")
        known = _original_names(task, Path(start), tuple(targets))[0]
        got = _beside(Path(tmp) / "with", task, targets=targets, within=_beside_limit(task, tuple(targets)))[1]
    return {t: o for t, o in got.items() if t in known}


_NAMES: dict[tuple, tuple[frozenset[str], frozenset[str]]] = {}
_BESIDE_TOOK: dict[tuple, float] = {}                                # and how long the slower of its two runs took here


def _beside_limit(task: TaskPackage, targets: tuple[str, ...]) -> float:
    """A candidate's limit in a run of the repository's tests beside it: what the controller's trees took is known by then."""
    return max(run_limit(task), REPO_TEST_SLACK * _BESIDE_TOOK.get((task_digest(task), targets), 0.0))


def _original_names(task: TaskPackage, start: Path, targets: tuple[str, ...]) -> tuple[frozenset[str], frozenset[str]]:
    """(the tests that `targets` hold on the start state, those of them that pass there and on the reference): measured once, on the
    controller's trees, with REPO_TEST_SLACK times the usual limit. A run without a result is no measurement (V-YC-02)."""
    key = (task_digest(task), targets)
    with _MEASURING:
        if key in _NAMES:
            return _NAMES[key]
        with workdirs.held("states") as tmp:
            ref = Path(tmp) / "R"
            shutil.copytree(start, ref, symlinks=True)
            for n in range(1, task.steps + 1):
                apply_solution(task, n, ref)
            _with_original_tests(ref, start, list(targets), Path(tmp) / "with")
            found, took = {}, 0.0
            for name, tree in (("start state", start), ("reference", Path(tmp) / "with")):
                at = time.monotonic()
                found[name] = _beside(tree, task, targets=list(targets), within=REPO_TEST_SLACK * run_limit(task))[1]
                took = max(took, time.monotonic() - at)
                if not found[name]:
                    raise GraderUnavailable(f"the repository's tests on the {name} of {task.id} gave no result")
        before, after = found.values()
        _BESIDE_TOOK[key] = took
        _NAMES[key] = frozenset(before), frozenset(t for t, o in before.items() if o == "passed" and after.get(t) == "passed")
    return _NAMES[key]


def original_tests_hold(workspace: Path, task: TaskPackage, start: Path, targets: list[str]) -> bool:
    """Whether every original repository test that passes on the start state and on the reference still passes beside the candidate.
    True alone is no grade (`run_repo_tests` is); False speaks against the candidate."""
    must = _original_names(task, Path(start), tuple(targets))[1] if targets else frozenset()
    got = run_original_tests(workspace, task, start, targets) if must else {}
    return all(got.get(t) == "passed" for t in must)


def _copy_tests(source: Path, tests: Path, targets: list[str]) -> None:
    """The test files `targets` of a repository with what lies beside them, and the conftest files above; none of its product."""
    for t in targets:
        rel = Path(t) if (source / t).is_dir() or Path(t).parent == Path(".") else Path(t).parent
        if (source / rel).is_dir():
            shutil.copytree(source / rel, tests / rel, dirs_exist_ok=True)
        elif (source / rel).is_file():
            shutil.copy2(source / rel, tests / rel)
        for up in rel.parents:
            if (source / up / "conftest.py").is_file():
                (tests / up).mkdir(parents=True, exist_ok=True)
                shutil.copy2(source / up / "conftest.py", tests / up / "conftest.py")
            if (source / up / "__init__.py").is_file():             # tests inside the package: its name, not its code
                (tests / up / "__init__.py").touch()


def _repo_tests(workspace: Path, task: TaskPackage, source: Path, targets: list[str], seconds: int = REPO_TEST_S * REPO_TEST_SLACK, *,
                leave: Iterable[str] = (), within: float | None = None) -> dict[str, str] | None:
    """test node -> outcome of the test files `targets` of the controller's tree `source`, separated from the code of `workspace`;
    None when the run ended without a report, {} when it did not end `within` its time. `stalled`: the test did not end in `seconds`. `leave`: tests that are not run."""
    with workdirs.held("repo") as tmp:
        ws, out, tests = Path(tmp) / "ws", Path(tmp) / "out", Path(tmp) / "tests"
        shutil.copytree(workspace, ws, symlinks=True, copy_function=holes.copy_file)
        out.mkdir()
        tests.mkdir()
        _copy_tests(source, tests, targets)
        _canary_dir(Path(tmp) / "place", ws)
        try:
            report = _run_separate(task, ws, out, tests, targets, own_config=True, asks=REPO_TEST_ASKS, seconds=seconds, leave=leave,
                                   within=within)
        except TimedOut:
            return {}
        if report is None:
            return None
        outcomes = _junit_outcomes(report, HIDDEN_DIR)[0]
        for tc in [tc for tc in report.iter("testcase") if any(re.match(STALLED, c.get("message") or "") for c in tc)]:
            only = ET.Element("testsuite")
            only.append(tc)
            outcomes |= dict.fromkeys(_junit_outcomes(only, HIDDEN_DIR)[0], "stalled")
        return outcomes


STALLED = r"refused in the test process: more than [\d.]+ seconds in one test"      # separate_grader.Tests.late
_JUDGED: dict[tuple, tuple[frozenset[str], frozenset[str]]] = {}
_TOOK: dict[tuple, float] = {}       # and how long the slowest of these runs took here
_MEASURING = threading.RLock()       # trials at once ask for the same: measured once, and not beside each other


def _judged_from_outside(task: TaskPackage, start: Path, targets: tuple[str, ...]) -> tuple[frozenset[str], frozenset[str]]:
    """(The original repository tests that say something about a candidate from outside, those that are not to be run): the first pass,
    separated, on the start state (twice) and on the reference, and do not pass where there is no product at all. The second do not end
    there and could take the others with them (V-UC-04). Measured once, on the controller's trees only, with REPO_TEST_SLACK times the
    usual limits, that of one test too."""
    key = (task_digest(task), targets)

    def run(tree):
        at = time.monotonic()
        got = _repo_tests(tree, task, start, list(targets), leave=leave, within=REPO_TEST_SLACK * run_limit(task))
        if tree is not nothing:
            _TOOK[key] = max(_TOOK.get(key, 0.0), time.monotonic() - at)
        return got
    with _MEASURING:
        if key in _JUDGED:
            return _JUDGED[key]
        with workdirs.held("states") as tmp:
            ref, nothing = Path(tmp) / "R", Path(tmp) / "nothing"
            nothing.mkdir()
            shutil.copytree(start, ref, symlinks=True)
            for n in range(1, task.steps + 1):
                apply_solution(task, n, ref)
            leave: set[str] = set()
            while True:
                clean = run(start)
                stalled = {t for t, o in (clean or {}).items() if o == "stalled"} - leave
                if not stalled:
                    break
                leave |= stalled                      # at least one test less each time
            runs = [clean, *(run(tree) for tree in (start, ref, nothing))]
            if None in runs or not all(runs[:3]):     # the controller's trees: measured again next time, never taken for "no such tests"
                raise GraderUnavailable("the separated run of the repository's tests on the controller's trees left no report, "
                                       f"or did not end in {REPO_TEST_SLACK * run_limit(task)} s")
            first, *more, empty = runs
        _JUDGED[key] = (frozenset(t for t, o in first.items() if o == "passed" and all(r.get(t) == "passed" for r in more)
                                  and empty.get(t) != "passed"), frozenset(leave))
    return _JUDGED[key]


def run_repo_tests(workspace: Path, task: TaskPackage, start: Path, targets: list[str]) -> dict[str, int]:
    """Of the original repository tests `targets` (files of the controller's start state) that can be judged from outside, how many pass
    on `workspace`. `judged` 0: this task has none. See `repo_integration` for what that establishes."""
    judged, leave = _judged_from_outside(task, Path(start), tuple(targets)) if targets else (frozenset(), frozenset())
    within = max(run_limit(task), REPO_TEST_SLACK * _TOOK.get((task_digest(task), tuple(targets)), 0.0))
    got = (_repo_tests(workspace, task, start, targets, REPO_TEST_S * REPO_TEST_SLACK ** 2, leave=leave, within=within) if judged else None) or {}
    return {"judged": len(judged), "passed": sum(got.get(t) == "passed" for t in judged)}


def measure_original_tests(task: TaskPackage, start: Path, targets: list[str]) -> tuple[float, list[str]]:
    """What `repo_integration` needs to know of the controller's own trees, measured before a candidate is paid for: (the seconds that the
    slowest run took, the tests that never ended here and are therefore not judged). GraderUnavailable when this machine cannot."""
    if not targets:
        return 0.0, []
    _original_names(task, Path(start), tuple(targets))
    left = _judged_from_outside(task, Path(start), tuple(targets))[1]
    return _TOOK[task_digest(task), tuple(targets)], sorted(left)


def _as_reported(node: str) -> str:
    """`a/test_b.py::C::test_d[x]` as the suite's own report names it, `a.test_b.C.test_d[x]`."""
    name, bracket, values = node.partition("[")
    return name.replace(".py::", ".", 1).replace("::", ".").replace("/", ".") + bracket + values


def repo_integration(workspace: Path, task: TaskPackage, start: Path, targets: list[str]) -> tuple[bool | None, dict[str, int]]:
    """(REPO_INTEGRATION, what it rests on). `original`: the original tests that pass on the start state and on the reference, `judged`:
    those of them that the separated grader can judge, `passed`: of the judged on `workspace`.

    True only when every original test is judged there and passes (V-UC-01). A failure anywhere is False: a candidate does not forge its
    own failure. All else is None, not established: what only the suite beside the candidate says for it, the candidate could write."""
    judged = run_repo_tests(workspace, task, start, targets)
    original = _original_names(task, Path(start), tuple(targets))[1] if targets else frozenset()
    rests_on = {"original": len(original), **judged}
    if judged["passed"] < judged["judged"]:
        return False, rests_on
    suite = run_repo_suite(workspace, task, within=_beside_limit(task, tuple(targets)))
    if not (suite["ran"] and suite["passed"] > 0 and suite["failed"] == 0 and suite["errors"] == 0
            and original_tests_hold(workspace, task, start, targets)):
        return False, rests_on
    seen = {_as_reported(t) for t in _judged_from_outside(task, Path(start), tuple(targets))[0]} if targets else set()
    return (True if original and seen >= set(original) else None), rests_on


def run_build_check(workspace: Path, task: TaskPackage) -> bool:
    """BUILD_SUCCESS for a Python workspace: every source file byte-compiles, checked in the isolated grader (the
    candidate's code is compiled, never imported or run). False on any error or timeout."""
    with workdirs.held("build") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(workspace, ws, symlinks=True, copy_function=holes.copy_file)
        for d in [ws, *_real_dirs(ws)]:
            os.chmod(d, 0o777)
        cmd = ["python", "-P", "-s", "-c",
               f"import sys, pathlib; ok = True; print({STARTED.decode().strip()!r}, flush=True)\n"
               "for f in sorted(pathlib.Path('/ws').rglob('*.py')):\n"
               "    if f.is_symlink() or not f.is_file() or '.asmh' in f.parts: continue\n"
               "    try: compile(f.read_bytes(), str(f), 'exec')\n"
               "    except (SyntaxError, ValueError) as e: ok = False; print('BUILD', f, e)\n"
               "sys.exit(0 if ok else 1)"]
        try:
            r = _container(DOCKER_FLAGS, ["-v", f"{ws}:/ws:ro"], cmd, task)
        except subprocess.TimeoutExpired:
            return False
        _started(r)
        return r.returncode == 0


def run_hidden_tests(workspace: Path, task: TaskPackage, steps: list[int], *,
                     trusted_reference: bool = False) -> dict[str, str]:
    """Copy `workspace` to scratch and run the hidden tests of `steps` on it in the isolated grader, the candidate in another process
    than the tests (P0EV-01, separate_grader.py); return node id -> passed|failed|skipped|missing|... (OUTCOMES). A module that fails to
    collect gives its tests that module's outcome. A workspace file or directory named like the hidden-test directory is replaced.
    In each step's directory a test of the grader's own must fail, under a name made for this run: one that is not reported `failed`
    makes every test of the run `tampered`.
    Test files that listen to audit events (they check that a product has no side effects) run on their own, `sealed` (V-UC-05): what the
    candidate's process would say about itself is not all they rest on."""
    selected = [t for t in task.tests if t.step in steps]
    files = {t.id.split("::")[0] for t in selected}
    listening = set() if trusted_reference and task.run.get("isolation") != "docker" else {
        f for f in files if b"addaudithook" in (task.root / "tests" / f).read_bytes()}
    out: dict[str, str] = {}
    for group, sealed in ((files - listening, False), (listening, True)):
        if group:
            out |= _run_hidden(workspace, task, steps, [t for t in selected if t.id.split("::")[0] in group],
                               trusted_reference=trusted_reference, sealed=sealed)
    return {t.id: out[t.id] for t in selected}


def _run_hidden(workspace: Path, task: TaskPackage, steps: list[int], selected: list, *, trusted_reference: bool,
                sealed: bool) -> dict[str, str]:
    """`run_hidden_tests` for the tests `selected`, in one run on a copy of its own."""
    with workdirs.held("validity") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(workspace, ws, symlinks=True, copy_function=holes.copy_file)
        hid = _canary_dir(Path(tmp) / "hidden", ws)
        for s in steps:
            shutil.copytree(task.root / "tests" / f"step-{s}", hid / f"step-{s}")
        for d in [hid, *hid.iterdir()]:
            (d / "__init__.py").touch()
        canaries = [f"step-{s}/test_{secrets.token_hex(8)}.py" for s in steps]
        for c in canaries:
            (hid / c).write_text(CANARY)
        out = Path(tmp) / "out"
        out.mkdir()
        targets = [*sorted({t.id.split("::")[0] for t in selected}), *canaries]
        try:
            if trusted_reference and task.run.get("isolation") != "docker":
                if not _run_pytest(task, ws, out, [f"{HIDDEN_DIR}/{t}" for t in targets], isolated=False, hidden=hid):
                    raise TimedOut
                report = _report(out / "junit.xml")
            else:
                report = _run_separate(task, ws, out, hid, targets, sealed=sealed)
        except TimedOut:
            return {t.id: "timeout" for t in selected}
        if report is None:                            # it ran (_started) and ended without one: not a result, and not the harness's fault
            return {t.id: "infrastructure" if trusted_reference else "error" for t in selected}
        expected = frozenset(sym for st in steps for sym in task.expected_missing_of(st))
        got, modules = _junit_outcomes(report, HIDDEN_DIR, expected)
        if any(got.get(f"{c}::test_canary") != "failed" for c in canaries):
            return {t.id: "tampered" for t in selected}
        return {t.id: got.get(t.id) or modules.get(t.id.split("::")[0], "missing") for t in selected}


@dataclass
class StepValidity:
    step: int
    f2p_fail_before: bool = True
    f2p_pass_after: bool = True
    p2p_pass_before_and_after: bool = True
    earlier_steps_pass_after: bool = True
    flaky: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


@dataclass
class ValidityRecord:
    task_id: str
    status: str                               # VALID | INVALID
    flake_runs: int
    spec_covers_tests: bool
    steps: list[StepValidity]
    problems: list[str]
    task_digest: str
    repo_suite: dict = field(default_factory=dict)

    def manifest_validity(self) -> dict:
        """The K5 eval-manifest `validity` object (separate fail-to-pass and pass-to-pass results)."""
        return {"f2p_fail_before": all(s.f2p_fail_before for s in self.steps),
                "f2p_pass_after": all(s.f2p_pass_after for s in self.steps),
                "p2p_pass_before_and_after": all(s.p2p_pass_before_and_after for s in self.steps),
                "flake_runs": self.flake_runs, "spec_covers_tests": self.spec_covers_tests,
                "status": self.status}


RELEVANCE_FILE = "relevance-review.json"
RELEVANCE_RECORD_FILE = "relevance-record.json"     # signed, owner-confirmed record (review 04)
BUILDER_IDENTITIES = ("builder", "asmh-builder", "claude-builder")


def task_digest(task: TaskPackage) -> str:
    """Digest of the task package (the top-level relevance review files are excluded: they are bound TO this)."""
    files = {}
    for f in sorted(task.root.rglob("*")):
        rel = f.relative_to(task.root).as_posix()
        if f.is_file() and "__pycache__" not in f.parts and rel not in (RELEVANCE_FILE, RELEVANCE_RECORD_FILE):
            files[str(f.relative_to(task.root))] = f.read_bytes().hex()
    return record_digest(files)


def check_validity(task: TaskPackage, cache: Path, flake_runs: int = FLAKE_RUNS) -> ValidityRecord:
    if flake_runs < FLAKE_RUNS:
        raise ValidationError(f"at least {FLAKE_RUNS} repeat runs are required for flake removal")
    problems = spec_coverage(task)
    steps = []
    repo_suite = {}
    with workdirs.held("states") as tmp:
        state = Path(tmp) / "S1"
        materialise_start(task, state, cache)
        if task.run.get("repo_tests"):
            repo_suite["start"] = run_repo_suite(state, task, trusted_reference=True)
        for n in range(1, task.steps + 1):
            sv = StepValidity(n)
            # IR11: the starting state is run repeatedly too, so an unstable "fail before" is not taken as evidence
            befores = [run_hidden_tests(state, task, [n], trusted_reference=True) for _ in range(flake_runs)]
            ref = Path(tmp) / f"R{n}"
            shutil.copytree(state, ref)
            apply_solution(task, n, ref)
            runs = [run_hidden_tests(ref, task, list(range(1, n + 1)), trusted_reference=True)
                    for _ in range(flake_runs)]
            unstable = {k for k in runs[0] if any(r[k] != runs[0][k] for r in runs)}
            unstable |= {k for k in befores[0] if any(b[k] != befores[0][k] for b in befores)}
            sv.flaky = sorted(unstable)
            before, after = befores[0], runs[0]
            for t in task.tests_of(n):
                if t.id in sv.flaky:
                    continue
                if t.kind == "f2p":
                    if before[t.id] not in VALID_FAIL_BEFORE:
                        sv.f2p_fail_before = False
                        problems.append(f"step {n}: f2p {t.id} is {before[t.id]} before the change (valid fail-"
                                        f"before evidence is a behavioural failure or a missing implementation)")
                    if after[t.id] != "passed":
                        sv.f2p_pass_after = False
                        problems.append(f"step {n}: f2p {t.id} is {after[t.id]} on the reference")
                else:
                    if before[t.id] != "passed" or after[t.id] != "passed":
                        sv.p2p_pass_before_and_after = False
                        problems.append(f"step {n}: p2p {t.id} before={before[t.id]} after={after[t.id]}")
            for t in task.active_tests(n):
                if t.step < n and t.id not in sv.flaky and t.id not in _flaky_so_far(steps) \
                        and after[t.id] != "passed":
                    sv.earlier_steps_pass_after = False
                    problems.append(f"step {n}: earlier-step test {t.id} is {after[t.id]} on the reference")
            if not [t for t in task.tests_of(n, "f2p") if t.id not in sv.flaky]:
                problems.append(f"step {n}: no stable fail-to-pass test remains after flake removal")
            if sv.flaky:
                problems.append(f"step {n}: flaky tests removed: {sv.flaky}")
            sv.details = {"before": before, "after": after}
            steps.append(sv)
            state = ref
        if task.run.get("repo_tests"):
            repo_suite["reference"] = rs = run_repo_suite(state, task, trusted_reference=True)
            if not rs["ran"] or rs["failed"] or rs["errors"] or not rs["passed"]:
                problems.append(f"repository suite on the reference: {rs}")
            # failures on the start state are recorded, not fatal: an incident's start state may break the suite
    fatal = [p for p in problems if "flaky tests removed" not in p]
    return ValidityRecord(task.id, "INVALID" if fatal else "VALID", flake_runs, not spec_coverage(task), steps,
                          problems, task_digest(task), repo_suite)


def _flaky_so_far(steps: list[StepValidity]) -> set[str]:
    return {x for s in steps for x in s.flaky}


def admitted_tests(task: TaskPackage, validity: ValidityRecord) -> tuple[str, ...]:
    """IR11: the tests that count anywhere after validity checking (manifest, scoring): every flaky test found at
    any step is excluded everywhere."""
    excluded = _flaky_so_far(validity.steps)
    return tuple(t.id for t in task.tests if t.id not in excluded)


def relevance_review(task: TaskPackage, trust=None, admitted=None) -> dict:
    """IR11 + review 04: independent specification-to-test relevance review.

    * `relevance-record.json`: an owner-confirmed, signed review record (asmh/evals/reviewers.py). With a
      `ReviewerTrust` (register + keys, on the owner's evaluation account) it is verified against the task's current
      digest and admitted tests: CONFIRMED for RELEVANT_ALL, REJECTED for any other verdict, INVALID if it does not
      verify. Without a trust it is SIGNED_UNVERIFIED (HMAC needs the key; public CI cannot verify it).
    * `relevance-review.json`: a per-test review in plain JSON. A reviewer NAME in a file proves nothing (review 03),
      so a well-formed all-RELEVANT review is UNSIGNED (descriptive only); a NOT_RELEVANT verdict still REJECTS,
      because a negative signal can only lower admission.
    Returns {"status": ABSENT | INVALID | UNSIGNED | SIGNED_UNVERIFIED | CONFIRMED | REJECTED, "problems": [...]};
    only CONFIRMED makes a VALID task eligible for acceptance-grade use."""
    from asmh.core.api import PolicyDenied, ValidationError, documents
    signed = task.root / RELEVANCE_RECORD_FILE
    tests = sorted(admitted if admitted is not None else (t.id for t in task.tests))
    if signed.exists():
        try:
            rec = documents.read(signed, "the signed relevance record")
        except ValidationError as e:
            return {"status": "INVALID", "problems": [str(e)]}
        if rec.get("task_id") != task.id:
            return {"status": "INVALID", "problems": ["signed record names another task"]}
        if trust is None:
            return {"status": "SIGNED_UNVERIFIED", "problems": [], "reviewer": (rec.get("signer") or {}).get("identity")}
        from asmh.evals.reviewers import verify_record
        reg = {"tasks": [{"task_id": task.id, "task_digest": task_digest(task), "admitted_tests": tests}]}
        try:
            att = verify_record(rec, reg, trust)
        except (PolicyDenied, ValidationError) as e:
            return {"status": "INVALID", "problems": [str(e)]}
        status = "CONFIRMED" if att.verdict == "RELEVANT_ALL" else "REJECTED"
        return {"status": status, "problems": [] if status == "CONFIRMED" else [f"verdict {att.verdict}"],
                "reviewer": att.reviewer, "review_author": att.review_author, "attestation": att}
    path = task.root / RELEVANCE_FILE
    if not path.exists():
        return {"status": "ABSENT", "problems": []}
    try:
        rec = documents.read(path, "the relevance review")
    except ValidationError as e:
        return {"status": "INVALID", "problems": [str(e)]}
    p = []
    if rec.get("task_id") != task.id:
        p.append("review names another task")
    if rec.get("task_digest") != task_digest(task):
        p.append("review is bound to a different task digest (task changed after review)")
    reviewer = str(rec.get("reviewer") or "")
    if not reviewer or named_in(reviewer, BUILDER_IDENTITIES):
        p.append("review must be by an independent reviewer, not the builder")
    verdicts = rec.get("tests") or {}
    ids = {t.id for t in task.tests}
    if set(verdicts) != ids:
        p.append(f"review must judge exactly the task's tests (missing {sorted(ids - set(verdicts))}, extra "
                 f"{sorted(set(verdicts) - ids)})")
    bad = [k for k, v in verdicts.items() if (v or {}).get("verdict") not in ("RELEVANT", "NOT_RELEVANT")]
    if bad:
        p.append(f"tests without a RELEVANT/NOT_RELEVANT verdict: {sorted(bad)}")
    if p:
        return {"status": "INVALID", "problems": p}
    rejected = sorted(k for k, v in verdicts.items() if v["verdict"] == "NOT_RELEVANT")
    if rejected:
        return {"status": "REJECTED", "problems": [f"not relevant: {rejected}"], "reviewer": reviewer}
    return {"status": "UNSIGNED", "problems": ["unsigned review: a reviewer name in a file is not authentication"],
            "reviewer": reviewer}


def admission(validity: ValidityRecord, review: dict) -> str:
    """ACCEPTANCE_ELIGIBLE only for a VALID task with a CONFIRMED independent relevance review."""
    if validity.status != "VALID" or review["status"] in ("INVALID", "REJECTED"):
        return "NOT_ADMITTED"
    return "ACCEPTANCE_ELIGIBLE" if review["status"] == "CONFIRMED" else "DESCRIPTIVE_ONLY"


def classify_failed_attempt(validity: ValidityRecord, attempt: dict[str, str], infra_error: bool = False) -> str:
    """FR-EV-09: a failed attempt is a MODEL_ERROR when the task is VALID and the harness ran; it is a TASK_DEFECT
    when the task is not VALID; INFRASTRUCTURE when the run itself failed (counted as zero, C17.3). That is known only from the harness
    (`infra_error`, or a run without any outcome of its own): a timeout, a missing test or a run that ended early is something a
    candidate can bring about, so it is the candidate's."""
    if infra_error:
        return "INFRASTRUCTURE"
    if validity.status != "VALID":
        return "TASK_DEFECT"
    if all(v == "infrastructure" for v in attempt.values()):
        return "INFRASTRUCTURE"
    return "MODEL_ERROR"
