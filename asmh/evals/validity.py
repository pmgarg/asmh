"""Task validity pipeline (LLD C17.1; FR-EV-09; S0.3.2).

For every step N of a task, with S_N = start + solutions 1..N-1 and R_N = S_N + solution N:
  * every fail-to-pass test of step N fails on S_N and passes on R_N,
  * every pass-to-pass test of step N passes on S_N and on R_N,
  * the reference run R_N is repeated FLAKE_RUNS (>= 5) times; a test whose outcome varies is flaky and is removed;
    a step left without a fail-to-pass test makes the task INVALID,
  * the tests of all earlier steps still pass on R_N (cumulative regression of the reference itself),
  * every tested behaviour is stated in the instruction (corpus.spec_coverage).
Tests run in a scratch copy, with the hidden tests copied in only for the run and a scrubbed environment. Process
isolation only: the microVM isolation of S0.3.7 is not available here (governance/environment.md).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from asmh.core.api import ValidationError, record_digest
from asmh.evals.corpus import TaskPackage, apply_solution, materialise_start, spec_coverage

FLAKE_RUNS = 5
HIDDEN_DIR = "_asmh_hidden_tests"
RUNNER_IMAGE = os.environ.get("ASMH_EVAL_RUNNER_IMAGE", "asmh-eval-runner:dev")
DOCKER_FLAGS = ("--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", "2g", "--pids-limit", "512", "--read-only", "--tmpfs", "/tmp:rw,size=256m",
                "--user", "10001:10001", "--env-file", "/dev/null")


def _run_pytest(task: TaskPackage, ws: Path, out: Path, targets: list[str]) -> bool:
    """Run pytest on `targets` in workspace `ws`, junit XML to out/junit.xml. Brownfield tasks (third-party code)
    run only in the offline runner container (no network, no credentials, no capabilities); own code may run as a
    local subprocess with a scrubbed environment. Returns False on timeout."""
    paths = list(task.run.get("pythonpath", ["."]))
    args = ["-m", "pytest", "-q", "-p", "no:cacheprovider", "--continue-on-collection-errors",
            "-o", "junit_family=xunit1", "--import-mode=importlib"]
    if task.run.get("isolation") == "docker":
        os.chmod(ws, 0o777)
        for d in ws.rglob("*"):
            if d.is_dir():
                os.chmod(d, 0o777)
        os.chmod(out, 0o777)
        cmd = ["docker", "run", *DOCKER_FLAGS, "-v", f"{ws}:/ws", "-v", f"{out}:/out", "-w", "/ws",
               "-e", "PYTHONPATH=" + ":".join(f"/ws/{p}" for p in paths), "-e", "PYTHONHASHSEED=0",
               "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "TZ=UTC", "-e", "HOME=/tmp", RUNNER_IMAGE,
               "python", *args, "--rootdir", "/ws", "--junitxml=/out/junit.xml", *targets]
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home())}
    else:
        cmd = [sys.executable, *args, "--rootdir", str(ws), f"--junitxml={out / 'junit.xml'}", *targets]
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(out),
               "PYTHONPATH": os.pathsep.join(str(ws / p) for p in paths), "PYTHONHASHSEED": "0",
               "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8", "TZ": "UTC"}
    try:
        r = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, timeout=task.run["timeout_s"] + 60)
        return r.returncode != 137          # 137: killed by the in-container timeout
    except subprocess.TimeoutExpired:
        return False


def _junit_outcomes(xml_path: Path, root: str) -> dict[str, str]:
    out = {}
    if not xml_path.exists():
        return out
    for tc in ET.parse(xml_path).getroot().iter("testcase"):
        cls, name = tc.get("classname", ""), tc.get("name", "")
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
            if child.tag in ("failure", "error"):
                status = "failed"
            elif child.tag == "skipped":
                status = "skipped"
        out[node] = status
    return out


def run_repo_suite(workspace: Path, task: TaskPackage) -> tuple[int, int]:
    """The repository's own test suite (REPO_INTEGRATION): returns (passed, not passed)."""
    with tempfile.TemporaryDirectory(prefix="asmh-repo-") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(workspace, ws)
        out = Path(tmp) / "out"
        out.mkdir()
        if not _run_pytest(task, ws, out, list(task.run.get("repo_tests", []))):
            return 0, 1
        xml = out / "junit.xml"
        if not xml.exists():
            return 0, 1
        res = [c for c in ET.parse(xml).getroot().iter("testcase")]
        bad = sum(1 for c in res if any(ch.tag in ("failure", "error") for ch in c))
        return len(res) - bad, bad


def run_hidden_tests(workspace: Path, task: TaskPackage, steps: list[int]) -> dict[str, str]:
    """Copy `workspace` to scratch, add the hidden tests of `steps`, run them; return node id -> passed|failed|
    skipped|missing. A collection error or timeout marks every selected test failed."""
    with tempfile.TemporaryDirectory(prefix="asmh-validity-") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(workspace, ws)
        hid = ws / HIDDEN_DIR
        for s in steps:
            shutil.copytree(task.root / "tests" / f"step-{s}", hid / f"step-{s}")
        for d in [hid, *hid.iterdir()]:
            (d / "__init__.py").touch()
        out = Path(tmp) / "out"
        out.mkdir()
        selected = [t for t in task.tests if t.step in steps]
        if not _run_pytest(task, ws, out, sorted({f"{HIDDEN_DIR}/{t.id.split('::')[0]}" for t in selected})):
            return {t.id: "failed" for t in selected}
        got = _junit_outcomes(out / "junit.xml", HIDDEN_DIR)
        return {t.id: got.get(t.id, "missing") for t in selected}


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


def task_digest(task: TaskPackage) -> str:
    files = {}
    for f in sorted(task.root.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            files[str(f.relative_to(task.root))] = f.read_bytes().hex()
    return record_digest(files)


def check_validity(task: TaskPackage, cache: Path, flake_runs: int = FLAKE_RUNS) -> ValidityRecord:
    if flake_runs < FLAKE_RUNS:
        raise ValidationError(f"at least {FLAKE_RUNS} repeat runs are required for flake removal")
    problems = spec_coverage(task)
    steps = []
    repo_suite = {}
    with tempfile.TemporaryDirectory(prefix="asmh-states-") as tmp:
        state = Path(tmp) / "S1"
        materialise_start(task, state, cache)
        if task.run.get("repo_tests"):
            repo_suite["start"] = run_repo_suite(state, task)
        for n in range(1, task.steps + 1):
            sv = StepValidity(n)
            before = run_hidden_tests(state, task, [n])
            ref = Path(tmp) / f"R{n}"
            shutil.copytree(state, ref)
            apply_solution(task, n, ref)
            runs = [run_hidden_tests(ref, task, list(range(1, n + 1))) for _ in range(flake_runs)]
            stable = {k for k in runs[0] if all(r[k] == runs[0][k] for r in runs)}
            sv.flaky = sorted(set(runs[0]) - stable)
            after = runs[0]
            for t in task.tests_of(n):
                if t.id in sv.flaky:
                    continue
                if t.kind == "f2p":
                    if before[t.id] == "passed":
                        sv.f2p_fail_before = False
                        problems.append(f"step {n}: f2p {t.id} passes before the change")
                    if after[t.id] != "passed":
                        sv.f2p_pass_after = False
                        problems.append(f"step {n}: f2p {t.id} is {after[t.id]} on the reference")
                else:
                    if before[t.id] != "passed" or after[t.id] != "passed":
                        sv.p2p_pass_before_and_after = False
                        problems.append(f"step {n}: p2p {t.id} before={before[t.id]} after={after[t.id]}")
            for t in task.tests:
                if t.step < n and t.id not in sv.flaky and after[t.id] != "passed":
                    sv.earlier_steps_pass_after = False
                    problems.append(f"step {n}: earlier-step test {t.id} fails on the reference")
            if not [t for t in task.tests_of(n, "f2p") if t.id not in sv.flaky]:
                problems.append(f"step {n}: no stable fail-to-pass test remains after flake removal")
            if sv.flaky:
                problems.append(f"step {n}: flaky tests removed: {sv.flaky}")
            sv.details = {"before": before, "after": after}
            steps.append(sv)
            state = ref
        if task.run.get("repo_tests"):
            repo_suite["reference"] = run_repo_suite(state, task)
            ok, bad = repo_suite["reference"]
            if bad or not ok:
                problems.append(f"repository suite on the reference: {ok} passed, {bad} failed")
            # failures on the start state are recorded, not fatal: an incident's start state may break the suite
    fatal = [p for p in problems if "flaky tests removed" not in p]
    return ValidityRecord(task.id, "INVALID" if fatal else "VALID", flake_runs, not spec_coverage(task), steps,
                          problems, task_digest(task), repo_suite)


def classify_failed_attempt(validity: ValidityRecord, attempt: dict[str, str], infra_error: bool = False) -> str:
    """FR-EV-09: a failed attempt is a MODEL_ERROR when the task is VALID and the harness ran; it is a TASK_DEFECT
    when the task is not VALID; INFRASTRUCTURE when the run itself failed (counted as zero, C17.3)."""
    if infra_error:
        return "INFRASTRUCTURE"
    if validity.status != "VALID":
        return "TASK_DEFECT"
    if all(v == "missing" for v in attempt.values()):
        return "INFRASTRUCTURE"
    return "MODEL_ERROR"
