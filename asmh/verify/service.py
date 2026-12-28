"""Verifier service: frozen candidate, clean rebuild, levels 1 and 2, regression selection (LLD C13.1, C13.2, C13.4,
C13.5, C08.3; FR-VR-01, FR-VR-05, FR-VR-07, FR-VR-14, FR-VR-15; S1.9.1).

The controller part (this module) never executes candidate code and never imports it: it freezes the candidate as
data (the exact tree of the commit, per-file digests), hands copies of the snapshot to an isolated executor,
parses the executor's structured output strictly (JUnit XML) and computes outcomes itself.

* `freeze` - read-only snapshot of one commit with file digests; `snapshot_problems` re-hashes it after verification
  (the verifier never edits the candidate, FR-VR-14).
* `check_separation` - the verifier identity is the controller, never the builder; no run verifies its own output
  (FR-VR-01).
* `select_levels` - C13.4. Level 3 (HIGH/CRITICAL risk or security-relevant change) is mutation testing of the tier 2
  suite (S1.9.6, asmh.verify.mutation; below the policy mutation score blocks PASS). Level 4 needs a calibrated judge
  (phase 4): until then it routes to HUMAN_REVIEW and the run is UNVERIFIABLE (never PASS). Level 5 belongs to the
  release path, which is disabled until phase 4.
* `select_regression` - FR-VR-07 over a K5 impact-analysis report: SELECTED -> affected tests; EXPANDED -> every test
  of an affected component plus affected tests; FULL_SUITE, a missing or stale report, or a release -> all tests.
* `DockerExecutor` - a CONTAINER executor (C13.5 profile parameters; NOT the NFR-SE-01 microVM, see ISOLATION_CLASS):
  fresh container per step, network none,
  read-only root, unprivileged user, no capabilities, no credentials, time and memory caps. The rebuild runs from a
  fresh copy of the snapshot (no builder caches); each in-process criterion gets its own container holding only that
  criterion's protected files (read-only) and a fresh copy of the candidate.
* `VerifierService.verify` - the C13.2 pipeline for levels 1 and 2: rebuild, level 1 (the candidate's own tests that
  regression selection picked), level 2 (protected tests per criterion), gaps for claims without PASS evidence. A
  timeout is FAIL with class TIMEOUT; unparseable output is UNVERIFIABLE; a test file that executes fewer test cases
  than it declares FAILS (A-P07-1). Results become controller-observed obligation observations for
  `verification_outcome` (SR-10).
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from functools import partial
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.api import Conflict, PolicyDenied, TreeRefused, ValidationError, agent_repository, bytes_digest, extract_tree, hand_back, \
    record_digest, shown_path, tree_archive
from asmh.schemas import k5
from asmh.core.api import bounded as BOUNDED
from asmh.verify import disk as DISK
from asmh.verify.redaction_marks import require_no_mark_for_a_value
from asmh.verify import isolation as ISO
from asmh.verify import launch as LAUNCH
from asmh.verify import leftovers as OWNED
from asmh.verify import mutation as MU
from asmh.verify import product_deps as PD
from asmh.verify.oracles import judged_verdict
from asmh.verify.test_values import tests_of
from asmh.verify.policy import in_domain, policy_threshold
from asmh.core.api import workdirs

CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
WORST = {"FAIL": 3, "ERROR": 2, "UNVERIFIABLE": 1, "PASS": 0}
RUNNER_IMAGE = os.environ.get("ASMH_EVAL_RUNNER_IMAGE", "asmh-eval-runner:dev")
ISOLATION_FLAGS = ("--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "512", "--ipc", "none",
                   "--read-only", "--tmpfs", "/tmp:rw,size=256m", "--user", "10001:10001", "--env-file", "/dev/null")
# candidate_in_process (protected tests present): the trusted runner starts as uid 0 holding ONLY CAP_SETUID/CAP_SETGID,
# forks the candidate side, which drops to uid 10001 before importing candidate code (asmh/verify/inproc_runner.py)
IN_PROCESS_FLAGS = ISOLATION_FLAGS[:-4] + ("--user", "0:0", "--cap-add", "SETUID", "--cap-add", "SETGID",
                                           "--env-file", "/dev/null")
RUNNER_SCRIPT = Path(__file__).resolve().parent / "inproc_runner.py"
# What this executor is, recorded in its identity and so in every evidence record's environment digest (review A10):
# hardened Docker containers. NFR-SE-01 and LLD C13.5 ("fresh microVM per mode and per candidate; in-process VMs per
# criterion") require a Firecracker microVM; that executor (on the KVM runner, from the LLD C19.1 sandbox manager in
# asmh/security/sandbox.py) is pending, so nothing here claims the microVM requirement is met.
ISOLATION_CLASS = "CONTAINER_NOT_MICROVM"
# candidate_blackbox: the candidate service on a per-run --internal network, reachable only by the controller's test
# driver; the driver runs the protected black-box test (no candidate code) and writes the report
BLACKBOX_FLAGS = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1g", "--memory-swap", "1g",
                  "--cpus", "1", "--pids-limit", "256", "--ipc", "none", "--read-only", "--tmpfs", "/tmp:rw,size=128m",
                  "--user", "10001:10001", "--env-file", "/dev/null")
SERVICE_NOT_READY = "SERVICE_NOT_READY"
DRIVER_READY_S = 30          # how long the driver probes the candidate's test interface before giving up (exit 3)
DRIVER_BOOT = ("import os, socket, sys, time\n"
               "h, p = os.environ['ASMH_TARGET_HOST'], int(os.environ['ASMH_TARGET_PORT'])\n"
               "ps = [p] + [int(x) for x in os.environ.get('ASMH_TARGET_PORTS', '').split(',') if x]\n"
               "end = time.monotonic() + float(os.environ.get('ASMH_READY_S', '30'))\n"
               "def up(q):\n"
               "    try:\n        socket.create_connection((h, q), timeout=1).close(); return True\n"
               "    except OSError:\n        return False\n"
               "while not any(up(q) for q in ps):\n"
               "    if time.monotonic() > end: sys.exit(3)\n"
               "    time.sleep(0.2)\n"
               "import pytest\nsys.exit(pytest.main(sys.argv[1:]))\n")
REMOVE_S = 2.0
BOOT = ("import sys; sys.path[:0] = [p for p in sys.argv[1].split(':') if p]; import pytest; "
        "sys.exit(pytest.main(sys.argv[2:]))")


# ------------------------------------------------------------------ frozen candidate (FR-VR-14)
UNREAD_TREE = "not established: the repository was refused"


@dataclass(frozen=True)
class FrozenCandidate:
    commit: str
    tree: str
    root: Path
    files: Mapping[str, str]           # path -> sha256 digest (symlinks: digest of the link text)

    @property
    def digest(self) -> str:
        return record_digest({"commit": self.commit, "tree": self.tree, "files": dict(self.files)})


def _git(repo: Path, *args: str, binary: bool = False):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=120,
                       env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    if r.returncode != 0:
        raise ValidationError(f"git {args[0]} failed: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout if binary else r.stdout.decode(errors="backslashreplace").strip()


def _hash_tree(root: Path) -> dict[str, str]:
    """Every file's digest by its shown name (V-RD-04: a record can hold no other). Two files whose names would be shown alike are refused, so a change of one
    can never hide behind the other. A folder that cannot be read is an error, never a tree with a part missing."""
    def unread(e: OSError) -> None:
        raise e
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=unread):
        for n in sorted(filenames + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]):
            p = Path(dirpath) / n
            rel = p.relative_to(root).as_posix()
            rel = shown_path(rel)
            if rel in out:
                raise TreeRefused(f"two files of the tree are both named {rel}: rename one (UTF-8 names)")
            out[rel] = "sha256:" + (hashlib.sha256(os.fsencode(os.readlink(p))) if p.is_symlink() else BOUNDED.sha256(p)).hexdigest()
    return dict(sorted(out.items()))


def freeze(repo: Path, commit: str, dest: Path) -> FrozenCandidate:
    """Snapshot `commit` (a full 40-hex SHA) of `repo` into `dest`, read-only. Uncommitted work never enters."""
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValidationError("the candidate must be named by a full commit SHA")
    with agent_repository(repo) as own:         # P0A-04: a build task's repository is its agent's, and its settings never apply
        if _git(own.dir, "cat-file", "-t", commit) != "commit":
            raise ValidationError(f"{commit} is not a commit")
        tree = _git(own.dir, "rev-parse", f"{commit}^{{tree}}")
        data, got, _paths = tree_archive(own.dir, commit)
    # checkpoint 22 FEVALS-01: the exact tree (ls-tree and hashed blobs), never `git archive`, which obeys the
    # candidate's own .gitattributes (export-ignore hides files from the rebuild, the tests and the judged review;
    # export-subst and eol rewrite them)
    if got != tree:
        raise ValidationError(f"{commit}: exported tree {got} is not its tree {tree}")
    dest.mkdir(parents=True, exist_ok=False)
    extract_tree(data, dest)
    fc = FrozenCandidate(commit, tree, dest, _hash_tree(dest))
    for dirpath, dirnames, filenames in os.walk(dest, topdown=False):
        for n in filenames + dirnames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                p.chmod(p.stat().st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    dest.chmod(0o555)
    return fc


def snapshot_problems(fc: FrozenCandidate) -> list[str]:
    now = _hash_tree(fc.root)
    if now == dict(fc.files):
        return []
    changed = sorted(set(now) ^ set(fc.files) | {k for k in now if k in fc.files and now[k] != fc.files[k]})
    return [f"FR-VR-14: frozen candidate changed: {', '.join(changed[:10])}"]


def committed_modes(root: Path) -> None:
    """The modes a checkout of the commit has (directories 0755, files 0644, or 0755 where executable; symlinks
    untouched, never followed), for the tree a verifier job mounts read-only (owner decision 8). Only the controller's
    own uid could write it on the host; every container mounts it read-only (EROFS for any uid) and runs as another uid,
    and the controller re-hashes it after the job. The frozen snapshot itself keeps no write bit at all."""
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                p.chmod(0o755 if p.is_dir() or p.stat().st_mode & 0o111 else 0o644)
    Path(root).chmod(0o755)


def candidate_view(fc: FrozenCandidate, to: Path, *, deps: Any = None, mutant: Any = None) -> tuple[Path, dict]:
    """A fresh tree for ONE verifier job to mount READ-ONLY (owner decision 8, FR-VR-14): the frozen candidate, plus the
    controller-installed dependencies under .asmh-deps and, for a level 3 run, the controller's one mutated file, all
    written by the controller BEFORE any container sees it; checked against the frozen candidate's digests. Returns
    (tree, its digests) for the after-job check (:func:`tree_view_problems`). Before decision 8 this was a writable
    throwaway copy (0o777/0o666) mounted read-write."""
    shutil.copytree(fc.root, to, symlinks=True)          # a candidate symlink is copied, never followed
    committed_modes(to)
    if deps is not None:
        deps.place(to)
    if mutant is not None:
        (to / mutant.path).write_text(mutant.source)
    got = _hash_tree(to)
    own = {k: v for k, v in got.items() if not k.startswith(PD.DEPS_DIR + "/")}
    want = dict(fc.files)
    if mutant is not None:
        want[mutant.path] = own.get(mutant.path, "")
    if own != want:
        raise ValidationError("FR-VR-14: a job's tree is not the frozen candidate")
    return to, got


def tree_view_problems(root: Path, expected: Mapping[str, str]) -> list[str]:
    """FR-VR-14 (owner decision 8): the tree a verifier job was given still holds exactly ``expected`` (path -> digest,
    as :func:`_hash_tree`): nothing added, removed or changed by the job."""
    now = _hash_tree(Path(root))
    if now == dict(expected):
        return []
    changed = sorted(set(now) ^ set(expected) | {k for k in now if k in expected and now[k] != expected[k]})
    return [f"FR-VR-14: the read-only candidate tree of a verifier job changed: {', '.join(changed[:10])}"]


# ------------------------------------------------------------------ identity separation (FR-VR-01)
def check_separation(verifier: Mapping, *, builder: Mapping, candidate_run: str | None, verifying_run: str | None
                     ) -> None:
    if dict(verifier) != CONTROLLER:
        raise PolicyDenied("only the verification controller verifies (FR-VR-01)")
    if dict(builder) == dict(verifier):
        raise PolicyDenied("the builder identity cannot verify its own candidate (FR-VR-01)")
    if candidate_run is not None and candidate_run == verifying_run:
        raise PolicyDenied("no run may verify its own output (FR-VR-01)")


# ------------------------------------------------------------------ level selection (C13.4)
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def select_levels(*, task_kind: str, risk_class: str, has_criteria: bool, security_relevant: bool = False,
                  release_candidate: bool = False) -> tuple[int, ...]:
    if risk_class not in RISKS:
        raise ValidationError(f"unknown risk class {risk_class!r}")
    if task_kind not in ("IMPLEMENTATION", "REPAIR") and not has_criteria:
        return ()
    lv = set()
    if task_kind in ("IMPLEMENTATION", "REPAIR"):
        lv.add(1)
    if has_criteria:
        lv.add(2)
    if risk_class in ("HIGH", "CRITICAL") or security_relevant:
        lv.add(3)
    if risk_class in ("HIGH", "CRITICAL") or release_candidate:
        lv.add(4)
    if release_candidate:
        lv.add(5)
    return tuple(sorted(lv))


# ------------------------------------------------------------------ regression selection (FR-VR-07, C08.3)
@dataclass(frozen=True)
class RegressionSelection:
    scope: str                  # SELECTED | EXPANDED | FULL_SUITE
    tests: tuple[str, ...]
    reason: str
    # checkpoint 24 (FR-VR-07): every candidate test the selection chose from, and whether this is a release-scope run
    suite: tuple[str, ...] = ()
    release: bool = False


def select_regression(report: Mapping | None, all_tests: Iterable[str], components: Mapping[str, str], *,
                      candidate_commit: str, release: bool = False) -> RegressionSelection:
    """`all_tests`: test files of the candidate; `components`: test file -> component."""
    everything = tuple(sorted(set(all_tests)))

    def sel(scope: str, tests: Iterable[str], reason: str) -> RegressionSelection:
        return RegressionSelection(scope, tuple(tests), reason, everything, bool(release))
    if release:
        return sel("FULL_SUITE", everything, "every release runs the full applicable suite")
    if report is None:
        return sel("FULL_SUITE", everything, "no impact analysis available")
    k5().validate("artifacts/impact-analysis-report.schema.json", dict(report))
    if report["change"]["head_commit"] != candidate_commit:
        return sel("FULL_SUITE", everything, "impact report is for another candidate")
    scope = report["verification_scope"]
    if not report["index_fresh"] or scope == "FULL_SUITE" or report["closure"]["cost_limit_hit"]:
        return sel("FULL_SUITE", everything, f"impact scope {scope}, index fresh {report['index_fresh']}")
    aff = report["affected"]
    named = set(aff.get("tests") or ()) & set(everything)
    if scope == "SELECTED" and report["completeness"] == "COMPLETE":
        return sel("SELECTED", sorted(named), "complete impact analysis")
    comps = set(aff.get("components") or ())
    exp = named | {t for t in everything if components.get(t) in comps}
    return sel("EXPANDED", sorted(exp), "approximate impact analysis: all tests of affected components")


# ------------------------------------------------------------------ isolated execution
@dataclass(frozen=True)
class ExecResult:
    exit_code: int | None
    timed_out: bool
    junit: str | None
    log_tail: str
    # run 24: a black-box run whose candidate service never accepted a connection on its test interface (the driver
    # sent it nothing), with the tail of the CANDIDATE's own output only (never the driver's or pytest's)
    service_not_ready: bool = False
    candidate_log: str = ""
    # CR-0022: the controller's listings of the candidate's working directory {"start": listing, "end": listing} (a
    # listing as asmh/verify/guest/disk_list.py prints it), or {"error": why}; None when the test has no disk expectation
    disk_listing: Mapping | None = None


class Executor(Protocol):
    # owner decision 8: ``workspace`` is mounted read-only; the build writes only into ``out`` (its separate output
    # folder, the build's ASMH_BUILD_OUT; a temporary one when None)
    def build(self, workspace: Path, command: list[str], timeout_s: int, out: Path | None = None) -> ExecResult: ...
    def pytest(self, workspace: Path, targets: list[str], pythonpath: list[str], timeout_s: int,
               protected: Path | None = None) -> ExecResult: ...
    def blackbox(self, workspace: Path, service_command: list[str], port: int, protected: Path, targets: list[str],
                 timeout_s: int, launch_env: Mapping[str, str] | None = None,
                 disk: Mapping | None = None) -> ExecResult: ...
    def identity(self) -> dict: ...


class ExecutorUnavailable(RuntimeError):
    """No isolated executor: candidate code is never run elsewhere, and infrastructure trouble is never a FAIL."""


def container_root(env: Mapping[str, str]) -> int:
    """The host uid that a container's uid 0 is for this engine: 0, and in an engine without root rights (rootless Docker) the account
    that runs it. Every other uid of such a container is a subordinate uid, never this one. The engine is asked, as it is trusted to
    run the container; no answer is no result."""
    r = subprocess.run(["docker", "info", "--format", "{{.SecurityOptions}}"], capture_output=True, text=True, env=dict(env), timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        raise ExecutorUnavailable("the Docker engine does not say how it runs")
    return os.getuid() if "name=rootless" in r.stdout else 0


def _trusted_report(out: Path, root: int = 0) -> str | None:
    """The JUnit report of the in-process runner, only if the runner (container uid 0; ``root`` is that user on the host) wrote it: res/
    and junit.xml owned by it, no symlinks. Anything else (absent, replaced, written by the candidate side) is unreadable output
    (UNVERIFIABLE), never a result."""
    res, f = out / "res", out / "res" / "junit.xml"
    try:
        if res.is_symlink() or f.is_symlink() or not res.is_dir() or not f.is_file():
            return None
        if res.lstat().st_uid != root or f.lstat().st_uid != root or res.lstat().st_mode & 0o022 or f.lstat().st_mode & 0o022:
            return None
        return BOUNDED.read_text(f)
    except OSError:
        return None


def remove_container(name: str, env: Mapping[str, str]) -> None:
    """End a container whose client was ended (a time limit, too much output, a cancelled job): the engine goes on without its client,
    and may still be making the container, so it is asked until it removed one, for REMOVE_S at most."""
    until = time.monotonic() + REMOVE_S
    try:
        while name.encode() not in subprocess.run(["docker", "rm", "-f", name], capture_output=True, env=dict(env), timeout=60).stdout.split():
            if time.monotonic() > until:
                return
            time.sleep(0.1)
    except subprocess.TimeoutExpired:
        pass                                              # the engine is asked next


@dataclass
class DockerExecutor:
    image: str = RUNNER_IMAGE

    def identity(self) -> dict:
        r = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", self.image], capture_output=True,
                           text=True, timeout=60)
        if r.returncode != 0 or not r.stdout.strip():
            raise ExecutorUnavailable(f"isolated executor image {self.image} unavailable")
        return {"image": self.image, "image_id": r.stdout.strip(), "flags": list(ISOLATION_FLAGS), "boot": BOOT,
                "isolation": ISOLATION_CLASS}

    def _run(self, mounts: list[str], argv: list[str], timeout_s: int, out: Path | None, profile: str,
             flags: tuple[str, ...] = ISOLATION_FLAGS) -> ExecResult:
        self.identity()
        env, name = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home())}, f"asmh-vj-{os.urandom(6).hex()}"
        cmd = ["docker", "run", "--name", name, "--stop-timeout", "1", *flags, *mounts, "-w", "/ws",
               "-e", "PYTHONHASHSEED=0", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
               "-e", "TZ=UTC", "-e", "HOME=/tmp", self.image, "timeout", "-s", "KILL", str(timeout_s), *argv]
        ISO.enforce(cmd, profile)                     # runtime CHK-12: refuse rather than run a drifted container
        try:
            r = BOUNDED.run(cmd, timeout=timeout_s + 60, env=env)
        except subprocess.TimeoutExpired:
            remove_container(name, env)
            self._engine_answers(env)
            return ExecResult(None, True, None, "host timeout")
        except BaseException:                             # this process is being stopped (CORE-02)
            remove_container(name, env)
            raise
        if isinstance(r, BOUNDED.Flooded):               # its own fault, as a time or memory limit is (VM-04)
            remove_container(name, env)
            return ExecResult(None, True, None, BOUNDED.FLOODED + "\n" + r.stdout[-1500:].decode(errors="replace"))
        if r.returncode != 0:
            self._engine_answers(env)
        junit = None
        if out is not None and flags is IN_PROCESS_FLAGS:
            junit = _trusted_report(out, container_root(env))
        elif out is not None:
            junit = BOUNDED.read_text(out / "junit.xml")          # candidate code wrote it: no link is followed
        tail = (r.stdout + r.stderr).decode(errors="replace")[-2000:]
        return ExecResult(r.returncode, r.returncode in (124, 137), junit, tail)

    @staticmethod
    def _engine_answers(env: Mapping[str, str]) -> None:
        """VM-03: what a command says after its engine died is no observation of the candidate."""
        try:
            ok = subprocess.run(["docker", "version", "-f", "{{.Server.Version}}"], capture_output=True, env=dict(env), timeout=60).returncode == 0
        except subprocess.TimeoutExpired:
            ok = False
        if not ok:
            raise ExecutorUnavailable("the Docker engine does not answer")

    def build(self, workspace: Path, command: list[str], timeout_s: int, out: Path | None = None) -> ExecResult:
        """candidate_build (owner decision 8): the candidate read-only at /ws, the build's own output folder at /out
        (ASMH_BUILD_OUT=/out; Python's bytecode cache goes to /out/pycache through PYTHONPYCACHEPREFIX, so a
        ``compileall`` rebuild of a read-only tree works). ``out``: the controller's (empty) output folder, kept for
        it to read; None: a temporary one, removed after the build."""
        tmp = out is None
        out = Path(workdirs.make("bout")) if tmp else Path(out)
        out.mkdir(parents=True, exist_ok=True)
        out.chmod(0o777)
        try:
            r = self._run(["-v", f"{workspace}:/ws:ro", "-v", f"{out}:/out", "-e", "ASMH_BUILD_OUT=/out",
                           "-e", "PYTHONPYCACHEPREFIX=/out/pycache"], command, timeout_s, None, "candidate_build")
            if not tmp:
                self.release(out)                         # the controller reads it, and the tests of the same run
            return r
        finally:
            if tmp:
                workdirs.remove_tree(out)

    def release(self, root: Path) -> None:
        """Hand back what the sandbox's users wrote under ``root`` (asmh.core.handback). Raises when that cannot be done, so a caller never
        silently leaves such files behind."""
        if os.path.lexists(root) and (why := hand_back(root, self.image)):
            raise ExecutorUnavailable(f"could not release sandbox-written files under {root}: {why}")

    def _disk_tool(self, vol: str, argv: list[str], extra: list[str], env: Mapping[str, str], *, role: str,
                   timeout_s: int = 300) -> subprocess.CompletedProcess:
        """CR-0022: a trusted maintenance container on the per-test working-directory volume (no network, no candidate
        code executed). ``role`` "list": root holding only CAP_DAC_READ_SEARCH, volume read-only (reads what the
        candidate made unreadable to others); "populate": the sandbox uid (copies the candidate tree in)."""
        user, ro = {"list": (["--user", "0:0", "--cap-add", "DAC_READ_SEARCH"], True),
                    "populate": (["--user", "10001:10001"], False)}[role]
        return self._maintain([*user, "-v", f"{vol}:/work:" + ("ro,nocopy" if ro else "rw,nocopy"), *extra], argv, env, timeout_s)

    def _maintain(self, flags: list[str], argv: list[str], env: Mapping[str, str], timeout_s: int = 300) -> subprocess.CompletedProcess:
        """A trusted maintenance container; it ends with its client, however that ends."""
        name = f"asmh-vk-{os.urandom(6).hex()}"
        try:
            return subprocess.run(["docker", "run", "--rm", "--name", name, "--network", "none", "--cap-drop", "ALL",
                                   "--security-opt", "no-new-privileges", "--read-only", "--env-file", "/dev/null", *flags,
                                   self.image, *argv], capture_output=True, timeout=timeout_s, env=dict(env))
        except BaseException:
            remove_container(name, env)
            raise

    def _disk_list(self, vol: str, env: Mapping[str, str]) -> Mapping:
        r = self._disk_tool(vol, ["python", "-I", "/opt/asmh/disk_list.py", "/work", str(DISK.LIST_MAX_ENTRIES),
                                  str(DISK.LIST_MAX_HASH_BYTES)],
                            ["-v", f"{DISK.GUEST_SCRIPT}:/opt/asmh/disk_list.py:ro"], env, role="list")
        if r.returncode != 0:
            raise ExecutorUnavailable("listing the working directory failed: " + r.stderr.decode(errors="replace")[-300:])
        return json.loads(r.stdout.decode())

    def blackbox(self, workspace: Path, service_command: list[str], port: int, protected: Path, targets: list[str],
                 timeout_s: int, launch_env: Mapping[str, str] | None = None,
                 disk: Mapping | None = None) -> ExecResult:
        """candidate_blackbox: start the candidate's service, drive it with the protected test from a separate driver
        container over a per-run internal network. The candidate holds no test file and no route anywhere else.
        `launch_env` (CR-0020): the startup settings the controller validated for this test, set as environment
        variables of this (fresh, per-test) candidate instance only; the profile check refuses any other name.
        `disk` (CR-0022): the test's disk expectation. The candidate then runs with its working directory on a fresh
        size-capped volume at /work (empty or a copy of the candidate, per ``start``); after the driver finished the
        controller stops the candidate (SIGTERM, writes at shutdown count) and lists the volume with its own program.
        Both listings come back in ``disk_listing``; :func:`asmh.verify.disk.judge` decides."""
        import uuid
        self.identity()
        tag = uuid.uuid4().hex[:12]
        net, cand = f"asmh-vb-{tag}", f"asmh-vb-{tag}-cand"
        vol = f"asmh-vb-{tag}-work" if disk is not None else None
        listing: dict | None = None
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home())}
        nets = frozenset({net})
        # CR-0020: a setting may move the service's port; readiness accepts the default port or any port-shaped
        # integer value the launch applied (the test itself decides where it must answer: ASMH_TARGET_HOST + port)
        extra_ports = sorted({int(v) for v in (launch_env or {}).values() if str(v).isdigit()
                              and 1 <= int(v) <= 65535 and int(v) != int(port)})[:8]
        OWNED.sweep_once(env)
        out = Path(workdirs.make("vout"))
        try:
            out.chmod(0o777)
            work = ["-v", f"{vol}:/work:rw,nocopy", "-w", "/work"] if vol else ["-w", "/ws"]
            command = DISK.service_command_for(service_command, disk, workspace) if vol else list(service_command)
            cand_cmd = ["docker", "run", "-d", "--name", cand, "--network", net, "--network-alias", "candidate",
                        "--label", "asmh.verify-run=1", *OWNED.labels(), *BLACKBOX_FLAGS, "-v", f"{workspace}:/ws:ro", *work,
                        "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1",
                        *[x for k, v in sorted((launch_env or {}).items()) for x in ("-e", f"{k}={v}")],
                        self.image, "timeout", "-s", "KILL", str(timeout_s + 30), *command]
            ISO.enforce(cand_cmd, "candidate_blackbox", internal_networks=nets,
                        launch_names=frozenset(launch_env or ()), work_volumes=frozenset({vol} if vol else ()))
            subprocess.run(["docker", "network", "create", "--internal", "--label", "asmh.verify-run=1", *OWNED.labels(), net],
                           check=True, capture_output=True, env=env, timeout=60)
            if vol:
                subprocess.run(["docker", "volume", "create", "--label", "asmh.verify-run=1", *OWNED.labels(), "--driver", "local",
                                "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt",
                                f"o=size={DISK.WORK_MIB}m,mode=1777,nosuid,nodev", vol],
                               check=True, capture_output=True, env=env, timeout=60)
                # a tmpfs volume lives only while a container mounts it: a trusted holder (no network, no capability,
                # read-only, nothing executed but sleep) keeps it from the copy until the final listing
                subprocess.run(["docker", "run", "-d", "--name", f"{vol}-hold", "--label", "asmh.verify-run=1", *OWNED.labels(),
                                "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                                "--user", "10001:10001", "--read-only", "--env-file", "/dev/null", "-v",
                                f"{vol}:/work:ro,nocopy", self.image, "sleep", str(timeout_s + 600)],
                               check=True, capture_output=True, env=env, timeout=60)
                # the volume's root is world-writable and sticky (the sandbox uid is the only other user that mounts it)
                if DISK.disk_expectation({"disk": disk}).get("start") == "candidate":
                    # the CR-0022 working directory is the product's own writable data directory: its copy of the
                    # (read-only, decision 8) candidate gets owner write back; the code still runs from /ws (read-only)
                    r = self._disk_tool(vol, ["sh", "-c", "cd /src && find . -mindepth 1 -maxdepth 1 -exec "
                                                   "cp -R --preserve=mode,timestamps,links -t /work {} + && "
                                                   "find /work -mindepth 1 ! -type l -exec chmod u+w {} +"],
                                        ["-v", f"{workspace}:/src:ro"], env, role="populate")
                    if r.returncode != 0:
                            raise ExecutorUnavailable("could not prepare the candidate's working directory: "
                                                  + r.stderr.decode(errors="replace")[-300:])
                listing = {"source": "docker_maintenance_container", "start": self._disk_list(vol, env)}
            subprocess.run(cand_cmd, check=True, capture_output=True, env=env, timeout=60)
            cmd = ["docker", "run", "--rm", "--name", f"{cand}-driver", "--stop-timeout", "1", "--network", net, *BLACKBOX_FLAGS,
                   "-v", f"{protected}:/protected:ro", "-v", f"{out}:/out", "-w", "/tmp",
                   "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ASMH_TARGET_HOST=candidate",
                   "-e", f"ASMH_TARGET_PORT={int(port)}", "-e", f"ASMH_TARGET=http://candidate:{int(port)}",
                   *(["-e", "ASMH_TARGET_PORTS=" + ",".join(map(str, extra_ports))] if extra_ports else []),
                   self.image, "timeout", "-s", "KILL", str(timeout_s), "python", "-I", "-c", DRIVER_BOOT,
                   "-q", "-p", "no:cacheprovider", "-o", "junit_family=xunit1", "--noconftest", "-c", "/dev/null",
                   "--rootdir", "/protected", "--junitxml=/out/junit.xml", *targets]
            ISO.enforce(cmd, "blackbox_driver", internal_networks=nets)
            try:
                r = BOUNDED.run(cmd, timeout=timeout_s + 90, env=env)
            except subprocess.TimeoutExpired:
                remove_container(f"{cand}-driver", env)
                self._engine_answers(env)
                return ExecResult(None, True, None, "host timeout")
            except BaseException:                         # its network could not be removed while it runs
                remove_container(f"{cand}-driver", env)
                raise
            if isinstance(r, BOUNDED.Flooded):
                remove_container(f"{cand}-driver", env)
                return ExecResult(None, True, None, BOUNDED.FLOODED)
            if r.returncode != 0:
                self._engine_answers(env)
            if vol:
                # CR-0022: stop the candidate (SIGTERM through timeout(1), 5 s grace), then list what it left behind
                subprocess.run(["docker", "stop", "-t", "5", cand], capture_output=True, env=env, timeout=60)
                try:
                    listing["end"] = self._disk_list(vol, env)
                except (ExecutorUnavailable, ValueError, subprocess.TimeoutExpired) as e:
                    listing = {"error": f"the controller could not list the working directory: {e}"[:300]}
            try:
                logs = BOUNDED.run(["docker", "logs", "--tail", "50", cand], env=env, timeout=60)        # a line has no length limit
            except subprocess.TimeoutExpired:                 # its log is no part of the verdict
                self._engine_answers(env)
                logs = subprocess.CompletedProcess([], 0, b"", b"the candidate's log could not be read within 60 s")
            junit = BOUNDED.read_text(out / "junit.xml")
            tail = (r.stdout + r.stderr + logs.stdout + logs.stderr).decode(errors="replace")[-2000:]
            not_ready = r.returncode == 3 and junit is None
            if not_ready:
                tail = "candidate service never became ready on its test interface\n" + tail
            return ExecResult(r.returncode, r.returncode in (124, 137), junit, tail, not_ready,
                              (logs.stdout + logs.stderr).decode(errors="replace")[-1000:] if not_ready else "",
                              listing)
        finally:
            steps = [partial(remove_container, cand, env), partial(subprocess.run, ["docker", "network", "rm", net], capture_output=True, env=env, timeout=60)]
            if vol:
                steps += [partial(remove_container, f"{vol}-hold", env),
                          partial(subprocess.run, ["docker", "volume", "rm", "-f", vol], capture_output=True, env=env, timeout=60)]
            workdirs.each_of(*steps, partial(workdirs.remove_tree, out))

    def pytest(self, workspace: Path, targets: list[str], pythonpath: list[str], timeout_s: int,
               protected: Path | None = None) -> ExecResult:
        out = Path(workdirs.make("vout"))
        out.chmod(0o777)
        try:
            mounts = ["-v", f"{workspace}:/ws:ro", "-v", f"{out}:/out"]          # decision 8: candidate read-only
            args = ["-q", "-p", "no:cacheprovider", "-o", "junit_family=xunit1", "--import-mode=importlib",
                    "--rootdir", "/ws"]
            if protected is None:            # the candidate's own tests (level 1): candidate code throughout
                argv = ["python", "-P", "-s", "-c", BOOT, ":".join(f"/ws/{p}" for p in pythonpath), *args,
                        "--junitxml=/out/junit.xml", *targets]
                return self._run(mounts, argv, timeout_s, out, "candidate_own_tests")
            # protected tests (levels 2 and 3): the trusted runner keeps candidate code out of the test process
            out.chmod(0o1777)                # sticky: the candidate side cannot rename or replace the runner's report dir
            mounts += ["-v", f"{protected}:/protected:ro", "-v", f"{RUNNER_SCRIPT}:/runner/inproc_runner.py:ro"]
            argv = ["python", "-P", "-s", "/runner/inproc_runner.py", ":".join(pythonpath), *args, "--noconftest",
                    "-c", "/dev/null", *targets]
            return self._run(mounts, argv, timeout_s, out, "candidate_in_process", IN_PROCESS_FLAGS)
        finally:
            workdirs.remove_tree(out)


# ------------------------------------------------------------------ result parsing (C13.5)
def declared_tests(source: str) -> int:
    """Test functions a pytest file declares (of the module, of Test* and of unittest.TestCase classes), counted as data, never run."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):          # no Python, a NUL byte, nested past the parser's depth
        return 0
    return len(tests_of(tree))


def expected_test_ids(module: str, source: str) -> frozenset[tuple[str, str]] | None:
    """The exact (classname, function) ids a protected test file declares, as JUnit xunit1 names them under the protected
    root: module-level ``test*`` -> (module, name); ``Test*`` class methods -> (module.Class, name). None if unparseable."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):          # no Python, a NUL byte, nested past the parser's depth
        return None
    return frozenset((module if cls is None else f"{module}.{cls.name}", f.name) for f, cls in tests_of(tree))


RESULT_STATES = frozenset({"PASS", "FAIL", "ERROR", "SKIPPED"})


def result_problems(cases: list[tuple[str, str, str]], expected: frozenset[tuple[str, str]],
                    exit_code: int | None) -> str | None:
    """Bind a parsed report to the exact protected test ids the controller holds (review A10): every case well formed,
    each case one of the expected tests (a parametrized case ``name[...]`` counts for its function), no case reported
    twice, every expected test reported, and the runner's exit code consistent with the reported outcomes (pytest: 0
    when nothing failed, 1 or 2 when something failed or errored). Anything else: the report is not a result."""
    seen, problems = set(), []
    for cls, name, st in cases:
        if not cls or not name or st not in RESULT_STATES:
            problems.append(f"malformed case {cls!r}/{name!r}")
            continue
        if (cls, name) in seen:
            problems.append(f"duplicate case {cls}::{name}")
        seen.add((cls, name))
        if (cls, name.split("[", 1)[0]) not in expected:
            problems.append(f"unexpected case {cls}::{name}")
    missing = sorted(f"{c}::{n}" for c, n in expected if not any(sc == c and sn.split("[", 1)[0] == n for sc, sn in seen))
    if missing:
        problems.append(f"expected tests not reported: {missing[:5]}")
    failed = any(st in ("FAIL", "ERROR") for _c, _n, st in cases)
    if exit_code not in ((1, 2) if failed else (0,)):
        problems.append(f"exit code {exit_code} does not match the reported outcomes")
    return "; ".join(problems)[:500] if problems else None


def parse_junit(text: str | None) -> list[tuple[str, str, str]] | None:
    """[(file-ish classname, name, PASS|FAIL|ERROR|SKIPPED)] or None when unparseable."""
    if not text:
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    out = []
    for tc in root.iter("testcase"):
        tags = {c.tag for c in tc}
        st = "FAIL" if "failure" in tags else "ERROR" if "error" in tags else "SKIPPED" if "skipped" in tags \
            else "PASS"
        out.append((_qualified_class(tc.get("classname", ""), tc.get("file")), tc.get("name", ""), st))
    return out


def _qualified_class(classname: str, file: str | None) -> str:
    """``module[.Class]`` whatever the rootdir: a file outside pytest's rootdir is reported with an empty module part
    (classname "" or ".TestX"), so the module comes from the ``file`` attribute when there is one."""
    if not file:
        return classname
    mod = Path(file).name[:-3] if file.endswith(".py") else Path(file).name
    if classname == mod or classname.startswith(mod + "."):
        return classname
    rest = classname.split(".")[-1] if classname else ""
    return f"{mod}.{rest}" if rest and rest[:1].isupper() else mod


@dataclass(frozen=True)
class CheckResult:
    level: int
    check: str                     # "build", test file, or protected handle
    outcome: str                   # PASS | FAIL | ERROR | UNVERIFIABLE
    failure_class: str | None      # BUILD_ERROR | TEST_FAILED | TIMEOUT | NOT_RUN | ...
    detail: str = ""
    obligation_id: str | None = None
    criterion: str | None = None
    profile: str | None = None     # C13.1 execution profile of a level 2 result: candidate_in_process | candidate_blackbox
    facts: Mapping | None = None   # builder-observable facts of a SERVICE_NOT_READY run (no protected material)
    launch: str | None = None      # CR-0020: launch configuration digest the result was observed under (black-box)
    settings: Mapping | None = None  # CR-0020: the applied launch settings (recompute to `launch`)
    disk: str | None = None        # CR-0022: disk expectation digest of the test (black-box tests that declare one)
    disk_observation: Mapping | None = None  # CR-0022: the controller's diff of the working directory
    test_digest: str | None = None  # CP20-04: digest of the protected test body this level 2 result ran


# LLD C13.1/C13.3: results produced in the candidate's process are CANDIDATE_REPORTED with integrity CANARY_AND_COUNT.
# The controller plants one canary test that must pass and one that must fail, named with a fresh nonce per run, next to
# the protected tests; a missing canary, a canary with the wrong outcome or a count mismatch makes the run UNVERIFIABLE.
def canary_source(nonce: str) -> bytes:
    return (f"def test_canary_pass_{nonce}():\n    assert sum([1, 1]) == 2\n\n\n"
            f"def test_canary_fail_{nonce}():\n    assert sum([1, 1]) == 3\n").encode()


def _limit(res: ExecResult) -> str:
    """Which limit ended a run: told to the builder."""
    return BOUNDED.FLOODED if res.log_tail.startswith(BOUNDED.FLOODED) else "time limit reached"


def _canary_outcome(res: ExecResult, declared: int, nonce: str,
                    expected: frozenset[tuple[str, str]] | None = None) -> tuple[str, str | None, str]:
    """``expected``: the protected file's exact test ids; the canaries' ids are added here."""
    if res.timed_out:
        return "FAIL", "TIMEOUT", _limit(res)
    cases = parse_junit(res.junit)
    if cases is None:
        return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", res.log_tail[-300:]
    canaries = {c[1]: c[2] for c in cases if nonce in c[1]}
    own = [c for c in cases if nonce not in c[1]]
    if any(c[2] in ("FAIL", "ERROR") for c in own):
        # a failing protected test (or a collection error that stopped the session) is a FAIL whatever the canaries
        # say: missing canaries can only ever turn a PASS into UNVERIFIABLE, never hide a failure
        return _suite_outcome(ExecResult(res.exit_code, False, None, res.log_tail), declared, own)
    if canaries != {f"test_canary_pass_{nonce}": "PASS", f"test_canary_fail_{nonce}": "FAIL"}:
        return "UNVERIFIABLE", "CANARY_MISMATCH", "planted canary tests missing or with the wrong outcome"
    if expected is None:
        return "UNVERIFIABLE", "RESULT_MISMATCH", "no expected test ids to bind the report to"
    mod = f"test_zcanary_{nonce}"
    why = result_problems(cases, expected | {(mod, f"test_canary_pass_{nonce}"), (mod, f"test_canary_fail_{nonce}")},
                          res.exit_code)
    if why:
        return "UNVERIFIABLE", "RESULT_MISMATCH", why
    return _suite_outcome(ExecResult(res.exit_code, False, None, res.log_tail), declared, own)


def _suite_outcome(res: ExecResult, declared: int, cases: list | None = None,
                   expected: frozenset[tuple[str, str]] | None = None) -> tuple[str, str | None, str]:
    """``expected`` (protected runs): bind the report to the exact protected test ids (``result_problems``). A reported
    failure is FAIL whatever else is wrong with the report; a report that does not bind is UNVERIFIABLE, never PASS."""
    if res.timed_out:
        return "FAIL", "TIMEOUT", _limit(res)
    if res.service_not_ready and res.junit is None:
        # the candidate's service never accepted a connection on its declared test interface: the product does not
        # serve what it must (no test ran, nothing was sent to it)
        return "FAIL", SERVICE_NOT_READY, "candidate service never became ready on its test interface"
    cases = parse_junit(res.junit) if cases is None else cases
    if cases is None:
        return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", res.log_tail[-300:]
    ran = [c for c in cases if c[2] != "SKIPPED"]
    if any(c[2] == "FAIL" for c in cases):
        return "FAIL", "TEST_FAILED", "; ".join(f"{c[1]} failed" for c in cases if c[2] == "FAIL")[:500]
    if any(c[2] == "ERROR" for c in cases):
        return "FAIL", "CRASH", "error in test setup or collection"
    if expected is not None:
        why = result_problems(cases, expected, res.exit_code)
        if why:
            return "UNVERIFIABLE", "RESULT_MISMATCH", why
    if len(ran) < max(declared, 1):
        return "FAIL", "TEST_FAILED", f"executed {len(ran)} of {declared} declared test cases (A-P07-1)"
    return "PASS", None, f"{len(ran)} passed"


# ------------------------------------------------------------------ the pipeline (C13.2, levels 1 and 2)
@dataclass(frozen=True)
class VerificationPlan:
    task_id: str
    task_kind: str
    risk_class: str
    criteria: tuple[str, ...]
    build_command: tuple[str, ...]
    pythonpath: tuple[str, ...] = (".",)
    timeout_s: int = 300
    security_relevant: bool = False
    security_reason: str = ""                   # why it is, or is not (VER-06, build_jobs.security_trigger); recorded
    claims: tuple[Mapping, ...] = ()            # builder's claims: {"text", "criterion"}
    service_command: tuple[str, ...] = ()       # the candidate's test interface for BLACK_BOX protected tests
    service_port: int = 8080
    max_mutants: int = MU.MAX_MUTANTS           # level 3 mutant cap (controller record)
    min_mutation_score: float | None = None     # may only raise the policy minimum
    configuration: tuple[Mapping, ...] = ()     # CR-0020: the APPROVED design's declared startup settings
    service_port_setting: str | None = None     # run 38: the declared setting that moves service_port (product config)
    # A's composed trial (cp58): (obligation id, the served criteria it covers) per expected obligation; a criterion of the
    # plan that no test run here is filed under is judged by that obligation's tests, unsigned (see _level2)
    obligation_criteria: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # VER-02: the obligations whose protected tests this run may run and count (levels 2 and 3, the task's candidate and
    # its merge tree): the expected ones and those already verified on code it contains (build_jobs). A test of an
    # obligation left to a later task, filed under a criterion of this one, is not run. None: every test of the criteria
    obligations: tuple[str, ...] | None = None
    # checkpoint 19 section 11 (S1.9.6): the project the task belongs to, which the level 4 human semantic review is
    # bound to (None: level 4 cannot be reviewed and stays UNVERIFIABLE HUMAN_REVIEW)
    project_id: str | None = None
    # CR-0088: the commit the change under verification began with (build_jobs.start_commit; the merge check: the target branch's
    # head); None: the commit before the candidate
    start_commit: str | None = None


# ------------------------------------------------------------------ levels 3 to 5 decide PASS (checkpoint 19, S1.9.6)
LEVEL4_FAMILY = "SEMANTIC_LEVEL_4"
LEVEL4_PENDING = "HUMAN_REVIEW_PENDING"
LEVEL_GAP_PREFIX = "required verification level not passed: "
LEVEL4_AWAITING_PREFIX = LEVEL_GAP_PREFIX + "level 4 semantic UNVERIFIABLE " + LEVEL4_PENDING


def level4_check(plan: "VerificationPlan") -> dict:
    """The level 4 semantic check of a task (LLD C13.4: the running product against intent, one critical item per
    acceptance criterion). Before phase 4 no judge is calibrated (capability-availability.yaml calibrated_judge,
    fallback HUMAN_REVIEW: a person scores it and the score is recorded with the reviewer as evidence)."""
    return {"id": f"level4:{plan.task_id}", "criteria": list(plan.criteria),
            "oracle": {"family": LEVEL4_FAMILY, "checklist": [
                {"item": c, "critical": True,
                 "text": f"the frozen candidate, built and run, meets acceptance criterion {c} as the approved "
                         "requirement intends (semantic check, not only its tests)"} for c in plan.criteria]}}


def level_gaps(results: Iterable["CheckResult"]) -> tuple[str, ...]:
    """Every selected level decides PASS (C13.4). Level 1 (the rebuild and the candidate's own regression-selected
    tests, deterministic for every build task), level 3 (a mutation score below the minimum blocks PASS) and levels 4
    and 5 (required for the tasks that select them) name no obligation, so without this they never reached the
    obligation set or the signed evidence and T12 ignored them (checkpoint 19: levels 3-5; then level 1, where a
    failing builder test still reached T12 PASS when the protected tests passed). Each one that is not PASS is an
    unresolved gap of the run; the text names the level, check and class only. A level 1 check is the rebuild or the
    path of the candidate's OWN test file (builder-visible); levels 3-5 never name a protected test."""
    return tuple(f"{LEVEL_GAP_PREFIX}level {r.level} {r.check} {r.outcome}"
                 + (f" {r.failure_class}" if r.failure_class else "")
                 for r in results if r.level in (1, 3, 4, 5) and r.outcome != "PASS")


TREE_REFUSED = "CANDIDATE_TREE"         # V-RD-04: the candidate's own tree is refused; the reason goes to its builder


def own_test_failures(results: Iterable["CheckResult"]) -> list[dict]:
    """The level 1 checks the CANDIDATE failed (rebuild or its own tests: FAIL or ERROR), for the failure route, which
    sends them to repair like a failing obligation (LLD C13.4/C13.10). An UNVERIFIABLE level 1 check is not a candidate
    failure: it stays a gap and ends the task like any other unverifiable result."""
    return [{"level": 1, "check": r.check, "outcome": r.outcome, "failure_class": r.failure_class or "TEST_FAILED",
             **({"reason": r.detail} if r.failure_class == TREE_REFUSED else {})}
            for r in results if r.level == 1 and r.outcome in ("FAIL", "ERROR")]


def without_level4(gaps: Iterable[str]) -> tuple[str, ...]:
    """The gaps that still decide once the task's own T12 has decided level 4 (the merge tree of that candidate and the
    system verification of the merged baseline do not ask a second human semantic review; every other gap stays)."""
    return tuple(g for g in gaps if not str(g).startswith(LEVEL_GAP_PREFIX + "level 4 "))


@dataclass(frozen=True)
class VerificationRun:
    candidate: FrozenCandidate
    levels: tuple[int, ...]
    regression: RegressionSelection
    results: tuple[CheckResult, ...]
    gaps: tuple[str, ...]
    executor: Mapping
    outcome: str                   # PASS | FAIL | UNVERIFIABLE (run-level summary; gates use the obligations)
    security_relevant: bool = False
    security_reason: str = ""

    def observations(self, evidence_ids: Mapping[str, str]) -> list[dict]:
        """K5 obligation-set observations, one per obligation (worst result) of this run's candidate. `evidence_ids`:
        obligation id -> id of the signed evidence record produced for it. Channel (LLD C13.3): a result produced in
        the candidate's process is CANDIDATE_REPORTED (it never satisfies an obligation that requires controller
        observation); black-box and controller-decided results are CONTROLLER_OBSERVED."""
        per: dict[str, str] = {}
        inproc: set[str] = set()
        launches: dict[str, set] = {}
        applied: dict[str, dict] = {}
        for r in self.results:
            if r.obligation_id:
                cur = per.get(r.obligation_id, "PASS")
                per[r.obligation_id] = r.outcome if WORST[r.outcome] > WORST[cur] else cur
                if r.profile == "candidate_in_process":
                    inproc.add(r.obligation_id)
                launches.setdefault(r.obligation_id, set()).add(r.launch or LAUNCH.DEFAULT_LAUNCH)
                if r.launch and r.launch != LAUNCH.DEFAULT_LAUNCH:
                    applied[r.obligation_id] = dict(r.settings or {})
        out = []
        for o, res in sorted(per.items()):
            if o not in evidence_ids:
                continue
            # CR-0020: the configuration the obligation's tests ran under (one per obligation; admission keeps it so);
            # named only for a non-default launch (no field = the default launch, as before CR-0020)
            launch = LAUNCH.run_launch(o, launches[o])
            if launch != LAUNCH.DEFAULT_LAUNCH and LAUNCH.launch_configuration_digest(applied.get(o)) != launch:
                raise ValidationError(f"obligation {o}: applied launch settings do not recompute to their digest")
            dsk = DISK.obligation_disk(o, [r for r in self.results if r.obligation_id == o],
                                       evidence_id=evidence_ids[o], candidate=self.candidate.commit)
            out.append({"obligation_id": o, "evidence_id": evidence_ids[o], "outcome": res, "current": True,
                        "channel": "CANDIDATE_REPORTED" if o in inproc else "CONTROLLER_OBSERVED",
                        **({"launch_configuration_digest": launch, "launch_settings": applied[o]}
                           if launch != LAUNCH.DEFAULT_LAUNCH else {}),
                        **({k: dsk[k] for k in ("disk_expectation_digest", "disk_observation_digest",
                                                "disk_observation")} if dsk else {}),
                        "candidate": self.candidate.commit})
        return out


class VerificationStopped(Conflict):
    """The verification controller stopped this verification job (review A02): there is no result."""


@dataclass(frozen=True)
class _StoppableExecutor:
    inner: Any
    stop: Callable[[], bool]

    def _check(self):
        if self.stop():
            raise VerificationStopped("verification stopped by the controller")

    def identity(self) -> dict:
        return self.inner.identity()

    def build(self, *a, **kw):
        self._check()
        return self.inner.build(*a, **kw)

    def pytest(self, *a, **kw):
        self._check()
        return self.inner.pytest(*a, **kw)

    def blackbox(self, *a, **kw):
        self._check()
        return self.inner.blackbox(*a, **kw)


BUILD_OUTPUT_MAX = 500          # build output files whose digests the build result records (the rest are counted)


@dataclass
class _ReadOnlyJobs:
    """Owner decision 8 (FR-VR-14): every verifier job (build, own tests, in-process, black-box, mutation run) is given
    a tree the controller made and recorded (``trees``: path -> digests, held here in the controller's memory, never in
    the tree; :meth:`VerifierService._ws`); the job's container mounts it read-only. Before the job the tree must still
    be what was recorded; after it the
    controller re-hashes that exact tree AND the frozen candidate, and a job that changed either ends the verification
    (ValidationError, never a result). A tree the controller did not record is refused (PolicyDenied)."""
    inner: Any
    fc: FrozenCandidate
    trees: dict = field(default_factory=dict)

    def identity(self) -> dict:
        return self.inner.identity()

    def __getattr__(self, name):                 # release, ready_s, ... of the wrapped executor
        if name in ("inner", "fc", "trees"):
            raise AttributeError(name)
        return getattr(self.inner, name)

    def _job(self, kind: str, workspace, *a, **kw):
        want = self.trees.get(str(workspace))
        if want is None:
            raise PolicyDenied(f"FR-VR-14: a verifier {kind} job is given only a read-only tree the controller recorded")
        why = tree_view_problems(Path(workspace), want)
        if why:
            raise ValidationError(why[0])
        try:
            return getattr(self.inner, kind)(workspace, *a, **kw)
        finally:
            why = tree_view_problems(Path(workspace), want) + snapshot_problems(self.fc)
            # FR-07-3: this look was the tree's last use, and level 3 makes one of each mutant and test, dependencies included
            workdirs.remove_tree(workspace)
            if why:
                raise ValidationError(why[0])

    def build(self, workspace, *a, **kw):
        return self._job("build", workspace, *a, **kw)

    def pytest(self, workspace, *a, **kw):
        return self._job("pytest", workspace, *a, **kw)

    def blackbox(self, workspace, *a, **kw):
        return self._job("blackbox", workspace, *a, **kw)


def drop_protected_copies(under: Path) -> int:
    """V-SA-06 (NFR-PR-04): the clear copies of protected tests that a verification mounts are deleted when it ends; the tests stay
    in the sealed protected store only. `under`: one verification's folder, or the work folder of verifications that have all ended
    (a process that was killed left them). Returns how many folders were deleted."""
    found = [p for d in (Path(under), *Path(under).glob("run-*")) for p in d.glob("prot-*") if p.is_dir() and not p.is_symlink()]
    for p in found:
        for x in (p, *p.iterdir()):
            if not x.is_symlink():
                x.chmod(0o700)
        shutil.rmtree(p)
    return len(found)


def build_output(out: Path) -> dict[str, str]:
    """The digests of what a build wrote into its output folder (trust-zones candidate_build: "output is the build log
    and artifact digests, collected by the controller"); at most BUILD_OUTPUT_MAX entries plus a count."""
    try:
        got = _hash_tree(Path(out))
    except OSError as e:
        return {"(unreadable)": f"{type(e).__name__}"}
    keep = dict(sorted(got.items())[:BUILD_OUTPUT_MAX])
    if len(got) > len(keep):
        keep["(more)"] = str(len(got) - len(keep))
    return keep


@dataclass
class VerifierService:
    executor: Executor
    store: object                   # asmh.verify.protected_store.ProtectedTestStore
    workdir: Path = field(default_factory=lambda: Path(workdirs.make("verify")))
    # review CP16-04: B's DependencyController.install for the candidate's asmh.deps.json (None: a candidate that
    # declares dependencies fails the build step; one that declares none is unaffected)
    dependencies: Any = None
    # checkpoint 19 section 11 (S1.9.6): level 4 fallback before phase 4, a human semantic review port
    # (HumanJudgedReview: bind(project_id, snapshot)(check, observations) -> judge result); None = UNVERIFIABLE
    semantic_review: Any = None
    # cp22 Fverify-07 (owner decision 2026-12-18): the verification environment identity every evidence record binds
    # (asmh.verify.env_currency.EnvironmentCurrency.verification_identity: executor identity with the verifier image
    # digest, dependency lockfile and verification configuration digests, pinned per project); None = the executor's
    identity_of: Any = None
    _deps: Any = field(default=None, repr=False)

    def verify(self, *, repo: Path, commit: str, plan: VerificationPlan, builder: Mapping,
               candidate_run: str | None, verifying_run: str, impact_report: Mapping | None = None,
               test_components: Mapping[str, str] | None = None,
               stop: Callable[[], bool] | None = None, release_scope: bool = False,
               refused: str | None = None) -> VerificationRun:
        """``stop``: the controller's stop signal (review A02). It is checked before every isolated step; once set, the
        run ends with VerificationStopped and no result (a step already running ends at its time limit).
        ``release_scope`` (checkpoint 24, FR-VR-07): the run verifies the release scope (the system verification of the
        integrated product, K2 P10/P12): the regression selection is the FULL suite whatever impact report is given,
        and every candidate test runs at level 1 even where the plan's task kind selects no level 1.
        ``refused``: why whoever holds the repository could not even hand it over; the candidate fails with that reason."""
        if stop is not None:
            if stop():
                raise VerificationStopped("verification stopped before it started")
            return replace(self, executor=_StoppableExecutor(self.executor, stop)).verify(
                repo=repo, commit=commit, plan=plan, builder=builder, candidate_run=candidate_run,
                verifying_run=verifying_run, impact_report=impact_report, test_components=test_components,
                release_scope=release_scope, refused=refused)
        check_separation(CONTROLLER, builder=builder, candidate_run=candidate_run, verifying_run=verifying_run)
        ident = self.identity_of() if self.identity_of is not None else self.executor.identity()
        base = Path(tempfile.mkdtemp(prefix="run-", dir=self.workdir))
        kept = None
        try:
            run = self._verify_in(base, ident, repo=repo, commit=commit, plan=plan, builder=builder, candidate_run=candidate_run,
                                  verifying_run=verifying_run, impact_report=impact_report, test_components=test_components,
                                  release_scope=release_scope, unread=refused)
            kept = run.candidate.root                            # the run names its frozen candidate; nothing else is read after it
            return run
        finally:
            drop_protected_copies(base)
            for left in list(base.iterdir()) if kept else [base]:
                if left != kept:
                    workdirs.remove_tree(left)

    def _verify_in(self, base: Path, ident: Mapping, *, repo: Path, commit: str, plan: VerificationPlan, builder: Mapping,
                   candidate_run: str | None, verifying_run: str, impact_report: Mapping | None,
                   test_components: Mapping[str, str] | None,
                   release_scope: bool, unread: str | None) -> VerificationRun:
        refused = None
        try:
            if unread is not None:
                raise TreeRefused(unread)
            fc = freeze(repo, commit, base / "candidate")
            require_no_mark_for_a_value(repo, plan.start_commit, commit)
        except TreeRefused as e:       # V-RD-04: the candidate fails with that reason (repaired); no job gets its files
            refused = str(e)
            (base / "refused").mkdir()
            try:
                with agent_repository(repo) as own:
                    tree = _git(own.dir, "rev-parse", f"{commit}^{{tree}}")
            except TreeRefused:        # V-VA-07: the repository itself is refused, so nobody can say which tree the commit has
                tree = UNREAD_TREE
            fc = FrozenCandidate(commit, tree, base / "refused", {})
        levels = select_levels(task_kind=plan.task_kind, risk_class=plan.risk_class, has_criteria=bool(plan.criteria),
                               security_relevant=plan.security_relevant)
        results: list[CheckResult] = []
        try:   # admitted product dependencies, installed by B's controller outside the candidate (CP16-04)
            deps = PD.install_declared(fc.root, fc.files, self.dependencies, base / "deps",
                                       subject=dict(PD.INSTALL_SUBJECT, task_id=plan.task_id))
        except ValidationError as e:
            deps = None
            results.append(CheckResult(1, "build", "FAIL", PD.FAILURE, str(e)[-300:]))
        if refused is not None:
            deps = None
            results.append(CheckResult(1, "build", "FAIL", TREE_REFUSED, refused[:400]))
        if deps is not None and deps.admissions:
            plan = replace(plan, pythonpath=tuple(plan.pythonpath) + deps.pythonpath)
        # per verification: a shared service holds no run state; owner decision 8: every job runs on a recorded
        # read-only tree and is re-checked after it (_ReadOnlyJobs)
        me = replace(self, _deps=deps, executor=_ReadOnlyJobs(self.executor, fc))
        if deps is None:
            build_ok = False
        else:
            # clean rebuild from source (FR-VR-15) of the read-only candidate into its separate output folder
            out = base / "build-out"
            b = me.executor.build(me._ws(fc, base / "build"), PD.with_dependencies(plan.build_command, deps),
                                  plan.timeout_s, out=out)
            build_ok = not b.timed_out and b.exit_code == 0
            results.append(CheckResult(1, "build", "PASS" if build_ok else "FAIL",
                                       None if build_ok else ("TIMEOUT" if b.timed_out else "BUILD_ERROR"),
                                       b.log_tail[-300:], facts={"build_output": build_output(out)}))
        all_tests = [p for p in fc.files if p.endswith(".py") and Path(p).name != "conftest.py" and MU.is_test_file(p)]
        reg = select_regression(impact_report, all_tests, test_components or {}, candidate_commit=commit,
                                release=release_scope)
        if (1 in levels or release_scope) and build_ok:
            for t in reg.tests:
                src = (fc.root / t).read_text(errors="replace")
                res = me.executor.pytest(me._ws(fc, base / f"l1-{len(results)}"), [t], list(plan.pythonpath),
                                           plan.timeout_s)
                o, fcls, d = _suite_outcome(res, declared_tests(src))
                results.append(CheckResult(1, t, o, fcls, d))
        if 2 in levels:
            results += me._level2(fc, base, plan, build_ok)
        if 3 in levels:
            results += me._level3(fc, base, plan, build_ok)
        for lv in levels:
            if lv == 4:
                results.append(me._level4(fc, plan) if refused is None else CheckResult(
                    4, "semantic", "UNVERIFIABLE", "NOT_RUN", "the candidate's tree was refused: nothing to review"))
            if lv == 5:
                results.append(CheckResult(5, "level-5", "UNVERIFIABLE", "NOT_RUN",
                                           "release verification is disabled until phase 4"))
        passed = {r.criterion for r in results if r.criterion and r.outcome == "PASS"}
        failed = {r.criterion for r in results if r.criterion and r.outcome != "PASS"}
        gaps = tuple(sorted(f"unsupported claim: {c.get('text', '')!s:.200}" for c in plan.claims
                            if c.get("criterion") not in passed or c.get("criterion") in failed)) + level_gaps(results)
        problems = snapshot_problems(fc)
        if problems:
            raise ValidationError(problems[0])
        outs = {r.outcome for r in results}
        outcome = "FAIL" if outs & {"FAIL", "ERROR"} else "UNVERIFIABLE" if "UNVERIFIABLE" in outs else "PASS"
        return VerificationRun(fc, levels, reg, tuple(results), gaps, ident, outcome, plan.security_relevant,
                               plan.security_reason)

    def _level4(self, fc: FrozenCandidate, plan: VerificationPlan) -> CheckResult:
        """C13.4 level 4. A calibrated semantic judge is a phase 4 capability; its fallback is HUMAN_REVIEW: the
        composition's ``semantic_review`` (asmh.verify.judged_review.HumanJudgedReview, the same human-decided review as
        the CR-0017 prohibition check) asks ONE human REVIEW bound to this frozen candidate and checklist, and its
        decided verdict decides (oracles.judged_verdict: a critical FAIL fails, anything short of PASS is UNVERIFIABLE).
        Without the port, a project or criteria, the level stays UNVERIFIABLE HUMAN_REVIEW. Never a PASS by default."""
        if self.semantic_review is None or not plan.project_id or not plan.criteria:
            return CheckResult(4, "semantic", "UNVERIFIABLE", "HUMAN_REVIEW",
                               "no calibrated judge before phase 4 and no human semantic review composed")
        check = level4_check(plan)
        res = self.semantic_review.bind(plan.project_id, fc)(check, [])
        outcome, why = judged_verdict(check["oracle"], res)
        if outcome == "PASS":
            return CheckResult(4, "semantic", "PASS", None, f"human semantic review {res.get('review')} PASS")
        if outcome == "FAIL":
            return CheckResult(4, "semantic", "FAIL", "SEMANTIC_FAIL", why[:300])
        pending = isinstance(res, Mapping) and not res.get("qualified") and res.get("approval") and res.get("review")
        return CheckResult(4, "semantic", "UNVERIFIABLE", LEVEL4_PENDING if pending else "HUMAN_REVIEW", why[:300],
                           facts={"review": str(res["review"]), "approval": str(res["approval"])} if pending else None)

    def _ws(self, fc: FrozenCandidate, to: Path, mutant=None) -> Path:
        """A fresh tree for one isolated job, mounted READ-ONLY by its container (owner decision 8, FR-VR-14;
        :func:`candidate_view`), recorded so the controller re-hashes it after the job (_ReadOnlyJobs). No verifier
        job writes into it."""
        ws, got = candidate_view(fc, to, deps=self._deps, mutant=mutant)
        if isinstance(self.executor, _ReadOnlyJobs):
            self.executor.trees[str(ws)] = got
        return ws

    def _in_plan(self, h: str, plan: VerificationPlan) -> bool:
        """VER-02: the protected test is of an obligation this run is about (``plan.obligations``; None: any)."""
        return plan.obligations is None or self.store.record_of(
            CONTROLLER, h, purpose=f"test selection of task {plan.task_id}").get("obligation_id") in plan.obligations

    def _level3(self, fc, base, plan, build_ok) -> list[CheckResult]:
        """Level 3: mutation testing of the tier 2 (protected) suite. Every in-process run holds ONE criterion's protected
        files (LLD C13.3/C13.5) in a fresh copy of the snapshot, with a fresh protected directory, fresh canaries and its
        report bound to the exact protected test ids. Aggregation: the unmutated candidate must pass every criterion's
        suite; a mutant is KILLED when any criterion's suite fails on it, UNVERIFIABLE when none kills it and a run was
        unverifiable, else SURVIVED; the score over all mutants decides (asmh.verify.mutation)."""
        if not build_ok:
            return [CheckResult(3, "mutation", "FAIL", "BUILD_ERROR", "candidate did not build")]
        if plan.min_mutation_score is not None and not in_domain("verifier_min_mutation_score", plan.min_mutation_score):
            return [CheckResult(3, "mutation", "UNVERIFIABLE", "NOT_RUN",
                                f"mutation score minimum {plan.min_mutation_score!r} is not a number in [0, 1]")]
        threshold = policy_threshold("verifier_min_mutation_score", plan.min_mutation_score, "higher")
        suites = []
        for crit in plan.criteria:
            files = self.store.criterion_subset(CONTROLLER, crit, purpose=f"level 3 mutation run of task {plan.task_id}")
            files = {h: b for h, b in sorted(files.items()) if self._in_plan(h, plan)}
            if files:
                suites.append((crit, files))
        # checkpoint 19 (S1.9.6): tier 2 obligations are verified black-box (controller-observed), so their protected
        # tests must kill mutants too; each runs against the mutated candidate exactly as at level 2
        blackbox = []
        if plan.service_command:
            for crit in plan.criteria:
                bb = self.store.blackbox_subset(CONTROLLER, crit, purpose=f"level 3 mutation run of task {plan.task_id}")
                for h, body in sorted(bb.items()):
                    if self._in_plan(h, plan):
                        blackbox.append((crit, h, body, self.store.record_of(
                            CONTROLLER, h, purpose=f"level 3 mutation run of task {plan.task_id}")))
        if not suites and not blackbox:
            return [CheckResult(3, "mutation", "UNVERIFIABLE", "NOT_RUN", "no protected suite to mutation-test")]
        n = 0

        def run_bb(h: str, body: bytes, rec: Mapping, mutant=None) -> str:
            nonlocal n
            n += 1
            prot = base / f"prot-l3-{n}"
            prot.mkdir()
            (prot / f"test_{h}.py").write_bytes(body)
            for p in (prot, *prot.iterdir()):
                p.chmod(0o555 if p.is_dir() else 0o444)
            # fresh read-only environment per run, made once the controller's launch checks passed
            got = self._run_blackbox(fc, base / f"l3-{n}", prot, plan, h, body, rec, mutant)
            return got.outcome if isinstance(got, CheckResult) else got[0]

        def run(crit: str, files: Mapping[str, bytes], mutant=None) -> str:
            nonlocal n
            n += 1
            ws = self._ws(fc, base / f"l3-{n}", mutant)              # fresh read-only environment per run
            prot = base / f"prot-l3-{n}"
            prot.mkdir()
            nonce, expected, declared, targets = secrets.token_hex(8), frozenset(), 0, []
            for h, body in files.items():
                (prot / f"test_{h}.py").write_bytes(body)
                src = body.decode(errors="replace")
                declared += declared_tests(src)
                expected |= expected_test_ids(f"test_{h}", src) or frozenset()
                targets.append(f"/protected/test_{h}.py")
            (prot / f"test_zcanary_{nonce}.py").write_bytes(canary_source(nonce))
            targets.append(f"/protected/test_zcanary_{nonce}.py")
            for p in (prot, *prot.iterdir()):
                p.chmod(0o555 if p.is_dir() else 0o444)
            res = self.executor.pytest(ws, targets, list(plan.pythonpath), plan.timeout_s, protected=prot)
            return _canary_outcome(res, declared, nonce, expected)[0]

        bad = [crit for crit, files in suites if run(crit, files) != "PASS"]
        bad += [crit for crit, h, body, rec in blackbox if run_bb(h, body, rec) != "PASS"]
        if bad:
            return [CheckResult(3, "mutation", "UNVERIFIABLE", "NOT_RUN", f"the protected suite of {bad} does not pass on "
                                "the unmutated candidate; mutation score undefined")]
        sources = {p: (fc.root / p).read_text(errors="replace") for p in fc.files if p.endswith(".py")}
        results = []
        for m in MU.generate_mutants(sources, plan.max_mutants):
            status = "SURVIVED"
            for crit, files in suites:                                       # one criterion per run, then aggregate
                o = run(crit, files, m)
                if o in ("FAIL", "ERROR"):
                    status = "KILLED"
                    break
                if o != "PASS":
                    status = "UNVERIFIABLE"
            if status != "KILLED":
                for crit, h, body, rec in blackbox:                           # one black-box test per run
                    o = run_bb(h, body, rec, m)
                    if o in ("FAIL", "ERROR"):
                        status = "KILLED"
                        break
                    if o != "PASS":
                        status = "UNVERIFIABLE"
            results.append((m, status))
        r = MU.mutation_outcome(results, threshold)
        return [CheckResult(3, "mutation", r.outcome, r.failure_class,
                            f"{r.detail} (killed {r.killed}, survived {r.survived}, unverifiable {r.unverifiable} of "
                            f"{r.mutants}; {len(suites)} in-process criteria and {len(blackbox)} black-box tests run "
                            "separately)")]

    def _level2(self, fc, base, plan, build_ok) -> list[CheckResult]:
        """Level 2 per criterion. A protected test is filed under ONE criterion of its obligation; a criterion of the plan
        with no test run here that an expected obligation covers (``plan.obligation_criteria``) is judged by that
        obligation's tests on this candidate: their worst outcome, as a result named "<obligation>#<criterion>" without
        an obligation id, which is never signed (E2E-04: evidence is signed for the criterion a test exercised). Its
        tests are run here if their own criterion is not in the plan. A PASS counts only while a usable test of the
        obligation for this criterion exists; else the criterion, and with it the obligation, is UNVERIFIABLE NOT_RUN, also when
        another obligation's test of the same criterion ran (DEC28B-01). No such obligation, or none of its tests ran: never PASS.
        DEC28-02: whatever criteria the plan names, an obligation that gets a result here is decided by ALL its usable tests: those
        filed under other criteria run too, so no plan has a part of an obligation's tests stand for all of them."""
        out: list[CheckResult] = []
        covers = {ob: tuple(cs) for ob, cs in plan.obligation_criteria}
        done: set[str] = set()
        missing: list[str] = []
        for crit in plan.criteria:
            got = self._level2_criterion(fc, base, plan, build_ok, crit)
            done.add(crit)
            if got:
                out += got
            else:
                missing.append(crit)
        for crit in missing:
            obs = sorted(ob for ob, cs in covers.items() if crit in cs)
            for ob in obs:
                if not any(r.obligation_id == ob for r in out):
                    for c in covers[ob]:
                        if c not in done:
                            done.add(c)
                            out += self._level2_criterion(fc, base, plan, build_ok, c, only=ob)
            ran = [r for r in out if r.obligation_id in obs]
            if not ran:
                out.append(CheckResult(2, crit, "UNVERIFIABLE", "NOT_RUN", "no current protected test for the "
                                       "criterion" + (f" or for obligation(s) {obs} that cover it" if obs else ""),
                                       criterion=crit))
                continue
            for ob in obs:
                rs = [r for r in ran if r.obligation_id == ob]
                if not rs:
                    continue
                worst = max(rs, key=lambda r: WORST.get(r.outcome, 3))
                if worst.outcome == "PASS" and not self._has_test(ob, crit, plan):      # the obligation is undecided too
                    out.append(self._no_test(ob, crit, worst))
                    continue
                out.append(CheckResult(2, f"{ob}#{crit}", worst.outcome, worst.failure_class,
                                       f"covered by obligation {ob} (protected test(s) {sorted(r.check for r in rs)})",
                                       None, crit))
        asked = {ob for ob, cs in covers.items() if set(cs) & set(plan.criteria)}
        for ob in sorted({r.obligation_id for r in out if r.obligation_id} | asked):
            ran = {r.check for r in out if r.obligation_id == ob}
            left = {t["criterion"] for t in self.store.usable_tests(CONTROLLER, ob, purpose=f"the whole suite of {ob} for task {plan.task_id}")
                    if t["handle"] not in ran}
            for c in sorted(left):
                out += self._level2_criterion(fc, base, plan, build_ok, c, only=ob)
            shown = {r.criterion for r in out if r.obligation_id == ob}
            like = next((r for r in out if r.obligation_id == ob), None)
            if all(r.outcome == "PASS" for r in out if r.obligation_id == ob):      # none ran: another obligation's test stood for it so far
                nobody = {r.criterion for r in out if r.failure_class == "NOT_RUN" and r.obligation_id is None}
                out += [self._no_test(ob, c, like) for c in covers.get(ob, ()) if c in plan.criteria and c not in shown and c not in nobody
                        and not self._has_test(ob, c, plan)]
        return out

    @staticmethod
    def _no_test(ob: str, crit: str, like: CheckResult | None) -> CheckResult:
        """``like``: a result of the obligation, whose launch this one shares (an obligation has one: :meth:`VerificationRun.observations`)."""
        said = CheckResult(2, f"{ob}#{crit}", "UNVERIFIABLE", "NOT_RUN", "no current protected test of the obligation for the criterion", ob, crit)
        return said if like is None else replace(said, profile=like.profile, launch=like.launch, settings=like.settings)

    def _has_test(self, ob: str, crit: str, plan: VerificationPlan) -> bool:
        return any(t["criterion"] == crit for t in self.store.usable_tests(CONTROLLER, ob, purpose=f"level 2 coverage of task {plan.task_id}"))

    def _run_blackbox(self, fc, to: Path, prot: Path, plan: VerificationPlan, h: str, body: bytes, rec: Mapping,
                      mutant=None):
        """One black-box run of one protected test against the candidate (level 2, and level 3 on ``mutant``) in a
        fresh read-only tree at ``to``, made (:meth:`_ws`) only once the controller's launch and disk checks passed:
        (outcome, failure class, detail, launch digest, applied settings, disk expectation digest, disk observation,
        not-ready facts), or a CheckResult when the controller refuses to run it."""
        # CR-0020: the controller re-checks the test's launch settings against the approved design's
        # declarations and the sandbox profile before it applies them (never trusted from admission alone)
        try:
            env = LAUNCH.launch_env(rec, plan.configuration, sandbox_names=ISO.ENV_ALLOWED)
        except ValidationError as e:
            return CheckResult(2, h, "UNVERIFIABLE", "LAUNCH_REFUSED", str(e)[:300], None, None,
                               "candidate_blackbox")
        launch = LAUNCH.launch_configuration_digest(env)
        kw = {"launch_env": env} if env else {}
        # CR-0022: a test with a disk expectation gets the controller's view of its working directory
        disk = rec.get("disk")
        if disk is not None:
            why = DISK.disk_expectation_problems(rec)
            if why:
                return CheckResult(2, h, "UNVERIFIABLE", "DISK_REFUSED", "; ".join(why)[:300], None, None,
                                   "candidate_blackbox")
            kw["disk"] = dict(disk)
        # run 38: a launch that sets the declared port setting moves the test interface; the driver's
        # ASMH_TARGET / ASMH_TARGET_PORT name the port this instance was told to serve on
        port = LAUNCH.launch_port(env, plan.configuration, plan.service_port, plan.service_port_setting)
        ws = self._ws(fc, to, mutant)
        # the disk rewrite (relative candidate paths -> /ws) first: the dependency bootstrap carries the script path
        svc = DISK.service_command_for(plan.service_command, kw["disk"], ws) if "disk" in kw else list(plan.service_command)
        res = self.executor.blackbox(ws, PD.with_dependencies(svc, self._deps),
                                     port, prot, [f"/protected/test_{h}.py"], plan.timeout_s, **kw)
        src = body.decode(errors="replace")
        o, fcls, d = _suite_outcome(res, declared_tests(src),
                                    expected=expected_test_ids(f"test_{h}", src) or frozenset())
        dd, dobs = None, None
        if disk is not None:
            dd = DISK.disk_expectation_digest(rec)
            lst = res.disk_listing or {}
            if lst.get("error") or not lst:
                dv, dwhy, dobs = "UNVERIFIABLE", str(lst.get("error") or f"{DISK.CR}: no listing of the "
                                                     "working directory"), None
            else:
                dv, dwhy, dobs = DISK.judge(disk, lst.get("start"), lst.get("end"), source=lst.get("source"),
                                            test_digest=bytes_digest(body))
            # PASS needs the driver's PASS AND the controller's observation; a seen violation is a FAIL
            if dv == "FAIL" and o in ("PASS", "UNVERIFIABLE"):
                o, fcls, d = "FAIL", "TEST_FAILED", dwhy
            elif dv == "FAIL":
                d = f"{d}; {dwhy}"[:2000]
            elif dv == "UNVERIFIABLE" and o == "PASS":
                o, fcls, d = "UNVERIFIABLE", "DISK_UNOBSERVED", dwhy
        facts = None
        if fcls == SERVICE_NOT_READY:
            facts = {"service_command": list(plan.service_command), "port": port,
                     "ready_s": int(getattr(self.executor, "ready_s", DRIVER_READY_S)),
                     "candidate_log": res.candidate_log[-600:], "launch_settings": sorted(env)}
        return o, fcls, d, launch, env, dd, dobs, facts

    def _level2_criterion(self, fc, base, plan, build_ok, crit, *, only: str | None = None) -> list[CheckResult]:
        out: list[CheckResult] = []
        files = self.store.criterion_subset(CONTROLLER, crit, purpose=f"level 2 run of task {plan.task_id}")
        files.update(self.store.blackbox_subset(CONTROLLER, crit, purpose=f"level 2 black-box run of task "
                                                f"{plan.task_id}"))
        files = {h: b for h, b in files.items() if self._in_plan(h, plan)}
        for h, body in sorted(files.items()):
            rec = self.store.record_of(CONTROLLER, h, purpose=f"level 2 run of task {plan.task_id}")
            if only is not None and rec.get("obligation_id") != only:
                continue
            if not build_ok:
                out.append(CheckResult(2, h, "FAIL", "BUILD_ERROR", "candidate did not build",
                                       rec["obligation_id"], crit))
                continue
            prot = base / f"prot-{h}"
            prot.mkdir()
            (prot / f"test_{h}.py").write_bytes(body)
            nonce = secrets.token_hex(8)
            if rec.get("mode") != "BLACK_BOX":
                (prot / f"test_zcanary_{nonce}.py").write_bytes(canary_source(nonce))
            for p in (prot, *prot.iterdir()):
                p.chmod(0o555 if p.is_dir() else 0o444)
            if rec.get("mode") == "BLACK_BOX":
                if not plan.service_command:
                    out.append(CheckResult(2, h, "UNVERIFIABLE", "NOT_RUN", "black-box test but the task declares no "
                                           "test interface (service command)", rec["obligation_id"], crit))
                    continue
                got = self._run_blackbox(fc, base / f"l2-{h}", prot, plan, h, body, rec)
                if isinstance(got, CheckResult):
                    out.append(replace(got, obligation_id=rec["obligation_id"], criterion=crit))
                    continue
                o, fcls, d, launch, env, dd, dobs, facts = got
                out.append(CheckResult(2, h, o, fcls, d, rec["obligation_id"], crit, "candidate_blackbox", facts,
                                       launch, dict(env), dd, dobs))
                continue
            res = self.executor.pytest(self._ws(fc, base / f"l2-{h}"), [f"/protected/test_{h}.py",
                                                                      f"/protected/test_zcanary_{nonce}.py"],
                                       list(plan.pythonpath), plan.timeout_s, protected=prot)
            src = body.decode(errors="replace")
            o, fcls, d = _canary_outcome(res, declared_tests(src), nonce,
                                         expected_test_ids(f"test_{h}", src) or frozenset())
            out.append(CheckResult(2, h, o, fcls, d, rec["obligation_id"], crit, "candidate_in_process"))
        # CP20-04: every result names the exact test body it ran (the attempt records it, the evidence is the attempt's)
        return [replace(r, test_digest=bytes_digest(files[r.check])) if r.check in files else r for r in out]
