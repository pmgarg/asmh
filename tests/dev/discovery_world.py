"""S2.1.1 (FR-RU-01) support: the repository index job of the composed phase 2 plane on one evaluation repository, and its discovered
commands run by the plane's own command runner in the real container executor. Used by test_p2_discovery_eval.py (in-repository
projects), discovery_eval_repos.py (pinned upstream projects, network) and kvm_repo_discovery.py (microVM).

A container is no sandbox for `validate` (MICROVM only), so on a container plane the index record must say REFUSED for every command;
the commands of exactly that record are then run through `plane.repository.runner`. Nothing here can write VALIDATED."""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from asmh.core.api import InMemoryStateStore, thaw
from asmh.evals.corpus import apply_solution, load_task, materialise_start
from asmh.sched.integration.plane import verification_plane
from asmh.sched.phase2_repo import INDEX_RECORD
from asmh.verify.discovery_toolchains import PYTHON_DISCOVERY_IMAGE
from asmh.verify.native_verify import NATIVE_IMAGE
from asmh.verify.service import DockerExecutor
from tests.dev import test_integration_flow as IF
from tests.dev.repo_fixture import git

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "evals/corpus"
RECIPE = ROOT / "asmh/verify/images/repo-python"
ICTL = {"id": "asmh-integration-controller", "kind": "service"}


def python_image() -> str:
    """The Python discovery image of the committed, hash-pinned recipe; built when this host has none or one of another recipe (build.sh
    labels the image with the recipe's digest: a test on an old image would prove nothing about the recipe)."""
    recipe = hashlib.sha256(b"".join(p.read_bytes() for p in [RECIPE / "Dockerfile", *sorted(RECIPE.glob("requirements*.txt"))])).hexdigest()
    has = subprocess.run(["docker", "image", "inspect", "-f", '{{index .Config.Labels "asmh.recipe"}}', PYTHON_DISCOVERY_IMAGE],
                         capture_output=True, text=True).stdout.strip()
    if has != recipe:
        subprocess.run(["bash", str(RECIPE / "build.sh"), PYTHON_DISCOVERY_IMAGE], check=True)
    return PYTHON_DISCOVERY_IMAGE


def commit_tree(root: Path) -> str:
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A", "-f")
    git(root, "commit", "-q", "-m", "baseline")
    return git(root, "rev-parse", "HEAD").strip()


def eval_repository(task_id: str, dest: Path, *, cache: Path | None = None, solved: bool = False) -> str:
    """The project's start state at `dest` (the pinned upstream tree checked against its tree hash, plus the overlay); `solved`: with
    the reference solution of every step, for a project whose start state holds no code."""
    task = load_task(CORPUS / task_id)
    materialise_start(task, dest, cache or dest.parent)
    for n in range(1, task.steps + 1) if solved else ():
        apply_solution(task, n, dest)
    return commit_tree(dest)


def index_and_run(repo: Path, commit: str, tmp: Path, producer, verifier, *, timeout_s: int = 1800, executor=None,
                  toolchains=None) -> tuple[dict, list[tuple[str, list[str], object]]]:
    """(the index record the composed job wrote, [(kind, argv, outcome)] of the commands it recorded)."""
    from tests.dev.test_phase2_repo import baseline
    from tests.dev.test_verification_plane import _ports
    store = InMemoryStateStore()
    (tmp / "ev").mkdir(parents=True)
    ev = IF.Evidence(producer, verifier, tmp / "ev")
    try:
        p = IF.Platform(store, evidence=ev, deployed_phase=2)
        IF.to_requirements(p)
        pl = verification_plane(p.cp, p.prj, repository_toolchains=toolchains if toolchains is not None else {
            "python": DockerExecutor(image=python_image()), "cxx": DockerExecutor(image=NATIVE_IMAGE)},
            **_ports(p, ev, tmp, executor=executor or DockerExecutor(), merges=False, host=None,
                     system_repo_of=lambda _pid: repo))
        pl.repository.command_timeout_s = timeout_s
        baseline(p, repo, commit, 1)
        actions = pl.workers()["verification"](p.prj)
        assert [a["action"] for a in actions] == ["REPOSITORY_INDEXED"], actions
        (rec,) = p.listing(f"record:{INDEX_RECORD}")
        d = thaw(rec.data)
        assert d["commit"] == commit
        order = {"INSTALL": 0, "BUILD": 1, "TEST": 2}
        cmds = sorted((c for c in d["discovery"]["commands"] if c["kind"] in order), key=lambda c: order[c["kind"]])
        if any(c["status"] in ("VALIDATED", "FAILED") for c in cmds):          # a microVM plane ran them itself
            return d, [(c["kind"], c["argv"], c) for c in cmds]
        assert {c["status"] for c in cmds} <= {"REFUSED"}, cmds                # a container proves nothing to the plane
        got = pl.repository.runner.run_all([c["argv"] for c in cmds], cwd=str(pl.repository._root(commit)), commit=commit,
                                           timeout_s=timeout_s) if cmds else []
        return d, [(c["kind"], c["argv"], o) for c, o in zip(cmds, got)]
    finally:
        ev.close()
        store.close()
