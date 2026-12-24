"""S2.1.1, AT-FR-RU-01 on the owner's KVM runner only (named kvm_*.py so the CI suite never collects it): the composed plane's
repository index job itself runs the discovered commands in Firecracker microVMs and records them VALIDATED. The seven Python projects
passed on the owner's KVM machine (kvm-phase2 run 51644017287, 2026-12-24).

    tools/build_trial_rootfs.sh OUT && asmh/verify/images/repo-python/rootfs.sh OUT
    ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_REPO_ROOTFS=OUT/repo-rootfs.ext4 ASMH_EVAL_REPO_CACHE=<dir> \\
        python -m pytest -q -p no:cacheprovider tests/dev/kvm_repo_discovery.py

The C++ legs boot the rootfs of asmh/verify/images/cxx-verifier/rootfs.sh (ASMH_REPO_CXX_ROOTFS): the C++ project of evals/domain-projects,
and SLICE-2's simdjson with the data its own dependencies/CMakeLists.txt pins (ASMH_SIMDJSON_GIT, ASMH_SIMDJSON_DATA; discovery only, no
slice evidence: see discovery_eval_repos.py)."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from asmh.repo.api import validated_commands
from asmh.verify.api import discovery_toolchains
from asmh.verify.microvm import FirecrackerExecutor
from tests.dev.discovery_eval_repos import INCIDENT, UPSTREAM, simdjson  # noqa: F401
from tests.dev.discovery_world import commit_tree, eval_repository, index_and_run
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401


NUMERIC = Path(__file__).resolve().parents[2] / "evals/domain-projects/phase2-dev/numeric-stats/solution"


def validated_in_microvms(repo: Path, commit: str, rootfs: str, tmp_path: Path, producer, verifier) -> dict:  # noqa: F811
    ex = FirecrackerExecutor(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ[rootfs]), tmp_path / "vm")
    d, got = index_and_run(repo, commit, tmp_path / "w", producer, verifier, executor=ex, toolchains=discovery_toolchains(ex, tmp_path / "vm"))
    print("\n" + "\n".join(f"{k} {' '.join(a)} -> {o['status']} {o['evidence']}" for k, a, o in got))
    assert got and {o["status"] for _k, _a, o in got} == {"VALIDATED"}
    assert {o["evidence"]["isolation"] for _k, _a, o in got} == {"MICROVM"}
    assert validated_commands(d["discovery"], "TEST")
    return d


@pytest.mark.parametrize("task", ["invoice-incident", *UPSTREAM])
def test_the_index_job_validates_an_eval_repositorys_commands_in_microvms(task, tmp_path, producer, verifier):  # noqa: F811
    commit = eval_repository(task, tmp_path / "repo", cache=Path(os.environ["ASMH_EVAL_REPO_CACHE"]), solved=task in INCIDENT)
    d = validated_in_microvms(tmp_path / "repo", commit, "ASMH_REPO_ROOTFS", tmp_path, producer, verifier)
    assert d["coverage"]["ratio"] == 1.0


def test_cxx_a_small_librarys_commands_are_validated_in_microvms(tmp_path, producer, verifier):  # noqa: F811
    shutil.copytree(NUMERIC, tmp_path / "repo")
    d = validated_in_microvms(tmp_path / "repo", commit_tree(tmp_path / "repo"), "ASMH_REPO_CXX_ROOTFS", tmp_path, producer, verifier)
    assert d["coverage"]["ratio"] == 1.0


def test_cxx_simdjsons_commands_are_validated_in_microvms(simdjson, tmp_path, producer, verifier):  # noqa: F811
    repo = tmp_path / "repo"
    shutil.copytree(simdjson, repo)
    shutil.copytree(os.environ["ASMH_SIMDJSON_DATA"], repo / "dependencies/.cache/simdjson-data", ignore=shutil.ignore_patterns(".git"))
    validated_in_microvms(repo, commit_tree(repo), "ASMH_REPO_CXX_ROOTFS", tmp_path, producer, verifier)
