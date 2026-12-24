"""S2.1.1, AT-FR-RU-01 on the owner's KVM runner only (named kvm_*.py so the CI suite never collects it): the composed plane's
repository index job itself runs the discovered commands in Firecracker microVMs and records them VALIDATED. It passed for
all seven evaluation repositories on 2026-12-24 (workflow kvm-phase2, run 51644017287, commit 88057f08).

    tools/build_trial_rootfs.sh OUT && asmh/verify/images/repo-python/rootfs.sh OUT
    ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_REPO_ROOTFS=OUT/repo-rootfs.ext4 ASMH_EVAL_REPO_CACHE=<dir> \\
        python -m pytest -q -p no:cacheprovider tests/dev/kvm_repo_discovery.py

The C++ rootfs is built by asmh/verify/images/cxx-verifier/rootfs.sh (ASMH_REPO_CXX_ROOTFS) and has never been booted. simdjson has no leg
here: its build has only run in containers (discovery_eval_repos.py), and the microVM's memory and job drive are smaller than theirs."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from asmh.repo.api import validated_commands
from asmh.verify.api import discovery_toolchains
from asmh.verify.microvm import FirecrackerExecutor
from tests.dev.discovery_eval_repos import INCIDENT, UPSTREAM
from tests.dev.discovery_world import eval_repository, index_and_run
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401


@pytest.mark.parametrize("task", ["invoice-incident", *UPSTREAM])
def test_the_index_job_validates_an_eval_repositorys_commands_in_microvms(task, tmp_path, producer, verifier):  # noqa: F811
    ex = FirecrackerExecutor(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_REPO_ROOTFS"]), tmp_path / "vm")
    commit = eval_repository(task, tmp_path / "repo", cache=Path(os.environ["ASMH_EVAL_REPO_CACHE"]), solved=task in INCIDENT)
    d, got = index_and_run(tmp_path / "repo", commit, tmp_path / "w", producer, verifier, executor=ex, toolchains=discovery_toolchains(ex, tmp_path / "vm"))
    print("\n" + "\n".join(f"{k} {' '.join(a)} -> {o['status']} {o['evidence']}" for k, a, o in got))
    assert d["coverage"]["ratio"] == 1.0
    assert got and {o["status"] for _k, _a, o in got} == {"VALIDATED"}
    assert {o["evidence"]["isolation"] for _k, _a, o in got} == {"MICROVM"}
    assert validated_commands(d["discovery"], "TEST")
