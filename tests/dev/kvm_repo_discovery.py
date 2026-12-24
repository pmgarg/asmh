"""S2.1.1, AT-FR-RU-01 on the owner's KVM runner only (named kvm_*.py so the CI suite never collects it): the composed plane's
repository index job itself runs the discovered commands in Firecracker microVMs and records them VALIDATED (.github/workflows/kvm-phase2.yml).

    tools/build_trial_rootfs.sh OUT && asmh/verify/images/repo-python/rootfs.sh OUT
    ASMH_BENCH_ARTEFACTS=<bench_env fetch dir> ASMH_REPO_ROOTFS=OUT/repo-rootfs.ext4 ASMH_EVAL_REPO_CACHE=<dir> \\
        python -m pytest -q -p no:cacheprovider tests/dev/kvm_repo_discovery.py

simdjson needs a rootfs with the C++ toolchain (gcc 14, CMake 3.31.6) that no script of this repository builds yet: its leg runs in
containers (discovery_eval_repos.py). Until such a rootfs exists the plane REFUSES its commands (the C++ executor is a container)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from asmh.repo.api import validated_commands
from asmh.verify.microvm import FirecrackerExecutor
from tests.dev.discovery_eval_repos import UPSTREAM
from tests.dev.discovery_world import SEEDED_RED, eval_repository, index_and_run
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401


@pytest.mark.parametrize("task,solved", [(t, s) for t in ("invoice-incident", *UPSTREAM) for s in ((False, True) if t in SEEDED_RED
                                                                                              else (False,))])
def test_the_index_job_validates_an_eval_repositorys_commands_in_microvms(task, solved, tmp_path, producer, verifier):  # noqa: F811
    """`solved`: with the seeded defect repaired, for a start state whose own suite reports it (discovery_eval_repos.py)."""
    ex = FirecrackerExecutor(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_REPO_ROOTFS"]), tmp_path / "vm")
    commit = eval_repository(task, tmp_path / "repo", cache=Path(os.environ["ASMH_EVAL_REPO_CACHE"]), solved=solved)
    d, got = index_and_run(tmp_path / "repo", commit, tmp_path / "w", producer, verifier, executor=ex, toolchains={"python": ex})
    print("\n" + "\n".join(f"{k} {' '.join(a)} -> {o['status']} {o['evidence']}" for k, a, o in got))
    assert d["coverage"]["ratio"] == 1.0
    assert {o["evidence"]["isolation"] for _k, _a, o in got} == {"MICROVM"}
    red = [] if solved or task not in SEEDED_RED else [("TEST", 1)]
    assert got and [(k, o["evidence"]["exit_code"]) for k, _a, o in got if o["status"] != "VALIDATED"] == red
    if red:
        assert any(f"{SEEDED_RED[task]}\n1 failed," in o["evidence"].get("log_tail", "") for _k, _a, o in got)
    else:
        assert validated_commands(d["discovery"], "TEST")
