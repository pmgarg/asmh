"""The toolchains a deployment runs a repository's own build and test commands with (S2.1.1; FR-RU-01; LLD C08.1).

The verifier's own image has neither a build front end nor a compiler, so a repository is never tried in it: Python projects run in the
pinned image asmh/verify/images/repo-python, C and C++ projects in the pinned C++ verifier image (asmh/verify/images/cxx-verifier). A plane
whose verifier runs in microVMs runs them in microVMs too, booted from the rootfs of the same recipe (their ``rootfs.sh``); only that
can make a discovered command VALIDATED. What the deployment did not provide is an ExecutorUnavailable that says what is missing: it
is raised when the toolchain is needed and recorded with the discovery, and no other image or weaker isolation takes its place.

Supported, without a network in every case: Python packages with a build system (pip, python -m build, pytest; also those that use uv, by
these same commands) and C and C++ projects. NOT supported: the uv commands themselves (``uv sync`` downloads the lock's files). A uv
workspace, a project with uv sources and a uv project without a build system have only those commands, so none of their commands becomes
VALIDATED. Other languages have no toolchain here."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from asmh.verify.microvm import FirecrackerExecutor
from asmh.verify.native_verify import NATIVE_IMAGE
from asmh.verify.service import DockerExecutor, ExecutorUnavailable

PYTHON_DISCOVERY_IMAGE = os.environ.get("ASMH_REPO_PYTHON_IMAGE", "asmh-repo-python:dev")      # asmh/verify/images/repo-python/build.sh
ROOTFS_ENV = {"python": ("ASMH_REPO_ROOTFS", "asmh/verify/images/repo-python/rootfs.sh"),
              "cxx": ("ASMH_REPO_CXX_ROOTFS", "asmh/verify/images/cxx-verifier/rootfs.sh")}


def discovery_toolchains(executor: Any, workdir: Path | str, *, rootfs: Mapping[str, Path | str] | None = None) -> dict[str, Any]:
    """{"python" | "cxx": executor, or the ExecutorUnavailable to raise}, of the isolation class of the plane's ``executor``.
    ``rootfs`` ({"python" | "cxx": path}; default: the environment variables of ROOTFS_ENV) is used by microVM planes only."""
    if not isinstance(executor, FirecrackerExecutor):
        return {"python": DockerExecutor(image=PYTHON_DISCOVERY_IMAGE), "cxx": DockerExecutor(image=NATIVE_IMAGE)}
    out: dict[str, Any] = {}
    for kind, (env, recipe) in ROOTFS_ENV.items():
        path = (rootfs or {}).get(kind) or os.environ.get(env)
        out[kind] = FirecrackerExecutor(executor.artefacts, Path(path), Path(workdir) / f"discovery-{kind}") if path else \
            ExecutorUnavailable(f"no {kind} discovery rootfs for the microVM executor: build it with {recipe} and set {env}")
    return out


__all__ = ["PYTHON_DISCOVERY_IMAGE", "ROOTFS_ENV", "discovery_toolchains"]
