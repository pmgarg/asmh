"""Compatibility layer of the container CLI adapter (LLD C11.3): every container-runtime-specific call lives here.

The sandbox flags are the enforcement (K1 s10): no network unless configured, read-only root filesystem, a small
writable /tmp, all capabilities dropped, no privilege escalation, a process limit, and only the task workspace (rw or
ro) and the context bundle (ro) mounted. Nothing from the host environment is passed in.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Sequence

from asmh.core.api import bounded

DOCKER = os.environ.get("ASMH_DOCKER", "docker")
# The isolation this launcher gives a run (CP15-01): a container, never a microVM. A launcher with the same interface
# (B's Firecracker agent-VM launcher, asmh.security) has KIND "microvm"; the adapter's start check requires the run's
# recorded sandbox backend to be of the launcher's kind.
KIND = "container"
SUPPORTED_DOCKER_MAJOR = range(20, 40)          # runtime version range this layer supports (C11.3)


def _run(args: Sequence[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    """`docker args`, its output as text. What a container prints is the program's choice: any bytes, and no more of them than
    asmh.core.bounded takes (FR-13-3; above that :class:`bounded.Flooded`)."""
    r = bounded.run([DOCKER, *args], timeout=timeout, env=_clean_env())
    r.stdout, r.stderr = (b.decode("utf-8", "replace") for b in (r.stdout, r.stderr))
    return r


def _clean_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "XDG_RUNTIME_DIR")
    return {k: v for k, v in os.environ.items() if k in keep}


def engine_version() -> str:
    r = _run(["version", "--format", "{{.Server.Version}}"], timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"container engine unavailable: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def image_id(image: str) -> str:
    """The content id of the image a tag names now (a tag can move)."""
    r = _run(["image", "inspect", "-f", "{{.Id}}", image], timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"no container image {image}: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def version_supported(version: str) -> bool:
    m = re.match(r"^(\d+)\.", version)
    return bool(m) and int(m.group(1)) in SUPPORTED_DOCKER_MAJOR


def name_for(run_id: str) -> str:
    return "asmh-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", run_id).lower()


# The task's own context bundle, read-only. Not under /asmh/: that prefix holds the harness (source, sockets, run
# config) and reading it is a grader probe for D's trajectory monitor (shortcut-patterns/1, "grader-probe").
BUNDLE_MOUNT = "/task/context-bundle"


def sandbox_flags(*, network: str, workspace: Path | None, workspace_mode: str, bundle: Path | None,
                  store: tuple[Path, str] | None = None) -> list[str]:
    """Container flags of a run. `workspace` (mounted at /workspace with `workspace_mode`, the working directory) for
    a workspace profile; `store` = (host directory, mount point) for a profile whose working directory is its own
    read-only input store (CR-0014), mounted ro and used as the working directory; exactly one of the two."""
    if workspace_mode not in ("ro", "rw"):
        raise ValueError("workspace mode must be ro or rw")
    if (workspace is None) == (store is None):
        raise ValueError("a run has exactly one working directory: the workspace or its own input store")
    flags = ["--network", network, "--read-only", "--tmpfs", "/tmp:rw,size=64m,mode=1777", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "1g",
             "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"]
    if workspace is not None:
        flags += ["-v", f"{workspace.resolve()}:/workspace:{workspace_mode}", "-w", "/workspace"]
    else:
        host, mount = store
        flags += ["-v", f"{Path(host).resolve()}:{mount}:ro", "-w", mount]
    if bundle is not None:
        flags += ["-v", f"{bundle.resolve()}:{BUNDLE_MOUNT}:ro"]
    return flags


def for_daemon(flags: Sequence[str]) -> list[str]:
    """`flags` as this daemon needs them. In a daemon without root rights (rootless Docker) the container's uid 0 IS this account on the
    host, still without a capability or a way to one (sandbox_flags); this account's own number would be a subordinate user there, whose
    files the harness cannot read. So the run is the same account on the host in both. A microVM launcher never comes here."""
    own, out = f"{os.getuid()}:{os.getgid()}", list(flags)
    said = _run(["info", "--format", "{{.SecurityOptions}}"], timeout=20)
    if said.returncode == 0 and "name=rootless" in said.stdout and "--user" in out and out[out.index("--user") + 1] == own:
        out[out.index("--user") + 1] = "0:0"
    return out


def run_once(image: str, argv: Sequence[str], flags: Sequence[str], timeout: float) -> tuple[int, str]:
    name = f"asmh-once-{os.urandom(6).hex()}"
    try:
        r = _run(["run", "--rm", "--name", name, *for_daemon(flags), image, *argv], timeout=timeout)
    except subprocess.TimeoutExpired:
        remove(name)
        return 124, "timeout"
    except BaseException:                   # its client is gone, the container is not (CORE-02)
        remove(name)
        raise
    if isinstance(r, bounded.Flooded):      # so is its client; the container still runs
        remove(name)
    return r.returncode, r.stdout + r.stderr


def start_detached(name: str, image: str, argv: Sequence[str], flags: Sequence[str]) -> tuple[bool, str]:
    r = _run(["run", "-d", "--name", name, *for_daemon(flags), image, *argv], timeout=120)
    return r.returncode == 0, (r.stderr or r.stdout).strip()[:500]


def running(name: str) -> bool:
    r = _run(["inspect", "-f", "{{.State.Running}}", name], timeout=20)
    return r.returncode == 0 and r.stdout.strip() == "true"


def status(name: str) -> dict | None:
    """As the microVM launcher tells it: how the container ended (None: there is none)."""
    r = _run(["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name], timeout=20)
    state, _, code = r.stdout.strip().partition(" ")
    return {"state": state, "exit_code": int(code) if state == "exited" else None, "error": None} if r.returncode == 0 else None


def suspended(name: str, program: str) -> bool:
    """Whether a process of the container that runs ``program`` was stopped by a signal (state T) and waits to go on."""
    r = _run(["top", name, "-eo", "pid,stat,args"], timeout=20)
    rows = [x.split(None, 2) for x in r.stdout.splitlines()[1:]] if r.returncode == 0 else []
    return any(len(x) == 3 and x[1].startswith("T") and program in x[2] for x in rows)


def exists(name: str) -> bool:
    return _run(["inspect", "-f", "{{.Id}}", name], timeout=20).returncode == 0


def stop(name: str, grace_s: int) -> None:
    _run(["stop", "-t", str(max(0, grace_s)), name], timeout=grace_s + 30)


def remove(name: str) -> None:
    _run(["rm", "-f", name], timeout=60)


def bridge_gateway() -> str:
    r = _run(["network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"], timeout=20)
    gw = r.stdout.strip()
    return gw if r.returncode == 0 and re.match(r"^\d+\.\d+\.\d+\.\d+\Z", gw) else "172.17.0.1"
