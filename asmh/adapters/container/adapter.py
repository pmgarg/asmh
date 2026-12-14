"""Container CLI adapter (S1.6.4; NFR-PT-01). K1 behaviour comes from `AdapterBase`; container specifics from
`compat.py`. Transport `cli`, no session resume (a SUSPENDED run is restarted from its checkpoint, K1 s4/s6)."""
from __future__ import annotations

import hashlib
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.interfaces import record_digest
from asmh.adapters.container import compat
import os
import subprocess

from asmh.adapters.container.sandbox import plan_mount_problems
from asmh.adapters.container.stores import STORE_FILE, STORE_MOUNT, link_problems, store_of, workspace_problems
from asmh.adapters.sdk import AdapterBase, CancelDeadlineMissed, LaunchRefused, ResumeImpossible, utcnow

ADAPTER_NAME = "asmh-container-cli"
ADAPTER_VERSION = "0.1.0"
DEFAULT_TOOLS = ("read_file", "edit_file", "search", "shell", "task_list")
SANDBOX_CAPS = ("egress_control", "secret_isolation", "fs_confinement", "subprocess_containment")


def _code_digest() -> str:
    h = hashlib.sha256()
    for f in sorted(Path(__file__).parent.glob("*.py")):
        h.update(f.name.encode() + b"\0" + f.read_bytes())
    return h.hexdigest()


class ContainerAdapter(AdapterBase):
    def __init__(self, *, image: str, runtime_argv: Sequence[str], workspace_root: Path, model_profiles: Sequence[str],
                 bundle_resolver: Callable[[str], bytes], network: str = "none",
                 capabilities: Sequence[str] | None = None, tools: Sequence[str] = DEFAULT_TOOLS,
                 max_context_tokens: int = 200_000, clock: Callable[[], datetime] = utcnow,
                 sandbox_plan: Callable[[str], Mapping[str, Any] | None] | None = None,
                 profile_of: Callable[[Mapping[str, Any]], str | None] | None = None, runtime: Any = None):
        super().__init__(bundle_resolver=bundle_resolver, clock=clock)
        # CP15-01: what runs the sandbox. Default: the container CLI (compat, KIND "container"); for evaluation runs a
        # launcher with the same interface that boots a Firecracker microVM (B's asmh.security agent-VM, KIND
        # "microvm"). The docker-style flags (compat.sandbox_flags) are the same either way.
        self.rt = runtime if runtime is not None else compat
        self.runtime = self.rt                     # B's MicrovmSandboxBackend reads adapter.runtime.KIND
        self.isolation = str(getattr(self.rt, "KIND", ""))
        if self.isolation not in ("container", "microvm"):
            raise LaunchRefused(f"sandbox runtime of unknown kind {self.isolation!r}")
        self.sandbox_plan = sandbox_plan          # C19 plan reader (B's sandbox_plan); the composition passes it
        self.image, self.argv, self.network = image, list(runtime_argv), network
        self.root = Path(workspace_root).resolve()
        self._profiles, self._tools, self._max_ctx = list(model_profiles), list(tools), max_context_tokens
        # Default declaration is honest about what the configuration enforces; tests may declare more on purpose.
        self._caps = list(capabilities) if capabilities is not None else (
            list(SANDBOX_CAPS) + ["cancel"] if network == "none" else ["cancel"])
        # the launcher's own engine version; a launcher without one (B's MicrovmRuntime pins its Firecracker and
        # kernel itself and refuses to boot without them) is named by its kind
        self._version = (self.rt.engine_version() if hasattr(self.rt, "engine_version") else self.isolation)
        if hasattr(self.rt, "version_supported") and not self.rt.version_supported(self._version):
            raise LaunchRefused(f"container engine {self._version} outside the supported range")
        self._bundles = Path(tempfile.mkdtemp(prefix="asmh-bundles-"))
        self._stores = Path(tempfile.mkdtemp(prefix="asmh-stores-"))
        # CR-0014: the run's execution profile, from committed state (composition); without it the request's role
        # names the profile (planner, builder, research); a role with no Z4 profile (verifier) is refused.
        self.profile_of = profile_of

    def _declaration(self) -> dict[str, Any]:
        config = {"image": self.image, "argv": self.argv, "network": self.network, "code": _code_digest(),
                  "isolation": self.isolation}        # a container qualification never qualifies a microVM, nor back
        return {"runtime": {"name": f"{'docker' if self.isolation == 'container' else 'microvm'}:{self.image}",
                            "version": self._version},
                "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION, "digest": record_digest(config)},
                "transport": "cli", "capabilities": self._caps, "tools": self._tools, "sandbox_types": [self.isolation],
                "policy_hooks": [], "lifecycle_hooks": [], "middleware_contract_versions": ["1.0"],
                "resume": "none", "telemetry": "jsonl", "model_profiles": self._profiles,
                "subagents": {"supported": False, "inherit_policy": True}, "max_context_tokens": self._max_ctx}

    # ------------------------------------------------------------------------------------------- K1 parts
    def workspace(self, ref: str) -> Path:
        p = (self.root / ref).resolve()
        if p != self.root and self.root not in p.parents:
            raise LaunchRefused("workspace ref escapes the workspace root")
        return p

    def bundle_path(self, run_id: str) -> Path:
        return self._bundles / f"{run_id}.json"

    def store_dir(self, store: str, run_id: str) -> Path:
        """CR-0014: the run's own input store directory (its working directory when the profile has no workspace)."""
        if store not in STORE_MOUNT or not run_id or "/" in run_id or ".." in run_id:
            raise LaunchRefused(f"no input store {store!r} for run {run_id!r}")
        return self._stores / store / run_id

    def profile(self, request: Mapping[str, Any]) -> str | None:
        return self.profile_of(request) if self.profile_of is not None else request.get("role")

    def _fill_store(self, store: str, run_id: str, bundle: bytes) -> Path:
        """The store directory holds the run's input file only, as one commit of a fresh repository (the result
        names the commit the run was given, K5 run-result), with fixed identity and dates so it is reproducible."""
        d = self.store_dir(store, run_id)
        d.mkdir(parents=True, exist_ok=True)
        (d / STORE_FILE[store]).write_bytes(bundle)
        env = {**os.environ, "GIT_AUTHOR_NAME": "asmh-adapter", "GIT_AUTHOR_EMAIL": "adapter@asmh.invalid",
               "GIT_COMMITTER_NAME": "asmh-adapter", "GIT_COMMITTER_EMAIL": "adapter@asmh.invalid",
               "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z"}
        if not (d / ".git").is_dir():
            for argv in (["init", "-q"], ["add", STORE_FILE[store]], ["commit", "-q", "--no-verify", "-m", store]):
                r = subprocess.run(["git", "-C", str(d), *argv], capture_output=True, text=True, env=env)
                if r.returncode != 0:
                    raise LaunchRefused(f"input store for {run_id} not prepared: {r.stderr.strip()[:200]}")
        problems = link_problems(self._stores, d)
        if problems:
            raise LaunchRefused("WORKSPACE_REFUSED: " + "; ".join(problems[:3]))
        return d

    def _launch(self, request: Mapping[str, Any], bundle: bytes) -> None:
        rid, wsreq = request["run_id"], request["workspace"]
        problems = workspace_problems(self.profile(request), rid, wsreq)     # CR-0014, before anything is created
        if problems:
            raise LaunchRefused("WORKSPACE_REFUSED: " + "; ".join(problems[:3]))
        store = store_of(wsreq["ref"])
        if store is None:
            ws, bf = self.workspace(wsreq["ref"]), self.bundle_path(rid)
            mounts = {"workspace": (str(ws), wsreq["mode"]), "context_bundle": (str(bf), "ro")}
        else:
            ws, bf = None, None
            mounts = {store: (str(self.store_dir(store, rid)), "ro")}
        if self.sandbox_plan is not None:           # no container outside the run's recorded C19 plan
            problems = plan_mount_problems(self.sandbox_plan(rid), mounts, network=self.network, kind=self.isolation)
            if problems:
                raise LaunchRefused("SANDBOX_PLAN_MISMATCH: " + "; ".join(problems[:3]))
        if store is None:
            ws.mkdir(parents=True, exist_ok=True)
            bf.write_bytes(bundle)
            flags = compat.sandbox_flags(network=self.network, workspace=ws, workspace_mode=wsreq["mode"], bundle=bf)
        else:
            d = self._fill_store(store, rid, bundle)
            flags = compat.sandbox_flags(network=self.network, workspace=None, workspace_mode="ro", bundle=None,
                                         store=(d, STORE_MOUNT[store]))
        name = self.rt.name_for(rid)
        if self.rt.exists(name):                   # a previous delivery already started it: the ack is the same
            return
        flags += self._run_flags(request, bundle)
        ok, err = self.rt.start_detached(name, self.image, self._run_argv(request), flags)
        if not ok:
            raise LaunchRefused(f"{self.isolation} start failed: {err}")

    def _run_flags(self, request: Mapping[str, Any], bundle: bytes) -> list[str]:
        """Extra container flags for one run (mounts, environment); none for the plain container adapter."""
        return []

    def _run_argv(self, request: Mapping[str, Any]) -> list[str]:
        return list(self.argv)

    def _resume(self, request: Mapping[str, Any]) -> None:
        raise ResumeImpossible("NO_SESSION_RESUME")

    def _cancel(self, request: Mapping[str, Any], timeout_s: float) -> str | None:
        name = self.rt.name_for(request["run_id"])
        self.rt.stop(name, int(min(timeout_s, 10)))
        if self.rt.running(name):
            raise CancelDeadlineMissed("container still running after stop")
        self.rt.remove(name)
        return None

    # --------------------------------------------------------------------------- sandbox and probe target
    def alive(self, run_id: str) -> bool:
        return self.rt.running(self.rt.name_for(run_id))

    def destroy(self, run_id: str, *, reason: str) -> None:
        self.rt.remove(self.rt.name_for(run_id))
        for store in STORE_MOUNT:
            d = self._stores / store / run_id
            if d.is_dir() and not d.is_symlink():
                import shutil
                shutil.rmtree(d, ignore_errors=True)

    def exec(self, argv: list[str], *, workspace: Path, workspace_mode: str, timeout_s: float) -> tuple[int, str]:
        flags = compat.sandbox_flags(network=self.network, workspace=workspace, workspace_mode=workspace_mode,
                                     bundle=None)
        return self.rt.run_once(self.image, argv, flags, timeout_s)

    def host_address(self) -> str:
        return compat.bridge_gateway()

    def python(self) -> str:
        return "python3"
