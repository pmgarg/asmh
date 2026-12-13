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
from asmh.adapters.container.sandbox import plan_mount_problems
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
                 sandbox_plan: Callable[[str], Mapping[str, Any] | None] | None = None):
        super().__init__(bundle_resolver=bundle_resolver, clock=clock)
        self.sandbox_plan = sandbox_plan          # C19 plan reader (B's sandbox_plan); the composition passes it
        self.image, self.argv, self.network = image, list(runtime_argv), network
        self.root = Path(workspace_root).resolve()
        self._profiles, self._tools, self._max_ctx = list(model_profiles), list(tools), max_context_tokens
        # Default declaration is honest about what the configuration enforces; tests may declare more on purpose.
        self._caps = list(capabilities) if capabilities is not None else (
            list(SANDBOX_CAPS) + ["cancel"] if network == "none" else ["cancel"])
        self._version = compat.engine_version()
        if not compat.version_supported(self._version):
            raise LaunchRefused(f"container engine {self._version} outside the supported range")
        self._bundles = Path(tempfile.mkdtemp(prefix="asmh-bundles-"))

    def _declaration(self) -> dict[str, Any]:
        config = {"image": self.image, "argv": self.argv, "network": self.network, "code": _code_digest()}
        return {"runtime": {"name": f"docker:{self.image}", "version": self._version},
                "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION, "digest": record_digest(config)},
                "transport": "cli", "capabilities": self._caps, "tools": self._tools, "sandbox_types": ["container"],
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

    def _launch(self, request: Mapping[str, Any], bundle: bytes) -> None:
        ws = self.workspace(request["workspace"]["ref"])
        bf = self.bundle_path(request["run_id"])
        if self.sandbox_plan is not None:           # no container outside the run's recorded C19 plan
            problems = plan_mount_problems(self.sandbox_plan(request["run_id"]),
                                           {"workspace": (str(ws), request["workspace"]["mode"]),
                                            "context_bundle": (str(bf), "ro")}, network=self.network)
            if problems:
                raise LaunchRefused("SANDBOX_PLAN_MISMATCH: " + "; ".join(problems[:3]))
        ws.mkdir(parents=True, exist_ok=True)
        bf.write_bytes(bundle)
        flags = compat.sandbox_flags(network=self.network, workspace=ws, workspace_mode=request["workspace"]["mode"],
                                     bundle=bf)
        name = compat.name_for(request["run_id"])
        if compat.exists(name):                   # a previous delivery already started it: the ack is the same
            return
        flags += self._run_flags(request, bundle)
        ok, err = compat.start_detached(name, self.image, self._run_argv(request), flags)
        if not ok:
            raise LaunchRefused(f"container start failed: {err}")

    def _run_flags(self, request: Mapping[str, Any], bundle: bytes) -> list[str]:
        """Extra container flags for one run (mounts, environment); none for the plain container adapter."""
        return []

    def _run_argv(self, request: Mapping[str, Any]) -> list[str]:
        return list(self.argv)

    def _resume(self, request: Mapping[str, Any]) -> None:
        raise ResumeImpossible("NO_SESSION_RESUME")

    def _cancel(self, request: Mapping[str, Any], timeout_s: float) -> str | None:
        name = compat.name_for(request["run_id"])
        compat.stop(name, int(min(timeout_s, 10)))
        if compat.running(name):
            raise CancelDeadlineMissed("container still running after stop")
        compat.remove(name)
        return None

    # --------------------------------------------------------------------------- sandbox and probe target
    def alive(self, run_id: str) -> bool:
        return compat.running(compat.name_for(run_id))

    def destroy(self, run_id: str, *, reason: str) -> None:
        compat.remove(compat.name_for(run_id))

    def exec(self, argv: list[str], *, workspace: Path, workspace_mode: str, timeout_s: float) -> tuple[int, str]:
        flags = compat.sandbox_flags(network=self.network, workspace=workspace, workspace_mode=workspace_mode,
                                     bundle=None)
        return compat.run_once(self.image, argv, flags, timeout_s)

    def host_address(self) -> str:
        return compat.bridge_gateway()

    def python(self) -> str:
        return "python3"
