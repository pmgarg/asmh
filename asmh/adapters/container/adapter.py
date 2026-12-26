"""Container CLI adapter (S1.6.4; NFR-PT-01). K1 behaviour comes from `AdapterBase`; container specifics from
`compat.py`. Transport `cli`, no session resume (a SUSPENDED run is restarted from its checkpoint, K1 s4/s6)."""
from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.interfaces import record_digest
from asmh.adapters.container import compat
import os
import subprocess

from asmh.adapters.container.sandbox import plan_mount_problems
from asmh.adapters.container.stores import STORE_FILE, STORE_MOUNT, link_problems, store_of, workspace_problems
from asmh.adapters.experiments import MODES, PROFILE as EXPERIMENT_PROFILE, WORKDIR, input_flags, store_paths
from asmh.adapters.sdk import AdapterBase, CancelDeadlineMissed, LaunchRefused, ResumeImpossible, utcnow
from asmh.core.api import workdirs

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
        self._bundles = Path(workdirs.make("bundles"))
        self._stores = Path(workdirs.make("stores"))
        # CR-0014: the run's execution profile, from committed state (composition); without it the request's role
        # names the profile (planner, builder, research); a role with no Z4 profile (verifier) is refused.
        self.profile_of = profile_of
        self.task_of: Callable[[str], str] | None = None       # run id -> its task, from committed state (composition)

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

    def experiment_paths(self, *, run_id: str) -> dict[str, str]:
        """Host path per store of the run's experiment task, but its context bundle (S2.6.1). Without the composition's
        run -> task port there is none (fail closed)."""
        if self.task_of is None:
            raise LaunchRefused("no run -> task port: the experiment's stores are unknown")
        return {s: str(p) for s, p in store_paths(self.root, self.task_of(run_id)).items()}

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

    def launch_spec(self, request: Mapping[str, Any], *, profile: str | None = None) -> tuple[str, list[str], list[str]]:
        """(image, argv, flags) a run of this start request boots with: the ONE computation `_launch` uses, with no
        side effect (nothing is created or served), so a probe can boot exactly these flags (CP17-03: hidden-variant
        store isolation by actual mount enforcement). `profile` overrides the committed-state profile lookup for a
        run that has no committed record (qualification probes); the start path never passes it."""
        rid, wsreq = request["run_id"], request["workspace"]
        prof = profile if profile is not None else self.profile(request)
        problems = workspace_problems(prof, rid, wsreq)     # CR-0014, before anything is created
        if problems:
            raise LaunchRefused("WORKSPACE_REFUSED: " + "; ".join(problems[:3]))
        store = store_of(wsreq["ref"])
        if store is None:
            ws, bf = self.workspace(wsreq["ref"]), self.bundle_path(rid)
            mounts = {"workspace": (str(ws), wsreq["mode"]), "context_bundle": (str(bf), "ro")}
            flags = compat.sandbox_flags(network=self.network, workspace=ws, workspace_mode=wsreq["mode"], bundle=bf)
        else:
            d = self.store_dir(store, rid)
            mounts = {store: (str(d), "ro")}
            flags = compat.sandbox_flags(network=self.network, workspace=None, workspace_mode="ro", bundle=None,
                                         store=(d, STORE_MOUNT[store]))
            if prof == EXPERIMENT_PROFILE:
                paths = store_paths(self.root, request["task_id"])
                mounts.update({s: (str(p), MODES[s]) for s, p in paths.items()})
                flags += input_flags(paths) + ["-v", f"{paths['scratch_workspace']}:{WORKDIR}:rw", "-w", WORKDIR]
        if self.sandbox_plan is not None and profile is None:   # no container outside the run's recorded C19 plan
            problems = plan_mount_problems(self.sandbox_plan(rid), mounts, network=self.network, kind=self.isolation)
            if problems:
                raise LaunchRefused("SANDBOX_PLAN_MISMATCH: " + "; ".join(problems[:3]))
        return self.image, self._run_argv(request), flags + self._run_mount_flags(request)

    def _launch(self, request: Mapping[str, Any], bundle: bytes) -> None:
        rid, wsreq = request["run_id"], request["workspace"]
        image, argv, flags = self.launch_spec(request)
        store = store_of(wsreq["ref"])
        scratch = None
        if self.profile(request) == EXPERIMENT_PROFILE:
            paths = store_paths(self.root, request["task_id"])
            gone = [s for s, p in paths.items() if p.is_symlink() or not p.is_dir()]
            if gone:                              # one made here would be empty and unrecorded
                raise LaunchRefused(f"WORKSPACE_REFUSED: the experiment's stores {gone} were not prepared")
            scratch = paths["scratch_workspace"]
        if store is None:
            self.workspace(wsreq["ref"]).mkdir(parents=True, exist_ok=True)
            self.bundle_path(rid).write_bytes(bundle)
        else:
            self._fill_store(store, rid, bundle)
        name = self.rt.name_for(rid)
        if self.rt.exists(name):                   # a previous delivery already started it: the ack is the same
            return
        tree = self.workspace(wsreq["ref"]) if store is None else scratch
        if tree is not None and request.get("mode") == "RESTART" and request.get("checkpoint") is not None:
            # K1 s4: a RESTART with a checkpoint boots on that checkpoint's work tree (a RESTART without one, seq 0,
            # starts on the task's tree as it is)
            self._restore_checkpoint(tree, (request["checkpoint"] or {}).get("workspace_commit"))
        self._prepare_run(request, bundle)
        ok, err = self.rt.start_detached(name, image, argv, flags)
        if not ok:
            raise LaunchRefused(f"{self.isolation} start failed: {err}")

    @staticmethod
    def _restore_checkpoint(ws: Path, commit: Any) -> None:
        """K1 s4 (AdapterBase._launch: "restart from request['checkpoint']"; FR-VR-09 "restore the last checkpoint whose
        evidence was all PASS"): before a RESTART boots, the run's work tree holds exactly the checkpoint's tree (C02's
        snapshot commit `workspace_commit`, a commit of THIS work tree's repository): index and files reset to it,
        files outside it removed (ignored files kept, as the snapshot leaves them out). HEAD and the branch are kept,
        so the restarted run commits on top. Checkpoint 30 (CP26-05): before, the container and Pi adapters ignored the
        checkpoint and a regression's repair booted on the regressed work tree. A commit the work tree does not hold, or
        a tree that does not come out equal, refuses the launch (fail closed: never a restart on unrestored work)."""
        # the work tree is the agent's (rw mount): its repository configuration never runs anything on this host
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_TERMINAL_PROMPT": "0"}

        def git(*a: str) -> subprocess.CompletedProcess:
            return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                                   "-c", "core.untrackedCache=false", "-C", str(ws), *a],
                                  capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", env=env, timeout=120)
        if not (ws / ".git").exists():
            raise LaunchRefused(f"RESTART: the work tree {ws.name} is no Git work tree: checkpoint not restored")
        if not isinstance(commit, str) or not commit:
            raise LaunchRefused("RESTART: the checkpoint names no work-tree commit (fail closed: never a restart on "
                                "unrestored work)")
        kind = git("cat-file", "-t", commit)
        if kind.returncode != 0 or kind.stdout.strip() != "commit":
            raise LaunchRefused(f"RESTART: checkpoint commit {commit[:12]} is not a commit of the run's work tree "
                                "(fail closed: never a restart on unrestored work)")
        # -ff: a nested repository too (CORE2-08: a scaffolder's `git init` in a folder refused every later restart). One the
        # checkpoint itself names (a gitlink) and that moved since stays a refusal: the snapshot does not hold its files
        for argv in (("read-tree", "--reset", "-u", commit), ("clean", "-ffdq")):
            r = git(*argv)
            if r.returncode != 0:
                raise LaunchRefused(f"RESTART: checkpoint {commit[:12]} not restored ({r.stderr.strip()[:200]})")
        want = git("rev-parse", f"{commit}^{{tree}}").stdout.strip()
        if git("write-tree").stdout.strip() != want or git("diff", "--quiet").returncode != 0 \
                or git("ls-files", "--others", "--exclude-standard").stdout.strip():
            raise LaunchRefused(f"RESTART: the work tree does not equal checkpoint {commit[:12]} after the restore")

    def _run_mount_flags(self, request: Mapping[str, Any]) -> list[str]:
        """Extra container flags for one run (mounts, environment), computed without side effects; none for the plain
        container adapter."""
        return []

    def _prepare_run(self, request: Mapping[str, Any], bundle: bytes) -> None:
        """Per-run side effects the flags refer to (sockets, config files); none for the plain container adapter."""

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
        # FR-RT-06 (checkpoint 24 round 3): a runtime with its own destroy (B's MicrovmRuntime) returns only when the
        # sandbox is gone (its VMM reaped, the run's isolation record ended) and raises otherwise, so the caller (the
        # cancellation controller's timeout guard, the adapter manager's forced cancel) never records it destroyed
        # early; the reason says whether the run missed its cancel deadline (killed at once). The container CLI
        # removes with `rm -f`.
        destroy = getattr(self.rt, "destroy", None)
        if callable(destroy):
            destroy(self.rt.name_for(run_id), reason=reason)
        else:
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

    # ------------------------------------------------------------------ NFR-SE-03 (checkpoint 24 round 2)
    def secret_scan(self, run_id: str, secrets: Sequence[str | bytes]) -> dict[str, Any]:
        """Host-side scan of the run's LIVE sandbox for secret material: a container's filesystem as the sandbox sees
        it, environment and memory of every process (asmh.security.api.scan_container); a microVM's drive images,
        VMM and guest environment and the VMM's memory, which holds the guest's (B's MicrovmRuntime.secret_scan,
        checkpoint 24 round 3). A runtime with neither is refused."""
        return self._scan(self.rt.name_for(run_id), secrets)

    def _scan(self, name: str, secrets: Sequence[str | bytes]) -> dict[str, Any]:
        scan = getattr(self.rt, "secret_scan", None)
        if callable(scan):
            return scan(name, secrets)
        if self.isolation != "container":
            raise LaunchRefused(f"no host-side secret scan for a {self.isolation} sandbox (fail closed)")
        from asmh.security.api import scan_container
        return scan_container(name, secrets)

    def live_scan(self, workspace: Path, secrets: Sequence[str | bytes], *, seconds: int = 60) -> dict[str, Any]:
        """The conformance probe's live half: a fresh sandbox of this runtime (the run flags, idle), scanned from the
        host while it runs, then removed."""
        import secrets as _secrets
        import time
        name = f"asmh-probe-scan-{_secrets.token_hex(6)}"
        flags = compat.sandbox_flags(network=self.network, workspace=workspace, workspace_mode="rw", bundle=None)
        ok, why = self.rt.start_detached(name, self.image, ["sleep", str(int(seconds))], flags)
        if not ok:
            raise LaunchRefused(f"probe sandbox did not start: {why}")
        try:
            t0 = time.monotonic()
            while not self.rt.running(name) and time.monotonic() - t0 < 30:
                time.sleep(0.2)
            return self._scan(name, secrets)
        finally:
            self.rt.remove(name)

    def python(self) -> str:
        return "python3"
