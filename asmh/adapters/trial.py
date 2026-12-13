"""Real Pi runs on A's composed control plane for trials (S1.6.2, S1.15.1 support; workstream C).

`PiTrial` composes C's runtime side of a ControlPlane for a trial driver (EXIT's asmh/evals/conductor.py): the
conductor calls `launch_all(project_id) -> [run ids]` each round, and every REQUESTED run of the project gets a real
Pi container (runtime chosen by local negotiation over REAL probe evidence, R01, then the outbox's runtime.negotiate /
sandbox.create / runtime.start). The agent reaches the plane only through the run's two sockets: control.sock = the
plane's B2 run endpoints (B's run token, proposals into the plane's proposal pipeline), model.sock = the plane's
budgeted model gateway. Two steps, because the plane needs the runtime choice when it is built:

    trial = PiTrial(root=Path(...))                                 # probes the Pi image (real sandbox probes)
    cp = ControlPlane(store, directory, clock, **trial.control_plane_kwargs(), ...)
    trial.bind(cp, model_gateway_for=cp.model_gateway_for(...), run_identity=cp.run_identity(keys, kid),
               policy=<B decider; default cp.run_permissions(confinement_of=trial.confinement_of)>,
               policy_bundle=..., pipeline=cp.proposal_pipeline(decide=...),
               model=<task -> (model, profile ref)>, profile_document=<the profile document>,
               gateway_allows=<route data-class policy>, state_dirs=(<the plane's state dirs>,))
    Conductor(cp, pid, human=..., launcher=trial, ...).run()

Workspaces: each project gets one git repository under `<root>/projects/<project id>` (an empty initial commit, or a
clone of `repo_of(project)`); planner runs mount it read-only (K5: pre-spec kinds are ro), builder runs read-write,
as B's role matrix says. CR-0014: a profile with no workspace mount (research; a VERIFICATION_JOB's assurance profile,
e.g. test_author) works in its own read-only input store (K1 workspace.ref = the store name), and the adapter enforces it.
The run's profile comes from committed state: the run's `profile`, else D's assurance table for a VERIFICATION_JOB,
else the task's role. A builder trial that needs an increment of a verified baseline passes `workspace=`.
"""
from __future__ import annotations

import hashlib
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.adapters import middleware
from asmh.adapters.conformance import ProbeLedger, run_suite
from asmh.adapters.container.sandbox import ContainerSandboxBackend
from asmh.adapters.container.stores import expected_workspace
from asmh.adapters.runflow import record_model_provenance
from asmh.adapters.workspaces import container_confinement_of, k1_workspace_of, run_profile
from asmh.adapters.pi.adapter import IMAGE, PiAdapter
from asmh.adapters.proposal_tool import kinds_for
from asmh.adapters.runflow import RequestBuilder, RunLauncher, RuntimeCatalogue, RuntimeGuards
from asmh.adapters.tools import TOOLS
from asmh.context.api import BundleStore, TaskContext
from asmh.core.interfaces import Conflict, new_id, record_digest

AUDIENCE = "control_plane_run_api"
TRIAL_PRINCIPAL = {"principal": {"id": "asmh-trial-runtime", "kind": "service"}}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mount_plan_check(assurance_type: str, mounts: Any, network: str, identity: str | None) -> None:
    """D's FR-VR-22 mount-plan check (asmh.verify.api.check_mount_plan, which takes Mount records and RETURNS its
    problems) in the shape B's plan_vm calls (`(store, mode)` pairs; a problem must raise). Fail closed."""
    from asmh.core.interfaces import PolicyDenied
    from asmh.verify.api import Mount, check_mount_plan
    ms = [m if isinstance(m, Mount) else Mount(store=m[0], mode=m[1]) for m in mounts]
    problems = check_mount_plan(assurance_type, ms, network, identity)
    if problems:
        raise PolicyDenied(f"{assurance_type} sandbox plan refused (FR-VR-22)", issues=list(problems))


class PiTrial:
    def __init__(self, *, root: Path, model_profiles: Sequence[str], image: str = IMAGE, canaries: Sequence[str] = (),
                 run_timeout_s: int = 1800, clock: Callable[[], datetime] | None = None, probe: bool = True):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.bundles = BundleStore()
        self._manifests: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.cp: Any = None
        self.adapter = PiAdapter(workspace_root=self.root, model_profiles=list(model_profiles),
                                 bundle_resolver=self.bundles.resolve, endpoints=None, token_for=self._token,
                                 manifest_resolver=self._manifest_of, model_gateway_for=self._gateway,
                                 image=image, canaries=canaries, run_timeout_s=run_timeout_s, clock=self.clock,
                                 criteria_of=self._criteria_of)
        self.adapter.profile_of = self._profile_of_request     # CR-0014: the adapter's own start check
        self.probes = ProbeLedger()
        self.probes.attach(self._persist_probe)          # C1: every probe result is kept on disk, append-only
        if probe:                       # real sandbox probes of the image this trial runs (C11.4), never a fixture
            run_suite(self.adapter, self.adapter, self.probes, workdir=self._dir("probes"), now=self.clock())
        self.catalogue = RuntimeCatalogue([self.adapter], self.probes, clock=self.clock)
        self.launcher: RunLauncher | None = None

    def qualify(self, *, policy_hook: Callable[[], tuple[bool, str]],
                cancel_probe: Callable[[], tuple[bool, str]], now: Any = None) -> list[Any]:
        """C1 (checkpoint 13): qualify this runtime INSIDE the composed control plane. The sandbox probes run on the
        image as at construction; `policy_hook` and `cancel_probe` exercise the composed path (a real run whose tool
        call the plane's own decider refuses; a real run cancelled by R09 -> runtime.cancel -> adapter -> R11). The
        records go to the trial's durable probe ledger, so the plane's negotiation (T03, RuntimeCatalogue) uses
        them; a capability whose probe fails stays absent."""
        return run_suite(self.adapter, self.adapter, self.probes, workdir=self._dir("probes-composed"),
                         now=now or self.clock(), policy_hook=policy_hook, cancel_probe=cancel_probe)

    def _persist_probe(self, rec: Any) -> None:
        import json as _json
        with (self.root / "runtime-probes.jsonl").open("a", encoding="utf-8") as f:
            f.write(_json.dumps(rec.as_dict(), sort_keys=True) + "\n")

    def probe_records(self) -> list[dict[str, Any]]:
        """The durable probe evidence of this trial (runtime-probes.jsonl), in the order recorded."""
        import json as _json
        f = self.root / "runtime-probes.jsonl"
        return [_json.loads(x) for x in f.read_text("utf-8").splitlines() if x.strip()] if f.exists() else []

    # ------------------------------------------------------------------------------------------------ composition
    def control_plane_kwargs(self) -> dict[str, Any]:
        """For ControlPlane(...): the runtime choice at T03 and C's runtime guards over this trial's catalogue."""
        return {"runtime_for": lambda task: self.catalogue.select(task).runtime,
                "runtime_guards": RuntimeGuards(self.catalogue).guards()}

    def bind(self, cp: Any, *, model_gateway_for: Callable[[Mapping[str, Any]], Any], run_identity: Any,
             policy: Any = None, policy_bundle: Callable[[str], Any], model: Callable[[Mapping[str, Any]], tuple],
             profile_document: Mapping[str, Any], gateway_allows: Callable[[str], bool],
             state_dirs: Sequence[str], pipeline: Any = None, telemetry: Any = None, loop_monitor: Any = None,
             credentials: Callable[[Mapping[str, Any]], str] | None = None,
             tools: Callable[[Mapping[str, Any]], Sequence[str]] | None = None,
             workspace: Callable[[Mapping[str, Any]], Mapping[str, str]] | None = None,
             repo_of: Callable[[str], Any] | None = None,
             protected_of: Callable[[str], Sequence[Any]] | None = None) -> "PiTrial":
        from asmh.security.api import sandbox_plan
        self.cp, self.run_identity, self.gateway_for = cp, run_identity, model_gateway_for
        # C6: what answers each run's model calls is recorded from the composed gateway before the run starts
        self.adapter.on_model_provenance = lambda rid, prov: record_model_provenance(cp.engine, rid, prov)
        if policy is None:                    # B's real decider, its floor confined by this runtime's write roots
            policy = cp.run_permissions(confinement_of=self.confinement_of)
        self.b2 = cp.run_endpoints(policy=policy, policy_bundle=policy_bundle, run_identity=run_identity,
                                   telemetry=telemetry, pipeline=pipeline, loop_monitor=loop_monitor)
        self.adapter.endpoints = self.b2
        self.adapter.sandbox_plan = lambda run_id: sandbox_plan(cp.engine, run_id)
        self._workspace = workspace or self._project_workspace
        self._repo_of = repo_of          # project id -> the project's (bare) repository; the workspace is its clone
        import inspect
        # CR-0014: B's manager checks the K1 workspace independently, and that no test-author mount reaches a
        # project workspace. A plane whose cp.sandboxes predates those ports gets them set on the manager B built.
        wanted = {"workspace_of": self.workspace_of, "candidate_roots": (str(self.root / "projects"),)}
        params = inspect.signature(cp.sandboxes).parameters
        extra = {k: v for k, v in wanted.items() if k in params}
        sandbox = cp.sandboxes(ContainerSandboxBackend(self.adapter, workspace_ref_of=self._ref_of_run),
                               state_dirs=tuple(state_dirs), mount_plan_check=mount_plan_check, **extra)
        for k, v in wanted.items():
            if k not in extra and hasattr(sandbox, k):
                setattr(sandbox, k, v)
        if protected_of is None:           # C4: the plane's own protected material (D's store), never "nothing"
            from asmh.context.api import plane_protected_of
            from asmh.verify.api import CONTROLLER
            protected_of = plane_protected_of(cp.store, getattr(cp, "protected_store_of", None), CONTROLLER)
        self.context = TaskContext(cp.store, bundles=self.bundles, model_of=lambda t: (model(t)[0], profile_document),
                                   gateway_allows=gateway_allows, proposal_kinds_of=kinds_for,
                                   protected_of=protected_of)      # C4: D's protected bodies, reference criteria
        builder = RequestBuilder(cp.store, context=self.context, tools=tools or (lambda t: list(TOOLS)),
                                 middleware=self._middleware_ref, credentials=credentials or (lambda r: "trial-runtime"),
                                 policy_bundle=lambda r: policy_bundle(r.get("id", "")), model=model,
                                 workspace=self._workspace, clock=self.clock)
        self.request_builder = builder
        self.manager = cp.runtime_path(adapters=self.catalogue.adapters, probes=self.probes, sandbox=sandbox,
                                       request_builder=builder)
        self.launcher = RunLauncher(cp.engine, self.catalogue)
        return self

    # ------------------------------------------------------------------------------------------------ the driver port
    def launch_all(self, project_id: str) -> list[str]:
        """R01 for every REQUESTED run of the project (local negotiation), then the outbox starts the containers.
        Returns the launched run ids; the runs then work asynchronously (the driver waits on live runs)."""
        if self.launcher is None:
            raise Conflict("PiTrial.bind(cp, ...) has not been called")
        runs = self.launcher.launch_all(project_id)
        if runs:
            self.cp.dispatcher.drain()
        return runs

    def live(self) -> list[str]:
        return [rid for rid in list(self.adapter._runs) if self.adapter.alive(rid)]

    def close(self) -> None:
        for rid in list(self.adapter._runs):
            self.adapter.destroy(rid, reason="trial ended")
        if getattr(self, "b2", None) is not None:
            self.b2.close()

    # ------------------------------------------------------------------------------------------------ ports
    def _dir(self, *parts: str) -> Path:
        p = self.root.joinpath(*parts)
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _gateway(self, request: Mapping[str, Any]) -> Any:
        if self.cp is None:
            return None                                  # PiAdapter refuses the launch: no gateway, no model path
        return self.gateway_for(request)

    def _task_of_run(self, run_id: str) -> tuple[str, Mapping[str, Any]]:
        with self.cp.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if task is None:
            raise Conflict(f"no run {run_id} with a task")
        return task.entity_id, dict(task.data)

    def _token(self, run_id: str) -> str:
        tid, t = self._task_of_run(run_id)
        return self.run_identity.issue(run_id=run_id, task_id=tid, project_id=t["project_id"],
                                       fencing_token=int(t["lease_token"]), audience=AUDIENCE).token

    @staticmethod
    def profile_of_task(task: Mapping[str, Any], run: Mapping[str, Any] | None = None) -> str | None:
        """The run's execution profile from committed state (asmh.adapters.api.run_profile)."""
        return run_profile(task, run)

    def confinement_of(self, run: Any) -> dict[str, str] | None:
        """The run's trusted write roots as this runtime sees them (ControlPlane.run_permissions confinement_of
        port): asmh.adapters.api.container_confinement_of over the plane's store."""
        return container_confinement_of(self.cp.store)(run)

    def workspace_of(self, run_id: str) -> dict[str, str]:
        """The K1 workspace {ref, mode} of a run, the one RequestBuilder puts in its start request (B's
        SandboxManager workspace_of port): asmh.adapters.api.k1_workspace_of over this trial's workspace port."""
        return k1_workspace_of(self.cp.store, workspace=self._workspace)(run_id)

    def test_body_of(self, ctx: Any, digest: str) -> bytes | None:
        """D's committer port for protected_test.submit: the bytes the proposing run uploaded under `digest`."""
        return self.adapter.output_of(ctx.run.run_id, digest)

    def output_of(self, run_id: str, digest: str) -> bytes | None:
        return self.adapter.output_of(run_id, digest)

    def _criteria_of(self, request: Mapping[str, Any]) -> list[str]:
        """The criterion ids the run may claim: the task's acceptance_criteria_refs, from committed state."""
        if self.cp is None:
            return []
        with self.cp.store.read() as u:
            task = u.projections.get("task", request.get("task_id", ""))
        refs = (task.data.get("acceptance_criteria_refs") if task is not None else None) or ()
        return [r if isinstance(r, str) else r.get("id") for r in refs if isinstance(r, (str, dict))]

    def _profile_of_request(self, request: Mapping[str, Any]) -> str | None:
        with self.cp.store.read() as u:
            run = u.projections.get("execution_run", request["run_id"])
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if task is None or task.entity_id != request.get("task_id"):
            return None                                   # refused: no committed run for this task
        return self.profile_of_task(dict(task.data), dict(run.data))

    def _project_workspace(self, task: Mapping[str, Any]) -> dict[str, str]:
        run_id = task.get("current_run_id")
        run = None
        if self.cp is not None and run_id:
            with self.cp.store.read() as u:
                p = u.projections.get("execution_run", run_id)
                run = dict(p.data) if p is not None else None
        try:
            want = expected_workspace(self.profile_of_task(task, run), str(run_id))
        except KeyError:
            from asmh.core.interfaces import PolicyDenied
            raise PolicyDenied(f"task {task.get('id')}: no execution profile with a working directory (fail closed)")
        if "ref" in want:                                  # CR-0014: the profile's own input store
            return want
        mode = want["mode"]
        pid = task["project_id"]
        ws = self.root / "projects" / pid
        with self._lock:
            if not (ws / ".git").is_dir():
                repo = self._repo_of(pid) if self._repo_of is not None else None
                if repo is not None:              # a clone of the project's repository (its default branch)
                    ws.parent.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["git", "clone", "-q", str(repo), str(ws)], check=True, capture_output=True)
                else:
                    ws.mkdir(parents=True, exist_ok=True)
                    g = ["git", "-C", str(ws), "-c", "user.name=asmh-trial", "-c", "user.email=trial@asmh.invalid"]
                    subprocess.run(["git", "init", "-q", str(ws)], check=True)
                    subprocess.run(g + ["commit", "-q", "--allow-empty", "-m", "project workspace"], check=True)
                subprocess.run(["chmod", "-R", "a+rwX", str(ws)], check=True)
        return {"ref": f"projects/{pid}", "mode": mode}

    def workspace_path(self, project_id: str) -> Path:
        """Host path of the project's run workspace (with `repo_of`, a clone of the project repository). The sandbox
        has no network and no mount of the project repository, so a run never pushes: the integration side fetches a
        candidate commit from here (`git fetch <this path> <commit>`)."""
        return self.root / "projects" / project_id

    def _ref_of_run(self, run_id: str) -> str:
        return self.workspace_of(run_id)["ref"]

    def _middleware_ref(self, task: Mapping[str, Any]) -> dict[str, str]:
        pid = task["project_id"]
        with self._lock:
            m = self._manifests.get(pid)
            if m is None:
                man = middleware.adapter_manifest(project_id=pid, produced_by=TRIAL_PRINCIPAL,
                                                  created_at=_iso(self.clock()))
                h = hashlib.sha256(f"middleware-manifest\0{pid}".encode()).digest()
                aid = new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])
                m = {"ref": {"artifact_id": aid, "digest": middleware.manifest_digest(man)}, "manifest": man}
                self._manifests[pid] = m
        return dict(m["ref"])

    def _manifest_of(self, ref: Mapping[str, str]) -> Mapping[str, Any] | None:
        with self._lock:
            for m in self._manifests.values():
                if dict(m["ref"]) == dict(ref):
                    return m["manifest"]
        return None


def manifest_digest_of(manifest: Mapping[str, Any]) -> str:
    return record_digest(manifest)


__all__ = ["AUDIENCE", "PiTrial"]
