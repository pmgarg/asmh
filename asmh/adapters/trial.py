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

Workspaces: a BUILD task (IMPLEMENTATION, REPAIR) of a project whose merges go through the plane's integration
controller (always, in an evaluation trial) works in its OWN checkout of the project's verified integration baseline,
`<root>/inc/<task id>` (checkpoint 29, CP26-05 / CR-0030 / S1.17.8: C's IncrementWorkspaces over
ControlPlane.increment_workspace; the evidence re-verified at use; baseline 0 is the owner-accepted intake, CR-0010;
no baseline: the start is refused, never a shared or fresh checkout). Every other run of a project shares one git
repository under `<root>/projects/<project id>` (an empty initial commit, or a clone of `repo_of(project)`): planner
runs mount it read-only (K5: pre-spec kinds are ro) until something is merged, then their own read-only checkout of the
latest verified baseline (CORE2-02, ControlPlane.baseline_view), and the builders of a project WITHOUT an integration controller (a
development trial with no merges, so no verified baseline) read-write, as B's role matrix says. CR-0014: a profile with no
workspace mount (research; a VERIFICATION_JOB's assurance profile, e.g. test_author) works in its own read-only input
store (K1 workspace.ref = the store name), and the adapter enforces it. The run's profile comes from committed state:
the run's `profile`, else D's assurance table for a VERIFICATION_JOB, else the task's role. `workspace=` replaces the
whole port.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading
from functools import partial
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.adapters import middleware
from asmh.adapters.conformance import PROBE_MAX_AGE, ProbeLedger, run_suite
from asmh.adapters.sdk import rfc3339
from asmh.adapters.container.sandbox import ContainerSandboxBackend
from asmh.adapters.container.stores import PRIMARY_STORE, expected_workspace
from asmh.adapters.runflow import (ROUTE_RECORD, chain_started, record_context_strategy, record_model_provenance, record_run_context,
                                   routing_gate, run_checkpointer)
from asmh.adapters.workspaces import container_confinement_of, k1_workspace_of, run_profile
from asmh.adapters.experiments import PROFILE as EXPERIMENT_PROFILE, ExperimentWorkspaces, store_paths
from asmh.adapters.pi.adapter import GUARD_SETTING, IMAGE, PiAdapter
from asmh.adapters.proposal_tool import kinds_for
from asmh.adapters.runflow import RequestBuilder, RunLauncher, RuntimeCatalogue, RuntimeGuards
from asmh.adapters.tools import TOOLS
from asmh.context.api import BundleStore, RunLoopMonitor, TaskContext, optional_settings
from asmh.core.api import thaw
from asmh.core.interfaces import Conflict, PolicyDenied, ValidationError, new_id, record_digest

AUDIENCE = "control_plane_run_api"
BUILD_KINDS = ("IMPLEMENTATION", "REPAIR")      # the tasks C02 records a start tree for (CR-0030)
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


from asmh.context.api import SCAN_WRITER as SCAN_ACTOR      # the only writer of record:context_scan (CP17-05)


def record_context_scan(engine: Any, run: Mapping[str, Any], scan: Mapping[str, Any]) -> Any:
    """Checkpoint 15 C4: the protected-input scan a run's context passed, as durable run evidence
    (record:context_scan <run id>: inventory count + digest per source, the protected store's suite digest, the
    declaration version it was bound to). A later context of the same run (resume) adds a version."""
    rid = str(run.get("id") or run.get("run_id") or "")
    pid = str(scan.get("project_id") or run.get("project_id") or "")
    if not rid or not pid:
        raise PolicyDenied("a context scan is recorded only for a run of a project (C4)")
    data = {"run_id": rid, "inventory": dict(scan.get("inventory") or {}), "binding": dict(scan.get("binding") or {})}
    with engine.store.read() as u:
        p = u.projections.get("record:context_scan", rid)
    if p is not None and {k: v for k, v in thaw(p.data).items() if k != "project_id"} == data:
        return p
    return engine.put_record("context_scan", rid, data, project_id=pid, actor=SCAN_ACTOR,
                             idempotency_key="scan:" + record_digest(data)[7:39],
                             expected_version=0 if p is None else p.version)


def context_model_port(model: Callable[[Mapping[str, Any]], Any], profiles: Any,
                       profile_document: Mapping[str, Any]) -> Callable[[Mapping[str, Any]], tuple[Any, Any]]:
    """TaskContext's `model_of` (cp22 F-runtime-07; FR-MR-04, S1.6.8): the routed model with the profile it is pinned
    to in the model-profile store (the one RoutedModels checked), so the bundle is built against that model's data-
    class permissions. Without a profile store (a fixed model port) the bind-time profile document is the profile. A
    routed profile the store does not hold is refused (fail closed), never replaced by another model's document."""
    def model_of(task: Mapping[str, Any]) -> tuple[Any, Any]:
        routed, ref = model(task)
        if profiles is None:
            return routed, profile_document
        doc = profiles(ref) if ref else None
        if doc is None:
            raise ValidationError(f"the routed model's profile {ref!r} is not in the model-profile store: no context "
                                  "bundle is built (fail closed)")
        return routed, doc
    return model_of


def _route_params(store: Any, request: Mapping[str, Any]) -> Mapping[str, Any]:
    """The parameters of the route this run was recorded to start on (routing_gate: before the start; none without a table)."""
    with store.read() as u:
        rec = u.projections.get(f"record:{ROUTE_RECORD}", request["run_id"])
    return thaw(rec.data).get("params") or {} if rec is not None else {}


def _delivered_reports():
    """D's reader of the defect reports delivered to a task (ws-d-cp31, asmh.verify.api.delivered_reports). Absent on
    a branch without D's failure route: then no task has delivered reports, and none are shown."""
    from asmh.verify import api as verify_api
    return getattr(verify_api, "delivered_reports", None)


def _profile_pricing(profiles: Any) -> Callable[[str], tuple[float, float, float, float] | None]:
    """Collector pricing (USD per million tokens: input, output, cache read, cache write) of a model, from the routed
    model's profile in the model-profile store (C05.2), as the usage records price it; unknown: None."""
    def pricing(model_id: str):
        found = profiles.for_model(model_id) if profiles is not None else None
        p = (found[1].get("pricing") if found else None) or {}
        keys = ("input_per_mtok", "output_per_mtok", "cached_input_per_mtok", "cache_write_per_mtok")
        if not all(isinstance(p.get(k), (int, float)) and not isinstance(p.get(k), bool) for k in keys):
            return None
        return tuple(float(p[k]) for k in keys)
    return pricing


class PiTrial:
    def __init__(self, *, root: Path, model_profiles: Sequence[str], image: str = IMAGE, canaries: Sequence[str] = (),
                 run_timeout_s: int = 1800, clock: Callable[[], datetime] | None = None, probe: bool = True,
                 require_qualification: bool = True, runtime: Any = None,
                 sandbox_backend: Callable[..., Any] | None = None, evaluation: bool = False,
                 context_config: Mapping[str, Any] | None = None):
        """`runtime`: the launcher the adapter starts its sandbox with (compat = local container, or B's
        asmh.security.agent_vm.MicrovmRuntime). `sandbox_backend(adapter, workspace_ref_of=)`: B's SandboxManager
        backend (default ContainerSandboxBackend). `evaluation=True` (CP15-01): an evaluation trial's agent runs must
        run in a microVM, so a container runtime or ContainerSandboxBackend is refused, and qualification is required."""
        if evaluation:
            kind = getattr(runtime, "KIND", "container") if runtime is not None else "container"
            if kind != "microvm":
                raise PolicyDenied(f"an evaluation trial's agent runs need a microVM runtime, not {kind!r} (CP15-01)")
            if sandbox_backend is None or sandbox_backend is ContainerSandboxBackend:
                raise PolicyDenied("an evaluation trial never uses ContainerSandboxBackend (CP15-01)")
            if not require_qualification:
                raise PolicyDenied("an evaluation trial always requires a current runtime qualification (C1)")
        self.evaluation = evaluation
        self.sandbox_backend = sandbox_backend or ContainerSandboxBackend
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        # cp22 F-runtime-05: bundles are kept under the trial root, so a RESTART from a durable RUN checkpoint
        # still finds its context bundle after a control-plane process restart
        self.bundles = BundleStore(directory=self.root / "context-bundles")
        self._manifests: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._checkout_lock = threading.RLock()         # one task checkout at a time (checkpoint 29)
        self._increment_ports: dict[tuple[str, bool], Any] = {}       # (project id, view) -> IncrementWorkspaces
        self._opened: set[str] = set()                   # increment work trees made writable for the run's user
        self.cp: Any = None
        self.experiments: ExperimentWorkspaces | None = None
        self.adapter = PiAdapter(workspace_root=self.root, model_profiles=list(model_profiles),
                                 bundle_resolver=self.bundles.resolve, endpoints=None, token_for=self._token,
                                 manifest_resolver=self._manifest_of, model_gateway_for=self._gateway,
                                 image=image, canaries=canaries, run_timeout_s=run_timeout_s, clock=self.clock,
                                 criteria_of=self._criteria_of, runtime=runtime, context_config=context_config)
        if evaluation and self.adapter.isolation != "microvm":
            raise PolicyDenied("an evaluation trial's adapter is not microVM-isolated (CP15-01)")
        self.adapter.profile_of = self._profile_of_request     # CR-0014: the adapter's own start check
        self.probes = ProbeLedger()
        self.probes.attach(self._persist_probe)          # C1: every probe result is kept on disk, append-only
        if probe:                       # real sandbox probes of the image this trial runs (C11.4), never a fixture
            run_suite(self.adapter, self.adapter, self.probes, workdir=self._dir("probes"), now=self.clock())
        # C1 (checkpoint 15): the catalogue itself refuses an unqualified runtime, so T03 (runtime_negotiable), R01
        # (RunLauncher, any driver) and the adapter manager's start/resume all hold the same boundary.
        self.catalogue = RuntimeCatalogue([self.adapter], self.probes, clock=self.clock,
                                          qualification_of=self._qualification_of_decl)
        self.launcher: RunLauncher | None = None
        # C1 (checkpoint 14): no run of the plane starts on this runtime before a complete composed qualification
        self.require_qualification = require_qualification
        self.qualification: dict[str, Any] | None = None
        self._qualifying = False

    def qualify(self, *, policy_hook: Callable[[], tuple[bool, str]], cancel_probe: Callable[[], tuple[bool, str]],
                offered_tools: Callable[[], Sequence[str]], now: Any = None) -> list[Any]:
        """C1: qualify this runtime INSIDE the composed control plane (checkpoint 13), completely (checkpoint 14):
        * every declared capability: the sandbox probes on the image, `policy_hook()` (a real run whose tool call the
          plane's own decider refuses: asked, not run, the model told) and `cancel_probe()` (a real run cancelled by
          R09 -> runtime.cancel -> adapter -> R11);
        * tool behaviour (S1.6.7): the viewer, search and edit guard of the runtime's tools, per language;
        * FR-RT-13: the runtime declares no subagents, and `offered_tools()` (what the composed run actually offered its
          model) is the declared tools plus the proposal tools, so nothing can spawn one.
        The records go to the trial's durable probe ledger (the one T03 negotiates with) and the report to
        runtime-qualification.json. The probe runs launch during qualification; any other run is refused until the
        report is complete (`require_qualification`)."""
        import json as _json
        from asmh.adapters.conformance import run_tool_probes, subagent_problems
        decl = self.adapter.declare()
        at = now or self.clock()
        self._qualifying = True
        try:
            recs = run_suite(self.adapter, self.adapter, self.probes, workdir=self._dir("probes-composed"), now=at,
                             policy_hook=policy_hook, cancel_probe=cancel_probe)
            tools = run_tool_probes(self.adapter, self.adapter, self.probes, workdir=self._dir("probes-tools"), now=at)
            offered = list(offered_tools() or ())
        finally:
            self._qualifying = False
        subs = subagent_problems(decl, offered) if offered else ["no model request of the probe run was observed"]
        caps = {r.capability: r.passed for r in recs}
        complete = (set(caps) == set(decl["capabilities"]) and all(caps.values())
                    and bool(tools) and all(r.passed for r in tools) and not subs)
        report = {"adapter_digest": decl["adapter"]["digest"], "runtime": dict(decl["runtime"]), "at": rfc3339(at),
                  "capabilities": {r.capability: {"passed": r.passed, "probe_id": r.probe_id, "detail": r.detail[:500]}
                                   for r in recs},
                  "tool_behaviour": {r.capability: {"passed": r.passed, "probe_id": r.probe_id} for r in tools},
                  "subagents": {"declared": decl.get("subagents"), "offered_tools": offered, "problems": subs},
                  "complete": complete}
        (self.root / "runtime-qualification.json").write_text(_json.dumps(report, indent=1, sort_keys=True))
        self.qualification = report
        return recs + tools

    def qualification_problem(self) -> str | None:
        """Why no run may start on this runtime now, or None (C1, checkpoint 14)."""
        if not self.require_qualification or self._qualifying:
            return None
        q, decl = self.qualification, self.adapter.declare()
        if q is None:
            return "the runtime has not been qualified in this composition (PiTrial.qualify)"
        if not q["complete"]:
            return f"the runtime's composed qualification is incomplete: {q}"[:1000]
        if (q["adapter_digest"], q["runtime"]) != (decl["adapter"]["digest"], dict(decl["runtime"])):
            return "the qualification is for another adapter or runtime version"
        if self.clock() - datetime.fromisoformat(q["at"].replace("Z", "+00:00")) > PROBE_MAX_AGE:
            return "the composed qualification is older than 7 days"
        return None

    def _qualification_of_decl(self, decl: Mapping[str, Any]) -> str | None:
        if decl.get("adapter", {}).get("digest") != self.adapter.declare()["adapter"]["digest"]:
            return "not this trial's qualified adapter"
        return self.qualification_problem()

    def _require_qualified(self) -> None:
        why = self.qualification_problem()
        if why:
            raise PolicyDenied(f"no run starts on {self.adapter.declare()['runtime']['name']}: {why} (C1, FR-RT-02)")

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
             policy: Any = None, policy_bundle: Callable[[str], Any],
             model: Callable[[Mapping[str, Any]], tuple] | None = None,
             profile_document: Mapping[str, Any], gateway_allows: Callable[[str], bool],
             state_dirs: Sequence[str], pipeline: Any = None, telemetry: Any = None, loop_monitor: Any = None,
             credentials: Callable[[Mapping[str, Any]], str] | None = None,
             tools: Callable[[Mapping[str, Any]], Sequence[str]] | None = None,
             workspace: Callable[[Mapping[str, Any]], Mapping[str, str]] | None = None,
             repo_of: Callable[[str], Any] | None = None,
             protected_of: Callable[[str], Sequence[Any]] | None = None,
             qa_reference_of: Callable[[str], Sequence[Any]] | None = None,
             grader_material_of: Callable[[str], Sequence[Any]] | None = None,
             usage: Callable[[str, Sequence[Any]], Any] | None = None,
             profiles: Any = None,
             verification_environment: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
             test_environment: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
             launch_configuration: bool = False, candidate_disk: bool = False,
             routing: Mapping[str, Any] | None = None) -> "PiTrial":
        """`routing` (S1.6.5, FR-MR-01/03): {"table", "data_classes_of", "accepted", "reports", "verify_report"}
        and optional "served(provider, model_id)"; a table by workload class (phase 7) also takes "class_report". The run path's `model` port is then asmh.router.api.RoutedModels
        over the table (checked against `profiles` and the gateway's served models), and every start passes
        runflow.routing_gate first: an unreported routing change refuses the start, and each run's route decision is
        recorded. `model=` and `routing=` are exclusive; one is required."""
        from asmh.security.api import sandbox_plan
        route_started = None
        if (model is None) == (routing is None):
            raise ValidationError("PiTrial.bind takes exactly one of model= (a fixed model port) and routing= "
                                  "(the routing table, S1.6.5)")
        if routing is None and self.evaluation:
            raise PolicyDenied("an evaluation trial routes every model call through the routing table (S1.6.5, "
                               "FR-MR-01/03): bind routing=, never a fixed model=")
        if routing is not None:
            from asmh.router.api import BY_WORKLOAD_CLASS, RoutedModels, WorkloadModels, diagnosed
            models: Any = RoutedModels
            if routing["table"].get("by") == BY_WORKLOAD_CLASS:                         # S7.2.1 (FR-MR-05)
                if cp.engine.enabled_phase < 7 or "class_report" not in routing or cp.ai_governance is None:
                    raise PolicyDenied("routing by workload class is for phase 7, with the class report (routing key class_report) and "
                                       "a plane that keeps the model inventory (ai_governance)")
                models = partial(WorkloadModels, class_report=routing["class_report"], usable=cp.model_unusable,
                                 allow_scripted=routing.get("scripted") is True and not self.evaluation)
            routed = models(routing["table"], data_classes_of=routing["data_classes_of"], profiles=profiles,
                                  served=routing.get("served"), organisation=getattr(cp, "organisations", None),
                                  # S5.1.2 (FR-MR-02): the controller's diagnoses decide, and the features negotiation will ask for
                                  **({"failures_of": diagnosed(cp.store),
                                      "needs_of": lambda task: list(task.get("required_model_features") or ())}
                                     if cp.engine.enabled_phase >= 5 else {}))
            unknown = {c["model_profile"]["ref"] for e in routed.table["entries"].values() for c in (e, *e.get("alternatives", ()))} \
                - set(self.adapter.declare()["model_profiles"])
            if unknown and routed.failures_of is not None:       # an escalated run would be refused by the runtime, every time
                raise ValidationError(f"the routing table names model profiles the runtime does not declare: {sorted(unknown)}")
            model = routed
            route_started = routing_gate(cp.engine, routed, accepted=routing.get("accepted"),
                                         reports=routing["reports"], verify_report=routing["verify_report"])
        self.routed = model if routing is not None else None
        self.cp, self.run_identity, self.gateway_for = cp, run_identity, model_gateway_for
        if cp.engine.enabled_phase >= 5:             # S5.1.1: how this runtime keeps the builders apart; without it one builder works at a time
            cp.worker_isolation = cp.parallel.isolation_of(self)
        self.adapter.task_of = lambda run_id: self._task_of_run(run_id)[0]
        # C6: what answers each run's model calls is recorded from the composed gateway before the run starts
        self.adapter.on_model_provenance = lambda rid, prov: record_model_provenance(cp.engine, rid, prov)
        # S1.8.2: the context strategy each run was started with, recorded before it starts
        self.adapter.on_context_strategy = lambda rid, rec: record_context_strategy(cp.engine, rid, rec)
        # S5.1.5 (FR-CX-04): the optional strategies the configuration switches on; one this plane cannot have is refused here
        self.adapter.phase = cp.engine.enabled_phase
        optional = optional_settings(self.adapter.context_config, guard=self.adapter.context_config.get(GUARD_SETTING) is True,
                                     phase=self.adapter.phase)
        # S1.14.4: one usage record per answered model call, priced from the model-profile store (C05.2)
        # S1.6.8: `profiles` is the model-profile store (C05.2, asmh.router.api.ModelProfiles); negotiation checks the
        # routed model's normalised features against it, and usage records are priced from it by default
        if usage is None and profiles is not None:
            from asmh.api.api import RunUsageRecorder
            usage = RunUsageRecorder(cp.engine, profiles)
        if usage is not None:
            self.adapter.on_model_calls = usage
        if policy is None:                    # B's real decider, its floor confined by this runtime's write roots
            policy = cp.run_permissions(confinement_of=self.confinement_of)
        # S1.8.3 on the production path (A's cold review 4 worker: no production code passed loop_monitor=, so no
        # run's permission path had the control plane's loop detection and no trajectory was recorded for D's
        # MonitorEnforcer audit). Composed by default; its T07 checkpoint is this trial's run checkpoint port (bound
        # below). `loop_monitor=False` is the only way to leave it out (a test that measures the bare decider).
        if loop_monitor is None:
            loop_monitor = RunLoopMonitor(cp.engine, checkpoint=lambda run_id: self.checkpoint(run_id))
        self.loop_monitor = loop_monitor or None
        # checkpoint 24 round 2 (FR-RT-09, NFR-OB-01, NFR-PF-02 "every run in the eval suite has a complete trace"):
        # the S1.14.2 collector is composed by default on the run endpoints' telemetry hook, priced from the
        # model-profile store (no profile: the span's cost is None and the completeness check reports it). Before,
        # no production path passed telemetry=, so the eval suite's runs had no trace at all.
        # `telemetry=False` is the only way to leave it out.
        if telemetry is None:
            from asmh.api.api import Collector
            # priced by the model the host routed the run to (the adapter's launch provenance), not by the model
            # name the provider's answer reports
            telemetry = Collector(pricing=_profile_pricing(profiles),
                                  model_of=lambda run_id: (self.adapter.provenance.get(run_id) or {}).get("model_id"))
        self.telemetry = telemetry or None
        self.b2 = cp.run_endpoints(policy=policy, policy_bundle=policy_bundle, run_identity=run_identity,
                                   telemetry=self.telemetry, pipeline=pipeline, loop_monitor=self.loop_monitor)
        self.adapter.endpoints = self.b2
        research = getattr(cp, "phase2_research", None)       # S2.3.1 (FR-RS-04): research runs fetch through the broker
        if research is not None:
            self.adapter.source_fetch, self.adapter.source_hosts = research.fetch, research.source_hosts
            research.output_of = self.output_of                                  # S2.7.3: the report body the audit reads
            self.experiments = research.experiments = ExperimentWorkspaces(     # S2.6.1: the experiment's stores and replay
                cp.engine, self.adapter, root=self.root, repo_of=repo_of, datasets_of=research.s.datasets)
        # only kinds the bound pipeline commits are offered (run, prompt and context); no pipeline commits nothing
        committers = getattr(pipeline, "committers", None)
        composed = frozenset(committers or ()) if pipeline is not None else frozenset()
        self.adapter.composed_kinds = lambda: composed
        self.adapter.sandbox_plan = lambda run_id: sandbox_plan(cp.engine, run_id)
        # checkpoint 29 (CP26-05 remainder, CR-0030, S1.17.8): the default port gives a build task of an integrated
        # project its own checkout of the verified baseline (_task_workspace); before, every task of a project shared
        # one clone, so a dependant was handed another task's candidate and uncommitted files, never the merge tree
        self._workspace = workspace or self._task_workspace
        self._repo_of = repo_of          # project id -> the project's (bare) repository; the workspace is its clone
        import inspect
        # CR-0014: B's manager checks the K1 workspace independently, and that no test-author mount reaches a
        # project workspace. A plane whose cp.sandboxes predates those ports gets them set on the manager B built.
        # Checkpoint 29: the task checkouts under <root>/inc are candidate roots too.
        wanted = {"workspace_of": self.workspace_of,
                  "candidate_roots": (str(self.root / "projects"), str(self.root / "inc"), str(self.root / "scratch"))}
        params = inspect.signature(cp.sandboxes).parameters
        extra = {k: v for k, v in wanted.items() if k in params}
        backend = self.sandbox_backend(self.adapter, workspace_ref_of=self._ref_of_run)
        if self.evaluation and isinstance(backend, ContainerSandboxBackend):
            raise PolicyDenied("an evaluation trial never uses ContainerSandboxBackend (CP15-01)")
        sandbox = cp.sandboxes(backend,
                               state_dirs=tuple(state_dirs), mount_plan_check=mount_plan_check, **extra)
        for k, v in wanted.items():
            if k not in extra and hasattr(sandbox, k):
                setattr(sandbox, k, v)
        if protected_of is None:           # C4: the plane's protected-input inventory; every source required
            from asmh.context.api import plane_protected_of
            from asmh.verify.api import CONTROLLER
            protected_of = plane_protected_of(cp.store, getattr(cp, "protected_store_of", None), CONTROLLER,
                                              qa_reference_of=qa_reference_of, grader_material_of=grader_material_of,
                                              require_declaration=self.evaluation)
        elif self.evaluation:
            raise PolicyDenied("an evaluation trial scans contexts with the plane's own protected inventory (C4)")
        # run 20: Pi's maxTokens/contextWindow are the run's pinned profile's: from the profile store when one is
        # composed, else the profile document. Without both limits the start is refused (never a guessed limit).
        self.adapter.model_profile_of = lambda req: (
            profiles(req.get("model_profile")) if profiles is not None and req.get("model_profile") else
            None if profiles is not None else profile_document)
        self.adapter.route_params_of = lambda req: _route_params(cp.store, req)     # RUN-04: the pinned route's effort
        self.context = TaskContext(cp.store, deployed_phase=cp.deployed_phase, bundles=self.bundles, model_of=context_model_port(model, profiles, profile_document),
                                   gateway_allows=gateway_allows, proposal_kinds_of=lambda role, kind: kinds_for(role, kind, composed, phase=cp.engine.enabled_phase),
                                   protected_of=protected_of,      # C4: D's protected bodies, reference criteria
                                   scan_evidence=lambda run, scan: record_context_scan(cp.engine, run, scan),
                                   policies_served=self.catalogue.served_policies,   # run 14: what T03 can lease
                                   delivered_reports=_delivered_reports(),          # run 19: D's defect reports
                                   verification_environment=verification_environment,   # run 24: how D runs it
                                   test_environment=test_environment,               # run 25: how D runs a test
                                   launch_configuration=launch_configuration,       # CR-0020, once D composes it
                                   candidate_disk=candidate_disk,                   # CR-0022, once D composes it
                                   claim_check_items=getattr(getattr(cp, "phase2_research", None),   # phase 2 (C09.5)
                                                             "claim_check_items", None),
                                   research_findings=getattr(getattr(cp, "phase2_research", None), "findings", None),
                                   source_texts=getattr(getattr(cp, "design_compiler", None),        # phase 2 (C10.2)
                                                        "source_texts", None),
                                   baseline_index=getattr(cp, "baseline_index", None),        # phase 2 (C08)
                                   hints_version=optional.get("hints_version"),               # phase 5 (S5.1.5): off unless configured
                                   memory_entries=getattr(getattr(cp, "late", None), "memory_entries", None),       # phase 3 (S3.3.1)
                                   approved_stack=getattr(getattr(cp, "late", None), "stack_text", None),           # phase 3 (S3.2.2)
                                   notices=getattr(cp, "coordination", None))                 # phase 5 (S5.4.3, CR-0150)
        builder = RequestBuilder(cp.store, context=self.context, tools=tools or (lambda t: list(TOOLS)),
                                 middleware=self._middleware_ref, credentials=credentials or (lambda r: "trial-runtime"),
                                 policy_bundle=lambda r: policy_bundle(r.get("id", "")), model=model,
                                 workspace=self._workspace, clock=self.clock,
                                 checkpoint_context=self.bundles.find, organisation=getattr(cp, "organisations", None),
                                 started=chain_started(route_started, record_run_context(cp.engine)))
        self.request_builder = builder
        # batch 22: a control-plane suspension (consultation T07) first checkpoints the run (checkpoint_current)
        self.checkpoint = run_checkpointer(cp.engine, cp.checkpoints.write, workspace_path_of=self.run_workspace_path,
                                           workspace_mode_of=lambda rid: self.workspace_of(rid).get("mode"))
        reqs = getattr(cp, "requirements", None)
        if reqs is not None and getattr(reqs, "checkpoint", None) is None:     # until A composes the port
            reqs.checkpoint = self.checkpoint
        cp.run_checkpoint = self.checkpoint     # A's plane port (BudgetControl checkpoints before T07, ws-a-cp18i)
        if getattr(cp, "run_work_tree_of", None) is None:
            # checkpoint 23: the plane locates a run's work tree (C02.checkpoints tag_last_good records a build run's
            # verified candidate from it when no RUN checkpoint was taken while the run was RUNNING)
            cp.run_work_tree_of = self.run_workspace_path
        path_extra = {}
        if profiles is not None:
            if "profiles" not in inspect.signature(cp.runtime_path).parameters:
                raise PolicyDenied("this control plane's runtime_path takes no model-profile store (S1.6.8): "
                                   "compose A's runtime_path(profiles=) first")
            path_extra["profiles"] = profiles
        self.sandbox = sandbox
        if getattr(cp, "run_sandbox", False) is None:
            cp.run_sandbox = sandbox    # checkpoint 24 round 2 (FR-RT-06): the plane's cancel timeout destroys through it
        self.manager = cp.runtime_path(adapters=self.catalogue.adapters, probes=self.probes, sandbox=sandbox,
                                       request_builder=builder, **path_extra)
        # C1: start/resume refuse an unqualified runtime at the manager (set here until A's runtime_path takes it)
        self.manager.qualification_of = lambda adapter: self._qualification_of_decl(adapter.declare())
        self.launcher = RunLauncher(cp.engine, self.catalogue, routed=self.routed)
        launch = self.launcher.launch

        def qualified_launch(run_id: str, *a: Any, **kw: Any) -> Any:      # C1: every R01 of this trial
            self._require_qualified()
            return launch(run_id, *a, **kw)
        self.launcher.launch = qualified_launch
        return self

    # ------------------------------------------------------------------------------------------------ the driver port
    def launch_all(self, project_id: str) -> list[str]:
        """R01 for every REQUESTED run of the project (local negotiation), then the outbox starts the containers.
        Returns the launched run ids; the runs then work asynchronously (the driver waits on live runs)."""
        if self.launcher is None:
            raise Conflict("PiTrial.bind(cp, ...) has not been called")
        self._require_qualified()
        runs = self.launcher.launch_all(project_id)
        if runs:
            self.cp.dispatcher.drain()
        return runs

    def live(self) -> list[str]:
        return [rid for rid in list(self.adapter._runs) if self.adapter.alive(rid)]

    def close(self, *, stopped: bool = False) -> None:
        """End every sandbox. ``stopped``: the trial was stopped by a signal, so no guest gets time to finish its own exit."""
        from asmh.security.api import TRIAL_STOPPED
        left: list[Exception] = []
        for rid in list(self.adapter._runs):
            try:
                self.adapter.destroy(rid, reason=TRIAL_STOPPED if stopped else "trial ended")
            except Exception as exc:                     # one sandbox that does not end keeps no other one alive
                left.append(exc)
        if left:
            raise left[0]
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
            if self.profile_of_task(task, run) == EXPERIMENT_PROFILE:        # S2.6.1: and the experiment's other stores
                if self.experiments is None:
                    raise PolicyDenied(f"task {task.get('id')}: no research plane is composed for an experiment run")
                with self._checkout_lock:
                    self.experiments.prepare(task)
            return want
        mode = want["mode"]
        pid = task["project_id"]
        ws = self.root / "projects" / pid
        with self._lock:
            if not (ws / ".git").is_dir():
                # FR-13-5: made aside and renamed when it is complete; one left by a process that ended is ours by name, no run ever saw it
                made = ws.parent / f".staging-{pid}"
                if made.exists():
                    shutil.rmtree(made)
                repo = self._repo_of(pid) if self._repo_of is not None else None
                if repo is not None:              # a clone of the project's repository (its default branch)
                    ws.parent.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["git", "clone", "-q", str(repo), str(made)], check=True, capture_output=True)
                else:
                    made.mkdir(parents=True)
                    g = ["git", "-C", str(made), "-c", "user.name=asmh-trial", "-c", "user.email=trial@asmh.invalid"]
                    subprocess.run(["git", "init", "-q", str(made)], check=True)
                    subprocess.run(g + ["commit", "-q", "--allow-empty", "-m", "project workspace"], check=True)
                subprocess.run(["chmod", "-R", "a+rwX", str(made)], check=True)
                os.rename(made, ws)
        return {"ref": f"projects/{pid}", "mode": mode}

    def verified_starts(self, project_id: str) -> bool:
        """Whether a build task of the project starts in its own checkout of the verified baseline: always in an
        evaluation trial, else when the project's merges go through an integration controller (ControlPlane.integrates:
        the plane composes it, or the event log already holds the project's merge requests or verified baselines,
        checkpoint 30). Composition and committed records, never task or agent data."""
        if self.evaluation:
            return True
        integrates = getattr(self.cp, "integrates", None)
        return bool(callable(integrates) and integrates(project_id))

    def _increments(self, project_id: str, view: bool = False) -> Any:
        """The project's IncrementWorkspaces (C's RequestBuilder workspace port over A's increment_workspace, or, for a
        task that only reads the product, over its baseline_view)."""
        key = (project_id, view)
        inc = self._increment_ports.get(key)
        if inc is not None:
            return inc
        repo = self._repo_of(project_id) if self._repo_of is not None else None
        make = getattr(self.cp, "increment_workspaces", None)
        if repo is None or not callable(make):
            raise PolicyDenied(f"project {project_id}: no project repository or no increment workspace port composed: "
                               "a build task gets no checkout of the verified baseline (fail closed)")
        inc = make(repo=repo, root=self.root, **({"view": True} if view else {}))
        self._increment_ports[key] = inc
        return inc

    def _reads_baseline(self, task: Mapping[str, Any], shared: Mapping[str, str]) -> bool:
        """CORE2-02: whether a task that builds nothing reads the product from its own checkout of the latest verified
        baseline: its profile mounts the workspace read-only and something was merged (or its checkout is recorded). The
        shared clone is made at the project's first run and never moves: a planner of a repair or of a change read an
        empty tree there."""
        if shared["mode"] != "ro" or shared["ref"] != f"projects/{task['project_id']}" or self._repo_of is None:
            return False
        merged = getattr(self.cp, "merged_baseline", None)
        return callable(merged) and (self._increment_record(task.get("id")) is not None or merged(task["project_id"]))

    def _increment_record(self, task_id: Any) -> Mapping[str, Any] | None:
        from asmh.adapters.workspaces import increment_record
        if not isinstance(task_id, str) or self.cp is None:
            return None
        return increment_record(self.cp.engine, task_id)

    def _task_workspace(self, task: Mapping[str, Any]) -> dict[str, str]:
        """The trial's RequestBuilder workspace port (checkpoint 29, CP26-05 remainder; CR-0030, CR-0026 addendum,
        S1.17.8). A build task (IMPLEMENTATION, REPAIR) whose project starts from verified baselines
        (`verified_starts`), or that already has its checkout recorded, gets ITS OWN checkout `inc/<task id>` of the
        project's latest record:verified_baseline (IncrementWorkspaces: written once by the integration controller, its
        evidence re-verified against B's store, the merge commit checked out fresh with the integration-verified
        tree; reused only while it descends from the recorded commit). Before the first verified merge, baseline 0 is
        recorded by the integration controller from the owner's GRANTED, current DISCOVERY approval
        (ControlPlane.intake_baseline_due, CR-0010 item 2). No current baseline, a forged record, a planted path:
        refused, never the shared project tree. Every other task: the project workspace (_project_workspace), or, once
        something was merged, its own read-only checkout of the latest verified baseline (_reads_baseline)."""
        pid, tid = task["project_id"], task.get("id")
        view = task.get("kind") not in BUILD_KINDS
        if view:
            shared = self._project_workspace(task)
            if not self._reads_baseline(task, shared):
                return shared
        elif not self.verified_starts(pid) and self._increment_record(tid) is None:
            # a development project that never integrated (no controller composed and none of its merge requests or
            # verified baselines in the log: ControlPlane.integrates): no verified baseline exists. Checkpoint 30: an
            # integrated project never comes here, also on a plane started again before its controller is composed
            return self._project_workspace(task)
        with self._checkout_lock:
            inc = self._increments(pid, view)
            if not view and self._increment_record(tid) is None:
                due = getattr(self.cp, "intake_baseline_due", None)
                if callable(due):
                    due(pid)
            got = dict(inc(task))
            path = self.root / got["ref"]
            if got["ref"] not in self._opened and (path / ".git").is_dir() and not path.is_symlink():
                # the run's user in the sandbox writes the tree, as the project workspace (_project_workspace)
                subprocess.run(["chmod", "-R", "a+rwX", str(path)], check=True)
                self._opened.add(got["ref"])
        return got

    def task_workspace_path(self, task_id: str) -> Path | None:
        """Host path of a task's work tree WITHOUT making one: its recorded checkout `<root>/inc/<task id>`, else (a
        task that does not work in a checkout of its own) its project's workspace; None while it has none. The
        integration side fetches a build task's candidate commit from here (`git fetch <this path> <commit>`)."""
        rec = self._increment_record(task_id)
        if rec is not None:
            path = self.root / str(rec.get("ref"))
            return path if (path / ".git").is_dir() and not path.is_symlink() else None
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
        if t is None:
            return None
        if t.data.get("kind") in BUILD_KINDS and self.verified_starts(t.data.get("project_id")):
            return None                                   # its checkout is made at its start, not here
        ws = self.workspace_path(t.data.get("project_id"))
        return ws if (ws / ".git").is_dir() else None

    def workspace_path(self, project_id: str) -> Path:
        """Host path of the project's shared run workspace (with `repo_of`, a clone of the project repository). The
        sandbox has no network and no mount of the project repository, so a run never pushes: the integration side
        fetches a candidate commit from the task's work tree (`task_workspace_path`; a build task that starts from
        verified baselines never works here)."""
        return self.root / "projects" / project_id

    def run_workspace_path(self, run_id: str) -> Path | None:
        """Host path of a run's work tree (the adapter mounts <root>/<ref>), or None when the run has none to
        checkpoint: a store-profile run (CR-0014: its working directory is a read-only input store, not a Git tree)
        or a ref that is not a Git work tree under this trial's root."""
        tid, task = self._task_of_run(run_id)
        with self.cp.store.read() as u:
            run = dict(u.projections.get("execution_run", run_id).data)
        if self.profile_of_task(task, run) == EXPERIMENT_PROFILE:
            path = store_paths(self.root.resolve(), tid)["scratch_workspace"]
            return path if (path / ".git").exists() else None
        ws = self.workspace_of(run_id)
        ref = ws.get("ref") or ""
        if ref in set(PRIMARY_STORE.values()):
            return None
        path = (self.root / ref).resolve()
        if not path.is_relative_to(self.root.resolve()) or not (path / ".git").exists():
            return None
        return path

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


__all__ = ["AUDIENCE", "BUILD_KINDS", "PiTrial"]
