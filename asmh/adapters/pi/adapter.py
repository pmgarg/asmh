"""Pi runtime adapter, the first runtime adapter (S1.6.2, S1.16.7; OD-1 default Pi; FR-RT-11, FR-RT-12, FR-RT-16,
FR-AD-03; LLD C11.2, C11.6).

A ContainerAdapter whose container runs Pi under the in-sandbox shim (asmh/adapters/pi/runtime.py):

* sandbox: `--network none`, read-only root, all capabilities dropped, non-root user; the workspace and context
  bundle are the only data mounts; the asmh source is mounted read-only so the shim, tools and Pi extension that run
  are exactly the files hashed into the adapter digest;
* two per-run Unix sockets are the only channels out: control.sock serves the B2 run endpoints (`RunEndpoints`) and
  model.sock serves the run's model gateway, built by the control plane for the run (`model_gateway_for`, normally
  B's RoutedGateway with run_budget=BudgetControl): every model call is reserved against the run and project budget
  before it is forwarded, refused with 429 and the task suspended when the budget is exhausted, and settled from the
  reported usage (asmh/adapters/pi/model_channel.py). There is no other model path;
* the run token for B2 is written to a per-run config file readable only through the run directory mount;
* a research run may also ask for web sources (`fetch_source`): the request goes over control.sock to the control
  plane's research broker (`source_fetch`, set by the composition), which alone decides and fetches (FR-RS-04);
* Pi gets only the five harness tools, and `propose` when the run may submit a kind (six at most, FR-RT-12; a run with
  `fetch_source` gets it in place of `edit`); the middleware manifest named in the start request must pass SR-22 or the
  start is refused (MIDDLEWARE_MANIFEST_REJECTED).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import threading
from pathlib import Path
from typing import Any, Callable, Collection, Mapping, Sequence

from asmh.adapters import middleware
from asmh.adapters.container import compat
from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.experiments import PROFILE as EXPERIMENT_PROFILE, WORKDIR
from asmh.adapters.container.stores import STORE_FILE, STORE_MOUNT, store_of
from asmh.adapters.endpoints import RunEndpoints
from asmh.adapters.pi.model_channel import serve_model_channel
from asmh.adapters.pi.channel import KEY_HEADER, TOKEN_HEADER, serve_json
from asmh.adapters.sdk import LaunchRefused
from asmh.adapters.tools import TOOLS, admit_tools
from asmh.context.api import select_strategy
from asmh.adapters.source_tool import FETCH_SOURCE
from asmh.adapters.proposal_tool import TOOL_NAMES as PROPOSAL_TOOLS, proposal_config
from asmh.core.api import RUNTIME_PHASE, workdirs
from asmh.core.interfaces import PolicyDenied, Unavailable, ValidationError, bytes_digest, record_digest

IMAGE = "asmh-pi-runtime:dev"
PI_VERSION = "0.73.1"
SRC = Path(__file__).resolve().parents[2]                     # the asmh package directory
# all of asmh.adapters and asmh.context that the runtime runs: a change ends its qualification (tests/dev/test_pi_code_digest.py)
CODE_FILES = ("adapters/pi/runtime.py", "adapters/pi/channel.py", "adapters/pi/asmh_extension.ts",
              "adapters/pi/adapter.py", "adapters/tools.py", "adapters/proposal_tool.py", "adapters/shim.py", "adapters/sdk.py",
              "adapters/middleware.py", "adapters/contracts/middleware-baseline.yaml", "context/loop.py",
              "context/bundle.py", "adapters/container/stores.py", "adapters/source_tool.py", "adapters/pi/model_channel.py",
              "context/run_context.py", "context/strategy.py", "context/optional_strategies.py", "context/repository_files.py",
              "core/proposal_kinds.py", "core/overlays/CR-0150.k1-coordination-notice.json")
HOOKS = [{"hook": h, "native_event": n, "mode": "BLOCKING", "may_mutate": m} for h, n, m in (
    ("before_context_build", "control_plane.bundle", True), ("before_model_call", "gateway.request", False),
    ("after_model_response", "gateway.response", False), ("before_tool_call", "shim.tool", True),
    ("after_tool_result", "shim.tool_result", True), ("before_checkpoint", "shim.checkpoint", False),
    ("before_completion", "shim.result", False), ("after_verification", "control_plane.verify", False))]


def code_digest() -> str:
    h = hashlib.sha256()
    for rel in CODE_FILES:
        h.update(rel.encode() + b"\0" + (SRC / rel).read_bytes())
    return "sha256:" + h.hexdigest()


def workdir_of(request: Mapping[str, Any]) -> str:
    """The run's working directory in the container: /workspace, or its own input store's mount (CR-0014)."""
    store = store_of(str((request.get("workspace") or {}).get("ref", "")))
    return STORE_MOUNT[store] if store else "/workspace"


def bundle_at(request: Mapping[str, Any]) -> str:
    store = store_of(str((request.get("workspace") or {}).get("ref", "")))
    return f"{STORE_MOUNT[store]}/{STORE_FILE[store]}" if store else compat.BUNDLE_MOUNT


# FR-RT-12 (owner, 2026-12-24; CR-0049): the most tools an agent run is offered (view, search, edit, write,
# shell, propose).
MAX_RUN_TOOLS = 6


def run_tools(allowlist: Sequence[str], proposals: bool, sources: bool = False) -> list[str]:
    """The tools one run offers its model: the allowed harness tools, plus `propose` when the run may submit a kind.
    A run that may fetch sources (research: its workspace is read-only) gets `fetch_source` in place of `edit`.
    More than MAX_RUN_TOOLS refuses the launch (fail closed, FR-RT-12)."""
    tools = [t for t in TOOLS if t in allowlist and not (sources and t == "edit")]
    tools += (list(PROPOSAL_TOOLS) if proposals else []) + ([FETCH_SOURCE] if sources else [])
    if len(tools) > MAX_RUN_TOOLS:
        raise LaunchRefused(f"TOOL_LIMIT_EXCEEDED: {len(tools)} tools {tools} offered, at most {MAX_RUN_TOOLS} "
                            "(FR-RT-12)")
    return tools


def default_prompt(request: Mapping[str, Any], bundle: bytes, *, kinds: Sequence[str] | None = None) -> str:
    data = json.loads(bundle)
    parts = [f"## {ref}\n{text}" for ref, text in data.get("contents", {}).items()]
    role, kind = request.get("role", "builder"), request.get("task_kind", "IMPLEMENTATION")
    if kinds is None:
        kinds = proposal_config(role, kind)["proposal_kinds"] if role and kind else []
    ask = ("" if not kinds else
           " You change project state only through proposals: call `propose` with `kind` and `schema_only: true` for "
           "the kind's body schema, then `propose` with a body valid against it; read the answer, and fix and resend a REJECTED proposal. Proposal kinds offered: "
           + ", ".join(kinds) + ".")
    tid = request.get("task_id")
    return (f"You are the {role} for one {kind} task{f' ({tid})' if tid else ''}. The task context follows; the same bundle is at "
            f"{bundle_at(request)}. Use only the provided tools.{ask} Stop when the objective is met.\n\n"
            + "\n\n".join(parts))


def model_provenance(gateway: Any, model_id: str | None = None) -> dict[str, Any]:
    """What actually answers a run's model calls (C6, checkpoint 12), read from the run's composed gateway, not from
    any declaration: PROVIDER when B's gateway forwards through PinnedHTTPS to the provider host (a real model), or through the
    broker's service that does so for it (asmh.security.broker_zone), else
    TEST_DOUBLE (a scripted model such as ScriptedAgent or the model double, on another transport). Evidence built
    from a TEST_DOUBLE run is integration evidence about the harness, never evidence about model behaviour."""
    from asmh.security.api import BrokerTransport, PinnedHTTPS
    inner = getattr(gateway, "gateway", None)
    t = getattr(inner, "transport", None)
    route = getattr(gateway, "route", None)
    out: dict[str, Any] = {"route": getattr(route, "name", None), "model_id": model_id}
    if isinstance(t, PinnedHTTPS):
        return {**out, "model_source": "PROVIDER", "upstream": f"{t.host}:{t.port}"}
    if isinstance(t, BrokerTransport) and t.upstream:
        return {**out, "model_source": "PROVIDER", "upstream": t.upstream, "through": "asmh-broker"}
    return {**out, "model_source": "TEST_DOUBLE",
            "transport": getattr(t, "__qualname__", None) or type(t).__qualname__}


# S1.8.2 (FR-CX-02): the strategies the Pi runtime can apply to its own session. `continue`: Pi's auto-compaction off
# (the session grows; an overflow fails the run). `compact`: Pi's auto-compaction on (Pi 0.73 summarises older turns
# with the run's own model, through the same gateway and budget; NOT the deterministic C12.2 compaction).
PI_STRATEGIES = {"continue": {"enabled": False}, "compact": {"enabled": True}}
PI_MECHANISM = {"continue": "pi session continued, auto-compaction off",
                "compact": "pi auto-compaction (model-written summary of older turns; not C12.2 deterministic)"}
# The context guard (asmh.context.run_context, C12.2), deferred by the owner on 2026-12-28 (CR-0102) and therefore OFF: only a run whose
# configuration says `"context.guard": True` has it, and with it the archived compaction, `reset` and nested context files. Pi's own
# auto-compaction is off then: it keeps no archive and leaves older turns with their thinking behind a new beginning.
GUARD_SETTING = "context.guard"
GUARD_MECHANISM = {"continue": "the session only grows; a request that is too long fails the run",
                   "compact": "C12.2 staged deterministic compaction on the provider's token count or refusal; history archived",
                   "reset": "C12.2 fresh session from the handoff template at the first threshold; history archived"}
DEFAULT_CONTEXT_CONFIG = {"context.strategy": "compact"}
# request bytes per input token at most (prose and JSON run ~3.5-4.5; escaping adds more): Pi's context window is
# capped at the gateway's max_request_bytes / this, so the run compacts before the gateway refuses the request
GATEWAY_BYTES_PER_TOKEN = 5


def context_strategy(config: Mapping[str, Any], *, model_id: str, task_kind: str, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The run's context strategy: asmh.context.api.select_strategy over the configuration, plus how Pi applies it.
    A strategy the runtime cannot apply refuses the start (never silently replaced)."""
    guard = config.get(GUARD_SETTING, False)
    if not isinstance(guard, bool):
        raise LaunchRefused(f"CONTEXT_STRATEGY_UNSUPPORTED: {GUARD_SETTING} is true or false, not {guard!r}")
    applied = GUARD_MECHANISM if guard else PI_MECHANISM
    try:
        rec = select_strategy(config, model_id=model_id, task_kind=task_kind, phase=phase)
        if rec["strategy"] not in applied:
            raise ValidationError(f"the pi runtime cannot apply context strategy {rec['strategy']!r} without the context guard")
    except ValidationError as e:
        raise LaunchRefused(f"CONTEXT_STRATEGY_UNSUPPORTED: {e} (supported: {sorted(applied)})") from e
    if guard:
        rec = {**{k: v for k, v in rec.items() if k != "digest"}, "guard": True}
        rec["digest"] = record_digest(rec)
    return {**rec, "runtime": "pi", "mechanism": applied[rec["strategy"]],
            "pi_settings": {"compaction": {"enabled": False} if guard else dict(PI_STRATEGIES[rec["strategy"]])}}


def context_config_identity(config: Mapping[str, Any], *, task_kinds: Sequence[str],
                            model_ids: Sequence[str], phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The identity of a PiTrial(context_config=...) setting, for an arm that varies the context strategy (protocol
    F-minus-context-strategy, OI-4): {"config", "digest", "strategies": {"<model>/<kind>": strategy record digest}}.
    Every (model, kind) the arm can run must resolve to a strategy this runtime applies, else the setting is refused
    here (not at a run's start). The adapter digest does not cover context_config, so the arm binds this digest, and
    each run's record:run_context_strategy digest must be the one listed for its model and kind."""
    cfg = json.loads(json.dumps(dict(config)))
    out = {}
    for m in model_ids:
        for k in task_kinds:
            out[f"{m}/{k}"] = context_strategy(cfg, model_id=m, task_kind=k, phase=phase)["digest"]
    return {"config": cfg, "digest": record_digest(cfg), "strategies": out}


class PiAdapter(ContainerAdapter):
    def __init__(self, *, workspace_root: Path, model_profiles: Sequence[str], bundle_resolver: Callable[[str], bytes],
                 endpoints: RunEndpoints, token_for: Callable[[str], str],
                 manifest_resolver: Callable[[Mapping[str, str]], Mapping[str, Any] | None],
                 model_gateway_for: Callable[[Mapping[str, Any]], Any] | None = None, model_id_of: Callable[[Mapping[str, Any]], str] | None = None,
                 prompt_of: Callable[[Mapping[str, Any], bytes], str] = default_prompt,
                 image: str = IMAGE, canaries: Sequence[str] = (), run_timeout_s: int = 1800,
                 criteria_of: Callable[[Mapping[str, Any]], Sequence[str]] | None = None,
                 composed_kinds: Callable[[], Collection[str]] | None = None,
                 context_config: Mapping[str, Any] | None = None,
                 model_profile_of: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
                 tool_registry: Any = None, **kw: Any):
        if not callable(model_gateway_for):
            raise ValueError("PiAdapter needs model_gateway_for: the run's model gateway (budget reservation per call, "
                             "FR-CP-07) is the only model path")
        super().__init__(image=image, runtime_argv=["python3", "-m", "asmh.adapters.pi.runtime",
                                                    "/asmh/run/config.json"],
                         workspace_root=workspace_root, model_profiles=model_profiles,
                         bundle_resolver=bundle_resolver, network="none", tools=TOOLS, **kw)
        self.endpoints, self.token_for, self.manifests = endpoints, token_for, manifest_resolver
        self.gateway_for, self.prompt_of, self.canaries = model_gateway_for, prompt_of, list(canaries)
        self.model_id_of = model_id_of or (lambda m: m["model_id"])
        self.run_timeout_s = run_timeout_s
        # S1.5.5 (NFR-SE-04): the registry the offered tools are admitted against at every launch; None = B's
        # packaged registry (asmh.security.api.ToolRegistry.packaged()), read when the first run launches
        self.tool_registry = tool_registry
        # S2.3.1 (FR-RS-04): (run id, fencing token, url, first) -> the broker's envelope, and {host:
        # publisher} a run may ask for (none: it is not offered the tool). Unset (phase 1): no run has it, the channel answers nothing.
        self.source_fetch: Callable[[str, Any, str, int], str] | None = None
        self.source_hosts: Callable[[str], Mapping[str, str]] = lambda run_id: {}
        self.tool_admissions: dict[str, dict[str, str]] = {}
        self._runs: dict[str, dict[str, Any]] = {}
        self._runs_lock = threading.Lock()
        self._runs_root = Path(workdirs.make("pi-runs"))
        self._outputs_root = Path(workdirs.make("pi-outputs"))
        self.criteria_of = criteria_of
        # the kinds the plane's proposal pipeline commits (PiTrial.bind: its committers); None: the contract's kinds
        self.composed_kinds = composed_kinds
        self.provenance: dict[str, dict[str, Any]] = {}       # run id -> model_provenance (C6)
        self.on_model_provenance: Callable[[str, Mapping[str, Any]], None] | None = None
        # S1.8.2: the context strategy comes from configuration (`context.strategy`), is applied to Pi's own session
        # settings and is recorded per run before it starts (on_context_strategy: record_context_strategy)
        self.context_config = dict(context_config if context_config is not None else DEFAULT_CONTEXT_CONFIG)
        self.strategies: dict[str, dict[str, Any]] = {}
        self.phase = RUNTIME_PHASE                            # the phase the plane is enabled at (PiTrial.bind)
        self.on_context_strategy: Callable[[str, Mapping[str, Any]], None] | None = None
        # S1.14.4: told the gateway's records of every call it forwarded for a run (RunUsageRecorder); a recorder
        # error never breaks the model call: it is kept in usage_errors, and the run's reconciliation shows the gap
        self.on_model_calls: Callable[[str, Sequence[Any]], Any] | None = None
        self.usage_errors: dict[str, list[str]] = {}
        # run 20: (start request) -> the run's pinned K5 model profile; Pi's maxTokens/contextWindow come from it
        self.model_profile_of = model_profile_of
        # RUN-04: (start request) -> the parameters of the route the run is pinned to ({"effort": ...}); none: no effort
        self.route_params_of: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None

    def _declaration(self) -> dict[str, Any]:
        d = super()._declaration()
        config = {"image": self.image, "pi": PI_VERSION, "network": self.network, "code": code_digest(),
                  "isolation": self.isolation}          # CP15-01: a container qualification never covers a microVM
        d["runtime"] = {"name": "pi", "version": PI_VERSION}
        d["adapter"] = {"name": "asmh-pi", "version": "0.1.0", "digest": record_digest(config)}
        d["capabilities"] = sorted(set(d["capabilities"]) | {"tool_policy_hook"})
        d["policy_hooks"] = ["pre_tool", "post_tool", "permission_request"]
        d["lifecycle_hooks"] = HOOKS
        return d

    # ------------------------------------------------------------------------------------------- per-run channels
    def _control(self, path: str, headers: Mapping[str, str], body: Any) -> tuple[int, Any]:
        parts = path.strip("/").split("/")
        if len(parts) != 4 or parts[:2] != ["v1", "runs"]:
            return 404, {"title": "not a run endpoint"}
        auth = headers.get(TOKEN_HEADER) or headers.get(TOKEN_HEADER.lower()) or ""
        token = auth[7:] if auth.startswith("Bearer ") else None
        key = headers.get(KEY_HEADER) or headers.get(KEY_HEADER.lower())
        if parts[3] == "outputs":
            return self._output(parts[2], token, body)
        if parts[3] == "sources":
            return self._source(parts[2], token, body)
        r = self.endpoints.handle(parts[3], parts[2], token=token, idempotency_key=key, body=body)
        return r.status, r.body

    def _run_mount_flags(self, request: Mapping[str, Any]) -> list[str]:
        run_dir = self._runs_root / request["run_id"]
        return ["-v", f"{SRC}:/asmh/src/asmh:ro", "-e", "PYTHONPATH=/asmh/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-v", f"{run_dir / 'sock'}:/asmh/sock:rw", "-v", f"{run_dir / 'config.json'}:/asmh/run/config.json:ro"]

    def _admit_tools(self, request: Mapping[str, Any]) -> dict[str, str]:
        """S1.5.5 (AT-NFR-SE-04): every tool this run is offered is admitted by the digest of its registered
        definition (asmh.adapters.tools.admit_tools) before anything starts; a refusal refuses the launch."""
        if self.tool_registry is None:
            import asmh.security.api as security
            registry = getattr(security, "ToolRegistry", None)
            if registry is None:
                raise LaunchRefused("TOOL_NOT_ADMITTED: no tool registry is composed (asmh.security.api.ToolRegistry); "
                                    "no tool is offered unadmitted (NFR-SE-04)")
            self.tool_registry = registry.packaged()
        offered = [t for t in TOOLS if t in request["tool_allowlist"]]
        try:
            return admit_tools(self.tool_registry, offered)
        except PolicyDenied as e:
            raise LaunchRefused(f"TOOL_NOT_ADMITTED: {e} (NFR-SE-04)") from None

    def _prepare_run(self, request: Mapping[str, Any], bundle: bytes) -> None:
        self.tool_admissions[request["run_id"]] = self._admit_tools(request)
        composed = self.composed_kinds() if self.composed_kinds is not None else None
        props = proposal_config(request["role"], request["task_kind"], composed, phase=self.phase)   # A-PRN-1, composed kinds only
        hosts = dict(self.source_hosts(request["run_id"])) if self.source_fetch is not None else {}
        tools = run_tools(request["tool_allowlist"], bool(props["proposal_kinds"]), bool(hosts))   # FR-RT-12: at most six
        view = self.endpoints.run_view(request["run_id"])
        if view is None or view.task_id != request["task_id"]:
            raise LaunchRefused("the control plane has no run record for this run and task (fail closed)")
        ref = request.get("middleware_manifest")
        man = self.manifests(ref) if ref else None
        errs = ["middleware manifest not found"] if man is None else middleware.sr22_problems(man)
        if man is not None and middleware.manifest_digest(man) != ref["digest"]:
            errs.append("middleware manifest digest does not match the start request")
        if errs:
            raise LaunchRefused("MIDDLEWARE_MANIFEST_REJECTED: " + "; ".join(errs[:3]))
        rid = request["run_id"]
        strategy = context_strategy(self.context_config, model_id=self.model_id_of(request["model"]),
                                    task_kind=request["task_kind"], phase=self.phase)
        run_dir = self._runs_root / rid
        sock = run_dir / "sock"
        sock.mkdir(parents=True, exist_ok=True)
        sock.chmod(0o777)
        srv, _ = serve_json(sock / "control.sock", self._control)
        try:                                          # the only model path: the run's gateway (reserve, forward, settle)
            gw = self.gateway_for(request)
            if not callable(getattr(gw, "handle", None)):
                raise LaunchRefused("the control plane built no model gateway for this run (fail closed)")
            gate = serve_model_channel(sock / "model.sock", self._observed(rid, gw))
            gw_cfg = getattr(getattr(gw, "route", None), "gateway", None)
            gw_max = getattr(gw_cfg, "max_output_tokens", None)
            gw_bytes = getattr(gw_cfg, "max_request_bytes", None)
            prov = model_provenance(gw, self.model_id_of(request["model"]))
            self.provenance[rid] = prov
            if self.on_model_provenance is not None:          # recorded before the run can make a model call
                self.on_model_provenance(rid, prov)
            self.strategies[rid] = strategy
            if self.on_context_strategy is not None:          # S1.8.2: recorded before the run starts
                self.on_context_strategy(rid, strategy)
        except BaseException:
            srv.shutdown()
            srv.server_close()
            raise
        model_sock = "/asmh/sock/model.sock"
        lim = request["limits"]
        cfg = {"run_id": rid, "task_id": request["task_id"], "project_id": view.project_id,
               "lease_id": request["lease"]["lease_id"], "fencing_token": request["lease"]["fencing_token"],
               "token": self.token_for(rid), "model_id": self.model_id_of(request["model"]),
               "prompt": (default_prompt(request, bundle, kinds=props["proposal_kinds"]) if self.prompt_of is default_prompt
                          else self.prompt_of(request, bundle)),
               "tools": tools, "source_hosts": hosts,
               **props, "workspace_mode": request["workspace"].get("mode", "rw"),
               "workspace": workdir_of(request),
               "outputs": store_of(str(request["workspace"]["ref"])) is not None,     # CR-0014 run outputs
               "criteria": list(self.criteria_of(request)) if self.criteria_of is not None else [],
               "idle_s": lim["cmd_idle_s"], "absolute_s": lim["cmd_abs_s"], "output_cap_tokens": lim["output_cap_tokens"],
               "control_sock": "/asmh/sock/control.sock", "model_sock": model_sock, "canaries": self.canaries,
               "run_timeout_s": self.run_timeout_s, "runtime_version": PI_VERSION,
               "context_strategy": strategy, **self.run_budget(request, strategy), **self.model_limits(request, gw_max, gw_bytes),
               **self.model_reasoning(request),
               **({"phase": self.phase} if self.phase >= 5 else {})}                    # which proposal kinds there are (CR-0150)
        if self.profile(request) == EXPERIMENT_PROFILE:        # S2.6.1: works and commits in its scratch workspace
            cfg.update(workspace=WORKDIR, workspace_mode="rw", outputs=True)
        (run_dir / "config.json").write_text(json.dumps(cfg))
        (run_dir / "config.json").chmod(0o644)
        with self._runs_lock:
            self._runs[rid] = {"server": srv, "gate": gate, "dir": run_dir}

    def run_budget(self, request: Mapping[str, Any], strategy: Mapping[str, Any]) -> dict[str, Any]:
        """What the reminder about the run's budget (FR-CX-04) is reckoned from: the run's budget and its model's prices, only when the run
        has reminders. Advice: the ledger at the gateway is what holds the budget."""
        if (strategy.get("optional") or {}).get("reminders") is not True:
            return {}
        prof = self.model_profile_of(request) if self.model_profile_of is not None else None
        return {"run_budget": {**request["budget"], "pricing": dict((prof or {}).get("pricing") or {})}}

    def model_limits(self, request: Mapping[str, Any], gateway_max: int | None = None,
                     gateway_bytes: int | None = None) -> dict[str, int]:
        """Pi's per-call output limit and context window, exactly the run's pinned model profile's max_output_tokens
        and context_window (real-model runs 17/18/20: every DESIGN call stopped at a fixed 8192 output tokens, cutting
        the compilation's tool call). No adapter default and no cap: the gateway's per-call reservation prices the
        worst case, so the run budget bounds spend. The one exception is the run's gateway route's own
        max_output_tokens (B's floor refuses any request above it), applied only when lower and recorded. No profile
        port, or a profile without both limits, refuses the start (fail closed: never a guessed limit)."""
        prof = self.model_profile_of(request) if self.model_profile_of is not None else None
        if not isinstance(prof, Mapping) or not all(isinstance(prof.get(k), int) and not isinstance(prof.get(k), bool)
                                                    and prof.get(k) > 0 for k in ("max_output_tokens", "context_window")):
            raise LaunchRefused(f"MODEL_PROFILE_UNRESOLVED: no model profile with max_output_tokens and "
                                f"context_window for {request.get('model_profile')!r}: Pi's limits are never guessed")
        out = {"max_tokens": prof["max_output_tokens"], "context_window": prof["context_window"],
               "profile_max_output_tokens": prof["max_output_tokens"]}
        if isinstance(gateway_max, int) and gateway_max < out["max_tokens"]:
            # the run's gateway route refuses any request above its own max_output_tokens (B's floor), so asking
            # for more would fail every call: the effective limit is the lower one, recorded with both inputs
            out.update(max_tokens=gateway_max, gateway_max_output_tokens=gateway_max)
        if isinstance(gateway_bytes, int) and gateway_bytes > 0 and gateway_bytes // GATEWAY_BYTES_PER_TOKEN < \
                out["context_window"]:
            # cp21 scale preflight: the route refuses a request body over max_request_bytes (B's floor, 2,000,000 on
            # the paid route), which a conversation reaches near a quarter of a 1M-token window; the run compacts
            # near its context window, so it is told the window the gateway can carry (recorded with both inputs)
            out.update(context_window=gateway_bytes // GATEWAY_BYTES_PER_TOKEN, gateway_max_request_bytes=gateway_bytes)
        return out

    def model_reasoning(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """RUN-04: how the run's calls ask for reasoning, from the pinned model profile and the pinned route. A model that
        reasons by effort level gets adaptive thinking (its thinking then stays in the conversation from one tool step to the
        next) and the route's `effort`, when it names one; an effort the profile does not list refuses the start."""
        prof = (self.model_profile_of(request) if self.model_profile_of is not None else None) or {}
        effort = ((self.route_params_of(request) if self.route_params_of is not None else None) or {}).get("effort")
        reasoning = prof.get("reasoning") or {}
        by_effort = reasoning.get("supported") is True and reasoning.get("control") == "EFFORT_LEVEL"
        if effort is not None and not (by_effort and effort in (reasoning.get("levels") or ())):
            raise LaunchRefused(f"MODEL_EFFORT_UNSUPPORTED: the route names effort {effort!r}, which the pinned model profile "
                                "does not list")
        return {"adaptive_thinking": True, **({"effort": effort} if effort else {})} if by_effort else {}

    def _observed(self, rid: str, gw: Any) -> Callable[[str, Mapping[str, str], bytes], Any]:
        """The gateway's handle, telling `on_model_calls` the gateway records (B's RoutedGateway `gateway.records`)
        of each call it forwarded for this run, after the call settled."""
        if self.on_model_calls is None:
            return gw.handle
        lock = threading.Lock()

        def handle(path: str, headers: Mapping[str, str], body: bytes) -> Any:
            with lock:                                # one call at a time per run: its records are its own
                recs = getattr(getattr(gw, "gateway", None), "records", None)
                n = len(recs) if recs is not None else 0
                try:
                    return gw.handle(path, headers, body)
                finally:
                    new = list(recs[n:]) if recs is not None else []
                    if recs is None:
                        self.usage_errors.setdefault(rid, []).append("the gateway keeps no call records")
                    elif new:
                        try:
                            self.on_model_calls(rid, new)
                        except Exception as e:     # noqa: BLE001 - recorded, shown by the run's reconciliation
                            self.usage_errors.setdefault(rid, []).append(f"{type(e).__name__}: {e}"[:500])
        return handle

    # ------------------------------------------------------------------------------------------- run outputs
    MAX_OUTPUT_BYTES = 1 << 20
    MAX_OUTPUTS = 64

    def _output(self, run_id: str, token: str | None, body: Any) -> tuple[int, Any]:
        """CR-0014 run outputs: the run's token must authenticate THIS run (B2's run directory), the run must be
        live on this adapter, and the bytes are kept outside every sandbox mount under their digest."""
        import base64
        if self.endpoints is None or token is None or self.endpoints.authenticate(token) != run_id:
            return 401, {"title": "run token does not authenticate this run"}
        with self._runs_lock:
            live = run_id in self._runs
        if not live or not isinstance(body, Mapping) or not isinstance(body.get("content_b64"), str):
            return 409, {"title": "no live run or no content"}
        try:
            data = base64.b64decode(body["content_b64"], validate=True)
        except ValueError:
            return 400, {"title": "content is not base64"}
        d = self._outputs_root / run_id
        if len(data) > self.MAX_OUTPUT_BYTES or (d.is_dir() and len(list(d.iterdir())) >= self.MAX_OUTPUTS):
            return 413, {"title": "run output too large or too many outputs"}
        digest = bytes_digest(data)
        d.mkdir(parents=True, exist_ok=True)
        (d / digest.split(":", 1)[1]).write_bytes(data)
        return 200, {"digest": digest, "bytes": len(data)}

    # ------------------------------------------------------------------------------------------- web sources (FR-RS-04)
    def _source(self, run_id: str, token: str | None, body: Any) -> tuple[int, Any]:
        """One `fetch_source` call: the run's token must authenticate THIS run and the run must be live on this adapter;
        then the control plane's research broker decides (role, lease, fencing token, allow-list). The answer is its
        untrusted-data envelope, or why there is none."""
        if self.source_fetch is None:
            return 404, {"title": "no research broker is composed on this plane"}
        if self.endpoints is None or token is None or self.endpoints.authenticate(token) != run_id:
            return 401, {"title": "run token does not authenticate this run"}
        with self._runs_lock:
            live = run_id in self._runs
        if not live or not isinstance(body, Mapping) or not isinstance(body.get("url"), str) \
                or type(body.get("first", 0)) is not int:
            return 400, {"title": "a source request is {url, first}"}
        try:
            return 200, {"text": self.source_fetch(run_id, body.get("fencing_token"), body["url"], body.get("first", 0))}
        except PolicyDenied as e:
            return 403, {"title": str(e)[:500]}
        except ValidationError as e:
            return 400, {"title": str(e)[:500]}
        except Unavailable as e:
            return 503, {"title": str(e)[:500]}

    def output_of(self, run_id: str, digest: str) -> bytes | None:
        """The bytes a run uploaded under `digest` (re-checked), or None."""
        if not isinstance(digest, str) or not digest.startswith("sha256:") or "/" in run_id or ".." in run_id:
            return None
        hexd = digest.split(":", 1)[1]
        if len(hexd) != 64 or any(c not in "0123456789abcdef" for c in hexd):
            return None
        p = self._outputs_root / run_id / hexd
        if not p.is_file() or p.is_symlink():
            return None
        data = p.read_bytes()
        return data if bytes_digest(data) == digest else None

    def _cleanup(self, run_id: str) -> None:
        with self._runs_lock:
            r = self._runs.pop(run_id, None)
        if r:
            r["server"].shutdown()
            r["server"].server_close()
            r["gate"].shutdown()
            r["gate"].server_close()
            shutil.rmtree(r["dir"], ignore_errors=True)

    def finished(self, run_id: str) -> None:
        """Tear down a run's channels once its container has exited (the result is already recorded)."""
        self._cleanup(run_id)

    def _cancel(self, request: Mapping[str, Any], timeout_s: float):
        try:
            return super()._cancel(request, timeout_s)
        finally:
            self._cleanup(request["run_id"])

    def destroy(self, run_id: str, *, reason: str) -> None:
        super().destroy(run_id, reason=reason)
        self._cleanup(run_id)

    # ------------------------------------------------------------------------------------------- probe target
    def exec(self, argv: list[str], *, workspace: Path, workspace_mode: str, timeout_s: float) -> tuple[int, str]:
        flags = compat.sandbox_flags(network=self.network, workspace=workspace, workspace_mode=workspace_mode,
                                     bundle=None)
        flags += ["-v", f"{SRC}:/asmh/src/asmh:ro", "-e", "PYTHONPATH=/asmh/src", "-e", "PYTHONDONTWRITEBYTECODE=1"]
        return self.rt.run_once(self.image, argv, flags, timeout_s)

    def tool(self, workspace: Path, tool: str, args: Mapping[str, Any], *, timeout_s: float = 60) -> dict[str, Any]:
        """ToolProbeTarget: the same tools module the shim runs, inside a fresh sandbox of this runtime."""
        code, out = self.exec(["python3", "-m", "asmh.adapters.tools", "/workspace", tool, json.dumps(dict(args))],
                              workspace=workspace, workspace_mode="rw", timeout_s=timeout_s)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"error": f"tool {tool} gave no JSON answer (exit {code}): {out[-300:]}"}
