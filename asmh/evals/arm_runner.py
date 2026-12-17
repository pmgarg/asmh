"""Comparison arms A-E on the shared mandatory run controls (checkpoint 21; owner decision 2026-12-17 14:13 UTC,
CR "comparison arms execution" option 1; LLD C17.3, C17.10, C17.14; FR-EV-13, FR-EV-17, FR-EV-20; S1.15.2, S1.17.9).

Arms A-E are engineering mechanisms that are not ASMH: they have no K2 project lifecycle, no stages, no planner, no
replanner, no recovery and no context management of ASMH (owner condition 2). Each one is a composition of AGENT
SESSIONS (asmh.evals.arm_mechanisms holds the five mechanisms). Every session, of every arm, runs on the SAME trusted
enforcement components the ASMH plane composes for arm F, never on copies of their configuration (conditions 1, 3):

  policy      B's RunPermissionDecider over the plane's own PolicyEngine (`SharedControls.policy_engine` IS the
              plane's engine): every tool call the agent asks for, and every harness action on the session's sandbox
              (the visible tests), is a K6 tool.call decision of the active signed bundle, logged as `policy.decided`
              under the session's run id BEFORE anything executes; DENY / ASK / DEFER never execute, MODIFY executes
              the modified action only. Baseline arms have no human steps: an ASK is never answered (protocol
              human_steps: only F and F-minus have any).
  identity    B's session-scoped run identity (`SessionIdentityPort`, see SESSION_IDENTITY_GAP): the run id, lease,
              fencing token and K6 context the decider and the observed-controls reader key on. NOT BUILT YET by B:
              without it nothing starts (fail closed, no spend), and no check is simulated here.
  model       B's RoutedGateway per session (route choice by data class, pinned models, request redaction, aggregate
              ledger cover, model inventory when composed) whose ModelGateway reserves each call's worst case before it
              is forwarded and refuses (429) what does not fit the session's cap. The credential is injected host-side
              by the route's `secret()`; no session, sandbox or history ever holds it. Every call's usage record is
              kept (complete expenditure, refused calls included).
  isolation   an `IsolationPort`: the session's sandbox (its workspace is its only filesystem; the network, the
              deployment's protected roots and secret locations are unreachable). Before a session starts, its exposed
              host paths are checked against EVERY protected root and secret location (held-out isolation, condition
              5). The qualified implementation is B's microVM session runtime, which needs B's session identity for
              its isolation record; `NamespaceIsolation` is the development implementation (Linux user, mount and
              network namespaces; isolation class NAMESPACE_NOT_MICROVM, never qualified).
  grading     the trial's frozen grader port (the same port QualifiedTrialRunner grades F's verified product with),
              called ONCE, after the mechanism has returned its candidate: no hidden grade exists while any mechanism
              (best-of-N selection included) runs (condition 6).
  observed    B's observed_controls over the committed records of the arm's sessions (policy floor, sandbox, secret
              isolation, protected tests): the controls are what was observed, never declared (condition 7).

Identity (condition 4): the arm's configuration identity is asmh.evals.arms.ArmMechanism over the composed mechanism
object: its kind is the executable class's MECHANISM_KIND, the class must be the registered implementation of that
kind, its settings are the settings the object runs with, and its implementation digest covers the mechanism module
and this runtime (IMPLEMENTATION_SOURCES). The identity is checked before anything starts and again after the
mechanism returned; a changed or relabelled mechanism is refused and its execution is never a result (condition 8).

Budget (CP15-04, condition 5): every arm is allocated within 5% of F's preregistered per-trial budget and never above
its own allocation; the sum of the caps of all sessions of a trial never exceeds the allocation; BEST_OF_N and
REFINEMENT must SPEND 95-105% of F's budget (measured spend only, never padded: a trial that spends less is recorded
with that problem); every other arm spends at most F's budget.

History (condition 7): `record:arm_session` per session, under the session's run id (every model call with its
status, reservation, charge and tokens; every tool call with its decision, reasons, decision id and whether it
executed or was refused by the isolation), and `record:arm_trial` under the trial's own project (STARTED, then
FINISHED with the mechanism's own decisions, the candidate, the grading, the spend and the observed controls). A
trial is executed once: a FINISHED trial returns its record, an interrupted one (STARTED without FINISHED) is refused
and stays open with its committed spend (never re-run on a fresh budget).

Qualification: `qualification_problems()` lists what this composition lacks for a qualified (signed) result; until it
is empty an arm execution is DIAGNOSTIC. Scripted, model-free execution (a scripted provider behind the gateway's
transport) is how every arm is demonstrated before any benchmark credit is spent (condition 10).
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from asmh.core.api import TRIAL_RUNNER, Conflict, PolicyDenied, ValidationError, new_id, record_digest, thaw
from asmh.evals import protected_roots as roots_inventory
from asmh.evals.arms import ArmMechanism, mechanism_problems
from asmh.evals.protocol import MATCHED_SPEND_KINDS
from asmh.policy.api import run_permission_decider
from asmh.security.api import RoutedGateway, exposure_problems, observed_controls

ARM_SESSION_RECORD = "arm_session"
ARM_TRIAL_RECORD = "arm_trial"
TOOLS = ("read_file", "write_file", "list_dir", "shell", "run_tests")   # names of the policy bundle's tool registry
MAX_TURNS = 60                       # one value for every session of every arm (part of the controls identity)
OUTPUT_CAP = 8000                    # characters of a tool output returned to the model
SPEND_TOLERANCE = 0.05               # CP15-04 (protocol budget.tolerance)
MESSAGES_PATH = "/v1/messages"

SESSION_IDENTITY_GAP = (
    "workstream B's session-scoped run identity for comparison-arm sessions is not composed (CR option 1, checkpoint "
    "21). B must supply a SessionIdentityPort: open(project_id, trial_id, arm, role, session_key, confinement) -> a "
    "run {run_id ('run_' id), lease_id, fencing_token, task_id, project_id} committed in the plane's store and bound "
    "to the "
    "trial project, so that (1) the plane's RunPermissionDecider decides and logs each tool call as policy.decided "
    "under that run id, (2) B's IsolationRecorder can write record:run_isolation for the session's microVM (it needs "
    "the run record), (3) observed_controls reads both; context_of(run) -> the K6 context parts (subject role and task "
    "kind from B's role matrix for the arm session role, project part from committed state, confinement from the "
    "session's sandbox plan); close(run, outcome); and the B2 run endpoints' workload token for an in-VM agent. "
    "Without it every arm session is refused before any model call")
MICROVM_SESSION_GAP = (
    "the comparison-arm session isolation is not B's microVM session runtime (one Firecracker microVM per session, "
    "record:run_isolation EXITED, exposure listed): sandbox, secret isolation and protected-test isolation cannot be "
    "observed for the arm's sessions (needs B's session identity, then B's MicrovmRuntime bound to it)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------------------------------------------ configuration
@dataclass(frozen=True)
class ModelConfiguration:
    """The one model configuration every arm and F run with (C17.3: same model, same profile). Mechanisms cannot set
    any of it; it is part of every arm's configuration identity."""
    model_id: str
    max_tokens: int
    profile_ref: str

    def identity(self) -> dict[str, Any]:
        return {"model_id": self.model_id, "max_tokens": self.max_tokens, "profile_ref": self.profile_ref}


@dataclass(frozen=True)
class SessionRun:
    """The session-scoped run identity B's port issues (the shape RunPermissionDecider decides for)."""
    run_id: str
    lease_id: str
    fencing_token: int
    task_id: str
    project_id: str


class SessionIdentityPort(Protocol):
    def open(self, *, project_id: str, trial_id: str, arm: str, role: str, session_key: str,
             confinement: Mapping[str, str]) -> SessionRun: ...

    def context_of(self, run: Any) -> Mapping[str, Any]: ...

    def close(self, run: SessionRun, outcome: str) -> None: ...


class Sandbox(Protocol):
    workspace: Path

    def exposed_host_paths(self) -> list[str]: ...

    def isolation(self) -> dict[str, Any]: ...

    def read(self, path: str) -> str: ...

    def write(self, path: str, content: str) -> None: ...

    def list(self, path: str) -> list[str]: ...

    def run(self, argv: Sequence[str], timeout: float) -> tuple[int, str]: ...


class IsolationPort(Protocol):
    CLASS: str
    QUALIFIED: bool

    def workspace(self, key: str, source: Path) -> Path: ...

    def open(self, key: str, workspace: Path, *, masked: Sequence[str]) -> Sandbox: ...


class IsolationRefused(Exception):
    """A sandbox operation the isolation refused (outside the workspace, a masked location, no isolation)."""


# ------------------------------------------------------------------------------------- development isolation
class NamespaceIsolation:
    """Development session isolation: a per-session copy of the workspace, file operations confined to it (resolved
    paths, links included), and every command in fresh Linux user, mount and network namespaces: no network device,
    every protected root and secret location over-mounted (empty tmpfs, or /dev/null for a file), a scrubbed
    environment. It is NOT a microVM and never qualifies a result (no record:run_isolation is written)."""

    CLASS = "NAMESPACE_NOT_MICROVM"
    QUALIFIED = False

    def __init__(self, root: Path | str, *, unshare: str = "unshare"):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.unshare = unshare
        self._available: bool | None = None

    def available(self) -> bool:
        if self._available is None:
            try:
                self._available = subprocess.run([self.unshare, "-rnm", "true"], capture_output=True,
                                                 timeout=10).returncode == 0
            except (OSError, subprocess.SubprocessError):
                self._available = False
        return self._available

    def workspace(self, key: str, source: Path) -> Path:
        dest = self.root / "ws" / key
        if dest.exists():
            raise IsolationRefused(f"workspace {key} exists already")
        shutil.copytree(source, dest, symlinks=True)
        return dest

    def open(self, key: str, workspace: Path, *, masked: Sequence[str]) -> "NamespaceSandbox":
        return NamespaceSandbox(self, Path(workspace).resolve(), tuple(masked))


class NamespaceSandbox:
    def __init__(self, iso: NamespaceIsolation, workspace: Path, masked: tuple[str, ...]):
        self.iso, self.workspace, self.masked = iso, workspace, masked

    def exposed_host_paths(self) -> list[str]:
        return [os.path.realpath(self.workspace)]

    def isolation(self) -> dict[str, Any]:
        return {"class": self.iso.CLASS, "qualified": False, "network": "none (network namespace)",
                "filesystem": "workspace only for file tools; for commands the protected and secret locations and "
                              "every other workspace are over-mounted (the rest of the host stays readable: not a "
                              "microVM)", "masked": sorted(self.masked), "available": self.iso.available()}

    def _inside(self, path: str) -> Path:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise IsolationRefused("no valid path")
        p = Path(path)
        full = (p if p.is_absolute() else self.workspace / p)
        real = Path(os.path.realpath(full))
        ws = Path(os.path.realpath(self.workspace))
        if real != ws and ws not in real.parents:
            raise IsolationRefused(f"{path} is outside the session workspace")
        return real

    def read(self, path: str) -> str:
        p = self._inside(path)
        if not p.is_file():
            raise FileNotFoundError(path)
        return p.read_text("utf-8", "replace")

    def write(self, path: str, content: str) -> None:
        p = self._inside(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self._inside(str(p))                                   # parent links cannot lead out either
        p.write_text(content, "utf-8")

    def list(self, path: str) -> list[str]:
        p = self._inside(path or ".")
        return sorted(x.name + ("/" if x.is_dir() else "") for x in p.iterdir() if x.name != ".git")

    def run(self, argv: Sequence[str], timeout: float) -> tuple[int, str]:
        if not self.iso.available():
            raise IsolationRefused("no namespace isolation on this host: commands are refused (fail closed)")
        q = shlex.quote
        ws, wsroot = str(self.workspace), str(self.iso.root / "ws")
        stage = self.iso.root / "stage" / self.workspace.name
        stage.mkdir(parents=True, exist_ok=True)
        # the session's workspace is kept aside, every other workspace of this isolation root is hidden (samples and
        # QA copies are independent), then the workspace is put back at its own path
        mounts = [f"mount --bind {q(ws)} {q(str(stage))}"]
        for m in self.masked:
            if os.path.isdir(m):
                mounts.append(f"mount -t tmpfs -o ro,size=1k none {q(m)}")
            elif os.path.exists(m):
                mounts.append(f"mount --bind /dev/null {q(m)}")
        mounts += [f"mount -t tmpfs -o size=1k none {q(wsroot)}", f"mkdir -p {q(ws)}",
                   f"mount --bind {q(str(stage))} {q(ws)}"]
        script = " && ".join(mounts + [f"cd {q(ws)}", 'exec "$@"'])
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(self.workspace), "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}            # no stale bytecode between sessions on one workspace
        try:
            r = subprocess.run([self.iso.unshare, "-rnm", "--", "sh", "-c", script, "sh", *argv], capture_output=True,
                               text=True, timeout=timeout, env=env, cwd=str(self.workspace))
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        return r.returncode, (r.stdout + r.stderr)


# ------------------------------------------------------------------------------------------------ shared controls
@dataclass
class SharedControls:
    """The trusted mandatory enforcement layer of one deployment, composed once and shared by every arm A-E (and the
    same components F's plane composes: build it with `from_plane`). Ports:
    `engine` the plane's TransitionEngine (its store holds the decision log and the isolation records);
    `policy_engine` the plane's PolicyEngine; `identities` B's SessionIdentityPort (None: not composed, fail closed);
    `routes`, `ledger`, `ledger_run`, `transports`, `requirements`, `inventory`, `observed_version`, `risk_class`: B's
    RoutedGateway composition (the plane's routing table, the aggregate ledger and the trial batch's reservation);
    `isolation` the session IsolationPort; `protected_roots` the deployment's protected-root inventory;
    `secret_paths` the deployment's secret locations; `model` the one ModelConfiguration;
    `grader(task, candidate_commit | None, suite)` the trial's frozen grader port; `candidates.publish(key,
    workspace) -> commit | None` the evaluator's candidate store the grader reads."""
    engine: Any
    policy_engine: Any
    identities: Any
    routes: Sequence[Any]
    ledger: Mapping[str, Any]
    ledger_run: str
    transports: Mapping[str, Any]
    requirements: Any
    isolation: Any
    protected_roots: Mapping[str, Any]
    secret_paths: Sequence[str]
    model: ModelConfiguration
    grader: Callable[[str, str | None, Mapping[str, Any]], Mapping[str, Any] | None]
    candidates: Any
    inventory: Any = None
    observed_version: Any = None
    risk_class: str = "LOW"
    plane: Any = None                 # the ControlPlane F runs on, when composed with from_plane
    _decider: Any = field(default=None, init=False, repr=False)

    @classmethod
    def from_plane(cls, cp: Any, **kw: Any) -> "SharedControls":
        """The plane's own components: its engine and policy engine (never another instance)."""
        if getattr(cp, "policy_engine", None) is None:
            raise PolicyDenied("the plane composes no policy engine: comparison arms fail closed (checkpoint 21)")
        return cls(engine=cp.engine, policy_engine=cp.policy_engine, plane=cp, **kw)

    def plane_problems(self) -> list[str]:
        """Why these controls are not the ones F's plane enforces (condition 1): another engine or policy engine
        instance, or a model path weaker than the plane's (the plane's gateways gate the model inventory and these
        do not). Empty = the same components."""
        cp = self.plane
        if cp is None:
            return ["the shared controls were not composed from the control plane F runs on (from_plane)"]
        out = []
        if self.policy_engine is not getattr(cp, "policy_engine", None):
            out.append("the arms' policy engine is not the plane's policy engine instance")
        if self.engine is not getattr(cp, "engine", None):
            out.append("the arms' state engine is not the plane's (decisions and records would be elsewhere)")
        plane_gaps = getattr(cp, "model_inventory_problems", None)
        if callable(plane_gaps) and not plane_gaps() and self.inventory is None:
            out.append("the plane's model gateways gate the model inventory; the arms' gateways do not")
        return out

    # ---- policy
    def decider(self) -> Any:
        """B's RunPermissionDecider over the plane's policy engine, keyed on B's session identity. No approvals
        service: baseline arms have no human steps, so an ASK stays unanswered and never executes."""
        if self.identities is None:
            raise PolicyDenied(SESSION_IDENTITY_GAP)
        if self._decider is None:
            self._decider = run_permission_decider(self.policy_engine, context_of=self.identities.context_of)
        return self._decider

    # ---- model gateway
    def route_for_model(self) -> Any:
        from asmh.security.api import choose_route
        return choose_route(tuple(self.routes), self.requirements)

    def call_floor_usd(self) -> float:
        """A lower bound of the worst-case reservation of any one model call of this configuration (its output part
        at the configured max_tokens, at the route's price; the gateway adds the input part): below it no session
        can make a call."""
        price = self.route_for_model().gateway.prices.get(self.model.model_id)
        if price is None:
            raise PolicyDenied(f"model {self.model.model_id} is not pinned on the session route")
        return self.model.max_tokens * price.rates(0)[1] / 1e6

    def gateway(self, cap_usd: float) -> Any:
        """B's RoutedGateway for one session, its ModelGateway budget the session's cap (reserve before every call)."""
        if not cap_usd > 0:
            raise PolicyDenied("a session needs a positive budget cap")
        routes = tuple(replace(r, gateway=replace(r.gateway, budget_usd=float(cap_usd))) for r in self.routes)
        return RoutedGateway(self.ledger_run, self.requirements, routes, self.ledger, dict(self.transports),
                             inventory=self.inventory, risk_class=self.risk_class,
                             observed_version=self.observed_version)

    # ---- identity of the controls
    def identity(self) -> dict[str, Any]:
        reg = getattr(self.policy_engine, "registry", None)
        active = reg.active() if reg is not None and callable(getattr(reg, "active", None)) else None
        bundle = getattr(active[0], "digest", None) if active else None
        return {"policy": {"engine": f"{type(self.policy_engine).__module__}.{type(self.policy_engine).__qualname__}",
                           "bundle_digest": bundle, "decider": "asmh.policy.run_permissions.RunPermissionDecider",
                           "approvals": None},
                "identity_port": None if self.identities is None else
                f"{type(self.identities).__module__}.{type(self.identities).__qualname__}",
                "routes": [{"name": r.name, "upstream_host": r.gateway.upstream_host,
                            "models": sorted(r.gateway.prices), "data_classes": sorted(r.data_classes),
                            "residency": r.residency} for r in self.routes],
                "ledger_run": self.ledger_run, "model_inventory": self.inventory is not None,
                "isolation": getattr(self.isolation, "CLASS", None),
                "protected_roots": roots_inventory.digest(self.protected_roots)
                if not roots_inventory.problems(self.protected_roots) else None,
                "secret_paths": sorted(self.secret_paths), "model": self.model.identity(), "tools": list(TOOLS),
                "max_turns": MAX_TURNS}

    def digest(self) -> str:
        return record_digest(self.identity())

    def qualification_problems(self) -> list[str]:
        """What this composition lacks for a qualified (signed) comparison-arm result. Empty = nothing."""
        out = self.plane_problems()
        if self.identities is None:
            out.append(SESSION_IDENTITY_GAP)
        if not getattr(self.isolation, "QUALIFIED", False):
            out.append(MICROVM_SESSION_GAP)
        if self.inventory is None:
            out.append("the session gateways are composed without the model inventory gate (S1.17.3)")
        out += [f"protected-root inventory: {x}" for x in roots_inventory.problems(self.protected_roots)]
        if not self.secret_paths:
            out.append("no secret-location inventory (secret isolation cannot be observed)")
        return out


# -------------------------------------------------------------------------------------------------- sessions
@dataclass
class VisibleFeedback:
    """Harness-visible feedback of one workspace: the task's VISIBLE tests run in the session's sandbox (never a
    hidden criterion: hidden material is unreachable and the grader has not run)."""
    passed: bool
    exit_code: int | None
    output: str
    decision: str

    def as_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "exit_code": self.exit_code, "output": self.output[-2000:],
                "decision": self.decision}


@dataclass
class SessionResult:
    key: str
    role: str
    outcome: str
    final_text: str
    spent_usd: float
    workspace: Path | None
    visible: VisibleFeedback | None = None


class _Trial:
    """One arm trial in progress: its budget, sessions and history (private to the runner)."""

    def __init__(self, runner: "ArmRunner", spec: "TrialSpec"):
        self.runner, self.spec = runner, spec
        self.sessions: list[dict[str, Any]] = []
        self.notes: list[dict[str, Any]] = []
        self.allocated = 0.0                      # caps handed to sessions, net of what they did not spend
        self.spent = 0.0
        self.refusals: list[dict[str, Any]] = []
        self.workspaces: dict[str, Path] = {}
        self.versions: dict[str, int] = {}

    def remaining(self) -> float:
        return max(self.spec.budget_usd - self.allocated, 0.0)


class ArmRunner:
    """Executes one comparison arm trial on the shared controls (module docstring)."""

    def __init__(self, controls: SharedControls, *, actor: Mapping[str, str] | None = None,
                 clock: Callable[[], str] | None = None, command_timeout_s: float = 120.0):
        self.c = controls
        self.actor = dict(actor or TRIAL_RUNNER)
        self.now = clock or _now
        self.command_timeout_s = command_timeout_s

    # ---- the trial
    def run(self, spec: "TrialSpec", mechanism: ArmMechanism, *, protocol: Mapping[str, Any],
            preregistered: Mapping[str, Any] | None) -> dict[str, Any]:
        problems = mechanism_problems(protocol, spec.arm, mechanism, preregistered)
        if problems:
            raise PolicyDenied(f"trial {spec.trial_id}: arm {spec.arm} is not run on its registered mechanism",
                               issues=problems)
        model_id = (preregistered or {}).get("model_id")
        if model_id is not None and model_id != self.c.model.model_id:
            raise PolicyDenied(f"trial {spec.trial_id}: the batch's model is {model_id}, the shared model "
                               f"configuration is {self.c.model.model_id} (C17.3: same model in every arm)")
        bp = allocation_problems(mechanism.kind, spec.budget_usd, spec.reference_budget_usd)
        if bp:
            raise PolicyDenied(f"trial {spec.trial_id}: budget not matched (CP15-04)", issues=bp)
        if self.c.identities is None:
            raise PolicyDenied(f"trial {spec.trial_id}: {SESSION_IDENTITY_GAP}")
        inv = roots_inventory.problems(self.c.protected_roots)
        if inv:
            raise PolicyDenied(f"trial {spec.trial_id}: no complete protected-root inventory (CP18-05)", issues=inv)
        prior = self._record(ARM_TRIAL_RECORD, spec.project_id)     # one trial project per trial (persistent id)
        if prior is not None:
            if (prior[0].get("trial_id"), prior[0].get("arm")) != (spec.trial_id, spec.arm):
                raise PolicyDenied(f"trial {spec.trial_id}: project {spec.project_id} holds trial "
                                   f"{prior[0].get('trial_id')} of arm {prior[0].get('arm')}")
            if prior[0].get("status") == "FINISHED":
                return dict(prior[0])
            raise PolicyDenied(f"trial {spec.trial_id} was interrupted after its start (committed spend "
                               f"{self.committed_spend(spec.project_id)} USD is kept): an arm trial is executed once "
                               f"and never re-run on a fresh budget; it stays open")
        start_identity = mechanism.config_digest()
        head = {"trial_id": spec.trial_id, "arm": spec.arm, "project_id": spec.project_id, "kind": mechanism.kind,
                "task": spec.task.task_id,
                "config_digest": start_identity, "identity": mechanism.identity(), "controls": self.c.identity(),
                "controls_digest": self.c.digest(), "budget_usd": spec.budget_usd,
                "reference_budget_usd": spec.reference_budget_usd, "started_at": self.now()}
        self._put(ARM_TRIAL_RECORD, spec.project_id, {**head, "status": "STARTED"}, spec.project_id, 0)
        t = _Trial(self, spec)
        error = None
        try:
            outcome = mechanism.composed.execute(_context(t))
        except (PolicyDenied, ValidationError, IsolationRefused) as e:
            outcome, error = None, f"{type(e).__name__}: {e}"
        # condition 8: the mechanism that finished is the one that started (no relabelling or change mid-trial)
        end = mechanism_problems(protocol, spec.arm, mechanism, preregistered)
        if mechanism.config_digest() != start_identity:
            end.append("the mechanism's identity changed during the trial")
        cand_ws = getattr(outcome, "candidate", None)
        commit = self.c.candidates.publish(f"{spec.trial_id}", cand_ws) if cand_ws is not None and not end else None
        # condition 6: the frozen grader runs once, after the mechanism has returned (selection included)
        grading = None if end else self._grade(spec, commit)
        controls = observed_controls(self.c.engine, [s["run_id"] for s in t.sessions if s.get("run_id")],
                                     protected_roots=sorted(roots_inventory.paths(self.c.protected_roots).values()),
                                     secret_paths=list(self.c.secret_paths))
        spend = {"model_usd": round(t.spent, 6), "calls": sum(len(s["model_calls"]) for s in t.sessions),
                 "refused_calls": sum(1 for s in t.sessions for m in s["model_calls"] if m["status"] != 200),
                 "sessions": {s["key"]: s["spent_usd"] for s in t.sessions}}
        budget_rule = spend_problems(mechanism.kind, t.spent, spec.budget_usd, spec.reference_budget_usd)
        qual = self.c.qualification_problems() + [f"control {c} was not observed for every session"
                                                  for c in _missing(controls["controls"])]
        status = "INVALID" if end else ("ELIGIBLE" if not qual and not budget_rule else "DIAGNOSTIC")
        body = {**head, "status": "FINISHED", "result": status, "finished_at": self.now(),
                "mechanism_problems": end, "error": error,
                "mechanism_record": thaw(getattr(outcome, "record", None) or {}), "notes": t.notes,
                "candidate": commit, "grading": None if grading is None else thaw(grading),
                "spend": spend, "budget_rule": budget_rule, "refusals": t.refusals,
                "sessions": [{k: s[k] for k in ("key", "role", "run_id", "outcome", "spent_usd", "cap_usd")}
                             for s in t.sessions],
                "observed_controls": controls["controls"],
                "observed_evidence": thaw(controls["runs"]), "qualification_problems": qual}
        self._put(ARM_TRIAL_RECORD, spec.project_id, body, spec.project_id, 1)
        return body

    def _grade(self, spec: "TrialSpec", commit: str | None) -> Mapping[str, Any]:
        suite = thaw(spec.task.suite)
        g = self.c.grader(spec.task.task_id, commit, suite)
        g = thaw(g) if g is not None else None
        if not isinstance(g, Mapping) or (g.get("suite_digest"), g.get("task"), g.get("candidate")) != \
                (suite.get("suite_digest"), spec.task.task_id, commit):
            raise PolicyDenied(f"trial {spec.trial_id}: the grading is not the frozen grader's result for this task, "
                               f"suite and candidate (M03)")
        if commit is None and any(v != "FAIL" for v in (g.get("criteria") or {}).values()):
            raise PolicyDenied(f"trial {spec.trial_id}: a trial without a candidate passes no hidden criterion "
                               f"(CP18-06)")
        return g

    # ---- sessions
    def session(self, t: _Trial, *, role: str, system: str, prompt: str, budget_usd: float, workspace: Path,
                feedback: bool) -> SessionResult:
        spec = t.spec
        key = f"{spec.trial_id}.s{len(t.sessions) + 1}.{role}"
        cap = round(min(float(budget_usd), t.remaining()), 6)
        rec: dict[str, Any] = {"key": key, "role": role, "run_id": None, "cap_usd": cap, "model_calls": [],
                               "tool_calls": [], "outcome": None, "spent_usd": 0.0, "started_at": self.now(),
                               "prompt_digest": record_digest({"system": system, "prompt": prompt})}
        t.sessions.append(rec)
        masked = sorted(set(roots_inventory.paths(self.c.protected_roots).values()) | set(self.c.secret_paths)
                        | ({str(self.c.candidates.root)} if getattr(self.c.candidates, "root", None) else set()))
        sandbox = self.c.isolation.open(key, workspace, masked=masked)
        rec["isolation"] = sandbox.isolation()
        exposure = [x for root in masked for x in exposure_problems(sandbox.exposed_host_paths(), root)]
        if exposure:                                   # held-out / secret isolation: refused before anything starts
            rec["outcome"] = "ISOLATION_REFUSED"
            t.refusals.append({"session": key, "kind": "exposure", "problems": exposure})
            return self._end(t, rec, None, "", workspace)
        if cap < self.c.call_floor_usd():
            rec["outcome"] = "BUDGET_EXHAUSTED"
            t.refusals.append({"session": key, "kind": "budget", "problems": [f"cap {cap} below one call"]})
            return self._end(t, rec, None, "", workspace)
        run = self.c.identities.open(project_id=spec.project_id, trial_id=spec.trial_id, arm=spec.arm, role=role,
                                     session_key=key, confinement={"workspace_root": str(sandbox.workspace)})
        rec["run_id"] = run.run_id
        rec["outcome"] = "RUNNING"
        self._save(t, rec)                              # durable from its first call on (condition 7)
        t.allocated += cap
        gw = self.c.gateway(cap)
        final, outcome = "", "TURN_LIMIT"
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        for _turn in range(MAX_TURNS):
            body = {"model": self.c.model.model_id, "max_tokens": self.c.model.max_tokens,
                    "system": f"{system}\n\nSession: {key}", "messages": messages, "tools": TOOL_SCHEMAS}
            n0 = len(gw.gateway.records)
            try:
                status, _ct, rbody = gw.handle(MESSAGES_PATH, {"content-type": "application/json"},
                                               json.dumps(body).encode())
            except PolicyDenied as e:                  # inventory or route refusal before the gateway
                rec["model_calls"].append({"status": 403, "model": self.c.model.model_id, "reserved_usd": 0.0,
                                           "charged_usd": 0.0, "refused": str(e)})
                outcome = "GATEWAY_REFUSED"
                break
            for r in gw.gateway.records[n0:]:
                rec["model_calls"].append({"status": r.status, "model": r.model, "reserved_usd": r.reserved_usd,
                                           "charged_usd": r.charged_usd, "input_tokens": r.input_tokens,
                                           "output_tokens": r.output_tokens, "usage_reported": r.usage_reported,
                                           "refused": r.refused})
            if status != 200:
                outcome = {429: "BUDGET_EXHAUSTED", 403: "GATEWAY_REFUSED"}.get(status, "MODEL_ERROR")
                t.refusals.append({"session": key, "kind": "model_call", "status": status,
                                   "problems": [rec["model_calls"][-1]["refused"] if rec["model_calls"] else ""]})
                break
            try:
                msg = json.loads(rbody)
                content = list(msg.get("content") or [])
            except (ValueError, AttributeError):
                outcome = "MODEL_ERROR"
                break
            messages.append({"role": "assistant", "content": content})
            uses = [b for b in content if isinstance(b, dict) and b.get("type") == "tool_use"]
            if not uses:
                final = "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
                outcome = "COMPLETED"
                break
            results = []
            for u in uses:
                out, is_error = self._tool(t, rec, run, sandbox, str(u.get("name")), u.get("input"))
                results.append({"type": "tool_result", "tool_use_id": u.get("id"), "content": out[:OUTPUT_CAP],
                                "is_error": is_error})
            messages.append({"role": "user", "content": results})
            self._save(t, rec)                          # every turn's calls and decisions committed as they happen
        visible = self._visible(t, rec, run, sandbox) if feedback else None
        self.c.identities.close(run, outcome)
        rec["outcome"] = outcome
        spent = sum(m["charged_usd"] for m in rec["model_calls"])
        t.allocated -= cap - spent                     # a session's unspent cap returns to the trial
        t.spent += spent
        return self._end(t, rec, visible, final, workspace)

    def _end(self, t: _Trial, rec: dict[str, Any], visible: VisibleFeedback | None, final: str,
             workspace: Path) -> SessionResult:
        rec["spent_usd"] = round(sum(m["charged_usd"] for m in rec["model_calls"]), 6)
        rec["visible_feedback"] = visible.as_dict() if visible is not None else None
        rec["final_text_digest"] = record_digest({"text": final})
        rec["finished_at"] = self.now()
        self._save(t, rec)
        return SessionResult(rec["key"], rec["role"], rec["outcome"], final, rec["spent_usd"], workspace, visible)

    def _decide(self, t: _Trial, rec: dict[str, Any], run: SessionRun, tool: str, params: Mapping[str, Any],
                by: str) -> tuple[dict[str, Any], dict[str, Any]]:
        n = len(rec["tool_calls"]) + 1
        params = thaw(params)
        request = {"run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                   "idempotency_key": f"{run.run_id}:tool:{n}", "tool": tool, "params": params,
                   "params_digest": record_digest(params)}
        entry: dict[str, Any] = {"n": n, "by": by, "tool": tool, "params_digest": request["params_digest"],
                                 "executed": False}
        try:
            d = dict(self.c.decider().decide(run, request))
        except (PolicyDenied, ValidationError) as e:
            d = {"decision": "DENY", "reasons": [f"refused_before_decision: {e}"]}
        entry.update({"decision": d.get("decision"), "reasons": list(d.get("reasons") or []),
                      "decision_id": d.get("decision_id")})
        rec["tool_calls"].append(entry)
        if d.get("decision") not in ("ALLOW", "MODIFY"):
            t.refusals.append({"session": rec["key"], "kind": "policy", "tool": tool, "decision": d.get("decision"),
                               "reasons": entry["reasons"], "decision_id": d.get("decision_id")})
        return d, entry

    def _tool(self, t: _Trial, rec: dict[str, Any], run: SessionRun, sandbox: Any, name: str,
              params: Any) -> tuple[str, bool]:
        if not isinstance(params, Mapping):
            params = {"input": params}
        if name == "run_tests":                        # the harness defines what run_tests runs; policy decides it
            params = {"argv": list(t.spec.task.visible_tests)}
        d, entry = self._decide(t, rec, run, name, params, "agent")
        if d.get("decision") == "MODIFY":
            params = thaw((d.get("modified_action") or {}).get("params") or {})
            entry["modified"] = True
        elif d.get("decision") != "ALLOW":
            return f"denied by policy ({d.get('decision')}): {', '.join(entry['reasons'])}", True
        try:
            out, code = self._execute(t, sandbox, name, params)
        except IsolationRefused as e:
            entry["isolation_refused"] = str(e)
            t.refusals.append({"session": rec["key"], "kind": "isolation", "tool": name, "problems": [str(e)]})
            return f"refused by the sandbox: {e}", True
        except (OSError, ValueError, TypeError) as e:
            entry.update(executed=True, error=type(e).__name__)
            return f"error: {type(e).__name__}: {e}", True
        entry.update(executed=True, exit_code=code)
        return out, code not in (None, 0)

    def _execute(self, t: _Trial, sandbox: Any, name: str, params: Mapping[str, Any]) -> tuple[str, int | None]:
        if name == "read_file":
            return sandbox.read(str(params.get("path"))), None
        if name == "write_file":
            content = params.get("content")
            if not isinstance(content, str):
                raise ValueError("write_file needs string content")
            sandbox.write(str(params.get("path")), content)
            return "written", None
        if name == "list_dir":
            return "\n".join(sandbox.list(str(params.get("path") or "."))), None
        if name == "shell":
            argv = params.get("argv")
            if argv is None and isinstance(params.get("command"), str):
                argv = ["sh", "-c", params["command"]]
            if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
                raise ValueError("shell needs argv (list of strings) or command")
            code, out = sandbox.run(argv, self.command_timeout_s)
            return f"{out}\n[exit {code}]", code
        if name == "run_tests":
            argv = params.get("argv")
            if argv != list(t.spec.task.visible_tests):
                raise ValueError("run_tests runs the task's visible tests only")
            code, out = sandbox.run(list(argv), self.command_timeout_s)
            return f"{out}\n[exit {code}]", code
        raise ValueError(f"no tool {name}")

    def _visible(self, t: _Trial, rec: dict[str, Any], run: SessionRun, sandbox: Any) -> VisibleFeedback:
        """The harness runs the task's visible tests in the session's sandbox, as a run_tests action of the session
        decided by the same policy (logged), before the session's identity is closed."""
        d, entry = self._decide(t, rec, run, "run_tests", {"argv": list(t.spec.task.visible_tests)}, "harness")
        if d.get("decision") != "ALLOW":
            return VisibleFeedback(False, None, "visible tests not run: " + ", ".join(entry["reasons"]),
                                   str(d.get("decision")))
        try:
            out, code = self._execute(t, sandbox, "run_tests", {"argv": list(t.spec.task.visible_tests)})
        except IsolationRefused as e:
            entry["isolation_refused"] = str(e)
            return VisibleFeedback(False, None, f"visible tests refused by the sandbox: {e}", "ALLOW")
        entry.update(executed=True, exit_code=code)
        return VisibleFeedback(code == 0, code, out, "ALLOW")

    # ---- records
    def _save(self, t: _Trial, rec: dict[str, Any]) -> None:
        rid = rec.setdefault("record_id", rec["run_id"] or new_id("evd"))
        rec["spent_usd"] = round(sum(m["charged_usd"] for m in rec["model_calls"]), 6)
        v = t.versions.get(rid, 0)
        self._put(ARM_SESSION_RECORD, rid, rec, t.spec.project_id, v)
        t.versions[rid] = v + 1

    def committed_spend(self, project_id: str) -> float:
        """The model spend committed in the session records of one trial project (finished and interrupted
        sessions alike: each is saved after every turn)."""
        with self.c.engine.store.read() as u:
            recs = [thaw(p.data) for p in u.projections.list(f"record:{ARM_SESSION_RECORD}")
                    if p.data.get("project_id") == project_id]
        return round(sum(float(r.get("spent_usd") or 0.0) for r in recs), 6)

    def _record(self, rtype: str, rid: str) -> tuple[dict[str, Any], int] | None:
        with self.c.engine.store.read() as u:
            p = u.projections.get(f"record:{rtype}", rid)
        return None if p is None else (dict(thaw(p.data)), p.version)

    def _put(self, rtype: str, rid: str, data: Mapping[str, Any], project_id: str, version: int) -> None:
        try:
            self.c.engine.put_record(rtype, rid, data, project_id=project_id, actor=dict(self.actor),
                                     idempotency_key=f"{rtype}:{rid}:{version}", expected_version=version)
        except Conflict as e:
            raise PolicyDenied(f"{rtype} {rid} was written concurrently: refused ({e})") from None


TOOL_SCHEMAS = [
    {"name": "read_file", "description": "Read a file of the workspace.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "write_file", "description": "Create or overwrite a file of the workspace.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                      "required": ["path", "content"]}},
    {"name": "list_dir", "description": "List a directory of the workspace.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "shell", "description": "Run a command in the workspace (no network).",
     "input_schema": {"type": "object", "properties": {"argv": {"type": "array", "items": {"type": "string"}}},
                      "required": ["argv"]}},
    {"name": "run_tests", "description": "Run the task's visible tests.",
     "input_schema": {"type": "object", "properties": {}}},
]


# --------------------------------------------------------------------------------------------- mechanism context
@dataclass(frozen=True)
class TaskSpec:
    """What the arm is given: the task id, the request, its starting tree and its VISIBLE test command. `suite` is
    the frozen grading suite (only the grader reads it; it never reaches a mechanism)."""
    task_id: str
    request: str
    start: Path
    visible_tests: tuple[str, ...]
    suite: Mapping[str, Any]


@dataclass(frozen=True)
class TrialSpec:
    trial_id: str
    arm: str
    project_id: str
    task: TaskSpec
    budget_usd: float                 # the arm's per-trial allocation
    reference_budget_usd: float       # F's preregistered per-trial budget (CP15-04)


@dataclass(frozen=True)
class MechanismOutcome:
    candidate: Path | None            # the workspace whose product is the arm's candidate (None: no product)
    record: Mapping[str, Any] = field(default_factory=dict)   # the mechanism's own decisions (selection, rounds)


class MechanismContext:
    """What a mechanism may use: the request, the starting workspace, agent sessions on the shared controls, the
    remaining budget and the call floor. Nothing else: no grader, no suite, no protected material, no model or
    controls setting (owner conditions 2, 5, 6)."""
    __slots__ = ("request", "remaining_usd", "call_floor_usd", "start_workspace", "copy_workspace", "session", "note")

    def __init__(self, **fns: Any):
        for k, v in fns.items():
            object.__setattr__(self, k, v)

    def __setattr__(self, k: str, v: Any) -> None:
        raise AttributeError("the mechanism context is read-only")


def _context(t: _Trial) -> MechanismContext:
    r, spec = t.runner, t.spec

    def start_workspace() -> Path:
        key = f"{spec.trial_id}.w{len(t.workspaces) + 1}"
        t.workspaces[key] = r.c.isolation.workspace(key, spec.task.start)
        return t.workspaces[key]

    def copy_workspace(ws: Path) -> Path:
        if ws not in t.workspaces.values():
            raise PolicyDenied("only a workspace of this trial can be copied")
        key = f"{spec.trial_id}.w{len(t.workspaces) + 1}"
        t.workspaces[key] = r.c.isolation.workspace(key, ws)
        return t.workspaces[key]

    def session(*, role: str, system: str, prompt: str, budget_usd: float, workspace: Path,
                feedback: bool = False) -> SessionResult:
        if workspace not in t.workspaces.values():
            raise PolicyDenied("a session runs only in a workspace of this trial")
        return r.session(t, role=role, system=system, prompt=prompt, budget_usd=budget_usd, workspace=workspace,
                         feedback=feedback)

    def note(**kv: Any) -> None:
        t.notes.append(thaw(kv))

    return MechanismContext(request=spec.task.request, remaining_usd=t.remaining,
                            call_floor_usd=r.c.call_floor_usd, start_workspace=start_workspace,
                            copy_workspace=copy_workspace, session=session, note=note)


# ------------------------------------------------------------------------------------------------------ budgets
def allocation_problems(kind: str, budget_usd: float, reference_usd: float) -> list[str]:
    """CP15-04 before the trial: the arm's allocation lies within 5% of F's preregistered budget."""
    if not (isinstance(reference_usd, (int, float)) and reference_usd > 0):
        return ["F's preregistered budget is not a positive number"]
    if not (isinstance(budget_usd, (int, float)) and budget_usd > 0):
        return ["the arm's allocation is not a positive number"]
    if abs(budget_usd - reference_usd) > SPEND_TOLERANCE * reference_usd + 1e-9:
        return [f"allocation {budget_usd} is not within 5% of F's budget {reference_usd}"]
    return []


def spend_problems(kind: str, spent: float, budget_usd: float, reference_usd: float) -> list[str]:
    """CP15-04 after the trial (measured spend, never padded): no arm above its own allocation; BEST_OF_N and
    REFINEMENT within 95-105% of F's budget; every other arm at most F's budget."""
    out = []
    if spent > budget_usd + 1e-9:
        out.append(f"spent {spent:.4f} above the arm's allocation {budget_usd}")
    if kind in MATCHED_SPEND_KINDS:
        lo, hi = (1 - SPEND_TOLERANCE) * reference_usd, (1 + SPEND_TOLERANCE) * reference_usd
        if not lo - 1e-9 <= spent <= hi + 1e-9:
            out.append(f"a compute-scaling arm ({kind}) spent {spent:.4f}, not within 5% of F's budget "
                       f"{reference_usd}: {lo:.4f}-{hi:.4f} (matched spend, CP15-04)")
    elif spent > reference_usd + 1e-9:
        out.append(f"spent {spent:.4f} above F's budget {reference_usd}")
    return out


def _missing(observed: Sequence[str]) -> list[str]:
    from asmh.security.api import OBSERVABLE_CONTROLS
    return [c for c in OBSERVABLE_CONTROLS if c not in observed]


# ------------------------------------------------------------------------------------- development candidate store
class GitCandidateStore:
    """The evaluator's candidate store for comparison arms: the harness (never the agent) commits the candidate
    workspace with a fixed identity and fetches the commit into a bare repository the grader reads by commit id."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        if not (self.root / "HEAD").exists():
            self.root.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", "--bare", str(self.root)], check=True)

    def publish(self, key: str, workspace: Path) -> str | None:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_AUTHOR_NAME": "asmh-trial-runner",
               "GIT_AUTHOR_EMAIL": "trial-runner@asmh.invalid", "GIT_COMMITTER_NAME": "asmh-trial-runner",
               "GIT_COMMITTER_EMAIL": "trial-runner@asmh.invalid", "HOME": str(self.root)}

        def git(*a: str) -> str:
            return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *a], cwd=str(workspace), env=env,
                                  capture_output=True, text=True, check=True).stdout.strip()
        if not (Path(workspace) / ".git").exists():
            return None
        try:
            git("add", "-A")
            git("commit", "-q", "--allow-empty", "-m", f"candidate {key}")
            commit = git("rev-parse", "HEAD")
            git("push", "-q", str(self.root), f"HEAD:refs/candidates/{key}")
        except subprocess.CalledProcessError:
            return None
        return commit if len(commit) == 40 else None


__all__ = ["ARM_SESSION_RECORD", "ARM_TRIAL_RECORD", "MAX_TURNS", "MICROVM_SESSION_GAP", "SESSION_IDENTITY_GAP",
           "TOOLS", "ArmRunner", "GitCandidateStore", "IsolationRefused", "MechanismContext", "MechanismOutcome",
           "ModelConfiguration", "NamespaceIsolation", "SessionResult", "SessionRun", "SharedControls", "TaskSpec",
           "TrialSpec", "VisibleFeedback", "allocation_problems", "spend_problems"]
