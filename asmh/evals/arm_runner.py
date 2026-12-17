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
              human_steps: only F and F-minus have any), so the decider is composed without an approvals service.
  identity    B's session-scoped run identity (`ArmSessionIdentity`, composed by `SharedControls.from_plane` over
              B's asmh.security ArmSessions / WorkloadIdentityIssuer / ArmSessionPolicy on the plane's own engine,
              clock and policy engine, with the deployment's run-token key set, the same one it gives the plane for
              K2 runs): one `record:arm_session` per agent session (its own `run_` id, lease and fencing token, the
              arm, the digest of the arm's mechanism identity, the K5 role and task kind of SESSION_ROLES, the
              session's confinement roots), one bearer run token per session, and EVERY tool call goes through
              `ArmSessionPolicy.permission(bearer, request)` (token verified against the session's live lease, the
              session re-read OPEN, then the RunPermissionDecider). Every session is closed with its outcome (an
              interrupted one as INTERRUPTED). Before a trial can be anything but DIAGNOSTIC, B's
              `arm_session_problems` must find every session CLOSED, of this arm and this mechanism digest, written
              only by the arm session manager. Without a composed identity nothing starts (fail closed, no spend).
  model       B's RoutedGateway per session (route choice by data class, pinned models, request redaction, aggregate
              ledger cover, model inventory when composed) whose ModelGateway reserves each call's worst case before it
              is forwarded and refuses (429) what does not fit the session's cap. The credential is injected host-side
              by the route's `secret()`; no session, sandbox or history ever holds it. Every call's usage record is
              kept (complete expenditure, refused calls included).
  isolation   an `IsolationPort`: the session's sandbox (its workspace is its only filesystem; the network, the
              deployment's protected roots and secret locations are unreachable). Before a session starts, its exposed
              host paths are checked against EVERY protected root and secret location (held-out isolation, condition
              5). The qualified implementation is a microVM session runtime (MICROVM_SESSION_GAP: not built);
              `NamespaceIsolation` is the development implementation (Linux user, mount and network namespaces;
              isolation class NAMESPACE_NOT_MICROVM, never qualified).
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

History (condition 7): `record:arm_session_history` per session, under the session's run id (B's
`record:arm_session` of the same id is the identity, written only by B's session manager; every model call with its
status, reservation, charge and tokens; every tool call with its decision, reasons, decision id and whether it
executed or was refused by the isolation), and `record:arm_trial` under the trial's own project (STARTED, then
FINISHED with the mechanism's own decisions, the candidate, the grading, the spend and the observed controls). A
trial is executed once: a FINISHED trial returns its record, an interrupted one (STARTED without FINISHED) is refused
and stays open with its committed spend (never re-run on a fresh budget).

Qualification: `qualification_problems()` lists what this composition lacks for a qualified (signed) result; until it
is empty, and B's arm_session_problems is empty for the trial's sessions, an arm execution is DIAGNOSTIC.
`ArmRunner.result_problems(project_id)` re-checks a finished trial from committed state at the time it would be
signed (its sessions through arm_session_problems again). Scripted, model-free execution (a scripted provider behind
the gateway's transport) is how every arm is demonstrated before any benchmark credit is spent (condition 10).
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

from asmh.core.api import (TRIAL_RUNNER, Conflict, NotFound, PolicyDenied, ReadView, ValidationError, new_id,
                           record_digest, thaw)
from asmh.evals import protected_roots as roots_inventory
from asmh.evals.arms import ArmMechanism, mechanism_problems
from asmh.evals.protocol import MATCHED_SPEND_KINDS
from asmh.security.api import (RESERVATION_BENCHMARK, ArmSessionPolicy, ArmSessions, RoutedGateway,
                               WorkloadIdentityIssuer,
                               arm_session_permissions, arm_session_problems, exposure_problems, observed_controls)

ARM_SESSION_HISTORY_RECORD = "arm_session_history"   # the runner's history; record:arm_session is B's identity
ARM_TRIAL_RECORD = "arm_trial"
TOOLS = ("read_file", "write_file", "list_dir", "shell", "run_tests")   # names of the policy bundle's tool registry
MAX_TURNS = 60                       # one value for every session of every arm (part of the controls identity)
OUTPUT_CAP = 8000                    # characters of a tool output returned to the model
SPEND_TOLERANCE = 0.05               # CP15-04 (protocol budget.tolerance)
MESSAGES_PATH = "/v1/messages"

NO_SESSION_IDENTITY = (
    "no comparison-arm session identity is composed: arm sessions run only on B's arm-session identity composed on "
    "the control plane (SharedControls.from_plane with the deployment's run-token keys); nothing starts (fail closed)")
MICROVM_SESSION_GAP = (
    "the comparison-arm session isolation is not a microVM session runtime: no IsolationPort with QUALIFIED=True "
    "exists that boots one Firecracker microVM per arm session (B's MicrovmRuntime, named by the session's run id), "
    "executes the session's file and command tools inside it, and has B's IsolationRecorder write "
    "record:run_isolation (BOOTING, then EXITED with the exposed host paths) under the OPEN arm session's run id; "
    "until then sandbox, secret isolation and protected-test isolation are not observed for the arm's sessions")
# The K5 role and task kind each arm session role runs as (ASMH's role matrix: sched admission ROLE_OF, adapters
# KIND_ROLE, B's deny floor). Builders write their workspace; DESIGN is the planner kind whose documents are written in
# the workspace (the other planner kinds, ELICITATION and PLANNING, are no-effect kinds whose writes the floor confines
# to outputs/); QA is a verifier VERIFICATION_JOB: it cannot change the product, its own checks go to outputs/ only.
SESSION_ROLES: dict[str, tuple[str, str]] = {
    "developer": ("builder", "IMPLEMENTATION"),
    "spec_implement": ("builder", "IMPLEMENTATION"),
    "planner": ("planner", "DESIGN"),
    "spec_specify": ("planner", "DESIGN"),
    "spec_plan": ("planner", "DESIGN"),
    "spec_tasks": ("planner", "DESIGN"),
    "qa": ("verifier", "VERIFICATION_JOB"),
}
OUTPUTS_DIR = "outputs"                # a session's outputs root, inside its workspace (B's floor: outputs/<name>)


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


@dataclass(eq=False)
class SessionRun:
    """One OPEN arm session as the runner holds it: B's ArmSession (run id, lease, fencing token, own tsk_ id,
    project) and the session's current bearer run token. The token is never written to any record."""
    session: Any
    bearer: str = field(repr=False)
    issued_at: float

    @property
    def run_id(self) -> str:
        return self.session.run_id

    @property
    def lease_id(self) -> str:
        return self.session.lease_id

    @property
    def fencing_token(self) -> int:
        return self.session.fencing_token

    @property
    def task_id(self) -> str:
        return self.session.task_id

    @property
    def project_id(self) -> str:
        return self.session.project_id


class ArmSessionIdentity:
    """The comparison-arm session identity on B's components (module docstring, `identity`). `sessions` is B's
    ArmSessions over the plane's engine; `policy` B's ArmSessionPolicy (its issuer verifies leases against exactly
    these sessions, its decider is B's RunPermissionDecider over the plane's policy engine)."""

    TOKEN_TTL_S = 900                     # B's issuer caps run tokens at 15 minutes
    RENEW_MARGIN_S = 60                   # a token this close to its end is re-issued before the next call

    def __init__(self, sessions: Any, policy: Any, *, engine: Any, clock: Callable[[], float]):
        if getattr(policy, "sessions", None) is not sessions or getattr(sessions, "engine", None) is not engine:
            raise ValidationError("the arm-session policy must verify these arm sessions, kept in this engine")
        self.sessions, self.policy, self.engine, self.clock = sessions, policy, engine, clock

    @classmethod
    def from_plane(cls, cp: Any, *, run_keys: Mapping[str, bytes], run_kid: str) -> "ArmSessionIdentity":
        """B's entry point composed on the control plane `cp`: its engine, clock, store and policy engine, and the
        deployment's run-token key set (`run_keys`, `run_kid`: the ones it gives `cp.run_identity` for K2 runs; a
        K2 run token still never verifies here, nor the reverse, because each issuer checks its own leases). No
        approvals service: baseline arms have no human steps, an ASK stays unanswered."""
        if getattr(cp, "policy_engine", None) is None:
            raise PolicyDenied("the plane composes no policy engine: comparison arms fail closed (checkpoint 21)")
        sessions = ArmSessions(cp.engine, clock=cp.clock.ts)
        issuer = WorkloadIdentityIssuer(run_keys, run_kid, sessions, clock=cp.clock.ts)

        def project_part_of(pid: str) -> Mapping[str, Any] | None:
            with cp.store.read() as u:
                return cp._project_decision_part(ReadView(u), pid)
        decider = arm_session_permissions(cp.policy_engine, sessions, project_part_of=project_part_of)
        return cls(sessions, ArmSessionPolicy(sessions, decider, issuer), engine=cp.engine, clock=cp.clock.ts)

    def open(self, *, project_id: str, trial_id: str, arm: str, mechanism_digest: str, role: str,
             data_classes: Sequence[str], confinement: Mapping[str, str]) -> SessionRun:
        """One arm session: B's record (K5 role and task kind from SESSION_ROLES) and its bearer run token."""
        if role not in SESSION_ROLES:
            raise PolicyDenied(f"arm session role {role!r} has no K5 role and task kind (SESSION_ROLES)")
        k5_role, kind = SESSION_ROLES[role]
        s = self.sessions.open(project_id=project_id, arm=arm, mechanism_digest=mechanism_digest, role=k5_role,
                               task_kind=kind, trial_id=trial_id, data_classes=list(data_classes),
                               confinement=dict(confinement))
        try:
            bearer = self.policy.token(s, ttl_s=self.TOKEN_TTL_S)
        except BaseException:
            self.sessions.close(s.run_id, outcome="TOKEN_REFUSED")
            raise
        return SessionRun(s, bearer, float(self.clock()))

    def permission(self, run: SessionRun, request: Mapping[str, Any]) -> dict[str, Any]:
        """The logged K6 decision of one tool call, through B's authenticated entry (the session's bearer)."""
        if float(self.clock()) >= run.issued_at + self.TOKEN_TTL_S - self.RENEW_MARGIN_S:
            run.bearer, run.issued_at = self.policy.token(run.session, ttl_s=self.TOKEN_TTL_S), float(self.clock())
        return dict(self.policy.permission(run.bearer, request))

    def close(self, run: SessionRun, outcome: str) -> None:
        run.bearer = ""
        self.sessions.close(run.run_id, outcome=outcome)

    def record(self, run_id: str) -> dict[str, Any] | None:
        return self.sessions.record(run_id)

    def problems(self, run_ids: Sequence[str], *, arm: str, mechanism_digest: str) -> list[str]:
        """B's arm_session_problems: why these sessions cannot be signed as `arm`'s mechanism (empty: they can)."""
        return arm_session_problems(self.engine, run_ids, arm=arm, mechanism_digest=mechanism_digest)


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
    `policy_engine` the plane's PolicyEngine; `identities` the ArmSessionIdentity composed on the same plane (None:
    not composed, fail closed);
    `routes`, `ledger`, `ledger_run`, `transports`, `requirements`, `inventory`, `observed_version`, `risk_class`: B's
    RoutedGateway composition (the plane's routing table, the aggregate ledger and the trial batch's reservation);
    `isolation` the session IsolationPort; `protected_roots` the deployment's protected-root inventory;
    `secret_paths` the deployment's secret locations; `model` the one ModelConfiguration;
    `grader(task, candidate_commit | None, suite)` the trial's frozen grader port; `candidates.publish(key,
    workspace) -> commit | None` the evaluator's candidate store the grader reads."""
    engine: Any
    policy_engine: Any
    identities: ArmSessionIdentity | None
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
    # cold review cp21 P1-1/P1-2: a paid session route re-checks the batch's reservation in the authoritative ledger
    # file (the governance ref's copy, never the checkout's) under the BENCHMARK purpose unless composed otherwise
    ledger_path: Any = None
    reservation_purpose: Any = None

    @classmethod
    def from_plane(cls, cp: Any, *, run_keys: Mapping[str, bytes], run_kid: str, **kw: Any) -> "SharedControls":
        """The plane's own components: its engine and policy engine (never another instance), and B's arm-session
        identity composed on them (ArmSessionIdentity.from_plane) with the deployment's run-token key set
        (`run_keys`, `run_kid`: what it passes to `cp.run_identity(keys, kid)` for K2 runs). A caller cannot supply
        another identity."""
        if getattr(cp, "policy_engine", None) is None:
            raise PolicyDenied("the plane composes no policy engine: comparison arms fail closed (checkpoint 21)")
        if "identities" in kw:
            raise PolicyDenied("the arm-session identity is composed on the plane here, never supplied by a caller")
        return cls(engine=cp.engine, policy_engine=cp.policy_engine, plane=cp,
                   identities=ArmSessionIdentity.from_plane(cp, run_keys=run_keys, run_kid=run_kid), **kw)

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
        ids = self.identities
        if ids is None or ids.engine is not getattr(cp, "engine", None) \
                or getattr(ids.policy.decider, "engine", None) is not getattr(cp, "policy_engine", None):
            out.append("the arm-session identity is not B's composed on the plane's engine and policy engine")
        plane_gaps = getattr(cp, "model_inventory_problems", None)
        if callable(plane_gaps) and not plane_gaps() and self.inventory is None:
            out.append("the plane's model gateways gate the model inventory; the arms' gateways do not")
        return out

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
                             observed_version=self.observed_version, ledger_path=self.ledger_path,
                             reservation_purpose=self.reservation_purpose or RESERVATION_BENCHMARK)

    # ---- identity of the controls
    def identity(self) -> dict[str, Any]:
        reg = getattr(self.policy_engine, "registry", None)
        active = reg.active() if reg is not None and callable(getattr(reg, "active", None)) else None
        bundle = getattr(active[0], "digest", None) if active else None
        return {"policy": {"engine": f"{type(self.policy_engine).__module__}.{type(self.policy_engine).__qualname__}",
                           "bundle_digest": bundle, "decider": "asmh.policy.run_permissions.RunPermissionDecider",
                           "entry": "asmh.security.arm_sessions.ArmSessionPolicy.permission", "approvals": None},
                "identity_port": None if self.identities is None else
                f"{type(self.identities).__module__}.{type(self.identities).__qualname__}",
                "session_roles": {k: list(v) for k, v in sorted(SESSION_ROLES.items())},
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
            out.append(NO_SESSION_IDENTITY)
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
        self.mechanism_digest = ""                # the arm's mechanism identity every session is opened with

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
            raise PolicyDenied(f"trial {spec.trial_id}: {NO_SESSION_IDENTITY}")
        with self.c.engine.store.read() as u:
            if u.projections.get("project", spec.project_id) is None:
                raise PolicyDenied(f"trial {spec.trial_id}: no project {spec.project_id} on the plane (an arm session "
                                   f"runs in its trial's benchmark project)")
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
        t.mechanism_digest = start_identity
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
        run_ids = [s["run_id"] for s in t.sessions if s.get("run_id")]
        controls = observed_controls(self.c.engine, run_ids,
                                     protected_roots=sorted(roots_inventory.paths(self.c.protected_roots).values()),
                                     secret_paths=list(self.c.secret_paths))
        # B's check before anything but DIAGNOSTIC: every session CLOSED, of this arm and this mechanism, written only
        # by the arm session manager (no arm signs another arm's sessions, or sessions someone else wrote, as its own)
        session_problems = self.c.identities.problems(run_ids, arm=spec.arm, mechanism_digest=start_identity)
        spend = {"model_usd": round(t.spent, 6), "calls": sum(len(s["model_calls"]) for s in t.sessions),
                 "refused_calls": sum(1 for s in t.sessions for m in s["model_calls"] if m["status"] != 200),
                 "sessions": {s["key"]: s["spent_usd"] for s in t.sessions}}
        budget_rule = spend_problems(mechanism.kind, t.spent, spec.budget_usd, spec.reference_budget_usd)
        qual = self.c.qualification_problems() + [f"control {c} was not observed for every session"
                                                  for c in _missing(controls["controls"])] \
            + [f"arm sessions: {x}" for x in session_problems]
        status = "INVALID" if end else ("ELIGIBLE" if not qual and not budget_rule else "DIAGNOSTIC")
        body = {**head, "status": "FINISHED", "result": status, "finished_at": self.now(),
                "mechanism_problems": end, "error": error,
                "mechanism_record": thaw(getattr(outcome, "record", None) or {}), "notes": t.notes,
                "candidate": commit, "grading": None if grading is None else thaw(grading),
                "spend": spend, "budget_rule": budget_rule, "refusals": t.refusals,
                "sessions": [{k: s[k] for k in ("key", "role", "run_id", "outcome", "spent_usd", "cap_usd")}
                             for s in t.sessions],
                "observed_controls": controls["controls"],
                "observed_evidence": thaw(controls["runs"]), "arm_session_problems": session_problems,
                "qualification_problems": qual}
        self._put(ARM_TRIAL_RECORD, spec.project_id, body, spec.project_id, 1)
        return body

    def result_problems(self, project_id: str) -> list[str]:
        """Why the finished trial of `project_id` cannot be signed now (empty: it can), from committed state at the
        time of signing: the trial record must be FINISHED and ELIGIBLE, and B's arm_session_problems must still be
        empty for its sessions under its arm and mechanism identity (a session record changed since is caught here)."""
        rec = self._record(ARM_TRIAL_RECORD, project_id)
        if rec is None:
            return [f"no arm trial in project {project_id}"]
        r = rec[0]
        out = [] if r.get("status") == "FINISHED" else [f"the trial is {r.get('status')}, not FINISHED"]
        if r.get("result") != "ELIGIBLE":
            out.append(f"the trial was recorded {r.get('result')}, not ELIGIBLE")
        out += [str(x) for x in r.get("qualification_problems") or ()]
        if self.c.identities is None:
            return out + [NO_SESSION_IDENTITY]
        run_ids = [str(s["run_id"]) for s in r.get("sessions") or () if s.get("run_id")]
        out += [f"arm sessions: {x}" for x in self.c.identities.problems(
            run_ids, arm=str(r.get("arm")), mechanism_digest=str(r.get("config_digest")))]
        return list(dict.fromkeys(out))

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
        try:
            run = self.c.identities.open(
                project_id=spec.project_id, trial_id=spec.trial_id, arm=spec.arm, mechanism_digest=t.mechanism_digest,
                role=role, data_classes=sorted(getattr(self.c.requirements, "data_classes", ()) or ()),
                confinement={"workspace_root": str(sandbox.workspace),
                             "outputs_root": str(Path(sandbox.workspace) / OUTPUTS_DIR)})
        except (PolicyDenied, ValidationError, NotFound, Conflict) as e:
            rec["outcome"] = "IDENTITY_REFUSED"
            t.refusals.append({"session": key, "kind": "identity", "problems": [f"{type(e).__name__}: {e}"]})
            return self._end(t, rec, None, "", workspace)
        rec["run_id"] = run.run_id
        rec["k5"] = {"role": run.session.role, "task_kind": run.session.task_kind, "task_id": run.task_id}
        rec["outcome"] = "RUNNING"
        t.allocated += cap
        closed = False
        try:
            self._save(t, rec)                          # durable from its first call on (condition 7)
            final, outcome, visible = self._converse(t, rec, run, sandbox, key, system, prompt, cap, feedback)
            closed = True
            try:                                        # the session and its lease end with its outcome
                self.c.identities.close(run, outcome)
            except (Conflict, NotFound) as e:           # ended by someone else meanwhile: kept in the history
                t.refusals.append({"session": key, "kind": "identity", "problems": [f"close: {e}"]})
                rec["identity_close"] = f"{type(e).__name__}: {e}"
        finally:
            if not closed:                              # an interrupted session never keeps a live identity
                try:
                    self.c.identities.close(run, "INTERRUPTED")
                except (Conflict, NotFound):
                    pass
        rec["outcome"] = outcome
        spent = sum(m["charged_usd"] for m in rec["model_calls"])
        t.allocated -= cap - spent                     # a session's unspent cap returns to the trial
        t.spent += spent
        return self._end(t, rec, visible, final, workspace)

    def _converse(self, t: _Trial, rec: dict[str, Any], run: SessionRun, sandbox: Any, key: str, system: str,
                  prompt: str, cap: float, feedback: bool) -> tuple[str, str, VisibleFeedback | None]:
        """The session's agent loop on its gateway; every tool call through the session's identity and policy."""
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
        return final, outcome, visible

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
        try:                                            # B's authenticated entry: the session's bearer, then decider
            d = dict(self.c.identities.permission(run, request))
        except (PolicyDenied, ValidationError, Conflict, NotFound) as e:
            d = {"decision": "DENY", "reasons": [f"refused_before_decision: {type(e).__name__}: {e}"]}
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
        self._put(ARM_SESSION_HISTORY_RECORD, rid, rec, t.spec.project_id, v)
        t.versions[rid] = v + 1

    def committed_spend(self, project_id: str) -> float:
        """The model spend committed in the session records of one trial project (finished and interrupted
        sessions alike: each is saved after every turn)."""
        with self.c.engine.store.read() as u:
            recs = [thaw(p.data) for p in u.projections.list(f"record:{ARM_SESSION_HISTORY_RECORD}")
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


__all__ = ["ARM_SESSION_HISTORY_RECORD", "ARM_TRIAL_RECORD", "MAX_TURNS", "MICROVM_SESSION_GAP", "NO_SESSION_IDENTITY",
           "SESSION_ROLES", "ArmSessionIdentity",
           "TOOLS", "ArmRunner", "GitCandidateStore", "IsolationRefused", "MechanismContext", "MechanismOutcome",
           "ModelConfiguration", "NamespaceIsolation", "SessionResult", "SessionRun", "SharedControls", "TaskSpec",
           "TrialSpec", "VisibleFeedback", "allocation_problems", "spend_problems"]
