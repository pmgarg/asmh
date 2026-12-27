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
              `NamespaceIsolation` is the development implementation (Linux user, mount, network and PID
              namespaces; file tools open every path component by component from a workspace directory descriptor
              with O_NOFOLLOW; isolation class NAMESPACE_NOT_MICROVM, never qualified). A PAID (non-scripted) model
              route is refused unless the isolation is QUALIFIED and the secret-location inventory is non-empty
              (`SharedControls.paid_route_problems`, cold review 1 P2-6): no money is spent on development isolation.
  feedback    best-of-N selection and refinement feedback run the task definition's ORIGINAL visible test files
              (TaskSpec.visible_test_files, read from the task's starting tree before any session), never the
              session's own test files (cold review 1 P2-7), in a HARNESS-OWNED directory that holds only those
              files, the session's copy of the task's product modules (TaskSpec.product_root/product_modules:
              declared, or derived from the visible tests' own imports and the starting tree, cold review 3 N3-06)
              and declared product data (TaskSpec.product_files) and the harness's pytest configuration (cold review
              2 N2-12): nothing else the session wrote (conftest.py,
              pytest.ini, tox.ini, setup.cfg, pyproject.toml, pytest.toml, sitecustomize.py, usercustomize.py, .pth
              files, a module shadowing a test import or the test runner, bytecode) is there; it is ignored and
              reported. The command runs with a scrubbed environment (`env -i`, PYTHONPATH the product's import root
              only, PYTHONNOUSERSITE, PYTHONDONTWRITEBYTECODE, `python -s`) and, for pytest, `-p no:cacheprovider
              --noconftest -c <harness ini> --rootdir <harness dir>`.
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

Harness failures (cold review 1 P1-6): a trial's result is ELIGIBLE, DIAGNOSTIC, INVALID (the mechanism changed or
was relabelled) or INFRASTRUCTURE_FAILURE (the preregistered outcome name: production.INFRASTRUCTURE_OUTCOMES,
results.execution_body infrastructure_failure, protocol analysis.infrastructure_failure_score, never a re-run). Any
error that is not the agent's own product failing (B's identity refusing or failing to open a session or before a
decision, the isolation or the workspace copy failing, a record write failing, the gateway refusing the harness's
request or the transport/provider failing, a provider 429 included: N2-11, the grader port or the candidate store
failing) stops the trial as an INFRASTRUCTURE_FAILURE with its error class: no grading, no candidate, never ELIGIBLE.
Every session is closed in a finally (INTERRUPTED when it did not end normally) and the trial is always written
FINISHED by the same call; only the death of the runner process leaves it STARTED (then refused as above).

Qualification: `qualification_problems()` lists what this composition lacks for a qualified (signed) result; until it
is empty, and B's arm_session_problems is empty for the trial's sessions, an arm execution is DIAGNOSTIC.
`ArmRunner.result_problems(project_id)` re-checks a finished trial from committed state at the time it would be
signed (its sessions through arm_session_problems again). Scripted, model-free execution (a scripted provider behind
the gateway's transport) is how every arm is demonstrated before any benchmark credit is spent (condition 10).
"""
from __future__ import annotations

import ast
import errno
import hashlib
import importlib.metadata
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from asmh.core.api import (TRIAL_RUNNER, Conflict, NotFound, PolicyDenied, ReadView, ValidationError, new_id,
                           record_digest, thaw)
from asmh.evals import protected_roots as roots_inventory
from asmh.evals.arms import ArmMechanism, mechanism_problems
from asmh.evals.protocol import MATCHED_SPEND_KINDS
from asmh.evals.runner import require_separated_grader
from asmh.core.api import bounded
from asmh.security.api import (RESERVATION_BENCHMARK, ArmSessionPolicy, ArmSessions, RoutedGateway,
                               WorkloadIdentityIssuer,
                               arm_session_permissions, arm_session_problems, exposure_problems, observed_controls,
                               transport_paid)
from asmh.core.api import workdirs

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
        # checkpoint 30 cold review C1 (finding 1): every tool call re-verifies the project's owner-signed data
        # admission on the plane (as a K2 run's); a plane without the check refuses every call (fail closed)
        admitted = getattr(cp, "data_admission", None)
        decider = arm_session_permissions(cp.policy_engine, sessions, project_part_of=project_part_of,
                                          data_admission_of=admitted if callable(admitted) else None)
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

    def put(self, path: str, data: bytes) -> None: ...

    def list(self, path: str) -> list[str]: ...

    def run(self, argv: Sequence[str], timeout: float) -> tuple[int, str]: ...


class IsolationPort(Protocol):
    CLASS: str
    QUALIFIED: bool

    def workspace(self, key: str, source: Path) -> Path: ...

    def open(self, key: str, workspace: Path, *, masked: Sequence[str]) -> Sandbox: ...


class IsolationRefused(Exception):
    """A sandbox operation the isolation refused (outside the workspace, a link, a masked location, no isolation)."""


class IsolationUnavailable(IsolationRefused):
    """The isolation itself cannot run here (a harness failure, never the agent's doing: cold review 1 P1-6)."""


# ------------------------------------------------------------------------------------- development isolation
_DIR_OPEN = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_LEAF = os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)     # never follow a link; never block on a FIFO


def _special(src: str, names: list[str]) -> set[str]:
    """copytree ignore: sockets, FIFOs and devices a session left in its workspace are not copied (a FIFO would block
    the copy; none is product content)."""
    out = set()
    for n in names:
        try:
            m = os.lstat(os.path.join(src, n)).st_mode
        except OSError:
            continue
        if not (stat.S_ISREG(m) or stat.S_ISDIR(m) or stat.S_ISLNK(m)):
            out.add(n)
    return out


class NamespaceIsolation:
    """Development session isolation: a per-session copy of the workspace; file tools confined to it WITHOUT a
    check-then-use window (every path is opened component by component relative to a file descriptor of the
    workspace directory, each component with O_NOFOLLOW: a link anywhere in the path is refused, and a link swapped
    in by a background process between two calls is never followed; '..' is refused); every command in fresh Linux
    user, mount, network and PID namespaces (`unshare -rnm --fork --pid --mount-proc --kill-child`): no network
    device, no host process visible, every process the command left behind killed when it returns (the namespace's
    init exits), every protected root and secret location over-mounted (empty tmpfs, or /dev/null for a file), a
    scrubbed environment. It is NOT a microVM and never qualifies a result (no record:run_isolation is written), and
    no paid model route runs on it (SharedControls.paid_route_problems)."""

    CLASS = "NAMESPACE_NOT_MICROVM"
    QUALIFIED = False
    UNSHARE_FLAGS = ("-rnm", "--fork", "--pid", "--mount-proc", "--kill-child")

    def __init__(self, root: Path | str, *, unshare: str = "unshare"):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.unshare = unshare
        self._available: bool | None = None

    def available(self) -> bool:
        if self._available is None:
            try:
                self._available = subprocess.run([self.unshare, *self.UNSHARE_FLAGS, "true"], capture_output=True,
                                                 timeout=10).returncode == 0
            except (OSError, subprocess.SubprocessError):
                self._available = False
        return self._available

    def workspace(self, key: str, source: Path) -> Path:
        dest = self.root / "ws" / key
        if dest.exists():
            raise IsolationRefused(f"workspace {key} exists already")
        shutil.copytree(source, dest, symlinks=True, ignore=_special)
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
                "processes": "own PID namespace: no host process visible; whatever a command leaves running is "
                             "killed when it returns",
                "filesystem": "workspace only for file tools (opened component by component from a workspace "
                              "directory descriptor, no link followed); for commands the protected and secret "
                              "locations and every other workspace are over-mounted (the rest of the host stays "
                              "readable: not a microVM)",
                "masked": sorted(self.masked), "available": self.iso.available()}

    # ---- file tools: no realpath-then-open window (cold review 1 P2-6)
    def _parts(self, path: str) -> list[str]:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise IsolationRefused("no valid path")
        rel = path
        if os.path.isabs(path):
            ws = str(self.workspace)
            if path.rstrip("/") == ws:
                rel = ""
            elif path.startswith(ws + "/"):
                rel = path[len(ws) + 1:]
            else:
                raise IsolationRefused(f"{path} is outside the session workspace")
        parts = [x for x in rel.split("/") if x not in ("", ".")]
        if ".." in parts:
            raise IsolationRefused(f"{path}: '..' is refused (a path names a location inside the workspace)")
        return parts

    def _refuse_link(self, dfd: int, name: str, path: str, e: OSError) -> None:
        """An O_NOFOLLOW open failed: a link is refused. ELOOP / ENOTDIR on an entry that is now a directory means it
        was a link at the open (swapped since): refused too. Anything else is the plain error (e.g. a file used as a
        directory)."""
        if isinstance(e, FileNotFoundError):
            raise e
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            raise e from None
        if stat.S_ISLNK(st.st_mode) or (e.errno in (errno.ELOOP, errno.ENOTDIR) and stat.S_ISDIR(st.st_mode)):
            raise IsolationRefused(f"{path}: {name} is a link (links are never followed)") from None
        raise e

    def _walk(self, parts: Sequence[str], path: str, *, create: bool = False, replace_links: bool = False) -> int:
        """A descriptor of the directory `parts` names, opened component by component from the workspace's own
        descriptor with O_NOFOLLOW (a link is refused; with `replace_links`, the harness's overlay, it is removed
        and a directory made in its place). The caller closes it."""
        fd = os.open(str(self.workspace), _DIR_OPEN)
        try:
            for name in parts:
                try:
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(name, 0o755, dir_fd=fd)
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                except OSError as e:
                    if not replace_links:
                        self._refuse_link(fd, name, path, e)
                    os.unlink(name, dir_fd=fd)                      # a link or a file: never a directory here
                    os.mkdir(name, 0o755, dir_fd=fd)
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                os.close(fd)
                fd = nfd
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _leaf(self, dfd: int, name: str, path: str, flags: int) -> int:
        try:
            fd = os.open(name, flags | _LEAF, 0o644, dir_fd=dfd)
        except OSError as e:
            self._refuse_link(dfd, name, path, e)
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise IsolationRefused(f"{path} is not a regular file of the workspace (or has another hard link)")
        return fd

    def read(self, path: str) -> str:
        parts = self._parts(path)
        if not parts:
            raise IsADirectoryError(path)
        dfd = self._walk(parts[:-1], path)
        try:
            fd = self._leaf(dfd, parts[-1], path, os.O_RDONLY)
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            return f.read().decode("utf-8", "replace")

    def write(self, path: str, content: str) -> None:
        self._write(path, content.encode("utf-8"), create_dirs=True, replace_links=False)

    def put(self, path: str, data: bytes) -> None:
        """The harness's overlay of a file it owns (the task's original visible tests): whatever the session left at
        that path or on the way to it (a link, a file, a modified test) is replaced; nothing outside is touched."""
        self._write(path, data, create_dirs=True, replace_links=True)

    def _write(self, path: str, data: bytes, *, create_dirs: bool, replace_links: bool) -> None:
        parts = self._parts(path)
        if not parts:
            raise IsADirectoryError(path)
        dfd = self._walk(parts[:-1], path, create=create_dirs, replace_links=replace_links)
        try:
            if replace_links:
                try:
                    os.unlink(parts[-1], dir_fd=dfd)
                except FileNotFoundError:
                    pass
            fd = self._leaf(dfd, parts[-1], path, os.O_WRONLY | os.O_CREAT)
        finally:
            os.close(dfd)
        with os.fdopen(fd, "wb") as f:
            f.truncate(0)
            f.write(data)

    def list(self, path: str) -> list[str]:
        parts = self._parts(path or ".")
        fd = self._walk(parts, path or ".")
        try:
            out = []
            for n in os.listdir(fd):
                if n == ".git":
                    continue
                st = os.stat(n, dir_fd=fd, follow_symlinks=False)
                out.append(n + ("/" if stat.S_ISDIR(st.st_mode) else ""))
            return sorted(out)
        finally:
            os.close(fd)

    def run(self, argv: Sequence[str], timeout: float) -> tuple[int, str]:
        if not self.iso.available():
            raise IsolationUnavailable("no namespace isolation on this host: commands are refused (fail closed)")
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
        # the setup marks its own success just before the command runs (the command runs only after every mount
        # succeeded, so a missing mark means the sandbox never started: the harness's failure, never the agent's)
        ready = self.iso.root / "stage" / f"{self.workspace.name}.ready"
        ready.unlink(missing_ok=True)
        script = " && ".join(mounts + [f"cd {q(ws)}", f": > {q(str(ready))}", 'exec "$@"'])
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(self.workspace), "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}            # no stale bytecode between sessions on one workspace
        # --fork --pid: the command is the init of its own PID namespace; when it returns the kernel kills every
        # process it left behind (no background process outlives the call to race the file tools); --kill-child:
        # the same when the runner kills unshare on a timeout
        try:
            r = bounded.run([self.iso.unshare, *self.iso.UNSHARE_FLAGS, "--", "sh", "-c", script, "sh", *argv],
                            timeout=timeout, env=env, cwd=str(self.workspace))
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        if not ready.exists():
            raise IsolationUnavailable(f"the namespace sandbox could not be set up (exit {r.returncode}): the "
                                       f"command never ran")
        ready.unlink(missing_ok=True)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")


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

    def paid(self) -> bool:
        """The session route may spend money: B's one rule (`transport_paid`, as RoutedGateway.paid; cold review 2
        N2-09). Only a transport that declares itself unpaid (`paid = False`, ScriptedTransport) is not paid; the
        route's own upstream and any undeclared injected transport (a real provider behind another object) are."""
        return transport_paid(self.transports.get(self.route_for_model().name))

    def paid_route_problems(self) -> list[str]:
        """Cold review 1 P2-6: why a PAID (non-scripted) model route may not run on these controls (empty: it may, or
        the route is scripted). A paid route runs only on QUALIFIED (microVM) session isolation, so the development
        namespace isolation, whose sessions can read the host outside the masked locations, never spends money; and
        only with a non-empty inventory of absolute secret locations, so the deployment's credentials are masked."""
        if not self.paid():
            return []
        out = []
        if getattr(self.isolation, "QUALIFIED", False) is not True:
            out.append(f"a paid model route runs only on qualified (microVM) session isolation, not "
                       f"{getattr(self.isolation, 'CLASS', None)} (cold review 1 P2-6)")
        if not self.secret_paths or not all(isinstance(x, str) and os.path.isabs(x) for x in self.secret_paths):
            out.append("a paid model route runs only with a non-empty inventory of absolute secret locations "
                       "(cold review 1 P2-6)")
        return out

    def gateway(self, cap_usd: float, *, admission: Callable[[], Any] | None = None) -> Any:
        """B's RoutedGateway for one session, its ModelGateway budget the session's cap (reserve before every call).
        A paid route is refused here too unless `paid_route_problems` is empty (defence in depth). `admission` is the
        trial's data-admission port (checkpoint 27 CP26-02), called before every call; the phase class floor of the
        gateway applies with or without it."""
        if not cap_usd > 0:
            raise PolicyDenied("a session needs a positive budget cap")
        refused = self.paid_route_problems()
        if refused:
            raise PolicyDenied("paid model route refused for a comparison-arm session", issues=refused)
        routes = tuple(replace(r, gateway=replace(r.gateway, budget_usd=float(cap_usd))) for r in self.routes)
        gw = RoutedGateway(self.ledger_run, self.requirements, routes, self.ledger, dict(self.transports),
                           inventory=self.inventory, risk_class=self.risk_class,
                           observed_version=self.observed_version, ledger_path=self.ledger_path,
                           reservation_purpose=self.reservation_purpose or RESERVATION_BENCHMARK,
                           admission=admission)
        if gw.paid() != self.paid():
            raise PolicyDenied("the session gateway's route is not the route the controls checked")
        return gw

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
        self.harness_errors: list[dict[str, Any]] = []   # P1-6: any entry makes the trial an INFRASTRUCTURE_FAILURE
        self.visible_originals: dict[str, bytes] = {}    # P2-7: the task's own visible test files, read at the start
        self.product: tuple[str, tuple[str, ...]] = ("", ())   # N2-12: the product's import root and module names
        self.product_files: tuple[str, ...] = ()        # N3-06: the product's data paths the visible tests read

    def remaining(self) -> float:
        return max(self.spec.budget_usd - self.allocated, 0.0)


class HarnessFailure(Exception):
    """A harness-side failure inside an arm trial (cold review 1 P1-6): the session's identity, isolation, workspace,
    records, model route or transport failed, or the policy entry refused before deciding. Never the agent's own
    product failing. The session ends (its identity closed INTERRUPTED), the trial stops and is recorded FINISHED
    with result INFRASTRUCTURE_FAILURE and the error class: never graded, never an eligible all-FAIL."""

    def __init__(self, message: str, *, error_class: str, outcome: str = "HARNESS_ERROR"):
        super().__init__(message)
        self.error_class, self.outcome = error_class, outcome


INFRASTRUCTURE_FAILURE = "INFRASTRUCTURE_FAILURE"     # the preregistered outcome name (asmh.evals.production,
#                                                       results.execution_body infrastructure_failure; protocol
#                                                       analysis.infrastructure_failure_score: never a re-run)
TRIAL_RESULTS = ("ELIGIBLE", "DIAGNOSTIC", "INVALID", INFRASTRUCTURE_FAILURE)


# The errors of a file tool that the agent's own request causes (a missing path, a file used as a directory, a link, a
# FIFO, permissions it set itself): returned to the agent. Any other OSError (no space, I/O error, out of
# descriptors or memory, read-only file system) is the host failing: a harness failure (P1-6).
AGENT_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.EEXIST, errno.ENOTEMPTY,
                          errno.ENAMETOOLONG, errno.EINVAL, errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENXIO,
                          errno.ETXTBSY, errno.EFBIG, errno.E2BIG})


def _error_text(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:2000]


def _error_type(body: bytes) -> str | None:
    """The `error.type` of a JSON error answer (None: not one)."""
    try:
        err = json.loads(body).get("error")
    except (ValueError, AttributeError, TypeError):
        return None
    return err.get("type") if isinstance(err, dict) and isinstance(err.get("type"), str) else None


def _own_budget_refusal(status: int, body: bytes, records: Sequence[Any]) -> bool:
    """Cold review 2 N2-11: a 429 is the session's OWN budget exhaustion only when B's ModelGateway refused the call
    itself at its reservation: exactly one usage record for the call, status 429, a refusal reason, nothing reserved
    and nothing charged (the call was never forwarded), and the gateway's own `budget_exhausted` answer. A provider's
    429 (rate limit) is passed through by the gateway as a forwarded call (reserved, no refusal reason): never this."""
    if status != 429 or len(records) != 1:
        return False
    r = records[0]
    return (r.status == 429 and isinstance(r.refused, str) and bool(r.refused) and r.reserved_usd == 0
            and r.charged_usd == 0 and _error_type(body) == "budget_exhausted")


def _original_files(start: Path, rels: Sequence[str]) -> dict[str, bytes]:
    """P2-7: the task definition's visible test files, read from the task's starting tree (never a workspace) before
    any session runs; a link, '..' or a missing file is refused."""
    if not rels:
        raise PolicyDenied("the task names no visible test files (TaskSpec.visible_test_files): best-of-N selection "
                           "and refinement feedback run the task's own visible tests, never the workspace's")
    out: dict[str, bytes] = {}
    for rel in rels:
        parts = [x for x in str(rel).split("/") if x not in ("", ".")]
        if not parts or ".." in parts or os.path.isabs(str(rel)):
            raise PolicyDenied(f"visible test file {rel!r} is not a path inside the task's starting tree")
        fd = os.open(str(start), _DIR_OPEN)
        try:
            for name in parts[:-1]:
                nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                os.close(fd)
                fd = nfd
            leaf = os.open(parts[-1], os.O_RDONLY | _LEAF, dir_fd=fd)
        except OSError as e:
            raise PolicyDenied(f"visible test file {rel!r} cannot be read from the task's starting tree: "
                               f"{type(e).__name__}") from None
        finally:
            os.close(fd)
        with os.fdopen(leaf, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise PolicyDenied(f"visible test file {rel!r} is not a regular file")
            out["/".join(parts)] = f.read()
    return out


# Cold review 2 N2-12: the files that steer a Python test run from the directory it runs in (pytest configuration and
# conftest, interpreter start-up hooks). None of them is ever put where the harness runs the visible tests; the task's
# own visible test files may not be one either (the harness runs them under its own configuration).
STEERING_FILES = frozenset({"conftest.py", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini",
                            "setup.cfg", "pyproject.toml", "sitecustomize.py", "usercustomize.py"})
# names a product module may not have: it would shadow the interpreter's own modules, the test runner or a start-up
# hook on the visible tests' path
RESERVED_MODULES = frozenset(getattr(sys, "stdlib_module_names", ())) | frozenset(
    {"pytest", "_pytest", "py", "pluggy", "iniconfig", "packaging", "conftest", "sitecustomize", "usercustomize",
     "setup", "asmh", "__main__", "__pycache__"})
VISIBLE_INI = ".asmh-visible-pytest.ini"            # the harness's pytest configuration (an empty [pytest] section)
_PYTHON = re.compile(r"python(\d+(\.\d+)*)?")
_PYTEST = ("pytest", "py.test")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _steering(name: str) -> bool:
    return name in STEERING_FILES or name.endswith(".pth")


def _clean_rel(rel: str) -> list[str] | None:
    parts = [x for x in str(rel).split("/") if x not in ("", ".")]
    return None if ".." in parts or os.path.isabs(str(rel)) or "\x00" in str(rel) else parts


def _test_tree_names(originals: Mapping[str, bytes]) -> set[str]:
    """Every name the visible test tree itself provides to an import: each directory of a visible file and each
    visible file's module name (a test helper such as tests/vcheck.py is the tree's, never the product's)."""
    out: set[str] = set()
    for rel in originals:
        parts = rel.split("/")
        out.update(parts[:-1])
        out.add(parts[-1].removesuffix(".py"))
    return out


def _imported_modules(originals: Mapping[str, bytes]) -> list[str]:
    """The top-level module names the visible test files import (absolute `import x` / `from x import y`, and
    `importlib.import_module('x')` / `__import__('x')` with a literal name), in file and source order. A relative
    import is the test tree's own. A file that does not parse imports nothing (its run fails on its own)."""
    out: list[str] = []
    for rel, data in sorted(originals.items()):
        if not rel.endswith(".py"):
            continue
        try:
            tree = ast.parse(data, filename=rel)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                out += [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                out.append(node.module.split(".")[0])
            elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) and \
                    isinstance(node.args[0].value, str) and (
                        (isinstance(node.func, ast.Name) and node.func.id == "__import__") or
                        (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")):
                out.append(node.args[0].value.split(".")[0])
    return list(dict.fromkeys(out))


def _installed_modules() -> frozenset[str]:
    """Top-level import names of the third-party distributions installed for the harness's interpreter: libraries the
    visible tests may use (as an oracle, too), never a session's product: a session's module of that name is never
    put on the visible tests' path unless the task declares it."""
    try:
        return frozenset(importlib.metadata.packages_distributions())
    except Exception:                                   # noqa: BLE001  (a broken distribution: nothing is known)
        return frozenset()


def _product(task: "TaskSpec", originals: Mapping[str, bytes]) -> tuple[str, tuple[str, ...]]:
    """N2-12 / cold review 3 N3-06: the task's product, the only code of a session the visible tests import: (import
    root relative to the workspace, top-level module names under it), fixed by the TASK DEFINITION, never by a
    session's workspace:
      declared   TaskSpec.product_modules;
      derived    otherwise: the top-level modules the task's own visible test files import (minus the interpreter's
                 standard library, the test runner and start-up hooks, the visible test tree itself and installed
                 third-party libraries), together with every `<name>.py` and package directory (with __init__.py) of
                 the STARTING tree at the import root that is not part of the visible test tree. A greenfield task
                 (its tests import a package the session creates: expenses, notes, ratelimit) therefore gets the
                 package its tests import, not only what its starting tree held. A product root other than the
                 workspace top must be a directory of the starting tree for a derivation.
    A declared name that would shadow the interpreter's modules, the test runner, a start-up hook or the visible test
    tree is refused (a derived one is left out); a task with no product module is refused before anything starts:
    its visible tests would import nothing of a session's product, so selection and feedback would carry no signal."""
    root_parts = _clean_rel(task.product_root)
    if root_parts is None:
        raise PolicyDenied(f"product root {task.product_root!r} is not a path inside the workspace")
    root = "/".join(root_parts)
    tree = {rel.split("/")[len(root_parts)].removesuffix(".py") for rel in originals
            if rel.split("/")[:len(root_parts)] == root_parts and len(rel.split("/")) > len(root_parts)}
    if task.product_modules:
        names = tuple(task.product_modules)
        bad = [n for n in names if not (isinstance(n, str) and _IDENT.fullmatch(n)) or n in RESERVED_MODULES
               or n in tree]
        if bad:
            raise PolicyDenied(f"product module(s) {bad} are not plain module names, or would shadow the interpreter, "
                               f"the test runner, a start-up hook or the visible test tree (N2-12)")
        return root, names
    base = Path(task.start).joinpath(*root_parts)
    try:
        root_ok = stat.S_ISDIR(os.lstat(base).st_mode) and not any(
            os.path.islink(Path(task.start).joinpath(*root_parts[:i + 1])) for i in range(len(root_parts)))
    except OSError:
        root_ok = False
    if not root_ok:
        raise PolicyDenied(f"the task names no product module (TaskSpec.product_modules) and none can be derived: its "
                           f"product root {root!r} is not a directory of its starting tree")
    found = []
    for n in sorted(os.listdir(base)):
        p = base / n
        if p.is_symlink():
            continue
        name = n.removesuffix(".py") if n.endswith(".py") and p.is_file() else \
            n if p.is_dir() and (p / "__init__.py").is_file() else None
        if name and _IDENT.fullmatch(name) and name not in RESERVED_MODULES and name not in tree:
            found.append(name)
    test_tree = _test_tree_names(originals) | tree
    installed = _installed_modules()
    imported = [n for n in _imported_modules(originals) if _IDENT.fullmatch(n) and n not in RESERVED_MODULES
                and n not in test_tree and (n not in installed or n in found)]
    names = tuple(sorted(set(found) | set(imported)))
    if not names:
        raise PolicyDenied("the task names no product module (TaskSpec.product_modules), its visible tests import "
                           "none and its starting tree has none at the product root: the visible tests would import "
                           "nothing of a session's product")
    return root, names


# a product data file never has these: code, bytecode, an import hook, or a name a test collector picks up
_DATA_REFUSED_SUFFIXES = (".py", ".pyc", ".pyo", ".pyd", ".so", ".pth")


def _data_name_refused(name: str, *, file: bool = False) -> bool:
    """A name no product data path may have: a steering file, code, bytecode, an import hook, the harness's ini, a
    package name of the interpreter or test runner; and, for a file, a test-looking name (a collector such as pytest's
    doctest `test*.txt` would run it)."""
    return _steering(name) or name.endswith(_DATA_REFUSED_SUFFIXES) or name in RESERVED_MODULES or \
        name in ("__pycache__", ".git", VISIBLE_INI) or (file and name.startswith("test"))


def _product_files(task: "TaskSpec", originals: Mapping[str, bytes], product: tuple[str, tuple[str, ...]]
                   ) -> tuple[str, ...]:
    """N3-06: the data paths of a session's product that the visible tests read (TaskSpec.product_files, relative to
    the workspace top): copied into the harness directory at the same place, the way the product modules are. Refused
    unless each is a plain path inside the workspace that is no visible test file (nor holds one), no product module,
    and whose every component is a name no import, start-up hook or test collector acts on."""
    out: list[str] = []
    root, modules = product
    root_parts = root.split("/") if root else []
    module_entries = {n for m in modules for n in (m, f"{m}.py")}
    for rel in task.product_files:
        parts = _clean_rel(rel) if isinstance(rel, str) else None
        if not parts:
            raise PolicyDenied(f"product file {rel!r} is not a path inside the workspace")
        clean = "/".join(parts)
        bad = [x for x in parts if _data_name_refused(x)]
        under_root = parts[:len(root_parts)] == root_parts and len(parts) > len(root_parts)
        top = parts[len(root_parts)] if under_root else None
        if any(o == clean or o.startswith(clean + "/") or clean.startswith(o + "/") for o in originals):
            raise PolicyDenied(f"product file {rel!r} is, holds or lies under a visible test file: the visible tests "
                               f"are the task's own, never a session's (P2-7)")
        if bad or (top is not None and top in module_entries):
            raise PolicyDenied(f"product file {rel!r} is code, a start-up hook, a reserved name or a product module: "
                               f"product files are data the visible tests read (N3-06)")
        out.append(clean)
    return tuple(dict.fromkeys(out))


def _copy_data(src: Path, dst: Path, rel: str, copied: list[str], ignored: list[str]) -> None:
    """Copy one product data path of the session's workspace into the harness directory: regular files and
    directories only (a link, socket, FIFO or device is left out and reported), never a refused name (code, bytecode,
    a start-up hook or a test-looking file) and never over a file already there (a visible test file)."""
    st = os.lstat(src)
    if _data_name_refused(os.path.basename(rel), file=stat.S_ISREG(st.st_mode)):
        ignored.append(rel)
    elif stat.S_ISREG(st.st_mode):
        if os.path.lexists(dst):
            ignored.append(rel)
            return
        fd = os.open(src, os.O_RDONLY | _LEAF)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                ignored.append(rel)
                return
            data = f.read()
        dst.write_bytes(data)
        copied.append(rel)
    elif stat.S_ISDIR(st.st_mode):
        if os.path.lexists(dst) and not stat.S_ISDIR(os.lstat(dst).st_mode):
            ignored.append(rel)
            return
        dst.mkdir(exist_ok=True)
        for n in sorted(os.listdir(src)):
            _copy_data(src / n, dst / n, f"{rel}/{n}", copied, ignored)
    else:
        ignored.append(rel)


def _copy_product(src: Path, dst: Path, rel: str, ignored: list[str]) -> None:
    """Copy one product module or package of the session's workspace into the harness directory: regular files and
    directories only (a link, socket, FIFO or device is left out and reported), never bytecode or a steering file."""
    st = os.lstat(src)
    if stat.S_ISREG(st.st_mode):
        if rel.endswith(".pyc") or _steering(os.path.basename(rel)):
            ignored.append(rel)
            return
        fd = os.open(src, os.O_RDONLY | _LEAF)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                ignored.append(rel)
                return
            data = f.read()
        dst.write_bytes(data)
    elif stat.S_ISDIR(st.st_mode):
        if os.path.basename(rel) == "__pycache__":
            return
        dst.mkdir(exist_ok=True)
        for n in sorted(os.listdir(src)):
            _copy_product(src / n, dst / n, f"{rel}/{n}", ignored)
    else:
        ignored.append(rel)


def _steering_report(ws: Path, root: str, product: Sequence[str], tree: set[str], limit: int = 100) -> list[str]:
    """What the session left in its workspace that would have steered a test run there and that the harness's run
    ignores: steering files anywhere, and top-level modules at the workspace top or the product root that are not the
    product (they could shadow a test import or the test runner)."""
    out: list[str] = []
    for dirpath, dirs, files in os.walk(ws):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        rel = os.path.relpath(dirpath, ws)
        out += [n if rel == "." else f"{rel}/{n}" for n in sorted(files) if _steering(n)]
        if len(out) >= limit:
            return out[:limit]
    for top in dict.fromkeys(("", root)):
        base = ws / top if top else ws
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            continue
        for n in entries:
            name = n.removesuffix(".py")
            if (n.endswith(".py") or (base / n / "__init__.py").exists()) and name not in product and \
                    not _steering(n) and not (top == "" and name in tree):
                out.append(f"{top}/{n}" if top else n)
    return list(dict.fromkeys(out))[:limit]


def _hardened(argv: Sequence[str], hdir: str, product_dir: str) -> list[str]:
    """The visible-test command as the harness runs it: a scrubbed environment (`env -i`: no PYTEST_ADDOPTS, no
    PYTHONSTARTUP, nothing of the session), PYTHONPATH the product's import root only, no user site, no bytecode;
    `python -s` for an interpreter; pytest with no cache, no conftest, the harness's ini and rootdir."""
    a = list(argv)
    pytest_run = os.path.basename(a[0]) in _PYTEST
    if _PYTHON.fullmatch(os.path.basename(a[0])):
        rest = a[1:]
        pytest_run = any(x == "-m" and i + 1 < len(rest) and rest[i + 1] in _PYTEST for i, x in enumerate(rest)) or \
            any(x in ("-mpytest", "-mpy.test") for x in rest)
        a = [a[0], "-s", *rest]
    if pytest_run:
        a += ["-p", "no:cacheprovider", "--noconftest", "-c", f"{hdir}/{VISIBLE_INI}", "--rootdir", hdir]
    env = ["env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", f"HOME={hdir}", "LANG=C.UTF-8",
           f"PYTHONPATH={product_dir}", "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1"]
    return env + a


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
        self._data_admitted(spec.project_id, spec.trial_id)
        inv = roots_inventory.problems(self.c.protected_roots)
        if inv:
            raise PolicyDenied(f"trial {spec.trial_id}: no complete protected-root inventory (CP18-05)", issues=inv)
        paid = self.c.paid_route_problems()
        if paid:                                            # P2-6: no money is spent on development isolation
            raise PolicyDenied(f"trial {spec.trial_id}: the paid model route is refused on these controls",
                               issues=paid)
        originals = _original_files(spec.task.start, spec.task.visible_test_files)
        steer = [rel for rel in originals if _steering(rel.rsplit("/", 1)[-1])]
        if steer:                                           # N2-12: the harness runs them under its own configuration
            raise PolicyDenied(f"trial {spec.trial_id}: visible test file(s) {steer} are test-run configuration or "
                               f"start-up hooks; the harness runs the visible tests under its own configuration "
                               f"(--noconftest, its own ini, no site hooks)")
        product = _product(spec.task, originals)
        product_files = _product_files(spec.task, originals, product)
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
        require_separated_grader(self.c.grader)              # P0EV-01: before the trial's record and any spend
        start_identity = mechanism.config_digest()
        head = {"trial_id": spec.trial_id, "arm": spec.arm, "project_id": spec.project_id, "kind": mechanism.kind,
                "task": spec.task.task_id,
                "config_digest": start_identity, "identity": mechanism.identity(), "controls": self.c.identity(),
                "controls_digest": self.c.digest(), "budget_usd": spec.budget_usd,
                "reference_budget_usd": spec.reference_budget_usd,
                "visible_tests": {"argv_digest": record_digest({"argv": list(spec.task.visible_tests)}),
                                  "files": {k: "sha256:" + hashlib.sha256(v).hexdigest()
                                            for k, v in sorted(originals.items())},
                                  "product": {"root": product[0], "modules": list(product[1])},
                                  **({"product_files": list(product_files)} if product_files else {})},
                "started_at": self.now()}
        self._put(ARM_TRIAL_RECORD, spec.project_id, {**head, "status": "STARTED"}, spec.project_id, 0)
        t = _Trial(self, spec)
        t.mechanism_digest = start_identity
        t.visible_originals = originals
        t.product = product
        t.product_files = product_files
        # P1-6: from here on the trial is always FINISHED by this call (an in-process exception included). Anything
        # that is not the agent's own product failing (the harness's identity, isolation, workspace, records, model
        # route or transport, the grader port, the candidate store) makes it an INFRASTRUCTURE_FAILURE: no grading,
        # never ELIGIBLE. Only the death of the runner process (a BaseException here) leaves it STARTED, and then it
        # is never re-run on a fresh budget (above).
        error: dict[str, str] | None = None
        outcome = None
        try:
            outcome = mechanism.composed.execute(_context(t))
        except Exception as e:                          # noqa: BLE001 - every harness error is classified, not lost
            error = {"class": getattr(e, "error_class", None) or type(e).__name__, "error": _error_text(e),
                     "stage": "mechanism"}
            if not isinstance(e, HarnessFailure):       # (a HarnessFailure is recorded where it happened)
                t.harness_errors.append({"session": None, "kind": "mechanism", "class": error["class"],
                                         "error": error["error"]})
        if error is None and t.harness_errors:          # a harness failure the mechanism did not let through
            error = {**t.harness_errors[0], "stage": "session"}
        end: list[str] = []
        commit, grading, controls, session_problems = None, None, {"controls": [], "runs": {}}, []
        run_ids = [s["run_id"] for s in t.sessions if s.get("run_id")]
        qual: list[str] = []
        try:
            # condition 8: the mechanism that finished is the one that started (no relabelling or change mid-trial)
            end = mechanism_problems(protocol, spec.arm, mechanism, preregistered)
            if mechanism.config_digest() != start_identity:
                end.append("the mechanism's identity changed during the trial")
            if not end and error is None:
                cand_ws = getattr(outcome, "candidate", None)
                commit = self.c.candidates.publish(f"{spec.trial_id}", cand_ws) if cand_ws is not None else None
                # condition 6: the frozen grader runs once, after the mechanism has returned (selection included)
                grading = self._grade(spec, commit)
            controls = observed_controls(self.c.engine, run_ids,
                                         protected_roots=sorted(roots_inventory.paths(self.c.protected_roots).values()),
                                         secret_paths=list(self.c.secret_paths))
            # B's check before anything but DIAGNOSTIC: every session CLOSED, of this arm and this mechanism, written
            # only by the arm session manager (no arm signs another arm's sessions, or sessions someone else wrote)
            session_problems = self.c.identities.problems(run_ids, arm=spec.arm, mechanism_digest=start_identity)
            qual = self.c.qualification_problems() + [f"control {c} was not observed for every session"
                                                      for c in _missing(controls["controls"])] \
                + [f"arm sessions: {x}" for x in session_problems]
        except Exception as e:                          # noqa: BLE001 - the grader port, candidate store, records
            if error is None:
                error = {"class": type(e).__name__, "error": _error_text(e), "stage": "finish"}
            t.harness_errors.append({"session": None, "kind": "finish", "class": type(e).__name__,
                                     "error": _error_text(e)})
            commit = grading = None                     # an infrastructure failure carries no grading
        spend = {"model_usd": round(t.spent, 6), "calls": sum(len(s["model_calls"]) for s in t.sessions),
                 "refused_calls": sum(1 for s in t.sessions for m in s["model_calls"] if m["status"] != 200),
                 "sessions": {s["key"]: s["spent_usd"] for s in t.sessions}}
        budget_rule = spend_problems(mechanism.kind, t.spent, spec.budget_usd, spec.reference_budget_usd)
        if end:
            status = "INVALID"
        elif error is not None:
            status = INFRASTRUCTURE_FAILURE
            commit = grading = None
        else:
            status = "ELIGIBLE" if not qual and not budget_rule else "DIAGNOSTIC"
        body = {**head, "status": "FINISHED", "result": status, "finished_at": self.now(),
                "mechanism_problems": end, "error": None if error is None else error["error"],
                "error_class": None if error is None else error["class"],
                "infrastructure_failure": status == INFRASTRUCTURE_FAILURE,
                "harness_errors": t.harness_errors,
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
    def _masked(self) -> list[str]:
        return sorted(set(roots_inventory.paths(self.c.protected_roots).values()) | set(self.c.secret_paths)
                      | ({str(self.c.candidates.root)} if getattr(self.c.candidates, "root", None) else set()))

    def _harness_failure(self, t: _Trial, rec: dict[str, Any] | None, kind: str, error_class: str, message: str,
                         outcome: str = "HARNESS_ERROR") -> HarnessFailure:
        """Record a harness-side failure (P1-6) in the trial and the session's history; the caller raises it."""
        entry = {"session": None if rec is None else rec["key"], "kind": kind, "class": error_class,
                 "error": str(message)[:2000]}
        t.harness_errors.append(entry)
        if rec is not None:
            rec["harness_error"] = entry
        return HarnessFailure(f"{kind}: {message}", error_class=error_class, outcome=outcome)

    def session(self, t: _Trial, *, role: str, system: str, prompt: str, budget_usd: float, workspace: Path,
                feedback: bool) -> SessionResult:
        spec = t.spec
        key = f"{spec.trial_id}.s{len(t.sessions) + 1}.{role}"
        cap = round(min(float(budget_usd), t.remaining()), 6)
        rec: dict[str, Any] = {"key": key, "role": role, "run_id": None, "cap_usd": cap, "model_calls": [],
                               "tool_calls": [], "outcome": None, "spent_usd": 0.0, "started_at": self.now(),
                               "prompt_digest": record_digest({"system": system, "prompt": prompt})}
        t.sessions.append(rec)
        try:                                           # the harness's own steps before the session: any error is
            masked = self._masked()                    # a harness failure (P1-6), never the agent's
            sandbox = self.c.isolation.open(key, workspace, masked=masked)
            rec["isolation"] = sandbox.isolation()
            exposure = [x for root in masked for x in exposure_problems(sandbox.exposed_host_paths(), root)]
            floor = self.c.call_floor_usd()
        except Exception as e:                         # noqa: BLE001
            rec["outcome"] = "HARNESS_ERROR"
            fail = self._harness_failure(t, rec, "isolation", type(e).__name__, _error_text(e))
            self._end(t, rec, None, "", workspace)
            raise fail from e
        if exposure:                                   # held-out / secret isolation: refused before anything starts
            rec["outcome"] = "ISOLATION_REFUSED"
            t.refusals.append({"session": key, "kind": "exposure", "problems": exposure})
            fail = self._harness_failure(t, rec, "exposure", "IsolationRefused",
                                         "the session's sandbox would expose a protected or secret location",
                                         outcome="ISOLATION_REFUSED")
            self._end(t, rec, None, "", workspace)
            raise fail
        if cap < floor:                                # the mechanism's own budget use: not a harness failure
            rec["outcome"] = "BUDGET_EXHAUSTED"
            t.refusals.append({"session": key, "kind": "budget", "problems": [f"cap {cap} below one call"]})
            return self._end(t, rec, None, "", workspace)
        try:
            run = self.c.identities.open(
                project_id=spec.project_id, trial_id=spec.trial_id, arm=spec.arm, mechanism_digest=t.mechanism_digest,
                role=role, data_classes=sorted(getattr(self.c.requirements, "data_classes", ()) or ()),
                confinement={"workspace_root": str(sandbox.workspace),
                             "outputs_root": str(Path(sandbox.workspace) / OUTPUTS_DIR)})
        except Exception as e:                         # noqa: BLE001 - B's identity refused or failed: harness side
            rec["outcome"] = "IDENTITY_REFUSED"
            t.refusals.append({"session": key, "kind": "identity", "problems": [_error_text(e)]})
            fail = self._harness_failure(t, rec, "identity", type(e).__name__, _error_text(e),
                                         outcome="IDENTITY_REFUSED")
            self._end(t, rec, None, "", workspace)
            raise fail from e
        rec["run_id"] = run.run_id
        rec["k5"] = {"role": run.session.role, "task_kind": run.session.task_kind, "task_id": run.task_id}
        rec["outcome"] = "RUNNING"
        t.allocated += cap
        final, outcome, visible = "", "INTERRUPTED", None
        failure: Exception | None = None
        closed = False
        try:
            self._save(t, rec)                          # durable from its first call on (condition 7)
            final, outcome, visible = self._converse(t, rec, run, sandbox, key, system, prompt, cap, feedback)
            try:                                        # the session and its lease end with its outcome
                self.c.identities.close(run, outcome)
            except (Conflict, NotFound) as e:           # ended by someone else meanwhile: kept in the history
                t.refusals.append({"session": key, "kind": "identity", "problems": [f"close: {e}"]})
                rec["identity_close"] = _error_text(e)
            closed = True
        except Exception as e:                          # noqa: BLE001 - classified below (P1-6)
            failure = e
            outcome = getattr(e, "outcome", None) or "HARNESS_ERROR"
        finally:
            if not closed:                              # an interrupted session never keeps a live identity
                try:
                    self.c.identities.close(run, "INTERRUPTED")
                except (Conflict, NotFound) as e:       # ended by someone else meanwhile: kept in the history
                    t.refusals.append({"session": key, "kind": "identity", "problems": [f"close: {e}"]})
                    rec["identity_close"] = _error_text(e)
                except Exception as e:                  # noqa: BLE001 - never masks the original failure
                    rec["identity_close"] = _error_text(e)
            rec["outcome"] = outcome
            spent = sum(m["charged_usd"] for m in rec["model_calls"])
            t.allocated -= cap - spent                 # a session's unspent cap returns to the trial
            t.spent += spent
        if failure is not None:
            fail = failure if isinstance(failure, HarnessFailure) and rec.get("harness_error") else \
                self._harness_failure(t, rec, "session", getattr(failure, "error_class", None)
                                      or type(failure).__name__, _error_text(failure), outcome=outcome)
            self._end(t, rec, visible, final, workspace)
            raise fail from failure
        return self._end(t, rec, visible, final, workspace)

    def _data_admitted(self, project_id: str, trial_id: str, bound: Mapping[str, Any] | None = None
                       ) -> Mapping[str, Any]:
        """Checkpoint 27 CP26-02 (CR-0025): an arm trial runs only on a project whose data the plane admits in the
        runtime phase (owner-attested synthetic or public provenance, ControlPlane.data_admission); controls that
        were not composed on the plane cannot show it and are refused (fail closed)."""
        plane = self.c.plane
        if plane is None or not callable(getattr(plane, "data_admission", None)):
            raise PolicyDenied(f"trial {trial_id}: the controls were not composed on the plane, so the trial "
                               f"project's data admission cannot be verified (CR-0025, fail closed)")
        now = plane.data_admission(project_id)
        if bound is not None and (now.get("binding_digest"), now.get("seq")) != \
                (bound.get("binding_digest"), bound.get("seq")):
            raise PolicyDenied(f"trial {trial_id}: the project's data admission changed since the session's gateway "
                               f"was built (CR-0025, fail closed)")
        return now

    def _converse(self, t: _Trial, rec: dict[str, Any], run: SessionRun, sandbox: Any, key: str, system: str,
                  prompt: str, cap: float, feedback: bool) -> tuple[str, str, VisibleFeedback | None]:
        """The session's agent loop on its gateway; every tool call through the session's identity and policy."""
        pid, tid = t.spec.project_id, t.spec.trial_id
        bound = self._data_admitted(pid, tid)
        gw = self.c.gateway(cap, admission=lambda: self._data_admitted(pid, tid, bound))
        final, outcome = "", "TURN_LIMIT"
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        for _turn in range(MAX_TURNS):
            body = {"model": self.c.model.model_id, "max_tokens": self.c.model.max_tokens,
                    "system": f"{system}\n\nSession: {key}", "messages": messages, "tools": TOOL_SCHEMAS}
            n0 = len(gw.gateway.records)
            try:
                status, _ct, rbody = gw.handle(MESSAGES_PATH, {"content-type": "application/json"},
                                               json.dumps(body).encode())
            except PolicyDenied as e:                  # inventory, route or ledger refusal before the gateway
                rec["model_calls"].append({"status": 403, "model": self.c.model.model_id, "reserved_usd": 0.0,
                                           "charged_usd": 0.0, "refused": str(e)})
                raise self._harness_failure(t, rec, "model_route", type(e).__name__, _error_text(e),
                                            outcome="GATEWAY_REFUSED") from e
            for r in gw.gateway.records[n0:]:
                rec["model_calls"].append({"status": r.status, "model": r.model, "reserved_usd": r.reserved_usd,
                                           "charged_usd": r.charged_usd, "input_tokens": r.input_tokens,
                                           "output_tokens": r.output_tokens, "usage_reported": r.usage_reported,
                                           "refused": r.refused})
            if status != 200:
                own_budget = _own_budget_refusal(status, rbody, gw.gateway.records[n0:])
                outcome = "BUDGET_EXHAUSTED" if own_budget else \
                    {429: "UPSTREAM_RATE_LIMITED", 403: "GATEWAY_REFUSED"}.get(status, "MODEL_ERROR")
                why = rec["model_calls"][-1]["refused"] if rec["model_calls"] else ""
                t.refusals.append({"session": key, "kind": "model_call", "status": status, "problems": [why]})
                if own_budget:                          # the session's own budget: the mechanism's result
                    break
                # P1-6: the harness built this request; a gateway refusal (403), a 429 that is not the gateway's own
                # budget refusal (the provider's rate limit passed through: cold review 2 N2-11) or an
                # upstream/transport error (5xx and any other status) is a harness failure, never the agent's
                # product failing and never a truncated ELIGIBLE result
                raise self._harness_failure(t, rec, "model_call", f"HTTP{status}",
                                            str(why or _error_type(rbody) or status), outcome=outcome)
            try:
                msg = json.loads(rbody)
                content = list(msg.get("content") or [])
            except (ValueError, AttributeError, TypeError) as e:
                raise self._harness_failure(t, rec, "model_call", type(e).__name__,
                                            "the provider's answer is not a message", outcome="MODEL_ERROR") from e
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
        except Exception as e:                          # noqa: BLE001 - no decision was made: a harness failure
            entry.update({"decision": "DENY", "reasons": [f"refused_before_decision: {_error_text(e)}"],
                          "decision_id": None})
            rec["tool_calls"].append(entry)
            # P1-6: the session's token, lease or record was refused (or the entry failed) before any K6 decision:
            # the session cannot continue under its identity; nothing executes and the trial is not a result
            raise self._harness_failure(t, rec, "identity", type(e).__name__, entry["reasons"][0]) from e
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
        except IsolationUnavailable as e:              # the isolation cannot run: a harness failure (P1-6)
            entry["isolation_refused"] = str(e)
            raise self._harness_failure(t, rec, "isolation", type(e).__name__, str(e)) from e
        except IsolationRefused as e:
            entry["isolation_refused"] = str(e)
            t.refusals.append({"session": rec["key"], "kind": "isolation", "tool": name, "problems": [str(e)]})
            return f"refused by the sandbox: {e}", True
        except OSError as e:
            if e.errno not in AGENT_ERRNOS:            # the host failed (no space, I/O, descriptors): the harness's
                entry.update(executed=True, error=type(e).__name__)
                raise self._harness_failure(t, rec, "tool", type(e).__name__, _error_text(e)) from e
            entry.update(executed=True, error=type(e).__name__)
            return f"error: {type(e).__name__}: {e}", True
        except (ValueError, TypeError) as e:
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
        """The harness runs the task's visible tests for the session, as a run_tests action of the session decided by
        the same policy (logged), before the session's identity is closed. P2-7: the tests that run are the task's
        ORIGINAL visible test files (read from the task definition at the trial's start), never the session's. N2-12:
        they run in a harness-owned directory (its own sandbox) holding only those files, a copy of the session's
        product modules (TaskSpec.product_root / product_modules) and the harness's pytest ini; with a scrubbed
        environment, PYTHONPATH the product's import root, no user site, no bytecode and (pytest) no cache, no
        conftest, the harness's ini and rootdir. Whatever else the session wrote (a conftest.py, a pytest.ini /
        tox.ini / setup.cfg / pyproject.toml / pytest.toml, sitecustomize.py / usercustomize.py, a .pth file, a module
        shadowing a test import or the runner, a link, bytecode) is not there: it changes neither best-of-N selection
        nor refinement feedback, and is reported in the run's entry (`visible_tests.ignored`). The run changes nothing
        in the product workspace.
        NOT a grade (P0EV-01): the product is imported by the tests' process and could write their result. The answer only tells the
        session about itself and chooses among the arm's own samples; what a trial scores comes from the grader port alone."""
        argv = list(t.spec.task.visible_tests)
        d, entry = self._decide(t, rec, run, "run_tests", {"argv": argv}, "harness")
        if d.get("decision") != "ALLOW":
            return VisibleFeedback(False, None, "visible tests not run: " + ", ".join(entry["reasons"]),
                                   str(d.get("decision")))
        key = f"{rec['key']}.visible"
        root, modules = t.product
        ws = Path(sandbox.workspace)
        ignored: list[str] = []
        copied: list[str] = []
        problem: str | None = None
        try:                                            # the harness's own steps: an error here is the harness's
            masked = self._masked()
            with workdirs.held("visible") as tmp:
                src = Path(tmp) / "visible"
                src.mkdir()
                for rel, data in sorted(t.visible_originals.items()):
                    dst = src.joinpath(*rel.split("/"))
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(data)
                (src / VISIBLE_INI).write_bytes(b"[pytest]\n")
                pdir = src.joinpath(*root.split("/")) if root else src
                pdir.mkdir(parents=True, exist_ok=True)
                base = ws
                for part in root.split("/") if root else ():    # the import root: real directories, no link
                    base = base / part
                    try:
                        if not stat.S_ISDIR(os.lstat(base).st_mode):
                            problem = f"{root}: not a directory of the workspace (a link is never followed)"
                    except FileNotFoundError:
                        problem = f"{root}: missing"
                    if problem:
                        break
                for name in modules if problem is None else ():   # the session's product only
                    for entry_name in (name, f"{name}.py"):     # a package and/or a module file
                        rel = f"{root}/{entry_name}" if root else entry_name
                        try:
                            mode = os.lstat(base / entry_name).st_mode
                        except FileNotFoundError:
                            continue
                        if entry_name == name and not stat.S_ISDIR(mode):
                            if stat.S_ISLNK(mode):
                                ignored.append(rel)
                            continue
                        n_ignored = len(ignored)
                        try:
                            _copy_product(base / entry_name, pdir / entry_name, rel, ignored)
                        except OSError as e:    # what the session left there cannot be read: no pass
                            if e.errno not in AGENT_ERRNOS:
                                raise
                            problem = f"{rel}: {type(e).__name__}"
                            continue
                        if not (len(ignored) > n_ignored and ignored[-1] == rel):
                            copied.append(rel)
                data_copied: list[str] = []
                for rel in t.product_files if problem is None else ():   # N3-06: the product's declared data
                    parts = rel.split("/")
                    missing, linked = False, ""
                    for i in range(len(parts) - 1):     # real directories of the workspace only, no link
                        try:
                            if not stat.S_ISDIR(os.lstat(ws.joinpath(*parts[:i + 1])).st_mode):
                                linked = "/".join(parts[:i + 1])
                        except FileNotFoundError:
                            missing = True
                        if missing or linked:
                            break
                    if linked:
                        ignored.append(linked)
                    if missing or linked or not os.path.lexists(ws.joinpath(*parts)):
                        continue
                    dst = src.joinpath(*parts)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        _copy_data(ws.joinpath(*parts), dst, rel, data_copied, ignored)
                    except OSError as e:        # what the session left there cannot be read: no pass
                        if e.errno not in AGENT_ERRNOS:
                            raise
                        problem = f"{rel}: {type(e).__name__}"
                tree = {rel.split("/", 1)[0].removesuffix(".py") for rel in t.visible_originals}
                ignored = list(dict.fromkeys(_steering_report(ws, root, modules, tree) + ignored))
                hdir = self.c.isolation.workspace(key, src)
            vs = self.c.isolation.open(key, hdir, masked=masked)
            exposure = [x for r in masked for x in exposure_problems(vs.exposed_host_paths(), r)]
        except Exception as e:                          # noqa: BLE001
            raise self._harness_failure(t, rec, "visible_tests", type(e).__name__, _error_text(e)) from e
        if exposure:
            raise self._harness_failure(t, rec, "visible_tests", "IsolationRefused",
                                        "the visible-test sandbox would expose a protected or secret location")
        where = str(vs.workspace)
        command = _hardened(argv, where, f"{where}/{root}" if root else where)
        entry["visible_tests"] = {"workspace": "harness", "files": sorted(t.visible_originals),
                                  "product": {"root": root, "modules": list(modules), "copied": copied},
                                  "argv": command, "ignored": ignored}
        if t.product_files:
            entry["visible_tests"]["product_files"] = {"declared": list(t.product_files), "copied": data_copied}
        if problem is not None:
            entry["overlay_refused"] = problem
            return VisibleFeedback(False, None, f"the session's product could not be copied for the visible tests: "
                                                f"{problem}", "ALLOW")
        try:
            code, out = vs.run(command, self.command_timeout_s)
        except IsolationRefused as e:                   # the harness's run of its own tests: never the agent's
            entry["isolation_refused"] = str(e)
            raise self._harness_failure(t, rec, "visible_tests", type(e).__name__, str(e)) from e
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
    the frozen grading suite (only the grader reads it; it never reaches a mechanism). `visible_test_files` are the
    task definition's visible test files (and their support files) relative to `start`: the harness reads them at
    the trial's start and runs THESE, never a session's copy, for selection and feedback (cold review 1 P2-7), with
    the session's `product_modules` (under `product_root`) and declared `product_files` and nothing else of its
    workspace (cold review 2 N2-12, cold review 3 N3-06)."""
    task_id: str
    request: str
    start: Path
    visible_tests: tuple[str, ...]
    suite: Mapping[str, Any]
    visible_test_files: tuple[str, ...] = ()     # P2-7: the task's own visible test files, relative to `start`
    # N2-12: the product the visible tests import: its import root relative to the workspace ("" = the top) and its
    # top-level module / package names there. () = derived from the task definition (cold review 3 N3-06): the modules
    # the visible test files import (minus the standard library, the test runner, the test tree and installed
    # libraries) and every module and package of the STARTING tree at that root that is not part of the visible test
    # tree. Only these are copied from a session's workspace for selection/feedback.
    product_root: str = ""
    product_modules: tuple[str, ...] = ()
    # N3-06: data paths of the product (relative to the workspace top) that the visible tests read, copied from the
    # session's workspace to the same place in the harness directory: regular files and directories only, never code.
    product_files: tuple[str, ...] = ()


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
                                  capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", check=True).stdout.strip()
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


__all__ = ["ARM_SESSION_HISTORY_RECORD", "ARM_TRIAL_RECORD", "INFRASTRUCTURE_FAILURE", "MAX_TURNS",
           "MICROVM_SESSION_GAP", "NO_SESSION_IDENTITY", "SESSION_ROLES", "TRIAL_RESULTS", "ArmSessionIdentity",
           "TOOLS", "ArmRunner", "GitCandidateStore", "HarnessFailure", "IsolationRefused", "IsolationUnavailable",
           "MechanismContext", "MechanismOutcome", "ModelConfiguration", "NamespaceIsolation", "SessionResult",
           "SessionRun", "SharedControls", "TaskSpec", "TrialSpec", "VisibleFeedback", "allocation_problems",
           "spend_problems"]
