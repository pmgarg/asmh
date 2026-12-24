"""Session-scoped run identity for comparison-arm sessions (owner decision 2026-12-17 14:13 UTC, "shared run
controls"; FR-EV-13/17/20, LLD C17.3/C17.14, S1.15.2, S1.17.9; review CP18-03).

Arms A-E are not ASMH projects: their agent sessions have no K2 task or execution_run. They still run under the SAME
mandatory enforcement components as F's runs, not copies of them:

* **Identity.** `ArmSessions.open(...)` records one `record:arm_session` per agent session, written only by the arm
  session manager (`asmh-arm-session-manager`). It names the arm, the digest of the arm's actual executable mechanism
  and configuration (computed by the caller from what runs, e.g. EXIT's arm registry), the K5 role and task kind of
  the step the session performs, the data classes and the trial. Its id is a `run_` id and it carries a lease
  (lease id, fencing token, expiry), so B's `WorkloadIdentityIssuer` issues and verifies the session's bearer token
  over `ArmSessions` as its LeaseView, exactly as over K2 leases. A K2 run token is never an arm-session token and
  the reverse (each lease view knows only its own runs). Closing the session ends its lease. The session also gets
  its own `tsk_` id (K5 requires a task id in an agent_role subject); it names no K2 task.
* **Policy.** `arm_session_permissions(...)` is B's `RunPermissionDecider` (the same class the K2 run endpoints use)
  with the session record as its context: every tool call of the session is a K6 `tool.call` decided by the active
  signed bundle, through the deny floor, with the session's confinement roots, and logged as `policy.decided` under
  the session's run id (same rejection limit, same ASK handling). The K6 subject is the session as an agent role. `ArmSessionPolicy.permission(token, request)` is the authenticated entry.
* **Isolation.** `IsolationRecorder` (B's microVM runtime) accepts an OPEN arm session as the run it records, so the
  session's microVM writes the same `record:run_isolation` as a K2 run.
* **Observed controls.** `observed_controls` reads decisions and isolation records by run id, so it observes arm
  sessions with no change. `arm_session_problems(engine, run_ids, arm=, mechanism_digest=)` refuses a set of sessions
  that is not exactly that arm's mechanism (another arm, another digest, not written by the manager, still open):
  no arm can sign another arm's sessions as its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, is_id, new_id, thaw

ARM_SESSION_RECORD = "arm_session"
ARM_SESSION_TYPE = f"record:{ARM_SESSION_RECORD}"
ACTOR = {"id": "asmh-arm-session-manager", "kind": "service"}
ARMS = ("A", "B", "C", "D", "E")
TASK_KINDS = ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN", "IMPLEMENTATION", "REPAIR", "OPERATIONS",
              "VERIFICATION_JOB")                                       # K5 common taskKind
DEFAULT_TTL_S = 4 * 3600


def _digest(v: Any) -> bool:
    return isinstance(v, str) and v.startswith("sha256:") and len(v) == 71 and all(
        c in "0123456789abcdef" for c in v[7:])


@dataclass(frozen=True)
class ArmSession:
    """The run handle the permission decider and the identity issuer see (same attribute names as a K2 run)."""
    run_id: str
    project_id: str
    lease_id: str
    fencing_token: int
    arm: str
    mechanism_digest: str
    role: str
    task_kind: str
    trial_id: str
    task_id: str                     # the session's own tsk_ id (K5 requires one for an agent_role); never a K2 task


class ArmSessions:
    """`record:arm_session` writer and LeaseView. `clock()` returns epoch seconds."""

    def __init__(self, engine: Any, *, clock: Callable[[], float], ttl_s: int = DEFAULT_TTL_S):
        if not isinstance(ttl_s, int) or ttl_s <= 0:
            raise ValidationError("ttl_s is a positive number of seconds")
        self.engine, self.clock, self.ttl_s = engine, clock, ttl_s

    # ---- writer
    def open(self, *, project_id: str, arm: str, mechanism_digest: str, role: str, task_kind: str, trial_id: str,
             data_classes: Iterable[str] = (), confinement: Mapping[str, str] | None = None) -> ArmSession:
        if arm not in ARMS:
            raise ValidationError(f"unknown comparison arm {arm!r} (one of {list(ARMS)})")
        if not _digest(mechanism_digest):
            raise ValidationError("mechanism_digest is the sha256 of the arm's executable mechanism and configuration")
        if not (isinstance(role, str) and role) or task_kind not in TASK_KINDS:
            raise ValidationError("role and a K5 task kind are required")
        if not (isinstance(trial_id, str) and trial_id):
            raise ValidationError("trial_id is required")
        if not is_id(project_id, "prj"):
            raise ValidationError("project_id is a prj_ id")
        with self.engine.store.read() as u:
            if u.projections.get("project", project_id) is None:
                raise NotFound(f"no project {project_id}: an arm session runs in a benchmark project")
        roots = {k: str(v) for k, v in dict(confinement or {}).items() if k in ("workspace_root", "outputs_root") and v}
        run_id, task_id, now = new_id("run"), new_id("tsk"), float(self.clock())
        data = {"run_id": run_id, "task_id": task_id, "arm": arm, "mechanism_digest": mechanism_digest, "role": role,
                "task_kind": task_kind, "trial_id": trial_id, "data_classes": sorted(set(data_classes)),
                "confinement": roots, "lease_id": f"{run_id}#1", "fencing_token": 1,
                "lease_expires": now + self.ttl_s, "status": "OPEN", "opened_at": now}
        self.engine.put_record(ARM_SESSION_RECORD, run_id, data, project_id=project_id, actor=dict(ACTOR),
                               idempotency_key="open")
        return self._handle(run_id, data, project_id)

    def close(self, run_id: str, *, outcome: str) -> None:
        """End the session and its lease (its token stops verifying). Closing twice is refused."""
        with self.engine.store.read() as u:
            p = u.projections.get(ARM_SESSION_TYPE, run_id)
        if p is None:
            raise NotFound(f"no arm session {run_id}")
        d = thaw(p.data)
        if d.get("status") != "OPEN":
            raise Conflict(f"arm session {run_id} is already {d.get('status')}")
        self.engine.put_record(ARM_SESSION_RECORD, run_id, {**d, "status": "CLOSED", "outcome": str(outcome)[:200],
                                                            "closed_at": float(self.clock())},
                               project_id=str(d["project_id"]), actor=dict(ACTOR), idempotency_key="close",
                               expected_version=p.version)

    # ---- readers
    def record(self, run_id: str) -> dict[str, Any] | None:
        if not is_id(run_id, "run"):
            return None
        with self.engine.store.read() as u:
            p = u.projections.get(ARM_SESSION_TYPE, run_id)
        return None if p is None else thaw(p.data)

    def session(self, run_id: str) -> ArmSession | None:
        """The OPEN session with a live lease, or None."""
        d = self.record(run_id)
        if d is None or d.get("status") != "OPEN" or float(d.get("lease_expires", 0)) <= float(self.clock()):
            return None
        return self._handle(run_id, d, str(d["project_id"]))

    def lease(self, run_id: str) -> tuple[int, float] | None:
        """LeaseView for B's WorkloadIdentityIssuer: (fencing token, expiry) of an OPEN session, else None."""
        d = self.record(run_id)
        if d is None or d.get("status") != "OPEN":
            return None
        return int(d["fencing_token"]), float(d["lease_expires"])

    def project_of_open(self, run_id: str) -> str | None:
        d = self.record(run_id)
        return str(d["project_id"]) if d is not None and d.get("status") == "OPEN" else None

    @staticmethod
    def _handle(run_id: str, d: Mapping[str, Any], project_id: str) -> ArmSession:
        return ArmSession(run_id, project_id, str(d["lease_id"]), int(d["fencing_token"]), str(d["arm"]),
                          str(d["mechanism_digest"]), str(d["role"]), str(d["task_kind"]), str(d["trial_id"]),
                          str(d["task_id"]))


def arm_session_permissions(policy_engine: Any, sessions: ArmSessions, *,
                            project_part_of: Callable[[str], Mapping[str, Any] | None],
                            data_admission_of: Callable[[str], Any] | None, approvals: Any = None,
                            rejection_limit: int | None = None) -> Any:
    """B's RunPermissionDecider for arm sessions. `project_part_of(project_id)` gives the K6 project, budget and
    context parts from committed state (the control plane's own `_project_decision_part`); role, task kind, data
    classes and confinement roots come from the session record, never from the request. `data_admission_of(project_id)`
    is the plane's verification of the project's owner-signed data admission (ControlPlane.data_admission: raises
    PolicyDenied when it is absent, altered, no longer verifies or binds another project state); None (no port
    composed) refuses every tool call (fail closed)."""
    from asmh.policy.api import run_permission_decider

    def context_of(run: Any) -> dict[str, Any]:
        d = sessions.record(run.run_id)
        if d is None or d.get("status") != "OPEN":
            raise PolicyDenied(f"{run.run_id} is not an open arm session")
        part = project_part_of(str(d["project_id"]))
        if part is None:
            raise PolicyDenied(f"arm session {run.run_id}: no project {d['project_id']}")
        ctx = {"role": d["role"], "task_kind": d["task_kind"], **dict(part),
               "data_classes": list(d.get("data_classes") or ())}
        if d.get("confinement"):
            ctx["confinement"] = dict(d["confinement"])
        return ctx
    def admission_of(run: Any) -> str | None:
        """Checkpoint 28 cold review D2 (equivalent route): the session's data admission in the runtime phase, the
        same rule as the plane's runs and its model gateway: no usable governance phase profile, or a class of the
        session the phase does not admit, and every tool call of the session is one logged DENY data_admission_refused
        (an ordinary DENY: counted). Checkpoint 30 cold review C1 (finding 1): and the project's owner-signed data
        admission verified NOW (as ControlPlane.run_data_admission does for a K2 run): an admission revoked or altered
        while the session is OPEN refuses its next decision and the answer of one already made
        (ArmSessionPolicy._answer_refusal -> current_refusal). Was: only the profile and classes were checked."""
        from asmh.core.api import RUNTIME_PHASE, class_refusal, phase_profile_problem
        d = sessions.record(run.run_id)
        if d is None or d.get("status") != "OPEN":
            return None                             # refused by context_of as before (not an open session)
        why = phase_profile_problem() or class_refusal(list(d.get("data_classes") or ()), RUNTIME_PHASE)
        if why:
            return why
        if not callable(data_admission_of):
            return "no data admission port is composed for arm sessions (CR-0025, fail closed)"
        try:
            data_admission_of(str(d["project_id"]))
        except PolicyDenied as e:
            return str(e)
        return None                                 # any other failure propagates: the decider refuses (fail closed)
    kw = {} if rejection_limit is None else {"rejection_limit": rejection_limit}
    return run_permission_decider(policy_engine, context_of=context_of, approvals=approvals,
                                  admission_of=admission_of, **kw)


class ArmSessionPolicy:
    """The authenticated entry point of an arm session's tool calls: `permission(bearer, request)` verifies the
    session's run token (B's issuer over `ArmSessions`), loads the OPEN session and returns the logged K6 decision."""

    def __init__(self, sessions: ArmSessions, decider: Any, issuer: Any, *, audience: str = "control_plane_run_api"):
        if getattr(issuer, "leases", None) is not sessions:
            raise ValidationError("the arm-session issuer must verify leases against these arm sessions")
        self.sessions, self.decider, self.issuer, self.audience = sessions, decider, issuer, audience

    def token(self, session: ArmSession, *, ttl_s: int = 900) -> str:
        return self.issuer.issue(run_id=session.run_id, task_id=session.task_id, project_id=session.project_id,
                                 fencing_token=session.fencing_token, audience=self.audience, ttl_s=ttl_s).token

    def permission(self, bearer: str, request: Mapping[str, Any]) -> dict[str, Any]:
        claims = self.issuer.verify_claims(bearer, self.audience)
        session = self.sessions.session(str(claims["run_id"]))
        if session is None or (session.project_id, session.task_id) != (claims.get("project_id"),
                                                                         claims.get("task_id")):
            raise PolicyDenied("the arm session is closed, expired, or not the one this token names")
        d = self.decider.decide(session, request)
        if d.get("decision") != "DENY":
            why = self._answer_refusal(session, request)
            if why is not None:     # checkpoint 30 (review R1a): no decision is answered (nothing executes)
                raise PolicyDenied(f"the arm session's {d.get('decision')} is not answered: {why}",
                                   reason="REQUEST_REFUSED", decision_id=d.get("decision_id"))
        return d

    def _answer_refusal(self, session: ArmSession, request: Mapping[str, Any]) -> str | None:
        """Checkpoint 30 (review R1a, CP27-03 / CP26-02 class): the final authorization check of a non-DENY before it
        is answered to the session, against what holds NOW (the decision only checked the admission when it started):
        the session still OPEN and the same (the arm-session analogue of the run's lease), and the decider's
        `current_refusal` (the session's data admission in the runtime phase and its run admission barrier). A decider
        without the check refuses (fail closed); a check that fails refuses."""
        now = self.sessions.session(session.run_id)
        if now is None or (now.lease_id, now.fencing_token) != (session.lease_id, session.fencing_token):
            return "the arm session is no longer open (closed or expired since the decision)"
        check = getattr(self.decider, "current_refusal", None)
        if not callable(check):
            return "the decider offers no admission check (fail closed)"
        try:
            why = check(now, request)
        except Exception as e:  # noqa: BLE001 - a check that cannot be made refuses the answer
            return f"the admission check failed ({type(e).__name__}: {e})"
        return None if why is None else str(why)


def arm_session_problems(engine: Any, run_ids: Iterable[str], *, arm: str, mechanism_digest: str) -> list[str]:
    """Why these sessions are not exactly `arm`'s mechanism: every run id must be a CLOSED arm session of that arm and
    mechanism digest, each version written by the arm session manager. Empty = they may be signed as that arm."""
    want = sorted(set(run_ids))
    if not want:
        return ["no arm session named (fail closed)"]
    probs: list[str] = []
    latest: dict[str, dict] = {}
    for ev in engine.store.iter_events():
        s = ev.envelope.get("subject") or {}
        if s.get("type") != ARM_SESSION_TYPE or s.get("id") not in want:
            continue
        if (ev.envelope.get("actor") or {}).get("id") != ACTOR["id"]:
            probs.append(f"{s.get('id')}: a version was written by {(ev.envelope.get('actor') or {}).get('id')!r}")
        proj = (ev.payload or {}).get("projection") or {}
        if isinstance(proj.get("data"), Mapping):
            latest[str(s.get("id"))] = thaw(proj["data"])
    for r in want:
        d = latest.get(r)
        if d is None:
            probs.append(f"{r}: not an arm session")
            continue
        if d.get("arm") != arm:
            probs.append(f"{r}: a session of arm {d.get('arm')!r}, not {arm!r}")
        if d.get("mechanism_digest") != mechanism_digest:
            probs.append(f"{r}: mechanism {d.get('mechanism_digest')} is not {mechanism_digest}")
        if d.get("status") != "CLOSED":
            probs.append(f"{r}: session is {d.get('status')}, not CLOSED")
    return probs


__all__ = ["ACTOR", "ARMS", "ARM_SESSION_RECORD", "ArmSession", "ArmSessionPolicy", "ArmSessions",
           "arm_session_permissions", "arm_session_problems"]
