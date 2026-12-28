"""K1 adapter SDK, control-plane side (S1.6.1, S1.6.6; LLD C11.2; K1 sections 2 to 8 and 11).

What this module guarantees for every adapter built on `AdapterBase`, independent of the runtime behind it:

* every request is validated against its normative K5 schema before anything happens, and a request missing any
  field is refused (FR-RT-04, A-ARC-3); every response is validated before it leaves the adapter (FR-RT-08: an
  adapter that would emit a malformed message fails instead of emitting it, nothing is repaired);
* `start` verifies the context bundle digest against the bytes the control plane serves for its ref, and returns the
  same `start-ack` for a repeated idempotency key; the same key with a different request is a `Conflict` (K1 s4);
* `resume` answers RESUMED or RESUME_IMPOSSIBLE (with a reason), never anything else (K1 s6, FR-RT-05);
* `cancel` returns `terminated: true` only when the runtime confirmed termination before the deadline; when the
  deadline passes it raises `CancelDeadlineMissed` and never fabricates a cancel-result (K1 s7, FR-RT-06);
* the adapter holds no authoritative state: it keeps an idempotency cache of its own answers and nothing else.

Runtime-specific behaviour lives in a subclass (`_launch`, `_resume`, `_cancel`, `_declaration`) and, per LLD C11.3,
in that adapter's `compat.py`. The control plane never imports a runtime-specific module.
"""
from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import RUNTIME_PHASE, proposal_form
from asmh.core.interfaces import Conflict, ValidationError, bytes_digest, record_digest
from asmh.schemas import k5

# ----------------------------------------------------------------------------------------------- K1 operation table
# Mirrors design/baseline/05-contracts/k1-operations.yaml (version 1.0.0-draft.2). The developer test
# tests/contract/k1/test_k1_parity.py fails if this table, the B2 run endpoints of trust-zones.yaml and the
# /v1/runs/{runId}/... paths of openapi.yaml differ (FR-RT-14, CHK-03 for the implementation).


# the 409 reasons that mean the run's lease is gone (K1 s5): the shim stops the runtime only on these
LEASE_REASONS = frozenset({"STALE_FENCING_TOKEN", "LEASE_REVOKED", "LEASE_EXPIRED"})


def lease_lost(status: int | None, problem: Any) -> bool:
    """A B2 answer that means the lease is gone: a 409 naming a lease reason, or a 409 naming none (an older or
    foreign control plane: fail safe, the run stops). A 409 naming another reason (IDEMPOTENCY_KEY_REUSED,
    STATE_CONFLICT) refuses that one delivery only."""
    if status != 409:
        return False
    reason = problem.get("reason") if isinstance(problem, Mapping) else None
    return not isinstance(reason, str) or reason in LEASE_REASONS


@dataclass(frozen=True)
class K1Op:
    op: str
    direction: str              # adapter_to_cp | cp_to_adapter | shim_to_cp
    request: str | None         # K5 schema key without the .schema.json suffix
    response: str | None
    timeout_s: float | None     # None: not a request/response timeout (stream or periodic)
    endpoint: str | None        # B2 run endpoint, shim-to-control-plane operations only


K1_OPERATIONS: tuple[K1Op, ...] = (
    K1Op("declare", "adapter_to_cp", None, "runtime/capability-declaration", None, None),
    K1Op("negotiate", "cp_to_adapter", "runtime/negotiate-request", "runtime/negotiate-result", 1.0, None),
    K1Op("start", "cp_to_adapter", "runtime/start-request", "runtime/start-ack", 30.0, None),
    K1Op("heartbeat", "shim_to_cp", "runtime/heartbeat", "runtime/heartbeat-ack", None, "heartbeat"),
    K1Op("events", "shim_to_cp", "runtime/telemetry-batch", None, None, "events"),
    K1Op("permission", "shim_to_cp", "runtime/permission-request", "policy/decision", 0.25, "permission"),
    K1Op("propose", "shim_to_cp", "events/proposal", "runtime/proposal-ack", 5.0, "proposals"),
    K1Op("result", "shim_to_cp", "runtime/run-result", "runtime/result-ack", 30.0, "result"),
    K1Op("resume", "cp_to_adapter", "runtime/resume-request", "runtime/resume-response", 60.0, None),
    K1Op("cancel", "cp_to_adapter", "runtime/cancel-request", "runtime/cancel-result", 60.0, None),
)
OPS: dict[str, K1Op] = {o.op: o for o in K1_OPERATIONS}
RUN_ENDPOINTS: tuple[str, ...] = tuple(o.endpoint for o in K1_OPERATIONS if o.endpoint)
OP_BY_ENDPOINT: dict[str, K1Op] = {o.endpoint: o for o in K1_OPERATIONS if o.endpoint}
SHIM_HEADER: tuple[str, ...] = ("run_id", "lease_id", "fencing_token", "idempotency_key")
HEARTBEAT_INTERVAL_S = 30.0
PERMISSION_TIMEOUT_S = 0.25            # K1 s2: the shim's permission timeout (250 ms, fail closed); frozen
# Checkpoint 28 cold review D3: how the control plane splits the shim's 250 ms (the frozen K1 / NFR-PF-01 numbers are
# unchanged; only the components' shares). The server's window starts when the request is received and is strictly
# shorter than the shim's timeout minus a transport margin, so an answer the server gives at its edge still reaches a
# shim that is waiting for it (pre-fix both were 250 ms: an edge answer reached a shim that had already applied its own
# unlogged NO_DECISION_FAIL_CLOSED DENY). PERMISSION_TRANSPORT_MARGIN_S: request and reply transport, framing and
# scheduling between the shim's timer and the server's receipt and reply (both directions). PERMISSION_SETTLE_WAIT_S:
# the bound on the server's fail-closed settlement after its decision window (PolicyEngine.settle_fail_closed's wait
# for the decision log); not settled in it, the server answers no decision (503).
PERMISSION_TRANSPORT_MARGIN_S = 0.03
PERMISSION_SETTLE_WAIT_S = 0.02
PERMISSION_DECISION_WINDOW_S = round(PERMISSION_TIMEOUT_S - PERMISSION_TRANSPORT_MARGIN_S - PERMISSION_SETTLE_WAIT_S, 6)
CANCEL_TIMEOUT_S = 60.0
PRE_SPEC_KINDS = frozenset({"DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"})
POLICY_CAPABILITIES = ("egress_control", "secret_isolation", "tool_policy_hook", "fs_confinement",
                       "subprocess_containment", "resume", "cancel", "telemetry", "subagent_inheritance",
                       "private_model_route")


def schema_key(name: str) -> str:
    return name if name.endswith(".schema.json") else f"{name}.schema.json"


def message_issues(schema: str, message: Any) -> list[dict[str, str]]:
    return [i.as_dict() for i in k5().issues(schema_key(schema), message)]


def warm_validators() -> None:
    """Compile every K1 message validator once per process, so the first tool call of a run does not pay the schema
    compilation inside its 250 ms permission budget (NFR-PF-02)."""
    for o in K1_OPERATIONS:
        for s in (o.request, o.response):
            if s:
                message_issues(s, {})
    message_issues("policy/decision", {})


PLANNING_MEMBERS = ("capabilities", "planning_cycle")       # CR-0013, as asmh.sched.api.PLANNING_MEMBERS
# CR-0020 (startup settings, workstream D's overlay): the fields the frozen K5 artifacts do not carry. Workstream A's
# ProposalPipeline._admit sets exactly these aside before its frozen envelope check and the committers validate them
# against D's overlay (validate_design_compilation, validate_protected_test); a composed test pins the two together.
LAUNCH_COMPILATION_FIELD = "configuration"                 # design_compilation.submit body.compilation
LAUNCH_OBLIGATION_FIELD = "launch_settings"                # body.compilation.test_obligations[]
LAUNCH_TEST_FIELD = "launch"                               # protected_test.submit body.test
# CR-0022 (owner 2026-12-17 02:17 UTC): a BLACK_BOX test's controller-observed `disk` expectation, set aside and
# checked against D's protected-test overlay exactly like CR-0020's `launch`.
DISK_TEST_FIELD = "disk"
TEST_OVERLAY_FIELDS = (LAUNCH_TEST_FIELD, DISK_TEST_FIELD)
LAUNCH_OVERLAY_OF = {"design_compilation.submit": ("compilation", "design-compilation"),
                     "protected_test.submit": ("test", "protected-test")}


def set_aside_launch(kind: Any, body: Any) -> tuple[Any, bool]:
    """(body without the overlay fields, whether any was present), as workstream A's _admit strips them: CR-0020's
    compilation `configuration`, obligation `launch_settings` and test `launch`, and CR-0022's test `disk`. Any
    other kind or shape: the body unchanged, False."""
    if not isinstance(body, dict):
        return body, False
    if kind == "design_compilation.submit" and isinstance(body.get("compilation"), dict):
        comp = {k: v for k, v in body["compilation"].items() if k != LAUNCH_COMPILATION_FIELD}
        found = len(comp) != len(body["compilation"])
        if isinstance(comp.get("test_obligations"), list):
            obs = []
            for o in comp["test_obligations"]:
                if isinstance(o, dict) and LAUNCH_OBLIGATION_FIELD in o:
                    o, found = {k: v for k, v in o.items() if k != LAUNCH_OBLIGATION_FIELD}, True
                obs.append(o)
            comp["test_obligations"] = obs
        return (dict(body, compilation=comp), True) if found else (body, False)
    if kind == "protected_test.submit" and isinstance(body.get("test"), dict) \
            and any(f in body["test"] for f in TEST_OVERLAY_FIELDS):
        return dict(body, test={k: v for k, v in body["test"].items() if k not in TEST_OVERLAY_FIELDS}), True
    return body, False


def launch_overlay_errors(kind: str, body: dict) -> list[str] | None:
    """Errors of the body's compilation / test against workstream D's CR-0020 overlay (asmh.verify.api.schema_errors),
    or None where that check cannot run: the Pi sandbox carries no control-plane dependencies (asmh.verify.api needs
    `cryptography`), so there the frozen envelope is checked in-run and the control plane's endpoint (which imports it)
    and the committers check the fields before anything is accepted."""
    try:
        from asmh.verify.api import schema_errors
    except ImportError:
        return None
    member, overlay = LAUNCH_OVERLAY_OF[kind]
    return schema_errors(overlay, body[member])


def proposal_message_issues(schema: str, message: Any, *, phase: int = RUNTIME_PHASE) -> list[dict[str, Any]]:
    """K1 proposal message issues with the approved body overlays, checked the way workstream A's ProposalPipeline
    admits them (tests pin the two together):
    - CR-0013: a task_graph.update body carrying the planner's capability list or SR-24 candidates is checked as the
      frozen envelope without those members plus the full body against A's overlay (split_planning_proposal);
    - CR-0020: a design compilation carrying startup settings (`configuration`, obligation `launch_settings`) or a
      protected test carrying `launch` is checked as the frozen envelope without those fields plus the compilation /
      test against D's overlay where it can be imported (run 37: the frozen check refused every compilation that
      declared `configuration` in the sandbox, so the overlay never reached the control plane).
    Self-contained on purpose: the shim runs in the sandbox, which carries no control-plane dependencies. Any other
    message: message_issues."""
    body = message.get("body") if isinstance(message, dict) else None
    kind = message.get("kind") if isinstance(message, dict) else None
    if not isinstance(kind, str):       # a wrong-typed kind (list, object) is the frozen schema's issue, never a crash
        kind = None
    if kind is not None and (form := proposal_form(kind, phase)) is not None:         # CR-0150: a kind the frozen form does not name
        return [{"pointer": "".join(f"/{p}" for p in e.absolute_path), "keyword": str(e.validator), "message": e.message[:500],
                 "schema_path": "".join(f"/{p}" for p in e.absolute_schema_path)}
                for e in sorted(form.iter_errors(message), key=lambda e: (list(map(str, e.absolute_path)), str(e.validator)))]
    if kind in LAUNCH_OVERLAY_OF:
        stripped, found = set_aside_launch(kind, body)
        if not found:
            return message_issues(schema, message)
        issues = message_issues(schema, {**message, "body": stripped})
        errs = launch_overlay_errors(kind, body)
        member = LAUNCH_OVERLAY_OF[kind][0]
        extra = [{"pointer": f"/body/{member}", "keyword": "cr-0020", "message": f"schema: {e} (CR-0020 overlay)",
                  "schema_path": f"{LAUNCH_OVERLAY_OF[kind][1]}.cr-0020"} for e in (errs or ())]
        return issues + extra
    if not (isinstance(body, dict) and kind == "task_graph.update"
            and any(k in body for k in PLANNING_MEMBERS)):
        return message_issues(schema, message)
    from asmh.adapters.proposal_tool import overlay_validator
    env = {**message, "body": {k: v for k, v in body.items() if k not in PLANNING_MEMBERS}}
    v = overlay_validator("task_graph.update")
    if v is None:                       # no overlay in force: the members are unknown to the frozen schema
        return message_issues(schema, message)
    extra = [{"pointer": "/body/" + "/".join(map(str, e.absolute_path)), "keyword": "cr-0013",
              "message": f"schema: {e.message} at /{'/'.join(map(str, e.absolute_path))}",
              "schema_path": "task-graph-update.cr-0013"} for e in v.iter_errors(body)]
    return message_issues(schema, env) + sorted(extra, key=lambda i: i["message"])


def validate_message(schema: str, message: Any, *, what: str = "K1 message") -> None:
    """Raise ValidationError (400) listing every schema issue. Never modifies the message."""
    issues = message_issues(schema, message)
    if issues:
        raise ValidationError(f"{what} fails {schema_key(schema)}", issues=issues)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def same_token(presented: Any, current: Any) -> bool:
    """Fencing-token equality at every C boundary (K1/B2, FR-CP-15): both must be real ints (not bool, not a float
    such as 1.0, which JSON Schema 2020-12 accepts as an integer and Python compares equal to 1). Same rule as the
    reference kernel and B's run tokens."""
    return type(presented) is int and type(current) is int and presented == current


def rfc3339(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_rfc3339(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def start_idempotency_key(run_id: str, fencing_token: int) -> str:
    """LLD C11.1: the adapter manager uses run_id:fencing_token, so an at-least-once dispatch starts once."""
    return f"{run_id}:{fencing_token}"


def resume_idempotency_key(run_id: str, fencing_token: int) -> str:
    return f"{run_id}:{fencing_token}:resume"


# ------------------------------------------------------------------------------------------------------ errors

class ResumeImpossible(Exception):
    """Raised by a runtime's `_resume` when the session cannot be restored (K1 s6)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class CancelDeadlineMissed(Exception):
    """The runtime did not confirm termination before the cancel deadline. The control plane must revoke the lease
    and credentials, destroy the sandbox and record run.cancel_forced (K1 s7); no cancel-result exists."""


class LaunchRefused(Exception):
    """Raised by a runtime's `_launch` when it cannot start (for example a missing binary); becomes start-ack
    REFUSED with this reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ------------------------------------------------------------------------------------------------- adapter base

BundleResolver = Callable[[str], bytes]


class AdapterBase(ABC):
    """K1 adapter, control-plane side. Subclasses supply the runtime-specific parts only."""

    def __init__(self, *, bundle_resolver: BundleResolver, clock: Callable[[], datetime] = utcnow):
        self._resolve_bundle = bundle_resolver
        self._clock = clock
        self._lock = threading.RLock()
        self._answers: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}   # (op, key) -> (request digest, reply)
        self._declared: dict[str, Any] | None = None

    # -------------------------------------------------------------------------------------- runtime-specific parts
    @abstractmethod
    def _declaration(self) -> dict[str, Any]:
        """The capability declaration (runtime/capability-declaration)."""

    @abstractmethod
    def _launch(self, request: Mapping[str, Any], bundle: bytes) -> None:
        """Start (or restart from request['checkpoint']) the runtime in its sandbox. Raise LaunchRefused to refuse."""

    @abstractmethod
    def _resume(self, request: Mapping[str, Any]) -> None:
        """Restore the session. Raise ResumeImpossible(reason) when it cannot."""

    @abstractmethod
    def _cancel(self, request: Mapping[str, Any], timeout_s: float) -> str | None:
        """Stop the runtime and kill its process group within timeout_s. Return a partial_result_ref or None.
        Raise CancelDeadlineMissed when termination could not be confirmed in time."""

    # ------------------------------------------------------------------------------------------------ operations
    def declare(self) -> dict[str, Any]:
        with self._lock:
            if self._declared is None:
                decl = self._declaration()
                validate_message(OPS["declare"].response, decl, what="capability declaration")
                self._declared = decl
            return self._declared

    def now(self) -> datetime:
        """The adapter's clock (deadlines and lease expiry are judged against it)."""
        return self._clock()

    @property
    def digest(self) -> str:
        return self.declare()["adapter"]["digest"]

    def negotiate(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Adapter-side answer: compares the request with this adapter's own declaration (K1 s3 steps 1 and 5).
        Probe filtering (step 2) and model-profile matching (step 4) are applied by the control plane on top of
        this answer (asmh.adapters.negotiation); an adapter cannot widen what the control plane accepts."""
        validate_message(OPS["negotiate"].request, request, what="negotiate-request")
        decl = self.declare()
        missing = sorted(set(request["required_policies"]) - set(decl["capabilities"]))
        missing_features: list[str] = []
        if request["model_profile"] not in decl["model_profiles"]:
            missing_features.append(f"model_profile:{request['model_profile']}")
        if request["min_context_tokens"] > decl["max_context_tokens"]:
            missing_features.append("LONG_CONTEXT")
        res: dict[str, Any] = {"task_id": request["task_id"], "run_id": request["run_id"],
                               "adapter_digest": decl["adapter"]["digest"],
                               "outcome": "REJECTED" if (missing or missing_features) else "ACCEPTED",
                               "missing": missing, "probe_refs": []}
        if request["adapter_digest"] != decl["adapter"]["digest"]:
            res["outcome"] = "REJECTED"
            missing_features.append("adapter_digest_mismatch")
        if missing_features:
            res["missing_model_features"] = missing_features
        validate_message(OPS["negotiate"].response, res, what="negotiate-result")
        return res

    def start(self, request: Mapping[str, Any]) -> dict[str, Any]:
        validate_message(OPS["start"].request, request, what="start-request")
        req = dict(request)
        return self._once("start", req["idempotency_key"], req, lambda: self._do_start(req))

    def _do_start(self, req: dict[str, Any]) -> dict[str, Any]:
        ack: dict[str, Any] = {"run_id": req["run_id"], "idempotency_key": req["idempotency_key"],
                               "fencing_token": req["lease"]["fencing_token"], "status": "STARTED"}
        reason = self._start_refusal(req)
        bundle = b""
        if reason is None:
            try:
                bundle = self._resolve_bundle(req["context_bundle"]["ref"])
            except Exception as e:   # the resolver is a control-plane service; any failure refuses the start
                reason = f"CONTEXT_BUNDLE_UNAVAILABLE: {type(e).__name__}"
            else:
                if bytes_digest(bundle) != req["context_bundle"]["digest"]:
                    reason = "CONTEXT_BUNDLE_DIGEST_MISMATCH"
        if reason is None:
            try:
                self._launch(req, bundle)
            except LaunchRefused as e:
                reason = f"LAUNCH_REFUSED: {e.reason}"
        if reason is not None:
            ack["status"], ack["reason"] = "REFUSED", reason
        validate_message(OPS["start"].response, ack, what="start-ack")
        return ack

    def _start_refusal(self, req: Mapping[str, Any]) -> str | None:
        decl = self.declare()
        if parse_rfc3339(req["lease"]["expires_at"]) <= self._clock():
            return "LEASE_EXPIRED"
        if req["task_kind"] in PRE_SPEC_KINDS and req["workspace"]["mode"] != "ro":
            return "PRE_SPEC_WORKSPACE_NOT_READ_ONLY"   # also forced by the schema; kept as defence in depth
        if req["model_profile"] not in decl["model_profiles"]:
            return "MODEL_PROFILE_NOT_SUPPORTED"
        unknown = sorted(set(req["tool_allowlist"]) - set(decl["tools"]))
        if unknown:
            return "TOOLS_NOT_PROVIDED: " + ",".join(unknown)
        if req["mode"] == "RESTART" and req["checkpoint"]["context_bundle_digest"] != req["context_bundle"]["digest"]:
            return "CHECKPOINT_BUNDLE_MISMATCH"
        return None

    def resume(self, request: Mapping[str, Any]) -> dict[str, Any]:
        validate_message(OPS["resume"].request, request, what="resume-request")
        req = dict(request)
        return self._once("resume", req["idempotency_key"], req, lambda: self._do_resume(req))

    def _do_resume(self, req: dict[str, Any]) -> dict[str, Any]:
        resp: dict[str, Any] = {"run_id": req["run_id"], "outcome": "RESUMED"}
        if self.declare()["resume"] != "session":
            resp["outcome"], resp["reason"] = "RESUME_IMPOSSIBLE", "ADAPTER_HAS_NO_SESSION_RESUME"
        elif parse_rfc3339(req["new_lease"]["expires_at"]) <= self._clock():
            resp["outcome"], resp["reason"] = "RESUME_IMPOSSIBLE", "LEASE_EXPIRED"
        else:
            try:
                self._resume(req)
            except ResumeImpossible as e:
                resp["outcome"], resp["reason"] = "RESUME_IMPOSSIBLE", e.reason or "UNSPECIFIED"
        validate_message(OPS["resume"].response, resp, what="resume-response")
        return resp

    def cancel(self, request: Mapping[str, Any]) -> dict[str, Any]:
        validate_message(OPS["cancel"].request, request, what="cancel-request")
        req = dict(request)
        return self._once("cancel", req["idempotency_key"], req, lambda: self._do_cancel(req))

    def _do_cancel(self, req: dict[str, Any]) -> dict[str, Any]:
        remaining = (parse_rfc3339(req["deadline"]) - self._clock()).total_seconds()
        if remaining <= 0:
            raise CancelDeadlineMissed("cancel deadline already passed")
        t0 = time.monotonic()
        partial = self._cancel(req, remaining)       # raises CancelDeadlineMissed itself when it gives up
        if time.monotonic() - t0 > remaining:
            raise CancelDeadlineMissed("runtime confirmed termination after the deadline")
        res: dict[str, Any] = {"run_id": req["run_id"], "terminated": True}
        if partial:
            res["partial_result_ref"] = partial
        validate_message(OPS["cancel"].response, res, what="cancel-result")
        return res

    # ---------------------------------------------------------------------------------------------- idempotency
    def _once(self, op: str, key: str, request: Mapping[str, Any], fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        digest = record_digest(dict(request))
        with self._lock:
            prior = self._answers.get((op, key))
            if prior is not None:
                if prior[0] != digest:
                    raise Conflict(f"{op}: idempotency key {key!r} reused with a different request")
                return dict(prior[1])
            reply = fn()                           # exceptions leave no cached answer: a retry runs again
            self._answers[(op, key)] = (digest, dict(reply))
            return dict(reply)
