"""K1 permission requests decided by the real policy engine (S1.4.1, S1.4.3; K1 section 2; K6 sections 1, 3, 5).

`run_permission_decider(engine, context_of=..., approvals=...)` is the runtime endpoints' PermissionDecider
(asmh.adapters RunEndpoints(policy=...)): `decide(run, request)` turns a K5 runtime/permission-request
`{run_id, lease_id, fencing_token, idempotency_key, tool, params, params_digest}` into a K6 decision input and runs
it through the policy enforcement point, so every tool call of every run is decided by the active signed bundle and
logged as a `policy.decided` event (decide(), never recheck()).

* action: `{type: "tool.call", target: <tool>, params, params_digest}`; the bundle's `asmh.tools` rule allows only
  tools the registry lists as ACTIVE (config.tools.registered is generated from it) and constrains shell networking
  (MODIFY). An unregistered tool is DENY by the bundle; with no verified bundle every call is DENY (fail closed).
* subject: the run as an agent role: `{principal: <run_id>, kind: agent_role, role, run_id, task_id, task_kind,
  fencing_token}`; role and task kind come from committed state through `context_of(run)`.
* `context_of(run)` -> `{"role", "task_kind", "project": {id, profile[], risk_class, lifecycle_state},
  "data_classes": [...], "context": {"time", ...}, "budget": {"remaining_usd"}?, "confinement": {"workspace_root",
  "outputs_root"}?}` (the K6 input parts the control plane knows; `history` is filled by the engine). `confinement`
  is NOT part of the K6 input: it is the run's trusted write roots (from its sandbox plan, as the runtime sees the
  paths), handed to the deny floor beside the input and recorded in the decision log. Without it every write is
  DENY write_outside_workspace; a `workspace_root` in the tool params is DENY untrusted_workspace_root. A request for another run, lease or fencing token is refused
  before anything is decided.
* ASK: exactly as the PEP handles it. A GRANTED approval for this (tool.call, tool, params digest) under the current
  bundle answers ALLOW (reason `ask_approval_granted`); otherwise an ASK approval is requested once per scope and the
  ASK decision is returned (the control plane suspends the run on it, T07); a DENIED or EXPIRED approval answers DENY.
* DENY after the run's rejection limit carries the reason `rejection_limit_reached`. The label is informational: the
  control plane's run endpoints (asmh.sched RejectionLimitSuspension, CP25-04) count the run's DENYs in the decision
  log themselves, refuse the run's every later request and suspend it (K2 T07 coupled with R05).

The returned object is always the K6 decision the engine logged, or that decision with ALLOW for a granted ASK.

Checkpoint 28 (CP27-03), settlement: the decider `settles` its requests. `decide(run, request, request_key=...,
deadline=...)` hands the caller's request key and deadline to the engine, which logs ONE decision for the key (or
answers the one already logged for it); `settle(run, request, request_key=..., cause=...)` is the caller's own
fail-closed end of the request when its window passed or the decision failed: a DENY ["fail_closed", cause] logged
under the same key unless a decision settled it first, in which case that decision is the answer. Its input is made
from the run view and the endpoint-checked request only (no port is called: a hung port must not hang it).
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.policy.floor import Confinement
from asmh.policy.pep import DEFAULT_REJECTION_LIMIT, ApprovalRequired, PolicyEnforcementPoint, RejectionLimitReached

ACTION_TYPE = "tool.call"


def permission_input(run: Any, request: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    req = thaw(request)
    if req.get("run_id") != run.run_id or req.get("lease_id") != run.lease_id \
            or req.get("fencing_token") != run.fencing_token:
        raise PolicyDenied("permission request for another run, lease or fencing token")
    if not isinstance(req.get("tool"), str) or not req["tool"]:
        raise ValidationError("permission request names no tool")
    params = req.get("params") if isinstance(req.get("params"), Mapping) else None
    if params is None or record_digest(params) != req.get("params_digest"):
        raise ValidationError("params_digest does not match params")
    c = thaw(ctx)
    inp = {"action": {"type": ACTION_TYPE, "target": req["tool"], "params": params,
                      "params_digest": req["params_digest"]},
           "subject": {"principal": run.run_id, "kind": "agent_role", "role": c["role"], "run_id": run.run_id,
                       "task_id": run.task_id, "task_kind": c["task_kind"], "fencing_token": run.fencing_token},
           "project": dict(c["project"]), "data_classes": list(c.get("data_classes") or []),
           "context": dict(c["context"]), "history": {"prior_denials_same_params": 0}}
    if c.get("budget") is not None:
        inp["budget"] = dict(c["budget"])
    if inp["project"].get("id") != run.project_id:
        raise PolicyDenied("context of another project")
    return inp


def settlement_input(run: Any, request: Mapping[str, Any]) -> dict[str, Any]:
    """The decision-log input of a request settled fail-closed: the action as requested and the run as the control
    plane knows it (its committed view), nothing from a port."""
    req = thaw(request)
    params = req.get("params") if isinstance(req.get("params"), Mapping) else {}
    return {"action": {"type": ACTION_TYPE, "target": str(req.get("tool") or ""), "params": params,
                       "params_digest": req.get("params_digest")},
            "subject": {"principal": run.run_id, "kind": "agent_role", "run_id": run.run_id, "task_id": run.task_id,
                        "fencing_token": run.fencing_token},
            "project": {"id": run.project_id}}


class RunPermissionDecider:
    settles = True                  # checkpoint 28: its decisions are settled in the engine's decision log

    def __init__(self, engine: Any, *, context_of: Callable[[Any], Mapping[str, Any]], approvals: Any = None,
                 rejection_limit: int = DEFAULT_REJECTION_LIMIT):
        self.engine, self.context_of = engine, context_of
        self.pep = PolicyEnforcementPoint(engine, approvals=approvals, rejection_limit=rejection_limit)

    @property
    def rejection_limit(self) -> int:
        """The run's rejection limit this decider labels (the control plane suspends the run at it, CP25-04)."""
        return self.pep.rejection_limit

    def decide(self, run: Any, request: Mapping[str, Any], *, request_key: str | None = None,
               deadline: float | None = None) -> dict[str, Any]:
        ctx = self.context_of(run)
        inp = permission_input(run, request, ctx)
        conf = Confinement.from_mapping(thaw(ctx).get("confinement"))
        settle = {} if request_key is None else {"request_key": request_key, "deadline": deadline}
        d = dict(self.engine.decide(inp, confinement=conf, **settle))     # logged (policy.decided) before anything is answered
        if d["decision"] == "DENY":
            return self._labelled(run, d)
        if d["decision"] != "ASK":
            return d                                     # ALLOW, MODIFY (the runtime applies modified_action), DEFER
        try:                                             # the PEP's ASK handling: grant, prior outcome, or request
            self.pep._ask(inp, d, lambda action: None)
        except ApprovalRequired:
            return d
        except PolicyDenied as e:
            # cp22 Fpolicy-03: the PEP logged this DENY (its own policy.decided event, counted for the run); the
            # answer is that logged decision, with the rejection limit when the run reached it
            logged = e.extensions.get("decision") if isinstance(getattr(e, "extensions", None), Mapping) else None
            out = dict(logged) if isinstance(logged, Mapping) and logged.get("decision") == "DENY" \
                else _as(d, "DENY", "ask_approval_denied_or_expired")
            if "ask_approval_denied_or_expired" not in out["reasons"]:
                out["reasons"] = list(out["reasons"]) + ["ask_approval_denied_or_expired"]
            if isinstance(e, RejectionLimitReached) or self.engine.run_denials(run.run_id) >= self.pep.rejection_limit:
                out["reasons"] = list(out["reasons"]) + ["rejection_limit_reached"]
            return out
        return _as(d, "ALLOW", "ask_approval_granted")

    def settle(self, run: Any, request: Mapping[str, Any], *, request_key: str, cause: str,
               latency_ms: float = 0.0) -> dict[str, Any]:
        """The request's one logged decision when the caller could not take it from `decide` (see the module
        docstring): DENY ["fail_closed", cause], or the decision that settled the request first."""
        d = dict(self.engine.settle_fail_closed(settlement_input(run, request), request_key=request_key, cause=cause,
                                                latency_ms=latency_ms))
        return self._labelled(run, d) if d["decision"] == "DENY" else d

    def _labelled(self, run: Any, d: dict[str, Any]) -> dict[str, Any]:
        if self.engine.run_denials(run.run_id) >= self.pep.rejection_limit:
            return {**d, "reasons": list(d["reasons"]) + ["rejection_limit_reached"]}
        return d


def _as(d: Mapping[str, Any], decision: str, reason: str) -> dict[str, Any]:
    out = {k: v for k, v in d.items() if k not in ("ask", "modified_action", "defer")}
    return {**out, "decision": decision, "reasons": list(d["reasons"]) + [reason]}


def run_permission_decider(engine: Any, *, context_of: Callable[[Any], Mapping[str, Any]], approvals: Any = None,
                           rejection_limit: int = DEFAULT_REJECTION_LIMIT) -> RunPermissionDecider:
    return RunPermissionDecider(engine, context_of=context_of, approvals=approvals, rejection_limit=rejection_limit)


__all__ = ["ACTION_TYPE", "RunPermissionDecider", "permission_input", "run_permission_decider", "settlement_input"]
