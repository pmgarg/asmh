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
* ASK: with the PEP's approval lookups. A GRANTED approval for this (tool.call, tool, params digest) under the current
  bundle answers ALLOW (reason `ask_approval_granted`); a DENIED, REVOKED or EXPIRED approval answers DENY (reasons
  `ask_approval_denied|revoked|expired`, `ask_approval_denied_or_expired`); otherwise an ASK approval is requested once per
  scope and the ASK decision is returned (the control plane suspends the run on it, T07). CR-0033 / CP27-03: a known
  outcome is decided IN the engine's decision (`ask_outcome`), so the request has ONE logged decision and it is the
  answer (was: the ASK was logged and the answer ALLOW was in no log, or a second DENY record followed it).
* DENY after the run's rejection limit carries the reason `rejection_limit_reached`. The label is informational: the
  control plane's run endpoints (asmh.sched RejectionLimitSuspension, CP25-04) count the run's DENYs in the decision
  log themselves, refuse the run's every later request and suspend it (K2 T07 coupled with R05). Checkpoint 29
  (CP27-03 R3): the label is a reason OF THE LOGGED DECISION: the decider hands its limit to the engine
  (`label_limit`), which adds it to a counted DENY at or past the limit before the decision is logged and its
  settlement digest taken. The decider never changes a decision after the engine returned it (was: `_labelled`
  appended it to the answer after the log, so the answer was in no log; a re-send, a restart or a platform DENY
  settled after the limit was relabelled the same way). K5 policy/decision (additionalProperties false) and K1 leave
  no other place in the B2 answer for it. A CR-0033 platform fail-closed DENY is never labelled (it is not counted).

The returned object is always, exactly, the K6 decision the engine logged (body and settlement digest).
`refuse(run, request, reason=..., request_key=...)` logs a control-plane refusal (the loop
monitor's LOOP_DETECTED, the run endpoints' refusal at the limit) as the request's decision (CR-0033 / CP27-03).

Checkpoint 28 (CP27-03), settlement: the decider `settles` its requests. `decide(run, request, request_key=...,
deadline=...)` hands the caller's request key and deadline to the engine, which logs ONE decision for the key (or
answers the one already logged for it); `settle(run, request, request_key=..., cause=...)` is the caller's own
fail-closed end of the request when its window passed or the decision failed: a DENY ["fail_closed", cause] logged
under the same key unless a decision settled it first, in which case that decision is the answer. Its input is made
from the run view and the endpoint-checked request only (no port is called: a hung port must not hang it).

Checkpoint 28 cold review D2: with `admission_of(run)` (the control plane's run data admission, CR-0025 / CR-0029:
the run's committed project admission, its task's classes, the governance phase profile) a request of a run whose data
admission is refused is answered with ONE logged DENY ["fail_closed", "data_admission_refused"] (engine-written, stage
control_plane, settled under the request key) BEFORE any context port or policy step; an admission port that fails
counts as a refusal. Its second reason is not one of CR-0033's platform causes (decision_deadline, pdp_error:*,
no_verified_bundle, endpoint_timeout, endpoint_error:*), so it is an ORDINARY DENY: counted toward the run's rejection
limit, so a run that keeps calling tools without an admission reaches its limit and is stopped (T07, else T10).
D4: a key settled earlier by a non-DENY is never answered for such a run (Conflict REQUEST_REFUSED: no decision).

Checkpoint 30 (review R1a, CP27-03 / CP26-02 class): `replay_refusal(run, request, request_key=..., answered=...)` is
THE final authorization check of a non-DENY answer, and `answer_refusal` is the same check: the run's CURRENT data
admission, its run admission barrier and the decision log's authoritative outcome. The run endpoints make it for every
non-DENY they deliver (fresh decision, `settle`'s fallback, stored reply) before caching it and again before releasing
it. Was: `answer_refusal` asked the decision log only, so the endpoints' first-response and fallback paths answered a
logged ALLOW after the run's admission was revoked (the admission was checked only when `decide` started).
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, PolicyDenied, ValidationError, record_digest, thaw
from asmh.policy.floor import Confinement
from asmh.policy.pep import DEFAULT_REJECTION_LIMIT, ApprovalRequired, PolicyEnforcementPoint

ACTION_TYPE = "tool.call"
DATA_ADMISSION_REFUSED = "data_admission_refused"     # cold review D2: an ordinary (counted) DENY, no platform cause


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
                 rejection_limit: int = DEFAULT_REJECTION_LIMIT,
                 admission_of: Callable[[Any], str | None] | None = None):
        self.engine, self.context_of, self.admission_of = engine, context_of, admission_of
        self.pep = PolicyEnforcementPoint(engine, approvals=approvals, rejection_limit=rejection_limit)

    @property
    def rejection_limit(self) -> int:
        """The run's rejection limit this decider labels (the control plane suspends the run at it, CP25-04)."""
        return self.pep.rejection_limit

    def decide(self, run: Any, request: Mapping[str, Any], *, request_key: str | None = None,
               deadline: float | None = None) -> dict[str, Any]:
        why = self._admission_problem(run, request)
        if why is not None:                              # cold review D2: no tool call without the run's admission
            return self.refuse(run, request, reason=DATA_ADMISSION_REFUSED, request_key=request_key,
                               fail_closed=True)
        ctx = self.context_of(run)
        inp = permission_input(run, request, ctx)
        conf = Confinement.from_mapping(thaw(ctx).get("confinement"))
        settle = {} if request_key is None else {"request_key": request_key, "deadline": deadline}
        outcome = self.pep.known_ask_outcome if self.pep.approvals is not None else None
        # logged (policy.decided) before anything is answered; an ASK with a known approval outcome is decided by it
        d = dict(self.engine.decide(inp, confinement=conf, ask_outcome=outcome, label_limit=self.rejection_limit,
                                    **settle))
        if d["decision"] != "ASK" or self.pep.approvals is None:
            return d                                     # DENY, ALLOW, MODIFY (the runtime applies modified_action), DEFER
        try:                                             # no outcome yet: the scope's approval request, once
            self.pep.request_approval(inp, d)
        except ApprovalRequired:
            pass
        return d

    def _admission_problem(self, run: Any, request: Mapping[str, Any]) -> str | None:
        """Why the run's data admission refuses it now (None: admitted, or no port composed). A request for another
        run, lease or fencing token is refused first (PolicyDenied), as `permission_input` does."""
        if self.admission_of is None:
            return None
        req = thaw(request)
        if req.get("run_id") != run.run_id or req.get("lease_id") != run.lease_id \
                or req.get("fencing_token") != run.fencing_token:
            raise PolicyDenied("permission request for another run, lease or fencing token")
        try:
            why = self.admission_of(run)
        except Exception as e:  # noqa: BLE001 - an admission that cannot be established is refused (fail closed)
            return f"the run's data admission could not be established ({type(e).__name__}: {e})"
        return None if why is None else str(why)

    def replay_refusal(self, run: Any, request: Mapping[str, Any], *, request_key: str,
                       answered: Mapping[str, Any], grace_s: float = 0.0) -> str | None:
        """THE final authorization check of a non-DENY answer (checkpoint 29 review R1; checkpoint 30 review R1a,
        CP27-03 / CP26-02 class): why `answered` (an ALLOW / MODIFY / ASK / DEFER for the request: a stored reply, the
        decision a decision worker returned, or the decision `settle` returned after the caller's window passed or its
        decision failed) may not be delivered to the run now, or None. Every path that delivers a non-DENY uses it (the
        run endpoints call it before the reply is cached and again as the last step before the answer is released):
        the answer is an authorization only under the run's CURRENT admission, re-checked here exactly as `decide`
        checks it before deciding: the run's data admission (`admission_of`: governance phase profile, the owner-signed
        admission re-verified with the register, the committed classes: CR-0029), the run admission barrier (its stop
        record, limit binding and denials in the durable log: PolicyEngine.admission_refusal), and the decision log
        itself (PolicyEngine.answer_refusal: the request's settled, released, not superseded decision inside its answer
        window). The answer is trusted for nothing else. Nothing is logged or settled here (a refused answer is
        answered with no decision by the caller, as D4's REQUEST_REFUSED); the logged decision itself (a historical
        receipt) is unchanged."""
        why = self.current_refusal(run, request)
        if why is not None:
            return why
        return self.engine.answer_refusal(request_key, answered, grace_s=grace_s, run_id=run.run_id)

    def current_refusal(self, run: Any, request: Mapping[str, Any]) -> str | None:
        """Checkpoint 30 (review R1a): why the run's CURRENT admission refuses any non-DENY answer to `request` now,
        or None: its data admission (`admission_of`, as `decide` checks it before deciding; a port that fails refuses)
        and its run admission barrier (PolicyEngine.admission_refusal: stop record, limit binding, denials in the
        durable log). The part of `replay_refusal` that does not need a settled request key (an arm session's
        decisions are not settled under one: ArmSessionPolicy.permission checks this before it answers)."""
        why = self._admission_problem(run, request)
        if why is not None:
            return f"{DATA_ADMISSION_REFUSED}: {why}"
        why = self.engine.admission_refusal(run.run_id)
        if why is not None:
            return f"the run admits no new action: {why}"
        return None

    def answer_refusal(self, run: Any, request: Mapping[str, Any], *, request_key: str,
                       answered: Mapping[str, Any], grace_s: float = 0.0) -> str | None:
        """Checkpoint 29 cold review (P2-1, P1-1): why the non-DENY `answered` may not be answered for the request now,
        or None: it must be the request's AUTHORITATIVE outcome in the decision log (PolicyEngine.answer_refusal: the
        record the engine settled under `request_key`, of this run, not superseded AND released) and inside the
        request's answer window (the release's bound deadline plus `grace_s`, the caller's settlement bound). Was:
        the stored answer was compared with the settled record only, so a superseded or unreleased ALLOW replayed.
        Checkpoint 30 (review R1a): it is the ONE final authorization check (`replay_refusal`), so the run's current
        data admission and run barrier are re-checked too. Was: the decision log only, so the endpoints' first-response
        and fallback paths answered a logged ALLOW after the run's admission was revoked."""
        return self.replay_refusal(run, request, request_key=request_key, answered=answered, grace_s=grace_s)

    def settle(self, run: Any, request: Mapping[str, Any], *, request_key: str, cause: str,
               latency_ms: float = 0.0, wait_s: float | None = None) -> dict[str, Any]:
        """The request's one logged decision when the caller could not take it from `decide` (see the module
        docstring): DENY ["fail_closed", cause], or the decision that settled the request first. `wait_s` bounds the
        wait for the decision log (cold review D3): not reached in time, Unavailable (nothing is answered)."""
        return dict(self.engine.settle_fail_closed(settlement_input(run, request), request_key=request_key, cause=cause,
                                                   latency_ms=latency_ms, wait_s=wait_s,
                                                   label_limit=self.rejection_limit))

    def refuse(self, run: Any, request: Mapping[str, Any], *, reason: str,
               request_key: str | None = None, fail_closed: bool = False) -> dict[str, Any]:
        """CR-0033 / CP27-03: the control plane's own refusal of the request (`reason`, e.g. LOOP_DETECTED,
        rejection_limit_reached), logged as the request's decision (PolicyEngine.refuse; settled under `request_key`
        when given). Its input is the run view and the endpoint-checked request only (no port is called).
        `fail_closed`: reasons ["fail_closed", reason] (the data-admission refusal). Cold review D4: a key settled by a
        non-DENY raises Conflict REQUEST_REFUSED (the engine never answers a refusal with it)."""
        reasons = ["fail_closed", reason] if fail_closed else [reason]
        d = dict(self.engine.refuse(settlement_input(run, request), reasons=reasons, request_key=request_key,
                                    label_limit=self.rejection_limit))
        if d.get("decision") != "DENY":                  # defence in depth: an engine without the D4 rule
            raise Conflict("the request was settled by a non-DENY before this refusal", reason="REQUEST_REFUSED",
                           decision_id=d.get("decision_id"))
        return d


def run_permission_decider(engine: Any, *, context_of: Callable[[Any], Mapping[str, Any]], approvals: Any = None,
                           rejection_limit: int = DEFAULT_REJECTION_LIMIT,
                           admission_of: Callable[[Any], str | None] | None = None) -> RunPermissionDecider:
    return RunPermissionDecider(engine, context_of=context_of, approvals=approvals, rejection_limit=rejection_limit,
                                admission_of=admission_of)


__all__ = ["ACTION_TYPE", "DATA_ADMISSION_REFUSED", "RunPermissionDecider", "permission_input",
           "run_permission_decider", "settlement_input"]
