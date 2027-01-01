"""Policy enforcement point (S1.4.1, S1.4.3; FR-POL-01, FR-POL-02, FR-POL-05, FR-POL-08; K6 sections 1 and 3).

`PolicyEnforcementPoint.enforce(input, execute)` decides first, and calls `execute(action)` only after the decision is
durably logged and only for ALLOW, for MODIFY with the modified action (whose params digest is re-checked against its
params before execution), or for ASK when a GRANTED approval covers exactly this (action type, target, params digest)
under the current policy bundle (FR-POL-08). Otherwise:

* ASK without a grant: an ASK approval request is created for the authorised human the decision names (once per
  scope) and `ApprovalRequired` is raised with its id; the caller suspends the run if it cannot continue (FR-POL-05).
  A request for this scope that was DENIED or EXPIRED, or whose grant was REVOKED, makes the action denied (expiry counts as deny).
* DEFER raises `Deferred`; DENY raises `PolicyDenied`, or `RejectionLimitReached` (with `suspend_run`) once the run has
  `rejection_limit` denials (default 3, FR-POL-08). The control plane counts the run's DENYs in the decision log itself
  and suspends the run (asmh.sched RejectionLimitSuspension on the composed run endpoints: K2 T07 with R05, reason
  REJECTION_LIMIT_REACHED; CP25-04).
* Checkpoint 27 (CP26-03): a run that is stopped (the control plane's run admission barrier composed on the engine,
  `PolicyEngine.run_admission`: its stop flag, a refused limit binding, its denials at its bound limit; without a
  barrier, this PEP's own count) is refused with `RejectionLimitReached` BEFORE it is decided and again immediately
  before `execute` runs, whatever the decision; the engine also refuses to log anything but DENY for it.
* Checkpoint 28 (CP27-02): that final check is the run's admission LINEARIZATION POINT (`admitted_effect`,
  PolicyEngine.admit_effect): taken after `decided` (ALLOW, MODIFY, a granted ASK), as one step with every stop writer
  of the engine, and the effect is registered in flight while `execute` runs. Work admitted before the stop may
  settle; no work is first admitted after it.

An exception from the engine (log unavailable) propagates and nothing executes. Every effect path of the control plane
goes through this one function.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, TypeVar

from asmh.core.api import AsmhError, PolicyDenied, record_digest
from asmh.policy.engine import PLATFORM_DENIAL_LIMIT, PolicyEngine

T = TypeVar("T")
ASK_SUBJECT = "policy_scope"
DEFAULT_REJECTION_LIMIT = 3


class ApprovalRequired(AsmhError):
    status, title, type_uri = 403, "Approval required", "urn:asmh:problem:approval-required"


class Deferred(AsmhError):
    status, title, type_uri = 409, "Deferred", "urn:asmh:problem:deferred"


class RejectionLimitReached(PolicyDenied):
    title, type_uri = "Rejection limit reached", "urn:asmh:problem:rejection-limit"


def ask_binds(decision: Mapping[str, Any]) -> dict[str, str]:
    """An ASK grant binds the policy bundle it was asked under: a new bundle needs a new grant."""
    return {"policy_bundle_digest": decision["bundle"]["digest"]}


def policy_scope_binds(registry: Any) -> Callable[[Any, str], Mapping[str, Any] | None]:
    """Binds provider for ASK approvals (subject type `policy_scope`): the active bundle's digest, or None."""
    def provider(_view: Any, _subject_id: str) -> Mapping[str, Any] | None:
        active = registry.active()
        return None if active is None else {"policy_bundle_digest": active[0].ref()["digest"]}
    return provider


def _requester(subj: Mapping[str, Any]) -> dict[str, str]:
    return {"id": str(subj.get("principal") or "unknown"),
            "kind": subj.get("kind") if subj.get("kind") in ("human", "agent_role", "service") else "service"}


def _cite(d: Mapping[str, Any], decided: Callable[[Mapping[str, Any]], None],
          execute: Callable[[Mapping[str, Any]], T],
          admit: Callable[[Mapping[str, Any], Callable[[], T]], T] = lambda _d, effect: effect()) \
        -> Callable[[Mapping[str, Any]], T]:
    """Checkpoint 28 (CP27-02): the caller cites the decision FIRST (`decided` may take any time: another path of the
    run may reach its limit meanwhile), THEN the effect is admitted at the linearization point (`admit`: the final stop
    check and the in-flight registration as one step with the stop writer) and runs inside it. Was: admitted, cited,
    executed: a stop committed while `decided` ran was never seen and the effect ran after it."""
    def run(action: Mapping[str, Any]) -> T:
        decided(d)
        return admit(d, lambda: execute(action))
    return run


class PolicyEnforcementPoint:
    """Checkpoint 30 (CP26-02 / CR-0029, the R1a equivalent-defect audit): with `admission(input) -> why refused or
    None` (the control plane's CURRENT data admission of the effect's project and requesting run; the composition
    passes it for the dependency controller), `admitted_effect` asks it as the last step before the effect, inside the
    run's admission linearization point: an admission revoked after the decision (while the caller bound a closure,
    fetched or re-checked authority) refuses the effect (PolicyDenied); a port that fails refuses. Pre-fix only the
    run's stop barrier was re-checked at effect time. Without a port the PEP behaves as before (the run permission
    decider's PEP decides only; its B2 route has its own final authorization check)."""

    def __init__(self, engine: PolicyEngine, *, approvals: Any = None,
                 rejection_limit: int = DEFAULT_REJECTION_LIMIT,
                 admission: Callable[[Mapping[str, Any]], str | None] | None = None):
        if rejection_limit < 1:
            raise ValueError("rejection_limit must be at least 1")
        self.engine, self.approvals, self.rejection_limit = engine, approvals, rejection_limit
        self.admission = admission

    def enforce(self, inp: Mapping[str, Any], execute: Callable[[Mapping[str, Any]], T], *,
                decided: Callable[[Mapping[str, Any]], None] | None = None, confinement: Any = None) -> T:
        """`decided(decision)` (optional) receives the logged decision that authorises the execution, just before
        `execute` runs (callers that must cite the decision, e.g. the dependency controller, bind its id).
        `confinement` (optional): trusted facts of the run for the deny floor, from the caller's committed records."""
        facts = {} if confinement is None else {"confinement": confinement}
        self._admit(inp, None)                      # checkpoint 27 (CP26-03): a stopped run is not even decided for
        d = self.engine.decide(inp, **facts)
        cite = decided if decided is not None else (lambda _d: None)
        if d["decision"] in ("ALLOW", "MODIFY"):
            execute = _cite(d, cite, execute, lambda dd, effect: self.admitted_effect(inp, effect, dd))
        if d["decision"] == "ALLOW":
            return execute(inp["action"])
        if d["decision"] == "MODIFY":
            m = d["modified_action"]
            if record_digest(m["params"]) != m["params_digest"]:
                raise PolicyDenied("modified action does not match its params digest", decision=d)
            self._recheck_modified(inp, m, d, facts)
            return execute(m)
        if d["decision"] == "ASK":
            return self._ask(inp, d, execute, cite)
        if d["decision"] == "DEFER":
            raise Deferred("the action is deferred", decision=d)
        run_id = (inp.get("subject") or {}).get("run_id")
        if run_id and self.engine.run_denials(run_id) >= self.rejection_limit:
            raise RejectionLimitReached("the run reached its rejection limit and must be suspended", decision=d,
                                        run_id=run_id, suspend_run=True)
        raise PolicyDenied("the action is denied by policy", decision=d)


    def admitted_effect(self, inp: Mapping[str, Any], effect: Callable[[], T],
                        d: Mapping[str, Any] | None = None) -> T:
        """Checkpoint 28 (CP27-02, FR-POL-08): run `effect` for the input's run only if it is admitted at the run's
        admission LINEARIZATION POINT: the final stop check and the effect's registration in flight are ONE step with
        every stop writer (PolicyEngine.admit_effect, under the decision log's lock; the DENY that reaches the limit
        and the run's stop record are written under it). Admitted before a stop, the effect may settle (the stop
        record lists it); a stop committed first refuses it (RejectionLimitReached, `effect` never runs). Call it
        immediately before the effect, after anything that may block. An input without a run admits as before; an
        engine without the atomic step (not B's PolicyEngine) gets the barrier check immediately before `effect`."""
        run_id = (inp.get("subject") or {}).get("run_id") if isinstance(inp, Mapping) else None
        gate = getattr(self.engine, "admit_effect", None)
        if not isinstance(run_id, str) or not run_id or not callable(gate):
            self._admit(inp, d)
            self._data_admitted(inp, d)
            return effect()
        why = gate(run_id, limit=self.rejection_limit)
        if why is not None:
            raise RejectionLimitReached(f"run {run_id} is stopped and admits no new action: {why}",
                                        **({"decision": dict(d)} if d is not None else {}), run_id=run_id,
                                        suspend_run=True, reason=why)
        try:
            self._data_admitted(inp, d)             # checkpoint 30: the last step before the effect, in flight
            return effect()
        finally:
            self.engine.settle_effect(run_id)

    def _data_admitted(self, inp: Mapping[str, Any], d: Mapping[str, Any] | None) -> None:
        """Checkpoint 30 (CP26-02 / CR-0029): the composed data-admission port's answer NOW, or nothing without a
        port. Refused (or the port failing): PolicyDenied, the effect never runs."""
        if self.admission is None:
            return
        try:
            why = self.admission(inp)
        except Exception as e:                      # noqa: BLE001 - an admission that cannot be read refuses
            why = f"the data admission could not be checked ({type(e).__name__})"
        if why is not None:
            raise PolicyDenied(f"the effect is refused: the current data admission does not hold (CR-0029, fail "
                               f"closed): {why}", **({"decision": dict(d)} if d is not None else {}))

    def _admit(self, inp: Mapping[str, Any], d: Mapping[str, Any] | None) -> None:
        """Checkpoint 27 (CP26-03, FR-POL-08): the run admission barrier for the input's run, checked before the action
        is decided and again immediately before `execute` runs (a DENY of the same run by another path may have
        reached the limit in between). With the control plane's barrier composed on the engine
        (PolicyEngine.run_admission) its answer decides (stop flag, refused limit binding, the run's bound limit);
        without one, this PEP's own count (`rejection_limit` DENYs in the durable log). Pre-fix the PEP looked at the
        run's denials only after a DENY, so an ALLOW or MODIFY of a run at its limit was executed."""
        run_id = (inp.get("subject") or {}).get("run_id") if isinstance(inp, Mapping) else None
        if not isinstance(run_id, str) or not run_id:
            return
        why = self.engine.admission_refusal(run_id) if getattr(self.engine, "run_admission", None) is not None \
            else None
        if why is None and getattr(self.engine, "run_admission", None) is None:
            refresh = getattr(self.engine, "refresh", None)
            if callable(refresh):                   # the durable log, not this object's memory
                refresh()
            n = self.engine.run_denials(run_id)
            platform = getattr(self.engine, "run_platform_denials", None)
            k = int(platform(run_id)) if callable(platform) else 0
            if n >= self.rejection_limit:
                why = f"{n} denials, rejection limit {self.rejection_limit}"
            elif k >= PLATFORM_DENIAL_LIMIT:            # CR-0033: consecutive platform fail-closed DENYs
                why = f"{k} consecutive platform fail-closed denials, limit {PLATFORM_DENIAL_LIMIT}"
        if why is not None:
            raise RejectionLimitReached(f"run {run_id} is stopped and admits no new action: {why}",
                                        **({"decision": dict(d)} if d is not None else {}), run_id=run_id,
                                        suspend_run=True, reason=why)

    def _recheck_modified(self, inp: Mapping[str, Any], m: Mapping[str, Any], d: Mapping[str, Any],
                          facts: Mapping[str, Any]) -> None:
        """Review P03, immediately before execution: the modified action keeps the original type and target and is
        decided again (floor, input schema, bundle); only ALLOW, or MODIFY to exactly these params, lets it run."""
        a = inp["action"]
        if m.get("type") != a["type"] or m.get("target") != a["target"]:
            raise PolicyDenied("a modified action may not change the action type or target", decision=d)
        again = self.engine.recheck({**inp, "action": {"type": a["type"], "target": a["target"],
                                                       "params": m["params"], "params_digest": m["params_digest"]}}, **facts)
        if again["decision"] == "ALLOW" or (again["decision"] == "MODIFY"
                                            and again["modified_action"]["params"] == m["params"]):
            return
        raise PolicyDenied("the modified action is not authorised when decided again", decision=dict(again))
    def _ask(self, inp: Mapping[str, Any], d: Mapping[str, Any], execute: Callable[[Mapping[str, Any]], T],
             cite: Callable[[Mapping[str, Any]], None] = lambda _d: None) -> T:
        if self.approvals is None:
            raise ApprovalRequired("the action needs an approval", decision=d)
        a, project = inp["action"], inp["project"]["id"]
        from asmh.policy.approvals import asker, binds_digest
        current = binds_digest(ask_binds(d))
        gid = self.approvals.find_grant(project, a["type"], a["target"], a["params_digest"], current)
        if gid:
            cite({**d, "approval_id": gid})                # the decision plus the grant that authorises this execution
            # checkpoint 28 (CP27-02): admitted at the linearization point AFTER the citation, immediately before
            # execution (was: checked, cited, executed: a stop while the caller cited was never seen)
            return self.admitted_effect(inp, lambda: execute(a), d)
        # cp22 Fpolicy-02: a request asked under a superseded bundle is STALE, not "waiting" (and its expiry is no
        # refusal of the current binding): only records bound to the current bundle are an outcome here
        prior = self.approvals.scope_outcome(project, a["type"], a["target"], a["params_digest"], current,
                                             asker(inp.get("subject") or {}))
        if prior and prior[1] == "EXPIRED" and self._may_ask_again(prior[0], inp, d):
            self._ask_again(prior[0], inp, d)
        if prior and prior[1] in ("DENIED", "REVOKED", "EXPIRED"):
            # cp22 Fpolicy-03: the refusal is a DENY of this run's action: logged as its own policy.decided DENY so it
            # counts toward the run's rejection limit and the same parameters are not retried (FR-POL-08)
            denied = self.engine.derived_deny(inp, d, f"ask_approval_{prior[1].lower()}")
            run_id = (inp.get("subject") or {}).get("run_id")
            msg = f"the approval for this action was {prior[1].lower()} (expiry counts as deny)"
            if run_id and self.engine.run_denials(run_id) >= self.rejection_limit:
                raise RejectionLimitReached(msg + "; the run reached its rejection limit and must be suspended",
                                            decision=denied, approval_id=prior[0], run_id=run_id, suspend_run=True)
            raise PolicyDenied(msg, decision=denied, approval_id=prior[0])
        if prior:
            self._waits_for(prior[0], inp, d)
        self._request(inp, d)

    def known_ask_outcome(self, inp: Mapping[str, Any], d: Mapping[str, Any]) -> tuple[str, str] | None:
        """CR-0033 / CP27-03 (the run permission decider's `ask_outcome` for PolicyEngine.decide): the known outcome of
        this ASK's exact scope under the bundle it is asked under: ("GRANTED", grant id), ("DENIED" | "REVOKED" | "EXPIRED",
        approval id), or None (no approval service, nothing asked yet, or still waiting). The same lookups as `_ask`."""
        if self.approvals is None:
            return None
        a, project = inp["action"], inp["project"]["id"]
        from asmh.policy.approvals import asker, binds_digest
        current = binds_digest(ask_binds(d))
        gid = self.approvals.find_grant(project, a["type"], a["target"], a["params_digest"], current)
        if gid:
            return "GRANTED", gid
        prior = self.approvals.scope_outcome(project, a["type"], a["target"], a["params_digest"], current,
                                             asker(inp.get("subject") or {}))
        if prior and prior[1] in ("DENIED", "REVOKED", "EXPIRED"):
            if prior[1] == "EXPIRED" and self._may_ask_again(prior[0], inp, d):
                return None                          # CR-0081: another run's expiry: this run's ASK is asked again
            return prior[1], prior[0]
        return None

    def _may_ask_again(self, rid: str, inp: Mapping[str, Any], d: Mapping[str, Any]) -> bool:
        """The approval service's rule; and a run that asked this scope before `d` waited for the request that expired: its DENY."""
        from asmh.policy.approvals import asker
        a, run_id = inp["action"], (inp.get("subject") or {}).get("run_id")
        if run_id and any(x.decision == "ASK" and x.decision_id != d.get("decision_id") and x.params_digest == a["params_digest"]
                          and x.action_type == a["type"] for x in self.engine.run_decisions(run_id)):
            return False
        return self.approvals.may_ask_again(rid, asker(inp.get("subject") or {}))

    def _waits_for(self, rid: str, inp: Mapping[str, Any], d: Mapping[str, Any]) -> None:
        """Another run opened the request: its expiry is this run's DENY too, also after a third run asked again (V-TA-02)."""
        from asmh.policy.approvals import asker
        subj = inp.get("subject") or {}
        raise ApprovalRequired("the action is waiting for its approval", decision=d,
                               approval_id=self.approvals.wait_for(rid, asker(subj), _requester(subj)["id"]))

    def _ask_again(self, rid: str, inp: Mapping[str, Any], d: Mapping[str, Any]) -> None:
        from asmh.policy.approvals import asker
        subj = inp.get("subject") or {}
        who = _requester(subj)
        new = self.approvals.ask_again(rid, asked_for=asker(subj), requested_by=who, authors=[who["id"]])
        raise ApprovalRequired("the action needs an approval (nobody answered the earlier request)", decision=d,
                               approval_id=new)

    def request_approval(self, inp: Mapping[str, Any], d: Mapping[str, Any]) -> None:
        """The ASK has no outcome yet: its approval request for the authorised human it names, once per scope (an
        open request of the scope is waited for). Always raises ApprovalRequired with the request's id (FR-POL-05)."""
        if self.approvals is None:
            raise ApprovalRequired("the action needs an approval", decision=d)
        known = self.known_ask_outcome(inp, d)
        if known is not None:                       # decided meanwhile: the scope's next request is decided by it
            raise ApprovalRequired("the action's approval was decided after this request", decision=d,
                                   approval_id=known[1])
        a, project = inp["action"], inp["project"]["id"]
        from asmh.policy.approvals import asker, binds_digest
        prior = self.approvals.scope_outcome(project, a["type"], a["target"], a["params_digest"],
                                             binds_digest(ask_binds(d)), asker(inp.get("subject") or {}))
        if prior and prior[1] == "EXPIRED":         # not a known outcome above, so this run may ask it again
            self._ask_again(prior[0], inp, d)
        if prior:
            self._waits_for(prior[0], inp, d)
        self._request(inp, d)

    def _request(self, inp: Mapping[str, Any], d: Mapping[str, Any]) -> None:
        a, project = inp["action"], inp["project"]["id"]
        ask, subj = d["ask"], inp.get("subject") or {}
        requester = _requester(subj)
        from asmh.policy.approvals import asker
        rid = self.approvals.request(
            project_id=project, kind=ask["approval_kind"], required_role=ask["required_role"],
            scope={"action": a["type"], "target": a["target"], "params_digest": a["params_digest"]},
            binds=ask_binds(d), subject=(ASK_SUBJECT, a["params_digest"]), requested_by=requester,
            authors=[requester["id"]], expires_in_s=ask["expires_in_s"], asked_for=asker(subj))
        raise ApprovalRequired("the action needs an approval", decision=d, approval_id=rid)
