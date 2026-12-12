"""Policy enforcement point (S1.4.1; FR-POL-01, FR-POL-02, FR-POL-08; K6 sections 1 and 3).

`PolicyEnforcementPoint.enforce(input, execute)` decides first, and calls `execute(action)` only after the decision is
durably logged and only for ALLOW, or for MODIFY with the modified action (whose params digest is re-checked against
its params before execution). ASK raises `ApprovalRequired` carrying the approval request (the approval flow is
S1.4.3), DEFER raises `Deferred`, DENY raises `PolicyDenied`. An exception from the engine (log unavailable) propagates
and nothing executes. Every effect path of the control plane goes through this one function.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, TypeVar

from asmh.core.api import AsmhError, PolicyDenied, record_digest
from asmh.policy.engine import PolicyEngine

T = TypeVar("T")


class ApprovalRequired(AsmhError):
    status, title, type_uri = 403, "Approval required", "urn:asmh:problem:approval-required"


class Deferred(AsmhError):
    status, title, type_uri = 409, "Deferred", "urn:asmh:problem:deferred"


class PolicyEnforcementPoint:
    def __init__(self, engine: PolicyEngine):
        self.engine = engine

    def enforce(self, inp: Mapping[str, Any], execute: Callable[[Mapping[str, Any]], T]) -> T:
        d = self.engine.decide(inp)
        if d["decision"] == "ALLOW":
            return execute(inp["action"])
        if d["decision"] == "MODIFY":
            m = d["modified_action"]
            if record_digest(m["params"]) != m["params_digest"]:
                raise PolicyDenied("modified action does not match its params digest", decision=d)
            return execute(m)
        if d["decision"] == "ASK":
            raise ApprovalRequired("the action needs an approval", decision=d)
        if d["decision"] == "DEFER":
            raise Deferred("the action is deferred", decision=d)
        raise PolicyDenied("the action is denied by policy", decision=d)
