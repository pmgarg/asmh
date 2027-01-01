"""API composition root (S1.14.1): one call wires the K4 API onto the real components.

    app = build_api(engine, verify_token=..., lifecycle=..., approvals=..., requirements=..., run_endpoints=...)

* The authorizer's `current_fencing(run_id)` is the CURRENT lease token of the run's task (LLD C02.2
  leases.current, as the transition engine fences run transitions), never a value the run reports.
* `record_role(project_id, record_id, field)` reads the approval or waiver record being decided (K4 role_from_record).
* The lifecycle's hold permission is chained: its own permission (internal service holders) OR the API's authorised
  :hold / :release-hold request of that same human (`ApiApp.may_hold`). The previous rule is kept, never replaced.
* Components left out answer 503 (fail closed); release, deploy and waiver paths stay refused by phase.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.api.server import ApiApp, IdempotencyCache, StoreIdempotencyCache, TokenVerifier
from asmh.core.api import ReadView, quotas
from asmh.policy.api import ApiAuthorizer


def _fencing(engine) -> Callable[[str], int | None]:
    def current(run_id: str) -> int | None:
        with engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task_id = None if run is None else run.data.get("task_id")
            task = u.projections.get("task", task_id) if isinstance(task_id, str) else None
        tok = None if task is None else task.data.get("lease_token")
        return tok if isinstance(tok, int) and not isinstance(tok, bool) else None
    return current


def _record_role(engine) -> Callable[[str, str, str], Any]:
    def role(project_id: str, record_id: str, field: str):
        with engine.store.read() as u:
            p = u.projections.get("approval", record_id) or u.projections.get("waiver", record_id)
        if p is None or p.data.get("project_id") != project_id:
            return None
        return p.data.get(field)
    return role


def _stranger(engine) -> Callable[[str, str], str | None]:
    def why(project_id: str, subject: str) -> str | None:
        with engine.store.read() as u:
            quotas.rely(ReadView(u), project_id, subject)                   # before the answer: it holds until the request's last write
            return quotas.stranger(ReadView(u), project_id, subject, platform=lambda: engine.platform_person(subject))
    return why


def _withheld(engine) -> Callable[[str, str], frozenset[str]]:
    def roles(project_id: str, subject: str) -> frozenset[str]:
        with engine.store.read() as u:
            return quotas.withheld_roles(ReadView(u), project_id, subject)
    return roles


def build_api(engine, *, verify_token: TokenVerifier, lifecycle: Any = None, approvals: Any = None,
              requirements: Any = None, run_endpoints: Any = None, extra: Mapping[str, Any] | None = None,
              telemetry: Any = None, idempotency: IdempotencyCache | None = None) -> ApiApp:
    components = {"engine": engine, "lifecycle": lifecycle, "approvals": approvals, "requirements": requirements,
                  "run_endpoints": run_endpoints, **dict(extra or {})}
    authz = ApiAuthorizer(current_fencing=_fencing(engine), record_role=_record_role(engine), phase=engine.enabled_phase,
                          stranger=_stranger(engine), withheld=_withheld(engine))
    # cp22 F-runtime-06: the K4 Idempotency-Key answers live in the state store, so they survive a restart
    app = ApiApp(authorizer=authz, verify_token=verify_token,
                 components={k: v for k, v in components.items() if v is not None},
                 idempotency=idempotency if idempotency is not None else StoreIdempotencyCache(engine.store),
                 telemetry=telemetry)
    if lifecycle is not None:
        prior = lifecycle.may_hold
        lifecycle.may_hold = lambda actor, action: bool(prior(actor, action)) or app.may_hold(actor, action)
    return app


__all__ = ["build_api"]
