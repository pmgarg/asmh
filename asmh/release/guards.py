"""The guards of the release machine that the release path itself answers (K2 section 9; guard-predicates.yaml)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from asmh.release.deploy_verifier import ACCEPT, DeploymentVerifier, level5_records
from asmh.release.health import HealthRule, health_refusal
from asmh.release.model import manifest_record

INTENTS = "side_effect_intent"
DEPLOYED_BY = {"CANARY": "DEPLOY_CANARY", "PROMOTING": "DEPLOY_FULL", "DEPLOYED": "DEPLOY_FULL", "STAGING_VERIFYING": "DEPLOY_STAGING"}


def confirmed_intent(view: Any, release_id: str, kind: str) -> str | None:
    """The intent of this kind whose effect is established for the release's authorisation of now: confirmed by the executor or the
    reconciler, or reconciled by a person who saw it present (K2 I02, I04, I07)."""
    return next((p.entity_id for p in intents_of(view, release_id, kind) if established(p)), None)


def established(intent: Any) -> bool:
    """The effect of this intent is there: the executor or the reconciler saw it, or a person did."""
    return intent.state == "CONFIRMED" or intent.state == "RECONCILED" and (intent.data.get("resolution") or {}).get("observed") == "PRESENT"


def intents_of(view: Any, release_id: str, kind: str) -> list[Any]:
    """The release's intents of this kind under its authorisation of now (`authorisation`, counted by the release machine at L03)."""
    rel = view.projection("release", release_id)
    now = None if rel is None else rel.data.get("authorisation")
    return [p for p in view.projections(INTENTS) if p.data.get("kind") == kind and p.data.get("origin") == f"release:{release_id}"
            and now is not None and (p.data.get("params") or {}).get("authorisation") == now]


def deployed_to_staging(engine: Any) -> Callable[[str], bool]:
    """`ProductValidationService.deployed`: this release file has a CONFIRMED staging deployment."""
    from asmh.core.api import ReadView

    def deployed(digest: str) -> bool:
        with engine.store.read() as u:
            return any(p.state == "CONFIRMED" and p.data.get("kind") == "DEPLOY_STAGING"
                       and [a.get("digest") for a in (p.data.get("params") or {}).get("artifacts") or ()] == [digest]
                       for p in ReadView(u).projections(INTENTS))
    return deployed


def release_guards(*, verifier: DeploymentVerifier, evidence_of: Callable[[str], Any], current_of: Callable[[Any, str], Any],
                   rule: HealthRule = HealthRule(), clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
                   ) -> dict[str, Callable[[Any], tuple[bool, str]]]:
    """build_provenance_present (L01), deploy_verify(STAGING | PRODUCTION) (L03, L05, L10), staging_evidence_current (L07),
    health_ok (L11, L14). Each reads the view of the transaction and signed evidence, never the command.
    `evidence_of(project id)`: the signed evidence store; `current_of(view, release id)`: the versions in force
    (asmh.thread.api.CurrentVersions) for that release's commit and artifacts."""
    def built(ctx: Any) -> tuple[bool, str]:
        d = verifier.verify_build(ctx.view, ctx.entity.entity_id)
        return d.outcome == ACCEPT, f"{d.first_failing_check}: {d.reason}"

    def verified(ctx: Any) -> tuple[bool, str]:
        d = verifier.verify_for_deploy(ctx.view, ctx.entity.entity_id, ctx.arg)
        return d.outcome == ACCEPT, f"{d.first_failing_check}: {d.reason}"

    def staged(ctx: Any) -> tuple[bool, str]:
        rid = ctx.entity.entity_id
        m = manifest_record(ctx.view, rid)
        why, _ = level5_records(evidence_of(m["project_id"]), current_of(ctx.view, rid), m)
        return why is None, why or ""

    def healthy(ctx: Any) -> tuple[bool, str]:
        rid, kind = ctx.entity.entity_id, DEPLOYED_BY.get(ctx.entity.state)
        why = "the release is not exposed to production" if kind not in ("DEPLOY_CANARY", "DEPLOY_FULL") else \
            health_refusal(ctx.view, rid, confirmed_intent(ctx.view, rid, kind), rule, clock())
        return why is None, why or ""

    def closed(guard: Callable[[Any], tuple[bool, str]]) -> Callable[[Any], tuple[bool, str]]:
        def check(ctx: Any) -> tuple[bool, str]:
            try:
                return guard(ctx)
            except Exception as e:  # noqa: BLE001 - what cannot be read does not hold
                return False, f"it cannot be established ({type(e).__name__}: {e})"[:600]
        return check
    return {"build_provenance_present": closed(built), "deploy_verify": closed(verified), "staging_evidence_current": closed(staged),
            "health_ok": closed(healthy)}


__all__ = ["confirmed_intent", "deployed_to_staging", "established", "intents_of", "release_guards"]
