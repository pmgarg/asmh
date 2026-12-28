"""S4.2.1: the K5 deployment records of a release (`record:deployment`), one for each deploy intent whose effect is established.

A record says nothing of its own: which intent, from the intent; how far it got, from the release's state in the K2 machine. So it is
written again whenever the two disagree, also after a stop between a transition and its record."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from asmh.core.api import ReadView, record_digest, thaw
from asmh.release.guards import established
from asmh.release.model import CONTROLLER, STAGE_OF_INTENT, STAGING, manifest_record

DEPLOYMENT = "deployment"
PERCENT = {"DEPLOY_STAGING": 100, "DEPLOY_CANARY": 5, "DEPLOY_FULL": 100}
UNDER_WAY = {"DEPLOY_STAGING": ("DEPLOYING_STAGING", "STAGING_VERIFYING"), "DEPLOY_CANARY": ("CANARY",), "DEPLOY_FULL": ("PROMOTING",)}
BACK = {"ROLLING_BACK": "IN_PROGRESS", "ROLLED_BACK": "ROLLED_BACK", "ROLLBACK_FAILED": "FAILED"}


def deployment_id(intent_id: str) -> str:
    return "dep_" + intent_id.partition("_")[2]


def record_deployments(engine: Any, release_id: str, now: datetime) -> None:
    with engine.store.read() as u:
        view = ReadView(u)
        rel = view.projection("release", release_id)
        m = manifest_record(view, release_id) if rel is not None else None
        intents = [p for p in view.projections("side_effect_intent") if p.data.get("origin") == f"release:{release_id}" and
                   p.data.get("kind") in PERCENT and (established(p) or p.state == "MISMATCH")]
        known = {p.entity_id: view.projection(f"record:{DEPLOYMENT}", deployment_id(p.entity_id)) for p in intents}
    newest = {p.data["kind"]: p.entity_id for p in sorted(intents, key=lambda p: p.data["params"]["authorisation"])}
    for p in intents:
        kind, old = p.data["kind"], known[p.entity_id]
        if old is not None and newest[kind] != p.entity_id:
            continue                                            # a later authorisation deployed again: this one is history
        state = "FAILED" if p.state == "MISMATCH" else BACK.get(rel.state) or ("IN_PROGRESS" if rel.state in UNDER_WAY[kind] else "HEALTHY")
        percent = 0 if state in ("FAILED", "ROLLED_BACK") else PERCENT[kind]
        rollout = {"strategy": "ALL_AT_ONCE" if STAGE_OF_INTENT[kind] == STAGING else "CANARY", "stage_percent": percent, "state": state}
        if old is not None and thaw(old.data["rollout"]) == rollout:
            continue
        data = {"project_id": m["project_id"], "data_class": "EVIDENCE_AUDIT", "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ") if old is None else old.data["created_at"],
                "created_by": dict(CONTROLLER), "release_ref": {"id": release_id, "version": 1}, "environment": STAGE_OF_INTENT[kind], "target": p.data["target"],
                "artifact_digests": [a["digest"] for a in m["artifacts"]], "rollout": rollout, "intent_id": p.entity_id,
                # the claim of the intent (I01) is the decision: its guard is the deployment verifier's ACCEPT in the same transaction
                "verification_decision_id": f"claim:{p.entity_id}"}
        engine.put_record(DEPLOYMENT, deployment_id(p.entity_id), data, project_id=m["project_id"], actor=CONTROLLER,
                          idempotency_key=record_digest([p.entity_id, rollout, old.version if old else 0]), expected_version=old.version if old else 0)


__all__ = ["DEPLOYMENT", "deployment_id", "record_deployments"]
