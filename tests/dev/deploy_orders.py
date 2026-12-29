"""What orders a deployment, for tests of the deployer (asmh/release/deploy_order.py): a release intent as the control plane keeps it, and evidence that the
verification service's key really signs. STAND-IN, named because it counts for no acceptance: what that evidence says was not found out by the service here;
that it signs these records of a release only after its checks is shown in test_release_with_service.py."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import new_id
from asmh.release import deploy_order as O
from asmh.release.model import intent_params, tree_digest
from asmh.thread.api import EvidenceProducer
from tests.dev.deploy_case import evidence

KIND = {("STAGING", 100): "DEPLOY_STAGING", ("PRODUCTION", 5): "DEPLOY_CANARY", ("PRODUCTION", 25): "DEPLOY_FULL", ("PRODUCTION", 100): "DEPLOY_FULL"}


def stamp(at: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if at is None else at, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def proofs(m: Mapping[str, Any], environment: str, previous: str | None = None, **over: Any) -> dict[str, dict]:
    """{name: record} of what a deployment to `environment` needs; `previous`: the file over which the way back was rehearsed."""
    digest, out = m["artifacts"][0]["digest"], {}
    for n, name in enumerate(O.needed(environment, m)):
        gate = O.ITEMS.get(name)
        r = evidence(n, level5=None if gate else name, digests=[digest], project_id=m["project_id"], created_at=stamp())
        r["id"], r["subject"]["source_commit"] = new_id("evd"), m["source_commit"]
        if gate:
            r["subject"] |= {"gate_item": {"gate": gate, "item": name}, "artifact_digests": sorted([digest, tree_digest(m["source_tree"])])}
        if name == "rollback_rehearsal":
            said = "null" if previous is None else f'"{previous}"'
            r["result"]["details"] = f'inputs: {{"check":"rollback_rehearsal","measured":{{"previous":"rel_x","previous_file":{said}}},"outcome":"PASS"}}'
        out[name] = {**r, **over}
    return out


def order(m: Mapping[str, Any], environment: str, revision: Any, producer: EvidenceProducer, *, previous: str | None = None, records: Mapping[str, dict] | None = None,
          kind: str | None = None, at: float | None = None) -> dict[str, Any]:
    kind = kind or KIND[environment, revision.percent]
    params = {**intent_params(m), "authorisation": 1, **({"restores": revision.release_id} if kind == "ROLLBACK" else {})}
    held = {} if kind == "ROLLBACK" else proofs(m, environment, previous) if records is None else records
    return {"intent": {"kind": kind, "target": f"{environment.lower()}/{m['project_id']}", "params": params, "project_id": m["project_id"], "idempotency_key": revision.key,
                       "executed_at": time.time() if at is None else at, "state": "EXECUTING", **({"permission": {"may_start": True}} if kind == "ROLLBACK" else {})},
            "manifest": dict(m), "evidence": [producer.produce(r) for r in held.values()]}


def orders(made: Mapping[str, Mapping[str, Any]], producer: EvidenceProducer, target: Callable[[], Any]) -> Callable[[str, Any], dict]:
    """What a control plane hands over with each deployment, when all of it is in order. `made`: {release file: its manifest}; `target()`: what serves is asked of it."""
    def of(environment: str, revision: Any) -> dict[str, Any]:
        m = {**made[revision.digests[0]], "release_id": revision.release_id}
        serves = [d for r in target().running(environment) for d in r.digests if d != revision.digests[0]] if environment == "PRODUCTION" else []
        return order(m, environment, revision, producer, previous=serves[0] if serves else None)
    return of
