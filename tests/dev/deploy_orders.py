"""What orders a deployment, for tests of the deployer (asmh/release/deploy_order.py): a release intent as the control plane keeps it, and evidence that the
verification service's key really signs. STAND-IN, named because it counts for no acceptance: what that evidence says was not found out by the service here;
that it signs these records of a release only after its checks is shown in test_release_with_service.py. The person's approval is a real signature of a
synthetic owner key (`owners`: what root's file says of it), and `answer` is made as asmh/verify/controller_standing.py makes it."""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import canonical_json, new_id
from asmh.release.deploy_permit import STANDING, approves
from asmh.release import deploy_order as O
from asmh.release.model import intent_params, tree_digest
from asmh.thread.api import EvidenceProducer
from tests.dev.deploy_case import evidence
from tests.dev.owner_signing import owner_key, signed_operation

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
            "manifest": dict(m), "evidence": [producer.produce(r) for r in held.values()], "approval": None, "standing": None}


def owners(*entries: dict) -> dict[str, Any]:
    """Root's file of the zones, as far as the deployer reads it."""
    return {"controller": {"owners": list(entries) or [owner_key()[0]]}, "withdrawn": {"approvals": {}, "evidence": {}}}


def source_checks(environment: str, m: Mapping[str, Any]) -> dict[str, str]:
    """STAND-IN: {mandatory item: the id of its record} of what the service signed about the source. Only its answer names them; they are not handed over."""
    names = [n for n in O.mandatory(environment, m) if n not in O.needed(environment, m)]
    return {n: f"evd_01J0000000000000000000{i:04d}" for i, n in enumerate(names)}


def records_of(o: Mapping[str, Any]) -> dict[str, dict]:
    return {O.name_of(r): r for e in o["evidence"] for r in (json.loads(base64.b64decode(e["payload"])).get("predicate"),) if r}


def person(o: Mapping[str, Any], environment: str, *, at: float | None = None, hours: float = 1, key: tuple | None = None, approval: str = "apr_01J00000000000000000000001",
           operation: str = "approve", ids: Any = None, reviewers: Any = ("quinn",), target_reviewers: str | None = None, **over: str) -> dict[str, Any]:
    """The yes that a person signs for this order, and what it binds."""
    held = records_of(o).values()
    binds = {"requirement_versions": [], "artifact_digests": [o["manifest"]["artifacts"][0]["digest"]], "evidence_ids": sorted([*(r["id"] for r in held), *source_checks(environment, o["manifest"]).values()]) if ids is None else ids}
    policy = next(iter(r["policy_bundle"]["digest"] for r in held), "sha256:" + "7" * 64)
    from_ = datetime.fromtimestamp(time.time() if at is None else at, timezone.utc) - timedelta(minutes=1)
    target = {**approves(environment, o["manifest"], o["intent"]["params"], approval_id=approval, binds=binds, policy=policy, reviewers=reviewers), "reason": "for a test", **over, **({"reviewers": target_reviewers} if target_reviewers else {})}
    signed = signed_operation({"capability": "RELEASE_APPROVAL", "operation": operation, "projects": [o["manifest"]["project_id"]], "decision_ref": "test", "nonce": new_id("evt"),
                               "target": target, "granted_at": stamp(from_.timestamp()), "expires_at": stamp((from_ + timedelta(hours=hours)).timestamp())}, key=key)
    return {"signed": signed, "binds": binds}


def answer(o: Mapping[str, Any], environment: str, operation: str, producer: EvidenceProducer, *, newest: Mapping[str, Any] | None = None, evidence_said: Mapping[str, str] | None = None,
           reviewers: Any = (), at: float | None = None, **over: Any) -> dict[str, Any]:
    """The verification service's word which records of this file stand, under the deployer's number. `newest`: {check: id or the whole entry}; `evidence_said`: {id: what became of it}."""
    m, held = o["manifest"], records_of(o)
    policy = next(iter(r["policy_bundle"]["digest"] for r in held.values()), "sha256:" + "7" * 64)
    said = {"operation": operation, "environment": environment, "file": m["artifacts"][0]["digest"], "reviewers": list(reviewers),
            "newest": {n: {"id": r["id"], "outcome": r["result"]["outcome"], "at": r["created_at"], "policy": r["policy_bundle"]["digest"]} for n, r in held.items()}}
    if newest is None or evidence_said is None:
        said["newest"] |= {n: {"id": i, "outcome": "PASS", "at": stamp(at), "policy": policy} for n, i in source_checks(environment, m).items()}
    said["evidence"] = dict.fromkeys(sorted(n["id"] for n in said["newest"].values()), "STANDS") | dict(evidence_said or {})
    if newest is not None:
        said["newest"] = {n: {"outcome": "PASS", "at": stamp(at), "policy": policy, **(v if isinstance(v, Mapping) else {"id": v})} for n, v in newest.items()}
    r = evidence(99, digests=["sha256:" + "e" * 64], project_id=m["project_id"], created_at=stamp())
    r["id"], r["subject"] = new_id("evd"), {**r["subject"], "source_commit": m["source_commit"], "gate_item": {"gate": "OPERATIONS", "item": "STANDING"}}
    r["test_suite"]["suite_id"] = STANDING
    r["result"]["details"] = canonical_json(said).decode()
    return producer.produce({**r, **over})


def permitted(o: dict[str, Any], environment: str, operation: str, producer: EvidenceProducer, **how: Any) -> dict[str, Any]:
    """The order with a person's yes and the answer to the deployer's question; of a way back the deployer kept the yes itself."""
    at = how.get("at")
    if o["intent"]["kind"] == "ROLLBACK":
        return {**o, "standing": answer({**o, "evidence": [producer.produce(r) for r in how["kept"].values()]}, environment, operation, producer, at=at)}
    return {**o, "approval": person(o, environment, **how), "standing": answer(o, environment, operation, producer, at=at)}


def orders(made: Mapping[str, Mapping[str, Any]], producer: EvidenceProducer, target: Callable[[], Any]) -> Callable[[str, Any, str], dict]:
    """What a control plane hands over with each deployment, when all of it is in order. `made`: {release file: its manifest}; `target()`: what serves is asked of it."""
    def of(environment: str, revision: Any, operation: str) -> dict[str, Any]:
        m = {**made[revision.digests[0]], "release_id": revision.release_id}
        serves = [d for r in target().running(environment) for d in r.digests if d != revision.digests[0]] if environment == "PRODUCTION" else []
        return permitted(order(m, environment, revision, producer, previous=serves[0] if serves else None), environment, operation, producer)
    return of
