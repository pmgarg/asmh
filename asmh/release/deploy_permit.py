"""CR-0137 (PROPOSED, not approved): what the deployer establishes itself before a deployment, beside the order (asmh.release.deploy_order; FR-RL-03, FR-RL-06, FR-POL-06):

* that a person approved it: an owner's signed RELEASE_APPROVAL / approve over exactly this project, environment, release, file, the parameters of the intent, the
  policy bundle and the evidence, in force now (24 hours at most). The policy asks for a person in both environments (CR-0112), so none goes without;
* that nothing of it was taken back: neither the approval nor the evidence is among what the owner withdrew on this computer. That is root's file, which the
  control plane does not write;
* that the evidence is the newest: the verification service's signed answer, under a one-time number of the deployer's, which records of exactly this file it holds
  for the newest that nobody revoked.

Trusted, and who can write it: the owners and the withdrawals are root's file of the zones; the answer is the verification service's signature. The control plane carries
these words and none of its own counts: neither that an intent is EXECUTING nor that an approval was granted. What this does not see: whether the person who
signed was kept from this approval because they wrote or reviewed the change; the control plane looks at that before it takes the signature.

The automatic way back needs none of this (CR-0112 point 5): it must work when nothing else does."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, record_digest
from asmh.policy.api import RELEASE_APPROVAL, binds_digest, envelope_digest, operation_claims, owner_operation_authorizer

NAMED = ("approval", "release", "environment", "file", "intent", "binds", "policy")
STANDING = "asmh-release-standing"                               # the suite of the verification service's answer
QUESTION_S = 600


def approves(environment: str, manifest: Mapping[str, Any], params: Mapping[str, Any], *, approval_id: str, binds: Mapping[str, Any], policy: str) -> dict[str, str]:
    """What a person signs for a deployment, but for the reason. `params`: the intent's; `policy`: the digest of the policy bundle in force."""
    return {"approval": approval_id, "release": manifest["release_id"], "environment": environment, "file": manifest["artifacts"][0]["digest"],
            "intent": record_digest(dict(params)), "binds": binds_digest(binds), "policy": policy}


class Permits:
    """`deployment()`: root's file of the zones as it is now. `spent`: a file of the deployer alone, the approvals under which something ran that was taken back."""

    def __init__(self, project_id: str, deployment: Callable[[], Mapping[str, Any]], records: Any, clock: Callable[[], float] = time.time):
        self.project_id, self.deployment, self.records, self.clock = project_id, deployment, records, clock
        self._asked: dict[tuple[str, str], tuple[str, float]] = {}

    def asks(self, environment: str, key: str) -> str:
        """The number under which the verification service answers for this one deployment."""
        operation = "dpl_" + secrets.token_hex(16)
        self._asked = {k: v for k, v in self._asked.items() if time.monotonic() - v[1] < QUESTION_S} | {(environment, key): (operation, time.monotonic())}
        return operation

    def refusal(self, order: Mapping[str, Any], *, environment: str, key: str, spent: Iterable[str] = ()) -> str | None:
        """`order`: one that deploy_order found about exactly this file, release and environment. Why nobody permits it, or None."""
        from asmh.evals.api import ReviewerRegister, ReviewerTrust
        from asmh.security.api import register_now, withdrawn
        asked, at = self._asked.pop((environment, key), ("", 0.0))
        given, m, params = order["approval"], order["manifest"], order["intent"]["params"]
        if not isinstance(given, Mapping) or set(given) != {"signed", "binds"} or not isinstance(given["binds"], Mapping):
            return "no person's signed approval of this deployment was handed over, and the control plane's word that one was given is none"
        doc = self.deployment()
        gone, owners = withdrawn(doc), ReviewerTrust(ReviewerRegister(register_now(doc, "controller")))
        try:
            target = operation_claims(given["signed"])["target"]
            if not isinstance(target, Mapping) or set(target) != {*NAMED, "reason"}:
                return f"a person's approval of a deployment names {', '.join(NAMED)} and the reason"
            owner_operation_authorizer(owners, clock=lambda: datetime.fromtimestamp(self.clock(), timezone.utc))(
                given["signed"], {"capability": RELEASE_APPROVAL, "operation": "approve", "project": self.project_id, "target": target})
            want = approves(environment, m, params, approval_id=str(target["approval"]), binds=given["binds"], policy=str(target["policy"]))
        except (AsmhError, KeyError, TypeError, ValueError) as e:
            return f"the person's approval does not count: {getattr(e, 'detail', type(e).__name__)}"[:600]
        if bad := [k for k in NAMED if target[k] != want[k]]:
            return f"the person approved another deployment: {', '.join(f'{k} {target[k]}' for k in bad)}"[:600]
        if target["approval"] in gone["approvals"] or envelope_digest(given["signed"]) in set(spent):
            return f"the approval {target['approval']} was withdrawn, or what ran under it was taken back"
        held = {}
        for e in order["evidence"]:                              # each verified by deploy_order
            r = self.records.verify_evidence(e).record
            held[r["id"]] = r
        if back := sorted(set(held) & set(gone["evidence"])):
            return f"the evidence {', '.join(back)} was withdrawn"
        if more := sorted(set(held) - set(given["binds"].get("evidence_ids") or ())):
            return f"the person approved other evidence than {', '.join(more)}"
        if any(r["policy_bundle"]["digest"] != target["policy"] for r in held.values()):
            return "the evidence was made under another policy bundle than the person approved"
        if time.monotonic() - at > QUESTION_S:
            return "this deployment has no open question to the verification service: it is asked again"
        return self._newest(order["standing"], asked, environment, m, held, target["policy"])

    def _newest(self, envelope: Any, asked: str, environment: str, m: Mapping[str, Any], held: Mapping[str, Mapping[str, Any]], policy: str) -> str | None:
        try:
            v = self.records.verify_evidence(envelope)
            r, said = v.record, json.loads(v.record["result"]["details"])
            about = (v.key_project, r["project_id"], r["test_suite"]["suite_id"], r["subject"]["source_commit"], said["file"], said["operation"], said["environment"])
        except (AsmhError, KeyError, TypeError, ValueError):
            return "the verification service's answer about the newest evidence was not handed over or does not verify"
        if about != (self.project_id, self.project_id, STANDING, m["source_commit"], m["artifacts"][0]["digest"], asked, environment):
            return "the verification service's answer about the newest evidence was given for something else than this deployment"
        if r["result"]["outcome"] != "PASS" or r["policy_bundle"]["digest"] != policy:
            return "the verification service does not say that the evidence stands under the approved policy bundle"
        if set(said["newest"].values()) != set(held):
            return f"the evidence that was handed over is not the newest that stands: {json.dumps(said['newest'], sort_keys=True)}"[:900]
        return None


__all__ = ["NAMED", "Permits", "STANDING", "approves"]
