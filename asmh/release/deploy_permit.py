"""CR-0137 (PROPOSED, not approved): what the deployer establishes itself before a deployment, beside the order (asmh.release.deploy_order; FR-RL-03, FR-RL-06, FR-POL-06):

* that a person approved it: an owner's signed RELEASE_APPROVAL / approve over exactly this project, environment, release, file, the parameters of the intent, the
  policy bundle and the evidence, in force now (24 hours at most). The policy asks for a person in both environments (CR-0112), so none goes without;
* that this person may (FR-POL-06): root's register says whose key it is, and an owner is a human there. The author of a change, its reviewer and its release approver are
  distinct: the person signs who reviewed and asked (`reviewers`) and is none of them, and none whose signed review of this product's source the verification service holds;
* that nothing of it was taken back: neither the approval nor the evidence is among what the owner withdrew on this computer. That is root's file, which the
  control plane does not write;
* that all of the evidence is current, not a selected part of it: the verification service's signed answer, under a one-time number of the deployer's, names its newest record
  of every check of exactly this file, and what became of each record that the approval binds. Every mandatory one that applies (deploy_order.mandatory) is a PASS that
  the person approved, and nothing the person approved was revoked or replaced. Each of these records was itself signed under the policy bundle that the person approved
  and that is in force there; that the answer is new and of this bundle says nothing about them.

The automatic way back needs no fresh yes (CR-0112 point 5), but whatever it starts, restarts or deploys again needs an authorisation that holds now (:meth:`Permits.restored`):
the approval under which this deployer itself let this very file serve here, neither withdrawn nor used up, of a person whose key is still good and who may; and a fresh signed
answer that every mandatory check of it stands as a PASS and nothing it was approved on was revoked, with the same look at the policy bundle of every record. `may_start` is the
control plane's word and establishes none of it.

Trusted, and who can write it: the owners and the withdrawals are root's file of the zones; the answer is the verification service's signature; which approvals were used, the
deployer's own file. The control plane carries these words and none of its own counts: neither that an intent is EXECUTING nor that an approval was granted."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, ValidationError, one_person, record_digest
from asmh.policy.api import RELEASE_APPROVAL, binds_digest, envelope_digest, operation_claims, owner_operation_authorizer
from asmh.release.deploy_order import EVIDENCE_S, mandatory

NAMED = ("approval", "release", "environment", "file", "intent", "binds", "policy", "reviewers")
STANDING = "asmh-release-standing"                               # the suite of the verification service's answer
QUESTION_S = 600
NOBODY = "nobody"
STANDS, REPLACED = "STANDS", "REPLACED"                     # what became of a record that an approval binds; also REVOKED, UNKNOWN and OTHER_POLICY


def approves(environment: str, manifest: Mapping[str, Any], params: Mapping[str, Any], *, approval_id: str, binds: Mapping[str, Any], policy: str,
             reviewers: Iterable[str]) -> dict[str, str]:
    """What a person signs for a deployment, but for the reason. `params`: the intent's; `policy`: the digest of the policy bundle in force; `reviewers`: the persons who
    reviewed a change of the release or asked for the approval, and so may not sign it (FR-POL-06)."""
    apart = sorted({one_person(r) for r in reviewers} - {""})
    if any(";" in p for p in apart):
        raise ValidationError("a person's name with a semicolon cannot be written into an approval")
    return {"approval": approval_id, "release": manifest["release_id"], "environment": environment, "file": manifest["artifacts"][0]["digest"],
            "intent": record_digest(dict(params)), "binds": binds_digest(binds), "policy": policy, "reviewers": ";".join(apart) or NOBODY}


class Permits:
    """`deployment()`: root's file of the zones as it is now. The deployer hands in what it kept itself: the approvals that were used, and under which something was taken back."""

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
        asked, at = self._asked.pop((environment, key), ("", 0.0))
        given, m, params = order["approval"], order["manifest"], order["intent"]["params"]
        if not isinstance(given, Mapping) or set(given) != {"signed", "binds"} or not isinstance(given["binds"], Mapping):
            return "no person's signed approval of this deployment was handed over, and the control plane's word that one was given is none"
        gone, owners = self._root()
        try:
            person, target = self._person(given["signed"], owners, self.clock())
            want = approves(environment, m, params, approval_id=str(target["approval"]), binds=given["binds"], policy=str(target["policy"]), reviewers=str(target["reviewers"]).split(";"))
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
        binds = _ids(given["binds"])
        if back := sorted((set(held) | binds) & set(gone["evidence"])):
            return f"the evidence {', '.join(back)} was withdrawn"
        if more := sorted(set(held) - binds):
            return f"the person approved other evidence than {', '.join(more)}"
        if any(r["policy_bundle"]["digest"] != target["policy"] for r in held.values()):
            return "the evidence was made under another policy bundle than the person approved"
        if time.monotonic() - at > QUESTION_S:
            return "this deployment has no open question to the verification service: it is asked again"
        said, why = self._answer(order["standing"], asked, environment, m, target["policy"])
        if said is None:
            return why
        return self._may(person, target, said) or self._current(said, binds, mandatory(environment, m), held, target["policy"])

    def restored(self, order: Mapping[str, Any], *, environment: str, key: str, digest: str, kept: Iterable[Mapping[str, Any]]) -> str | None:
        """Why the way back may not start this file here, or None. `kept`: the approvals that this deployer let something run under in this environment, the newest last.
        Of the order only the verification service's answer is read."""
        asked, at = self._asked.pop((environment, key), ("", 0.0))
        used = [k for k in kept if k["manifest"]["artifacts"][0]["digest"] == digest]
        if not used or any(k["was"] != "USED" for k in used):
            return "no person's approval under which this file served here stands: none is kept, or what ran under it was taken back"
        given, m = used[-1]["approval"], used[-1]["manifest"]
        gone, owners = self._root()
        try:
            person, target = self._person(given["signed"], owners, float(used[-1]["at"]))         # its hours held when it was used; its key has to be good now
        except (AsmhError, KeyError, TypeError, ValueError) as e:
            return f"the approval under which this file served here does not count any more: {getattr(e, 'detail', type(e).__name__)}"[:600]
        binds = _ids(given["binds"])
        if target["approval"] in gone["approvals"]:
            return f"the approval {target['approval']} under which this file served here was withdrawn"
        if back := sorted(binds & set(gone["evidence"])):
            return f"the evidence {', '.join(back)} was withdrawn"
        if time.monotonic() - at > QUESTION_S:
            return "this deployment has no open question to the verification service: it is asked again"
        said, why = self._answer(order["standing"], asked, environment, m, target["policy"])
        if said is None:
            return why
        return self._may(person, target, said) or self._current(said, binds, mandatory(environment, m), None, target["policy"])

    def _root(self) -> tuple[Mapping[str, Any], Any]:
        from asmh.evals.api import ReviewerRegister, ReviewerTrust
        from asmh.security.api import register_now, withdrawn
        doc = self.deployment()
        return withdrawn(doc), ReviewerTrust(ReviewerRegister(register_now(doc, "controller")))

    def _person(self, signed: Any, owners: Any, at: float) -> tuple[str, Mapping[str, Any]]:
        """Whose signature it is by root's register, and what it says, when it was in force at `at`."""
        target = operation_claims(signed)["target"]
        if not isinstance(target, Mapping) or set(target) != {*NAMED, "reason"}:
            raise ValidationError(f"a person's approval of a deployment names {', '.join(NAMED)} and the reason")
        who = owner_operation_authorizer(owners, clock=lambda: datetime.fromtimestamp(at, timezone.utc))(
            signed, {"capability": RELEASE_APPROVAL, "operation": "approve", "project": self.project_id, "target": target})
        return one_person(who["decided_by"]), target

    @staticmethod
    def _may(person: str, target: Mapping[str, Any], said: Mapping[str, Any]) -> str | None:
        """FR-POL-06, from two sources that the control plane cannot write: what the person signed, and the signed reviews in the verification service's ledger."""
        if not person or person in {one_person(p) for p in (*str(target["reviewers"]).split(";"), *said["reviewers"])}:
            return f"{person or 'nobody'} may not approve this release: its approver is neither the author nor a reviewer of a change of it, nor who asked for the approval"
        return None

    def _answer(self, envelope: Any, asked: str, environment: str, m: Mapping[str, Any], policy: str) -> tuple[Mapping[str, Any] | None, str | None]:
        try:
            v = self.records.verify_evidence(envelope)
            r, said = v.record, json.loads(v.record["result"]["details"])
            about = (v.key_project, r["project_id"], r["test_suite"]["suite_id"], r["subject"]["source_commit"], said["file"], said["operation"], said["environment"])
            whole = all(isinstance(said[k], t) for k, t in (("newest", dict), ("evidence", dict), ("reviewers", list))) and all(
                {"id", "outcome", "at", "policy"} <= set(n) for n in said["newest"].values())
        except (AsmhError, AttributeError, KeyError, TypeError, ValueError):
            return None, "the verification service's answer about the newest evidence was not handed over or does not verify"
        if not whole or about != (self.project_id, self.project_id, STANDING, m["source_commit"], m["artifacts"][0]["digest"], asked, environment):
            return None, "the verification service's answer about the newest evidence was given for something else than this deployment"
        if r["result"]["outcome"] != "PASS" or r["policy_bundle"]["digest"] != policy:
            return None, "the verification service does not say that the evidence stands under the approved policy bundle"
        return said, None

    def _current(self, said: Mapping[str, Any], binds: set[str], names: Iterable[str], held: Mapping[str, Mapping[str, Any]] | None,
                 policy: str) -> str | None:
        """`held`: the evidence of a deployment. None: a way back, for which a check may have been made again since, as long as it passed."""
        newest, back = said["newest"], held is None
        for name in names:
            if (n := newest.get(name)) is None:
                return f"the verification service holds no {name} of this file that stands, and it is mandatory"
            if n["outcome"] != "PASS":
                return f"the newest {name} of this file is {n['outcome']}"
            if n["policy"] != policy:
                return f"the newest {name} of this file, {n['id']}, was signed under the policy bundle {str(n['policy'])[:80] or 'that nobody names'}, not under {policy}"
            if not back and n["id"] not in binds:
                return f"the newest {name} of this file, {n['id']}, is not what the person approved"
            if not back and not self.clock() - EVIDENCE_S <= datetime.fromisoformat(n["at"].replace("Z", "+00:00")).timestamp():
                return f"the newest {name} of this file is of {n['at']}, not of the last {EVIDENCE_S // 86400} days"
        if bad := [f"{i} {said['evidence'].get(i, 'UNKNOWN')}" for i in sorted(binds) if said["evidence"].get(i) not in ((STANDS, REPLACED) if back else (STANDS,))]:
            return f"evidence that the person approved does not stand any more: {', '.join(bad)}"[:900]
        if held and not set(held) <= {n["id"] for n in newest.values()}:
            return f"the evidence that was handed over is not the newest that stands: {json.dumps(newest, sort_keys=True)}"[:900]
        return None


def _ids(binds: Mapping[str, Any]) -> set[str]:
    return {str(i) for i in binds.get("evidence_ids") or ()}


__all__ = ["NAMED", "Permits", "STANDING", "approves"]
