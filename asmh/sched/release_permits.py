"""The control plane's side of a person's signed yes to a deployment (CR-0137, PROPOSED; FR-RL-06, FR-POL-06).

Under the deployer's own user an approval that was given in a session of the control plane deploys nothing: the deployer reads the person's signature itself
(asmh.release.deploy_permit). So the owner signs RELEASE_APPROVAL / approve, target `{approval, release, environment, file, intent, binds, policy, reviewers, reason}`, and puts the
file into the inbox of owner operations. It grants the request that waits (the approval service still says who may decide, FR-POL-06), and its signature goes with the
order. ``withdraw``, target `{approval, reason}`, takes the yes back here; on the deployer's computer `tools/setup_zones.py withdraw` does it for a control plane that
is not to be trusted. ``questions.json`` lists what waits, with the command (``releases``).

A signature is good for 24 hours and for these exact parameters. When they changed, or the hours are over, the same person signs again."""
from __future__ import annotations

import shlex
from typing import Any, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ReadView, Unavailable, ValidationError, thaw
from asmh.policy.api import RELEASE_APPROVAL, owner_operation_authorizer
from asmh.release.api import PRODUCTION, STAGING, approves, kept_apart
from asmh.sched.release_tree import manifest_of

KINDS = {"STAGING_DEPLOY": (STAGING, "DEPLOY_STAGING"), "RELEASE": (PRODUCTION, "DEPLOY_CANARY")}
UNAUTHORISED = ("DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS")


class ReleasePermits:
    def __init__(self, cp: Any, project_id: str):
        self.cp, self.project_id = cp, project_id

    def open(self, view: Any) -> list[Any]:
        """The approvals of a release of the project, asked or given, that are about it as it is now."""
        out = []
        for a in view.projections("approval"):
            s = a.data.get("subject") or {}
            if a.state in ("REQUESTED", "GRANTED") and a.data.get("kind") in KINDS and a.data.get("project_id") == self.project_id and s.get("type") == "release" \
                    and a.data.get("binds_digest") == self.cp.approval_guards.current_digest(view, ("release", str(s.get("id")))):
                out.append(a)
        return out

    def target(self, view: Any, a: Any) -> dict[str, str]:
        """What the person signs for this approval as the release is now, but for the reason."""
        environment, kind = KINDS[a.data["kind"]]
        rel = view.projection("release", str(a.data["subject"]["id"]))
        man, active = manifest_of(view, rel.entity_id), self.cp.policy_engine.registry.active()
        if man is None or active is None:
            raise Unavailable("the release has no manifest, or no policy is in force")
        params = self.cp.release_machine.params(view, rel, kind)
        if rel.state in UNAUTHORISED:                            # L03 counts the authorisation up when the yes to staging is there
            params["authorisation"] += 1
        return approves(environment, man, params, approval_id=a.entity_id, binds=thaw(a.data["binds"]), policy=active[0].ref()["digest"],
                        reviewers=kept_apart(thaw(a.data)))

    def signed(self, view: Any, a: Any) -> dict[str, Any] | None:
        """The newest operation in the log that approves exactly this, in force now. The deployer verifies it again, against its own register."""
        if self.cp.owner_operations is None:
            return None                                          # no way for a person's signature into this plane
        want, found = self.target(view, a), []
        trust = self.cp.owner_operations.trust_of()
        for p in view.projections("record:owner_operation"):
            d = thaw(p.data)
            if (d.get("project_id"), d.get("capability"), d.get("operation")) == (self.project_id, RELEASE_APPROVAL, "approve") and {k: d["target"].get(k) for k in want} == want:
                found.append((str(d.get("at")), p.entity_id, d))
        for _at, _id, d in sorted(found, key=lambda f: f[:2], reverse=True):
            try:
                owner_operation_authorizer(trust, clock=self.cp.owner_operations.now)(
                    d["envelope"], {"capability": RELEASE_APPROVAL, "operation": "approve", "project": self.project_id, "target": d["target"]})
            except AsmhError:
                continue                                         # its hours are over, or the key ended
            return d["envelope"]
        return None

    def of(self, view: Any, release_id: str, kind: str) -> dict[str, Any] | None:
        """{"signed", "binds"} for the order of a deployment, or None: nobody signed it."""
        a = self.cp.approval_guards.grant_of(view, kind, ("release", release_id))
        signed = None if a is None else self.signed(view, a)
        return None if signed is None else {"signed": signed, "binds": thaw(a.data["binds"])}

    def bound(self, view: Any, release_id: str, kind: str) -> list[str]:
        """Every record of evidence that an approval of this kind for this release ever bound. The deployer, which kept the approval that it used, asks what became of them."""
        return sorted({str(e) for a in view.projections("approval") if a.data.get("kind") == kind and a.data.get("project_id") == self.project_id
                       and (a.data.get("subject") or {}).get("id") == release_id for e in (a.data.get("binds") or {}).get("evidence_ids") or ()})

    def missing(self, view: Any, release_id: str, kind: str) -> str | None:
        return None if self.of(view, release_id, kind) is not None else f"OWNER: no person's signature approves this {kind} (reviewer_cli.py owner-operation --capability {RELEASE_APPROVAL})"

    # ------------------------------------------------------------------------------------------------ the owner's round
    def needs(self) -> list[dict[str, Any]]:
        with self.cp.store.read() as u:
            view = ReadView(u)
            return [{"approval": a.entity_id, "release": t["release"], "environment": t["environment"], "question": f"may the release {t['release']} go to {t['environment']}?",
                     "sign": f"reviewer_cli.py owner-operation --capability {RELEASE_APPROVAL} --operation approve --project {self.project_id} "
                             + " ".join(f"--target {shlex.quote(f'{k}={v}')}" for k, v in t.items()) + " --target reason=TEXT --ref REF --credential-file PATH --out FILE"}
                    for a in self.open(view) if self.signed(view, a) is None for t in (self.target(view, a),)]

    def approve(self, target: Mapping[str, Any], person: Mapping[str, str]) -> dict[str, Any]:
        with self.cp.store.read() as u:
            view = ReadView(u)
            a = next((a for a in self.open(view) if a.entity_id == target.get("approval")), None)
            want = None if a is None else self.target(view, a)
        if a is None or want is None:
            raise ValidationError(f"no approval {str(target.get('approval'))[:60]} of a release waits here, or the release changed meanwhile")
        if set(target) != {*want, "reason"} or not str(target["reason"]).strip():
            raise ValidationError(f"the approval of a deployment names {', '.join(want)} and the reason")
        if bad := [k for k in want if target[k] != want[k]]:
            raise PolicyDenied(f"this approves another deployment than the one that waits: {', '.join(f'{k} is {want[k]}' for k in bad)}"[:900])
        if a.state == "REQUESTED":
            self.cp.approvals.grant(a.entity_id, dict(person), a.data["binds_digest"])
        elif (a.data.get("approver") or {}).get("id") != person["id"]:
            raise PolicyDenied(f"{(a.data.get('approver') or {}).get('id')} gave this approval: the same person signs it")
        return {"approval": a.entity_id, "release": want["release"], "environment": want["environment"]}

    def withdraw(self, target: Mapping[str, Any], person: Mapping[str, str]) -> dict[str, Any]:
        if set(target) != {"approval", "reason"} or not str(target["reason"]).strip():
            raise ValidationError("the withdrawal of an approval names the approval and the reason")
        with self.cp.store.read() as u:
            a = ReadView(u).projection("approval", target["approval"])
        if a is None or a.data.get("kind") not in KINDS or a.data.get("project_id") != self.project_id:
            raise ValidationError(f"{target['approval']} is no approval of a release of this project")
        if a.state == "GRANTED":
            self.cp.approvals.revoke(a.entity_id, dict(person))
        elif a.state == "REQUESTED":
            self.cp.approvals.deny(a.entity_id, dict(person))
        return {"approval": a.entity_id}


__all__ = ["ReleasePermits"]
