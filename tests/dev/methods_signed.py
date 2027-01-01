"""The synthetic person of the builder tests who signs how each criterion of a design is verified (asmh.verify.methods). Never composed for
a real-model run: there the owner signs the packet on their own machine (asmh.evals.approval_review)."""
import json
import os
from types import SimpleNamespace

from asmh.core.api import ReadView, thaw
from asmh.evals import approval_review as AR
from asmh.verify.api import methods_problem, methods_question

RITA = {"kind": "human", "id": "rita"}
SVC = {"kind": "service", "id": "asmh-control-plane"}


def sign_methods(store, approvals, project_id, who=RITA, **how):
    """Answers the question of the design stage, or puts it first where a test drives no design stage. None: there is no
    design to ask about, or the answer is there. `how`: what else decides the routes (phase 2: timing)."""
    with store.read() as u:
        q = methods_question(ReadView(u), project_id, **how)
        if q is None or methods_problem(ReadView(u), project_id, **how) is None:
            return None
        rid = next((a.entity_id for a in u.projections.list("approval") if a.state == "REQUESTED"
                    and (a.data.get("subject") or {}).get("type") == q["subject"][0]
                    and q["digest"] in (thaw(a.data).get("binds") or {}).get("artifact_digests", ())), None)
    rid = rid or approvals.request(project_id=project_id, kind="REVIEW", scope={"action": "approve.REVIEW", "target": "/".join(q["subject"])},
                                   binds={"artifact_digests": [q["digest"]]}, subject=q["subject"], requested_by=SVC,
                                   required_role="reviewer", required_acknowledgements=q["acknowledgements"])
    approvals.grant(rid, dict(who), approvals.record(rid)["binds_digest"], acknowledged_assumptions=q["acknowledgements"])
    return rid


class OwnerSignsMethods:
    """The people of a scripted trial, whose owner is there and signs how the criteria are verified with their registered key, from the packet of
    the attended port (asmh.evals.approval_review), as tools/reviewer_cli.py does it. `op`: the operator that the trial composes."""

    def __init__(self, op, folder, key=None):
        from tests.dev.owner_signing import owner_key, owner_register
        from tests.dev.test_integration_flow import TrialSourceReviewer
        self.entry, self.cred, _path = key or owner_key()
        self.op, self.folder = TrialSourceReviewer(op.p, op), folder
        self.port = AR.RunnerApprovalReviewer(op.p, SimpleNamespace(decide=lambda a: None), folder, owner_register(self.entry), log=lambda line: None)

    def __getattr__(self, name):
        return getattr(self.__dict__["op"], name)

    def decide(self, a):
        if (a.get("subject") or {}).get("type") != "verification_methods":
            return self.op.decide(a)
        self.port.decide(a)
        answer = self.folder / a["id"] / AR.DECISION_FILE
        shown = json.loads((self.folder / a["id"] / AR.PACKET_FILE).read_text())
        body = AR.decision_body(shown, "APPROVE", identity=self.cred.identity, role=self.entry["role"], key_id=self.cred.key_id,
                                acknowledged=shown["approval"]["required_acknowledgements"])
        answer.write_text(json.dumps(AR.sign_decision(body, self.cred, lambda _shown: AR.confirmation_phrase(body))))
        os.utime(answer, (1, 1))                                     # it has lain there long enough to be whole
        self.port.decide(a)
        assert self.port.decided and not self.port.refused, self.port.refused
        return None
