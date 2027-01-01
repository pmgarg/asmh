"""The synthetic person of the builder tests who signs how each criterion of a design is verified (asmh.verify.methods), with a key that
the plane's reviewer register holds: no gate takes an unsigned yes. Never composed for a real-model run: there the owner signs the packet on
their own machine (asmh.evals.approval_review)."""
import json
import os
import tempfile
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

from asmh.core.api import ReadView, thaw
from asmh.evals import approval_review as AR
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, OWNER_APPROVER, ReviewerRegister, ReviewerTrust
from asmh.verify.api import methods_problem, methods_question

RITA = {"kind": "human", "id": "rita"}
SVC = {"kind": "service", "id": "asmh-control-plane"}


@lru_cache(maxsize=None)
def rita_key(identity="rita"):
    """(register entry, credential, file) of the synthetic reviewer, one per process."""
    from tests.dev.owner_signing import owner_key
    return owner_key(identity, INDEPENDENT_VERIFIER)


def _rita(cp):
    """Her key: the one that the test registered for her on this plane, else one of this module."""
    from tests.dev.owner_signing import owner_key
    t, known = cp.reviewer_trust, (rita_key(), owner_key("rita"))
    if t is None:
        return known[0]
    entry = t.register.active("rita", INDEPENDENT_VERIFIER) or t.register.active("rita", OWNER_APPROVER)
    if entry is None:
        return known[0]
    cred = t._keys.get(entry["key_id"])
    return (entry, cred, None) if cred is not None else next(k for k in known if k[0]["key_id"] == entry["key_id"])


def trust_signer(cp, entry) -> None:
    """The plane's reviewer register with this public entry added, also for a plane that a test starts again on the same store."""
    from tests.dev.k5_fixtures import _remember_trust
    t = cp.reviewer_trust
    if t is None:
        cp.reviewer_trust = ReviewerTrust(ReviewerRegister([entry]))
    elif t.register.find(entry["identity"], entry["role"], entry["key_id"]) is None:
        cp.reviewer_trust = ReviewerTrust(t.register.add(entry), list(t._keys.values()))
    _remember_trust(cp.store, cp.reviewer_trust)


def signed_answer(shown, key=None, verdict="APPROVE", leave_out=()):
    """The decision file of `shown` (the packet), as tools/reviewer_cli.py approval-review writes it."""
    entry, cred, _path = key or rita_key()
    body = AR.decision_body(shown, verdict, identity=cred.identity, role=entry["role"], key_id=cred.key_id,
                            acknowledged=[c for c in shown["approval"]["required_acknowledgements"] if c not in leave_out] if verdict == "APPROVE" else ())
    return AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))


def answer(cp, a, key=None, folder=None) -> None:
    """The person's signed yes to the open approval `a` (its record with its id), read and applied by the runner's own port."""
    entry, _cred, _path = key = key or _rita(cp)
    trust_signer(cp, entry)
    with tempfile.TemporaryDirectory(prefix="test-methods-") as tmp:
        folder = Path(folder or tmp)
        port = AR.RunnerApprovalReviewer(SimpleNamespace(store=cp.store, cp=cp), SimpleNamespace(decide=lambda a: None), folder, cp.reviewer_trust,
                                         log=lambda line: None)
        port.decide(a)
        f = folder / a["id"] / AR.DECISION_FILE
        f.write_text(json.dumps(signed_answer(json.loads((folder / a["id"] / AR.PACKET_FILE).read_text()), key)))
        os.utime(f, (1, 1))                                          # it has lain there long enough to be whole
        port.decide(a)
        assert port.decided and not port.refused, port.refused


def ask(cp, project_id, requested_by=SVC):
    """The id of the open question about the current design, put here where a test drives no design stage. None: there is no design to ask about,
    or the signed answer is there."""
    how = {"phase": cp.deployed_phase, "timing": cp.timing_of(project_id)}
    with cp.store.read() as u:
        q = methods_question(ReadView(u), project_id, **how)
        if q is None or methods_problem(ReadView(u), project_id, cp.engine.confirmed_methods, **how) is None:
            return None
        rid = next((a.entity_id for a in u.projections.list("approval") if a.state == "REQUESTED"
                    and (a.data.get("subject") or {}).get("type") == q["subject"][0]
                    and q["digest"] in (thaw(a.data).get("binds") or {}).get("artifact_digests", ())), None)
        had = u.projections.get("record:verification_methods", q["subject"][1])
    if had is None or had.data.get("table_digest") != q["digest"]:     # the table that the person is shown
        cp.engine.put_record("verification_methods", q["subject"][1], q["record"], project_id=project_id, actor=requested_by,
                             expected_version=0 if had is None else had.version, idempotency_key=f"methods-table:{q['subject'][1]}:{q['digest']}")
    return rid or cp.approvals.request(project_id=project_id, kind="REVIEW", scope={"action": "approve.REVIEW", "target": "/".join(q["subject"])},
                                       binds={"artifact_digests": [q["digest"]]}, subject=q["subject"], requested_by=requested_by,
                                       required_role="reviewer", required_acknowledgements=q["acknowledgements"], expires_in_s=7 * 86400)     # as the design stage asks


def record_of(cp, rid) -> dict:
    with cp.store.read() as u:
        return {**thaw(u.projections.get("approval", rid).data), "id": rid}


def sign_methods(cp, project_id, key=None):
    """Answers the question of the design stage, or puts it first (:func:`ask`); the approval's id, or None as there."""
    rid = ask(cp, project_id)
    if rid is not None:
        answer(cp, record_of(cp, rid), key)
    return rid


def unsigned_yes(cp, project_id, who=RITA):
    """What no gate may take: the same approval granted for the same person, without a signature."""
    rid = ask(cp, project_id)
    a = record_of(cp, rid)
    cp.approvals.grant(rid, dict(who), a["binds_digest"], acknowledged_assumptions=a["required_acknowledgements"])
    return rid


class OwnerSignsMethods:
    """The people of a scripted trial, whose owner is there and signs how the criteria are verified with their registered key. `op`: the operator
    that the trial composes."""

    def __init__(self, op, folder, key=None):
        from tests.dev.owner_signing import owner_key
        from tests.dev.test_integration_flow import TrialSourceReviewer
        self.key = key or owner_key()
        self.op, self.folder = TrialSourceReviewer(op.p, op), folder

    def __getattr__(self, name):
        return getattr(self.__dict__["op"], name)

    def decide(self, a):
        if (a.get("subject") or {}).get("type") != "verification_methods":
            return self.op.decide(a)
        answer(self.op.p.cp, thaw(a), self.key, self.folder)
        return None
