"""A person's signed security review that a release needs no sign-in (CR-0132 point 3), for tests: made as asmh/evals/approval_review.py writes the packet and
tools/reviewer_cli.py signs it, with a synthetic key."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Mapping

from asmh.core.api import new_id, record_digest
from asmh.evals import approval_review as AR
from asmh.verify.sign_in_review import RECORD, SUBJECT, question
from tests.dev.owner_signing import owner_key, owner_register


def stamp(**ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def signed_review(project: str, asked: Mapping[str, Any], *, verdict: str = "APPROVE", key: tuple | None = None, at: str | None = None, until: str | None = None,
                  subject: str = SUBJECT, role: str = "reviewer", binds: Mapping[str, Any] | None = None, authors: tuple[str, ...] = ("tsk_1",)) -> dict[str, Any]:
    """{packet, signed} over the question `asked`."""
    rid, aid, about = new_id("art"), new_id("apr"), {**asked, "project_id": project}
    binds = binds or {"artifact_digests": [record_digest(about)]}
    a = {"id": aid, "kind": "REVIEW", "project_id": project, "subject": {"type": subject, "id": rid}, "binds": binds, "binds_digest": record_digest(binds), "required_role": role,
         "required_acknowledgements": [], "authors": list(authors), "created_by": {"id": "asmh-control-plane", "kind": "service"}, "expires_at": until or stamp(days=-6)}
    packet = {"format": AR.PACKET_FORMAT, "effect": "", "project_id": project, "approval_id": aid, "binds_digest": record_digest(binds), "approval": a,
              "content": {f"record:{RECORD}/{rid}": about}, "related": {}}
    entry, cred, _path = key or owner_key()
    body = AR.decision_body(packet, verdict, identity=cred.identity, role=entry["role"], key_id=cred.key_id, reviewed_at=at or stamp(minutes=1))
    return {"packet": {k: v for k, v in packet.items() if k != "related"}, "signed": AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))}


def person_answers(cp: Any, folder: Any, approval: Mapping[str, Any], *, verdict: str = "APPROVE", key: tuple | None = None) -> dict[str, Any]:
    """A person answers one open question in the runner's own channel, with their key; the packet they read."""
    entry, cred, _path = key or owner_key()
    cp.directory.principals[cred.identity] = {"kind": "human", "roles": ["reviewer"] if key else ["owner", "reviewer"]}        # as ApprovalReviewPort does
    port = AR.RunnerApprovalReviewer(SimpleNamespace(cp=cp, store=cp.store), SimpleNamespace(decide=lambda _a: None), folder, owner_register(entry), log=lambda _line: None)
    assert port.decide(approval) is None
    at = port.dir / approval["id"]
    packet = json.loads((at / AR.PACKET_FILE).read_text())
    body = AR.decision_body(packet, verdict, identity=cred.identity, role=entry["role"], key_id=cred.key_id)
    (at / AR.DECISION_FILE).write_text(json.dumps(AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))))
    port.decide(approval)
    assert not port.refused, port.refused
    return packet


__all__ = ["person_answers", "question", "signed_review", "stamp"]
