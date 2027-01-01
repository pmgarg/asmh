"""Synthetic owner keys for tests of the owner's signed operations: OWNER_APPROVER SSH-ED25519, as in the reviewer register."""
from __future__ import annotations

import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from asmh.evals.reviewers import OWNER_APPROVER, SSH_ED25519, ReviewerRegister, ReviewerTrust, _provision_ssh, load_credential, provision


@lru_cache(maxsize=None)
def owner_key(identity: str = "olivia-owner", role: str = OWNER_APPROVER, algorithm: str = SSH_ED25519) -> tuple[dict, Any, Path]:
    """(register entry, credential, credential file) of a synthetic signer, one per process."""
    # not asmh-*: a trial on the same machine deletes what ended processes left under that name (asmh.core.workdirs.sweep)
    path = Path(tempfile.mkdtemp(prefix="test-owner-key-")) / "credential"
    return new_credential(path, identity, role, algorithm), load_credential(path), path


def new_credential(path: Path, identity: str, role: str = OWNER_APPROVER, algorithm: str = SSH_ED25519) -> dict:
    """A synthetic credential without a passphrase: ssh-keygen would ask for one on the terminal."""
    if algorithm != SSH_ED25519:
        return provision(path, identity, role, algorithm=algorithm)
    return _provision_ssh(path, identity, role, now=None, passphrase="")


def owner_register(*entries: dict) -> ReviewerTrust:
    return ReviewerTrust(ReviewerRegister(list(entries) or [owner_key()[0]]))


def signed_operation(predicate: dict, *, key: tuple | None = None, **body_override: Any) -> dict:
    """A record as tools/reviewer_cli.py owner-operation writes it; `body_override` changes the body before it is signed."""
    cred = (key or owner_key())[1]
    body = {"format": "asmh-owner-operation/1", "decided_by": cred.identity, **predicate,
            "signer": {"identity": cred.identity, "role": cred.role, "key_id": cred.key_id}, **body_override}
    return {"body": body, "signature": cred.sign(body)}


def signed_source_review(project: str, record_id: str, record: Any, approval: str, items: dict, *, key: tuple | None = None, notes: str = "") -> dict:
    """A person's review of a judged check's source as tools/reviewer_cli.py signs it, with the packet it answers."""
    from asmh.evals.source_review import confirmation_phrase, decision_body, make_packet, sign_decision
    entry, cred, _path = key or owner_key()
    packet = make_packet(project, record_id, record, approval, "0" * 64)
    body = decision_body(packet, items, identity=cred.identity, role=entry["role"], key_id=cred.key_id, notes=notes)
    return {"packet": packet, "decision": sign_decision(body, cred, lambda _shown: confirmation_phrase(body))}
