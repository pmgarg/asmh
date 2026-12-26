"""Synthetic owner keys for tests of the owner's signed operations: OWNER_APPROVER SSH-ED25519, as in the reviewer register."""
from __future__ import annotations

import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from asmh.evals.reviewers import OWNER_APPROVER, SSH_ED25519, ReviewerRegister, ReviewerTrust, load_credential, provision


@lru_cache(maxsize=None)
def owner_key(identity: str = "olivia-owner", role: str = OWNER_APPROVER, algorithm: str = SSH_ED25519) -> tuple[dict, Any, Path]:
    """(register entry, credential, credential file) of a synthetic signer, one per process."""
    path = Path(tempfile.mkdtemp(prefix="asmh-owner-key-")) / "credential"
    return provision(path, identity, role, algorithm=algorithm), load_credential(path), path


def owner_register(*entries: dict) -> ReviewerTrust:
    return ReviewerTrust(ReviewerRegister(list(entries) or [owner_key()[0]]))


def signed_operation(predicate: dict, *, key: tuple | None = None, **body_override: Any) -> dict:
    """A record as tools/reviewer_cli.py owner-operation writes it; `body_override` changes the body before it is signed."""
    cred = (key or owner_key())[1]
    body = {"format": "asmh-owner-operation/1", "decided_by": cred.identity, **predicate,
            "signer": {"identity": cred.identity, "role": cred.role, "key_id": cred.key_id}, **body_override}
    return {"body": body, "signature": cred.sign(body)}
