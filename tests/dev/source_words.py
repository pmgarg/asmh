"""The owner's signed word for the source baseline of a test project (asmh.release.source_proof), with the synthetic owner key that the zones of the tests know."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from asmh.core.api import new_id, record_digest
from asmh.release.api import BUILD_IDENTITY
from asmh.release.build_service import workflow
from asmh.release.trust import signed_body
from tests.dev import release_world as W
from tests.dev.owner_signing import owner_key, signed_operation


def baseline(commit: str, version: int = 1, *, project: str = W.PROJECT, key: tuple | None = None, policy: dict = W.TRUST, **over: Any) -> dict[str, Any]:
    record = {"format": "asmh-project-trust/1", "project_id": project, "version": version, "trust_policy_digest": record_digest(policy),
              "source_repository": W.SOURCE_URI, "release_branch": "main", "source_baseline": commit, "workflow": {"path": "asmh/release/workflows/product-build-v1.json", "digest": workflow()[1]},
              "builders": [{"builder_id": W.BUILDER_ID, "signing_identity": BUILD_IDENTITY, "build_type": workflow()[0]["build_type"], "level": 2, "qualification_digest": "sha256:" + "e" * 64}], **over}
    entry, cred, _ = key or owner_key()
    return {"trust": {"record": record, "signed_by": {"identity": cred.identity, "key_id": entry["key_id"]}, "signature": cred.sign(signed_body(record))}, "merges": [], "history": None}


def begin(number: str, record: dict[str, Any], *, project: str = W.PROJECT, key: tuple | None = None, at: datetime | None = None, operation: str = "begin", hours: float = 1,
          **over: Any) -> dict[str, Any]:
    """The owner's word that the build service's history of the project begins under this trust record (CR-0130), over the number that the service made. `number`: it, or the
    refusal in which the service names it."""
    from_ = (at or datetime.now(timezone.utc)) - timedelta(minutes=1)
    return signed_operation({"capability": "SOURCE_HISTORY", "operation": operation, "projects": [project], "decision_ref": "test", "nonce": new_id("evt"),
                             "granted_at": from_.isoformat().replace("+00:00", "Z"), "expires_at": (from_ + timedelta(hours=hours)).isoformat().replace("+00:00", "Z"),
                             "target": {"history": re.search(r"hst_[0-9a-f]{32}", number)[0], "trust": record_digest(record), "reason": "for a test", **over}}, key=key)
