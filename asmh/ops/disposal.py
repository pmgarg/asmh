"""The data half of a retirement on the plane's own data protection (LLD C19.4; asmh/security/privacy.py): legal holds, deletion
by destroying keys, and the signed proofs. The other half of a `RetirementTarget` (archive, credentials, infrastructure) is
the release pipeline's and the plane's; they derive from this class.

`content` ends what the plane's stores hold of a class before its period is over; the class is asmh.sched.content_expiry's, which this
module may not import: `end(project_id, data_class)` and `left(project_id, data_class) -> names`. `active(project_id,
data_class)` gives the ids of the ProtectedStore's records of a class that are not deleted. `verify(envelope)` gives the
payload the lifecycle manager's key signed, or None.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import NotFound, canonical_json
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, LIFECYCLE, scope_class

REASON = "the project is retired"
GONE = ("DELETED", "SHREDDED_DIGEST_RETAINED", "CONTENT_CRYPTO_SHREDDED")


class PlaneDisposal:
    def __init__(self, data_protection: Any, content: Any, active: Callable[[str, str], Sequence[str]],
                 verify: Callable[[Mapping[str, Any]], bytes | None]):
        self.dp, self.content, self.active, self.verify = data_protection, content, active, verify

    def holds(self, project_id: str) -> list[str]:
        return [h["scope"] for h in self.dp.store.holds(project_id)]

    def delete(self, project_id: str, data_class: str) -> None:
        self.content.end(project_id, data_class)
        ids = list(self.active(project_id, data_class))
        if ids:
            self.dp.store.delete(project_id, ids, reason=REASON, signer=self.dp.lifecycle.signer)

    def left(self, project_id: str, data_class: str) -> list[str]:
        return [*self.content.left(project_id, data_class), *self.active(project_id, data_class)]

    def _class_of(self, project_id: str, name: str) -> str | None:
        content = f"content:{project_id}/"          # how a proof names a retention scope
        if name.startswith(content):
            return scope_class(name[len(content):])
        try:
            return self.dp.store.get(name).data_class
        except NotFound:
            return None

    def proofs(self, project_id: str, data_class: str) -> list[dict[str, str]]:
        """Read from the signed payload, not from the store's own copy of it."""
        out = []
        for p in self.dp.store.proofs():
            payload = self.verify(p["envelope"])
            said = json.loads(payload).get("predicate", {}) if payload is not None else {}
            if said.get("project_id") == project_id and any(
                    r.get("outcome") in GONE and self._class_of(project_id, str(r.get("record"))) == data_class for r in said.get("records", ())):
                out.append({"proof_id": said["proof_id"], "envelope_sha256": hashlib.sha256(canonical_json(p["envelope"])).hexdigest()})
        return out

    def sign(self, statement: bytes) -> Mapping[str, Any]:
        return self.dp.lifecycle.signer.sign(LIFECYCLE, statement, IN_TOTO_PAYLOAD_TYPE)


__all__ = ["PlaneDisposal"]
