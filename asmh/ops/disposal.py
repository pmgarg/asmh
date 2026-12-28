"""The data half of a retirement on the plane's own data protection (LLD C19.4; asmh/security/privacy.py): legal holds, deletion
by destroying keys, and the signed proofs. The other half of a `RetirementTarget` (archive, credentials, infrastructure) is
the release path's (asmh.release.project_end.ProjectEnd); `PlaneRetirement` joins the two, and `RetirementRound` is the job of the plane.

`content` ends what the plane's stores hold of a class before its period is over: asmh.sched.content_expiry.ContentExpiry, which this
module may not import, with `end(project_id, data_class)` and `left(project_id, data_class) -> names`. `active(project_id,
data_class)` gives the ids of the ProtectedStore's records of a class that are not deleted. `verify(envelope)` gives the
payload the lifecycle manager's key signed, or None.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import Command, NotFound, canonical_json
from asmh.ops.records import ACTOR
from asmh.ops.retirement import RetirementReport
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, LIFECYCLE, scope_class

REASON = "the project is retired"
PRODUCT_DATA = "CUSTOMER_DATA"                 # the class of what the product itself had stored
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


class PlaneRetirement(PlaneDisposal):
    """The whole `RetirementTarget` of a project: the plane's own stores, and `end`, what the release path does for it. What the product itself had
    stored is CUSTOMER_DATA: it outlives the infrastructure step and goes in the data step, with the holds and the proof of that class."""

    def __init__(self, end: Any, data_protection: Any, content: Any, active: Callable[[str, str], Sequence[str]],
                 verify: Callable[[Mapping[str, Any]], bytes | None]):
        super().__init__(data_protection, content, active, verify)
        self.end = end

    def export(self, project_id: str) -> Mapping[str, str]:
        return self.end.export(project_id)

    def archived(self, project_id: str, digest: str) -> bool:
        return self.end.archived(project_id, digest)

    def revoke(self, project_id: str) -> None:
        self.end.revoke(project_id)

    def credentials(self, project_id: str) -> Sequence[str]:
        return self.end.credentials(project_id)

    def decommission(self, project_id: str) -> None:
        self.end.decommission(project_id)

    def resources(self, project_id: str) -> Sequence[str]:
        return self.end.resources(project_id)

    def left(self, project_id: str, data_class: str) -> list[str]:
        return [*super().left(project_id, data_class), *(self.end.data_left(project_id) if data_class == PRODUCT_DATA else ())]

    def delete(self, project_id: str, data_class: str) -> None:
        super().delete(project_id, data_class)
        if data_class == PRODUCT_DATA:
            self.end.delete_data(project_id)


class RetirementRound:
    """The end of the plane's projects, as one job: `turn(project_id)` on every tick. It carries out what the owner decided and decides nothing:
    without their yes to the question of `ask` a project in operation stays there. `end_of(project_id)`: its asmh.release.project_end.ProjectEnd;
    the rest as `PlaneRetirement` takes it. K2 P18 looks at the signed statement again in its own transaction."""

    def __init__(self, operations: Any, end_of: Callable[[str], Any], data_protection: Any, content: Any,
                 active: Callable[[str, str], Sequence[str]], verify: Callable[[Mapping[str, Any]], bytes | None]):
        self.ops, self.end_of, self.verify = operations, end_of, verify
        operations.retirement.verify = verify                    # what signs the statement of a round is what P18 believes
        self.dp, self.content, self.active = data_protection, content, active

    def target(self, project_id: str) -> PlaneRetirement:
        return PlaneRetirement(self.end_of(project_id), self.dp, self.content, self.active, self.verify)

    def ask(self, project_id: str, reason: str, binds: Mapping[str, Any] | None) -> str:
        """Ask the owner to end the project, with its legal holds in the question; the approval asked for."""
        return self.ops.ask_end(project_id, reason, target=self.target(project_id), binds=binds)

    def _state(self, project_id: str) -> Any:
        return self.ops.records.read(lambda v: v.projection("project", project_id))

    def turn(self, project_id: str) -> RetirementReport | None:
        """One round; None: nobody ended this project, or it is retired already."""
        p = self._state(project_id)
        if p is not None and p.state == "OPERATIONS" and self.ops.end_agreed(project_id):
            self.ops.begin_retirement(project_id)
            p = self._state(project_id)
        if p is None or p.state != "RETIRING":
            return None
        report = self.ops.retire(project_id, self.target(project_id))
        if report.complete:
            version = self._state(project_id).version
            self.ops.engine.transition(Command("project", project_id, "P18", version, ACTOR, f"retired:{project_id}:{version}", project_id))
        return report


__all__ = ["PlaneDisposal", "PlaneRetirement", "RetirementRound"]
