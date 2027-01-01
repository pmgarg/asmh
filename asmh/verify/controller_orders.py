"""What only an owner of the deployment orders of the verification controller's service, and what the service checks itself (owner decision I;
FR-VR-11, NFR-PR-02, NFR-PR-04, LLD C19.4):

* **project_key**: revoke, reinstate or shred the keys of everything that the service keeps of a project (protected tests, what they printed, QA
  manifests). Revoked: nothing of the project is read, verified or signed until the owner reinstates it. Shredded: every key is destroyed, every
  file with content is deleted; ids and digests stay in the ledger.
* **revoke_evidence**: the signed revocation of one evidence record, in the owner's name.

Each comes with the owner's signed operation (asmh/policy/waiver_authority.py), the one that the control plane applied. The service verifies it
against the owners' public keys in the deployment file, which is root's; the caller's word counts for nothing. It is for exactly this
operation, project and target, and each order must have been signed after the last one that the service followed, so an old file neither
reinstates a revoked key nor revokes a reinstated one. The same file again gets the same answer: the control plane repeats what a crash cut off.

What it takes from the control plane: that the signer owns this very project and that no legal hold is on it (the plane's log says both; a hold that is
recorded here too refuses the shred, asmh/verify/controller_records.py), and,
for a revocation or a shred that was ordered while this service did not run, when the plane verified the order. That time lies within the
24 hours for which the owner signed, or the order is refused. Nothing here proves it, so by this service's own clock an order to shred ends
SHRED_DAYS after the owner signed it (V-YBB-03): then the owner signs a new one. A revocation has no such end: it destroys nothing, the owner
can take it back, and one that the plane follows must also count here after the service was away for long."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, record_digest, workdirs
from asmh.policy.api import EVIDENCE_REVOCATION, PROJECT_KEY_CONTROL, envelope_digest, owner_operation_authorizer, project_key_authorizer
from asmh.security import api as S
from asmh.thread.api import EvidenceProducer
from asmh.verify import controller_records as records
from asmh.verify.controller_bodies import drop_packet, packet_files
from asmh.verify.protected_persist import store_path

KEY, REVOCATION = "PROJECT_KEY", "REVOCATION"
STATUS = {"revoke": "REVOKED", "reinstate": "ACTIVE", "shred": "SHREDDED"}
WHILE_WITHHELD = frozenset({"project_key", "holdings", "end_scope", "identity", *records.CALLS})       # what a revoked project's session still answers
SHRED_DAYS = 30                                                      # how long an order to shred that nobody carried out here can be used
STOP_S = 60.0                                                        # how long work that was told to stop may take to end


def owners_trust(service: Any) -> Any:
    from asmh.evals.api import ReviewerRegister, ReviewerTrust
    if not service.owners:
        raise PolicyDenied("OWNER: the deployment names no controller.owners, so nobody can order this here (tools/setup_zones.md)")
    return ReviewerTrust(ReviewerRegister([dict(e) for e in service.owners]))


def _now(service: Any) -> Callable[[], datetime]:
    return lambda: datetime.fromtimestamp(service.clock(), timezone.utc)


def _last(service: Any, project: str) -> dict[str, Any] | None:
    return next((e for e in reversed(service.entries(project)) if e["kind"] == KEY), None)


def _ciphers(service: Any) -> tuple[Any, ...]:
    return service.cipher, service.details.cipher, service.qa.cipher


def ordered_status(service: Any, project: str) -> str | None:
    """REVOKED or SHREDDED when that is the owner's last order, by the ledger: `service.withheld` is empty after a new start (V-P1A-02)."""
    last = _last(service, project)
    return None if last is None or last["status"] == "ACTIVE" else last["status"]


def prepare(service: Any, project: str) -> str | None:
    """Before anything of the project is read: what the ledger says of its keys holds, whatever the KMS file says (it may be an older copy).
    REVOKED or SHREDDED when nothing of it may be read."""
    last, status = _last(service, project), ordered_status(service, project)
    if status is not None:
        _withhold(service, project, status)
        if status == "SHREDDED" and (not last["done"] or service.kms.project_status(project) != status):
            _shred(service, project, last)
        elif status == "REVOKED" and service.kms.project_status(project) == "ACTIVE":
            service.kms.revoke_project(project, reason="the owner's order in the ledger")
    return status


def _withhold(service: Any, project: str, status: str) -> None:
    service.withheld[project] = status                               # what every session of the project asks at every call
    for cipher in _ciphers(service):
        cipher.block(project, status)
    for s in service.sessions(project):
        s.halt()
    if status == "REVOKED":
        drop_packet(service, project)                                # the tests in plain text; the plane asks for it again once they may be read


def refuse(status: str) -> None:
    raise PolicyDenied("the project was crypto-shredded: this service keeps nothing of it" if status == "SHREDDED" else
                       "the project's key is revoked: the verification service reads, verifies and signs nothing of it until the owner reinstates it")


@contextmanager
def _stopped(service: Any, project: str) -> Iterator[None]:
    """Nobody works with the project's content: no session opens, and the jobs of an open one have ended."""
    live = service.sessions(project)
    if live:
        with live[0].idle(STOP_S):
            yield
            for s in live:
                workdirs.release(s.dir)                              # candidates and what their tests printed
        return
    if service.held(project):
        raise Unavailable("a session of this project is just opening or closing: ask again")
    with service.holding(project, "an owner's order"):
        yield


def _shred(service: Any, project: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    out = service.kms.shred_project(project, reason=entry["reason"])
    path = store_path(service.stores, project)
    files = [p for p in (*path.parent.glob(f"{project}.*"), service.details.path(project), service.qa.path(project),
                         *service.acceptance.glob(f"*answer-{project}.json")) if p.is_file()] + packet_files(service, project)
    drop_packet(service, project)
    for p in files:
        p.unlink(missing_ok=True)
    if out["keys_left"]:
        raise Unavailable(f"{out['keys_left']} keys of {project} are still in the service's KMS")
    done = {**{k: entry[k] for k in ("status", "authorization", "nonce", "granted_at", "by", "reason")}, "done": True,
            "data_keys_destroyed": out["data_keys_destroyed"], "files_deleted": len(files)}
    service.ledger(project, {"kind": KEY, **done})
    return done


def project_key(session: Any, *, project: str, operation: str, envelope: Mapping[str, Any], plane: str, prior: str | None, reason: str,
                verified_at: float | None = None) -> dict[str, Any]:
    """Follow the owner's order; the receipt. `plane`, `prior`: what the order must name (the plane's operations project, the key status that the
    owner saw). `verified_at`: when the plane verified it; a reinstatement is taken only while it is in force."""
    service = session.service
    if not isinstance(project, str) or not S.PROJECT_ID.fullmatch(project) or operation not in STATUS or not isinstance(envelope, Mapping) or \
            not isinstance(reason, str) or not reason.strip():
        raise ValidationError("an order names its project, revoke, reinstate or shred, the owner's signed operation and the reason")
    with service.orders:
        last, again = _last(service, project), False
        if last is not None and last["authorization"] == envelope_digest(envelope) and last["status"] == STATUS[operation]:
            if last["done"] and service.kms.project_status(project) in (last["status"], None):
                return _receipt(project, last)
            entry, again = {k: v for k, v in last.items() if k not in ("at", "kind")}, True      # verified before: cut off, or an older KMS file is back
        else:
            entry = _ordered(service, last, project, operation, envelope, plane, prior, reason, verified_at)
        status = STATUS[operation]
        if operation != "shred":
            if operation == "revoke":
                _withhold(service, project, status)
                if service.kms.project_status(project) == "ACTIVE":
                    service.kms.revoke_project(project, reason=reason)
            elif service.kms.project_status(project) == "REVOKED":
                service.kms.reinstate_project(project, reason=reason)
            entry = {**entry, "done": True}
            service.ledger(project, {"kind": KEY, **entry})
            if operation == "reinstate":
                for cipher in _ciphers(service):
                    cipher.unblock(project)
                for s in service.sessions(project):
                    s.reload(reinstated=True)
                service.withheld.pop(project, None)
            return _receipt(project, entry)
        if not again:
            service.ledger(project, {"kind": KEY, **entry, "done": False})               # from here on it is finished, whatever happens
        _withhold(service, project, status)
        with _stopped(service, project):
            return _receipt(project, _shred(service, project, entry))


def _ordered(service: Any, last: Mapping[str, Any] | None, project: str, operation: str, envelope: Mapping[str, Any], plane: str, prior: str | None,
             reason: str, verified_at: float | None) -> dict[str, Any]:
    if last is not None and last["status"] == "SHREDDED":
        refuse("SHREDDED")
    if operation != "revoke" and (why := service.clock_check()) is not None:
        raise Unavailable(why)
    if operation == "shred" and (held := [h[1] for h in service.records.folded()["holds"] if h[0] == project and h[2]]):
        raise PolicyDenied(f"project {project} is under a legal hold of the owner ({', '.join(held)}): release it first")
    request = {"capability": PROJECT_KEY_CONTROL, "operation": operation, "project": project, "plane": plane, "prior": prior}
    if verified_at is not None:
        if operation == "reinstate":
            raise PolicyDenied("a key is reinstated only while the owner's order is in force")
        request["decided_at"] = verified_at
    grant = project_key_authorizer(owners_trust(service), clock=_now(service))(envelope, request)
    if operation == "shred" and service.clock() > grant["granted_at"] + SHRED_DAYS * 86400:
        raise PolicyDenied(f"OWNER: the order to shred {project} was signed more than {SHRED_DAYS} days ago and was never carried out by the "
                           f"verification controller's service: sign a new one (tools/reviewer_cli.py owner-operation)")
    _new(service, project, grant)
    if last is not None and grant["granted_at"] <= last["granted_at"]:
        raise PolicyDenied("the owner signed this order before the one that this service followed last: a new one is needed")
    return {"status": STATUS[operation], "authorization": grant["authorization"], "nonce": grant["nonce"], "granted_at": grant["granted_at"],
            "by": grant["decided_by"], "reason": reason}


def _new(service: Any, project: str, grant: Mapping[str, Any]) -> None:
    if any(e["kind"] in (KEY, REVOCATION) and (e["nonce"] == grant["nonce"] or e["authorization"] == grant["authorization"])
           for e in service.entries(project)):
        raise PolicyDenied("this order of the owner was already used: single use")


def _receipt(project: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    out = {"project": project, **{k: entry[k] for k in ("status", "authorization", "by", "data_keys_destroyed", "files_deleted") if k in entry}}
    return {**out, "digest": record_digest(out)}


def revoke_evidence(session: Any, *, envelope: Mapping[str, Any], evidence_id: str, reason: str) -> dict[str, Any]:
    """The K3 revocation record of one evidence record, signed because the owner's operation orders it. A repeated question about the same order
    is answered with a new record of the same content: the plane asks again only when it kept none."""
    service, project = session.service, session.project
    if not isinstance(envelope, Mapping) or not isinstance(evidence_id, str) or not isinstance(reason, str):
        raise ValidationError("a revocation names the evidence, the reason and the owner's signed operation")
    grant = owner_operation_authorizer(owners_trust(service), clock=_now(service))(
        envelope, {"capability": EVIDENCE_REVOCATION, "operation": "revoke", "project": project, "target": {"evidence_id": evidence_id, "reason": reason}})
    with service.orders:
        if not any(e["kind"] == REVOCATION and e["authorization"] == grant["authorization"] for e in service.entries(project)):
            _new(service, project, grant)
        service.ledger(project, {"kind": REVOCATION, "session": session.id, "evidence": evidence_id, "reason": reason, "by": grant["decided_by"],
                                 "authorization": grant["authorization"], "nonce": grant["nonce"]})
        return EvidenceProducer(session.signing).revoke(evidence_id, reason, {"id": grant["decided_by"], "kind": "human"},
                                                        created_at=_now(service)().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")


CALLS = {"project_key": project_key, "revoke_evidence": revoke_evidence}

__all__ = ["CALLS", "WHILE_WITHHELD", "ordered_status", "owners_trust", "prepare", "project_key", "refuse", "revoke_evidence"]
