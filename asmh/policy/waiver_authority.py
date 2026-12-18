"""Waiver authority (owner review 2026-12-12 A06; K2 W01; K3 section 6; owner decision 2026-12-11: waivers and legal
exceptions are unauthorised until C14).

W01 (grant a waiver) is enabled by evidence, never by a caller-supplied boolean. `WaiverAuthority.allows(project)`
holds only when, at the moment of the decision:

1. a signed OWNER AUTHORIZATION record enables the WAIVERS capability: a DSSE in-toto statement with predicateType
   `urn:asmh:predicate:owner-authorization:v1`, signed by a HUMAN key with role `owner` in the owner-provisioned
   signer register (governance/policies/policy-signers.json, PolicyTrust; the builder never holds such a key), whose
   predicate names the capability, the projects it covers, who decided, the decision reference and an expiry; and
2. the trusted C14 records the waiver decision must read (asmh.gates TrustedRecords: risk assessment, role directory,
   legal register) are available: `trusted_records()` returns a store, not None.

Both are re-checked on every W01, so an expired authorization or a withdrawn C14 store stops waivers immediately.
The signer register is empty until the owner's key ceremony, so production composition cannot enable waivers today.
Contract tests build their own register and records with test keys; there is no other switch.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.policy.bundle import PolicyTrust
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, verify_envelope

PREDICATE = "urn:asmh:predicate:owner-authorization:v1"
CAPABILITY = "WAIVERS"


def _ts(s: Any) -> datetime:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError as e:
        raise ValidationError(f"not an RFC 3339 timestamp: {s!r}") from e
    if d.tzinfo is None:
        raise ValidationError(f"timestamp without offset: {s!r}")
    return d


@dataclass(frozen=True)
class OwnerAuthorization:
    capability: str
    projects: frozenset[str]
    decided_by: str
    decision_ref: str
    granted_at: datetime
    expires_at: datetime
    keyid: str


def verify_owner_authorization(envelope: Mapping[str, Any], trust: PolicyTrust) -> OwnerAuthorization:
    """Verifies the signature against human `owner` keys of the register and returns the parsed authorization."""
    if envelope.get("payloadType") != IN_TOTO_PAYLOAD_TYPE:
        raise PolicyDenied("owner authorization is not an in-toto DSSE envelope")
    owners = {k: e for k, e in trust.entries.items() if e.kind == "human" and "owner" in e.roles}
    if not owners:
        raise PolicyDenied("no human owner key in the signer register (owner key ceremony pending)")
    v = verify_envelope(envelope, {k: e.public_key_pem for k, e in owners.items()})
    st = json.loads(base64.b64decode(envelope["payload"]))
    if st.get("predicateType") != PREDICATE:
        raise PolicyDenied(f"not an owner authorization: {st.get('predicateType')}")
    p = st.get("predicate") or {}
    if len(v.keyids) != 1:
        raise PolicyDenied("an owner authorization carries exactly one owner signature")
    keyid = next(iter(v.keyids))
    signer = owners[keyid]
    if p.get("decided_by") != signer.principal:
        raise PolicyDenied("the authorization names a different decider than the key that signed it")
    projects = p.get("projects")
    if not isinstance(projects, list) or not projects or not all(isinstance(x, str) and x for x in projects):
        raise ValidationError("an owner authorization lists the projects it covers")
    if not p.get("decision_ref"):
        raise ValidationError("an owner authorization references the owner decision")
    granted, expires = _ts(p.get("granted_at")), _ts(p.get("expires_at"))
    if expires <= granted:
        raise ValidationError("owner authorization expires before it is granted")
    return OwnerAuthorization(str(p.get("capability")), frozenset(projects), signer.principal, p["decision_ref"],
                              granted, expires, keyid)


class WaiverAuthority:
    def __init__(self, authorization: Mapping[str, Any], trust: PolicyTrust,
                 trusted_records: Callable[[], Any], *, clock: Callable[[], datetime] | None = None):
        self.auth = verify_owner_authorization(authorization, trust)
        if self.auth.capability != CAPABILITY:
            raise PolicyDenied(f"the owner authorization is for {self.auth.capability}, not {CAPABILITY}")
        self.trusted_records = trusted_records
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def allows(self, project_id: str | None) -> tuple[bool, str]:
        now = self.clock()
        if not (self.auth.granted_at <= now < self.auth.expires_at):
            return False, "the owner's waiver authorization is not in force"
        if project_id not in self.auth.projects:
            return False, f"the owner's waiver authorization does not cover project {project_id}"
        if self.trusted_records() is None:
            return False, "trusted C14 records unavailable"
        return True, ""


LOG_ANCHOR_RECOVERY = "LOG_ANCHOR_RECOVERY"


def log_anchor_recovery_authorizer(trust: PolicyTrust, *, clock: Callable[[], datetime] | None = None
                                   ) -> Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]:
    """Independent review CP22-03: the verifier asmh.core LogAnchor.adopt / .restore call before they (re)establish a
    signed event-log anchor inventory. It accepts only an OWNER AUTHORIZATION (as above: a human `owner` key of the
    signer register) with capability LOG_ANCHOR_RECOVERY, in force now, whose `projects` list names the anchor's
    store id and whose predicate names the exact `operation` ("adopt" / "restore") and the exact store `head`
    ({events, seq, hash}) the owner validated: an authorization for another store, operation or head (a log cut after
    the owner's review) is refused. Returns {decided_by, decision_ref, keyid} for the anchor's init record."""
    now_of = clock or (lambda: datetime.now(timezone.utc))

    def check(envelope: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        auth = verify_owner_authorization(envelope, trust)
        if auth.capability != LOG_ANCHOR_RECOVERY or request.get("capability") != LOG_ANCHOR_RECOVERY:
            raise PolicyDenied(f"the owner authorization is for {auth.capability}, not {LOG_ANCHOR_RECOVERY}")
        if not (auth.granted_at <= now_of() < auth.expires_at):
            raise PolicyDenied("the owner's log anchor recovery authorization is not in force")
        if request.get("store_id") not in auth.projects:
            raise PolicyDenied(f"the owner's authorization does not cover store {request.get('store_id')!r}")
        predicate = (json.loads(base64.b64decode(envelope["payload"])).get("predicate") or {})
        if predicate.get("operation") != request.get("operation"):
            raise PolicyDenied(f"the owner authorized {predicate.get('operation')!r}, not {request.get('operation')!r}")
        if predicate.get("head") != dict(request.get("head") or {}):
            raise PolicyDenied("the owner's authorization names another store head than the one present (the log "
                               "changed after the owner validated it)")
        return {"decided_by": auth.decided_by, "decision_ref": auth.decision_ref, "keyid": auth.keyid}

    return check
