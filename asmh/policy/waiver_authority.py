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

The owner's single operations (evidence revocation, project keys, legal holds, the log anchor's recovery) are not waivers and
need no `owner` signer: like the owner's other signed records (CR-0029, CR-0053, CR-0070) they are signed with the owner's
OWNER_APPROVER SSH-ED25519 key of governance/reviewers/register.json, as an `asmh-owner-operation/1` record
(tools/reviewer_cli.py owner-operation). Which of the two an authorizer accepts is decided by the register it was composed
with, never by the file: a reviewer register accepts only those records, a policy signers' register only the DSSE form.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, same_json, screen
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
    owners = {k: e for k, e in trust.current().items() if e.kind == "human" and "owner" in e.roles}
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
        self.trust = trust
        if self.auth.capability != CAPABILITY:
            raise PolicyDenied(f"the owner authorization is for {self.auth.capability}, not {CAPABILITY}")
        self.trusted_records = trusted_records
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def allows(self, project_id: str | None) -> tuple[bool, str]:
        now = self.clock()
        if not (self.auth.granted_at <= now < self.auth.expires_at):
            return False, "the owner's waiver authorization is not in force"
        if self.auth.keyid not in self.trust.current():
            return False, "the key that signed the owner's waiver authorization has ended"
        if project_id not in self.auth.projects:
            return False, f"the owner's waiver authorization does not cover project {project_id}"
        if self.trusted_records() is None:
            return False, "trusted C14 records unavailable"
        return True, ""


LOG_ANCHOR_RECOVERY = "LOG_ANCHOR_RECOVERY"
PROJECT_KEY_CONTROL = "PROJECT_KEY_CONTROL"
# checkpoint 23 fix (Fpolicy-07): an owner authorization of an operation that rewrites trust state is short-lived
MAX_OPERATION_AUTHORIZATION = timedelta(hours=24)


def envelope_digest(envelope: Mapping[str, Any]) -> str:
    from asmh.core.api import canonical_json
    return "sha256:" + hashlib.sha256(canonical_json(dict(envelope))).hexdigest()


OPERATION_FORMAT = "asmh-owner-operation/1"
OPERATION_SIGNER_ROLE = "OWNER_APPROVER"
# CR-0170 (proposed): one operation may also be signed with a key that has no other right (OPERATION_SIGNERS below)
OPERATION_ALGORITHM = "SSH-ED25519"              # verified with the public register alone: a plane holds no key
_OPERATION_FIELDS = frozenset({"format", "capability", "operation", "projects", "decided_by", "decision_ref", "nonce", "granted_at",
                               "expires_at", "signer"})
_BOUND_FIELDS = frozenset({"target", "plane", "prior", "head", "replaces"})


def operation_claims(envelope: Any) -> dict[str, Any]:
    """The operation a signed file names, in either form, NOT verified: only used to build the request it is checked
    against."""
    try:
        if "body" in envelope:
            return dict(envelope["body"])
        return dict(json.loads(base64.b64decode(envelope["payload"], validate=True))["predicate"])
    except (KeyError, TypeError, ValueError) as e:
        raise ValidationError(f"not an owner operation file ({type(e).__name__})") from None


def operation_phrase(body: Mapping[str, Any]) -> str:
    from asmh.core.api import record_digest
    return f"{body['operation']} {body['projects'][0]} {record_digest(dict(body))[7:19]}"


def _signer_roles(body: Mapping[str, Any]) -> tuple[str, ...]:
    return OPERATION_SIGNERS.get(str(body.get("capability")), (OPERATION_SIGNER_ROLE,))


def sign_owner_operation(predicate: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict[str, Any]:
    """The owner's signed record of one operation, after they typed the confirmation phrase shown with exactly what is
    signed. `credential`: their OWNER_APPROVER SSH-ED25519 key (asmh.evals.reviewers.LoadedCredential)."""
    roles = _signer_roles(predicate)
    if getattr(credential, "role", None) not in roles or getattr(credential, "algorithm", None) != OPERATION_ALGORITHM:
        raise PolicyDenied(f"an owner operation is signed with the owner's {' or '.join(roles)} {OPERATION_ALGORITHM} key only")
    body = {**predicate, "format": OPERATION_FORMAT, "decided_by": credential.identity,
            "signer": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id}}
    phrase = operation_phrase(body)
    typed = confirm(f"{json.dumps(body, indent=1, sort_keys=True)}\nType exactly: {screen.quoted(phrase)}\n")
    if (typed or "").strip() != phrase:
        raise PolicyDenied("confirmation phrase not typed: nothing signed")
    return {"body": body, "signature": credential.sign(body)}


def _verified_record(record: Mapping[str, Any], trust: Any) -> tuple[OwnerAuthorization, dict[str, Any]]:
    """An `asmh-owner-operation/1` record verified against the reviewer register: an ACTIVE OWNER_APPROVER SSH-ED25519 entry of
    this identity and key id, no field beyond the known ones."""
    if set(record) != {"body", "signature"} or not isinstance(record["body"], Mapping):
        raise PolicyDenied(f"not a signed {OPERATION_FORMAT} record")
    body = dict(record["body"])
    who = body.get("signer")
    if body.get("format") != OPERATION_FORMAT or not isinstance(who, Mapping) or set(who) != {"identity", "role", "key_id"}:
        raise PolicyDenied(f"not a signed {OPERATION_FORMAT} record")
    if not _OPERATION_FIELDS <= set(body) or not set(body) <= _OPERATION_FIELDS | _BOUND_FIELDS:
        raise PolicyDenied("the owner operation holds other fields than an owner operation")
    if who["role"] not in (roles := _signer_roles(body)):
        raise PolicyDenied(f"an owner operation is signed by the owner's {' or '.join(roles)} key only, not {who['role']!r}")
    entry = trust.register.find(str(who["identity"]), str(who["role"]), str(who["key_id"]))
    if entry is None:
        raise PolicyDenied(f"signer {who['identity']!r} with key {who['key_id']!r} is not registered as {who['role']}")
    if entry.get("algorithm") != OPERATION_ALGORITHM:
        raise PolicyDenied(f"an owner operation is verified with an {OPERATION_ALGORITHM} key of the register only")
    trust.verify(str(who["identity"]), str(who["role"]), str(who["key_id"]), record["body"], record["signature"],
                 "owner operation")                                         # ACTIVE now, and the signature
    if body["decided_by"] != who["identity"]:
        raise PolicyDenied("the authorization names a different decider than the key that signed it")
    projects = body["projects"]
    if not isinstance(projects, (list, tuple)) or not projects or not all(isinstance(x, str) and x for x in projects):
        raise ValidationError("an owner operation lists the projects it covers")
    if not body["decision_ref"]:
        raise ValidationError("an owner operation references the owner decision")
    granted, expires = _ts(body["granted_at"]), _ts(body["expires_at"])
    if expires <= granted:
        raise ValidationError("the owner operation expires before it is granted")
    return OwnerAuthorization(str(body["capability"]), frozenset(projects), str(who["identity"]), str(body["decision_ref"]),
                              granted, expires, str(who["key_id"])), body


def _verified_operation(envelope: Mapping[str, Any], trust: Any) -> tuple[OwnerAuthorization, dict[str, Any]]:
    if isinstance(trust, PolicyTrust):
        return verify_owner_authorization(envelope, trust), operation_claims(envelope)
    if not callable(getattr(trust, "verify", None)) or not callable(getattr(getattr(trust, "register", None), "find", None)):
        raise PolicyDenied("no register of the owner's keys is composed: an owner operation cannot be verified")
    return _verified_record(envelope, trust)


def _bound_operation(envelope: Mapping[str, Any], trust: Any, capability: str, request: Mapping[str, Any],
                     now: datetime) -> tuple[OwnerAuthorization, dict[str, Any]]:
    """The checks shared by the single-operation owner authorizations: an owner key of the register given, the capability,
    in force now, at most MAX_OPERATION_AUTHORIZATION long, the exact operation, and a non-empty nonce."""
    auth, predicate = _verified_operation(envelope, trust)
    if auth.capability != capability or request.get("capability") != capability:
        raise PolicyDenied(f"the owner authorization is for {auth.capability}, not {capability}")
    if not (auth.granted_at <= now < auth.expires_at):
        raise PolicyDenied(f"the owner's {capability} authorization is not in force")
    if auth.expires_at - auth.granted_at > MAX_OPERATION_AUTHORIZATION:
        raise PolicyDenied(f"the owner's {capability} authorization is valid for longer than "
                           f"{MAX_OPERATION_AUTHORIZATION} (a single operation is authorized for a short window)")
    if predicate.get("operation") != request.get("operation"):
        raise PolicyDenied(f"the owner authorized {predicate.get('operation')!r}, not {request.get('operation')!r}")
    nonce = predicate.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        raise PolicyDenied(f"the owner's {capability} authorization carries no nonce (single use cannot be proved)")
    return auth, predicate


def _decided(request: Mapping[str, Any], now: datetime) -> datetime:
    """Checkpoint 23 fix wave 2 (P2-POLICY-CORE-01): an operation that was verified and recorded before is verified again as of the time it was
    recorded (`decided_at`), never a future one; without that, now."""
    at = request.get("decided_at")
    if at is None:
        return now
    if not isinstance(at, (int, float)) or isinstance(at, bool) or at > now.timestamp():
        raise PolicyDenied("the recorded decision time of the authorization is not a past time")
    return datetime.fromtimestamp(float(at), timezone.utc)


def log_anchor_recovery_authorizer(trust: Any, *, clock: Callable[[], datetime] | None = None
                                   ) -> Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]:
    """Independent review CP22-03: the verifier asmh.core LogAnchor.adopt / .restore call before they (re)establish a
    signed event-log anchor inventory. It accepts only an OWNER AUTHORIZATION (as above: the owner's key of the
    register given) with capability LOG_ANCHOR_RECOVERY, in force now, whose `projects` list names the anchor's
    store id and whose predicate names the exact `operation` ("adopt" / "restore"), a nonce, and the exact store `head`
    ({events, seq, hash}) the owner validated: an authorization for another store, operation or head (a log cut after
    the owner's review) is refused. Returns {decided_by, decision_ref, keyid} for the anchor's init record."""
    now_of = clock or (lambda: datetime.now(timezone.utc))

    def check(envelope: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        if request.get("operation") not in ("adopt", "restore"):
            raise ValidationError(f"not a log anchor recovery operation: {request.get('operation')!r}")
        # checkpoint 23 fix wave 2 (Fpolicy-07): adopt too is at most 24 h long and carries a nonce (single use is
        # recorded in the store's anchor mark: asmh.core.log_anchor)
        auth, predicate = _bound_operation(envelope, trust, LOG_ANCHOR_RECOVERY, request, now_of())
        if request.get("store_id") not in auth.projects:
            raise PolicyDenied(f"the owner's authorization does not cover store {request.get('store_id')!r}")
        if not same_json(predicate.get("head"), dict(request.get("head") or {})):
            raise PolicyDenied("the owner's authorization names another store head than the one present (the log "
                               "changed after the owner validated it)")
        if request.get("operation") == "restore" and not same_json(predicate.get("replaces"), dict(request.get("replaces") or {})):
            # checkpoint 23 fix Fpolicy-07: bound to the exact damaged anchor and witness the owner inspected, so the
            # envelope cannot restore any later state (a log cut back to the same head after more work)
            raise PolicyDenied("the owner's restore authorization names other anchor/witness files than the ones "
                               "present (LogAnchor.recovery_binding): the inventory changed after the owner's review")
        return {"decided_by": auth.decided_by, "decision_ref": auth.decision_ref, "keyid": auth.keyid,
                "nonce": predicate.get("nonce"), "authorization": envelope_digest(envelope)}

    return check


def project_key_authorizer(trust: Any, *, clock: Callable[[], datetime] | None = None
                           ) -> Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]:
    """Checkpoint 23 fix (Fpolicy-01/02; LLD C19.4, NFR-PR-02/03/04): the verifier ControlPlane.revoke_project_key,
    reinstate_project_key and shred_project call. It accepts only an OWNER AUTHORIZATION (the owner's key of the
    register given, as above) with capability PROJECT_KEY_CONTROL, in force now and at most 24 h long, whose
    `projects` list names the project and whose predicate names the exact `operation` (revoke / reinstate / shred),
    the `plane` (the operations project that records key status), the `prior` key-status record the owner saw
    (ControlPlane.project_key_binding; None before any) and a `nonce`. The plane refuses a nonce or envelope it
    recorded before (single use, in its hash-chained log). Returns {decided_by, decision_ref, keyid, nonce,
    authorization (the envelope's digest)}."""
    now_of = clock or (lambda: datetime.now(timezone.utc))

    def check(envelope: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        if request.get("operation") not in ("revoke", "reinstate", "shred"):
            raise ValidationError(f"not a project key operation: {request.get('operation')!r}")
        now = _decided(request, now_of())
        auth, predicate = _bound_operation(envelope, trust, PROJECT_KEY_CONTROL, request, now)
        if request.get("project") not in auth.projects:
            raise PolicyDenied(f"the owner's authorization does not cover project {request.get('project')!r}")
        for k in ("plane", "prior"):
            if predicate.get(k) != request.get(k):
                raise PolicyDenied(f"the owner's authorization names {k} {predicate.get(k)!r}, not "
                                   f"{request.get(k)!r} (the key status changed after the owner's decision)")
        return {"decided_by": auth.decided_by, "decision_ref": auth.decision_ref, "keyid": auth.keyid,
                "nonce": predicate["nonce"], "authorization": envelope_digest(envelope),
                "verified_at": now.timestamp(), "granted_at": auth.granted_at.timestamp()}

    return check


EVIDENCE_REVOCATION = "EVIDENCE_REVOCATION"
# the single operations an owner authorizes one by one through the owner's file channel (asmh.sched.owner_operations)
LEGAL_HOLD = "LEGAL_HOLD"
USAGE_RESOLUTION = "USAGE_RESOLUTION"        # CR-0074: a model call booked at its maximum, accepted at that amount
CONSULTATION = "CONSULTATION"                # RUN-05: the owner's answer to one question an agent asked (FR-RQ-06)
DEFECT_TICKET = "DEFECT_TICKET"              # VER-04: the owner closes a defect ticket whose own tree passes now (FR-VR-38)
WAIT_ESCALATION = "WAIT_ESCALATION"          # E2E-09: re-opens a wait whose escalation the owner denied
REQUIREMENT_REVIEW_CONTROL = "REQUIREMENT_REVIEW_CONTROL"   # SW4-03: re-opens a requirement review whose grant they revoked
INCREMENT_EXCLUSION = "INCREMENT_EXCLUSION"  # E2E-09: a verified build that is left out of the product for good
TASK_BUDGET = "TASK_BUDGET"                  # CR-0082: raises the budget of a task its own budget stopped (FR-CP-08)
QA_REPLACEMENT = "QA_REPLACEMENT"            # CR-0091: a QA manifest that replaces an obligation, approved by another person
RISK_ASSESSMENT = "RISK_ASSESSMENT"          # CR-0089: the project's risks were assessed; a risk is accepted (FR-POL-13)
PROTECTED_TEST = "PROTECTED_TEST"            # CR-0093: a person's yes to one protected test, for the verification controller's service
REQUIREMENT_CHANGE = "REQUIREMENT_CHANGE"    # CR-0083: the next version of an approved requirement (Q04, P06; FR-SM-07)
KNOWLEDGE = "KNOWLEDGE"                      # phase 3 (S3.3.1): a person verifies or retires one entry of the project's knowledge
VALIDATION = "VALIDATION"                    # phase 3 (S3.3.2): the owner's reading of an outcome measure; whether an earlier report still holds
RESEARCH_ROUTE = "RESEARCH_ROUTE"            # phase 5 (S5.3.6, FR-SM-14): one deep research goes to an expert, or back to the automated route
DATASET = "DATASET"                          # phase 4 (S4.5.3, FR-OP-08): what one data set of the product holds and derives from
PROJECT_TRUST = "PROJECT_TRUST"              # phase 4 (FR-RL-04): who builds the project's releases, from where and how
RELEASE_APPROVAL = "RELEASE_APPROVAL"        # CR-0137 (proposed): one deployment of one release file is approved, or that yes is taken back
SOURCE_HISTORY = "SOURCE_HISTORY"            # CR-0130 (proposed): the build service begins its history of a project, or begins it anew after a loss
NVERSION = "NVERSION"                        # phase 5 (FR-TG-11, LLD C03.8): several versions of a critical part may be built, at several times the cost
PROJECT_END = "PROJECT_END"                  # phase 6 (S6.1.5, FR-OP-05): the plane asks the owner whether a project in operation ends
CALIBRATION_LABELS = "CALIBRATION_LABELS"    # phase 4 (S4.3.1, LLD C13.9): one person's answers to the labelling sheet of a rubric family
LABELLER_INDEPENDENCE = "LABELLER_INDEPENDENCE"   # the same: the owner attests that one labeller neither wrote nor chose the examples (CR-0170)
REPLAY_DECISION = "REPLAY_DECISION"          # phase 5 (S5.2.4, FR-VR-20, LLD C13.11): an expert's decision on one clean replay of a paper's results
# CR-0170 (proposed): the key says for what its holder is there, so whoever reads the register alone knows it (the verification controller's service). An
# owner who labels, or who is the expert, has a second key for that
OPERATION_SIGNERS: Mapping[str, tuple[str, ...]] = {CALIBRATION_LABELS: ("LABELLER",), REPLAY_DECISION: ("EXPERT",)}
# SEC-04: operations of the whole plane (its operations project records them), each about one project
PLANE_OPERATIONS: Mapping[str, tuple[str, ...]] = {PROJECT_KEY_CONTROL: ("revoke", "reinstate", "shred"),
                                                   LEGAL_HOLD: ("place", "release")}
OWNER_OPERATIONS: Mapping[str, tuple[str, ...]] = {EVIDENCE_REVOCATION: ("revoke",), USAGE_RESOLUTION: ("accept",),
                                                   CONSULTATION: ("answer",), DEFECT_TICKET: ("close",), WAIT_ESCALATION: ("reopen",),
                                                   REQUIREMENT_REVIEW_CONTROL: ("reopen",),
                                                   INCREMENT_EXCLUSION: ("exclude",), TASK_BUDGET: ("raise",),
                                                   REQUIREMENT_CHANGE: ("propose", "withdraw"),
                                                   QA_REPLACEMENT: ("approve",), PROTECTED_TEST: ("accept", "retire"),
                                                   RISK_ASSESSMENT: ("record", "accept"), KNOWLEDGE: ("promote", "retire"),
                                                   VALIDATION: ("reading", "report_stands"), RESEARCH_ROUTE: ("expert", "automated"),
                                                   DATASET: ("declare",), PROJECT_TRUST: ("record",),
                                                   RELEASE_APPROVAL: ("approve", "withdraw"), SOURCE_HISTORY: ("begin",),
                                                   NVERSION: ("approve", "withdraw"), PROJECT_END: ("ask",),
                                                   CALIBRATION_LABELS: ("answer",), LABELLER_INDEPENDENCE: ("attest",), REPLAY_DECISION: ("decide",), **PLANE_OPERATIONS}


# SEC-09: a fact the owner attests about the deployment, checked whenever it is composed; no operation a running plane performs
KEY_RECOVERY = "KEY_RECOVERY"
ATTESTATIONS: Mapping[str, tuple[str, ...]] = {KEY_RECOVERY: ("attest", "reconcile")}


def verify_attestation(envelope: Mapping[str, Any], trust: Any, *, capability: str, project: str, now: datetime,
                       operation: str = "attest") -> dict[str, Any]:
    """The target of the owner attestation `operation` of ATTESTATIONS for exactly `project`, signed with an owner key of the register given.
    It states what the owner saw at `granted_at`, so it does not end with the short window of an operation; it ends when
    the register no longer holds the key, and when what it names is no longer what the deployment uses (the caller checks)."""
    auth, predicate = _verified_operation(envelope, trust)
    if auth.capability != capability or predicate.get("operation") != operation or operation not in ATTESTATIONS[capability]:
        raise PolicyDenied(f"the owner's record is for {auth.capability} {predicate.get('operation')!r}, not {capability} {operation}")
    if auth.projects != {project}:
        raise PolicyDenied(f"the owner's attestation covers {sorted(auth.projects)}, not exactly {project}")
    if auth.granted_at > now:
        raise PolicyDenied("the owner's attestation is dated in the future")
    target = predicate.get("target")
    if not isinstance(target, Mapping):
        raise PolicyDenied("the owner's attestation names no target")
    return {**target, "granted_at": auth.granted_at.timestamp(), "decided_by": auth.decided_by}


def owner_operation_authorizer(trust: Any, *, clock: Callable[[], datetime] | None = None
                               ) -> Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]:
    """The verifier of one owner operation of OWNER_OPERATIONS. It accepts only an OWNER AUTHORIZATION (the owner's
    key of the register given) with the request's capability and operation, in force now and at most 24 h long, whose
    `projects` list is exactly the project and whose predicate names the exact `target` and a nonce. The caller refuses
    a nonce or envelope it recorded before (single use). Returns {decided_by, decision_ref, keyid, nonce,
    authorization (the envelope's digest), granted_at (seconds)}."""
    now_of = clock or (lambda: datetime.now(timezone.utc))

    def check(envelope: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        capability = str(request.get("capability"))
        if capability == PROJECT_KEY_CONTROL:
            raise ValidationError("a project key operation is verified by project_key_authorizer (plane, prior status)")
        if request.get("operation") not in OWNER_OPERATIONS.get(capability, ()):
            raise ValidationError(f"not an owner operation: {capability} {request.get('operation')!r}")
        auth, predicate = _bound_operation(envelope, trust, capability, request, _decided(request, now_of()))
        if auth.projects != {request.get("project")}:
            raise PolicyDenied(f"the owner's authorization covers {sorted(auth.projects)}, not exactly project "
                               f"{request.get('project')!r}")
        if not request.get("target") or predicate.get("target") != request.get("target"):
            raise PolicyDenied(f"the owner's authorization names target {predicate.get('target')!r}, not "
                               f"{request.get('target')!r}")
        return {"decided_by": auth.decided_by, "decision_ref": auth.decision_ref, "keyid": auth.keyid,
                "nonce": predicate["nonce"], "authorization": envelope_digest(envelope), "granted_at": auth.granted_at.timestamp()}

    return check


def data_protection_authorizer(trust_of: Callable[[], PolicyTrust | None], *, clock: Callable[[], datetime] | None = None
                               ) -> Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]:
    """SEC-04 (NFR-PR-03/04): the verifier a deployment composes for the owner's project key operations and legal holds
    (ControlPlane.compose_data_protection owner_authorizer). `trust_of()` is the owner's reviewer register, read
    again at every use, so a key revoked there stops counting at once; without it every operation is refused."""
    def check(envelope: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        trust = trust_of()
        if trust is None:
            raise Unavailable("the register of the owner's keys cannot be read")
        make = project_key_authorizer if request.get("capability") == PROJECT_KEY_CONTROL else owner_operation_authorizer
        return make(trust, clock=clock)(envelope, request)

    return check
