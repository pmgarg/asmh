"""Evidence producer, verifier, revocation and status (S1.10.1, S1.10.2; FR-VR-10, FR-VR-11; K3 sections 1 to 4, 10,
12; trust policy `record_signers` and `verification_rules`).

Produce (K3 section 2): validate the record against K5 `entities/verification-evidence`; statement = in-toto v1 with
subject = every artifact digest plus `commit:<sha>` (gitCommit), predicateType
`urn:asmh:predicate:verification-evidence:v1`, predicate = the record; payload = RFC 8785 canonical JSON of the
statement; DSSE-signed by the signing service as `asmh-verification-controller` (only that identity may request it).

Verify (trust policy rules 1 to 7, all conjunctive; any failure raises `EvidenceRejected` naming the first failed
check): predicate type listed; signer identity (from the key that verified) listed for that type; schema valid;
signature valid AND the canonical form recomputed from the parsed statement equals the signed payload byte for byte;
subject binds exactly the record's artifact digests and commit; not revoked (checked by `status`).

Revoke (K3 section 4): a signed record `{revocation_id, evidence_id, reason, revoked_by, created_at}`, predicateType
`urn:asmh:predicate:evidence-revocation:v1`, signed by the verification controller or the lifecycle manager (the latter
only carrying a human security approver's request). Revocation never deletes evidence.

Status (K3 section 3): derived, never stored: REVOKED if a verified revocation names it, else STALE if any bound version
(requirement, commit, artifacts, suite, environment, policy bundle) differs from the current one, else CURRENT. Only
CURRENT evidence with outcome PASS satisfies a gate item; ERROR and UNVERIFIABLE never do.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from asmh.core.api import AsmhError, ValidationError, bytes_digest, canonical_json, new_id, record_digest, says_none
from asmh.security.api import (IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, verify_envelope)

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
EVIDENCE_PREDICATE = "urn:asmh:predicate:verification-evidence:v1"
REVOCATION_PREDICATE = "urn:asmh:predicate:evidence-revocation:v1"
CONTROLLER = "asmh-verification-controller"
LIFECYCLE = "asmh-lifecycle-manager"
REVOCATION_REASONS = ("KEY_COMPROMISE", "VERIFIER_DEFECT", "SUITE_DEFECT", "TAMPERING", "OTHER")


class EvidenceRejected(AsmhError):
    status, title, type_uri = 422, "Evidence rejected", "urn:asmh:problem:evidence-rejected"


def _schema():
    from asmh.schemas import k5
    return k5()


_LAUNCH_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def validate_evidence_record(record: Any) -> None:
    """K5 entities/verification-evidence plus the overlays: optional top-level `launch_configuration_digest`
    (CR-0020), `disk_expectation_digest` and `disk_observation_digest` (CR-0022), each ^sha256:[0-9a-f]{64}$, and
    `disk_snapshots` [{test_digest, start_digest, end_digest}] (CR-0022, D's overlay). The rest
    of the record is checked against the frozen schema unchanged (D's overlay asmh.verify.api.schema_errors states the
    same)."""
    if isinstance(record, Mapping):
        for field in OVERLAY_FIELDS:
            if field in record:
                v = record[field]
                if not isinstance(v, str) or not _LAUNCH_DIGEST.match(v):
                    raise ValidationError(f"{field} must match ^sha256:[0-9a-f]{{64}}$")
        if "disk_snapshots" in record:
            sp = _disk_snapshot_problem(record["disk_snapshots"], allow_empty=True)
            if sp:
                raise ValidationError(sp)
        record = {k: x for k, x in record.items() if k not in OVERLAY_FIELDS + ("disk_snapshots",)}
    _schema().validate("entities/verification-evidence.schema.json", record)


def evidence_statement(record: Mapping[str, Any]) -> dict[str, Any]:
    subj = record["subject"]
    subjects = [{"name": d, "digest": {"sha256": d.split(":", 1)[1]}} for d in subj["artifact_digests"]]
    subjects.append({"name": f"commit:{subj['source_commit']}", "digest": {"gitCommit": subj["source_commit"]}})
    return {"_type": STATEMENT_TYPE, "subject": subjects, "predicateType": EVIDENCE_PREDICATE,
            "predicate": dict(record)}


class EvidenceProducer:
    """Used only inside the verification controller (Z3); it signs through the signing service as its own identity."""

    def __init__(self, signer: SigningService, identity: str = CONTROLLER):
        self.signer, self.identity = signer, identity

    def produce(self, record: Mapping[str, Any]) -> dict[str, Any]:
        validate_evidence_record(record)
        if record["verifier"]["kind"] == "service" and record["verifier"]["identity"] != CONTROLLER:
            raise ValidationError("service evidence must name verifier identity asmh-verification-controller (K3 s1)")
        payload = canonical_json(evidence_statement(record))
        return self.signer.sign(self.identity, payload, IN_TOTO_PAYLOAD_TYPE)

    def revoke(self, evidence_id: str, reason: str, revoked_by: Mapping[str, str], *,
               created_at: str | None = None) -> dict[str, Any]:
        return sign_revocation(self.signer, self.identity, evidence_id, reason, revoked_by, created_at=created_at)


def sign_revocation(signer: SigningService, identity: str, evidence_id: str, reason: str,
                    revoked_by: Mapping[str, str], *, created_at: str | None = None) -> dict[str, Any]:
    rec = revocation_record(evidence_id, reason, revoked_by, created_at=created_at)
    st = {"_type": STATEMENT_TYPE, "subject": _revocation_subject(evidence_id),
          "predicateType": REVOCATION_PREDICATE, "predicate": rec}
    return signer.sign(identity, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)


def _revocation_subject(evidence_id: str) -> list[dict[str, Any]]:
    import hashlib
    return [{"name": f"evidence:{evidence_id}", "digest": {"sha256": hashlib.sha256(evidence_id.encode()).hexdigest()}}]


def revocation_record(evidence_id: str, reason: str, revoked_by: Mapping[str, str], *,
                      created_at: str | None = None) -> dict[str, Any]:
    if reason not in REVOCATION_REASONS:
        raise ValidationError(f"revocation reason must be one of {REVOCATION_REASONS}")
    if not (isinstance(revoked_by, Mapping) and revoked_by.get("id") and revoked_by.get("kind") in
            ("human", "service")):
        raise ValidationError("revoked_by must be a principal {id, kind}")
    return {"revocation_id": new_id("evd"), "evidence_id": evidence_id, "reason": reason,
            "revoked_by": dict(revoked_by),
            "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"}


@dataclass(frozen=True)
class VerifiedRecord:
    predicate_type: str
    record: Mapping[str, Any]
    signer_identity: str
    payload_digest: str
    key_project: str | None = None          # the project of the project-scoped key that signed (None: unscoped key)


VERIFIED_KEPT = 4096                         # verified records one verifier remembers


class EvidenceVerifier:
    def __init__(self, trust_policy: Mapping[str, Any], keys: SignerKeyRegister,
                 security_approvers: Iterable[str] = (), *, require_project_keys: bool = False):
        """`require_project_keys` (the production composition, asmh.thread.signed_path): a signature by a key that
        is not bound to a project is refused, so no unscoped key can stand in for a project's key (CP16-05)."""
        rs = trust_policy.get("record_signers")
        if not isinstance(rs, Mapping) or not rs:
            raise ValidationError("trust policy has no record_signers (fail closed)")
        self.record_signers = {k: frozenset(v) for k, v in rs.items()}
        self.keys = keys
        self.security_approvers = frozenset(security_approvers)
        self.require_project_keys = bool(require_project_keys)
        # A verification is a function of the envelope's bytes, the register read for it and this verifier's fixed policy, and the
        # trace graph, the reports and the gates read the same signed records in every round. What verified is remembered under a
        # digest of the first two: a changed byte, a rotated or a revoked key is another key here and is verified in full. A refusal is never remembered.
        self._verified: dict[tuple, tuple[str, str, str, str | None]] = {}

    def _open(self, envelope: Mapping[str, Any], reg: SignerKeyRegister) -> tuple[dict, str, str | None]:
        try:
            ver = verify_envelope(envelope, reg.keys())
        except ValidationError as e:
            raise EvidenceRejected(f"signature: {e}") from e
        if ver.payload_type != IN_TOTO_PAYLOAD_TYPE:
            raise EvidenceRejected("payload type is not in-toto")
        try:
            st = json.loads(ver.payload)
        except ValueError as e:
            raise EvidenceRejected("payload is not JSON") from e
        if not isinstance(st, dict) or st.get("_type") != STATEMENT_TYPE:
            raise EvidenceRejected("payload is not an in-toto Statement v1")
        try:
            canonical = canonical_json(st)
        except Exception as e:  # noqa: BLE001 - not representable canonically: reject
            raise EvidenceRejected("statement has no canonical form") from e
        if canonical != ver.payload:
            raise EvidenceRejected("signed payload is not the RFC 8785 canonical form of the statement")
        ptype = st.get("predicateType")
        if ptype not in self.record_signers:
            raise EvidenceRejected(f"predicate type {ptype!r} is not in the trust policy")
        identities = {reg.identity(k) for k in ver.keyids}
        allowed = identities & self.record_signers[ptype]
        if not allowed:
            raise EvidenceRejected(f"signer {sorted(identities)} not authorised for {ptype} (NFR-SE-08)")
        projects = {reg.project(k) for k in ver.keyids}
        if len(projects) != 1:
            raise EvidenceRejected("the record is signed by keys of different project scopes")
        if self.require_project_keys and None in projects:
            raise EvidenceRejected("signed by a key that is not bound to a project (LLD C19.3: key per project)")
        return st, sorted(allowed)[0] + "|" + bytes_digest(ver.payload), next(iter(projects))

    def verify_evidence(self, envelope: Mapping[str, Any]) -> VerifiedRecord:
        reg = self.keys.snapshot()       # one register read per verification (a live register may change)
        try:
            text = json.dumps(envelope, sort_keys=True)
        except (TypeError, ValueError):                             # no JSON: verified, and so refused, in full
            return self._verify_evidence(envelope, reg)
        key = (bytes_digest(text.encode()), frozenset(reg.entries.items()), frozenset(reg.projects.items()))
        known = self._verified.get(key)
        if known is None:
            v = self._verify_evidence(envelope, reg)
            if len(self._verified) >= VERIFIED_KEPT:
                self._verified = {}
            known = self._verified[key] = (json.dumps(v.record), v.signer_identity, v.payload_digest, v.key_project)
        return VerifiedRecord(EVIDENCE_PREDICATE, json.loads(known[0]), *known[1:])       # a record of its own for every caller

    def _verify_evidence(self, envelope: Mapping[str, Any], reg: SignerKeyRegister) -> VerifiedRecord:
        st, who, kp = self._open(envelope, reg)
        identity, pdigest = who.split("|", 1)
        if st["predicateType"] != EVIDENCE_PREDICATE:
            raise EvidenceRejected("not a verification-evidence statement")
        rec = st.get("predicate")
        try:
            validate_evidence_record(rec)
        except ValidationError as e:
            raise EvidenceRejected(f"record does not validate: {e}") from e
        if st.get("subject") != evidence_statement(rec)["subject"]:
            raise EvidenceRejected("statement subject does not bind exactly the record's artifacts and commit")
        if rec["verifier"]["kind"] == "service" and rec["verifier"]["identity"] != identity:
            raise EvidenceRejected("record names a verifier identity other than its signer")
        if kp is not None and rec.get("project_id") != kp:        # re-review CP16-05: LLD C19.3 project-scoped key
            raise EvidenceRejected(f"signed with project {kp}'s key, for project {rec.get('project_id')!r}")
        return VerifiedRecord(EVIDENCE_PREDICATE, rec, identity, pdigest, kp)

    def verify_revocation(self, envelope: Mapping[str, Any]) -> VerifiedRecord:
        st, who, kp = self._open(envelope, self.keys.snapshot())
        identity, pdigest = who.split("|", 1)
        if st["predicateType"] != REVOCATION_PREDICATE:
            raise EvidenceRejected("not an evidence-revocation statement")
        rec = st.get("predicate") or {}
        if set(rec) != {"revocation_id", "evidence_id", "reason", "revoked_by", "created_at"} or \
                rec["reason"] not in REVOCATION_REASONS or not isinstance(rec.get("revoked_by"), dict):
            raise EvidenceRejected("malformed revocation record")
        if st.get("subject") != _revocation_subject(rec["evidence_id"]):
            raise EvidenceRejected("revocation subject does not name its evidence")
        if identity == LIFECYCLE:          # trust policy record_conditions: carries a human security approver's request
            rb = rec["revoked_by"]
            if rb.get("kind") != "human" or rb.get("id") not in self.security_approvers:
                raise EvidenceRejected("lifecycle-manager revocation must carry a human security approver's request")
        return VerifiedRecord(REVOCATION_PREDICATE, rec, identity, pdigest, kp)


@dataclass(frozen=True)
class CurrentVersions:
    """The versions in force now. A bound item absent here counts as not current (fail closed)."""
    requirements: Mapping[str, int] = field(default_factory=dict)          # requirement id -> current version
    source_commit: str | None = None
    artifact_digests: frozenset[str] = frozenset()
    suites: Mapping[str, str] = field(default_factory=dict)                # suite_id -> current digest
    environment_digest: str | None = None
    policy_bundle_digest: str | None = None
    # K3 section 3: the environment bound by a record must be the one in force for the environment that record's
    # suite runs in. A suite listed here (for example the product-validation suite, run in the product sandbox) is
    # current only in its own environment; every other suite only in `environment_digest` (the verifier executor).
    suite_environments: Mapping[str, str] = field(default_factory=dict)  # suite_id -> environment digest in force

    def environment_for(self, suite_id: str) -> str | None:
        return self.suite_environments[suite_id] if suite_id in self.suite_environments else self.environment_digest


def stale_reasons(record: Mapping[str, Any], cur: CurrentVersions) -> list[str]:
    out = []
    subj = record["subject"]
    req = subj.get("requirement")
    if req is not None and cur.requirements.get(req["id"]) != req["version"]:
        out.append("requirement_version")
    if subj["source_commit"] != cur.source_commit:
        out.append("source_commit")
    if not set(subj["artifact_digests"]) <= cur.artifact_digests:
        out.append("artifact_digests")
    ts = record["test_suite"]
    if cur.suites.get(ts["suite_id"]) != ts["digest"]:
        out.append("test_suite")
    env = cur.environment_for(ts["suite_id"])
    if env is None or record["environment_digest"] != env:
        out.append("environment")
    if record["policy_bundle"]["digest"] != cur.policy_bundle_digest:
        out.append("policy_bundle")
    return out


def evidence_status(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str]) -> str:
    if record["id"] in set(revoked_ids):
        return "REVOKED"
    return "STALE" if stale_reasons(record, cur) else "CURRENT"


# CR-0020: a protected BLACK_BOX test may run against a candidate started with a launch configuration the approved
# design declares. The observation and the signed record carry `launch_configuration_digest` (record_digest of the
# applied settings; the digest of {} for the default launch); an obligation names the settings its tests may set
# (`launch_settings`: names). Evidence for one configuration never satisfies an obligation, a gate or a trace link that
# names another, and a configured obligation is not met by a record or an observation without the digest.
LAUNCH_FIELD = "launch_configuration_digest"


def launch_configuration_digest(settings: Mapping[str, Any]) -> str:
    """The digest every party computes for a set of applied launch settings ({} = the default launch)."""
    if not isinstance(settings, Mapping) or not all(isinstance(k, str) and k for k in settings):
        raise ValidationError("launch settings must be an object with non-empty string names")
    return record_digest(dict(settings))


DEFAULT_LAUNCH = launch_configuration_digest({})

# CR-0022: a protected BLACK_BOX test may declare a structured `disk` expectation; the controller runs it in a fresh
# writable working directory, diffs that directory after stopping the candidate and records the diff as a
# CONTROLLER_OBSERVED `disk_observation` {created, changed, removed: [{path, type, size, sha256}]}. The observation
# and the signed CRITERION record carry `disk_expectation_digest` (record_digest of the test's `disk`) and
# `disk_observation_digest` (record_digest of the disk_observation). An obligation whose contract declares
# `expected.side_effects` is never current without such a record.
DISK_EXPECTATION_FIELD = "disk_expectation_digest"
DISK_OBSERVATION_FIELD = "disk_observation_digest"
OVERLAY_FIELDS = (LAUNCH_FIELD, DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD)
DISK_SNAPSHOT_KEYS = ("test_digest", "start_digest", "end_digest")
DISK_SOURCES = ("docker_maintenance_container", "microvm_guest_agent")     # D's trusted listers (asmh/verify/disk.py)


def side_effect_obligation(item: Mapping[str, Any] | None) -> bool:
    """Whether an obligation declares side effects: the design's `contract.expected.side_effects`, or the same list
    carried on the obligation set's expected[] entry (`side_effects`). Non-list values count as declared (fail
    closed: the stricter rule applies); an entry that only says "none" declares nothing."""
    if not isinstance(item, Mapping):
        return False
    contract = item.get("contract")
    expected = contract.get("expected") if isinstance(contract, Mapping) else None
    for v in ((expected or {}).get("side_effects") if isinstance(expected, Mapping) else None,
              item.get("side_effects")):
        if v is not None and (not isinstance(v, (list, tuple)) or not all(map(says_none, v))):
            return True
    return False


def disk_observation_digest(observation: Mapping[str, Any]) -> str:
    """The digest every party computes for a controller's disk observation (record_digest of D's per-obligation
    {evidence_id, candidate, obligation_id, disk_expectation_digest, complete, tests: [...]})."""
    if not isinstance(observation, Mapping) or not isinstance(observation.get("tests"), (list, tuple)):
        raise ValidationError("a disk observation is an object with a tests list")
    return record_digest(dict(observation))


def _disk_snapshot_problem(snaps: Any, *, allow_empty: bool = False) -> str | None:
    """Shape of `disk_snapshots`. Signing accepts an empty list (an incomplete observation still yields a signed
    FAIL/UNVERIFIABLE record); currency never does."""
    if not isinstance(snaps, (list, tuple)) or not (snaps or allow_empty):
        return "disk_snapshots must be a non-empty list"
    for x in snaps:
        if not (isinstance(x, Mapping) and set(x) == set(DISK_SNAPSHOT_KEYS)
                and all(isinstance(x[k], str) and _LAUNCH_DIGEST.match(x[k]) for k in DISK_SNAPSHOT_KEYS)):
            return "each disk_snapshots entry is exactly {test_digest, start_digest, end_digest}, each a sha256 digest"
    return None


def _disk_content_problem(record: Mapping[str, Any], observation: Mapping[str, Any]) -> str | None:
    """CR-0022 conditions 7 and 8: the observation's disk_observation is about THIS record (evidence id from the
    verification attempt, obligation, candidate commit, expectation), is complete, comes only from the two trusted
    listers, observes the final state, carries start and end listing digests for every test, and those are exactly
    the snapshots the signed record binds."""
    do = observation.get("disk_observation")
    try:
        if disk_observation_digest(do) != observation.get(DISK_OBSERVATION_FIELD):
            return "the observation's disk_observation does not recompute to its digest"
    except AsmhError as e:
        return f"the observation's disk_observation is unreadable ({e})"
    subj = record.get("subject") or {}
    for key, want in (("evidence_id", record.get("id")), ("obligation_id", observation.get("obligation_id")),
                      ("candidate", subj.get("source_commit")),
                      (DISK_EXPECTATION_FIELD, record.get(DISK_EXPECTATION_FIELD))):
        if do.get(key) != want:
            return f"the disk observation's {key} is {do.get(key)!r}, the record's is {want!r} (another attempt, " \
                   "obligation, candidate or expectation)"
    if do.get("complete") is not True:
        return "the disk observation is incomplete (never current)"
    tests = do.get("tests")
    if not isinstance(tests, (list, tuple)) or not tests:
        return "the disk observation names no test"
    snaps = []
    for t in tests:
        if not isinstance(t, Mapping) or t.get("complete") is not True:
            return "a test's disk observation is incomplete (never current)"
        if t.get("source") not in DISK_SOURCES:
            return f"a test's disk observation comes from {t.get('source')!r}, not a trusted lister"
        if t.get("observes") != "final_state":
            return f"a test's disk observation observes {t.get('observes')!r}, not final_state"
        if not all(isinstance(t.get(k), str) and _LAUNCH_DIGEST.match(t[k]) for k in DISK_SNAPSHOT_KEYS):
            return "a test's disk observation lacks its test, start or end listing digest"
        snaps.append({k: t[k] for k in DISK_SNAPSHOT_KEYS})
    bound = record.get("disk_snapshots")
    sp = _disk_snapshot_problem(bound)
    if sp:
        return f"the signed record: {sp}"
    key = lambda x: (x["test_digest"], x["start_digest"], x["end_digest"])  # noqa: E731
    if sorted(map(key, snaps)) != sorted(map(key, bound)):
        return "the signed record binds other disk snapshots than the observation's start and end listings"
    return None


def obligation_disk_problem(record: Mapping[str, Any], observation: Mapping[str, Any] | None) -> str | None:
    """Whether a record and the controller's observation agree on the disk check (CR-0022): both bind the same
    `disk_expectation_digest` and `disk_observation_digest` (both absent, and no `disk_snapshots`: no disk check),
    never one without the other, and the observation's `disk_observation` recomputes to the digest and passes
    `_disk_content_problem` (same attempt, obligation, candidate and expectation; complete; trusted listers; start and
    end snapshots equal to the signed record's `disk_snapshots`). None = they agree."""
    o = observation or {}
    for field in (DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD):
        if record.get(field) != o.get(field):
            if o.get(field) is None:
                return f"evidence binds {field} {record.get(field)}, the observation names none"
            if record.get(field) is None:
                return f"evidence binds no {field}, the observation names {o.get(field)}"
            return f"evidence binds {field} {record.get(field)}, the observation says {o.get(field)}"
    exp, got = o.get(DISK_EXPECTATION_FIELD), o.get(DISK_OBSERVATION_FIELD)
    if (exp is None) != (got is None):
        return "a disk expectation without a disk observation, or the reverse"
    if got is None:
        return "evidence binds disk_snapshots without a disk observation" if "disk_snapshots" in record else None
    return _disk_content_problem(record, o)


def disk_coverage_problem(obligation: Mapping[str, Any] | None,
                          pairs: Iterable[tuple[Mapping[str, Any], Mapping[str, Any]]]) -> str | None:
    """CR-0022: a side-effect obligation is never current without one (signed record, observation) pair whose test
    had a disk expectation and whose observation's disk_observation recomputes to the signed digest. None = covered
    (or the obligation declares no side effects)."""
    if not side_effect_obligation(obligation):
        return None
    for rec, o in pairs:
        if (rec.get(DISK_EXPECTATION_FIELD) and rec.get(DISK_OBSERVATION_FIELD)
                and obligation_disk_problem(rec, o) is None):
            return None
    return (f"obligation {(obligation or {}).get('id')} declares side effects and has no current evidence from a test "
            "with a disk expectation and a matching controller disk observation")


def named_launch(item: Mapping[str, Any] | None) -> str | None:
    """An exact launch configuration an obligation pins: its `launch_configuration_digest`, else the digest of its
    `launch.settings`, else None (it pins no exact configuration)."""
    if not isinstance(item, Mapping):
        return None
    if item.get(LAUNCH_FIELD) is not None:
        return str(item[LAUNCH_FIELD])
    launch = item.get("launch")
    if isinstance(launch, Mapping) and launch.get("settings") is not None:
        return launch_configuration_digest(launch["settings"])
    return None


def configured(item: Mapping[str, Any] | None) -> bool:
    """Whether an obligation's tests may run with a launch configuration (it names settings or pins one)."""
    return isinstance(item, Mapping) and (bool(item.get("launch_settings")) or named_launch(item) is not None)


def launch_problem(record: Mapping[str, Any], named: str | None) -> str | None:
    """Why the record's launch configuration is not `named` (None = the default launch only; a record from before
    CR-0020, which binds none, counts as the default launch). None = it matches."""
    got = record.get(LAUNCH_FIELD)
    if named is None or named == DEFAULT_LAUNCH:
        if got is None or got == DEFAULT_LAUNCH:
            return None
        return f"evidence of launch configuration {got}, the obligation names the default launch"
    if got is None:
        return f"evidence binds no launch configuration, the obligation names {named}"
    if got != named:
        return f"evidence of launch configuration {got}, the obligation names {named}"
    return None


def obligation_launch_problem(record: Mapping[str, Any], obligation: Mapping[str, Any] | None,
                              observation: Mapping[str, Any] | None) -> str | None:
    """Whether a record counts for an obligation as far as the launch configuration goes. The controller's
    observation says which configuration the test it ran required (`launch_configuration_digest`; absent = the default
    launch, D's convention for both observation and record), and the signed record must bind exactly that one:
    * an obligation without launch settings accepts only the default launch;
    * a configured obligation (launch_settings) accepts the configuration the observation names, the default launch
      included (its default case), and a pinned obligation only its pinned configuration;
    * a test that required a configuration is never met by a record without the digest (it is a default-launch
      record) or with another digest. Unreadable settings count as a mismatch (fail closed)."""
    claimed = (observation or {}).get(LAUNCH_FIELD) or DEFAULT_LAUNCH
    got = record.get(LAUNCH_FIELD) or DEFAULT_LAUNCH
    try:
        pinned = named_launch(obligation)
        conf = configured(obligation)
    except AsmhError as e:
        return f"the obligation's launch settings are unreadable ({e})"
    if not conf and claimed != DEFAULT_LAUNCH:
        return f"observation of launch configuration {claimed} for an obligation without launch settings"
    if pinned is not None and claimed != pinned:
        return f"observation of launch configuration {claimed}, the obligation pins {pinned}"
    if got != claimed:
        if claimed == DEFAULT_LAUNCH:
            return f"evidence of launch configuration {got}, the obligation names the default launch"
        if record.get(LAUNCH_FIELD) is None:
            return f"evidence binds no launch configuration, the test required {claimed}"
        return f"evidence binds launch configuration {got}, the observation says {claimed}"
    return None


def launch_coverage_problem(obligation: Mapping[str, Any] | None,
                            pairs: Iterable[tuple[Mapping[str, Any], Mapping[str, Any]]]) -> str | None:
    """CR-0020, no vacuous pass: a configured obligation is never current on default-launch evidence alone. Among its
    (signed record, controller observation) pairs there must be one whose record binds a non-default
    `launch_configuration_digest`, whose observation states the applied settings (`launch_settings` {name: value})
    that recompute to exactly that digest, and those settings set every name the obligation lists. Default-case
    records then count as additional evidence. None = covered (or the obligation is not configured)."""
    try:
        if not configured(obligation):
            return None
        launch = (obligation or {}).get("launch")
        need = set((obligation or {}).get("launch_settings") or [])
        if isinstance(launch, Mapping) and isinstance(launch.get("settings"), Mapping):
            need |= set(launch["settings"])
    except AsmhError as e:
        return f"the obligation's launch settings are unreadable ({e})"
    for rec, o in pairs:
        got = rec.get(LAUNCH_FIELD)
        applied = (o or {}).get("launch_settings")
        if not got or got == DEFAULT_LAUNCH or not isinstance(applied, Mapping):
            continue
        try:
            if launch_configuration_digest(applied) != got:
                continue
        except AsmhError:
            continue
        if need <= set(applied):
            return None
    return (f"obligation {(obligation or {}).get('id')} has launch settings {sorted(need)} and no current evidence from "
            "a launch configuration that sets them all (default-launch evidence alone never satisfies it)")


def gate_use_problems(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str], *,
                      project_id: str, required_artifacts: Iterable[str],
                      launch_configuration: str | None = None, disk_expectation: str | None = None) -> list[str]:
    """Why this evidence cannot be used by a gate now (K3 section 5, owner review A11): it must be this project's,
    CURRENT (not revoked, every bound version the current one), PASS, and cover EVERY artifact digest the gate
    requires (ev.artifact_digests a superset of the gate's digests), not merely be a subset of current artifacts.
    A gate that names a disk expectation (CR-0022) needs a record binding that expectation and a disk observation."""
    out = []
    if record.get("project_id") != project_id:
        out.append("evidence of another project")
    status = evidence_status(record, cur, revoked_ids)
    if status != "CURRENT":
        out.append(status if status == "REVOKED" else "STALE: " + ",".join(stale_reasons(record, cur)))
    if record["result"]["outcome"] != "PASS":
        out.append(f"outcome {record['result']['outcome']}")
    need = set(required_artifacts)
    if not need:
        out.append("the gate names no required artifact digests (fail closed)")
    missing = sorted(need - set(record["subject"]["artifact_digests"]))
    if missing:
        out.append(f"does not cover required artifacts {missing}")
    lp = launch_problem(record, launch_configuration)
    if lp:
        out.append(lp)
    if disk_expectation is not None:
        if record.get(DISK_EXPECTATION_FIELD) != disk_expectation:
            out.append(f"evidence binds disk expectation {record.get(DISK_EXPECTATION_FIELD)}, the gate names "
                       f"{disk_expectation}")
        elif not record.get(DISK_OBSERVATION_FIELD):
            out.append("evidence binds no disk observation")
    return out


def satisfies_gate(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str], *,
                   project_id: str, required_artifacts: Iterable[str], launch_configuration: str | None = None,
                   disk_expectation: str | None = None) -> bool:
    return not gate_use_problems(record, cur, revoked_ids, project_id=project_id,
                                 required_artifacts=required_artifacts, launch_configuration=launch_configuration,
                                 disk_expectation=disk_expectation)
