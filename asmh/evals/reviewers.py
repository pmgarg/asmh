"""Reviewer credentials, the public reviewer register and owner-confirmed review records (review 04).

Roles and people
* The technical review author (ChatGPT, the designated independent technical reviewer) writes the review. The
  authenticated signer is a credential the owner controls on a separate evaluation account. A record names both;
  the signature proves who signed, the `review_author` field says who reviewed. Neither is the builder.
* Two roles with separate credentials: RELEVANCE_REVIEWER (attests that admitted tests are relevant to the task's
  stated behaviour) and HELDOUT_TASK_AUTHOR (signs held-out task packages for Z6 ingestion). A key id is registered
  for one role only, and one role's credential cannot act for the other.

Secrets
* A credential file holds the key. It is created with O_EXCL and mode 0600 by `provision`, and `load_credential`
  refuses a symlink, a file of another user or a file readable or writable by group or others. A secret manager can
  provide the same file (for example a tmpfs mount); there is no way to pass a key as a command-line argument or an
  environment variable value, and no function prints or returns key bytes.
* The register (governance/reviewers/register.json) is public: identity, role, key id (a SHA-256 fingerprint of the
  key), algorithm, status. HMAC-SHA256 is accepted for the isolated Phase 0 environment; with HMAC the verifier needs
  the key, so verification runs on the owner's evaluation account. The planned Ed25519 migration
  (governance/reviewers/ed25519-migration.md) puts a public key in the register so that verification needs no
  secret.

Records
* `prepare_record` builds an unsigned record from the evaluation registry: exact task digest, exact admitted test
  inventory, verdict, technical review author, review reference, intended signer.
* `sign_record` signs only after the owner confirms the exact record digest interactively (`confirm` returns the
  text the owner typed); the confirmation becomes part of the signed record. It refuses records for another signer
  or role, and verdicts outside VERDICTS.
* `verify_record` refuses changed tasks (digest or admitted tests differ from the current registry), unregistered or
  revoked signers, role mismatches, altered records and records without owner confirmation.

The builder (Claude) writes and tests this code with synthetic keys only; it never creates or signs a review record
on behalf of the reviewer or the owner.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest

RELEVANCE_REVIEWER = "RELEVANCE_REVIEWER"
HELDOUT_TASK_AUTHOR = "HELDOUT_TASK_AUTHOR"
EVALUATION_SERVICE = "EVALUATION_SERVICE"           # review 05 IR20: signs evaluation evidence for SR-23
INDEPENDENT_VERIFIER = "INDEPENDENT_VERIFIER"       # review 05 IR21: signs phase exit-obligation evidence
ROLES = (RELEVANCE_REVIEWER, HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE, INDEPENDENT_VERIFIER)
ALGORITHMS = ("HMAC-SHA256",)                       # Ed25519 planned (no secret needed to verify)
VERDICTS = ("RELEVANT_ALL", "CHANGES_REQUIRED", "REJECTED")
CREDENTIAL_FORMAT = "asmh-reviewer-credential/1"
REGISTER_FORMAT = "asmh-reviewer-register/1"
RECORD_FORMAT = "asmh-review-record/1"
BUILDER_IDENTITIES = ("builder", "asmh-builder", "claude-builder", "claude")
KEY_BYTES = 32


def key_id_of(key: bytes) -> str:
    return "hmac-sha256:" + hashlib.sha256(b"asmh-reviewer-key-id\0" + key).hexdigest()[:32]


def _check_identity(identity: str, role: str) -> None:
    if not isinstance(identity, str) or not identity.strip() or len(identity) > 128:
        raise ValidationError("identity must be a non-empty string of at most 128 characters")
    if identity.lower() in BUILDER_IDENTITIES:
        raise PolicyDenied("a builder identity cannot hold a reviewer or author credential")
    if role not in ROLES:
        raise ValidationError(f"role must be one of {ROLES}")


# ------------------------------------------------------------------ credential files (secret)
@dataclass(frozen=True)
class LoadedCredential:
    identity: str
    role: str
    key_id: str
    algorithm: str
    _key: bytes

    def __repr__(self) -> str:                      # never show key bytes
        return f"LoadedCredential({self.identity!r}, {self.role}, {self.key_id})"

    def reviewer(self):
        """A ReviewerCredential for RELEVANCE_REVIEWER signing."""
        from asmh.evals.admission import ReviewerCredential
        if self.role != RELEVANCE_REVIEWER:
            raise PolicyDenied(f"a {self.role} credential cannot sign relevance reviews")
        return ReviewerCredential(self.identity, self._key, role=self.role, key_id=self.key_id)

    def holdout_author(self):
        """A HoldoutAuthor for signing held-out task packages (Z6)."""
        from asmh.evals.z6 import HoldoutAuthor
        if self.role != HELDOUT_TASK_AUTHOR:
            raise PolicyDenied(f"a {self.role} credential cannot sign held-out task packages")
        return HoldoutAuthor(self.identity, self._key)


def provision(path: Path, identity: str, role: str, *, now: str | None = None) -> dict:
    """Create a new credential file (mode 0600, never overwritten) and return its PUBLIC register entry."""
    _check_identity(identity, role)
    key = os.urandom(KEY_BYTES)
    body = {"format": CREDENTIAL_FORMAT, "identity": identity, "role": role, "algorithm": ALGORITHMS[0],
            "key_id": key_id_of(key), "key_b64": base64.b64encode(key).decode()}
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(body, f)
        f.flush()
        os.fsync(f.fileno())
    return {"identity": identity, "role": role, "algorithm": ALGORITHMS[0], "key_id": body["key_id"],
            "status": "ACTIVE", "provisioned_at": now or _now()}


def load_credential(path: Path) -> LoadedCredential:
    """Read a credential file, refusing anything that is not a private regular file of the current user."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise ValidationError(f"credential file {path} not found") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PolicyDenied("credential must be a regular file, not a link")
    if st.st_uid != os.getuid():
        raise PolicyDenied("credential file belongs to another user")
    if st.st_mode & 0o077:
        raise PolicyDenied("credential file is readable or writable by group or others (chmod 600)")
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        key = base64.b64decode(body["key_b64"], validate=True)
        ident, role, alg, kid = body["identity"], body["role"], body["algorithm"], body["key_id"]
    except (ValueError, KeyError, TypeError):
        raise ValidationError("credential file is malformed") from None
    if body.get("format") != CREDENTIAL_FORMAT or alg not in ALGORITHMS:
        raise ValidationError("credential file has an unknown format or algorithm")
    _check_identity(ident, role)
    if len(key) < KEY_BYTES or key_id_of(key) != kid:
        raise ValidationError("credential key is too short or does not match its key id")
    return LoadedCredential(ident, role, kid, alg, key)


# ------------------------------------------------------------------ public register
class ReviewerRegister:
    """Public list of signer identities, roles, key ids and their status (ACTIVE or REVOKED). No secrets."""

    def __init__(self, entries: list[Mapping[str, Any]]):
        seen: dict[str, str] = {}
        self.entries = []
        for e in entries:
            e = dict(e)
            _check_identity(e.get("identity"), e.get("role"))
            if e.get("algorithm") not in ALGORITHMS or e.get("status") not in ("ACTIVE", "REVOKED"):
                raise ValidationError(f"register entry {e.get('key_id')}: unknown algorithm or status")
            kid = e.get("key_id")
            if not isinstance(kid, str) or not kid.startswith("hmac-sha256:"):
                raise ValidationError("register entry has no valid key id")
            if kid in seen:
                raise ValidationError(f"key id {kid} registered twice (one key, one identity, one role)")
            seen[kid] = e["role"]
            self.entries.append(e)
        for role in ROLES:
            active = [e["identity"] for e in self.entries if e["role"] == role and e["status"] == "ACTIVE"]
            if len(active) != len(set(active)):
                raise ValidationError(f"an identity has two ACTIVE {role} keys; revoke the old one first")
        def holders(role):
            return {e["identity"] for e in self.entries if e["role"] == role and e["status"] == "ACTIVE"}
        both = (holders(RELEVANCE_REVIEWER) & holders(HELDOUT_TASK_AUTHOR)) | \
            (holders(INDEPENDENT_VERIFIER) & (holders(HELDOUT_TASK_AUTHOR) | holders(EVALUATION_SERVICE)))
        if both:
            raise ValidationError(f"the same identity holds conflicting roles {sorted(both)}: the held-out task author "
                                  "and the relevance reviewer, and the independent verifier and the author or the "
                                  "evaluation service, must be separate signers")

    @classmethod
    def load(cls, path: Path) -> "ReviewerRegister":
        body = json.loads(Path(path).read_text(encoding="utf-8"))
        if body.get("format") != REGISTER_FORMAT:
            raise ValidationError("not a reviewer register")
        return cls(body.get("entries", []))

    def dump(self) -> dict:
        return {"format": REGISTER_FORMAT, "entries": self.entries}

    def find(self, identity: str | None, role: str, key_id: str | None = None) -> Mapping[str, Any] | None:
        for e in self.entries:
            if e["identity"] == identity and e["role"] == role and (key_id is None or e["key_id"] == key_id):
                return e
        return None

    def active(self, identity: str | None, role: str) -> Mapping[str, Any] | None:
        for e in self.entries:
            if e["identity"] == identity and e["role"] == role and e["status"] == "ACTIVE":
                return e
        return None

    def revoke(self, key_id: str, reason: str, *, now: str | None = None) -> "ReviewerRegister":
        if not reason:
            raise ValidationError("a revocation states its reason")
        out, hit = [], False
        for e in self.entries:
            if e["key_id"] == key_id:
                hit = True
                e = {**e, "status": "REVOKED", "revoked_at": now or _now(), "revocation_reason": reason}
            out.append(e)
        if not hit:
            raise ValidationError(f"key id {key_id} is not registered")
        return ReviewerRegister(out)

    def add(self, entry: Mapping[str, Any]) -> "ReviewerRegister":
        return ReviewerRegister([*self.entries, dict(entry)])


class ReviewerTrust:
    """What a verifier holds: the public register plus the HMAC keys it was given (by key id) on the owner's
    evaluation account. A key only counts while its register entry is ACTIVE for the same identity and role."""

    def __init__(self, register: ReviewerRegister, credentials: list[LoadedCredential] = ()):
        self.register = register
        self._keys: dict[str, LoadedCredential] = {}
        for c in credentials:
            e = register.find(c.identity, c.role, c.key_id)
            if e is None:
                raise PolicyDenied(f"credential {c.key_id} of {c.identity!r} ({c.role}) is not in the register")
            self._keys[c.key_id] = c

    def active(self, identity: str | None, role: str):
        return self.register.active(identity, role)

    def key_for(self, identity: str, role: str, key_id: str) -> bytes:
        e = self.register.find(identity, role, key_id)
        if e is None:
            raise PolicyDenied(f"signer {identity!r} with key {key_id or '(none)'} is not registered as {role}")
        if e["status"] != "ACTIVE":
            raise PolicyDenied(f"credential {key_id} of {identity!r} is revoked")
        c = self._keys.get(key_id)
        if c is None:
            raise PolicyDenied(f"verifier holds no key for {key_id}")
        return c._key

    def author_keys(self) -> dict[str, bytes]:
        """Keys of ACTIVE held-out task authors, for Z6Ingestor(author_keys=...)."""
        return {c.identity: c._key for c in self._keys.values()
                if c.role == HELDOUT_TASK_AUTHOR and self.active(c.identity, HELDOUT_TASK_AUTHOR)
                and self.active(c.identity, HELDOUT_TASK_AUTHOR)["key_id"] == c.key_id}


# ------------------------------------------------------------------ review records
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _registry_entry(registry: Mapping[str, Any], task_id: str) -> Mapping[str, Any]:
    for e in registry.get("tasks", []):
        if e.get("task_id") == task_id:
            return e
    raise ValidationError(f"task {task_id} is not in the evaluation registry")


def prepare_record(registry: Mapping[str, Any], task_id: str, *, verdict: str, review_author: str, review_ref: str,
                   signer_identity: str, signer_key_id: str, notes: str = "") -> dict:
    """Unsigned review record bound to the task's current digest and exact admitted test inventory."""
    if verdict not in VERDICTS:
        raise ValidationError(f"verdict must be one of {VERDICTS}")
    if not review_author or review_author.lower() in BUILDER_IDENTITIES:
        raise PolicyDenied("the technical review author must be named and must not be the builder")
    if not review_ref:
        raise ValidationError("review_ref (digest or location of the review text) is required")
    _check_identity(signer_identity, RELEVANCE_REVIEWER)
    e = _registry_entry(registry, task_id)
    return {"format": RECORD_FORMAT, "kind": "RELEVANCE_REVIEW", "task_id": task_id,
            "task_digest": e["task_digest"], "admitted_tests": sorted(e["admitted_tests"]), "verdict": verdict,
            "review_author": review_author, "review_ref": review_ref, "notes": notes,
            "signer": {"identity": signer_identity, "role": RELEVANCE_REVIEWER, "key_id": signer_key_id},
            "owner_confirmation": None}


def record_body_digest(record: Mapping[str, Any]) -> str:
    """Digest the owner confirms: the record without confirmation and signature."""
    return record_digest({k: v for k, v in record.items() if k not in ("owner_confirmation", "attestation")})


def confirmation_phrase(record: Mapping[str, Any]) -> str:
    return "SIGN " + record_body_digest(record).split(":", 1)[1][:16]


def sign_record(record: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str],
                *, now: str | None = None) -> dict:
    """Sign a review record after the owner types the exact confirmation phrase for its digest."""
    if record.get("format") != RECORD_FORMAT or record.get("kind") != "RELEVANCE_REVIEW":
        raise ValidationError("not a review record")
    if record.get("owner_confirmation") is not None or record.get("attestation") is not None:
        raise PolicyDenied("record is already confirmed or signed")
    if record.get("verdict") not in VERDICTS:
        raise ValidationError(f"verdict must be one of {VERDICTS}")
    s = record.get("signer") or {}
    if (s.get("identity"), s.get("role"), s.get("key_id")) != (credential.identity, credential.role,
                                                               credential.key_id):
        raise PolicyDenied("record names another signer, role or key: not authorised for this credential")
    body_digest = record_body_digest(record)
    phrase = confirmation_phrase(record)
    summary = (f"Task {record['task_id']}\nTask digest {record['task_digest']}\n"
               f"Admitted tests ({len(record['admitted_tests'])}):\n  " + "\n  ".join(record["admitted_tests"]) +
               f"\nVerdict {record['verdict']}\nTechnical review author {record['review_author']}\n"
               f"Review reference {record['review_ref']}\nSigner {credential.identity} ({credential.role}, "
               f"{credential.key_id})\nRecord digest {body_digest}\n\nType exactly: {phrase}\n")
    typed = confirm(summary)
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("owner did not confirm this exact record; nothing signed")
    out = {**record, "owner_confirmation": {"confirmed": True, "method": "interactive", "phrase": phrase,
                                            "record_body_digest": body_digest, "confirmed_at": now or _now()}}
    att = credential.reviewer().attest(record["task_digest"], tuple(record["admitted_tests"]),
                                       verdict=record["verdict"], review_author=record["review_author"],
                                       record_digest=record_digest({k: v for k, v in out.items()
                                                                    if k != "attestation"}))
    out["attestation"] = {"task_digest": att.task_digest, "tests": list(att.tests), "reviewer": att.reviewer,
                          "verdict": att.verdict, "signature": att.signature, "role": att.role,
                          "key_id": att.key_id, "review_author": att.review_author,
                          "record_digest": att.record_digest}
    return out


def attestation_of(record: Mapping[str, Any]):
    from asmh.evals.admission import ReviewAttestation
    a = record.get("attestation")
    if not isinstance(a, Mapping):
        raise PolicyDenied("record is not signed")
    try:
        return ReviewAttestation(a["task_digest"], tuple(a["tests"]), a["reviewer"], a["verdict"], a["signature"],
                                 a["role"], a["key_id"], a["review_author"], a["record_digest"])
    except (KeyError, TypeError):
        raise ValidationError("record attestation is malformed") from None


def verify_record(record: Mapping[str, Any], registry: Mapping[str, Any], trust: ReviewerTrust):
    """Verify a signed record against the CURRENT registry and register; returns its ReviewAttestation."""
    import hmac as _hmac
    from asmh.evals.admission import _mac
    att = attestation_of(record)
    oc = record.get("owner_confirmation")
    if not isinstance(oc, Mapping) or oc.get("confirmed") is not True \
            or oc.get("record_body_digest") != record_body_digest(record) \
            or oc.get("phrase") != confirmation_phrase(record):
        raise PolicyDenied("record has no valid owner confirmation for its exact content")
    if att.record_digest != record_digest({k: v for k, v in record.items() if k != "attestation"}):
        raise PolicyDenied("record was altered after signing")
    s = record.get("signer") or {}
    if (att.reviewer, att.role, att.key_id) != (s.get("identity"), s.get("role"), s.get("key_id")) \
            or att.review_author != record.get("review_author") or att.verdict != record.get("verdict"):
        raise PolicyDenied("attestation does not match the record's signer, author or verdict")
    key = trust.key_for(att.reviewer, att.role, att.key_id)
    if not _hmac.compare_digest(att.signature, _mac(key, att.body())):
        raise PolicyDenied("record signature invalid")
    e = _registry_entry(registry, record["task_id"])
    if e["task_digest"] != att.task_digest or sorted(e["admitted_tests"]) != sorted(att.tests) \
            or att.task_digest != record.get("task_digest") or sorted(att.tests) != record.get("admitted_tests"):
        raise PolicyDenied(f"task {record['task_id']} changed since review (digest or admitted tests differ)")
    return att


# ------------------------------------------------------------------ phase exit evidence (review 05 IR21)
EVIDENCE_FORMAT = "asmh-exit-evidence/2"   # /2: the owner confirmation and verification time are signed (IR21)
MAX_CLOCK_SKEW = timedelta(minutes=5)


def candidate_ref(commit: str, tree: str) -> str:
    """The exact integrated candidate an exit decision is about: a git commit and its tree."""
    if not (isinstance(commit, str) and len(commit) == 40 and isinstance(tree, str) and len(tree) == 40):
        raise ValidationError("candidate is a 40-hex commit and a 40-hex tree")
    return f"git:{commit}:{tree}"


def prepare_evidence(*, ref: str, obligation_id: str, candidate: str, outcome: str, observations: list[Mapping],
                     verifier: LoadedCredential | Mapping[str, str], rationale: str) -> dict:
    """An unsigned exit-evidence record: what the independent verifier checked (actual CI jobs / runner runs at the
    exact candidate, artefact hashes) and the outcome. Signing is a separate, owner-confirmed step."""
    if outcome not in ("PASS", "FAIL"):
        raise ValidationError("outcome is PASS or FAIL")
    if not observations:
        raise ValidationError("evidence names the job records it relies on")
    v = verifier if isinstance(verifier, Mapping) else {"identity": verifier.identity, "role": verifier.role,
                                                        "key_id": verifier.key_id}
    return {"format": EVIDENCE_FORMAT, "ref": ref, "obligation_id": obligation_id, "candidate": candidate,
            "outcome": outcome, "observations": [dict(o) for o in observations], "rationale": rationale,
            "signer": dict(v), "owner_confirmation": None, "signature": None}


def _evidence_body(record: Mapping[str, Any]) -> dict:
    """What the owner confirms: the record without confirmation and signature."""
    return {k: v for k, v in record.items() if k not in ("owner_confirmation", "signature")}


def _evidence_signed_payload(record: Mapping[str, Any]) -> dict:
    """What the verifier signs: the body AND the owner confirmation, including confirmed_at, which is the
    verification time used for freshness. Nothing a resolver reads is outside the signature."""
    return {k: v for k, v in record.items() if k != "signature"}


def _evidence_phrase(body: Mapping[str, Any]) -> str:
    return "SIGN " + record_digest(body).split(":", 1)[1][:16]


def _parse_utc(value: Any) -> datetime | None:
    """A strict UTC timestamp YYYY-MM-DDTHH:MM:SSZ, else None."""
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def sign_evidence(record: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str],
                  *, now: str | None = None) -> dict:
    """Run on the verifier's own account with the INDEPENDENT_VERIFIER credential, after the owner types the exact
    confirmation phrase for this record's digest. The builder never holds this credential."""
    if record.get("format") != EVIDENCE_FORMAT or record.get("signature") is not None:
        raise ValidationError("not an unsigned exit-evidence record")
    if credential.role != INDEPENDENT_VERIFIER:
        raise PolicyDenied(f"a {credential.role} credential cannot sign exit evidence")
    s = record.get("signer") or {}
    if (s.get("identity"), s.get("role"), s.get("key_id")) != (credential.identity, credential.role,
                                                               credential.key_id):
        raise PolicyDenied("record names another signer, role or key")
    if record.get("owner_confirmation") is not None:
        raise ValidationError("not an unsigned exit-evidence record")
    body = _evidence_body(record)
    phrase = _evidence_phrase(body)
    confirmed_at = now or _now()
    if _parse_utc(confirmed_at) is None:
        raise ValidationError("confirmed_at must be a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    typed = confirm(f"Obligation {record['obligation_id']} {record['outcome']}\nCandidate {record['candidate']}\n"
                    f"Observations: {len(record['observations'])}\nRecord digest {record_digest(body)}\n\n"
                    f"Type exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("owner did not confirm this exact record; nothing signed")
    out = {**record, "owner_confirmation": {"confirmed": True, "phrase": phrase,
                                            "record_body_digest": record_digest(body),
                                            "confirmed_at": confirmed_at}, "signature": None}
    from asmh.evals.admission import _mac
    return {**out, "signature": _mac(credential._key, _evidence_signed_payload(out))}


class SignedEvidenceResolver:
    """A trusted EvidenceResolver for phase_exit_decision: resolves a ref to a record signed by an ACTIVE
    INDEPENDENT_VERIFIER key of the register (keys held by the verifier on the owner's evaluation account).
    Anything unsigned, unknown, revoked, mis-roled or tampered resolves as untrusted."""

    def __init__(self, trust: ReviewerTrust, records: Iterable[Mapping[str, Any]], *,
                 now: datetime | None = None):
        self.trust = trust
        self.records = {r.get("ref"): r for r in records}
        self.now = now

    def resolve(self, ref: str):
        import hmac as _hmac
        from asmh.evals.admission import _mac
        from asmh.evals.exit_report import EvidenceRecord
        r = self.records.get(ref)
        if r is None:
            return None
        s = r.get("signer") or {}
        oc = r.get("owner_confirmation")
        oc = oc if isinstance(oc, Mapping) else {}
        verified_at = _parse_utc(oc.get("confirmed_at"))
        now = self.now or datetime.now(timezone.utc)
        trusted = False
        try:
            key = self.trust.key_for(s.get("identity"), INDEPENDENT_VERIFIER, s.get("key_id"))
            body = _evidence_body(r)
            trusted = (r.get("format") == EVIDENCE_FORMAT and s.get("role") == INDEPENDENT_VERIFIER
                       and isinstance(r.get("signature"), str)
                       and oc.get("confirmed") is True
                       and oc.get("record_body_digest") == record_digest(body)
                       and oc.get("phrase") == _evidence_phrase(body)
                       and verified_at is not None and verified_at <= now + MAX_CLOCK_SKEW
                       and _hmac.compare_digest(r["signature"], _mac(key, _evidence_signed_payload(r))))
        except PolicyDenied:
            trusted = False
        # An untrusted record keeps the epoch so it can never look fresh; a trusted one carries the SIGNED time.
        at = verified_at if (trusted and verified_at is not None) else datetime(1970, 1, 1, tzinfo=timezone.utc)
        return EvidenceRecord(ref=ref, obligation_id=r.get("obligation_id"), candidate_digest=r.get("candidate"),
                              outcome=r.get("outcome"), verified_at=at, verifier=s.get("identity"), trusted=trusted)
