"""Authenticated, digest-bound task admission for the evaluation runner (review 03 blocking item).

The runner no longer trusts a caller's list of task ids or test ids. Every task of a comparison needs a
`SignedAdmission` issued by an evaluation-service `AdmissionAuthority` and verified by an `AdmissionVerifier` that
holds the trusted issuer keys:

* the admission binds the task id, the task digest, the set, the admitted hidden-test ids (flaky tests already
  excluded, from the validity record) and the digest of the K5 manifest that lists them;
* ACCEPTANCE_ELIGIBLE needs a relevance attestation signed by an authenticated reviewer credential (a reviewer key in
  the verifier's reviewer register, never a builder identity), bound to the same task digest and test set; a
  reviewer name in a file is not separation of duties;
* the public issuer (zone PUBLIC, public corpus) can never issue a SEALED admission; only a Z6 issuer (the private
  evaluator-only loader, asmh/evals/z6.py) can, and public relevance reviews cannot make a sealed task eligible;
* the runner gives the executor exactly the admitted tests and derives each trial's score from the reported outcome
  of exactly those tests; a caller-supplied subset or an executor-supplied score cannot define success.

Keys are held by the services (environment or KMS), never stored in the repository; tests use fixture keys.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, one_person, record_digest, thaw
from asmh.evals.reviewers import RELEVANCE_REVIEWER, ReviewerTrust

ISSUER_ZONES = ("PUBLIC", "Z6")
ADMISSIONS = ("ACCEPTANCE_ELIGIBLE", "DESCRIPTIVE_ONLY")
SETS = ("TRAINING", "VALIDATION", "PUBLIC_DEV", "SEALED")
BUILDER_IDENTITIES = ("builder", "asmh-builder", "claude-builder", "claude")
MIN_KEY = 32


def _mac(key: bytes, body: Any) -> str:
    return hmac.new(key, record_digest(body).encode(), hashlib.sha256).hexdigest()


def _key(key: bytes, what: str) -> bytes:
    if not isinstance(key, bytes) or len(key) < MIN_KEY:
        raise ValidationError(f"{what} key must be at least {MIN_KEY} bytes")
    return key


@dataclass(frozen=True)
class ReviewAttestation:
    """A signed statement by an authenticated signer that every listed test is RELEVANT to the task's stated
    behaviour (verdict RELEVANT_ALL). Review 04: it also binds the signer's role and key id, the technical review
    author (who wrote the review; distinct from the signer, who holds the credential) and the digest of the
    owner-confirmed review record it was signed from (asmh/evals/reviewers.py)."""
    task_digest: str
    tests: tuple[str, ...]
    reviewer: str                  # authenticated signer identity
    verdict: str                   # RELEVANT_ALL admits; any other verdict is a signed record that admits nothing
    signature: str = ""
    role: str = "RELEVANCE_REVIEWER"
    key_id: str = ""
    review_author: str = ""
    record_digest: str = ""

    def body(self) -> dict:
        return {"task_digest": self.task_digest, "tests": sorted(self.tests), "reviewer": self.reviewer,
                "verdict": self.verdict, "role": self.role, "key_id": self.key_id,
                "review_author": self.review_author, "record_digest": self.record_digest}


class ReviewerCredential:
    """Held by an independent reviewer or the owner's signing account (never the builder). Signs attestations.
    The real key is read from a protected credential file (asmh/evals/reviewers.py), never passed on a command line."""

    def __init__(self, identity: str, key: bytes, *, role: str = "RELEVANCE_REVIEWER", key_id: str = "",
                 signer: Callable[[Any], str] | None = None):
        if one_person(identity) in BUILDER_IDENTITIES:
            raise PolicyDenied("a builder identity cannot hold a reviewer credential")
        self.identity, self.role, self.key_id = identity, role, key_id
        self._sign = signer if signer is not None else (lambda body, k=_key(key, "reviewer"): _mac(k, body))

    def attest(self, task_digest: str, tests: tuple[str, ...], *, verdict: str = "RELEVANT_ALL",
               review_author: str = "", record_digest: str = "") -> ReviewAttestation:
        a = ReviewAttestation(task_digest, tuple(sorted(tests)), self.identity, verdict, "", self.role, self.key_id,
                              review_author, record_digest)
        return ReviewAttestation(**{**a.__dict__, "signature": self._sign(a.body())})


@dataclass(frozen=True)
class TaskAdmission:
    task_id: str
    task_digest: str
    set: str
    admitted_tests: tuple[str, ...]
    manifest_digest: str
    admission: str
    reviewer: str | None
    issuer: str
    issuer_zone: str
    set_id: str | None = None          # the registered set (required for SEALED: the runner reserves it)

    def body(self) -> dict:
        return {"set_id": self.set_id, "task_id": self.task_id, "task_digest": self.task_digest, "set": self.set,
                "admitted_tests": sorted(self.admitted_tests), "manifest_digest": self.manifest_digest,
                "admission": self.admission, "reviewer": self.reviewer, "issuer": self.issuer,
                "issuer_zone": self.issuer_zone}


@dataclass(frozen=True)
class SignedAdmission:
    admission: TaskAdmission
    signature: str

    def digest(self) -> str:
        return record_digest({"body": self.admission.body(), "signature": self.signature})


class AdmissionVerifier:
    """Trusted issuer keys and the reviewer register. Verifies admissions and attestations."""

    def __init__(self, issuers: Mapping[str, tuple[bytes, str]], reviewers: "Mapping[str, bytes] | ReviewerTrust"):
        self._issuers = {}
        for ident, (key, zone) in issuers.items():
            if zone not in ISSUER_ZONES:
                raise ValidationError(f"issuer {ident}: zone must be one of {ISSUER_ZONES}")
            self._issuers[ident] = (_key(key, f"issuer {ident}"), zone)
        self._trust = reviewers if isinstance(reviewers, ReviewerTrust) else None
        self._reviewers = {}
        for ident, key in ({} if self._trust else reviewers).items():
            if one_person(ident) in BUILDER_IDENTITIES:
                raise PolicyDenied("a builder identity cannot be a registered reviewer")
            self._reviewers[ident] = _key(key, f"reviewer {ident}")

    def reviewer_registered(self, identity: str | None) -> bool:
        if self._trust is not None:
            return self._trust.active(identity, RELEVANCE_REVIEWER) is not None
        return identity in self._reviewers

    def verify_attestation(self, a: ReviewAttestation, task_digest: str, tests: tuple[str, ...]) -> None:
        if self._trust is not None:
            # register-backed (review 04): active entry for this identity, role and key id; revoked keys refused;
            # the register entry's algorithm decides how the signature is checked (SSH-ED25519 or HMAC)
            if a.role != RELEVANCE_REVIEWER:
                raise PolicyDenied(f"a {a.role} credential cannot attest relevance (separate credentials per role)")
            if not a.review_author or one_person(a.review_author) in BUILDER_IDENTITIES:
                raise PolicyDenied("attestation names no independent technical review author")
            if not a.record_digest:
                raise PolicyDenied("attestation is not bound to an owner-confirmed review record")
            self._trust.verify(a.reviewer, a.role, a.key_id, a.body(), a.signature, "relevance attestation")
        else:
            key = self._reviewers.get(a.reviewer)
            if key is None:
                raise PolicyDenied(f"reviewer {a.reviewer!r} is not an authenticated, registered reviewer")
            if not hmac.compare_digest(a.signature, _mac(key, a.body())):
                raise PolicyDenied("relevance attestation signature invalid")
        if a.verdict != "RELEVANT_ALL" or a.task_digest != task_digest or sorted(a.tests) != sorted(tests):
            raise PolicyDenied("relevance attestation is not bound to this task digest and admitted test set")

    def verify(self, sa: SignedAdmission) -> TaskAdmission:
        a = sa.admission
        entry = self._issuers.get(a.issuer)
        if entry is None:
            raise PolicyDenied(f"admission issuer {a.issuer!r} is not trusted")
        key, zone = entry
        if not hmac.compare_digest(sa.signature, _mac(key, a.body())):
            raise PolicyDenied(f"admission of {a.task_id} has an invalid signature (forged or altered)")
        if a.issuer_zone != zone:
            raise PolicyDenied(f"admission of {a.task_id} claims zone {a.issuer_zone}, issuer is {zone}")
        if a.set == "SEALED" and zone != "Z6":
            raise PolicyDenied(f"SEALED task {a.task_id} admitted by a non-Z6 issuer")
        if a.set == "SEALED" and not a.set_id:
            raise PolicyDenied(f"SEALED task {a.task_id} admitted without its set id")
        if a.set not in SETS or a.admission not in ADMISSIONS or not a.admitted_tests:
            raise PolicyDenied(f"admission of {a.task_id} is malformed")
        if a.admission == "ACCEPTANCE_ELIGIBLE" and not self.reviewer_registered(a.reviewer):
            raise PolicyDenied(f"admission of {a.task_id} is ACCEPTANCE_ELIGIBLE without a registered reviewer")
        return a


class AdmissionAuthority:
    """The evaluation service's admission signer (one per zone). PUBLIC: the public corpus registry builder.
    Z6: the private evaluator-only loader. Issues an admission only from a VALID validity record and the K5
    manifest; ACCEPTANCE_ELIGIBLE only with a verified reviewer attestation and never for PUBLIC_DEV or TRAINING."""

    def __init__(self, identity: str, key: bytes, zone: str, verifier: AdmissionVerifier):
        if zone not in ISSUER_ZONES:
            raise ValidationError(f"zone must be one of {ISSUER_ZONES}")
        self.identity, self._key, self.zone, self._verifier = identity, _key(key, "issuer"), zone, verifier

    def issue(self, *, task_id: str, task_digest: str, set_: str, validity_status: str,
              admitted_tests: tuple[str, ...], manifest: Mapping[str, Any],
              attestation: ReviewAttestation | None = None, set_id: str | None = None) -> SignedAdmission:
        if validity_status != "VALID":
            raise PolicyDenied(f"{task_id}: only a VALID task can be admitted")
        if set_ == "SEALED" and self.zone != "Z6":
            raise PolicyDenied("public issuer cannot admit SEALED tasks (private evaluator-only loader required)")
        if set_ == "SEALED" and not set_id:
            raise PolicyDenied(f"{task_id}: a SEALED admission names its registered set")
        listed = {t for s in manifest["steps"] for t in [*s["fail_to_pass"], *s["pass_to_pass"]]}
        if listed != set(admitted_tests):
            raise PolicyDenied(f"{task_id}: admitted tests differ from the manifest's test lists")
        if manifest.get("task_id") != task_id or manifest.get("set") != set_:
            raise PolicyDenied(f"{task_id}: manifest belongs to another task or set")
        admission, reviewer = "DESCRIPTIVE_ONLY", None
        if attestation is not None:
            self._verifier.verify_attestation(attestation, task_digest, tuple(admitted_tests))
            if set_ in ("PUBLIC_DEV", "TRAINING"):
                raise PolicyDenied(f"{task_id}: {set_} tasks never count toward acceptance")
            admission, reviewer = "ACCEPTANCE_ELIGIBLE", attestation.reviewer
        a = TaskAdmission(task_id, task_digest, set_, tuple(sorted(admitted_tests)), record_digest(thaw(manifest)),
                          admission, reviewer, self.identity, self.zone, set_id)
        return SignedAdmission(a, _mac(self._key, a.body()))
