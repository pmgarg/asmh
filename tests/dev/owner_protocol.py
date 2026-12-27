"""The evaluation protocol of a paid run under the owner's own signed review (owner decision EV2-09 of 2026-12-27: "Require the owner's
real, registered signature for the paid protocol, bound to its exact version and scope. Test keys are allowed only in explicitly
labelled free development tests").

* **The record.** ``governance/reviews/evaluation-protocol/<digest>-<reservation>.json`` on the PROTECTED governance ref: the output of
  ``tools/reviewer_cli.py protocol-review --scope <ledger reservation>``, merged by the owner. The dispatched checkout's copy is never read.
* **What it must say.** APPROVED, for exactly the digest of the protocol this checkout packages, for exactly this ledger reservation, by a
  person who is an ACTIVE OWNER_APPROVER of the same ref's reviewer register (no builder can hold such a key), whose key has not expired,
  dated neither in the future nor before that key was made.

Fail closed: anything else refuses the run before the trial opens, so it uses no reservation."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from tests.dev.owner_policy import GOVERNANCE_REF, ROOT, OwnerPolicyRefused, protected_register

CLOCK_SKEW = timedelta(minutes=10)              # between the owner's machine and the runner
REVIEWS_DIR = "governance/reviews/evaluation-protocol"
REGISTER_PATH = "governance/reviewers/register.json"


class OwnerProtocolRefused(OwnerPolicyRefused):
    pass


def review_path(digest: str, reservation: str) -> str:
    return f"{REVIEWS_DIR}/{digest.removeprefix('sha256:')[:12]}-{reservation.removeprefix('reservation:')}.json"


@dataclass(frozen=True)
class OwnerProtocol:
    protocol: Mapping[str, Any]
    review: Any                          # asmh.evals.protocol.ProtocolReview, verified
    source: str

    def problems(self, reservation: str, trust: Any) -> list[str]:
        """Why this review does not cover a paid run on `reservation` now; `trust`: the governance reviewer register."""
        from asmh.core.api import utc_of
        from asmh.evals.api import OWNER_APPROVER, protocol_digest
        r, out = self.review, []
        if not getattr(r, "verified", False):
            return ["the review of the evaluation protocol is not a verified owner-signed record"]
        if r.decision != "APPROVED":
            out.append(f"the owner's decision on the evaluation protocol is {r.decision}")
        if r.protocol_digest != protocol_digest(self.protocol):
            out.append("the owner approved another version of the evaluation protocol")
        when, key = utc_of(r.reviewed_at), trust.register.find(r.reviewer, OWNER_APPROVER, r.signer_key_id) or {}
        made = utc_of(key.get("provisioned_at"))
        if when is None or when > datetime.now(timezone.utc) + CLOCK_SKEW or (made is not None and when < made - CLOCK_SKEW):
            out.append(f"the owner's approval is dated {r.reviewed_at}: in the future, or before the key that signed it was made")
        if reservation not in r.scope:
            out.append(f"the owner's approval of the evaluation protocol is not for {reservation} but for {list(r.scope) or 'no paid run'}")
        return out + r.authority_problems(trust)

    def as_report(self) -> dict:
        r = self.review
        return {"key": "GOVERNANCE", "reviewer": r.reviewer, "key_id": r.signer_key_id, "protocol_digest": r.protocol_digest,
                "scope": list(r.scope), "reviewed_at": r.reviewed_at, "source": self.source}


def owner_signed_protocol(reservation: str, *, also: Sequence[str] = (), record: bytes | None = None, register: bytes | None = None,
                          root: Path = ROOT) -> OwnerProtocol:
    """The packaged protocol with the owner's review of it for `reservation` and for every reservation in `also` (the paired baseline's).
    `record` and `register` exist for the tests; a run passes neither."""
    from asmh.core.api import AsmhError, thaw
    from asmh.evals.api import load_protocol, protocol_digest
    from asmh.evals.protocol import verify_protocol_review
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    proto = thaw(load_protocol())
    sign = " ".join(f"--scope {x}" for x in (reservation, *also))
    path = review_path(protocol_digest(proto), reservation)
    source = f"{GOVERNANCE_REF}:{path}" if record is None else "given"
    try:
        raw = protected_register(root, path) if record is None else record
    except OwnerPolicyRefused as e:
        raise OwnerProtocolRefused(f"the evaluation protocol {protocol_digest(proto)} has no owner-signed review for {reservation} "
                                   f"(tools/reviewer_cli.py protocol-review {sign}): {e}") from None
    try:
        trust = ReviewerTrust(ReviewerRegister(json.loads(protected_register(root, REGISTER_PATH) if register is None else register)["entries"]))
        got = OwnerProtocol(proto, verify_protocol_review(json.loads(raw), trust), source)
    except (AsmhError, KeyError, TypeError, ValueError, RecursionError) as e:
        raise OwnerProtocolRefused(f"the review {source} of the evaluation protocol is refused: {e}") from None
    if problems := list(dict.fromkeys(p for x in (reservation, *also) for p in got.problems(x, trust))):
        raise OwnerProtocolRefused(f"{source}: " + "; ".join(problems))
    return got
