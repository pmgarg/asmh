"""The evaluation protocol of a paid run under the owner's own signed review (owner decision EV2-09 of 2026-12-27: "Require the owner's
real, registered signature for the paid protocol, bound to its exact version and scope. Test keys are allowed only in explicitly
labelled free development tests").

* **The record.** ``governance/reviews/evaluation-protocol/<digest>-<reservation>.json`` on the PROTECTED governance ref: the output of
  ``tools/reviewer_cli.py protocol-review --scope <run>``, merged by the owner. The dispatched checkout's copy is never read.
* **What it must say.** APPROVED, for exactly the digest of the protocol this checkout packages, for exactly this run
  (asmh.evals.protocol.paid_run_scope: ledger reservation, candidate commit and tree, policy bundle, budget, program and model), by a person who is an ACTIVE OWNER_APPROVER of the same ref's reviewer register (no builder can hold such a key), whose key has not expired,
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
class PaidRun:
    """What a paid or protected run is about to do: `budget_usd` for the whole trial, the `program` started, the `model` it calls."""
    reservation: str
    budget_usd: float
    program: str
    model: str = "none"

    def scope(self, root: Path = ROOT) -> dict:
        from asmh.evals.protocol import checkout_scope
        return checkout_scope(root, reservation=self.reservation, budget_usd=self.budget_usd, program=self.program, model=self.model)

    def __str__(self) -> str:                    # as the owner's command takes it
        return f"{self.reservation},usd={self.budget_usd:g},program={self.program},model={self.model}"


@dataclass(frozen=True)
class OwnerProtocol:
    protocol: Mapping[str, Any]
    review: Any                          # asmh.evals.protocol.ProtocolReview, verified
    source: str
    run: PaidRun                         # what this process runs; every check asks for it again

    def problems(self, trust: Any, *, run: PaidRun | None = None, policy_digest: str | None = None, root: Path = ROOT) -> list[str]:
        """Why this review does not cover `run` (default: this process's own) now; `trust`: the governance reviewer register;
        `policy_digest`: the bundle that is active on the plane, once there is one."""
        from asmh.core.api import AsmhError, utc_of
        from asmh.evals.api import OWNER_APPROVER, protocol_digest
        from asmh.evals.protocol import scope_problems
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
        try:
            now = (run or self.run).scope(root)
            out += scope_problems(r, now if policy_digest is None else {**now, "policy_digest": policy_digest})
        except AsmhError as e:
            out.append(str(e))
        return out + r.authority_problems(trust)

    def as_report(self) -> dict:
        from asmh.core.api import thaw
        r = self.review
        return {"key": "GOVERNANCE", "reviewer": r.reviewer, "key_id": r.signer_key_id, "protocol_digest": r.protocol_digest,
                "scope": thaw(r.scope), "reviewed_at": r.reviewed_at, "source": self.source}


def owner_signed_protocol(run: PaidRun, *, also: Sequence[PaidRun] = (), record: bytes | None = None, register: bytes | None = None,
                          root: Path = ROOT) -> OwnerProtocol:
    """The packaged protocol with the owner's review of it for `run` and for every run in `also` (the paired baseline's).
    `record` and `register` exist for the tests; a run passes neither."""
    from asmh.core.api import AsmhError, thaw
    from asmh.evals.api import load_protocol, protocol_digest
    from asmh.evals.protocol import verify_protocol_review
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    proto = thaw(load_protocol())
    sign = " ".join(f"--scope {x}" for x in (run, *also))
    path = review_path(protocol_digest(proto), run.reservation)
    source = f"{GOVERNANCE_REF}:{path}" if record is None else "given"
    try:
        raw = protected_register(root, path) if record is None else record
    except OwnerPolicyRefused as e:
        raise OwnerProtocolRefused(f"the evaluation protocol {protocol_digest(proto)} has no owner-signed review for {run.reservation} "
                                   f"(tools/reviewer_cli.py protocol-review {sign}): {e}") from None
    try:
        trust = ReviewerTrust(ReviewerRegister(json.loads(protected_register(root, REGISTER_PATH) if register is None else register)["entries"]))
        got = OwnerProtocol(proto, verify_protocol_review(json.loads(raw), trust), source, run)
    except (AsmhError, KeyError, TypeError, ValueError, RecursionError) as e:
        raise OwnerProtocolRefused(f"the review {source} of the evaluation protocol is refused: {e}") from None
    if problems := list(dict.fromkeys(p for x in (run, *also) for p in got.problems(trust, run=x, root=root))):
        raise OwnerProtocolRefused(f"{source}: " + "; ".join(problems))
    return got
