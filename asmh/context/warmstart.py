"""Artifact warm-start from the verified baseline (S1.17.8; FR-CX-05; LLD C12.5; P01 HoH §4.3).

Every increment starts from the verified baseline the control plane holds (code commit, configuration digest, build
artifacts, evidence and capability register), never from a conversation. `start_increment` refuses a baseline whose
evidence does not verify, and always returns an EMPTY conversation: conversation continuation is a separate,
optimisable context strategy that stays off until the evaluation runner has measured it (phase 7, C17); it cannot be
switched on through this function.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping

from asmh.core.interfaces import PreconditionFailed, ValidationError, is_digest, record_digest
from asmh.context.bundle import CandidateItem


@dataclass(frozen=True)
class VerifiedBaseline:
    project_id: str
    commit: str                                   # 40-hex workspace commit of the verified increment
    config_digest: str
    build_artifacts: Mapping[str, str]            # ref -> digest
    evidence: tuple[str, ...]                     # evidence digests that make the baseline verified
    capability_register_digest: str

    def digest(self) -> str:
        return record_digest({"project_id": self.project_id, "commit": self.commit, "config": self.config_digest,
                              "build": dict(sorted(self.build_artifacts.items())), "evidence": sorted(self.evidence),
                              "capability_register": self.capability_register_digest})


@dataclass(frozen=True)
class IncrementStart:
    baseline_digest: str
    workspace_commit: str
    context_items: tuple[CandidateItem, ...]
    conversation: tuple = field(default=())        # always empty (FR-CX-05)
    continuation: str = "NONE"


def start_increment(baseline: VerifiedBaseline, *, verify_evidence: Callable[[str], bool]) -> IncrementStart:
    """`verify_evidence(digest)` is the evidence store's verification (E1.10, workstream B); any digest that does
    not verify, or no evidence at all, refuses the warm-start (fail closed)."""
    if len(baseline.commit) != 40 or any(c not in "0123456789abcdef" for c in baseline.commit):
        raise ValidationError("baseline commit must be a full 40-hex commit id")
    for d in (baseline.config_digest, baseline.capability_register_digest, *baseline.build_artifacts.values(),
              *baseline.evidence):
        if not is_digest(d):
            raise ValidationError(f"not a sha256 digest: {d!r}")
    if not baseline.evidence:
        raise PreconditionFailed("baseline has no evidence: it is not verified")
    bad = [d for d in baseline.evidence if not verify_evidence(d)]
    if bad:
        raise PreconditionFailed("baseline evidence does not verify", failed=bad)
    summary = ("Verified baseline " + baseline.digest() + "\n" + f"commit {baseline.commit}\n"
               f"config {baseline.config_digest}\ncapability register {baseline.capability_register_digest}\n"
               + "".join(f"build {r} {d}\n" for r, d in sorted(baseline.build_artifacts.items()))
               + "".join(f"evidence {d}\n" for d in sorted(baseline.evidence)))
    item = CandidateItem("EVIDENCE_SUMMARY", f"baseline/{baseline.digest()}", summary, "EVIDENCE_AUDIT", pinned=False)
    return IncrementStart(baseline.digest(), baseline.commit, (item,))
