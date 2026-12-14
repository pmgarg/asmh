"""C20.1 knowledge lifecycle (S3.3.1; FR-KN-03; LLD C20.1; P03 §5.4, P04). PHASE 3 SKELETON.

Phase 1 delivers per-project memory with proposal-only writes (workstream B: `asmh.thread` ProjectMemory, S1.12.3,
FR-KN-01; entry kinds DECISION, CONVENTION, LESSON). Phase 3 extends the kinds and adds evidence, freshness and status:
PROPOSED -> VERIFIED needs evidence (a verified run, an accepted ADR or a human approval), entries are superseded never
edited, and stale, superseded or retired entries are not served to the context builder.

Every operation refuses with `Unavailable` until phase 3 is authorised and built: nothing is promoted and nothing is
served from here. The K5 memory.propose schema still has only three kinds and no status, evidence or freshness
(CR candidate CR-P3-3 in the phase 3 build plan); the enums below are the LLD's lists, not a new contract.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, NoReturn, Sequence

from asmh.core.interfaces import Unavailable

STORY = "S3.3.1"


class EntryKind(str, Enum):
    DECISION = "DECISION"
    CONVENTION = "CONVENTION"
    LESSON = "LESSON"
    PATTERN = "PATTERN"
    ANTI_PATTERN = "ANTI_PATTERN"
    FAILED_APPROACH = "FAILED_APPROACH"     # what was tried, why it failed, evidence
    COMPATIBILITY = "COMPATIBILITY"         # combinations observed to work or fail, with versions
    DOMAIN_FACT = "DOMAIN_FACT"


class EntryStatus(str, Enum):
    PROPOSED = "PROPOSED"
    VERIFIED = "VERIFIED"
    SUPERSEDED = "SUPERSEDED"
    RETIRED = "RETIRED"


class PromotionBasis(str, Enum):
    """What may promote PROPOSED -> VERIFIED. An agent observation is not on this list."""
    VERIFIED_RUN = "VERIFIED_RUN"
    ACCEPTED_ADR = "ACCEPTED_ADR"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


@dataclass(frozen=True)
class KnowledgeEntry:
    entry_id: str
    project_id: str
    kind: EntryKind
    text: str
    data_class: str
    origin_run: str
    status: EntryStatus
    evidence_ref: Mapping[str, Any] | None
    fresh_until: str                       # RFC 3339; past it the entry is stale and not served
    bound_versions: Sequence[str] = ()     # e.g. dependency@version for COMPATIBILITY; retired versions make it stale
    supersedes: str | None = None


def _refuse(op: str) -> NoReturn:
    raise Unavailable(f"C20 knowledge lifecycle {op}: phase 3 is not authorised; {STORY} is a fail-closed skeleton",
                      story=STORY, phase=3)


class KnowledgeLifecycle:

    def propose(self, token: Any, body: Mapping[str, Any]) -> KnowledgeEntry:
        """Through ProjectMemory's proposal path only (schema, policy, provenance); always PROPOSED."""
        _refuse("propose")

    def promote(self, entry_id: str, basis: PromotionBasis, evidence_ref: Mapping[str, Any]) -> KnowledgeEntry:
        _refuse("promote")

    def supersede(self, entry_id: str, replacement: Mapping[str, Any]) -> KnowledgeEntry:
        _refuse("supersede")

    def retire(self, entry_id: str, reason: str) -> KnowledgeEntry:
        _refuse("retire")

    def servable(self, entries: Iterable[KnowledgeEntry], *, now: str,
                 retired_versions: Iterable[str] = ()) -> Sequence[KnowledgeEntry]:
        """What the context builder may serve: VERIFIED, fresh, not bound to a retired version."""
        _refuse("servable")
