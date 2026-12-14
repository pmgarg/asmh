"""Approved stack, templates, past ADRs and reviewed lessons (S3.2.2; FR-KN-02; LLD C20). PHASE 3 SKELETON.

The organisation's catalogue (where one exists) is a planning input: plans for eval projects cite the applicable
approved-stack entries (AT-FR-KN-02), the research depth selector treats a dependency outside the approved stack as
depth 2 (C09.1), and dependency admission (C19.5, phase 1) asks on a typosquat of a popular package outside it.
Validated lessons enter only through reviewed proposals (C20.1).

Every operation refuses with `Unavailable` until phase 3 is authorised and built: the skeleton never reports a
dependency as approved and never supplies a citation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.interfaces import Unavailable

STORY = "S3.2.2"


@dataclass(frozen=True)
class ApprovedStackEntry:
    entry_id: str
    category: str                  # language, framework, datastore, library, service, tool
    name: str
    versions: str                  # allowed version range
    profile: str | None            # e.g. web-saas; None = all profiles
    adr_refs: Sequence[str] = ()   # adr_<ULID> that approved it


@dataclass(frozen=True)
class CatalogueSnapshot:
    """A content-addressed, versioned read of the catalogue; plans and discovery reports cite its digest."""
    digest: str
    stack: Sequence[ApprovedStackEntry]
    template_refs: Sequence[Mapping[str, Any]]
    adr_refs: Sequence[str]


def _refuse(op: str) -> NoReturn:
    raise Unavailable(f"C20 organisational catalogue {op}: phase 3 is not authorised; {STORY} is a fail-closed "
                      f"skeleton", story=STORY, phase=3)


class OrganisationCatalogue:

    def snapshot(self, organisation_id: str) -> CatalogueSnapshot:
        _refuse("snapshot")

    def is_approved(self, snapshot: CatalogueSnapshot, name: str, version: str) -> bool:
        _refuse("is_approved")

    def citations(self, snapshot: CatalogueSnapshot, plan: Mapping[str, Any]) -> Sequence[str]:
        """The approved-stack entries a plan must cite; a plan choice with no entry is a research seed (C09.1)."""
        _refuse("citations")

    def propose_lesson(self, token: Any, body: Mapping[str, Any]) -> str:
        """A lesson enters the catalogue only through a reviewed proposal (FR-KN-02; status per C20.1)."""
        _refuse("propose_lesson")
