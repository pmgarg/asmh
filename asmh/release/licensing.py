"""S4.5.4: licence obligations, the NOTICE file of a release, verbatim matches with licensed code (FR-AD-05; LLD C04.8)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.release._refuse import not_built


def licence_refusal(manifest: Mapping[str, Any], admissions: Sequence[Mapping[str, Any]]) -> str | None:
    """Why the release's licences are not in order: no NOTICE of exactly these dependencies, or a copyleft obligation still open."""
    not_built("S4.5.4", "licence check of a release")


def verbatim_refusal(files: Mapping[str, bytes], index: Any) -> str | None:
    """For the merge decision: the first file with a verbatim match with code under an incompatible licence, or None."""
    not_built("S4.5.4", "licence scan of generated code")
