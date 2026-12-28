"""S4.2.2 and S4.5.3: what a release that changes stored data must show (FR-RL-07, FR-OP-08; gate DATA, DAT-1; LLD C16.8)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.release._refuse import not_built


def data_gate_refusal(manifest: Mapping[str, Any], records: Sequence[Mapping[str, Any]], stores: Sequence[Mapping[str, Any]]) -> str | None:
    """Why DAT-1 is not met: a rehearsed migration, a verified backup and a reconciliation of exactly this release, and for every field with
    personal data its classification, minimisation, retention and deletion test. None: met."""
    not_built("S4.2.2", "data gate")


def derived_datasets(view: Any, project_id: str, dataset: str) -> tuple[str, ...]:
    """Every dataset derived from this one, at any distance, from the digital thread."""
    not_built("S4.5.3", "data lineage")
