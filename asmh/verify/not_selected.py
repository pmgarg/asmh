"""Which verified build work stays out of the product on purpose: the candidates that lost the selection of their N-version group (C03.8, SR-19).
Read from the records of the integration controller only (asmh.sched.nversion writes them)."""
from __future__ import annotations

from typing import Any

SELECTION = "nversion_selection"


def not_selected(view: Any, project_id: str) -> set[str]:
    """The candidates that lost their group's selection. They are no build work that is missing from the increment, no verified build of a
    criterion, and nobody builds them again when the environment changes."""
    won = {p.data["group_id"]: p.data["winner"] for p in view.projections(f"record:{SELECTION}")
           if p.data.get("project_id") == project_id and p.data.get("winner")}
    return {t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
            and (g := (t.data.get("nversion_group") or {}).get("group_id")) in won and t.entity_id != won[g]} if won else set()


__all__ = ["SELECTION", "not_selected"]
