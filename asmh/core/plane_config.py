"""What a control plane takes from the harness configuration (LLD-0.4), and the one place that says so (DEC28-06, FR-GT-03, CR-0003, CR-0004).

A plane enforces exactly the keys in ``ENFORCED``. A setting for any other key is refused by name: a restriction that is only read and
validated would look as if it held. Every other mandatory control has its fixed value in the plane's own code.

``gates.non_waivable_items`` closes further gate items to waivers. The closed items of a project are committed
(``record:gate_restrictions``), only ever grow, and are read from the same view as the decision by the three places that ask: the
request of a waiver, the guards of its approval, and the gate evaluation. Trusted: the process that composes the plane hands the
settings in; no agent and no request can write the record (a controller record has no proposal kind)."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.config import validate_partial
from asmh.core.interfaces import ValidationError

NON_WAIVABLE_ITEMS = "gates.non_waivable_items"
ENFORCED = frozenset({NON_WAIVABLE_ITEMS})
GATE_RESTRICTIONS = "gate_restrictions"


def closed_by(settings: Mapping[str, Any] | None) -> frozenset[str]:
    """The gate items these settings close to waivers. Refused: a key this plane does not enforce, an unknown item, a list that leaves
    out an item the contract closes."""
    if settings is None:
        return frozenset()
    if not isinstance(settings, Mapping):
        raise ValidationError("the settings of a control plane are a mapping")
    foreign = sorted(map(str, set(settings) - ENFORCED))
    if foreign:
        raise ValidationError(f"the control plane does not enforce {foreign} from a configuration: only {sorted(ENFORCED)} (its other controls "
                              "are fixed and cannot be set here)")
    validate_partial(settings)
    return frozenset(settings.get(NON_WAIVABLE_ITEMS) or ())


def closed_items(view: Any, project_id: str | None) -> frozenset[str]:
    """The gate items the project's committed configuration closes to waivers. ``view``: anything with ``projection`` or ``projections``."""
    if not project_id:
        return frozenset()
    get = view.projection if hasattr(view, "projection") else view.projections.get
    p = get(f"record:{GATE_RESTRICTIONS}", project_id)
    if p is None:
        return frozenset()
    if p.data.get("project_id") != project_id:
        raise ValidationError(f"the gate restrictions of {project_id} belong to another project")
    return frozenset(p.data["non_waivable_items"])
