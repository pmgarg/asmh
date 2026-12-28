"""K1 proposal kinds: who may submit what (contracts/proposal-kinds.yaml), with the overlay of CR-0110.

CR-0110 (R31, RV30-INC-b): an incident creates its own OPERATIONS task, and only that task may add the REPAIR tasks of the incident
(LLD C16). The frozen contract lists no OPERATIONS task for `task_graph.update`, so no repair could ever be planned. The overlay adds
the pair from phase 6 on. It opens nothing else: `asmh.sched.admission` lets an OPERATIONS task add only REPAIR tasks that name the
incident it belongs to."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from asmh.core.enablement import RUNTIME_PHASE

OVERLAY = "CR-0110.k1-incident-repair-planner.json"


@lru_cache(maxsize=None)
def proposal_kinds(phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """kind -> its entry ({roles, task_kinds, ...}) as in force at `phase`."""
    core = resources.files("asmh.core")
    kinds = yaml.safe_load(core.joinpath("contracts", "proposal-kinds.yaml").read_text(encoding="utf-8"))["kinds"]
    overlay = json.loads(core.joinpath("overlays", OVERLAY).read_text(encoding="utf-8"))
    if phase >= overlay["from_phase"]:
        for kind, more in overlay["add_task_kinds"].items():
            kinds[kind]["task_kinds"] = [*kinds[kind]["task_kinds"], *more]
    return kinds


__all__ = ["OVERLAY", "proposal_kinds"]
