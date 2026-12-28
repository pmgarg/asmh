"""K1 proposal kinds: who may submit what (contracts/proposal-kinds.yaml), with the overlays of CR-0110 and CR-0150.

CR-0110 (R31, RV30-INC-b): an incident creates its own OPERATIONS task, and only that task may add the REPAIR tasks of the incident
(LLD C16). The frozen contract lists no OPERATIONS task for `task_graph.update`, so no repair could ever be planned. The overlay adds
the pair from phase 6 on. It opens nothing else: `asmh.sched.admission` lets an OPERATIONS task add only REPAIR tasks that name the
incident it belongs to.

CR-0150 (FR-TG-14, S5.4.3; not approved): the kind `coordination_notice.submit`, from phase 5 on. The frozen message form
(events/proposal.schema.json) names every kind, so a proposal of an added kind is checked by a copy of that form with the kind and its
body schema added (`proposal_form`); every other proposal, and every proposal below that phase, is checked by the frozen one."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from asmh.core.enablement import RUNTIME_PHASE
from asmh.schemas import k5, validator_for

OVERLAY = "CR-0110.k1-incident-repair-planner.json"
NOTICE_OVERLAY = "CR-0150.k1-coordination-notice.json"
FORM = "events/proposal.schema.json"


@lru_cache(maxsize=None)
def _overlay(name: str) -> dict[str, Any]:
    return json.loads(resources.files("asmh.core").joinpath("overlays", name).read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def proposal_kinds(phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """kind -> its entry ({roles, task_kinds, ...}) as in force at `phase`."""
    core = resources.files("asmh.core")
    kinds = yaml.safe_load(core.joinpath("contracts", "proposal-kinds.yaml").read_text(encoding="utf-8"))["kinds"]
    overlay, added = _overlay(OVERLAY), _overlay(NOTICE_OVERLAY)
    if phase >= overlay["from_phase"]:
        for kind, more in overlay["add_task_kinds"].items():
            kinds[kind]["task_kinds"] = [*kinds[kind]["task_kinds"], *more]
    if phase >= added["from_phase"]:
        kinds |= added["add_kinds"]
    return kinds


@lru_cache(maxsize=64)                  # `kind` may be any text an agent sent
def added_body_schema(kind: str) -> dict[str, Any] | None:
    """The body schema of a kind that an overlay adds; None: the kind's schema is the frozen contract's, or there is no such kind."""
    name = _overlay(NOTICE_OVERLAY)["body_schemas"].get(kind)
    return None if name is None else json.loads(resources.files("asmh.schemas").joinpath("overlays", name).read_text(encoding="utf-8"))


@lru_cache(maxsize=64)                  # `kind` may be any text an agent sent
def proposal_form(kind: str, phase: int = RUNTIME_PHASE) -> Any | None:
    """The validator of a whole proposal of the added `kind`, where it is in force at `phase`; None: the frozen form decides."""
    body = added_body_schema(kind)
    if body is None or kind not in proposal_kinds(phase):
        return None
    form = k5().schema(FORM)
    form["$id"] = form["$id"].replace("proposal.schema", f"proposal.{_overlay(NOTICE_OVERLAY)['cr'].lower()}.schema")
    form["properties"]["kind"]["enum"].append(kind)
    form["allOf"].append({"if": {"properties": {"kind": {"const": kind}}, "required": ["kind"]},
                          "then": {"properties": {"body": {"$ref": body["$id"]}}}})
    return validator_for(form, registry=k5().registry.with_contents([(body["$id"], body)]))


__all__ = ["NOTICE_OVERLAY", "OVERLAY", "added_body_schema", "proposal_form", "proposal_kinds"]
