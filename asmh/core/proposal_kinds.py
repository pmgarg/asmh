"""K1 proposal kinds: who may submit what (contracts/proposal-kinds.yaml), with the overlays of CR-0110 and CR-0150.

CR-0110 (R31, RV30-INC-b): an incident creates its own OPERATIONS task, and only that task may add the REPAIR tasks of the incident
(LLD C16). The frozen contract lists no OPERATIONS task for `task_graph.update`, so no repair could ever be planned. The overlay adds
the pair from phase 6 on. It opens nothing else: `asmh.sched.admission` lets an OPERATIONS task add only REPAIR tasks that name the
incident it belongs to.

CR-0150 (FR-TG-14, S5.4.3; not approved): the kind `coordination_notice.submit`, from phase 5 on. The frozen message form
(events/proposal.schema.json) names every kind, so a proposal of an added kind is checked by a copy of that form with the kind and its
body schema added (`proposal_form`); every other proposal, and every proposal below that phase, is checked by the frozen one.

An approved addition to the body of a kind that exists (`changed_body_key`; CR-0121 and CR-0122 have one each, from phase 3 on) counts at every place that
reads a proposal: the agent's form, the shim, the run endpoint and the pipeline. Without it the agent could never send what the text allows."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from asmh.core.enablement import RUNTIME_PHASE
from asmh.core.interfaces import ValidationError
from asmh.schemas import SchemaSet, k5, overlays, validator_for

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


BODIES_FROM_PHASE = 3                 # CR-0121 and CR-0122: "from phase 3"; below it the frozen bodies are in force and no form shows the added fields


def changed_body_key(kind: str, phase: int = RUNTIME_PHASE) -> str | None:
    """The key (in overlays.k5_with_overlays()) of the approved addition to the body of `kind` at `phase`; None: the frozen body is in force."""
    if phase < BODIES_FROM_PHASE or kind not in proposal_kinds(phase):
        return None
    stem = "proposals/" + kind.replace(".", "-").replace("_", "-")
    found = [k for k in overlays.k5_with_overlays().keys() if k.startswith(stem + ".cr-")]
    if len(found) > 1:                      # two texts that change the same body: which one counts is nobody's guess
        raise ValidationError(f"{kind}: more than one approved addition to its form: {sorted(found)}")
    return found[0] if found else None


@lru_cache(maxsize=16)
def _changed_form(schemas: SchemaSet, frozen: str, key: str) -> Any:
    """The frozen form with the body of one kind read as `key`."""
    form = schemas.schema(FORM)
    refs = [c["then"]["properties"]["body"] for c in form["allOf"] if c["then"]["properties"]["body"]["$ref"] == f"../{frozen}"]
    if len(refs) != 1:
        raise ValidationError(f"the frozen proposal form does not name {frozen} once")
    refs[0]["$ref"] = f"../{key}"
    form["$id"] = form["$id"].replace("proposal.schema", f"proposal.{key.split('.')[1]}.schema")
    return validator_for(form, registry=schemas.registry)


def proposal_form(kind: str, phase: int = RUNTIME_PHASE) -> Any | None:
    """The validator of a whole proposal of `kind` where an approved text adds the kind at `phase`, or adds to its body; None: the frozen form decides."""
    if (key := changed_body_key(kind, phase)) is not None:
        return _changed_form(overlays.k5_with_overlays(), key.split(".cr-")[0] + ".schema.json", key)
    return _added_form(kind, phase)


@lru_cache(maxsize=64)                  # `kind` may be any text an agent sent
def _added_form(kind: str, phase: int) -> Any | None:
    body = added_body_schema(kind)
    if body is None or kind not in proposal_kinds(phase):
        return None
    form = k5().schema(FORM)
    form["$id"] = form["$id"].replace("proposal.schema", f"proposal.{_overlay(NOTICE_OVERLAY)['cr'].lower()}.schema")
    form["properties"]["kind"]["enum"].append(kind)
    form["allOf"].append({"if": {"properties": {"kind": {"const": kind}}, "required": ["kind"]},
                          "then": {"properties": {"body": {"$ref": body["$id"]}}}})
    return validator_for(form, registry=k5().registry.with_contents([(body["$id"], body)]))


__all__ = ["BODIES_FROM_PHASE", "NOTICE_OVERLAY", "OVERLAY", "added_body_schema", "changed_body_key", "proposal_form", "proposal_kinds"]
