"""The overlay files of CR-0121 and CR-0122 (not approved, candidates/phase3) apply to the frozen contracts of today and mean what their texts say.
Nothing under asmh/ reads them before the owner's approval."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.discovery.api import CHECK
from asmh.gates import catalogue as C
from asmh.knowledge.lifecycle import EntryKind
from asmh.schemas import overlays
from asmh.schemas.registry import SchemaSet

HERE = Path(__file__).resolve().parents[2] / "candidates" / "phase3"
MEMORY = "proposals/memory-propose.cr-0122.schema.json"


@pytest.fixture(scope="module")
def schemas():
    return overlaid_forms()


def overlaid_forms():
    deployed = overlays.k5_with_overlays()
    files = {k: deployed.schema(k) for k in deployed.keys()}
    for name in ("CR-0121.k5-validation-plan.json", "CR-0122.k5-knowledge-kinds.json"):
        text = json.loads((HERE / name).read_text())
        assert set(text) == overlays.SET_FIELDS and text["status"].startswith("PROPOSED")
        for p in text["patches"]:
            files[p["overlay_key"]] = overlays.apply_schema_patch(files[p["base_schema"]], {"cr": text["cr"], "status": text["status"], **p})
    return SchemaSet(files)


@pytest.mark.parametrize("kind", [k.value for k in EntryKind])
def test_every_kind_of_the_design_can_be_proposed_and_nobody_can_claim_a_status(schemas, kind):
    note = {"entry_kind": kind, "text": "x", "origin_run": "run_01J00000000000000000000000", "data_class": "SPEC"}
    versions = {**note, "bound_versions": ["fastapi@0.115.2"]}
    assert schemas.is_valid(MEMORY, versions)
    assert schemas.is_valid(MEMORY, note) is (kind != "COMPATIBILITY")
    for bad in ({"status": "VERIFIED"}, {"evidence_ref": {}}, {"fresh_until": "2030-01-01T00:00:00Z"}, {"bound_versions": ["fastapi"]},
                {"bound_versions": []}, {"supersedes": "the old one"}):
        assert not schemas.is_valid(MEMORY, {**versions, **bad}), bad


def test_the_gate_item_is_mandatory_never_waivable_and_decided_by_the_controller(monkeypatch):
    text = json.loads((HERE / "CR-0121.gate-product-validation.json").read_text())
    monkeypatch.setattr(C, "KNOWN_CHECKS", C.KNOWN_CHECKS | {CHECK})
    before = C.core_catalogue()
    after = C.apply_gate_item_overlay(before, text)
    (item,) = [i for i in after.items if i.id not in before.item_ids()]
    assert (item.gate, item.id, item.mandatory, item.waivable, item.check) == ("OPERATIONS", "PVP-1", True, False, CHECK)
    assert after.gates["OPERATIONS"]["stage"] == "PRODUCTION"


def test_no_deployed_list_names_a_text_that_is_not_approved():
    deployed = (*overlays.APPROVED_SCHEMA_OVERLAYS, *overlays.APPROVED_PATCH_OVERLAYS, *overlays.APPROVED_PATCH_OVERLAY_SETS, *C.GATE_ITEM_OVERLAYS)
    for f in HERE.glob("*.json"):
        assert f.name not in deployed or not json.loads(f.read_text())["status"].startswith("PROPOSED")
