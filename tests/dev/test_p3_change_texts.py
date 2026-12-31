"""The overlay files of CR-0121 and CR-0122 (approved by the owner on 31 December 2026) are deployed with exactly the approved content, apply to the frozen
contracts of today, mean what their texts say, and count from phase 3."""
from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path

import pytest

from asmh.adapters.proposal_tool import body_schema
from asmh.core.api import changed_body_key, proposal_form
from asmh.discovery.api import CHECK
from asmh.gates import catalogue as C
from asmh.knowledge.lifecycle import EntryKind
from asmh.schemas import overlays

HERE = Path(__file__).resolve().parents[2] / "candidates" / "phase3"
MEMORY, REPORT = "proposals/memory-propose.cr-0122.schema.json", "proposals/discovery-report-submit.cr-0121.schema.json"
APPROVED = {      # what the owner's yes names (TWELVE-TEXTS-2026-12-31.md)
    "CR-0121.gate-product-validation.json": "5373d8c8d043c0e9e9f23744a4232d8a2a24d9b151c1347a911f788019f11b67",
    "CR-0121.k5-validation-plan.json": "b353835a8aebc34af0b000be28f7372cbb27f4906cdeeab6c461e0574d49051c",
    "CR-0122.k5-knowledge-kinds.json": "754550969cbd5aaea70d88ab85c43a2d010d95ec511d4e360625f05a07b7d5bd"}


@pytest.mark.parametrize("name", APPROVED)
def test_what_is_deployed_is_what_the_owner_approved(name):
    raw = (HERE / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == APPROVED[name]
    approved, deployed = json.loads(raw), json.loads(resources.files("asmh.core").joinpath("overlays", name).read_text())
    said = ("status", "decision")                                    # the only words that the yes itself changes
    assert {k: v for k, v in approved.items() if k not in said} == {k: v for k, v in deployed.items() if k not in said}
    assert set(approved) == set(deployed) and deployed["status"].startswith("APPROVED")
    assert name in (*overlays.APPROVED_PATCH_OVERLAY_SETS, *C.GATE_ITEM_OVERLAYS)


def test_below_phase_3_nothing_of_them_is_in_force():
    for kind, key, field in (("memory.propose", MEMORY, "bound_versions"), ("discovery_report.submit", REPORT, "product_validation_plan")):
        assert [changed_body_key(kind, p) for p in (1, 2, 3, 6)] == [None, None, key, key]
        assert proposal_form(kind, 2) is None and proposal_form(kind, 3) is not None
        assert [field in json.dumps(body_schema(kind, phase=p)) for p in (2, 3)] == [False, True]
    items = [{i.id for i in C.with_gate_item_overlays(C.core_catalogue(), p).items} for p in (1, 2, 3, 4)]
    assert ["PVP-1" in i for i in items] == [False, False, True, True] and all("SEC-RSK-1" in i for i in items)


@pytest.fixture(scope="module")
def schemas():
    return overlays.k5_with_overlays()


@pytest.mark.parametrize("kind", [k.value for k in EntryKind])
def test_every_kind_of_the_design_can_be_proposed_and_nobody_can_claim_a_status(schemas, kind):
    note = {"entry_kind": kind, "text": "x", "origin_run": "run_01J00000000000000000000000", "data_class": "SPEC"}
    versions = {**note, "bound_versions": ["fastapi@0.115.2"]}
    assert schemas.is_valid(MEMORY, versions)
    assert schemas.is_valid(MEMORY, note) is (kind != "COMPATIBILITY")
    for bad in ({"status": "VERIFIED"}, {"evidence_ref": {}}, {"fresh_until": "2030-01-01T00:00:00Z"}, {"bound_versions": ["fastapi"]},
                {"bound_versions": []}, {"supersedes": "the old one"}):
        assert not schemas.is_valid(MEMORY, {**versions, **bad}), bad


def test_the_gate_item_is_mandatory_never_waivable_and_decided_by_the_controller():
    before = C.core_catalogue()
    after = C.apply_gate_item_overlay(before, C.read_gate_item_overlay("CR-0121.gate-product-validation.json"))
    (item,) = [i for i in after.items if i.id not in before.item_ids()]
    assert (item.gate, item.id, item.mandatory, item.waivable, item.check) == ("OPERATIONS", "PVP-1", True, False, CHECK)
    assert after.gates["OPERATIONS"]["stage"] == "PRODUCTION"


@pytest.mark.parametrize("phase,there", [(2, False), (3, True)])
def test_the_gate_of_a_composed_plane_asks_for_the_acceptance_from_phase_3(phase6_data, phase, there):
    from types import SimpleNamespace

    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as IF
    p = IF.Platform(InMemoryStateStore(), IF.Clock(), deployed_phase=phase, enabled_phase=phase)
    svc = p.cp.gates("prj_01J00000000000000000000001", inputs=None, evidence_store=SimpleNamespace(on_revocation=lambda told: None))
    assert ("PVP-1" in svc.catalogue.item_ids()) is there
