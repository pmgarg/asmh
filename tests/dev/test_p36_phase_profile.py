"""CR-0135 (proposed): the entries of phases 3 to 6 in the owner's data profile, read by the real code from the proposed file. The file in force is
unchanged and admits nothing from phase 3 on (test_cr0048_phase2_profile.py)."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from asmh.core import data_admission as D

PROPOSED = Path(__file__).parent / "data/proposed/phase-profile.json"
APPROVED = "a2912d84ccbcfef52dddeabf7acad2c362ee5601ff109e93bd5d8012fc99632f"           # the digest that CR-0135 names


@pytest.fixture
def proposed(monkeypatch):
    in_force = json.loads(D.PHASE_PROFILE_PATH.read_text())
    monkeypatch.setattr(D, "PHASE_PROFILE_PATH", PROPOSED)
    monkeypatch.setattr(D, "PHASE_PROFILE_DIGEST", "sha256:" + APPROVED)
    return in_force


def test_phases_3_to_6_admit_what_phase_2_admits_and_no_customer_data(proposed):
    """NFR-PR-01"""
    assert hashlib.sha256(PROPOSED.read_bytes()).hexdigest() == APPROVED
    two = D.data_profile(2)
    assert two.problem is None
    for phase in (3, 4, 5, 6):
        assert dataclasses.replace(D.data_profile(phase), phase=2) == two
        assert D.class_refusal(["CUSTOMER_DATA"], phase) and D.class_refusal(["SOURCE_CODE"], phase) is None
        assert D.provenance_refusal("PRODUCTION", phase) and D.provenance_refusal("PUBLIC", phase) is None
    assert D.data_profile(7).problem and D.class_refusal(["SOURCE_CODE"], 7)


def test_nothing_else_of_the_file_changes(proposed):
    new = json.loads(PROPOSED.read_text())
    assert new.pop("change_request_phases_3_to_6") == "CR-0135"
    added = {p: new["phases"].pop(p) for p in ("3", "4", "5", "6")}
    assert new == proposed and all(entry == proposed["phases"]["2"] for entry in added.values())


def test_the_file_without_its_new_digest_admits_nothing(monkeypatch):
    """The two changes belong together: the file alone, or the digest alone, closes every phase."""
    monkeypatch.setattr(D, "PHASE_PROFILE_PATH", PROPOSED)
    assert D.class_refusal(["SOURCE_CODE"], 3) and D.class_refusal(["SOURCE_CODE"], 2)
    monkeypatch.undo()
    monkeypatch.setattr(D, "PHASE_PROFILE_DIGEST", "sha256:" + APPROVED)
    assert D.class_refusal(["SOURCE_CODE"], 3) and D.class_refusal(["SOURCE_CODE"], 2)
