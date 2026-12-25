"""CR-0039..CR-0042 (owner decisions 4 to 7, approved 2026-12-23) and CR-0054 (phase 2 decisions 12 and 13) and CR-0062, CR-0068: each runtime overlay (asmh/core/overlays/) is the
approved overlay beside its CR record, byte for byte, and the APPROVED CR record names it. Same pattern as CR-0027
(tests/dev/test_cp26_cr0027_overlay_copy.py). Builder test."""
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
OVERLAYS = ["CR-0039.k5-required-when.json", "CR-0040.k4-threat-model-operations.json",
            "CR-0041.gate-high-residual-risk.json", "CR-0042.k2-t16-consultation-before-replan.json",
            "CR-0054.k4-owner-operations.json", "CR-0062.profile-safety-critical.json", "CR-0068.k4-withdraw-regression.json"]


@pytest.mark.parametrize("name", OVERLAYS)
def test_runtime_overlay_is_the_approved_governance_overlay(name):
    assert (ROOT / "governance/change-requests" / name).read_bytes() == (ROOT / "asmh/core/overlays" / name).read_bytes()


@pytest.mark.parametrize("name", OVERLAYS)
def test_the_cr_record_is_approved_and_names_the_overlay(name):
    cr = name.split(".", 1)[0]
    text = (ROOT / "governance/change-requests" / f"{cr}.md").read_text(encoding="utf-8")
    first = text.splitlines()[0]
    assert first.startswith(f"# {cr} ") and "(APPROVED)" in first and "DRAFT" not in first
    assert name in text
