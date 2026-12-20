"""CR-0027 (approved 2026-12-20): the runtime K2 overlay (asmh/core/overlays/) is the approved overlay beside its CR record, byte for byte, and the CR
record names it. Same pattern as CR-0004 (tests/dev/test_config_floors.py). Builder test."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = "CR-0027.k2-t07-rejection-limit.yaml"


def test_runtime_overlay_is_the_approved_design_overlay():
    assert (ROOT / "governance/change-requests" / NAME).read_bytes() == (ROOT / "asmh/core/overlays" / NAME).read_bytes()


def test_the_cr_record_is_approved_and_names_the_overlay():
    text = (ROOT / "governance/change-requests/CR-0027.md").read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("# CR-0027 ") and "(APPROVED)" in text.splitlines()[0]
    assert NAME in text
