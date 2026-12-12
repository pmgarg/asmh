"""S1.9.10 diagnosis records and deterministic recovery mapping with UNKNOWN (FR-VR-21; LLD C13.10; P25 MAST).
Differential against the reference kernel (asmh_ref.semantic.map_diagnosis, 1,500-case property, as K-P25-*)."""
from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import ValidationError
from asmh.verify.api import (DIAG_TABLE, MAST_LABEL_ONLY, build_diagnosis, check_diagnosis, map_diagnosis,
                             rule_label)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import semantic as REF  # noqa: E402

LABELS = sorted({l for labels, _, _ in DIAG_TABLE for l in labels} | MAST_LABEL_ONLY)


def lab(label, conf=0.9, source="LLM_CLASSIFIER", evidence=("log:1",)):
    return {"taxonomy": "MAST" if label.startswith("FM-") else "ENGINEERING", "label": label, "confidence": conf,
            "evidence": list(evidence), "source": source}


def test_table_is_the_reference_table():
    assert [(set(a), b, c) for a, b, c in DIAG_TABLE] == [(set(a), b, c) for a, b, c in REF.DIAG_TABLE]
    assert MAST_LABEL_ONLY == REF.MAST_LABEL_ONLY


@pytest.mark.parametrize("conf", [0.0, 0.5, 0.69])
def test_low_confidence_never_routes_to_repair(conf):
    m = map_diagnosis([lab("TEST_ASSERTION", conf)])
    assert m["recovery_class"] == "UNKNOWN" and m["recovery_action"] == "DIAGNOSE"


def test_conflicting_top_labels_are_unknown():
    m = map_diagnosis([lab("TEST_ASSERTION", 0.85), lab("SPEC_AMBIGUITY", 0.8)])
    assert m["recovery_class"] == "UNKNOWN"
    # same recovery class within the margin is not a conflict
    assert map_diagnosis([lab("TEST_ASSERTION", 0.85), lab("COMPILE_ERROR", 0.8)])["recovery_action"] == "REPAIR"


def test_rule_labels_win_in_table_order_and_need_evidence():
    m = map_diagnosis([rule_label("TIMEOUT", ["log:9"]), rule_label("TEST_ASSERTION", ["junit:3"]),
                       lab("SPEC_AMBIGUITY", 0.99)])
    assert (m["label"], m["recovery_action"], m["mapping_rule"]) == ("TEST_ASSERTION", "REPAIR", "RULE_FIRST")
    assert map_diagnosis([lab("TEST_ASSERTION", 1.0, "RULE", evidence=())])["recovery_class"] == "UNKNOWN"
    with pytest.raises(ValueError):
        rule_label("SPEC_AMBIGUITY", ["x"])


@pytest.mark.parametrize("label", sorted(MAST_LABEL_ONLY))
def test_unmapped_mast_modes_are_recorded_but_never_drive_recovery(label):
    m = map_diagnosis([lab(label, 0.99, "HUMAN")])
    assert m["recovery_class"] == "UNKNOWN" and label in m["recorded"]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -0.1, 1.1, True, "0.9", None])
def test_malformed_confidence_fails_closed(bad):
    m = map_diagnosis([lab("TEST_ASSERTION", 1.0, "RULE"), {**lab("TIMEOUT"), "confidence": bad}])
    assert m["recovery_class"] == "UNKNOWN" and m["mapping_rule"] == "INVALID_INPUT"


def test_split_rows_and_verifier_backlog():
    assert map_diagnosis([rule_label("INTERFACE_MISMATCH", ["x"])])["recovery_action"] == "REPAIR"
    assert map_diagnosis([rule_label("INTERFACE_MISMATCH", ["x"])],
                         contract_unmeetable=True)["recovery_action"] == "REDESIGN"
    assert map_diagnosis([lab("FM-3.2", 0.9, "HUMAN")], verifier_missed=True).get("verifier_backlog") is True


_lab = st.fixed_dictionaries({"label": st.sampled_from(LABELS),
                              "confidence": st.one_of(st.floats(0, 1), st.sampled_from([0.6, 0.65, 0.7, 0.75, 0.8])),
                              "source": st.sampled_from(["RULE", "LLM_CLASSIFIER", "HUMAN"]),
                              "evidence": st.sampled_from([[], ["e1"], ["e1", "e2"]])})


@settings(max_examples=1500, deadline=None, derandomize=True)
@given(st.lists(_lab, max_size=4), st.booleans(), st.booleans())
def test_mapping_matches_reference_kernel(labels, unmeetable, missed):
    mine = map_diagnosis(labels, contract_unmeetable=unmeetable, verifier_missed=missed)
    ref = REF.map_diagnosis(labels, contract_unmeetable=unmeetable, verifier_missed=missed)
    assert mine == ref
    if mine["recovery_class"] == "UNKNOWN":
        assert mine["recovery_action"] == "DIAGNOSE"
    if mine["recovery_action"] == "REPAIR":
        top = [l for l in labels if l["label"] == mine["label"]]
        assert any(l["evidence"] and (l["source"] == "RULE" or l["confidence"] >= 0.7) for l in top)


def _record(labels, **kw):
    return build_diagnosis(project_id="prj_01J00000000000000000000001", version=1, created_at="2026-12-12T10:00:00Z",
                           task_id="tsk_01J00000000000000000000001", labels=labels, **kw)


def test_diagnosis_record_schema_and_recheck():
    rec = _record([rule_label("TEST_ASSERTION", ["junit:1"])])
    assert rec["recovery_action"] == "REPAIR" and check_diagnosis(rec) == []
    low = _record([lab("TEST_ASSERTION", 0.3)])
    assert low["recovery_class"] == "UNKNOWN" and low["recovery_action"] == "DIAGNOSE"
    forged = {**low, "recovery_class": "LOCAL_DEFECT", "recovery_action": "REPAIR"}
    assert check_diagnosis(forged)
    with pytest.raises(ValidationError):                   # schema: UNKNOWN allows only DIAGNOSE or ESCALATE
        check_diagnosis({**low, "recovery_action": "REPAIR"})
    assert not math.isnan(rec["labels"][0]["confidence"])
