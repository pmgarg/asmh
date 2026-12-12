"""CR-0005 (approved): PUBLIC_DEV through a versioned K5 overlay schema. Builder tests."""
import copy
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.schemas import k5
from asmh.schemas.overlays import derive, k5_with_overlays, read_overlay

ROOT = Path(__file__).resolve().parents[2]
NAME = "CR-0005.eval-manifest-public-dev.json"
FROZEN, OVERLAY = "artifacts/eval-manifest.schema.json", "artifacts/eval-manifest.cr-0005.schema.json"
VALIDITY = {"f2p_fail_before": True, "f2p_pass_after": True, "flake_runs": 5, "p2p_pass_before_and_after": True,
            "spec_covers_tests": True, "status": "VALID"}
PROV = {"origin_set": "SEALED-1", "reason": "exposed", "acceptance_eligible": False, "sealed_eligible": False}


def manifest(**over):
    m = {"artifact_type": "EvaluationManifest", "schema_version": "1.0.0-draft.3+CR-0005",
         "project_id": "prj_00000000000000000000000000", "version": 1, "created_at": "2026-12-11T00:00:00Z",
         "produced_by": {"principal": {"id": "asmh-evaluation-service", "kind": "service"}},
         "task_id": "t", "setting": "SINGLE_STEP", "set": "PUBLIC_DEV", "scenario_tags": [],
         "steps": [{"step": 1, "instruction_ref": "instructions/step-1.md", "fail_to_pass": ["a"], "pass_to_pass": []}],
         "scoring": {"per_step": False, "cumulative_regression": False, "whole_project_success": True,
                     "project_metrics": []},
         "validity": VALIDITY, "public_dev_provenance": PROV}
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


def test_overlay_descriptor_is_approved_copy_and_frozen_schema_unchanged():
    assert (ROOT / "design/overlays" / NAME).read_bytes() == (ROOT / "asmh/schemas/overlays" / NAME).read_bytes()
    assert k5().schema(FROZEN) == k5_with_overlays().schema(FROZEN)
    assert "PUBLIC_DEV" not in k5().schema(FROZEN)["properties"]["set"]["enum"]


def test_public_dev_manifest_valid_only_against_the_overlay():
    s = k5_with_overlays()
    s.validate(OVERLAY, manifest())
    assert not s.is_valid(FROZEN, manifest())                                  # frozen schema refuses PUBLIC_DEV
    assert not s.is_valid(FROZEN, manifest(schema_version="1.0.0-draft.3"))


@pytest.mark.parametrize("over", [
    {"public_dev_provenance": None},                                            # provenance required
    {"public_dev_provenance": {**PROV, "acceptance_eligible": True}},           # never counts toward acceptance
    {"public_dev_provenance": {**PROV, "sealed_eligible": True}},               # never a sealed final evaluation
    {"public_dev_provenance": {**PROV, "reason": ""}},
    {"schema_version": "1.0.0-draft.3"},                                         # overlay is versioned
    {"set": "TRAINING"},                                                        # provenance only on PUBLIC_DEV
    {"set": "SEALED-1"},
])
def test_overlay_negative_cases(over):
    assert not k5_with_overlays().is_valid(OVERLAY, manifest(**over))


def test_other_sets_still_valid_under_the_overlay_without_provenance():
    k5_with_overlays().validate(OVERLAY, manifest(set="TRAINING", public_dev_provenance=None))


def test_overlay_cannot_redefine_frozen_values_or_fields():
    base = k5().schema(FROZEN)
    ov = read_overlay(NAME)
    with pytest.raises(ValidationError):
        derive(base, {**ov, "add_set_values": ["SEALED"]})
    with pytest.raises(ValidationError):
        derive(base, {**ov, "add_properties": {"set": {}}})
    with pytest.raises(ValidationError):
        derive(base, {**ov, "extra": 1})
    assert base == k5().schema(FROZEN) and copy.deepcopy(base) == base


def test_registry_uses_overlay_for_public_dev_tasks():
    import json
    reg = json.loads((ROOT / "evals/registry/registry.json").read_text())
    for e in reg["tasks"]:
        m = e["manifest"]
        if e["set"] == "PUBLIC_DEV":
            assert m["set"] == "PUBLIC_DEV" and m["public_dev_provenance"]["origin_set"] == "SEALED-1"
            k5_with_overlays().validate(OVERLAY, m)
        else:
            k5().validate(FROZEN, m)


# ---------------------------------------------------------------------------------------------- CR-0008 threat model
TM_NAME, TM_KEY = "CR-0008.threat-model.schema.json", "artifacts/threat-model.cr-0008.schema.json"


def threat_model(**over):
    m = {"artifact_type": "ThreatModel", "schema_version": "1.0.0-draft.6+CR-0008",
         "project_id": "prj_00000000000000000000000000", "version": 1, "created_at": "2026-12-12T20:00:00Z",
         "produced_by": {"principal": {"id": "asmh-verification-controller", "kind": "service"}},
         "requirements_digest": "sha256:" + "a" * 64, "asvs_level": 2,
         "assets": [{"id": "expenses", "name": "expense records", "sensitivity": "HIGH", "tenant_scoped": True}],
         "identities": [{"id": "employee", "kind": "END_USER"}],
         "trust_boundaries": [{"id": "internet", "name": "internet to API"}],
         "interfaces": [{"id": "api", "kind": "HTTP_API", "exposure": "EXTERNAL"}],
         "data_flows": [{"id": "submit", "source": "employee", "target": "api", "interface": "api",
                         "assets": ["expenses"], "crosses": ["internet"]}],
         "abuse_cases": [{"id": "idor", "stride": "INFORMATION_DISCLOSURE", "boundary": "internet",
                          "asset": "expenses", "description": "read another tenant's expense",
                          "mitigation": "tenant check on every read"}],
         "stride_exclusions": [{"boundary": "internet", "stride": "REPUDIATION",
                                "rationale": "every write is in the append-only audit log"}],
         "review": {"reviewer": {"id": "usr_security", "kind": "human"}, "reviewed_at": "2026-12-12T21:00:00Z"}}
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


def test_cr_0008_schema_is_the_approved_copy_and_adds_no_frozen_key():
    assert (ROOT / "design/overlays" / TM_NAME).read_bytes() == (ROOT / "asmh/schemas/overlays" / TM_NAME).read_bytes()
    with pytest.raises(Exception):
        k5().schema(TM_KEY)                                                   # not in the frozen registry
    k5_with_overlays().validate(TM_KEY, threat_model())
    k5_with_overlays().validate(TM_KEY, threat_model(review=None))           # recorded before its review


@pytest.mark.parametrize("over", [
    {"artifact_type": "Diagnosis"}, {"schema_version": "1.0.0-draft.6"},      # typed and versioned
    {"requirements_digest": "abc"}, {"asvs_level": 4}, {"assets": []}, {"abuse_cases": []},
    {"abuse_cases": [{"id": "x", "stride": "PHISHING", "boundary": "internet", "asset": "expenses",
                      "description": "d", "mitigation": "m"}]},
    {"stride_exclusions": [{"boundary": "internet", "stride": "REPUDIATION", "rationale": "short"}]},
    {"review": {"reviewer": {"id": "asmh-verification-controller", "kind": "service"},
                "reviewed_at": "2026-12-12T21:00:00Z"}},                       # only a human reviews
    {"produced_by": None}, {"extra": 1},
])
def test_cr_0008_negative_cases(over):
    assert not k5_with_overlays().is_valid(TM_KEY, threat_model(**over))
