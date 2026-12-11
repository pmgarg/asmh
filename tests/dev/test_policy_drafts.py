"""Review 04: the v3 policy documents are derived from the frozen contracts (K3 sections 10 and 12, trust zones) and
contain the required DENY/ASK rules. Drafts are NOT in the approved-policy register until the owner approves them.
Builder tests."""
import json
import pathlib
import re

import yaml

from asmh.core.interfaces import record_digest

ROOT = pathlib.Path(__file__).resolve().parents[2]
K3 = (ROOT / "design/baseline/05-contracts/K3-evidence-provenance-feedback-contract.md").read_text()
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
DEPS = json.loads((ROOT / "governance/policies/asmh-dependency-admission-v4.json").read_text())
NAMES = {"Build service": "asmh-build-service", "Verification controller": "asmh-verification-controller",
         "Lifecycle manager": "asmh-lifecycle-manager", "lifecycle manager": "asmh-lifecycle-manager"}


def _section(n):
    return K3.split(f"\n## {n}. ", 1)[1].split("\n## ", 1)[0]


def _rows(text):
    return [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in text.splitlines()
            if ln.startswith("|") and not ln.startswith("|---") and not ln.startswith("| Record")
            and not ln.startswith("| Identity")]


def test_record_signers_derived_from_k3_section_10():
    expected = {}
    for _, pred, signed_by in _rows(_section(10)):
        p = re.search(r"`([^`]+)`", pred).group(1)
        expected[p] = sorted({v for k, v in NAMES.items() if k in signed_by})
    got = {k: sorted(v) for k, v in TRUST["record_signers"].items() if k in expected}
    assert got == expected
    assert set(expected) <= set(TRUST["record_signers"])


def test_section_12_permissions_covered_exactly():
    may = {r[0].strip("`"): r[2] for r in _rows(_section(12))}
    assert set(may) == {i for v in TRUST["record_signers"].values() for i in v}
    lifecycle = {k for k, v in TRUST["record_signers"].items() if "asmh-lifecycle-manager" in v}
    assert {"approval decision record", "waiver decision record", "urn:asmh:predicate:deletion-proof:v1",
            "urn:asmh:predicate:evidence-revocation:v1"} == lifecycle
    assert "approval and waiver decision records" in may["asmh-lifecycle-manager"]
    zones = yaml.safe_load((ROOT / "asmh/core/contracts/trust-zones.yaml").read_text())
    assert set(may) == set(zones["services"]["signer"]["accepts_identities"])
    typed = re.search(r"Typed verification records \(([^)]+)\)", K3).group(1)
    assert TRUST["typed_record_schemas"] == [x.strip() for x in typed.split(",")]


def test_trust_v2_slsa_stages_waivers_and_production_approval():
    assert TRUST["slsa"]["min_build_level"] == {"STAGING": 2, "PRODUCTION": 2}
    d = TRUST["deployment_checks"]
    assert d["STAGING"]["intents"] == ["DEPLOY_STAGING"] and d["PRODUCTION"]["intents"] == ["DEPLOY_CANARY", "DEPLOY_FULL"]
    assert any("min_build_level" in c for c in d["every_stage"])
    assert "Not accepted" in TRUST["record_conditions"]["waiver decision record"]
    assert "signed C14 owner record" in TRUST["approval"]["production"]


def test_dependency_v2_required_rules():
    deny = {d["id"] for d in DEPS["deny"]}
    assert {"NONEXISTENT", "UNAPPROVED_SOURCE", "LICENCE_NOT_PERMITTED", "UNPINNED", "NO_INTEGRITY",
            "INTEGRITY_MISMATCH", "UNAUTHORISED_INSTALL_SCRIPT", "UNMODELLED_UNVERIFIED", "MALICIOUS",
            "VULNERABLE"} <= deny
    assert "UNKNOWN_FACT" in {a["id"] for a in DEPS["ask"]}
    assert any("UNKNOWN_FACT cannot be approved" in r for r in DEPS["ask_resolution"])
    assert "ASK never authorises installation by itself." in DEPS["ask_resolution"]
    assert DEPS["decision_order"] == "DENY > ASK > ALLOW"


def test_active_versions_registered_exactly_and_v2_drafts_never():
    reg = json.loads((ROOT / "asmh/core/contracts/approved-policies.json").read_text())["policies"]
    active = {p["policy_id"]: p["digest"] for p in reg if p["status"] == "ACTIVE"}
    assert active == {TRUST["policy_id"]: record_digest(TRUST), DEPS["policy_id"]: record_digest(DEPS)}
    for name in ("asmh-trust-policy-v2.json", "asmh-dependency-admission-v2.json"):
        doc = json.loads((ROOT / "governance/policies" / name).read_text())
        assert doc["policy_id"] not in {p["policy_id"] for p in reg}
        assert record_digest(doc) not in {p["digest"] for p in reg}
