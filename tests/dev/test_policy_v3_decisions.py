"""Owner decision 2026-12-11 15:28 UTC: decision regression tests for trust policy v3 and dependency admission v3,
plus ACTIVE/SUPERSEDED policy version enforcement. Builder tests (reference evaluators in policy_reference.py)."""
import json
import pathlib

import pytest

from asmh.core.api import ValidationError, validate_config
from asmh.core.floors import check_policy_register
from tests.dev.config_fixture import BASE, policy
from tests.dev.policy_reference import accept_record, decide, deploy_ok, installs, licence_outcome

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEP = json.loads((ROOT / "governance/policies/asmh-dependency-admission-v3.json").read_text())
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())


# ---------------------------------------------------------------- licences
@pytest.mark.parametrize("profile,expr,expected", [
    ("COMMERCIAL_SAAS", "MIT", "PERMITTED"),
    ("COMMERCIAL_SAAS", "AGPL-3.0-only", "PROHIBITED"),
    ("COMMERCIAL_SAAS", "SSPL-1.0", "PROHIBITED"),
    ("COMMERCIAL_SAAS", "BUSL-1.1", "PROHIBITED"),
    ("COMMERCIAL_SAAS", "Apache-2.0 AND Commons-Clause", "PROHIBITED"),
    ("COMMERCIAL_SAAS", "AGPL-3.0-only OR MIT", "PERMITTED"),            # OR: any permitted path
    ("COMMERCIAL_SAAS", "MIT AND AGPL-3.0-or-later", "PROHIBITED"),       # AND: every operand
    ("COMMERCIAL_SAAS", "GPL-2.0-only WITH Classpath-exception-2.0", "ASSESSMENT_REQUIRED"),
    ("COMMERCIAL_SAAS", "LGPL-2.1-or-later", "ASSESSMENT_REQUIRED"),
    ("COMMERCIAL_SAAS", "MPL-2.0", "ASSESSMENT_REQUIRED"),
    ("COMMERCIAL_SAAS", "(MIT OR GPL-3.0-only) AND BSD-3-Clause", "PERMITTED"),
    ("COMMERCIAL_SAAS", "(AGPL-3.0-only OR GPL-3.0-only) AND MIT", "ASSESSMENT_REQUIRED"),
    ("COMMERCIAL_SAAS", "AGPL-3.0-only OR LicenseRef-custom", "UNKNOWN"),
    ("COMMERCIAL_SAAS", "LicenseRef-no-licence", "NO_PERMISSION"),
    ("COMMERCIAL_SAAS", "proprietary", "ASSESSMENT_REQUIRED"),
    ("COMMERCIAL_SAAS", "", "UNKNOWN"),
    ("COMMERCIAL_SAAS", "MIT AND (", "UNKNOWN"),
    ("COMMERCIAL_SAAS", "EUPL-1.2", "ASSESSMENT_REQUIRED"),
    ("OPEN_SOURCE", "AGPL-3.0-only", "ASSESSMENT_REQUIRED"),               # not a universal restriction
    ("RESEARCH", "SSPL-1.0", "ASSESSMENT_REQUIRED"),
    ("ENTERPRISE_ON_PREMISE", "AGPL-3.0-only", "ASSESSMENT_REQUIRED"),
    ("ENTERPRISE_ON_PREMISE", "BUSL-1.1", "PROHIBITED"),
    ("OPEN_SOURCE", "LicenseRef-all-rights-reserved", "NO_PERMISSION"),
])
def test_spdx_expressions(profile, expr, expected):
    assert licence_outcome(DEP, profile, expr) == expected


def test_commercial_saas_is_the_default_profile_only():
    profiles = DEP["licences"]["profiles"]
    assert [p for p, v in profiles.items() if v.get("default")] == ["COMMERCIAL_SAAS"]
    assert set(profiles) == {"COMMERCIAL_SAAS", "ENTERPRISE_ON_PREMISE", "OPEN_SOURCE", "RESEARCH"}
    assert all(not v["prohibited"] for p, v in profiles.items() if p in ("OPEN_SOURCE", "RESEARCH"))


def test_absence_of_permission_denies_unknown_licence_asks_and_blocks():
    assert decide(DEP, "COMMERCIAL_SAAS", licence="LicenseRef-no-licence") == ("DENY", ["LICENCE_NOT_PERMITTED"])
    d, why = decide(DEP, "COMMERCIAL_SAAS", licence=None)
    assert (d, why) == ("ASK", ["UNKNOWN_FACT"]) and not installs(d, why, scoped_review=True)
    d, why = decide(DEP, "COMMERCIAL_SAAS", licence="GPL-3.0-only")
    assert (d, why) == ("ASK", ["LICENCE_ASSESSMENT"]) and not installs(d, why, scoped_review=True)


@pytest.mark.parametrize("profile", ["COMMERCIAL_SAAS", "ENTERPRISE_ON_PREMISE", "OPEN_SOURCE", "RESEARCH"])
@pytest.mark.parametrize("facts,rule", [
    ({"exists": False}, "NONEXISTENT"),
    ({"source": "git"}, "UNAPPROVED_SOURCE"),
    ({"source": "url"}, "UNAPPROVED_SOURCE"),
    ({"malicious": True}, "MALICIOUS"),
    ({"resolved_exact": False}, "UNPINNED"),
    ({"lockfile_verified": False}, "UNPINNED"),                      # a manifest range without a verified lockfile
    ({"integrity": None}, "NO_INTEGRITY"),
    ({"integrity": "mismatch"}, "INTEGRITY_MISMATCH"),
    ({"install_scripts": True}, "UNAUTHORISED_INSTALL_SCRIPT"),
    ({"vulnerability": "high"}, "VULNERABLE"),
    ({"unmodelled": True, "manifest_verified": False}, "UNMODELLED_UNVERIFIED"),
    ({"module_name_given": True}, "MODULE_NAME_SUBSTITUTION"),
])
def test_security_controls_identical_in_every_profile(profile, facts, rule):
    d, why = decide(DEP, profile, **facts)
    assert d == "DENY" and rule in why


def test_unknown_versus_not_applicable():
    for fact in ("publisher", "install_scripts", "vulnerability", "exists", "malicious"):
        d, why = decide(DEP, "COMMERCIAL_SAAS", **{fact: None})
        assert (d, why) == ("ASK", ["UNKNOWN_FACT"]) and not installs(d, why, scoped_review=True), fact
    assert decide(DEP, "COMMERCIAL_SAAS", publisher="NOT_APPLICABLE", install_scripts="NOT_APPLICABLE") == \
        ("ALLOW", [])
    app = DEP["applicability"]
    assert app["integrity_hash"].startswith("never") and app["licence"].startswith("never")
    assert app["vulnerability_data"].startswith("never")


def test_hallucinated_names_never_auto_allow():
    d, why = decide(DEP, "COMMERCIAL_SAAS", known_hallucination=True)
    assert (d, why) == ("ASK", ["KNOWN_HALLUCINATION_NOW_EXISTS"])
    assert not installs(d, why) and installs(d, why, scoped_review=True)
    assert "explicitly scoped" in next(a["rule"] for a in DEP["ask"] if a["id"] == "KNOWN_HALLUCINATION_NOW_EXISTS")


def test_controlled_ingestion_and_approved_scripts():
    assert decide(DEP, "COMMERCIAL_SAAS", source="ingested") == ("ALLOW", [])
    assert decide(DEP, "COMMERCIAL_SAAS", install_scripts=True, scripts_approved=True) == ("ALLOW", [])
    assert "no direct unverified source bypass" in DEP["controlled_ingestion"]


def test_deny_beats_ask_and_waivers_stay_blocked():
    d, why = decide(DEP, "COMMERCIAL_SAAS", licence=None, integrity="mismatch", risk_signal=True)
    assert d == "DENY" and why == ["INTEGRITY_MISMATCH"]
    assert "C14" in DEP["exceptions"] and "C14" in DEP["licences"]["assessment"]
    assert "Agents cannot weaken" in DEP["changes"]


# ---------------------------------------------------------------- trust policy
GOOD = {"predicate": "urn:asmh:predicate:typed-record:v1", "signer": "asmh-verification-controller",
        "artifact_schema": "rubric score", "schema_valid": True, "signature_valid": True, "subject": "sha256:a",
        "used_for": "sha256:a", "revoked": False}


@pytest.mark.parametrize("change", [
    {"signer": "asmh-build-service"},                  # recognised typed-record schema never bypasses the signer
    {"signer": "asmh-lifecycle-manager"},
    {"artifact_schema": "unlisted schema"},
    {"schema_valid": False}, {"signature_valid": False}, {"subject": "sha256:b"}, {"revoked": True},
    {"predicate": "urn:asmh:predicate:unknown:v1"},
])
def test_record_acceptance_is_conjunctive(change):
    assert accept_record(TRUST, GOOD)
    assert not accept_record(TRUST, {**GOOD, **change})


ART = "sha256:" + "a" * 64
REV = "f" * 40
WORKFLOW = {"revision": REV, "external_parameters": {"repository": "r", "path": ".github/workflows/build.yml"}}
QUALIFIED = {"https://builders/ci@v1": {"signer": "asmh-build-service", "build_type": "bt/v1", "level": 2}}


def _deploy(**over):
    prov = {"builder_id": "https://builders/ci@v1", "signer": "asmh-build-service", "build_type": "bt/v1",
            "build_id": "b1", "workflow_ref": REV, "external_parameters": dict(WORKFLOW["external_parameters"]),
            "declared_level": 3}
    att = {p: {"predicate": p, "signer": "asmh-build-service", "schema_valid": True, "signature_valid": True,
               "subject": ART, "revoked": False} for p in TRUST["release_attestations"]["required_per_artifact"]}
    att["https://cyclonedx.org/bom"]["build_id"] = "b1"
    att["https://cosign.sigstore.dev/attestation/vuln/v1"].update(age_hours=2, db_age_hours=3)
    prov.update(over.pop("prov", {}))
    for k, v in over.pop("att", {}).items():
        att[k] = None if v is None else {**att[k], **v}
    return deploy_ok(TRUST, over.pop("stage", "PRODUCTION"), ART, prov, att, over.pop("qualified", QUALIFIED),
                     WORKFLOW)


def test_deploy_positive_control():
    assert _deploy() == (True, "")


@pytest.mark.parametrize("over,why", [
    ({"att": {"https://cyclonedx.org/bom": None}}, "missing"),
    ({"att": {"https://cyclonedx.org/bom": {"subject": "sha256:" + "b" * 64}}}, "invalid"),
    ({"att": {"https://cosign.sigstore.dev/attestation/vuln/v1": {"signer": "asmh-verification-controller"}}},
     "invalid"),
    ({"att": {"https://cosign.sigstore.dev/attestation/vuln/v1": {"age_hours": 30}}}, "stale"),
    ({"att": {"https://cyclonedx.org/bom": {"build_id": "other"}}}, "SBOM"),
    ({"qualified": {"https://builders/ci@v1": {**QUALIFIED["https://builders/ci@v1"], "level": 1}}}, "build level"),
    ({"prov": {"builder_id": "https://builders/unknown"}}, "build level"),   # self-declared level 3 is ignored
    ({"prov": {"workflow_ref": "refs/heads/main"}}, "immutable"),
    ({"prov": {"external_parameters": {**WORKFLOW["external_parameters"], "extra": "x"}}}, "external"),
])
def test_deploy_refusals(over, why):
    ok, reason = _deploy(**over)
    assert not ok and why in reason


def test_slsa_minimum_and_target():
    assert TRUST["slsa"]["min_build_level"] == {"STAGING": 2, "PRODUCTION": 2}
    assert TRUST["slsa"]["target_build_level"] == 3
    assert "never trusted as the level" in TRUST["slsa"]["verified_level_source"]


# ---------------------------------------------------------------- active versions, no downgrade
OLD, NEW = policy("trust-old", {"v": 1}), policy("trust-new", {"v": 2})


def _register(old_status="SUPERSEDED", new_status="ACTIVE"):
    return [{"key": "provenance.trust_policy", "policy_id": "trust-old", "digest": OLD["digest"],
             "status": old_status, "superseded_by": "trust-new"},
            {"key": "provenance.trust_policy", "policy_id": "trust-new", "digest": NEW["digest"],
             "status": new_status}]


def test_superseded_policy_refused_no_downgrade(monkeypatch):
    from tests.dev.config_fixture import DEV_POLICIES
    reg = tuple(_register()) + tuple(p for p in DEV_POLICIES if p["key"] != "provenance.trust_policy")
    monkeypatch.setattr("asmh.core.floors.approved_policies", lambda: reg)
    validate_config({**BASE, "provenance.trust_policy": NEW})
    with pytest.raises(ValidationError) as e:
        validate_config({**BASE, "provenance.trust_policy": OLD})
    assert "only the ACTIVE version" in " ".join(e.value.extensions["issues"])


def test_register_invariants():
    assert check_policy_register(_register()) == []
    assert check_policy_register(_register(old_status="ACTIVE"))            # two ACTIVE for one key
    assert check_policy_register([{**_register()[0], "superseded_by": "nothing"}])
    assert check_policy_register([{**_register()[1], "status": None}])
