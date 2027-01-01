"""Owner approval of policy v3 (2026-12-11 15:54 UTC): focused regression tests for the mandatory policy rules
(downgrade, malformed licence expressions, unauthorised sources, expired vulnerability reports, forged attestations)
and the two implementation acceptance conditions, which the v4 dependency draft writes into the policy text.
Builder tests (reference evaluators in policy_reference.py)."""
import json
import pathlib

import pytest

from asmh.core.interfaces import record_digest
from tests.dev.policy_reference import accept_record, decide, installs, licence_outcome
from tests.dev.test_policy_v3_decisions import ART, GOOD, TRUST, _deploy

ROOT = pathlib.Path(__file__).resolve().parents[2]
V3 = json.loads((ROOT / "governance/policies/asmh-dependency-admission-v3.json").read_text())
V4 = json.loads((ROOT / "governance/policies/asmh-dependency-admission-v4.json").read_text())
SAAS = "COMMERCIAL_SAAS"


# ---------------------------------------------------------------- malformed licence expressions
@pytest.mark.parametrize("expr", ["MIT AND", "OR MIT", "(MIT", "MIT)", "MIT WITH", "MIT AND AND BSD-3-Clause",
                                  "MIT WITH (Classpath-exception-2.0)", "()", "MIT; rm -rf /", "MIT OR\tOR",
                                  "MIT/Apache-2.0", "  ", "MIT WITH OR"])
@pytest.mark.parametrize("pol", [V3, V4], ids=["v3", "v4"])
def test_malformed_expression_is_unknown_and_blocks(pol, expr):
    assert licence_outcome(pol, SAAS, expr) == "UNKNOWN"
    d, why = decide(pol, SAAS, licence=expr)
    assert (d, why) == ("ASK", ["UNKNOWN_FACT"]) and not installs(d, why, scoped_review=True)


# ---------------------------------------------------------------- condition 1: exceptions and custom terms (v4)
@pytest.mark.parametrize("expr,expected", [
    ("Apache-2.0 WITH Commons-Clause", "PROHIBITED"),               # restriction not bypassed via base licence
    ("MIT WITH Commons-Clause", "PROHIBITED"),
    ("(Apache-2.0 WITH Commons-Clause) OR GPL-3.0-only", "ASSESSMENT_REQUIRED"),
    ("MIT WITH Some-Unknown-exception", "UNKNOWN"),                  # unknown exception never auto ALLOW
    ("MIT WITH LicenseRef-vendor-exception", "UNKNOWN"),
    ("Apache-2.0 WITH LLVM-exception", "PERMITTED"),                 # listed permission-adding exception
    ("GPL-2.0-only WITH Classpath-exception-2.0", "ASSESSMENT_REQUIRED"),   # never upgraded to PERMITTED
    ("LicenseRef-acme-terms", "ASSESSMENT_REQUIRED"),                # recorded custom terms: assessment
    ("LicenseRef-unrecorded", "UNKNOWN"),
    ("LicenseRef-no-licence", "NO_PERMISSION"),
])
def test_v4_exceptions_and_custom_conditions(expr, expected):
    assert licence_outcome(V4, SAAS, expr, recorded_refs={"LicenseRef-acme-terms"}) == expected


def test_v4_commons_clause_follows_the_profile():
    assert licence_outcome(V4, "OPEN_SOURCE", "Apache-2.0 WITH Commons-Clause") == "ASSESSMENT_REQUIRED"
    assert licence_outcome(V4, "ENTERPRISE_ON_PREMISE", "Apache-2.0 WITH Commons-Clause") == "PROHIBITED"


def test_v3_text_had_the_base_licence_gap_that_v4_closes():
    assert licence_outcome(V3, SAAS, "Apache-2.0 WITH Commons-Clause") == "PERMITTED"     # why v4 is needed
    assert licence_outcome(V3, SAAS, "MIT WITH Some-Unknown-exception") == "PERMITTED"


# ---------------------------------------------------------------- condition 2: vulnerability sources (v4)
def src(name, result, approved=True):
    return {"source": name, "result": result, "approved": approved}


@pytest.mark.parametrize("sources,expected", [
    ([src("registry", None), src("osv", "none")], ("ALLOW", [])),                 # registry gap, OSV answers
    ([src("registry", None), src("osv", "high")], ("DENY", ["VULNERABLE"])),
    ([src("registry", "none"), src("ghsa", "high")], ("DENY", ["VULNERABLE"])),   # worst finding wins
    ([src("registry", None), src("osv", None)], ("ASK", ["UNKNOWN_FACT"])),       # unresolved: blocks
    ([src("registry", None), src("random-blog", "none", approved=False)], ("ASK", ["UNKNOWN_FACT"])),
    ([], ("ASK", ["UNKNOWN_FACT"])),
])
def test_v4_vulnerability_facts_from_all_approved_sources(sources, expected):
    d, why = decide(V4, SAAS, vulnerability_sources=sources)
    assert (d, why) == expected
    if d == "ASK":
        assert not installs(d, why, scoped_review=True)


def test_v4_changes_only_the_two_conditions():
    strip = ("policy_id", "supersedes", "amends_for", "licences", "applicability", "facts", "ask", "policy_versions")
    assert {k: v for k, v in V3.items() if k not in strip} == {k: v for k, v in V4.items() if k not in strip}
    same = ("profiles", "permitted_everywhere", "no_permission", "profile_selection", "same_security_controls",
            "assessment", "term_outcomes", "other_known_licences")
    assert all(V3["licences"][k] == V4["licences"][k] for k in same)
    assert V4["deny"] == V3["deny"]


def test_v5_active_v4_and_v3_superseded():
    reg = json.loads((ROOT / "asmh/core/contracts/approved-policies.json").read_text())["policies"]
    v4 = next(p for p in reg if p["policy_id"] == "asmh-dependency-admission-v4")
    assert v4["status"] == "SUPERSEDED" and v4["superseded_by"] == "asmh-dependency-admission-v5" and v4["digest"] == record_digest(V4) == \
        "sha256:762fe1aacb56b906f2d5b0999d08e45038f57d74efbae27a498ef784128ad74c"
    v3 = next(p for p in reg if p["policy_id"] == "asmh-dependency-admission-v3")
    assert v3["status"] == "SUPERSEDED" and v3["superseded_by"] == "asmh-dependency-admission-v4"
    assert len(v3["implementation_acceptance_conditions"]) == 2


# ---------------------------------------------------------------- unauthorised sources
@pytest.mark.parametrize("source", ["git", "url", "path", "extra-index", "alternative-index", "unknown"])
@pytest.mark.parametrize("pol", [V3, V4], ids=["v3", "v4"])
def test_unauthorised_sources_denied(pol, source):
    d, why = decide(pol, SAAS, source=source)
    assert d == "DENY" and "UNAPPROVED_SOURCE" in why


# ---------------------------------------------------------------- expired vulnerability reports
@pytest.mark.parametrize("age,db_age,ok", [(24, 24, True), (24.01, 1, False), (1, 24.5, False), (0, 0, True)])
def test_vulnerability_report_freshness_boundary(age, db_age, ok):
    r = _deploy(att={"https://cosign.sigstore.dev/attestation/vuln/v1": {"age_hours": age, "db_age_hours": db_age}})
    assert r[0] is ok and (ok or "stale" in r[1])


# ---------------------------------------------------------------- forged attestations
@pytest.mark.parametrize("pred", ["https://slsa.dev/provenance/v1", "https://cyclonedx.org/bom",
                                  "https://cosign.sigstore.dev/attestation/vuln/v1"])
@pytest.mark.parametrize("forgery", [{"signature_valid": False}, {"signer": "asmh-verification-controller"},
                                     {"signer": "attacker"}, {"subject": "sha256:" + "c" * 64}, {"revoked": True},
                                     {"schema_valid": False}, {"predicate": "urn:forged"}])
def test_forged_release_attestations_refused(pred, forgery):
    ok, why = _deploy(att={pred: forgery})
    assert not ok and pred in why


def test_forged_evidence_records_refused():
    trust = TRUST
    assert accept_record(trust, GOOD)
    ev = {"predicate": "urn:asmh:predicate:verification-evidence:v1", "signer": "asmh-verification-controller",
          "schema_valid": True, "signature_valid": True, "subject": ART, "used_for": ART, "revoked": False}
    assert accept_record(trust, ev)
    for forged in ({"signer": "asmh-build-service"}, {"signer": "asmh-lifecycle-manager"},
                   {"signature_valid": False}, {"used_for": "sha256:" + "d" * 64}):
        assert not accept_record(trust, {**ev, **forged}), forged
    rev = {**ev, "predicate": "urn:asmh:predicate:evidence-revocation:v1", "signer": "asmh-build-service"}
    assert not accept_record(trust, rev)
