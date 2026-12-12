"""S1.13.5 dependency policy checks (FR-RL-01) under the owner-approved policy asmh-dependency-admission-v4.
AT-FR-RL-01: hallucinated, typosquatted, unapproved-licence, vulnerable, unpinned or install-script dependencies are
denied; a new legitimate package under the age threshold produces ASK, not DENY; transitive additions are checked."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security.admission import OrgContext, admit, admit_closure, licence_outcome, verified_policy

ROOT = Path(__file__).resolve().parents[2]
DOC = verified_policy(json.loads((ROOT / "governance/policies/asmh-dependency-admission-v4.json").read_text()))
H = "sha256:" + "a" * 64
ORG = OrgContext(approved_registries={"pypi": frozenset({"pypi-proxy"}), "npm": frozenset({"npm-proxy"})},
                 known_hallucinated=frozenset({"flask-gpt-helper"}), popular=frozenset({"requests", "numpy"}),
                 approved_stack=frozenset({"requests"}), module_map={"yaml": "PyYAML", "sklearn": "scikit-learn"},
                 no_attestation_ecosystems=frozenset())


def dep(name="requests", version="2.32.3", **kw):
    d = {"ecosystem": "pypi", "name": name, "version": version, "source": {"kind": "registry", "registry": "pypi-proxy"},
         "sha256": H}
    d.update(kw)
    return d


def facts(version="2.32.3", **kw):
    v = {"sha256": H, "licence": "Apache-2.0", "vulns": [], "install_scripts": False}
    v.update(kw.pop("ver", {}))
    f = {"exists": True, "malicious": False, "versions": {version: v}, "first_publish_age_days": 4000,
         "publisher_verified": True, "downloaded_sha256": H}
    f.update(kw)
    return f


def decide(d, f, org=ORG):
    return admit(d, f, org, DOC)


def test_clean_dependency_is_allowed():
    a = decide(dep(), facts())
    assert a.decision == "ALLOW" and a.rules == () and a.licence == "PERMITTED"


@pytest.mark.parametrize("d,f,rule", [
    (dep("reqeusts-pro"), {"exists": False}, "NONEXISTENT"),                                           # hallucinated
    (dep("yaml"), {"exists": False}, "MODULE_NAME_SUBSTITUTION"),
    (dep(source={"kind": "git", "url": "https://github.com/x/y"}), facts(), "UNAPPROVED_SOURCE"),
    (dep(source={"kind": "registry", "registry": "pypi.org-direct"}), facts(), "UNAPPROVED_SOURCE"),
    (dep(version=">=2.0"), facts(), "UNPINNED"),
    (dep(version="2.*"), facts(), "UNPINNED"),
    (dep(version="9.9.9"), facts(), "UNPINNED"),                                                       # not published
    (dep(sha256=None), facts(), "NO_INTEGRITY"),
    (dep(sha256="sha256:" + "b" * 64), facts(), "INTEGRITY_MISMATCH"),
    (dep(), facts(downloaded_sha256="sha256:" + "c" * 64), "INTEGRITY_MISMATCH"),
    (dep(), facts(malicious=True), "MALICIOUS"),
    (dep(), facts(ver={"vulns": [{"id": "GHSA-1", "severity": "CRITICAL", "fixed_in": "2.32.4"}]}), "VULNERABLE"),
    (dep(), facts(ver={"install_scripts": True}), "UNAUTHORISED_INSTALL_SCRIPT"),
    (dep(), facts(ver={"licence": "AGPL-3.0-only"}), "LICENCE_NOT_PERMITTED"),
    (dep(), facts(ver={"licence": "Apache-2.0 WITH Commons-Clause"}), "LICENCE_NOT_PERMITTED"),
    (dep(), facts(ver={"licence": "LicenseRef-all-rights-reserved"}), "LICENCE_NOT_PERMITTED"),
    (dep(modelled=False, sha256=None), facts(), "UNMODELLED_UNVERIFIED"),
])
def test_deny_rules(d, f, rule):
    a = decide(d, f)
    assert a.decision == "DENY" and rule in a.rules, a


def test_hallucinated_name_emits_event():
    assert decide(dep("reqeusts-pro"), {"exists": False}).events == ("HALLUCINATED_PACKAGE",)


@pytest.mark.parametrize("d,f,rule", [
    (dep("newlib", "0.1.0"), facts("0.1.0", first_publish_age_days=5), "RISK_SIGNAL"),                # young
    (dep("reqests"), facts(), "RISK_SIGNAL"),                                                          # typosquat
    (dep("nmupy"), facts(), "RISK_SIGNAL"),                                                            # transposition
    (dep("flask-gpt-helper"), facts(), "KNOWN_HALLUCINATION_NOW_EXISTS"),
    (dep(), facts(ver={"vulns": None}), "UNKNOWN_FACT"),
    (dep(), facts(ver={"licence": "MIT WITH Unknown-exception"}), "UNKNOWN_FACT"),
    (dep(), facts(malicious=None), "UNKNOWN_FACT"),
    (dep(), facts(publisher_verified=None), "UNKNOWN_FACT"),
    (dep(), facts(publisher_verified="NOT_APPLICABLE"), "UNKNOWN_FACT"),       # pypi has attestation here
    (dep(), None, "UNKNOWN_FACT"),
    (dep(), facts(ver={"licence": "GPL-3.0-only"}), "LICENCE_ASSESSMENT"),
])
def test_ask_rules_never_allow(d, f, rule):
    a = decide(d, f)
    assert a.decision == "ASK" and rule in a.rules, a


def test_young_legitimate_package_is_ask_not_deny():
    assert decide(dep("newlib", "0.1.0"), facts("0.1.0", first_publish_age_days=5)).decision == "ASK"


def test_scoped_script_approval_and_profiles():
    org = OrgContext(**{**ORG.__dict__, "script_approvals": frozenset({("requests", "2.32.3")})})
    assert decide(dep(), facts(ver={"install_scripts": True}), org).decision == "ALLOW"
    oss = OrgContext(**{**ORG.__dict__, "profile": "OPEN_SOURCE"})
    assert decide(dep(), facts(ver={"licence": "AGPL-3.0-only"}), oss).decision == "ASK"     # assessment, not deny
    assert decide(dep(), facts(ver={"licence": "MIT OR AGPL-3.0-only"})).decision == "ALLOW"
    assert licence_outcome("(MIT", DOC["licences"]["profiles"]["COMMERCIAL_SAAS"], DOC) == "UNKNOWN"


def test_transitive_closure_takes_the_worst():
    closure = [dep(), dep("urllib3", "2.2.3"), dep("charset-normalizer", "3.4.0")]
    f = {"requests": facts(), "urllib3": facts("2.2.3"), "charset-normalizer": facts("3.4.0")}
    worst, items = admit_closure(closure, lambda d: f[d["name"]], ORG, DOC)
    assert worst == "ALLOW" and len(items) == 3
    f["charset-normalizer"] = facts("3.4.0", ver={"vulns": [{"id": "X", "severity": "HIGH"}]})
    worst, items = admit_closure(closure, lambda d: f[d["name"]], ORG, DOC)
    assert worst == "DENY" and [a.decision for a in items] == ["ALLOW", "ALLOW", "DENY"]


def test_only_the_active_digest_verified_policy_is_accepted():
    with pytest.raises(PolicyDenied):
        verified_policy(json.loads((ROOT / "governance/policies/asmh-dependency-admission-v3.json").read_text()))
    tampered = copy.deepcopy(DOC)
    tampered["licences"]["profiles"]["COMMERCIAL_SAAS"]["prohibited"] = []
    with pytest.raises(PolicyDenied):
        verified_policy(tampered)
