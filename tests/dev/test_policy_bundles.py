"""S1.4.2 signed policy bundle registry with embedded tests and deny floor (FR-POL-04, FR-POL-09; AT-FR-POL-04,
AT-FR-POL-09 first half; K6 sections 4 and 6). Synthetic keys: alice (author), sam (security approver), mallory
(author without approver role), bot (a SERVICE key that claims the approver role)."""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone

import pytest

from asmh.core.api import InMemoryStateStore, ValidationError
from asmh.policy.api import (BASE_BUNDLE, REQUIRED_PACKAGES, BundleRefused, PolicyBundleRegistry, PolicyEngine,
                             PolicyTrust, bundle_digest, read_bundle_files)
from asmh.policy.bundle import check_bundle_signature
from asmh.schemas import k5
from tests.dev.policy_fixtures import action_input, copy_base, set_meta, sign


@pytest.fixture
def reg(policy_trust):
    r = PolicyBundleRegistry(policy_trust)
    yield r
    r.close()


def fresh(tmp_path, signed_base, name="b"):
    d = tmp_path / name
    shutil.copytree(signed_base, d)
    return d


def test_signed_and_reviewed_bundle_loads(reg, signed_base):
    lb = reg.load(signed_base)
    files = read_bundle_files(signed_base)
    assert lb.digest == bundle_digest(files) and lb.version == json.loads((BASE_BUNDLE / "bundle.json").read_text())["version"]
    assert (lb.author, lb.reviewer) == ("alice", "sam")
    assert lb.tests_passed >= 24 and lb.examples_passed == 16  # AT-FR-POL-09: POSITIVE embedded-tests-and-examples-evaluated-at-load
    assert reg.load(signed_base) is lb                                    # same digest: idempotent


def test_bundle_ref_is_what_runs_and_evidence_carry(reg, signed_base):
    lb = reg.load(signed_base)
    ks = k5()
    common = ks.schema("common.schema.json")["$defs"]["policyBundle"]
    assert set(lb.ref()) == set(common["required"])
    for entity in ("entities/execution-run.schema.json", "entities/verification-evidence.schema.json"):
        assert "policyBundle" in json.dumps(ks.schema(entity)), entity       # both records bind {version, digest}
    d = PolicyEngine(reg, InMemoryStateStore()).decide(action_input("tool.call", "read_file", {"path": "a"}))
    assert d["bundle"] == lb.ref()


def test_unsigned_refused(reg, tmp_path, signed_base):
    b = fresh(tmp_path, signed_base)
    os.unlink(b / "signatures" / "bundle.dsse.json")
    with pytest.raises(BundleRefused, match="unsigned"):
        reg.load(b)
    assert reg.active() is None


@pytest.mark.parametrize("author,reviewer,match", [
    ("alice", "alice", "same principal"),                 # self-review
    ("alice", "mallory", "security_approver"),            # reviewer without the role
    ("alice", "bot", "human"),                            # a service key claiming the approver role
    ("bot", "sam", "human"),                              # agent/service authored policy
])
def test_unreviewed_or_wrongly_reviewed_refused(reg, policy_keys, tmp_path, author, reviewer, match):
    b = copy_base(tmp_path / "b")
    sign(b, policy_keys, author=author, reviewer=reviewer)
    with pytest.raises(BundleRefused, match=match):
        reg.load(b)


def test_author_only_signature_is_unreviewed(reg, policy_keys, tmp_path):
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from asmh.policy.bundle import bundle_meta, statement
    b = copy_base(tmp_path / "b")
    files = read_bundle_files(b)
    meta = bundle_meta(files)
    st = statement(meta["name"], meta["version"], bundle_digest(files), author="alice", reviewer="sam", decision_ref="x")
    env = sign_envelope(json.dumps(st).encode(), IN_TOTO_PAYLOAD_TYPE, [policy_keys["alice"]])
    (b / "signatures").mkdir()
    (b / "signatures" / "bundle.dsse.json").write_text(json.dumps(env))
    with pytest.raises(BundleRefused, match="unreviewed"):
        reg.load(b)


def test_unregistered_keys_refused(policy_keys, signed_base):
    reg = PolicyBundleRegistry(PolicyTrust())                              # empty register (the real one, today)
    try:
        with pytest.raises(BundleRefused, match="registered key"):
            reg.load(signed_base)
    finally:
        reg.close()


@pytest.mark.parametrize("mutate", ["edit_policy", "edit_data", "edit_example", "extra_file", "symlink", "bad_sig"])
def test_tampering_after_signing_refused(reg, tmp_path, signed_base, mutate):
    b = fresh(tmp_path, signed_base)
    if mutate == "edit_policy":
        p = b / "policy" / "deploy.rego"
        p.write_text(p.read_text().replace('"DENY"', '"ALLOW"'))
    elif mutate == "edit_data":
        d = json.loads((b / "data.json").read_text())
        d["config"]["network"]["allowlist"].append("evil.example:443")
        (b / "data.json").write_text(json.dumps(d))
    elif mutate == "edit_example":
        (b / "examples" / "decisions.json").write_text("[]")
    elif mutate == "extra_file":
        (b / "policy" / "zz_backdoor.rego").write_text("package asmh.backdoor\n")
    elif mutate == "symlink":
        os.symlink("/etc/passwd", b / "policy" / "link.rego")
    elif mutate == "bad_sig":
        env = json.loads((b / "signatures" / "bundle.dsse.json").read_text())
        sig = env["signatures"][1]["sig"]
        env["signatures"][1]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        (b / "signatures" / "bundle.dsse.json").write_text(json.dumps(env))
    with pytest.raises(BundleRefused):
        reg.load(b)


def test_at_fr_pol_09_failing_embedded_test_refuses(reg, policy_keys, tmp_path):
    """Proves AT-FR-POL-09 (first clause, embedded rego tests): a signed bundle whose embedded test fails is refused at load."""
    b = copy_base(tmp_path / "b")
    p = b / "policy" / "deploy.rego"                     # a policy change the embedded tests catch
    p.write_text(p.read_text().replace('"decision": "DENY", "reason": "deploy_disabled_r31_until_phase_4"',
                                       '"decision": "ALLOW", "reason": "deploy_disabled_r31_until_phase_4"'))
    sign(b, policy_keys)                                 # properly signed and reviewed, still refused
    with pytest.raises(BundleRefused, match="embedded policy tests failed"):  # AT-FR-POL-09: NEGATIVE failing-embedded-test-refuses-the-load
        reg.load(b)


def test_at_fr_pol_09_failing_decision_example_refuses(reg, policy_keys, tmp_path):
    """Proves AT-FR-POL-09 (first clause, embedded decision examples): a signed bundle whose embedded example fails is refused at load."""
    b = copy_base(tmp_path / "b")
    ex = json.loads((b / "examples" / "decisions.json").read_text())
    ex[0]["expect"]["decision"] = "DENY"
    (b / "examples" / "decisions.json").write_text(json.dumps(ex))
    sign(b, policy_keys)
    with pytest.raises(BundleRefused, match="decision example"):  # AT-FR-POL-09: NEGATIVE failing-decision-example-refuses-the-load
        reg.load(b)


def test_bundle_without_tests_or_examples_refused(reg, policy_keys, tmp_path):
    b = copy_base(tmp_path / "b")
    shutil.rmtree(b / "tests")
    sign(b, policy_keys)
    with pytest.raises(BundleRefused):
        reg.load(b)
    c = copy_base(tmp_path / "c")
    shutil.rmtree(c / "examples")
    sign(c, policy_keys)
    with pytest.raises(BundleRefused, match="no decision examples"):
        reg.load(c)


def test_missing_required_package_refused(reg, policy_keys, tmp_path):
    b = copy_base(tmp_path / "b")
    os.unlink(b / "policy" / "spend.rego")
    set_meta(b, packages=[p for p in REQUIRED_PACKAGES if p != "asmh.spend"],
             mandatory=["asmh.deploy", "asmh.merge"])
    with pytest.raises(BundleRefused, match="required K6 packages"):
        sign(b, policy_keys)                       # the signing tool refuses it
    with pytest.raises(BundleRefused, match="required K6 packages"):
        reg.load(b)                                # and so does the registry, before any signature check


def test_downgrade_replay_and_mandatory_removal_refused_previous_stays_active(reg, policy_keys, signed_base, tmp_path):
    first = reg.load(signed_base)
    old = copy_base(tmp_path / "old")
    set_meta(old, version="0.9.0", serial=0)
    sign(old, policy_keys)
    with pytest.raises(BundleRefused, match="serial"):
        reg.load(old)
    loose = copy_base(tmp_path / "loose")
    set_meta(loose, version="1.0.1", serial=2, mandatory=["asmh.merge"])   # drops deploy, creds, ... from mandatory
    sign(loose, policy_keys)
    with pytest.raises(BundleRefused, match="mandatory"):
        reg.load(loose)
    assert reg.active()[0] is first and reg.active()[1].alive()           # a refused load changes nothing
    newer = copy_base(tmp_path / "newer")
    set_meta(newer, version="1.0.2", serial=3)
    sign(newer, policy_keys)
    second = reg.load(newer)
    assert reg.active()[0] is second and second.digest != first.digest
    assert [h["result"] for h in reg.history] == ["ACTIVATED", "REFUSED", "REFUSED", "ACTIVATED"]


def test_the_shipped_base_bundle_loads_with_its_owners_signatures_only(reg, tmp_path):
    """The two registered people signed the shipped bundle (exit candidate, 2026-12-25: prateek as author, neha as
    security approver, decision "CP32 policy activation"). It loads against their register as shipped; not against
    another register, not without the signatures or with one of them, and not after any change of its content."""
    trust = PolicyTrust.from_file(BASE_BUNDLE.parents[3] / "governance/policies/policy-signers.json")

    def load(bundle, trust=trust):
        r = PolicyBundleRegistry(trust)
        try:
            return r.load(bundle)
        finally:
            r.close()
    lb = load(BASE_BUNDLE)
    assert lb.digest == (BASE_BUNDLE.parent / "base.digest").read_text().strip()
    with pytest.raises(BundleRefused):
        reg.load(BASE_BUNDLE)                                     # the tests' synthetic register
    with pytest.raises(BundleRefused, match="unsigned"):
        load(copy_base(tmp_path / "unsigned"))
    env = json.loads((BASE_BUNDLE / "signatures/bundle.dsse.json").read_text())
    for n, signatures in enumerate([env["signatures"][:1], env["signatures"][1:], [env["signatures"][0]] * 2]):
        b = copy_base(tmp_path / f"part{n}")
        (b / "signatures").mkdir()
        (b / "signatures/bundle.dsse.json").write_text(json.dumps({**env, "signatures": signatures}))
        with pytest.raises(BundleRefused):
            load(b)
    b = copy_base(tmp_path / "changed")
    set_meta(b, serial=9)
    (b / "signatures").mkdir()
    (b / "signatures/bundle.dsse.json").write_text(json.dumps(env))
    with pytest.raises(BundleRefused):
        load(b)


def _register_problems(trust: PolicyTrust) -> list[str]:
    """What the owner-provisioned register must satisfy once it holds keys (without pinning any owner key)."""
    entries = list(trust.entries.values())
    problems = [f"{e.principal}: kind {e.kind}, must be human" for e in entries if e.kind != "human"]
    problems += [f"{e.principal}: role owner is not provisioned until C14" for e in entries if "owner" in e.roles]
    if len({e.keyid for e in entries}) != len(entries):
        problems.append("duplicate keyid")
    authors = {e.principal for e in entries if "policy_author" in e.roles}
    approvers = {e.principal for e in entries if "security_approver" in e.roles}
    if not authors or not approvers:
        problems.append("needs a policy_author and a security_approver")
    elif not any(a != b for a in authors for b in approvers):
        problems.append("policy_author and security_approver must be different principals")
    return problems


def test_real_signer_register_is_owner_provisioned_and_well_formed():
    from pathlib import Path
    p = Path(__file__).resolve().parents[2] / "governance" / "policies" / "policy-signers.json"
    trust = PolicyTrust.from_file(p)                    # keyids checked against the PEMs, duplicates refused
    if trust.entries:                                   # empty only before the owner's key ceremony
        assert _register_problems(trust) == []


def test_register_well_formedness_check_catches_bad_registers(policy_keys):
    def rec(name, kind, *roles, key=None):
        k = policy_keys[key or name]
        return {"keyid": k.keyid, "public_key_pem": k.public_key_pem, "principal": name, "kind": kind,
                "roles": list(roles)}
    good = [rec("alice", "human", "policy_author"), rec("sam", "human", "security_approver")]
    assert _register_problems(PolicyTrust.from_records(good)) == []
    bad = {
        "service": [good[0], rec("bot", "service", "security_approver")],
        "owner": [*good, rec("mallory", "human", "owner")],
        "approver": [good[0]],
        "same": [rec("alice", "human", "policy_author", "security_approver")],
    }
    for why, recs in bad.items():
        assert _register_problems(PolicyTrust.from_records(recs)), why


@pytest.mark.parametrize("who", ["alice", "sam"])
@pytest.mark.parametrize("change", [{"expires_at": "2020-01-01T00:00:00Z"}, {"status": "REVOKED"}])
def test_an_ended_key_no_longer_counts(policy_keys, signed_base, who, change):
    """V-VA-05: the third register of people's keys follows the rule of the two others."""
    recs = [{"keyid": policy_keys[n].keyid, "public_key_pem": policy_keys[n].public_key_pem, "principal": n, "kind": "human", "roles": [r],
             **(change if n == who else {})} for n, r in (("alice", "policy_author"), ("sam", "security_approver"))]
    trust = PolicyTrust.from_records(recs)
    assert set(trust.keys()) == {policy_keys[n].keyid for n in ("alice", "sam") if n != who} and len(trust.entries) == 2
    with pytest.raises(BundleRefused):
        check_bundle_signature(signed_base, trust)
    recs[0 if who == "alice" else 1].update(status="ACTIVE", expires_at="2999-01-01T00:00:00Z")
    assert check_bundle_signature(signed_base, PolicyTrust.from_records(recs))[:2] == ("alice", "sam")


@pytest.mark.parametrize("change", [{"expires_at": "next year"}, {"expires_at": None}, {"status": "active"}, {"status": None}])
def test_an_end_or_a_status_nobody_can_read_refuses_the_register(policy_keys, change):
    k = policy_keys["alice"]
    with pytest.raises(ValidationError):
        PolicyTrust.from_records([{"keyid": k.keyid, "public_key_pem": k.public_key_pem, "principal": "alice", "kind": "human",
                                   "roles": ["policy_author"], **change}])


def test_a_key_that_ends_while_a_process_runs_counts_no_more(policy_keys, signed_base, monkeypatch):
    from asmh.policy import bundle as B
    k = {n: policy_keys[n] for n in ("alice", "sam")}
    trust = PolicyTrust.from_records([{"keyid": k[n].keyid, "public_key_pem": k[n].public_key_pem, "principal": n, "kind": "human", "roles": [r],
                                       "expires_at": "2999-01-01T00:00:00Z"} for n, r in (("alice", "policy_author"), ("sam", "security_approver"))])
    check_bundle_signature(signed_base, trust)
    real = B.key_counts
    monkeypatch.setattr(B, "key_counts", lambda e: real(e, datetime(2999, 1, 2, tzinfo=timezone.utc)))
    with pytest.raises(BundleRefused):
        check_bundle_signature(signed_base, trust)


def test_generated_policy_data_in_sync():
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    r = subprocess.run([sys.executable, str(root / "tools" / "gen_policy_data.py"), "--check"], capture_output=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_one_key_registered_for_two_principals_is_refused(policy_keys):
    """The register refuses a key pair shared by two people: author and security approver must hold different keys."""
    k = policy_keys["alice"]
    recs = [{"keyid": k.keyid, "public_key_pem": k.public_key_pem, "principal": p, "kind": "human", "roles": [r]}
            for p, r in (("alice", "policy_author"), ("sam", "security_approver"))]
    with pytest.raises(ValidationError, match="already registered for alice"):
        PolicyTrust.from_records(recs)


def test_a_name_that_differs_by_a_space_or_its_case_is_the_same_principal(tmp_path):
    """V-YB-03: the two-person ceremony compares people, not spellings."""
    from asmh.policy.bundle import author_sign
    for other in ("Alice", "alice ", "al ice"):
        with pytest.raises(BundleRefused, match="same principal"):
            author_sign(copy_base(tmp_path / other), author="alice", reviewer=other, decision_ref="x", signer=None)
