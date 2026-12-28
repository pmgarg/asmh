"""CR-0004 (approved with the review 03 amendments): floors for the ten non-boolean mandatory keys, derived from the
frozen contracts. Boundary, invalid and tampered inputs; positive controls. Builder tests."""
import copy
from pathlib import Path

import pytest
import yaml

from asmh.core.api import ValidationError, validate_config, validate_partial
from asmh.core.floors import floors
from tests.dev.config_fixture import ADMISSION, BASE, DENY_FLOOR, NON_WAIVABLE, ROUTES, TRUST, policy

ROOT = Path(__file__).resolve().parents[2]


def bad(key, value, msg=None):
    with pytest.raises(ValidationError) as e:
        validate_config({**BASE, key: value})
    issues = " ".join(e.value.extensions["issues"])
    assert key in issues and (msg is None or msg in issues), issues


def test_overlay_is_approved_copy_and_contracts_are_baseline_copies():
    name = "CR-0004.config-floors.yaml"
    assert (ROOT / "design/overlays" / name).read_bytes() == (ROOT / "asmh/core/contracts" / name).read_bytes()
    for f, src in (("gates.yaml", "gates.yaml"), ("trust-zones.yaml", "trust-zones.yaml"),
                   ("common.schema.json", "schemas/common.schema.json"), ("state-machines.yaml", "state-machines.yaml")):
        assert (ROOT / "asmh/core/contracts" / f).read_bytes() == (ROOT / "design/baseline/05-contracts" / src).read_bytes()


def test_derived_sets_come_from_the_frozen_contracts():
    d = floors().derived
    gates = yaml.safe_load((ROOT / "design/baseline/05-contracts/gates.yaml").read_text())["gates"]
    assert d["gates_non_waivable"] == {i["id"] for g in gates for i in g["items"] if i.get("waivable") is False}
    assert len(d["gates_non_waivable"]) == 14 and set(NON_WAIVABLE) == d["gates_non_waivable"]
    assert len(d["k5_data_classes"]) == 8 and "SECRET" in d["k5_data_classes"]
    assert "RELEASE" in d["state_machine_approval_guards"] and "PRODUCTION_DEPLOY" not in d["approval_kinds"]
    assert d["trust_zone_signer_identities"] == {"asmh-verification-controller", "asmh-build-service",
                                                 "asmh-lifecycle-manager"}


def test_positive_control_base_meets_every_floor():
    assert validate_config(BASE).startswith("sha256:")


@pytest.mark.parametrize("v", [1, 900])
def test_ttl_boundaries_inside(v):
    validate_config({**BASE, "identity.token_ttl": v})


@pytest.mark.parametrize("v", [0, 901, 86400, -1, True, 1.5])
def test_ttl_outside(v):
    bad("identity.token_ttl", v)


@pytest.mark.parametrize("v,ok", [(1, True), (50, True), (0, False), (51, False)])
def test_defect_cap_boundaries(v, ok):
    if ok:
        validate_config({**BASE, "defect_reports.cap": v})
    else:
        bad("defect_reports.cap", v)


@pytest.mark.parametrize("hosts", [["*"], ["*.example.com"], ["PyPI.org"], ["pypi.org."], ["pypi.org:443"],
                                   ["10.0.0.1"], ["localhost"], ["metadata.google.internal"], ["a..b"], [""]])
def test_allowlist_must_be_exact_canonical_hosts(hosts):
    bad("egress.allowlist_policy", hosts)


def test_allowlist_positive_and_empty():
    validate_config({**BASE, "egress.allowlist_policy": []})
    validate_config({**BASE, "egress.allowlist_policy": ["files.pythonhosted.org", "xn--bcher-kva.example"]})


@pytest.mark.parametrize("ids,msg", [([], "non-empty"), (["*"], "not trusted"), (["run-workload"], "not trusted"),
                                     (["asmh-build-service", "builder"], "not trusted")])
def test_signer_identities_subset_of_trust_zones(ids, msg):
    bad("signer.allowed_identities", ids, msg)


@pytest.mark.parametrize("routes,msg", [
    ({k: v for k, v in ROUTES.items() if k != "CUSTOMER_DATA"}, "missing"),
    ({**ROUTES, "internal": ["p1"]}, "unknown"),
    ({**ROUTES, "SECRET": ["p1"]}, "SECRET"),
    ({**ROUTES, "SPEC": ["*"]}, "wildcard"),
])
def test_gateway_routes_cover_every_k5_class_and_never_secret(routes, msg):
    bad("gateway.provider_per_data_class", routes, msg)


@pytest.mark.parametrize("drop", DENY_FLOOR)
def test_deny_floor_entries_required(drop):
    bad("policy.deny_floor", [x for x in BASE["policy.deny_floor"] if x != drop], drop)


@pytest.mark.parametrize("kinds,msg", [(["SPEC", "DISCOVERY", "ESCALATION"], "RELEASE"),
                                       (["SPEC", "DISCOVERY", "ESCALATION", "PRODUCTION_DEPLOY"], "RELEASE"),
                                       (BASE["approvals.required_kinds"] + ["PRODUCTION_DEPLOY"], "unknown")])
def test_approval_kinds_preserve_guards_and_are_valid(kinds, msg):
    bad("approvals.required_kinds", kinds, msg)


def test_non_waivable_items_derived_from_gates():
    bad("gates.non_waivable_items", NON_WAIVABLE[1:], NON_WAIVABLE[0])
    bad("gates.non_waivable_items", NON_WAIVABLE + ["NOPE-9"], "unknown")


@pytest.mark.parametrize("key,good", [("provenance.trust_policy", TRUST), ("dependencies.admission_policy", ADMISSION)])
def test_policies_resolved_and_digest_verified(key, good):
    tampered = copy.deepcopy(good)
    tampered["document"]["min_slsa" if "min_slsa" in tampered["document"] else "allow_unpinned"] = 0
    bad(key, tampered, "tampered")
    bad(key, {**good, "digest": "sha256:" + "0" * 64}, "tampered")
    bad(key, {**good, "digest": "sha256:short"}, "sha256")
    bad(key, {"min_slsa": 3}, "approved-policy register")                  # opaque object without resolution
    other = policy("unapproved", {"min_slsa": 3})
    bad(key, other, "not in the approved-policy register")
    swapped = ADMISSION if key == "provenance.trust_policy" else TRUST        # approved, but for the other key
    bad(key, swapped, "not in the approved-policy register")


def test_dev_fixture_policies_are_not_in_the_real_register(real_policy_register):
    with pytest.raises(ValidationError) as e:
        validate_config(BASE)
    assert "approved-policy register" in " ".join(e.value.extensions["issues"])


@pytest.mark.parametrize("name, sees", [("kvm_real_x.py", "real"), ("kvm_rm_x.py", "real"), ("kvm_explorer_model_run.py", "real"), ("research_level1_run.py", "real"), ("test_x.py", "development")])
def test_a_paid_run_never_sees_the_development_policies(tmp_path, name, sees):
    """External review of 2026-12-28 (FR-17-9): a file the paid workflow may start (`tests/dev/kvm_real_*.py`, `kvm_rm_*.py`) took a development
    policy for one the owner had approved."""
    import subprocess
    import sys
    (tmp_path / name).write_text("def test_it():\n    from asmh.core import floors\n    from tests.dev.config_fixture import DEV_POLICIES\n"
                                 f"    assert (floors.approved_policies() is DEV_POLICIES) == {sees == 'development'}\n")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "tests.dev.conftest", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
                        str(tmp_path / name)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "1 passed" in r.stdout, r.stdout + r.stderr


def _approved(entry):
    import json
    doc = json.loads((ROOT / entry["document_path"]).read_text())
    return {"policy_id": entry["policy_id"], "digest": entry["digest"], "document": doc}


def test_real_register_entries_are_owner_approved_and_match_their_documents(real_policy_register):
    from asmh.core.floors import approved_policies
    from asmh.core.interfaces import record_digest
    entries = approved_policies()
    active = {e["key"]: e["policy_id"] for e in entries if e["status"] == "ACTIVE"}
    assert active == {"provenance.trust_policy": "asmh-trust-policy-v3",
                      "dependencies.admission_policy": "asmh-dependency-admission-v5"}
    assert {e["policy_id"]: e["superseded_by"] for e in entries if e["status"] == "SUPERSEDED"} == {
        "asmh-trust-policy-v1": "asmh-trust-policy-v3", "asmh-dependency-admission-v1": "asmh-dependency-admission-v3",
        "asmh-dependency-admission-v3": "asmh-dependency-admission-v4",
        "asmh-dependency-admission-v4": "asmh-dependency-admission-v5"}
    assert {e["digest"] for e in entries if e["status"] == "ACTIVE"} == {
        "sha256:aab8c6b61d18039357c8264d160ad1ae26d9b92d435c0a23a6b4c73b2e6d2675",
        "sha256:199fd439438d47e00864da40f54228c69bae7584e151edbac5203ae33c46649f"}       # the exact approved digests
    assert not any("-v2" in e["policy_id"] for e in entries)                          # v2 drafts never registered
    for e in entries:
        assert e["approved_by"].startswith("Prateek") and e["decision_ref"]
        v = _approved(e)
        assert record_digest(v["document"]) == e["digest"]
        assert v["document"]["policy_id"] == e["policy_id"] and v["document"]["config_key"] == e["key"]


def _active():
    from asmh.core.floors import approved_policies
    return {e["key"]: _approved(e) for e in approved_policies() if e["status"] == "ACTIVE"}


def test_complete_config_validates_with_real_approved_policies(real_policy_register):
    real = _active()
    validate_config({**BASE, **real})
    # tampered document, swapped keys and an unregistered digest stay refused
    t = copy.deepcopy(real["provenance.trust_policy"])
    t["document"]["verification_rules"] = t["document"]["verification_rules"][:-1]
    bad("provenance.trust_policy", t)
    with pytest.raises(ValidationError):
        validate_config({**BASE, **real, "provenance.trust_policy": real["dependencies.admission_policy"]})
    forged = policy("asmh-trust-policy-v3", {**real["provenance.trust_policy"]["document"], "verification_rules": []})
    with pytest.raises(ValidationError):
        validate_config({**BASE, **real, "provenance.trust_policy": forged})


@pytest.mark.parametrize("key", ["provenance.trust_policy", "dependencies.admission_policy"])
def test_downgrade_to_superseded_versions_refused(real_policy_register, key):
    from asmh.core.floors import approved_policies
    old = [_approved(e) for e in approved_policies() if e["key"] == key and e["status"] == "SUPERSEDED"]
    assert old
    for v in old:
        with pytest.raises(ValidationError) as e:
            validate_config({**BASE, **_active(), key: v})
        assert "only the ACTIVE version" in " ".join(e.value.extensions["issues"])
        with pytest.raises(ValidationError):
            validate_partial({key: v})                                                 # overlays cannot downgrade


def test_floors_also_apply_to_partial_overlays():
    with pytest.raises(ValidationError):
        validate_partial({"identity.token_ttl": 3600})
    with pytest.raises(ValidationError):
        validate_partial({"egress.allowlist_policy": ["*"]})
    validate_partial({"identity.token_ttl": 60})
