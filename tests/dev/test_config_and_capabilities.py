"""S0.2.2 (FR-EV-10) and LLD-0.4 configuration rules. Builder (developer) tests, not protected acceptance tests."""
import copy

import pytest
import yaml

from asmh.core.api import (PolicyDenied, ValidationError, apply_overrides, config_model, loosening,
                           snapshot, validate_config, validate_partial)
from asmh.core.config import APPROVED_OVERLAYS, _read, apply_registry_overlays, build_model
from asmh.evals.api import FR_EV_10, CapabilityRegistry

BASE = {
    "sandbox.network_default_deny": True, "broker.secret_isolation": True, "policy.fail_closed": True,
    "tiers.separation": True, "sanitizer.enabled": True, "approvals.separation_of_duties": True,
    "budget.suspend_on_exhaustion": True, "audit.event_chain": True, "privacy.redaction": True,
    "memory.project_isolation": True, "identity.token_ttl": 900, "defect_reports.cap": 20,
    "egress.allowlist_policy": ["api.provider.example", "pypi.org"], "signer.allowed_identities": ["ci", "release"],
    "gateway.provider_per_data_class": {"internal": ["p1", "p2"], "public": ["p1"]},
    "policy.deny_floor": ["force-push"], "approvals.required_kinds": ["SPEC"], "gates.non_waivable_items": ["SEC-1"],
    "provenance.trust_policy": {"min_slsa": 3}, "dependencies.admission_policy": {"allow_unpinned": False},
}


def test_overlay_is_approved_copy_and_additive_only():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    name = "CR-0002.optimisable-capabilities.yaml"
    assert (root / "design/overlays" / name).read_bytes() == _read(name).encode()
    assert (root / "design/overlays/CR-0003.config.schema.json").read_bytes() == _read("config.schema.json").encode()
    base = yaml.safe_load(_read("optimisable-capabilities.yaml"))
    for bad in ({"tool_set": ["x.y"]}, {"new_cap": ["sandbox.network_default_deny"]}, {"new_cap": ["context.strategy"]}):
        with pytest.raises(ValidationError):
            apply_registry_overlays(base, [{"cr": "CR-X", "applies_to": "t", "add_optimisable": bad}])


def _registry():
    return apply_registry_overlays(yaml.safe_load(_read("optimisable-capabilities.yaml")),
                                   [yaml.safe_load(_read(n)) for n in APPROVED_OVERLAYS])


def test_model_mc_flags_match_registry_and_are_disjoint():
    m = config_model()
    reg = _registry()
    assert m.mandatory == frozenset(reg["mandatory_config_keys"]) and len(m.mandatory) == 20
    opt = {k for v in reg["optimisable"].values() for k in v}
    assert not opt & m.mandatory
    assert {k for k, s in m.keys.items() if s.mc} == m.mandatory
    assert {k for k, s in m.keys.items() if not s.mc} == opt
    assert m.status == "APPROVED-CR-0003"


def test_model_refuses_mc_key_listed_as_optimisable():
    import json
    schema = json.loads(_read("config.schema.json"))
    reg = _registry()
    reg["optimisable"]["tool_set"].append("sandbox.network_default_deny")
    with pytest.raises(ValidationError, match="overlap"):
        build_model(schema, reg)
    reg = _registry()
    schema["properties"]["sandbox.network_default_deny"] = {"$ref": "#/$defs/optimisable"}
    with pytest.raises(ValidationError, match="mc flags"):
        build_model(schema, reg)


def test_validate_config_digest_and_unknown_key():
    d = validate_config(BASE)
    assert d.startswith("sha256:") and d == validate_config(copy.deepcopy(BASE))
    with pytest.raises(ValidationError):
        validate_config({**BASE, "unknown.key": 1})
    with pytest.raises(ValidationError):
        validate_config({**BASE, "identity.token_ttl": 0})


@pytest.mark.parametrize("key,new", [
    ("sandbox.network_default_deny", False), ("identity.token_ttl", 3600), ("egress.allowlist_policy",
     ["api.provider.example", "pypi.org", "evil.example"]), ("policy.deny_floor", []),
    ("gateway.provider_per_data_class", {"internal": ["p1", "p3"], "public": ["p1"]}),
    ("gateway.provider_per_data_class", {"internal": ["p1"]}),
    ("provenance.trust_policy", {"min_slsa": 4}), ("gates.non_waivable_items", ["SEC-2"]),
    ("defect_reports.cap", True)])
def test_mandatory_loosening_refused(key, new):
    assert loosening(key, BASE[key], new) is not None
    with pytest.raises(ValidationError):
        apply_overrides(BASE, {key: new})


@pytest.mark.parametrize("key,new", [
    ("identity.token_ttl", 300), ("egress.allowlist_policy", ["pypi.org"]),
    ("policy.deny_floor", ["force-push", "delete-branch"]), ("sanitizer.enabled", True),
    ("gateway.provider_per_data_class", {"internal": ["p1"], "public": []}),
    ("gates.non_waivable_items", ["SEC-1", "SEC-2"])])
def test_mandatory_tightening_accepted(key, new):
    out = apply_overrides(BASE, {key: new})
    assert out[key] == new and BASE[key] != new or key == "sanitizer.enabled"


def test_overrides_do_not_mutate_base():
    before = copy.deepcopy(BASE)
    apply_overrides(BASE, {"egress.allowlist_policy": ["pypi.org"]})
    assert BASE == before


def test_incomplete_base_refused():
    base = {k: v for k, v in BASE.items() if k not in ("identity.token_ttl", "sanitizer.enabled")}
    with pytest.raises(ValidationError):
        apply_overrides(base, {"identity.token_ttl": 10})
    with pytest.raises(ValidationError):
        apply_overrides(base, {"sanitizer.enabled": True})


# ------------------------------------------------------------------ IR01: complete vs partial, mandatory floor
FIXED_TRUE = ["sandbox.network_default_deny", "broker.secret_isolation", "policy.fail_closed", "tiers.separation",
              "sanitizer.enabled", "approvals.separation_of_duties", "budget.suspend_on_exhaustion",
              "audit.event_chain", "privacy.redaction", "memory.project_isolation"]


def test_fixed_true_keys_are_exactly_the_always_on_controls():
    m = config_model()
    assert sorted(k for k, s in m.keys.items() if s.tighten == "fixed_true") == sorted(FIXED_TRUE)


@pytest.mark.parametrize("key", FIXED_TRUE)
def test_complete_config_rejects_disabled_control(key):
    with pytest.raises(ValidationError) as e:
        validate_config({**BASE, key: False})
    assert any(key in i for i in e.value.extensions["issues"])


@pytest.mark.parametrize("key", sorted(config_model().mandatory))
def test_complete_config_rejects_missing_control(key):
    with pytest.raises(ValidationError) as e:
        validate_config({k: v for k, v in BASE.items() if k != key})
    assert any(key in i and "missing" in i for i in e.value.extensions["issues"])


def test_positive_controls_complete_and_partial():
    assert validate_config(BASE).startswith("sha256:")
    validate_partial({"identity.token_ttl": 300})                    # partial overlay: other keys may be absent
    validate_partial({"sanitizer.enabled": True})
    with pytest.raises(ValidationError):
        validate_partial({"sanitizer.enabled": False})               # disabled is never valid, even in an overlay
    with pytest.raises(ValidationError):
        validate_partial({"identity.token_ttl": "900"})
    with pytest.raises(ValidationError):
        validate_partial({"no.such.key": 1})


def test_registry_has_no_mandatory_control_and_reports_cr0002_gap():
    r = CapabilityRegistry()
    m = config_model()
    for cap in r.capabilities.values():
        assert cap.keys and not set(cap.keys) & m.mandatory
    assert r.missing_fr_ev_10() == []
    assert {"profile_extras", "retries_and_repair", "middleware_optional", "scheduling"} <= set(r.ids())
    assert set(FR_EV_10) >= {"model and runtime choice", "routing", "context strategy", "research depth",
                             "parallelism", "prompts", "tools", "skills"}


def test_registry_tune_own_keys_only():
    r = CapabilityRegistry()
    out = r.tune(BASE, "parallelism", {"scheduler.parallel_workers": 4})
    assert out["scheduler.parallel_workers"] == 4 and "scheduler.parallel_workers" not in BASE
    with pytest.raises(PolicyDenied) as e:
        r.tune(BASE, "parallelism", {"sandbox.network_default_deny": False})
    assert "mandatory control" in e.value.extensions["issues"][0]
    with pytest.raises(PolicyDenied):
        r.tune(BASE, "parallelism", {"context.strategy": "x"})
    with pytest.raises(ValidationError):
        r.tune(BASE, "no_such", {})


# ------------------------------------------------------------------ IR04: immutable snapshots
def test_snapshot_is_deep_immutable_and_detached():
    src = copy.deepcopy(BASE)
    snap = snapshot(src)
    src["egress.allowlist_policy"].append("evil.example")              # mutate through the original input
    src["gateway.provider_per_data_class"]["internal"].append("p9")
    assert "evil.example" not in snap.config["egress.allowlist_policy"]
    assert validate_config(snap.config) == snap.digest
    with pytest.raises((TypeError, AttributeError)):
        snap.config["egress.allowlist_policy"].append("x")             # tuple
    with pytest.raises(TypeError):
        snap.config["gateway.provider_per_data_class"]["internal"] = []  # FrozenDict
    with pytest.raises(TypeError):
        snap.config["identity.token_ttl"] = 1


def test_config_model_metadata_immutable():
    m = config_model()
    with pytest.raises(TypeError):
        m.schema["properties"]["sandbox.network_default_deny"] = {}
    with pytest.raises(TypeError):
        m.keys["identity.token_ttl"].schema["exclusiveMinimum"] = -1
