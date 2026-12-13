"""Review P05 (K6 section 6, FR-POL-04): anti-rollback survives a control-plane restart. The highest activated
serial, its digest and every package ever marked mandatory are a hash-chained record in the state store; a fresh
registry on the same store refuses an older signed bundle, a different bundle at the recorded serial, a bundle that
drops a mandatory package, and any activation it cannot record."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import SqliteStateStore
from asmh.core.transitions import TransitionEngine
from asmh.policy.api import BundleRefused, EngineBundleHighWater, PolicyBundleRegistry
from tests.dev.policy_fixtures import PRJ, copy_base, set_meta, sign


@pytest.fixture
def bundles(policy_keys, tmp_path):
    out = {}
    for name, serial, version, extra in (("v1", 1, "1.0.0-hw.1", {}), ("v2", 2, "1.0.0-hw.2", {}),
                                         ("v2b", 2, "1.0.0-hw.2b", {}), ("v3", 3, "1.0.0-hw.3", {})):
        b = copy_base(tmp_path / name)
        set_meta(b, serial=serial, version=version, **extra)
        sign(b, policy_keys)
        out[name] = b
    b = copy_base(tmp_path / "v4drop")
    meta = json.loads((b / "bundle.json").read_text())
    set_meta(b, serial=4, version="1.0.0-hw.4", mandatory=[m for m in meta["mandatory"] if m != "asmh.merge"])
    sign(b, policy_keys)
    out["v4drop"] = b
    return out


def registry(policy_trust, path):
    store = SqliteStateStore(path)
    hw = EngineBundleHighWater(TransitionEngine(store, guards={}, effects={}), project_id=PRJ)
    return PolicyBundleRegistry(policy_trust, high_water=hw), hw, store


def test_rollback_refused_after_restart(policy_trust, bundles, tmp_path):
    db = tmp_path / "state.db"
    reg, hw, store = registry(policy_trust, db)
    reg.load(bundles["v1"])
    reg.load(bundles["v2"])
    assert hw.read()["serial"] == 2
    reg.close()
    store.close()

    reg, hw, store = registry(policy_trust, db)                        # restart: nothing active in memory
    assert reg.active() is None
    with pytest.raises(BundleRefused, match="rollback refused"):
        reg.load(bundles["v1"])                                         # older signed bundle
    with pytest.raises(BundleRefused, match="rollback refused"):
        reg.load(bundles["v2b"])                                        # another bundle at the recorded serial
    assert reg.active() is None
    reg.load(bundles["v2"])                                             # the recorded bundle reloads after restart
    assert reg.active()[0].serial == 2 and hw.read()["record_version"] == 2
    reg.load(bundles["v3"])                                             # forward still works
    assert hw.read()["serial"] == 3
    reg.close()
    store.close()


def test_mandatory_packages_survive_restart(policy_trust, bundles, tmp_path):
    db = tmp_path / "state.db"
    reg, _, store = registry(policy_trust, db)
    reg.load(bundles["v1"])
    reg.close()
    store.close()
    reg, _, store = registry(policy_trust, db)
    with pytest.raises(BundleRefused, match="mandatory"):
        reg.load(bundles["v4drop"])                                     # drops asmh.merge, a fresh registry still knows
    reg.close()
    store.close()


def test_an_activation_that_cannot_be_recorded_is_refused(policy_trust, bundles, tmp_path):
    reg, hw, store = registry(policy_trust, tmp_path / "s.db")
    reg.load(bundles["v1"])

    def broken(*a, **k):
        raise RuntimeError("store unavailable")
    hw.advance = broken
    with pytest.raises(BundleRefused, match="recorded durably"):
        reg.load(bundles["v2"])
    assert reg.active()[0].serial == 1                                  # the previous bundle stays active
    hw.read = broken
    reg2 = PolicyBundleRegistry(policy_trust, high_water=hw)
    with pytest.raises(BundleRefused, match="cannot be read"):
        reg2.load(bundles["v1"])
    reg.close()
    reg2.close()
    store.close()


def test_high_water_is_in_the_hash_chained_log(policy_trust, bundles, tmp_path):
    reg, hw, store = registry(policy_trust, tmp_path / "s.db")
    reg.load(bundles["v1"])
    evs = [e for e in store.iter_events() if e.subject_id == "pbh_00000000000000000000000000"]
    assert len(evs) == 1 and evs[0].envelope["actor"] == {"id": "asmh-policy-registry", "kind": "service"}
    reg.close()
    store.close()
