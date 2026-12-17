"""The trial plane's policy registry records its bundle activation durably (ControlPlane.policy_registry composition).

kvm-eval-trial 49499935246 (ws-exit-realmodel ae3dc4c) failed B's observed_controls: every policy decision was answered
by a bundle "never activated over the durable high water", because the trial took a registry the test fixture had
already loaded with no high water. trial(policy_bundle=...) now composes the registry as ControlPlane.policy_registry
does (EngineBundleHighWater in the plane's own event log) and loads the signed bundle through it.
"""
import pytest

from asmh.core.api import InMemoryStateStore
from asmh.security.api import activated_bundles
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, trial  # noqa: F401 (fixture)


def test_the_trial_registry_activates_its_bundle_over_the_durable_high_water(evidence, policy_trust,  # noqa: F811
                                                                            signed_base, tmp_path):
    p, rec, op, agents = trial(InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                               policy_bundle=(policy_trust, signed_base))
    reg = p.cp.policy_engine.registry
    loaded, _server = reg.active()
    assert reg.high_water is not None and reg.high_water.read()["digest"] == loaded.digest
    assert loaded.digest in activated_bundles(p.eng)
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.blockers)


def test_a_registry_and_a_bundle_are_never_both_given(evidence, policy_trust, signed_base, base_registry,  # noqa: F811
                                                       tmp_path):
    with pytest.raises(ValueError, match="not both"):
        trial(InMemoryStateStore(), evidence=evidence, rounds=1, work=tmp_path / "w",
              policy_registry=base_registry, policy_bundle=(policy_trust, signed_base))
