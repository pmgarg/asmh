"""ControlPlane.runtime_path composes the model-profile store (LLD C05.2, S1.6.8): negotiation sees the routed model's
pinned profile, and an unknown profile ref resolves to None, so every required model feature counts as missing."""
from __future__ import annotations

from asmh.adapters.manager import AdapterManager
from tests.dev.test_integration_flow import Platform, store  # noqa: F401 (fixture)

DOC = {"model_id": "m", "context_window": 1000}


def test_runtime_path_hands_the_profile_store_to_the_adapter_manager(store):  # noqa: F811
    p = Platform(store)
    asked = []

    def profiles(ref):
        asked.append(ref)
        return DOC if ref == "art_known" else None

    m = p.cp.runtime_path(adapters={}, probes=None, sandbox=None, request_builder=None, profiles=profiles)
    assert isinstance(m, AdapterManager)
    assert m._profiles("art_known") is DOC and m._profiles("art_other") is None
    assert asked == ["art_known", "art_other"]


def test_without_a_profile_store_every_ref_is_unknown(store):  # noqa: F811
    m = Platform(store).cp.runtime_path(adapters={}, probes=None, sandbox=None, request_builder=None)
    assert m._profiles("art_known") is None
