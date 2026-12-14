"""Checkpoint 15 (protected-input inventory, C's leak scan): ProtectedTestStore.inventory lists every protected test,
stale ones included, with body digests; controller/reviewer only, logged with its purpose; durable in the persistent
store."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_persist import persistent_protected_store
from tests.dev import test_verify_protected_store as T


def two_tests(s):
    h1 = T.admit(s)
    h2 = T.admit(s, T.ptest(criterion=T.CRIT_B, req=T.REQ2, body=b"b\n"), ob=T.obligation(criteria=(T.CRIT_B,)),
                 body=b"b\n")
    assert s.requirement_changed(CONTROLLER, T.REQ, 2) == [h1]
    return h1, h2


def test_the_inventory_lists_stale_tests_too_with_their_body_digests():
    s = T.store()
    h1, h2 = two_tests(s)
    inv = {r["handle"]: r for r in s.inventory(CONTROLLER, purpose="CONTEXT_LEAK_SCAN")}
    assert set(inv) == {h1, h2}
    assert inv[h1]["stale"] and inv[h1]["status"] == "STALE" and inv[h1]["file_digest"] == bytes_digest(T.BODY)
    assert not inv[h2]["stale"] and inv[h2]["file_digest"] == bytes_digest(b"b\n")
    assert inv[h1]["requirement"] == {"id": T.REQ, "version": 1}
    m = s.manifest(CONTROLLER, suite_id="s", version=1, created_at="2026-12-12T10:00:00Z", purpose="P07")
    assert [t["handle"] for t in m["tests"]] == [h2]                    # the suite stays current-only
    for r in inv.values():
        assert bytes_digest(s.read_body(CONTROLLER, r["handle"], purpose="CONTEXT_LEAK_SCAN")) == r["file_digest"]


@pytest.mark.parametrize("who", T.AGENTS + [T.OTHER_SERVICE, T.MALLORY])
def test_only_the_controller_and_reviewers_read_the_inventory_and_every_read_is_logged(who):
    s = T.store()
    two_tests(s)
    with pytest.raises(PolicyDenied):
        s.inventory(who, purpose="CONTEXT_LEAK_SCAN")
    s.inventory(T.ALICE, purpose="REVIEW")
    with pytest.raises(ValidationError):
        s.inventory(CONTROLLER, purpose=" ")
    acts = [(r.action, r.allowed) for r in s.access_log() if r.action == "inventory"]
    assert (("inventory", False) in acts) and (("inventory", True) in acts)


def test_the_persistent_store_serves_the_same_inventory_after_reload(tmp_path):
    root = tmp_path / "ps"
    s = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles)
    h1, h2 = two_tests(s)
    before = s.inventory(CONTROLLER, purpose="CONTEXT_LEAK_SCAN")
    del s
    again = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles)
    assert again.inventory(CONTROLLER, purpose="CONTEXT_LEAK_SCAN") == before
    assert {r["handle"] for r in before} == {h1, h2}
