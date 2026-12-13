"""P07 protected_suite_ready read for A (S1.16.1 part 2): ProtectedTestStore.obligation_readiness, no bodies, logged."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify.protected_store import CONTROLLER
from tests.dev.test_verify_protected_store import (AGENTS, ALICE, BODY, CRIT_B, REQ, REQ2, admit, obligation,
                                                   ptest, review, store)


def test_readiness_per_obligation_without_bodies_and_logged():
    s = store()
    h1 = admit(s)                                                           # TO-SUBMIT, non-critical: usable
    h2 = admit(s, ptest(criterion=CRIT_B, req=REQ2, body=b"b\n", oid="TO-CRIT"), body=b"b\n",
               ob=obligation(criteria=(CRIT_B,), oid="TO-CRIT"), critical=True)          # critical, not reviewed
    assert s.obligation_readiness(CONTROLLER, purpose="P07") == {"TO-CRIT": False, "TO-SUBMIT": True}
    assert s.obligation_readiness(CONTROLLER, purpose="P07", obligation_ids=["TO-SUBMIT", "TO-NONE"]) == {
        "TO-NONE": False, "TO-SUBMIT": True}                               # a named obligation without tests: False
    s.record_review(CONTROLLER, h2, review(h2, body=b"b\n", req=REQ2))
    assert s.obligation_readiness(CONTROLLER, purpose="P07")["TO-CRIT"] is True
    s.requirement_changed(CONTROLLER, REQ, 2)                               # h1 STALE
    assert s.obligation_readiness(CONTROLLER, purpose="P07")["TO-SUBMIT"] is False
    out = s.obligation_readiness(CONTROLLER, purpose="P07")
    assert BODY.decode() not in repr(out) and set(out) == {"TO-CRIT", "TO-SUBMIT"} and h1 not in repr(out)
    log = [r for r in s.access_log() if r.action == "obligation_readiness"]
    assert len(log) == 5 and all(r.allowed and r.purpose == "P07" for r in log)
    assert s.verify_log() == []


def test_readiness_is_controller_only_and_needs_a_purpose():
    s = store()
    admit(s)
    for who in (ALICE, *AGENTS):
        with pytest.raises(PolicyDenied):
            s.obligation_readiness(who, purpose="P07")
    with pytest.raises(ValidationError):
        s.obligation_readiness(CONTROLLER, purpose="")
    assert [r.allowed for r in s.access_log() if r.action == "obligation_readiness"] == [False] * (len(AGENTS) + 2)
