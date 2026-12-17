"""CR-0024 condition 8 (A and B, ws-b-policy 4d14cbd): a later HUMAN qualification review of a protected test binds
the test digest, the requirement version AND the candidate evidence of its packet. The store records the evidence ids
(controller only, logged, persisted); ``qualification_test_binds`` serves them for subject type
protected_test_qualification; ``protected_test`` binds (development reviews) are unchanged."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify.api import (QUALIFICATION_SUBJECT, persistent_protected_store, protected_test_binds,
                             qualification_test_binds)
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_protected_store as T

IDS = ["evd_02", "evd_01", "evd_02"]


def OK(ids, candidate):
    return []


def critical(s):
    """A critical test whose vacuity is verified (its body imports no candidate module: a valid INAPPLICABLE)."""
    h = T.admit(s, critical=True)
    s.vacuity_check(CONTROLLER, h, object())
    assert s.vacuity_verified(h) == (True, "")
    return h


class View:
    def __init__(self, *subjects):
        self.rows = [SimpleNamespace(data={"project_id": T.PROJECT, "subject": {"type": t, "id": h}})
                     for t, h in subjects]

    def projections(self, kind):
        assert kind == "approval"
        return self.rows


def test_the_recorder_sorts_refuses_empty_and_is_controller_only():
    s = T.store()
    h = critical(s)
    assert s.qualification_evidence(h) is None
    for bad in ([], [""], "evd_01"):
        with pytest.raises(ValidationError):
            s.record_qualification_evidence(CONTROLLER, h, bad, candidate="abc", evidence_problems=OK)
    with pytest.raises(ValidationError):
        s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="", evidence_problems=OK)
    for who in T.AGENTS + [T.ALICE]:
        with pytest.raises(PolicyDenied):
            s.record_qualification_evidence(who, h, IDS, candidate="abc", evidence_problems=OK)
    assert s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=OK) == ["evd_01", "evd_02"]
    assert s.qualification_evidence(h) == ["evd_01", "evd_02"]
    assert [r.action for r in s.access_log()].count("record_qualification_evidence") >= 1
    n = T.admit(s, T.ptest(criterion=T.CRIT_B, req=T.REQ2, body=b"b\n"), ob=T.obligation(criteria=(T.CRIT_B,)),
                body=b"b\n")
    with pytest.raises(ValidationError):                              # non-critical: no qualification review
        s.record_qualification_evidence(CONTROLLER, n, IDS, candidate="abc", evidence_problems=OK)


def test_the_provider_adds_the_evidence_and_development_binds_are_unchanged():
    s = T.store()
    h = critical(s)
    q, dev = qualification_test_binds(lambda pid: s), protected_test_binds(lambda pid: s)
    view = View((QUALIFICATION_SUBJECT, h), ("protected_test", h))
    before = dev(view, h)
    assert q(view, h) is None                                         # nothing recorded: B fails closed
    s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=OK)
    assert q(view, h) == dict(before, evidence_ids=["evd_01", "evd_02"])
    assert dev(view, h) == before and "evidence_ids" not in before
    assert q(View(("protected_test", h)), h) is None                  # no qualification request names it
    assert q(view, "t_000000000000") is None and qualification_test_binds(lambda pid: None)(view, h) is None
    s.record_qualification_evidence(CONTROLLER, h, ["evd_09"], candidate="def", evidence_problems=OK)   # a new packet replaces it
    assert q(view, h)["evidence_ids"] == ["evd_09"]
    s.requirement_changed(CONTROLLER, T.REQ, 2)                       # binds move with the requirement version
    assert q(view, h)["requirement_versions"] == [{"id": T.REQ, "version": 2}]


def test_recorded_evidence_survives_a_restart(tmp_path):
    s = persistent_protected_store(tmp_path / "pts", T.PROJECT, T.clock, human_roles=T.roles)
    h = critical(s)
    s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=OK)
    r = persistent_protected_store(tmp_path / "pts", T.PROJECT, T.clock, human_roles=T.roles)
    assert r.qualification_evidence(h) == ["evd_01", "evd_02"] and r._state() == s._state()


# ------------------------------------------------------------------ CP19-05: a packet only on verified vacuity and evidence
def test_no_packet_without_verified_vacuity():
    s = T.store()
    h = T.admit(s, critical=True)
    with pytest.raises(PolicyDenied, match="NOT_RUN"):                 # nothing recorded
        s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=OK)
    s._entry(h).notes["vacuity"] = {"version": __import__("asmh.verify.test_analysis", fromlist=["x"]).ANALYSIS_VERSION,
                                    "status": "VACUOUS", "passed_on": ["empty_object"], "detail": "passes anyway"}
    with pytest.raises(PolicyDenied, match="VACUOUS"):
        s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=OK)
    assert s.qualification_evidence(h) is None


def test_no_packet_on_foreign_revoked_or_unchecked_evidence():
    s = T.store()
    h = critical(s)
    seen = []

    def foreign(ids, candidate):
        seen.append((ids, candidate))
        return [f"{ids[0]} is evidence of obligation TO-OTHER", f"{ids[1]} is revoked"]
    with pytest.raises(PolicyDenied, match="TO-OTHER"):
        s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=foreign)
    assert seen == [(["evd_01", "evd_02"], "abc")]
    with pytest.raises(PolicyDenied, match="fail closed"):
        s.record_qualification_evidence(CONTROLLER, h, IDS, candidate="abc", evidence_problems=None)
    assert s.qualification_evidence(h) is None
