"""VER-03 (FR-GT-01/02, FR-VR-11): on the same commit, new CURRENT evidence of a gate item replaces the UNVERIFIABLE, REVOKED
or STALE record that decided nothing; a CURRENT FAIL is never hidden by it, and an older record never replaces a newer one."""
from __future__ import annotations

import pytest

from asmh.gates.catalogue import core_catalogue
from asmh.gates.evaluator import DEFAULT_TRUSTED_VERIFIERS as TRUSTED, ItemEvidence, _item_outcome
from tests.dev import test_gate_service as TGS
from tests.dev.test_gate_service import CTRL, REL, g, signing  # noqa: F401 (fixtures)

ITEM = next(i for i in core_catalogue().items_of("ARCHITECTURE") if i.id == "ARC-1")


def ev(n, outcome, status="CURRENT", *, at=None, suite="s", signed=True):
    return ItemEvidence(f"evd_{n}", "ARCHITECTURE", "ARC-1", outcome, status, signed, "asmh-verification-controller",
                        at if at is not None else f"2026-12-12T09:00:0{n}.000Z", suite)


def decide(*evs):
    r, stale = _item_outcome(ITEM, list(evs), TRUSTED)
    return r.result, stale


@pytest.mark.parametrize("old", [("UNVERIFIABLE", "CURRENT"), ("ERROR", "CURRENT"), ("PASS", "REVOKED"), ("FAIL", "REVOKED"),
                                 ("PASS", "STALE")])
def test_later_current_evidence_replaces_what_decided_nothing(old):
    assert decide(ev(1, *old), ev(2, "PASS")) == ("PASS", False)
    assert decide(ev(1, *old), ev(2, "FAIL")) == ("FAIL", False)
    # negative controls: recorded earlier or at the same instant, another suite, unsigned, itself not CURRENT, unknown time
    for other in (ev(2, "PASS", at="2026-12-12T08:00:00.000Z"), ev(2, "PASS", at="2026-12-12T09:00:01.000Z"),
                  ev(2, "PASS", suite="other"), ev(2, "PASS", signed=False), ev(2, "PASS", "REVOKED"), ev(2, "PASS", at="")):
        assert decide(ev(1, *old), other) != ("PASS", False)


def test_a_current_fail_stays_whatever_comes_later():
    assert decide(ev(1, "FAIL"), ev(2, "PASS")) == ("FAIL", False)
    assert decide(ev(1, "FAIL"), ev(2, "UNVERIFIABLE"), ev(3, "PASS")) == ("FAIL", False)


def test_the_gate_recovers_on_the_same_commit_from_the_evidence_store(g, monkeypatch):  # noqa: F811
    def at(minute, item, outcome="PASS"):
        real = TGS.evidence
        monkeypatch.setattr(TGS, "evidence", lambda *a, **k: dict(real(*a, **k), created_at=f"2026-12-12T09:{minute:02d}:00.000Z"))
        try:
            return g.add(item, outcome)
        finally:
            monkeypatch.undo()
    for item in ("ARC-1", "ARC-3"):
        at(0, item)
    at(0, "ARC-2", "UNVERIFIABLE")
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "FAIL"
    second = at(1, "ARC-2")
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "PASS"
    g.store.append_revocation(g.producer.revoke(second, "VERIFIER_DEFECT", CTRL))
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "FAIL"
    at(2, "ARC-2")
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "PASS"
