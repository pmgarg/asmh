"""VER-04: when QA replaces a wrong manifest obligation by the listed, reasoned replacement FR-VR-36 asks for, the defect
tickets the wrong one opened are replayed by the replacement: neither the same tree's merge nor a later build is blocked."""
from __future__ import annotations

import copy

import pytest

from tests.dev import test_product_validation as TPV
from tests.dev.test_product_validation import AGENT, C1, ENV, QA, REQV, SIM_MANIFEST, Snap, service

ADD = {"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}
LISTED = {"do": "expect_listed", "op": "list_expenses"}


def journey(jid, *steps):
    return {"id": jid, "criteria": [C1], "mandatory": True, "steps": [ADD, *steps, LISTED]}


def manifest(*extra, replacements=()):
    m = copy.deepcopy(SIM_MANIFEST)
    m["journeys"] += extra
    if replacements:
        m["replacements"] = [dict(r) for r in replacements]
    return m


WRONG = journey("J-wrong", {"do": "ui", "control": "nope", "body": {}})      # a control that is not in the design


def session(s, tree):
    return s.validate(Snap(tree), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap(tree + "-alone"))


def replace(s, right, by="J-right", decided_by=QA):
    m = manifest(right, replacements=[{"obligation": "J-wrong", "by": [by], "reason": "wrong control"}])
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, REQV, produced_by=AGENT, decided_by=decided_by, reason="J-wrong used a control outside the design")


@pytest.fixture
def s():
    x = service(manifest=manifest(WRONG))
    first = session(x, "T")
    assert first.verdict == "FAIL" and x.open_mandatory_defects("T")
    return x


@pytest.mark.parametrize("name", ["J-right", "J-wrong"])               # another journey, or the same one corrected
def test_the_same_tree_and_a_new_one_pass_after_the_decided_replacement(s, name):
    tids = s.open_mandatory_defects("T")
    replace(s, journey(name), by=name)
    again = session(s, "T")
    assert again.verdict == "PASS", again.record["reasons"]
    assert s.merge_check(REQV, ENV)("t", "T")[0] and s.open_mandatory_defects() == []
    r = s.tickets[tids[0]].record
    assert r["closed_by"] == again.id and r["closed_by_human"] == QA and r["close_reason"].startswith("OBLIGATION_REPLACED")
    assert session(s, "T2").verdict == "PASS" and s.merge_check(REQV, ENV)("t", "T2")[0]


def test_a_new_tree_is_replayed_by_the_replacement_when_the_old_one_is_not_built_again(s):
    replace(s, journey("J-right"))
    assert session(s, "T2").verdict == "PASS" and s.merge_check(REQV, ENV)("t", "T2")[0]


def test_a_replacement_that_fails_closes_nothing():
    bad = service({"T": {"LOST_ON_RESTART"}, "T-alone": {"LOST_ON_RESTART"}}, manifest=manifest(WRONG))
    session(bad, "T")
    tids = bad.open_mandatory_defects("T")
    replace(bad, journey("J-right", {"do": "restart"}))
    assert session(bad, "T").verdict == "FAIL"
    assert set(tids) <= set(bad.open_mandatory_defects("T")) and not bad.merge_check(REQV, ENV)("t", "T")[0]


def test_a_ticket_of_an_obligation_nobody_replaced_stays_open_and_unreplayed(s):
    """Negative controls: another decision does not answer it, and a changed manifest without one is refused."""
    other = next(iter(s.open_mandatory_defects("T")))
    s.tickets[other].record["where"] = "J-other"
    replace(s, journey("J-right"))
    later = session(s, "T2")
    assert later.verdict == "UNVERIFIABLE" and any("regression replay" in r for r in later.record["reasons"])
    assert other in s.open_mandatory_defects("T")
    with pytest.raises(TPV.ValidationError, match="without a listed replacement"):
        s.registry.register(manifest(), REQV, produced_by=AGENT)
    with pytest.raises(TPV.ValidationError, match="needs a decision by a human"):
        replace(s, journey("J-right-2"), by="J-right-2", decided_by=AGENT)
