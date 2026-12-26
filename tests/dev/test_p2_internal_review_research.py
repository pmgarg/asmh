"""Findings of the internal review in the claim checks of the research lane: P2A-06."""
import copy

import pytest

from asmh.research import quantities as Q
from asmh.research import semantics as S

SOURCES = {"A": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "identity": {"publisher": "one"}, "origin_experiment": "o1"},
           "B": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "identity": {"publisher": "two"}, "origin_experiment": "o2"}}


def verdict(source, side, entailment, valid=True):
    return {"source_id": source, "side": side, "entailment": entailment, "valid_quote": valid}


def claim(*verdicts):
    return {"id": "C", "materiality": "DECISIVE", "passage_verdicts": list(verdicts), "applicability": {"match": "MATCH"}}


@pytest.mark.parametrize("side", ["SUPPORTING", "CONTRADICTING"])
def test_a_contradiction_counts_on_whichever_side_it_was_filed(side):
    """P2A-06: the agent chose the side; the checker's entailment decides."""
    status = lambda *v: S.derive_claim(claim(*v), SOURCES)["status"]
    good = verdict("A", "SUPPORTING", "SUPPORTS")
    assert status(good) == "SUPPORTED"
    assert status(good, verdict("B", side, "CONTRADICTS")) == "CONTESTED"
    assert status(verdict("B", side, "CONTRADICTS")) == "CONTRADICTED"
    assert status(good, verdict("B", side, "CONTRADICTS", valid=False)) == "SUPPORTED"


def test_a_misfiled_contradiction_stays_in_the_ledger():
    a, b = {"source_id": "A", "quote_digest": "qa"}, {"source_id": "B", "quote_digest": "qb"}
    prior = {"claims": [dict(claim(verdict("A", "SUPPORTING", "SUPPORTS"), verdict("B", "SUPPORTING", "CONTRADICTS")),
                             supporting=[a, b], contradicting=[])]}
    same, moved, dropped, lowered = (copy.deepcopy(prior) for _ in range(4))
    moved["claims"][0].update(supporting=[a], contradicting=[b])
    dropped["claims"][0].update(supporting=[a])
    lowered["claims"][0]["materiality"] = "SUPPORTING"
    assert S.dropped_contradictions(prior, same) == [] == S.dropped_contradictions(prior, moved)
    assert "was dropped" in S.dropped_contradictions(prior, dropped)[0]
    assert "was dropped" in S.dropped_contradictions(prior, {"claims": []})[0]
    assert "DECISIVE" in S.dropped_contradictions(prior, lowered)[0]


@pytest.mark.parametrize("text", ["1e999999999 rows", "10^999999999 rows", "3e-999999999 s", "0^0 rows", "7e99999999999999999999 s"])
def test_a_number_no_one_can_hold_is_never_stated_and_never_an_error(text):
    Q.spans(text)
    assert not Q.stated(text, "0 s") and not Q.stated(text, "1 rows")
