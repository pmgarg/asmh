"""Findings of the internal review in the claim checks of the research lane: P2A-06."""
import pytest

from asmh.research import quantities as Q
from asmh.research import semantics as S
from tests.dev.phase2_research_world import LAB, LAB_DOC, LAB_NO, PG_DOC, ScriptedJudge, contested_settings
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import CONTRADICTING, plane  # noqa: F401

SOURCES = {"A": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "identity": {"publisher": "one"}, "origin_experiment": "o1"},
           "B": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "identity": {"publisher": "two"}, "origin_experiment": "o2"}}


def verdict(source, side, entailment, valid=True):
    return {"source_id": source, "side": side, "entailment": entailment, "valid_quote": valid}


def claim(*verdicts):
    return {"id": "C", "materiality": "DECISIVE", "passage_verdicts": list(verdicts), "applicability": {"match": "MATCH"}}


def test_a_contradiction_counts_on_whichever_side_it_was_filed():
    """P2A-06: the agent chose the side; the checker's entailment decides, and the ledger says so."""
    a, b, c = ({"source_id": x, "quote_digest": q} for x, q in (("A", "qa"), ("B", "qb"), ("A", "qc")))

    def applied(*verdicts, supporting=(a, b), contradicting=()):
        row = claim() | {"supporting": list(supporting), "contradicting": list(contradicting)}
        row["passage_verdicts"] = S.refile(row, verdicts)
        return S.derive_claim(row, SOURCES)["status"], row
    good = verdict("A", "SUPPORTING", "SUPPORTS")
    assert applied(good, verdict("B", "SUPPORTING", "NEUTRAL"))[0] == "SUPPORTED"
    status, row = applied(good, verdict("B", "SUPPORTING", "CONTRADICTS"))
    assert status == "CONTESTED" and row["supporting"] == [a] and row["contradicting"] == [b]
    status, row = applied(verdict("B", "SUPPORTING", "CONTRADICTS"), supporting=(b,))
    assert status == "CONTRADICTED" and row["supporting"] == [] and row["contradicting"] == [b]
    assert applied(good, verdict("B", "SUPPORTING", "CONTRADICTS", valid=False))[0] == "SUPPORTED"
    # verdict n of a source is about its passage n: the second quote of A is the one that contradicts
    status, row = applied(good, verdict("A", "SUPPORTING", "CONTRADICTS"), supporting=(a, c))
    assert status == "CONTESTED" and row["supporting"] == [a] and row["contradicting"] == [c]
    status, row = applied(good, verdict("B", "CONTRADICTING", "CONTRADICTS"), supporting=(a,), contradicting=(b,))
    assert status == "CONTESTED" and row["supporting"] == [a] and row["contradicting"] == [b]


# ------------------------------------------------------------------------------------------------ on the composed plane
def test_a_claim_whose_only_quote_contradicts_it_ends_as_contradicted_and_the_owner_is_asked(plane):  # noqa: F811
    f = plane()
    res, build = f.brownfield()
    f.step()
    f.research_run(res)
    f.step()
    f.check_run(res, judge=CONTRADICTING)
    f.step()
    led, _ = f.cp.research.ledger(f.cp.research.control(f.prj, res)["ledger_id"])
    (row,) = led["claims"]
    assert row["status"] == "CONTRADICTED" and row["contradicting"] and not row["supporting"]
    assert f.cp.research.outcome(f.prj, res) == "INCONCLUSIVE" and f.state(build) == "BLOCKED"
    assert [a.data["kind"] for a in f.p.listing("approval") if a.state == "REQUESTED"] == ["RISK_ACCEPTANCE"]


@pytest.mark.parametrize("side", ["supporting", "contradicting"])
def test_a_second_source_that_contradicts_makes_the_claim_contested_however_it_was_filed(plane, side):  # noqa: F811
    f = plane(contested_settings())
    tid, _build = f.brownfield()
    f.step()
    w = f.bodies()
    row = w.pg_claim(subtasks=["Q"])
    row[side] = [*row.get(side, ()), w.passage("SRC-2", LAB_NO)]
    r, tok = f.start(tid)
    for url in (PG_DOC, LAB_DOC):
        f.research.fetch(r, tok, url)
    lab = {"source_id": "SRC-2", "version": "1", "origin_experiment": "o-lab", "identity": {"authors_or_org": LAB, "url": LAB_DOC}}
    assert f.propose(tid, r, tok, "research_evidence.add", f.evidence_body(r, [row], [w.pg_source(), lab]))["status"] == "ACCEPTED"
    f.finish(tid, r, tok)
    f.step()
    f.check_run(tid, ScriptedJudge(entail={(row["statement"], LAB_NO): "CONTRADICTS"}))
    f.step()
    led, _ = f.cp.research.ledger(f.cp.research.control(f.prj, tid)["ledger_id"])
    assert led["claims"][0]["status"] == "CONTESTED" and [p["source_id"] for p in led["claims"][0]["contradicting"]] == ["SRC-2"]
    assert f.cp.research.outcome(f.prj, tid) == "EXPERT_REVIEW_REQUIRED"


@pytest.mark.parametrize("text", ["1e999999999 rows", "10^999999999 rows", "3e-999999999 s", "0^0 rows", "7e99999999999999999999 s"])
def test_a_number_no_one_can_hold_is_never_stated_and_never_an_error(text):
    Q.spans(text)
    assert not Q.stated(text, "0 s") and not Q.stated(text, "1 rows")
