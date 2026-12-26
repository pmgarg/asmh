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


@pytest.mark.parametrize("side", ["supporting", "contradicting"])
@pytest.mark.parametrize("entailment, status", [("CONTRADICTS", "CONTESTED"), ("SUPPORTS", "SUPPORTED")])
def test_a_quote_with_another_quantity_can_contradict_the_claim_but_never_support_it(plane, side, entailment, status):  # noqa: F811
    """V-RE-01: the quote was refused as support for its other number, so the contradiction it shows was never recorded."""
    says, other = "The default page size is 500 rows.", "The default page size is 300 rows, not more."
    f = plane(contested_settings(pg=says, lab=other))
    tid, _build = f.brownfield()
    f.step()
    w = f.bodies()
    row = w.pg_claim(subtasks=["Q"], statement="The default page size is 500 rows")
    row["supporting"] = [w.passage("SRC-1", says)]
    row[side] = [*row.get(side, ()), w.passage("SRC-2", other)]
    r, tok = f.start(tid)
    for url in (PG_DOC, LAB_DOC):
        f.research.fetch(r, tok, url)
    lab = {"source_id": "SRC-2", "version": "1", "origin_experiment": "o-lab", "identity": {"authors_or_org": LAB, "url": LAB_DOC}}
    assert f.propose(tid, r, tok, "research_evidence.add", f.evidence_body(r, [row], [w.pg_source(), lab]))["status"] == "ACCEPTED"
    f.finish(tid, r, tok)
    f.step()
    real = f.verdict_body

    def said(*a, **k):                    # what a model answers: every quote is valid, and what it reads in it
        body = real(*a, **k)
        for v in body["verdicts"]:
            v.update({"valid_quote": True, "entailment": entailment, "applicability": "MATCH"} if v["source_id"] == "SRC-2" else {})
        return body
    f.verdict_body = said
    f.check_run(tid, ScriptedJudge(entail={(row["statement"], other): entailment}))
    f.step()
    led, _ = f.cp.research.ledger(f.cp.research.control(f.prj, tid)["ledger_id"])
    assert led["claims"][0]["status"] == status, led["claims"][0]
    assert not any(v["valid_quote"] and v["entailment"] == "SUPPORTS" and v["side"] == "SUPPORTING" and v["source_id"] == "SRC-2"
                   for v in led["claims"][0]["passage_verdicts"])


@pytest.mark.parametrize("answer, valid, kept", [("CONTRADICTS", True, "CONTRADICTS"), ("SUPPORTS", False, "ABSTAIN"), ("NEUTRAL", False, "ABSTAIN")])
def test_the_checker_judges_a_genuine_quote_with_another_quantity(answer, valid, kept):
    from asmh.core.api import bytes_digest
    from asmh.research.checker import ClaimChecker
    quote = "The limit is 300 rows."
    c = ClaimChecker("chk", "ses", ScriptedJudge(entail={("The limit is 500 rows", quote): answer}), lambda _d: f"Intro. {quote} End.")
    p = {"source_id": "SRC-1", "quote": quote, "quote_digest": bytes_digest(quote.encode())}
    v = c._passage({"id": "C", "statement": "The limit is 500 rows"}, p, "SUPPORTING", {"SRC-1": {}}, {"SRC-1": "sha256:0"})
    assert (v["valid_quote"], v["entailment"], c.calls) == (valid, kept, 1)
