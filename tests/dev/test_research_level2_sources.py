"""S5.3.3 (FR-RS-10, AT-FR-RS-10; SR-12, SR-13; LLD C09.5, C09.14 G15, C09.15 H03, H06, C09.17): what a source is worth, who decides a claim, and the
audit of the report, for a level 2 research of a phase 5 plane on the real store. The rules are `asmh.research.semantics` (one copy for every phase)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from tests.dev.research_world import PG_DOC, PG_ORG, PG_OTHER, World
from tests.dev.test_research_level2_discovery import OLD_DOC, PAPER1, QUOTE, passage, src, world
from tests.dev.test_research_level2_gate import answered, fresh
from tests.dev.test_research_level2_plan import next_run


def sources(w):
    led, _ = w.ctl.ledger(w.ctl.control(w.prj, w.task)["ledger_id"])
    return {s["source_id"]: (s["quality"], s["fresh"]) for s in led["sources"]}


def claim_of(w, srcs, **kw):
    w.add_evidence(w.ledger([w.pg_claim(supporting=[passage(w, s["source_id"]) for s in srcs], **kw)], srcs))
    w.check()
    return w.claims()["CLM-1"]


# ------------------------------------------------------------------------------------------------ decisive claims
OLDER = "https://www.postgresql.org/docs/11/transaction-iso.html"


@pytest.mark.parametrize("srcs, status, origins", [
    ([src("SRC-1", PG_ORG, PG_DOC, "16")], "SUPPORTED", 1),                                                      # one fresh primary source
    ([src("SRC-1", PG_ORG, OLD_DOC, "12")], "UNSUPPORTED", 1),                                                   # one origin, not fresh
    ([src("SRC-1", PG_ORG, OLD_DOC, "12"), src("SRC-2", PG_ORG, OLDER, "11")], "UNSUPPORTED", 1),                # two pages of one origin
    ([src("SRC-1", PG_ORG, OLD_DOC, "12"), src("SRC-2", "arXiv", PAPER1)], "SUPPORTED", 2),                      # two origins
    ([src("SRC-1", PG_ORG, OLD_DOC, "12"), {**src("SRC-2", "arXiv", PAPER1), "origin_experiment": PG_ORG}], "UNSUPPORTED", 1),  # the second repeats the first
    ([src("SRC-1", PG_ORG, OLD_DOC, "16")], "UNSUPPORTED", 1),                                                   # an old page called version 16
    ([src("SRC-1", "Somebody", PG_DOC, "16")], "UNSUPPORTED", 0)],                                              # a publisher nobody listed
    ids=["one fresh primary", "one old", "two pages of one", "two origins", "one repeats the other", "version claimed", "unknown publisher"])
def test_at_fr_rs_10_a_decisive_claim_needs_two_origins_or_one_fresh_primary_source(srcs, status, origins):
    """AT-FR-RS-10."""
    w, _ = world()
    w.transport.pages[OLDER] = QUOTE
    for s in srcs:
        w.fetch(s["identity"]["url"])
    c = claim_of(w, srcs)
    assert (c["status"], c["independent_origins"]) == (status, origins)


@pytest.mark.parametrize("match, status", [("MATCH", "SUPPORTED"), ("PARTIAL", "SUPPORTED"), ("MISMATCH", "UNSUPPORTED"), ("UNKNOWN", "UNSUPPORTED")])
def test_at_fr_rs_10_a_decisive_claim_needs_evidence_that_applies(match, status):
    """AT-FR-RS-10 (applicability)."""
    from tests.dev.research_world import ScriptedJudge
    judge = ScriptedJudge()
    judge.applicability = lambda *_a: match
    w, _ = world()
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    w.check(judge=judge)
    assert w.claims()["CLM-1"]["status"] == status


# ------------------------------------------------------------------------------------------------ RX4-15: what a source is, is derived
def test_at_fr_rs_10_typed_names_and_unreplayed_experiments_give_no_quality():
    """AT-FR-RS-10 (RX4-15): a catalogued name on a page nobody fetched, and the task's own experiment before its replay."""
    w, p = fresh()
    p = answered(w, p)
    p = w.start(p, "ST-2")
    sp = w.spike().entity_id
    own = {"source_id": "SRC-3", "identity": {"authors_or_org": "me"}, "version": "1", "origin_experiment": sp}
    typed = src("SRC-2", PG_ORG, PG_OTHER, "16")
    rows = [w.pg_claim("CLM-2", ["ST-2"], "p95 is 31 ms", materiality="SUPPORTING", supporting=[passage(w, "SRC-3", "p95 is 31 ms"), passage(w, "SRC-2", "p95 is 31 ms")])]
    w.add_evidence(w.ledger(rows, [{**typed, "quality": "PRIMARY_OFFICIAL", "fresh": True}, {**own, "quality": "PRIMARY_SOURCE_CODE", "fresh": True}]))
    assert sources(w) == {"SRC-1": ("PRIMARY_OFFICIAL", True), "SRC-2": ("UNVERIFIED", False), "SRC-3": ("UNVERIFIED", False)}
    assert w.replay(sp) == "REPLAYED_CONSISTENT"
    w.add_evidence(w.ledger(rows, [typed, own]))
    assert sources(w)["SRC-3"] == ("PRIMARY_SOURCE_CODE", True) and w.claims()["CLM-1"]["status"] == "SUPPORTED"


def test_at_fr_rs_10_a_source_keeps_in_a_later_run_what_was_derived_when_it_was_read():
    """AT-FR-RS-10: a later run that lists the source without reading it neither lowers nor raises it."""
    w, p = fresh()
    p = answered(w, p)
    next_run(w)
    w.start(p, "ST-4")
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"])], [{**w.pg_source(), "quality": "UNVERIFIED"}]))
    assert sources(w) == {"SRC-1": ("PRIMARY_OFFICIAL", True)} and w.claims()["CLM-1"]["status"] == "SUPPORTED"


# ------------------------------------------------------------------------------------------------ RX2-A3: who decides
def test_at_fr_rs_10_a_judge_without_calibration_decides_nothing():
    """AT-FR-RS-10 (RX2-A3): the claim stays PROPOSED and nothing goes on until a QA person has decided; an agent's word is refused."""
    w, p = fresh()
    p = w.start(p, "ST-1")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    cid = w.check(qa=False)
    assert w.claims()["CLM-1"]["status"] == "PROPOSED" and w.ctl._get("claim_check", cid).data["status"] == "AWAITING_HUMAN"
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    with pytest.raises(Exception, match="has no committed accepted evidence"):
        w.start(p, "ST-4")
    for who in ({"id": "quinn", "kind": "agent_role"}, {"id": "nobody", "kind": "human"}):
        with pytest.raises(PolicyDenied, match="only a registered human QA"):
            w.ctl.decide_claim_check(project_id=w.prj, check_id=cid, decision="PASS", principal=who, idempotency_key="x")
    w.ctl.decide_claim_check(project_id=w.prj, check_id=cid, decision="PASS", principal={"id": "quinn", "kind": "human"}, idempotency_key="y")
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED" and w.start(p, "ST-4")


# ------------------------------------------------------------------------------------------------ SR-13: the report
def _statement(text, verdict="SUPPORTED", claim="CLM-1", kind="FACT", **kw):
    return {"text": text, "material": True, "verdict": verdict, "matched_claim": claim, "kind": kind, **kw}


@pytest.mark.parametrize("extra, passes", [
    ([], True), ([_statement("It is also the fastest engine", "UNSUPPORTED")], False), ([_statement("It is always faster", "OVERSTATED")], False),
    ([_statement("Isolation prevents lost updates within 5 ms")], False),                                    # a number its claim does not state
    ([_statement("It may be slower under load", "UNSUPPORTED", kind="UNCERTAINTY", labelled=True)], False),
    ([_statement("It may be slower under load", kind="UNCERTAINTY")], False),                                   # a doubt the report does not mark as one
    ([dict(_statement("The team likes it", "UNSUPPORTED"), material=False)], True)],
    ids=["honest", "unsupported", "overstated", "another number", "unsupported doubt", "unlabelled doubt", "not material"])
def test_at_fr_rs_10_every_material_statement_of_the_report_matches_a_supported_claim(extra, passes):
    """AT-FR-RS-10, SR-13: one unsupported statement and the research is not SUFFICIENT."""
    w = World(phase=5, selected=2)
    good = w.GOOD_STATEMENTS
    w.GOOD_STATEMENTS = [*good, *extra]
    w.happy_path()
    assert w.ctl.audit_pass(w.prj, w.task) is passes
    assert (w.ctl.outcome(w.prj, w.end().task) == "SUFFICIENT") is passes
    if not passes:
        n = w.ctl.next_round(w.prj, w.task)
        assert n["research_purpose"] == "SYNTHESIS"                                     # the way on: the report is written again
        w.report()
        w.check(statements=good)
        assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"
