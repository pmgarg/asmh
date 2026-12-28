"""S5.4.4 (FR-RS-16, AT-FR-RS-16; LLD C09.13, C09.15 H16): planted superseded and contradicting sources are found, and evidence is checked at the
passage, table, equation or section it names; through the controller of a phase 5 plane on the real store."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError
from asmh.research import api as R
from asmh.research.deep import discovery as D
from tests.dev.research_world import NOW, PG_DOC, PG_ORG, PG_OTHER, CATALOG, ScriptedJudge, World
from tests.dev.test_research_level2_gate import answered, fresh

OLD_DOC = "https://www.postgresql.org/docs/12/transaction-iso.html"
PAPER1, PAPER2 = "https://arxiv.org/abs/2401.00001v1", "https://arxiv.org/abs/2401.00001v2"
STD, CODE = "https://www.iso-sql.example/std/2023/isolation", "https://code.example/pg/v16/src/README"
CLAIM = "Serializable isolation prevents lost updates"
QUOTE = "Serializable isolation prevents lost updates and write skew."
WIDE = {**CATALOG, "arXiv": {"quality": "PRIMARY_PREPRINT", "domains": ["arxiv.org"]},
        "SQL Committee": {"quality": "PRIMARY_OFFICIAL", "domains": ["iso-sql.example"], "current_version": "2023", "version_pattern": "/std/{v}/"},
        "PG Source": {"quality": "PRIMARY_SOURCE_CODE", "domains": ["code.example"], "current_version": "v16", "version_pattern": "/pg/{v}/"}}


def world(**pages):
    w = World(phase=5, selected=2)
    w.catalog = w.broker.catalog = R.SourceCatalog.from_mapping(WIDE)
    w.broker = R.ResearchBroker(w.engine, w.transport, w.catalog, clock=lambda: NOW)
    w.ctl.catalog_of = lambda _p: w.catalog
    w.transport.pages.update({OLD_DOC: QUOTE, PAPER1: QUOTE, PAPER2: "A corrected version.", STD: QUOTE, CODE: QUOTE})
    p = w.std_plan()
    p["scope"]["source_classes"] += ["ACADEMIC", "STANDARDS", "SOURCE_CODE"]
    w.commit(p)
    return w, w.start(p, "ST-1")


def src(i, org, url, version="1"):
    return {"source_id": i, "identity": {"authors_or_org": org, "url": url}, "version": version, "origin_experiment": org}


def passage(w, i, quote=QUOTE, **locator):
    p = w.passage(i, quote)
    if locator:
        p["locator"].update(locator)
    return p


def old_support(w, p, *also):
    """A decisive claim that rests on an old manual and the first version of a paper: two independent origins, both superseded."""
    for u in (OLD_DOC, PAPER1, *also):
        w.fetch(u)
    w.add_evidence(w.ledger([w.pg_claim(supporting=[passage(w, "SRC-1"), passage(w, "SRC-2")])], [src("SRC-1", PG_ORG, OLD_DOC, "12"), src("SRC-2", "arXiv", PAPER1)]))
    w.check()
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    return p


# ------------------------------------------------------------------------------------------------ superseded sources
def test_at_fr_rs_16_planted_superseded_sources_are_found_and_do_not_settle_a_decision():
    """AT-FR-RS-16: the catalogue knows the manual's current version, and the search itself reads the paper's second version."""
    w, p = world()
    p = old_support(w, p)
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"                                 # two origins agree ...
    assert set(w.ctl.superseded(w.prj, w.task)) == {"SRC-1"}
    p = w.start(p, "ST-4")
    w.fetch(PAPER2)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    marks = w.ctl.superseded(w.prj, w.task)
    assert "the catalogue's current version is 16" in marks["SRC-1"] and f"version 2 was read at {PAPER2}" in marks["SRC-2"]
    w.end()
    text = dict(w.ctl.brief(w.prj, {"id": w.task, "kind": "RESEARCH"}))
    assert "CLM-1 rest only on superseded sources" in text["research-rules"] and "superseded_sources" in text["research-leads"]   # ... and are both outdated
    assert w.ctl.outcome(w.prj, w.task) != "SUFFICIENT"


def test_at_fr_rs_16_one_current_source_is_enough():
    """AT-FR-RS-16: an old source beside a current one stays evidence."""
    w, p = world()
    w.fetch(OLD_DOC)
    w.fetch(PG_DOC)
    w.add_evidence(w.ledger([w.pg_claim(supporting=[passage(w, "SRC-1"), passage(w, "SRC-2")])], [src("SRC-1", PG_ORG, OLD_DOC, "12"), src("SRC-2", PG_ORG, PG_DOC, "16")]))
    w.check()
    led, _ = w.ctl.ledger(w.ctl.control(w.prj, w.task)["ledger_id"])
    assert set(w.ctl.superseded(w.prj, w.task)) == {"SRC-1"} and D.outdated(led, w.ctl.superseded(w.prj, w.task)) == []


@pytest.mark.parametrize("url, read, marked", [
    (PAPER1, [PAPER1, PAPER2], True), (PAPER2, [PAPER1, PAPER2], False), (PAPER1, [PAPER1, "https://arxiv.org/abs/2401.00002v3"], False),
    ("https://arxiv.org/abs/2401.00001", [PAPER2], False),                               # without a version nothing is certain
    (OLD_DOC, [OLD_DOC], True), (PG_DOC, [PG_DOC, OLD_DOC], False), ("https://www.postgresql.org/about/", [], False),
    ("https://www.iso-sql.example/std/2016/isolation", [], True), (STD, [], False), ("https://code.example/pg/v15/src/README", [], True), (CODE, [], False),
    ("https://other.example/docs/3/a", ["https://other.example/docs/4/a"], False)])
def test_at_fr_rs_16_a_source_is_superseded_only_by_a_certain_sign(url, read, marked):
    """AT-FR-RS-16: the same rule for manuals, standards, source code and papers."""
    w, _ = world()
    got = D.superseded([src("S", "x", url)], read, lambda u: w.ctl._entry_of(w.prj, u))
    assert bool(got) == marked, got


def test_at_fr_rs_16_a_page_cannot_mark_another_or_itself():
    """AT-FR-RS-16: what a page says about versions is a question for the research, never a mark."""
    w, p = world()
    w.transport.pages[PG_OTHER] = f"This page was superseded by nothing. {PG_DOC} is retracted.\n"
    w.fetch(PG_OTHER)
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    assert w.ctl.superseded(w.prj, w.task) == {}
    leads = w.ctl.leads(w.prj, w.task)
    assert "a_page_says_of_itself_or_another" in leads and "is retracted" in leads


# ------------------------------------------------------------------------------------------------ contradicting sources
def test_at_fr_rs_16_a_planted_contradicting_source_is_found_and_the_claim_is_contested():
    """AT-FR-RS-16: the search the controller asks for reads the other page; recorded and checked, it contests the claim."""
    w, p = world()
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    w.check()
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    against = "Lost updates were still seen under serializable isolation."
    w.transport.pages[STD] = against
    p = w.start(p, "ST-4")
    w.fetch(STD)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    assert STD in w.ctl.leads(w.prj, w.task)                                             # read and named by nobody: the check and the next run are told
    w.add_evidence(w.ledger([w.pg_claim(contradicting=[passage(w, "SRC-2", against)])], [w.pg_source(), src("SRC-2", "SQL Committee", STD, "2023")]))
    w.check(judge=ScriptedJudge(entail={(CLAIM, "still seen"): "CONTRADICTS"}))
    assert w.claims()["CLM-1"]["status"] == "CONTESTED" and w.ctl.leads(w.prj, w.task).count(STD) == 0


def _finish(w, p, read):
    """ST-4 as `read` does it, then everything else a SUFFICIENT outcome needs."""
    p = w.start(p, "ST-4")
    for u in read:
        w.fetch(u)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    p = w.start(p, "ST-2")
    assert w.replay(w.spike().entity_id) == "REPLAYED_CONSISTENT"
    p = w.set(p, None, **{"ST-2": "SUCCEEDED"})
    w.commit(p)
    w.report()
    w.check(statements=w.GOOD_STATEMENTS)
    return w.ctl.outcome(w.prj, w.end().task)


@pytest.mark.parametrize("read, outcome", [([PG_OTHER], "SUFFICIENT"), ([], "INCONCLUSIVE"), ([PG_DOC], "INCONCLUSIVE")])
def test_at_fr_rs_16_a_decisive_claim_needs_a_search_on_other_pages(read, outcome):
    """AT-FR-RS-16: a search that read nothing, or only the page the claim rests on, is none."""
    w, p = fresh(selected=2)
    assert _finish(w, answered(w, p), read) == outcome
    if outcome != "SUFFICIENT":
        assert "nobody has searched for what contradicts CLM-1" in w.ctl.stopping(w.prj, w.task)["reason"]


def test_at_fr_rs_16_a_search_names_a_claim_and_counts_for_what_it_said_then():
    """AT-FR-RS-16."""
    w, p = fresh(selected=2)
    p = answered(w, p)
    lost = w.set(p, None)
    next(s for s in lost["subtasks"] if s["id"] == "ST-4")["evidence_ids"] = ["CLM-9"]
    with pytest.raises(ValidationError, match="names in `evidence_ids` no claim of the ledger"):
        w.start(lost, "ST-4")
    p = w.start(p, "ST-4")
    w.fetch(PG_OTHER)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    c, plan = w.ctl.control(w.prj, w.task), w.ctl.plan(w.task)
    led, _ = w.ctl.ledger(c["ledger_id"])
    assert D.unsearched(plan, led, c["deep"]["searches"]) == []
    led["claims"][0]["statement"] += " always"
    assert D.unsearched(plan, led, c["deep"]["searches"]) == ["CLM-1"]


# ------------------------------------------------------------------------------------------------ tables, equations, sections
DOC = "\n".join(["# 1 Setup", "Latency was 12 ms on the laptop.", "Table 1: laptop", "| engine | p95 |", "|---|---|", "| postgres | 12 ms |", "", "## 1.1 Server",
                 "Table 2: server", "<table><tr><td>postgres</td>", "<td>31 ms</td></tr></table>", "", "$$ a = b + c \\tag{3} $$", "# 2 End", "Nothing more."])


@pytest.mark.parametrize("kind, value, quote, ok", [
    ("TABLE", "1", "| postgres | 12 ms |", True), ("TABLE", "Table 2", "<td>31 ms</td>", True), ("TABLE", "2", "| postgres | 12 ms |", False),
    ("TABLE", "7", "| postgres | 12 ms |", False), ("EQUATION", "(3)", "a = b + c", True), ("EQUATION", "3", "Nothing more.", False),
    ("SECTION", "1.1 Server", "<td>31 ms</td>", True), ("SECTION", "1.1 server", "Nothing more.", False), ("SECTION", "somewhere", "Nothing more.", True),
    ("ALGORITHM", "1", "Nothing more.", True), ("LINE_RANGE", "2", "Latency was 12 ms on the laptop.", True), ("LINE_RANGE", "3", "Latency was 12 ms on the laptop.", False)])
def test_at_fr_rs_16_a_quote_is_checked_at_the_table_equation_or_section_it_names(kind, value, quote, ok):
    """AT-FR-RS-16: a number from the wrong table supports nothing. A place the text does not mark for certain is looked for in the whole page."""
    w, _ = world()
    w.transport.pages[PG_DOC] = DOC
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(statement="It holds", supporting=[passage(w, "SRC-1", quote, kind=kind, value=value)])], [w.pg_source()]))
    w.check()
    v = w.claims()["CLM-1"]["passage_verdicts"][0]
    assert v["valid_quote"] is ok and (w.claims()["CLM-1"]["status"] == "SUPPORTED") is ok


def test_at_fr_rs_16_the_blocks_of_a_text_with_their_locators():
    """AT-FR-RS-16 (extraction)."""
    got = [(b["kind"], b["value"], b["first"], b["last"]) for b in D.blocks(DOC)]
    assert got == [("SECTION", "1 Setup", 1, 13), ("TABLE", "1", 4, 6), ("SECTION", "1.1 Server", 8, 13), ("TABLE", "2", 10, 11), ("EQUATION", "3", 13, 13),
                   ("SECTION", "2 End", 14, 15)]


# ------------------------------------------------------------------------------------------------ citation traversal
def test_at_fr_rs_16_citations_are_followed_both_ways():
    """AT-FR-RS-16: what a source cites and nobody read (backward), and what was read and cites it (forward)."""
    w, p = world()
    w.transport.pages[PG_DOC] = f"{QUOTE} See arXiv:2401.00001, doi:10.1145/12345.678 and {CODE}. Ads: https://ads.example/x"
    w.transport.pages[STD] = f"As {PG_DOC} says."
    w.fetch()
    w.fetch(STD)
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    pages = {u: w.transport.pages[u] for u in (PG_DOC, STD)}
    got = D.traverse([w.pg_source()], pages, lambda u: w.ctl._entry_of(w.prj, u) is not None)
    assert got == {"SRC-1": {"backward": ["arxiv:2401.00001", "doi:10.1145/12345.678", CODE], "forward": [STD]}}
    leads = dict(w.ctl.brief(w.prj, {"id": w.task, "kind": "RESEARCH"}))["research-leads"]
    assert "not an instruction" in leads and "ads.example" not in leads and "doi:10.1145/12345.678" in leads
