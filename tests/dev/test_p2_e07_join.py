"""E07's correction in phase 2 (31 Dec 2026): the plane judges needs with its own phase and calibrations when it orders tests or asks about a
requirement's words, and its compiled designs ask their author about names, other ones up to three times per criterion."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError, thaw
from asmh.sched import design_stage as DS
from asmh.sched import phase2_design as PD
from asmh.verify.capabilities import requirement_needs
from tests.dev import test_integration_flow as IF
from tests.dev.test_phase2_design import CRIT, current, designing, submit, texts_of
from tests.dev.test_verify_test_jobs import BUDGET, Plane, protected_store


def _named(then):
    """A plane in DESIGN whose criterion says `then`, and the design that declares these names as the interface's own values."""
    p, criterion = designing({**CRIT, "then": then})
    comp = IF.compilation(p, kind="API_OPERATION")
    return p, criterion, lambda *names: {**comp, "interfaces": [
        {**i, "signature": {**i["signature"], **({"values": list(names)} if names else {})}} for i in comp["interfaces"]]}


def test_a_name_no_one_can_place_is_asked_of_the_designs_author_and_other_names_again_at_most_three_times():
    names = ["MAXIMUM", "FEES", "TAXES", "RATES"]
    p, criterion, declaring = _named("the response is 200; the limit is read from MAXIMUM, the fee from FEES, the tax from TAXES and the rate from RATES")
    for i in range(3):
        for _ in range(2):                                                         # the same submission, its answer lost
            with pytest.raises(ValidationError, match=f"(?s){criterion}.*{names[i]}.*correct this in your design"):
                submit(p, declaring(*names[:i]), f"n{i}")
    assert current(p) is None and len(p.listing(f"record:{PD.GAP_ATTEMPT}")) == 3 == PD.MAX_WORD_QUESTIONS
    submit(p, declaring(*names[:3]), "taken")                                      # the fourth one is the owner's question
    (gap, *_) = DS.capability_gaps(thaw(current(p).data)["content"], criteria_texts=texts_of(p), phase=2)
    assert "RATES" in gap


def test_the_same_name_again_is_taken_and_is_the_owners_question():
    p, _, declaring = _named("the response is 200 and the limit is read from MAXIMUM")
    with pytest.raises(ValidationError, match="MAXIMUM"):
        submit(p, declaring(), "n0")
    submit(p, declaring(), "n1")
    assert current(p) is not None and len(p.listing(f"record:{PD.GAP_ATTEMPT}")) == 1


def test_a_name_the_design_declares_is_no_question():
    p, _, declaring = _named("the response is 200 and the limit is read from MAXIMUM")
    submit(p, declaring("MAXIMUM"), "n0")
    assert current(p) is not None and not p.listing(f"record:{PD.GAP_ATTEMPT}")


def _needs(then, **kw):
    return [w.code for w in requirement_needs({"statement": "A manager can approve an expense.", "acceptance_criteria": [
        {"id": "AC1", "given": "an expense", "when": "a client sends POST /approve", "then": then}]}, **kw)]


def test_what_a_route_of_this_phase_has_is_no_question_to_the_requirements_author():
    timing = object()                                                              # only whether there is a calibration counts here
    late, together, other = "the response is 200 within 2 seconds", "two requests at the same time both succeed", "a row is added to the Postgres database"
    assert [_needs(x) != [] for x in (late, together, other)] == [True, True, True]
    assert [_needs(x, phase=2) != [] for x in (late, together, other)] == [True, False, True]
    assert [_needs(x, phase=2, timing=timing) != [] for x in (late, together, other)] == [False, False, True]


def test_an_order_is_judged_with_the_planes_phase_and_calibrations(monkeypatch):
    """A job is ordered exactly where the submission of its test would find a route."""
    from asmh.verify import capabilities as C
    pl = Plane()
    pl.design([("TO-APPROVE", 2, [f"{pl.rid}.AC1"])])
    pl.stores[pl.p.prj] = protected_store()
    seen, real = [], C.design_routes

    def routes(comp, **kw):
        seen.append((kw["phase"], kw["timing"]))
        return real(comp, **{**kw, "timing": None})
    monkeypatch.setattr(C, "design_routes", routes)
    pl.jobs.timing_of = lambda pid: ("calibrated", pid)
    (act,) = pl.jobs.order_missing(pl.p.prj)
    assert act["action"] == "ORDERED" and seen == [(pl.p.eng.deployed_phase, ("calibrated", pl.p.prj))]
    assert pl.p.cp.protected_test_jobs(BUDGET).timing_of == pl.p.cp.timing_of       # and so does the composed plane's


@pytest.mark.parametrize("text,routed", [
    ("the response is HTTP 200 and says 10 years", True), ("given the retention table in force; then the response says 10 years", True),
    ("the response says 10 years later. Then the record is deleted", False), ("the response says 10 minutes have passed", False),
    ("the response comes after 10 minutes", False), ("the record is deleted after 10 years; then the response says 10 years", False)])
def test_a_time_that_the_answer_says_is_a_value_and_any_other_stays_a_need(text, routed):
    """evals/design ambiguous-retention: refused since E07-IR02, although nothing is waited for."""
    from tests.dev.test_e07_words_and_orders import _places, _why
    assert {_why(o, t)[0] is not None for o, t in _places(text)} == {routed}
