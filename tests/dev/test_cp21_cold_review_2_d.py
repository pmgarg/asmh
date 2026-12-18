"""A's second cold review of checkpoint 21, N2-13 (P2, workstream D): the capability register matched removal and restart
words as substrings ("clear" in "clearly", "move" in "moves on"), so innocuous wording lost the PRODUCT_JOURNEY route and
the obligation became unroutable; and restart needs written only in a covered criterion's own text were not seen.

Now removal verbs count as whole words with a file-system object next to them (or as an explicit absence claim), restart
needs are whole words, and obligation_route / design_routes / unroutable / route_problem_for_test take
``criteria_texts`` (asmh.verify.api.criteria_texts(view, project): the approved criteria's given/when/then) and refuse a
route that cannot restart the candidate when a covered criterion needs one. K5 effect declarations are free text, so
structured effect fields would need a contract CR; this keeps to the text, with negative and positive cases."""
from __future__ import annotations

import pytest

from asmh.verify.capabilities import (PRODUCT_JOURNEY, design_routes, obligation_route, removal_effect, restart_need,
                                      route_problem_for_test, unroutable)
from tests.dev.test_cp20_capability_routes_complete import R, cli, comp, ob
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts


@pytest.mark.parametrize("effect", [
    "clearly writes export.csv in the working directory",
    "creates export.csv in the working directory and the wizard moves on",
    "writes a cleared-for-release report.csv in the working directory",
    "creates export.csv in the working directory, removing the need for a manual step",
    "creates replacement.csv in the working directory",
])
def test_innocuous_wording_keeps_the_journey_route(effect):
    assert not removal_effect(effect), effect
    assert obligation_route(cli(expected={"side_effects": [effect]}), comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)


@pytest.mark.parametrize("effect", ["erases export.csv in the working directory", "truncates export.csv",
                                    "moves export.csv to archive/", "clears export.csv", "export.csv is removed",
                                    "renames out.csv to done.csv", "leaves no other files in the working directory",
                                    "overwrites export.csv in the working directory"])
def test_removals_rewrites_and_absence_claims_stay_refused_for_a_journey(effect):
    assert removal_effect(effect), effect
    route, why = obligation_route(cli(expected={"side_effects": [effect]}), comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None, (effect, why)


@pytest.mark.parametrize("text, need", [("persists after the service restarts", True), ("count after restart", True),
                                        ("a cold start keeps the total", True), ("the restartable flag is shown", False),
                                        ("a prerestart hook is listed", False), ("the value is persisted", False)])
def test_restart_needs_are_whole_words(text, need):
    assert restart_need(text) is need


TEXTS = {f"{R}.AC1": {"given": "a stored counter of 3", "when": "the service restarts", "then": "the counter is 3"},
         f"{R}.AC2": {"given": "an export", "when": "the export command runs", "then": "export.csv exists"}}


def test_a_restart_written_only_in_the_covered_criterion_is_found():
    o = ob()                                                     # its contract never says restart
    assert obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)[0] == "BLACK_BOX_TEST"
    route, why = obligation_route(o, comp(), criteria_texts=TEXTS)
    assert route is None and "a criterion it covers needs a restart" in why
    c = dict(comp(), test_obligations=[o])
    assert design_routes(c, criteria_texts=TEXTS)["TO-X"] == (None, why)
    assert unroutable(c, criteria_texts=TEXTS) == [why]
    assert "no verification route" in route_problem_for_test({"mode": "BLACK_BOX"}, o, comp(), criteria_texts=TEXTS)
    # a journey can restart: the CLI criterion's text without a restart, and with one, both still route
    assert obligation_route(cli(), comp(), criteria_texts=TEXTS) == (PRODUCT_JOURNEY, None)
    texts = dict(TEXTS, **{f"{R}.AC2": "after a restart export.csv still exists"})
    assert obligation_route(cli(), comp(), criteria_texts=texts) == (PRODUCT_JOURNEY, None)
