"""Checkpoint 19 CP19-03: every declared side effect needs a supported verification route of its own. Only effects on
files in the candidate's working directory are observed (the CR-0022 BLACK_BOX disk view, final state); database,
network, transient, process-state and broad persistence effects, and effects that do not say where they happen, are
verifier capability gaps, never satisfied by a working-directory snapshot."""
from __future__ import annotations

import pytest

from asmh.verify.api import BLACK_BOX_TEST, obligation_route, route_problem_for_test, unroutable
from asmh.verify.disk import SIDE_EFFECT_CLASSES, side_effect_class, side_effect_problems
from tests.dev.test_cr0022_disk_view import NONE_NEW, comp, ob
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

SUPPORTED = ["no file is written to the working directory", "writes data/<id>.json",
             "creates exports/report.csv in the working directory", "0 new files in working dir",
             "removes the lock file from the current directory"]
UNSUPPORTED = [
    ("stores the expense in the SQLite database", "DATABASE"),
    ("writes data.db in the working directory", "DATABASE"),        # a file listing does not observe rows
    ("inserts a row into the audit table", "DATABASE"),
    ("sends an email to the manager", "NETWORK"),
    ("posts to the payment webhook", "NETWORK"),
    ("a temporary file is created then deleted", "TRANSIENT"),
    ("writes a scratch file while processing", "TRANSIENT"),
    ("nothing is persisted anywhere", "BROAD_PERSISTENCE"),
    ("no data is persisted between requests", "BROAD_PERSISTENCE"),
    ("writes /var/log/app.log", "BROAD_PERSISTENCE"),
    ("keeps the running total in memory", "PROCESS_STATE"),
    ("no file is written", "UNCLASSIFIED"),                         # where? the design must say
]


@pytest.mark.parametrize("text", SUPPORTED)
def test_a_working_directory_effect_routes_to_the_black_box_disk_view(text):
    assert side_effect_class(text) == "WORKING_DIRECTORY" and side_effect_problems(ob(side=(text,))) == []
    assert obligation_route(ob(side=(text,)), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)


@pytest.mark.parametrize("text,cls", UNSUPPORTED)
def test_every_other_effect_is_a_capability_gap_never_a_snapshot(text, cls):
    assert side_effect_class(text) == cls and cls in SIDE_EFFECT_CLASSES
    route, why = obligation_route(ob(side=(text,)), comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and f"a {cls} effect" in why, why
    # the gap reaches the design check and refuses a test of it at submission, disk expectation or not
    assert any(cls in w for w in unroutable({"interfaces": comp()["interfaces"], "test_obligations": [ob(side=(text,))]}, criteria_texts=NEUTRAL_TEXTS))
    assert "no verification route" in route_problem_for_test({"mode": "BLACK_BOX", "disk": NONE_NEW},
                                                             ob(side=(text,)), comp(), criteria_texts=NEUTRAL_TEXTS)


def test_one_unsupported_effect_makes_the_obligation_a_gap_and_names_only_it():
    o = ob(side=(SUPPORTED[0], "sends an email to the manager"))
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "NETWORK" in why and repr(SUPPORTED[0]) not in why


def test_a_tier_1_side_effect_is_never_left_to_an_in_process_test():
    o = dict(ob(side=(SUPPORTED[1],)), tier=1)
    assert obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    assert "needs a BLACK_BOX test" in route_problem_for_test({"mode": "IN_PROCESS"}, o, comp(), criteria_texts=NEUTRAL_TEXTS)
    # CP21-02: a K5 interface kind (LIBRARY_API); an unknown kind label has no route at all (fail closed)
    unserved = {"interfaces": [dict(comp()["interfaces"][0], kind="LIBRARY_API", name="add",
                                    signature={"function": "add"}, semantics={"operation": "add"})]}
    route, why = obligation_route(o, unserved, criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "disk view" in why
    assert obligation_route(dict(ob(side=()), tier=1), unserved, criteria_texts=NEUTRAL_TEXTS)[0] is not None   # no side effect: unchanged
