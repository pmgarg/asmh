"""External review of 28 December 2026, DEC28-07 (FR-04-12): an expected or approved value is compared with its JSON type. Python's == takes
true for 1 and false for 0 at any depth, so a check of the independent suite or a signed value could be exchanged for another one. FR-VR-16."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import freeze, same_json
from asmh.evals.arms import ablation_difference  # noqa: F401  (the module loads with the rule below)
from asmh.evals.protocol import scope_problems
from asmh.evals.review_files import holds
from asmh.verify import journeys as J
from asmh.verify.acceptance_suite import SUITE_FORMAT, outline, resolved, suite_checks, suite_problems
from asmh.verify.manifest import obligation_digest

SAME = [(1, 1.0), ({"a": [1, {"b": None}]}, {"a": (1.0, {"b": None})}), (2**60, 2**60), ("ä", "ä"), ({"b": 1, "a": 2}, {"a": 2, "b": 1})]
OTHER = [(1, True), (0, False), (1.0, True), ([0], [False]), ({"a": {"b": 1}}, {"a": {"b": True}}), (1, "1"), (None, False), (2**60, 2**60 + 1),
         (float("nan"), float("nan")), ([1], {"0": 1}), ("", None)]


@pytest.mark.parametrize("a, b, same", [(a, b, True) for a, b in SAME] + [(a, b, False) for a, b in OTHER])
def test_two_values_are_one_only_with_their_json_types(a, b, same):
    assert same_json(a, b) is same and same_json(b, a) is same and same_json({"x": [a]}, freeze({"x": [b]})) is same


def suite(value):
    return {"format": SUITE_FORMAT, "checks": [{"id": "a-1", "method": "GET", "path": "/add?a=0&b=1", "body": None,
                                                "expect": [{"field": "code", "equals": 200}, {"field": "body.result", "equals": value}]}]}


def signed(value, **change):
    m = {"checks": [dict(c, criteria=["REQ-1/AC-1"]) for c in suite_checks(suite(value))]}
    m["checks"][1].update(change)
    return json.loads(json.dumps(m))                                 # as the QA person's file brings it


@pytest.mark.parametrize("asked, brought", [(1, True), (True, 1), (0, False), (False, 0), (1, 1.0), (1.0, 1), ([1, 0], [1, False]), ({"n": {"m": 1}}, {"n": {"m": True}}),
                                            (1, "1"), (None, False), (5, 6)])
def test_a_check_of_the_independent_suite_with_a_value_of_another_type_was_changed(asked, brought):
    assert suite_problems(signed(asked), suite(asked)) == []                                       # the honest manifest, as before
    assert suite_problems(signed(brought), suite(asked)) == ["independent check a-1.body.result was changed"]


def test_every_other_part_of_a_suite_check_is_compared_with_its_type_too():
    assert suite_problems(signed(1, mandatory=1), suite(1)) == ["independent check a-1.body.result was changed"]
    assert suite_problems(signed(1, limits={}), suite(1)) == ["independent check a-1.body.result was changed"]
    m = signed(1)
    m["checks"].insert(0, copy.deepcopy(m["checks"][1]))
    assert suite_problems(m, suite(1)) == ["independent check a-1.body.result is there 2 times"]
    m["checks"][0]["oracle"]["expected"] = True                      # a changed copy before the right one: the last one is not the only one
    assert suite_problems(m, suite(1)) == ["independent check a-1.body.result was changed"]
    full = signed(1)                                                 # the way through the outline and back is no change
    held = {obligation_digest(c): c for c in full["checks"]}
    assert suite_problems(resolved(outline(full), held), suite(1)) == []


def test_an_expected_value_that_is_no_json_number_never_counts_as_unchanged():
    m = signed(1)
    m["checks"][1]["oracle"]["expected"] = float("nan")
    assert suite_problems(m, suite(float("nan"))) == ["independent check a-1.body.result was changed"]


def test_an_owner_signed_scope_is_for_the_setting_as_it_was_signed():
    class Review:
        scope = freeze([{"reservation": "reservation:a", "budget_usd": 5.0, "execution": {"program": "p", "model": "m", "retry": 1}}])
    run = {"reservation": "reservation:a", "budget_usd": 5, "execution": {"program": "p", "model": "m", "retry": 1.0}}
    assert scope_problems(Review, run) == []
    assert scope_problems(Review, {**run, "execution": {**run["execution"], "retry": True}})


def test_a_review_file_and_a_sitemap_are_compared_with_their_types(tmp_path):
    f = tmp_path / "packet.json"
    f.write_text(json.dumps({"open": 1}))
    assert holds(f, {"open": 1}) and not holds(f, {"open": True})
    own = [{"name": "add", "kind": "create", "entity": 1}]
    assert J.redefined_operations(own, copy.deepcopy(own)) == [] and J.redefined_operations(own, [{**own[0], "entity": True}])
