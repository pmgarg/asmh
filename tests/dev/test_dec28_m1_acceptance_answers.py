"""DEC28-M1 (CR-0097 clause 4): no check of a private acceptance suite rests only on the candidate's own report, by the form of a suite. The owner's
suites stay closed: what is shown here holds for every file that `load_suite` accepts, and a run loads its suite in no other way."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import ValidationError
from asmh.verify import oracles as OR
from asmh.verify.acceptance_suite import SUITE_FORMAT, load_suite, suite_checks

GOOD = {"id": "a-1", "method": "GET", "path": "/duration?seconds=60", "body": None, "expect": [{"field": "code", "equals": 200}, {"field": "body.minutes", "equals": 1}]}


def load(tmp_path, check):
    f = tmp_path / "checks.json"
    f.write_text(json.dumps({"format": SUITE_FORMAT, "checks": [check]}))
    return load_suite(f)["suite"]


@pytest.mark.parametrize("change", [
    {"method": "POST"}, {"expect": []}, {"expect": [{"field": "body.minutes"}]}, {"expect": [{"field": "body.minutes", "equals": 1, "ask": "isinstance"}]},
    {"expect": [{"field": "body.minutes", "is_a": "Duration"}]}, {"expect": [{"field": "body.minutes", "truthy": True}]}, {"expect": [{"field": "type(body)", "equals": 1}]},
    {"expect": [{"field": "logs", "equals": "saved"}]}])
def test_a_suite_can_only_ask_for_exact_data_of_an_http_answer(tmp_path, change):
    assert load(tmp_path, GOOD)["checks"] == [GOOD]
    with pytest.raises(ValidationError, match="not a GET request with exact expected answers"):
        load(tmp_path, {**GOOD, **change})


@pytest.mark.parametrize("says", [True, "yes", {"equals": True}, [1], "1", None, {"__eq__": True}])
def test_the_verifier_compares_and_a_product_that_agrees_with_everything_fails(tmp_path, says):
    checks = suite_checks(load(tmp_path, GOOD))
    assert {c["oracle"]["type"] for c in checks} == {"EXPECTED_OUTPUT"} and all(c["channel"] == "API" for c in checks)

    def verdicts(value):
        return {r["id"]: r["verdict"] for r in OR.run_checks(lambda a: {"code": 200, "body": {"minutes": value, "passed": True, "verdict": "PASS"}}, {"checks": checks})}
    assert set(verdicts(1).values()) == {"PASS"}
    assert verdicts(says)["a-1.body.minutes"] == "FAIL"
