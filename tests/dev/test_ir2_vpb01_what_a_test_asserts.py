"""V-PB-01, V-PB-04, V-RC-05 (E2E-01's second round): which protected tests really assert the values of their criterion and send the
request it states. tests/dev/data/asserted_values_cases.json holds the bodies: ordinary honest shapes (a client class, a nested function,
a fixture that returns a function, polling, a list of errors, `or` over cases the criterion allows ...) that must pass, and bodies
that pass on a wrong product (one side of an `or`, a caught or skipped check, a default that stands in for a missing answer, a loop
over nothing, another request ...) that must be refused with the value or request they miss."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.req.constraints import criterion_facets
from asmh.verify.test_analysis import analyse, request_values

DATA = json.loads((Path(__file__).with_name("data") / "asserted_values_cases.json").read_text())
CASES = {c["what"]: c for c in DATA["cases"]}


def analysis(criterion, operation, body, head=DATA["head"], record=None):
    f = criterion_facets(criterion)
    contract = {"trigger": {"kind": "CALL", "ref": "IF-1"}, "assertions": []}
    ob = {"id": "TO-1", "tier": 2, "level": 2, "criteria": ["r.AC1"], "interfaces": ["IF-1"], "contract": contract}
    design = {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "signature": {"operation": operation}}]}
    return analyse({"mode": "BLACK_BOX", "criterion": "r.AC1", "interface": "IF-1", "contract": contract, **(record or {})}, (head + body).encode(), ob, design,
                   criteria_texts={"r.AC1": criterion}, values=f["then_values"], polarity=(f["polarity"] or [None])[0])


def checks(*args, **kw):
    return {k: c["detail"] for k, c in analysis(*args, **kw)["checks"].items() if c["ok"] is False and k != "route"}


@pytest.mark.parametrize("what", CASES)
def test_a_body_is_taken_exactly_when_it_asserts_the_criterion(what):
    c = CASES[what]
    refused = checks(c["criterion"], c["operation"], c["test"])
    assert bool(refused) is not c["accept"], refused


def test_a_call_that_cannot_be_followed_is_named():
    """V-UA-06: a check that cannot be followed is a question for the review of the test, no refusal. What fails no test is none."""
    crit = {"given": "the service is running", "when": "a client sends GET /convert?c=100", "then": "the response is HTTP 200 with the text \"boils\""}
    body = """
class Client:
    def expect(self, path, status, text):
        got = _call('GET', path)
        assert got[0] == status and got[1]['text'] == text
CLIENTS = {'a': Client()}
def test_c():
    CLIENTS['a'].expect('/convert?c=100', 200, 'boils')
"""
    said = analysis(crit, "GET /convert", body)["checks"]["values"]
    assert said["ok"] and "for the review of the test: CLIENTS['a'].expect() in line" in said["detail"] and "'boils'" in said["detail"]
    said = checks(crit, "GET /convert", body.replace("assert got", "return got"))["values"]
    assert "not followed: CLIENTS['a'].expect() in line" in said and "'boils'" in said


def test_the_request_values_of_a_when():
    assert request_values("a client sends GET /units?from=km&to=mi.") == ["km", "mi"]
    assert request_values('a client sends POST /notes with {"text": "milk", "tags": ["a", 2], "open": true}') == ["milk", "a", "2"]
    assert request_values("a client sends GET /notes?after=<id of note 1>") == []
    assert request_values("a client sends GET /notes/{id} and then DELETE /notes/{id}") == []


NOT_FOUND = {"given": "the service is running", "when": "a client sends GET /time?seconds=60", "then": "the response is HTTP 404"}
REFUSED = {"given": "the service is running", "when": "a client sends GET /convert?c=warm", "then": "the response is HTTP 400"}


def test_a_criterion_about_a_path_the_product_does_not_serve_names_its_operation_itself():
    """The order for one criterion (E2E-04) can be about a path no interface of the design has: its own request is the operation."""
    body = "def test_c():\n    s, b = _call('GET', '%s?seconds=60')\n    assert s == 404\n"
    assert checks(NOT_FOUND, "GET /duration", body % "/time") == {}
    assert "names none of the obligation's operations" in checks(NOT_FOUND, "GET /duration", body % "/other")["operation"]


@pytest.mark.parametrize("line, taken", [
    ("assert _call('GET', '/convert?c=warm') == (400, None)", True), ("assert all(c == 400 for c in [s])", True),
    ("assert {'s': s} == {'s': 400}", True), ("assert s == HTTPStatus.BAD_REQUEST.value", True), ("assert (s, b) == (400, None)", True),
    ("assert (s, b) == (404, None)", False), ("assert s != 200", False), ("assert s in (200, 400)", False)])
def test_a_refusal_is_read_however_the_answer_is_compared(line, taken):
    body = f"from http import HTTPStatus\ndef test_c():\n    s, b = _call('GET', '/convert?c=warm')\n    {line}\n"
    assert ("negative_case" not in checks(REFUSED, "GET /convert", body)) is taken


CLASS_WAYS = ("400 <= s <= 499", "400 <= s < 500", "s // 100 == 4", "s in range(400, 500)", "s > 399 and s < 500")
CLASS_WRONG = ("s != 200", "s < 500", "s >= 400", "s == 200", "100 <= s <= 599", "s // 100 in (2, 4)", "s in range(200, 500)")


@pytest.mark.parametrize("then", [
    "every response status is in the range 400 to 499", "each response has a 4xx status", "every response status is a 4xx client error",
    "each response status is between 400 and 499 inclusive", "each response status is at least 400 and below 500",
    "every response status is 4xx (400 to 499)", "each response is a client error with a status from 400 to 499"])
def test_any_status_of_a_class_is_asserted_by_both_its_ends(then):
    """Paid run 51946599942 wrote "in the range 400 to 599", as its author is told to. The rule of asserted values (E2E-01) then
    took no way of writing that test: each of the two numbers had to be equal to the answer."""
    crit = {"given": "the service is running", "when": "a client sends each of GET /add?a=x; GET /add", "then": then}
    body = "def test_c():\n    for p in ('/add?a=x', '/add'):\n        s, b = _call('GET', p)\n        assert %s\n"
    assert [w for w in CLASS_WAYS if checks(crit, "GET /add", body % w)] == []
    assert [w for w in CLASS_WRONG if not checks(crit, "GET /add", body % w)] == []


@pytest.mark.parametrize("then", ["the status is in the range 400 to 599", "the response has a status of 400 or higher", "the status is 4xx or 5xx"])
def test_an_open_range_of_refusals_needs_its_lower_end(then):
    crit = {"given": "the service is running", "when": "a client sends POST /add", "then": then}
    body = "def test_c():\n    s, b = _call('POST', '/add')\n    assert %s\n"
    assert [w for w in ("400 <= s <= 599", "s >= 400", "400 <= s < 600", "s > 399") if checks(crit, "POST /add", body % w)] == []
    assert [w for w in ("s != 200", "s >= 300", "s <= 599", "s >= 500") if not checks(crit, "POST /add", body % w)] == []
    assert criterion_facets(crit)["polarity"] == ["ERROR"]


def test_a_count_of_files_is_the_disk_expectations():
    """The author is told to write "the working directory contains 0 files"; the controller counts them, the test body cannot."""
    crit = {"given": "the product runs in an empty working directory", "when": "a client sends GET /add?a=6&b=7",
            "then": 'the response status is 200, the JSON body is {"sum": 13} and the working directory contains 0 files'}
    body = "def test_c():\n    s, b = _call('GET', '/add?a=6&b=7')\n    assert (s, b) == (200, {'sum': 13})\n"
    disk = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}
    assert "['0']" in checks(crit, "GET /add", body)["values"]
    assert checks(crit, "GET /add", body, record={"disk": disk}) == {}
    assert "['0']" in checks(crit, "GET /add", body, record={"disk": {**disk, "created": ["a.txt"]}})["values"]
