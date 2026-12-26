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


def checks(criterion, operation, body, head=DATA["head"]):
    f = criterion_facets(criterion)
    contract = {"trigger": {"kind": "CALL", "ref": "IF-1"}, "assertions": []}
    ob = {"id": "TO-1", "tier": 2, "level": 2, "criteria": ["r.AC1"], "interfaces": ["IF-1"], "contract": contract}
    design = {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "signature": {"operation": operation}}]}
    a = analyse({"mode": "BLACK_BOX", "criterion": "r.AC1", "interface": "IF-1", "contract": contract}, (head + body).encode(), ob, design,
                criteria_texts={"r.AC1": criterion}, values=f["then_values"], polarity=(f["polarity"] or [None])[0])
    return {k: c["detail"] for k, c in a["checks"].items() if c["ok"] is False and k != "route"}


@pytest.mark.parametrize("what", CASES)
def test_a_body_is_taken_exactly_when_it_asserts_the_criterion(what):
    c = CASES[what]
    refused = checks(c["criterion"], c["operation"], c["test"])
    assert bool(refused) is not c["accept"], refused


def test_a_call_that_cannot_be_followed_is_named():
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
    said = checks(crit, "GET /convert", body)["values"]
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
