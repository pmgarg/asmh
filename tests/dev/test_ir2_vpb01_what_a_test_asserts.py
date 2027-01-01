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
from asmh.verify.test_analysis import analyse, explicit_requests, request_values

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


# ---- V-TB-03: one When with several requests. tests/dev/data/grouped_requests_cases.json: the ordinary ways to send them all, and bodies that
# leave some out, keep them in an unused list or a message, or send them without asserting the answer
GROUPED = json.loads((Path(__file__).with_name("data") / "grouped_requests_cases.json").read_text())


@pytest.mark.parametrize("group", GROUPED)
def test_every_request_of_a_when_is_sent_and_its_answer_asserted(group):
    g = GROUPED[group]
    crit = {"given": "the service is running", "when": g["when"], "then": "every response status is 400"}
    op = "GET /fib" if group == "fib" else "POST /items"
    assert {k: c for k, b in g["sends_all"].items() if (c := checks(crit, op, b))} == {}
    assert [k for k, b in g["misses"].items() if [*checks(crit, op, b)] != ["request"]] == []


SENT = json.loads((Path(__file__).with_name("data") / "sent_requests_cases.json").read_text())


@pytest.mark.parametrize("case", SENT, ids=[c["what"] for c in SENT])
def test_the_ordinary_ways_to_send_a_request_count_and_a_loop_that_leaves_some_out_does_not(case):
    """V-VA-02 and the rest of V-TB-03: numbers with a minus, names of keywords, texts put together; `break`, `continue`, a slice, the last answer."""
    refused = checks(case["criterion"], case["operation"], case["body"])
    assert bool(refused) is not case["taken"], refused


def test_the_requests_that_are_missing_are_named():
    crit = {"given": "the service is running", "when": GROUPED["fib"]["when"], "then": "every response status is 400"}
    said = checks(crit, "GET /fib", "def test_c():\n    s, b = _call('GET', '/fib?n=x')\n    assert s == 400\n")["request"]
    assert "['GET /fib?n=', 'GET /fib']" in said and "send each of them" in said


def test_the_explicit_requests_of_a_when():
    assert explicit_requests("a client sends each of GET /fib?n=x, /fib?n= and /fib.") == [("GET", "/fib?n=x", None), ("GET", "/fib?n=", None), ("GET", "/fib", None)]
    assert explicit_requests('a client sends POST /items with the body {}; DELETE /items/none; `GET /items?limit=-1`') == \
        [("POST", "/items", {}), ("DELETE", "/items/none", None), ("GET", "/items?limit=-1", None)]
    assert explicit_requests("a client sends GET /notes/{id}, DELETE /notes/<id> and GET /notes/:id") == []             # the id the test got
    assert explicit_requests("a client sends GET /a and the product writes /var/log/a") == [("GET", "/a", None)]


@pytest.mark.parametrize("when, sent, taken", [
    ("a client sends GET /fib?n=", "/fib?n=x", False), ("a client sends GET /fib?n=", "/fib?n=", True), ("a client sends GET /fib", "/fib?n=x", False),
    ("a client sends GET /fib", "/fib", True), ("a client sends GET /fib?a=1&b=2", "/fib?b=2&a=1", True)])
def test_a_single_request_is_the_one_the_criterion_writes(when, sent, taken):
    crit = {"given": "the service is running", "when": when, "then": "the response status is 400"}
    assert (checks(crit, "GET /fib", f"def test_c():\n    s, b = _call('GET', '{sent}')\n    assert s == 400\n") == {}) is taken


# ---- a limit the criterion allows itself must not be refused by the test (a right product that answers 499, or 400, would fail it)
@pytest.mark.parametrize("then, taken, refused", [
    ("the status is in the range 400 to 499", ("400 <= s <= 499", "s >= 400 and s < 500", "s > 399 and s < 500", "not (s < 400 or s > 499)"),
     ("400 < s < 499", "400 < s <= 499", "400 <= s < 499", "s > 400 and s <= 499", "not (s <= 400 or s >= 499)")),
    ("the status is at most 499 and at least 400", ("400 <= s <= 499",), ("400 < s < 499",)),
    ("the count is more than 1000", ("b['count'] > 1000",), ()), ("the count is at least 1000", ("b['count'] >= 1000",), ("b['count'] > 1000",))])
def test_a_limit_that_the_criterion_includes_is_not_excluded(then, taken, refused):
    crit = {"given": "the service is running", "when": "a client sends GET /fib?n=x", "then": then}
    body = "def test_c():\n    s, b = _call('GET', '/fib?n=x')\n    assert %s\n"
    assert {w: c for w in taken if (c := checks(crit, "GET /fib", body % w))} == {}
    assert [w for w in refused if "values" not in checks(crit, "GET /fib", body % w)] == []


def test_files_that_an_answer_lists_are_not_the_files_on_disk():
    crit = {"given": "the product runs in an empty working directory", "when": "a client sends GET /fib?n=3", "then": "the response status is 200 and the body has 2 files listed"}
    disk = {"disk": {"start": "empty", "created": ["a", "b"], "changed": [], "removed": []}}
    body = "def test_c():\n    s, b = _call('GET', '/fib?n=3')\n    assert s == 200\n"
    assert "['2']" in checks(crit, "GET /fib", body, record=disk)["values"]
    assert checks({**crit, "then": "the response status is 200 and the product created 2 files"}, "GET /fib", body, record=disk) == {}


# ---- the value a request sends, beside the field it belongs to (V-TB-03 refused every body with a negative number; V-UA-06)
ENTRY = {"given": "the service is running", "when": 'a client sends POST /entries with the JSON body {"amount": -5, "note": "x"}', "then": "the response is HTTP 422"}
SENT = {
    "written out": "def test_c():\n    assert _call('POST', '/entries', {'amount': -5, 'note': 'x'})[0] == 422\n",
    "a valid body with one bad field": "VALID = {'amount': 5, 'note': 'x'}\ndef test_c():\n    assert _call('POST', '/entries', {**VALID, 'amount': -5})[0] == 422\n",
    "a copy": "VALID = {'amount': 5, 'note': 'x'}\ndef test_c():\n    bad = dict(VALID)\n    bad['amount'] = -5\n    assert _call('POST', '/entries', bad)[0] == 422\n",
    "a keyword": "VALID = {'amount': 5, 'note': 'x'}\ndef test_c():\n    assert _call('POST', '/entries', dict(VALID, amount=-5))[0] == 422\n",
    "a parameter": "@pytest.mark.parametrize('n', [-5, -1])\ndef test_c(n):\n    assert _call('POST', '/entries', {'amount': n, 'note': 'x'})[0] == 422\n",
    "a data class": "from dataclasses import dataclass, asdict\n@dataclass\nclass Entry:\n    amount: int\n    note: str = 'x'\ndef test_c():\n"
                    "    assert _call('POST', '/entries', asdict(Entry(-5)))[0] == 422\n",
    "JSON text": "def test_c():\n    assert _call('POST', '/entries', json.loads('{\"amount\": -5, \"note\": \"x\"}'))[0] == 422\n"}
NOT_SENT = {
    "another value": "def test_c():\n    assert _call('POST', '/entries', {'amount': 5, 'note': 'x'})[0] == 422\n",
    "under another name": "def test_c():\n    assert _call('POST', '/entries', {'amount': 5, 'note': 'x', 'rank': -5})[0] == 422\n",
    "replaced before it is sent": "def test_c():\n    body = {'amount': -5, 'note': 'x'}\n    body['amount'] = 5\n    assert _call('POST', '/entries', body)[0] == 422\n",
    "a data class with another default": SENT["a data class"].replace("= 'x'", "= 'y'")}


@pytest.mark.parametrize("how", [*SENT, *NOT_SENT])
def test_a_request_carries_each_value_in_its_own_field(how):
    refused = checks(ENTRY, "POST /entries", {**SENT, **NOT_SENT}[how])
    assert [*refused] == ([] if how in SENT else ["request"]), refused
