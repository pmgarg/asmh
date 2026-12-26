"""SW1-01 (internal review, Dec 2026): a Then demands a refused case only when it says that something is refused or fails, and a
refused case is one the test really compares.

What the check trusts: the Then of the APPROVED criterion (criteria_texts, from the store) and the parsed test body. An author
of a test can write neither of them for another project; a body can only pass by comparing the named status."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cr0024_test_analysis as A  # noqa: E402
from asmh.req.api import criterion_facets, named_statuses  # noqa: E402
from asmh.verify import test_analysis as TA  # noqa: E402

SUCCESS = ["HTTP 200 and the list has at most 20 notes", "HTTP 200 and the field error is null", "HTTP 200 and the total is 450",
           "HTTP 200 and the shipping cost is 0 for a total over 100 EUR", "the total is 450", "the answer has 404 notes",
           "HTTP 200 and no failed order is listed", "the field failed is 3", "the answer has no error", "no error is shown",
           "the list is shown without an error", "the order is not refused", "the count of failed logins is 3",
           "the price is at most 500 EUR", "the export does not fail", "the column denied is empty", "HTTP 201 and errors is an empty list",
           "the list holds the 3 rejected orders", 'the answer is {"error": null}', "the table shows 410 rows",
           "at least 500 rows are listed", "the page costs 402 EUR", "the errors are 0", "response 200 with error count 0",
           "the program prints 5 and exits with 0", "the body reads 'status 404'"]
REFUSED = ["HTTP 400", "the answer is HTTP 404", "the status is 409", "it answers 422", "refused with HTTP 400", "404",
           "the request is refused", "the upload is rejected", "access is denied", "the booking is not accepted", "the service responds with a 403",
           "an error message is shown", "the call fails", "the command exits with a non-zero status", "a ValueError exception is raised",
           "HTTP 400 and no note is created", "the client gets a 4xx status", "HTTP 409 or 422", "the login is not allowed",
           "HTTP 400 and the total stays 450", "status code 413", "the answer has the status 401", "the request is refused and nothing is stored",
           "the response is 400 Bad Request", "HTTP 404 with an error object", "the program raises ValueError"]


def _demand(then):
    return {"ERROR", "REFUSAL"} & set(criterion_facets({"given": "g", "when": "w", "then": then})["polarity"])


@pytest.mark.parametrize("then", SUCCESS)
def test_a_then_that_shows_a_success_demands_no_refused_case(then):
    assert not _demand(then)


@pytest.mark.parametrize("then", REFUSED)
def test_a_then_that_shows_a_refusal_demands_one(then):
    assert _demand(then)


def test_the_statuses_a_then_names():
    assert named_statuses("HTTP 409 or 422 and the total is 450") == ["409", "422"]
    assert named_statuses("HTTP 200 and the total is 450") == ["200"]
    assert named_statuses("the client gets a 4xx status") == ["4xx"]
    assert named_statuses("the total is 450") == [] == named_statuses("") == named_statuses(None)


HEAD = ("import os, urllib.request, urllib.error\nfrom http import HTTPStatus\nimport pytest\n\n\ndef call():\n    try:\n"
        "        return urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses')\n"
        "    except urllib.error.HTTPError as e:\n        return e\n\n\n")


def _neg(tail, then):
    body = (HEAD + tail).encode()
    rec = A._rec(body)
    texts = {**A.NEUTRAL_TEXTS, rec["criterion"]: {"given": "g", "when": "w", "then": then}}
    return TA.analyse(rec, body, A._ob(), A.COMP, polarity="REFUSAL", criteria_texts=texts)["checks"]["negative_case"]["ok"]


T = "def test_a():\n    r = call()\n    body = r.read().decode()\n"


@pytest.mark.parametrize("tail", [
    T + "    assert r.status == 400\n", T + "    assert 400 == r.status, body\n", T + "    assert r.status in (400,)\n",
    T + "    if r.status != 400:\n        pytest.fail(body)\n", T + "    assert r.status == HTTPStatus.BAD_REQUEST and body\n",
    "@pytest.mark.parametrize('code', [400])\ndef test_a(code):\n    assert call().status == code\n",
    "@pytest.mark.parametrize('q,code', [('x', 200), ('', 400)])\ndef test_a(q, code):\n    assert call().status == code\n",
    "def test_a():\n    for q, code in [('x', 200), ('', 400)]:\n        assert call().status == code\n",
    "class TestA:\n    def test_a(self):\n        self.assertEqual(call().status, 400)\n"])
def test_the_named_status_compared_is_a_refused_case(tail):
    assert _neg(tail, "refused with HTTP 400") is True
    assert _neg(tail, "the request is refused") is True


@pytest.mark.parametrize("tail", [
    T + "    # expected 400\n    assert r.status != 500\n", T + "    assert r.status != 400\n", T + "    assert not r.status == 400\n",
    T + "    assert r.status == 200, 400\n", T + "    assert r.status == 200 or r.status == 400\n", T + "    assert r.status in (200, 400)\n",
    T + "    assert r.status < 500\n", T + "    if r.status == 400:\n        pytest.fail(body)\n    assert body\n",
    T + "    assert 'error' not in body\n", T + "    assert r.status == 200 and 'x' in body\n",
    "def test_a():\n    try:\n        r = call()\n    except urllib.error.HTTPError:\n        pass\n    assert True\n"])
def test_what_does_not_compare_a_refusal_is_not_one(tail):
    assert _neg(tail, "refused with HTTP 400") is False
    assert _neg(tail, "the request is refused") is False


def test_another_status_or_only_an_exception_does_not_stand_for_the_named_one():
    assert _neg(T + "    assert r.status == 404\n", "refused with HTTP 400") is False
    assert _neg(T + "    assert r.status >= 400\n", "refused with HTTP 400") is False
    either = T + "    assert r.status in (400, 422)\n"                            # a product answering 422 would pass
    assert _neg(either, "refused with HTTP 400") is False
    assert _neg(either, "HTTP 400 or 422") is True and _neg(either, "the request is refused") is True
    assert _neg(T + "    assert r.status >= 400\n", "the request is refused") is True
    raises = "def test_a():\n    with pytest.raises(urllib.error.HTTPError):\n        urllib.request.urlopen(os.environ['ASMH_TARGET'])\n"
    assert _neg(raises, "refused with HTTP 400") is False and _neg(raises, "the request is refused") is True
    shut = ("def test_a():\n    try:\n        urllib.request.urlopen(os.environ['ASMH_TARGET'])\n        pytest.fail('accepted')\n"
            "    except urllib.error.HTTPError:\n        pass\n")
    assert _neg(shut, "the request is refused") is True
