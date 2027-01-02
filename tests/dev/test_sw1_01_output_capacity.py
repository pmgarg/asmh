"""SW1-01 (owner, Dec 27 2026: "Distinguish an input-rejection limit from an output-capacity constraint. An output capacity need
not invent a rejection response, but the boundary and conditions that would otherwise exceed it must be tested. Preserve
negative testing for genuine refusal requirements.").

What the check trusts: the Then of the APPROVED criterion (from the store), which says whether a bound caps an output or a
request is refused. Whether the test sees the bound is decided by running it (tests/dev/test_reference_run.py)."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cr0024_test_analysis as A  # noqa: E402
from asmh.req.api import criterion_facets, output_capacities  # noqa: E402
from asmh.verify import test_analysis as TA  # noqa: E402


def _caps(then):
    return [(c["limit"], c["strict"], c["kind"]) for c in output_capacities(then)]


@pytest.mark.parametrize("then,cap", [
    ("HTTP 200 and the list has at most 20 notes", (20, False, "THINGS")), ("the list never shows more than 20 notes", (20, False, "THINGS")),
    ("no more than 5 tasks are listed", (5, False, "THINGS")), ("the answer has 20 or fewer rows", (20, False, "THINGS")),
    ("the list is limited to 20 notes", (20, False, "THINGS")), ("fewer than 21 entries are shown", (21, True, "THINGS")),
    ("at most five open loans are shown per member", (5, False, "THINGS")), ("a list of at most 20 notes is returned", (20, False, "THINGS")),
    ("the title is cut to 80 characters", (80, False, "SIZE")), ("the page is under 100 KB", (100000, True, "SIZE")),
    ("the discount is at most 50 EUR", (50, False, "AMOUNT")), ("the price is at most $50", (50, False, "AMOUNT")),
    ("the discount never exceeds 30%", (30, False, "AMOUNT"))])
def test_a_bound_on_what_the_product_gives_out_is_a_capacity(then, cap):
    assert _caps(then) == [cap]
    assert not {"ERROR", "REFUSAL"} & set(criterion_facets({"given": "g", "when": "w", "then": then})["polarity"])


@pytest.mark.parametrize("then", [
    "HTTP 400 and the message says at most 80 characters", "a note over 2 MB is refused", "the 21st note is rejected with HTTP 409",
    "shipping costs 5 for a total up to 100 EUR", "a total of at most 100 EUR costs 5", "an order of up to 5 items is accepted",
    "a user can add up to 5 tags", "the shipping cost is 0 for a total over 100 EUR", "the list has at least 1 note", "the total is 450",
    "the answer comes in at most 5 seconds", "the memory use stays below 100 MB", "the product retries at most 3 times",
    "the status is at least 400 and below 500", "the score is at most 100%", "the list has 20 notes", 'the page says "at most 20 notes"'])
def test_a_refusal_an_input_range_and_the_products_own_use_are_not_output_capacities(then):
    assert _caps(then) == []


HEAD = """import json, os, time, urllib.request
import pytest

BASE = os.environ['ASMH_TARGET']
LIMIT = 20


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data, method=method), timeout=30) as r:
        return r.status, json.loads(r.read())


def fill(n):
    for i in range(n):
        call('POST', '/expenses', {'title': f'note {i}'})


"""
LIST = "    status, rows = call('GET', '/expenses')\n    assert status == 200\n    assert len(rows) == 20\n"


def _checks(tail, then="HTTP 200 and the list has at most 20 notes", polarity=None, values=("20",)):
    body = (HEAD + tail).encode()
    rec = A._rec(body)
    texts = {**A.NEUTRAL_TEXTS, rec["criterion"]: {"given": "a user with notes", "when": "GET /expenses is called", "then": then}}
    return TA.analyse(rec, body, A._ob(), A.COMP, polarity=polarity, values=list(values), criteria_texts=texts)["checks"]


def test_the_boundary_is_still_demanded_on_the_answer():
    c = _checks("def test_a():\n    fill(25)\n    status, rows = call('GET', '/expenses')\n    assert status == 200\n    assert rows\n")
    assert c["values"]["ok"] is False


def test_a_test_of_the_bound_needs_no_refusal():
    c = _checks("def test_a():\n    fill(25)\n" + LIST)
    assert c["values"]["ok"] is True and c["negative_case"]["ok"] is None and c["capacity"]["ok"] is None   # tests/dev/test_reference_run.py


def test_a_refused_input_keeps_its_negative_case_and_has_no_capacity():
    then = "HTTP 409 and the 21st note is not stored"
    ok = "def test_a():\n    fill(20)\n    try:\n        call('POST', '/expenses', {'title': 'x'})\n    except urllib.error.HTTPError as e:\n" \
         "        assert e.code == 409\n    else:\n        pytest.fail('stored')\n"
    c = _checks(ok, then, "REFUSAL", ["409"])
    assert c["negative_case"]["ok"] is True and c["capacity"]["ok"] is None
    c = _checks("def test_a():\n    fill(25)\n" + LIST, then, "REFUSAL", ["409"])
    assert c["negative_case"]["ok"] is False                                     # making many does not stand in for the refusal


def test_a_long_body_is_read_in_a_short_time():
    tail = "def test_a():\n" + "".join(f"    call('POST', '/expenses', {{'title': 'n{i}', 'price': {i}}})\n" for i in range(1500)) + LIST
    start = time.monotonic()
    assert _checks(tail)["capacity"]["ok"] is None
    assert time.monotonic() - start < 20
