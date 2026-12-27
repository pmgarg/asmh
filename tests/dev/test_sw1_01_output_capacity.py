"""SW1-01 (owner, Dec 27 2026: "Distinguish an input-rejection limit from an output-capacity constraint. An output capacity need
not invent a rejection response, but the boundary and conditions that would otherwise exceed it must be tested. Preserve
negative testing for genuine refusal requirements.").

What the check trusts: the Then of the APPROVED criterion (from the store), which says whether a bound caps an output or a
request is refused, and the parsed body of the stored test. The test's author writes only the body: an absent amount, one that
only stands in the expectation, and an amount of something else (a timeout, a wait loop) all fail."""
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


@pytest.mark.parametrize("setup", [
    "    for i in range(21):\n        call('POST', '/expenses', {'title': str(i)})\n",
    "    fill(25)\n", "    fill(n=LIMIT + 1)\n", "    fill(10)\n    fill(11)\n",
    "    for a in range(5):\n        for b in range(5):\n            call('POST', '/expenses', {'title': f'{a}{b}'})\n",
    "    made = [call('POST', '/expenses', {'title': str(i)}) for i in range(25)]\n    assert len(made) == 25\n",
    "    assert all(call('POST', '/expenses', {'title': str(i)})[0] == 201 for i in range(25))\n",
    "    i = 0\n    while i <= 20:\n        call('POST', '/expenses', {'title': str(i)})\n        i += 1\n",
    "    call('POST', '/expenses/import', [{'title': 'x'}] * 25)\n",
    "    call('POST', '/expenses/import', {'csv': 'title\\n' * 25})\n",
    "    for i in range(25):\n        call('POST', '/expenses', {'title': str(i)})\n        time.sleep(0.01)\n"])
def test_a_test_that_creates_more_than_the_capacity_is_never_sent_back(setup):
    c = _checks("def test_a():\n" + setup + LIST)
    assert c["capacity"]["ok"] is True and c["values"]["ok"] is True, c
    assert "Certain is only" in c["capacity"]["detail"]                          # not the one plain form (V-ZD-01): a question for the review
    assert c["negative_case"]["ok"] is None


def test_the_amount_may_be_a_parameter_or_a_fixture():
    assert _checks("@pytest.mark.parametrize('n', [20, 21])\ndef test_a(n):\n    fill(n)\n" + LIST)["capacity"]["ok"] is True
    assert _checks("@pytest.fixture\ndef notes():\n    fill(30)\n\n\ndef test_a(notes):\n" + LIST)["capacity"]["ok"] is True
    assert _checks("@pytest.mark.parametrize('n', [5, 20])\ndef test_a(n):\n    fill(n)\n" + LIST)["capacity"]["detail"]


@pytest.mark.parametrize("setup", [
    "",                                                                          # nothing is created
    "    call('POST', '/expenses', {'title': 'a'})\n",                           # one note
    "    fill(20)\n",                                                            # the boundary alone: nothing exceeds it
    "    fill(LIMIT)\n", "    fill(LIMIT - 1)\n",
    "    # 25 notes exist\n    expected = 25\n",                                 # only said
    "    for _ in range(50):\n        call('GET', '/expenses')\n",               # only reads
    "    ids = [r['id'] for r in call('GET', '/expenses')[1]]\n    assert ids == list(range(25))\n"])
def test_a_test_that_never_exceeds_the_capacity_is_sent_back_with_what_to_add(setup):
    c = _checks("def test_a():\n" + setup + LIST)["capacity"]
    assert c["ok"] is False and "21 or more" in c["detail"] and "no refusal is asked for" in c["detail"]


def test_the_plain_form_passes_without_any_refusal():
    c = _checks("def test_a():\n    for i in range(LIMIT + 1):\n        assert call('POST', '/expenses', {'title': str(i)})[0] == 201\n" + LIST)
    assert c["capacity"] == {"ok": True, "detail": ""} and c["values"]["ok"] is True and c["negative_case"]["ok"] is None


def test_the_boundary_is_still_demanded_on_the_answer():
    c = _checks("def test_a():\n    fill(25)\n    status, rows = call('GET', '/expenses')\n    assert status == 200\n    assert rows\n")
    assert c["capacity"]["ok"] is True and c["values"]["ok"] is False


@pytest.mark.parametrize("then,values,good,bad", [
    ("the title is cut to 80 characters", ["80"], "call('POST', '/expenses', {'title': 'x' * 81})", "call('POST', '/expenses', {'title': 'x' * 80})"),
    ("the discount is at most 50 EUR", ["50"], "call('POST', '/expenses', {'total': 600})", "call('POST', '/expenses', {'total': 40})"),
    ("the discount is at most 50 EUR", ["50"], "call('POST', '/quote?total=600')", "call('POST', '/quote?total=40')"),
    ("the discount is at most 50 EUR", ["50"], "[call('POST', f'/quote?total={t}') for t in (40, 600)][0]",
     "[call('POST', f'/quote?total={t}') for t in (10, 20)][0]"),
    ("the total is at most 100", ["100"], "call('POST', '/expenses', {'price': 40, 'quantity': 3})", "call('POST', '/expenses', {'price': 9, 'quantity': 3})"),
    ("the price is below 100", ["100"], "call('POST', '/expenses', {'price': '100'})", "call('POST', '/expenses', {'price': '99'})")])
def test_a_text_and_an_amount_have_to_exceed_the_bound_too(then, values, good, bad):
    tail = "def test_a():\n    status, got = %s\n    assert status == 201\n"
    assert _checks(tail % good, then, values=values)["capacity"]["ok"] is True
    c = _checks(tail % bad, then, values=values)["capacity"]
    assert c["ok"] is False or "Certain is only" in c["detail"]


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
    assert _checks(tail)["capacity"]["ok"] is True
    assert time.monotonic() - start < 20


@pytest.mark.parametrize("then,args,stdin,ok", [
    ("the output has at most 20 lines", [], "x\n" * 21, True), ("the output has at most 20 lines", [], "x\n" * 20, False),
    ("the output has at most 20 lines", ["x"] * 25, "", True), ("the output has at most 20 lines", [], "", False),
    ("the title is cut to 80 characters", ["y" * 81], "", True), ("the title is cut to 80 characters", ["y" * 80], "", False),
    ("the discount is at most 50 EUR", [], "600", True), ("the discount is at most 50 EUR", [], "40", False),
    ("the output has at most 2 lines", ["a", "b"], "", False), ("the output has 20 lines", [], "", None)])
def test_a_test_that_is_data_has_to_exceed_the_capacity_too(then, args, stdin, ok):
    """The checks of a library or a command (S2.7.4) are no Python: their own amounts are read, never what they expect."""
    import test_command_tests as C
    comp = {"interfaces": [C.CMD]}
    ob = {"id": "TO-1", "requirement": "R", "criterion": "R.AC1", "interface": "IF-T", "tier": 1}
    body = C.body(actions=[{"op": "cli", "args": args, "stdin": stdin}],
                  oracle={"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "z\n" * 30})
    rec = {**A._rec(body), "criterion": "R.AC1", "interface": "IF-T", "body": {"language": C.T.LANGUAGE}}
    got = TA.analyse(rec, body, ob, comp, criteria_texts={"R.AC1": {"given": "a list", "when": "the command runs", "then": then}}, phase=2)["checks"]
    assert got["capacity"]["ok"] is ok, got
    assert ok is not False or "assert the bound on the answer" in got["capacity"]["detail"]
