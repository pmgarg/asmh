"""V-VE-02 (P1): what a test makes is added up call by call and for each test by itself, so 15 + 5 notes are 20 and not 2 x 15.
V-VE-01 (P2): the length of a text and the size of a number are read in the ordinary ways of writing them, and one that the file does
not state goes to the review of the test like an unread count. tests/dev/data/capacity_amount_cases.json: honest tests and tests
that stay at the bound (the verifier's round 7 and new ones).

Trust anchors: the approved criterion (the bound) and the text of the test (the amounts it states). ABSENT/EMPTY: a file that makes
nothing is refused. Known limits: things of another resource count too, and an amount from another module or a file is a question for
the review, not a proof."""
from __future__ import annotations

import ast
import json
import time
from pathlib import Path

import pytest

from asmh.req.api import output_capacities
from asmh.verify.test_capacity import not_exceeded

CASES = json.loads((Path(__file__).with_name("data") / "capacity_amount_cases.json").read_text())
HEAD = ("import json, os, urllib.request, pytest, string, textwrap, random\nBASE = os.environ['ASMH_TARGET']\ndef call(method, path, body=None):\n"
        "    data = json.dumps(body).encode() if body is not None else None\n    with urllib.request.urlopen(urllib.request.Request(BASE + path, "
        "data=data, method=method), timeout=30) as r:\n        return r.status, json.loads(r.read())\n")


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["what"])
def test_no_good_test_is_sent_back_and_no_wrong_one_passes(case):
    asked: list[str] = []
    refused = not_exceeded(ast.parse(HEAD + case["test"]), output_capacities(case["then"]), asked)
    # since V-ZD-01 these forms are questions at best: a good one is never sent back, a wrong one never passes
    assert not refused if case["accept"] else refused or asked


@pytest.mark.parametrize("then, sent, asked", [
    ("each title in the list is cut to 80 characters", "{'title': LONG}", 'a text of more than 80 characters written there'),
    ("the discount is at most 50", "{'price': LONG}", 'a number whose result would be more than 50 written there')])
def test_what_the_file_does_not_state_is_named_for_the_review(then, sent, asked):
    unread: list[str] = []
    body = f"from data import LONG\ndef test_a():\n    call('POST', '/notes', {sent})\n"
    assert not_exceeded(ast.parse(HEAD + body), output_capacities(then), unread) == []
    assert asked in unread[0]


@pytest.mark.parametrize("asked, most", [("the list has at most 20 notes", 5), ("a note has at most 200 characters", 30), ("the total is at most 5000", 30)])
def test_a_large_table_and_a_long_chain_of_helpers_end(asked, most):
    chain = "".join(f"def f{i}(n):\n" + f"    f{i + 1}(n)\n" * 8 for i in range(5)) + "def f5(n):\n    for i in range(n): call('POST', '/n', {})\n"
    body = chain + "".join(f"def test_{i}():\n    for a in {list(range(30))}:\n        for b in {list(range(30))}: f{i % 6}(1)\n" for i in range(60))
    t = time.process_time()                                  # its own work, whatever else the machine does
    not_exceeded(ast.parse(HEAD + body), output_capacities(asked))
    assert time.process_time() - t < most
