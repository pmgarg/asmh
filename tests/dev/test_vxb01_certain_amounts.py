"""V-XB-01, V-XB-02, V-XB-05: whether a test makes more than an output's bound is decided from what it certainly gives the candidate, by
reading it (asmh/verify/test_plain.py), and never from an estimate. Since V-ZD-01 one plain form is certain (tests/dev/test_vzd01_plain_form.py)
and everything else is a question: these cases show that none of them goes over to the other side.

What a set-up makes counts once; the rows of a table, a comprehension and a variable that is set again count with the values they have
there. ``passes``: a certain amount above the bound. ``refused``: nothing that could be above it. ``question``: everything else, for the
review of the test. tests/dev/data/capacity_certain_cases.json: the verifier's round 9 and new ones, in both directions.

Trust anchors: the approved criterion (the bound) and the text of the test, which its author writes: it can make itself unreadable (a
question), and cannot make an uncertain amount certain. ABSENT/EMPTY: a file that gives nothing is refused."""
from __future__ import annotations

import ast
import json
import os
import time
from pathlib import Path

import pytest

from asmh.req.api import output_capacities
from asmh.verify.test_capacity import not_exceeded

CASES = json.loads((Path(__file__).with_name("data") / "capacity_certain_cases.json").read_text())
HEAD = ("import itertools, json, os, pytest, random, string, subprocess, sys, textwrap, time, urllib.request\nBASE = os.environ['ASMH_TARGET']\n"
        "def call(method, path, body=None):\n    data = json.dumps(body).encode() if body is not None else None\n"
        "    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data, method=method), timeout=30) as r:\n"
        "        return r.status, json.loads(r.read())\n")
LIST = "HTTP 200 and the list has at most 20 notes"


def _answer(test: str, then: str = LIST) -> str:
    unread: list[str] = []
    refused = not_exceeded(ast.parse(HEAD + test), output_capacities(then), unread)
    return "refused" if refused else "question" if unread else "passes"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["what"])
def test_only_a_certain_amount_above_the_bound_passes(case):
    # since V-ZD-01 the form decides: what does not have it is a question, and no answer goes over to the other side
    assert _answer(case["test"], case["then"]) in {case["want"], "question"}


@pytest.mark.parametrize("first, second, want", [(10, 10, "refused"), (15, 5, "refused"), (1, 19, "refused"), (5, 16, "passes")])
@pytest.mark.parametrize("form", [
    "import unittest\nclass T(unittest.TestCase):\n    def setUp(self): fill(A)\n    def test_a(self): fill(B)\n",
    "class TestX:\n    def setup_method(self, method): fill(A)\n    def test_a(self): fill(B)\n",
    "def setup_function(): fill(A)\ndef test_a(): fill(B)\n",
    "def setup_module(module): fill(A)\ndef test_a(): fill(B)\n",
    "@pytest.fixture(autouse=True)\ndef seed(): fill(A)\ndef test_a(): fill(B)\n",
    "@pytest.fixture(scope='module')\ndef seed(): fill(A)\ndef test_a(seed): fill(B)\n",
    "@pytest.fixture\ndef seed(): fill(A)\n@pytest.mark.usefixtures('seed')\ndef test_a(): fill(B)\n",
    "fill(A)\ndef test_a(): fill(B)\n",
    "SIZES = [A, B]\ndef test_a():\n    for n in SIZES: fill(n)\n",
    "def test_a():\n    [fill(n) for n in (A, B)]\n",
    "def test_a():\n    n = A\n    fill(n)\n    n = B\n    fill(n)\n",
    "@pytest.mark.parametrize('a, b', [(A, B), (B, A)])\ndef test_a(a, b):\n    fill(a)\n    fill(b)\n"])
def test_what_is_made_in_two_places_is_added_once(form, first, second, want):
    fill = "def fill(n):\n    for i in range(n): call('POST', '/notes', {'t': i})\n"
    assert _answer(fill + form.replace("(A", f"({first}").replace("[A", f"[{first}").replace("= A", f"= {first}").replace(" A)", f" {first})").replace(
        "B)", f"{second})").replace("B]", f"{second}]").replace("= B", f"= {second}").replace("(B", f"({second}")) in {"question", want} - {"passes"}


def test_the_test_is_followed_and_never_run(tmp_path):
    mark = tmp_path / "ran"
    body = (f"os.system('touch {mark}')\nopen('{mark}', 'w').write('x')\nsubprocess.run(['touch', '{mark}'])\neval(\"open('{mark}', 'w')\")\n"
            f"__import__('os').mkdir('{mark}')\n().__class__.__bases__[0].__subclasses__()\ndef test_a():\n    raise SystemExit\n")
    assert _answer(body) == "question"
    assert not os.path.exists(mark)


@pytest.mark.parametrize("body", [
    "x = 'a' * 10 ** 12\n    y = [x] * 10 ** 9", "x = 9 ** 9 ** 9\n    y = 1 << 10 ** 9", "x = f'{1:>999999999}'\n    y = '%0999999999d' % 7",
    "x = sum(itertools.count())", "x = list(itertools.product(range(1000), repeat=9))", "x = ''.join(map(str, range(10 ** 9)))",
    "s = 'ab'\n    for i in range(200): s += s", "while True: call('GET', '/')", "x = '1'.zfill(10 ** 11)\n    y = bytes(10 ** 11)"])
def test_a_test_cannot_make_the_check_slow_or_large(body):
    t = time.process_time()
    assert _answer(f"def test_a():\n    {body}\n") in ("refused", "question")
    assert time.process_time() - t < 20


def test_a_test_that_is_too_long_to_follow_is_a_question():
    assert _answer("def f(n): return n if n < 2 else f(n - 1) + f(n - 2)\ndef test_a():\n    f(40)\n    call('POST', '/notes', {'t': 1})\n") == "question"


def test_a_value_the_file_does_not_state_makes_nothing_certain():
    assert _answer("from data import N\ndef test_a():\n    for i in range(N):\n        s, _ = call('POST', '/notes', {'t': i})\n        assert s == 201\n"
                   "    s, rows = call('GET', '/notes')\n    assert len(rows) == 20\n") == "question"
