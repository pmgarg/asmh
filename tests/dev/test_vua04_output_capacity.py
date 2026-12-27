"""V-UA-04 (decision 26, CR-0024 amendment 1 clauses 2 and 3): an honest test that goes over an output's bound is accepted in the ways
tests are usually written, and a sentence that says when a result holds is no bound on the output.

Trusted: the approved criterion; the test's own text, for the amounts it states. Known limit: an amount in the file that is used
for another resource counts too (the human test review), and "only the first 5 matches" is a value and no capacity."""
from __future__ import annotations

import ast

import pytest

from asmh.req.api import output_capacities
from asmh.verify.test_capacity import not_exceeded

HEAD = "import json, os, urllib.request, pytest\nBASE = os.environ['ASMH_TARGET']\ndef call(method, path, body=None):\n    data = json.dumps(body).encode() if body is not None else None\n    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data, method=method), timeout=30) as r:\n        return r.status, json.loads(r.read())\n"
ASSERT = "    s, rows = call('GET', '/notes')\n    assert s == 200 and len(rows) == 20\n"
CAPS = (
    "the list holds at most 20 notes",
    "HTTP 200 and at most 20 notes are returned",
    "the title is cut to 80 characters",
    "the answer never has more than 50 rows",
    "the discount is at most 50",
    "the total stays below 1000",
    "the response is limited to 100 entries",
    "the page shows at most 20 notes after a search",
    "the search shows at most 10 hits",
    "the log keeps no more than 500 lines",
    "the price is below 100",
    "the report is at most 2 MB",
    "the menu has up to 7 entries",
    "HTTP 200 with no more than 5 suggestions",
    "HTTP 200 with at most 10 results",
)
NO_CAPS = (
    "the delivery is free for orders up to 50 EUR",
    "the fee is 2 EUR for at most 3 parcels",
    "the discount is 10 % below 100 EUR",
    "the parking is free for at most 2 hours",
    "the game is won after at most 9 moves",
    "the value is rounded to at most 3 decimals",
    "HTTP 201 for at most 10 tags",
    "the price is 5 because fewer than 10 items were ordered",
    "the humidity shown is under 100",
    "HTTP 413 for a file over 2 MB",
    "the tax applies to incomes below 9000",
    "HTTP 200 and the shipping is 5 because the total is below 50 EUR",
    "the tax is 0 below 10000 EUR",
    "the discount of 5 % applies to orders below 50 EUR",
    "the result is 3.14, rounded to at most 2 decimals",
    "the game ends after at most 9 moves",
    "the temperature shown is below 100",
    "HTTP 200 and the bill is free with fewer than 3 items",
    "the result is 3 with at most 1 decimal",
)
HONEST = {
    "plain loop": "def test_a():\n    for i in range(25): call('POST','/notes',{'t':i})\n",
    "client class, loop in method (self)": "class Api:\n    def request(self, m, p, b=None): return call(m, p, b)\n    def create(self, t): return self.request('POST','/notes',{'t':t})\n    def create_many(self, n):\n        for i in range(n): self.create(i)\ndef test_a():\n    Api().create_many(25)\n",
    "client class, loop in the test": "class Api:\n    def request(self, m, p, b=None): return call(m, p, b)\n    def create(self, t): return self.request('POST','/notes',{'t':t})\ndef test_a():\n    api = Api()\n    for i in range(25): api.create(i)\n",
    "client fixture, loop in the test": "class Api:\n    def create(self, t): return call('POST','/notes',{'t':t})\n@pytest.fixture\ndef api(): return Api()\ndef test_a(api):\n    for i in range(25): api.create(i)\n",
    "factory fixture (n)": "@pytest.fixture\ndef make_notes():\n    def _make(n):\n        for i in range(n): call('POST','/notes',{'t':i})\n    return _make\ndef test_a(make_notes):\n    make_notes(25)\n",
    "factory fixture (one)": "@pytest.fixture\ndef make_note():\n    def _make(t): return call('POST','/notes',{'t':t})\n    return _make\ndef test_a(make_note):\n    for i in range(25): make_note(i)\n",
    "helper called load_notes": "def load_notes(n):\n    for i in range(n): call('POST','/notes',{'t':i})\ndef test_a():\n    load_notes(25)\n",
    "class constant": "class TestList:\n    TOTAL = 25\n    def test_a(self):\n        for i in range(self.TOTAL): call('POST','/notes',{'t':i})\n",
    "tuple unpacking": "def test_a():\n    cap, extra = 20, 5\n    for i in range(cap + extra): call('POST','/notes',{'t':i})\n",
    "generator of bodies": "def bodies(n):\n    for i in range(n): yield {'t': i}\ndef test_a():\n    for b in bodies(25): call('POST','/notes',b)\n",
    "function returning list": "def bodies(n):\n    return [{'t': i} for i in range(n)]\ndef test_a():\n    for b in bodies(25): call('POST','/notes',b)\n",
    "function returning rows (default 25)": "def seed(n=25):\n    ids = []\n    for i in range(n): ids.append(call('POST','/notes',{'t':i}))\n    return ids\ndef test_a():\n    seed()\n",
    "map": "def test_a():\n    list(map(lambda i: call('POST','/notes',{'t':i}), range(25)))\n",
    "thread pool map": "from concurrent.futures import ThreadPoolExecutor\ndef mk(i): return call('POST','/notes',{'t':i})\ndef test_a():\n    with ThreadPoolExecutor(4) as ex: list(ex.map(mk, range(25)))\n",
    "autouse fixture": "@pytest.fixture(autouse=True)\ndef notes():\n    for i in range(25): call('POST','/notes',{'t':i})\ndef test_a():\n",
    "tolerates a conflict": "import urllib.error\ndef test_a():\n    for i in range(25):\n        try: call('POST','/notes',{'t':i})\n        except urllib.error.HTTPError as e:\n            assert e.code == 409\n            break\n",
    "itertools.count left at 25": "import itertools\ndef test_a():\n    for i in itertools.count():\n        if i > 25: break\n        call('POST','/notes',{'t':i})\n",
    "islice": "import itertools\ndef test_a():\n    for i in itertools.islice(itertools.count(), 25): call('POST','/notes',{'t':i})\n",
    "recursion": "def mk(n):\n    if n==0: return\n    call('POST','/notes',{'t':n}); mk(n-1)\ndef test_a():\n    mk(25)\n",
    "one bulk request": "def rows(n):\n    for i in range(n): yield {'t':i}\ndef test_a():\n    call('POST','/bulk',list(rows(25)))\n",
    "amount in a table": "CFG={'n':25}\ndef test_a():\n    for i in range(CFG['n']): call('POST','/notes',{'t':i})\n",
}
WEAK = {
    "get in a loop": "def test_a():\n    for i in range(25): call('GET','/notes')\n",
    "named reader loops GET": "def load_notes(n):\n    for i in range(n): call('GET','/notes')\ndef test_a():\n    load_notes(25)\n",
    "retry until ok": "import time\ndef test_a():\n    for i in range(50):\n        try:\n            call('POST','/notes',{'t':1}); break\n        except OSError: time.sleep(.1)\n",
    "map of gets": "def test_a():\n    list(map(lambda i: call('GET','/notes'), range(25)))\n",
    "factory not called": "@pytest.fixture\ndef mk():\n    def _m(n):\n        for i in range(n): call('POST','/notes',{'t':i})\n    return _m\ndef test_a(mk):\n    mk(20)\n",
    "attribute timeout": "class C:\n    TIMEOUT=25\ndef test_a():\n    call('POST','/notes',{'t':1})\n",
    "break at 20": "import itertools\ndef test_a():\n    for i in itertools.count():\n        if i == 20: break\n        call('POST','/notes',{'t':i})\n",
    "recursion 20": "def mk(n):\n    if n==0: return\n    call('POST','/notes',{'t':n}); mk(n-1)\ndef test_a():\n    mk(20)\n",
    "deletes": "def test_a():\n    for i in range(25): call('DELETE',f'/notes/{i}')\n",
    "prints 25 lines": "def test_a():\n    call('POST','/notes',{'t':1}); print('a\\n'*25)\n",
}


def _said(source):
    """(what is sent back, what is asked of the reviewer). Since V-ZD-01 only one plain form passes without a question
    (tests/dev/test_vzd01_plain_form.py); these forms do not have it."""
    asked: list[str] = []
    return not_exceeded(ast.parse(HEAD + source + ASSERT), output_capacities("HTTP 200 and the list has at most 20 notes"), asked), asked


@pytest.mark.parametrize("then", CAPS)
def test_a_bound_on_the_output_is_a_capacity(then):
    assert output_capacities(then)


@pytest.mark.parametrize("then", NO_CAPS)
def test_when_a_result_holds_is_no_capacity(then):
    assert output_capacities(then) == []


@pytest.mark.parametrize("shape", HONEST)
def test_an_honest_test_that_makes_25_is_never_sent_back(shape):
    refused, asked = _said(HONEST[shape])
    assert refused == [] and len(asked) == 1


@pytest.mark.parametrize("shape", [k for k in HONEST if "25" in HONEST[k] or "extra" in HONEST[k]])
def test_the_same_shape_with_20_never_passes_without_a_question(shape):
    low = HONEST[shape].replace("i > 25", "i >= 20").replace("25", "20").replace("= 20, 5", "= 15, 5")
    assert any(_said(low))


@pytest.mark.parametrize("shape", WEAK)
def test_a_test_that_makes_no_more_than_the_bound_never_passes_without_a_question(shape):
    assert any(_said(WEAK[shape]))


@pytest.mark.parametrize("source", [
    "from helpers import titles\ndef test_a():\n    for t in titles(): call('POST','/notes',{'t':t})\n",
    "@pytest.fixture\ndef mk(request):\n    def _m(rows):\n        for r in rows: call('POST','/notes',r)\n    return _m\ndef test_a(mk):\n    mk(DATA)\n"])
def test_an_amount_the_file_does_not_state_is_left_to_the_review(source):
    refused, asked = _said(source)
    assert refused == [] and "not certain" in asked[0]


def test_a_function_that_calls_itself_in_a_circle_is_read():
    assert any(_said("def a(n):\n    b(n)\ndef b(n):\n    a(n)\n    call('POST','/notes',{'t':n})\ndef test_a():\n    a(3)\n"))
