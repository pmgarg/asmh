"""V-ZD-01 (P1), V-ZD-02, V-ZD-06: a test certainly exceeds an output's bound in ONE plain form only, everything else is a question.

tests/dev/data/capacity_round11_cases.json: the verifier's round 11, honest and wrong tests, none of them in the plain form.
tests/dev/data/capacity_plain_form_cases.json: the plain form as it is usually written, and what looks like it and is not.
``exceeds``: whether the test really makes more than the bound.

Trust anchors: the approved criterion (the bound) and the text of the test. Its author can make it unclear, which is a question, and
cannot make an unclear amount certain. ABSENT/EMPTY: a file without a test function is a question."""
from __future__ import annotations

import ast
import json
import time
from pathlib import Path

import pytest

from asmh.req.api import output_capacities
from asmh.verify.test_capacity import not_exceeded

DATA = Path(__file__).with_name("data")
ROUND, PLAIN = (json.loads((DATA / f"capacity_{n}_cases.json").read_text()) for n in ("round11", "plain_form"))
HEAD = ("import json, os, sys, subprocess, urllib.request, pytest, string, random, itertools, uuid\n"
        "BASE = os.environ['ASMH_TARGET']\n"
        "def call(method, path, body=None):\n"
        "    data = json.dumps(body).encode() if body is not None else None\n"
        "    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data, method=method), timeout=30) as r:\n"
        "        return r.status, json.loads(r.read())\n"
        "def raw(method, path, data, ct='text/plain'):\n"
        "    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=data, method=method, headers={'Content-Type': ct}), timeout=30) as r:\n"
        "        return r.status, json.loads(r.read())\n"
        "def cli(*a, **k):\n"
        "    return subprocess.run([sys.executable, '-m', 'notes', *a], capture_output=True, text=True, **k)\n")
LIST = "HTTP 200 and the list has at most 20 notes"
LOOP = ("def test_a():\n    for i in range(21):\n        s, _ = call('POST', '/notes', {'t': i})\n        assert s == 201\n"
        "    s, rows = call('GET', '/notes')\n    assert len(rows) == 20\n")


def _answer(test: str, then: str = LIST) -> str:
    asked: list[str] = []
    refused = not_exceeded(ast.parse(HEAD + test), output_capacities(then), asked)
    return "refused" if refused else "question" if asked else "passes"


@pytest.mark.parametrize("case", ROUND, ids=lambda c: c["what"])
def test_what_does_not_have_the_plain_form_is_never_certain_the_wrong_way(case):
    assert _answer(case["test"], case["then"]) in (("question",) if case["exceeds"] else ("question", "refused"))


@pytest.mark.parametrize("case", PLAIN, ids=lambda c: f"{c['then'][-12:]}: {c['what']}")
def test_the_plain_form_passes_and_what_only_looks_like_it_does_not(case):
    got = _answer(case["test"], case["then"])
    assert got == "passes" if case["exceeds"] else got != "passes"


@pytest.mark.parametrize("imports", [
    "import json, os, urllib.error, urllib.request", "import os, json\nimport urllib.request, urllib.error",
    "import urllib.error\nimport os, json, urllib.request, json"])
def test_modules_of_one_package_may_be_imported_together(imports):
    """The helper that test authors usually write, with HTTP errors read as answers: "import urllib.error, urllib.request" binds urllib to one
    module. Found in a complete trial: the honest test in the plain form was a question."""
    helper = ("\ndef send(method, path, body=None):\n    data = None if body is None else json.dumps(body).encode()\n"
              "    req = urllib.request.Request(os.environ['ASMH_TARGET'] + path, data=data, method=method, headers={'Content-Type': 'application/json'})\n"
              "    try:\n        with urllib.request.urlopen(req, timeout=10) as r:\n            raw = r.read().decode()\n"
              "            return r.status, (json.loads(raw) if raw else None)\n    except urllib.error.HTTPError as e:\n"
              "        return e.code, json.loads(e.read())\n")
    asked: list[str] = []
    test = helper + LOOP.replace("call(", "send(")
    assert not_exceeded(ast.parse(imports + test), output_capacities(LIST), asked) == [] and asked == []
    assert not_exceeded(ast.parse(imports + test.replace("range(21)", "range(20)")), output_capacities(LIST), asked)
    not_exceeded(ast.parse(imports + ", json as urllib" + test), output_capacities(LIST), asked)
    assert len(asked) == 1                                    # one name for two modules stays unclear


@pytest.mark.parametrize("old, new", [
    ("range(21)", "range(n)"), ("range(21)", "range(int(os.environ['N']))"), ("== 201", "!= 500"), ("== 201", ">= 200"), ("== 201", "== 409"),
    ("== 201", "in (201, 404)"), ("assert s == 201", "assert s"), ("{'t': i}", "[{'t': i}]"), ("{'t': i}", "'<t/>'"), ("{'t': i}", "None"), ("{'t': i}", "{}"),
    ("'POST'", "'PUT'"), ("'POST'", "'PATCH'"), ("'/notes', {'t'", "f'/notes/{i}', {'t'"), ("'/notes', {'t'", "'/notes?list=b', {'t'"),
    ("call('GET', '/notes')", "call('GET', '/tasks')"), ("call('GET', '/notes')", "call('POST', '/notes', {'q': 'list'})"),
    ("    s, rows", "    call('DELETE', '/notes')\n    s, rows"), ("    s, rows", "    os.remove('notes.db')\n    s, rows"),
    ("    s, rows", "    call('POST', '/reset', {'all': True})\n    s, rows"), ("def test_a", "@pytest.fixture(autouse=True)\ndef f(): yield\ndef test_a"), ("def test_a", "from helpers import *\ndef test_a"),
    ("    assert len(rows) == 20\n", "    assert rows\n"), ("    assert len(rows) == 20\n", "    print(len(rows) == 20)\n"),
    ("        assert s == 201\n", "        if s == 201:\n            break\n"), ("        assert s == 201\n", "        assert s == 201\n        pytest.skip('x')\n"),
    ("def test_a", "@pytest.mark.skipif(True, reason='x')\ndef test_a"), ("def test_a", "pytestmark = pytest.mark.skip\ndef test_a"),
    ("def test_a", "async def test_a"), ("def test_a", "def check_a"), ("def test_a", "class TestA:\n  pass\ndef call(*a): return 201, 'x' * 20\ndef test_a"),
    ("    for i", "    if not os.environ.get('SLOW'):\n        return\n    for i"), ("    for i in range(21):\n", "    for i in range(21):\n        i = 0\n        raise SystemExit\n")])
def test_one_change_of_the_plain_form_makes_it_uncertain(old, new):
    assert LOOP.count(old) == 1 and _answer(LOOP) == "passes"
    assert _answer(LOOP.replace(old, new)) != "passes"


@pytest.mark.parametrize("helper, line", [
    ("def add(t):\n    s, b = call('POST', '/notes', {'t': t})\n    if s == 409: return s, None\n    assert s == 201\n    return s, b\n", "add(i)"),
    ("import urllib.error\ndef add(t):\n    try:\n        s, b = call('POST', '/notes', {'t': t})\n        assert s == 201\n        return s, b\n    except urllib.error.HTTPError as e:\n        return e.code, None\n", "add(i)"),
    ("def add(t):\n    if len(call('GET', '/notes')[1]) < 20: return call('POST', '/notes', {'t': t})\n    return 201, None\n", "assert add(i)[0] == 201"),
    ("def add(t):\n    s, b = call('POST', '/notes', {'t': t})\n    call('DELETE', f\"/notes/{b['id']}\")\n    assert s == 201\n", "add(i)"),
    ("def add(t):\n    call('POST', '/notes', {'t': t})\n    return 201, None\n", "assert add(i)[0] == 201"),
    ("import functools\n@functools.lru_cache\ndef add(t):\n    s, b = call('POST', '/notes', {'t': 1})\n    assert s == 201\n", "add(1)")])
def test_a_helper_that_makes_a_note_only_sometimes_is_no_proof(helper, line):
    assert _answer(helper + LOOP.replace("s, _ = call('POST', '/notes', {'t': i})\n        assert s == 201", line)) == "question"


def test_a_question_names_the_place_and_the_form_that_leaves_none():
    """V-ZD-02: the author reads what to write for this bound, and a test written so has no question."""
    asked: list[str] = []
    not_exceeded(ast.parse(HEAD + LOOP.replace("range(21)", "sorted(NAMES)")), output_capacities(LIST), asked)
    assert "NAMES" in asked[0] and "line " in asked[0] and "for i in range(21)" in asked[0] and "2xx status asserted" in asked[0]
    for then, word in (("each title in the list is cut to 80 characters", "more than 80 characters"), ("the discount is below 50", "at least 50")):
        asked.clear()
        not_exceeded(ast.parse("from x import y\ndef test_a():\n    y()\n"), output_capacities(then), asked)
        assert word in asked[0] and "2xx status asserted" in asked[0]


@pytest.mark.parametrize("line", [
    "assert 3 in itertools.cycle((1, 2))", "assert -1 not in itertools.count()", "n = math.prod(range(2, 300000))", "n = operator.mul('x', 4 * 10 ** 9)",
    "n = '{a:>4000000000}'.format_map({'a': 1})", "n = 'x' * 4000000000", "n = [0] * 10 ** 12", "n = 9 ** 9 ** 9", "n = [i for i in range(10 ** 15)]",
    "s = 'ab' * 400000\n    for i in range(9): s += s", "n = ''.join(['x' * 99999] * 99999)", "n = list(enumerate(range(10 ** 12)))", "while True: pass"])
def test_no_line_of_a_test_can_hold_the_check(line):
    """V-ZD-06: nothing of the test is computed that could be large or endless."""
    import resource
    start, before = time.process_time(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert _answer(LOOP.replace("def test_a():\n", f"def test_a():\n    {line}\n")) == "question"
    assert time.process_time() - start < 3 and resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before < 200_000        # kB


def test_helpers_that_call_helpers_many_times_end():
    many = "".join(f"def f{i}():\n" + f"    f{i + 1}()\n" * 30 for i in range(5)) + "def f5(): call('GET', '/notes')\n"
    start = time.process_time()
    assert _answer(many + LOOP.replace("def test_a():\n", "def test_a():\n    f0()\n")) == "question"
    assert _answer("def test_a():\n    x = " + "(" * 150 + "1" + ",)" * 150 + "\n") != "passes"
    assert time.process_time() - start < 10
