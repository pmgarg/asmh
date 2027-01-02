"""E2E-01 and E2E-02: the ``values`` check of a protected test counts only the criterion's values that reach an assertion on
the candidate's answer (never a comment, a docstring, a name, an unused or self-compared literal, or a value that is only
sent), and a path with a placeholder is matched by its fixed parts. The passing bodies are written the ways test authors
write them: helpers, tables of cases, parametrised tests, fixtures, unittest classes, concatenated URLs, raises blocks."""
from __future__ import annotations

import pytest

from asmh.req.constraints import criterion_facets
from asmh.verify.test_analysis import analyse
from tests.dev import protected_run_product as product

HEAD = '''import json, os, time, subprocess, unittest, urllib.request, urllib.error
from http import HTTPStatus
import pytest

BASE = os.environ['ASMH_TARGET']


def _call(method, path, body=None):
    req = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(), method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b'null')
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b'null')


'''


def values_of(crit, body, *, head=HEAD, record=None, operation="GET /convert"):
    fac = criterion_facets(crit)
    contract = {"trigger": {"kind": "CALL", "ref": "IF-1"}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 200}]}
    ob = {"id": "TO-1", "tier": 2, "level": 2, "criteria": ["r.AC1"], "interfaces": ["IF-1"], "contract": contract}
    comp = {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "signature": {"operation": operation}}]}
    rec = {"mode": "BLACK_BOX", "criterion": "r.AC1", "interface": "IF-1", "contract": contract, **(record or {})}
    return analyse(rec, (head + body).encode(), ob, comp, criteria_texts={"r.AC1": crit}, values=fac["then_values"])["checks"]["values"]


def crit(then, when="a client sends GET /convert?c=100"):
    return {"given": "the service runs", "when": when, "then": then}


CONVERT = crit("the response is HTTP 200 with JSON body {\"f\": 212.0}")
DELETE = crit("the response is HTTP 204 and a following GET /notes/<id> answers HTTP 404", "a client sends DELETE /notes/<id>")

WRITTEN = {
    "direct": (CONVERT, "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n    assert b['f'] == 212.0\n"),
    "whole body": (CONVERT, "def test_c():\n    assert _call('GET', '/convert?c=100') == (200, {'f': 212.0})\n"),
    "json text": (CONVERT, "def test_c():\n    r = urllib.request.urlopen(BASE + '/convert?c=100')\n    assert r.status == 200\n"
                           "    assert r.read() == b'{\"f\": 212.0}'\n"),
    "expected first": (CONVERT, "def test_c():\n    want = {'f': 212}\n    status, got = _call('GET', '/convert?c=100')\n"
                                "    assert HTTPStatus.OK == status and got == want, 'wrong answer'\n"),
    "built up": (CONVERT, "def test_c():\n    want = {}\n    want['f'] = 212.0\n    s, b = _call('GET', '/convert?c=100')\n"
                          "    assert s == 200\n    assert b == want\n"),
    "approx": (CONVERT, "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n"
                        "    assert b.get('f') == pytest.approx(212.0, abs=1e-6)\n"),
    "tolerance": (CONVERT, "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n    assert abs(b['f'] - 212.0) < 1e-6\n"),
    "table": (CONVERT, "CASES = [(0, 32.0), (100, 212.0)]\n\n\ndef test_c():\n    for c, want in CASES:\n"
                       "        s, b = _call('GET', f'/convert?c={c}')\n        assert s == 200, c\n        assert b['f'] == want\n"),
    "table of dicts": (CONVERT, "CASES = {'boil': {'c': 100, 'f': 212.0}}\n\n\ndef test_c():\n    for name, x in CASES.items():\n"
                                "        s, b = _call('GET', '/convert?c=%s' % x['c'])\n        assert (s, b['f']) == (200, x['f']), name\n"),
    "parametrised": (CONVERT, "@pytest.mark.parametrize('c, want', [(0, 32.0), pytest.param(100, 212.0, id='boil')])\ndef test_c(c, want):\n"
                              "    s, b = _call('GET', '/convert?c=' + str(c))\n    assert s == 200\n    assert b == {'f': want}\n"),
    "helper": (CONVERT, "def _expect(answer, status, **want):\n    s, b = answer\n    assert s == status\n    for k, v in want.items():\n"
                        "        assert b[k] == v\n\n\ndef test_c():\n    _expect(_call('GET', '/convert?c=100'), 200, f=212.0)\n    assert _call('GET', '/convert?c=100')[1]['f']\n"),
    "helper that judges": (CONVERT, "def _same(b, want):\n    return abs(b['f'] - want) < 0.01\n\n\ndef test_c():\n"
                                    "    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n    assert _same(b, 212.0)\n"),
    "fixture": (CONVERT, "@pytest.fixture\ndef want():\n    return {'f': 212.0}\n\n\ndef test_c(want):\n    s, b = _call('GET', '/convert?c=100')\n"
                         "    assert s == 200\n    assert b == want\n"),
    "unittest": (CONVERT, "class TestConvert(unittest.TestCase):\n    WANT = 212.0\n\n    def setUp(self):\n        self.ok = 200\n\n    def _get(self, c):\n"
                          "        return _call('GET', f'/convert?c={c}')\n\n    def test_c(self):\n        s, b = self._get(100)\n"
                          "        self.assertEqual(s, self.ok)\n        self.assertAlmostEqual(b['f'], self.WANT, places=3)\n"),
    "fail": (CONVERT, "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    if s != 200 or b['f'] != 212.0:\n        pytest.fail('wrong')\n"),
    "flag": (CONVERT, "def test_c():\n    seen = []\n    for _ in range(3):\n        s, b = _call('GET', '/convert?c=100')\n"
                      "        seen.append((s, b['f']))\n    assert seen == [(200, 212.0)] * 3\n"),
    "placeholder f-string": (DELETE, "def test_d():\n    s, n = _call('POST', '/notes', {'text': 'milk'})\n    s, _ = _call('DELETE', f\"/notes/{n['id']}\")\n"
                                     "    assert s == 204\n    s, _ = _call('GET', f\"/notes/{n['id']}\")\n    assert s == 404\n"),
    "placeholder joined": (DELETE, "def test_d():\n    s, n = _call('POST', '/notes', {'text': 'milk'})\n    url = '/notes/' + str(n['id'])\n"
                                   "    s, _ = _call('DELETE', url)\n    assert s == 204\n    assert _call('GET', url)[0] == 404\n"),
    "placeholder id": (DELETE, "def test_d():\n    assert _call('DELETE', '/notes/1')[0] == 204\n    with pytest.raises(urllib.error.HTTPError) as e:\n"
                               "        urllib.request.urlopen(BASE + '/notes/1')\n    assert e.value.code == 404\n"),
    "http.client": (DELETE, "import http.client\n\n\ndef test_d():\n    c = http.client.HTTPConnection('localhost', 8080)\n    c.request('DELETE', '/notes/1')\n"
                            "    assert c.getresponse().status == 204\n    c.request('GET', '/notes/1')\n    assert c.getresponse().status == 404\n"),
    "requests": (DELETE, "import requests\n\n\ndef test_d():\n    s = requests.Session()\n    assert s.delete(BASE + '/notes/1').status_code == 204\n"
                         "    assert requests.get(f'{BASE}/notes/1').status_code == 404\n"),
    "error text": (crit("the response is HTTP 400 with {\"error\": \"invalid seconds\"}"),
                   "def test_e():\n    try:\n        urllib.request.urlopen(BASE + '/duration')\n    except urllib.error.HTTPError as e:\n"
                   "        assert e.code == 400\n        assert 'invalid seconds' in json.loads(e.read())['error']\n    else:\n        pytest.fail('accepted')\n"),
    "duration": (crit("the answer comes within 200 ms"), "def test_t():\n    t0 = time.monotonic()\n    _call('GET', '/convert')\n"
                                                      "    elapsed = time.monotonic() - t0\n    assert elapsed < 0.2\n"),
    "timeout": (crit("the response is HTTP 200 within 5 seconds"),
                "def test_t():\n    with urllib.request.urlopen(BASE + '/convert', timeout=5) as r:\n        assert r.status == 200\n"),
    "refused code": (crit("the response is not HTTP 500"), "def test_n():\n    assert _call('GET', '/convert?c=x')[0] != 500\n"),
    "process": (crit("it prints \"NaN\" and exits with code 2"), "def test_p():\n    p = subprocess.run(['./tool', 'abc'], capture_output=True, text=True)\n"
                                                                "    assert p.returncode == 2\n    assert p.stdout.strip() == 'NaN'\n"),
}


@pytest.mark.parametrize("name", WRITTEN)
def test_a_correct_test_passes_however_it_is_written(name):
    c, body = WRITTEN[name]
    assert values_of(c, body) == {"ok": True, "detail": ""}


def test_an_in_process_test_passes_and_its_inputs_are_not_its_expectations():
    head = "from convert import to_f\n\n\n"
    assert values_of(CONVERT, "def test_c():\n    status, body = to_f(100)\n    assert status == 200 and body['f'] == 212.0\n", head=head)["ok"]
    assert not values_of(CONVERT, "def test_c():\n    status, body = to_f(212.0)\n    assert status == 200 and body['f']\n", head=head)["ok"]


ONE = "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n    assert 'f' in b\n"
NOT_ASSERTED = {
    "a comment": ONE + "    # HTTP 200 {\"f\": 212.0}\n",
    "a docstring": ONE.replace("():\n", "():\n    \"\"\"answers 212.0\"\"\"\n"),
    "a wrong value beside a comment": ONE + "    assert b['f'] == 999  # not 212.0\n",
    "the message": ONE.replace("in b", "in b, 'expected 212.0'"),
    "an unused literal": ONE + "    want = 212.0\n",
    "a self comparison": ONE + "    want = 212.0\n    assert want == 212.0\n",
    "two literals": ONE + "    assert s == 200 and 212.0 == 212.0\n",
    "a truthy literal beside a check": ONE + "    assert s == 200 and 212.0\n",
    "an unused table column": "def test_c():\n    for c, want in [(100, 212.0)]:\n        s, b = _call('GET', f'/convert?c={c}')\n"
                              "        assert s == 200 and 'f' in b\n",
    "an unused parameter": "@pytest.mark.parametrize('c,want', [(100, 212.0)])\n" + ONE.replace("test_c()", "test_c(c, want)"),
    "an unused helper argument": "def _expect(b, want):\n    assert 'f' in b\n\n\n" + ONE + "    _expect(b, 212.0)\n",
    "only sent": ONE.replace("c=100')", "c=100', {'f': 212.0})"),
    "a name": ONE + "    value_212_0 = 1\n    assert b['f'] != value_212_0\n",
    "asserted absent": ONE + "    assert b['f'] != 212.0\n",
    "a helper nobody calls": "def _check(b):\n    assert b['f'] == 212.0\n\n\n" + ONE,
    "a skipped name": ONE + "\n\ndef check_later():\n    s, b = _call('GET', '/convert?c=100')\n    assert b['f'] == 212.0\n",
    "another number": ONE + "    assert b['f'] == 1212.05\n",
}


@pytest.mark.parametrize("name", NOT_ASSERTED)
def test_a_value_that_reaches_no_assertion_does_not_count(name):
    got = values_of(CONVERT, NOT_ASSERTED[name])
    assert got["ok"] is False and "212.0" in got["detail"], got


def test_a_placeholder_path_still_needs_its_fixed_parts_and_the_request():
    good = WRITTEN["placeholder f-string"][1]
    assert not values_of(DELETE, good.replace("/notes/", "/tasks/"))["ok"]
    assert not values_of(DELETE, good.replace("f\"/notes/{n['id']}\"", "'/notes'"))["ok"]
    assert not values_of(DELETE, "def test_d():\n    # GET /notes/<id>\n    assert _call('DELETE', '/notes/1')[0] == 204\n"
                                 "    assert _call('DELETE', '/note')[0] == 404\n")["ok"]
    braces = {k: v.replace("<id>", "{id}") for k, v in DELETE.items()}
    assert values_of(braces, good)["ok"] and not values_of(braces, good.replace("== 404", "== 410"))["ok"]


def test_launch_settings_and_the_disk_expectation_still_carry_their_values():
    c = crit("the service listens on $PORT, which is 9090, and writes `app.db`")
    body = "def test_p():\n    assert _call('GET', '/convert')[0] == 200\n"
    assert not values_of(c, body)["ok"]
    assert values_of(c, body, record={"launch": {"settings": {"PORT": "9090"}}, "disk": {"created": ["app.db"]}})["ok"]


def test_the_bodies_of_the_scripted_product_pass():
    """tests/dev/protected_run_product.py: every criterion's own test asserts what the criterion states."""
    n = 0
    for _title, _s, _c, cases, _p in product.REQUIREMENTS:
        for c in cases:
            if c.calls:
                got = values_of(c.gwt, product.test_body([c]).decode(), head="", record={"launch": {"settings": {"PORT": "9090"}},
                                                                                       "disk": {"created": [], "changed": [], "removed": []}})
                assert got["ok"], (c.gwt, got)
                n += 1
    assert n >= 10


def test_a_deep_or_recursive_body_ends():
    body = "def a(x):\n    return b(x)\n\n\ndef b(x):\n    return a(x)\n\n\ndef test_r():\n    assert a(_call('GET', '/convert')) == 212.0\n    x = 1\n    x = x + x\n    assert x == a(x)\n"
    assert values_of(CONVERT, body)["ok"] is False
    wide = "def f0(x):\n    return x\n" + "".join(f"\n\ndef f{n}(x):\n    return f{n-1}(x) + f{n-1}(x + 1)\n" for n in range(1, 25))
    assert values_of(CONVERT, wide + "\n\ndef test_w():\n    assert f24(_call('GET', '/convert')[0]) == 7\n")["ok"] is False
