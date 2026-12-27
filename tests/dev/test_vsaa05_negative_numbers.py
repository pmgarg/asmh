"""V-SAA-05 and V-SAA-03 (round 4 of the internal review): a negative number is one value, in a criterion and in a test, and a
value the When states counts only in the request whose answer the test asserts.

Trusted: the approved criterion's text and the test's own text; the test's author can write anything into the test, so only what
reaches the asserted call counts."""
import pytest

from asmh.req.constraints import criterion_facets
from asmh.req.coverage import statement_values
from asmh.verify.test_analysis import analyse

HEAD = '''import json, os, urllib.error, urllib.request

import pytest


def _call(method, path, body=None):
    r = urllib.request.Request(os.environ["ASMH_TARGET"] + path, method=method, headers={"Content-Type": "application/json"},
                               data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r, timeout=10) as a:
            return a.status, json.loads(a.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None


'''
T = "def test_x():\n"
QUERY = ("GET /convert", "a client sends GET /convert?c=-300", "the response is HTTP 422")
BODY = ("POST /notes", 'a client sends POST /notes with the JSON body {"text": "milk", "qty": -5}', "the response is HTTP 422")
ZERO = ("POST /notes", 'a client sends POST /notes with the JSON body {"text": "milk", "qty": 0}', "the response is HTTP 422")
SPACE = ("GET /convert", "a client sends GET /convert?c=20%20C", "the response is HTTP 422")
PROSE = ("GET /convert", "a client sends GET /convert with c set to -300", "the response is HTTP 422")
SHOWN = ("POST /notes", 'a client sends POST /notes with {"text": "milk"}', "GET /notes answers HTTP 200 and a list with the text milk")
TWO = ("POST /notes", 'a client sends POST /notes with {"text": "a1"} and then POST /notes with {"text": "a2"}', "the second answer is HTTP 409")
LOW = ("GET /low", "a client sends GET /low", "the response is HTTP 200 and the field n is -5")
FIVE = ("GET /low", "a client sends GET /low", "the response is HTTP 200 and the field n is 5")


def failed(crit, body):
    op, when, then = crit
    text = {"given": "the service is running", "when": when, "then": then}
    f = criterion_facets(text)
    ob = {"id": "TO-1", "tier": 2, "level": 2, "criteria": ["r.AC1"], "interfaces": ["IF-1"],
          "contract": {"trigger": {"kind": "CALL", "ref": "IF-1"}, "assertions": []}}
    out = analyse({"mode": "BLACK_BOX", "criterion": "r.AC1", "interface": "IF-1", "contract": ob["contract"]}, (HEAD + body).encode(), ob,
                  {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "signature": {"operation": op}}]}, criteria_texts={"r.AC1": text},
                  values=f["then_values"], polarity=(f["polarity"] or [None])[0])
    return {k for k, v in out["checks"].items() if v["ok"] is False and k != "route"}


def asks(method, path, body="None", then="    assert s == 422\n"):
    return f"    s, b = _call('{method}', {path}, {body})\n{then}"


@pytest.mark.parametrize("crit, body", [
    (QUERY, T + asks("GET", "'/convert?c=-300'")), (QUERY, T + asks("GET", "'/convert?c=-300.0'")),
    (QUERY, "from urllib.parse import urlencode\n" + T + asks("GET", "'/convert?' + urlencode({'c': -300})")),
    (QUERY, T + asks("GET", "f'/convert?c={-3 * 100}'")),
    (QUERY, "@pytest.mark.parametrize('c', ['-300', '-274'])\ndef test_x(c):\n" + asks("GET", "f'/convert?c={c}'")),
    (BODY, T + asks("POST", "'/notes'", "{'text': 'milk', 'qty': -5}")),
    (BODY, T + "    p = {'text': 'milk', 'qty': 1}\n    p['qty'] = -5\n" + asks("POST", "'/notes'", "p")),
    (BODY, "BASE = {'text': 'milk'}\n" + T + asks("POST", "'/notes'", "dict(BASE, qty=-5)")),
    (BODY, "class Api:\n    def add(self, text, qty):\n        return _call('POST', '/notes', {'text': text, 'qty': qty})\n" + T
     + "    s, b = Api().add('milk', -5)\n    assert s == 422\n"),
    (BODY, "def post(**f):\n    return _call('POST', '/notes', f)\n" + T + "    s, b = post(text='milk', qty=-5)\n    assert s == 422\n"),
    (BODY, "@pytest.fixture\ndef answer():\n    return _call('POST', '/notes', {'text': 'milk', 'qty': -5})\n\n\ndef test_x(answer):\n    assert answer[0] == 422\n"),
    (SPACE, T + asks("GET", "'/convert?c=20%20C'")), (SPACE, "from urllib.parse import quote\n" + T + asks("GET", "'/convert?c=' + quote('20 C')")),
    (PROSE, T + asks("GET", "'/convert?c=-300'")),
    (SHOWN, T + "    _call('POST', '/notes', {'text': 'milk'})\n" + asks("GET", "'/notes'", then="    assert s == 200 and [n['text'] for n in b] == ['milk']\n")),
    (TWO, T + "    _call('POST', '/notes', {'text': 'a1'})\n" + asks("POST", "'/notes'", "{'text': 'a2'}", "    assert s == 409\n")),
    (LOW, T + asks("GET", "'/low'", then="    assert s == 200 and b['n'] == -5\n")),
])
def test_the_right_request_is_accepted_however_it_is_written(crit, body):
    assert failed(crit, body) == set()


WARM = asks("GET", "'/convert?c=warm'")


@pytest.mark.parametrize("crit, body, check", [
    (QUERY, T + WARM, "request"), (QUERY, T + WARM.replace("422", "422, 'c=-300'"), "request"), (QUERY, T + "    c = -300\n" + WARM, "request"),
    (QUERY, T + asks("GET", "'/convert?c=300'"), "request"), (QUERY, T + "    _call('GET', '/convert?c=-300')\n" + WARM, "request"),
    (BODY, T + asks("POST", "'/notes'", "{'text': 'milk', 'qty': 5}"), "request"), (BODY, T + asks("POST", "'/notes'", "{'name': 'milk', 'count': -5}"), "request"),
    (ZERO, T + asks("POST", "'/notes'", "{'text': 'milk'}") + "    assert len([]) == 0\n", "request"), (PROSE, T + WARM, "request"),
    (TWO, T + "    _call('POST', '/notes', {'text': 'a1'})\n" + asks("POST", "'/notes'", "{'text': 'zz'}", "    assert s == 409\n"), "request"),
    (LOW, T + asks("GET", "'/low'", then="    assert s == 200 and b['n'] == 5\n"), "values"),
    (FIVE, T + asks("GET", "'/low'", then="    assert s == 200 and b['n'] == -5\n"), "values"),
])
def test_another_request_or_another_number_is_refused(crit, body, check):
    assert check in failed(crit, body)


@pytest.mark.parametrize("text, values", [
    ("the answer is -5", ["-5"]), ("a value of (-5.25 s)", ["-5.25 s"]), ("from -10 to 10", ["-10", "10"]), ("the answer is \u22125", ["-5"]),
    ("20-30 items", ["20", "30 items"]), ("exit code 1-2", ["1", "2"]), ("10 - 5", ["10", "5"]), ("on 2026-12-26", ["2026", "12", "26"]), ("answers 5", ["5"])])
def test_a_minus_that_is_a_sign_belongs_to_the_number(text, values):
    assert statement_values(text) == values
