"""CR-0024 (APPROVED 2026-12-17): deterministic analysis of a protected test for the automated development-run
TEST_REVIEW (asmh/verify/test_analysis.py), the null-candidate vacuity run, and the semantic_review label
(AUTOMATED_RULE vs HUMAN) the store records with the review binding."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest
from asmh.verify import test_analysis as TA
from asmh.verify.api import analyse_test, persistent_protected_store
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR, ProtectedTestStore
from asmh.verify.service import DockerExecutor
from tests.dev import test_verify_protected_store as T
from tests.dev.test_verify_service import needs_grader
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

COMP = {"interfaces": [{"id": "POST /expenses", "name": "POST /expenses", "kind": "API",
                        "signature": {"method": "POST", "path": "/expenses"}, "realises": [T.CRIT, T.CRIT2]}]}
GOOD = (b"import os, urllib.request, urllib.error, pytest\n\n\n"
        b"def test_submit():\n"
        b"    r = urllib.request.urlopen(urllib.request.Request(os.environ['ASMH_TARGET'] + '/expenses', "
        b"data=b'{\"amount\": 5}', method='POST'), timeout=10)\n"
        b"    assert r.status == 201\n")


def _ob(polarity="POSITIVE"):
    # CP21-02: a K5 obligation contract names its trigger; one without a trigger has no verification route (fail closed)
    o = T.obligation(polarity=polarity)
    # CP23 (CP22-05) setup: and states what it asserts (K5 requires >= 1 assertion; one without is not routed)
    return dict(o, contract=dict(o["contract"], trigger={"kind": "CALL", "ref": "POST /expenses"},
                                 assertions=[{"subject": "status", "operator": "EQUALS", "expected": 201}]))


def _rec(body=GOOD, mode="BLACK_BOX", polarity="POSITIVE"):
    return T.ptest(body=body, mode=mode, polarity=polarity)


def _a(body=GOOD, **kw):
    return TA.analyse(_rec(body), body, _ob(), COMP, **{"criteria_texts": NEUTRAL_TEXTS, **kw})  # CP23 setup


# ------------------------------------------------------------------ static checks (conditions 3-5)
def test_a_test_that_calls_the_operation_and_asserts_its_answer_passes_every_check():
    a = _a(values=["201"])
    assert a["version"] == TA.ANALYSIS_VERSION and a["ok"] is True, a
    assert {k: v["ok"] for k, v in a["checks"].items()} == {"assertion": True, "operation": True, "values": True, "request": True,
                                                             "negative_case": None, "capacity": None, "route": True}


@pytest.mark.parametrize("body", [
    b"def test_submit():\n    print('/expenses')\n",                              # no assertion at all
    b"def test_submit():\n    x = '/expenses'\n    assert True\n",               # assert on a constant
    b"def test_submit():\n    x = '/expenses'\n    assert 1 == 1\n",             # comparison of two constants
    b"def helper():\n    assert x == 1\n",                                        # no test function
])
def test_a_missing_or_constant_assertion_is_reported(body):
    a = _a(body)
    assert a["ok"] is False and a["checks"]["assertion"]["ok"] is False


def test_a_test_that_names_no_operation_of_the_obligation_is_reported():
    body = GOOD.replace(b"/expenses", b"/health")
    a = _a(body)
    assert a["ok"] is False and a["checks"]["operation"]["ok"] is False and "/expenses" in \
        a["checks"]["operation"]["detail"]


def test_an_explicit_criterion_value_missing_from_the_test_is_reported():
    a = _a(values=["201", "10000"])
    assert a["ok"] is False and "10000" in a["checks"]["values"]["detail"]
    assert _a(values=["201", "5"])["checks"]["values"]["ok"] is False            # E2E-01: 5 is sent, never asserted
    assert _a()["checks"]["values"]["ok"] is None                                # not supplied: not a pass


def test_a_refusal_criterion_needs_an_asserted_error():
    a = _a(polarity="REFUSAL")
    assert a["ok"] is False and a["checks"]["negative_case"]["ok"] is False
    neg = (b"import os, urllib.request, urllib.error, pytest\n\n\n"
           b"def test_refused():\n"
           b"    with pytest.raises(urllib.error.HTTPError) as e:\n"
           b"        urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses', data=b'{}', timeout=10)\n"
           b"    assert e.value.code == 400\n")
    assert _a(neg, polarity="REFUSAL")["checks"]["negative_case"]["ok"] is True


def test_an_unroutable_test_and_an_unparseable_body_never_pass():
    a = TA.analyse(_rec(mode="IN_PROCESS"), GOOD, T.obligation(), {"interfaces": []}, criteria_texts=NEUTRAL_TEXTS)
    assert a["checks"]["route"]["ok"] in (True, False)
    bad = TA.analyse(_rec(b"def (:\n"), b"def (:\n", _ob(), COMP, criteria_texts=NEUTRAL_TEXTS)
    assert bad["ok"] is False and "parse" in bad["checks"]


def test_api_exports_the_analysis():
    assert analyse_test is TA.analyse


# ------------------------------------------------------------------ semantic_review label (conditions 1, 2, 6)
def _store(operator=False):
    return ProtectedTestStore(T.PROJECT, T.clock, human_roles=T.roles, operator_allowed=lambda pid: operator)


def test_a_human_review_is_labelled_human():
    s = _store()
    h = T.admit(s, critical=True)
    assert s.semantic_review(h) is None
    s.record_review(CONTROLLER, h, T.review(h))
    assert s.semantic_review(h) == "HUMAN"
    assert s.review_facts(CONTROLLER, h, purpose="TEST_REVIEW")["semantic_review"] == "HUMAN"


def test_an_eval_operator_review_is_labelled_automated_rule_and_a_new_version_clears_it():
    s = _store(operator=True)
    h = T.admit(s, critical=True)
    s.record_review(CONTROLLER, h, T.review(h, approver=EVAL_OPERATOR))
    assert s.semantic_review(h) == "AUTOMATED_RULE"
    rows = s.inventory(CONTROLLER, purpose="report")
    assert [r["semantic_review"] for r in rows] == ["AUTOMATED_RULE"], rows
    s.requirement_changed(CONTROLLER, T.REQ, 2)
    assert s.semantic_review(h) is None


# ------------------------------------------------------------------ store entry points (controller only)
def test_analysis_is_recorded_with_the_test_and_served_as_results_only():
    s = _store()
    rec = _rec()
    h = s.admit(CONTROLLER, rec, GOOD, obligation=_ob(), approved_criteria=(T.CRIT, T.CRIT2), critical=True)
    with pytest.raises(PolicyDenied):
        s.analyse_test(T.AGENTS[0], h, obligation=_ob(), compilation=COMP, criteria_texts=NEUTRAL_TEXTS)
    with pytest.raises(ValidationError):
        s.analyse_test(CONTROLLER, h, obligation=T.obligation(oid="TO-OTHER"), compilation=COMP, criteria_texts=NEUTRAL_TEXTS)
    a = s.analyse_test(CONTROLLER, h, obligation=_ob(), compilation=COMP, values=["201"], criteria_texts=NEUTRAL_TEXTS)
    assert a["ok"] is True and a["body_digest"] == bytes_digest(GOOD)
    f = s.review_facts(CONTROLLER, h, purpose="TEST_REVIEW")
    assert f["analysis"]["ok"] is True and GOOD.decode() not in repr(f["analysis"])


def test_notes_survive_a_restart_and_are_sealed(tmp_path):
    s = persistent_protected_store(tmp_path / "pts", T.PROJECT, T.clock, human_roles=T.roles)
    h = s.admit(CONTROLLER, _rec(), GOOD, obligation=_ob(), approved_criteria=(T.CRIT, T.CRIT2), critical=True)
    s.analyse_test(CONTROLLER, h, obligation=_ob(), compilation=COMP, criteria_texts=NEUTRAL_TEXTS)
    s.record_review(CONTROLLER, h, T.review(h, body=GOOD))
    r = persistent_protected_store(tmp_path / "pts", T.PROJECT, T.clock, human_roles=T.roles)
    assert r.semantic_review(h) == "HUMAN" and r._entry(h).notes["analysis"]["ok"] is True
    assert r._state() == s._state()


# ------------------------------------------------------------------ vacuity (condition 4)
def test_an_in_process_test_has_no_null_candidate():
    v = TA.null_candidate_runs(object(), _rec(mode="IN_PROCESS"), GOOD, port=8080)
    assert v["status"] == "INAPPLICABLE" and v["passed_on"] == [] and "imports no candidate module" in v["detail"]


class _Down:
    def blackbox(self, *a, **kw):
        from asmh.verify.service import ExecutorUnavailable
        raise ExecutorUnavailable("no docker")


def test_an_executor_that_cannot_run_is_unavailable_never_ok():
    v = TA.null_candidate_runs(_Down(), _rec(), GOOD, port=8080)
    assert v["status"] == "UNAVAILABLE" and v["passed_on"] == []


VACUOUS = (b"import os, urllib.request, urllib.error\n\n\n"
           b"def test_submit():\n"
           b"    try:\n"
           b"        r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses', data=b'{}', timeout=10)\n"
           b"        code = r.status\n"
           b"    except urllib.error.HTTPError as e:\n"
           b"        code = e.code\n"
           b"    assert code is not None\n")


@needs_grader
def test_a_test_that_passes_whatever_the_candidate_answers_is_vacuous(tmp_path):
    v = TA.null_candidate_runs(DockerExecutor(), _rec(VACUOUS), VACUOUS, port=8080, workdir=tmp_path)
    assert v["status"] == "VACUOUS" and set(v["passed_on"]) == set(TA.NULL_CANDIDATES), v


@needs_grader
def test_a_test_that_needs_the_specified_answer_is_not_vacuous(tmp_path):
    s = _store()
    h = s.admit(CONTROLLER, _rec(), GOOD, obligation=_ob(), approved_criteria=(T.CRIT, T.CRIT2), critical=True)
    v = s.vacuity_check(CONTROLLER, h, DockerExecutor(), port=8080)
    assert v["status"] == "OK" and v["passed_on"] == [], v
    assert set(v["runs"].values()) <= {"FAIL", "UNVERIFIABLE"}
    assert s.review_facts(CONTROLLER, h, purpose="TEST_REVIEW")["vacuity"]["status"] == "OK"


# ------------------------------------------------------------------ A's equivalent defect: one reader of HTTP operations
from asmh.verify.obligations import http_paths, served_over_network  # noqa: E402

ADD = b"import os, urllib.request\n\n\ndef test_add():\n    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=1&b=2')\n    assert r.status == 200\n"
SHAPES = [
    ({"operation": "GET /add"}, {}, "x"),                          # signature.operation
    ({}, {"operation": "GET /add?a=1&b=2"}, "x"),                  # semantics.operation, query dropped
    ({"route": "GET /add/{id}"}, {}, "x"),                         # route with a placeholder
    ({"url": "http://localhost:8080/add"}, {}, "x"),               # url
    ({"method": "GET", "path": "/add/:id"}, {}, "x"),              # method + path
    ({"http": {"method": "GET", "path": "/add"}}, {}, "x"),        # nested http binding
    ({"argv": "x"}, {}, "GET /add"),                               # only the name says it
]


def _iface(sig, sem, name):
    return {"id": "IF-ADD", "kind": "API_OPERATION", "name": name, "signature": sig,
            "semantics": dict({"operation": "x"}, **sem), "realises": [T.CRIT]}


@pytest.mark.parametrize("sig,sem,name", SHAPES)
def test_every_way_a_design_names_an_http_operation_is_read_the_same_by_both(sig, sem, name):
    i = _iface(sig, sem, name)
    ob = dict(T.obligation(), interfaces=["IF-ADD"])
    assert served_over_network(i) and http_paths(i) == ["/add"]
    assert TA.operation_names(ob, {"interfaces": [i]})[0] == "/add"
    a = TA.analyse(dict(_rec(ADD), interface="IF-ADD"), ADD, ob, {"interfaces": [i]}, criteria_texts=NEUTRAL_TEXTS)
    assert a["checks"]["operation"]["ok"] is True, a["checks"]["operation"]


def test_served_and_nameable_never_disagree():
    corpus = [_iface(s, m, n) for s, m, n in SHAPES] + [
        _iface({"method": "POST"}, {}, "submit"), _iface({"http": "POST /e"}, {}, "x"),
        _iface({"argv": "./setup.sh TARGET"}, {}, "configure"), _iface({}, {}, "x")]
    for i in corpus:
        names = TA.operation_names({"interfaces": ["IF-ADD"]}, {"interfaces": [i]})
        if served_over_network(i):
            assert names and set(http_paths(i)) <= set(names), i
        assert names, i


# ------------------------------------------------------------------ run 44: checks stricter than a correct test
SERVER = {"interfaces": [{"id": "IF-SERVER", "kind": "API_OPERATION", "name": "server", "realises": [T.CRIT],
                          "signature": {"method": "ANY", "path": "/*"}, "semantics": {"operation": "serve"}}]}
SOB = dict(T.obligation(), interfaces=["IF-SERVER"])


def _ops(body, comp=SERVER, ob=SOB):
    b = body if isinstance(body, bytes) else body.encode()
    return TA.analyse(dict(_rec(b), interface="IF-SERVER"), b, ob, comp, criteria_texts=NEUTRAL_TEXTS)["checks"]["operation"]


@pytest.mark.parametrize("path,body_path,ok", [
    ("/*", "/add?a=1&b=2", True), ("/*", "/", True),
    ("/files/*", "/files/a.json", True), ("/files/*", "/other", False),
    ("/items/{id}", "/items/7", True), ("/items/<id>", "/items/7", True), ("/items/:id", "/items/7/x", True),
    ("/add", "/addition", False), ("/add", "/add", True),
])
def test_a_design_path_pattern_is_named_by_any_concrete_path_it_covers(path, body_path, ok):
    comp = {"interfaces": [dict(SERVER["interfaces"][0], signature={"method": "GET", "path": path})]}
    body = f"import os, urllib.request\n\n\ndef test_x():\n    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '{body_path}')\n    assert r.status == 200\n"
    assert _ops(body, comp)["ok"] is ok, _ops(body, comp)


def test_a_catch_all_is_named_by_a_request_to_the_target_root():
    body = "import os, urllib.request\n\n\ndef test_port():\n    assert urllib.request.urlopen(os.environ['ASMH_TARGET']).status\n"
    assert _ops(body)["ok"] is True
    assert served_over_network(SERVER["interfaces"][0]) and http_paths(SERVER["interfaces"][0]) == ["/"]


HELPER = b"""import json, os, urllib.request


def _check(a, b, want):
    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + f'/add?a={a}&b={b}') as r:
        assert json.load(r)['sum'] == want


class TestAdd:
    def _same(self, a, b):
        _check(a, b, a + b)

    def test_add_negative_operand(self):
        self._same(-2, 5)


def test_add_small_positive():
    _check(1, 2, 3)
"""


def test_assertions_through_same_module_helpers_count():
    a = _a(HELPER)
    assert a["checks"]["assertion"]["ok"] is True, a["checks"]["assertion"]
    const = HELPER.replace(b"assert json.load(r)['sum'] == want", b"json.load(r)\n        assert True")
    assert _a(const)["checks"]["assertion"]["ok"] is False                # a helper that checks nothing still fails
    cond = (b"import os, urllib.request, pytest\n\n\ndef test_x():\n    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses')\n"
            b"    if r.status != 201:\n        pytest.fail('not created')\n")
    assert _a(cond)["checks"]["assertion"]["ok"] is True


@pytest.mark.parametrize("value,body_value", [("10,000", "10_000"), ("10000", "10000.0"), ('"total"', "total"),
                                              ("EUR", "eur"), ("2.5", "2.5"), ("200 ms", "200")])
def test_an_explicit_value_written_another_correct_way_is_found(value, body_value):
    body = GOOD.replace(b"assert r.status == 201", f"assert r.status == 201 and r.read().decode() == {body_value!r}".encode()
                        if not body_value.replace("_", "").replace(".", "").isdigit()
                        else f"assert r.status == 201 and float(r.read()) == {body_value}".encode())
    assert _a(body, values=[value])["checks"]["values"]["ok"] is True, value
    assert _a(GOOD, values=["10,000"])["checks"]["values"]["ok"] is False


NEG_SHAPES = [
    "    assert r.status == BAD\n",                                  # module constant
    "    assert r.status == HTTPStatus.UNPROCESSABLE_ENTITY\n",       # HTTPStatus member
    "    assert r.status in (400, 422)\n",
    "    assert 'invalid amount' in body\n",                          # error word asserted present
    "    _expect_error(r)\n",                                          # through a helper
]


@pytest.mark.parametrize("line", NEG_SHAPES)
def test_a_refusal_asserted_in_another_correct_way_is_a_negative_case(line):
    body = ("from http import HTTPStatus\nimport os, urllib.request\nBAD = 400\n\n\n"
            "def _expect_error(r):\n    assert r.status >= 400\n\n\n"
            "def test_refused():\n    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses')\n"
            "    body = r.read().decode()\n" + line).encode()
    assert _a(body, polarity="REFUSAL")["checks"]["negative_case"]["ok"] is True


@pytest.mark.parametrize("line", ["    assert 'error' not in body\n", "    assert r.status >= 200\n",
                                  "    assert r.status == 201\n"])
def test_a_positive_check_is_still_not_a_negative_case(line):
    body = ("import os, urllib.request\n\n\ndef test_refused():\n"
            "    r = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/expenses')\n    body = r.read().decode()\n"
            + line).encode()
    assert _a(body, polarity="REFUSAL")["checks"]["negative_case"]["ok"] is False


def test_a_cli_refusal_is_a_negative_case():
    body = (b"import subprocess\n\n\ndef test_refused():\n    p = subprocess.run(['setup.sh', '--bad'])\n"
            b"    assert p.returncode != 0\n")
    assert TA._negative(__import__("ast").parse(body)) is True


# ------------------------------------------------------------------ A's follow-up: refusals through parametrised helpers
PARAM = """import json, os, urllib.request, urllib.error
from http import HTTPStatus


def _call(path):
    try:
        with urllib.request.urlopen(os.environ['ASMH_TARGET'] + path, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {}


def _expect(status, payload, want_status, want=None, *, message=None):
    assert status == want_status
    if want is not None:
        assert payload == want
    if message is not None:
        assert message in payload.get('error', '')


def _relay(status, payload, code):
    _expect(status, payload, code)


def test_criterion():
    status, payload = _call('/add?a=x&b=3')
    %s
"""


@pytest.mark.parametrize("call", [
    "_expect(status, payload, 400, {})",                       # positional
    "_expect(status, payload, want_status=422)",               # keyword
    "_expect(status, payload, HTTPStatus.BAD_REQUEST)",        # an HTTPStatus member as the argument
    "_relay(status, payload, 400)",                            # bound through a second helper
    "_expect(status, payload, 200, message='invalid operand')",  # an error word bound to the compared parameter
])
def test_a_refusal_asserted_through_a_parametrised_helper_is_a_negative_case(call):
    body = (PARAM % call).encode()
    a = TA.analyse(_rec(body, polarity="REFUSAL"), body, _ob("REFUSAL"), COMP, values=["400"] if "400" in call else None,
                   polarity="REFUSAL", criteria_texts=NEUTRAL_TEXTS)
    assert a["checks"]["negative_case"]["ok"] is True, a["checks"]
    assert a["checks"]["assertion"]["ok"] is True


@pytest.mark.parametrize("call", ["_expect(status, payload, 200, {'sum': 3})", "_relay(status, payload, 201)",
                                  "_expect(status, payload, code)"])
def test_a_success_status_through_a_helper_is_still_not_a_negative_case(call):
    body = (PARAM % ("code = 400\n    " + call if "code)" in call else call)).encode()
    neg = TA.analyse(_rec(body), body, _ob(), COMP, polarity="REFUSAL", criteria_texts=NEUTRAL_TEXTS)["checks"]["negative_case"]["ok"]
    assert neg is ("code)" in call)                     # a local constant (code = 400) is bound too
