"""Final review, product validation: FR-06-1 (an answer without the asked field is an answer), FR-06-2 (what is definite is read from the verdicts),
FR-06-3 (a list or page that shows a record twice), FR-06-4 (a table with a BLOB). FR-VR-33, FR-VR-34, FR-VR-35, FR-VR-37."""
import json
import time

import pytest

import tests.dev.test_product_validation as PVT
from asmh.verify import journeys as J
from asmh.verify import oracles as OR
from asmh.verify.product_runtime import PHASES, _HtmlPage, runtime_verdict
from tests.dev.test_grader_isolation import needs_grader

STATE = {"type": "EXPECTED_OUTPUT", "field": "body.state", "expected": "PAID"}
GET = {"op": "api", "path": "/x"}


def ran(oracle, *observations, action=GET):
    return OR.decide(oracle, [{"action": action, "observation": o, "t_ms": None, "latency_ms": None, "unauthenticated": False} for o in observations])


ANSWERS = [{"code": 500, "body": {"error": "x"}}, {"code": 500, "text": "<h1>Oops</h1>"}, {"code": 200, "body": {}}, {"code": 200, "body": None},
           {"code": 200, "text": ""}, {"code": None, "status": "DOWN"}, {"code": None, "status": "DOWN", "crash": True}]


@pytest.mark.parametrize("answer", ANSWERS, ids=[json.dumps(a) for a in ANSWERS])
def test_an_answer_without_the_asked_field_is_a_wrong_answer(answer):
    assert ran(STATE, answer)[0] == "FAIL"
    assert ran({"type": "NUMERICAL", "field": "body.total", "reference": 3}, answer)[0] == "FAIL"
    assert ran({"type": "DIFFERENTIAL", "field": "body.total", "recording": [3, 3]}, {"code": 200, "body": {"total": 3}}, answer)[0] == "FAIL"
    assert ran({"type": "PROPERTY", "property": "equal", "field": "body.total", "observations": [0, 1]},
               {"code": 200, "body": {"total": 3}}, answer)[0] == "FAIL"


@pytest.mark.parametrize("action, answer, field", [
    ({"op": "api", "name": "get"}, {"code": 404, "error": "gone"}, "record.state"), ({"op": "api", "name": "get"}, {"code": 200, "record": {}}, "record.state"),
    ({"op": "api", "name": "list"}, {"code": 200, "error": "list answer has no records"}, "items.0"), ({"op": "api", "name": "make"}, {"code": 201}, "id"),
    ({"op": "page", "page": "p"}, {"status": "PASS", "controls": []}, "rows.0"), ({"op": "click", "control": "c"}, {"status": "PASS", "network": []}, "network.0.code"),
    ({"op": "call", "fn": "f"}, {"status": "PASS", "outcome": "EXCEPTION", "result": None}, "result.x")])
def test_the_same_for_every_kind_of_answer(action, answer, field):
    assert ran({"type": "EXPECTED_OUTPUT", "field": field, "expected": "1"}, answer, action=action)[0] == "FAIL"


def test_a_number_that_is_none_is_a_wrong_answer():
    for x in (None, "3", True, []):
        assert ran({"type": "NUMERICAL", "field": "body.total", "reference": 3}, {"code": 200, "body": {"total": x}})[0] == "FAIL"


@pytest.mark.parametrize("oracle, answer, action", [
    ({"type": "EXPECTED_OUTPUT", "field": "body.state"}, {"code": 200, "body": {}}, GET),                                # says no expectation
    ({**STATE, "normalise": ["shout"]}, {"code": 200, "body": {}}, GET),                                                  # a normaliser nobody knows
    ({"type": "NUMERICAL", "field": "body.n", "reference": "3"}, {"code": 200, "body": {}}, GET),
    ({"type": "NUMERICAL", "field": "body.n", "reference": 3, "abs_tol": -1}, {"code": 200, "body": {}}, GET),
    ({**STATE, "observe": 4}, {"code": 200, "body": {}}, GET),                                                            # no such observation
    ({**STATE, "field": "bdoy.state"}, {"code": 200, "body": {"state": "PAID"}}, GET),                                    # no part any answer has
    ({**STATE, "field": "text"}, {"code": 200, "body": "PAID"}, GET),                                                     # the adapter read it as JSON
    (STATE, {"code": 200, "id": "1"}, {"op": "api", "name": "make"}),                                                     # a call by name shows no body
    ({**STATE, "field": "rows.0"}, {"status": "FAIL", "error": "page 'p' has no route"}, {"op": "page", "page": "p"}),
    ({**STATE, "field": "records.1.state"}, {"status": "FAIL", "error": "store read failed"}, {"op": "db", "entity": "e"}),  # an inspection that saw nothing
    ({**STATE, "field": "body.state"}, {"status": "UNKNOWN", "error": "unknown operation"}, GET)])
def test_an_oracle_or_an_observation_that_cannot_be_read_stays_undecided(oracle, answer, action):
    assert ran(oracle, answer, action=action)[0] == "UNVERIFIABLE"


def test_right_answers_still_pass():
    assert ran(STATE, {"code": 200, "body": {"state": "PAID"}}) == ("PASS", "")
    assert ran({**STATE, "field": "body.error", "expected": "x"}, {"code": 500, "body": {"error": "x"}}) == ("PASS", "")


# ------------------------------------------------------------------ FR-06-2
@pytest.mark.parametrize("verdict, derive", [("journeys", J.derive_product_verdict), ("runtime", runtime_verdict)])
@pytest.mark.parametrize("cid, why", [("C-ITEM-MISSING-404", "code: expected 404, observed 200"), ("C-1", "expected 'PAID', observed 'UNKNOWN'"),
                                      ("C-1", "expected 'x', observed 'NOT_RUN'"), ("C-1", "observed 'OPEN'")])
def test_a_failure_is_definite_whatever_its_text_says(verdict, derive, cid, why):
    m = {"checks": [{"id": cid}], "journeys": []}
    obs = {"phases": dict.fromkeys(PHASES, "PASS"), "checks": [{"id": cid, "verdict": "FAIL", "reason": why}], "exploration": {"completed": True, "findings": []}}
    assert derive(obs, m)["verdict"] == "FAIL"
    assert derive({**obs, "checks": [{"id": cid, "verdict": "UNVERIFIABLE", "reason": "a FAIL of another"}]}, m)["verdict"] == "UNVERIFIABLE"
    assert derive({**obs, "checks": []}, m)["verdict"] == "UNVERIFIABLE"
    assert derive({**obs, "phases": {**obs["phases"], "HEALTH": "UNKNOWN"}, "checks": [{"id": cid, "verdict": "PASS"}]}, m)["verdict"] == "UNVERIFIABLE"


def test_a_failed_journey_or_finding_named_missing_is_definite():
    m = {"checks": [], "journeys": [{"id": "J-MISSING"}]}
    obs = {"phases": dict.fromkeys(PHASES, "PASS"), "journeys": [{"id": "J-MISSING", "verdict": "FAIL"}], "exploration": {"completed": True, "findings": []}}
    assert J.derive_product_verdict(obs, m)["verdict"] == "FAIL"
    found = {"completed": True, "findings": [{"class": "SERVER_ERROR", "where": "GET /UNKNOWN", "mandatory": True}]}
    assert J.derive_product_verdict({**obs, "journeys": [{"id": "J-MISSING", "verdict": "PASS"}], "exploration": found}, m)["verdict"] == "FAIL"


# ------------------------------------------------------------------ FR-06-3
def twice(html):
    p = _HtmlPage()
    p.feed(html)
    p.close()
    return p.twice


@pytest.mark.parametrize("html", [
    '<table><tr data-record-id="1"><td>a</td></tr><tr data-record-id="1"><td>a</td></tr></table>',
    '<table><tr data-record-id=1><td>a<tr data-record-id=2><td>b<tr data-record-id=1><td>a</table>',
    '<ul><li data-record-id="1">a<br>b<li data-record-id="1">a<br>b</ul>',
    '<div><div class="card" data-record-id="1"><p>a</p></div>\n<div data-record-id="1" class="card"><p>a </p></div></div>'])
def test_the_same_row_again_is_seen(html):
    assert twice(html) == {"1"}


@pytest.mark.parametrize("html", [
    '<table><tr data-record-id="1"><td data-record-id="1">5</td><td data-record-id="1">5</td><td><button data-record-id="1">x</button><button data-record-id="1">x</button></td></tr></table>',
    '<table><tr data-record-id="1"><td>a</td></tr><tr class="detail" data-record-id="1"><td>a</td></tr></table>',            # a row and its details
    '<table><tr data-record-id="1"><td>a</td></tr></table><table><tr data-record-id="1"><td>a</td></tr></table>',            # two views of one record
    '<ul><li data-record-id="1">a<ul><li data-record-id="1">a</ul></ul>', '<div data-record-id="1"></div><div data-record-id="1"></div>',
    '<table><tr data-record-id="1"><td>a</td></tr><tr data-record-id="2"><td>a</td></tr></table>', '</div></p><li data-record-id="1">a', "<<x>"])
def test_an_id_on_a_row_and_its_parts_is_no_second_row(html):
    assert twice(html) == set()


def test_a_page_nested_without_end_costs_no_more_than_its_length():
    n, start = 40_000, time.monotonic()
    assert twice('<li data-record-id="1">a</li><li data-record-id="1">a</li>' + '<div data-record-id="2">x' * n + "</i>x" * n) == {"1"}
    assert time.monotonic() - start < 10


def session(tmp_path, monkeypatch, change, checks=()):
    monkeypatch.setitem(PVT.UI_SEEDED, "changed", change)
    m = PVT.real_manifest()
    m["checks"] += list(checks)
    monkeypatch.setattr(PVT, "real_manifest", lambda: m)
    s = PVT.real_service()
    tree = PVT.real_sample(tmp_path, "changed")
    return s, s.validate(tree, "MERGE_CANDIDATE", PVT.REQV, environment=PVT.ENV, candidate_alone=tree).record


LIST = ("expenses_app/server.py", '{"items": STORE.list()}', '{"items": [r for r in STORE.list() for _ in "ab"]}')
PAGE = ("expenses_app/server.py", "logic.home_page(STORE.list())", 'logic.home_page([r for r in STORE.list() for _ in "ab"])')


@needs_grader
@pytest.mark.parametrize("change, journey", [(LIST, "FAIL"), (PAGE, "PASS")], ids=["list", "page"])
def test_a_real_product_that_shows_every_record_twice_fails(tmp_path, monkeypatch, change, journey):
    s, r = session(tmp_path, monkeypatch, change)
    assert r["verdict"] == "FAIL" and r["journeys"][0]["verdict"] == journey, r["reasons"]
    kept = s.store.get(PVT.CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    found = kept["exploration"]["findings"]
    assert found and all(f["class"] == "VIEW_MISMATCH" and J.TWICE in f["detail"] and f["mandatory"] for f in found), found
    phases = dict.fromkeys(J.PHASES, "PASS")
    assert all(J.exercised({**kept, "phases": phases}, {"class": f["class"], "where": f["where"]}) for f in found), "a ticket nothing could close"


@needs_grader
def test_a_real_product_with_a_blob_column_keeps_its_data(tmp_path, monkeypatch):
    s, r = session(tmp_path, monkeypatch, ("expenses_app/store.py", "NOT NULL DEFAULT 'SUBMITTED')", "NOT NULL DEFAULT 'SUBMITTED', salt BLOB DEFAULT x'00ff')"))
    assert r["verdict"] == "PASS", r["reasons"]


@needs_grader
def test_a_real_product_that_leaves_the_asked_field_out_goes_back_to_the_builder(tmp_path, monkeypatch):
    check = {"id": "C-total", "criteria": [PVT.C1], "channel": "API", "actions": [{"op": "api", "method": "GET", "path": "/api/expenses"}],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "body.total", "expected": 0}}
    s, r = session(tmp_path, monkeypatch, ("expenses_app/server.py", '{"items": STORE.list()}', '{"items": STORE.list(), "sum": 0}'), [check])
    assert r["verdict"] == "FAIL" and [s.tickets[t].record["class"] for t in r["defect_tickets"]] == ["CHECK_FAILED"], r["reasons"]
    ok, why, _ = s.merge_check(PVT.REQV, PVT.ENV)("t1", r["binding"]["artifact"])
    assert not ok and why.code == "PV_SESSION_FAILED"
