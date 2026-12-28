"""Final review, product validation: FR-06-1 (an answer without the asked field is an answer), FR-06-2 (what is definite is read from the verdicts),
FR-06-3 (a list or page that shows a record twice), FR-06-4 (a table with a BLOB). FR-VR-33, FR-VR-34, FR-VR-35, FR-VR-37."""
import json
import time

import pytest

import tests.dev.test_product_validation as PVT
from asmh.core.api import new_id
from asmh.evals.source_review import product_questions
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


PAGE_ACT, CLICK = {"op": "page", "page": "p"}, {"op": "click", "control": "c"}


@pytest.mark.parametrize("action, answer, field", [
    (GET, {"code": 500, "body": {"error": "x"}}, "text"), (GET, {"code": 404, "body": {"error": "x"}}, "text"), (GET, {"code": None, "status": "DOWN"}, "text"),
    (PAGE_ACT, {"status": "FAIL", "code": 500, "error": "page answered 500"}, "controls.0.id"), (PAGE_ACT, {"status": "FAIL", "code": 500, "error": "x"}, "rows.0"),
    (CLICK, {"status": "PASS", "network": []}, "response.code"), (CLICK, {"status": "PASS", "network": [], "error": "no such control"}, "response.id")])
def test_v_f1_1_a_refusal_in_another_form_and_a_dead_control_are_answers(action, answer, field):
    assert ran({"type": "EXPECTED_OUTPUT", "field": field, "expected": "1"}, answer, action=action)[0] == "FAIL"
    assert ran({"type": "VISUAL", "field": field, "expected_elements": ["Total"]}, answer, action=action)[0] == "FAIL"
    assert ran({"type": "VISUAL", "field": field}, answer, action=action)[0] == "UNVERIFIABLE"                            # the oracle names nothing


@pytest.mark.parametrize("order", ["non_decreasing", "strictly_increasing"])
def test_v_f1_1_a_value_without_an_order_is_a_wrong_answer(order):
    def said(*values, **more):
        return ran({"type": "PROPERTY", "property": order, "field": "body.n", "observations": list(range(len(values))), **more},
                   *({"code": 200, "body": {"n": x}} for x in values))[0]
    assert [said(1, x) for x in (None, "4", True, float("inf"))] == ["FAIL"] * 4 and said(None, 1) == "FAIL"
    assert said(1, 2, 3) == "PASS" and said(2, 1) == "FAIL"
    assert said(1, None, observations=[0, 7]) == said(1, None, field="code.n") == "UNVERIFIABLE"                          # the oracle is wrong


def test_v_f1_4_the_verifiers_own_look_into_the_store_is_no_answer_of_the_product():
    db = {"op": "db", "entity": "e"}
    for answer in ({"status": "PASS", "rows": ["1"], "records": {"1": {"payer": "bo"}}}, {"status": "FAIL", "error": OR.NO_DATABASE}):
        for oracle in ({"type": "EXPECTED_OUTPUT", "field": "records.1.paier", "expected": "bo"},
                       {"type": "PROPERTY", "property": "equal", "field": "records.9.payer", "observations": [0, 0]}):
            assert ran(oracle, answer, action=db)[0] == "UNVERIFIABLE"
    assert ran({"type": "EXPECTED_OUTPUT", "field": "records.1.payer", "expected": "al"}, {"status": "PASS", "records": {"1": {"payer": "bo"}}}, action=db)[0] == "FAIL"
    check = {"id": "C", "channel": "API", "actions": [GET], "oracle": STATE, "corroborate": [db],
             "corroboration_oracle": {"type": "EXPECTED_OUTPUT", "field": "records.4711.payer", "expected": "bo"}}
    said = {"api": {"code": 200, "body": {"state": "PAID"}}, "db": {"status": "PASS", "rows": ["1"], "records": {"1": {"payer": "bo"}}}}
    assert OR.run_checks(lambda a: said[a["op"]], {"checks": [check]})[0]["verdict"] == "PASS"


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


@pytest.mark.parametrize("derive", [J.derive_product_verdict, runtime_verdict])
def test_a_failed_phase_is_definite_and_one_that_did_not_run_is_not(derive):
    def verdict(state):
        return derive({"phases": {**dict.fromkeys(PHASES, "PASS"), PHASES[-1]: state}, "exploration": {"completed": True}}, {})["verdict"]
    assert [verdict(x) for x in ("FAIL", "NOT_RUN", "UNKNOWN", "PASS")] == ["FAIL", "UNVERIFIABLE", "UNVERIFIABLE", "PASS"]


def test_a_failed_journey_or_finding_named_missing_is_definite():
    m = {"checks": [], "journeys": [{"id": "J-MISSING"}]}
    obs = {"phases": dict.fromkeys(PHASES, "PASS"), "journeys": [{"id": "J-MISSING", "verdict": "FAIL"}], "exploration": {"completed": True, "findings": []}}
    assert J.derive_product_verdict(obs, m)["verdict"] == "FAIL"
    found = {"completed": True, "findings": [{"class": "SERVER_ERROR", "where": "GET /UNKNOWN", "mandatory": True}]}
    assert J.derive_product_verdict({**obs, "journeys": [{"id": "J-MISSING", "verdict": "PASS"}], "exploration": found}, m)["verdict"] == "FAIL"


# ------------------------------------------------------------------ FR-06-3
def shown(html):
    p = _HtmlPage()
    p.feed(html)
    p.close()
    return p


def twice(html):
    return shown(html).twice


def asked(html):
    """What the page's answer asks a person about: shown more than once and not certainly wrong."""
    p = shown(html)
    return {r: n for r, n in p.shown().items() if n > 1 and r not in p.twice}


ROW, LINE = '<tr data-record-id="1"><td>a</td></tr>', '<li data-record-id="1">a</li>'


@pytest.mark.parametrize("html", [
    f"<table>{ROW}{ROW}</table>", f"<table><tbody>\n{ROW}\n<!-- x -->{ROW}</tbody></table>", '<table><tr data-record-id=1><td>a<tr data-record-id=1><td>a</table>',
    '<ul><li data-record-id="1">a<br>b<li data-record-id="1">a<br>b</ul>', f"<ol>{LINE}{LINE}{LINE}</ol>",
    '<table>' + '<tr data-record-id="1"><td><input value="5"></td></tr>' * 2 + '</table>'])
def test_the_same_row_right_behind_the_first_is_certain(html):
    assert twice(html) == {"1"} and asked(html) == {}


@pytest.mark.parametrize("html, times", [
    (f"<table><tr><th>Largest</th></tr>{ROW}<tr><th>All</th></tr>{ROW}</table>", 2), (f"<ul><li>Fiction</li>{LINE}<li>Travel</li>{LINE}</ul>", 2),
    (f"<div><h2>Largest</h2>{LINE}<h2>All</h2>{LINE}</div>", 2), (f"<ul>{LINE}Travel{LINE}</ul>", 2), (f"<table>{ROW}</table><table>{ROW}</table>", 2),
    (f'<table>{ROW}<tr data-record-id="2"><td>b</td></tr>{ROW}</table>', 2), (f"<table><tbody>{ROW}</tbody><tbody>{ROW}</tbody></table>", 2),
    ('<table><tr class="odd" data-record-id="1"><td>a</td></tr><tr class="even" data-record-id="1"><td>a</td></tr></table>', 2),
    ('<table><tr data-record-id="1"><td><input value="5"></td></tr><tr data-record-id="1"><td><input value="6"></td></tr></table>', 2),
    ('<div><div class="col"><div data-record-id="1">a</div></div><div class="col"><div data-record-id="1">a</div></div></div>', 2),
    ('<div data-record-id="1">0</div>' * 3, 3), ('<ul>' + '<li><a data-record-id="1">a</a></li>' * 2 + '</ul>', 2), ('<p data-record-id="1">a</p>' * 2, 2),
    ('<div>' + '<img data-record-id="1" src="a">' * 2 + '</div>', 2)])
def test_any_other_record_that_is_shown_again_is_a_question_and_no_verdict(html, times):
    assert twice(html) == set() and asked(html) == {"1": times}


@pytest.mark.parametrize("html", [
    '<table><tr data-record-id="1"><td data-record-id="1">5</td><td data-record-id="1">5</td><td><button data-record-id="1">x</button><button data-record-id="1">x</button></td></tr></table>',
    '<div><a data-record-id="1">open</a> <button data-record-id="1">delete</button></div>', '<table><tr><td data-record-id="1">a</td><td data-record-id="1">5</td></tr></table>',
    '<ul><li data-record-id="1">a<ul><li data-record-id="1">a</ul></ul>', '<table><tr data-record-id="1"><td>a</td></tr><tr data-record-id="2"><td>a</td></tr></table>',
    '</div></p><li data-record-id="1">a', "<<x>"])
def test_an_id_on_a_row_and_its_parts_is_no_second_row(html):
    assert twice(html) == set() and asked(html) == {}


def test_a_page_nested_without_end_costs_no_more_than_its_length():
    n, start = 40_000, time.monotonic()
    assert twice('<ul><li data-record-id="1">a</li><li data-record-id="1">a</li></ul>' + '<div data-record-id="2">x' * n + "</i>x" * n) == {"1"}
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


@needs_grader
def test_a_page_that_shows_the_whole_list_twice_is_a_question_for_the_person(tmp_path, monkeypatch):
    s, r = session(tmp_path, monkeypatch, (*PAGE[:2], "logic.home_page(STORE.list() + [{'id': 0, 'payer': 'All', 'amount': ''}] + STORE.list())"))
    asked = [s.tickets[t].record for t in r["defect_tickets"]]
    named = [t for t in asked if t["where"].startswith("records shown more than once on ")]
    assert named and not named[0]["mandatory"] and "shown 2 times on" in named[0]["reproduction"][0]["question"], r["reasons"]
    held = [{"status": "OPEN", "record": t} for t in asked]
    assert product_questions(held, [r["binding"]["artifact"]]) and product_questions(held, ["another tree"]) == []


@needs_grader
def test_a_wrong_store_path_in_the_manifest_is_named_and_blames_no_lost_data(tmp_path, monkeypatch):
    m = PVT.real_manifest()
    m["environment"]["store"]["path"] = "/tmp/data/no-such.db"
    monkeypatch.setattr(PVT, "real_manifest", lambda: m)
    s = PVT.real_service()
    r = s.validate(PVT.real_sample(tmp_path), "INCREMENT", PVT.REQV, environment=PVT.ENV).record
    found = [s.tickets[t].record for t in r["defect_tickets"]]
    assert r["verdict"] == "FAIL" and {t["class"] for t in found} <= {"JOURNEY_FAILED", "OBSERVATION_FAILED"}, found
    assert any("no-such.db" in x and "no database" in x for x in r["reasons"]), r["reasons"]


# ------------------------------------------------------------------ FR-06-4: the store path; V-F1-5: what QA's checks write
def model():
    return J.ShadowModel([{"name": "list", "kind": "list", "entity": "e"}, {"name": "make", "kind": "create", "entity": "e", "required": ["a"]}])


def test_no_database_is_no_fault_before_the_first_write_and_the_named_cause_after_it():
    def do(a):
        return {"status": "FAIL", "error": OR.NO_DATABASE, "path": "/x.db"} if a["op"] == "db" else {"code": 200, "items": sorted(m.state.get("e", {}))}
    m = model()
    m.baseline(do)
    assert m.diff(do, "e", durable=True) == []
    m.state["e"] = {"1": {}, "2": {}}
    assert m.diff(do, "e", durable=True) == [("db", "/x.db", J.NO_STORE)]
    ex = J.Explorer(do, {})
    ex.M = m
    assert not ex._check("e", "restart", "STATE_LOST_ON_RESTART", durable=True)
    assert [(f["class"], f["where"]) for f in ex.findings] == [("OBSERVATION_FAILED", "restart")] and sorted(m.state["e"]) == ["1", "2"]


BODY = {"amount": 5, "payer": "bo"}


@pytest.mark.parametrize("actions, expected", [
    ([{"op": "api", "name": "create_expense", "body": BODY}], 201), ([{"op": "api", "name": "create_expense", "body": BODY}] * 3, 201),
    ([{"op": "api", "name": "create_expense", "body": {"amount": 5}}], 422), ([{"op": "api", "name": "list_expenses"}], 200)])
@pytest.mark.parametrize("faults, verdict", [((), "PASS"), (("LOST_ON_RESTART",), "FAIL"), (("NO_PERSIST",), "FAIL")])
def test_v_f1_5_a_check_that_creates_a_record_fails_no_right_product_and_hides_no_wrong_one(actions, expected, faults, verdict):
    m = json.loads(json.dumps(PVT.SIM_MANIFEST))
    m["profile"]["oracles"].append("EXPECTED_OUTPUT")
    m["checks"] = [{"id": "C-w", "criteria": [PVT.C1], "channel": "API", "actions": actions,
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": expected}}]
    r = PVT.service({"x": faults}, manifest=m).validate(PVT.Snap("x"), "INCREMENT", PVT.REQV, environment=PVT.ENV).record
    assert r["verdict"] == verdict, r["reasons"]


def test_v_f1_5_only_what_the_checks_changed_is_taken_over():
    m = model()
    m.state["e"] = {"1": {"a": 1}, "2": {"a": 2}, "3": {"a": 3}}                             # 3 was lost, and 2 stored wrong, before the checks
    before = {"e": {"1": {"a": 1}, "2": {"a": 9}}}
    for writes, after, want in (({"create"}, {"1": {"a": 1}, "2": {"a": 9}, "4": {"a": 4}}, {"1": {"a": 1}, "2": {"a": 2}, "3": {"a": 3}, "4": {"a": 4}}),
                                ({"create"}, {"1": {"a": 7}}, {"1": {"a": 1}, "2": {"a": 2}, "3": {"a": 3}}),
                                ({"merge"}, {"1": {"a": 7}}, {"1": {"a": 7}, "2": {"a": 2}, "3": {"a": 3}}),
                                ({"delete"}, {"2": {"a": 9}}, {"2": {"a": 2}, "3": {"a": 3}}), ({None}, {"2": {"a": 8}}, {"2": {"a": 8}, "3": {"a": 3}})):
        n = model()
        n.state["e"] = json.loads(json.dumps(m.state["e"]))
        n.adopt(before, {"e": after}, writes)
        assert n.state["e"] == want, writes


def test_v_f1_5_which_actions_of_a_check_may_write():
    ops = {o["name"]: o for o in [{"name": "make", "kind": "create", "entity": "e", "http": {"method": "POST", "path": "/e"}}, {"name": "list", "kind": "list", "entity": "e"}]}
    def of(*actions):
        return J.check_writes({"checks": [{"actions": list(actions)}], "interfaces": {"pages": {"p": [{"id": "add", "api": "make"}]}}}, ops)
    assert of({"op": "page", "page": "p"}, {"op": "api", "path": "/e"}, {"op": "api", "name": "list"}, {"op": "restart"}) == set()
    assert of({"op": "click", "control": "add"}) == of({"op": "api", "name": "make"}) == of({"op": "api", "method": "POST", "path": "/e"}) == {"create"}
    for unknown in ({"op": "api", "method": "DELETE", "path": "/e/1"}, {"op": "cli", "args": []}, {"op": "click", "control": "x"}):
        assert of(unknown) == {None}


# ------------------------------------------------------------------ the question reaches the person who reviews the product
def test_a_question_of_the_validation_stands_in_the_review_packet(tmp_path, capsys):
    from tests.dev.test_cp21_source_review_files import World, _items
    from tools import reviewer_cli
    w = World(tmp_path)
    tree = w.record()["tree"]
    said = [{"record": "7", "times": 2, "question": "7 is shown 2 times on /notes: intended?"}]
    old = {"status": "OPEN", "ticket_id": "a", "record": {"mandatory": False, "subject": "earlier", "reproduction": [{"question": "old?"}],
                                                        "occurrences": [{"subject": "earlier"}, {"subject": tree, "reproduction": said}]}}
    w.p.eng.put_record("defect_ticket", new_id("art"), old, project_id=w.p.prj, actor=dict(PVT.CONTROLLER), idempotency_key="t1", expected_version=0)
    w.reviewer().decide(w.ask)
    packet = w.packet()
    assert packet["questions"] == ["7 is shown 2 times on /notes: intended?"]
    signed = reviewer_cli.source_review(w.cred, packet, verdicts=[f"{i}=PASS" for i in _items(packet)], notes="",
                                        confirm=lambda text: text.strip().rpartition("Type exactly: ")[2])
    assert "7 is shown 2 times on /notes: intended?" in capsys.readouterr().err
    w.place(signed)
    w.reviewer().decide(w.ask)
    assert w.record()["status"] == "DECIDED"
