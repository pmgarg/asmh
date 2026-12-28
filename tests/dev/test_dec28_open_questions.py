"""External review of 28 December 2026: an open question about a doubled record keeps the session from PASS where an approved mandatory criterion
asks for uniqueness (FR-06-3), and a field name that only the check knows is no proof of a defective product (FR-06-1)."""
from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView, thaw
from asmh.verify import journeys as J
from asmh.verify import judged_review as JR
from asmh.verify import oracles as OR
from asmh.verify import product_loop as PL
from tests.dev import test_product_validation as TPV
from tests.dev.test_ir2_partial_views import expenses, product
from tests.dev.test_judged_review_human import S1, Snap, W

RITA = {"kind": "human", "id": "rita"}
ONCE = {"R.AC1": {"given": "two expenses", "when": "the page opens", "then": "every expense is shown exactly once",
                  "requirement": {"id": "R", "statement": "The user sees the expenses."}}}
OTHER = {"R.AC1": {"given": "an expense", "when": "the user opens the page", "then": "the page shows its amount",
                   "requirement": {"id": "R", "statement": "The user sees amounts."}}}


# ------------------------------------------------------------------ FR-06-3
@pytest.fixture
def approved(monkeypatch):
    """The approved criteria as the plane's records hold them; what they are asked for is the projects' own reader."""
    def set_to(texts, mandatory=None):
        monkeypatch.setattr(PL, "criteria_texts", lambda view, pid: copy.deepcopy(texts))
        monkeypatch.setattr(PL, "requirements_view", lambda view, pid: SimpleNamespace(mandatory_criteria=tuple(texts if mandatory is None else mandatory)))
    return set_to


def validate(judge, again=True, sent=None):
    spec, m = expenses()
    do = product()(TPV.RPV.SimProduct(spec, set(), packaged=True).act)

    def act(a):
        r = do(a)
        if again and a.get("op") == "page" and r.get("rows"):
            r = dict(r, shown_again={sent or str(r["rows"][0]): 2})
        return r
    obs = J.validate(m, act, judge)
    return obs, J.derive_product_verdict(obs, m)


def doubled(obs):
    return [f for f in obs["exploration"]["findings"] if J.TWICE in str(f.get("where")) + str(f.get("detail")) or f.get("detail", "").startswith("critical")]


def decide(w, verdict, port):
    with w.p.eng.store.read() as u:
        rid, rec = next((r.entity_id, thaw(r.data)) for r in u.projections.list(f"record:{JR.RECORD}") if r.data["status"] == "OPEN")
    w.port.decide(w.p.prj, rid, RITA, {i["item"]: verdict for i in rec["checklist"]})
    return rec


def test_a_doubled_record_blocks_pass_until_a_person_says_that_the_criterion_is_kept(approved):
    approved(ONCE)
    w = W()
    port = w.port.bind(w.p.prj, S1)
    for n in ("7", "8"):                                                     # another record's id: still the same one question
        obs, v = validate(port, sent=n)
        assert v["verdict"] == "UNVERIFIABLE" and "R.AC1" in str(v["reasons"]) and "awaiting a human review" in str(v["reasons"]), v
        assert v[OR.AWAITING_REVIEW], "not yet decided is no regression after the integration"
    assert len(w.port.live_requests(w.p.prj)) == 1
    rec = decide(w, "PASS", port)
    assert rec["criteria"] == ["R.AC1"] and "exactly once" in rec["checklist"][0]["item"]
    assert validate(port)[1]["verdict"] == "PASS"
    assert validate(w.port.bind(w.p.prj, Snap("c" * 40, "d" * 40)))[1]["verdict"] == "UNVERIFIABLE", "the answer is for exactly that candidate"
    approved({"R.AC1": {**ONCE["R.AC1"], "then": "every expense is shown only once, also in the summary"}})
    assert validate(port)[1]["verdict"] == "UNVERIFIABLE", "and for exactly those criteria"


def test_a_person_who_says_the_criterion_is_broken_sends_it_back_to_the_builder(approved):
    approved(ONCE)
    w = W()
    port = w.port.bind(w.p.prj, S1)
    validate(port)
    decide(w, "FAIL", port)
    obs, v = validate(port)
    assert v["verdict"] == "FAIL"
    (found,) = [d for d in J.defects_from(obs) if d.get("mandatory", True)]
    assert found["class"] == "VIEW_MISMATCH"
    fixed, v = validate(w.port.bind(w.p.prj, Snap("c" * 40, "d" * 40)), again=False)
    ticket = {"class": found["class"], "where": found["where"], "regression_test": "r"}
    assert v["verdict"] == "PASS" and J.exercised(fixed, ticket) and J.regressions(fixed, [ticket])["r"] != "RECURRED", "a ticket nothing could close"


@pytest.mark.parametrize("texts, mandatory", [(OTHER, None), (ONCE, ()), ({}, ())], ids=["another subject", "not mandatory", "none"])
def test_a_doubling_that_no_mandatory_criterion_speaks_of_stays_a_remark(approved, texts, mandatory):
    approved(texts, mandatory)
    w = W()
    obs, v = validate(w.port.bind(w.p.prj, S1))
    assert v["verdict"] == "PASS" and [f["mandatory"] for f in doubled(obs)] and not any(f["mandatory"] for f in doubled(obs))
    assert w.port.live_requests(w.p.prj) == []


def test_a_mandatory_criterion_without_a_text_on_record_blocks(approved):
    approved({}, ("R.AC9",))
    w = W()
    assert validate(w.port.bind(w.p.prj, S1))[1]["verdict"] == "UNVERIFIABLE"


@pytest.mark.parametrize("judge", [None, lambda c, o: None, lambda c, o: {"qualified": False}, lambda c, o: {"qualified": True, "items": {}},
                                   lambda c, o: {"verdict": "MAYBE", "criteria": ["x"]}], ids=["none", "silent", "unqualified", "another form", "unknown"])
def test_without_an_answer_from_the_approved_criteria_nothing_passes(judge):
    assert validate(judge)[1]["verdict"] == "UNVERIFIABLE"
    assert validate(judge, again=False)[1]["verdict"] == "PASS"


@pytest.mark.parametrize("then", ["no duplicates", "each note appears once", "the list has no repeated rows", "a customer is never listed twice", "only one row per order",
                                  "ids are unique", "the same item is not shown again", "distinct tags are shown", "jeder Eintrag erscheint nur ein Mal für sich"])
def test_the_ways_a_criterion_asks_for_uniqueness(then):
    assert JR.about_uniqueness({"then": then})
    assert JR.about_uniqueness({"then": "x", "requirement": {"statement": then}})


def test_the_real_records_are_read():
    w = W()
    with w.p.eng.store.read() as u:
        want = [c for c in PL.requirements_view(ReadView(u), w.p.prj).mandatory_criteria if JR.about_uniqueness(thaw(PL.criteria_texts(ReadView(u), w.p.prj))[c])]
    got = w.port.bind(w.p.prj, S1)({"id": "x", "oracle": {"type": "JUDGED", "family": J.UNIQUENESS, "checklist": [{"item": "p", "critical": True}]}}, [])
    assert got["criteria"] == want


# ------------------------------------------------------------------ FR-06-1
GET = {"op": "api", "method": "GET", "path": "/orders/1"}
MANIFEST = {"interfaces": {"api": [{"name": "get_order", "kind": "read", "entity": "order", "required": ["id"]}]}}
NAMES = OR.words_of({"R.AC1": {"then": "the order's state is PAID and its created at date is shown"}})


def run(field, answer, names=NAMES, action=GET, manifest=MANIFEST, **oracle):
    check = {"id": "C", "channel": "API", "actions": [action], "oracle": {"type": "EXPECTED_OUTPUT", "field": field, "expected": "PAID", **oracle}}
    (r,) = OR.run_checks(lambda a: answer, {**manifest, "checks": [check]}, names=names)
    (j,) = J.run_journeys(lambda a: answer, {**manifest, "journeys": [{"id": "J", "steps": [{"do": "observe", "action": action}, {"do": "check", "oracle": check["oracle"]}]}]},
                          names=names)
    assert j["verdict"] == r["verdict"]
    return r["verdict"], r["reason"]


def test_a_field_name_that_only_the_check_knows_is_no_proof_of_a_defective_product():
    verdict, why = run("body.sate", {"code": 200, "body": {"state": "PAID", "total": 5}})
    assert verdict == "UNVERIFIABLE" and "'sate'" in why and "['state', 'total']" in why


@pytest.mark.parametrize("field, body", [("body.state", {"total": 5}), ("body.state", {"sate": "PAID"}), ("body.created_at", {"total": 5}), ("body.createdAt", {"total": 5}),
                                         ("body.order.state", {"order": {"total": 1}}), ("body.id", {"total": 1})])
def test_a_field_that_the_approved_sources_name_and_the_answer_lacks_is_a_defect(field, body):
    assert run(field, {"code": 200, "body": body})[0] == "FAIL"


@pytest.mark.parametrize("answer", [{"code": 500, "body": {"error": "x"}}, {"code": 404, "body": {"error": "x"}}, {"status": "DOWN"}, {"code": 200, "body": ""},
                                    {"code": 200, "body": {}}, {"code": 200, "body": None}])
def test_an_answer_with_nothing_in_it_or_an_error_is_a_defect_whatever_the_field_is_called(answer):
    assert run("body.sate", answer)[0] == "FAIL"


def test_a_check_does_not_vouch_for_its_own_spelling_and_a_request_does():
    answer = {"code": 200, "body": {"state": "PAID"}}
    assert run("body.sate", answer, manifest={**MANIFEST, "checks": [{"oracle": {"field": "body.sate"}}]})[0] == "UNVERIFIABLE"
    assert run("body.note", answer, action={**GET, "body": {"note": "x"}})[0] == "FAIL"
    assert run("body.bookings", answer, action={**GET, "path": "/bookings/1"})[0] == "UNVERIFIABLE", "a path names no field"


def test_a_wrong_value_and_a_right_one_are_decided_as_before():
    assert run("body.sate", {"code": 200, "body": {"sate": "PAID"}})[0] == "PASS"
    assert run("body.sate", {"code": 200, "body": {"sate": "OPEN"}})[0] == "FAIL"
