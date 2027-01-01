"""V-ZE-01, 02, 04 to 06: every change is tried on a record that all its views show, the last word about a record counts, a page is known by its
controls, ids compare as text, and what the approved interface declares stops nobody. Composed session of phase 2 on a simulated product."""
from __future__ import annotations

import copy

import pytest

from asmh.verify import journeys as J
from asmh.verify.partial_views import ShownSoFar, declaration_problems, views_in_words
from tests.dev.test_p2_internal_review_explore import TPV, session, sq  # noqa: F401

BOTH = ["list_expenses", "page:expenses"]


def product(ops, page_only=False, unique=False, once=False, allowed=None, values=None, chain=None, follows=None):
    """``ops``: change operation -> (its input fields, what it does to the views: out, in, none, or lost: gone from the store too; or that by its
    body). ``allowed``: operation -> whether it is allowed after these steps of the record (409 otherwise). ``values``: field -> what it takes.
    ``follows``: (body, the bodies accepted on the record so far) -> whether the product takes it now (409 otherwise).
    ``chain``: field -> the values it takes one after the other, each only after the one before (409 otherwise)."""
    may, takes, chain = allowed or {}, values or {}, chain or {}

    def act(do):
        values, gone, lost, made, done, bodies = {}, set(), set(), [], {}, {}

        def rows():
            return [i for i in do({"op": "db", "entity": "expense"}).get("rows", []) if i not in lost]

        def without(r, ids):
            r = copy.deepcopy(r)
            for k in ("items", "rows"):
                if k in r:
                    r[k] = [i for i in r[k] if i not in ids]
            if "records" in r:
                r["records"] = {i: {**v, **values.get(i, {})} for i, v in r["records"].items() if i not in ids}
            return r

        def f(a):
            name, body = a.get("name") if a.get("op") == "api" else None, a.get("body") or {}
            if name in ops:
                fields, effect = ops[name]
                if body.get("id") not in rows():
                    return {"code": 404}
                if any(body.get(k) in (None, "") for k in fields):
                    return {"code": 400}
                if any(body.get(k) not in takes.get(k, (body.get(k),)) for k in fields):
                    return {"code": 422}
                if name in may and not may[name](done.get(body["id"], ())):
                    return {"code": 409}
                if any([*order, None].index(body.get(k)) != ([*order].index(had) + 1 if (had := values.get(body["id"], {}).get(k)) else 0)
                       if body.get(k) in order else True for k, order in chain.items() if k in fields):
                    return {"code": 409}
                if follows is not None and not follows(body, bodies.get(body["id"], ())):
                    return {"code": 409}
                done.setdefault(body["id"], []).append(name)
                bodies.setdefault(body["id"], []).append(copy.deepcopy(body))
                effect = effect(body) if callable(effect) else effect
                values.setdefault(body["id"], {}).update({k: body[k] for k in fields})
                {"out": gone.add, "in": gone.discard, "lost": lost.add, "none": lambda _i: None}[effect](body["id"])
                return {"code": 200, "id": body["id"]}
            if name == "create_expense" and body.get("amount") not in (None, ""):
                if once and made or unique and body in made:
                    return {"code": 409}
                made.append(copy.deepcopy(body))
            if name == "list_expenses":
                return without(do(a), lost if page_only else gone | lost)
            if a.get("op") == "page":
                return dict(r, rows=[i for i in rows() if i not in gone]) if (r := do(a)).get("status") == "PASS" else r
            return without(do(a), lost) if a.get("op") == "db" else do(a)
        return f
    return act


def judged(sq, monkeypatch, ops, says, *, page_views=True, journeys=(), checks=(), **kw):  # noqa: F811
    """(session, the exploration's findings). ``says``: operation -> takes_out_of, or the members it has; ``journeys``: more of them."""
    spec, m, seen, judge = copy.deepcopy(TPV.RPV.SAMPLE_PRODUCT), copy.deepcopy(TPV.SIM_MANIFEST), [], J.derive_product_verdict
    for x in (spec, m):
        x["interfaces"]["api"] += [{"name": n, "kind": "update", "entity": "expense", "required": ["id", *fields],
                                    **(says[n] if isinstance(says[n], dict) else {"takes_out_of": says[n]})} for n, (fields, _e) in ops.items()]
    m["journeys"] += [{"criteria": m["journeys"][0]["criteria"], **j} for j in journeys]
    m["checks"] = [*(m.get("checks") or []), *({"criteria": m["journeys"][0]["criteria"], **c} for c in checks)]
    m["profile"]["oracles"] = sorted({*m["profile"]["oracles"], *(c["oracle"]["type"] for c in checks)})
    if page_views:
        m["interfaces"]["page_views"] = {"expenses": "expense"}
    assert declaration_problems(m["interfaces"]) == []
    monkeypatch.setattr(J, "derive_product_verdict", lambda obs, mm, *a, **k: seen.append(obs) or judge(obs, mm, *a, **k))
    s = session(sq, monkeypatch, spec=spec, manifest=m, act=product(ops, **kw))
    return s, [f for o in seen for f in o["exploration"]["findings"]]


CLOSE, REOPEN = {"close_expense": ([], "out")}, {"takes_out_of": [], "puts_back_into": BOTH}


@pytest.mark.parametrize("ops,says,kw", [
    (CLOSE, {"close_expense": BOTH}, {}),
    ({**CLOSE, "edit_expense": (["amount"], "none")}, {"close_expense": BOTH, "edit_expense": []}, {}),
    ({**CLOSE, "archive_expense": ([], "out")}, {"close_expense": BOTH, "archive_expense": BOTH}, {}),
    ({**CLOSE, "reopen_expense": ([], "in")}, {"close_expense": BOTH, "reopen_expense": REOPEN}, {}),
    ({**CLOSE, "bring_back": ([], "in")}, {"close_expense": BOTH, "bring_back": REOPEN}, {}),              # its name comes first
    ({**CLOSE, "tag_expense": (["tag"], "none")}, {"close_expense": BOTH, "tag_expense": []}, {"unique": True}),
    ({**CLOSE, "tag_expense": (["tag"], "none")}, {"close_expense": BOTH, "tag_expense": []}, {"once": True}),       # it takes one expense only
    (CLOSE, {"close_expense": ["page:expenses"]}, {"page_only": True, "page_views": False}),                # V-ZE-02
], ids=["close", "close and edit", "close and archive", "close and reopen", "back before close", "no two the same", "one record only", "page known by its controls"])
def test_a_correct_product_passes_and_stops_for_nobody(sq, monkeypatch, ops, says, kw):  # noqa: F811
    s, found = judged(sq, monkeypatch, ops, says, **kw)
    assert s.verdict == "PASS", s.record["reasons"]
    assert found == [] and s.record["defect_tickets"] == []                       # V-ZE-06: a declared absence is no remark, ticket or question


@pytest.mark.parametrize("ops,says,kw,where", [
    ({**CLOSE, "tag_expense": (["tag"], "out")}, {"close_expense": BOTH, "tag_expense": []}, {}, "tag_expense"),
    ({**CLOSE, "annotate_expense": (["note"], "out")}, {"close_expense": BOTH, "annotate_expense": []}, {}, "annotate_expense"),
    ({**CLOSE, "tag_expense": (["tag"], "out")}, {"close_expense": ["page:expenses"], "tag_expense": []}, {"page_only": True}, "tag_expense"),
    ({**CLOSE, "tag_expense": (["tag"], "out")}, {"close_expense": BOTH, "tag_expense": []}, {"unique": True}, "tag_expense"),
    ({**CLOSE, "reopen_expense": ([], "none")}, {"close_expense": BOTH, "reopen_expense": REOPEN}, {}, "reopen_expense"),
    ({**CLOSE, "bring_back": ([], "none")}, {"close_expense": BOTH, "bring_back": REOPEN}, {}, "bring_back"),
], ids=["tag", "before close by name", "page only", "no two the same", "reopen brings nothing back", "nor under another name"])
def test_a_change_that_loses_a_record_is_found_beside_a_declared_one(sq, monkeypatch, ops, says, kw, where):  # noqa: F811
    s, found = judged(sq, monkeypatch, ops, says, **kw)
    assert s.verdict == "FAIL" and where in {f["where"] for f in found if f["mandatory"]}, (s.verdict, s.record["reasons"])


@pytest.mark.parametrize("rid", ["expense-1", "expense-2"], ids=["a journey's record", "its own"])
@pytest.mark.parametrize("effect, verdict", [("out", "PASS"), ("lost", "FAIL")])
def test_a_check_may_use_a_change_that_takes_its_record_out_of_a_view(sq, monkeypatch, effect, verdict, rid):  # noqa: F811
    """V-F1-5 in phase 2: what QA's checks write belongs to the expected state, and so does what the interface declares of the views afterwards."""
    acts = [{"op": "api", "name": "create_expense", "body": {"amount": 5, "payer": "bo"}}, {"op": "api", "name": "close_expense", "body": {"id": rid}}]
    s, found = judged(sq, monkeypatch, {"close_expense": ([], effect)}, {"close_expense": BOTH},
                      checks=[{"id": "C-close", "channel": "API", "actions": acts, "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}])
    assert s.verdict == verdict and not any("C-close" in r for r in s.record["reasons"]), (s.record["reasons"], found)


@pytest.mark.parametrize("effect, verdict", [("out", "PASS"), ("lost", "FAIL")])
@pytest.mark.parametrize("made", [True, False], ids=["its own", "an older one"])
def test_a_journey_may_use_a_change_that_takes_its_record_out_of_a_view(sq, monkeypatch, effect, verdict, made):  # noqa: F811
    """A right product failed when a journey closed a record and no list had been read since the record was made."""
    steps = [{"do": "api", "op": "create_expense", "body": {"amount": 5, "payer": "bo"}}] * made + [
        {"do": "api", "op": "close_expense", "body": {"id": "expense-2" if made else "expense-1"}}, {"do": "expect_listed", "op": "list_expenses"},
        {"do": "restart"}, {"do": "expect_listed", "op": "list_expenses"}]
    s, found = judged(sq, monkeypatch, {"close_expense": ([], effect)}, {"close_expense": BOTH}, journeys=[{"id": "J-CLOSE", "mandatory": True, "steps": steps}])
    assert s.verdict == verdict and not any("J-CLOSE" in r for r in s.record["reasons"]), (s.record["reasons"], found)


def test_a_lost_record_is_not_explained_with_what_is_declared_already(sq, monkeypatch):  # noqa: F811
    s, found = judged(sq, monkeypatch, {"close_expense": ([], "lost")}, {"close_expense": BOTH})
    said = " ".join(str(f["detail"]) for f in found if f["where"] == "close_expense")
    assert s.verdict == "FAIL" and "no store and no other view" in said and "has to declare" not in said, found


def test_the_last_word_about_a_record_counts():
    ops = [{"name": "list_e", "kind": "list", "entity": "e"},
           {"name": "set_status", "kind": "update", "entity": "e", "takes_out_of": [{"view": "list_e", "when": {"status": ["CLOSED", "VOID"]}}]},
           {"name": "archive", "kind": "update", "entity": "e", "takes_out_of": ["list_e"]}, {"name": "edit", "kind": "update", "entity": "e", "takes_out_of": []},
           {"name": "restore", "kind": "update", "entity": "e", "takes_out_of": [], "puts_back_into": ["list_e"]}]

    def left(*changes):
        s = ShownSoFar(ops, ops)
        s.make("e", "a")
        s.show("e", "list_e", ["a"])
        for name, status in changes:
            s.change("e", "a", {"id": "a", **({"status": status} if status else {"amount": 1})}, name)
        s.show("e", "list_e", [])
        assert s.out("e", "a") == {"list_e"}
        return s.left("e", "list_e", "a")
    shut, opened = ("set_status", "CLOSED"), ("set_status", "OPEN")
    assert left(shut) and left(shut, ("set_status", "VOID")) and left(shut, ("edit", None)) and left(opened, shut) and left(shut, opened, shut)
    assert not left(opened) and not left(shut, opened) and not left(shut, ("edit", "OPEN"))
    assert left(("archive", None), opened) and left(("archive", None), ("edit", None))                         # no field says that it is back
    assert not left(("archive", None), ("restore", None)) and left(("restore", None), ("archive", None)) and not left(shut, ("restore", None))


def test_registration_knows_a_page_as_the_exploration_does():
    api = [{"name": "list_e", "kind": "list", "entity": "e"}, {"name": "list_f", "kind": "list", "entity": "f"}, {"name": "add_e", "kind": "create", "entity": "e"},
           {"name": "add_f", "kind": "create", "entity": "f"}, {"name": "close_e", "kind": "update", "entity": "e"}]
    pages = {"es": [{"id": "b1", "api": "add_e"}], "mixed": [{"id": "b2", "api": "add_e"}, {"id": "b3", "api": "add_f"}], "plain": []}
    (asked,) = declaration_problems({"api": api, "pages": pages})
    assert "['list_e', 'page:es']" in asked and "puts_back_into" in asked
    assert "'page:mixed'" in declaration_problems({"api": api, "pages": pages, "page_views": {"mixed": "e"}})[0]
    api[-1]["takes_out_of"] = ["page:es", "page:mixed"]
    (refused,) = declaration_problems({"api": api, "pages": pages})
    assert "page:mixed" in refused and "interfaces.page_views says what a page shows" in refused
    api[-1].update(takes_out_of=["page:es"], puts_back_into="list_e")
    assert "puts_back_into is a list" in declaration_problems({"api": api, "pages": pages})[0]


@pytest.mark.parametrize("odd", [{"api": [{"name": "l", "kind": "list", "entity": ["e"]}, {"name": "x", "kind": "update", "entity": ["e"], "takes_out_of": ["l"]}]},
                                 {"api": [], "page_views": ["p"]}, {"api": [{"name": ["x"], "kind": "list"}], "pages": ["p"]},
                                 {"api": [{"name": "x", "kind": "update", "entity": "e", "takes_out_of": []}], "pages": {"p": [{"api": ["x"]}, 7]}}])
def test_an_interface_of_another_form_raises_nothing(odd):
    assert all(isinstance(x, str) for x in [*declaration_problems(odd), *views_in_words(odd)])


def test_an_id_is_the_same_as_a_number_and_as_text():
    """V-ZE-04: a service with integer ids answers a read with 1; the lists hand its ids over as text."""
    model = J.ShadowModel([{"name": "list_e", "kind": "list", "entity": "e"}, {"name": "get_e", "kind": "get", "entity": "e", "required": ["id"]}])
    model.state["e"] = {"1": {"amount": 5}}

    def do(answer):
        return lambda a: {"code": 200, "items": ["1"], "records": {"1": {"amount": 5}}} if a.get("name") == "list_e" else \
            {"code": 200, "record": answer} if a.get("name") == "get_e" else {"status": "PASS", "rows": ["1"]}
    assert model.diff(do({"id": 1, "amount": 5}), "e") == [] == model.diff(do({"id": "1", "amount": 5}), "e")
    assert [d[0] for d in model.diff(do({"id": 2, "amount": 5}), "e")] == ["get_e"]


def test_a_record_that_a_check_made_and_deleted_by_an_unknown_address_is_not_expected():
    """V-RE-02: the delete is no operation that the interface names, so only the store can say that the record is gone on purpose."""
    ops = [{"name": "add_note", "kind": "create", "entity": "note"}, {"name": "list_notes", "kind": "list", "entity": "note"}]
    rows: dict = {}

    def act(a):
        if a.get("name") == "add_note":
            rows[f"n{len(rows) + 1}"] = {"text": a["body"]["text"]}
            return {"code": 200, "id": f"n{len(rows)}"}
        if a.get("method") == "DELETE":
            rows.pop("n1")
            return {"code": 204}
        return {"code": 200, "records": copy.deepcopy(rows), "rows": list(rows), "items": list(rows)}
    m = {"interfaces": {"api": ops}, "checks": [{"id": "C", "actions": []}]}
    model, sent = J.ShadowModel(ops), []
    f = J.watched(act, m, model, sent)
    for a in ({"op": "api", "name": "add_note", "body": {"text": "a"}}, {"op": "api", "name": "add_note", "body": {"text": "b"}},
              {"op": "api", "method": "DELETE", "path": "/n/1"}):
        f(a)
    model.adopt({"note": {}}, model.snapshot(act), {"create", None})
    model.hear(m, sent, act)
    assert model.state["note"] == {"n2": {"text": "b"}}
