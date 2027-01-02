"""V-RE-02: a page or list that shows only some records on purpose (open expenses, overdue ones, an archive) fails no correct product, and a
view that loses records still fails a wrong one. The lifecycle, journeys and exploration of a product session on the simulated product."""
from __future__ import annotations

import copy

import pytest

from asmh.verify import journeys as J
from asmh.verify.partial_views import ShownSoFar, narrowed_lists, plain_lists
from tests.dev import test_product_validation as TPV


def expenses(pages=None, lists=("list_expenses",)):
    """(product, manifest) with an operation that settles an expense, more lists and a page of expenses."""
    spec, m = copy.deepcopy(TPV.RPV.SAMPLE_PRODUCT), copy.deepcopy(TPV.SIM_MANIFEST)
    for x in (spec, m):
        api = x["interfaces"]["api"]
        api.append({"name": "settle_expense", "kind": "update", "entity": "expense", "required": ["id"]})
        api += [{"name": n, "kind": "list", "entity": "expense"} for n in lists if n != "list_expenses"]
    m["interfaces"]["page_views"] = {"expenses": "expense"}
    return spec, m


def product(page=None, lists=None, settle=None):
    """The product: ``page`` and ``lists[name]`` choose which records a view shows from (all ids, settled ids); ``settle`` may lose one."""
    def act(do):
        settled, lost = set(), set()

        def rows():
            return [i for i in do({"op": "db", "entity": "expense"}).get("rows", []) if i not in lost]

        def f(a):
            name = a.get("name") if a.get("op") == "api" else None
            if name == "settle_expense":
                i = (a.get("body") or {}).get("id")
                if i not in rows():
                    return {"code": 404}
                settled.add(i)
                if settle == "loses":
                    lost.add(i)
                return {"code": 200, "id": i}
            if name in (lists or {}):
                got = do({"op": "api", "name": "list_expenses"})
                keep = lists[name](rows(), settled)
                return {"code": 200, "items": keep, "records": {i: (got.get("records") or {}).get(i, {"id": i}) for i in keep}}
            r = do(a)
            if a.get("op") == "db" and lost:
                r = dict(r, rows=rows(), records={k: v for k, v in (r.get("records") or {}).items() if k not in lost})
            if name == "list_expenses" and lost:
                r = dict(r, items=[i for i in r["items"] if i not in lost], records={k: v for k, v in r["records"].items() if k not in lost})
            if a.get("op") == "page" and r.get("status") == "PASS":
                r = dict(r, rows=(page or (lambda ids, _s: ids))(rows(), settled))
            return r
        return f
    return act


def run(act, lists=("list_expenses",)):
    spec, m = expenses(lists=lists)
    obs = J.validate(m, act(TPV.RPV.SimProduct(spec, set(), packaged=True).act))
    return J.derive_product_verdict(obs, m)


def opened(ids, settled):
    return [i for i in ids if i not in settled]


def closed(ids, settled):
    return [i for i in ids if i in settled]


# ------------------------------------------------------------------------------------------------ correct products
@pytest.mark.parametrize("kw,lists", [
    ({"page": opened}, ("list_expenses",)),
    ({"page": closed}, ("list_expenses",)),
    ({"lists": {"list_expenses": opened}}, ("list_expenses",)),
    ({"page": opened, "lists": {"list_expenses": opened}}, ("list_expenses",)),
    ({"lists": {"list_overdue_expenses": lambda ids, s: []}}, ("list_expenses", "list_overdue_expenses")),
    ({"lists": {"listOpenExpenses": opened, "listSettledExpenses": closed}}, ("list_expenses", "listOpenExpenses", "listSettledExpenses")),
], ids=["open page", "archive page", "open list", "open page and list", "overdue list", "open and settled lists"])
def test_a_view_of_some_records_fails_no_correct_product(kw, lists):
    s = run(product(**kw), lists)
    assert s["verdict"] == "PASS", s["reasons"]


# ------------------------------------------------------------------------------------------------ wrong products
@pytest.mark.parametrize("kw,lists", [
    ({"page": lambda ids, s: []}, ("list_expenses",)),
    ({"page": lambda ids, s: ids[:-1]}, ("list_expenses",)),
    ({"page": lambda ids, s: ids[1:]}, ("list_expenses",)),
    ({"page": lambda ids, s: opened(ids, s)[:-1]}, ("list_expenses",)),
    ({"page": lambda ids, s: [*opened(ids, s), "expense-999"]}, ("list_expenses",)),
    ({"lists": {"list_expenses": lambda ids, s: ids[:-1]}}, ("list_expenses",)),
    ({"lists": {"list_overdue_expenses": lambda ids, s: ["expense-999"]}}, ("list_expenses", "list_overdue_expenses")),
    ({"settle": "loses"}, ("list_expenses",)),
], ids=["empty page", "new record hidden", "first record hidden", "open page hides the new one", "open page invents one", "list hides the new one",
        "overdue list invents one", "settling loses it"])
def test_a_view_that_loses_or_invents_records_still_fails(kw, lists):
    s = run(product(**kw), lists)
    assert s["verdict"] == "FAIL", (s["verdict"], s["reasons"])


# ------------------------------------------------------------------------------------------------ the journeys and checks of QA close a record
def closing(by, own, **kw):
    """The verdict when a journey or a check of QA settles a record: one that it made itself, or one that was there before."""
    spec, m = expenses()
    steps = [("create_expense", {"amount": 5, "payer": "bo"})] * own + [("settle_expense", {"id": "expense-2" if own else "expense-1"})]
    if by == "journey":
        m["journeys"] = [*m["journeys"], {"id": "J-X", "criteria": m["journeys"][0]["criteria"], "mandatory": True,
                                          "steps": [*({"do": "api", "op": n, "body": b} for n, b in steps), {"do": "restart"}]}]
    else:
        m["profile"]["oracles"].append("EXPECTED_OUTPUT")
        m["checks"] = [{"id": "C-X", "criteria": m["journeys"][0]["criteria"], "channel": "API",
                        "actions": [{"op": "api", "name": n, "body": b} for n, b in steps],
                        "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}]
    obs = J.validate(m, product(**kw)(TPV.RPV.SimProduct(spec, set(), packaged=True).act))
    assert [x["verdict"] for x in (*obs["journeys"], *obs["checks"]) if x["id"] in ("J-X", "C-X")] == ["PASS"]
    return J.derive_product_verdict(obs, m)


QA = pytest.mark.parametrize("by,own", [("journey", True), ("journey", False), ("check", True), ("check", False)])


@QA
@pytest.mark.parametrize("kw", [{"lists": {"list_expenses": opened}}, {"page": opened}, {"page": opened, "lists": {"list_expenses": opened}}, {"page": closed}, {}],
                         ids=["open list", "open page", "both", "archive page", "all records"])
def test_a_record_that_qa_closed_may_leave_the_views_of_open_ones(by, own, kw):
    """The product was right and failed with STATE_LOST_ON_RESTART: nobody had looked at the views before QA changed the record."""
    s = closing(by, own, **kw)
    assert s["verdict"] == "PASS", s["reasons"]


@QA
@pytest.mark.parametrize("kw", [{"settle": "loses"}, {"lists": {"list_expenses": lambda ids, s: opened(ids, s)[:-1]}}, {"page": lambda ids, s: []}],
                         ids=["settling loses it", "open list hides another one", "empty page"])
def test_a_record_that_qa_closed_and_the_product_lost_is_still_a_fault(by, own, kw):
    s = closing(by, own, **kw)
    assert s["verdict"] == "FAIL", (s["verdict"], s["reasons"])


# ------------------------------------------------------------------------------------------------ an edit is no reason to leave a record out
def edited(page=(), lists=(), settle=False):
    """A product with ``edit_expense`` (an amount): the page and the lists named here drop a record once it was edited (``page``/``lists``
    hold "edited") or settled ("settled")."""
    def act(do):
        values, gone = {}, {"edited": set(), "settled": set()}

        def rows():
            return do({"op": "db", "entity": "expense"}).get("rows", [])

        def left(which):
            return set().union(*(gone[w] for w in which)) if which else set()

        def f(a):
            name, body = a.get("name") if a.get("op") == "api" else None, a.get("body") or {}
            if name in ("edit_expense", "settle_expense"):
                if body.get("id") not in rows():
                    return {"code": 404}
                if name == "edit_expense":
                    if body.get("amount") in (None, ""):
                        return {"code": 400}
                    values.setdefault(body["id"], {})["amount"] = body["amount"]
                gone["edited" if name == "edit_expense" else "settled"].add(body["id"])
                return {"code": 200, "id": body["id"]}
            r = copy.deepcopy(do({**a, "name": "list_expenses"} if name in lists else a))
            for i, v in values.items():
                if i in (r.get("records") or {}):
                    r["records"][i].update(v)
            if name in lists:
                r["items"] = [i for i in r["items"] if i not in left(lists[name])]
                r["records"] = {i: v for i, v in r["records"].items() if i in r["items"]}
            if a.get("op") == "page" and r.get("status") == "PASS":
                r["rows"] = [i for i in rows() if i not in left(page)]
            return r
        return f
    return act


def run_edited(names, **kw):
    spec, m = expenses(lists=names)
    for x in (spec, m):
        x["interfaces"]["api"].append({"name": "edit_expense", "kind": "update", "entity": "expense", "required": ["id", "amount"]})
    obs = J.validate(m, edited(**kw)(TPV.RPV.SimProduct(spec, set(), packaged=True).act))
    return J.derive_product_verdict(obs, m)


@pytest.mark.parametrize("names,kw", [
    (("list_expenses",), {}),
    (("list_expenses",), {"page": ("edited",)}),                                            # a page of unreviewed ones: the list shows it
    (("list_expenses",), {"page": ("settled",)}),                                           # edited, shown, and then settled
    (("list_expenses", "list_open_expenses"), {"lists": {"list_open_expenses": ("edited", "settled")}, "page": ("edited",)}),
], ids=["all shown", "page of unedited ones", "edited and then settled", "list of open ones"])
def test_a_view_may_drop_an_edited_record_that_another_one_shows(names, kw):
    s = run_edited(names, **kw)
    assert s["verdict"] == "PASS", s["reasons"]


@pytest.mark.parametrize("names,kw", [
    (("list_expenses",), {"lists": {"list_expenses": ("edited",)}, "page": ("edited",)}),   # V-TB-01: nobody shows it any more
    (("list_expenses",), {"lists": {"list_expenses": ("edited",)}}),                        # a plain list shows every record
], ids=["list and page lose it", "the plain list loses it"])
def test_a_product_that_loses_every_edited_record_from_view_fails(names, kw):
    s = run_edited(names, **kw)
    assert s["verdict"] == "FAIL", (s["verdict"], s["reasons"])


# ------------------------------------------------------------------------------------------------ the rule
def op(name, entity="expense", kind="list"):
    return {"name": name, "entity": entity, "kind": kind}


@pytest.mark.parametrize("ops,want", [
    ([op("list_expenses"), op("list_overdue_expenses")], {"list_overdue_expenses"}),
    ([op("getExpenses"), op("getOpenExpenses")], {"getOpenExpenses"}),
    ([op("list_costs")], set()),                                            # one list, whatever its name, shows everything
    ([op("list_costs"), op("list_spendings")], set()),                      # neither says more than the other
    ([op("list_open_expenses"), op("list_settled_expenses")], set()),
    ([op("list_expenses"), op("list_overdue_bills", "bill")], set()),
    ([op("list_companies", "company"), op("list_active_companies", "company")], {"list_active_companies"}),
    ([op("list_expenses"), op("get_overdue_expense", kind="get")], set()),
])
def test_a_list_is_narrowed_only_beside_a_plainer_list_of_the_same_entity(ops, want):
    assert narrowed_lists(ops) == want


def test_what_explains_a_record_that_is_left_out():
    s = ShownSoFar()
    for r in ("a", "b"):
        s.make("e", r)
    s.show("e", "v", ["old", "a"])
    assert not s.explains("e", "v", "b", False) and not s.explains("e", "v", "older", False)
    s.change("e", "a", {"id": "a"})
    s.show("e", "v", ["old"])
    assert s.explains("e", "v", "a", True) and s.explains("e", "v", "older", False)       # it drops what is changed
    assert not s.explains("e", "v", "b", False)                                            # a new unchanged record is no such thing
    s.show("e", "archive", ["a"])
    assert s.explains("e", "archive", "b", False) and not s.explains("e", "archive", "b", True)
    s.show("e", "archive", ["a", "b"])
    assert not s.explains("e", "archive", "c", False)


def test_only_a_change_without_values_or_another_view_explains_a_record_that_disappears():
    def shown(body, plain=()):
        s = ShownSoFar([{"name": "make_e", "kind": "create", "entity": "e", "required": ["amount", "note"]}])
        s.plain = set(plain)
        s.make("e", "a")
        for v in ("list_e", "page:e"):
            s.show("e", v, ["a"])
        s.change("e", "a", body)
        s.show("e", "page:e", [])
        return s
    s = shown({"id": "a", "amount": 3})
    assert not s.left("e", "page:e", "a") and not s.explains("e", "page:e", "a", True)      # no view showed it since
    assert s.left("e", "page:e", "a", True) and not s.left("e", "page:e", "a", False)       # the caller knows what the others show
    s.show("e", "db", ["a"])
    assert not s.left("e", "page:e", "a")                                                   # the store is no view
    s.hold("e", "get_e", ["a"])
    assert s.left("e", "page:e", "a")
    s.change("e", "a", {"id": "a", "amount": 4})
    assert s.left("e", "page:e", "a")                                                       # it was shown after the page dropped it
    s = shown({"id": "a", "amount": 3}, plain=["page:e"])
    s.show("e", "list_e", ["a"])
    assert not s.left("e", "page:e", "a")                                                   # a plain list shows every record
    assert shown({"id": "a"}, plain=["page:e"]).left("e", "page:e", "a") and shown(None).left("e", "page:e", "a")
    s = shown({"id": "a", "amount": 3})
    assert not s.explains("e", "page:e", "older", False)                                    # that it lost one explains no other


@pytest.mark.parametrize("made,name,body,explained", [
    (["amount", "note"], "close_e", {"id": "a", "reason": "x"}, True), (["amount"], "update_e", {"id": "a", "amount": 1, "status": "x"}, True),
    (["amount", "isActive"], "setActive", {"id": "a", "isActive": 0}, True), (["amount"], "close_e", {"id": "a", "amount": 1, "reason": "x"}, False),
    (["statement"], "edit_e", {"id": "a", "statement": "x"}, False), (["amount"], "renameE", {"id": "a", "title": "x"}, False),
    (["amount"], None, {"id": "a", "reason": "x"}, False)],
    ids=["a reason", "a state", "a state it is made with", "an edit with a reason", "a word that only begins so", "a rename", "nobody knows what changed it"])
def test_a_plain_list_may_drop_a_record_whose_state_changed_and_no_edited_one(made, name, body, explained):
    """V-VA-03: closing takes a reason, and the list shows the open ones."""
    s = ShownSoFar([op("list_e", "e"), {"name": "make", "entity": "e", "kind": "create", "required": made}])
    s.make("e", "a")
    s.show("e", "list_e", ["a"])
    s.change("e", "a", body, name)
    assert s.left("e", "list_e", "a") is explained


def test_a_plain_list_is_named_after_its_entity_alone():
    ops = [op("list_expenses"), op("getAllExpenses"), op("list_open_expenses"), op("list_costs"), op("get_expense", kind="get"), op("list_companies", "company")]
    assert plain_lists(ops) == {"list_expenses", "getAllExpenses", "list_companies"}
