"""V-RE-02: a page or list that shows only some records on purpose (open expenses, overdue ones, an archive) fails no correct product, and a
view that loses records still fails a wrong one. The composed session of phase 2: lifecycle, journeys, the session's own exploration and the
exploration job on the same product, simulated (tests/dev/test_p2_internal_review_explore.session)."""
from __future__ import annotations

import copy

import pytest

from asmh.verify.partial_views import ShownSoFar, narrowed_lists
from tests.dev.test_p2_internal_review_explore import TPV, session, sq  # noqa: F401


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


def run(sq, monkeypatch, act, lists=("list_expenses",)):  # noqa: F811
    spec, m = expenses(lists=lists)
    return session(sq, monkeypatch, spec=spec, manifest=m, act=act)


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
def test_a_view_of_some_records_fails_no_correct_product(sq, monkeypatch, kw, lists):  # noqa: F811
    s = run(sq, monkeypatch, product(**kw), lists)
    assert s.verdict == "PASS", s.record["reasons"]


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
def test_a_view_that_loses_or_invents_records_still_fails(sq, monkeypatch, kw, lists):  # noqa: F811
    s = run(sq, monkeypatch, product(**kw), lists)
    assert s.verdict == "FAIL", (s.verdict, s.record["reasons"])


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
    s.change("e", "a")
    s.show("e", "v", ["old"])
    assert s.explains("e", "v", "a", True) and s.explains("e", "v", "older", False)       # it drops what is changed
    assert not s.explains("e", "v", "b", False)                                            # a new unchanged record is no such thing
    s.show("e", "archive", ["a"])
    assert s.explains("e", "archive", "b", False) and not s.explains("e", "archive", "b", True)
    s.show("e", "archive", ["a", "b"])
    assert not s.explains("e", "archive", "c", False)
