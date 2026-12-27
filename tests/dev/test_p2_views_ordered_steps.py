"""V-XDD-01: a step that is allowed only after another one (pay after approve, tag after close) is tried where the product allows it, so a right
product passes; one that loses the record at that step still fails; one that never allows it is undecided and says what would decide it."""
from __future__ import annotations

import pytest

from tests.dev.test_p2_internal_review_explore import sq  # noqa: F401
from tests.dev.test_p2_views_each_change import BOTH, REOPEN, judged


def after(*needed, never=()):
    """The step is allowed on a record that took the steps ``needed`` and none of ``never``."""
    return lambda done: set(needed) <= set(done) and not set(never) & set(done)


def once(name, *needed):
    return lambda done: set(needed) <= set(done) and name not in done


OUT, NONE = ([], "out"), ([], "none")
APPROVED = {"approve_expense": NONE, "pay_expense": NONE}
RIGHT = {
    "tag only when closed": ({"close_expense": OUT, "tag_expense": (["tag"], "none")}, {"tag_expense": after("close_expense")}),
    "pay after approve, which takes it out": ({"approve_expense": OUT, "pay_expense": NONE}, {"pay_expense": after("approve_expense")}),
    "the later name comes first": ({"zap_expense": OUT, "pay_expense": NONE}, {"pay_expense": after("zap_expense")}),
    "three in a row": ({**APPROVED, "ship_expense": OUT}, {"pay_expense": after("approve_expense"), "ship_expense": after("approve_expense", "pay_expense")}),
    "three in a row, names turned round": ({"c_expense": NONE, "b_expense": NONE, "a_expense": OUT},
                                           {"b_expense": after("c_expense"), "a_expense": after("c_expense", "b_expense")}),
    "each step once": ({**APPROVED, "ship_expense": OUT}, {"approve_expense": once("approve_expense"), "pay_expense": once("pay_expense", "approve_expense"),
                                                           "ship_expense": once("ship_expense", "pay_expense")}),
    "both of two": ({"pack_expense": NONE, "pay_expense": NONE, "ship_expense": NONE}, {"ship_expense": after("pack_expense", "pay_expense")}),
    "both of two, not when cancelled": ({"cancel_expense": OUT, "pack_expense": NONE, "pay_expense": NONE, "ship_expense": NONE}, {
        "cancel_expense": after(never=("cancel_expense", "ship_expense")), "pack_expense": after(never=("cancel_expense",)),
        "pay_expense": after(never=("cancel_expense",)), "ship_expense": after("pack_expense", "pay_expense", never=("cancel_expense",))}),
    "closed in between": ({"approve_expense": NONE, "close_expense": OUT, "pay_expense": NONE},
                          {"close_expense": after("approve_expense"), "pay_expense": after("approve_expense", never=("close_expense",))}),
    "reopen only when closed": ({"close_expense": OUT, "reopen_expense": ([], "in")}, {"reopen_expense": after("close_expense")}),
}


@pytest.mark.parametrize("ops,allowed", RIGHT.values(), ids=RIGHT)
def test_a_right_product_with_steps_in_an_order_passes(sq, monkeypatch, ops, allowed):  # noqa: F811
    says = {n: REOPEN if e == "in" else BOTH if e == "out" else [] for n, (_f, e) in ops.items()}
    s, found = judged(sq, monkeypatch, ops, says, allowed=allowed)
    assert s.verdict == "PASS", s.record["reasons"]
    assert found == [] and s.record["defect_tickets"] == []


@pytest.mark.parametrize("name,loser", [
    ("tag only when closed", "tag_expense"), ("pay after approve, which takes it out", "pay_expense"), ("the later name comes first", "pay_expense"),
    ("three in a row", "pay_expense"), ("three in a row, names turned round", "b_expense"), ("both of two, not when cancelled", "ship_expense"),
    ("closed in between", "pay_expense")])
def test_the_step_that_loses_the_record_there_is_found(sq, monkeypatch, name, loser):  # noqa: F811
    ops, allowed = RIGHT[name]
    says = {n: BOTH if e == "out" else [] for n, (_f, e) in ops.items()}
    s, found = judged(sq, monkeypatch, {**ops, loser: (ops[loser][0], "lost")}, says, allowed=allowed)
    assert s.verdict == "FAIL" and loser in {f["where"] for f in found if f["mandatory"]}, (s.verdict, s.record["reasons"])


def test_a_step_no_record_allows_is_undecided_and_says_what_would_decide_it(sq, monkeypatch):  # noqa: F811
    s, found = judged(sq, monkeypatch, APPROVED, {n: [] for n in APPROVED}, allowed={"pay_expense": lambda _done: False})
    (why,) = s.record["reasons"]
    assert s.verdict == "UNVERIFIABLE" and "the product refused ['pay_expense'] on every record" in why and "a mandatory journey" in why, why
    assert found == []


def test_the_value_a_declaration_names_is_one_the_product_takes(sq, monkeypatch):  # noqa: F811
    ops = {"set_status": (["status"], lambda b: "out" if b["status"] == "CLOSED" else "none")}
    says = {"set_status": [{"view": v, "when": {"status": ["CLOSED"]}} for v in BOTH]}
    s, _found = judged(sq, monkeypatch, ops, says, allowed={"set_status": lambda _done: True}, values={"status": ("OPEN", "CLOSED")})
    assert s.verdict == "PASS", s.record["reasons"]


def test_the_search_ends_and_takes_nothing_from_the_rest_of_the_exploration(sq, monkeypatch):  # noqa: F811
    ops = {f"s{i}_expense": NONE for i in range(9)}
    s, found = judged(sq, monkeypatch, ops, {n: [] for n in ops}, allowed={n: lambda _done: False for n in list(ops)[::2]})
    assert s.verdict == "UNVERIFIABLE" and found == [] and not [r for r in s.record["reasons"] if "budget exhausted" in r], s.record["reasons"]
