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
    assert "a NEW journey with \"mandatory\": false" in why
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


STATES = ("PAID", "SENT", "DONE")


def _stepwise(sq, monkeypatch, effect, journeys, **kw):  # noqa: F811
    """One operation takes the expense from state to state, each only after the one before (V-RBB-02); DONE is declared to leave the lists."""
    says = {"set_status": [{"view": v, "when": {"status": ["DONE"]}} for v in BOTH]}
    example = [{"id": "J-EX", "mandatory": False, "steps": [
        {"do": "api", "op": "set_status", "body": {"id": "nobody knows it", "status": v}} for v in journeys]}] if journeys else []
    return judged(sq, monkeypatch, {"set_status": (["status"], lambda b: effect.get(b["status"], "none"))}, says, chain={"status": STATES}, journeys=example, **kw)


def test_an_operation_that_sets_one_state_after_the_other_passes_with_its_values_as_examples(sq, monkeypatch):  # noqa: F811
    s, found = _stepwise(sq, monkeypatch, {"DONE": "out"}, ["PAID", "SENT"])
    assert s.verdict == "PASS" and found == [], s.record["reasons"]


@pytest.mark.parametrize("loses", STATES)
def test_the_state_that_loses_the_record_is_found_whichever_it_is(sq, monkeypatch, loses):  # noqa: F811
    s, found = _stepwise(sq, monkeypatch, {"DONE": "out", loses: "lost"}, ["PAID", "SENT"])
    assert s.verdict == "FAIL" and "set_status" in {f["where"] for f in found if f["mandatory"]}, (s.verdict, s.record["reasons"])


def test_without_its_values_the_message_says_what_is_enough(sq, monkeypatch):  # noqa: F811
    s, found = _stepwise(sq, monkeypatch, {"DONE": "out"}, [])
    (why,) = s.record["reasons"]
    assert s.verdict == "UNVERIFIABLE" and found == [] and "uses the operation with each of them is enough" in why, why


# ------------------------------------------------------------------------------------------- each value is tried, or the reasons name it (V-OBB-01)
def _status(sq, monkeypatch, effect, values, allows, examples=None, when=("DONE",)):  # noqa: F811
    """One operation ``set_status``; ``allows(status, the values set so far)`` says whether the product takes it now."""
    says = {"set_status": [{"view": v, "when": {"status": list(when)}} for v in BOTH]}
    steps = [{"do": "api", "op": "set_status", "body": {"id": "nobody knows it", "status": v}} for v in (values if examples is None else examples)]
    return judged(sq, monkeypatch, {"set_status": (["status"], lambda b: effect.get(b["status"], "in"))}, says,
                  journeys=[{"id": "J-EX", "mandatory": False, "steps": steps}],
                  follows=lambda body, before: allows(body["status"], [b["status"] for b in before]))


ROW = [f"S{i}" for i in range(1, 9)] + ["DONE"]
BRANCHES = {"OK": [None], "NO": [None], "DONE": ["OK", "NO"]}
DEEP = {"A": [None], "B": ["A"], "C": ["A"], "DONE": ["B", "C"]}
AFTER = {
    "nine in a row": (ROW, lambda v, done: v in ROW and len(done) == ROW.index(v)),
    "two branches": (list(BRANCHES), lambda v, done: (done or [None])[-1] in BRANCHES.get(v, ())),
    "a branch further on": (list(DEEP), lambda v, done: (done or [None])[-1] in DEEP.get(v, ())),
    "any text": (["PAID", "DONE"], lambda v, _done: bool(v)),
}


@pytest.mark.parametrize("values,allows", AFTER.values(), ids=AFTER)
def test_a_right_product_passes_however_its_values_follow_each_other(sq, monkeypatch, values, allows):  # noqa: F811
    s, found = _status(sq, monkeypatch, {"DONE": "out"}, values, allows)
    assert s.verdict == "PASS" and found == [], s.record["reasons"]


@pytest.mark.parametrize("name,loses", [("nine in a row", "S8"), ("two branches", "NO"), ("two branches", "OK"), ("a branch further on", "C"),
                                        ("a branch further on", "B"), ("any text", "DONE"), ("any text", "PAID")])
def test_the_value_that_loses_the_record_is_found_on_whichever_branch(sq, monkeypatch, name, loses):  # noqa: F811
    s, found = _status(sq, monkeypatch, {"DONE": "out", loses: "lost"}, *AFTER[name])
    assert s.verdict == "FAIL" and "set_status" in {f["where"] for f in found if f["mandatory"]}, (s.verdict, s.record["reasons"])


def test_a_value_the_product_takes_nowhere_is_named(sq, monkeypatch):  # noqa: F811
    s, found = _status(sq, monkeypatch, {"DONE": "out"}, ["PAID", "GONE", "DONE"], lambda v, _done: v in ("PAID", "DONE"))
    (why,) = s.record["reasons"]
    assert s.verdict == "UNVERIFIABLE" and found == [] and '{"status": "GONE"}' in why and "PAID" not in why and "a mandatory journey" in why, why


def test_a_value_behind_one_the_manifest_does_not_name_says_what_is_enough(sq, monkeypatch):  # noqa: F811
    """paid, sent, done in a row, and nobody named "sent"; with it named the same product passes (the test above)."""
    s, found = _stepwise(sq, monkeypatch, {"DONE": "out"}, ["PAID"])
    (why,) = s.record["reasons"]
    assert s.verdict == "UNVERIFIABLE" and found == [] and '{"status": "DONE"}' in why and "uses the operation with each of those is enough" in why, why


@pytest.mark.parametrize("sets", [[{"state": "done"}], [{"state": s} for s in ("packed", "sent", "delivered", "done")],
                                  [{"status": f"WAITING_FOR_DELIVERY_{n}", "reason": "r" * 300} for n in range(5)]], ids=["one", "four", "long"])
def test_the_reason_names_the_value_and_the_way_on_before_any_reader_cuts_it(sets):
    """V-QBC-03: readers keep 300, 500 or 600 characters of a reason."""
    from asmh.verify.journeys import derive_product_verdict
    (why,) = [r for r in derive_product_verdict({"untried_values": {"set_order_status": sets}, "exploration": {"completed": True}}, {})["reasons"]
              if "write verification" in r]
    field, value = next(iter(sets[0].items()))
    assert "set_order_status" in why[:300] and f'{field}="{value}"' in why[:300] and 'a NEW journey, "mandatory": false' in why[:300]
    assert "an old journey cannot be changed" in why[:500] and len(why) < 1500
    assert all(f'{f}="{str(v)[:30]}' in why for s in sets for f, v in list(s.items())[:1])


def test_the_reason_shows_only_the_values_the_manifest_names():
    from asmh.verify.journeys import Explorer, values_key
    ex = object.__new__(Explorer)
    ex.named, ex.M = {}, type("M", (), {"shown": type("S", (), {"declared": {"set_x": [("list_x", {"state": ["done"]})]}, "returns": {}})})
    made_up, named = ex._values("set_x", ["id", "state", "note", "reason"], {})
    assert set(named) == {"state", "note", "reason"} and ex.named["set_x", values_key(named)] == {"state": "done"}
    assert ex.named["set_x", values_key(made_up)] == made_up
