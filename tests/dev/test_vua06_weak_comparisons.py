"""V-UA-06 (P2): a protected test that hides the difference before it compares: it sorts the rows itself, looks with a pattern that
matches anything, compares bool() of both sides, has an ``__eq__`` that says yes, or gives the value to another field of the
request. And the other direction: an honest test is not refused for a shape that is not read; its review is asked instead.
tests/dev/data/weak_comparison_cases.json: each body ran against a right and wrong products, which says what it is worth.

Trust anchors: the approved criterion (values, order, request) and the test's own text. The text is written by the test agent, so
"not read" is granted only to a method of the file that can fail the test, for values the file states, and never beside a
comparison known to be loose. ABSENT/EMPTY: a file without a check is refused. The human review of the test and the mutation runs
decide what stays open: it stands as a question in the analysis, which is part of the review packet. Where the review is a rule and no
person's (CR-0012), a question is a refusal (V-WA-01). ABSENT: an analysis without the list of its questions is refused too."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from asmh.evals.operator import _analysis_problem
from asmh.req.constraints import criterion_facets
from asmh.verify.test_analysis import analyse

DATA = json.loads((Path(__file__).with_name("data") / "weak_comparison_cases.json").read_text())


def analysis(criterion, operation, body, cli=False):
    return analysed(criterion, operation, body, cli)["checks"]


def analysed(criterion, operation, body, cli=False):
    f = criterion_facets(criterion)
    contract = {"trigger": {"kind": "CLI" if cli else "CALL", "ref": "IF-1"}, "assertions": []}
    ob = {"id": "TO-1", "tier": 2, "level": 2, "criteria": ["r.AC1"], "interfaces": ["IF-1"], "contract": contract}
    design = {"interfaces": [{"id": "IF-1", "kind": "CLI_COMMAND" if cli else "API_OPERATION", "signature": {"operation": operation, "command": operation}}]}
    return analyse({"mode": "BLACK_BOX", "criterion": "r.AC1", "interface": "IF-1", "contract": contract}, (DATA["head"] + body).encode(), ob, design,
                   criteria_texts={"r.AC1": criterion}, values=f["then_values"], polarity=(f["polarity"] or [None])[0])


def routed(whole):
    """The whole analysis for a design whose route is in order; the small design here has none."""
    checks = {k: c for k, c in whole["checks"].items() if k != "route"}
    return {**whole, "checks": checks, "ok": all(c["ok"] for c in checks.values() if c["ok"] is not None)}


def refused(checks, cli=False):
    return {k: c["detail"] for k, c in checks.items() if c["ok"] is False and k != "route" and not (cli and k == "operation")}


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda c: c["what"])
def test_a_comparison_is_taken_exactly_when_a_wrong_answer_fails_it(case):
    kind, cli = DATA["kinds"][case["kind"]], case["kind"] == "CLI"
    checks = analysis(kind["criterion"], kind["operation"], case["test"], cli)
    said, asked = refused(checks, cli), [c["detail"] for c in checks.values() if c["ok"] and c["detail"].startswith("not read, for the review")]
    if case.get("asks"):                                                    # not read: a person's question, whatever the test is worth
        assert not said and asked
    else:
        assert bool(said) is not case["accept"] and not asked, (said, asked)


@pytest.mark.parametrize("case", [c for c in DATA["cases"] if c["kind"] != "CLI"], ids=lambda c: c["what"])
def test_the_rule_grants_no_test_that_leaves_a_question(case):
    """V-WA-01: E05 and E07 have the rule and no person for this review. A weak test is refused either way; an honest one that is not
    read goes back with the way to write it."""
    kind = DATA["kinds"][case["kind"]]
    whole = routed(analysed(kind["criterion"], kind["operation"], case["test"]))
    why = _analysis_problem(whole)
    assert (why == "") is (case["accept"] and not case.get("asks")), why
    if case.get("asks"):
        assert "assert answer == value" in why and "not read" in why


def test_the_author_writes_it_directly_and_the_rule_grants_it():
    direct = COLLECTS.split("def test_c")[0] + "def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert s == 200\n    assert b['f'] == 212.0\n"
    for body, granted in ((COLLECTS, False), (direct, True)):
        whole = routed(analysed(CONV["criterion"], CONV["operation"], body))
        assert whole["ok"] and bool(whole["review"]) is not granted
        assert (_analysis_problem(whole) == "") is granted


@pytest.mark.parametrize("review", [None, "", "none", 0, {}])
def test_an_analysis_that_does_not_say_whether_it_asks_is_not_granted(review):
    whole = {**analysed(CONV["criterion"], CONV["operation"], COLLECTS), "ok": True, "review": review}
    assert "does not say" in _analysis_problem(whole)
    whole.pop("review")
    assert "does not say" in _analysis_problem(whole)


@pytest.mark.parametrize("case", DATA["requests"], ids=lambda c: c["what"])
def test_the_value_belongs_to_the_field_the_criterion_names(case):
    said = refused(analysis(case["criterion"], "POST /entries", case["test"]))
    assert bool(said) is not case["accept"], said


CONV = DATA["kinds"]["CONV"]
COLLECTS = """
class Checks:
    def __init__(self): self.bad = []
    def same(self, a, b):
        if a != b: self.bad.append((a, b))
    def verify(self): assert not self.bad, self.bad
def test_c():
    s, b = _call('GET', '/convert?c=100')
    c = Checks()
    c.same(s, 200)
    c.same(b['f'], 212.0)
    c.verify()
"""


def test_what_is_not_read_is_a_question_for_the_review():
    said = analysis(CONV["criterion"], CONV["operation"], COLLECTS)["values"]
    assert said["ok"] and said["detail"].startswith("not read, for the review of the test: Checks.verify() in line") and "212.0" in said["detail"]


@pytest.mark.parametrize("change", [
    ("212.0", "213.0"),                                                     # a value the file does not state is not excused
    ("    c.verify()\n", ""),                                                # nothing that can fail the test
    ("assert not self.bad, self.bad", "print(self.bad)"),
    ("    c.verify()\n", "    c.verify()\n    assert bool(b['f']) == bool(212.0)\n")])     # beside a comparison known to be loose
def test_the_question_excuses_nothing_else(change):
    assert "values" in refused(analysis(CONV["criterion"], CONV["operation"], COLLECTS.replace(*change)))


@pytest.mark.parametrize("pattern", ["(a|a)*" * 20 + "212", "((a?){9}){9}212", "(212" + ".*" * 40, "212" + "|212" * 400])
def test_a_pattern_of_the_test_is_not_tried_for_long(pattern):
    t = time.monotonic()
    analysis(CONV["criterion"], CONV["operation"], f"def test_c():\n    s, b = _call('GET', '/convert?c=100')\n    assert re.search({pattern!r}, str(b))\n")
    assert time.monotonic() - t < 5
