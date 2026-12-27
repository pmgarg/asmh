"""V-SAA-01, V-SAA-02 (round 4 of the internal review): a correct test that checks inside a loop of attempts, a ``match``, a ``partial`` or an
object that is called was refused, and a comparison that does not compare the value (its keys, its type, its length, 10 % beside it, ``zip``
without a length, the answer compared with itself) counted as asserting it. tests/dev/data/asserted_values_round4.json holds ordinary bodies of
six criteria; each was run against a correct server and against wrong ones, and ``accept`` says that it passes only on the correct one.

Known limit, not in the file: which case of a table belongs to which request is not followed (a value computed so that it only looks right)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.verify.service import declared_tests, expected_test_ids
from tests.dev.test_ir2_vpb01_what_a_test_asserts import checks

DATA = json.loads((Path(__file__).with_name("data") / "asserted_values_round4.json").read_text())
CASES = {c["what"]: c for c in DATA["cases"]}


def _refused(what):
    c = CASES[what]
    crit = DATA["criteria"][c["criterion"]]
    got = checks(crit["text"], crit["operation"], c["test"], head=DATA["head"])
    if c["criterion"] == "CLI":
        got.pop("operation", None)                                          # the helper builds an API design; the CLI's name is not the point
    return got


@pytest.mark.parametrize("what", CASES)
def test_a_body_is_taken_exactly_when_only_the_right_product_passes_it(what):
    refused = _refused(what)
    assert bool(refused) is not CASES[what]["accept"], refused


@pytest.mark.parametrize("what, said", [("conv: approx slightly wide 5 percent", "a tolerance of 10.6 lets a wrong value pass"),
                                        ("list: zip without length", "assert the length too"),
                                        ("list: sorted by test", "hides the order the criterion states"),
                                        ("new: payload updated from answer", "taken from the answer itself"),
                                        ("conv: retry gives up silently", "let the last attempt raise it"),
                                        ("del: another id", "GET /notes/<id> answers 404")])
def test_the_refusal_says_what_to_write_differently(what, said):
    assert said in _refused(what)["values"]


def test_a_unittest_class_is_a_test_whatever_its_name():
    """pytest collects it, so its results must be the ones the controller waits for."""
    source = "import unittest\nclass Convert(unittest.TestCase):\n    def test_a(self): pass\nclass More(Convert):\n    def test_b(self): pass\n" \
             "class Other:\n    def test_c(self): pass\nclass TestX:\n    def test_d(self): pass\ndef test_e(): pass\n"
    assert declared_tests(source) == 4
    assert expected_test_ids("tests.t", source) == {("tests.t.Convert", "test_a"), ("tests.t.More", "test_b"), ("tests.t.TestX", "test_d"), ("tests.t", "test_e")}
