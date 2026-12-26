"""Internal review P2C-02 (FR-AC-12): the schema comparison answers in bounded time and memory, and answers as before where it can.

Trusts nothing about the schemas: they come from an agent's design. What is not decided within the bounds is UNKNOWN, which holds
the change for a person; it is never COMPATIBLE for that reason. Before the fix the first two groups hung or raised MemoryError."""
import re
import time

import pytest

from asmh.sched.schema_compat import MATCH_BUDGET, MAX_CANDIDATE, _candidates, _match_cost, _size, compare

EMAIL = r"^[a-z0-9]+([.-]?[a-z0-9]+)*@[a-z0-9]+([.-]?[a-z0-9]+)*$"
SLOW = [EMAIL, "^(a+)+$", "^(a|a)*$", "^((a+)+)+$", "a*a*a*a*a*b", "^(a*)*b", "^([a-z]+){9}[0-9]$", "(x+x+)+y",
        "^(a?){40}b$", "^(a|b|)(a?){30,}c$"]
HUGE = [{"type": "string", "maxLength": 2147483647}, {"type": "string", "minLength": 2 ** 53 - 1},
        {"type": "array", "minItems": 2147483647}, {"type": "array", "minItems": 900, "items": {"type": "string", "minLength": 60000}},
        {"type": "array", "minItems": 900, "items": {"type": "array", "minItems": 900}},
        {"type": "object", "properties": {k: {"type": "string", "minLength": 60000} for k in "abcd"}, "required": list("abcd")}]


def timed(old, new, direction="INPUT", limit=10.0):
    t0 = time.monotonic()
    got = compare(old, new, direction)
    assert time.monotonic() - t0 < limit
    return got


@pytest.mark.parametrize("pattern", SLOW)
def test_a_pattern_that_backtracks_without_end_is_never_run_on_a_long_text(pattern):
    old = {"type": "object", "properties": {"mail": {"type": "string", "pattern": pattern}}, "required": ["mail"]}
    assert timed(old, old) == ("COMPATIBLE", None)
    assert timed(old, {**old, "properties": {**old["properties"], "phone": {"type": "string"}}})[0] != "COMPATIBLE"
    assert timed({"type": "string"}, {"type": "string", "pattern": pattern})[0] != "COMPATIBLE"
    assert timed({"type": "string", "enum": ["a" * 300]}, {"type": "string", "pattern": pattern})[0] != "COMPATIBLE"
    assert timed({"type": "array", "minItems": 1000, "items": {"type": "string"}},
                 {"type": "array", "items": {"type": "string", "pattern": pattern}})[0] != "COMPATIBLE"


@pytest.mark.parametrize("schema", HUGE)
def test_a_declared_size_is_not_built(schema):
    assert timed(schema, schema) == ("COMPATIBLE", None)
    for old, new in ((schema, {"type": schema["type"]}), ({"type": schema["type"]}, schema)):
        for direction in ("INPUT", "OUTPUT"):
            timed(old, new, direction)
    assert all(_size(c) <= MAX_CANDIDATE + 2 for c in _candidates(schema))


def test_ordinary_changes_are_still_decided():
    word = {"type": "string", "pattern": "^[a-z]+@[a-z]+$"}
    assert compare({"type": "string"}, word) == ("BREAKING", "")
    assert compare(word, {"type": "string"}) == ("COMPATIBLE", None)
    assert compare({"type": "string", "enum": ["a@b", "c@d"]}, word) == ("COMPATIBLE", None)
    assert compare({"type": "string", "enum": ["a@b", "7"]}, word) == ("BREAKING", "7")
    assert compare({"type": "string", "maxLength": 2147483647}, {"type": "string", "maxLength": 255})[0] == "BREAKING"
    assert compare({"type": "string", "maxLength": 255}, {"type": "string", "maxLength": 2147483647}) == ("COMPATIBLE", None)
    phone = {"type": "object", "properties": {"mail": {"type": "string", "pattern": EMAIL}}, "required": ["mail"],
             "additionalProperties": False}
    wider = {**phone, "properties": {**phone["properties"], "phone": {"type": "string"}}}
    assert compare(phone, wider) == ("COMPATIBLE", None)
    assert compare(wider, {**phone, "required": ["mail", "x"]})[0] != "COMPATIBLE"
    assert compare({"type": "string", "enum": ["ann.lee@example.com"]}, {"type": "string", "pattern": EMAIL})[0] in ("COMPATIBLE", "UNKNOWN")


def test_the_cost_is_an_upper_bound_of_what_the_matcher_does():
    """Whatever the budget admits really is quick, for patterns in the same shapes at every length up to its limit."""
    for pattern in SLOW + ["^[a-z]+@[a-z]+$", "[a-z]+[0-9]+", "^([0-9]{1,3}[.]){3}[0-9]{1,3}$", "^(GET|POST)$"]:
        for n in range(0, 400, 7):
            if _match_cost(pattern, n) <= MATCH_BUDGET:
                t0 = time.monotonic()
                re.search(pattern, "a" * n)
                assert time.monotonic() - t0 < 1.0, (pattern, n)
