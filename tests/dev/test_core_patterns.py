"""asmh.core.patterns: a regular expression an agent wrote cannot hold the control plane (internal review, constraint checks and settings)."""
from __future__ import annotations

import time

import pytest

from asmh.core.api import ValidationError, patterns
from asmh.req.constraint_graph import CheckEvidence, checker_problems, run_checker
from asmh.verify.launch import value_problem

EVIL = r"^(a+)+$"
LONG = "a" * 60 + "!"


def rule(pattern, **more):
    return {"id": "c1", "check_kind": "RULE", "evidence_type": "COMMIT_MESSAGE",
            "checker": {"name": "commit_message", "params": {"pattern": pattern, **more}}}


@pytest.mark.parametrize("pattern,slow", [
    (EVIL, True), (r"(a|a)*b", True), (r"(?:foo|bar)+x", True), (r".*.*x", True), (r"(\w+)-\1+-\w+", True),
    (r"\bfoo\b", False), (r"^feat: .+", False), (r"(?:foo|bar)", False),
    (r"[a-z]{1,8}[0-9]+", True), (r"(?i)^(add|fix)(\(\w{1,20}\))?: \S", True), (r"^(a{0,20}){0,20}$", True), ("a?" * 24 + "b", True)])
def test_what_can_backtrack_is_told_from_the_pattern(pattern, slow):
    assert patterns.can_backtrack(pattern) is slow


def test_a_search_in_the_child_answers_as_one_here():
    texts = ["a b x", "q", "", "caf\u00e9 x", "a\nb x"]
    assert patterns.matches(r"^(\w+\s)+x", texts) == [True, False, False, True, True]
    assert patterns.matches(r"(a|b)+", ["ab", "abc"], whole=True) == [True, False]


def test_a_search_that_does_not_end_is_ended():
    t = time.monotonic()
    with pytest.raises(patterns.PatternTooSlow, match="repetition inside a repetition"):
        patterns.matches(EVIL, [LONG], seconds=1)
    assert time.monotonic() - t < 10


@pytest.mark.parametrize("pattern", [r"^(a{0,20}){0,20}$", "^" + "a?" * 40 + "a" * 40 + "$"])
def test_a_repetition_with_a_bound_is_ended_too(pattern):                # FR-01-2: "at most 20 times", twenty times over, is no small number
    t = time.monotonic()
    with pytest.raises(patterns.PatternTooSlow):
        patterns.matches(pattern, ["a" * 39 + "!"], seconds=1)
    assert time.monotonic() - t < 10


def test_one_repetition_over_a_long_text_is_ended_too():
    t = time.monotonic()
    try:
        assert patterns.matches("a*b", ["a" * 200_000], seconds=1) == [False]
    except patterns.PatternTooSlow:
        pass
    assert time.monotonic() - t < 10


@pytest.mark.parametrize("pattern", ["(", "a{99999999999999999999}", "(" * 5000 + ")" * 5000])
def test_what_is_no_pattern_is_refused_and_raises_nothing_else(pattern):
    with pytest.raises(ValidationError, match="not a valid regular expression"):
        patterns.compiled(pattern)
    assert checker_problems(rule(pattern))


def test_a_constraint_that_cannot_be_searched_in_time_is_unknown_never_a_pass(monkeypatch):
    monkeypatch.setattr(patterns, "SECONDS", 1.0)
    out = run_checker(rule(EVIL), CheckEvidence(commit_message=LONG))
    assert out["verdict"] == "UNKNOWN" and "was not searched" in out["evidence"][0], out
    assert run_checker(rule(EVIL), CheckEvidence(commit_message="aaaa"))["verdict"] == "PASS"
    assert run_checker(rule("^b+$"), CheckEvidence(commit_message="aaaa"))["verdict"] == "FAIL"


def test_a_setting_whose_pattern_cannot_be_matched_in_time_is_a_problem():
    s = {"name": "X", "type": "string", "pattern": EVIL}
    assert value_problem(s, "aaa") is None and "does not match" in value_problem(s, "b") and "was not searched" in value_problem(s, LONG)
