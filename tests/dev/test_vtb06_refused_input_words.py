"""V-TB-06 (internal review, round 5): "a request whose a is missing, empty or not a number answers with 400" says which request is
refused; it prohibits nothing. And in a list of refused inputs every item is a case of its own.

Trusted: the accepted request's text. The criteria are what the agent writes: a case it leaves out is still found."""
from __future__ import annotations

import pytest

from asmh.req.coverage import coverage_findings, request_parts

ADD = "A `GET /add` whose `a` or `b` is missing, empty or not an integer answers with status 400."
ITEMS = ("POST /items refuses with status 400 a body that is not JSON, a body without `name`, a `name` longer than 80 characters and a "
         "negative `price`.")
CASES = ["a body that is not JSON", "a body without `name`", "a `name` of 81 characters, longer than 80 characters", "a negative `price`"]


def _found(text, *whens, then="the response status is 400"):
    parts = request_parts(text)
    crits = [{"id": f"r1.AC{i}", "given": "the service runs", "when": w, "then": then} for i, w in enumerate(whens, 1)]
    return [str(f) for f in coverage_findings(text, [{
        "id": "r1", "state": "DRAFT", "kind": "FUNCTIONAL", "title": "t", "statement": "s", "acceptance_criteria": crits, "assumption_ids": [],
        "source_refs": [{"source_id": "request", "kind": "SECTION", "value": p["id"], "excerpt_digest": p.get("digest")} for p in parts],
        "prohibitions": []}])]


@pytest.mark.parametrize("text, whens", [
    (ADD, ["a client sends GET /add whose `a` or `b` is missing, empty or not an integer"]),
    (ADD, ["a client sends GET /add with `a` missing", "a client sends GET /add with `b` empty", "a client sends GET /add with `a` not an integer"]),
    ("A GET /add whose value is not a number answers with status 400.", ["a client sends GET /add with a value that is not a number"]),
    ("A note whose text is empty or not a string is refused with status 400.", ["a client sends POST /notes with a text that is not a string"]),
    ("A request that has no key or a key that is not known gets status 400.", ["a client sends GET /notes with a key that is not known"]),
    (ITEMS, ["a client sends POST /items with " + c for c in CASES]),
    (ITEMS, ["a client sends each of " + ", ".join("POST /items with " + c for c in CASES)])])
def test_the_refused_cases_cover_the_request(text, whens):
    assert _found(text, *whens) == []


@pytest.mark.parametrize("text, whens, then, says", [
    (ADD, ["a client sends GET /add with `a` missing and `b` empty"], "the response status is 200", "400"),
    (ADD, ["a client sends GET /add with `a` 1 and `b` 2"], "the response status is 400", "one of: empty, integer, miss"),
    (ITEMS, ["a client sends POST /items with " + c for c in CASES[1:]], "the response status is 400", "one of: json"),
    (ITEMS, ["a client sends POST /items with " + c for c in CASES[:3]], "the response status is 400", "price"),
    ("A note that is archived is not shown.", ["a client sends GET /notes with an archived note"], "the archived note is shown", "REVERSED"),
    ("A call whose id is not known changes nothing: no note is deleted.", ["a client sends DELETE /notes/9"], "the note is deleted", "")])
def test_a_case_left_out_or_turned_round_is_still_found(text, whens, then, says):
    assert any(says in f for f in _found(text, *whens, then=then))
