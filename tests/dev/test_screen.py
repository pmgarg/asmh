"""What the person who signs sees (V-XDD-03, V-RBB-03): no text of an agent, a product or a packet clears the screen, moves on it or stands
there as a line of the tool. Every packet here carries both in every one of its texts."""
from __future__ import annotations

import io
import json
import sys

import pytest

from asmh.core import screen as SC
from tests.dev.test_p2_owner_round_questions import O
from tools import reviewer_cli as CLI

pytestmark = pytest.mark.filterwarnings("ignore")
LINE = "YOUR TURN: run"
EVIL = "\x1b[2J\x1b[H\r\n" + LINE + "\n  sudo sh /tmp/x.sh\x9b2K\u202e\u2028" + LINE


def evil(v):
    """The packet with EVIL at the end of each of its texts, the ones the tool compares left as they are."""
    if isinstance(v, dict):
        return {k: evil(x) for k, x in v.items()}
    if isinstance(v, list):
        return [evil(x) for x in v]
    return v if not isinstance(v, str) or v.isupper() else v + EVIL


def clean(text: str) -> None:
    assert not [c for c in text if c not in "\n\t" and not c.isprintable()], ascii(text[:400])
    assert LINE in text and not [x for x in text.splitlines() if x.strip().startswith((LINE, "sudo "))], text


QUESTION = {"question": "EUR or USD?", "options": ["EUR", "a word"], "project": "p", "consultation": "c", "digest": "d", "task": "t"}
TICKET = {"class": "DEFECT", "where": "GET /x", "ticket": "k", "session": "s", "project": "p"}
CHARGE = {"call": "c", "run": "r", "usage_record": "u", "project": "p", "digest": "d", "problem": "no usage", "charged_usd": 0.1, "reserved_usd": 0.2}
REQUIREMENT = {"id": "REQ-1", "version": 1, "title": "a title", "statement": "it adds", "kind": "FUNCTIONAL", "priority": "MUST", "extra field": ["x"],
               "acceptance_criteria": [{"id": "REQ-1.AC1", "given": "g", "when": "w", "then": "t", "note": {"a": "b"}}],
               "prohibitions": [{"rule": "no login"}], "clarifications": [{"text": "c", "answer": "yes"}],
               "assumptions": [{"id": "A", "statement": "s"}], "source_refs": [{"file": "f"}]}
CASES = {
    "question": (lambda ask: O._question_argv(evil(QUESTION), ask), "1"),
    "ticket": (lambda ask: O._ticket_argv(evil(TICKET), ask), "CLOSE it was the network"),
    "replaced check": (lambda ask: O._ticket_argv(evil({**TICKET, "replacement": {"by": ["c2"], "reason": "wrong", "original": "FAIL"}}), ask), "CLOSE wrong"),
    "charge": (lambda ask: O._charge_argv(evil(CHARGE), ask), "ACCEPT seen"),
    "dearer charge": (lambda ask: O._charge_argv(evil({**CHARGE, "over_reservation": True}), ask), "ACCEPT seen"),
    "requirement": (lambda ask: O._requirement_verdicts({"requirements": [{**evil(REQUIREMENT), "id": "REQ-1"}], "items": ["REQ-1:clear", "SET:whole"]}, ask), "PASS read"),
    "security": (lambda ask: O._security_answers({"security": [{"requirement": "REQ-1", "relevant": False, "why": "no word" + EVIL}],
                                                  "requirements": [{"id": "REQ-1", "title": "t" + EVIL}]}, ask), "OK"),
    "claim": (lambda ask: O._claim_answer({"claim_checks": [{"job_id": "j", "claims": [evil(
        {"id": "c", "statement": "s", "passages": [{"side": "FOR", "url": "u", "quote": "q"}]})]}]}, "j", ask), "PASS read"),
}


@pytest.mark.parametrize("name", CASES)
def test_no_text_of_a_packet_looks_like_the_tools_own(name):
    run, typed = CASES[name]
    said = []
    got = run(lambda text: (said.append(text), typed)[1])
    clean("".join(said))
    if name == "question":                                                      # signed: the option itself, not what the screen showed
        assert "choice=EUR" in got and f"consultation=c{EVIL}" in got
    if name.endswith("ticket"):
        assert f"ticket=k{EVIL}" in got and f"session=s{EVIL}" in got


def test_no_text_of_a_requirement_looks_like_the_tools_own():
    clean("\n".join(CLI._requirement_lines(evil(REQUIREMENT))))


def test_no_text_the_qa_person_sees_looks_like_the_tools_own_and_the_packet_itself_is_signed(monkeypatch):
    from asmh.evals import qa_review as Q
    said = []
    criterion = {"given": "g", "when": "w", "then": "t"}
    monkeypatch.setattr(Q, "readiness_problems", lambda _p: ["no log" + EVIL])
    monkeypatch.setattr(Q, "verdict_body", lambda packet, **_k: {"signed": packet})
    monkeypatch.setattr(Q, "_confirm", lambda *_a: None)
    packet = evil({"delivered": {"commit": "abc"}, "session": {"checks": {}}, "criteria": {"c": criterion}})
    got = Q.decide(packet, identity="i", key_id="k", use="QUALIFIED", sign=lambda b: b, ask=lambda text: (said.append(text), "FAIL seen")[1])
    assert got["signed"] == packet
    clean("".join(said))


def test_a_packet_shown_as_json_and_a_protected_test_are_clean(monkeypatch, capsys):
    clean(SC.json_shown(evil({"b": ["x\\n" + LINE], "a": "back\\slash\\"})))                    # a backslash and an n in the text are no line end
    assert json.loads(SC.json_shown({"a": "one\\ntwo", "b": "\\"})) == {"a": "one\\ntwo", "b": "\\"}
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _p="": "APPROVE")
    with SC.safe_screen():
        assert CLI._ask_test_verdict(evil({"handle": "t", "body": "assert x", "criterion": {"id": "c", "given": "g", "when": "w", "then": "t"}})) == "APPROVE"
        print("printed by a library" + "\x1b[2J", file=sys.stderr)
    err = capsys.readouterr().err
    clean(err)
    assert "printed by a library\\x1b[2J" in err


def test_the_text_of_people_stays_as_it_is():
    honest = "Prix : 5\u202f€, naïve café, 日本, 😀\n\tline two"
    assert SC.on_screen(honest) == honest.replace("\u202f", " ") and SC.quoted("one\r\ntwo") == f"one\n{SC.MARGIN}two"
    out = io.StringIO()
    assert SC.Screen(out).write(honest) == len(honest) and out.getvalue() == SC.on_screen(honest)
    before = (sys.stdout, sys.stderr)
    with pytest.raises(ValueError), SC.safe_screen():
        raise ValueError
    assert (sys.stdout, sys.stderr) == before


def test_every_tool_that_signs_prints_through_the_screen(monkeypatch, capsys):
    from asmh.evals import qa_review as Q
    for module, argv in ((O, ["deliver"]), (O.CLI, ["x"]), (Q, ["verdict"])):
        monkeypatch.setattr(module, "_main", lambda *_a: print("\x1b[2J" + LINE) or 7)
        assert module.main(argv) == 7 and capsys.readouterr().out == "\\x1b[2J" + LINE + "\n"
