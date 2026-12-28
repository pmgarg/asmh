"""What the person who signs sees (V-XDD-03, V-RBB-03): no text of an agent, a product or a packet clears the screen, moves on it or stands
there as a line of the tool. Every packet here carries both in every one of its texts."""
from __future__ import annotations

import io
import json
import sys

import pytest

from asmh.core import screen as SC
from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals import trial_resume as T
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


# ----------------------------------------------------------------------- what stands above "Type exactly" in each signing function (V-OBB-02)
class KEY:
    identity, role, key_id, algorithm = "o", "OWNER_APPROVER", "k", "SSH-ED25519"


class VERIFIER(KEY):
    role = "INDEPENDENT_VERIFIER"


def body(fmt, texts, signer="reviewer", **exact):
    """A record to sign: each of ``texts`` ends with EVIL, ``exact`` stands as it is."""
    who = {"identity": "o", "role": "OWNER_APPROVER", "key_id": "k"}
    return {"format": fmt, signer: who, **evil(texts), **exact}


def _confirmations():
    from asmh.core import data_admission as D
    from asmh.evals import approval_review as AR, heldout_approval as HA, qa_review as Q, replay_gate as G, reviewers as R, source_review as SR
    from asmh.evals import test_review_packet as TR
    from asmh.policy import waiver_authority as W
    from asmh.req import signed_review as S
    from asmh.verify import allowed_skips as A
    from tools import classifier_accuracy as CA, requirement_verdict as V

    def admission(c, monkeypatch):
        st = body(None, {"project_id": "p", "repository": "r", "request_ref_digest": "d", "phase_profile_digest": "d", "dataset": {"a": "b"}},
                  phase=1, provenance="PUBLIC")
        monkeypatch.setattr(D, "check_packet", lambda p: p)
        D.sign_statement(st, KEY, c)

    binding = {"root_name": "n", "root": "r", "runner": "x", "genesis": "g", "head": {"seq": 1, "hash": "h"}, "key_id": "k"}
    obs = [{"kind": "ci", "name": "n", "id": "1", "conclusion": "success", "head_sha": "abc"}]
    return {
        "asmh/req/signed_review.py:_sign": lambda c, _m: (
            S.sign_map(body(S.MAP_FORMAT, {"project_id": "p", "map": [{"class": "USER", "status": "s", "stakeholder_ids": ["a"], "reason": "r"}]}, "confirmed_by"), KEY, c)),
        "decision": lambda c, _m: S.sign_decision(body(S.DECISION_FORMAT, {
            "review_id": "r", "project_id": "p", "set_digest": "d", "verdicts": {"i": {"verdict": "PASS", "evidence": "read"}},
            "security": {"R": {"relevant": True, "why": "w"}}, "withdraw": ["R"], "withdrawal_answers": [{"requirement": "R", "version": 1, "answer": "no"}]}), KEY, c),
        "asmh/evals/approval_review.py:sign_decision": lambda c, _m: AR.sign_decision(
            {**body(AR.DECISION_FORMAT, {k: "x" for k in (*AR.BOUND, "approval_id", "project_id", "binds_digest", "packet_digest")}), "verdict": "APPROVE",
             "statement": {"a" + EVIL: "b" + EVIL}}, KEY, c),
        "asmh/evals/source_review.py:sign_decision": lambda c, _m: SR.sign_decision(body(SR.DECISION_FORMAT, {
            "record_id": "r", "project_id": "p", "snapshot_digest": "s", "checklist_digest": "c"}, items={"an item" + EVIL: "PASS"}), KEY, c),
        "asmh/evals/test_review_packet.py:sign_decision": lambda c, _m: TR.sign_decision(body(TR.DECISION_FORMAT, {
            "project_id": "p", "candidate": "c", "suite_digest": "s", "product_digest": "d", "generation": {"number": "1", "basis": "b", "nonce": "n"}},
            items={"t" + EVIL: "APPROVE"}), KEY, c),
        "asmh/evals/replay_gate.py:sign_invalidation": lambda c, _m: G.sign_invalidation(body(G.INVALIDATION_FORMAT, {
            "run": "r", "handle": "h", "evidence_ids": ["e"], "checks": ["c"], "check_implementation": {"digest": "d"}, "reason": "r", "ref": "f"}), KEY, c),
        "asmh/evals/replay_gate.py:sign_archive_op": lambda c, _m: G.sign_archive_op(body(G.ARCHIVE_OP_FORMAT, {"op": "x", "binding": binding, "reason": "r"}), KEY, c),
        "asmh/evals/replay_gate.py:sign_checkpoint": lambda c, _m: G.sign_checkpoint(
            body(G.CHECKPOINT_FORMAT, {"binding": binding, "reason": "r"}), KEY, c, extends=evil({"problems": ["p"]})),
        "asmh/evals/trial_resume.py:sign_reconciliation": lambda c, _m: T.sign_reconciliation(body(T.RECONCILIATION_FORMAT, {
            "reservation": "r", "project_id": "p", "previous_status": "s", "reason": "r"}, generation=1, accept={"f" + EVIL: {"from": 1, "to": 2}}), KEY, c),
        "asmh/evals/reviewers.py:sign_record": lambda c, _m: R.sign_record(body(None, {
            "task_id": "t", "task_digest": "d", "admitted_tests": ["a"], "review_author": "a", "review_ref": "r"}, "signer", verdict=R.VERDICTS[0],
            format=R.RECORD_FORMAT, kind="RELEVANCE_REVIEW"), KEY, c),
        "asmh/evals/reviewers.py:sign_evidence": lambda c, m: (m.setattr(R, "_evidence_body", lambda r: {"a": 1}), R.sign_evidence(
            {**body(R.EVIDENCE_FORMAT, {"obligation_id": "o", "candidate": "commit:abc", "observations": obs}), "outcome": "FAIL",
             "signer": {"identity": "o", "role": "INDEPENDENT_VERIFIER", "key_id": "k"}}, VERIFIER, c)),
        "asmh/evals/qa_review.py:_confirm": lambda c, _m: Q._confirm({"a": 1}, c, Q._left_out(evil({"interfaces": {"api": [
            {"name": "list_x", "kind": "list", "entity": "x"}, {"name": "y", "kind": "update", "entity": "x", "takes_out_of": ["list_x"]}]}})) or SC.quoted(EVIL)),
        "asmh/core/data_admission.py:sign_statement": admission,
        "tools/requirement_verdict.py:sign_verdict": lambda c, _m: V.sign_verdict(evil({
            "requirement": "R", "at": "x", "frozen": {"method": "m", "pass_condition": "p"}, "candidate": "c", "manifest_entry_digest": "d"}) | {
                "format": V.REQUEST_FORMAT}, KEY, verdict=V.VERDICTS[0], notes="", confirm=c),
        "tools/reviewer_cli.py:_owner_sign": lambda c, _m: CLI._owner_sign(KEY, "f", {}, CA.labels_summary(SC.marked(evil(
            {"packet_id": "p", "packet_digest": "d", "answers_commitment": "a", "acceptance": {"decision": "x"}, "labels": {"a": "b"}, "blind": "s"}))), "p" + EVIL, c),
        "asmh/policy/waiver_authority.py:sign_owner_operation": lambda c, _m: W.sign_owner_operation(evil({"operation": "x", "projects": ["p"], "request_id": "r"}), KEY, c),
        "asmh/verify/allowed_skips.py:sign": lambda c, _m: A.sign(evil({"test": "t", "reason": "r"}), KEY, c),
        "asmh/evals/heldout_approval.py:_sign": lambda c, _m: HA._sign(body(HA.APPROVAL_FORMAT, {"task": "t", "reason": "r", "digest": "d"}), KEY, c),
    }


def test_every_function_that_asks_for_a_signature_is_one_of_these():
    import ast
    from pathlib import Path
    root, found = Path(__file__).resolve().parents[2], set()
    for f in (*root.glob("asmh/**/*.py"), *root.glob("tools/*.py")):
        if "Type exactly" in (text := f.read_text(encoding="utf-8")):
            for fn in ast.walk(ast.parse(text)):
                if isinstance(fn, ast.FunctionDef) and "Type exactly" in ast.unparse(fn):
                    found.add(f"{f.relative_to(root)}:{fn.name}")
    assert found == {k for k in _confirmations() if ":" in k}


@pytest.mark.parametrize("name", sorted(_confirmations()))
def test_above_the_words_to_type_no_text_of_the_record_looks_like_the_tools_own(name, monkeypatch):
    run, said = _confirmations()[name], []
    with pytest.raises((PolicyDenied, ValidationError, ValueError, T.TrialStateError)):              # nothing typed: nothing signed
        run(lambda text: (said.append(text), "")[1], monkeypatch)
    clean(SC.on_screen("".join(said)))


def test_the_questions_for_one_item_are_clean(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _p="": "PASS")
    with SC.safe_screen():
        CLI._ask_verdict("an item" + EVIL)
        CLI._ask_requirement_item("REQ-1:clear" + EVIL, {"requirements": [{**evil(REQUIREMENT), "id": "REQ-1"}]})
    clean(capsys.readouterr().err)
