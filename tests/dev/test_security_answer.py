"""VER-06, CR-0084 (FR-VR-05, LLD C13.4, C06.7; owner's choice C of Dec 27 2026): every requirement has an answer whether it is
security-relevant before it is approved. The rule proposes it, the person who signs the requirement review answers it. A "no" exists only
when the person gives it with a reason; silence and a default nobody answered count as yes (DEC28; test_verify_build_jobs.py)."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import PolicyDenied, ReadView, ValidationError, thaw
from asmh.req.api import qualified_review_problems, review_decision_body, security_answer, sign_review_decision
from asmh.req.security import RULE, _UNSEEN, certain, corrected, proposal
from asmh.verify.build_jobs import security_trigger
from tests.dev.test_cp23_fix_review import _confirm, keys  # noqa: F401
from tests.dev.test_cp24_requirement_review_crash import _asked, _verdicts


def _req(statement="Notes are listed.", then="the notes are shown", **kw):
    return {"title": "Notes", "statement": statement, "acceptance_criteria": [{"id": "r.AC1", "given": "g", "when": "w", "then": then}], **kw}


@pytest.mark.parametrize("req, parent, relevant, fixed", [
    (_req(), None, False, False), (_req("A user logs in."), None, True, False), (_req("Der Nutzer meldet sich an."), None, False, False),
    (_req(then="HTTP 403"), None, True, True), (_req(then="HTTP 200 for the owner and HTTP 403 for anybody else"), None, True, True), (_req(data_class="SECRET"), None, True, True), (_req(data_class="CUSTOMER_DATA"), None, True, True),
    (_req(data_class="SPEC"), None, False, False), (_req(quality_characteristic="Security"), None, True, True),
    (_req(), {"quality_characteristic": "confidentiality"}, True, True), ({}, None, False, False)])
def test_what_the_rule_proposes(req, parent, relevant, fixed):
    p = proposal("r", req, parent)
    assert (p["relevant"], p["fixed"]) == (relevant, fixed) and p["why"].strip() and (certain("r", req, parent) is not None) is fixed
    assert relevant or "please check" in p["why"]


NO, YES, SURE = ({"requirement": r, "relevant": v, "why": "w", "fixed": f} for r, v, f in (("a", False, False), ("b", True, False), ("c", True, True)))


def test_a_person_corrects_both_ways_with_a_reason():
    assert corrected([NO, YES, SURE]) == {k: {"relevant": True, "why": "w"} for k in "bc"}        # the "no" of "a" is nobody's: left out
    assert corrected([NO, YES, SURE], by=RULE) == {k: {"relevant": v, "why": "w"} for k, v in (("a", False), ("b", True), ("c", True))}
    got = corrected([NO, YES], {"a": {"relevant": True, "why": " it is\nthe login "}, "b": {"relevant": False, "why": "a card game"}})
    assert got == {"a": {"relevant": True, "why": "it is the login"}, "b": {"relevant": False, "why": "a card game"}}


@pytest.mark.parametrize("given, says", [
    ({"c": {"relevant": False, "why": "no"}}, "whatever is answered"), ({"x": {"relevant": True, "why": "w"}}, "not a requirement of this review"),
    ({"a": {"relevant": False, "why": " "}}, "with a reason"), ({"a": {"relevant": False, "why": _UNSEEN}}, "own reason"),
    ({"a": {"relevant": True, "why": " "}}, "with a reason"), ({"a": {"relevant": "no", "why": "w"}}, "yes or no"), ({"a": {"why": "w"}}, "yes or no")])
def test_a_correction_that_may_not_stand(given, says):
    with pytest.raises(ValueError, match=says):
        corrected([NO, YES, SURE], given)


# ------------------------------------------------------------------------------------------------ the signed review, composed
def _sign(s, cred, packet=None, change=None, **kw):
    body = review_decision_body(packet or s.packet, _verdicts(s.packet), identity=cred.identity, role=cred.role, key_id=cred.key_id, **kw)
    if change:
        change(body)
    shown = []
    signed = sign_review_decision(body, cred, lambda text: (shown.append(text), _confirm(text))[1])
    return signed, shown[0]


def _deliver(s, signed):
    (s.d / "decision.json").write_text(json.dumps(signed))
    return s.rr.step(s.p.prj)


def _answers(s):
    with s.p.store.read() as u:
        view = ReadView(u)
        return [security_answer(view, s.p.prj, r, thaw(view.projection("requirement", r).data)) for r in s.rids]


def _trigger(s, rid):
    with s.p.store.read() as u:
        view = ReadView(u)
        return security_trigger(view, s.p.prj, [thaw(view.projection("requirement", rid).data)["acceptance_criteria"][0]["id"]], None)


def test_the_signer_sees_each_answer_and_the_correction_decides(tmp_path, keys):  # noqa: F811
    s = _asked(tmp_path, keys, n=2)
    one, two = s.rids
    assert [(x["requirement"], x["fixed"]) for x in s.packet["security"]] == [(e["id"], False) for e in s.packet["requirements"]]
    assert _answers(s) == [None, None] and "counts as yes" in _trigger(s, one)[1]         # nothing is decided yet
    signed, shown = _sign(s, keys.cred["olivia"], security={one: {"relevant": True, "why": "the manager's right to approve"},
                                                            two: {"relevant": False, "why": "a list of dates"}})
    assert f"YES {one}: the manager's right to approve" in shown and f"NO  {two}: a list of dates" in shown
    _deliver(s, signed)
    assert _answers(s) == [{"relevant": True, "why": "the manager's right to approve", "by": "PERSON", "who": "olivia"},
                           {"relevant": False, "why": "a list of dates", "by": "PERSON", "who": "olivia"}]
    got, why = _trigger(s, one)
    assert got and "by the answer of olivia" in why
    got, why = _trigger(s, two)
    assert not got and "which a person answered for" in why


def test_a_decision_without_answers_counts_as_yes(tmp_path, keys):  # noqa: F811
    """An older tool, or an older packet: the review stands, and every task of it gets the hardest tests."""
    s = _asked(tmp_path, keys, n=2)
    signed, _ = _sign(s, keys.cred["olivia"], packet={k: v for k, v in s.packet.items() if k != "security"})
    assert "security" not in signed["body"]
    _deliver(s, signed)
    assert _answers(s) == [None, None]
    assert all(_trigger(s, r)[0] and "no recorded answer" in _trigger(s, r)[1] for r in s.rids)


def test_a_proposed_no_that_nobody_answers_counts_as_yes(tmp_path, keys):  # noqa: F811
    """DEC28, CR-0084 clause 4: signing the packet as it stands is no determination; the signer reads that before signing."""
    s = _asked(tmp_path, keys, n=2)
    assert [x["relevant"] for x in s.packet["security"]] == [False, False]
    signed, shown = _sign(s, keys.cred["olivia"], security={s.rids[1]: {"relevant": False, "why": "a list of dates"}})
    assert set(signed["body"]["security"]) == {s.rids[1]} and f"YES {s.rids[0]}: you gave no answer, which counts as yes" in shown
    _deliver(s, signed)
    assert _answers(s)[0] is None and _trigger(s, s.rids[0])[0] and "no recorded answer" in _trigger(s, s.rids[0])[1]
    assert not _trigger(s, s.rids[1])[0]


def test_a_signed_no_with_the_sentence_of_the_rule_is_refused(tmp_path, keys):  # noqa: F811
    """An older or altered tool that signs the proposal as the person's answer."""
    s = _asked(tmp_path, keys, n=1)
    signed, _ = _sign(s, keys.cred["olivia"], change=lambda b: b["security"].update({s.rids[0]: {"relevant": False, "why": _UNSEEN}}))
    assert any("own reason" in x for x in _deliver(s, signed)) and _answers(s) == [None]


def test_one_missing_answer_counts_as_yes(tmp_path, keys):  # noqa: F811
    s = _asked(tmp_path, keys, n=2)
    signed, _ = _sign(s, keys.cred["olivia"], security={r: {"relevant": False, "why": "read"} for r in s.rids},
                      change=lambda b: b["security"].pop(s.rids[0]))
    _deliver(s, signed)
    assert _trigger(s, s.rids[0])[0] and not _trigger(s, s.rids[1])[0]


@pytest.mark.parametrize("change", [lambda b: b["security"].update(req_x={"relevant": False, "why": "w"}), lambda b: b.update(security=[]),
                                    lambda b: next(iter(b["security"].values())).update(relevant="no"), lambda b: next(iter(b["security"].values())).update(why="")])
def test_a_signed_decision_with_unusable_answers_is_refused(tmp_path, keys, change):  # noqa: F811
    s = _asked(tmp_path, keys, n=1)
    signed, _ = _sign(s, keys.cred["olivia"], security={s.rids[0]: {"relevant": True, "why": "read"}}, change=change)
    out = _deliver(s, signed)
    assert any("refused" in x for x in out) and _answers(s) == [None]


def test_an_answer_changed_after_the_signature_is_refused_and_a_changed_record_is_not_qualified(tmp_path, keys):  # noqa: F811
    from dataclasses import replace
    s = _asked(tmp_path, keys, n=1)
    signed, _ = _sign(s, keys.cred["olivia"], security={s.rids[0]: {"relevant": True, "why": "the login"}})
    forged = copy.deepcopy(signed)
    forged["body"]["security"][s.rids[0]]["relevant"] = False
    assert any("refused" in x for x in _deliver(s, forged)) and _answers(s) == [None]
    _deliver(s, signed)
    trust = s.p.req.reviewer_trust
    with s.p.store.read() as u:
        assert [x for x in qualified_review_problems(ReadView(u), s.p.prj, trust) if "requirement review" in x] == []
    with s.p.store.transaction() as u:
        r = next(x for x in u.projections.list("record:requirement_review") if x.data["status"] == "DECIDED")
        rec = thaw(r.data)
        rec["security"][s.rids[0]]["relevant"] = False
        u.projections.put(replace(r, data=rec))
    with s.p.store.read() as u:
        assert any("security answers" in x for x in qualified_review_problems(ReadView(u), s.p.prj, trust))


def test_the_same_review_is_not_answered_twice_in_two_ways(tmp_path, keys):  # noqa: F811
    s = _asked(tmp_path, keys, n=1)
    _deliver(s, _sign(s, keys.cred["olivia"], security={s.rids[0]: {"relevant": True, "why": "the login"}})[0])
    with pytest.raises((PolicyDenied, ValidationError)):
        s.p.req.record_signed_quality_review(s.p.prj, _sign(s, keys.cred["olivia"], security={s.rids[0]: {"relevant": False, "why": "x"}})[0],
                                             idempotency_key="again")
    assert _answers(s)[0]["relevant"] is True


# ------------------------------------------------------------------------------------------------ the person's tool
def _cli(monkeypatch, capsys, security):
    from tools import reviewer_cli
    got = {}
    monkeypatch.setattr("asmh.req.api.review_decision_body", lambda *a, **k: got.update(k) or {})
    monkeypatch.setattr("asmh.req.api.sign_review_decision", lambda *a: {})
    packet = {"items": [], "security": [{"requirement": "req_1", "relevant": False, "why": "please check", "fixed": False}]}
    cred = type("C", (), {"identity": "o", "role": "OWNER_APPROVER", "key_id": "k"})()
    reviewer_cli.requirement_review(cred, packet, verdicts=[], notes="", confirm=None, security=security)
    return got["security"], capsys.readouterr().err


def test_the_tool_shows_the_answers_and_takes_a_correction(monkeypatch, capsys):
    answers, said = _cli(monkeypatch, capsys, [])
    assert answers == {} and "YES req_1: you gave no answer, which counts as yes" in said and "--security REQ_ID=no:REASON" in said
    answers, said = _cli(monkeypatch, capsys, ["req_1=no: a list of dates"])
    assert answers == {"req_1": {"relevant": False, "why": "a list of dates"}} and "NO  req_1: a list of dates (your answer)" in said
    answers, said = _cli(monkeypatch, capsys, ["req_1=yes: it is the login: a form"])
    assert answers == {"req_1": {"relevant": True, "why": "it is the login: a form"}} and "YES req_1: it is the login: a form (your answer)" in said


@pytest.mark.parametrize("typed, answer", [
    (["no", "a list of dates"], {"relevant": False, "why": "a list of dates"}), (["yes", "the login"], {"relevant": True, "why": "the login"}),
    (["no", ""], None), ([""], None), (["maybe"], None)])
def test_the_tool_asks_on_the_terminal_and_takes_no_silence_for_a_no(monkeypatch, typed, answer):
    from tools import reviewer_cli
    left = iter(typed)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda prompt="": next(left))
    assert reviewer_cli._ask_security({"requirement": "req_1", "why": "please check"}) == answer


@pytest.mark.parametrize("text", ["req_1", "req_1=maybe:x", "req_1=yes", "req_1=no: ", "=yes:x"])
def test_the_tool_refuses_a_correction_it_cannot_read(monkeypatch, capsys, text):
    with pytest.raises(ValidationError, match="REQ_ID=yes"):
        _cli(monkeypatch, capsys, [text])
