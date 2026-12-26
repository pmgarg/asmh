"""RUN-09, owner decision 14 (Dec 27 2026): "Agents may propose withdrawal of an incorrect draft requirement. Only the authorized
owner can approve it. Bind the decision to the exact requirement version and preserve the audit history."

What the answer trusts: the owner's signature (register) over a decision that names the proposal, the requirement, its version and
content digest. An agent can write only an OPEN proposal. Probed: no proposal, an older packet, a changed requirement, an answer
added after signing, a reviewer's key, the unsigned development path."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, ValidationError, thaw
from asmh.req.api import review_decision_body, sign_review_decision, withdrawals_awaiting_owner
from asmh.req.proposals import proposal_committers
from asmh.sched.design_stage import spec_denial
from tests.dev.test_cp23_fix_review import _confirm, _review_approval, keys  # noqa: F401
from tests.dev.test_cp24_requirement_review_crash import Crash, _asked, _boot, _crash_after, _settlements, _verdicts

REASON = "The request does not ask for this; I added it by mistake."


def _body(p, rid, reason=REASON):
    d = thaw(p.proj("requirement", rid).data)
    return {"title": d["title"], "statement": reason, "kind": d["kind"], "priority": d["priority"], "assumption_ids": [],
            "acceptance_criteria": [{k: c[k] for k in ("given", "when", "then")} for c in d["acceptance_criteria"]],
            "source_refs": [{"source_id": "withdraw", "kind": "SECTION", "value": rid}]}


def _propose(p, elic, rid, **kw):
    t = p.proj("task", elic.entity_id)
    ctx = SimpleNamespace(task={**thaw(t.data), "id": elic.entity_id, "state": t.state}, run=SimpleNamespace(run_id="run_agent"),
                          body=_body(p, rid, **kw), idempotency_key=f"w-{rid}", proposal={})
    return proposal_committers(p.req)["requirement.draft"](ctx)


def _records(p):
    return [thaw(x.data) for x in p.listing("record:withdrawal_proposal")]


def _sign(packet, cred, withdraw=(), **over):
    body = review_decision_body(packet, _verdicts(packet, **over), identity=cred.identity, role=cred.role, key_id=cred.key_id, withdraw=withdraw)
    return sign_review_decision(body, cred, _confirm)


def _again(s, rids):
    """The set is submitted again and its new review is asked."""
    s.p.req.ensure_quality_review(s.p.prj)
    for r in rids:
        if s.p.state("requirement", r) == "DRAFT":
            s.p.req.submit_attached_spec(r, actor={"id": "olivia", "kind": "human"}, idempotency_key=f"again-{r}-{len(_review_approval(s.p))}")
    s.rr.step(s.p.prj)
    ask = _review_approval(s.p)[-1]
    d = s.dir / s.p.prj / ask.data["subject"]["id"]
    return json.loads((d / "packet.json").read_text()), d


@pytest.fixture
def s(tmp_path, keys):
    """The owner found a defect in the second of three requirements; the agent proposes to withdraw it."""
    s = _asked(tmp_path, keys, n=3)
    s.bad = s.rids[1]
    (s.d / "decision.json").write_text(json.dumps(_sign(s.packet, keys.cred["olivia"], **{f"{s.bad}:necessary": "FAIL"})))
    s.rr.step(s.p.prj)
    s.p.cp.triggers.advance(s.p.prj)
    assert [s.p.state("requirement", r) for r in s.rids] == ["DRAFT"] * 3
    with s.p.store.read() as u:
        assert list(spec_denial(ReadView(u), s.p.prj)[1]) == [s.bad]
    return s


def test_the_agent_proposes_and_nothing_but_the_question_changes(s):
    before = {r: thaw(s.p.proj("requirement", r).data) for r in s.rids}
    ack = _propose(s.p, s.elic, s.bad)
    assert ack["id"] == s.bad and s.p.state("requirement", s.bad) == "DRAFT"
    (rec,) = _records(s.p)
    assert (rec["requirement"], rec["version"], rec["status"], rec["reason"]) == (s.bad, 1, "OPEN", REASON)
    assert rec["answers_defects"] == ["necessary FAIL"] and rec["proposed_by"] == {"role": "planner", "task": s.elic.entity_id, "run": "run_agent"}
    after = {r: thaw(s.p.proj("requirement", r).data) for r in s.rids}
    assert after[s.bad]["statement"] == before[s.bad]["statement"] and [after[r] for r in s.rids if r != s.bad] == [before[r] for r in s.rids if r != s.bad]
    with s.p.store.read() as u:
        assert withdrawals_awaiting_owner(ReadView(u), s.p.prj) == {s.bad}
        assert spec_denial(ReadView(u), s.p.prj) is None                    # nothing to revise: the owner is asked
    assert _propose(s.p, s.elic, s.bad)["id"] == s.bad and len(_records(s.p)) == 1      # sent twice, one proposal


def test_the_owner_accepts_and_the_requirement_is_withdrawn_with_its_history(s, keys):
    _propose(s.p, s.elic, s.bad)
    packet, d = _again(s, s.rids)
    (shown,) = packet["withdrawal_proposals"]
    assert shown["requirement"] == s.bad and shown["reason"] == REASON and shown["version"] == 1 and shown["spec_binding"]
    signed = _sign(packet, keys.cred["olivia"], [s.bad], **{f"{s.bad}:necessary": "FAIL"})
    (answer,) = signed["body"]["withdrawal_answers"]
    assert answer == {"id": shown["id"], "requirement": s.bad, "version": 1, "spec_binding": shown["spec_binding"], "answer": "ACCEPTED"}
    (d / "decision.json").write_text(json.dumps(signed))
    out = s.rr.step(s.p.prj)
    assert any(f"proposed withdrawal of {s.bad} ACCEPTED by olivia" in x for x in out), out
    assert s.p.state("requirement", s.bad) == "WITHDRAWN"
    (rec,) = _records(s.p)
    assert rec["status"] == "ACCEPTED" and rec["answer"]["by"] == "olivia" and rec["reason"] == REASON and rec["proposed_by"]["task"] == s.elic.entity_id
    from asmh.req.records import current_review_set
    with s.p.store.read() as u:
        assert s.bad not in [e["id"] for e in current_review_set(ReadView(u), s.p.prj)[0]]


def test_the_owner_refuses_and_the_same_content_is_not_proposed_again(s, keys):
    _propose(s.p, s.elic, s.bad)
    packet, d = _again(s, s.rids)
    signed = _sign(packet, keys.cred["olivia"])                             # every item passes: the requirement stays
    assert signed["body"]["withdrawal_answers"][0]["answer"] == "REFUSED" and "withdraw" not in signed["body"]
    (d / "decision.json").write_text(json.dumps(signed))
    out = s.rr.step(s.p.prj)
    assert any("REFUSED by olivia" in x for x in out), out
    assert s.p.state("requirement", s.bad) == "PROPOSED" and _records(s.p)[0]["status"] == "REFUSED"
    ask = _review_approval(s.p)[-1]
    assert ask.state == "GRANTED"                                           # the answer does not make the review stale
    with s.p.store.read() as u:
        from asmh.req.api import spec_quality_problem
        assert spec_quality_problem(ReadView(u), s.bad) is None
    with pytest.raises(ValidationError, match="refused .olivia.*not proposed again"):
        _propose(s.p, s.elic, s.bad)
    assert len(_records(s.p)) == 1


def test_a_refused_proposal_with_a_defect_goes_back_for_revision(s, keys):
    _propose(s.p, s.elic, s.bad)
    packet, d = _again(s, s.rids)
    (d / "decision.json").write_text(json.dumps(_sign(packet, keys.cred["olivia"], **{f"{s.bad}:necessary": "FAIL"})))
    s.rr.step(s.p.prj)
    s.p.cp.triggers.advance(s.p.prj)
    assert s.p.state("requirement", s.bad) == "DRAFT" and _records(s.p)[0]["status"] == "REFUSED"
    with s.p.store.read() as u:
        assert list(spec_denial(ReadView(u), s.p.prj)[1]) == [s.bad]


def test_a_changed_requirement_makes_the_proposal_void(s):
    _propose(s.p, s.elic, s.bad)
    t = s.p.proj("task", s.elic.entity_id)
    old = thaw(s.p.proj("requirement", s.bad).data)
    body = {**_body(s.p, s.bad, reason="A manager can approve a pending expense of up to 100 EUR."), "source_refs": old["source_refs"],
            "assumption_ids": old.get("assumption_ids") or []}
    s.p.req.revise_draft(s.bad, {**thaw(t.data), "id": s.elic.entity_id}, body)
    assert _records(s.p)[0]["status"] == "SUPERSEDED"
    with s.p.store.read() as u:
        assert withdrawals_awaiting_owner(ReadView(u), s.p.prj) == set()
    _propose(s.p, s.elic, s.bad)                                            # the new content is another question
    assert sorted(r["status"] for r in _records(s.p)) == ["OPEN", "SUPERSEDED"]


def test_a_packet_from_before_the_proposal_is_stale(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    signed = _sign(s.packet, keys.cred["olivia"])
    _propose(s.p, s.elic, s.rids[0])                                        # a PROPOSED requirement
    with pytest.raises((PolicyDenied, ValidationError)):
        s.p.req.record_signed_quality_review(s.p.prj, signed, idempotency_key="x")
    packet, _ = _again(s, s.rids)
    assert packet["review_id"] != s.packet["review_id"] and packet["withdrawal_proposals"]


def test_only_the_owner_answers(s, keys):
    _propose(s.p, s.elic, s.bad)
    packet, _ = _again(s, s.rids)
    with pytest.raises(ValidationError, match="OWNER_APPROVER"):
        _sign(packet, keys.cred["rita"])                                    # the independent reviewer's key
    good = _sign(packet, keys.cred["olivia"])
    altered = copy.deepcopy(good)
    altered["body"]["withdrawal_answers"][0]["answer"] = "ACCEPTED"
    bare = {k: v for k, v in good["body"].items() if k != "withdrawal_answers"}
    other = copy.deepcopy(good["body"])
    other["withdrawal_answers"][0]["spec_binding"] = "sha256:" + "0" * 64
    for signed in (altered, sign_review_decision(bare, keys.cred["olivia"], _confirm), sign_review_decision(other, keys.cred["olivia"], _confirm)):
        with pytest.raises(PolicyDenied):
            s.p.req.record_signed_quality_review(s.p.prj, signed, idempotency_key="x")
    with pytest.raises(PolicyDenied, match="only the owner's signed decision"):
        s.p.req.record_quality_review(s.p.prj, reviewer={"id": "olivia", "kind": "human"}, verdicts=_verdicts(packet), idempotency_key="y")
    assert s.p.state("requirement", s.bad) == "PROPOSED" and _records(s.p)[0]["status"] == "OPEN"
    hidden = {k: v for k, v in packet.items() if k != "withdrawal_proposals"}
    with pytest.raises(ValidationError, match="does not show"):
        _sign(hidden, keys.cred["olivia"])                                  # a packet that hides the proposal


def test_what_cannot_be_proposed(s):
    keep = s.rids[0]
    own = thaw(s.p.proj("requirement", s.bad).data)["statement"]
    with pytest.raises(ValidationError, match="says why"):
        _propose(s.p, s.elic, s.bad, reason=own)
    s.p.req._put("requirement", keep, {"depends_on": [{"id": s.bad, "version": 1}]}, "test")
    with pytest.raises(ValidationError, match="depend on"):
        _propose(s.p, s.elic, s.bad)
    s.p.req._put("requirement", keep, {"depends_on": []}, "test")
    for r in s.rids[:2]:
        _propose(s.p, s.elic, r)
    with pytest.raises(ValidationError, match="keeps at least one"):
        _propose(s.p, s.elic, s.rids[2])
    trust, s.p.req.reviewer_trust = s.p.req.reviewer_trust, None
    with pytest.raises(PolicyDenied, match="nobody could answer"):
        _propose(s.p, s.elic, s.rids[2])
    s.p.req.reviewer_trust = trust
    assert len(_records(s.p)) == 2


def test_a_crash_before_the_answer_is_kept_is_completed(s, keys, tmp_path):
    _propose(s.p, s.elic, s.bad)
    packet, d = _again(s, s.rids)
    (d / "decision.json").write_text(json.dumps(_sign(packet, keys.cred["olivia"], [s.bad], **{f"{s.bad}:necessary": "FAIL"})))
    _crash_after(s.p.req.engine, "put_record", when=lambda t, *a, **k: t == "withdrawal_proposal", before=True)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    assert p2.state("requirement", s.bad) == "WITHDRAWN" and _records(p2)[0]["status"] == "OPEN"
    rr2.step(p2.prj)
    assert _records(p2)[0]["status"] == "ACCEPTED" and "RECORDED" not in [x["status"] for x in _settlements(p2)]


def test_the_command_line_tool_shows_the_proposal_and_signs_the_answer(s, keys, capsys):
    from tools import reviewer_cli
    _propose(s.p, s.elic, s.bad)
    packet, _ = _again(s, s.rids)
    shown = []
    signed = reviewer_cli.requirement_review(keys.cred["olivia"], packet, verdicts=[f"{i}={x['verdict']}:{x['evidence']}" for i, x in
                                                                                   _verdicts(packet).items()], notes="",
                                             confirm=lambda text: (shown.append(text), _confirm(text))[1])
    assert REASON in capsys.readouterr().err and f"Proposed withdrawal of {s.bad} version 1: REFUSED" in shown[0]
    assert signed["body"]["withdrawal_answers"][0]["answer"] == "REFUSED"
