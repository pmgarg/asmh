"""RUN-09 (K2 Q05, C06.7, FR-RQ-07): the owner takes a wrong requirement out of the set with the signed requirement review the
trial already uses. Before, Q05 had no caller: a requirement the reviewer found unnecessary stayed a DRAFT for ever, and while
any member is a DRAFT no review of the set opens and no SPEC can be approved."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.core.api import PolicyDenied, ReadView, ValidationError, thaw
from asmh.req.api import review_decision_body, sign_review_decision
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp23_fix_review import _confirm, _review_approval, keys  # noqa: F401
from tests.dev.test_cp24_requirement_review_crash import Crash, _asked, _boot, _crash_after, _settlements, _specs, _verdicts


def _signed(s, cred, withdraw, verdicts):
    body = review_decision_body(s.packet, verdicts, identity=cred.identity, role=cred.role, key_id=cred.key_id, withdraw=withdraw)
    return sign_review_decision(body, cred, _confirm)


def _withdraw(s, keys, rid):
    signed = _signed(s, keys.cred["olivia"], [rid], _verdicts(s.packet, **{f"{rid}:necessary": "FAIL"}))
    (s.d / "decision.json").write_text(json.dumps(signed))


def _states(p, rids):
    return [p.state("requirement", r) for r in rids]


def test_the_owner_withdraws_an_unnecessary_requirement_and_the_smaller_set_is_reviewed(tmp_path, keys):
    from asmh.sched.design_stage import spec_denial
    s = _asked(tmp_path, keys, n=3)
    a, bad, c = s.rids
    _withdraw(s, keys, bad)
    out = s.rr.step(s.p.prj)
    assert any(x.startswith(f"withdrew {bad} by olivia (Q05") for x in out), out
    s.p.cp.triggers.advance(s.p.prj)
    assert _states(s.p, s.rids) == ["DRAFT", "WITHDRAWN", "DRAFT"]
    assert [x.state for x in _specs(s.p, bad)] == ["DENIED"] and [x["status"] for x in _settlements(s.p)] == ["SETTLED"]
    with s.p.store.read() as u:
        assert spec_denial(ReadView(u), s.p.prj) is None                  # the others have nothing to revise
    s.p.req.ensure_quality_review(s.p.prj)
    for r in (a, c):                                                      # the automated review speaks of the set as it is
        assert sorted(s.p.proj("requirement", r).data["review_set"]) == sorted([a, c])
        s.p.req.submit_attached_spec(r, actor={"id": "olivia", "kind": "human"}, idempotency_key=f"again-{r}")
    s.rr.step(s.p.prj)
    ask = _review_approval(s.p)[-1]
    assert ask.state == "REQUESTED" and ask.entity_id != s.ra.entity_id   # a new review, of exactly the two that are left
    packet = s.p.req.quality_review_packet(s.p.prj)
    assert sorted(q["id"] for q in packet["requirements"]) == sorted([a, c])


def test_a_crash_before_the_withdrawal_is_completed_by_the_next_round(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    _withdraw(s, keys, s.rids[0])
    _crash_after(s.p.req.engine, "transition", when=lambda c, *a, **k: c.transition_id == "Q05", before=True)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    assert p2.state("requirement", s.rids[0]) == "PROPOSED"
    rr2.step(p2.prj)
    p2.cp.triggers.advance(p2.prj)
    assert _states(p2, s.rids) == ["WITHDRAWN", "DRAFT"] and [x["status"] for x in _settlements(p2)] == ["SETTLED"]
    assert rr2.step(p2.prj) == []


def test_a_requirement_revised_before_the_withdrawal_applies_stays(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    _withdraw(s, keys, s.rids[0])
    _crash_after(s.p.req.engine, "transition", when=lambda c, *a, **k: c.transition_id == "Q05", before=True)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    s.p.req._put("requirement", s.rids[0], {"statement": "A manager can approve an expense of up to 100 EUR."}, "revised")
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    assert any("not withdrawn: it was changed" in x for x in rr2.step(p2.prj))
    assert p2.state("requirement", s.rids[0]) != "WITHDRAWN"


def test_what_the_owner_may_not_withdraw_is_refused_before_signing(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    a, b = s.rids
    fail = _verdicts(s.packet, **{f"{a}:necessary": "FAIL", f"{b}:necessary": "FAIL"})
    for who, ids, verdicts, why in (("rita", [a], fail, "OWNER_APPROVER"), ("olivia", [a], _verdicts(s.packet), "without a reason"),
                                    ("olivia", ["req_other"], fail, "not a requirement"), ("olivia", [a, b], fail, "every")):
        with pytest.raises(ValidationError, match=why):
            _signed(s, keys.cred[who], ids, verdicts)


def test_a_file_that_says_more_than_the_owner_signed_withdraws_nothing(tmp_path, keys):
    """A reviewer's key, a withdrawal added after signing, or a decision made outside the command line tool."""
    s = _asked(tmp_path, keys, n=2)
    a = s.rids[0]
    v = _verdicts(s.packet, **{f"{a}:necessary": "FAIL"})
    added = copy.deepcopy(_signed(s, keys.cred["olivia"], [], v))
    added["body"]["withdraw"] = [a]
    rita = keys.cred["rita"]
    own = review_decision_body(s.packet, v, identity=rita.identity, role=rita.role, key_id=rita.key_id)
    for signed in (added, sign_review_decision({**own, "withdraw": [a]}, rita, _confirm)):
        with pytest.raises(PolicyDenied):
            s.p.req.record_signed_quality_review(s.p.prj, signed, idempotency_key="x")
    assert _states(s.p, s.rids) == ["PROPOSED", "PROPOSED"]
    assert s.p.proj("record:requirement_review", s.rid).data["status"] == "OPEN"


def test_an_ordinary_defect_still_goes_back_for_revision(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    (s.d / "decision.json").write_text(json.dumps(_signed(s, keys.cred["olivia"], [],
                                                          _verdicts(s.packet, **{f"{s.rids[0]}:necessary": "FAIL"}))))
    s.rr.step(s.p.prj)
    s.p.cp.triggers.advance(s.p.prj)
    assert _states(s.p, s.rids) == ["DRAFT", "DRAFT"]
    assert thaw(s.p.proj("requirement", s.rids[0]).data)["quality_defects"] == ["necessary FAIL"]


def test_the_command_line_tool_signs_the_withdrawal(tmp_path, keys):
    from tools import reviewer_cli
    s = _asked(tmp_path, keys, n=2)
    a = s.rids[0]
    shown = []
    signed = reviewer_cli.requirement_review(
        keys.cred["olivia"], s.packet, verdicts=[f"{i}={x['verdict']}:{x['evidence']}" for i, x in
                                                 _verdicts(s.packet, **{f"{a}:necessary": "FAIL"}).items()], notes="",
        confirm=lambda text: (shown.append(text), _confirm(text))[1], withdraw=[a])
    assert signed["body"]["withdraw"] == [a] and f"WITHDRAWN FOR GOOD (never revised or built): {a}" in shown[0]


def _planning(p):
    return [t for t in p.listing("task") if t.data.get("kind") == "PLANNING"]


def test_withdrawing_a_draft_nothing_depends_on_orders_no_planning(tmp_path, keys):
    """V-PC-01: Q05's fan-out opened a PLANNING task before there was a design; its planner could not succeed."""
    s = _asked(tmp_path, keys, n=3)
    before = len(_planning(s.p))
    _withdraw(s, keys, s.rids[1])
    s.rr.step(s.p.prj)
    s.p.cp.triggers.advance(s.p.prj)
    assert _states(s.p, s.rids)[1] == "WITHDRAWN" and len(_planning(s.p)) == before


def test_withdrawing_an_approved_requirement_still_replans():
    from asmh.core.api import Command, InMemoryStateStore
    p = IF.Platform(InMemoryStateStore())
    elic = IF.to_requirements(p)
    rid, apr = IF.approved_requirement(p, elic)
    p.grant(apr, IF.OWNER)
    p.fire("requirement", rid, "Q02")
    before = {x.entity_id for x in _planning(p)}
    p.eng.transition(Command("requirement", rid, "Q05", p.proj("requirement", rid).version, IF.OWNER, "q05", p.prj,
                             guard_inputs={"session": True}))
    assert {x.entity_id for x in _planning(p)} - before
