"""The owner's SIGNED decision of a persistent wait's escalation in an attended trial (paid run 51946599942, read while it
ran): a spent stage holds its project and asks the owner; the packet says APPROVE releases it. A wait is released by the
grant AND the lifted project hold, and nobody calls the hold API in an attended trial: an APPROVE would have ended STALLED."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore
from asmh.evals.approval_review import RunnerApprovalReviewer
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev import test_integration_flow as F
from tests.dev.test_cp23_fix2_review import _composed, _FailThenPass, _revising_script
from tests.dev.test_integration_flow import evidence, producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_p2_real_trial_people import _signed

OWNER = F.OWNER["id"]


class _Signs:
    """The attended port over `op`; whoever holds the owner's key signs each ESCALATION packet with `verdict`."""

    def __init__(self, p, op, tmp_path, verdict="APPROVE"):
        entry, cred = RR._owner(tmp_path / "keys", OWNER)
        self.cred, self.verdict, self.signed, self.dir = load_credential(cred), verdict, [], tmp_path / "rev"
        self.port = RunnerApprovalReviewer(p, op, self.dir, ReviewerTrust(ReviewerRegister([entry])), log=lambda x: None)

    def __getattr__(self, name):
        return getattr(self.__dict__["port"], name)

    def decide(self, a):
        d = self.port.decide(a)
        if d is None and a["kind"] == "ESCALATION" and a["id"] not in self.signed:
            self.sign(a["id"], self.verdict)
        return d

    def sign(self, rid, verdict):
        packet = json.loads((self.dir / rid / "packet.json").read_text())
        (self.dir / rid / "decision.json").write_text(json.dumps(_signed(packet, self.cred, verdict)))
        self.signed.append(rid)


def test_a_signed_approve_after_both_reworks_opens_another_round_and_the_run_goes_on(evidence, base_registry, tmp_path):
    from asmh.sched.design_stage import MAX_REWORK, REWORK_RECORD

    class Fails(_FailThenPass):                       # the first review and the one after each rework fail
        def decide(self, a):
            seen, n = self.decided, len(self.decided)
            self.decided = [] if n <= MAX_REWORK else seen
            try:
                return super().decide(a)
            finally:
                if self.decided is not seen:
                    self.decided = seen + self.decided
    made, script, seen = [], _revising_script(), []

    def elicitation(p, t, usual=script["ELICITATION"]):          # every rework writes something new
        if any(r.get("type") == "SPEC_DENIED" for r in F.thaw(t.data).get("reason") or ()) and t.entity_id not in seen:
            seen.append(t.entity_id)
        n = seen.index(t.entity_id) + 1 if t.entity_id in seen else 0
        return [(k, ref, {**d, "statement": f"{d['statement']} Rewrite {n}."} if n and k == "requirement.draft" else d)
                for k, ref, d in usual(p, t)]

    def human(op):
        inner = Fails(op.inner, op.p)
        made.extend([inner, _Signs(op.p, inner, tmp_path)])
        return made[1]
    store, (p, rec, op, _) = _composed(evidence, base_registry, tmp_path, human,
                                       script={**script, "ELICITATION": elicitation}, rounds=90)
    try:
        works = [r.data for r in p.listing(f"record:{REWORK_RECORD}") if r.data["kind"] == "ELICITATION"]
        assert sum(r["status"] == "ESCALATED" for r in works) == 1 and max(int(r["generation"]) for r in works) > 0, works
        assert len(made[1].signed) == 1 and p.proj("approval", made[1].signed[0]).state == "GRANTED"
        assert len(made[0].decided) == MAX_REWORK + 2                          # FAIL x3, then PASS after the owner's round
        assert not p.proj("project", p.prj).data["on_hold"]
        assert any(x["actor"] == "answered holds" and str(x["action"]).startswith("hold of ") for x in rec.actions)
        assert rec.final_state not in ("INTAKE", "DISCOVERY", "REQUIREMENTS"), (rec.outcome, rec.final_state)
    finally:
        store.close()


# ------------------------------------------------------------------------------------------- which hold, whose decision
@pytest.fixture
def w(tmp_path):
    p = F.Platform(InMemoryStateStore())
    F.to_implementation(p)
    who = _Signs(p, SimpleNamespace(decide=lambda a: None), tmp_path)

    def record(i):
        a = p.proj("approval", i)
        return {**F.thaw(a.data), "id": i, "state": a.state}

    def answer(rid, verdict):
        who.port.decide(record(rid))
        who.sign(rid, verdict)
        who.port.decide(record(rid))
        assert record(rid)["state"] == {"APPROVE": "GRANTED", "DENY": "DENIED"}[verdict], who.port.refused
    return SimpleNamespace(p=p, waits=p.cp.waits, answer=answer, settle=lambda: [*who.port.settle(p.prj), *p.cp.waits.release_holds(p.prj)],
                           ask=lambda key, **kw: p.cp.waits.escalate(p.prj, key, "spent", **kw)["escalation"],
                           held=lambda: bool(p.proj("project", p.prj).data.get("on_hold")))


@pytest.mark.parametrize("kw", [{}, {"hold_reason": "CONVERGENCE_STALLED"}])
def test_an_approve_lifts_the_hold_of_its_own_wait_once(w, kw):
    rid = w.ask("k", **kw)
    assert w.held() and w.settle() == [] and w.held()                          # undecided
    w.answer(rid, "APPROVE")
    assert w.held() and w.waits.held(w.p.prj, "k")
    assert len(w.settle()) == 1 and not w.held() and not w.waits.held(w.p.prj, "k") and w.settle() == []


def test_a_denied_wait_keeps_its_hold(w):
    w.answer(w.ask("k"), "DENY")
    assert w.settle() == [] and w.held() and w.waits.held(w.p.prj, "k")


def test_a_hold_with_another_ask_open_waits_for_both(w):
    a, b = w.ask("a"), w.ask("b")
    w.answer(b, "APPROVE")
    assert w.settle() == [] and w.held()
    w.answer(a, "DENY")
    assert w.settle() == [] and w.held() and w.waits.held(w.p.prj, "a")        # a denied wait keeps the project held (V-SDD-05) ...
    w.p.cp.reopen_wait(w.p.prj, "a", actor=F.OWNER)
    assert not w.held() and not w.waits.held(w.p.prj, "b")                     # ... until the owner opens it again


def test_a_hold_somebody_else_set_is_never_lifted(w):
    life = w.p.cp.lifecycle
    v = lambda: w.p.proj("project", w.p.prj).version                           # noqa: E731
    life.hold(w.p.prj, "the owner looks at it", actor=F.SVC, expected_version=v())
    w.answer(w.ask("k"), "APPROVE")
    assert w.settle() == [] and w.held()
    life.release_hold(w.p.prj, actor=F.SVC, expected_version=v())
    # an old grant nobody consumed answers no later hold: neither the owner's own nor a denied wait's
    life.hold(w.p.prj, "the owner looks again", actor=F.SVC, expected_version=v())
    assert w.settle() == [] and w.held()
    life.release_hold(w.p.prj, actor=F.SVC, expected_version=v())
    w.p.clock.advance(seconds=60)
    w.answer(w.ask("later"), "DENY")
    assert w.settle() == [] and w.held()


def test_only_an_answer_to_this_waits_own_question_ends_its_hold(w):
    """The plane's own rule (V-SDD-05): an owner's GRANT through the approval service counts, whichever way it came; the approval of
    something else does not."""
    rid = w.ask("k")
    other = w.ask("other", hold=False)
    a = w.p.proj("approval", other)
    w.p.cp.approvals.grant(other, dict(F.OWNER), a.data["binds_digest"])
    assert w.settle() == [] and w.held()
    w.p.cp.approvals.grant(rid, dict(F.OWNER), w.p.proj("approval", rid).data["binds_digest"])
    assert w.settle() == ["k"] and not w.held()
