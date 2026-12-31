"""E07 (31 Dec 2026): ten tasks and one capability gap asked the owner, and phase 1's paid run had no way to answer while it ran. The
owner now signs each such question from a packet, as the source review: what a yes or a no does on the plane, which files are refused,
and that a run in which nobody can answer ends at once and names who is needed instead of waiting two hours."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from asmh.core.api import BudgetExhausted, InMemoryStateStore, PolicyDenied, thaw
from asmh.evals.approval_review import ApprovalReviewPort, RunnerApprovalReviewer, decision_body, sign_decision
from asmh.evals.conductor import Conductor
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev import test_integration_flow as F
from tests.dev.test_integration_flow import evidence, producer, signer, verifier  # noqa: F401 (fixtures)

OWNER = F.OWNER["id"]


def _signed(packet: dict, cred, verdict="APPROVE", **edit) -> dict:
    body = {**decision_body(packet, verdict, identity=cred.identity, role=cred.role, key_id=cred.key_id), **edit}
    return sign_decision(body, cred, RR._confirm)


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


# ------------------------------------------------------------------------------------------- a whole run, as E07's
@pytest.fixture
def every_attempt(monkeypatch):
    """The scripted agents answer each run of a task, not only its first."""
    launch = F.ScriptedAgents.launch_all

    def again(self, pid):
        self.done.clear()                       # a run is started only while it is REQUESTED, so none starts twice
        return launch(self, pid)
    monkeypatch.setattr(F.ScriptedAgents, "launch_all", again)


def _fails(times: int) -> dict:
    """The first `times` runs of the first test job end FAILED, as thirty of E07's did (every test they handed in was refused)."""
    usual, runs = F.TRIAL_SCRIPT["VERIFICATION_JOB"], []

    def author(p, t):
        runs.append(t.entity_id)
        if t.entity_id == runs[0] and len([r for r in runs if r == runs[0]]) <= times:
            return [("result", None, {"status": "FAILED", "final_message": "no test was accepted"})]
        return usual(p, t)
    return {**F.TRIAL_SCRIPT, "VERIFICATION_JOB": author}


def _run(evidence, base_registry, tmp_path, verdict: str, times: int, rounds: int = 150):  # noqa: F811
    port, clock, store = [], F.Clock(), InMemoryStateStore()
    out = F.trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True, policy_registry=base_registry, clock=clock,
                  human=lambda op: port.append(_Signs(op.p, F.TrialSourceReviewer(op.p, op), tmp_path, verdict)) or port[0], script=_fails(times),
                  conductor_opts={"human_wait_s": 0, "wait": lambda s: clock.advance(seconds=s)})
    return store, port[0], out[0], out[1]


def _failed(p) -> list:
    return [t for t in p.listing("task") if t.state == "FAILED_TERMINAL"]


def test_a_signed_yes_reopens_the_failed_tasks_and_the_run_goes_on_to_the_end(evidence, base_registry, tmp_path, every_attempt):  # noqa: F811
    store, port, p, rec = _run(evidence, base_registry, tmp_path, "APPROVE", 3)
    try:
        assert port.signed and not port.refused, (rec.outcome, port.refused)
        for i in port.signed:
            a = p.proj("approval", i)
            assert a.data["approver"]["id"] == OWNER and a.data["decision_binding"]["item"] == i
            assert "reopened with a new attempt" in json.loads((port.dir / i / "packet.json").read_text())["effect"]
        assert any(x["actor"] == "granted reopens" for x in rec.actions)
        assert rec.outcome == "DONE" and not _failed(p), (rec.outcome, rec.blockers, rec.pending_human)
    finally:
        store.close()


def test_a_signed_no_leaves_the_task_stopped_and_the_run_names_it(evidence, base_registry, tmp_path, every_attempt):  # noqa: F811
    store, port, p, rec = _run(evidence, base_registry, tmp_path, "DENY", 10 ** 6)
    try:
        assert port.signed and all(p.proj("approval", i).state == "DENIED" for i in port.signed)
        assert _failed(p) and rec.outcome not in ("DONE", "ROUND_LIMIT"), rec.outcome
    finally:
        store.close()


# ------------------------------------------------------------------------------------------- nobody can answer
def test_a_run_nobody_can_answer_ends_at_once_and_names_who_is_needed(tmp_path):
    p, _rec, op, _ = F.trial(InMemoryStateStore())
    rid = p.approvals.request(project_id=p.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION", "target": f"project/{p.prj}"},
                              binds={"artifact_digests": [p.proj("project", p.prj).data["discovery_report_digest"]]},
                              subject=("project", p.prj), requested_by=F.SVC, required_role="owner")
    entry, _ = RR._owner(tmp_path / "keys", OWNER)

    def run(name, *entries):
        clock, trust = F._Clockwork(), ReviewerTrust(ReviewerRegister(list(entries)))
        port = RunnerApprovalReviewer(p, op, tmp_path / name, trust, log=lambda x: None)
        return port, Conductor(p.cp, p.prj, **p.authority, human=port, wait=clock.wait, monotonic=clock, poll_s=60, human_wait_s=600).run()
    port, r = run("nobody")
    (w,) = port.waiting()
    assert w["signer_roles"] == [] and "role owner" in w["sign"] and "OWNER_APPROVER" in w["sign"] and rid in w["sign"]
    assert (r.outcome, r.human_wait_s, r.blockers) == ("AWAITING_HUMAN", 0, [{"needed": w["sign"]}])
    port, r = run("somebody", entry)            # with the owner's key registered somebody can: the run waits as before
    assert (r.outcome, r.human_wait_s) == ("AWAITING_HUMAN", 600) and port.waiting()[0]["signer_roles"] == ["OWNER_APPROVER"]


def test_the_port_of_the_paid_run_gives_the_owner_the_owners_role_and_only_the_owner(tmp_path):
    entry, _ = RR._owner(tmp_path / "keys")
    port = ApprovalReviewPort(tmp_path / "rev", ReviewerTrust(ReviewerRegister([entry])), log=lambda x: None)
    assert port.principals == {RR.OWNER_ID: {"kind": "human", "roles": ["owner", "reviewer"]}}
    p = F.Platform(InMemoryStateStore())
    p.product_repo = tmp_path / "product.git"
    human = port(p, SimpleNamespace(decide=lambda a: None))
    assert human.reask_open and human.approvals.dir == tmp_path / "rev" / "approvals" and callable(human.unanswerable) and callable(human.settle)


def test_the_paid_drivers_source_review_is_this_port(tmp_path, monkeypatch):
    from tests.dev import kvm_real_model_trial as K
    monkeypatch.setenv("ASMH_SOURCE_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setattr(K, "_governance_register", lambda: ReviewerRegister([]))
    assert isinstance(K._source_review({}), ApprovalReviewPort)


def test_the_owner_signs_with_the_command_the_packet_names(ask, tmp_path, monkeypatch):
    ask.port.decide(ask.record())
    (w,) = ask.port.waiting()
    assert "tools/reviewer_cli.py approval-review" in w["sign"]
    cli = RR._cli()
    packet = json.loads((ask.dir / "packet.json").read_text())
    signed = cli.approval_review(ask.cred, packet, verdict="APPROVE", acknowledged=[], notes="", confirm=RR._confirm)
    (ask.dir / "decision.json").write_text(json.dumps(signed))
    ask.port.decide(ask.record())
    assert ask.record()["state"] == "GRANTED", ask.port.refused
    with pytest.raises(PolicyDenied):
        cli.approval_review(ask.cred, packet, verdict="APPROVE", acknowledged=[], notes="", confirm=lambda s: "yes")


# ------------------------------------------------------------------------------------------- who may decide, in process
@pytest.fixture
def ask(tmp_path):
    """A plane with an open ESCALATION and an operator that leaves everything open, the port, the owner's key, an outsider's."""
    entry, cred = RR._owner(tmp_path / "keys")
    _other, outsider = RR._owner(tmp_path / "other", "someone-else")
    ws = F._workspace(tmp_path)
    p = F.Platform(InMemoryStateStore(), workspace_of=lambda run: ws, directory=F.Directory({
        **F.DIRECTORY.principals, RR.OWNER_ID: {"kind": "human", "roles": ["owner", "reviewer"]}}))
    _, impl = F.to_implementation(p)
    p.tick()
    F.run_task(p, impl)                     # a suspended task: nobody is asked about one that does not wait (V-SEE-03)
    p.cp.run_checkpoint = lambda run: p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "c" * 64, workspace=ws)
    with pytest.raises(BudgetExhausted):
        p.cp.budget.reserve_or_suspend(p.proj("task", impl).data["current_run_id"], {"tokens": p.proj("task", impl).data["budget"]["tokens"] + 1},
                                       purpose="model", idempotency_key="c1")
    assert p.state("task", impl) == "SUSPENDED"
    trust = ReviewerTrust(ReviewerRegister([entry]))
    asked = []
    op = SimpleNamespace(decide=lambda a: asked.append(a["id"]))
    port = RunnerApprovalReviewer(p, op, tmp_path / "rev", trust, log=lambda x: None)

    def escalate():
        with p.store.read() as u:
            binds = p.cp.subject_binds["task"](F.ReadViewOf(u), impl)
        return p.cp.approvals.request(project_id=p.prj, kind="ESCALATION", binds=binds, subject=("task", impl),
                                      scope={"action": "approve.ESCALATION", "target": f"task/{impl}"}, requested_by=F.SVC,
                                      idempotency_key=os.urandom(4).hex())
    rid = escalate()
    def record(i=rid):
        a = p.proj("approval", i)
        return {**thaw(a.data), "id": i, "state": a.state}                 # as the conductor hands it over
    return SimpleNamespace(p=p, port=port, rid=rid, record=record, cred=load_credential(cred), escalate=escalate,
                           outsider=load_credential(outsider), asked=asked, dir=tmp_path / "rev" / rid)


def test_only_a_registered_owners_signature_over_exactly_this_ask_decides_it(ask):
    a = ask.record()
    assert ask.port.decide(a) is None and ask.record()["state"] == "REQUESTED"                    # absent: it waits
    packet = json.loads((ask.dir / "packet.json").read_text())
    assert packet["content"][f"task/{a['subject']['id']}"] and "this task stopped" in packet["effect"]
    good = _signed(packet, ask.cred)
    altered = json.loads(json.dumps(packet))
    altered["content"][f"task/{a['subject']['id']}"]["objective"] = "something harmless"
    other = ask.escalate()
    ask.port.decide(ask.record(other))
    foreign = json.loads((ask.dir.parent / other / "packet.json").read_text())
    bad = {"not JSON": b"", "unsigned": json.dumps({"body": good["body"]}).encode(),
           "an edited verdict": json.dumps({**good, "body": {**good["body"], "verdict": "DENY"}}).encode(),
           "an altered packet, signed for the altered content": json.dumps(_signed(altered, ask.cred)).encode(),
           "another approval's decision": json.dumps(_signed(foreign, ask.cred)).encode(),
           "a key outside the register": json.dumps(_signed(packet, ask.outsider)).encode()}
    for n, (what, raw) in enumerate(bad.items(), 1):
        f = ask.dir / "decision.json"
        f.write_bytes(raw)
        os.utime(f, (1, 1))
        assert ask.port.decide(a) is None and ask.record()["state"] == "REQUESTED", what
        assert len(ask.port.refused) == n and not f.exists() and (ask.dir / "refused.txt").read_text().strip(), what
    # the packet file on the runner is never read back: rewriting it changes nothing
    (ask.dir / "packet.json").write_text(json.dumps(altered))
    (ask.dir / "decision.json").write_text(json.dumps(good))
    assert ask.port.decide(a) is None
    rec = ask.record()
    assert rec["state"] == "GRANTED" and rec["approver"]["id"] == RR.OWNER_ID, rec
    assert rec["decision_binding"]["item"] == ask.rid and rec["decision_binding"]["signer"] == RR.OWNER_ID
    assert ask.asked == [ask.rid, other]                          # the operator is asked once per ask, not per round


def test_an_expired_ask_is_not_granted_by_a_late_signature(ask):
    a = ask.record()
    ask.port.decide(a)
    packet = json.loads((ask.dir / "packet.json").read_text())
    (ask.dir / "decision.json").write_text(json.dumps(_signed(packet, ask.cred)))
    ask.p.clock.advance(days=30)
    assert ask.port.decide(a) is None
    assert ask.record()["state"] != "GRANTED" and "expired" in ask.port.refused[0]["reason"]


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
