"""S5.4.3 on the composed plane (FR-TG-14; LLD C03.12): two builders at work, coordinating through records of the control plane.

Rests on CR-0150 (the record and the proposal kind are not in the frozen contracts), so nothing here counts for acceptance before its
approval. Trust: the sender's lease inside the committing transaction and the design controller's records. Probed: an old token, another
run, another task's name, a request on an interface that is not there or was changed meanwhile, the same message twice, other words."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, PolicyDenied, ReadView, Unavailable, ValidationError, new_id, thaw
from asmh.sched.parallel.coordination import KINDS, MAX_NOTICES, RECORD, Coordination, body_problems, document
from tests.dev import test_integration_flow as IF
from tests.dev.test_p2_ancestor_adaptation import adder, build, commit, end, only, page, report
from tests.dev.test_phase2_design import review_design
from tests.dev.test_p5_parallel_builders import CONTROLLER, at_work, put, why, world


class Pair:
    """A builds the report, B the adding call; both at work beside each other."""

    def __init__(self, phase=5):
        self.p = p = world()
        self.a, self.b = build(p, p.c[2]), build(p, p.c[1])
        p.tick()
        assert at_work(p, self.a, self.b) == sorted([self.a, self.b])
        self.tok = {t: IF.run_task(p, t) for t in (self.a, self.b)}
        self.co = Coordination(p.eng, clock=p.clock.iso, now=p.cp.leases.now, enabled_phase=phase)

    def run(self, t):
        return self.p.proj("task", t).data["current_run_id"]

    def send(self, frm, kind, subject, ack=(), key="k1", **kw):
        return self.co.submit(self.p.prj, frm, kw.get("run", self.run(frm)), kw.get("token", self.tok[frm]),
                              {"kind": kind, "subject": subject, "body": kw.get("text", "amounts need a currency"), "needs_ack_from": list(ack)}, key=key)

    def notice(self, n):
        return thaw(self.p.proj(f"record:{RECORD}", n.entity_id).data)

    def designs(self):
        return [t for t in self.p.tasks("DESIGN") if any(r["type"] == "COORDINATION_NOTICE" for r in t.data.get("reason") or ())]


ADD = {"type": "INTERFACE", "interface_id": "IF-ADD"}


def test_worker_b_is_stopped_and_planned_again_when_the_interface_change_a_asked_for_is_accepted():
    """AT-FR-TG-14."""
    w = Pair()
    p = w.p
    n = w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD, ack=[w.b])
    # the request changes nothing: both go on, the design owner has a task that cites it
    assert [p.state("task", t) for t in (w.a, w.b)] == ["RUNNING", "RUNNING"]
    (d,) = w.designs()
    assert d.data["role"] == "planner" and thaw(d.data["reason"]) == [{"type": "COORDINATION_NOTICE", "id": n.entity_id, "interface": "IF-ADD"}]
    with p.eng.store.read() as u:
        assert [x["id"] for x in w.co.for_task(ReadView(u), d)] == [n.entity_id]
    assert w.co.step(p.prj) == [f"INTERFACE_CHANGE_REQUEST {n.entity_id} ROUTED"] and w.co.step(p.prj) == []
    assert "design tasks" in why(p, build(p, p.c[1]), w.a)                       # and no further builder starts on a contract in question
    # the design owner's answer: another contract of IF-ADD
    plans = {t.entity_id for t in p.tasks("PLANNING")}
    commit(p, only(p, page([p.c[0]]), adder([p.c[1]], op="POST /costs"), report([p.c[2]])), task=d.entity_id)
    end(p, d.entity_id)
    for _ in range(4):
        p.cp.design_compiler.step(p.prj)
    assert p.state("task", w.b) == "INVALIDATED" and p.state("execution_run", w.run(w.b)) in ("CANCELLING", "CANCELLED")
    assert p.state("task", w.a) == "RUNNING"                                     # what the change does not touch goes on
    assert {t.entity_id for t in p.tasks("PLANNING")} - plans                    # planned again
    with pytest.raises(Conflict):
        w.send(w.b, "CLARIFICATION", ADD, key="late")                            # B's old lease says nothing any more


def test_an_accepted_change_reaches_what_is_running_and_what_is_finished_and_both_are_planned_again():
    """AT-FR-TG-14, LLD C03.12: "invalidates every RUNNING or SUCCEEDED task built against I@v". Of four tasks two were built on the old
    contract, one running and one finished; one waits for the finished one; the report has nothing to do with it."""
    w = Pair()
    p = w.p
    done, after, other = build(p, p.c[1], "SUCCEEDED"), None, build(p, p.c[2], "SUCCEEDED")
    after = build(p, p.c[0], depends=[done])
    old_run, old_token = w.run(w.b), w.tok[w.b]
    n = w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD)
    v1 = w.notice(n)["subject"]["interface_version"]
    (d,) = w.designs()
    w.co.step(p.prj)
    assert [p.state("task", t) for t in (w.b, done)] == ["RUNNING", "SUCCEEDED"]                    # the request alone stops nothing
    seen = {t.entity_id for t in p.tasks("PLANNING")}
    commit(p, only(p, page([p.c[0]]), adder([p.c[1]], op="POST /costs"), report([p.c[2]])), task=d.entity_id)
    end(p, d.entity_id)
    for _ in range(4):
        p.cp.design_compiler.step(p.prj)
    assert [p.state("task", t) for t in (w.b, done, after)] == ["INVALIDATED"] * 3
    assert [p.state("task", t) for t in (w.a, other)] == ["RUNNING", "SUCCEEDED"]                    # what does not rest on it stays
    b = p.proj("task", w.b).data
    assert p.state("execution_run", old_run) in ("CANCELLING", "CANCELLED") and not b.get("lease_id")
    with pytest.raises(Conflict):                                                                    # the stopped run has no say any more
        w.send(w.b, "CLARIFICATION", ADD, key="late", run=old_run, token=old_token)
    plans = [t for t in p.tasks("PLANNING") if t.entity_id not in seen]
    assert plans and all(t.state in ("PENDING", "READY", "LEASED") for t in plans)                   # and the work is planned again
    assert w.co.step(p.prj) == [] and w.notice(n)["status"] == "ROUTED"                             # answered once the new design passed its review
    review_design(p)
    assert w.co.step(p.prj) == [f"INTERFACE_CHANGE_REQUEST {n.entity_id} CLOSED ACCEPTED"]
    new = w.send(w.a, "CLARIFICATION", ADD, key="after")
    assert w.notice(new)["subject"]["interface_version"] != v1 == w.notice(n)["subject"]["interface_version"]     # each notice keeps its version


def test_a_request_the_design_owner_does_not_follow_ends_refused_and_nobody_is_stopped():
    """AT-FR-TG-14."""
    w = Pair()
    n = w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD)
    (d,) = w.designs()
    w.co.step(w.p.prj)
    end(w.p, d.entity_id)
    assert w.co.step(w.p.prj) == [f"INTERFACE_CHANGE_REQUEST {n.entity_id} CLOSED REFUSED"]
    assert [w.p.state("task", t) for t in (w.a, w.b)] == ["RUNNING", "RUNNING"]


def test_every_kind_of_notice_is_a_typed_record_with_its_version(monkeypatch):
    """AT-FR-TG-14: the six kinds of the requirement, no other; each recorded by the control plane and valid by the schema of CR-0150."""
    w = Pair()
    done, merged = build(w.p, w.p.c[1], "SUCCEEDED"), new_id("art")
    w.p.eng.put_record("merge_request", merged, {"task": done, "status": "MERGED"}, project_id=w.p.prj, actor=CONTROLLER, idempotency_key="mr")
    w.p.eng.put_record("verified_baseline", new_id("art"), {"sequence": 2, "commit": "e" * 40, "tree": "f" * 40, "merge_request": merged},
                       project_id=w.p.prj, actor=CONTROLLER, idempotency_key="vb")
    task, sent = lambda t: {"type": "TASK", "task_id": t}, {}                                        # noqa: E731
    for kind, frm, subject in (("BLOCKER", w.a, task(w.b)), ("CLARIFICATION", w.a, ADD), ("DEPENDENCY_READY", w.a, task(done)),
                               ("INTERFACE_CHANGE_REQUEST", w.a, ADD), ("HANDOFF", w.b, task(w.b)), ("CANCELLATION", w.a, task(w.a))):
        sent[kind] = w.send(frm, kind, subject, key=kind)
    assert set(sent) == set(KINDS) == {"BLOCKER", "INTERFACE_CHANGE_REQUEST", "DEPENDENCY_READY", "CLARIFICATION", "CANCELLATION", "HANDOFF"}
    w.co.step(w.p.prj)
    for kind, n in sent.items():
        p = w.p.proj(f"record:{RECORD}", n.entity_id)
        doc = document(p.entity_id, w.p.prj, p.version, p.data)
        assert (doc["kind"], doc["version"], ("interface_version" in doc["subject"])) == (kind, p.version, doc["subject"]["type"] == "INTERFACE")
    for change in ({"status": "DONE"}, {"kind": "CHAT"}, {"chat": "hello"}, {"subject": dict(ADD)}):         # the version of the interface left out
        with pytest.raises(ValidationError, match="no coordination notice"):
            document(p.entity_id, w.p.prj, 1, {**thaw(p.data), **change})


def test_only_the_live_run_of_a_build_task_sends_notices():
    w = Pair()
    for kw in ({"token": w.tok[w.a] + 1}, {"token": str(w.tok[w.a])}, {"token": None}, {"token": True}, {"run": w.run(w.b)}, {"run": new_id("run")}):
        with pytest.raises(Conflict):
            w.send(w.a, "CLARIFICATION", ADD, **kw)
    (design, *_rest) = w.p.tasks("DESIGN")
    with pytest.raises(PolicyDenied):
        w.co.submit(w.p.prj, design.entity_id, "run_x", 1, {"kind": "CLARIFICATION", "subject": ADD, "body": "x", "needs_ack_from": []}, key="k")
    w.p.clock.advance(days=30)
    with pytest.raises(Conflict):
        w.send(w.a, "CLARIFICATION", ADD)
    assert w.p.listing(f"record:{RECORD}") == []


def test_a_worker_cannot_end_another_workers_task_and_giving_up_its_own_leases_it_again():
    w = Pair()
    for kind in ("CANCELLATION", "HANDOFF"):
        with pytest.raises(PolicyDenied):
            w.send(w.a, kind, {"type": "TASK", "task_id": w.b})
    run = w.run(w.a)
    w.send(w.a, "HANDOFF", {"type": "TASK", "task_id": w.a})
    t = w.p.proj("task", w.a)
    assert t.state == "READY" and not t.data.get("lease_id") and t.data["lease_expiries"] == 1 and w.p.state("task", w.b) == "RUNNING"
    w.p.tick()
    assert w.p.state("task", w.a) == "LEASED" and w.run(w.a) != run


def test_a_dependency_is_ready_only_when_it_is_in_the_product():
    w = Pair()
    done, never = build(w.p, w.p.c[1]), build(w.p, w.p.c[1], "SUCCEEDED")                # never: verified, but nobody asked for its merge
    put(w.p, done, "SUCCEEDED")
    w.p.eng.put_record("merge_request", new_id("art"), {"task": done, "status": "AUTHORISED"}, project_id=w.p.prj, actor=IF.SVC,
                       idempotency_key="mr")
    for t in (w.b, done, never):
        with pytest.raises(PolicyDenied):
            w.send(w.a, "DEPENDENCY_READY", {"type": "TASK", "task_id": t}, ack=[w.b])


@pytest.mark.parametrize("subject, ack, error", [
    ({"type": "INTERFACE", "interface_id": "IF-GONE"}, (), "not in the design"),
    ({"type": "TASK", "task_id": "tsk_x"}, (), "subject of INTERFACE_CHANGE_REQUEST"),
    ({**ADD, "interface_version": "sha256:0"}, (), "exactly type"),
    (ADD, ("tsk_other",), "no task of this project"), (ADD, ("SELF",), "cannot acknowledge")])
def test_a_request_about_what_is_not_there_is_refused(subject, ack, error):
    w = Pair()
    with pytest.raises(ValidationError, match=error):
        w.send(w.a, "INTERFACE_CHANGE_REQUEST", subject, ack=[w.a if x == "SELF" else x for x in ack])
    assert w.designs() == []


def test_the_same_message_is_one_notice_and_other_words_under_its_key_are_refused():
    w = Pair()
    one, two = w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD), w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD)
    assert one.entity_id == two.entity_id and len(w.designs()) == 1
    with pytest.raises(Conflict):
        w.send(w.a, "INTERFACE_CHANGE_REQUEST", ADD, text="something else")
    for i in range(MAX_NOTICES - 1):
        w.send(w.a, "CLARIFICATION", ADD, key=f"n{i}")
    with pytest.raises(PolicyDenied):
        w.send(w.a, "CLARIFICATION", ADD, key="one too many")


def test_an_acknowledgement_is_what_the_control_plane_put_into_the_run():
    w = Pair()
    n = w.send(w.a, "BLOCKER", ADD, ack=[w.b])
    with w.p.eng.store.read() as u:
        view = ReadView(u)
        (told,) = w.co.for_task(view, view.projection("task", w.b))
        assert w.co.for_task(view, view.projection("task", w.a)) == []
    assert (told["id"], told["from_task"], told["body"]) == (n.entity_id, w.a, "amounts need a currency")
    with pytest.raises(Conflict):
        w.co.told(n.entity_id, w.b, w.run(w.a))
    w.co.told(n.entity_id, w.b, w.run(w.b))
    w.co.told(n.entity_id, w.b, w.run(w.b))
    d = w.notice(n)
    assert d["status"] == "ACKNOWLEDGED" and [a["task_id"] for a in d["acks"]] == [w.b]
    document(n.entity_id, w.p.prj, 2, d)


def test_below_phase_5_a_notice_is_refused():
    w = Pair(phase=4)
    with pytest.raises(Unavailable):
        w.send(w.a, "CLARIFICATION", ADD)
    assert w.co.step(w.p.prj) == [] and w.p.listing(f"record:{RECORD}") == []


@pytest.mark.parametrize("change", [{"kind": "CHAT"}, {"body": "  "}, {"body": "x" * 4001}, {"body": 3}, {"needs_ack_from": "tsk_1"},
                                    {"needs_ack_from": ["t", "t"]}, {"status": "CLOSED"}, {"from_task": "tsk_1"}, {"subject": None},
                                    {"subject": {"type": "INTERFACE", "task_id": "t"}}])
def test_a_body_with_anything_else_in_it_is_no_notice(change):
    good = {"kind": "BLOCKER", "subject": dict(ADD), "body": "x", "needs_ack_from": []}
    assert body_problems(good) == [] and body_problems({**good, **change})


def test_the_committer_takes_the_sender_from_the_run_and_not_from_the_proposal():
    from types import SimpleNamespace as NS

    from asmh.sched.parallel.api import coordination_committers
    from asmh.sched.proposals import ProposalContext
    w = Pair()
    submit = coordination_committers(w.co)["coordination_notice.submit"]
    run = NS(project_id=w.p.prj, task_id=w.a, run_id=w.run(w.a))
    proposal = {"idempotency_key": "p1", "fencing_token": w.tok[w.a], "task_id": w.b,
                "body": {"kind": "CLARIFICATION", "subject": ADD, "body": "which currency?", "needs_ack_from": [w.b]}}
    got = submit(ProposalContext(proposal, run, {}))
    assert w.p.proj(got.entity, got.id).data["from_task"] == w.a and got.version == 1
