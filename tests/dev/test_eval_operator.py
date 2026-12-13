"""CR-0012 (owner-approved 2026-12-13, owner conditions C1-C6): the scoped evaluation operator `asmh-eval-operator`
may pass the A01/A02 guards approver_authorised and separation_of_duties for DISCOVERY (owner/product_owner), SPEC
(owner) and REVIEW (reviewer) approvals ONLY on evaluation projects created by the trial runner whose protocol is
owner-approved and includes the current operator-rule digest (port), and never as requester or author. Every other
approval stays human-only.

K5 (frozen) requires a decided approval's `approver.kind` to be `human`; the operator is never recorded as human, so
ApprovalService refuses an operator decision BEFORE the transition commits until an owner-approved K5 overlay allows
it. The guard behaviour is therefore exercised on the transition engine directly."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.core.interfaces import PreconditionFailed
from asmh.core.transitions import Command
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.policy.api import EVAL_OPERATOR_ACTOR, EVAL_OPERATOR_ID, TRIAL_RUNNER, Directory
from tests.dev.policy_fixtures import PRJ
from tests.dev.test_approvals import DIRECTORY, SVC, World

OP = dict(EVAL_OPERATOR_ACTOR)
EVAL = {"protocol_digest": "sha256:" + "1" * 64, "trial_id": "trial-1", "arm": "F"}
DIR = Directory({**DIRECTORY.principals, EVAL_OPERATOR_ID: {"kind": "evaluation_operator", "roles": []}})


class Rule:
    def __init__(self):
        self.ok, self.seen = True, []

    def __call__(self, project_data):
        self.seen.append(project_data.get("evaluation"))
        return (True, "") if self.ok else (False, "operator rule digest is not in the protocol")


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def world(store, *, evaluation=EVAL, rule="default", directory=DIR, creator=TRIAL_RUNNER):
    r = Rule() if rule == "default" else rule
    w = World(store, directory=directory, operator_rule_current=r)
    w.rule = r
    data = {"evaluation": dict(evaluation)} if evaluation is not None else {}
    if creator is not None:
        data["created_by"] = dict(creator)              # stamped by the engine from the creating actor (WS-A)
    w.engine.create("project", PRJ, project_id=PRJ, actor=SVC, idempotency_key="p", data=data)
    return w


def req(w, kind="SPEC", role=None, requested_by=None, authors=()):
    rid = w.requirement()
    b = w.binds["requirement"][rid]
    return w.svc.request(project_id=PRJ, kind=kind, scope={"action": f"approve.{kind}", "target": f"requirement/{rid}"},
                         binds=b, subject=("requirement", rid),
                         requested_by=requested_by or {"id": "pat", "kind": "human"},
                         authors=authors, required_role=role)


def decide(w, a, tid="A01", actor=OP):
    p = w.state("approval", a)
    gi = {"approver": EVAL_OPERATOR_ID, **({"expected_binds_digest": p.data["binds_digest"]} if tid == "A01"
                                           else {"session": True})}
    return w.engine.transition(Command("approval", a, tid, p.version, dict(actor), f"{tid}:{p.version}", PRJ,
                                       guard_inputs=gi))


def grant(w, a):
    return decide(w, a)


@pytest.mark.parametrize("kind, role", [("SPEC", "owner"), ("DISCOVERY", "owner"), ("REVIEW", "reviewer")])
def test_operator_decides_the_cr_0012_kinds_on_an_evaluation_project(store, kind, role):
    w = world(store)
    a = req(w, kind, role)
    assert grant(w, a).state == "GRANTED"
    assert w.rule.seen and w.rule.seen[-1] == EVAL
    d = req(w, kind, role)
    assert decide(w, d, "A02").state == "DENIED"                             # the frozen rule may also deny


def test_service_refuses_operator_decisions_until_k5_allows_a_non_human_approver(store):
    w = world(store)
    a = req(w)
    with pytest.raises(PreconditionFailed, match="K5"):
        w.svc.grant(a, OP, w.svc.record(a)["binds_digest"])
    with pytest.raises(PreconditionFailed, match="K5"):
        w.svc.deny(a, OP)
    assert w.svc.record(a)["state"] == "REQUESTED"                          # nothing took effect


def test_refused_on_a_non_evaluation_project(store):
    w = world(store, evaluation=None)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w))


@pytest.mark.parametrize("creator", [None, {"id": "olivia", "kind": "human"},
                                     {"id": "asmh-trial-runner", "kind": "human"},
                                     {"id": "asmh-control-plane", "kind": "service"}])
def test_refused_when_the_evaluation_data_was_not_created_by_the_trial_runner(store, creator):
    w = world(store, creator=creator)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w))


@pytest.mark.parametrize("bad", [{"protocol_digest": "", "trial_id": "t", "arm": "F"}, {"trial_id": "t", "arm": "F"},
                                 {"protocol_digest": "sha256:" + "1" * 64, "trial_id": "t"}])
def test_refused_without_complete_evaluation_data(store, bad):
    w = world(store, evaluation=bad)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w))


def test_refused_with_a_stale_rule_digest_or_no_rule_port(store):
    w = world(store)
    w.rule.ok = False
    with pytest.raises(PreconditionFailed):
        grant(w, req(w))


def test_refused_without_a_composed_rule_port(store):
    w = world(store, rule=None)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w))


@pytest.mark.parametrize("kind, role", [("ASK", "security_approver"), ("ASK", "owner"), ("ESCALATION", "owner"),
                                        ("TEST_REVIEW", "reviewer"), ("REVIEW", "owner"),
                                        ("POLICY_CHANGE", "security_approver"),
                                        ("RISK_ACCEPTANCE", "owner"), ("HARNESS_PROMOTION", "owner"),
                                        ("SPEC", "product_owner")])
def test_refused_for_kinds_and_roles_outside_item_3(store, kind, role):
    w = world(store)
    a = req(w, kind, role)
    with pytest.raises(PreconditionFailed):
        grant(w, a)
    with pytest.raises(PreconditionFailed):
        decide(w, a, "A02")


def test_refused_as_requester_or_author(store):
    w = world(store)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w, requested_by=OP))
    with pytest.raises(PreconditionFailed):
        grant(w, req(w, authors=[EVAL_OPERATOR_ID]))


def test_refused_when_not_the_authenticated_actor_or_not_registered(store):
    w = world(store)
    a = req(w)
    for actor in ({"id": EVAL_OPERATOR_ID, "kind": "human"}, {"id": "olivia", "kind": "human"}):
        with pytest.raises(PreconditionFailed):      # presented as a human, or someone else naming the operator
            decide(w, a, actor=actor)
    w2 = world(InMemoryStateStore(), directory=DIRECTORY)                  # operator not in the directory
    with pytest.raises(PreconditionFailed):
        grant(w2, req(w2))
    impostor = Directory({**DIRECTORY.principals, EVAL_OPERATOR_ID: {"kind": "human", "roles": ["owner"]}})
    w3 = world(InMemoryStateStore(), directory=impostor)                   # registered with the wrong kind
    with pytest.raises(PreconditionFailed):
        grant(w3, req(w3))


def test_never_a_human_and_never_decides_waivers(store):
    assert not DIR.is_human(EVAL_OPERATOR_ID) and DIR.human_roles(EVAL_OPERATOR_ID) == frozenset()
    w = world(store)
    ctx = NS(entity=NS(data={"kind": "WAIVER", "required_role": "waiver_authority", "project_id": PRJ}),
             command=NS(guard_inputs={"approver": EVAL_OPERATOR_ID}, actor=OP, project_id=PRJ), machine="waiver",
             view=None, transition=NS(id="W02"))
    assert w.g.operator_allowed(ctx)[0] is False
