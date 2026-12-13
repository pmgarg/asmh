"""CR-0012 (owner-approved 2026-12-13, owner conditions C1-C6): the scoped evaluation operator `asmh-eval-operator`
may pass the A01/A02 guards approver_authorised and separation_of_duties for DISCOVERY (owner/product_owner), SPEC
(owner) and REVIEW (reviewer) approvals ONLY on evaluation projects created by the trial runner whose protocol is
owner-approved and includes the current operator-rule digest (port), and never as requester or author. Every other
approval stays human-only.

Frozen K5 requires a decided approval's `approver.kind` to be `human`; an operator-decided record is validated against
the CR-0012 K5 overlay (packaged byte copy), every other record against the frozen schema, BEFORE the transition
commits. That evaluation data exists only on trial-runner-created projects and never changes is the engine's check
(WS-A asmh.core evaluation_refusal, tests/dev/test_evaluation_projects.py)."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.core.interfaces import PolicyDenied, PreconditionFailed, ValidationError, new_id
from asmh.core.transitions import Command
from asmh.core.store import InMemoryStateStore, SqliteStateStore
import hashlib
from pathlib import Path

from asmh.policy.api import EVAL_OPERATOR_ACTOR, EVAL_OPERATOR_ID, Directory
from tests.dev.policy_fixtures import PRJ
from tests.dev.test_approvals import DIRECTORY, SVC, World

OP = dict(EVAL_OPERATOR_ACTOR)
OTHER = new_id("prj")
TRIAL_RUNNER = {"id": "asmh-trial-runner", "kind": "service"}             # asmh.core.api.TRIAL_RUNNER (WS-A)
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


def world(store, *, evaluation=EVAL, rule="default", directory=DIR):
    r = Rule() if rule == "default" else rule
    w = World(store, directory=directory, operator_rule_current=r)
    w.rule = r
    data = {"evaluation": dict(evaluation)} if evaluation is not None else {}
    creator = TRIAL_RUNNER if evaluation is not None else SVC       # the engine lets only the trial runner set it
    w.engine.create("project", PRJ, project_id=PRJ, actor=creator, idempotency_key="p", data=data)
    return w


def review_subject(w, record="research_plan", project=PRJ):
    aid = new_id("art")
    w.engine.put_record(record, aid, {"title": "plan"}, project_id=project, actor=SVC, idempotency_key="r")
    w.binds["artifact"][aid] = {"artifact_digests": ["sha256:" + "2" * 64]}
    return aid


def req(w, kind="SPEC", role=None, requested_by=None, authors=(), subject=None):
    if role is None and kind in ("REVIEW", "TEST_REVIEW"):
        role = "reviewer"
    if subject is None and kind == "REVIEW":
        subject = ("artifact", review_subject(w))
    if subject is None:
        rid = w.requirement()
        subject = ("requirement", rid)
    b = w.binds[subject[0]][subject[1]]
    return w.svc.request(project_id=PRJ, kind=kind, scope={"action": f"approve.{kind}",
                                                          "target": f"{subject[0]}/{subject[1]}"},
                         binds=b, subject=subject,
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


@pytest.mark.parametrize("kind, role", [("SPEC", "owner"), ("DISCOVERY", "owner"), ("REVIEW", "reviewer"),
                                        ("TEST_REVIEW", "reviewer")])
def test_operator_decides_the_cr_0012_kinds_on_an_evaluation_project(store, kind, role):
    w = world(store)
    a = req(w, kind, role)
    assert grant(w, a).state == "GRANTED"
    assert w.rule.seen and w.rule.seen[-1] == EVAL
    d = req(w, kind, role)
    assert decide(w, d, "A02").state == "DENIED"                             # the frozen rule may also deny


@pytest.mark.parametrize("kind", ["SPEC", "DISCOVERY", "REVIEW", "TEST_REVIEW"])
def test_service_records_operator_decisions_against_the_cr_0012_overlay(store, kind):
    w = world(store)
    a = req(w, kind)
    w.svc.grant(a, OP, w.svc.record(a)["binds_digest"])
    rec = w.svc.record(a)
    assert rec["state"] == "GRANTED" and rec["approver"] == OP              # recorded as a service, never human
    d = req(w, kind)
    w.svc.deny(d, OP)
    assert w.svc.record(d)["approver"] == OP and w.svc.record(d)["state"] == "DENIED"


def test_overlay_never_admits_a_human_or_another_kind():
    from asmh.policy.approvals import _check_k5, _operator_validator
    base = {"id": new_id("apr"), "version": 2, "project_id": PRJ, "record_type": "APPROVAL", "kind": "SPEC",
            "state": "GRANTED", "data_class": "EVIDENCE_AUDIT", "scope": {"action": "approve.SPEC", "target": "x"},
            "binds": {}, "binds_digest": "sha256:" + "3" * 64, "required_role": "owner",
            "created_at": "2026-12-13T00:00:00.000Z", "created_by": {"id": "pat", "kind": "human"},
            "expires_at": "2026-12-14T00:00:00.000Z", "decided_at": "2026-12-13T01:00:00.000Z"}
    _check_k5({**base, "approver": OP})                                       # operator record: overlay
    _check_k5({**base, "approver": OP, "kind": "TEST_REVIEW", "required_role": "reviewer"})   # amendment 2
    _check_k5({**base, "approver": {"id": "olivia", "kind": "human"}})         # human record: frozen schema
    assert list(_operator_validator().iter_errors({**base, "approver": {"id": "olivia", "kind": "human"}}))
    for bad in ({"kind": "ASK", "required_role": "owner"}, {"kind": "SPEC", "required_role": "product_owner"},
                {"kind": "REVIEW", "required_role": "owner"}, {"kind": "ESCALATION", "required_role": "owner"},
                {"kind": "TEST_REVIEW", "required_role": "owner"}):
        with pytest.raises(ValidationError, match="K5"):
            _check_k5({**base, "approver": OP, **bad})
    with pytest.raises(ValidationError, match="K5"):                          # the operator named as a human
        _check_k5({**base, "approver": {"id": EVAL_OPERATOR_ID, "kind": "human"}})


OVERLAY_SHA256 = "9413ea681673e7a847b9c48ebc4ce0fcd77ceb09f82eba51ceb12fe6f0433c95"   # governance 2924faa (amendment 2)


def test_packaged_overlay_is_the_cr_0012_governance_text():
    root = Path(__file__).resolve().parents[2]
    packaged = (root / "asmh/policy/contracts/approval.cr-0012.schema.json").read_bytes()
    assert hashlib.sha256(packaged).hexdigest() == OVERLAY_SHA256
    gov = root / "governance/change-requests/CR-0012.approval-operator.schema.json"
    if gov.exists():                       # on branches that carry governance (integration, main): byte-identical
        assert gov.read_bytes() == packaged


def test_operator_reviews_only_research_plans_and_design_records_of_its_project(store):
    w = world(store)
    assert grant(w, req(w, "REVIEW", subject=("artifact", review_subject(w, "design_compilation")))).state == "GRANTED"
    for subj in (("artifact", review_subject(w, "merge_request")), ("artifact", review_subject(w, project=OTHER))):
        with pytest.raises(PreconditionFailed):
            grant(w, req(w, "REVIEW", subject=subj))
    w.binds["requirement"]["x"] = {}
    rid = w.requirement()
    with pytest.raises(PreconditionFailed):
        grant(w, req(w, "REVIEW", subject=("requirement", rid)))


@pytest.mark.parametrize("kind", ["SPEC", "DISCOVERY", "REVIEW", "TEST_REVIEW"])
def test_refused_on_a_non_evaluation_project(store, kind):
    w = world(store, evaluation=None)
    with pytest.raises(PreconditionFailed):
        grant(w, req(w, kind))


@pytest.mark.parametrize("bad", [{"protocol_digest": "", "trial_id": "t", "arm": "F"}, {"trial_id": "t", "arm": "F"},
                                 {"protocol_digest": "sha256:" + "1" * 64, "trial_id": "t"}])
def test_refused_without_complete_evaluation_data(store, bad):
    # the engine (WS-A evaluation_refusal) may already refuse the malformed data at create; otherwise the guard does
    try:
        w = world(store, evaluation=bad)
    except PolicyDenied:
        return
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
                                        ("TEST_REVIEW", "owner"), ("REVIEW", "owner"),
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
