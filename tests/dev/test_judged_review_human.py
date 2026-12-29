"""Owner decision 2026-12-15 09:03 UTC ("Human review of the source"): a JUDGED code review of the source (every
specification prohibition is a critical item of one, FR-VR-17) is decided in phase 1 by a HUMAN reviewer through B's
approval, bound to the exact source snapshot and checklist; never the evaluation operator, a service, an agent or a
stand-in. Runs the real oracle path (asmh.verify.oracles.run_checks) with the port on A's composed Platform and B's
ApprovalService."""
from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, ValidationError, record_digest, thaw
from asmh.verify import oracles as OR
from asmh.verify import product_validation as PV
from asmh.verify.api import HumanJudgedReview, judged_review_binds
from tests.dev import test_integration_flow as IF

PR = "req_01J00000000000000000000001.PR1"
REVIEW = {"id": "review", "criteria": ["req_01J00000000000000000000001.AC1"], "channel": "API", "actions": [],
          "corroborate": [{"op": "source"}],
          "oracle": {"type": "JUDGED", "family": "code-review",
                     "checklist": [{"item": "no in-memory storage", "critical": True, "prohibition": PR},
                                   {"item": "readable names", "critical": False}]}}
ROLES = {"rita": {"reviewer"}, "quinn": {"qa"}, "olivia": {"owner"}}
OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}


@dataclass(frozen=True)
class Snap:
    commit: str
    tree: str

    @property
    def digest(self) -> str:
        return record_digest({"commit": self.commit, "tree": self.tree})


def act(a):
    return {"status": 200, "body": "source listing", "t_ms": 1}


class W:
    def __init__(self, binds=True):
        self.p = IF.Platform(InMemoryStateStore())
        IF.to_requirements(self.p)
        if binds:
            self.p.cp.subject_binds["judged_review"] = judged_review_binds     # A composes this
        self.port = HumanJudgedReview(self.p.eng, self.p.approvals, human_roles=lambda i: ROLES.get(i, set()))

    def check(self, snap, review=REVIEW):
        (r,) = OR.run_checks(act, {"checks": [review]}, self.port.bind(self.p.prj, snap))
        return r

    def pending(self, snap, review=REVIEW):
        out = self.port.bind(self.p.prj, snap)(review, [])
        assert out["qualified"] is False
        return out


S1 = Snap("a" * 40, "b" * 40)


def test_without_a_human_decision_the_check_is_unverifiable_and_one_review_is_requested():
    w = W()
    for _ in range(3):
        r = w.check(S1)
        assert r["verdict"] == "UNVERIFIABLE" and "awaiting a human review" in r["reason"]  # AT-FR-SM-14: NEGATIVE judged-check-without-the-human-review-never-passes
    with w.p.eng.store.read() as u:
        aps = [a for a in ReadView(u).projections("approval") if a.data.get("kind") == "REVIEW"
               and (a.data.get("subject") or {}).get("type") == "judged_review"]
    assert len(aps) == 1 and aps[0].state == "REQUESTED" and aps[0].data["required_role"] == "reviewer"


def test_a_human_reviewer_decides_pass_and_fail_bound_to_the_exact_snapshot():
    w = W()
    pend = w.pending(S1)
    w.port.decide(w.p.prj, pend["review"], IF.REVIEWER, {"no in-memory storage": "PASS", "readable names": "FAIL"})
    assert w.p.approvals.record(pend["approval"])["state"] == "GRANTED"
    r = w.check(S1)
    assert r["verdict"] == "PASS"                                      # a non-critical FAIL never decides  # AT-FR-SM-14: POSITIVE judged-check-completes-with-the-human-reviewers-decision
    w2 = W()
    pend = w2.pending(S1)
    w2.port.decide(w2.p.prj, pend["review"], IF.REVIEWER, {"no in-memory storage": "FAIL", "readable names": "PASS"},
                   notes="The orders live in a dict.")
    assert w2.p.approvals.record(pend["approval"])["state"] == "DENIED"
    assert w2.p.proj("approval", pend["approval"]).data["decision_notes"] == "The orders live in a dict."
    assert w2.check(S1)["verdict"] == "FAIL"
    # another snapshot (one changed file) or another checklist is a new review: the old verdict does not carry over
    assert w.check(Snap("a" * 40, "c" * 40))["verdict"] == "UNVERIFIABLE"
    other = {**REVIEW, "oracle": {**REVIEW["oracle"], "checklist": REVIEW["oracle"]["checklist"][:1]}}
    assert w.check(S1, other)["verdict"] == "UNVERIFIABLE"


@pytest.mark.parametrize("who", [OPERATOR, {"id": "asmh-eval-operator", "kind": "human"},
                                 {"id": "builder", "kind": "agent_role"}, {"id": "asmh-control-plane", "kind": "service"},
                                 {"id": "mallory", "kind": "human"}])
def test_the_operator_a_service_an_agent_or_a_human_without_the_role_never_decides(who):
    w = W()
    pend = w.pending(S1)
    with pytest.raises(PolicyDenied):  # AT-FR-SM-14: NEGATIVE judged-check-decision-refused-without-an-entitled-human-reviewer
        w.port.decide(w.p.prj, pend["review"], who, {"no in-memory storage": "PASS", "readable names": "PASS"})
    assert w.check(S1)["verdict"] == "UNVERIFIABLE"


def test_a_verdict_must_cover_every_item_with_a_known_value():
    w = W()
    pend = w.pending(S1)
    for items in ({"no in-memory storage": "PASS"}, {"no in-memory storage": "OK", "readable names": "PASS"},
                  {"no in-memory storage": "PASS", "readable names": "PASS", "extra": "PASS"}):
        with pytest.raises(ValidationError):
            w.port.decide(w.p.prj, pend["review"], IF.REVIEWER, items)
    assert w.check(S1)["verdict"] == "UNVERIFIABLE"


def test_a_recorded_verdict_without_the_same_humans_approval_decision_never_counts():
    """The record says DECIDED, but the approval was decided by someone else (or not at all): not qualified."""
    w = W()
    pend = w.pending(S1)
    with w.p.eng.store.read() as u:
        p = ReadView(u).projection("record:judged_review", pend["review"])
    d = thaw(p.data)
    w.p.eng.put_record("judged_review", pend["review"],
                       {**d, "status": "DECIDED", "items": {"no in-memory storage": "PASS", "readable names": "PASS"},
                        "decided_by": {"kind": "human", "id": "olivia"}, "approval": pend["approval"]},
                       project_id=w.p.prj, actor=IF.SVC, idempotency_key="forged", expected_version=p.version)
    assert w.check(S1)["verdict"] == "UNVERIFIABLE"                     # approval still REQUESTED
    w.p.grant(pend["approval"], IF.REVIEWER)                           # decided by another human than the record names
    assert w.check(S1)["verdict"] == "UNVERIFIABLE"


def test_a_qa_human_without_bs_reviewer_role_is_refused_by_b():
    w = W()
    pend = w.pending(S1)
    with pytest.raises(Exception):
        w.port.decide(w.p.prj, pend["review"], IF.QA_HUMAN, {"no in-memory storage": "PASS", "readable names": "PASS"})
    assert w.p.approvals.record(pend["approval"])["state"] == "REQUESTED"


def test_product_validation_binds_the_port_to_its_project_and_snapshot(monkeypatch):
    seen = {}

    class Box:
        def __init__(self, snapshot, manifest, services, **kw):
            self.log, self.artifact, self.session = [], "sha256:" + "0" * 64, "s"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def act(self, a):
            return {}

        def separation(self):
            return {}

    def validate(manifest, act_, judge, names=None, timing=None):
        seen["judge"] = judge
        return {}

    monkeypatch.setattr(PV, "ProductSandbox", Box)
    monkeypatch.setattr(PV.J, "validate", validate)
    monkeypatch.setattr(PV.J, "derive_product_verdict", lambda obs, m: {"verdict": "PASS", "reasons": []})
    monkeypatch.setattr(PV, "sandbox_isolated", lambda sep, s: [])
    monkeypatch.setattr(PV, "screenshot_problems", lambda log, browser: [])
    w = W()
    svc = PV.ProductValidationService.__new__(PV.ProductValidationService)
    svc.project_id, svc.judge, svc.runner, svc.image, svc.services, svc.browser_image = \
        w.p.prj, w.port, None, None, {}, None
    svc._run(S1, SimpleNamespace(manifest={}), packaged=False)
    assert seen["judge"].project_id == w.p.prj and seen["judge"].snapshot == S1
