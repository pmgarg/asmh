"""S3.1.1 in the merge path (FR-IN-02, FR-TG-08): the integration worker delivers the verified candidate to the repository host, the merge
decision asks the host's pull request, and the worker waits, refuses or merges by the reason's code. The host here is a stand-in with the
adapter's three operations: the adapter itself is proven by its owner's tests, so this counts for the merge path only."""
from __future__ import annotations

import re
from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, Outage, PolicyDenied
from asmh.sched.integration import worker as W
from asmh.sched.integration.controller import HOST_HUMAN_WAITS, PLAN, REASON_KINDS
from asmh.sched.integration.worker import IntegrationWorker
from asmh.verify.api import Reason
from tests.dev import test_integration_controller as TIC
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_integration_worker import CLOCK, job
from tests.dev.test_verify_service import needs_grader

MERGE = "e" * 40
REQ = "req_01J00000000000000000000001"


class Host:
    """Stand-in: what a repository host adapter answers, and what it was asked."""

    def __init__(self):
        self.says, self.delivered, self.asked, self.fault, self.fresh = [], [], [], None, {"action": "CURRENT"}

    def refresh(self):
        if isinstance(self.fresh, Exception):
            raise self.fresh
        return self.fresh

    def deliver(self, task_id, commit, *, requirement_ids, evidence_ids, integrated=None):
        if self.fault:
            raise self.fault
        self.delivered.append((task_id, commit, list(requirement_ids), list(evidence_ids), integrated))

    def review(self, task_id, commit, target_revision):
        self.asked.append((task_id, commit, target_revision))
        return list(self.says)


class Waits:
    """Records which rounds the worker counts."""

    def __init__(self):
        self.counted, self.cleared = [], []

    def held(self, *_a):
        return False

    def owner_granted(self, *_a):
        return False

    def observe(self, _pid, key, reason, *, details=None):
        self.counted.append((key, reason))
        return {"action": "WAIT_COUNTED"}

    def clear(self, _pid, key):
        self.cleared.append(key)


@pytest.fixture
def m(tmp_path, monkeypatch):
    verify = W.verify_merge_tree                             # the commit it ran on is kept only with a signed attempt, which this small world has not
    monkeypatch.setattr(W, "verify_merge_tree", lambda *a, **kw: replace(verify(*a, **kw), attempt_id="art_x", commit=MERGE))
    w, host, waits = World(tmp_path), Host(), Waits()
    monkeypatch.setattr(W, "_task", lambda _e, t: SimpleNamespace(data={"requirement_refs": [{"id": REQ, "version": 1}]}, state="SUCCEEDED", version=1))
    w.ctl.checks.host = host.review
    t = task()
    c = w.repo.commit("a", A)
    mr = w.request(t, c, "a")
    w.facts.ok(t, c)
    wk = IntegrationWorker(lambda pid: w.ctl if pid == TIC.PRJ else None, w.svc, job_of=job, clock=lambda: CLOCK, waits=waits,
                           repository_host_of=lambda pid: host if pid == TIC.PRJ else None)
    return SimpleNamespace(w=w, host=host, waits=waits, t=t, c=c, mr=mr, wk=wk, round=lambda: wk.work(TIC.PRJ))


@needs_grader
def test_at_fr_in_02_the_verified_candidate_is_delivered_with_its_ids_and_merged_only_after_the_hosts_yes(m):
    m.host.says = [Reason("HOST_APPROVAL_MISSING", "pull request 7 waits for a code owner")]
    (a,) = m.round()
    assert a["action"] == "WAITING" and "code owner" in a["reason"], a
    (d,) = m.host.delivered
    assert d[:3] == (m.t, m.c, [REQ]) and d[3] == [e["id"] for e in m.w.facts.evidence[m.t]] and d[3]
    assert d[4] == MERGE
    assert m.host.asked[-1] == (m.t, m.c, m.w.repo.host.head("main"))
    assert m.waits.counted == [] and m.w.ctl.requests[m.mr].intent is None           # a person is asked on the host: not counted
    m.host.says = []
    (a,) = m.round()
    assert a["action"] == "AUTHORISED", a


@needs_grader
def test_a_wait_that_no_person_ends_is_counted_also_beside_a_missing_approval(m):
    m.host.says = [Reason("HOST_APPROVAL_MISSING", "waits"), Reason("HOST_CHECK_WAITING", "check 'ci' has not finished")]
    (a,) = m.round()
    assert a["action"] == "WAITING" and [k for k, _ in m.waits.counted] == [f"merge:{m.mr}"], a


@needs_grader
@pytest.mark.parametrize("code", sorted(c for c in REASON_KINDS if c.startswith("HOST_") and REASON_KINDS[c] == PLAN))
def test_a_no_of_the_host_about_the_candidate_refuses_the_request(m, code):
    m.host.says = [Reason(code, "no")]
    (a,) = m.round()
    assert a["reasons"] == ["no"] and m.w.ctl.requests[m.mr].status == "REFUSED" and m.w.ctl.requests[m.mr].intent is None, a


@needs_grader
def test_a_delivery_that_is_refused_for_the_candidate_refuses_and_any_other_failure_waits(m):
    for fault in (Outage("the host did not answer"), Conflict("integrate and verify again"), PolicyDenied("no policy decision is composed"),
                  PolicyDenied("later", issues=[Reason("HOST_PROTECTION", "not protected")])):
        m.host.fault = fault
        (a,) = m.round()                                   # an outage of the host is not raised as one of the plane's own tooling
        assert "error" not in a and "pull request" in a["reason"], a
        assert a["action"] == "WAITING" and m.w.ctl.requests[m.mr].status == "AWAITING_VERIFICATION", a
        assert m.host.asked == []                          # nothing was authorised: the merge decision was not even asked
    assert len(m.waits.counted) == 4
    m.host.fault = PolicyDenied("no", issues=[Reason("HOST_AUTOMATION_CHANGED", "the candidate changes .github/workflows/ci.yml")])
    (a,) = m.round()
    assert m.w.ctl.requests[m.mr].status == "REFUSED" and "workflows" in a["reasons"][0], a


@needs_grader
def test_a_candidate_whose_merge_tree_fails_is_never_shown_to_the_host(m):
    m.w.repo.commit("main", TIC.B, new=False)
    (a,) = m.round()
    assert a["action"] == "REFUSED" and m.host.delivered == [], a


@needs_grader
def test_the_release_branch_is_read_once_per_round_and_a_rewritten_one_is_a_counted_wait(m):
    m.host.fresh = {"action": "REWRITTEN", "reason": "main does not continue the harness's"}
    m.host.says = [Reason("HOST_BEHIND", "main on the host is elsewhere")]
    first, merge = m.round()
    assert first["host"] == "REWRITTEN" and merge["action"] == "WAITING" and m.waits.counted[0][0] == "host:release-branch"
    m.host.fresh = Outage("down")
    assert m.round()[0]["action"] == "HOST_NOT_READ"
    m.host.fresh, m.host.says = {"action": "CURRENT"}, []
    (a,) = m.round()
    assert a["action"] == "AUTHORISED" and "host:release-branch" in m.waits.cleared, a


def test_every_reason_of_the_adapter_has_its_kind_here():
    from asmh.api import integrations as I
    if not hasattr(I, "HOST_REASONS"):
        pytest.skip("the adapter (S3.1.1) is not on this branch yet")
    mine = {c: k for c, k in REASON_KINDS.items() if c.startswith("HOST_")}
    assert mine == dict(I.HOST_REASONS) and HOST_HUMAN_WAITS == I.HUMAN_WAITS
    assert all(re.fullmatch(r"HOST_[A-Z_]+", c) for c in mine)
