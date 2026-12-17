"""A's cp21 composed multi-task qualification test found two merge-path dead ends (S1.17.1, workstream D):

1. merge_decision refused every request whose target moved after the request, even after the worker had redone the
   integration verification (J03) on the new head, so a dependent task's merge was refused for good. Now a moved
   target is accepted once the integration verification is of the CURRENT head (integration_current still checks its
   revision, outcome and Git's merge tree; the binding names that head and reconcile checks it is the first parent).
2. An authorisation refusal left the SUCCEEDED task stranded. Now it goes back to planning (integration_refusal +
   T20, bounded by MAX_INTEGRATION_RETURNS) like a refused candidate fetch; an unreconciled side-effect intent on the
   target is a WAIT, not a refusal. Every merge check is unchanged."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.thread.api import sign_revocation
from tests.dev import test_integration_controller as TIC
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_integration_worker import worker
from tests.dev.test_merge_path_integrated import OWNER_SEC, m  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verify_service import needs_grader


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


@needs_grader
def test_a_target_that_moved_is_merged_after_integration_on_the_current_head(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    old = w.repo.host.head("main")
    moved = w.repo.commit("main", {"README.md": "another merge landed first\n"}, new=False)
    assert moved != old
    (a,) = worker(w).work(TIC.PRJ)
    assert a["action"] == "AUTHORISED", a
    r = w.ctl.requests[mr]
    assert r.target_revision_at_request == old and r.integration.record["target_revision"] == moved
    assert r.binding["target_revision"] == moved and r.binding["tree"] == r.integration.record["tree"]
    w.d.drain()
    (a,) = worker(w).work(TIC.PRJ)
    assert a["action"] == "MERGED", a
    assert w.repo.host.parents_of(a["merge_commit"]) == [moved, ca]          # merged onto the moved head


@needs_grader
def test_integration_on_an_old_head_is_still_refused(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)                                              # J03 on the head at request time
    w.repo.commit("main", {"README.md": "x\n"}, new=False)       # then the target moves
    with pytest.raises(PolicyDenied) as e:
        w.ctl.authorise(mr)
    assert any("moved" in i for i in e.value.extensions["issues"])


@needs_grader
def test_an_open_intent_on_the_target_is_a_wait_not_a_refusal(m):  # noqa: F811
    from asmh.core.api import submit_intent
    submit_intent(m.b.p.eng, "MERGE", "main", {"merge_request": "art_other"}, project_id=m.b.p.prj,
                  actor={"id": "asmh-integration-controller", "kind": "service"}, origin="merge-request:other",
                  idempotency_key="other")
    (a,) = m.round()
    assert a["action"] == "WAITING" and "not reconciled" in a["reason"], a
    assert m.ctl.requests[m.mr].status == "AWAITING_VERIFICATION" and m.ctl.requests[m.mr].intent is None
    assert m.b.p.state("task", m.b.task) == "SUCCEEDED"


@needs_grader
def test_an_authorisation_refusal_returns_the_task_to_planning_with_the_reasons(m):  # noqa: F811
    store = m.b.evidence.store(m.b.p.prj)
    for rec in store.all_evidence():                            # the candidate's evidence is revoked
        store.append_revocation(sign_revocation(m.b.evidence.producer.signer, "asmh-verification-controller",
                                                rec["id"], "VERIFIER_DEFECT", dict(OWNER_SEC)))
    (a,) = m.round()
    assert a["action"] == "RETURNED_TO_PLANNING" and a["transition"] == "T20", a
    assert m.ctl.requests[m.mr].status == "REFUSED" and m.ctl.requests[m.mr].intent is None
    t = m.b.p.proj("task", m.b.task)
    ref = thaw(t.data["integration_refusal"])
    assert ref["merge_request"] == m.mr and ref["reasons"] == a["reasons"]
    assert t.state != "SUCCEEDED" and m.host.head("main") == m.base
    assert m.round() == []                                       # nothing retried automatically
