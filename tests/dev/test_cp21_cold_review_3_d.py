"""A's third cold review of checkpoint 21, N3-07 (P2, workstream D): since cp77 every authorisation refusal sent the
SUCCEEDED task back to planning (T20, one of MAX_INTEGRATION_RETURNS), including reasons that only wait for something
outside the candidate (an unreviewed MANDATORY trajectory finding, evidence currency, a moved target, policy). That
threw away verified candidates, cost real-model rebuilds and escalated on the third time.

Now controller.refusal_kind classifies every merge_decision reason (by its code since cold review 4 N4-03): PLAN (inherent to the candidate: wrong commit,
failing obligations or evidence, undeclared or unadmitted dependencies, a FAILing merge tree, constraint graph or
merge-tree session) refuses for good and returns the task to planning; WAIT (everything else, including unknown
wording) raises MergeNotReady, the request stays AWAITING_VERIFICATION and the worker reports WAITING."""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.sched.integration.controller import PLAN, WAIT, MergeNotReady, refusal_kind
from asmh.verify.api import Reason
from asmh.thread.api import sign_revocation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_merge_path_integrated import OWNER_SEC, m  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


@pytest.mark.parametrize("code, kind", [
    ("TASK_NOT_SUCCEEDED", WAIT), ("CANDIDATE_NOT_CURRENT", WAIT), ("OBLIGATIONS_FAIL", PLAN),
    ("OBLIGATIONS_INCOMPLETE", WAIT), ("TARGET_MISSING", WAIT), ("TARGET_MOVED", WAIT), ("TRAJECTORY_OPEN", WAIT),
    ("POLICY_DENIES", WAIT), ("J03_MISSING", WAIT), ("J03_STALE", WAIT), ("J03_FAILED", PLAN), ("J03_NOT_PASS", WAIT),
    ("J03_TREE_DIFFERS", WAIT), ("UNDECLARED_DEPENDENCIES", PLAN), ("DEPENDENCIES_NOT_ADMITTED", PLAN),
    ("DEPENDENCY_CHECK_ERROR", WAIT), ("NO_DEPENDENCY_CONTROLLER", WAIT), ("CONSTRAINT_GRAPH_FAIL", PLAN),
    ("CONSTRAINT_GRAPH_NOT_PASS", WAIT), ("PV_SESSION_FAILED", PLAN), ("PV_NO_SESSION", WAIT), ("PV_NOT_PASS", WAIT),
    ("EVIDENCE_NOT_PASS", PLAN), ("NO_EVIDENCE", WAIT), ("INTENTS_UNRECONCILED", WAIT), ("NOBODY_NAMED_THIS", WAIT),
])
def test_every_merge_decision_reason_is_classified_by_its_code(code, kind):
    """Cold review 4 N4-03: by code (asmh.verify.api Reason), never by wording."""
    assert refusal_kind(Reason(code, "any wording at all")) == kind


@pytest.mark.parametrize("text", ["J03: integration verification of the merge tree is FAIL",
                                  "requested commit is not the frozen, verified candidate",
                                  "C13.2/G22: current evidence of the candidate is not PASS: ['TO-ADD']"])
def test_a_reason_without_a_code_is_a_wait_whatever_its_wording(text):
    assert refusal_kind(text) == WAIT


@needs_grader
def test_an_unreviewed_trajectory_finding_waits_and_keeps_the_verified_candidate(m):  # noqa: F811
    m.ctl.checks = replace(m.ctl.checks, trajectory_open=lambda t: ["TC-1"])
    (a,) = m.round()
    assert a["action"] == "WAITING" and "trajectory" in a["reason"], a
    assert m.ctl.requests[m.mr].status == "AWAITING_VERIFICATION"
    assert m.b.p.state("task", m.b.task) == "SUCCEEDED"
    with pytest.raises(MergeNotReady):                          # still a PolicyDenied for direct callers
        m.ctl.authorise(m.mr)
    assert issubclass(MergeNotReady, PolicyDenied)
    m.ctl.checks = replace(m.ctl.checks, trajectory_open=lambda t: [])
    (a,) = m.round()                                             # reviewed: the same request is authorised
    assert a["action"] == "AUTHORISED", a


@needs_grader
def test_revoked_evidence_waits_instead_of_rebuilding(m):  # noqa: F811
    store = m.b.evidence.store(m.b.p.prj)
    for rec in store.all_evidence():
        store.append_revocation(sign_revocation(m.b.evidence.producer.signer, "asmh-verification-controller",
                                                rec["id"], "VERIFIER_DEFECT", dict(OWNER_SEC)))
    (a,) = m.round()
    assert a["action"] == "WAITING", a
    assert m.ctl.requests[m.mr].status == "AWAITING_VERIFICATION"
    t = m.b.p.proj("task", m.b.task)
    assert t.state == "SUCCEEDED" and "integration_refusal" not in thaw(t.data)
