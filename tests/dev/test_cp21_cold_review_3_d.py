"""A's third cold review of checkpoint 21, N3-07 (P2, workstream D): since cp77 every authorisation refusal sent the
SUCCEEDED task back to planning (T20, one of MAX_INTEGRATION_RETURNS), including reasons that only wait for something
outside the candidate (an unreviewed MANDATORY trajectory finding, evidence currency, a moved target, policy). That
threw away verified candidates, cost real-model rebuilds and escalated on the third time.

Now controller.refusal_kind classifies every merge_decision reason: PLAN (inherent to the candidate: wrong commit,
failing obligations or evidence, undeclared or unadmitted dependencies, a FAILing merge tree, constraint graph or
merge-tree session) refuses for good and returns the task to planning; WAIT (everything else, including unknown
wording) raises MergeNotReady, the request stays AWAITING_VERIFICATION and the worker reports WAITING."""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.sched.integration.controller import PLAN, WAIT, MergeNotReady, refusal_kind
from asmh.thread.api import sign_revocation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_merge_path_integrated import OWNER_SEC, m  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


@pytest.mark.parametrize("reason, kind", [
    ("candidate task tsk_x is VERIFYING, not SUCCEEDED after independent verification", WAIT),
    ("requested commit is not the frozen, verified candidate", PLAN),
    ("verification evidence incomplete or failing for the candidate: ['TO-ADD FAIL']", PLAN),
    ("verification evidence incomplete or failing for the candidate: ['TO-ADD: STALE']", WAIT),
    ("target branch 'main' does not exist on the repository host", WAIT),
    ("target branch moved (aaaa -> bbbb); re-integrate and re-verify against the current revision", WAIT),
    ("MANDATORY trajectory constraint failed and is not reviewed: ['TC-1'] (SR-26)", WAIT),
    ("policy denies MERGE to this branch", WAIT),
    ("J03: no integration verification of the exact merge tree (current target revision + candidate)", WAIT),
    ("J03: target branch moved (a -> b); the integration evidence is stale, re-integrate", WAIT),
    ("J03: integration verification of the merge tree is FAIL", PLAN),
    ("J03: integration verification of the merge tree is CONFLICT", PLAN),
    ("J03: Git's merge tree differs from the tested tree", WAIT),
    ("C19.5/P17: the candidate imports packages never admitted as product dependencies: ['x']", PLAN),
    ("C19.5/FR-RL-01: dependencies of the merge tree are not admitted: ['y']", PLAN),
    ("C19.5/FR-RL-01: asmh.deps.json declares dependencies but no dependency controller is composed (fail closed)", WAIT),
    ("P13/FR-RQ-09: constraint graph over the merge tree is FAIL", PLAN),
    ("P13/FR-RQ-09: constraint graph over the merge tree is UNVERIFIABLE", WAIT),
    ("FR-VR-37/K04: merge-tree session pvs_1 is FAIL; open defects ['d1']", PLAN),
    ("FR-VR-37/K04: no CURRENT MERGE_CANDIDATE product validation of tree t", WAIT),
    ("FR-VR-37/K04: merge-tree session pvs_1 is UNVERIFIABLE; open defects []", WAIT),
    ("C13.2/G22: current evidence of the candidate is not PASS: ['TO-ADD']", PLAN),
    ("no current evidence for the candidate", WAIT),
    ("1 side-effect intents on main are not reconciled (merge policy: reconcile first)", WAIT),
    ("something nobody classified yet", WAIT),
])
def test_every_merge_decision_reason_is_classified(reason, kind):
    assert refusal_kind(reason) == kind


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
