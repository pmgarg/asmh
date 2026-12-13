"""CR-0012 amendment 2 (owner, 2026-12-13): the evaluation operator may decide TEST_REVIEW as reviewer ONLY in an evaluation
project whose protocol binds the current rule (port ``operator_allowed``, default never). Everywhere else TEST_REVIEW stays a
human decision (FR-VR-06). ``review_facts`` gives the operator what a decision needs without the test body."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, bytes_digest
from asmh.verify.api import EVAL_OPERATOR, ProtectedTestStore
from asmh.verify.protected_store import CONTROLLER
from tests.dev.test_verify_protected_store import BODY, PROJECT, REQ, admit, clock, review, roles
from tests.dev.test_verify_proposals import Ports, submit


def store(allowed=None):
    kw = {} if allowed is None else {"operator_allowed": allowed}
    return ProtectedTestStore(PROJECT, clock, human_roles=roles, **kw)


def test_human_review_is_accepted_as_before():
    for s in (store(), store(lambda pid: True)):
        h = admit(s, critical=True)
        s.record_review(CONTROLLER, h, review(h))
        assert s.usable_for_pass(h)


@pytest.mark.parametrize("allowed", [None, lambda pid: False, lambda pid: "yes", lambda pid: pid != PROJECT])
def test_operator_review_is_refused_outside_an_evaluation_project_or_without_the_port(allowed):
    s = store(allowed)
    h = admit(s, critical=True)
    with pytest.raises(PolicyDenied, match="human"):
        s.record_review(CONTROLLER, h, review(h, approver=dict(EVAL_OPERATOR)))
    assert not s.usable_for_pass(h)
    with pytest.raises(PolicyDenied):
        s.review_facts(EVAL_OPERATOR, h, purpose="TEST_REVIEW decision")


def test_operator_review_is_accepted_only_in_an_evaluation_project_and_still_bound():
    asked = []
    s = store(lambda pid: asked.append(pid) or pid == PROJECT)
    h = admit(s, critical=True)
    with pytest.raises(PolicyDenied, match="not bound"):                    # the binding check is unchanged
        s.record_review(CONTROLLER, h, review(h, approver=dict(EVAL_OPERATOR), body=b"other\n"))
    for other in ({"id": "asmh-eval-operator", "kind": "agent_role"}, {"id": "someone-else", "kind": "service"}):
        with pytest.raises(PolicyDenied):
            s.record_review(CONTROLLER, h, review(h, approver=other))
    s.record_review(CONTROLLER, h, review(h, approver=dict(EVAL_OPERATOR)))
    assert s.usable_for_pass(h) and PROJECT in asked


def test_review_facts_without_the_body_for_the_operator_only_where_allowed():
    s = store(lambda pid: True)
    h = admit(s, critical=True)
    f = s.review_facts(EVAL_OPERATOR, h, purpose="TEST_REVIEW decision")
    assert f["obligation_id"] == "TO-SUBMIT" and f["requirement"] == {"id": REQ, "version": 1} and f["critical"]
    assert f["binds"] == {"artifact_digests": [bytes_digest(BODY)], "requirement_versions": [{"id": REQ, "version": 1}]}
    assert f["status"] == "PROPOSED" and not f["reviewed"] and BODY.decode() not in repr(f)
    with pytest.raises(PolicyDenied):
        s.read_body(EVAL_OPERATOR, h, purpose="look")                    # the operator never reads protected bodies
    assert [r.allowed for r in s.access_log() if r.action == "review_facts"] == [True]


def test_the_committer_records_that_the_author_never_saw_the_candidate():
    p = Ports(critical=True)
    out = submit(p)
    f = p.store.review_facts(CONTROLLER, p.store.handle_of(out["id"]), purpose="TEST_REVIEW decision")
    a = f["authored_by"]
    assert a["profile"] == "test_author" and a["assurance_type"] == "TEST_AUTHORING" and a["saw_candidate"] is False
    assert a["mounts"] == ["assurance_inputs"]
