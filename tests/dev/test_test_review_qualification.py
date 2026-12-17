"""CR-0024 (B part, owner-approved 2026-12-17 02:37 UTC).

* C1/C2: a TEST_REVIEW decided by the CR-0012 evaluation operator is AUTOMATED_RULE (development only); one decided by
  a registered human reviewer is HUMAN. Qualification and acceptance read `qualifying_test_review`, which refuses
  every AUTOMATED_RULE review (fail closed).
* C8: a qualifying human TEST_REVIEW binds the test body digest, the requirement version and the candidate evidence it
  was shown (`evidence_ids` in the binds); a review bound to another body, requirement version or evidence set is
  stale and refused, so is one that was not shown the evidence the qualification uses, or binds revoked evidence.
Real transition engine, approval guards and service (the evaluation project and operator from test_eval_operator);
the protected-test binds provider stands in for workstream D's (body digest, requirement version, evidence ids)."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView
from asmh.core.api import ValidationError
from asmh.policy.api import (EVAL_OPERATOR_ID, TEST_REVIEW_AUTOMATED, TEST_REVIEW_HUMAN,
                             TEST_REVIEW_QUALIFICATION_SUBJECT as TEST_REVIEW_SUBJECT)
from tests.dev.policy_fixtures import PRJ
from tests.dev.test_approvals import H
from tests.dev.test_eval_operator import OP, operator_decision, store, world  # noqa: F401

HANDLE = "pt_01J00000000000000000000024"
BODY, BODY2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64
EV1, EV2 = "evd_01J00000000000000000000241", "evd_01J00000000000000000000242"


def binds(body=BODY, version=1, evidence=(EV1,)):
    out = {"artifact_digests": [body], "requirement_versions": [{"id": "req_01J00000000000000000000024",
                                                                 "version": version}]}
    if evidence:
        out["evidence_ids"] = list(evidence)
    return out


@pytest.fixture
def w(store):  # noqa: F811
    w = world(store)
    w.binds[TEST_REVIEW_SUBJECT] = {HANDLE: binds()}
    tbl = w.binds[TEST_REVIEW_SUBJECT]
    w.g.subject_binds[TEST_REVIEW_SUBJECT] = lambda view, sid: tbl.get(sid)
    return w


def review(w):
    return w.svc.request(project_id=PRJ, kind="TEST_REVIEW", required_role="reviewer",
                         scope={"action": "approve.TEST_REVIEW", "target": f"{TEST_REVIEW_SUBJECT}/{HANDLE}"},
                         binds=w.binds[TEST_REVIEW_SUBJECT][HANDLE], subject=(TEST_REVIEW_SUBJECT, HANDLE),
                         requested_by={"id": "asmh-verification-controller", "kind": "service"})


def human_grant(w, who="quinn"):
    a = review(w)
    w.svc.grant(a, H(who), w.svc.record(a)["binds_digest"])
    return a


def qualifies(w, evidence=(EV1,)):
    with w.store.read() as u:
        return w.g.qualifying_test_review(ReadView(u), PRJ, HANDLE, evidence_ids=evidence)


def test_a_human_review_bound_to_the_evidence_shown_qualifies(w):
    a = human_grant(w)
    assert w.g.test_review_semantic(w.svc.record(a)) == TEST_REVIEW_HUMAN
    assert qualifies(w) == (True, "")


def test_an_operator_review_is_automated_rule_and_never_qualifies(w):
    a = review(w)
    operator_decision(w, a)                                            # as the conductor does (CR-0012 E01)
    assert w.svc.grant(a, dict(OP), w.svc.record(a)["binds_digest"]).state == "GRANTED"   # valid for dev runs
    rec = w.svc.record(a)
    assert rec["approver"]["id"] == EVAL_OPERATOR_ID
    assert w.g.test_review_semantic(rec) == TEST_REVIEW_AUTOMATED
    ok, why = qualifies(w)
    assert not ok and "AUTOMATED_RULE" in why and "never qualifying" in why
    human_grant(w)                                                     # a later human review does qualify
    assert qualifies(w)[0]


def test_semantic_labels_fail_closed():
    from tests.dev.test_eval_operator import DIR
    from asmh.policy.api import ApprovalGuards
    g = ApprovalGuards.__new__(ApprovalGuards)
    g.directory = DIR
    assert g.test_review_semantic({"approver": {"id": EVAL_OPERATOR_ID}}) == TEST_REVIEW_AUTOMATED
    assert g.test_review_semantic({"approver": {"id": "quinn"}, "semantic_review": "AUTOMATED_RULE"}) == \
        TEST_REVIEW_AUTOMATED                                           # a record that says so is never upgraded
    for who in ("pat", "sec", "builder-1", "asmh-integration-controller", "nobody", None):
        assert g.test_review_semantic({"approver": {"id": who}}) is None


@pytest.mark.parametrize("change", ["body", "version", "evidence"])
def test_a_review_bound_to_a_superseded_test_requirement_or_evidence_set_is_refused(w, change):
    human_grant(w)
    w.binds[TEST_REVIEW_SUBJECT][HANDLE] = {"body": binds(body=BODY2), "version": binds(version=2),
                                            "evidence": binds(evidence=(EV1, EV2))}[change]
    ok, why = qualifies(w, (EV1, EV2) if change == "evidence" else (EV1,))
    assert not ok and "superseded" in why


def test_a_qualification_review_must_bind_the_evidence_shown(w):
    w.binds[TEST_REVIEW_SUBJECT][HANDLE] = binds(evidence=())
    with pytest.raises(ValidationError):
        review(w)                                                      # nothing shown: not a qualification review
    with pytest.raises(ValidationError):
        w.svc.request(project_id=PRJ, kind="REVIEW", required_role="reviewer", binds=binds(),
                      scope={"action": "approve.REVIEW", "target": f"{TEST_REVIEW_SUBJECT}/{HANDLE}"},
                      subject=(TEST_REVIEW_SUBJECT, HANDLE),
                      requested_by={"id": "asmh-verification-controller", "kind": "service"})


def test_a_development_review_of_the_test_never_qualifies(w):
    """The development TEST_REVIEW is on subject ("protected_test", handle): a human grant there is not a
    qualification review, whatever it binds."""
    from asmh.policy.api import TEST_REVIEW_SUBJECT as DEV
    w.binds[DEV] = {HANDLE: binds(evidence=())}
    w.g.subject_binds[DEV] = lambda view, sid: w.binds[DEV].get(sid)
    a = w.svc.request(project_id=PRJ, kind="TEST_REVIEW", required_role="reviewer", binds=w.binds[DEV][HANDLE],
                      scope={"action": "approve.TEST_REVIEW", "target": f"{DEV}/{HANDLE}"}, subject=(DEV, HANDLE),
                      requested_by={"id": "asmh-verification-controller", "kind": "service"})
    w.svc.grant(a, H("quinn"), w.svc.record(a)["binds_digest"])
    ok, why = qualifies(w)
    assert not ok and why == "no qualifying human TEST_REVIEW"


def test_a_review_not_shown_all_the_qualification_evidence_is_refused(w):
    human_grant(w)
    ok, why = qualifies(w, (EV1, EV2))                                 # the qualification uses more than was shown
    assert not ok and EV2 in why
    assert qualifies(w, (EV1,))[0]


def test_revoked_evidence_unknown_tests_and_empty_requests_fail_closed(w):
    human_grant(w)
    w.revoked.add(EV1)
    ok, why = qualifies(w)
    assert not ok and "revoked" in why
    w.revoked.clear()
    assert qualifies(w)[0]
    ok, why = qualifies(w, ())
    assert not ok and "no candidate evidence" in why
    with w.store.read() as u:
        ok, why = w.g.qualifying_test_review(ReadView(u), PRJ, "pt_unknown", evidence_ids=(EV1,))
    assert not ok and "fail closed" in why
    with w.store.read() as u:                                          # another project's review does not count
        assert not w.g.qualifying_test_review(ReadView(u), "prj_01J00000000000000000000999", HANDLE,
                                              evidence_ids=(EV1,))[0]
