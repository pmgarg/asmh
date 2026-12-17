"""Checkpoint 19 review CP19-05: the human TEST_REVIEW qualification path, composed end to end on the trial plane the
production runner uses (asmh.evals.test_review_packet.QualificationTestReview as worker, human port and gate).

The composed scripted trial verifies a candidate; the controller then builds ONE packet for it (D's null-candidate
vacuity verified first, the candidate evidence checked against B's signed store and recorded with each test) and
requests a TEST_REVIEW per critical test on ("protected_test_qualification", handle). The trial cannot be DONE while
they are open or while B's qualifying reader refuses any test, so the conductor waits for the person. The person's
signed decision (a synthetic key here, made in the test's temporary directory) is read from the review folder.

Negative production-path cases: no decision (stays waiting), a decision for other evidence (refused, stays open), the
operator's development AUTOMATED_RULE reviews (never qualify), a revoked evidence id after the grant, and a stale
binding (a newer packet's evidence) all keep the gate closed."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, ReviewerRegister, ReviewerTrust, _provision_ssh, load_credential
from asmh.evals.source_review import reviewer_principals
from asmh.evals.test_review_packet import (DECISION_FILE, PACKET_FILE, QUALIFICATION_SUBJECT, QualificationTestReview,
                                           confirmation_phrase, decision_body, sign_decision)
from asmh.thread.api import evidence_status
from asmh.thread.evidence import sign_revocation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import VERIFIER, evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader

WAIT = {"human_wait_s": 0.0, "durable_limits": True}


@pytest.fixture
def owner(tmp_path):
    cred = tmp_path / "keys" / "owner-test-verifier.json"
    cred.parent.mkdir(mode=0o700)
    entry = _provision_ssh(cred, "owner-test-verifier", INDEPENDENT_VERIFIER, now=None, passphrase="")
    return load_credential(cred), ReviewerTrust(ReviewerRegister([entry]))


def _sign(cred, packet, items=None):
    body = decision_body(packet, items or {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def _qualifying_trial(store, evidence, base_registry, tmp_path, trust):  # noqa: F811
    port = {}

    def test_review(p, inner):
        port["it"] = QualificationTestReview(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
                                             evidence_status=evidence_status, vacuity_executor=p.cp.vacuity_executor,
                                             inner=inner, log=lambda m: None)
        return port["it"]
    test_review.principals = reviewer_principals(trust)     # the owner-registered reviewers, as the deployment's
    p, rec, op, agents = trial(store, evidence=evidence, rounds=300, work=tmp_path / "w", merges=True,
                               policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review)
    return p, rec, op, port["it"]


def _qualification_approvals(p, state=None):
    return [a for a in p.listing("approval") if (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT
            and (state is None or a.state == state)]


def _gen(p, port):
    """The folder of the packet generation in force (CP20-01: review_dir/<project>/gen-<n>/)."""
    return port._gen_dir(p.prj, port.generation(p.prj))


def _resume(p):
    """The same trial driven on (its registered limits and counts continue from committed state, never reset)."""
    return p.conductor.run()


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_the_qualification_review_waits_for_the_person_and_only_their_signed_decision_qualifies(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    cred, trust = owner
    p, rec, op, port = _qualifying_trial(store, evidence, base_registry, tmp_path, trust)
    # the candidate was verified and merged; the trial is not DONE: it waits for the person's qualification review
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    asked = _qualification_approvals(p, "REQUESTED")
    assert asked and {a["kind"] for a in rec.pending_human} >= {"TEST_REVIEW"}
    assert rec.completion["protected_tests_qualified"] and not rec.completion["verified_baseline"]
    packet = json.loads((_gen(p, port) / PACKET_FILE).read_text())
    assert {t["handle"] for t in packet["tests"]} == {a.data["subject"]["id"] for a in asked}
    for t in packet["tests"]:                      # vacuity verified and evidence of this candidate, recorded
        assert t["vacuity"]["status"] == "OK" and t["evidence_ids"]
        assert p.cp.protected_store_of(p.prj).qualification_evidence(t["handle"]) == t["evidence_ids"]
    # the operator's development reviews of the same tests are AUTOMATED_RULE: they never qualify
    assert all("no qualifying human TEST_REVIEW" in x for x in port.problems(p.prj))
    with pytest.raises((PolicyDenied, PreconditionFailed)):       # B's approver check: a human reviewer only
        p.cp.approvals.grant(asked[0].entity_id, {"id": "asmh-eval-operator", "kind": "service"},
                             asked[0].data["binds_digest"])

    # negative: no decision yet -> still waiting, nothing granted
    again = _resume(p)
    assert again.outcome == "AWAITING_HUMAN" and len(_qualification_approvals(p, "REQUESTED")) == len(asked)

    # negative: a decision for other evidence than the packet shows is refused; the review stays open
    shown = json.loads(json.dumps(packet))
    shown["tests"][0]["evidence_ids"] = ["evd_other"]
    d = _gen(p, port)
    (d / DECISION_FILE).write_text(json.dumps(_sign(cred, shown)))
    assert _resume(p).outcome == "AWAITING_HUMAN"
    assert port.refused and "another packet" in port.refused[-1]["reason"] and (d / "refused.txt").exists()
    assert len(_qualification_approvals(p, "REQUESTED")) == len(asked)

    # the person's signed decision for exactly this packet: granted as that person, the gate opens, DONE
    (d / DECISION_FILE).write_text(json.dumps(_sign(cred, packet)))
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, [e.get("failed") for e in done.errors[-2:]], [a for a in done.actions if a["actor"] in (
        "human", "qualification test review")][-4:], done.rounds, port.refused, port.decided)
    granted = _qualification_approvals(p, "GRANTED")
    assert len(granted) == len(asked)
    assert {a.data["approver"]["id"] for a in granted} == {"owner-test-verifier"}
    assert port.problems(p.prj) == [] and not done.completion["protected_tests_qualified"]

    # negative after the fact: a revoked evidence id the review bound closes the gate again
    t0 = packet["tests"][0]
    evidence.store(p.prj).append_revocation(sign_revocation(evidence.producer.signer, VERIFIER["id"],
                                                            t0["evidence_ids"][0], "SUITE_DEFECT", dict(VERIFIER)))
    assert any(t0["handle"] in x and "revoked" in x for x in port.problems(p.prj))


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_denied_or_superseded_qualification_review_never_qualifies(store, evidence, base_registry, tmp_path,
                                                                      owner):  # noqa: F811
    cred, trust = owner
    p, rec, op, port = _qualifying_trial(store, evidence, base_registry, tmp_path, trust)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    packet = json.loads((_gen(p, port) / PACKET_FILE).read_text())
    first, rest = packet["tests"][0]["handle"], [t["handle"] for t in packet["tests"][1:]]
    (_gen(p, port) / DECISION_FILE).write_text(
        json.dumps(_sign(cred, packet, {first: "DENY", **{h: "APPROVE" for h in rest}})))
    end = _resume(p)
    # a DENY is the person's answer: the trial does not become DONE on it and the gate names the test
    assert end.outcome != "DONE" and any(first in x for x in port.problems(p.prj)), (end.outcome, end.completion)
    assert [a.state for a in _qualification_approvals(p) if a.data["subject"]["id"] == first] == ["DENIED"]
    # stale: a newer packet records other evidence for an approved test; the earlier grant binds a superseded set
    if rest:
        store_ = p.cp.protected_store_of(p.prj)
        h = rest[0]
        with p.cp.store.read() as u:
            assert p.cp.approval_guards.qualifying_test_review(ReadView(u), p.prj, h,
                                                               evidence_ids=store_.qualification_evidence(h))[0]
        store_.record_qualification_evidence({"id": "asmh-verification-controller", "kind": "service"}, h,
                                             ["evd_shown_in_a_newer_packet"], candidate=packet["candidate"],
                                             evidence_problems=lambda i, c: [])
        assert any(h in x and ("superseded" in x or "was not shown" in x) for x in port.problems(p.prj))
