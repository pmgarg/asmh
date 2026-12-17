"""CR-0024 condition 7 (owner card 2026-12-17 02:37 UTC): the consolidated human-review packet of protected tests at
qualification (asmh.evals.test_review_packet). Synthetic keys only, made in the test's temporary directory."""
import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh, load_credential)
from asmh.evals.test_review_packet import (DECISION_FORMAT, PACKET_FORMAT, approval_binds, build_packet,
                                           confirmation_phrase, decision_body, packet_digest, sign_decision,
                                           verify_decision)
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR
from tests.dev import test_verify_protected_store as T

CRITERIA = {T.CRIT: {"given": "an empty ledger", "when": "POST /expenses amount 5", "then": "HTTP 201"},
            T.CRIT2: {"given": "an empty ledger", "when": "POST /expenses amount -1", "then": "HTTP 400"}}
NEG = b"def test_submit(client):\n    assert client.post('/expenses', json={'amount': -1}).status_code == 400\n"


def _signer(tmp, identity="owner-test-verifier", role=INDEPENDENT_VERIFIER):
    cred = tmp / f"{identity}.json"
    entry = _provision_ssh(cred, identity, role, now=None, passphrase="")
    return load_credential(cred), entry


@pytest.fixture
def owner(tmp_path):
    cred, entry = _signer(tmp_path)
    return cred, ReviewerTrust(ReviewerRegister([entry]))


def _store(review_second=None):
    """Two admitted tests; with `review_second` the second gets a GRANTED TEST_REVIEW decided by that approver."""
    s = T.store()
    h1 = T.admit(s)
    h2 = T.admit(s, T.ptest(criterion=T.CRIT2, body=NEG), body=NEG, critical=review_second is not None)
    if review_second is not None:
        f = s.review_facts(CONTROLLER, h2, purpose="t")
        from asmh.core.api import record_digest
        s.operator_allowed = lambda pid: True
        s.record_review(CONTROLLER, h2, {"id": "apr_1", "kind": "TEST_REVIEW", "state": "GRANTED", "subject": h2,
                                         "approver": review_second, "binds": f["binds"],
                                         "binds_digest": record_digest(f["binds"])})
    return s, h1, h2


def _packet(s, evidence=None):
    return build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="c" * 40, criterion_of=CRITERIA.get,
                        evidence_ids_of=evidence or (lambda h: [f"evd_{h}"]))


def _signed(cred, packet, items=None):
    body = decision_body(packet, items or {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def test_the_packet_holds_every_test_without_a_human_review_with_what_the_person_needs():
    s, h1, h2 = _store()
    p = _packet(s)
    assert p["format"] == PACKET_FORMAT and p["candidate"] == "c" * 40 and p["suite_digest"] == s.suite_digest()
    assert [t["handle"] for t in p["tests"]] == sorted([h1, h2]) == [i["item"] for i in p["checklist"]]
    t = next(x for x in p["tests"] if x["handle"] == h2)
    assert t["body"] == NEG.decode() and t["criterion"] == {"id": T.CRIT2, **CRITERIA[T.CRIT2]}
    assert t["semantic_review"] == "NOT_REVIEWED" and t["evidence_ids"] == [f"evd_{h2}"]
    assert approval_binds(p, h2) == {**t["binds"], "evidence_ids": [f"evd_{h2}"]}


def test_a_test_the_operator_reviewed_by_rule_is_in_the_packet_and_a_human_reviewed_one_is_not():
    s, h1, h2 = _store(review_second=EVAL_OPERATOR)
    assert next(t for t in _packet(s)["tests"] if t["handle"] == h2)["semantic_review"] == "AUTOMATED_RULE"
    s, h1, h2 = _store(review_second=T.ALICE)
    assert [t["handle"] for t in _packet(s)["tests"]] == [h1]


def test_a_test_without_candidate_evidence_or_an_approved_criterion_is_refused():
    s, h1, h2 = _store()
    with pytest.raises(ValidationError, match="no candidate evidence"):
        _packet(s, evidence=lambda h: [] if h == h2 else ["evd_1"])
    with pytest.raises(ValidationError, match="not APPROVED"):
        build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="c" * 40, criterion_of=lambda c: None,
                     evidence_ids_of=lambda h: ["evd_1"])
    with pytest.raises(ValidationError, match="names the candidate"):
        build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="", criterion_of=CRITERIA.get,
                     evidence_ids_of=lambda h: ["evd_1"])


def test_only_the_controller_or_a_reviewer_reads_the_store_for_a_packet():
    s, _, _ = _store()
    for who in T.AGENTS + [T.MALLORY, EVAL_OPERATOR]:
        with pytest.raises(PolicyDenied):
            build_packet(s, who, project_id=T.PROJECT, candidate="c" * 40, criterion_of=CRITERIA.get,
                         evidence_ids_of=lambda h: ["evd_1"])


def test_a_signed_decision_verifies_against_its_packet_and_the_register(owner):
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    body = verify_decision(_signed(cred, p, {h1: "APPROVE", h2: "DENY"}), p, trust)
    assert body["format"] == DECISION_FORMAT and body["packet_digest"] == packet_digest(p)
    assert body["items"] == {h1: "APPROVE", h2: "DENY"} and body["reviewer"]["identity"] == "owner-test-verifier"


def test_every_test_needs_exactly_one_verdict_and_the_exact_confirmation(owner):
    cred, _ = owner
    s, h1, h2 = _store()
    p = _packet(s)
    for items in ({h1: "APPROVE"}, {h1: "APPROVE", h2: "PASS"}, {h1: "APPROVE", h2: "DENY", "other": "DENY"}):
        with pytest.raises(ValidationError):
            decision_body(p, items, identity=cred.identity, role=cred.role, key_id=cred.key_id)
    body = decision_body(p, {h1: "APPROVE", h2: "APPROVE"}, identity=cred.identity, role=cred.role,
                         key_id=cred.key_id)
    with pytest.raises(PolicyDenied, match="did not confirm"):
        sign_decision(body, cred, lambda summary: "yes")


def test_a_decision_for_another_packet_candidate_or_signer_is_refused(owner, tmp_path):
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    d = _signed(cred, p)
    other = copy.deepcopy(p)
    other["candidate"] = "d" * 40
    with pytest.raises(PolicyDenied, match="another packet"):
        verify_decision(d, other, trust)
    shown = copy.deepcopy(p)
    shown["tests"][0]["evidence_ids"] = ["evd_other"]       # the person was shown other evidence
    with pytest.raises(PolicyDenied, match="another packet"):
        verify_decision(d, shown, trust)
    tampered = copy.deepcopy(d)
    tampered["body"]["items"][h1] = "DENY"
    with pytest.raises(PolicyDenied):
        verify_decision(tampered, p, trust)
    stranger, _ = _signer(tmp_path, "someone-else")          # a key the register does not hold
    with pytest.raises(PolicyDenied):
        verify_decision(_signed(stranger, p), p, trust)
    relevance, entry = _signer(tmp_path, "relevance", RELEVANCE_REVIEWER)
    with pytest.raises(PolicyDenied, match="owner key"):
        decision_body(p, {h1: "APPROVE", h2: "APPROVE"}, identity=relevance.identity, role=relevance.role,
                      key_id=relevance.key_id)


def test_the_cli_signs_a_packet_with_given_verdicts_and_verifies_it(owner, tmp_path):
    import json
    import sys
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    signed = reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=approve", f"{h2}=DENY"], notes="read both",
                                      confirm=lambda summary: summary.rsplit("Type exactly: ", 1)[1].strip())
    assert verify_decision(signed, p, trust)["items"] == {h1: "APPROVE", h2: "DENY"}
    with pytest.raises(ValidationError, match="not in the packet"):
        reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=APPROVE", f"{h2}=DENY", "t_x=DENY"], notes="",
                                 confirm=lambda s_: "")
    asked = []
    reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=APPROVE"], notes="",
                             confirm=lambda summary: summary.rsplit("Type exactly: ", 1)[1].strip(),
                             ask=lambda t: asked.append(t["handle"]) or "APPROVE")
    assert asked == [h2]
